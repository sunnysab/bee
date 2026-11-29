"""Resource and bounded pipe primitives for isolated harness runners."""
import fcntl
import json
import os
from pathlib import Path
import selectors
import subprocess
import time
from weakref import WeakValueDictionary


NS_GET_USERNS = 0xb701


def start_time(pid):
    # comm may contain spaces or parentheses; starttime is field 22.
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]


def process_identity(process):
    pid = process.pid
    return {'pid': pid, 'start_time': start_time(pid),
            'namespaces': {kind: os.readlink(f'/proc/{pid}/ns/{kind}')
                           for kind in ('user', 'mnt', 'net')}}


def userns_inode():
    return os.stat('/proc/self/ns/user').st_ino


def owner_inode(fd):
    owner = fcntl.ioctl(fd, NS_GET_USERNS)
    try:
        return os.fstat(owner).st_ino
    finally:
        os.close(owner)


def namespace_target(fd):
    if type(fd) is not int or fd < 3:
        raise RuntimeError('NAMESPACE_TARGET_NOT_HELD_FD')
    return f'/proc/{os.getpid()}/fd/{fd}'


class NamespaceIdentityError(RuntimeError):
    """A namespace could not be proven to belong to this run."""


class OwnedNamespace(dict):
    """Retains the legacy holder record and pins the kernel namespace it names."""

    _active = WeakValueDictionary()

    def __init__(self, process, pid, inode, parent_inode):
        super().__init__(process=process, pid=pid, inode=inode)
        self._fd = None
        try:
            if (pid != process.pid or type(parent_inode) is not int or inode == parent_inode
                    or os.stat('/proc/self/ns/net').st_ino != parent_inode):
                raise NamespaceIdentityError('NAMESPACE_HOLDER_NOT_OWNED')
            self['start_time'] = start_time(pid)
            self._fd = os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
            self['fd'] = self._fd
            self.validate()
            if owner_inode(self._fd) != userns_inode():
                raise NamespaceIdentityError('NAMESPACE_FOREIGN_OWNER')
            self._active[pid] = self
        except BaseException:
            self.close()
            raise

    @classmethod
    def resolve(cls, holder):
        # Legacy ns()/inspect() accept a PID, but only one already registered here.
        if isinstance(holder, cls):
            return holder
        if type(holder) is int and holder in cls._active:
            return cls._active[holder]
        raise NamespaceIdentityError('NAMESPACE_NOT_REGISTERED')

    def validate(self):
        try:
            if self._fd is None or self['fd'] != self._fd:
                raise NamespaceIdentityError('NAMESPACE_FD_CHANGED')
            if self['process'].poll() is not None:
                raise NamespaceIdentityError('NAMESPACE_HOLDER_EXITED')
            pid = self['pid']
            if start_time(pid) != self['start_time']:
                raise NamespaceIdentityError('NAMESPACE_PID_REUSED')
            cur = os.stat(f'/proc/{pid}/ns/net')
            held = os.fstat(self._fd)
            if cur.st_ino != self['inode']:
                raise NamespaceIdentityError('NAMESPACE_INODE_CHANGED')
            if (held.st_dev, held.st_ino) != (cur.st_dev, cur.st_ino):
                raise NamespaceIdentityError('NAMESPACE_FD_CHANGED')
        except (OSError, IndexError) as exc:
            raise NamespaceIdentityError('NAMESPACE_IDENTITY_UNAVAILABLE') from exc

    def target(self):
        self.validate()
        return namespace_target(self._fd)

    def command(self, argv):
        self.validate()
        return ['nsenter', f'--net=/proc/self/fd/{self._fd}', *argv], (self._fd,)

    def run(self, argv, timeout=10, **kwargs):
        command, fds = self.command(argv)
        try:
            return subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                                  pass_fds=fds, check=False, **kwargs)
        except (OSError, subprocess.SubprocessError):
            return None

    def spawn(self, fixture, argv, **kwargs):
        command, fds = self.command(argv)
        return fixture.spawn(command, pass_fds=(*fds, *kwargs.pop('pass_fds', ())), **kwargs)

    def close(self):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            if self._active.get(self['pid']) is self:
                del self._active[self['pid']]
            os.close(fd)


class JsonLineReader:
    """One reader per PIPE: no text buffering, bounded line and stderr memory.

    All reads in a stage use the same absolute monotonic deadline. In particular,
    readiness is not a promise of a complete line and stream closure is not one
    either. Do not mix this reader with buffered reads or communicate() on its fds.
    """

    def __init__(self, stdout, stderr=None, *, limit=256 * 1024):
        self.stdout = stdout
        self.stderr = stderr
        self.limit = limit
        self.buffer = bytearray()
        self.errors = bytearray()
        self.eof = False
        for stream in (stdout, stderr):
            if stream is not None:
                os.set_blocking(stream.fileno(), False)

    def _drain_stderr(self):
        try:
            data = os.read(self.stderr.fileno(), 4096)
        except BlockingIOError:
            return True
        self.errors.extend(data)
        del self.errors[:-4096]
        return bool(data)

    def stderr_tail(self):
        if self.stderr is not None and not self.stderr.closed:
            # A few opportunistic nonblocking reads, even if the child is still alive.
            for _ in range(4):
                if not self._drain_stderr():
                    break
        lines = self.errors.decode(errors='replace').strip().splitlines()
        return lines[-1] if lines else 'no stderr'

    def read_line(self, deadline):
        with selectors.DefaultSelector() as selector:
            if not self.eof:
                selector.register(self.stdout, selectors.EVENT_READ, 'stdout')
            if self.stderr is not None and not self.stderr.closed:
                selector.register(self.stderr, selectors.EVENT_READ, 'stderr')
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('pipe line deadline exceeded')
                newline = self.buffer.find(b'\n')
                if newline >= 0:
                    line = bytes(self.buffer[:newline])
                    del self.buffer[:newline + 1]
                    return line.decode()
                if len(self.buffer) > self.limit:
                    raise ValueError('pipe line exceeds limit')
                if self.eof:
                    raise EOFError('incomplete pipe line at EOF' if self.buffer else 'pipe reached EOF')
                for key, _ in selector.select(remaining):
                    if key.data == 'stderr':
                        if not self._drain_stderr():
                            selector.unregister(key.fileobj)
                        continue
                    try:
                        data = os.read(key.fd, min(65536, self.limit + 1 - len(self.buffer)))
                    except BlockingIOError:
                        continue
                    if data:
                        self.buffer.extend(data)
                    else:
                        self.eof = True
                        selector.unregister(key.fileobj)

    def read(self, deadline):
        line = self.read_line(deadline)
        try:
            value = json.loads(line)
        except RecursionError as exc:
            raise ValueError('JSON object too deeply nested') from exc
        if not isinstance(value, dict):
            raise ValueError('expected a JSON object')
        return value


class OwnedProcess:
    """Lifecycle helpers without hiding the Popen interface used by fixtures."""

    def __init__(self, process):
        self.stdout = process.stdout
        self.stderr = process.stderr
        self._reader = None

    @classmethod
    def for_process(cls, process):
        if not hasattr(process, '_owned_runtime'):
            process._owned_runtime = cls(process)
        return process._owned_runtime

    def reader(self):
        if self._reader is None:
            self._reader = JsonLineReader(self.stdout, self.stderr)
        return self._reader

    def stderr_tail(self):
        if self.stderr is None or self.stderr.closed:
            return 'no stderr'
        if self._reader is not None:
            return self._reader.stderr_tail()
        os.set_blocking(self.stderr.fileno(), False)
        try:
            data = os.read(self.stderr.fileno(), 4096)
        except BlockingIOError:
            data = b''
        lines = data.decode(errors='replace').strip().splitlines()
        return lines[-1] if lines else 'no stderr'

    @staticmethod
    def close_pipes(process, names=('stdin', 'stdout', 'stderr')):
        for name in names:
            stream = getattr(process, name, None)
            if stream is not None and not stream.closed:
                if name == 'stdin':
                    # Closing a buffered writer can flush; never wait for a full input pipe.
                    try:
                        os.set_blocking(stream.fileno(), False)
                    except OSError:
                        pass
                try:
                    stream.close()
                except OSError:
                    pass

    @staticmethod
    def wait(process, timeout):
        try:
            process.wait(timeout=max(0, timeout))
            return True
        except subprocess.TimeoutExpired:
            return False

    @staticmethod
    def signal(process, method):
        if process.poll() is None:
            try:
                getattr(process, method)()
            except ProcessLookupError:
                pass

    @classmethod
    def stop(cls, process, terminate_timeout=1, kill_timeout=3):
        if process.poll() is not None:
            return True
        cls.signal(process, 'terminate')
        if cls.wait(process, terminate_timeout):
            return True
        cls.signal(process, 'kill')
        return cls.wait(process, kill_timeout)

    @classmethod
    def reap_all(cls, processes, graceful_timeout, terminate_timeout, kill_timeout=1,
                 *, after_reap=None):
        """Close stdin, then give the whole group a bounded wait at each stage."""
        try:
            for process in processes:
                cls.close_pipes(process, ('stdin',))
            for action, timeout in ((None, graceful_timeout), ('terminate', terminate_timeout),
                                    ('kill', kill_timeout)):
                live = [p for p in processes if p.poll() is None]
                if action:
                    for process in live:
                        cls.signal(process, action)
                deadline = time.monotonic() + timeout
                for process in live:
                    cls.wait(process, deadline - time.monotonic())
            reaped = all(p.poll() is not None for p in processes)
            if reaped and after_reap is not None:
                after_reap()
            return reaped
        finally:
            for process in processes:
                cls.close_pipes(process)
