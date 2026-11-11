#!/usr/bin/env python3
"""Namespace init for the B-10 lifecycle cases, the interface flip and the rx budget cases.

The fixture setup script ends with `exec python3 lifecycle.py`, so this file runs as PID 1 inside
the same private user/net/mount/pid namespace and keeps everything the setup already installed: the
nftables table, the loopback aliases, the sealed payload descriptor and the ruleset dump target.

It exists for one reason. Namespace init has no handler for SIGTERM, so the kernel's default
disposition for it is "terminate"; when it terminates the kernel also kills every other process in
that PID namespace. A graceful SDK join inside the payload would then never be observed, and the
stop would look like an OS kill. A caught handler would not help either if it were `SIG_IGN`,
because an ignored disposition survives `exec`. So this process installs a real handler that only
stores one flag, waits for the child it created, and exits after the child is reaped. It only ever
signals that one child, only while the child is unreaped, and only in the case that asks for it.

For the interface flip it also drives the four fixed controller steps, because this is the only
process that still holds the namespace's capabilities: the payload asks for one step over a pipe,
this process runs that exact argv, reads the link and address list back, and only then acknowledges.
Nothing here selects an interface, an address or a command from the environment.

For each rx budget case it drives one bounded controller phase: the payload publishes the one UDP
control port it really bound on its arm line, and this process installs the exact two chain-head
rules for that case's fixed source, after reading both chains back. The default-profile case uses
the declared gateway source; the narrow case keeps its non-gateway source. No port, address or
command comes from the environment, and it acts only after its own identity checks.

Usage (all descriptors are inherited, none is opened by this file):

    lifecycle.py --case <test path> --probes <family case> --stop sigterm|cancel|timeout|none \
                 [--flip | --rx | --rx-default] --executable <fd> --size <bytes> --post <fd> --facts <path>

The facts file is the run's evidence; the harness reads it back and never trusts this process's
exit status alone.
"""
import argparse
import fcntl
import json
import os
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import time

# memfd seals the launcher already applied; re-checked here instead of trusted.
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
# The fixture ports each payload binds, in the order they are witnessed. The three B-10 cases keep
# exactly the two ports they always probed, the flip case witnesses the two mesh tuples it used, and
# the rx case adds its own dynamic control port from the arm line.
PROBES_BY_CASE = {
    'dht-sigterm': ('11.0.0.1:6883', '11.0.0.1:47817'),
    'dht-cancel': ('11.0.0.1:6883', '11.0.0.1:47817'),
    'dht-timeout': ('11.0.0.1:6883', '11.0.0.1:47817'),
    'peer-flip': ('11.0.0.1:47817', '11.0.0.2:47819'),
    # The rx case probes the attacker tuple and the mesh tuple it always uses; the control port is
    # dynamic and is added from this run's own arm line.
    'upnp-rx-budget': ('11.0.0.2:1900', '11.0.0.1:47817'),
    'upnp-default-rx-budget': ('11.0.0.3:1900', '11.0.0.1:47817'),
}
# The payload arms a few hundred milliseconds after it starts; this bound only catches a hang.
ARM_WAIT = 15.0
# The rx case's arm line names one port, so anything longer than that is refused, not buffered.
ARM_LINE_LIMIT = 32
# The one fixture port an arm line may not name: the mesh socket it would shadow.
MESH_PORT = 47_817
# `none` is not a stop: it is the absence of one, and only the flip and rx cases may ask for it.
STOPS = ('sigterm', 'cancel', 'timeout', 'none')
# The one controller program of the flip case, as four fixed argument vectors. No environment value
# or caller-supplied argument can select a device, an address or a command here.
FLIP_STEPS = (('ip', 'link', 'set', 'dev', 'lo', 'down'),
              ('ip', 'link', 'set', 'dev', 'lo', 'up'),
              ('ip', 'addr', 'del', '11.0.0.2/32', 'dev', 'lo'),
              ('ip', 'addr', 'add', '11.0.0.2/32', 'dev', 'lo'))
# One read-back per step, taken from the kernel after the step ran.
FLIP_LINK = ('ip', '-o', 'link', 'show', 'dev', 'lo')
FLIP_ADDR = ('ip', '-o', 'addr', 'show', 'dev', 'lo')
FLIP_PHASE_TIMEOUT = 6.0
# One budget for the whole rx controller phase: both inserts and both read-backs.
RX_PHASE_TIMEOUT = 6.0
# The two chains the exact tuple rule is inserted into, and the fixed words around the port.
RX_CHAINS = ('output', 'input')
RULE_COUNTERS = re.compile(r'counter packets \d+ bytes \d+')
READBACK_LIMIT = 4096
CAP_KEYS = ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')
# The one accepted combination per supervised payload: exact Rust selector -> (probe family, stop,
# controller). A wrong pairing is refused before anything acts on the namespace, and nothing here is
# derived from the caller or the environment.
SUPERVISED = {
    'connectivity::join_tests::native_isolated_dht_tests::owned_native_isolated_dht_sigterm':
        ('dht-sigterm', 'sigterm', 'none'),
    'connectivity::join_tests::native_isolated_dht_tests::owned_native_isolated_dht_cancel':
        ('dht-cancel', 'cancel', 'none'),
    'connectivity::join_tests::native_isolated_dht_tests::owned_native_isolated_dht_timeout':
        ('dht-timeout', 'timeout', 'none'),
    'connectivity::join_tests::native_peer_tests::owned_native_peer_interface_flip':
        ('peer-flip', 'none', 'flip'),
    'connectivity::join_tests::native_mapping_tests::owned_native_upnp_rx_budget':
        ('upnp-rx-budget', 'none', 'rx'),
    'connectivity::join_tests::native_mapping_tests::owned_native_upnp_default_rx_budget':
        ('upnp-default-rx-budget', 'none', 'rx-default'),
}
# The sealed descriptor is executed exactly as the fixture launcher always executed it.
PAYLOAD = ('import os,sys; os.execve(int(sys.argv[1]), ["native-mapping", "--ignored", '
           '"--exact", sys.argv[2], "--nocapture", "--test-threads=1", "--format=terse"], os.environ)')

TERM_SEEN = False


def require(value, message):
    if not value:
        raise RuntimeError(message)


def note_term(*_):
    """Async-signal-safe: one flag store, no allocation and no log."""
    global TERM_SEEN
    TERM_SEEN = True


def executable(fd, expected_size):
    """The inherited sealed payload: a regular file of ours, still fully sealed, and exactly the
    size the harness measured on this same descriptor.

    `expected_size` is that measurement, never a limit the caller may widen: a fixed cap either
    turns red on a larger fixture binary (the 003 failure) or accepts any sealed file.
    """
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & stat.S_IXUSR, 'payload descriptor identity')
    require(expected_size > 0 and info.st_size == expected_size, 'payload descriptor size')
    require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & SEALS == SEALS, 'payload descriptor not sealed')
    return fd


def dump_target(fd):
    """The ruleset dump file the harness already reads; this process only appends to it."""
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid(), 'dump target identity')
    return fd


def dump_ruleset(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), 'wb') as output:
        subprocess.run(['nft', 'list', 'ruleset'], stdout=output, check=True)
        output.flush()
        os.fsync(output.fileno())


def armed(read_fd, seconds):
    """Wait for the payload's single `armed` line; True only for the exact bytes."""
    deadline = time.monotonic() + seconds
    data = b''
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        if not select.select([read_fd], [], [], left)[0]:
            return False
        chunk = os.read(read_fd, 64)
        if not chunk:
            # EOF without the line is a refusal, never an arm.
            return False
        data += chunk
        if data == b'armed\n':
            return True
        if not b'armed\n'.startswith(data):
            return False


def parse_armed(line):
    """The control port of one exact `armed <port>` line, or None.

    The arm line is the only fact the payload may tell this process about its network, so it is
    parsed as strictly as a protocol field: the literal prefix, ASCII digits with no sign and no
    leading zero, the whole port range, and the one fixture port it may not name. Nothing here
    guesses, trims or coerces a value out of a line that does not match exactly.
    """
    if not isinstance(line, bytes) or not line.endswith(b'\n'):
        return None
    body = line[:-1]
    if not body.startswith(b'armed '):
        return None
    digits = body[len(b'armed '):]
    if not digits or len(digits) > 5 or not digits.isdigit():
        return None
    if len(digits) > 1 and digits.startswith(b'0'):
        return None
    port = int(digits)
    return port if 1 <= port <= 65_535 and port != MESH_PORT else None


def armed_port_line(read_fd, seconds, read=os.read, ready=select.select, clock=time.monotonic):
    """One whole `armed <port>` line inside the arm window, or None.

    Every read waits on what is left of the same window, so a half line with the write end still
    open ends on the deadline instead of blocking. EOF, a line over the cap and an expiring window
    are all refusals: the caller then runs no command and acknowledges nothing.
    """
    deadline = clock() + seconds
    data = b''
    while not data.endswith(b'\n'):
        left = deadline - clock()
        if left <= 0:
            return None
        if not ready([read_fd], [], [], left)[0]:
            return None
        chunk = read(read_fd, 64)
        if not chunk:
            return None
        data += chunk
        if len(data) > ARM_LINE_LIMIT:
            return None
    return data


def rx_rule(port, source=2):
    """One validated control port and one of the two case-bound source addresses."""
    require(type(source) is int and source in (2, 3), 'rx source')
    return (f'ip saddr 11.0.0.{source} udp sport 1900 udp dport {port} ip daddr 11.0.0.1 '
            'counter accept')


def rx_insert(chain, port, source=2):
    """The exact argv of one insert. `insert` lands at the chain head and never appends."""
    require(chain in RX_CHAINS, 'rx chain')
    require(type(source) is int and source in (2, 3), 'rx source')
    return ('nft', 'insert', 'rule', 'inet', 'meshfixture', chain,
            'ip', 'saddr', f'11.0.0.{source}', 'udp', 'sport', '1900', 'udp', 'dport', str(port),
            'ip', 'daddr', '11.0.0.1', 'counter', 'accept')


def rx_readback(chain):
    """The exact argv of the one read-back of a chain."""
    require(chain in RX_CHAINS, 'rx chain')
    return ('nft', 'list', 'chain', 'inet', 'meshfixture', chain)


def chain_rules(text):
    """The rule lines of one `nft list chain` dump, in kernel order, counters normalised."""
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line in ('{', '}') or line.startswith(('table ', 'chain ', 'type ')):
            continue
        rules.append(RULE_COUNTERS.sub('counter', line))
    return rules


def rx_head_ok(text, port, source=2):
    """Whether the first rule of the dumped chain is exactly the inserted tuple rule."""
    rules = chain_rules(text)
    return bool(rules) and rules[0] == rx_rule(port, source)


def rx_run(argv, deadline, run, clock):
    """One command inside the shared phase; its own timeout keeps a hung `nft` inside it."""
    left = deadline - clock()
    if left <= 0:
        raise subprocess.TimeoutExpired(list(argv), RX_PHASE_TIMEOUT)
    return run(list(argv), capture_output=True, timeout=left)


def rx(ack_write, state, run=subprocess.run, write=os.write, clock=time.monotonic, source=2):
    """Run the one bounded controller phase and acknowledge only a fully proven success.

    At most two fixed inserts and their two read-backs run, all inside one 6 s phase; each
    command's own timeout is what is left of that phase. A non-zero status, a read-back whose
    first rule is not the exact tuple at the chain head, or an expiring phase stops the sequence
    where it is. The `1 0` line is written once, and only after both chains were read back.
    """
    require(type(source) is int and source in (2, 3), 'rx source')
    port = state['port']
    deadline = clock() + RX_PHASE_TIMEOUT
    for chain in RX_CHAINS:
        step = {'chain': chain, 'argv': list(rx_insert(chain, port, source)), 'returncode': None,
                'stdout': None, 'stderr': None, 'readback_argv': list(rx_readback(chain)),
                'readback_returncode': None, 'readback': None, 'head': False}
        state['commands'].append(step)
        try:
            inserted = rx_run(step['argv'], deadline, run, clock)
        except subprocess.TimeoutExpired:
            state['protocol'] = 'timeout'
            state['timed_out'] = True
            return
        step['returncode'] = inserted.returncode
        step['stdout'] = inserted.stdout[:READBACK_LIMIT].decode('utf-8', 'replace')
        step['stderr'] = inserted.stderr[:READBACK_LIMIT].decode('utf-8', 'replace')
        if inserted.returncode != 0:
            # A failed insert is never followed by a read-back or by the other chain.
            state['protocol'] = 'command'
            return
        try:
            listed = rx_run(step['readback_argv'], deadline, run, clock)
        except subprocess.TimeoutExpired:
            state['protocol'] = 'timeout'
            state['timed_out'] = True
            return
        step['readback_returncode'] = listed.returncode
        step['readback'] = listed.stdout[:READBACK_LIMIT].decode('utf-8', 'replace')
        if listed.returncode != 0:
            state['protocol'] = 'command'
            return
        if not rx_head_ok(step['readback'], port, source):
            # A rule appended behind the default drop looks installed and still drops the packet.
            state['protocol'] = 'head'
            return
        step['head'] = True
    if clock() >= deadline:
        state['protocol'] = 'timeout'
        state['timed_out'] = True
        return
    write(ack_write, b'1 0\n')
    state['ack'] = '1 0\n'
    state['protocol'] = 'complete'


def group_membership(getpgid, pid, own):
    """Whether the child really shares the supervised group: True, False, or None when unproven.

    A child that already exited cannot answer for its group, and a vanished pid may be reused, so
    the missing answer is `None` and never a guessed `True`.
    """
    try:
        return getpgid(pid) == own
    except OSError:
        return None


def signal_owner(child, is_armed, stop, send=os.kill):
    """SIGTERM the child this supervisor created, once, and only while it is unreaped.

    An unarmed child may not be stopped (the lookup is not proven in flight), a different stop mode
    may not be signalled (the API and deadline cases own their own trigger), a reaped child is
    never signalled at all, and neither is a pid that could be namespace init or a stranger.
    """
    if not is_armed or stop != 'sigterm' or child.pid <= 1 or child.returncode is not None:
        return False
    send(child.pid, signal.SIGTERM)
    return True


def probe(case, extra=()):
    """Bind each fixture port once the child is gone; one boolean per address, never a retry."""
    require(case in PROBES_BY_CASE, 'probe case')
    released = {}
    for address in (*PROBES_BY_CASE[case], *extra):
        host, port = address.rsplit(':', 1)
        handle = None
        try:
            handle = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            handle.bind((host, int(port)))
            released[address] = True
        except OSError:
            released[address] = False
        finally:
            if handle is not None:
                handle.close()
    return released


def capabilities():
    """This process's own five capability sets and NoNewPrivs, read from its own status."""
    with open('/proc/thread-self/status', encoding='utf-8') as handle:
        status = handle.read()
    caps = {}
    for key in CAP_KEYS:
        line = next((line for line in status.splitlines() if line.startswith(key + ':')), None)
        require(line is not None, 'supervisor capabilities')
        caps[key] = line.split(':', 1)[1].strip()
    values = [line for line in status.splitlines() if line.startswith('NoNewPrivs:')]
    require(len(values) == 1, 'supervisor no_new_privs')
    return caps, values[0].split(':', 1)[1].strip()


def only_loopback():
    """Whether this namespace exposes exactly one interface named `lo`, as the fixture installed."""
    try:
        names = socket.if_nameindex()
    except OSError:
        return False
    return len(names) == 1 and names[0][1] == 'lo'


def identity():
    """Kernel facts of this namespace init, read and accepted before any controller action.

    The own anchors must differ from the host anchors the launcher measured, this process must be
    PID 1, and the only interface must be `lo`; otherwise nothing acts on the namespace at all.
    """
    require(os.getpid() == 1, 'not the namespace init')
    own_user = os.stat('/proc/thread-self/ns/user').st_ino
    own_net = os.stat('/proc/thread-self/ns/net').st_ino
    try:
        host_user = int(os.environ.get('BEE_NATIVE_HOST_USERNS') or 0)
        host_net = int(os.environ.get('BEE_NATIVE_HOST_NETNS') or 0)
    except ValueError:
        raise RuntimeError('supervisor host anchors') from None
    caps, no_new_privs = capabilities()
    require(host_user > 0 and host_net > 0 and own_user not in (0, host_user)
            and own_net not in (0, host_net), 'supervisor not in its own namespaces')
    require(only_loopback(), 'supervisor sees more than loopback')
    return {'pid': 1, 'own_user': own_user, 'own_net': own_net, 'host_user': host_user,
            'host_net': host_net, 'caps': caps, 'no_new_privs': no_new_privs, 'only_lo': True}


def flip_line(request_read, state, deadline, read, ready, clock):
    """One request line inside the shared phase budget, or `None` after recording why it stopped.

    Every read waits on its own remaining budget, so a half line with the write end still open can
    never block past the phase deadline.
    """
    line = b''
    while not line.endswith(b'\n') and len(line) <= 16:
        left = deadline - clock()
        if left <= 0 or not ready([request_read], [], [], left)[0]:
            state['protocol'] = 'timeout'
            state['timed_out'] = True
            return None
        chunk = read(request_read, 16)
        if not chunk:
            state['protocol'] = 'eof'
            state['eof'] = True
            return None
        line += chunk
    return line


def flip_run(argv, deadline, run, clock):
    """One command inside the shared budget; its own timeout keeps a hung `ip` inside the phase."""
    left = deadline - clock()
    if left <= 0:
        raise subprocess.TimeoutExpired(list(argv), FLIP_PHASE_TIMEOUT)
    return run(list(argv), capture_output=True, timeout=left)


def flip(request_read, ack_write, record, read=os.read, ready=select.select, run=subprocess.run,
         write=os.write, clock=time.monotonic):
    """Drive the four fixed controller steps the payload asks for, one round trip at a time.

    One 6 s phase budget covers the whole round trip: the request line, the action and both
    read-backs. The acknowledgement `n 0` is written only when all three succeeded; any timeout,
    EOF, half line, wrong step or non-zero status stops the sequence where it is, records what did
    run and returns before any later command or query. Nothing is retried, no step is replaced, and
    the two restore steps are part of the program the payload asked for, never a rollback of a
    failure.
    """
    state = record.setdefault('flip', {'steps': [], 'completed': 0, 'protocol': 'incomplete',
                                       'timed_out': False, 'eof': False})
    for number, argv in enumerate(FLIP_STEPS, start=1):
        deadline = clock() + FLIP_PHASE_TIMEOUT
        line = flip_line(request_read, state, deadline, read, ready, clock)
        if line is None:
            return
        if line != f'{number}\n'.encode():
            state['protocol'] = 'protocol'
            return
        step = {'step': number, 'argv': list(argv), 'returncode': None,
                'stdout': None, 'stderr': None, 'readback_returncode': [None, None],
                'link': None, 'addr': None}
        state['steps'].append(step)
        try:
            completed = flip_run(argv, deadline, run, clock)
        except subprocess.TimeoutExpired:
            state['protocol'] = 'timeout'
            state['timed_out'] = True
            return
        step['returncode'] = completed.returncode
        step['stdout'] = completed.stdout[:READBACK_LIMIT].decode('utf-8', 'replace')
        step['stderr'] = completed.stderr[:READBACK_LIMIT].decode('utf-8', 'replace')
        if completed.returncode != 0:
            # A failed action is never followed by a query: this first red stands on its own.
            state['protocol'] = 'command'
            return
        for index, (label, query) in enumerate((('link', FLIP_LINK), ('addr', FLIP_ADDR))):
            try:
                done = flip_run(query, deadline, run, clock)
            except subprocess.TimeoutExpired:
                state['protocol'] = 'timeout'
                state['timed_out'] = True
                return
            step['readback_returncode'][index] = done.returncode
            step[label] = done.stdout[:READBACK_LIMIT].decode('utf-8', 'replace')
            if done.returncode != 0:
                # A failed read-back is not acknowledged and stops the sequence here.
                state['protocol'] = 'command'
                return
        write(ack_write, f'{number} 0\n'.encode())
        state['completed'] = number
    state['protocol'] = 'complete'


def write_facts(path, record):
    """Create the facts file once, 0600 by umask 077 and O_EXCL, never chmod'ed afterwards."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as output:
        json.dump(record, output, indent=2)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())


def supervise(case, stop, executable_fd, post_fd, facts_path, artifact_size, probe_case,
              controller='none'):
    require(os.getpid() == 1, 'not the namespace init')
    # One fixed table binds the selector to its probe family, its stop and the one controller it may
    # drive; a wrong combination is refused here, before anything acts on the namespace.
    require(SUPERVISED.get(case) == (probe_case, stop, controller),
            'supervised case combination')
    # Nothing acts on this namespace before these kernel facts are read and accepted.
    identity_facts = identity()
    executable(executable_fd, artifact_size)
    dump_target(post_fd)
    signal.signal(signal.SIGTERM, note_term)
    record = {'supervisor': 'lifecycle', 'pid': os.getpid(), 'stop': stop,
              'identity': identity_facts,
              'armed': False, 'term_seen': False, 'signal_sent': False, 'child_exit': None,
              'child_pgid_shared': False, 'probes': {}}
    read_fd = write_fd = request_read = request_write = ack_read = ack_write = None
    child = None
    try:
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        pass_fds = (executable_fd, write_fd)
        if controller == 'flip':
            # payload -> supervisor requests, supervisor -> payload acknowledgements.
            request_read, request_write = os.pipe2(os.O_CLOEXEC)
            pass_fds += (request_write,)
        if controller != 'none':
            # The acknowledgement pipe exists only for a case that owns a controller, and the rx
            # case reads it under its own name.
            ack_read, ack_write = os.pipe2(os.O_CLOEXEC)
            pass_fds += (ack_read,)
        env = {**os.environ, 'BEE_NATIVE_LIFECYCLE_ARMED_FD': str(write_fd),
               'BEE_NATIVE_FLIP_REQ_FD': str(request_write) if controller == 'flip' else '',
               'BEE_NATIVE_FLIP_ACK_FD': str(ack_read) if controller == 'flip' else ''}
        if controller in ('rx', 'rx-default'):
            # Both fixed RX cases share the acknowledgement protocol, never a source env knob.
            env['BEE_NATIVE_RX_ACK_FD'] = str(ack_read)
        child = subprocess.Popen(
            ['setpriv', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
             '--no-new-privs', 'python3', '-c', PAYLOAD, str(executable_fd), case],
            env=env, close_fds=True, pass_fds=pass_fds)
        # The child owns its ends now; keeping copies would hide EOF from either side.
        for fd in (request_write, ack_read):
            if fd is not None:
                os.close(fd)
        request_write = ack_read = None
        # The payload has to stay in the supervised group, or a group stop would miss it.
        record['child_pgid_shared'] = group_membership(os.getpgid, child.pid, os.getpgid(0))
        if record['child_pgid_shared'] is None:
            # Already gone: reap the real status, and never signal a pid whose group is unproven.
            record['child_exit'] = child.poll()
        require(record['child_pgid_shared'] is True, 'payload group not supervised')
        os.close(write_fd)
        write_fd = None
        rx_port = None
        if controller in ('rx', 'rx-default'):
            # The arm line is the one place a port may come from, and only in its exact shape.
            rx_port = parse_armed(armed_port_line(read_fd, ARM_WAIT))
            record['armed'] = rx_port is not None
        else:
            record['armed'] = armed(read_fd, ARM_WAIT)
        os.close(read_fd)
        read_fd = None
        record['signal_sent'] = signal_owner(child, record['armed'], stop)
        if controller == 'flip':
            if record['armed']:
                flip(request_read, ack_write, record)
            # Whether the sequence completed or stopped, the payload must not wait for an answer that
            # will never come: closing the acknowledgement end turns its next read into an EOF.
            os.close(ack_write)
            ack_write = None
        elif controller in ('rx', 'rx-default'):
            record['rx'] = {'port': rx_port, 'commands': [],
                            'protocol': 'unarmed' if rx_port is None else 'incomplete',
                            'timed_out': False, 'eof': False, 'ack': None}
            if rx_port is not None:
                # The exact selector/probes/stop/controller table above owns this choice.
                rx(ack_write, record['rx'], source=3 if controller == 'rx-default' else 2)
            # A refusal must reach the payload as EOF, never as a wait for an answer.
            os.close(ack_write)
            ack_write = None
        # Waiting for the child is the whole point: nothing here may exit first.
        child.wait()
        record['child_exit'] = child.returncode
        record['term_seen'] = TERM_SEEN
        # The post-run witness belongs only to a run that may claim something: a stopped flip
        # sequence or a failed payload keeps its partial facts and gets no further queries. The
        # three B-10 cases keep exactly the behaviour they always had.
        stopped = controller == 'flip' and (record.get('flip', {}).get('protocol') != 'complete'
                                            or record['child_exit'] != 0)
        if stopped:
            record['witness'] = 'not_taken'
        else:
            dump_ruleset(post_fd)
            extra = ()
            if controller in ('rx', 'rx-default') and record.get('rx', {}).get('port') is not None:
                extra = (f'11.0.0.1:{record["rx"]["port"]}',)
            record['probes'] = probe(probe_case, extra)
    finally:
        for fd in (read_fd, write_fd, request_read, request_write, ack_read, ack_write):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if child is not None and child.returncode is None and child.pid > 1:
            # Still our unreaped child, so this id cannot have been reused.
            child.kill()
            child.wait()
            record['child_exit'] = child.returncode
        record['term_seen'] = TERM_SEEN
        write_facts(facts_path, record)
    return record


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True)
    parser.add_argument('--probes', required=True)
    parser.add_argument('--stop', required=True, choices=STOPS)
    controllers = parser.add_mutually_exclusive_group()
    controllers.add_argument('--flip', action='store_true')
    controllers.add_argument('--rx', action='store_true')
    controllers.add_argument('--rx-default', action='store_true')
    parser.add_argument('--executable', required=True, type=int)
    parser.add_argument('--size', required=True, type=int)
    parser.add_argument('--post', required=True, type=int)
    parser.add_argument('--facts', required=True)
    args = parser.parse_args()
    controller = ('flip' if args.flip else 'rx' if args.rx
                  else 'rx-default' if args.rx_default else 'none')
    record = supervise(args.case, args.stop, args.executable, args.post, args.facts, args.size,
                       args.probes, controller)
    # A controller sequence that stopped early is never reported as success, whatever the child's
    # status; the three B-10 cases own no controller and keep exactly their old rule.
    stopped = ((args.flip and (record.get('flip') or {}).get('protocol') != 'complete')
               or ((args.rx or args.rx_default)
                   and (record.get('rx') or {}).get('protocol') != 'complete'))
    return 0 if record['child_exit'] == 0 and not stopped else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except RuntimeError as error:
        # Every require() message here is a fixed literal, so the value is safe to print and is
        # what makes a red locatable. Other exception types stay type-only to avoid dumping bodies.
        print(f'lifecycle supervisor failed closed: RuntimeError: {error}', file=sys.stderr)
        sys.exit(125)
    except Exception as error:
        print(f'lifecycle supervisor failed closed: {type(error).__name__}', file=sys.stderr)
        sys.exit(125)
