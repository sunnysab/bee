#!/usr/bin/env python3
'''Run the kernel-only device-clear matrix in a new owned user/net namespace.'''
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import secrets
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
RAW = 1 << 13
SETPCAP = 1 << 8
NS_GET_USERNS = 0xb701
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                       ctypes.c_ulong, ctypes.c_ulong]
LIBC.setsockopt.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int,
                            ctypes.c_void_p, ctypes.c_uint]


class Header(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]


class Cap(ctypes.Structure):
    _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32),
                ('inheritable', ctypes.c_uint32)]


LIBC.capget.argtypes = [ctypes.POINTER(Header), ctypes.POINTER(Cap)]
LIBC.capset.argtypes = LIBC.capget.argtypes


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def prctl(option, arg=0, arg2=0):
    require(LIBC.prctl(option, arg, arg2, 0, 0) == 0, 'PRCTL_FAILED')


def capget():
    header, values = Header(0x20080522, 0), (Cap * 2)()
    require(LIBC.capget(ctypes.byref(header), values) == 0, 'CAPGET_FAILED')
    return {key: getattr(values[0], key) | getattr(values[1], key) << 32
            for key in ['effective', 'permitted', 'inheritable']}


def narrow(mask):
    # Drop bounding bits while namespace-local SETPCAP is still effective.
    last = int(Path('/proc/sys/kernel/cap_last_cap').read_text())
    require(13 <= last < 64, 'CAP_RANGE_UNKNOWN')
    for bit in range(last + 1):
        if not mask & (1 << bit):
            prctl(24, bit)  # PR_CAPBSET_DROP
    prctl(47, 4)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
    values = (Cap * 2)(Cap(mask & 0xffffffff, mask & 0xffffffff, 0),
                       Cap(mask >> 32, mask >> 32, 0))
    header = Header(0x20080522, 0)
    require(LIBC.capset(ctypes.byref(header), values) == 0, 'CAPSET_FAILED')
    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    require(capget() == {'effective': mask, 'permitted': mask, 'inheritable': 0},
            'CAPSET_READBACK')


def status():
    wanted = {'Uid', 'Gid', 'CapEff', 'CapPrm', 'CapInh', 'CapBnd', 'CapAmb',
              'NoNewPrivs', 'Seccomp'}
    return {key: value.strip() for key, value in
            (line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
             if ':' in line) if key in wanted}


def namespaces():
    return {name: os.readlink('/proc/self/ns/' + name) for name in ['user', 'net']}


def isolated(args):
    current = namespaces()
    require(current['user'] != args.host_user and current['net'] != args.host_net,
            'HOST_NAMESPACE_REFUSED')
    uid_map = Path('/proc/self/uid_map').read_text().split()
    require(uid_map == ['0', str(args.host_uid), '1'], 'UID_MAP_MISMATCH')
    netfd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    try:
        owner = fcntl.ioctl(netfd, NS_GET_USERNS)
        try:
            actual = os.fstat(owner)
            expected = os.stat('/proc/self/ns/user')
            require((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino),
                    'NETNS_OWNER_MISMATCH')
        finally:
            os.close(owner)
    finally:
        os.close(netfd)
    return {'namespaces': current, 'netns_owner_is_current_userns': True,
            'uid_map': uid_map, 'gid_map': Path('/proc/self/gid_map').read_text().split()}


def limits(seconds):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    signal.alarm(seconds)


def common_args(args):
    return ['--host-user', args.host_user, '--host-net', args.host_net,
            '--host-uid', str(args.host_uid), '--nonce', args.nonce,
            '--source-sha256', args.source_sha256]


def check_source(args):
    require(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == args.source_sha256,
            'SOURCE_CHANGED')
    require(len(args.nonce) == 32 and all(c in '0123456789abcdef' for c in args.nonce),
            'RUN_NONCE_INVALID')


def run_case(args):
    limits(3)
    check_source(args)
    context = isolated(args)
    mask = RAW if args.case in ['B-02', 'B-04'] else 0
    caps, proc = capget(), status()
    require(caps == {'effective': mask, 'permitted': mask, 'inheritable': 0},
            'POSTEXEC_CAPGET_MISMATCH')
    require(all(int(proc[key], 16) == value for key, value in
                [('CapEff', mask), ('CapPrm', mask), ('CapBnd', mask),
                 ('CapInh', 0), ('CapAmb', 0)]) and proc['NoNewPrivs'] == '1',
            'POSTEXEC_CAP_STATUS_MISMATCH')
    # Only now may the fixture create its sole fresh, unbound UDP socket.
    family = socket.AF_INET6 if args.case in ['B-03', 'B-04'] else socket.AF_INET
    require(socket.if_nameindex() == [(1, 'lo')], 'NETNS_INTERFACES_NOT_ONLY_LO')
    with socket.socket(family, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as udp:
        require(udp.getsockname()[1] == 0, 'SOCKET_ALREADY_BOUND')
        inode = os.fstat(udp.fileno()).st_ino
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
        before = udp.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
        require(before == b'lo\0' and socket.if_nametoindex('lo') == 1,
                'INITIAL_BIND_READBACK')
        # errno is reset only to make successful-call diagnostics unambiguous.
        ctypes.set_errno(0)
        rc = LIBC.setsockopt(udp.fileno(), socket.SOL_SOCKET,
                             socket.SO_BINDTODEVICE, None, 0)
        saved_errno = ctypes.get_errno()  # First operation after the actual libc call.
        after = udp.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)
        expected = (0, 0, b'') if mask else (-1, errno.EPERM, b'lo\0')
        if (rc, saved_errno, after) != expected:
            emit({'case_id': args.case, 'status': 'FAIL', 'context': context,
                  'postexec_capget': caps, 'postexec_status': proc,
                  'initial_device_hex': before.hex(), 'return_code': rc,
                  'errno': saved_errno, 'final_device_hex': after.hex()})
            raise RuntimeError('UNEXPECTED_DEVICE_CLEAR_RESULT')
        require(udp.getsockname()[1] == 0, 'SOCKET_AUTOBIND_UNEXPECTED')
    remaining = []
    for entry in Path('/proc/self/fd').iterdir():
        try:
            if os.readlink(entry) == f'socket:[{inode}]':
                remaining.append(entry.name)
        except FileNotFoundError:
            pass
    require(not remaining, 'SOCKET_INODE_RETAINED')
    emit({'case_id': args.case, 'status': 'PASS', 'pid': os.getpid(),
          'nonce': args.nonce, 'context': context, 'postexec_capget': caps,
          'postexec_status': proc, 'family': 'IPv6' if family == socket.AF_INET6 else 'IPv4',
          'effective_cap_net_raw': bool(mask), 'socket_inode': inode,
          'socket_created_after_namespace_verification': True,
          'initial_device_hex': before.hex(), 'initial_ifindex': 1,
          'clear': {'return_code': rc, 'errno': saved_errno,
                    'errno_name': errno.errorcode.get(saved_errno, 'NONE'),
                    'errno_on_success_meaningful': False},
          'final_device_hex': after.hex(), 'socket_inode_absent': True,
          'udp_bind_connect_send_recv_calls': 0})


def coordinate(args):
    limits(20)
    # No network operation precedes this namespace-local capability reduction.
    narrow(SETPCAP | RAW)
    check_source(args)
    context = isolated(args)
    emit({'event': 'COORDINATOR_READY', 'pid': os.getpid(), 'context': context,
          'capget': capget(), 'status': status(), 'nonce': args.nonce})
    for case in ['B-01', 'B-02', 'B-03', 'B-04']:
        pid = os.fork()
        if pid == 0:
            try:
                signal.alarm(3)
                # Parent was single-threaded. Exec then independently rechecks all masks.
                narrow(RAW if case in ['B-02', 'B-04'] else 0)
                os.execve(sys.executable,
                          [sys.executable, str(Path(__file__).resolve()), '--case', case,
                           *common_args(args)], {'LC_ALL': 'C', 'PYTHONHASHSEED': '0'})
            except Exception as error:
                emit({'status': 'FAIL', 'case_id': case, 'error': str(error)})
                os._exit(1)
        _, wait_status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(wait_status) == 0, 'CASE_PROCESS_FAILED')
        require(not Path(f'/proc/{pid}').exists(), 'CASE_PROCESS_NOT_REAPED')
        emit({'event': 'CASE_REAPED', 'case_id': case, 'pid': pid})


def host_snapshot():
    config = {}
    for key, argv in [('links', ['ip', '-j', 'link', 'show']),
                      ('addresses', ['ip', '-j', 'address', 'show']),
                      ('routes4', ['ip', '-j', '-4', 'route', 'show', 'table', 'all']),
                      ('routes6', ['ip', '-j', '-6', 'route', 'show', 'table', 'all'])]:
        config[key] = json.loads(subprocess.check_output(argv, text=True, timeout=3))
    return {'namespaces': namespaces(), 'status': status(), 'config': config}



def compare_host(before, after, elapsed):
    # DHCP/RA remaining lifetimes tick down without any configuration mutation.
    ticks, differences = [], []
    budget = math.ceil(elapsed) + 2

    def compare(old, new, path=''):
        if type(old) is not type(new):
            differences.append(path)
        elif isinstance(old, dict):
            if old.keys() != new.keys():
                differences.append(path)
                return
            for key in old:
                compare(old[key], new[key], path + '/' + key)
        elif isinstance(old, list):
            if len(old) != len(new):
                differences.append(path)
                return
            for index, (left, right) in enumerate(zip(old, new)):
                compare(left, right, path + '/' + str(index))
        elif old != new:
            key = path.rsplit('/', 1)[-1]
            if (key in {'valid_life_time', 'preferred_life_time', 'expires'}
                    and type(old) is int and 0 <= new < old < 0xffffffff
                    and old - new <= budget):
                ticks.append({'path': path, 'before': old, 'after': new})
            else:
                differences.append(path)

    compare(before, after)
    return {'unchanged': not differences, 'differences': differences,
            'elapsed_seconds': elapsed, 'lifetime_tick_budget_seconds': budget,
            'lifetime_ticks': ticks}



def source_lock():
    relative = str(Path(__file__).resolve().relative_to(ROOT))
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT,
                                     text=True, timeout=3).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', relative],
                                    cwd=ROOT, text=True, timeout=3)
    require(not dirty, 'FIXTURE_NOT_COMMITTED')
    committed = subprocess.check_output(['git', 'show', commit + ':' + relative],
                                        cwd=ROOT, timeout=3)
    digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    require(hashlib.sha256(committed).hexdigest() == digest, 'FIXTURE_COMMIT_MISMATCH')
    blob = subprocess.check_output(['git', 'rev-parse', commit + ':' + relative],
                                   cwd=ROOT, text=True, timeout=3).strip()
    return {'commit': commit, 'path': relative, 'git_blob': blob,
            'sha256': digest, 'worktree_matches_commit': True}


def parent(args):
    require(args.execute, 'EXPLICIT_EXECUTE_REQUIRED')
    out = Path(args.output).resolve()
    require(out.is_relative_to(ROOT) and out.parent.is_dir(), 'OUTPUT_OUTSIDE_REPOSITORY')
    require(not out.exists(), 'OUTPUT_ALREADY_EXISTS')
    require(os.geteuid() != 0 and capget()['effective'] == 0, 'HOST_PRIVILEGE_REFUSED')
    locked_source = source_lock()
    before = host_snapshot()
    digest = locked_source['sha256']
    nonce = secrets.token_hex(16)
    argv = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
            str(Path(__file__).resolve()), '--coordinate',
            '--host-user', before['namespaces']['user'],
            '--host-net', before['namespaces']['net'], '--host-uid', str(os.getuid()),
            '--nonce', nonce, '--source-sha256', digest]
    started = time.time()
    process = subprocess.Popen(argv, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=25)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=3)
    # Success reaps each child; timeout kills the still-owned group before reaping.
    after = host_snapshot()
    rows, parse_errors = [], []
    for index, line in enumerate(stdout.splitlines()):
        try:
            row = json.loads(line)
            require(isinstance(row, dict), 'CASE_RECORD_NOT_OBJECT')
            rows.append(row)
        except (ValueError, RuntimeError):
            parse_errors.append(index)
    cases = [row for row in rows if row.get('case_id') and row.get('status') == 'PASS']
    reaped = [row for row in rows if row.get('event') == 'CASE_REAPED']
    comparison = compare_host(before, after, time.time() - started)
    unchanged = comparison['unchanged']
    cleanup = (not Path(f'/proc/{process.pid}').exists()
               and len(reaped) == 4 and all(not Path(f'/proc/{row["pid"]}').exists() for row in reaped))
    source_unchanged = source_lock() == locked_source
    passed = (source_unchanged and process.returncode == 0 and not timed_out and not parse_errors and unchanged and cleanup
              and [row['case_id'] for row in cases] == ['B-01', 'B-02', 'B-03', 'B-04'])
    blocked = not rows and 'Operation not permitted' in stderr
    result = {'status': 'PASS' if passed else 'BLOCKED' if blocked else 'FAIL',
              'source_commit': locked_source['commit'], 'source_lock': locked_source,
              'source_unchanged': source_unchanged, 'outer_argv': [sys.executable, *sys.argv],
              'cwd': str(Path.cwd()),
              'source_sha256': digest, 'nonce': nonce, 'started_at_unix': started,
              'argv': argv, 'returncode': process.returncode, 'timed_out': timed_out,
              'stdout': stdout, 'stderr': stderr, 'parse_errors': parse_errors, 'cases': cases,
              'host_before': before, 'host_after': after,
              'host_unchanged': unchanged, 'host_comparison': comparison,
              'cleanup_confirmed': cleanup,
              'coordinator_pid': process.pid, 'public_deployment_allowed': False,
              'sdk_executed': False}
    with out.open('x') as stream:
        stream.write(json.dumps(result, indent=2) + '\n')
    emit({key: result[key] for key in ['status', 'returncode', 'host_unchanged',
                                      'cleanup_confirmed', 'source_sha256']})
    return 0 if passed else 2 if blocked else 1


def self_check():
    # Pure checks only: no namespace creation, socket or capability mutation.
    require(ctypes.sizeof(Header) == 8 and ctypes.sizeof(Cap) == 12, 'CAP_ABI_SIZE')
    require(RAW == 8192 and SETPCAP == 256, 'CAP_BITS')
    require(set(capget()) == {'effective', 'permitted', 'inheritable'}, 'CAPGET_SHAPE')
    require(int(status()['CapEff'], 16) == capget()['effective'], 'CAPGET_PROC_MISMATCH')
    require(compare_host({'valid_life_time': 20}, {'valid_life_time': 19}, 1)['unchanged'],
            'LIFETIME_TICK_REJECTED')
    for old, new in [({'valid_life_time': 20}, {'valid_life_time': 21}),
                     ({'valid_life_time': 20}, {'valid_life_time': 10}),
                     ({'local': '192.0.2.1'}, {'local': '192.0.2.2'}),
                     ({'valid_life_time': 0xffffffff}, {'valid_life_time': 0xfffffffe})]:
        require(not compare_host(old, new, 1)['unchanged'], 'CONFIG_MUTATION_NOT_DETECTED')
    emit({'status': 'PASS_SELF_CHECK', 'socket_or_namespace_mutation': False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--output')
    parser.add_argument('--coordinate', action='store_true')
    parser.add_argument('--case', choices=['B-01', 'B-02', 'B-03', 'B-04'])
    parser.add_argument('--host-user')
    parser.add_argument('--host-net')
    parser.add_argument('--host-uid', type=int)
    parser.add_argument('--nonce')
    parser.add_argument('--source-sha256')
    args = parser.parse_args()
    if args.case:
        run_case(args)
    elif args.coordinate:
        coordinate(args)
    elif args.execute:
        require(args.output is not None, 'OUTPUT_REQUIRED')
        return parent(args)
    else:
        self_check()
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        emit({'status': 'FAIL', 'error': str(error), 'pid': os.getpid()})
        sys.exit(1)
