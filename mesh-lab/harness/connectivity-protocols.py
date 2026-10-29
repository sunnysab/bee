#!/usr/bin/env python3
"""Fixed, opt-in owned protocol availability lab; never a router implementation."""
from pathlib import Path
import fcntl
import hashlib
import importlib.util
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('protocol_gateway', HERE / 'connectivity-gateway.py')
gw = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gw
spec.loader.exec_module(gw)
f = gw.fixture_module
PROFILES = ('pcp-only', 'nat-pmp-only', 'upnp-only', 'all-unavailable', 'stock-refusal')
EXPECTED = dict(zip(PROFILES, ('Pcp', 'NatPmp', 'Upnp', None, None)))
# Stock clamps PCP to max_lifetime=180; NAT-PMP echoes the SDK request constant
# MAPPING_REQUESTED_LIFETIME_SECONDS=7200 (vendor/portmapper/src/nat_pmp.rs:24).
# UPnP keeps the original protocol-agnostic 1..180 bound; never widen it to 7200.
LEASE_MAXIMUM = {'Pcp': 180, 'NatPmp': 7200, 'Upnp': 180}
STOCK_SHA256 = '4fd595c52aba98ae08fcc2cce01bd932cd26012830dde0575fb79bc4e98a3c37'
TABLE = 'bee_protocol_case'
ROUNDS = 10
CASE_SECONDS = 100
HOLDER_SECONDS = 120
OUTER_SECONDS = 5800
OBSERVE_SECONDS = 12  # shortcut: finite absence window, revisit when Node exposes attempt outcomes.
CLEANUP_ORDER = ('nodes', 'leases', 'gate', 'daemon', 'holders', 'fds')
HOST_PROBES = (['ip', '-j', 'link', 'show'], ['ip', '-j', 'route', 'show', 'default'],
               ['ip', '-j', '-6', 'route', 'show', 'default'])


def profile(value):
    if value not in PROFILES:
        raise ValueError('UNKNOWN_PROTOCOL_PROFILE')
    return value


def gate_rules(name):
    """No arbitrary selectors/actions: this table lives only in the owned GW netns."""
    profile(name)
    prefix = 'iifname "veth-b" ip saddr { 10.77.0.1, 10.77.0.3 } '
    unicast = prefix + 'ip daddr 10.77.0.2 udp dport 5351 '
    rules = [unicast + 'counter comment "protocol_requests"',
             prefix + 'ip daddr { 10.77.0.2, 239.255.255.250 } udp dport 1900 '
             'counter comment "ssdp_requests"']
    if name in ('pcp-only', 'nat-pmp-only'):
        version = 2 if name == 'pcp-only' else 0
        rules.append(unicast + f'@th,64,8 != {version} counter drop comment "other_version"')
        rules.append(unicast + f'@th,64,8 {version} counter comment "selected_version"')
    elif name in ('upnp-only', 'all-unavailable'):
        rules.append(unicast + 'counter drop comment "pcp_pmp_unavailable"')
    if name in ('pcp-only', 'nat-pmp-only', 'all-unavailable'):
        rules.append(prefix + 'ip daddr { 10.77.0.2, 239.255.255.250 } udp dport 1900 '
                     'counter drop comment "ssdp_unavailable"')
    return ('table inet ' + TABLE + ' {\n chain input { type filter hook input priority -10; '
            'policy accept;\n  ' + ';\n  '.join(rules) + ';\n }\n}\n')


def validate_nft_snapshot(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get('nftables'), list):
        raise ValueError('INVALID_NFT_SNAPSHOT')
    for node in gw.nft_nodes(raw):
        if 'counter' in node:
            counter = node['counter']
            if (not isinstance(counter, dict)
                    or any(not integer(counter.get(key)) for key in ('packets', 'bytes'))):
                raise ValueError('INVALID_NFT_COUNTER')
        if isinstance(node.get('dnat'), dict) and 'port' in node['dnat']:
            if not integer(node['dnat']['port'], 1, 65535):
                raise ValueError('INVALID_NFT_DNAT_PORT')
        match = node.get('match', {})
        if isinstance(match, dict):
            payload = match.get('left', {}).get('payload', {}) if isinstance(match.get('left'), dict) else {}
            if payload.get('field') in ('sport', 'dport') and not integer(match.get('right'), 1, 65535):
                raise ValueError('INVALID_NFT_TRANSPORT_PORT')
    return raw


def gate_counters(raw):
    validate_nft_snapshot(raw)
    counters = {}
    for item in raw['nftables']:
        rule = item.get('rule', {})
        if (rule.get('family'), rule.get('table'), rule.get('chain')) != ('inet', TABLE, 'input'):
            continue
        counters[rule.get('comment')] = sum(node['counter']['packets']
            for node in gw.nft_nodes(rule.get('expr', [])) if isinstance(node.get('counter'), dict))
    return counters


def configuration(name, destination):
    profile(name)
    # All services stay enabled; availability comes only from the private kernel gate.
    gw.write_config(gw.OWNED_CLIENTS[0], True, True, clients=gw.OWNED_CLIENTS,
                    deny_all=name == 'stock-refusal', destination=destination)


def integer(value, minimum=0, maximum=(1 << 64) - 1):
    return type(value) is int and minimum <= value <= maximum


def lease_status(value, protocol):
    """The validated profile identity selects the bound: PCP 1..180, UPnP's known 1..180 kept,
    NAT-PMP 1..7200. A pseudo or absent identity accepts no number, and None stays UNKNOWN."""
    maximum = LEASE_MAXIMUM.get(protocol, 0)
    if value is None:
        return 'UNKNOWN'
    return 'REPORTED' if integer(value, 1, maximum) else 'INVALID'


def fd_targets(holders):
    if (len(holders) != 3 or {item['role'] for item in holders} != {'client', 'router', 'witness'}
            or any(not integer(item.get('fd'), 3) for item in holders)
            or len({item['fd'] for item in holders}) != 3):
        raise ValueError('THREE_HELD_NAMESPACE_FDS_REQUIRED')
    return {item['role']: f'/proc/{os.getpid()}/fd/{item["fd"]}' for item in holders}


def setup_commands(holders):
    """Only the two known moves change: destination is a pinned driver fd, never a PID.

    The shared gateway setup owns the one owned-client default route; this plan adds none
    and is applied before any Node process starts.
    """
    targets = fd_targets(holders)
    moves = {('client', f.IF_B): targets['router'], ('router', 'gw_peer0'): targets['witness']}
    role_names = {'a': 'client', 'b': 'router'}
    commands, seen = [], set()
    for owner, argv in f.build_setup(0) + gw.owned_setup_commands(0):
        role = role_names.get(owner, owner)
        if 'netns' in argv:
            key = (role, argv[3]) if len(argv) == 6 else None
            if key not in moves or argv != ['ip', 'link', 'set', key[1], 'netns', '0']:
                raise ValueError('UNEXPECTED_NAMESPACE_MOVE')
            argv = argv[:-1] + [moves[key]]
            seen.add(key)
        commands.append((role, argv))
    if seen != set(moves):
        raise ValueError('BOTH_PINNED_NAMESPACE_MOVES_REQUIRED')
    defaults = [(role, argv) for role, argv in commands
                if argv[1:4] == ['route', 'add', 'default']]
    if defaults != [('client', ['ip', 'route', 'add', 'default', 'via', '10.77.0.2',
                                'dev', f.IF_A])]:
        raise ValueError('SHARED_SETUP_OWNS_THE_ONLY_CLIENT_DEFAULT_ROUTE')
    return commands


def command_allowed(role, argv, name, holders, input_text=None):
    profile(name)
    plan = setup_commands(holders)
    plan += [('router', ['sysctl', '-qw', 'net.ipv4.ip_forward=1']),
             ('router', ['cat', '/proc/net/udp']),
             ('router', ['nft', '-j', 'list', 'ruleset']),
             ('router', ['nft', 'delete', 'table', 'inet', TABLE]),
             ('client', ['ip', '-j', 'route', 'show']),
             ('witness', ['ip', '-j', 'route', 'show'])]
    if role == 'router' and argv == ['nft', '-f', '-']:
        return input_text in (gw.owned_nft_rules(), gate_rules(name))
    return input_text is None and (role, argv) in plan


def metadata(path):
    data = path.read_bytes()
    stat = path.stat()
    return {'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
            'size': len(data), 'mtime_ns': stat.st_mtime_ns}


def start_time(pid):
    # comm can contain spaces or parentheses; field 22 follows the final ')'.
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]


def process_identity(process):
    result = {'pid': process.pid, 'start_time': start_time(process.pid)}
    result['namespaces'] = {kind: os.readlink(f'/proc/{process.pid}/ns/{kind}')
                            for kind in ('user', 'mnt', 'net')}
    return result


def host_snapshot():
    snapshot = []
    for argv in HOST_PROBES:
        answer = f.run(argv, timeout=2)
        if answer is None or answer.returncode:
            raise RuntimeError('HOST_SNAPSHOT_FAILED')
        snapshot.append(json.loads(answer.stdout))
    return snapshot


def namespace_proof(descriptors):
    if (os.geteuid() != 0 or f.parse_uid_map(Path('/proc/self/uid_map').read_text())
            != [(0, 1000, 1)]):
        raise RuntimeError('EXACT_UID_0_TO_HOST_1000_REQUIRED')
    proof = {}
    for kind, fd in zip(('user', 'mnt', 'net'), descriptors):
        host = os.readlink(f'/proc/self/fd/{fd}')
        current = os.readlink(f'/proc/self/ns/{kind}')
        if not host.startswith(kind + ':[') or host == current:
            raise RuntimeError('DISTINCT_OWNED_USER_MOUNT_NET_REQUIRED')
        proof[kind] = {'host': host, 'owned': current, 'host_fd': fd,
                       'host_inode': os.fstat(fd).st_ino}
        if kind != 'user':
            current_fd = os.open(f'/proc/self/ns/{kind}', os.O_RDONLY)
            owner_fd = None
            try:
                owner_fd = fcntl.ioctl(current_fd, 0xb701)  # NS_GET_USERNS
                if os.fstat(owner_fd).st_ino != os.stat('/proc/self/ns/user').st_ino:
                    raise RuntimeError('NAMESPACE_NOT_OWNED_BY_CURRENT_USERNS')
                proof[kind]['owner_user_inode'] = os.fstat(owner_fd).st_ino
            finally:
                if owner_fd is not None:
                    os.close(owner_fd)
                os.close(current_fd)
    return proof


def own_holder(fixture, parent, record):
    holder = f.start_netns(fixture, parent, HOLDER_SECONDS)
    # Append before opening a descriptor, so partial acquisition is still reaped.
    record['holders'].append(holder)
    holder['role'] = ('client', 'router', 'witness')[len(record['holders']) - 1]
    holder['start_time'] = start_time(holder['pid'])
    holder['namespaces'] = {kind: os.readlink(f'/proc/{holder["pid"]}/ns/{kind}')
                            for kind in ('user', 'mnt', 'net')}
    holder['fd'] = os.open(f'/proc/{holder["pid"]}/ns/net', os.O_RDONLY)
    if (os.fstat(holder['fd']).st_ino != holder['inode']
            or f.netns_inode(holder['pid']) != holder['inode']
            or start_time(holder['pid']) != holder['start_time']):
        raise RuntimeError('HOLDER_IDENTITY_CHANGED')
    return holder


def ns_command(holder, argv, record, *, input_text=None):
    """Enter a held namespace fd, never a guessed PID or the host namespace."""
    if not command_allowed(holder['role'], argv, record['profile'], record['holders'], input_text):
        raise RuntimeError('COMMAND_OUTSIDE_FIXED_PROTOCOL_PLAN')
    if not any(item is holder for item in record['holders']):
        raise RuntimeError('UNREGISTERED_NAMESPACE_OWNER')
    checked = [holder]
    if 'netns' in argv:
        targets = fd_targets(record['holders'])
        checked += [owner for owner in record['holders'] if targets[owner['role']] == argv[-1]]
    for owner in checked:
        if (owner['process'].poll() is not None
                or start_time(owner['pid']) != owner['start_time']
                or f.netns_inode(owner['pid']) != owner['inode']
                or os.fstat(owner['fd']).st_ino != owner['inode']):
            raise RuntimeError('OWNED_HOLDER_NOT_LIVE')
    left = record['deadline'] - time.monotonic()
    if left <= 0:
        raise RuntimeError('CASE_DEADLINE_EXCEEDED')
    destination = argv[-1] if 'netns' in argv else None
    argv = ['nsenter', f'--net=/proc/self/fd/{holder["fd"]}'] + argv
    process = subprocess.Popen(argv, pass_fds=(holder['fd'],), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    event = {'argv': argv, 'started_unix_ns': time.time_ns(),
             'owner_pid': holder['pid'], 'owner_start': holder['start_time'],
             'namespace_inode': holder['inode'], 'namespace_fd': holder['fd'],
             'destination_namespace_fd_path': destination}
    record['commands'].append(event)
    try:
        try:
            event.update(process_identity(process))
            event['identity_phase'] = 'spawn_racy_not_post_exec'
        except (OSError, IndexError):
            event.update(pid=process.pid, start_time=None, identity_phase='EXITED_BEFORE_SAMPLE')
        stdout, stderr = process.communicate(input_text, timeout=min(10, left))
        event.update(exit=process.returncode, stdout=stdout, stderr=stderr)
        if process.returncode:
            raise RuntimeError('OWNED_COMMAND_FAILED')
        return stdout
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        event['exit'] = process.returncode
        event['finished_unix_ns'] = time.time_ns()
        event['reaped'] = process.poll() is not None


def snapshot(router, record):
    raw = json.loads(ns_command(router, ['nft', '-j', 'list', 'ruleset'], record))
    record.setdefault('nft_receipts', []).append(raw)
    return validate_nft_snapshot(raw)


def spawn_node(fixture, holder, role, record):
    if (start_time(holder['pid']) != holder['start_time']
            or f.netns_inode(holder['pid']) != holder['inode']):
        raise RuntimeError('NODE_HOLDER_IDENTITY_CHANGED')
    process = fixture.spawn(
        ['nsenter', f'--net=/proc/self/fd/{holder["fd"]}', 'env',
         f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{holder["inode"]}]',
         str(gw.ARTIFACT), 'owned-protocol-node', role],
        pass_fds=(holder['fd'],), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=False, bufsize=0)
    receipt = {'pid': process.pid, 'start_time': None, 'namespaces': None,
               'identity_status': 'UNKNOWN'}
    record['processes'][role] = receipt
    record['nodes'][role] = process
    try:
        receipt.update(process_identity(process))
        identity = gw.owned_read(process, 'identity', record, bound=10)
        receipt['identity_event'] = identity
        actual = identity.get('process', {})
        if (not integer(actual.get('pid'), 1) or actual['pid'] != process.pid
                or actual.get('start_time') != receipt['start_time']
                or actual.get('namespaces', {}).get('net') != f'net:[{holder["inode"]}]'
                or actual.get('namespaces', {}).get('user') != os.readlink('/proc/self/ns/user')
                or actual.get('namespaces', {}).get('mnt') != os.readlink('/proc/self/ns/mnt')
                or f.parse_uid_map(actual.get('uid_map', '')) != [(0, 1000, 1)]):
            raise RuntimeError('POST_EXEC_NODE_NAMESPACE_PROOF_FAILED')
        receipt.update(post_exec=actual, identity_status='VERIFIED')
        return identity
    except (Exception, KeyboardInterrupt) as error:
        receipt.update(identity_status='UNKNOWN', identity_error=repr(error))
        record['interrupted'] = record.get('interrupted', False) or isinstance(error, KeyboardInterrupt)
        raise


def tuple_port(value):
    # Ports inside the API's serialized tuple are text; numeric JSON fields never use this parser.
    if type(value) is not str or ':' not in value:
        raise ValueError('INVALID_EXTERNAL_TUPLE')
    host, text = value.rsplit(':', 1)
    if host != gw.OWNED_WAN_ADDR or not text.isascii() or not text.isdecimal() or len(text) > 5:
        raise ValueError('INVALID_EXTERNAL_TUPLE')
    port = int(text)
    if not integer(port, 1024, 65535):
        raise ValueError('INVALID_EXTERNAL_PORT')
    return port


def mapping_failures(name, answers):
    expected = EXPECTED[profile(name)]
    failures, tuples = [], []
    for role, local in zip(('a', 'b'), gw.OWNED_CLIENTS):
        answer = answers.get(role, {})
        if not isinstance(answer, dict):
            failures.append(f'{role}:INVALID_OBSERVATION_SCHEMA')
            continue
        observation = answer.get('observation')
        if not integer(answer.get('mapping_samples')) or not integer(answer.get('elapsed_ms')):
            failures.append(f'{role}:INVALID_SAMPLE_COUNTER')
        if expected is None:
            if (answer.get('mapping_obtained') is not False or observation is not None
                    or answer.get('mapping_socket') is not None
                    or not integer(answer.get('mapping_samples'), 0, 0)):
                failures.append(f'{role}:UNEXPECTED_MAPPING')
            if answer.get('backend_error_status') != 'UNKNOWN':
                failures.append(f'{role}:FABRICATED_BACKEND_ERROR')
            continue
        if not isinstance(observation, dict) or answer.get('mapping_obtained') is not True:
            failures.append(f'{role}:NO_MAPPING')
            continue
        external = observation.get('external')
        try:
            tuple_port(external)
            valid = True
        except ValueError:
            valid = False
        if (not valid or answer.get('local') != f'{local}:47880'
                or observation.get('local') != answer.get('local')
                or answer.get('scope') != 'IsolatedLab'
                or not integer(answer.get('mapping_socket'), 0, 0)
                or answer.get('binding') != {'local': local, 'gateway': '10.77.0.2',
                                             'interface': 'veth-a'}
                or observation.get('protocol') != expected
                or observation.get('reachability') != 'unknown'
                or not integer(observation.get('generation'), 1)
                or not integer(observation.get('observed_ms'))
                or not integer(observation.get('validation_deadline_ms'), 1)
                or not integer(answer.get('mapping_samples'), 1)):
            failures.append(f'{role}:ACTUAL_NODE_MAPPING_MISMATCH')
        if (integer(observation.get('observed_ms')) and integer(observation.get('validation_deadline_ms'))
                and observation['validation_deadline_ms'] <= observation['observed_ms']):
            failures.append(f'{role}:INVALID_OBSERVATION_WINDOW')
        lease = lease_status(observation.get('lease_seconds'), expected)
        if lease == 'INVALID':
            failures.append(f'{role}:INVALID_LEASE')
        elif lease == 'UNKNOWN' and expected != 'Upnp':
            failures.append(f'{role}:UNCONFIRMED_BOUNDED_GRANT:UNKNOWN')
        tuples.append(external)
    if expected and len(tuples) == 2 and tuples[0] == tuples[1]:
        failures.append('DUPLICATE_EXTERNAL_TUPLE')
    return failures


def validate_data(sent, received, source_id, destination_local, destination, sequence, count):
    if (not integer(sent.get('socket'), 0, 0) or not integer(received.get('socket'), 0, 0)
            or not integer(sent.get('sent'), 1) or not integer(received.get('received'), 1)
            or not integer(sent.get('sequence'), 1) or not integer(sequence, 1)
            or not integer(count, 1) or received['received'] != count
            or sent['sequence'] != sequence or sent.get('to') != destination
            or received.get('peer') != source_id or received.get('ingress') != source_id
            or received.get('local') != destination_local or received.get('epoch') != sent.get('epoch')
            or not isinstance(sent.get('packet'), list) or not sent['packet']
            or not isinstance(received.get('packet'), list)
            or any(not integer(byte, 0, 255) for packet in (sent['packet'], received['packet']) for byte in packet)
            or received['packet'] != sent['packet']):
        raise RuntimeError('ACTUAL_MESH_DATA_MISMATCH')


def payload(processes, identities, source, destination, sequence, counts, record):
    gw.owned_send(processes[source], {'op': 'send', 'peer': destination, 'sequence': sequence})
    sent = gw.owned_read(processes[source], 'sent', record, bound=10)
    received = gw.owned_read(processes[destination], 'received', record, bound=10)
    record.setdefault('data_receipts', []).append({'sent': sent, 'received': received})
    previous = counts.get(destination, 0)
    if not integer(previous):
        raise RuntimeError('INVALID_LOCAL_DATA_COUNTER')
    counts[destination] = previous + 1
    validate_data(sent, received, identities[source]['id'], identities[destination]['local'],
                  destination, sequence, counts[destination])
    return {'sent': sent, 'received': received}


def stop_nodes(record):
    failures = []
    for role, process in record['nodes'].items():
        try:
            if process.poll() is not None:
                failures.append(f'{role}:NODE_EXITED_BEFORE_STOP')
                continue
            # An unconfigured witness has no Node or lease; it only emitted its identity.
            if role == 'witness' and not record.get('witness_configured'):
                record['processes'][role]['state'] = 'IDENTITY_ONLY_NO_MAPPING_TARGET'
                continue
            gw.owned_send(process, {'op': 'stop'})
            answer = gw.owned_read(process, 'stopped', record, bound=5)
            record.setdefault('stopped', {})[role] = answer
            if (answer.get('observation_cleared') is not True
                    or not integer(answer.get('sent')) or not integer(answer.get('received'))
                    or process.wait(timeout=3) != 0):
                failures.append(f'{role}:NODE_MAPPING_NOT_CLEARED')
        except (Exception, KeyboardInterrupt) as error:
            failures.append(f'{role}:STOP:{error!r}')
            record['interrupted'] = record.get('interrupted', False) or isinstance(error, KeyboardInterrupt)
    return failures


def cleanup_action(record, label, action):
    try:
        return action()
    except (Exception, KeyboardInterrupt) as error:
        record['failures'].append(f'{label}:{error!r}')
        record.setdefault('cleanup_errors', []).append({'stage': label, 'error': repr(error)})
        record['interrupted'] = record.get('interrupted', False) or isinstance(error, KeyboardInterrupt)
        return None


def capture_process(process, receipt):
    receipt['exit'] = process.poll()
    receipt['pid_gone'] = not Path(f'/proc/{process.pid}').exists()
    if process.stderr is not None:
        if receipt['exit'] is None:
            receipt['stderr'] = 'NOT_REAPED'
        else:
            data = process.stderr.read() or b''
            receipt['stderr'] = (data.decode(errors='replace') if isinstance(data, bytes) else data)[-4000:]


def cleanup_case(record, nodes, resources, router, daemon, gate_attempted, directory):
    def reap(fixture, key):
        result = cleanup_action(record, key, lambda: f.cleanup(fixture, None))
        record[key] = result if isinstance(result, dict) else {'reaped': False, 'error': 'UNKNOWN_CLEANUP_RESULT'}
        if record[key].get('reaped') is not True or record[key].get('error'):
            record['failures'].append(key + ':NOT_REAPED')
        if (record[key].get('parent_links_leaked')
                or record[key].get('final_netns_interfaces', ['lo']) != ['lo']):
            record['failures'].append(key + ':PARENT_NAMESPACE_CHANGED')
        if record[key].get('interrupted_during_cleanup'):
            record['interrupted'] = True

    def cleanup_nodes():
        failures = cleanup_action(record, 'NODE_STOP', lambda: stop_nodes(record))
        if failures:
            record['failures'].extend(failures)
        reap(nodes, 'node_cleanup')

    def cleanup_leases():
        if router is not None:
            record['nft_after_release'] = snapshot(router, record)
            if gw.owned_dnat_entries(record['nft_after_release']):
                record['failures'].append('OWNED_LEASE_SURVIVED_RELEASE')

    def cleanup_gate():
        if not gate_attempted:
            return
        gate = record['kernel_gate']
        raw = cleanup_action(record, 'GATE_FINAL_SNAPSHOT', lambda: snapshot(router, record))
        if raw is not None:
            gate['final_snapshot'] = raw
            gate['final_counters'] = cleanup_action(record, 'GATE_COUNTERS', lambda: gate_counters(raw))
        # A failed observation must not suppress deletion of our private table.
        cleanup_action(record, 'GATE_DELETE', lambda: ns_command(
            router, ['nft', 'delete', 'table', 'inet', TABLE], record))
        remaining = cleanup_action(record, 'GATE_AFTER_DELETE', lambda: snapshot(router, record))
        gate['removed'] = (not any(item.get('table', {}).get('name') == TABLE
                                  for item in remaining['nftables']) if remaining is not None else None)
        if gate['removed'] is not True:
            record['failures'].append('PRIVATE_GATE_REMOVAL_UNCONFIRMED')

    def cleanup_daemon():
        if daemon is not None:
            cleanup_action(record, 'DAEMON_STOP', lambda: gw.stop_daemon(daemon))
            receipt = record['processes'].setdefault('daemon', {'pid': daemon.pid, 'identity_status': 'UNKNOWN'})
            cleanup_action(record, 'DAEMON_RECEIPT', lambda: capture_process(daemon, receipt))
            record['daemon_exit'] = receipt.get('exit')

    def finish_holder(holder):
        try:
            holder['exit'] = holder['process'].poll()
            holder['pid_gone'] = not Path(f'/proc/{holder["pid"]}').exists()
            if holder['exit'] is None or not holder['pid_gone']:
                record['failures'].append('HOLDER_NOT_REAPED')
        finally:
            holder.pop('process', None)

    def cleanup_fds():
        for holder in record['holders']:
            if 'fd' in holder:
                holder['fd_closed'] = None
                def close(holder=holder):
                    os.close(holder['fd'])
                    holder['fd_closed'] = True
                cleanup_action(record, 'HOLDER_FD_CLOSE', close)
            cleanup_action(record, 'HOLDER_RECEIPT', lambda holder=holder: finish_holder(holder))
        # Fixture registration is authoritative even if a signal preceded role registration.
        for process in nodes.processes:
            role = next((role for role, item in record['nodes'].items() if item is process),
                        f'unregistered-node-{process.pid}')
            receipt = record['processes'].setdefault(role, {'pid': process.pid, 'start_time': None,
                                                           'identity_status': 'UNKNOWN'})
            cleanup_action(record, 'NODE_RECEIPT', lambda: capture_process(process, receipt))
            if receipt.get('exit') is None or receipt.get('pid_gone') is not True:
                record['failures'].append(f'{role}:NODE_NOT_REAPED')
        for process in resources.processes:
            receipt = record.setdefault('resource_receipts', {}).setdefault(str(process.pid),
                {'pid': process.pid, 'start_time': None, 'namespaces': None, 'identity_status': 'UNKNOWN'})
            cleanup_action(record, 'RESOURCE_RECEIPT', lambda: capture_process(process, receipt))

    record['deadline'] = max(record['deadline'], time.monotonic() + 15)
    actions = (cleanup_nodes, cleanup_leases, cleanup_gate, cleanup_daemon,
               lambda: reap(resources, 'holder_cleanup'), cleanup_fds)
    for label, action in zip(CLEANUP_ORDER, actions):
        record['cleanup_order'].append(label)
        cleanup_action(record, label, action)
    log = directory / 'daemon.log'
    if log.exists():
        record['daemon_log'] = cleanup_action(record, 'DAEMON_LOG', log.read_text)
    else:
        record['daemon_log'] = ''


def run_case(number, name, directory):
    profile(name)
    record = {'round': number, 'profile': name, 'status': 'FAIL', 'failures': [],
              'started_unix_ns': time.time_ns(), 'events': [], 'commands': [], 'holders': [],
              'nodes': {}, 'processes': {}, 'cleanup_order': [],
              'deadline': time.monotonic() + CASE_SECONDS, 'mapping_verified': False,
              'wan_data_verified': False,
              'public_deployment_allowed': False, 'backend_error_status': 'UNKNOWN',
              'session_counter_observation': 'NOT_EXPOSED_REAL_DATA_USES_NODE_REPLAY_CHECKS'}
    resources, nodes = f.Fixture(), f.Fixture()
    router, daemon, gate_attempted = None, None, False
    config = directory / 'miniupnpd.conf'
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        checks, problems = f.preflight()
        record['preflight'] = checks
        if problems:
            raise RuntimeError('; '.join(problems))
        parent = f.netns_inode('self')
        client, router, witness = [own_holder(resources, parent, record) for _ in range(3)]
        if len({parent, *(item['inode'] for item in record['holders'])}) != 4:
            raise RuntimeError('THREE_DISTINCT_OWNED_CHILDREN_REQUIRED')
        owners = {'client': client, 'router': router, 'witness': witness}
        record['namespace_targets'] = fd_targets(record['holders'])
        for role, argv in setup_commands(record['holders']):
            ns_command(owners[role], argv, record)
        # The shared owned setup already created the single SDK default route.
        ns_command(router, ['sysctl', '-qw', 'net.ipv4.ip_forward=1'], record)
        ns_command(router, ['nft', '-f', '-'], record, input_text=gw.owned_nft_rules())
        record['kernel_gate'] = {'scope': 'availability_filtered', 'table': TABLE,
                                 'config': gate_rules(name), 'owner_pid': router['pid'],
                                 'owner_start': router['start_time'], 'owner_fd': router['fd'],
                                 'owner_inode': router['inode']}
        gate_attempted = True
        ns_command(router, ['nft', '-f', '-'], record, input_text=record['kernel_gate']['config'])
        record['kernel_gate']['before_snapshot'] = snapshot(router, record)
        record['kernel_gate']['before_counters'] = gate_counters(record['kernel_gate']['before_snapshot'])
        configuration(name, config)
        record['daemon_config'] = config.read_text()
        record['stock'] = metadata(gw.BASE / 'build/miniupnpd')
        if record['stock']['sha256'] != STOCK_SHA256:
            raise RuntimeError('PINNED_STOCK_BINARY_REQUIRED')
        log = (directory / 'daemon.log').open('w')
        try:
            daemon = resources.spawn(
                ['nsenter', f'--net=/proc/self/fd/{router["fd"]}',
                 str(gw.BASE / 'build/miniupnpd'), '-d', '-f', str(config)],
                pass_fds=(router['fd'],), stdout=log, stderr=subprocess.STDOUT)
            record['processes']['daemon'] = {'pid': daemon.pid, 'start_time': None,
                                              'identity_status': 'UNKNOWN'}
            record['processes']['daemon'].update(process_identity(daemon))
            # Readiness is a real bound UDP control socket, not a successful mapping or a fake reply.
            until = min(time.monotonic() + 4, record['deadline'])
            while True:
                sockets = ns_command(router, ['cat', '/proc/net/udp'], record)
                if any(line.split()[1].endswith(':14E7') for line in sockets.splitlines()[1:]):
                    break
                if daemon.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError('STOCK_DAEMON_NOT_READY')
                time.sleep(.05)
            record['processes']['daemon']['post_exec_net'] = os.readlink(f'/proc/{daemon.pid}/ns/net')
            if (record['processes']['daemon']['post_exec_net'] != f'net:[{router["inode"]}]'
                    or start_time(daemon.pid) != record['processes']['daemon']['start_time']):
                raise RuntimeError('STOCK_DAEMON_NAMESPACE_IDENTITY_CHANGED')
            record['routes'] = {role: ns_command(owner, ['ip', '-j', 'route', 'show'], record)
                                for role, owner in (('client', client), ('witness', witness))}
            witness_routes = json.loads(record['routes']['witness'])
            if (len(witness_routes) != 1 or witness_routes[0].get('dst') != gw.OWNED_WAN_SUBNET
                    or witness_routes[0].get('dev') != 'gw_peer0'
                    or witness_routes[0].get('gateway')):
                raise RuntimeError('WITNESS_HAS_NON_WAN_ROUTE')
            identities = {role: spawn_node(nodes, witness if role == 'witness' else client, role, record)
                          for role in ('a', 'b', 'witness')}
            record['identities'] = identities
            for role in ('b', 'a'):
                gw.owned_send(record['nodes'][role], {'peers': [
                    dict(name=peer, public=identities[peer]['public'], address=identities[peer]['local'])
                    for peer in ('a', 'b', 'witness') if peer != role]})
            for role in ('a', 'b'):
                gw.owned_read(record['nodes'][role], 'bound', record, bound=10)
                gw.owned_read(record['nodes'][role], 'ready', record, bound=10)
            counts = {}
            before = payload(record['nodes'], identities, 'a', 'b', 1, counts, record)
            record['lan_before'] = before
            # Real timers, no renew/clock manipulation. The existing LAN path stays alive.
            time.sleep(OBSERVE_SECONDS)
            answers = record['answers'] = {}
            for role in ('a', 'b'):
                gw.owned_send(record['nodes'][role], {'op': 'observe'})
                answers[role] = gw.owned_read(record['nodes'][role], 'observation', record, bound=10)
            record['lease_status'] = {role: lease_status(
                (answer.get('observation') or {}).get('lease_seconds'), EXPECTED[name])
                for role, answer in answers.items()}
            record['actual_protocols'] = {role: (answer.get('observation') or {}).get('protocol')
                                          for role, answer in answers.items()}
            record['failures'].extend(mapping_failures(name, answers))
            record['nft_observed'] = snapshot(router, record)
            counters = gate_counters(record['nft_observed'])
            record['kernel_gate']['observed_counters'] = counters
            required_counter = ('selected_version' if name in ('pcp-only', 'nat-pmp-only')
                                else 'ssdp_requests' if name == 'upnp-only' else 'protocol_requests')
            if not integer(counters.get(required_counter), 1):
                record['failures'].append('NO_REAL_PROTOCOL_GATE_COUNTER_PROGRESS')
            after = payload(record['nodes'], identities, 'a', 'b', 2, counts, record)
            record['lan_after'] = after
            for key in ('path', 'epoch', 'hop_epoch', 'remote', 'socket'):
                if before['sent'][key] != after['sent'][key]:
                    raise RuntimeError('EXISTING_LAN_TRANSPORT_CHANGED')
            if after['sent']['sent'] != before['sent']['sent'] + 1:
                raise RuntimeError('DATA_SEND_COUNTER_NOT_ADVANCED')
            record['existing_lan_data_continued'] = True
            entries = gw.owned_dnat_entries(record['nft_observed'])
            if not EXPECTED[name]:
                if entries:
                    record['failures'].append('UNAVAILABLE_OR_REFUSED_HAS_KERNEL_MAPPING')
                record['backend_classification'] = 'UNKNOWN_NO_MAPPING_OBSERVED'
            elif not record['failures']:
                record['backend_classification'] = 'ACTUAL_NODE_PROTOCOL_OBSERVED'
                expected_entries = [(tuple_port(answers[role]['observation']['external']),
                                     local, 47880) for role, local in zip(('a', 'b'), gw.OWNED_CLIENTS)]
                if sorted(entries) != sorted(expected_entries):
                    raise RuntimeError('STOCK_DNAT_TUPLE_MISMATCH')
                gw.owned_send(record['nodes']['witness'], {'peers': [
                    dict(name=role, public=identities[role]['public'],
                         address=answers[role]['observation']['external']) for role in ('a', 'b')]})
                record['witness_configured'] = True
                gw.owned_read(record['nodes']['witness'], 'bound', record, bound=10)
                gw.owned_read(record['nodes']['witness'], 'ready', record, bound=10)
                record['wan_data'] = [payload(record['nodes'], identities, 'witness', role,
                                               index, counts, record)
                                      for index, role in enumerate(('a', 'b'), 3)]
                for role, data in zip(('a', 'b'), record['wan_data']):
                    if data['sent']['remote'] != answers[role]['observation']['external']:
                        raise RuntimeError('WITNESS_NOT_USING_REAL_EXTERNAL')
                record['wan_data_verified'] = True
            record['nft_after_data'] = snapshot(router, record)
        finally:
            log.close()
    except (Exception, KeyboardInterrupt) as error:
        record['failures'].append(f'ERROR:{error!r}')
        record['interrupted'] = record.get('interrupted', False) or isinstance(error, KeyboardInterrupt)
    finally:
        def defer_interrupt(*_):
            record['interrupted'] = True
        try:
            for sig in handlers:
                cleanup_action(record, 'SIGNAL_DEFER', lambda sig=sig: signal.signal(sig, defer_interrupt))
            cleanup_case(record, nodes, resources, router, daemon, gate_attempted, directory)
        except (Exception, KeyboardInterrupt) as error:
            record['failures'].append(f'CLEANUP_FINALIZE:{error!r}')
            record['interrupted'] = record.get('interrupted', False) or isinstance(error, KeyboardInterrupt)
        finally:
            # This outer finally also runs if identity collection or cleanup itself failed.
            for sig, handler in handlers.items():
                cleanup_action(record, 'SIGNAL_RESTORE', lambda sig=sig, handler=handler: signal.signal(sig, handler))
            record.pop('nodes', None)
            record.pop('deadline', None)
            record['finished_unix_ns'] = time.time_ns()
            if record.get('interrupted'):
                record['failures'].append('INTERRUPTED')
            record['status'] = 'COMPONENT_OK' if not record['failures'] else 'FAIL'
            record['exit'] = 0 if record['status'] == 'COMPONENT_OK' else 1
    return record


def matrix(run):
    """Every scheduled case remains present even after failures or interruption."""
    results, interrupted = [], False
    for number in range(1, ROUNDS + 1):
        for name in PROFILES:
            if interrupted:
                results.append({'round': number, 'profile': name, 'status': 'NOT_RUN',
                                'failures': ['INTERRUPTED_BEFORE_CASE']})
                continue
            try:
                result = run(number, name)
            except (Exception, KeyboardInterrupt) as error:
                result = {'round': number, 'profile': name, 'status': 'FAIL',
                          'failures': [f'CASE_ERROR:{error!r}'],
                          'interrupted': isinstance(error, KeyboardInterrupt)}
            results.append(result)
            interrupted = result.get('interrupted', False)
    return results


def owned_main(descriptors):
    report = {'mode': 'owned-protocol-availability', 'status': 'FAIL',
              'scope': 'availability_filtered', 'rounds_required': ROUNDS,
              'complete_d1': False, 'complete_d5': False, 'results': [],
              'mapping_verified': False, 'public_deployment_allowed': False}
    try:
        report['namespace_proof'] = namespace_proof(descriptors)
        report['stock'] = metadata(gw.BASE / 'build/miniupnpd')
        if report['stock']['sha256'] != STOCK_SHA256:
            raise RuntimeError('PINNED_STOCK_BINARY_REQUIRED')
        report['raw_sources'] = [metadata(gw.BASE / 'source/miniupnpd' / path)
                                for path in ('miniupnpd.conf', 'netfilter_nft/nftnlrdr.c')]
        report['node_artifact'] = metadata(gw.ARTIFACT)
        report['harness'] = metadata(Path(__file__).resolve())
        report['source'] = [metadata(path) for path in (HERE / 'connectivity-gateway.py',
                            HERE / 'mesh-fixture.py', HERE / 'connectivity-gateway/src/main.rs')]
        with tempfile.TemporaryDirectory(prefix='protocol-matrix-') as temporary:
            base = Path(temporary)
            def run(number, name):
                directory = base / f'{number:02d}-{name}'
                directory.mkdir()
                return run_case(number, name, directory)
            report['results'] = matrix(run)
        report['stock_after'] = metadata(gw.BASE / 'build/miniupnpd')
        if report['stock_after']['sha256'] != STOCK_SHA256:
            raise RuntimeError('STOCK_BINARY_CHANGED_DURING_MATRIX')
        report['status'] = ('COMPONENT_OK' if all(case['status'] == 'COMPONENT_OK'
                                                for case in report['results']) else 'FAIL')
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = repr(error)
    if not report['results']:
        report['results'] = [{'round': number, 'profile': name, 'status': 'NOT_RUN',
                              'failures': ['PREFLIGHT_BLOCKED']}
                             for number in range(1, ROUNDS + 1) for name in PROFILES]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['status'] == 'COMPONENT_OK' else 1


def outer_main():
    if (os.getuid() != 1000 or os.geteuid() != 1000
            or f.parse_uid_map(Path('/proc/self/uid_map').read_text()) != f.INITIAL_UID_MAP):
        raise SystemExit('HOST_UID_1000_REQUIRED')
    report = {'status': 'FAIL', 'started_unix_ns': time.time_ns()}
    descriptors, child = [], None
    try:
        report['host_before'] = host_snapshot()
        for kind in ('user', 'mnt', 'net'):
            descriptors.append(os.open(f'/proc/self/ns/{kind}', os.O_RDONLY))
        child = subprocess.Popen(['unshare', '--user', '--map-root-user', '--mount', '--net', '--',
            sys.executable, str(Path(__file__).resolve()), '--allow-owned-protocols',
            '--owned-child', *map(str, descriptors)],
            pass_fds=tuple(descriptors), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            report['launcher'] = process_identity(child)
        except OSError:
            report['launcher'] = {'pid': child.pid, 'identity_phase': 'EXITED_BEFORE_SAMPLE'}
        try:
            stdout, stderr = child.communicate(timeout=OUTER_SECONDS)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                stdout, stderr = child.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                stdout, stderr = child.communicate(timeout=3)
            report['timeout'] = True
        report.update(exit=child.returncode, stderr=stderr, raw_stdout=stdout)
        try:
            report['matrix'] = json.loads(stdout)
        except json.JSONDecodeError:
            report['matrix'] = None
        report['status'] = 'COMPONENT_OK' if child.returncode == 0 and not report.get('timeout') else 'FAIL'
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = repr(error)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                stdout, stderr = child.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                stdout, stderr = child.communicate(timeout=3)
            report.update(exit=child.returncode, raw_stdout=stdout, stderr=stderr)
            try:
                report['matrix'] = json.loads(stdout)
            except json.JSONDecodeError:
                report['matrix'] = None
        for fd in descriptors:
            os.close(fd)
        report['host_namespace_fds'] = [{'fd': fd, 'closed': True} for fd in descriptors]
        if child is not None:
            report.setdefault('launcher', {'pid': child.pid}).update(
                exit=child.poll(), pid_gone=not Path(f'/proc/{child.pid}').exists())
        try:
            report['host_after'] = host_snapshot()
            report['host_unchanged'] = report.get('host_before') == report['host_after']
            if not report['host_unchanged']:
                report['status'] = 'FAIL'
        except Exception as error:
            report['host_snapshot_error'] = repr(error)
            report['status'] = 'FAIL'
        if report.get('matrix') is None:
            report['matrix'] = {'status': 'NOT_RUN', 'results': [
                {'round': number, 'profile': name, 'status': 'NOT_RUN',
                 'failures': ['LAUNCHER_DID_NOT_RETURN_MATRIX']}
                for number in range(1, ROUNDS + 1) for name in PROFILES]}
        report['finished_unix_ns'] = time.time_ns()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['status'] == 'COMPONENT_OK' else 1


def parse_args(args):
    if args in (['--self-check'], ['--allow-owned-protocols']):
        return args[0], None
    if len(args) == 5 and args[:2] == ['--allow-owned-protocols', '--owned-child']:
        try:
            descriptors = tuple(int(value) for value in args[2:])
        except ValueError:
            raise ValueError('INVALID_NAMESPACE_DESCRIPTORS') from None
        if len(set(descriptors)) == 3 and min(descriptors) >= 3:
            return '--owned-child', descriptors
    raise ValueError('EXPLICIT_OWNED_PROTOCOLS_OPT_IN_REQUIRED')


def numeric_self_checks():
    def replace(sample, path, value):
        result = json.loads(json.dumps(sample))
        target = result
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return result

    assert lease_status(None, 'Pcp') == 'UNKNOWN' and lease_status(None, 'Upnp') == 'UNKNOWN'
    assert lease_status(180, 'Pcp') == 'REPORTED' and lease_status(7200, 'NatPmp') == 'REPORTED'
    assert all(lease_status(value, 'Pcp') == 'INVALID'
               for value in (False, True, 180.0, '180', 0, 181, 7200))
    assert all(lease_status(value, 'NatPmp') == 'INVALID'
               for value in (False, True, 7200.0, '7200', 0, 7201))
    # UPnP keeps the original protocol-agnostic bound instead of losing its legal branch.
    assert lease_status(180, 'Upnp') == 'REPORTED' and lease_status(None, 'Upnp') == 'UNKNOWN'
    assert all(lease_status(value, 'Upnp') == 'INVALID'
               for value in (False, True, 180.0, '180', 0, 181, 7200))
    # A pseudo or absent protocol identity never inherits any wider bound.
    assert all(lease_status(7200, other) == 'INVALID' for other in ('Other', None))
    for name, expected in EXPECTED.items():
        # The real SDK reports None for UPnP; its legal 1..180 branch is exercised below.
        lease = None if expected == 'Upnp' else LEASE_MAXIMUM.get(expected)
        answers = {role: {'mapping_obtained': expected is not None, 'local': f'{local}:47880',
            'scope': 'IsolatedLab', 'mapping_socket': 0 if expected else None,
            'mapping_samples': 1 if expected else 0, 'elapsed_ms': 12000,
            'backend_error_status': 'UNKNOWN',
            'binding': {'local': local, 'gateway': '10.77.0.2', 'interface': 'veth-a'} if expected else None,
            'observation': {'local': f'{local}:47880', 'external': f'172.31.254.1:{40000 + index}',
                'protocol': expected, 'lease_seconds': lease,
                'generation': 1, 'observed_ms': 20,
                'validation_deadline_ms': (lease or 1) * 1000 + 20,
                'reachability': 'unknown'} if expected else None}
            for index, (role, local) in enumerate(zip(('a', 'b'), gw.OWNED_CLIENTS))}
        assert not mapping_failures(name, answers), name
        fields = [(('a', 'mapping_samples'), 1 if expected else 0), (('a', 'elapsed_ms'), 12000)]
        if expected:
            fields += [(('a', 'mapping_socket'), 0), (('a', 'observation', 'generation'), 1),
                       (('a', 'observation', 'observed_ms'), 20),
                       (('a', 'observation', 'validation_deadline_ms'), (lease or 1) * 1000 + 20),
                       (('a', 'observation', 'lease_seconds'), lease or 180)]
            assert mapping_failures(name, replace(answers, ('a', 'observation', 'protocol'), 'Other'))
            for value in (None, False, 40000, 40000.0, '172.31.254.1:40000.0', '172.31.254.1:+40000'):
                assert mapping_failures(name, replace(answers, ('a', 'observation', 'external'), value))
            if expected == 'Upnp':
                assert answers['a']['observation']['lease_seconds'] is None
                assert not mapping_failures(name, replace(
                    answers, ('a', 'observation', 'lease_seconds'), 180))
                for value in (181, 7200):
                    assert mapping_failures(name, replace(
                        answers, ('a', 'observation', 'lease_seconds'), value))
            else:
                assert mapping_failures(name, replace(answers, ('a', 'observation', 'lease_seconds'), None))
                assert mapping_failures(name, replace(answers, ('a', 'observation', 'lease_seconds'),
                                                     lease + 1))
                if expected == 'Pcp':
                    # The grant stock really echoes for NAT-PMP is not a legal PCP grant.
                    assert mapping_failures(name, replace(
                        answers, ('a', 'observation', 'lease_seconds'), LEASE_MAXIMUM['NatPmp']))
        else:
            assert mapping_failures(name, replace(answers, ('a', 'mapping_socket'), False))
            assert mapping_failures(name, replace(answers, ('a', 'mapping_samples'), 1))
        for path, value in fields:
            for bad in (False, True, float(value), None, str(value), -1, 1 << 64):
                if path[-1] == 'lease_seconds' and expected == 'Upnp' and bad is None:
                    continue
                assert mapping_failures(name, replace(answers, path, bad)), (name, path, bad)

    sent = {'socket': 0, 'sent': 1, 'sequence': 1, 'to': 'b', 'packet': [1, 2], 'epoch': 'epoch'}
    received = {'socket': 0, 'received': 1, 'peer': 'a-id', 'ingress': 'a-id',
                'local': '10.77.0.3:47880', 'packet': [1, 2], 'epoch': 'epoch'}
    validate_data(sent, received, 'a-id', '10.77.0.3:47880', 'b', 1, 1)
    for side, field, value in (('sent', 'socket', 0), ('sent', 'sent', 1), ('sent', 'sequence', 1),
                               ('received', 'socket', 0), ('received', 'received', 1)):
        for bad in (False, True, float(value), None, str(value)):
            sample = replace({'sent': sent, 'received': received}, (side, field), bad)
            try:
                validate_data(sample['sent'], sample['received'], 'a-id', '10.77.0.3:47880', 'b', 1, 1)
            except RuntimeError:
                pass
            else:
                raise AssertionError((side, field, bad))

    from types import SimpleNamespace
    process = SimpleNamespace(poll=lambda: None, wait=lambda timeout: 0)
    stopped = {'observation_cleared': True, 'sent': 0, 'received': 0}
    for field in ('sent', 'received'):
        for bad in (False, True, 0.0, None, '0'):
            record = {'nodes': {'a': process}, 'processes': {'a': {}}, 'events': [],
                      'deadline': time.monotonic() + 10}
            with patch.object(gw, 'owned_send'), patch.object(gw, 'owned_read', return_value=dict(stopped, **{field: bad})):
                assert stop_nodes(record)
    record = {'nodes': {'a': process}, 'processes': {'a': {}}, 'events': [],
              'deadline': time.monotonic() + 10}
    with patch.object(gw, 'owned_send'), patch.object(gw, 'owned_read', return_value=stopped):
        assert not stop_nodes(record)

    raw = {'nftables': [{'rule': {'family': 'inet', 'table': TABLE, 'chain': 'input',
        'comment': 'protocol_requests', 'expr': [{'counter': {'packets': 1, 'bytes': 128}}]}},
        {'rule': {'expr': [{'match': {'left': {'payload': {'protocol': 'udp', 'field': 'dport'}},
                                     'right': 47880}}, {'dnat': {'port': 47880}}]}}]}
    assert gate_counters(raw) == {'protocol_requests': 1}
    for path, value in ((('nftables', 0, 'rule', 'expr', 0, 'counter', 'packets'), 1),
                        (('nftables', 0, 'rule', 'expr', 0, 'counter', 'bytes'), 128),
                        (('nftables', 1, 'rule', 'expr', 0, 'match', 'right'), 47880),
                        (('nftables', 1, 'rule', 'expr', 1, 'dnat', 'port'), 47880)):
        for bad in (False, True, float(value), None, str(value), -1, 1 << 64):
            broken = replace(raw, path, bad)
            receipt = {}
            with patch(__name__ + '.ns_command', return_value=json.dumps(broken)):
                try:
                    snapshot(None, receipt)
                except ValueError:
                    pass
                else:
                    raise AssertionError((path, bad))
            assert receipt['nft_receipts'] == [broken]


def partial_self_checks():
    from types import SimpleNamespace
    original_cleanup = cleanup_case
    for mode in ('exited', 'identity-error', 'identity-interrupt', 'bad-identity',
                 'cleanup-interrupt', 'cleanup-finalize'):
        process = SimpleNamespace(pid=99999999, poll=lambda: 0, stderr=SimpleNamespace(read=lambda: b''))
        resources = SimpleNamespace(processes=[])
        nodes = SimpleNamespace(processes=[])
        def spawn(*_args, **_kwargs):
            nodes.processes.append(process)
            return process
        nodes.spawn = spawn
        holder = {'pid': 99999998, 'start_time': 'start', 'inode': 501, 'fd': 31}
        def identity(_process):
            if mode == 'exited':
                raise ProcessLookupError('TEST_NODE_ALREADY_EXITED')
            if mode == 'identity-interrupt':
                gw.interrupt(signal.SIGTERM, None)
            if mode in ('identity-error', 'cleanup-interrupt', 'cleanup-finalize'):
                raise RuntimeError('TEST_IDENTITY_SAMPLE_FAILED')
            return {'pid': process.pid, 'start_time': 'start'}
        def setup(_fixture, _parent, record):
            return spawn_node(nodes, holder, 'a', record)
        cleanup_calls = []
        def cleanup(*_):
            cleanup_calls.append(True)
            if len(cleanup_calls) == 1:
                if mode == 'cleanup-interrupt':
                    raise KeyboardInterrupt
                raise RuntimeError('TEST_CLEANUP_FAILURE')
            return {'reaped': True, 'error': None}
        def finalize(*args):
            original_cleanup(*args)
            if mode == 'cleanup-finalize':
                raise RuntimeError('TEST_CLEANUP_FINALIZE_FAILURE')
        handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        bad_identity = {'stage': 'identity', 'process': {'pid': process.pid, 'start_time': 'WRONG'}}
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(f, 'Fixture', side_effect=[resources, nodes]), \
                patch.object(f, 'preflight', return_value=({}, [])), \
                patch.object(f, 'netns_inode', return_value=501), \
                patch.object(f, 'cleanup', side_effect=cleanup), \
                patch(__name__ + '.start_time', return_value='start'), \
                patch(__name__ + '.own_holder', side_effect=setup), \
                patch(__name__ + '.process_identity', side_effect=identity), \
                patch(__name__ + '.cleanup_case', side_effect=finalize), \
                patch.object(gw, 'owned_read', return_value=bad_identity), \
                patch.object(Path, 'exists', return_value=False):
            result = run_case(1, 'pcp-only', Path(temporary))
        assert result['status'] == 'FAIL' and result['cleanup_order'] == list(CLEANUP_ORDER)
        assert len(cleanup_calls) == 2 and result['node_cleanup']['reaped'] is False
        assert result['processes']['a']['pid'] == process.pid
        assert result['processes']['a']['identity_status'] == 'UNKNOWN'
        assert result['processes']['a']['identity_error']
        assert result['processes']['a']['exit'] == 0 and result['processes']['a']['pid_gone'] is True
        assert result['cleanup_errors'] and not any('CASE_ERROR' in error for error in result['failures'])
        if mode == 'bad-identity':
            assert result['processes']['a']['identity_event'] == bad_identity
        if mode == 'cleanup-finalize':
            assert any('CLEANUP_FINALIZE' in error for error in result['failures'])
        assert handlers == {sig: signal.getsignal(sig) for sig in handlers}
        if mode in ('identity-interrupt', 'cleanup-interrupt'):
            assert result['interrupted'] is True
            called = []
            def interrupted_run(*_):
                called.append(True)
                return result
            results = matrix(interrupted_run)
            assert called == [True] and results[0] is result
            assert len(results) == 50 and all(case['status'] == 'NOT_RUN' for case in results[1:])


def self_check():
    from types import SimpleNamespace
    for name in PROFILES:
        rules = gate_rules(name)
        assert rules.startswith(f'table inet {TABLE} {{')
        assert 'hook input priority -10' in rules and 'policy accept' in rules
        assert 'iifname "veth-b" ip saddr { 10.77.0.1, 10.77.0.3 }' in rules
        assert all(token not in rules for token in ('flush', 'dnat', 'snat', 'reject', 'output'))
        assert ('@th,64,8 != 2' in rules) == (name == 'pcp-only')
        assert ('@th,64,8 != 0' in rules) == (name == 'nat-pmp-only')
        assert ('ssdp_unavailable' in rules) == (name in ('pcp-only', 'nat-pmp-only', 'all-unavailable'))
        configs = []
        configuration(name, SimpleNamespace(write_text=configs.append))
        config = configs[0]
        assert 'enable_pcp_pmp=yes\nenable_upnp=yes\n' in config
        assert 'min_lifetime=120\nmax_lifetime=180\n' in config
        assert config.endswith('deny 0-65535 0.0.0.0/0 0-65535\n')
        assert config.count('allow ') == (0 if name == 'stock-refusal' else 2)
    holders = [dict(role=role, fd=index + 31) for index, role in enumerate(('client', 'router', 'witness'))]
    targets = fd_targets(holders)
    moves = [(role, argv) for role, argv in setup_commands(holders) if 'netns' in argv]
    assert moves == [('client', ['ip', 'link', 'set', 'veth-b', 'netns', targets['router']]),
                     ('router', ['ip', 'link', 'set', 'gw_peer0', 'netns', targets['witness']])]
    for role, argv in moves:
        assert command_allowed(role, argv, 'pcp-only', holders)
        for target in ('12345', str(os.getpid()), '/proc/1/fd/3', targets['client']):
            assert not command_allowed(role, argv[:-1] + [target], 'pcp-only', holders)
        assert not command_allowed(role, argv + ['extra'], 'pcp-only', holders)
    assert not command_allowed('client', ['nsenter', '--net=' + targets['router']], 'pcp-only', holders)
    for bad in (False, 31.0, None, '31'):
        try:
            fd_targets([dict(holders[0], fd=bad), *holders[1:]])
        except ValueError:
            pass
        else:
            raise AssertionError('INVALID_NAMESPACE_FD_ACCEPTED')
    original = gw.owned_setup_commands(0)
    with patch.object(gw, 'owned_setup_commands', return_value=original + [
            ('router', ['ip', 'link', 'set', 'foreign', 'netns', '0'])]):
        try:
            setup_commands(holders)
        except ValueError:
            pass
        else:
            raise AssertionError('UNKNOWN_NAMESPACE_MOVE_ACCEPTED')
    for argv, role in ((['nft', 'delete', 'table', 'inet', TABLE], 'router'),
                       (['ip', 'route', 'add', 'default', 'via', '10.77.0.2', 'dev', 'veth-a'], 'client')):
        assert command_allowed(role, argv, 'pcp-only', holders)
        assert not command_allowed('witness', argv, 'pcp-only', holders)
    assert command_allowed('router', ['nft', '-f', '-'], 'pcp-only', holders, gate_rules('pcp-only'))
    assert not command_allowed('client', ['nft', '-f', '-'], 'pcp-only', holders, gate_rules('pcp-only'))
    assert not command_allowed('router', ['nft', '-f', '-'], 'pcp-only', holders, 'flush ruleset')
    assert not command_allowed('router', ['nft', 'delete', 'table', 'inet', 'filter'], 'pcp-only', holders)
    assert not command_allowed('router', ['nft', '-f', '-'], 'pcp-only', holders, gate_rules('nat-pmp-only'))
    for bad in ('', 'PCP', 'pcp-only\nflush ruleset', 'all', None):
        try:
            gate_rules(bad)
        except ValueError:
            pass
        else:
            raise AssertionError('INVALID_PROFILE_ACCEPTED')
    for args in ([], ['--allow-owned-protocols', '--profile', 'pcp-only'], ['--allow-d1-long-lease'],
                 ['--owned-child', '1', '2', '3'], ['--owned-child', '3', '3', '4'],
                 ['--allow-owned-protocols', '--owned-child', '3', '3', '4'],
                 ['--allow-owned-protocols', '--owned-child', '3', '4', 'not-an-fd']):
        try:
            parse_args(args)
        except ValueError:
            pass
        else:
            raise AssertionError('INVALID_ARGUMENTS_ACCEPTED')
    numeric_self_checks()
    partial_self_checks()
    def broken(number, name):
        raise RuntimeError('TEST_CASE_FAILURE')
    assert len(matrix(broken)) == 50 and all(case['status'] == 'FAIL' for case in matrix(broken))
    assert CLEANUP_ORDER == ('nodes', 'leases', 'gate', 'daemon', 'holders', 'fds')
    # The actual finally block must retain the same sequence on partial setup failure.
    calls = []
    with tempfile.TemporaryDirectory() as temporary, \
            patch.object(f, 'preflight', side_effect=RuntimeError('TEST_SETUP_FAILURE')), \
            patch.object(f, 'cleanup', side_effect=lambda *_: calls.append('cleanup') or
                         {'reaped': True, 'error': None}):
        result = run_case(1, 'pcp-only', Path(temporary))
    assert result['cleanup_order'] == list(CLEANUP_ORDER) and calls == ['cleanup', 'cleanup']
    assert result['failures'] and result['status'] == 'FAIL'
    print(json.dumps({'status': 'SELF_CHECK_OK', 'profiles': list(PROFILES), 'network_used': False}))
    return 0


def main():
    signal.signal(signal.SIGTERM, gw.interrupt)
    try:
        mode, descriptors = parse_args(sys.argv[1:])
    except ValueError as error:
        raise SystemExit(str(error)) from None
    if mode == '--self-check':
        return self_check()
    if mode == '--owned-child':
        return owned_main(descriptors)
    return outer_main()


if __name__ == '__main__':
    raise SystemExit(main())
