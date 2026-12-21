#!/usr/bin/env python3
"""Explicit bounded Guest owned-kernel development experiment; no cross-host traffic."""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from toml_config import dumps as config_toml

spec = importlib.util.spec_from_file_location('netns_tcp_lab', Path(__file__).with_name('netns-tcp-lab.py'))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require = base.require
PORT = 47823
LOCAL = '73' * 16


def fixed(value, count):
    data = bytes.fromhex(value)
    require(len(data) == count, 'FIXED_WIRE_FIELD_REQUIRED')
    return data


def policy(resource, subject, direction, effect=1, parents=()):
    require(direction in (0, 2, 3) and effect in (1, 2, 3), 'POLICY_SCOPE')
    kind, group, action = (4, 4, 4) if direction == 0 else ((1, 2, 1) if direction == 2 else (2, 1, 1))
    return (bytes([kind]) + fixed(resource, 16) + bytes([group])
            + fixed(subject, 32) + bytes([action, direction, effect, len(parents)])
            + b''.join(fixed(p, 32) for p in sorted(parents)))


def capability(resource, member, port, direction, head):
    require(direction in (2, 3) and port in (8080, 8443), 'CAP_SCOPE')
    return (bytes([1 if direction == 2 else 2]) + fixed(resource, 16)
            + fixed(member, 32) + struct.pack('>HBB', port, 1, direction)
            + fixed(head, 32))


def grant(public, guest, epoch, caps, budget=8 * 1024 * 1024):
    require(1 <= len(caps) <= 4 and len(set(caps)) == len(caps), 'CAP_COUNT_OR_DUPLICATE')
    return (fixed(public, 32) + fixed(guest, 32) + os.urandom(16)
            + fixed(epoch, 32)
            + struct.pack('>HIQBB', 8, 2 * 1024 * 1024, budget, 0, len(caps))
            + b''.join(sorted(caps)))


def child_scope(address, port):
    base.owned_child()
    ip = ipaddress.ip_address(address)
    require(port in (8080, 8081, 8443) and any(
        ip in ipaddress.ip_network(p) for p in ('10.240.0.0/12', 'fd42:7::/64')
        if ip.version == ipaddress.ip_network(p).version
    ), 'FIXED_OWNED_LEAF_REQUIRED')


def client(address, port, length, stress=None):
    child_scope(address, port)
    require(1 <= length <= (4 * 1024 * 1024 if stress else 256 * 1024), 'PAYLOAD_BUDGET')
    require(stress in (None, 'large', 'stall'), 'STRESS_MODE')
    data = (b'!' if stress == 'stall' else b'g') * length
    started = time.monotonic()
    io_deadline = 30 if stress else 8
    with socket.create_connection((address, port), timeout=io_deadline) as stream:
        stream.settimeout(io_deadline)
        sending = time.monotonic()
        stream.sendall(data)
        send_seconds = time.monotonic() - sending
        stream.shutdown(socket.SHUT_WR)
        result = base.verify(base.receive(stream, 56), data)
        require(stream.recv(1) == b'', 'REVERSE_FIN_REQUIRED')
    result['elapsed_seconds'] = time.monotonic() - started
    result['sendall_seconds'] = send_seconds
    print(json.dumps(result), flush=True)


def backend(address, port, label):
    base.owned_child()
    require(label in ('guest-backend', 'backend-1-v6', 'backend-1-v4'), 'BACKEND_ROLE')
    if label == 'guest-backend':
        require(address == '127.0.0.1' and port == 8443, 'GUEST_LOCAL_BACKEND')
    else:
        base.owned_child(address, port)
        require(port == 8080 and ((':' in address) == (label == 'backend-1-v6')), 'MEMBER_BACKEND_FAMILY')
    if label == 'backend-1-v4':
        base.backend(address, port, label, io_timeout=30, restore_window=True)
    else:
        base.backend(address, port, label, io_timeout=8)


def configure(index, config):
    config.pop('exposure_enabled', None)
    if index == 0:
        config['admin_socket'] = str(Path(config['control_socket']).with_name('admin.sock'))
        config['admin_public_key'] = config['management']['root']
    elif index == 1:
        config['guest_bind'] = f'127.0.0.1:{PORT}'


def fixture_admin(ctx):
    control = Path(ctx['running'][0].control_argv[-1])
    signer = ctx['public']['members'][0]['management']['signer_file']
    return [str(ctx['binary']), 'admin', '--socket', str(control.with_name('admin.sock')),
            '--admin-key', signer], signer


def install_guest_pools(ctx):
    admin, signer = fixture_admin(ctx)
    # 沿用 fixture 的池 ID 与租约，把两个 Guest 池放在实验已允许的叶节点网段。
    for pool, cidr in (('03' * 16, '10.240.0.0/24'), ('04' * 16, 'fd42:7::/64')):
        submitted = json.loads(base.checked([*admin, '--json', 'ipam', 'set-pool', '--pool', pool,
                                             '--cidr', cidr, '--kind', 'guest', '--lease-secs', '3600',
                                             '--signer', signer]))
        wait_governance(ctx, submitted['op_id'])


def authorize_guest_resource(ctx, resource):
    admin, signer = fixture_admin(ctx)
    # 保留已有声明，只为当前 Guest resource 新增一项治理策略。
    declaration = base.checked([*admin, 'network', 'export'])
    path = ctx['work'] / f'guest-policy-{resource}.toml'
    with open(path, 'x', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(declaration + f'\n[[guest_policies]]\nresource = "{resource}"\n'
                  'enabled = true\nmax_lease_secs = 120\n')
    plan = json.loads(base.checked([*admin, '--json', 'network', 'plan', str(path)]))
    require(plan['actions'] == [{'type': 'set_guest_policy', 'resource': resource,
                                 'enabled': True, 'max_lease_secs': 120}], 'UNEXPECTED_GUEST_POLICY_PLAN')
    submitted = json.loads(base.checked([*admin, '--json', 'network', 'apply', str(path), '--signer', signer]))
    require(len(submitted['operations']) == 1, 'GUEST_POLICY_NOT_SUBMITTED')
    wait_governance(ctx, submitted['operations'][0]['op_id'])


def wait_governance(ctx, op):
    running = ctx['running']
    control = running[0].control_argv[-1]

    def committed():
        row = json.loads(base.checked([str(ctx['binary']), 'admin', '--json', '--socket', control,
                                       'governance', 'op-status', op]))
        return row['commit']['commit_id'] if row['state'] == 'committed' else None

    head = base.wait_until(committed, f'Guest fixture governance commit {op}')

    def materialized():
        states = [actor.command('local.config_status', 'config_status') for actor in running]
        return all(row['head_id'] == head and row['acl_materialized'] for row in states)

    base.wait_until(materialized, f'Guest fixture governance materialized on all Members: {op}')


def guest_bundle(actor, grant_id, index):
    def active():
        try:
            return actor.command('local.guest_bundle', 'guest_bundle',
                                 {'grant': grant_id, 'index': index})['bundle']
        except RuntimeError as error:
            if str(error) not in ('MEMBER_COMMAND:MANAGEMENT_GUEST_ADDRESS_PENDING',
                                  'MEMBER_COMMAND:GUEST_MANAGEMENT_UNAVAILABLE'):
                raise
            return None

    bundle = base.wait_until(active, f'Guest Grant {grant_id} capability {index} ACTIVE addresses')
    require('guest_addresses' in bundle, 'BUNDLE_MISSING_ACTIVE_ADDRESSES')
    return bundle


def scenario(ctx, faults=False):
    running, keepers, public = ctx['running'], ctx['keepers'], ctx['public']
    output, work, actors, report = ctx['output'], ctx['work'], ctx['actors'], ctx['report']
    cases = report['cases']
    report['component'] = 'guest'
    script = str(Path(__file__).resolve())
    base_script = str(Path(base.__file__).resolve())
    key_path = work / 'guest.id'
    key = json.loads(base.checked([
        str(ctx['binary']), 'guest', 'key-create', '--json', public['network'], str(key_path)
    ]))
    guest = key['guest']
    resource = running[0].command(
        'local.guest_resource', 'guest_resource',
        {'guest': guest, 'local_service': LOCAL},
    )['id']
    install_guest_pools(ctx)
    authorize_guest_resource(ctx, resource)
    member = public['members'][1]

    def publish(body):
        return running[0].command(
            'local.policy', 'policy',
            {'body': body.hex(), 'expires': int(time.time()) + 150},
        )['id']

    epoch_body = policy('00' * 16, '00' * 32, 0)
    forward_body = policy(public['service']['id'], guest, 2)
    reverse_body = policy(resource, member['node'], 3)
    epoch, forward, reverse = [publish(body) for body in (epoch_body, forward_body, reverse_body)]
    caps = [
        capability(public['service']['id'], member['node'], 8080, 2, forward),
        capability(resource, member['node'], 8443, 3, reverse),
    ]
    body = grant(key['public'], guest, epoch, caps, budget=(64 if faults else 8) * 1024 * 1024)
    grant_id = running[0].command(
        'local.guest_grant', 'guest_grant',
        {'body': body.hex(), 'expires': int(time.time()) + 120},
    )['id']
    state = work / 'state-1' / 'service' / 'service.state'
    base.wait_until(lambda: all(
        part in state.read_bytes() for part in (epoch_body, forward_body, reverse_body, body)
    ), 'Guest signed grant and ACL gossip')
    bundles = [guest_bundle(running[1], grant_id, i) for i in range(2)]
    require(all(len(b['tickets']) <= 2 and len(b['policies']) == 2 for b in bundles),
            'GUEST_DIRECTORY_DISCLOSURE')
    if faults:
        original = next(a for a in actors if a.name == 'backend-1')
        require(original.process.poll() is None, 'ORIGINAL_BACKEND_ALREADY_EXITED')
        original.process.terminate()
        original.process.wait(timeout=3)
        calibrated = base.Actor(base.ns_command(keepers[1], sys.executable, '-B', script,
                              '--backend', member['ipv4'], '8080', 'backend-1-v4'),
                              output, 'member-v4-calibrated-backend')
        actors.append(calibrated)
        cases['calibrated_backend'] = calibrated.wait('backend_ready')
    cases['minimal_bundle'] = {
        'member_proofs': [len(b['tickets']) for b in bundles],
        'policy_proofs': [len(b['policies']) for b in bundles],
    }
    keeper = base.Actor([
        'unshare', '--net', '--', sys.executable, '-B', base_script, '--hold'
    ], output, 'guest-keeper')
    actors.append(keeper)
    info = keeper.wait()
    keepers.append(info)
    base.checked(base.ns_command(info, 'ip', 'link', 'set', 'lo', 'up'))
    backend = base.Actor(base.ns_command(
        info, sys.executable, '-B', script, '--backend', '127.0.0.1', '8443', 'guest-backend'
    ), output, 'guest-backend')
    actors.append(backend)
    backend.wait('backend_ready')
    v6_backend = base.Actor(base.ns_command(
        keepers[1], sys.executable, '-B', script, '--backend',
        member['ipv6'], '8080', 'backend-1-v6'
    ), output, 'member-v6-backend')
    actors.append(v6_backend)
    v6_backend.wait('backend_ready')
    fault_actor = None
    endpoint_port = PORT
    if faults:
        endpoint_port = 47824
        fault_actor = base.Actor(base.ns_command(
            keepers[1], sys.executable, '-B', str(Path(__file__).with_name('carrier-loss-proxy.py')), '--serve'
        ), output, 'carrier-loss')
        actors.append(fault_actor)
        cases['loss_helper'] = fault_actor.wait('carrier_fault_ready')
    config = {
        'identity_file': str(key_path), 'sequence_file': str(work / 'guest.sequence'),
        'network': public['network'], 'roots': public['roots'], 'initialize': True,
        'business_pid': info['pid'], 'business_inode': info['inode'],
        'duration_seconds': 120,
        'capabilities': [
            {'bundle': bundles[0], 'endpoint': f'127.0.0.1:{endpoint_port}'},
            {'bundle': bundles[1], 'endpoint': f'127.0.0.1:{endpoint_port}',
             'local_service': LOCAL, 'backend': '127.0.0.1:8443'},
        ],
    }
    path = work / 'guest.toml'
    path.write_text(config_toml(config), encoding='utf-8')
    path.chmod(0o600)
    actor = base.Actor(base.ns_command(keepers[1], str(ctx['binary']), 'guest', 'run', '--json', str(path)), output, 'guest')
    actors.append(actor)
    cases['guest_process'] = actor.wait('guest_ready')

    def active():
        row = actor.command({'op': 'status'}, 'guest_status')
        report['latest_guest_status'] = row
        if len(row['caps']) == 2 and all(c['ready'] for c in row['caps']):
            return row if next(c for c in row['caps'] if c['direction'] == 3)['healthy_backends'] == 2 else None
        return None

    status = base.wait_until(active, 'both Guest kernel leaf directions')
    cases['active_guest'] = status
    host = running[1].command('local.guest_status', 'guest_host_status')
    cases['active_member'] = host
    require(len(host['bindings']) == 2 and host['enabled'], 'HOST_NOT_AUTHENTICATED')
    host = base.wait_until(lambda: (
        row if any(b['direction'] == 2 and b['healthy_backends'] == 2 for b in row['bindings']) else None
    ) if (row := running[1].command('local.guest_status', 'guest_host_status')) else None,
        'authorized Member leaf backend health')
    cases['healthy_member'] = host
    cases['live_carrier_sockets'] = base.checked(base.ns_command(
        keepers[1], 'ss', '-H', '-tnp',
        '( sport = :47823 or dport = :47823 or sport = :47824 or dport = :47824 )'))


    def transfer(keeper, cap, target, port, name):
        raw = base.checked(base.ns_command(
            keeper, sys.executable, '-B', script, '--client', cap[target], str(port), '65536'
        ))
        cases[name] = json.loads(raw)

    forward_cap = next(c for c in status['caps'] if c['direction'] == 2)
    reverse_cap = next(c for c in status['caps'] if c['direction'] == 3)
    transfer(info, forward_cap, 'member4', 8080, 'guest_to_member_v4')
    if faults:
        def recovered():
            row = fault_actor.command({'op': 'status'}, 'carrier_fault_status')
            report['latest_fault_status'] = row
            return row if row['drop_count'] > 0 and row['windows_finished'] == 1 and row['member_retransmission_candidates'] > 0 and row['acks_forwarded_after_window'] > 0 else None
        cases['loss_window_recovered'] = base.wait_until(recovered, 'opaque DATA loss and kernel TCP retransmission recovery', timeout=8)
        transfer(info, forward_cap, 'member4', 8080, 'same_cap_after_loss')
        require(any(c['index'] == forward_cap['index'] and c['ready'] for c in actor.command({'op': 'status'}, 'guest_status')['caps']), 'LOSS_RETIRED_VALID_CAP')

    transfer(info, forward_cap, 'member6', 8080, 'guest_to_member_v6')
    transfer(keepers[1], reverse_cap, 'guest4', 8443, 'member_to_guest_v4')
    transfer(keepers[1], reverse_cap, 'guest6', 8443, 'member_to_guest_v6')
    if faults:
        for mode in ('large', 'stall'):
            raw = base.checked(base.ns_command(info, sys.executable, '-B', script, '--stress-client', forward_cap['member4'], '8080', mode))
            row = json.loads(raw)
            require(row['bytes'] == 4 * 1024 * 1024, 'LARGE_FILE_SIZE')
            require(row['elapsed_seconds'] >= (3 if mode == 'stall' else 2.5), 'RATE_OR_STALL_BOUND')
            cases[mode + '_four_mib'] = row
        events = [json.loads(line) for line in calibrated.output]
        starts = [row for row in events if row.get('event') == 'stall_started']
        finishes = [row for row in events if row.get('event') == 'stall_finished']
        require(len(starts) == len(finishes) == 1, 'EXPLICIT_STALL_EVENTS_REQUIRED')
        require(finishes[0]['elapsed_seconds'] >= 3 and finishes[0]['window_restored']
                and starts[0]['rcvbuf_before'] == finishes[0]['rcvbuf_after']
                and starts[0]['rcvbuf_paused'] <= 8192, 'BOUNDED_STALL_WINDOW_NOT_RESTORED')
        cases['explicit_backend_stall'] = {'started': starts[0], 'finished': finishes[0]}
        cases['guest_after_stress'] = actor.command({'op': 'status'}, 'guest_status')
        cases['member_after_stress'] = running[1].command('local.guest_status', 'guest_host_status')
        cases['loss_final'] = fault_actor.command({'op': 'status'}, 'carrier_fault_status')

    for keeper, name in [(info, 'guest'), (keepers[1], 'member')]:
        cases[name + '_owned_leaf_addresses'] = json.loads(base.checked(base.ns_command(
            keeper, 'ip', '-j', 'address', 'show', 'dev', 'bee-guest0'
        )))
        for family in (4, 6):
            cases[f'{name}_owned_leaf_routes{family}'] = json.loads(base.checked(base.ns_command(
                keeper, 'ip', *(['-6'] if family == 6 else []), '-j', 'route', 'show', 'dev', 'bee-guest0'
            )))
    begun = time.monotonic()
    tightened = policy(public['service']['id'], guest, 2, 2, [forward])
    cases['direction_revoke'] = running[2].command(
        'local.policy', 'policy',
        {'body': tightened.hex(), 'expires': int(time.time()) + 90},
    )

    def forward_gone():
        row = running[1].command('local.guest_status', 'guest_host_status')
        return row if len(row['bindings']) == 1 and row['bindings'][0]['direction'] == 3 else None

    cases['independent_direction_remaining'] = base.wait_until(
        forward_gone, 'single direction revoked', timeout=1
    )
    cases['direction_revoke_seconds'] = time.monotonic() - begun
    require(cases['direction_revoke_seconds'] <= 1, 'REVOCATION_ONE_SECOND_BOUND')
    transfer(keepers[1], reverse_cap, 'guest4', 8443, 'reverse_survives_forward_revoke')
    cases['local_stop'] = actor.command({
        'op': 'stop_cap', 'index': reverse_cap['index']
    }, 'guest_cap_stopped')

    def none_left():
        row = running[1].command('local.guest_status', 'guest_host_status')
        return row if not row['bindings'] else None

    cases['all_guest_paths_closed'] = base.wait_until(
        none_left, 'explicit local Consent stop', timeout=1
    )
    cases['ordinary_members_unchanged'] = running[1].command('local.status', 'status')
    require(cases['ordinary_members_unchanged']['members'] == 3, 'GUEST_BECAME_MEMBER')
    try:
        actor.command({'op': 'policy', 'body': forward_body.hex(),
                       'expires': int(time.time()) + 30}, 'policy')
    except RuntimeError as error:
        require('GUEST_COMMAND_NOT_ALLOWED' in str(error), 'WRONG_GUEST_ADMIN_REFUSAL')
        cases['guest_no_acl_command'] = str(error)
    else:
        raise RuntimeError('GUEST_ADMIN_ESCALATION')
    report['guest_scope'] = 'one keyed Guest, dual-stack real kernel TCP; opaque frame loss and 4MiB stress' if faults else 'one keyed Guest, dual-stack real kernel TCP'
    report['guest_scope'] += '; not A11-A15 complete or physical/native'
    report['fault_profile'] = faults
    if faults:
        report['fault_driver_sha256'] = hashlib.sha256(Path(__file__).with_name('carrier-loss-proxy.py').read_bytes()).hexdigest()
    report['guest_key_path_for_cleanup'] = str(key_path)


def self_test():
    cap = capability('01' * 16, '02' * 32, 8080, 2, '03' * 32)
    require(len(cap) == 85 and len(policy('01' * 16, '02' * 32, 2)) == 54, 'FROZEN_WIDTHS')
    require(len(grant('01' * 32, '02' * 32, '03' * 32, [cap])) == 213, 'GRANT_PREFIX')
    config = {'exposure_enabled': True, 'control_socket': '/tmp/member.sock',
              'management': {'root': '01' * 32}}
    configure(0, config)
    require('exposure_enabled' not in config and 'guest_bind' not in config, 'DEFAULT_NO_LISTENER')
    require(config['admin_socket'] == '/tmp/admin.sock' and config['admin_public_key'] == '01' * 32,
            'FIXTURE_GOVERNANCE_ADMIN')
    config = {}
    configure(1, config)
    require(config == {'guest_bind': f'127.0.0.1:{PORT}'}, 'FIXED_CARRIER')
    original_backend, original_guard = base.backend, base.owned_child
    calls = []
    try:
        base.backend = lambda *args, **kwargs: calls.append((args, kwargs))
        base.owned_child = lambda *args: None
        backend('127.0.0.1', 8443, 'guest-backend')
        backend('fd42:6::1', 8080, 'backend-1-v6')
    finally:
        base.backend, base.owned_child = original_backend, original_guard
    require(len(calls) == 2 and all(call[1] == {'io_timeout': 8} for call in calls),
            'GUEST_BACKEND_EIGHT_SECOND_DEADLINE')
    class FakeSocket:
        def __init__(self):
            self.window = 131072
        def getsockopt(self, *args):
            return self.window
        def setsockopt(self, level, option, value):
            self.window = 2 * value
    waits = []
    class FakeEvent:
        def wait(self, seconds):
            waits.append(seconds)
    original_event = base.threading.Event
    try:
        base.threading.Event = FakeEvent
        for restore in (False, True):
            stream = FakeSocket()
            with contextlib.redirect_stdout(io.StringIO()):
                base.pause_receive(stream, 'self-test', restore)
            require(stream.window == (131072 if restore else 8192), 'RECEIVE_WINDOW_RESTORE')
    finally:
        base.threading.Event = original_event
    require(waits == [3, 3], 'STALL_NOT_SHORTENED')
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--faults', action='store_true')
    parser.add_argument('--stress-client', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--client', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--backend', nargs=3, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.stress_client:
        client(args.stress_client[0], int(args.stress_client[1]), 4 * 1024 * 1024, args.stress_client[2])
        return 0
    if args.client:
        client(args.client[0], int(args.client[1]), int(args.client[2]))
        return 0
    if args.backend:
        backend(args.backend[0], int(args.backend[1]), args.backend[2])
        return 0
    if not args.execute or not args.binary or not args.output or not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('explicit --execute with absolute binary and NEW output required')
    result = base.execute(args.binary, args.output, scenario=lambda ctx: scenario(ctx, args.faults), configure_member=configure)
    report_path = args.output / 'result.json'
    report = json.loads(report_path.read_text())
    key = report.get('guest_key_path_for_cleanup')
    report['guest_identity_retired'] = report['work_directory_removed'] and (key is None or not Path(key).exists())
    report['driver_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    return result


if __name__ == '__main__':
    raise SystemExit(main())
