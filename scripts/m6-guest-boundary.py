#!/usr/bin/env python3
"""Bounded owned Guest negative/lifecycle development suite; NOT_COMPLETE acceptance."""

import argparse
import errno
import hashlib
import importlib.util
import json
import select
import socket
import struct
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location('m6_guest', Path(__file__).with_name('m6-guest.py'))
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)
base = guest.base
require = base.require
SIZE = 65536
UNSUPPORTED = ['emergency epoch', 'service revocation', 'TTL expiry',
               'Consent revision/nonce replay', 'physical/native acceptance', 'full M6-05 acceptance']


def bounded_grant(public, identity, epoch, caps, budget=8 * 1024 * 1024):
    body = guest.grant(public, identity, epoch, caps, budget=budget)
    require(len(caps) == 2 and len(body) == 298 and body[126:128] == b'\x00\x02'
            and body[112:114] == struct.pack('>H', 8)
            and int.from_bytes(body[118:126], 'big') == budget, 'FROZEN_GRANT_LAYOUT')
    return body[:112] + struct.pack('>H', 2) + body[114:]


def negative_result(data, error=None, retired=False):
    if data:
        return None
    if error is None:
        return 'noData'
    if isinstance(error, TimeoutError):
        return 'timeout'
    if retired and error.errno == errno.ENETUNREACH:
        return 'retired_route_absent'
    return {errno.ECONNREFUSED: 'refused', errno.ECONNRESET: 'reset'}.get(error.errno)


def reject(address, port, retired=False):
    guest.child_scope(address, port)
    begun = time.monotonic()
    data, error = b'', None
    try:
        with socket.create_connection((address, port), timeout=1) as stream:
            stream.settimeout(max(0.001, 1 - (time.monotonic() - begun)))
            data = stream.recv(16)
    except OSError as caught:
        error = caught
    outcome = negative_result(data, error, retired)
    require(outcome is not None, 'NEGATIVE_BUSINESS_LABEL_OR_UNEXPECTED_ERROR')
    print(json.dumps({'event': 'rejected', 'outcome': outcome,
                      'business_bytes': len(data), 'deadline_seconds': 1}), flush=True)


def hold(address, port):
    guest.child_scope(address, port)
    require(port == 8080, 'HOLD_FORWARD_ONLY')
    data = b'g' * SIZE
    with socket.create_connection((address, port), timeout=1) as stream:
        stream.settimeout(2)
        label = base.receive(stream, 16)
        require(label == b'backend-1'.ljust(16, b' '), 'HOLD_ACTUAL_BACKEND_REQUIRED')
        stream.sendall(data)
        print(json.dumps({'event': 'hold_open', 'backend': 'backend-1'}), flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], 5)
        require(bool(ready), 'HOLD_CONTROL_DEADLINE')
        require(sys.stdin.read(1) == '', 'HOLD_RELEASE_REQUIRES_EOF')
        stream.shutdown(socket.SHUT_WR)
        row = base.verify(label + base.receive(stream, 40), data)
        require(stream.recv(1) == b'', 'HOLD_REVERSE_FIN_REQUIRED')
        print(json.dumps({'event': 'hold_done', **row}), flush=True)


def budget_client(address, port):
    guest.child_scope(address, port)
    require(port == 8080, 'BUDGET_FORWARD_ONLY')
    data, reply, outcome = b'g' * SIZE, b'', None
    try:
        with socket.create_connection((address, port), timeout=1) as stream:
            stream.settimeout(2)
            stream.sendall(data)
            stream.shutdown(socket.SHUT_WR)
            reply = base.receive(stream, 56)
            complete = (len(reply) == 56 and reply[16:48] == hashlib.sha256(data).digest()
                        and int.from_bytes(reply[48:], 'big') == SIZE)
            require(not complete, 'BUDGET_FULL_REPLY_FORBIDDEN')
            outcome = 'incomplete_eof'
    except OSError as error:
        if isinstance(error, (ConnectionResetError, ConnectionRefusedError, ConnectionAbortedError, BrokenPipeError)) or error.errno == errno.ENETUNREACH:
            outcome = type(error).__name__
        else:
            raise
    # A timeout is not proof of exhausted credit, even after a partial delivery.
    require(outcome is not None, 'BUDGET_EXPLICIT_CLOSE_REQUIRED')
    print(json.dumps({'event': 'budget_incomplete', 'outcome': outcome,
                      'reply_bytes': len(reply)}), flush=True)


def scenario(ctx):
    running, keepers = ctx['running'], ctx['keepers']
    work, output, report = ctx['work'], ctx['output'], ctx['report']
    public, actors = ctx['public'], ctx['actors']
    cases = report['cases']
    report.update(component='guest', acceptance='NOT_COMPLETE', native=False,
                  public_deployment_allowed=False, unsupported_cases=UNSUPPORTED)
    script = str(Path(__file__).resolve())
    member = public['members'][1]
    state = work / 'state-1' / 'service' / 'm6.state'
    serial = 0
    guests = {}

    def spawn(args, name):
        actor = base.Actor(args, output, name)
        actors.append(actor)
        return actor

    def publish(body, op='policy'):
        return running[0].command({'op': op, 'body': body.hex(),
                                   'expires': int(time.time()) + 120}, op)['id']

    def status(name):
        row = guests[name]['actor'].command({'op': 'status'}, 'guest_status')
        report['latest_guest_' + name] = row
        require(row['ordinary_member_node_created'] is False, 'GUEST_PROMOTED')
        return row

    def host():
        row = running[1].command({'op': 'guest_status'}, 'guest_host_status')
        report['latest_host_status'] = row
        return row

    def bindings(name, row=None):
        return [b for b in (host() if row is None else row)['bindings']
                if b['guest'] == guests[name]['key']['guest']]

    def ready(name, directions):
        def check():
            row = status(name)
            caps = row['caps']
            forward = [c for c in caps if c['direction'] == 2]
            reverse = [c for c in caps if c['direction'] == 3]
            host_forward = [b for b in bindings(name) if b['direction'] == 2]
            return row if (sorted(c['direction'] for c in caps) == sorted(directions)
                           and all(c['ready'] for c in caps)
                           and all(c['healthy_backends'] == 2 for c in reverse)
                           and (not forward or (len(host_forward) == 1
                                and host_forward[0]['healthy_backends'] == 2))) else None
        return base.wait_until(check, name + ' actual capability READY')

    def cap(name, direction):
        return next(c for c in status(name)['caps'] if c['direction'] == direction)

    def transfer(name, direction, label):
        c = cap(name, direction)
        owner = guests[name]['keeper'] if direction == 2 else keepers[1]
        address, port = (c['member4'], 8080) if direction == 2 else (c['guest4'], 8443)
        row = json.loads(base.checked(base.ns_command(
            owner, sys.executable, '-B', script, '--client', address, str(port), str(SIZE))))
        require(row['bytes'] == SIZE and row['backend'] ==
                ('backend-1' if direction == 2 else 'guest-backend'), 'TRANSFER_BACKEND')
        cases[label] = {'type': 'digest_and_both_fin', **row}
        return row

    def denied(owner, address, port, label, retired=False):
        row = json.loads(base.checked(base.ns_command(
            owner, sys.executable, '-B', script, '--retired' if retired else '--reject', address, str(port))))
        require(row['business_bytes'] == 0, 'DENIAL_DELIVERED_BUSINESS')
        cases[label] = {'type': 'bounded_negative', **row}

    def save_config(name, initialize, mapping, bundles=None):
        g = guests[name]
        if bundles is not None:
            g['bundles'] = bundles
        config = {'identity_file': str(g['key_path']),
                  'sequence_file': str(work / (name + '.sequence')),
                  'network': public['network'], 'roots': public['roots'],
                  'initialize': initialize, 'business_pid': g['keeper']['pid'],
                  'business_inode': g['keeper']['inode'], 'duration_seconds': 120,
                  'capabilities': [{'bundle': b, 'endpoint': '127.0.0.1:47823'}
                                   for b in g['bundles']]}
        if mapping:
            config['capabilities'][1].update(local_service=guest.LOCAL, backend='127.0.0.1:8443')
        g['config'].write_text(json.dumps(config))
        g['config'].chmod(0o600)

    def start(name):
        nonlocal serial
        serial += 1
        g = guests[name]
        g['actor'] = spawn([str(ctx['binary']), 'guest', str(g['config'])],
                           name + '-role-' + str(serial))
        g['actor'].wait('guest_ready')

    def bundle(grant_id, bodies):
        base.wait_until(lambda: all(b in state.read_bytes() for b in bodies),
                        'Member1 has all signed policy/Grant records')
        rows = [running[1].command({'op': 'guest_bundle', 'grant': grant_id, 'index': i},
                                  'guest_bundle')['bundle'] for i in range(2)]
        require(all(len(b['tickets']) <= 2 and len(b['policies']) == 2 for b in rows),
                'MINIMAL_GUEST_BUNDLE')
        return rows

    def ordinary():
        rows = [a.command({'op': 'status'}, 'status') for a in running]
        require(all(row['members'] == 3 for row in rows), 'ORDINARY_MEMBERS_CHANGED')
        cases['ordinary_members_latest'] = rows

    v6_backend = spawn(base.ns_command(keepers[1], sys.executable, '-B', script,
                                       '--backend', member['ipv6'], '8080', 'backend-1-v6'),
                       'member-v6-backend')
    v6_backend.wait('backend_ready')
    epoch_body = guest.policy('00' * 16, '00' * 32, 0)
    epoch = publish(epoch_body)
    for name in ('A', 'B'):
        key_path = work / (name + '.id')
        key = json.loads(base.checked([str(ctx['binary']), 'guest-key', public['network'], str(key_path)]))
        resource = running[0].command({'op': 'guest_resource', 'guest': key['guest'],
                                      'local_service': guest.LOCAL}, 'guest_resource')['id']
        bodies = [epoch_body, guest.policy(public['service']['id'], key['guest'], 2),
                  guest.policy(resource, member['node'], 3)]
        heads = [publish(b) for b in bodies[1:]]
        caps = [guest.capability(public['service']['id'], member['node'], 8080, 2, heads[0]),
                guest.capability(resource, member['node'], 8443, 3, heads[1])]
        body = bounded_grant(key['public'], key['guest'], epoch, caps)
        grant_id = publish(body, 'guest_grant')
        bundles = bundle(grant_id, bodies + [body])
        keeper = spawn(['unshare', '--net', '--', sys.executable, '-B', str(Path(base.__file__)),
                        '--hold'], name + '-keeper')
        info = keeper.wait()
        keepers.append(info)
        base.checked(base.ns_command(info, 'ip', 'link', 'set', 'lo', 'up'))
        backend = spawn(base.ns_command(info, sys.executable, '-B', script, '--backend',
                                       '127.0.0.1', '8443', 'guest-backend'), name + '-backend')
        backend.wait('backend_ready')
        guests[name] = dict(key=key, key_path=key_path, keeper=info, caps=caps,
                            bodies=bodies, grant=grant_id, bundles=bundles,
                            config=work / (name + '.json'))
        save_config(name, True, name == 'A')
        start(name)
    require(guests['A']['key']['guest'] != guests['B']['key']['guest']
            and guests['A']['key']['public'] != guests['B']['key']['public'], 'INDEPENDENT_KEYS')
    cases['01_A_ready'] = ready('A', [2, 3])
    transfer('A', 2, '01_A_forward')
    transfer('A', 3, '01_A_reverse')
    ordinary()
    a_consent = cap('A', 3)['consent']
    require(a_consent is not None, 'A_CONSENT_REQUIRED')
    cases['02_B_forward_only'] = ready('B', [2])
    errors = [json.loads(line) for line in guests['B']['actor'].output]
    mapping_errors = [r for r in errors if r.get('event') == 'guest_cap_error']
    require(any(r.get('reason') == 'BAD_M6_CONFIG_OR_COMMAND' for r in mapping_errors),
            'B_MISSING_MAPPING_ERROR')
    cases['02_missing_mapping_errors'] = mapping_errors
    require(len(bindings('B')) == 1 and bindings('B')[0]['direction'] == 2
            and cap('B', 2)['consent'] is None, 'B_UNCONSENTED_REVERSE_BINDING')
    denied(keepers[1], cap('B', 2)['guest4'], 8443, '02_no_direction_upgrade')
    guests['B']['actor'].stop()
    save_config('B', False, True)
    start('B')
    cases['03_B_mapped_ready'] = ready('B', [2, 3])
    require(cap('B', 3)['consent'] is not None, 'B_NEW_CONSENT_REQUIRED')
    transfer('B', 3, '03_B_reverse')
    ready('A', [2, 3])
    require(cap('A', 3)['consent'] == a_consent, 'A_CONSENT_CHANGED')
    denied(guests['A']['keeper'], cap('A', 2)['member4'], 8081, '04_wrong_target_port')
    ready('A', [2, 3])
    transfer('A', 2, '04_correct_port_survives')
    base.wait_until(lambda: host()['active_flows'] == 0, 'pre-quota flow drain')
    held = spawn(base.ns_command(guests['A']['keeper'], sys.executable, '-B', script,
                                 '--hold', cap('A', 2)['member4'], '8080'), 'A-held-client')
    cases['05_hold_open'] = held.wait('hold_open')
    denied(guests['A']['keeper'], cap('A', 2)['member4'], 8080, '05_quota_extra')
    require(held.process.poll() is None, 'HEALTHY_HOLD_CLOSED_BEFORE_INDEPENDENT_TRANSFER')
    transfer('B', 2, '05_independent_B_quota')
    require(held.process.poll() is None, 'HEALTHY_HOLD_CLOSED')
    held.process.stdin.close()
    cases['05_hold_done'] = held.wait('hold_done', timeout=3)
    base.wait_until(lambda: host()['active_flows'] == 0, 'released quota flow drain')
    begun = time.monotonic()
    cases['06_revoke_B'] = running[2].command(
        {'op': 'revoke', 'kind': 1, 'target': guests['B']['grant']}, 'revoked')
    base.wait_until(lambda: not bindings('B'), 'B Grant bindings revoked', timeout=1)
    elapsed = time.monotonic() - begun
    require(elapsed <= 1, 'REVOCATION_ONE_SECOND_BOUND')
    cases['06_revoke_seconds'] = elapsed
    ready('A', [2, 3])
    transfer('A', 2, '06_A_survives')
    old_b_leaf = cases['03_B_mapped_ready']['caps']
    old_forward = next(c for c in old_b_leaf if c['direction'] == 2)['member4']
    guests['B']['actor'].stop()
    save_config('B', False, True)
    start('B')
    def revoked_attempt():
        row = host()
        return row if row['last_error'] == 'GRANT_REVOKED' and not bindings('B', row) and not status('B')['caps'] else None
    cases['07_current_revocation_refusal'] = base.wait_until(revoked_attempt, 'old bundle refused by current Grant revocation')
    denied(guests['B']['keeper'], old_forward, 8080, '07_revoked_bundle_reconnect', retired=True)
    require(not bindings('B'), 'REVOKED_B_REBOUND')
    status('B')
    ordinary()
    guests['B']['actor'].stop()
    revocation_body = b'\x01' + bytes.fromhex(guests['B']['grant'])
    issuer_state = work / 'state-0' / 'service' / 'm6.state'
    base.wait_until(lambda: revocation_body in issuer_state.read_bytes(), 'issuer learns old Grant revocation before replacement')
    body = bounded_grant(guests['B']['key']['public'], guests['B']['key']['guest'],
                         epoch, guests['B']['caps'], budget=4096)
    new_grant = publish(body, 'guest_grant')
    require(new_grant != guests['B']['grant'], 'BUDGET_GRANT_MUST_BE_NEW')
    guests['B']['grant'] = new_grant
    save_config('B', False, True, bundle(new_grant, guests['B']['bodies'] + [body]))
    start('B')
    ready('B', [2, 3])
    budget_leaf = cap('B', 2)['member4']
    probe = spawn(base.ns_command(guests['B']['keeper'], sys.executable, '-B', script,
                                  '--budget-client', budget_leaf, '8080'), 'B-budget-client')

    def exhausted():
        row = host()
        return row if row['last_error'] == 'GUEST_BUDGET_EXHAUSTED' else None

    cases['08_budget_exhausted'] = base.wait_until(exhausted, 'explicit durable budget exhaustion', timeout=3)
    require(cases['08_budget_exhausted']['enabled'], 'BUDGET_DISABLED_ALL_GUESTS')
    cases['08_incomplete'] = probe.wait('budget_incomplete', timeout=3)
    base.wait_until(lambda: not any(b['direction'] == 2 for b in bindings('B')),
                    'exhausted B forward binding removed', timeout=1)
    guests['B']['actor'].stop()
    save_config('B', False, True)
    start('B')
    ready('B', [2, 3])
    before = host()['rejected']
    again = spawn(base.ns_command(guests['B']['keeper'], sys.executable, '-B', script,
                                  '--budget-client', budget_leaf, '8080'), 'B-budget-reconnect-client')
    cases['08_reconnect_incomplete'] = again.wait('budget_incomplete', timeout=3)
    def reconnect_exhausted():
        row = host()
        return row if (row['last_error'] == 'GUEST_BUDGET_EXHAUSTED' and row['rejected'] > before
                       and not any(b['direction'] == 2 for b in bindings('B', row))) else None
    cases['08_reconnect_account_refusal'] = base.wait_until(reconnect_exhausted, 'same account cannot reset after reconnect', timeout=3)
    require(not any(b['direction'] == 2 for b in bindings('B')), 'BUDGET_RESET_AFTER_RECONNECT')
    ready('A', [2, 3])
    transfer('A', 2, '08_A_survives')
    ordinary()
    cases['scope'] = {'type': 'bounded_development', 'guests': 2, 'owned_namespaces': 5,
                      'payload_per_test': SIZE, 'connection_limit': 2, 'quota_per_cap': 1}


def self_test():
    caps = [guest.capability('01' * 16, '02' * 32, 8080, 2, '03' * 32),
            guest.capability('04' * 16, '02' * 32, 8443, 3, '05' * 32)]
    body = bounded_grant('06' * 32, '07' * 32, '08' * 32, caps, 4096)
    require(len(body) == 298 and body[112:114] == b'\x00\x02'
            and body[118:126] == struct.pack('>Q', 4096)
            and body[128:] == b''.join(sorted(caps)), 'GRANT_OFFSETS_SELF_TEST')
    p = guest.policy('01' * 16, '02' * 32, 2)
    require(len(p) == 54 and p[50:54] == bytes([1, 2, 1, 0]), 'POLICY_SELF_TEST')
    data = b'g' * SIZE
    reply = b'backend-1'.ljust(16, b' ') + hashlib.sha256(data).digest() + struct.pack('>Q', SIZE)
    require(base.verify(reply, data)['bytes'] == SIZE, 'HASH_SELF_TEST')
    require(negative_result(b'') == 'noData'
            and negative_result(b'', TimeoutError()) == 'timeout'
            and negative_result(b'', ConnectionRefusedError(errno.ECONNREFUSED, 'fake')) == 'refused'
            and negative_result(b'', ConnectionResetError(errno.ECONNRESET, 'fake')) == 'reset'
            and negative_result(b'x', TimeoutError()) is None
            and negative_result(b'', OSError(errno.EHOSTUNREACH, 'fake')) is None,
            'NEGATIVE_PREDICATE_SELF_TEST')
    unreachable = OSError(errno.ENETUNREACH, 'fake')
    require(negative_result(b'', unreachable) is None
            and negative_result(b'', unreachable, retired=True) == 'retired_route_absent',
            'ONLY_AUTHORITATIVELY_RETIRED_ROUTE_IS_EXPECTED')
    require(base.requires_graceful_exit(['/tmp/mesh-lab', 'guest', 'cfg'])
            and base.requires_graceful_exit(['/tmp/mesh-lab', 'member', 'cfg'])
            and not base.requires_graceful_exit(['python3', '-B', 'backend.py']),
            'ROLE_EXIT_FAILURE_CANNOT_PASS_CLEANUP')
    print('SELF_TEST PASS; network NOT_EXECUTED; acceptance NOT_COMPLETE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    for flag, count in [('--reject', 2), ('--retired', 2), ('--hold', 2), ('--budget-client', 2),
                        ('--client', 3), ('--backend', 3)]:
        parser.add_argument(flag, nargs=count, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.retired:
        reject(args.retired[0], int(args.retired[1]), retired=True)
        return 0
    for values, function in [(args.reject, reject), (args.hold, hold),
                             (args.budget_client, budget_client)]:
        if values:
            function(values[0], int(values[1]))
            return 0
    if args.client:
        require(int(args.client[2]) == SIZE, 'FIXED_64_KIB_TEST')
        guest.client(args.client[0], int(args.client[1]), SIZE)
        return 0
    if args.backend:
        guest.backend(args.backend[0], int(args.backend[1]), args.backend[2])
        return 0
    if not args.execute:
        print(json.dumps({'status': 'NOT_EXECUTED', 'acceptance': 'NOT_COMPLETE',
                          'native': False, 'public_deployment_allowed': False,
                          'unsupported_cases': UNSUPPORTED}))
        return 0
    if not args.binary or not args.output or not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('--execute requires absolute binary and NEW absolute output')
    result = base.execute(args.binary, args.output, scenario=scenario, configure_member=guest.configure)
    path = args.output / 'result.json'
    report = json.loads(path.read_text())
    report.update(acceptance='NOT_COMPLETE', native=False, public_deployment_allowed=False,
                  guest_identities_retired=report['work_directory_removed'],
                  unsupported_cases=UNSUPPORTED,
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    if result == 0:
        report['status'] = 'PASS_GUEST_BOUNDARY_DEVELOPMENT_NOT_COMPLETE'
    path.write_text(json.dumps(report, indent=2) + '\n')
    return result


if __name__ == '__main__':
    raise SystemExit(main())
