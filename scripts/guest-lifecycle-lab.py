#!/usr/bin/env python3
"""Bounded owned Guest negative/lifecycle development suite; NOT_COMPLETE acceptance."""

import argparse
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import select
import socket
import struct
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location('guest_kernel_lab', Path(__file__).with_name('guest-kernel-lab.py'))
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)
base = guest.base
require = base.require
SIZE = 65536
UNSUPPORTED = ['Consent revision/nonce replay', 'physical/native validation']


def bounded_grant(public, identity, epoch, caps, budget=8 * 1024 * 1024):
    body = guest.grant(public, identity, epoch, caps, budget=budget)
    require(len(caps) in (1, 2) and len(body) == 128 + 85 * len(caps)
            and body[126:128] == bytes([0, len(caps)])
            and body[112:114] == struct.pack('>H', 8)
            and int.from_bytes(body[118:126], 'big') == budget, 'FROZEN_GRANT_LAYOUT')
    return body[:112] + struct.pack('>H', len(caps)) + body[114:]


def watch_close(address, port, seconds):
    guest.child_scope(address, port)
    require(port in (8080, 8443) and seconds in (2, 20), 'WATCH_SCOPE')
    expected = 'backend-1' if port == 8080 else 'guest-backend'
    with socket.create_connection((address, port), timeout=1) as stream:
        stream.settimeout(1)
        require(base.receive(stream, 16) == expected.encode().ljust(16, b' '),
                'WATCH_ACTUAL_BACKEND_REQUIRED')
        print(json.dumps({'event': 'watch_open', 'backend': expected}), flush=True)
        stream.settimeout(seconds)
        try:
            require(stream.recv(1) == b'', 'WATCH_UNEXPECTED_BUSINESS_DATA')
            outcome = 'eof'
        except (ConnectionResetError, ConnectionAbortedError) as error:
            outcome = type(error).__name__
        print(json.dumps({'event': 'watch_closed', 'outcome': outcome,
                          'wall_closed': time.time(), 'monotonic_closed': time.monotonic()}), flush=True)


def closed_in_time(row, begun=None, expires=None):
    if expires is not None:
        return expires - 0.1 <= row['wall_closed'] <= expires + 1
    return 0 <= row['monotonic_closed'] - begun <= 1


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
                  unsupported_cases=UNSUPPORTED)
    script = str(Path(__file__).resolve())
    member = public['members'][1]
    state = work / 'state-1' / 'service' / 'service.state'
    serial = 0
    guests = {}

    def spawn(args, name):
        actor = base.Actor(args, output, name)
        actors.append(actor)
        return actor

    def publish(body, op='policy', expires=None):
        return running[0].command(
            'local.' + op, op,
            {'body': body.hex(),
             'expires': int(time.time()) + 120 if expires is None else expires},
        )['id']

    def status(name):
        row = guests[name]['actor'].command({'op': 'status'}, 'guest_status')
        report['latest_guest_' + name] = row
        require(row['ordinary_member_node_created'] is False, 'GUEST_PROMOTED')
        return row

    def host():
        row = running[1].command('local.guest_status', 'guest_host_status')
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
            config['capabilities'][-1].update(local_service=guest.LOCAL, backend='127.0.0.1:8443')
        g['config'].write_text(guest.config_toml(config), encoding='utf-8')
        g['config'].chmod(0o600)

    def start(name):
        nonlocal serial
        serial += 1
        g = guests[name]
        g['actor'] = spawn(base.ns_command(keepers[1], str(ctx['binary']), 'guest', 'run', '--json',
                                            str(g['config'])), name + '-role-' + str(serial))
        g['actor'].wait('guest_ready')

    def bundle(grant_id, bodies, count=2):
        base.wait_until(lambda: all(b in state.read_bytes() for b in bodies),
                        'Member1 has all signed policy/Grant records')
        rows = [guest.guest_bundle(running[1], grant_id, i) for i in range(count)]
        require(all((len(b['tickets']) <= 2 and len(b['policies']) == 2) if count == 2
                    else (len(b['tickets']) == 3 and len(b['policies']) == 4) for b in rows),
                'MINIMAL_GUEST_BUNDLE')
        return rows

    def ordinary():
        rows = [a.command('local.status', 'status') for a in running]
        require(all(row['members'] == 3 for row in rows), 'ORDINARY_MEMBERS_CHANGED')
        cases['ordinary_members_latest'] = rows

    v6_backend = spawn(base.ns_command(keepers[1], sys.executable, '-B', script,
                                       '--backend', member['ipv6'], '8080', 'backend-1-v6'),
                       'member-v6-backend')
    v6_backend.wait('backend_ready')
    guest.install_guest_pools(ctx)
    epoch_body = guest.policy('00' * 16, '00' * 32, 0)
    epoch = publish(epoch_body)
    for name in ('A', 'B'):
        key_path = work / (name + '.id')
        key = json.loads(base.checked([str(ctx['binary']), 'guest', 'key-create', '--json', public['network'], str(key_path)]))
        resource = running[0].command(
            'local.guest_resource', 'guest_resource',
            {'guest': key['guest'], 'local_service': guest.LOCAL},
        )['id']
        guest.authorize_guest_resource(ctx, resource)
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
        guests[name] = {'key': key, 'key_path': key_path, 'keeper': info, 'caps': caps,
                        'bodies': bodies, 'grant': grant_id, 'bundles': bundles,
                        'config': work / (name + '.toml')}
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
    require(any(r.get('reason') == 'BAD_SERVICE_CONFIG_OR_COMMAND' for r in mapping_errors),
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
        'local.revoke', 'revoked',
        {'kind': 1, 'target': guests['B']['grant']})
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
    issuer_state = work / 'state-0' / 'service' / 'service.state'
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

    def watch(name, direction, label, seconds=2):
        c = cap(name, direction)
        owner = guests[name]['keeper'] if direction == 2 else keepers[1]
        address, port = (c['member4'], 8080) if direction == 2 else (c['guest4'], 8443)
        actor = spawn(base.ns_command(owner, sys.executable, '-B', script, '--watch-close',
                                       address, str(port), str(seconds)), label + '-watch')
        cases[label + '_open'] = actor.wait('watch_open', timeout=2)
        return actor, address, port, owner

    def closed(watching, label, begun=None, expires=None):
        row = watching[0].wait('watch_closed', timeout=21 if expires is not None else 2)
        require(closed_in_time(row, begun, expires), 'WATCH_CLOSE_TIME_BOUND:' + label)
        cases[label] = {'type': 'established_flow_closed', 'trigger_monotonic': begun,
                        'expected_expires': expires, **row}

    def refused_current(name, reason, remaining=()):
        def check():
            row = host()
            return row if (row['last_error'] == reason
                           and sorted(b['direction'] for b in bindings(name, row)) == sorted(remaining)
                           and sorted(c['direction'] for c in status(name)['caps']) == sorted(remaining)) else None
        return base.wait_until(check, name + ' current refusal ' + reason, timeout=2)

    # Keep the reverse DENY; subsequent A Grants intentionally carry only its forward cap.
    reverse_raw = guests['A']['caps'][1]
    reverse_watch = watch('A', 3, '09_reverse')
    deny_body = guest.policy(reverse_raw[1:17].hex(), member['node'], 3, 2,
                             [reverse_raw[-32:].hex()])
    begun = time.monotonic()
    cases['09_reverse_deny'] = running[2].command(
        'local.policy', 'policy',
        {'body': deny_body.hex(), 'expires': int(time.time()) + 120})
    closed(reverse_watch, '09_reverse_closed', begun)
    refusal = refused_current('A', 'GUEST_CAP_POLICY_NOT_CURRENT', [2])
    cases['09_current_policy_refusal'] = refusal
    # 同一快照中检查撤销范围，避免把两次查询之间的短暂停顿当作其他链路退役。
    require(sorted((b['guest'], b['direction']) for b in refusal['bindings']) == sorted([
        (guests['A']['key']['guest'], 2), (guests['B']['key']['guest'], 3)]), 'DIRECTION_DENY_SCOPE')
    transfer('A', 2, '09_A_forward_survives')
    denied(reverse_watch[3], reverse_watch[1], reverse_watch[2], '09_old_reverse_refused', retired=True)

    forward_watch = watch('A', 2, '10_A_forward')
    b_reverse_watch = watch('B', 3, '10_B_reverse')
    epoch_revoke_body = guest.policy('00' * 16, '00' * 32, 0, 3, [epoch])
    begun = time.monotonic()
    epoch_revoke = running[2].command(
        'local.policy', 'policy',
        {'body': epoch_revoke_body.hex(), 'expires': int(time.time()) + 120},
    )['id']
    cases['10_epoch_revoke'] = epoch_revoke
    closed(forward_watch, '10_A_closed', begun)
    closed(b_reverse_watch, '10_B_closed', begun)
    base.wait_until(lambda: not host()['bindings'] and not status('A')['caps']
                    and not status('B')['caps'], 'emergency clears both Guests', timeout=1)
    cases['10_ordinary_node_ip'] = json.loads(base.checked(base.ns_command(
        keepers[0], sys.executable, '-B', str(Path(base.__file__)), '--client',
        member['ipv4'], '8080', '1', str(SIZE))))
    require(cases['10_ordinary_node_ip'][0]['bytes'] == SIZE
            and cases['10_ordinary_node_ip'][0]['backend'] == 'backend-1', 'EMERGENCY_BROKE_MEMBER_TCP')
    ordinary()

    base.wait_until(lambda: epoch_revoke_body in issuer_state.read_bytes(), 'issuer learns emergency epoch')
    restored_body = guest.policy('00' * 16, '00' * 32, 0, 1, [epoch_revoke])
    new_epoch = publish(restored_body)
    base.wait_until(lambda: restored_body in state.read_bytes(), 'restored epoch reaches Host')
    guests['A']['actor'].stop()
    save_config('A', False, True)
    start('A')
    cases['11_old_epoch_refusal'] = refused_current('A', 'GUEST_EPOCH_NOT_CURRENT')
    require(not host()['bindings'], 'RESTORED_EPOCH_REVIVED_OLD_GRANTS')
    denied(forward_watch[3], forward_watch[1], 8080, '11_old_bundle_refused', retired=True)

    def single_grant(name, direction, ttl):
        g = guests[name]
        g['actor'].stop()
        raw = g['caps'][0 if direction == 2 else 1]
        body = bounded_grant(g['key']['public'], g['key']['guest'], new_epoch, [raw])
        expires = int(time.time()) + ttl
        grant_id = publish(body, 'guest_grant', expires=expires)
        # Exactly the epoch's three causal facts and this cap's current head are necessary.
        proofs = [epoch_body, epoch_revoke_body, restored_body,
                  g['bodies'][1 if direction == 2 else 2], body]
        rows = bundle(grant_id, proofs, count=1)
        g.update(grant=grant_id, current_body=body, expires=expires)
        save_config(name, False, direction == 3, rows)
        start(name)
        ready(name, [direction])
        return expires

    short_expires = single_grant('A', 2, 15)
    transfer('A', 2, '12_short_grant_positive')
    base.wait_until(lambda: host()['active_flows'] == 0, 'short Grant positive drains')
    ttl_watch = watch('A', 2, '12_TTL', seconds=20)
    require(time.time() < short_expires, 'TTL_WATCH_STARTED_TOO_LATE')
    closed(ttl_watch, '12_TTL_closed', expires=short_expires)
    base.wait_until(lambda: not bindings('A'), 'expired Grant binding removed', timeout=1)
    cases['12_expires'] = short_expires

    single_grant('A', 2, 60)
    single_grant('B', 3, 60)
    transfer('A', 2, '13_A_new_grant_positive')
    transfer('B', 3, '13_B_new_grant_positive')
    b_identity_watch = watch('B', 3, '13_B_identity')
    begun = time.monotonic()
    cases['13_guest_identity_revoked'] = running[2].command(
        'local.revoke', 'revoked',
        {'kind': 2, 'target': guests['B']['key']['guest']})
    closed(b_identity_watch, '13_B_identity_closed', begun)
    base.wait_until(lambda: not bindings('B'), 'Guest identity bindings removed', timeout=1)
    ready('A', [2])
    transfer('A', 2, '13_A_identity_revoke_survivor')
    guests['B']['actor'].stop()
    save_config('B', False, True)
    start('B')
    cases['13_current_identity_refusal'] = refused_current('B', 'GRANT_REVOKED')
    denied(b_identity_watch[3], b_identity_watch[1], 8443, '13_identity_reconnect_refused', retired=True)

    definitions = {item['definition'] for item in cases['signed_registry']['items']}
    require(len(definitions) == 1, 'REGISTRY_DEFINITION_NOT_UNIQUE')
    definition = next(iter(definitions))
    service_watch = watch('A', 2, '14_service')
    require(time.time() < guests['A']['expires']
            and guests['A']['current_body'][80:112].hex() == new_epoch, 'SERVICE_TEST_STALE_GRANT')
    begun = time.monotonic()
    cases['14_definition_withdrawn'] = running[0].command(
        'local.withdraw', 'withdrawn',
        {'kind': 6, 'target': definition})
    closed(service_watch, '14_service_closed', begun)
    cases['14_current_service_refusal'] = refused_current('A', 'GUEST_SERVICE_NOT_PUBLISHED')
    require(time.time() < guests['A']['expires'], 'SERVICE_CLOSE_CONFUSED_WITH_TTL')
    guests['A']['actor'].stop()
    save_config('A', False, False)
    start('A')
    cases['14_reconnect_service_refusal'] = refused_current('A', 'GUEST_SERVICE_NOT_PUBLISHED')
    denied(service_watch[3], service_watch[1], 8080, '14_withdrawn_service_refused', retired=True)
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
    single = bounded_grant('06' * 32, '07' * 32, '08' * 32, caps[:1])
    require(len(single) == 213 and single[112:114] == b'\x00\x01'
            and single[127] == 1 and single[128:] == caps[0], 'SINGLE_GRANT_SELF_TEST')
    restored = guest.policy('00' * 16, '00' * 32, 0, 1, ['09' * 32])
    require(len(restored) == 86 and restored[52:54] == b'\x01\x01'
            and restored[54:] == bytes.fromhex('09' * 32), 'EPOCH_PARENT_SELF_TEST')
    require(closed_in_time({'monotonic_closed': 11}, begun=10)
            and not closed_in_time({'monotonic_closed': 9}, begun=10)
            and not closed_in_time({'monotonic_closed': 11.01}, begun=10)
            and closed_in_time({'wall_closed': 20}, expires=20)
            and not closed_in_time({'wall_closed': 19}, expires=20)
            and not closed_in_time({'wall_closed': 21.01}, expires=20), 'WATCH_CLOCK_SELF_TEST')
    class FakeStream:
        def __init__(self, end):
            self.end, self.first = end, True
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def settimeout(self, seconds):
            require(seconds in (1, 2), 'WATCH_FAKE_TIMEOUT')
        def recv(self, count):
            if self.first:
                self.first = False
                return b'backend-1'.ljust(16, b' ')
            if isinstance(self.end, Exception):
                raise self.end
            return self.end
    original_connect, original_scope = socket.create_connection, guest.child_scope
    try:
        guest.child_scope = lambda address, port: None
        for end in (b'', ConnectionResetError(), ConnectionAbortedError(), TimeoutError(), b'x'):
            socket.create_connection = lambda *args, end=end, **kwargs: FakeStream(end)
            expected_failure = isinstance(end, TimeoutError) or end == b'x'
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    watch_close('10.240.0.1', 8080, 2)
            except (TimeoutError, RuntimeError):
                require(expected_failure, 'WATCH_FALSE_FAILURE')
            else:
                require(not expected_failure, 'WATCH_TIMEOUT_OR_DATA_ACCEPTED')
    finally:
        socket.create_connection, guest.child_scope = original_connect, original_scope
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
    require(base.requires_graceful_exit(['/tmp/bee', 'guest', 'run', '--json', 'cfg'])
            and base.requires_graceful_exit(['nsenter', '--net=/proc/1/ns/net', '--',
                                             '/tmp/bee', 'guest', 'run', '--json', 'cfg'])
            and base.requires_graceful_exit(['/tmp/bee', 'member', 'run', '--json', '--mode', 'host', 'cfg'])
            and base.requires_graceful_exit(['/tmp/bee', 'member', 'run', '--json', 'cfg'])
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
                        ('--client', 3), ('--backend', 3), ('--watch-close', 3)]:
        parser.add_argument(flag, nargs=count, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.watch_close:
        watch_close(args.watch_close[0], int(args.watch_close[1]), int(args.watch_close[2]))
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
                          'native': False, 'unsupported_cases': UNSUPPORTED}))
        return 0
    if not args.binary or not args.output or not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('--execute requires absolute binary and NEW absolute output')
    result = base.execute(args.binary, args.output, scenario=scenario, configure_member=guest.configure)
    path = args.output / 'result.json'
    report = json.loads(path.read_text())
    report.update(acceptance='NOT_COMPLETE', native=False,
                  guest_identities_retired=report['work_directory_removed'],
                  unsupported_cases=UNSUPPORTED,
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    if result == 0:
        report['status'] = 'PASS_GUEST_BOUNDARY_DEVELOPMENT_NOT_COMPLETE'
    path.write_text(json.dumps(report, indent=2) + '\n')
    return result


if __name__ == '__main__':
    raise SystemExit(main())
