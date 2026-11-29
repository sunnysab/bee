#!/usr/bin/env python3
"""Offline gateway self-checks, including owned mapping loss and fixture lifecycle.

The moved assertions keep the main script as their namespace instead of carrying a
copy of it. `install` binds that module once per call, so every helper, constant and
plan builder resolves against the script that owns it, and the mocks that must reach
the script patch `MAIN` explicitly rather than this test module.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

MAIN = None


def install(module):
    """Bind the main script's namespace so the moved assertions read the same names."""
    global MAIN
    MAIN = module
    for name, value in vars(module).items():
        if not name.startswith('__') and name not in globals():
            globals()[name] = value


def owned_loss_self_checks():
    failures = []
    def clone(value):
        return json.loads(json.dumps(value))
    empty = {'nftables': [
        {'table': {'family': 'inet', 'name': 'filter', 'handle': 1}},
        *[{'chain': {'family': 'inet', 'table': 'filter', 'name': name, 'handle': handle}}
          for name, handle in (('prerouting_miniupnpd', 6), ('miniupnpd', 2))],
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'forward', 'handle': 9,
                  'comment': 'owned_wan_forward', 'expr': [{'counter': {'packets': 0, 'bytes': 0}}]}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'forward', 'handle': 10,
                  'expr': [{'jump': {'target': 'miniupnpd'}}]}},
    ]}
    ingress = {'match': {'op': '==', 'left': {'meta': {'key': 'iif'}}, 'right': 'gw_wan0'}}
    protocol = {'match': {'op': '==', 'left': {'payload': {'base': 'nh', 'offset': 72, 'len': 8}}, 'right': 17}}
    port = {'match': {'op': '==', 'left': {'payload': {'protocol': 'th', 'field': 'dport'}}, 'right': OWNED_PORT}}
    redirect = {'family': 'inet', 'table': 'filter', 'chain': 'prerouting_miniupnpd', 'handle': 14,
        'expr': [ingress, protocol, port, {'counter': {'packets': 0, 'bytes': 0}},
                 {'dnat': {'family': 'ip', 'addr': OWNED_CLIENTS[1], 'port': OWNED_PORT}}]}
    forward = {'family': 'inet', 'table': 'filter', 'chain': 'miniupnpd', 'handle': 15,
        'expr': [ingress, port,
            {'match': {'op': '==', 'left': {'payload': {'base': 'nh', 'offset': 128, 'len': 32}},
                       'right': int(ipaddress.ip_address(OWNED_CLIENTS[1]))}}, protocol, {'accept': None}]}
    mapped = clone(empty)
    mapped['nftables'].extend([{'rule': clone(redirect)}, {'rule': clone(forward)}])
    initial = {'stage': 'initial-proof', 'preferred_port': OWNED_PORT, 'initial_requests': 1,
        'initial': {'source': OWNED_CLIENTS[1], 'source_port': 40000, 'internal_port': OWNED_PORT,
                    'requested_lifetime': 3600, 'suggested_port': 0, 'suggested_ip': '0.0.0.0',
                    'nonce_sha256': 'a' * 64, 'captured_at': 1.25},
        'initial_response': {'client': OWNED_CLIENTS[1], 'destination_port': 40000,
                            'internal_port': OWNED_PORT, 'nonce_sha256': 'a' * 64,
                            'result': 0, 'lifetime': MAX_LEASE_SECONDS, 'epoch': 7, 'captured_at': 2.5,
                            'external_port': OWNED_PORT, 'external_ip': OWNED_WAN_ADDR}}
    first = {'local': f'{OWNED_CLIENTS[1]}:{OWNED_PORT}', 'scope': 'IsolatedLab', 'mapping_socket': 0,
        'binding': {'local': OWNED_CLIENTS[1], 'gateway': '10.77.0.2', 'interface': 'veth-a'},
        'observation': {'local': f'{OWNED_CLIENTS[1]}:{OWNED_PORT}', 'external': f'{OWNED_WAN_ADDR}:{OWNED_PORT}',
                        'protocol': 'Pcp', 'lease_seconds': MAX_LEASE_SECONDS, 'reachability': 'unknown'}}
    plan = owned_loss_plan(empty, mapped, initial, first, OWNED_PORT)
    if (len(plan['batch']['nftables']) != 2 or any(set(command) != {'delete'} for command in plan['batch']['nftables'])
            or plan['owner']['nonce_sha256'] != 'a' * 64 or 'not_kernel_comment' not in plan['owner']['kind']):
        failures.append('the loss plan was not the two exact deletes with an honest case-local tag')
    no_filter = clone(mapped)
    no_filter['nftables'].pop()
    absent = owned_loss_plan(empty, no_filter, initial, first, OWNED_PORT)
    if absent['filter_presence'] != 'absent_in_actual_delta' or len(absent['batch']['nftables']) != 1:
        failures.append('actual absence of an individual filter rule was not recorded precisely')
    for name, path, value in (
        ('foreign_filter_ip', (-1, 'rule', 'expr', 2, 'match', 'right'), int(ipaddress.ip_address(OWNED_CLIENTS[0]))),
        ('tcp_filter', (-1, 'rule', 'expr', 3, 'match', 'right'), 6),
        ('wrong_filter_port', (-1, 'rule', 'expr', 1, 'match', 'right'), OWNED_PORT + 1),
        ('wrong_filter_interface', (-1, 'rule', 'expr', 0, 'match', 'right'), 'veth-b'),
        ('wrong_filter_action', (-1, 'rule', 'expr', 4), {'drop': None}),
        ('wrong_filter_chain', (-1, 'rule', 'chain'), 'forward'),
        ('wrong_dnat_family', (-2, 'rule', 'expr', 4, 'dnat', 'family'), 'ip6'),
        ('wrong_dnat_external', (-2, 'rule', 'expr', 2, 'match', 'right'), OWNED_PORT + 1),
        ('wrong_dnat_ip', (-2, 'rule', 'expr', 4, 'dnat', 'addr'), OWNED_CLIENTS[0]),
        ('reused_handle', (-1, 'rule', 'handle'), 14),
        ('reused_baseline_handle', (-2, 'rule', 'handle'), 9),
        ('wrong_filter_comment', (-1, 'rule', 'comment'), 'a' * 64),
        ('empty_filter_body', (-1, 'rule', 'expr'), []),
        ('coerced_filter_protocol', (-1, 'rule', 'expr', 3, 'match', 'right'), 17.0),
    ):
        broken = clone(mapped)
        target = broken['nftables']
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        try:
            owned_loss_plan(empty, broken, initial, first, OWNED_PORT)
        except RuntimeError:
            pass
        else:
            failures.append(f'the deletion selector accepted {name}')
    for baseline, current, proof in (
        ({}, mapped, initial), (mapped, mapped, initial),
        (empty, {'nftables': mapped['nftables'] + [dict(rule=dict(forward, handle=16))]}, initial),
        (empty, {'nftables': mapped['nftables'] + [dict(rule=dict(forward, chain='forward', handle=16)),
                                                dict(rule=dict(forward, chain='forward', handle=17))]}, initial),
        (empty, mapped, dict(initial, initial_response=dict(initial['initial_response'], nonce_sha256='b' * 64))),
        (empty, mapped, dict(initial, initial_response=dict(initial['initial_response'], lifetime=120))),
    ):
        try:
            owned_loss_plan(baseline, current, proof, first, OWNED_PORT)
        except RuntimeError:
            pass
        else:
            failures.append('missing empty-before, unrelated delta or wrong initial nonce/grant was accepted')
    stat = '123 (owned ) fixture) ' + ' '.join(['S'] + ['0'] * 18 + ['777'])
    if proc_start_ticks(stat, 123) != 777:
        failures.append('holder start ticks did not use the final stat comm delimiter')
    for bad in (stat.replace('777', '0'), stat.replace(') S ', ') Z '), '123 (cut) S'):
        try:
            proc_start_ticks(bad, 123)
        except RuntimeError:
            pass
        else:
            failures.append('an invalid or dead holder stat was accepted')
    scope = {'fd': 3, 'holder_pid': 123, 'start_ticks': 777, 'inode': 10, 'parent_inode': 1, 'driver_pid': 42}
    router = {'pid': 123, 'inode': 10, 'process': SimpleNamespace(pid=123, poll=lambda: None)}
    daemon = SimpleNamespace(pid=456, poll=lambda: 0)
    fake = SimpleNamespace(netns_inode=lambda pid: 1 if pid == 'self' else 10,
                           run=MagicMock(return_value=SimpleNamespace(returncode=0, stdout='')))
    for section, fields in ((None, ('preferred_port', 'initial_requests')),
                            ('initial', ('source_port', 'internal_port', 'requested_lifetime', 'suggested_port')),
                            ('initial_response', ('destination_port', 'internal_port', 'result', 'lifetime', 'epoch', 'external_port'))):
        original = initial if section is None else initial[section]
        for field in fields:
            for invalid in (False, True, float(original[field]), None, str(original[field])):
                malformed = clone(initial)
                target = malformed if section is None else malformed[section]
                target[field] = invalid
                try:
                    owned_loss_plan(empty, mapped, malformed, first, OWNED_PORT)
                except RuntimeError as error:
                    if str(error) != 'OWNED_LOSS_INITIAL_WIRE_ASSOCIATION_INVALID':
                        raise
                else:
                    failures.append(f'initial-proof integer field {section}.{field} accepted {invalid!r}')
                fake.run.reset_mock()
                with patch(MAIN.__name__ + '.verify_gateway'), patch(MAIN.__name__ + '.pinned_snapshot', return_value=mapped):
                    try:
                        apply_owned_rule_loss(fake, router, scope, daemon, empty, mapped, malformed, first, OWNED_PORT, {})
                    except RuntimeError as error:
                        if str(error) != 'OWNED_LOSS_INITIAL_WIRE_ASSOCIATION_INVALID':
                            raise
                    else:
                        failures.append('a malformed integer proof passed the destructive apply gate')
                if fake.run.called:
                    failures.append('a malformed integer proof reached the mutating run')
    with patch.object(Path, 'read_text', return_value=stat), patch.object(Path, 'exists', return_value=False), \
            patch(MAIN.__name__ + '.os.fstat', return_value=SimpleNamespace(st_ino=10)):
        verify_gateway(fake, router, scope, daemon)
        for changed, server in ((dict(scope, inode=11), daemon), (dict(scope, start_ticks=778), daemon),
                                (dict(scope, parent_inode=10), daemon),
                                (scope, SimpleNamespace(pid=456, poll=lambda: None))):
            try:
                verify_gateway(fake, router, changed, server)
            except RuntimeError:
                pass
            else:
                failures.append('a namespace/start mismatch or live stock daemon passed the deletion guard')
        with patch.object(Path, 'exists', return_value=True):
            try:
                verify_gateway(fake, router, scope, daemon)
            except RuntimeError:
                pass
            else:
                failures.append('a reused stock PID was accepted after its original process was reaped')
    with patch.object(Path, 'read_text', return_value=stat), patch(MAIN.__name__ + '.os.open', return_value=3), \
            patch(MAIN.__name__ + '.os.close') as close_check, \
            patch(MAIN.__name__ + '.verify_gateway', side_effect=RuntimeError('TEST_PIN_FAILURE')):
        try:
            pin_gateway(fake, router)
        except RuntimeError:
            pass
        if close_check.call_count != 1:
            failures.append('failed gateway pin verification leaked its namespace fd')
    for exit_code, after in ((0, empty), (1, mapped), (1, no_filter), (0, no_filter), (None, mapped)):
        fake.run.reset_mock()
        fake.run.return_value = None if exit_code is None else SimpleNamespace(returncode=exit_code, stdout='')
        evidence = {}
        with patch(MAIN.__name__ + '.verify_gateway'), \
                patch(MAIN.__name__ + '.pinned_snapshot', side_effect=[mapped, mapped, after]):
            try:
                apply_owned_rule_loss(fake, router, scope, daemon, empty, mapped, initial, first, OWNED_PORT, evidence)
            except RuntimeError:
                if exit_code == 0 and after == empty:
                    raise
            else:
                if exit_code != 0 or after != empty or evidence.get('status') != 'APPLIED':
                    failures.append('a rejected/partial delete batch was accepted as an applied fault')
        if fake.run.call_count != 1 or json.loads(fake.run.call_args.args[0][-1]) != plan['batch']:
            failures.append('owned loss did not execute exactly one atomic nft JSON delete transaction')
    changed_handle = clone(mapped)
    changed_handle['nftables'][-1]['rule']['handle'] = 99
    changed_counter = clone(mapped)
    changed_counter['nftables'][3]['rule']['expr'][0]['counter']['packets'] = False
    for changed in (changed_handle, changed_counter):
        fake.run.reset_mock()
        with patch(MAIN.__name__ + '.verify_gateway'), \
                patch(MAIN.__name__ + '.pinned_snapshot', side_effect=[mapped, changed]):
            try:
                apply_owned_rule_loss(fake, router, scope, daemon, empty, mapped, initial, first, OWNED_PORT, {})
            except RuntimeError:
                pass
            else:
                failures.append('a handle/body/counter changed before deletion without failing')
        if fake.run.called:
            failures.append('a changed object reached the mutating command')
    for invalid in ([forward], [redirect, dict(forward, handle=14)],
                    [redirect, dict(forward, chain='forward')], [redirect, forward, forward]):
        try:
            owned_loss_batch(invalid)
        except RuntimeError:
            pass
        else:
            failures.append('an arbitrary handle set or wrong chain reached the atomic batch builder')
    for cancellation in (RuntimeError('TEST_AFTER_GATEWAY_PIN'), KeyboardInterrupt()):
        def route_query(argv, **_kwargs):
            if argv[:4] == ['ip', '-j', 'route', 'show']:
                return SimpleNamespace(returncode=0, stdout=json.dumps([
                    {'dst': OWNED_WAN_SUBNET, 'dev': 'gw_peer0'}]))
            return SimpleNamespace(returncode=2, stdout='')
        # The held namespace owns the spawn, so the cancellation is raised from there while the
        # pinned gateway descriptor must still be closed exactly once.
        spawned = MagicMock(side_effect=cancellation)

        class StubHolder(dict):
            """Dict-compatible like the real holder, but spawning raises the cancellation."""
            run = staticmethod(route_query)

            def spawn(self, _fixture, argv, **kwargs):
                return spawned(argv, **kwargs)

        stub = StubHolder(pid=1, inode=9, process=SimpleNamespace(poll=lambda: 0))
        scoped = SimpleNamespace(Fixture=object, cleanup=MagicMock(return_value={'reaped': True}))
        with patch(MAIN.__name__ + '.write_config'), patch(MAIN.__name__ + '.start_daemon'), \
                patch(MAIN.__name__ + '.gateway_probe', return_value={'external_ip': OWNED_WAN_ADDR}), \
                patch(MAIN.__name__ + '.pin_gateway', return_value=scope), \
                patch(MAIN.__name__ + '.pinned_snapshot', return_value=empty), \
                patch(MAIN.__name__ + '.os.close') as close_check:
            try:
                result = preferred_stage(scoped, stub, router, stub, None,
                                         time.monotonic() + HOLDER_LIFETIME - 20)
            except KeyboardInterrupt:
                if not isinstance(cancellation, KeyboardInterrupt):
                    raise
            else:
                if isinstance(cancellation, KeyboardInterrupt) or not result.get('gateway_pin_closed'):
                    failures.append('preferred cancellation was swallowed or the pinned namespace fd leaked')
            if close_check.call_count != 1 or scoped.cleanup.call_count != 1:
                failures.append('failure after gateway pin lost fd close or owned process reaping')
    compile(OWNED_NFT_DELETE_SOURCE, '<owned-nft-delete>', 'exec')
    if 'assert ' in OWNED_NFT_DELETE_SOURCE:
        failures.append('mutation scope checks could be disabled by Python optimization')
    return failures

def preferred_self_checks():
    failures = owned_loss_self_checks()
    if (MAX_LEASE_SECONDS != 180 or PREFERRED_CASE_BOUND_SECONDS != 270
            or not PREFERRED_CASE_BOUND_SECONDS < HOLDER_LIFETIME <= 360
            or not 1 <= PCP_CAPTURE_MAX_REQUESTS <= 8 or not 1 <= PCP_CAPTURE_MAX_FRAMES <= 65536):
        failures.append('the preferred case or recv-only observer exceeded its explicit budget')
    # Synthetic bytes are parser tests only, never sent or used as actual wire evidence.
    first_frame = bytearray(102)
    first_frame[12:14] = bytes([8, 0])
    first_frame[14] = 0x45
    first_frame[16:18] = (88).to_bytes(2, 'big')
    first_frame[23] = 17
    first_frame[26:30] = ipaddress.ip_address(OWNED_CLIENTS[1]).packed
    first_frame[30:34] = ipaddress.ip_address('10.77.0.2').packed
    first_frame[34:36] = (40000).to_bytes(2, 'big')
    first_frame[36:38] = (5351).to_bytes(2, 'big')
    first_frame[38:40] = (68).to_bytes(2, 'big')
    first_frame[42:46] = bytes([2, 1, 0, 0])
    first_frame[46:50] = (3600).to_bytes(4, 'big')
    prefix = bytes(10) + bytes([255, 255])
    first_frame[50:66] = prefix + bytes(first_frame[26:30])
    first_frame[66:78] = bytes(range(12))
    first_frame[78] = 17
    first_frame[82:84] = OWNED_PORT.to_bytes(2, 'big')
    first_frame[86:98] = prefix
    first = pcp_map_request(bytes(first_frame))
    preferred = 40001
    renewal_frame = bytearray(first_frame)
    renewal_frame[84:86] = preferred.to_bytes(2, 'big')
    renewal_frame[98:102] = ipaddress.ip_address(OWNED_WAN_ADDR).packed
    renewal = pcp_map_request(bytes(renewal_frame))
    if first is None or renewal is None or not pcp_renewal_matches(first, renewal, preferred):
        return ['the exact IPv4 UDP MAP initial/renewal parser fixture was rejected']
    for size in (0, 13, 14, 33, 41, 42, 60, 101):
        if pcp_map_request(bytes(first_frame[:size])) is not None:
            failures.append(f'a truncated PCP frame of {size} bytes was accepted')
    if pcp_map_request(bytes(first_frame) + b'\x00') is not None:
        failures.append('an oversized or option-bearing PCP frame was accepted')
    for name, offset, value in (
        ('non_ipv4', 12, bytes([0x86, 0xdd])), ('ip_options', 14, bytes([0x46])),
        ('non_udp', 23, bytes([6])), ('wrong_total_length', 16, (87).to_bytes(2, 'big')),
        ('fragment', 20, bytes([0x20, 0])),
        ('wrong_source', 26, ipaddress.ip_address(OWNED_CLIENTS[0]).packed),
        ('wrong_gateway', 30, ipaddress.ip_address('10.77.0.4').packed),
        ('wrong_udp_destination', 36, (5352).to_bytes(2, 'big')),
        ('wrong_udp_length', 38, (67).to_bytes(2, 'big')),
        ('response', 43, bytes([0x81])), ('wrong_version', 42, bytes([0])),
        ('reserved_header', 44, bytes([1])), ('zero_lifetime', 46, bytes(4)),
        ('wrong_client_address', 62, ipaddress.ip_address(OWNED_CLIENTS[0]).packed),
        ('tcp_map', 78, bytes([6])), ('map_reserved', 79, bytes([1])),
        ('wrong_internal_port', 82, (OWNED_PORT + 1).to_bytes(2, 'big')),
        ('unmapped_external_ip', 86, bytes([1])),
    ):
        broken = bytearray(first_frame)
        broken[offset:offset + len(value)] = value
        if pcp_map_request(bytes(broken)) is not None:
            failures.append(f'the PCP frame parser accepted {name}')
    wrong_nonce_frame = bytearray(renewal_frame)
    wrong_nonce_frame[66] ^= 1
    wrong_nonce = pcp_map_request(bytes(wrong_nonce_frame))
    if wrong_nonce is None or pcp_renewal_matches(first, wrong_nonce, preferred):
        failures.append('a different request nonce was associated with the original mapping')
    for change in ({'source': OWNED_CLIENTS[0]}, {'internal_port': OWNED_PORT + 1},
                   {'suggested_port': preferred + 1}, {'suggested_port': 0},
                   {'suggested_ip': '0.0.0.0'}, {'requested_lifetime': 0}):
        if pcp_renewal_matches(first, dict(renewal, **change), preferred):
            failures.append('an unrelated PCP request was accepted as the retained renewal')
    for bad_port in (0, 1023, 65536, True, str(preferred), None):
        if pcp_renewal_matches(first, renewal, bad_port):
            failures.append('an out-of-bounds or non-integer preferred port was accepted')
    if pcp_renewal_matches(dict(first, suggested_port=preferred), renewal, preferred):
        failures.append('a non-initial request was substituted for the captured initial request')
    public = pcp_public_request(first)
    if 'nonce' in public or public.get('nonce_sha256') != hashlib.sha256(bytes(range(12))).hexdigest():
        failures.append('the observer did not keep the raw nonce private')
    response_frame = bytearray(renewal_frame)
    response_frame[26:30] = ipaddress.ip_address('10.77.0.2').packed
    response_frame[30:34] = ipaddress.ip_address(OWNED_CLIENTS[1]).packed
    response_frame[34:36] = (5351).to_bytes(2, 'big')
    response_frame[36:38] = renewal['source_port'].to_bytes(2, 'big')
    response_frame[42:66] = bytes(24)
    response_frame[42:44] = bytes([2, 0x81])
    response_frame[46:50] = MAX_LEASE_SECONDS.to_bytes(4, 'big')
    response_frame[50:54] = (7).to_bytes(4, 'big')
    response_frame[84:86] = (preferred + 1).to_bytes(2, 'big')
    response = pcp_map_response(bytes(response_frame))
    if response is None or not pcp_alternate_response(renewal, response, preferred):
        failures.append('the exact reverse-tuple PCP MAP Q response was rejected')
    else:
        initial_response = dict(response, external_port=preferred)
        early = pcp_initial_evidence([first], [initial_response], preferred)
        if (early['initial']['nonce_sha256'] != early['initial_response']['nonce_sha256']
                or 'nonce' in early['initial'] or 'nonce' in early['initial_response']):
            failures.append('the early initial proof exposed or mismatched its nonce association')
        for captured_requests, captured_responses in (
            ([], [initial_response]), ([first], []),
            ([first, dict(first, nonce=bytes([99]) * 12)], [initial_response]),
            ([first], [dict(initial_response, nonce=bytes([99]) * 12)]),
            ([first], [dict(initial_response, destination_port=40002)]),
            ([first], [dict(initial_response, lifetime=120)]),
        ):
            try:
                pcp_initial_evidence(captured_requests, captured_responses, preferred)
            except RuntimeError:
                pass
            else:
                failures.append('an ambiguous/missing initial capture became a deletion ownership proof')
        for change in ({'nonce': bytes([99]) * 12}, {'client': OWNED_CLIENTS[0]},
                       {'internal_port': OWNED_PORT + 1}, {'destination_port': 40002},
                       {'destination_port': None}):
            if pcp_response_matches(renewal, dict(response, **change)):
                failures.append('a response was associated with an unrelated PCP request')
        for change in ({'result': 11}, {'result': False}, {'lifetime': 0}, {'lifetime': 7200},
                       {'external_port': preferred}, {'external_ip': '0.0.0.0'}):
            if pcp_alternate_response(renewal, dict(response, **change), preferred):
                failures.append('a refusal, stale grant or occupied P was accepted as a Q response')
        if 'nonce' in pcp_public_response(response):
            failures.append('the response summary exposed its raw nonce')
    for size in (0, 41, 42, 65, 66, 101):
        if pcp_map_response(bytes(response_frame[:size])) is not None:
            failures.append('a truncated or header-only response was treated as nonce-correlated')
    for name, offset, value in (
        ('non_response', 43, bytes([1])), ('wrong_opcode', 43, bytes([0x82])),
        ('non_udp', 23, bytes([6])), ('unknown_result', 45, bytes([14])),
        ('wrong_source', 26, ipaddress.ip_address(OWNED_CLIENTS[1]).packed),
        ('wrong_destination', 30, ipaddress.ip_address(OWNED_CLIENTS[0]).packed),
        ('wrong_server_port', 34, (5352).to_bytes(2, 'big')),
        ('wrong_internal', 82, (OWNED_PORT + 1).to_bytes(2, 'big')),
        ('wrong_udp_length', 38, (67).to_bytes(2, 'big')),
        ('response_reserved', 54, bytes([1])), ('zero_success_lifetime', 46, bytes(4)),
        ('excessive_grant', 46, (MAX_LEASE_SECONDS + 1).to_bytes(4, 'big')),
    ):
        broken = bytearray(response_frame)
        broken[offset:offset + len(value)] = value
        if pcp_map_response(bytes(broken)) is not None:
            failures.append(f'the PCP response parser accepted {name}')
    changed_nonce = bytearray(response_frame)
    changed_nonce[66] ^= 1
    unrelated = pcp_map_response(bytes(changed_nonce))
    if unrelated is None or pcp_response_matches(renewal, unrelated):
        failures.append('a valid response with a wrong nonce was correlated')
    refusal_frame = bytearray(response_frame)
    refusal_frame[45] = 11
    refusal_frame[46:50] = bytes(4)
    refusal_frame[84:86] = preferred.to_bytes(2, 'big')
    refusal = pcp_map_response(bytes(refusal_frame))
    if (response is None or refusal is None or refusal['result'] != 11
            or not pcp_response_matches(renewal, refusal)
            or pcp_alternate_response(renewal, refusal, preferred)):
        failures.append('an explicit correlated refusal was confused with successful recovery')
    else:
        refusal['captured_at'] = 100.0
        recovered_request = dict(first, nonce=bytes([99]) * 12, source_port=40002, captured_at=101.0)
        recovered_response = dict(response, nonce=recovered_request['nonce'], destination_port=40002,
                                  captured_at=102.0)
        if not pcp_recovery_matches(first, renewal, recovered_request, recovered_response, refusal, preferred):
            failures.append('a captured request and Q response after an explicit refusal were rejected')
        for change in ({'captured_at': 99.0}, {'captured_at': None}, {'source': OWNED_CLIENTS[0]},
                       {'nonce': bytes([98]) * 12}, {'requested_lifetime': 7200}):
            if pcp_recovery_matches(first, renewal, dict(recovered_request, **change),
                                    recovered_response, refusal, preferred):
                failures.append('a pre-refusal or unrelated request was borrowed as recovery evidence')
        for change in ({'nonce': bytes([98]) * 12}, {'destination_port': 40002}, {'result': 8}):
            if pcp_recovery_matches(first, renewal, recovered_request, recovered_response,
                                    dict(refusal, **change), preferred):
                failures.append('a refusal from another mapping or a different error was borrowed')
    fake_capture = MagicMock()
    fake_capture.__enter__.return_value = fake_capture
    with patch.object(Path, 'read_text', return_value='0 1000 1'), \
            patch.object(fixture_module, 'netns_inode', return_value=123), \
            patch.dict(os.environ, {'BEE_CONNECTIVITY_FIXTURE_NETNS': 'net:[123]'}), \
            patch(MAIN.__name__ + '.os.geteuid', return_value=0), \
            patch(MAIN.__name__ + '.socket.socket', return_value=fake_capture), \
            patch(MAIN.__name__ + '.select.select', side_effect=RuntimeError('TEST_CAPTURE_FAILURE')), \
            patch('builtins.print'):
        try:
            owned_pcp_observer()
        except RuntimeError as error:
            if str(error) != 'TEST_CAPTURE_FAILURE':
                raise
        else:
            failures.append('the observer swallowed a capture failure')
    if fake_capture.__exit__.call_count != 1 or fake_capture.send.called or fake_capture.sendto.called:
        failures.append('the recv-only observer lost fd cleanup or sent a packet')
    if fake_capture.bind.call_args.args != ((fixture_module.IF_A, 0),):
        failures.append('the observer was not pinned to the owned client veth')
    for uid_map, uid, marker, inode in (('0 0 4294967295', 0, 'net:[123]', 123),
                                        ('0 1000 1', 1000, 'net:[123]', 123),
                                        ('0 1000 1', 0, 'net:[124]', 123),
                                        ('0 1000 1', 0, '', 123),
                                        ('0 1000 1', 0, 'net:[None]', None)):
        with patch.object(Path, 'read_text', return_value=uid_map), \
                patch.object(fixture_module, 'netns_inode', return_value=inode), \
                patch.dict(os.environ, {'BEE_CONNECTIVITY_FIXTURE_NETNS': marker}), \
                patch(MAIN.__name__ + '.os.geteuid', return_value=uid), \
                patch(MAIN.__name__ + '.socket.socket') as unopened:
            try:
                owned_pcp_observer()
            except RuntimeError as error:
                if str(error) != 'OWNED_OBSERVER_NAMESPACE_REQUIRED':
                    raise
            else:
                failures.append('the observer accepted a non-owned namespace context')
            if unopened.called:
                failures.append('the observer opened a raw socket before its ownership guard')
    fake = SimpleNamespace(Fixture=object, cleanup=lambda *_: {'reaped': True})
    with patch(MAIN.__name__ + '.write_config') as unopened:
        result = preferred_stage(fake, None, None, None, None, time.monotonic() + 269)
    if (unopened.called or not result['cleanup']['reaped']
            or not any('PREFERRED_HOLDER_BUDGET_TOO_SMALL' in reason for reason in result['failures'])):
        failures.append('an insufficient holder budget started resources or lost failure cleanup')
    for error in (RuntimeError('TEST_PREFERRED_STAGE_FAILURE'), KeyboardInterrupt()):
        with patch(MAIN.__name__ + '.write_config', side_effect=error), \
                patch.object(fake, 'cleanup', wraps=fake.cleanup) as cleanup_check:
            try:
                result = preferred_stage(fake, None, None, None, None,
                                         time.monotonic() + HOLDER_LIFETIME - 20)
            except KeyboardInterrupt:
                if not isinstance(error, KeyboardInterrupt):
                    raise
            else:
                if isinstance(error, KeyboardInterrupt) or not result['failures']:
                    failures.append('a preferred stage failure or cancellation was swallowed')
            if cleanup_check.call_count != 1:
                failures.append('preferred stage failure lost its owned process cleanup')
    return failures


def owned_self_checks():
    failures = preferred_self_checks()
    lan = ipaddress.ip_network(OWNED_LAN_SUBNET)
    if any(ipaddress.ip_address(ip) not in lan.hosts() for ip in (*OWNED_CLIENTS, '10.77.0.2')):
        failures.append('the two-client LAN uses a network or broadcast address')
    if fixture_module.CIDR_A != '10.77.0.1/30' or fixture_module.CIDR_B != '10.77.0.2/30':
        failures.append('the common fixture subnet was changed')
    configs = []
    write_config(OWNED_CLIENTS[0], True, False, clients=OWNED_CLIENTS,
                 destination=SimpleNamespace(write_text=configs.append))
    allows = [line for line in configs[0].splitlines() if line.startswith('allow ')]
    if allows != [f'allow 1024-65535 {ip}/32 1024-65535' for ip in OWNED_CLIENTS]:
        failures.append('the two-client configuration is not exactly two /32 permissions')
    if not configs[0].endswith('deny 0-65535 0.0.0.0/0 0-65535\n'):
        failures.append('the two-client configuration lost default deny')
    for clients in ((), (OWNED_CLIENTS[1],), (*OWNED_CLIENTS, '10.77.0.4'),
                    (OWNED_CLIENTS[0], OWNED_CLIENTS[0]), ('10.77.0.0/29',),
                    ('0.0.0.0',), ('198.18.44.2',), ('10.77.0.1\nallow all',)):
        try:
            permission_lines(clients)
        except ValueError:
            pass
        else:
            failures.append(f'the permission gate accepted {clients!r}')
    plan = owned_setup_commands(0)
    # A PID is never a namespace destination, and an unregistered holder is refused outright.
    for foreign in (12345, SimpleNamespace()):
        try:
            owned_setup_commands(foreign)
        except (ValueError, RuntimeError):
            pass
        else:
            failures.append('a foreign or unregistered witness holder was accepted as a destination')
    witness_commands = [argv for role, argv in plan if role == 'witness']
    if any('route' in argv for argv in witness_commands):
        failures.append('the witness is given a route around WAN ingress')
    if not any(role == 'client' and argv == ['ip', 'route', 'add', OWNED_WAN_SUBNET,
               'via', '10.77.0.2', 'dev', fixture_module.IF_A] for role, argv in plan):
        failures.append('the client WAN return route is missing')
    owned_default = ['ip', 'route', 'add', 'default', 'via', '10.77.0.2',
                     'dev', fixture_module.IF_A]
    defaults = [(role, argv) for role, argv in plan if argv[3:4] == owned_default[3:4]]
    if defaults != [('client', owned_default)]:
        failures.append('the owned client default gateway is not exactly one client route')
    if {role for role, _ in plan} - {'client', 'router', 'witness'}:
        failures.append('an owned setup command targets a namespace outside the owned fixture')
    rules = owned_nft_rules()
    if ('type veth' not in ' '.join(' '.join(argv) for _, argv in plan)
            or 'owned_wan_prerouting' not in rules or 'owned_wan_forward' not in rules
            or 'type filter hook prerouting priority -101' not in rules
            or 'counter comment "owned_wan_prerouting"' not in rules
            or any(word in rules.lower() for word in ('dnat ', 'snat ', 'masquerade'))):
        failures.append('the WAN does not use real veth ingress and stock dynamic NAT')
    mappings = {role: {'local': f'{ip}:{OWNED_PORT}', 'scope': 'IsolatedLab', 'mapping_socket': 0,
        'binding': {'local': ip, 'gateway': '10.77.0.2', 'interface': 'veth-a'}, 'observation': {
        'local': f'{ip}:{OWNED_PORT}', 'external': f'{OWNED_WAN_ADDR}:{40000 + index}',
        'reachability': 'unknown', 'protocol': 'Pcp', 'lease_seconds': 180}}
        for index, (role, ip) in enumerate(zip(('a', 'b'), OWNED_CLIENTS))}
    if owned_mapping_failures(mappings):
        failures.append('correct actual Node mappings were rejected')
    actual_a = dict(mappings['a'], local=f'{OWNED_CLIENTS[0]}:40001',
                    observation=dict(mappings['a']['observation'], local=f'{OWNED_CLIENTS[0]}:40001'))
    rebound_mappings = dict(mappings, a=actual_a)
    if owned_mapping_failures(rebound_mappings, a_local_port=40001) or not owned_mapping_failures(rebound_mappings):
        failures.append('the dynamic preferred bind widened the original fixed-port mapping gate')
    for role, stage, local_port in (('a', actual_a, 40001), ('b', mappings['b'], OWNED_PORT)):
        expected_external = int(stage['observation']['external'].rsplit(':', 1)[1])
        if preferred_mapping_port(stage, role, local_port) != expected_external:
            failures.append('the preferred case substituted the local bind port for the actual external tuple')
        for change in ({'lease_seconds': None}, {'lease_seconds': 120}, {'lease_seconds': 7200},
                       {'lease_seconds': True}, {'protocol': 'NatPmp'}, {'reachability': 'verified'}):
            try:
                preferred_mapping_port(dict(stage, observation=dict(stage['observation'], **change)), role, local_port)
            except RuntimeError:
                pass
            else:
                failures.append('the preferred case accepted an unknown or non-PCP180 observation')
    for change in ({'mapping_socket': 1}, {'scope': 'ControlledPublic'},
                   {'binding': {'local': OWNED_CLIENTS[0], 'gateway': '10.77.0.2', 'interface': 'veth-a'}}):
        if not owned_mapping_failures(dict(mappings, b=dict(mappings['b'], **change))):
            failures.append(f'the Node ownership gate accepted {change!r}')
    for change in ({'external': mappings['a']['observation']['external']},
                   {'local': mappings['a']['local']}, {'external': '10.77.0.3:40001'},
                   {'external': f'{OWNED_WAN_ADDR}:0'}, {'lease_seconds': 7200},
                   {'lease_seconds': True}, {'reachability': 'verified'}):
        broken = dict(mappings, b=dict(mappings['b'], observation=dict(mappings['b']['observation'], **change)))
        if not owned_mapping_failures(broken):
            failures.append(f'the actual-tuple gate accepted {change!r}')
    # Complete stock run04 objects: th/dport alone must never imply UDP.
    snapshot = json.loads('''{"nftables": [
        {"rule": {"family": "inet", "table": "filter", "chain": "prerouting_miniupnpd", "handle": 14,
          "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "gw_wan0"}},
                   {"match": {"op": "==", "left": {"payload": {"base": "nh", "offset": 72, "len": 8}}, "right": 17}},
                   {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 47880}},
                   {"counter": {"packets": 1, "bytes": 313}},
                   {"dnat": {"family": "ip", "addr": "10.77.0.3", "port": 47880}}]}},
        {"rule": {"family": "inet", "table": "filter", "chain": "prerouting_miniupnpd", "handle": 16,
          "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "gw_wan0"}},
                   {"match": {"op": "==", "left": {"payload": {"base": "nh", "offset": 72, "len": 8}}, "right": 17}},
                   {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 47881}},
                   {"counter": {"packets": 1, "bytes": 313}},
                   {"dnat": {"family": "ip", "addr": "10.77.0.1", "port": 47880}}]}}
    ]}''')
    entries = owned_dnat_entries(snapshot)
    expected_entries = [(47880, OWNED_CLIENTS[1], OWNED_PORT), (47881, OWNED_CLIENTS[0], OWNED_PORT)]
    if entries != expected_entries:
        failures.append('stock th/dport DNAT ownership was not attributed to both actual sockets')
    if owned_dnat_entries({'nftables': snapshot['nftables'][:1]}) != expected_entries[:1]:
        failures.append('deleting A does not leave only the B DNAT evidence')
    rebound = json.loads(json.dumps(snapshot))
    rebound['nftables'][1]['rule']['expr'][4]['dnat']['port'] = 40001
    if owned_dnat_entries(rebound, a_local_port=40001) != [expected_entries[0], (47881, OWNED_CLIENTS[0], 40001)]:
        failures.append('the preferred case lost the exact actual A bind port')
    if owned_dnat_entries(rebound) != expected_entries[:1]:
        failures.append('the original DNAT parser default was widened to another A internal port')
    for invalid_port in (0, 1023, 65536, True, '40001'):
        try:
            owned_dnat_entries(rebound, a_local_port=invalid_port)
        except ValueError:
            pass
        else:
            failures.append('a non-owned A local-port bound was accepted')
    legacy = json.loads(json.dumps(snapshot))
    for item in legacy['nftables']:
        expressions = item['rule']['expr']
        expressions[0]['match']['left']['meta']['key'] = 'iifname'
        expressions[2]['match']['left']['payload']['protocol'] = 'udp'
        expressions.pop(1)
    if owned_dnat_entries(legacy) != expected_entries:
        failures.append('the explicit udp/dport and iifname schema was rejected')
    for schema in (snapshot, legacy):
        for interface_key in ('iif', 'iifname'):
            variant = json.loads(json.dumps(schema))
            for item in variant['nftables']:
                item['rule']['expr'][0]['match']['left']['meta']['key'] = interface_key
            if owned_dnat_entries(variant) != expected_entries:
                failures.append(f'the owned ingress selector {interface_key} was rejected')
    stock_rule = snapshot['nftables'][0]['rule']
    mutations = [
        ('missing_protocol', ('expr', 1), None),
        ('tcp_protocol', ('expr', 1, 'match', 'right'), 6),
        ('string_protocol', ('expr', 1, 'match', 'right'), '17'),
        ('float_protocol', ('expr', 1, 'match', 'right'), 17.0),
        ('wrong_protocol_op', ('expr', 1, 'match', 'op'), '!='),
        ('unrelated_17', ('expr', 1, 'match', 'left'), {'meta': {'key': 'mark'}}),
        ('wrong_nh_base', ('expr', 1, 'match', 'left', 'payload', 'base'), 'th'),
        ('byte_offset', ('expr', 1, 'match', 'left', 'payload', 'offset'), 9),
        ('wrong_bit_offset', ('expr', 1, 'match', 'left', 'payload', 'offset'), 64),
        ('float_bit_offset', ('expr', 1, 'match', 'left', 'payload', 'offset'), 72.0),
        ('byte_length', ('expr', 1, 'match', 'left', 'payload', 'len'), 1),
        ('wrong_bit_length', ('expr', 1, 'match', 'left', 'payload', 'len'), 16),
        ('float_bit_length', ('expr', 1, 'match', 'left', 'payload', 'len'), 8.0),
        ('wrong_dnat_family', ('expr', 4, 'dnat', 'family'), 'ip6'),
        ('missing_dnat_family', ('expr', 4, 'dnat', 'family'), None),
        ('foreign_dnat_address', ('expr', 4, 'dnat', 'addr'), '10.77.0.4'),
        ('wrong_dnat_port', ('expr', 4, 'dnat', 'port'), OWNED_PORT + 1),
        ('string_dnat_port', ('expr', 4, 'dnat', 'port'), str(OWNED_PORT)),
        ('float_dnat_port', ('expr', 4, 'dnat', 'port'), float(OWNED_PORT)),
        ('wrong_interface', ('expr', 0, 'match', 'right'), 'veth-b'),
        ('wrong_iifname', ('expr', 0, 'match'),
         {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'veth-b'}),
        ('numeric_interface', ('expr', 0, 'match', 'right'), 2),
        ('wrong_interface_op', ('expr', 0, 'match', 'op'), '!='),
        ('wrong_interface_key', ('expr', 0, 'match', 'left', 'meta', 'key'), 'oif'),
        ('wrong_external_port', ('expr', 2, 'match', 'right'), 1023),
        ('out_of_range_external_port', ('expr', 2, 'match', 'right'), 65536),
        ('string_external_port', ('expr', 2, 'match', 'right'), '47880'),
        ('float_external_port', ('expr', 2, 'match', 'right'), 47880.0),
        ('wrong_port_op', ('expr', 2, 'match', 'op'), '!='),
        ('wrong_port_protocol', ('expr', 2, 'match', 'left', 'payload', 'protocol'), 'tcp'),
        ('wrong_rule_family', ('family',), 'ip'),
        ('wrong_rule_table', ('table',), 'other'),
        ('wrong_rule_chain', ('chain',), 'miniupnpd'),
    ]
    for name, path, value in mutations:
        broken = json.loads(json.dumps(stock_rule))
        target = broken
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        if owned_dnat_entries({'nftables': [{'rule': broken}]}):
            failures.append(f'the stock DNAT gate accepted {name}')
    without_protocol = json.loads(json.dumps(stock_rule))
    protocol = without_protocol['expr'].pop(1)
    for chain in ('owned_wan_ingress', 'prerouting_miniupnpd'):
        separate_protocol = dict(stock_rule, chain=chain, expr=[protocol])
        if owned_dnat_entries({'nftables': [{'rule': without_protocol}, {'rule': separate_protocol}]}):
            failures.append('UDP protocol evidence was borrowed from a different rule')
    for index in (0, 1, 2, 4):
        ambiguous = json.loads(json.dumps(stock_rule))
        ambiguous['expr'].append(ambiguous['expr'][index])
        if owned_dnat_entries({'nftables': [{'rule': ambiguous}]}):
            failures.append(f'ambiguous stock DNAT selector {index} was accepted')
    snapshot['nftables'].append({'rule': {'comment': 'owned_wan_forward',
                                         'expr': [{'counter': {'packets': 3, 'bytes': 120}}]}})
    if owned_counters(snapshot) != {'owned_wan_forward': 3}:
        failures.append('real nft packet counters were not decoded')
    # Two stages written before the first read must both survive the shared per-process reader.
    read_end, write_end = os.pipe()
    with os.fdopen(write_end, 'wb') as sink:
        sink.write(b'{"stage":"mapped"}\n{"stage":"ready"}\n')
    with os.fdopen(read_end, 'rb') as source:
        process = SimpleNamespace(pid=1, poll=lambda: None, stdin=None, stdout=source, stderr=None)
        record = {'deadline': time.monotonic() + 1, 'events': []}
        if (owned_read(process, 'mapped', record).get('stage') != 'mapped'
                or owned_read(process, 'ready', record).get('stage') != 'ready'
                or len(record['events']) != 2):
            failures.append('adjacent Node stage lines were lost')
    # Every creation/setup failure, including third holder and cancellation, uses one transaction.
    for fail_at in range(1, 4 + len(plan) + 2 + 1):
        calls = []
        def step(*_args, **_kwargs):
            calls.append(len(calls) + 1)
            if len(calls) == fail_at:
                raise RuntimeError('TEST_OWNED_SETUP_FAILURE')
        class StubHolder(dict):
            """Holder record plus the owned-descriptor API a live holder exposes."""
            target = staticmethod(lambda: '0')

            def run(self, argv, **_kwargs):
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            def spawn(self, _fixture, argv, **kwargs):
                return SimpleNamespace(pid=1, poll=lambda: 0, stdin=None, stdout=None,
                                       stderr=None, argv=argv)

        def holder(*args, **kwargs):
            step(*args, **kwargs)
            return StubHolder(pid=100 + len(calls), inode=10 + len(calls),
                              process=SimpleNamespace(poll=lambda: 0), fd=3)
        cleaned = []
        def cleanup(*_args):
            cleaned.append(True)
            return {'reaped': True, 'parent_links_leaked': [], 'final_netns_interfaces': ['lo']}
        fake = SimpleNamespace(Fixture=object, preflight=lambda: ({}, []),
            netns_inode=lambda pid: 1 if pid == 'self' else None, start_netns=holder,
            setup=lambda *_: None, cleanup=cleanup, interfaces_isolated=lambda links: links == ['lo'],
            netns_interfaces=lambda: ['lo'], CIDR_A=fixture_module.CIDR_A, CIDR_B=fixture_module.CIDR_B)
        with patch(MAIN.__name__ + '.command', side_effect=step), patch.object(Path, 'write_text'):
            generation = run_generation(fake, None, lambda *_: step(), owned_witness=True)
        if len(cleaned) != 1 or not generation['cleanup']['reaped'] or not generation['failures']:
            failures.append(f'owned creation/setup failure {fail_at} lost cleanup or failure evidence')
    cleaned.clear()
    calls.clear()
    fail_at = 0
    def cancelled_body(*_args):
        raise KeyboardInterrupt
    with patch(MAIN.__name__ + '.command', side_effect=step), patch.object(Path, 'write_text'):
        try:
            run_generation(fake, None, cancelled_body, owned_witness=True)
        except KeyboardInterrupt:
            pass
        else:
            failures.append('owned generation cancellation was swallowed')
    if len(cleaned) != 1:
        failures.append('owned generation cancellation lost third-namespace cleanup')
    fake = SimpleNamespace(Fixture=object, cleanup=lambda *_: {'reaped': True})
    for error in (RuntimeError('TEST_OWNED_STAGE_FAILURE'), KeyboardInterrupt()):
        with patch(MAIN.__name__ + '.write_config', side_effect=error), \
                patch.object(fake, 'cleanup', wraps=fake.cleanup) as cleanup_check:
            try:
                result = owned_stage(fake, None, None, None, None, 'a')
            except KeyboardInterrupt:
                if not isinstance(error, KeyboardInterrupt):
                    raise
            else:
                if isinstance(error, KeyboardInterrupt) or not result['failures']:
                    failures.append('owned cancellation/failure was swallowed')
            if cleanup_check.call_count != 1:
                failures.append('an owned Node failure did not reap before propagation')
    return failures


def run_isolation_checks():
    failures = []
    with tempfile.TemporaryDirectory() as base, patch.object(tempfile, 'tempdir', base), \
            patch.dict(vars(MAIN), {'RUN': None, 'GENERATION': None}):
        first = start_run()
        first_generation = begin_generation()
        first_generation.config.write_text('first')
        end_generation()
        next_generation = begin_generation()
        if first_generation.directory.exists() or next_generation.config.exists():
            failures.append('a gateway generation reused the previous configuration')
        end_generation()
        with open_log('daemon.log') as log:
            log.write('first')
        try:
            with open_log('daemon.log'):
                failures.append('a gateway log was reopened instead of exclusively created')
        except FileExistsError:
            pass
        report = finish_run({})
        second = start_run()
        with open_log('daemon.log') as log:
            log.write('second')
        if (first.directory == second.directory
                or first.log('daemon.log').read_text() != 'first'
                or second.log('daemon.log').read_text() != 'second'
                or any(path.directory.stat().st_mode & 0o077 for path in (first, second))
                or report.get('daemon_logs') != [str(first.log('daemon.log'))]):
            failures.append('gateway runs did not isolate their logs')
        finish_run({})
    return failures


def self_check():
    failures = owned_self_checks() + run_isolation_checks()
    if not 120 <= MIN_LIFETIME_SECONDS < MAX_LEASE_SECONDS:
        failures.append('the stock daemon lifetime configuration is invalid')
    window = renewal_window(MAX_LEASE_SECONDS)
    if not MAX_LEASE_SECONDS < window < MAX_LEASE_SECONDS + 1:
        failures.append('the outage does not cover the actual lease expiry')
    if STAGED_BOUND_SECONDS <= MAX_LEASE_SECONDS + ROUND_BOUND_SECONDS + 10:
        failures.append('the staged process budget cannot cover a confirmed grant')
    if HOLDER_LIFETIME <= STAGED_BOUND_SECONDS + 30:
        failures.append('the D1 holder budget cannot cover a staged process and cleanup')
    legacy_plan = legacy_setup_commands()
    legacy_default = ['ip', 'route', 'add', 'default', 'via', '10.77.0.2',
                      'dev', fixture_module.IF_A]
    legacy_defaults = [(role, argv) for role, argv in legacy_plan
                       if argv[:4] == legacy_default[:4]]
    if legacy_defaults != [('client', legacy_default)]:
        failures.append('the legacy client namespace does not hold exactly one default gateway')
    if {role for role, _ in legacy_plan} != {'client', 'router'}:
        failures.append('a legacy setup command targets a namespace outside the two child netns')
    with patch(MAIN.__name__ + '.legacy_setup_commands', return_value=[('witness', legacy_default)]), \
            patch(MAIN.__name__ + '.command') as unrun:
        try:
            legacy_setup(SimpleNamespace(), None, None)
        except ValueError:
            pass
        else:
            failures.append('a legacy setup command with a foreign role was accepted')
    if unrun.called:
        failures.append('a legacy setup command with a foreign role reached the mutating command')
    for bad in (0, -1, MAX_LEASE_SECONDS + 1, True, '120', None, 120.0):
        try:
            renewal_window(bad)
        except ValueError:
            pass
        else:
            failures.append(f'lease {bad!r} was accepted for the restart window')
    if set(EXPECTED_PROTOCOL) != set(PROTOCOLS) or set(expectations('all')) != set(PROTOCOLS):
        failures.append('the protocol matrix does not cover PCP, NAT-PMP and UPnP')
    internal = '10.77.0.1'
    mapping = {'mapping_obtained': True, 'actual_protocol': 'Pcp', 'external': '198.18.44.1:40000',
               'lease_seconds': 120, 'reachability': 'unknown', 'mesh_protocol_tested': False,
               'public_deployment_allowed': False}
    accepted = {'pcp': mapping, 'nat-pmp': dict(mapping, actual_protocol='NatPmp'),
                'upnp': dict(mapping, actual_protocol='Upnp', lease_seconds=None)}
    if case_failures('all', accepted, internal):
        failures.append(f'a correct all-enabled matrix was rejected: {case_failures("all", accepted, internal)}')
    refused = {'pcp': dict(mapping, mapping_obtained=False, actual_protocol=None, external=None),
               'nat-pmp': dict(mapping, mapping_obtained=False, actual_protocol=None, external=None),
               'upnp': accepted['upnp']}
    if case_failures('no-pcp-pmp', refused, internal):
        failures.append('a correct PCP/PMP refusal matrix was rejected')
    for name, case, answers, marker in (
        ('mapped_while_disabled', 'no-pcp-pmp', dict(refused, pcp=mapping),
         'pcp:MAPPED_WHILE_DISABLED'),
        ('no_mapping', 'all', dict(accepted, pcp=dict(mapping, mapping_obtained=False)),
         'pcp:NO_MAPPING'),
        ('wrong_protocol', 'all', dict(accepted, pcp=dict(mapping, actual_protocol='Upnp')),
         'pcp:PROTOCOL:Upnp'),
        ('local_external', 'all', dict(accepted, pcp=dict(mapping, external='10.77.0.1:40000')),
         'pcp:EXTERNAL_EQUALS_INTERNAL'),
    ):
        if not any(marker in reason for reason in case_failures(case, answers, internal)):
            failures.append(f'the matrix accepted {name}')
    for external, distinct in ((None, False), ('', False), ('10.77.0.1:5', False),
                               ('198.18.44.1:5', True)):
        if distinct_external({'external': external}, internal) != distinct:
            failures.append(f'external {external!r} was misjudged')
    node = dict(mapping)
    for lease in (1, 120, MAX_LEASE_SECONDS):
        if confirmed_lease(dict(node, lease_seconds=lease)) != (lease, None):
            failures.append(f'a confirmed bounded Node lease {lease} was rejected')
    if confirmed_lease(dict(mapping, lease_seconds=None)) != (None, 'NODE_LEASE_UNCONFIRMED'):
        failures.append('an unconfirmed Node lease was accepted')
    for lease in (0, MAX_LEASE_SECONDS + 1, 7200):
        if confirmed_lease(dict(mapping, lease_seconds=lease)) != (None, f'LEASE_OUT_OF_BOUNDS:{lease}'):
            failures.append('a lease outside the bounded run was accepted')
    if confirmed_lease(dict(mapping, lease_seconds=True))[1] != 'NODE_LEASE_UNCONFIRMED':
        failures.append('a boolean was accepted as a Node lease')
    if confirmed_lease(dict(mapping, mapping_obtained=False))[1] != 'NODE_LEASE_UNCONFIRMED':
        failures.append('a missing Node mapping was accepted as a lease')
    good_first = {'protocol': 'Pcp', 'generation': 1, 'external': '198.18.44.1:40000',
                  'observed_ms': 500, 'validation_deadline_ms': 120500, 'lease_seconds': 120}
    good_round = {
        'round': 1, 'lease_seconds': 120, 'exit': 0, 'status': 'PASS_RECOVERED',
        'external_differs_from_internal': True, 'renewal_window_blocked_ms': 120500,
        'withdrawal_stage': {'stage': 'withdrawn'},
        'first': good_first,
        'answer': {'status': 'PASS_RECOVERED', 'withdrawn': True,
                   'withdrawn_evidence': 'sampled',
                   'recovery': {'protocol': 'Pcp', 'generation': 2,
                                'external': '198.18.44.1:40000', 'observed_ms': 121000,
                                'validation_deadline_ms': 241000, 'lease_seconds': 120}},
    }
    if round_failures(good_round):
        failures.append(f'a correct fault-recovery round was rejected: {round_failures(good_round)}')
    for name, marker, answer_change in (
        ('survived', 'STATUS:OLD_OBSERVATION_SURVIVED', {'status': 'OLD_OBSERVATION_SURVIVED'}),
        ('local_external', 'EXTERNAL_EQUALS_INTERNAL', {'external_differs_from_internal': False}),
        ('unblocked_expiry', 'LEASE_EXPIRY_NOT_BLOCKED', {'renewal_window_blocked_ms': 3000}),
        ('no_withdrawal_stage', 'NO_WITHDRAWAL_BEFORE_RESTART', {'withdrawal_stage': {}}),
        ('no_evidence', 'NO_WITHDRAWAL_EVIDENCE:none',
         {'answer': dict(good_round['answer'], withdrawn_evidence='none')}),
        ('no_recovery', 'NO_RECOVERED_OBSERVATION',
         {'answer': dict(good_round['answer'], recovery=None)}),
        ('stale_lease', 'RECOVERED_LEASE_CHANGED',
         {'answer': dict(good_round['answer'], recovery=dict(good_round['answer']['recovery'],
                                                             lease_seconds=600))}),
    ):
        broken = dict(good_round, **answer_change)
        if not any(marker in reason for reason in round_failures(broken)):
            failures.append(f'the round judge accepted {name}')
    if round_summary([dict(good_round, round=number) for number in range(1, ROUNDS + 1)],
                     ROUNDS)['failures']:
        failures.append('a complete passing round set was rejected')
    if 'ROUND_COUNT:9' not in round_summary([good_round] * 9, ROUNDS)['failures']:
        failures.append('a short round set was accepted')
    if not any('STATUS:ROUND_ERROR' in reason for reason in round_summary(
            [{'round': 1, 'status': 'ROUND_ERROR', 'failures': []}], 1)['failures']):
        failures.append('an error status without detailed failures was accepted')
    if round_summary([dict(good_round, failures=['TEST_FAILURE'])], 1)['passed']:
        failures.append('a recovery with failed assertions was counted as passed')
    broken_round = dict(good_round, failures=['STATUS:OLD_OBSERVATION_SURVIVED'])
    if not any('round1:' in reason
               for reason in round_summary([broken_round], 1)['failures']):
        failures.append('a failed round was not reported')
    renewal = {'status': 'PASS_RENEWED', 'reachability': 'unknown',
               'first': good_first,
               'renewal': dict(good_first, observed_ms=60500, validation_deadline_ms=180500)}
    if renewal_failures(renewal, 120):
        failures.append(f'a correct renewal was rejected: {renewal_failures(renewal, 120)}')
    for name, marker, change in (
        ('not_renewed', 'STATUS:NOT_RENEWED', {'status': 'NOT_RENEWED'}),
        ('stale', 'RENEWAL_NOT_NEWER', {'renewal': dict(renewal['renewal'], observed_ms=500)}),
        ('same_deadline', 'RENEWAL_WINDOW_NOT_EXTENDED',
         {'renewal': dict(renewal['renewal'], validation_deadline_ms=120500)}),
        ('wrong_protocol', 'RENEWAL_PROTOCOL_CHANGED',
         {'renewal': dict(renewal['renewal'], protocol='NatPmp')}),
        ('changed_external', 'RENEWAL_CHANGED_EXTERNAL',
         {'renewal': dict(renewal['renewal'], external='198.18.44.1:40001')}),
        ('new_generation', 'RENEWAL_NOT_A_REFRESH',
         {'renewal': dict(renewal['renewal'], generation=9)}),
    ):
        if not any(marker in reason for reason in renewal_failures(dict(renewal, **change), 120)):
            failures.append(f'the renewal judge accepted {name}')
    mismatched = {'reachability': 'unknown', 'attempts': [
        {'attempt': 'missing_interface', 'enabled': False, 'error': 'PORT_MAPPING_BAD_BINDING'},
        {'attempt': 'wrong_gateway', 'enabled': True, 'mapping_obtained': False, 'observation': None},
        {'attempt': 'unspecified_local', 'enabled': False, 'error': 'PORT_MAPPING_BAD_BINDING'},
    ]}
    if mismatch_failures(mismatched):
        failures.append(f'a correct mismatch record was rejected: {mismatch_failures(mismatched)}')
    for name, marker, change in (
        ('mapped_gateway', 'wrong_gateway:MAPPED',
         {'attempts': [dict(mismatched['attempts'][0]),
                       dict(mismatched['attempts'][1], mapping_obtained=True,
                            observation=good_first),
                       dict(mismatched['attempts'][2])]}),
        ('silent_refusal', 'unspecified_local:REFUSED_WITHOUT_REASON',
         {'attempts': [dict(mismatched['attempts'][0]), dict(mismatched['attempts'][1]),
                       {'attempt': 'unspecified_local', 'enabled': False}]}),
        ('missing_attempt', 'MISMATCH_ATTEMPTS_MISSING', {'attempts': mismatched['attempts'][:1]}),
    ):
        if not any(marker in reason for reason in mismatch_failures(dict(mismatched, **change))):
            failures.append(f'the mismatch judge accepted {name}')
    cgnat = {'internal': internal, 'external_udp_witness': 'not_attempted_without_public_side',
             'probe': {'external_ip': CGNAT_ADDR}}
    if cgnat_failures(cgnat, mapping):
        failures.append(f'a correct CGNAT record was rejected: {cgnat_failures(cgnat, mapping)}')
    for name, marker, change, answer in (
        ('public_wan', 'NOT_CGNAT_WAN', {'probe': {'external_ip': WAN_ADDR}}, mapping),
        ('no_mapping', 'NO_CGNAT_MAPPING', {}, dict(mapping, mapping_obtained=False)),
        ('witness', 'WITNESS_CLAIM_UNSUPPORTED', {'external_udp_witness': 'arrived'}, mapping),
        ('direct', 'REACHABILITY_CLAIMED', {}, dict(mapping, reachability='direct')),
    ):
        if not any(marker in reason for reason in cgnat_failures(dict(cgnat, **change), answer)):
            failures.append(f'the CGNAT judge accepted {name}')
    # No namespace or file writes: a failed probe/case must still return evidence and clean up.
    fake = SimpleNamespace(Fixture=object, IF_A='owned-test',
                           cleanup=lambda *_: {'reaped': True})
    attempted = []

    def protocol_answer(_f, _holder, argv, _bound):
        attempted.append(argv[0])
        if argv[0] == 'pcp':
            raise RuntimeError('TEST_PROTOCOL_FAILURE')
        return accepted.get(argv[0], mapping)

    with patch(MAIN.__name__ + '.write_config'), patch(MAIN.__name__ + '.start_daemon'), \
            patch(MAIN.__name__ + '.gateway_probe', side_effect=RuntimeError('TEST_PROBE_FAILURE')), \
            patch(MAIN.__name__ + '.one_answer', side_effect=protocol_answer):
        records = [support_stage(fake, None, None, internal, '10.77.0.2', None, *case)
                   for case in CASES]
    if len(records) != len(CASES) or any(not record['cleanup']['reaped'] for record in records):
        failures.append('a failed support stage lost a later case or cleanup')
    if attempted != [*PROTOCOLS, *PROTOCOLS, *PROTOCOLS, 'node']:
        failures.append('one protocol failure skipped a later protocol or Node')
    if any(not any('TEST_PROBE_FAILURE' in error for error in record['failures'])
           for record in records):
        failures.append('a failed probe was not recorded')
    configs = []
    write_config(internal, True, False,
                 destination=SimpleNamespace(write_text=configs.append))
    if ('min_lifetime=120\nmax_lifetime=180\n' not in configs[0]
            or f'allow 1024-65535 {internal}/32 1024-65535\n' not in configs[0]
            or 'deny 0-65535 0.0.0.0/0 0-65535\n' not in configs[0]):
        failures.append('the stock legal lifetime or client-only permission configuration changed')
    # A real restart must not be requested before the Node reports withdrawal.
    for withdrawal, expected_starts in (({'stage': 'withdrawn'}, 2),
                                        ({'status': 'OLD_OBSERVATION_SURVIVED'}, 1)):
        events = []
        replies = iter([{'stage': 'mapped', 'first': good_first}, withdrawal,
                        good_round['answer']])

        def staged_reply(*_args):
            reply = next(replies)
            events.append(reply.get('stage', 'answer'))
            return reply

        with patch(MAIN.__name__ + '.write_config'), \
                patch(MAIN.__name__ + '.start_daemon', side_effect=lambda *_: events.append('start')), \
                patch(MAIN.__name__ + '.stop_daemon', side_effect=lambda *_: events.append('stop')), \
                patch(MAIN.__name__ + '.gateway_probe', return_value={}), \
                patch(MAIN.__name__ + '.start_staged', return_value=SimpleNamespace(wait=lambda **_: 0)), \
                patch(MAIN.__name__ + '.read_json', side_effect=staged_reply), \
                patch(MAIN.__name__ + '.time.sleep', side_effect=lambda delay: events.append(delay)), \
                patch(MAIN.__name__ + '.time.monotonic', side_effect=[0, 120.5]):
            record = fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        if events.count('start') != expected_starts or not record['cleanup']['reaped']:
            failures.append('a restart ignored the withdrawal gate or lost cleanup')
        if expected_starts == 2:
            if record['failures'] or events != ['start', 'mapped', 'stop', 120.5,
                                               'withdrawn', 'start', 'answer']:
                failures.append(f'the actual-grant restart ordering failed: {record!r}')
        elif not any('MISSING_WITHDRAWAL_STAGE' in reason for reason in record['failures']):
            failures.append('a missing withdrawal stage was not a failed round')
    with patch(MAIN.__name__ + '.write_config', side_effect=KeyboardInterrupt), \
            patch.object(fake, 'cleanup', wraps=fake.cleanup) as cleanup_check:
        try:
            fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        except KeyboardInterrupt:
            pass
        else:
            failures.append('an interrupted round swallowed cancellation and could start another')
        if cleanup_check.call_count != 1:
            failures.append('an interrupted round did not clean up before cancellation')
    with patch(MAIN.__name__ + '.write_config', side_effect=RuntimeError('TEST_STAGE_FAILURE')), \
            patch.object(fake, 'cleanup', return_value={
                'reaped': True, 'interrupted_during_cleanup': True}):
        try:
            fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        except KeyboardInterrupt:
            pass
        else:
            failures.append('a signal deferred during cleanup was swallowed')
    sources = []

    def probe_command(argv, **_kwargs):
        sources.append(argv[-1])
        return SimpleNamespace(returncode=0, stdout='{}')

    # The holder only has to run the probe; its namespace entry is not part of this check.
    gateway_holder = SimpleNamespace(run=probe_command)
    gateway_probe(fake, gateway_holder, internal, '10.77.0.2', False)
    if 'M-SEARCH' not in sources[-1] or '5351' in sources[-1]:
        failures.append('the UPnP-only stage still probes disabled NAT-PMP')
    gateway_probe(fake, gateway_holder, internal, '10.77.0.2', True)
    if '5351' not in sources[-1]:
        failures.append('the enabled PMP stage does not probe the real PMP endpoint')
    for source in sources:
        try:
            compile(source, '<gateway-readiness-probe>', 'exec')
        except SyntaxError as error:
            failures.append(f'the generated readiness probe has invalid syntax: {error}')
    if not ARTIFACT.is_file():
        failures.append(f'ARTIFACT_NOT_BUILT:{ARTIFACT}')
    else:
        for argv, marker in (
            ([], 'EXPECTED_PROTOCOL'),
            (['bogus', internal, '10.77.0.2', 'veth-a'], 'BAD_PROTOCOL'),
            (['pcp', internal], 'EXPECTED_LOCAL_GATEWAY_INTERFACE'),
            (['mismatch', internal, '10.77.0.2'], 'EXPECTED_LOCAL_GATEWAY_INTERFACE_AND_REFUSALS'),
            (['owned-node'], 'EXPECTED_OWNED_NODE_ROLE'),
            (['owned-node', 'other'], 'BAD_OWNED_NODE_ROLE'),
            (['owned-node', 'a', '10.77.0.4'], 'EXPECTED_OWNED_NODE_ROLE'),
            (['preferred-node'], 'EXPECTED_OWNED_NODE_ROLE'),
            (['preferred-node', 'other'], 'BAD_OWNED_NODE_ROLE'),
            (['preferred-node', 'a', '40001'], 'EXPECTED_OWNED_NODE_ROLE'),
        ):
            try:
                result = subprocess.run([str(ARTIFACT)] + argv, capture_output=True, text=True,
                                        timeout=10, check=False)
            except (OSError, subprocess.SubprocessError) as error:
                failures.append(f'artifact {argv[:1]!r} could not be checked: {error!r}')
                continue
            output = (result.stdout or '') + (result.stderr or '')
            if result.returncode == 0 or marker not in output:
                failures.append(f'artifact accepted {argv!r} instead of {marker}')
            if 'mapping_obtained' in output:
                failures.append(f'artifact {argv!r} produced a mapping answer')
    report = {'mode': 'd1-self-check', 'status': 'PASS' if not failures else 'FAIL',
              'failures': failures, 'rounds_required': ROUNDS,
              'gateway_min_lifetime_seconds': MIN_LIFETIME_SECONDS,
              'gateway_max_lifetime_seconds': MAX_LEASE_SECONDS, 'namespaces_created': False,
              'mapped_verified': False}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not failures else 1
