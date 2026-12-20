#!/usr/bin/env python3
"""Pure offline self-tests for `mesh-nat-fixture.py`: no namespace, network or process.

The fake sockets, synthetic reports and negative judges stay in one module so they can
be read without the measuring driver. `install` binds the driver's namespace: every
moved check still reads the same constants and calls the same helpers, while the few
mocks that must reach the driver patch `MAIN` explicitly instead of this module.
"""

MAIN = None


def install(module):
    """Bind the driver's namespace so the moved checks read the same names."""
    global MAIN
    MAIN = module
    for name, value in vars(module).items():
        if not name.startswith('__') and name not in globals():
            globals()[name] = value


def allocator_checks(failures):
    """Sequential vs random on fake sockets: no TUN, no namespace, no network."""
    from unittest.mock import patch
    usernat = load_module(USERNAT_PATH, 'mesh_nat_usernat_selftest')
    counter = {'fd': 100}

    class FakeSocket:
        def __init__(self, family, kind):
            self.family, self.kind = family, kind
            counter['fd'] += 1
            self._fd = counter['fd']

        def setsockopt(self, *args):
            pass

        def bind(self, addr):
            pass

        def fileno(self):
            return self._fd

        def close(self):
            pass

    def fake_nat(allocator):
        nat = usernat.Nat.__new__(usernat.Nat)
        nat.a = argparse.Namespace(alloc=allocator, public=NAT_PUBLIC)
        nat.socks, nat.byfd, nat.rec, nat.key2ep = {}, {}, {}, {}
        nat._next_port = 49152
        return nat

    with patch('socket.socket', FakeSocket):
        nat = fake_nat('sequential')
        try:
            ports = [nat.alloc(40000) for _ in range(3)]
        except RuntimeError as exc:
            failures.append(f'sequential allocator raised {exc!r}')
            ports = []
        if ports != [49152, 49153, 49154]:
            failures.append(f'sequential allocator produced {ports!r}, expected consecutive ports')
        blocked = fake_nat('sequential')
        blocked.socks[49152] = object()
        try:
            if blocked.alloc(40000) != 49153:
                failures.append('sequential allocator did not skip an already mapped port')
        except RuntimeError as exc:
            failures.append(f'sequential allocator gave up on a free port: {exc!r}')

    with patch('socket.socket', FakeSocket), patch('random.sample',
                                                   return_value=[45000, 45001]) as sample:
        nat = fake_nat('random')
        first = nat.alloc(40000)
        args = sample.call_args[0] if sample.call_args else None
    if first != 45000:
        failures.append(f'random allocator returned {first!r} instead of the first sampled candidate')
    if args != (range(32768, 60999), 4000):
        failures.append(f'random allocator sampled {args!r}, expected range(32768,60999) x4000')

    with patch('socket.socket', FakeSocket), patch('random.sample', return_value=[45000]):
        nat = fake_nat('random')
        nat.socks[45000] = object()
        try:
            nat.alloc(40001)
        except RuntimeError:
            pass
        else:
            failures.append('random allocator fell back to the local port when candidates were busy')

    with patch('socket.socket', FakeSocket):
        nat = fake_nat('random')
        port = nat.alloc(40000)
    if not 32768 <= port < 60999:
        failures.append(f'random allocator returned {port!r} outside its candidate range')
    try:
        with open(USERNAT_PATH) as handle:
            text = handle.read()
    except OSError:
        text = ''
    if 'cands = random.sample(range(32768, 60999), 4000)' not in text:
        failures.append('usernat random allocator lost its uniform candidate range')
    if '[lc] + random.sample' in text:
        failures.append('usernat random allocator still prefers the local port')


def stun_checks(failures):
    tid = bytes(range(12))
    mask = struct.pack('>I', MAGIC)
    external = ('192.168.170.2', 33333)
    port = struct.pack('>H', 33333 ^ (MAGIC >> 16))
    ip = bytes(byte ^ other for byte, other in zip(socket.inet_aton(external[0]), mask))
    body = struct.pack('>HH', 0x0020, 8) + b'\x00\x01' + port + ip
    good = struct.pack('>HHI', BINDING_SUCCESS, len(body), MAGIC) + tid + body
    src = (OBSERVER_A, STUN_PORT)
    try:
        if parse_stun_reply(good, src, tid, expect_src=src, expect_public=external[0]) != external:
            failures.append('strict STUN parser did not return the reported address')
    except ValueError as exc:
        failures.append(f'strict STUN parser rejected a valid reply: {exc}')
    bad_cases = {
        'wrong source': (good, (OBSERVER_B, STUN_PORT), tid),
        'short header': (good[:12], src, tid),
        'wrong type': (struct.pack('>HHI', BINDING_REQUEST, len(body), MAGIC) + tid + body, src, tid),
        'wrong cookie': (struct.pack('>HHI', BINDING_SUCCESS, len(body), 0) + tid + body, src, tid),
        'wrong tid': (good, src, b'\x00' * 12),
        'lying length': (struct.pack('>HHI', BINDING_SUCCESS, 99, MAGIC) + tid + body, src, tid),
        'no mapped address': (struct.pack('>HHI', BINDING_SUCCESS, 0, MAGIC) + tid, src, tid),
        'trailing byte': (struct.pack('>HHI', BINDING_SUCCESS, len(body) + 1, MAGIC) + tid + body + b'\x00', src, tid),
        'duplicate mapped address': (struct.pack('>HHI', BINDING_SUCCESS, len(body) * 2, MAGIC) + tid + body * 2, src, tid),
    }
    for name, (data, source, transaction) in bad_cases.items():
        try:
            parse_stun_reply(data, source, transaction, expect_src=src)
        except ValueError:
            continue
        failures.append(f'strict STUN parser accepted a reply with {name}')
    try:
        parse_stun_reply(good, src, tid, expect_public='10.0.0.9')
    except ValueError:
        pass
    else:
        failures.append('strict STUN parser accepted an external address that is not the NAT public one')


def judging_checks(failures):
    eim = [40001, 40001, 40001, 40001]
    adm = [40001, 40001, 40002, 40002]
    edm = [40001, 40002, 40003, 40004]
    mixed = [40001, 40001, 40002, 40003]
    cases = [
        (eim, 'EIM', True), (adm, 'ADM', True), (edm, 'EDM', True),
        (eim, 'ADM', False), (eim, 'EDM', False), (adm, 'EIM', False),
        (edm, 'ADM', False), (mixed, 'EDM', False), (mixed, 'ADM', False),
        ([40001, None, 40001, 40001], 'EIM', False),
    ]
    for ports, expected, want in cases:
        if mapping_verdict(ports, expected)['ok'] != want:
            failures.append(f'mapping verdict misjudged {ports!r} as {expected}')
    try:
        mapping_verdict(eim, 'EIM4')
    except ValueError:
        pass
    else:
        failures.append('mapping verdict accepted an unknown mode')
    all_three = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 1}
    same_ip = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 0}
    only_tuple = {'same_tuple': 1, 'same_ip_other_port': 0, 'other_ip': 0}
    sent = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 1}
    filter_cases = [
        (all_three, 'EIF', True), (all_three, 'ADF', False), (all_three, 'EDF', False),
        (same_ip, 'ADF', True), (same_ip, 'EIF', False), (same_ip, 'EDF', False),
        (only_tuple, 'EDF', True), (only_tuple, 'ADF', False),
        ({'same_tuple': 0, 'same_ip_other_port': 1, 'other_ip': 1}, 'EIF', False),
    ]
    for received, expected, want in filter_cases:
        if filtering_verdict(received, sent, expected)['ok'] != want:
            failures.append(f'filtering verdict misjudged {received!r} as {expected}')
    for bad_mode in ('EIF4', '', 'eif'):
        try:
            filtering_verdict(all_three, sent, bad_mode)
        except ValueError:
            continue
        failures.append(f'filtering verdict accepted the unknown mode {bad_mode!r}')
    for mode, received in [('EIF', all_three), ('ADF', same_ip), ('EDF', only_tuple)]:
        drops = 3 - len(filtering_expected(mode))
        trace = {'inbound_dropped': drops, 'inbound_passed': 4 + sum(received.values())}
        if not filtering_trace(received, sent, {'stun': 4}, trace, mode)['ok']:
            failures.append('filter trace rejected corroborated counts')
        if filtering_trace(received, sent, {'stun': 4}, None, mode)['ok']:
            failures.append('filter trace accepted missing NAT evidence')
        lost = dict(trace, inbound_dropped=drops + 1)
        if filtering_trace(received, sent, {'stun': 4}, lost, mode)['ok']:
            failures.append('filter trace accepted mismatched drops')
        lost = dict(trace, inbound_passed=trace['inbound_passed'] + 1)
        if filtering_trace(received, sent, {'stun': 4}, lost, mode)['ok']:
            failures.append('filter trace accepted loss after NAT forwarding')
    unsent = {'same_tuple': 1, 'same_ip_other_port': 0, 'other_ip': 0}
    if filtering_verdict(only_tuple, unsent, 'EDF')['ok']:
        failures.append('filtering verdict accepted a negative control the observer never sent')
    if filtering_verdict(only_tuple, sent, 'EDF')['positive_control'] is not True:
        failures.append('filtering verdict lost the same-tuple positive control')

    sequential = [{'local_port': 5000 + i, 'external_port': 49152 + i} for i in range(8)]
    if not allocation_summary(sequential, 'sequential')['ok']:
        failures.append('sequential allocation summary rejected consecutive ports')
    skipped = [{'local_port': 5000 + i, 'external_port': 49152 + i + (1 if i > 3 else 0)}
               for i in range(8)]
    if allocation_summary(skipped, 'sequential')['ok']:
        failures.append('sequential allocation summary accepted a non-consecutive run')
    random_ports = [{'local_port': 5000 + i, 'external_port': 40000 + 7 * i} for i in range(8)]
    if not allocation_summary(random_ports, 'random')['ok']:
        failures.append('random allocation summary rejected distinct in-range ports')
    duplicated = [{'local_port': 5000 + i, 'external_port': 40000} for i in range(8)]
    if allocation_summary(duplicated, 'random')['ok']:
        failures.append('random allocation summary accepted one repeated external port')
    out_of_range = [{'local_port': 5000 + i, 'external_port': 12000 + i} for i in range(8)]
    if allocation_summary(out_of_range, 'random')['ok']:
        failures.append('random allocation summary accepted ports outside the candidate range')
    for bad_mode in ('randomish', ''):
        try:
            allocation_summary(sequential, bad_mode)
        except ValueError:
            continue
        failures.append(f'allocation summary accepted the unknown allocator {bad_mode!r}')


def report_checks(failures):
    report = base_report('self-test')
    if validate_report(report):
        failures.append(f'base report is invalid: {validate_report(report)!r}')
    for key, value in (('status', 'OK'), ('mesh_protocol_tested', True),
                       ('latency_ms', 1.0), ('throughput_bytes_per_second', 1.0),
                       ('host_network_mutated', True),
                       ('cleanup_complete', 'yes')):
        if not validate_report(dict(report, **{key: value})):
            failures.append(f'report with {key}={value!r} was accepted')
    if not validate_report({key: report[key] for key in ('status', 'mode')}):
        failures.append('report missing keys was accepted')
    passing = empty_cell(CELLS[0], 'PASS', None, None)
    failing = empty_cell(CELLS[0], 'FAIL', 'INVALID_LAB', 'x')
    if validate_report(dict(report, cells=[passing])):
        failures.append('a valid passing cell was rejected')
    if validate_report(dict(report, cells=[failing])):
        failures.append('a valid failing cell was rejected')
    for bad in (empty_cell(CELLS[0], 'OK', None, None),
                empty_cell(CELLS[0], 'FAIL', None, None),
                empty_cell(CELLS[0], 'PASS', 'INVALID_LAB', None),
                {'profile': CELLS[0], 'status': 'PASS'}):
        if not validate_report(dict(report, cells=[bad])):
            failures.append(f'report with cell {bad!r} was accepted')
    leaked = json.dumps(empty_cell(CELLS[0], 'PASS', None, None))
    for word in ('token', 'payload', 'lc=', 'nonce'):
        if word in leaked:
            failures.append(f'cell report schema exposes {word!r}')
    if sorted(EXIT) != ['BLOCKED', 'FAIL', 'NOT_TESTED', 'PASS']:
        failures.append('exit code map is incomplete')
    if EXIT['PASS'] != 0 or EXIT['FAIL'] == 0 or EXIT['BLOCKED'] == 0 or EXIT['NOT_TESTED'] == 0:
        failures.append('only PASS may exit 0')
    node_report_checks(report, failures)


def node_report_checks(report, failures):
    """A Node result may only be counted where the lab was already proven."""
    requested = dict(report, node_stun_requested=True,
                     node_stun={'requested': True, 'binary': None, 'status': 'NOT_TESTED',
                                'reason': None})
    if validate_report(requested):
        failures.append(f'a requested-Node report is invalid: {validate_report(requested)!r}')
    mismatched = dict(requested, node_stun={'requested': False})
    if not validate_report(mismatched):
        failures.append('a report whose node_stun.requested disagrees was accepted')

    def cell(status, classification, node, lab_ok=True):
        built = empty_cell(CELLS[0], status, classification, None)
        built['node_stun_requested'] = True
        built['node_stun'] = node
        mapping = {'ok': lab_ok, 'pattern': 'one-port-for-every-destination'}
        built['mapping_observation'] = {'verdict': mapping}
        built['filtering_observation'] = {'verdict': dict(mapping),
                                          'nat_trace_verdict': dict(mapping)}
        built['allocation_observation'] = {'summary': {'ok': lab_ok}}
        built['cleanup'] = {'complete': lab_ok}
        built['axis_selfcheck'] = {'ok': lab_ok}
        return built

    def node(status, ran=False, counted=False, verdict_ok=False, record=None, exit_code=None):
        return {'requested': True, 'ran': ran, 'status': status, 'kind': None,
                'reason': None, 'binary': None, 'alarm_s': NODE_STUN_ALARM,
                'deadline_ms': NODE_DEADLINE_MS, 'exit': exit_code,
                'verdict': {'ok': verdict_ok}, 'record': record, 'counted': counted}

    record = node_record('EIM')
    good = cell('PASS', None, node('PASS', True, True, True, record, 0))
    if validate_report(dict(report, node_stun_requested=True,
                            node_stun=requested['node_stun'], cells=[good])):
        failures.append('a corroborated Node PASS cell was rejected')
    cases = {
        'a passing cell without a passed Node': cell('PASS', None, node('FAIL', True)),
        'a counted Node that did not exit 0': cell(
            'PASS', None, node('PASS', True, True, True, record, 1)),
        'a counted Node with three observations': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, observations=record['observations'][:3]), 0)),
        'a counted Node the driver did not corroborate': cell(
            'PASS', None, node('PASS', True, True, False, record, 0)),
        # The two retired deployment flags survive only as negative assertions: a Node record
        # that still claims one as true must fail the report schema, exactly like a record that
        # claims a protocol attempt the Node stage never made.
        'a counted Node with a true public flag': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, public_deployment_allowed=True), 0)),
        'a counted Node with a true relay test flag': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, controlled_public_relay_test_allowed=True), 0)),
        'a counted Node that claims the protocol': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, mesh_protocol_tested=True), 0)),
        'a counted Node with delivered business packets': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, stats=dict(record['stats'], delivered=1)), 0)),
        'a counted Node with an authorized neighbor': cell(
            'PASS', None, node('PASS', True, True, True,
                               dict(record, state=dict(record['state'], neighbors=1)), 0)),
        'a Node PASS in a cell whose lab failed': cell(
            'FAIL', 'INVALID_LAB', node('PASS', True, True, True, record, 0), lab_ok=False),
        'a Node it never requested': dict(good, node_stun_requested=False),
        'an unknown Node status': cell('FAIL', 'NODE_STUN_FAILED', node('DONE', True)),
    }
    for what, built in cases.items():
        if not validate_report(dict(report, node_stun_requested=True,
                                    node_stun=requested['node_stun'], cells=[built])):
            failures.append(f'the schema accepted {what}')
    node_failed = cell('FAIL', 'NODE_STUN_FAILED', node('FAIL', True, False, False, None, 1))
    if validate_report(dict(report, node_stun_requested=True,
                            node_stun=requested['node_stun'], cells=[node_failed])):
        failures.append('an evidenced Node failure in a valid lab was rejected')
    for what, built in (
            ('a Node failure claim without a Node run',
             cell('FAIL', 'NODE_STUN_FAILED', node('FAIL', False))),
            ('a Node failure claim over an invalid lab',
             cell('FAIL', 'NODE_STUN_FAILED', node('FAIL', True, False, False, None, 1),
                  lab_ok=False))):
        if not validate_report(dict(report, node_stun_requested=True,
                                    node_stun=requested['node_stun'], cells=[built])):
            failures.append(f'the schema accepted {what}')
    failed_axis = cell('FAIL', 'NODE_STUN_FAILED', node('FAIL', True))
    failed_axis['axis_selfcheck'] = {'ok': False}
    if lab_proven(failed_axis) or not validate_report(dict(requested, cells=[failed_axis])):
        failures.append('failed legacy axis was misclassified as a Node failure')
    default_env_failure = cell('FAIL', 'INVALID_LAB',
                               node('NOT_TESTED', False, False, False, None, None),
                               lab_ok=False)
    if validate_report(dict(report, node_stun_requested=True,
                            node_stun=requested['node_stun'], cells=[default_env_failure])):
        failures.append('the default invalid-lab failure branch was rejected')


def topology_checks(failures):
    if FIXTURE.MAX_PROCESSES < PROCESSES_PER_CELL:
        failures.append(f'the fixture process budget {FIXTURE.MAX_PROCESSES:d} '
                        f'is below the {PROCESSES_PER_CELL:d} a cell needs')
    # The Rust stages are appended only after the Python client was reaped: the Node
    # adds one registration (peak six) and the mesh pair adds two (peak seven). The
    # fixture holds the larger hard bound; each mode asserts its own numbers at run
    # time in `mode_budget_verdict`.
    if NODE_PROCESSES_PER_CELL != PROCESSES_PER_CELL + 1:
        failures.append('the Node must add exactly one registered process')
    if PAIR_CELL_REGISTRATIONS != NODE_PROCESSES_PER_CELL + 1:
        failures.append('the mesh pair must add exactly one registration over the Node')
    if PAIR_CELL_PEAK != PROCESSES_PER_CELL + 1:
        failures.append('the mesh-pair peak must stay one over the default peak')
    if FIXTURE.MAX_PROCESSES < PAIR_CELL_REGISTRATIONS:
        failures.append(f'the shared fixture budget {FIXTURE.MAX_PROCESSES:d} is below the '
                        f'{PAIR_CELL_REGISTRATIONS:d} a mesh-pair cell registers')
    if FIXTURE.MAX_PROCESSES < PAIR_CELL_PEAK:
        failures.append(f'the shared fixture budget {FIXTURE.MAX_PROCESSES:d} is below the '
                        f'{PAIR_CELL_PEAK:d} concurrent processes a mesh-pair cell needs')
    if FIXTURE.MAX_PROCESSES < PROCESSES_PER_CELL:
        failures.append(f'the shared fixture budget {FIXTURE.MAX_PROCESSES:d} is below the '
                        f'{PROCESSES_PER_CELL:d} a default cell needs')
    if len(CELLS) != 18 or len(set(CELLS)) != 18:
        failures.append('the cell matrix must be 18 unique cells')
    for profile in CELLS:
        parts = profile.split('-')
        if parts[0] not in MAPPINGS or parts[1] not in FILTERINGS or parts[2] not in ALLOCS:
            failures.append(f'cell {profile!r} does not parse into three known axes')
    commands = build_setup(0, 0, 0)
    for role, argv in commands:
        if role not in ('client', 'nat', 'observer'):
            failures.append(f'setup command targets unknown role {role!r}')
        joined = ' '.join(argv)
        for token in FIXTURE.BANNED_TOKENS:
            if token in joined:
                failures.append(f'setup command uses banned token {token!r}')
        if 'default' in argv:
            failures.append(f'setup command installs something default: {joined}')
    roles = {role for role, _argv in commands}
    if 'parent' in roles:
        failures.append('setup commands must never target the parent netns')
    for role, argv in commands:
        if 'table' in argv and role != 'nat':
            failures.append('only the NAT child may use the policy table')
        if 'type' in argv and 'veth' in argv and role != 'nat':
            failures.append('both veth pairs must be created inside the NAT child')
    for name, source in (('worker', WORKER_SOURCE), ('kernel', SYSCTL_SOURCE),
                         ('tun-kernel', TUN_SYSCTL_SOURCE)):
        for token in FIXTURE.BANNED_TOKENS:
            if token in source:
                failures.append(f'{name} source uses banned token {token!r}')
    for role, argv in build_tun_activation():
        if role != 'nat':
            failures.append(f'the policy table must only be touched inside the NAT child: {argv!r}')
        joined = ' '.join(argv)
        for token in FIXTURE.BANNED_TOKENS:
            if token in joined:
                failures.append(f'TUN activation uses banned token {token!r}')
    for role in ('worker_nat', 'worker_observer', 'worker_client'):
        if role not in globals():
            failures.append(f'{role} entry point is missing')
    if WORKER_ALARM < CLIENT_BUDGET + 2:
        failures.append('a worker alarm could fire while its own budget is still valid')
    # The observer outlives the Node stage only while it has enough alarm left; a slow
    # client must therefore block the Node stage instead of losing the observer.
    if not observer_stage_ok(0) or not observer_stage_ok(WORKER_ALARM - NODE_STUN_ALARM - 1):
        failures.append('the observer budget guard rejected a fresh observer')
    for exhausted in (WORKER_ALARM, CLIENT_BUDGET + NODE_STUN_ALARM):
        if observer_stage_ok(exhausted):
            failures.append(f'the observer budget guard accepted {exhausted:.0f}s elapsed')
    if NODE_STUN_ALARM >= WORKER_ALARM or NODE_DEADLINE_MS // 1000 >= NODE_STUN_ALARM:
        failures.append('the Node alarm must outlive its own 3s deadline inside the worker alarm')
    if NODE_RESULT_TIMEOUT <= NODE_STUN_ALARM:
        failures.append('the Node result wait must outlive the wrapper alarm')
    for name, source in (('node', NODE_SOURCE), ('pair', PAIR_SOURCE)):
        for token in FIXTURE.BANNED_TOKENS + ('shell=True', '/bin/sh', 'bash', '-c '):
            if token in source:
                failures.append(f'{name} source uses banned token {token!r}')
        if 'fork' in source or 'import subprocess' in source:
            failures.append(f'the {name} wrapper must execve directly, never fork')
        if NODE_ENV_CHILD not in source or NODE_ENV_PARENT not in source:
            failures.append(f'the {name} wrapper must pass both netns inode facts')
    if '--json' not in NODE_SOURCE or 'nat_stun' not in NODE_SOURCE:
        failures.append('the Node wrapper must run the fixed nat_stun mode')
    if '--json' not in PAIR_SOURCE or 'nat_peer' not in PAIR_SOURCE:
        failures.append('the pair wrapper must run the fixed nat_peer mode')
    if PAIR_ROLE_ENV not in PAIR_SOURCE:
        failures.append('the pair wrapper must set the role environment fact')
    if PAIR_ALARM <= PAIR_DEADLINE_MS // 1000:
        failures.append('the pair wrapper alarm must outlive the Actor deadline')
    if PAIR_RESULT_TIMEOUT <= PAIR_ALARM:
        failures.append('the pair result wait must outlive the wrapper alarm')
    if PAIR_MIN_REMAINING < PAIR_ALARM + OBSERVER_SNAPSHOT_TIMEOUT + PAIR_TRACE_SETTLE or PAIR_MIN_REMAINING > WORKER_ALARM:
        failures.append(f'{PAIR_MIN_REMAINING:d}s of observer alarm left cannot cover a '
                        f'{PAIR_ALARM:d}s Actor')
    # A cell must finish inside the namespace holders' own lifetime, otherwise the
    # holders would exit under the workers and the cell would only look broken. The
    # Node stage is sequential after the client and before the observer is read.
    worst_case = WORKER_ALARM + NODE_RESULT_TIMEOUT + OBSERVER_RESULT_TIMEOUT
    if worst_case > FIXTURE.HOLDER_LIFETIME:
        failures.append(f'a slow cell needs up to {worst_case:d}s but a namespace holder '
                        f'only lives {FIXTURE.HOLDER_LIFETIME:d}s')
    if json.loads(json.dumps(cell_configs('EIM', 'EIF', 'random')))['client']['mapping'] != 'EIM':
        failures.append('worker configuration does not round-trip through JSON')


def input_checks(failures):
    """Reject malformed input instead of guessing: bad profiles, cells and flags."""
    for bad in ('EIM-EIF', 'EIM-EIF-sequential-extra', 'eim-EIF-sequential', '', 'EIM-EIF-1'):
        try:
            empty_cell(bad, 'PASS', None, None)
        except ValueError:
            continue
        failures.append(f'cell factory accepted the malformed profile {bad!r}')
    parser = build_parser()
    bad_invocations = ([], ['--matrix', '--cell', 'EIM-EIF'], ['--matrix', '--self-test'],
                       ['--run'], ['--matrix', '--public', '1.2.3.4'],
                       ['--matrix', '--node-stun', '--mesh-pair'])
    rejected = 0
    for bad_argv in bad_invocations:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(bad_argv)
        except SystemExit:
            rejected += 1
    if rejected != len(bad_invocations):
        failures.append(f'the CLI accepted {len(bad_invocations) - rejected:d} malformed invocations')
    # The stage flags with --self-test are rejected in `main`, not by argparse, so the
    # assertion goes through `main` itself; a parse_args test here would only pass by
    # accident and hide a real regression.
    for bad_argv in (['--self-test', '--mesh-pair'], ['--self-test', '--node-stun'],
                     ['--self-test', '--cell', CELLS[0]]):
        try:
            with contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                main(bad_argv)
        except SystemExit as exc:
            if exc.code in (0, None):
                failures.append(f'main accepted {bad_argv!r} as a clean run')
            continue
        failures.append(f'main did not refuse {bad_argv!r}')
    accepted = parser.parse_args(['--matrix', '--cell', CELLS[0]])
    if accepted.cell != [CELLS[0]] or accepted.self_test or accepted.node_stun:
        failures.append('the CLI did not accept one valid --cell selection')
    if accepted.mesh_pair:
        failures.append('the CLI enabled --mesh-pair without being asked')
    if parser.parse_args(['--matrix']).cell is not None:
        failures.append('the CLI invented a cell selection that was not given')
    if parser.parse_args(['--self-test']).matrix:
        failures.append('--self-test also enabled the matrix')
    if not parser.parse_args(['--matrix', '--node-stun']).node_stun:
        failures.append('the CLI ignored --node-stun on --matrix')
    if not parser.parse_args(['--matrix', '--mesh-pair']).mesh_pair:
        failures.append('the CLI ignored --mesh-pair on --matrix')
    if parser.parse_args(['--matrix']).node_stun:
        failures.append('the CLI enabled --node-stun without being asked')
    if parser.parse_args(['--matrix']).mesh_pair:
        failures.append('the CLI enabled --mesh-pair without being asked')
    if parser.parse_args(['--self-test']).node_stun:
        failures.append('--self-test may not enable --node-stun')
    # The two Rust stages are alternatives: --matrix must never run both in one cell.
    if parser.parse_args(['--matrix', '--cell', CELLS[0]]).mesh_pair:
        failures.append('a plain --cell selection enabled --mesh-pair')


def node_checks(failures):
    """Pure Node gate: artifact path/validation and the re-derived pass judgement."""
    fixed_default = node_binary_path({})
    if fixed_default != os.path.join(REPO_ROOT, 'target', 'debug', 'examples', 'network-fixture'):
        failures.append(f'the default Node artifact path is {fixed_default!r}')
    explicit = node_binary_path({'CARGO_TARGET_DIR': '/tmp/one-target'})
    if explicit != '/tmp/one-target/debug/examples/network-fixture':
        failures.append(f'an explicit CARGO_TARGET_DIR was not honoured: {explicit!r}')
    for ignored in ({'BEE_LAB_NODE': '/bin/sh'}, {'BEE_LAB_NODE_STUN': '--matrix'}):
        if node_binary_path(ignored) != fixed_default:
            failures.append(f'the Node artifact path honoured {ignored!r}')
    missing = node_binary_check(os.path.join(REPO_ROOT, 'target', 'debug',
                                            'absent-mesh-lab'))
    if missing['ok'] or 'missing' not in (missing['reason'] or ''):
        failures.append('a missing Node artifact was not rejected as missing')
    cases = (
        (0o100644, 4096, 'not executable', False),
        (0o100755, 0, 'size', False),
        (0o100755, NODE_BINARY_MAX + 1, 'size', False),
        (0o040755, 4096, 'not a regular file', False),
        (0o100755, 4096, None, True),
    )
    for mode, size, what, accepted in cases:
        got = artifact_stat_check(mode, size)
        if (got is None) != accepted:
            failures.append(f'artifact_stat_check({mode:o}, {size:d}) returned {got!r}')
        elif what and got is not None and what not in got:
            failures.append(f'artifact_stat_check rejected with {got!r}, not {what!r}')
    if artifact_header_check(b'\x7fELF') is not None:
        failures.append('artifact_header_check rejected a valid ELF header')
    if artifact_header_check(b'MZ\x90\x00') is None:
        failures.append('artifact_header_check accepted a non-ELF header')
    good = node_record('EIM')
    if not node_verdict(good, 'EIM', CLIENT_IP)['ok']:
        failures.append('a valid Node record was rejected: '
                        f'{node_verdict(good, "EIM", CLIENT_IP)["problems"]!r}')
    if node_verdict(good, 'EDM', CLIENT_IP)['ok']:
        failures.append('a Node record whose ports show EIM was accepted as EDM')
    forged = [('observations', node_record('EIM')['observations'][:3], 'three observations'),
              ('observations', node_record('EIM')['observations'][:3]
               + [node_record('EIM')['observations'][0]], 'a duplicated server'),
              ('status', 'BLOCKED', 'a blocked status')]
    for key, value, what in forged:
        broken = dict(node_record('EIM'), **{key: value})
        if node_verdict(broken, 'EIM', CLIENT_IP)['ok']:
            failures.append(f'a Node record with {what} was accepted')
    for key, value, what in (
            ('socket', 1, 'another socket'),
            ('local_addr', '10.77.0.9:40000', 'a foreign local address'),
            ('mesh_protocol_tested', True, 'a claimed protocol test')):
        broken = dict(node_record('EIM'), **{key: value})
        if node_verdict(broken, 'EIM', CLIENT_IP)['ok']:
            failures.append(f'a Node record with {what} was accepted')
    # A Node record that still claims a retired deployment flag as true is refused by the
    # shared predicate, while an absent or literal-false field is fine. The report schema uses
    # the same predicate once the record is counted into a cell (see `node_report_checks`), so
    # the two never judge one document at different strengths.
    for flag in FIXTURE.RETIRED_FLAGS:
        claimed = dict(node_record('EIM'), **{flag: True})
        if not no_wider_deployment(claimed):
            failures.append(f'a Node record claiming {flag} was accepted')
        for value in (False, None):
            record = dict(node_record('EIM'))
            if value is not None:
                record[flag] = value
            if no_wider_deployment(record):
                failures.append(f'a Node record with {flag}={value!r} was rejected')
    for key, value in [('requests', 0), ('pending', 1), ('observation_count', 3),
                       ('elapsed_ms', NODE_DEADLINE_MS + 1)]:
        bad = dict(node_record('EIM'), **{key: value})
        if node_verdict(bad, 'EIM', CLIENT_IP)['ok']:
            failures.append(f'node accepted incorrect accounting {key}')
    for endpoint in ['10.99.0.1:40001', f'{NAT_PUBLIC}:0', f'{NAT_PUBLIC}:65536']:
        bad = json.loads(json.dumps(node_record('EIM')))
        bad['observations'][0]['external_addr'] = endpoint
        if node_verdict(bad, 'EIM', CLIENT_IP)['ok']:
            failures.append('node accepted an endpoint not owned by the actual NAT')
    for field, value in [('observed_at_ms', 100), ('expires_at_ms', 1), ('request_sent', False)]:
        bad = json.loads(json.dumps(node_record('EIM')))
        bad['observations'][0][field] = value
        if node_verdict(bad, 'EIM', CLIENT_IP)['ok']:
            failures.append('node accepted an incomplete or stale observation')
    other_server = json.loads(json.dumps(node_record('EIM')))
    other_server['observations'][0]['server'] = '192.168.170.12:3478'
    if node_verdict(other_server, 'EIM', CLIENT_IP)['ok']:
        failures.append('a Node record from a server the lab never bound was accepted')
    other_socket = json.loads(json.dumps(node_record('EIM')))
    other_socket['observations'][2]['socket'] = 1
    if node_verdict(other_socket, 'EIM', CLIENT_IP)['ok']:
        failures.append('a Node record mixing sockets was accepted')
    for key, value in (('delivered', 1), ('signature_checks', 1), ('noise_started', 1)):
        broken = json.loads(json.dumps(node_record('EIM')))
        broken['stats'][key] = value
        if node_verdict(broken, 'EIM', CLIENT_IP)['ok']:
            failures.append(f'a Node record with {key} nonzero was accepted')
    for key in ('neighbors', 'sessions', 'labels', 'rebind_seats'):
        broken = json.loads(json.dumps(node_record('EIM')))
        broken['state'][key] = 1
        if node_verdict(broken, 'EIM', CLIENT_IP)['ok']:
            failures.append(f'a Node record with authorization {key} nonzero was accepted')
    ports = node_observation_ports(node_record('ADM'))
    if ports != [40001, 40001, 40002, 40002]:
        failures.append(f'node observation ports parsed as {ports!r}')
    if node_observation_ports({'observations': []}) != [None] * len(DESTS):
        failures.append('missing Node observations were not parsed as four absent ports')
    # Node ports are judged by the same `mapping_verdict` the Python client used, so a
    # Node cannot pass by observing a pattern the cell already disproved.
    for mapping in MAPPINGS:
        if not node_verdict(node_record(mapping), mapping, CLIENT_IP)['ok']:
            failures.append(f'the shared judge rejected a valid {mapping} Node record')
        others = [other for other in MAPPINGS if other != mapping]
        if any(node_verdict(node_record(mapping), other, CLIENT_IP)['ok'] for other in others):
            failures.append(f'a {mapping} Node record was also accepted as another mapping')


def node_record(mapping):
    """A minimal synthetic Node stdout record in the shape the binary really prints."""
    ports = {'EIM': [40001] * 4, 'ADM': [40001, 40001, 40002, 40002],
             'EDM': [40001, 40002, 40003, 40004]}[mapping]
    local = f'{CLIENT_IP}:40100'
    observations = [{'server': f'{host}:{port:d}', 'socket': NODE_SOCKET,
                     'local_addr': local,
                     'external_addr': f'{NAT_PUBLIC}:{external:d}',
                     'observed_at_ms': 1, 'expires_at_ms': 30001,
                     'request_sent': True, 'error': None}
                    for (host, port), external in zip(DESTS, ports)]
    stats = dict.fromkeys(NODE_BUSINESS_COUNTERS, 0)
    stats.update(stun_requests=4, stun_replies=4, stun_rejected=0,
                 stun_pending=0, stun_observation_count=4, inbox=0, unverified_input_bytes=0)
    state = dict.fromkeys(NODE_AUTH_STATE, 0)
    state.update(admission_source_ips=1, admission_prefixes=1)
    return {'status': 'PASS', 'scenario_id': 'nat_stun', 'local_addr': local,
            'socket': NODE_SOCKET, 'observations': observations,
            'requests': 4, 'replies': 4, 'rejected': 0, 'pending': 0,
            'observation_count': 4, 'elapsed_ms': 12, 'deadline_ms': NODE_DEADLINE_MS,
            'slice_ms': 600,
            'checks': {'four_servers_observed': True, 'same_socket': True,
                       'same_local_addr': True, 'zero_authorization_state': True,
                       'zero_business_output': True},
            'state': state, 'stats': stats, 'isolation': None,
            'mesh_protocol_tested': False, 'reason': None}


def interrupt_checks(failures):
    """An interrupted in-flight cell keeps its cleanup proof, never a PASS."""
    from unittest.mock import patch
    cell = empty_cell(CELLS[0], 'NOT_TESTED', 'INTERRUPTED', 'operator stopped cell')
    cell['cleanup'] = {'complete': True}
    progress = {'report': base_report('matrix'), 'interrupted_cell': cell}

    def interrupted(_selected, node_stun=False, mesh_pair=False):
        raise KeyboardInterrupt

    output = io.StringIO()
    with patch.dict(MAIN.__dict__, {'run_matrix': interrupted, '_PROGRESS': progress}), \
            contextlib.redirect_stdout(output):
        code = main(['--matrix'])
    report = json.loads(output.getvalue())
    if code != EXIT['NOT_TESTED'] or not report['cleanup_complete']:
        failures.append('interruption lost in-flight cleanup proof or became PASS')
    if report['cells'][0]['classification'] != 'INTERRUPTED':
        failures.append('interruption discarded current cell')


def pair_record(role, mapping='EIM', **overrides):
    """A minimal synthetic `nat_peer` result in the shape the Actor really prints."""
    ports = {'EIM': [40001] * 4, 'ADM': [40001, 40001, 40002, 40002],
             'EDM': [40001, 40002, 40003, 40004]}[mapping]
    node_id, peer_id = ('a' * 64, 'b' * 64) if role == 'A' else ('b' * 64, 'a' * 64)
    if role == 'A':
        local = f'{CLIENT_IP}:41000'
        observations = [{'server': f'{host}:{port:d}', 'socket': NODE_SOCKET,
                         'local_addr': local,
                         'external_addr': f'{NAT_PUBLIC}:{external:d}',
                         'observed_at_ms': 10, 'expires_at_ms': 30000,
                         'request_sent': True, 'error': None}
                        for (host, port), external in zip(DESTS, ports)]
    else:
        local = f'{OBSERVER_A}:{PAIR_B_ENDPOINT[1]:d}'
        observations = []
    record = {'event': 'result', 'scenario_id': 'nat_peer', 'role': role,
              'status': 'PASS', 'error_code': None, 'node_id': node_id,
              'peer_node_id': peer_id, 'session_epoch': 'c' * 32,
              'neighbor_epoch': 'd' * 32, 'session_count': 1,
              'neighbor_ready': True, 'path_active': True, 'mode': PAIR_MODE,
              'sent': 8, 'received': 8, 'unique_sent_counters': 8,
              'counter_contiguous': True, 'unique_received_sequences': 8,
              'payload_verified': 8, 'epoch_stable': True, 'elapsed_ms': 900,
              'socket': NODE_SOCKET, 'local_addr': local,
              'observations': observations,
              'stats': dict(dict.fromkeys(PAIR_ZERO_STATS, 0), stun_requests=4 if role == 'A' else 0,
                            stun_replies=4 if role == 'A' else 0, stun_rejected=0,
                            sent_data=8, wire_sent_data=8, delivered=8),
              'isolation': {'uid_map_initial': False, 'child_netns_inode': 100,
                            'parent_netns_inode': 7, 'own_netns_inode': 100},
              'mesh_protocol_tested': True, 'reason': None}
    record.update(overrides)
    return record


def pair_ready_line(role, key=None):
    return json.dumps({'event': 'ready', 'scenario_id': 'nat_peer', 'role': role,
                       'public_key_hex': key or '1' * 64}) + '\n'


def pair_env_fixture(ok=True):
    """A synthetic recorded ENV decision, used to check the reporting rules."""
    return {'pre': {'ok': ok}, 'post': {'ok': ok}, 'snapshot': {'complete': ok},
            'nat_trace': {'ok': ok}}


def pair_bound_checks(failures):
    """The `bound` barrier: B's fixed endpoint first, then A's real client socket."""
    isolation = {'uid_map_initial': False, 'child_netns_inode': 100,
                 'parent_netns_inode': 7, 'own_netns_inode': 100}

    def bound(expected_role, local, **overrides):
        record = {'event': 'bound', 'scenario_id': 'nat_peer', 'role': expected_role,
                  'socket': NODE_SOCKET, 'local_addr': local, 'isolation': isolation}
        record.update(overrides)
        return record

    if not pair_bound_verdict(bound('B', f'{OBSERVER_A}:47777'), 'B', 100, 7)['ok']:
        failures.append('a valid B bound event was rejected')
    if not pair_bound_verdict(bound('A', f'{CLIENT_IP}:41000'), 'A', 100, 7)['ok']:
        failures.append('a valid A bound event was rejected')
    for what, record, role, child, parent in (
            ('B on another port', bound('B', f'{OBSERVER_A}:47778'), 'B', 100, 7),
            ('B on another address', bound('B', f'{OBSERVER_B}:47777'), 'B', 100, 7),
            ('A on another address', bound('A', '10.77.0.9:41000'), 'A', 100, 7),
            ('A on a zero port', bound('A', f'{CLIENT_IP}:0'), 'A', 100, 7),
            ('a result event', bound('A', f'{CLIENT_IP}:41000', event='result'), 'A', 100, 7),
            ('another role', bound('B', f'{OBSERVER_A}:47777', role='A'), 'B', 100, 7),
            ('another scenario', bound('A', f'{CLIENT_IP}:41000', scenario_id='nat_stun'),
             'A', 100, 7),
            ('another socket', bound('A', f'{CLIENT_IP}:41000', socket=1), 'A', 100, 7),
            ('a missing isolation', bound('A', f'{CLIENT_IP}:41000', isolation=None), 'A',
             100, 7),
            ('a foreign child inode', bound('A', f'{CLIENT_IP}:41000'), 'A', 101, 7),
            ('no bound record', None, 'A', 100, 7)):
        if pair_bound_verdict(record, role, child, parent)['ok']:
            failures.append(f'a bound event with {what} was accepted')


def pair_result_checks(failures):
    """Ready/result shape, roles, epochs, counts and cross-role agreement."""
    line = pair_ready_line('A')
    if not pair_ready_verdict(line, 'A')['ok']:
        failures.append('a valid Actor ready line was rejected')
    if pair_ready_verdict(line, 'B')['ok']:
        failures.append('an A ready line was accepted for role B')
    for what, broken in (
            ('the other role', line.replace('"A"', '"B"')),
            ('no newline', line.rstrip()),
            ('an empty line', ''),
            ('an oversized line', 'x' * (PAIR_READY_MAX + 1)),
            ('another scenario', line.replace('nat_peer', 'nat_stun')),
            ('another event', line.replace('"ready"', '"hello"')),
            ('an uppercase key', line.replace('1' * 64, 'A' * 64)),
            ('a non-hex key', line.replace('1' * 64, 'g' * 64)),
            ('an extra key',
             line.rstrip()[:-1] + ', "secret": "x"}')):
        if pair_ready_verdict(broken, 'A')['ok']:
            failures.append(f'a ready line with {what} was accepted')

    a, b = pair_record('A'), pair_record('B')
    verdict = pair_result_verdict(a, 'A', PAIR_BUSINESS_PACKETS)
    if not verdict['ok']:
        failures.append(f'a valid A result was rejected: {verdict["problems"]!r}')
    if not pair_result_verdict(b, 'B', PAIR_BUSINESS_PACKETS)['ok']:
        failures.append('a valid B result was rejected')
    if pair_result_verdict(a, 'B', PAIR_BUSINESS_PACKETS)['ok']:
        failures.append('an A result was accepted as role B')
    forged = {
        'a FAIL status': {'status': 'FAIL'},
        'a BLOCKED status': {'status': 'BLOCKED'},
        'an error code': {'error_code': 'HANDSHAKE_FAILED'},
        'the wrong mode': {'mode': 'NOISE'},
        'seven sent': {'sent': 7},
        'seven received': {'received': 7},
        'seven unique sent counters': {'unique_sent_counters': 7},
        'seven unique received sequences': {'unique_received_sequences': 7},
        'seven verified payloads': {'payload_verified': 7},
        'non-contiguous counters': {'counter_contiguous': False},
        'an unstable epoch': {'epoch_stable': False},
        'a missing neighbor': {'neighbor_ready': False},
        'an inactive path': {'path_active': False},
        'an epoch reused as the business epoch': {'neighbor_epoch': 'c' * 32},
        'the same id on both sides': {'peer_node_id': 'a' * 64},
        'two sessions': {'session_count': 2},
        'an epoch past the deadline': {'elapsed_ms': PAIR_DEADLINE_MS + 1},
        'a nonzero error counter': {'stats': {'errors': 1}},
        'a non-hex epoch': {'session_epoch': 'not-hex'},
        'a non-hex node id': {'node_id': 'zz'},
        'a claimed deployment permission': {'public_deployment_allowed': True},
        'a claimed relay test permission': {'controlled_public_relay_test_allowed': True},
    }
    for what, change in forged.items():
        if pair_result_verdict(dict(a, **change), 'A', PAIR_BUSINESS_PACKETS)['ok']:
            failures.append(f'a result with {what} was accepted')
    missing = {key: value for key, value in a.items() if key != 'payload_verified'}
    if pair_result_verdict(missing, 'A', PAIR_BUSINESS_PACKETS)['ok']:
        failures.append('a result missing a required key was accepted')

    cross = pair_cross_verdict(a, b)
    if not cross['ok']:
        failures.append(f'a valid cross-role pair was rejected: {cross["problems"]!r}')
    for what, broken_a, broken_b in (
            ('different E2E epochs', {'session_epoch': 'e' * 32}, b),
            ('a swapped node id', {'node_id': 'b' * 64}, b),
            ('no peer id on B', a, {'peer_node_id': 'f' * 64})):
        if pair_cross_verdict(dict(a, **broken_a), dict(b, **broken_b))['ok']:
            failures.append(f'a cross-role pair with {what} was accepted')


def pair_stun_checks(failures):
    """A's four same-socket STUN facts and B's fixed routed endpoint."""
    a, b = pair_record('A'), pair_record('B')
    verdict = pair_stun_verdict(a, 'A', 'EIM')
    if not verdict['ok']:
        failures.append(f'a valid A STUN record was rejected: {verdict["problems"]!r}')
    if pair_stun_verdict(a, 'A', 'EDM')['ok']:
        failures.append('an EIM A record was accepted as EDM')
    verdict = pair_stun_verdict(b, 'B', 'EIM')
    if not verdict['ok']:
        failures.append(f'a valid B STUN record was rejected: {verdict["problems"]!r}')
    for what, change in (
            ('three observations', {'observations': a['observations'][:3]}),
            ('no observations', {'observations': []}),
            ('another socket', {'socket': 1}),
            ('a foreign local address', {'local_addr': '10.77.0.9:4000'}),
            ('a duplicated server', {'observations': a['observations'][:3]
                                         + [a['observations'][0]]}),
            ('a missing observation list', {'observations': None}),
            ('a zero local port', {'local_addr': f'{CLIENT_IP}:0'})):
        if pair_stun_verdict(dict(a, **change), 'A', 'EIM')['ok']:
            failures.append(f'an A result with {what} was accepted')
    for what, change in (
            ('a foreign external address', {'external_addr': '10.99.0.1:40001'}),
            ('a zero external port', {'external_addr': f'{NAT_PUBLIC}:0'}),
            ('an oversized external port', {'external_addr': f'{NAT_PUBLIC}:65536'}),
            ('a stale observation', {'expires_at_ms': 1}),
            ('a future observation', {'observed_at_ms': 10_000}),
            ('no request', {'request_sent': False}),
            ('an error', {'error': 'no reply'}),
            ('another socket', {'socket': 1}),
            ('another local address', {'local_addr': f'{CLIENT_IP}:41001'})):
        observations = [dict(entry) for entry in a['observations']]
        observations[1].update(change)
        if pair_stun_verdict(dict(a, observations=observations), 'A', 'EIM')['ok']:
            failures.append(f'an A result with {what} was accepted')
    if pair_stun_verdict(dict(b, stats=dict(b['stats'], stun_requests=1)), 'B', 'EIM')['ok']:
        failures.append('a non-prober B issued STUN without detection')
    if pair_stun_verdict(dict(b, observations=a['observations']), 'B', 'EIM')['ok']:
        failures.append('B was allowed to report STUN observations')
    if pair_stun_verdict(dict(b, local_addr=f'{OBSERVER_A}:47778'), 'B', 'EIM')['ok']:
        failures.append('B was accepted on a non-fixed bootstrap port')
    for field in ('control_errors', 'dropped', 'forwarded'):
        broken = dict(a, stats=dict(a['stats'], **{field: 1}))
        if pair_result_verdict(broken, 'A', 8)['ok']:
            failures.append('nonzero real Actor error statistic was accepted')
    if pair_result_verdict(dict(a, stats={}), 'A', 8)['ok']:
        failures.append('missing real Actor statistics were accepted')
    # The contract also fixes A's own STUN request/reply accounting at four each.
    four = dict(a['stats'], stun_requests=4, stun_replies=4)
    for what, change in (('a missing request', {'stun_requests': 3}),
                         ('a missing reply', {'stun_replies': 3}),
                         ('no stats at all', None)):
        if pair_stun_verdict(dict(a, stats=change if change is not None else None),
                             'A', 'EIM')['ok']:
            failures.append(f'an A result with {what} was accepted as four observations')
    if not pair_stun_verdict(dict(a, stats=four), 'A', 'EIM')['ok']:
        failures.append('the contract four-request/four-reply accounting was rejected')

    if not pair_isolation_verdict(a, 100, 7)['ok']:
        failures.append('a valid Actor isolation record was rejected')
    # The isolation record is now mandatory: its absence is a failure, not a soft pass.
    if pair_isolation_verdict(dict(a, isolation=None), 100, 7)['ok']:
        failures.append('an Actor without its actual isolation record was accepted')
    if pair_isolation_verdict(dict(a, isolation='x'), 100, 7)['ok']:
        failures.append('a non-object isolation record was accepted')
    for role, record, child, parent in (
            ('another child inode', a, 101, 7),
            ('another parent inode', a, 100, 8),
            ('an initial uid map',
             dict(a, isolation=dict(a['isolation'], uid_map_initial=True)), 100, 7),
            ('a foreign own inode',
             dict(a, isolation=dict(a['isolation'], own_netns_inode=99)), 100, 7)):
        if pair_isolation_verdict(record, child, parent)['ok']:
            failures.append(f'an Actor record with {what} was accepted')

    cfg = pair_cfg('1' * 64, '2' * 12)
    if json.loads(cfg) != {'peer_public_key_hex': '1' * 64, 'network_id_hex': '2' * 12}:
        failures.append(f'the Actor configuration document is {cfg!r}')
    if len(cfg) > PAIR_CFG_MAX:
        failures.append('the Actor configuration exceeds its stdin bound')
    network_id = pair_network_id()
    if len(network_id) != PAIR_NETWORK_ID_HEX or not pair_hex(network_id, PAIR_NETWORK_ID_HEX):
        failures.append(f'the issued network id {network_id!r} is not 12 lowercase hex')
    if pair_network_id() == network_id:
        failures.append('two cells would share one network id')


class FakeProcess:
    """Enough of Popen for the pure holder helpers; no socket and no child."""

    def __init__(self, returncode=0):
        self.returncode = returncode
        self.stdin = io.StringIO()
        self.stdout = io.StringIO('')

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


def trace_checks(failures):
    """Trace accounting, snapshot bounds and ENV-vs-business separation."""
    reader = TraceReader(io.StringIO(''))
    reader.account('NAT EIM/EIF map lc=40000 -> 192.168.170.2:49152 for 192.168.170.10:3478\n')
    reader.account('NAT EIM/EIF PASS inbound (\'192.168.170.10\', 3478) -> ep 49152\n')
    reader.account('NAT EIM/EIF DROP inbound (\'192.168.170.11\', 3478) -> ep 49152\n')
    reader.account('NAT EIM/EIF DROP outbound 192.168.170.11:3479 (unreachable)\n')
    snapshot = reader.snapshot()
    if snapshot['counts'] != {'mapped': 1, 'inbound_passed': 1, 'inbound_dropped': 1,
                              'outbound_dropped': 1}:
        failures.append(f'the trace counters are {snapshot["counts"]!r}')
    if not snapshot['complete']:
        failures.append('a clean trace snapshot was marked incomplete')
    reader.account('NAT ' + 'x' * PAIR_TRACE_LINE + '\n')
    if reader.snapshot()['complete']:
        failures.append('an over-long trace line was accepted')
    bounded = TraceReader(io.StringIO(''))
    for _ in range(PAIR_TRACE_LINES + 1):
        bounded.account('NAT EIM/EIF DROP inbound (192.168.170.11, 3478)\n')
    capped = bounded.snapshot()
    if capped['complete']:
        failures.append('a trace past its line bound was accepted')
    if capped['counts']['inbound_dropped'] != PAIR_TRACE_LINES:
        failures.append('a trace past its line bound kept counting')

    settled = {'counts': dict.fromkeys(TRACE_COUNTERS, 0), 'lines': 3, 'errors': [],
               'complete': True, 'settled': True}
    if not pair_trace_verdict(settled)['ok']:
        failures.append('a settled clean trace was rejected')
    for what, trace in (
            ('an unsettled trace', dict(settled, settled=False)),
            ('a trace with an error', dict(settled, errors=['trace exceeded'])),
            ('no trace at all', None)):
        if pair_trace_verdict(trace)['ok']:
            failures.append(f'{what} was accepted as NAT evidence')

    sent = {'same_tuple': 1, 'same_ip_other_port': 1, 'other_ip': 1}
    received = {'same_tuple': 1, 'same_ip_other_port': 0, 'other_ip': 0}
    stun = {f'{host}:{port:d}': 1 for host, port in DESTS}
    good_snapshot = {'event': 'snapshot', 'complete': True, 'stun': stun,
                     'filtering': {'opens': 1, 'sent': sent, 'sent_total': 3}}
    if not pair_snapshot_verdict(good_snapshot, 'EDF')['ok']:
        failures.append('a valid observer snapshot was rejected for EDF')
    # Observer send counts cannot identify filtering; actual client deliveries do.
    if not pair_snapshot_verdict(good_snapshot, 'EIF')['ok']:
        failures.append('the common three-sender snapshot was rejected for EIF')
    for what, snapshot in (
            ('no snapshot', None),
            ('an incomplete snapshot', dict(good_snapshot, complete=False)),
            ('a snapshot with problems', dict(good_snapshot, problems=['truncated'])),
            ('a snapshot with three listeners',
             dict(good_snapshot, stun=dict(list(stun.items())[:3])))):
        if pair_snapshot_verdict(snapshot, 'EDF')['ok']:
            failures.append(f'{what} was accepted as environment evidence')

    axes = {'mapping': {'observations': [{'external_port': 40001}] * 4},
            'allocation': {'summary': {'ok': True}},
            'axis_selfcheck': {'ok': True}, 'filtering': {'received': received}}
    contradicting = {'inbound_dropped': 2, 'inbound_passed': 6}
    if pair_env_verdict(dict(axes, filtering={'received': received}), good_snapshot,
                        contradicting, 'EIM', 'EDF', 'sequential')['ok']:
        failures.append('an ENV verdict passed with a contradicted NAT trace')
    good_trace = {'inbound_dropped': 2, 'inbound_passed': 1 + sum(sent.values())
                  + sum(received.values())}
    env = pair_env_verdict(dict(axes, filtering={'received': received}), good_snapshot,
                           good_trace, 'EIM', 'EDF', 'sequential')
    if not env['ok']:
        failures.append(f'a valid ENV verdict was rejected: {env["problems"]!r}')
    if pair_env_verdict(axes, good_snapshot, good_trace, 'EIM', 'EIF', 'sequential')['ok']:
        failures.append('actual EDF deliveries were accepted as EIF')
    for what, broken in (
            ('a failing axis self-check', dict(axes, axis_selfcheck={'ok': False})),
            ('a failing allocator', dict(axes, allocation={'summary': {'ok': False}})),
            ('a client worker error', dict(axes, error='no socket')),
            ('a filtering mismatch',
             dict(axes, filtering={'received': dict(received, other_ip=1)}))):
        if pair_env_verdict(broken, good_snapshot, good_trace, 'EIM', 'EDF',
                            'sequential')['ok']:
            failures.append(f'{what} was accepted as valid environment evidence')

    # A real business exchange adds packets, but must not rewrite the ENV proof.
    business_trace = dict(good_trace, inbound_passed=good_trace['inbound_passed'] + 31)
    pair = {'requested': True, 'env': {'snapshot': good_snapshot, 'nat_trace': good_trace}}
    observed, selected_trace = environment_evidence(pair, {}, business_trace)
    if not filtering_trace(received, sent, observed['stun'], selected_trace, 'EDF')['ok']:
        failures.append('business traffic contaminated the pre-mesh ENV equation')
    if filtering_trace(received, sent, observed['stun'], business_trace, 'EDF')['ok']:
        failures.append('the ENV equation silently absorbed business traffic')
    legacy, legacy_trace = environment_evidence({'requested': False}, good_snapshot, business_trace)
    if legacy is not good_snapshot or legacy_trace is not business_trace:
        failures.append('non-mesh modes lost their original trace accounting')
    # The pre-mesh trace and the post-mesh total are separate records.
    snap_before = {'counts': dict(good_trace), 'complete': True, 'settled': True}
    snap_after = {'counts': dict(good_trace), 'complete': True, 'settled': True}
    if not pair_post_verdict(good_snapshot, good_snapshot, snap_before, snap_after)['ok']:
        failures.append('a stable post-mesh total was rejected')
    moved = dict(good_snapshot, stun={f'{host}:{port:d}': 4 for host, port in DESTS})
    if pair_post_verdict(good_snapshot, moved, snap_before, snap_after)['ok']:
        failures.append('an unexplained STUN delta was accepted after the mesh stage')
    if pair_post_verdict(good_snapshot, moved,
                         snap_before, snap_after)['stun_delta_plausible']:
        failures.append('an unexplained STUN delta was not reported as such')
    # A's own four bootstrap observations are expected and must stay acceptable.
    a_stun = {f'{host}:{port:d}': 2 for host, port in DESTS}
    if not pair_post_verdict(good_snapshot, dict(good_snapshot, stun=a_stun),
                             snap_before, snap_after)['ok']:
        failures.append("A's expected four bootstrap STUN observations were rejected")
    unbounded = dict.fromkeys(a_stun, 2 + PAIR_STUN_DELTA_PER_SERVER)
    if pair_post_verdict(good_snapshot, dict(good_snapshot, stun=unbounded),
                         snap_before, snap_after)['ok']:
        failures.append('unbounded STUN retries after the mesh stage were accepted')
    if pair_post_verdict(good_snapshot,
                         dict(good_snapshot, filtering={'sent': {'same_tuple': 9}}),
                         snap_before, snap_after)['ok']:
        failures.append('a business stage that sent filter traffic was accepted')
    if pair_post_verdict(good_snapshot, good_snapshot, snap_before, None)['ok']:
        failures.append('a missing post-mesh trace was accepted')
    if pair_post_verdict(good_snapshot, None, snap_before, snap_after)['ok']:
        failures.append('a missing post-mesh snapshot was accepted')
    backwards = {'counts': dict(good_trace, inbound_passed=0), 'complete': True}
    if pair_post_verdict(good_snapshot, good_snapshot, snap_before, backwards)['ok']:
        failures.append('a NAT trace that went backwards was accepted')

    if not pair_lab_proven(pair_env_fixture(True)):
        failures.append('a fully proven pair environment was rejected')
    if pair_lab_proven(pair_env_fixture(False)) or pair_lab_proven({}):
        failures.append('an unproven pair environment was accepted')

    from unittest import mock
    held = {'process': FakeProcess(returncode=None), 'pid': 11, 'inode': 100}
    with mock.patch.object(FIXTURE, 'netns_inode', return_value=100):
        if not holder_alive(held):
            failures.append('a live unchanged holder was rejected')
    with mock.patch.object(FIXTURE, 'netns_inode', return_value=101):
        if holder_alive(held):
            failures.append('a holder whose inode changed was accepted')
    gone = {'process': FakeProcess(), 'pid': 11, 'inode': 100}
    gone['process'].returncode = 1
    if holder_alive(gone):
        failures.append('a dead holder was accepted')
    with mock.patch.object(FIXTURE, 'netns_inode', return_value=100):
        if not pair_env_ready({'client': gone, 'observer': held}, time.monotonic()):
            failures.append('the holder gate ignored a dead client holder')
        if pair_env_ready({'client': held, 'observer': held}, time.monotonic()):
            failures.append('the holder gate rejected two live holders')
        if not pair_env_ready({'client': held, 'observer': held},
                              time.monotonic() - PAIR_MIN_REMAINING):
            failures.append('an exhausted observer budget was accepted')

    for node_mode, pair_mode, expected in [(False, False, (6, 6)),
                                           (True, False, (7, 6)),
                                           (False, True, (8, 7))]:
        if mode_process_limits(node_mode, pair_mode) != expected:
            failures.append('per-mode hard registration cap is incorrect')
    if mode_budget_verdict(7, 6, *mode_process_limits(False, False))['ok']:
        failures.append('default mode accepted a seventh sequential process')
    # Object keys cannot confuse two distinct process instances or their buffered lines.
    first, second = FakeProcess(), FakeProcess()
    _READ_BUFFER[first] = b'first-instance\n'
    _READ_BUFFER[second] = b'second-instance\n'
    if take_buffer(first) != b'first-instance\n' or take_buffer(second) != b'second-instance\n':
        failures.append('process buffers crossed instance ownership')
    early = {'event': 'result', 'scenario_id': 'nat_peer', 'role': 'A', 'status': 'BLOCKED',
             'reason': 'guard refusal ' * 100}
    with mock.patch.dict(MAIN.__dict__, {'read_marker': lambda *_: json.dumps(early) + '\n'}):
        blocked, _process = pair_actor_start('A', held, 7, {'path': '/fixed/network-fixture'},
                                            lambda *_args, **_kw: FakeProcess(returncode=None))
    if not pair_guard_blocked(blocked) or blocked['result'] != early:
        failures.append('pre-ready guard refusal was misclassified as protocol failure')
    if not mode_budget_verdict(7, 6, NODE_PROCESSES_PER_CELL, PROCESSES_PER_CELL)['ok']:
        failures.append('the default mode budget was rejected')
    if not mode_budget_verdict(8, 7, PAIR_CELL_REGISTRATIONS, PAIR_CELL_PEAK)['ok']:
        failures.append('the mesh-pair mode budget was rejected')
    if mode_budget_verdict(9, 7, PAIR_CELL_REGISTRATIONS, PAIR_CELL_PEAK)['ok']:
        failures.append('a registration past the mesh-pair budget was accepted')
    if mode_budget_verdict(8, 8, PAIR_CELL_REGISTRATIONS, PAIR_CELL_PEAK)['ok']:
        failures.append('a mesh-pair peak of eight was accepted')
    if mode_budget_verdict(7, 7, NODE_PROCESSES_PER_CELL, PROCESSES_PER_CELL)['ok']:
        failures.append('a default-mode peak of seven was accepted')


def pair_report_checks(report, failures):
    """Reporting rules: `tested` records an attempt, never a forged success."""
    proven_env = {'pre': {'ok': True}, 'post': {'ok': True}}
    passing = empty_cell(CELLS[0], 'PASS', None, None)
    passing['mesh_pair_requested'] = True
    passing['mesh_pair'] = dict(pair_state(True, 'PASS'), ran=True, scope=PAIR_SCOPE,
                                actors={'A': {'mesh_protocol_tested': True}, 'B': {'mesh_protocol_tested': True}}, env=proven_env)
    passing['mesh_protocol_tested'] = True
    problems = validate_report(dict(report, cells=[passing]))
    if problems:
        failures.append(f'a corroborated mesh-pair PASS cell was rejected: {problems!r}')
    default_cell = empty_cell(CELLS[0], 'PASS', None, None)
    if validate_report(dict(report, cells=[default_cell])):
        failures.append('a plain passing cell was rejected')
    if default_cell['mesh_protocol_tested'] is not False:
        failures.append('a cell that ran no mesh stage claims a protocol test')
    pair = passing['mesh_pair']

    # A proven lab whose Actors really attempted the protocol may record tested=true
    # while failing; that is an attempt record, not a pass claim.
    attempted_fail = dict(passing, status='FAIL', classification='MESH_PAIR_FAILED',
                          mesh_pair=dict(pair, status='FAIL', stage='protocol'))
    problems = validate_report(dict(report, cells=[attempted_fail]))
    if problems:
        failures.append(f'an evidenced protocol attempt was rejected: {problems!r}')
    not_recorded = dict(attempted_fail, mesh_protocol_tested=False)
    if not validate_report(dict(report, cells=[not_recorded])):
        failures.append('a real protocol attempt in a proven lab went unrecorded')

    forbidden = {
        'tested without a requested run': dict(
            passing, mesh_pair_requested=False),
        'tested without a started Actor': dict(
            passing, mesh_pair=dict(pair, ran=False)),
        'tested over an unproven lab': dict(
            passing, mesh_pair=dict(pair, env={'pre': {'ok': False}})),
        'tested after an environment failure': dict(
            passing, status='FAIL', classification='INVALID_LAB',
            mesh_pair=dict(pair, status='FAIL', stage='environment',
                           actors={'A': {'mesh_protocol_tested': False}, 'B': {'mesh_protocol_tested': False}})),
        'tested after a guard refusal': dict(
            passing, status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE',
            mesh_pair=dict(pair, status='FAIL', stage='guard')),
        'tested with a failing stage but a PASS status': dict(
            passing, mesh_pair=dict(pair, status='FAIL', stage='protocol')),
        'tested as a non-mesh failure': dict(
            passing, status='FAIL', classification='INVALID_LAB',
            mesh_pair=dict(pair, status='FAIL', stage='protocol')),
        'an Actors record that disagrees': dict(
            passing, mesh_pair=dict(pair, actors={})),
        'a FAIL without a stage': dict(
            passing, status='FAIL', classification='MESH_PAIR_FAILED',
            mesh_protocol_tested=False,
            mesh_pair=dict(pair, status='FAIL', stage=None)),
        'a scope the driver never measured': dict(
            passing, mesh_pair=dict(pair, scope='dual_nat')),
    }
    for what, built in forbidden.items():
        if not validate_report(dict(report, cells=[built])):
            failures.append(f'the schema accepted {what}')
    hidden = dict(passing, status='FAIL', classification='INVALID_LAB',
                  mesh_protocol_tested=True)
    hidden['mesh_pair'] = dict(pair, status='FAIL', stage='environment')
    if validate_report(dict(report, cells=[hidden])):
        failures.append('a post-mesh environment failure hid the actual protocol attempt')
    no_protocol = dict(attempted_fail, mesh_protocol_tested=False,
                       mesh_pair=dict(pair, status='FAIL', stage='protocol',
                                      actors={'A': {}, 'B': {}}))
    if validate_report(dict(report, cells=[no_protocol])):
        failures.append('an executable with no protocol evidence was labelled as tested')
    if not validate_report(dict(report, cells=[dict(no_protocol, mesh_protocol_tested=True)])):
        failures.append('spawning a non-Actor executable fabricated a protocol test')
    evidenced = dict(passing, status='FAIL', classification='MESH_PAIR_FAILED',
                     mesh_protocol_tested=True)
    evidenced['mesh_pair'] = dict(pair, status='FAIL', stage='protocol')
    if validate_report(dict(report, cells=[evidenced])):
        failures.append('an evidenced mesh-pair failure was rejected')
    # A partial run must stay NOT_TESTED even when one cell really tested the protocol.
    partial = dict(report, cells=[evidenced])
    partial['status'], _reason = aggregate(partial['cells'])
    if partial['status'] != 'FAIL':
        failures.append('a failed cell was aggregated as something other than FAIL')
    blocked = dict(passing, status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE',
                   mesh_protocol_tested=False)
    blocked['mesh_pair'] = dict(pair, status='NOT_TESTED', ran=False, actors={})
    if validate_report(dict(report, cells=[blocked])):
        failures.append('a blocked mesh-pair cell was rejected')
    if not validate_report(dict(report, mesh_protocol_tested=True)):
        failures.append('a top-level protocol claim without a requested run was accepted')
    if not validate_report(dict(report, mesh_pair={'requested': True})):
        failures.append('a top-level mesh_pair that disagrees was accepted')
    base = base_report('matrix')
    if validate_report(base):
        failures.append(f'the default base report is invalid: {validate_report(base)!r}')
    if base['mesh_protocol_tested'] is not False:
        failures.append('the base report claims a mesh protocol test')


def self_test():
    missing_paths = set(SOURCE_FILES) - SOURCE_PATHS.keys()
    if missing_paths:
        return [f'no manifest source path: {name}' for name in sorted(missing_paths)]
    failures = [f'missing source: {name}' for name, digest in source_hashes().items() if digest is None]
    if not {'owned_runtime.py', 'mesh-fixture.py', 'mesh-nat-fixture.py', 'mesh-nat-selftest.py',
            'crates/bee-node/examples/network-fixture/helpers.rs'} <= set(SOURCE_FILES):
        failures.append('the source manifest omits the shared fixture runtime or packet helpers')
    if SOURCE_PATHS.get('owned_runtime.py') != RUNTIME_PATH or not os.path.isfile(RUNTIME_PATH):
        failures.append('the shared fixture runtime is not the manifest\'s own sibling file')
    for name, check in (('stun', stun_checks), ('judging', judging_checks),
                        ('report', report_checks), ('topology', topology_checks),
                        ('input', input_checks), ('node', node_checks),
                        ('pair-ready-result', pair_result_checks),
                        ('pair-bound', pair_bound_checks),
                        ('pair-stun', pair_stun_checks),
                        ('pair-trace', trace_checks),
                        ('allocator', allocator_checks), ('interrupt', interrupt_checks)):
        try:
            check(failures)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
            failures.append(f'{name} self-test raised {exc!r}')
    try:
        pair_report_checks(base_report('self-test'), failures)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
        failures.append(f'pair-report self-test raised {exc!r}')
    return failures
