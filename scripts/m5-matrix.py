#!/usr/bin/env python3
'''Opt-in three-physical-host TUN/Relay recovery component; never a full M5 gate by itself.'''
import argparse
import hashlib
import importlib.util
import json
import secrets
import shlex
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('m5_business', Path(__file__).with_name('m5-business.py'))
BUSINESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUSINESS)
BASE = BUSINESS.BASE
ROUNDS = 10
TOTAL = 1100
RUN_DEADLINE = float('inf')
WORK_JUMP = False
SSH_CONTROL = None
# The operator authorized this route; keep the destination's original work host-key pin.
WORK_PROXY = ('ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oUpdateHostKeys=no '
              '-oForwardAgent=no -oConnectTimeout=5 -W 100.118.36.111:22 root@192.168.2.200')


def with_work_jump(argv, target):
    options = ['-oForwardAgent=no', '-oConnectTimeout=15', '-oServerAliveInterval=5', '-oServerAliveCountMax=2']
    if SSH_CONTROL is not None:
        options += ['-oControlMaster=auto', '-oControlPersist=1200', '-oControlPath=' + SSH_CONTROL + '/%C']
    if WORK_JUMP and target == 'work':
        options += ['-oProxyCommand=' + WORK_PROXY, '-oForwardAgent=no']
    return [argv[0], *options, *argv[1:]]


def ssh_argv(target, script):
    return with_work_jump(BASE.ssh_argv(target, script), target)


def scp_argv(target, source, destination):
    return with_work_jump(BASE.scp_argv(target, source, destination), target)


def until(seconds):
    if time.monotonic() >= RUN_DEADLINE:
        raise ValueError('TOTAL_DEADLINE')
    return min(RUN_DEADLINE, time.monotonic() + seconds)


def command(host, script, seconds=30):
    return BASE.run_command(ssh_argv(host['ssh_target'], script), host['role'], until(seconds), 2)[0]


def parse_inventory(path):
    with open(path, encoding='utf-8') as handle:
        text = handle.read(BASE.MAX_INVENTORY + 1)
    if len(text) > BASE.MAX_INVENTORY:
        raise ValueError('INVENTORY_BOUND')
    data = json.loads(text)
    if set(data) != {'hosts', 'operator_physical_attestation', 'owned_business_namespace_allowed', 'owned_nft_fault_allowed'}:
        raise ValueError('INVENTORY_FIELDS')
    if any(data[field] is not True for field in ('operator_physical_attestation', 'owned_business_namespace_allowed', 'owned_nft_fault_allowed')):
        raise ValueError('OPERATOR_SCOPE_NOT_CONFIRMED')
    config, problems = BASE.parse_inventory(json.dumps({'network_mutation_allowed': False, 'hosts': data['hosts']}))
    if problems:
        raise ValueError('INVENTORY:' + ','.join(problems))
    for host in config['hosts']:
        _normalized, host['_address'], host['_port'], _problem = BASE.parse_bind(host['bind'])
    if any(h['_port'] not in (47817, 47819) or h['_address'].version != 6 for h in config['hosts']):
        raise ValueError('EXACT_ULA_AND_SAFE_PORTS_REQUIRED')
    return config


class Guard(BASE.Session):
    def actor_line(self, line):
        if line.startswith(b'{'):
            super().actor_line(b'M5_ACTOR ' + line)
        else:
            super().actor_line(line)


def guard(host, table, a, b):
    script = 'exec sudo -n setsid python3 ' + shlex.quote(host['directory'] + '/m5-lease.py')
    script += ' --execute --table ' + table + ' --a ' + str(a['_address']) + ' --a-port ' + str(a['_port'])
    script += ' --b ' + str(b['_address']) + ' --b-port ' + str(b['_port'])
    process = BASE.spawn(ssh_argv(host['ssh_target'], script), 'lease', stdin=True)
    session = Guard(process, 'lease-' + host['role'])
    try:
        ready = session.next_event('lease_ready', until(10))
        if ready.get('table') != table or ready.get('owned') is not True or ready.get('active') is not False:
            raise ValueError('LEASE_READY')
    except BaseException:
        BASE.reap(process, 1)
        raise
    return session, ready


def heartbeat(session, stop):
    while not stop.wait(5):
        try:
            session.send('heartbeat')
        except BASE.Stage:
            return


def lease_status(session, action):
    session.send(action)
    if action != 'status':
        session.send('status')
    row = session.next_event('lease_status', until(8))
    if type(row.get('packets')) is not int or row['packets'] < 0 or type(row.get('active')) is not bool:
        raise ValueError('LEASE_STATUS')
    if (action == 'drop' and row['active'] is not True) or (action == 'clear' and row['active'] is not False):
        raise ValueError('LEASE_PHASE')
    return row


def rollback_drill(host, table, a, b):
    session, ready = guard(host, table, a, b)
    # Kill the actual owned SSH controller, without sending stop or nft delete.
    BASE.reap(session.process, 1)
    query = f'''tries=0; while [ "$tries" -lt 55 ]; do
out=$(LC_ALL=C sudo -n nft -j list table inet {table} 2>&1); code=$?
if [ "$code" -ne 0 ]; then
case "$out" in *"No such file or directory"*) printf 'GUARD_REMOVED\\n'; exit 0;; *) printf 'VERIFY_DENIED\\n'; exit 2;; esac
fi
tries=$((tries+1)); sleep 1
done; printf 'GUARD_REMAINS\\n'; exit 2'''
    output = command(host, query, 65)
    if output != b'GUARD_REMOVED\n':
        raise ValueError('ROLLBACK_DRILL_FAILED')
    return {'host': host['ssh_target'], 'table': table, 'ready': ready,
            'fault': 'SIGKILL_owned_SSH_controller', 'explicit_delete_after_fault': False,
            'independent_table_removal': True}


def next_event(session, kind, seconds=30):
    return session.next_event(kind, until(seconds))


def probe(sessions, command_name, evidence, expected_hop=None):
    sessions['b'].send(command_name)
    sent, received = next_event(sessions['b'], 'sent', 35), next_event(sessions['a'], 'received', 8)
    if (not BASE.is_byte_list(sent.get('epoch'), 16) or not BASE.is_byte_list(received.get('epoch'), 16) or sent['epoch'] != received.get('epoch')
            or received.get('peer') != evidence['ids']['b'] or received.get('probe') != sent.get('probe')
            or type(received.get('probe')) is not int or not BASE.is_byte_list(received.get('peer'), 32)
            or not BASE.is_byte_list(received.get('ingress'), 32) or not BASE.is_byte_list(sent.get('next_hop'), 32)
            or not BASE.is_byte_list(sent.get('path'), 16) or type(sent.get('paths')) is not int or sent['paths'] < 1
            or type(sent.get('probe')) is not int or sent['probe'] != evidence.get('last_probe', 0) + 1):
        raise ValueError('PROBE_DELIVERY_MISMATCH')
    if evidence.get('epoch') is not None and sent['epoch'] != evidence['epoch']:
        raise ValueError('BUSINESS_EPOCH_CHANGED')
    expected_ingress = evidence['ids']['b'] if expected_hop == evidence['ids']['a'] else expected_hop
    if expected_hop is not None and (sent.get('next_hop') != expected_hop or received.get('ingress') != expected_ingress):
        raise ValueError('OBSERVED_INGRESS_MISMATCH')
    evidence['epoch'], evidence['last_probe'] = sent['epoch'], sent['probe']
    row = {'sent': sent, 'received': received}
    evidence['probes'].append(row)
    return row


def actor_status(session):
    session.send('status')
    return next_event(session, 'status', 8)


def application(sessions, family, evidence, via_relay=False):
    ready_until = until(20)
    for role in ('a', 'b'):
        while actor_status(sessions[role]).get('ready_paths', 0) < (1 if via_relay else 2):
            if time.monotonic() >= ready_until:
                raise ValueError('BIDIRECTIONAL_APPLICATION_PATH_NOT_READY')
            time.sleep(0.2)
    before = {role: actor_status(sessions[role]) for role in ('a', 'b')} if via_relay else None
    sessions['a'].send('ping' + str(family))
    ping = next_event(sessions['a'], 'app_ping', 10)
    token = secrets.token_hex(8)
    sessions['a'].send(f'app_client {family} {token}')
    client = next_event(sessions['a'], 'app_client', 40)
    server = next_event(sessions['b'], 'app_received', 8)
    expected = hashlib.sha256(BUSINESS.PAYLOAD).hexdigest()
    if (ping.get('exit') != 0 or ping.get('family') != family
            or client.get('token') != token or server.get('token') != token
            or client.get('family') != family or server.get('family') != family
            or client.get('bytes') != 262144 or server.get('bytes') != 262144
            or client.get('sha256') != expected or server.get('sha256') != expected):
        raise ValueError('ACTUAL_APPLICATION_MISMATCH')
    row = {'ping': ping, 'client': client, 'server': server}
    if via_relay:
        after = {role: actor_status(sessions[role]) for role in ('a', 'b')}
        def count(status):
            return sum(item['packets'] for item in status['tun']['delivered_by_ingress'] if item['id'] == evidence['ids']['r1'])
        if any(count(after[role]) <= count(before[role]) for role in ('a', 'b')):
            raise ValueError('APPLICATION_RELAY_INGRESS_MISSING')
        row.update(ingress_before=before, ingress_after=after, relay_ingress_increased=True)
    evidence['applications'].append(row)
    return row


def recovery_component(sessions, leases, result, deadline):
    result['active_stage'] = 'initial-dual-probe'
    initial = probe(sessions, 'send_two', result, result['ids']['a'])
    if initial['sent']['paths'] < 2:
        raise ValueError('BACKUP_NOT_READY')
    result['active_stage'] = 'start-application-server'
    sessions['b'].send('app_server')
    next_event(sessions['b'], 'app_server_ready', 20)
    for family in (4, 6):
        application(sessions, family, result)
    for number in range(1, ROUNDS + 1):
        result['active_stage'] = 'fault-round:' + str(number)
        row = {'round': number, 'status': 'FAIL'}
        result['rounds'].append(row)
        if time.monotonic() >= deadline:
            raise ValueError('TOTAL_DEADLINE')
        row['before'] = probe(sessions, 'send_two', result, result['ids']['a'])
        if row['before']['sent']['paths'] < 2:
            raise ValueError('BACKUP_NOT_READY')
        row['lease_before'] = {role: lease_status(lease, 'status') for role, lease in leases.items()}
        row['relay_before'] = actor_status(sessions['r1'])
        for lease in leases.values():
            lease_status(lease, 'drop')
        started = time.monotonic_ns()
        row['fault'] = probe(sessions, 'send_after_loss', result, result['ids']['r1'])
        row['recovery_ns'] = time.monotonic_ns() - started
        row['lease_fault'] = {role: lease_status(lease, 'status') for role, lease in leases.items()}
        row['relay_fault'] = actor_status(sessions['r1'])
        if (sum(v['packets'] for v in row['lease_fault'].values()) <= sum(v['packets'] for v in row['lease_before'].values())
                or row['relay_fault'].get('sessions') != 0
                or row['relay_fault']['forwarded'] < row['relay_before']['forwarded'] + 1):
            raise ValueError('ACTUAL_RELAY_OR_DROP_EVIDENCE')
        if number in (1, ROUNDS):
            ready_until = time.monotonic() + 15
            while actor_status(sessions['a']).get('direct_link') is not False:
                if time.monotonic() >= ready_until:
                    raise ValueError('BOTH_ENDPOINT_DIRECT_LOSS_REQUIRED')
                time.sleep(0.5)
            for family in (4, 6):
                application(sessions, family, result, via_relay=True)
        for lease in leases.values():
            lease_status(lease, 'clear')
        row['restored'] = probe(sessions, 'send_two', result, result['ids']['a'])
        if row['restored']['sent']['paths'] < 2:
            raise ValueError('RESTORED_BACKUP_NOT_READY')
        row['status'] = 'PASS'
    result['final_status'] = {role: actor_status(session) for role, session in sessions.items()}
    if result['final_status']['b'].get('paths', 0) < 2 or result['final_status']['r1'].get('sessions') != 0:
        raise ValueError('FINAL_DUAL_READY_OR_RELAY_STATE')
    if len(result['rounds']) != ROUNDS or any(row['status'] != 'PASS' for row in result['rounds']):
        raise ValueError('TEN_FAULT_ROUNDS_REQUIRED')


def restart_component(sessions, result):
    result['active_stage'] = 'initial-restart-business'
    original = probe(sessions, 'send_two', result, result['ids']['a'])
    sessions['b'].send('app_server')
    next_event(sessions['b'], 'app_server_ready', 20)
    for family in (4, 6):
        application(sessions, family, result)
    previous = result['ready']['b']
    epoch = original['sent']['epoch']
    seen_boots = {tuple(previous['boot'])}
    seen_epochs = {tuple(epoch)}
    for number in range(1, ROUNDS + 1):
        result['active_stage'] = 'restart-round:' + str(number)
        row = {'round': number, 'status': 'FAIL'}
        result['rounds'].append(row)
        sessions['b'].send('restart')
        ready = next_event(sessions['b'], 'restarted', 150)
        if (ready.get('id') != previous['id'] or ready.get('pid') == previous['pid']
                or ready.get('boot') == previous['boot'] or ready.get('sequence', 0) <= previous['sequence']
                or ready.get('old_pid') != previous['pid'] or ready.get('old_exit') != -9
                or ready.get('identity_and_journal_directory_unchanged') is not True):
            raise ValueError('PHYSICAL_DURABLE_RESTART_PROOF')
        if not BASE.is_byte_list(ready.get('boot'), 16) or tuple(ready['boot']) in seen_boots:
            raise ValueError('RESTART_BOOT_REUSED')
        seen_boots.add(tuple(ready['boot']))
        row.update(old_ready=previous, new_ready=ready, same_original_journal_auth=True)
        result['epoch'] = None
        result['last_probe'] = 0
        try:
            delivered = probe(sessions, 'send_two', result, result['ids']['a'])
        except (BASE.Stage, ValueError):
            row['diagnostic'] = {}
            for role, session in sessions.items():
                try:
                    row['diagnostic'][role] = actor_status(session)
                except (BASE.Stage, ValueError) as diagnostic_error:
                    row['diagnostic'][role] = {'error': str(diagnostic_error)}
            raise
        if tuple(delivered['sent']['epoch']) in seen_epochs or delivered['sent']['paths'] < 2:
            raise ValueError('RESTART_EPOCH_OR_READY')
        seen_epochs.add(tuple(delivered['sent']['epoch']))
        row.update(status='PASS', old_ready=previous, new_ready=ready, delivered=delivered,
                   epoch_changed=True, same_original_journal_auth=True)
        previous, epoch = ready, delivered['sent']['epoch']
    for family in (4, 6):
        application(sessions, family, result)
    result['final_status'] = {role: actor_status(session) for role, session in sessions.items()}
    if len(result['rounds']) != ROUNDS or result['final_status']['r1'].get('sessions') != 0:
        raise ValueError('TEN_RESTART_ROUNDS_OR_RELAY_STATE')


def run(args, component=None):
    global RUN_DEADLINE, SSH_CONTROL
    result = {'scope': 'three_physical_host_tun_recovery_component', 'status': 'BLOCKED', 'executed': False,
              'physical_mesh_gate': 'NOT_TESTED', 'full_m5_status': 'BLOCKED', 'mesh_protocol_tested': False,
              'public_deployment_allowed': False, 'controlled_public_relay_test_allowed': False,
              'native_nat_evidence': False, 'underlay': 'existing Tailscale ULA', 'rounds': [], 'probes': [],
              'applications': [], 'rollback_drills': [], 'cleanup': {}, 'reason': [], 'hosts': [], 'prepared': False}
    if not args.execute:
        result['reason'] = ['EXECUTE_NOT_REQUESTED']
        return result
    config = parse_inventory(args.inventory)
    uploads, problems = BASE.load_fixture(args.fixture)
    problems += BASE.check_binary(args.binary)
    if problems:
        raise ValueError(','.join(problems))
    problems = BASE.claim_fixture(args.fixture)
    if problems:
        raise ValueError(','.join(problems))
    suite = getattr(args, 'suite', 'recovery')
    result['suite'] = suite
    if suite == 'restart':
        result['scope'] = 'three_physical_host_same_identity_process_restart_component'
    elif suite == 'boundaries':
        result['scope'] = 'three_physical_host_signed_authority_boundary_component'
    nonce = secrets.token_hex(8)
    digest = BASE.sha256_file(args.binary)
    result.update(executed=True, binary_sha256=digest, inventory=args.inventory, work_jump=WORK_JUMP)
    hosts = {h['role']: h for h in config['hosts']}
    sessions, leases, threads = {}, {}, []
    stops = []
    deadline = RUN_DEADLINE = min(RUN_DEADLINE, time.monotonic() + TOTAL)
    previous = {sig: signal.signal(sig, BASE._interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    transport = tempfile.TemporaryDirectory(prefix='bee-m5-ssh-control-')
    SSH_CONTROL = transport.name
    result['ssh_connection_reuse'] = True
    try:
        # Establish and acknowledge all owned directories before any identity or binary upload.
        for role in BASE.ROLES:
            host = hosts[role]
            directory = host['directory'] = f'/tmp/bee-m5-physical-{nonce}-{role}'
            result['hosts'].append({'role': role, 'ssh_target': host['ssh_target'], 'directory': directory, 'bind': host['bind']})
            result['active_stage'] = 'mkdir:' + role
            command(host, BASE.setup_script(directory))
            host['owned'] = True
        for role in BASE.ROLES:
            host = hosts[role]
            directory = host['directory']
            files = [(args.binary, Path(args.binary).name), *uploads[role]]
            files += [(str(Path(__file__).with_name(name)), name) for name in ('m5-ssh.py', 'm5-business.py', 'm5-lease.py')]
            if suite == 'boundaries':
                public_ticket = str(Path(args.fixture) / 'r1.revoked.ticket')
                if BASE.check_fixture_file(public_ticket, 'r1.revoked.ticket') is not None:
                    raise ValueError('RELAY_REVOCATION_FIXTURE')
                files.append((public_ticket, 'r1.revoked.ticket'))
            for local, name in files:
                result['active_stage'] = 'upload:' + role + '/' + name
                argv = scp_argv(host['ssh_target'], local, directory + '/' + name)
                if name == Path(args.binary).name:
                    argv.insert(1, '-C')
                BASE.run_command(argv, 'upload:' + role + '/' + name, until(300 if name == Path(args.binary).name else 20), 2)
            command(host, f'chmod 600 {shlex.quote(directory + "/" + role + ".id")} && chmod 500 {shlex.quote(directory + "/" + Path(args.binary).name)}')
            for local, name in files:
                if name.endswith('.id'):
                    continue
                command(host, 'chmod 400 ' + shlex.quote(directory + '/' + name) if name != Path(args.binary).name else 'true')
                actual = command(host, 'sha256sum ' + shlex.quote(directory + '/' + name)).split()[0].decode()
                if actual != BASE.sha256_file(local):
                    raise ValueError('UPLOADED_FILE_SHA_MISMATCH:' + role + ':' + name)
        result['prepared'] = True
        if suite in ('recovery', 'boundaries'):
            for role in ('a', 'b'):
                if suite == 'recovery':
                    result['active_stage'] = 'rollback-drill:' + role
                    drill = {'host': hosts[role]['ssh_target'], 'table': 'bee_m5_' + secrets.token_hex(8), 'status': 'FAIL'}
                    result['rollback_drills'].append(drill)
                    drill.update(rollback_drill(hosts[role], drill['table'], hosts['a'], hosts['b']))
                    drill['status'] = 'PASS'
                lease, ready = guard(hosts[role], 'bee_m5_' + nonce, hosts['a'], hosts['b'])
                leases[role] = lease
                result.setdefault('leases', {})[role] = ready
                stop = threading.Event()
                thread = threading.Thread(target=heartbeat, args=(lease, stop), daemon=True)
                stops.append(stop)
                thread.start()
                threads.append(thread)
        result['ids'] = {}
        result['ready'] = {}
        for role in BASE.ROLES:
            host = hosts[role]
            script = 'exec unshare --user --map-root-user -- python3 ' + shlex.quote(host['directory'] + '/m5-business.py')
            script += ' --role ' + role + ' --directory ' + shlex.quote(host['directory']) + ' --binary ' + shlex.quote(Path(args.binary).name)
            script += ' --bind ' + shlex.quote(host['bind']) + ' --hub ' + shlex.quote(hosts['r1']['bind'])
            result['active_stage'] = 'start-business:' + role
            sessions[role] = BASE.Session(BASE.spawn(ssh_argv(host['ssh_target'], script), role, stdin=True), role)
            ready = next_event(sessions[role], 'ready', 25)
            failure = BASE.validate_ready(ready, host['bind'], role)
            if failure or not BASE.is_byte_list(ready.get('boot'), 16):
                raise ValueError(failure or 'BOOT_MISSING')
            if role != 'r1' and (ready.get('business_namespace', {}).get('business_links') != ['lo', 'm5tun0'] or ready['business_namespace']['default4'] or ready['business_namespace']['default6']):
                raise ValueError('BUSINESS_ISOLATION_MISSING')
            result['ids'][role] = ready['id']
            result['ready'][role] = ready
        if len({json.dumps(value) for value in result['ids'].values()}) != 3:
            raise ValueError('DUPLICATE_IDENTITY')
        if component is not None:
            component(sessions, leases, hosts, result)
        elif suite == 'restart':
            restart_component(sessions, result)
        else:
            recovery_component(sessions, leases, result, deadline)
        result['status'] = 'PASS_COMPONENT'
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, AssertionError, subprocess.TimeoutExpired, OSError, BASE.Stage, BASE.Interrupted) as error:
        result['reason'].append(str(error)[:512])
        if getattr(error, 'stderr_tail', ''):
            result['diagnostic_stderr'] = error.stderr_tail
    finally:
        RUN_DEADLINE = float('inf')  # Cleanup always gets its independent bounded recovery budget.
        for role, session in reversed(list(sessions.items())):
            try:
                session.send('stop')
                cleanup = next_event(session, 'business_cleanup', 10)
                session.process.wait(timeout=3)
                result['cleanup'][role] = cleanup
                if not all(cleanup.get(field) is True for field in ('actor', 'apps', 'namespace')) or session.process.returncode:
                    raise ValueError('BUSINESS_CLEANUP')
            except (ValueError, BASE.Stage, subprocess.TimeoutExpired) as error:
                if getattr(session, 'cleanup_event', None) is not None:
                    result['cleanup'][role] = session.cleanup_event
                result['reason'].append('CLEANUP:' + role + ':' + str(error)[:256])
            finally:
                BASE.reap(session.process, 1)
        for stop in stops:
            stop.set()
        for thread in threads:
            thread.join(timeout=1)
        for role, lease in leases.items():
            try:
                lease.send('stop')
                stopped = next_event(lease, 'lease_stopped', 10)
                result['cleanup'].setdefault(role, {})['lease'] = stopped
                if stopped.get('cleanup') is not True:
                    raise ValueError('LEASE_NOT_REMOVED')
                lease.process.wait(timeout=3)
            except (ValueError, BASE.Stage, subprocess.TimeoutExpired) as error:
                result['reason'].append('LEASE_CLEANUP:' + role + ':' + str(error)[:256])
            finally:
                BASE.reap(lease.process, 1)
        for host in hosts.values():
            if not host.get('owned'):
                continue
            try:
                if not result['prepared']:
                    command(host, 'rm -rf -- ' + shlex.quote(host['directory']) + ' && test ! -e ' + shlex.quote(host['directory']))
                    result['cleanup'][host['role']] = {'not_started': True, 'directory_removed': True}
                    continue
                helper = shlex.quote(host['directory'] + '/m5-business.py')
                response = command(host, 'python3 ' + helper + ' --cleanup --directory ' + shlex.quote(host['directory']))
                record = json.loads(response.decode().split('M5_ACTOR ', 1)[1])
                if record.get('event') != 'process_cleanup' or record.get('ok') is not True:
                    raise ValueError('RECOVERY_PROCESS_CLEANUP_UNVERIFIED')
                # Only remove after normal namespace/lease cleanup; retain recovery metadata otherwise.
                if result['cleanup'].get(host['role'], {}).get('namespace') is True and not result['reason']:
                    command(host, 'rm -rf -- ' + shlex.quote(host['directory']))
                    result['cleanup'][host['role']]['directory_removed'] = True
            except (BASE.Stage, ValueError, OSError) as error:
                result['reason'].append('RECOVERY_CLEANUP:' + str(error)[:256])
        for host in hosts.values():
            try:
                argv = ssh_argv(host['ssh_target'], 'true')[:-2] + ['-O', 'exit', host['ssh_target']]
                BASE.run_command(argv, 'close-owned-ssh-control', time.monotonic() + 5, 1)
            except BASE.Stage:
                pass  # No master may have been established; ControlPersist bounds a lost local owner to the same finite test lifetime.
        transport.cleanup()
        SSH_CONTROL = None
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if result['reason']:
            result['status'] = 'BLOCKED'
    return result


def self_test():
    global WORK_JUMP, SSH_CONTROL
    prior_control = SSH_CONTROL
    prior_jump = WORK_JUMP
    original = BASE.spawn
    def forbidden(*_args, **_kwargs):
        raise AssertionError('SELF_TEST_NO_SPAWN')
    BASE.spawn = forbidden
    try:
        assert run(argparse.Namespace(execute=False))['reason'] == ['EXECUTE_NOT_REQUESTED']
        WORK_JUMP = True
        for argv in (ssh_argv('work', 'true'), scp_argv('work', '/tmp/public', '/tmp/owned/public')):
            assert '-oProxyCommand=' + WORK_PROXY in argv and '-oForwardAgent=no' in argv
            assert '-oStrictHostKeyChecking=yes' in argv and '-oBatchMode=yes' in argv
        assert all(not word.startswith('-oProxyCommand=') for word in ssh_argv('sab@archlinux30', 'true'))
        WORK_JUMP = False
        assert all(not word.startswith('-oProxyCommand=') for word in ssh_argv('work', 'true'))
        SSH_CONTROL = '/tmp/owned-selftest-control'
        assert '-oControlPath=/tmp/owned-selftest-control/%C' in ssh_argv('work', 'true')
        assert '-oControlPersist=1200' in scp_argv('work', '/tmp/public', '/tmp/owned/public')
        SSH_CONTROL = prior_control

        assert time.monotonic() < until(1) <= time.monotonic() + 1
        data = {'operator_physical_attestation': True, 'owned_business_namespace_allowed': True, 'owned_nft_fault_allowed': True,
                'hosts': [{'role': 'a', 'ssh_target': 'work', 'bind': '[fd42:55::1]:47817'},
                          {'role': 'r1', 'ssh_target': 'sab@archlinux30', 'bind': '[fd42:55::2]:47817'},
                          {'role': 'b', 'ssh_target': 'sab@archlinux31', 'bind': '[fd42:55::3]:47819'}]}
        with tempfile.TemporaryDirectory(prefix='bee-m5-matrix-selftest-') as directory:
            path = Path(directory) / 'inventory.json'
            path.write_text(json.dumps(data))
            assert len(parse_inventory(path)['hosts']) == 3
            data['owned_nft_fault_allowed'] = 1
            path.write_text(json.dumps(data))
            try:
                parse_inventory(path)
            except ValueError:
                pass
            else:
                raise AssertionError('BOOL_SCOPE_REQUIRED')
        links = [{'ifname': 'lo'}, {'ifname': 'gre0', 'netns-immutable': True, 'operstate': 'DOWN',
                                  'flags': ['NOARP'], 'linkinfo': {'info_kind': 'gre', 'info_data': {'local': 'any', 'remote': 'any'}}}]
        addresses = [{'ifname': 'lo', 'addr_info': []}, {'ifname': 'gre0', 'addr_info': []}]
        view = BUSINESS.namespace_links(links, addresses)
        assert view['links'] == ['gre0', 'lo'] and view['business_links'] == ['lo']
        for field, bad in [('flags', ['UP']), ('netns-immutable', False), ('operstate', 'UP')]:
            corrupt = json.loads(json.dumps(links))
            corrupt[1][field] = bad
            try:
                BUSINESS.namespace_links(corrupt, addresses)
            except ValueError:
                pass
            else:
                raise AssertionError('ACTIVE_OR_UNKNOWN_FALLBACK_ACCEPTED')
        addresses[1]['addr_info'] = [{'local': '10.0.0.1'}]
        try:
            BUSINESS.namespace_links(links, addresses)
        except ValueError:
            pass
        else:
            raise AssertionError('ADDRESSED_FALLBACK_ACCEPTED')
        loopback = {'dst': '::1', 'dev': 'lo', 'protocol': 'kernel'}
        assert BUSINESS.valid_main_routes({'main4': [], 'main6': [loopback]})
        assert not BUSINESS.valid_main_routes({'main4': [{'dst': '172.30.5.2', 'dev': 'lo'}], 'main6': [loopback]})
        assert BUSINESS.valid_main_routes({'main4': [{'dst': '172.30.5.2', 'dev': 'm5tun0'}],
                                           'main6': [loopback, {'dst': 'fd42:5::2', 'dev': 'm5tun0'}]}, BUSINESS.ADDRESSES['b'])
        failed = BASE.Session.__new__(BASE.Session)
        failed.events = BASE.collections.deque()
        failed.failure = None
        failed.actor_line(b'M5_ACTOR {"event":"business_failed","reason":"NAMESPACE_NOT_EMPTY"}')
        assert failed.failure == 'BUSINESS_FAILED:NAMESPACE_NOT_EMPTY'
        class Fake:
            def __init__(self, event):
                self.event = event
            def send(self, _command):
                pass
            def next_event(self, *_args):
                return self.event
        ids = {'a': [1] * 32, 'b': [2] * 32, 'r1': [3] * 32}
        def attempt(hop, receive_hop, number=1, received_number=1):
            sent = {'epoch': [4] * 16, 'path': [5] * 16, 'probe': number, 'paths': 2, 'next_hop': hop}
            received = {'epoch': [4] * 16, 'probe': received_number, 'peer': ids['b'], 'ingress': receive_hop}
            evidence = {'ids': ids, 'probes': []}
            return probe({'a': Fake(received), 'b': Fake(sent)}, 'send', evidence, ids['r1'])
        assert attempt(ids['r1'], ids['r1'])['received']['ingress'] == ids['r1']
        for kwargs in ({'receive_hop': ids['b']}, {'received_number': True}, {'number': 2}, {'received_number': 2}):
            values = {'hop': ids['r1'], 'receive_hop': ids['r1']}
            values.update(kwargs)
            try:
                attempt(**values)
            except ValueError:
                pass
            else:
                raise AssertionError('PROBE_OR_RELAY_FALSE_POSITIVE')
    finally:
        BASE.spawn = original
        WORK_JUMP = prior_jump
        SSH_CONTROL = prior_control


def main():
    global WORK_JUMP
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('inventory', 'binary', 'fixture', 'output'):
        parser.add_argument('--' + name)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--suite', choices=('recovery', 'restart'), default='recovery')
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--work-jump', action='store_true', help='use the operator-authorized 192.168.2.200 route for pinned work only')
    args = parser.parse_args()
    WORK_JUMP = args.work_jump
    if args.self_test:
        self_test()
        print('SELF_TEST PASS')
        return 0
    try:
        result = run(args)
    except (ValueError, OSError, TypeError) as error:
        result = {'status': 'BLOCKED', 'reason': [str(error)[:512]], 'full_m5_status': 'BLOCKED',
                  'public_deployment_allowed': False, 'controlled_public_relay_test_allowed': False}
    text = json.dumps(result, indent=2) + '\n'
    if args.output:
        Path(args.output).write_text(text)
    print(text, end='')
    return 0 if result['status'] == 'PASS_COMPONENT' else 2


if __name__ == '__main__':
    raise SystemExit(main())
