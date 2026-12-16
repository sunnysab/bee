#!/usr/bin/env python3
"""Exercise a managed Guest in newly created, owned Linux namespaces."""

import argparse
import hashlib
import ipaddress
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import time

from toml_config import dumps as config_toml

HERE = Path(__file__).resolve().parent
BASE_PATH = HERE / 'netns-tcp-lab.py'
GUEST_PATH = HERE / 'guest-kernel-lab.py'
LIFECYCLE_PATH = HERE / 'guest-lifecycle-lab.py'
DEFAULT_BINARY = HERE.parent / 'target/debug/bee'
REALM = '01' * 16
LOCAL_SERVICE = '73' * 16
PORT = 8443


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def selfcheck(binary):
    dependencies = {name: shutil.which(name) for name in ('unshare', 'nsenter', 'ip', 'ss')}
    files = {str(path): path.is_file() for path in
             (HERE / 'toml_config.py', BASE_PATH, GUEST_PATH, LIFECYCLE_PATH)}
    result = {'mode': 'selfcheck', 'python': sys.version.split()[0],
              'commands': dependencies, 'binary': str(binary),
              'binary_executable': binary.is_file() and os.access(binary, os.X_OK),
              'configuration_helpers': files, 'network_executed': False}
    result['ok'] = (sys.version_info >= (3, 9) and sys.platform == 'linux'
                    and all(dependencies.values()) and all(files.values())
                    and result['binary_executable'])
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0 if result['ok'] else 1


def load_base():
    spec = importlib.util.spec_from_file_location('managed_netns_lab', BASE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_private(path, text):
    with open(path, 'x', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(text)


def command(argv, timeout=30):
    result = subprocess.run([str(arg) for arg in argv], text=True, capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=timeout)
    if result.returncode:
        raise RuntimeError('COMMAND_FAILED:' + json.dumps({'argv': [str(a) for a in argv],
                           'exit': result.returncode, 'stdout': result.stdout,
                           'stderr': result.stderr}))
    return result.stdout


def child(mode, address):
    base = load_base()
    base.owned_child()
    if mode == 'backend':
        require(address == '127.0.0.1', 'BACKEND_SCOPE')
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(25)
                    self.request.sendall(b'guest-backend   ')
                    while data := self.request.recv(65536):
                        self.request.sendall(data)
                except OSError:
                    pass
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        with Server((address, PORT), Handler) as server:
            print(json.dumps({'event': 'backend_ready'}), flush=True)
            server.serve_forever()
        return
    require(ipaddress.ip_address(address) in ipaddress.ip_network('10.240.0.0/24'), 'CLIENT_SCOPE')
    with socket.create_connection((address, PORT), timeout=10) as stream:
        stream.settimeout(20)
        require(base.receive(stream, 16) == b'guest-backend   ', 'BACKEND_IDENTITY_MISMATCH')
        if mode == 'watch':
            print(json.dumps({'event': 'watch_open'}), flush=True)
            try:
                require(stream.recv(1) == b'', 'WATCH_UNEXPECTED_DATA')
                outcome = 'eof'
            except (ConnectionResetError, ConnectionAbortedError) as error:
                outcome = type(error).__name__
            print(json.dumps({'event': 'watch_closed', 'outcome': outcome}), flush=True)
        else:
            payload = bytes(range(256)) * 256
            stream.sendall(payload)
            received = base.receive(stream, len(payload))
            require(received == payload, 'ROUND_TRIP_MISMATCH')
            print(json.dumps({'bytes_sent': len(payload), 'bytes_received': len(received),
                              'sha256': hashlib.sha256(received).hexdigest()}), flush=True)


def inner(binary, outer_fd):
    require(Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
            'OWNED_USER_NAMESPACE_REQUIRED')
    require(os.readlink(f'/proc/self/fd/{outer_fd}').startswith('net:['), 'OUTER_NAMESPACE_FD_REQUIRED')
    require(os.stat('/proc/self/ns/net').st_ino != os.fstat(outer_fd).st_ino,
            'OWNED_NETWORK_NAMESPACE_REQUIRED')
    os.close(outer_fd)
    base = load_base()
    actors = []
    report = {'status': 'FAIL', 'steps': {}, 'cleanup': {}, 'uncovered': []}
    work = Path(tempfile.mkdtemp(prefix='bee-managed-guest-'))
    stage = 'initialize'

    def interrupted(signum, _frame):
        raise RuntimeError(f'INTERRUPTED:{signum}')

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)

    def actor(argv, name):
        child = base.Actor([str(x) for x in argv], work, name)
        actors.append(child)
        return child

    def json_command(argv):
        return json.loads(command(argv))

    def file_json(name, value):
        path = work / name
        write_private(path, json.dumps(value))
        return path

    try:
        command(['ip', 'link', 'set', 'lo', 'up'])
        stage = 'identities_and_member_ticket'
        authority_file = work / 'authority.id'
        ticket_file = work / 'member.ticket'
        authority = json_command([binary, 'identity', 'create', '--json', authority_file])
        # The member also holds the Authority identity: service and IPAM writes are
        # signed by the member, while governance requires the Authority signer.
        identity = authority
        public = {'network': authority['network'], 'roots': [authority['public']]}
        member = {'node': identity['node'], 'identity_file': str(authority_file),
                  'ticket_file': str(ticket_file)}
        report['steps']['member_ticket'] = json_command([binary, 'ticket', 'issue', '--json',
            '--authority', authority_file, '--network', public['network'], '--public',
            identity['public'], '--out', ticket_file, '--valid-seconds', '600'])
        keeper = actor(['unshare', '--net', '--', sys.executable, '-B', BASE_PATH, '--hold'], 'member-keeper')
        member_ns = keeper.wait()
        command(base.ns_command(member_ns, 'ip', 'link', 'set', 'lo', 'up'))
        state = work / 'state'
        state.mkdir(mode=0o700)
        control = work / 'control.sock'
        admin_socket = work / 'admin.sock'
        config = {'identity_file': member['identity_file'], 'ticket_file': member['ticket_file'],
                  'roots': public['roots'], 'state_dir': str(state),
                  'bind': ['127.0.0.1:47817'], 'initialize': True, 'bootstraps': [],
                  'guest_bind': '127.0.0.1:47823', 'control_socket': str(control),
                  'admin_socket': str(admin_socket), 'admin_public_key': authority['public'],
                  'admin_local_operator': True,
                  'management': {'state_file': str(state / 'management.state'),
                                 'root': authority['public'], 'epoch': 1, 'realm': REALM,
                                 'signer_file': str(authority_file)}}
        config_file = work / 'member.toml'
        write_private(config_file, config_toml(config))
        daemon = actor(base.ns_command(member_ns, str(binary), 'member', 'run', '--json',
                                       '--mode', 'host', str(config_file)), 'member')
        while True:
            startup = daemon.wait()
            if startup.get('event') in ('started', 'ready'):
                report['steps']['member_' + startup['event']] = startup
                break
        require(daemon.process.poll() is None, 'MEMBER_EXITED')

        def admin(*args):
            return json_command([binary, 'admin', '--json', '--socket', admin_socket, '--admin-key',
                                 authority_file, *args])

        def poll(label, args, complete, pending):
            deadline = time.monotonic() + 60
            delay = 0.2
            attempts = report.setdefault('polls', {}).setdefault(label, [])
            argv = [str(arg) for arg in (binary, 'admin', '--json', '--socket', admin_socket,
                                         '--admin-key', authority_file, *args)]
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(f'POLL_TIMEOUT:{label}:last={attempts[-1] if attempts else None}')
                try:
                    result = subprocess.run(argv, text=True, capture_output=True,
                                            stdin=subprocess.DEVNULL, timeout=remaining)
                except subprocess.TimeoutExpired as error:
                    attempts.append({'timeout': True, 'stdout': str(error.stdout or ''),
                                     'stderr': str(error.stderr or '')})
                    raise RuntimeError(f'POLL_TIMEOUT:{label}:last={attempts[-1]}') from error
                raw = {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
                attempts.append(raw)
                if result.returncode:
                    if not any(code in result.stdout or code in result.stderr for code in
                               ('MANAGEMENT_UNAVAILABLE', 'WAIT_TIMEOUT', 'RESULT_UNKNOWN')):
                        raise RuntimeError(f'POLL_FAILED:{label}:{json.dumps(raw)}')
                else:
                    row = json.loads(result.stdout)
                    if complete(row):
                        return row
                    if row.get('state') not in pending:
                        raise RuntimeError(f'POLL_FAILED:{label}:{json.dumps(raw)}')
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(delay, remaining))
                delay = min(delay * 2, 2)

        def committed_object(*args):
            result = admin(*args)
            require(result.get('state') == 'committed',
                    'OBJECT_NOT_COMMITTED:' + json.dumps(result))
            return result

        stage = 'guest_identity'
        guests = []
        for serial in (1, 2):
            key_file = work / f'guest-{serial}.id'
            guest = json_command([binary, 'guest', 'key-create', '--json', public['network'], key_file])
            guest['key_file'] = key_file
            guests.append(guest)
        report['steps']['guest_identity'] = [{'public': guest['public'], 'guest': guest['guest']}
                                             for guest in guests]
        stage = 'guest_resource'
        resources = [admin('guest', 'resource', '--guest', guest['guest'],
                           '--service', LOCAL_SERVICE)['resource_id'] for guest in guests]
        report['steps']['guest_resource'] = resources
        stage = 'network_apply'
        # The member and governance root share an identity, authorizing the
        # member-signed service and IPAM operations without bypassing governance.
        network = {'network': public['network'], 'epoch': '1', 'realm': REALM}
        additions = [('members', {'node': member['node'], 'expires': str(int(time.time()) + 600),
                                  'relay': False, 'data': True}),
                     ('ip_pools', {'pool': '11' * 16, 'realm': REALM, 'cidr': '10.240.0.0/24',
                                   'kind': 'guest', 'lease_secs': 300}),
                     ('ip_pools', {'pool': '12' * 16, 'realm': REALM, 'cidr': 'fd42:7::/64',
                                   'kind': 'guest', 'lease_secs': 300}),
                     *[('guest_policies', {'resource': resource, 'enabled': True, 'max_lease_secs': 300})
                       for resource in resources]]
        governance = report['steps']['governance'] = []
        for index, (section, entry) in enumerate(additions):
            network.setdefault(section, []).append(entry)
            network_file = work / f'network-{index}.toml'
            write_private(network_file, config_toml(network))
            plan = admin('network', 'plan', str(network_file))
            require(len(plan['actions']) <= 1, 'NETWORK_PLAN_NOT_SINGLE_OPERATION:' + json.dumps(plan))
            submitted = admin('network', 'apply', str(network_file), '--signer', authority_file)
            operations = submitted['operations']
            require(len(operations) == len(plan['actions']), 'NETWORK_PLAN_CHANGED:' + json.dumps(submitted))
            for operation in operations:
                op_id = operation['op_id']
                entry_report = {'submission': operation}
                governance.append(entry_report)
                entry_report['status'] = poll('op-status-' + op_id,
                    ('governance', 'op-status', op_id), lambda row: row.get('state') == 'committed',
                    ('queued', 'unknown', 'pending'))
        stage = 'guest_policies'
        expiry = str(int(time.time()) + 240)
        epoch_policy = {'resource_kind': 4, 'resource_id': '00' * 16, 'subject_kind': 4,
                        'subject_id': '00' * 32, 'action': 4, 'direction': 0,
                        'effect': 'allow', 'parents': [], 'expires': expiry}
        epoch = committed_object('guest', 'policy-put', 'epoch', str(file_json('epoch.json', epoch_policy)))['object_id']
        policies = []
        for index, resource in enumerate(resources):
            local_policy = {'resource_kind': 2, 'resource_id': resource, 'subject_kind': 1,
                            'subject_id': member['node'], 'action': 1, 'direction': 3,
                            'effect': 'allow', 'parents': [], 'expires': expiry}
            policies.append(committed_object('guest', 'policy-put', 'local',
                str(file_json(f'policy-{index}.json', local_policy)))['object_id'])
        report['steps']['guest_policies'] = 'committed'
        guest_keeper = actor(['unshare', '--net', '--', sys.executable, '-B', BASE_PATH, '--hold'], 'guest-keeper')
        guest_ns = guest_keeper.wait()
        command(base.ns_command(guest_ns, 'ip', 'link', 'set', 'lo', 'up'))
        backend = actor(base.ns_command(guest_ns, sys.executable, '-B', Path(__file__).resolve(),
                                        '--child', 'backend', '--address', '127.0.0.1'), 'backend')
        backend.wait('backend_ready')
        report['steps']['backend_ready'] = True

        def start_guest(serial):
            nonlocal stage
            guest = guests[serial - 1]
            resource = resources[serial - 1]
            policy = policies[serial - 1]
            stage = f'grant_{serial}'
            grant = {'guest_public': guest['public'], 'guest_id': guest['guest'],
                     'nonce': os.urandom(16).hex(), 'guest_epoch': epoch,
                     'connection_limit': 4, 'rate_bytes_per_second': 2 * 1024 * 1024,
                     'byte_budget': str(8 * 1024 * 1024), 'expires': str(int(time.time()) + 120),
                     'flags': 0, 'capabilities': [{'resource_kind': 2, 'resource_id': resource,
                     'member_id': member['node'], 'target_port': PORT, 'action': 1,
                     'direction': 3, 'policy_head': policy}]}
            grant_id = committed_object('guest', 'grant', str(file_json(f'grant-{serial}.json', grant)))['object_id']
            report['steps'][f'grant_{serial}'] = grant_id
            stage = f'prepare_addresses_{serial}'
            prepared = poll(f'prepare-addresses-{serial}',
                ('guest', 'prepare-addresses', '--grant', grant_id, '--index', '0'),
                lambda row: row.get('state') == 'active', ('pending',))
            report['steps'][f'addresses_{serial}'] = prepared
            stage = f'bundle_{serial}'
            bundle_path = work / f'bundle-{serial}.json'
            admin('guest', 'bundle', '--grant', grant_id, '--index', '0', '--output', str(bundle_path))
            bundle = json.loads(bundle_path.read_text())
            require('guest_addresses' in bundle, 'BUNDLE_MISSING_ACTIVE_ADDRESSES')
            report['steps'][f'bundle_{serial}'] = 'exported_with_addresses'
            guest_config = {'identity_file': str(guest['key_file']),
                            'sequence_file': str(work / f'guest-{serial}.sequence'),
                            'network': public['network'], 'roots': public['roots'],
                            'initialize': True, 'business_pid': guest_ns['pid'],
                            'business_inode': guest_ns['inode'], 'duration_seconds': 120,
                            'capabilities': [{'bundle': bundle, 'endpoint': '127.0.0.1:47823',
                                              'local_service': LOCAL_SERVICE, 'backend': f'127.0.0.1:{PORT}',
                                              'credential_pin': identity['public']}]}
            guest_path = work / f'guest-{serial}.toml'
            write_private(guest_path, config_toml(guest_config))
            process = actor(base.ns_command(member_ns, str(binary), 'guest', 'run', '--json',
                                            str(guest_path)), f'guest-{serial}')
            process.wait('guest_ready')
            def ready():
                for line in process.output:
                    event = json.loads(line)
                    if event.get('event') == 'guest_cap_error':
                        raise RuntimeError('GUEST_CAP_ERROR:' + json.dumps(event))
                row = process.command({'op': 'status'}, 'guest_status')
                return row if len(row['caps']) == 1 and row['caps'][0]['ready'] and row['caps'][0]['healthy_backends'] == 2 else None
            stage = f'guest_ready_{serial}'
            status = base.wait_until(ready, 'guest capability and backend', timeout=30)
            report['steps'][f'guest_ready_{serial}'] = status
            return grant_id, process, status['caps'][0]['guest4']

        grant1, guest1, address = start_guest(1)
        stage = 'round_trip'
        transfer = json_command(base.ns_command(member_ns, sys.executable, '-B', Path(__file__).resolve(),
                                                 '--child', 'transfer', '--address', address))
        require(transfer['bytes_sent'] == 65536 and transfer['bytes_received'] == 65536,
                'ROUND_TRIP_MISMATCH')
        report['steps']['round_trip'] = transfer
        stage = 'grant_revoke'
        report['steps']['grant_revoke'] = committed_object('guest', 'revoke', 'grant', grant1)
        base.wait_until(lambda: not admin('guest', 'bindings', '--resource', resources[0])['bindings'],
                        'grant binding removed', timeout=15)
        report['steps']['grant_disabled'] = json_command(base.ns_command(
            member_ns, sys.executable, '-B', LIFECYCLE_PATH, '--retired', address, str(PORT)))
        guest1.command({'op': 'stop'}, 'guest_stopped')
        guest1.process.wait(timeout=10)

        grant2, guest2, address2 = start_guest(2)
        stage = 'guest_revoke_existing_connection'
        watcher = actor(base.ns_command(member_ns, sys.executable, '-B', Path(__file__).resolve(),
                                        '--child', 'watch', '--address', address2), 'watcher')
        watcher.wait('watch_open')
        report['steps']['guest_revoke'] = committed_object('guest', 'revoke', 'guest', guests[1]['guest'])
        report['steps']['connection_closed'] = watcher.wait('watch_closed', timeout=20)
        stage = 'credential_pin_withdrawal'
        closures = []
        report['credential_closures'] = closures
        deadline = time.monotonic() + 20
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'CREDENTIAL_WITHDRAWAL_NOT_OBSERVED')
            closed = guest2.wait('guest_cap_closed', timeout=remaining)
            closures.append(closed)
            if closed.get('reason') == 'GUEST_ID_REVOKED':
                break
            require(closed.get('reason') == 'I/O: STREAM_EOF',
                    'UNEXPECTED_GUEST_CAP_CLOSURE:' + json.dumps(closed))
        # A pinned cap reaches ready only after a credential pull. Its terminal event
        # removes the managed poller; wait longer than the 10-second pull interval and
        # check that neither an active cap nor a pending credential remains.
        time.sleep(11)
        after = guest2.command({'op': 'status'}, 'guest_status')
        require(not after['caps'] and not after['pending_credentials'], 'CREDENTIAL_POLL_NOT_RETIRED')
        report['steps']['credential_pin_withdrawal'] = {'closed': closed, 'after_seconds': 11,
                                                         'status': after}
        report['status'] = 'PASS_GUEST_MANAGED'
    except Exception as error:
        report['stage'] = stage
        report['reason'] = f'{type(error).__name__}: {error}'
        milestones = ('member_ticket', 'member_ready', 'guest_identity', 'guest_resource',
                      'governance', 'guest_policies', 'backend_ready', 'grant_1',
                      'addresses_1', 'bundle_1', 'guest_ready_1', 'round_trip',
                      'grant_revoke', 'grant_disabled', 'grant_2', 'addresses_2',
                      'bundle_2', 'guest_ready_2', 'guest_revoke', 'connection_closed',
                      'credential_pin_withdrawal')
        report['uncovered'] = [name for name in milestones if name not in report['steps']]
    finally:
        errors = []
        for child in reversed(actors):
            try:
                child.stop()
            except Exception as error:
                errors.append(f'{child.name}: {type(error).__name__}: {error}')
        logs = {}
        for child in actors:
            log = work / (child.name + '.stderr.log')
            logs[child.name] = {'stdout': ''.join(child.output),
                                'stderr': log.read_text(errors='replace') if log.exists() else ''}
        report['cleanup']['children_stopped'] = all(child.process.poll() is not None for child in actors)
        try:
            shutil.rmtree(work)
        except OSError as error:
            errors.append(f'workdir: {error}')
        report['cleanup']['temporary_directory_removed'] = not work.exists()
        report['cleanup']['named_netns_created'] = False
        report['cleanup']['errors'] = errors
        if errors or not report['cleanup']['children_stopped'] or work.exists():
            report['status'] = 'FAIL'
        if report['status'] != 'PASS_GUEST_MANAGED':
            report['logs'] = logs
            try:
                evidence = Path(tempfile.mkdtemp(prefix='bee-managed-evidence-')) / 'result.json'
                report['evidence'] = str(evidence)
                write_private(evidence, json.dumps(report, sort_keys=True) + '\n')
            except OSError as error:
                report['cleanup']['errors'].append(f'evidence: {error}')
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report['status'] == 'PASS_GUEST_MANAGED' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--selfcheck', action='store_true')
    modes.add_argument('--run', action='store_true')
    modes.add_argument('--child', choices=('backend', 'transfer', 'watch'), help=argparse.SUPPRESS)
    modes.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--address', help=argparse.SUPPRESS)
    parser.add_argument('--outer-netns-fd', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.selfcheck:
        return selfcheck(args.binary if args.binary is not None else DEFAULT_BINARY)
    if args.child:
        require(args.address is not None, 'CHILD_ADDRESS_REQUIRED')
        child(args.child, args.address)
        return 0
    if args.binary is None:
        parser.error('--run requires --binary PATH')
    binary = args.binary.resolve(strict=True)
    if args.inner:
        require(args.outer_netns_fd is not None, 'OUTER_NAMESPACE_FD_REQUIRED')
        return inner(binary, args.outer_netns_fd)
    mapping = ['--map-root-user']
    launcher = []
    metadata = Path(__file__).resolve().stat()
    if os.geteuid() == 0 and metadata.st_uid != 0 and metadata.st_gid != 0:
        mapping = ['--map-users=0:0:1', f'--map-users={metadata.st_uid}:{metadata.st_uid}:1',
                   '--map-groups=0:0:1', f'--map-groups={metadata.st_gid}:{metadata.st_gid}:1']
        launcher = ['setpriv', '--reuid', str(metadata.st_uid), '--regid', str(metadata.st_gid),
                    '--clear-groups', '--inh-caps', '+sys_admin,+net_admin',
                    '--ambient-caps', '+sys_admin,+net_admin', '--']
    with open('/proc/self/ns/net', 'rb') as outer:
        process = subprocess.Popen(['unshare', '--user', *mapping, '--net', '--', *launcher,
                                    sys.executable, '-B', str(Path(__file__).resolve()), '--inner',
                                    '--binary', str(binary), '--outer-netns-fd', str(outer.fileno())],
                                   pass_fds=(outer.fileno(),), stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=600)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                stdout, stderr = process.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate()
            print(json.dumps({'status': 'FAIL', 'stage': 'outer_timeout', 'stderr': stderr,
                              'inner_output': stdout}), flush=True)
            return 1
    if stdout.strip():
        print(stdout, end='' if stdout.endswith('\n') else '\n', flush=True)
    if process.returncode:
        if not stdout.strip():
            print(json.dumps({'status': 'FAIL', 'stage': 'namespace_start', 'exit': process.returncode,
                              'reason': stderr.strip(), 'cleanup': {'named_netns_created': False}}), flush=True)
        return 1
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        print(json.dumps({'status': 'FAIL', 'reason': f'{type(error).__name__}: {error}'}), flush=True)
        raise SystemExit(1)
