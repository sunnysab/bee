"""D1: real Node UDP mappings, renewal, router restart and refusals on an owned miniupnpd fixture.

The legacy entry creates two anonymous child netns, a veth pair, a dummy WAN, one client-only
default route for the current SDK kernel binding and the nft jumps miniupnpd 2.3.11 needs. The separate owned-witness entry uses three netns and a private WAN veth.
Only real Node-bound UDP sockets are mapped; stock legal PCP lifetimes and actual grants bound
renewal/recovery waits. Mapping observations stay MAPPED/unknown, never VERIFIED. Only the new
entry attempts authenticated Mesh DATA from a real WAN-side Node; public deployment stays closed.

Entry: `python3 mesh-lab/harness/connectivity-gateway.py --allow-d1-long-lease` runs the fixed
10 fault-recovery rounds and prints one JSON report; `--self-check` validates the pure gates and
the artifact's argument refusals without creating a namespace.
"""
from pathlib import Path
import hashlib
import importlib.util
import ipaddress
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[2]
BUILD_ROOT = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
BASE = BUILD_ROOT / 'connectivity-audit/router-tooling'
ARTIFACT = BUILD_ROOT / 'debug/connectivity-node-gateway-probe'
CONFIG = BASE / 'fixture.conf'
LOG = BASE / 'fixture-daemon.log'
spec = importlib.util.spec_from_file_location(
    'owned_fixture', ROOT / 'mesh-lab/harness/mesh-fixture.py')
fixture_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture_module)

ROUNDS = 10  # fixed fault-recovery rounds, each one real daemon restart
MIN_LIFETIME_SECONDS = 120  # stock miniupnpd clamps PCP minima below 120
MAX_LEASE_SECONDS = 180  # stock max must be strictly greater than min; real grants still checked
RENEWAL_MARGIN_SECONDS = 0.5
HOLDER_LIFETIME = 360  # explicit D1-only helper opt-in; legacy default/cap remain unchanged
READY_BOUND_SECONDS = 4
MAPPING_BOUND_SECONDS = 20
STAGED_BOUND_SECONDS = MAX_LEASE_SECONDS + 90
MISMATCH_BOUND_SECONDS = 45
ROUND_BOUND_SECONDS = 60
DAEMON_STOP_SECONDS = 2
PROTOCOLS = ('pcp', 'nat-pmp', 'upnp')
EXPECTED_PROTOCOL = {'pcp': 'Pcp', 'nat-pmp': 'NatPmp', 'upnp': 'Upnp'}
WAN_ADDR = '198.18.44.1'
WAN_CIDR = WAN_ADDR + '/24'
OWNED_WAN_ADDR = '172.31.254.1'
OWNED_WITNESS_ADDR = '172.31.254.2'
OWNED_WAN_SUBNET = '172.31.254.0/24'
OWNED_LAN_SUBNET = '10.77.0.0/29'
OWNED_CLIENTS = ('10.77.0.1', '10.77.0.3')
OWNED_PORT = 47880
WITNESS_PORT = 47881
OWNED_CASE_BOUND_SECONDS = 90
PREFERRED_CASE_BOUND_SECONDS = MAX_LEASE_SECONDS + 90
PCP_CAPTURE_MAX_REQUESTS = 8
PCP_CAPTURE_MAX_FRAMES = 65536
CGNAT_ADDR = '100.64.0.1'
CGNAT_CIDR = CGNAT_ADDR + '/10'
CGNAT = ipaddress.ip_network('100.64.0.0/10')
CASES = (('all', True, True), ('no-pcp-pmp', False, True), ('no-upnp', True, False))
NFT_RULES = '''table inet filter {
 chain forward { type filter hook forward priority 0; policy accept; jump miniupnpd; }
 chain miniupnpd {}
 chain prerouting { type nat hook prerouting priority -100; policy accept; jump prerouting_miniupnpd; }
 chain postrouting { type nat hook postrouting priority 100; policy accept; jump postrouting_miniupnpd; }
 chain prerouting_miniupnpd {}
 chain postrouting_miniupnpd {}
}
'''
PROBE_SOURCE = '''import json,socket,time
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind((CLIENT,0));sock.connect((GATEWAY,5351));sock.settimeout(.2)
end=time.monotonic()+BOUND
while time.monotonic()<end:
    try:
        sock.send(bytes([0,0]));data=sock.recv(64)
        assert len(data)==12 and data[:4]==bytes([0,128,0,0]),data.hex()
        print(json.dumps({'external_ip':socket.inet_ntoa(data[8:12]),'response_hex':data.hex()}))
        break
    except (socket.timeout,ConnectionRefusedError):time.sleep(.05)
else:raise RuntimeError('real miniupnpd did not answer a NAT-PMP request')
'''


UPNP_PROBE_SOURCE = '''import json,socket,time
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind((CLIENT,0));sock.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(CLIENT))
sock.settimeout(.2)
request=b'M-SEARCH * HTTP/1.1\\r\\nHOST: 239.255.255.250:1900\\r\\nMAN: "ssdp:discover"\\r\\nMX: 1\\r\\nST: ssdp:all\\r\\n\\r\\n'
end=time.monotonic()+BOUND
while time.monotonic()<end:
    sock.sendto(request,('239.255.255.250',1900))
    try:
        data,peer=sock.recvfrom(4096)
        if peer[0]==GATEWAY and data.startswith(b'HTTP/1.1 200') and b'location:' in data.lower():
            print(json.dumps({'protocol':'upnp','gateway':peer[0],'ssdp_response':True}));break
    except (socket.timeout,ConnectionRefusedError):pass
else:raise RuntimeError('real miniupnpd did not answer an enabled UPnP SSDP request')
'''


def interrupt(*_):
    raise KeyboardInterrupt


def renewal_window(lease):
    """Keep the router down through the confirmed grant, without guessing its renewal timer."""
    if type(lease) is not int or not 1 <= lease <= MAX_LEASE_SECONDS:
        raise ValueError('LEASE_OUTSIDE_RESTART_WINDOW')
    return lease + RENEWAL_MARGIN_SECONDS


def distinct_external(answer, internal):
    """A mapping answer is evidence only when the gateway did not hand back the local address."""
    external = answer.get('external')
    return bool(external) and external.rsplit(':', 1)[0] != internal


def expectations(case):
    return {
        'all': {'pcp': 'Pcp', 'nat-pmp': 'NatPmp', 'upnp': 'Upnp'},
        'no-pcp-pmp': {'pcp': None, 'nat-pmp': None, 'upnp': 'Upnp'},
        'no-upnp': {'pcp': 'Pcp', 'nat-pmp': 'NatPmp', 'upnp': None},
    }[case]


def case_failures(case, answers, internal):
    """One gateway config, three protocols: support without a mapping is not support."""
    reasons = []
    for protocol, expected in expectations(case).items():
        answer = answers.get(protocol)
        if answer is None:
            reasons.append(f'{protocol}:NO_ANSWER')
        elif expected is None:
            if answer.get('mapping_obtained') is not False:
                reasons.append(f'{protocol}:MAPPED_WHILE_DISABLED')
        elif answer.get('mapping_obtained') is not True:
            reasons.append(f'{protocol}:NO_MAPPING')
        else:
            if answer.get('actual_protocol') != expected:
                reasons.append(f'{protocol}:PROTOCOL:{answer.get("actual_protocol")}')
            if not distinct_external(answer, internal):
                reasons.append(f'{protocol}:EXTERNAL_EQUALS_INTERNAL')
            if answer.get('reachability') != 'unknown':
                reasons.append(f'{protocol}:REACHABILITY_CLAIMED')
            if answer.get('mesh_protocol_tested') is not False:
                reasons.append(f'{protocol}:MESH_PROTOCOL_CLAIMED')
    return reasons


def confirmed_lease(answer):
    """Use only this Node's real PCP/PMP grant within the explicit fixture budget."""
    lease = answer.get('lease_seconds')
    if answer.get('mapping_obtained') is not True or type(lease) is not int:
        return None, 'NODE_LEASE_UNCONFIRMED'
    if not 1 <= lease <= MAX_LEASE_SECONDS:
        return None, f'LEASE_OUT_OF_BOUNDS:{lease}'
    return lease, None


def renewal_failures(answer, lease):
    reasons = []
    if answer.get('status') != 'PASS_RENEWED':
        reasons.append(f"STATUS:{answer.get('status')}")
    first, renewal = answer.get('first'), answer.get('renewal')
    if first is None or renewal is None:
        return reasons + ['NO_RENEWAL_OBSERVATION']
    if first.get('protocol') not in ('Pcp', 'NatPmp'):
        reasons.append('RENEWAL_LEASE_PROTOCOL_UNCONFIRMED')
    if renewal.get('generation') != first.get('generation'):
        reasons.append('RENEWAL_NOT_A_REFRESH')
    if renewal.get('observed_ms', 0) <= first.get('observed_ms', 0):
        reasons.append('RENEWAL_NOT_NEWER')
    if renewal.get('validation_deadline_ms', 0) <= first.get('validation_deadline_ms', 0):
        reasons.append('RENEWAL_WINDOW_NOT_EXTENDED')
    if renewal.get('protocol') != first.get('protocol'):
        reasons.append('RENEWAL_PROTOCOL_CHANGED')
    if renewal.get('external') != first.get('external'):
        reasons.append('RENEWAL_CHANGED_EXTERNAL')
    if renewal.get('lease_seconds') != lease or first.get('lease_seconds') != lease:
        reasons.append('RENEWAL_LEASE_CHANGED')
    if answer.get('reachability') != 'unknown':
        reasons.append('REACHABILITY_CLAIMED')
    return reasons


def mismatch_failures(answer):
    reasons = []
    attempts = {attempt.get('attempt'): attempt for attempt in answer.get('attempts', [])}
    if set(attempts) != {'missing_interface', 'wrong_gateway', 'unspecified_local'}:
        reasons.append('MISMATCH_ATTEMPTS_MISSING')
    for name, attempt in attempts.items():
        if attempt.get('mapping_obtained') is True:
            reasons.append(f'{name}:MAPPED')
        if attempt.get('enabled') is False and not attempt.get('error'):
            reasons.append(f'{name}:REFUSED_WITHOUT_REASON')
        if attempt.get('observation') is not None and attempt.get('mapping_obtained') is not True:
            reasons.append(f'{name}:OBSERVATION_WITHOUT_MAPPING')
    if answer.get('reachability') != 'unknown':
        reasons.append('REACHABILITY_CLAIMED')
    return reasons


def cgnat_failures(record, answer):
    reasons = []
    external = record.get('probe', {}).get('external_ip')
    if not external:
        reasons.append('NO_EXTERNAL_ADDRESS')
    elif ipaddress.ip_address(external) not in CGNAT:
        reasons.append('NOT_CGNAT_WAN')
    if answer is None or answer.get('mapping_obtained') is not True:
        reasons.append('NO_CGNAT_MAPPING')
    elif not distinct_external(answer, record['internal']):
        reasons.append('EXTERNAL_EQUALS_INTERNAL')
    if answer is not None:
        if answer.get('reachability') != 'unknown':
            reasons.append('REACHABILITY_CLAIMED')
        if answer.get('public_deployment_allowed') is not False:
            reasons.append('PUBLIC_DEPLOYMENT_CLAIMED')
    if record.get('external_udp_witness') != 'not_attempted_without_public_side':
        reasons.append('WITNESS_CLAIM_UNSUPPORTED')
    return reasons


def round_failures(record):
    reasons = []
    first, answer = record.get('first'), record.get('answer')
    if record.get('exit') != 0:
        reasons.append(f"EXIT:{record.get('exit')}")
    if record.get('status') != 'PASS_RECOVERED':
        reasons.append(f"STATUS:{record.get('status')}")
    if not record.get('external_differs_from_internal'):
        reasons.append('EXTERNAL_EQUALS_INTERNAL')
    if record.get('renewal_window_blocked_ms', 0) < record.get('lease_seconds', 0) * 1000:
        reasons.append('LEASE_EXPIRY_NOT_BLOCKED')
    if first is None or answer is None:
        return reasons + ['NO_OBSERVATION']
    if first.get('protocol') not in ('Pcp', 'NatPmp'):
        reasons.append(f"UNBOUNDED_PROTOCOL:{first.get('protocol')}")
    if record.get('withdrawal_stage', {}).get('stage') != 'withdrawn':
        reasons.append('NO_WITHDRAWAL_BEFORE_RESTART')
    if answer.get('withdrawn_evidence') != 'sampled':
        reasons.append(f"NO_WITHDRAWAL_EVIDENCE:{answer.get('withdrawn_evidence')}")
    recovered = answer.get('recovery')
    if not recovered:
        reasons.append('NO_RECOVERED_OBSERVATION')
        return reasons
    if recovered.get('protocol') != first.get('protocol'):
        reasons.append(f"PROTOCOL_CHANGED:{recovered.get('protocol')}")
    if recovered.get('external') != first.get('external'):
        reasons.append('RECOVERED_EXTERNAL_CHANGED')
    if recovered.get('observed_ms', 0) <= first.get('observed_ms', 0):
        reasons.append('RECOVERED_NOT_NEWER')
    if recovered.get('lease_seconds') != first.get('lease_seconds'):
        reasons.append('RECOVERED_LEASE_CHANGED')
    if recovered.get('validation_deadline_ms', 0) <= first.get('validation_deadline_ms', 0):
        reasons.append('RECOVERY_WINDOW_NOT_EXTENDED')
    return reasons


def round_summary(rounds, required):
    reasons = []
    if len(rounds) != required:
        reasons.append(f'ROUND_COUNT:{len(rounds)}')
    for record in rounds:
        if record.get('status') is None:
            reasons.append(f"round{record.get('round')}:UNJUDGED")
            continue
        if record.get('status') != 'PASS_RECOVERED':
            reasons.append(f"round{record.get('round')}:STATUS:{record.get('status')}")
        reasons.extend(f"round{record.get('round')}:{reason}"
                       for reason in record.get('failures', []))
    return {
        'rounds': required,
        'completed': len(rounds),
        'passed': sum(1 for record in rounds if record.get('status') == 'PASS_RECOVERED'
                      and not record.get('failures')),
        'failures': reasons,
    }


def command(f, holder, argv):
    result = f.ns(holder['pid'], argv, timeout=10)
    if result is None or result.returncode:
        raise RuntimeError(f'{argv}: {None if result is None else result.stderr}')


def gateway_probe(f, holder, client, gateway, pcp_pmp=True):
    """Probe only an enabled protocol, using a real reply from the pinned fixture gateway."""
    probe_source = PROBE_SOURCE if pcp_pmp else UPNP_PROBE_SOURCE
    source = (probe_source.replace('CLIENT', repr(client)).replace('GATEWAY', repr(gateway))
              .replace('BOUND', repr(READY_BOUND_SECONDS)))
    result = f.ns(holder['pid'], [sys.executable, '-c', source], timeout=READY_BOUND_SECONDS + 2)
    if result is None or result.returncode:
        raise RuntimeError(f'gateway probe failed: {None if result is None else result.stderr}')
    return json.loads(result.stdout)


def set_wan(f, router, cidr):
    command(f, router, ['ip', 'addr', 'flush', 'dev', 'gw_wan0'])
    command(f, router, ['ip', 'addr', 'add', cidr, 'dev', 'gw_wan0'])


def permission_lines(clients):
    clients = tuple(clients)
    if clients not in ((OWNED_CLIENTS[0],), OWNED_CLIENTS):
        raise ValueError('EXACT_OWNED_CLIENTS_REQUIRED')
    return ''.join(f'allow 1024-65535 {client}/32 1024-65535\n' for client in clients)


def write_config(client, pcp_pmp, upnp, *, clients=None, deny_all=False, destination=None):
    permissions = permission_lines((client,) if clients is None else clients)
    if type(deny_all) is not bool:
        raise ValueError('BOOLEAN_DENY_ALL_REQUIRED')
    if deny_all:
        permissions = ''
    (CONFIG if destination is None else destination).write_text(
        'ext_ifname=gw_wan0\n'
        f'listening_ip={fixture_module.IF_B}\n'
        'ext_allow_private_ipv4=yes\n'
        f'enable_pcp_pmp={"yes" if pcp_pmp else "no"}\n'
        f'enable_upnp={"yes" if upnp else "no"}\n'
        'secure_mode=yes\nhttp_port=0\nnotify_interval=900\nclean_ruleset_interval=0\n'
        f'min_lifetime={MIN_LIFETIME_SECONDS}\nmax_lifetime={MAX_LEASE_SECONDS}\n'
        'uuid=01020304-0506-0708-090a-0b0c0d0e0f10\n'
        + permissions +
        'deny 0-65535 0.0.0.0/0 0-65535\n'
    )


def start_daemon(f, fixture, router, log):
    return fixture.spawn(
        ['nsenter', '-t', str(router['pid']), '-n', str(BASE / 'build/miniupnpd'),
         '-d', '-f', str(CONFIG)], stdout=log, stderr=subprocess.STDOUT)


def stop_daemon(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=DAEMON_STOP_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=1)


def one_answer(f, holder, argv, bound):
    result = f.ns(holder['pid'], ['env', f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{holder["inode"]}]',
                                  str(ARTIFACT)] + argv, timeout=bound)
    if result is None or result.returncode:
        raise RuntimeError(f'{argv}: {None if result is None else result.stderr}')
    return json.loads(result.stdout)


def start_staged(f, fixture, holder, client, gateway):
    return fixture.spawn(
        ['nsenter', '-t', str(holder['pid']), '-n', 'env',
         f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{holder["inode"]}]',
         str(ARTIFACT), 'staged', 'restart', client, gateway, fixture_module.IF_A],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def read_json(process, bound):
    deadline = time.monotonic() + bound
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            process.kill()
            raise RuntimeError('NO_JSON_WITHIN_BOUND')
        ready, _, _ = select.select([process.stdout], [], [], left)
        if not ready:
            continue
        line = process.stdout.readline()
        if not line:
            process.wait(timeout=1)
            raise RuntimeError(
                f'ARTIFACT_EXITED_WITHOUT_JSON: {(process.stderr.read() or "").strip()[-200:]}')
        if line.lstrip().startswith('{'):
            return json.loads(line)


def support_stage(f, holder, router, client, gateway, log, case, pcp_pmp, upnp):
    record = {'case': case, 'pcp_pmp': pcp_pmp, 'upnp': upnp, 'failures': [], 'answers': {}}
    fixture = f.Fixture()
    try:
        write_config(client, pcp_pmp, upnp)
        start_daemon(f, fixture, router, log)
        try:
            record['probe'] = gateway_probe(f, holder, client, gateway, pcp_pmp)
            if pcp_pmp and record['probe']['external_ip'] != WAN_ADDR:
                record['failures'].append(f"probe:EXTERNAL:{record['probe']['external_ip']}")
        except Exception as error:
            record['failures'].append(f'probe:ERROR:{error!r}')
        for protocol in (*PROTOCOLS, 'node'):
            if protocol == 'node' and case != 'no-upnp':
                continue
            try:
                record['answers'][protocol] = one_answer(
                    f, holder, [protocol, client, gateway, f.IF_A], MAPPING_BOUND_SECONDS)
            except Exception as error:
                record['answers'][protocol] = {'error': repr(error)}
                record['failures'].append(f'{protocol}:ERROR:{error!r}')
        record['failures'].extend(case_failures(case, record['answers'], client))
    except Exception as error:
        record['failures'].append(f'ERROR:{error!r}')
    finally:
        record['cleanup'] = f.cleanup(fixture, None)
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def renewal_stage(f, holder, router, client, gateway, log):
    record = {'case': 'renewal', 'failures': []}
    fixture = f.Fixture()
    try:
        write_config(client, True, False)
        start_daemon(f, fixture, router, log)
        record['probe'] = gateway_probe(f, holder, client, gateway)
        answer = one_answer(f, holder, ['staged', 'renew', client, gateway, f.IF_A],
                            STAGED_BOUND_SECONDS)
        record['answer'] = answer
        record['first'] = answer.get('first')
        lease, error = confirmed_lease({
            'mapping_obtained': answer.get('mapping_obtained'),
            'lease_seconds': (answer.get('first') or {}).get('lease_seconds'),
        })
        record['lease_seconds'] = lease
        if error:
            record['failures'].append(error)
        else:
            record['failures'].extend(renewal_failures(answer, lease))
    except Exception as error:
        record['failures'].append(f'ERROR:{error!r}')
    finally:
        record['cleanup'] = f.cleanup(fixture, None)
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def mismatch_stage(f, holder, client, gateway):
    answer = one_answer(f, holder, ['mismatch', client, gateway, f.IF_A,
                                    fixture_module.IF_B, '10.77.0.3'], MISMATCH_BOUND_SECONDS)
    return {'case': 'mismatch', 'answer': answer, 'failures': mismatch_failures(answer)}


def fault_round(f, holder, router, client, gateway, log, number):
    record = {'round': number, 'failures': []}
    fixture = f.Fixture()
    try:
        write_config(client, True, False)
        daemon = start_daemon(f, fixture, router, log)
        record['probe'] = gateway_probe(f, holder, client, gateway)
        child = start_staged(f, fixture, holder, client, gateway)
        stage = read_json(child, MAPPING_BOUND_SECONDS + 5)
        if stage.get('stage') != 'mapped':
            raise RuntimeError(f'MISSING_MAPPED_STAGE:{stage!r}')
        first = stage['first']
        record['first'] = first
        lease, error = confirmed_lease({'mapping_obtained': True,
                                        'lease_seconds': first.get('lease_seconds')})
        if error or first.get('protocol') not in ('Pcp', 'NatPmp'):
            raise RuntimeError(f'NODE_BOUNDED_LEASE_REQUIRED:{error}:{first!r}')
        record['lease_seconds'] = lease
        record['external_differs_from_internal'] = distinct_external(first, client)
        # The Node keeps polling real timers; restart only after it actually withdraws the fact.
        stop_daemon(daemon)
        stopped = time.monotonic()
        time.sleep(renewal_window(lease))
        withdrawal = read_json(child, 10)
        record['withdrawal_stage'] = withdrawal
        if withdrawal.get('stage') != 'withdrawn':
            raise RuntimeError(f'MISSING_WITHDRAWAL_STAGE:{withdrawal!r}')
        record['renewal_window_blocked_ms'] = int((time.monotonic() - stopped) * 1000)
        start_daemon(f, fixture, router, log)
        record['restarted_probe'] = gateway_probe(f, holder, client, gateway)
        answer = read_json(child, ROUND_BOUND_SECONDS)
        record['answer'] = answer
        record['status'] = answer.get('status')
        record['exit'] = child.wait(timeout=5)
        record['failures'] = round_failures(record)
    except Exception as error:
        record['status'] = record.get('status') or 'ROUND_ERROR'
        record['failures'] = record['failures'] + [f'ERROR:{error!r}']
    finally:
        record['cleanup'] = f.cleanup(fixture, None)
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def cgnat_stage(f, holder, router, client, gateway, log):
    record = {'case': 'cgnat', 'internal': client, 'superset': str(CGNAT),
              'external_udp_witness': 'not_attempted_without_public_side', 'failures': []}
    fixture = f.Fixture()
    try:
        write_config(client, True, True)
        set_wan(f, router, CGNAT_CIDR)
        start_daemon(f, fixture, router, log)
        record['probe'] = gateway_probe(f, holder, client, gateway)
        answer = one_answer(f, holder, ['node', client, gateway, f.IF_A], MAPPING_BOUND_SECONDS)
        record['answer'] = answer
        record['mapped_unverified'] = answer.get('mapping_obtained') is True
        record['failures'].extend(cgnat_failures(record, answer))
    except Exception as error:
        record['failures'].append(f'ERROR:{error!r}')
    finally:
        record['cleanup'] = f.cleanup(fixture, None)
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def legacy_setup_commands():
    """Legacy dummy WAN plus one client-only default; only the client netns runs the Node."""
    return [
        ('router', ['ip', 'link', 'add', 'gw_wan0', 'type', 'dummy']),
        ('router', ['ip', 'addr', 'flush', 'dev', 'gw_wan0']),
        ('router', ['ip', 'addr', 'add', WAN_CIDR, 'dev', 'gw_wan0']),
        ('router', ['ip', 'link', 'set', 'gw_wan0', 'up']),
        # The current SDK kernel binding accepts exactly one trusted default in the Node namespace.
        ('client', ['ip', 'route', 'add', 'default', 'via', '10.77.0.2',
                    'dev', fixture_module.IF_A]),
    ]


def legacy_setup(f, client_holder, router):
    """Apply the legacy plan by role; no parent or host namespace is ever a target."""
    holders = {'client': client_holder, 'router': router}
    for role, argv in legacy_setup_commands():
        if role not in holders:
            raise ValueError('LEGACY_SETUP_ROLE_NOT_OWNED')
        command(f, holders[role], argv)


def owned_setup_commands(witness_pid):
    """D1-only /29 and real WAN veth; no default or LAN route exists at the witness."""
    return [
        ('client', ['ip', 'addr', 'flush', 'dev', fixture_module.IF_A]),
        ('router', ['ip', 'addr', 'flush', 'dev', fixture_module.IF_B]),
        ('client', ['ip', 'addr', 'add', OWNED_CLIENTS[0] + '/29', 'dev', fixture_module.IF_A]),
        ('client', ['ip', 'addr', 'add', OWNED_CLIENTS[1] + '/29', 'dev', fixture_module.IF_A]),
        ('router', ['ip', 'addr', 'add', '10.77.0.2/29', 'dev', fixture_module.IF_B]),
        ('router', ['ip', 'link', 'add', 'gw_wan0', 'type', 'veth', 'peer', 'name', 'gw_peer0']),
        ('router', ['ip', 'link', 'set', 'gw_peer0', 'netns', str(witness_pid)]),
        ('router', ['ip', 'addr', 'add', OWNED_WAN_ADDR + '/24', 'dev', 'gw_wan0']),
        ('witness', ['ip', 'addr', 'add', OWNED_WITNESS_ADDR + '/24', 'dev', 'gw_peer0']),
        ('router', ['ip', 'link', 'set', 'gw_wan0', 'up']),
        ('witness', ['ip', 'link', 'set', 'gw_peer0', 'up']),
        ('witness', ['ip', 'link', 'set', 'lo', 'up']),
        ('client', ['ip', 'route', 'add', OWNED_WAN_SUBNET, 'via', '10.77.0.2',
                    'dev', fixture_module.IF_A]),
        # The current SDK kernel binding accepts exactly one trusted default in the Node namespace.
        ('client', ['ip', 'route', 'add', 'default', 'via', '10.77.0.2',
                    'dev', fixture_module.IF_A]),
    ]


def owned_nft_rules():
    # NAT chains see only flow creation; a pre-DNAT filter hook counts every actual WAN datagram.
    return NFT_RULES.replace('policy accept; jump miniupnpd;',
        'policy accept; iifname "gw_wan0" oifname "veth-b" '
        'ip daddr { 10.77.0.1, 10.77.0.3 } udp dport 47880 '
        'counter comment "owned_wan_forward"; jump miniupnpd;').replace(
        ' chain prerouting {',
        ' chain owned_wan_ingress { type filter hook prerouting priority -101; policy accept; '
        'iifname "gw_wan0" ip daddr 172.31.254.1 ip protocol udp '
        'counter comment "owned_wan_prerouting"; }\n chain prerouting {')


def owned_mapping_failures(stages, *, a_local_port=OWNED_PORT):
    if type(a_local_port) is not int or not 1024 <= a_local_port <= 65535:
        return ['INVALID_ACTUAL_A_LOCAL_PORT']
    reasons = []
    externals = []
    for role, internal in zip(('a', 'b'), OWNED_CLIENTS):
        stage = stages.get(role, {})
        observation = stage.get('observation', {})
        external = observation.get('external', '')
        try:
            host, port = external.rsplit(':', 1)
            valid = host == OWNED_WAN_ADDR and 1024 <= int(port) <= 65535
        except (ValueError, AttributeError):
            valid = False
        local_port = a_local_port if role == 'a' else OWNED_PORT
        if (stage.get('local') != f'{internal}:{local_port}'
                or observation.get('local') != stage.get('local')
                or stage.get('scope') != 'IsolatedLab' or not valid
                or stage.get('mapping_socket') != 0
                or stage.get('binding') != {'local': internal, 'gateway': '10.77.0.2', 'interface': 'veth-a'}
                or observation.get('reachability') != 'unknown'
                or observation.get('protocol') not in ('Pcp', 'NatPmp')
                or type(observation.get('lease_seconds')) is not int
                or not 1 <= observation.get('lease_seconds', 0) <= MAX_LEASE_SECONDS):
            reasons.append(f'{role}:ACTUAL_NODE_MAPPING_MISMATCH')
        externals.append(external)
    if externals[0] == externals[1]:
        reasons.append('DUPLICATE_EXTERNAL_TUPLE')
    return reasons


def nft_nodes(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from nft_nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from nft_nodes(child)


def owned_dnat_entries(snapshot, *, a_local_port=OWNED_PORT):
    if type(a_local_port) is not int or not 1024 <= a_local_port <= 65535:
        raise ValueError('INVALID_ACTUAL_A_LOCAL_PORT')
    entries = []
    udp_port = {'payload': {'protocol': 'udp', 'field': 'dport'}}
    transport_port = {'payload': {'protocol': 'th', 'field': 'dport'}}
    ipv4_protocol = {'payload': {'base': 'nh', 'offset': 72, 'len': 8}}
    for item in snapshot.get('nftables', []):
        rule = item.get('rule', {})
        if (rule.get('family'), rule.get('table'), rule.get('chain')) != (
                'inet', 'filter', 'prerouting_miniupnpd'):
            continue
        expressions = rule.get('expr', [])
        matches = [expr['match'] for expr in expressions
                   if isinstance(expr, dict) and isinstance(expr.get('match'), dict)]
        interfaces = [match for match in matches if match.get('left') in (
            {'meta': {'key': 'iif'}}, {'meta': {'key': 'iifname'}})]
        ports = [match for match in matches if match.get('left') in (udp_port, transport_port)]
        dnats = [expr['dnat'] for expr in expressions
                 if isinstance(expr, dict) and isinstance(expr.get('dnat'), dict)]
        if (len(interfaces) != 1 or interfaces[0].get('op') != '=='
                or interfaces[0].get('right') != 'gw_wan0'
                or len(ports) != 1 or ports[0].get('op') != '=='
                or type(ports[0].get('right')) is not int
                or not 1024 <= ports[0]['right'] <= 65535 or len(dnats) != 1):
            continue
        # th/dport is protocol-neutral; IPv4 Protocol byte 9 is offset 72, length 8 bits.
        if ports[0]['left'] == transport_port:
            protocols = [match for match in matches if match.get('left') == ipv4_protocol]
            if (len(protocols) != 1
                    or protocols[0] != {'op': '==', 'left': ipv4_protocol, 'right': 17}
                    or type(protocols[0]['right']) is not int
                    or type(protocols[0]['left']['payload']['offset']) is not int
                    or type(protocols[0]['left']['payload']['len']) is not int):
                continue
        dnat = dnats[0]
        expected_port = a_local_port if dnat.get('addr') == OWNED_CLIENTS[0] else OWNED_PORT
        if (dnat.get('family') == 'ip' and dnat.get('addr') in OWNED_CLIENTS
                and type(dnat.get('port')) is int and dnat['port'] == expected_port):
            entries.append((ports[0]['right'], dnat['addr'], dnat['port']))
    return entries


def owned_counters(snapshot):
    counters = {}
    for item in snapshot.get('nftables', []):
        rule = item.get('rule', {})
        if rule.get('comment') in ('owned_wan_prerouting', 'owned_wan_forward'):
            counters[rule['comment']] = sum(node['counter'].get('packets', 0)
                for node in nft_nodes(rule.get('expr', [])) if isinstance(node.get('counter'), dict))
    return counters


def owned_snapshot(f, router):
    result = f.ns(router['pid'], ['nft', '-j', 'list', 'ruleset'], timeout=2)
    if result is None or result.returncode:
        raise RuntimeError('OWNED_NFT_SNAPSHOT_FAILED')
    return json.loads(result.stdout)


def proc_start_ticks(text, pid):
    head, separator, tail = text.rpartition(') ')
    fields = tail.split()
    if (not separator or not head.startswith(f'{pid} (') or len(fields) < 20
            or fields[0] in ('Z', 'X') or not fields[19].isdigit() or int(fields[19]) <= 0):
        raise RuntimeError('OWNED_HOLDER_STAT_INVALID')
    return int(fields[19])


def pin_gateway(f, router):
    pid, inode = router['pid'], router['inode']
    parent_inode = f.netns_inode('self')
    if (type(pid) is not int or pid <= 0 or type(inode) is not int or inode <= 0
            or type(parent_inode) is not int or inode == parent_inode
            or router['process'].pid != pid
            or router['process'].poll() is not None or f.netns_inode(pid) != inode):
        raise RuntimeError('OWNED_GATEWAY_SCOPE_REQUIRED')
    fd = os.open(f'/proc/{pid}/ns/net', os.O_RDONLY | os.O_CLOEXEC)
    try:
        scope = {'fd': fd, 'holder_pid': pid, 'inode': inode, 'parent_inode': parent_inode,
                 'driver_pid': os.getpid(),
                 'start_ticks': proc_start_ticks(Path(f'/proc/{pid}/stat').read_text(), pid)}
        verify_gateway(f, router, scope)
        return scope
    except BaseException:
        os.close(fd)
        raise


def verify_gateway(f, router, scope, daemon=None):
    pid = scope['holder_pid']
    if (router['pid'] != pid or router['inode'] != scope['inode'] or router['process'].pid != pid
            or router['process'].poll() is not None
            or f.netns_inode('self') != scope['parent_inode']
            or scope['inode'] == scope['parent_inode']
            or f.netns_inode(pid) != scope['inode'] or os.fstat(scope['fd']).st_ino != scope['inode']
            or proc_start_ticks(Path(f'/proc/{pid}/stat').read_text(), pid) != scope['start_ticks']):
        raise RuntimeError('OWNED_GATEWAY_IDENTITY_CHANGED')
    if daemon is not None and (daemon.poll() != 0 or Path(f'/proc/{daemon.pid}/stat').exists()):
        raise RuntimeError('STOCK_DAEMON_NOT_REAPED_OR_PID_REUSED')


def pinned_snapshot(f, scope):
    result = f.run(['nsenter', f'--net=/proc/{scope["driver_pid"]}/fd/{scope["fd"]}',
                    'nft', '-j', 'list', 'ruleset'], timeout=2)
    if result is None or result.returncode:
        raise RuntimeError('PINNED_GATEWAY_NFT_SNAPSHOT_FAILED')
    return json.loads(result.stdout)


def loss_snapshot_items(snapshot):
    items = snapshot.get('nftables')
    if not isinstance(items, list) or not items:
        raise RuntimeError('OWNED_LOSS_FULL_SNAPSHOT_REQUIRED')
    for chain in ('prerouting_miniupnpd', 'miniupnpd'):
        chains = [item['chain'] for item in items if 'chain' in item
                  and (item['chain'].get('family'), item['chain'].get('table'), item['chain'].get('name'))
                  == ('inet', 'filter', chain)]
        if len(chains) != 1:
            raise RuntimeError('OWNED_LOSS_CHAIN_NOT_UNIQUE')
    handles = []
    for item in items:
        if 'rule' in item:
            rule = item['rule']
            handle = rule.get('handle')
            if type(handle) is not int or handle <= 0:
                raise RuntimeError('OWNED_LOSS_RULE_HANDLE_INVALID')
            key = (rule.get('family'), rule.get('table'), handle)
            if key in handles:
                raise RuntimeError('OWNED_LOSS_RULE_HANDLE_REUSED')
            handles.append(key)
    return items


def same_nft_snapshot(first, second):
    return json.dumps(first, sort_keys=True, separators=(',', ':')) == json.dumps(
        second, sort_keys=True, separators=(',', ':'))


def owned_loss_batch(rules):
    if (not 1 <= len(rules) <= 2
            or [rule.get('chain') for rule in rules] not in (
                ['prerouting_miniupnpd'], ['prerouting_miniupnpd', 'miniupnpd'])
            or len({rule.get('handle') for rule in rules}) != len(rules)):
        raise RuntimeError('OWNED_LOSS_EXACT_DELETE_SET_REQUIRED')
    commands = []
    for rule in rules:
        if ((rule.get('family'), rule.get('table')) != ('inet', 'filter')
                or type(rule.get('handle')) is not int or rule['handle'] <= 0):
            raise RuntimeError('OWNED_LOSS_DELETE_SCOPE_INVALID')
        commands.append({'delete': {'rule': {key: rule[key] for key in ('family', 'table', 'chain', 'handle')}}})
    return {'nftables': commands}


def owned_loss_plan(empty, mapped, initial, first_b, preferred):
    if preferred_mapping_port(first_b, 'b', OWNED_PORT) != preferred:
        raise RuntimeError('OWNED_LOSS_NODE_P_MISMATCH')
    request, response = initial.get('initial', {}), initial.get('initial_response', {})
    integer_fields = ((initial, ('preferred_port', 'initial_requests')),
                      (request, ('source_port', 'internal_port', 'requested_lifetime', 'suggested_port')),
                      (response, ('destination_port', 'internal_port', 'result', 'lifetime', 'epoch', 'external_port')))
    if type(preferred) is not int or any(type(value.get(key)) is not int for value, keys in integer_fields for key in keys):
        raise RuntimeError('OWNED_LOSS_INITIAL_WIRE_ASSOCIATION_INVALID')
    nonce_hash = request.get('nonce_sha256', '')
    if (initial.get('stage') != 'initial-proof' or initial.get('preferred_port') != preferred
            or not isinstance(nonce_hash, str)
            or len(nonce_hash) != 64 or any(char not in '0123456789abcdef' for char in nonce_hash)
            or nonce_hash != response.get('nonce_sha256')
            or request.get('source') != OWNED_CLIENTS[1] or request.get('internal_port') != OWNED_PORT
            or type(request.get('source_port')) is not int or not 1024 <= request['source_port'] <= 65535
            or request.get('requested_lifetime') != 3600
            or request.get('suggested_port') != 0 or request.get('suggested_ip') != '0.0.0.0'
            or response.get('client') != OWNED_CLIENTS[1] or response.get('internal_port') != OWNED_PORT
            or response.get('destination_port') != request['source_port']
            or type(response.get('result')) is not int or response['result'] != 0
            or type(response.get('lifetime')) is not int or response['lifetime'] != MAX_LEASE_SECONDS
            or type(response.get('external_port')) is not int
            or response['external_port'] != preferred or response.get('external_ip') != OWNED_WAN_ADDR):
        raise RuntimeError('OWNED_LOSS_INITIAL_WIRE_ASSOCIATION_INVALID')
    baseline, current = loss_snapshot_items(empty), loss_snapshot_items(mapped)
    def owned_rules(items, chain):
        return [item['rule'] for item in items if 'rule' in item
                and (item['rule'].get('family'), item['rule'].get('table'), item['rule'].get('chain'))
                == ('inet', 'filter', chain)]
    if any(owned_rules(baseline, chain) for chain in ('prerouting_miniupnpd', 'miniupnpd')):
        raise RuntimeError('OWNED_LOSS_EMPTY_BEFORE_PROOF_MISSING')
    redirects = owned_rules(current, 'prerouting_miniupnpd')
    filters = owned_rules(current, 'miniupnpd')
    if len(redirects) != 1 or len(filters) > 1:
        raise RuntimeError('OWNED_LOSS_UNIQUE_B_RULES_REQUIRED')
    redirect = redirects[0]
    if owned_dnat_entries({'nftables': [{'rule': redirect}]}) != [(preferred, OWNED_CLIENTS[1], OWNED_PORT)]:
        raise RuntimeError('OWNED_LOSS_B_DNAT_TUPLE_INVALID')
    ingress = [
        {'match': {'op': '==', 'left': {'meta': {'key': key}}, 'right': 'gw_wan0'}}
        for key in ('iif', 'iifname')]
    protocol = {'match': {'op': '==', 'left': {'payload': {'base': 'nh', 'offset': 72, 'len': 8}}, 'right': 17}}
    def port(value):
        return {'match': {'op': '==', 'left': {'payload': {'protocol': 'th', 'field': 'dport'}}, 'right': value}}
    expressions = redirect.get('expr', [])
    if (set(redirect) != {'family', 'table', 'chain', 'handle', 'expr'} or len(expressions) != 5
            or expressions[0] not in ingress or expressions[1] != protocol or expressions[2] != port(preferred)
            or set(expressions[3]) != {'counter'} or set(expressions[3]['counter']) != {'packets', 'bytes'}
            or any(type(value) is not int or value < 0 for value in expressions[3]['counter'].values())
            or expressions[4] != {'dnat': {'family': 'ip', 'addr': OWNED_CLIENTS[1], 'port': OWNED_PORT}}):
        raise RuntimeError('OWNED_LOSS_DNAT_BODY_UNKNOWN')
    if filters:
        rule = filters[0]
        filter_expr = rule.get('expr', [])
        if (set(rule) != {'family', 'table', 'chain', 'handle', 'expr'}
                or len(filter_expr) != 5 or filter_expr[0] not in ingress):
            raise RuntimeError('OWNED_LOSS_FILTER_BODY_UNKNOWN')
        expected = [filter_expr[0], port(OWNED_PORT),
                    {'match': {'op': '==', 'left': {'payload': {'base': 'nh', 'offset': 128, 'len': 32}},
                               'right': int(ipaddress.ip_address(OWNED_CLIENTS[1]))}}, protocol, {'accept': None}]
        if json.dumps(filter_expr, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise RuntimeError('OWNED_LOSS_FILTER_BODY_UNKNOWN')
    rules = redirects + filters
    remaining = [item for item in current if item not in [{'rule': rule} for rule in rules]]
    if not same_nft_snapshot(remaining, baseline):
        raise RuntimeError('OWNED_LOSS_ADDITIONAL_OR_CHANGED_OBJECT')
    return {'owner': {'kind': 'case_local_empty_delta_and_initial_wire_not_kernel_comment',
                     'nonce_sha256': nonce_hash, 'internal': f'{OWNED_CLIENTS[1]}:{OWNED_PORT}',
                     'external': f'{OWNED_WAN_ADDR}:{preferred}'},
            'rules': rules, 'batch': owned_loss_batch(rules),
            'filter_presence': 'one_exact_rule' if filters else 'absent_in_actual_delta'}


OWNED_NFT_DELETE_SOURCE = '''import os,sys
def require(condition):
    if not condition:raise SystemExit('OWNED_NFT_DELETE_SCOPE_CHANGED')
inode,pid,ticks,parent,stock=map(int,sys.argv[1:6])
require(os.readlink('/proc/self/ns/net')==f'net:[{inode}]')
require(os.readlink(f'/proc/{parent}/ns/net')!=f'net:[{inode}]')
require(os.readlink(f'/proc/{pid}/ns/net')==f'net:[{inode}]')
fields=open(f'/proc/{pid}/stat').read().rpartition(') ')[2].split()
require(len(fields)>=20 and fields[0] not in ('Z','X') and int(fields[19])==ticks)
uid=open('/proc/self/uid_map').read().split()
require(os.geteuid()==0 and len(uid)==3 and uid[0]=='0' and uid[2]=='1')
require(not os.path.exists(f'/proc/{stock}/stat'))
batch=sys.argv[6].encode();require(len(batch)<=1024)
read,write=os.pipe();require(os.write(write,batch)==len(batch));os.close(write)
os.dup2(read,0);os.close(read)
os.execvp('nft',['nft','-j','-f','-'])
'''


def apply_owned_rule_loss(f, router, scope, daemon, empty, mapped, initial, first_b, preferred, evidence):
    verify_gateway(f, router, scope, daemon)
    evidence.update(kind='owned_kernel_mapping_loss_after_stock_exit', status='VALIDATING',
                    writer_assumption='exclusive_owned_fixture_stock_dead_A_not_mapped',
                    scope={key: scope[key] for key in ('holder_pid', 'start_ticks', 'inode', 'parent_inode')},
                    stock_exit=daemon.poll())
    evidence['before'] = pinned_snapshot(f, scope)
    if not same_nft_snapshot(evidence['before'], mapped):
        raise RuntimeError('OWNED_LOSS_RULES_CHANGED_AFTER_STOCK_STOP')
    plan = owned_loss_plan(empty, mapped, initial, first_b, preferred)
    evidence.update(plan)
    sampled = time.monotonic()
    verify_gateway(f, router, scope, daemon)
    evidence['recheck'] = pinned_snapshot(f, scope)
    if not same_nft_snapshot(evidence['recheck'], mapped) or time.monotonic() - sampled > 4:
        raise RuntimeError('OWNED_LOSS_HANDLE_OR_BODY_CHANGED_BEFORE_DELETE')
    verify_gateway(f, router, scope, daemon)
    batch = json.dumps(plan['batch'], separators=(',', ':'))
    if not same_nft_snapshot(plan['batch'], owned_loss_batch(plan['rules'])) or len(batch.encode()) > 1024:
        raise RuntimeError('OWNED_LOSS_NONATOMIC_OR_OVERSIZED_BATCH')
    evidence['recheck_elapsed_ms'] = int((time.monotonic() - sampled) * 1000)
    if not 0 <= evidence['recheck_elapsed_ms'] <= 4000:
        raise RuntimeError('OWNED_LOSS_RECHECK_TOO_OLD')
    evidence['status'] = 'DELETE_ATTEMPTED'
    result = f.run(['nsenter', f'--net=/proc/{scope["driver_pid"]}/fd/{scope["fd"]}',
                    sys.executable, '-c', OWNED_NFT_DELETE_SOURCE, str(scope['inode']),
                    str(scope['holder_pid']), str(scope['start_ticks']), str(scope['driver_pid']),
                    str(daemon.pid), batch], timeout=2)
    evidence['delete_exit'] = None if result is None else result.returncode
    verify_gateway(f, router, scope, daemon)
    evidence['after'] = pinned_snapshot(f, scope)
    if result is None or result.returncode:
        if not same_nft_snapshot(evidence['after'], mapped):
            raise RuntimeError('OWNED_LOSS_FAILED_BATCH_CHANGED_RULES')
        raise RuntimeError('OWNED_LOSS_ATOMIC_DELETE_REJECTED')
    if not same_nft_snapshot(evidence['after'], empty):
        raise RuntimeError('OWNED_LOSS_OTHER_OBJECT_CHANGED_OR_TARGET_SURVIVED')
    evidence['status'] = 'APPLIED'
    return evidence['after']


def owned_send(process, value):
    process.stdin.write((json.dumps(value) + '\n').encode())
    process.stdin.flush()


def owned_read(process, stage, record, bound=15):
    """Unbuffered pipe reader retains adjacent JSON lines instead of losing them to select."""
    deadline = min(time.monotonic() + bound, record['deadline'])
    buffer = getattr(process, '_owned_buffer', b'')
    while True:
        if b'\n' in buffer:
            line, buffer = buffer.split(b'\n', 1)
            process._owned_buffer = buffer
            answer = json.loads(line)
            record['events'].append(answer)
            if answer.get('stage') != stage:
                raise RuntimeError(f'OWNED_EXPECTED_{stage}:{answer!r}')
            return answer
        left = deadline - time.monotonic()
        if left <= 0:
            raise RuntimeError(f'OWNED_STAGE_TIMEOUT:{stage}')
        ready, _, _ = select.select([process.stdout], [], [], left)
        if not ready:
            continue
        data = os.read(process.stdout.fileno(), 65536)
        if not data:
            process.wait(timeout=1)
            detail = (process.stderr.read(4096) or b'').decode(errors='replace')[-1000:]
            raise RuntimeError(f'OWNED_NODE_EXITED_BEFORE:{stage}:{detail}')
        buffer += data
        if len(buffer) > 131072:
            raise RuntimeError('OWNED_NODE_OUTPUT_LIMIT')


def pcp_map_request(frame):
    # shortcut: this owned veth has no VLAN, IPv4 options or PCP options; extend if the fixture changes.
    if (not isinstance(frame, bytes) or len(frame) != 102 or frame[12:14] != b'\x08\x00'
            or frame[14] != 0x45 or int.from_bytes(frame[16:18], 'big') != 88
            or int.from_bytes(frame[20:22], 'big') & 0x3fff or frame[23] != 17
            or frame[26:30] != ipaddress.ip_address(OWNED_CLIENTS[1]).packed
            or frame[30:34] != ipaddress.ip_address('10.77.0.2').packed
            or not 1024 <= int.from_bytes(frame[34:36], 'big') <= 65535
            or int.from_bytes(frame[36:38], 'big') != 5351
            or int.from_bytes(frame[38:40], 'big') != 68):
        return None
    request = frame[42:]
    mapped_prefix = b'\x00' * 10 + b'\xff\xff'
    if (request[:4] != bytes([2, 1, 0, 0])
            or int.from_bytes(request[4:8], 'big') != 3600
            or request[8:24] != mapped_prefix + frame[26:30]
            or request[36:40] != bytes([17, 0, 0, 0])
            or int.from_bytes(request[40:42], 'big') != OWNED_PORT
            or request[44:56] != mapped_prefix):
        return None
    return {'source': OWNED_CLIENTS[1], 'source_port': int.from_bytes(frame[34:36], 'big'),
            'internal_port': OWNED_PORT, 'requested_lifetime': 3600, 'nonce': request[24:36],
            'suggested_port': int.from_bytes(request[42:44], 'big'),
            'suggested_ip': str(ipaddress.ip_address(request[56:60]))}


def pcp_renewal_matches(first, renewal, preferred):
    return (type(preferred) is int and 1024 <= preferred <= 65535
            and isinstance(first.get('nonce'), bytes) and len(first['nonce']) == 12
            and first['nonce'] == renewal.get('nonce')
            and first.get('source') == renewal.get('source') == OWNED_CLIENTS[1]
            and first.get('internal_port') == renewal.get('internal_port') == OWNED_PORT
            and first.get('requested_lifetime') == renewal.get('requested_lifetime') == 3600
            and first.get('suggested_port') == 0 and first.get('suggested_ip') == '0.0.0.0'
            and renewal.get('suggested_port') == preferred
            and renewal.get('suggested_ip') == OWNED_WAN_ADDR)


def pcp_map_response(frame):
    if (not isinstance(frame, bytes) or len(frame) != 102 or frame[12:14] != b'\x08\x00'
            or frame[14] != 0x45 or int.from_bytes(frame[16:18], 'big') != 88
            or int.from_bytes(frame[20:22], 'big') & 0x3fff or frame[23] != 17
            or frame[26:30] != ipaddress.ip_address('10.77.0.2').packed
            or frame[30:34] != ipaddress.ip_address(OWNED_CLIENTS[1]).packed
            or int.from_bytes(frame[34:36], 'big') != 5351
            or not 1024 <= int.from_bytes(frame[36:38], 'big') <= 65535
            or int.from_bytes(frame[38:40], 'big') != 68):
        return None
    response = frame[42:]
    if (response[:3] != bytes([2, 0x81, 0]) or response[3] > 13
            or response[12:24] != bytes(12) or response[36:40] != bytes([17, 0, 0, 0])
            or int.from_bytes(response[40:42], 'big') != OWNED_PORT):
        return None
    lifetime = int.from_bytes(response[4:8], 'big')
    external_port = int.from_bytes(response[42:44], 'big')
    external_ip = (str(ipaddress.ip_address(response[56:60]))
        if response[44:56] == bytes(10) + bytes([255, 255]) else None)
    if (response[3] == 0 and (not 1 <= lifetime <= MAX_LEASE_SECONDS
            or not 1024 <= external_port <= 65535 or external_ip != OWNED_WAN_ADDR)
            or response[3] != 0 and lifetime > 3600):
        return None
    return {'client': OWNED_CLIENTS[1], 'destination_port': int.from_bytes(frame[36:38], 'big'),
            'internal_port': OWNED_PORT, 'nonce': response[24:36], 'result': response[3],
            'lifetime': lifetime, 'epoch': int.from_bytes(response[8:12], 'big'),
            'external_port': external_port, 'external_ip': external_ip}


def pcp_response_matches(request, response):
    return (isinstance(request.get('nonce'), bytes) and len(request['nonce']) == 12
            and request['nonce'] == response.get('nonce')
            and request.get('source') == response.get('client') == OWNED_CLIENTS[1]
            and request.get('internal_port') == response.get('internal_port') == OWNED_PORT
            and type(request.get('source_port')) is int
            and 1024 <= request['source_port'] <= 65535
            and type(response.get('destination_port')) is int
            and request['source_port'] == response['destination_port'])


def pcp_alternate_response(request, response, preferred):
    return (pcp_response_matches(request, response)
            and type(preferred) is int and 1024 <= preferred <= 65535
            and type(response.get('result')) is int and response['result'] == 0
            and type(response.get('lifetime')) is int and response['lifetime'] == MAX_LEASE_SECONDS
            and response.get('external_ip') == OWNED_WAN_ADDR
            and type(response.get('external_port')) is int
            and 1024 <= response['external_port'] <= 65535 and response['external_port'] != preferred)


def pcp_recovery_matches(first, renewal, request, response, refusal, preferred):
    times = (refusal.get('captured_at'), request.get('captured_at'), response.get('captured_at'))
    if not all(type(value) in (int, float) for value in times):
        return False
    return (pcp_renewal_matches(first, renewal, preferred) and pcp_response_matches(renewal, refusal)
            and refusal.get('result') == 11
            and 0 <= times[0] < times[1] <= times[2] <= times[0] + PREFERRED_CASE_BOUND_SECONDS
            and (pcp_renewal_matches(first, request, preferred)
                 or request.get('suggested_port') == 0 and request.get('suggested_ip') == '0.0.0.0'
                 and request.get('requested_lifetime') == 3600)
            and pcp_alternate_response(request, response, preferred))


def pcp_public_response(response):
    return {**{key: response[key] for key in ('client', 'destination_port', 'internal_port',
              'result', 'lifetime', 'epoch', 'external_port', 'external_ip')},
            'nonce_sha256': hashlib.sha256(response['nonce']).hexdigest(),
            'captured_at': response.get('captured_at')}


def pcp_public_request(request):
    return {**{key: request[key] for key in ('source', 'source_port', 'internal_port',
             'requested_lifetime', 'suggested_port', 'suggested_ip')},
            'nonce_sha256': hashlib.sha256(request['nonce']).hexdigest(),
            'captured_at': request.get('captured_at')}


def pcp_initial_evidence(requests, responses, preferred):
    if (type(preferred) is not int or not 1024 <= preferred <= 65535
            or not requests or any(request['nonce'] != requests[0]['nonce']
            or request['source'] != OWNED_CLIENTS[1] or request['internal_port'] != OWNED_PORT
            or request['requested_lifetime'] != 3600
            or request['suggested_port'] != 0 or request['suggested_ip'] != '0.0.0.0'
            for request in requests)):
        raise RuntimeError('PCP_INITIAL_CAPTURE_MISSING_OR_AMBIGUOUS')
    matched = [response for response in responses
        if pcp_response_matches(requests[0], response) and response['result'] == 0
        and response['lifetime'] == MAX_LEASE_SECONDS
        and response['external_port'] == preferred and response['external_ip'] == OWNED_WAN_ADDR]
    if not matched:
        raise RuntimeError('PCP_INITIAL_MAP_RESPONSE_NOT_CORRELATED')
    return {'preferred_port': preferred, 'initial': pcp_public_request(requests[0]),
            'initial_response': pcp_public_response(matched[-1]), 'initial_requests': len(requests)}


def owned_pcp_observer():
    """One recv-only socket in the owned client namespace; no packet bytes leave this process."""
    uid_map = Path('/proc/self/uid_map').read_text().split()
    inode = fixture_module.netns_inode('self')
    netns = f'net:[{inode}]'
    if (type(inode) is not int or inode <= 0
            or len(uid_map) != 3 or uid_map[0] != '0' or uid_map[2] != '1'
            or os.geteuid() != 0 or os.environ.get('BEE_CONNECTIVITY_FIXTURE_NETNS') != netns):
        raise RuntimeError('OWNED_OBSERVER_NAMESPACE_REQUIRED')
    deadline = time.monotonic() + PREFERRED_CASE_BOUND_SECONDS
    requests = []
    responses = []
    preferred = None
    initial_proof_sent = False
    renewal_request = None
    conflict_response = None
    complete = False
    frames = 0
    # ETH_P_ALL includes the local outgoing tap; parsers admit only the pinned IPv4 MAP exchange.
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as capture:
        capture.bind((fixture_module.IF_A, 0))
        capture.setblocking(False)
        print(json.dumps({'stage': 'observer-ready', 'interface': fixture_module.IF_A,
                          'max_requests': PCP_CAPTURE_MAX_REQUESTS,
                          'max_responses': PCP_CAPTURE_MAX_REQUESTS,
                          'max_frames': PCP_CAPTURE_MAX_FRAMES}), flush=True)
        while time.monotonic() < deadline:
            ready, _, _ = select.select([capture, sys.stdin.buffer], [], [],
                                        min(.2, max(0, deadline - time.monotonic())))
            if capture in ready:
                for _ in range(64):
                    try:
                        frame = capture.recv(2048)
                    except BlockingIOError:
                        break
                    frames += 1
                    if frames > PCP_CAPTURE_MAX_FRAMES:
                        raise RuntimeError('PCP_CAPTURE_FRAME_LIMIT')
                    request = pcp_map_request(frame)
                    if request is not None:
                        if len(requests) >= PCP_CAPTURE_MAX_REQUESTS:
                            raise RuntimeError('PCP_CAPTURE_REQUEST_LIMIT')
                        request['captured_at'] = time.monotonic()
                        requests.append(request)
                        if (preferred is not None and renewal_request is None
                                and pcp_renewal_matches(requests[0], request, preferred)):
                            renewal_request = request
                            print(json.dumps({'stage': 'wire-renewal', 'same_nonce': True,
                                  'initial': pcp_public_request(requests[0]),
                                  'renewal': pcp_public_request(request),
                                  'captured_at': request['captured_at'], 'frames_seen': frames}), flush=True)
                        continue
                    response = pcp_map_response(frame)
                    if response is None:
                        if (renewal_request is not None and 46 <= len(frame) <= 256
                                and frame[12:15] == bytes([8, 0, 0x45]) and frame[23] == 17
                                and frame[26:30] == ipaddress.ip_address('10.77.0.2').packed
                                and frame[30:34] == ipaddress.ip_address(OWNED_CLIENTS[1]).packed
                                and int.from_bytes(frame[34:36], 'big') == 5351
                                and int.from_bytes(frame[36:38], 'big') == renewal_request['source_port']
                                and frame[42:44] == bytes([2, 0x81])):
                            print(json.dumps({'stage': 'capture-gap',
                                  'reason': 'TARGET_MAP_RESPONSE_MALFORMED_OR_WITHOUT_CORRELATABLE_BODY',
                                  'frame_bytes': len(frame)}), flush=True)
                            raise RuntimeError('PCP_TARGET_MAP_RESPONSE_UNUSABLE')
                        continue
                    if len(responses) >= PCP_CAPTURE_MAX_REQUESTS:
                        raise RuntimeError('PCP_CAPTURE_RESPONSE_LIMIT')
                    response['captured_at'] = time.monotonic()
                    responses.append(response)
                    if (renewal_request is not None and conflict_response is None
                            and response['destination_port'] == renewal_request['source_port']
                            and not pcp_response_matches(renewal_request, response)):
                        print(json.dumps({'stage': 'capture-gap',
                              'reason': 'TARGET_MAP_RESPONSE_NONCE_OR_BINDING_MISMATCH'}), flush=True)
                        raise RuntimeError('PCP_TARGET_MAP_RESPONSE_UNASSOCIATED')
                    if (renewal_request is not None and conflict_response is None
                            and pcp_response_matches(renewal_request, response)):
                        if pcp_alternate_response(renewal_request, response, preferred):
                            kind = 'renewed'
                            complete = True
                        elif response['result'] == 11:
                            kind = 'refused_cannot_provide_external'
                        else:
                            raise RuntimeError('PCP_RENEWAL_RESPONSE_NOT_Q_OR_EXPLICIT_CONFLICT_REFUSAL')
                        conflict_response = response
                        print(json.dumps({'stage': 'wire-result', 'kind': kind, 'same_nonce': True,
                              'response': pcp_public_response(response),
                              'captured_at': response['captured_at']}), flush=True)
                    elif conflict_response is not None and conflict_response['result'] == 11 and not complete:
                        candidates = [request for request in requests if pcp_recovery_matches(
                            requests[0], renewal_request, request, response, conflict_response, preferred)]
                        if candidates:
                            complete = True
                            print(json.dumps({'stage': 'wire-recovery',
                                  'request': pcp_public_request(candidates[-1]),
                                  'response': pcp_public_response(response),
                                  'captured_at': response['captured_at']}), flush=True)
            if sys.stdin.buffer in ready:
                line = sys.stdin.buffer.readline(1025)
                if not line or len(line) > 1024:
                    raise RuntimeError('PCP_OBSERVER_DRIVER_CLOSED_OR_LINE_LIMIT')
                command_value = json.loads(line)
                if command_value.get('op') == 'initial-proof' and preferred is None and not initial_proof_sent:
                    proof = pcp_initial_evidence(requests, responses, command_value.get('preferred_port'))
                    initial_proof_sent = True
                    print(json.dumps({'stage': 'initial-proof', **proof}), flush=True)
                elif command_value.get('op') == 'arm' and preferred is None:
                    proof = pcp_initial_evidence(requests, responses, command_value.get('preferred_port'))
                    preferred = proof['preferred_port']
                    print(json.dumps({'stage': 'observer-armed', **proof, 'armed_at': time.monotonic()}), flush=True)
                elif command_value.get('op') == 'stop' and complete:
                    print(json.dumps({'stage': 'observer-stopped', 'requests_seen': len(requests),
                                      'responses_seen': len(responses), 'frames_seen': frames}), flush=True)
                    return 0
                else:
                    raise RuntimeError('BAD_PCP_OBSERVER_COMMAND')
    raise RuntimeError('PCP_WIRE_RENEWAL_DEADLINE_EXCEEDED')


def owned_payload(processes, identities, mappings, received_counts, record, source, destination, sequence):
    owned_send(processes[source], {'op': 'send', 'peer': destination, 'sequence': sequence})
    sent = owned_read(processes[source], 'sent', record)
    received = owned_read(processes[destination], 'received', record)
    received_counts[destination] += 1
    if (received.get('packet') != sent.get('packet')
            or received.get('peer') != identities[source]['id']
            or received.get('ingress') != identities[source]['id']
            or received.get('socket') != 0
            or received.get('local') != identities[destination]['local']
            or received.get('epoch') != sent.get('epoch')
            or received.get('received') != received_counts[destination]
            or sent.get('sequence') != sequence or sent.get('to') != destination):
        raise RuntimeError('ACTUAL_MESH_PAYLOAD_OR_OWNERSHIP_MISMATCH')
    if source == 'witness' and sent.get('remote') != mappings[destination]['observation']['external']:
        raise RuntimeError('WITNESS_DID_NOT_USE_ACTUAL_EXTERNAL_TUPLE')
    return sent


def owned_stage(f, holder, router, witness, log, first_stop):
    record = {'case': f'two-node-wan-stop-{first_stop}-first', 'failures': [], 'events': [],
              'deadline': time.monotonic() + OWNED_CASE_BOUND_SECONDS,
              'wire_same_nonzero_suggestion_proven': False,
              'network_event_stage': 'NOT_IMPLEMENTED_NO_AUTOMATIC_EVENT_HOOK',
              'mapped_verified': False, 'data_verified': False,
              'public_deployment_allowed': False, 'controlled_public_relay_test_allowed': False}
    fixture = f.Fixture()
    started = time.monotonic()
    print(f'D1_OWNED_START stop={first_stop} bound={OWNED_CASE_BOUND_SECONDS}s',
          file=sys.stderr, flush=True)
    try:
        write_config(OWNED_CLIENTS[0], True, False, clients=OWNED_CLIENTS)
        start_daemon(f, fixture, router, log)
        record['probe'] = gateway_probe(f, holder, OWNED_CLIENTS[0], '10.77.0.2')
        if record['probe'].get('external_ip') != OWNED_WAN_ADDR:
            raise RuntimeError('OWNED_WAN_PROBE_ADDRESS_MISMATCH')
        routes = f.ns(witness['pid'], ['ip', '-j', 'route', 'show'], timeout=2)
        if routes is None or routes.returncode:
            raise RuntimeError('WITNESS_ROUTES_UNREADABLE')
        record['witness_routes'] = json.loads(routes.stdout)
        if (len(record['witness_routes']) != 1
                or record['witness_routes'][0].get('dst') != OWNED_WAN_SUBNET
                or record['witness_routes'][0].get('dev') != 'gw_peer0'
                or record['witness_routes'][0].get('gateway')):
            raise RuntimeError('WITNESS_HAS_NON_WAN_ROUTE')
        for internal in OWNED_CLIENTS:
            route = f.ns(witness['pid'], ['ip', 'route', 'get', internal], timeout=2)
            if route is None or route.returncode == 0:
                raise RuntimeError('WITNESS_CAN_BYPASS_WAN_TO_LAN')
        processes, identities = {}, {}
        for role in ('a', 'b', 'witness'):
            owner = witness if role == 'witness' else holder
            processes[role] = fixture.spawn(
                ['nsenter', '-t', str(owner['pid']), '-n', 'env',
                 f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{owner["inode"]}]',
                 str(ARTIFACT), 'owned-node', role], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False, bufsize=0)
            identities[role] = owned_read(processes[role], 'identity', record)
        record['identities'] = identities
        for role in ('b', 'a'):
            peers = [dict(name=peer, public=identities[peer]['public'],
                          address=identities[peer]['local'])
                     for peer in ('a', 'b', 'witness') if peer != role]
            owned_send(processes[role], {'peers': peers})
        mappings = {role: owned_read(processes[role], 'mapped', record) for role in ('a', 'b')}
        record['mappings'] = mappings
        reasons = owned_mapping_failures(mappings)
        if reasons:
            raise RuntimeError(';'.join(reasons))
        owned_send(processes['witness'], {'peers': [
            dict(name=role, public=identities[role]['public'],
                 address=mappings[role]['observation']['external']) for role in ('a', 'b')]})
        owned_read(processes['witness'], 'bound', record)
        for role in ('a', 'b', 'witness'):
            owned_read(processes[role], 'ready', record)
        record['nft_before'] = owned_snapshot(f, router)
        expected = {role: (int(mappings[role]['observation']['external'].rsplit(':', 1)[1]),
                           internal, OWNED_PORT) for role, internal in zip(('a', 'b'), OWNED_CLIENTS)}
        if sorted(owned_dnat_entries(record['nft_before'])) != sorted(expected.values()):
            raise RuntimeError('STOCK_DNAT_OWNERSHIP_MISMATCH')
        received_counts = {'a': 0, 'b': 0, 'witness': 0}

        def payload(source, destination, sequence):
            return owned_payload(processes, identities, mappings, received_counts, record,
                                 source, destination, sequence)

        record['lan_payload'] = payload('a', 'b', 1)
        before = {role: payload('witness', role, index) for index, role in enumerate(('a', 'b'), 2)}
        record['wan_before_delete'] = before
        survivor = 'b' if first_stop == 'a' else 'a'
        owned_send(processes[first_stop], {'op': 'stop'})
        stopped = owned_read(processes[first_stop], 'stopped', record)
        record['first_stopped'] = stopped
        if not stopped.get('observation_cleared') or processes[first_stop].wait(timeout=3) != 0:
            raise RuntimeError('FIRST_NODE_DID_NOT_CLEAR_OWN_MAPPING')
        deadline = min(time.monotonic() + 5, record['deadline'])
        while True:
            snapshot = owned_snapshot(f, router)
            entries = owned_dnat_entries(snapshot)
            if expected[first_stop] not in entries:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('STOPPED_NODE_DNAT_SURVIVED')
            time.sleep(.05)
        record['nft_after_first_delete'] = snapshot
        if entries != [expected[survivor]]:
            raise RuntimeError('SIBLING_NODE_DNAT_DELETED_OR_REASSIGNED')
        after = payload('witness', survivor, 4)
        record['wan_after_delete'] = after
        for key in ('path', 'epoch', 'hop_epoch', 'remote', 'socket'):
            if after.get(key) != before[survivor].get(key):
                raise RuntimeError(f'SURVIVOR_EXISTING_TRANSPORT_CHANGED:{key}')
        record['nft_after_payload'] = owned_snapshot(f, router)
        counters_before = owned_counters(record['nft_before'])
        counters_after = owned_counters(record['nft_after_payload'])
        record['ingress_counters'] = {'before': counters_before, 'after': counters_after}
        if (set(counters_before) != {'owned_wan_prerouting', 'owned_wan_forward'}
                or set(counters_after) != set(counters_before)
                or any(counters_after[key] <= count for key, count in counters_before.items())):
            raise RuntimeError('NO_REAL_WAN_PREROUTING_AND_FORWARD_COUNTER_PROGRESS')
        for role in (survivor, 'witness'):
            owned_send(processes[role], {'op': 'stop'})
            stopped = owned_read(processes[role], 'stopped', record)
            if not stopped.get('observation_cleared') or processes[role].wait(timeout=3) != 0:
                raise RuntimeError(f'OWNED_NODE_DID_NOT_STOP:{role}')
        record['nft_after_all_delete'] = owned_snapshot(f, router)
        if owned_dnat_entries(record['nft_after_all_delete']):
            raise RuntimeError('OWNED_MAPPING_LEAKED_AFTER_BOTH_STOPPED')
        if time.monotonic() >= record['deadline']:
            raise RuntimeError('OWNED_CASE_DEADLINE_EXCEEDED')
        record.update(status='PASS_OWNED_TWO_NODE_WAN_COMPONENT', data_verified=True,
                      mesh_protocol_tested=True, existing_survivor_path_preserved=True)
    except Exception as error:
        record['failures'].append(f'ERROR:{error!r}')
        record['status'] = 'FAIL_OWNED_TWO_NODE_WAN_COMPONENT'
    finally:
        record['elapsed_ms'] = int((time.monotonic() - started) * 1000)
        record.pop('deadline', None)
        record['cleanup'] = f.cleanup(fixture, None)
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
        print(f'D1_OWNED_END stop={first_stop} status={record.get("status", "INTERRUPTED")}',
              file=sys.stderr, flush=True)
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def preferred_mapping_port(stage, role, local_port):
    observation = stage.get('observation') or {}
    internal = OWNED_CLIENTS[0] if role == 'a' else OWNED_CLIENTS[1]
    expected_local = f'{internal}:{local_port}'
    try:
        address, port = observation.get('external', '').rsplit(':', 1)
        port = int(port)
    except (ValueError, AttributeError):
        raise RuntimeError('PREFERRED_EXTERNAL_TUPLE_MISSING') from None
    if (stage.get('local') != expected_local or observation.get('local') != expected_local
            or stage.get('scope') != 'IsolatedLab' or stage.get('mapping_socket') != 0
            or stage.get('binding') != {'local': internal, 'gateway': '10.77.0.2', 'interface': 'veth-a'}
            or observation.get('protocol') != 'Pcp' or type(observation.get('lease_seconds')) is not int
            or observation['lease_seconds'] != MAX_LEASE_SECONDS
            or observation.get('reachability') != 'unknown'
            or address != OWNED_WAN_ADDR or not 1024 <= port <= 65535):
        raise RuntimeError('PREFERRED_EXACT_NODE_PCP_GRANT_REQUIRED')
    return port


def preferred_stage(f, holder, router, witness, log, holder_deadline):
    started = time.monotonic()
    record = {'case': 'preferred-port-renewal-conflict', 'failures': [], 'events': [],
              'deadline': min(started + PREFERRED_CASE_BOUND_SECONDS, holder_deadline),
              'wire_nonzero_preferred_conflict_proven': False, 'data_verified': False,
              'mapped_verified': False, 'public_deployment_allowed': False,
              'controlled_public_relay_test_allowed': False,
              'capture_gaps': ['no_pcap_or_raw_nonce_retained', 'fixed_ethernet_ipv4_no_options',
                               'packet_tap_checksums_not_revalidated_for_offload',
                               'wire_to_nft_snapshot_is_bounded_not_atomic',
                               'header_only_or_unmatched_error_responses_cannot_prove_refusal'],
              'network_event_stage': 'NOT_IMPLEMENTED_NO_AUTOMATIC_EVENT_HOOK'}
    fixture = f.Fixture()
    gateway_scope = None
    record['scenario'] = 'stock_restart_plus_case_owned_kernel_mapping_loss'
    print(f'D1_PREFERRED_START bound={PREFERRED_CASE_BOUND_SECONDS}s', file=sys.stderr, flush=True)
    try:
        if holder_deadline - started < PREFERRED_CASE_BOUND_SECONDS:
            raise RuntimeError('PREFERRED_HOLDER_BUDGET_TOO_SMALL')
        write_config(OWNED_CLIENTS[0], True, False, clients=OWNED_CLIENTS)
        daemon = start_daemon(f, fixture, router, log)
        record['probe'] = gateway_probe(f, holder, OWNED_CLIENTS[0], '10.77.0.2')
        if record['probe'].get('external_ip') != OWNED_WAN_ADDR:
            raise RuntimeError('PREFERRED_WAN_PROBE_ADDRESS_MISMATCH')
        routes = f.ns(witness['pid'], ['ip', '-j', 'route', 'show'], timeout=2)
        if routes is None or routes.returncode:
            raise RuntimeError('WITNESS_ROUTES_UNREADABLE')
        record['witness_routes'] = json.loads(routes.stdout)
        if (len(record['witness_routes']) != 1
                or record['witness_routes'][0].get('dst') != OWNED_WAN_SUBNET
                or record['witness_routes'][0].get('dev') != 'gw_peer0'
                or record['witness_routes'][0].get('gateway')):
            raise RuntimeError('WITNESS_HAS_NON_WAN_ROUTE')
        for internal in OWNED_CLIENTS:
            route = f.ns(witness['pid'], ['ip', 'route', 'get', internal], timeout=2)
            if route is None or route.returncode == 0:
                raise RuntimeError('WITNESS_CAN_BYPASS_WAN_TO_LAN')
        gateway_scope = pin_gateway(f, router)
        record['gateway_pin'] = {key: gateway_scope[key] for key in (
            'holder_pid', 'start_ticks', 'inode', 'parent_inode')}
        record['nft_before_b_mapping'] = pinned_snapshot(f, gateway_scope)
        baseline_items = loss_snapshot_items(record['nft_before_b_mapping'])
        if any('rule' in item and (item['rule'].get('family'), item['rule'].get('table'),
                item['rule'].get('chain')) in (('inet', 'filter', 'prerouting_miniupnpd'),
                                              ('inet', 'filter', 'miniupnpd')) for item in baseline_items):
            raise RuntimeError('OWNED_LOSS_EMPTY_BEFORE_PROOF_MISSING')
        observer = fixture.spawn(
            ['nsenter', '-t', str(holder['pid']), '-n', 'env',
             f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{holder["inode"]}]',
             sys.executable, str(Path(__file__).resolve()), '--owned-pcp-observer'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False, bufsize=0)
        record['observer'] = owned_read(observer, 'observer-ready', record)
        processes, identities = {}, {}
        # The witness process creates only an identity here: no Node/socket/flow until stable tuples.
        for role in ('a', 'b', 'witness'):
            owner = witness if role == 'witness' else holder
            processes[role] = fixture.spawn(
                ['nsenter', '-t', str(owner['pid']), '-n', 'env',
                 f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{owner["inode"]}]',
                 str(ARTIFACT), 'preferred-node', role], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False, bufsize=0)
            identities[role] = owned_read(processes[role], 'identity', record)
        record['identities'] = identities
        def peers_for(role):
            return [dict(name=peer, public=identities[peer]['public'], address=identities[peer]['local'])
                    for peer in ('a', 'b', 'witness') if peer != role]
        owned_send(processes['b'], {'peers': peers_for('b')})
        first_b = owned_read(processes['b'], 'mapped', record)
        owned_read(processes['b'], 'ready', record)
        preferred = preferred_mapping_port(first_b, 'b', OWNED_PORT)
        record['first_b'] = first_b
        owned_send(observer, {'op': 'initial-proof', 'preferred_port': preferred})
        record['initial_capture_proof'] = owned_read(observer, 'initial-proof', record)
        record['lease_seconds'] = first_b['observation']['lease_seconds']
        record['deadline'] = min(record['deadline'], time.monotonic() + record['lease_seconds'] + 90)
        owned_send(processes['b'], {'op': 'lan-peer', 'address': f'{OWNED_CLIENTS[0]}:{preferred}'})
        owned_read(processes['b'], 'lan-peer', record)
        owned_send(processes['a'], {'peers': peers_for('a'), 'local_port': preferred})
        bound_a = owned_read(processes['a'], 'bound', record)
        if bound_a.get('local') != f'{OWNED_CLIENTS[0]}:{preferred}':
            raise RuntimeError('A_DID_NOT_BIND_REAL_P')
        identities['a'] = dict(identities['a'], local=bound_a['local'])
        owned_read(processes['a'], 'ready', record)
        received_counts = {'a': 0, 'b': 0, 'witness': 0}
        mappings = {}
        def payload(source, destination, sequence):
            return owned_payload(processes, identities, mappings, received_counts, record,
                                 source, destination, sequence)
        record['lan_before_restart'] = payload('a', 'b', 11)
        verify_gateway(f, router, gateway_scope)
        record['nft_before_restart'] = pinned_snapshot(f, gateway_scope)
        if owned_dnat_entries(record['nft_before_restart'], a_local_port=preferred) != [
                (preferred, OWNED_CLIENTS[1], OWNED_PORT)]:
            raise RuntimeError('B_INITIAL_OWNERSHIP_NOT_PROVEN')
        stop_daemon(daemon)
        record['owned_fault_injection'] = {}
        record['nft_after_owned_mapping_loss'] = apply_owned_rule_loss(
            f, router, gateway_scope, daemon, record['nft_before_b_mapping'],
            record['nft_before_restart'], record['initial_capture_proof'], first_b, preferred,
            record['owned_fault_injection'])
        record['nft_after_daemon_stop'] = record['owned_fault_injection']['before']
        start_daemon(f, fixture, router, log)
        record['restarted_probe'] = gateway_probe(f, holder, OWNED_CLIENTS[0], '10.77.0.2')
        if record['restarted_probe'].get('external_ip') != OWNED_WAN_ADDR:
            raise RuntimeError('PREFERRED_RESTARTED_WAN_MISMATCH')
        owned_send(processes['a'], {'op': 'map'})
        mappings['a'] = owned_read(processes['a'], 'mapped', record)
        if preferred_mapping_port(mappings['a'], 'a', preferred) != preferred:
            raise RuntimeError('A_DID_NOT_ACTUALLY_RECEIVE_EXTERNAL_P')
        record['nft_a_holds_p'] = owned_snapshot(f, router)
        if owned_dnat_entries(record['nft_a_holds_p'], a_local_port=preferred) != [
                (preferred, OWNED_CLIENTS[0], preferred)]:
            raise RuntimeError('A_DID_NOT_EXCLUSIVELY_OWN_P_BEFORE_RENEWAL')
        owned_send(processes['b'], {'op': 'observation'})
        retained = owned_read(processes['b'], 'observation', record)
        if retained.get('observation') != first_b['observation']:
            raise RuntimeError('SETUP_MISSED_RETAINED_INITIAL_B_OBSERVATION')
        owned_send(observer, {'op': 'arm', 'preferred_port': preferred})
        armed = owned_read(observer, 'observer-armed', record)
        record['capture_armed'] = armed
        if (armed.get('initial') != record['initial_capture_proof'].get('initial')
                or armed.get('initial_response') != record['initial_capture_proof'].get('initial_response')):
            raise RuntimeError('OWNED_LOSS_INITIAL_ASSOCIATION_CHANGED_BEFORE_ARM')
        wire = owned_read(observer, 'wire-renewal', record, bound=record['lease_seconds'] + 30)
        record['wire'] = wire
        record['nft_at_nonzero_request'] = owned_snapshot(f, router)
        sampled_at = time.monotonic()
        record['wire_to_nft_sample_ms'] = int((sampled_at - wire.get('captured_at', 0)) * 1000)
        owners_of_p = [entry for entry in owned_dnat_entries(
            record['nft_at_nonzero_request'], a_local_port=preferred) if entry[0] == preferred]
        if (owners_of_p != [(preferred, OWNED_CLIENTS[0], preferred)]
                or not 0 <= record['wire_to_nft_sample_ms'] <= 3000):
            raise RuntimeError('A_P_OWNERSHIP_NOT_SAMPLED_AT_NONZERO_RENEWAL')
        if (wire.get('same_nonce') is not True
                or wire.get('initial') != armed.get('initial')
                or wire['renewal'].get('nonce_sha256') != armed['initial'].get('nonce_sha256')
                or wire['renewal'].get('suggested_port') != preferred
                or wire['renewal'].get('suggested_ip') != OWNED_WAN_ADDR
                or wire.get('captured_at', 0) < armed.get('armed_at', 0)):
            raise RuntimeError('REAL_B_NONZERO_RENEWAL_WIRE_NOT_PROVEN')
        if (armed.get('initial_response', {}).get('result') != 0
                or armed['initial_response'].get('lifetime') != record['lease_seconds']
                or armed['initial_response'].get('external_port') != preferred
                or armed['initial_response'].get('nonce_sha256') != armed['initial'].get('nonce_sha256')):
            raise RuntimeError('INITIAL_PCP_RESPONSE_NOT_BOUND_TO_REAL_B_MAPPING')
        result = owned_read(observer, 'wire-result', record, bound=record['lease_seconds'] + 30)
        record['wire_result'] = result
        response = result.get('response', {})
        if (result.get('same_nonce') is not True
                or response.get('nonce_sha256') != wire['renewal'].get('nonce_sha256')
                or response.get('destination_port') != wire['renewal'].get('source_port')
                or response.get('internal_port') != OWNED_PORT):
            raise RuntimeError('PCP_CONFLICT_RESPONSE_NOT_CORRELATED')
        if result.get('kind') == 'refused_cannot_provide_external' and response.get('result') == 11:
            recovery = owned_read(observer, 'wire-recovery', record, bound=record['lease_seconds'] + 30)
            record['wire_recovery'] = recovery
            if (recovery.get('response', {}).get('nonce_sha256') != recovery.get('request', {}).get('nonce_sha256')
                    or recovery['response'].get('destination_port') != recovery['request'].get('source_port')
                    or recovery['request'].get('captured_at', 0) <= result.get('captured_at', 0)
                    or recovery['response'].get('captured_at', 0) < recovery['request'].get('captured_at', 0)
                    or recovery.get('captured_at', 0) <= result.get('captured_at', 0)):
                raise RuntimeError('PCP_RECOVERY_RESPONSE_NOT_CORRELATED')
            response = recovery['response']
        elif result.get('kind') != 'renewed':
            raise RuntimeError('NO_EXPLICIT_PCP_RENEWAL_RESULT')
        if (response.get('result') != 0 or response.get('lifetime') != record['lease_seconds']
                or response.get('external_ip') != OWNED_WAN_ADDR
                or type(response.get('external_port')) is not int
                or not 1024 <= response['external_port'] <= 65535 or response['external_port'] == preferred):
            raise RuntimeError('NO_SUCCESSFUL_PCP_Q_RESPONSE')
        wire_q = response['external_port']
        owned_send(observer, {'op': 'stop'})
        record['observer_stopped'] = owned_read(observer, 'observer-stopped', record)
        if observer.wait(timeout=3) != 0:
            raise RuntimeError('PCP_OBSERVER_DID_NOT_EXIT')
        record['b_sampled_withdrawal'] = False
        while True:
            owned_send(processes['b'], {'op': 'observation'})
            sample = owned_read(processes['b'], 'observation', record, bound=3)
            current = sample.get('observation')
            if current is None:
                record['b_sampled_withdrawal'] = True
            elif current.get('observed_ms', 0) > first_b['observation']['observed_ms']:
                mappings['b'] = dict(first_b, observation=current)
                current_port = preferred_mapping_port(mappings['b'], 'b', OWNED_PORT)
                if current_port == preferred:
                    raise RuntimeError('B_RENEWAL_RECLAIMED_A_OWNED_P')
                if current_port != wire_q:
                    raise RuntimeError('B_OBSERVATION_NOT_FROM_CAPTURED_Q_RESPONSE')
                if current.get('validation_deadline_ms', 0) <= first_b['observation']['validation_deadline_ms']:
                    raise RuntimeError('B_RECOVERY_OBSERVATION_NOT_FRESH')
                break
            if time.monotonic() >= record['deadline']:
                raise RuntimeError('B_RENEWAL_OR_RECOVERY_DEADLINE_EXCEEDED')
            time.sleep(.2)
        record['initial_a'] = mappings['a']
        owned_send(processes['a'], {'op': 'observation'})
        current_a = owned_read(processes['a'], 'observation', record, bound=3)
        mappings['a'] = dict(mappings['a'], observation=current_a.get('observation'))
        if preferred_mapping_port(mappings['a'], 'a', preferred) != preferred:
            raise RuntimeError('A_NO_LONGER_OBSERVES_OWNED_P')
        reasons = owned_mapping_failures(mappings, a_local_port=preferred)
        if reasons:
            raise RuntimeError(';'.join(reasons))
        record['mappings'] = mappings
        q = int(mappings['b']['observation']['external'].rsplit(':', 1)[1])
        expected = [(preferred, OWNED_CLIENTS[0], preferred), (q, OWNED_CLIENTS[1], OWNED_PORT)]
        record['nft_after_conflict'] = owned_snapshot(f, router)
        if sorted(owned_dnat_entries(record['nft_after_conflict'], a_local_port=preferred)) != sorted(expected):
            raise RuntimeError('PREFERRED_CONFLICT_DNAT_OWNERSHIP_MISMATCH')
        record['lan_after_conflict'] = payload('a', 'b', 12)
        for key in ('path', 'epoch', 'hop_epoch', 'remote', 'socket', 'local'):
            if record['lan_after_conflict'].get(key) != record['lan_before_restart'].get(key):
                raise RuntimeError(f'EXISTING_LAN_TRANSPORT_CHANGED:{key}')
        # Only now construct the WAN Node, so no old P conntrack flow can bypass the new DNAT.
        owned_send(processes['witness'], {'peers': [
            dict(name=role, public=identities[role]['public'],
                 address=mappings[role]['observation']['external']) for role in ('a', 'b')]})
        record['witness_bound'] = owned_read(processes['witness'], 'bound', record)
        owned_read(processes['witness'], 'ready', record)
        record['nft_before_wan_payload'] = owned_snapshot(f, router)
        record['wan_after_conflict'] = {role: payload('witness', role, index)
            for index, role in enumerate(('a', 'b'), 13)}
        owned_send(processes['a'], {'op': 'stop'})
        stopped = owned_read(processes['a'], 'stopped', record)
        if not stopped.get('observation_cleared') or processes['a'].wait(timeout=3) != 0:
            raise RuntimeError('PREFERRED_A_DID_NOT_CLEAR_OWN_MAPPING')
        record['nft_after_a_stop'] = owned_snapshot(f, router)
        delete_deadline = min(record['deadline'], time.monotonic() + 5)
        while (preferred, OWNED_CLIENTS[0], preferred) in owned_dnat_entries(
                record['nft_after_a_stop'], a_local_port=preferred):
            if time.monotonic() >= delete_deadline:
                raise RuntimeError('PREFERRED_A_DNAT_SURVIVED_STOP')
            time.sleep(.05)
            record['nft_after_a_stop'] = owned_snapshot(f, router)
        if owned_dnat_entries(record['nft_after_a_stop'], a_local_port=preferred) != [expected[1]]:
            raise RuntimeError('PREFERRED_A_DELETE_CORRUPTED_B_OWNERSHIP')
        record['wan_survivor'] = payload('witness', 'b', 15)
        for key in ('path', 'epoch', 'hop_epoch', 'remote', 'socket'):
            if record['wan_survivor'].get(key) != record['wan_after_conflict']['b'].get(key):
                raise RuntimeError(f'PREFERRED_SURVIVOR_TRANSPORT_CHANGED:{key}')
        record['nft_after_wan_payload'] = owned_snapshot(f, router)
        before = owned_counters(record['nft_before_wan_payload'])
        after = owned_counters(record['nft_after_wan_payload'])
        record['ingress_counters'] = {'before': before, 'after': after}
        if (set(before) != {'owned_wan_prerouting', 'owned_wan_forward'} or set(after) != set(before)
                or any(after[key] <= count for key, count in before.items())):
            raise RuntimeError('PREFERRED_WAN_COUNTERS_DID_NOT_ADVANCE')
        for role in ('b', 'witness'):
            owned_send(processes[role], {'op': 'stop'})
            stopped = owned_read(processes[role], 'stopped', record)
            if not stopped.get('observation_cleared') or processes[role].wait(timeout=3) != 0:
                raise RuntimeError(f'PREFERRED_NODE_DID_NOT_STOP:{role}')
        record['nft_after_all_delete'] = owned_snapshot(f, router)
        if owned_dnat_entries(record['nft_after_all_delete'], a_local_port=preferred):
            raise RuntimeError('PREFERRED_MAPPING_LEAKED')
        if time.monotonic() >= record['deadline']:
            raise RuntimeError('PREFERRED_CASE_DEADLINE_EXCEEDED')
        record.update(status='PASS_PREFERRED_RENEWAL_CONFLICT_COMPONENT', data_verified=True,
                      wire_nonzero_preferred_conflict_proven=True, mesh_protocol_tested=True,
                      existing_lan_session_preserved=True)
    except Exception as error:
        record['status'] = 'FAIL_PREFERRED_RENEWAL_CONFLICT_COMPONENT'
        record['failures'].append(f'ERROR:{error!r}')
        fault = record.get('owned_fault_injection')
        if fault is not None and fault.get('status') != 'APPLIED':
            fault.update(status='FAILED', error=str(error))
    finally:
        record['elapsed_ms'] = int((time.monotonic() - started) * 1000)
        record.pop('deadline', None)
        try:
            record['cleanup'] = f.cleanup(fixture, None)
        finally:
            if gateway_scope is not None:
                os.close(gateway_scope['fd'])
                record['gateway_pin_closed'] = True
        if not record['cleanup']['reaped']:
            record['failures'].append('CLEANUP_NOT_REAPED')
            record['status'] = 'FAIL_PREFERRED_RENEWAL_CONFLICT_COMPONENT'
        print(f'D1_PREFERRED_END status={record.get("status", "INTERRUPTED")}', file=sys.stderr, flush=True)
        if record['cleanup'].get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return record


def owned_witness_main():
    report = {'mode': 'd1-owned-two-node-wan', 'status': 'INCOMPLETE', 'complete_d1': False,
              'generations': [], 'failures': [], 'mapped_verified': False,
              'public_deployment_allowed': False, 'controlled_public_relay_test_allowed': False,
              'missing_required_cases': ['two_node_same_nonzero_wire_suggestion',
                                         'gateway_interface_change_events'],
              'scope': 'private isolated NAT WAN ingress, not public deployment or D4 JOIN'}
    try:
        with LOG.open('a') as log:
            for first_stop in ('a', 'b'):
                def body(_client, _gateway, holder, router, generation, witness):
                    record = owned_stage(fixture_module, holder, router, witness, log, first_stop)
                    generation['stages'] = {'owned_two_node_wan': record}
                    generation['failures'].extend(record['failures'])
                report['generations'].append(run_generation(
                    fixture_module, log, body, owned_witness=True))
            def preferred_body(_client, _gateway, holder, router, generation, witness):
                record = preferred_stage(fixture_module, holder, router, witness, log,
                                         generation['fixture']['holder_deadline'])
                generation['stages'] = {'preferred_conflict': record}
                generation['failures'].extend(record['failures'])
            report['generations'].append(run_generation(
                fixture_module, log, preferred_body, owned_witness=True))
    except (Exception, KeyboardInterrupt) as error:
        report['failures'].append(f'ERROR:{error!r}')
    for generation in report['generations']:
        report['failures'].extend(generation['failures'])
    if len(report['generations']) != 3:
        report['failures'].append('BOTH_STOP_ORDERS_AND_PREFERRED_CASE_REQUIRED')
    report['preferred_conflict_case_passed'] = any(
        generation.get('stages', {}).get('preferred_conflict', {}).get('status')
        == 'PASS_PREFERRED_RENEWAL_CONFLICT_COMPONENT' and not generation['failures']
        for generation in report['generations'])
    report['strict_case_acceptance'] = 'UNVALIDATED_SOURCE_REQUIRES_SEPARATE_EXECUTION_AND_REVIEW'
    report['component_passed'] = not report['failures']
    report['failures'].extend('INCOMPLETE_D1:' + case for case in report['missing_required_cases'])
    report['data_verified'] = report['component_passed']
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1  # Keep strict acceptance pending real execution/review; automatic events remain missing.


def run_generation(f, log, body, *, owned_witness=False):
    """One bounded generation of the owned fixture, so no holder outlives its own deadline."""
    fixture = f.Fixture()
    client_holder = None
    witness = None
    router = None
    generation = {'preflight': {}, 'cleanup': None, 'failures': []}
    try:
        checks, problems = f.preflight()
        generation['preflight'] = checks
        if problems:
            raise RuntimeError('; '.join(problems))
        parent = f.netns_inode('self')
        holder_started = time.monotonic()
        client_holder = f.start_netns(fixture, parent, HOLDER_LIFETIME,
                                     case_budget='d1-port-mapping')
        router = f.start_netns(fixture, parent, HOLDER_LIFETIME,
                              case_budget='d1-port-mapping')
        f.setup(client_holder, router)
        if owned_witness:
            witness = f.start_netns(fixture, parent, HOLDER_LIFETIME,
                                   case_budget='d1-port-mapping')
            if len({parent, client_holder['inode'], router['inode'], witness['inode']}) != 4:
                raise RuntimeError('THREE_DISTINCT_OWNED_NAMESPACES_REQUIRED')
            holders = {'client': client_holder, 'router': router, 'witness': witness}
            for role, argv in owned_setup_commands(witness['pid']):
                command(f, holders[role], argv)
        else:
            legacy_setup(f, client_holder, router)
        command(f, router, ['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        nft = BASE / 'fixture.nft'
        nft.write_text(owned_nft_rules() if owned_witness else NFT_RULES)
        command(f, router, ['nft', '-f', str(nft)])
        client = str(ipaddress.ip_interface(f.CIDR_A).ip)
        gateway = str(ipaddress.ip_interface(f.CIDR_B).ip)
        generation['fixture'] = {'implementation': 'miniupnpd_2_3_11', 'internal': client,
                                 'gateway': gateway, 'wan': OWNED_WAN_ADDR if owned_witness else WAN_ADDR}
        if owned_witness:
            generation['fixture'].update(witness=OWNED_WITNESS_ADDR, lan=OWNED_LAN_SUBNET,
                                         namespace_count=3, public_wan=False,
                                         holder_deadline=holder_started + HOLDER_LIFETIME - 20)
            body(client, gateway, client_holder, router, generation, witness)
        else:
            body(client, gateway, client_holder, router, generation)
    except Exception as error:
        generation['failures'].append(f'ERROR:{error!r}')
    finally:
        cleaned = f.cleanup(fixture, client_holder)
        generation['cleanup'] = cleaned
        if owned_witness:
            cleaned['owned_namespace_holders_reaped'] = all(
                holder is None or (holder['process'].poll() is not None
                                   and f.netns_inode(holder['pid']) != holder['inode'])
                for holder in (client_holder, router, witness))
            if not cleaned['owned_namespace_holders_reaped']:
                generation['failures'].append('OWNED_WAN_NAMESPACE_NOT_REAPED')
        if not cleaned['reaped']:
            generation['failures'].append('CLEANUP_NOT_REAPED')
        if cleaned['parent_links_leaked']:
            generation['failures'].append(f"CLEANUP_LEAKED:{cleaned['parent_links_leaked']}")
        if not f.interfaces_isolated(cleaned['final_netns_interfaces']):
            generation['failures'].append('CLEANUP_PARENT_NOT_ISOLATED')
        if f.netns_interfaces() != ['lo']:
            generation['failures'].append('PARENT_TOUCHED')
        if cleaned.get('interrupted_during_cleanup'):
            raise KeyboardInterrupt
    return generation


def main():
    signal.signal(signal.SIGTERM, interrupt)
    if sys.argv[1:] == ['--self-check']:
        return self_check()
    if sys.argv[1:] == ['--owned-pcp-observer']:
        return owned_pcp_observer()
    if sys.argv[1:] == ['--allow-d1-owned-witness']:
        return owned_witness_main()
    if sys.argv[1:] != ['--allow-d1-long-lease']:
        raise SystemExit('D1_LONG_LEASE_OPT_IN_REQUIRED' if not sys.argv[1:] else 'UNKNOWN_ARGUMENT')
    f = fixture_module
    report = {
        'status': 'FAIL',
        'mode': 'd1-port-mapping-fault-recovery',
        'artifact': str(ARTIFACT),
        'rounds_required': ROUNDS,
        'gateway_min_lifetime_seconds': MIN_LIFETIME_SECONDS,
        'gateway_max_lifetime_seconds': MAX_LEASE_SECONDS,
        'node_lease_bound_seconds': MAX_LEASE_SECONDS,
        'holder_lifetime_seconds': HOLDER_LIFETIME,
        'real_mapping_tested': False,
        'mapped_verified': False,
        'mesh_protocol_tested': False,
        'data_verified': False,
        'public_deployment_allowed': False,
        'controlled_public_relay_test_allowed': False,
        'generations': [],
        'node_socket_mappings': [],
        'probe': None,
        'failures': [],
    }
    missing = ['two_node_same_suggested_external_port', 'gateway_interface_change_events']
    report['missing_required_cases'] = missing
    report['complete_d1'] = False
    report['scope_limits'] = {
        'two_node_same_suggested_external_port':
            'The owned-witness component covers same nonzero localport allocation and ownership, '
            'not identical nonzero wire suggestions. A separate retained-PCP renewal preferred-port '
            'collision case and real packet evidence are still required; no new SDK option is needed.',
        'gateway_interface_change_events':
            'Node poll has no gateway/interface event invalidation path; immutable binding '
            'prevents cross-WAN fallback but does not withdraw an existing observation immediately.',
    }
    failures = report['failures']
    failures.extend(f'INCOMPLETE_D1:{case}' for case in missing)
    rounds = []

    def save_stage(generation, name, record):
        generation['stages'] = {name: record}
        generation['failures'].extend(f'{name}:{reason}' for reason in record['failures'])

    def support_body(case, pcp_pmp, upnp):
        def body(client, gateway, holder, router, generation):
            record = support_stage(f, holder, router, client, gateway, log, case, pcp_pmp, upnp)
            save_stage(generation, 'support', record)
            answers = record['answers']
            if case == 'all':
                report['node_socket_mappings'] = [answers.get(p, {}) for p in PROTOCOLS]
                report['probe'] = record.get('probe')
            if case == 'no-upnp':
                node_answer = answers.get('node', {})
                report['node_socket_mappings'].append(node_answer)
                report['real_mapping_tested'] = node_answer.get('mapping_obtained') is True
                if not distinct_external(node_answer, client):
                    generation['failures'].append('support:node:EXTERNAL_EQUALS_INTERNAL')
                if node_answer.get('actual_protocol') not in ('Pcp', 'NatPmp'):
                    generation['failures'].append('support:node:NO_PCP_PMP_MAPPING')
                if node_answer.get('reachability') != 'unknown':
                    generation['failures'].append('support:node:REACHABILITY_CLAIMED')
                if node_answer.get('mesh_protocol_tested') is not False:
                    generation['failures'].append('support:node:MESH_PROTOCOL_CLAIMED')
                _, error = confirmed_lease(node_answer)
                if error:
                    generation['failures'].append(f'support:node:{error}')
        return body

    def mismatch_body(client, gateway, holder, router, generation):
        try:
            record = mismatch_stage(f, holder, client, gateway)
        except Exception as error:
            record = {'case': 'mismatch', 'failures': [f'ERROR:{error!r}']}
        save_stage(generation, 'mismatch', record)

    def renewal_body(client, gateway, holder, router, generation):
        save_stage(generation, 'renewal', renewal_stage(f, holder, router, client, gateway, log))

    def round_body(number):
        def body(client, gateway, holder, router, generation):
            record = fault_round(f, holder, router, client, gateway, log, number)
            rounds.append(record)
            save_stage(generation, f'round{number}', record)
        return body

    def cgnat_body(client, gateway, holder, router, generation):
        save_stage(generation, 'cgnat', cgnat_stage(f, holder, router, client, gateway, log))

    try:
        with LOG.open('a') as log:
            for case, pcp_pmp, upnp in CASES:
                report['generations'].append(run_generation(f, log, support_body(case, pcp_pmp, upnp)))
            report['generations'].append(run_generation(f, log, mismatch_body))
            report['generations'].append(run_generation(f, log, renewal_body))
            for number in range(1, ROUNDS + 1):
                report['generations'].append(run_generation(f, log, round_body(number)))
            report['generations'].append(run_generation(f, log, cgnat_body))
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = repr(error)
    report['fault_recovery'] = {'results': rounds, **round_summary(rounds, ROUNDS)}
    failures.extend(f'rounds:{reason}' for reason in report['fault_recovery']['failures'])
    for generation in report['generations']:
        failures.extend(generation['failures'])
    if len(report['generations']) != len(CASES) + ROUNDS + 3:
        failures.append(f"GENERATIONS:{len(report['generations'])}")
    if report.get('error'):
        failures.append(f"ERROR:{report['error']}")
    if report['generations']:
        report['preflight'] = report['generations'][0]['preflight']
        report['cleanup'] = report['generations'][-1]['cleanup']
    report['status'] = 'PASS_NODE_SOCKET_MAPPING_COMPONENT' if not failures else 'FAIL'
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report['status'] == 'PASS_NODE_SOCKET_MAPPING_COMPONENT' else 1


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
                with patch(__name__ + '.verify_gateway'), patch(__name__ + '.pinned_snapshot', return_value=mapped):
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
            patch(__name__ + '.os.fstat', return_value=SimpleNamespace(st_ino=10)):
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
    with patch.object(Path, 'read_text', return_value=stat), patch(__name__ + '.os.open', return_value=3), \
            patch(__name__ + '.os.close') as close_check, \
            patch(__name__ + '.verify_gateway', side_effect=RuntimeError('TEST_PIN_FAILURE')):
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
        with patch(__name__ + '.verify_gateway'), \
                patch(__name__ + '.pinned_snapshot', side_effect=[mapped, mapped, after]):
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
        with patch(__name__ + '.verify_gateway'), \
                patch(__name__ + '.pinned_snapshot', side_effect=[mapped, changed]):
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
        spawned = MagicMock(side_effect=cancellation)
        def route_query(_pid, argv, **_kwargs):
            if argv[:4] == ['ip', '-j', 'route', 'show']:
                return SimpleNamespace(returncode=0, stdout=json.dumps([
                    {'dst': OWNED_WAN_SUBNET, 'dev': 'gw_peer0'}]))
            return SimpleNamespace(returncode=2, stdout='')
        scoped = SimpleNamespace(Fixture=lambda: SimpleNamespace(spawn=spawned), ns=route_query,
                                 cleanup=MagicMock(return_value={'reaped': True}))
        with patch(__name__ + '.write_config'), patch(__name__ + '.start_daemon'), \
                patch(__name__ + '.gateway_probe', return_value={'external_ip': OWNED_WAN_ADDR}), \
                patch(__name__ + '.pin_gateway', return_value=scope), \
                patch(__name__ + '.pinned_snapshot', return_value=empty), \
                patch(__name__ + '.os.close') as close_check:
            try:
                result = preferred_stage(scoped, {'pid': 1, 'inode': 9}, router, {'pid': 2}, None,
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
            patch(__name__ + '.os.geteuid', return_value=0), \
            patch(__name__ + '.socket.socket', return_value=fake_capture), \
            patch(__name__ + '.select.select', side_effect=RuntimeError('TEST_CAPTURE_FAILURE')), \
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
                patch(__name__ + '.os.geteuid', return_value=uid), \
                patch(__name__ + '.socket.socket') as unopened:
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
    with patch(__name__ + '.write_config') as unopened:
        result = preferred_stage(fake, None, None, None, None, time.monotonic() + 269)
    if (unopened.called or not result['cleanup']['reaped']
            or not any('PREFERRED_HOLDER_BUDGET_TOO_SMALL' in reason for reason in result['failures'])):
        failures.append('an insufficient holder budget started resources or lost failure cleanup')
    for error in (RuntimeError('TEST_PREFERRED_STAGE_FAILURE'), KeyboardInterrupt()):
        with patch(__name__ + '.write_config', side_effect=error), \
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
    with patch(__name__ + '.CONFIG', SimpleNamespace(write_text=configs.append)):
        write_config(OWNED_CLIENTS[0], True, False, clients=OWNED_CLIENTS)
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
    plan = owned_setup_commands(12345)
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
    process = SimpleNamespace(_owned_buffer=b'{"stage":"mapped"}\n{"stage":"ready"}\n')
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
        def holder(*args, **kwargs):
            step(*args, **kwargs)
            return {'pid': 100 + len(calls), 'inode': 10 + len(calls),
                    'process': SimpleNamespace(poll=lambda: 0)}
        cleaned = []
        def cleanup(*_args):
            cleaned.append(True)
            return {'reaped': True, 'parent_links_leaked': [], 'final_netns_interfaces': ['lo']}
        fake = SimpleNamespace(Fixture=object, preflight=lambda: ({}, []),
            netns_inode=lambda pid: 1 if pid == 'self' else None, start_netns=holder,
            setup=lambda *_: None, cleanup=cleanup, interfaces_isolated=lambda links: links == ['lo'],
            netns_interfaces=lambda: ['lo'], CIDR_A=fixture_module.CIDR_A, CIDR_B=fixture_module.CIDR_B)
        with patch(__name__ + '.command', side_effect=step), patch.object(Path, 'write_text'):
            generation = run_generation(fake, None, lambda *_: step(), owned_witness=True)
        if len(cleaned) != 1 or not generation['cleanup']['reaped'] or not generation['failures']:
            failures.append(f'owned creation/setup failure {fail_at} lost cleanup or failure evidence')
    cleaned.clear()
    calls.clear()
    fail_at = 0
    def cancelled_body(*_args):
        raise KeyboardInterrupt
    with patch(__name__ + '.command', side_effect=step), patch.object(Path, 'write_text'):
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
        with patch(__name__ + '.write_config', side_effect=error), \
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


def self_check():
    failures = owned_self_checks()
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
    with patch(__name__ + '.legacy_setup_commands', return_value=[('witness', legacy_default)]), \
            patch(__name__ + '.command') as unrun:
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

    with patch(__name__ + '.write_config'), patch(__name__ + '.start_daemon'), \
            patch(__name__ + '.gateway_probe', side_effect=RuntimeError('TEST_PROBE_FAILURE')), \
            patch(__name__ + '.one_answer', side_effect=protocol_answer):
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
    with patch(__name__ + '.CONFIG', SimpleNamespace(write_text=configs.append)):
        write_config(internal, True, False)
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

        with patch(__name__ + '.write_config'), \
                patch(__name__ + '.start_daemon', side_effect=lambda *_: events.append('start')), \
                patch(__name__ + '.stop_daemon', side_effect=lambda *_: events.append('stop')), \
                patch(__name__ + '.gateway_probe', return_value={}), \
                patch(__name__ + '.start_staged', return_value=SimpleNamespace(wait=lambda **_: 0)), \
                patch(__name__ + '.read_json', side_effect=staged_reply), \
                patch(__name__ + '.time.sleep', side_effect=lambda delay: events.append(delay)), \
                patch(__name__ + '.time.monotonic', side_effect=[0, 120.5]):
            record = fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        if events.count('start') != expected_starts or not record['cleanup']['reaped']:
            failures.append('a restart ignored the withdrawal gate or lost cleanup')
        if expected_starts == 2:
            if record['failures'] or events != ['start', 'mapped', 'stop', 120.5,
                                               'withdrawn', 'start', 'answer']:
                failures.append(f'the actual-grant restart ordering failed: {record!r}')
        elif not any('MISSING_WITHDRAWAL_STAGE' in reason for reason in record['failures']):
            failures.append('a missing withdrawal stage was not a failed round')
    with patch(__name__ + '.write_config', side_effect=KeyboardInterrupt), \
            patch.object(fake, 'cleanup', wraps=fake.cleanup) as cleanup_check:
        try:
            fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        except KeyboardInterrupt:
            pass
        else:
            failures.append('an interrupted round swallowed cancellation and could start another')
        if cleanup_check.call_count != 1:
            failures.append('an interrupted round did not clean up before cancellation')
    with patch(__name__ + '.write_config', side_effect=RuntimeError('TEST_STAGE_FAILURE')), \
            patch.object(fake, 'cleanup', return_value={
                'reaped': True, 'interrupted_during_cleanup': True}):
        try:
            fault_round(fake, None, None, internal, '10.77.0.2', None, 1)
        except KeyboardInterrupt:
            pass
        else:
            failures.append('a signal deferred during cleanup was swallowed')
    sources = []

    def probe_command(_pid, argv, **_kwargs):
        sources.append(argv[-1])
        return SimpleNamespace(returncode=0, stdout='{}')

    fake.ns = probe_command
    gateway_probe(fake, {'pid': 1}, internal, '10.77.0.2', False)
    if 'M-SEARCH' not in sources[-1] or '5351' in sources[-1]:
        failures.append('the UPnP-only stage still probes disabled NAT-PMP')
    gateway_probe(fake, {'pid': 1}, internal, '10.77.0.2', True)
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


if __name__ == '__main__':
    raise SystemExit(main())
