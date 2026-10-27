#!/usr/bin/env python3
"""Cross-machine native fallback: one real member per host, both on their physical NIC.

The coordinator stays on this workstation and only pushes an already built binary plus a
per-side config to each host over SSH (management plane). Every namespace-local action
happens in `m6-native-member-remote.py` on that host. Mesh traffic never uses Tailscale:
both members bind their own physical address, and the permit pins the device.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from queue import Queue
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEVICE = 'enp61s0f0np0'
# The B leg jumps through A over the campus LAN: the relay link is too slow and too flaky
# to drive a test process, and Mesh traffic never uses it either way.
HOSTS = {'a': {'target': 'root@100.111.170.110', 'jump': None},
         'b': {'target': 'root@219.218.158.31', 'jump': 'root@100.111.170.110'}}
V4 = {'a': '219.218.158.30', 'b': '219.218.158.31'}
V6 = {'a': '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8',
      'b': '2001:da8:7009:6100:7aaa:82ff:fe38:ed96'}
RUN = '/tmp/m6cross-' + os.urandom(4).hex()
PORTS = {'a_udp': 47900, 'b_udp': 47910, 'drop': 47911, 'a_tcp': 47920,
         'b_tcp': 47921, 'business': 8080}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, code):
    if not ok:
        raise SystemExit('FAIL ' + code)


def emit(row):
    print(json.dumps(row, separators=(',', ':')), flush=True)


def sock(ip, port):
    return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'


def manifest():
    files = subprocess.run(['git', 'ls-files', 'Cargo.toml', 'Cargo.lock',
                            'apps/mesh-lab/Cargo.toml', 'apps/mesh-lab/build.rs',
                            'apps/mesh-lab/src', 'apps/mesh-lab/examples',
                            'crates'], cwd=ROOT, capture_output=True, text=True,
                           check=True).stdout.split()
    entries = {n: sha((ROOT / n).read_bytes()) for n in files
               if n.endswith(('.rs', '.toml', '.lock'))}
    require(bool(entries), 'NO_INPUTS')
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def build(source, review, authorization, document):
    env = {k: os.environ[k] for k in ('HOME', 'PATH') if k in os.environ}
    env.update({
        'CARGO_TARGET_DIR': str(ROOT / 'target-m6-identity'),
        'TMPDIR': str(ROOT / 'target-m6-identity/tmp'), 'LANG': 'C', 'LC_ALL': 'C',
        'RUSTC_WRAPPER': '', 'RUSTC_WORKSPACE_WRAPPER': '', 'RUSTFLAGS': '',
        'CARGO_ENCODED_RUSTFLAGS': '',
        'MESH_NATIVE_SOURCE_SHA256': source,
        'MESH_NATIVE_REVIEW_SHA256': review,
        'MESH_NATIVE_AUTHORIZATION_SHA256': authorization,
        'MESH_NATIVE_AUTHORIZATION_JSON': document,
    })
    (ROOT / 'target-m6-identity/tmp').mkdir(parents=True, exist_ok=True)
    done = subprocess.run(['cargo', 'build', '--release', '-p', 'mesh-lab',
                           '--offline', '--locked'], cwd=ROOT, env=env,
                          capture_output=True, text=True)
    require(done.returncode == 0, 'BUILD_FAILED')
    return ROOT / 'target-m6-identity/release/mesh-lab'


def prepare(work, family, mode):
    ip = V4 if family == 4 else V6
    staging = work / 'staging'
    staging.mkdir(parents=True)
    fixture = staging / 'fixture'
    binary = ROOT / 'target-m6-identity/release/mesh-lab'
    require(binary.exists(), 'NEED_A_BINARY_FOR_FIXTURE')
    require(subprocess.run([str(binary), 'fixture', str(fixture), '2'],
                           capture_output=True).returncode == 0, 'FIXTURE_FAILED')
    public = json.loads((fixture / 'public.json').read_text())
    source = manifest()
    review = sha((ROOT / 'docs/adr/m6-native-fallback-acceptance.md').read_bytes())
    now = int(time.time())
    silent = mode in ('t2', 't2probe')
    a_udp_peer = sock(ip['b'], PORTS['drop']) if silent else sock(ip['b'], PORTS['b_udp'])
    # In the probe mode the SDK listens elsewhere so a plain listener can witness the dial.
    b_tcp = PORTS['b_tcp'] + 1 if mode == 't2probe' else PORTS['b_tcp']
    dial_target = PORTS['b_tcp'] if mode == 't2probe' else b_tcp
    subjects = {
        'a': {
            'local_node_id': public['members'][0]['node'],
            'interfaces': [{'name': DEVICE, 'index': 2, 'addresses': [ip['a']]}],
            # The peer's real UDP endpoint stays permitted (so replies and reverse probes
            # work); the silent endpoint is added only as A's probe target.
            'allowed_endpoints': [
                {'host': 'work', 'protocol': 'udp', 'address': a_udp_peer},
                {'host': 'local', 'protocol': 'udp',
                 'address': sock(ip['a'], PORTS['a_udp'])},
                {'host': 'local', 'protocol': 'tcp',
                 'address': sock(ip['a'], PORTS['a_tcp'])},
                {'host': 'work', 'protocol': 'tcp',
                 'address': sock(ip['b'], PORTS['b_tcp'])},
            ] + ([{'host': 'work', 'protocol': 'tcp',
                   'address': sock(ip['b'], b_tcp)}]
                 if b_tcp != PORTS['b_tcp'] else []),
            'listeners': [{'protocol': 'udp', 'address': sock(ip['a'], PORTS['a_udp']),
                           'sources': [{'network': ip['b'], 'prefix': 128 if family == 6 else 32}]}],
        },
        'b': {
            'local_node_id': public['members'][1]['node'],
            'interfaces': [{'name': DEVICE, 'index': 2, 'addresses': [ip['b']]}],
            'allowed_endpoints': [
                {'host': 'local', 'protocol': 'udp', 'address': sock(ip['a'], PORTS['a_udp'])},
                {'host': 'work', 'protocol': 'udp', 'address': sock(ip['b'], PORTS['b_udp'])},
                {'host': 'work', 'protocol': 'tcp', 'address': sock(ip['b'], PORTS['b_tcp'])},
                {'host': 'local', 'protocol': 'tcp', 'address': sock(ip['a'], PORTS['a_tcp'])},
            ] + ([{'host': 'work', 'protocol': 'tcp',
                   'address': sock(ip['b'], b_tcp)}]
                 if b_tcp != PORTS['b_tcp'] else []),
            'listeners': [
                {'protocol': 'udp', 'address': sock(ip['b'], PORTS['b_udp']),
                 'sources': [{'network': ip['a'], 'prefix': 128 if family == 6 else 32}]},
                {'protocol': 'tcp', 'address': sock(ip['b'], b_tcp),
                 'sources': [{'network': ip['a'], 'prefix': 128 if family == 6 else 32}]},
            ],
        },
    }
    for side, sub in subjects.items():
        sub.update({'max_connections': 8, 'max_bytes_per_second': 1048576,
                    'control_objects_per_second': 32, 'cleanup_id': os.urandom(16).hex()})
    document = {
        'version': 1, 'purpose': 'real_network_test_authorization',
        'source_manifest_sha256': source, 'network_id': public['network'],
        'created_at': now, 'expires_at': now + 600,
        'hosts': [
            {'name': 'local', 'network_group': 'local',
             'public_key': public['members'][0]['public']},
            {'name': 'work', 'network_group': 'work',
             'public_key': public['members'][1]['public']},
        ],
        'subjects': [subjects['a'], subjects['b']],
    }
    encoded = json.dumps(document, sort_keys=True, separators=(',', ':'))
    authorization = sha(encoded.encode())
    binary = build(source, review, authorization, encoded)
    stanzas = {}
    for side in ('a', 'b'):
        other = 'b' if side == 'a' else 'a'
        permit = dict(subjects[side])
        permit.update({'version': 1, 'purpose': 'real_network_test',
                       'network_id': public['network'],
                       'source_manifest_sha256': source, 'review_sha256': review,
                       'operator_authorization_sha256': authorization,
                       'created_at': now, 'expires_at': now + 600,
                       'hosts': document['hosts']})
        permit_path = staging / f'{side}-permit.json'
        permit_path.write_text(json.dumps(permit))
        os.chmod(permit_path, 0o600)
        tcp = ({'listen': [], 'dial': [{'peer': public['members'][1]['node'],
                                        'source': sock(ip['a'], PORTS['a_tcp']),
                                        'endpoint': sock(ip['b'], dial_target)}]}
               if side == 'a' else {'listen': [sock(ip['b'], b_tcp)], 'dial': []})
        stanzas[side] = {
            'binary': RUN + '/mesh-lab',
            'permit': f'{RUN}/{side}-permit.json',
            'sdk': {
                'identity_file': f'{RUN}/{side}.id',
                'ticket_file': f'{RUN}/{side}.ticket',
                'roots': public['roots'], 'state_dir': f'{RUN}/state-{side}',
                'bind': [sock(ip[side], PORTS[f'{side}_udp'])],
                'scope': 'native', 'initialize': True, 'duration_seconds': 110,
                'exposure_enabled': False,
                'bootstraps': [{
                    'ticket_file': f'{RUN}/{other}.ticket',
                    'endpoints': [a_udp_peer if side == 'a'
                                  else sock(ip['a'], PORTS['a_udp'])],
                }],
                'tcp': tcp,
            },
            'identity': (fixture / f'node{0 if side == "a" else 1}.id').read_bytes(),
            'ticket': (fixture / f'node{0 if side == "a" else 1}.ticket').read_bytes(),
            'permit_bytes': permit_path.read_bytes(),
        }
    return {'binary': binary, 'sha': sha(binary.read_bytes()), 'source': source,
            'authorization': authorization, 'stanzas': stanzas, 'public': public,
            'ip': ip, 'review': review}


def ssh_argv(host, extra=()):
    argv = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
    if host.get('jump'):
        argv += ['-J', host['jump'], '-o', 'StrictHostKeyChecking=accept-new']
    # Options first, then the destination, then the remote command.
    argv += [host['target']] + list(extra)
    return argv


def push(host, side, plan, runner):
    """Copy the exact bytes this host will execute and the files its permit names."""
    stage = Path('/tmp') / ('m6cross-stage-' + side)
    stage.mkdir(exist_ok=True)
    (stage / 'mesh-lab').write_bytes(Path(plan['binary']).read_bytes())
    (stage / 'runner.py').write_bytes(Path(runner).read_bytes())
    stanza = plan['stanzas'][side]
    (stage / f'{side}.id').write_bytes(stanza['identity'])
    (stage / f'{side}.ticket').write_bytes(stanza['ticket'])
    # The bootstrap names the peer's ticket, so both tickets must exist on both hosts.
    peer = 'b' if side == 'a' else 'a'
    (stage / f'{peer}.ticket').write_bytes(plan['stanzas'][peer]['ticket'])
    (stage / f'{side}-permit.json').write_bytes(stanza['permit_bytes'])
    (stage / f'{side}-config.json').write_text(json.dumps({
        'binary': RUN + '/mesh-lab', 'permit': f'{RUN}/{side}-permit.json',
        'sdk': stanza['sdk']}))
    first = subprocess.run(ssh_argv(host, [f'rm -rf {RUN}; mkdir -p {RUN}; chmod 700 {RUN}']),
                           capture_output=True, text=True, timeout=90)
    require(first.returncode == 0, 'REMOTE_MKDIR:' + first.stderr[-200:])
    # Without this the archives carry the local uid and the remote owner cannot read them.
    # archlinux31 is reached through a relay, so compress and allow a generous window.
    tar = subprocess.run(['tar', '--owner=0', '--group=0', '-C', str(stage),
                          '-czf', '-', '.'], check=True, capture_output=True)
    second = subprocess.run(ssh_argv(host, [
                    "sh -c 'tar -C " f"{RUN} -xzf - ; chmod 755 {RUN}/mesh-lab ; "
                    f"chmod 600 {RUN}/*.id {RUN}/*.ticket {RUN}/*-permit.json ; "
                    f"chmod 600 {RUN}/*-config.json ; "
                    f"mkdir -p {RUN}/state-a {RUN}/state-b'"]),
                          input=tar.stdout, capture_output=True, timeout=420)
    require(second.returncode == 0,
            'REMOTE_COPY:' + (second.stderr or b'').decode('utf-8', 'replace')[-200:])


def start(host, side):
    process = subprocess.Popen(
        ssh_argv(host, [f'unshare --user --map-root-user python3 {RUN}/runner.py '
                        f'{RUN}/{side}-config.json']),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1)
    seen = {}
    lines_seen = []
    lines = []

    def pump():
        for line in process.stdout:
            lines.append(line)
            line = line.strip()
            if line.startswith('{'):
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict) and 'event' in row:
                    if row['event'] == 'status':
                        lines_seen.append(row)
                    else:
                        seen.setdefault(row['event'], row)

    threading.Thread(target=pump, daemon=True).start()
    return {'process': process, 'seen': seen, 'statuses': lines_seen,
            'lines': lines}


def control(session, payload):
    session['process'].stdin.write(json.dumps(payload) + '\n')
    session['process'].stdin.flush()


def wait_event(session, name, timeout=40):
    """Every event is kept by name, so waiting for one never consumes another."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if name in session['seen']:
            return session['seen'][name]
        time.sleep(0.2)
    return None


def services(sessions, ready, public):
    """Owner publishes the definition, delegate publishes the instance, owner demands a proxy.

    Without this the runtime never creates an E2E session, and a path cannot become ACTIVE.
    """
    send = lambda side, body: control(sessions[side], {'ctl': 'cmd', 'body': body})
    service = public['service']['id']
    namespace = public['service']['namespace']
    definition = (bytes.fromhex(service) + bytes.fromhex(namespace)
                  + (8080).to_bytes(2, 'big') + bytes([1])
                  + bytes.fromhex(ready['b']['node'])
                  + (8080).to_bytes(2, 'big')).hex()
    send('a', {'op': 'definition', 'body': definition,
               'expires': int(time.time()) + 300})
    require(wait_event(sessions['a'], 'definition', 30) is not None, 'NO_DEFINITION')
    published = sessions['a']['seen']['definition']['id']
    instance = (bytes.fromhex(service) + os.urandom(16) + bytes.fromhex(published)
                + bytes.fromhex(ready['b']['node'])
                + (8080).to_bytes(2, 'big') + (1).to_bytes(2, 'big')).hex()
    # The instance names the definition, so B must have received it over the mesh first.
    time.sleep(6)
    published_instance = None
    for _ in range(4):
        sessions['b']['seen'].pop('command_error', None)
        send('b', {'op': 'instance', 'body': instance})
        published_instance = wait_event(sessions['b'], 'instance', 8)
        if published_instance is not None:
            break
        time.sleep(5)
    if published_instance is None:
        raise SystemExit('FAIL NO_INSTANCE ' + json.dumps(
            sessions['b']['seen'].get('command_error')))
    time.sleep(4)
    send('a', {'op': 'candidates', 'service': service})
    require(wait_event(sessions['a'], 'candidates', 30) is not None, 'NO_CANDIDATES')
    send('a', {'op': 'proxy', 'service': service, 'ipv6': False})
    require(wait_event(sessions['a'], 'proxy', 30) is not None, 'NO_PROXY')
    return service


def wait_links(sessions, timeout=90):
    """Both sides must have an authenticated neighbour before registry messages can flow."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        control(sessions['a'], {'ctl': 'status'})
        control(sessions['b'], {'ctl': 'status'})
        time.sleep(3)
        seen = {side: (sessions[side]['statuses'][-1]
                       if sessions[side]['statuses'] else None)
                for side in ('a', 'b')}
        if all(seen[s] and (seen[s].get('topology') or {}).get('links') for s in ('a', 'b')):
            return seen
    return {}


def wait_paths(sessions, timeout=60):
    """Poll until both members report at least one ACTIVE path."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        control(sessions['a'], {'ctl': 'status'})
        control(sessions['b'], {'ctl': 'status'})
        time.sleep(3)
        rows = {}
        for side in ('a', 'b'):
            history = getattr(sessions[side], 'statuses', [])
            if history:
                rows[side] = history[-1]
        if len(rows) == 2 and all(_active(r) for r in rows.values()):
            return rows
    return {}


def _active(status):
    for row in (status.get('diagnostics') or {}).get('reachable') or []:
        if row.get('active_paths', 0) > 0:
            return True
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('t1', 't2', 't2probe'), required=True)
    parser.add_argument('--family', choices=('4', '6'), required=True)
    parser.add_argument('--work', required=True)
    # The campus pair filters TCP in one direction only, so the dialer must sit on the
    # side whose TCP egress is allowed.
    parser.add_argument('--swap', action='store_true')
    args = parser.parse_args()
    family = int(args.family)
    if args.swap:
        HOSTS['a'], HOSTS['b'] = HOSTS['b'], HOSTS['a']
        V4['a'], V4['b'] = V4['b'], V4['a']
        V6['a'], V6['b'] = V6['b'], V6['a']
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    plan = prepare(work, family, args.mode)
    emit({'event': 'prepared', 'mode': args.mode, 'family': family,
          'binary_sha256': plan['sha'], 'source_manifest_sha256': plan['source'],
          'authorization_sha256': plan['authorization'],
          'a': {'host': HOSTS['a']['target'], 'ip': plan['ip']['a']},
          'b': {'host': HOSTS['b']['target'], 'ip': plan['ip']['b']}})
    runner = ROOT / 'scripts/m6-native-member-remote.py'
    for side in ('a', 'b'):
        push(HOSTS[side], side, plan, runner)
    sessions = {side: start(HOSTS[side], side) for side in ('a', 'b')}
    ready = {}
    keepers = {}
    deadline = time.time() + 60
    try:
        while time.time() < deadline and len(ready) < 2:
            for side, session in sessions.items():
                if 'ready' in session['seen']:
                    ready[side] = session['seen']['ready']
                if 'keeper' in session['seen']:
                    keepers[side] = session['seen']['keeper']
            time.sleep(0.3)
        if len(ready) != 2:
            for side, session in sessions.items():
                emit({'event': 'side_log', 'side': side,
                      'lines': [l.strip() for l in session['lines']][-8:]})
            raise SystemExit('FAIL MEMBER_NOT_READY')
        emit({'event': 'ready', 'members': ready})
        for side in ('a', 'b'):
            other = 'b' if side == 'a' else 'a'
            control(sessions[side], {'ctl': 'tun',
                                     'vip': (plan['public']['service']['vip4']
                                             if side == 'a' else None),
                                     'self4': ready[side]['node_ipv4'],
                                     'self6': ready[side]['node_ipv6'],
                                     'peer4': ready[other]['node_ipv4'],
                                     'peer6': ready[other]['node_ipv6']})
            emit({'event': 'tun', 'side': side, 'reply': wait_event(sessions[side], 'tun')})
        if args.mode == 't2probe':
            control(sessions['b'], {'ctl': 'watch', 'bind': plan['ip']['b'],
                                    'port': PORTS['b_tcp']})
            wait_event(sessions['b'], 'watch_started', 15)
        if args.mode in ('t2', 't2probe'):
            control(sessions['b'], {'ctl': 'drop', 'bind': plan['ip']['b'],
                                    'port': PORTS['drop']})
            emit({'event': 'dropper',
                  'reply': wait_event(sessions['b'], 'dropper_started', 15)})
        if args.mode == 't2probe':
            # No service plane here: the only question is whether A ever dials TCP.
            for _ in range(8):
                time.sleep(5)
                seen = [l.strip() for l in sessions['b']['lines'] if 'WATCH' in l]
                if any('WATCH_ACCEPT' in l for l in seen):
                    break
            accepted = [l for l in sessions['b']['lines'] if 'WATCH_ACCEPT' in l]
            emit({'event': 'probe_result', 'dial_seen': bool(accepted),
                  'watch_lines': [l.strip() for l in accepted][:3],
                  'a_attached': 'tcp_attached' in sessions['a']['seen']})
            raise SystemExit(0)
        links = wait_links(sessions)
        emit({'event': 'links', 'both': len(links) == 2,
              'attached': {s: 'tcp_attached' in sessions[s]['seen']
                           for s in ('a', 'b')},
              'per_side': {s: {'links': len(((v or {}).get('topology') or {}).get('links') or []),
                               'neighbors': ((v or {}).get('diagnostics') or {}).get('neighbors')}
                           for s, v in links.items()}})
        service = services(sessions, ready, plan['public'])
        paths = wait_paths(sessions)
        emit({'event': 'paths', 'active': {k: _active(v) for k, v in paths.items()}})
        control(sessions['b'], {'ctl': 'backend', 'bind': ready['b']['node_ipv4'],
                                'port': PORTS['business']})
        emit({'event': 'backend', 'reply': wait_event(sessions['b'], 'backend_started')})
        payload = bytes(range(256)) * 256
        control(sessions['a'], {'ctl': 'client', 'target': ready['b']['node_ipv4'],
                                'port': PORTS['business'], 'payload': payload.hex()})
        client = wait_event(sessions['a'], 'client', timeout=90)
        time.sleep(2)
        for side in ('a', 'b'):
            control(sessions[side], {'ctl': 'status'})
        time.sleep(3)
        result = {'mode': args.mode, 'family': family, 'payload_bytes': len(payload),
                  'payload_sha256': sha(payload), 'client': client,
                  'attached': [row for side in ('a', 'b') for row in
                               (session['lines'] and [] or [])],
                  'lines': {side: [l.strip() for l in sessions[side]['lines']
                                   if 'tcp_attached' in l or 'BACKEND ' in l][-6:]
                            for side in ('a', 'b')}}
        emit({'event': 'observed', 'summary': result})
        (work / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    finally:
        for side, session in sessions.items():
            emit({'event': 'tail', 'side': side,
                  'lines': [l.strip()[:160] for l in session['lines']][-6:]})
        for session in sessions.values():
            try:
                control(session, {'ctl': 'stop'})
            except (BrokenPipeError, ValueError):
                pass
            session['process'].terminate()


if __name__ == '__main__':
    main()
