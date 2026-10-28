"""Verify real Node UDP socket mappings through an owned miniupnpd fixture."""
from pathlib import Path
import importlib.util
import ipaddress
import json
import os
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BUILD_ROOT = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')).resolve()
BASE = BUILD_ROOT / 'connectivity-audit/router-tooling'
spec = importlib.util.spec_from_file_location('owned_fixture', ROOT / 'mesh-lab/harness/mesh-fixture.py')
fixture_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture_module)


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, interrupt)
    protocols = sys.argv[1:] or ['nat-pmp', 'pcp', 'upnp', 'node']
    if any(value not in {'nat-pmp', 'pcp', 'upnp', 'node'} for value in protocols):
        raise ValueError('UNKNOWN_GATEWAY_TEST_PROTOCOL')
    f = fixture_module
    fixture = f.Fixture()
    client_holder = None
    daemon = None
    report = {
        'status': 'FAIL', 'real_mapping_tested': False,
        'mesh_protocol_tested': False, 'public_deployment_allowed': False,
        'controlled_public_relay_test_allowed': False,
    }
    with (BASE / 'fixture-daemon.log').open('w') as log:
        try:
            checks, problems = f.preflight()
            report['preflight'] = checks
            if problems:
                raise RuntimeError('; '.join(problems))
            parent = f.netns_inode('self')
            client_holder = f.start_netns(fixture, parent, 90)
            router = f.start_netns(fixture, parent, 90)
            f.setup(client_holder, router)

            def command(argv):
                result = f.ns(router['pid'], argv)
                if result is None or result.returncode:
                    raise RuntimeError(f'{argv}: {None if result is None else result.stderr}')

            command(['ip', 'link', 'add', 'gw_wan0', 'type', 'dummy'])
            command(['ip', 'addr', 'add', '198.18.44.1/24', 'dev', 'gw_wan0'])
            command(['ip', 'link', 'set', 'gw_wan0', 'up'])
            command(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
            nft = BASE / 'fixture.nft'
            nft.write_text('''table inet filter {
 chain forward { type filter hook forward priority 0; policy accept; jump miniupnpd; }
 chain miniupnpd {}
 chain prerouting { type nat hook prerouting priority -100; policy accept; jump prerouting_miniupnpd; }
 chain postrouting { type nat hook postrouting priority 100; policy accept; jump postrouting_miniupnpd; }
 chain prerouting_miniupnpd {}
 chain postrouting_miniupnpd {}
}
''')
            command(['nft', '-f', str(nft)])
            client = str(ipaddress.ip_interface(f.CIDR_A).ip)
            gateway = str(ipaddress.ip_interface(f.CIDR_B).ip)
            cfg = BASE / 'fixture.conf'
            cfg.write_text(
                f'ext_ifname=gw_wan0\nlistening_ip={f.IF_B}\next_allow_private_ipv4=yes\n'
                'enable_pcp_pmp=yes\nenable_upnp=yes\nsecure_mode=yes\nhttp_port=0\n'
                'notify_interval=900\nclean_ruleset_interval=0\n'
                'uuid=01020304-0506-0708-090a-0b0c0d0e0f10\n'
                f'allow 1024-65535 {client}/32 1024-65535\n'
                'deny 0-65535 0.0.0.0/0 0-65535\n'
            )
            daemon = fixture.spawn(
                ['nsenter', '-t', str(router['pid']), '-n', str(BASE / 'build/miniupnpd'),
                 '-d', '-f', str(cfg)],
                stdout=log, stderr=subprocess.STDOUT,
            )
            probe = '''import json,socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((CLIENT,0));s.connect((GATEWAY,5351));s.settimeout(.2)
end=time.monotonic()+4
while time.monotonic()<end:
 try:
  s.send(bytes([0,0]));data=s.recv(64)
  assert len(data)==12 and data[:4]==bytes([0,128,0,0]),data.hex()
  print(json.dumps({'external_ip':socket.inet_ntoa(data[8:12]),'response_hex':data.hex()}));break
 except (socket.timeout,ConnectionRefusedError):time.sleep(.05)
else:raise RuntimeError('real miniupnpd did not answer within 4 seconds')
'''.replace('CLIENT', repr(client)).replace('GATEWAY', repr(gateway))
            result = f.ns(client_holder['pid'], [sys.executable, '-c', probe], timeout=6)
            if result is None or result.returncode:
                raise RuntimeError(f'gateway probe failed: {None if result is None else result.stderr}')
            report['probe'] = json.loads(result.stdout)
            report['node_socket_mappings'] = []
            artifact = BUILD_ROOT / 'debug/connectivity-node-gateway-probe'
            for protocol in protocols:
                result = f.ns(client_holder['pid'], [
                    'env', f'BEE_CONNECTIVITY_FIXTURE_NETNS=net:[{client_holder["inode"]}]',
                    str(artifact), protocol, client, gateway, f.IF_A,
                ], timeout=20)
                if result is None or result.returncode:
                    raise RuntimeError(f'{protocol} Node mapping failed: {None if result is None else result.stderr}')
                report['node_socket_mappings'].append(json.loads(result.stdout))
            report['real_mapping_tested'] = True
            assert report['probe']['external_ip'] == '198.18.44.1'
            assert f.netns_interfaces() == ['lo']
            report.update(status='PASS_NODE_SOCKET_MAPPING_COMPONENT', client=client, gateway=gateway,
                          implementation='miniupnpd_2_3_11', parent_untouched=True)
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = repr(error)
        finally:
            if daemon is not None and daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=1)
            report['cleanup'] = f.cleanup(fixture, client_holder)
    print(json.dumps(report, indent=2))
    return 0 if report['status'] == 'PASS_NODE_SOCKET_MAPPING_COMPONENT' and report['cleanup']['reaped'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
