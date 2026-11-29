#!/usr/bin/env python3
"""Real dual-active Node actors: IPv4 through NAT and IPv6 over owned ULA routes.

Reuses the three-NAT environment calibrator; R's namespace/NAT stays idle and is
not a Mesh relay in this experiment. This is not NAT66, throughput, real clock
stress or the later dual-relay recovery test.
"""
import argparse
import hashlib
import importlib.util
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location('dual_hidden_fixture', HERE / 'mesh-hidden-fixture.py')
HIDDEN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HIDDEN)
MATRIX, BASE = HIDDEN.MATRIX, HIDDEN.FIXTURE
REGISTRATIONS, PEAK = 16, 13
ROLE_ADDRS = {'A': ['10.77.0.2:47777', '[fd77::2]:47777'],
              'B': ['10.78.0.2:47777', '[fd78::2]:47777']}
EXEC = (
    'import os,signal,sys\n'
    'binary,role,child,parent=sys.argv[1:5]\n'
    'signal.alarm(22)\n'
    'env=dict(os.environ)\n'
    'env["BEE_LAB_DUAL_ROLE"]=role\n'
    'env["BEE_LAB_NODE_NETNS_INODE"]=child\n'
    'env["BEE_LAB_PARENT_NETNS_INODE"]=parent\n'
    'os.execve(binary,[binary,"--json","nat_dual"],env)\n'
)


class Fixture(HIDDEN.Fixture):
    def spawn(self, argv, **kwargs):
        if len(self.processes) >= REGISTRATIONS or sum(p.poll() is None for p in self.processes) >= PEAK:
            raise BASE.Failure('DUAL_PROCESS_BUDGET_EXHAUSTED')
        return super().spawn(argv, **kwargs)


def ipv6_commands():
    commands = []
    for role, other, prefix, remote, public in (
            ('A', 'B', 'fd77', 'fd78', 2), ('B', 'A', 'fd78', 'fd77', 3)):
        side = HIDDEN.SIDES[role]
        commands += [
            (role, ['ip', '-6', 'addr', 'add', prefix + '::2/64', 'dev', side['client_if'], 'nodad']),
            (side['nat'], ['ip', '-6', 'addr', 'add', prefix + '::1/64', 'dev', side['lan_if'], 'nodad']),
            (side['nat'], ['ip', '-6', 'addr', 'add', f'fd17::{public}/64', 'dev', side['public_if'], 'nodad']),
            (role, ['ip', '-6', 'route', 'add', remote + '::/64', 'via', prefix + '::1']),
            (side['nat'], ['ip', '-6', 'route', 'add', remote + '::/64', 'via',
                           f'fd17::{3 if other == "B" else 2}']),
        ]
    return commands


def enable_ipv6(holders):
    for role in ('NA', 'NB'):
        code = ('path="/proc/sys/net/ipv6/conf/all/forwarding"\n'
                'with open(path,"w") as f: f.write("1")\n'
                'with open(path) as f: print(f.read().strip())\n')
        if HIDDEN.inside(holders[role], [sys.executable, '-c', code]).stdout.strip() != '1':
            raise BASE.Failure('IPV6_FORWARDING_NOT_CONFIRMED')
    for role, argv in ipv6_commands():
        HIDDEN.inside(holders[role], argv)
    for holder in holders.values():
        if BASE.inspect(holder['pid'])['default_routes']:
            raise BASE.Failure('DUAL_UNEXPECTED_DEFAULT_ROUTE')


def event(actor, expected, timeout=5):
    try:
        value = json.loads(MATRIX.read_marker(actor['process'], actor['role'] + ':' + expected,
                                             timeout, 64 << 10))
    except (BASE.Failure, ValueError) as exc:
        raise HIDDEN.ProtocolFailure(f'DUAL_EVENT_READ:{expected}:{exc}') from exc
    if not isinstance(value, dict) or value.get('scenario_id') != 'nat_dual' \
            or value.get('role') != actor['role']:
        raise HIDDEN.ProtocolFailure('DUAL_EVENT_IDENTITY')
    if value.get('event') == 'result' and expected != 'result':
        actor['result'] = value
        if value.get('status') == 'BLOCKED' and all(value.get(key) is False for key in (
                'public_deployment_allowed', 'controlled_public_relay_test_allowed')):
            raise BASE.Blocked('DUAL_ACTOR_CONTEXT_REFUSED')
        raise HIDDEN.ProtocolFailure('DUAL_ACTOR_EARLY_FAILURE:' + str(value.get('error_code')))
    if value.get('event') != expected:
        raise HIDDEN.ProtocolFailure('DUAL_EVENT_ORDER:' + expected)
    actor[expected] = value
    return value


def phase(actors, name, output=None):
    for actor in actors.values():
        HIDDEN.doc(actor['process'], {'phase': name})
    for actor in actors.values():
        event(actor, output or name, 6)


def validate_actor(role, value):
    errors = []
    if (value.get('status') != 'PASS' or value.get('mode') != 'HOP_AUTH'
            or value.get('scenario_id') != 'nat_dual' or value.get('role') != role):
        errors.append('DUAL_RESULT_NOT_PASS')
    for key in ('controlled_public_relay_test_allowed', 'public_deployment_allowed'):
        if value.get(key) is not False:
            errors.append('DUAL_CLOSED_FLAG_CHANGED')
    for key in ('sent', 'received', 'payload_verified', 'unique_sent_counters'):
        if type(value.get(key)) is not int or value[key] != 24:
            errors.append('DUAL_DATA_COUNT:' + key)
    if value.get('session_count') != 1 or value.get('epoch_stable') is not True \
            or value.get('counter_contiguous') is not True:
        errors.append('DUAL_EPOCH_OR_COUNTER_UNSTABLE')
    for family_key in ('sent_by_family', 'received_by_family'):
        counts = value.get(family_key) or {}
        if any(type(counts.get(f)) is not int or counts[f] < 4 for f in ('ipv4', 'ipv6')) \
                or sum(counts.values()) != 24:
            errors.append('DUAL_FAMILY_NOT_OBSERVED')
    views = value.get('ready_transports')
    if not isinstance(views, list) or len(views) != 2:
        return errors + ['DUAL_READY_VIEWS_MISSING']
    for index, view in enumerate(views):
        if (view.get('socket') != index or view.get('local_addr') != ROLE_ADDRS[role][index]
                or view.get('epoch') != value.get('session_epoch')
                or view.get('hop_epoch') != value.get('hop_epoch')):
            errors.append('DUAL_ACTUAL_VIEW_MISMATCH')
    if views[0].get('label') == views[1].get('label') or views[0].get('path') == views[1].get('path'):
        errors.append('DUAL_PATH_OR_LOCAL_LABEL_ALIAS')
    stats, resources = value.get('stats') or {}, value.get('resources') or {}
    for key in ('sent_data', 'wire_sent_data', 'delivered'):
        if type(stats.get(key)) is not int or stats[key] != 24:
            errors.append('DUAL_ACTUAL_STATS:' + key)
    if resources.get('sessions') != 1 or resources.get('inbox') != 0:
        errors.append('DUAL_SESSION_RESOURCE_MISMATCH')
    if role == 'A':
        quality = value.get('app_echo_rtt_us') or {}
        samples = quality.get('samples')
        if (quality.get('source') != 'local_instant_app_echo' or not isinstance(samples, list)
                or len(samples) != 24 or any(type(s.get('us')) is not int or s['us'] < 0 for s in samples)):
            errors.append('DUAL_REAL_ECHO_QUALITY_MISSING')
        if value.get('manager_select_count') != 16:
            errors.append('DUAL_MANAGER_NOT_EXERCISED')
    return errors


def run():
    fixture = Fixture()
    holders, started, traces, actors = {}, {}, {}, {}
    report = {'scenario_id': 'dual_active', 'status': 'NOT_TESTED', 'classification': None,
              'reason': None, 'mesh_protocol_tested': False, 'cleanup_complete': False,
              'env': None, 'actors': {}, 'source_sha256': HIDDEN.source_hashes(),
              'public_deployment_allowed': False, 'controlled_public_relay_test_allowed': False}
    report['source_sha256'].update({name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                   for name in ('crates/bee-node/examples/network-fixture/dual.rs',
                                                'scripts/harness/mesh-dual-fixture.py')})
    parent_links = None
    try:
        checks, errors = BASE.preflight()
        parent_links = checks.get('interfaces')
        binary = MATRIX.node_binary_check(MATRIX.node_binary_path())
        report['binary'] = binary
        if errors or not binary['ok']:
            raise BASE.Blocked('; '.join(errors + ([] if binary['ok'] else [binary['reason']])))
        parent = BASE.netns_inode('self')
        for role in HIDDEN.HOLDERS:
            started[role] = (time.monotonic(), HIDDEN.HOLDER_LIFE)
            holders[role] = BASE.start_netns(fixture, parent, lifetime=HIDDEN.HOLDER_LIFE)
        report['setup'] = HIDDEN.configure(holders)
        enable_ipv6(holders)
        report['setup']['ipv6'] = 'owned_ULA_routing_not_NAT66'
        env = HIDDEN.start_environment(fixture, holders, 'EIM-EIF-sequential', started, traces)
        report['env'] = HIDDEN.environment_verdict('EIM-EIF-sequential', env)
        if not report['env']['ok']:
            raise BASE.Failure('DUAL_ENV_INVALID')
        if any(limit - (time.monotonic() - since) < 27 for since, limit in started.values()):
            raise BASE.Failure('DUAL_ENV_LIFETIME_INSUFFICIENT')
        fixture.live_limit = PEAK
        for role in ('A', 'B'):
            holder = holders[role]
            process = fixture.spawn(HIDDEN.ns_argv(holder, [sys.executable, '-c', EXEC, binary['path'],
                                    role, holder['inode'], parent]), stdin=subprocess.PIPE)
            actors[role] = {'role': role, 'process': process}
            ready = event(actors[role], 'ready')
            if not MATRIX.pair_hex(ready.get('public_key_hex'), 64):
                raise HIDDEN.ProtocolFailure('DUAL_PUBLIC_KEY_INVALID')
        network = MATRIX.pair_network_id()
        for role, actor in actors.items():
            other = 'B' if role == 'A' else 'A'
            HIDDEN.doc(actor['process'], {'peer_public_key_hex': actors[other]['ready']['public_key_hex'],
                                          'network_id_hex': network})
        for role, actor in actors.items():
            bound = event(actor, 'bound')
            if bound.get('local_addrs') != ROLE_ADDRS[role] \
                    or not MATRIX.pair_isolation_verdict(bound, holders[role]['inode'], parent)['ok']:
                raise HIDDEN.ProtocolFailure('DUAL_BOUND_NOT_ACTUAL')
            observed = event(actor, 'observed')
            observations = observed.get('observations')
            expected = {f'{h}:{p}' for h, p in HIDDEN.destinations(role)}
            if not isinstance(observations, list) or len(observations) != 4 \
                    or {o.get('server') for o in observations} != expected:
                raise HIDDEN.ProtocolFailure('DUAL_STUN_OBSERVATIONS_MISSING')
            if any(o.get('socket') != 0 or o.get('local_addr') != ROLE_ADDRS[role][0]
                   or not o.get('external_addr', '').startswith(HIDDEN.SIDES[role]['public'] + ':')
                   for o in observations):
                raise HIDDEN.ProtocolFailure('DUAL_STUN_NOT_SAME_SOCKET')
        final_snapshot = MATRIX.observer_snapshot(env['observer'],
                                                 expected=[a for r in HIDDEN.ROLES for a in HIDDEN.destinations(r)])
        env['observer'].stdin.close()
        final = MATRIX.read_result(env['observer'], 'observer', 3)
        if final_snapshot['stun'] != final['stun']:
            raise HIDDEN.ProtocolFailure('DUAL_OBSERVER_FINAL_CHANGED')
        for role, actor in actors.items():
            other = 'B' if role == 'A' else 'A'
            hint = actors[other]['observed']['observations'][0]['external_addr']
            HIDDEN.doc(actor['process'], {'peer_external_v4': hint})
        phase(actors, 'neighbor4')
        phase(actors, 'neighbor6')
        for name in ('neighbor4', 'neighbor6'):
            if actors['A'][name].get('hop_epoch') != actors['B'][name].get('hop_epoch'):
                raise HIDDEN.ProtocolFailure('DUAL_HOP_EPOCH_MISMATCH')
        if actors['A']['neighbor4']['hop_epoch'] == actors['A']['neighbor6']['hop_epoch']:
            raise HIDDEN.ProtocolFailure('DUAL_SECOND_TRANSPORT_NOT_VERIFIED')
        phase(actors, 'paths', 'paths_ready')
        phase(actors, 'data', 'result')
        for role, actor in actors.items():
            actor['process'].wait(timeout=2)
            errors = validate_actor(role, actor['result'])
            if actor['process'].returncode != 0 or errors:
                raise HIDDEN.ProtocolFailure('; '.join(errors or ['DUAL_EXIT_FAILURE']))
        a, b = actors['A']['result'], actors['B']['result']
        if a.get('session_epoch') != b.get('session_epoch') or a.get('peer_node_id') != b.get('node_id') \
                or b.get('peer_node_id') != a.get('node_id'):
            raise HIDDEN.ProtocolFailure('DUAL_E2E_IDENTITY_OR_EPOCH_MISMATCH')
        report.update(status='PASS', mesh_protocol_tested=True)
    except BASE.Blocked as exc:
        report.update(status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE', reason=str(exc))
    except KeyboardInterrupt:
        report.update(status='NOT_TESTED', classification='INTERRUPTED', reason='operator interrupted')
    except (BASE.Failure, OSError, ValueError, KeyError, TypeError, RuntimeError,
            subprocess.SubprocessError) as exc:
        report.update(status='FAIL', classification=('MESH_DUAL_FAILED' if (report.get('env') or {}).get('ok')
                                                    else 'INVALID_LAB'), reason=str(exc))
    finally:
        readers = []

        def collect_traces():
            readers.extend(t.stop() for t in traces.values())

        clean = BASE.cleanup(fixture.inner, None, after_reap=collect_traces)
        if clean.get('interrupted_during_cleanup'):
            report['operator_interrupted'] = True
            if report['status'] != 'FAIL':
                report.update(status='NOT_TESTED', classification='INTERRUPTED',
                              reason=((report.get('reason') + '; ') if report.get('reason') else '') + 'operator interrupted during cleanup')
            else:
                report['reason'] = (report.get('reason') or '') + '; operator interrupted during cleanup'
        links = BASE.netns_interfaces()
        complete = bool(clean['reaped'] and clean['error'] is None and all(readers)
                        and (BASE.interfaces_isolated(links) or (not fixture.processes and links == parent_links)))
        report['cleanup'] = {'registered': len(fixture.processes), 'peak_concurrent': fixture.peak,
                             'still_running': sum(p.poll() is None for p in fixture.processes),
                             'complete': complete, 'parent_links': links}
        report['cleanup_complete'] = complete
        report['actors'] = {role: {key: value for key, value in actor.items()
                                   if key not in ('process', 'ready')} for role, actor in actors.items()}
        report['mesh_protocol_tested'] = bool((report.get('env') or {}).get('ok') and any(
            'neighbor4' in actor or (actor.get('result') or {}).get('mesh_protocol_tested') is True
            for actor in actors.values()))
        for process in fixture.processes:
            MATRIX.take_buffer(process)
        if not complete:
            report.update(status='FAIL', classification='CLEANUP_FAILED',
                          reason=(report.get('reason') or '') + '; cleanup incomplete')
    return report


def self_test():
    cmds = ipv6_commands()
    assert len(cmds) == 10 and not any('default' in argv for _, argv in cmds)
    assert all(role in ('A', 'NA', 'B', 'NB') for role, _ in cmds)
    assert REGISTRATIONS == 7 + 3 + 1 + 3 + 2 and PEAK == 7 + 3 + 1 + 2
    assert validate_actor('A', {})
    return {'status': 'PASS', 'mode': 'self-test', 'mesh_protocol_tested': False,
            'controlled_public_relay_test_allowed': False, 'public_deployment_allowed': False}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--self-test', action='store_true')
    modes.add_argument('--smoke', action='store_true')
    args = parser.parse_args(argv)
    report = self_test() if args.self_test else run()
    print(json.dumps(report, indent=2, sort_keys=True))
    return {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2, 'NOT_TESTED': 3}[report['status']]


def interrupted(*_args):
    raise KeyboardInterrupt


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, interrupted)
    sys.exit(main(sys.argv[1:]))
