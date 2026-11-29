#!/usr/bin/env python3
"""Fixed-engine runner for the frozen 18-cell NAT hidden-relay matrix.

The engine (`mesh-hidden-fixture.py`, written separately, a fixed sibling) owns
every namespace, child, NAT judgement and both business legs. This file owns
only the ordered 18-cell sweep, the acceptance guards around each engine record
and the matrix verdict. It never spawns a child, opens a socket or inspects a
namespace, so a missing engine is BLOCKED before any cell exists:

    unshare --user --map-root-user --mount --net \
      python3 scripts/harness/mesh-matrix.py --matrix

The 18 profiles and the environment preflight come from the existing
`mesh-nat-fixture.py`; nothing is copied from its mapping/filtering proof.
A/B run the requested profile in the same cell, R is fixed to
`EIM-EIF-sequential` and proves itself per cell, and both legs run with
`exercise_rebind=False` and `require_direct_failure=False`.

`--self-test` is pure: stub engine and stub records only, no subprocess, no
namespace and no network. It never manufactures a real cell PASS.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import signal
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER_PATH = os.path.abspath(__file__)
ENGINE_PATH = os.path.join(HERE, 'mesh-hidden-fixture.py')
NAT_FIXTURE_PATH = os.path.join(HERE, 'mesh-nat-fixture.py')
SOURCE_PATHS = {'mesh-matrix.py': DRIVER_PATH, 'mesh-nat-fixture.py': NAT_FIXTURE_PATH}
# Modules this runner must never import: it owns no child and opens no socket.
FORBIDDEN_MODULES = frozenset(('subprocess', 'socket'))

SCENARIO_ID = 'hidden_relay'
MATRIX_SCENARIO_ID = 'hidden_relay_matrix'
RELAY_PROFILE = 'EIM-EIF-sequential'
PACKETS = 16  # 8 + 8 HopAuth DATA packets per cell, one direction each
REASON_MAX = 512  # one bounded reason line; a trace belongs in the engine, not stdout
WIRE_MAX = 12  # at most this many scalar wire facts per leg
STATUSES = ('PASS', 'FAIL', 'BLOCKED', 'NOT_TESTED')
LEGS = ('direct', 'relayed')
INVALID_RECORD = 'INVALID_RECORD'
CLEANUP_INCOMPLETE = 'CLEANUP_INCOMPLETE'
NOT_RUN = 'NOT_RUN'
HEX = frozenset('0123456789abcdef')
EXIT = {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2, 'NOT_TESTED': 3}
LEG_KEYS = ('attempted', 'status', 'reason', 'elapsed_ms', 'data_sent',
            'data_received', 'payload_verified')
# The only optional per-leg evidence a cell may print; anything else stays in the
# engine, so stdout never carries raw payloads, keys or free-form wire dumps.
LEG_OPTIONAL = ('neighbor_ready', 'bounded_attempt', 'wire', 'relay_forwarded',
                'relay_session_count')
CLEANUP_KEYS = ('registered', 'peak_concurrent', 'still_running', 'complete')
CELL_KEYS = ('profile', 'scenario_id', 'relay_profile', 'status', 'classification',
             'reason', 'connection_kind', 'env', 'direct', 'relayed',
             'mesh_protocol_tested', 'cleanup_complete', 'cleanup', 'source_sha256',
             'binary', 'connection_established_ms', 'witness_verdict')
REPORT_KEYS = ('status', 'mode', 'scenario_id', 'relay_profile', 'profiles_requested',
               'cells', 'counts', 'cleanup_complete', 'mesh_protocol_tested',
               'source_sha256', 'reason')
COUNT_KEYS = ('direct_pass', 'relayed_pass', 'fail', 'blocked', 'not_tested',
              'direct_attempted', 'relayed_attempted')


def load_module(path, name):
    """Load one known sibling file by path; nothing is searched for."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'cannot load {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NAT_FIXTURE = load_module(NAT_FIXTURE_PATH, 'mesh_matrix_nat_fixture')
CELLS = tuple(NAT_FIXTURE.CELLS)
PROFILES = frozenset(CELLS)

# A cell or report may never claim a retired deployment permission as true. The names come from
# the shared single predicate in `mesh-fixture.py`, so this runner, the NAT driver and the relay
# driver all judge the same document type at exactly the same strength.
FLAGS = NAT_FIXTURE.FIXTURE.RETIRED_FLAGS


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def is_zero(value):
    return is_int(value) and value == 0


def non_negative(value):
    return is_int(value) and value >= 0


def ascii_code(value):
    return (isinstance(value, str) and bool(value)
            and value.isascii() and value.isprintable())


def is_sha(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX


def load_engine():
    """The engine path is fixed next to this file; no caller may choose it."""
    if not os.path.isfile(ENGINE_PATH):
        return None, f'the engine {os.path.basename(ENGINE_PATH)} is missing'
    try:
        engine = load_module(ENGINE_PATH, 'mesh_hidden_fixture')
    except (OSError, ImportError, SyntaxError, RuntimeError, ValueError,
            AttributeError, TypeError) as exc:
        return None, f'cannot load the engine: {exc!r}'
    for name in ('run_cell', 'validate_report', 'source_hashes'):
        if not callable(getattr(engine, name, None)):
            return None, f'the engine has no {name}()'
    return engine, None


def local_hashes():
    hashes = {}
    for name, path in SOURCE_PATHS.items():
        try:
            with open(path, 'rb') as handle:
                hashes[name] = hashlib.sha256(handle.read()).hexdigest()
        except OSError:
            hashes[name] = 'unavailable'
    return hashes


def skip_cell(profile, reason):
    """A slot that carries no result: every measured field stays null."""
    cell = {
        'profile': profile, 'scenario_id': SCENARIO_ID, 'relay_profile': RELAY_PROFILE,
        'status': 'NOT_TESTED', 'classification': NOT_RUN, 'reason': reason,
        'connection_kind': None, 'env': None, 'direct': None, 'relayed': None,
        'mesh_protocol_tested': False, 'cleanup_complete': False, 'cleanup': None,
        'source_sha256': {}, 'binary': None, 'connection_established_ms': None,
        'witness_verdict': None,
    }
    return cell


def skipped_cells(reason):
    return [skip_cell(profile, reason) for profile in CELLS]


def fail_cell(profile, classification, reason):
    cell = skip_cell(profile, reason)
    cell.update(status='FAIL', classification=classification)
    return cell


def publish(profile, record):
    """Copy the frozen public fields only; the engine's raw evidence stays dropped."""
    cell = {'profile': profile}
    for key in CELL_KEYS:
        if key == 'profile':
            continue
        value = record.get(key)
        if key in LEGS and isinstance(value, dict):
            value = {name: value[name] for name in LEG_KEYS + LEG_OPTIONAL
                     if name in value}
        elif key == 'binary' and isinstance(value, dict):
            value = {name: value[name] for name in ('path', 'sha256', 'size')
                     if name in value}
        elif key == 'witness_verdict' and isinstance(value, dict):
            value = {name: value[name] for name in ('ok', 'pairs') if name in value}
        cell[key] = value
    # Keep bounded actual facts, not only the producer's summary counts, for independent review.
    proof = ('actors', 'witness', 'namespaces', 'setup', 'direct_wire_trace', 'cold_relay')
    cell['evidence'] = {key: record[key] for key in proof if key in record}
    cell['operator_interrupted'] = record.get('operator_interrupted') is True
    return cell


def cleanup_ok(cell):
    cleanup = cell.get('cleanup')
    return (cell.get('cleanup_complete') is True and isinstance(cleanup, dict)
            and cleanup.get('complete') is True and is_zero(cleanup.get('still_running')))


def started(cell):
    """Did this cell register anything that must have been cleaned up?"""
    if cell.get('mesh_protocol_tested') is True:
        return True
    return any(isinstance(cell.get(kind), dict) and cell[kind].get('attempted') is True
               for kind in LEGS)


def clean(cell):
    """A cell that started nothing owes no cleanup record; every other cell does.

    An absent record after a real attempt, or an incomplete cleanup, means the parent
    may still be dirty, so the sweep stops instead of testing on it.
    """
    if cleanup_ok(cell):
        return True
    return (cell.get('status') == 'NOT_TESTED' and cell.get('cleanup') is None
            and not started(cell))


def counts_for(cells):
    counts = dict.fromkeys(COUNT_KEYS, 0)
    for cell in cells:
        if not isinstance(cell, dict):
            continue
        status = cell.get('status')
        if status == 'PASS':
            kind = cell.get('connection_kind')
            if kind == 'direct':
                counts['direct_pass'] += 1
            elif kind == 'relayed':
                counts['relayed_pass'] += 1
        elif status in ('FAIL', 'BLOCKED', 'NOT_TESTED'):
            counts[status.lower()] += 1
        for kind in LEGS:
            leg = cell.get(kind)
            if isinstance(leg, dict) and leg.get('attempted') is True:
                counts[kind + '_attempted'] += 1
    return counts


def selected_profiles(requested):
    """Canonical order, no duplicates; an unknown profile is a caller bug."""
    if not requested:
        return CELLS
    chosen = set(requested)
    unknown = sorted(chosen - PROFILES)
    if unknown:
        raise ValueError(f'unknown profile(s) {unknown!r}')
    return tuple(profile for profile in CELLS if profile in chosen)


def env_problems(profile, env):
    if not isinstance(env, dict):
        return ['env is not an object']
    problems = []
    if not isinstance(env.get('ok'), bool):
        problems.append('env.ok is not a boolean')
    expected = {'A': profile, 'B': profile, 'R': RELAY_PROFILE}
    profiles = env.get('profiles')
    if not isinstance(profiles, dict):
        return problems + ['env.profiles is not an object']
    for side in sorted(expected):
        if profiles.get(side) != expected[side]:
            problems.append(f'env.profiles.{side} is {profiles.get(side)!r}, '
                            f'expected {expected[side]!r}')
    if sorted(profiles) != sorted(expected):
        problems.append(f'env.profiles has the sides {sorted(profiles)!r}')
    return problems


def leg_problems(name, leg):
    if not isinstance(leg, dict):
        return [f'{name} is not an object']
    problems = [f'{name} misses {key}' for key in LEG_KEYS if key not in leg]
    if not isinstance(leg.get('attempted'), bool):
        problems.append(f'{name}.attempted is not a boolean')
    if leg.get('status') not in STATUSES:
        problems.append(f'{name}.status {leg.get("status")!r} is unknown')
    if leg.get('reason') is not None and not isinstance(leg.get('reason'), str):
        problems.append(f'{name}.reason is neither null nor a string')
    elif isinstance(leg.get('reason'), str) and len(leg['reason']) > REASON_MAX:
        problems.append(f'{name}.reason is longer than {REASON_MAX:d} characters')
    for key in ('elapsed_ms', 'data_sent', 'data_received', 'payload_verified',
                'relay_forwarded', 'relay_session_count'):
        value = leg.get(key)
        if value is not None and not non_negative(value):
            problems.append(f'{name}.{key} is neither null nor a non-negative int')
    for key in ('neighbor_ready', 'bounded_attempt'):
        if leg.get(key) is not None and not isinstance(leg[key], bool):
            problems.append(f'{name}.{key} is neither null nor a boolean')
    # `wire` is a bounded scalar map, never a packet or key dump.
    if 'wire' in leg:
        wire = leg['wire']
        if not isinstance(wire, dict) or len(wire) > WIRE_MAX:
            problems.append(f'{name}.wire is not a map of at most {WIRE_MAX:d} facts')
        elif any(not isinstance(fact, str) or not ascii_code(fact)
                 or not (isinstance(value, bool) or non_negative(value))
                 for fact, value in wire.items()):
            problems.append(f'{name}.wire holds a non-scalar fact')
    return problems


def cleanup_problems(cleanup):
    if not isinstance(cleanup, dict):
        return ['cleanup is not an object']
    problems = [f'cleanup misses {key}' for key in CLEANUP_KEYS if key not in cleanup]
    for key in ('registered', 'peak_concurrent', 'still_running'):
        if not non_negative(cleanup.get(key)):
            problems.append(f'cleanup.{key} is not a non-negative int')
    if not isinstance(cleanup.get('complete'), bool):
        problems.append('cleanup.complete is not a boolean')
    return problems


def hash_problems(hashes):
    if not isinstance(hashes, dict):
        return ['source_sha256 is not an object']
    return [f'source_sha256[{name!r}] is not a SHA-256 hex digest'
            for name, value in hashes.items()
            if not (isinstance(name, str) and is_sha(value))]


def flag_problems(record):
    """Retired deployment flags on the record itself and on its nested `env`, one rule.

    An absent field is fine and a literal `false` is fine; only `true` is a claim the lab never
    made. The nested `env` object is judged by the same predicate instead of a stale
    `is not False` branch that could never fire on a product record.
    """
    problems = list(NAT_FIXTURE.FIXTURE.no_wider_deployment(record))
    env = record.get('env')
    if isinstance(env, dict):
        problems.extend(f'env.{problem}'
                        for problem in NAT_FIXTURE.FIXTURE.no_wider_deployment(env))
    return problems


def cell_problems(profile, record):
    """Schema and identity guards on one engine record, independent of its status."""
    if not isinstance(record, dict):
        return ['the cell record is not an object']
    problems = [f'the record misses {key}' for key in CELL_KEYS if key not in record]
    if record.get('scenario_id') != SCENARIO_ID:
        problems.append(f'scenario_id {record.get("scenario_id")!r} is not {SCENARIO_ID!r}')
    if record.get('profile') != profile:
        problems.append(f'the record claims profile {record.get("profile")!r}, ran {profile!r}')
    if record.get('relay_profile') != RELAY_PROFILE:
        problems.append(f'R is {record.get("relay_profile")!r}, expected {RELAY_PROFILE!r}')
    status = record.get('status')
    if status not in STATUSES:
        problems.append(f'status {status!r} is unknown')
    classification = record.get('classification')
    if classification is not None and not ascii_code(classification):
        problems.append(f'classification {classification!r} is not a plain ASCII code')
    if status == 'PASS' and classification is not None:
        problems.append('a PASS cell carries a classification')
    if record.get('connection_kind') not in (None, 'direct', 'relayed'):
        problems.append(f'connection_kind {record.get("connection_kind")!r} is unknown')
    # A cell the engine refused may carry no environment or legs at all; a cell that
    # started anything must describe them, and a PASS is checked separately below.
    required = status == 'PASS' or started(record) or record.get('env') is not None
    if record.get('env') is not None or required:
        problems.extend(env_problems(profile, record.get('env')))
    for name in LEGS:
        if record.get(name) is not None or required:
            problems.extend(leg_problems(name, record.get(name)))
    for key in ('mesh_protocol_tested', 'cleanup_complete'):
        if not isinstance(record.get(key), bool):
            problems.append(f'{key} is not a boolean')
    # A cell that refused before any child existed has nothing to clean up; every
    # cell that started something must carry the full cleanup record.
    if record.get('cleanup') is not None or started(record):
        problems.extend(cleanup_problems(record.get('cleanup')))
    problems.extend(hash_problems(record.get('source_sha256')))
    binary = record.get('binary')
    if binary is not None and not (isinstance(binary, dict) and (
            is_sha(binary.get('sha256')) or (status != 'PASS' and binary.get('ok') is False))):
        problems.append('binary is not an ELF/SHA record')
    established = record.get('connection_established_ms')
    if established is not None and not non_negative(established):
        problems.append('connection_established_ms is not a non-negative int')
    witness = record.get('witness_verdict')
    if witness is not None and not isinstance(witness, dict):
        problems.append('witness_verdict is neither null nor an object')
    problems.extend(flag_problems(record))
    return problems


def delivered_problems(name, leg):
    leg = leg if isinstance(leg, dict) else {}
    return [f'{name}.{key} is {leg.get(key)!r}, expected {PACKETS}'
            for key in ('data_sent', 'data_received', 'payload_verified')
            if leg.get(key) != PACKETS]


def direct_pass_problems(record):
    leg = record.get('direct') if isinstance(record.get('direct'), dict) else {}
    problems = []
    if leg.get('attempted') is not True:
        problems.append('a direct PASS was never attempted')
    if leg.get('status') != 'PASS':
        problems.append(f'a direct PASS has direct.status {leg.get("status")!r}')
    problems.extend(delivered_problems('direct', leg))
    if not non_negative(leg.get('elapsed_ms')):
        problems.append('a direct PASS has no measured elapsed_ms')
    relayed = record.get('relayed') if isinstance(record.get('relayed'), dict) else {}
    if relayed.get('attempted') is not False:
        problems.append('a direct-selected cell also claimed a relay DATA attempt')
    for key in ('relay_forwarded', 'relay_session_count'):
        value = relayed.get(key)
        if value is not None and not is_zero(value):
            problems.append(f'a direct PASS counted relayed.{key}')
    return problems


def relay_pass_problems(record):
    leg = record.get('relayed') if isinstance(record.get('relayed'), dict) else {}
    direct = record.get('direct') if isinstance(record.get('direct'), dict) else {}
    witness = record.get('witness_verdict')
    witness = witness if isinstance(witness, dict) else {}
    problems = []
    if leg.get('attempted') is not True:
        problems.append('a relayed PASS was never attempted')
    if leg.get('status') != 'PASS':
        problems.append(f'a relayed PASS has relayed.status {leg.get("status")!r}')
    problems.extend(delivered_problems('relayed', leg))
    if not non_negative(leg.get('elapsed_ms')):
        problems.append('a relayed PASS has no measured elapsed_ms')
    if leg.get('relay_forwarded') != PACKETS:
        problems.append(f'relayed.relay_forwarded is {leg.get("relay_forwarded")!r}, '
                        f'expected {PACKETS}')
    if not is_zero(leg.get('relay_session_count')):
        problems.append('relayed.relay_session_count is not 0')
    if witness.get('ok') is not True:
        problems.append('a relayed PASS has no witness verdict')
    if witness.get('pairs') != PACKETS:
        problems.append(f'witness pairs {witness.get("pairs")!r}, expected {PACKETS}')
    if direct.get('attempted') is not True:
        problems.append('a relayed PASS never attempted the direct path')
    if direct.get('status') != 'FAIL':
        problems.append(f'a relayed PASS records direct.status {direct.get("status")!r}, '
                        'expected FAIL')
    if not non_negative(direct.get('elapsed_ms')):
        problems.append('the direct attempt recorded no bounded elapsed time')
    payload = direct.get('payload_verified')
    if payload is not None and not is_zero(payload):
        problems.append('direct counted payloads only the relay delivered')
    return problems


def pass_problems(record):
    problems = []
    env = record.get('env') if isinstance(record.get('env'), dict) else {}
    if env.get('ok') is not True:
        problems.append('a PASS cell has env.ok false')
    if record.get('mesh_protocol_tested') is not True:
        problems.append('a PASS cell did not really attempt the mesh protocol')
    if record.get('cleanup_complete') is not True:
        problems.append('a PASS cell is not cleanup complete')
    cleanup = record.get('cleanup') if isinstance(record.get('cleanup'), dict) else {}
    if cleanup.get('complete') is not True or not is_zero(cleanup.get('still_running')):
        problems.append('a PASS cell still has a registered child')
    if hash_problems(record.get('source_sha256')):
        problems.append('a PASS cell has invalid source digests')
    if not record.get('source_sha256'):
        problems.append('a PASS cell recorded no source hashes')
    if not isinstance(record.get('binary'), dict):
        problems.append('a PASS cell recorded no measured binary')
    if not non_negative(record.get('connection_established_ms')):
        problems.append('a PASS cell never measured its connection establishment')
    kind = record.get('connection_kind')
    if kind == 'direct':
        problems.extend(direct_pass_problems(record))
    elif kind == 'relayed':
        problems.extend(relay_pass_problems(record))
    else:
        problems.append('a PASS cell selected no connection kind')
    return problems


def deep_problems(engine, record):
    try:
        deep = engine.validate_report(record)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, AssertionError, MemoryError) as exc:
        return [f'engine.validate_report raised {exc!r}']
    if not isinstance(deep, list) or not all(isinstance(item, str) for item in deep):
        return ['engine.validate_report did not return a list of strings']
    return [f'engine validator: {item}' for item in deep]


def execute(engine, profile):
    try:
        record = engine.run_cell(profile, exercise_rebind=False,
                                 require_direct_failure=False)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, AssertionError, MemoryError) as exc:
        return None, [f'engine.run_cell raised {exc!r}']
    if not isinstance(record, dict):
        return None, [f'engine.run_cell returned {type(record).__name__}, not an object']
    problems = cell_problems(profile, record)
    problems.extend(deep_problems(engine, record))
    if record.get('status') == 'PASS':
        problems.extend(pass_problems(record))
    return record, problems


def settle(profile, record, problems):
    """Turn one engine record into a published cell and say whether the sweep may go on."""
    if record is None:
        # The engine raised or returned garbage: whether it cleaned up is unknown.
        return fail_cell(profile, INVALID_RECORD, '; '.join(problems)), False
    cell = publish(profile, record)
    interrupted = record.get('classification') == 'INTERRUPTED' or record.get('operator_interrupted') is True
    if problems:
        cell.update(status='FAIL', classification=INVALID_RECORD,
                    reason=('operator interrupted; ' if interrupted else '') + '; '.join(problems),
                    operator_interrupted=interrupted)
        return cell, clean(cell) and not interrupted
    if not clean(cell):
        cell.update(status='FAIL', classification=CLEANUP_INCOMPLETE,
                    reason='cleanup did not complete; no later cell may run')
        return cell, False
    return cell, cell.get('classification') != 'INTERRUPTED' and cell.get('operator_interrupted') is not True


def base_report(mode):
    cells = skipped_cells('not run: the matrix did not start')
    return {
        'status': 'FAIL',
        'mode': mode,
        'scenario_id': MATRIX_SCENARIO_ID,
        'relay_profile': RELAY_PROFILE,
        'profiles_requested': [],
        'cells': cells,
        'counts': counts_for(cells),
        'cleanup_complete': False,
        'mesh_protocol_tested': False,
        'source_sha256': local_hashes(),
        'reason': 'not run',
    }


def halt(report, status, reason):
    """Stop before any cell: the 18 slots stay visible but carry no result."""
    report['status'] = status
    report['reason'] = reason
    report['cells'] = skipped_cells(f'not run: {reason}')
    report['counts'] = counts_for(report['cells'])
    report['cleanup_complete'] = True
    return report


def preflight_problems(preflight):
    if preflight is None:
        return []
    try:
        checks, problems = preflight()
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, AssertionError, MemoryError) as exc:
        return [f'the fixture preflight raised {exc!r}']
    if not isinstance(checks, dict):
        return ['the fixture preflight returned no check map']
    return [str(problem) for problem in (problems or [])]


def run_matrix(engine, selected, engine_problem=None, preflight=None):
    report = base_report('matrix')
    report['profiles_requested'] = list(selected)
    if engine is None:
        return halt(report, 'BLOCKED', engine_problem or 'the engine is unavailable')
    problems = preflight_problems(preflight)
    if problems:
        return halt(report, 'BLOCKED', '; '.join(problems))
    try:
        hashes = engine.source_hashes()
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, AssertionError, MemoryError) as exc:
        return halt(report, 'FAIL', f'the engine could not hash its sources: {exc!r}')
    if not isinstance(hashes, dict) or not hashes or not all(
            isinstance(name, str) and isinstance(value, str)
            for name, value in hashes.items()):
        return halt(report, 'FAIL', 'the engine did not return a source hash map')
    if hash_problems(hashes) or any(name in hashes and hashes[name] != value
                                   for name, value in report['source_sha256'].items()):
        return halt(report, 'FAIL', 'engine source hashes conflict with local measurements')
    report['source_sha256'].update(hashes)
    results = []
    stop = None
    for profile in CELLS:
        if stop is not None:
            results.append(skip_cell(profile, f'not run: {stop}'))
            continue
        if profile not in selected:
            results.append(skip_cell(profile, 'not requested in this run'))
            continue
        record, cell_faults = execute(engine, profile)
        cell, may_continue = settle(profile, record, cell_faults)
        results.append(cell)
        if not may_continue:
            stop = ('operator interrupted the matrix' if cell.get('classification') == 'INTERRUPTED' or cell.get('operator_interrupted') is True
                    else 'an earlier cell did not clean up')
    report['cells'] = results
    status, reason = NAT_FIXTURE.aggregate(results)
    report['status'] = status
    report['reason'] = reason
    executed = [cell for cell in results if cell.get('cleanup') is not None or started(cell)]
    report['cleanup_complete'] = bool(executed) and all(clean(cell) for cell in executed)
    report['counts'] = counts_for(results)
    report['mesh_protocol_tested'] = any(cell.get('mesh_protocol_tested') is True for cell in results)
    return report


def report_problems(report):
    problems = [f'the report misses {key}' for key in REPORT_KEYS if key not in report]
    if report.get('status') not in EXIT:
        problems.append('the report status is unknown')
    if report.get('scenario_id') != MATRIX_SCENARIO_ID:
        problems.append('the report has the wrong scenario_id')
    if report.get('relay_profile') != RELAY_PROFILE:
        problems.append('the report has the wrong R profile')
    if report.get('mode') not in ('matrix', 'self-test'):
        problems.append('the report mode is unknown')
    problems.extend(NAT_FIXTURE.FIXTURE.no_wider_deployment(report))
    for key in ('cleanup_complete', 'mesh_protocol_tested'):
        if not isinstance(report.get(key), bool):
            problems.append(f'{key} is not a boolean')
    hashes = report.get('source_sha256')
    if not isinstance(hashes, dict) or not all(
            isinstance(name, str) and isinstance(value, str)
            for name, value in hashes.items()):
        problems.append('source_sha256 is not a string map')
    requested = report.get('profiles_requested')
    if not isinstance(requested, list) or any(
            profile not in PROFILES for profile in requested):
        problems.append('profiles_requested is not a list of known profiles')
    cells = report.get('cells')
    if not isinstance(cells, list) or len(cells) != len(CELLS):
        return problems + ['cells must be the 18 profiles']
    unclean = []
    for profile, cell in zip(CELLS, cells):
        if not isinstance(cell, dict) or cell.get('profile') != profile:
            problems.append(f'cells are not the 18 ordered unique profiles at {profile!r}')
            continue
        status = cell.get('status')
        if status not in STATUSES:
            problems.append(f'cell {profile!r} has an unknown status')
            continue
        classification = cell.get('classification')
        if classification is not None and not ascii_code(classification):
            problems.append(f'cell {profile!r} has a non-ASCII classification')
        problems.extend(f'cell {profile!r} claims {problem}'
                        for problem in NAT_FIXTURE.FIXTURE.no_wider_deployment(cell))
        if status == 'PASS':
            if classification is not None:
                problems.append(f'cell {profile!r} passed with a classification')
            if cell.get('connection_kind') not in LEGS:
                problems.append(f'cell {profile!r} passed without a connection kind')
            if cell.get('mesh_protocol_tested') is not True:
                problems.append(f'cell {profile!r} passed without a protocol attempt')
            if cell.get('cleanup_complete') is not True:
                problems.append(f'cell {profile!r} passed without cleanup')
        elif status == 'NOT_TESTED' and classification == NOT_RUN and (
                cell.get('mesh_protocol_tested') is not False
                or any(cell.get(key) is not None for key in ('direct', 'relayed', 'cleanup'))):
            problems.append(f'cell {profile!r} claims a test it never ran')
        if status != 'NOT_TESTED' and not clean(cell):
            unclean.append(profile)
    if isinstance(requested, list):
        if len(set(requested)) != len(requested):
            problems.append('profiles_requested repeats a profile')
        ran = [cell.get('profile') for cell in cells
               if isinstance(cell, dict) and (cell.get('status') != 'NOT_TESTED' or started(cell))]
        if [profile for profile in ran if profile not in requested]:
            problems.append('a cell ran that was never requested')
    if unclean and report.get('cleanup_complete') is True:
        problems.append('cleanup_complete is true over the unclean cells '
                        + ', '.join(unclean))
    if report.get('mode') == 'self-test':
        if report.get('status') not in ('PASS', 'FAIL'):
            problems.append('a self-test report is neither PASS nor FAIL')
        if report.get('mesh_protocol_tested') is not False:
            problems.append('a self-test claims a mesh protocol test')
        if any(cell.get('status') != 'NOT_TESTED'
               for cell in cells if isinstance(cell, dict)):
            problems.append('a self-test manufactured a cell result')
    else:
        all_passed = all(cell.get('status') == 'PASS' for cell in cells)
        any_attempted = any(cell.get('mesh_protocol_tested') is True for cell in cells)
        if report.get('mesh_protocol_tested') is not any_attempted:
            problems.append('mesh_protocol_tested disagrees with the cells')
        if report.get('status') == 'PASS' and not all_passed:
            problems.append('the matrix claims PASS without 18 passing cells')
    problems.extend(hash_problems(report.get('source_sha256')))
    counts = report.get('counts')
    if not isinstance(counts, dict):
        problems.append('counts is not an object')
    else:
        for key in COUNT_KEYS:
            if not is_int(counts.get(key)):
                problems.append(f'counts.{key} is not an int')
        if counts != counts_for(cells):
            problems.append('counts disagree with the cells')
    return problems


class StubEngine:
    """Self-test engine: returns prepared records and never runs anything."""

    def __init__(self, records, deep=None, hashes=None):
        self.records = dict(records)
        self.deep = deep
        self.hashes = {'mesh-hidden-fixture.py': 'c' * 64} if hashes is None else hashes
        self.calls = []

    def run_cell(self, profile, *, exercise_rebind=False,
                 require_direct_failure=False):
        self.calls.append((profile, exercise_rebind, require_direct_failure))
        record = self.records[profile]
        if isinstance(record, Exception):
            raise record
        return record

    def validate_report(self, record):
        if isinstance(self.deep, Exception):
            raise self.deep
        return list(self.deep or [])

    def source_hashes(self):
        if isinstance(self.hashes, Exception):
            raise self.hashes
        return dict(self.hashes)


def stub_leg(sent=PACKETS, received=PACKETS, verified=PACKETS, status='PASS',
             elapsed=12):
    return {'attempted': status != 'NOT_TESTED', 'status': status, 'reason': None,
            'elapsed_ms': elapsed if status != 'NOT_TESTED' else None,
            'data_sent': sent if status != 'NOT_TESTED' else None,
            'data_received': received if status != 'NOT_TESTED' else None,
            'payload_verified': verified if status != 'NOT_TESTED' else None}


def direct_record(profile):
    return {
        'scenario_id': SCENARIO_ID, 'profile': profile, 'relay_profile': RELAY_PROFILE,
        'status': 'PASS', 'classification': None, 'reason': None, 'connection_kind': 'direct',
        'env': {'ok': True,
                'profiles': {'A': profile, 'B': profile, 'R': RELAY_PROFILE}},
        'direct': stub_leg(),
        'relayed': stub_leg(status='NOT_TESTED'),
        'mesh_protocol_tested': True,
        'cleanup_complete': True,
        'cleanup': {'registered': 7, 'peak_concurrent': 7, 'still_running': 0,
                    'complete': True},
        'source_sha256': {'mesh-hidden-fixture.py': 'a' * 64},
        'binary': {'path': 'target/debug/examples/network-fixture', 'sha256': 'b' * 64, 'size': 4096},
        'connection_established_ms': 42,
        'witness_verdict': None,
    }


def relayed_record(profile):
    record = direct_record(profile)
    record.update(connection_kind='relayed',
                  direct=stub_leg(sent=PACKETS, received=0, verified=0, status='FAIL',
                                  elapsed=9000),
                  relayed=dict(stub_leg(), relay_forwarded=PACKETS,
                               relay_session_count=0),
                  witness_verdict={'ok': True, 'pairs': PACKETS},
                  connection_established_ms=1234)
    return record


def refused_record(profile):
    """The engine refused before any child existed: nothing ran, nothing to clean."""
    record = direct_record(profile)
    record.update(status='NOT_TESTED', classification='NOT_RUN',
                  connection_kind=None, mesh_protocol_tested=False, env=None,
                  direct=None, relayed=None,
                  cleanup=None, cleanup_complete=False, source_sha256={},
                  binary=None, connection_established_ms=None,
                  witness_verdict=None)
    return record


def expect(failures, condition, what):
    if not condition:
        failures.append(f'self-test: {what}')


def _never(*_args, **_kwargs):
    raise RuntimeError('the legacy fixture matrix must not run here')


def direct_matrix_checks(failures):
    engine = StubEngine({profile: direct_record(profile) for profile in CELLS})
    report = run_matrix(engine, CELLS)
    expect(failures, report['status'] == 'PASS',
           f'a full direct matrix is {report["status"]}')
    expect(failures, report['counts']['direct_pass'] == len(CELLS),
           'direct passes are not counted')
    expect(failures, report['counts']['relayed_pass'] == 0,
           'a direct cell counted a relay')
    expect(failures, report['mesh_protocol_tested'] is True,
           'a full passing matrix did not record the protocol attempt')
    expect(failures, report['cleanup_complete'] is True,
           'a full passing matrix is not clean')
    expect(failures, report_problems(report) == [],
           f'the full direct report is invalid: {report_problems(report)!r}')
    expect(failures, [call[0] for call in engine.calls] == list(CELLS),
           'the cells were not run in the frozen order')
    expect(failures, all(call[1:] == (False, False) for call in engine.calls),
           'the fixed leg arguments were not passed')
    expect(failures, [cell['profile'] for cell in report['cells']] == list(CELLS),
           'the report cells are not the 18 ordered profiles')


def relay_matrix_checks(failures):
    engine = StubEngine({profile: relayed_record(profile) for profile in CELLS})
    report = run_matrix(engine, CELLS)
    counts = report['counts']
    expect(failures, report['status'] == 'PASS',
           f'a full fallback matrix is {report["status"]}')
    expect(failures, counts['relayed_pass'] == len(CELLS),
           'relayed passes are not counted')
    expect(failures, counts['direct_pass'] == 0, 'a fallback cell counted a direct pass')
    expect(failures, counts['direct_attempted'] == len(CELLS),
           'the real direct attempts are not counted separately')
    expect(failures, counts['relayed_attempted'] == len(CELLS),
           'the relayed attempts are not counted')
    expect(failures, report_problems(report) == [],
           f'the full fallback report is invalid: {report_problems(report)!r}')
    expect(failures, all(cell['connection_kind'] == 'relayed' for cell in report['cells']),
           'a fallback cell recorded another connection kind')


def guard_checks(failures):
    profile = CELLS[0]

    def rejected(record, what):
        report = run_matrix(StubEngine({profile: record}), (profile,))
        expect(failures, report['cells'][0]['status'] == 'FAIL',
               f'the runner accepted {what}')
        return report

    record = direct_record(profile)
    record['relayed'] = dict(stub_leg(status='NOT_TESTED'), relay_forwarded=PACKETS)
    rejected(record, 'a direct PASS that counted relay deliveries')

    record = relayed_record(profile)
    record['direct'] = dict(record['direct'], payload_verified=PACKETS)
    rejected(record, 'a failed direct path that counted relayed payloads')

    record = direct_record(profile)
    record['direct'] = stub_leg(verified=8)
    rejected(record, 'a direct PASS with 8 verified payloads')

    record = direct_record(profile)
    record['direct'] = dict(stub_leg(), data_sent=True)
    rejected(record, 'a boolean packet count')

    record = direct_record(profile)
    record['direct'] = stub_leg(elapsed=None)
    rejected(record, 'a direct PASS without a measured elapsed_ms')

    record = direct_record(profile)
    record['connection_established_ms'] = True
    rejected(record, 'a boolean connection_established_ms')

    record = direct_record(profile)
    record['cleanup'] = dict(record['cleanup'], still_running=1, complete=False)
    record['cleanup_complete'] = False
    rejected(record, 'a PASS that left a child running')

    record = direct_record(profile)
    record['mesh_protocol_tested'] = False
    rejected(record, 'a PASS that never attempted the protocol')

    record = direct_record(profile)
    record['env'] = {'ok': True,
                     'profiles': {'A': profile, 'B': profile, 'R': 'EIM-EIF-random'}}
    rejected(record, 'a PASS with the wrong R profile')

    record = direct_record(profile)
    record['env'] = {'ok': True, 'profiles': {'A': profile, 'R': RELAY_PROFILE}}
    rejected(record, 'a PASS with a missing side profile')

    record = direct_record(profile)
    record['profile'] = CELLS[1]
    rejected(record, 'a record that measured another profile')

    record = direct_record(profile)
    del record['witness_verdict']
    rejected(record, 'a record that misses a frozen field')

    record = direct_record(profile)
    record['public_deployment_allowed'] = True
    rejected(record, 'a PASS with a flipped public flag')

    record = direct_record(profile)
    record['connection_kind'] = None
    rejected(record, 'a PASS that selected no connection kind')

    record = direct_record(profile)
    record['env'] = {'ok': False,
                     'profiles': {'A': profile, 'B': profile, 'R': RELAY_PROFILE}}
    rejected(record, 'a PASS over an environment that judged itself bad')

    record = direct_record(profile)
    record['connection_established_ms'] = None
    rejected(record, 'a PASS without a measured connection establishment')

    record = direct_record(profile)
    record['binary'] = None
    rejected(record, 'a PASS without the measured binary')

    record = relayed_record(profile)
    record['direct'] = stub_leg(status='PASS')
    rejected(record, 'a fallback whose direct adjacency was scored PASS')

    record = relayed_record(profile)
    record['direct'] = stub_leg(status='NOT_TESTED')
    rejected(record, 'a fallback that never attempted the direct path')

    record = relayed_record(profile)
    record['direct'] = stub_leg(sent=PACKETS, received=0, verified=0, status='FAIL',
                                elapsed=None)
    rejected(record, 'a fallback whose direct attempt took no measured time')

    record = relayed_record(profile)
    record['direct'] = dict(stub_leg(sent=PACKETS, received=0, verified=PACKETS,
                                     status='FAIL', elapsed=9000))
    rejected(record, 'a fallback that counted relayed payloads as direct')

    record = relayed_record(profile)
    record['witness_verdict'] = {'ok': True, 'pairs': 8}
    rejected(record, 'a fallback with 8 witness pairs')

    record = relayed_record(profile)
    record['witness_verdict'] = None
    rejected(record, 'a fallback without a witness verdict')

    record = relayed_record(profile)
    record['relayed'] = dict(record['relayed'], relay_forwarded=8)
    rejected(record, 'a fallback that forwarded 8 of 16')

    record = relayed_record(profile)
    record['relayed'] = dict(record['relayed'], relay_session_count=1)
    rejected(record, 'a fallback that left a relay session behind')

    report = run_matrix(StubEngine({profile: direct_record(profile)},
                                   deep=['direct payload was never verified']),
                        (profile,))
    expect(failures, report['cells'][0]['status'] == 'FAIL',
           'a producer PASS the engine validator rejected was accepted')

    report = run_matrix(StubEngine({profile: direct_record(profile)},
                                   deep=RuntimeError('validator died')), (profile,))
    expect(failures, report['cells'][0]['status'] == 'FAIL',
           'a raising engine validator was swallowed into a PASS')

    record = direct_record(profile)
    record['classification'] = '失败'
    expect(failures, cell_problems(profile, record) != [],
           'a non-ASCII classification was accepted')

    record = direct_record(profile)
    del record['source_sha256']
    expect(failures, cell_problems(profile, record) != [], 'a record without sources passed')


def engine_gate_checks(failures):
    report = run_matrix(None, CELLS, 'the engine mesh-hidden-fixture.py is missing')
    expect(failures, report['status'] == 'BLOCKED', 'a missing engine is not BLOCKED')
    expect(failures, report['counts']['not_tested'] == len(CELLS),
           'a blocked run counted cells as attempted')
    expect(failures, all(cell['status'] == 'NOT_TESTED' for cell in report['cells']),
           'a blocked run produced a cell result')
    expect(failures, all(cell['direct'] is None and cell['relayed'] is None
                         for cell in report['cells']),
           'a blocked run filled template legs')
    expect(failures, report['mesh_protocol_tested'] is False,
           'a blocked run claims a protocol test')
    expect(failures, report_problems(report) == [],
           f'the blocked report is invalid: {report_problems(report)!r}')
    expect(failures, os.path.dirname(ENGINE_PATH) == HERE,
           'the engine path is not the fixed sibling')
    expect(failures, os.path.basename(ENGINE_PATH) == 'mesh-hidden-fixture.py',
           'the engine path is not the frozen name')
    # Only the top-level import lines count, so the frozen name list above is no hit.
    with open(DRIVER_PATH) as handle:
        imported = {line.split()[1].split('.')[0] for line in handle
                    if line.startswith(('import ', 'from '))}
    expect(failures, not imported & FORBIDDEN_MODULES,
           'the runner can spawn a child or open a socket')

    # A missing engine must never fall back to the old fixture's own matrix sweep.
    legacy = NAT_FIXTURE.run_matrix
    NAT_FIXTURE.run_matrix = _never
    try:
        report = run_matrix(StubEngine({CELLS[0]: direct_record(CELLS[0])}), (CELLS[0],))
    finally:
        NAT_FIXTURE.run_matrix = legacy
    expect(failures, report['cells'][0]['status'] == 'PASS',
           'a stub matrix ran the legacy fixture matrix')


def partial_checks(failures):
    profile = CELLS[3]
    report = run_matrix(StubEngine({profile: direct_record(profile)}), (profile,))
    expect(failures, report['status'] == 'NOT_TESTED',
           f'a partial run is {report["status"]} instead of NOT_TESTED')
    expect(failures, report['counts']['direct_pass'] == 1,
           'the one cell is not counted')
    expect(failures, report['counts']['not_tested'] == len(CELLS) - 1,
           'the unselected cells are not NOT_TESTED')
    expect(failures, report['mesh_protocol_tested'] is True,
           'a partial run lost the actual protocol attempt')
    expect(failures, report_problems(report) == [],
           f'the partial report is invalid: {report_problems(report)!r}')
    expect(failures, all(cell['direct'] is None for cell in report['cells']
                         if cell['profile'] != profile),
           'an unselected cell carries a result')
    expect(failures, selected_profiles((CELLS[2], CELLS[2], CELLS[0]))
           == (CELLS[0], CELLS[2]), 'the selection is not canonical and unique')
    try:
        selected_profiles(('EIM-EIF',))
    except ValueError:
        pass
    else:
        failures.append('self-test: the selection accepted an unknown profile')
    failed = dict(direct_record(CELLS[0]), status='FAIL',
                  classification='NAUTH_TIMEOUT', connection_kind=None,
                  direct=stub_leg(verified=0, received=0, status='FAIL'))
    report = run_matrix(StubEngine({CELLS[0]: failed}), (CELLS[0],))
    expect(failures, report['status'] == 'FAIL', 'a selected FAIL does not win')
    expect(failures, report['mesh_protocol_tested'] is True,
           'a failing selected cell lost its actual protocol attempt')


def stop_checks(failures):
    record = direct_record(CELLS[0])
    record['cleanup'] = dict(record['cleanup'], still_running=1, complete=False)
    record['cleanup_complete'] = False
    engine = StubEngine({CELLS[0]: record})
    report = run_matrix(engine, CELLS)
    expect(failures, report['cells'][0]['status'] == 'FAIL',
           'an unclean cell is not FAIL')
    expect(failures, engine.calls == [(CELLS[0], False, False)],
           'a later cell ran after an unclean cell')
    expect(failures, all(cell['status'] == 'NOT_TESTED' for cell in report['cells'][1:]),
           'the cells after an unclean one are not NOT_TESTED')
    expect(failures, report['status'] == 'FAIL', 'an unclean matrix is not FAIL')
    expect(failures, report['cleanup_complete'] is False,
           'an unclean matrix claims to be clean')

    blocked = direct_record(CELLS[0])
    blocked.update(status='BLOCKED', classification='INSUFFICIENT_PRIVILEGE',
                   connection_kind=None, mesh_protocol_tested=False,
                   direct=stub_leg(status='NOT_TESTED'),
                   relayed=stub_leg(status='NOT_TESTED'))
    blocked['cleanup'] = {'registered': 2, 'peak_concurrent': 2, 'still_running': 1,
                          'complete': False}
    blocked['cleanup_complete'] = False
    report = run_matrix(StubEngine({CELLS[0]: blocked}), CELLS)
    expect(failures, report['cells'][0]['classification'] == CLEANUP_INCOMPLETE,
           'a blocked cell that leaked a child was not filed as a cleanup failure')

    engine = StubEngine({CELLS[0]: RuntimeError('the engine died mid cell')})
    report = run_matrix(engine, CELLS)
    expect(failures, report['cells'][0]['status'] == 'FAIL',
           'an engine exception is not a FAIL')
    expect(failures, engine.calls == [(CELLS[0], False, False)],
           'a cell ran after an engine exception of unknown cleanup state')
    expect(failures, report['cells'][0]['classification'] == INVALID_RECORD,
           'a raising cell was not filed as an invalid record')

    # A cell the engine refused before any child existed is not a cleanup failure,
    # so the sweep may continue; the matrix still ends up NOT_TESTED.
    engine = StubEngine({CELLS[0]: refused_record(CELLS[0]),
                         CELLS[1]: direct_record(CELLS[1])})
    report = run_matrix(engine, (CELLS[0], CELLS[1]))
    expect(failures, [call[0] for call in engine.calls] == [CELLS[0], CELLS[1]],
           'a refused cell stopped the sweep')
    expect(failures, report['cells'][0]['status'] == 'NOT_TESTED',
           'a refused cell was upgraded or downgraded')
    expect(failures, report['cells'][0]['direct'] is None,
           'a refused cell filled a template leg status')
    expect(failures, report['status'] == 'NOT_TESTED',
           'a partially refused run is not NOT_TESTED')
    expect(failures, report_problems(report) == [],
           'the refused report is invalid')


def report_checks(failures):
    report = base_report('self-test')
    report.update(status='PASS', cleanup_complete=True)
    report['cells'] = skipped_cells('not run: pure self-test')
    report['counts'] = counts_for(report['cells'])
    expect(failures, report_problems(report) == [],
           f'the self-test report is invalid: {report_problems(report)!r}')
    for flag in FLAGS:
        expect(failures, report_problems(dict(report, **{flag: True})) != [],
               f'a report with {flag} true was accepted')
    expect(failures, report_problems(dict(report, counts=dict(
        report['counts'], not_tested=17))) != [],
           'a report whose counts disagree was accepted')
    expect(failures, report_problems(dict(report, mesh_protocol_tested=True)) != [],
           'a self-test report that claims the protocol was accepted')
    cells = list(report['cells'])
    cells[0] = direct_record(CELLS[0])
    expect(failures, report_problems(dict(report, cells=cells)) != [],
           'a self-test that manufactured a cell result was accepted')
    cells = list(report['cells'])
    cells[1] = dict(cells[0])
    expect(failures, report_problems(dict(report, cells=cells)) != [],
           'a duplicated cell slot was accepted')
    cells = list(report['cells'])
    cells[0], cells[1] = cells[1], cells[0]
    expect(failures, report_problems(dict(report, cells=cells)) != [],
           'a report with reordered slots was accepted')
    matrix = run_matrix(StubEngine({profile: direct_record(profile)
                                    for profile in CELLS}), CELLS)
    expect(failures, report_problems(dict(matrix, cells=matrix['cells'][1:])) != [],
           'a 17-cell report was accepted')
    partial = run_matrix(StubEngine({CELLS[0]: direct_record(CELLS[0])}), (CELLS[0],))
    expect(failures, report_problems(dict(partial, status='PASS',
                                          mesh_protocol_tested=True)) != [],
           'a partial run promoted itself to a passing matrix')


def input_checks(failures):
    parser = build_parser()
    bad = ([], ['--matrix', '--cell', 'EIM-EIF'],
           ['--matrix', '--cell', 'EIM-EIF-sequential-extra'],
           ['--matrix', '--cell', 'build/src/mesh-lab'],
           ['--matrix', '--self-test'], ['--run'],
           ['--matrix', '--program', 'target/debug/examples/network-fixture'],
           ['--matrix', '--engine', ENGINE_PATH],
           ['--matrix', '--relay', '192.0.2.1'])
    rejected = 0
    for argv in bad:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(argv)
        except SystemExit:
            rejected += 1
    expect(failures, rejected == len(bad),
           f'the CLI accepted {len(bad) - rejected} malformed invocations')
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            check_mode(parser, parser.parse_args(['--self-test', '--cell', CELLS[0]]))
    except SystemExit:
        pass
    else:
        failures.append('self-test: the CLI accepted --cell with --self-test')


def source_hash_checks(failures):
    conflict = StubEngine({}, hashes={'mesh-matrix.py': '0' * 64})
    report = run_matrix(conflict, CELLS)
    expect(failures, report['status'] == 'FAIL' and conflict.calls == [],
           'an engine replaced a locally measured source hash')
    value = direct_record(CELLS[0])
    value['relayed']['attempted'] = True
    expect(failures, direct_pass_problems(value) != [],
           'a direct cell counted an unused relay DATA attempt')


def interruption_checks(failures):
    current = direct_record(CELLS[0])
    current.update(status='NOT_TESTED', classification='INTERRUPTED', connection_kind=None,
                   reason='operator interrupted during real protocol work')
    current['direct'] = stub_leg(status='FAIL', sent=0, received=0, verified=0)
    engine = StubEngine({CELLS[0]: current, CELLS[1]: direct_record(CELLS[1])})
    report = run_matrix(engine, CELLS[:2])
    expect(failures, engine.calls == [(CELLS[0], False, False)],
           'the matrix continued after an operator interruption')
    expect(failures, report['status'] == 'NOT_TESTED' and report['cleanup_complete'] is True,
           'a cleaned interrupted cell lost its NOT_TESTED or cleanup proof')
    expect(failures, report['mesh_protocol_tested'] is True,
           'the interrupted cell lost its actual protocol attempt')
    expect(failures, report_problems(report) == [],
           'the interrupted matrix produced invalid schema')
    malformed = dict(current, direct=dict(current['direct'], elapsed_ms=True))
    engine = StubEngine({CELLS[0]: malformed, CELLS[1]: direct_record(CELLS[1])})
    report = run_matrix(engine, CELLS[:2])
    expect(failures, len(engine.calls) == 1 and report['status'] == 'FAIL',
           'a malformed interrupted cell resumed the matrix')
    expect(failures, report['cells'][0].get('operator_interrupted') is True,
           'an invalid record lost its original interruption')



def self_test():
    failures = []
    for check in (direct_matrix_checks, relay_matrix_checks, guard_checks,
                  engine_gate_checks, partial_checks, stop_checks, report_checks,
                  input_checks, interruption_checks, source_hash_checks):
        try:
            check(failures)
        except (KeyError, TypeError, ValueError, RuntimeError, OSError) as exc:
            failures.append(f'{check.__name__} raised {exc!r}')
    return failures


def build_parser():
    parser = argparse.ArgumentParser(description='frozen 18-cell NAT hidden-relay matrix')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true',
                      help='check the pure guards and the report schema only')
    mode.add_argument('--matrix', action='store_true',
                      help='run the fixed engine over the 18 cells or the selected subset')
    parser.add_argument('--cell', action='append', choices=list(CELLS), default=None,
                        help='run only this cell (repeatable); the rest stay NOT_TESTED')
    return parser


def check_mode(parser, args):
    """--cell is meaningful for --matrix only; reject it before anything runs."""
    if args.self_test and args.cell:
        parser.error('--cell only applies to --matrix')


def main(argv):
    signal.signal(signal.SIGTERM, interrupted)
    parser = build_parser()
    args = parser.parse_args(argv)
    check_mode(parser, args)
    if args.self_test:
        failures = self_test()
        report = base_report('self-test')
        report['status'] = 'FAIL' if failures else 'PASS'
        report['reason'] = '; '.join(failures) if failures else None
        report['cleanup_complete'] = True
        report['cells'] = skipped_cells('not run: pure self-test')
        report['counts'] = counts_for(report['cells'])
    else:
        selected = selected_profiles(args.cell)
        engine, problem = load_engine()
        report = run_matrix(engine, selected, problem,
                            preflight=NAT_FIXTURE.FIXTURE.preflight)
    schema = report_problems(report)
    if schema:
        report['status'] = 'FAIL'
        parts = ('report schema invalid: ' + '; '.join(schema), report.get('reason'))
        report['reason'] = '; '.join(part for part in parts if part)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT[report['status']]


def interrupted(*_args):
    raise KeyboardInterrupt


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
