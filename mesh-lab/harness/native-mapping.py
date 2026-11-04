#!/usr/bin/env python3
"""Launch one independently approved, private Native mapping fixture. Never mint grants."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import select
import subprocess
import sys
import time
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
CASES = {name: f'connectivity::join_tests::native_mapping_tests::owned_native_{name}_mapping_lifecycle'
         for name in ('pmp', 'pcp', 'upnp')}
CASES['dht'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                'owned_native_isolated_dht_lookup')
CASES['dht-empty'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                      'owned_native_isolated_dht_empty')
CASES['chain'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                  'owned_native_chain_announce')
CASES['chain-degraded'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_dht_unreachable')
CASES['chain-expiry'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_mapping_expiry')
CASES['chain-change'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_gateway_change')
CASES['chain-recovery'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                           'owned_native_chain_recovery')
CASES['chain-removed'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_removed')
CASES['chain-expired'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_member_expired')
CASES['chain-replay'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                         'owned_native_chain_replay_rejected')
CASES['chain-foreign'] = ('connectivity::join_tests::native_isolated_dht_tests::'
                          'owned_native_chain_foreign_interface')
ISOLATED = {'dht', 'dht-empty', 'chain', 'chain-degraded', 'chain-expiry', 'chain-change',
            'chain-recovery', 'chain-removed', 'chain-expired', 'chain-replay', 'chain-foreign'}
SUMMARIES = {
    'dht': re.compile(r'^native_isolated_dht record=true .*undeclared_hits=0 .*rebound=true ',
                      re.MULTILINE),
    'dht-empty': re.compile(r'^native_isolated_dht empty=true .*undeclared_hits=0 .*rebound=true ',
                            re.MULTILINE),
    'chain': re.compile(
        r'^native_isolated_chain put=true endpoint_from_observation=true .*noise=true data=true '
        r'.*rebound=true ',
        re.MULTILINE),
    # A socket the permit does not declare must be refused inside the same namespace.
    'chain-foreign': re.compile(
        r'^native_isolated_chain_negative interface=foreign code=[A-Z0-9_]+ denied=true '
        r'rebound=true ',
        re.MULTILINE),
    # A replayed operation must be refused and must not move the committed head.
    'chain-replay': re.compile(
        r'^native_isolated_chain_negative replay=refused code=[A-Z0-9_]+ head_unchanged=true '
        r'rebound=true ',
        re.MULTILINE),
    # An expired membership must withdraw the answer on its own deadline.
    'chain-expired': re.compile(
        r'^native_isolated_chain_negative member=expired observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # Membership removal must withdraw the answer and stop announcing, with nothing faked.
    'chain-removed': re.compile(
        r'^native_isolated_chain_negative member=removed observation_gone=true '
        r'new_announces=0 rebound=true ',
        re.MULTILINE),
    # One fault and one recovery per window; ten archived runs make up the ten rounds.
    'chain-recovery': re.compile(
        r'^native_isolated_chain_recovery round=1 fault=true recovered=true .*rebound=true ',
        re.MULTILINE),
    # The change run proves the node announced the tuple the gateway started handing out.
    'chain-change': re.compile(
        r'^native_isolated_chain_degraded mapping=changed announced_before=11\.0\.0\.1:47900 '
        r'announced_after=11\.0\.0\.1:47901 .*new_announces=[1-9][0-9]* .*rebound=true ',
        re.MULTILINE),
    # The expiry run proves the tuple and the approval behind it are gone, never a reused lease.
    'chain-expiry': re.compile(
        r'^native_isolated_chain_degraded mapping=expired expired=true approval_gone=true '
        r'.*stored_before=true new_announces=0 rebound=true ',
        re.MULTILINE),
    # The IGD case must show a real discovery, a real mapping and a real cleanup.
    'upnp': re.compile(
        r'^native_mapping protocol=Upnp maps=(?!0\b|1\b)\d+ cleanup_attempts=(?!0\b)\d+ '
        r'control_sources=(?!0\b)\d+ scope_a=\d+ scope_b=\d+ mesh_cookie=\d+ '
        r'resources_rebound=true ',
        re.MULTILINE),
    # The degraded run proves a stable refusal and no stored record, never a chain success.
    'chain-degraded': re.compile(
        r'^native_isolated_chain_degraded dht=unreachable '
        r'code=(?:DHT_PUT_[A-Z0-9_]+|DISCOVERY_LOOKUP_EMPTY) announced=(?:true|false) '
        r'.*stored=false .*rebound=true ',
        re.MULTILINE),
}
DEFAULT_SUMMARY = re.compile(
    r'^native_mapping protocol=(?:NatPmp|Pcp) maps=\d+ .*resources_rebound=true ', re.MULTILINE)
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private_bytes(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'private file protection')
        require(info.st_size <= 4_194_304, 'private metadata size')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            return reader.read()
    finally:
        os.close(fd)


def write_json(path, data):
    with path.open('x', encoding='utf-8') as output:
        json.dump(data, output, indent=2)
        output.write('\n')
    path.chmod(0o600)


def source_check(manifest):
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(head == manifest['base_head'], 'source HEAD changed')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'],
                                        cwd=ROOT), 'tracked source changes')
    require(1 <= len(manifest['files']) <= 128, 'source subset size')
    names = [entry['path'] for entry in manifest['files']]
    common = {'Cargo.toml', 'Cargo.lock', 'apps/mesh-lab/Cargo.toml',
              'apps/mesh-lab/src/permit.rs', 'apps/mesh-lab/src/connectivity/join_tests.rs',
              'crates/mesh-core/src/native.rs', 'mesh-lab/harness/native-mapping.py'}
    mapping = {'apps/mesh-lab/src/connectivity/mapping.rs',
               'apps/mesh-lab/src/connectivity/native_mapping_tests.rs',
               'apps/mesh-lab/src/native/mapping.rs', 'apps/mesh-lab/src/native/mapping/transport.rs',
               'crates/mesh-core/src/native/mapping.rs', 'vendor/portmapper/Cargo.toml',
               'vendor/portmapper/src/lib.rs', 'vendor/portmapper/src/mapping.rs',
               'vendor/portmapper/src/pcp.rs', 'vendor/portmapper/src/nat_pmp.rs'}
    dht = {'apps/mesh-lab/src/native/dht.rs', 'apps/mesh-lab/src/connectivity/dht.rs',
           'apps/mesh-lab/src/connectivity/discovery.rs',
           'apps/mesh-lab/src/connectivity/native_isolated_dht_tests.rs',
           'apps/mesh-lab/src/connectivity.rs', 'apps/mesh-lab/src/lib.rs',
           'vendor/mainline/Cargo.toml', 'vendor/mainline/src/rpc/socket.rs'}
    if manifest.get('case') in ('chain', 'chain-degraded', 'chain-expiry', 'chain-change',
                               'chain-recovery', 'chain-removed', 'chain-expired',
                               'chain-replay', 'chain-foreign'):
        required = common | mapping | dht
    elif manifest.get('case') in ISOLATED:
        required = common | dht
    else:
        required = common | mapping
    require(len(names) == len(set(names)) and required.issubset(names), 'essential source inputs omitted')
    for entry in manifest['files']:
        relative = Path(entry['path'])
        require(not relative.is_absolute() and '..' not in relative.parts, 'source path escape')
        path = ROOT / relative
        require(path.resolve().is_relative_to(ROOT) and not path.is_symlink(), 'source symlink escape')
        require(sha(path.read_bytes()) == entry['sha256'], 'source input changed')


def lead_seconds(grant, clock):
    # created_at is the effective window start; clock.json is the mint anchor.
    return grant['created_at'] - clock['wall']


def sampled_clock_check(grant, clock, now, steady, minimum=0):
    require(steady >= clock.get('last_monotonic', clock['monotonic'])
            and now >= clock.get('last_wall', clock['wall']), 'clock rollback')
    clock['last_monotonic'], clock['last_wall'] = steady, now
    start = clock['monotonic'] + lead_seconds(grant, clock)
    require(steady >= start and now >= grant['created_at'], 'authorization not yet effective')
    # A forward wall jump may reduce the grant, never extend the monotonic window.
    left = min(grant['expires_at'] - now, start + 90 - steady)
    require(left > minimum and left > 0, 'authorization window exhausted')
    return left


def receipt_order(report_mtime, receipt):
    # The operator writes the receipt after receiving the report; the reverse order is a
    # contradiction. Still only anomaly detection inside one UID trust boundary.
    require(report_mtime <= receipt['wall'], 'review receipt predates report')


def receipt_timing(receipt, grant, clock):
    require(set(receipt) == {'case', 'review_sha256', 'grant_sha256', 'source_sha256',
                             'wall', 'monotonic'}
            and type(receipt['wall']) in (int, float)
            and type(receipt['monotonic']) in (int, float), 'review receipt schema')
    require(clock['wall'] <= receipt['wall'] < grant['created_at']
            and clock['monotonic'] <= receipt['monotonic']
            < clock['monotonic'] + lead_seconds(grant, clock), 'review receipt timing')


def clock_check(grant, clock, minimum=0):
    return sampled_clock_check(grant, clock, time.time(), time.monotonic(), minimum)


def sealed_binary(path):
    require(hasattr(os, 'memfd_create') and os.execve in os.supports_fd, 'sealed fd execution unsupported')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid(), 'artifact identity')
        with os.fdopen(os.dup(fd), 'rb') as reader:
            data = reader.read()
    finally:
        os.close(fd)
    require(data.startswith(b'\x7fELF'), 'artifact is not ELF')
    sealed = os.memfd_create('native-mapping-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            n = os.write(sealed, view)
            require(n > 0, 'short artifact write')
            view = view[n:]
        os.fchmod(sealed, 0o700)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, SEALS)
        require(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & SEALS == SEALS, 'artifact not sealed')
        os.lseek(sealed, 0, os.SEEK_SET)
        with os.fdopen(os.dup(sealed), 'rb') as reader:
            require(sha(reader.read()) == sha(data), 'sealed artifact mismatch')
        os.lseek(sealed, 0, os.SEEK_SET)
        return sealed, sha(data)
    except BaseException:
        os.close(sealed)
        raise



EXPECTED_RULES = {
    'output': [
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'counter drop',
    ],
    'input': [
        'ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 6881, 6882, 6883 } ip daddr 11.0.0.1-11.0.0.3 '
        'udp dport { 6881, 6882, 6883 } counter accept',
        'ip saddr 11.0.0.1-11.0.0.3 udp sport { 47817, 47819, 47821, 47900-47915 } '
        'ip daddr 11.0.0.1-11.0.0.3 udp dport { 47817, 47819, 47821, 47900-47915 } counter accept',
        'counter drop',
    ],
    'forward': [],
}


def expected_rules(case):
    """The fixture ruleset for one case. UPnP needs its discovery and IGD HTTP legs; every other
    case keeps exactly the rules it always had."""
    rules = {name: list(lines) for name, lines in EXPECTED_RULES.items()}
    if case == 'upnp':
        rules['output'].insert(-1, 'ip saddr 11.0.0.1-11.0.0.3 ip daddr 239.255.255.250 '
                                   'udp dport 1900 counter accept')
        rules['output'].insert(-1, 'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 1900 '
                                   'counter accept')
        rules['output'].insert(-1, 'ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 tcp dport 49152 '
                                   'counter accept')
        rules['input'].insert(-1, 'ip saddr 11.0.0.3 udp sport 1900 ip daddr 11.0.0.1-11.0.0.3 '
                                  'counter accept')
        rules['input'].insert(-1, 'ip saddr 11.0.0.3 tcp sport 49152 ip daddr 11.0.0.1-11.0.0.3 '
                                  'counter accept')
    return rules


TABLES = re.compile(r'table\s+(\w+)\s+(\w+)\s*\{')
COUNTERS = re.compile(r'counter packets \d+ bytes \d+')
CHAINS = re.compile(r'chain\s+(\w+)\s*\{')


def blocks(text, pattern):
    """Every `name { ... }` block of one kind, matched by brace depth."""
    found = {}
    for match in pattern.finditer(text):
        depth, body = 0, []
        for chunk in text[match.start():].splitlines():
            body.append(chunk)
            depth += chunk.count('{') - chunk.count('}')
            if depth == 0:
                break
        found.setdefault(match.group(1), []).append('\n'.join(body))
    return found


def chain_block(text, name):
    """One chain body, matched by brace depth so port sets do not end it early."""
    for match in re.finditer(rf'chain\s+{name}\s*\{{', text):
        depth, body = 0, []
        for line in text[match.start():].splitlines():
            body.append(line)
            depth += line.count('{') - line.count('}')
            if depth == 0:
                return '\n'.join(body)
    return None


def drop_packets(path, chain="output"):
    """Packets the given chain dropped, from a real counter line."""
    text = path.read_text()
    block = chain_block(text, chain) or ""
    match = re.search(r"counter packets (\d+) bytes \d+ drop", block)
    return int(match.group(1)) if match else 0


def check_ruleset(path, case='pmp'):
    """The read-back must be exactly one fixture table with the three expected chains."""
    # A real dump prints `counter packets N bytes M`; compare rule semantics, not the values.
    text = COUNTERS.sub('counter', path.read_text())
    tables = blocks(text, TABLES)
    require(all(len(v) == 1 for v in tables.values()) and sum(len(v) for v in tables.values()) == 1,
            'nftables table set')
    require(list(tables) == ['inet'], 'nftables table family')
    header = re.search(r'table\s+inet\s+(\w+)\s*\{', text)
    require(header is not None and header.group(1) == 'meshfixture', 'nftables table name')
    table = blocks(text, TABLES)['inet'][0]
    chains = blocks(table, CHAINS)
    expected = expected_rules(case)
    require(set(chains) == set(expected) and all(len(v) == 1 for v in chains.values()),
            'nftables chain set')
    for name, wanted in expected.items():
        block = chains[name][0]
        # nft prints the symbolic name for priority 0, so accept both spellings.
        header = re.search(rf'type filter hook {name} priority (0|filter); policy drop;', block)
        require(header is not None, f'nftables {name} policy')
        rules = [line.strip() for line in block.splitlines()
                 if line.strip() and line.strip() not in ('{', '}')
                 and not line.strip().startswith(('chain ', 'type '))]
        require(rules == list(wanted), f'nftables {name} rules')



def stop_owned(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait(timeout=5)


def bounded_process(argv, env, stdout, stderr, seconds, pass_fds=(), gate=None, watchdog=None,
                    before_gate=None, verify=None, verify_timeout=15, case='pmp'):
    process, pidfd, verify_write_extra = None, None, verify and verify[3]
    try:
        process = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr,
                                   start_new_session=True, close_fds=True, pass_fds=pass_fds)
        if verify is not None:
            # The child owns the write end now; keeping a copy open would hide EOF forever.
            os.close(verify_write_extra)
            verify_write_extra = None
        # A runtime child waits on gate until this ownership check succeeds.
        pidfd = os.pidfd_open(process.pid)
        if gate is not None:
            if before_gate is not None:
                before_gate()
            os.write(gate, b'go\n')
            os.close(gate)
            gate = None
            if verify is not None:
                path, handle, ready, _ = verify
                # The child writes the ruleset and only then signals readiness. The wait itself
                # is watched, so an expired window cannot be spent here.
                wait_until = time.monotonic() + verify_timeout
                while True:
                    if watchdog is not None:
                        watchdog()
                    if select.select([ready], [], [], 0.05)[0]:
                        break
                    if time.monotonic() >= wait_until:
                        raise RuntimeError('nftables dump not signalled')
                require(os.read(ready, 6) == b'ready\n', 'nftables dump not signalled')
                os.close(ready)
                check_ruleset(path, case)
                # Re-check the window after verification, immediately before the payload starts.
                if before_gate is not None:
                    before_gate()
                os.write(handle, b'go\n')
                os.close(handle)
                verify = None
        deadline = time.monotonic() + seconds
        while True:
            if watchdog is not None:
                watchdog()
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(argv, seconds)
            try:
                result = process.wait(timeout=min(left, 0.1))
                if watchdog is not None:
                    watchdog()
                return result
            except subprocess.TimeoutExpired:
                continue
    finally:
        if verify is not None:
            for fd in verify[1:]:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if gate is not None:
            os.close(gate)
        if process is not None:
            stop_owned(process)
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def consume_grant(directory, digest):
    require(bool(re.fullmatch('[0-9a-f]{64}', digest)), 'grant digest format')
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    fd = os.open(directory / digest, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, b'consumed before build; never automatically remove\n')
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(directory)


def grant_registry():
    common = subprocess.check_output(['git', 'rev-parse', '--git-common-dir'], cwd=ROOT, text=True).strip()
    path = Path(common)
    if not path.is_absolute():
        path = ROOT / path
    directory = path.resolve() / 'native-mapping-consumed'
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink() and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'grant registry protection')
    # Always sync the parent, including when another process just created the registry.
    sync_directory(directory.parent)
    return directory


def run(args):
    os.umask(0o077)
    require(args.case in CASES, 'unknown case')
    directory = Path(args.directory).absolute()
    expected = ROOT / ('target/native-dht-fixture-qa' if args.case in ISOLATED
                       else 'target/native-mapping-fixture-qa')
    require(directory.resolve().is_relative_to(expected.resolve()) and directory.name == 'private', 'run directory')
    require(directory.is_dir() and not directory.is_symlink()
            and directory.stat().st_uid == os.getuid()
            and stat.S_IMODE(directory.stat().st_mode) == 0o700, 'private directory protection')
    manifest_raw = private_bytes(directory / 'source-manifest.json')
    manifest = json.loads(manifest_raw)
    require(manifest.get('case') in (None, args.case), 'source manifest case')
    manifest.setdefault('case', args.case)
    source_check(manifest)
    grant_raw = private_bytes(directory / 'authorization.json')
    grant = json.loads(grant_raw)
    require(set(grant) == {'version', 'purpose', 'source_manifest_sha256', 'created_at', 'expires_at',
                           'cleanup_id', 'public_dht', 'discovery_peers', 'gateway_mapping',
                           'isolated_dht'}, 'grant schema')
    require(type(grant['version']) is int and type(grant['created_at']) is int
            and type(grant['expires_at']) is int and grant['version'] == 1
            and grant['purpose'] == 'isolated_kernel_fixture_authorization'
            and grant['source_manifest_sha256'] == sha(manifest_raw)
            and grant['expires_at'] - grant['created_at'] == 90
            and grant['public_dht'] is False
            # Only the chain case pairs a mapping with the dynamic-peer role; every other isolated
            # case keeps that role off.
            and (grant['discovery_peers'] is False
                 or (args.case == 'chain' and grant['discovery_peers'] is True))
            and re.fullmatch('[0-9a-f]{32}', grant['cleanup_id']), 'grant identity')
    isolated = grant['isolated_dht']
    require(isinstance(isolated, list) and len(isolated) <= 3 and len(set(isolated)) == len(isolated)
            and all(re.fullmatch(r'11\.0\.0\.[1-3]:688[1-3]', address) for address in isolated),
            'isolated dht grant')
    if args.case in ('chain', 'chain-degraded', 'chain-expiry', 'chain-change',
                     'chain-recovery', 'chain-removed', 'chain-expired', 'chain-replay',
                     'chain-foreign'):
        # One grant enables both roles: the mapping legs and the isolated DHT targets.
        # The chain needs both roles at once: the publisher maps, the peer dials a discovered
        # address. That combination is an explicit authorization decision, so it is spelled out.
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] == {'gateway': '11.0.0.3',
                                                 'mesh': '11.0.0.1:47817',
                                                 'protocols': ['nat-pmp'],
                                                 'upnp_http_ports': []}
                and not grant['public_dht'], 'chain grant')
    elif args.case in ISOLATED:
        require({'11.0.0.2:6881', '11.0.0.3:6882'} <= set(isolated)
                and grant['gateway_mapping'] is None
                and not grant['public_dht'] and not grant['discovery_peers'], 'isolated dht case')
    else:
        # Each wire case names exactly the protocol it exercises; the IGD case also names the one
        # HTTP port this fixture serves, so a grant cannot open a wider surface.
        protocol = {'pcp': 'pcp', 'pmp': 'nat-pmp', 'upnp': 'upnp'}[args.case]
        ports = [49_152] if args.case == 'upnp' else []
        require(not isolated
                and grant['gateway_mapping'] == {'gateway': '11.0.0.3', 'mesh': '11.0.0.1:47817',
                    'protocols': [protocol], 'upnp_http_ports': ports},
                'mapping grant')
    clock = json.loads(private_bytes(directory / 'clock.json'))
    require(type(clock.get('wall')) in (int, float) and type(clock.get('monotonic')) in (int, float),
            'clock schema')
    require(0 < lead_seconds(grant, clock) <= 1800, 'clock anchor mismatch')
    review_path = Path(args.review)
    review_raw = review_path.read_bytes()
    require(sha(review_raw) == args.review_sha256, 'review digest')
    review = json.loads(review_raw)
    require(review['decision'] == 'ACCEPT' and review['case'] == args.case
            and review['source_sha256'] == sha(manifest_raw)
            and review['grant_sha256'] == sha(grant_raw), 'independent review binding')
    # Review must be written after minting and before the window opens. This ordering
    # is attested by the reviewer's receipt, not proven by the runner: the reviewer and
    # operator share one UID, so no same-host check can be cryptographic.
    require(clock['wall'] <= review_path.stat().st_mtime <= grant['created_at'],
            'grant review not completed before window')
    receipt = json.loads(private_bytes(directory / 'review-receipt.json'))
    receipt_order(review_path.stat().st_mtime, receipt)
    require(receipt['case'] == args.case and receipt['review_sha256'] == sha(review_raw)
            and receipt['grant_sha256'] == sha(grant_raw)
            and receipt['source_sha256'] == sha(manifest_raw), 'review receipt binding')
    receipt_timing(receipt, grant, clock)
    clock_check(grant, clock)
    consume_grant(grant_registry(), sha(grant_raw))
    build_dir = directory / 'build'
    build_dir.mkdir(mode=0o700, exist_ok=True)
    require(not build_dir.is_symlink() and build_dir.stat().st_uid == os.getuid()
            and stat.S_IMODE(build_dir.stat().st_mode) == 0o700, 'private build target protection')
    scratch = directory / 'scratch'
    scratch.mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
    env['TMPDIR'] = str(scratch)
    env.update(CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0',
               CARGO_TARGET_DIR=str(build_dir), MESH_NATIVE_SOURCE_SHA256=sha(manifest_raw),
               MESH_NATIVE_REVIEW_SHA256=sha(review_raw), MESH_NATIVE_AUTHORIZATION_SHA256=sha(grant_raw),
               MESH_NATIVE_AUTHORIZATION_JSON=grant_raw.decode())
    argv = ['cargo', 'test', '-p', 'mesh-lab', '--lib', '--all-features', '--locked', '--offline',
            '--no-run', '--message-format=json']
    remaining = min(grant['created_at'] + 45 - time.time(),
                    clock['monotonic'] + lead_seconds(grant, clock) + 45 - time.monotonic())
    require(remaining > 0, 'build deadline')
    def build_watchdog():
        clock_check(grant, clock)
        require(time.time() < grant['created_at'] + 45
                and time.monotonic() < clock['monotonic'] + lead_seconds(grant, clock) + 45,
                'build deadline')
    with (directory / 'build.jsonl').open('xb') as out, (directory / 'build.stderr').open('xb') as err:
        code = bounded_process(argv, env, out, err, remaining, watchdog=build_watchdog)
    require(code == 0, 'fixture build failed')
    clock_check(grant, clock, 40)
    source_check(manifest)
    artifacts = []
    for line in (directory / 'build.jsonl').read_text().splitlines():
        item = json.loads(line)
        if (item.get('reason') == 'compiler-artifact' and item.get('executable')
                and item.get('target', {}).get('name') == 'mesh_lab' and item.get('profile', {}).get('test')):
            artifacts.append(item)
    require(len(artifacts) == 1, 'fixture artifact ambiguity')
    binary = Path(artifacts[0]['executable'])
    require(binary.resolve().is_relative_to(build_dir.resolve()), 'artifact outside private target')
    executable, digest = sealed_binary(binary)
    anchors, gate_read, gate_write, ruleset, post = [], None, None, None, None
    try:
        listed = subprocess.check_output([f'/proc/self/fd/{executable}', '--list'], pass_fds=(executable,),
                                         timeout=5, env=env, close_fds=True)
        expected_case = CASES[args.case]
        require(f'{expected_case}: test' in listed.decode(), 'exact fixture case absent')
        (directory / 'test-list.txt').write_bytes(listed)
        clock_check(grant, clock, 40)
        source_check(manifest)
        anchors = [os.open('/proc/thread-self/ns/' + n, os.O_RDONLY | os.O_CLOEXEC) for n in ('user', 'net')]
        user, net = [os.fstat(fd).st_ino for fd in anchors]
        require(user > 0 and net > 0, 'namespace anchors')
        launch_env = {k: v for k, v in env.items() if not k.startswith('MESH_NATIVE_')}
        launch_env.update(BEE_NATIVE_HOST_USERNS=str(user), BEE_NATIVE_HOST_NETNS=str(net))
        gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
        verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
        ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        ruleset_path = directory / 'nftables.ruleset'
        ruleset = os.open(ruleset_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        post_path = directory / 'nftables-after.ruleset'
        post = os.open(post_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        # The IGD legs exist only for the case that really serves an IGD.
        upnp_output = upnp_input = ''
        if args.case == 'upnp':
            upnp_output = (
                'nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 '
                'ip daddr 239.255.255.250 udp dport 1900 counter accept\n'
                'nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 '
                'ip daddr 11.0.0.3 udp dport 1900 counter accept\n'
                'nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 '
                'ip daddr 11.0.0.3 tcp dport 49152 counter accept\n')
            upnp_input = (
                'nft add rule inet meshfixture input ip saddr 11.0.0.3 udp sport 1900 '
                'ip daddr 11.0.0.1-11.0.0.3 counter accept\n'
                'nft add rule inet meshfixture input ip saddr 11.0.0.3 tcp sport 49152 '
                'ip daddr 11.0.0.1-11.0.0.3 counter accept\n')
        setup = f'''set -euo pipefail
read -r permission <&{gate_read}
test "$permission" = go
ip link set lo up
ip addr add 11.0.0.1/32 dev lo
ip addr add 11.0.0.2/32 dev lo
ip addr add 11.0.0.3/32 dev lo
nft add table inet meshfixture
nft 'add chain inet meshfixture output {{ type filter hook output priority 0; policy drop; }}'
nft 'add chain inet meshfixture input {{ type filter hook input priority 0; policy drop; }}'
nft 'add chain inet meshfixture forward {{ type filter hook forward priority 0; policy drop; }}'
# DHT to DHT, Mesh to Mesh: both ends inside the same declared port set.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
# The mapping client uses an ephemeral source port, so only the gateway leg is unconstrained there.
nft add rule inet meshfixture output ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture output ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
{upnp_output}nft add rule inet meshfixture output counter drop
nft add rule inet meshfixture input ip saddr 11.0.0.3 udp sport 5351 ip daddr 11.0.0.1-11.0.0.3 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 ip daddr 11.0.0.3 udp dport 5351 counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 6881, 6882, 6883 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 6881, 6882, 6883 }} counter accept
nft add rule inet meshfixture input ip saddr 11.0.0.1-11.0.0.3 udp sport {{ 47817, 47819, 47821, 47900-47915 }} ip daddr 11.0.0.1-11.0.0.3 udp dport {{ 47817, 47819, 47821, 47900-47915 }} counter accept
{upnp_input}nft add rule inet meshfixture input counter drop
test -z "$(ip route show default)" || exit 91
test -z "$(ip -6 route show default)" || exit 92
nft list ruleset > /proc/self/fd/{ruleset}
printf 'ready\n' >&{ready_write}
read -r rules_ok <&{verify_read}
test "$rules_ok" = go
set +e
setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs python3 -c 'import os,sys; os.execve(int(sys.argv[1]), ["native-mapping", "--ignored", "--exact", sys.argv[2], "--nocapture", "--test-threads=1"], os.environ)' {executable} {expected_case}
payload_status=$?
nft list ruleset > /proc/self/fd/{post}
exit "$payload_status"
'''
        command = ['unshare', '--user', '--map-root-user', '--net', '--mount', '--pid', '--fork',
                   '--mount-proc', '--kill-child=KILL', 'bash', '-c', setup]
        write_json(directory / 'launch.json', {'case': args.case, 'source_sha256': sha(manifest_raw),
                   'grant_sha256': sha(grant_raw), 'review_sha256': sha(review_raw), 'artifact_sha256': digest,
                   'userns_anchor': user, 'netns_anchor': net, 'remaining': clock_check(grant, clock, 40),
                   'receipt_kind': 'operator machine launch checks, not independent security review',
                   'artifact_kind': 'same sealed memfd checked and executed'})
        with (directory / 'run.stdout').open('xb') as out, (directory / 'run.stderr').open('xb') as err:
            allowance = min(35, clock_check(grant, clock) - 5)
            owned_gate, gate_write = gate_write, None
            code = bounded_process(command, launch_env, out, err, allowance,
                                   pass_fds=(executable, gate_read, ruleset, post, verify_read,
                                             ready_write),
                                   gate=owned_gate,
                                   watchdog=lambda: clock_check(grant, clock, 5),
                                   before_gate=lambda: clock_check(grant, clock, 40),
                                   verify=(ruleset_path, verify_write, ready_read, ready_write),
                                   case=args.case)
        clock_check(grant, clock, 5)
        check_ruleset(directory / 'nftables.ruleset', args.case)
        # Counters come from the namespace after the payload, so they describe this run.
        check_ruleset(post_path, args.case)
        counters = [line.strip() for line in post_path.read_text().splitlines()
                    if 'counter' in line and ' drop' in line]
        dropped = {chain: drop_packets(post_path, chain) for chain in ("output", "input")}
        if args.case in ISOLATED:
            # The fixture sends one datagram the rules must drop; a zero here means the
            # OS-level evidence is missing, so the run cannot claim B-08.
            require(dropped["output"] >= 1, "nftables output did not drop the probe")
        output = ((directory / 'run.stdout').read_text(errors='replace') + '\n'
                  + (directory / 'run.stderr').read_text(errors='replace'))
        summary = SUMMARIES.get(args.case, DEFAULT_SUMMARY)
        observed = code == 0 and bool(summary.search(output))
        require(observed, 'case success summary missing')
        write_json(directory / 'result.json', {'case': args.case, 'exit_code': code,
                   'nftables_ruleset_sha256': sha((directory / 'nftables.ruleset').read_bytes()),
                   'nftables_after_sha256': sha(post_path.read_bytes()),
                   'nftables_drop_counters': counters,
                   'nftables_dropped': dropped,
                   'source_sha256': sha(manifest_raw), 'artifact_sha256': digest,
                   'fixture_launch_attempted': True, 'case_success_summary_observed': observed,
                   'remote_nat_delete_proven': False,
                   'private_scratch_retained': any(scratch.iterdir())})
        return code
    finally:
        for fd in anchors:
            os.close(fd)
        for fd in (ruleset, post):
            if fd is not None:
                os.close(fd)
        if gate_read is not None:
            os.close(gate_read)
        if gate_write is not None:
            try:
                os.close(gate_write)
            except OSError:
                pass
        os.close(executable)


def selfcheck():
    require(set(CASES) == {'pmp', 'pcp', 'upnp', 'dht', 'dht-empty', 'chain', 'chain-degraded',
                           'chain-expiry', 'chain-change', 'chain-recovery', 'chain-removed',
                           'chain-expired', 'chain-replay', 'chain-foreign'}, 'cases')
    fd = os.memfd_create('seal-selfcheck', os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, b'not an authorization')
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
        try:
            os.write(fd, b'forbidden')
        except PermissionError:
            pass
        else:
            raise AssertionError('sealed inode remained writable')
    finally:
        os.close(fd)
    now, steady = time.time(), time.monotonic()
    require(clock_check({'created_at': now, 'expires_at': now + 90},
                        {'wall': now, 'monotonic': steady}, 40) > 40, 'valid clock window rejected')
    try:
        clock_check({'created_at': now, 'expires_at': now + 90},
                    {'wall': now, 'monotonic': steady, 'last_wall': now + 10})
    except RuntimeError:
        pass
    else:
        raise AssertionError('wall rollback accepted')
    for observed in (188, 185):
        try:
            sampled_clock_check({'created_at': 100, 'expires_at': 190},
                                {'wall': 100, 'monotonic': 50}, observed, 70, 5)
        except RuntimeError:
            pass
        else:
            raise AssertionError('forward jump/completion boundary accepted')
    # A pre-approved future window must refuse to build before it opens, and the
    # lead may never outlive the same 90 second authorization span.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 60)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'early window error')
    else:
        raise AssertionError('authorization used before its window')
    # A lagging wall clock must not open the window on monotonic time alone.
    try:
        sampled_clock_check({'created_at': 160, 'expires_at': 250},
                            {'wall': 100, 'monotonic': 50}, 130, 180)
    except RuntimeError as error:
        require(str(error) == 'authorization not yet effective', 'lagging wall error')
    else:
        raise AssertionError('window opened on a lagging wall clock')
    grant_window = {'created_at': 200, 'expires_at': 290}
    mint = {'wall': 100, 'monotonic': 50}
    binding = {'case': 'pmp', 'review_sha256': 'a' * 64, 'grant_sha256': 'b' * 64,
               'source_sha256': 'c' * 64}
    receipt_timing({**binding, 'wall': 150, 'monotonic': 120}, grant_window, mint)
    for late in ({'wall': 200, 'monotonic': 150}, {'wall': 150, 'monotonic': 150},
                 {'wall': 99, 'monotonic': 120}):
        try:
            receipt_timing({**binding, **late}, grant_window, mint)
        except RuntimeError as error:
            require(str(error) == 'review receipt timing', 'receipt timing error')
        else:
            raise AssertionError('review receipt accepted outside its window')
    receipt_order(150, {**binding, 'wall': 150})
    try:
        receipt_order(190, {**binding, 'wall': 150})
    except RuntimeError as error:
        require(str(error) == 'review receipt predates report', 'receipt order error')
    else:
        raise AssertionError('report later than its receipt was accepted')
    try:
        receipt_timing({**binding, 'wall': 150}, grant_window, mint)
    except RuntimeError as error:
        require(str(error) == 'review receipt schema', 'receipt schema error')
    else:
        raise AssertionError('incomplete review receipt accepted')
    require(abs(lead_seconds({'created_at': 220, 'expires_at': 310},
                             {'wall': 100, 'monotonic': 50}) - 120) < 1e-6, 'lead arithmetic')
    require(abs(sampled_clock_check({'created_at': 220, 'expires_at': 310},
                                    {'wall': 100, 'monotonic': 50}, 221, 171) - 89) < 1e-6,
            'future window bound')
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        digest = sha(b'non-authorizing selfcheck fixture')
        consume_grant(base, digest)
        try:
            consume_grant(base, digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('copied-directory grant replay was accepted')
        def competing_claim(_):
            try:
                consume_grant(base, sha(b'concurrent non-authorizing check'))
                return True
            except FileExistsError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            require(sorted(pool.map(competing_claim, range(2))) == [False, True], 'concurrent replay')
        from unittest.mock import patch
        failed_digest = sha(b'non-authorizing directory sync failure')
        with patch(__name__ + '.sync_directory', side_effect=OSError('injected directory sync failure')):
            try:
                consume_grant(base, failed_digest)
            except OSError:
                pass
            else:
                raise AssertionError('directory sync failure ignored')
        require((base / failed_digest).is_file(), 'failed sync marker discarded')
        try:
            consume_grant(base, failed_digest)
        except FileExistsError:
            pass
        else:
            raise AssertionError('failed sync grant reused')
        scratch = base / 'scratch'
        scratch.mkdir(mode=0o700)
        marker = scratch / 'retained'
        def synthetic_wall_jump():
            if marker.exists():
                raise RuntimeError('selfcheck clock jump')
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith('MESH_NATIVE_')}
        # Four offline paths of the verify barrier: release, silent exit, silent timeout, and a
        # ruleset that reads back wrong. No authorization and no network are involved.
        sample = 'table inet meshfixture {\n\tchain output {\n\t\ttype filter hook output priority 0; '
        rules = expected_rules('selfcheck')
        sample += 'policy drop;\n\t\t' + '\n\t\t'.join(rules['output'])
        sample += '\n\t}\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\t'
        sample += '\n\t\t'.join(rules['input'])
        sample += '\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n'
        child = ('import os,sys,time;mode=sys.argv[6];os.read(int(sys.argv[5]),3)\n'
                 'if mode=="missing": sys.exit(0)\n'
                 'if mode=="timeout": time.sleep(3)\n'
                 'data=open(sys.argv[2],"rb").read()\n'
                 'if mode=="invalid": data=b"not a ruleset"\n'
                 'if mode=="foreign": data=b"table inet other { " + data\n'
                 'if mode=="wider": data=data.replace(b"counter drop", '
                 'b"counter accept\\nip saddr 11.0.0.1 ip daddr 8.8.8.8 counter accept\\n'
                 'counter drop", 1)\n'
                 'os.write(int(sys.argv[1]),data);os.write(int(sys.argv[3]),b"ready\\n");'
                 'os.read(int(sys.argv[4]),3)')
        for mode, expected in (('ok', None), ('missing', 'nftables dump not signalled'),
                               ('timeout', 'nftables dump not signalled'), ('invalid', 'nftables'),
                               ('foreign', 'nftables'), ('wider', 'nftables')):
            ruleset = base / f'{mode}.ruleset'
            ruleset_fd = os.open(ruleset, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            sandbox = base / f'{mode}.txt'
            sandbox.write_text(sample)
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
            gate_read, gate_write = os.pipe2(os.O_CLOEXEC)
            verify_read, verify_write = os.pipe2(os.O_CLOEXEC)
            with open(os.devnull, 'wb') as output:
                try:
                    code = bounded_process(
                        [sys.executable, '-c', child, str(ruleset_fd), str(sandbox),
                         str(ready_write), str(verify_read), str(gate_read), mode],
                        clean_env, output, output, 10,
                        pass_fds=(ruleset_fd, ready_write, verify_read, gate_read),
                        gate=gate_write,
                        verify=(ruleset, verify_write, ready_read, ready_write),
                        verify_timeout=0.3 if mode == 'timeout' else 15)
                except RuntimeError as error:
                    require(expected is not None and str(error).startswith(expected),
                            f'barrier {mode} rejected unexpectedly: {error}')
                    continue
                else:
                    require(expected is None and code == 0, f'barrier {mode} was accepted')
        child = 'import pathlib,sys,time;pathlib.Path(sys.argv[1]).write_text("selfcheck");time.sleep(5)'
        clean_env['TMPDIR'] = str(scratch)
        with open(os.devnull, 'wb') as output:
            try:
                bounded_process([sys.executable, '-c', child, str(marker)], clean_env,
                                output, output, 2, watchdog=synthetic_wall_jump)
            except RuntimeError as error:
                require(str(error) == 'selfcheck clock jump', 'unexpected watchdog failure')
            else:
                raise AssertionError('runtime watchdog ignored')
        require(marker.is_file(), 'owned private scratch evidence missing')
    print('selfcheck passed; no grant minted, no fixture or network executed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selfcheck', action='store_true')
    parser.add_argument('--case', choices=sorted(CASES))
    parser.add_argument('--directory')
    parser.add_argument('--review')
    parser.add_argument('--review-sha256')
    args = parser.parse_args()
    if args.selfcheck:
        selfcheck()
        return 0
    require(all((args.case, args.directory, args.review, args.review_sha256)), 'explicit grant review required')
    return run(args)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # Never print authorization payloads or arbitrary JSON/parser exceptions.
        print(f'fixture runner failed closed: {type(error).__name__}', file=sys.stderr)
        if os.environ.get('MESH_RUNNER_DEBUG'):
            import traceback
            traceback.print_exc()
        # Private diagnostics never turn an unsuccessful launch into an I/O result.
        try:
            if '--directory' in sys.argv:
                path = Path(sys.argv[sys.argv.index('--directory') + 1]).absolute()
                roots = [ROOT / 'target/native-mapping-fixture-qa',
                         ROOT / 'target/native-dht-fixture-qa']
                if (any(path.resolve().is_relative_to(r.resolve()) for r in roots)
                        and path.name == 'private' and not path.is_symlink()
                        and path.stat().st_uid == os.getuid()
                        and stat.S_IMODE(path.stat().st_mode) == 0o700):
                    write_json(path / 'failure.json', {'status': 'NOT_COMPLETE',
                        'failure_type': type(error).__name__, 'native_io_result': 'not inferred',
                        'private_scratch_retained': (path / 'scratch').exists()})
        except Exception:
            pass
        sys.exit(125)
