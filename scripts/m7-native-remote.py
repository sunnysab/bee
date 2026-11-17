#!/usr/bin/env python3
"""M7 remote root agent with an owned keeper/member helper.

Default invocation does nothing.  Modes:
  --agent CONFIG     root JSON-line agent (capture, exact nft INPUT drop)
  --owned CONFIG     owned child (user namespace, keeper, member, business helpers)
  --backend ADDRESS  business listener inside the keeper (fixed port 8080)
  --client JOBJSON   business sender inside the keeper
  --self-test        pure validation only, no network or child processes
"""

import argparse
import contextlib
import copy
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Queue

DEVICE = 'enp61s0f0np0'
TUN = 'm6tun0'
BUSINESS_PORT = 8080
PORT_MIN, PORT_MAX = 48170, 48179
SOURCE_MIN, SOURCE_MAX = 20000, 20100
BULK_MIN, BULK_MAX = 1, 4 * 1024 * 1024
PACE_VALUES = (0, 64 * 1024)
SOCKET_BUFFER = 256 * 1024
MSS = 1000
MAX_DEADLINE = 900
MAX_CONFIG = 64 * 1024
MAX_LINE = 64 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_LINES = 2000
NS_GET_USERNS = 0xB701
OUT_LOCK = threading.Lock()
STATE = {
    'budget': 0,
    'lines': 0,
    'bounded': False,
    'member_pid': None,
    'member_identity': None,
    'case_ok': True,
    'nft': None,
    'case_id': '',
    'stopping': False,
    'profile': None,
}


def require(condition, code):
    if not condition:
        raise ValueError(code)


def emit(row):
    print(
        row if isinstance(row, str) else json.dumps(row, separators=(',', ':')),
        flush=True,
    )


def emit_locked(row):
    with OUT_LOCK:
        emit(row)


def take_line(line):
    """Bound one event line and the total stream; never forward an unbounded line."""
    if len(line.encode('utf-8', 'replace')) > MAX_LINE:
        STATE['case_ok'] = False
        emit_locked(
            {
                'event': 'output_bound',
                'case_id': STATE['case_id'],
                'ok': False,
                'reason': 'OUTPUT_LINE_BOUND',
            }
        )
        return None
    if STATE['lines'] >= MAX_LINES or STATE['budget'] + len(line) > MAX_TOTAL:
        STATE['case_ok'] = False
        if not STATE['bounded']:
            STATE['bounded'] = True
            emit_locked(
                {'event': 'output_bound', 'case_id': STATE['case_id'], 'ok': False}
            )
        return None
    STATE['lines'] += 1
    STATE['budget'] += len(line)
    return line


def safe_case_id(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 48
        and re.fullmatch(r'[A-Za-z0-9_-]+', value) is not None
    )


def safe_job_id(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and re.fullmatch(r'[A-Za-z0-9_-]+', value) is not None
    )


def ipv(value, family):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError('IP_INVALID')
    require(address.version == family, 'IP_FAMILY')
    require(not address.is_multicast and not address.is_unspecified, 'IP_UNSAFE')
    return str(address)


def within(root, value):
    try:
        Path(value).resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def endpoint(value, local4, local6, peer4, peer6, local):
    require(isinstance(value, dict), 'ENDPOINT_SCHEMA')
    require(set(value) == {'address', 'port'}, 'ENDPOINT_SCHEMA')
    require(
        isinstance(value['port'], int) and PORT_MIN <= value['port'] <= PORT_MAX,
        'PORT_RANGE',
    )
    allowed = (local4, local6) if local else (peer4, peer6)
    address = str(ipaddress.ip_address(value['address']))
    require(address in allowed, 'ENDPOINT_NOT_PINNED')
    return {'address': address, 'port': value['port']}


def validate_config(path):
    source = Path(path)
    require(
        source.is_absolute() and source.is_file() and not source.is_symlink(),
        'CONFIG_FILE',
    )
    require(
        source.stat().st_size <= MAX_CONFIG
        and source.stat().st_uid == 0
        and source.stat().st_mode & 0o777 == 0o600,
        'CONFIG_PRIVATE',
    )
    doc = json.loads(source.read_text())
    require(isinstance(doc, dict), 'CONFIG_OBJECT')
    work = Path(doc.get('work_dir', ''))
    require(work.is_absolute() and work.is_dir() and not work.is_symlink(), 'WORK_DIR')
    require(source.resolve().parent == work.resolve(), 'CONFIG_OUTSIDE_WORKDIR')
    mode = work.stat().st_mode & 0o777
    require(work.stat().st_uid == 0 and mode & 0o077 == 0, 'WORK_DIR_PRIVATE')
    require(safe_case_id(doc.get('case_id')), 'CASE_ID')
    require(
        re.fullmatch(r'm7_[0-9a-f]{24}', doc.get('nft_table', '')) is not None,
        'NFT_TABLE_PIN',
    )
    STATE['case_id'] = doc['case_id']
    now = int(time.time())
    require(isinstance(doc.get('deadline'), int), 'DEADLINE')
    require(now < doc['deadline'] <= now + MAX_DEADLINE, 'DEADLINE_RANGE')
    require(doc.get('device') == DEVICE and doc.get('index') == 2, 'DEVICE_PIN')
    for name, family in (('local4', 4), ('peer4', 4), ('local6', 6), ('peer6', 6)):
        doc[name] = ipv(doc.get(name), family)
    require(
        doc['local4'] != doc['peer4'] and doc['local6'] != doc['peer6'], 'SELF_PEER'
    )
    for name in ('udp_local', 'udp_peer', 'tcp_local', 'tcp_peer'):
        doc[name] = endpoint(
            doc.get(name),
            doc['local4'],
            doc['local6'],
            doc['peer4'],
            doc['peer6'],
            name.endswith('local'),
        )
    for name, family in (
        ('business_local4', 4),
        ('business_peer4', 4),
        ('business_local6', 6),
        ('business_peer6', 6),
    ):
        doc[name] = ipv(doc.get(name), family)
    artifacts = work.parent
    require(
        re.fullmatch(r'/tmp/bee-m7-[0-9a-f]{16}', str(artifacts)) is not None,
        'ARTIFACT_DIRECTORY',
    )
    require(work.name == doc['case_id'], 'CASE_DIRECTORY')
    for name, filename in (('binary', 'mesh-lab'), ('permit', 'permit.json')):
        target = Path(doc.get(name, ''))
        require(
            target == artifacts / filename
            and target.is_file()
            and not target.is_symlink(),
            name.upper() + '_PATH',
        )
        doc[name] = str(target)
    sdk = doc.get('sdk')
    require(isinstance(sdk, dict), 'SDK_OBJECT')
    require(len(json.dumps(sdk)) <= 16384, 'SDK_SIZE')
    for key, value in sdk.items():
        if key.endswith(('_file', '_dir')) and isinstance(value, str):
            allowed_file = Path(value).parent == artifacts and Path(value).name in (
                'identity.id',
                'a.ticket',
                'b.ticket',
            )
            require(within(work, value) or allowed_file, 'SDK_PATH')
    for boot in sdk.get('bootstraps', []):
        if isinstance(boot, dict) and isinstance(boot.get('ticket_file'), str):
            target = Path(boot['ticket_file'])
            require(
                target.parent == artifacts and target.name in ('a.ticket', 'b.ticket'),
                'SDK_TICKET_PATH',
            )
    require(Path(doc['binary']).stat().st_mode & 0o111, 'BINARY_EXEC')
    doc['work_dir'] = str(work)
    return doc


def parse_control(raw, case_id):
    require(len(raw.encode('utf-8', 'replace')) <= MAX_CONFIG, 'CONTROL_SIZE')
    value = json.loads(raw)
    require(isinstance(value, dict), 'CONTROL_OBJECT')
    require(isinstance(value.get('ctl'), str), 'CONTROL_CTL')
    require(
        isinstance(value.get('id'), (str, int)) and len(str(value['id'])) <= 128,
        'CONTROL_ID',
    )
    if 'case_id' in value:
        require(value['case_id'] == case_id, 'CONTROL_CASE')
    return value


def build_bpf(cfg):
    terms = []
    for family, local, peer in (
        (4, cfg['local4'], cfg['peer4']),
        (6, cfg['local6'], cfg['peer6']),
    ):
        prefix = 'ip' if family == 4 else 'ip6'
        for proto in ('udp', 'tcp'):
            lp = cfg[proto + '_local']['port']
            pp = cfg[proto + '_peer']['port']
            terms.append(
                f'({prefix} and {proto} and '
                f'((src host {local} and src port {lp} and '
                f'dst host {peer} and dst port {pp}) or '
                f'(src host {peer} and src port {pp} and '
                f'dst host {local} and dst port {lp})))'
            )
    return ' or '.join(terms)


def nft_table_name(case_id):
    require(safe_case_id(case_id), 'CASE_ID')
    stem = re.sub(r'[^A-Za-z0-9_]', '_', case_id)[:32]
    return 'm7_' + stem + '_' + os.urandom(3).hex()


def family_rules(cfg, family):
    require(family in ('4', '6', 'both', 'none'), 'FAULT_FAMILY')
    if family == 'none':
        return []
    wanted = ('4', '6') if family == 'both' else (family,)
    rules = []
    for fam in wanted:
        prefix = 'ip' if fam == '4' else 'ip6'
        local, peer = (
            (cfg['local4'], cfg['peer4'])
            if fam == '4'
            else (cfg['local6'], cfg['peer6'])
        )
        rules.append(
            f'{prefix} saddr {peer} {prefix} daddr {local} '
            f'udp sport {cfg["udp_peer"]["port"]} '
            f'udp dport {cfg["udp_local"]["port"]} counter drop'
        )
    return rules


def run(argv, timeout=10, text=True):
    return subprocess.run(
        argv, capture_output=True, text=text, timeout=timeout, check=False
    )


def nft(argv, timeout=10):
    done = run(['nft', *argv], timeout=timeout)
    require(done.returncode == 0, 'NFT_FAILED')
    return done


def table_exists(name):
    done = nft(['list', 'tables'])
    return any(
        line.split()[-1] == name
        for line in done.stdout.splitlines()
        if line.startswith('table inet ')
    )


def apply_fault(cfg, family):
    name = STATE['nft'] or cfg['nft_table']
    existed = table_exists(name)
    if not existed:
        nft(['add', 'table', 'inet', name])
        STATE['nft'] = name
        nft(
            [
                'add',
                'chain',
                'inet',
                name,
                'input',
                '{',
                'type',
                'filter',
                'hook',
                'input',
                'priority',
                '-10',
                ';',
                'policy',
                'accept',
                ';',
                '}',
            ]
        )
    else:
        require(STATE['nft'] == name, 'NFT_TABLE_OWNERSHIP')
    if existed:
        previous = nft(['-j', 'list', 'table', 'inet', name]).stdout
        (Path(cfg['work_dir']) / f'nft-before-{time.time_ns()}.json').write_text(
            previous
        )
    nft(['flush', 'chain', 'inet', name, 'input'])
    rules = family_rules(cfg, family)
    for rule in rules:
        require(
            ': ' not in rule and ';' not in rule and '\n' not in rule, 'NFT_RULE_UNSAFE'
        )
        nft(['add', 'rule', 'inet', name, 'input', *rule.split()])
    listing = nft(['-j', 'list', 'table', 'inet', name]).stdout
    stamp = int(time.time() * 1000)
    target = Path(cfg['work_dir']) / f'nft-{stamp}.json'
    target.write_text(listing)
    os.chmod(target, 0o600)
    return {
        'table': name,
        'created': not existed,
        'family': family,
        'rules': len(rules),
        'listing': str(target),
        'listing_bytes': len(listing),
    }


def delete_own_table(cfg):
    name = STATE.get('nft')
    if not name:
        return False
    if table_exists(name):
        nft(['delete', 'table', 'inet', name])
    STATE['nft'] = None
    return True


def reader(stream, queue, source):
    while True:
        line = stream.readline(MAX_CONFIG + 2)
        if not line:
            break
        if len(line.encode('utf-8', 'replace')) > MAX_CONFIG:
            STATE['case_ok'] = False
            break
        queue.put((source, line))
    queue.put((source, None))


def pump_helper(proc, control_id, case_id):
    def run_pump():
        for line in proc.stdout:
            try:
                row = json.loads(line)
                if isinstance(row, dict):
                    row['id'] = control_id
                    row['case_id'] = case_id
                    line = json.dumps(row, separators=(',', ':')) + '\n'
            except (json.JSONDecodeError, TypeError):
                line = (
                    json.dumps(
                        {
                            'event': 'helper_output',
                            'id': control_id,
                            'case_id': case_id,
                            'text': line.strip()[:2048],
                        }
                    )
                    + '\n'
                )
            bounded = take_line(line.rstrip('\n'))
            if bounded is not None:
                emit_locked(bounded)
        proc.wait()

    threading.Thread(target=run_pump, daemon=True).start()


def start_captures(cfg):
    work = Path(cfg['work_dir'])
    bpf = build_bpf(cfg)
    jobs = []
    try:
        for interface, direction, stem in (
            (DEVICE, 'out', 'physical'),
            ('tailscale0', 'inout', 'tailscale'),
        ):
            pcap = work / (stem + '.pcap')
            err = work / (stem + '.stderr')
            handle = open(err, 'w')  # noqa: SIM115 - Owned by stop_captures across this function boundary.
            try:
                proc = subprocess.Popen(
                    [
                        'tcpdump',
                        '-i',
                        interface,
                        '-Q',
                        direction,
                        '-nn',
                        '-s0',
                        '-U',
                        '-c',
                        '50000',
                        '-w',
                        str(pcap),
                        bpf,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=handle,
                    text=True,
                )
            except OSError:
                handle.close()
                raise
            jobs.append(
                {
                    'process': proc,
                    'pcap': pcap,
                    'stderr': err,
                    'handle': handle,
                    'stem': stem,
                }
            )
        time.sleep(0.5)
        if any(job['process'].poll() is not None for job in jobs):
            STATE['case_ok'] = False
            raise ValueError('CAPTURE_EXITED')
        return jobs
    except Exception:
        STATE['case_ok'] = False
        stop_captures(jobs)
        raise


def monitor_captures(jobs, case_id):
    def watch():
        while True:
            if STATE.get('stopping'):
                return
            alive = False
            for job in jobs:
                proc = job['process']
                if proc.poll() is None:
                    alive = True
                    try:
                        size = job['pcap'].stat().st_size
                    except OSError:
                        size = 0
                    if size > 64 * 1024 * 1024:
                        STATE['case_ok'] = False
                        proc.terminate()
                        emit_locked(
                            {
                                'event': 'capture_failed',
                                'case_id': case_id,
                                'reason': 'CAPTURE_SIZE',
                                'stem': job['stem'],
                                'size': size,
                            }
                        )
                elif not job.get('reported'):
                    job['reported'] = True
                    STATE['case_ok'] = False
                    emit_locked(
                        {
                            'event': 'capture_failed',
                            'case_id': case_id,
                            'reason': 'CAPTURE_EXITED',
                            'stem': job['stem'],
                            'code': proc.returncode,
                        }
                    )
            if not alive:
                return
            time.sleep(0.5)

    threading.Thread(target=watch, daemon=True).start()


def stop_captures(jobs):
    stats = []
    for job in jobs:
        proc = job['process']
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        try:
            job['handle'].close()
        except OSError:
            pass
        try:
            size = job['pcap'].stat().st_size
        except OSError:
            size = 0
        try:
            tail = job['stderr'].read_text()[-3000:]
        except OSError:
            tail = ''
        stats.append(
            {
                'stem': job['stem'],
                'size': size,
                'code': proc.returncode,
                'pcap': str(job['pcap']),
                'stderr': str(job['stderr']),
                'stderr_tail': tail,
            }
        )
    return stats


def read_cpu(pid):
    stat = Path(f'/proc/{pid}/stat').read_text()
    require(')' in stat, 'PROC_STAT')
    rest = stat[stat.rfind(')') + 2 :].split()
    require(len(rest) >= 20, 'PROC_STAT_SHORT')
    statm = Path(f'/proc/{pid}/statm').read_text().split()[:7]
    threads = None
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith('Threads:'):
            threads = int(line.split()[1])
    return {
        'clock_seconds': time.monotonic(),
        'page_size': os.sysconf('SC_PAGESIZE'),
        'pid': pid,
        'parent_pid': int(rest[1]),
        'ticks': int(rest[11]) + int(rest[12]),
        'utime_ticks': int(rest[11]),
        'stime_ticks': int(rest[12]),
        'starttime_ticks': int(rest[19]),
        'clock_ticks': os.sysconf('SC_CLK_TCK'),
        'statm': statm,
        'fds': len(os.listdir(f'/proc/{pid}/fd')),
        'threads': threads,
    }


def pin_member(row, owned_pid, case_id):
    require(STATE['member_identity'] is None and row.get('case_id') == case_id, 'MEMBER_IDENTITY_OVERWRITE')
    pid = row.get('member_pid')
    require(type(pid) is int and pid > 1, 'MEMBER_IDENTITY_PID')
    cpu = read_cpu(pid)
    require(cpu['parent_pid'] == owned_pid and cpu['starttime_ticks'] == row.get('member_starttime_ticks'), 'MEMBER_IDENTITY_SOURCE')
    STATE['member_pid'] = pid
    STATE['member_identity'] = (pid, cpu['starttime_ticks'], cpu['parent_pid'])


def profile_argv(tool, pid, work):
    require(type(pid) is int and pid > 1, 'PROFILE_MEMBER_PID')
    limit = 16 * 1024 * 1024 if tool == 'perf' else 128 * 1024
    prefix = ['prlimit', '--core=0', '--cpu=15', f'--fsize={limit}', '--']
    if tool == 'perf':
        return prefix + [
            'perf', 'record', '-e', 'cpu-clock', '-F', '99', '-g',
            '--call-graph', 'fp', '--no-buildid-cache', '-m', '64',
            '-p', str(pid), '-o', str(work / 'profile-perf.data'),
        ]
    require(tool == 'strace', 'PROFILE_TOOL')
    return prefix + ['strace', '-f', '-c', '-S', 'time', '-o', str(work / 'profile-strace.txt'), '-p', str(pid)]


def reap_profile(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGINT)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=2)
    # The private process group may still contain a symbolizer after its parent exits.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    require(process.poll() is not None, 'PROFILE_NOT_REAPED')


def profile_command(job, name, argv, seconds, sampling=True):
    work = Path(job['cfg']['work_dir'])
    environment = dict(os.environ, PERF_CONFIG='/dev/null', PERF_CONFIG_NOGLOBAL='1',
                       PERF_CONFIG_NOSYSTEM='1', PERF_BUILDID_DIR=str(work / 'profile-buildids'))
    row = {'tool': name, 'argv': argv, 'started': {'wall': time.time(), 'monotonic': time.monotonic()}}
    if sampling:
        row['cpu_before'] = read_cpu(job['pid'])
        require((job['pid'], row['cpu_before']['starttime_ticks'], row['cpu_before']['parent_pid']) == STATE['member_identity'], 'PROFILE_PID_CHANGED')
    process = None
    handles = {}
    selector = selectors.DefaultSelector()
    try:
        process = subprocess.Popen(argv, cwd=work, env=environment, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        job['processes'].append(process)
        for label, pipe in [('stdout', process.stdout), ('stderr', process.stderr)]:
            handle = (work / f'profile-{name}.{label}').open('xb')
            handles[pipe.fileno()] = [handle, 0]
            selector.register(pipe, selectors.EVENT_READ)
        until = min(time.monotonic() + seconds, job['until'])
        stopped = False
        while selector.get_map():
            must_stop = time.monotonic() >= until or (sampling and job['stop'].is_set())
            if must_stop and not stopped:
                stopped = True
                reap_profile(process)
            for key, _ in selector.select(timeout=0.05):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                handle, used = handles[key.fd]
                available = max(0, 128 * 1024 - used)
                handle.write(chunk[:available])
                handles[key.fd][1] += len(chunk)
                require(len(chunk) <= available, 'PROFILE_TEXT_BOUND')
            if process.poll() is not None and not selector.get_map():
                break
        process.wait(timeout=2)
        row['exit_code'] = process.returncode
        require(process.returncode in (0, -signal.SIGINT), 'PROFILE_TOOL_FAILED')
        if not sampling:
            require(not stopped, 'PROFILE_REPORT_TIMEOUT')
    finally:
        if process is not None:
            reap_profile(process)
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()
        selector.close()
        for handle, _ in handles.values():
            handle.close()
        row['finished'] = {'wall': time.time(), 'monotonic': time.monotonic()}
        if sampling:
            row['cpu_after'] = read_cpu(job['pid'])
            require(row['cpu_after']['starttime_ticks'] == job['starttime'], 'PROFILE_PID_CHANGED')
        job['result']['tools'].append(row)
    return row


def profile_work(job):
    try:
        for tool in ('perf', 'strace'):
            if job['stop'].is_set() or time.monotonic() >= job['until']:
                break
            if shutil.which(tool) is None:
                require(tool != 'perf', 'PROFILE_PERF_UNAVAILABLE')
                job['result']['tools'].append({'tool': tool, 'status': 'UNAVAILABLE'})
                continue
            profile_command(job, tool, profile_argv(tool, job['pid'], Path(job['cfg']['work_dir'])), 5)
        work = Path(job['cfg']['work_dir'])
        data = work / 'profile-perf.data'
        require(data.is_file() and 0 < data.stat().st_size <= 16 * 1024 * 1024, 'PROFILE_PERF_DATA')
        profile_command(job, 'report', [
            'prlimit', '--core=0', '--cpu=5', '--fsize=131072', '--',
            'perf', 'report', '-i', str(data), '--stdio', '--no-children', '--percent-limit=0.5', '--show-nr-samples',
        ], 5, sampling=False)
        report = (work / 'profile-report.stdout').read_text()
        samples = re.search(r'^# Samples:\s+([0-9]+)\s+of event', report, re.MULTILINE)
        require(samples is not None and int(samples[1]) > 0, 'PROFILE_NO_CONFIRMED_SAMPLES')
        job['result']['sample_count'] = int(samples[1])
        job['result']['lost_samples_status'] = 'NOT_INDEPENDENTLY_COUNTED'
        job['result']['ok'] = True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        job['result']['error'] = type(error).__name__ + ':' + str(error)
    finally:
        job['result']['finished'] = {'wall': time.time(), 'monotonic': time.monotonic()}


def start_profile(cfg, pid):
    require(STATE['profile'] is None, 'PROFILE_ALREADY_STARTED')
    require(type(pid) is int and pid > 1, 'PROFILE_MEMBER_PID')
    require(shutil.which('perf') and shutil.which('prlimit'), 'PROFILE_TOOLS_UNAVAILABLE')
    require(cfg['deadline'] - time.time() >= 20, 'PROFILE_DEADLINE')
    require(os.getpid() == 1, 'PROFILE_PRIVATE_PID_NAMESPACE')
    cpu = read_cpu(pid)
    require((pid, cpu['starttime_ticks'], cpu['parent_pid']) == STATE['member_identity'], 'PROFILE_MEMBER_IDENTITY')
    job = {'cfg': cfg, 'pid': pid, 'starttime': cpu['starttime_ticks'], 'processes': [],
           'stop': threading.Event(), 'until': time.monotonic() + 20,
           'result': {'ok': False, 'pid': pid, 'starttime_ticks': cpu['starttime_ticks'],
                      'started': {'wall': time.time(), 'monotonic': time.monotonic()}, 'tools': []}}
    job['thread'] = threading.Thread(target=profile_work, args=(job,), daemon=True)
    STATE['profile'] = job
    job['thread'].start()
    return {'ok': True, 'pid': pid, 'starttime_ticks': cpu['starttime_ticks']}


def stop_profile():
    job = STATE['profile']
    if job is None:
        return None
    job['stop'].set()
    job['thread'].join(timeout=12)
    require(not job['thread'].is_alive(), 'PROFILE_THREAD_NOT_REAPED')
    for process in job['processes']:
        require(process.poll() is not None, 'PROFILE_PROCESS_NOT_REAPED')
        while True:
            try:
                waited, _ = os.waitpid(-process.pid, os.WNOHANG)
            except ChildProcessError:
                break
            if waited == 0:
                break
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            continue
        raise ValueError('PROFILE_PROCESS_GROUP_REMAINS')
    return job['result']


def host_snapshot(cfg, name):
    commands = {
        'addresses': ['ip', '-j', 'address', 'show', 'dev', DEVICE],
        'routes4': ['ip', '-j', '-4', 'route', 'show', 'table', 'main'],
        'routes6': ['ip', '-j', '-6', 'route', 'show', 'table', 'main'],
        'qdisc': ['tc', '-j', 'qdisc', 'show', 'dev', DEVICE],
        'firewall': ['nft', '-j', 'list', 'ruleset'],
    }
    result = {}
    for key, argv in commands.items():
        done = run(argv)
        require(done.returncode == 0, 'HOST_SNAPSHOT:' + key)
        result[key] = json.loads(done.stdout)
    normalized = copy.deepcopy(result)
    for interface in normalized['addresses']:
        for address in interface.get('addr_info', []):
            address.pop('valid_life_time', None)
            address.pop('preferred_life_time', None)
    for family in ('routes4', 'routes6'):
        for route in normalized[family]:
            route.pop('expires', None)

    def counters(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == 'counter' and isinstance(item, dict):
                    item.pop('packets', None)
                    item.pop('bytes', None)
                else:
                    counters(item)
        elif isinstance(value, list):
            for item in value:
                counters(item)

    normalized['firewall']['nftables'] = [
        row for row in normalized['firewall']['nftables'] if 'metainfo' not in row
    ]
    counters(normalized['firewall'])
    digest = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode()
    ).hexdigest()
    (Path(cfg['work_dir']) / f'host-{name}.json').write_text(
        json.dumps(
            {'raw': result, 'normalized': normalized, 'sha256': digest}, indent=2
        )
        + '\n'
    )
    return digest


def cleanup_root(cfg, child, captures, queue):
    result = {
        'event': 'cleanup',
        'case_id': cfg['case_id'],
        'captures': [],
        'table_deleted': False,
        'child_exited': False,
    }
    abort_namespace = False
    try:
        profile = stop_profile()
        if profile is not None:
            result['profile'] = profile
            if not profile['ok']:
                STATE['case_ok'] = False
                abort_namespace = True
                result['private_pid_namespace_abort'] = True
    except (OSError, ValueError) as error:
        STATE['case_ok'] = False
        result['profile_error'] = str(error)
        abort_namespace = True
        result['private_pid_namespace_abort'] = True
    if not abort_namespace and child is not None and child.poll() is None:
        try:
            child.stdin.write(
                json.dumps({'ctl': 'stop', 'id': 'cleanup', 'case_id': cfg['case_id']})
                + '\n'
            )
            child.stdin.flush()
            child.wait(timeout=12)
        except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
    # Drain the owned child's final cleanup event; the main loop has already stopped.
    until = time.time() + 1
    while child is not None and time.time() < until:
        try:
            source, line = queue.get(timeout=0.1)
        except Empty:
            continue
        if source != 'child':
            continue
        if line is None:
            break
        bounded = take_line(line.rstrip('\n'))
        if bounded is not None:
            emit_locked(bounded)
    result['child_exited'] = child is not None and child.poll() is not None
    if child is not None and child.returncode not in (0, -15):
        STATE['case_ok'] = False
    if any(job['process'].poll() is not None for job in captures):
        STATE['case_ok'] = False
    STATE['stopping'] = True
    result['captures'] = stop_captures(captures)
    try:
        result['table_deleted'] = delete_own_table(cfg)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        STATE['case_ok'] = False
        result['table_error'] = str(error)
    try:
        after = host_snapshot(cfg, 'after')
        before = json.loads((Path(cfg['work_dir']) / 'host-before.json').read_text())[
            'sha256'
        ]
        result['host_configuration_unchanged'] = after == before
        if after != before:
            STATE['case_ok'] = False
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result['host_snapshot_error'] = str(error)
        STATE['case_ok'] = False
    result['ok'] = STATE['case_ok'] and result['child_exited']
    try:
        emit(result)
    finally:
        if abort_namespace:
            # Never release a numeric target PID while a delayed sampler could still attach.
            require(os.getpid() == 1, 'PROFILE_PRIVATE_PID_NAMESPACE')
            os._exit(2)
    return result


def agent(cfg, config_path):
    stop_event = threading.Event()
    queue = Queue(256)
    child = None
    captures = []
    started = False

    def terminate(_signal, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    threading.Thread(target=reader, args=(sys.stdin, queue, 'ctl'), daemon=True).start()
    state = {'child': None}
    host_snapshot(cfg, 'before')
    try:
        while not stop_event.is_set():
            if time.time() >= cfg['deadline']:
                STATE['case_ok'] = False
                emit_locked(
                    {
                        'event': 'agent_failed',
                        'case_id': cfg['case_id'],
                        'reason': 'DEADLINE',
                    }
                )
                break
            try:
                source, line = queue.get(timeout=0.2)
            except Empty:
                continue
            if source == 'child' and line is not None:
                bounded = take_line(line.rstrip('\n'))
                if bounded is not None:
                    try:
                        row = json.loads(bounded)
                        if isinstance(row, dict) and row.get('event') == 'member_started':
                            pin_member(row, child.pid, cfg['case_id'])
                        if isinstance(row, dict) and (
                            row.get('ok') is False
                            or row.get('event')
                            in ('owned_failed', 'helper_failed', 'output_bound')
                        ):
                            STATE['case_ok'] = False
                    except json.JSONDecodeError:
                        pass
                    except ValueError as error:
                        STATE['case_ok'] = False
                        emit_locked({'event': 'agent_failed', 'case_id': cfg['case_id'], 'reason': str(error)})
                    emit_locked(bounded)
                    if not STATE['case_ok']:
                        break
                continue
            if line is None:
                if source == 'child':
                    STATE['case_ok'] = False
                    emit_locked({'event': 'owned_exited', 'case_id': cfg['case_id']})
                    break
                break
            try:
                control = parse_control(line, cfg['case_id'])
            except (ValueError, json.JSONDecodeError) as error:
                STATE['case_ok'] = False
                emit_locked(
                    {
                        'event': 'control_rejected',
                        'case_id': cfg['case_id'],
                        'reason': str(error),
                    }
                )
                continue
            ctl, cid = control['ctl'], control['id']
            if ctl == 'start':
                if started:
                    emit_locked(
                        {
                            'event': 'command_failed',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'reason': 'ALREADY_STARTED',
                        }
                    )
                    continue
                try:
                    captures = start_captures(cfg)
                    monitor_captures(captures, cfg['case_id'])
                    child = subprocess.Popen(
                        [
                            'unshare',
                            '--user',
                            '--map-root-user',
                            sys.executable,
                            str(Path(__file__).resolve()),
                            '--owned',
                            str(Path(config_path).resolve()),
                        ],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                    state['child'] = child
                    threading.Thread(
                        target=reader, args=(child.stdout, queue, 'child'), daemon=True
                    ).start()
                    started = True
                    emit_locked(
                        {
                            'event': 'capture_ready',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': True,
                            'bpf': build_bpf(cfg),
                            'files': [str(j['pcap']) for j in captures],
                        }
                    )
                    emit_locked(
                        {
                            'event': 'agent_started',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'owned_pid': child.pid,
                            'deadline': cfg['deadline'],
                        }
                    )
                except (ValueError, OSError, subprocess.TimeoutExpired) as error:
                    STATE['case_ok'] = False
                    emit_locked(
                        {
                            'event': 'agent_failed',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'reason': str(error),
                        }
                    )
                    break
            elif ctl in ('profile_start', 'profile_stop'):
                event = 'profile_started' if ctl == 'profile_start' else 'profile_complete'
                try:
                    require(set(control) <= {'ctl', 'id', 'case_id'}, 'PROFILE_CONTROL_FIELDS')
                    row = start_profile(cfg, STATE.get('member_pid')) if ctl == 'profile_start' else stop_profile()
                    require(row is not None, 'PROFILE_NOT_STARTED')
                    emit_locked(dict(row, event=event, case_id=cfg['case_id'], id=cid))
                except (OSError, ValueError) as error:
                    STATE['case_ok'] = False
                    emit_locked({'event': event, 'case_id': cfg['case_id'], 'id': cid,
                                 'ok': False, 'reason': str(error)})
            elif ctl == 'cpu':
                pid = STATE.get('member_pid')
                try:
                    require(pid is not None, 'MEMBER_NOT_STARTED')
                    row = read_cpu(pid)
                    emit_locked(
                        {
                            'event': 'cpu',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': True,
                            'member': row,
                        }
                    )
                except (OSError, ValueError) as error:
                    emit_locked(
                        {
                            'event': 'cpu',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': False,
                            'reason': str(error),
                        }
                    )
            elif ctl == 'fault':
                try:
                    result = apply_fault(cfg, str(control.get('family', '')))
                    result.update(
                        {
                            'event': 'fault',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': True,
                        }
                    )
                    emit_locked(result)
                except (ValueError, OSError, subprocess.TimeoutExpired) as error:
                    STATE['case_ok'] = False
                    emit_locked(
                        {
                            'event': 'fault',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': False,
                            'reason': str(error),
                        }
                    )
            elif ctl == 'stop':
                break
            elif ctl in ('tun', 'backend', 'client', 'status'):
                if not started or child is None or child.poll() is not None:
                    emit_locked(
                        {
                            'event': 'command_failed',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'reason': 'OWNED_NOT_RUNNING',
                        }
                    )
                    continue
                try:
                    child.stdin.write(json.dumps(control) + '\n')
                    child.stdin.flush()
                except (BrokenPipeError, OSError) as error:
                    STATE['case_ok'] = False
                    emit_locked(
                        {
                            'event': 'command_failed',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'reason': str(error),
                        }
                    )
            else:
                emit_locked(
                    {
                        'event': 'command_rejected',
                        'case_id': cfg['case_id'],
                        'id': cid,
                        'reason': 'UNKNOWN_CTL',
                    }
                )
    except Exception:
        STATE['case_ok'] = False
        raise
    finally:
        cleanup_root(cfg, state['child'], captures, queue)
    return 0 if STATE['case_ok'] else 2


def namespace_call(keeper_pid, argv, timeout=10):
    done = run(['nsenter', '-t', str(keeper_pid), '-n', *argv], timeout=timeout)
    return done


def verify_keeper_namespace(keeper_pid):
    fd = os.open(f'/proc/{keeper_pid}/ns/net', os.O_RDONLY)
    try:
        owner = fcntl.ioctl(fd, NS_GET_USERNS)
    finally:
        os.close(fd)
    try:
        owner_inode = os.fstat(owner).st_ino
    finally:
        os.close(owner)
    return owner_inode == os.stat('/proc/self/ns/user').st_ino


def owned(cfg, config_path):
    require(
        Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
        'OWNED_USER_NAMESPACE_REQUIRED',
    )
    work = Path(cfg['work_dir'])
    own = work / 'owned'
    own.mkdir(mode=0o700, exist_ok=True)
    os.chmod(own, 0o700)
    stop_signal = threading.Event()
    member_release = threading.Event()
    controls = Queue(128)
    threading.Thread(target=reader, args=(sys.stdin, controls, 'ctl'), daemon=True).start()

    def terminate(_signal, _frame):
        stop_signal.set()
        member_release.set()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    member = None
    member_lock = None
    helpers = []
    log = None
    log_path = None
    member_reader = None
    cleaned = False
    keeper = subprocess.Popen(
        ['unshare', '--net', 'sleep', str(max(30, cfg['deadline'] - int(time.time())))]
    )

    def cleanup():
        nonlocal cleaned
        if cleaned:
            return
        cleaned = True
        if member is not None and not member_release.is_set():
            # Reserve even a dead member's PID until the root has stopped every profiler.
            emit_locked({'event': 'owned_failed', 'case_id': cfg['case_id'], 'reason': 'MEMBER_REAP_WAITING_FOR_ROOT'})
            while not member_release.is_set():
                try:
                    _, line = controls.get(timeout=0.2)
                except Empty:
                    continue
                if line is None:
                    member_release.set()
                else:
                    control = parse_control(line, cfg['case_id'])
                    if control['ctl'] == 'stop':
                        member_release.set()
        pids = []
        for proc in helpers:
            pids.append(finish_process(proc))
        if member is not None:
            pids.append(finish_process(member))
        pids.append(finish_process(keeper))
        if member_reader is not None:
            member_reader.join(timeout=3)
        if log is not None:
            try:
                log.close()
            except OSError:
                pass
        emit_locked(
            {
                'event': 'cleanup',
                'case_id': cfg['case_id'],
                'ok': STATE['case_ok'],
                'pids': pids,
                'member_log': str(log_path) if log_path else None,
            }
        )

    try:
        verified = False
        for _ in range(40):
            if keeper.poll() is not None:
                break
            try:
                verified = verify_keeper_namespace(keeper.pid)
            except OSError:
                verified = False
            if verified:
                break
            time.sleep(0.05)
        require(verified, 'KEEPER_OWNER_MISMATCH')
        inode = os.stat(f'/proc/{keeper.pid}/ns/net').st_ino
        sdk = dict(cfg['sdk'])
        Path(sdk['state_dir']).mkdir(mode=0o700)
        for filename in (
            sdk['identity_file'],
            sdk['ticket_file'],
            cfg['permit'],
            *(boot['ticket_file'] for boot in sdk.get('bootstraps', [])),
        ):
            require(Path(filename).is_file(), 'MEMBER_INPUT_MISSING:' + filename)
        sdk['business_pid'] = keeper.pid
        sdk['business_inode'] = inode
        sdk_path = own / f'sdk-{os.getpid()}.json'
        sdk_path.write_text(json.dumps(sdk))
        os.chmod(sdk_path, 0o600)
        log_path = own / 'member.log'
        log = open(log_path, 'w')  # noqa: SIM115 - Closed by owned cleanup after reader shutdown.
        member = subprocess.Popen(
            [cfg['binary'], 'member-native', str(sdk_path), cfg['permit']],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        member_lock = threading.Lock()

        def tee():
            for line in member.stdout:
                bounded = take_line(line.rstrip('\n'))
                if bounded is None:
                    continue
                if log.tell() < MAX_TOTAL:
                    log.write(bounded + '\n')
                    log.flush()
                emit_locked(bounded)

        cpu = read_cpu(member.pid)
        emit_locked(
            {
                'event': 'member_started',
                'case_id': cfg['case_id'],
                'member_pid': member.pid,
                'member_starttime_ticks': cpu['starttime_ticks'],
                'keeper_pid': keeper.pid,
                'keeper_inode': inode,
            }
        )
        member_reader = threading.Thread(target=tee, daemon=True)
        member_reader.start()
        stop = False
        while not stop and not stop_signal.is_set():
            exited = os.waitid(os.P_PID, member.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if exited is not None:
                STATE['case_ok'] = False
                emit_locked(
                    {
                        'event': 'owned_failed',
                        'case_id': cfg['case_id'],
                        'reason': 'MEMBER_EXITED',
                        'code': exited.si_status,
                    }
                )
                break
            if time.time() >= cfg['deadline']:
                STATE['case_ok'] = False
                emit_locked(
                    {
                        'event': 'owned_failed',
                        'case_id': cfg['case_id'],
                        'reason': 'DEADLINE',
                    }
                )
                break
            try:
                _source, line = controls.get(timeout=0.2)
            except Empty:
                continue
            if line is None:
                member_release.set()
                break
            try:
                control = parse_control(line, cfg['case_id'])
            except (ValueError, json.JSONDecodeError) as error:
                emit_locked(
                    {
                        'event': 'owned_rejected',
                        'case_id': cfg['case_id'],
                        'reason': str(error),
                    }
                )
                continue
            ctl, cid = control['ctl'], control['id']
            try:
                if ctl == 'tun':
                    # Addresses are pinned by the parent-owned config, never by this JSON.
                    for key, value in (
                        ('self4', cfg['business_local4']),
                        ('self6', cfg['business_local6']),
                        ('peer4', cfg['business_peer4']),
                        ('peer6', cfg['business_peer6']),
                    ):
                        if key in control:
                            require(control[key] == value, 'TUN_NOT_PINNED')
                    done = [
                        namespace_call(keeper.pid, ['ip', 'link', 'set', 'lo', 'up'])
                    ]
                    for argv in (
                        [
                            'ip',
                            'address',
                            'add',
                            cfg['business_local4'] + '/32',
                            'dev',
                            TUN,
                        ],
                        [
                            'ip',
                            '-6',
                            'address',
                            'add',
                            cfg['business_local6'] + '/128',
                            'dev',
                            TUN,
                            'nodad',
                        ],
                        ['ip', 'link', 'set', TUN, 'up'],
                        [
                            'ip',
                            'route',
                            'add',
                            cfg['business_peer4'] + '/32',
                            'dev',
                            TUN,
                        ],
                        [
                            'ip',
                            '-6',
                            'route',
                            'add',
                            cfg['business_peer6'] + '/128',
                            'dev',
                            TUN,
                        ],
                    ):
                        done.append(namespace_call(keeper.pid, argv))
                    ok = all(item.returncode == 0 for item in done)
                    emit_locked(
                        {
                            'event': 'tun',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'ok': ok,
                            'errors': [
                                item.stderr.strip() for item in done if item.returncode
                            ],
                        }
                    )
                elif ctl == 'backend':
                    addresses = ','.join(
                        (cfg['business_local4'], cfg['business_local6'])
                    )
                    proc = subprocess.Popen(
                        [
                            'nsenter',
                            '-t',
                            str(keeper.pid),
                            '-n',
                            sys.executable,
                            str(Path(__file__).resolve()),
                            '--backend',
                            addresses,
                            '--config',
                            str(Path(config_path).resolve()),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        bufsize=1,
                    )
                    helpers.append(proc)
                    pump_helper(proc, cid, cfg['case_id'])
                    emit_locked(
                        {
                            'event': 'backend_started',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'pid': proc.pid,
                        }
                    )
                elif ctl == 'client':
                    job = {
                        'job_id': control.get('job_id'),
                        'source_port': control.get('source_port'),
                        'bytes': control.get('bytes'),
                        'pace_bps': control.get('pace_bps'),
                        'family': int(control.get('family', 4)),
                    }
                    validate_job(job)
                    proc = subprocess.Popen(
                        [
                            'nsenter',
                            '-t',
                            str(keeper.pid),
                            '-n',
                            sys.executable,
                            str(Path(__file__).resolve()),
                            '--client',
                            json.dumps(job, separators=(',', ':')),
                            '--config',
                            str(Path(config_path).resolve()),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        bufsize=1,
                    )
                    helpers.append(proc)
                    pump_helper(proc, cid, cfg['case_id'])
                    emit_locked(
                        {
                            'event': 'client_started',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'pid': proc.pid,
                        }
                    )
                elif ctl == 'status':
                    with member_lock:
                        member.stdin.write(json.dumps({'op': 'status'}) + '\n')
                        member.stdin.flush()
                elif ctl == 'stop':
                    member_release.set()
                    stop = True
                else:
                    emit_locked(
                        {
                            'event': 'owned_rejected',
                            'case_id': cfg['case_id'],
                            'id': cid,
                            'reason': 'UNKNOWN_CTL',
                        }
                    )
            except (
                ValueError,
                TypeError,
                OSError,
                BrokenPipeError,
                subprocess.TimeoutExpired,
            ) as error:
                STATE['case_ok'] = False
                emit_locked(
                    {
                        'event': 'owned_failed',
                        'case_id': cfg['case_id'],
                        'id': cid,
                        'reason': str(error),
                    }
                )
                if ctl == 'stop':
                    stop = True
        cleanup()
        return 0 if STATE['case_ok'] else 2
    except Exception:
        STATE['case_ok'] = False
        raise
    finally:
        cleanup()
        if keeper.poll() is None:
            keeper.terminate()
            try:
                keeper.wait(timeout=5)
            except subprocess.TimeoutExpired:
                keeper.kill()


def finish_process(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return {'pid': proc.pid, 'exited': proc.poll() is not None, 'code': proc.returncode}


def validate_job(job):
    require(isinstance(job, dict), 'JOB_OBJECT')
    require(safe_job_id(job.get('job_id')), 'JOB_ID')
    require(
        isinstance(job.get('source_port'), int)
        and SOURCE_MIN <= job['source_port'] <= SOURCE_MAX,
        'SOURCE_PORT',
    )
    require(
        isinstance(job.get('bytes'), int) and BULK_MIN <= job['bytes'] <= BULK_MAX,
        'JOB_BYTES',
    )
    require(job.get('pace_bps') in PACE_VALUES, 'JOB_PACE')
    require(job.get('family') in (4, 6), 'JOB_FAMILY')
    return job


def recv_exact(sock, size):
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            break
        data += part
    return data


def parse_tcp_info(raw):
    if len(raw) < 104:
        return {'length': len(raw), 'raw_hex': raw.hex(), 'complete': False}
    return {
        'length': len(raw),
        'raw_hex': raw.hex(),
        'complete': True,
        'rtt_us': struct.unpack_from('<I', raw, 68)[0],
        'total_retrans': struct.unpack_from('<I', raw, 100)[0],
        'snd_mss': struct.unpack_from('<I', raw, 16)[0],
        'options': raw[5],
        'semantics': 'local TCP_INFO sample; not a per-Path RTT measurement',
    }


def tcp_info(sock):
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_INFO', 11), 256)
        return parse_tcp_info(raw)
    except OSError as error:
        return {'error': f'{type(error).__name__}:{error}', 'complete': False}


def backend(cfg, addresses):
    allowed = {cfg['business_local4'], cfg['business_local6']}
    binds = [ipaddress.ip_address(item) for item in addresses.split(',') if item]
    require(binds and all(str(item) in allowed for item in binds), 'BACKEND_BIND')
    label = b'M7NATIVEBULK0001'
    require(len(label) == 16, 'LABEL_LENGTH')
    listeners = []

    def serve(client):
        with client:
            client.settimeout(150)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
            rcvbuf = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            info_start = tcp_info(client)
            peer = client.getpeername()
            client.sendall(label)
            digest, total = hashlib.sha256(), 0
            while True:
                part = client.recv(16384)
                if not part:
                    break
                total += len(part)
                if total > BULK_MAX:
                    emit_locked({'event': 'backend_limit', 'bytes': total})
                    return
                digest.update(part)
            info_end = tcp_info(client)
            client.sendall(digest.digest() + total.to_bytes(8, 'big'))
            emit_locked(
                {
                    'event': 'backend_done',
                    'backend': label.decode(),
                    'bytes': total,
                    'sha256': digest.hexdigest(),
                    'peer': peer[0],
                    'peer_port': peer[1],
                    'receive_buffer_requested': SOCKET_BUFFER,
                    'receive_buffer_actual': rcvbuf,
                    'tcp_info_start': info_start,
                    'tcp_info_end': info_end,
                }
            )

    for address in binds:
        family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        listener.bind((str(address), BUSINESS_PORT))
        listener.listen(4)
        listeners.append(listener)
        emit_locked(
            {'event': 'backend_ready', 'address': str(address), 'port': BUSINESS_PORT}
        )
    selector = selectors.DefaultSelector()
    for listener in listeners:
        selector.register(listener, selectors.EVENT_READ)
    try:
        while True:
            for key, _ in selector.select(timeout=1):
                client, _ = key.fileobj.accept()
                threading.Thread(target=serve, args=(client,), daemon=True).start()
    finally:
        for listener in listeners:
            listener.close()


def client(cfg, job):
    validate_job(job)
    family = job['family']
    source = cfg['business_local4'] if family == 4 else cfg['business_local6']
    peer = cfg['business_peer4'] if family == 4 else cfg['business_peer6']
    sock = socket.socket(
        socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_STREAM
    )
    started = finished = 0.0
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
        sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_MAXSEG', 2), MSS)
        sock.settimeout(150)
        sock.bind((source, job['source_port']))
        sock.connect((peer, BUSINESS_PORT))
        local = sock.getsockname()
        label = recv_exact(sock, 16)
        require(len(label) == 16, 'BACKEND_GREETING_SHORT')
        info_start = tcp_info(sock)
        data = b'\x5a' * job['bytes']
        digest = hashlib.sha256(data).hexdigest()
        emit_locked(
            {
                'event': 'bulk_started',
                'job_id': job['job_id'],
                'source_port': job['source_port'],
                'source': source,
                'destination': peer,
                'bytes': len(data),
            }
        )
        started = time.monotonic()
        sent = 0
        for offset in range(0, len(data), 4096):
            chunk = data[offset : offset + 4096]
            sock.sendall(chunk)
            sent += len(chunk)
            if job['pace_bps']:
                target = started + sent / job['pace_bps']
                delay = target - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        sock.shutdown(socket.SHUT_WR)
        reply = recv_exact(sock, 40)
        require(len(reply) == 40, 'BACKEND_REPLY_SHORT')
        require(reply[:32] == bytes.fromhex(digest), 'BACKEND_DIGEST')
        require(int.from_bytes(reply[32:], 'big') == len(data), 'BACKEND_COUNT')
        require(sock.recv(1) == b'', 'BACKEND_FIN')
        finished = time.monotonic()
        info_end = tcp_info(sock)
        sndbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        mss = sock.getsockopt(socket.IPPROTO_TCP, getattr(socket, 'TCP_MAXSEG', 2))
    finally:
        sock.close()
    wall = finished - started
    require(wall > 0, 'WALL_CLOCK')
    emit_locked(
        {
            'event': 'bulk_complete',
            'job_id': job['job_id'],
            'source': source,
            'destination': peer,
            'local_address': local[0],
            'source_port': int(local[1]),
            'destination_port': BUSINESS_PORT,
            'bytes': len(data),
            'sha256': digest,
            'fin_eof': True,
            'wall_seconds': wall,
            'throughput_bps': len(data) * 8 / wall,
            'send_buffer_requested': SOCKET_BUFFER,
            'send_buffer_actual': sndbuf,
            'tcp_maxseg_requested': MSS,
            'tcp_maxseg_actual': mss,
            'tcp_info_start': info_start,
            'tcp_info_end': info_end,
            'provenance': 'measured_payload_bytes_and_wall_clock',
        }
    )


def self_test():
    from unittest.mock import Mock, patch

    child = Mock(returncode=None)
    child.poll.return_value = None
    saved_case, saved_stopping = STATE['case_ok'], STATE['stopping']
    try:
        with patch(__name__ + '.stop_profile', side_effect=ValueError('PROFILE_THREAD_NOT_REAPED')), patch(__name__ + '.stop_captures', return_value=[]), patch(__name__ + '.delete_own_table', return_value=True), patch(__name__ + '.host_snapshot', return_value='x'), patch.object(Path, 'read_text', return_value='{"sha256":"x"}'), patch(__name__ + '.emit'), patch.object(os, 'getpid', return_value=1), patch.object(os, '_exit', side_effect=RuntimeError('namespace terminated')) as terminate_namespace:
            try:
                cleanup_root({'case_id': 'test', 'work_dir': '/tmp/owned-profile-test'}, child, [], Queue())
            except RuntimeError as error:
                require(str(error) == 'namespace terminated', 'SELFTEST_NAMESPACE_ABORT')
            else:
                raise AssertionError('profile timeout returned without namespace abort')
            require(not child.stdin.write.called and not child.terminate.called and not child.kill.called, 'SELFTEST_NO_EARLY_MEMBER_RELEASE')
            require(terminate_namespace.call_args.args == (2,), 'SELFTEST_NAMESPACE_EXIT')
    finally:
        STATE['case_ok'], STATE['stopping'] = saved_case, saved_stopping

    work = Path('/tmp/owned-profile-test')
    saved_identity, saved_pid = STATE['member_identity'], STATE['member_pid']
    try:
        STATE['member_identity'] = None
        with patch(__name__ + '.read_cpu', return_value={'parent_pid': 2, 'starttime_ticks': 100}):
            pin_member({'case_id': 'c', 'member_pid': 42, 'member_starttime_ticks': 100}, 2, 'c')
            require(STATE['member_identity'] == (42, 100, 2), 'SELFTEST_MEMBER_IDENTITY')
            try:
                pin_member({'case_id': 'c', 'member_pid': 43, 'member_starttime_ticks': 100}, 2, 'c')
            except ValueError as error:
                require(str(error) == 'MEMBER_IDENTITY_OVERWRITE', 'SELFTEST_IDENTITY_OVERWRITE')
            else:
                raise AssertionError('member identity overwritten')
        with patch.object(shutil, 'which', return_value='/fixed/tool'), patch.object(os, 'getpid', return_value=1), patch(__name__ + '.read_cpu', return_value={'parent_pid': 2, 'starttime_ticks': 101}):
            try:
                start_profile({'deadline': time.time() + 60}, 42)
            except ValueError as error:
                require(str(error) == 'PROFILE_MEMBER_IDENTITY', 'SELFTEST_REUSED_PID')
            else:
                raise AssertionError('reused PID accepted')
    finally:
        STATE['member_identity'], STATE['member_pid'] = saved_identity, saved_pid
    require('--call-graph' in profile_argv('perf', 42, work), 'SELFTEST_PROFILE_STACK')
    require('fp' in profile_argv('perf', 42, work) and not any('dwarf' in x for x in profile_argv('perf', 42, work)), 'SELFTEST_NO_RAW_STACK')
    require(profile_argv('strace', 42, work)[-2:] == ['-p', '42'], 'SELFTEST_PROFILE_PID')
    for pid in (None, 0, 1, True, '42'):
        try:
            profile_argv('perf', pid, work)
        except ValueError:
            pass
        else:
            raise AssertionError('bad profile PID accepted')
    with patch.object(shutil, 'which', return_value=None):
        try:
            start_profile({'deadline': time.time() + 60}, 42)
        except ValueError as error:
            require(str(error) == 'PROFILE_TOOLS_UNAVAILABLE', 'SELFTEST_PROFILE_MISSING_TOOL')
        else:
            raise AssertionError('missing profiler accepted')
    process = Mock(pid=42)
    process.poll.side_effect = [None, -signal.SIGKILL]
    process.wait.side_effect = [subprocess.TimeoutExpired('profile', 2), -signal.SIGKILL]
    with patch.object(os, 'killpg') as killpg:
        reap_profile(process)
        require(killpg.call_args_list[0].args == (42, signal.SIGINT) and killpg.call_args_list[1].args == (42, signal.SIGKILL) and process.wait.call_count == 2, 'SELFTEST_PROFILE_REAP')
    saved = STATE['profile']
    try:
        STATE['profile'] = {'stop': Mock(), 'thread': Mock(), 'processes': [], 'result': {'ok': False}}
        STATE['profile']['thread'].is_alive.return_value = False
        require(stop_profile() == {'ok': False}, 'SELFTEST_PROFILE_FAILED_STOP')
        require(STATE['profile']['stop'].set.called and STATE['profile']['thread'].join.called, 'SELFTEST_PROFILE_JOIN')
        try:
            start_profile({}, 42)
        except ValueError as error:
            require(str(error) == 'PROFILE_ALREADY_STARTED', 'SELFTEST_PROFILE_REENTRY')
        else:
            raise AssertionError('profile reentry accepted')
    finally:
        STATE['profile'] = saved
    forwarded = io.StringIO()
    with contextlib.redirect_stdout(forwarded):
        emit_locked('{"event":"member_ready"}')
    require(
        json.loads(forwarded.getvalue()) == {'event': 'member_ready'},
        'SELFTEST_JSON_FORWARD',
    )
    cfg = {
        'case_id': 'case-1',
        'local4': '219.218.158.30',
        'peer4': '219.218.158.31',
        'local6': '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8',
        'peer6': '2001:da8:7009:6100:7aaa:82ff:fe38:ed96',
        'udp_local': {'address': '219.218.158.30', 'port': 48170},
        'udp_peer': {'address': '219.218.158.31', 'port': 48171},
        'tcp_local': {'address': '219.218.158.30', 'port': 48172},
        'tcp_peer': {'address': '219.218.158.31', 'port': 48173},
    }
    bpf = build_bpf(cfg)
    for token in (
        '219.218.158.30',
        '219.218.158.31',
        '48170',
        '48171',
        '2001:da8:7009:6100:7aaa:82ff:fe38:f0d8',
        '48172',
        '48173',
        'src host',
        'dst port',
    ):
        require(token in bpf, 'SELFTEST_BPF')
    require('port 0' not in bpf and 'portrange' not in bpf, 'SELFTEST_BPF_WIDE')
    name = nft_table_name('case-1')
    require(
        re.fullmatch(r'm7_case_1_[0-9a-f]{6}', name) is not None, 'SELFTEST_NFT_NAME'
    )
    require('-' not in name and ' ' not in name, 'SELFTEST_NFT_UNSAFE')
    rules = family_rules(cfg, 'both')
    require(len(rules) == 2 and all('input' not in r for r in rules), 'SELFTEST_RULES')
    require(family_rules(cfg, 'none') == [], 'SELFTEST_NONE')
    try:
        family_rules(cfg, 'all')
        raise AssertionError('bad family accepted')
    except ValueError:
        pass
    for bad in ('../x', 'a b', '', 'x' * 49):
        require(not safe_case_id(bad), 'SELFTEST_CASE_ID')
    for bad in (
        {'job_id': 'j', 'source_port': 19999, 'bytes': 1, 'pace_bps': 0, 'family': 4},
        {'job_id': 'j', 'source_port': 20000, 'bytes': 0, 'pace_bps': 0, 'family': 4},
        {'job_id': 'j', 'source_port': 20000, 'bytes': 1, 'pace_bps': 1, 'family': 4},
        {
            'job_id': 'bad id',
            'source_port': 20000,
            'bytes': 1,
            'pace_bps': 0,
            'family': 4,
        },
    ):
        try:
            validate_job(bad)
            raise AssertionError('bad job accepted')
        except ValueError:
            pass
    validate_job(
        {
            'job_id': 'j_1',
            'source_port': 20000,
            'bytes': BULK_MAX,
            'pace_bps': 65536,
            'family': 6,
        }
    )
    require(len(b'M7NATIVEBULK0001') == 16, 'SELFTEST_LABEL')
    print('SELF_TEST_OK')


def main():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument('--agent')
    parser.add_argument('--owned')
    parser.add_argument('--backend')
    parser.add_argument('--client')
    parser.add_argument('--config')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.agent:
        cfg = validate_config(args.agent)
        return agent(cfg, args.agent)
    if args.owned:
        cfg = validate_config(args.owned)
        return owned(cfg, args.owned)
    if args.backend:
        require(args.config, 'HELPER_CONFIG_REQUIRED')
        cfg = validate_config(args.config)
        backend(cfg, args.backend)
        return 0
    if args.client:
        require(args.config, 'HELPER_CONFIG_REQUIRED')
        cfg = validate_config(args.config)
        try:
            client(cfg, json.loads(args.client))
            return 0
        except (ValueError, OSError, json.JSONDecodeError) as error:
            emit_locked(
                {'event': 'helper_failed', 'mode': 'client', 'reason': str(error)}
            )
            return 2
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, TypeError, OSError, subprocess.TimeoutExpired) as error:
        emit_locked(
            {'event': 'agent_failed', 'reason': str(error), 'case_id': STATE['case_id']}
        )
        raise SystemExit(2)
