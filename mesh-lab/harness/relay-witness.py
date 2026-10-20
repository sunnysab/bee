#!/usr/bin/env python3
"""Independent AF_PACKET witness of the routed-relay ciphertext hop.

One EIM/EIF/sequential double-NAT cell routes clientA -> NAT_A -> R -> B and back,
and this program watches the two R interfaces of that cell only. It proves the
relay hop carried *the same* ciphertext: for each direction and each counter 0..7
there must be exactly one ingress frame (from the NAT) and one egress frame (to the
other NAT) with equal payload length, equal SHA-256 over `payload[4:-16]` and an
egress TTL exactly one below its ingress TTL. Both the per-hop prefix (variable
bytes 0..3) and the trailing 16-byte HopTag are excluded from the digest, so the
hash pins the relay-visible Counter plus the end-to-end ciphertext/AEAD tag without
decrypting anything.

The witness observes R's two interfaces, not forwarding implementation ownership.
It does not resist malicious processes in the same namespace; the controlled harness
cross-checks kernel forwarding=0, actual Node forwarding and endpoint deliveries.

What it does not do, and cannot claim: it sends no packet, changes no interface,
holds no key, and never stores or prints a payload or ciphertext byte. Frames are
only collected inside one bounded window (13s inside a 14s alarm): collecting all
32 frames says that completion window was witnessed, not that an unbounded time
domain was clean, and a duplicate that arrives later than the short post-completion
drain is not witnessed. A routed-relay witness is not a public deployment: both
public permissions stay false, and this is not a mesh-protocol test.

Run it only inside R's own anonymous netns, joined from the harness that owns that
namespace, with both inode facts taken from the holders it already proved:

    MESH_LAB_NODE_NETNS_INODE=<R netns inode> MESH_LAB_PARENT_NETNS_INODE=<parent inode> \
      nsenter -t <R holder pid> -n \
      python3 mesh-lab/harness/relay-witness.py --capture

Joining R's namespace (rather than creating a fresh one) is what makes the own-inode
check meaningful: `unshare --net` here would witness an empty namespace instead.

The namespaces, addresses, interfaces and port are fixed constants below: not one
of them is configurable, so this program can never be pointed at another hop. The
guard (`--capture` only, before any raw socket exists) refuses an initial user
namespace, equal inode markers, or a process that is not inside the owned R netns;
that is BLOCKED with exit 2. Opening AF_PACKET without CAP_NET_RAW is also BLOCKED.
Only after the sockets are up does it print the one `ready` line, and it finishes
with the one `result` line.

`--self-test` checks the strict parser, the flow judgement, the digest and pairing
judges, the context guard and the report schema against synthetic frames. It opens
no socket, no namespace and no process, so it can never print a capture PASS.
"""
import argparse
import hashlib
import json
import os
import select
import signal
import socket
import struct
import sys
import time

SCENARIO_ID = 'relay_witness'
SCOPE = 'routed_relay_ciphertext_witness'

# The whole cell geometry is frozen here; nothing is read from argv or the
# environment except the two namespace inode facts the guard cross-checks.
IF_A = 'ra0'
IF_B = 'rb0'
R_A_ADDR = '192.168.170.10'  # R on ra0
R_B_ADDR = '192.168.171.10'  # R on rb0
NAT_A_PUBLIC = '192.168.170.2'
NAT_B_PUBLIC = '192.168.171.2'
RELAY_PORT = 47777

DIRECTIONS = ('A_to_B', 'B_to_A')
PHASES = ('ingress', 'egress')
COUNTERS = 8
PAIRS = len(DIRECTIONS) * COUNTERS  # 16
MAX_RECORDS = PAIRS * len(PHASES)  # 32 frames: one ingress and one egress per pair

ETH_LEN = 14
ETH_P_IP = 0x0800
ETH_P_ALL = 0x0003
PROTO_UDP = 17
DATA_PREFIX = 0x11
MIN_DATA = 44
MAX_DATA = 1200

MAX_CAPTURE = 4096  # hard bound on datagrams read from the two raw sockets
RECV_MAX = 65535  # hard bound on one recv
CAPTURE_WINDOW = 13.0  # the judged window; the alarm below is the last resort
ALARM = 14  # whole-process lifetime, so no select can block past the budget
# shortcut: a duplicate that lands later than this drain is not witnessed, upgrade if
# the harness needs late duplicates to FAIL instead of only bounding them
DRAIN = 0.25  # quiet window after the 32nd frame, so nearby extras/duplicates still land
MAX_ERRORS = 8
MAX_ERROR_LEN = 120

INITIAL_UID_MAP = [(0, 0, 4294967295)]
ENV_CHILD = 'MESH_LAB_NODE_NETNS_INODE'
ENV_PARENT = 'MESH_LAB_PARENT_NETNS_INODE'
EXIT = {'PASS': 0, 'FAIL': 1, 'BLOCKED': 2}
READY_KEYS = ('event', 'scenario_id', 'status')
RESULT_KEYS = ('event', 'scenario_id', 'status', 'scope', 'records', 'matched_pairs',
               'captured_data', 'errors', 'controlled_public_relay_test_allowed',
               'public_deployment_allowed', 'raw_bytes_logged')
RECORD_KEYS = ('direction', 'phase', 'counter', 'ttl', 'label', 'wire_len', 'sha256')


class Deadline(Exception):
    """The process-wide alarm fired, so the capture window is over."""


def alarm_handler(_signum, _frame):
    raise Deadline('signal alarm fired during capture')


def parse_uid_map(text):
    """(inside, outside, length) rows; a malformed file yields no rows, so it blocks."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and all(part.isdigit() for part in parts):
            rows.append(tuple(int(part) for part in parts))
    return rows


def uid_map_blocked(rows):
    return not rows or rows == INITIAL_UID_MAP


def netns_inode(pid='self'):
    try:
        link = os.readlink(f'/proc/{pid}/ns/net')
        return int(link[link.index('[') + 1:-1])
    except (OSError, ValueError, AttributeError):
        return None


def marker_inode(text):
    """One decimal namespace inode from the environment; anything else is missing."""
    if not isinstance(text, str) or not text.isdigit():
        return None
    return int(text) or None


def guard_verdict(uid_map, child_inode, parent_inode, own_inode):
    """The three facts that make this an owned, nested lab, as a problem list."""
    problems = []
    if uid_map_blocked(uid_map):
        problems.append(f'not in a nested user namespace (uid_map {uid_map!r})')
    if child_inode is None:
        problems.append(f'{ENV_CHILD} is missing or not a namespace inode')
    if parent_inode is None:
        problems.append(f'{ENV_PARENT} is missing or not a namespace inode')
    if child_inode is not None and child_inode == parent_inode:
        problems.append('the two inode markers are identical, so no namespace is owned')
    if own_inode is None:
        problems.append('cannot read the netns inode of this process')
    elif child_inode is not None and own_inode != child_inode:
        problems.append(f'own netns inode {own_inode:d} is not the owned R marker '
                        f'{child_inode:d}')
    return problems


def context_guard(env=None):
    env = os.environ if env is None else env
    try:
        with open('/proc/self/uid_map') as handle:
            uid_map = parse_uid_map(handle.read())
    except OSError:
        uid_map = []
    checks = {'uid_map': uid_map,
              'child_netns_inode': marker_inode(env.get(ENV_CHILD)),
              'parent_netns_inode': marker_inode(env.get(ENV_PARENT)),
              'own_netns_inode': netns_inode()}
    problems = guard_verdict(checks['uid_map'], checks['child_netns_inode'],
                             checks['parent_netns_inode'], checks['own_netns_inode'])
    return checks, problems


def parse_frame(raw):
    """Strict Ethernet/IPv4/UDP parse; ValueError on anything not provably whole.

    Only unfragmented IPv4 datagrams of exactly their declared length, carrying one
    UDP segment of exactly its declared length, reach the flow judgement. The IPv4
    and UDP checksums are not verified: the tuple plus the payload digest is the
    proof being made here, and a checksum would add nothing a witness can check.
    """
    if len(raw) < ETH_LEN + 20:
        raise ValueError('frame is shorter than the ethernet and IPv4 headers')
    ethertype = struct.unpack('>H', raw[12:14])[0]
    if ethertype != ETH_P_IP:
        raise ValueError(f'ethertype {ethertype:#06x} is not IPv4')
    ip = raw[ETH_LEN:]
    version_ihl = ip[0]
    if version_ihl >> 4 != 4:
        raise ValueError(f'IPv4 version {version_ihl >> 4:d} is not 4')
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20:
        raise ValueError(f'IPv4 header length {ihl:d} is below 20')
    total = struct.unpack('>H', ip[2:4])[0]
    # Trailing ethernet padding is not accepted either: these frames are far past the
    # 60-byte minimum, so a capture longer than the declared datagram means the frame
    # was rewritten, and a shorter one was truncated.
    if total != len(ip):
        raise ValueError(f'IPv4 total length {total:d} != {len(ip):d} captured bytes')
    if ihl > total:
        raise ValueError(f'IPv4 header length {ihl:d} exceeds total length {total:d}')
    flags_offset = struct.unpack('>H', ip[6:8])[0]
    if flags_offset & 0x3FFF:
        raise ValueError(f'fragment (flags/offset {flags_offset:#06x}) refused')
    if ip[9] != PROTO_UDP:
        raise ValueError(f'IPv4 protocol {ip[9]:d} is not UDP')
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    udp = ip[ihl:total]
    if len(udp) < 8:
        raise ValueError('UDP segment is shorter than its header')
    sport, dport, udp_len, _checksum = struct.unpack('>HHHH', udp[:8])
    if udp_len != len(udp):
        raise ValueError(f'UDP length {udp_len:d} != {len(udp):d} bytes of segment')
    return src, dst, sport, dport, udp[8:]


def classify_flow(iface, src, dst, sport, dport):
    """(direction, phase) for the four fixed hop tuples, or None for anything else.

    Ingress frames are addressed to R's own relay port, so only their source port
    is the NAT's (dynamic, never assumed). Egress frames leave R's relay port, so
    only their destination port is the NAT's.
    """
    if iface == IF_A:
        if src == NAT_A_PUBLIC and dst == R_A_ADDR and dport == RELAY_PORT:
            return 'A_to_B', 'ingress'
        if src == R_A_ADDR and sport == RELAY_PORT and dst == NAT_A_PUBLIC:
            return 'B_to_A', 'egress'
    elif iface == IF_B:
        if src == NAT_B_PUBLIC and dst == R_B_ADDR and dport == RELAY_PORT:
            return 'B_to_A', 'ingress'
        if src == R_B_ADDR and sport == RELAY_PORT and dst == NAT_B_PUBLIC:
            return 'A_to_B', 'egress'
    return None


def data_fields(payload):
    """(ttl, label, counter, digest) of one relay-visible DATA frame; ValueError if invalid."""
    if not MIN_DATA <= len(payload) <= MAX_DATA:
        raise ValueError(f'DATA length {len(payload):d} is outside {MIN_DATA:d}..{MAX_DATA:d}')
    ttl, label = payload[1], struct.unpack('>H', payload[2:4])[0]
    if ttl == 0 or label == 0:
        raise ValueError('DATA ttl or label is zero')
    counter = struct.unpack('>Q', payload[4:12])[0]
    # Bytes 0..3 are the per-hop prefix and the last 16 bytes are the HopTag: both
    # change on the wire, so the digest covers only Counter plus the E2E ciphertext.
    return ttl, label, counter, hashlib.sha256(payload[4:-16]).hexdigest()


def frame_record(raw, iface):
    """('data', record) | ('ignored', reason) | ('error', reason) for one captured frame."""
    try:
        src, dst, sport, dport, payload = parse_frame(raw)
    except ValueError:
        # Not provably whole IPv4/UDP, so it is never judged as data. Real loss on a
        # fixed tuple still surfaces as a missing pair; junk on the port cannot FAIL.
        return 'ignored', 'not a whole IPv4/UDP frame'
    flow = classify_flow(iface, src, dst, sport, dport)
    if flow is None:
        return 'ignored', 'not one of the four fixed hop tuples'
    # Cookie, control and STUN frames share this port, so only a DATA prefix is data.
    if not payload or payload[0] != DATA_PREFIX:
        return 'ignored', 'non-DATA payload on a fixed hop tuple'
    try:
        ttl, label, counter, digest = data_fields(payload)
    except ValueError as exc:
        return 'error', f'{iface} {flow[0]} {flow[1]} DATA refused: {exc}'
    if counter >= COUNTERS:
        return 'error', f'{iface} {flow[0]} counter {counter:d} is outside 0..{COUNTERS - 1:d}'
    return 'data', {'direction': flow[0], 'phase': flow[1], 'counter': counter,
                    'ttl': ttl, 'label': label, 'wire_len': len(payload), 'sha256': digest}


def judge(records):
    """Every (direction, counter) needs exactly one ingress and one matching egress frame."""
    errors = []
    by_key = {}
    for record in records:
        direction, phase = record.get('direction'), record.get('phase')
        counter = record.get('counter')
        if direction not in DIRECTIONS or phase not in PHASES:
            errors.append(f'record has unknown direction/phase {direction!r}/{phase!r}')
            continue
        if type(counter) is not int or not 0 <= counter < COUNTERS:
            errors.append(f'{direction} {phase} counter {counter!r} is outside '
                          f'0..{COUNTERS - 1:d}')
            continue
        key = (direction, phase, counter)
        if key in by_key:
            errors.append(f'duplicate {direction} {phase} counter {counter:d}')
            continue
        by_key[key] = record
    matched = 0
    for direction in DIRECTIONS:
        for counter in range(COUNTERS):
            ingress = by_key.get((direction, 'ingress', counter))
            egress = by_key.get((direction, 'egress', counter))
            if ingress is None or egress is None:
                errors.append(f'missing {direction} counter {counter:d} pair')
                continue
            if ingress['sha256'] != egress['sha256']:
                errors.append(f'{direction} counter {counter:d} digest differs between hops')
            elif ingress['wire_len'] != egress['wire_len']:
                errors.append(f'{direction} counter {counter:d} wire length differs between hops')
            elif egress['ttl'] != ingress['ttl'] - 1:
                errors.append(f'{direction} counter {counter:d} ttl {egress["ttl"]:d} is not '
                              f'{ingress["ttl"]:d} - 1')
            else:
                matched += 1
    return matched, errors


def bound(messages):
    """At most MAX_ERRORS deduplicated ASCII messages, each within MAX_ERROR_LEN."""
    kept = []
    for message in messages:
        text = message.encode('ascii', 'replace').decode('ascii')[:MAX_ERROR_LEN]
        if text not in kept:
            kept.append(text)
    if len(kept) > MAX_ERRORS:
        kept = kept[:MAX_ERRORS - 1] + ['additional errors suppressed']
    return kept


def result_record(status, records, matched, errors):
    return {'event': 'result', 'scenario_id': SCENARIO_ID, 'status': status,
            'scope': SCOPE, 'records': records, 'matched_pairs': matched,
            'captured_data': len(records), 'errors': errors,
            'controlled_public_relay_test_allowed': False,
            'public_deployment_allowed': False, 'raw_bytes_logged': False}


def open_listeners(names):
    """One bidirectional AF_PACKET listener per fixed interface, or (None, reason).

    Every failure closes whatever was already opened, so a BLOCKED result never leaves
    a raw socket behind.
    """
    if not hasattr(socket, 'AF_PACKET'):
        return None, 'AF_PACKET is unavailable on this platform'
    listeners = {}
    for name in names:
        sock = None
        try:
            socket.if_nametoindex(name)
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            # ETH_P_ALL includes Linux's outgoing packet tap; ETH_P_IP sees ingress only.
            # Strict IPv4/UDP/tuple parsing below still filters every bounded capture.
            sock.bind((name, 0))
            # Every recv is bounded twice: select never waits forever, and a spurious
            # readiness still cannot block longer than this.
            sock.settimeout(1.0)
        except OSError as exc:
            if sock is not None:
                sock.close()
            for held in listeners.values():
                held.close()
            detail = exc.strerror or exc
            return None, f'AF_PACKET on {name} is unavailable: {detail}'
        listeners[name] = sock
    return listeners, None


def read_one(state, iface, sock):
    """Account one datagram; False ends the capture with a recorded error.

    The `seen` key set is what bounds the record list at MAX_RECORDS, so a repeat of
    an already counted frame is an error instead of a 33rd record.
    """
    if state['captured'] >= MAX_CAPTURE:
        state['errors'].append(f'capture bound of {MAX_CAPTURE:d} frames exceeded')
        return False
    try:
        raw = sock.recv(RECV_MAX)
    except TimeoutError:
        return True  # spurious readiness: no frame, nothing counted, capture continues
    except OSError as exc:
        state['errors'].append(f'recv on {iface} failed: {exc.strerror or exc}')
        return False
    if not raw:
        state['errors'].append(f'capture socket on {iface} reached end of stream')
        return False
    state['captured'] += 1
    kind, value = frame_record(raw, iface)
    if kind == 'ignored':
        return True
    if kind == 'error':
        state['errors'].append(value)
        return False
    key = (value['direction'], value['phase'], value['counter'])
    if key in state['seen']:
        state['errors'].append(f'duplicate {key[0]} {key[1]} counter {key[2]:d}')
        return False
    state['seen'].add(key)
    state['records'].append(value)
    if len(state['records']) == MAX_RECORDS:
        state['quiet_until'] = time.monotonic() + DRAIN
    return True


def collect(state, listeners):
    """Read until the frame set is complete plus a quiet drain, or the window ends."""
    deadline = time.monotonic() + CAPTURE_WINDOW
    sockets = list(listeners.items())
    while True:
        now = time.monotonic()
        if state['quiet_until'] is not None:
            # The set is complete: only the short drain is left, so a full window here
            # is not a missing frame and must not be filed as one.
            if now >= state['quiet_until'] or now >= deadline:
                return
        elif now >= deadline:
            state['errors'].append('capture window closed before the frame set was complete')
            return
        window = deadline - now
        if state['quiet_until'] is not None:
            window = min(window, state['quiet_until'] - now)
        try:
            ready, _, _ = select.select([sock for _name, sock in sockets], [], [], window)
        except InterruptedError:
            continue  # the alarm handler turned a select into an interrupted call
        except OSError as exc:
            state['errors'].append(f'select failed: {exc.strerror or exc}')
            return
        for name, sock in sockets:
            if sock in ready and not read_one(state, name, sock):
                return


def capture(env=None):
    """Guard, open, then witness. The 14s alarm covers the whole process, not only select."""
    listeners = {}
    state = {'records': [], 'seen': set(), 'errors': [], 'captured': 0, 'quiet_until': None}
    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(ALARM)
    try:
        problems = context_guard(env)[1]
        if problems:
            return result_record('BLOCKED', [], 0, bound(problems))
        opened, reason = open_listeners((IF_A, IF_B))
        if opened is None:
            return result_record('BLOCKED', [], 0, bound([reason]))
        listeners = opened
        print(json.dumps({'event': 'ready', 'scenario_id': SCENARIO_ID, 'status': 'PASS'}),
              flush=True)
        collect(state, listeners)
    except Deadline as exc:
        state['errors'].append(str(exc))
    finally:
        signal.alarm(0)
        for sock in listeners.values():
            sock.close()
    matched, pair_errors = judge(state['records'])
    errors = bound(state['errors'] + pair_errors)
    # 16 matched pairs already imply all 32 frames: one ingress and one egress each.
    status = 'PASS' if not errors and matched == PAIRS else 'FAIL'
    return result_record(status, state['records'], matched, errors)


def build_frame(src, sport, dst, dport, payload):
    """One whole ethernet/IPv4/UDP frame as AF_PACKET would deliver it (self-test only)."""
    ip_len = 20 + 8 + len(payload)
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, ip_len, 0x1234, 0, 64, PROTO_UDP, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    udp = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload
    return b'\x02' * 6 + b'\x04' * 6 + struct.pack('>H', ETH_P_IP) + ip + udp


def build_data(counter=0, cipher=b'\xaa' * 32, tag=b'\xbb' * 16, ttl=3, label=7,
               prefix=DATA_PREFIX):
    """One relay-visible DATA payload: prefix, ttl, label, counter, ciphertext, HopTag."""
    return (bytes([prefix, ttl]) + struct.pack('>H', label) + struct.pack('>Q', counter)
            + cipher + tag)


def patched(frame, offset, replacement):
    buffer = bytearray(frame)
    buffer[offset:offset + len(replacement)] = replacement
    return bytes(buffer)


def self_test():
    checks = []

    def check(name, condition):
        checks.append((name, bool(condition)))

    data = build_data(counter=0)
    frame = build_frame(NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, data)

    # The four fixed tuples, and the digest the relay hop has to preserve.
    kind, ingress = frame_record(frame, IF_A)
    check('accepts_a_to_b_ingress', kind == 'data' and ingress['direction'] == 'A_to_B'
          and ingress['phase'] == 'ingress')
    check('records_counter_ttl_label', ingress['counter'] == 0 and ingress['ttl'] == 3
          and ingress['label'] == 7)
    check('records_wire_len', ingress['wire_len'] == len(data))
    check('digest_is_plain_sha256_of_counter_and_ciphertext',
          ingress['sha256'] == hashlib.sha256(data[4:-16]).hexdigest())
    check('record_schema_is_fixed', tuple(ingress) == RECORD_KEYS)
    from unittest.mock import Mock, patch

    with patch.object(socket, 'if_nametoindex', return_value=1), \
            patch.object(socket, 'socket', side_effect=lambda *_args: Mock()) as factory:
        taps, error = open_listeners((IF_A, IF_B))
        check('outgoing_packet_tap_is_enabled', error is None and len(taps) == 2
              and all(call.args == (socket.AF_PACKET, socket.SOCK_RAW,
                                    socket.htons(ETH_P_ALL))
                      for call in factory.call_args_list))
        for tap in taps.values():
            tap.close()

    egress = build_frame(R_B_ADDR, RELAY_PORT, NAT_B_PUBLIC, 49153, build_data(counter=0, ttl=2))
    kind, hop = frame_record(egress, IF_B)
    check('accepts_a_to_b_egress', kind == 'data' and hop['direction'] == 'A_to_B'
          and hop['phase'] == 'egress')
    check('same_ciphertext_same_digest', hop['sha256'] == ingress['sha256'])
    reverse = build_frame(NAT_B_PUBLIC, 49153, R_B_ADDR, RELAY_PORT, build_data(counter=0, ttl=5))
    kind, back = frame_record(reverse, IF_B)
    check('accepts_b_to_a_ingress', kind == 'data' and back['direction'] == 'B_to_A'
          and back['phase'] == 'ingress')
    returned = build_frame(R_A_ADDR, RELAY_PORT, NAT_A_PUBLIC, 49152, build_data(counter=0, ttl=4))
    kind, back = frame_record(returned, IF_A)
    check('accepts_b_to_a_egress', kind == 'data' and back['direction'] == 'B_to_A'
          and back['phase'] == 'egress')

    # HopTag and per-hop prefix are excluded; the ciphertext is not.
    check('tag_stripped_from_digest',
          data_fields(build_data(counter=0, tag=b'\xcc' * 16))[3] == ingress['sha256'])
    check('prefix_stripped_from_digest',
          data_fields(build_data(counter=0, ttl=9))[3] == ingress['sha256'])
    other = data_fields(build_data(counter=0, cipher=b'\xad' * 32))[3]
    check('same_length_other_ciphertext_other_digest', other != ingress['sha256'])
    check('counter_in_digest', data_fields(build_data(counter=1))[3] != ingress['sha256'])

    def refused(candidate, iface=IF_A):
        return frame_record(candidate, iface)[0] != 'data'

    def rejected(candidate, iface=IF_A):
        return frame_record(candidate, iface)[0] == 'error'

    def ignored(candidate, iface=IF_A):
        return frame_record(candidate, iface)[0] == 'ignored'

    # A frame that is not provably whole IPv4/UDP, or that sits on another tuple, is
    # never judged as data. Both are skipped without an error, so unrelated traffic on
    # the pair cannot FAIL the witness; real loss still shows up as a missing pair.
    refused_cases = [
        ('refuse_ip_total_length_mismatch',
         patched(frame, ETH_LEN + 2, struct.pack('>H', 999)), IF_A),
        ('refuse_trailing_extra_bytes', frame + b'\x00\x00', IF_A),
        ('refuse_truncated_frame', frame[:ETH_LEN + 10], IF_A),
        ('refuse_more_fragments_flag',
         patched(frame, ETH_LEN + 6, struct.pack('>H', 0x2000)), IF_A),
        ('refuse_fragment_offset',
         patched(frame, ETH_LEN + 6, struct.pack('>H', 0x0001)), IF_A),
        ('refuse_non_udp_protocol', patched(frame, ETH_LEN + 9, b'\x06'), IF_A),
        ('refuse_short_udp_length',
         patched(frame, ETH_LEN + 20 + 4, struct.pack('>H', 7)), IF_A),
        ('refuse_udp_length_with_extra_payload',
         patched(frame, ETH_LEN + 20 + 4, struct.pack('>H', 8 + len(data) - 1)), IF_A),
        ('refuse_short_ihl', patched(frame, ETH_LEN, b'\x44'), IF_A),
        ('refuse_non_ipv4_ethertype', patched(frame, 12, struct.pack('>H', 0x86DD)), IF_A),
        ('refuse_wrong_relay_port',
         build_frame(NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT + 1, data), IF_A),
        ('refuse_private_client_address',
         build_frame('10.77.0.2', 49152, R_A_ADDR, RELAY_PORT, data), IF_A),
        ('refuse_non_data_payload_on_relay_tuple',
         build_frame(NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT,
                     build_data(counter=0, prefix=ord('M'))), IF_A),
        ('refuse_wrong_interface', frame, IF_B),
    ]
    for name, candidate, iface in refused_cases:
        check(name, refused(candidate, iface))
    check('wrong_interface_is_silently_ignored', ignored(frame, IF_B))
    check('junk_frame_is_silently_ignored', ignored(frame[:ETH_LEN + 10]))

    # DATA that claims the fixed tuple must be exact: these are the relay's own frames.
    check('rejects_data_below_min_length', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, build_data(counter=0, cipher=b'\xaa' * 15))))
    check('rejects_data_above_max_length', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT,
        build_data(counter=0, cipher=b'\xaa' * (MAX_DATA - 11)))))
    check('rejects_zero_ttl', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, build_data(counter=0, ttl=0))))
    check('rejects_zero_label', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, build_data(counter=0, label=0))))
    check('rejects_counter_outside_window', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, build_data(counter=COUNTERS))))
    check('rejects_high_counter', rejected(build_frame(
        NAT_A_PUBLIC, 49152, R_A_ADDR, RELAY_PORT, build_data(counter=2 ** 64 - 1))))

    def full_records():
        rows = []
        for direction in DIRECTIONS:
            for counter in range(COUNTERS):
                digest = hashlib.sha256(bytes([counter]) * 32).hexdigest()
                for phase, ttl in (('ingress', 6), ('egress', 5)):
                    rows.append({'direction': direction, 'phase': phase, 'counter': counter,
                                 'ttl': ttl, 'label': 7, 'wire_len': 60, 'sha256': digest})
        return rows

    rows = full_records()
    matched, errors = judge(rows)
    check('judge_accepts_full_matrix', matched == PAIRS == 16 and not errors)
    check('judge_counts_every_pair', len(rows) == MAX_RECORDS == 32)
    check('judge_rejects_duplicate', judge(rows + [rows[0]])[1] != [])
    short_matched, short_errors = judge(rows[1:])
    check('judge_rejects_missing_pair', short_matched < PAIRS and short_errors != [])
    broken = [dict(row) for row in rows]
    broken[1]['ttl'] = 6
    check('judge_rejects_ttl_not_one_below', judge(broken)[1] != [])
    broken = [dict(row) for row in rows]
    broken[1]['sha256'] = '0' * 64
    check('judge_rejects_wrong_digest', judge(broken)[1] != [])
    broken = [dict(row) for row in rows]
    broken[1]['wire_len'] = 61
    check('judge_rejects_length_mismatch', judge(broken)[1] != [])
    broken = [dict(row) for row in rows]
    broken[0]['counter'] = COUNTERS
    check('judge_rejects_out_of_window_counter', judge(broken)[1] != [])

    nested = [(0, 1000, 1)]
    check('guard_blocks_initial_uid_map', guard_verdict(INITIAL_UID_MAP, 5, 4, 5) != [])
    check('guard_blocks_empty_uid_map', guard_verdict([], 5, 4, 5) != [])
    check('guard_blocks_identical_inode_markers', guard_verdict(nested, 5, 5, 5) != [])
    check('guard_blocks_foreign_namespace', guard_verdict(nested, 5, 4, 9) != [])
    check('guard_blocks_missing_marker', guard_verdict(nested, None, 4, 5) != [])
    check('guard_accepts_owned_nested_netns', guard_verdict(nested, 5, 4, 5) == [])
    check('marker_parser_refuses_non_decimal',
          marker_inode('0x1f') is None and marker_inode('') is None and marker_inode('7') == 7)
    check('uid_map_parser_ignores_non_numeric_rows',
          parse_uid_map('0 1000 1\nnot a map here\n') == [(0, 1000, 1)])

    sample = result_record('PASS', [], 0, [])
    check('result_schema_is_fixed', tuple(sample) == RESULT_KEYS)
    check('result_blocks_public_use',
          sample['controlled_public_relay_test_allowed'] is False
          and sample['public_deployment_allowed'] is False
          and sample['raw_bytes_logged'] is False)
    check('ready_schema_is_fixed', READY_KEYS == ('event', 'scenario_id', 'status'))
    check('result_never_carries_a_payload_key',
          not any('payload' in key or 'ciphertext' in key for key in sample))
    check('only_pass_exits_zero',
          EXIT['PASS'] == 0 and EXIT['FAIL'] == 1 and EXIT['BLOCKED'] == 2)
    check('bounds_are_consistent', MAX_RECORDS == 32 and PAIRS == 16 and MAX_CAPTURE == 4096
          and ALARM == 14 and MIN_DATA == 44 and MAX_DATA == 1200)
    check('errors_are_bounded_and_ascii',
          len(bound([f'error {index:d}' for index in range(50)])) <= MAX_ERRORS
          and all(message.isascii() for message in bound(['x' * 400])))

    failed = [name for name, ok in checks if not ok]
    if failed:
        print('SELF_TEST FAIL ' + ','.join(failed), flush=True)
        return 1
    print(f'SELF_TEST PASS checks={len(checks):d}', flush=True)
    return 0


def main(argv):
    parser = argparse.ArgumentParser(
        description='independent AF_PACKET witness of the routed relay ciphertext hop')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true',
                      help='pure parse/digest/pairing checks; no socket, namespace or process')
    mode.add_argument('--capture', action='store_true',
                      help='witness the fixed ra0/rb0 hop and print one result line')
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    result = capture()
    print(json.dumps(result), flush=True)
    return EXIT[result['status']]


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
