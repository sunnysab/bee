#!/usr/bin/env python3
"""Shared punch loop and packet classification.

Extracted so the reference implementation and the metrics runner cannot drift
apart on the one rule that matters: which incoming packets count as "the peer".

The peer is identified by payload tag AND source IP. The source PORT is never a
criterion: under ADM/EDM the peer's external port differs per destination, so the
port STUN advertised is not the port its packets leave from. Classifying by port
rejects genuinely working paths (this mistake produced a false "ADM/EIF fails").
"""
import ipaddress
import time

MAGIC = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
SIDES = ('A', 'B')


def challenge(side, nonce):
    return f'{side}:{nonce}'.encode('ascii')


def valid_mapping(peer):
    if not isinstance(peer, dict):
        return False
    ip, port, nonce = (peer.get(name) for name in ('ip', 'port', 'nonce'))
    if not isinstance(ip, str) or len(ip) > 15:
        return False
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return (type(port) is int and 1 <= port <= 65535 and isinstance(nonce, str)
            and 0 < len(nonce) <= 128 and nonce.isascii())


def verified_peer_packet(data, src, side, peer):
    """Verify the challenge and the source address of the received UDP tuple."""
    if side not in SIDES or not valid_mapping(peer):
        return False
    other = 'B' if side == 'A' else 'A'
    return (isinstance(src, tuple) and len(src) == 2 and src[0] == peer['ip']
            and type(src[1]) is int and 1 <= src[1] <= 65535
            and peer.get('side', other) == other and data == challenge(other, peer['nonce']))


def is_from_peer(data, src, peer_tag, peer_ip):
    return bool(data) and data[:1] == peer_tag and src[0] == peer_ip


def measure(sock, target, my_tag, peer_tag, interval=0.005, duration=12.0, barrier=0.0):
    """Punch at a fixed rate and report establishment / survival / gap.

    Sends packets carrying `my_tag` and counts only packets carrying `peer_tag`
    from the peer's IP. Non-blocking receive with a fixed send interval, so the
    counts are a real delivery signal instead of reflecting recvfrom timeouts.
    """
    while barrier and time.time() < barrier:
        time.sleep(0.001)

    sock.setblocking(False)
    sent = recv = 0
    recv_times = []
    seen_srcs = {}
    t0 = time.time()
    next_send = t0
    while time.time() - t0 < duration:
        now = time.time()
        if now >= next_send:
            sock.sendto(b'%s%d' % (my_tag, sent), target)
            sent += 1
            next_send += interval
        while True:
            try:
                d, src = sock.recvfrom(2048)
            except BlockingIOError:
                break
            if not is_from_peer(d, src, peer_tag, target[0]):
                continue
            recv += 1
            recv_times.append(time.time() - t0)
            seen_srcs[src] = seen_srcs.get(src, 0) + 1
        time.sleep(0.0002)

    gaps = [b - x for x, b in zip(recv_times, recv_times[1:])]
    est = recv_times[0] if recv_times else None
    return {
        'established': bool(recv_times),
        'establish_ms': round(est * 1000, 1) if est is not None else None,
        'sent': sent,
        'recv': recv,
        'survival': round(recv / sent, 4) if sent else None,
        'max_gap_ms': round(max(gaps) * 1000, 1) if gaps else None,
        'median_gap_ms': round(sorted(gaps)[len(gaps) // 2] * 1000, 1) if gaps else None,
        'peer_source_ports': sorted(seen_srcs),
    }
