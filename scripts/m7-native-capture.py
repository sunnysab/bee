#!/usr/bin/env python3
"""Offline extraction of Mesh DATA counters from TCP carriers in physical pcap."""

import argparse
import json
import pathlib
import struct
import sys
import tempfile

MAX_PCAP, MAX_STREAM = 64 * 1024 * 1024, 16 * 1024 * 1024
MIN_FRAME, MAX_FRAME = 28, 1474


class CaptureError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise CaptureError(message)


def _add_segment(flow, start, data):
    if not data:
        return
    end = start + len(data)
    need(end <= MAX_STREAM, 'TCP_STREAM_TOO_LARGE')
    segments = flow['segments']
    i = 0
    while i < len(segments) and segments[i][1] <= start:
        i += 1
    j = i
    while j < len(segments) and segments[j][0] < end:
        j += 1
    if i == j:
        segments.insert(i, (start, end, bytes(data)))
        return
    old = segments[i:j]
    low, high = min(start, old[0][0]), max(end, old[-1][1])
    combined = bytearray(high - low)
    for seg_start, seg_end, body in old:
        overlap_start, overlap_end = max(seg_start, start), min(seg_end, end)
        if overlap_start < overlap_end:
            need(
                body[overlap_start - seg_start : overlap_end - seg_start]
                == data[overlap_start - start : overlap_end - start],
                'TCP_RETRANSMISSION_MISMATCH',
            )
        combined[seg_start - low : seg_end - low] = body
    combined[start - low : end - low] = data
    segments[i:j] = [(low, high, bytes(combined))]


def _assemble(flow):
    segments = flow['segments']
    if not segments:
        return b''
    need(segments[0][0] == 0, 'TCP_STREAM_GAP')
    output, end = bytearray(), 0
    for start, segment_end, body in segments:
        need(start == end, 'TCP_STREAM_GAP')
        output.extend(body)
        end = segment_end
    return bytes(output)


def _tcp_packet(packet):
    need(len(packet) >= 14, 'ETHERNET_SHORT')
    kind, ip = int.from_bytes(packet[12:14], 'big'), 14
    for _ in range(2):
        if kind not in (0x8100, 0x88A8):
            break
        need(len(packet) >= ip + 4, 'VLAN_SHORT')
        kind, ip = int.from_bytes(packet[ip + 2 : ip + 4], 'big'), ip + 4
    if kind == 0x0800:
        need(len(packet) >= ip + 20, 'IP4_SHORT')
        ihl = (packet[ip] & 15) * 4
        need(ihl >= 20 and len(packet) >= ip + ihl, 'IP4_HEADER')
        total = int.from_bytes(packet[ip + 2 : ip + 4], 'big')
        need(total >= ihl and ip + total <= len(packet), 'IP4_LENGTH')
        if packet[ip + 9] != 6:
            return None
        family, tcp, end = 4, ip + ihl, ip + total
        source, destination = packet[ip + 12 : ip + 16], packet[ip + 16 : ip + 20]
    elif kind == 0x86DD:
        need(len(packet) >= ip + 40, 'IP6_SHORT')
        if packet[ip + 6] != 6:
            return None
        length = int.from_bytes(packet[ip + 4 : ip + 6], 'big')
        need(ip + 40 + length <= len(packet), 'IP6_LENGTH')
        family, tcp, end = 6, ip + 40, ip + 40 + length
        source, destination = packet[ip + 8 : ip + 24], packet[ip + 24 : ip + 40]
    else:
        return None
    need(end >= tcp + 20, 'TCP_SHORT')
    header = (packet[tcp + 12] >> 4) * 4
    need(header >= 20 and tcp + header <= end, 'TCP_HEADER')
    source_port, destination_port, sequence = struct.unpack_from('>HHI', packet, tcp)
    return (
        family,
        source,
        destination,
        source_port,
        destination_port,
        sequence,
        packet[tcp + 13],
        packet[tcp + header : end],
    )


def _parse_frames(flow, payload, records):
    position = 0
    while position < len(payload):
        need(position + 2 <= len(payload), 'MESH_PREFIX_TRUNCATED')
        length = int.from_bytes(payload[position : position + 2], 'big')
        need(MIN_FRAME <= length <= MAX_FRAME, 'MESH_FRAME_LENGTH')
        position += 2
        need(position + length <= len(payload), 'MESH_FRAME_TRUNCATED')
        frame = payload[position : position + length]
        position += length
        if frame[0] in (0x11, 0x12):
            label, counter = struct.unpack_from('>HQ', frame, 2)
            records.append(
                {
                    'family': flow['family'],
                    'source_port': flow['source_port'],
                    'destination_port': flow['destination_port'],
                    'label': label,
                    'counter': counter,
                    'mesh_bytes': length,
                }
            )


def tcp_data(path: pathlib.Path) -> dict:
    path = pathlib.Path(path)
    need(path.stat().st_size <= MAX_PCAP, 'PCAP_SIZE')
    data = path.read_bytes()
    need(24 <= len(data) <= MAX_PCAP, 'PCAP_SIZE')
    need(data[:4] == b'\xd4\xc3\xb2\xa1', 'PCAP_MAGIC')
    need(struct.unpack_from('<I', data, 20)[0] == 1, 'NON_ETHERNET_CAPTURE')
    flows, by_tuple, records, packets, offset = {}, {}, [], 0, 24
    while offset < len(data):
        need(offset + 16 <= len(data), 'PCAP_RECORD')
        _, _, length, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        need(length == original and offset + length <= len(data), 'PCAP_TRUNCATED')
        packet = data[offset : offset + length]
        offset += length
        packets += 1
        info = _tcp_packet(packet)
        if info is None:
            continue
        (
            family,
            source,
            destination,
            source_port,
            destination_port,
            sequence,
            flags,
            payload,
        ) = info
        key = (family, source, destination, source_port, destination_port)
        if flags & 0x02:
            flow_key = key + (sequence,)
            flow = flows.get(flow_key)
            if flow is None:
                flow = {
                    'family': family,
                    'source_port': source_port,
                    'destination_port': destination_port,
                    'isn': sequence,
                    'segments': [],
                }
                flows[flow_key] = flow
                by_tuple.setdefault(key, []).append(flow)
            if payload:
                _add_segment(flow, 0, payload)
        elif payload:
            candidates = by_tuple.get(key)
            need(candidates is not None, 'TCP_PAYLOAD_WITHOUT_SYN')
            selected = None
            for flow in reversed(candidates):
                relative = (sequence - (flow['isn'] + 1)) & 0xFFFFFFFF
                if relative + len(payload) <= MAX_STREAM:
                    selected = (flow, relative)
                    break
            need(selected is not None, 'TCP_PAYLOAD_WITHOUT_SYN')
            _add_segment(selected[0], selected[1], payload)
    unique_bytes, streams = 0, 0
    for flow in flows.values():
        if not flow['segments']:
            continue
        streams += 1
        payload = _assemble(flow)
        unique_bytes += len(payload)
        _parse_frames(flow, payload, records)
    return {
        'packets': packets,
        'streams': streams,
        'data': records,
        'tcp_unique_payload_bytes': unique_bytes,
    }


def _pcap(frames):
    output = bytearray(
        b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiIII', 2, 4, 0, 0, 65535, 1)
    )
    for frame in frames:
        output += struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame
    return bytes(output)


def _mesh_frame(kind, length, label=0, counter=0):
    frame = bytearray([kind]) + bytearray(length - 1)
    if kind in (0x11, 0x12):
        struct.pack_into('>HQ', frame, 2, label, counter)
    return bytes(frame)


def _packet(sequence, flags, payload=b''):
    tcp = (
        struct.pack(
            '>HHIIHHHH', 40000, 50000, sequence, 0, (5 << 12) | flags, 65535, 0, 0
        )
        + payload
    )
    ip = struct.pack(
        '>BBHHHBBH4s4s',
        0x45,
        0,
        20 + len(tcp),
        0,
        0x4000,
        64,
        6,
        0,
        b'\x0a\x00\x00\x01',
        b'\x0a\x00\x00\x02',
    )
    return (
        b'\x02\x00\x00\x00\x00\x02'
        + b'\x02\x00\x00\x00\x00\x01'
        + b'\x08\x00'
        + ip
        + tcp
    )


def _run_self_test(pcap_bytes):
    with tempfile.TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / 'self-test.pcap'
        path.write_bytes(pcap_bytes)
        return tcp_data(path)


def _expect_error(pcap_bytes, message):
    try:
        _run_self_test(pcap_bytes)
    except CaptureError as error:
        assert str(error) == message
    else:
        raise AssertionError('accepted: ' + message)


def _self_test():
    isn = 0xFFFFFF00
    stream = (
        struct.pack('>H', 300)
        + _mesh_frame(0x11, 300, 77, 123456)
        + struct.pack('>H', 28)
        + _mesh_frame(0x02, 28)
    )
    pcap = _pcap(
        [
            _packet(isn, 0x02),
            _packet((isn + 1 + 280) & 0xFFFFFFFF, 0x18, stream[280:]),
            _packet((isn + 1 + 280) & 0xFFFFFFFF, 0x18, stream[280:]),
            _packet((isn + 1) & 0xFFFFFFFF, 0x18, stream[:100]),
            _packet((isn + 1 + 100) & 0xFFFFFFFF, 0x18, stream[100:280]),
        ]
    )
    result = _run_self_test(pcap)
    assert result['packets'] == 5 and result['streams'] == 1
    assert result['tcp_unique_payload_bytes'] == len(stream)
    assert result['data'] == [
        {
            'family': 4,
            'source_port': 40000,
            'destination_port': 50000,
            'label': 77,
            'counter': 123456,
            'mesh_bytes': 300,
        }
    ]
    _expect_error(
        _pcap(
            [
                _packet(1000, 0x02),
                _packet(1001, 0x18, b'A' * 20),
                _packet(1011, 0x18, b'B' * 20),
            ]
        ),
        'TCP_RETRANSMISSION_MISMATCH',
    )
    _expect_error(
        _pcap([_packet(1000, 0x18, b'\x00\x1c' + b'x' * 28)]), 'TCP_PAYLOAD_WITHOUT_SYN'
    )
    _expect_error(
        _pcap([_packet(1000, 0x02), _packet(1001, 0x18, b'\x00')]),
        'MESH_PREFIX_TRUNCATED',
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('path', nargs='?', type=pathlib.Path)
    args = parser.parse_args()
    if args.self_test:
        _self_test()
        print('self-test: ok')
        return 0
    if args.path is None:
        parser.error('a pcap path is required unless --self-test is used')
    try:
        print(json.dumps(tcp_data(args.path), sort_keys=True))
    except (CaptureError, OSError) as error:
        print('error: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
