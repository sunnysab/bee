import socket, struct, subprocess, sys
family = int(sys.argv[1], 0)
def attr(t, v):
    n = 4 + len(v)
    return struct.pack('=HH', n, t) + v + bytes(-n % 4)
def u32(v): return struct.pack('=I', v)
def req(cmd, attrs=b''):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as s:
        s.settimeout(5)
        body = struct.pack('=BBH', cmd, 1, 0) + attrs
        s.sendto(struct.pack('=IHHII', 16 + len(body), family, 5, 1, 0) + body, (0, 0))
        msg = s.recv(4096)
    assert struct.unpack_from('=H', msg, 4)[0] == 2, msg
    rc = struct.unpack_from('=i', msg, 16)[0]
    assert rc == 0, (cmd, rc)
assert req(2, attr(2, u32(7)) + attr(3, bytes(32))) is None
req(7, attr(2, u32(7)) + attr(7, b'\x01'))
payload = bytes(range(36))
udp = struct.pack('!HHHH', 12345, 23456, 44, 0) + payload
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 64, 1, 0, 64, 17, 0, socket.inet_aton('10.1.0.2'), socket.inet_aton('10.1.0.1'))
total = sum(struct.unpack('!10H', ip)); total = (total & 0xffff) + (total >> 16)
checksum = (~((total & 0xffff) + (total >> 16))) & 0xffff
packet = ip[:10] + struct.pack('!H', checksum) + ip[12:] + udp
frame = b'BEED' + struct.pack('!IHH', 7, 0, len(packet)) + packet
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind(('127.0.0.1', 0)); outer.settimeout(3)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver.bind(('10.1.0.1', 23456)); receiver.settimeout(3)
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as capture:
    capture.bind(('bee0', 0)); capture.settimeout(3)
    before = int(open('/sys/class/net/bee0/statistics/rx_packets').read())
    req(10, attr(21, u32(outer.fileno())))
    def data():
        sender.sendto(frame, outer.getsockname())
        assert capture.recv(4096) == packet
        assert receiver.recv(4096) == payload
    data()
    sender.sendto(b'control', outer.getsockname())
    assert outer.recv(4096) == b'control'
    data()
    after = int(open('/sys/class/net/bee0/statistics/rx_packets').read())
    assert after == before + 2, (before, after)
    print('MAGIC CAPTURE AND UDP DELIVERY TWICE', before, after, flush=True)
    print('CONTROL RECV OK', flush=True)
    pinned = subprocess.run(['rmmod', 'bee_dco'], capture_output=True)
    assert pinned.returncode != 0
    print('RMMOD WHILE ATTACHED REJECTED', flush=True)
    req(11)
    sender.sendto(b'after-clear', outer.getsockname())
    assert outer.recv(4096) == b'after-clear'
    subprocess.run(['rmmod', 'bee_dco'], check=True)
    sender.sendto(b'after-rmmod', outer.getsockname())
    assert outer.recv(4096) == b'after-rmmod'
    print('CLEAR RMMOD SOCKET OPEN OK', flush=True)
