"""在隔离 QEMU 客体内验证中继绑定、控制分流和解绑。"""

import errno
import hmac
import os
import socket
import struct
import subprocess
import sys

family = int(sys.argv[1], 0)


def attr(kind, value):
    length = 4 + len(value)
    return struct.pack("=HH", length, kind) + value + bytes(-length % 4)


def number(kind, value):
    return attr(kind, struct.pack("=I", value))


def request(command, attrs, expected=0):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as control:
        control.settimeout(5)
        body = struct.pack("=BBH", command, 1, 0) + attrs
        header = struct.pack("=IHHII", 16 + len(body), family, 5, 1, 0)
        control.sendto(header + body, (0, 0))
        reply = control.recv(4096)
    assert struct.unpack_from("=H", reply, 4)[0] == 2, reply
    result = struct.unpack_from("=i", reply, 16)[0]
    assert result == expected, (command, result)


def bind():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    return sock


context = os.urandom(48) + struct.pack("!I", 1)
rx_epoch, tx_epoch = os.urandom(16), os.urandom(16)
rx, tx = os.urandom(32), os.urandom(32)


def frame(label, ttl, epoch, key):
    data = struct.pack("!BBHQ", 0x11, ttl, label, 1) + bytes(20)
    message = b"mesh-hop-frame-v1\0" + context + epoch + data
    return data + hmac.digest(key, message, "sha256")[:16]


with bind() as outer, bind() as source, bind() as target:
    fd = number(21, outer.fileno())
    request(9, number(2, 7) + attr(16, bytes(20)), -errno.EOPNOTSUPP)
    request(10, fd, -errno.EOPNOTSUPP)
    ports = source.getsockname()[1], target.getsockname()[1]
    record = socket.inet_aton("127.0.0.1") * 2 + struct.pack("!5H", *ports, 100, 200, 1400)
    serial = subprocess.check_output(
        ["keyctl", "padd", "logon", "bee:relay:" + os.urandom(16).hex(), "@u"],
        input=record + context + rx_epoch + tx_epoch + rx + tx,
    )
    binding = fd + number(30, int(serial))
    try:
        request(15, binding + number(22, 5))
    except BaseException:
        subprocess.run(["keyctl", "revoke", str(int(serial))], check=False)
        raise
    try:
        for data in (b"control", b"BEED" + bytes(28)):
            source.sendto(data, outer.getsockname())
            assert outer.recv(4096) == data
        source.sendto(frame(100, 8, rx_epoch, rx), outer.getsockname())
        assert target.recvfrom(4096) == (frame(200, 7, tx_epoch, tx), outer.getsockname())
        pinned = subprocess.run(["rmmod", "bee_dco"], capture_output=True)
        assert pinned.returncode != 0
    finally:
        request(11, binding)
    source.sendto(b"after-clear", outer.getsockname())
    assert outer.recv(4096) == b"after-clear"
    subprocess.run(["rmmod", "bee_dco"], check=True)
    source.sendto(b"after-rmmod", outer.getsockname())
    assert outer.recv(4096) == b"after-rmmod"
    print("中继绑定、认证转发、控制分流和卸载验证通过")
