#!/usr/bin/python3
"""在隔离 QEMU 客体中作为 PID 1 验证 Linux 内核端点和真实 UDP 应用回显。

由 kernel-dco/qemu-endpoint.py 注入客体并作为 init 启动。客体按内核命令行中的
`bee.role=a` 或 `bee.role=b` 选择角色，在同一个隔离客体内核中分别创建
192.0.2.1/192.0.2.2 外层地址、10.95.0.1/10.95.0.2 内层地址，先把 bee_dco 及其
依赖安装到模块目录并运行 depmod，先验证无特权进程查询 Generic Netlink family 会
触发内核自动加载，卸载后再由真实成员进程的配置重载触发自动加载，执行双向 UDP
回显并核对内核数据和 bee0 统计，最后停止成员、卸载模块并关机。

宿主脚本负责准备 /lab/{a,b} 成员材料和模块文件。脚本只依赖客体 Python 标准库中
json、os、socket、subprocess、sys、time 模块。
"""
import json
import os
import socket
import subprocess
import sys
import time

BEE = "/bee-dco"
COUNT = 64
PAYLOAD = 64
PACKET_BYTES = PAYLOAD + 20 + 8
PORT = 32101
SERVER = r"""
import json, socket, sys
address, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((address, port))
sock.settimeout(20)
print(json.dumps({"event": "udp_ready", "address": address, "port": port}), flush=True)
for _ in range(count):
    data, peer = sock.recvfrom(4096)
    sock.sendto(data, peer)
print(json.dumps({"event": "udp_echoed", "count": count}), flush=True)
"""


def run(*args, timeout=5, check=True):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed {args}: rc={result.returncode} stderr={result.stderr[:600]} stdout={result.stdout[:300]}"
        )
    return result


def install_module(source, name, release):
    directory = f"/lib/modules/{release}/extra"
    os.makedirs(directory, exist_ok=True)
    target = f"{directory}/{name}.ko"
    with open(source, "rb") as src, open(target, "wb") as dst:
        while chunk := src.read(65536):
            dst.write(chunk)
    os.chmod(target, 0o644)
    return target


def prepare_modprobe_tools():
    for name in ("modprobe", "depmod"):
        path = f"/usr/bin/{name}"
        if not os.path.lexists(path):
            os.symlink("kmod", path)


def wait_missing(path, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not os.path.exists(path):
            return
        time.sleep(0.03)
    raise RuntimeError(f"unexpected {path}")


def unprivileged_autoload_probe():
    script = r"""
import os, socket, struct, sys
os.setgid(65534)
os.setuid(65534)
name = b"bee_dco\0"
attr = struct.pack("HH", len(name) + 4, 2) + name
genl = struct.pack("BBH", 3, 1, 0) + attr
header = struct.pack("IHHII", 16 + len(genl), 16, 1, 1, 0)
sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
sock.bind((0, 0))
sock.settimeout(5)
sock.send(header + genl)
reply = sock.recv(4096)
if len(reply) <= 20:
    raise SystemExit("empty generic netlink family reply")
print("UNPRIV_REPLY", len(reply), flush=True)
"""
    result = subprocess.run(
        [sys.executable, "-S", "-c", script],
        capture_output=True,
        text=True,
        timeout=8,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"unprivileged family query failed: rc={result.returncode} stderr={result.stderr[:600]} stdout={result.stdout[:300]}"
        )
    return result.stdout.strip()


def wait_path(path, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.03)
    raise RuntimeError(f"missing {path}")


def peer_barrier(address, peer, port=32102, timeout=5.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    sock.settimeout(0.1)
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            try:
                sock.sendto(b"barrier", (peer, port))
            except OSError:
                pass
            try:
                data, _ = sock.recvfrom(64)
            except socket.timeout:
                continue
            if data in (b"barrier", b"ack"):
                try:
                    sock.sendto(b"ack", (peer, port))
                except OSError:
                    pass
                return
    finally:
        sock.close()
    raise RuntimeError("peer barrier timed out")


def cmdline_role():
    for item in open("/proc/cmdline").read().split():
        if item.startswith("bee.role="):
            return item.split("=", 1)[1]
    raise RuntimeError("missing bee.role on kernel command line")


def status(socket_path):
    result = subprocess.run(
        [BEE, "member", "status", "--socket", socket_path, "--json"],
        capture_output=True,
        text=True,
        timeout=3,
    )
    if result.returncode != 0:
        raise RuntimeError(f"status failed: rc={result.returncode} stderr={result.stderr[:400]}")
    return json.loads(result.stdout)


def control_status(socket_path):
    result = subprocess.run(
        [BEE, "tools", "control", socket_path, '{"op":"status"}', "--json"],
        capture_output=True,
        text=True,
        timeout=3,
    )
    if result.returncode != 0:
        raise RuntimeError(f"control status failed: rc={result.returncode} stderr={result.stderr[:400]}")
    return json.loads(result.stdout)


def admin_json(role, *args):
    return json.loads(
        run(
            BEE,
            "admin",
            *args,
            "--socket",
            f"/bee-qemu-lab/{role}/admin.sock",
            "--admin-key",
            "/bee-qemu-lab/authority.identity",
            "--json",
        ).stdout
    )


def reload_kernel(role):
    patch = f"/tmp/kernel-patch-{role}"
    with open(patch, "w") as handle:
        handle.write('kernel_endpoint = "auto"\n')
    for _ in range(5):
        generation = admin_json(role, "config", "get")["generation"]
        result = subprocess.run(
            [
                BEE,
                "admin",
                "config",
                "reload",
                patch,
                "--base-generation",
                str(generation),
                "--socket",
                f"/bee-qemu-lab/{role}/admin.sock",
                "--admin-key",
                "/bee-qemu-lab/authority.identity",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            print("RELOAD", role, result.stdout.strip(), flush=True)
            return
        if result.returncode != 3:
            raise RuntimeError(
                f"reload failed rc={result.returncode} out={result.stdout[:500]} err={result.stderr[:500]}"
            )
        time.sleep(0.1)
    raise RuntimeError("reload retries exhausted")


def main():
    os.makedirs("/tmp", mode=0o700, exist_ok=True)
    os.makedirs("/run", mode=0o700, exist_ok=True)
    run("mount", "-t", "devtmpfs", "devtmpfs", "/dev")
    console = os.open("/dev/console", os.O_WRONLY)
    os.dup2(console, 1)
    os.dup2(console, 2)
    os.close(console)
    sys.stdout.reconfigure(line_buffering=True)
    run("mount", "-t", "proc", "proc", "/proc")
    run("mount", "-t", "sysfs", "sys", "/sys")

    role = cmdline_role()
    if role not in ("a", "b"):
        raise RuntimeError(f"invalid role {role}")
    if os.getpid() != 1:
        raise RuntimeError("init must be pid 1")
    if open("/sys/class/dmi/id/sys_vendor").read().strip() != "QEMU":
        raise RuntimeError("not a QEMU guest")
    initial_links = sorted(os.listdir("/sys/class/net"))
    if initial_links != ["lo"]:
        raise RuntimeError(f"initial links not isolated: {initial_links}")
    print(f"DCO-QEMU-ISOLATED {role} {os.uname().release}", flush=True)
    run("ip", "link", "set", "lo", "up")

    outer = "192.0.2.1" if role == "a" else "192.0.2.2"
    peer_outer = "192.0.2.2" if role == "a" else "192.0.2.1"
    inner = "10.95.0.1" if role == "a" else "10.95.0.2"
    peer_inner = "10.95.0.2" if role == "a" else "10.95.0.1"
    work = f"/bee-qemu-lab/{role}"

    for module in ("/bee-failover.ko", "/bee-net_failover.ko", "/bee-virtio_net.ko"):
        run("insmod", module)
    wait_path("/sys/class/net/eth0")
    run("ip", "link", "set", "eth0", "up")
    run("ip", "addr", "add", f"{outer}/24", "dev", "eth0")
    print(f"LINK {role} eth0={outer} bee0={inner}", flush=True)

    member_log = open(f"{work}/member.log", "w")
    member = subprocess.Popen(
        [BEE, "member", "run", "--mode", "userspace", f"{work}/member.toml"],
        stdout=member_log,
        stderr=subprocess.STDOUT,
    )
    sock_path = f"{work}/member.sock"
    deadline = time.monotonic() + 10
    st = None
    fallback = False
    while time.monotonic() < deadline:
        if member.poll() is not None:
            raise RuntimeError(f"member exited early: {open(f'{work}/member.log').read()[-3000:]}")
        if os.path.exists(sock_path):
            try:
                candidate = status(sock_path)
            except Exception:
                candidate = None
            if candidate is not None:
                st = candidate
                if st.get("management_ready"):
                    try:
                        paths = (control_status(sock_path).get("scheduler") or {}).get("paths", [])
                    except Exception:
                        paths = []
                    if paths:
                        fallback = True
                        break
        time.sleep(0.08)
    if not fallback:
        raise RuntimeError(
            f"userspace fallback not ready: {json.dumps(st, ensure_ascii=False)[:2000]} log={open(f'{work}/member.log').read()[-1500:]}"
        )
    print(
        "FALLBACK",
        role,
        json.dumps(
            {
                "kernel_endpoint": st.get("kernel_endpoint"),
                "paths": len((control_status(sock_path).get("scheduler") or {}).get("paths", [])),
                "management_ready": st.get("management_ready"),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )

    endpoint = st.get("kernel_endpoint") or {}
    if endpoint.get("requested") != "auto" or endpoint.get("fallback_reason") != "DCO_FAMILY_NOT_FOUND":
        raise RuntimeError(f"expected auto fallback without module: {endpoint}")
    release = os.uname().release
    prepare_modprobe_tools()
    module_path = None
    for source, name in (
        ("/bee-udp_tunnel.ko", "udp_tunnel"),
        ("/bee-ip6_udp_tunnel.ko", "ip6_udp_tunnel"),
        ("/bee_dco.ko", "bee_dco"),
    ):
        module_path = install_module(source, name, release)
    run("/usr/bin/depmod", "-a")
    alias = run("modinfo", "-F", "alias", module_path).stdout.strip()
    if "net-pf-16-proto-16-family-bee_dco" not in alias:
        raise RuntimeError(f"bee_dco module alias missing: {alias!r}")
    if os.path.exists("/sys/module/bee_dco") or os.path.exists("/sys/class/net/bee0"):
        raise RuntimeError("bee_dco loaded before kernel selection")
    print("AUTOLOAD_READY", role, alias, flush=True)

    print("UNPRIV_AUTOLOAD_QUERY", unprivileged_autoload_probe(), flush=True)
    wait_path("/sys/module/bee_dco")
    wait_path("/sys/class/net/bee0")
    print("MODULE_AUTOLOADED", role, "unprivileged", flush=True)
    run("rmmod", "bee_dco")
    wait_missing("/sys/module/bee_dco")
    wait_missing("/sys/class/net/bee0")

    reload_kernel(role)
    wait_path("/sys/class/net/bee0")
    if not os.path.exists("/sys/module/bee_dco"):
        raise RuntimeError("bee_dco was not autoloaded by member reload")
    run("ip", "link", "set", "bee0", "up", "mtu", "1156")
    run("ip", "addr", "add", f"{inner}/24", "dev", "bee0")
    print("MODULE_AUTOLOADED", role, flush=True)
    print("BEE0", role, inner, flush=True)

    server_log = open(f"{work}/server.log", "w")
    server = subprocess.Popen(
        [sys.executable, "-c", SERVER, inner, str(PORT), str(COUNT)],
        stdout=server_log,
        stderr=subprocess.STDOUT,
    )
    ready_deadline = time.monotonic() + 3
    while time.monotonic() < ready_deadline:
        if "udp_ready" in open(f"{work}/server.log").read():
            break
        if server.poll() is not None:
            raise RuntimeError(f"echo server exited early: {open(f'{work}/server.log').read()[:500]}")
        time.sleep(0.02)
    else:
        raise RuntimeError("echo server not ready")
    deadline = time.monotonic() + 15
    st = None
    bound = False
    bound_since = None
    previous_summary = None
    while time.monotonic() < deadline:
        if member.poll() is not None:
            raise RuntimeError(
                f"member exited early (last={previous_summary}): {open(f'{work}/member.log').read()[-4000:]}"
            )
        if os.path.exists(sock_path):
            try:
                candidate = status(sock_path)
            except Exception:
                candidate = None
            if candidate is not None:
                st = candidate
                dataplane = st.get("kernel_dataplane") or {}
                endpoint = st.get("kernel_endpoint") or {}
                try:
                    paths = (control_status(sock_path).get("scheduler") or {}).get("paths", [])
                except Exception:
                    paths = []
                summary = {
                    "management_ready": st.get("management_ready"),
                    "address_forwarding_ready": st.get("address_forwarding_ready"),
                    "paths": len(paths),
                    "node_ipv4": st.get("node_ipv4"),
                    "kernel_endpoint": endpoint,
                    "active_endpoints": dataplane.get("active_endpoints"),
                }
                if summary != previous_summary:
                    print("WAIT", role, json.dumps(summary, ensure_ascii=False), flush=True)
                    previous_summary = summary
                if (
                    st.get("address_forwarding_ready")
                    and paths
                    and dataplane.get("active")
                    and dataplane.get("active_endpoints", 0) >= 1
                    and endpoint.get("active")
                    and endpoint.get("active_paths", 0) >= 1
                ):
                    if bound_since is None:
                        bound_since = time.monotonic()
                    if time.monotonic() - bound_since >= 0.5:
                        bound = True
                        break
                else:
                    bound_since = None
        time.sleep(0.08)
    if not bound:
        raise RuntimeError(
            f"kernel endpoint not active: {json.dumps(st, ensure_ascii=False)[:2000]} log={open(f'{work}/member.log').read()[-2000:]}"
        )
    time.sleep(0.8)
    st = status(sock_path)
    print(
        "BOUND",
        role,
        json.dumps(
            {
                "kernel_endpoint": st.get("kernel_endpoint"),
                "kernel_dataplane": st.get("kernel_dataplane"),
                "paths": len((control_status(sock_path).get("scheduler") or {}).get("paths", [])),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )

    app = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    app.settimeout(2.0)
    app.bind((inner, 0))
    for seq in range(COUNT):
        payload = f"{role}-{seq:02d}-".encode("ascii")
        payload = payload.ljust(PAYLOAD, bytes((65 + seq % 26,)))
        app.sendto(payload, (peer_inner, PORT))
        reply, _ = app.recvfrom(4096)
        if reply != payload:
            raise RuntimeError(f"reply mismatch role={role} seq={seq} got={reply!r}")
    app.close()
    print(f"APP_ECHO_OK {role} {COUNT}", flush=True)
    server.wait(timeout=3)
    if server.returncode != 0:
        raise RuntimeError(f"echo server failed: {open(f'{work}/server.log').read()}")

    st = status(sock_path)
    dataplane = st.get("kernel_dataplane") or {}
    endpoint = st.get("kernel_endpoint") or {}
    counters = dataplane.get("counters") or {}
    stats = {}
    for name in ("tx_packets", "rx_packets", "tx_bytes", "rx_bytes"):
        stats[name] = int(open(f"/sys/class/net/bee0/statistics/{name}").read())
    print(
        "KERNEL_DATA",
        role,
        json.dumps(
            {
                "mode": dataplane.get("mode"),
                "active": dataplane.get("active"),
                "active_endpoints": dataplane.get("active_endpoints"),
                "endpoint": endpoint,
                "counters": counters,
                "bee0": stats,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    required = ("tx_packets", "tx_encapsulated", "tx_udp_sent", "rx_packets")
    for key in required:
        expected = 2 * COUNT
        if counters.get(key) != expected:
            raise RuntimeError(f"counter {key}={counters.get(key)} expected {expected}")
    expected_bytes = 2 * COUNT * PACKET_BYTES
    for key in ("tx_bytes", "rx_bytes"):
        if counters.get(key) != expected_bytes:
            raise RuntimeError(f"counter {key}={counters.get(key)} expected {expected_bytes}")
    for key in (
        "tx_errors",
        "tx_lease_expired",
        "tx_no_route",
        "tx_udp_errors",
        "rx_auth_errors",
        "rx_errors",
        "rx_inactive",
        "rx_replay",
        "rx_unknown_label",
        "rx_bad_source",
        "relay_packets",
        "relay_bytes",
    ):
        if counters.get(key) != 0:
            raise RuntimeError(f"unexpected error counter {key}={counters.get(key)}")
    if stats["tx_packets"] < 2 * COUNT or stats["rx_packets"] < 2 * COUNT:
        raise RuntimeError(f"bee0 stats too small: {stats}")
    if not endpoint.get("active") or dataplane.get("mode") != "endpoint":
        raise RuntimeError(f"kernel endpoint not active at end: {endpoint} {dataplane}")

    peer_barrier(outer, peer_outer)
    run(BEE, "member", "stop", "--socket", sock_path)
    try:
        member.wait(timeout=4)
    except subprocess.TimeoutExpired:
        member.kill()
        member.wait(timeout=1)
        raise RuntimeError("member stop timed out")
    for _ in range(30):
        result = run("rmmod", "bee_dco", check=False)
        if result.returncode == 0:
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("rmmod bee_dco failed")
    if os.path.exists("/sys/class/net/bee0"):
        raise RuntimeError("bee0 remains after rmmod")
    print(f"KERNEL_ENDPOINT_OK {role}", flush=True)
    print(f"BEE_UNLOADED {role}", flush=True)


try:
    main()
except BaseException as exc:
    print(f"DCO_QEMU_FAILED: {type(exc).__name__}: {exc}", flush=True)
finally:
    try:
        with open("/proc/sysrq-trigger", "w") as trigger:
            trigger.write("o")
    except OSError:
        pass
    while True:
        time.sleep(1)
