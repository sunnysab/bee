#!/usr/bin/env python3
"""在隔离 QEMU 客体中运行 Linux 内核端点端到端验证。

宿主机脚本执行以下步骤：
1. 使用当前 `bee` CLI 在临时目录生成双成员网络、身份、票据和成员配置；
2. 用 `debugfs` 把当前 `bee_dco.ko`、客体模块、成员材料和客体 init 注入基础
   ext4 根镜像的临时副本，不修改输入镜像；
3. 启动两台无外部网卡、仅通过 QEMU socket 网卡互联的隔离客体；
4. 等待客体输出 `KERNEL_ENDPOINT_OK`、`APP_ECHO_OK` 和 `BEE_UNLOADED` 标记。

客体只使用自有隔离 QEMU/KVM 环境。基础根镜像必须包含 `/usr/bin/python3`
(json、os、socket、subprocess、sys、time)、`/usr/bin/ip`、`mount`、`kmod`
（含 insmod、rmmod、modinfo 或同名链接；客体脚本按需建立 modprobe/depmod 链接），
且运行用户具备内核能力。需要的主机工具：QEMU、debugfs、e2fsck、GNU cp；
默认还需要可执行的 `bee` 二进制，以及已匹配目标内核的 `bee_dco.ko` 或可用于
构建模块的内核构建树和 Rust 编译器。

所有输入与输出路径均通过参数显式提供，脚本不引用仓库 `.tmp` 或本机固定路径。
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUEST_LAB = "/bee-qemu-lab"
GUEST_LAB_A = f"{GUEST_LAB}/a"
GUEST_LAB_B = f"{GUEST_LAB}/b"
GUEST_AUTHORITY = f"{GUEST_LAB}/authority.identity"
GUEST_BEE = "/bee-dco"
GUEST_INIT = "/bee-qemu-init"
GUEST_MODULE = "/bee_dco.ko"
GUEST_NET_MODULES = {
    "failover.ko": "/bee-failover.ko",
    "net_failover.ko": "/bee-net_failover.ko",
    "virtio_net.ko": "/bee-virtio_net.ko",
    "udp_tunnel.ko": "/bee-udp_tunnel.ko",
    "ip6_udp_tunnel.ko": "/bee-ip6_udp_tunnel.ko",
}
ROLES = {
    "a": {"inner": "10.95.0.1", "outer": "192.0.2.1", "port": 51110},
    "b": {"inner": "10.95.0.2", "outer": "192.0.2.2", "port": 51111},
}


def checked(argv, *, timeout=15, cwd=None):
    result = subprocess.run(
        [str(item) for item in argv],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed: {' '.join(map(str, argv))}: rc={result.returncode} "
            f"stdout={result.stdout[-800:]} stderr={result.stderr[-800:]}"
        )
    return result


def need_tool(name):
    path = shutil.which(name)
    if path is None:
        raise RuntimeError(f"missing required host tool: {name}")
    return path


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def copy_reflink(source, destination):
    try:
        subprocess.run(
            ["cp", "--reflink=auto", "-a", str(source), str(destination)],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        if Path(source).is_dir():
            shutil.copytree(source, destination, symlinks=True)
        else:
            shutil.copy2(source, destination)


def prepare_module(args, work):
    if args.module:
        module = Path(args.module).resolve()
        if not module.is_file():
            raise RuntimeError(f"bee_dco.ko not found: {module}")
        return module
    if not args.kernel_build:
        raise RuntimeError("要么提供 --module，要么提供 --kernel-build 构建模块")
    kernel_build = Path(args.kernel_build).resolve()
    if not (kernel_build / "Makefile").is_file():
        raise RuntimeError(f"invalid kernel build tree: {kernel_build}")
    build_tree = work / "kernel-build"
    copy_reflink(kernel_build, build_tree)
    source_root = work / "module-source"
    copy_reflink(ROOT / "kernel-dco", source_root / "kernel-dco")
    dataplane = source_root / "crates" / "bee-dataplane" / "src"
    dataplane.mkdir(parents=True)
    for name in ("data.rs", "replay.rs"):
        shutil.copy2(ROOT / "crates" / "bee-dataplane" / "src" / name, dataplane / name)
    rustc = None
    if args.rustc:
        rustc = Path(args.rustc).resolve()
        if not rustc.is_file():
            raise RuntimeError(f"rustc not found: {rustc}")
        wrapper = work / "rustc-wrapper"
        if args.rustc_lib_dir:
            lib_dir = Path(args.rustc_lib_dir).resolve()
            wrapper.write_text(
                f'#!/bin/sh\nexec env LD_LIBRARY_PATH="{lib_dir}" "{rustc}" "$@"\n',
                encoding="utf-8",
            )
        else:
            wrapper.write_text(f'#!/bin/sh\nexec "{rustc}" "$@"\n', encoding="utf-8")
        wrapper.chmod(0o755)
        rustc = wrapper
    make = [
        "make",
        f"KDIR={build_tree}",
        "W=1",
    ]
    if rustc is not None:
        make.extend([f"RUSTC={rustc}", f"HOSTRUSTC={rustc}"])
    checked(make, cwd=source_root / "kernel-dco", timeout=600)
    module = source_root / "kernel-dco" / "bee_dco.ko"
    if not module.is_file():
        raise RuntimeError("kernel module build did not produce bee_dco.ko")
    return module


def provision_lab(bee, work):
    lab_src = work / "lab-src"
    lab_src.mkdir(mode=0o700)
    mesh = lab_src / "mesh"
    checked([bee, "network", "create", "--name", "lab", "--cidr", "10.95.0.0/24", mesh])
    public = {}
    for role in ROLES:
        state = lab_src / role
        state.mkdir(mode=0o700)
        checked([bee, "identity", "create", state / "identity"])
        public[role] = json.loads(
            checked([bee, "identity", "show", "--json", state / "identity"]).stdout
        )["public"]
        checked(
            [
                bee,
                "network",
                "member",
                "add",
                "--network",
                mesh,
                "--public",
                public[role],
                "--address",
                ROLES[role]["inner"],
                "--out",
                lab_src / f"issue-{role}",
            ]
        )
    packages = {}
    for role in ROLES:
        package = lab_src / f"pkg-{role}"
        checked(
            [
                bee,
                "network",
                "member",
                "refresh",
                "--network",
                mesh,
                "--public",
                public[role],
                "--out",
                package,
            ]
        )
        packages[role] = package
    for role, peer in (("a", "b"), ("b", "a")):
        checked(
            [
                bee,
                "member",
                "join",
                "--package",
                packages[role],
                "--bind",
                f'{ROLES[role]["outer"]}:{ROLES[role]["port"]}',
                "--bootstrap",
                packages[peer] / "member.tckt",
                f'{ROLES[peer]["outer"]}:{ROLES[peer]["port"]}',
                "--local-socket",
                lab_src / role,
            ]
        )
    authority = lab_src / "mesh" / "authority.identity"
    authority_public = json.loads(
        checked([bee, "identity", "show", "--json", authority]).stdout
    )["public"]
    shutil.copy2(authority, lab_src / "authority.identity")
    os.chmod(lab_src / "authority.identity", 0o600)
    for role in ROLES:
        config = lab_src / role / "member.toml"
        text = config.read_text(encoding="utf-8")
        text = text.replace(str(lab_src), GUEST_LAB)
        text = re.sub(
            r"^bind = .*$",
            f'bind = ["eth0:{ROLES[role]["port"]}"]',
            text,
            count=1,
            flags=re.MULTILINE,
        )
        header = (
            'kernel_endpoint = "auto"\n'
            f'admin_socket = "{GUEST_LAB}/{role}/admin.sock"\n'
            "admin_local_operator = true\n"
            f'admin_public_key = "{authority_public}"\n'
        )
        text = header + text
        text = text.replace(
            "[management]",
            f'[management]\nsigner_file = "{GUEST_AUTHORITY}"',
            1,
        )
        if str(work) in text:
            raise RuntimeError(f"staging path leaked into generated config: {role}")
        config.write_text(text, encoding="utf-8")
        os.chmod(config, 0o600)
        for name in ("identity", "member.tckt", "member.toml"):
            os.chmod(lab_src / role / name, 0o600)
        for item in (lab_src / role / "state").iterdir():
            if item.is_file():
                os.chmod(item, 0o600)
    return lab_src


def debugfs(image, commands, work):
    command_file = work / "debugfs.cmd"
    command_file.write_text("\n".join(commands) + "\n", encoding="utf-8")
    result = subprocess.run(
        ["debugfs", "-w", "-f", str(command_file), str(image)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"debugfs failed: {result.stderr[-1200:]} {result.stdout[-1200:]}")
    combined = (result.stdout + result.stderr).lower()
    if "file not found" in combined or "already exists" in combined:
        raise RuntimeError(f"debugfs injection error: {(result.stdout + result.stderr)[-1200:]}")


def prepare_rootfs(args, work, lab_src, module, bee):
    base = Path(args.rootfs).resolve()
    if not base.is_file():
        raise RuntimeError(f"rootfs image not found: {base}")
    image = work / "root.img"
    copy_reflink(base, image)
    if shutil.which("e2fsck"):
        result = subprocess.run(
            [need_tool("e2fsck"), "-fy", str(image)],
            capture_output=True,
            text=True,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(f"e2fsck failed: {result.stderr[-1200:]}")
    commands = []
    probe = subprocess.run(
        ["debugfs", "-R", f"stat {GUEST_LAB}", str(image)],
        capture_output=True,
        text=True,
    )
    if "File not found" not in (probe.stdout + probe.stderr):
        raise RuntimeError(f"base rootfs already contains {GUEST_LAB}")

    def mkdir(path):
        commands.append(f"mkdir {path}")
        commands.append(f"set_inode_field {path} mode 040700")
        commands.append(f"set_inode_field {path} uid 0")
        commands.append(f"set_inode_field {path} gid 0")

    def upload(source, target, mode):
        commands.append(f"write {source} {target}")
        commands.append(f"set_inode_field {target} mode {mode:o}")
        commands.append(f"set_inode_field {target} uid 0")
        commands.append(f"set_inode_field {target} gid 0")

    mkdir(GUEST_LAB)
    for role in ROLES:
        mkdir(f"{GUEST_LAB}/{role}")
        mkdir(f"{GUEST_LAB}/{role}/state")
        for name in ("identity", "member.tckt", "member.toml"):
            upload(lab_src / role / name, f"{GUEST_LAB}/{role}/{name}", 0o100600)
        for item in sorted((lab_src / role / "state").iterdir()):
            if item.is_file():
                upload(item, f"{GUEST_LAB}/{role}/state/{item.name}", 0o100600)
    upload(lab_src / "authority.identity", GUEST_AUTHORITY, 0o100600)
    upload(bee, GUEST_BEE, 0o100755)
    upload(Path(__file__).with_name("qemu-endpoint-guest.py"), GUEST_INIT, 0o100755)
    upload(module, GUEST_MODULE, 0o100644)
    modules_dir = Path(args.modules).resolve()
    for name, target in GUEST_NET_MODULES.items():
        source = modules_dir / name
        if not source.is_file():
            raise RuntimeError(f"guest kernel module missing: {source}")
        upload(source, target, 0o100644)
    debugfs(image, commands, work)
    for path in (
        GUEST_LAB,
        GUEST_LAB_A,
        GUEST_LAB_A + "/member.toml",
        GUEST_LAB_B + "/member.toml",
        GUEST_INIT,
        GUEST_BEE,
        GUEST_MODULE,
    ):
        result = subprocess.run(
            ["debugfs", "-R", f"stat {path}", str(image)],
            capture_output=True,
            text=True,
        )
        if "Inode:" not in result.stdout:
            raise RuntimeError(f"injected path missing in guest image: {path}: {result.stderr}")
    return image


def accel(args):
    if args.accel == "kvm":
        return "kvm"
    if args.accel == "tcg":
        return "tcg"
    return "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"


def qemu_command(args, image, kernel, role, netdev, serial):
    use_accel = accel(args)
    cpu = "host" if use_accel == "kvm" else "max"
    mac = "52:54:00:12:34:0a" if role == "a" else "52:54:00:12:34:0b"
    return [
        "qemu-system-x86_64",
        "-machine",
        f"q35,accel={use_accel}",
        "-cpu",
        cpu,
        "-smp",
        str(args.cpus),
        "-m",
        args.memory,
        "-display",
        "none",
        "-serial",
        f"file:{serial}",
        "-monitor",
        "none",
        "-no-reboot",
        "-kernel",
        str(kernel),
        "-drive",
        f"file={image},if=virtio,format=raw,snapshot=on",
        "-netdev",
        netdev,
        "-device",
        f"virtio-net-pci,netdev=n0,mac={mac}",
        "-append",
        f"root=/dev/vda rw console=ttyS0 init={GUEST_INIT} bee.role={role} panic=-1",
    ]


def stop_process(proc):
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=2)


def wait_guests(args, work, image, kernel):
    port = free_port()
    log_a = work / "guest-a.log"
    log_b = work / "guest-b.log"

    def launch(role, netdev, serial):
        cmd = qemu_command(args, image, kernel, role, netdev, serial)
        stdout = open(work / f"{role}-qemu.out", "wb")
        stderr = open(work / f"{role}-qemu.err", "wb")
        proc = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, start_new_session=True)
        return proc, stdout, stderr

    proc_a, out_a, err_a = launch(
        "a", f"socket,id=n0,listen=127.0.0.1:{port}", log_a
    )
    time.sleep(0.6)
    proc_b, out_b, err_b = launch(
        "b", f"socket,id=n0,connect=127.0.0.1:{port}", log_b
    )
    deadline = time.monotonic() + args.timeout
    try:
        while time.monotonic() < deadline:
            done_a = proc_a.poll() is not None
            done_b = proc_b.poll() is not None
            if done_a and done_b:
                break
            failed = False
            for path, proc in ((log_a, proc_a), (log_b, proc_b)):
                if path.exists() and b"DCO_QEMU_FAILED" in path.read_bytes():
                    failed = True
                    break
            if failed:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("timeout waiting for isolated guests")
    finally:
        stop_process(proc_a)
        stop_process(proc_b)
        for handle in (out_a, err_a, out_b, err_b):
            handle.close()
    logs = {
        "a": log_a.read_text(errors="replace") if log_a.exists() else "",
        "b": log_b.read_text(errors="replace") if log_b.exists() else "",
    }
    for role in ("a", "b"):
        log = logs[role]
        if "DCO_QEMU_FAILED" in log:
            raise RuntimeError(f"guest {role} reported failure:\n{log[-4000:]}")
        for marker in (
            f"APP_ECHO_OK {role} 64",
            f"KERNEL_ENDPOINT_OK {role}",
            f"BEE_UNLOADED {role}",
        ):
            if marker not in log:
                raise RuntimeError(f"guest {role} missing marker {marker!r}:\n{log[-4000:]}")
    if proc_a.returncode not in (0, None) or proc_b.returncode not in (0, None):
        raise RuntimeError(
            f"QEMU exit codes: a={proc_a.returncode} b={proc_b.returncode}"
        )
    return logs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bee", default=str(ROOT / "target" / "release" / "bee"))
    parser.add_argument("--kernel", required=True, help="与内核构建树匹配的 bzImage")
    parser.add_argument("--rootfs", required=True, help="待复制的 ext4 基础根镜像")
    parser.add_argument("--modules", required=True, help="客体内核模块目录")
    parser.add_argument("--module", help="预构建的 bee_dco.ko")
    parser.add_argument("--kernel-build", help="用于构建 bee_dco.ko 的内核构建树")
    parser.add_argument("--rustc", help="与内核 Rust 元数据匹配的 rustc 可执行文件")
    parser.add_argument("--rustc-lib-dir", help="匹配 rustc 的动态库目录")
    parser.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--memory", default="512M")
    parser.add_argument("--timeout", type=float, default=35.0)
    parser.add_argument("--workdir", help="指定工作目录；默认创建临时目录")
    parser.add_argument("--keep-workdir", action="store_true")
    args = parser.parse_args()
    for tool in ("qemu-system-x86_64", "debugfs", "cp"):
        need_tool(tool)
    bee = Path(args.bee).resolve()
    if not bee.is_file() or not os.access(bee, os.X_OK):
        raise RuntimeError(f"bee CLI not executable: {bee}")
    kernel = Path(args.kernel).resolve()
    if not kernel.is_file():
        raise RuntimeError(f"kernel image not found: {kernel}")
    baseline = Path(args.workdir).resolve() if args.workdir else None
    if baseline is not None:
        if baseline.exists():
            raise RuntimeError(f"workdir already exists: {baseline}")
        baseline.mkdir(parents=True, mode=0o700)
        work = baseline
    else:
        work = Path(tempfile.mkdtemp(prefix="bee-qemu-endpoint-"))
    keep = args.keep_workdir or baseline is not None
    try:
        module = prepare_module(args, work)
        lab_src = provision_lab(bee, work)
        image = prepare_rootfs(args, work, lab_src, module, bee)
        logs = wait_guests(args, work, image, kernel)
        for role in ("a", "b"):
            for line in logs[role].splitlines():
                if line.startswith(
                    (
                        "AUTOLOAD_READY ",
                        "UNPRIV_REPLY ",
                        "MODULE_AUTOLOADED ",
                        "BOUND ",
                        "KERNEL_DATA ",
                        "APP_ECHO_OK ",
                        "KERNEL_ENDPOINT_OK ",
                        "BEE_UNLOADED ",
                    )
                ):
                    print(line)
        print("QEMU_ENDPOINT_OK")
    finally:
        if not keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"workdir={work}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"QEMU_ENDPOINT_FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
