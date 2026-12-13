# Bee DCO 内核模块

`bee_dco.ko` 是独立构建的 Linux 树外模块，用于验证三层虚拟网卡和 Generic Netlink 的生命周期。它没有接入 Bee 的 Rust 控制面，不能用于 VPN 通信。

加载时，模块在初始网络命名空间注册一张名为 `bee0` 的点对点网卡，初始 MTU 为 1408。名称已占用时加载失败。网卡支持 `up` 和 `down`，禁止迁移到其他网络命名空间。所有进入发送回调的包都计入 `tx_dropped` 并释放。模块没有接收路径、UDP socket 接管、peer 表、Label 转发、密钥管理或加解密功能。

Generic Netlink family 为 `bee_dco`，版本为 `1`。唯一命令 `CAPS_GET`（`1`）不带属性，响应的 `FEATURES` 属性（`1`，本机字节序 `u32`）为 `0`，表示没有可用的数据面能力。

## 编译

需要 GNU Make、与目标内核匹配的编译工具链、kmod 和已准备好的内核构建目录。目标内核需启用 `CONFIG_NET`、`CONFIG_MODULES` 和 `CONFIG_MODULE_UNLOAD`。已验证的构建环境为 Arch Linux `7.3.6-arch1-2.1`、`linux-headers 7.3.6.arch1-2.1`、GCC 16.2.1。内核内部 API 随版本变化，其他版本须单独验证。

在仓库根目录执行，编译不需要 root 权限：

```sh
cd kernel-dco
uname -r
test -f "/lib/modules/$(uname -r)/build/Makefile"
make W=1
modinfo ./bee_dco.ko
```

默认使用运行内核的 headers。为不同内核的虚拟机编译时，用 `make KDIR=/path/to/guest/kernel/build W=1` 指定与客户机内核版本、配置和架构匹配的构建目录。用 `make clean` 清理产物；指定过 `KDIR` 时，清理也传入相同的值。

## 只在可销毁的虚拟机内加载和卸载

容器和网络命名空间共享宿主内核，无法隔离内核故障，模块还会直接在初始网络命名空间创建设备。请使用独立内核的 QEMU/KVM 虚拟机，可禁用虚拟网卡（`-nic none`）。在客户机内编译，或把匹配的 `bee_dco.ko` 复制到客户机。以下命令只在客户机控制台执行，需要 root、kmod 和 iproute2。客户机内核须允许加载该模块并满足其签名策略。

在模块所在目录临时加载，无需安装到系统模块目录：

```sh
uname -r
modinfo -F vermagic ./bee_dco.ko
insmod ./bee_dco.ko
ip link show dev bee0
ip link set dev bee0 up
ip -s link show dev bee0
genl ctrl get name bee_dco
```

确认 `bee0` 的标志包含 `UP`，family 版本为 `1`。`genl ctrl get` 只查询注册信息。要实际调用 `CAPS_GET`，可用 Python 3 执行以下命令，动态读取 family ID：

```sh
python3 - "$(genl ctrl get name bee_dco | awk '/ID:/ {print $2; exit}')" <<'PY'
import socket, struct, sys

family = int(sys.argv[1], 0)
with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
    sock.settimeout(2)
    sock.sendto(struct.pack('=IHHIIBBH', 20, family, 1, 1, 0, 1, 1, 0), (0, 0))
    reply = sock.recv(4096)
    print('cmd, version, reserved, length, type, features:',
          struct.unpack_from('=BBHHHI', reply, 16))
PY
```

预期为 `(1, 1, 0, 8, 1, 0)`。完成后关闭接口并卸载：

```sh
ip link set dev bee0 down
ip link show dev bee0
rmmod bee_dco
ip link show dev bee0
genl ctrl get name bee_dco
dmesg | tail -n 30
```

卸载前确认 `UP` 标志消失。卸载后，网卡和 family 查询均应提示找不到对象，内核日志应无异常堆栈或引用计数告警。
