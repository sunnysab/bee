# Bee DCO 内核模块

`bee_dco.ko` 是独立构建的 Linux 树外实验模块，在初始网络命名空间创建三层虚拟网卡 `bee0`，使用 Generic Netlink family `bee_dco` 配置 peer 和路由。它尚未接入 Bee 控制面，也没有认证、加密或真实发送路径，不能用于 VPN 通信。接收路径使用的帧格式仅供隔离环境验证，任何能向 UDP socket 发包的主体都能伪造数据。

## 编译

需要 GNU Make、kmod、与目标内核匹配的工具链和内核构建目录。目标内核需启用网络、模块和模块卸载。其他内核版本可能需要调整内部 API。

```sh
cd kernel-dco
make KDIR=/path/to/guest/kernel/build W=1
modinfo ./bee_dco.ko
```

默认 `KDIR` 是当前运行内核的构建目录。模块应只在拥有独立内核的可销毁虚拟机中加载；容器和网络命名空间无法隔离内核故障。

## 共享 UDP socket

Generic Netlink family 版本为 1，`SOCKET_SET` 命令号为 10，`SOCKET_CLEAR` 命令号为 11。`SOCKET_SET` 的 `SOCKET_FD` 属性号为 21，内容为本机字节序 `u32`。发送请求的进程必须持有这个 UDP socket 的文件描述符，命令需要管理员权限。一次只能接管一个初始网络命名空间中的 socket，且 socket 上不得已有封装处理器或 `sk_user_data`。

带 `BEED` 前缀的 UDP 负载由模块消费；其后依次为网络字节序 `u32 peer_id`、`u16 flags`、`u16 len` 和 `len` 字节的 IPv4 包。peer 必须已启用。其他 UDP 负载继续交给用户态 socket。此占位格式与真实 Bee 协议不兼容。

卸载前必须发送 `SOCKET_CLEAR`。接管期间模块持有 socket 文件和模块引用；用户关闭文件描述符或进程退出不会自动解绑，端口仍被占用，模块也无法卸载。`SOCKET_CLEAR` 恢复封装相关设置并释放模块引用；如果用户仍持有 socket，清理不会关闭它。接管期间不要修改 socket 的 `UDP_ENCAP`、UDP GRO 或组播 loop 设置，也不要强制卸载模块。

## 控制面租约

租约默认关闭；控制面需要先显式启用租约，控制面退出才会导致转发停止。`LEASE_SET` 命令号为 12，需要管理员权限；属性 `LEASE_SECONDS` 编号为 22，本机字节序 `u32`，取值为 1 至 60 秒。成功执行的 peer、route 和 socket 配置命令会按当前租约时长续约，查询和自测命令不会续约。控制面可以每秒发送 `LEASE_SET`，并设置为 3 秒。

`LEASE_GET` 命令号为 13，返回属性 `LEASE_SECONDS`（22，`u32`）、`LEASE_ACTIVE`（23，`u8`）、`LEASE_REMAINING_MS`（24，`u32`）和 `LEASE_EXPIRATIONS`（25，`u64`），多字节数值均为本机字节序。过期时 active 仍为 1，剩余时间为 0。`STATE_GET` 新增 `TX_LEASE_EXPIRED` 属性（26，`u64`），统计因租约过期而丢弃的发送包。

租约过期后，发送路径丢弃数据包，接收路径丢弃带 `BEED` 前缀的报文；其他 UDP 报文仍交给用户态。socket、peer 和路由保留，成功续约后转发自动恢复。租约不提供认证或加密，无法替代真实的 Bee 安全协议。已有共享 socket 的模块引用仍须用 `SOCKET_CLEAR` 释放。

## 客户机内验证

以下命令需要客户机 root 权限、Python 3、kmod 和 iproute2，且模块必须与客户机内核匹配。测试程序发送两次数据包并在两次之间发送控制报文，验证网卡抓包、UDP 投递和 socket 解绑。测试会卸载模块，应在新加载模块后执行：

```sh
cd kernel-dco
insmod ./bee_dco.ko
ip link set lo up
ip link set dev bee0 up
ip addr add 10.1.0.1/24 dev bee0
python3 socket-test.py "$(genl ctrl get name bee_dco | awk '/ID:/ {print $2; exit}')"
dmesg | tail -n 30
```

成功时输出 `CONTROL RECV OK`、`CLEAR RMMOD SOCKET OPEN OK`；内核日志应无异常堆栈或引用计数告警。如果测试中途失败且接管仍在，须先发送 `SOCKET_CLEAR` 才能卸载模块。
