# 本机隔离双成员

用一台 Linux 主机验证两个独立成员从认证建路到内核应用收发。该步骤在自有 user/network namespace 内工作，不改变宿主接口、路由、DNS、防火墙或 sysctl。两台实际主机请用[部署指南](deployment.md)。

## 运行可重复的隔离用例

需要 Rust/Cargo 1.99 或更新、可用的 user namespace 与 `/dev/net/tun`，以及 `unshare`、`nsenter`、`ip`、`ping`、Python 3。以下脚本创建测试身份、协调两个业务 namespace，并验证 TCP、双栈 UDP、ICMP 与停止清理：

```bash
set -euo pipefail
export TMPDIR="$(mktemp -d /tmp/bee-lab.XXXXXX)"
trap 'rmdir "$TMPDIR"' EXIT
cargo build -p bee-cli --features test-harness --locked
python3 -B scripts/member-daemon-check.py --run --binary target/debug/bee
```

`--run` 是显式执行开关。使用短的私有 `TMPDIR` 以避免 Unix socket 路径超限。成功退出 0 并报告 `PASS_OWNED_DAEMON`，失败时查看 stderr；成功仅说明此隔离拓扑中的结果。不要将测试身份、票据或 `test-harness` 二进制用于长期运行。

## 用自己的两份票据

按[签发票据](node-provisioning.md)准备同网两份有 `data` 资格的票据。一个协调器负责自有 user namespace、外层网络、两个存活的业务 netns keeper，以及启动成员；对应 keeper 与成员进程必须同父、同一 user namespace 和 UID 映射。使用 `sh -c 'exec …'` 避免多一层父进程。业务 inode 用 `stat -Lc %i /proc/<keeper-pid>/ns/net` 获取。Bee 创建 `bee0`，地址、链路状态和到对端的路由由协调器配置。

给 A 写一份 0600 TOML，绝对路径与示例值须替换为实际材料和 keeper：

```toml
identity_file = "/absolute/a/identity"
ticket_file = "/absolute/a/device.ticket"
roots = ["<Authority 公钥的 64 个小写十六进制字符>"]
state_dir = "/absolute/a/state"
bind = ["127.0.0.1:47817"]
business_pid = 12345
business_inode = 4026532000
initialize = true
control_socket = "/absolute/a/control/member.sock"

[[bootstraps]]
ticket_file = "/absolute/b/device.ticket"
endpoints = ["127.0.0.1:47819"]
```

B 使用自己的路径、PID、inode 和监听 `127.0.0.1:47819`，bootstrap 换成 A 的票据与 `127.0.0.1:47817`。两套状态与控制目录各自准备好，票据副本必须受保护。仅首次创建状态用 `initialize = true`；再次启动只能以 `false` 恢复。[成员配置](member-daemon.md)说明字段和权限。

协调器对两端运行 `bee member run --mode daemon <config>`，以同一 user namespace 中的 `bee member status --socket /absolute/a/control/member.sock` 检查成员地址和认证路径。`active_paths > 0` 表示存在可用路径，不证明应用交付。取两端的 `node_ipv4`，用实际 keeper 路径分别执行：

```bash
nsenter --net="$A_NS" -- ip link set lo up
nsenter --net="$A_NS" -- ip address add "$A_V4/32" dev bee0
nsenter --net="$A_NS" -- ip link set bee0 up
nsenter --net="$A_NS" -- ip route add "$B_V4/32" dev bee0 advmss 1096
nsenter --net="$B_NS" -- ip link set lo up
nsenter --net="$B_NS" -- ip address add "$B_V4/32" dev bee0
nsenter --net="$B_NS" -- ip link set bee0 up
nsenter --net="$B_NS" -- ip route add "$A_V4/32" dev bee0 advmss 1096
nsenter --net="$A_NS" -- ping -4 -n -c 2 -W 3 "$B_V4"
```

IPv4 派生地址冲突时不要手改地址，改用无冲突的授权地址或验证 IPv6；ICMP 被环境拦截时需独立验证 TCP/UDP。最后分别用 `bee member stop --socket PATH` 停两端，先核对 TUN 随句柄关闭而回收，再清理 keeper 与临时目录。强杀后的残留 socket 要在原进程退出且确认归属后处理。
