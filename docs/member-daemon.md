# 常驻成员与本地控制

Linux 成员可以常驻前台运行，由终端或服务管理器监督。进程不 fork，不自行安装系统服务。`member-daemon` 使用协调器创建的自有 user/network namespace，支持双栈 TCP、UDP、ping 与限定 ICMP 错误报文；需要普通宿主 TUN 时使用独立的 `member-host` 入口，它以 root 启动、把协议子进程降权，见[宿主 TUN 入口](#宿主-tun-入口)。Bootstrap、UDP 直连与可选连通性配置见[成员连通性](member-connectivity.md)。

## 配置与启动

`node.toml` 是本机成员配置：身份、票据、监听地址、bootstrap、STUN 和控制 socket 都只在本机使用，不随治理同步。旧文件名 `member.toml` 完全兼容，随包的 `bee.service` 仍读取旧路径。`network-<id>.toml` 是[网络治理声明](operations.md#网络治理声明)，不作为 `member-daemon` 的配置参数。

先按[身份与成员票据](node-provisioning.md)准备本设备身份、票据和受信任 Authority。沿用已有成员配置中的身份、状态、监听地址、bootstrap、治理以及业务 namespace 字段，再做三处调整：

1. 删除 `duration_seconds`；常驻配置禁止出现该字段。
2. 增加 `control_socket`，使用当前用户拥有的可信 0700 目录中的绝对路径，例如 `/absolute/device/control/member.sock`。父目录必须已存在，采用无符号链接的规范路径。
3. 首次创建状态才用 `initialize: true`，恢复必须用 `false`，不得重建缺失状态来绕过恢复检查。受管网络仍需既有的治理授权、ACL 和地址分配。

```bash
set -euo pipefail
cargo build -p bee-cli --locked
target/debug/bee member-daemon /absolute/device/node.toml
# 用一份受保护的主机策略文件收窄运输权限：
target/debug/bee member-daemon --policy /absolute/device/host.policy.toml /absolute/device/node.toml
```

常驻本机配置可选填 `admin_socket`，路径形状与 `control_socket` 相同（含文件名的绝对路径，不含 NUL）；目前只校验声明，不创建监听，也不取代 `control_socket`。

本机和网络都可声明 `[[packet_acl]]`，两处各自校验：`rule` 为 32 位十六进制，`priority` 为无符号 32 位整数，`src` / `dst` 为 `"any"` 或无主机位的 CIDR。`proto` 支持 `"any"`、`"tcp"`、`"udp"`、`"icmp"`、`"icmpv6"`；两端明确指定 CIDR 时须同地址族，ICMP 协议也须与地址族相符。仅 TCP/UDP 可指定 `src_ports` / `dst_ports`：1–65535 的单个整数或 `"起始-结束"` 闭区间。`effect` 为 `"allow"` 或 `"deny"`；`valid_until` 省略时为 `"permanent"`。当前仅解析和校验这些规则，不安装过滤器；不要将它们用作生效的安全边界。

它不读取 stdin，关闭 stdin 不会退出；stdout 输出有界 JSON 事件，正常情况下看到 `ready` 即进入业务循环。stdout 只是日志与观测通道：读端关闭、管道断开或写满都不会让 `member-daemon` 退出，也不影响转发、命令执行和收尾；这类行直接丢弃，不重试，也不会延长或阻塞业务循环（既有的一次有界日志 writer 仍然存在）。`ready` 行本身也可能在这种情况下丢失，所以不要把 stdout 当作就绪或存活依据，判断进程状态与停止服务始终用控制 socket。查询和停止从另一个终端进行：

```bash
target/debug/bee control /absolute/device/control/member.sock '{"op":"status"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"statistics"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"config_status"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"stop"}'
```

`config_status` 要求该成员已启用治理管理面。签名治理、Service、Guest 与 Exposure 命令沿用同一分派和授权检查；控制通道不会把本地同用户身份转换成远端成员权限。一次调用只提交一条 JSON，结果中的 `command_error` 表示命令执行被拒绝，对应的退出码是 3，见[退出码](#退出码)。

`--policy FILE` 是给同一条入口的一份受保护 TOML 主机策略文件（0600、当前 euid 所有、`O_NOFOLLOW` 打开，并核对声明的接口与 namespace）；不接受 JSON、重复键或未知字段。不给 `--policy` 时使用生产默认的 `DirectPolicy`：任何单播目标都可配置，只受共享速率上限约束。`member-daemon-native` 是历史别名，接受同样的 `[--policy FILE] <config>`，也可以继续用旧的 `<config> <policy>` 位置写法。策略文件只能收窄、不能放宽 Cookie／Noise／READY 与逐跳认证；文件缺失是拒绝，不会静默回退到 `DirectPolicy`。`show`／`stats` 报告当前策略是 `direct` 还是 `file`，主机策略的能力状态是 `absent`／`open`／`closed`。

## 控制权限与结果

Socket 为 0600，服务端和客户端均检查实际 Unix peer uid；只允许当前 euid。已有路径一律拒绝，包括残留 socket，不会自动删除。正常退出只删除本进程记录的 socket 对象；同名替换文件保留。

最多同时处理 8 条连接，每条只接受一个换行结束的 JSON。输入上限 64 KiB，响应上限 256 KiB；客户端和服务端分别使用覆盖 IO、排队和回复的 5 秒单调期限。无自动重试。

命令提交后，如果连接中断、超时或结果无法完整交付，客户端报告 `CONTROL_RESULT_UNKNOWN`，即操作可能已经执行并落盘。查询实际状态再决定后续动作，不能直接重放变更。`config_queued` 仍只代表排队，`committed: false` 不表示治理已完成。

### 退出码

`control` 用退出码区分四种结果，JSON 协议本身不变：

| 退出码 | 含义 |
| --- | --- |
| 0 | 拿到结果，且不是 `command_error` |
| 3 | 拿到结果，内容是 `command_error`，即命令被明确拒绝 |
| 4 | 命令可能已经提交，但结果未知或未能交付 |
| 1 | 连接、socket 权限、命令格式等本地失败，命令没有提交 |

只有 3 是确定的拒绝；4 不能重试，先查询实际状态。`CONTROL_STOPPING` 也在 `command_error` 之列，停止过程中被拒绝的排队命令同样以 3 退出。

成功时 stdout 只有那一行 JSON 结果。结果已经拿到却写 stdout 失败（例如管道提前关闭）也以 4 退出，stderr 只给出 `CONTROL_RESULT_UNDELIVERED: <IO 原因>`，不重复结果内容；命令已经执行，只是没有交到调用方的 stdout。本地失败则以 `CONTROL_FAILED: <原因>` 写到 stderr，stdout 为空。

## 停止与恢复

`stop`、SIGINT、SIGTERM 均先停止接纳，再清理 Guest、Exposure、TCP transport、代理任务和持久化 worker。`stop` 仅在收尾成功后回复 `stopped`，收尾失败使进程非零退出；`stopped` 日志行写不出去只是少一条观测，不改变这个结果。停止回复交付之后若控制连接任务异常，进程仍非零退出，已发出的结果无法撤回。慢磁盘操作依赖内核返回，5 秒客户端期限不保证停止已经失败或完成。

`ready` 与 `stopped` 行同样是观测：进入业务循环之后 stdout 才断，进程继续运转，调用方用控制 socket 确认状态。一次性 `member`、`member-native` 与 Guest 入口相反，自己的主要响应和最终 flush 仍是交付条件，写失败即非零退出。

SIGKILL 无法优雅清理，可能留下 socket。确认原进程已经退出并核对该路径确属本实例后，由操作方删除残留；程序拒绝猜测和自动删除。状态文件按[运行、持久状态与恢复](operations.md)处理，不删除或回退序号和授权 floor。

另外的 `member` 入口（`member-native` 是它的历史别名）仍使用 stdin、1～900 秒期限，并拒绝 `control_socket`。

## 通道测速

```bash
bee bench fd42:6::1234
bee bench fd42:6::1234 --channel udp6 --json
```

目标可以是对端的 Bee 内网 IP 或完整 Node ID。默认逐条测量已就绪的通道；`--channel` 可筛选 `udp4`、`udp6`、`tcp4` 或 `tcp6`。筛选的是外层承载，与目标 IP 的地址族无关。若成员使用非默认控制 socket，通过 `--socket <path>` 指定。

测速复用成员现有的加密会话和 socket，无需另开监听，也不依赖 `ping` 或 `iperf3`。对端未协商测速能力时，命令返回 `BENCH_UNSUPPORTED`。受管网络暂不支持此命令，以免绕过内层 IP ACL。

RTT 是往返时间。每轮最多发送 1 MiB，分批连续发送，批次之间不按固定速率等待。结果分别报告发端投送速率、对端接收吞吐和未计入的块数。两端各自计时；短测结果不代表持续吞吐或链路峰值。中继结果中的承载和下一跳描述发端首跳；回程与之不同时，`reply` 描述本端观察到的入站末跳。

## 宿主 TUN 入口

`member-host [--policy FILE] HOST_CONFIG` 建普通宿主 TUN；`--policy` 语义与 `member-daemon` 相同，`member-host-native` 是同一入口的历史别名。入口需要完整的两份配置：宿主配置（管理员持有，0600）和它指向的成员配置。

宿主进程必须以 root（euid 0）启动，因为独占创建 TUN、在宿主命名空间添加地址和宿主路由都需要该特权（设备侧还需要 `/dev/net/tun` 与 `CAP_NET_ADMIN`）；随后它把实际协议子进程降权到配置指定的 `runtime_uid`／`runtime_gid`。非 root 启动在任何 TUN 创建前就被拒绝。

```bash
set -euo pipefail
cargo build -p bee-cli --locked
# 生产默认策略（DirectPolicy），宿主配置与成员配置分开持有
sudo target/debug/bee member-host /absolute/device/host.toml
# 再收窄到一份受保护的主机策略文件
sudo target/debug/bee member-host --policy /absolute/device/host.policy.toml /absolute/device/host.toml
```

成员配置沿用常驻入口的字段，不放业务命名空间字段。最小示例：

```toml
identity_file = "/absolute/device/identity"
ticket_file = "/absolute/device/device.ticket"
roots = ["<64位小写十六进制Authority公钥>"]
state_dir = "/absolute/device/state"
bind = ["10.203.0.1:47817"]
initialize = true
control_socket = "/absolute/device/control/member.sock"

[[bootstraps]]
ticket_file = "/absolute/home/home.ticket"
endpoints = ["10.203.0.2:47817"]
```

`identity_file`、`ticket_file`、`state_dir`、`control_socket` 必须是绝对路径；`roots`、`bind` 非空，`bootstraps` 可为空数组；首次创建状态用 `initialize: true`，恢复用 `false`。成员配置不允许出现 `duration_seconds`、`business_pid`、`business_inode` 或 `guest_bind`，后者由入口自己创建和管理。不带 `--policy FILE` 时 `guest_bind` 必须是 loopback 地址（`BAD_GUEST_BIND` / `SERVICE_GUEST_LOOPBACK_REQUIRED`）；非 loopback 监听只能由 `--policy FILE` 显式批准。

旧配置里的 `scope` 字段仍被接受，但只是向后兼容的标签：`"loopback"` 依然把每个 `bind` 与 bootstrap 地址约束在 loopback 上，`"isolated"`／`"native"` 被接受并忽略，其它拼写按 `BAD_MEMBER_SCOPE` 拒绝。它不选择运输、也不关闭 HopAuth。

宿主配置与成员配置分离：

```toml
member_config = "/absolute/device/node.toml"
runtime_uid = 1000
runtime_gid = 1000
tun_name = "bee0"
allowed_prefixes = ["172.29.0.0/16", "fd42:6::/32"]
```

- `member_config` 必须是绝对路径。
- `runtime_uid`／`runtime_gid` 不能为 0；协议子进程降权到该 uid/gid，清空补充组、能力集，并置 `no_new_privs`。校验数字身份和 IPC 凭据，不要求特定组名或初始 user namespace。
- `tun_name` 为 1～15 个 ASCII 字母、数字、`_` 或 `-`；已存在的普通接口或同名 TUN 一律拒绝，不会被改动。
- `allowed_prefixes` 为 1～16 个互不重叠的前缀，接受等价 IP 拼写，但不得含主机位，且必须落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内；`bee host-config` 的缺省值是成员 NodeIP 的两段派生空间 `172.29.0.0/16` 与 `fd42:6::/64`。
- `tun_gso` 为可选布尔值，`bee host-config` 默认不写该字段。缺省时自动协商 TCP GSO，内核不支持所需能力时在交接设备前回退到普通 TUN；其他错误仍使启动失败。显式 `true` 强制启用，协商失败时启动失败；显式 `false` 使用普通 TUN。只接受 TOML 布尔值，`null`、字符串或数字按 `HOST_CONFIG_JSON` 拒绝。启用时 TUN 带 `IFF_VNET_HDR`，读侧按 10 字节 `virtio_net_hdr` 解析，IPv4／IPv6 TCP 超大包由 `tun-rs` 分段后逐包检查和转发。写侧逐包前置 10 字节全零头；UDP 内层 offload、ECN 与 TUN GRO 暂不启用。运行中遇到无效头或未知帧会丢弃，不会切换设备格式。

可选的 `[[coexist]]` 由宿主助手在交接 TUN 前生效，不从成员配置或 IPC 读取。每个条目为 `allowed_prefixes` 的每个同族目的前缀各安装一条 `fwmark … to … prohibit` 规则。省略或设为 `coexist = []` 时，不读取也不修改内核规则表。例如 `bee host-config --coexist-tailscale /etc/bee/host.toml` 生成：

```toml
[[coexist]]
fwmark = "0x80000"
mask = "0xff0000"
priority = 5200
```

- 最多 8 个条目；`fwmark` 和 `mask` 接受无符号 32 位 TOML 整数或十进制／`0x` 十六进制字符串。`mask` 不得为 0，且 `fwmark` 在掩码之外不得置位。`priority` 为互不重复的 `1..=32765` 整数，不使用内核保留的 `0`、`32766`、`32767`。目的范围只来自 `allowed_prefixes`，不能单独指定。
- 可重复指定 `--coexist-fwmark MARK/MASK@PRIO`，也可和 Tailscale 预设一起使用。预设只匹配相应标记；自定义 `fwmark = 0` 也会匹配未标记流量。规则必须排在相关的路由查找之前才会生效，参见[部署指南](deployment.md#63-与-tailscale-共存)。
- 助手保留已存在的完全匹配规则，只添加缺失规则。所选优先级有其他规则时以 `HOST_COEXIST_RULE_CONFLICT` 拒绝启动；查询或添加失败也不会继续交接。退出时只撤销本实例确认添加成功的规则。不要在助手运行期间并发改动这些优先级；若检测到冲突，收尾会保留该优先级的规则并记录 `HOST_COEXIST_CLEANUP_FAILED`。强制终止或内核操作未能确认时，可能需要管理员核对残留规则。

启动按顺序校验宿主配置、成员配置、TUN 独占创建，任一失败都在创建 TUN 前返回 `HOST_CONFIG_JSON`、`HOST_CONFIG_MODE`、`HOST_MEMBER_CONFIG_PATH`、`HOST_RUNTIME_UID`、`HOST_TUN_NAME`、`HOST_PREFIX_SCOPE`、`HOST_PREFIX_OVERLAP` 或 `HOST_MEMBER_CONFIG_FORBIDDEN_FIELD` 等稳定标识。宿主上已有覆盖同一前缀的路由时以 `HOST_ROUTE_CONFLICT` fail-closed 拒绝。TUN 的 MTU 固定 1280，只安装业务地址和对端的宿主路由，不设默认路由。`ready` 事件给出实际 TUN 名、绑定和节点地址，不含业务命名空间字段。该入口仍运行在前台，收尾由 `stop`、SIGINT、SIGTERM 触发。宿主进程被 SIGKILL 时，TUN 随降权协议子进程退出由内核回收，控制 socket 与其它残留路径需按上节核对后处理。

## IP 桥接范围

正式成员的 TCP 继续接受 Service 权限检查。UDP 与 ICMP 按节点 L3 权限授权，受管网络仍检查成员、节点 ACL、地址归属和有效租约；没有 UDP 端口级 ACL，TCP Service 端口规则不限制同数字的 UDP 端口。往返通信需要双向节点 ACL。Guest 与 Exposure 的范围不变。

MTU 保持 1280。IPv4 仅接受无选项、未分片的基础头；IPv6 仅接受直接 TCP、UDP 或 ICMPv6，不遍历扩展头。ICMP 接受 echo、destination unreachable、time exceeded、parameter problem，以及 IPv6 packet too big。不接收 redirect、邻居发现或路由器公告。该范围还不能视作任意 IP 协议透传。

## 验证

普通回归覆盖真实 socket 的并发、权限、大小上限、慢连接、断开和停止行为，以及 CLI 退出码 0／3／4 与结果一致、stdout 写失败时的提示。业务验证需要 Linux user/network namespace、`/dev/net/tun`、`unshare`、`nsenter`、`ip`、`ping` 及 Python 3：

```bash
set -euo pipefail
cargo build -p bee-cli --features lab --locked
python3 -B scripts/member-daemon-check.py --run --binary target/debug/bee
```

脚本使用 `lab` 构建中的 `bee fixture` 创建全新测试身份，并创建自有 namespace，仅在这些 namespace 中设置地址与路由；验证实际认证路径、64 KiB TCP、双栈 1024B UDP 原样往返与 ping、持久化回复、并发 CLI 的 0／3 退出码、活动代理停止、受管成员查询、启动失败清理、三种正常停止、重启和 SIGKILL 残留负例，还包括 stdout 无读端时 daemon 不退出、仍能应答 `status` 并正常 `stop`。持久请求与停止并发时，分别记录回复交付和最终落盘，不从结果未知推断已经接纳或提交。它不修改宿主网络，也不代替跨网络或通用 IP 验证。不同 uid 的实际连接拒绝与主机策略文件的退役时机尚需相应执行环境；同 uid 的恶意进程不属于此控制通道的隔离边界。

宿主 TUN 入口另有自有命名空间检查，只在该脚本创建并回收的 mount/pid/net namespace 内配置 veth、地址和 TUN，不修改宿主路由或防火墙。`--run` 需要 root 以及 `unshare`、`nsenter`、`setpriv`、`mount`、`ip`、`ping`；`--self-test` 只用 mock 和临时目录，不需要 root。

```bash
set -euo pipefail
cargo build -p bee-cli --features lab --locked
python3 -B scripts/member-host-check.py --self-test
sudo python3 -B scripts/member-host-check.py --run \
  --binary target/debug/bee --binary-sha256 "$(sha256sum target/debug/bee | cut -d' ' -f1)"
```

不带 `--run` 时脚本不执行任何动作，`--self-test` 只跑钩子断言。`--run` 要求初始 user namespace 的 root 身份，校验二进制摘要后在自有命名空间内验证宿主配置拒绝、TUN 独占创建、协议子进程降权、双栈 TCP／UDP 与 ping、`stop`／SIGINT／SIGTERM 收尾及 SIGKILL 后的 TUN 回收，并保留残留 socket 作为异常结果。环境禁止非特权 ICMP 时，ping 用例记为 `blocked` 而不调整 sysctl，整轮状态为 PARTIAL。PASS 只表示自有命名空间内的权限与清理结果，不表示真实宿主上的公网验收。
