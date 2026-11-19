# 常驻成员与本地控制

Linux 成员可以常驻前台运行，由终端或服务管理器监督。进程不 fork，不自行安装系统服务。本页的 `member-daemon` 业务接口使用协调器创建的自有 user/network namespace，支持双栈 TCP、UDP、ping 与限定 ICMP 错误报文。普通宿主 TUN 使用独立的 `member-host` 入口。Bootstrap、UDP 直连与可选连通性配置见[成员连通性](member-connectivity.md)。

## 配置与启动

先按[身份与成员票据](node-provisioning.md)准备本设备身份、票据和受信任 Authority。沿用已有成员配置中的身份、状态、监听地址、bootstrap、治理以及业务 namespace 字段：

1. 删除 `duration_seconds`；常驻配置禁止出现该字段。
2. 增加 `control_socket`，使用当前用户拥有的可信 0700 目录中的绝对路径，例如 `/absolute/device/control/member.sock`。父目录必须已存在，采用无符号链接的规范路径。
3. 首次创建状态才用 `initialize: true`，恢复必须用 `false`，不得重建缺失状态来绕过恢复检查。受管网络仍需原 M8 授权、ACL 和地址分配。

```bash
set -euo pipefail
cargo build -p mesh-lab --locked
target/debug/mesh-lab member-daemon /absolute/device/member.json
```

它不读取 stdin，关闭 stdin 不会退出；stdout 输出有界 JSON 事件，看到 `ready` 才表示启动完成。查询和停止从另一个终端进行：

```bash
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"status"}'
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"statistics"}'
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"config_status"}'
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"stop"}'
```

`config_status` 要求已启用 M8。原签名治理、Service、Guest 与 Exposure 命令沿用同一分派和授权检查；控制通道不会把本地同用户身份转换成远端成员权限。一次调用只提交一条 JSON，结果中的 `command_error` 表示命令执行拒绝，调用方应检查 `event`，不能仅根据 CLI 的退出码判断命令成功。

Native 入口为 `mesh-lab member-daemon-native CONFIG PERMIT`，配置 scope 必须为 `native`。它只消费既有明确指定的许可，不延长许可；许可到期或关闭后清理并非零退出。本次没有增加长期原生网络许可或解除公网限制。

## 控制权限与结果

Socket 为 0600，服务端和客户端均检查实际 Unix peer uid；只允许当前 euid。已有路径一律拒绝，包括残留 socket，不会自动删除。正常退出只删除本进程记录的 socket 对象；同名替换文件保留。

最多同时处理 8 条连接，每条只接受一个换行结束的 JSON。输入上限 64 KiB，响应上限 256 KiB；客户端和服务端分别使用覆盖 IO、排队和回复的 5 秒单调期限。无自动重试。

命令提交后，如果连接中断、超时或结果无法完整交付，客户端报告 `CONTROL_RESULT_UNKNOWN`，即操作可能已经执行并落盘。查询实际状态再决定后续动作，不能直接重放变更。`config_queued` 仍只代表排队，`committed: false` 不表示治理已完成。

## 停止与恢复

`stop`、SIGINT、SIGTERM 均先停止接纳，再清理 Guest、Exposure、TCP transport、代理任务和持久化 worker。`stop` 仅在收尾成功后回复 `stopped`，错误使进程非零退出。停止回复交付之后若控制连接任务异常，进程仍非零退出，已发出的结果无法撤回。慢磁盘操作依赖内核返回，5 秒客户端期限不保证停止已经失败或完成。

SIGKILL 无法优雅清理，可能留下 socket。确认原进程已经退出并核对该路径确属本实例后，由操作方删除残留；程序拒绝猜测和自动删除。状态文件按[运维说明](operations.md)恢复，不删除或回退序号和授权 floor。

原 `member` 和 `member-native` 继续使用 stdin、1～900 秒期限，且拒绝 `control_socket`。

## IP 桥接范围

正式成员的 TCP 继续接受原 Service 权限检查。UDP 与 ICMP 按节点 L3 权限授权，受管网络仍检查成员、节点 ACL、地址归属和有效租约；没有 UDP 端口级 ACL，TCP Service 端口规则不限制同数字的 UDP 端口。往返通信需要双向节点 ACL。Guest 与 Exposure 的范围不变。

MTU 保持 1280。IPv4 仅接受无选项、未分片的基础头，IPv6 仅接受直接 TCP、UDP 或 ICMPv6，不遍历扩展头。ICMP 接受 echo、destination unreachable、time exceeded、parameter problem，以及 IPv6 packet too big；具体 type/code 和引用检查见[桥接决策](adr/member-ip-bridge.md)。不接收 redirect、邻居发现或路由器公告。该范围还不能视作任意 IP 协议透传。

## 验证

普通回归覆盖真实 socket 的并发、权限、大小上限、慢连接、断开和停止行为。业务验证需要 Linux user/network namespace、`/dev/net/tun`、`unshare`、`nsenter`、`ip`、`ping` 及 Python 3：

```bash
set -euo pipefail
cargo build -p mesh-lab --locked
python3 -B scripts/member-daemon-check.py --run --binary target/debug/mesh-lab
```

脚本创建全新测试身份和自有 namespace，仅在这些 namespace 中设置地址与路由；验证实际认证路径、64 KiB TCP、双栈 1024B UDP 原样往返与 ping、持久化回复、并发 CLI、活动代理停止、受管成员查询、启动失败清理、三种正常停止、重启和 SIGKILL 残留负例。持久请求与停止并发时，分别记录回复交付和最终落盘，不从结果未知推断已经接纳或提交。它不执行新 Native 实验，不修改宿主网络，不代替三网络或通用 IP 验收。不同 uid 的实际连接拒绝与 Native 许可退休尚需相应执行环境；同 uid 的恶意进程不属于此控制通道的隔离边界。
