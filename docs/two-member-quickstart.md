# 双节点快速开始

本文给出从两份成员票据到两个成员在本机隔离环境内完成业务往返的最短路径，并集中列出成员配置字段的默认值、取值、单位和权限前提。全程只用 user/network namespace 与 loopback：业务命名空间由协调器创建，TUN 由成员进程在其中创建，不改宿主路由、防火墙、DNS 或 sysctl，也不需要原生网络许可。

业务范围见[常驻成员与本地控制](member-daemon.md#ip-桥接范围)：TCP 走 Service 权限检查，UDP 与 ICMP 按节点 L3 权限授权，IPv4 只接受无选项、未分片的基础头。这不是任意 IP 协议透传。

## 1. 隔离双节点脚本

`scripts/member-daemon-check.py` 会在本机创建自己的 user/network namespace，用 `mesh-lab fixture` 生成两份票据并验证真实内核 TCP、双栈 UDP 和 ping，停止后核对 TUN 回收。它不执行原生网络实验，也不修改宿主网络，但确实会创建并回收隔离资源。

前提：Linux、Rust 与 Cargo 1.99 或更新、可访问的 `/dev/net/tun`、可用的 user namespace，以及 `unshare`、`nsenter`、`ip`、`ping`、Python 3。

```bash
set -euo pipefail
mkdir -p .tmp
export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp"
cargo build -p mesh-lab --locked
python3 -B scripts/member-daemon-check.py --run --binary target/debug/mesh-lab
```

- 必须显式带 `--run`，否则脚本只报错退出，不执行任何动作。
- 工作目录与两份控制 socket 都在 `TMPDIR` 下；指向仓库内较短的 `.tmp/` 是为了避免 Unix socket 路径超限。
- 外层时限 150 秒。成功打印一行 JSON，`status` 为 `PASS_OWNED_DAEMON`，退出码 0；失败非零退出并在 stderr 给出失败片段。
- 覆盖范围：认证路径安装后的 65,536 字节 TCP、双栈 1,024 字节 UDP 原样往返、双栈 ping、并发控制命令、`stop`／SIGINT／SIGTERM 收尾与重启、SIGKILL 残留 socket 负例、失败启动不残留 socket。PASS 只代表该自有命名空间内的结果。

## 2. 用你自己的两份票据

脚本创建的命名空间在退出时回收，因此要长期使用需要已有（或自备）一个协调器。协调器必须提供以下四项，Bee 不会替你做：

1. 一份自有 user namespace（例如 `unshare --user --map-root-user`）；成员进程与业务命名空间持有者共享同一 `uid_map`。
2. 自己的 network namespace 内的 Mesh UDP 入口。本文用 `scope: loopback`，两份 `bind` 是 `127.0.0.1` 上互不相同的端口。
3. 每个成员各一个业务 network namespace，且持有者与成员进程同父。成员启动时校验：成员自己的 `uid_map` 不是完整的宿主映射；持有者的 `PPid` 等于成员的父进程且两者 `uid_map` 相同；`/proc/<pid>/ns/user` inode 相同；`/proc/<pid>/ns/net` inode 等于配置的 `business_inode`。任何一项不符都在创建 TUN 前拒绝。
4. 业务命名空间内的 `bee0` 地址、链路状态和到对端的路由。Bee 只创建 TUN 与收发分组。

| 事项 | 负责方 |
|---|---|
| 外层 user/network namespace、两份 `bind` 端口 | 协调器 |
| 业务 network namespace 的创建与存活 | 协调器 |
| 业务命名空间内的 `bee0`（MTU 1280，只在进程存活期间存在） | 成员进程 |
| `bee0` 地址、置 up、到对端的路由 | 协调器或操作方 |
| 发现、认证、Session、路径安装、业务收发 | 成员进程 |
| 身份、票据、`state_dir`、权限与时钟 | 操作方 |

用 shell 包裹成员时要 `exec`（如 `sh -c 'exec ...'`），否则多一层 fork 会让 `PPid` 对不上，启动报 `TUN_NAMESPACE_NOT_HARNESS_CHILD`。持有者必须全程存活，它退出后不会再被引用为 `business_pid`，重启成员需重新取得持有者。

### 2.1 材料

- 每个成员一份 `identity-create` 生成的身份文件，属性要求见第 3.1 节；私钥不出本机。
- 每个成员一份 `ticket-issue` 签发的成员票据（MTK1，189 字节），票据必须属于同一 NetworkID。`relay` 控制能否转发，`data` 控制是否授予业务承载资格：`data: false` 的成员仍可准入并完成握手，只是不参与业务地址派生、也不被登记为业务对端。
- 每个成员一个预先创建的 `state_dir` 与一个控制 socket 目录。
- 每个成员一个业务命名空间持有者，提供 `business_pid` 与 `business_inode`。

票据细节见[身份与成员票据](node-provisioning.md)。

### 2.2 两份镜像配置

两份票据必须属于同一 NetworkID，`roots` 必须包含各自票据的签发 Authority 公钥。两个成员除路径、端口和对端引用外完全对称。先写 A：

```json
{
  "identity_file": "/absolute/node-a/identity",
  "ticket_file": "/absolute/node-a/device.ticket",
  "roots": ["PUT_64_LOWERCASE_HEX_AUTHORITY_PUBKEY_HERE"],
  "state_dir": "/absolute/node-a/state",
  "bind": ["127.0.0.1:47817"],
  "scope": "loopback",
  "bootstraps": [
    {
      "ticket_file": "/absolute/node-b/device.ticket",
      "endpoints": ["127.0.0.1:47819"]
    }
  ],
  "business_pid": 12345,
  "business_inode": 4026532000,
  "initialize": true,
  "control_socket": "/absolute/node-a/control/member.sock"
}
```

B 镜像同一份内容：换成自己的 `identity_file`、`ticket_file`、`state_dir`、`control_socket` 与 `business_pid`／`business_inode`；`bind` 改成 `127.0.0.1:47819`；`bootstraps` 指向 A 的票据与 `127.0.0.1:47817`。`roots` 填各自票据的签发 Authority 公钥，端口按本次环境实际值改写。

- 两个成员互为 bootstrap，与脚本一致；只配一侧的形态本文未验证。
- `bootstraps[].ticket_file` 是对端票据的本地副本，读取时同样要求组和其他位为空，否则启动报 `UNSAFE_SERVICE_CONFIG_FILE`。票据是签名授权材料，不含私钥，但仍不应扩散。
- `business_inode` 取 `readlink /proc/<pid>/ns/net` 里 `net:[数字]` 的数字，等价于 `stat -Lc %i /proc/<pid>/ns/net`。
- `bind` 写实际端口，不要用 `:0`：bootstrap 的 `endpoints` 是预先写好的 literal 地址。启动后以 `ready` 的 `bind` 核对实际绑定。
- 首次启动用 `initialize: true`；同一 `state_dir` 再次启动必须改为 `false`，不能靠重新初始化绕过恢复检查。

启动并等待 `ready`（含 `node`、`bind`、`node_ipv4`、`node_ipv6`、`business_pid`、`business_inode`、`tun`、`public_deployment_allowed: false`）：

```bash
set -euo pipefail
target/debug/mesh-lab member-daemon /absolute/node-a/member.json
```

stdout 是行式 JSON 事件日志，不读 stdin。判活与状态以控制 socket 为准；日志不是存活信号，也不能代替状态查询。

### 2.3 状态

查询命令与成员必须在同一个 user namespace 内执行（`uid` 映射不同时会报 `UNSAFE_CONTROL_*`）：

```bash
set -euo pipefail
SOCKET=/absolute/node-a/control/member.sock
target/debug/mesh-lab control "$SOCKET" '{"op":"status"}'
```

- `diagnostics.reachable[].active_paths` 大于 0 表示该对端有可用路径；`diagnostics.neighbors` 给出 bootstrap 配置端点、仍有效的端点、Hop epoch 与有效 tuple 数。
- `bridge`／`mesh` 是两侧读写与丢弃计数，业务前后对比可看增长，但判据仍是端到端结果。
- 字段都是本地观测：发送计数不等于对端收到。未启用治理管理面时 `config_status` 返回 `MANAGEMENT_NOT_ENABLED`，属预期。

### 2.4 业务确认

TCP 65,536 字节、双栈 1,024 字节 UDP、双栈 ping 的完整结果以第 1 节的脚本为准，手工只做一条最小确认。下面这些命令同样要在协调器的 user namespace 内执行，变量按本次实际值填写（取值来自各自 `ready` 与业务命名空间持有者）。先在 A 侧配好：

```bash
set -euo pipefail
KEEPER_A_PID=12345      # A 的业务命名空间持有者 pid
A_V4=172.29.1.2         # A 的 ready.node_ipv4
B_V4=172.29.1.3         # B 的 ready.node_ipv4
A_NS="/proc/$KEEPER_A_PID/ns/net"
nsenter --net="$A_NS" -- ip link set lo up
nsenter --net="$A_NS" -- ip address add "$A_V4/32" dev bee0
nsenter --net="$A_NS" -- ip link set bee0 up
nsenter --net="$A_NS" -- ip route add "$B_V4/32" dev bee0 advmss 1096
```

B 侧用同样方式配置自己的 `bee0`：地址取 `B_V4`，到 A 的路由取 `A_V4`，同样 `advmss 1096`。`advmss 1096` 与脚本一致，改动会让大段 TCP 表现不同。

地址按 NodeID 派生，两族总是同时产出：IPv4 为 `172.29` 加 NodeID 最后两个字节（`172.29.a.b/32`），IPv6 为 `fd42:6::` 前缀加 NodeID 低 8 字节（`fd42:6::xxxx:xxxx/128`）。`ready` 事件里的 `node_ipv4`／`node_ipv6` 就是这两项，已安装路径与流量统计按它们区分。IPv4 只取低 2 字节，两个成员的值碰巧相同时该 IPv4 对双方都不生效（IPv6 不受影响）；仍用 `ready` 的值，不要手改地址。

宿主入口同样按两族同时派生地址，`host.json` 的 `allowed_prefixes` 必须同时覆盖 `172.29.0.0/16` 与 `fd42:6::/64`（`bee host-config` 的缺省值就是这两个）。把 `allowed_prefixes` 收成只剩 IPv4 会返回 `HOST_VIEW_OUTSIDE`，不会退化成单族。宿主上 ULA 能否真正物化还取决于本机的既有路由：已经把这些前缀当作外部覆盖的环境会让助手以 `HOST_ROUTE_CONFLICT` fail-closed 拒绝，详见[部署到一台 Linux 主机](deployment.md#122-未验收)。

两侧都配好后，在同一个 shell 里直接确认连通：

```bash
set -euo pipefail
nsenter --net="$A_NS" -- ping -4 -n -c 2 -W 3 "$B_V4"
```

`ping` 可能被环境的 ICMP 策略拦住；此时结论只是 ICMP 不可用，不能据此否证 TCP／UDP。双向 65,536 字节 TCP 与双栈 1,024 字节 UDP 原样往返仍以第 1 节脚本为准。

### 2.5 停止

```bash
set -euo pipefail
SOCKET=/absolute/node-a/control/member.sock
target/debug/mesh-lab control "$SOCKET" '{"op":"stop"}'
```

清理完成后才回复 `stopped`，随后 socket 被进程删除，`bee0` 随 TUN 句柄关闭由内核回收。`stop`、SIGINT、SIGTERM 等价；SIGKILL 会留下 socket，只有确认原进程已退出、且该路径确属本实例时才由操作方删除。结果不确定与超时语义见[控制权限与结果](member-daemon.md#控制权限与结果)。

## 3. 成员配置参考

成员配置拒绝未知字段和任意层级的重复 JSON 键。字段错误会指出位置（例如 `$.bootstraps[0].endpoints[0]`），不回显配置值。配置文件本身也受保护文件检查：普通文件、属主为当前 euid、组和其他位为空、不跟随符号链接、不超过 64 KiB。

启动先预检配置，再绑定控制 socket、创建或改写成员状态。端口被占用、业务命名空间 inode 与实际不符、DHT 密钥无法打开等运行环境错误仍在使用资源时报告；此时可能已经有持久状态，启动失败不会自动删除它。

### 3.1 必需字段

| 字段 | 取值 | 单位／格式 | 约束 |
|---|---|---|---|
| `identity_file` | 绝对路径 | MKI1 文件 | 组和其他位为空、属主为当前 euid、普通文件、不跟随符号链接 |
| `ticket_file` | 绝对路径 | MTK1 票据 | 同上；最多 189 字节；票据的 NetworkID 必须属于本网络 |
| `roots` | 1–4 项 | 64 位小写十六进制公钥 | 受信任 Authority，必须包含各自票据的签发 Authority 公钥 |
| `state_dir` | 绝对路径 | 目录 | 由操作方准备；脚本以 0700 创建。持久化含义见[运行、持久状态与恢复](operations.md) |
| `bind` | 1–2 项 | literal socket 地址 | 本节点 Mesh UDP 入口，不解析 DNS；`loopback` 仅回环，`isolated` 还允许私有 IPv4 和 ULA IPv6，不允许通配或公网地址 |
| `scope` | 字符串 | `loopback`、`isolated`、`native` | 与入口配对，`native` 只给 `*-native` |
| `bootstraps` | 0–4 项 | `{ticket_file, endpoints}` | 字段必须存在，空数组合法；每项 `endpoints` 1–2 个 literal 地址。对端票据副本按同样权限检查 |
| `initialize` | 布尔 | 无默认值 | 首次 `true`，恢复必须 `false` |
| `business_pid` | 整数 | pid | 业务命名空间持有者；非宿主入口必填，宿主入口禁止 |
| `business_inode` | 整数 | net namespace inode | 与 `business_pid` 配套校验 |

`member-daemon` 另需 `control_socket`：绝对路径；父目录为规范路径（无符号链接）、当前用户所有、权限恰为 0700；已存在的路径一律拒绝，包括残留 socket 与同名普通文件。

### 3.2 可选字段

| 字段 | 默认 | 取值 | 说明 |
|---|---|---|---|
| `control_socket` | 无 | 绝对路径 | `member-daemon` 必填；非 daemon 入口出现即拒绝 |
| `duration_seconds` | 无 | 1–900 秒 | 非 daemon 入口必填；daemon 配置出现即拒绝 |
| `guest_bind` | 不启用 | socket 地址 | 仅带业务命名空间的入口生效；宿主入口禁止 |
| `exposure_enabled` | `false` | 布尔 | 仅对 `expose` 命令生效 |
| `tcp` | 不启用 | `{listen, dial}` | 仅 `*-native` 入口可用；`listen` 与 `dial` 各 ≤4 项，地址不能是未指定地址、组播、端口 0；`dial` 需 `peer`（64 位十六进制 NodeID）与同族 `source`／`endpoint`，`peer` 与 `source` 不得重复，`source` 不得等于任何 `listen` |
| `connectivity` | 不启用 | `{stun, mapping, dht}` | 见[成员连通性](member-connectivity.md)；`mapping`／`dht` 需对应 feature，缺失时明确拒绝；`stun` ≤8 项，`socket` 是既有 Mesh UDP socket 索引；`dht.secret_file` 须为已存在的绝对路径 |
| `path_mode` | `failover` | `failover`、`flow_balance`、`aggregate` | 只影响调度，不授予权限 |
| `aggregate` | 无 | 4 个 flow 字段加 `capacity_bps`／`latency_us` | 仅 `path_mode: "aggregate"` 时必填，其他模式出现即拒绝。flow 字段为 `source`、`destination`、`source_port`、`destination_port`，`protocol` 固定 TCP；`capacity_bps` 与 `latency_us` 都是两项数组，依次为 IPv4、IPv6；`capacity_bps` 单位为位／秒，`latency_us` 为单位微秒的单向模型（非 RTT） |
| `management` | 不启用 | `{state_file, root, epoch, realm, signer_file}` | `state_file`、`root`、`epoch`、`realm` 必填；路径为绝对路径，`root` 64 位、`realm` 32 位十六进制。受管网络还需治理授权、ACL 与地址分配 |
| `legacy_management_mode` | 无 | `managed`、`unmanaged` | 只用于旧 MSQ1 成员，见[运行、持久状态与恢复](operations.md) |
| `statistics` | `{mode: "builtin"}` | `{mode: "off"\|"builtin"}` 或 `{mode: "otel", endpoint}` | `otel` 需 `otel` feature；端点仅支持 `http://`，不得带用户信息、查询参数或片段 |

原生许可中的 `hosts[].name` 与 `network_group` 为受保护配置声明的不透明标签：1–32 个 ASCII 字母、数字、点、连字符或下划线，不是系统主机名、系统组或内置身份白名单，也不会授予权限。端口不按约定数字全局保留，仍按非零、实际配置、许可和绑定冲突检查。TCP 与 UDP 可同时保持验证；具体的回退及 STUN/Punch 限制见[成员连通性](member-connectivity.md)。宿主 TUN 入口与本节隔离实验入口不同；宿主降权校验不限制初始 user namespace，仍要求非特权 UID/GID、无能力集以及受保护 IPC，见[部署说明](deployment.md)。

### 3.3 入口与组合

| 入口 | 需要的材料 | `scope` | 业务命名空间 |
|---|---|---|---|
| `member-daemon CONFIG` | `control_socket` | `loopback`／`isolated` | 必需 |
| `member-daemon-native CONFIG PERMIT` | 同上 + 许可 | `native` | 必需 |
| `member CONFIG` | stdin、`duration_seconds` | `loopback`／`isolated` | 必需 |
| `member-native CONFIG PERMIT` | stdin、`duration_seconds`、许可 | `native` | 必需 |
| `member-host HOST_CONFIG` | 宿主配置、root 启动 | `isolated`／`loopback` | 由入口管理 |
| `member-host-native HOST_CONFIG PERMIT` | 同上 + 许可 | `native` | 由入口管理 |

- `scope` 与入口不匹配会在任何 Journal、成员 socket 或 TUN 创建前拒绝：`native` 配普通入口是 `SERVICE_REAL_NETWORK_PERMIT_REQUIRED`，反向是 `SERVICE_NATIVE_SCOPE_REQUIRED`，没有回退。
- 宿主入口禁止 `business_pid`、`business_inode`、`duration_seconds`、`guest_bind`（`HOST_MEMBER_CONFIG_FORBIDDEN_FIELD`）。
- `tcp` 只在原生入口可用；本文的双成员路径不经过它，TCP 走的是 TUN 上的真实内核 TCP。
- `connectivity` 的未知字段、类型错误或越界值一律拒绝；`ready` 不代表后端已发现对端或映射成功。
- 上限：`bind` ≤2 项，`roots`、`bootstraps` 各 ≤4 项，bootstrap 内 `endpoints` ≤2 项；`proxy` 与 exposure 各 ≤16 条；Service／Policy／Grant／Exposure 命令体 ≤1,250 个十六进制字符；控制通道与服务 stdin 的每条请求上限 64 KiB。内存与持久文件限额见[运行、持久状态与恢复](operations.md#6-容量上限与耗尽行为)。

### 3.4 权限与时钟前提

- `member-daemon` 不需要 root；业务命名空间内的 TUN 需要该 user namespace 里的 `CAP_NET_ADMIN`，由协调器进入自有 user namespace 时获得。宿主 TUN 入口是唯一要求 euid 0 的路径。
- 控制 socket 服务端与客户端都检查 Unix peer uid，只允许当前 euid；同 uid 的恶意进程不属于该通道的隔离边界。socket 为 0600，已有路径不覆盖。
- 两端 wall clock 需在约 1 秒内一致：会话证书按 `当前时间 − 1` 到 `当前时间 + 7200` 秒签发，对端时钟快 2 秒以上即可让握手失败（`CERT_EXPIRED_OR_STATIC_MISMATCH`）。运行期间不要手工改表。
- 票据与 Policy 同样按 wall clock 过期，过期标记不可清除，只能由更高 revision 的新票据恢复。

## 4. 边界

- `mesh-lab fixture` 的参数是目录与数量，只生成本机隔离验证材料：目录须为尚不存在的绝对路径，数量 2–4，Authority 现场生成且私钥不导出，`public_deployment_allowed` 固定为 `false`。它不能替代 `identity-create`／`ticket-issue`，生成的票据、地址、端口不能抄进长期配置。
- 本文所有地址、路由和端口只落在业务命名空间与协调器自己的 network namespace 内；宿主路由、防火墙、DNS、sysctl、既有连接一律不动。需要普通宿主 TUN 时属于 `member-host` 入口，不在本文范围。
- 不在本文验收范围：跨物理网络、非回环 scope、真实 NAT 与打洞、原生网络许可与映射、受管治理写入（AddMember／ACL／租约）、不同 uid 的实际连接拒绝、容量耗尽行为。
- 实测状态：第 1 节脚本的覆盖范围仅限于它自己创建并回收的 user/network namespace，成功时只打印 `PASS_OWNED_DAEMON`，不代表真实主机或真实 PID 1 下的结果。隔离双实例与两台物理主机的实测边界见[部署到一台 Linux 主机](deployment.md#12-已实测与未验收)。
