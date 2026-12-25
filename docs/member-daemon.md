# 成员配置、运行与本地控制

`bee member run [--mode host|userspace] [--policy FILE] [--json] [--trace-startup] <member.toml>` 在 Linux 前台运行一个成员，缺省为 `host`。host 模式在进程当前 network namespace 创建 TUN，需要 `/dev/net/tun` 和 `CAP_NET_ADMIN`；userspace 模式不打开 TUN，也不安装内核路由。两个模式均通过本地控制 socket、SIGINT 或 SIGTERM 停止。隔离环境需要在启动进程之前选择其 network namespace。

[双成员快速开始](two-member-quickstart.md)演示 userspace 运行，其中[两台 Linux 主机（host 模式）](two-member-quickstart.md#两台-linux-主机host-模式)介绍 host 模式部署。Guest 使用[独立配置](guest-runtime.md)。

## 本机成员 TOML

建议使用 `bee member join` 生成配置，参见[入网材料](node-provisioning.md)。成员配置是当前运行用户所有、对组和其他用户关闭的普通文件，不跟随符号链接，大小至多 64 KiB；未知或重复字段会被拒绝。路径使用绝对路径。`member.toml` 是本地配置，不是网络 profile 或治理声明。

运行的成员读取启动命令指定的文件。随包模板通过 `bee member run --instance NAME` 读取[注册表](management-api.md)中的 `member_config`，下例使用 `office` 实例；`join` 默认却写到状态目录，除非使用 `--config-output` 指定服务路径。修改前用 `systemctl cat bee@office.service` 核对 `ExecStart`，同时检查是否存在 drop-in；以实际服务路径为准，不要假定状态目录里的同名文件会被读取。修改服务使用的配置后，按维护窗口执行 `sudo systemctl restart bee@office.service` 使配置重新加载；重启会中断现有会话。

| 字段 | 用途 |
| --- | --- |
| `identity_file`、`ticket_file`、`roots` | 身份、成员票据及 1–4 个受信 Authority 公钥；票据必须匹配身份和受信根 |
| `state_dir`、`initialize` | 成员状态目录和首次初始化标记；已有状态的使用和恢复见[运行与恢复](operations.md) |
| `alias` | 本机别名，缺省为 `bee` |
| `bind`、`listen_port`、`family_preference`、`interfaces` | Mesh UDP 监听与接口策略；支持 `IP:PORT` 或 `IFACE:PORT`，详见[连通性](member-connectivity.md) |
| `bootstraps` | 对端票据路径及其外层 endpoint，详见[双成员快速开始](two-member-quickstart.md) |
| `kernel_relay` | Linux 专用中继支持布尔值或 [`"auto"`](#自动选择数据面)。省略时使用常规用户态成员。使用条件见[内核中继](#内核中继) |
| `kernel_endpoint` | Linux 加密端点支持布尔值或 [`"auto"`](#自动选择数据面)，默认关闭。使用条件见[内核端点](#内核端点) |
| `control_socket` | 必填的本地控制 socket 绝对路径 |
| `host_config` | 可选的宿主配置绝对路径；仅 host 模式加载 |
| `[management]` | 必填的治理状态配置：`state_file`、`root`、`epoch`、`realm`；可选 `signer_file` 和 `initialize` |
| `[auto_claim]` | 自动申请地址的策略，包括 `enabled`、`prefer_v4`、`prefer_v6`、`strict_preferred`、`auto_pin` |
| `admin_socket`、`admin_public_key`、`admin_local_operator`、`admin_authority`、`admin_audit`、`admin_audit_rotate_segments`、`admin_audit_dir` | 本地管理 socket、签名权限及审计，见[管理 API](management-api.md) |
| `packet_acl` | 本机 IP 包规则；网络规则经治理确认 |
| `guest_bind`、`guest_l3_bind`、`exposure_enabled` | 旧 Guest TCP listener、节点级 L3 Guest UDP 发现/签发 listener（单个地址或 IPv4/IPv6 两项数组；若显式地址与某个实际 Member UDP 绑定 tuple 相同则复用该 Member socket 分流，不另建监听）和 Exposure 开关，要求 host 模式；参见[Guest](guest-runtime.md) |
| `guest_l3_targets` | Guest L3 查询其他 Member 时使用的可信外层 UDP 候选表：最多 64 项，`node` 为 64 位小写十六进制 NodeID（不能是本机或全零），`address` 为非未指定 IP、非零端口；它保存目标 Member 的外层 L3 listener，内层目标与外层候选的地址族可不同，Member 按外层地址族选择实际可达的 `guest_l3_bind` socket；带 `--policy FILE` 时须为策略允许的 UDP endpoint |
| `guest_l3_relay_binds` | 可选 Guest Gateway 精确 UDP 本地 tuple 池：单个或最多 8 项数组，每项唯一、非未指定 IP、非零端口；带策略时每项须为策略声明的 UDP listener，无策略时只允许 loopback；启动时校验并传入 Gateway |
| `guest_publications` | 可选的本机精确 Guest 目录发布 opt-in 列表；每项必须给出 `relation` 和 64 位十六进制 `guest`（GuestID），可写正整数 `valid_until`（Unix 秒）或省略/写 `"never"` 表示永久；最多 256 项、每关系最多 64 项、不允许重复或通配。只影响本机目录响应，不授予访问权；详见[跨网 peering](peering.md#按需发现授权与建链) |
| `dns` | 可选 Magic DNS listener，`listen` 为 loopback 地址与非零端口 |
| `tcp`、`connectivity`、`path_policy`、`path_mode`、`aggregate` | 外层承载、发现及路径选择，见[成员连通性](member-connectivity.md) |
| `limits`、`statistics` | 协议容量和统计设置；协议容量不限制进程 RSS |
| `log_level` | 状态转换日志阈值，支持 `debug`、`info`、`warn`、`error`，默认 `info`；启动时读取，修改后重启生效 |
| `routing` | 可选路由广告及授权；需要转发或 masquerade 的场景应核实 host 权限 |
| 跨网 peering | 不在成员 TOML 中声明；关系、用途策略、签发委托和发现入口由治理与运行时管理，见[跨网 peering](peering.md) |

前台运行默认将事件以文本写入标准输出。加 `--json` 后，每个事件输出一行 JSON。随包的 systemd 模板显式指定 `--json`，可用 `journalctl -u bee@office.service` 查看 office 实例的事件。日志队列有容量限制，输出拥塞时可能丢失事件。早期事件没有 `level` 字段。`log_level` 只过滤带等级的新事件，`debug` 默认关闭。

`[management].signer_file` 指向本机治理根的身份文件，公钥必须匹配 `root`；配置后，本机可以对已授权提案签发治理根确认。省略时，提案需要由可连接的外部治理根确认。`admin_public_key` 和 CLI 的 `--admin-key` 用于管理 socket 认证，CLI 的 `--signer` 用于签署提案；它们不能替代成员进程的治理根签名配置。查看 `bee admin governance head` 的 `local_root` 可确认本机是否持有治理根签名器。身份文件须由成员运行用户拥有并限制访问。

`--policy FILE` 以受保护的策略文件约束外层运输；省略时使用直接策略。配置本身不会代替成员、地址、服务或数据包授权。默认策略只接受物理接口；在私有隔离 veth 等虚拟接口上显式启用非回环 `guest_bind` 或 `guest_l3_bind` 时，策略的对应 `interfaces` 条目必须显式标记 `virtual = true`，并精确列出接口、UDP/TCP listener 与来源范围；未标记条目仍拒绝虚拟链路，实际 socket 通过该策略绑定。

节点级 L3 的外层目标与 Gateway 绑定池示例：

```toml
guest_l3_bind = "10.200.0.1:47824"
guest_l3_relay_binds = ["10.200.0.1:47825", "10.200.0.1:47826"]

[[guest_l3_targets]]
node = "<目标 Member 的 64 位小写十六进制 NodeID>"
address = "10.200.0.2:47824"
```

`guest_l3_targets` 的 `address` 是目标 Member 可达的外层 UDP L3 listener，不是内层 Bee 地址；内层 IPv4 地址可以由外层 IPv4 或 IPv6 候选承载，实际发送 socket 由候选的外层地址族选择。未带 `--policy FILE` 时 `guest_l3_relay_binds` 只能使用 loopback；带策略时其每项和 `guest_l3_targets` 的目标 endpoint 都必须由策略明确允许。`guest_l3_targets` 与 `guest_l3_relay_binds` 只提供 L3 发现/中继路径，不替代 Guest 地址、关系或数据包 ACL 授权。Guest 侧 `[l3].peering_bind` 的配置、带 permit 时的精确绑定和禁用跨网边界见[Guest 运行时](guest-runtime.md#l3-按需模式)。

`guest_publications` 是本机受控的目录发布 opt-in，放在成员 TOML 顶层，格式为：

```toml
[[guest_publications]]
relation = "<32 字节关系 ID 的小写十六进制>"
guest = "<32 字节 GuestID 的小写十六进制>"
# 可省略或写 "never" 表示永久；否则为正整数 Unix 秒
valid_until = 1799000000
```

每项只能明示精确 GuestID，不支持通配或 GuestAny。运行时仅对针对该精确 Guest 的单个目录查询生效，且仍须现有 discovery 策略的受众、字段和可见级别允许；同时要求当前治理中存在 ACTIVE 的 Guest 地址、以及匹配请求者的显式精确 `RemoteToLocal` Guest Allow 规则。任何治理 Deny（包括覆盖该 Guest 的 `GuestAny` 或分组 Deny）都会阻止额外发布；本地列表不能扩大治理授权，也不能代替包访问控制。修改列表可经 `bee admin config reload` 应用；撤销、规则过期、Guest 地址失效或关系/策略失效后不再发布新响应，已有目录缓存最多 60 秒且响应有效期不晚于本地/规则到期时间。该配置仅由安装本补丁的服务端读取，旧 Guest 客户端无需升级；回退到未包含该字段的旧服务端二进制前须移除 `guest_publications`，否则旧配置解析器会拒绝未知字段。

`auto_claim.enabled` 只控制本机是否自动申请动态地址，省略时开启。`prefer_v4`、`prefer_v6` 与 `strict_preferred` 只影响本机候选选择。`auto_pin` 默认开启，并且只在持有治理根签名器的节点上生效：观察到有效激活的动态成员地址且 IPAM 或治理状态变化后，根会写入 `pinned` 持久保留。自动固定不会覆盖手工静态预留，也不会重新固定管理员显式释放过的同一地址；成员之后获得不同动态地址时仍可自动固定，完全关闭需设置 `auto_pin = false`。地址池地址范围改变时，旧的自动固定记录会先释放，再固定新地址。关闭本机 `auto_claim.enabled` 不会停止为其他成员自动固定地址。

## 自动选择数据面

Linux 成员使用 `--mode userspace`，按角色设置顶层字段 `kernel_relay = "auto"` 或 `kernel_endpoint = "auto"`。两者互斥。票据、邻居、监听地址、路径模式和策略仍须满足对应内核角色的要求，配置不兼容会拒绝启动。

模块安装到当前内核模块目录并执行 `depmod` 后，成员在启动或 `config.reload` 时查询 `bee_dco` Generic Netlink family，会触发内核按模块别名自动请求 `modprobe` 加载对应内核的 `bee_dco`；成员进程不需要 `CAP_SYS_MODULE`，也不需要单独的 systemd 加载服务。模块缺失、签名被拒绝或加载失败仍表现为能力检查失败，`"auto"` 按下列原因回退用户态，显式 `true` 报错。运行中不会周期性重试加载或重选。

配置校验通过后，启动时检查 `bee_dco` 是否支持当前角色和外层地址族。检查通过时选择内核；显式设为 `true` 时检查失败就报错。使用 `"auto"` 时，仅以下能力检查错误允许回退到用户态。中继仍是专用中继，端点按普通用户态成员运行，不会创建 TUN，也不能通过 `bee0` 收发业务包。

| `fallback_reason` | 原因 |
| --- | --- |
| `DCO_FAMILY_NOT_FOUND` | 找不到 `bee_dco` Generic Netlink family |
| `DCO_FEATURES_UNSUPPORTED` | 缺少当前角色或地址族需要的能力 |
| `DCO_PERMISSION_DENIED` | 系统拒绝能力查询 |
| `DCO_CHECK_TIMEOUT` | 能力查询超时 |

用 `bee member status --json` 或管理接口 `node.status` 查看 `kernel_relay` 和 `kernel_endpoint`。角色的 `requested` 为 `auto`、`kernel` 或 `userspace`；没有保留角色选择记录时为 `null`。启动时省略字段、设置 `kernel_endpoint = false`，以及普通成员设置 `kernel_relay = false` 都不会保留对应记录；纯中继票据设置 `kernel_relay = false` 则记录为 `userspace`。`enabled` 表示已启用对应内核角色，`active` 表示节点当前有该角色的本地绑定记录，内核是否生效还需核对 `kernel_dataplane`。`active = false` 也可能是正在等待握手或授权。未回退时 `fallback_reason` 为 `null`，不能据此断定内核转发已生效。

能力检查不保证后续授权和绑定成功。其他检查错误、授权失败、解绑或重放窗口交接失败均不会触发自动回退；运行中不会定期重选。排查与重新选择方法见[数据面回退与恢复](operations.md#数据面回退与恢复)。

## 内核端点

每台 Linux 主机只加载一个 `bee_dco`。按[模块说明](../kernel-dco/README.md)安装到当前内核模块目录并执行 `depmod` 后，成员选择 `kernel_endpoint` 时会在能力查询中触发内核自动加载，也可以显式预加载。成员进程需要网络管理权限和进程密钥环访问权限。两端均使用具有数据权限且无中继权限的票据，双方的治理视图须包含对方、有效的同族内层地址分配和双向节点授权（网络默认允许或显式 ACL）。

按[双成员快速开始](two-member-quickstart.md)准备成员目录，将双方的外层地址换成各自主机间可达的 IPv4 或 IPv6 地址，两端使用同一地址族。IPv6 地址用方括号包裹，例如 `[fd12:3456::1]:51820`，使用明确的非链路本地单播地址。以下是其中一端的顶层配置，保留入网生成的身份、信任根、治理状态及控制 socket 配置。另一端对调地址并引用本端票据。

```toml
kernel_endpoint = true
bind = ["192.0.2.1:51820"]
bootstraps = [
  { ticket_file = "/srv/bee/peer/member.tckt", endpoints = ["192.0.2.2:51820"] },
]
```

在 `bootstraps` 中指定 1 至 4 个具有数据权限的通信对端，纯中继不占用数据对端名额。所有邻居合计不得超过 `limits.neighbors`。需要中继时，两端还可加入仅有中继权限的邻居，每个邻居各使用一个与本机地址族相同的地址和端口组合。可用 `bee admin config reload` 提交完整的 `bootstraps` 列表来增删邻居。移除对端会撤销相关授权，重新加入要重新握手。直接更换同一邻居的票据或地址需要重启。所有成员的治理视图须包含沿途成员。收发路径须互为反向，邻居握手绑定相邻节点，端到端握手绑定通信对端。

默认 `path_mode = "failover"` 对每个对端启用一对路径。默认优先较短路径，要求优先中继时先选中继。双方按节点 ID 确定方向，再比较路径 ID。`path_mode = "flow_balance"` 为不同下一跳选择授权路径。当前节点规划器为每个对端保留最多两条路径，内核接口支持最多四条。两端应使用相同模式，并为相同的路径提供双向授权。路径集变化时，只要原端到端会话、地址对和授权仍有效，就能在保留计数器和接收窗口的情况下更新路径。会话过期、地址变更、撤权、没有可用路径或更新失败时停止绑定，恢复需要重新握手。聚合调度仅支持用户态。

可在第三台主机按[内核中继](#内核中继)运行专用中继，用 `kernel_dataplane.counters.relay_packets` 的增量核对转发。

省略 `--policy`、`tcp`、`connectivity`、`routing`，且不要启用需要逐包检查的跨网关系或本地逐包 ACL。端点与内核中继互斥。内核端点只转发已授权地址对之间的 IPv4 和 IPv6 报文。双方通过签名 READY 协商 Bee 分片能力后，可以在帧预算 1200 字节的路径上使用 1280 字节的内层 MTU。存在需要逐包检查的治理规则时停止内核授权。

在主机上给 `bee0` 配置与治理分配一致的内层地址。IPv6 业务需将 MTU 设置为至少 1280 字节，并确认双方支持分片或路径能承载完整的加密帧。示例假定两端为 `10.95.0.1` 和 `10.95.0.2`，外层路径帧预算为 1200 字节。另一台主机相应替换地址。

```sh
ip link set bee0 up mtu 1156
ip addr add 10.95.0.1/24 dev bee0
bee member run --mode userspace /srv/bee/member/member.toml
```

`userspace` 表示守护进程不创建宿主 TUN。两端自动建立邻居和端到端会话，双向路径激活后将尚未收发 DATA 的会话一次性移交内核。执行 `bee member status --socket "$SOCKET"` 查看 `kernel_endpoint.enabled` 和 `kernel_endpoint.active`。`kernel_endpoint.active_paths` 统计节点已交给内核且本地授权租期未满的路径对总数。用双向 IP 流量及 `bee0` 的收发计数确认转发。`kernel_dataplane.active_endpoints` 显示内核当前有效的端点数。各对端独立续约和撤销，每次授权最多 3 秒，绑定失效后需要重新协商。单个对端的会话授权失败不影响其他有效绑定。

更新单条节点 ACL 时，如果地址版本不变、原转发表已确认且能确定唯一的主体和资源，内核立即撤销涉及该授权方向的端点。其他端点可以继续使用现有会话，直到原租约到期。写盘和确认新转发表期间不安装或续约，路径或邻接失效仍会停止绑定。恢复后逐个复核路径、地址和剩余租期。任一方向撤权都会停用该端点的双向收发，重新授权后需要新会话。

更换同一规则的主体或资源、批量变更、地址冲突待处理等无法单独复核的情况会暂停所有端点。治理视图失效或共享控制操作失败时，所有端点停止转发。执行 `bee member stop --socket "$SOCKET"` 并等待退出，再卸载模块。

### 端点在线切换

启动时已选择 `kernel_endpoint = true` 或 `"auto"` 的成员，可在同一进程内通过 `config.reload` 重新选择后端。需要本地操作权限和全网 `MANAGE_PEERING`。将下列单行写入 TOML 补丁文件，使用[中继切换示例](#内核中继)中的重载命令提交。

```toml
kernel_endpoint = false
```

`false` 切回用户态，`true` 要求内核能力可用，`"auto"` 重新检查并按结果选择。普通成员首次启用端点角色仍需配置并重启。将 `false` 持久化后，下次启动按普通用户态成员处理。

实际后端改变时，端点停止原会话并重新握手。内核解绑未确认时不会开放用户态 DATA。即使重载结果为 `active`，双向路径也可能仍在建立，切换期间的在途报文可能丢失。通过两端的 `bee member show` 确认回程，再验证实际业务。用户态可使用 `bee member bench`，不会接管 `bee0` 或创建 TUN。切回内核后还需检查 `kernel_dataplane.active_endpoints` 和 `bee0` 的内层地址。重新选择相同后端不会主动重建会话。

## 内核中继

在 Linux 主机按[模块说明](../kernel-dco/README.md)构建并在初始网络命名空间加载 `bee_dco`；成员选择 `kernel_relay` 时会通过 Generic Netlink 查询触发自动加载。运行成员的账户需要网络管理权限和进程密钥环访问能力。此处 `--mode userspace` 表示成员不创建宿主 TUN；授权的中继 DATA 由模块转发。

管理员先为两端签发具有数据权限的成员票据，再使用 `bee network member add` 的 `--relay --no-data` 为中继签发专用票据。三方的治理状态都需包含这三个成员，较早签发的成员包可用 `bee network member refresh` 更新。中继完成入网后，替换 `member.toml` 中的同名顶层字段，保留身份、信任根、治理配置和控制 socket：

```toml
kernel_relay = true
bind = ["127.0.0.1:51820"]
bootstraps = [
  { ticket_file = "/srv/bee/left/member.tckt", endpoints = ["127.0.0.1:51821"] },
  { ticket_file = "/srv/bee/right/member.tckt", endpoints = ["127.0.0.1:51822"] },
]
```

中继只接受一个 IPv4 或 IPv6 监听地址，至少配置两个邻居，数量上限由 `limits.neighbors` 决定。每个邻居使用同一地址族内唯一的地址和端口组合，路径模式使用默认的 `failover`。省略 `--policy`、`tcp`、`connectivity`、`routing`，且不要启用需要逐包检查的跨网关系。可通过 `bootstraps` 热更新增删邻居。新增邻居须有可用的邻居槽位且地址未被占用，握手完成后才可转发。更换同一邻居的地址或票据、修改发现配置需要重启。显式设置 `kernel_relay = true` 时，内核能力不足会导致启动失败。

```sh
bee member run --mode userspace /srv/bee/relay/member.toml
```

在另一终端将 `SOCKET` 设置为配置中的 `control_socket`，执行 `bee member status --socket "$SOCKET"`。`kernel_relay.enabled` 表示已选择内核后端，`active` 表示运行时最近确认的绑定状态。单向路径激活后即可转发，反向通信需要另建路径。新增或释放路径时，其余路径保留已有重放窗口。等待授权期间控制报文正常处理，DATA 不转交用户态代发。

使用纯中继票据时，显式配置 `kernel_relay = true` 选择内核中继，`kernel_relay = false` 选择可切换的专用用户态中继。两种配置使用相同的邻居和路径约束。启动后可通过[管理 API](management-api.md) 的 `config.reload` 切换。管理员须具备本地操作权限及全网 `MANAGE_PEERING` 权限。以下示例中的 `PATCH` 是只含 `kernel_relay = false` 的 TOML 文件，`GENERATION` 是当前配置代次。

```sh
bee admin config reload "$PATCH" --base-generation "$GENERATION" --socket "$ADMIN_SOCKET" --admin-key "$ADMIN_KEY"
```

默认只修改运行中的后端，追加 `--durable` 可持久化配置。检查返回值中的 `state` 与 `effective.state`，再查询成员状态。切换时保留有效路径和重放窗口，无法确认窗口归属时撤销相关路径。省略了 `kernel_relay` 的普通成员需要先显式配置专用中继并重启。

验证时核对两端收到的 IP 包及 `/sys/class/net/bee0/statistics/tx_packets` 的增量。授权受成员票据、治理角色、地址和路径有效期共同限制。授权失效后旧路径停止转发，恢复通信需要重新建路。停止时执行 `bee member stop --socket "$SOCKET"`，等进程退出后再卸载模块。

## 内核转发统计

`bee member status` 和管理接口 `node.status` 的 `kernel_dataplane` 字段显示内核当前报告的模式、授权状态和计数器。没有本地绑定时返回 `null`，查询失败时返回 `{"error":"DCO_STATE_UNAVAILABLE"}`，其他成员状态仍可读取。计数器从模块加载起累计，跨绑定保留。比较两次采样的差值可区分中继提交、端点交付、来源不符、认证失败、重放及过期丢包。统计口径见[内核绑定状态与统计](../kernel-dco/README.md#generic-netlink-绑定状态与统计)。

## 同网 UDP 组播与广播

仅 Linux `host` 模式的用户态 UDP 成员支持。每个参与者需要治理地址、有效成员票据和独立的角色授权。发布者与每个参与者需要直连的已认证控制邻接，数据可以经过中继。各段需要双向确认同一邻接实例，接收者另需与发布者建立端到端会话。不要与内核卸载、TCP 或跨网转发混用。功能默认关闭，修改配置须重启。

以下是订阅兼中继的成员配置片段，追加到由 `bee member join` 生成的 TOML。仅接收时将 `relay` 设为空数组、`relay_limit_bps` 设为零；发布端把业务组写入 `publish`。各端使用相同的目的端口。单独设置角色列表只观察本地成员状态；设置业务参数后必须同时提供正整数 `rate_bps`、`port` 和出口配置。

```toml
[egress]
limit_bps = 12000000
relay_limit_bps = 10000000

[multicast]
publish = []
subscribe = ["239.192.0.42", "ff15::beef"]
relay = ["239.192.0.42", "ff15::beef"]
port = 46000
rate_bps = 4000000
queue_ms = 250
broadcast = []
```

`rate_bps` 是规划使用的内层 IP 码率，不等于外层带宽。`egress` 按每个实际副本计入 Bee 帧与 IP/UDP 开销，本机和中继共用上限。`queue_ms` 是显式实时流的本跳最长排队时间；省略或为零时仅使用出口的资源保护上限。它不是端到端时延保证。整包需满足路径预算，超出时拒绝，不提供透明组播分片。路径预算为 1200 B 时内层最多 1088 B。

管理者可离线计算治理资源 ID，例如：

```sh
bee admin acl multicast-resource --role subscribe --domain 1 --group 239.192.0.42 --source any
```

将输出作为 `bee admin acl put` 的 `--resource`，以接收节点 ID 为 `--subject` 授予 `allow`。按相同方法分别授权发布者 `publish` 和中继 `relay`。`--source` 可指定同族源 IP，指定源组播需应用显式加入该源。还需满足节点 ACL、报文策略、已分配源地址和中继资格。核实治理操作已提交并在各端生效。本机配置不能授予治理权限。仅中继不取得内容密钥。

发送程序选择 Bee 接口和已分配的源地址，接收程序在该接口加组；确认系统把业务和 IGMPv3 或 MLDv2 报告交给该 TUN。程序先于接口启动时应重新加组。使用 `bee member stats --socket "$SOCKET" --json` 查看 `multicast` 的邻接、计划、树、租期、预留和实际外层字节，并对照接收程序的序号与源地址。控制就绪和排队不代表送达。

组播参与者需统一升级到支持分树序号的版本。`multicast.sequence_gaps` 为乱序等待窗口结束后仍缺失的树内序号数；`queue_drops` 为本机交付队列满导致的丢弃，`rate_drops` 为中继限速丢弃。按反馈周期累计，不代表某个物理接口的丢包率。
低频 IPv4 广播需要在 `broadcast` 列出 `255.255.255.255` 或当前治理成员地址池的定向广播地址（不含 `/31`、`/32`），另行授予该地址的发布和接收许可。只向同域获准接收者直发，不转到 LAN；不要求加组，不自动开放单播回复。IPv6 没有广播。

## 宿主 TUN 入口

宿主配置控制 TUN 名、允许的私有地址前缀、可选 GSO、共存规则与可选的私有 peering 策略路由表。未指定 `host_config` 时先读取 `/etc/bee/host.toml`，该文件不存在时才使用内置默认值。需要定制时由管理员创建 root 所有的配置，并在成员 TOML 顶层指定其绝对路径。`host-config` 不覆盖已有文件；host 模式的部署和启动步骤见[两台 Linux 主机（host 模式）](two-member-quickstart.md#两台-linux-主机host-模式)。

```bash
sudo bee member host-config --tun-name bee0 --prefix 10.95.0.0/24 /etc/bee/host.toml
```

例如在成员配置的首个表之前加入 `host_config = "/etc/bee/host.toml"`。修改身份、监听、bootstrap、治理或 DHT 等成员设置时编辑服务实际读取的 `member.toml`；修改 TUN 名、允许的地址前缀、GSO、共存规则或 peering 策略路由时编辑它指向的 `host.toml`。两者是不同用途的文件，`host.toml` 由成员配置引用，不用于指定成员配置路径。host 配置接受 `tun_name`、`allowed_prefixes`、可选 `tun_gso`、`coexist` 和 `peering_routing`。地址范围应覆盖该成员要物化的地址，并与外层传输地址分开。`tun_gso` 省略时自动协商，`true` 强制，`false` 禁用。网卡和路由属于启动进程所在的 network namespace。

多网络宿主可在 `host.toml` 加入每个实例独占的私有表，把当前跨网关系产生的宿主路由与主表成员路由分开：

```toml
[peering_routing]
table = 100
source_priority = 10000
fallback_priority = 10256
```

也可以用 `bee member host-config --peering-table 100 [--peering-source-priority 10000] [--peering-fallback-priority 10256]` 渲染同样的配置。跨网关系产生的宿主路由以 `protocol 66` 标记装入私有表，并安装位于 `main` 之前的目的规则：先以 `suppress_prefixlength 0` 查主表具体路由，未命中时再查私有表。未绑定源地址的普通流量因此先使用本地成员 `/32` 等主表具体路由，默认路由不会抢先匹配，只有主表没有非默认匹配时才回退到 peering 表。其他 Bee 实例的主表冲突检查会跳过带该标记的私有表路由。路由内容只来自当期有效关系和目录，不在成员 TOML 中配置导入/导出前缀。

在独立 user namespace 中以 root 运行 host 模式时，将宿主 UID/GID 0 映射为 namespace 内的 0。若成员文件或可执行文件位于普通用户的 `0700` 主目录内，再将该目录的 UID/GID 原样映射；仅映射 root 无法遍历所有者未映射的目录。成员文件和控制 socket 父目录仍须由运行用户所有，控制目录可使用 `0700`。如果实验需要与宿主的 `/etc/bee/host.toml` 分开，可显式指定另一个受保护的 `host_config`，或仅在独立 mount namespace 中遮盖 `/etc/bee`。使用 pasta 转发时，从外层附加到已建立的 network namespace（`--netns-only --netns`），保持 Bee 进程原有的 UID/GID 映射。

## 诊断 host 启动

打包的 `bee@.service` 使用 `Type=notify`。host 进程确认本机 TUN 上已有可用成员地址和内核路由后，向 systemd 发送 `READY=1`。前台运行时若未设置 `NOTIFY_SOCKET`，不发送通知。通知仅代表本地就绪，普通服务重启仍会关闭 TUN 和已有会话。

诊断时为 `bee member run` 添加 `--trace-startup --json`。成员向 stdout 输出 `member_startup` JSON 事件，其中 `unix_us` 为调用点记录的 Unix 微秒。默认不输出这些事件。事件通道满或 stdout 已关闭时，可以缺少观测记录；成员运行不受影响。

| `stage` | 观测点 |
| --- | --- |
| `begin` | 开始读取成员配置之前 |
| `udp_bound` | 已打开全部 Mesh UDP 监听 socket |
| `tun_open` | 已打开 TUN，尚未确认业务地址与路由 |
| `peering_route_available` | 转发循环首次看到逻辑跨网路由 |
| `peering_routes_applied` | 含跨网路由的内核路由集应用成功；路由集变化时可以重复出现 |
| `first_peering_tx` | 成功发送首个跨网 IP 包 |
| `first_peering_rx` | 成功处理首个发往本机或本网的跨网 IP 包 |

在已启用跨网关系的环境中，让对端持续发送 `ping -D -i 0.05`，只重启被测成员。用同一主机记录的路由事件和 ping 序号核对恢复时间。`ready` 表示本地启动就绪；跨网恢复应以实际收到 Echo Reply 为准。

## Windows 前台成员

Windows 缺省使用 `userspace`，标准用户可运行，无需 Wintun。`host` 必须显式指定，并从提升权限的 PowerShell 启动。使用 `bee member join` 生成配置，在 `bind` 中指定实际承载 Mesh UDP 的本地 `IP:PORT`，例如 `192.168.50.20:48120`。不要填写通配地址或 Bee 自己的 TUN 地址。多网卡可配置多个本地地址：每个 UDP socket 固定使用其核验过的接口，系统默认出口改变时不会改走 Bee TUN。字面地址暂时不存在时成员保持运行，原地址重新出现或同一地址所属适配器的身份、索引变化时自动重建监听；若要跟随 DHCP 切换到新地址，仍需更新配置并重启。`node.status` 的 `transport` 字段报告 `offline`、`partial` 或 `available` 及等待的声明。

从 [Wintun 官网](https://www.wintun.net/) 获取官方签名发行包。验证 `wintun.dll` 的 Authenticode 签名后，由管理员将与 Bee 进程架构匹配的 DLL 安装到 Windows 系统目录（x64 的 `%SystemRoot%\System32`）。Bee 不打包 DLL，只从系统目录加载；无需从其他 VPN 软件复制 DLL。首次启动由 Wintun 安装签名驱动。Bee 停止时仅移除自己的适配器，不卸载共享驱动。

同一网络和成员身份在重启后使用相同的适配器 GUID，接口名为 `Bee1`、`Bee2` 这样的编号名称，设备描述固定为 `Bee Virtual Network`（Wintun 会在设备描述后追加 ` Tunnel`）；连接配置文件名显示注册项的 `name` 网络名，不再显示 `Bee-<GUID>` 散列。编号记录在成员 `state_dir` 的 `windows-adapter` 文件中并在重启后复用；同一主机运行多个实例且记录编号已被占用时，新实例顺延选择空闲编号并更新记录。接口索引可能改变，防火墙规则应按接口名和实际地址限定，不要按索引绑定。升级自 `Bee-<GUID>` 接口名的版本时，管理员需核对新接口和地址，将原有专属规则一次性改绑到新接口。更换网络、成员身份或地址后需重新核对规则。重启时，如果上次的同 GUID 接口仍在 Windows 接口表中，Bee 最多等待 180 秒才报占用错误。等待期间未启动控制入口，可按 Ctrl+C 取消。用 PowerShell 停止旧进程时，应在启动新进程前释放旧的 `Process` 对象（`$process.Dispose()`）。若仍报占用，先确认原进程及其接口已消失，不要删除现有网卡。同 GUID 接口等待超时或 `Bee N` 名称被其他 GUID 占用时报告适配器冲突。Bee 不自动开放入站端口，也不会接管同名或同 GUID 的已有设备。

```powershell
bee member run --mode host C:\path\to\member.toml
bee member status --socket '\\.\pipe\<配置中的管道名>' --json
bee member stop --socket '\\.\pipe\<配置中的管道名>'
```

Windows 上可用 `bee doctor --config C:\path\to\member.toml` 读取受保护的成员配置、核对身份与票据材料并查询运行状态；没有 `--instance` 注册表。`--only dataplane` 按运行状态中的 `mode` 和 Wintun `applied` 字段报告 userspace 或 host 模式。

Windows 成员与 Linux 使用相同的 `[statistics]` 配置和本地 `local.statistics` 控制结果，公共客户端 `observability().statistics()` 与本地控制协议可读取固定形状的计数快照。`mode = "off"`、`"builtin"` 和 `"otel"` 与其他平台一致；本地采集需要构建时启用 `telemetry` feature（默认启用），关闭后配置仍可解析但所有计数为零；`otel` 还要求启用 `otel` feature，并配置经过校验的 `http://` Collector 基地址。`bee member show`、`bee member stats` 及 `bee.stats.v1` 文档在 Windows 同样可用；Windows 状态暂不报告 `bridge` 明细、`mesh.udp_sockets` 和 PMTU 明细，相关字段保持为空或省略。

Windows `host` 模式支持本网成员互通和已授权跨网关系的用户态交付，并按当前关系和目录安装跨网宿主路由；IPv4 使用成员私有地址，IPv6 使用 ULA，MTU 为 1280。`tun.applied` 显示已回读确认的配置版本和设备代次，初次配置或撤路时可为空；发送环满时丢弃整包并累加 `tun.ring_full_drops`。可用本地命名管道或 Ctrl+C、Ctrl+Break 正常停止。Windows 不支持 Linux `--policy`、`host_config`、LAN 转发、NAT、Guest、Service 代理、raw socket 或内核快速路径；可在操作系统防火墙中按应用、接口、端口配置访问范围。

在 Windows `host` 模式下，本机 TUN 发往本网成员或跨网关系的非聚合流量遇到会话或路径尚未就绪时，最多等待 5 秒。所有目标共用一个队列，最多暂存 32 个包，包缓冲区总容量不超过 32 KiB。超限时丢弃新包。`bee member status` 的 `tun.waiting_packets` 和 `tun.waiting_bytes` 分别显示当前等待的包数和缓冲区总容量。

需要 NAT 映射观测时，在受保护的成员 TOML 末尾加入以下配置。将示例中的文档地址替换为获准使用的实际服务器，`socket` 是 `bind` 中从 0 开始的索引。最多配置 8 项。默认不发起 STUN 请求；配置后成员从已有 UDP 套接字发起 Binding 请求，每 20 秒刷新。服务器能看到外层地址和端口。观测地址只用于发现，不代替成员认证或路径验证。

```toml
[[connectivity.stun]]
socket = 0
server = "192.0.2.1:3478"
```

Windows 跨网通信使用与 Linux 相同的统一关系和撤销模型，不在成员 TOML 中配置网关映射或导入/导出前缀。成员按当前治理关系从本网签发服务取得材料，按业务包触发目录发现、访问授权和按需会话，并由同一路径控制器选择直连、转发或隐私中继路径。Windows 检查已有地址和宿主路由冲突，出错时检查具体接口，不要删除其他网络的路由。

用 `bee member status --socket <PIPE> --json` 核对 `head`、`node_ipv4`、`node_ipv6`、`tun.applied`、`connectivity_summary.stun` 和 `peering.relations[]`。用 `bee member show --socket <PIPE>` 核对关系用途、材料、会话、路径和缺失环节，再用业务地址检查应用往返。

## Windows 服务

Windows 为每个网络实例注册一个服务控制管理器（SCM）服务，行为与 Linux 的 `bee@<instance>.service` 对应。先以提升权限的管理员账户准备成员配置和材料，再注册实例：

```powershell
bee member join --package C:\ProgramData\Bee\incoming\package `
  --bind 192.168.50.20:48120 --bootstrap C:\ProgramData\Bee\incoming\peer.tckt 203.0.113.10:48120 `
  "$env:LOCALAPPDATA\BeeMember"
bee service install --instance office --config "$env:LOCALAPPDATA\BeeMember\member.toml" --name office.bee
bee service start --instance office
bee service status --instance office --json
```

`service install` 在 `%ProgramData%\Bee\networks.d\<instance>.toml` 写入公开只读实例注册项（SYSTEM 和 Administrators 可写，普通登录用户只读），并创建显示名为 `Bee Mesh (<instance>)` 的服务。服务名是 `Bee-<instance>`，启动命令为 `"<安装目录>\bee.exe" service run --instance <instance>`，以 LocalSystem 运行并启用自动启动；失败恢复策略为 60 秒内最多三次、每次延迟 2 秒重启。`service uninstall` 停止并删除服务，同时移除注册项，但保留成员配置、身份和状态。`--instance` 同时适用于 `member run/status/stop/show/stats` 和 `doctor`；未指定时自动选择唯一的启用实例。

服务日志写入 `%ProgramData%\Bee\logs\<instance>\member.jsonl`，单个文件达到 8 MiB 后轮换为 `member.jsonl.1`。服务进程没有控制台，事件不再输出到 stdout。Windows 服务只运行 host 模式，需要已安装 Wintun DLL；首次启动可能需要管理员在 Windows 防火墙中按程序、接口和端口放行入站通信。

LocalSystem 服务创建的成员命名管道允许本机已认证用户连接：普通用户只能查询状态和统计，`member stop` 与 `bench` 控制需要管理员令牌；管理管道只允许 SYSTEM 和 Administrators 连接，管理请求仍需签名挑战。前台运行的非服务成员继续沿用同一账户校验。安装包升级前会停止指向当前安装目录的 `Bee-*` 服务，写入文件后恢复升级前正在运行的实例；卸载时停止并移除这些服务。

## 控制权限与结果

成员控制 socket 的父目录须为运行用户所有的安全目录。实例运行目录 `/run/bee/<实例名>` 为 `0755`，`member.sock` 为 `bee:bee`、权限 `0666`；任意本机用户可连接并查询状态与统计。本地控制使用 `bee-control-protocol` 的 v2 有界帧与 Protobuf RPC（不发送逐行 JSON），非服务 UID 只允许 `local.status` 和 `local.statistics`；`local.stop` 等本地写操作及其他本地控制方法仍需服务 UID（`bee`）或 root。请求 ID、幂等键、方法分支和结果分支由协议消息校验；失败返回结构化 `RpcError`，包含 `code`、`reason`、`message`、`retryable`。`bee member status/show/stats/stop/bench` 使用同一组类型化 `local.*` 方法，`--json` 输出保持既有的 JSON 结果形状；`bee tools control` 接受 JSON 信封并转换为 v2 请求，便于调试。停机期间已排队但尚未执行的请求以 `MANAGEMENT_UNAVAILABLE` / `CONTROL_STOPPING` 拒绝，且不声称请求已执行。以下假设 `SOCKET` 是配置的绝对路径：

```bash
bee member status --socket "$SOCKET"
bee member show --socket "$SOCKET"
bee member show --socket "$SOCKET" --json
bee member stats --socket "$SOCKET" --json
bee member stop --socket "$SOCKET"
```

`member show --json` 输出本地控制方法 `local.status` 结果中的单行 JSON，包含调度路径、对端和路径指标。文本模式会按需另查单调时钟，以显示路径剩余寿命。管理 RPC 的节点身份和治理就绪状态请用 `member status --json` 查询。

停止响应成功表示清理已完成。强制终止可能留下 socket，须确认实例已退出且路径属于该实例后再处理。管理 socket 的权限和请求语义见[管理 API](management-api.md)。

## Magic DNS

Linux 和 Windows 成员可在本机同时监听 TCP 和 UDP。将以下配置加入成员 TOML，重启对应实例。监听地址必须是回环地址，端口不能为零；同机多个实例应使用不同监听地址或端口。

```toml
[dns]
listen = "127.0.0.1:15359"
```

默认域是 `bee`。管理员可设置网络域和成员名称。所有同步治理记录的成员都必须先升级到支持 DNS 治理操作的版本。以下命令在管理端执行，`KEY` 为治理根身份文件，`ADMIN` 为管理套接字，`NODE` 是目标成员的 64 位十六进制节点 ID。

```bash
bee admin dns set-domain --domain office.bee --signer "$KEY" --admin-key "$KEY" --socket "$ADMIN" --wait
bee admin dns set-node --node-id "$NODE" --name laptop --signer "$KEY" --admin-key "$KEY" --socket "$ADMIN" --wait
bee admin dns list --admin-key "$KEY" --socket "$ADMIN" --json
```

域名由单个小写 DNS 标签和 `.bee` 组成。成员与服务共享短名，不得使用 `svc` 或 8 位、16 位十六进制节点前缀。按操作 ID 核对提交和生效状态，等查询端同步到相同治理版本后，在启用监听的成员上验证：

```bash
dig @127.0.0.1 -p 15359 laptop.office.bee A
dig @127.0.0.1 -p 15359 laptop.office.bee AAAA +tcp
```

成员地址以已确认的治理视图为准。改名、移除成员或失去有效地址后，客户端仍可能缓存原记录至 TTL 到期。用 `remove-node --node-id` 撤销别名后，节点 ID 前缀仍可解析。域外查询返回拒绝，Bee 不提供递归和转发；监听配置本身不改变系统解析器。

服务用 `bee admin dns set-service --service ID --name NAME` 命名，使用相同签名选项。Linux 只发布本机已启动、有有效授权和健康后端的 TCP 代理，按实际监听地址族回答 `NAME.<域>` 和 `NAME.svc.<域>`，SRV 使用代理虚拟端口。设置名称不会启动代理或授予访问权限。Windows 成员不提供服务代理。

治理根身份还可为同一个节点或服务设置多个区内 CNAME。发布这些操作前，所有同步治理记录的成员都必须升级到支持 CNAME 治理的版本。先用 `dns list` 核实以下示例名称尚未被占用，必要时换成空闲名称：

```bash
bee admin dns set-alias --name demo-desk-alias --node-id "$NODE" --signer "$KEY" --admin-key "$KEY" --socket "$ADMIN" --wait
bee admin dns set-alias --name demo-desk-chain --target demo-desk-alias --signer "$KEY" --admin-key "$KEY" --socket "$ADMIN" --wait
bee admin dns remove-alias --name demo-desk-chain --signer "$KEY" --admin-key "$KEY" --socket "$ADMIN" --wait
dig @127.0.0.1 -p 15359 demo-desk-alias.office.bee A
```

别名和目标均为区内单标签，目标也可为节点 ID 前缀或另一个别名；`--node-id` 自动使用节点的稳定 16 位 ID 前缀，节点改名后仍指向同一节点。别名不能与节点、服务短名或保留名称冲突，不能形成环。目标可以尚未发布或后来被移除，此时仍返回 CNAME，但无法解析最终地址。普通查询的同一应答包含 CNAME 链和可用的最终记录；显式 CNAME 查询只返回第一条。PTR 和原有节点、服务名称行为不变。为保留撤销历史，每个网络纪元最多使用 256 个不同别名，即使撤销也占用该额度，可重新使用已有别名；`dns list` 中 `target` 为 `null` 表示已撤销。网络 TOML 中可用 `[[dns_aliases]]` 的 `name` 和 `target` 字段声明，同步计划先撤销变更的旧别名再设置新值。TOML 导出和计划只包含当前有效的别名，不包含已撤销名称；应用前应检查历史额度，超额操作会被拒绝，前面已提交的操作不会自动撤销。

### 让系统解析 Bee 域名

先确认直接查询 Bee 监听地址能得到预期结果，再配置系统分域。分域规则由本机管理员管理。网络域名、TUN 名或监听地址变化后，需要同步修改本机规则。不要把 Bee 设置为默认 DNS。

Linux 上，使用 `bee@实例名.service`、`systemd-resolved` 和 glibc 的 `nss-resolve` 时，可使用[分域服务模板](../packaging/systemd/bee-dns@.service)。软件包将该模板安装到 `/usr/lib/systemd/system/bee-dns@.service`；手工安装时可将仓库中的模板复制到 `/etc/systemd/system/bee-dns@.service`。要求 `/etc/nsswitch.conf` 的 `hosts:` 在 `dns` 之前包含 `resolve`，且该 TUN 仅由 Bee 使用。停止分域服务会撤销该接口的 resolved 设置。若另有程序占用 53 端口，先确认 resolved 可关闭存根监听（`DNSStubListener=no`）且 `/etc/resolv.conf` 不依赖该存根。不要覆盖已有解析器配置。

以下示例从仓库根目录执行，要求 `bee@office.service` 正在运行，TUN 名为 `bee`，实例监听 `127.0.0.1:15359`。软件包已提供系统模板；只有手工安装且尚无该模板时才需要复制覆盖文件：

```bash
sudo install -Dm644 packaging/systemd/bee-dns@.service /etc/systemd/system/bee-dns@.service # 仅手工安装或覆盖包内模板时需要
sudo install -d -m755 /etc/bee/dns.d
printf '%s\n' BEE_LINK=bee BEE_DOMAIN=office.bee BEE_DNS=127.0.0.1:15359 |
  sudo tee /etc/bee/dns.d/office.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now bee-dns@office.service
resolvectl status bee
getent ahosts laptop.office.bee
```

`resolvectl status bee` 应显示 `~office.bee` 和 `Default Route: no`。用 `getent` 或 `ping` 验证普通应用的解析路径。直接读取 `/etc/resolv.conf` 的程序（如未指定服务器的 `dig`）可能绕过 NSS。停用时执行 `sudo systemctl disable --now bee-dns@office.service`。

Windows 上，为 Bee 选择未被占用的回环地址和 53 端口，例如 `127.0.0.97:53`。确认没有冲突的 NRPT 规则后，在管理员 PowerShell 中执行：

```powershell
Resolve-DnsName workstation.office.bee -Server 127.0.0.97 -Type A -DnsOnly
Add-DnsClientNrptRule -Namespace '.office.bee' -NameServers '127.0.0.97' -Comment 'Bee: office' -PassThru
Get-DnsClientNrptPolicy -Effective
[Net.Dns]::GetHostAddresses('workstation.office.bee')
```

NRPT 规则会在成员退出后保留。停用时用 `Get-DnsClientNrptRule` 核对创建时返回的规则 ID，再用 `Remove-DnsClientNrptRule -Name <规则 ID>` 移除该条规则。

## IP 桥接范围

TCP 使用 Service 权限检查；UDP、ICMP 使用节点 L3 授权，受管成员还需有效成员、地址和租约，往返需要双向允许。TCP 端口规则不自动限制同号 UDP。IPv4 仅支持无选项、未分片的基础头；IPv6 仅支持直接 TCP、UDP、ICMPv6，不遍历扩展头。ICMP 支持 echo、不可达、超时、参数错误及 IPv6 packet too big，不支持重定向与邻居或路由器发现。
