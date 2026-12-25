# 受限 Guest 运行时

Guest 的旧服务能力只取得具体 TCP 资源、目标成员、端口和单一方向的能力；节点级 L3 Guest 作为受限三层终点，按精确目标、协议、端口和策略收发，不能转发他人流量。两者都不加入成员 Trust、Gossip、路径规划或治理，不提供 Guest VIP 或任意三层路由。接入证据和逐帧授权见[协议行为](protocol.md#服务和-guest)。

## 启用成员侧入口

先按[成员配置](member-daemon.md)以 host 模式配置服务面。Member 可添加：

```toml
guest_bind = "127.0.0.1:47823"
```

省略即不监听，签发 Grant 也不会创建 listener。`guest_bind` 只接受字面 `IP:PORT`（不像成员 `bind` 那样接受接口名），因此这里的地址必须已经在本机存在；不带 `--policy FILE` 时只能绑定 loopback，其他精确监听 tuple 必须由受保护的主机策略显式允许，不能从策略存在推导授权。成员的 host 模式在其当前 network namespace 运行。Guest 自身的业务 namespace 要求见下方配置。

节点级 L3 Guest 入口使用独立的 UDP 发现/签发监听，不与旧 TCP Grant 混用：

```toml
guest_l3_bind = "127.0.0.1:47824"
```

该地址必须是非未指定 IP 和字面端口；不带 `--policy FILE` 时只能 loopback，带策略时按 UDP listener 校验。可写单个地址或最多两项的地址数组（IPv4 与 IPv6 各一项），两族共用同一发现端口和证明语义。若显式地址与某个实际 Member UDP 绑定 tuple 完全相同，Member 不再创建第二个监听，而是复用该 Member socket 做单读取分流：查询、注册/Offer、会话与 GGP1 共用这一 socket，沿用原有入口/出口许可、来源范围、限额、原源地址与已接受来源回包窗口；其余地址仍按独立 UDP listener 绑定。使用私有隔离 veth 等虚拟接口时，受保护策略的对应 `interfaces` 条目必须显式写 `virtual = true`；未标记的条目仍只接受物理设备，且策略必须精确列出该 UDP listener、接口和来源范围，实际监听通过同一策略绑定，不能仅凭策略文件存在绕过许可。Member 在管理视图中以当前节点管理签名者签发最短流证明，只按本次精确目标 IP/名称与当前网络包 ACL 判定，不导出成员表、地址池或策略祖先。证明有效期不超过 30 秒，Guest 到期前按同一流续期；Member→Guest 流由 Member 续发最小 Offer，Guest 只接受既有会话对端地址上的续期并保持既有会话。撤销、地址代次变化或 ACL 拒绝会在下一次校验关闭对应会话。Member 侧只安装指向该 Guest 地址的 `/32` 或 `/128` 回程路由，不安装默认路由。

Member 侧可额外配置可信的其他 Member L3 外层目标，以及 Guest Gateway 的精确 UDP 中继绑定池：

```toml
# 其他 Member 的可信外层 L3 可达地址（不是内层 Bee 地址）。
[[guest_l3_targets]]
node = "<目标 Member 的 64 位小写十六进制 NodeID>"
address = "10.200.0.2:47824"

# 可选：Gateway 可分配的精确 UDP 本地 tuple，最多 8 个，省略为空。
guest_l3_relay_binds = ["127.0.0.1:47825", "127.0.0.1:47826"]
```

`guest_l3_targets` 最多 64 项，`node` 不能是本机或全零，`address` 必须是非未指定 IP 和非零端口；它保存目标 Member 的 L3 外层 listener，内层目标地址与外层候选地址的地址族可以不同，Member 按该外层地址族选择实际可达的 `guest_l3_bind` socket，不能强迫外层与内层同族。带 `--policy FILE` 时该地址还必须是策略放行的 UDP endpoint。`guest_l3_relay_binds` 可写单个地址或最多 8 项数组，每项必须是唯一的非未指定、非零端口精确 `IP:PORT`；带策略时每项必须是策略声明的 UDP listener，不带策略时只允许 loopback。两项都在启动时校验，不代替成员、Guest 地址或数据包 ACL 授权。

## 身份、授权与证明

```bash
bee guest key-create --json NETWORK_ID /absolute/private/guest.id
```

只交付公开密钥与 GuestID。一个 Guest 身份同时只允许一个当前 Grant，含 1–4 个唯一的 capability。管理员为每项资源和方向取得授权后签发，可用[本地管理 RPC](management-api.md#guest)操作。签发不会准备地址；受管 Guest 在目标成员上先为所选能力显式准备地址：

```bash
bee admin --admin-key /absolute/private/admin.id guest prepare-addresses --grant GRANT_ID --index 0
```

管理员需要全网 `ALLOCATE_ADDRESSES` 和该能力资源的精确 `MANAGE_ACL`；目标成员还须有两个地址族对应 Guest 地址池的分配权限。返回 `pending` 表示尚未就绪，返回 `active` 后可在管理 socket 上按相同 Grant 对象 ID 与能力索引导出公开证明包：

```bash
bee admin --admin-key /absolute/private/admin.id guest bundle --grant GRANT_ID --index 0 --output bundle.json
```

将 `bundle.json` 中的证明对象（`bee-guest-bundle-v1`）交给 Guest；不指定 `--output` 时加 `--json`，取 stdout 的 `bundle` 字段。此操作只读，不分配地址；未显式准备地址时不含 `guest_addresses`，只有管理员有全网 `ALLOCATE_ADDRESSES` 且已有 ACTIVE 地址对时才附带。证明包含所需签名、票据和策略祖先；通过可信渠道交付，不写标准日志。Guest 的网络和受信 Authority 必须独立配置，不信任证明包自报的根。

## 启动和查看

```bash
bee guest run [--policy FILE] [--json] <config>
```

配置是同 UID 的 0600 普通 TOML（≤64 KiB），不跟随符号链接。路径为绝对路径：

| 键 | 含义 |
| --- | --- |
| `identity_file`、`sequence_file` | 本地私钥与序号文件；`initialize` 只在首次建序号时为 `true`，之后 `false`，不补缺失日志 |
| `network`、`roots` | 独立核验的 NetworkID 与 Authority 公钥，分别使用 12 位和 64 位小写十六进制 |
| `business_pid`、`business_inode` | 可选但必须成对。本地存活业务 namespace keeper 的 PID 和 netns inode；省略时在当前网络 namespace 运行（节点级 L3 常驻的推荐方式），不得只写其中一个 |
| `duration_seconds` | 可选。省略时常驻运行，直到收到停止信号或显式停止；显式值必须是正整数秒，可超过 900 秒。该期限只限制进程运行，不延长 Grant、策略、凭证或地址有效期 |
| `capabilities` | 1–4 项，每项含 `endpoint`（指定 Member 的 Guest listener）和 `bundle`（导出 JSON 字段转换为 TOML 表，`format = "bee-guest-bundle-v1"`） |
| `capabilities[].local_service`、`capabilities[].backend` | 仅 Member→Guest 方向：Guest 本地显式服务 ID（16 字节小写十六进制）和 loopback 后端；端口等于签名的 TargetPort |
| `capabilities[].credential_pin` | 可选的目标 Member Ed25519 公钥，32 字节小写十六进制；其派生 NodeID 必须等于该能力的 `member`。配置后从目标成员拉取凭证续期 |
| `capabilities[].credential_source` | 使用主机策略的原生模式下，配置 `credential_pin` 时必填的凭证拉取本地 socket 地址；须为非零端口的精确地址，且不同于数据连接的 `source` |

访客事件默认输出文本。脚本读取 stdout 时使用 `--json`，每个事件占一行。输入格式与输出选项独立。

常驻模式下，SIGINT/SIGTERM 和 `{"op":"stop"}` 会停止接收新工作并走实际清理后退出；stdin EOF 不停止常驻进程。配置了 `duration_seconds` 的限时模式保留到期退出和 stdin EOF 停止语义，便于实验脚本收尾。两种模式都只在各项能力的真实授权有效期内工作，进程继续运行不会延长 Grant、策略、凭证或地址期限。

Guest stdin 接受逐行 JSON：`{"op":"status"}`、`{"op":"stop_cap","index":0}`、`{"op":"stop"}`，以及节点级 L3 的精确解析命令 `{"op":"resolve","name":"target.example","protocol":"tcp","source_port":49152,"destination_port":443,"family":4}`。`resolve` 只接受一个精确主机名，`protocol` 可为 `tcp`、`udp`、`icmp`、`icmpv6` 或 `any`（也可用协议号），`destination_port`（别名 `port`）缺省为 0，`source_port` 在 TCP/UDP 缺省为 1、其他协议为 0，`family` 可为 4 或 6 并按协议/本机地址选择缺省；成功输出 `guest_resolved`，包含 `name`、`available`、`address`、`candidate`、`target`、`public`、`expires`，未授权、不存在或不可见统一返回 `available:false` 且地址/证明/候选字段为 `null`。该命令只向可信 Member 查询本次精确目标，不提供批量枚举、前缀展开、整目录订阅或管理 RPC 入口；每次查询独立，最多 64 个 pending resolve，单次 10 秒内最多 4 次重试，Member 按来源限速并去重，证明最长 30 秒。`status` 给出 `member4/member6`、`guest4/guest6` 和签名端口；Guest→Member 访问该 cap 的 Member leaf 与端口，Member→Guest 仅由授权 Member 连接对应 Guest leaf 与端口。反向需要 Guest 明确配置后端并创建 Consent；缺映射时不产生 Consent。`stop_cap` 只停对应项，不授予反向权利。该 stdin 行协议只属于 Guest 进程，独立于成员的版本化本地控制 RPC；Guest 在入口把命令解析为类型化命令，事件与状态由类型化记录在输出边界编码。

配置 `credential_pin` 后，同一 Grant 的凭证变化可就地更新；同 lineage 的后续 Grant 沿用额度，不因续期重置。Grant 撤销关闭对应能力，Guest 撤销关闭该身份的能力并退役 GuestID。拉取只由已准备好 ACTIVE 地址对的受管目标成员提供；协议见[Guest 凭证拉取](protocol-encoding.md#guest-凭证拉取)。

受管模式需为 Guest 配置可分配的 IPv4 与 IPv6 ULA 地址池；缺任一族时无法准备地址，不回退到普通成员地址。地址是已授权 capability 的专用事实，重启或重分配后应重新取得对应证明包，不复用失效 tuple。

## L3 按需模式

节点级 L3 Guest 使用同一 `bee guest run` 配置，但省略 `capabilities` 并提供 `l3` 表；`l3` 与 `capabilities` 互斥：

```toml
identity_file = "/absolute/private/guest.id"
network = "0123456789ab"
roots = ["<trusted issuer/root public key>"]
# 可选：省略 business_pid/business_inode 时在当前网络 namespace 运行；隔离 namespace
# 仍可成对提供，由既有 keeper 转发 TUN 与路由操作。

[l3]
addresses = ["10.240.1.2", "fd00::2"]
bootstrap = { ipv4 = "127.0.0.1:47824", ipv6 = "[::1]:47824" }
# 本网授权目标前缀；仅需跨网或仅入站时可为空或省略。
routes = ["172.29.0.1/32", "fd00::1/128"]
# 可选精确跨网 socket：无 permit 省略时仍为 wildcard ephemeral；带 permit 省略时禁用跨网端点，仅本网工作；
# 配置跨网前缀且带 permit 时必须提供。地址族须匹配选用的 bootstrap 外层地址族，非回环绑定必须有 permit。
peering_bind = "127.0.0.1:47825"
# 本地授权跨网前缀；每个前缀须与地址族对应，且不得与本网 routes、默认路由或本机地址重叠。
# 只有此处前缀允许新跨网流；带 permit 且省略 peering_bind 时此处必须为空。
peering_routes = ["10.98.0.0/16", "fd98::/64"]
# 可选：首次包进入 TUN 后按名称向可信 Member 精确查询，而非按 IP 查询（仅本网 routes）。
names = { "server.bee" = "172.29.0.1" }
```

`address`（单个地址）或 `addresses`（IPv4/IPv6 各至多一项）必须由当前治理中的 `[[guest_addresses]]`（固定或动态）绑定到该 Guest 公钥且在目标 Member 的 IPAM 视图 ACTIVE；`routes` 是本网授权目标范围，`peering_routes` 是本地授权跨网目标前缀（均可省略；配置时只通过 TUN 安装精确路由，禁止默认路由，且两者不得重叠或覆盖本机地址）；`bootstrap` 是可信 Member 的 `guest_l3_bind`，可写成单个地址、地址数组或 `{ ipv4 = ..., ipv6 = ... }` 表。`peering_bind` 可选且必须是非未指定 IP、非零端口，地址族匹配选用的 bootstrap 外层地址族；带 `--policy FILE` 时它必须是策略声明的精确 UDP listener，且 `peering_routes` 非空时必须显式提供；无 permit 时省略仍用 wildcard ephemeral 建立跨网端点，提供时只允许 loopback，非回环绑定必须有 permit。带 permit 且省略 `peering_bind` 时不建立跨网端点（`peering_routes` 必须为空），仅本网 L3 继续工作；此时本机 L3 ingress 从策略声明的 UDP listener 中按每个 bootstrap 外层地址族选取唯一 listener（排除 `peering_bind`），无候选或同族多个候选均拒绝启动。无 permit 时本机 L3 ingress 保持既有 ephemeral 语义。Guest 只持有自己的身份、地址、信任根、引导端点和本地路由范围，不预取成员目录或业务对端。

跨网配置路径：先让引导 Member 配置 `guest_l3_bind`（并完成对 Guest 地址、双边关系与访问策略的治理发布），在 Guest 配置中把远端网络前缀列入 `peering_routes`；Guest 启动时仅向该引导 Member 注册自身，不下载目录。Guest 入口先匹配已有跨网回包、出站流或待处理查询；只有目标命中本地授权 `peering_routes` 时才显式发起新跨网流，未命中或本网查询不可用都不会自动回退到跨网。仅入站场景可省略 `routes` 与 `peering_routes`：只要配置了该地址族的地址与 `bootstrap`，在无 permit（ephemeral）或显式提供 peering_bind 时仍会建立跨网端点并注册网关；带 permit 且省略 peering_bind 时仅本网工作，不建立跨网端点；Guest 收到已授权入站包后先确认对端不落在保留范围、本机地址或引导地址，再按对端源地址安装精确 `/32` 或 `/128` 回程路由，随后才交付 TUN；表项有界并在容量满时回收最久未用项，关联回包返回同一跨网端点，不会主动发起新流或拉取全网状态。

Member→Guest 跨网首包路径：目标网络的发现策略只向匹配受众发布已 ACTIVE 的 Guest 主体、地址与已注册 Guest 网关候选；Member 侧通过关系目录取得该 Guest 的地址和网关中继入口，不为其他 Guest 预取候选。Member 发出首个业务包时，普通成员关系层按本侧规则、真实成员组和治理地址声明计算有效范围，并针对当前具体五元组申请最小 `PAC1`；以 Guest 为目标的 TCP/UDP 端口范围还会收窄到当前源/目的端口，确保新连接各自申请带对应源端口的入站会话，ICMP/ICMPv6 保持端口无约束语义。Member 把 `PAQ1` 发往 `guest_l3_bind` 网关；目标 Member 核验 Guest 地址仍为 ACTIVE、Guest 已注册且本侧规则允许后，向 Guest 下发 `INBOUND_SETUP` 与目标网络签发的 `PAC1`，随后只按会话转交 `RLH1`/`RLT1`。两端继续用各自身份凭据完成关系握手并核对原源地址、端口、协议和期限；目标 Guest 以 Guest 身份完成握手，不取得 Member 身份、转发或治理能力。回包沿已建立的同一会话和原入口返回，首个回包不会授权 Guest 反向新建流；撤销任一方向的访问规则后，既有连接在下一次包校验失败，新流也必须重新取得当前凭据而不能复用旧流。部署时应先提交双边关系、发现策略和访问规则并等待物化，再依赖目录中的 Guest 网关候选；Guest 网关注册晚于成员首次目录刷新时，成员在下一次目录刷新前不会得到该候选。

内外层地址族互相独立：每个内层地址族需要一个 `bootstrap` 引导端点，但不要求外层也支持 IPv6。`bootstrap` 为外层可达地址；内层 IPv4/IPv6 双栈可共用 IPv4 外层引导与监听，也可在双栈外层下分别选择同族引导端点。

启动后 Guest 在每个配置地址族上建立监听：无 permit 时为随机端口，有 permit 时必须绑定策略已声明的精确 UDP listener；再用自身签名向可信 Member 注册这个仅供 Member 主动来访的物理端点。注册只暴露可达性，不授予业务权限，Member 仍按当前包 ACL 签发最短证明。首个 TUN 包按精确目标 IP（或配置的精确名称）向可信 Member 发起带 Guest 签名、5 秒时效和一次性随机请求号的查询；首次请求只换取源地址绑定的无状态 Cookie，随后重签同一请求，Member 按源限速并按请求去重，只返回单个目标的签名应答、最小 `L3P1` 证明和物理候选。失败或超时直接丢弃首包，绝不回退到宿主明文路由；Member 主动发起的首包则先验证注册与目标/ACL，再通过 Offer 与最小证明建立同一套 Noise 会话。Guest 收到外来授权流后只安装该流的回程和必要路由，首个回包不会触发反向新建授权。

当前限制：Member→Guest 的续期 Offer 是单向通知（无独立确认），UDP 持续丢失时需等旧证明过期后重新建流；host 模式下的注册与短期证明也需要可信 Member 持续可验证。撤销、地址易主和过期证明会在下一次轮询检查关闭会话，清除对应流表与路由，不影响其他 Guest 流。跨网 Member→Guest 依赖目标 Member 的 `guest_l3_bind` 网关作为关系入口；Guest 主动跨网仍要求本地 `peering_routes` 命中目标前缀，不能借已建立的反向连接或目录响应自动获得新方向授权。公网可达性、NAT 打洞、关系 DHT 入口和中继切换属于关系路径能力，Guest 场景须在上述基础语义成立后另行按对应路径条件验证。

## 精确解析、限制与迁移

L3 节点地址不是旧 `GuestGrant` capability 的替代字段：`guest_addresses` 以 `mesh-guest-address-authority-v2` 绑定 Guest 公钥和节点级地址，旧服务 Grant、capability 和 `mesh-guest-address-authority-v1` 地址对仍只服务于原 TCP 服务模式，不能作为 `L3P1` 证明或节点级地址使用的依据。旧服务的资源所有权、反向 Consent 和额度限制保持不变；已有 Grant、绑定、地址与运行时数据不要求删除或改写，但也不能把它们声明为已经具备 L3 授权。启用节点级 L3 需另行发布 Guest 地址、授予精确 `packet_acl`（或等价策略），并为目标 Member 配置 `guest_l3_bind`；管理员应按当前视图确认 ACTIVE 地址和材料，旧数据保留在现场历史中。Guest 侧没有导出全网成员表、地址池或策略祖先的入口，解析结果只含本次目标的最小字段；诊断失败原因留在有权限的管理端。

## 限额与回收

每项能力独占地址对、路由、连接和额度；非持久 `bee-guest0` 只安装对应主机路由（MSS 1096），不改默认路由或防火墙。至多 32 个 pending/active 载体及 64 个活动 TCP tuple，仍受每 cap 的签名连接限额。双向 IP 字节（含 TCP 控制开销）在发送或交付前按 64 KiB 持久预留，重启不返还 credit。`guest.budget` 不能独立重建或回退，备份见[运行与恢复](operations.md#备份与恢复)。

撤销或结束先关闭 Label 和代理，再在拥有的 namespace 中精确清除该 cap 对应的 socket、路由和地址。关闭失败须检查 PID、入口和 namespace 内的残留；超时不证明已经停止。隔离内核验证入口见[集成工具](../scripts/harness/README.md)。
