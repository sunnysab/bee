# 成员自动发现、UDP 直连与中继

## 适用范围

| 项目 | 状态 |
|---|---|
| 公网 Relay、对外服务 | 可部署；中继只转发带逐跳认证的密文，需要票据的 relay 角色 |
| UDP 直连 | 常见 NAT 环境可用；对称 NAT、目标相关映射和运营商过滤不保证 |
| 打洞（Punch） | 已实现并覆盖隔离回归，不保证任意环境成功 |
| 公网 DHT 查询与公告 | 已实现；公告默认关闭，须显式 opt-in 与受验证的本机 WAN 观测 |
| 网关端口映射（PCP／NAT-PMP／UPnP） | 已实现；`gateway = "auto"` 或显式 IPv4 网关 |
| 跨网 Guest／Exposure | 需要相应票据和 Grant，不在本文的实测范围 |
| 端口预测、多 socket 并行、TCP simultaneous open | 未实现 |

## 工作方式

普通成员通过配置中的 bootstrap 发现同一网络内的其它成员，交换签名地址记录，并自动尝试 Cookie／Noise／READY 认证。业务由控制器选择直连或已授权的私有中继，操作者不需要手工安装邻居、Session、路径或 READY 状态。

显式 bootstrap 的 UDP ProbeAck 可以提供本成员实际使用的外部地址。只有在签名、成员身份、来源 endpoint、本地 socket、挑战值和期限都验证通过后才保存；与已公告本地 tuple 相同的响应不产生额外公告，不同的反射地址成为本成员签名记录中的候选。观察最多八项、有效期 30 秒，正常探测会刷新；bootstrap 撤权、绑定或已验证 endpoint 改变时撤回。

双方获知候选后各自主动出向，能适应部分要求先出站的状态防火墙。对端只能经已授权中继到达时，双方用[成员间 UDP 打洞协调](#成员间-udp-打洞协调)中的 Punch 消息在有界轮次内互探对方的签名公告 tuple。反射、STUN、映射、DHT 和 Punch 都不授予成员权限、READY 或路由，也不证明公网可达。直连失效时控制器回退中继，条件恢复后重新选择可用直连。对称 NAT、运营商过滤等环境不保证能直连。

TCP 回退不会在挂接新流时清空健康的 UDP 验证。同一成员可以同时保有 UDP 与已通过 Cookie／Noise 的 TCP；发送按当前可用承载选择，同一逻辑地址上的 TCP 关闭或替换只清理该流的验证和队列，仍可回退到已验证 UDP。不把 UDP 上的探测响应或 Noise 消息当作 TCP 的证明。默认 UDP 优先的**拨号策略**不因载体能共存而改变。

## 手工 bootstrap

沿用[成员配置](member-daemon.md)与[身份与成员票据](node-provisioning.md)。home 是双方的 bootstrap；若还要承担中继，必须持有票据允许的中继角色。节点间业务仍受成员资格、ACL 和租约约束。

至少一个 bootstrap 必须能被参与节点经 Mesh 传输连接。管理 SSH／Tailscale 可用不代表 Mesh 入口可达，也不能代替发现或业务。只有 DHT、没有可达入口不能保证组网。

带 `--policy FILE` 的入口要求该文件通过保护检查、设备绑定与预算；动态发现的 UDP 端点同样是候选，仍须通过 Cookie／Noise／READY 与逐跳认证。

## 成员间 UDP 打洞协调

普通成员需要直连、且当前存在到对端的已授权控制路由或可用 relay seed 时，用 `0x15` Punch 在一个有界轮次内协调双方互相探测各自签名公告中的 UDP tuple。协调与探测沿用现有签名信封、成员与租约检查、主机策略与有界控制工作预算；打洞只把 tuple 交给 Cookie／Noise／READY 认证，不创建 Session、Label、路由或 READY，也不改变控制器选择 next-hop 的权限。

- 只在现有 Node owner poll 中推进，复用同一个 Mesh UDP socket 及其代次，不新增后台接收任务或第二个数据 socket。仅在默认 HopAuth、非 TCP-only、双方均有 data 角色、本端有可发布的签名 UDP 公告，且存在到对端的控制路由或可用 relay seed 时开始；对端是本端显式 bootstrap seed 时不发起。
- 额度来自 `Directory`：最多 128 个 peer、每 peer 4 个候选、每 tuple 每轮 3 次、每 peer 每轮 12 次、peer 冷却 2 秒、全局 8 次／秒；轮次窗口 24 秒，退避依次 2／4／8／16／30 秒。公告 sequence 与 expires 只更新新鲜度，候选重排或续期不清空尝试历史，也不补发额度。候选按本地 socket 索引与代次、远端地址组成的 `CandidatePairKey` 区分；增删只影响对应候选，不重建不受影响的轮次、事务、重放记录或期限。
- 每轮最多主动发 3 次请求、3 次确认，最多记录 4 个待探测 tuple，每个 tuple 每轮最多计 3 次尝试；最多对 4 个不同 tuple 计回执，每 tuple 最多 3 次。事务 `id` 在轮次创建时随机生成，到期后不复活。接收远端请求不预支探测额度，也不会因此新建可探测轮次。轮次到期后保留最多 30 秒墓碑，记住旧远端 `(id, generation)`；相同标识的远端请求与迟到确认按 `PUNCH_EXPIRED` 拒绝。不同标识的新 phase 0 可以在本端退避期间建立新的有界待定事务，以免阻断对端协调，但不能复活旧本地 id、立即发送直接探测或补发 Directory 额度。只有本端后续获得公平尝试额度才主动探测；重复请求不延长期限、不重置响应预算。该次事务尚未建立且未满 128 个 peer 时，远端 phase 0 只创建一个等待本端公平尝试的待定条目，直接收到 phase 2／3 则按 `PUNCH_UNSOLICITED` 拒绝；打洞不复用既有 `Probe`／`ProbeAck` 的预设端点探测，也不写入它们的挑战状态。

阶段（`phase`）：

| 值 | 名称 | 通道与作用 |
|---|---|---|
| 0 | request | 经已授权 relay 转发的签名请求：事务 `id`、`announcement`、`generation` 和至多 4 个 27B 候选 |
| 1 | confirm | 沿同一控制路径返回的签名确认，携带确认方自己的候选，数量不超过请求的 count；`id` 必须匹配本端轮次 |
| 2 | probe | 直接发往对端已公告且该次事务关联的 tuple，携带 1 个候选 |
| 3 | probe_ack | 从探测的实际来源 tuple 直接回执，携带 1 个候选；不得大于对应探测 |

- relay 只转发原签名字节，并要求本节点具备仍有效的 relay 角色、管理端 relay 允许、存在到 recipient 的控制路由且下一跳不是入站来源，否则拒绝。
- 阶段 0／1 经已认证控制路径接收，验签、成员、租约与重放检查属于 CONTROL 准入；打洞另核 `expires` 窗口、成员 data 角色、`announcement` 不高于本端记录的该成员公告 sequence，以及每个候选都出现在该公告的有效 hint 与本地允许的 UDP scope 内。阶段 2／3 在验签前先用未认证的 25B 控制头、网络、该次事务 `(id, generation)` 和已发探测 tuple 做廉价拒绝；通过后先扣共享全局验签额度，`Envelope` 验签与 `ControlReplay` 都通过后才扣已验证成员的控制工作额度。未通过任何一项的包不进入轮次状态，重复或重放包不改状态，也不会返回通用 ACK。
- 直接探测不能开轮次：phase 2 只在该次事务已收到同一对端请求 `(id, generation)` 后处理；phase 3 只在本端确实探测过该 tuple 时接受。经认证且非重放的 phase 2 可为该候选对排队一个去重的反向 phase 2 检查，优先于普通重复探测；仍须满足当前轮次、候选、发送及应答放大预算。收到 phase 3 才把候选对标为 `proved`，并将实际成功的 socket 一并交给邻接认证；本地 NeighborAuth 初始化失败可以重试，不抹去 phase 3 的证明。任一端验证候选后都可发起，双方同时发起时由邻接认证处理竞争。若本地已有完成的 HopAuth，且该精确 `(socket, address)` 的验证仍有效，只记录命中和原有计数，不重复启动 NeighborAuth；验证过期、新 tuple 或缺少 HopAuth 时仍走原链路。探测命中不等于认证成功，路径安装仍由握手、Label 和 Controller 完成。
- 成员撤权或租约失效只撤回该成员的候选与轮次；候选地址更新只撤回不再有效的候选对。socket 更换、绑定上下文失效或本节点丧失权限才使整代事务失效。候选集合更新本身不补发尝试额度。
- 显式配置的 bootstrap 地址独立于 home 的签名端点公告保留；空公告不会使其丢失。已有签名候选保持顺序与优先级，配置地址仅补入 4 条候选上限内的空位。公告自然失效后允许按原配置重试，但保留的高序列墓碑仍拒绝低序列更新，不清除尝试历史，也不延长旧公告或扩大允许的地址集合。

### Punch 包格式

线上编码（无扩展时）：

```text
CONTROL 0x15 Punch
id[16] || generation:u64 || announcement:u64 || expires:u64
        || phase:u8 || count:u8 || Candidate[count] || ExtensionsLen:u16
```

- `Candidate` 是 CONTROL 的 27B 候选记录：`id:u32, family:u8, transport:u8, kind:u8, priority:u16, port:u16, ip[16]`；Punch 要求 `transport=1`，候选 `id` 与 `(family,port,ip)` 在报内唯一。
- `count` 为 1～4；`id`、`generation`、`announcement`、`expires` 非零；`phase` 只能 0～3。截断、尾随字节、重复候选、非法 family／端口／IP 形状和错误长度全部拒绝。
- 空扩展 payload 为 `44+27N` 字节（71～152B），签名 CONTROL 帧为 282～363B，仍在 UDP 1200B 运行时上限内。
- `expires` 是墙上秒，接收要求 `now < expires ≤ now+24`；本节点每轮最多运行 24 秒。
- Punch 不请求通用 ACK（`needs_ack=false`）。不认识 `0x15` 的节点会把该类型当作未知 CONTROL 拒绝，不会降级成其它消息解析；本模块不声明滚动升级或跨版本兼容。

打洞、反射、STUN、映射和 DHT 都不授予成员权限、路径或 READY，也不证明公网可达；本模块不自动访问公共 STUN 列表。对称 NAT、目标相关映射和运营商过滤等环境仍可能只能走中继。本地已有 HopAuth 与 tuple 持续可达，也不能证明对端仍持同一 epoch；同一启动实例中单边 READY 已完成、两端 epoch 不一致但探测仍可达时，无法确认自动恢复。

## 可选 connectivity 配置

`member`、`member-daemon` 及普通宿主入口的成员配置均接受可选 `connectivity`（`*-native` 是同一入口的历史别名）。省略或空对象不启动任何可选后端；bootstrap 反射不需要配置公共 STUN。

成员配置的 `bind` 是 1～4 个互不重复的 Mesh UDP 监听地址，支持同一网卡的多个 IP、不同网卡的 IP，也支持同一 IP 上的不同端口。`bee network-profile` 和 `bee join` 接受重复的 `--bind ADDR` 选项；`join` 不带该选项时继承 profile 的整个列表，带该选项时替换整个列表（`--replace-config` 同理）。配置保留顺序，socket 索引从 0 开始。

以下只是对象结构示例，不是可直接运行的完整成员配置。地址、接口和文件必须替换为本次环境明确允许的值；可以只保留其中一种后端。

```toml
bind = ["192.0.2.10:47817", "198.51.100.10:47817"]

[connectivity]

[[connectivity.stun]]
socket = 0
server = "192.0.2.1:3478"

[connectivity.mapping]
gateway = "198.51.100.1"
interface = "eth1"
source_socket = 1

[connectivity.dht]
secret_file = "/absolute/device/discovery.secret"
seeds_file = "/absolute/device/discovery.seeds"
bootstrap = ["198.51.100.7:6881"]
announce = true
source_socket = 0
```

`mapping.gateway` 取 `"auto"` 时使用本机唯一默认路由；也可以像上面一样指定选中网卡上直连的显式 IPv4 网关，不要求它是默认网关。`interface` 可省略（由选中 socket 的本地地址唯一定位）；给出时必须与本地地址所在网卡一致。另一种写法是完整固定绑定 `{ local_addr = "...", gateway_addr = "...", interface = "..." }`，三个字段都必须给出，并保留默认路由校验。两种写法都支持 `source_socket`。

- **STUN**：最多八个不同的 `(socket, server)`；`socket` 是现有 Mesh UDP socket 的索引，`server` 为 literal socket 地址。大约每 20 秒启动一个新事务。同一个 `(socket, generation, server, transaction_id)` 的重传保持请求字节不变；本地定时从 500 ms 起倍增，正常轮询下可在 0、500、1500、3500 ms 各发送一次，最多四次尝试且总窗口为 5 秒。每次发出请求都占用控制输出额度及全局 STUN 请求桶（burst 8、8 次/秒）。响应、取消、过期或 socket 替换停止重传；不创建第二个数据 socket。
- **Mapping**：需要 `connectivity-mapping` feature（`bee` 的默认构建已启用）。`gateway = "auto"` 从 `/proc/thread-self/net/route` 读默认路由，`gateway = "<ipv4>"` 用声明的网关；`interface` 省略时由 `getifaddrs(3)` 用选中 socket 自身地址唯一定位，给出时必须与之一致；网关可达性由 `/proc/thread-self/net/route` 证明，证明不了就以 `PORT_MAPPING_BAD_BINDING` 拒绝。也可以写完整固定绑定。`source_socket` 可选，指定 `bind` 中的 IPv4 socket 索引（0～3）；省略时跳过 IPv6、未绑定或通配地址 socket，仅有一个有效 IPv4 socket 时自动选中，多个时返回 `PORT_MAPPING_SOCKET_AMBIGUOUS`。只映射选中 socket 的实际端口，不提供任意端口字段，并受策略、映射租约与清理检查约束。配置不代表映射成功：`status.connectivity.mapping` 是观测，`public_reachability_proven` 恒为 `false`。
- **DHT**：需要 `connectivity-dht` feature（`bee` 的默认构建已启用）。`secret_file` 必须是已存在的受保护 MDS1 文件的绝对路径，参与成员必须使用同一网络的发现秘密；入口不会自行创建或替换。`bootstrap` 必须显式给出，最多 8 项；允许为空的条件见下文。每项为 IPv4 literal socket 地址或 `HOST:PORT`（`MAX_BOOTSTRAP = 8`）；DirectPolicy 路径在后台启动时解析域名，仅接受 IPv4 答案并对合并结果施加同一上限，失败为 `DHT_BOOTSTRAP_UNRESOLVED`。带 HostPermit 的路径仍只接受 literal 地址。公网与私网地址都接受，但 `public_dht_target` 会拒绝 loopback、私网、CGNAT 等特殊用途块，所以公网 rendezvous 必须是真正的公网 IPv4。查询结果只与当前已受信任的其它成员配对，不能从 DHT 学到成员权限。公告缺省关闭；打开后仍要求 `Announce` 管理策略与成员有效期，以及本机可信的 mesh socket 观测。映射以外，可配置 `public_endpoint`（IPv4 tuple），并由同一 socket 和代次上未过期的 STUN 或 bootstrap 反射确认外部 IP；本机字面公网绑定与该 tuple 完全一致也可。未配置时需至少两个不同目标 IP 的 STUN 样本一致，外部端口等于本地端口，且没有冲突的 bootstrap 反射。单独的 KRPC 投票不足以授权公网公告；主机许可路径不接受 `public_endpoint`，非映射公告仅支持 DirectPolicy。观测和成员期限、socket 存活与管理版本均在发送前再次检查。`allow_unverified_announce` 仅为兼容既有配置保留，不再作为独立门闩。`source_socket` 可选，按 `bind` 顺序指定 IPv4 socket 的索引；多个 IPv4 地址（原生策略下为多个 IPv4 socket）必须显式选择。原生策略还要求该 Mesh IP 上另有唯一的、声明为本机 endpoint 的 DHT UDP 监听地址。可选 `seeds_file` 给出受保护 MST1 文件的绝对路径：声明后只允许该文件列出的票据充当 DHT 种子，未声明时沿用“当前全部受信成员”的旧行为；种子票据与 `bootstraps[].ticket_file` 同为操作者钉住的输入，会被准入为受信成员并用作配对候选；它们不授予直接路径或公告权，实际地址仍需认证。发现尝试表最多 64 项，IPv4 /24 前缀表最多 16 项；闲置记录保留四个查询周期后回收，仍在进行或带有效认证证据的尝试不驱逐。本地临时忙而没有开始拨号不消耗一次尝试。

`bee` 的默认 feature 集合已经包含 `connectivity`、`connectivity-dht` 与 `connectivity-mapping`，正常构建即可：

```bash
set -euo pipefail
cargo build -p bee-cli --locked
```

只有在显式裁剪默认 feature 的构建里，`mapping`／`dht` 才会以 `CONNECTIVITY_MAPPING_FEATURE_DISABLED`／`CONNECTIVITY_DHT_FEATURE_DISABLED` 拒绝。未知字段、类型错误或越界配置同样明确拒绝，不会静默忽略。启用管理面时，Mapping／DHT 启动先等待必要的地址／路由物化和管理端确认，使用统一 5 秒准备期限；`ready` 不代表远端已发现、映射成功或跨网业务通过。

DirectPolicy 使用对等模式：任一节点都可以先启动并设置 `bootstrap = []`（不会使用默认公共路由器），也可以把已知对端的 DHT 监听地址写入 `bootstrap` 后加入。可选的 `listen_port` 必须非零，`public_ip` 必须是 IPv4。空 `bootstrap`、使用私有／局域网目标、或显式指定 `listen_port`／`public_ip` 的节点立即应答 DHT 请求；使用动态端口且经公网 bootstrap 加入的节点采用 Adaptive 模式，确认自身可达后才开始应答。可选的布尔值 `read_only = true` 强制只查询、不应答（`client_only()`），要求 `bootstrap` 非空；省略或填 `false` 时使用对等模式。应答模式不改变 Bee 自身公告的开关或授权检查。

HostPermit 始终强制 `client_only()`（有效 `read_only = true`）：允许省略 `read_only` 或设为 `true`，拒绝 `read_only = false`、空 `bootstrap`、域名、`listen_port`、`public_ip` 和 `public_endpoint`。

`dht_seeds_refresh` 本地控制操作会立即重新读取 Trust 并排队更新未固定的种子；声明 `seeds_file` 时返回 `DISCOVERY_SEEDS_PINNED`。公告可以使用上面所述的映射、静态公网绑定或经验证的 STUN／反射观测。已启用的 worker 可以通过本地控制命令 `{"op":"dht_secret_rotate","overlap_ms":60000}` 排队轮换；`overlap_ms` 可省略（默认 0），最大 600000。返回仅表示已排队，不保证磁盘轮换已完成。旧 key 仅在该进程内的重叠窗口有效，重启不保留旧 key；应通过安全渠道协调分发新 secret，轮换本身不会更新其它节点。

映射一律走受控 Client，没有普通网络 IO 回退。带 `--policy FILE` 时，主机策略文件还会核对 namespace、设备、本地 tuple、声明网关与协议；不带时按单播形状与共享速率上限放行。配置与源码放行不等于映射成功，真实网关操作仍应按本实例的端口、协议、期限与回收范围核对网关状态。

可选后端尚未提供统一模块预算、MST1 准入或后台任务硬退出保证。现有 SDK 的 PCP 请求租期为 3600 秒，NAT-PMP 为 7200 秒。进程的运行期限不等于网关映射租期；退出会尝试回收本实例拥有的映射，但删除失败会报告，不能保证映射随短时运行结束立即消失。实际执行前应把协议、Mesh UDP tuple、请求租期和删除失败风险纳入本次授权，不覆盖或删除其它实例的映射。

## 查询与停止

使用成员本地控制命令：

```bash
set -euo pipefail
target/debug/bee control /absolute/device/control/member.sock '{"op":"status"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"stop"}'
```

`status` 的 `diagnostics.bootstrap_observations` 显示有效反射的 bootstrap、socket、本地／外部 tuple 和期限；无 NAT 时的相同 tuple 不显示为额外反射。

`status` 顶层的 `connectivity` 与 `diagnostics` 是同级字段，不嵌在 `diagnostics` 内。`bee show` 也会从同一份 `status` 读出 DHT 查询及公告错误、现有网关映射、各 socket 的 STUN 外部地址和已证明 tuple 的打洞轮次数。这些观察不是业务路由；`route` 和 `path` 仍要与业务流量一起核对。`connectivity` 包含 `dht`、`mapping`、`mapping_samples`、`punch`、`punch_announcement_rejections`、`direct_probe_events`、`stun`：

- `dht`／`mapping`／`stun` 显示启用与清理状态、受控 Mapping 事实和 STUN 观察。`dht` 额外报告 `read_only`（`true` 表示不应答，`false` 表示允许对等参与、并不保证已开始应答，禁用时为 `null`）、`announce_enabled`、最近快照的 `sequence`、`generation`、`hints_count`、`last_error` 和 `last_announce_error`；快照不可用或正忙时这些快照字段为 null。DNS 解析失败可报告 `DHT_BOOTSTRAP_UNRESOLVED`，worker 回收后可从 drop reasons 查看。`mapping` 是单个槽位的最近事实，`public_reachability_proven` 恒为 false；未编译 `connectivity-mapping` 时为 `null`，未编译 `connectivity-dht` 时 `dht` 只剩 `enabled` 与 `feature_available`。
- `punch` 是打洞轮次摘要：每个 peer 的 `peer`、`generation`、`transaction`、`candidates`（`address`、`socket`、`generation`、`proved`）、`state`、`reason`、`sent`、`received`、`deadline_ms`。`state` 取 `probing`、`authenticating`、`direct`、`backoff`，`reason` 取 `none`、`no_response`、`authorization_expired`；`direct` 只表示该 peer 当前仍是 active 且存在本地优选下一跳，不代表已建立一次物理直连。`backoff` 同时覆盖轮次到期与成员／主机策略失效。这里不输出 Cookie、票据或策略材料。`peer` 与 `transaction` 按 serde 默认编成字节数组，不是十六进制字符串，不能直接和 `scheduler.paths[].peer` 比较。
- `mapping_samples` 按本节点每个实际 Mesh UDP socket 汇总：`socket`、`generation`、`local` 相同的 STUN 与 bootstrap 样本才参与同一条目；字段为 `state`、`distinct_target_ips`、`distinct_target_endpoints`，以及每条样本的 `source`（`stun` 或 `bootstrap`）、`observer`、`target`、`external`、`observed_at`、`expires_at`。少于 2 个不同目标 IP 时为 `insufficient_observations`；样本外部 tuple 一致为 `consistent_samples`，随目标变化为 `target_dependent_samples`。缺少第二个获准目标时保持证据不足。
- `punch_announcement_rejections` 保留最近最多 8 条 `PUNCH_NO_ANNOUNCEMENT` 记录，仅来自已验签且发给本机的协调消息。记录报文引用序列、本地候选目录序列和条数，以及本地节点公告序列，用于判断当时能看到哪份公告；记录不包含报文内容，也不授予额外尝试。
- `direct_probe_events` 单独保留最近最多 4 条直接探测处理记录，只观察本网络发给本机、来源匹配现有成员 UDP 候选的报文。用消息 ID、阶段、本地 socket 和单调时间对照抓包。`verified: false` 时，节点、消息 ID 和探测相位来自报文，尚未验证；`verified: true` 只表示通过原签名信封检查，不表示已建立邻接或直连。阶段为 `replay` 且没有错误时，表示重复报文被忽略。对直发请求（phase 2），`remote_absent` 表示该次事务还没有登记该成员的远端事务；`id_mismatch` 表示事务 ID 不同；`generation_mismatch` 表示 ID 相同但代次不同。三者仍在验签前返回 `PUNCH_UNSOLICITED`，不保存事务 ID，也不据此判定对端身份。记录不保存报文内容，不增加验签或尝试。

`topology.recent_node_gossip` 保留最近最多 8 条节点公告收发记录。用 `message_id` 与现有控制报文抓包对应；`origin` 是公告签发者，`neighbor` 是直邻，`sequence` 是公告序列。`udp_sent` 表示向 socket 成功提交完整数据报，`tcp_enqueued` 只表示进入发送队列，`received` 表示经外层验签、直邻检查及公告验签后交给处理器。`error` 为 `null` 也可能是重复公告被忽略；记录缺失可能是未到处理点，也可能是历史已淘汰。记录不含报文内容、签名、地址或票据。

`topology.local_node_gossip` 单独显示当前有效的本机公告序列、最多 8 个仍待发送的目标，以及最多 8 个不同直邻各自最近的入队或发送结果。`queued` 表示此序列曾实际进入发送队列；同序列重入队不会覆盖已记录的发送结果，是否仍待发送以 `pending` 为准。`send_failed` 指本机发送流程失败，没有 `message_id`，也不能据此判断对端状态。对照两端抓包前，不把 `udp_sent` 计作已到达。查询只读取现有状态，不发包或刷新期限。

`statistics` 的 `relay_punch_events` 保留最近最多 6 条协调中继处理记录，仅包含消息 ID、单调时间和结果。`waiting_for_announcement` 表示中继未看到足够新的签名公告，`announcement_queued` 表示该公告仍排队发往接收方；`submitted` 表示现有传输接受发送或排队，不代表对端收到；其他值是处理错误码。与抓包用同一消息 ID 核对。记录不保存报文内容，缺少记录不能区分提前拒绝、到期丢弃和历史覆盖。该字段放在较少采集的统计快照中，不增加状态采样、发包、验签或重试。

上述观察都不是可达证明；直连／中继要同时看原路径、next-hop、调度状态与业务结果。映射摘要只是本机观测，不是 NAT 分类结论，也不证明公网可达。

### 单个目标的直连／中继判断

`status` 的 `scheduler.paths` 每项是一个 path 视图，字段为 `path`、`peer`、`epoch`、`next_hop`、`kind`、`label`、`generation`、`socket`、`local`、`remote`、`expires_at_ms`。`peer` 是这条 path 的业务对端，`next_hop` 是本端选定的相邻下一跳，两者不同即经中继。`kind` 是这条 path 使用的运输种类，取 `Udp4`、`Udp6`、`Tcp4`、`Tcp6`；`path_metrics_transport_order` 里的 `udp4`／`udp6`／`tcp4`／`tcp6` 是 `path_metrics[].metrics.transports` 四元数组的顺序，`topology.links[].transport` 也使用这套小写名字，但两者不是同一处字段。

对单个目标，按 `peer` 过滤 `diagnostics.reachable` 与 `scheduler.paths`，有路径时逐条列出，不把多条压成一个结论：

```bash
set -euo pipefail
target='<对端 NodeId 的 64 个十六进制字符>'
target/debug/bee control /absolute/device/control/member.sock '{"op":"status"}' \
  | jq -r --arg peer "$target" '
      if .event != "status" then "控制命令未返回 status，不判定连接状态"
      else
        ([.diagnostics.reachable[] | select(.peer == $peer) | .active_paths] | add // 0) as $active
        | [.scheduler.paths[] | select(.peer == $peer)] as $paths
        | if ($paths | length) == 0 then
            if $active > 0
            then "有可用路径（active_paths=\($active)），但未列入前 64 条视图，运输类型未知"
            else "未就绪" end
          else
            $paths[]
            | "\(.path) kind=\(.kind) "
              + (if .next_hop == $peer then "直连" else "经中继 next_hop=\(.next_hop)" end)
          end
      end'
```

示例需要 `jq`。`control` 返回的是一条 JSON，管道里只做过滤，不额外发包或刷新期限。`peer` 参数用 `status` 里那种小写十六进制，不要改成大写。非 `status` 响应（例如命令错误）只输出一行提示，不会误判为未就绪。四种形态：

| `scheduler.paths` | `active_paths` | 输出 |
|---|---|---|
| 无该 peer 条目 | 0 | `未就绪` |
| 无该 peer 条目 | 大于 0 | `有可用路径（active_paths=N），但未列入前 64 条视图，运输类型未知` |
| 有条目 | 任意 | 每行一条 path，带 `kind` 与 `直连`／`经中继 next_hop=…` |
| 多条 | 任意 | 每行一条，不合并成单一结论 |

- 单条 path 的 `next_hop` 等于 `peer` 表示相邻下一跳就是对端本身；否则那一跳是另一个成员，经中继。两个值都是十六进制 NodeId，与 `scheduler.paths[].peer` 同格式。
- 输出只说明本端当前持有哪几条可用 path，以及每条各自的下一跳。同一目标同时存在直连与中继 path 时会列出两行，实际选中哪条由 `scheduler.mode`、`scheduler.flows` 的绑定和 `aggregate_queue` 决定，必须用两端抓包和业务回显确认，不能把列表当成业务实际走过的路径。
- `diagnostics.reachable` 按成员逐个给出 `peer` 与 `active_paths`，不截断。`scheduler.paths` 只列前 64 条，合计见 `scheduler.paths_total`；`scheduler.flows` 只列前 128 条；顶层 `path_metrics` 也只列前 64 条，合计见 `path_metrics_total`。因此 `scheduler.paths` 为空不排除仍有可用路径，以上表第二行为准。
- `status` 的响应在控制 socket 内受 256 KiB 上限约束：超过时命令以 `CONTROL_RESULT_UNKNOWN` 失败，不会返回被截断的部分 JSON，不要把它当成分页接口反复拉取。
- `path_metrics[].metrics` 里没有 `next_hop`，下一跳只看 `scheduler.paths`。`via_relay` 由运行时按 installer 的 next／peer 或实际 Forward／Deliver 证据写入，只出现在写下过流量的 path 上；缺少条目既可能是没有 path，也可能只是没有业务流量。
- `tcp_enqueued_frames`、`tcp_enqueued_bytes` 只表示帧进入发送队列；`connectivity.punch[]` 的 `state=direct` 只表示本端仍保留该 peer 的 HopAuth 优选下一跳，且该数组的 `peer` 是字节数组。两者都不能当作业务直连或中继的确证。
- `topology.links` 每项为 `a`、`b`、`transport`。`transport` 是这条邻接的运输种类，取小写 `udp4`、`udp6`、`tcp4`、`tcp6`，与 `path_metrics_transport_order`、`statistics.transport_order` 同一套名字；`scheduler.paths[].kind` 是另一处视图，仍用 `Udp4` 等大写形式。只有两端各自声明同一种运输且互相印证的边才进入该列表，同一对成员可以分别因 UDP 与 TCP 各列一条。该字段只描述邻接本身，不表示本端当前选中了这种运输，也不授予路径。未启用成员时有 `topology.enabled=false`，不存在 `links`。

停止或启动失败时，先同步撤销 Discovery 公告和 Mapping 观察，再分别等待各自停止结果；不会因第一项失败跳过另一项。可选后端在 Guest／TCP 传输成功打开后才启动，启用后端本身出错也进入统一清理；后端停止先于 TCP transport 关闭共享主机策略。任一错误使停止失败，不将远端映射删除、后台完成或公网可达写成成功。沿用 SDK 的错误及清理能力，不新增整体硬退出保证。

## 隔离回归

确定性回归运行在本机隔离环境，与物理网络验证分开：

- 同 socket UDP 地址反射，覆盖错误挑战、非 bootstrap、非法地址、过期、绑定变化及撤权负例；不额外授予路径。
- 三节点用户态 UDP 地址翻译与双向出站过滤：只配置 bootstrap 时业务先走 home 中继；`autonomy::punch_tests` 验证同轮协调后自动升级为直连，再次限制后回退中继，再开放后恢复直连。
- 打洞负例：伪造、未公告、错误事务、过期、改签名或未知来源 tuple 的 phase 3 不得进入邻接认证，撤权后的迟到包不复活；主机策略关闭与 socket 代次替换取消轮次且不产生新 IO；目标相关映射夹具不出现 `direct`，home 业务转发继续增长。全部由同一用户态夹具自动完成，不手工注入 Session 或 READY。
- DATA 原样交付：两叶节点场景检查双向交付；四成员场景只配置 Home bootstrap，Home 同时是业务端点。在同一轮次内先发出十二个方向的数据再轮询，共 4 轮、每方向每轮 512 字节，逐包核对实际发送路径、接收侧认证的相邻发送者和内容，且每台成员的线路 DATA 发送计数只增加自己的发送量。该测试不代替现场应用回显。
- 正式配置拒绝、同 socket STUN 定期请求、受保护 DHT 配置、`connectivity` 的 `punch`／`mapping_samples` 投影和既有 Mapping／Discovery 生命周期回归。
下面两项验收脚本需要 `--features lab` 构建的 `bee` 来生成测试票据；私有 DHT router 示例还需要 `connectivity-dht`。

- 三节点真实内核网络的 Relay 回退：`scripts/relay-fallback-check.py` 在本机自有的 user／network namespace 内启动三个真实 `member-daemon` 和真实 TUN，用 OUTPUT 链精确丢弃两端之间的外层 UDP，依次验证丢弃、放通、再丢弃、再放通四个阶段：中继阶段业务经第三个成员逐字节交付且它的中继转发计数增加，直连阶段业务 flow 绑回对端且该计数增量归零；每个阶段同时核对 `scheduler.paths[].next_hop`、`scheduler.flows` 的实际下一跳、中继转发增量与应用层逐字节回显。
- 两真实 daemon 的私有 DHT 发现：`scripts/dht-process-check.py` 配合 `examples/dht-private-lab.rs`，在自有 user／network namespace 内让两端 `bootstraps` 为空、只经一个只绑 loopback 的私有 Mainline testnet 相互发现。两条负例分别是「合规 key 下没有记录」与「记录在但不在合规 key 下」，都先证明查询确实在发生而没有认证路径；正例要求只经该发现路径装上邻居与路径，并跑通 1024 字节内核 UDP 逐字节回显，公告计数保持为零。

- 两个真实 daemon 不依赖第三方 DHT 路由器的回归：`crates/bee-cli/tests/dht_process.rs` 中的 `two_daemons_discover_each_other_without_a_dht_router_fixture`。首节点以 `bootstrap = []` 和固定 `listen_port` 启动，后启动节点只指定首节点的 DHT 监听地址；两端均未配置 Mesh bootstrap，验证发现后双向建立认证直连路径。该测试同样需要自有 user/network namespace 与 TUN，运行方式见测试文件开头。

常驻成员另有 `scripts/member-daemon-check.py` 的隔离业务和清理检查，包括双栈 UDP、ping 和 65,536 字节 TCP，见[常驻成员验证](member-daemon.md#验证)。

在 Linux 安装 Rust、`unshare`、`ip` 并允许创建自有 user/network namespace 后，可运行最窄的确定性验证；仅在新 namespace 启用 loopback，不改变宿主网络：

```bash
set -euo pipefail
mkdir -p .tmp
export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp"
cargo test -p bee-node --lib --locked --no-run
timeout 90s unshare --user --map-root-user --net -- bash -c '
  set -euo pipefail
  ip link set lo up
  cargo test -p bee-node --lib --locked autonomy::reflection_tests
  cargo test -p bee-node --lib --locked autonomy::punch_tests
'
```

## 多机直连验证

场景：所有参与的成员主机需同时在线，每一对都要建立 Bee 直连。其中一台可以同时充当 bootstrap、协调节点和业务端点；以它为对端时其收发计入直连，由它或第三方代为转发不计入。

每个方向完成 4 次、每次 512 字节的逐字节回显，实际业务下一跳必须是对端，用两端抓包和路径计数交叉核对；IPv4 或 IPv6 均可，Tailscale 和任何中继不能承载验证流量。已认证、能 ping 通、不同轮次分开通过，都不能代替同场业务证据。

现场排查中的已知约束：

- 设备公网出口地址会变化，对端公示地址必须每轮现场取值，不能沿用上一轮。
- 一侧入站链只放行本机先出向过的五元组时，单向探测必然收不到回包，双方都要主动出向。
- ICMP 或 TCP 端口不通不能推断打洞不可行，反之亦然；两类结果不能互相否证。
- 直接探测可能在发送侧物理口可见、在对端选定接口缺失，端点抓包不足以定位中间哪一段未转发，也不能据此判定 NAT 类型。
