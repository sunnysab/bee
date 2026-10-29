# ADR：连通性扩展跨模块契约（Connectivity Contracts）

Status: D0 CONTRACTS FROZEN（scoped）—— 契约与本阶段已限定冻结（`FREEZE_D0_CONTRACTS_SCOPED`）；期限补丁独审通过（`ACCEPT_ENABLE_EPOCH_SCOPED`，原 P1 关闭、无新 P0/P1）；D1–D6 未整体通过

（更新：D0–D6 已按树内证据签署——D0 结案 `../evidence/connectivity/d0/closeout.json`，里程碑逐条 `../evidence/connectivity/final-gate.json` §9 与 `../evidence/connectivity/final-gate.md` §9；上文“D1–D6 未整体通过 / D0 CONTRACTS FROZEN (scoped)”作为历史保留不改写。`PUBLIC_DEPLOYMENT_ALLOWED=false` 与 `CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED=false` 不变。）

本 ADR 只冻结跨模块契约与稳定名称，不复述[实施说明](../connectivity-extension-implementation.md)的完整计划；原则分别见
[公共 DHT 发现](public-dht-discovery.md)、[端口映射](connectivity-portmapping.md)、[M8 治理](m8-governance.md)。
与已批准原则冲突时以原则为准；不修改 DATA、22B hint 或 Control envelope。M8 action tag 11、发现键/文件格式、首次认证入口、单槽映射观测和发现后台 worker 已有实现与限定证据；宿主公告资格与接线、完整后台矩阵仍待实现，不能把局部通过当成完整 D0。本冻结只覆盖契约面与本阶段；D1–D6 各自的 Gate 仍待验，历史 BLOCKED 与错误断言按已纠正历史保留。

## Problem

扩展涉及四块现有代码边界，各自都有局部原则，但缺少统一的跨模块契约，实现者无法判断"谁能读谁、谁可以发布、失败后怎么退"：

| 缺口 | 现状事实 | 若按直觉实现会破坏什么 |
| --- | --- | --- |
| 本机映射观测 vs 远端发现提示 | STUN 只做本机观测；`Directory` 按已授权 `NodeId` 索引，22B hint 编码冻结 | 把网关映射当成 Peer 候选，或给 DHT 提示伪造 `NodeId`，等于凭空授权 |
| 后台任务与 `poll` 的交接 | `Node::poll` 同步驱动；库内部队列/FD/关闭语义未审 | 队满丢 invalidate、迟到结果覆盖新状态、关闭卡住收发 |
| 策略配置面 | M8 action tag 1–10 已冻结，`MANAGE_PEERING` 存在但无连通性用途 | 新增 permission 位或 secret 字段，破坏 ABI 与恢复链 |
| 发现密钥文件 | 仅有 `identity.rs` 范式（`create_new`/0600/NOFOLLOW/CLOEXEC/lock） | 复用身份文件、损坏时自动重生成、重启延长旧 key 窗口 |

## Proposal

### C1 观测与提示分开

映射观测是 `apps/mesh-lab/src/connectivity/mapping.rs` 已落地的单槽类型，字段即契约：

| 字段 | 类型/含义 |
| --- | --- |
| `generation` | 本槽本地代号，每次撤回观测或资格时递增 |
| `socket` | 该映射所属的 Node socket 索引 |
| `binding` | `GatewayBinding`：本地 IPv4、网关与接口字符串，后端被钉住的出口 |
| `local` / `external` | 实际被映射的本地 `SocketAddrV4`，和网关授予的外部 `SocketAddrV4` |
| `protocol` | `Option<MappingProtocol>`，后端未报告即 `None` |
| `lease` | `Option<Duration>`，路由器未报告即 `None` |
| `reachable` | 只有 `Reachability::Unknown`：观测永远不是可达证明 |
| `observed_ms`、`validation_deadline_ms` | Node 逻辑单调毫秒；后者是本机发布上界 |

一个 Node 只有一个实际 IPv4 socket 可映射，槽位就是 `Option<MappingObservation>`：`None` 表示当前没有可发布观测，不另设 `external_v4: Option<...>` 或 8 槽观测表。远端地址提示没有独立类型，它是私有 `Snapshot` 里的 `Vec<SocketAddrV4>`：不带 `NodeId`、来源或 `expires_ms`，本地 30s 窗由 `Admission` 记录首次观察时刻实现。

期限语义（代码与测试同步）：

- 已知 `lease`：`validation_deadline_ms = 上次读取时刻 + lease`，只用本机已观测的事实，不越过网关自己给出的期限，因此不保证等于 `now + lease`。
- 未知 `lease`：`UNKNOWN_LEASE_TTL_MS = 30_000` 的有限窗，代替"永远相信"。
- 首次读取的下界：`enable` 没有自己的时钟，槽继承 Node 最近一次 poll 时刻与已发布管理视图 `now` 的最大值（`port_mapping_epoch`）；`port_mapping_polled_at` 是 Node 私有字段，当前没有槽也每 tick 记录。它只要求"值不可能晚于读取才出现"，所以没有 tick ≤30s 的上界；`observed_ms` 是消费通知时的读取时刻，deadline 用此前可信下界，逻辑时刻 0 合法。冷启动或旧下界可能保守丢掉一条真正新鲜的值，必须等下一次 SDK 通知，不能宣传为持续已验证。
- 重复读到同一旧 watch 值不续命；同值但新的通知（如续租后外部端口不变）算新事实，可重新验证。
- 未发布或 M8 `Pending`/`suspend` 的每个 tick 都非阻塞消费并丢弃 watch 变更（`discard`）；`looked_at` 照旧前进，恢复时不会给悬挂的旧值一个新租期，必须等恢复后的新有效通知才发布。
- 撤回/暂停后若后端不再发新的 watch 事实，恢复也不会重新发布，可能一直等到 SDK 下一次续租；未知 lease 的 30s 到期只撤回本机观测，不伪造再验证，持续重验证与网关事件仍属 D1/D2。
- 到期只在下一 Node tick 撤回观测并推进 `generation`，不关闭正常 lease、不动健康 Session/Counter/Path/Label。
- 失效粒度因此是 tick；快照消费者必须自己校验 `validation_deadline_ms`。getter 不读系统时钟，时间 0 也是合法的 Node 逻辑时刻。

容量与上限按实现常量：单槽观测、每 batch 至多 `MAX_RESULTS = 64` 个地址、每 poll `MAX_POLL_HINTS = 4` 与 `MAX_POLL_SEEDS = 4`、尝试记录 `MAX_CONTAINER = 64`、前缀 `MAX_PREFIXES = 16`、提示本地期 `HINT_TTL_MS = 30_000`、查询周期 `LOOKUP_PERIOD_MS = 60_000`、控制队列 `CONTROL_QUEUE = 8`；这些已不是待冻结建议值，也不影响 `Directory` 的 128 peer × 4 hint。**本机映射不能作为远端拨号目标；DHT 提示经过来源过滤与预算检查后，只能作为与可信种子身份组合的尝试地址。** 两者都不能直接写入 `configured`、标为已验证或改变成员授权；不改现有 22B hint ABI。

可信种子身份只来自邀请/受保护状态，地址与身份的组合必须有界并复用既有预算；严格沿用 Cookie、签名身份与当前成员/ACL 校验、Noise、双向 READY 的已有准入流程，不能把权限校验推迟到 READY 之后。任一环失败即丢候选。禁止把提示写成 `trusted configured`，禁止用已认证 rebind probe 冒充初次发现；`add_bootstrap`/`admit_member_ticket` 仅保留可信本地身份材料的原语义，不由 DHT 输入触发成员准入。

### C2 后台命令、快照与预算

- 没有 `DiscoveryHint`/`ConnectivitySnapshot`/`ConnectivityCommand` 这些实体：现有实现是私有 `Snapshot`（`sequence`、`generation`、`hints: Vec<SocketAddrV4>`、`error`）放在 `Arc<Mutex<Option<Snapshot>>>` 的 latest-value 单槽，不排队，所以队列满也不会丢最终状态。
- 控制面是固定的 `sync_channel(CONTROL_QUEUE = 8)`，只有 `Stop` 与 `Rotate(overlap)`；`try_send` 满即返回 `DISCOVERY_QUEUE_FULL`，不阻塞 `Node::poll`。每次发布携带 `sequence`/`generation`，查询启动代次与当前代次不同的批次直接作废（`batch_valid`），迟到结果不会被改写成新代次。
- 关闭顺序：Node 先撤发布/公告资格，再停后台 worker；不清理健康 Session。映射关闭现返回不借用 Node 的拥有式 Future，等待 SDK 回收时同 Node 仍可 poll/收发；成功标志仅属于本 slot，取消保留原 Client/JoinHandle，见[并行业务关闭证据](../evidence/connectivity/node-mapping-stop/result.json)。
- 库内部限额与退出已分别通过 [mainline actor](../evidence/connectivity/actor-lifecycle/result.json)、[portmapper](../evidence/connectivity/portmapper-bound/result.json) 限定验收：strict actor 工作队列 8、控制队列 4、活动目标 4、每目标等待者 4、结果通道 64；portmapper 工作队列/等待者各 8、释放 3s、总关闭 5s。
- 发现关闭的 5s（`DiscoveryCleanup::WAIT_BUDGET`）是**调用者等待上界**，不是强杀承诺：预算过期报 `DISCOVERY_CLOSE_TIMEOUT` 并保留真实未退出的 owner（`JoinHandle` 留在槽里，可重试），SDK 的阻塞 drop 始终留在 blocking 线程上，因此不宣称线程被强杀。宿主代次/预算的单测已覆盖，完整宿主矩阵仍待 D1–D4。
- 同一时刻只有一个主动查询，当前 key 与轮换出的旧 key 在同一条查询上轮流使用同一预算；hint 拨号复用既有 `RATE_BURST = 8/1000ms`、`PEER_COOLDOWN = 2000ms`，另加每 /24 前缀与每 seed 上限。
- 周期性查询与后台上限在审计后冻结；地址过滤拒绝 loopback/私有/保留/组播/本机地址并限速，杜绝内网扫描面；私有 testnet fixture 需显式授权。

### C3 M8 策略动作 `SetConnectivityPolicy`

| 项 | 契约 |
| --- | --- |
| 编码 | action tag **11**（现有 1–10 不变），body 34B = `node`(32) + `mapping_allow`(严格 0/1) + `dht_allow`(0=off,1=lookup,2=announce)；未知 tag 继续拒绝 |
| 授权 | `MANAGE_PEERING`；沿用现有 Network scope 或精确 Resource(`node_resource(node)`) 校验；不加新 permission 位，不带 secret |
| 表 | `connectivity_policies` ≤ `MAX_MEMBERS = 256`，每 Node 一条；managed 默认 deny |
| 生效 | 成员当前有效 ∩ 策略 ∩ 本地 opt-in（取交）；非 managed 网络只用本地开关与实验许可 |
| 边界 | announce 许可 ≠ relay/admin；不改 Control envelope，不实现 relay 或转发动作 |

恢复面同步扩展：`prepare`/`accept`、rootseal 先持久后发布、checkpoint/压缩/反熵、容量不足 fail-closed、恢复时禁止降级为 M6 平权或"策略缺失即 allow"。

### C3.1 M8 修改闭环（Core 已实现并限定验收，宿主消费待集成）

| 落点 | 必须同步的内容 |
| --- | --- |
| `crates/mesh-core/src/management.rs`、`management/codec.rs` | 新动作与严格枚举；保持 tag 1–10 编码，新增 body34B/tag11；不改 permission mask、Op/Commit 最大长度与 Control envelope |
| `management/state.rs` | prepare/accept 共用权限、scope、容量检查；物化策略；查询时检查托管健康状态和当前成员，不因策略存在授予成员资格 |
| `management/state/checkpoint.rs` | 将当前策略加入既有按提交序号排序的通用 action facts；恢复、容量与 canonical re-encode 覆盖；不能仅改运行态表导致重启丢策略 |
| 宿主 `apps/mesh-lab/src/management.rs` 与后台连接配置 | 仅消费持久确认后的视图；策略收窄立即撤销发布/公告资格并取消后台，不删除健康业务 Session；managed 缺策略默认 deny |
| Core/宿主管理测试、checkpoint/store/sync 测试、management fuzz | tag/权限/跨 scope/满表/重复/撤权/分区/重启及压缩往返；未知动作拒绝，不静默升级权限 |

既有 snapshot 是通用 action facts，不是必须另加一个平行配置文件。新动作不要求更改 snapshot 封套魔数；这不代表旧程序能理解 tag11，不添加未经要求的兼容旁路。

### C4 `DiscoverySecret` 文件与轮换

| 项 | 契约 |
| --- | --- |
| 布局 | 100B：`MDS1`(4) + 原始 `NetworkId`(32) + `currentSecret`(32) + SHA256(32)；校验域 `mesh-discovery-secret-v1\0` + 前 68B |
| 派生 | `DiscoveryKey20 = HMAC-SHA256(secret, "mesh-mainline-discovery-v1\0" \|\| 原始NetworkId)` 前 20B；禁止 `SHA256(name)` 作查询键 |
| 内存 | `Zeroizing` 持有、无 `Debug`；不入事件/日志/metrics/M8/证据 JSON |
| 文件 | 0600、当前 euid、regular file、`O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK` 后 `fstat` 拒特殊文件、可信父目录、稳定独占锁、精确长度；create/load 显式，损坏不生成替代 |
| 轮换 | 先原子持久新 `current` 并 `fsync` 文件+父目录，失败不发布；旧 key 仅进程内 `Zeroizing`，单调重叠 ≤ `DISCOVERY_OVERLAP_MS_MAX = 600_000`，重启不恢复 |
| 过渡 | 两 key 可同时 lookup/announce，但共用总预算；不新增持久旧 key、不清空成员、不触发业务重握手 |

公开测试向量可归档且不含真实凭据；真实 key 在证据中脱敏。

### C5 诊断

复用 `apps/mesh-lab/src/telemetry.rs` 的闭合枚举；协议/租期不可知时输出"未知"，不伪造估计值。默认 off，门闩为 compile feature ∩ 本地 opt-in ∩ M8（仅 managed）∩ 实验许可取交，`PUBLIC_DEPLOYMENT_ALLOWED = false` 不变；不新增 Peer/Path 总线。

### C6 稳定 ASCII 名（实现者直接使用）

`MappingObservation`、`Reachability`、`MappingProtocol`、`GatewayBinding`、`SetConnectivityPolicy`、`ConnectivityPolicyView`、`DhtMode`、`DiscoverySecret`、`DiscoveryKey20`、`Snapshot`（私有）、`Admission`、`DiscoveryCleanup`、`UNKNOWN_LEASE_TTL_MS`、`HINT_TTL_MS`、`LOOKUP_PERIOD_MS`、`MAX_POLL_HINTS`、`MAX_POLL_SEEDS`、`MAX_CONTAINER`、`MAX_PREFIXES`、`CONTROL_QUEUE`、`DISCOVERY_OVERLAP_MS_MAX`；`mapping_allow` 直接使用 bool，不另设包装类型；错误码沿用 `M8_*` 与 `PORT_MAPPING_*`/`DISCOVERY_*`。`MappingObservation` 的其余字段以上表为准；不再保留 `DiscoveryHint`、`HintSource`、`ConnectivitySnapshot`、`ConnectivityCommand`、`MAPPING_OBSERVATIONS_MAX`、`DISCOVERY_HINTS_MAX` 这些没有对应代码的名字。

已落地的首次认证入口为 `Node::begin_discovered_neighbor(peer: NodeId, address: SocketAddr, wall: u64, now: u64) -> Result<PathId>`（Linux、feature `connectivity`、显式 lab scope）。仅已信任身份可创建零 deadline 的临时尝试；该尝试会先在 neighbor 表插入一个 `dynamic` 占位条目承载本次握手（未认证、受 `limits.neighbor` 与 `REBIND_MAX_ENDPOINTS` 上限约束、失败即回滚），占位本身不是授权事实：不写 `configured`，不提前发布 route、validated tuple、Hop key、Session、ACL 或管理权限，成功仍由既有 READY 安装路径完成。见[入口限定证据](../evidence/connectivity/discovered-neighbor/result.json)。双向同时发现与健康邻居重复发现的连通性角落另在修复，不扩大此处通过范围。

### C7 已闭环与剩余项（不得把局部验收写成完整 D0）

1. 可信本地 IP/设备/网关绑定已由 `Client::new_bound` 与 `GatewayBinding` 落地；PCP/PMP/IGD 的真实 socket 绑定、映射所有权、关闭和观测已通过[限定验收](../evidence/connectivity/portmapper-bound/result.json)。真实 Node socket 到 miniupnpd 的三协议样例只证明组件映射，不证明自动宿主、NAT 数据可达或 M8 集成。
2. IGD 已固定为 `igd-next 0.18.0` 并补足受控传输绑定，保留原始失败。见[IGD 证据](../evidence/connectivity/igd-binding/result.json)；历史 `0.17.1 collect` 缺口不是仍待授权的请求。
3. mainline 永久 client-only、查询/缓存/传输及 actor 取消/退出已分别验收，原失败保留。可选 `connectivity-dht` 后端已入主线；4 个私有 testnet 用例和 1 个 KRPC 发包前过滤用例通过，见[后端证据](../evidence/connectivity/dht-adapter/result.json)。其阻塞 API 只能在后台使用，不能放进 `Node::poll`；这不是公网或完整 D3 Gate。
4. tag11 策略与 checkpoint 已通过 34 个相关用例，见[M8 证据](../evidence/connectivity/policy/result.json)。保护秘密文件、原子轮换和固定向量已通过 6 个用例，见[秘密文件证据](../evidence/connectivity/secret/result.json)。两者不等于宿主已消费策略或完成双 key 后台调度。
5. 首次发现地址认证入口及[跨 DHT→保护记录→可信身份→业务](../evidence/connectivity/join-component/result.json)的组件实验已验收；持续后台正在收口取消、旧代与候选消费，不把初验通过写成完整 JOIN。Node 自动映射/M8 门禁和[真实隔离网关](../evidence/connectivity/node-mapping/result.json)已过限定验收；daemon 配置、网络变化与完整矩阵仍未通过。
6. 映射观测期限现以 `948b31b` + 三文件 WIP 为验证对象：17 个 `connectivity::mapping::tests`（14 个既有 + 3 个首次 tick 下界边界用例）+ 1 个 real-plane 管理连通性用例、默认 `cargo check`、组合 workspace 全目标 Clippy（`-D warnings`）、workspace fmt 与一次组合 `--locked` 构建通过，源码以 `sources.sha256` 及随后交付的 commit 绑定，不回写尚未产生的哈希；独立审查结论 `ACCEPT_ENABLE_EPOCH_SCOPED`（原 P1 关闭、无新 P0/P1），审查原文归档 `docs/evidence/connectivity/mapping-expiry/review-enable-epoch-ACCEPT.md`。先前 `f38858e` 工作树的 14+1 门禁只作历史，不得冒充本轮结果。这只让期限补丁限定通过，D0 冻结按 `FREEZE_D0_CONTRACTS_SCOPED` 只覆盖契约与本阶段；代价是 pending 撤回后无新 watch 事实就不会重新发布，可能等到 SDK 下一次续租，且真实网关下的悬挂/恢复只有注入 watch 覆盖。见[映射期限证据](../evidence/connectivity/mapping-expiry/result.json)。
7. 操作者确认停笔后，指定运行时按来源提交 1a55e05 → rebase → 快进 3a06819 合流，原分支/工作树已删除。保留同步 `Node::poll` 与协议独占所有者，新增 ready 驱动并复用现有 Tokio Handle；普通回归 965 通过/13 忽略（分次运行）、连接组合 39 通过和无警告 Clippy 见[正式合流证据](../evidence/tokio-runtime/merge/result.json)，初次 `/tmp` 配额不足导致的 60 个失败日志原样保留。这关闭运行时交接项，不自动关闭扩展其余 D0–D6 Gate。

## Alternatives considered

- 事件队列 + 可丢 invalidate：可保留事件顺序，但队满必丢关键失效且难判新鲜度；改用 latest-value 单槽快照，牺牲中间态换取"永不丢最终状态"。
- 签名 M8 策略 vs 仅本地开关：仅本地开关实现最小，但 managed 网络无法表达统一策略、也无法审计"谁允许公告"；选 M8 动作，代价是恢复面同步扩展。
- 旧 key 持久化 vs 内存限定窗口：持久化能在重启后继续应答旧 key，但会延长旧密钥暴露窗口并新增第二份秘密文件；选内存限定窗口，重启即停止旧 key。
- M8 提交 pending 不等于确认撤权：一律永久 stop 会让普通持久化提交停掉映射；保留旧发布资格又不能表达暂时未确认。选择清观测/发布并推进代次，仅保留此前确认允许、当前成员未过期的已拥有 lease；新建仍需健康确认，当前确认 deny/过期/不可用不能被旧路由投影遮住。PERMANENT 成员下 lease 可持续维护，但不因此获得发布或可达资格。
- 清理 Future 不借 Node：持 `&mut Node` 等关闭会妨碍同 Node 业务 poll；另包 `Arc<Mutex<Node>>` 会破坏独占协议所有者。选择拥有 Client clone 与本 slot 完成标志的 Future，成功后下一 tick/enable reap，取消仍可重试。

## Acceptance criteria

| ID | 判据 | 状态 |
| --- | --- | --- |
| C-01 | `MappingObservation` 与提示无类型互转（提示就是私有 `Snapshot` 的地址列表）；DHT 提示不产生 `configured` 写入、不生成 `NodeId`；未认证候选打满时拒绝增长且不驱逐活项 | 实现与 17+1 用例覆盖，独审限定通过 |
| C-02 | 控制队列灌满后 `poll` 不阻塞；迟到 `generation` 的批次作废；disable 后推进若干 tick 查询/公告计数不增 | 代次/预算单测覆盖；宿主矩阵待验 |
| C-08 | 暂停/恢复不继承悬挂旧值：恢复后需新有效通知才发布，旧 deadline 不被重置；首次 tick 不给早于 `enable` 的旧值新租期；时间 0 的逻辑时刻不被当成"未知" | 17+1 用例覆盖，独审限定通过 |
| C-03 | tag 11 往返时 body 精确 34B（含 tag 共 35B）；未知 tag 与 `dht_allow=3` 拒绝；managed 默认 deny、本地 opt-in 不能绕过成员失效；checkpoint/恢复后策略不降级 | Core 限定通过；宿主启停待验 |
| C-04 | 固定向量 20B key 一致，错密钥/错网络不同；文件长度/权限/UID/符号链接/特殊文件/锁冲突全部拒绝；`Debug`、日志、证据无 secret | 秘密文件限定通过 |
| C-05 | 轮换 fsync 失败不发布新 key；重叠 ≤600000ms 单调且重启后旧 key 不可用 | 秘密文件限定通过；双 key 后台待验 |
| C-06 | 诊断 unknown 不伪造协议/租期；feature off 时依赖树与行为不变 | 待验证 |
| C-07 | C7 各项有书面结论前，公共查询/公告与真实网关映射保持关闭 | 未满足 |

## Risks

- 后台数值未审计：过早冻结会把"当前实现恰好够用"写成契约；本文只冻结结构，不冻结周期。
- 本地补丁与 portmapper 版本约束互相拉扯，可能需要用户批准依赖变更或放弃某项能力。
- 单槽快照会丢失中间观测（如短暂失败态），诊断需要能容忍；否则会误报"从未失败"。
- 地址过滤是防止内网探测的第一道约束，必须同时落实目的许可、每源/网段/Network 预算及后续成员认证，不能把所有安全依赖压在一个过滤器上。
- 策略表容量独立计数；只有策略表已满且需要新增 key 时才拒绝，不因成员数量恰好为 256 就拒绝给已有合法成员增加策略。
