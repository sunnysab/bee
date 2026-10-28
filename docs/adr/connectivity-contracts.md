# ADR：连通性扩展跨模块契约（Connectivity Contracts）

Status: proposed —— D0 契约草案；未闭环项未验证，本文不产生任何 PASS 结论

本 ADR 只冻结跨模块契约与稳定名称，不复述[实施说明](../connectivity-extension-implementation.md)的完整计划；原则分别见
[公共 DHT 发现](public-dht-discovery.md)、[端口映射](connectivity-portmapping.md)、[M8 治理](m8-governance.md)。
与已批准原则冲突时以原则为准；不修改 DATA、22B hint 或 Control envelope。下述 M8 action tag 11 是已获准的最小配置格式扩展提案，尚未实现；后台数值在审计完成前不视为冻结。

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

| 类型 | 必填绑定字段 | 未知即 `None` | 时间/状态 |
| --- | --- | --- | --- |
| `MappingObservation` | `socket_id`、`local_addr`、`interface_index`、`gateway`、`generation` | `external_v4`、`protocol`（pcp/nat-pmp/upnp）、`actual_lease_ms` | 单一单调 `observed_ms`、`validation_deadline_ms`；`reachable` 为独立状态，不并入时间戳 |
| `DiscoveryHint` | `network`、`addr: SocketAddr`、`source`、`expires_ms` | 无 `NodeId` 字段可填 | 过期即丢弃，不参与任何授权判定 |

容量：`MAPPING_OBSERVATIONS_MAX = 8`、`DISCOVERY_HINTS_MAX = 64`、`TRUSTED_SEEDS_MAX = 4`（建议值，待冻结）；不影响 `Directory` 的 128 peer × 4 hint。**本机映射不能作为远端拨号目标；DHT 提示经过来源过滤与预算检查后，只能作为与可信种子身份组合的尝试地址。** 两者都不能直接写入 `configured`、标为已验证或改变成员授权；不改现有 22B hint ABI。

可信种子身份只来自邀请/受保护状态，地址与身份的组合必须有界并复用既有预算；严格沿用 Cookie、签名身份与当前成员/ACL 校验、Noise、双向 READY 的已有准入流程，不能把权限校验推迟到 READY 之后。任一环失败即丢候选。禁止把提示写成 `trusted configured`，禁止用已认证 rebind probe 冒充初次发现；`add_bootstrap`/`admit_member_ticket` 仅保留可信本地身份材料的原语义，不由 DHT 输入触发成员准入。

### C2 后台命令、快照与预算

- 命令通道固定 `CONNECTIVITY_CMD_QUEUE = 8`；结果走 latest-value 单槽 `ConnectivitySnapshot`（`watch`），不排队，避免队列满时丢 invalidate。
- 每次写入携带 `epoch`/`generation`，迟到结果按值拒绝；取消/disable 走独立高优先信号，不排在命令队列后面。
- 关闭顺序：Node 先撤发布/公告资格，再停后台 worker；不清理健康 Session。
- 库内部队列/FD/字节/关闭上限**尚未审计完**，本文不声称已界定；由适配层限制在途查询数与消费速率补证。
- 至多 1 个主动查询（`MAX_ACTIVE_LOOKUPS = 1`），双 key 共用该预算；hint 拨号复用既有 `RATE_BURST = 8/1000ms`、`PEER_COOLDOWN = 2000ms`，并追加每网段/每 Network 上限。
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

### C3.1 M8 修改闭环（源码落点已核对，尚未实现）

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

`MappingObservation`、`DiscoveryHint`、`HintSource`、`MappingProtocol`、`ConnectivitySnapshot`、`ConnectivityCommand`、`SetConnectivityPolicy`、`ConnectivityPolicy`、`DhtMode`、`DiscoverySecret`、`DiscoveryKey20`、`MAPPING_OBSERVATIONS_MAX`、`DISCOVERY_HINTS_MAX`、`TRUSTED_SEEDS_MAX`、`CONNECTIVITY_CMD_QUEUE`、`MAX_ACTIVE_LOOKUPS`、`DISCOVERY_OVERLAP_MS_MAX`；`mapping_allow` 直接使用 bool，不另设包装类型；错误码沿用 `M8_*` 与计划内 `PORT_MAPPING_*`。

### C7 未闭环项（实现前必须报父代理，不得写成 PASS）

1. `portmapper` 0.20 只收 `local_port`，网关由 `HomeRouter` 内部选择，无法注入受控 gateway/interface。
2. `igd-next` 0.17.1 的 `collect` 无显式上限；0.18.0 已有 `Limited`/超时/URL 约束，但 `portmapper` 约束 `<0.18`。临时编译证明升级需修正两处非穷尽结构体构造，不能仅修改版本号；受控网关绑定与完整安全适配仍待解决，详见[审计和决策请求](../evidence/connectivity/gateway-adapter-audit/README.md)。正式依赖修改仍需补充批准。
3. mainline 严格 client 补丁已通过 8/92 测试与独立复核；后续只读资源审计确认外层封装不足以证明查询内部容量、取消和线程退出上限，见[原审查与主裁决](../evidence/connectivity/mainline-resources/README.md)。资源补丁需要独立于已完成的 strict-client 变更，不能把两者混为一个已验收能力。
4. 组合拨号入口：`lib begin_neighbor_at` 要求已配置 endpoint，故仍需最小新入口；名称与签名未冻结。
5. 后台周期、通道与 drain 数值在审计后冻结；本文数值均为建议。

## Alternatives considered

- 事件队列 + 可丢 invalidate：可保留事件顺序，但队满必丢关键失效且难判新鲜度；改用 latest-value 单槽快照，牺牲中间态换取"永不丢最终状态"。
- 签名 M8 策略 vs 仅本地开关：仅本地开关实现最小，但 managed 网络无法表达统一策略、也无法审计"谁允许公告"；选 M8 动作，代价是恢复面同步扩展。
- 旧 key 持久化 vs 内存限定窗口：持久化能在重启后继续应答旧 key，但会延长旧密钥暴露窗口并新增第二份秘密文件；选内存限定窗口，重启即停止旧 key。

## Acceptance criteria

| ID | 判据 | 状态 |
| --- | --- | --- |
| C-01 | `MappingObservation` 与 `DiscoveryHint` 无类型互转；DHT 提示不产生 `configured` 写入、不生成 `NodeId`；未认证候选打满时拒绝增长且不驱逐活项 | 待验证 |
| C-02 | 命令队列灌满后 `poll` 不阻塞、不丢 invalidate；迟到 `generation` 被拒；disable 后推进若干 tick 查询/公告计数不增 | 待验证 |
| C-03 | tag 11 往返时 body 精确 34B（含 tag 共 35B）；未知 tag 与 `dht_allow=3` 拒绝；managed 默认 deny、本地 opt-in 不能绕过成员失效；checkpoint/恢复后策略不降级 | 待验证 |
| C-04 | 固定向量 20B key 一致，错密钥/错网络不同；文件长度/权限/UID/符号链接/特殊文件/锁冲突全部拒绝；`Debug`、日志、证据无 secret | 待验证 |
| C-05 | 轮换 fsync 失败不发布新 key；重叠 ≤600000ms 单调且重启后旧 key 不可用 | 待验证 |
| C-06 | 诊断 unknown 不伪造协议/租期；feature off 时依赖树与行为不变 | 待验证 |
| C-07 | C7 各项有书面结论前，公共查询/公告与真实网关映射保持关闭 | 未满足 |

## Risks

- 后台数值未审计：过早冻结会把"当前实现恰好够用"写成契约；本文只冻结结构，不冻结周期。
- 本地补丁与 portmapper 版本约束互相拉扯，可能需要用户批准依赖变更或放弃某项能力。
- 单槽快照会丢失中间观测（如短暂失败态），诊断需要能容忍；否则会误报"从未失败"。
- 地址过滤是防止内网探测的第一道约束，必须同时落实目的许可、每源/网段/Network 预算及后续成员认证，不能把所有安全依赖压在一个过滤器上。
- 策略表容量独立计数；只有策略表已满且需要新增 key 时才拒绝，不因成员数量恰好为 256 就拒绝给已有合法成员增加策略。
