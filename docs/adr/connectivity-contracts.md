# 连通性跨模块契约

状态：现行契约参考。两个历史部署许可常量已从代码中删除：公网 DHT、端口映射与中继本身都按成员配置与票据授权启用，不再有编译期门闩；早年的 `PUBLIC_DEPLOYMENT_ALLOWED`／`CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED` 只作历史名词出现在证据目录里。

本文只定跨模块边界与稳定名称：谁能读谁、谁可以发布、失败后怎么退。映射生命周期见[端口映射](connectivity-portmapping.md)，发现与公告见[公共 DHT 发现](public-dht-discovery.md)，Native UPnP 事务见[Native UPnP 事务](native-upnp-transactions.md)；线上格式见[协议](../protocol.md)，准入流程见[成员连通性](../member-connectivity.md)。

## 1 本机观测与远端提示

本机映射观测是单槽 `Option<MappingObservation>`，字段即契约：

| 字段 | 含义 |
| --- | --- |
| `generation` | 本槽本地代号，每次撤回观测或发布资格时递增 |
| `socket` | 该映射所属的 Node socket 索引 |
| `binding` | `GatewayBinding`：本地 IPv4、网关与接口，后端被钉住的出口 |
| `local` / `external` | 实际被映射的本地 `SocketAddrV4`，和网关授予的外部 `SocketAddrV4` |
| `protocol` | `Option<MappingProtocol>`，后端未报告即 `None` |
| `lease` | `Option<Duration>`，路由器未报告即 `None` |
| `reachable` | 只有 `Reachability::Unknown`：观测永远不是可达证明 |
| `observed_ms`、`validation_deadline_ms` | Node 逻辑单调毫秒；后者是本机发布上界 |

一个 Node 只有一个实际 IPv4 socket 可映射，槽就是 `Option<MappingObservation>`：`None` 表示当前没有可发布观测，不另设 `external_v4: Option<...>` 或 8 槽观测表。期限计算见端口映射文档。

远端地址提示没有独立类型，就是私有 `Snapshot` 里的 `Vec<SocketAddrV4>`：不带 `NodeId`、来源或 `expires_ms`；本地 30s 窗由 `Admission` 记录首次观察时刻实现。

信任边界：

- 本机映射不能作为远端拨号目标。DHT 提示经来源过滤和预算检查后，只能作为与可信种子身份组合的尝试地址。
- 两者都不能直接写入 `configured`、标为已验证或改变成员授权；22B hint ABI 不变。
- 可信种子身份只来自邀请或受保护状态；地址与身份的组合必须有界并复用既有预算。
- 准入严格沿用 Cookie、签名身份、当前成员/ACL 校验、Noise 与双向 READY，不能把权限校验推迟到 READY 之后；任一环失败即丢候选。
- `add_bootstrap`/`admit_member_ticket` 只保留可信本地身份材料的原语义，不由 DHT 输入触发成员准入。

## 2 后台任务与 `Node::poll` 的交接

- 没有 `DiscoveryHint`、`ConnectivitySnapshot`、`ConnectivityCommand` 这些实体。实现是私有 `Snapshot`（`sequence`、`generation`、`hints`、`error`）放在 `Arc<Mutex<Option<Snapshot>>>` 的 latest-value 单槽，不排队，队满也不会丢最终状态。
- 控制面是固定的 `sync_channel(CONTROL_QUEUE = 8)`，只有 `Stop` 与 `Rotate(overlap)`；`try_send` 满即返回 `DISCOVERY_QUEUE_FULL`，不阻塞 `Node::poll`。
- 每次发布携带 `sequence`/`generation`；查询启动代次与当前代次不同的批次直接作废（`batch_valid`），迟到结果不会被改写成新代次。
- 关闭顺序：先撤发布与公告资格，再停后台 worker；不清理健康 Session。映射关闭返回不借用 Node 的拥有式 Future，SDK 回收期间同 Node 仍可 poll/收发；成功标志只属于本 slot，取消保留原 Client 与 `JoinHandle`。
- 发现关闭的 5s（`DiscoveryCleanup::WAIT_BUDGET`）是调用者等待上界，不是强杀承诺：超时报 `DISCOVERY_CLOSE_TIMEOUT`，真实未退出的 owner 留在槽里可重试，SDK 的阻塞 drop 留在 blocking 线程。

容量与预算按实现常量：

| 常量 | 值 |
| --- | --- |
| 单批地址 `MAX_RESULTS` | 64 |
| 每 poll 提示 / 种子 `MAX_POLL_HINTS`、`MAX_POLL_SEEDS` | 4 / 4 |
| 未认证候选容器 `MAX_CONTAINER` | 64 |
| 地址前缀上限 `MAX_PREFIXES` | 16 |
| 提示本地有效期 `HINT_TTL_MS` | 30_000 |
| 查询周期 `LOOKUP_PERIOD_MS` | 60_000 |
| 控制队列 `CONTROL_QUEUE` | 8 |
| 拨号预算 `RATE_BURST`、`PEER_COOLDOWN` | 8/1000ms、2000ms |

`Directory` 仍为 128 peer × 4 hint。库内部另有定值限额：strict actor 工作队列 8、控制队列 4、活动目标 4、每目标等待者 4、结果通道 64；portmapper 工作队列与等待者各 8、释放 3s、总关闭 5s。

## 3 策略动作 `SetConnectivityPolicy`

| 项 | 契约 |
| --- | --- |
| 编码 | action tag **11**（现有 1–10 不变），body 34B = `node`(32) + `mapping_allow`(严格 0/1) + `dht_allow`(0=off, 1=lookup, 2=announce)；未知 tag 继续拒绝 |
| 授权 | `MANAGE_PEERING`；沿用现有 Network scope 或精确 Resource(`node_resource(node)`) 校验；不加新 permission 位，不带 secret |
| 表 | `connectivity_policies` ≤ `MAX_MEMBERS = 256`，每 Node 一条；managed 默认 deny |
| 生效 | 成员当前有效 ∩ 策略 ∩ 本地 opt-in（取交）；非 managed 网络只用本地 opt-in 与编译特性，没有额外的实验许可层 |
| 边界 | announce 许可 ≠ relay/admin；不改 Control envelope，不实现 relay 或转发动作 |

恢复面同步扩展：`prepare`/`accept`、rootseal 先持久后发布、checkpoint/压缩/反熵、容量不足 fail-closed、恢复时禁止把缺失策略当 allow。既有 snapshot 是通用 action facts，不另加平行配置文件；新动作不改 snapshot 封套魔数，不提供无法理解该动作的兼容旁路。

## 4 `DiscoverySecret` 文件与轮换

| 项 | 契约 |
| --- | --- |
| 布局 | 100B：`MDS1`(4) + 原始 `NetworkId`(32) + `currentSecret`(32) + SHA256(32)；校验域 `mesh-discovery-secret-v1\0` + 前 68B |
| 派生 | `DiscoveryKey20 = HMAC-SHA256(secret, "mesh-mainline-discovery-v1\0" \|\| 原始 NetworkId)` 前 20B；禁止用 `SHA256(name)` 当查询键 |
| 内存 | `Zeroizing` 持有、无 `Debug`；不进事件、日志、metrics、管理面状态或证据 JSON |
| 文件 | 0600、当前 euid、regular file、`O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK` 后 `fstat` 拒特殊文件、可信父目录、稳定独占锁、精确长度；create/load 显式，损坏不生成替代 |
| 轮换 | 先原子持久新 `current` 并 `fsync` 文件与父目录，失败不发布；旧 key 仅进程内 `Zeroizing`，单调重叠 ≤ `DISCOVERY_OVERLAP_MS_MAX = 600_000`，重启不恢复 |
| 过渡 | 两 key 可同时 lookup/announce，但共用总预算；不新增持久旧 key、不清空成员、不触发业务重握手 |

## 5 诊断

复用 `src/telemetry.rs` 的闭合枚举；协议或租期不可知时输出“未知”，不伪造估计值。默认 off，启用条件是 `compile feature ∩ 本地 opt-in ∩ 管理面已提交视图健康（仅 managed）` 的交集；没有第四项"实验许可"。标签取值与脱敏要求见[端口映射](connectivity-portmapping.md) §5；不新增 Peer/Path 总线。

## 6 稳定 ASCII 名

`MappingObservation`、`Reachability`、`MappingProtocol`、`GatewayBinding`、`SetConnectivityPolicy`、`ConnectivityPolicyView`、`DhtMode`、`DiscoverySecret`、`DiscoveryKey20`、`Snapshot`（私有）、`Admission`、`DiscoveryCleanup`、`UNKNOWN_LEASE_TTL_MS`、`HINT_TTL_MS`、`LOOKUP_PERIOD_MS`、`MAX_POLL_HINTS`、`MAX_POLL_SEEDS`、`MAX_CONTAINER`、`MAX_PREFIXES`、`CONTROL_QUEUE`、`DISCOVERY_OVERLAP_MS_MAX`。

`mapping_allow` 直接使用 `bool`，不另设包装类型；错误码沿用既有字面前缀 `MANAGEMENT_*`、`PORT_MAPPING_*`、`DISCOVERY_*`。`MappingObservation` 的字段以 §1 为准；`DiscoveryHint`、`HintSource`、`ConnectivitySnapshot`、`ConnectivityCommand`、`MAPPING_OBSERVATIONS_MAX`、`DISCOVERY_HINTS_MAX` 没有对应实现，不再保留。

## 7 首次发现地址的认证入口

```text
Node::begin_discovered_neighbor(peer: NodeId, address: SocketAddr, wall: u64, now: u64) -> Result<PathId>
```

仅 Linux、`connectivity` 编译特性、且目标端点通过当前 `TransportPolicy` 检查时提供（默认 `DirectPolicy` 只做单播形状检查，`--policy FILE` 时由那份声明收窄）。只有已信任身份可创建零 deadline 的临时尝试；该尝试先在 neighbor 表插入一个 `dynamic` 占位条目承载本次握手（未认证，受 `limits.neighbors` 与 `REBIND_MAX_ENDPOINTS` 上限约束，失败即回滚）。占位不是授权事实：不写 `configured`，不提前发布 route、validated tuple、Hop key、Session、ACL 或管理权限；成功仍由既有 READY 安装路径完成。

## 8 不改动的协议面

DATA（12B）、Control envelope、Noise、Counter、Label、HopAuth、22 字节 hint 编码与偏移、`Directory` 的成员校验都不因连通性扩展改变；不恢复外层 TLS。

## 9 实现落点

| 契约 | 文件 |
| --- | --- |
| 观测槽、期限、诊断 DTO | `src/connectivity/mapping.rs` |
| 发现后台、`Snapshot`/`Admission`、`DiscoveryCleanup` | `src/connectivity/discovery.rs` |
| `DiscoverySecret` 文件与轮换 | `src/connectivity/secret.rs` |
| 管理面动作与恢复面 | `crates/bee-core/src/management.rs`、`management/codec.rs`、`management/state.rs`、`management/state/checkpoint.rs` |
| 宿主策略消费与公告接线 | `src/management.rs`、`src/autonomy.rs` |
| 固定标签枚举 | `src/telemetry.rs` |
