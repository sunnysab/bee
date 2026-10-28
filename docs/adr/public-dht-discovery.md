# ADR：公共 DHT 发现（Public DHT Discovery）

Status: D0 CONTRACTS FROZEN（scoped，仅契约与本阶段；`FREEZE_D0_CONTRACTS_SCOPED`，D1–D6 未整体通过）

本 ADR 记录已批准原则与依赖阻塞。基线由主代理执行，见[实施说明](../connectivity-extension-implementation.md)；固定 `mainline` 补丁、可选 `connectivity-dht` 后端与发现 worker 已限定验收，公告侧尚未接线。

## Problem

基线（`2fb5297`）时仓内没有公共发现能力：无 DHT 依赖、无 `DiscoverySecret`、无 `NetworkName`（`Cargo.toml`、`crates/mesh-core/Cargo.toml`、`apps/mesh-lab/Cargo.toml`）。现有发现只有三条：邀请/受保护配置的受信主机准入（`apps/mesh-lab/src/enrollment.rs` 的 `add_bootstrap` → `admit_member_ticket` + `add_peer`；`apps/mesh-lab/src/autonomy.rs` 的 `seed_bootstrap`）、gossip hint（`Directory`）、STUN 观测。

关键约束：

- 现有 `Directory` 按已授权 `NodeId` 索引，非成员写入返回 `NOT_AUTHORIZED`（`crates/mesh-core/src/discovery.rs`：`Directory::update`）。DHT 只给出 `IP:port`，不给身份绑定。
- `configured` 保存可信本地配置的对端地址，不能因为 DHT 返回某地址就给它同等语义；候选仍须通过既有 Cookie、身份认证及 READY。
- `add_peer` 只收 1–2 个地址；每 peer 临时可寻址目的地上限 8（`REBIND_MAX_ENDPOINTS`）；`endpoint()` 只返回 `deadline > now`，deadline 只由真实验证/rebind 确认设置。
- 22 字节 hint 编码与偏移已冻结（`EndpointHint::encode`，`MAX_HINTS = 4`、TTL ≤ 30s）。

## 依赖审计结论（硬阻塞与审计风险）

候选 `mainline` 8.0.1（MIT，`rust-version = "1.85"`）源码审计：

- `src/rpc/config.rs`：`server_mode` 默认 `false`，文档明确这是 **Adaptive** 模式，不是 strict client。
- `src/rpc.rs`：`periodic_node_maintenance` 在刷新到期时调用 `try_switching_to_server_mode`，节点未被判定 firewalled 时自动进入 server 模式应答第三方请求。
- `src/dht.rs`：`DhtBuilder` 公开方法（`server_mode`/`server_settings`/`bootstrap`/`extra_bootstrap`/`no_bootstrap`/`port`/`public_ip`/`request_timeout`/`bind_address`/`build`）**没有**禁止自动升级的选项；`Dht::client()` 文档直接说明会自行切换。
- 资源面（审计风险，非阻塞结论）：`Dht::new` 使用 `flume::unbounded()` 建立 actor 通道，`get_peers` 的响应通道同样无界。存在无界通道**不等于**已证明资源无界；有效上限、在途查询与取消语义仍待审计。可行方向是**由适配层限制在途查询数量与响应消费速率**来论证有界，不强制上游把每个通道都改成 bounded。
- 澄清：该库提供**同步 `Dht` actor 接口**（部分方法标 deprecated 并指向 `as_async()`），所以不能断言"库只能异步"；问题在自动升级，不在 async 与否。
- 索引校验：官方 sparse index 校验通过（两档案 checksum 与 index 一致、均非 yanked、index 最新版本恰为 8.0.1）；`crates.io` REST metadata 返回 403，失败保留，不影响 sparse 校验。

结论：原始 8.0.1 不能保证只做客户端，查询和公告都会受影响。用户已批准最小补丁，固定来源的 `vendor/mainline` 新增 `client_only()`，8 个新增测试、隔离网络内全部 92 个库测试及独立复核均通过，见[补丁证据](../evidence/connectivity/client-only/result.json)。查询累积/取消/退出另有 [actor 证据](../evidence/connectivity/actor-lifecycle/result.json) 限定验收；但这不等于 Mesh 集成和公告已验收：当前实现故意不提供自动公告。路线见[实施说明 §6](../connectivity-extension-implementation.md#6-已批准的依赖补丁路线)。

## Decision（原则，已批准）

1. **DHT 只提供不可信地址提示。** 提示不带 `NodeId`，不得创建候选表之外的授权事实，不写 `configured`，不改变任何已验证路径；感知不到提示也不影响既有 Session。
2. **身份只走既有认证。** 提示地址与预先信任的种子身份进行有界组合尝试；对应关系必须通过 Cookie、身份+Noise、READY 及成员/ACL 校验，不能由 DHT 声称。不能先使用需要认证上下文的 rebind probe；已落地的组合拨号入口是 `Node::begin_discovered_neighbor(peer, address, wall, now)`（未知身份拒绝，新地址零 deadline）。
3. **不复用受信主机准入。** 既有 `add_bootstrap`/`admit_member_ticket`/`add_peer`/`seed_bootstrap` 对**可信本地输入**（操作员钉住的邀请或受保护配置）保持原语义，不因本扩展被重新定义为漏洞；DHT 输入不接入这些入口，也不占用 `Directory` 的签名 `sequence` 空间。
4. **可信种子身份来自邀请/受保护配置。** 宿主配置最多 `MAX_POLL_SEEDS = 4` 个当前可信种子身份，每个地址不携带身份；地址候选与种子尝试共用同一组合上限（沿用 `RATE_BURST = 8/1000ms`、`PEER_COOLDOWN = 2000ms`、每 hint 3 次尝试的既有预算，不新开第二条拨号预算）。受保护可信 seed 的配置读取入口仍待 D3/D4。
5. **公告条件严格。** 只在同时满足：已通过验证的映射外网 tuple（可达验证）、DHT 出站 socket 的出口 IPv4 与映射外网 IPv4 一致、`Some(external_mesh_port)` 而非 `implied_port`、用户/策略允许公告、该节点被标记 `discoverable`（≠ relay/admin）；任一不满足即不公告并记录原因，不写"公告成功"。策略面只有 `dht_allow = Announce` 构成公告许可，`Lookup` 与 `Off` 都不足；不把"不等于 `Off`"当成可公告。
6. **不充当公共 DHT 路由服务器。** 普通节点可只查询，但必须同时禁止自动成为服务端；后续适配必须显式使用已审核的 `client_only()`，不能误用原始 Adaptive 默认。资源审计、集成及实验许可未完成前不启用公共查询或公告。
7. **门闩。** 默认关闭；`compile feature ∩ 本地 opt-in ∩ M8 allow ∩ 实验授权` 相交才启用。禁止对公共 DHT 的真实查询/公告，除非另行授权；**私有 DHT testnet 与隔离网关必须可以在显式 fixture 授权下测试**（`LoopbackLab`/`IsolatedLab` 不等于"永远 disabled"）。`PUBLIC_DEPLOYMENT_ALLOWED = false` 不改。
8. **秘密面。** `DiscoverySecret` 独立受保护文件（参照 [ADR-0013](0013-private-identity-files.md) 的 `create_new`/0600/`O_NOFOLLOW`/`O_CLOEXEC`/UID 与长度检查/锁/checksum 范式，但**不新建身份**），用 `Zeroizing` 持有；不进普通事件、`Debug`、日志、metrics、证据 JSON。派生的 `DiscoveryKey20` 可以由必要的 DHT 后端持有，但必须脱敏：不得出现在 `Debug`/日志/metrics/证据里。
9. **派生规则（已批准）。** `DiscoveryKey20 = HMAC-SHA256(key = DiscoverySecret[32B], data = "mesh-mainline-discovery-v1\0" || NetworkId[32B])` 的前 20 字节；`NetworkId` 用现有原始 32 字节（`crates/mesh-core/src/identity.rs`：`network_id`，域 `mesh-network-v1\0`），不转十六进制/不哈希名字。禁止 `SHA256(name)` 作为查询键。
10. **有限双 key 过渡。** 当前 key + 至多 1 个旧 key；过渡窗口内允许查询并公告两个 key，但共用总频率、并发和重试预算，不能双倍扩容。窗口已固定为 ≤`DISCOVERY_OVERLAP_MS_MAX = 600_000` 的本机单调区间，重启不恢复旧 key；已落地的查询每轮只在当前/旧 key 间轮流，不新开第二条查询。不通过 DHT 分发新密钥。
11. **不改协议。** 不动 DATA/Control envelope/Noise/Counter/Label/HopAuth、22 字节 hint 编码与 `Directory` 的成员校验；不恢复外层 TLS（[M6 纯 TCP 承载](m6-raw-tcp.md)）。
12. **后台隔离与预算。** 后台是 `runtime.spawn_blocking` 的单个 blocking worker，跑在调用方传入的 `tokio::runtime::Handle` 上；控制面为固定 `sync_channel(CONTROL_QUEUE = 8)` 的 `Stop`/`Rotate`，结果为私有 latest-value `Snapshot`，`Node::poll` 只用一个有界切片取用；`Secret`/`Identity`/`&mut Node` 不进 worker；worker 故障不阻塞 `poll`；统计复用 `apps/mesh-lab/src/telemetry.rs` 固定标签枚举（[M8 观测 ADR](m8-observability.md)）。

提示期限与关闭的已落地语义（不新增框架）：

- 一个批次的本地有效期是 `HINT_TTL_MS = 30_000`，从本机首次观察该 `sequence` 起算；查询周期是 `LOOKUP_PERIOD_MS = 60_000`。TTL 短于周期是故意的保守过期策略：宁可在每个周期末尾有一段时间看不到提示，也不用延长 TTL 假装新鲜。它不是待修的 P1，也不因此新增调度机器。
- 关闭的 5s（`DiscoveryCleanup::WAIT_BUDGET`）是**调用者等待上界**，不是强杀承诺：预算过期报 `DISCOVERY_CLOSE_TIMEOUT` 并保留真实未退出的 owner（`JoinHandle` 留在槽里，可重试），SDK 的阻塞 drop 始终在 blocking 线程，不宣称线程被强杀。

建议数值（**待冻结**）：公告频率、未启用路径的双 key 公告顺序、每 Network 配额；已落地常量见上文与[跨模块契约 C1/C2](connectivity-contracts.md)。

## Alternatives considered

- 把 DHT 命中直接写进 `Directory`：需要伪造 `NodeId`，破坏"hint 属于当前成员"的不变式，拒绝。
- 让 DHT 走 `add_bootstrap`：给远端可控地址"操作员钉住的可信种子"语义，提权，拒绝。
- 扩 22 字节 hint 编码加来源字段：破坏冻结 ABI，拒绝。
- 依赖库的 Adaptive 行为并在文档里注明"可能成为 DHT 服务端"：等于引入未经评审的公网服务面，拒绝。
- 自研 BEP5：维护面与协议正确性成本高，且计划明确要求复用库，拒绝。

## Acceptance criteria（恢复实施后生效）

- DHT-01：固定 secret/`NetworkId` 的 20B 向量一致；错密钥/错网络不同。
- DHT-02/DHT-03：私有 testnet 同 key 两节点可查到提示；断言 `Some(external_mesh_port)`，绝不误用 DHT socket 端口。
- DHT-04：双出口 fixture 下出口 IPv4 不明或与映射外网 IPv4 不一致时，`announce_peer` 调用及公告报文为 0；另行启用的合法 lookup 不因此被误判失败。
- DHT-05/DHT-06/DHT-07：错 key/旧 key/过期值不产生授权；投毒候选被过滤、限速或认证失败；DHT 失联时既有 Bootstrap/PEX/Relay 不回归。
- 未认证地址候选打满时拒绝增长且不驱逐活项；伪造候选不能让拨号超出既有预算。
- `Debug`/日志/证据快照不出现真实 secret 或 key；固定公开测试向量不含真实凭据，可单独归档；metrics 标签与白名单一致。
- 关闭开关后推进若干 tick：查询/公告计数不增、无新 RPC。

现状：[DHT-01](../evidence/connectivity/secret/result.json)、私有 testnet 查询、双 key 轮换与“持有 key 不等于授权”已限定通过，见[剩余 Gate](../evidence/connectivity/remaining-gates/result.json)；DHT-04（双出口公告 0 次）与公告接线未实现，属 D3/D5 剩余项。

## Risks

- 公共 DHT 对 IP 与查询行为不保密；稳定 key 可被第三方观察，不能宣称匿名。
- 投毒与放大：所有接入仍依赖既有 Cookie/准入/ACL，但候选过滤失败会变成对内的端口探测面，必须限速与拒绝内网地址。
- 困难 NAT 双方无 rendezvous 时 DHT 无法保证连通，必须显式报错而非无限重试。
- 上游默认 Adaptive 可升级为服务端；本地补丁已解决显式 client-only 模式，后续接入必须测试未漏设该标志，不能把初始状态检查当长期保证。
- 无界通道的积压上限尚未证明：库内查询累积/取消/退出已由[actor 证据](../evidence/connectivity/actor-lifecycle/result.json)限定验收，完整峰值容量仍需矩阵支撑。
- 版本/API 漂移：8.0.1 已固定到 `vendor/` 与 lockfile；供应链漏洞扫描仍未做。

## 未冻结 / 开放项

已对接：可信种子 `MAX_POLL_SEEDS = 4`、提示容器 `MAX_CONTAINER = 64` 与前缀 `MAX_PREFIXES = 16`、`DiscoverySecret` 文件格式与固定向量、双 key 窗口（≤600000ms）、managed 拒绝点与 tag11 编码。仍开放：公告资格标记的存储位置与宿主接线、受保护可信 seed 的配置入口、DHT-04 双 WAN 负对照、宿主双 key 共同预算与固定 10 轮矩阵（D3–D5）。
