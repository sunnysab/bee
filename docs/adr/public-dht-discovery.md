# ADR：公共 DHT 发现（Public DHT Discovery）

> **当前源码说明（95959b14，静态核验）：**已有受 HostPermit 角色及逐包边界约束的 [Native DHT 适配](../../apps/mesh-lab/src/native/dht.rs)和 [Node 启动分支](../../apps/mesh-lab/src/connectivity/discovery.rs)；`NetworkProfile` 仍限 lab，正式成员 CLI 尚未接入 Mapping/DHT。当前 Native 映射→公告→DHT→受保护种子→认证 DATA 全链及负向矩阵仍未收口，[原总 Gate](../evidence/connectivity/final-gate.json)保持 PARTIAL / NOT_COMPLETE。两个公网许可标志仍为 false；本次无新增许可或 Native 执行。下方 `4d57`、`ba21` 及旧“当前”表述对应各自历史阶段，不覆盖本条，也不代表生产可用或完整验收。

> **后续实施更新：**用户已批准的 PM-03 最小诊断接口已在 `dec62b8e` 实现并完成相关验证，见[本阶段证据](../evidence/connectivity/pm03-diagnostics/001/README.md)。下方 `d0c9ec17`、1126/0/29 和 970/0/13 仍是上次完整回归基线，不是最新实施源码的全量结果；本阶段不再等待 SDK 接口决定，原完整目标仍为 PARTIAL / NOT_COMPLETE。

> **当前状态：PARTIAL / NOT_COMPLETE，禁止公网部署。** `4d57c5cc`已真实补齐私有DHT多候选生产链、退避/TTL/冷却、同次查询零端口及RFC1918过滤，完整回归1157/0/33ignored与default972/0/13。当前公共入口仍lab-only；程序化 `NetworkProfile::select → start` 已在Root `ba21b989` 实现并合流，本地alias精确选择与受保护资料启动的Root四项实测及Clippy通过（[证据](../evidence/connectivity/local-profile/001/README.md)），新的完整workspace回归仍待最终合流后执行。见[最终门禁](../evidence/connectivity/final-gate.md)、[补证](../evidence/connectivity/private-dht-batch/001/README.md)及[原合同复核/待决定方案](../evidence/connectivity/private-dht-batch/002-contract-review/README.md)。现有Native/SDK权限不会因alias选择自动放宽；alias当前采用下文明确修订的本地选择器契约，旧显示-only陈述仅为历史。017/018/019及正文各阶段源码、状态与待办均为历史，不覆盖此处当前结论。
>
> **当前公告契约：**在 feature、实验 scope 等既有门闩内，公告资格是本地 `announce` opt-in ∩ 显式 `allow_unverified_announce` ∩ 当前成员资格 ∩（managed 时健康的 M8 已提交视图及 `Announce` 权限）∩ 实际 Mesh UDP socket 的映射 ∩ DHT 出口 IPv4 与映射外网 IPv4 吻合 ∩ 映射新鲜期限 ∩ 当前 generation/permit epoch ∩ 有效且 revision 匹配的 live binding；公告使用 `Some(external_mesh_port)`。`reachable` 不参与公告许可，`Unknown` 也可能公告。`Verified` 只表示本地 socket 收到已认证的对端入站，LAN 直拨也满足；没有外网见证不能声称 external tuple 已验证或公网可达。远端地址仍是不可信提示，须经 Cookie、成员/ACL、Noise 和 READY，不能凭公告授身份或权限。本说明纠正文档语义，不表示新增验证代码。
>
> **当前启动与关闭契约：**启动返回成功只表示 worker 已启动，不表示 DNS、查询或加入成功；名称解析在既有单个 blocking worker 内后台执行一次，结果或错误通过异步诊断传递。系统 DNS 不可强制取消：超时保留原 cleanup owner，退出前不启动第二个 worker。cleanup future 的 `use<>` 不借用 Node；诊断锁忙时需要后续 Node 的 poll、enable 或 reap 驱动，单独等待 cleanup 不更新 Node 统计。
>
> **当前出站边界：**SDK 对每个新出站请求按 open generation 检查，涵盖 bootstrap、维护、GET 和 PUT；既有地址过滤及逐 PUT guard 仍独立生效。检查通过的请求可能在 stop 后物理发送，不能承诺撤回已获准请求或远端记录。真实公网产品重跑、真实双 WAN、完整投毒及 provider 过滤未证明；无 pcap，PEX 不存在，TLS 无实现。两个公网许可标志仍为 false。

Status: D0 CONTRACTS FROZEN（scoped，仅契约与本阶段；`FREEZE_D0_CONTRACTS_SCOPED`，D1–D6 未整体通过）；D3 宿主公告 delta 已限定验证与静态接受，Root 编辑时点为 `115b804`。

（更新：D0–D6 已按树内证据签署——D0 结案 `../evidence/connectivity/d0/closeout.json`，里程碑逐条 `../evidence/connectivity/final-gate.json` §9 与 `../evidence/connectivity/final-gate.md` §9；上文“D1–D6 未整体通过 / D0 CONTRACTS FROZEN (scoped)”作为历史保留不改写。`PUBLIC_DEPLOYMENT_ALLOWED=false` 与 `CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED=false` 不变。）

本 ADR 记录已批准原则与依赖阻塞。基线由主代理执行，见[实施说明](../connectivity-extension-implementation.md)；固定 `mainline` 补丁、可选 `connectivity-dht` 后端与发现 worker 已限定验收。宿主公告原结论 `ACCEPT_HOST_ANNOUNCE_SCOPED` 仅覆盖源 `39e3cc1` delta；Root 编辑时点 `115b804` 已含 D4 seed、SDK guard、D3 宿主、D2 publication及自动链路批准/Pending修复，其真实 Root 小门禁见原交付。当前 115＋782 诊断语义合流已完成 fresh QA 与限定独审，待本次交付提交及 Root fast-forward/真实 Root 门禁（以新交付回执为准），不代表完整 D4/D5 NAT 或最终 D6。SDK events/perf 尚未合入。历史隔离验证仍见[原合流证据](../evidence/connectivity/host-integration/001/README.md)，实现理由见[架构笔记](../../.agents/notes/implemented/architecture/2026-10-29-guarded-discovery-announcement.md)。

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

结论：原始 8.0.1 不能保证只做客户端，查询和公告都会受影响。用户已批准最小补丁，固定来源的 `vendor/mainline` 新增 `client_only()`，8 个新增测试、隔离网络内全部 92 个库测试及独立复核均通过，见[补丁证据](../evidence/connectivity/client-only/result.json)。查询累积/取消/退出另有 [actor 证据](../evidence/connectivity/actor-lifecycle/result.json) 限定验收；以上是早期依赖证据，不等于 Mesh 集成和公告整体验收。早期实现不提供自动公告；现有宿主受 guard 约束的公告 delta 及其边界见下文。路线见[实施说明 §6](../connectivity-extension-implementation.md#6-已批准的依赖补丁路线)。

## Decision（原则，已批准）

1. **DHT 只提供不可信地址提示。** 提示不带 `NodeId`，不得创建候选表之外的授权事实，不写 `configured`，不改变任何已验证路径；感知不到提示也不影响既有 Session。
2. **身份只走既有认证。** 提示地址与预先信任的种子身份进行有界组合尝试；对应关系必须通过 Cookie、身份+Noise、READY 及成员/ACL 校验，不能由 DHT 声称。不能先使用需要认证上下文的 rebind probe；已落地的组合拨号入口是 `Node::begin_discovered_neighbor(peer, address, wall, now)`（未知身份拒绝，新地址零 deadline；已信任身份会先插入一个 `dynamic` 占位 Neighbor 承载这次尝试：未认证、受邻居/endpoint 上限约束，不因此产生已验证 Neighbor、Session、Path、ACL 或管理权限）。
3. **不复用受信主机准入。** 既有 `add_bootstrap`/`admit_member_ticket`/`add_peer`/`seed_bootstrap` 对**可信本地输入**（操作员钉住的邀请或受保护配置）保持原语义，不因本扩展被重新定义为漏洞；DHT 输入不接入这些入口，也不占用 `Directory` 的签名 `sequence` 空间。
4. **可信种子身份来自邀请/受保护配置。** 宿主配置最多 `MAX_POLL_SEEDS = 4` 个当前可信种子身份，每个地址不携带身份；地址候选与种子尝试共用同一组合上限（沿用 `RATE_BURST = 8/1000ms`、`PEER_COOLDOWN = 2000ms`、每 hint 3 次尝试的既有预算，不新开第二条拨号预算）。受保护可信 seed 的宿主 API 已在 D4 提供（见下文，已限定验收），不等于 D3 自动公告已集成。
5. **公告条件严格。** 只在同时满足：已通过验证的映射外网 tuple（可达验证）、DHT 出站 socket 的出口 IPv4 与映射外网 IPv4 一致、`Some(external_mesh_port)` 而非 `implied_port`、用户/策略允许公告、该节点被标记 `discoverable`（≠ relay/admin）；任一不满足即不公告并记录原因，不写"公告成功"。策略面只有 `dht_allow = Announce` 构成公告许可，`Lookup` 与 `Off` 都不足；不把"不等于 `Off`"当成可公告。

   **历史原则已由顶部当前契约取代，不能当作现行外网验证保证。**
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
- D4 P2 补齐（007 命令复验通过，24ea 独审限定 ACCEPT）：一次后台 lookup 成功结束且后端去重、scope 过滤后为空，通过原 `Snapshot.error` → `Discovery::take` → `Node::record_drop` 发布固定 `DISCOVERY_LOOKUP_EMPTY`，可从公开 `Node::stats.drop_reasons` 观察。它只表示本次单 key 查询无候选，不是双 key 轮次、完整 DHT 遍历或 JOIN/握手终局失败；当前/旧 key 仍轮流共用每 60s 一次查询预算，不加查。另一个仍新鲜、同 generation 的非空结果不会被空结果覆盖，也不会重发旧批次来续 TTL。
- 配对的 3 次上限是**准入尝试**，不是 3 次完整握手。全部组合因次数/容器/前缀容量永久拒绝时报告独立 `DISCOVERY_ADMISSION_EXHAUSTED`；短暂限速与 cooldown 不冒充耗尽，`HOP_HANDSHAKE_BUSY` 不冒充认证失败。候选入口的其他真实拒绝沿原错误记录，后端错误/取消/关闭优先于空结果或预算诊断；旧 generation 不输出诊断。
- 诊断按 `(generation, sequence)` 最多记录一次，不逐 poll 增长；健康已认证 seed 不触发空结果或预算诊断，不被断开或重建会话。后续有效结果以原 latest-value 规则清除批次错误，累计 drop 统计不回滚、不伪装当前状态。`enable_discovery* → Ok` 仍只表示 worker 已注册，`begin_session → NO_CONTROL_ROUTE` 仍只表示该次业务请求无路由，二者均不替代本次查询诊断。

建议数值（**待冻结**）：公告频率、未启用路径的双 key 公告顺序、每 Network 配额；已落地常量见上文与[跨模块契约 C1/C2](connectivity-contracts.md)。

## D3 公告撤销与稳定期限（宿主限定验证与静态接受）

- 公告资格同时要求两个显式默认 `false` 的本地 opt-in、严格 M8 `Announce`，以及本 Node socket、当前成员/实验范围、已验证的实际 external mesh tuple、DHT socket 出口 WAN IPv4 一致和未过期的期限；必须使用 `Some(external_mesh_port)`，不能用 DHT socket 端口或 `implied_port`。lookup 与公告权限独立。
  **历史表述已由顶部当前契约取代，不能当作现行外网验证保证。**
- 撤销/替换先同步推进共享原子 permit epoch/fence，再尝试入队；队满失败关闭，queue 不是授权。SDK guard 在登记、token/预算等待和每个候选 PUT dispatch 前复查，默认 `None` 不附带宿主 guard，也不新增默认模式资源滞留。取消不依赖控制队列一定有空位，释放 PUT 及其依赖 GET，保留另有独立 waiter 的 GET。
- 一个映射事实的首次实时时限保存在 **Node 私有单槽**，使用 `Instant`，而非某一 worker 的 elapsed 毫秒。相同事实只能保留或缩短此绝对期限；revoke、stop、cleanup 与重新 enable 均不清空它。投影到新 worker 时只取剩余时间，并将保守缩短后的绝对期限写回单槽；未知 worker 原点拒绝公告，已捕获窗口仍自然流逝，过界立即拒绝；零逻辑时间不是“未知”，时间加法溢出失败关闭。
- 稳定身份包含 mapping slot generation、仅真实新 watch 观测才递增的私有 revision，以及 socket/local/external tuple；因此冻结逻辑时间下，同端口真实续约仍可获得新的有限窗口，重复 poll 不行。revision 溢出拒绝新观测，不回绕复用身份，公开 `MappingObservation` DTO 不变。
- 废弃仅在 `Discovery` 缓存、每次恢复重新计算 TTL、直接继承旧 worker elapsed 值和只靠异步 revoke 命令的方案：它们分别会在重建或队满时恢复过期权限。冷启动无时间样本和保守投影可能形成暂不公告的空窗，不为可用性延长旧事实。
- caller 5s cleanup 仅限制等待；超时保留真实未退出 owner/`JoinHandle` 并允许重试，不强杀 blocking drop，旧 owner 未释放时不启动第二个 worker。
- **线性化边界**是逐候选 `try_request` 前最后一次 guard 判定。此前同步撤销可阻止后续新派发；已提交的单次 packet 和远端已有 BEP5 记录无法收回。

回归 `a_frozen_mapping_deadline_survives_production_stop_cleanup_and_enable` 经生产 mapping watch/approve、stop→cleanup→enable，保持 `now=0` 和旧观测，使用单节点私有 SDK testnet 的透明 UDP 观察器检查后续 PUT 不增长，并以同端口新通知产生真实 PUT 作正对照。fixture 保留真实 Client owner，仅替换 watch 输入；观察器原样转发、不造协议回复。最新执行回执为该指定 case 1 passed / 0 failed，属于下述 announce 10 的子集。

已收到的限定验证（以下为源提交 `39e3cc1` 对应的历史证据，不是当前 D3/D4 合流结果）：

- SDK 独立 commit `6c1cffe`：全 `--lib` 139 passed / 0 failed，包含此前 guard 7、client 17，不叠加计数；doc tests 此前 4 passed，不声称本轮重跑。SDK fmt、clippy PASS。
- 宿主 DHT-only：announce 1、discovery 14、wait 1、secret 6 均 PASS；DHT+Mapping：announce 10、discovery 13、wait 1、secret 6、mapping 17 均 PASS。502/528 是各组合 listed tests 数，不代表全部执行，不把可能重叠的模块筛选结果合计。
- 两个宿主组合 check、build、all-target clippy、fmt 均 PASS。最新独审 `ACCEPT_HOST_ANNOUNCE_SCOPED` 在源码层关闭最后一个 stop→cleanup→enable 续期 P1，未发现新 P0/P1；执行回执中的“未 review”是并行时态，现已完成静审，静审本身不代签实验。
- 原 3 个 P1、后续剩余 P1、旧 feature cfg 失败及原 logs/证据原样保留，不将历史失败回写为成功，也不据此关闭旧 wire-count 缺口。编辑前 note tree/archived PASS、format FAIL；本次修正文档后的三项门禁交 executor 重验，未预称本笔记重验通过。

最新执行与静审回执分别为 `51e46f76-24cd-42f3-b567-4fd36e41a58f_worker_output.md`、`40c93aa5-bf24-4ea9-a3e5-f1ca974604de_file-reviewer_output.md`；证据归属为 `docs/evidence/connectivity/d3-host/` 与 `docs/evidence/connectivity/mainline-put-permit/`。这些历史结果仅支持原宿主限定验证/静态接受；宿主及原自动链路已在 Root `115b804`，当前诊断合流状态见下文，真实 gateway、双 WAN、完整 D3/D5 NAT 矩阵和最终 D6 仍待验证，公共部署仍关闭。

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

现状：[DHT-01](../evidence/connectivity/secret/result.json)、私有 testnet 查询、双 key 轮换与“持有 key 不等于授权”已限定通过，见[剩余 Gate](../evidence/connectivity/remaining-gates/result.json)。该证据保留历史阶段结论，不以本次结果覆盖旧失败；宿主公告 delta 已有上述限定验证和静态接受，但 DHT-04 的真实双 WAN 公告 0 次负对照及完整 D3/D5 验收仍待，不以单节点私有 testnet 替代。

## Risks

- 公共 DHT 对 IP 与查询行为不保密；稳定 key 可被第三方观察，不能宣称匿名。
- 投毒与放大：所有接入仍依赖既有 Cookie/准入/ACL，但候选过滤失败会变成对内的端口探测面，必须限速与拒绝内网地址。
- 困难 NAT 双方无 rendezvous 时 DHT 无法保证连通，必须显式报错而非无限重试。
- 上游默认 Adaptive 可升级为服务端；本地补丁已解决显式 client-only 模式，后续接入必须测试未漏设该标志，不能把初始状态检查当长期保证。
- 无界通道的积压上限尚未证明：库内查询累积/取消/退出已由[actor 证据](../evidence/connectivity/actor-lifecycle/result.json)限定验收，完整峰值容量仍需矩阵支撑。
- 版本/API 漂移：8.0.1 已固定到 `vendor/` 与 lockfile；供应链漏洞扫描仍未做。

## D4：受保护可信种子（实现，限定验收）

本地显式可选入口是 `connectivity::DiscoverySeeds::{create, load}` 和
`Node::enable_discovery_with_seeds(seeds, config, runtime, wall, now)`。
此前 `NetworkName` 仅用于显示、不参与文件定位的约束，是为防止名称充当网络身份、授权或秘密派生输入。现修订为：可信宿主可用本地 alias 精确选择操作员预置的完整保护记录；alias 仍不参与网络 ID 或密钥派生、授权、路径拼接，也不作为日志或指标标签。选择不从 DHT 接受记录，也不扫描目录。

Linux 的 `connectivity-dht` feature 提供 `connectivity::NetworkProfile::select(alias, profiles)` 与选中记录的 `start(runtime, wall, now)`：宿主显式提供 identity、ticket、固定 authorities、sequence、绑定地址、实验 scope、Limits、discovery 配置及 MST1 路径。集合至多 16 条，alias 最长 128 字节，仅接受 ASCII 字母、数字、点、下划线和连字符，大小写精确匹配；空、非法、重复或未知值拒绝。`start` 在 poll 外复用受保护身份与票据读取、票据验证、MST1 加载及现有成员绑定和 discovery 启动；`Config.seeds` 被 MST1 覆盖而不是合并。MDS1 仍由 worker 异步读取，坏或缺失记录可能在返回成功后报告 `DISCOVERY_SECRET_MISSING`；成功仅表示 Node 和 worker 已提交，不表示查询或 JOIN 完成。宿主须继续 poll、处理诊断并等待 stop/cleanup；journal 与逐票据持久化可能部分成功，不承诺跨票据事务。此 API 只走原 lab scope，不提供 Native 入口或失败回退，也不改变公网禁令。
这里提供宿主 Rust API，不新增 CLI、运行时或常驻读取任务，也不自动扫描配置目录。

### 格式与文件边界

独立 `MST1` v1 文件为：`MST1[4] || raw NetworkId[32] || host NodeId[32] || count[1] || count * MTK1[189] || checksum[32]`。
`count` 只能为 1–4，因此总长严格为 290、479、668 或 857 字节；没有可变票据长度。
checksum 是 `SHA256("mesh-discovery-seeds-v1\0" || checksum 前的全部字节)`，用于完整性检测，不替代 Authority 签名。
拒绝错误网络/宿主、重复 subject、自身、revoked、损坏、尾随及超限输入；票据结构复用既有 `Ticket::decode`。
不存 Mesh IP、管理权限、TUN/VIP、名字或新的身份；`MDS1` 的 100B 编码、MTK1、Control/DATA、22B hint 与 Noise ABI 均不改。

文件保护直接复用 `secret.rs` 的 `private`、`check_private_file`、`open_lock`、`Temp` 和目录 fsync：
0600、当前有效 UID、普通文件、`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`、安全父目录以及稳定 `.lock` sidecar。
创建在受保护临时 inode 写完并 fsync 后，以硬链接原子发布且不覆盖已有路径，再 fsync 目录；文件系统不支持时直接报错，不降级。
加载只读取已有文件，并持锁至集合被消费或丢弃；缺失或损坏不自动创建、修复或退回无保护模式。
这是一次性启动快照：启用后不轮询文件，修改文件不会动态替换已启用种子。

### 最小宿主用法

前提：宿主已通过原有 `Node::bind_member` 持有自己的合法 credential 和 pinned roots，
操作员已从可信邀请渠道选择 1–4 张既有编码票据，并准备好当前 UID 所有、不可被组/其他用户写入的私有父目录。
票据不要来自 DHT，也不要打印票据、secret 或派生 key。以下函数可由宿主配置入口直接调用：

```rust
use mesh_core::{NetworkId, NodeId, Result, membership::Ticket};
use crate::{Node, connectivity::{DiscoverySeeds, discovery::Config}};
use std::path::Path;

// Provision once, outside the polling loop. encoded comes from operator-selected invitations.
fn create_seed_file(
    path: &Path, network: NetworkId, host: NodeId, encoded: &[Vec<u8>],
) -> Result<()> {
    let tickets = encoded.iter().map(|bytes| Ticket::decode(bytes))
        .collect::<Result<Vec<_>>>()?;
    drop(DiscoverySeeds::create(path, network, host, &tickets)?);
    Ok(())
}

// Startup only: network is the raw id already used by this member's credential.
fn enable_from_seed_file(
    node: &mut Node, path: &Path, network: NetworkId, config: Config,
    runtime: &tokio::runtime::Handle, wall: u64, now: u64,
) -> Result<()> {
    let seeds = DiscoverySeeds::load(path, network, node.id())?;
    node.enable_discovery_with_seeds(seeds, config, runtime, wall, now)
}
```

`load` 是同步启动期文件 IO，必须在 `Node::poll` 外调用；需要避免阻塞异步调用者时，
调用者可用自己已有的 `Handle::spawn_blocking` 一次性加载集合，返回后再借用 Node 应用，不另建 runtime。
`config` 沿用宿主原有 `discovery::Config`（包括独立 `secret` 路径、显式私有 DHT routers 及公告选项），
入口只替换 `seeds`，不自动打开 `announce` 或 `allow_unverified_announce`；普通 lookup 构造明确将两者设为 `false`。
不传任何 Mesh endpoint，不调用 `add_bootstrap`，也不启动 Bootstrap。
默认关闭、实验 scope 及公共部署禁止策略保持原样；文件错误返回给宿主，不应因此关闭独立健康通信。

应用时在 cloned `Members` 上完整预检全部票据，并在任何准入前复用纯 `validate_discovery_start` 校验宿主/实验 scope、IPv4、secret 路径、配置与 M8 lookup 资格，再逐张走原 `Node::admit_member_ticket`，最后调用原 `enable_discovery`，只启动一次 worker。
实际 secret 加载仍在 worker，seed 文件加载仍在 poll 外；严格 M8 `Announce`、本地双开关、真实 mesh tuple/WAN/期限等动态公告门闩沿用 D3 tick/worker 路径，不因 seed 加载变为默认许可。
预检提取并复用原有验票步骤，重验 roots/签名、有效期、revision/conflict、成员容量和本地 deny；
自身须为当前成员，managed 网络还须经 `authorized_config` 的当前成员视图与原 discovery policy gate。
不把诊断 `management_state` 当授权，不直接写 `trust.add`，不预建 Peer/Path/Session。
任一预检失败不写成员、不启 DHT；若逐张持久化期间发生 IO/授权存储容量故障，之前已合法授权的成员可能保留，
但不会启动 DHT，也不会留下未授权种子。这里不是新的跨票据磁盘事务，不回滚/重建原授权库。

### 回归入口与明确缺口

`connectivity::join_tests::protected_seeds`（`connectivity/seed_tests.rs`）新增：严格格式/权限/锁/符号链接/FIFO拒绝、
批预检拒绝错误签名/roots/过期/deny/revision、应用时宿主绑定、managed 空提交视图不因本地票据获得成员授权、无远端信任起步的私有 Testnet → 真实 worker lookup →
Cookie/签名/Noise/READY → Session/Path → DATA、同 key 陌生 tuple/错 key 负对照，以及坏文件后 Bootstrap/Relay/Session 继续 DATA。
保留全部原 `secret_tests` 和既有 join/discovery 测试。该入口已在 `connectivity-dht` 下实跑：新增 6 项 6/6（其中 managed 授权拒绝单项 1/1 属子集，不重复累加），既有 join 2/2、secret 6/6、discovery 13/13 回归通过，默认/connectivity/DHT 的 check、`clippy -D warnings`、build 与 `fmt` 全过，见[修复后证据](../evidence/connectivity/d4-seeds/002/result.json)。
旧 5/1 记录与 42 项回归仍作为历史保留，不抹除那次失败。该证据只覆盖 loopback 与私有 Testnet 的认证→DATA 链路，不证明公共 DHT、真实 NAT/双 WAN 或跨票据事务。

私有 Testnet 测试由现有 `DhtBackend` 显式公告 B 的真实 UDP tuple；未声称覆盖 D3 自动 publisher、公共 DHT、真实 NAT 或双 WAN。
D4 上述 6/6 及既有回归只属于原 D4 证据；当前另补 `protected_seed_start_validation_precedes_admission`，检查空 secret 路径、零 router 端口及 TCP-only 宿主在 seed 准入/worker 启动前拒绝，本轮两个 feature 组合均为 seed 7/7（包含此新增用例）。
隔离树保留共享启动校验、D3 公告撤销与 Node-held `Instant`/新观测 revision；D3/D4 合流的限定双 feature 回归与四 feature 编译/Clippy 门禁已执行，精确范围见[本轮证据](../evidence/connectivity/host-integration/001/README.md)，不复用旧 source SHA 作为新合流通过凭据；原合流已进入 Root `115b804`，当前诊断合流另按新 SOURCE 验收。

## D2/D3/D4 自动链路回归（002 已验与限定独审）

隔离 integration 树新增 `connectivity::join_tests::automatic_join_tests::automatic_publisher_to_protected_seed_lookup_authenticates_udp_and_data`（同时启用 `connectivity-dht,connectivity-mapping`）。两端持有同一 root 的合法成员票据、同 NetworkId/Secret 的独立受保护 MDS1 副本；A 的 MST1 只保存 B 的可信身份，不含 B 的 Mesh IP/tuple、路由或 Session。

B 通过现有真实 `Client` owner 的测试 helper 替换 watch，消费一条新鲜观测并始终断言 `Reachability::Unknown`；生产 `Node::poll` 捕获批准，生产 worker 经 lookup/WAN 校验及 guarded SDK PUT 自动发布 B 的实际 UDP mesh port。测试只用只读 lookup 确认记录，不替 B 发公告、不注入批准；复用的 cycle hook 仅加速测试调度，不改变生产 60 秒周期、单操作预算或 request filter。A 随后经 `enable_discovery_with_seeds(announce=false)` 的首轮后台 lookup 自动进入 Cookie/成员验票/签名/Noise/READY，再走既有 Session/Path/DATA，检查完整 packet、peer、ingress 与 epoch；启用成功本身不算 JOIN。测试还检查 A 未公告，以及生产 stop→cleanup.wait、mapping disable 后健康会话继续 DATA。

本例沿用既有 **unmanaged LoopbackLab 实验门**，B 的两个本地 opt-in 显式开启；它没有伪造管理视图，也不声称验证了真实 managed M8 `Announce` 授权。严格 managed policy 的既有正负门闩测试仍需回归。这里的 watch 注入不是物理 NAT、网关租约、公共 DHT、双 WAN 或外部可达性证据，不替代各阶段验收。

首次 [001 执行](../evidence/connectivity/automatic-join-integration/001/first-cause.json) 为 **FAIL**：autoExact 0/1、15.37 秒，在“production worker never published its actual mesh socket”失败；四 feature 的 check/build/Clippy 12/12 通过但 fmt 失败，相关回归未继续。A 的 JOIN/DATA、显式 cleanup 与第二个 DATA 均未到达，不能以进程退出代签清理。原失败、日志及源码 SHA 保留，不回写为通过。

随后静态定位到 `Discovery::approve` 对同一事实反复以旧 worker sample 加剩余时间投影，并把每次缩短的结果写回 Node，导致密集生产 poll 累计扣窗、批准 deadline/permit epoch 抖动，足以撤掉在途 guard；已过的离散 frozen-stop 测试没有覆盖这种密集轮询。获批最小修复改用 Discovery/Worker 共享的 `started: Instant` 将缓存绝对窗转为该 worker 毫秒期限，毫秒量化保守缩短一次，同一事实后续稳定；未知 clock、逻辑/实时时限、跨 worker 首次窗口与所有门闩继续保留。这是待实跑确认的静态根因，不把它声称为 001 已证实的唯一原因。新增失败断言仅输出资格布尔、计数、静态错误码与测试专用只读 WAN 是否已观测（busy/error 不混作 false），不输出 credential/key/地址或完整 Snapshot。

同时修复 Pending 撤销顺序：保留已确认 lease owner 时，在借用可变 mapping state、suspend/撤 own publication **之前**同步撤 D3 permit，保留末尾观测变化检测。新增 `dense_production_polls_keep_one_mapping_permit_and_dispatch_a_real_put` 与 `pending_mapping_revokes_the_inflight_permit_before_suspension_starts`，分别以生产批准/真实 SDK PUT 正对照、suspend 入口原子 fence checkpoint 覆盖两个问题。002 已按新源码验收：dense/Pending/frozen 三个 exact 各 1/1、autoExact 1/1（生产 PUT→认证 DATA、显式 cleanup→第二 DATA 均到达）；相关测试 158 次 passed、141 unique、0 failed、2 ignored，新四 feature check/Clippy/build 12/12、fmt 及 Node26 note 三脚本通过。独审 `4a58b34d` 为 `ACCEPT_APPROVAL_WINDOW_AND_PENDING_SCOPED`，原 ca8 P2 已关闭、无 must-fix；完整原文与范围见[003 交付](../evidence/connectivity/automatic-join-integration/003-delivery/README.md)。001 原 FAIL 与采证器旧误计数失败原样保留；旧 sample 机制不据此认定为 001 唯一运行首因。

### D4 P2 补齐：007 复验与独审限定通过

扩展原坏文件/Relay fixture：为从未启动 Node 的独立 `offlineSeed` 签发合法票据，写入真实受保护 MST1 文件，在私有 Testnet 不公告；启用返回后只等首个已完成 lookup，断言公开 `drop_reasons["DISCOVERY_LOOKUP_EMPTY"] == 1`、重复 poll 不重复记录、前后 `begin_session(offlineSeed)` 均为 `NO_CONTROL_ROUTE`，并保持既有 Bootstrap、真实三节点 Relay DATA、Session epoch 及 Counter 连续。没有把健康 Relay 目标当作无路由目标。

`discovery.rs` 内的小回归另覆盖空的交替结果不覆盖新鲜批次、取消错误优先、有效新结果清理错误且不复活 stale hint、旧 generation 不输出、真实候选跨 peer 拒绝只记录一次、3 次准入耗尽时原握手仍 pending、新地址认证恢复和健康 seed 抑制诊断。[005 命令复验证据](../evidence/connectivity/d4-seeds/005-diagnostics/result.json)绑定格式化后重新编译的源码：新增3项与改造的 Relay fixture 逐项通过；protected_seeds 6/6、wait_tests 4/4、原 discovery 13/13、join 2/2、secret 6/6、rotation 相关2项 exact 均通过，共32个不同目标测试（单项与模块子集不重复累计）。三档 check/Clippy all-targets `-D warnings`、workspace/DHT build 与 fmt 通过；note 校验见005原始日志。裸 rotation filter 误执行的额外 admission/fragment 各1项及1个 ignored 如实单列，不混入目标统计。原 bd74 的 BLOCK 作为历史保留，后续 TTL/原子修订由007复验及24ea独审限定接受（见下文）；旧日志/manifest 保持原字节，不撤销原 MST scoped ACCEPT，不代表 D3/D5 或公共 DHT 已验收。

### D4 P2 后续：首次观察 TTL 同源协调（006 串行复验、007 当前修订复验通过）

cda 静审指出：先前 worker 用 lookup 开始时刻判断新鲜，Admission 却从 Node 首次观察起算，延迟取用时会提前覆盖仍有效的批次。本次删除 `Worker.hinted_at`，仅在内部 `Snapshot.observed` 保存原 `Admission.received_at` 的首次 Node 逻辑时间及单向过期位；同 generation/sequence 的起点只写一次，后续 take 只允许过期位 false→true。worker 只读该保留状态，不比较 Node now、worker elapsed 或墙钟，不假设二者原点/速率一致；Node 暂停 polling 时，不由 worker 墙钟强行缩短 Node 定义的 TTL。旧 generation 不回写，过期批次不因反复读取复活，未观察批次仍遵循原 latest-value 覆盖语义，真实后端错误仍优先覆盖。

保留旧 Snapshot 时只推进 worker 轮次计数，不改旧 Snapshot.sequence/首次观察时间，以维持 current/previous 轮流；不增加查询、并发或60s周期预算。新增精确 50s 首次观察→下一次空查询→60s 仍保留→80s 到期且反复 take 不续期的小回归，并保留原 fresh/error/旧 generation、pending/healthy、受保护文件与真实 Relay DATA/Counter 断言。006 的串行复验通过，但其后17e独审仍发现下述并发缺口；当前修订的验证以007为准。005 的32目标 PASS及 collector 偏差仅为前一版真实记录，不套用为当前源码的新测，也不与006/007重复合计。

### D4 P2 后续：观察与空结果发布的原子边界（007 复验、24ea 独审限定通过）

17e 静审指出，worker 原先先加锁判断保留、解锁后再经 `publish_at` 加锁发布，Node 可在两次锁之间首次观察旧批次，随后仍被空结果覆盖。本次在同一 `results` guard 内完成保留判断、轮次推进及必要的 Snapshot 替换，持锁分支不调用会重入该锁的 `publish_at`。同时确认现 `Discovery::take` 从读取同 generation/sequence 到有界 Admission 选择、首次观察写入和单向过期均在同一 `try_lock` 临界区；不先 clone 解锁再补写 observation，锁忙就跳过且不虚构首次观察。运行时临界区只做有界本地操作，无 SDK、IO 或回调，Node 不等待锁。

新增确定性两种先后顺序回归：使用仅 `cfg(test)` 的 worker barrier 钩子，在保留判断后、替换前持锁暂停；Node 先观察时已返回的新鲜提示必须保留原批次至80s，worker 先持锁时 Node `try_lock` 不得产生观察或修改 Admission，发布后按最新空批次读取。同步不使用 sleep，所有断言安排在释放 barrier、join 后，避免失败断言把 worker 留在 barrier。原50→60→80、单向过期、错误优先、pending/healthy 与真实保护文件/Relay DATA/Counter断言不削弱。[007 当前修订复验](../evidence/connectivity/d4-seeds/007-atomic/result.json)：新交错 exact1、原50→60→80 exact1、wait6、discovery13、真实受保护文件 AUTH→DATA1、offlineSeed/Relay1、原 join2 全部通过，**23个不同测试／25次执行，0失败／0忽略**；两个 exact 均为 wait6 子集，不与005/006累计。DHT-only 与 DHT+Mapping 的 all-target check/Clippy `-D warnings`/build 六项、fmt、Node26全局 note 三脚本均通过。default/connectivity-only 仅承接006记录的结果及其005沿用项，并非本轮新测。[008交付归档](../evidence/connectivity/d4-seeds/008-delivery/README.md)保留 bd74/cda/17e 原 BLOCK 原文与24ea `ACCEPT_DISCOVERY_DIAGNOSTICS_SCOPED`：新限定接受关闭17e P2，不改写旧判定；独审不代签命令门禁。此次仅为本 tree 的诊断与TTL原子补丁，不宣称 Root/D3 合流、完整 D4/D5、自动公告或公网/NAT验收。

### 115 宿主公告与 782 诊断语义合流（fresh QA 与限定独审通过）

源码 writer 在 integration 解 `discovery.rs` / `discovery_tests.rs` 的 cherry 冲突，QA 仅机械格式化；交付 writer 不再修改业务代码或断言。115 的共享 `started: Instant` 稳定批准、Node 持有的跨 worker 首次绝对窗、私有观测 revision、早 Pending revoke、双 opt-in/M8/WAN/mesh port 与逐 PUT guard 保留；782 的 `Snapshot.observed`、Node 逻辑首次观察 TTL/单向过期，以及 take/Admission/首次观察和空结果保留判断/替换各自在同一 results guard 内的原子边界同时保留。Node 锁忙仍直接跳过，不增加 IO 或阻塞锁。

`Snapshot` 同时保存 lookup `error`、独立 `announce_error` 与 `observed`，新 literal 用默认元数据初始化；保留旧批次时不改其 sequence 或 TTL，公告结果仅在当前 generation 更新独立字段，不用已推进的 worker sequence 拒掉该更新。诊断仍按 generation/sequence 单次报告，lookup/backend 错误优先，保留永久 Admission 耗尽和健康 seed 抑制语义。已完成的 0 peer 查询只产生 `DISCOVERY_LOOKUP_EMPTY` 诊断，不阻止同周期生产公告；current/previous 的选择继续由 D3 独立 cycle 计数器驱动，共用原 60 秒/单操作预算，不从保留批次的 sequence 推断查询轮次。

扩原自动链路用例：B 首轮尚无人公告时必须记录一次公开 Empty drop，重复 poll 不重复计数，随后仍由生产 worker PUT、A 受保护 seed 自动认证及完整 DATA/清理后 DATA 证明链路。扩原 fresh/错误回归：空查询保留旧 seq/观察时间后独立公告错误仍可报告、不覆盖新鲜 hints；后端错误优先、旧 generation 不附公告结果。007 barrier、50→60→80、dense/Pending/frozen-stop 与原票据/Relay/Session/Counter 断言保留。

115＋782 当前语义合流已按新 SOURCE 完成 [001 fresh QA](../evidence/connectivity/diagnostic-host-integration/001/README.md)：16 条测试命令、82 次 passed、49 个宿主 unique、0 failed/ignored；autoExact 1/1（18.22s）达到 Empty drop 恰一次→生产 guarded PUT→受保护 seed 自动认证→首 DATA→显式 cleanup→第二 DATA。两 feature 的 wait 各6、dense/Pending/frozen-stop exact 各1、真实 offlineSeed/Relay 均通过；双 feature check/Clippy/build 6/6、default all-target check、fmt、Node26 note 三脚本通过。独审结论 `ACCEPT_DIAGNOSTIC_HOST_INTEGRATION_SCOPED`，无必须修复项；原文及交付范围见 [002 delivery](../evidence/connectivity/diagnostic-host-integration/002-delivery/README.md)。Root 编辑时点仍为 `115b804`；本次诊断提交/Root fast-forward 与真实小门禁另留交付回执，不冒充已完成。115 的002、782 的007及各自 ACCEPT 仍仅属原历史范围；secret6/rotation2 仅按相同源 hash carry-forward，不算本次新测。没有加入 SDK events/perf 或另一树故障矩阵 WIP，不证明真实 NAT、公网或完整 D4/D5；LOOKUP_EMPTY 不等同双 key 轮次或 JOIN 终局失败。

### D6 冷发现计量（开发验证通过，最终 HEAD 待测，不重置上述验收）

在既有 `automatic_publisher_to_protected_seed_lookup_authenticates_udp_and_data` 内追加只读采样，不另建 cold harness、不改原流程或断言。测试体入口的真实 `Instant` 包含本例 runtime 构建、保护文件/私有 Testnet/映射 fixture 与 B 自动发布准备，不含进程及 libtest 启动；`elapsed_ms_from_test_body_start` 在实际观察到 A enable、首个 hint 批次、双方 Neighbor READY、双方端到端 Noise READY 和首个完整 DATA 时分别取样。因此 Noise READY/首 DATA 字段也是测试体 setup→对应事件的连接总耗时，不使用 cleanup 结束时间替代连接事件。

`lookup_completion_observed_upper_bound_ms` 从 A 调用 `enable_discovery_with_seeds` 前取样，截止于测试在生产 poll 后首次读到已由 Node take 观察的非空、当前 generation/sequence、未过期 snapshot。它含原 poll/sleep 间隔、pump 批处理与测试状态/WAN 只读 getter 开销，是查询完成被观察的上界，不是 SDK 后端精确请求耗时，也不声称测到了首个请求的精确排程时刻。getter 仅在 cfg(test) 返回该批次计数，不更新 Node 时钟、首次观察起点或 TTL，锁忙为缺样而非零。

分母为同一实际批次的 `received_unique_hints`：生产 DhtBackend 已按地址去重，只采首个非空批次一次，不把重复 poll、重试或 READY 重复计入。`attempted_unique_hints_in_observed_batch` 是该批次地址与现有非零 Admission 尝试表的交集；该表本来累计，本冷 fixture 仅使用全新 A enable 后的首个非空批次，因此没有旧批次尝试混入，不将其泛化为任意后续批次的独立选择计数。两个转换分别为实际 0→认证 Neighbor READY、实际 0→端到端 Session READY 的次数除以该分母；另列首 DATA 确认的新 Session 次数，不以预准入、placeholder、邻居 Hop READY 冒充业务 Session，也不写死预期 1/1。零分母的比例为 JSON null/`NOT_APPLICABLE`；缺少真实 hint 采样直接报错，不伪造零值或 completed。

原全部认证/DATA、stop/cleanup、第二 DATA、release 与 runtime 归还走到底后，才输出一次独立 JSON 行：`schema_version=1`、`phase=cold_protected_seed_auto_join`、`status=completed`、毫秒单位、原点/边界说明、批次 ordinal/计数、两种转换和阶段时刻，不输出地址、私有 ID、key 或凭据。新增计量自检覆盖零分母及 received→attempted→READY→DATA 计数关系；原 panic/Err 不隐藏，失败不输出 completed。executor 应在最终集成 HEAD 的独立新进程 exact＋nocapture 运行，要求退出成功且恰一条可解析 completed JSON；缺记录或非零退出都是 Gate 失败，保留失败样本。

本冷计量已完成[开发 QA](../evidence/connectivity/cold-discovery-metrics/001/README.md)与限定独审 `ACCEPT_COLD_DISCOVERY_METRIC_SCOPED`，原文及交付边界见[002 delivery](../evidence/connectivity/cold-discovery-metrics/002-delivery/README.md)：5 条测试命令、10/10 个实际宿主用例（auto1、wait6、dense1、Pending1、frozen-stop1），原认证、两次 DATA 与显式清理链完整通过；恰一条 completed JSON 的实际单批候选、A 侧新增 Neighbor 与业务 Session 均为 1，两个比例为实际 1/1。combined check/Clippy/build、DHT-only cfgcheck 与 fmt 已通过；首次 Clippy101 及历史路径探查 FAIL 均保留，cfg(test) 返回类型等价 alias 的修正不改变行为。上述是未提交源码的开发验证，不将434或其他旧 PASS 冒充本次测量，最终集成 HEAD 仍须独立新进程重测。该私有 LoopbackLab 冷发现 phase 与 OFF/ON steady CPU/RSS/UDP fixture 不同，既不是两组对比值，也不能由单批候选推出性能改善或公网成功概率；最终 D6 未验收。

### SDK live binding 合流与冻结 Node 公告（限定通过，最终 Gate 待）

本轮仅 integration 接入真实 SDK BindingState receiver＋该 MappingSnapshot 的 expected revision，不改 SDK/IGD/mainline。内部 Clone BindingFence 经 Candidate/首次窗口/Approval 到原逐 PUT guard，不 clone Client owner；先读 state 再查 closed，拒 invalid/MAX/旧 revision/None，并保留原许可、旧 key、deadline、M8双opt-in、WAN/实际meshport与共享预算。Candidate.revision 仍是 host observation revision，same-fact 保留首次绝对窗/shared started；新事实即使 tuple/毫秒期限相同也更新 permit，重复 dense poll 不更新。mapping 事件 early-return 先 revoke 并撤 own publication，保留原 Pending/末尾比较/取消安全。

原生产 Mapping fixtures 均改为真实 kernel binding valid 后的 MappingSnapshot，包含同 sender 第二通知、autonomy所有共享 helper、old receiver释放断言；测试只读冷计量 TestDiscoveryStatus 形状/末字段及所有原链路断言保持。两条纯 guard 回归覆盖 valid/None/invalid/revision/MAX/closed，旧纯时钟/队满控制 fixture 可用明确 cfg(test) synthetic channel，但生产 Node.capture、frozen/dense/AutoJOIN 与真实 kernelcase 不使用synthetic许可。

新增私有单文件 `binding_announce_tests.rs` 的 kernel case 默认 ignored，仅 Linux+mapping+isolated-kernel-fixture；外层真 uid_map0→1000/1、euid0、netns owner/userns inode证明、仅UP lo与canonical三规则。只修改固定 priority32001→main，不破坏priority0 loopback DHT。原透明observer配合同一个持续驱动的SDK runtime，在Node不poll/逻辑钟冻结时观察真实失效、实际GET响应与独立只读DHT健康，无新PUT；删除自己规则仍不得复活旧reader/批准，原disable+await与真实新Client/host generation/fresh snapshot后恢复PUT，旧非owner receiver须关闭。命令timeout5s，异常/unwind尝试单规则清理与两个生产stop；进程强杀仍需外层owned namespace收尾。

用例阶段是 **生产 lookup in-flight、PUT注册前 host fence**，不是已登记guarded PUT/token等待；mainline per-dispatch/queued-token回归仍是另一层证据，不能将两者冒称为同一用例。MappingInfo是给定fixture事实、SDK kernel监听与DHTwire是真，不是stock真实路由器/NAT证明。

本次合流源码已在 integration 限定验证：254 文件 SOURCE 聚合 `df6c610f6a65f1a17501895f8768c454ea0d817794cf9e8ad05f08c4b6356e9d` 逐文件重算一致；46 条记录命令全 exit0（四 feature check/no-run、Clippy/build、fmt、Node26 三 note 脚本），104 次 passed／81 unique／0 failed，ignored 1 且执行 0；该 ignored 内核用例经单独授权实际 1/1（exit0、14.312s、namespace 净 delta 0）。静态独审 `ACCEPT_LIVE_BINDING_HOST_GUARD_SCOPED`、内核执行独审 `ACCEPT_LIVE_BINDING_KERNEL_EXECUTION_WITH_LIMITS`。原始 host 元数据仍 `DIFF_UNATTRIBUTED`（仅 stable topology 相等；新样本 IPv6 隐私地址 lifetime 变化与 RA/OS 刷新一致、来源未验证，见 003 交付 errata），不构成 raw_guard PASS。旧001–004/冷测/ACCEPT/rawmanifest原字节不改、不套新SHA；真实OS/FD矩阵、双WAN、完整D6 与公开部署仍开放。

## 未冻结 / 开放项

已对接：可信种子 `MAX_POLL_SEEDS = 4`、提示容器 `MAX_CONTAINER = 64` 与前缀 `MAX_PREFIXES = 16`、`DiscoverySecret` 文件格式与固定向量、双 key 窗口（≤600000ms）、managed 拒绝点与 tag11 编码，以及 D4 的 `MST1` 受保护可信 seed 宿主入口（原 6/6 限定验证）。D3 公告资格与宿主接线在源 `39e3cc1` 已完成双 feature 限定验证/静态接受；Root 编辑时点 `115b804` 已含 D4 seed、SDK guard、D3 与自动链路；当前诊断合流 fresh QA/限定独审通过，提交/Root 门禁见新交付回执。仍开放：真实 gateway、DHT-04 双 WAN 负对照、宿主双 key 共同预算与固定 10 轮完整矩阵（D3–D5）、最终 D6；`PUBLIC_DEPLOYMENT_ALLOWED = false` 保持不变。
