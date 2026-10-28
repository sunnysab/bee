# ADR：端口映射（Port Mapping）

Status: D0 CONTRACTS FROZEN（scoped，仅契约与本阶段；`FREEZE_D0_CONTRACTS_SCOPED`，D1–D6 未整体通过）

本 ADR 记录已批准原则与待验证的适配问题，不把局部依赖验收当成完整 D0。基线见[实施说明](../connectivity-extension-implementation.md)；IGD 控制 I/O、单槽映射观测与 Node 自动映射已限定验收，剩余是宿主接线与多 WAN/网络变化矩阵。

运行时更新：下文“不引入业务 Tokio、映射 worker 自建 runtime”的旧约束由 [Tokio 运行时 ADR](tokio-runtime.md) 取代，并已按此落地：`enable_port_mapping` 只接收调用方的 `tokio::runtime::Handle`，不新建运行时，也不再引入第二个运行时库。

## Problem

基线（`2fb5297`）时现有 Node 没有任何公网端口映射能力：workspace 依赖树中无 `portmapper`、无 NAT-PMP/PCP/UPnP 实现（`Cargo.toml`、`crates/mesh-core/Cargo.toml`、`apps/mesh-lab/Cargo.toml`）。STUN 已确立"只观测、绝不作为目的地址"的范式（`apps/mesh-lab/src/stun.rs`），但网关侧没有对应能力：

- 现有 STUN 已有独立的本机外部地址观测表，但没有网关映射的来源、所有权及生命周期信息；不能用需要 peer 上下文的 `transport::Candidate` 代替本机映射记录。
- `configured` 保存可信本地配置的对端地址；不能把网关返回的本机映射或公共 DHT 提示写进去。
- `poll` 是同步驱动，不使用 Tokio 作为业务运行时；映射库的异步操作必须在后台执行，不能让 `poll` 等待网络。

## 依赖审计结论（适配缺口）

候选 `portmapper` 0.20.0（MIT OR Apache-2.0，`rust-version = "1.91"`）源码审计：

- `Config` 只有 `enable_upnp`/`enable_pcp`/`enable_nat_pmp`/`protocol`，不能注入接口、网关或本地地址；`ip_and_gateway()` 依赖 `HomeRouter::new()` 选择网关，所以当前只能表达"单默认网关"。
- 固定的 `portmapper` 0.20.0（含已批准补丁）`Client` 暴露 `probe()`、`procure_mapping()`、`update_local_port(NonZeroU16)`、`deactivate()`、可等待的 `shutdown()` 与 `watch_mapping_info()`；后者给出 `MappingInfo` 的 `local`/`external`/`protocol`/`lease: Option<Duration>`，仍没有释放确认和按请求的失败分类。
- `on_probe_result` 留有 TODO：网关变化后当前 mapping 仍被视为有效/活动（Tailscale 同样假设）。
- 上游锁文件选择的 `igd-next 0.17.1` Tokio HTTP 路径直接 `collect`，没有显式字节上限。0.18.0 已提供上限、超时和 URL 约束，但 portmapper 的版本约束及两处构造语法不直接兼容；已在独立临时 workspace 完成最小兼容编译实验，见[网关适配审计](../evidence/connectivity/gateway-adapter-audit/README.md)。未做真实网关实验或攻击性运行，不把静态发现冒充利用结论。
- 租期只有后端报告的 `Option<Duration>`，路由器不报告就是 `None`（UPnP 申请 2h 但不确认）；没有租期回调，所以未知时必须用本地保守窗口而不是无限相信。

这些是**适配缺口**，不等于每一项都必须改库：原方案允许单默认网关限制（其余明确拒绝）、外部观察与失效（STUN/独立探测）、关闭时尽力释放（不要求库承诺释放成功），固定 2h 租期本身也不否定失败有界。

待验证的是：**受控出口限制 + 生命周期封装（外部重新验证、本地失效、`deactivate` 与尽力释放、超时分类）能否补齐到可验收程度；补不了才阻塞。** 原 mainline 严格客户端缺口已有获准补丁通过限定验收，但不能据此省略 portmapper 的出口、生命周期和 IGD HTTP 审查。继续按[实施说明 §6](../connectivity-extension-implementation.md#6-已批准的依赖补丁路线)推进，不降级要求。

## 已落地子集：IGD 控制 I/O 的可信绑定

用户已批准最小 portmapper/IGD 安全补丁，不再等待相同授权。固定 `igd-next 0.18.0` 的可选 `GatewayBinding` 同时绑定本地 IPv4、接口和唯一网关；SSDP 错误来源在 HTTP 前丢弃，描述/SCPD/SOAP 共享同一源地址与设备，不能由额外允许列表或改写 URL 扩大目标。不支持的同步/IPv6 绑定路径在 I/O 前拒绝；默认 `None` 保留原行为。

[限定证据](../evidence/connectivity/igd-binding/result.json)：13 个新增回归和原 27 个库测试共 **40 passed**，最小 aio_tokio 特性下 10 个绑定用例通过；真实内核读回设备 pin、HTTP 对端源 IP、未知接口 SOAP 失败和伪造应答零 HTTP 命中均有断言。独立复核接受该子集，原始编译/Clippy 失败保留。选择显式 per-context 绑定而非路由预检查，是因为预检查不能约束随后实际 I/O；同步与 IPv6 不做静默回退。

这不是 NAT 映射或外部可达验证，也不是网关的加密认证。`portmapper` 现已使用该绑定：`Client::new_bound` 只映射 Node 的唯一实际 IPv4 socket，三协议的映射所有权、观测与关闭见 [portmapper 证据](../evidence/connectivity/portmapper-bound/result.json)、[Node 映射证据](../evidence/connectivity/node-mapping/result.json)。上游 `.orig` 清单保留原样供来源比较，以已补丁的规范化 `Cargo.toml` 为构建依据。

## Decision（原则，已批准）

1. **映射结果是本机观测。** 它不是 remote candidate、不是可达性证明、不是 membership、不是 relay 权限。没有真实 peer 上下文时写入独立的本机单槽 `Option<MappingObservation>`（`generation`、`socket`、`binding`、`local`、`external`、`protocol: Option<_>`、`lease: Option<Duration>`、`reachable: Reachability::Unknown`、`observed_ms`、`validation_deadline_ms`；字段与期限语义见[跨模块契约 C1](connectivity-contracts.md)）；`None` 就是当前没有可发布观测，不另设 `external_v4` 或 8 槽观测表。**不强行写入** `transport::Candidate`/rebind 的 `observed_external_addr`，也不改 `transport.rs` 类型与 22 字节 hint 编码。
2. **观测永不作拨号目标。** 不写 `configured`，不因映射成功改变任何 validated path；`endpoint()` 选择逻辑不动。这与 `stun.rs` 的既有语义一致。
3. **单 IPv4 网关闭环。** 网关/出口不唯一或不一致时拒绝（计划错误码 `PORT_MAPPING_MULTI_WAN_UNSUPPORTED`），不跨 WAN 串用映射；native 部署保持静态白名单（`NativePermit::check_peer`），动态映射在 native 返回明确错误，不放宽 permit。
4. **生命周期以适配为主，不自研协议。** 续租与协议探测优先由库负责；未从 API 取得的协议和租期必须标为未知，不能把探测支持的协议当作实际所用协议，也不能把本地重验证期限冒充网关租期。本地发布上界按 `上次读取时刻 + 后端报告的 lease` 计算，不越过后端自己的期限，因此不一定等于 `now + lease`；未知租期用 `UNKNOWN_LEASE_TTL_MS = 30_000` 的保守窗。重复读到同一旧 watch 值不续命，同值但新的通知（如续租后外部端口不变）可以重验证；暂停（M8 `Pending`/撤发布）期间每个 tick 非阻塞丢弃 watch 变更，恢复后无新有效通知不重新发布（可能等到 SDK 下一次续租），不把悬挂旧值当新租期；到期只在下一 Node tick 撤回观测与代次，不关闭正常 lease、不动健康 Session；getter 不读系统时钟，逻辑时刻 0 合法。`enable` 没有自己的时钟，槽继承 Node 最近 poll 与管理视图 `now` 的最大值（`port_mapping_epoch`）；`port_mapping_polled_at` 当前没有槽也每 tick 记录，首次与后续读取都只用此前可信下界，因此没有 tick 间隔上界；`observed_ms` 是消费通知的读取时刻。代价是冷启动或旧下界可能保守丢掉一条真正新鲜的值，需等下一次 SDK 通知。外部验证、本地失效与网络变更处理由宿主补充；关闭时调用 `deactivate` 并在限定时间内尽力释放，不承诺释放成功；`SIGKILL` 后依赖网关实际租约，重启必须重新确认。
5. **门闩：默认关闭。** `compile feature ∩ 本地 opt-in ∩ M8 allow ∩ 实验授权` 相交才启用。禁止公共外网操作；但显式 fixture 授权的隔离网关必须可测（`LoopbackLab`/`IsolatedLab` 不等于"永远 disabled"，fixture 授权不覆盖公共地址与生产许可）。M8 的策略动作若需要新增，必须独立 ABI/恢复 ADR 批准后实现；治理扩展未完成的 managed 模式拒绝启用（判定点单独设计，不是常量开关）。
6. **后台隔离。** 复用宿主 Tokio Handle（`enable_port_mapping(binding, &Handle)`），不新建运行时，也不再引入第二个运行时库；portmapper 在创建 `Client` 时会调 `tokio::spawn`，任务只跑在该 handle 上。关闭走不借 `Node` 的拥有式 Future（`disable_port_mapping`），所以 SDK 回收期间同 Node 仍可 poll/收发，取消或超时保留原 Client 与本 slot 完成标志；`Node::poll` 每 tick 只重读本地权限、原始 tuple 与观测期限，不等待网络、不做映射 IO。只传小体积纯数据（地址、协议、租约、错误枚举、来源）；不持有 `&mut Node`、`Secret`、`Identity`；worker 故障不向 `poll` 返回错误、不阻塞收发。
7. **预算独立。** socket/FD/线程/通道长度/丢弃计数全为定值，不占业务 DATA 的 `Bucket`（`NODE_IO_BUDGET_BYTES`/`PEER_IO_BUDGET_BYTES` 不变）。
8. **可观测但脱敏。** 复用 `apps/mesh-lab/src/telemetry.rs` 固定标签枚举（协议 pcp/nat-pmp/upnp，结果 ok/unsupported/refused/timeout/renew_failed）；不导出完整公网 IP、网关凭据或任何 secret（沿用 [M8 观测 ADR](m8-observability.md) 的有限枚举、无高基数）。
9. **不改协议。** 不动 DATA/Control envelope/Noise/Counter/Label/HopAuth；不恢复外层 TLS（[M6 纯 TCP 承载](m6-raw-tcp.md)）。

已落地常量：单槽观测、后端固定 0.20.0、`Client::new_bound` + `GatewayBinding`、拥有式关闭 Future。仍待定：续租提前量与 jitter、单次 drain 上限（当前宿主 poll 无独立 drain）。

## D2 本机 Mapping → 既有私有 hint（局部实现与命令验收通过，不代表阶段通过）

`autonomy_tick` 在 refresh 判断前比较仅本机发布用的完整指纹：Mapping generation、socket、local、可信 binding（本地 IPv4/网关/接口）、external、observed/deadline。只有 `deadline > now`、当前唯一 IPv4 socket/local 与 binding 匹配且非 TCP-only、当前本地资格仍有效时，才将 `external` 作为 `Udp4`、`priority: 1` hint 追加到 Node endpoints。保留最多两个 local 与既有 STUN，按地址去重，总数不超过四项；`Reachability::Unknown` 不变。

发送复用 `Body::Node.endpoints → publish_record` 签名/sequence → 有界 `flood` queue → `send_new(Payload::Autonomy)`。`gossip_peers` 只选已有 Hop、存活且当前授权的邻居；“私有信令”不表示另有加密保密保证。不向本机 directory、neighbors/configured、validated、controller.ready 写入本机 Mapping，也不由此拨号或创建 Active/Verified Path。

出现、改变、同端口新通知、到期或消失均触发既有有界 refresh。disable/stop/suspend 的本地通知同步清掉队列中旧 `Key::Node(own)`，并清除 TCP carrier 中尚未写出第一字节的旧本机公告；成功重签的较新 sequence 才成为可发送版本。重签或 sequence 持久化失败时，旧 own topology 可以保留，但不允许经反熵重新入队，发送前也检查当前指纹与签名版本；失败沿既有 10 秒预算重试，不每 poll 重签。其他节点的记录、IPv6/Relay/TCP 与健康 Session/Counter 不因提示撤回而被清除。

撤回只保证本机不继续发送旧来源。收到新 sequence 的远端可以替换旧提示；掉线或丢包时仍依赖既有最长 30 秒 TTL，不能承诺即时全网撤销。既有 `discover_peers` 仍可能把收到的已签名私有 hint 写入 `configured`，本次没有重构它，也不把所有远端 hint 声称为纯临时；公共 DHT 继续使用不得写 configured 的 `begin_discovered_neighbor`，不是本机 Mapping 发布入口。

没有新增 gateway/interface 事件订阅或 netwatch：宿主必须显式 stop、等清理确认、按新的可信 binding 重启。多个 IPv4 socket 或无法确定唯一可信 WAN 时拒绝，不能自动检测相同 local IP 下的网关变化；D1 SDK 事件后续合流，不在此重做 lease/clock/cleanup。

新增 `autonomy/mapping_tests.rs` 原六个组合回归的旧执行结果保存在 [D2 原始执行证据](../evidence/connectivity/d2-publication/result.json)，只对应其原源码清单；旧 note-format FAIL 与 123 次执行/103 唯一结果原字节保留，不能用于证明本次 P1 修复。

独审随后发现 TCP 排队公告未覆盖撤回的 P1：公告从 autonomy.queue 进入 carrier 后仍可能在撤回后写出。现以仅本地的可选 own Node sequence 标记补齐：普通帧默认无标记；每次 Node carrier poll 都重新取得当前完整指纹/sequence/记录期限资格，并在第一字节写出前拒绝旧版本。撤回同步清理未开始的标记帧；只要已写出任一字节（包括部分长度前缀），就按已提交在途帧完成，避免破坏 TCP framing，不清健康 stream、Session 或 Counter。队列仍为 64 帧，单次写循环仍限 16 步，不改线上格式或添加通用发送框架。

本次另增一个 enrollment + 真实 TCP 回归：签名映射公告先入 carrier 未写，撤回后故意让替换签名失败，检查接收端收不到该旧帧、其他控制帧仍到达，恢复的合法记录及 TCP+Noise DATA 继续且 epoch/label/counter 不变；另增两个 Framed 单测覆盖跨 poll 首字节 fence、1/2/3/16 字节部分写的帧边界。新三项 exact 各 1 passed，Mapping 公告 7、stream 16、TCP 常规 71 passed/2 ignored，两个 ignored 随后在独立进程精确补跑各 1 passed；相关回归合计 217 次 passed 执行/182 unique/0 failed，子集不重复累计。默认、Mapping、DHT+Mapping 的 all-target check、Clippy `-D warnings`、build，workspace build/fmt 及 Node 26 note 三门禁均通过（4 notes、0 archived）；见 [002 命令证据](../evidence/connectivity/d2-publication/002/README.md)。

新独审结论 `ACCEPT_TCP_PUBLICATION_FENCE_SCOPED` 在静态源码层关闭旧 932 的 TCP 撤回 P1，未发现新增 P0/P1；[003 交付证据](../evidence/connectivity/d2-publication/003/README.md) 绑定复用的七 Rust SHA 并归档两轮审查原文。这不是完整 D2 或真实网络验收。sequence 持久化 I/O 失败由相同“成功后才提交本机发布版本”门禁处理，但未在单测中注入实际磁盘故障；真实 NAT/CGNAT/WAN 与网关事件矩阵仍待验证。

## 自动发现链路补充（002 已验与限定独审）

integration 新增组合 feature 回归 `connectivity::join_tests::automatic_join_tests::automatic_publisher_to_protected_seed_lookup_authenticates_udp_and_data`：复用真实 `Client` owner，仅替换 watch 输入，观测仍为 `Reachability::Unknown`；B 生产轮询批准与后台 publisher 自动公告实际 mesh socket，A 从受保护可信身份文件自动 lookup→Cookie/成员/Noise/READY→Session/Path→DATA。它不直接代发 DHT 公告、不把本机观测写作远端拨号目标；生产 stop/cleanup 与 mapping disable 后再收发 DATA，检查会话 epoch 保留。cycle hook 仅加速测试调度，未改生产预算。

该例使用合法未管理 LoopbackLab 双 opt-in 门，不覆盖真实 managed M8 `Announce` 授权、物理 NAT/网关/公网或多 WAN。首次 [001](../evidence/connectivity/automatic-join-integration/001/first-cause.json) autoExact 0/1 FAIL，未观察到 B 发布；四 feature check/build/Clippy 12/12 通过但 fmt 失败，显式 cleanup 与第二 DATA 未到达。原失败和 source SHA 保留，不能把原 D2 单独证据当成本次自动合流通过。

独审指出 Pending 分支在 suspend/撤 own publication 后才撤 D3 permit 的顺序窗口。本轮将同步撤许可提前到可变借用 mapping state 之前，仍保留末尾观测变化检测及已确认 lease owner，不清健康 DATA/Session。新增 suspend 入口的 cfg(test) 原子 fence checkpoint，配合真实 Client、生产批准及停在真实 lookup 的在途周期，检查暂停开始时旧 permit 已失效、后续没有新 PUT。另修 `approve` 旧样本反复扣窗引起的批准抖动，并补密集生产轮询/真实 PUT 正对照；002 已按新源码验收：dense/Pending/frozen 三个 exact 各 1/1、autoExact 1/1（生产 PUT→认证 DATA、显式 cleanup→第二 DATA 均到达）；相关测试 158 次 passed、141 unique、0 failed、2 ignored，新四 feature check/Clippy/build 12/12、fmt 及 Node26 note 三脚本通过。独审 `4a58b34d` 为 `ACCEPT_APPROVAL_WINDOW_AND_PENDING_SCOPED`，原 ca8 P2 已关闭、无 must-fix；完整原文与范围见[003 交付](../evidence/connectivity/automatic-join-integration/003-delivery/README.md)。001 原 FAIL 与采证器旧误计数失败原样保留；旧 sample 机制不据此认定为 001 唯一运行首因。链路与边界详见[公共 DHT ADR](public-dht-discovery.md#d2d3d4-自动链路回归002-已验与限定独审)。

## Alternatives considered

- 直接复用现有 STUN 观测表能减少类型，但会丢失网关映射的所有权、来源和生命周期；保留必要的本机映射记录。通过发布策略选中的地址仍可用现有签名 hint 编码发布，不必修改 22B ABI。
- 自研 PCP/NAT-PMP/UPnP 或 fork 库长期私有维护：维护面与协议正确性成本过高，拒绝。
- 引入全量 Tokio 运行时改造 `Node`：污染既有预算与热路径，且与 [M8 观测 ADR](m8-observability.md) 的"不增加业务异步运行时"冲突，拒绝。

## Acceptance criteria（恢复实施后生效）

- PM-01..04、PM-07、PM-08 在隔离网关 fixture 通过：协议/接口/端口正确、外部端口不被本地端口顶替、不支持/拒绝/超时分类明确且不影响既有数据路径、关闭后不新增请求并尽力释放。
- 现状：单槽观测期限（已知/未知租期、重复旧值不续命、暂停期丢弃 watch 变更、首次 tick 继承 `enable` 下界、到期只撤观测）已由 17 个 `connectivity::mapping::tests` + 1 个 real-plane 管理用例机械验证（14 个既有 + 3 个首次 tick 下界：已知租期超界拒绝、未知租期超出保守窗拒绝、长 poll 后 enable 仍发布新值），默认 check、组合 workspace 全目标 Clippy、fmt 与组合构建通过；旧 11+1/14+1 均被取代、不叠加计数；独立审查 `ACCEPT_ENABLE_EPOCH_SCOPED`（原 P1 关闭、无新 P0/P1），归档见 `docs/evidence/connectivity/mapping-expiry/review-enable-epoch-ACCEPT.md`。PM-04 与 PM-05/PM-06 仍未实现，属 D1/D2/D5 剩余项；恢复后无新 watch 事实的空窗、持续重验证与网关事件也仍属 D1/D2。
- PM-05、PM-06：CGNAT/网关变化不被计为 direct，不跨 WAN 复用。
- 默认（feature off）构建的依赖树与行为不变；映射全失败时仅减少候选，不改变 UDP 直连/TCP/Relay/IPv6 用例与统计口径。
- 关闭开关后推进若干 tick：映射尝试与续租计数不增，观测进入释放流程。
- 关闭/撤销路径：`disable_port_mapping` 不借 `Node`，取消或超时保留 Client 与未完成标志；已停止的 client 不被重新启用，见[并行业务关闭证据](../evidence/connectivity/node-mapping-stop/result.json)。

## Risks

- 恶意/异常 IGD：0.18.0 的可选可信出口绑定已完成上述限定验收；完整映射故障矩阵及宿主网络变化矩阵仍未完成。旧 0.17.1 的字节限制缺口不能因局部绑定通过而忽略。
- 网关变化后旧映射可能仍被库视为有效（上游 TODO）：宿主须及时撤销旧候选并重新验证；若无法做到与 socket/出口绑定，则不通过 D0，不能靠等旧租期到期替代验收。
- 多 WAN/代理出口下库无接口绑定能力，只能拒绝而非支持。
- CGNAT：本地映射成功不等于公网可达，必须以独立验证为准。
- 版本/API 漂移：0.20.0 已固定到 `vendor/` 与 lockfile；供应链漏洞扫描仍未做。

## 未冻结 / 开放项

库选型与补丁策略（用户决策；先验证适配层能否补齐，补不了才谈上游）、错误码全集、managed 判定点位置与错误码、native 下映射的显式拒绝错误码；宿主双 WAN/网络变化矩阵、PM-04/05/06 与固定 10 轮故障恢复矩阵属 D1/D2/D5。
