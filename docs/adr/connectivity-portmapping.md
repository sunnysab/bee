# ADR：端口映射（Port Mapping）

> **后续实施更新：**用户已批准的 PM-03 最小诊断接口已在 `dec62b8e` 实现并完成相关验证，见[本阶段证据](../evidence/connectivity/pm03-diagnostics/001/README.md)。下方 `d0c9ec17`、1126/0/29 和 970/0/13 仍是上次完整回归基线，不是最新实施源码的全量结果；本阶段不再等待 SDK 接口决定，原完整目标仍为 PARTIAL / NOT_COMPLETE。

> **当前验收口径：PARTIAL。已实现部分及本轮执行结果已核验；原计划完整目标仍为 NOT_COMPLETE，必需缺口待补齐；禁止公网部署。** 详见 [最终门禁](../evidence/connectivity/final-gate.md)，D0–D6 仅限定验收。017 是历史受控验收，018/06 和 019 是有限静态源审，不是当前完整门禁审查；下文阶段状态、结果和待办均为历史，不覆盖当前结论。
>
> 冻结源码 `d0c9ec1702a1cf3611683cb5b1fea02f0a9c9f79`，保留 `2e3fa6c3` 有界 UPnP 修复；[源码沿用](../evidence/connectivity/upnp-bounded/018-dns-worker/source-carry.json)比较 316 个跟踪文件，11 变化、305 相同，不是完整编译图。PCP、NAT-PMP 和独立 binding listener 文件未变，仅按原受控范围沿用；binding 设备文件有 Linux cfg 变化，不能称字节同一；不沿用旧 UPnP 成功结论。
>
> [019 跨目标](../evidence/connectivity/upnp-bounded/019-platform-cache/README.md)补齐锁定依赖后发现并修复两处 Windows 编译错误；Windows GNU/aarch64 musl portmapper lib 和 Windows mainline lib check 退出 0，不证明链接、运行或全平台支持；bound 仍仅 Linux IPv4。014 缺缓存仅为历史。[真机 005](../evidence/connectivity/real-router/005/README.md)仅单台 NAT-PMP 实际入站、关闭后 6 秒无后续包，UPnP-only 30 秒超时安全失败；真实 CGNAT、双 WAN、PCP 实机、当前真机续租和完整网关兼容未证明。
>
> 永久租约 opt-in 已撤回。UPnP 创建和续租请求 7200 秒，实际 SOAP action schema 必须包含 `NewLeaseDuration`；网关可能忽略请求租期，丢失响应可能留下未知映射，也不能保证旧永久条目已清理。

003 已实际通过 SDK owned 51/51（旧49+新增2）、Node mapping-only/combined 各23/23（23 unique）、普通 UID1000 secret 6/6；003 SDK Clippy101原日志保留。004 仅等价修 cfg(test) hex helper 后，SDK all-target Clippy -D warnings、raw parser exact实际1/1与fmt均通过；该1项包含在原51中，不是新增第52项。真实OS事件/FD矩阵与D3 frozen PUT仍未测，不宣称D1完成。

Status: D0 CONTRACTS FROZEN（scoped，仅契约与本阶段；`FREEZE_D0_CONTRACTS_SCOPED`，D1–D6 未整体通过）

（历史更新：当时按树内证据签署，旧结论不代表当前状态；D0 结案见 `../evidence/connectivity/d0/closeout.json`，当前里程碑见 `../evidence/connectivity/final-gate.md`。`PUBLIC_DEPLOYMENT_ALLOWED=false` 与 `CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED=false` 不变。）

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

`Reachability::Verified` 的准确口径（三句，逐字同 `apps/mesh-lab/src/connectivity/mapping.rs` 的文档注释与
`final-gate.md` §5）：

1. 仅表示：对端发起且已认证的入站连接到达当前映射关联的本地 socket；LAN 直拨也可满足。
2. 不证明流量经过映射的 external tuple，不证明公网可达，也不保证后续持续可达。
3. 公告资格不读取 `reachable`，由 `announce_guarded` 校验策略、实际 Mesh 端口/WAN、映射新鲜度与
   generation/epoch；不得把 `Verified` 当作外网可达门槛，除非另行实现并验收绑定 external tuple 的异网验证。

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
- 关闭/撤销路径：`disable_port_mapping` 不借 `Node`，取消或超时保留 Client 与未完成标志；已停止的 client 不被重新启用，见[并行业务关闭证据](../evidence/connectivity/node-mapping-stop/result.json)。该 Future 内部调用 `Client::shutdown()`，其 5s 上界来自 SDK 自带的 `SHUTDOWN_TIMEOUT`；超过后失败映射为 `PORT_MAPPING_SHUTDOWN_FAILED` 并保留 owner（slot 保持 disabled/unconfirmed，只能重建 Node 恢复）。限制：该错误路径目前没有可注入的断言测试（缺口），现有覆盖只到取消与成功两态。

## Risks

- 恶意/异常 IGD：0.18.0 的可选可信出口绑定已完成上述限定验收；完整映射故障矩阵及宿主网络变化矩阵仍未完成。旧 0.17.1 的字节限制缺口不能因局部绑定通过而忽略。
- 网关变化后旧映射可能仍被库视为有效（上游 TODO）：宿主须及时撤销旧候选并重新验证；若无法做到与 socket/出口绑定，则不通过 D0，不能靠等旧租期到期替代验收。
- 多 WAN/代理出口下库无接口绑定能力，只能拒绝而非支持。
- CGNAT：本地映射成功不等于公网可达，必须以独立验证为准。
- 版本/API 漂移：0.20.0 已固定到 `vendor/` 与 lockfile；供应链漏洞扫描仍未做。

## 网络绑定事件实现更新（003 runtime／004 lint已验，OS矩阵未测）

bound SDK Service 现在独占一个 Linux RTNETLINK 事件 fd/受管 listener，LINK、IPv4 地址、路由与规则事件在任何恢复检查前累计 `BindingState.revision` 并撤有效资格，不依赖可被合并掉的 None。真实 kernel sender、报文界限/截断、ENOBUFS 和解析错误都被检查；错误与 revision 溢出终态 failclosed。普通 unbound Client 行为不变。

恢复先在同 fd 有界 dump IPv4 规则，只认可默认 local/main/default、拒绝复杂 policy routing；中途事件不能让旧 dump 授权新 epoch。之后用新的 netwatch 接口快照和有界 kernel route 快照，精确核对接口 UP、LAN local IP、唯一默认网关；loopback 除配置前缀外须同 fd 对 local/gateway 精确 RTM_GETROUTE 核实真实 RTN_LOCAL，不要求全局 default GW。旧网关仍可达不构成恢复，也不自动迁移 WAN。

SDK 新 `watch_mapping_snapshot()` 原子关联请求 revision 与 `MappingInfo`，`binding_state()` 可无 I/O 读取当前累计 fence，`watch_binding_state()` 可 clone 现有 live 只读 watch 且不持有 Service owner。D3 后台每次 PUT 前必须直接核对 live watcher 未关闭、valid 且 revision 等于批准时 epoch（不是 MAX），不能只依赖 Node.poll 刷新批准样本或旧 lease deadline；后续必须实测“Node 冻结 + 真事件被 SDK 观察后旧批准 PUT 不增长”。Node getter 遇到已知无效或新修订立即 None；tick 先清 observation/推进 generation 并保留旧读取时间下界，这一 tick 不发布合并后的新 Some；后续只消费有效同 epoch 的快照。旧 RPC 成功不会回灌。deactivate/shutdown 回收 listener/订阅/fd 与原 lease，原5s caller 上界、retained owner、sticky failure 不变；非 Linux bound 返回 `UnsupportedPlatform`，unbound 不变。

这仅补实现与小回归，不把 PM-05/06 或 D1/D2/D5 标为通过。Node.poll 无内核查询/I/O/join，公开 Observation DTO、22B hint、12B DATA、认证和业务 Session 不变。与 D3 `39e` 的 private revision/Instant、D2 `a60` 的 publisher 接线需后续按 getter/正常 withdraw 合流，未复制其它 lane。详细取舍与真实 owned-netns 验证入口见[正式 note](../../.agents/notes/implemented/architecture/2026-10-29-mapping-binding-invalidation.md)。

## 第一轮网络事件独审修复（当时未运行，现见003/004验证）

[001](../evidence/connectivity/mapping-events/001/README.md) 原 FAIL 证据不改：SDK 首编译失败实际 0 tests，Node 21 项 8 PASS/13 FAIL，均在真实 lo 核验初始化超时。当时修复 cfgtest 构造及独审 P1/P2，执行 **0 tests**，不得将历史35 PASS移植到当前源码。Node 原命令运行在 host；日志没有 kernel 拒绝细节，根因尚需 executor 记录实际 rules/判据，mapping-only 在 owned user/netns（仅 UP lo+默认三规则）复验，秘密权限用例仍 UID1000，不修改原验收断言或放行未知 policy。

SDK 显式把 live/closed/valid/expected revision/active 守卫传至 probe/create/renew，每个实际逻辑请求及协议下一阶段前重读，UPnP 内部 fallback/SamePort 也重读。检查通过是该次已开始请求的线性化边界，不能召回在途包；失效只允许原 bounded-owned release，发布再次核 active+期望 revision。旧验证只在同次 send_modify 核实际 validated revision 与 active 后授权；lo 必须同事件 fd 精确查询 local/gateway 的真实 RTN_LOCAL，规则 dump 与查询共用单 pending/64KiB/绝对1s。BindingState getter 先读 state 后查 closed；可发布 generation 增量 checked，已disabled终态stop等价饱和，MAX 终态耗尽 serial/deactivate retained owner。新增受控 race、两阶段/排队 RPC、UPnP 下一 fallback、reader 关闭与 MAX expiry/pending-resume 小回归，均未运行。

D3 宿主 guard 已随本次合流接入并限定验证：每 PUT 先读 live state 再确认未 closed、valid、批准 revision 相等，继续原许可/lease；冻结 Node 后 SDK 已观察真撤销时旧批准 PUT 不增长由真实内核 ignored case 实际 1/1 覆盖（仍是 PUT 注册前 host fence，非已登记 token 等待同测）。普通 unbound 正控已由003验证；完整 OS local-route/IPdel/linkdown/GW/rule/短暂事件/FD仍待验证，接口 DTO、onefd、默认三规则及公网门闩不变。

## 002 后修复：终态停止与 kernel 默认规则（当时未运行，现见003/004验证）

[002](../evidence/connectivity/mapping-events/002/README.md) 仍为FAIL：SDK编译通过、owned49项46 PASS/3 FAIL；Node host与owned都23项8 PASS/15 FAIL，不把额外host policy当作唯一根因。IGD default19/19、aio31/31及Clippy通过、逐RPC guard静态专项接受保持；本轮不再改IGD/协议。

当前源码复用原active原子为 ACTIVE/INACTIVE/STOPPED，Run只CAS(INACTIVE→ACTIVE)，shutdown/owner退出不可逆STOPPED，deactivate不得降级；getter、网络验证完成与每RPC guard都只认ACTIVE，既有revision fence与owned release不变。新增通道卡住listener.stop的并发shutdown回归，在Run/shutdown未完成及Run恢复后仍检查无重授权/无新RPC，不只检查最终关闭。

owned raw参考与crate0.33解码确定旧default_rule拒绝三条canonical rule共同携带的 `SuppressPrefixLen(u32::MAX)`，从而错误进入MAX终态。只接纳这个禁用抑制sentinel，所有实际抑制与未知selector仍拒绝；192B完整dump+两104B单RTN_LOCAL回复作为原字节回归，不改正确的sockaddr kernel来源、header client pid和非multipart完成逻辑，不要求route reply table255/scopeHost。netwatch源码不滤lo，未增替代接口查询。三个manual-saturating点做等价修正，可发布generation仍checked/failclosed。003 已实际通过 SDK owned 51/51（旧49+新增2）、Node mapping-only/combined 各23/23（23 unique）、普通 UID1000 secret 6/6；003 SDK Clippy101原日志保留。004 仅等价修 cfg(test) hex helper 后，SDK all-target Clippy -D warnings、raw parser exact实际1/1与fmt均通过；该1项包含在原51中，不是新增第52项。真实OS事件/FD矩阵与D3 frozen PUT仍未测，不宣称D1完成。 旧2s/断言/锁均不变，OS事件矩阵与D3冻结PUT未验收。

## SDK live binding 与宿主公告合流（限定通过；最终 Gate 已获有限静态验收）

本 integration 合流保留原 observation revision/首次绝对窗/shared started、早 Pending 与同步 permit epoch，同时把实际已消费 MappingSnapshot 的 SDK revision 和非 owner BindingState receiver 传到每次公告 PUT 的原 guard。先读 state 再查 closed，拒 invalid/MAX/不匹配及缺 reader；原 generation、双 opt-in/M8/current member、WAN/actual meshport、key期限及60s/op1不放宽。相同事实不因 reader clone 刷新 epoch 或授时；新事实明确替换许可。事件 early-return 先同步 revoke，再改槽并撤 D2 own publication，不再遗漏原末尾比较之前的返回路径。

真实 Client watch fixtures 已统一带 SDK validated revision 的 MappingSnapshot，保留 autonomy 五个共享 helper 的可见性、旧 receiver 释放/同 sender 续约和冷计量元数据。新增纯 guard 正负例与默认 ignored 的 `owned_kernel_rule_invalidation_fences_frozen_node_announcements`：仅 Linux+mapping+isolated-kernel-fixture，强校 euid/uid_map0→1000/1/netns owner inode、UP lo/canonical三规则；只加删固定不影响priority0可达的 rule，真实 SDK runtime 在 Node 不 poll 时继续驱动。给定映射事实下以先生产 PUT、内核失效后 GET/响应健康但无新 PUT、删rule旧reader不复活、真实新 owner/新generation/fresh snapshot再 PUT 作为正负对照，且检查非owner旧reader关闭。

该 case 暂停的是生产 lookup，诚实限定为 PUT 注册前 host fence；不是 SDK 已登记 PUT/token 等待同测，后者仍需原 SDK独立回归。MappingInfo 注入也不等于真实网关租约/NAT。

上述源码现已在 integration 限定验证：254 文件 SOURCE 聚合 `df6c610f6a65f1a17501895f8768c454ea0d817794cf9e8ad05f08c4b6356e9d` 逐文件重算 254/254 一致；46 条记录命令全 exit0，104 次 passed／81 unique（纯 guard 2、非纯 79）、0 failed，ignored 1 且执行 0；该 ignored 内核用例另行授权实际 1/1（exit0、14.312s、namespace 净 delta 0）。静态独审 `ACCEPT_LIVE_BINDING_HOST_GUARD_SCOPED`（仅限宿主合流），内核执行独审 `ACCEPT_LIVE_BINDING_KERNEL_EXECUTION_WITH_LIMITS`。原始 host 元数据守卫仍 `DIFF_UNATTRIBUTED`：只有独立 stable topology 比较相等，新样本 IPv6 隐私地址 lifetime 变化与 RA/OS 刷新一致、来源未验证（003 交付 errata），不得当作 raw_guard PASS 引用。历史001–004与原Node/DHT/cold ACCEPT不覆盖本次合流，真实OS/FD矩阵、双WAN、完整D6 与公开部署仍开放。

## 未冻结 / 开放项

库选型与补丁策略（用户决策；先验证适配层能否补齐，补不了才谈上游）、错误码全集、managed 判定点位置与错误码、native 下映射的显式拒绝错误码；宿主双 WAN/网络变化矩阵、PM-04/05/06 与固定 10 轮故障恢复矩阵属 D1/D2/D5。
