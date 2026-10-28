# ADR：端口映射（Port Mapping）

Status: proposed —— D0 IN_PROGRESS（IGD 可信出口绑定通过限定 Gate；portmapper 生命周期与宿主集成仍待验证）

本 ADR 记录已批准原则与待验证的适配问题，不把局部依赖验收当成完整 D0。基线见[实施说明](../connectivity-extension-implementation.md)；IGD 控制 I/O 已编译并隔离验证，映射服务尚未接入，真实受控网关样例尚未执行。建议数值仍待 D0 冻结。

运行时更新：下文不引入业务 Tokio、映射 worker 自建 runtime 的旧约束由 [Tokio 运行时 ADR](tokio-runtime.md) 取代；后续适配应复用宿主 Tokio 和有界命令/结果边界，不再为映射新建运行时或引入第二个运行时库。映射依赖、出口/生命周期验证和 M8 门闩仍未因此完成。

## Problem

现有 Node 没有任何公网端口映射能力：workspace 依赖树中无 `portmapper`、无 NAT-PMP/PCP/UPnP 实现（`Cargo.toml`、`crates/mesh-core/Cargo.toml`、`apps/mesh-lab/Cargo.toml`）。STUN 已确立"只观测、绝不作为目的地址"的范式（`apps/mesh-lab/src/stun.rs`），但网关侧没有对应能力：

- 现有 STUN 已有独立的本机外部地址观测表，但没有网关映射的来源、所有权及生命周期信息；不能用需要 peer 上下文的 `transport::Candidate` 代替本机映射记录。
- `configured` 保存可信本地配置的对端地址；不能把网关返回的本机映射或公共 DHT 提示写进去。
- `poll` 是同步驱动，不使用 Tokio 作为业务运行时；映射库的异步操作必须在后台执行，不能让 `poll` 等待网络。

## 依赖审计结论（适配缺口）

候选 `portmapper` 0.20.0（MIT OR Apache-2.0，`rust-version = "1.91"`）源码审计：

- `Config` 只有 `enable_upnp`/`enable_pcp`/`enable_nat_pmp`/`protocol`，不能注入接口、网关或本地地址；`ip_and_gateway()` 依赖 `HomeRouter::new()` 选择网关，所以当前只能表达"单默认网关"。
- `Client` 只暴露 `probe()`、`procure_mapping()`、`update_local_port(NonZeroU16)`、`deactivate()` 与 `Option<SocketAddrV4>` 的 watch；没有租期、所用协议、释放确认、按请求的失败分类。
- `on_probe_result` 留有 TODO：网关变化后当前 mapping 仍被视为有效/活动（Tailscale 同样假设）。
- 上游锁文件选择的 `igd-next 0.17.1` Tokio HTTP 路径直接 `collect`，没有显式字节上限。0.18.0 已提供上限、超时和 URL 约束，但 portmapper 的版本约束及两处构造语法不直接兼容；已在独立临时 workspace 完成最小兼容编译实验，见[网关适配审计](../evidence/connectivity/gateway-adapter-audit/README.md)。未做真实网关实验或攻击性运行，不把静态发现冒充利用结论。
- 租期在库内固定（UPnP 申请 2h、PMP 假设 1h 半程），调用方无租期回调。

这些是**适配缺口**，不等于每一项都必须改库：原方案允许单默认网关限制（其余明确拒绝）、外部观察与失效（STUN/独立探测）、关闭时尽力释放（不要求库承诺释放成功），固定 2h 租期本身也不否定失败有界。

待验证的是：**受控出口限制 + 生命周期封装（外部重新验证、本地失效、`deactivate` 与尽力释放、超时分类）能否补齐到可验收程度；补不了才阻塞。** 原 mainline 严格客户端缺口已有获准补丁通过限定验收，但不能据此省略 portmapper 的出口、生命周期和 IGD HTTP 审查。继续按[实施说明 §6](../connectivity-extension-implementation.md#6-已批准的依赖补丁路线)推进，不降级要求。

## 已落地子集：IGD 控制 I/O 的可信绑定

用户已批准最小 portmapper/IGD 安全补丁，不再等待相同授权。固定 `igd-next 0.18.0` 的可选 `GatewayBinding` 同时绑定本地 IPv4、接口和唯一网关；SSDP 错误来源在 HTTP 前丢弃，描述/SCPD/SOAP 共享同一源地址与设备，不能由额外允许列表或改写 URL 扩大目标。不支持的同步/IPv6 绑定路径在 I/O 前拒绝；默认 `None` 保留原行为。

[限定证据](../evidence/connectivity/igd-binding/result.json)：13 个新增回归和原 27 个库测试共 **40 passed**，最小 aio_tokio 特性下 10 个绑定用例通过；真实内核读回设备 pin、HTTP 对端源 IP、未知接口 SOAP 失败和伪造应答零 HTTP 命中均有断言。独立复核接受该子集，原始编译/Clippy 失败保留。选择显式 per-context 绑定而非路由预检查，是因为预检查不能约束随后实际 I/O；同步与 IPv6 不做静默回退。

这不是 NAT 映射或外部可达验证，也不是网关的加密认证。`portmapper` 尚未使用该依赖；下一步仍需绑定其 PMP/PCP/UPnP 全流程、生命周期与实际 Mesh socket。上游 `.orig` 清单保留原样供来源比较，以已补丁的规范化 `Cargo.toml` 为构建依据。

## Decision（原则，已批准）

1. **映射结果是本机观测。** 它不是 remote candidate、不是可达性证明、不是 membership、不是 relay 权限。没有真实 peer 上下文时写入独立本机观测表（键拟 `(socket, local_addr, family, protocol, gateway)`，字段拟含 external tuple、租约截止、协议、错误分类）；**不强行写入** `transport::Candidate`/rebind 的 `observed_external_addr`，也不改 `transport.rs` 类型与 22 字节 hint 编码。
2. **观测永不作拨号目标。** 不写 `configured`，不因映射成功改变任何 validated path；`endpoint()` 选择逻辑不动。这与 `stun.rs` 的既有语义一致。
3. **单 IPv4 网关闭环。** 网关/出口不唯一或不一致时拒绝（计划错误码 `PORT_MAPPING_MULTI_WAN_UNSUPPORTED`），不跨 WAN 串用映射；native 部署保持静态白名单（`NativePermit::check_peer`），动态映射在 native 返回明确错误，不放宽 permit。
4. **生命周期以适配为主，不自研协议。** 续租与协议探测优先由库负责；未从 API 取得的协议和租期必须标为未知，不能把探测支持的协议当作实际所用协议，也不能把本地重验证期限冒充网关租期。外部验证、本地失效与网络变更处理由宿主补充；关闭时调用 `deactivate` 并在限定时间内尽力释放，不承诺释放成功；`SIGKILL` 后依赖网关实际租约，重启必须重新确认。
5. **门闩：默认关闭。** `compile feature ∩ 本地 opt-in ∩ M8 allow ∩ 实验授权` 相交才启用。禁止公共外网操作；但显式 fixture 授权的隔离网关必须可测（`LoopbackLab`/`IsolatedLab` 不等于"永远 disabled"，fixture 授权不覆盖公共地址与生产许可）。M8 的策略动作若需要新增，必须独立 ABI/恢复 ADR 批准后实现；治理扩展未完成的 managed 模式拒绝启用（判定点单独设计，不是常量开关）。
6. **后台隔离。** 独立 worker 线程 + 固定容量通道；portmapper 在创建 `Client` 时会调用 `tokio::spawn`，因此 worker 必须先建立具备所需 I/O、定时器能力的 Tokio 运行时；其直接依赖只由可选 feature 引入，默认依赖树不变，并需验证任务取消和运行时关闭。只传小体积纯数据（地址、协议、租约、错误枚举、来源）；不持有 `&mut Node`、`Secret`、`Identity`。`Node::poll` 每次最多 drain 固定条数，超出丢弃并计数；worker 故障不向 `poll` 返回错误、不阻塞收发。
7. **预算独立。** socket/FD/线程/通道长度/单次 drain/丢弃计数全为定值，不占业务 DATA 的 `Bucket`（`NODE_IO_BUDGET_BYTES`/`PEER_IO_BUDGET_BYTES` 不变）。
8. **可观测但脱敏。** 复用 `apps/mesh-lab/src/telemetry.rs` 固定标签枚举（协议 pcp/nat-pmp/upnp，结果 ok/unsupported/refused/timeout/renew_failed）；不导出完整公网 IP、网关凭据或任何 secret（沿用 [M8 观测 ADR](m8-observability.md) 的有限枚举、无高基数）。
9. **不改协议。** 不动 DATA/Control envelope/Noise/Counter/Label/HopAuth；不恢复外层 TLS（[M6 纯 TCP 承载](m6-raw-tcp.md)）。

建议数值（**待冻结**，不是契约）：通道容量 8、单次 drain 4、worker 退出等待 ≤2s、观测表容量 8、续租提前量按库租期比例加有界 jitter。

## Alternatives considered

- 直接复用现有 STUN 观测表能减少类型，但会丢失网关映射的所有权、来源和生命周期；保留必要的本机映射记录。通过发布策略选中的地址仍可用现有签名 hint 编码发布，不必修改 22B ABI。
- 自研 PCP/NAT-PMP/UPnP 或 fork 库长期私有维护：维护面与协议正确性成本过高，拒绝。
- 引入全量 Tokio 运行时改造 `Node`：污染既有预算与热路径，且与 [M8 观测 ADR](m8-observability.md) 的"不增加业务异步运行时"冲突，拒绝。

## Acceptance criteria（恢复实施后生效）

- PM-01..04、PM-07、PM-08 在隔离网关 fixture 通过：协议/接口/端口正确、外部端口不被本地端口顶替、不支持/拒绝/超时分类明确且不影响既有数据路径、关闭后不新增请求并尽力释放。
- PM-05、PM-06：CGNAT/网关变化不被计为 direct，不跨 WAN 复用。
- 默认（feature off）构建的依赖树与行为不变；映射全失败时仅减少候选，不改变 UDP 直连/TCP/Relay/IPv6 用例与统计口径。
- 关闭开关后推进若干 tick：映射尝试与续租计数不增，观测进入释放流程。
- 通道灌满时 `poll` 不阻塞、丢弃计数增加、单次 drain 不超过上限。

## Risks

- 恶意/异常 IGD：0.18.0 的可选可信出口绑定已完成上述限定验收；完整映射故障矩阵及生产依赖接入仍未完成。旧 0.17.1 的字节限制缺口不能因局部绑定通过而忽略。
- 网关变化后旧映射可能仍被库视为有效（上游 TODO）：宿主须及时撤销旧候选并重新验证；若无法做到与 socket/出口绑定，则不通过 D0，不能靠等旧租期到期替代验收。
- 多 WAN/代理出口下库无接口绑定能力，只能拒绝而非支持。
- CGNAT：本地映射成功不等于公网可达，必须以独立验证为准。
- 版本/API 漂移：0.20.0 仅是候选，未进入 `Cargo.lock`，未做供应链漏洞扫描。

## 未冻结 / 开放项

库选型与补丁策略（用户决策；先验证适配层能否补齐，补不了才谈上游）、观测表结构与容量、错误码全集、通道与 drain 数值、managed 判定点位置与错误码、M8 策略动作是否需要独立 ADR、native 下映射的显式拒绝错误码。
