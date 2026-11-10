# portmapper 补丁说明

## 增量：UPnP vendor 生命周期、scope 携带与锚点丢失恢复

按 `docs/adr/native-upnp-transactions.md`（恢复规则修订）实现 vendor 侧的一半：host 铸造 scope，
vendor 只搬运。`upnp::Mapping` 新增 `http_scope`，`mapping_scope()` 返回它（`mapping.rs` 的
`Mapping::Upnp` 一并改为透传）；`MappingInfo.lease` 仍为 `None`。

- 取号时机：网关已到手、`GetExternalIPAddress` 之前。首次创建传 `expected_external = None`，
  `renew` 与 `new(preferred_port = Some)` 传 `Some(port)`；`Ok(Some(scope))` 才继续，`Ok(None)` 按
  请求形状分流为 `Error::NoConfirmedAnchor`（`Some`）或 `Error::MissingHttpScope`（`None`），
  `Err` 原样折成 `Error::Io`，不降级成“无锚点创建”。guard 通过 `RequestGuard::with_http_scope`
  携带 scope，SSDP/描述/SCPD 的发现请求不带 scope。一次 `new`/`renew` 只取一次号。
- 时间：`PORT_MAPPING_LEASE_DURATION_SECONDS = 60`，`HALF_LIFETIME = 10s`；`MappingInfo.lease`
  仍不伪造，`half_lifetime` 只是续期调度。
- 受控路径（存在 `controlled::Factory`）：`new(preferred)` 与 `renew` 都是本 scope 的
  `GetExternalIPAddress` → `Ours` 预扫 → 同端口 `AddPortMapping` → 新 `Ours` 后扫才返回成功；
  `Free`/`Foreign`/`Unknown` 以及 Add 拒绝一律失败，不调 `add_any_port`、不换端口。首次创建
  `Add*` 成功后同样要 postscan `Ours` 才返回，prescan 结果不作为授予依据。`renew` 不再走
  `Mapping::new`，因此不会重复取号或重复预扫。
- 非受控旧路径保持原语义（不强制 scope、bound 时保留原所有权预扫与失败后回落），缺 factory 时
  不默认任何 I/O。`release` 重建 guard 时带回该 Mapping 的 scope（factory 存在而 scope 缺失即
  `MissingHttpScope`），仍保持 2s 总期限与 1s 扫描；扫描 `Free` 直接 `Ok` 且不声称远端已删除；
  `DeletePortMapping` 的 `714` 只作为“扫描到 `Ours` 后条目消失”的竞态防御成功。
- `mapping::Error::anchor_lost()` 按结构化 `upnp::Error::NoConfirmedAnchor` 分类。
  `Service::on_mapping_result` 只对这个错误做代次恢复：先 `withdraw_mapping()`（丢弃旧对象，不调
  release、不声称旧远端条目已删），再把 `retry_external` 置 `None`，然后走既有 250ms→2s 退避；
  `current_mapping` 为 `Some`（续期失败）与为 `None`（`retry_external` 带 preferred 的创建失败）
  两种起点都覆盖。其它错误（`Err` 类权限/设备失败、`MissingHttpScope`、超时、`NotOwned`/
  `OwnershipUnknown`）不撤、不清。聚合仍计入 `MappingFailureKind::Other`，不新增公共枚举。
- `Service::binding_changed` 现在清 `retry_external`：binding 修订变化后从首次创建开始，不再去锚定
  上一修订的端口。
- 与 ADR 上文“`half_lifetime` 仍按请求的 2h 估算”的旧描述冲突处，以本条为准（60s 请求租期、10s
  续期），`MappingInfo.lease` 仍为 `None`。

测试：`upnp_tests.rs` 的租期断言改为 60s；受控 mock factory 增加 `http_mapping_scope` 与 scope
记录，新增 `controlled_upnp_creation_needs_a_postscan`、
`controlled_upnp_missing_anchor_fails_without_migrating`、
`controlled_upnp_unminted_creation_fails_closed`、
`controlled_upnp_scope_refusal_propagates_without_io`、
`controlled_upnp_delete_of_a_vanished_entry_is_success`，并在既有 discover/map/renew/cleanup 用例中
断言创建与续期 scope 不同、cleanup 保留被释放 mapping 的 scope。`retry_tests.rs` 新增
`a_lost_upnp_anchor_withdraws_a_current_mapping_and_rebuilds_unanchored`、
`a_lost_upnp_anchor_without_a_current_mapping_clears_the_preferred_port`、
`ordinary_upnp_errors_never_end_the_generation`。

本轮未运行任何构建、fmt、clippy 或测试，全部交父代理执行。host 侧（`apps/mesh-lab` 的
`http_mapping_scope`/`http` 事务校验、`Policy::upnp_*`）不在本次改动内；在此之前受控 UPnP 的铸造
入口仍是默认 `Unsupported`，vendor 侧按 `Error::Io` fail closed。

## 补充：租期口径、受控范围与删除证据边界（含新增回归）

- **60s 租期 / 10s 续期对所有客户端生效，但“不迁移”只对受控生效。** 非受控（无 `Factory`）的
  `new(preferred)` 仍是旧语义：预扫不是 `Ours` 就落到 `add_any_port`，外部端口仍可能静默改变；
  postscan、锚点与“失败即放弃”只在受控路径生效。目前 SDK 自己的生产入口 `Client::new_bound`
  不带 factory，所以那条路径上 60s/10s 只是把网关残留窗口从 2h 缩到 ≤60s、把重建提前到 20s，
  **不提供“端口不变”保证**。
- **“host 没接线”不等于“所有部署都没有 factory”。** Native host 的 `http_mapping_scope` 是另一个
  切片、未合入；某个部署一旦提供 `Factory`，受控路径（铸造、postscan、不迁移、
  `NoConfirmedAnchor` 换代）就立即生效；不提供时走旧路径。同理，`release` 里带 2s 期限的 guard
  只在有 factory 时重建，非受控路径的 2s 上界来自 `Service::release_discarded` 的 `timeout_at`。
- **`Free` 与 `714` 都不是远端删除证明。** 扫描 `Free`（713）只是本地短路，不发 HTTP，网关条目
  可能仍然存在；`714` 仅在“扫到 `Ours` 后条目消失”这一竞态分支按已达成处理（非绑定路径无预扫，
  714 也按已达成，语义无害但同样不构成证据）。网关可以完全忽略请求的 `NewLeaseDuration`。
- **725 的分类前提已确认，不扩改。** `igd-next` 的 `parsing::convert_add_port_error` 会把
  `ErrorCode(725)` 翻成 `AddPortError::OnlyPermanentLeasesSupported`，所以 `Error::AddPort` →
  `Unsupported` 这一臂可达；`AddAnyPortMapping` 的 725 仍保持
  `AddAnyPortError::RequestError(RequestError::ErrorCode(725))`（既有回归就这样断言），归 `Other`。
- **新增回归（均在 `upnp_tests.rs::controlled_upnp`，复用同一回环假 IGD/mock factory）：**
  `controlled_upnp_preferred_rebuild_keeps_the_port_in_order`（含新到的 `Some(port)` 铸造、四步请求
  顺序 `GetExternalIPAddress → GetGenericPortMappingEntry → AddPortMapping →
  GetGenericPortMappingEntry`，等价于“不得 AddAny”）、
  `controlled_upnp_preferred_rebuild_refuses_unproven_ports`（`Foreign`/`Free`/`Unknown` 三种预扫结果
  都拒绝且不发任何 Add）、`controlled_upnp_renewal_prescan_refusal_sends_no_add`（续期同样不发
  `AddPortMapping`/`AddAnyPortMapping`）、
  `controlled_upnp_expired_grant_rebuilds_on_the_same_port`；既有
  `controlled_upnp_discover_map_renew_and_cleanup_after_revocation` 增加续期四步顺序断言；
  `retry_tests.rs::ordinary_upnp_errors_never_end_the_generation` 增加 `Error::Io(PermissionDenied)`
  一例（host 拒铸 scope 属 `Err`，不得换代）。fixture 新增 `unreadable`（扫描回 501 fault）以产生
  `Ownership::Unknown`，`Fixture::map` 增加 `preferred` 参数。
- **ADR §10-9 的覆盖方式：**`CurrentMapping::ready_deadline(true)` + `next()` 产生真实
  `Event::Expired`，随后测试按 `run()` 的两条语句执行 `publish_info(None)` 与
  `get_mapping(Some(旧 tuple))`，真正走到 `upnp::Mapping::new(preferred = Some)`（真实 HTTP、真实
  铸造、同端口）。`run()` 的 `select!` 派发本身没有在测试里重放，这是与端到端运行之间的已知差距。
- 本轮同样没有运行任何命令（构建/fmt/clippy/测试均未执行）。

## 增量：MappingSnapshot 的实际 MAP 来源

同协议同外部 tuple 的两次成功可由不同 MAP socket 发出；新成功已被网关确认但 Service 尚未发布时，独立 watch 或最新可见 socket 无法与尚未消费的旧成功原子关联。`MappingSnapshot` 新增可选 `mapping_scope`，与 info 和成功序列在同一个 snapshot 发布。PCP/PMP 从实际成功返回的 Mapping 所保存的 MAP socket scope 读取，UPnP 和无来源的旧路径为 `None`；它是来源标签而非授权，`None` 不能作为 Native fallback。发布早于安装 current mapping，故取值来自本次返回的 mapping 而不是旧 current；原发布、计数和安装顺序保持不变。撤回同时清除 scope，序列耗尽仍拒绝成功发布。

公开结构体字段扩展要求 struct literal 显式补 `mapping_scope: None`：父代理已列出 App 的 `announce_tests.rs:743`、`mapping_tests.rs:565`，并已修改 SDK `network_events_tests.rs` 的四处 literal。父代理已同步这些非Native fixture并通过workspace构建/Clippy；外部穷尽literal调用方也需同步。`MappingInfo`、trait、Codec 和依赖不变，不公开协议 getter、不输出 nonce。

父代理确认 seed 的目标 PMP 回归在编译修正后以指定 scope 断言失败（实际全 `None`），不是通过结果。本增量新增 PCP 真实 loopback Service 同 tuple 续租与停止撤销回归；父代理已执行SDK111通过／0失败／2忽略、IGD55单元＋3文档、SDKClippy、最小feature、Windows GNU SDK编译和workspace构建/Clippy，独立源码审查限定SDK source为ACCEPT。PMP/PCP都覆盖A/B未发布时序，停止后scope清空的显式断言在PCP用例，不冒称PMP另有该断言。模拟 binding watch 不代表 Native FD 授权或整体验收。

## 增量：PMP provisional owned 保留

每个既有 mapping task 持有独立有界槽；PMP MAP ACK 后、地址查询前保留 owned clone。Service 在 authoritative join 后优先处理完整返回 mapping，否则接管 provisional，再处理旧 owner。tracked query error 直接交回 Service，先撤 current、snapshot、mapping info 和 legacy address，再尽力 cleanup 与 retry；direct helper 保留原 release。无 ACK 的健康空槽不撤旧有效 lease。

端口／binding／shutdown 和 subscription 替换在首次 listener/cancel/join await 前取出旧 owner并撤全部发布，保留 preferred external；新 owner先清、旧 owner随后，使用同一绝对deadline。activation失败不丢已取出的owner，不启动新任务。过期deadline在构造release future前显式拒绝。poison不恢复，可能无法移交或清除新lease；scope不是权限，清理不承诺wire恰好一次。

父代理保留六类实际回归红测、所有原始失败和同一审查人的三轮BLOCK；追加listener时序定点复核后限定ACCEPT。最新SDK109通过／0失败／2忽略，SDKClippy、最小feature、Windows GNU SDK编译和workspace构建/Clippy通过；ignored未显式执行，单例和子场景不额外加总。IGD55单元＋3文档属于此前独立检查，其源码未变。

受控listener测试使用生产stop与有界task Drop挂起join，不证明实际netlink延迟；activation失败分支仅源码核对。源码与交接机制验收不是Native FD/runtime、Windows App、远端删除或完整D0–D6验收。预算耗尽、丢ACK、poison和强杀仍可残留租约。

## 增量：PCP/NAT-PMP cleanup 来源标签

PCP 与 NAT-PMP 在 MAP 响应验证后保存实际请求 socket 的可选 scope，续租使用新 socket 的值，clone 保留旧值；release 向原 factory 传回被释放 mapping 的值。PMP 在地址查询之前保存，查询失败时 owned cleanup 因此携带新值。默认 socket 与旧 factory 使用 `None`；旧 factory 的默认 scoped 方法忽略 scope，不做来源校验。标签不是权限或 wire 身份，需要 Native 独立检查；包装器须同时转发 scoped 构造和 getter。

新增 loopback 回归源码覆盖新旧 scope、PCP nonce、PMP 地址失败及同端口取消，属于 SDK plumbing 而非 Native FD authority。此前取消诊断 1 通过、SDK 95 通过/2 忽略是增量前基线。本增量父代理已执行 SDK 98 通过/0 失败/2 忽略、IGD all-feature 55 单元及 3 文档通过，SDK/IGD Clippy、最小 feature、Windows GNU SDK 编译和 workspace 构建/Clippy 通过；独立源码审查限定本 SDK plumbing 为 ACCEPT，不关闭 Native FD 草案的 BLOCK。子场景和重复不累加，两个 ignored 未在本增量显式执行。Native 未开放，UPnP 后审；取消时已确认的 provisional lease 仍可能遗留，不能宣称远端清零。

## 显式 lo alias 的受检 binding

SDK monitor 对显式 `lo` binding 新增非 127 IPv4 alias 路径：local 和 gateway 都须是该接口实际持有的精确地址；混合 127 与非 127 地址不接受。原双 127 地址仍按既有 loopback 前缀规则匹配，不要求 gateway 是单独配置的地址。两种 lo 路径都须在同一 netlink 校验轮次证明内核 `lo` 的接口索引、名称、UP、LOOPBACK 和链路类型，以及 local/gateway 两次精确 local route；规则 dump、事件代次和非 lo 默认路由验证保留。校验轮次共享 1 秒、64 KiB 和 128 条消息上限。

此前父代理在 owned namespace 的两个 11/32 alias、无 default route 条件下，真实 ignored 测试到达目标断言并失败；修正后相同 fixture 精确测试通过。当前 SDK 全套 94 通过、2 忽略，两个 ignored exact 分别额外通过，共 96 个不同测试；SDK Clippy、Windows GNU SDK 编译及 workspace 构建/Clippy 通过，独立安全审查限定本 SDK monitor 变更为 ACCEPT；不代表 Native FD 或运行时验收。该 SDK 内核监控不是 Native HostPermit、实际 FD 或 gate 授权。

## 受检 PCP/NAT-PMP wire 视图

新增 `controlled::{pcp_request, pcp_response, nat_pmp_request, nat_pmp_response}` 纯数据视图，不创建 socket、不授予权限或证明 owner。原 IGD controlled 类型仍直接重导出，类型 identity 不变。仅接受固定长度的 IPv4-mapped PCP UDP 子集及 NAT-PMP UDP 子集；包括 THIRD_PARTY 在内的 PCP options 即使合法也被新接口拒绝，旧 SDK decoder 行为不变。非成功响应不能产生成功视图，未来适配层仍应将原始响应交给 SDK 原有错误及 fallback 路径。零 lifetime 和外部端口是 wire 值，不自行判定授权或 cleanup 成功。当前新增纯测试已由父代理执行：SDK 全套 91 通过、1 忽略，另在 owned dummy namespace 精确执行恢复用例 1 通过，共 92 个不同测试；新增 3 项是全套子集。SDK Clippy、无默认 feature 检查、Windows GNU SDK 编译及 workspace 构建通过，独立实现审查限定本纯检视接口为 ACCEPT；不代表 Native I/O、Windows App 或整体计划验收。

## 受控网关 I/O 传输接线

新增 `Client::new_bound_controlled(config, binding, Arc<dyn controlled::Factory>)` 和 `controlled` 模块重导出。PCP、NAT-PMP 与 UPnP 的 probe、创建、续租、重试和 owned release 保留 factory 与 binding，不回退默认 socket；缺少 SSDP 或 HTTP 能力时直接失败。UPnP 复用网关和续租要求 factory 为同一 Arc 且 binding 相同。撤销后的受控 UPnP cleanup 使用原 factory、binding、端口和有期限的 Cleanup 上下文，仅允许有界枚举及匹配 owner 后删除；没有 factory 的释放路径保持原样。宿主必须自行核验实际 FD、目标、字节、期限及可信 owner，factory 和 purpose 均不是授权凭据。

本增量增加真实 loopback SSDP/HTTP 的协议链、factory/binding 不匹配、撤销、无主、外人、拒绝及超时回归源码；当前 SDK plumbing 已完成父代理全套测试及独立限定审查，不代表 Native adapter 或整个计划已完成。枚举最多 128 项、1 秒且可能读取其他 owner；scan/delete 非原子，拒绝、超时或竞争均不能证明远端删除。

`Datagram::recv` 的实现必须检测截断并拒绝；适配层额外拒绝返回长度超过缓冲区，以及非完整 send。新增测试 `controlled_nat_pmp_map_and_owned_cleanup_use_factory`、`controlled_binding_mismatch_never_calls_factory`、`factory_rejection_does_not_fall_back_and_upnp_requires_ssdp`、`controlled_partial_send_and_invalid_receive_length_fail_closed`。测试 provider 只是 loopback plumbing，不是生产授权。

NAT-PMP 的 MAP 响应确认有界租约后先保留 owned mapping；第二次外网地址查询的 guard、send、recv、超时、解码或响应类型失败均在 `RELEASE_TIMEOUT` 内尝试 release，并返回原失败。受控和普通路径共用同一处理；清理被拒、超时、任务取消或报文丢失时无法承诺远端已删除，网关也可能忽略请求的有界租期。

新增 `pcp_map_renew_and_cleanup_keep_owned_nonce_on_both_transports`（受控与默认 PCP loopback）、`nat_pmp_address_failures_release_only_owned_mapping_and_keep_error`（受控解码失败、默认超时、真实超长受控数据报）和 `nat_pmp_cleanup_denial_preserves_address_error`。最后恢复策略修复的验证范围见下节；不能据此开放真实网络或宣称 Native 三协议均已授权。

## 默认客户端丢失映射后的探测恢复

默认客户端已有成功映射撤回后，每次有界 retry 都先探测启用的协议；没有可用协议就等待下一退避，不盲目固定 UPnP 或 PCP。成功 probe 才按既有优先级建图，停用或端口变化时取消恢复 probe。此前从未成功映射的默认客户端仍不自动重试。

首次放行曾按用户授权豁免运行验证；随后用户允许 sudo 自建 Docker 环境。相同产品源码的 Docker 实测为普通 SDK 85/0（1 ignored）、该 exact 恢复用例额外 1/0，覆盖仅 NAT-PMP、默认三协议、PCP+NAT-PMP 三种配置且 gateway 仅支持 NAT-PMP。新的运行契约验收确认原三项 P2 resolved，当前 SDK UDP 为 SCOPED_PASS；历史三轮 BLOCK 与豁免记录不改写。完整证据见 `docs/evidence/connectivity/controlled-mapping-io/002-docker/`，不扩大为真实 NAT 或 Native mapping 验收。

## 映射任务成功计数

SDK `Client::metrics()` 新增固定 `map_successes` 与 `renew_successes` 计数器，分别累计当前端口、binding revision 和 active 围栏仍有效且成功发布的 create / renew 逻辑任务结果；同一外部 tuple 的真实续租也计数。renew 在没有当前 mapping 时退化为 create。取消、丢弃、失权和序号耗尽的结果不计成功。`mapping_attempts` 是启动的 create/renew 逻辑任务数，不是 PCP、NAT-PMP 或 UPnP RPC 数；`mapping_failures` 包含不同阶段和取消/join 情况，不能以两者相减推成功。成功计数不是公网可达性证明，也不意味着网关日后一定保留 lease。

Node 分别统计 enable API 的调用/接受，以及 SDK 任务启动、create 和 renew 成功增量；暂停、绑定换代、停止和统计开关边界推进基线，不补记失权或关闭窗口。不同 SDK 原子计数和授权变化不是跨线程事务，边界采样只能保守归属，不能声称窗口严格原子。失败分类仍混合同步预检、probe 和 mapping task，仅作诊断；冲突仍只表示本地 tuple 不一致，不把所有拒绝解释为端口竞争。

## 映射失败诊断（PM-03）

`MappingSnapshot` 在 `revision`、`info` 外新增 `info_sequence`、`failure` 与 `failure_counts`。这是本地 vendor 的公开 Rust 结构体扩展，仓内穷尽构造已迁移；外部构造者也须补齐字段。只有真正 map/renew 成功推进成功序号，失败保留旧 info 和原序号且不重新通知 legacy `watch_mapping_info`。消费者不得再把每次快照通知中的 Some 当作新续租；Node 只对新成功序号刷新期限。

失败采用 Timeout、Refused、Unsupported、Other 四个固定分类及饱和累计桶；成功或撤回清当前 failure，不清累计历史。latest-value watch 可以合并事件，桶只恢复类别数量，不恢复顺序、阶段或逐条协议详情，也不表示当前仍然失败。probe 保留结构化 Result，静默不推断不支持，普通 I/O 和本地 PermissionDenied 不猜为网关拒绝；不改变协议选择、缓存、生产超时或请求数量。

错误发布同样受捕获端口、当前端口、binding revision、有效状态和 active 围栏保护，取消与过时结果不计分类；非取消 probe join 异常归 Other。Node 按原授权门槛批量消费四桶增量，暂停/discard 消费基线；恢复发布前再次丢弃暂停期最后到达的快照，不用失败通知复活旧成功。成功序号耗尽不回绕，不发布新映射身份。

新增实际 loopback UDP NAT-PMP 拒绝、不支持和静默超时经生产 Client 到 Node 的测试，并保持真实三节点 Relay DATA；它们不替代 stock 路由器兼容性或真实公网验证。字段不含 nonce、凭据和动态错误文本；结构化分类不是额外的密码学网关认证。设计取舍见[映射失败诊断笔记](../../.agents/notes/implemented/architecture/2026-10-31-mapping-failures.md)。

## 跨平台编译修复

Linux 专用的设备绑定实现及其导入增加平台条件；非 Linux 的 bound UDP 在创建 socket 前返回 `Unsupported`，普通未绑定 UDP 路径不变。新增非 Linux 条件回归；本轮仅修复编译，未实测平台网络，未执行构建或测试。

003 已实际通过 SDK owned 51/51（旧49+新增2）、Node mapping-only/combined 各23/23（23 unique）、普通 UID1000 secret 6/6；003 SDK Clippy101原日志保留。004 仅等价修 cfg(test) hex helper 后，SDK all-target Clippy -D warnings、raw parser exact实际1/1与fmt均通过；该1项包含在原51中，不是新增第52项。真实OS事件/FD矩阵与D3 frozen PUT仍未测，不宣称D1完成。

本目录是 crates.io 上 `portmapper 0.20.0` 的 vendored 副本（仓库 <https://github.com/n0-computer/net-tools>，
许可证 MIT OR Apache-2.0），用于 connectivity 网关 lane 的 bound 端口映射。

## 依赖变化

- `igd-next`：由 registry 的 `0.17.0` 改为固定 path `../igd-next`（`=0.18.0`），复用该目录已审查的
  `GatewayBinding`、带绑定的 SSDP/SOAP 传输，以及 `get_generic_port_mapping_entry`。不新增第二个
  “绑定上下文”框架，也不复制网关发现逻辑。
- `socket2`：显式启用 `all` 特性（`SockRef::bind_device` 由它门控），不新增依赖，不使用 `unsafe`。
- 既有 `Cargo.lock` 的 path IGD / Tokio 选择来自父代理生成和验证。本次仅同步本 tree 两份 lock 中 portmapper 对既有 `netlink-sys = 0.9.0`、`netlink-packet-core = 0.9.0`、`netlink-packet-route = 0.33.0` 的 dependency graph 边；清单仅在 Linux target 添加这些直接依赖，没有新增 package/version/checksum，也没有下载或升版。交 executor 用 offline/locked 工具核定。
- 清单 lint：`[lints.clippy] unused-async` 是不再被识别的旧名，已改为 `unused_async`（保留原意图，
  不改 lint 级别）。

## 新增 API（默认路径行为不变）

`Client::new` / `Client::with_metrics` / `Config` / `watch_external_address` 的行为与上游一致：仍然按
`HomeRouter` 找默认出口，仍然在最后一个 client 被 drop 时 abort 服务任务。

新增的只有显式入口：

```rust
let binding = GatewayBinding {
    local_addr: Ipv4Addr::new(192, 0, 2, 10),
    gateway_addr: Ipv4Addr::new(192, 0, 2, 1),
    interface: "eth0".to_string(),
};
let client = Client::new_bound(Config::default(), binding)?; // 失败可处理，不 panic
let info = client.watch_mapping_info();                      // 单槽 watch
client.update_local_port(port);
client.shutdown().await?;                                    // 显式收尾
```

- `Client::new_bound(config, GatewayBinding)`：fallible。创建任何 socket 之前先 `validate()`；只支持
  Linux IPv4 UDP（其他配置直接报错，不做静默降级）；不在 tokio runtime 内时返回错误而不是 panic。
- `Client::shutdown`：只在 bound 客户端上可用，其他情况返回 `BindingError::NotBound`。
- `Client::watch_mapping_info`：`watch::Receiver<Option<MappingInfo>>`。
- `MappingInfo { protocol, transport, local, external, lease, gateway_binding }`：只汇报协议实际告诉
  我们的信息。它**不是**可达性、不是 VERIFIED、也不是“端口已经能从外网访问”。
- `GatewayBinding` 直接从 `igd-next` 重导出，`BindingError` 说明失败原因。
- 没有新增可选配置项、没有引入新的 Peer/Path/Node 结构，也没有自动映射任何端口：把
  `NonZeroU16` 交给 lib 是宿主的决定，映射当前 Mesh socket 的授权检查留在宿主。

## bound 客户端的行为约定

- 出口只看不可变上下文：`local_ip`/`gateway` 来自 `GatewayBinding`，完全绕过 `HomeRouter::new`，
  没有默认路由回退。请求与绑定不一致时在发包前就被拒绝（`binding::check`）。
- PCP / NAT-PMP 的 probe、create、renew、release 全部走同一个 UDP helper；该 helper 用
  `BindOptions::configure_socket` 在**每次 bind/rebind**（含 netwatch 的重绑）上用
  `socket2::SockRef::bind_device` 把 socket 固定到 `binding.interface`，并绑定具体的 `local_addr`。
- UPnP 只在 `SearchOptions` 默认值上赋值（该结构非穷尽，不能用 `..Default::default()`），设置
  `gateway_binding`；复用已知 `Gateway` 时必须携带同一 binding，否则报 `BindingMismatch`，不会改用
  默认或别的网关。

## 生命周期与超时

- 工作队列容量 8；同一个 probe 任务最多 8 个 waiter，超出直接回 `ChannelFull`。
- `procure_mapping` 不会在已有 in-flight 任务时再 spawn 一个；映射结果若属于旧的 `local_port`
  代次不会当成新事实发布。对已取得 `Ok(mapping)` 的结果，会用 `RELEASE_TIMEOUT` 有界尝试 release；
  `update_local_port` 取消旧任务时同理：任务已完成就拿走其 `Ok(mapping)` 并限时尝试 release；任务还在跑才 abort。
  只有网关确认释放成功才可称已释放；响应丢失、release 失败或超时均不可保证回收。已在网关执行而客户端
  未获知的映射无法保证定位，网关也可能忽略 7200 秒请求租期。
- `stop` 与 `deactivate` 走独立 watch 通道并放在 `select!` 的 `biased` 首位，工作队列满或服务正忙
  都不会压住它们。`stop` 是一个**单调**的 `watch<bool>`，不是 `Control` 的一个值：`shutdown` 之后
  任何 `update_local_port` / `deactivate` 都不会把它改回去，服务不可能被复活。
- `Client::shutdown` 在 `tokio::sync::Mutex` 的 guard 内 await 服务的 `JoinHandle`，因此并发/重复
  调用会等**同一次**收尾；handle 在 slot 中借用，只有任务已结束才 take，取消等待 future 也不会 detach。取锁与 join 共用一个绝对截止；超时保留 handle 供再次 join，并以 sticky 失败标记避免后续调用把失败清理报成干净成功。
- 收尾顺序：先清掉 watch 里的旧事实 → 取消并 **join** 子任务 → 限时尽力 release → 服务任务结束后
  `shutdown` 才返回成功。两个被 abort 的 request 子任务没有内部 deadline：abort 之后实际 await 它的
  join，只有 future 真被 drop，join 才结束，因此 `Ok` 之前这些请求 socket 一定已关闭（旧实现用
  `timeout_at` 包 join 并丢掉结果，可在子任务还未 drop 时提前返回成功）。`TEARDOWN_BUDGET`(3s) 现在
  只作为 release 与被丢弃映射清理的预算，不再是整个 teardown 的上界；整体上界仍是调用者
  `SHUTDOWN_TIMEOUT`(5s)，join 装不进去时调用者 abort 服务任务并返回 `ShutdownTimeout`，不把未完成
  的收尾报成干净成功；release 被截断时日志会写明。
- 每次映射尝试有 10s 总超时，单次释放有 2s 超时。
- D1 历史恢复补丁当时仅为 bound 客户端增加自动重试（该增量交付时尚未运行验证）。当前 bound 行为仍是：首次申请、续租、到期重建失败后，在**同一个 Service 任务**内保留一个 timer 槽，不向工作队列追加消息、不 spawn retry loop；250ms 起指数退避，封顶 2s，成功后重置。已有 grant 未到期时沿用原协议/PCP nonce 续租，到期后清除事实并重新探测同一绑定，再申请映射。
- bound 首次申请与重建先走现有 probe，优先 PCP、PMP、最后真实发现的 UPnP，不把“UPnP 开关开启”等同于“路由器支持”。普通 `Client::new` / `with_metrics` **首次失败且从未成功发布映射时**仍保留外部触发语义、不自动重试；但成功发布后因不确定租约撤回映射时，会自动有界重探测和恢复。当前默认客户端恢复及 Docker 验证见本文“默认客户端丢失映射后的探测恢复”与 `docs/evidence/connectivity/controlled-mapping-io/002-docker/README.md`。
- pending retry、未消费的已完成 mapping 结果也算占用单槽，`procure_mapping` 不会覆盖它们或绕过退避。端口变化/停用先清 retry，再取消并 await 旧 mapping/probe；已完成的成功结果仍限时释放。停用前积压的端口更新不能绕过 `Control::Deactivate` 重新申请，只有显式更新把控制状态改回 Run 才恢复。shutdown 的单调 stop 优先于已到期 retry。
- 绑定仍是不可变的 `GatewayBinding`：重试从不选择另一个默认网关，也不跨 WAN。bound Service 现在持有真实 Linux RTNETLINK 监听与累计 revision fence；绑定不再匹配内核时暂停映射与 retry，同一绑定恢复后才走既有 bounded retry。普通 unbound Client 不创建监听，详见下节。

## 真实网络事件与累计栅栏（003 runtime／004 lint已验，OS矩阵未测）

- Linux bound Service 独占一个 netlink-sys/AsyncFd 事件 fd 和一个受管 listener task；AsyncFd 使用已锁两版 Tokio 的非弃用 unsafe register，调用处证明 Socket fd 的独占、稳定生命周期，不压弃用警告。订阅 LINK、IPv4 ADDR/ROUTE/RULE，事件到达先累计 `BindingState { revision, valid: false }`，不依赖消息队列或 None 通知能否被消费。多播按真实 sender/group 识别，不拿通知携带的非零 sequence 当 dump 回包。
- 新增 `Client::binding_state()`、`watch_binding_state()` 与 `watch_mapping_snapshot()`；后者原子配对 `MappingSnapshot { revision, info }`。live binding watch 可 clone、只读、不持有 Service owner；D3 后台每次 PUT 必须直接检查 watcher 未关闭、valid、批准时 revision 仍相同且不为 MAX，不能只等 Node.poll 或 lease deadline。原 `MappingInfo`、watch API 与默认 Client 行为不变；旧 Some 不能当新通知延租。
- 恢复用新鲜 netwatch 接口快照及有界 `/proc/net/route`，精确核对 UP、local IP、interface、唯一默认 GW；LAN 不接受仅同子网。lo 除 UP/已配置前缀外，必须在同 fd 串行对 local/gateway 精确 RTM_GETROUTE 得到对应设备的 RTN_LOCAL；保留地址但删除/替换 local route 不授权，不要求全局默认网关。
- 同 fd、单 pending sequence 的 IPv4 rule dump 先排除非默认 policy routing：只认 local/main/default 三条无 selector 规则，最多三条/64KiB/1s deadline；中途事件使 dump epoch 过期，250ms 后再查。复杂策略路由明确 failclosed，不用 main table 猜实际出口。
- 每轮一个最大64KiB datagram；接收缓冲申请256KiB，无应用层事件队列。kernel sender 校验、截断/ENOBUFS/解码错误/dump中断或超时均终态 failclosed；revision 饱和到 `u64::MAX` 不复活。非 Linux bound 明确返回 `BindingError::UnsupportedPlatform`，不做不安全回退。
- Service 显式传递只读 RequestGuard 至 probe/create/renew；PCP/PMP 每 send、UPnP SSDP/描述/schema/SOAP 及内部 fallback/SamePort 每逻辑请求前检查 live/closed/valid/expected revision/active，bound 缺 guard 拒绝、unbound None 保持。检查通过线性化一个已开始请求，无法召回在途包；后续请求必须重新守卫。结果也核 active 与请求 revision。失效仅允许原有 bounded-owned release；UPnP 仅清除 SDK live guard；受控路径保留原 factory 与期限化 Cleanup 上下文，普通路径使用原有方式，PMP 两步间撤销释放第一步 lease。
- 保留实际 validated revision，在同次 send_modify 比较 epoch 与 active 才写 valid；停用/停止不能被旧验证重授权。binding_state getter 先读 state 再查 closed，最后 valid 值关闭即无效；D3 必须采用同样读序，不能先查 open 再读缓存。
- Service 先撤事实再取消旧 probe/map；请求 revision 不符的晚到成功只尽力 release，不能回灌。deactivate/shutdown 撤事实并 abort/join listener、回收 fd，再走原有清理；caller5s、retained owner、取消安全和 sticky errors 不变。
- `src/network_events_tests.rs` 补 kernel 边界、累计合并、旧 RPC fence、规则拒绝、暂停/恢复、停止与溢出回归。普通 Node 注入 watch 测试仍保留真实 Client，并先等待真实 lo 核验；生命周期 fence 回归不是 OS 事件注入证据。
- 当时源码交付未运行任何测试、fmt、lint 或真实命名空间注入；父代理须用 owned user/netns 验证 IPdel、ifdown、同接口 GW 换/恢复与停止后无新请求，D3 合流后必须实测 Node 冻结而 SDK 已观察真事件时旧批准 PUT 不再增长。设计理由见[正式 note](../../.agents/notes/implemented/architecture/2026-10-29-mapping-binding-invalidation.md)。

## 第一轮独审修复状态

001 原证据不变：SDK 首编译失败实际 0 tests，Node 21 项 8 PASS/13 FAIL，全部失败停在真实 lo 初始化核验；不沿用历史35 PASS。本轮修 cfgtest NetlinkPayload 嵌套、AsyncFd 弃用与 P1/P2 接线，新增受控验证 race、排队/两步 UDP、UPnP 下一 fallback 实 HTTP、BindingState reader 关闭及 Node MAX expiry/pending-resume 回归；当时源码交付执行数为 **0**，所有编译/fmt/lint/测试交 executor。

001 Node 命令在 host 跑，日志没有确切 kernel 拒绝原因，不能静态认定 timeout 根因。mapping-only 应在 owned user/netns（仅 UP lo 与默认三规则）重跑并记录判据，秘密权限用例保持 UID1000；不放行未知 policy、不改13条验收断言。local route 删除而地址仍在、IPdel/ifdown/GW/rule/短暂事件/FD回收及 D3 合流后的冻结 Node/旧批准 PUT 均未实测。IGD 本轮仅加可选 guard，sync/IPv6/默认 Provider 无法兑现时显式拒绝，未新增协议或运行时。

## 002 后的终态停止／canonical-lo 修复（当时未运行，现见003/004验证）

002 保留 FAIL：SDK编译通过、owned49项46 PASS/3 FAIL；Node host/owned各23项8 PASS/15 FAIL，不能归为host额外规则唯一原因。IGD default19/19、aio31/31与Clippy通过，逐RPC guard独审限定接受；本轮不改协议/IGD、清单或锁。

- `lib.rs`/`network.rs` 复用同一原子为 ACTIVE/INACTIVE/STOPPED：shutdown/owner退出写终态，Deactivate的fetch_max不能降级，Run在listener.stop await之后仅CAS(INACTIVE→ACTIVE)；getter/网络验证/逐RPC guard全只认ACTIVE，不覆盖新revision。通道控制的回归同时卡住Run和真实Client.shutdown，验证两边未完成时及恢复分支完成后仍不授权、不发新RPC，owned release与5s生命周期不变。
- 父代理owned raw参考确定canonical三规则有 `FRA_SUPPRESS_PREFIXLEN=0xffffffff`，旧default_rule拒绝它并使state进入MAX。现在仅接纳crate0.33的 `SuppressPrefixLen(u32::MAX)` 禁用sentinel，实际抑制值、FwMark和未知selector仍拒绝，默认三规则不变。`network.rs` 回归保留192B真实dump与两104B单RTN_LOCAL回复：sender sockaddr=0、header pid=client307673，后者不是kernel来源判据；单NewRoute没有Done，不强制reply.table255/scopeHost。netwatch源码并未过滤lo，未为它新增替代查询。
- 仅SDK revision与已disabled Node stop的三个等价饱和点消除manual_saturating_arithmetic；可发布generation的checked耗尽保护未放宽。
- 003 已实际通过 SDK owned 51/51（旧49+新增2）、Node mapping-only/combined 各23/23（23 unique）、普通 UID1000 secret 6/6；003 SDK Clippy101原日志保留。004 仅等价修 cfg(test) hex helper 后，SDK all-target Clippy -D warnings、raw parser exact实际1/1与fmt均通过；该1项包含在原51中，不是新增第52项。真实OS事件/FD矩阵与D3 frozen PUT仍未测，不宣称D1完成。原2s与原失败断言不改，不预授权生产state；真实OS事件/FD矩阵及D3冻结Node PUT仍待后续。

## 租约安全

- PCP / NAT-PMP 收到的 lease 为 0 时直接失败（`ZeroLifetime`），否则续租会变成空转。
- PCP 续租复用旧 nonce，release 用同一个 nonce，因此是修改/删除同一个映射，而不是留下一条孤儿。
- NAT-PMP release 使用映射自身的 transport（不再硬编码 UDP）。
- UPnP：每个 bound client 生成一个随机 128bit 所有权 tag 作为 description。release 与“沿用原外网
  端口”的续租之前，先用现有 `get_generic_port_mapping_entry` 有界枚举（最多 128 条 + 1s deadline）
  核对 internal IP / port / protocol / tag：
  - 只有完全匹配（`Ours`）才删除或复用该端口；
  - 枚举到表尾（`Free`）只当“本轮没看到”，不作为所有权证明，不据此删除，新分配优先走
    `add_any_port` 而不是盲目占用 preferred 端口；
  - 他人（`Foreign`）或无法确认（`Unknown`）时一律不删不覆盖，分别报 `NotOwned` /
    `OwnershipUnknown`。
  - 续租（`renew`）先做一次所有权判定：`Foreign` / `Unknown` 直接失败，**不会**退化成
    `add_any_port` 去申请一个新外部端口（那会把旧租约留在网关上并让外部地址静默变更）；
    `Ours` / `Free` 仍走原有的安全路径。
  - 扫描预算固定 1s，明显小于单次 release 的 2s 预算：扫描不会把 release 的预算吃光，使
    `DeletePortMapping` 根本发不出去。
  - 没有 get-specific API，也没有手写 SOAP。
- 所有权校验是 best-effort：SIGKILL 无法保证释放；残留取决于网关实际租期，UPnP 未核实租期不能承诺何时过期。

## 不伪装的字段

- `MappingInfo.lease`：PCP / NAT-PMP 用响应里真实得到的 lifetime；UPnP 永远是 `None`（路由器不回报
  实际租期，不能把请求的 1h/2h 当成已授予）。
- 不输出 nonce、所有权 tag、密钥或无限长度的 label。
- UPnP 的 `half_lifetime` 仍按请求的 2h 估算续租时机，这是调度用的估计，不是已确认的租约。

## 测试

`src/binding_tests.rs`（`#[cfg(test)]` 内部模块，`cargo test --lib` 覆盖），只用 `127.0.0.0/8` 的
loopback 地址；需要固定端口 5351 的用例各用不同 loopback IP，因此可以并行。没有真实路由、公网或
环境 skip：

- 绑定 socket 的真实 UDP 源 IP 等于 `local_addr`（内核 `SO_BINDTODEVICE` 生效）；
- 未知网卡名创建 socket 真实失败且不回退；
- local/gateway 与绑定不一致时在发包前拒绝；
- `new_bound` 拒绝 TCP 配置、非法绑定，以及在非 tokio runtime 下返回错误；
- NAT-PMP 请求/响应：local/gateway 绑定、external port 与 local 不同时保真、真实 lease、lease=0 拒绝、
  release 保留原 transport 并清零 lifetime；
- PCP 续租与释放复用同一 nonce（stub 只校验请求字节，不冒充真实路由器）；
- UPnP 所有权 tag 随机且长度受限；
- 旧代次已建成的映射会被限时 release（NAT-PMP stub 只能看到一条 lifetime=0 的删除请求，不新增大
  框架）；
- UPnP 所有权判定：`Ours` / `Free` 允许、`Foreign` / `Unknown` 拒绝（未知续租不会去申请新外部端口）；
- 未完成收尾时两个并发 `shutdown` 都不会成功（测试自己拿住 join guard，不靠睡 5s），返回后服务确实
  已结束；
- 收尾时还在跑的 request 子任务不会被报成成功：用 `spawn_blocking` 卡住的 probe 任务（abort 对
  blocking 任务无效）让 join 在 3s 内无法结束，断言 `shutdown()` 返回 `ShutdownTimeout` 而不是 `Ok`，
  且失败时该任务的 Drop 守卫尚未触发；用例最后释放并等它结束，不残留阻塞线程；
- `stop` 之后再 `update_local_port` / `deactivate` 不会把服务重新拉起来（测试把 join handle 拿出来
  等它自己结束）；
- 工作队列打满后 `shutdown` 仍然及时结束、clone 共享关闭、重复 `shutdown` 不报错、unbound 客户端拒绝
  `shutdown`。

新增 `src/retry_tests.rs` 复用上述 loopback stub，新增非平凡分支均有小型回归，已由003执行：

- 网关起初不可用、首次映射被拒绝后恢复，无需再次更新端口；其中一例驱动真实 Service retry timer，其他用例直接触发单槽 deadline，避免长 sleep。
- 续租失败后恢复、到期重建失败后恢复，保留实际返回 external port 与 lease；`CurrentMapping::ready_deadline` 只在测试编译，让现有生命周期事件可立即就绪，不修改生产 timer。
- 单 pending、退避封顶、重复 procure 不产生第二个 mapping、停用取消 in-flight 与 pending retry、积压工作不能复活停用状态、stop 优先于已就绪 retry。
- 错误绑定和不可用网关不向另一个 loopback WAN 发包；普通非 bound Client 从未成功发布映射时，首次失败后不自动重试的正控。
- 这些是确定性 SDK 回归，不替代真实 miniupnpd 的短租约授权、物理续租/到期与 10 轮重启证据；既有失败证据保持不变。

运行需要 `CAP_NET_RAW`（`SO_BINDTODEVICE`）且只有 `lo` 的网络命名空间：

```sh
unshare --user --map-root-user --net sh -c \
  'set -eu; ip link set lo up; exec cargo test --manifest-path vendor/portmapper/Cargo.toml --lib'
```

## 验证状态与范围

以下为既有补丁的历史验收记录，不包含本轮 retry/真实网络事件修复。当时实现代理未运行任何命令、构建、lint 或测试；新增回归、编译和真实矩阵全部交由父代理重新验证，不能沿用下述历史成功作为本轮通过依据。

- 父代理已验证：生产 check、all-targets/all-features Clippy 零警告、依赖审计零漏洞/零告警。原 22 例为 21 PASS + 修正 TCP stub 后单例 PASS；本轮相关 17 例为 16 PASS + 修正旧代删除 fixture 的 UDP opcode 后单例 PASS。保留分段原日志，不伪造一次性全绿结果。
- high 独立复核最终 `ACCEPT_PORTMAPPER_SCOPED`。含并发关闭、单调 stop、旧代回收，以及父补充的“取消 shutdown future 仍保留 join 所有权”回归。
- 实际 Node socket 组件：`mesh-lab/harness/connectivity-gateway.py` 驱动真实 `Node::bind_in_scope`，从 `Node::addresses()` 取得端口，分别经 NAT-PMP、PCP、UPnP 映射到隔离 namespace 中的 miniupnpd 2.3.11；三者成功、关闭确认、观测清除且进程全部回收。UPnP 外部端口与 Node 本地端口不同仍正确保留。
- 原始日志/JSON、源码及二进制 pin 见 `docs/evidence/connectivity/portmapper-bound/`。这是实际 Mesh socket 的库适配组件，不是守护进程自动启用、完整 Mesh 数据传输、M8 策略或公网可达验收；两个公共许可仍 false。
- PCP 的受控真实网关映射已运行，单元级 nonce/续租/释放仍保留原 byte-level stub；UPnP Unknown 分支只做规则级用例与静态接线复核，完整故障矩阵由 D5 执行。
- 正在释放旧代映射时收到 stop 可能接近 5s 上限，超时返回错误；请求已被网关应用但响应丢失时，无法承诺发现/释放未知外部租约。

## 修复：PCP Map 响应带尾部 options 时的 panic

- 缺陷：`src/pcp/protocol/opcode_data.rs` 的 `MapData::decode` 只检查 `buf.len() < Self::ENCODED_SIZE`（36），
  却用 `buf[20..].try_into::<[u8; 16]>().expect("buffer size was verified")` 读取最后 16 字节；opcode 数据
  超过 36 字节时该转换必然失败并 panic，而不是返回 `InvalidOpcodeData`。
- 影响：RFC 6887 允许 opcode 数据后追加 options，正常网关响应即可触发；能向映射客户端 UDP 端口发包的
  任意对端也能用“合法 Map 响应尾部多一个字节”触发。收到该数据报即 panic，属于拒绝服务，不是内存破坏/UB。
- 发现：`fuzz/fuzz_targets/mapping_wire.rs` 在 ASan 构建下命中，最小输入 61 字节（60 字节合法 Map 响应 +
  1 个尾部字节），backtrace 与复现命令见该 lane 的报告。
- 修复：改为 `buf[20..Self::ENCODED_SIZE]`。仍要求至少 36 字节，尾部 options 照旧被忽略，拒绝语义未放宽。
- 回归：`src/pcp/protocol/response.rs` 新增 `test_decode_map_response_with_trailing_options`（36 字节正常解码、
  35 字节仍被拒绝、37/40/100 字节尾部不 panic 且结果与 36 字节一致）；修复前该用例以同一个
  `TryFromSliceError` panic 失败。
- 上游状态：未提交上游（本目录是 crates.io 0.20.0 副本），升级时必须重新评估。

## 增量：响应解码器的 fuzz 可见性入口

动机：适配层的 PCP/NAT-PMP 响应解析位于私有 `protocol` 模块内，仓库外的 `fuzz/` 无法调用，
导致既有 fuzz 覆盖率不含这两个线上解码路径。

- `src/pcp.rs`：新增 `#[doc(hidden)] pub use protocol::Response as PcpResponse`。
- `src/nat_pmp.rs`：新增 `#[doc(hidden)] pub use protocol::Response as NatPmpResponse`。
- `src/lib.rs`：新增 `#[doc(hidden)] pub mod wire { ... }` 聚合上述两处导出。

只加导出与 `#[doc(hidden)]` 标记，`protocol` 模块仍私有，解析函数、长度校验、错误类型和语义
完全未改，也没有放宽任何校验。改动只服务 `fuzz/fuzz_targets/mapping_wire.rs`，不是稳定 API。

## 修复：绑定模式的 UPnP 搜索改用标准多播 SSDP

- 缺陷：`igd-next` 的 tokio 发现（`src/aio/tokio.rs` 的 `discover`）在设置 `gateway_binding` 时把
  `M-SEARCH` 的目标地址从 `SearchOptions::broadcast_address`（默认 `239.255.255.250:1900`）改写成单播
  `binding.gateway_addr:<port>`。只回答多播 M-SEARCH 的 IGD 因此永远发现不了。本目录没有选择单播的
  入口：`upnp::search` 只在 `SearchOptions` 默认值上赋值，单播目标决定完全在 IGD 内部，所以修点在 IGD。
- 真机证据：RouterOS 7.24.4 上 `upnp probe failed: Search`，30s 内 22 次探测、`available=0`；同一个
  `GatewayBinding` 下手工发多播 SSDP 立刻收到 `RouterOS … MikroTik UPnP/1.0` 与 `WANIPConnection:1`。
  见 `docs/evidence/connectivity/real-router/002`。
- 修复：`discover` 不再改写目标地址，绑定与非绑定都发往 `options.broadcast_address`（默认即标准多播组）。
  信任面没有放宽：绑定过滤仍是“`from.ip()` 与 SSDP LOCATION 的 IP 都必须等于 `binding.gateway_addr`”，
  `allowed` 仍被收窄为 `[gateway_addr]`，`validate_location` / `resolve_device_urls` 的既有校验不变；
  发现不了就按既有 `SearchError::NoResponseWithinTimeout` 失败，不回退默认路由、也不使用别的网关。
  `portmapper` 侧源码不需要改动。
- 回归（`vendor/igd-next/src/aio/tokio/binding_tests.rs`，不需要真机）：
  - `gateway_bound_search_multicasts_and_accepts_only_the_gateway`：假 responder 真实加入
    `239.255.255.250` 组并收到 M-SEARCH（源地址仍是绑定的 `local_addr`），绑定网关与外来主机同时回
    `200 OK`，断言只接受 `gateway_addr` 的 device description，外来主机一个 HTTP 请求都收不到。
  - `gateway_bound_search_uses_the_requested_destination`：M-SEARCH 到达调用方指定的目的地（修复前会被
    改写成 `gateway_addr`），之后只有绑定网关地址的应答被接受。
  - `gateway_bound_search_times_out_without_an_answer`：无应答时仍以 `NoResponseWithinTimeout` 失败且
    不发 HTTP；既有 `gateway_bound_rejects_ssdp_responder_outside_binding` 保持“别的地址冒充应答 →
    同样超时失败”的既有错误码。
  - 非绑定路径未变：`gateway_bound_default_none_keeps_upstream_search` 未改。
- 上游状态：未提交上游（本目录与 `../igd-next` 都是固定 path 的 vendored 副本），升级 igd-next 时必须
  重新评估这一处。

## 修复：UPnP 创建 action 的租期参数缺失

创建或续租前检查实际使用的 `AddPortMapping` 或 `AddAnyPortMapping` schema 必须含 `NewLeaseDuration`；偏好端口失败后的 fallback 独立检查，缺少 AddAny 时检查实际回退使用的 AddPort，包括其内部重试。缺失时明确失败，不发送不带租期的创建请求；删除不受影响。假 SOAP 回归覆盖缺失字段、偏好端口及 fallback、冲突和 724 端口重试，以及连接中断。网关仍可能忽略请求租期，因此无法保证实际映射会过期。本轮未执行测试、格式或 lint，须由父代理验证。

## 安全撤回：永久 UPnP 租约 opt-in

`08f38860` 的永久租约 opt-in 已撤回：创建和续租只请求 7200 秒，725 仍失败，不再发送租约为 0 的创建请求；删除操作的零 lifetime 不变。`Config.allow_permanent_lease` 和 `MappingInfo.permanent` 已移除。偏好端口失败后仍按既有行为尝试有界的 `AddAnyPortMapping`。SSDP 多播发现修复不受影响。

撤回原因是请求已被网关执行但响应丢失时，外部端口可能未知，永久条目无法可靠追踪或释放；显式 opt-in 和尽力清理不能消除这一风险。历史 003/004 真机证据仍有效，但不能证明所有历史永久映射已清理，需由网关管理员核查。网关也可能忽略请求租期，故有界请求不保证实际条目必然过期。本次修改及新增 fake SOAP 回归尚未执行验证。

## 历史记录：只接受永久租约的 IGD 的显式回退（现已撤回）

以下仅记录撤回前的实现和验证，不描述当前行为。

- 缺陷：RouterOS 7.24.4 的 IGD 只接受永久租约——`AddPortMapping(NewLeaseDuration=7200)` 返回
  `HTTP 500 / errorCode 725 OnlyPermanentLeasesSupported`，而 `NewLeaseDuration=0` 才 `MAPPED` 并成功
  入站。本目录此前固定请求 7200（`PORT_MAPPING_LEASE_DURATION_SECONDS`），因此真机 UPnP 映射不可用。
  证据见 `docs/evidence/connectivity/real-router/003`。
- 开关语义：`Config::allow_permanent_lease`（默认 `false`，`Config::default()` 亦为 `false`）。只有显式
  打开后，UPnP 才把 725 当成可回退的拒绝。风险写在字段文档里：`NewLeaseDuration=0` 是永久条目，
  没有租约会在崩溃后回收它，只能依赖显式 `DeletePortMapping`/release，属显式 opt-in。
- 判定与次数：只认 `OnlyPermanentLeasesSupported`（`AddPortMapping` 路径）和原始
  `RequestError::ErrorCode(725, _)`（`AddAnyPortMapping` 路径，igd-next 没有翻译该码）。仅 UPnP 的
  `add_port`（偏好外部端口）与 `add_any_port` 两条路径各重试**一次**，同一请求把租约改成 0，不循环、
  不换协议、不换网关。其它错误（如 606）原样返回，不触发回退；回退重试也失败时返回第一次的 725
  错误以保留原因，重试失败只记 `debug`。
- 不变的部分：绑定校验、`check_request`/`RequestGuard` 逐请求检查、bound 客户端的 `Ownership::Ours`
  前置扫描、只复用携带同一 binding 的 gateway、`control_target` 只允许绑定网关地址，全部未改；回退
  只是同一 gateway 上的第二次 SOAP 请求。偏好外部端口失败后仍照旧回落到 `add_any_port`。
- 永久如何表达：`MappingInfo.lease` 仍为 `None`（不伪造数值），新增 `MappingInfo::permanent: bool`，
  仅当实际请求/授予的是 0 租约时为 `true`；PCP / NAT-PMP 恒为 `false`（它们本来就拒绝 0 生命周期）。
  `upnp::Mapping` 记住 `permanent`，续租时直接请求 0，不再先撞一次 725。
- 默认关闭的行为不变：`Config::default()` 为 `false`；`false` 时只走 `Lease::Bounded`，725 与之前一样
  直接成为 `Error::AddAnyPort`，`MappingInfo::permanent` 恒 `false`，请求仍然固定带 `7200`。
- 回归（`src/upnp_tests.rs`，假 SOAP responder，无真机/公网/环境 skip）：
  - `a_refused_bounded_lease_fails_once_without_the_opt_in`：默认 false 时收到 725 → 只发出 1 个
    `AddAnyPortMapping(7200)`，返回的 `Error::AddAnyPort` 仍带着 `ErrorCode(725)` 作为原因。
  - `the_opt_in_retries_once_with_a_permanent_lease`：true 时请求序列为 `[7200, 0]`，成功，
    `info.lease == None` 且 `info.permanent == true`。
  - `the_opt_in_keeps_the_preferred_external_port`：偏好外部端口路径同样只重试一次并保留该端口。
  - `another_refusal_never_asks_for_a_permanent_lease`：606 不触发回退，只发出 1 个请求。
  - `a_nat_pmp_mapping_never_asks_for_a_permanent_lease`：`allow_permanent_lease: true` 时 NAT-PMP 的
    wire 请求仍带非零 lifetime，`info.lease` 是服务器真实值、`info.permanent == false`，其后没有 0 租约
    请求。
- 本轮已验证：`cargo test --locked --offline` 在宿主 55 passed / 3 failed（失败的是 3 个需要 `lo` 的 bound/网络事件/live-retry 用例，本环境已知）；同一个命令在 `unshare --user --map-root-user --net` + `ip link set lo up` 内 58 passed / 0 failed。`cargo fmt --all -- --check` 与 `cargo clippy --all-targets -- -D warnings` 均通过。新增字段是破坏性变更：宿主 `apps/mesh-lab` 里两处 `MappingInfo` 测试夹具已同步补 `permanent: false`。真机结果见
  `docs/evidence/connectivity/real-router/004`（opt-in 后 `permanent=true`、真实公网入站、永久条目被显式删除）。
- 上游状态：未提交上游（crates.io 0.20.0 副本）。升级时需重新评估两件事：本目录的 725 回退，以及
  igd-next 是否已把 `AddAnyPortMapping` 的 725 翻译成 `OnlyPermanentLeasesSupported`（本补丁两种写法都认）。
- 宿主未接线：`apps/mesh-lab` 仍以 `Client::new_bound(Config::default(), …)` 创建客户端，因此这个开关
  目前只存在于库层；在真实 RouterOS 部署上打开它是宿主的显式决定，本轮未改宿主。

## 增量：bound 本地任务退出完成（035）

按用户批准的API v2新增`Client::shutdown_and_wait(&self) -> Result<(), BindingError>`，旧`shutdown`方法体逐字不变。新方法在主slot跨await保留owner，join后close／wait同一tracker；空handle重入继续wait，历史`Err`在受管child future及未领取output析构后原样返回，不改成`Ok`。复用已有`tokio-util`的`rt`能力，无新依赖；unbound tracker为`None`，调用返回`NotBound`。create／renew／probe及listener初建、重建在spawn前登记，私有Task wrapper中output value先于token析构，不新增supervisor。

父已执行新增14项无socket软件测试及SDK／workspace回归；计数、宿主原失败、Feature／Clippy／fmt与fresh candidate3源码审查范围见[035证据](../../docs/evidence/post-audit/035-portmapper-owned-shutdown/README.md)，新提交CI尚待实际核验。真实create／renew／probe使用内存Factory，listener仅验证真实spawn helper两次，不证明kernel重建。

新API无硬退出期限，caller须持续驱动等待future及runtime；不等于逐child join，不证明远端删除、外部Client／Factory或Node主socket释放。Node／正式run／Discovery接线、配置、总预算、Native及A／B复验仍未获批准，整体目标与历史Gate不因本增量关闭。设计见[本地退出决定](../../docs/adr/portmapper-owned-shutdown.md)。
