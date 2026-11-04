# Native UPnP 事务作用域与受控 I/O

状态：**Accepted（设计已采纳；scope 接线已实施，事务与运行验收未完成）**。版本：**恢复规则修订**（锚点不要求当前 `epoch`；
`NoConfirmedAnchor` 是显式可恢复的旧代次结束）。基线：`a8d1e574`，本文涉及的 UPnP 实现与该基线
一致。独立复审已 ACCEPT；父代理按复审条件明确了默认失败关闭、外部 IP 获取和恢复口径。
本文只定接口与语义，不是实施记录，也不得据以声称任何运行层已跑通或 PASS。本文无未决结构项。
复审原文见 `docs/evidence/connectivity/native-upnp/014-transaction-design/review.md`。
历史背景见 `docs/adr/native-upnp-slice.md`。

## 1 目标与不变式

已授权：把 UPnP 修成与 PCP/NAT-PMP 同等强度的受控映射路径——每次 SSDP/HTTP I/O 都在
`HostPermit`、实际 FD、设备、namespace、binding、peer、deadline 上受检；映射事实按
"哪一个映射尝试"记账；发布与清理都要求可核验的归属证据。

本文不动，也要求实施不动：

- 12 字节 DATA ABI；
- `BindingState.valid` 的语义与产生方式；
- `announce_candidate` 的 Observation 门槛，包括 30s 未知租约发布窗
  （`apps/mesh-lab/src/connectivity/mapping.rs::UNKNOWN_LEASE_TTL_MS`，实施时只补注释）；
- 原隔离授权的 `public_dht = false`；公网可达性试验另开 ADR，本文不开启、不预留开关。

若实施中发现必须放宽其中任一项，停止并回到父代理，不在此文里顺手改。

## 2 基线事实（逐条核对过，供实施对照）

| 位置 | 基线现状 |
|---|---|
| `vendor/igd-next/src/common/options.rs` | `RequestGuard` 只有 `check`、`io`、`purpose`；没有作用域字段 |
| `vendor/igd-next/src/aio/controlled.rs` | `Factory::http(binding, purpose, request)` 默认返回 `Unsupported`；`HttpRequest` 带 `target`/`method`/`path_and_query`/`headers`/`body` |
| `vendor/igd-next/src/aio/tokio.rs` | `controlled_request` 校验 binding、绝对 IPv4 target、请求形状，Cleanup 时把 action 限为 `GetGenericPortMappingEntry`/`DeletePortMapping`；发现阶段的两个 GET 也走同一个 `controlled_request`（`Method::Get`、无头、无 body）；`http_with_io` 用一个绝对 deadline 覆盖全部 I/O |
| `vendor/portmapper/src/lib.rs` | `RELEASE_TIMEOUT = 2s`、`OPERATION_TIMEOUT = 10s`、`UPNP_SEARCH_TIMEOUT = 1s`；`Service::request_guard()` 只挂 `binding_tx` 的检查与 `io_factory`；`publish_info` 每次成功推进 `info_sequence`；`mapping_scope` 取自 `Mapping::mapping_scope()`；bound 客户端用 `ownership_tag()` 作为 description；`Event::Expired` 先 `publish_info(None)` 再 `get_mapping(Some((旧 ip, 旧端口)))`；`binding_changed` 只清 `retry_at`/`retry_delay`/`full_probe`，**保留 `retry_external`**，`retry_mapping` 仍把它当 `external_port` 传给 `get_mapping`；`on_mapping_result` 中 UPnP 走的通用失败分支只 `publish_failure` + `schedule_retry`，既不撤 `current_mapping` 也不改 `retry_external`（NAT-PMP 的 `lease_uncertain` 特例不在此断言内；§5 的恢复规则在这里落第二处） |
| `vendor/portmapper/src/upnp.rs` | 请求租期 `PORT_MAPPING_LEASE_DURATION_SECONDS = 7200`；`HALF_LIFETIME = 1h`；归属扫描 `GetGenericPortMappingEntry`，上限 128 条、1s；`is_ours` 只比 `protocol`/`internal_port`/`internal_client`/`port_mapping_description`；`Ownership::{Ours,Free,Foreign,Unknown}`，仅 `Ours`/`Free` 放行；`Mapping::new` 只在 bound + preferred port 时先扫描，`Ours` 才用同一端口，否则落到 `add_any_port`；`renew` 先 `ownership(...).allowed()?` 再复用 `Mapping::new`（因此 `Free` 会换端口、`Unknown` 直接失败）；`release` 用 `RequestGuard::new(期限闭包).with_io(factory).with_purpose(Cleanup{..})` 重建 guard（**作用域不在链上**），扫描 `Free` 直接 `Ok`（不发删除），否则 `gateway.remove_port(...).await?`；`info().lease = None` |
| `vendor/portmapper/src/mapping.rs` | `Mapping::mapping_scope()` 对 `Upnp` 恒 `None` |
| `vendor/portmapper/src/current_mapping.rs` | 续期调度按 `half_lifetime()` 触发 `Renew`，到 `2 × half_lifetime()` 触发 `Expired`（`Expired` 会 `update(None)` 清发布并触发重新创建，旧 `Mapping` 被 drop，不发 release） |
| `vendor/igd-next/src/aio/gateway.rs` | `add_any_port`：有 `AddAnyPortMapping` 时自己随机一个请求端口并只发一次；没有该 action 时退化为 `AddPortMapping` + 随机端口，仅 718 换端口重试，最多 20 次，724 再退化为同端口一次 |
| `vendor/igd-next/src/common/messages.rs` | `format_add_*`/`format_delete_port_message` 按 SCPD 参数表拼字段；`AddAnyPortMapping` 的 `NewExternalPort` 可能不出现；删除请求带 `NewExternalPort`/`NewProtocol`/`NewRemoteHost` |
| `vendor/igd-next/src/common/parsing.rs` | `parse_add_any_port_mapping_response` 只认 `NewReservedPort`；`AddPortMappingResponse` 无端口字段；`714 → RemovePortError::NoSuchPortMapping`；条目解析含 `NewRemoteHost`/`NewExternalPort`/`NewProtocol`/`NewInternalPort`/`NewInternalClient`/`NewEnabled`/`NewPortMappingDescription`/`NewLeaseDuration` |
| `crates/mesh-core/src/native.rs` | `charge_bytes`、`charge_control`、`charge_datagram`（一次调用同时扣字节和 1 个控制对象）；`with_write_budget` 在 syscall 前预留、按实际写入退还未用额度、持锁跨越一次 syscall、回调内不得重入 permit；`Limits.control_objects_per_second` 上限 32 |
| `crates/mesh-core/src/native/mapping.rs` | `check_mapping_target` 已正确覆盖 SSDP（`gateway:1900` 或 `239.255.255.250:1900`）与 HTTP（`gateway:<upnp_http_ports>`），不需要改 |
| `apps/mesh-lab/src/native/mapping.rs` | `Record.external` 对 UPnP 在 `begin` 时直接取请求端口；`UPNP_LEASE_SECS = 3600`；`begin` 拒绝"同 socket 已有未确认记录"；`full_sent` 对非 PCP/PMP 直接 `poison()`；`confirm` 只认 PCP/PMP；`cleanup_with_scope` 的 Upnp 分支只比 `(internal, external)` 与可选 scope；`CAPACITY = 32` |
| `apps/mesh-lab/src/native/mapping/transport.rs` | `State` 有 `socket_serial`、`operation_serial`，**每个 `Factory` 各自从 0 开始**；`Factory::http` 建记录时两次都取 `serial(true)`；`prepare` 不取号，因此不存在可与 `token.socket` 比较的 origin；`http` 不做 `check_scope`、不核 action/端口/lease、不 `charge_*`、TCP 无 `set_device`/`check_device`、`connect` 不在 deadline 内、响应后不重验、Cleanup 传 `scope=None` 且从 `Purpose` 取元组；`mapping_fence` 对 `MappingProtocol::Upnp` 直接 `return None`；`confirmed_fact` 只匹配 `(Pcp, Pcp)`/`(Pmp, NatPmp)`，`show` 因此永远不接受 UPnP 事实；`mapping_protocol(UpnpSsdp) -> Upnp`、`Visible.protocol` 留作将要表示 UPnP 事实的字段 |
| `apps/mesh-lab/src/connectivity/native_mapping_tests.rs` | IGD fixture 的 SCPD 没有 `AddAnyPortMapping`；`GetGenericPortMappingEntry` 永远 713；已有 `maps >= 2 && deletes >= 1` 断言；Upnp 分支等待 `mapping_scope.is_some()` |

结论：**不存在可用的"每客户端 origin"**。`socket_serial` 是每个 `Factory` 私有的计数器，
`prepare` 不取号，`Factory::http` 目前把同一个计数器当 `socket` 和 `operation` 用两次。
旧代次的清理之所以无法命中新记录，靠的是"每个 `Factory` 有自己的 `Policy`、记录不跨
`Factory`"，不是 origin 的唯一性。本文据此改写身份模型（§3），不引入 `State.origin`，也不
引入跨代次单调值。

第二条结论：基线里**没有任何 UPnP 发布路径**，只有 PCP/PMP 有。UPnP 的记录虽然能在
`Policy` 里占一个 `external`（`begin` 直接取请求端口），但 `confirmed_fact`/`show`/
`mapping_fence`/`mapping_scope()` 都不接受它，`Factory::http` 也不做归属证明。本文 §3–§5 里
的 Upnp 分支全部是**拟改**，不得当现状引用，也不得据此声称任何层已跑通。

## 3 事务身份：每次映射尝试一个 host 铸造的 mapping_scope

### 3.1 定义

- **mapping_scope**：一次映射尝试（一次创建或一次续期）的标签，`u64`，由 host 在尝试开始时
  铸造，之后在本尝试的所有 SOAP 请求、产出的 `Mapping`、`MappingSnapshot.mapping_scope`
  以及后续清理中保持不变。
- **operation**：该 `Factory` 内单调递增的请求序号，**每个 HTTP 请求取一次**
  （`State::serial(false)`）。
- 记账用现有 `Token { epoch, binding, socket, operation }`：UPnP 记录的 `socket` 恒等于该尝试的
  `mapping_scope`，`operation` 是该请求自己的序号。

因此：

- 同一次尝试里的多个请求共享 `socket`、各有不同 `operation`；
- 两次尝试（创建、续期、失败后的重试）各有不同 `socket`，即使它们映射同一 internal tuple；
- 跨 `Factory` 的 scope 一律不可比较：`Factory` 的账本互相隔离，旧客户端的清理最多命中它
  自己的账本（通常已被 `revoke`/`prune` 清空），不可能命中新客户端的记录。

scope 只是**标签**，不是授权：authorization 仍是 permit、binding、member、policy、设备与
namespace 检查。

### 3.2 谁铸造、谁核验（最小 API）

- host 独占铸造：
  `Factory::http_mapping_scope(&self, binding: &GatewayBinding, expected_external: Option<u16>) -> io::Result<Option<u64>>`。
  它校验 binding 一致与 `permit.check()`，用与 datagram socket 相同的分配器（`serial(true)`）取号并
  登记进 `State.http_scopes`；不做 I/O、不计字节、不计控制对象。scope 与 UDP socket 号共用一个
  号段，因此任何协议都不会共用同一个 `Record.token.socket`（§4.2）。`expected_external` 决定这个
  scope 的期望事实从哪里来：
  - `None`：首次创建。本 scope 没有前置事实，Add 之前不要求扫描命中。
  - `Some(port)`：续期，以及"带 preferred 端口的重建"。host 在**本 `Factory`、同一
    `GatewayBinding`（同网关）、同一 mesh tuple、未 `superseded`、未过期**的已确认记录里找
    `external == port` 的那一条。**锚点不要求 `token.epoch` 等于当前 epoch**：正常重新授权
    （management version 变更、fence 延长、binding 修订）都会推进 `Policy.epoch`，而记录不会
    随之清空；要求 epoch 相等就等于"一次重授权之后就永远没有续期锚点"。
    找到锚点就铸造，把它的 `description`/`internal_port`/`internal_client`/`protocol`/
    `external` 复制进新 `HttpAttempt.expect`（§4.2；来源是该记录 scope 的 `HttpAttempt.map`，
    缺这份事实的锚点不成立）；找不到就返回 `Ok(None)`（§3.2.1），不降级成"静默无锚点创建"。
    host 不接受 caller 声称的 description 当所有权：`expected_external` 只能指向 host 自己
    确认过的事实（§3.2.2）。
  - 外部 IP 仍由新 scope 自己的 `GetExternalIPAddress` 获取；新 scope 有独立生命周期，不复用
    旧 scope 的证明、期限或 operation。
- vendor 只搬运：`vendor/portmapper/src/upnp.rs` 在创建/续期开始时调用一次，把返回值通过
  `RequestGuard::with_http_scope(scope)` 挂到本尝试使用的 guard 上；`Factory::http` 增
  `scope: Option<u64>` 参数接收它。vendor 不得自行编造 scope，也不得省略。
  时序：创建路径的网关搜索（SSDP + 描述/SCPD 两个 GET）在铸造之前，因此不带 scope；
  `probe_available` 的搜索也一样，永不分配 scope。铸造发生在网关已到手、
  `GetExternalIPAddress` 之前；续期在自己的扫描之前。
- host 每次入口核验：`Factory::http` 对 POST 要求 `scope` 存在、非 0、非 `u64::MAX`、且在本
  `Factory` 的 `http_scopes` 里登记过；否则 `NATIVE_MAPPING_SCOPE_DENIED`，在计费与建连之前
  失败。对 `Method::Get` 要求 `scope` 为 `None`（描述/SCPD 发现），且不建任何记录。
- `http_mapping_scope` 返回 `Ok(None)` 时 vendor 按请求形状分流（§3.2.1）：`expected_external
  = None` ⇒ `Error::MissingHttpScope`，`Some(port)` ⇒ `Error::NoConfirmedAnchor`；两者都是
  fail closed，不降级成无锚点创建。
- 记录里的 scope 与快照里的 scope 必须相等：`Mapping::mapping_scope()` 返回保存的
  `http_scope`，`Visible::matches_origin(scope == Some(token.socket))` 的比较式不变。
- 同一个号在两种用途下都不可重复：`serial(true)` 是唯一分配器，`Policy::begin`（datagram）对
  "已有任意记录占用该号"即拒绝，`upnp_begin` 同样；UPnP 专用的 `upnp_refuse`/`upnp_deleted`/
  `upnp_cleanable` 与 `State::prune` 在按号查记录时只看 `Request::Upnp(_)`，不会拆走或误删
  同号的 PCP/NAT-PMP 记录。`State::withdraw_owner` 保留按号撤回全部协议语义，因为它是
  PCP/PMP 清理路径与 UPnP 删除共用的发布撤回，不因本次收窄而改写 PCP/PMP 行为。

#### 3.2.1 `Ok(None)`、`Err` 与 vendor 的错误映射

`http_mapping_scope` 的三种结果必须能被调用方区分，不能混成一种失败：

| 结果 | 含义 | vendor 侧 |
|---|---|---|
| `Ok(Some(scope))` | 铸号成功 | 继续本次尝试 |
| `Ok(None)` | 当前权限检查通过，但没有可铸的锚点（仅 `expected_external = Some` 的受支持实现） | `Some(port)` ⇒ `Error::NoConfirmedAnchor`；若实现违反契约而对 `None` 返回此值，防御性地报 `Error::MissingHttpScope` |
| `Err(_)` | binding 不一致、permit 拒绝、设备/namespace/期限检查失败、隔离或注册表/预算拒绝；默认实现返回 `Unsupported` | 原样传播（`Error::Io`），既不是 `MissingHttpScope` 也不是 `NoConfirmedAnchor` |

对 `expected_external = None`，受支持的 host 只有铸号成功 `Ok(Some)` 或 `Err` 两种结果；
隔离、`CAP` 耗尽与权限失败均是 `Err`，不存在"无锚点"，不能误触恢复。
默认工厂返回 `Err(Unsupported)`，不把"不支持"解释为一次代次结束。
因此 `NoConfirmedAnchor` 是**结构化、可分类**的错误：
`upnp::Error::NoConfirmedAnchor` 经 `mapping::Error::Upnp` 传到 `Service::on_mapping_result`，
只有它触发 §5 的代次恢复。把权限失败误报成 `Ok(None)` 会让服务把"没被授权"当成"旧映射结束"
并去新建，所以 `Err` 一律不得降级成 `Ok(None)`。

恢复分支按结构化 `NoConfirmedAnchor` 变体判断并单独记录原因。现有聚合失败计数仍可归入
`MappingFailureKind::Other`，不为日志分类新增公共枚举或计数器；测试须同时验证结构化恢复原因
与聚合计数口径，不能用聚合 `Other` 触发恢复。

#### 3.2.2 铸造入口的独立重验；锚点不是授权

铸造入口自己重验**当前**授权，不继承锚点或旧 scope 的任何结论：

- `permit.check()`、实际 FD/设备/namespace；
- `binding` 与本 `Factory` 的 `inner.binding` 一致；
- 与现有 Live HTTP 入口一样，先按当前 member/binding 执行 `policy.refresh(...)`，再检查
  `state.allowed`、`management_current`、`Policy.live` 与 `policy.fence.current_at(now)`；
  不能因 `prepare` 后尚未 tick 而把正常初次铸号误判为未激活。

锚点只回答"这个外部端口在本 `Factory` 的历史里属于我们的 mesh tuple"，它**只**用来决定本次
prescan 拿什么值去比对（复制进 `expect` 的历史 description 等）。它不授予旧代次的发布权、
清理权、Observation 或期限；新记录一律写**当前** `epoch`（`upnp_begin` 取 `policy.epoch`），
旧记录仍是旧 epoch 的记录，`superseded`/`expires`/`publication_withdrawn` 语义不变。旧 scope 的
`DeletePortMapping` 依旧被拒（无新鲜证明、记录不可清理），本文不引入"锚点即清理权"。

`Unknown` 隔离与锚点是两件事：隔离只看**当前** epoch/binding（§4.2），旧 epoch 的 `Attempted`
不是隔离依据，因此旧代次的失败不会把新授权的续期挡死。

### 3.3 为什么取消"每客户端 origin"

只用客户端级 origin 时，同一客户端的不同尝试彼此不可区分：一次失败创建、紧随的重试、旧发布
遗留的清理共享同一个来源，账本只能得出"是这台客户端"。而且基线里根本没有可用的客户端级
origin：`socket_serial` 每 `Factory` 从 0 起，代次（`Policy.epoch`）也每 `Policy` 从 0 起，
两个客户端的 `(epoch, binding, socket)` 可以完全重合。本文改为"每次尝试一个 scope + 每
`Factory` 独立账本"：跨代次不可见由账本隔离保证，同一 `Factory` 内不同尝试由不同 scope 区分。

### 3.4 信任边界与剩余风险

- scope 的铸造权在 host；host 只接受自己登记过的 scope。vendor 若把一个已铸造的旧 scope
  挪给新请求，影响的仍是同一客户端自己的账本，且"每 scope 最多一条当前记录"与请求/响应元组
  核对会让这种挪用失败或被当成同一次尝试，不构成提权。
- 扫描后删除的**顺序**仍是 vendor `release()` 的属性；host 不跨请求保存"这次事务里扫过
  `Ours`"的状态，而是要求删除请求自带一个**同 scope 的新鲜归属证明**（§4.3）。因此"先扫描
  再删除"是 host 强制的证据条件，而不是可称为 host 强制扫描顺序的证明。
- 网关可能不遵守请求租期（§7.3）：host 从不声称条目已删除或已过期，只声称自己的发布与清理
  权利。

## 4 请求、授予与归属证据

### 4.1 请求端口、授予端口、外部地址

`UpnpRequestView` 拆成：

```text
Search
Map { internal_port: u16, requested: Option<u16> }
Delete { external_port: u16 }
```

（仍是 `Copy`；description 等长文本放在 §4.2 的尝试事实里，不进 `Token`/`Request`。）

| action | 授予端口 |
|---|---|
| `AddAnyPortMapping` | 只认响应体 `NewReservedPort`；缺失、0、不可解析 → 本次不授予 |
| `AddPortMapping` | 响应无端口字段，授予 = 请求体 `NewExternalPort`；该参数缺失 → 不授予 |

- `Record.external` 只在 host 从实际响应里确定授予端口、并且随后拿到同 scope 的归属证明后
  写入（§4.3）；`upnp_begin` 不再“请求端口即拥有”。
- 外部 IP 只认同一 scope 内 `GetExternalIPAddress` 200 响应解析出的 IPv4，必须单播；不采用
  vendor 上报的 `MappingInfo`。

### 4.2 每个 scope 一条尝试记录 + 一份尝试事实

两条数据在 Add 之后必须成对存在：**有记录就必有对应的尝试事实**，缺任一方就 fail closed
（不发布、不清理）。尝试事实也可以单独先存在（铸号到 Add 之间，见下），那时它只是墓碑。

- `Policy` 账本：每个 scope **最多一条当前记录**（`token.socket == scope`），承载
  `request`、`token.operation`（**该 scope 的 Add 请求的 operation**）、`sent_at`、`external`、
  `expires`、`superseded`、`publication_withdrawn`；
- `transport.rs::State.http_scopes: BTreeMap<u64, HttpAttempt>`：承载该尝试的 wire 事实
  `{ minted, expect: Option<{ description, internal_port, internal_client, protocol, external }>,
  external_ip: Option<Ipv4Addr>, map: Option<{ internal_port, requested, description,
  operation }>, granted: Option<u16>, proof: Option<(u16, Instant)> }`。`expect` 只在
  `expected_external = Some(port)` 铸造时填写（§3.2），是 Add 之前扫描的锚点。

后续的 `GetExternalIPAddress`/`GetGenericPortMappingEntry` 不建账本记录，也不得改写记录的
`token.operation`：`Visible`、`MappingFence` 比较用的 token 永远是 Add 那个。

新增的账本转移（`apps/mesh-lab/src/native/mapping.rs::Policy`）：

| 入口 | 语义 |
|---|---|
| `upnp_begin(token, request: UpnpRequestView, description, binding, now)` | 建 `Reserved` 记录（`sent_at = None`、`external = None`、`expires = now + UPNP_LEASE_SECS`）；`token` 由调用方按已观测的 binding 铸造，携带 `socket`（= scope）、`epoch`（= 当前 `policy.epoch`）、`binding` 与 Add 的 `operation`；`request` 携带 `internal_port`/`requested`。入口仍重验 `policy.current`（epoch/live/binding/valid/fence）、`scope` 非 0/非 `u64::MAX` 且当前无记录、`operation` 大于 `last_operation` 且不是 `u64::MAX`，`description` 非空且 ≤ 64 字节、`internal_port == mesh_port`、`requested != Some(0)`。锚点来自哪一代都不影响。同 tuple 的 `Unknown` 隔离在铸号时已经判过（见下），这里不重复也不新增记录 |
| `upnp_sent(scope, now)` | `connect` 成功之后、写出之前调用：置 `sent_at`，`expires = now + UPNP_LEASE_SECS`（从**最早可能的发送时刻**起算）。已置则不延后、也不重写 |
| `upnp_refuse(scope)` | 明确拒绝（`718`/`724`/`725`/`728`/`605`/`606` 这类可解析 fault）：移除该 scope 的 `external == None` 记录，保留 `HttpAttempt` 的 `expect`/`proof`/`minted`，允许同 scope 重试（换端口或换 action 形状）；不新增记录、不延长旧记录的期限 |
| `upnp_grant(scope, external, now)` | 只在同 scope 新鲜证明命中、且该证明晚于 Add 响应被处理之后调用：写 `external`；`expires` **不重新起算**（沿用 `upnp_sent` 的 `sent_at + 租期`，postscan/grant 不得把它延长成"确认时刻 + 60s"）；把同一 internal tuple 的其它记录置 `superseded` |
| `upnp_abandon(scope, now)` | 已建连后的失败/取消（含 future 被 drop）：`sent_at` 已置则保留为 `Attempted`（`external = None`，`expires` 不延长），否则移除记录 |
| `upnp_cleanable(scope, external, now)` | `external == Some(external)`、未 `superseded`、未过期；调用方还必须持有同 scope 的新鲜证明（§4.3 用途 2），才可发 `DeletePortMapping` |
| `upnp_deleted(scope)` | 移除记录：删除请求 200，或扫描到 `Ours` 后删除返回 `714` 的竞态防御分支 |

注册表项与 `Policy` 记录的生命周期只在一个方向上绑死：**有记录必有注册表项**（同一临界区里
增删），**注册表项可以先于记录存在**。铸号到 Add 请求之间的窗口里只有注册表项；单独存在的项
只是墓碑：不发布、不隔离、不可清理。反过来缺记录就不发布、不清理；Add 自己才建记录（§4.4），
所以"缺记录就不发 Add"不成立。

- 清理点：每次 `http_mapping_scope` 与每次 `Factory::http` 入口先 `prune`，移除过期
  `HttpAttempt` 及其 `Policy` 记录。
- 容量：注册表 `CAP = 32`，每次入口 `prune` 之后判定。正常续期（10s 一次、60s 窗口）算下来约
  ≤7 条，但这只是稳态算术，**不是**上界：失败风暴下重试按 250ms→2s 退避、每次在铸号后失败，
  一分钟就能铸出约 30 条墓碑并把注册表推到 `CAP`。因此把注册表当**带自愈的节流**：
  - 达到 CAP 时 `http_mapping_scope`/`Factory::http` 直接拒绝（fail closed，`Err` 而不是
    `Ok(None)`，§3.2.1），不淘汰未过期项；
  - 拒绝是暂时的：每次入口都 `prune`，最早一项到期（≤60s）就重新可铸，所以 CAP 只延后，
    不把续期永久挡死；
  - CAP 拒绝不涉及锚点（锚点是 `Policy` 记录，不是注册表名额），也不影响已授予记录继续发布、
    清理到自己的 `expires`。
- `Attempted` 与墓碑都计入 CAP；两者都不构成所有权。
- 未知隔离在**铸号之前**判：若本 `Factory` 存在另一 scope 的未过期 `Attempted` 记录
  （`sent_at.is_some()`、`external == None`、未 `superseded`）且映射同一 mesh tuple，
  `http_mapping_scope(_, None)` 直接拒绝。这样高频重试既不会铸号，也不会灌满注册表。
- 隔离只在**同 epoch / 同 binding / 同网关**上下文内生效：`Policy::revoke`（epoch++）之后旧
  `Attempted` 不再是隔离依据，换 binding 也不继承；跨代次不会被旧 `Unknown` 挡死。这与锚点
  查找是两条规则：锚点不看 `epoch`（§3.2），隔离看 `epoch`，不要合并判定。
- 已铸 scope 但未发 Add（例如描述/SCPD 之后失败）：只按 `minted + UPNP_LEASE_SECS` 到期释放，
  不建记录、不隔离、不发布，不构成任何所有权；“到期”是它唯一的释放路径。

`Policy::begin` 不再接受 UPnP（HTTP 只走 `upnp_begin`）；`cleanup_with_scope` 的 Upnp 分支删除，
UPnP 删除由 `upnp_cleanable` + 新鲜证明决定（§4.3）。PCP/PMP 的 `begin`/`full_sent`/`confirm`/
`cleanup_with_scope` 与相关回归测试不变。

### 4.3 归属证明（host 解析，非 vendor 自述）

host 在 `Factory::http` 里自行解析实际请求/响应，形成**同 scope 的短期证明**：

- 期望事实只有两个来源，二选一：
  - 首次创建：本 scope 自己的 `Add*` 请求 body（`NewPortMappingDescription`/
    `NewInternalClient`/`NewInternalPort`/`NewProtocol`/external）；
  - 续期与带 preferred 端口的重建：铸造时从锚点记录复制进 `HttpAttempt.expect` 的那组值
    （§3.2）。续期在自己 Add 之前就扫描，用的是 `expect`，所以不存在“新 scope 还没有 Add
    事实就没有东西可比”的循环。
- 来源：`GetGenericPortMappingEntry` 响应必须能解析出
  `NewExternalPort`/`NewProtocol`/`NewInternalPort`/`NewInternalClient`/`NewRemoteHost`/
  `NewEnabled`/`NewPortMappingDescription`；
- 匹配条件：`NewProtocol == UDP`、`NewInternalClient == mesh.ip()`、
  `NewInternalPort == mesh.mesh_port`、`NewRemoteHost` 为空、`NewEnabled == 1`、
  `NewPortMappingDescription` 与期望事实相等、`NewExternalPort` 等于期望 external
  （创建时等于请求/授予端口，续期时等于 `expect.external`）；
- 命中即写 `proof = Some((external, now))`，有效期 `UPNP_OWNERSHIP_PROOF_TTL = 5s`；
- `Free`（扫到 713）、`Foreign`、`Unknown`（扫描错误、超时、索引超过 128）都不构成证明。
- 文本比较的对象是**解码后的文本值**：XML 实体（`&amp;` 等）已经还原，比较的是解析结果，
  不是转义后的 wire 形式，也不是前缀/子串/正则匹配。`ownership_tag()` 是 `pm-<32 hex>`，
  当前没有需要转义的字符，但实施不得据此改用子串比较。

`UPNP_OWNERSHIP_PROOF_TTL = 5s` 是**门**，不是整个归属窗内每时每刻的条件：

1. **授予门**：`upnp_grant` 只接受 5s 内的证明，且该证明必须晚于 Add 响应被处理。Add 发出时
   该 scope 已有的 `proof` 一律作废，postscan 必须重新扫描；prescan 结果不得直接用于授予。
   响应后的 Live 重验（§6.4）必须在 `upnp_grant`/`show` **之前**完成，并且同 scope 的
   `GetExternalIPAddress` 已给出有效外部 IP；失败时只保留同 scope 的事实，不发布、不派生清理权。
2. **删除门**：`DeletePortMapping` 发出前 5s 内必须有同 scope 的新鲜证明（§4.4）。

发布后的有效期取 `record.expires`（`MappingFence::deadline` 已是这个语义），不要求 60s 归属
窗内每秒都有新鲜证明。

若采用 vendor 自己的顺序证明作为信任边界，就不能称 host 强制证明；本文不采用它。

### 4.4 每次事务的核对内容

`Factory::http` 不信任 `Purpose`，从实际请求/响应重建事实。字段要求按 action 分类；不能对查询和
删除要求映射请求的字段（`format_get_external_ip_message` 根本没有 `New*` 参数，
`formate_get_generic_port_mapping_entry_message` 只有索引，`format_delete_port_message` 只有
三个字段，而且三者都按 SCPD 过滤）：

| action | method / scope | body 必填 | host 账本入口 | 响应与 errorCode |
|---|---|---|---|---|
| 描述、SCPD | `Get`、无 scope、无 body | 无 | 无：不建 scope、不建记录（仍按 §6.1 计 1 个控制对象） | 只解析 URL/SCPD；失败就是失败，不改账本 |
| `GetExternalIPAddress` | `Post`、scope 必须已铸造 | 无参数 | 只写同 scope 的 `external_ip`；不 `upnp_begin` | 响应必须解析出单播 IPv4，否则不写；`606` 视为未取得地址，记录与 `expect` 不变 |
| `GetGenericPortMappingEntry` | `Post`、同 scope | `NewPortMappingIndex` | 按 §4.3 与期望事实比对，命中才写 `proof`；不 `upnp_begin`、不改写 Add operation | 713 ⇒ `Free`；其他 fault/超时/索引过预算 ⇒ `Unknown`；两者都不构成证明 |
| `AddPortMapping` / `AddAnyPortMapping` | `Post`、同 scope | `NewProtocol`=UDP、`NewInternalClient`=mesh ip、`NewInternalPort`=mesh port、`NewLeaseDuration`=60（exact60，见下条）、`NewPortMappingDescription` 存在；`AddPortMapping` 还必须有 `NewExternalPort`，`AddAnyPortMapping` 不要求 | `upnp_begin(scope, 本次 Add 的 operation, …)`；`connect` 成功后 `upnp_sent(scope, now)` | 200：按 §4.1 定授予端口，等 postscan；`718`/`724`/`725`/`728`/`605`/`606`：明确拒绝 ⇒ `upnp_refuse(scope)` 释放 pending，同一 scope 允许换端口/换形状重试；其他 fault、IO 失败、超时、取消：`upnp_abandon` |
| `DeletePortMapping` | `Post`、同 scope | body 的 `NewExternalPort`/`NewProtocol`；`NewRemoteHost` **若出现必须为空**（SCPD 未声明时缺失不算失败）；**不**要求 `NewInternalClient`/`NewLeaseDuration` | 先核 `upnp_cleanable(scope, external, now)` 与 5s 内同 scope 证明（§4.3），再发请求 | 200 ⇒ `upnp_deleted`；`714` ⇒ 同（仅限“扫描到 `Ours` 后条目消失”的竞态防御）；其他 fault ⇒ 不移除记录、不派生清理权 |

其余共同规则：

- method 与 scope：`Get` 必须无 scope、`Live`、target 在 `upnp_http_ports` 内，只做
  permit/binding/namespace/device/target/budget 检查，**不建记录**；`Post` 必须有已登记 scope。
- action：取 `SOAPAction` 头 `#` 之后的名字，且请求体根元素与之匹配；`Live` 允许
  `GetExternalIPAddress`/`AddAnyPortMapping`/`AddPortMapping`/`GetGenericPortMappingEntry`，
  `Cleanup` 允许 `GetGenericPortMappingEntry`/`DeletePortMapping`。
- 映射声明的 transport 是 `Udp`（当前只授权 UDP）。SCPD 未声明 `NewLeaseDuration` 或
  `NewPortMappingDescription` 时，Add* 的必填字段不成立，host 拒绝该 Add，该网关因此不可证明、
  不发布也不续期（§7.2）。
- 删除元组只从 **body** 解析 `(external, protocol, remote_host)`；`Purpose` 只作上界：
  `internal_port` 等于记录的内网端口，`external_port` 等于实际 `NewExternalPort`，`nonce` 为
  `None`，`NewRemoteHost` 若出现必须为空（未声明时不得因缺失判失败）。
- 每个 `Add*` 与每个扫描请求各计 1 个控制对象（§6.1）；一次请求就是一个控制决策。
- **exact60 租期 profile**：受控 host 只接受 `NewLeaseDuration` = 60（`UPNP_LEASE_SECS`）。归属
  窗口固定由最早发送时刻起算 60s（§5、§7），不按请求缩短也不延长；若接受更短的请求租期，
  host 会在网关条目已被回收后仍声称拥有该端口，因此 59/5/0/61 等一律拒绝该 Add（fail closed，
  不降级成"按更短窗口记账"）。本 profile 不提供任意租期支持，也不扩大 Core 配额。

## 5 状态与转移

| 概念状态 | `Record` 表示 | 可发布 | 可清理 |
|---|---|---|---|
| `Reserved` | 存在，`sent_at = None`，`external = None` | 否 | 否 |
| `Attempted`（含 `Unknown`） | 存在，`sent_at = Some`，`external = None` | 否 | 否 |
| `Granted` | 存在，`external = Some`，**授予时**同 scope 有新鲜证明 | 是，到 `record.expires` 为止（不要求每秒都有新鲜证明） | 是（未 superseded、未过期、permit 未关，且删除前 5s 内有新鲜证明） |
| `Superseded` | `Granted` 且 `superseded = true` | 否 | **否，一律** |
| `NotSent` / `Refused` / `Deleted` | 记录已移除 | 否 | 否；`714` 只是竞态防御 |

边界规则：

- **未发送**：连接建立之前的失败（binding/scope/设备/target/budget/connect 被拒）移除记录，
  不留任何所有权（`drop` guard 在未 `upnp_sent` 时直接移除）。
- **可能已写出**：`connect` 成功后不论后续如何，一旦调用 `upnp_sent` 就按"可能已写出"处理——
  超时、IO 错误、future 被 drop、响应不可解析都停在 `Attempted`。期限从**最早可能的发送时刻**
  起算：`expires = sent_at + 请求租期`（本 profile 恰为 60s，§4.4）；grant、postscan 与响应重验
  都不得用确认时刻重新延长成"确认 + 60s"。`Attempted` 不发布、不可清理，并在**同 epoch/binding** 内隔离同一
  mesh tuple 的新建（铸号前就已拒绝，§4.2），直到这个有界期限到期。这样服务沿 250ms→2s 的
  重试不会造成重复映射；代价是一次丢响应可能让新映射最长 60s 不可用（fail closed，接受）。
  不设"证明出现即恢复"：隔离期内同 tuple 的新 Add 被拒，新 scope 永远拿不到 map 事实，那个
  分支没有调用路径。
- **明确拒绝**：可解析的 SOAP fault（`718`/`724`/`725`/`728`/`605`/`606`）是明确拒绝，移除
  该 scope 的 pending 记录（`upnp_refuse`），同一 scope 允许换端口/换形状重试；`714` 只在
  删除上且仅限竞态分支。
- **取消**：HTTP future 被 drop 即取消 I/O；`transport.rs` 的 drop guard 负责 `upnp_sent`
  之后调 `upnp_abandon`（连接前直接移除）。
- **创建成功不等于拥有**：`Add*` 200 后必须再扫得 `Ours` 才写 `external` 并发布，而该 postscan
  必须晚于 Add 确认（prescan 的证明已在 Add 发出时作废）；`Free`/`Foreign`/`Unknown` 不发布、
  不删除，只能等网关自己的租期。这里接受"不可枚举、缺 description/lease 参数或索引超预算的
  网关无法发布 UPnP"（§7.2），不回退到未证明的映射。
- **续期与带 preferred 端口的重建都不迁移端口**：这条对两条路径同时生效，判定条件是
  "controlled（有 factory）且 `preferred_port == Some`"：
  1. `Mapping::renew`；
  2. `Mapping::new` 的 `preferred_port` 分支。
  两者都必须：铸号时带 `expected_external = Some(port)`（拿不到锚点时本次尝试报
  `NoConfirmedAnchor` 失败，**不**在这里换端口）；先执行本 scope 的 `GetExternalIPAddress`，
  再扫描，结果为 `Ours` 才发 `AddPortMapping` 同一端口，随后 postscan 确认。
  `Free`/`Foreign`/`Unknown` 一律直接报错：
  **不调 `add_any_port`、不换端口、不刷新 Observation**。 这覆盖了完整调用链
  `CurrentMapping::Event::Expired` → `lib.rs::run` 的 `publish_info(None)` +
  `get_mapping(Some((old_ip, old_port)))` → `Mapping::new(preferred = Some(old_port))`：
  `lib.rs`/`current_mapping.rs` 不需要为此改语义，但前提是契约如上（否则 `Free` 会落到
  `add_any_port`，换端口并把旧条目留到网关租期）。`Event::Expired` 那个分支丢弃旧 `Mapping`
  时并不 release，旧条目也只能等它自己的租期，本文不声称它已删除。
- **必改的 `lib.rs`，两处（否则"不迁移"会变成"永远建不起来"）**：
  1. `binding_changed` 现在只清 `retry_at`/`retry_delay`/`full_probe`，**保留 `retry_external`**；
     于是换 binding 后 `schedule_retry` → `retry_mapping` → `current_mapping.external()` 为
     `None` → `get_mapping(Some(旧 tuple))` 仍然带旧端口走 `preferred = Some`。binding 修订
     变化后应从首次创建开始，而不是先去锚定上一修订的映射或等待一次 `NoConfirmedAnchor`
     恢复。因此 `binding_changed` 必须清 `retry_external`，让新 binding 走 `preferred = None`。
     这里的边界是 binding，不是 epoch；同 binding 的正常重新授权仍可用历史归属线索。
     不论哪条恢复路径，均不声称旧远端条目已删除。
  2. `on_mapping_result` 的失败分支现在只 `publish_failure` + `schedule_retry`，既不撤
     `current_mapping` 也不改 `retry_external`；而 `retry_mapping` 只要
     `current_mapping.external()` 是 `Some` 就继续 `renew_mapping` 旧对象。所以 `lib.rs` 的
     第二处改动是 `NoConfirmedAnchor` 的恢复（见下一条）。
- **旧代次结束（`NoConfirmedAnchor`）是可恢复事件**：`Mapping::renew` 与
  `Mapping::new(preferred = Some)` 拿不到锚点时（§3.2.1 的 `Ok(None)`）**不得**在内部
  `add_any_port` 换端口，而是让结构化的 `upnp::Error::NoConfirmedAnchor` 经
  `mapping::Error::Upnp` 传到 `Service::on_mapping_result`。只有这个错误触发一次显式代次切换：
  1. 撤旧 `current_mapping`（走既有的 `withdraw_mapping()`：`publish_info(None)` +
     `current_mapping.update(None)`）；
  2. 把 `retry_external` 置 `None`；
  3. 走既有 250ms→2s 有界退避重新 `get_mapping(None)`，即 `preferred = None` 的首次创建。
  只清 `retry_external` 而保留 `current_mapping` 不够：`retry_mapping` 见
  `current_mapping.external()` 仍是 `Some` 会继续 `renew_mapping` 旧对象，永远不再铸无锚点的
  新代次。恢复是**显式新建代次**：可以拿到新外部端口；不沿用旧 scope、旧 Observation、旧清理权
  （旧记录仍不可清理，也不调 `release`）。服务记录原因（`publish_failure` + 一条说明代次结束的
  日志），并**不承诺旧远端条目已删**（§7.3）。其它错误一律不触发这条恢复、也不清
  `retry_external`：`Err` 类权限/设备失败、`MissingHttpScope`、超时，以及续期路径上的
  `Free`/`Foreign`/`Unknown`（`NotOwned`/`OwnershipUnknown`）都按"不迁移"失败关闭，
  不得静默迁移。`current_mapping` 为 `Some`（续期失败）与为 `None`（`retry_external` 带
  preferred 的创建失败）两种起点都必须恢复。
- **续期成功即换代**：新 grant 把同一 internal tuple 的旧记录置 `superseded`；旧 scope 的删除
  一律被拒（`superseded` 无清理权），这正是保护新映射——同 tuple 的 `DeletePortMapping` 会把
  新条目一起删掉。旧网关条目等它自己的租期（≤60s）过期；本文不引入"旧端口特殊删除权"。
- **容量与隔离上界**：一个 Node 只有一条映射语义（单个 UDP socket）。正常续期每 10s 一条
  60s 记录，稳态约 ≤7 条；失败风暴能在几十秒内把墓碑推到 `CAP = 32`（算术与自愈见 §4.2）。
  被拒的请求在铸号与建记录之前就失败，不会累积占容；达到 CAP 时 `http_mapping_scope`/
  `Factory::http` 直接拒绝（fail closed），每次入口 `prune` 后自愈，不淘汰未过期项。
  `Attempted` 不是"未确认的唯一槽"：它只按同 epoch/binding 的 internal tuple 隔离，有 60s 硬
  上限，同 `Factory` 的其它 tuple/协议不受影响，跨 epoch 也不生效。锚点查找不看 `epoch`
  （§3.2），隔离看 `epoch`，两者不要合并判定。
- **删除**：同 scope 新鲜证明 + 实际 SOAP 元组与 `Purpose` 上界一致才放行。**没有新鲜证明就
  不发 `DeletePortMapping`**，包括重复清理：第一次删除后（`upnp_deleted`）再 release 因无证明
  被拒，vendor 侧在扫描为 `Free` 时直接 `Ok` 而不发 HTTP；两者加起来意味着"重复删除最多是一个
  本地成功，不是一次远端删除"。`Free` 下 vendor 的 `Ok` 不是 host 证明：`Free` 表示"扫描没看到
  这个端口"，既可能已删、也可能只是没枚举到，host 只按规则撤回记录或等 `expires`，不写
  "remote deleted"。`714` 保留为竞态防御分支（扫描到 `Ours` 后条目消失），不承担幂等语义；
  不承诺重复 release 必经 HTTP。绑定 `controlled` 客户端才是本文范围：非 bound 客户端根本不扫，
  也就拿不到证明，host 必然拒删（`lib.rs::release_discarded` 把它折成一条 debug 日志——这是
  已知残留风险，不要读成清理成功）。
- **清理权与成员撤销**：清理不要求 `state.allowed`、`management_current`、`policy.current`
  （成员撤权后仍要收尾），但必须 `!policy.terminal`、记录可清理、permit 未关，且设备/
  namespace/target/deadline 与账本核验通过（§6.4）。

## 6 记账与受控 I/O

### 6.1 控制对象与字节

- 每个 HTTP 请求在**建连之前**计 1 个控制对象（`charge_control(1)`）：一次请求就是一次控制
  决策。扫描的每一条 `GetGenericPortMappingEntry` 是独立请求，各计 1 个；128 只是协议上限，
  不是配额承诺——索引超过剩余预算的扫描请求会被拒绝，扫描因此得到 `Unknown`。
- 读取与写入按真实 I/O 计字节，`charge_datagram` 不用于 TCP。
- 写入：实现一个 `AsyncRead + AsyncWrite` 适配器交给 `http_with_io`。`poll_write` 先
  `poll_write_ready`，就绪后调用
  `permit.with_write_budget(buf.len(), || stream.try_write(buf))`；`try_write` 返回
  `WouldBlock` 时转成 `Poll::Pending`（必须已注册 waker，不能把 `WouldBlock` 当错误抛给
  hyper）；预算 `Err` 时 `permit.close()` 并返回 `PermissionDenied`。按 `buf.len()` 全额预留
  会对部分可写保守拒绝，这是可接受的。
- 读取：`poll_read` 在 `poll_read_ready` 之后读，按实际字节 `charge_bytes(n)`；超额立即
  `permit.close()` 并返回错误（与 UDP 的 fail-closed 形态一致）。
- 每次 HTTP 请求 `acquire_connection()` 一次，句柄随 stream 生命周期释放。

### 6.2 socket、设备、namespace、peer

HTTP 用 TCP，按 UDP 路径的同等强度：

1. `TcpSocket::new_v4()`，`bind(mesh.ip():0)`；
2. `set_device(fd, device, interface)`，再 `check_device`（名字与 index 都核）；
3. `observed_mesh()`（`permit.check_socket_namespace` + `mapping_for_mesh`），随后用
   `native::check_socket_namespace_fd` 把**实际 TCP fd** 的 `SO_NETNS_COOKIE` 与刚证明的
   observer、以及新建 socket 的锚点三方比对；cookie 只与 cookie 比，不当 namespace inode 用；
4. `check_mapping_target(Upnp, Tcp, request.target)`（网关同址 + `upnp_http_ports` 之一）；
5. `O_NONBLOCK` 与 `FD_CLOEXEC` 复核；
6. `connect(target)` 后核对 `peer_addr() == target`、`local_addr().ip() == mesh.ip()`；
7. `binding != inner.binding` 在任何阶段都拒绝。控制 URL 不出网关由 vendor 的
   `control_target` 与 host 的逐请求 target 检查共同保证。

### 6.3 deadline

一次 HTTP 事务一个绝对 deadline，**同时覆盖 connect 与全部读写**：

- Live：`min(5s, permit.remaining(), policy.fence.deadline, policy.fence.m8_deadline)`；
- Cleanup：`min(2s, permit.remaining())`，不看 member 的两个 deadline；permit 到期或
  `close()` 之后清理同样失败。
- 整次 release 仍是 vendor 的 `RELEASE_TIMEOUT = 2s`，其中扫描受
  `OWNERSHIP_SCAN_TIMEOUT = 1s` 约束，剩余时间留给删除；host 不提高这两个常量，也不给单次
  Cleanup 请求超过 2s 的预算。

### 6.4 响应后重验

- Live：读完响应、写回状态之前重跑 2–4 与 `management_current`，并要求
  `policy.current(token, binding)`；任一失败按 `Attempted` 处理，不发布、不派生清理权。
  UPnP 的这次重验必须发生在 `upnp_grant`/`show` **之前**（§4.3）；`upnp_deleted` 的撤回只撤
  `State.visible` 中 `token.socket == scope` 的事实（对齐 `State::withdraw_owner`），不得撤掉
  后一个新 scope 的事实。
- Cleanup：只重验 2–4、permit、deadline 与账本，**不**重验 `management_current`/
  `policy.current`/`state.allowed`。
- 读取超预算导致的关闭同样走上面的 fail-closed 路径。

## 7 时间语义

| 名字 | 值 | 含义 |
|---|---|---|
| `PORT_MAPPING_LEASE_DURATION_SECONDS`（`upnp.rs`） | 60s | 向网关请求的租期；网关不回报实际授予值，`MappingInfo.lease` 仍为 `None` |
| `UPNP_LEASE_SECS`（host 归属窗口） | 60s | host 承认"这条映射属于我"的窗口，也是清理权与 `Attempted` 隔离的上界 |
| `UPNP_REVALIDATE`（`half_lifetime()` 对 UPnP 的返回值） | 10s | 触发 `renew` 的周期 |
| `CurrentMapping::Expired`（vendor） | 20s | 最后一次成功之后 `2 × half_lifetime` 触发，先 `publish_info(None)` 再 `get_mapping(Some(旧 tuple))`；它把真实可见期封顶在 20s |
| `UNKNOWN_LEASE_TTL_MS`（发布窗） | 30s | Node 的发布上界；本轮不动 |
| `UPNP_OWNERSHIP_PROOF_TTL` | 5s | 同 scope 归属证明的新鲜度（授予门与删除门，§4.3） |

约束：**有效可见期 ≤ min(30s Observation, 20s vendor 到期) = 20s** ≤ 归属窗 60s = 请求租期
60s；续期周期 10s ≤ 20s；证明 5s ≤ 续期周期。

### 7.1 续期与失败

`CurrentMapping` 在 `half_lifetime()`（10s）触发 `Renew`，在 `2 × half_lifetime()`（最后一次
成功之后 20s）触发 `Expired`；`Event::Expired` 先 `publish_info(None)` 再
`get_mapping(Some((old_ip, old_port)))`。Node 侧 `PortMapping::refresh` 见到 `info == None` 就把
observation 撤下，所以 UPnP 的实际可见期是 **min(30s Observation, 20s vendor 到期) = 20s**，
而不是 30s；§7 表里的"发布窗 30s"只是上界。

本文**接受这个提前撤回**：不改 `UNKNOWN_LEASE_TTL_MS`，不改 Observation 门槛，不承诺失败期间
连续可见（一次失败续期不会重开窗口），也不承诺 30s 内能放下两次完整尝试（单次尝试上界
`OPERATION_TIMEOUT = 10s`，退避上界 2s，第二次可能跨过窗口）。一次成功续期是新的
`info_sequence`，窗口被合法重开。

### 7.2 已知限制：只支持可枚举且预算内可证明的网关

续期与发布都要求 `Ours` 证明；证明依赖 `GetGenericPortMappingEntry` 可枚举、我们的条目索引在
1s 扫描与剩余控制对象预算之内。不可枚举的网关、超过 128 条的表、或预算不足以扫到我们条目的
网关，都无法证明归属，因此不会发布、续期必然失败。这是本文的既定边界，不提供"先发布后证明"
的降级路径，也不提高 Core 的 `control_objects_per_second`。同一个边界还有一条残留风险：网关已经
建出条目、但扫描拿不到 `Ours` 时，host 既不发布也不删除，条目只能等网关自己的租期（我们请求
60s，但见 §7.3）——这是接受的行为，不是清理成功。

同一个边界还包括参数缺失：host 要求 Add* 的 `NewLeaseDuration` 恰为 60（exact60，§4.4）且
`NewPortMappingDescription` 存在，而 vendor 的 `format_add_*` 只输出 SCPD 声明过的参数。SCPD
不声明这两个参数的网关因此无法证明归属，既不能创建也不能续期——fail closed，不降级成
"不带 description 也算我们的"。声明了租期参数、但网关只接受其它租期的情形同样被 host 拒绝：
本 profile 不改请求租期。

### 7.3 网关残留风险

网关可以不理会 `NewLeaseDuration`：条目可能在 60s 之后仍存在，或被网关按自己的策略延长。
host 的归属窗口到期只表示"我不再声称拥有它、也不再清理它"，不表示网关条目已删除。删除调用
被接受（200 或 714）同样只是网关的声明；本文从不承诺"已删除"，基准也从没有这条证据。

## 8 接口与文件修改矩阵

| 文件 | 改动 |
|---|---|
| `vendor/igd-next/src/common/options.rs` | `RequestGuard` 增 `http_scope: Option<u64>`、`with_http_scope`、`http_scope()`（`aio_tokio`）；注释写明它是回传标签，不是授权 |
| `vendor/igd-next/src/aio/controlled.rs` | `Factory::http(binding, purpose, request, scope: Option<u64>)`；新增 `fn http_mapping_scope(&self, binding: &GatewayBinding, expected_external: Option<u16>) -> io::Result<Option<u64>>`（默认 `Err(Unsupported)`）；文档写明三态（§3.2.1）：`Ok(Some)` 才允许 POST，`Ok(None)` 仅表示受支持工厂找不到指定历史锚点，`Err` 不得被当成无锚点 |
| `vendor/igd-next/src/aio/tokio.rs` | `send_async_guarded` 的 POST 调 `factory.http(..., guard.http_scope())`；`get_control_urls`/`get_control_schemas` 的 GET 传 `None`；Cleanup action 白名单与请求形状校验不变 |
| `vendor/portmapper/src/upnp.rs` | `Mapping` 增 `http_scope: Option<u64>`；`PORT_MAPPING_LEASE_DURATION_SECONDS = 60`；`HALF_LIFETIME = 10s`；`Error::MissingHttpScope`、`Error::NoConfirmedAnchor`；`new`/`renew` 在 factory 存在时取号并用 `with_http_scope`：首次创建传 `expected_external = None`，`renew` 与 `new` 的 `preferred_port` 分支传 `Some(port)`；`Ok(None)` 按请求形状分流（`None` → `MissingHttpScope`，`Some` → `NoConfirmedAnchor`），`Err` 原样传播；`NoConfirmedAnchor` 不得在 `renew`/`new` 内部换端口（不调 `add_any_port`、不改 `preferred`）；controlled + `preferred_port = Some` 时强制本 scope 的 `GetExternalIPAddress` → `Ours` → `AddPortMapping` 同端口 → postscan，`Free`/`Foreign`/`Unknown` 一律错误，**不**退到 `add_any_port`；首次创建 Add 成功后必须再扫 `Ours`（postscan）才返回成功；prescan 的证明不得当授予依据；`release` 重建 guard 时 `.with_http_scope(scope)`（factory 存在而 scope 缺失即错误）；扫描 `Free` 时直接 `Ok`（不发删除，也不声称已删除），删除请求返回 `RemovePortError::NoSuchPortMapping`（714）保留为竞态防御成功；`mapping_scope()` 返回 `http_scope` |
| `vendor/portmapper/src/mapping.rs` | `Mapping::Upnp(m) => m.mapping_scope()` |
| `vendor/portmapper/src/upnp_tests.rs` | 按 60s 租期、10s 半生命、718/724 后同 scope 重试、714 竞态防御、续期不迁移、缺 scope 失败关闭更新；若现有断言写死 7200/1h，一并修正 |
| `vendor/portmapper/src/lib.rs` | **两处**（§5）：(1) `binding_changed` 在 binding revision 变化时清 `retry_external = None`；(2) `on_mapping_result` 只在结构化 `mapping::Error::Upnp { source: upnp::Error::NoConfirmedAnchor }` 上做代次恢复：`withdraw_mapping()` + `retry_external = None` + `schedule_retry()`，`current_mapping` 为 `Some`/`None` 两种起点都覆盖；其它错误分支不变。其余不改（`request_guard` 仍只挂检查与 factory；scope 在 `upnp.rs` 内分配；`OPERATION_TIMEOUT`/`RELEASE_TIMEOUT` 不变） |
| `apps/mesh-lab/src/native/mapping.rs` | `UpnpRequestView` 拆成 `Search`/`Map { internal_port, requested: Option<u16> }`（删除不建记录，故无 Delete 变体）；`UPNP_LEASE_SECS = 60`；`begin` 不再接受 Upnp，且对"已有任意记录占用该 socket 号"即拒绝（与 HTTP scope 共号段）；新增 §4.2 的 `upnp_begin`/`upnp_sent`/`upnp_refuse`/`upnp_grant`/`upnp_abandon`/`upnp_cleanable`/`upnp_deleted`（记录 `epoch` 取铸造时刻的 `policy.epoch`；含同 epoch/binding 的 `Attempted` 隔离判定；按号查记录的这四个入口只看 `Request::Upnp(_)`）；记录保留 Add 的 operation；`cleanup_with_scope` 删除 Upnp 分支；测试改用新入口 |
| `apps/mesh-lab/src/native/mapping/transport.rs` | `State` 增 `http_scopes: BTreeMap<u64, HttpAttempt>`（minted、`expect`、external_ip、map facts、granted、proof），`CAP = 32`，在 `http_mapping_scope` 与 `http` 入口 prune；scope 由与 datagram socket 共用的 `serial(true)` 铸造（不引入独立序号），`State::prune` 按号只回收 `Request::Upnp(_)` 记录；实现 `http_mapping_scope(binding, expected_external)`：**不看 `epoch`** 的锚点查找（§3.2）、铸造入口的独立授权重验（§3.2.2）、`Ok(Some)`/`Ok(None)`/`Err` 三态区分（§3.2.1）、铸号前隔离；重写 `http`：method/scope 检查、按 §4.4 逐 action 校验与分派（`Delete` plan 只带 scope）、`charge_control(1)`、含 connect 的绝对 deadline、`with_write_budget`/`charge_bytes` 的 `AsyncRead`/`AsyncWrite` 适配器、`connect` 成功后 `upnp_sent`、drop guard 的 `upnp_abandon`、响应后重验、postscan 证明驱动的 `show`；`http_boundary` 用 `check_socket_namespace_fd` 比对实际 TCP fd；`mapping_fence` 接受 `MappingProtocol::Upnp`；`confirmed_fact` 接受 `(Request::Upnp(_), Protocol::UpnpSsdp)` |
| `apps/mesh-lab/src/native.rs` | 新增 `namespace_cookie`/`same_namespace`/`check_socket_namespace_fd`：对**实际 socket fd** 读 `SO_NETNS_COOKIE`，与已证明的 observer 及新建 socket 锚点三方比对；失败按 `NATIVE_SOCKET_NAMESPACE` 回 fail closed。只做 FD 事实观测，不新增授权入口；device/local/peer/flags/预算/deadline 检查不变 |
| `apps/mesh-lab/src/connectivity/mapping.rs` | 仅在 `UNKNOWN_LEASE_TTL_MS` 旁补注释指向本文；逻辑不改 |
| `apps/mesh-lab/src/connectivity/native_mapping_tests.rs` | IGD fixture 改成可枚举的真实表（index 0 = 我们的条目，越界 713）；同时提供带/不带 `NewExternalPort` 两种 SCPD，`AddAnyPortMapping` 返回实际 `NewReservedPort`；缺条目返回 714；支持按 action 返回 `718`/`724`/`725`/`606` fault；记录每个 action、每请求计数与授予端口；新增 §10 的断言（含 Expired 重建不发 AddAny、无锚点不换端口、无证明不删、CAP 拒绝、§10 的 26–30 的恢复与不恢复分支） |
| `crates/mesh-core/src/native.rs`、`crates/mesh-core/src/native/mapping.rs` | 不改 |

`Visible.protocol` 继续借用 `Protocol::UpnpSsdp` 表示 UPnP 事实（与既有
`mapping_protocol(UpnpSsdp) -> Upnp` 一致），不新增协议变体：SSDP 搜索不产生记录，不存在
混淆。

## 9 验收分层（不能互相顶替）

1. **纯函数离线契约测试**（无 I/O、无窗口，默认跑）：`upnp_begin`/`upnp_sent`/`upnp_refuse`/
   `upnp_grant`/`upnp_abandon`/`upnp_cleanable`/`upnp_deleted` 的转移；锚点查找（跨 epoch 命中、
   无锚点 `Ok(None)`、`Err` 不得降级）与 `NoConfirmedAnchor`；隔离（同/跳 epoch、同/跳 binding）
   与 `superseded` 规则；SOAPAction 与
   逐 action 字段校验（含缺失 `NewExternalPort`、删除不带 `NewInternalClient`/lease）；
   `external_ip` 只写同 scope；deadline 选择；预算适配器在"恰好额度/超一字节/`WouldBlock`"
   三点的行为；证明新鲜度（prescan 证明不能授予）；注册表 `CAP = 32` 与到期回收。
   `Service::on_mapping_result` 的恢复分支用现有 stub service 测（§10-28/29），不需要真实网关。
2. **回环 fixture 测试**（默认跑，只打 127.0.0.x）：SSDP 应答 + 可枚举的最小 IGD，覆盖
   创建→发布→续期→撤销→删除，以及外来条目/空表/丢响应/超时/取消/预算耗尽不发布不删除的负向
   路径。这一层证明协议与授权接线正确，不证明真实 NAT 行为。
3. **真实 OpenWrt VM 证据**（`#[ignore]`，需要固定授权与独立核验）：双网卡 LAN/WAN 拓扑，
   guest 自带独立 IGD/防火墙/端口映射实现，Node 在 LAN 侧、探测器在 WAN 侧。这是唯一能写
   "与真实 IGD 互通"的证据来源。**本文未运行该层，因此任何 UPnP 结论现在都不得标 PASS**；
   证据归档路径沿用 `docs/evidence/connectivity/native-upnp/`，窗口编号在实施后补。

## 10 负向与回归测试清单

每条都必须有可执行断言，失败即不得合入：

1. 描述/SCPD 的 `GET`：无 scope 时允许且不建记录；带 scope 时拒绝（未计字节、未建连）。
2. `POST` 没有 scope，或 scope 不是本 `Factory` 铸造的：在计费与建连之前拒绝。
3. 同一 scope 第二条 `Add*`（前一条 pending 未回收）：拒绝；`upnp_refuse` 之后同一 scope 的
   重试被接受；`718`/`724` 后 fixture 看到的是同 scope 的第二次 Add，而不是新 scope。
4. 连接前失败（budget/设备/target/connect）：不留记录、不留所有权（drop guard 不得写成
   `Attempted`）。
5. `connect` 后超时、丢响应或 future 被取消：留下 `Attempted`，`expires = 发送时刻 + 60s`；
   不发布、不可清理；同一 internal tuple 的无证明新建在同 epoch/binding 的 60s 内被拒；服务
   重试不产生第二个网关条目；换 epoch 后不被旧 `Unknown` 挡死。
6. `AddAnyPortMapping` 200 但缺 `NewReservedPort`：不授予；带实际端口时，fixture 记录的端口
   等于发布出去的外部端口。
7. 创建后扫描为 `Free`/`Foreign`/`Unknown`：不发布；扫描命中 `Ours` 但描述、内网端口、
   `NewRemoteHost` 或 `NewEnabled` 不匹配：不构成证明。
8. 续期同 tuple `Ours`：以新 scope 续同一端口成功，旧 scope 的删除被拒，新 scope 在完成自己的
   postscan 后可删。
9. 续期 `Free`/`Foreign`/`Unknown`：返回失败，**未发出任何 `AddAnyPortMapping`**，外部端口
   不变，Observation 不被刷新；同一断言至少对 `CurrentMapping::Expired` →
   `get_mapping(Some(旧端口))` → `Mapping::new(preferred = Some)` 路径覆盖一次。
10. 旧 scope 清理：续期成功后，持旧 `Mapping` 的 `release` 被拒（`superseded` 无清理权）。
11. 删除元组：body 的 `NewExternalPort` 与 `Purpose`/记录不一致、`NewProtocol` 非 UDP、
    `NewRemoteHost` 非空 → 拒绝；删除请求不带 `NewInternalClient`/`NewLeaseDuration` 时仍正常
    处理。
12. 删除缺同 scope 新鲜证明（未扫描或证明超过 5s）→ 拒绝且不发 HTTP、记录保留；扫描后 5s 内删除 → 允许；Add 发出会作废旧 `proof`，prescan 证明不能直接用于 `upnp_grant`。
13. 删除 200：记录移除、发布撤回；扫描到 `Ours` 后返回 714：同样处理（仅竞态防御分支，保留该分支的回归测试）；扫描到 `Free`：记录等到期，不发删除，也不声称已删除；其他 fault 不派生清理权。
14. 写超预算：syscall 未执行，permit 关闭；读超预算：permit 关闭，记录不确认，后续 I/O 拒绝。
15. 连接黑洞：在 `min(5s, permit 剩余, policy.fence 及其 m8)` 内返回 `TimedOut`，不是内核
    默认超时；`connect` 与读写共用同一 deadline。
16. 控制对象耗尽：扫描在预算被拒处停止，结果为 `Unknown`，不发布；128 条不是配额承诺；
    大量被拒的重试不新增记录、不占满 `CAPACITY`。
17. 发布窗：无新成功事件时 Observation 最晚 30s 才到期，而 UPnP 实际到 20s 就因 vendor
    `Expired` 提前到期；之后一次成功续期 → 重新发布。
18. 响应到达时 member deadline 已过或 Live policy 已撤销：即使 200 也不发布。
19. 成员撤权后、归属窗口内的清理仍允许；窗口过期、permit 关闭或记录 removed 后被拒，且无
    字节消耗。
20. fixture 同时提供带/不带 `NewExternalPort` 的 SCPD，两种形状都不得让响应端口或清理元组
    串台。
21. 续期/带 preferred 重建没有锚点（本 `Factory`、同 binding/gateway/mesh tuple 下无未
    `superseded`、未过期的已确认记录）时：`http_mapping_scope(_, Some(port))` 返回 `Ok(None)`，
    vendor 报结构化 `NoConfirmedAnchor`，未发任何 `Add*`，也未调 `add_any_port`。
22. 已铸但未发 Add 的 scope：到 `minted + 60s` 随 `http_scopes` 一起释放；此前不建记录、
    不隔离。
23. 注册表容量：已到 `CAP = 32` 时铸号被拒（fail closed），未过期项不被淘汰，已有记录仍可
    正常推进。
24. action 矩阵：`GetExternalIPAddress` 与 `GetGenericPortMappingEntry` 不调 `upnp_begin`；
    `DeletePortMapping` 不要求 `NewInternalClient`/`NewLeaseDuration`。
25. `upnp_sent` 之后 `upnp_abandon`：保留 `Attempted`，且 `expires` 不被确认时刻推后。
26. management version 变更后重授权恢复：version 递交使 `Policy.epoch` 推进、旧可见事实与旧
    记录 token 失配（发布被撤）；下一次续期/带 preferred 重建仍能铸号（锚点属旧 epoch 也可），
    扫得 `Ours` 时同端口 `AddPortMapping` 成功。现有 fixture 的第二阶段（`ops[4]` 之后：
    撤回 → 新 observation → `mapping_scope` 变化）就属于这一类。
27. 失败 > 60s 后恢复：连续失败超过锚点寿命（已确认记录的 `expires` 已过、注册表已 prune），
    即 `NoConfirmedAnchor` 出现后服务能新建代次（可新端口）；不声称旧远端条目已删。
28. `NoConfirmedAnchor` 两种起点都恢复：`current_mapping` 为 `Some`（续期失败）与为 `None`
    （`retry_external` 带 preferred 的创建失败）。断言恢复后下一次任务是 `Create` 且
    `preferred = None`（不再 `renew` 旧对象），且 `retry_external` 已清。
29. 不恢复的负向：`http_mapping_scope` 返回 `Err`（binding 不一致/permit 拒绝/设备或 namespace
    失败/注册表 `CAP` 或预算拒绝）、`MissingHttpScope`、超时、续期路径上的 `Free`/`Foreign`/
    `Unknown` 均**不**撤 `current_mapping`、**不**清 `retry_external`、**不**发 `Add*`。
30. 锚点命中但当前授权已失效（permit 关闭、binding 变更、`state.allowed = false`、management
    版本过期、`policy.live = false`、fence 过期）：铸号返回 `Err`，不发 `Add*`；旧 epoch 的
    锚点不构成授权。

## 11 取舍与被拒方案

- **每客户端 origin**：已拒绝（§3.3）。基线没有可用的客户端级铸造点，跨代次唯一性不成立。
- **`State.origin` 或 Node 级单调 origin**：已拒绝。本文不需要它；账本隔离已经保证跨代次
  不可见，额外的 origin 只会再造一套没人核验的身份。
- **让 vendor 的顺序证明当信任边界**：已拒绝。host 自解析扫描响应，证明由 host 建立。
- **创建成功先发布、扫描失败再说**：已拒绝，与"SOAP 成功≠拥有"冲突。
- **续期失败时 `add_any_port` 换端口**：已拒绝，会静默迁移外部端口并泄漏旧条目。
- **`Free` 就删**：已拒绝，扫描与删除之间可能出现别人的条目。
- **延长 30s 发布窗**：越权改动 Observation 标准，已拒绝。
- **每 TCP chunk 扣控制对象**：把字节流拆成不可审计的事件，已拒绝。
- **提高 Core 的 `control_objects_per_second`**：已拒绝；预算不足就是不可证明、不可发布。
- **为旧端口引入特殊删除权**：已拒绝；没有自动迁移，`superseded` 一律无清理权。
- **拿 prescan 的证明直接授予**：已拒绝。Add 发出时旧 proof 作废，postscan 必须晚于 Add 确认。
- **隔离等到“证明出现”再恢复**：已拒绝。隔离期内同 tuple 的新 Add 本就被拒，新 scope 永远拿不到
  map 事实，那个分支没有调用路径；隔离只到 60s 硬上限。
- **用确认时刻重新起算 60s**：已拒绝。期限从最早可能的发送时刻起算，grant/postscan 不得延长。
- **换 binding 后沿用旧外部端口**：已拒绝。没有锚点就失败，`lib.rs` 必须清 `retry_external`（§5 第一处）。
- **锚点必须属当前 epoch**：已拒绝。正常重新授权（management version 变更、fence 延长、binding
  修订）都会推进 `Policy.epoch`，要求 epoch 相等会让每次重授权之后都没有续期锚点，§10-8 的
  fixture 第二阶段就永远失败。锚点改为按"本 `Factory` + 同 binding/gateway/mesh tuple + 未
  `superseded` + 未过期 + 已确认 `external`"识别，授权在铸造入口重验（§3.2.2）。
- **无锚点时在 `renew` 内部换端口**：已拒绝。续期里悄悄 `add_any_port` 就是静默迁移；代次切换
  只能由 `Service::on_mapping_result` 上的结构化错误显式触发（§5）。
- **把 `NoConfirmedAnchor` 当吸收态、只等 binding 变化**：已拒绝。锚点寿命就是授予记录的
  `expires`（≤60s），网关重启或失败风暴之后它必然自然过期；没有恢复入口就是 UPnP 永久不可用。
- **把重复 release 当 HTTP 幂等、拿 714 当保证**：已拒绝。无新鲜证明不发删除；`Free` 是 vendor
  短路，不是远端删除，`714` 只是竞态防御分支。

## 12 已关闭的决策与实施顺序（不留待决）

以下决定已由父代理收敛，本文按它们定稿；它们不再是待决策项。本版新增的"锚点不看代次"与
"`NoConfirmedAnchor` 可恢复"两条也已关闭，本文无未决结构项：

| 主题 | 结论 | 落在 |
|---|---|---|
| 身份 | 每次尝试由 host 铸造唯一 `mapping_scope`，`Factory` 账本隔离，跨代次不比较 | §3 |
| scope 接口 | `Factory::http_mapping_scope(binding, expected_external)` + `Factory::http(..., scope)` + `RequestGuard::with_http_scope`；首次创建传 `None`，续期与带 preferred 的重建传 `Some(port)`，锚点按本 `Factory` + 同 binding/gateway/mesh tuple + 未 `superseded` + 未过期识别（**不要求当前 epoch**）；无锚点返回 `Ok(None)` ⇒ `NoConfirmedAnchor`，`Err` 不降级；`release` 保留该 Mapping 的 scope；发现 GET 无 scope | §3.2、§8 |
| 时间 | 请求租期 60s、归属窗口 60s、续期 10s、Observation 30s 不变、`MappingInfo.lease` 仍 `None`；vendor `Expired` 在最后成功 + 20s 提前收回，有效可见期 ≤ 20s（接受） | §7 |
| 证明 | 期望事实来自本 scope 的 Add 或锚点复制；创建成功须扫得 `Ours` 再发布；prescan 证明在 Add 发出时失效；5s TTL 只是授予门与删除门 | §4.3 |
| 续期与重建 | `renew` 与 `new(preferred)` 都强制本 scope 的 `GetExternalIPAddress` → `Ours` → `AddPortMapping` 同端口 → postscan；`Free`/`Foreign`/`Unknown` 失败，不退到 `add_any_port`；成功后旧 scope 退役且无清理权；`lib.rs` 两处改动（`binding_changed` 清 `retry_external`、`on_mapping_result` 的 `NoConfirmedAnchor` 恢复） | §5、§8 |
| 旧代次结束 | `NoConfirmedAnchor` 是可恢复事件：`on_mapping_result` 撤旧 `current_mapping`、清 `retry_external`，经既有 250ms→2s 退避以 `preferred = None` 新建代次；可新端口，不沿用旧 scope/Observation/清理权，不承诺旧远端条目已删；其它错误不触发 | §3.2.1、§5、§8、§10 |
| 未知 | 连接后失败保留有界 `Attempted`（发送时刻 + ≤60s），不发布不可删；同 tuple 隔离在**同 epoch/binding** 内、在铸号前拒绝；不设“证明出现即恢复” | §4.2、§5 |
| 预算与 deadline | 每请求 1 个控制对象；`with_write_budget` + 读写适配器；connect 与 I/O 同一 deadline；Cleanup 整次 2s、扫描 ≤1s；成员撤销后不重验 Live 条件 | §6 |
| 账本与容量 | `upnp_sent` 在 `connect` 成功后置 `sent_at`；有记录必有注册表项、注册表项可先于记录存在（墓碑不发布/不隔离/不可清理）、`CAP = 32`、每次入口 prune，耗尽 fail closed 且随 prune 自愈；记录保留 Add 那次 operation | §4.2 |
| 714/删除幂等 | 无新鲜证明不发删除；200 移除记录；714 只作竞态防御；`Free` 不声称已删除，记录等到期 | §5、§8、§10 |

实施顺序（每步可编译、可测）：

1. `RequestGuard` 的 `http_scope` 与 `Factory::http_mapping_scope(binding, expected_external)`/
   `http(..., scope)`，含默认失败关闭与离线测试；
2. `upnp.rs` 的 scope 铸号三态（`Ok(Some)`/`Ok(None)` 按 `expected_external` 分流/`Err` 原样
   传播）、`MissingHttpScope`/`NoConfirmedAnchor`、`mapping_scope()`、60s/10s 常量，以及
   "`preferred = Some` 不得退到 `add_any_port`"；
3. `Policy` 的 `upnp_*` 转移（`upnp_sent`、有界 `Attempted`、Add operation 保留）与隔离规则，
   纯函数测试；
4. `transport.rs` 的 `http_scopes`/`HttpAttempt.expect`/锚点查找（不看 `epoch`）/铸造入口重验/
   `CAP`/prune，以及 `Factory::http` 重写、逐 action 表、预算/deadline 适配器、drop guard；
5. `lib.rs` 两处：`binding_changed` 清 `retry_external`，`on_mapping_result` 的
   `NoConfirmedAnchor` 恢复（含两种起点）；`upnp.rs` 的创建后 postscan、续期与重建不迁移、
   `NoConfirmedAnchor` 不在内部换端口、release 的 scope（714 保留为防御）；
6. fixture 的可枚举表、两种 SCPD、AddAny 实际端口与负向用例；
7. 独立复审之后才开真实窗口；在此之前不标实施、不标 PASS。

### 证据边界

本文作者读过的文件：本仓库 `docs/adr/native-upnp-slice.md`、
`apps/mesh-lab/src/native/mapping.rs`、`apps/mesh-lab/src/native/mapping/transport.rs`、
`apps/mesh-lab/src/connectivity/mapping.rs`、
`apps/mesh-lab/src/connectivity/native_mapping_tests.rs`、`crates/mesh-core/src/native.rs`、
`crates/mesh-core/src/native/mapping.rs`、`vendor/portmapper/src/lib.rs`、
`vendor/portmapper/src/current_mapping.rs`、`vendor/portmapper/src/mapping.rs`、
`vendor/portmapper/src/upnp.rs`、`vendor/igd-next/src/common/options.rs`、
`vendor/igd-next/src/aio/controlled.rs`、`vendor/igd-next/src/aio/tokio.rs`、
`vendor/igd-next/src/aio/gateway.rs`、`vendor/igd-next/src/common/messages.rs`、
`vendor/igd-next/src/common/parsing.rs`。未读因而未核验：`vendor/portmapper/src/upnp_tests.rs`、
`apps/mesh-lab/src/permit.rs`、`docs/evidence/connectivity/native-upnp/README.md`、
`vendor/igd-next/src/aio/mod.rs`。§8 中涉及这些文件的改动只写语义要求，具体断言由实施与独立
复审补足。

恢复规则修订（本次）定点核对了：`vendor/portmapper/src/lib.rs`（`binding_changed` 不清
`retry_external`、`retry_mapping` 优先 `renew`、`on_mapping_result` 的失败分支、`get_mapping`
的 `Strategy::Upnp { external_port }`）、`vendor/portmapper/src/upnp.rs`（`new`/`renew`/
`ownership`/`Error`）、`vendor/portmapper/src/mapping.rs`、
`apps/mesh-lab/src/native/mapping.rs`（`Policy` 的 `epoch`/`revoke`/`refresh`/`current`/
`begin`）、`apps/mesh-lab/src/native/mapping/transport.rs`（`confirm_member` 的 version 变化
分支、`State` 尚无 `http_scopes`、`serial`、`mapping_fence`/`confirmed_fact`）。未运行任何
命令，未核验固定文件的 hash。

## 13 实施记录

第一切片已经接通 `RequestGuard` → SOAP POST → `Factory::http` 的可选 scope，发现 GET 明确
不带 scope。默认 scope 工厂失败关闭，已设置 scope 却没有 factory 的 SOAP POST 也在默认
传输之前拒绝。父代理运行 5 项纯内存测试、无默认 feature/仅 io_sync 编译、相关 Clippy 与格式
检查全部通过；独立 change review ACCEPT。证据见
`docs/evidence/connectivity/native-upnp/016-http-scope/`。

§2 始终记录基线 `a8d1e574`，不是对这一切片之后当前状态的描述。宿主 `_scope` 仍是占位，
尚无完整 HTTP 事务校验与所有权，真实映射对象尚未携带 scope；Native UPnP 仍为 PARTIAL。
本切片没有运行真实网络或改变 DATA ABI。

### 13.1 host 账本与受控 HTTP（审查修订后）

`Policy` 的 UPnP 转移、`transport.rs` 的 `http_scopes`/锚点/逐 action 校验/预算与 deadline
适配器、`Factory::http` 重写、`native.rs` 的实际 fd namespace 观测均已落地；SOAP 解码复用
`common::parsing::parse_limited_xml`（限长限深未变）。host 增量经独立审查为 ACCEPT，并按审查
修订了四项：

1. **号段统一**：`mint()` 直接复用 `serial(true)`，删除独立 scope 序号；`Policy::begin` 对
   "已有任意记录占用该 socket 号"一律拒绝（不再对已授予记录放行）；`upnp_refuse`/
   `upnp_deleted`/`upnp_cleanable` 与 `State::prune` 按号只看 `Request::Upnp(_)` 记录；
   `State::withdraw_owner` 保留全部协议语义（它是 PCP/PMP 清理与 UPnP 删除共用的发布撤回，
   不因 UPnP 收窄而改变 PCP/PMP 行为）。
2. **exact60**：Add 的 `NewLeaseDuration` 必须恰为 60（§4.4），59/5/0/61 一律拒绝该 Add；
   最早发送起算 60s 与 grant/postscan 不延长不变。不提供任意租期支持。
3. **`HttpPlan::Delete` 只带 `scope`**：删除的元组已在校验阶段核对，plan 不再携带无用字段。
4. **实际 fd namespace**：`http_boundary` 用 `check_socket_namespace_fd` 读**实际 TCP fd** 的
   `SO_NETNS_COOKIE`，与已证明的 observer 及新建 socket 锚点三方比对，不再只靠 observer 间接
   检查；device/local/peer/`O_NONBLOCK`/`FD_CLOEXEC`/预算/绝对 deadline/Cleanup 门均不变。

Readiness 按本地 tokio 1.54.1 源码核证：`TcpStream::try_read`/`try_write` 经
`registration().try_io`，遇 `WouldBlock` 会 `clear_readiness`（清该事件观察到的 ready 位，保留
`READ_CLOSED`/`WRITE_CLOSED`），因此 `poll_*_ready` 后的 `continue` 是真实等待。审查提出的
"不清位导致忙等"不成立：那是 `AsyncFd::try_io` 需手动 `clear_ready` 的语义，而 host 用的是
`tokio::net::TcpStream`。代码未改，只补了注释。

未验证：本切片未运行编译、测试、Clippy、格式化或真实网关窗口；`vendor/portmapper` 仍未铸
scope，端到端 UPnP 不存在可用调用路径，Native UPnP 仍为 PARTIAL，不得标 PASS。

### 13.2 验证后修订（clippy 与证明顺序）

- `Policy::upnp_begin` 改为复用已有类型：`upnp_begin(token: Token, request: UpnpRequestView,
  description, binding, now)`。token 携带 scope/epoch/binding/Add operation，view 携带
  `internal_port`/`requested`；入口仍用 `policy.current` 重验 epoch/live/binding/valid/fence，
  并保留号唯一、operation 单调、description 与 tuple 约束。这样不再需要 8 参数，也没有新增
  lint 专用包装。
- `AttemptGuard::drop` 与扫描分支改用 edition 2024 let-chain，消除两条 `collapsible_if`；行为
  不变（drop 仍只在未 settle 时 `upnp_abandon`，扫描仍只在完整解码且命中条目时记证明）。
- 归属证明测试改正为真实模型：只有续期/带锚点重建（`expect` 已从已确认记录复制）才有 prescan
  证明；首次创建在 Add 应答之前没有可证明的 tuple，`requested` 端口不能冒充所有权。两者都要求
  postscan（`proof` 时刻 ≥ Add 应答处理时刻）才可 `upnp_grant`/`show`。


### 13.3 完成态连接退役（014 ENOTCONN 回归）

**原始失败不抹去**：014 的隔离 fixture 中，`HttpStream::check` 在拿到完整 `Content-Length`
应答后 10/10 次返回裸 `Os { code: 107, kind: NotConnected }`，`discover` 因此直接失败。第一版
解释假设“服务端先 FIN 后本端仍处 `CLOSE_WAIT`，peer 仍可查”，并据此写了“读 EOF 再显式
`SHUT_WR`”的 stage0 用例；实测否证该前提（codec 返回时 peer 已被退休），该假设与那版用例
一并作废，不再作为机制证据。

**落地机制**（`transport.rs` + `native.rs`）：

- `native::socket_cookie(BorrowedFd) -> Result<u64>`（`getsockopt(SOL_SOCKET, SO_COOKIE)`，
  `cfg(any(feature = "connectivity-mapping", test))`）与 `namespace_cookie` 同形状：只读 FD
  元数据、校验实际长度与非零、不铸造任何授权，也不新增依赖。
- `StreamIdentity`：`connect` 成功后由唯一构造函数 `capture(&TcpStream, target)` 读取三件事实
  ——严格 `peer_addr() == target`、实际 `local_addr()`、`SO_COOKIE`。未连接的 socket 没有 peer，
  `capture` 必然失败；identity 没有裸构造入口，也不设“已确认”布尔位。
- 每个 `poll_read`/`poll_write`/`poll_shutdown` 仍走原 `http_boundary`（namespace、device/index、
  `O_NONBLOCK`/`FD_CLOEXEC`、target、observed mesh、当前 permit、deadline、字节/控制预算），
  再叠加身份门：`SO_COOKIE` 必须相同、实际 local 必须等于 capture 读到的值、`peer_addr()?`
  仍必须等于 target。任何 `NotConnected` 在 live 路径照旧向上传播。
- 只有 `http_with_io(...).await?` 返回完整 `Ok` 之后，私有 `HttpStream::check_completed` 才执行：
  先跑同一套边界与身份门，再允许 `peer_addr()` 的 `NotConnected` 表示“这条连接已随完整应答
  退休”；`Ok(peer)` 仍必须等于 target，其余 errno 保持原 kind，错 peer/cookie/local 一律拒绝并
  照原样 `permit.close()`。completion 不把连接变回 live，也不放宽任何 I/O 路径。
- 之后所有账本/`management_current`/`policy.current`/证明/清理/60s 租期/deadline/ABI 12B/
  `BindingState.valid` 语义一字不动。

**两种 cookie 不可互换**：`SO_NETNS_COOKIE` 标识网络命名空间，同一 namespace 里所有 socket 都
共享它，因此不能识别“还是不是同一个 socket”；`SO_COOKIE` 标识 socket 本身，同一 socket 的
`dup` 共享、另一个连接不同。本修复用它，并用真实用例证明“同一 namespace、不同 socket”必须被
拒绝。

**已拒绝的方案**：全局容忍 `NotConnected`（会让未连接/半断开也通过）；删掉 `stream.check()`；
把首次读到的 peer 缓存下来替代 live 校验（等于取消逐 I/O 复验）；给“local 端口为 0”开豁免
（实测 local 在退休后并未重置，豁免只会掩盖替换）；按 `SocketEOF` 之类分类把错误体当成功；
为测试铸造 `HostPermit` 或放宽 OS/device 检查；同时新增 `peer_confirmed` 之类跨 clone 的布尔位。

**残余风险**：`SO_COOKIE` 是 socket 身份、不是连接身份——同一 socket 上再次 `connect()` 到同一
target 会得到新连接而 cookie 不变；本仓库不存在 `HttpStream` 之外的二次 connect 路径，这条依赖
“该 fd 由 `HttpStream` 独占”的前提。关闭后的 socket 仍留在进程内，completion 只读不写，不代表
可以继续 I/O 或已发布任何映射。

**验证边界**：新增用例只覆盖 `StreamIdentity::capture/live/completed` 与
`native::socket_cookie` 的真实 loopback 行为（完整应答退休、keepalive、截断应答不进 completion、
已 bind 未 connect 无法 capture、错 target、替换 socket、非 socket fd）。`check_completed` 中的
`http_boundary` 半段仍需真实 `HostPermit`，因此本修复的单元证据是
NOT_HOST_FACTORY_REPRO / NOT_NATIVE，不能据此声称 isolated fixture 或端点已 PASS。

## 14 参考

- `docs/adr/native-upnp-slice.md`（历史背景与已落地部分）
- `docs/evidence/connectivity/native-upnp/README.md`（隔离窗口记录）
- `crates/mesh-core/src/native.rs`（`charge_bytes`/`charge_control`/`with_write_budget`）
- `apps/mesh-lab/src/native/mapping/transport.rs`（UDP 路径的设备、namespace、deadline 形态，
  作为对照）
