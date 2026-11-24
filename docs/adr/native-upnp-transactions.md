# Native UPnP 事务作用域与受控 I/O

状态：现行契约参考。`RequestGuard` → SOAP POST → `Factory::http` 的 scope 接线与 host 账本、受控 HTTP、socket 身份门已落地；vendor 侧铸号尚未接线，端到端 UPnP 没有可用调用路径。

本文定 UPnP 的接口、状态、信任与清理边界。观测与期限见[端口映射](connectivity-portmapping.md)，跨模块边界见[跨模块契约](connectivity-contracts.md)。

## 1 目标与不变式

目标：把 UPnP 修成与 PCP/NAT-PMP 同等强度的受控映射路径——每次 SSDP/HTTP I/O 都在 `HostPermit`、实际 FD、设备、namespace、binding、peer、deadline 上受检；映射事实按“哪一个映射尝试”记账；发布与清理都要求可核验的归属证据。

不动，也不得顺手改：

- 12 字节 DATA ABI；
- `BindingState.valid` 的语义与产生方式；
- `announce_candidate` 的 Observation 门槛，包括 30s 未知租约发布窗（`UNKNOWN_LEASE_TTL_MS`）；
- `public_dht = false`；公网可达性试验另开 ADR，本文不开启、不预留开关。

若实施中发现必须放宽其中任一项，停下来重新决策，不在实施里顺带改。

## 2 事务身份

**mapping_scope**：一次映射尝试（一次创建或一次续期）的标签，`u64`，由 host 在尝试开始时铸造，之后在本尝试的全部 SOAP 请求、产出的 `Mapping`、`MappingSnapshot.mapping_scope` 以及后续清理中保持不变。

**operation**：该 `Factory` 内单调递增的请求序号，每个 HTTP 请求取一次（`State::serial(false)`）。

记账用既有 `Token { epoch, binding, socket, operation }`：UPnP 记录的 `socket` 恒等于该尝试的 `mapping_scope`，`operation` 是该请求自己的序号。于是：

- 同一次尝试的多个请求共享 `socket`、各有不同 `operation`；
- 两次尝试（创建、续期、失败后重试）各有不同 `socket`，即使映射同一 internal tuple；
- 跨 `Factory` 的 scope 一律不可比较：账本互相隔离，旧客户端清理最多命中它自己的账本。

scope 只是标签，不是授权；授权仍是 permit、binding、member、policy、设备与 namespace 检查。

不用“每客户端 origin”：`socket_serial` 每个 `Factory` 从 0 起，`Policy.epoch` 也每个 `Policy` 从 0 起，两个客户端的 `(epoch, binding, socket)` 可以完全重合，客户端级 origin 无法区分同一客户端的多次尝试。也不引入 `State.origin` 或跨代次单调值。

## 3 铸造与核验接口

```text
Factory::http_mapping_scope(&self, binding: &GatewayBinding, expected_external: Option<u16>) -> io::Result<Option<u64>>
Factory::http(binding, purpose, request, scope: Option<u64>)
RequestGuard::with_http_scope(scope)
```

- host 独占铸造。入口校验 binding 一致性与 `permit.check()`，用与 datagram socket 相同的分配器（`serial(true)`）取号并登记进 `State.http_scopes`；不做 I/O、不计字节、不计控制对象。scope 与 UDP socket 号共用一个号段，任何协议都不会共用同一个 `Record.token.socket`。
- `expected_external` 决定期望事实来源：
  - `None`：首次创建，本 scope 没有前置事实，Add 之前不要求扫描命中；
  - `Some(port)`：续期，以及带 preferred 端口的重建。host 在**本 `Factory`、同一 `GatewayBinding`（同网关）、同一 mesh tuple、未 `superseded`、未过期**的已确认记录里找 `external == port` 的那一条，把它的 `description`/`internal_port`/`internal_client`/`protocol`/`external` 复制进新 `HttpAttempt.expect`。**锚点不要求 `token.epoch` 等于当前 epoch**：正常重新授权（management version 变更、fence 延长、binding 修订）都会推进 `Policy.epoch`，而记录不会随之清空。
- vendor 只搬运：`upnp.rs` 在创建/续期开始时调用一次，把返回值经 `RequestGuard::with_http_scope(scope)` 挂到本尝试的 guard 上。vendor 不得自行编造 scope，也不得省略。
- 时序：创建路径的网关搜索（SSDP + 描述/SCPD 两个 GET）在铸造之前，因此不带 scope；`probe_available` 的搜索也一样，永不分配 scope。铸造发生在网关已到手、`GetExternalIPAddress` 之前；续期在自己的扫描之前。
- host 每次入口核验：POST 要求 `scope` 存在、非 `0`、非 `u64::MAX`、且在本 `Factory` 的 `http_scopes` 里登记过，否则 `NATIVE_MAPPING_SCOPE_DENIED`，在计费与建连之前失败。`Method::Get` 要求 `scope` 为 `None`（描述/SCPD 发现），且不建任何记录。
- 记录里的 scope 与快照里的 scope 必须相等：`Mapping::mapping_scope()` 返回保存的 `http_scope`，`Visible::matches_origin(scope == Some(token.socket))` 不变。
- 同一号在两种用途下都不可重复：`Policy::begin`（datagram）对“已有任意记录占用该号”即拒绝，`upnp_begin` 同样；`upnp_refuse`/`upnp_deleted`/`upnp_cleanable` 与 `State::prune` 按号查记录时只看 `Request::Upnp(_)`，不会拆走或误删同号的 PCP/NAT-PMP 记录。`State::withdraw_owner` 保留按号撤回全部协议的语义。

铸造入口的三种结果必须可区分，不能混成一种失败：

| 结果 | 含义 | vendor 侧 |
| --- | --- | --- |
| `Ok(Some(scope))` | 铸号成功 | 继续本次尝试 |
| `Ok(None)` | 当前权限检查通过，但没有可铸的锚点（仅 `expected_external = Some`） | `Some(port)` ⇒ `Error::NoConfirmedAnchor`；若实现违反契约而对 `None` 返回此值，防御性报 `Error::MissingHttpScope` |
| `Err(_)` | binding 不一致、permit 拒绝、设备/namespace/期限检查失败、隔离或注册表/预算拒绝；默认实现返回 `Unsupported` | 原样传播（`Error::Io`），既不是 `MissingHttpScope` 也不是 `NoConfirmedAnchor` |

对 `expected_external = None`，受支持 host 只有 `Ok(Some)` 或 `Err`；隔离、CAP 耗尽与权限失败都是 `Err`，不存在“无锚点”。默认工厂返回 `Err(Unsupported)`，不把“不支持”解释为一次代次结束。把权限失败误报成 `Ok(None)` 会让服务把“没被授权”当成“旧映射结束”并去新建，所以 `Err` 一律不得降级成 `Ok(None)`。

恢复按结构化 `NoConfirmedAnchor` 变体判断并单独记录原因；聚合失败计数仍可归入 `MappingFailureKind::Other`，不为日志分类新增公共枚举或计数器，也不能用聚合 `Other` 触发恢复。

铸造入口自己重验**当前**授权，不继承锚点或旧 scope 的任何结论：

- `permit.check()`、实际 FD/设备/namespace；
- `binding` 与本 `Factory` 的 `inner.binding` 一致；
- 与现有 Live HTTP 入口一样，先按当前 member/binding 执行 `policy.refresh(...)`，再检查 `state.allowed`、`management_current`、`Policy.live` 与 `policy.fence.current_at(now)`；不能因 `prepare` 后尚未 tick 就把正常初次铸号误判为未激活。

锚点只回答“这个外部端口在本 `Factory` 的历史里属于我们的 mesh tuple”，只用来决定本次 prescan 拿什么值比对。它不授予旧代次的发布权、清理权、Observation 或期限；新记录一律写当前 `epoch`，`superseded`/`expires`/`publication_withdrawn` 语义不变。

`Unknown` 隔离与锚点是两件事：隔离只看当前 epoch/binding，旧 epoch 的 `Attempted` 不是隔离依据，因此旧代次的失败不会挡死新授权的续期。

剩余风险：scope 铸造权在 host，host 只接受自己登记过的 scope。vendor 若把已铸造的旧 scope 挪给新请求，影响的仍是同一客户端自己的账本，且“每 scope 最多一条当前记录”与请求/响应元组核对会让挪用失败或被当成同一次尝试，不构成提权。

## 4 请求、授予与归属证据

请求视图仍是 `Copy`：

```text
UpnpRequestView::Search
UpnpRequestView::Map { internal_port: u16, requested: Option<u16> }
UpnpRequestView::Delete { external_port: u16 }
```

description 等长文本放在尝试事实里，不进 `Token`/`Request`。

| action | 授予端口 |
| --- | --- |
| `AddAnyPortMapping` | 只认响应体 `NewReservedPort`；缺失、0、不可解析 → 本次不授予 |
| `AddPortMapping` | 响应无端口字段，授予 = 请求体 `NewExternalPort`；该参数缺失 → 不授予 |

- `Record.external` 只在 host 从实际响应确定授予端口、并随后拿到同 scope 归属证明后写入；`upnp_begin` 不再“请求端口即拥有”。
- 外部 IP 只认同一 scope 内 `GetExternalIPAddress` 200 响应解析出的单播 IPv4，不采用 vendor 上报的 `MappingInfo`。

### 4.1 两条配对事实

Add 之后必须成对存在：有记录就必有对应尝试事实，缺任一方即 fail closed（不发布、不清理）。尝试事实可以先单独存在（铸号到 Add 之间），那时它只是墓碑。

- `Policy` 账本：每个 scope 最多一条当前记录（`token.socket == scope`），承载 `request`、`token.operation`（该 scope 的 **Add** 请求的 operation）、`sent_at`、`external`、`expires`、`superseded`、`publication_withdrawn`。
- `transport.rs::State.http_scopes: BTreeMap<u64, HttpAttempt>`：承载 `minted`、`expect: Option<{ description, internal_port, internal_client, protocol, external }>`、`external_ip`、`map`、`granted`、`proof: Option<(u16, Instant)>`。`expect` 只在 `expected_external = Some(port)` 铸造时填写。

`GetExternalIPAddress`/`GetGenericPortMappingEntry` 不建账本记录，也不得改写记录的 `token.operation`：`Visible`、`MappingFence` 比较用的 token 永远是 Add 那个。

账本转移（`apps/mesh-lab/src/native/mapping.rs::Policy`）：

| 入口 | 语义 |
| --- | --- |
| `upnp_begin(token, request, description, binding, now)` | 建 `Reserved` 记录（`sent_at = None`、`external = None`、`expires = now + UPNP_LEASE_SECS`）。入口重验 `policy.current`（epoch/live/binding/valid/fence）、scope 非 0/非 `u64::MAX` 且当前无记录、`operation` 大于 `last_operation` 且非 `u64::MAX`、`description` 非空且 ≤ 64 字节、`internal_port == mesh_port`、`requested != Some(0)` |
| `upnp_sent(scope, now)` | `connect` 成功之后、写出之前调用：置 `sent_at`，`expires = now + UPNP_LEASE_SECS`（从最早可能的发送时刻起算）。已置则不延后、不重写 |
| `upnp_refuse(scope)` | 明确拒绝（718/724/725/728/605/606）：移除该 scope 的 `external == None` 记录，保留 `expect`/`proof`/`minted`，允许同 scope 换端口或换 action 形状重试；不新增记录、不延长旧期限 |
| `upnp_grant(scope, external, now)` | 只在同 scope 新鲜证明命中、且证明晚于 Add 响应被处理后调用：写 `external`；`expires` 不重新起算；把同一 internal tuple 的其它记录置 `superseded` |
| `upnp_abandon(scope, now)` | 已建连后的失败/取消（含 future 被 drop）：`sent_at` 已置则保留为 `Attempted`，否则移除记录 |
| `upnp_cleanable(scope, external, now)` | `external == Some(external)`、未 `superseded`、未过期；调用方还须持有同 scope 新鲜证明才可发删除 |
| `upnp_deleted(scope)` | 移除记录：删除请求 200，或扫描到 `Ours` 后删除返回 714 的竞态防御分支 |

注册表项与 `Policy` 记录只在一个方向上绑死：有记录必有注册表项（同一临界区增删），注册表项可以先于记录存在。铸号到 Add 之间的窗口里只有注册表项；单独存在的项只是墓碑，不发布、不隔离、不可清理。缺记录就不发布、不清理；Add 自己才建记录。

- 清理点：每次 `http_mapping_scope` 与每次 `Factory::http` 入口先 `prune`，移除过期 `HttpAttempt` 及其 `Policy` 记录。
- 容量：注册表 `CAP = 32`，每次入口 `prune` 之后判定。正常续期（10s 一次、60s 窗）稳态约 ≤7 条，但这不是上界：失败风暴下 250ms→2s 退避、每次铸号后失败，一分钟就能铸出约 30 条墓碑。因此注册表是带自愈的节流：达到 CAP 时直接拒绝（`Err` 而不是 `Ok(None)`），不淘汰未过期项；每次入口都 `prune`，最早一项到期（≤60s）就重新可铸。CAP 拒绝不涉及锚点，也不影响已授予记录继续发布、清理到自己的 `expires`。
- `Attempted` 与墓碑都计入 CAP，两者都不构成所有权。
- 未知隔离在铸号**之前**判：若本 `Factory` 存在另一 scope 的未过期 `Attempted` 记录（`sent_at.is_some()`、`external == None`、未 `superseded`）且映射同一 mesh tuple，`http_mapping_scope(_, None)` 直接拒绝。高频重试因此既不会铸号，也不会灌满注册表。
- 隔离只在同 epoch/binding/网关上下文内生效：`Policy::revoke`（epoch++）之后旧 `Attempted` 不再是隔离依据，换 binding 也不继承。
- 已铸 scope 但未发 Add（例如描述/SCPD 之后失败）：只按 `minted + UPNP_LEASE_SECS` 到期释放，不建记录、不隔离、不发布。

`Policy::begin` 不再接受 UPnP（HTTP 只走 `upnp_begin`）；`cleanup_with_scope` 的 Upnp 分支删除，UPnP 删除由 `upnp_cleanable` + 新鲜证明决定。PCP/PMP 的 `begin`/`full_sent`/`confirm`/`cleanup_with_scope` 不变。

### 4.2 归属证明由 host 建立

host 在 `Factory::http` 里自行解析实际请求与响应，形成同 scope 的短期证明：

- 期望事实只有两个来源：首次创建用本 scope 自己的 `Add*` 请求 body（`NewPortMappingDescription`/`NewInternalClient`/`NewInternalPort`/`NewProtocol`/external）；续期与带 preferred 端口的重建用铸造时从锚点复制进 `expect` 的那组值。
- 来源：`GetGenericPortMappingEntry` 响应必须能解析出 `NewExternalPort`/`NewProtocol`/`NewInternalPort`/`NewInternalClient`/`NewRemoteHost`/`NewEnabled`/`NewPortMappingDescription`。
- 匹配条件：`NewProtocol == UDP`、`NewInternalClient == mesh.ip()`、`NewInternalPort == mesh.mesh_port`、`NewRemoteHost` 为空、`NewEnabled == 1`、`NewPortMappingDescription` 与期望事实相等、`NewExternalPort` 等于期望 external（创建时是请求/授予端口，续期时是 `expect.external`）。
- 命中即写 `proof = Some((external, now))`，有效期 `UPNP_OWNERSHIP_PROOF_TTL = 5s`。
- `Free`（扫到 713）、`Foreign`、`Unknown`（扫描错误、超时、索引超过 128）都不构成证明。
- 文本比较对象是解码后的文本值：XML 实体已还原，比较解析结果，不做前缀、子串或正则匹配。`ownership_tag()` 是 `pm-<32 hex>`，当前无需转义，但不得据此改用子串比较。

5s 是**门**，不是整个归属窗内每时每刻的条件：

1. 授予门：`upnp_grant` 只接受 5s 内的证明，且该证明必须晚于 Add 响应被处理。Add 发出时该 scope 已有的 `proof` 一律作废，postscan 必须重新扫描；prescan 结果不得直接用于授予。响应后的 Live 重验必须在 `upnp_grant`/`show` 之前完成，且同 scope 的 `GetExternalIPAddress` 已给出有效外部 IP；失败时只保留同 scope 事实，不发布、不派生清理权。
2. 删除门：`DeletePortMapping` 发出前 5s 内必须有同 scope 的新鲜证明。

发布后的有效期取 `record.expires`，不要求 60s 归属窗内每秒都有新鲜证明。不把 vendor 自己的顺序证明当信任边界。

## 5 逐 action 的请求要求

`Factory::http` 不信任 `Purpose`，从实际请求/响应重建事实。

| action | method / scope | body 必填 | host 账本入口 | 响应与 errorCode |
| --- | --- | --- | --- | --- |
| 描述、SCPD | `Get`、无 scope、无 body | 无 | 不建 scope、不建记录（仍计 1 个控制对象） | 只解析 URL/SCPD；失败就是失败，不改账本 |
| `GetExternalIPAddress` | `Post`、scope 已铸造 | 无参数 | 只写同 scope 的 `external_ip`；不 `upnp_begin` | 必须解析出单播 IPv4，否则不写；606 视为未取得地址，记录与 `expect` 不变 |
| `GetGenericPortMappingEntry` | `Post`、同 scope | `NewPortMappingIndex` | 与期望事实比对，命中才写 `proof`；不 `upnp_begin`、不改写 Add operation | 713 ⇒ `Free`；其他 fault、超时、索引超预算 ⇒ `Unknown`；两者都不构成证明 |
| `AddPortMapping` / `AddAnyPortMapping` | `Post`、同 scope | `NewProtocol`=UDP、`NewInternalClient`=mesh ip、`NewInternalPort`=mesh port、`NewLeaseDuration`=60（exact60）、`NewPortMappingDescription` 存在；`AddPortMapping` 还必须有 `NewExternalPort` | `upnp_begin(scope, 本次 Add 的 operation, …)`；`connect` 成功后 `upnp_sent(scope, now)` | 200：按 §4 定授予端口，等 postscan；718/724/725/728/605/606：`upnp_refuse(scope)`；其他 fault、IO 失败、超时、取消：`upnp_abandon` |
| `DeletePortMapping` | `Post`、同 scope | `NewExternalPort`/`NewProtocol`；`NewRemoteHost` 若出现必须为空（SCPD 未声明时缺失不算失败）；不要求 `NewInternalClient`/`NewLeaseDuration` | 先核 `upnp_cleanable(scope, external, now)` 与 5s 内同 scope 证明，再发请求 | 200 ⇒ `upnp_deleted`；714 ⇒ 同（仅限“扫描到 `Ours` 后条目消失”的竞态防御）；其他 fault ⇒ 不移除记录、不派生清理权 |

共同规则：

- method 与 scope：`Get` 必须无 scope、`Live`、target 在 `upnp_http_ports` 内，只做 permit/binding/namespace/device/target/budget 检查，不建记录；`Post` 必须有已登记 scope。
- action 取 `SOAPAction` 头 `#` 之后的名字，且请求体根元素与之匹配。`Live` 允许 `GetExternalIPAddress`/`AddAnyPortMapping`/`AddPortMapping`/`GetGenericPortMappingEntry`，`Cleanup` 允许 `GetGenericPortMappingEntry`/`DeletePortMapping`。
- 映射声明的 transport 是 `Udp`（当前只授权 UDP）。SCPD 未声明 `NewLeaseDuration` 或 `NewPortMappingDescription` 时，Add* 的必填字段不成立，host 拒绝该 Add，该网关因此不可证明、不发布也不续期。
- 删除元组只从 body 解析 `(external, protocol, remote_host)`；`Purpose` 只作上界：`internal_port` 等于记录的内网端口，`external_port` 等于实际 `NewExternalPort`，`nonce` 为 `None`。
- 每个 `Add*` 与每个扫描请求各计 1 个控制对象；一次请求就是一个控制决策。
- exact60 租期 profile：受控 host 只接受 `NewLeaseDuration` = 60（`UPNP_LEASE_SECS`）。归属窗固定由最早发送时刻起算 60s，不按请求缩短或延长；接受更短租期会在网关条目已被回收后仍声称拥有该端口，因此 59/5/0/61 一律拒绝该 Add。本 profile 不提供任意租期，也不扩大 Core 配额。

## 6 状态与转移

| 概念状态 | `Record` 表示 | 可发布 | 可清理 |
| --- | --- | --- | --- |
| `Reserved` | 存在，`sent_at = None`，`external = None` | 否 | 否 |
| `Attempted`（含 `Unknown`） | 存在，`sent_at = Some`，`external = None` | 否 | 否 |
| `Granted` | 存在，`external = Some`，授予时同 scope 有新鲜证明 | 是，到 `record.expires` | 是（未 superseded、未过期、permit 未关，且删除前 5s 内有新鲜证明） |
| `Superseded` | `Granted` 且 `superseded = true` | 否 | 否，一律 |
| `NotSent` / `Refused` / `Deleted` | 记录已移除 | 否 | 否；714 只是竞态防御 |

边界规则：

- 未发送：连接建立之前的失败（binding/scope/设备/target/budget/connect 被拒）移除记录，不留任何所有权（drop guard 在未 `upnp_sent` 时直接移除）。
- 可能已写出：`connect` 成功后一旦调用 `upnp_sent` 就按“可能已写出”处理——超时、IO 错误、future 被 drop、响应不可解析都停在 `Attempted`。期限从最早可能的发送时刻起算（本 profile 恰为 60s）；grant、postscan 与响应重验都不得用确认时刻重新延长。`Attempted` 不发布、不可清理，并在同 epoch/binding 内隔离同一 mesh tuple 的新建，直到这个有界期限到期。服务沿 250ms→2s 重试不会造成重复映射；代价是一次丢响应可能让新映射最长 60s 不可用（fail closed，接受）。不设“证明出现即恢复”：隔离期内同 tuple 的新 Add 被拒，新 scope 永远拿不到 map 事实，那个分支没有调用路径。
- 明确拒绝：可解析的 SOAP fault（718/724/725/728/605/606）移除该 scope 的 pending 记录，同一 scope 允许换端口或换形状重试；714 只在删除上且仅限竞态分支。
- 取消：HTTP future 被 drop 即取消 I/O；drop guard 负责 `upnp_sent` 之后调 `upnp_abandon`（连接前直接移除）。
- 创建成功不等于拥有：`Add*` 200 后必须再扫得 `Ours` 才写 `external` 并发布，该 postscan 必须晚于 Add 确认。`Free`/`Foreign`/`Unknown` 不发布、不删除，只能等网关自己的租期。
- 续期与带 preferred 端口的重建都不迁移端口，两条路径（`Mapping::renew` 与 `Mapping::new` 的 `preferred_port` 分支）都要求：铸号时带 `expected_external = Some(port)`（拿不到锚点即报 `NoConfirmedAnchor`，不换端口）；先执行本 scope 的 `GetExternalIPAddress`，再扫描，结果为 `Ours` 才发同一端口的 `AddPortMapping`，随后 postscan 确认。`Free`/`Foreign`/`Unknown` 一律直接报错：不调 `add_any_port`、不换端口、不刷新 Observation。
- 续期成功即换代：新 grant 把同一 internal tuple 的旧记录置 `superseded`；旧 scope 的删除一律被拒（superseded 无清理权），这正是保护新映射——同 tuple 的 `DeletePortMapping` 会把新条目一起删掉。旧网关条目等它自己的租期（≤60s）过期。
- 绑定与代次的边界是 binding，不是 epoch：binding 修订变化后从首次创建开始（`binding_changed` 必须清 `retry_external`），不先锚定上一修订的映射；同 binding 的正常重新授权仍可用历史归属线索。
- 旧代次结束是可恢复事件：`renew` 与 `new(preferred = Some)` 拿不到锚点时不得在内部换端口，让结构化 `NoConfirmedAnchor` 经 `mapping::Error::Upnp` 传到 `Service::on_mapping_result`，只有它触发一次显式代次切换：撤旧 `current_mapping`（`withdraw_mapping()`）、把 `retry_external` 置 `None`、走既有 250ms→2s 有界退避以 `preferred = None` 重新创建。只清 `retry_external` 而保留 `current_mapping` 不够：`retry_mapping` 见 `external()` 仍是 `Some` 会继续 `renew_mapping` 旧对象。恢复可拿到新外部端口，不沿用旧 scope、Observation、清理权，也不调 `release`。其它错误一律不触发这条恢复、不清 `retry_external`：`Err` 类权限/设备失败、`MissingHttpScope`、超时，以及续期路径上的 `Free`/`Foreign`/`Unknown` 都按“不迁移”失败关闭。`current_mapping` 为 `Some`（续期失败）与为 `None`（`retry_external` 带 preferred 的创建失败）两种起点都必须恢复。
- 容量与隔离上界：一个 Node 只有一条映射语义（单个 UDP socket）。被拒的请求在铸号与建记录之前就失败，不累积占容；达到 CAP 时直接拒绝，每次入口 `prune` 后自愈，不淘汰未过期项。`Attempted` 只按同 epoch/binding 的 internal tuple 隔离，有 60s 硬上限，同 `Factory` 的其他 tuple/协议不受影响，跨 epoch 不生效。
- 删除：同 scope 新鲜证明加实际 SOAP 元组与 `Purpose` 上界一致才放行。没有新鲜证明就不发 `DeletePortMapping`，包括重复清理：第一次删除后再 release 因无证明被拒，vendor 侧扫描为 `Free` 时直接 `Ok` 而不发 HTTP，两者加起来意味着“重复删除最多是一个本地成功，不是一次远端删除”。`Free` 不是 host 证明：它表示扫描没看到这个端口，既可能已删、也可能只是没枚举到；host 只按规则撤回记录或等 `expires`，不写“remote deleted”。714 保留为竞态防御分支，不承担幂等语义。非 bound 客户端根本不扫，拿不到证明，host 必然拒删（`lib.rs::release_discarded` 把它折成一条 debug 日志，这是已知残留风险，不要读成清理成功）。
- 清理权与成员撤销：清理不要求 `state.allowed`、`management_current`、`policy.current`（成员撤权后仍要收尾），但必须 `!policy.terminal`、记录可清理、permit 未关，且设备/namespace/target/deadline 与账本核验通过。

## 7 记账与受控 I/O

### 7.1 控制对象与字节

- 每个 HTTP 请求在建连之前计 1 个控制对象（`charge_control(1)`）。扫描的每条 `GetGenericPortMappingEntry` 是独立请求，各计 1 个；128 只是协议上限，不是配额承诺——索引超过剩余预算的扫描请求被拒绝，扫描因此得到 `Unknown`。
- 读取与写入按真实 I/O 计字节，`charge_datagram` 不用于 TCP。
- 写入：实现 `AsyncRead + AsyncWrite` 适配器交给 `http_with_io`。`poll_write` 先 `poll_write_ready`，就绪后调用 `permit.with_write_budget(buf.len(), || stream.try_write(buf))`；`try_write` 返回 `WouldBlock` 时转成 `Poll::Pending`（必须已注册 waker，不能把 `WouldBlock` 当错误抛给 hyper）；预算 `Err` 时 `permit.close()` 并返回 `PermissionDenied`。按 `buf.len()` 全额预留对部分可写保守拒绝，这是可接受的。
- 读取：`poll_read` 在 `poll_read_ready` 之后读，按实际字节 `charge_bytes(n)`；超额立即 `permit.close()` 并返回错误。
- 每次 HTTP 请求 `acquire_connection()` 一次，句柄随 stream 生命周期释放。

### 7.2 socket、设备、namespace、peer

HTTP 用 TCP，按 UDP 路径的同等强度：

1. `TcpSocket::new_v4()`，`bind(mesh.ip():0)`；
2. `set_device(fd, device, interface)`，再 `check_device`（名字与 index 都核）；
3. `observed_mesh()`（`permit.check_socket_namespace` + `mapping_for_mesh`），随后用 `native::check_socket_namespace_fd` 把实际 TCP fd 的 `SO_NETNS_COOKIE` 与刚证明的 observer、以及新建 socket 的锚点三方比对；cookie 只与 cookie 比，不当 namespace inode 用；
4. `check_mapping_target(Upnp, Tcp, request.target)`（网关同址 + `upnp_http_ports` 之一）；
5. 复核 `O_NONBLOCK` 与 `FD_CLOEXEC`；
6. `connect(target)` 后核对 `peer_addr() == target`、`local_addr().ip() == mesh.ip()`；
7. `binding != inner.binding` 在任何阶段都拒绝。

控制 URL 不出网关由 vendor 的 `control_target` 与 host 的逐请求 target 检查共同保证。

### 7.3 deadline

一次 HTTP 事务一个绝对 deadline，同时覆盖 connect 与全部读写：

- Live：`min(5s, permit.remaining(), policy.fence.deadline, policy.fence.m8_deadline)`；
- Cleanup：`min(2s, permit.remaining())`，不看 member 的两个 deadline；permit 到期或 `close()` 之后清理同样失败。

整次 release 仍是 vendor 的 `RELEASE_TIMEOUT = 2s`，其中扫描受 `OWNERSHIP_SCAN_TIMEOUT = 1s` 约束，剩余时间留给删除；host 不提高这两个常量，也不给单次 Cleanup 请求超过 2s 的预算。

### 7.4 响应后重验

- Live：读完响应、写回状态之前重跑 7.2 的第 2–4 步与 `management_current`，并要求 `policy.current(token, binding)`；任一失败按 `Attempted` 处理，不发布、不派生清理权。这次重验必须发生在 `upnp_grant`/`show` 之前。`upnp_deleted` 的撤回只撤 `State.visible` 中 `token.socket == scope` 的事实，不得撤掉后一个新 scope 的事实。
- Cleanup：只重验 7.2 的第 2–4 步、permit、deadline 与账本，不重验 `management_current`/`policy.current`/`state.allowed`。
- 读取超预算导致的关闭同样走 fail-closed 路径。

## 8 连接完成后的 socket 身份

`native::socket_cookie(BorrowedFd) -> Result<u64>` 读 `getsockopt(SOL_SOCKET, SO_COOKIE)`，与 `namespace_cookie` 同形状：只读 FD 元数据、校验实际长度与非零、不铸造授权、不新增依赖。

`StreamIdentity::capture(&TcpStream, target)` 在 `connect` 成功后读取三件事实：严格 `peer_addr() == target`、实际 `local_addr()`、`SO_COOKIE`。未连接的 socket 没有 peer，`capture` 必然失败；identity 没有裸构造入口，也不设“已确认”布尔位。

每个 `poll_read`/`poll_write`/`poll_shutdown` 仍走 `http_boundary`（namespace、device/index、`O_NONBLOCK`/`FD_CLOEXEC`、target、observed mesh、当前 permit、deadline、字节/控制预算），再叠加身份门：`SO_COOKIE` 必须相同、实际 local 必须等于 capture 读到的值、`peer_addr()?` 仍必须等于 target。任何 `NotConnected` 在 live 路径照旧向上传播。

只有 `http_with_io(...).await?` 返回完整 `Ok` 之后，私有 `HttpStream::check_completed` 才执行：先跑同一套边界与身份门，再允许 `peer_addr()` 的 `NotConnected` 表示“这条连接已随完整应答退休”；`Ok(peer)` 仍必须等于 target，其余 errno 保持原 kind，错 peer/cookie/local 一律拒绝并照原样 `permit.close()`。completion 不把连接变回 live，也不放宽任何 I/O 路径。

两种 cookie 不可互换：`SO_NETNS_COOKIE` 标识网络命名空间，同一 namespace 里所有 socket 共享它，不能识别“还是不是同一个 socket”；`SO_COOKIE` 标识 socket 本身，同一 socket 的 `dup` 共享、另一个连接不同。

已拒绝的做法：全局容忍 `NotConnected`；删掉 `stream.check()`；缓存首次读到的 peer 替代 live 校验；给“local 端口为 0”开豁免；按 `SocketEOF` 之类分类把错误体当成功；为测试铸造 `HostPermit` 或放宽 OS/device 检查；新增 `peer_confirmed` 之类跨 clone 的布尔位。

残余风险：`SO_COOKIE` 是 socket 身份、不是连接身份，同一 socket 上再次 `connect()` 到同一 target 会得到新连接而 cookie 不变。这依赖“该 fd 由 `HttpStream` 独占”的前提；仓库内不存在 `HttpStream` 之外的二次 connect 路径。关闭后的 socket 仍留在进程内，completion 只读不写，不代表可以继续 I/O 或已发布任何映射。

## 9 时间语义

| 名字 | 值 | 含义 |
| --- | --- | --- |
| `PORT_MAPPING_LEASE_DURATION_SECONDS`（`upnp.rs`） | 60s | 向网关请求的租期；网关不回报实际授予值，`MappingInfo.lease` 仍为 `None` |
| `UPNP_LEASE_SECS`（host 归属窗口） | 60s | host 承认“这条映射属于我”的窗口，也是清理权与 `Attempted` 隔离的上界 |
| `UPNP_REVALIDATE`（`half_lifetime()` 对 UPnP 的返回值） | 10s | 触发 `renew` 的周期 |
| `CurrentMapping::Expired`（vendor） | 20s | 最后一次成功之后 `2 × half_lifetime` 触发，先 `publish_info(None)` 再 `get_mapping(Some(旧 tuple))` |
| `UNKNOWN_LEASE_TTL_MS`（发布窗） | 30s | Node 的发布上界，不因本文改动 |
| `UPNP_OWNERSHIP_PROOF_TTL` | 5s | 同 scope 归属证明的新鲜度（授予门与删除门） |

约束：有效可见期 ≤ min(30s Observation, 20s vendor 到期) = 20s ≤ 归属窗 60s = 请求租期 60s；续期周期 10s ≤ 20s；证明 5s ≤ 续期周期。

表中 vendor 侧常量（60s 请求租期、`HALF_LIFETIME = 10s`）与铸号接线同时生效；在铸号未接线的库路径上，请求租期仍是 7200 秒，见[端口映射](connectivity-portmapping.md) §9。

`CurrentMapping` 在 10s 触发 `Renew`，在最后一次成功之后 20s 触发 `Expired`；`Event::Expired` 先 `publish_info(None)` 再 `get_mapping(Some((old_ip, old_port)))`。Node 侧 `PortMapping::refresh` 见到 `info == None` 就撤下 observation，所以 UPnP 的实际可见期是 20s，而不是 30s。

本文接受这个提前撤回：不改 `UNKNOWN_LEASE_TTL_MS`，不改 Observation 门槛，不承诺失败期间连续可见（一次失败续期不会重开窗口），也不承诺 30s 内能放下两次完整尝试（单次尝试上界 `OPERATION_TIMEOUT = 10s`，退避上界 2s，第二次可能跨过窗口）。一次成功续期是新的 `info_sequence`，窗口被合法重开。

## 10 已知限制与残留风险

- 只支持可枚举且预算内可证明的网关。续期与发布都要求 `Ours` 证明，证明依赖 `GetGenericPortMappingEntry` 可枚举、我们的条目在 1s 扫描与剩余控制对象预算之内。不可枚举的网关、超过 128 条的表、预算不足以扫到我们条目的网关都无法证明归属，因此不发布、续期必然失败。不提供“先发布后证明”的降级路径，也不提高 Core 的 `control_objects_per_second`。
- 网关已建出条目但扫描拿不到 `Ours` 时，host 既不发布也不删除，条目只能等网关自己的租期。
- 参数缺失同样落在该边界：host 要求 Add* 的 `NewLeaseDuration` 恰为 60 且 `NewPortMappingDescription` 存在，而 vendor 只输出 SCPD 声明过的参数。SCPD 不声明这两个参数的网关因此无法证明归属，既不能创建也不能续期。声明了租期参数但只接受其他租期的网关同样被拒。
- 网关可以不理会 `NewLeaseDuration`：条目可能在 60s 之后仍存在，或被网关按自己的策略延长。host 的归属窗口到期只表示“我不再声称拥有它、也不再清理它”，不表示网关条目已删除。删除调用被接受（200 或 714）同样只是网关的声明，本文从不承诺“已删除”。
- 端到端 UPnP 当前不可用：vendor `portmapper` 尚未铸 scope。host 账本、逐 action 校验、预算与 deadline 适配、实际 fd namespace 观测与 socket 身份门已落地；`Visible.protocol` 继续借用 `Protocol::UpnpSsdp` 表示 UPnP 事实，不新增协议变体（SSDP 搜索不产生记录，不存在混淆）。
- 绑定 `controlled` factory 的客户端在本文范围内；非 bound 客户端不扫，拿不到证明。

## 11 实现落点

| 部件 | 文件 |
| --- | --- |
| `RequestGuard::with_http_scope`、`Factory::http`/`http_mapping_scope` 签名 | `vendor/igd-next/src/common/options.rs`、`vendor/igd-next/src/aio/controlled.rs` |
| SOAP 发送时传 scope，发现 GET 传 `None` | `vendor/igd-next/src/aio/tokio.rs` |
| `Mapping.http_scope`、60s/10s 常量、`MissingHttpScope`/`NoConfirmedAnchor`、不迁移策略、`mapping_scope()` | `vendor/portmapper/src/upnp.rs`、`vendor/portmapper/src/mapping.rs` |
| `binding_changed` 清 `retry_external`、`on_mapping_result` 的代次恢复 | `vendor/portmapper/src/lib.rs` |
| `upnp_*` 账本转移、`UPNP_LEASE_SECS = 60` | `apps/mesh-lab/src/native/mapping.rs` |
| `http_scopes`/`HttpAttempt`、逐 action 校验、预算与 deadline 适配器、`StreamIdentity` | `apps/mesh-lab/src/native/mapping/transport.rs` |
| `namespace_cookie`、`socket_cookie`、`check_socket_namespace_fd` | `apps/mesh-lab/src/native.rs` |
| Observation 与发布门槛（不改） | `apps/mesh-lab/src/connectivity/mapping.rs` |

`crates/mesh-core/src/native.rs` 与 `crates/mesh-core/src/native/mapping.rs` 不改。
