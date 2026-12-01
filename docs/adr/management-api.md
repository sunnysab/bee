# 管理 API：认证、结构化操作与运行时重配置

**状态：提议；本地管理 API 已部分实现，完整契约尚未通过验收。**

常驻成员同时配置 `admin_socket` 和 `admin_public_key` 时绑定独立的本地 Unix socket；两者均未配置时不监听，单独声明其中一项会被拒绝。公钥为非零的 32 字节 Ed25519 公钥十六进制编码，`admin_local_operator` 可选，默认为 `false`，且只能与管理公钥一起声明。`member.sock` 保留 legacy 请求和 `node.status`、`connectivity.status`、`management.head`、`management.op_status`、`members.get`、`acl.evaluate` 六个版本化只读 RPC 的原有权限，新增 RPC 仅在 admin socket 提供。两个 socket 均为 0600，限制同 euid 访问；admin socket 还以启动配置的单一公钥验证持钥证明，并按当前治理状态逐操作检查能力和范围。治理写入仍须经过既有签名、能力证明和根提交检查。同 euid 与单一配置公钥不构成同主机进程间的强隔离，旧 `member.sock` 的既有权限也未收窄；需要强隔离时应使用更强的操作系统隔离。

CLI 的 `--admin-key FILE` 使用已有 identity 格式在客户端签名，私钥不发送给服务端。指定密钥时默认连接 `/run/bee/admin.sock`，否则默认连接 `/run/bee/member.sock`；`--socket PATH` 可覆盖路径。治理写入的 `--signer FILE` 须与管理密钥的公钥一致，委派作者还需 `--proof OP_ID`。配置示例和用法见[常驻成员与本地控制](../member-daemon.md)。

当前全网列表要求对应的全网能力，不按资源级授权过滤列表。资源级能力用于具有精确目标范围的方法，例如 `acl.evaluate`、`node.disconnect`、`guest.grant`、`exposure.lease`、`proxy.start`、`proxy.stop` 和对应治理操作；`management.head` 的本人作者序号查询也可使用属于该主体的有效 capability proof。`config.get` 和 `config.reload_status` 要求 local operator、全网 `MANAGE_PEERING` 和 `MANAGE_ACL`；`config.validate` 和 `config.reload` 要求 local operator 和全网 `MANAGE_PEERING`，修改 `packet_acl` 时还需全网 `MANAGE_ACL`。CLI 未指定 `--base-generation` 时先调用 `config.get`。

`admin.sock` 当前已交付下列只读方法：`node.status`、`connectivity.status`、`management.head`、`management.op_status`、`management.commits`、`management.capabilities`、`management.connectivity_policies`、`members.get`、`members.list`、`acl.rules`、`acl.evaluate`、`ipam.pools`、`ipam.claims`、`ipam.addresses`、`services.list`、`services.candidates`、`guest.grant_status`、`guest.status`、`proxy.status`、`exposure.status`、`audit.list`、`network.export`、`config.get`、`config.validate`、`config.reload_status`、`observability.paths`、`observability.neighbors`、`observability.topology` 和 `observability.statistics`。其中 `config.validate` 只校验 patch，不写文件；`audit.list` 只读本机审计摘要窗口，审计未启用时返回 `UNSUPPORTED`；`observability.statistics` 只读本机 telemetry `Registry`，不主动采样。`events.subscribe` 是同一 admin socket 上的长连接订阅，不属于上列单请求只读方法，行为见下文。`management.prepare_op` 只返回签名输入和短期 token，`management.wait_commit` 只按本机已持久连续的提交返回结果，两者都没有持久副作用。写入侧已交付 `management.submit_op`、`config.reload`、`node.disconnect`、`node.stop`、`connectivity.stun`、`connectivity.dht_secret_rotate`，以及下文所列的服务、访客和 Exposure 对象方法，还有 Exposure 与代理的运行启停。业务物化字段只出现在三个查询里：`node.status` 报告 `business_materialized`，`management.op_status` 和 `management.wait_commit` 报告 `materialized` 与 `business_materialized`；`management.head` 只报告治理 head 和 `ready`，各列表与 `observability.*` 不报告业务物化状态。CLI 的 typed 命令覆盖上述只读查询中除 `members.get`、`management.capabilities`、`observability.topology`、`observability.statistics`、`services.list`、`services.candidates`、`proxy.status`、`exposure.status` 的部分，`bee peers` 和 `bee paths` 分别对应 `observability.neighbors` 和 `observability.paths`，`bee audit list` 对应 `audit.list`，`bee mgmt guest-grants` 对应 `guest.grant_status`，`bee mgmt guest-status` 对应 `guest.status`。`bee member add` 和 `bee member remove` 提交的是 `add_member`、`remove_member` 治理动作，走通用的 `management.prepare_op` 与 `management.submit_op`，不是设计中的 `members.add`、`members.remove` 专用 RPC。以下 typed RPC 仅由 admin socket 提供。其中服务注册、服务策略、本机代理启停、访客授权声明的写入与撤销、Exposure 租约声明与运行启停当前没有对应 CLI；`guest.grant_status` 和 `guest.status` 分别对应 `bee mgmt guest-grants` 和 `bee mgmt guest-status`，用法见各自条目。

- `services.definition_put {definition}`：`definition` 包含 `service`、`namespace`、`virtual_port`、`delegates`（元素为 `{node,port}`）和十进制字符串 `expires`。服务 ID 按网络、本机成员公钥和 namespace 派生。
- `services.instance_put {instance}`：`instance` 包含 `service`、`id`、`definition`、`target`、`target_port` 和 `weight`；target 必须是本机，weight 为 1。
- `services.policy_put {policy}`：`policy` 包含 `resource_kind`、`resource_id`、`subject_kind`、`subject_id`、`action`、`direction`、`effect`、`parents` 和 `expires`。`resource_kind` 只接受整数 1，即服务资源；`resource_id` 为 16 字节 ID，`subject_id` 与 `parents` 中每个 ID 为 32 字节，均用定长小写 hex。`subject_kind`、`action`、`direction` 为整数，组合须符合 Core 的服务 PolicyKey 规则；`effect` 为 `allow`、`deny` 或 `revoke`，`expires` 为 Unix 秒的规范十进制字符串。`parents` 最多 16 个，须非零、严格升序且无重复；父对象的存在及同一策略 key 由现有策略 DAG 判定，缺失或冲突不会产生允许结果。
- `services.withdraw {kind,target}`：kind 为 `definition` 或 `instance`，目标为对象 ID。
- `guest.grant {grant}`：`grant` 提交一条由本机成员签发的访客授权声明。`guest_public` 为 32 字节公钥，`nonce` 为 16 字节，`guest_id`、`guest_epoch`、`capabilities[].member_id` 和 `capabilities[].policy_head` 为 32 字节 ID，`capabilities[].resource_id` 为 16 字节 ID，全部使用定长小写 hex；`connection_limit`、`rate_bytes_per_second`、`capabilities[].resource_kind`、`action`、`direction`、`target_port` 和 `flags` 为 JSON 整数；`byte_budget` 为字节数的规范十进制字符串，`expires` 为 Unix 秒的规范十进制字符串。`capabilities` 的元素为 `{resource_kind,resource_id,member_id,target_port,action,direction,policy_head}`，数量限 1..4，按完整能力字节严格升序且不得重复。服务端调用 Core 的 `Grant::encode_body(network)` 重新派生 GuestID，并校验能力数量、顺序、非零字段和方向组合；`flags` 只接受 0。声明期限是上限，实际有效期由下文的签发检查决定。
- `guest.revoke {kind,target}`：`kind` 为 `grant` 或 `guest`，`target` 为 32 字节 ID。服务端映射为 Core 的 Revocation kind 1/2，并用 `Revocation::encode_body` 重新校验目标类别与字段；ExposureID、服务对象和其余目标一律拒绝。撤销 Grant 时按本地现有能力项推导每个精确资源的 `MANAGE_ACL`；Guest 目标以及本地未知的 Grant 目标要求全网 `MANAGE_ACL`，未知目标仍写入永久撤销记录，不返回 `NOT_FOUND`。管理员和实际本机成员签名者都在当前状态上分别通过这些检查，同一条撤销记录已经存在时也一样。这里的整身份和本地未知 Grant 的全网要求只适用于这条本机 typed RPC；legacy 的 `revoke` 命令与同步接收仍按原有签名、成员和收紧规则处理，不因本接口收窄或放宽。已知 Grant 的逐项范围取自它当前能力项的实际资源 ID，包括由 Guest 身份与本地服务反向派生的 GuestLocalResourceID。同一个 body 换新的幂等 key 可能再写入一条同类永久撤销记录，记录条数不只由幂等 key 决定。
- `exposure.lease {lease}`：`lease` 提交一条由本机成员签发的 Exposure 租约声明，字段严格为 `exposure_id`、`service_id`、`listen`、`sources`、`connection_limit`、`rate_bytes_per_second`、`policy_head`、`public_bind` 和 `expires`。`exposure_id`、`service_id` 为 16 字节 ID，`policy_head` 为 32 字节 ID，均使用定长小写 hex；`listen` 为 `addr:port` 文本；`sources` 为 `addr/prefix` 文本数组，按声明顺序解析，服务端不排序、不归一 host bits；幂等比较仍按提交的文本，同一地址的不同拼写可能导致 `IDEMPOTENCY_CONFLICT`；`connection_limit`、`rate_bytes_per_second` 为 JSON 整数；`public_bind` 为 JSON bool，不是 wire flags 数字；`expires` 为 Unix 秒的规范十进制字符串。服务端调用 Core 的 `Lease::encode_body` 重新校验结构、严格 CIDR、来源顺序与重复、监听形状以及连接和速率限额，再交给 `Node::submit_exposure_lease` 签名并持久化。管理员和实际本机成员签名者分别需要该租约所声明服务资源的 `PUBLISH_SERVICES`，不按 ExposureID 的资源范围授权。
- `exposure.start {exposure}`：只接受一个 16 字节 ExposureID（定长小写 hex），带其他字段返回 `INVALID_ARGUMENT`；要求幂等 key，并在 intent 落盘后按当前状态再次授权。ExposureID 到服务资源的映射与 `exposure.status` 相同，未知、过期、已撤销和歧义都返回 `PERMISSION_DENIED`。本机 `exposure_enabled` 为 `false` 时，在授权和写 intent 之前返回 `UNSUPPORTED`，同 key 回读也一样。管理员和实际本机成员签名者都必须在该服务资源的精确范围持有 `PUBLISH_SERVICES`；治理视图不可用时返回 `MANAGEMENT_UNAVAILABLE`。启动沿用既有监听路径：容量、重复项、监听冲突、plan、来源、期限和原生 permit 的检查原样执行；plan 解析出的服务与授权范围不一致返回 `CONFLICT`，容量拒绝作为终态返回 `RESOURCE_EXHAUSTED`。
- `exposure.stop {exposure}`：同样只接受一个 ExposureID 并要求幂等 key。管理员在同一映射上的精确服务范围持有 `PUBLISH_SERVICES` 即可停止，不要求本机成员签名者，也没有 `node.stop` 那样的本地紧急例外；治理视图不可用时返回 `MANAGEMENT_UNAVAILABLE`。已知（运行项或已验签租约索引可证明服务范围）但当前不在运行表的 ExposureID 仍返回 `stopped`，`exposure_enabled` 为 `false` 时也可以停止。
- `proxy.start {service,ipv6}`：`service` 为 16 字节服务 ID（定长小写 hex），`ipv6` 为必填的 JSON bool，缺少、非 bool 或其他字段返回 `INVALID_ARGUMENT`。要求幂等 key，并在 intent 落盘后按当前状态再次授权；管理员需要该精确服务资源的 `PUBLISH_SERVICES`，不要求本机成员签名者，治理视图不可用时返回 `MANAGEMENT_UNAVAILABLE`。请求不能自报监听地址、端口或后端，这些全由现有服务代理 plan 派生，本机成员租约、治理 ACL、服务策略和监听检查都沿用该启动路径；`ipv6` 只选择地址族，授权与既有检查不变。启动不创建或配置 VIP、地址和路由，plan 给出的地址在本机不可用时就绑定失败。成功返回 `{service,listen,state:"started"}`，`listen` 为本次实际绑定的地址，后端由 plan 决定并在既有维护路径中更新，不受本机 `exposure_enabled` 影响。运行表容量（含退役队列已满）作为终态返回 `RESOURCE_EXHAUSTED`；同一服务已在运行表，或 plan 派生出的监听地址与运行表内其他项相同，返回 `CONFLICT`。
- `proxy.stop {service}`：只接受一个 16 字节服务 ID，其他字段和非法 ID 返回 `INVALID_ARGUMENT`；要求幂等 key，并按当前状态要求该精确服务资源的 `PUBLISH_SERVICES`，不要求本机成员签名者，治理视图不可用时返回 `MANAGEMENT_UNAVAILABLE`。停止只把该服务移出本机代理运行表并交给既有退役队列，不承诺 TCP 端口随即释放、监听已关闭或已有连接已断开，也不等待这些清理结束，当前运行状态另用 `proxy.status` 读取。已授权但当前不在运行表的服务同样返回 `{service,state:"stopped"}`，不返回 `NOT_FOUND`，也不检查该服务当前是否有已发布定义。两个代理启停方法都不签发服务对象、不写服务存储、不消耗本机服务序号；它们和 Exposure 启停一样使用持久请求日志与审计固定方法名单。`proxy.start`、`proxy.stop` 与 legacy 的 `proxy`、`stop_proxy` 共用同一运行表和同一条启动路径，legacy 的请求形状、响应和拒绝码不变，`proxy.status` 与 legacy `proxy_status` 的既有语义也不因这两个方法改变。服务计划派生出不同监听地址时，代理停止转发且保留原监听，`proxy.status` 仍报告原绑定地址；要切换地址需显式停止再启动。
- `services.list {cursor?,limit?}` 返回当前有效定义，要求全网 `PUBLISH_SERVICES`；`services.candidates {service,cursor?,limit?}` 返回该服务的候选，要求对应服务资源的 `PUBLISH_SERVICES`。两者返回 `{items,next_cursor,view}`，候选包含 `node,port,definition,instance`，不表示健康或连接权限。
- `guest.grant_status {resource,cursor?,limit?}`：按精确服务资源查询本机健康的已发布服务存储中的访客授权声明。`resource` 为 16 字节 ID；每页按当前状态要求该服务资源（kind 1）的 `MANAGE_ACL`，只在 admin socket 提供，不需要幂等 key。每条包含 `object_id`、`resource`、`expires`、`expired`、`revocation` 和 `revoked_by`：`object_id` 为 Grant 记录 ID，`expires` 为声明的有效期上限而不是会话期限，`expired` 表示存储已标记过期或本次请求的墙钟已越过 `expires`，`revocation` 为 `grant`、`guest` 或 `null`，表示能证明的撤销目标类别，`revoked_by` 为对应签名撤销记录的对象 ID，没有撤销时为 `null`。只列出在该资源上声明了能力项的记录；缺失条目不区分从未写入、容量拒绝和存储丢失，`RESULT_UNKNOWN` 也不能证明原请求未执行，没有已知对象 ID 时该查询不能作为唯一对账依据。查询只读：不推进时钟、不写入、不预留或分配地址、不导出凭证材料，也不表示访客会话、Consent、监听、地址分配、当前成员、策略条件或该声明可用。查询只按服务资源类别（kind 1）取记录；已保留但不可读取的授权或撤销记录使整次查询返回 `MANAGEMENT_UNAVAILABLE`，不返回部分条目。同一记录存在多条撤销时只返回一条，Grant 撤销优先于 Guest 撤销；未返回某个已知撤销 ID 不证明该记录不存在。记录失效、已撤销或无法证明时都不承诺该声明可用。CLI 为 `bee --admin-key FILE mgmt guest-grants --resource HEX [--limit N] [--cursor TOKEN]`：`--resource` 为 16 字节定长小写 hex，`--limit` 限 1 到 100，缺省时不补值，`--cursor` 承接上次的 `next_cursor`；命令只取一页并原样打印 `items`、`view` 和 `next_cursor`，不续页，未知或重复参数直接拒绝。该命令只读声明记录，不表示访客会话或连通性，也不返回凭证。
- `guest.status {resource}`：按精确服务资源查询本机当前已配置的转发绑定，与 `guest.grant_status` 的授权声明查询是两件事：后者读健康的已发布存储中的声明记录，本方法只读本机最近的运行事实。`resource` 为 16 字节 ID；只在 admin socket 提供，按当前治理状态要求该服务资源（kind 1）的精确 `MANAGE_ACL`，不受理幂等 key，带 key 返回 `INVALID_ARGUMENT`。返回 `{resource,bindings:[{object_id,index}]}`：`object_id` 为 Grant 记录 ID，`index` 为该能力项在声明中的序号。条目取自最近一次轮询 ready 后得到的 Host 绑定快照，并只保留其中已经在本机安装网络（映射和路由已下发）的项；快照里出现但尚未安装网络的项不列出，安装后又被替换或退役的项也不保留。只取 `resource_kind` 为 1 且资源 ID 等于 `resource` 的能力项。本机没有访客入口、没有匹配事实或快照为空时返回空数组，不以 `NOT_FOUND` 区分从未写入和已退役。列出条目只表示本机已安装该配置，不承诺连接已建立、可连通或可达，也不表示访客会话、Consent、地址分配、策略条件、当前成员、对端或全网状态；不报告访客身份、公钥、映射地址、能力项端口、同一 Grant 的其他能力项、代理计数或 host 全局状态。管理或服务写入在途时本机可能尚未按新状态重建配置，此时返回可重试的 `MANAGEMENT_UNAVAILABLE`，不返回过时快照。参数只接受 `resource`，其他字段和非法 ID 返回 `INVALID_ARGUMENT`。CLI 为 `bee --admin-key FILE mgmt guest-status --resource HEX`：`--resource` 为 16 字节定长小写 hex，命令只接受这一个参数，未知或重复参数被拒绝。输出只表示本机已安装的转发绑定，不表示访客会话或连通性，也不返回凭证。

`events.subscribe {event}` 是本机单类提交事件订阅，只在 admin socket 提供；`member.sock` 上返回 `UNSUPPORTED`。参数严格为 `{"event":"commit_persisted"}`；其他事件名和未知字段返回 `INVALID_ARGUMENT`，这类检查位于身份认证和授权之后。它不接受幂等 key，带 key 同样返回 `INVALID_ARGUMENT`，也不提供公开的 `events.next` 或续订 token。认证沿用 `admin.sock` 的挑战签名，客户端在请求行之后不再发送数据。订阅不进入持久请求日志、不产生审计记录，也不改治理状态。

首帧成功为 `{v,id,result:{event:"subscribed",network,epoch,head_seq,head_id}}`，`network`、`head_id` 为定长小写 hex，`epoch`、`head_seq` 为规范十进制字符串。其后每帧是顶层 `{v,id,event:"commit_persisted",network,epoch,seq,commit_id}`，不再包在 `result` 里，`id` 沿用该订阅请求的 `id`；`seq` 与 `commit_id` 取自该节点的授权治理视图里已持久且连续的提交链，按 `seq` 逐条递增发放，不跳号也不补发，第一条事件的 `seq` 为首帧 `head_seq` 的下一个序号。认证失败在进入订阅之前返回 `UNAUTHENTICATED` 并关闭连接。订阅要求认证网络与当前治理视图一致，并在首帧和每次发放前按当前状态重新检查全网 `DELEGATE_ADMIN`。首帧时授权不可用则写回错误帧并关闭连接；已发出首帧的后续帧在管理写入在途、当前治理视图暂时不能完成鉴权时暂停等待，不按撤权处理。失权（撤权或认证网络与当前治理网络不一致）返回 `PERMISSION_DENIED`；治理视图不可用但不属于上述暂停情形时返回 `MANAGEMENT_UNAVAILABLE`；`epoch` 变化、连接提交的上一次序号与 owner 保留的位置不一致、缺少对应持久记录或无法与已持久提交 ID 对上、落后超过 8 条提交时返回 `CURSOR_EXPIRED`，错误帧写回后关闭连接；若后续帧不是 `commit_persisted`、或 `seq` 不等于上一条加一，连接直接结束，不再写回该帧。事件只表示对应 Commit 已在本机持久，不表示已物化、业务路由或地址已安装，也不表示其他节点收到。

连接层为已认证流式订阅单独保留 2 个槽，owner 同时保留 2 条位置；转为订阅后不再占用普通 8 个连接槽，也不占 `management.wait_commit` 的等待配额，槽位或位置已满返回 `RESOURCE_EXHAUSTED`。连接每次只等待并写出一帧，写完一帧才提交下一次拉取；等待下一条提交没有单独的空闲上限，只受整个订阅期限约束。该总期限为 60 秒，从连接转为订阅时开始计算；每帧写入最多 5 秒且不超过该总期限，单帧写入超时即终止连接，不再补发，每帧仍受 256 KiB 输出上限约束。鉴权请求行之后的任意额外字节、EOF（包括写侧半关闭）或读取失败即终止并清理位置。首帧前超时、连接关闭、期限到期、写入超时，或本机停机时清理订阅位置，都可以只看到 EOF，不保证还有终态帧。重连会登记新位置并从当前 head 重新开始，不回放历史；需要历史提交列表时用 `management.commits` 对账。扩展事件类型、历史回放、远程订阅和 SSE 仍是设计目标。

策略对象的签发者必须是当前成员，合法的策略主体则可以是非成员，例如 Guest 或外部主体；接收记录本身不授予成员身份或连接权限。Core 接受的合法 PolicyKey 组合不代表每种组合都在所有连接路径生效：启用管理面时，成员服务访问判定拒绝 `subject_kind != 1`；服务代理使用成员主体的访问与接收规则，Exposure 分别检查外部访问及目标成员的接收规则。实际判定还受对应路径的身份、租约和其他授权检查约束，不能把某一合法记录当作通用授权。

服务策略当前没有 typed 的直接读回或按策略对象 ID 查询接口；`acl.evaluate` 查询治理 ACL，不能替代服务策略判定。`services.list` 只列当前有效定义，`services.candidates` 只列候选，均不能确认策略写入是否发生。对于 `services.policy_put` 的 `RESULT_UNKNOWN`，同 key、相同参数只能在日志已有已知 outcome 时回读原结果；未终结 intent 仍返回 `RESULT_UNKNOWN`，需要通过适当的外部事实核实，不能换新 key 盲目重发。每次回读仍受当前认证、权限和服务状态约束。

上述四个服务写方法、`guest.grant`、`guest.revoke`、`exposure.lease`、`exposure.start`、`exposure.stop`、`proxy.start` 和 `proxy.stop` 都要求幂等 key。下文服务对象写入的序号预留与存储确认只属于签发对象的那些方法；`exposure.start`、`exposure.stop`、`proxy.start` 和 `proxy.stop` 只改运行表，不签名、不写服务存储，也不预留序号。服务定义、实例和撤销要求管理员和实际本机成员签名者分别具备所处理服务资源的 `PUBLISH_SERVICES`；撤销范围从现有事实推导，未知目标要求全网权限，授权通过后返回 `NOT_FOUND`。服务策略的管理员对精确服务资源同时需要 `PUBLISH_SERVICES` 和 `MANAGE_ACL`，包括 `deny` 和 `revoke`；本机成员签名者提交 `allow` 时还需要该服务资源当前的 `MANAGE_ACL`。非 `allow` 策略遵循现有收紧规则，仍检查本机成员身份和签名。服务记录固定由本机成员密钥签名，继续检查原有成员租约、所有权和委派；未启用服务或缺少签名能力返回 `SIGNER_UNAVAILABLE`。可确认的定义、实例、本机服务预算和撤销锚点容量不足返回 `RESOURCE_EXHAUSTED`，注册或策略状态不可用返回 `MANAGEMENT_UNAVAILABLE`；只有引用的定义 ID 与当前版本不符时返回 `STALE_VERSION`。已知容量拒绝作为终态，同 key 回读首次结果。成功 `{object_id,state:"committed"}` 只表示健康的已发布本机服务存储含该对象，不表示治理 Commit 或远端收到。序号用尽时，请求在签发服务对象之前启动后台序号预留；请求日志确认删除 intent 后返回可重试的 `RESOURCE_EXHAUSTED`，此时可使用相同 key 和参数再次请求。该响应确认本请求未签发对象，不确认后台预留已完成；后续写入仍须通过服务存储健康检查，预留失败会使存储拒绝写入。请求日志删除无法确认时返回 `RESULT_UNKNOWN`。其他提交返回错误时若服务存储 worker 仍在处理，或持久证明缺失，返回 `RESULT_UNKNOWN`，保留 intent 并先对账。策略容量拒绝与策略不可用可能使用同一内部错误，并可能先产生持久副作用；不得盲目重试。已持久化的终态不会自动重试。

`guest.grant` 由本机成员密钥签发访客授权声明。管理员对每个能力项的精确资源都需要 `MANAGE_ACL`，逐项检查，不要求全网范围；请求受理、二次授权和同 key 结果回读都会重新检查。声明期限是上限：本机签名者同样要对每个精确资源持有 `MANAGE_ACL`，该资源必须启用 `guest_policy`，有效期夹取到签发者权限期限和 `max_lease_secs` 之内。Core 随后按派生 GuestID、当前 GuestEpoch 和每个能力的 PolicyHead 校验整条声明，任一能力项不满足当前允许值时不保存该声明。成功 `{object_id,state:"committed"}` 只表示健康的已发布本机服务存储含这条声明，不表示访客会话、Consent、监听、地址分配或治理提交；该端点不产生地址能力，也不触发 `ALLOCATE_ADDRESSES`。

`guest.grant` 和 `guest.revoke` 与其他服务对象写入共用持久请求日志、序号预留和存储确认路径：序号用尽时在签发前启动后台预留，日志确认删除 intent 后返回可重试的 `RESOURCE_EXHAUSTED`；提交后服务存储仍在处理或持久证明缺失时返回 `RESULT_UNKNOWN` 并保留 intent。访客容量拒绝以 `GUEST_STATE_UNAVAILABLE` 作为已知拒绝映射到 `MANAGEMENT_UNAVAILABLE`，这个错误码不能证明只是容量不足；拒绝前已经推进时钟、预留或消耗序号，无法确认的持久结果仍按未知处理。结果未知时用 `guest.grant_status` 按精确资源回读：已有对象 ID 的条目、期限和签名撤销记录是存储事实，缺失条目不证明原请求未执行，没有已知对象 ID 时它也不能作为唯一对账依据。`management.capabilities` 只列治理能力授权，`ipam.claims` 与 `ipam.addresses` 只列地址声明，都不能证明访客授权声明或撤销记录是否写入。按对象与授权声明的实际状态核对后再决定是否重发，不要换新 key 盲目重试。版本化管理 API 当前不提供访客凭证导出（`guest.bundle` 未接入）和远端服务管理。`guest.grant_status` 只按精确资源列出授权声明记录，`guest.status` 只列本机已安装的转发绑定，两者都不报告访客会话和可用性。

旧 `guest_bundle` 命令仍从 `member.sock` 直接回复凭证；一次性 `member` 可从 stdin 处理该命令并将回复写到 stdout。常驻模式必须配置 `control_socket`，不从 stdin 接收该命令。旧导出在受管节点上还会为所选能力项发起地址分配请求，因此不能作为无副作用查询接入管理 API。凭证不应重定向到日志。

撤销与后续签发是两件事。撤销单条 Grant 记录只影响该记录，之后可以用新的 nonce 重新签发同一 Guest 身份，并按上面的写入路径持久化；撤销 GuestID 则使该身份下所有 Grant 不可用，本机再次为它签发会在 Core 的能力检查阶段被拒，声明不会写入服务存储，因此本地新签发不是无条件可持久。资源级 `MANAGE_ACL` 只覆盖该精确资源，不能用于撤销未知目标或整个 Guest 身份，补足那一项资源授权也不会放宽全网要求。同步接收只按签名、成员和结构接受并保存已签事实；GuestID 已被撤销时接受的 GuestGrant 仍然不可用，接受一个已签事实不等于该声明可用。

本机 `exposure_enabled` 默认 `false`，是启动时读取的静态配置，不参与热重载。禁用时 `exposure.lease` 和 `exposure.start` 在 typed 授权中、写 intent 之前就返回 `UNSUPPORTED`，包括重启后已改为禁用但仍留有历史记录时的同 key 回读；`exposure.stop` 不受这个开关限制。这个开关既不替代也不放宽 Core 的租约校验。成功 `{object_id,state:"committed"}` 只表示健康的已发布本机服务存储含这条租约声明：不打开监听，不新增 listener，不接入业务流量，也不表示策略、policy head、backend 或 host permit 已通过，这些判定仍属于 `exposure.start` 和 legacy `expose` 的启动路径，声明已持久也不保证该 ExposureID 没有冲突。已知拒绝中，`EXPOSURE_CAPACITY` 作为终态映射为 `RESOURCE_EXHAUSTED`，`EXPOSURE_RETIRED` 映射为 `CONFLICT`，签发者状态不符返回 `PERMISSION_DENIED`，非法字段返回 `INVALID_ARGUMENT`。提交后服务存储仍在处理或持久证明缺失时返回 `RESULT_UNKNOWN` 并保留 intent，不提前猜测结果。legacy 的 `exposure_lease` 和 `expose` 命令保持原行为。

`proxy.status {service}` 和 `exposure.status {exposure}` 只在 admin socket 提供，`member.sock` 上返回 `UNSUPPORTED`，当前也没有对应的 CLI typed 命令。两个方法都只接受一个 16 字节对象 ID（定长小写 hex），其他参数返回 `INVALID_ARGUMENT`；它们不接受幂等 key，带 key 同样返回 `INVALID_ARGUMENT`。两者都按当前治理状态要求该服务资源的 `PUBLISH_SERVICES`：`proxy.status` 直接按 `service` 判定；`exposure.status` 先把 ExposureID 映射到唯一有效的租约声明服务，运行项优先，其次是已验签的只读租约索引，不按 ExposureID 自身授权。治理视图不可用时返回 `MANAGEMENT_UNAVAILABLE`。未知、过期、已撤销或多条声明冲突，以及未命中运行项又无法证明唯一有效服务时，一律返回 `PERMISSION_DENIED`，与无权一致，调用者无法据此区分从未写入、已过期和已撤销。未命中运行项时需要读取已发布定义或租约索引，此时服务存储或注册表不可用返回 `MANAGEMENT_UNAVAILABLE`，不用空的 `running:false` 冒充正常。

运行项直接读本机 owner 的代理表和 Exposure 表：`proxy.status` 命中返回 `{service,running:true,listen,active,accepted,rejected,bytes,selections,healthy,backends:[{addr,healthy,selected}]}`，未命中返回 `{service,running:false}`；`exposure.status` 命中返回 `{exposure,service,running:true,listening:true,listen,active,accepted,rejected,bytes,selections}`，未命中返回 `{exposure,service,running:false,listening:false}`。运行项只表示本机 owner 当前正在管理该项，字段是本地已观测的计数、监听地址和代理自己的后端健康标记；它有项不代表 listener 已绑定或正在接受连接，不代表后端健康、策略允许或可连接，也不代表对端和全网状态。管理或服务写入在途时代理会被暂停而运行项仍留在表中，`running:true` 与 `listening:true` 因此只是运行表事实。服务计划派生出不同监听地址时，代理停止转发且保留原监听，`proxy.status` 仍报告原绑定地址；要切换地址需显式停止再启动。两个查询只读运行表和既有已验签索引：不建立连接、不探测后端、不推进时钟、不写入，也不受 `exposure_enabled` 影响，该开关只拦 `exposure.lease` 和 `exposure.start` 写入。legacy `member.sock` 的 `proxy_status` 和 `exposure_status` 是另一条入口，语义与这两个 admin 查询不同。

`exposure.start` 和 `exposure.stop` 的成功结果只描述运行表：`{exposure,state:"started"}` 表示该 ID 已进入本机运行表，`{exposure,state:"stopped"}` 表示已移出运行表并转入既有退役队列。两个结果都不承诺监听已关闭、端口已释放或已有连接已断开，停止也不等待这些清理完成；当前运行状态另用 `exposure.status` 读取。同 key 回读返回首次持久化的结果，进程重启或运行表已清空时不会因此重新监听；每次回读仍按当前状态认证、授权，并要求当前仍能证明该 ExposureID 对应的服务范围。

`proxy.start` 和 `proxy.stop` 的结果同样只描述代理运行表：`started` 附带本次实际绑定的 `listen`，不保证监听已开始接受连接、已有可用后端或可连通；`stopped` 不保证旧监听和端口已释放。同 key 回读返回首次持久化的结果，重启或运行表已清空时不会因此重新打开监听；每次回读仍按当前状态认证，并要求管理员当前仍在该服务资源上持有 `PUBLISH_SERVICES`。以上四个运行表方法返回 `RESULT_UNKNOWN` 时都保留 intent，先按状态查询对账，不换新 key 重试。

当前已实现的分页游标绑定认证通过的网络和管理员公钥，以及方法、查询和视图，`guest.grant_status` 还绑定资源与已列出的条目内容，`audit.list` 绑定可见窗口的 `oldest_seq`、`latest_seq` 和 `after_seq` 而不绑定条目内容；每页仍按当前状态重新授权。游标在进程内有效期最多 60 秒，进程重启、身份、绑定的视图或审计窗口变化后需从头查询。daemon 当前只配置一个管理公钥，切换公钥需要重启，重启也会更换游标签名密钥；身份绑定同样适用于其他网络或主体的游标隔离。

要求幂等 key 的写方法使用本地受保护的持久请求日志：调用 owner 前同步 intent，已知结果同步后才回执；重启后未终结的请求返回 `RESULT_UNKNOWN`，不自动执行。每次回读仍重新认证并按当前状态授权。`config.get`、`config.validate`、`config.reload` 和 `config.reload_status` 支持有限的本机 TOML 热重载：可处理 `bootstraps`、`packet_acl` 和部分 connectivity 字段，其他字段要求重启。非持久 overlay 只保留在运行期；后续对不同字段进行持久变更时，不会把该 overlay 写入文件。强操作系统隔离、多主体、远程管理、审计导出、自动清理与外部锚定、扩展事件流（更多事件类型、历史回放、远程与 SSE）、票据与 rejoin、多节点摘要，以及 `members.add`、`members.remove`、`connectivity.mapping_set`、`connectivity.seeds_replace`、`connectivity.dht_set`、`node.bench_start`、`node.bench_status` 等端点尚未实现，只在下文设计中给出；完整授权模型、热重载状态机和整体契约尚未通过验收。

请求日志位于节点 `state_dir` 的 `management-requests/records.json`，绑定网络及节点身份，按网络、主体、方法和 key 的域分离摘要索引；记录参数规范摘要、原始墙钟秒数和非敏感终结响应，不保存请求 ID、原始参数、签名提案或 token。最多保留 4096 项，24 小时后仅清理终结项；未终结项不逐出，满时拒绝新写。文件以受保护的临时文件同步、同目录原子替换和目录同步更新；整体文件上限 10 MiB，每次写入需要重写当前日志。日志的序列化和写盘在后台执行，同一时间只处理一项带 key 的写请求；写入期间，已授权的只读查询和已确认的历史结果仍可读取，新的带 key 写请求在授权后可返回可重试的 `RESOURCE_EXHAUSTED`，表示该请求未执行。intent 落盘后执行前再次按当前状态授权；已经受理的请求即使客户端断开也继续处理。intent 落盘后，二次授权和执行前置检查的明确拒绝按终态保存，同 key 回读得到同一结果；只有列明可复用 key 的暂态拒绝才例外。同一个 `MANAGEMENT_UNAVAILABLE` 在 intent 落盘前可能可重试，应以响应中的 `retryable` 字段为准。服务进入清理时，仍在 intent 阶段的请求不再执行，等待写入结束后保留未终结记录；已经执行的请求等待 outcome 写入结束。intent 持久化失败时，请求尚未发送给 owner，当前进程停止日志写入；已确认且仍在保留期内的结果仍可按当前授权回读。若替换后的目录同步未获确认，重启后读到的落盘 intent 仍按结果未知处理，不自动重放。成功回读表示首次接受时的结果，不表示运行时配置 overlay 在重启后仍存在，也不表示 `queued` 已提交；治理操作可用已有 `management.op_status` 对账。

本机 keyed 写审计是 opt-in 的静态开关 `admin_audit`，默认 `false`，只在启动时读取，不参与热重载；开启时要求同时配置 `admin_socket` 和 `admin_public_key`，只打开开关而不配置管理公钥会在配置加载时被拒绝。启用后，admin socket 上通过认证并已通过初次授权的 keyed 写记录到管理审计目录中的 `audit.ndjson`：目录 0700，日志与锁 0600 且 nlink 为 1，经已有目录描述符和 `O_NOFOLLOW` 打开；每段首行是同一格式的段头，绑定版本、网络、节点、段号与上一段末序号；其后每次写入先记一条 `attempt`，完成后再记一条且仅一条终态。记录只含 principal_id、固定方法枚举、墙钟秒数、序号、枚举结果和稳定原因码，不写请求原文、参数摘要、签名、token 或凭证。

管理审计目录由可选 `admin_audit_dir` 指定，缺省 `/var/log/bee/management-audit`。该值是要写入的最终目录本身而非文件：须为不含空段、`.` 或 `..` 的绝对路径，直属父目录须预先存在且只由运行用户访问；配置只校验路径形状，属主与权限仍由打开审计的既有检查判定；打开直属父目录和审计目录时均不跟随该路径最后一级的符号链接，也不创建或修改父目录。段数由可选 `admin_audit_rotate_segments` 指定，取 2..=8 且含活动段；未填时从不切新段。两者都只在 `admin_audit=true` 时接受，且只在启动时读取，不参与热重载。改到另一个目录即开始该目录自己的历史；审计不自动发现、迁移、修复或删除其他目录的日志。

记录的方法固定为以下 17 个：`node.disconnect`、`node.stop`、`connectivity.stun`、`connectivity.dht_secret_rotate`、`management.submit_op`、`config.reload`、`services.definition_put`、`services.instance_put`、`services.policy_put`、`services.withdraw`、`guest.grant`、`guest.revoke`、`exposure.lease`、`exposure.start`、`exposure.stop`、`proxy.start` 和 `proxy.stop`。legacy `member.sock` 命令不经过管理认证，不记录。未通过认证、初次授权，或 envelope、方法和幂等 key 这类在进入持久流程之前完成的检查失败，以及命中已有幂等结果或进行中 intent 的回读、`exposure_enabled` 为 `false` 时在授权前就返回 `UNSUPPORTED` 的请求，都不产生记录；只有新的、已通过初次授权和进行中检查的 keyed 写才会先落一条 attempt。进入持久流程后，owner 的字段校验和明确拒绝会留下 `failed` 终态，例如 `node.disconnect` 指向本机，`proxy.start` 遇到运行表容量或监听冲突。

`succeeded` 只表示 owner 方法已经返回成功结果，不表示 journal outcome 已写入、客户端已收到回复、治理已提交或业务已物化。`failed` 带原因码，表示方法返回的明确错误，包括终态拒绝；它不保证没有产生状态变化。`cancelled` 用于可证本次请求未交给 owner 的场景：journal intent 未能写入时原因码为 `RESOURCE_EXHAUSTED` 或 `INTERNAL`，停机前尚未执行时原因码为 `CANCELLED`。`unknown` 带观察码 `RESULT_UNKNOWN`，只表示结果无法确认，不表示成功或失败。`CANCELLED` 是审计记录里的观察码，不是新的 RPC 错误码，RPC 仍只返回既有稳定错误码。

停机时仍在 intent 阶段的写不会执行：有 attempt 时写一条原因码为 `CANCELLED` 的 `cancelled`，RPC 回复 `RESULT_UNKNOWN`，journal intent 保留而不完成，重启后不重放，同 key 回读仍是 `RESULT_UNKNOWN`。停机或提交确认时已无法证明结果的其他写写 `unknown`，同样保留 journal intent。客户端收到 `RESULT_UNKNOWN` 时，审计里可能是 `cancelled`、`unknown`、`failed` 或 `succeeded`；只有 `cancelled` 能保证请求没有交给 owner。其他 `failed` 只表示方法返回了明确错误，可能已经产生部分状态变化，例如 owner 清理未能完成。没有终态的 attempt 出现在审计终态写入失败或进程被强制终止时，事后观察不能据此判断是否执行。

attempt 先于 journal intent 和 owner 执行持久化。journal intent 持久化失败时请求没有发给 owner，会补一条原因码为 `RESOURCE_EXHAUSTED` 或 `INTERNAL` 的 `cancelled` 终态。终态与 journal 结果在同一个阻塞 worker 中写入，审计终态先于 journal 完成；审计终态写不进去就不写入 journal outcome，RPC 回 `RESULT_UNKNOWN` 且不释放该 key。活跃的 owner 路径不为这类诊断写进程日志，结果以 RPC 的 `RESULT_UNKNOWN` 和审计日志实际落盘的内容为准。审计 worker 丢失时审计与 journal 句柄一并失效，此后除下文所述的紧急 stop 外，keyed 写都会被拒，不会在无审计的情况下执行。正常在途的忙碌语义与请求日志一致：同一时间只处理一项 keyed 写，其余已授权的写请求得到可重试的 `RESOURCE_EXHAUSTED`，不产生审计记录，也不需要等待审计。

审计是启动前置条件：目录或文件权限不安全、锁被占用、目录已存在而日志缺失、已存在的日志文件为空、记录与绑定的网络和节点不符、序号、行长、结构或 attempt 关联不成立、尾部不完整、缺少中间段或多出游离段、段头不连贯或任一段超过 16 MiB，都会导致启动失败，进程不会进入可处理管理请求的运行状态，也不补建日志、不创建替代文件、不截断、不覆盖、不轮转、不清理。审计没有按时间保留或清理记录的机制；请求日志的 24 小时只清理请求日志自身的终结项，不适用于审计。启动结果只按 ready 行和退出码判断：监听 socket 的建立早于审计打开，启动中途失败时也可能短暂看到 socket 路径，不能据此认为已经就绪。只有本次新建审计目录才初始化日志并写入第一段段头；管理审计目录仍在而日志缺失属于启动失败，不补建。整个目录连同日志一起遗失与首次启用无法区分，也没有额外标记，日志会以新的段头从第一段重新建立。

每段上限 16 MiB，含该段首行。首段与后续段使用同一种段头，绑定版本、网络、节点、段号与上一段末序号，首段的上一段末序号为 0。仅当一条 `attempt` 连同它的最大终态无法一起容纳时才切新区段，旧段原样保留，序号与 attempt 关联跨段连续。打开时按序号逐段校验段头、序号、行长、结构与 attempt 关联，缺少历史段、存在游离段或配置段数少于已有段数都拒绝启动，不迁移、不修复、不补建。轮转只切新段，不删除、不覆盖旧段。

运行期写入、同步或元数据异常、切段失败后，该实例拒绝继续追加；活动段容满且不再切段（未启用段数或已达配置段数）时整条记录不写入，写 attempt 前仍为它的最大终态预留空间。这些情况下新的 keyed 写在写 journal intent 之前就被拒、请求不发给 owner，已确认且在保留期内的结果仍可回读。审计内部错误名和固定告警文本只用于进程日志与诊断，不新增、也不复用为 RPC 错误码；活跃的 owner 路径不为通用诊断写进程日志。

`node.stop` 是唯一在审计不可用时仍然执行的安全停止，并且只在通过认证、初次授权和参数检查之后走这条路径：attempt 写不进去时继续停止，但不会记录成功；审计 worker 丢失使 journal 也不可用且没有在途写时，已授权的停止请求同样执行，不写 journal outcome、不记审计终态，回复 `RESULT_UNKNOWN`。这条路径以及停机时的其他收尾保留固定告警：停止因审计 worker 丢失而无审计终态时写 `MANAGEMENT_AUDIT_STOP_UNCONFIRMED`；停止已执行但审计终态未确认时写同一文本；审计终态已写入而仅 journal 结果无法完成时写 `MANAGEMENT_RESULT_UNKNOWN`，此时不构成审计缺口；停机收尾的观察终态写入失败时写 `MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED`。attempt 未写入或终态未确认时构成审计缺口；容量耗尽或审计不可用时的紧急停止同样会丢失记录，不能据日志断言停止未发生或一定成功。这些文本不含请求参数，也不是 RPC 错误码。

`audit.list {cursor?,limit?,after_seq?}` 只读本机审计日志的进程内摘要窗口，只在 admin socket 提供，要求全网 `DELEGATE_ADMIN`；每页按当前治理状态重新授权，治理视图不可用返回 `MANAGEMENT_UNAVAILABLE`。审计关闭返回 `UNSUPPORTED`；审计曾启用但日志已降级、审计句柄已丢失或正被在途 keyed 写借用时返回可重试的 `MANAGEMENT_UNAVAILABLE`，这些情况都不以空窗口冒充正常。窗口保留最近 4096 条已持久记录，按序号升序；启动校验解析出的记录按同一上限播种，运行期只有已经写入并同步成功的记录才进入。查询从不新增磁盘读取，不轮转、不保存快照，也不参与日志校验。16 MiB 上限约束每一段并包含该段首行；多段记录合并进同一窗口，4096 条只是进程内查询窗口，淘汰只丢弃内存副本，不删除、不截断磁盘记录或旧段。`limit` 默认 50，只接受 1 到 100；`after_seq` 为规范十进制字符串，按序号排除式过滤，只返回 `seq` 大于它的记录；缺省时从可见窗口起点开始，显式 `0` 只在最早序号为 1 或窗口为空时可用，窗口已淘汰旧记录时 `0 < oldest_seq - 1` 同样返回 `CURSOR_EXPIRED`，大于最新序号返回空页。窗口没有任何记录时 `view.oldest_seq` 与 `view.latest_seq` 都为 `null`，`after_seq` 不会因此过期，结果为 `items: []`。游标绑定认证网络、管理员公钥、窗口的 `oldest_seq`、`latest_seq` 和本次 `after_seq`，窗口边界变化、游标过期或偏移超过匹配条数返回 `CURSOR_EXPIRED`，从头查询；游标不绑定条目内容。每条记录就是一条已持久摘要：`seq`、`wall`、`principal`、`method`、`outcome`、`attempt` 和 `reason`。`seq`、`wall` 与 `attempt` 为十进制字符串，`principal` 为 32 字节小写 hex，`method` 为固定方法名，`outcome` 为 `attempt`、`succeeded`、`failed`、`cancelled` 或 `unknown`。`attempt` 条目输出 `attempt` 和 `reason` 两个键，值均为 `null`，不是省略键；`succeeded` 带被终结的 attempt 序号但原因码为 `null`；`failed`、`cancelled` 和 `unknown` 同时带 attempt 序号和固定原因码。条目不按主体过滤：拥有全网 `DELEGATE_ADMIN` 即可读取窗口内所有主体的记录；响应不含请求原文、参数摘要、签名、token、凭证或代理后端材料。`view` 只有 `oldest_seq`、`latest_seq` 和 `observed_at`，不报告治理 head、epoch 或 digest。查询不接受幂等 key，带 key 返回 `INVALID_ARGUMENT`；查询不写入、不推进时钟、不产生审计记录。`bee audit list [--after-seq N] [--limit N] [--cursor TOKEN]` 只取一页并按原值转发已给出的参数，缺省时不补值；`--after-seq` 须为规范十进制字符串，`--limit` 限 1 到 100，`--cursor` 可与原 `--after-seq` 并用。CLI 原样打印响应的 `items`、`view` 和 `next_cursor`，不续页也不写日志。全量导出、自动清理、未认证和授权失败请求的拒绝审计、外部锚定、扩展事件订阅（更多事件类型、历史回放、远程与 SSE）和远程管理仍未实现。

持久 TOML 热重载在 intent 落盘和当轮授权后，将文件比较、替换与同步交给后台执行。写入期间 `config.get` 返回旧的运行时配置、`effective.state: "applying"` 和 `effective.durable: false`；只读请求和已确认的历史结果仍可处理。`config.reload` 和 `config.reload_status` 的顶层 `durable` 只表示本次 patch 已写入并确认目录同步；`effective.durable` 反映整份当前配置是否与已同步文件一致且已完成激活，运行期 overlay、激活未完成或失败都会使其为 `false`。单次重载成功不代表其他组件的故障已消除：`effective.state` 会保留未修复组件的 `degraded` 状态，直到该组件经新请求成功更改或关闭，或重启后从可用配置恢复。重载返回的 `effective` 与对应状态查询一致，异步激活结束后查询会更新。`config.get` 的配置是声明视图，bootstrap 安装失败可能已经部分增加新 pin，声明不等于实际后端或 pin 的清单。

文件替换后目录同步失败时，结果报告 `CONFIG_DIRECTORY_SYNC_FAILED`、`degraded` 和 `durable: false`，文件可能已经更新。写盘后激活失败时，文件也可能包含尚未激活的声明；重启会重新读取磁盘，操作前应检查并修正文件，避免恢复过宽允许。DHT 或 mapping 激活失败不恢复旧后端，也不自动重试；操作者修正条件后可发起新请求，或在检查配置和原有恢复条件后重启。热重载不会恢复旧允许。

持久写入的 CAS 发现源文件被外部更改或删除时返回 `STALE_VERSION`，保留此前运行配置和 generation，并在 `config.get` 标记 `effective.source_changed: true`、`effective.state: "degraded"` 和 `effective.durable: false`。不会轮询或自动采用外部修改；校正文件并遵守原有恢复要求后重启，外部编辑才会生效。同 key 的终态不会重放，正常完成的持久写入会重新确认磁盘状态。处于 applying 或文件锁被占用且可确认尚无文件副作用时，返回可重试的 `RESOURCE_EXHAUSTED`。其他已持久终态不复用这条重试路径。

配置文件仍须由当前 euid 所有、不允许组或其他用户访问，使用 no-follow 打开；父目录本身须为无符号链接及 `..` 的规范路径、由当前 euid 所有且不可被组或其他用户写入。保留已有 bootstrap pin 时更改其票据或端点，以及需要超出容量限制的新旧 pin 重叠或暂态容量的替换，均要求重启。无需放宽这些保护要求。开始停机时等待在途文件写入和已摘除后端的清理结束，不再启动新的运行时激活；清理失败计入停机结果。未发布结果的请求保留 intent 并返回 `RESULT_UNKNOWN`，重启不会自动重放。运行时激活使用当前节点状态和时间重新检查 bootstrap 与连通性约束。

客户端在保留期内用相同 key 回读 `node.stop` 的旧结果时，得到的是先前停止的结果，不会停止后来启动的进程。要发起新的停止，先通过 `node.status` 区分当前状态，再为新操作使用新 key；遇到 `RESULT_UNKNOWN` 时先对账，不要盲目更换 key 重试。

`management.submit_op` 的重试会重新认证调用者并检查原 proof 的当前权限，包括网络、epoch、状态和作者隔离条件。缓存有效期内，相同 key 和完全相同的请求参数返回原响应；已签提案的 OpId 若与本机已提交记录一致，也可以查询提交结果，两种路径都不会再次执行提案。历史结果查询不重新检查提案的执行有效期、父依赖或动作当前是否可执行；proof 自身仍须在查询时有效。新提案只在当前 proof 和动作权限可独立确定时报告已声明的缺失父操作，RPC 返回可重试的 `MISSING_DEPENDENCY`。例如 root 撤销的目标授权本身是缺失的父操作时可以报告缺失；委派者撤销未知授权时，目标范围和祖先关系尚无法确认，仍拒绝。ACL 删除的 `expected` 父操作缺失时，只有具备全网 `MANAGE_ACL` 才能独立确认权限；未知 proof、范围不符和未声明为父操作的未知目标均不会因此报告缺失。提案的实际执行仍按原有顺序检查来源、父依赖、授权和动作条件。

本地 admin 协议中普通 RPC 每连接处理一个请求；认证后的 `events.subscribe` 连接是例外，按上文单类订阅的期限逐帧写回。两个 socket 的版本化请求均要求 `id` 为 1..128 字节的字符串，`method` 不超过 64 字节；长度按 UTF-8 字节计算；若 `id` 超长，错误响应的 `id` 为 `null`。服务端先发送一行 JSON challenge，包含 `v: 1`、网络 ID `network` 和新生成的 32 字节随机数 `nonce`，后两者为十六进制。客户端以 Ed25519 签名以下字节的拼接：`bee-admin-request-v1\0`、32 字节网络 ID、32 字节 nonce、请求原始字节的 SHA-256 摘要；摘要不含行尾换行。客户端随后发送一行：64 字节签名的十六进制、一个 ASCII 空格、JSON 请求原始字节和换行。服务端验证签名后处理请求并回复一行 JSON。请求不能含回车或换行；输入、输出和连接数量均有上限，普通请求使用 5 秒期限，`management.wait_commit` 使用单独等待额度和较长期限；`events.subscribe` 使用 60 秒总期限，每帧写入最多 5 秒且不超过该总期限。

## 背景与范围

需求是完备的管理 API；当前实现范围和限制以上述说明为准。下文保留完整设计，其中的端点、限制和状态机不代表均已实现。现有行为以源码和现行文档为准。与 [治理](governance.md)、[配置编码](management-config-encoding.md)、[同步和存储](management-sync-storage.md)、[连通性契约](connectivity-contracts.md)、[服务与 Guest](service-and-guest.md)、[IPAM](ipam.md)、[纯 TCP](raw-tcp-transport.md)、[常驻成员与本地控制](../member-daemon.md)共同阅读。

### 现状与缺口

* `member.sock` 是同 euid 的 0600 Unix socket，一连接一条 JSON 行，8 并发、输入 64 KiB、输出 256 KiB、5 秒期限。`service/runtime.rs` 的 29 个操作是 `status`, `statistics`, `config_submit`, `config_status`, `stun`, `stun_status`, `disconnect`, `definition`, `instance`, `policy`, `candidates`, `proxy`, `stop_proxy`, `proxy_status`, `guest_resource`, `guest_grant`, `guest_bundle`, `guest_status`, `exposure_lease`, `withdraw`, `revoke`, `expose`, `exposure_status`, `stop_exposure`, `stop`, `bench_start`, `bench_status`, `dht_secret_rotate`, `dht_seeds_refresh`。它不是独立管理员认证或远程管理边界；同 UID 恶意进程不在其隔离范围。
* `management::Plane` 支持有界提案队列、根确认链、持久化先于发布和反熵；`submit_config` 成功只意味着排队，不是提交。`management::State` 有 13 种 Action、7 个稳定能力位，`M8O1`/`M8C1` 是固定二进制签名对象；tag 11 由连通性契约补充，tag 12/13 定义包过滤规则。
* `config_submit` 和 `definition`、`instance`、`policy`、`guest_grant`、`exposure_lease` 依赖原始 hex；typed 管理界面尚未覆盖完整契约。成员 TOML 配置支持上文所述的有限热重载，完整热重载状态机仍待实现。分页游标、`management.wait_commit`、opt-in 的 keyed 写审计日志与分段轮转、`audit.list` 摘要窗口查询和本机单类 `events.subscribe` 提交事件订阅已按上文实现，范围以上文为准；审计导出、自动清理、拒绝审计、外部锚定、本机单类提交事件订阅之外的扩展事件流（更多事件类型、历史回放、远程与 SSE）和通用远程控制面尚未实现。断线后结果可能未知；管理员既非一定是成员，也不应被同 UID 自动提升为治理根。
* 本机代理启停只在 admin socket 提供，与 legacy 的 `proxy`、`stop_proxy` 共用运行表和启动路径，当前没有对应的 typed CLI。运行项只存在于进程内，重启后需要显式重新启动；监听地址和后端完全由 plan 决定，调用者无法指定。服务计划派生出不同监听地址时不会自动迁移，需要显式停止再启动。
* 当前成员配置（`member_config.rs`）已采用受保护的 TOML（`member.toml`，通过 `toml_edit` 解析与带中文注释渲染，不再接受 JSON 配置文件）。本设计要求管理 API 的配置读写与增量变更保持 TOML 注释往返和既有安全校验；现有本地命令与 `member.sock` 兼容保留，迁移不允许扩大其权限。

## 决策：架构与边界

以下为完整设计目标；现有 admin socket 的认证与授权限制见文首。

```text
 local operator ── peer credentials + principal proof ── admin.sock ─┐
 remote operator ── optional mTLS / reviewed mesh gateway ──────────┤
    typed API / auth / limits / audit ── bounded owner commands ────┤
                         member owner ── Plane / service / connectivity
 lifecycle client ── member.sock (existing same-UID semantics) ─────┘
 privileged host helper ── existing private IPC / TUN / routes
```

`member.sock` 及 host helper 仍负责本地生命周期和数据面，保留既有安全及关闭契约；管理 socket 是独立路径、权限、监听器和请求队列，不能让 API 直接取得 TUN、任意文件或 host IPC。owner 串行执行命令，协议维护不等待客户端或慢输出。迁移期间旧 socket 仍可执行其现有命令，因而不能声称新 RBAC 隔离同 UID 进程；部署若需要此隔离，必须把旧 socket 和 runtime UID 放入更强的操作系统隔离，或经另行评审限制旧入口，不能仅隐藏路径。

默认仅本地 Unix `admin.sock`；可信目录和 socket 使用不低于现有目录固定、no-follow、owner/mode、已有路径拒绝及按 inode 清理规则。API 不以任意传入路径打开密钥或配置。远程默认关闭；远程管理首选独立监听的 mTLS HTTP/JSON-RPC，明确证书信任和管理授权，与 Mesh listener、业务端口及数据帧隔离。可替代方案是经评审的签名 mesh CONTROL 网关，需另行定义版本、消息码/协商、端到端加密及分片、重放、路由和限额；已有 0x14 仅承载固定管理同步消息，不能塞 JSON 或假设提供机密性。两个方案均不改变 raw TCP 只承载现有 Noise/Mesh 帧、不在 Mesh TCP 上叠 TLS 的决定；mTLS 仅属于独立管理服务。CONTROL 的 985B message、UDP 1200B 等上限及原 Cookie/认证/额度继续适用，不能为管理 RPC 透支。

## 身份、授权和签名者

`PrincipalId = BLAKE3("mesh-principal-v1\\0" || Ed25519 public key)`，不是 NodeId、UID 或证书 subject 字符串。新管理服务只在 managed state 健康时开放治理授权，未托管模式默认拒绝治理 API；不将旧平权成员权限自动转换为管理能力。

* 本地使用内核 peer UID 加受保护、启动时配置的 `uid -> Ed25519 public key` 精确映射，或在该 UID 的基础上以一次性服务端随机 challenge 签名证明持钥。挑战绑定协议版本、网络、socket 会话和到期，单次消费；同 UID 凭据映射本身不能抵御同 UID 冒用，强隔离使用独立 UID/密钥和 PoP。绑定配置由本地受保护配置及其文件系统权限建立，不允许调用者自报 UID 或 PrincipalId。
* 远程 mTLS 校验证书链、用途、时效和吊销策略，并以受保护的显式证书 SPKI 指纹到 Ed25519 公钥映射得出 PrincipalId；不从可自行选择的 CN 推断。禁用未知、过期、撤销和歧义映射；连接中的证书轮换、撤销和授权变更应终止或重验会话。网关必须验证原调用者签名/绑定，不能把网关 NodeId 作为调用者或接受可伪造的转发头。审计可同时记录网关身份。
* 映射不是能力授予。每次访问及执行前，按当前可用 `State::permits(principal, bits, scope, now)` 检查，且由目标当前已提交对象推导 scope；不能相信请求自报范围。写入再由 `State::validate_proposal`/根在提交时按提交前状态核验签名、proof、scope、时效、父、委派和资源。排队后撤权可使操作拒绝，不得以入队时的检查代替提交检查。根只按现有 `State` 规则特权处理；隔离作者、不可用状态仍拒绝。

真实 bit 是 `MANAGE_MEMBERS` (1)、`MANAGE_ACL` (2)、`ALLOCATE_ADDRESSES` (4)、`MANAGE_IP_POOLS` (8)、`PUBLISH_SERVICES` (16)、`MANAGE_PEERING` (32)、`DELEGATE_ADMIN` (64)。需求中的 `MANAGE_GUESTS`、`MANAGE_SERVICES` **不是现有 bit**：拟议端点分类别名分别要求 `MANAGE_ACL`（Guest policy/grant）和 `PUBLISH_SERVICES`（service/instance/proxy/exposure）；Guest 涉及地址另需 `ALLOCATE_ADDRESSES`，服务策略另需 `MANAGE_ACL`。这些检查是新 API 的附加门禁，不改变服务与访客对象所有权、成员 revision、Policy、Grant 和 Exposure 现行签名规则，不能让一个独立管理员公钥冒充成员签名者。治理 tag 11 用 `MANAGE_PEERING`；旧治理文档中 peering 无动作的描述以当前代码及连通性契约为准。未知 mask 位拒绝，不创建新 bit。

| 操作族 | 访问控制（`N`=Network；`R(x)`=精确 Resource） |
|---|---|
| 成员、票据、rejoin | `MANAGE_MEMBERS`, N；Authority 私钥及票据签发是独立信任角色，不由能力自动取得 |
| ACL、GuestPolicy | `MANAGE_ACL`, R(目标 resource)；规则替换同时覆盖旧和新 resource，删除从已提交规则取范围 |
| 包过滤 ACL | `MANAGE_ACL`, N；CIDR、节点和通配符规则可以影响整个网络 |
| 池 / 地址保留或释放 | `MANAGE_IP_POOLS`, R(pool) / `ALLOCATE_ADDRESSES`, R(pool)；释放从已提交 claim 取池 |
| 连通性 | `MANAGE_PEERING`, R(node_resource(node))；本地配置替换涉及全局策略时 N |
| 授权委派/撤销 | `DELEGATE_ADMIN`, 目标 scope；子 mask、期限、scope、深度和祖先约束仍由 State 校验 |
| service/instance/proxy/exposure | `PUBLISH_SERVICES`, R(service)；policy 另需 `MANAGE_ACL`；暴露监听还须本机 opt-in 和原 permit |
| Guest grant/revoke/bundle | `MANAGE_ACL`, R(resource)；多 resource 每个均检查，相关 IPAM 再检查池能力；bundle 是敏感凭证 |
| 状态、列表、事件、审计 | 无通用 READ bit：按所读对象对应上述能力与 scope 过滤；node 全局诊断、审计使用 N 的 `DELEGATE_ADMIN`。不泄漏未授权对象数量、游标或目标存在性 |
| 本机 reload、stop、主动 STUN、secret rotation、bench | 只允许本地 socket 的显式 local-operator UID allowlist，且分别要求 N 的 `MANAGE_PEERING`（reload 按变更字段再逐项检查）；`stop`、`stun`、`dht_secret_rotate`、`bench_*` 永不远程转发。local-operator 不是新治理 bit |

`disconnect` 属于影响本机连接的操作：本地或远程均需 `MANAGE_PEERING` R(node_resource(peer))，只撤本机 intent，不改变 Trust。允许本地 stop 的例外是在 managed state 不可用时由 allowlist 执行安全关闭；不得由此打开任何其他 API。初始身份绑定/恢复由带文件权限的离线操作完成，不提供无认证的 bootstrap API。

## 结构化 DTO 与规范字节

API v1 对象使用封闭字段、明确类型：ID 用定长小写 hex（32B ID 64 字符，16B ID 32 字符），IP/CIDR 用解析后规范值；布尔为 JSON bool，u64（包括时间、序号和 `18446744073709551615` 永久值）用无前导零十进制字符串，u16/u32 可用 JSON 整数，禁止浮点、负数、溢出、重复键、未知字段、未知枚举及非规范集合；`observability.statistics` 的 `snapshot` 是数字格式的明确例外，其中的 `u64` 保持 JSON 整数，读者需保留 64 位整数精度，见下文 Observability 与 Audit。时间是 Unix 秒；单调期限不对外伪装成墙钟。`Scope` 为 `{"kind":"network"}` 或 `{"kind":"resource","resource_id":"…"}`；数组按 codec 要求排序和去重，超限拒绝而非截断。TOML adapter 映射到同一 DTO 和验证器；对不能安全表达的整数使用十进制字符串。绝不对 JSON/TOML 原文签名或哈希来充当协议 ID。

治理提案 DTO：`{claims:{network,epoch,author_seq,issued,expires,capability_proof,parents}, author_public, action:{type,...}, signature}`。`capability_proof` 是完整 OpId，root 才可用全零；非零 proof 必须是已提交 parent，parents 最多 4、严格升序非零。`action` 只能是下列精确字段（ID 类型同 core）：

| type | 必需字段 |
|---|---|
| `grant_capability` | `subject,mask,scope,not_before,expires` |
| `revoke_capability` | `grant` |
| `add_member` | `node,expires,relay,data` |
| `remove_member` | `node` |
| `put_acl_rule` | `rule,subject,resource,effect,valid_until`；effect `allow|deny` |
| `remove_acl_rule` | `rule,expected`；expected 也是 parent |
| `set_ip_pool` | `pool,realm,address,prefix_len,kind,lease_secs`；kind `member|guest` |
| `reserve_address` | `claim,realm,pool,node,address,kind,generation,valid_until`；宿主治理提案仅接受 `static` |
| `release_address` | `claim` |
| `set_guest_policy` | `resource,enabled,max_lease_secs` |
| `set_connectivity_policy` | `node,mapping_allow,dht_allow`；后者 `off|lookup|announce` |
| `put_packet_acl_rule` | `rule,priority,src,dst,proto,src_port_start,src_port_end,dst_port_start,dst_port_end,effect,valid_until`；地址支持 Any、Node、规范 CIDR；协议支持 Any、TCP、UDP、ICMP、ICMPv6、Other |
| `remove_packet_acl_rule` | `rule,expected`；expected 为当前版本且也是 parent |

包规则在受管状态中随已签快照和反熵同步；节点本地规则另外收紧 TX/RX，不能覆盖受管 Deny 或既有节点/服务 ACL。匹配按 priority 升序，同优先级 Deny 胜出，无匹配默认不添加限制。本地规则由调用者负责按期限更新。畸形包和 IP 分片在启用包规则时拒绝。

创建流程：客户端先请求 `management.prepare_op`，提供完整 claims、author_public、action；服务端验证和编码**不含 signature** 的规范记录并返回签名输入（base64，明确包含 `mesh-config-op-v1\0` 域）和短期 prepare token。客户端用自己的 Ed25519 私钥签名，`management.submit_op` 带原 DTO、signature 和 token；服务端重新编码并比对 token 中的摘要、网络、principal 和期限，验证签名、`principal_id(author_public)` 等于认证调用者，重新检查权限/状态，才提交原有 Plane。客户端也可离线按同一 codec 构造 signed DTO，token 可省略；不能由服务端替换 author 或暗用 root key。客户端必须持久且独占分配每作者 `author_seq`，不可多设备复用；prepare 不分配或消耗序号。准备结果不是预留，竞争后可能拒绝。唯一根签发者按既有规则准备和持久化 Commit，不暴露根私钥或远程根签名接口。

提交时由严格 codec 生成并验证 `M8O1`，限 `MAX_OP=800`、action 256B、parents 4；根 seal 为 `M8C1`、`MAX_COMMIT=918`。返回 OpId 和真实状态；读取 Commit 返回 typed `{op,seq,previous,committed_at,signature,commit_id}`，可重新编码验签，不接受 API 用伪造的 typed Commit 推进状态。签名和 ID 域、规范布局均以[配置编码](management-config-encoding.md)为准；不扩 schema 或隐藏 wire 变更。

服务 DTO 同样不能只是 body hex。结构（字段、范围、排序、签名域及期限的最终权威是 [服务与 Guest ADR](service-and-guest.md)）：

* `definition`: `{service_id,namespace_key,virtual_port,delegates:[{publisher_node,target_port}],expires}`；服务 ID 和 owner 验证、1..8 排序委托。
* `instance`: `{service_id,instance_id,definition_object_id,target_node,target_port,weight}`，weight 必须 1；由合格 publisher 以自己的成员身份签名，有限租期由现有规则决定。
* `policy`: `{resource_kind,resource_id,subject_kind,subject_id,action,direction,effect,parents,expires}`；严格 PolicyKey 组合与父 DAG，不能用管理 ACL 绕开服务策略的 DENY。
* `guest_grant`: `{guest_public,guest_id,nonce,guest_epoch,connection_limit,rate_bytes_per_second,byte_budget,flags,capabilities:[{resource_kind,resource_id,member_id,target_port,action,direction,policy_head}],expires}`；GuestId 必须重新派生，cap 1..4，逐项授权。
* `exposure_lease`: `{exposure_id,service_id,listen,sources,connection_limit,rate_bytes_per_second,policy_head,public_bind,expires}`；`public_bind` 为 JSON bool，严格 CIDR、端口、本地 opt-in/permit 和 lease 验证。

上述 DTO 编译成现有服务与访客对象的 body，使用现有成员持久序号和 `M6R1` 签名域、现有所有权及持久化/有效期验证；管理 principal 授权只是附加门禁，不把它转换成 member。仅本机明确配置的成员 signer 可执行需要代签的 service 操作；无 signer 返回 `SIGNER_UNAVAILABLE`，不得替换身份。外部签名支持须另行定义持久序号和完整验签路径。服务及 Guest 对象不是治理 Op/Commit，不宣称根确认。`guest_bundle` 含能力材料，只经认证加密通道交付一次或由具权调用者重新获取，禁止进入日志/事件。示例治理请求：

```json
{"v":1,"id":"req-1","method":"management.prepare_op","params":{"claims":{"network":"<32-byte-hex>","epoch":"1","author_seq":"7","issued":"1700000000","expires":"18446744073709551615","capability_proof":"<32-byte-op-id>","parents":["<same-op-id>"]},"author_public":"<32-byte-ed25519-public>","action":{"type":"set_connectivity_policy","node":"<32-byte-node-id>","mapping_allow":false,"dht_allow":"lookup"}}}
```

占位符仅示意，不是可执行请求。服务端最终 codec 校验始终优先，类型转换不能绕过治理、服务与访客授权、IPAM 或成员规则。

## API 形状与操作目录

本地 JSON-RPC 风格：一连接一请求一响应的 NDJSON（订阅例外），请求 `{v:1,id:string,method:string,params:object,idempotency_key?:string}`；响应 `{v:1,id,result}` 或 `{v:1,id,error:{code,message,retryable,details?}}`。远程 HTTP POST `/v1/rpc` 使用相同 envelope；HTTP 状态只作传输辅助，错误码为权威。只读接口无 key；所有有副作用方法必须带 key，`prepare_op`、`validate` 不产生副作用。下表 `→` 后为 `result` 必需字段；可加版本化的非敏感只读字段。`Page<T>={items:[T],next_cursor:string|null,view:{network,epoch,head_seq,head_id,digest,observed_at}}`；未启用治理的只读本机状态 `view` 为 null。

### Node 与生命周期

| method / params | result / 行为 |
|---|---|
| `node.status {}` | `{node_id,network_id,ready,management_ready,business_materialized,head,connectivity_summary}`；不返回 secret |
| `node.disconnect {peer}` | `{peer,state:"requested"}`；不表示远端断开 |
| `node.stop {}` | local-only；成功仅清理完成时 `{state:"stopped"}`，丢回复结果未知 |
| `node.bench_start {target,channel?}` / `node.bench_status {run_id}` | local-only；`{run_id,state}` / `{run_id,state,measurements}`，遵守既有限制，managed 不得绕过 ACL |

### Configuration 与热重载

| method / params | result / 行为 |
|---|---|
| `config.get {}` | `{generation,source_format,config:redacted,effective,head}`；敏感值仅有 `configured`/公开 fingerprint |
| `config.validate {base_generation,patch}` | `{valid,changes:[{field,classification}],warnings}`；只验证、不写文件/不发包 |
| `config.reload {base_generation,patch,durable}` | `{reload_id,generation,state,changes,durable,effective}`；CAS + 下述状态机；顶层 `durable` 表示本次 patch 的写入确认，`durable=false` 请求仅保留运行期 overlay，重启丢失 |
| `config.reload_status {reload_id}` | `{reload_id,state,generation,error?,effective}`；不以排队冒充生效 |

patch 是按完整字段名的 typed 局部替换，数组整体替换；显式 null 表示删除可选字段，缺失表示不变，禁止 RFC 6902 任意路径访问。敏感 secret 不经通用 patch 注入，使用下述本地轮换。不可热重载字段整次拒绝并返回 `RESTART_REQUIRED`，不做部分应用。

### Membership、Ticket、Rejoin

| method / params | result / 行为 |
|---|---|
| `members.list {cursor?,limit?}` / `members.get {node}` | `Page<MemberView>` / `{member,head}`，member 含 `node,expires,relay,data,op` |
| `members.add {signed_op}` / `members.remove {signed_op}` | 只能分别接受对应 `add_member`/`remove_member` 的 signed DTO；返回 `{op_id,state}`，不能代替 ticket |
| `tickets.inspect {ticket}` | `{subject,network,revision,valid_from,expires,revoked,verified}`；编码采用明确版本的 base64 public ticket，验证 Authority/网络/时钟 |
| `tickets.admit {ticket}` | `{node,revision,state}`；遵循现有票据、PoP、持久 floor，非新成员信任旁路 |
| `tickets.issue {claims,authority_ref}` / `tickets.revoke {claims,authority_ref}` | `{ticket,revision}`；仅本机已配置的 Authority 签名角色，缺失则 `SIGNER_UNAVAILABLE`，不得从用户路径加载私钥；不等于治理 add/remove |
| `rejoin.prepare {new_public,checkpoint_id}` / `rejoin.import {package}` | `{rejoin_id,requirements}` / `{state,owner,head}`；新身份、可信 checkpoint、持久 floor 与目录原子初始化依 [rejoin](../member-rejoin.md)，只在本地离线/显式初始化上下文，运行中不可覆盖现有状态 |

### 管理 Plane、ACL、IPAM 与 read-your-writes

| method / params | result / 行为 |
|---|---|
| `management.prepare_op {claims,author_public,action}` | `{signing_input_base64,prepare_token,expires_at}`，无状态副作用 |
| `management.submit_op {op,prepare_token?}` | `{op_id,state:"queued",committed:false}`；不接受任意 Commit、不能同步保证根在线 |
| `management.op_status {op_id}` | `{op_id,state,commit?:{seq,commit_id},materialized,head}`；未知不能证明未提交。当前实现还固定返回 `committed` 和 `business_materialized`，`commit` 键始终存在，无提交时为 `null`，`state` 取 `committed`、`queued` 或 `unknown` |
| `management.wait_commit {op_id,timeout_ms,require_materialized?}` | `{op_id,state,commit?,head,materialized,business_materialized}`；只等待本节点，细节如下。当前实现返回与 `management.op_status` 相同的字段，同样含 `committed`；超时的 `WAIT_TIMEOUT` 把该结果放在 `error.details` |
| `management.head {}` / `management.commits {cursor?,limit?}` | `{network,epoch,seq,commit_id,digest,ready}` / `Page<Commit>`；只读真实已持久连续链 |
| `acl.rules`, `ipam.pools`, `ipam.claims`, `management.capabilities`, `management.connectivity_policies` | 每个参数 `{cursor?,limit?}`，返回对应 `Page`，含对象 ID、字段和产生版本的 OpId；不可用时不返回空列表冒充正常 |
| `acl.evaluate {subject,resource}` | `{verdict:"allow|deny|absent",head}`；按当前管理 ACL，不能视作完整 Service/Guest 判定 |
| `ipam.addresses {cursor?,limit?}` | `Page<{node,pool,address,kind,phase,valid_until,proof}>`；仅本地视图，动态 claim 非根确认，冲突和路由实际状态须分别报告 |

所有 Action 的提交通过统一 `management.submit_op`，包括 capability grant/revoke、成员、ACL、IP pool、reserve/release、GuestPolicy 和 connectivity；无隐式批量或跨 Op 原子事务。`wait_commit` 最长 30 秒，等待数量每 principal 4、全局 32；在注册等待器前后各查一次当前 view 避免丢唤醒，以单调 deadline 取消监听不取消提案。只有本机已验证、持久、连续且 `op_sequence(op_id)` 存在才返回 `committed`，同时携带确切 seq/CommitId；`require_materialized` 再要求该提交所在或后继的本地健康物化视图，business route 另报，不推断内核已安装。超时返回 `WAIT_TIMEOUT` 和最后可见状态，非拒绝；断线/重启后按 OpId 重查，队列可能丢失。若 State 不可用立即 `MANAGEMENT_UNAVAILABLE`；网络/epoch 不同拒绝。该保证不代表别的节点收到或全网一致。

### Connectivity

| method / params | result / 行为 |
|---|---|
| `connectivity.status {}` | `{stun,mapping,dht,seeds_generation,policy}`；映射观测不是可达证明 |
| `connectivity.stun {socket,server}` | local-only；`{state:"started",socket,server}`，现有 literal 地址、permit、速率检查 |
| `connectivity.mapping_set {enabled,local_addr?,gateway_addr?,interface?}` | `{state,generation}`；校验本地 opt-in ∩ 已提交策略 ∩ permit，关闭先撤发布资格 |
| `connectivity.seeds_replace {seeds,base_generation}` | `{generation,state}`；只接受受保护配置中的可信身份和有界地址，不能把 DHT hint 变为信任 |
| `connectivity.dht_set {mode,bootstrap}` | `{state,generation}`；mode `off|lookup|announce`，managed policy 与本地 opt-in 取交 |
| `connectivity.dht_secret_rotate {overlap_ms}` | local-only；`{generation,state}`，后端生成 secret，不接收/返回 secret；最大 600000ms，旧 key 仅进程内，先持久后发布 |

这些操作需要新 hooks；绝不改变 [连通性契约](connectivity-contracts.md) 的发现来源、权限、代次、速率与关闭规则。

### Services、Proxy、Exposure、Guest

| method / params | result / 行为 |
|---|---|
| `services.definition_put {definition}` / `services.instance_put {instance}` | `{object_id,state}`；typed 服务对象，状态报告服务存储事实而非治理 Commit |
| `services.policy_put {policy}` | `{object_id,state}`，仍执行服务策略 DAG 与治理交集 |
| `services.list {cursor?,limit?}` / `services.candidates {service,cursor?,limit?}` | `Page<Service>` / `Page<{node,port,definition,instance}>`；候选不等于健康或有权连接 |
| `services.withdraw {kind,target}` | `{object_id,state}`；kind 使用服务与访客对象的明确枚举及 owner/publisher 校验 |
| `proxy.start {service,ipv6}` / `proxy.stop {service}` / `proxy.status {service}` | `{service,listen,state}` / `{service,state}` / `{service,active,accepted,rejected,bytes,backends}`；受本地绑定/资源限制 |
| `guest.resource {guest,local_service}` | `{resource_id}`，只做确定派生 |
| `guest.grant {grant}` / `guest.revoke {kind,target}` | `{object_id,state}`，Grant/revocation 及每个资源的授权 |
| `guest.bundle {grant,index}` / `guest.status {}` | `{bundle}` 敏感且禁止缓存；`{enabled,bindings}` 需按资源过滤 |
| `exposure.lease {lease}` | `{object_id,state}`；只保存声明，不打开监听；需要本地 `exposure_enabled` 和现有 Exposure 约束 |
| `exposure.start {exposure}` / `exposure.stop {exposure}` / `exposure.status {exposure}` | `{exposure,listen,state}` / `{exposure,state}` / `{listening,active,accepted,rejected,bytes}`；非 loopback 必须符合本地 permit |

### Observability 与 Audit

| method / params | result / 行为 |
|---|---|
| `observability.statistics {}` | `{mode,snapshot,counter_names,gauge_names,histogram_bounds_us,transport_order}`；只读本机 telemetry `Registry`，字段含义与数组顺序见本节表格之后的说明；OTel 仍为显式本地 opt-in、feature 可用 |
| `observability.paths`, `observability.neighbors`, `observability.topology`, `observability.nodes` | `{cursor?,limit?}` → `Page`；分别给出本地 path/neighbor/拓扑/多节点摘要，不用静默截断 |
| `events.subscribe {after?,types?}` | 长连接 NDJSON；远程可用 SSE；首帧 `{subscription_id,oldest_seq,latest_seq}`，后续 `{seq,ts,type,view,payload}`，有界和重连语义见下 |
| `audit.list {cursor?,limit?,after_seq?}` | `Page<AuditRecord>`；仅授权管理员，可看保留边界和缺口，不返回 secret |
| `requests.get {idempotency_key}` | `{state,result?,op_id?}`；只看当前 principal、网络的键，支持恢复不确定结果 |

统计查询直接读取本机 telemetry `Registry`，与 legacy `statistics` 和 OTel 导出共用数据，不新增采样器或单独维护一套计数。

`snapshot` 包含 `enabled`、`event_time`、`monotonic_ms`、`counters`、`gauges`、`drops`、`mapping_failures`、`lookup_results`、`claims`、`histograms` 和 `transports`。`counters`、`gauges` 与 `histograms[].buckets` 的位置分别由 `counter_names`、`gauge_names` 和 `histogram_bounds_us` 给出。`histogram_bounds_us` 有 n 个上界时 `buckets` 有 n+1 项；桶是单次归位计数，一个样本只增加一个桶，样本等于某个上界时归入该上界的桶，超过最后一个上界的样本进入末项溢出桶，每个直方图另带 `count` 和以微秒计的 `sum_us`。其余内嵌数组沿用 legacy `statistics` 已发布的名称序列解读，本方法不重复发送这些名称：`drops` 对 `drop_reasons`，`mapping_failures` 对 `mapping_failure_reasons`，`lookup_results` 对 `lookup_size_buckets`，`claims` 对 `claim_states`，`histograms` 对 `histogram_names`，`transports` 对 `transport_order`。

`mode` 是启动时读入的统计配置，启动时按它设置采集开关，其中 `off` 表示启动即关闭采集；它只表示启动配置，不代表 OTel 导出是否启用，导出由启动配置里的端点单独决定。`enabled` 是本次读取时的采集开关：关闭后不再记录新样本，已累计的数值保留，重新开启后从原总量继续。`event_time` 和 `monotonic_ms` 是处理本次读请求所用的墙钟秒与本机单调毫秒，由请求路径提供，用来标记读取时刻，不是采样时间；这些指标没有逐样本时间戳。

部分 Gauge、`claims` 和少量单调计数器由 owner 的周期采样写入，每秒至多一次；其余计数在各自写入点累加。读侧按字段分别取值，每个字段独立读取，因此同一次响应里的数值不保证来自同一时刻，也不是跨计数的原子事务。读请求只读 `Registry`：不主动采样、不推进时钟、不写审计、不写请求日志或任何状态，也不改变采集开关和累计值。legacy `statistics` 在返回前仍按原行为采样一次，它的字段、顺序和拒绝行为不因这个方法改变。

`snapshot` 内的 `u64` 保持 JSON 整数，是本 DTO 数字格式的明确例外，其他方法的 `u64` 仍是规范十进制字符串。这些整数可以达到 `2^64-1`，读者必须按 64 位整数解析，不能经双精度浮点或会把整数收窄到 53 位的运行时中转。

该方法在 admin socket 上要求全网 `DELEGATE_ADMIN`，与其余本机 `observability.*` 查询一致；参数为 `{}`，其他字段返回 `INVALID_ARGUMENT`；不接受幂等 key，带 key 同样返回 `INVALID_ARGUMENT`。普通 `member.sock` 上没有这个版本化方法，返回 `UNSUPPORTED`。它只读本机 telemetry：没有新增 endpoint、CLI 命令、`relay_punch_events`、peer/flow 明细或其他网络暴露。

### 一致性、分页、限流与错误

* 列表缺省 `limit=50`，上限 100；服务端不得先构造无界列表再分页。按稳定 ID 升序，游标是服务端 MAC 保护的 base64url token，绑定 principal、方法、过滤器、network/epoch、视图版本、最后 key 和 60 秒过期；不信任客户端偏移。最多 16 个固定上限的快照句柄、总计 8 MiB，满时拒绝新快照；支持按 immutable `Arc` 视图与有界增量扫描实现。视图变化或快照失效返回 `CURSOR_EXPIRED`，从头重查，不混用两版本。每页按授权过滤，不能暴露其他资源的数量。网络状态快速变化时也明确可过期，不保证无界快照存活。
* key 为 16..128 个可打印 ASCII 字符，作用域 `(network,principal,method,key)`；同键同规范 DTO 摘要返回原状态/结果，不同摘要 `IDEMPOTENCY_CONFLICT`。身份认证和当前权限每次重验。本地受保护的有界持久请求 journal 最多 4096 项；记录满 24 小时后可删除终结项，未终结项不逐出，满时拒绝新写。先持久 intent，再调用 owner；完成后持久 outcome。重启对未终结 intent 返回 `RESULT_UNKNOWN` 并按 OpId/对象/实际状态对账，不自动重执行不可证明幂等的操作。治理已签提案的独立持久事实由管理 Plane 维护；请求日志不保存已签字节。达到保留期可删除终结项，客户端不能在窗口后假设同键有去重保证；跨重启、跨节点及外部副作用不承诺 exactly-once。避免把 bundle/secret 存进 journal，敏感响应仅存对象引用或结果已交付标记。
* 建议 v1 初始硬上限：普通请求 64 KiB、响应 256 KiB、16 连接、owner 队列 64、单请求 5 秒（wait 单独最多 30 秒）；每 principal 读 20/s burst 40、写 4/s burst 8，另有全局读 100/s、写 20/s；令牌按单调时间计，未认证连接另限 8 并设置 5 秒握手。仅可配置更严格，不绕过现有 Plane、transport 或 host 限额。排队满立即拒绝，不阻塞 poll。最大订阅 16、每 principal 2，每订阅队列 128 帧/256 KiB；慢消费者断开并给可恢复 gap，不反压 owner。
* 稳定错误 `INVALID_ARGUMENT`, `UNAUTHENTICATED`, `PERMISSION_DENIED`, `NOT_FOUND`（或统一隐藏的权限拒绝）, `CONFLICT`, `IDEMPOTENCY_CONFLICT`, `CURSOR_EXPIRED`, `RATE_LIMITED`, `RESOURCE_EXHAUSTED`, `RESTART_REQUIRED`, `SIGNER_UNAVAILABLE`, `MANAGEMENT_UNAVAILABLE`, `MISSING_DEPENDENCY`, `STALE_VERSION`, `WAIT_TIMEOUT`, `RESULT_UNKNOWN`, `UNSUPPORTED`, `INTERNAL`。HTTP 对应 400/401/403/404/409/429/503/500；`retryable` 和可选 `retry_after_ms` 明确指引，敏感字段、原始密钥、路径和未经净化的内部错误不进入 message。明确拒绝与已发出后未知结果不可混淆；`RESULT_UNKNOWN` 不允许创建新 key 盲重试。底层安全错误可在受控 `details.reason` 映射为稳定非敏感代码，不承诺任意 Rust 错误字符串为 API ABI。

## 热重载状态机与 TOML

本节描述完整热重载状态机的设计；当前实现仅支持文首所列的有限本机 TOML 热重载。变更分为：

| 参数 | 处理 | 安全前提 |
|---|---|---|
| bootstraps / endpoints | 热替换 | 预验票据、身份、目标、上限及策略；先安装受限新 intent，再撤旧 intent，不从 hint 升信任 |
| Trust roots / 本机和 peer tickets | 条件热替换 | 验网络、Authority、revision、PoP/floor；撤销先关闭旧授权/会话再公布；根集合改变仅在已有持久 floor 与安全迁移可证明时支持，否则 `RESTART_REQUIRED`，不能覆写治理根 |
| discovery seeds | 热替换 | 可信种子身份来自受保护配置/票据；代次使旧查询失效，仍走 admission |
| discovery secret | 专用轮换 | 先 fsync 新 current，旧 key 仅内存、单调重叠 ≤600s；重启不恢复旧 key；远端永不调用 |
| STUN endpoint / mapping binding | 条件热替换 | 家族、socket、scope、permit 和策略检查；撤旧公告、停 worker/释放 mapping，再启动新代次；失败不声称新 mapping 可达 |
| service / ACL / IPAM | 既有签名操作在线生效 | 走服务与访客授权或治理各自的持久化与重验；不是 config patch 中的直接表替换，提交、物化和路由确认分开 |
| identity、Network、governance root/epoch/realm、state 路径/模式绑定、`control_socket`/admin socket 路径、`admin_audit` 及其目录与段数、bind、UID/GID、TUN/namespace、host permit 与 privilege 边界 | 启动不可变 | 修改需显式停机、恢复/迁移及必要的独立 ADR；不可用 reload 改写持久绑定或自动 initialize |

`RECEIVED → VALIDATING → PREPARED → QUIESCING → PERSISTING → APPLYING → ACTIVE`；失败进入 `REJECTED`（尚无副作用）、`ROLLED_BACK`（仅能证明旧安全状态仍有效时）或 `DEGRADED`（不可逆/持久性不确定、撤销允许视图）。CAS `base_generation` 与当前 generation 不等返回 `STALE_VERSION`，一次只有一个 reload，generation 不回绕。验证先建立完整候选和资源计划，检查所有变更权限；执行前重验权限。`QUIESCING` 先撤可能过宽的旧权限/公告、停相关 worker，保持原 host/transport 安全检查；慢任务不阻塞 owner。可回滚对象在提交前失败保留旧代次，提交后失败不能把已撤销或已持久的新安全状态倒退成旧允许；进入 degraded 并显示所需修复。新配置文件 durable 替换须同目录安全临时文件、mode/owner/no-follow/锁、sync 文件、原子 rename、sync 父目录，再发布对应代次；外部进程同时编辑则 CAS 失败。重启读取已提交配置并按既有持久 floor 恢复，不自动重放未完成外部副作用。多种子、映射、内核路由无法跨系统原子事务：逐项结果可观测但禁止声称全局原子，安全相关中间态默认拒绝。`durable=false` overlay 不改文件，明确标识重启会丢失；安全撤销仍不能回退持久 floor。

TOML 成员配置继续按 `member_config.rs` 的受保护文件检查、重复键、未知字段和既有校验器读写，禁止静默迁移或回退接受 JSON 配置。管理 API 对配置写回同样使用 `toml_edit` 保留注释、字段顺序和格式文本；语义上未知字段与重复键仍拒绝，不能为保留注释绕过校验。只修改声明的字段，重解析产物并与候选 DTO 比较，通过相同安全文件写入；保留人为中文注释和可读布局，失败不写。API 不把 TOML 文本本身作为签名材料。

## 事件、审计与多节点视图

本节描述完整事件流设计；已交付的只是上文的本机单类 `commit_persisted` 订阅，其余事件类型、历史回放、远程与 SSE 不在当前范围内。

事件仅含公开 ID/状态：固定枚举至少 `config_queued`, `commit_persisted`, `materialized`, `reload_state`, `membership_changed`, `connectivity_changed`, `service_changed`, `audit_gap`。事件 `(seq,ts,type,view,payload)` 中 seq 是本节点单调序号，不是 Commit seq；持久审计和事件是不同流。固定内存 ring 4096 条/4 MiB，超额淘汰最旧条；启动 ID 变化、过旧 `after` 或慢消费者导致缺口时返回 `EVENT_GAP {oldest_seq,boot_id}`，客户端重读快照再订阅。先注册订阅再获取快照/屏障以防空窗，按权限过滤，权限变化重验并断开；单调心跳不泄露其他主体事件。不得通过事件传输 Ticket、bundle、secret、完整签名请求或任意业务内容。

审计设计是**本节点**独立受保护的 append-only 有界日志；记录 `{seq,ts,actor_uid,principal_id,op,target_id,op_id,outcome}`，另可含 `network,request_id,transport,commit_id,reason_code`。UID 对远程为 null；未认证拒绝的 principal 为 null，字段只能来自内核/经验证绑定而非请求。`outcome` 区分 `attempt`, `denied`, `accepted`, `committed`, `materialized`, `failed`, `unknown`；长操作用相同 request_id 多条关联，不能以 accepted 冒充成功。绝不记录密钥、secret、challenge、token、bundle、ticket 内容、原始 body 或流量；ID/时间也需受访问控制。

实现建议固定 16 MiB 分段、每段 append 顺序序号，记录长度/校验及前段 hash；0600、可信目录、no-follow、独占锁。每个副作用写入前先 sync `attempt`，结果写 outcome 后 sync 再确认；审计 I/O 不可用、容量满或无法保留意图时拒绝新管理写（安全 stop 和使权限更严的紧急本地处置例外，必须向 OS 日志告警并标记审计缺口）。失败拒绝可能也无法记录，不能宣称绝对完整。删除旧段只发生在已通过显式操作导出并确认的完整最旧段，并记录保留起点/丢失区间；未导出时满则停写，不覆盖旧段。崩溃时不完整尾部必须检测；若不能证明 outcome 则 `unknown` 并对账，不能用截断掩盖已确认记录。hash 链仅检测部分篡改，不能防有本地管理员权限者重写整个日志；需要外部锚定/集中归档才有更强完整性。已实现的 opt-in 审计覆盖上文列出的方法、结果码、启动校验、固定段数内的切段和只读摘要窗口查询 `audit.list`，不包含拒绝记录、导出、自动清理、分段 hash 链和外部锚定；本节描述的 `actor_uid`、`op_id`、`commit_id`、`committed`/`materialized` 结果等字段仍是设计目标，不因已交付的写入路径而视为完成。

`observability.nodes` 只聚合显式授权可查询节点的 `{node_id,network,epoch,head_seq,head_id,digest,ready,business_materialized,observed_at,age_ms,source}`；本地返回已知事实及缺失/超时/权限拒绝节点，不把未响应当空或健康。远程轮询是远程管理的可选组件，按上限分页并限制 fanout；不进行分布式提交。相同 network/epoch 和 head 的 digest 不同报告 `DIGEST_MISMATCH`；同 seq 不同有效根签 Commit 是分叉证据，按现有状态验证和 fail-closed，不以未经验证的远端自报关闭本地授权。较低 head 表示可能落后，不判断为错误或将 ACK 当成本地提交。离线、分区和时钟偏差由 `observed_at`/本地 age 表示；read-your-writes 仅在指定节点 `wait_commit`，不保证全网或多数派。

## 功能验收要求

- **本地认证、治理操作、服务注册与热重载。** 独立 socket、绑定/PoP、per-op RBAC、typed 治理与服务及访客对象编解码、bounded request journal、`wait_commit`、配置 validate/reload 和明确的 local-only 操作。验收：不同 UID/错误密钥/越权 scope/被撤销与隔离主体均拒绝；root 和委派 proof 边界正确；13 动作与服务及访客 DTO 对既有黄金字节、签名域和负例一致；只排队不报告 committed，根离线超时、持久失败、路由未物化均正确；断线/崩溃恢复和同 key 冲突无重复执行；热重载 CAS、不可变字段、撤销优先、文件故障及重启恢复均经故障注入；现有 TOML 注释往返、`member.toml` 安全校验与既有 `member.sock` 操作不破坏。不可安全支持的热重载字段必须明确返回 `RESTART_REQUIRED`，不是无声忽略。
- **审计、事件与分页。** 验收：每个成功副作用前 durable intent、结果关联；磁盘满/损坏 fail closed，安全停止例外有缺口告警；导出、清理与重启缺口可检测；拒绝、未知结果可区分且日志不含敏感数据；快照过期、越权游标、变更中分页、慢订阅、环溢出及订阅屏障均有有界真实测试；telemetry label 基数仍固定。
- **可选远程管理。** 使用 mTLS 或单独评审的 mesh 网关。验收：默认关闭，证书/密钥轮换和撤销、身份映射、跨网络重放、错误 principal、隔离服务端口及机密性端到端测试通过；local-only 方法不可通过任何转发路径触达；遥测聚合报告落后/不可达/冲突，不把远端 ACK 视为本地提交；Mesh wire、预算与 raw TCP 既有向量不变。mesh 网关如需要新 wire，先有单独 ADR、兼容设计和安全审查，不因本 ADR 默认批准。

## 安全检查与未解决事项

- [ ] 所有入口、转发、重试和执行时都重验认证、权限、scope、撤销和状态；不得把 NodeId、UID、证书名称或有效签名直接当授权。
- [ ] 签名只覆盖现有规范二进制，私钥不通过 API 上传；作者序号、root 单写、proof、历史 floor 与签名域均不回退。
- [ ] 原成员票据/服务所有权/ACL、Guest、Exposure、HostPermit、Noise/CONTROL 规则仍为独立必要条件；无 API 能扩大它们。
- [ ] 内存、磁盘、连接、等待器、快照、日志和输出严格有界；DoS、过期游标、丢回复、崩溃、满盘、锁/路径替换和慢客户端均覆盖。
- [ ] 不记录或返回 secret；审计、订阅和列表按资源过滤；TLS 与本地密钥仅用可信文件及明确轮换。
- [ ] 禁止依靠回滚或删除状态恢复旧允许；治理不可用时撤销允许，停止和诊断例外不能变成授权旁路。
- [ ] 面向远程的证书 CA/吊销部署方式、密钥托管、长期外部审计归档、跨 epoch 迁移和实际速率容量仍需单独威胁建模及运维决策。本文不承诺分区瞬时撤销、全局事务、无限审计保留或 exactly-once。
