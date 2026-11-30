# 端口映射（本机网关映射）

状态：现行契约参考。默认关闭：只有成员配置声明 `connectivity.mapping` 才启用，`"gateway": "auto"` 或显式 IPv4 网关二选一；公网部署不再有编译期门闩。

本文定本机侧网关映射的接口、状态与清理边界。观测类型与字段见[跨模块契约 §1](connectivity-contracts.md)，上游公告与发现见[公共 DHT 发现](public-dht-discovery.md)，Native UPnP 事务见[Native UPnP 事务](native-upnp-transactions.md)。

## 1 基本定位

映射结果是本机观测，不是 remote candidate、不是可达性证明、不是 membership、不是 relay 权限。

- 没有真实 peer 上下文，所以结果写进独立的本机单槽 `Option<MappingObservation>`；`None` 就是当前没有可发布观测，不另设 `external_v4` 或 8 槽观测表。
- 不写入 `transport::Candidate`/rebind 的 `observed_external_addr`，不改 `transport.rs` 类型，不改 22 字节 hint 编码。
- 不写 `configured`，不因映射成功改变任何 validated path，`endpoint()` 选择逻辑不动。
- STUN 的既有语义保持：只观测，绝不作为目的地址。

## 2 期限与失效

- 已知 `lease`：`validation_deadline_ms = 上次读取时刻 + lease`。只使用本机已观测的事实，不越过网关自己给出的期限，因此不保证等于 `now + lease`。
- 未知 `lease`：`UNKNOWN_LEASE_TTL_MS = 30_000` 的有限窗，代替“永远相信”。
- 首次读取的下界：`enable` 没有自己的时钟，槽继承 Node 最近一次 poll 时刻与已发布管理视图 `now` 的最大值（`port_mapping_epoch`）；`port_mapping_polled_at` 是 Node 私有字段，当前没有槽也每 tick 记录。它只要求“值不可能晚于读取才出现”，所以没有 tick ≤30s 的上界。`observed_ms` 是消费通知时的读取时刻，deadline 用此前可信下界，逻辑时刻 0 合法。
- 冷启动或旧下界可能保守丢掉一条真正新鲜的值，必须等下一次 SDK 通知；不能宣传为持续已验证。
- 重复读到同一旧 watch 值不续命；同值但新的通知（如续租后外部端口不变）算新事实，可重新验证。
- 未发布或管理面 `Pending`/`suspend` 的每个 tick 都非阻塞消费并丢弃 watch 变更（`discard`）；`looked_at` 照旧前进，恢复时不会给悬挂的旧值一个新租期，必须等恢复后的新有效通知才发布。
- 撤回或暂停后若后端不再发新的 watch 事实，恢复也不会重新发布，可能一直等到 SDK 下一次续租。未知 lease 的 30s 到期只撤回本机观测，不伪造再验证。
- 到期只在下一 Node tick 撤回观测并推进 `generation`；不关闭正常 lease，不动健康 Session/Counter/Path/Label。
- 失效粒度是 tick，快照消费者必须自己校验 `validation_deadline_ms`；getter 不读系统时钟。

## 3 `Reachability::Verified` 的口径

1. 仅表示对端发起且已认证的入站连接到达当前映射关联的本地 socket；LAN 直拨也可满足。
2. 不证明流量经过映射的 external tuple，不证明公网可达，也不保证后续持续可达。
3. 公告资格不读取 `reachable`，由 `announce_guarded` 校验策略、实际 Mesh 端口/WAN、映射新鲜度与 generation/epoch；不得把 `Verified` 当作外网可达门槛。

`Reachability::Unknown` 是观测的默认值，UPnP 路径始终如此。

## 4 门闩与平台限制

- 启用条件是 `compile feature ∩ 本地 opt-in ∩ 管理面 allow` 三者的交集；没有编译期"实验授权"这第四项。成员配置里声明了 `connectivity.mapping` 才会启用；没有声明时不发任何网关请求。
- 生产入口不做地址形状的分类禁止：公网单播网关与私网网关一样可以映射，差别只在操作员是否在配置里声明了它。需要收窄时用 `--policy FILE`，它只能收紧、不能放开。
- 生产网关设备发现走 `getifaddrs(3)` 匹配本机地址，再用 `/proc/thread-self/net/route` 证明网关是这条 socket 自己的下一跳；显式声明的 `Gateway::Explicit` 必须能被证明可达，否则以 `PORT_MAPPING_BAD_BINDING` 拒绝。旧实现从 `fib_trie` 里找设备名，而内核的 `fib_trie` 里没有设备名，因此那条路径永远不可能成功。
- native 部署保持静态白名单（`NativePermit::check_peer`）；动态映射在 native 返回明确错误，不放宽 permit。
- 单映射槽位：通过 `source_socket` 选择一个 IPv4 Mesh socket；省略时必须只有一个有效 IPv4 socket。自动网关要求唯一默认路由，显式 `gateway` 可指定所选网卡直连的非默认网关；设备、地址和网关仍须一致，不会跨 WAN 串用映射。
- 宿主不自建网关或接口监听：网络变化由 SDK 的 binding 事件在 §10 处理；宿主侧仍需显式 stop、等清理确认，再按新的可信 binding 重启。
- 非 Linux bound 返回 `UnsupportedPlatform`，unbound 行为不变。

## 5 后台隔离与预算

- 复用宿主已有的 Tokio `Handle`：`enable_port_mapping(binding, &Handle)`，不新建运行时，不引入第二个运行时库。portmapper 创建 `Client` 时 `tokio::spawn` 的任务只跑在该 handle 上。
- `Node::poll` 每 tick 只重读本地权限、原始 tuple 与观测期限，不等待网络、不做映射 IO、不做内核查询与 join。
- 只传小体积纯数据（地址、协议、租约、错误枚举、来源）；不持有 `&mut Node`、`Secret`、`Identity`。
- worker 故障不向 `poll` 返回错误、不阻塞收发；宿主代次与预算检查在 Node 侧完成。
- socket、FD、线程、通道长度、丢弃计数全为定值，不经过普通业务 DATA 的路径；现行成员 DATA 不使用通用 Node／Peer 字节桶。
- 可观测但脱敏：复用 `src/telemetry.rs` 的固定标签枚举（协议 pcp/nat-pmp/upnp，结果 ok/unsupported/refused/timeout/renew_failed）；不导出完整公网 IP、网关凭据或任何 secret。

## 6 关闭与清理

- `disable_port_mapping` 返回不借用 `Node` 的拥有式 Future：SDK 回收期间同 Node 仍可 poll、收发。成功标志只属于本 slot；取消或超时保留原 Client 与未完成标志，可重试。
- Future 内部调用 `Client::shutdown()`，其 5s 上界来自 SDK 自带的 `SHUTDOWN_TIMEOUT`；超过后失败映射为 `PORT_MAPPING_SHUTDOWN_FAILED`，保留 owner，slot 进入 disabled/unconfirmed 的 sticky 状态，只能重建 Node 恢复。已停止的 client 不会被重新启用。
- 关闭时调用 `deactivate` 并在限定时间内尽力释放，不承诺释放成功；`SIGKILL` 后依赖网关实际租约，重启必须重新确认。
- 关闭开关后推进若干 tick：映射尝试与续租计数不增，观测进入释放流程。
- 映射全失败时只减少候选，不改变 UDP 直连、TCP、Relay、IPv6 用例与统计口径。

## 7 宿主本机公告

`autonomy_tick` 在 refresh 判断前比较仅本机发布用的完整指纹：Mapping generation、socket、local、可信 binding（本地 IPv4/网关/接口）、external、observed/deadline。只有 `deadline > now`、当前选中 IPv4 socket 与 local、binding 匹配且非 TCP-only、当前本地资格仍有效时，才把 `external` 作为 `Udp4`、`priority: 0` 的 hint 追加到 Node endpoints。优先保留所有具体绑定地址，再用有效 STUN、映射及 bootstrap 反射填充空位，按地址去重，总数不超过四项；`Reachability::Unknown` 不变。

发送复用 `Body::Node.endpoints → publish_record` 签名/sequence → 有界 `flood` 队列 → `send_new(Payload::Autonomy)`。`gossip_peers` 只选已有 Hop、存活且当前授权的邻居；“私有信令”不表示另有加密保密保证。不向本机 directory、neighbors/configured、validated、controller.ready 写入本机映射，也不由此拨号或创建 Active/Verified Path。

出现、改变、同端口新通知、到期或消失都触发既有有界 refresh。disable/stop/suspend 的本地通知同步清掉队列中旧 `Key::Node(own)`，并清除 TCP carrier 中尚未写出第一字节的旧本机公告；只有成功重签的较新 sequence 才成为可发送版本。

TCP carrier 的首字节 fence：仅本地可选 own Node sequence 标记，普通帧默认无标记；每次 Node carrier poll 重新取得当前完整指纹/sequence/记录期限资格，并在第一字节写出前拒绝旧版本。撤回同步清理未开始的标记帧；只要已写出任一字节（包括部分长度前缀），就按已提交在途帧完成，避免破坏 TCP framing，不清健康 stream、Session 或 Counter。队列仍为 64 帧，单次写循环仍限 16 步，不改线上格式。

撤回只保证本机不继续发送旧来源。收到新 sequence 的远端可以替换旧提示；掉线或丢包时仍依赖既有最长 30 秒 TTL，不能承诺即时全网撤销。既有 `discover_peers` 仍可能把收到的已签名私有 hint 写入 `configured`；公共 DHT 继续使用不得写 `configured` 的 `begin_discovered_neighbor`，它不是本机 Mapping 发布入口。重签或 sequence 持久化失败时，旧 own topology 可以保留，但不允许经反熵重新入队，发送前也检查当前指纹与签名版本。

## 8 IGD 控制 I/O 的可信绑定

`GatewayBinding` 同时绑定本地 IPv4、接口和唯一网关。SSDP 错误来源在 HTTP 之前丢弃；描述、SCPD、SOAP 共享同一源地址与设备，不能由额外允许列表或改写 URL 扩大目标。不支持的同步/IPv6 绑定路径在 I/O 前拒绝；默认 `None` 保留原行为。

`portmapper` 使用该绑定：bound Client 只映射 Node 选定的实际 IPv4 socket。这是出口钉住，不是 NAT 映射或外部可达验证，也不是网关的加密认证。

## 9 依赖与已知限制

- `portmapper` 固定 0.20.0（含已批准补丁），`igd-next` 固定 0.18.0，均在 `vendor/` 与 lockfile 中。`Config` 只有协议开关，不能注入接口、网关或本地地址，因此当前只支持单默认网关。
- 上游 `on_probe_result` 留有 TODO：网关变化后当前 mapping 仍被视为有效或活动。宿主必须及时撤销旧候选并重新验证；无法与 socket/出口绑定时不通过，不能靠等旧租期到期替代。
- 租期只有后端报告的 `Option<Duration>`；路由器不报告就是 `None`，没有租期回调，所以未知时必须用本地保守窗口。
- UPnP 经 portmapper 库路径时请求 7200 秒，SOAP action schema 必须包含 `NewLeaseDuration`；网关可能忽略请求租期，丢失响应可能留下未知映射。Native 受控路径的租期为 exact60，见[Native UPnP 事务](native-upnp-transactions.md)。不支持永久租约。
- 没有释放确认，也没有按请求的失败分类；关闭时只能尽力释放。
- 无人值守的故障恢复、双 WAN、真实 CGNAT 均未实现；CGNAT 下本地映射成功不等于公网可达。
- 版本或 API 漂移靠 `vendor/` 与 lockfile 固定；供应链漏洞扫描不在当前覆盖范围内。
- 续租提前量与 jitter、单次 drain 上限由宿主策略决定（当前宿主 poll 无独立 drain）。
- 错误码全集、managed 判定点位置、native 下映射的显式拒绝错误码由接入方约定；库选型与补丁策略以适配层能力为准。

## 10 网络绑定事件

bound SDK Service 独占一个 Linux RTNETLINK 事件 fd 与受管 listener。LINK、IPv4 地址、路由与规则事件在任何恢复检查前累计 `BindingState.revision` 并撤有效资格，不依赖可能被合并掉的 `None`；报文界限、截断、`ENOBUFS` 与解析错误都检查，错误与 revision 溢出是 fail-closed 终态。普通 unbound Client 行为不变。

恢复流程：先在同 fd 上有界 dump IPv4 规则，只认可默认 `local`/`main`/`default`，拒绝复杂 policy routing；中途事件不能让旧 dump 授权新 epoch。之后用新的 netwatch 接口快照和有界内核 route 快照，精确核对接口 UP、LAN local IP 和网关路由：自动模式核对唯一默认网关，显式网关模式核对所选接口上到网关的直连路由；loopback 除配置前缀外须同 fd 对 local/gateway 精确 `RTM_GETROUTE` 核实真实 `RTN_LOCAL`，不要求全局 default GW。旧网关仍可达不构成恢复，也不自动迁移 WAN。

状态机会：`ACTIVE`/`INACTIVE`/`STOPPED`。`Run` 只做 `INACTIVE → ACTIVE` 的 CAS；`shutdown` 与 owner 退出进入不可逆 `STOPPED`，`deactivate` 不得降级；getter、网络验证完成与每 RPC guard 只认 `ACTIVE`。

SDK 接口：`watch_mapping_snapshot()` 原子关联请求 revision 与 `MappingInfo`；`binding_state()` 无 I/O 读取当前累计 fence；`watch_binding_state()` 可 clone 现有 live 只读 watch 且不持有 Service owner。每个实际逻辑请求及其协议状态推进前都重读 live/closed/valid/expected revision/active 守卫；检查通过是该次已开始请求的线性化边界，不能召回在途包。失效后只允许原 bounded-owned release，发布前再次核 active 与期望 revision。

公告后台每次 PUT 前必须直接核对 live watcher 未关闭、valid 且 revision 等于批准时 epoch，不能只依赖 Node poll 刷新批准样本或旧 lease deadline。Node getter 遇到已知无效或新修订立即返回 `None`；tick 先清 observation、推进 generation 并保留旧读取时间下界，这一 tick 不发布合并后的新 `Some`；后续只消费有效同 epoch 的快照。旧 RPC 成功不会回灌。

`deactivate`/`shutdown` 回收 listener、订阅、fd 与原 lease；原 5s caller 上界、retained owner、sticky failure 不变。

规则 dump 与查询共用单 pending、64KiB 与绝对 1s 上界。只接纳 canonical 三条规则共同携带的 `SuppressPrefixLen(u32::MAX)` 这一禁用抑制 sentinel，所有实际抑制与未知 selector 仍拒绝。`SO_NETNS_COOKIE` 标识网络命名空间，不能识别“还是不是同一个 socket”；UPnP HTTP 的 socket 身份使用 `SO_COOKIE`（见[Native UPnP 事务](native-upnp-transactions.md)）。
