# 运行、持久状态与恢复

日常查询可由任意本机用户执行 `bee member status`、`bee member show` 与 `bee member stats --json`；`bee member stop` 等本地控制仍需服务 UID（`bee`）或 root。`show` 概览对端、路由与路径流量；`stats` 的 `bee.stats.v1` 记录进程生命周期计数，查询不会清零。统计不可得时退出 5 且输出状态文档与 `statistics_error`。本地计数、监听和已安装路径都不证明业务已送达；按[连通性诊断](member-connectivity.md#诊断顺序)用双端业务往返确认。进程模式、停止与控制错误见[成员配置](member-daemon.md#控制权限与结果)。

`show` 为每条已报告路径分别显示 `路由  直连` 或 `路由  经中继 <节点 ID>`。同一对端可以同时有直连和中继。活动路径计数为零时显示 `路由  无`。路径明细最多列出 64 条，对端仍有活动路径但缺少明细时显示 `路由  未报告明细`。在 `bee.stats.v1` 中，`members_detail[].route` 只描述该对端的首条已报告路径。查看全部已报告的下一跳用 `paths[].next_hop`，判断实际发送路径要[比较发送帧增量](member-connectivity.md#诊断顺序)。

`show` 在每条成员路径下列出 `本路径 DATA`，发送帧以实际发出为准，接收帧以通过 Hop/Label 校验为准；分片逐帧计数，字节含 Bee 帧头。成员路径按路径 ID 计数，回包可以使用不同的路径 ID。`bridge.reads`、`bridge.writes` 则按 TUN 收发的内层 IP 包计数。

跨网关系显示在 `show` 的 `跨网关系` 段和 `bee member status --json` 的 `peering.relations[]`。每项报告四类用途状态、本网成员凭据、对端访问凭据、目录/远端成员/候选、关系会话、隐私会话、转发路由、路径控制器就绪路径、活跃流、本机 `forwarded_frames` / `forwarded_bytes` 和缺失环节。`selected_path` 只表示已有活跃业务流或该关系的路径发送字节；已建立会话本身不等于已选路。`target_delivered` 没有远端回执时保持未知，本地转发计数也不等于目标应用已经收包。跨网流量仍需对照两端桥接/会话计数和应用实际收发。

`bee member stats --json` 的 `mesh.reassembly_expired` 统计到期仍缺片的组数，`mesh.reassembly_evicted` 统计因容量限制被新包替换的组数。两者均为节点级累计值，合并同网和跨网流量，不含会话结束、撤权等主动清理。每个未完成组可能缺少多个分片，不能将组数直接换算成丢包率。
`bee member stats --json` 中的 `mesh.reassembly_expired` 统计到期仍缺片的组数，`mesh.reassembly_evicted` 统计因容量限制被新包替换的组数。两者均为节点级累计值，合并同网和跨网流量，不含会话结束、撤权等主动清理。每个未完成组可能缺少多个分片，不能将组数直接换算成丢包率。

`show` 的 `邻居探测` 和 `stats --json` 的 `members_detail[].neighbor_probes` 按邻居端点、socket 和传输类型报告已有健康探测。`rtt_us` 是未重传的应用探测 RTT 的 7/8 EWMA，单调时钟以毫秒采样并换算为微秒；`loss_ppm` 是已完成探测周期中的超时比例，重传后收到确认仍算成功。它们不代表 DATA 包丢失率或多跳路径端到端质量；路径级 `paths[].rtt_us` 和 `paths[].loss_ppm` 没有端到端探测样本时保持 `null`。每个邻居最多保留 128 个端点的统计；邻居移除或进程重启后，其统计随之清除。

## 数据面回退与恢复

内核数据面相关操作需要目标 Linux 内核环境；容器和网络命名空间不能代替目标内核。先以可读取配置和控制 socket 的账号执行 `bee doctor --only dataplane`，再用 `bee member status --json` 核对 `kernel_relay`、`kernel_endpoint` 和 `kernel_dataplane`；非默认实例须指定对应配置或 socket。Windows 上 `--only dataplane` 检查运行状态报告的 `mode` 与 Wintun `applied` 状态，不涉及 Linux 内核模块。字段含义及回退代码见[自动选择数据面](member-daemon.md#自动选择数据面)。

在 `bee member show` 的“数据面”行查看角色、配置偏好和选中的后端。自动回退时，`后端=用户态` 后显示回退原因。内核后端只有在节点和内核都确认对应角色已绑定时才显示 `绑定=已生效`，端点还要求内核报告至少一个有效对端。`绑定=未确认` 表示尚未确认有效绑定，`绑定=未知` 表示查询失败。`bee doctor --only dataplane` 使用相同的判断并给出处理建议。

显式启用内核后端时，启动失败和热更新的能力检查失败会直接报告以下原因。热更新预检失败时原后端仍在运行。若重载返回 `degraded`，请检查 `config.reload_status` 及当前绑定状态。

- `DCO_FAMILY_NOT_FOUND`：核对当前内核的模块目录中是否已安装 `bee_dco` 并执行 `depmod`；成员选择内核角色时查询 Generic Netlink family 会自动请求内核加载，不需要 `CAP_SYS_MODULE`。再按[模块说明](../kernel-dco/README.md)检查模块依赖、签名信任、`/sbin/modprobe` 和内核日志；必要时显式 `modprobe bee_dco` 预加载。
- `DCO_FEATURES_UNSUPPORTED`：核对目标主机实际加载的模块是否支持所需角色及外层地址族，使用支持这些能力的模块；能力要求见模块说明中的[中继](../kernel-dco/README.md#bee-data-中继)和[端点](../kernel-dco/README.md#bee-data-端点)。
- `DCO_PERMISSION_DENIED`：核对成员进程执行身份及目标内核对能力查询的权限限制；内核授权和绑定还需要网络管理权限及进程密钥环访问能力。
- `DCO_CHECK_TIMEOUT`：检查目标内核及能力查询是否正常响应，排除原因后重新选择。其他检查错误不会自动回退；查看启动错误和内核日志，修复实际错误后再启动。
- `DCO_INCOMPATIBLE_CONFIG`：按[内核端点](member-daemon.md#内核端点)或[内核中继](member-daemon.md#内核中继)核对票据、邻居、监听和配置限制；`auto` 也不能绕过这些限制。

原因排除后，专用中继可按[中继切换方法](member-daemon.md#内核中继)通过 `config.reload` 重新提交 `kernel_relay = "auto"`；检查 `state`、`effective.state` 和成员状态，必要时用 `config.reload_status` 查询。已配置端点可[在线切换](member-daemon.md#端点在线切换)，实际后端改变会重新握手。内核已选中但尚无有效绑定时，核对治理授权、邻居握手和路径；端点还需核对地址及双向授权。`DCO_STATE_UNAVAILABLE` 表示内核状态查询失败，先检查目标主机和成员日志，不能据此认定绑定有效。最后检查状态及内核计数变化，并用双端应用实际收发确认业务；回退后的端点 `userspace` 模式不提供 TUN 业务入口。

## 按目标地址和端口诊断

在 Linux 发起端由成员运行用户执行，确保能读取受保护的成员配置和本地控制套接字。默认通过注册表选择配置，可用 `--instance NAME` 选择实例或用 `--config FILE` 直接指定。默认读取配置中的 `control_socket`，用 `--socket PATH` 覆盖时请确认它属于同一成员。Windows 上以成员运行账号执行，须用 `--config FILE` 指定配置；`control_socket` 为本地命名管道，可用 `--socket '\\.\pipe\...'` 显式覆盖。目标须为 IPv4 或 IPv6 地址，`--tcp` 和 `--udp` 二选一，目的端口范围为 1 至 65535。

```sh
bee doctor --target 10.42.0.8 --tcp 443
bee doctor --target fd42::8 --udp 53 --json
```

命令只读本机配置和成员状态，不向目标发包，不修改策略。退出码 0 表示检查完成，仍可能有警告，不能据此认定业务可达。读取失败退出 1，参数错误退出 2。加 `--json` 可查看 `bee.doctor.v1` 的 `checks`。

- `address` 检查目标地址族对应的本机业务地址。`address_forwarding_ready=true` 表示当前治理和所需路由视图可用，但分配给本机的地址可能还在确认中。用 `bee member status --json` 查看 `node_ipv4` 或 `node_ipv6` 是否已出现预期地址。若始终为 `null`，检查对应地址族的地址池、成员分配和冲突状态。外层监听地址不能代替业务地址。
- `flow` 按目标地址、协议和目的端口筛选本机流绑定，用路径 ID 关联已安装的直连或中继下一跳。不同来源可以绑定不同路径。流和路径列表有数量上限，缺少匹配记录时实际路径未知。
- `route` 显示匹配的路由公告、版本差异、前缀冲突或出口限制。成员地址归属可能影响选路。
- `peering` 从运行状态列出每条跨网关系的 `active`、`selected_path` 和 `missing[]`；关系未启用、用途缺失或路径尚未就绪时给出警告。需要区分用途批准、材料、会话和路径时运行 `bee peering status`，详见[跨网故障排查](peering.md#状态诊断与验证)。
- `packet_acl` 只筛选本机配置中可能适用的拒绝规则。还需核对源地址、源端口、节点身份、规则优先级和生效状态；进程累计丢弃不能单独证明该目标被拒绝。

按 `unknown` 和 `next` 提示核对远端规则、服务监听及回包。业务是否送达以双端应用实际收发为准。

## 首包超时或断链后没有切到中继

在两端按同一个业务请求核对。先执行 `bee member status --json`、`bee peering status` 和 `bee member stats --json`，记录目标成员的 NodeID。发送一次有明确应答的请求，再查一次统计。只比较同一进程的计数增量。若目标在另一个网络，先检查关系用途、缺失环节和路径选择状态，再检查两端访问规则与会话。

| 现象 | 如何判断和处理 |
| --- | --- |
| 应用无法绑定源地址，或 `bridge.reads` 没有增加 | 先核对 `node_ipv4` 或 `node_ipv6`，把 `ip route get 10.42.0.8` 中的地址换成目标地址，检查是否经过 Bee 接口。地址还在确认时，等待本机出现预期地址后再发起连接。 |
| `bridge.path_wait.pending` 增加，随后 `bridge.path_wait_expired` 增加 | 报文在[首包等待期限](member-connectivity.md#linux-主机模式的首包等待)内未发出。按目标 NodeID 查 `paths[].peer`，其他成员已有会话或路径不代表该目标可达。确认目标路径可用后，由应用重新发起请求。 |
| 直连失效后，目标只有 `direct=true` 的路径 | 核对中继成员的票据、治理授权、两段邻居连通性和本地路径策略。若配置了仅直连，不能自动改走中继。 |
| 同一目标同时有直连和中继路径 | 对照两端 `paths[].next_hop` 和各传输的 `tx_frames` 增量，按[中继回退和直连恢复](member-connectivity.md#核实中继回退和直连恢复)判断实际去程与回程。刚恢复的直连可能还在等新的探测应答。 |
| 换址后 `hop_epoch_installed=true`，但 `validated_tuples=0` | 在 `members_detail` 中按相邻成员的 NodeID 检查。旧密钥仍在，当前 UDP 地址对尚未验证。用 `bee member show` 核对本机绑定地址及该邻居的 `当前端点`，再检查接口和到对端的路由。没有邻居记录时这两个字段会省略。 |
| 两端均已验证相邻地址，但仅一个方向有路径 | 两端分别在 `paths` 中查找指向对方的路径。若经过中继，分别核对各自的 `next_hop`。只有去程路径时，请求可能已送达，回包仍在等待建路。对照两端的 `mesh.delivered` 与 `bridge.path_wait` 判断哪一端还在等待。 |
| `mesh.drop_reasons.STALE_HOP_EPOCH` 增加 | 检查相邻节点是否重启或反复更换端点。已绑定旧逐跳密钥的待安装路径会在维护时终止。检查随后是否出现新的路径 ID 并实际收发。仅一次旧帧拒绝无法证明当前连接仍有故障。 |

## 跨网关系故障排查

先执行 `bee doctor --only governance`、`bee peering status` 和 `bee member status --json`。关系 ID 由双方网络和治理根派生；换地址、换会话或更换转发成员不会改变关系 ID。检查双方都提交了匹配关系，并确认所需用途处于 `approved`、未过期且未被禁用。

| 缺失或现象 | 含义与处理 |
| --- | --- |
| `member_credential` | 本机尚无有效 `PMC1`。确认本机是有效成员，且与已认证的本网签发服务直邻可达；检查 `PSQ1`/`PSR1` 申请与本地委托安装。普通成员不需要关系发现密钥。 |
| `peer_access_credential` | 尚无对端签发的有效 `PAC1`。检查发现入口可用、目录能把目标地址唯一解析到对端成员，以及两端方向和拒绝规则确实允许该具体五元组。 |
| `member_session` | 没有可用关系成员会话。确认目标候选地址族、本机 UDP socket、关系启用状态和按需建链是否已触发。 |
| `privacy_relay_credential`、`relay_registration` | 关系启用隐私中继但本机尚无临时凭据或提供者注册。检查借用/提供策略、签发服务、会合配置和提供者资源额度。 |
| `path_unavailable` | 尚未有路径控制器就绪路径。核对关系会话、隐私通道候选、质量探测结果、MTU 和路径策略；已有会话不等于路径可用。 |

进一步排查：

1. 查用途状态：`relation_revoked`、`relation_expired`、`relation_not_yet_active`、`policy_missing`、`policy_disabled` 或 `policy_expired` 分别指向治理、时间或单项策略。撤销仅按用途清理，恢复后重新等待材料和路径建立。
2. 查访问规则：双方分别计算本侧有效范围并取交集；同一范围内的 `deny` 优先。确认固定选择器与带 `future` 的动态选择器差异，以及源/目的地址、协议、端口和方向。
3. 查撤销和期限：`PRV1` 推进撤销水位后，旧 `PAC1`、旧会话、旧握手和队列表项都失效。核对双端系统时间和新水位；不要通过保留旧会话绕过撤销。
4. 查签发与入口：普通成员依赖已认证的本网管理直邻取得材料、最多 8 个本轮入口和关系会合材料，不持有关系发现密钥。服务返回拒绝或不可用时看本机申请状态，不要要求普通成员持有根密钥。固定入口声明、关系 DHT 本地绑定和签发服务返回地址共用候选池；单关系候选上限 32，每轮最多发送 8 个，按最久未尝试轮转。
5. 查关系 DHT：`bee peering status` 的 `dht` 对象给出 `configured_mode`（治理 `put-discovery --dht`）、`local_mode`（`bee peering set-dht`）、`effective_mode`、`blocked_reason`、`partial`、`fixed_endpoints`、`dht_candidates`、`service_candidates` 和 `confirmed_candidates`。分别在 `dht.ipv4` 和 `dht.ipv6` 检查 `source`、`local`、`state`、`retry_in_ms`、`bootstrap_ready`、`has_announce_proof`、最近查询和公告错误及 `announced_external`。模式取两层交集，任何一层都不能提升另一层。核对绑定使用正确的本机 Mesh socket；密钥文件必须是恰好 32 字节的普通文件，Unix 权限 `0600`，双方 `key_generation` 非零且一致。`--bootstrap` 最多 8 项，按族使用匹配的单播地址，显式列表无法解析时不回退到公共路由器；未配置时使用公共 Mainline 默认路由器。`has_announce_proof` 只在有效模式为 `announce` 且存在与绑定 socket 代次匹配的 STUN 或端口映射外部地址证明时为真；为假时查询可继续但不会公告。`dht_candidates` 大于零而 `confirmed_candidates` 为零时，检查对端是否在监听、是否持有相同关系发现密钥与代次以及 UDP 入站；未确认候选不会发送 `PDQ1`，确认仅代表持有关系发现密钥，仍须通过目录、凭据、会话和访问规则。DHT 候选本地有效 60 秒。
6. 查隐私中继：提供者的 `provide` 策略只接受 `all:future` 成员范围；注册、会话、待建连接和通道受 `max_sessions`、`max_pending`、`max_circuits` 约束，关系级速率窗口跨 `RelayID` 轮换累计。提供者状态只应按关系、临时会话和通道观测，不保存借用者真实名单。
7. 查交付：本地 `forwarded_frames` / `forwarded_bytes` 只说明本机完成转发；`target_delivered` 未知时，在两端应用层核对实际收发和回包。跨网 TCP 重传对照见下一节。

关系 DHT 通过 `--ipv4-socket`、`--ipv6-socket` 指定一族或两族出口，双栈时使用不同的绑定索引和相应地址族的引导节点。关系 DHT 不支持 Native 许可。未启用 `connectivity-dht` 的构建不能执行本机关系 DHT，此时 `effective_mode` 为 `off`、`blocked_reason` 为 `DHT_UNSUPPORTED`；Native 许可下为 `DHT_NATIVE_UNSUPPORTED`。其余 `blocked_reason`：`DHT_POLICY_DENIED`（治理权限为 `off` 或发现策略未批准）、`DHT_LOCAL_OFF`（本机绑定为 `off`）、`DHT_ISSUER_NOT_DELEGATED`（本机缺少本关系发现用途的签发能力）、`DHT_SOCKET_UNAVAILABLE`（绑定 socket 不是对应地址族的可用 Mesh 监听）、`DHT_KEY_PERMISSIONS` / `DHT_KEY_NOT_FILE` / `DHT_KEY_LENGTH` / `DHT_KEY_UNREADABLE`（密钥文件权限不符、不是普通文件、不是恰好 32 字节或不可读；Linux 要求 `0600`，Windows 要求本地受保护目录和私有文件权限）、`DHT_WAN_UNVERIFIED`（要求公告但缺少与绑定 socket 代次匹配的外部地址证明，有效模式降为 `lookup`）。这些节点仍可作为普通成员经签发服务取得具体入口。当前不支持域名或指定解析器入口。启动时若报告 `PEERING_CONTROL_VERSION`，说明控制文件的版本不是当前支持的 v4。保留原文件并核对版本；仅对[离线转换说明](peering.md#离线转换控制文件)列出的旧格式执行转换。遇到未知版本时先核实文件来源和对应的程序版本，不要手工改写版本字段。运行错误码 `DHT_KEY_INVALID`、`DHT_BOOTSTRAP_UNRESOLVED`、`DHT_BOOTSTRAP_LIMIT`、`DHT_ANNOUNCE_DENIED`、`DHT_WAN_UNKNOWN`、`DHT_WAN_MISMATCH` 分别指向关系密钥、引导配置、公告权限或外部地址证明。

## 跨网 TCP 重传排查

在两端业务主机上安装 iperf3，确认 Bee 规则允许发起方访问目标 TCP 端口。下面以 Linux 单流为例，`SRC` 和 `DST` 分别是发起方和接收方的 Bee 地址，`PORT` 是获准的空闲端口。每次对照都要先在接收方启动一次性监听，再在发起方运行一条客户端命令。

```bash
# 接收方
timeout 30s iperf3 -s -1 -B "$DST" -p "$PORT"

# 发起方，按固定字节数核对交付
timeout 25s iperf3 -c "$DST" -B "$SRC" -p "$PORT" -n 20M -J
```

核对 JSON 中的 `end.sum_sent.bytes`、`end.sum_received.bytes` 和 `end.sum_sent.retransmits`。定时测试结束时仍可能有数据在途。若拒绝计数只在结束时突增，改用固定字节数复核。要对照突发流量的影响，可在客户端加 `--fq-rate 38M`，将示例值换成待测方向的可持续速率。该参数只对本次连接生效。反向测试加 `-R`，仍由原发起方建连。

在流量开始前、传输中和结束后，对照 `bee member status --json` 的 `peering.relations[]` 转发计数、两端桥接/队列计数和 `member stats --json` 中的 `mesh.drop_reasons`。若发送端出口已发出而接收端入口计数偏少，先检查两处观测点之间的链路和队列。若入口收齐而 `rx_frames` 偏少，检查 UDP 接收队列和帧校验。若 `rx_frames` 正常，再查重组、转发规则、成员路径和目标 TUN。对照时须排除并发业务、采样时差和采集器丢包。防火墙判断发生在接收帧计数之后，`PEERING_FIREWALL_DENIED` 是进程累计值，不能直接归到某条 TCP 连接。

### 防火墙变更期间的短时丢包

按[跨网访问规则与撤销](peering.md#访问规则与双端执法)确认两边的规则版本。分别查询两端成员的 `bee member status --json`。若 `management_ready` 已恢复而 `address_forwarding_ready` 仍为 `false`，该成员尚未确认转发表。此时治理操作即使已经提交并在节点生效，端到端业务也可能中断。

转发表已确认、地址版本未变且只变更一条跨网规则时，Linux 内置桥接器在写盘期间继续转发无关流量。

- 新增拒绝规则时立即执行。新增放行规则时继续执行旧规则，等提交并确认转发表后才开放新权限。
- 删除或覆盖规则时，旧规则按原优先级、范围和有效期作为拒绝规则处理。如果新规则也要求拒绝，则同时执行两条限制。例如将拒绝端口从 22222 改到 22223，写盘期间两个端口都受限。提交后按新规则集重新判断。

已有 TCP 连接是否需要重建，取决于[规则与撤销行为](peering.md#撤销)。自行接管转发的库调用方只有在新增此前未使用过规则 ID 的放行规则时才继续转发。

### 节点 ACL 写入期间的转发

Linux 的普通用户态 `host` 模式下，若转发表已确认、地址版本未变，且仅更新本机与一个已知成员之间的一条节点 ACL，写盘期间只拒绝该主体访问该资源。其他成员仍按原有授权转发。删除拒绝规则也要等提交和转发表确认后才恢复访问。`bee admin acl evaluate` 查询的是已提交版本，无法反映正在写盘的临时拒绝。

如果改写了主体或资源、无法确定关联成员地址，或该资源配置了 Guest 策略，节点仍暂停转发。内核端点的处理方式见[成员守护进程说明](member-daemon.md)。

### UDP 接收队列

在 Linux 和 Windows 运行 `bee member stats`；Linux 上还可查看 `bee member stats --json` 的 `mesh.udp_sockets[]`。每个条目对应一个数据面 UDP 套接字，`socket` 是当前编号，`local` 是绑定地址。用同一台机器上相同的 `cookie` 对比两次采样。重绑后即使编号和地址不变，套接字也可能已更换。

- `receive.memory_bytes` 是查询时内核为接收队列记账的内存，含内核开销，不能直接换算为业务字节数或等待时间。
- `receive.buffer_bytes` 是内核实际采用的接收缓冲上限。两者可与同一网络命名空间中 `ss -u -a -n -m` 的 `skmem` 字段 `r` 和 `rb` 对照。
- `receive.drops` 对应 `skmem` 的 `d`，是套接字生命周期内的 32 位累计丢包计数，可能回绕。它不计入 Bee 的协议丢弃原因。增长时结合接收内存和处理时延判断，单次空队列不能排除此前发生过积压。

内核无法提供采样时 `receive` 为 `null`。无法取得 `cookie` 时不要跨重绑计算增量。以上数据只在查询时读取。

Linux 用户态节点在以下情况下短暂推迟读取 UDP。

- 只更新地址分配状态（例如冷启动时地址通过冲突观察），且原转发表已确认时，从写盘开始推迟读取。
- 上述单条规则变更允许其他流量继续转发时，从提交后开始推迟读取。需要暂停转发时，若原转发表已确认、地址版本未变，且能确定单条防火墙规则或节点 ACL 的范围，则从写盘开始推迟读取。

未读报文留在系统接收队列中。转发表重新确认或等待达到 50 毫秒后，节点在下一轮收包时按当前授权检查报文。视图仍不可用时继续拒绝转发。控制报文也可能延迟，接收队列满时仍会丢包。

关系或访问规则变更后，若新治理视图已发布而转发表仍待确认，控制器在同一等待窗口内推迟重新选路，避免把短暂的版本差异当成路径失效。等待期间保留的 TUN 路由不能证明业务已获授权。若更新规则后出现网络不可达，在源端核对目标路由、`bee peering status` 的用途和缺失环节，并在对端检查对应规则与撤销水位。

用 `bee member stats --json` 比较变更前后 `mesh.drop_reasons` 的增量。`MANAGEMENT_VIEW_UNAVAILABLE` 表示处理报文时视图不可用。`ADDRESS_FORWARDING_PAUSED` 表示桥接器在地址转发暂停时从收件队列丢弃的包数，已计入 `bridge.dropped`，不能重复相加。若两项均未增加，在相同网络命名空间用 `ss -u -a -n -m` 分别核对 Bee 和应用套接字的接收队列及 `skmem` 中的丢包计数，再与应用收到的序号对照。

## 时钟与证书

两端 wall clock 需在约 1 秒内同步。每次握手签发从当前时间减 1 秒到加 7200 秒的绑定证书，过早或过期拒绝；运行中不要手工改表。票据与策略同样按墙钟过期；持久拒绝不能靠调回时钟清除，票据需按正常流程更高 revision 更新。

## 网络治理声明

`network-<id>.toml` 描述 `network`（12 位小写十六进制）、`epoch`、可选 `realm`（16 字节十六进制）及网络范围成员、ACL、地址池与保留、Guest 和连通性策略。它不是 `bee member join --network` 所读取的入网 profile，也不含本机端口、引导路径和 socket。有效期可写 `"permanent"`、Unix 秒整数或规范十进制字符串；超出 TOML 有符号范围的 epoch / generation 使用十进制字符串。ACL 选一个 `rule`（16 字节 hex）或稳定 `id`（1–128 个 ASCII 字母数字、`_-.`），及一个 `target_node` 或 `resource`；地址池 CIDR 无主机位。

`network plan` 默认按变更类型列出配置节名和标识。使用 `--json` 时检查 `to_add`、`to_update`、`to_remove`、`unchanged`。未声明的集合保持不变。显式管理集合时，先核对移除项、发起方向和影响，详见[网络声明的预览与迁移](management-api.md#网络声明的预览与迁移)。声明里的 `packet_acl` 单列，不会转换为节点/资源 ACL。`network apply` 默认逐项显示操作 ID 和提交状态。已排队的操作仍需查询确认。治理视图就绪和内核路由版本可用都不能单独证明应用已经连通。生成计划不会签名或提交，跨节点传播只认治理根确认的签名事实。导出接口见[管理 API](management-api.md)。

## 持久文件及容量

| 文件 | 作用及上限 |
| --- | --- |
| `member.sequence` 及相邻 `.auth` | CONTROL 序号预留与接收授权 floor；floor 最多 512 项，满时不驱逐。`SEQJ` schema 3 是成员日志，前缀绑定治理上下文（见下一行）；schema 1 只留给 `service.sequence` |
| `state_dir/service/service.state` 与 `state_dir/service/service.sequence` | 服务事实与签发序号成对；服务事实每槽最多 4096 行，满或持久状态不可用时不接受新事实 |
| `state_dir/service/guest.budget` | Guest 字节预留账本；重启不返还已预留字节，不能单独重建 |
| Guest `sequence_file` 附加 `.credential-<index>` | 各能力凭证拉取的持久 floor，防止已接受的凭证版本和撤销状态回退；须与 Guest 身份及序号文件一起保存，不能单独重建 |
| `member.sequence`（`SEQJ` schema 3） | 前缀含不可变管理绑定：治理公钥、epoch、realm 与原 `state_file` 规范绝对路径。早期版本的独立 `.management-mode` 绑定文件已被并入前缀，不再单独存在 |
| `management.state_file` 指向的文件（如 `management.state`）与追加 `.ipam` 的文件 | 治理状态双槽，每槽 8 MiB（镜像最多 8,388,564 字节）；地址状态独立双槽，每槽 1 MiB |
| `management.state_file` 派生的 `peering-control`（如 `management.peering-control`） | 跨网本机控制声明，版本 4，上限 1 MiB；保存固定发现入口、关系 DHT 本地绑定（密钥文件路径和代次，不含密钥内容）、签发委托、会合配置和管理员显式安装的访问凭据；不保存自动协商的短期 PAC1、 DHT 查询结果、签发服务返回地址或入口确认状态。旧版文件拒绝加载，参见[离线转换控制文件](peering.md#离线转换控制文件) |
| `state_dir/management-requests/` 和可配置的审计目录 | 持久请求日志及可选审计；恢复时也要核对绑定、权限与锁，见[管理 API](management-api.md#幂等写入与审计) |

双槽更新不靠恢复旧槽修复。槽损坏、末尾多余字节、generation 关系不符或跨上下文绑定都拒绝；部分写入或目录同步不确定时，保留原文件并独占重开校验，不能通过删除或重算校验恢复。管理绑定不是独立的双槽文件，而是 `SEQJ` schema 3 成员日志前缀的一部分：成员日志不存在或版本不符时绑定额外无从表达。配置的治理公钥、epoch、realm 或 `state_file` 与既有前缀不一致会以 `MANAGEMENT_BINDING_CONFLICT` 拒绝，且不改写任何字节。缺成员序号、缺 floor 或缺服务状态对时，分别检查 `SEQUENCE_JOURNAL_REQUIRED`、`AUTHORIZATION_STORE_REQUIRED`、`SERVICE_STATE_REQUIRED`，不要补建。受管时先打开管理状态，再创建 Service / Guest / Exposure；SDK 已开服务时不能首次开启管理，持久提升途中失败则应销毁该 Node 并核对磁盘。

旧魔数的持久文件不支持原地迁移。遇到 `*_FORMAT_INCOMPATIBLE` 或 `BAD_*_MAGIC` 时保留原文件；不要改文件头、重算摘要、重建序号日志或清空账本。`BDGT` schema 1 到 schema 2 的迁移仅适用于带新魔数且完整校验通过的双槽文件，不是旧文件的迁移入口。

Policy 全局最多 1024 事件、每 key 128、每事件 16 个父项；达到不可用边界时状态不可清除。存储 generation 耗尽或 `*_CORRUPT`、`*_CONTEXT`、`*_POISONED` 时停止写入、保留字节。降低负载不能消除粘滞的不可用状态。诊断优先走本地 socket；离线仅核对副本大小、权限、哈希和对应上下文，不编辑原件。

### 治理根离线与单写接管

成员运行时可以不配置 `management.signer_file`。成员通过已有治理公钥验证提交并传播，不能凭设备身份确认新的治理提交。持有本人地址分配权限的成员可自行续租；动态 Guest 地址由原签发成员在池权限和 Guest 声明仍有效时续租。地址续租不延长[跨网成员证明](peering.md#治理根离线的成员互访)，也不保证跨租期的会话不会重建。

切换管理设备前停止旧签名者写入，确认已受理的变更都已提交且生效，记录旧签名者最终的网络、epoch、日志序号和提交 ID。候选设备须先同步到相同的日志头，并确认治理状态可用。不能确认最后一次提交时不要接管。只在新设备上加载与治理公钥匹配的根签名身份，沿用该成员自己的状态文件，不重新初始化网络。完成修改并核对传播结果后，可移除配置中的签名文件引用并重启该实例。重启会中断会话。

Bee 按本地日志头签署下一条提交，不会替多台离线设备协调写入。两台设备同时持根写入可能分叉；即使修改的字段不同也不会自动合并。

### 治理日志容量与前向兼容

治理写入同时检查 4 MiB 的快照材料预算和 8 MiB 存储槽的镜像预算。每条操作至少保留提交指纹、操作序号、作者序号三行，共 120 字节。解码上限由材料预算推导，实际可写入数量还取决于操作大小、授权证明和各业务表的容量。

压缩保留全部历史索引和当前事实，包括撤销记录。它清除旧提交日志，并按保留的事实行重新计算材料用量。反复覆盖同一条规则时，压缩可以释放多计的空间。查看 `node.status` 的 `management.capacity` 确认两项用量。

升级前确认所有副本都能读取新状态。旧版本可能在 4096 条提交、28,339 条历史记录或旧表容量处拒绝启动。不要通过删除存储槽或修改文件头降级。

成员无法建立在线路径、只缺下一条治理提交时，Linux 和 Windows 都可离线补齐。先核对两端网络、纪元和治理根，记录目标成员的治理头，停止持有相应状态文件的实例。Linux 须以状态文件属主身份执行，导入文件也须归同一有效 UID 所有，权限设为 `0600`；管理员直接以 root 运行不能代替其他属主。Windows 须有权访问受保护的私有目录和文件。以下以目标序号 34 为例，路径按各机实际位置替换。

```sh
bee admin governance commit-export /source/management.state --seq 35 --output /private/next.commit --json
# 通过受保护的运维通道将新文件送到目标端的私有目录。
bee admin governance commit-import /target/management.state --input /private/next.commit --json
```

导出只取源端仍保留的原提交，不覆盖已有文件。不要把提交内容写入日志。导入只允许验签通过、前驱匹配的下一条提交，不会初始化空库、重签或替换历史。触发容量停写或作者隔离时，导入会保留保护状态并返回拒绝，治理头不会前进。锁冲突、缺失记录或链不一致时停止，不要删除状态文件。写入或同步出错时先核实恢复后的治理头，不要直接重试。成功回显的序号表示已持久化；重启后再用 `bee member status --instance NAME --json` 核对 `head.seq`、`management_ready` 和业务物化状态。

如果 `management.unavailable_reason` 已经是 `capacity`，节点会持久保留停写状态，重启、压缩和安装快照都无法解除。新的 epoch 使用独立 `state_file` 与存储前缀，是唯一重置路径，须由治理根发布，不能用删文件代替。具体步骤、能自动化的边界与回滚见[换 epoch](epoch-rotation.md)；离线工具为 `bee admin governance epoch-inspect`、`epoch-export`、`epoch-plan`、`epoch-backup`、`epoch-apply`。

## 备份与恢复

1. 停止成员与其写入任务，核实进程退出。系统调用可能阻塞；停止响应超时不是停止失败或成功的证明。对已启用的端口映射须独立核实远端租约。
2. 一次性复制整个 `state_dir`，及其外部的治理文件、配套 `.ipam`、审计、配置与明确获准备份的原身份和票据。记录相同停机点各文件 SHA-256；不要混合多个时刻的备份，加载成功也不证明它们来自同一快照。
3. 在隔离副本上按原权限、属主、无符号链接和原绝对治理路径校验，以 `initialize = false` 启动。校验会写状态或创建网络资源，不应在原目录或生产网上试。成功读状态只说明可加载；还需通过独立可信治理方核验时点、撤销和序号连续性，不能仅凭本地文件判断整套回滚。
4. 若不能证明原身份的完整、新鲜状态，保留原件并保持旧实例隔离。不能补建文件、退到旧槽、用续签绕过 floor。受管身份按[以新身份重新入网](member-rejoin.md)处理；会重新授予权限，不继承旧成员事实。

### 只用于未投入使用的首启失败

成员运行时使用 `state_dir/service/.first-start` 标记首启；初始化遇到不安全或不一致的标记时返回 `MEMBER_RESTORE_REQUIRED`。只在确认该身份从未投入使用、从未对外发布持久事实且进程均已停止时，才考虑使用空状态目录重新首启。已使用成员的状态缺失应按恢复事故处理，不通过重建空目录继续使用原身份。[两台 Linux 主机（host 模式）](two-member-quickstart.md#两台-linux-主机host-模式)说明启动和停止。
