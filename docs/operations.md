# 运行、持久状态与恢复

日常查询可由任意本机用户执行 `bee member status`、`bee member show` 与 `bee member stats --json`；`bee member stop` 等本地控制仍需服务 UID（`bee`）或 root。`show` 概览对端、路由与路径流量；`stats` 的 `bee.stats.v1` 记录进程生命周期计数，查询不会清零。统计不可得时退出 5 且输出状态文档与 `statistics_error`。本地计数、监听和已安装路径都不证明业务已送达；按[连通性诊断](member-connectivity.md#诊断顺序)用双端业务往返确认。进程模式、停止与控制错误见[成员配置](member-daemon.md#控制权限与结果)。

`show` 为每条已报告路径分别显示 `路由  直连` 或 `路由  经中继 <节点 ID>`。同一对端可以同时有直连和中继。活动路径计数为零时显示 `路由  无`。路径明细最多列出 64 条，对端仍有活动路径但缺少明细时显示 `路由  未报告明细`。在 `bee.stats.v1` 中，`members_detail[].route` 只描述该对端的首条已报告路径。查看全部已报告的下一跳用 `paths[].next_hop`，判断实际发送路径要[比较发送帧增量](member-connectivity.md#诊断顺序)。

`show` 在每条成员路径下列出 `本路径 DATA`，在本机负责的跨网映射下单列 `跨网 DATA`。发送帧以实际发出为准，接收帧以通过 Hop/Label 校验为准；分片逐帧计数，字节含 Bee 帧头。成员路径按路径 ID 计数，回包可以使用不同的路径 ID。跨网计数按映射从进程启动累计；网关间的数据不会记在成员路径下。`bridge.reads`、`bridge.writes` 则按 TUN 收发的内层 IP 包计数。

借用对端网络中继时，`bee member show` 在有中继流量的跨网连接下显示 `异网中继`。`bee member status --json` 中按 `peering.mappings[].context` 区分链路，`traffic.relay_tx_frames`、`relay_tx_bytes`、`relay_rx_frames`、`relay_rx_bytes` 统计完整中继信封，含信封头及其承载的成员控制帧或密文数据帧。发送要等所有分片成功，接收要通过外层认证并取得完整信封。接收不代表治理允许转发或最终交付。外层分片已计入 `跨网 DATA`，不能与信封字节相加。信封不计入 `跨网 IP`。

例如 A1 经 B1 向 A2 发送一帧，B1 在 A1 对应的链路记一次接收，在 A2 对应的链路记一次发送。只统计成功代转的流量时看 `peering.relay.forwarded_frames` 和 `forwarded_bytes`，不把两个方向的链路计数相加。

`bee member show` 的 `跨网控制` 对应 `bee member status --json` 中的 `peering.mappings[].control`，仅静态网关提供。计数按映射从进程启动累计。`sessions_established` 统计激活的会话，其中双方确认沿用原连接跟踪的换钥计入 `continuous_rekeys`。两项同时增加不代表业务断线。只有前者增加时，需要检查握手和路径变化，并用新连接复核。

`keepalive_sent` 只统计成功发出的保活请求，`keepalive_acked` 只统计通过认证且与待确认请求匹配的应答。两者的累计差值包含已过期的请求。排查失联时，间隔超过 10 秒观察增量。如果请求持续增加但应答不再增加，检查对端服务、回程路径和映射。仅有 DATA 流量不能延长保活期限。

`bee member show` 的 `跨网 IP` 按跨网映射统计完整 IP 包。`tx_packets` 只计全部帧都已发出的包，其中拆成多帧的包计入 `tx_fragmented_packets`。部分发送失败时，已发帧仍计入 `跨网 DATA`。`rx_packets` 统计成功解密并取得完整内容的包，其中完成分片重组的计入 `rx_reassembled_packets`。这些计数位于转发策略判断之前。对应 JSON 位于 `bee member status --json` 的 `peering.mappings[].traffic`。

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
- `peering` 列出本机配置中覆盖目标的导入前缀。`gateway` 使用节点的[按目标查询跨网映射](management-api.md#按目标查询跨网映射)结果，区分优先映射、其他已安装映射和等待安装的动态映射。静态配置还会核对两侧网关身份对应的上下文。
- 直连失联后，握手仍可能显示 `established`。若优先映射已指向代发网关，请到该网关核对同一上下文的会话、过境许可和转发规则。若使用多个候选网关，按 `peering_gateway` 的已选网关和上下文继续排查。映射优先级不能证明某个端口已获准通信。
- `packet_acl` 只筛选本机配置中可能适用的拒绝规则。还需核对源地址、源端口、节点身份、规则优先级和生效状态。网关最近拒绝记录和进程累计丢包不能单独证明该目标被拒绝。

按 `unknown` 和 `next` 提示核对远端规则、服务监听及回包。业务是否送达以双端应用实际收发为准。

## 首包超时或断链后没有切到中继

在两端按同一个业务请求核对。先执行 `bee member status --json` 和 `bee member stats --json`，记录目标成员的 NodeID。发送一次有明确应答的请求，再查一次统计。只比较同一进程的计数增量。若目标在另一个网络，先检查本地成员到所选网关的路径，再检查[网关间会话和授权](peering.md#三段授权)。

| 现象 | 如何判断和处理 |
| --- | --- |
| 应用无法绑定源地址，或 `bridge.reads` 没有增加 | 先核对 `node_ipv4` 或 `node_ipv6`，把 `ip route get 10.42.0.8` 中的地址换成目标地址，检查是否经过 Bee 接口。地址还在确认时，等待本机出现预期地址后再发起连接。 |
| `bridge.path_wait.pending` 增加，随后 `bridge.path_wait_expired` 增加 | 报文在[首包等待期限](member-connectivity.md#linux-主机模式的首包等待)内未发出。按目标 NodeID 查 `paths[].peer`，其他成员已有会话或路径不代表该目标可达。确认目标路径可用后，由应用重新发起请求。 |
| 直连失效后，目标只有 `direct=true` 的路径 | 核对中继成员的票据、治理授权、两段邻居连通性和本地路径策略。若配置了仅直连，不能自动改走中继。 |
| 同一目标同时有直连和中继路径 | 对照两端 `paths[].next_hop` 和各传输的 `tx_frames` 增量，按[中继回退和直连恢复](member-connectivity.md#核实中继回退和直连恢复)判断实际去程与回程。刚恢复的直连可能还在等新的探测应答。 |
| 换址后 `hop_epoch_installed=true`，但 `validated_tuples=0` | 在 `members_detail` 中按相邻成员的 NodeID 检查。旧密钥仍在，当前 UDP 地址对尚未验证。用 `bee member show` 核对本机绑定地址及该邻居的 `当前端点`，再检查接口和到对端的路由。没有邻居记录时这两个字段会省略。 |
| 两端均已验证相邻地址，但仅一个方向有路径 | 两端分别在 `paths` 中查找指向对方的路径。若经过中继，分别核对各自的 `next_hop`。只有去程路径时，请求可能已送达，回包仍在等待建路。对照两端的 `mesh.delivered` 与 `bridge.path_wait` 判断哪一端还在等待。 |
| `mesh.drop_reasons.STALE_HOP_EPOCH` 增加 | 检查相邻节点是否重启或反复更换端点。已绑定旧逐跳密钥的待安装路径会在维护时终止。检查随后是否出现新的路径 ID 并实际收发。仅一次旧帧拒绝无法证明当前连接仍有故障。 |

## 动态跨网故障排查

配置 `dns_endpoint` 的静态和动态映射会在 `bee member show` 显示 `跨网 DNS`，对应 `bee member status --json` 的 `peering.mappings[].dns`。先看 `state`，再单独检查 `handshake` 和 `last_rejection`。解析失败时，已认证的会话仍可能正常收发。

| state | 含义与排查方法 |
| --- | --- |
| `pending` | 尚未收到首次解析结果。持续等待时，检查系统解析器是否阻塞。 |
| `unavailable` | 解析失败、无地址或结果过期。核对系统解析结果和动态 DNS 更新。 |
| `filtered` | 返回的地址全部被过滤。检查本机地址、其他链路占用和 UDP 传输策略。 |
| `ready` | `candidates` 为去重和过滤后的候选数。若握手超时，核对公网地址和 UDP 端口映射。 |

先在两端执行 `bee doctor --only connectivity` 和 `bee member status --json`。按 `peering.mappings[].context` 对齐两端记录。直连和代发使用不同的上下文，分别核对防火墙规则。备用路由的 `handshake` 为 `not_applicable`，实际跨网会话在 `local_gateway` 指向的本网成员上。

| 最近拒绝原因 | 如何恢复 |
| --- | --- |
| `PEERING_HANDSHAKE_TIMEOUT` | 按上下文对照两端握手日志。检查解析结果、UDP 端口映射和双向收发。恢复后等自动重试，再核对两端是否都为 `established`。 |
| `UNKNOWN_PEERING_HANDSHAKE`、`PEERING_HANDSHAKE_BUSY` | 旧报文晚到或当前握手尚未结束时可能出现。若后续握手成功，无需重启。持续出现时检查服务是否反复重启、外层地址或端口是否频繁变化。 |
| `PEERING_ENDPOINT_COLLISION` | 核对外层 IP 和 UDP 端口是否与本机监听、本网邻居或其他跨网链路重复。纠正配置或域名记录后检查实际选用的地址。 |
| `PEERING_KEEPALIVE_TIMEOUT` | 确认两端都支持签名保活，并检查 UDP 双向可达性和 NAT 映射。连续 30 秒无有效应答会撤下直连。网络恢复后等待发起方重新握手。 |
| `PEERING_GRANT_EXPIRED` | 检查时钟和本机成员凭据。启用自动续签时检查签发节点及其直邻路径，手工续签时核对 `grant_file` 的序号和期限。 |
| `PEERING_DELEGATION_EXPIRED` | 确认声明的起止时间。若已过期，按[声明轮换](peering.md#运行中延长声明期限)更新两端的声明、观察和批准。 |
| `PEERING_APPROVAL_REQUIRED` | 核对已观察的声明摘要与批准版本，确认本机已同步治理记录。暂停或撤销的批准需要管理员处理。 |
| `PEERING_EXPORT_NOT_LOCAL` | 启动时静态地址还在观察期，节点会在原握手期限内重试。持续出现时检查导出地址是否有唯一持有人、是否与本机成员凭据一致。代发地址应属于过境许可对应的本网成员。 |
| `PEERING_IMPORT_NOT_GRANTED`、`PEERING_EXPORT_NOT_GRANTED` | 核对导入、导出地址与成员凭据。代发还要核对双方加载的过境许可、原始源和目的地址、持有人票据修订号、治理批准与期限。 |

### 跨网握手已建立，业务包仍然发不出去

在发送网关运行 `bee doctor --only connectivity` 和 `bee member show`。也可以用 `bee doctor --target 10.42.0.8 --tcp 443` 只看覆盖目标的跨网映射。按上下文核对 `peering_mtu` 警告，其他映射的故障不一定影响当前连接。

- `帧预算=不可用` 表示该方向无法发送跨网 DATA。检查本地上限、对端上限和观测上限。Bee 至少需要 1200 字节的 UDP 载荷空间，外层 IP 和 UDP 头另计。例如 IPv4 出口 MTU 为 1200 字节时，通常只剩 1172 字节。核对 `socket` 对应的出口网卡和中间隧道，降低内层 TUN 的 MTU 无法提高外层上限。
- `状态=error` 或 `状态=disabled` 且预算仍可用时，节点将重试基础帧探测。检查两端 UDP 收发与丢包。仅看到 `disabled/platform` 或 `disabled/capability` 表示缺少主动探测条件，仍可使用基础预算。

若 `远端MTU受限=是`，请检查对端发送出口。动态直连有代发路径时，任一侧报告帧预算不足即可降低直连优先级。用 `bee doctor --target 10.42.0.8 --tcp 443` 复查优先映射，核对代发路径的每一段都能承载最小帧。

修复外层链路后，等待节点刷新出口并重新探测。确认帧预算至少为 1200，再用同一目标和端口验证双向收发。回程要在另一端单独检查。详见[跨网数据帧与路径 MTU](peering.md#跨网数据帧与路径-mtu)。

### 代发网关已连接，源成员却没有备用路由

在源成员、代发网关和接收端分别执行以下只读命令。使用自定义配置或控制套接字时，给 `doctor` 传入 `--config`，给成员查询命令传入 `--socket`。

```bash
bee doctor --only governance
bee doctor --only connectivity
bee member show
bee member status --json
```

1. 在代发网关和接收端找到同一 `context`，确认两端都为 `established`。查看 `transit.expired`，若许可已过期，先核对时钟和治理批准，再[重新签发并部署](peering.md#签发过境许可)。`transit.pending_ack` 持续不降时，核对两侧的许可范围、批准修订号和持有人票据修订号。若 `transit.withdrawn` 非零，部分许可已停用。`transit.root_revoked` 是其中有治理根撤销证明的数量。代发网关离线时，核对接收端是否有到[治理签名节点的匹配会话](peering.md#批准与撤销过境范围)。停用通知也需要确认，确认完成不代表转发获准。
2. 在源成员确认到代发网关的本网业务路径可用。核对代发网关的票据和治理成员是否同时具备数据和中继权限。对照源成员的动态链路配置，按同地址族列出导出地址和导入地址的组合。只有网关的[动态代发提示](peering.md#动态成员直连)覆盖全部组合，才会安装整条备用路由。每个网关最多发布 32 个提示，静态会话也占名额。仅升级源成员、未升级代发网关时也可能缺少提示。
3. 刚重握手时，旧会话的提示不再适用。等待双方发布新的邻接记录，再查源成员是否出现该网关的 `not_applicable` 映射。若刚[撤销过境批准](peering.md#批准与撤销过境范围)，映射消失是预期行为。此时网关自己的会话仍可显示 `established`，也可能仍有未到期的许可文件。恢复代发需要新的批准修订号和对应的新许可。

用新的应用连接验证切换。比较连接前后两侧实际跨网会话的 `traffic.tx_packets` 和 `traffic.rx_packets`。若只有备用路由、代发网关没有发送增量，先核对原始成员到网关的业务路径，再检查网关的过境许可和防火墙。恢复直连后重新建连，确认收发增量回到直连上下文。既有连接状态不会在两个上下文间迁移。

## 跨网 TCP 重传排查

在两端业务主机上安装 iperf3，确认 Bee 规则允许发起方访问目标 TCP 端口。下面以 Linux 单流为例，`SRC` 和 `DST` 分别是发起方和接收方的 Bee 地址，`PORT` 是获准的空闲端口。每次对照都要先在接收方启动一次性监听，再在发起方运行一条客户端命令。

```bash
# 接收方
timeout 30s iperf3 -s -1 -B "$DST" -p "$PORT"

# 发起方，按固定字节数核对交付
timeout 25s iperf3 -c "$DST" -B "$SRC" -p "$PORT" -n 20M -J
```

核对 JSON 中的 `end.sum_sent.bytes`、`end.sum_received.bytes` 和 `end.sum_sent.retransmits`。定时测试结束时仍可能有数据在途。若拒绝计数只在结束时突增，改用固定字节数复核。要对照突发流量的影响，可在客户端加 `--fq-rate 38M`，将示例值换成待测方向的可持续速率。该参数只对本次连接生效。反向测试加 `-R`，仍由原发起方建连。

在流量开始前、传输中和结束后，对照两个网关同一映射的 `member status --json` 中的 `peering.mappings[].traffic` 和 `member stats --json` 中的 `mesh.drop_reasons`。若发送端出口已发出而接收端入口计数偏少，先检查两处观测点之间的链路和队列。若入口收齐而 `rx_frames` 偏少，检查 UDP 接收队列和帧校验。若 `rx_frames` 正常，再查重组、转发规则、成员路径和目标 TUN。对照时须排除并发业务、采样时差和采集器丢包。防火墙判断发生在接收帧计数之后，`PEERING_FIREWALL_DENIED` 是进程累计值，不能直接归到某条 TCP 连接。

### 防火墙变更期间的短时丢包

按[跨网防火墙操作说明](peering.md#更新与撤销)确认两边的规则版本。分别查询网关和目标成员的 `bee member status --json`。若 `management_ready` 已恢复而 `address_forwarding_ready` 仍为 `false`，该成员尚未确认转发表。此时治理操作即使已经提交并在网关生效，端到端业务也可能中断。

转发表已确认、地址版本未变且只变更一条跨网规则时，Linux 内置桥接器在写盘期间继续转发无关流量。

- 新增拒绝规则时立即执行。新增放行规则时继续执行旧规则，等提交并确认转发表后才开放新权限。
- 删除或覆盖规则时，旧规则按原优先级、范围和有效期作为拒绝规则处理。如果新规则也要求拒绝，则同时执行两条限制。例如将拒绝端口从 22222 改到 22223，写盘期间两个端口都受限。提交后按新规则集重新判断。

已有 TCP 连接是否需要重建，取决于[规则变更范围](peering.md#更新与撤销)。自行接管转发的库调用方只有在新增此前未使用过规则 ID 的放行规则时才继续转发。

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

配置了动态跨网链路时，若新治理视图已发布、转发表仍待确认，控制器在同一等待窗口内推迟重新选路，避免把短暂的版本差异当成网关失联。等待期间保留的 TUN 路由不能证明业务已获授权。若更新规则后出现网络不可达，在源成员核对目标路由和 `bee doctor --target` 报告的优先映射，并在代发网关检查过境许可。

用 `bee member stats --json` 比较变更前后 `mesh.drop_reasons` 的增量。`MANAGEMENT_VIEW_UNAVAILABLE` 表示处理报文时视图不可用。`ADDRESS_FORWARDING_PAUSED` 表示桥接器在地址转发暂停时从收件队列丢弃的包数，已计入 `bridge.dropped`，不能重复相加。若两项均未增加，在相同网络命名空间用 `ss -u -a -n -m` 分别核对 Bee 和应用套接字的接收队列及 `skmem` 中的丢包计数，再与应用收到的序号对照。

## 时钟与证书

两端 wall clock 需在约 1 秒内同步。每次握手签发从当前时间减 1 秒到加 7200 秒的绑定证书，过早或过期拒绝；运行中不要手工改表。票据与策略同样按墙钟过期；持久拒绝不能靠调回时钟清除，票据需按正常流程更高 revision 更新。

## 网络治理声明

`network-<id>.toml` 描述 `network`（12 位小写十六进制）、`epoch`、可选 `realm`（16 字节十六进制）及网络范围成员、ACL、地址池与保留、Guest 和连通性策略。它不是 `bee member join --network` 所读取的入网 profile，也不含本机端口、引导路径和 socket。有效期可写 `"permanent"`、Unix 秒整数或规范十进制字符串；超出 TOML 有符号范围的 epoch / generation 使用十进制字符串。ACL 选一个 `rule`（16 字节 hex）或稳定 `id`（1–128 个 ASCII 字母数字、`_-.`），及一个 `target_node` 或 `resource`；地址池 CIDR 无主机位。

`network plan` 默认按变更类型列出配置节名和标识。使用 `--json` 时检查 `to_add`、`to_update`、`to_remove`、`unchanged`。省略成员、ACL 或保留可计划移除；省略 Guest / 连通性策略将禁用，省略地址池保留。声明里的 `packet_acl` 单列，不会转换为节点/资源 ACL。`network apply` 默认逐项显示操作 ID 和提交状态。已排队的操作仍需查询确认。治理视图就绪和内核路由版本可用都不能单独证明应用已经连通。生成计划不会签名或提交，跨节点传播只认治理根确认的签名事实。导出接口见[管理 API](management-api.md)。

## 持久文件及容量

| 文件 | 作用及上限 |
| --- | --- |
| `member.sequence` 及相邻 `.auth` | CONTROL 序号预留与接收授权 floor；floor 最多 512 项，满时不驱逐。`SEQJ` schema 3 是成员日志，前缀绑定治理上下文（见下一行）；schema 1 只留给 `service.sequence` |
| `state_dir/service/service.state` 与 `state_dir/service/service.sequence` | 服务事实与签发序号成对；服务事实每槽最多 4096 行，满或持久状态不可用时不接受新事实 |
| `state_dir/service/guest.budget` | Guest 字节预留账本；重启不返还已预留字节，不能单独重建 |
| Guest `sequence_file` 附加 `.credential-<index>` | 各能力凭证拉取的持久 floor，防止已接受的凭证版本和撤销状态回退；须与 Guest 身份及序号文件一起保存，不能单独重建 |
| `member.sequence`（`SEQJ` schema 3） | 前缀含不可变管理绑定：治理公钥、epoch、realm 与原 `state_file` 规范绝对路径。早期版本的独立 `.management-mode` 绑定文件已被并入前缀，不再单独存在 |
| `management.state_file` 指向的文件（如 `management.state`）与追加 `.ipam` 的文件 | 治理状态双槽，每槽 8 MiB（镜像最多 8,388,564 字节）；地址状态独立双槽，每槽 1 MiB |
| `state_dir/management-requests/` 和可配置的审计目录 | 持久请求日志及可选审计；恢复时也要核对绑定、权限与锁，见[管理 API](management-api.md#幂等写入与审计) |

双槽更新不靠恢复旧槽修复。槽损坏、末尾多余字节、generation 关系不符或跨上下文绑定都拒绝；部分写入或目录同步不确定时，保留原文件并独占重开校验，不能通过删除或重算校验恢复。管理绑定不是独立的双槽文件，而是 `SEQJ` schema 3 成员日志前缀的一部分：成员日志不存在或版本不符时绑定额外无从表达。配置的治理公钥、epoch、realm 或 `state_file` 与既有前缀不一致会以 `MANAGEMENT_BINDING_CONFLICT` 拒绝，且不改写任何字节。缺成员序号、缺 floor 或缺服务状态对时，分别检查 `SEQUENCE_JOURNAL_REQUIRED`、`AUTHORIZATION_STORE_REQUIRED`、`SERVICE_STATE_REQUIRED`，不要补建。受管时先打开管理状态，再创建 Service / Guest / Exposure；SDK 已开服务时不能首次开启管理，持久提升途中失败则应销毁该 Node 并核对磁盘。

旧魔数的持久文件不支持原地迁移。遇到 `*_FORMAT_INCOMPATIBLE` 或 `BAD_*_MAGIC` 时保留原文件；不要改文件头、重算摘要、重建序号日志或清空账本。`BDGT` schema 1 到 schema 2 的迁移仅适用于带新魔数且完整校验通过的双槽文件，不是旧文件的迁移入口。

Policy 全局最多 1024 事件、每 key 128、每事件 16 个父项；达到不可用边界时状态不可清除。存储 generation 耗尽或 `*_CORRUPT`、`*_CONTEXT`、`*_POISONED` 时停止写入、保留字节。降低负载不能消除粘滞的不可用状态。诊断优先走本地 socket；离线仅核对副本大小、权限、哈希和对应上下文，不编辑原件。

### 治理日志容量与前向兼容

治理写入同时检查 4 MiB 的快照材料预算和 8 MiB 存储槽的镜像预算。每条操作至少保留提交指纹、操作序号、作者序号三行，共 120 字节。解码上限由材料预算推导，实际可写入数量还取决于操作大小、授权证明和各业务表的容量。

压缩保留全部历史索引和当前事实，包括撤销记录。它清除旧提交日志，并按保留的事实行重新计算材料用量。反复覆盖同一条规则时，压缩可以释放多计的空间。查看 `node.status` 的 `management.capacity` 确认两项用量。

升级前确认所有副本都能读取新状态。旧版本可能在 4096 条提交、28,339 条历史记录或旧表容量处拒绝启动。不要通过删除存储槽或修改文件头降级。

如果 `management.unavailable_reason` 已经是 `capacity`，节点会持久保留停写状态，重启、压缩和安装快照都无法解除。新的 epoch 使用独立 `state_file` 与存储前缀，是唯一重置路径，须由治理根发布，不能用删文件代替。具体步骤、能自动化的边界与回滚见[换 epoch](epoch-rotation.md)；离线工具为 `bee admin governance epoch-inspect`、`epoch-export`、`epoch-plan`、`epoch-backup`、`epoch-apply`。

## 备份与恢复

1. 停止成员与其写入任务，核实进程退出。系统调用可能阻塞；停止响应超时不是停止失败或成功的证明。对网关映射须独立核实远端租约。
2. 一次性复制整个 `state_dir`，及其外部的治理文件、配套 `.ipam`、审计、配置与明确获准备份的原身份和票据。记录相同停机点各文件 SHA-256；不要混合多个时刻的备份，加载成功也不证明它们来自同一快照。
3. 在隔离副本上按原权限、属主、无符号链接和原绝对治理路径校验，以 `initialize = false` 启动。校验会写状态或创建网络资源，不应在原目录或生产网上试。成功读状态只说明可加载；还需通过独立可信治理方核验时点、撤销和序号连续性，不能仅凭本地文件判断整套回滚。
4. 若不能证明原身份的完整、新鲜状态，保留原件并保持旧实例隔离。不能补建文件、退到旧槽、用续签绕过 floor。受管身份按[以新身份重新入网](member-rejoin.md)处理；会重新授予权限，不继承旧成员事实。

### 只用于未投入使用的首启失败

成员运行时使用 `state_dir/service/.first-start` 标记首启；初始化遇到不安全或不一致的标记时返回 `MEMBER_RESTORE_REQUIRED`。只在确认该身份从未投入使用、从未对外发布持久事实且进程均已停止时，才考虑使用空状态目录重新首启。已使用成员的状态缺失应按恢复事故处理，不通过重建空目录继续使用原身份。[两台 Linux 主机（host 模式）](two-member-quickstart.md#两台-linux-主机host-模式)说明启动和停止。
