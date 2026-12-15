# 成员连通性：发现、直连与中继

成员可通过固定的同网入口或 DHT 找到候选地址，再根据已有成员资格、签名拓扑、真实邻接及策略选择路径。STUN、反射和端口映射只观察本机；DHT 返回远端地址提示；打洞验证一个候选 tuple。**没有一种观察可直接安装路径或授予资格。** 末端仍走 Cookie、Neighbor Noise、READY 与认证路径安装。对称 NAT、目标相关映射及运营商过滤可能只能用中继。[协议行为](protocol.md#邻接候选与重绑定)说明 Punch 跨本地 socket 探测的额度和状态边界。

## 先配置 bootstrap

`bootstraps` 的每项包含同网成员票据 `ticket_file` 和可达的 Mesh 地址 `endpoints`。Linux 成员首次尝试双栈引导地址时，会优先选择符合本地 `family_preference` 或接口偏好的候选。另一地址族仍可用于后续尝试。动态地址不适合作为固定入口。已有同网受信票据、共享发现密钥和可达的 DHT 路由器时，可设 `bootstraps = []`，通过 [DHT 查询与公告](#dht-查询与公告)发现地址。跨网网关的票据不能用作同网成员票据。双方无法直连时，部署一个双方都能连接且票据允许 `relay` 的成员；管理面开启时还须治理允许该角色。管理 SSH、Tailscale 或外层 ping 通，不等于 Mesh 端口或业务通。

邻居认证完成后，有空闲发送配额时，成员会提前向新邻居发送当前有效的本机签名公告。首次引导时，入网方收到引导节点公告后再安排这次补发。队列拥堵时，打洞成功或已有链路的对端重启后，首份链路公告优先发给对应的邻居，与普通链路公告轮流发送。两者沿用原有发送限额。邻居认证、双方确认链路、端到端会话和可用业务路径是不同状态。

## Linux 主机模式的首包等待

本机 TUN 发往同网成员或已选定跨网网关的普通流量，以及跨网网关向本网目标成员转交的报文，在成员会话或路径尚未就绪时最多等待 5 秒。所有目标合计最多暂存 32 个包、32 KiB，超限丢弃新包。出队前还要确认当前路径有可用出口。发送前重新核对成员权限、源和目标地址、路由及会话。已绑定的会话更换、路由版本变化或宿主路由失效都会丢弃相关待发包。进入发送流程后不会自动重发。来自跨网会话的报文保留原始来源和会话代次，出队时重新执行网关授权和防火墙检查，发送成功后才登记连接。聚合调度、普通子网转发和网关间握手不使用这个队列。

Linux 上用 `bee member show` 查看 `path_wait`（等待建路）和 `aggregate_queue`（聚合调度）。`pending` 是当前包数，`sent` 是入队后成功发送的包数。`avg_ms` 和 `max_ms` 只计算成功发送的包，从首次入队计时，重复等待不会重置时间。`full` 表示入队容量不足，`invalidated` 表示发送前条件失效或队列被清空，`send_failed` 表示出队后复核或发送失败。`path_wait` 另列等待到期的 `expired`。查看 `bee member stats --json` 的 `bridge` 对象可获取各队列累计等待时间 `total_wait_ms` 和建路超时次数 `path_wait_expired`。

接收端尚无可用业务地址且本机地址正在做冲突检查时，会暂缓响应以自己为终点的路径请求。主机模式下，本机地址和转发表首次就绪时，会提前安排仍处于退避期的初始建路请求重试。某个对端的首包进入等待队列时，也会提前安排发往该对端的初始建路重试。重试次数和安装期限不变。冷启动时首次响应可能晚于应用的超时。用 `bee member stats --json` 查看 `bridge` 下的排队包数、字节数和历史峰值，这些计数也包含聚合调度队列。

## 连通性配置

`bind` 非空时可声明 1–4 个接口或字面 `IP:PORT`；接口可写成 `IFACE` 或 `IFACE:PORT`，前者使用 `listen_port`。接口在启动时展开为合格地址，实际 Mesh UDP socket 按展开结果编号，索引从 0 开始。省略 `bind` 或设置 `bind = []` 时，沿用设备分类器自动选择：排除回环、未 up、点对点、隧道（TUN/TAP/WireGuard 等）、容器侧设备（veth/ifb/dummy），以及没有上行口的网桥。网桥的上行口指挂在它上面的物理设备；没有从端口的网桥只看默认路由，持有默认路由时保留（部分 VPS 的 `vmbr0` 是整机唯一出口），空着的容器网桥因此被排除。有线、无线、VLAN/bond 与有上行口的网桥合格。显式声明可以越过设备类型判断，例如可指定 `tailscale0`，但未 up、回环与 Bee 自己的 TUN 仍被拒绝，后者报 `BIND_USES_OWN_TUN`。省略 `connectivity` 或留空时不启动可选后端；bootstrap 反射仍可用。

以下示例使用接口名和 IPv4 STUN 服务器。请替换接口名与服务器地址；`192.0.2.1` 是文档示例地址，不能作为实际服务器使用：

```toml
bind = ["eno1"]
listen_port = 47817

[[connectivity.stun]]
interface = "eno1"
server = "192.0.2.1:3478"
```

### Linux 出口变化

Linux 服务每秒复查已绑定的非回环 UDP 源地址和接口 MTU。链路、地址或路由变化通知会触发提前复查，突发通知按 50 毫秒间隔合并。日志出现 `route_watch_unavailable` 时，通知不可用，定期检查仍会继续。

接口停用、地址消失或尚未完成重复地址检测时，普通成员选路会跳过该出口。成员会从新公告中移除该源地址及其外部地址提示，丢弃该出口的 STUN 观测。另一地址族必须已经通过邻居验证且符合路径策略。对端可能仍在使用旧地址，切换期间可能丢包。

普通用户态 UDP 成员按接口名监听或自动选择接口时，如果原地址失效，且同一接口上只有一个尚未监听的合格同族地址，服务会用新地址替换原监听，保留端口和 socket 编号。自动选择的接口仍须符合设备分类条件。新监听创建失败时保留原套接字，后续复查时重试。多个候选同时存在时不会猜测，恢复原地址或只留下一个合格候选即可继续。

字面 IP 始终固定，即使它同时匹配接口声明。需要新增监听、更换接口或切换到启动时未绑定的地址族时，请更新配置并重启服务。使用 Native 许可、TCP 载体、显式数据面后端或该监听关联的端口映射时，也需要按新地址核对配置并重启。

DHT 查询与公告跟随所选 Mesh 监听的 IPv4 地址。地址改变时，服务撤销旧查询结果与公告许可，关闭原 DHT 监听，按现有配置重新绑定并查询。指定的 DHT 监听端口保持不变。未指定 `source_socket` 且无法确定唯一 IPv4 来源时，暂停发现。重新公告仍需有效的外部地址证明，已在外部网络发布的旧记录可能暂时保留。

原地址恢复时，成员可以立即探测和使用该出口。自动选路时，若有其他同样得到双方链路公告确认的可用出口，前 2 秒优先沿用稳定出口。仅有一个可用出口或策略限定地址族时，无需等待这段时间。

默认路由改变、绑定地址可用性变化，或墙钟相对进程单调时钟明显前跳（例如休眠恢复）时，服务会重新确认路径 MTU、提前检查邻居、重新查询配置的 STUN 服务器与跨网网关域名。这些探测和查询合并执行，刷新间隔至少 5 秒。新观测仍需原有验证，不能据此直接授予访问权。

### STUN 与 bootstrap 反射

每个 `stun` 条目指定字面 socket 地址 `server`，可选 `interface` 或兼容用的 `socket` 索引，二者互斥。两者都省略时，Bee 使用设备分类器识别已绑定地址所属的有线或无线接口，选择与服务器同地址族的全部 socket；虚拟接口、无法唯一确定所属接口的地址和通配地址不参与自动选择。使用 `interface` 时，Bee 从当前已绑定的 Mesh UDP socket 中选择属于该接口且与 `server` 同地址族的全部 socket，不再按设备类型筛选，因此也可显式选择虚拟接口；地址族由 `server` 决定，无须另配 `family` 或 `address`。单个 socket 的事务失败不妨碍其他 socket 的事务。若 `bind` 使用字面 IP 地址，也可用 `socket = N` 指定对应的实际 socket 索引。设备分类取决于系统提供的信息，虚拟机中的网卡可能被识别为有线设备；绑定地址也不保证实际路由经过该接口。

所有条目展开后最多允许八个不同的 `(socket, server)` 组合。各条目的展开结果不得重叠；重复组合会被拒绝，不会静默去重。没有公共服务器默认列表。约每 20 秒新建事务，重传复用原请求 ID 与实际 Mesh socket/generation；从 500 ms 起指数退避，5 秒内最多四次。回复还要匹配服务器地址，停止、取消或换 socket 即作废。反射与 STUN 只说明特定观察目标看到的外部 tuple；多个不同目标上的分歧说明映射样本依赖目标，不应据此给 NAT 定型。STUN 配置不会自动修复 DHT、bootstrap 或入站可达性。

### 网关映射

以下示例与前面的 STUN 示例相互独立；请按实际绑定顺序、接口和网关修改 IP 地址及 `source_socket` 索引：

```toml
bind = ["192.0.2.10:47817", "198.51.100.10:47817"]

[connectivity.mapping]
gateway = "198.51.100.1"
interface = "eth1"
source_socket = 1
```

默认构建含 `connectivity-mapping`，功能仍需显式配置。`gateway = "auto"` 取唯一的默认路由，也可指定所选接口上可证明直连的 IPv4 网关；`interface` 省略时按 socket 本地地址唯一定位。可改用固定绑定 `local_addr`、`gateway_addr`、`interface`。`source_socket` 指 `bind` 中 IPv4 索引；省略时只能有一个合格的 IPv4 socket，多于一个必须显式选择。只可映射该 socket 实际端口，不接受任意目标端口。`PORT_MAPPING_BAD_BINDING` 时先核查本地地址、设备与路由，而非扩大许可。

PCP、NAT-PMP 和 UPnP 都走受控客户端，不回退到普通 I/O。PCP SDK 请求租期 3600 秒、NAT-PMP 7200 秒；受控 Native UPnP 请求 60 秒、10 秒尝试续期，实际授予值可能未知，20 秒无成功更新即撤下映射事实。非 Native 路径与网关的实际授予值不能从这些默认值推断。`Verified` 不是公网可达证明；`public_reachability_proven` 恒为 `false`。退出尝试撤销本实例拥有且仍能核验归属的映射；独立检查网关状态，不把进程退出当成远端删除成功。设计见 [Native UPnP 事务](adr/native-upnp-transactions.md)。

映射可见性受租期与绑定代次共同限制；同一条未更新观察不会续命。设备、路由或绑定失效时撤下原事实，后台公告在实际派发前重查绑定。`Verified` 只表示经该本地 socket 收到已认证入站，LAN 直拨也可满足；UPnP 所报告的归属不自动提高该等级。

### DHT 查询与公告

两端都能访问公共 Mainline DHT 时，无需自建路由器。完整操作、隐私说明及冷启动验证见[用公共 DHT 发现动态公网地址](public-dht.md)。

以下示例与前面的 STUN 示例相互独立；请按实际绑定顺序修改 IP 地址和 `source_socket` 索引，并填写实际文件路径及 DHT bootstrap 地址：

```toml
bind = ["192.0.2.10:47817", "198.51.100.10:47817"]

[connectivity.dht]
secret_file = "/absolute/device/discovery.secret"
seeds_file = "/absolute/device/discovery.seeds"
bootstrap = ["198.51.100.7:6881"]
source_socket = 0
announce = false
```

默认构建含 `connectivity-dht`；无 feature 时显式配置会被拒绝。要使用 DHT，须在服务实际读取的 `member.toml` 配置 `[connectivity.dht]`：省略整个表时不会启动 DHT，也不要求发现材料。配置该表时，`secret_file` 为必填的绝对路径，指向已存在、同网络共享的受保护 SECR 文件；启用查询或公告时，无法加载该文件会导致启动失败。`seeds_file` 是可选的绝对路径，启用查询或公告且指定该路径时必须能加载有效的种子文件，不会回退到动态种子。材料来源见[部署](deployment.md#准备并接入两台设备)。`bootstrap` 显式列最多 8 个 IPv4 DHT 路由器；它们不是 Mesh bootstrap。`source_socket` 指本机 Mesh IPv4 socket 索引。私网路由器和公网路由器都可作为配置目标；公网目标必须确实是公网 IPv4。受管时，查询要求健康已提交的非 `Off` 策略，公告要求 `Announce`，局部配置不能放开这些权限。

`mode = "off" | "lookup" | "announce"` 显式选择关闭、查询或查询加公告；设置后优先于 `announce`。固定 `seeds_file` 后可用 `seed_ids` 收窄到其中 1–4 个非零、严格升序的 NodeID；无种子文件时从当前受信成员选择，不从公共 DHT 引入信任。

| 配置 | DirectPolicy | 带主机策略的 HostPermit |
| --- | --- | --- |
| `bootstrap` | 字面 IPv4 或 `HOST:PORT`（后台只取 IPv4；合计最多 8 项），对等模式可为空 | 非空且仅字面 IPv4 |
| `read_only` | 缺省 `false`；`true` 不应答其他节点，仍可按授权查询和公告，要求非空 bootstrap | 固定生效为 `true`，显式 `false` 拒绝 |
| `listen_port`、`public_ip`、`public_endpoint` | 可选非零 DHT 端口、IPv4 自报地址或待核验的公网 Mesh tuple | 拒绝 |

对等模式空 `bootstrap` 不自动使用公共路由器；从公共节点以动态端口加入时可先保持 Adaptive，证实可达再应答。应答模式不授予 Bee 自身的公告权。`announce` 缺省关闭。公告还要求当前成员、有效来源代次和本机可信的 Mesh tuple：映射是一个来源；DirectPolicy 也接受配置的 `public_endpoint` 经同 socket/generation 的 STUN 或 bootstrap 反射确认外部 IP，或该 tuple 就是本地字面公网绑定。未配置 endpoint 时，非映射路径需至少两个不同目标 IP 的 STUN 样本一致、外部端口等于本地端口，且无冲突反射。KRPC 投票不能单独授权公告。策略撤销、成员失效、socket 替换和观测过期停止后续发布；已经发出的请求不可撤回。

#### 用两个固定入口发现动态地址

以下用文档保留地址示意 DirectPolicy 配置。DHT 不会向这些示例网段发包。私网联调时换成实际可达的私有 IPv4 地址，保持 DHT 和 Mesh 使用不同的 UDP 端口。两台固定主机在各自的 DHT 配置中互填对方的地址，例如第一台：

```toml
[connectivity.dht]
secret_file = "/absolute/device/discovery.secret"
bootstrap = ["192.0.2.31:47821"]
listen_port = 47821
source_socket = 0
mode = "lookup"
```

固定主机即使属于另一 Bee 网络，也能作为 DHT 路由器应答查询。它们使用自己网络的发现密钥和治理权限，保留自己网络的 Mesh 配置。仅提供路由服务时无需发布自己的 Mesh 地址，也无需取得动态节点所在网络的密钥。

动态成员使用下面的配置。先通过可信渠道为同网两端配置同一份发现密钥和各自的对端票据。`bee member discovery` 首次生成密钥，另一端使用 `--secret FILE` 导入，`discovery.seeds` 由各自设备生成。配置有效的端口映射或上文要求的两处 STUN 观测，并确认治理策略允许 `announce`。

```toml
bootstraps = []

[connectivity.dht]
secret_file = "/absolute/device/discovery.secret"
seeds_file = "/absolute/device/discovery.seeds"
bootstrap = ["192.0.2.30:47821", "192.0.2.31:47821"]
source_socket = 0
mode = "announce"
```

外部 IP 或端口变化并重新获准后，节点提前查询并重新公告；距离上次公告尝试不足 5 秒时合并变更。相同地址续期沿用 60 秒周期。对端仍按自己的周期查询，DHT 可能同时返回新旧地址，握手超时和网络过滤都会影响恢复时间。严格 NAT 下，应让受限一侧主动连接可接收入站的一侧。DHT 不转发业务包，也不能保证打洞成功。

停用固定的 Mesh 对端地址前，先确认两端都能访问独立的 DHT UDP 端口，公告方的 `dht_announce_success_total` 增长且查询方取得候选。移除动态地址后重新启动双方，核实 `bee member show` 中的认证路径并验证双向业务。跨网握手单独使用[动态 peering](peering.md)，不使用同网 DHT 的查询结果。

### TCP 同时打开

`tcp.dial[]` 可选 `simultaneous_open_at`，两端配置同一个非零 Unix 秒，以及各自专用的 `source` 和对端的 `source` 作为 `endpoint`。在该时刻起的五秒窗口各尝试一次同时打开；它不是周期重试计划。双方时钟需对齐，成功建立 TCP 后仍须完成认证；较小 NodeID 一侧发起 SIGNAL1。可为同一对端另配置普通拨号项，其 `source` 必须不同；同时打开不会保证 NAT 可穿透。

### 外层 UDP MTU 降级

Host 模式按本机允许绑定的 UDP 出口计算 TUN MTU。每个出口从链路 MTU 扣除外层 IPv4/UDP 的 28 字节或 IPv6/UDP 的 48 字节，所得帧预算最多为 1472 字节，再扣除普通 DATA 的 44 字节封装，取各可用出口中的最小值。链路 MTU 为 1500 时，仅绑定 IPv4 得到 1428，同时绑定 IPv4 和 IPv6 得到 1408。无法确定出口时使用 1280，内层启用 IPv6 时至少为 1280。

TUN MTU 反映本地出口，端到端路径可能有更小的帧预算。Linux 上，已验证邻接的 UDP 发送遇到可归因的本地 `EMSGSIZE`，或收到与近期已发送数据帧匹配的 Packet Too Big 报告时，会降低该出站 tuple 的帧预算；不能归因的错误不会降低预算。首次失败的发送仍返回错误，不计作成功；后续发送在已签路径预算和该本地上限之间取较小值，并在双方已协商分片时重新分片。预算低于协议最小值或未协商所需分片时发送失败，不依赖外层 IP 分片。

如果中间链路静默丢弃大帧，发送端在已确认帧长的首次复核超时后暂时退回 1200 字节。通常在确认后 30 秒发起复核，等待应答 16 秒。这段时间内大包仍可能丢失。重试收到匹配的认证应答后可恢复原预算。尝试探测更大帧时超时，不影响已确认的较小帧。

自动建路的初始签名帧预算为 1200 字节。双栈 UDP 出口遵守路径策略。自动选族时，如果只有一个地址族得到双方链路公告确认，优先使用该族。两族都确认或都未确认时，先考虑[出口恢复状态](#linux-出口变化)，再按地址族偏好和重绑定选择，同等条件下选用已确认帧预算较大的地址族。短时断网后，成员会补发仍有效的链路撤回公告。原有路径仍受邻居认证和租期限制。直连路径按实际选中的出口核算预算，中继路径仍受下一跳各可用出口的最小预算限制。发生分片后，如果本地出口和连续两轮有效的下游容量报告都支持更大帧，控制器可申请更大的签名预算，等替代路径 READY 后切换。例如，已确认 1452 字节的 IPv6 出口可以用一帧发送 1408 字节内层包。切换到尚未确认的 IPv4 出口时，该出口仍按 1200 字节分片。用 `bee member show` 对照实际路径的 `kind`、`remote` 和对应出口的 `pmtu`。

MTU 降级观察只作用于对应邻接、socket 代次和 Hop Epoch；邻接失效、socket 更换或 Epoch 改变后失效。自动路径控制器发现本地首跳上限低于已签预算时，会尝试建立较小预算的新路径，等新路径 READY 后才替换旧路径；中继不会修改已有路径的签名预算或二次分片。此机制只降级可验证的出站上限，不保证发现所有链路瓶颈或恢复后自动探测更大 MTU。

## 核实中继回退和直连恢复

默认的 `failover` 模式需要一条策略允许、经具备中继权限的成员建立的备用路径。直连 UDP 出口的邻居探测重试两次后仍未收到应答，且备用路径的下一跳没有同样的延迟时，调度器降低直连优先级。此时仍可在路径列表中看到直连。探测超时和端点撤销沿用原有期限。故障刚发生时可能还没发出下一次探测，期间仍会丢包。

如果成员开始通过直连发送业务数据时还没有建中继路径，后来就绪的备用中继会触发本机首轮常规邻居探测。已经发过首轮探测，或者首次发送业务数据时已经在建中继路径，则沿用原定探测时间。

发出探测后，成员在 5 秒到期后的首次轮询中启动下一轮，不必等待下一次整秒维护。没有可探测端点时，仍按整秒维护的节奏安排下一轮。应用恢复时间还取决于故障发生时离下一轮探测有多久、备用路径何时就绪，以及两个方向何时分别切换。

已就绪路径的首跳完成换钥后，旧路径随即失效。如果端到端会话仍有效，原路径仍满足拓扑、授权和地址族约束，控制器可在同一轮提前尝试重建一次。新路径必须完成握手才能承载业务。在 `failover` 模式下，中继首跳换钥和新中继路径收到有效 `READY` 时，控制器都会提前重新选路。其他建路失败仍按原有间隔重试。

已从直连退到中继时，若中继仍可用，成员会等直连路径和出口稳定至少 2 秒，再根据此后发出的常规邻居探测的有效应答恢复直连优先级。两端独立确认，可能先后切回。首次建立直连或中继已失效时无需等待这次确认。实际选路仍受路径策略和授权约束。

在通信两端分别运行 `bee member stats --json`，发起一次有应答的业务请求，再读一次。按 `paths[].peer` 找到对端，按 `path` 对齐同一条路径，比较 `transports` 各项的 `tx_frames` 增量。计数增长的路径上，`next_hop` 等于对端时为直连，等于中继成员时为中继转发。单次查看 `observed` 只能看到这条路径是否已有流量，无法判断当前请求走了哪条路。还需确认应用确实收到应答。

## 诊断顺序

用受信的 `bee` 组成员账号或 root 和正确控制路径检查 `bee member connectivity`、`bee member show --socket PATH`；取原始成员快照可用 `bee tools control PATH '{"op":"status"}'`。受管后端可能先等地址、路由与已确认策略；进程 ready 不证明后端成功。

1. 查 `connectivity.dht` 的 `last_error` / `last_announce_error`、`hints_count` 与 `read_only`；`false` 只表示允许参与应答。查 `mapping`、`mapping_samples` 和 `stun` 的 socket/generation、来源、外部地址和期限；少于两个不同目标 IP 是证据不足。
2. 查 `diagnostics.bootstrap_observations` 与 `connectivity.punch`。`probing` / `authenticating` 尚未建路；`direct` 只表示本地仍有优选认证下一跳，不证明业务实际直连。`punch_announcement_rejections` 与 `direct_probe_events` 可按消息 ID 对照双方日志；`verified` 仅指信封校验通过。
3. 按业务对端 NodeID 查 `scheduler.paths[].peer`。`next_hop == peer` 是该条路径直连，其他值表示首跳走中继；同一对端可以同时有多条路径。`diagnostics.reachable[].active_paths` 可补足被截断的前 64 条视图，不能从列表为空得出不可达。`kind` 是这条路径的承载；`topology.links` 只是互认的邻接。`tcp_enqueued_*` 只表示入队。
4. 用端到端业务往返配合两端路径、流绑定与收发计数确认实际选择。不要把本机 ACK、发送计数、映射成功或 DHT 提示当成交付。测试拓扑及独立验证入口见[集成工具](../scripts/harness/README.md)。

`bee member connectivity --json` 的 `punch[].candidates` 列出该轮已发过探测的组合：`socket` 和 `generation` 标识本地 socket，`address` 是实际探测的远端地址。`bee member show` 的 `with_proved_tuple` 统计其中至少一个组合收到有效签名应答的轮数。通过 Tailscale 的应答也计入。`route: direct` 表示 Bee 的下一跳就是目标成员，即使底层走 Tailscale 也会这样显示。要确认公网路径是否在用，查看对应 peer 的 `live endpoints`，再核对 `path` 的本地和远端地址。

停机或启动失败时本机先撤销公告资格与映射观察，再分别等待清理；失败应报告，不承诺后台任务有整体硬期限。协议机制的取舍见 [公共 DHT](adr/public-dht-discovery.md)。
