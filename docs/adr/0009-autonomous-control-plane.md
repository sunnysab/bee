# ADR-0009：M5 可信发现、有界链路状态与自治路径控制

状态：冻结组件接口与记录ABI；集成、独立审查、物理机及完整M5 Gate尚未通过。基线：da6de2a6e3dea4bbfac17aff78fbf64b938ffafb。

## 目的与不变量

M4正式结项，不因后续尚缺物理机/生产PKI/长期压力而撤销PASS。M5实现身份与少量引导即可发现、认证、传播拓扑和自动安装既有Path，不引入BGP/DHT、固定中心控制服务器、M6或数据聚合。12B DATA、E2E密钥/Counter/nonce/Epoch、Label生命周期、HopAuth与既有Cookie门禁冻结。

历史审计：ADR-0001的控制/Path所有权、0003的STUN“观测不授权”、0004的READY视图、0006/0008的预算与安全接线继续有效。现有agent笔记只覆盖E4/重绑定/实验，不含自治成员授权或链路数据库；部分重叠只互链，不重写历史。

> 时间单位统一：所有API的`wall`为UNIX秒，`now`为本地单调毫秒；把剩余有效期转换到deadline时必须乘1000，不能混用。

## 授权：离线Authority Ticket，不是中心控制服务器

NetworkID与一组最多4个本地固定Authority Ed25519公钥来自受信配置；Authority可以离线签Ticket，不要求运行服务。Bootstrap是普通可替换Mesh成员，只提供入口/公开材料；其离线不撤销已建立Mesh。收到Gossip不能自行获得成员、DATA或Relay权限。

Ticket为固定189B，所有整数大端：

```text
MTK1[4] | NetworkID[32] | IssuerPublic[32] | SubjectPublic[32]
| Revision:u64 | NotBefore:u64 | Expires:u64 | Flags:u8 | Signature[64]
```

签名输入为 `"mesh-membership-v1\0" || 前125B`。Flags bit0=Relay、bit1=DATA、bit2=Revoked，其余拒绝；撤销时两个权限位必须0。Revision非0，`NotBefore <= wall < Expires`，有效区间最多3600秒；Issuer必须在本地Authority集合，Subject导出NodeID，不能拿Endpoint充身份。所有长短/尾字节/错网/未知位/签名/权限不一致均拒绝。

每网络最多128个有效成员、总共最多256个成员/撤销/过期高水位槽。相同revision只允许相同Ticket幂等且不续期限；更低revision拒绝，同revision不同内容拒绝；更高revision且Authority签名有效的新grant可明确重新授权，旧撤销不能覆盖新grant。重新授权必须退休旧认证上下文，不得复活旧Path。本地已撤权而Trust条目缺失时，同一revision票据不能重新添加权限；只有显式新的Authority revision可重新授权（强制本地deny策略如需永不被Authority覆盖，须独立配置/验收）。过期/撤销不抹掉高水位，不靠驱逐活槽重置授权。表满失败关闭。已观察到的到期/撤销是失效状态，墙钟回拨或同票重放不能恢复；只有新Authority revision才可重新授权。公共发送/新会话/建路入口也必须按本地单调租约检查，不能等待下一次poll才阻断过期发送。只有经Authority与签名持有者校验后才同步既有Trust角色；撤销立即调用既有Node撤权，并使对应拓扑/候选/Path失效。

## 身份、Endpoint Hint与候选

NodeID=现有Ed25519域分离哈希，与NAT地址/端口分离。Endpoint Hint仅为有界待探测地址，不是活邻接；不得直接写Hop key、Session、validated或Label。MVP自动拨号只用UDP；TLS/WSS可用性不从一个Hint推断，已有M4 TLS安全机制不放宽。

Hint固定22B：`Family:u8(4/6) | Transport:u8(1=UDP,2=TLS) | Port:u16 | Address[16] | Priority:u16`。IPv4地址前12B必须0；IPv6 mapped别名不用于绕过族/范围限制。端口非0，拒绝unspecified/multicast/broadcast/本机自身tuple，按现有NetScope限制loopback或owned私网/ULA，ControlledPublic继续关闭。每Node最多4个按(address, transport)去重Hint，priority不是新探测身份，不能靠更换priority重复获得信用。

候选最多128个peer×4，按signed Node Record sequence替换；重复不能续期/重置探测信用。全局最多8次自动尝试/秒、每peer至少2秒冷却、每Hint每版本最多3次，不因网络错误无限发包。所有成功都必须走现有Cookie→Neighbor Noise→双方READY/可达确认，随后才产生本地已验证Link声明。真实STUN/PROBE_ACK观测可以进入自己的Hint，不授予对方身份或可达性。候选更新不重置业务Session/Counter。

## 独立签名记录ABI

记录是可缓存、不可重编码修改的公共对象；可由别的已认证邻居转发，但签名Origin不变。固定前缀95B，尾部签名64B，总长最大800B：

```text
M5R1[4] | Kind:u8(1=Node,2=Link) | NetworkID[32] | OriginPublic[32]
| Sequence:u64 | Issued:u64 | Expires:u64 | PayloadLen:u16 | Payload | Signature[64]
```

签名输入 `"mesh-topology-v1\0" || 除Signature外全部字节`。Sequence非0，对每个逻辑record key比较，绝不以Gossip高水位错误拒绝乱序RPC。最长记录TTL30秒，未来倾斜最多5秒；签发到过期边界精确检查，接收时转换为剩余期限的单调deadline，重复不续期。未知kind、长度、flags/transport、错网、签名、越权、过期/重放/同序异文均拒绝。

Node Payload：`NoiseStatic[32] | BootID[16] | Features:u64 | RelayEnabled:u8 | Ticket[189] | HintCount:u8 | Hints[count]`。BootID非0，重启重新随机；Ticket.Subject必须等于Origin，RelayEnabled不能越过Ticket.Relay授权。Features是能力，不授予权限。

Link Payload：`NeighborID[32] | BootID[16] | PeerBootID[16] | NeighborNoiseHash[32] | Status:u8(1=Up,2=Down) | Transport:u8(1=Udp4,2=Udp6,3=TcpTls4,4=TcpTls6) | Cost:u32`。所有ID/hash非0，Cost 1..1000000，不能声明self-loop。

有效图只接受双方当前Node Record及Ticket有效、双向Link Up、transport一致、两端boot互相匹配、相同已完成Neighbor Noise transcript hash的边。单方声称“A可连B”不能入图。公开hash不是Hop key或业务Session key。对端成员串通仍可拒绝服务；任何Path最终还必须由链上每个Node再次验证本地真实邻接、ACL、当前Hop Epoch与READY，不能凭远端声明激活Label。

最多128个Node Record、每origin最多16个Link逻辑槽、全局2048个Link槽；原始记录总长受800B界，另有固定高水位/元数据预算。过期删除活内容但不驱逐仍需保留的防重放水位；容量满失败关闭，不为网络输入按NodeID/Sequence扩大数组。拓扑、目录、Gossip队列与规划临时图预留总量在集成时计入Node内存Gate，不能只证明单表有界。

## CONTROL承载、引导与防重放持久性

计划新增MCTL消息0x12 `AUTONOMY_RECORD`（单个公共对象，u16长度+object+原有扩展长度；仅允许M5R1记录或MTK1 Authority Ticket魔数），定向发送给已认证直接邻居，外层签名者必须等于实际ingress；内部Record再按原Origin验签/授权。外层不是成员授权器。独立MTK1对象用于Authority撤销/续期：不要求被撤销者自己签一条Node Record，任何已认证成员可传播，但只有Ticket的固定Authority签名与revision决定授权；同revision不续期。Node Record的自签与Relay字段仍不能代替Ticket。洪泛/反熵队列最多64个记录、去重、有界转发次数和每秒额度，禁止ACK风暴与无限扇出。

计划注册关键TLV0x8006，SIGNAL1可携带本机Ticket，先完成原无状态Cookie，再验证Authority Ticket和该Subject的原始外层签名，之后才提交Trust/Noise状态。已验证tuple上的新Authority revision会先退休旧认证上下文；该条已通过原tuple准入、Authority及Subject签名校验的SIGNAL1在同一事务中按初始Neighbor流程重建，不能因退休动作误判为未验证，也不能给其它消息或未验证来源加票据旁路。Ticket缺失时保留M4静态Trust路径；未知关键项失败关闭，不修改Noise prologue/Split。单独收到Node Record不授权；可携带的Ticket仍必须独立通过Authority检查，不能以Record的自签替代。

记录Sequence必须跨相同身份重启单调。集成前实现与NodeID/NetworkID绑定的本地序号journal，使用进程级文件锁和先持久化预留区间再签发，崩溃可烧号不可重用；CONTROL持久身份的发送序号也不能悄悄重置。没有可靠journal或身份恢复条件时只能报告受控重启组件，不声称物理进程重启验收。BootID只区分运行实例，不能用随机boot逃逸旧Sequence/撤销水位。

### 本地序号journal格式与租约接口

Linux宿主组件`apps/mesh-lab/src/journal.rs`使用固定164B文件：`MSQ1[4] | NetworkID[32] | NodeID[32] | Slot[48] | Slot[48]`。每slot为`Generation:u64 | NextReserved:u64 | SHA256[32]`，校验域`mesh-sequence-journal-v1\0`覆盖固定前缀和两个整数。双slot都必须有效且世代相邻；任一撕裂/校验错误都失败关闭，不悄悄选择旧slot回退。初始化两个有效哨兵(1,1)/(0,1)，每次写非当前slot并sync_all后才返回独占范围，文件不增长。

宿主须提供可信自有目录，file以0600创建、O_NOFOLLOW、检查owner/权限、非阻塞独占文件锁，首次创建还sync父目录；不存储/导出私钥。无可靠文件锁、I/O失败、零/过大预留、溢出、错网/错Node均拒绝；故障后该实例poison，不自动重置。恶意磁盘回滚和管理员篡改不在此本地文件完整性承诺内。

`ControlSender::with_sequence_range(start..end)`只消费宿主已持久化的独占租约，范围耗尽即SEQUENCE_EXHAUSTED，不自动换回内存序号；默认构造仍保留M4临时身份行为。CONTROL与record可预留互不重叠的范围，未用号码允许烧掉，不得重用。runtime接入、身份恢复与真实进程重启仍需后续Gate，单独journal单测不能代替M5-05。

## 规划与Path控制

Planner只接受已授权/已确认图：端点DATA授权、中间跳Relay授权，路径最多8个Node。先最小cost直连/多跳，再计算避开主路径内部Relay的备用路径；直连备用要排除主边而非空排除集。保留首跳可用IPv4/IPv6集合，不能为规划复制E2E Session/Counter。

Controller是唯一运行时集成者：根据拓扑设置本地控制next-hop，经真实E2E Noise后调用已有Installer.install，只有PATH_READY路径才进入PathManager。周期续租/失效/撤销走既有状态机。变化/重启只产生新PathID或严格对应generation的通知，旧记录、旧ABORT、旧候选不得复活旧Label。路径/流/失败冷却/在建事务/诊断队列都有硬上限。M5不实现单流带宽聚合。

## 文件所有权与阶段门禁

本任务为multi-seam，父独占共享CONTROL/Node/Session/Path状态机；子代理仅read/edit/write明确文件，reviewer仅read，禁止搜索/Shell/嵌套代理；父执行命令并提交。全部搜索只在当前仓库及下列明确worktree，不扫描主目录。

| Lane | Worktree | 唯一写文件/边界 | 下一验收 |
|---|---|---|---|
| A | /tmp/bee-m5-membership | core/membership.rs、core/discovery.rs | Ticket/撤销/有界候选纯组件 |
| B | /tmp/bee-m5-topology | core/topology.rs | 记录编码/签名/重放/双向链路图纯组件 |
| C | /tmp/bee-m5-routing | path/routing.rs | 模拟已确认图的直连、多跳、备用和ACL |
| D | /tmp/bee-m5-review | 只读ADR/组件/集成 | 独立安全审查与负例建议 |
| E | /tmp/bee-m5-physical | docs/m5-physical.md、scripts/m5-physical.py | 物理机inventory/安全预检方案，不自造外部机器 |
| Parent | 当前主树 | 共享接口注册、CONTROL/Node/序号journal、集成、Gate和证据 | M5-00→01/02→03→04→05→06 |

M5-01/02组件可并行，03先模拟图；04必须等语义与规划稳定后接线。真实故障恢复固定10轮，大型fuzz/ASan集中稳定集成和最终Gate，不重复M4历史验收。

三台真实物理机的受控私有SSH inventory、主机归属与网络修改权限尚未提供，物理预检与物理业务Gate单独BLOCKED，不能用namespace冒充。M5可以隔离开发，但M5全量Gate在所有必要事项（包括物理试验）通过前不能PASS，也不进入M6。公网两个许可始终false。

## 备选与后果

- 固定中心配置全网最简单，但违背自治/引导离线要求，拒绝；离线Authority只是授权信任根，不是在线控制器。
- 直接采信单方签名Link省一次确认，但签名不等于可达，拒绝；双向声明和最终每跳真实Installer Gate都必须保留。
- BGP/DHT更利于大规模互联，但本轮无必要，选择有界链路状态和本地规划。
- 随机BootID代替持久Sequence实现简单，却会允许重启/旧记录重放，拒绝；无持久序号条件必须如实BLOCKED。

代价是有限缓存与签名验证成本；容量到限、过期、短暂不一致均可失败关闭。静态授权上限、时钟合理同步、生产身份存储/PKI、物理网络与长期稳定性须分别验收，不借M4或纯组件PASS填满M5。

## 运行时接线补充（M5-01/02）

`autonomy.rs`在opt-in Enrollment内持有Topology、Directory与最多256项Authority对象缓存。MTK1撤销可直接生效，未被Subject签名证明的新grant只缓存/转发，不添加Trust；已有权限遇更高Authority决定先退休，等待Subject的有效Node Record或Neighbor SIGNAL1证明再授予。发给本机的续期票据由本机已持有的身份接收。缓存高水位同时约束SIGNAL和Node Record准入，过期内容不丢revision。撤销在关闭该Subject transport前作一次best-effort通知，但安全性不依赖其收到或合作。

0x12只允许真实已完成Neighbor Noise、当前实际接收tuple已验证的direct ingress，且origin==ingress、recipient==self；不影响其它E2E CONTROL的合法多跳转发。Gossip无ACK/response缓存，仍经过原有CONTROL验签/replay/全局与邻居限速。队列64项，单项最多64个目标，按逻辑record key合并；总输出burst32、每秒32。100ms步进轮转一个活记录与一个Authority对象做反熵，不复制整库；更新通告不在重复接收时重置期限。最大规模下的收敛吞吐仍须性能Gate，限额不是吞吐承诺。

每10秒重新签发本机Node及实际Link（TTL不超过30秒及本机授权剩余期）；本机Link只从当前hop_preferred、NeighborSession.hash、已验证实际UDP/TLS tuple与对端当前BootID产生。最多16个本地Link逻辑槽；Down同样签名，远端图只能使用双方当前确认。新的已签BootID先退休旧Peer认证/业务上下文，不将新Hint当可达证据。Directory排除已ready/在建Peer而不消耗拨号信用，自动拨号仍只用UDP；确定性NodeID发起规则避免双发Noise冲突，trusted Bootstrap初始配置另有一次有界探测预算。

额外保守预留4MiB：128 Node槽×2KiB、2048 Link槽×1KiB、512 hint×256B、64队列×(1KiB对象+64目标×64B)及临时图/scratch；原Members/Journal的256KiB另计。Node.resources增加实际成员/Authority缓存/Node与Link槽/目录/队列/observed_hops与dial_after/累计发送计数；这是协议状态预算，不是进程RSS保证。物理机与全M5资源/安全Gate仍未通过。

## 自动Path控制接线（M5-03/04）

应用通过connect_mesh/send_mesh指定需要通信的目标身份（不是全量成员/路由/Label），每Node最多32个业务目标，每目标最多2个在建/有效Path。控制器200ms步进，可信双向图给出有界控制next-hop（中间节点必须Relay，最多7边），不让Relay-only节点伪装DATA端点；业务规划仍使用原Planner的DATA/Relay策略。真实E2E Noise互认后才调用Installer.install，PathManager仅接受从Node.path_transport读取的当前ACTIVE/Hop Epoch/实际tuple READY视图。Installer原tick负责续租，不新造租约协议。

选择策略的图cost通过Manager独立prioritize参数表达，不伪装成测得RTT；没有实测质量时rtt/loss为0占位，不对外声称0延迟/0丢包。原质量滞回和200ms流迁移冷却保留，默认priority=0不影响M4。保留仍有效的已装路径，不为每次远端cost抖动重新建路；新增备用与当前路径内部Relay必须不重叠。无隐式重试已加密/部分发送的业务帧，失败可在下一次应用发送选择另一路。

M5的本地邻接故障只使本地相邻段所用Path失效，不把“失去到B的直连”误作“撤销B身份”而杀死经R到B的备用。成员撤权仍使所有包含该身份的Path失效。默认M4 mark_down的旧行为不变。Hop Epoch更换必须退休绑定旧Hop Epoch的受管Path，不能让其阻挡新建。E2E换钥调度只读取原REKEY_SECS/PACKETS边界，reserve仍是唯一Counter裁决者，旧路径/Session不复制、Counter不归零。新增Controller/Manager/flow/临时规划预留1MiB，实际计数可查询。


NAT下不同身份可以有相同私有IP:Port。接收已签Node Record时，不能因其中一个Hint等于本机tuple就丢弃该身份/Boot事实；原始签名对象保持不变，仅在写入本地Directory时过滤self alias与超出NetScope的Hint，不产生拨号信用或活邻接。这不放宽签名/Authority/版本/Graph双向Link门禁。


拓扑异步收敛时，发起方可先看到已确认路径，而接收方尚无返回控制路由。M5在消耗收到的E2E Noise状态之前先检查可认证响应的当前next-hop/tuple；无返回路由失败不留下半开事务。逐跳ACK只证明该跳收到，不证明E2E Noise已答复，因此Controller对发起后2秒仍未收到Noise2且尚未split的初始请求，丢弃该本地临时握手/pending S1并用新随机HandshakeID/新Noise transcript重新尝试；已split或在等双向READY的状态不重置，仍走原超时。既有M4默认和签名/nonce规则不变，每目标2秒冷却、半开/会话硬配额继续生效。


NAT下初始Neighbor冲突：在M5中，入向带票SIGNAL1已通过Cookie或既有已验证tuple、Authority/Subject签名及replay后，可替换同Peer尚未split的出向初始握手；出向尚未收到匹配Cookie且没有已有活tuple时优先入向，有双方可达证明时按较小NodeID发起方确定性消解。绝不移除responder或expected_epoch已生成的状态，默认M4 busy规则不变。共享discard helper只删除选中的初始握手与对应S1 pending，不涉及业务Session/Counter。

Relay-only节点不为每条远端DATA端点Hint主动扩张反向邻接：端点通过Bootstrap主动接入后，中继使用已验证的NAT tuple转发。其它同样不兼任DATA的Relay和显式operator Bootstrap seed仍可自动拨号；后者与临时bootstrap候选版本分开有界保留并报bootstrap_seeds。此为本地发现策略，不改变成员权限或接收入向连接。否则中继重启后对私有Hint的失败出向事务可能阻塞实际端点的合法再入网。
