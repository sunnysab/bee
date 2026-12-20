# Bee 协议行为

Bee 将**端到端业务保密、相邻跳认证、成员与资源授权**分开。地址、拓扑、加密会话和路径各有独立的证据与期限。本文说明何时可以推进状态；[协议编码](protocol-encoding.md)给出线格式、认证域、预算和持久格式。

## 身份与信任

NetworkID、Ed25519 成员公钥和签名的 X25519 Noise 静态密钥证书绑定；地址不参与身份派生。离线 Authority 签发成员票据；当前 revision、有效期、撤销、`data` 和 `relay` 控制资格。PoP 与持久接收 floor 都要成立：缓存签名票据或自签记录不等于证明持钥。写入新 revision、到期或撤销水位必须先持久化，才能发布信任变化；重启、随机 BootID 和回拨时钟都不能重获旧允许。[持久授权水位](adr/0012-durable-authorization-floors.md)说明取舍。

未验证 UDP 来源只能走受限 SIGNAL1/Cookie 准入；Cookie 用真实源地址、端口与事务验证回程性，不授予成员权限。经过成员签名、Noise XX 和双方 READY 后，NeighborAuth 只发布 Hop keys，不建立业务 Session；EndToEnd 模式单独认证并要求两端 `data`。生产承载不关闭逐跳认证；显式 TrustedLab 只在编入测试入口的 loopback 使用。

## 邻接、候选与重绑定

固定 bootstrap 与签名候选分开，候选续期、重排或空公告不延长原额度，也不删除钉住的配置地址。STUN/反射复用实际 Mesh socket，只提供本机观察；映射与 DHT 提示不具有成员授权。DHT 地址只与已受信种子配对。自治拓扑仅接受双方当前票据、已验签 Node Record、互相吻合的 BootID、承载与 Neighbor 握手摘要形成的双向 Link；一方公告不能替另一方认证，更不能免除路径逐跳检查。路由通告只在当前授权和分配范围内使用，并绑定发送人、世代和期限，不覆盖节点或地址的实际归属。

UDP Punch 用已授权控制路径交换两端签名公告的候选，直接探测绑定当前事务、代次、候选及实际 socket。编号 0、1、4 的 Punch 消息经认证控制路径；编号 2、3 的消息先用已有事务和 tuple 做廉价筛选，再验签和去重。直发包不创建事务；只有匹配的 probe_ack 证明候选，随后仍走 Neighbor 认证。候选更新不补发额度，失效后拒迟到回复。格式见[CONTROL 对象](protocol-encoding.md#扩展-control-对象)。

轮次最长 24 秒；Directory 限 128 对端、每个四候选、每 tuple 每轮三次、每对端每轮十二次（`PEER_ATTEMPTS=12`）、同对端冷却两秒、全局八次/秒。已签名候选先经一个本地绑定探测，再优先轮转到同族的其他本地 socket；换绑探测需要重新获得一次 Directory 额度，但同一候选不会因此变成新候选，以上每对端额度与限速上限不变。退避为 2、4、8、16、30 秒。迟到的旧事务留短期墓碑；退避中的合法新请求只登记为待定，仍须等待本地公平尝试额度。候选对按本地 socket/代次和远端地址区别，变动只撤回不再有效的候选对；本地 socket 或全局授权失效则撤销整代事务。

已认证 UDP 的换址不是「新地址有正确 MAC 即切换」。先只读检查 Label、MAC、Replay 资格和策略，使用有界候选窗口及真实 socket 上的签名挑战；收到匹配的新 tuple 答复且代次、邻接与权限仍成立，唯一 Packet Owner 才原子发布。失败不提交 replay、不切路径。健康探测主动判断既有 tuple，有效性失去只退休对应承载；新的邻接认证、同身份新 BootID 与 E2E 退休不是同一事件，先确认新认证输入不重放，再退休旧业务上下文。[路径所有权](adr/0001-transport-path-ownership.md)与[自治控制面](adr/0009-autonomous-control-plane.md)解释原因。

启用自治健康调度时，已验证邻接每五秒用 nil-Path PROBE 检查，挑战期限五秒；未启用则为二十秒间隔、十秒挑战。重试原签名字节，不因单次 ACK 丢失立即退役，也不延长候选或票据。UDP `send` 返回不代表对端在线。

## 路径与业务转发

路径由源签名发起 REQUEST，中间跳检查成员、Relay ACL 与实际邻接并提供 OFFER，COMMIT 原样逐跳推进，各跳本地激活后再转发，终点返回绑定具体请求的 READY。普通 ACK 只确认控制传输，不能作为安装或续租证明。源端租约从发出 COMMIT/REFRESH 的单调时间计算，迟到 READY 不延期。撤销、邻接或租约失效停止 DATA；退役的 Label 在隔离期保留，不被重复控制包复活。共享候选和路径容量按来源预留并公平争用；清理需同时保留必要的单调期限及签名墙钟防重放水位，不为新项驱逐活记录。

收包先按真实承载和 source tuple 检查 Label、路径、租约及当前授权，再校验 HopTag 与该 Label 的 Replay。只有成功才提交窗口、更新计数；中继只改 TTL/Label 并重算出站 HopTag，不解密端到端数据。端点另校验 E2E AEAD、Session Replay 及内层包；密钥更新使用新 Epoch 和新路径，旧路径仅可受限排空，Counter 不回退。初始 E2E 同时发起时只消解未完成 Split 的碰撞，已经建立的 Session 不能被交叉初始握手随意覆盖。

同一 E2E Epoch 的多个 Path 共用一个 Counter 空间；自动验证第二个地址族不自动聚合或复制包。`failover`、`flow_balance` 和显式 TCP 五元组 `aggregate` 只选择已认证路径。纯 TCP 复用现有 Noise 与 Mesh 帧，不另叠 TLS/WSS；应用 TLS/SSH 自行终止。传输头部、签名控制消息及流量元数据并非全部隐蔽。见[多路径决策](adr/multipath.md)。

TUN MTU 保持 1280。超出已签预算时重新分片发送，不能让中继二次拆片、降低已签预算或依赖外层 IP 分片。只有双方按 Epoch 协商后可发 Type2；每片独立认证再进入有界重组，冲突片销毁该组，不完整组不交付，Overlay 不重传缺片。预算与各项上限见[编码](protocol-encoding.md)，设计取舍见[分片](adr/0006-overlay-fragmentation.md)。

## 服务和 Guest

定义由 ServiceID 对应所有者签发，只允许显式委派节点发布自己的端口实例；更新定义使旧引用不可选。注册或候选存在不说明健康、可达或授权。服务策略按资源、主体、动作和方向形成因果 DAG：完整且唯一有效的 ALLOW 才授予访问；缺父、冲突、过期或适用 DENY/REVOKE 拒绝，不回落到旧的允许祖先。Guest 和外部主体没有默认允许；成员 TCP 还需正常成员访问与服务检查。节点 L3 的 UDP/ICMP 不借用 TCP 服务端口授权。

Guest 证明与成员身份分离：私有双 Noise、专用 READY 和 deliver-only Label，不进入普通成员 Trust、Gossip、路径或管理。每项 capability 独立绑定资源、成员、端口、方向、当前策略头、地址对和额度。反向 Member→Guest 还须匹配 Guest 本机后端与签名 Consent；接纳及每次投递重验当前授权与额度，必须先持久预留字节再发送或交付。可靠承载的末段重传不扩大权限：仅在原窗口内处理完成状态的确认，撤销后关闭对应入口、流与专用 socket。Exposure 不提供 Mesh 身份，须有特定服务的租约、策略和本机许可；公网绑定仍需明确允许，后端负责应用认证。[服务与 Guest 决策](adr/service-and-guest.md)与[Guest 使用指南](guest-runtime.md)分别说明设计及操作。

## 治理、同步与 IPAM

管理员持钥与成员数据权解耦。作者签名提案、能力证明和因果父引用仍须校验；只有治理根连续确认、原子持久化并完整物化的视图才供 DATA/Relay、服务及 IPAM 使用。反熵以本机连续 head 推进，远端 Ack 或单方面 head 不算本机提交；待依赖对象只在有界表中保存。冲突根 seal、损坏槽或不匹配快照不能降级到旧允许。物化失败与提交失败要区分，不能把持久提交当成内核路由完成。[治理决策](adr/governance.md)说明 authority、作用域和失败策略。

动态地址与 Guest claim 还须验证池、角色、授权、地址形状、租期与世代；签名正确并不足够。host 模式中的可用业务地址还需要宿主确认路由视图，userspace 模式不安装内核路由。重合地址不任意选赢家，先撤路；确定性重选依赖可用池和治理。地址视图变更后复验队列项；地址不是 Session 身份，不因此重置 Epoch、Label 或 Counter。无全网在线仲裁，不承诺分区内即时撤销或严格全网唯一。独立网络可通过本地配置的[跨网 peering](peering.md)连接；成员身份和治理保持独立，跨网前缀由管理员显式指定。
