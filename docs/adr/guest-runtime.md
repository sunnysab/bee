# 访客协议与持久额度

访客使用专属 Noise 会话和受限 TCP 访问指定成员。授权、持钥证明与内核交付分别校验；访客不会成为普通成员或中继。

## 身份与会话

复用既有 owned 业务 namespace/TUN、内核 TCP 和既有 Noise/12B IP DATA/HopAuth，不造 TCP 栈，也不在 DATA 中塞自定义可靠流。Guest 为同一 Rust 程序的独立模式，host transport 和业务 namespace 分离；每 cap 是独立受限 leaf，只有指定 Member、资源、端口与方向。TCP 回包只归属已允许五元组，不成为反方向新连接授权。IPv4 分片/IPv6 扩展头/非 TCP 拒绝；实际过滤在 Member 解密后、写 TUN/建后端前，Guest 本地配置再执行显式 mapping/Consent。

`VerifiedGuestContext` 只由当前 GuestState + Members + Policy 的完整验证生成。每次 handshake 读写/finish、DATA 交付与新 SYN 前刷新当前授权；临时授权快照最多 500ms，且受 Grant/Policy/成员/Consent 最短期限限制。`GuestHandshake` 内部的两方 certificate 投影仅用于原 Noise 的 EndToEnd 或 NeighborAuth，`GuestSession` 私有持有原 Session；无 Deref/From/Into/公开 getter 泄出 Trust/Handshake/Session/HopKey，普通 API 对 GuestContext 编译失败。投影内 guest data=true 只是 crypto 兼容事实，不得传入普通 Node 或成员准入。真实 PoP 只能由 Noise 校验完成产生，授权元数据本身不能冒称 PoP。

首次传输接纳继续原 Cookie/源/前缀/验签预算后才分配 Guest 握手；携带既有 SIGNAL1 关键 TLV 0x8007 及 Guest 签名，不能退回 MTK1 成员分支。不能容纳 UDP 时使用已有有界可靠帧承载；专属 controlled TCP 入口只承载相同签名控制/Noise 和 IP DATA，不引入新 DATA 格式。Member endpoint 必须是 cap 实际目标 Member，不能以别的 Edge 解密重加密冒充端到端加密。Guest 不收全网目录，只获得必要 Grant/issuer 与目标 Member 公开证明/连接提示。

leaf 的 Label 从现有进程唯一 Labels 分配器取得，既有 drain/quarantine 不变，不另起冲突池；仅允许 Deliver，不生成 Guest Transit/普通 LINK/TOPOLOGY/管理路径。成员的普通入口不能因 Guest 投影放宽。多个 cap 各自独立 session/flow 授权，单方向撤销只关闭该 cap。一个 Guest 身份只有一个当前 Grant，切换先退休旧会话；重连重新 Cookie/Noise/READY，不恢复 Counter/Label/活连接。

连接额度继续按规范 cap 顺序拆分；Rate/ByteBudget 也作保守确定性拆分，总分配不超过 Grant。不足以给某 cap 一字节额度时拒绝该 cap，不默默把零份额提高为一。配额的权威执行点为各 cap 指定 Member；Guest 可更严格自限，但那不是信任边界。全进程 64 连接/每入口 16 可进一步拒绝。

## 持久 bytes 预算

独立本地额度账本以 `M6B1` 为文件头，绑定 NetworkID 与 Member 属主，独立于既定 MSF1 文件，也不重新解释其中的标志。固定 1024 个 `(GrantObjectID, cap_index)` 槽，保留 signed limit 及已持久预留上界。单次 charge 至多 64KiB（实际 IP 包/有界批次更小），不循环处理任意 u64 大请求；每次使用前按最多 64KiB 块预留并 sync 后才给 RAM credit；重开不恢复未用 credit，浪费额度而不返还。给定 Grant/cap 的 limit 不能改变，重连共用同一账户；签名新 Grant 才产生新账户。已退役账户不回收；账本满载或 I/O 出错时新 Guest 连接被拒绝，普通成员网络不受影响。

文件 prefix 为 magic4/network32/owner32；两个固定 slot 各含 generation8/count2/1024 行(GrantID32,Index1,Limit8,Reserved8)/SHA25632，unused 全零。checksum 域为 ASCII `mesh-guest-budget-v1\0` 并绑定 prefix+slot 内容。0600/no-follow/同 UID/排他锁、两个 slot 均校验；不从坏的新 slot 回退到旧 slot，同 generation 不同内容、floor/limit/账户删减均拒绝。初始化必须显式且全新；普通缺文件不按旧身份重置。无私钥或业务正文入账。

旧状态缺失时不得初始化同一身份；持久额度防不了本机管理员对整套状态的回滚。崩溃时可能损失尚未使用的预留额度，固定账户耗尽时拒绝新增。

## Leaf 地址与流跟踪

每 cap 的两端 leaf 地址以 BLAKE3 域 `mesh-guest-leaf-v1\0` 加 NetworkID/GrantObjectID/cap_index/GuestID/MemberID 派生：IPv4 只在 owned namespace 的 10.240.0.0/12 中，hash 低 20 位清最低位给 Guest、置最低位给 Member；IPv6 用 fd42:7::/64 和 hash 低 64 位套用相同成对规则。与现有 NodeIP 172.29/fd42:6 及 ServiceVIP 198.18/fd6e:6d36 分离。所有活跃 mapping 须在安装地址/route 前检查碰撞，拒绝而不重映射。

Member 与 Guest 可各用专属非持久 `bee-guest0` TUN 复用现有 helper/内核 TCP，避免抢读 Member 既有 `bee0`。精确远端 /32、/128 route 使用本端 leaf preferred source 及 advmss1096，宿主路由不变。guard 仅识别这个 cap 的成对地址与 target port，首次只能是授权方向的 SYN（无 ACK/FIN/RST）；回复必须属于既有双向五元组。状态至多 connection_share，TCP RST 或双向 FIN 退休，30 秒 idle 回收。UDP/分片/IPv6 扩展/未知 tuple 拒绝。预算在交付前执行，拒绝不转发；退出/吊销关闭 mapping 和所属 flow。

## 专属可靠承载与控制扩展

采用显式启用的 GuestHost loopback TCP 47823，复用现有 Framed 的 1472B frame 上限和 64 队列，传输相同 MCTL/Noise 与完整 IP DATA+HopAuth。普通 UDP/Member 入口仍只收原 1200B 并走原票据/Trust，不引入 Guest 分支或放宽它。Guest 连接直达 cap.MemberID 的实际 endpoint；远端接入需要本地 permit，不作普适 Relay/拓扑声明。

使用 critical TLV 0x8007，value 为完整原始 M6R1 GuestGrant；新增 critical TLV 0x8009 GuestBinding，value 为 `GrantObjectID[32] | CapIndex:u8(0..3) | ConsentLen:u16 | ConsentRecord[0 or 281]`。两 TLV 必须成对，仅 SIGNAL step1 允许；与 0x8006 正式 MemberTicket 互斥。mode 0x8002 仍必需，TLV 顺序严格递增；dir2 ConsentLen=0，dir3 必须 281 并匹配 Guest 签名/Grant/localResource/member/port/nonce-floor。Guest 首次外层签名 Origin 必须等于 Grant.GuestPublic，recipient 必须是 cap 实际 Member。Cookie 与输入/源/前缀/验签额度在分配 GuestNoise 前完成；签名元数据验证不代替 Noise PoP。

最大四 cap Grant 643B + Consent 281B 对应 extension 972B（<=1024），完整 SIGNAL 帧为 1220 + Noise 长度，首次 Noise 32B 为 1252B（<=1472）。仅 step1 带完整附件；其它 Noise 步骤不带附件，不能把 252B 上限套在需要证书的后续 Noise 上。专属 Guest assembler 显式 1472 上限，保持原 MCTL 签名域、字段、60 秒控制窗和单调 Message sequence；普通 ControlSender/Envelope 的 1200 上限不变。未知 critical TLV 由旧节点拒绝，不 fallback。

顺序：Guest NeighborAuth S1（无 cookie）→ 原 Retry → 同 transport tuple/handshake 的缓存 Noise 初始帧带 cookie 重签；不要对同一 Noise 状态二次 write 初始。完成 Neighbor Noise 后双方 SessionReady 核对 hash；同连接用独立 id 完成 EndToEnd Noise 并 SessionReady 核对 epoch/hash/version/fragmentation=false。cap 不同或 Consent 变化不得复用旧会话。

Leaf READY 沿用 Request/Offer/Commit/Ready 字段，每方向 Request 严格两个 endpoint hops、正确 E2E epoch、非零 path/generation、policy_hint 0、frame budget 1472；接收方只从既有 `Labels::allocate` 分配 pending Deliver。Offer index 1/action 1/downstream、label 0 且 0x8003 绑定当前 Neighbor epoch；先由私有 GuestIngress 安装 Hop replay，再 activate；Ready 的 0x8001 关联 Request 外层 MessageID，双方完成前拒 DATA。Guest-only 控制处理不得把投影传普通 Installer、成员准入或 Gossip。关闭需停 flow 并 revoke label，不能只 release 后仍处 draining 窗口；保留原 drain/quarantine 与重连时全新的 Noise/Label/Counter。

GuestConsent 只能由此 Guest 签名持钥的专用入口受理，不从普通成员 ServiceObject Gossip 接纳或传播。Guest 模式只得到必要 Grant/issuer 与目标成员公开证明/端点，不收全网 Members/Link/服务目录。每 cap 独立通道与本地 mapping，使单方向撤销不必销毁其它有效 cap。

## 配置与公开证明包

同一二进制提供独立 `guest CONFIG` 和显式 `guest-key NETWORK FILE`。Guest 配置为 protected 0600/同 UID/no-follow 的 JSON（最多 64KiB），独立固定 `network` 和 `roots`，不能把下载的证明包自报根当信任来源。配置只含 Guest identity/sequence 路径、初始化标志、owned 业务 namespace PID/inode、最多四个 cap 的证明包与 loopback TCP endpoint、运行租期（1..900 秒），以及 dir3 的显式 local service/backend 映射。没有 dir3 本地映射不生成 Consent、不接收该方向。endpoint 只是连接提示，不替代目标 Member 的 Noise 持钥证明。

公开 `m6-guest-bundle-v1` 只携带原始签名 Grant、所选 cap index、Guest epoch 与所选 PolicyHead 的必要因果祖先和对应 Member 公开 Ticket。祖先最多 64 条、Member 证明最多 32 份；超限拒绝而不是裁剪证明。snapshot 的 expired/historical 标志保留并由现有 restore 规则重新验证。Guest 不导入全网 Member/Link/Service 目录，不创建普通 Node 或自己的 Member Ticket。权威 Member 每帧仍独立检查当前 Registry、ACL、epoch、Grant 和 Consent，静态公开包不成为绕过实时撤销的授权缓存。

Guest `sequence_file` 必须显式首次初始化，之后缺失拒绝；使用现有保护 Journal，控制消息和 Consent 从持久预留区间取序号。Consent revision 使用持久递增序号，nonce 随机，绑定实际 local service、Member 和端口，expiry 不超过 Grant；重启不会重签旧 revision 或重用旧 Counter/Noise。停用本地 mapping 会立即退休该 cap、关闭其本地 Proxy 和载体，不修改其它 cap。

Member GuestHost 只在本地显式配置后创建 loopback TCP listener；全局至多 32 个 pending/active 载体、每次 poll 最多四次 accept、半开绝对十秒截止、全局 64 个 TCP tuple、32 个待交付 IP。Rate bucket 以 `(GrantID, cap_index)` 保留至进程退出（最多 1024 账目），断连不能重置瞬时额度；额度账本记录的总字节数跨进程崩溃依然有效，不会因重启返还。每个 cap 一个载体，私有状态有界；慢写或无效数据只退休该载体；账本进入 poison 时停止所有 Guest，但不停止普通成员网络。宿主入口只监听 loopback，非 loopback 入口硬拒绝；远端接入需要单独的许可与审查，未随本功能提供。

## 内核 leaf 接线与所有权

Guest 使用每条 cap 的 Member leaf 虚拟地址和已签 TargetPort 访问指定 Service；不再增加本地 VIP 前端代理，避免同一 Service 多个 cap 争抢 listener，且不影响正式成员已有 VIP 功能。Member 只对已完成两次 Noise/READY 的绑定安装地址/路由并启动 dir2 leaf→固定本机 NodeIP:TargetPort 的 raw TCP proxy；Guest 在签名授权及显式 dir3 同意后配置自身 owned 位置，但只有 Noise/READY 后才启动 dir3 leaf→同端口 loopback backend 的 proxy。位置安装本身不授予业务访问。

两端只在验证过的 owned namespace 内操作专属非持久 `bee-guest0`：本端 /32、/128 地址，精确远端 /32、/128 route，preferred source 为本端 leaf，advmss1096。每次成功 add 才登记相应 del；部分失败只逆序回滚已成功操作，不使用 replace、不删除触发冲突的既有条目、不碰 default/宿主接口。`ip` 子进程每条最多 500ms，命令及原始错误留在角色 stderr；role/TUN 退出也由内核移除其专属地址和路由。Member 在可能阻塞的配置完成后重新采样真实时间、重新授权，再交付 TUN，不能沿用配置前快照。proxy bind/授权失败不得被当作可用。

## Guest 入站工作额度与已验证持久行

新 Guest 接纳预收十二个验签单位，覆盖外层、Grant/Consent、私有 FSM 的重复绑定校验及最多新持久行的 Record/Ticket 校验。已通过受保护 store 打开或成功提交验证的旧行，在同一进程后续提交中仅当完整 Record 与 Ticket 都逐字段相等时复用签名结论；行类型/flags、重复 ID、永久保留/单调 flags 与原子双 slot 写入仍检查。更改任何 Record/Ticket 必须完整验签；每次重新打开仍完整验证两个 slot，不能把 RAM 缓存当作磁盘损坏的替代证据。行格式保持不变。

已完成 Noise 的 Guest DATA 进入私有 HopAuth/Replay/E2E/leaf Guard 和签名 rate/bytes 账目前，先受独立全进程 4096 帧/秒（burst4096）限额；超出只丢 DATA 等待内核 TCP 重传，不能藉此耗尽普通未认证源 IP 的控制面预算。Guest CONTROL、首次 Cookie/Noise 仍走原有源/前缀/全局/验签准入；这不是放松未知 DATA、普通 Member 或 Guest 权限。

## 双向 FIN 后的最后 ACK

双向 FIN 后若立即删除 tuple，最后 ACK 会被当成未知新连接，进而误退役整个 cap。固定的 16 个槽中保留 FIN 终止序号及其 ACK 标记，双向终止均确认后才释放活动额度；仅准许同一终止范围内的原流重传与终止控制，超出 FIN 的新数据或未知 tuple 不放行。关闭记录不因重传延长 30 秒期限，需要新槽时只淘汰最旧关闭记录。TCP 窗口、重复数据及实际应用交付仍由内核验证，不增加用户态 TCP 栈。

## 末段重传与接收承诺

正常 FIN/最后 ACK 组件通过不证明有损路径。关闭记录需要保留各方向 FIN 的 TCP 终止序号，识别同一终止范围内的末段重传；记录 FIN ACK，未完成确认时不把仍需重传的流误计为空闲。加法采用 TCP u32 wrapping，只做边界过滤，不实现窗口、拥塞控制、重排或重传，仍由内核负责。

接收路径先做 HopAuth/Replay/E2E 和受限 Guard 的 shadow 校验；有界队列、rate 和 durable bytes 接受后才提交 Guard。拒绝入队丢包不会提前改变 FIN／quota。TUN `WouldBlock` 保留已接受包重试，不先弹出丢弃；已知撤销清空所有未交付包。发送与接收共享的 Guard 在提交时按当前状态重新校验，不能用过时 shadow 覆盖期间合法的反向状态。未知 tuple／反向 SYN／额度／已结束流的包可作为单包拒绝，不能借机交付；授权绑定、当前上下文、MAC/Replay 等真正安全失败仍立即退休 cap。

Guest DATA 在 Framed 64 帧总上限内只使用至多 56 个排队位置，保留八个供签名控制；已满时在 Guard／Counter／durable charge 前丢弃该本地 IP，让内核 TCP 重传，不因正常有界背压销毁整个 cap。普通 Member 的 framing 行为不改。接收侧队列未写入 TUN 的包保留并重新检查当前授权；不把应用层背压误当作授权成功或错误回退。

## 撤销时的本地内核 Socket

仅撤销 Label、关闭载体、删除 leaf route 并不保证本地已建立 TCP syscall 立即结束。cap 退休时，在同一已验证 owned namespace 内使用 Linux socket-destroy（`ss -K`）关闭本端 leaf → 对端 leaf 且 service port 匹配的 TCP socket：dir2 在 Member 使用 sport、Guest 使用 dport，dir3 相反。匹配覆盖该 cap 的客户端/已接受服务端 socket，不匹配 wildcard listener、其它 cap、NodeIP backend 或宿主管理连接。随后再撤地址/路由；已有 Proxy 仍先 cancel。

关闭操作使用同样有界子进程并保留原始错误，失败不能作为连接已关闭证据。Member 的 Guest 控制器失败时只关闭 Guest 功能，不继续使用失效授权，也不放宽普通成员网络；业务进程必须实际观察到 EOF/reset/abort，单纯 client timeout 不算受控关闭通过。socket destroy 不引入额外宿主权限。
