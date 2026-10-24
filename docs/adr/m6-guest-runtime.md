# ADR M6：受限 Guest 的 crypto、持久额度与 leaf 执行

Status: accepted — M6-05 owned local Guest component; native N06 remains M6-06

## Problem

Grant/Consent元数据通过不等于持钥证明、真实TCP或成员身份。Guest不能被加入普通Trust/Members/Gossip/Transit；还要在掉线重连和进程重启后保持总bytes预算，不允许重建Session清零预算。

## Decision

复用冻结的owned业务namespace/TUN、内核TCP和现有Noise/12B IP DATA/HopAuth，不造TCP栈或在DATA中塞自定义可靠流。Guest为同一Rust程序的独立模式，host transport和业务namespace分离；每cap是独立受限leaf，只有指定Member、资源、端口与方向。TCP回包只归属已允许五元组，不成为反方向新连接授权。IPv4分片/IPv6扩展头/非TCP拒绝；实际过滤在Member解密后、写TUN/建后端前，Guest本地配置再执行显式mapping/Consent。

`VerifiedGuestContext`只由当前GuestState+Members+Policy完整验证生成。每次handshake读写/finish、DATA交付与新SYN前刷新当前授权；临时授权快照最多500ms且受Grant/Policy/成员/Consent最短期限限制。`GuestHandshake`内部两方certificate投影仅用于原Noise的EndToEnd或NeighborAuth，`GuestSession`私有持有原Session；无Deref/From/Into/公开getter泄出Trust/Handshake/Session/HopKey，普通API对GuestContext编译失败。投影内guest data=true只是crypto兼容事实，不准传入普通Node或成员准入。真实PoP只能由Noise校验完成产生，授权元数据本身不能冒称PoP。

首次传输接纳继续原Cookie/源/前缀/验签预算后才分配Guest握手；携带冻结SIGNAL1关键TLV0x8007及Guest签名，不能退回MTK1成员分支。不能容纳UDP时使用已有有界可靠帧承载；先实现专属controlled TCP入口亦只能承载相同签名控制/Noise和IP DATA，不引入新DATA格式。Member endpoint必须是cap实际目标Member，不能以别的Edge解密重加密冒充E2E。Guest不收全网目录，只获得必要Grant/issuer与目标Member公开证明/连接提示。

leaf的Label从现有进程唯一Labels分配器取得，既有drain/quarantine不变，不另起冲突池；仅允许Deliver，不生成Guest Transit/普通LINK/TOPOLOGY/管理路径。成员ordinary入口不能因Guest投影放宽。多个cap独立session/flow授权，单方向撤销只关闭该cap。一个Guest身份只有一个当前Grant，切换先退休旧会话；重连重新Cookie/Noise/READY，不恢复Counter/Label/活连接。

连接额度继续按规范cap顺序拆分；Rate/ByteBudget也作保守确定性拆分，总分配不超过Grant。不足以给某cap一字节额度时拒绝该cap，不默默把零份额提高为一。配额的权威执行点为各cap指定Member；Guest可更严格自限但不是信任边界。全进程64连接/每入口16可进一步拒绝。

## 持久 bytes 预算

独立本地 `M6B1` ledger绑定NetworkID/Member owner，不放入原MSF1或重新解释M6F1标志。固定1024个 `(GrantObjectID,cap_index)`槽，保留signed limit及已持久预留上界。单次charge至多64KiB（实际IP包/有界批次更小），不循环处理任意u64大请求；每次使用前按最多64KiB块预留并sync后才给RAM credit；重开不恢复未用credit，浪费额度而不返还。给定Grant/cap的limit不能改变，重连共用同一账户；签名新Grant才产生新账户。已退役账户不GC；满或I/O问题Guest拒绝，M5继续。

文件prefix为magic4/network32/owner32；两个固定slot各含generation8/count2/1024行(GrantID32,Index1,Limit8,Reserved8)/SHA25632，unused全零。checksum域为ASCII `mesh-guest-budget-v1\0`并绑定prefix+slot内容。0600/no-follow/同UID/排他锁、两个slot均校验；不从坏新slot回退旧slot，同generation不同内容、floor/limit/账户删减均拒绝。初始化必须显式且全新；普通缺文件不按旧身份重置。无私钥或业务正文入账。

## Alternatives considered

把Guest加入成员后用deny补洞会使每个普通入口都成为提权风险，拒绝。纯用户态流协议违背既有IP DATA验证且复制TCP，拒绝。每Session重置bytes会被重连绕过；每包sync会不必要地拖停数据面，使用持久预留+crash burn。对过期Grant或被撤销Consent回落旧ALLOW、删除nonce/floor或提升零份额，都不是兼容性补丁。

## Verification

crypto类型隔离/PoP/跨网/错目标/过期/撤销/重放负例，ledger预留/重开/损坏/配额/失败注入，真实Guest两方向TCP及缺Consent/第三Member/其它端口拒绝；独立撤销/紧急/服务/expiry/disconnect/reconnect/清理。已知撤销后1000ms内关闭临时flow/path。公开运行仍须本地RealNetworkTestPermit，N06物理证据不能由本机组件代替。

## Consequences

受保护ledger不承诺抵抗已入侵本机管理员回滚；旧state不能缺文件自动重置。预留crash burn、固定账户与地址截断碰撞是明确可用性代价。普通成员与Guest的shared protocol/TUN/Label接缝由父独占改动并单独回归，不因组件审查通过宣称Guest已验收。

## Leaf 地址与流跟踪

每cap的两端leaf地址以BLAKE3域 `mesh-guest-leaf-v1\0` 加 NetworkID/GrantObjectID/cap_index/GuestID/MemberID派生：IPv4只在owned namespace的10.240.0.0/12中，hash低20位清最低位给Guest、置最低位给Member；IPv6用fd42:7::/64和hash低64位相同成对规则。与现有NodeIP172.29/fd42:6及ServiceVIP198.18/fd6e:6d36分离。所有活跃mapping须由父在安装地址/route前检查碰撞，拒绝而不重映射。

Member与Guest可各用专属非持久m6guest0 TUN复用现有helper/内核TCP，避免抢读Member既有m6tun0。精确远端/32、/128 route使用本端leaf preferred source及advmss1096，宿主路由不变。guard仅识别这个cap的成对地址与targetport，首次只能是授权方向的SYN（无ACK/FIN/RST）；回复必须属于既有双向五元组。状态至多connection_share，TCP RST或双向FIN退休，30秒idle回收。UDP/分片/IPv6扩展/未知tuple拒绝。预算在交付前执行，拒绝不转发；退出/吊销关闭mapping和所属flow。

## 专属可靠承载与控制扩展（本机已接线，非 loopback 仍关闭）

采用显式启用的GuestHost loopback TCP47823，复用现有Framed的1472B frame上限和64队列，传输相同MCTL/Noise与完整IP DATA+HopAuth。普通UDP/Member入口仍只收原1200B并走原票据/Trust，不引入Guest分支或放宽它。Guest连接直达cap.MemberID实际endpoint；远端受控测试仍需本地permit，不作普适Relay/拓扑声明。

激活冻结0x8007，value为完整原始M6R1 GuestGrant；新增critical 0x8009 GuestBinding，value为`GrantObjectID[32] | CapIndex:u8(0..3) | ConsentLen:u16 | ConsentRecord[0 or 281]`。两TLV必须成对，仅SIGNAL step1允许；与0x8006正式MemberTicket互斥。mode0x8002仍必需，TLV顺序严格递增；dir2 ConsentLen=0，dir3必须281并匹配Guest签名/Grant/localResource/member/port/nonce-floor。Guest首次外层签名Origin必须等Grant.GuestPublic，recipient必须cap实际Member。Cookie与输入/源/前缀/验签额度在分配GuestNoise前完成；签名元数据验证不代替Noise PoP。

最大四capGrant643B+Consent281B对应extension972B（<=1024），完整SIGNAL帧为1220+Noise长度，首次Noise32B为1252B（<=1472）。仅step1带完整附件；其它Noise步骤不带附件，不能把252B上限套在需要证书的后续Noise上。专属Guest assembler显式1472上限，保持原MCTL签名域、字段、60秒控制窗和单调Message sequence；普通ControlSender/Envelope的1200上限不变。未知critical旧节点拒绝，不fallback。

顺序：Guest NeighborAuth S1(no cookie)→原Retry→同transport tuple/handshake的缓存Noise初始帧带cookie重签；不要对同Noise状态二次write初始。完成Neighbor Noise后双方SessionReady核对hash；同连接用独立id完成EndToEnd Noise并SessionReady核对epoch/hash/version/fragmentation=false。cap不同或Consent变化不得复用旧会话。

Leaf READY沿用Request/Offer/Commit/Ready字段，每方向Request严格两个endpoint hops、正确E2Eepoch、非零path/generation、policy_hint0、framebudget1472；接收方只从既有Labels.allocate分配pending Deliver。Offer index1/action1/downstream,label0且0x8003绑定当前Neighbor epoch；先私有GuestIngress安装Hop replay，再activate；Ready的0x8001关联Request外层MessageID，双方完成前拒DATA。Guest-only控制处理不得把projection传普通Installer、成员准入或Gossip。关闭需停flow并**revoke** label，不能只release后仍处draining窗口；保留原drain/quarantine与重连全新Noise/Label/Counter。

GuestConsent仅能由此Guest签名持钥专用入口受理，不从普通成员ServiceObject Gossip接纳或传播。Guest模式只得到必要Grant/issuer与target成员公开证明/端点，不收全网Members/Link/服务目录。每cap独立通道与本地mapping，使单方向撤销不必销毁其它有效cap。

## 已实现组件与尚未成立的保证

Guest-only codec、签名控制、双 Noise／READY／Deliver-only Label FSM、严格 leaf Guard 与 Node 初始 Cookie 接纳已实现并通过限定静态审查。发送路径等待 Offer／Ready 的阶段同样受原五秒截止约束；到期沿既有错误路径退休，不保留无期限半开会话。

现在已接入显式启用的 loopback GuestHost、独立同二进制 Guest CLI、M6B1 运行时账本及 owned leaf。正式本机正向组及十四组边界采样、全部输入锁与 fail-closed 检查器已通过 M6-05 组件签收，合并当前等价 Rust 输入的 669 项 workspace 与独立安全审查。两次历史正式失败原样保留。这里只接受 owned 本机 Guest 组件；必要 native N06、真实外部网络及完整 M6 仍未验收。

## Guest 配置与最小公开证明包（运行时接线前冻结）

同一二进制提供独立 `guest CONFIG` 和显式 `guest-key NETWORK FILE`。Guest 配置为 protected 0600／同 UID／no-follow 的 JSON（最多 64KiB），独立固定 `network` 和 `roots`，不能把下载的证明包自报根当信任来源。配置只含 Guest identity/sequence 路径、初始化标志、owned 业务 namespace PID/inode、最多四个 cap 的证明包与 loopback TCP endpoint、运行租期（1..900 秒），以及 dir3 的显式 local service/backend 映射。没有 dir3 本地映射不生成 Consent、不接收该方向。endpoint 只是连接提示，不替代目标 Member 的 Noise 持钥证明。

公开 `m6-guest-bundle-v1` 只携带原始签名 Grant、所选 cap index、Guest epoch 与所选 PolicyHead 的必要因果祖先和对应 Member 公开 Ticket。祖先最多 64 条、Member 证明最多 32 份；超限拒绝而不是裁剪证明。snapshot 的 expired/historical 标志保留并由现有 restore 规则重新验证。Guest 不导入全网 Member/Link/Service 目录，不创建普通 Node 或自己的 Member Ticket。权威 Member 每帧仍独立检查当前 Registry、ACL、epoch、Grant 和 Consent，静态公开包不成为绕过实时撤销的授权缓存。

Guest `sequence_file` 必须显式首次初始化，之后缺失拒绝；使用现有保护 Journal，控制消息和 Consent 从持久预留区间取序号。Consent revision 使用持久递增序号，nonce 随机，绑定实际 local service、Member 和端口，expiry 不超过 Grant；重启不会重签旧 revision 或重用旧 Counter/Noise。停用本地 mapping 会立即退休该 cap、关闭其本地 Proxy 和载体，不修改其它 cap。

Member GuestHost 只在本地显式配置后创建 loopback TCP listener；全局至多 32 个 pending/active 载体、每次 poll 最多四次 accept、半开绝对十秒截止、全局 64 个 TCP tuple、32 个待交付 IP。Rate bucket 以 `(GrantID, cap_index)` 保留至进程退出（最多 1024 账目），断连不能重置瞬时额度；M6B1 总 bytes 仍跨进程 crash-burn。每个 cap 一个载体，私有状态有界；慢写或无效数据只退休该载体，ledger poison 停止所有 Guest 而不停止普通 M5。非 loopback 入口在 reviewed permit 实现前硬拒绝。

## 内核 leaf 接线与所有权

Guest 使用每条 cap 的 Member leaf 虚拟地址和已签 TargetPort 访问指定 Service；不再增加本地 VIP 前端代理，避免同一 Service 多个 cap 争抢 listener，且不影响正式成员已有 VIP 功能。Member 只对已完成两次 Noise/READY 的绑定安装地址/路由并启动 dir2 leaf→固定本机 NodeIP:TargetPort 的 raw TCP proxy；Guest 在签名授权及显式 dir3 同意后配置自身 owned 位置，但只有 Noise/READY 后才启动 dir3 leaf→同端口 loopback backend 的 proxy。位置安装本身不授予业务访问。

两端只在验证过的 owned namespace 内操作专属非持久 `m6guest0`：本端 /32、/128 地址，精确远端 /32、/128 route，preferred source 为本端 leaf，advmss1096。每次成功 add 才登记相应 del；部分失败只逆序回滚已成功操作，不使用 replace、不删除触发冲突的既有条目、不碰 default/宿主接口。`ip` 子进程每条最多500ms，命令及原始错误留在角色 stderr；role/TUN 退出也由内核移除其专属地址和路由。Member 在可能阻塞的配置完成后重新采样真实时间、重新授权，再交付 TUN，不能沿用配置前快照。proxy bind/授权失败不再静默报告可用。

## Guest 入站工作额度与已验证持久行

新 Guest 接纳预收十二个验签单位，覆盖外层、Grant/Consent、私有 FSM 的重复绑定校验及最多新持久行的 Record/Ticket 校验。已通过受保护 store 打开或成功提交验证的旧行，在同一进程后续提交中仅当完整 Record 与 Ticket 都逐字段相等时复用签名结论；行类型/flags、重复 ID、永久保留/单调 flags 与原子双 slot 写入仍检查。更改任何 Record/Ticket 必须完整验签；每次重新打开仍完整验证两个 slot，不能把 RAM 缓存当磁盘损坏 fallback。没有落盘格式变化。

已完成 Noise 的 Guest DATA 用独立全进程 4096 帧/秒（burst4096）限额后进入私有 HopAuth/Replay/E2E/leaf Guard 和签名 rate/bytes 账目；超出只丢 DATA 等待内核 TCP 重传，不能藉此耗尽普通未认证源 IP 的控制面预算。Guest CONTROL、首次 Cookie/Noise 仍走原有源/前缀/全局/验签准入；这不是放松未知 DATA、普通 Member 或 Guest 权限。

## TCP 完成后的最后 ACK

真实内核 TCP 开发实验发现：双向 FIN 后立即删除 tuple 会把最后 ACK 当成未知新连接，误退役整个 cap。原 16 槽中保留 FIN 终止序号及其 ACK 标记，双向终止均确认后才释放活动额度；仅准许同一终止范围内的原流重传与终止控制，超出 FIN 的新数据或未知 tuple 不放行。关闭记录不因重传延长 30 秒期限，需要新槽时只淘汰最旧关闭记录。TCP 窗口、重复数据及实际应用交付仍由内核验证，不增加用户态 TCP 栈。

## 末段重传与接收承诺（故障 Gate 前修正）

正常 FIN/最后 ACK 组件通过不证明有损路径。关闭记录需要保留各方向 FIN 的 TCP 终止序号，识别同一终止范围内的末段重传；记录 FIN ACK，未完成确认时不把仍需重传的流误计为空闲。加法采用 TCP u32 wrapping，只做边界过滤，不实现窗口、拥塞控制、重排或重传，仍由内核负责。

接收路径先做 HopAuth/Replay/E2E 和受限 Guard 的 shadow 校验；有界队列、rate 和 durable bytes 接受后才提交 Guard。拒绝入队丢包不会提前改变 FIN／quota。TUN `WouldBlock` 保留已接受包重试，不先弹出丢弃；已知撤销清空所有未交付包。发送与接收共享的 Guard 在提交时按当前状态重新校验，不能用过时 shadow 覆盖期间合法的反向状态。未知 tuple／反向 SYN／额度／已结束流的包可作为单包拒绝，不能借机交付；授权绑定、当前上下文、MAC/Replay 等真正安全失败仍立即退休 cap。


Guest DATA 在 Framed 64 帧总上限内只使用至多 56 个排队位置，保留八个供签名控制；已满时在 Guard／Counter／durable charge 前丢弃该本地 IP，让内核 TCP 重传，不因正常有界背压销毁整个 cap。普通 Member 的 framing 行为不改。接收侧队列未写入 TUN 的包保留并重新检查当前授权；不把应用层背压误当作授权成功或错误回退。

## 撤销时的本地内核 Socket

仅撤销 Label、关闭载体、删除 leaf route 并不保证本地已建立 TCP syscall 立即结束。cap 退休时，在同一已验证 owned namespace 内使用 Linux socket-destroy（`ss -K`）关闭本端 leaf → 对端 leaf 且 service port 匹配的 TCP socket：dir2 在 Member 使用 sport、Guest 使用 dport，dir3 相反。匹配覆盖该 cap 的客户端/已接受服务端 socket，不匹配 wildcard listener、其它 cap、NodeIP backend 或宿主管理连接。随后再撤地址/路由；已有 Proxy 仍先 cancel。

关闭操作使用同样有界子进程并保留原始错误，失败不能作为连接已关闭证据。Member Guest 控制器失败只关闭 Guest 功能，不继续使用失效授权，也不放宽普通 M5；独立业务进程必须实际观察 EOF/reset/abort，单纯 client timeout 不算受控关闭通过。精确 owned 五元组探针已确认本机支持 socket destroy，未增加宿主权限。

## Guest 组件正式证据检查器

`M6_05_OWNED_GUEST_COMPONENT` 仅表示本地 owned-kernel Guest 组件，不表示 native 或完整 M6。正式目录保留 `preregistration.json`（scope、source_head、完整 source_sha256、binary_sha256、qa_source_head、public_deployment_allowed=false）、两个原始运行目录 `positive/` 与 `boundary/`、对应 preflight/postflight、QA、独立 `review.json` 与原文 gzip。`inputs.json` 的 SHA256 覆盖目录内除自身外的所有普通文件；预登记自身也在锁内，不允许缩短清单逃避覆盖检查。

检查器验证 Git 冻结提交和当前完整输入范围、产物、QA 的同一 Rust 输入或明确等同 Rust 树、独立 ACCEPT 且 P0/P1=0，以及逐项严格类型的 A11～A15/PoP/重放/清理证据。拒绝缺项、bool 冒充数值、NaN、错误摘要/域/作用域、延迟/超时假通过、未决审查或清理未确认。正式收据独立产生，不改原始开发驱动的 NOT_ACCEPTED/NOT_COMPLETE 文本，也不把原生 N 项变为已通过。

preflight 复用实际三条命令数组 `{argv,stdout,stderr,exit}`，postflight 使用 `{checks,commands}`；两者必须精确对应 v4/v6 默认路由和限定 Guest TCP listener 查询。检查 exit 严格整数零、空 stderr/listener，比较默认路由稳定字段投影（不把 RA expires 自然递减作为改动）。不引入另一套自报 preflight checks 格式，也不接受仅自报的路由未变布尔值。

清理条目额外保留 Actor 的原始 `argv` 与 `stdout_log`，使离线检查器能区分必须零退出的 Rust member/guest 与允许正常 TERM 的 Python 后端；不记录配置正文或私钥。原始 checked 命令须具有完整字段与 fixture、key、受限 namespace/client/stress 等必要覆盖，不能单行 exit0 冒充命令证据。运行结果分别记录主驱动、base 驱动及故障 helper 的 SHA256，并与冻结清单核对。当前源码清单同时枚举限定源码目录内的实际文件（含未跟踪/忽略文件），防止只核验旧 Git 文件集合。预算重连须保持预期的 A 双方向及 B 反方向绑定，按 guest/grant/index/direction 精确关联，拒绝空集合通过。

Python Actor 也属于必需原始证据：positive 为 14 个 Actor、boundary 为 34 个 Actor，角色按实际 script／mode／owned namespace／目标匹配，而非仅验证剩余条目都在白名单。六个关闭观察者、两次预算客户端与丢帧 helper 的 stdout 必须分别与对应 cases 关联；删 Actor 及其日志后重算输入锁也必须拒绝。解释器文件名本身不证明版本，记录由 Python 3 执行的实际路径，不因虚拟环境使用 `bin/python` 而误拒合法证据。


## 测试承载 helper 的连接复位隔离

首次正式本机 Guest 正向组业务采样及独立清理通过，但测试丢帧 helper 在连接复位时全进程退出 1，被冻结角色检查器拒绝，原失败与源码保留于 `formal/`。这是 helper 在 recv/send/shutdown 处把单 TCP pair 的终止提升为所有 pair 的失败；不据此放松退出码或把本次采样改为通过。

修正只作用于 test-only helper：已建立 pair 的 ECONNRESET／ECONNABORTED／EPIPE／ENOTCONN 退休并关闭该 pair 的两端，清空其缓冲及队列、保留计数与有界关闭诊断，其它 pair 继续独立服务。非阻塞 would-block 保留已接收和待发送状态重试。初始连接错误、无效长度／部分帧 EOF、超时、未知系统错误和全局资源预算错误仍明确失败，不能以正常 peer reset 为借口吞掉这些问题。读写已发生的字节在 pair 退休前仍计入全局 32MiB 上限，不能因异常返回漏计。

不采用“允许 helper 退出 1”或“忽略所有 OSError”：前者破坏正式角色证据，后者会掩盖资源或程序错误。生产 Guest／Noise／Label／DATA／权限不变；需原生单元回归、独立审查后在新冻结源码与新 formal attempt 验证，旧失败不覆盖。

## 固定 Mesh UDP 启动资源预检与失败现场

第二次正式尝试的 Member2 启动出现通用 EADDRINUSE；事后资源已清理，不能回溯当时占用者。独立受控诊断用自有 UDP 47821 占用及另一套全新身份，按实际 Member PID 的 bind-only syscall 记录验证冲突／空闲启动路径，不能当作历史 owner 的证据。

当前 Guest 组件 pre/postflight 扩展为四条固定命令：IPv4 默认路由、IPv6 默认路由、限定 Guest TCP listener，以及只查询 Mesh UDP 47817／47819／47821 的 `ss -H -uanpe`。UDP 查询须覆盖所有状态而非只监听，并为空；postflight 增加严格 true 的 `mesh_udp_ports_absent`。旧三条命令的历史收据不重写，旧样本仅可在明确标注的内存合成 parser 单元中测试新格式。

协调器发生异常时，在停止其它 owned Actor 之前额外采样同一精确 UDP filter，记录 self netns inode、时间及已持有 Actor PID 与原始命令结果；采样失败不掩盖原失败，也不提升为 PASS。这样避免只有清理后空端口的无归因快照。预检不是原子端口租约，不承诺消除与外部进程的竞争；不使用 SO_REUSEPORT／地址复用、不换端口、不改变宿主端口范围、不重试或终止未知进程。发生冲突仍失败并保留现场。
