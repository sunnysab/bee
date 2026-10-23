# ADR M6：受限 Guest 的 crypto、持久额度与 leaf 执行

Status: proposed

## Problem

Grant/Consent元数据通过不等于持钥证明、真实TCP或成员身份。Guest不能被加入普通Trust/Members/Gossip/Transit；还要在掉线重连和进程重启后保持总bytes预算，不允许重建Session清零预算。

## Proposal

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

## Acceptance criteria

crypto类型隔离/PoP/跨网/错目标/过期/撤销/重放负例，ledger预留/重开/损坏/配额/失败注入，真实Guest两方向TCP及缺Consent/第三Member/其它端口拒绝；独立撤销/紧急/服务/expiry/disconnect/reconnect/清理。已知撤销后1000ms内关闭临时flow/path。公开运行仍须本地RealNetworkTestPermit，N06物理证据不能由本机组件代替。

## Risks

受保护ledger不承诺抵抗已入侵本机管理员回滚；旧state不能缺文件自动重置。预留crash burn、固定账户与地址截断碰撞是明确可用性代价。普通成员与Guest的shared protocol/TUN/Label接缝由父独占改动并单独回归，不因组件审查通过宣称Guest已验收。
