# ADR M6：平权策略、服务、TCP VIP 与受限 Guest

Status: implemented

本篇接口已通过独立审查与字节/签名向量验证并冻结；仅通用codec与默认关闭注册接缝已实现，不代表M6业务功能或真实网络Gate已通过。依据用户修订版v0.2及已确认目标。M4/M5归档不改写；[裸探针解释更正](../evidence/m6-00/interpretation-correction.md)是当前网络诊断结论。

## Problem

M5已有身份/成员撤销、Gossip、邻接、E2E Noise和Path，但没有服务所有权、多管理员策略、Guest能力或TCP VIP。已有0x10 ServiceAnnounce只是旧通告codec，不含M6授权；MTK1 revision是正式成员授权世代，不能充当ACL修订。需要在不改变DATA/Noise/Label/HopAuth安全边界的前提下增加这些能力，并在原生网络验证，而不是要求NAT后的节点预先直连。

历史审计：ADR0009/0012继续约束成员身份、序号、持久floor；0010/0011/0014/0015/0016继续约束Path、认证重入、健康、双栈和握手竞态。现有control-payload/Noise笔记部分重叠，保留原决定，不改写其理由。新M6对象不扩写旧M5R1 kind、不重新解释0x10/0x12、不改变MSQ1/MSF1布局。

本篇§3的frontier/历史依赖规则由[历史依赖安全收窄](m6-policy-frontier.md)部分取代，原理由保留；字节/签名ABI不变。

## Decision

### 1. 主体、权力和信任边界

- FullMember是M5已验证PoP、当前Ticket有效且未撤销的正式成员；不是收到公钥、Hint、Ticket缓存或Noise成功即可认定。所有有效FullMember（包括Relay-only角色）可管理M6 ACL/Guest授权；其DATA/Relay能力仍受原Ticket约束。
- Guest是单NetworkID内、绑定临时Ed25519公钥的受限主体。GuestID为BLAKE3(`mesh-guest-id-v1\0` || NetworkID || GuestPublic)，32B。Guest的Noise crypto NodeID仍按既有identity::node_id派生，二者不可混用。
- Guest不进入正式Members或Node的普通Trust/Gossip/规划图。可为已验Grant创建**仅握手/指定Path使用的临时证书验证投影**以复用现有Handshake。冻结类型隔离：`VerifiedGuestContext`只能由完整授权检查产生；`GuestHandshake`内部私有持有Handshake及其两端证书投影，`GuestSession`私有持有Session及Grant/方向/期限；无Deref/From/Into/公开getter返回Trust、Handshake或Session，并以compile_fail doctest验证普通API拒绝Guest上下文（不引入trybuild依赖）。即使内部为复用crypto而标记data=true，也不是正式成员事实。只有Guest专用构造器接受该上下文，普通Node/Path/Gossip API不接受GuestContext；不得将投影传入普通成员准入或权限判断，也不得由Noise成功反向建立FullMember。接收入口产生明确的Member/Guest授权上下文，未知主体不产生上下文。
- ExternalClient无Mesh身份，只能进入明确ExposureLease指定服务；后端自行认证。管理员可以改ACL，不等于可接管Service所有权，更不等于可晋升Guest为成员。
- 已被入侵但仍有效的FullMember拥有管理员权力，无法承诺抵御其合法签署的恶意策略。签名与资源预算防伪造/无界资源，不提供多管理员共识或分区瞬时撤销。

### 2. 新签名对象 ABI（大端整数）

新增独立`M6R1`，不改变M5R1/MTK1：

```text
Magic[4]="M6R1" | Kind:u8 | NetworkID[32] | OriginEdPublic[32]
| IssuerMembershipRevision:u64 | Sequence:u64 | Issued:u64
| NotBefore:u64 | Expires:u64 | BodyLen:u16 | Body | Signature[64]
```

OriginEdPublic就是Issuer，无第二个隐含签发者；IssuerMembershipRevision属于该Origin派生的M5 NodeID。固定prefix111B，签名64B，Body 1..625B，总长176..800B。签名输入为ASCII `mesh-m6-object-v1\0` + prefix + Body；ObjectID为BLAKE3(`mesh-m6-object-id-v1\0` + 完整签名字节)，32B。类型在签名内域隔离。Magic固定v1，未知版本/kind、尾字节、溢出、零网络/公钥/sequence、空body、长度错均拒绝。Kind定义：1 Policy、2 ServiceDefinition、3 ServiceInstance、4 GuestGrant、5 Revocation、6 ExposureLease、7 GuestConsent。

除GuestConsent要求IssuerMembershipRevision=0外，其余对象要求非零且与验证时当前M5成员revision一致。Issuer旧revision的ALLOW/Grant/发布记录不能因正式成员撤销再授权而复活；普通续期涉及新revision时须重签新对象。曾在有效成员状态下接纳的DENY/REVOKE保留负向水位，不能因其签发者离线/过期自动恢复旧允许。未知/已撤销签发者的新对象不受理。

Issued/NotBefore非零，Expires大于两者；Policy永久项/Revocation用u64::MAX显式表示无期限，其他kind禁止永久。接收要求Issued<=wall+5、NotBefore<=wall<Expires。只有完成签名、主体资格和类型语义验证才锚定单调期限；重复不续期，已观察到失效不可因回拨复活。ServiceInstance最长30秒；Definition最长3600秒；Guest/Exposure/Consent默认900秒、最长86400秒，且Consent不晚于Grant；实际许可/签发者有效性可更短。

Codec的decode/签名验证只是字节/密码学验证，不等于FullMember资格、PoP、资源或策略授权。接口必须将这点写进文档，不能返回名为AuthorizedMember的结果。

### 3. Policy DAG：因果父引用、冲突拒绝、撤销优先

PolicyKey固定52B：`ResourceKind:u8 | ResourceID[16] | SubjectKind:u8 | SubjectID[32] | Action:u8 | Direction:u8`。

- ResourceKind：1 Service、2 GuestLocalService、3 Exposure、4 NetworkScope；NetworkScope ID全零，其余非零。GuestLocalService的ResourceID是BLAKE3(`mesh-guest-service-id-v1\0` || NetworkID || GuestID || LocalServiceID[16])前16B，绑定Guest域，不进入普通Registry；碰撞拒绝。其ACL subject是获准主动连接的Member（或AllFullMembers），不能用Guest subject丢掉发起成员身份。
- SubjectKind：1 FullMember、2 Guest、3 AllFullMembers、4 AllGuests、5 ExternalClients；组的SubjectID全零，具体主体非零。具体Guest规则优先于组规则仍不能覆盖任何适用DENY。
- Action：1 CONNECT_TCP、2 EXPOSE_TCP、3 RECEIVE_TCP、4 ISSUE_GUEST_GRANT。
- Direction：0 administration（仅NetworkScope/AllGuests/ISSUE_GUEST_GRANT生命周期key）、1 member_to_member、2 guest_to_member、3 member_to_guest、4 external_to_service。其它资源/动作组合不能用administration绕过方向。
- Body：`PolicyKey[52] | Effect:u8(1 ALLOW/2 DENY/3 REVOKE) | ParentCount:u8(0..16) | ParentObjectIDs[count][32]`。父ID非零、字典序严格递增、同一PolicyKey；最大566B。

每个事件均不可变，父引用形成有界DAG，不用墙钟LWW；签发序号来自持久MSQ1租约，只保证本签发者不重号，不用跨资源全局接收高水位误丢乱序撤销。同一签发者同seq异文是冲突，持久化冲突标记并拒绝相关新增访问。

根为无父事件。Frontier是已知未被其它有效事件因果覆盖的头集合。有效ALLOW必须祖先完整、签发者当前有效、未过期，且该key的frontier只有一个经验证头；多个并发头即POLICY_CONFLICT并拒绝。任何适用DENY/REVOKE优先，即使其祖先尚待获取也立即阻断；未知父的ALLOW只暂存、不授权。不相交key独立合并。新有效FullMember可签署引用所有已知frontier的合并ALLOW显式恢复；超过16头时分批合并，未覆盖的头继续使访问拒绝。收到未覆盖的旧分支会重新冲突/拒绝，而不是静默挑宽松分支。

当前头执行当前成员revision/时效检查；祖先只做签名、网络、原受理或历史成员证明和DAG结构检查，不要求祖先签发者现在仍有效，否则续期后无法合并旧头。历史父对象不能独立作为新授权/负向头：只接受当前有效子事件明确引用且本地尚缺的ObjectID，校验同PolicyKey和原issuer签名，并要求原MTK1的network相同、claims.subject==OriginEdPublic（subject是公钥，不是NodeID）、claims.revision==IssuerMembershipRevision且!revoked，按固定Authority集合验签并验证Issued落在原票据窗口；这个证明不准入M5成员。只有作为该子事件祖先解析，不给过期/已撤销主体新增操作权。已在本地受理的祖先随store保存原公开票据/provenance，不依赖当前M5缓存仍持有旧版本。缺父/伪父/跨key/循环/超预算均不授权；当前子事件在完整验证前仍pending。

一旦头到期或签发者失效，保留其事件/floor，不回落祖先ALLOW；有旧允许被当前撤销覆盖时，重放旧字节仍是祖先，不成为新头。允许显式新合并授权，但不得将旧签名自动重新提升为新事件。分区下未知撤销不能瞬时生效；每次新连接和续租重验当前可知策略，短期Guest/Exposure限制未知撤销窗口。

已有FullMember↔FullMember直接L3访问仍由M5 Trust/Path ACL裁决，不套M6默认拒绝。新Service连接需服务发布有效，并满足M5 DATA/Path权限；没有M6显式限制时FullMember服务访问继承该权限。Guest/External始终默认拒绝，必须同时满足明确ALLOW、Grant/Lease；新冲突/失效的已存在策略key不得通过“当作缺省”绕过。

### 3a. 规范PolicyKey与绑定查找

下表列出PolicyHead/GuestEpoch的精确六元组（ID零值须是规范全零），不由实现猜测：

| 用途 | ResourceKind / ResourceID | SubjectKind / SubjectID | Action | Direction |
|---|---|---|---|---|
| GuestEpoch | NetworkScope / zero16 | AllGuests / zero32 | ISSUE_GUEST_GRANT | administration(0) |
| Guest→Member cap | Service / ServiceID | Guest / 派生GuestID | CONNECT_TCP | guest_to_member(2) |
| Member→Guest cap | GuestLocalService / 派生GuestLocalResourceID | FullMember / cap.MemberID | CONNECT_TCP | member_to_guest(3) |
| ExposureLease.PolicyHead | Service / lease.ServiceID | ExternalClients / zero32 | CONNECT_TCP | external_to_service(4) |
| Exposure创建的附加管理限制 | Exposure / ExposureID | FullMember / lease.Origin NodeID | EXPOSE_TCP | external_to_service(4) |
| 普通成员Service | Service / ServiceID | FullMember / 发起MemberID | CONNECT_TCP | member_to_member(1) |

前述具体Guest/FullMember key可有对应AllGuests/AllFullMembers组key（其SubjectID为zero32）。查找规则固定：先检查所有适用具体/组key，存在DENY/REVOKE/冲突/已失效头即拒绝；正向绑定优先用已存在的具体key，否则用组key；不存在者不凭空产生头。Grant cap中的PolicyHead必须等于这样选出的唯一ALLOW头，且该头的全部key字段匹配表，不能拿无关允许记录替代。Guest/External在两者皆无时拒绝。普通FullMember Service在两者皆无时才继承原M5权限；已存在但失效的key不得当作不存在。

Exposure仍须显式本地配置、当前FullMember创建和有效lease；EXPOSE_TCP管理key缺省继承该成员管理权，但其显式负向决定拒绝，即使另有External CONNECT允许。RECEIVE_TCP只作同Service、接收主体、相同业务Direction的附加接收限制（GuestLocal接收主体为Guest，普通Service接收主体为目标Member）；缺省不代替Grant/Consent，显式负向决定拒绝。未列出的资源/主体/动作/方向组合不授权，尤其不能让administration用于TCP连接。

GuestLocalResourceID依Grant GuestID和Consent的LocalServiceID重新派生，MemberID/TargetPort/方向还必须匹配该cap和本地Consent；任一缺失均拒绝。GlobalEpoch只使用表中唯一administration key；紧急撤销使用该key的Policy REVOKE，不再存在一个独立且无法合并的AllGuests Revocation对象。

### 4. Service所有权、发布与冲突

ServiceID为BLAKE3(`mesh-service-id-v1\0` || NetworkID || OwnerPublic || NamespaceKey[16])前16B，自认证所有权，不用收到顺序抢占名称。

ServiceDefinition Body：`ServiceID[16] | NamespaceKey[16] | VirtualPort:u16 | DelegateCount:u8(1..8) | (PublisherNodeID[32], TargetPort:u16)[count]`。委托tuple严格排序且唯一，port非零。Owner只能重签自己的定义；不隐式转让。Owner丢失/撤销使服务不可用；新Owner需新ServiceID和显式VIP重绑定。任何FullMember可用ACL禁止访问，但不能伪造Owner修改后端。

ServiceInstance Body：`ServiceID[16] | InstanceID[16] | DefinitionObjectID[32] | TargetNodeID[32] | TargetPort:u16 | Weight:u16`，100B。v1 Weight固定1，拒绝其它值而非假称已做加权。Publisher须是当前成员、匹配Definition委托tuple，TargetNodeID必须等于Publisher NodeID（v1只发布自己后端）；不得借合法发布权把Guest引到任意他人端口。逻辑key为(ServiceID,Publisher,InstanceID)，按自身seq替换，较低拒绝，同seq异文冲突；同票不续租。Definition更新后旧hash的实例不可被选择，须显式重新发布。

发布者/Owner撤销、lease到期、授权变化都使新连接不可选；实例声明不是健康证明。本地TCP探测仅在调用者有访问权限时执行，限速/并发/超时；不能以远端健康自报覆盖本地失败。服务/VIP冲突失败关闭，不静默改指其它Service。VIP不加第二个可变声明源：由ServiceID确定式派生，IPv4为198.18.0.0/16拼接ServiceID最后16位，IPv6为fd6e:6d36::/96拼接ServiceID最后32位，均仅在owned namespace中使用/32或/128。不同ServiceID派生同地址、与NodeIP冲突或已有绑定不匹配则VIP_CONFLICT，不能自动换地址；新Owner需新ServiceID，显式配置切换到新派生VIP/Port。

### 5. Grant、撤销、Consent与Exposure字节布局

GuestGrant Body：`GuestPublic[32] | GuestID[32] | Nonce[16] | GuestEpoch[32] | ConnectionLimit:u16 | RateBytesPerSecond:u32 | ByteBudget:u64 | Flags:u8 | CapabilityCount:u8 | Capabilities[]`。

GuestID字段必须与NetworkID/GuestPublic派生值逐字节相等，否则整对象拒收；查找、配额和撤销全部使用派生值，不信任自报别名。Flags必须0，明确无admin/full-membership/gossip/transit权限。ConnectionLimit 1..16，Rate非零，ByteBudget非零；CapabilityCount必须1..=4，且ConnectionLimit>=CapabilityCount，否则结构拒绝；Body长度必须恰为128+85*count（213..468B），先验证count再分配/除法。按完整字节排序/唯一。每条85B：`ResourceKind:u8 | ResourceID[16] | MemberID[32] | TargetPort:u16 | Action:u8 | Direction:u8 | PolicyHead[32]`。只允许具体Service/GuestLocalService、具体成员和端口。每条分别引用当前已解决策略头，避免撤销一个方向误取消另一方向。GuestEpoch必须**等于**固定NetworkScope/AllGuests/ISSUE_GUEST_GRANT/administration key的当前唯一有效ALLOW头ObjectID，不接受仅是祖先；每条capability的PolicyHead也必须**等于**该精确key的当前唯一有效头，不能只判祖先。换头使相应绑定失效，须新签；单条capability换头不取消其它未换头方向。紧急撤销后新epoch不复活旧Grant，须新签。GrantID即ObjectID，Grant+当前ACL两者必须允许。Grant的基础有效性只检查签名/网络/issuer revision/时间/epoch/整Grant撤销；逐cap的PolicyHead匹配在使用该cap时检查，不因另一条cap失效把整个Grant判无效。

Revocation Body：`TargetKind:u8 | TargetObjectOrPrincipalID[32]`。TargetKind：1 GrantID、2 GuestID、3 ExposureID（前16B为ID、后16B零）、4保留且拒绝（紧急AllGuests撤销使用固定网络epoch PolicyKey上的Policy REVOKE）、5 ServiceInstanceObjectID、6 ServiceDefinitionObjectID。1..3由任一有效FullMember签署；5须目标publisher或Owner；6须Owner。Policy事件本身不按ObjectID删除，使用同key的Policy REVOKE/合并覆盖，防止删头回落旧允许。撤销tombstone不驱逐；重新授权需新对象，不能删除tombstone重放旧字节。GuestID整主体撤销使该临时GuestID永久退役，重新加入须新临时公钥/GuestID和新Grant；ExposureID撤销也须新ID重新创建。紧急AllGuests撤销是该固定epoch PolicyKey上的Policy REVOKE，恢复需有效FullMember引用撤销头合并ALLOW，产生不同的新epoch与新Grant，不能清标记恢复旧会话。

GuestConsent Body：`GrantID[32] | GuestLocalServiceID[16] | MemberID[32] | TargetPort:u16 | ConsentRevision:u64 | MappingNonce[16]`，106B。Origin必须等于该Grant GuestPublic，只有Guest可签，不能走成员Gossip入口。Guest本机配置显式把LocalServiceID映射到127.0.0.1或::1的相同端口，默认无映射；无Consent、不同成员/方向/端口、旧revision/nonce均拒绝。Consent撤销/到期关闭对应连接；Grant不授权任意本地端口。

ExposureLease Body：`ExposureID[16] | ServiceID[16] | ListenFamily:u8 | ListenAddress[16] | ListenPort:u16 | SourceCount:u8(0..4) | (Family:u8,Address[16],PrefixBits:u8)[count] | ConnectionLimit:u16 | RateBytesPerSecond:u32 | PolicyHead[32] | Flags:u8`。IPv4前12B零，CIDR规范化、严格排序/唯一。Flags bit0显式公网绑定，bit1强制关闭既有临时连接且必须1，其余拒绝。默认loopback；非loopback须显式bit0、有效本地测试许可或未来生产许可、可核验来源/接口/租期/配额。RealNetworkTest中SourceCount必须非零；监听只到固定ServiceID。随机端口/IP来源不作为强身份。敏感服务必须后端原生认证，TLS/SSH原样透传、不在Edge终止。

### 6. 承载、资源与持久性

计划新增MCTL 0x13：Envelope.header.message_type=0x13（code不在Payload重复编码）；Payload精确为`ObjectLen:u16 | M6R1[ObjectLen] | ExtensionsLen:u16 | TLVs[ExtensionsLen]`。ObjectLen等于完整M6R1长度176..800，800不包含长度字段或扩展尾；整段Payload在v1所有承载上均<=989B，因此最大对象时扩展最多185B，同时遵守既有32扩展/1024B全局上限、严格排序和未知critical拒绝。扩展不得承载额外授权；0x8007只允许SIGNAL1/step1上下文，不能出现在ServiceObject/ACK/其它消息。无自动ACK，走现有已认证FullMember直邻、Cookie/CONTROL验签/replay、限速和有界Gossip。未知旧对端按未知code拒绝；用Node能力位1<<16宣告M6，仅向已验证宣告支持的成员发送。0x10不获得任何M6 Registry写权限。

0x13唯一新的可选critical TLV为0x8008 HistoricalMembershipProof，value恰为189B原MTK1，仅在Policy对象历史父响应上使用；对应Payload字段historical_ticket。codec只验证形状，运行时还须本地pending父hash匹配、原Authority签名/网络/Origin/revision/Issued窗口，以及该对象只作已签子事件祖先。它不是额外正向授权，不得传入M5 admit_member_ticket，不得刷新成员/对象期限。最大Policy741B+长度4B+TLV193B=938B，仍<=989。其它消息上的0x8008拒绝；无该扩展的普通ServiceObject保留空ExtensionsLen。未来新扩展仍需ADR。

计划关键TLV0x8007 `GuestGrant` 只在M6明确启用的SIGNAL1接纳支路使用；先原Cookie/准入额度，再验证Grant/当前成员签发权/ACL和Guest外层签名持钥证明，才分配受限握手。检查总帧预算，不能容纳时仅允许已有可靠受控TCP承载，不静默超UDP预算或减签名检查。Guest无权发0x13/0x12普通Gossip。未知关键TLV旧节点拒绝，不退回普通成员。

v1上限：64服务定义、256实例（每服务16）、1024签名策略事件（每PolicyKey最多128个，包含已过期/冲突/水位，不GC）、32活Guest/256保留Grant槽、1024 Consent floor槽、1024不可驱逐撤销事实槽（跨世代重签证明也占槽）、16 Exposure、64活代理连接（每入口16）、64传播队列、每对象32次扇出/秒、全局32控制对象/秒。旧M5预算继续独立有效。M6预留16MiB协议/代理缓冲预算，连接双向buffer每侧16KiB；实际RSS/CPU另测，不由静态预算冒称证明。无效/未认证输入不得占持久槽；有效负向决定遇无法保存/容量耗尽，持久标记M6策略不可用并停止M6新访问和临时连接，不能忽略撤销后继续允许。M5既有L3不因此被改成Guest权限。

独立M6 store，不能改MSF1。复用0600/O_NOFOLLOW/UID/锁/先sync后发布、双slot且任一损坏拒绝的模式；固定上限，不动态扩盘。最小持久事实与恢复接口在下节冻结，具体slot字节由M6-01存储ADR冻结后再实现；不能让落盘实现自行改变本篇授权事实。MSQ1格式的独立`m6.sequence`用于M6内部对象签发，旧CONTROL继续自己的journal；新签名域不同，不混用接收高水位。不能新建内存计数器逃避崩溃/重启。Guest默认每次新临时密钥；若明确持久身份则同样配对journal/floor，缺失不得重置。所有私钥只进受保护角色文件或本机内存，审计只记公开对象hash/判定/资源，不记业务内容。

### 6a. 最小持久事实、恢复和例行成员续期

每个M6 store绑定NetworkID/本地Owner/格式版本。必须持久化：全部已受理Policy对象及父引用（包括过期/缺父/冲突）；各issuer+类型+逻辑key的最高已知seq/同seq内容指纹（Policy允许未知旧父按上述历史依赖路径补齐，不能用全局max误丢其DAG边）；适用DENY/REVOKE和失效floor；各Service定义/实例最新对象及高水位/拒绝标志；GrantID/GuestID/网络GuestEpoch撤销；ConsentRevision/nonce及其失效floor；ExposureID最新对象及关闭决定；容量耗尽的M6不可用标志。普通租约对象更新可替换同逻辑key旧payload，但不能丢seq/revocation floor；Policy DAG祖先不GC。总持久逻辑槽4096，按前述各表上限分区检查，负向状态无法保存时另有固定header标志使M6全拒绝，不回退允许。

初始化必须是显式本地动作，且`m6.sequence`和M6 store同时新建；普通启动缺任何一个返回M6_STATE_REQUIRED，配对不一致返回M6_STATE_PAIR_MISMATCH，不按旧身份静默重置。首次启用允许旧M5状态已存在，不改变其MSQ1/MSF1。持久提交后才公开新权限；I/O/sync失败poison并终止M6授权。恢复时重新校验文件/双slot、签名/网络/类型、父引用/floor/冲突和当前M5资格，过期/denied/pending都不恢复正向权限；重新Cookie/Noise/READY并逐连接重验Grant/ACL/Consent，绝不恢复旧活Session/Label/Counter。曾受理的负向状态即使其Origin现在不再有效也保留；只能由引用该DENY的后续有效合并显式覆盖。存储校验不承诺抵抗本地管理员重写/恶意磁盘回滚。

M5成员revision续期会退休旧认证上下文，这是原语义，不承诺M6零停顿续租。冻结顺序：新Authority Ticket经M5验证/PoP/提交生效 → 当前FullMember以新revision重签Policy successor（引用当前全部相关头，包括旧ALLOW/DENY） → 重签Definition → 发布引用新定义的Instances → 以当前精确PolicyHead/Epoch重签Grant/Exposure/Consent。不得提前把未来revision当当前成员，不得自动引用不全的旧ALLOW续签；持有明确本地期望配置的服务可自动重新发布，Guest/外部授权变更必须满足当前策略。旧revision权限立即失效，重建完成前保守拒绝，这是明确可用性代价。

已经受理的负向事实不能因原签发者续期而停止传播：仍有效的FullMember见证可按自己的当前revision重新签发等效Policy DENY/REVOKE（引用已知旧头，历史父依前述证明解析）或其有权限签发的Guest/Exposure撤销，保留原floor且只在旧传播凭据失效/世代变化时刷新，不每tick无限制造新事件。ServiceOwner专属撤销仍须Owner权限；旧Definition/Instance自身revision已失效时不会继续提供服务。若没有任何可达的当前成员保存撤销见证，只能依赖短期凭据失效边界，不能承诺跨分区瞬时撤销。

每PolicyKey128事件和全局1024事件是硬的v1运行预算，每次重签/合并都消耗预算；不能以租约到期抹水位腾空间。运行时公开剩余预算，在达到上限前报告需要受审计checkpoint/新版本迁移；当前版本满即拒绝而不是无限运行承诺。Consent floor逻辑key绑定GrantID+cap索引，未列入Grant的LocalService/成员/端口在分配槽前拒绝；接受Grant时预留其最多4个floor槽，任何floor无法保存必须拒绝M6授权。上述表上限合计3664槽，低于全局4096，不能靠超额驱逐已撤销状态。验收用定向单测模拟多次revision续期、父不全、旧签名重放以及达到每key/总上限，不用物理故障重跑推算长期寿命。

### 7. TCP VIP与Guest数据通路

VIP使用专属owned namespace中的/32、/128和现有TUN，不改宿主普通网卡/默认路由。普通应用须真实连接VIP:Port，localhost-only代用品独立标记，不能过VIP Gate。配置拒绝VIP与NodeIP/已有Service冲突或将backend解析回VIP造成环路。

复用std TCP socket与内核TCP，不引入新用户态TCP栈；accept后Round Robin选本地健康且授权的实例，连接固定后端；经现有M5 NodeIP/TUN/E2E Session/Path连接Backend。健康间隔1s、超时500ms、最多4个并行probe/global16次每秒；失败后新连接选其它健康实例，不迁移既有连接。connect超时3s、idle30s，半关闭传播FIN，RST/超时释放双向资源；已转发字节不重试到其它backend。

Guest也是同一Rust程序的独立模式。v1选择**受限owned namespace/TUN加本地TCP Connector**，复用真实内核TCP与既有Noise/IP DATA，而非把自造字节流塞入原DATA（Session严格validate_ip）。可使用已有user-namespace helper；环境需要额外CAP时如实报告，不安装VPN系统服务。无特权纯用户态TCP栈不是本轮必要目标。

GuestHandshake可以内部复用既有证书的7200秒crypto窗口，但这不是授权期限；Guest包装器每次handshake读写/finish、Path、新连接与数据交付都检查Grant/Consent/测试许可/成员资格的最短有效deadline，Session重钥仍遵守原3600秒/Counter阈值。不得因为证书尚有效继续使用过期Grant，不为缩短证书而改既有Noise payload/prologue。

同一Guest crypto身份只允许一个活Grant上下文；切换Grant必须退休旧会话，多个不同Guest彼此独立。为不依赖跨节点全局计数共识，Grant ConnectionLimit>=CapabilityCount，额度按规范排序cap的索引确定性拆分：q=Limit/count，前Limit%count条再加1；各cap只在其指定Member endpoint执行此上限，总分配不超Limit。全局/入口上限可进一步拒绝。每条cap绑定独立虚拟目的IP/端口映射，不能让多个策略资源共享无法区分的Guest五元组而选择更宽松授权；回复只匹配既有流。方向撤销对应cap的连接，不销毁另一方向仍有效的cap。

Guest端IP/Label是会话内的受限leaf映射，不发布普通Node/Link/路由；正式成员图仅含FullMember。成员依据Grant创建特定Guest endpoint到特定成员的Path；必要时利用已有成员Relay，但Guest自身绝不能Transit。所有Label由既有唯一分配器拥有，不能另起冲突池。Guest证书验证投影只允许该Grant的endpoint/有限路径；控制分发按主体类型白名单，普通成员API永远不拿Guest投影授权。

Guest→Member的E2E Noise endpoint必须是实际服务目标Member；Member→Guest endpoint是Guest，Relay只转发密文，不能以Edge解密再加密冒充同一E2E。两侧执行Guest-only IP/TCP预过滤，但安全边界必须在正式成员的入向leaf endpoint（不能信任Guest自检）；过滤位于Session认证/解密之后、TUN写入与新流建立之前，不修改原Session::validate_ip。每个新TCP SYN在路径/端口建立前检查方向、Grant、当前ACL、member资格、配额和Guest本地Consent；回包仅归属于已允许五元组，不能当作反向新连接授权。禁止IPv4分片/IPv6扩展头规避端口ACL；本轮Guest只接纳完整无片TCP，解析失败拒绝。已有M5普通L3语义不变。

临时Guest/Exposure在本机已知撤销/到期后1000ms内停止新连接并shutdown既有连接，回收路径/映射；用真实时钟测试，不承诺分区远端瞬时知道。每Guest独立计数和撤销，单方向撤销只关闭该方向授权所建连接。全局64活代理连接和每入口16为更严格的最终上限，Grant额度不是容量预留，超额在创建后端连接前拒绝。

### 8. 原生网络测试许可与证伪

保留PUBLIC_DEPLOYMENT_ALLOWED=false、旧ControlledPublic默认硬关闭。新增**显式宿主能力许可**，不能只选enum即开启：受保护本地permit绑定NetworkID、当前源码/审查hash、四台允许机器的公开身份、实际物理接口/地址、Bootstrap/Edge endpoint、端口/来源、预算和不超过900秒截止时间；构造Node/Manager/TLS/拨号必须同一许可，公共poll/send/connect入口重验截止并关闭到期监听。网络输入不能生成此许可；不开机默认监听公网。

本地permit格式固定为最多64KiB的UTF-8 JSON，未知字段/重复键/NaN/错类型拒绝。必需字段：version=1、purpose=real_network_test、network_id、local_node_id、source_manifest_sha256、review_sha256、operator_authorization_sha256、created_at、expires_at（1..900秒间隔）、hosts（最多4，来自四台授权机器的名称/公钥/网络组）、interfaces（精确物理网卡及地址）、allowed_endpoints（至多512个已知tuple或由授权观测确认的NAT tuple）、listeners（精确协议/地址/端口/来源）、max_connections<=64、max_bytes_per_second<=16777216、control_objects_per_second<=32、cleanup_id。所有ID/hash为固定小写hex、时间/计数为精确整数而非bool。只从owned regular 0600/no-follow本地文件加载；网络消息不能创建或放宽permit。构造时核对源码/审查hash、期限、local身份、四机集合；before-bind/dial/send/poll再次检查适用tuple/接口和最短deadline。新NAT映射只有四台已授权机器的实际观测/持钥认证与登记能加入，不能因任意Gossip Hint向未知第三方试探。地址证明不足就不发包而非猜测扫描。

许可授权真实测试，不冒充生产Go。地址范围只是筛选，最终用实际socket、route-get、物理接口抓包、Tailnet五元组排除及负对照判断；不能只凭100.x地址数值判Tailnet（CGNAT可能真实）。现有Tailscale/WireGuard/GRE只作管理，不为Mesh业务提供旁路。失败的候选有界冷却/打洞/原生TCP回退/Relay，不要求初始直连；手动SSH下发Peer候选只能计OOB组件，不能计自治Bootstrap。

运行前登记本机/work/30/31角色和网络组（30/31同网）、具体待用端口；默认UDP47817/47819，必要TCP与Exposure端口逐次登记，不碰47818。仅向已授权机器/其真实映射地址发送，不扫网；来源限制/限速/期限/自动清理不可省。抓包只留被测五元组，运维SSH可能经过tailscale0但不能计业务。固定10轮故障循环，隔离真实Underlay后业务必须失败或经已验证原生备用恢复，不关闭管理通道。每轮记录后端/Path/字节摘要、恢复与清理；不由10次估计生产P99。

N01/N05/N06不足只能BLOCKED，原始FAIL保留；全量适用M4/M5/G-S0/G-S1、当前workspace及指定fuzz/ASan按阶段实际执行，不能仅因源码未改而全免。历史M5 Tailnet物理十轮不为交接/文档重跑，不冒充原生数据。

## Alternatives considered

- 墙钟LWW结构最小且容易复制，但并发旧ALLOW可能覆盖撤销；选有界因果DAG与冲突拒绝。代价是分区可用性较低、缺父需同步、达到容量需显式维护而非偷偷GC。
- 直接复用MTK1 revision/MSF1可少一份存储，却把ACL更新变成成员重新授权，且破坏旧布局；采用新对象/新store，保留M5身份语义。
- Guest进入普通Members后逐个加deny检查便于复用，但一个漏检就可能获得Gossip/Transit/admin；选单独授权上下文，只在受限路径中投影已验证公钥。
- Guest自造可靠字节流或新用户态TCP栈可以免TUN，但现有DATA只承载IP，另造流控/重传/半关闭扩大风险；v1复用owned TUN/内核TCP。未来确有无namespace平台需求时单独评审，不谎称本轮已支持。
- 仅localhost Forwarder无需VIP资源管理，但无法交付真实VIP；选择测试owned namespace的真实地址，避免污染宿主。
- 裸探针预先成功和Tailnet Underlay都易于得到绿色连通，却分别排除了穿透目标和违反原生要求；选择真实Mesh路径验证，保持失败证据。

## Verification

M6-00：本篇所有新增对象/权限/状态/预算有明确接口，wire/signature与关键布局Golden Vectors、未知版本/长度/签名/域/类型负例通过，独立审查P0/P1清零后冻结。Codec PASS不等于权限/Guest/服务实现。

M6-01～05：按A01～A16逐项验证，包括两管理员、未知/Guest同字段拒绝、并发头顺序无关、旧允许重放、重启floor、发布委托、20连接RR、故障新连、字节摘要/FIN/RST/背压、唯一Service Exposure、双向独立撤销和Consent。M6-06：N01～N09、资源/性能数据、独立安全审查、原始命令/日志与执行source/binary/helper hash对应，最终聚合负测和清理。未实施/未测不能用此ADR宣称PASS。

## Consequences

任何适用DENY均保留到有效合并显式覆盖，恶意但仍有效的FullMember可造成拒绝服务，这是全员管理员信任模型的可用性代价。因果事件与tombstone不GC使长期运行达到固定容量时会拒绝；VIP派生也可能碰撞，拒绝后须新NamespaceKey/ServiceID而非隐式改址，不保证64个任意ServiceID都可同时映射。上述均为v1明确限制，后续须以持久checkpoint及抗重放证明单独迁移。受限Guest集成触及认证与Path共享接缝，需要父独占这些文件、独立权限提升审查，不能因组件易写而绕过。公网可达入口/上游条件尚未由裸探针确定，后续实际Mesh与路径观测裁决；授权不等于自然保证任意网络可穿透。没有生产PKI、恶意磁盘回滚或已入侵FullMember隔离承诺。


## M6-00 实际冻结证据

独立收口FREEZE_READY，P0/P1=0，见[报告](../evidence/m6-00/independent-review-closure.md)。[通用对象/承载与默认关闭候选](../evidence/m6-00/codec-candidate.json)执行core lib130、wire51、mesh-lab lib195普通通过（6 ignored本轮未执行），格式/check/Clippy/Ruff通过，10份实际签名Golden Vector另经OpenSSL验证。业务Policy/Registry/Guest和原生Mesh Gate尚未通过，不能从codec推导其PASS。

0x13默认关闭在原外层验签/额度之后、replay/响应/转发之前，不产生M6正向状态；重复报文仍受签名/邻居预算限制。未来显式开启必须先恢复M6持久seq/floor/Policy状态并按对象时效/revision/冲突重验，不能将此前未受理帧当已授权，也不能仅靠外层replay防旧权限复活。0x8008与0x8006是不同的枚举字段/分发支路，historical_ticket不能进入admit_member_ticket。
