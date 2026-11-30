# 平权策略、服务、TCP VIP 与受限 Guest

本篇定义独立签名对象、策略 DAG、服务与 VIP、Guest 授权与承载的字节和接口。字节与签名正确本身不构成权限判定，也不表示 Guest 或服务已经可用。

## 问题

成员平面已提供身份、撤销、Gossip、邻接、E2E Noise 与 Path，但不含服务所有权、多管理员策略、Guest 能力与 TCP VIP。已有 0x10 ServiceAnnounce 只是旧通告 codec，不含本层授权；MTK1 revision 是正式成员授权世代，不能充当 ACL 修订。这些能力需在不改变 DATA/Noise/Label/HopAuth 安全边界的前提下定义，并能在真实网络上验证，而不是要求 NAT 后的节点预先直连。

成员身份、序号与持久 floor 由既有成员身份与租约规范约束，Path、认证重入、健康、双栈与握手竞态由既有路径与传输规范约束。新增对象不扩写既有签名对象 kind、不重新解释 0x10 或 0x12、不改变 MSQ1/MSF1 布局。

§3 的 frontier 与历史依赖规则：历史父对象只作为当前有效子事件的祖先解析，不单独授权；字节与签名 ABI 固定不变。

## 决定

### 1. 主体、权力和信任边界

- FullMember 是已完成 PoP 验证、当前 Ticket 有效且未被撤销的正式成员；不是收到公钥、Hint、Ticket 缓存或 Noise 成功即可认定。所有有效 FullMember（包括 Relay-only 角色）可管理 ACL 与 Guest 授权；其 DATA/Relay 能力仍受原 Ticket 约束。
- Guest 是单 NetworkID 内、绑定临时 Ed25519 公钥的受限主体。GuestID 为 BLAKE3(`mesh-guest-id-v1\0` || NetworkID || GuestPublic)，32B。Guest 的 Noise crypto NodeID 仍按既有 identity::node_id 派生，二者不可混用。
- Guest 不进入正式 Members 或 Node 的普通 Trust/Gossip/规划图。可为已验 Grant 创建仅供握手与指定 Path 使用的临时证书验证投影，以复用现有 Handshake。类型隔离固定：`VerifiedGuestContext` 只能由完整授权检查产生；`GuestHandshake` 内部私有持有 Handshake 及其两端证书投影，`GuestSession` 私有持有 Session 及 Grant/方向/期限；无 Deref/From/Into/公开 getter 返回 Trust、Handshake 或 Session，并以编译期检查保证普通 API 拒绝 Guest 上下文。即使内部为复用 crypto 而标记 data=true，也不是正式成员事实。只有 Guest 专用构造器接受该上下文，普通 Node/Path/Gossip API 不接受 GuestContext；不得将投影传入普通成员准入或权限判断，也不得由 Noise 成功反向建立 FullMember。接收入口产生明确的 Member/Guest 授权上下文，未知主体不产生上下文。
- ExternalClient 无 Mesh 身份，只能进入明确 ExposureLease 指定服务；后端自行认证。管理员可以改 ACL，不等于可接管 Service 所有权，也不等于可晋升 Guest 为成员。
- 已被入侵但仍有效的 FullMember 拥有管理员权力，无法承诺抵消其合法签署的恶意策略。签名与资源预算防伪造/无界资源，不提供多管理员共识或分区瞬时撤销。

### 2. 签名对象格式（大端整数）

独立对象以 `M6R1` 为 Magic，不改变 MTK1：

```text
Magic[4]="M6R1" | Kind:u8 | NetworkID[32] | OriginEdPublic[32]
| IssuerMembershipRevision:u64 | Sequence:u64 | Issued:u64
| NotBefore:u64 | Expires:u64 | BodyLen:u16 | Body | Signature[64]
```

OriginEdPublic 就是 Issuer，无第二个隐含签发者；IssuerMembershipRevision 属于该 Origin 派生的成员 NodeID。固定 prefix111B，签名 64B，Body 1..625B，总长 176..800B。签名输入为 ASCII `mesh-m6-object-v1\0` + prefix + Body；ObjectID 为 BLAKE3(`mesh-m6-object-id-v1\0` + 完整签名字节)，32B。类型在签名域内隔离。Magic 固定 v1，未知版本/kind、尾字节、溢出、零网络/公钥/sequence、空 body、长度错均拒绝。Kind 定义：1 Policy、2 ServiceDefinition、3 ServiceInstance、4 GuestGrant、5 Revocation、6 ExposureLease、7 GuestConsent。

除 GuestConsent 要求 IssuerMembershipRevision=0 外，其余对象要求非零且与验证时当前成员 revision 一致。旧 revision 的 ALLOW/Grant/发布记录不能因正式成员撤销再授权而复活；普通续期涉及新 revision 时须重签新对象。曾在有效成员状态下接纳的 DENY/REVOKE 保留负向水位，不能因其签发者离线/过期自动恢复旧允许。未知/已撤销签发者的新对象不受理。

Issued/NotBefore 非零，Expires 大于两者；Policy 永久项/Revocation 用 u64::MAX 显式表示无期限，其它 kind 禁止永久。接收要求 Issued<=wall+5、NotBefore<=wall<Expires。只有完成签名、主体资格和类型语义验证才锚定单调期限；重复不续期，已观察到失效不可因回拨复活。ServiceInstance 最长 30 秒；Definition 最长 3600 秒；Guest/Exposure/Consent 默认 900 秒、最长 86400 秒，且 Consent 不晚于 Grant；实际许可/签发者有效性可更短。

Codec 的 decode/签名验证只是字节与密码学验证，不等于 FullMember 资格、PoP、资源或策略授权，因此不能返回名为 AuthorizedMember 的结果。

### 3. Policy DAG：因果父引用、冲突拒绝、撤销优先

PolicyKey 固定 52B：`ResourceKind:u8 | ResourceID[16] | SubjectKind:u8 | SubjectID[32] | Action:u8 | Direction:u8`。

- ResourceKind：1 Service、2 GuestLocalService、3 Exposure、4 NetworkScope；NetworkScope ID 全零，其余非零。GuestLocalService 的 ResourceID 是 BLAKE3(`mesh-guest-service-id-v1\0` || NetworkID || GuestID || LocalServiceID[16]) 前 16B，绑定 Guest 域，不进入普通 Registry；碰撞拒绝。其 ACL subject 是获准主动连接的 Member（或 AllFullMembers），不能用 Guest subject 丢掉发起成员身份。
- SubjectKind：1 FullMember、2 Guest、3 AllFullMembers、4 AllGuests、5 ExternalClients；组的 SubjectID 全零，具体主体非零。具体 Guest 规则优先于组规则，但仍不能覆盖任何适用 DENY。
- Action：1 CONNECT_TCP、2 EXPOSE_TCP、3 RECEIVE_TCP、4 ISSUE_GUEST_GRANT。
- Direction：0 administration（仅 NetworkScope/AllGuests/ISSUE_GUEST_GRANT 生命周期 key）、1 member_to_member、2 guest_to_member、3 member_to_guest、4 external_to_service。其它资源/动作组合不能用 administration 绕过方向。
- Body：`PolicyKey[52] | Effect:u8(1 ALLOW/2 DENY/3 REVOKE) | ParentCount:u8(0..16) | ParentObjectIDs[count][32]`。父 ID 非零、字典序严格递增、同一 PolicyKey；最大 566B。

每个对象事件均不可变，父引用形成有界 DAG，不用墙钟 LWW；签发序号来自持久 MSQ1 租约，只保证本签发者不重号，不用跨资源全局接收高水位误丢乱序撤销。同一签发者同 seq 异文是冲突，持久化冲突标记并拒绝相关新增访问。

根为无父事件。Frontier 是已知未被其它有效事件因果覆盖的头集合。有效 ALLOW 必须祖先完整、签发者当前有效、未过期，且该 key 的 frontier 只有一个经验证头；多个并发头即 POLICY_CONFLICT 并拒绝。任何适用 DENY/REVOKE 优先，即使其祖先尚待获取也立即阻断；未知父的 ALLOW 只暂存、不授权。不相交 key 独立合并。新有效 FullMember 可签署引用所有已知 frontier 的合并 ALLOW 显式恢复；超过 16 头时分批合并，未覆盖的头继续使访问拒绝。收到未覆盖的旧分支会重新冲突/拒绝，而不是静默挑宽松分支。

当前头执行当前成员 revision/时效检查；祖先只做签名、网络、原受理或历史成员证明和 DAG 结构检查，不要求祖先签发者现在仍有效，否则续期后无法合并旧头。历史父对象不能独立作为新授权/负向头：只接受当前有效子事件明确引用且本地尚缺的 ObjectID，校验同 PolicyKey 和原 issuer 签名，并要求原 MTK1 的 network 相同、claims.subject==OriginEdPublic（subject 是公钥，不是 NodeID）、claims.revision==IssuerMembershipRevision 且 !revoked，按固定 Authority 集合验签并验证 Issued 落在原票据窗口；这个证明不准入成员。只有作为该子事件祖先解析，不给过期/已撤销主体新增操作权。已在本地受理的祖先随存储保存原公开票据/provenance，不依赖当前成员缓存仍持有旧版本。缺父/伪父/跨 key/循环/超预算均不授权；当前子事件在完整验证前仍 pending。

一旦头到期或签发者失效，保留其事件/floor，不回落祖先 ALLOW；有旧允许被当前撤销覆盖时，重放旧字节仍是祖先，不成为新头。允许显式新合并授权，但不得将旧签名自动重新提升为新事件。分区下未知撤销不能瞬时生效；每次新连接和续租重验当前可知策略，短期 Guest/Exposure 限制未知撤销窗口。

已有 FullMember↔FullMember 直接 L3 访问仍由现有 Trust/Path ACL 裁决，不套用本层的默认拒绝。新 Service 连接需服务发布有效，并满足成员 DATA/Path 权限；没有本层显式限制时 FullMember 服务访问继承该权限。Guest/External 始终默认拒绝，必须同时满足明确 ALLOW、Grant/Lease；新冲突/失效的已存在策略 key 不得通过“当作缺省”绕过。

### 3a. 规范 PolicyKey 与绑定查找

下表列出 PolicyHead/GuestEpoch 的精确六元组（ID 零值须是规范全零），不由实现猜测：

| 用途 | ResourceKind / ResourceID | SubjectKind / SubjectID | Action | Direction |
|---|---|---|---|---|
| GuestEpoch | NetworkScope / zero16 | AllGuests / zero32 | ISSUE_GUEST_GRANT | administration(0) |
| Guest→Member cap | Service / ServiceID | Guest / 派生 GuestID | CONNECT_TCP | guest_to_member(2) |
| Member→Guest cap | GuestLocalService / 派生 GuestLocalResourceID | FullMember / cap.MemberID | CONNECT_TCP | member_to_guest(3) |
| ExposureLease.PolicyHead | Service / lease.ServiceID | ExternalClients / zero32 | CONNECT_TCP | external_to_service(4) |
| Exposure 创建的附加管理限制 | Exposure / ExposureID | FullMember / lease.Origin NodeID | EXPOSE_TCP | external_to_service(4) |
| 普通成员 Service | Service / ServiceID | FullMember / 发起 MemberID | CONNECT_TCP | member_to_member(1) |

前述具体 Guest/FullMember key 可有对应 AllGuests/AllFullMembers 组 key（其 SubjectID 为 zero32）。查找规则固定：先检查所有适用具体/组 key，存在 DENY/REVOKE/冲突/已失效头即拒绝；正向绑定优先用已存在的具体 key，否则用组 key；不存在者不凭空产生头。Grant cap 中的 PolicyHead 必须等于这样选出的唯一 ALLOW 头，且该头的全部 key 字段匹配表，不能拿无关允许记录替代。Guest/External 在两者皆无时拒绝。普通 FullMember Service 在两者皆无时才继承既有成员权限；已存在但失效的 key 不得当作不存在。

Exposure 仍须显式本地配置、当前 FullMember 创建和有效 lease；EXPOSE_TCP 管理 key 缺省继承该成员管理权，但其显式负向决定拒绝，即使另有 External CONNECT 允许。RECEIVE_TCP 只作同 Service、接收主体、相同业务 Direction 的附加接收限制（GuestLocal 接收主体为 Guest，普通 Service 接收主体为目标 Member）；缺省不代替 Grant/Consent，显式负向决定拒绝。未列出的资源/主体/动作/方向组合不授权，尤其不能让 administration 用于 TCP 连接。

GuestLocalResourceID 依 Grant GuestID 和 Consent 的 LocalServiceID 重新派生，MemberID/TargetPort/方向还必须匹配该 cap 和本地 Consent；任一缺失均拒绝。GlobalEpoch 只使用表中唯一 administration key；紧急撤销使用该 key 的 Policy REVOKE，不再存在一个独立且无法合并的 AllGuests Revocation 对象。

### 4. Service 所有权、发布与冲突

ServiceID 为 BLAKE3(`mesh-service-id-v1\0` || NetworkID || OwnerPublic || NamespaceKey[16]) 前 16B，自认证所有权，不用收到顺序抢占名称。

ServiceDefinition Body：`ServiceID[16] | NamespaceKey[16] | VirtualPort:u16 | DelegateCount:u8(1..8) | (PublisherNodeID[32], TargetPort:u16)[count]`。委托 tuple 严格排序且唯一，port 非零。Owner 只能重签自己的定义，不隐式转让。Owner 丢失/撤销使服务不可用；新 Owner 需新 ServiceID 和显式 VIP 重绑定。任何 FullMember 可用 ACL 禁止访问，但不能伪造 Owner 修改后端。

ServiceInstance Body：`ServiceID[16] | InstanceID[16] | DefinitionObjectID[32] | TargetNodeID[32] | TargetPort:u16 | Weight:u16`，100B。Weight 当前固定为 1，拒绝其它值，不声称已做加权。Publisher 须是当前成员、匹配 Definition 委托 tuple，TargetNodeID 必须等于 Publisher NodeID（只发布自己后端）；不得借合法发布权把 Guest 引到任意他人端口。逻辑 key 为 `(ServiceID,Publisher,InstanceID)`，按自身 seq 替换，较低拒绝，同 seq 异文冲突；同票不续租。Definition 更新后旧 hash 的实例不可被选择，须显式重新发布。

发布者/Owner 撤销、lease 到期、授权变化都使新连接不可选；实例声明不是健康证明。本地 TCP 探测仅在调用者有访问权限时执行，限速/并发/超时；不能以远端健康自报覆盖本地失败。服务/VIP 冲突失败关闭，不静默改指其它 Service。VIP 不加第二个可变声明源：由 ServiceID 确定式派生，IPv4 为 198.18.0.0/16 拼接 ServiceID 最后 16 位，IPv6 为 fd6e:6d36::/96 拼接 ServiceID 最后 32 位，均仅在 owned namespace 中使用 /32 或 /128。不同 ServiceID 派生同地址、与 NodeIP 冲突或已有绑定不匹配则 VIP_CONFLICT，不能自动换地址；新 Owner 需新 ServiceID，显式配置切换到新派生 VIP/Port。

### 5. Grant、撤销、Consent 与 Exposure 字节布局

GuestGrant Body：`GuestPublic[32] | GuestID[32] | Nonce[16] | GuestEpoch[32] | ConnectionLimit:u16 | RateBytesPerSecond:u32 | ByteBudget:u64 | Flags:u8 | CapabilityCount:u8 | Capabilities[]`。

GuestID 字段必须与 NetworkID/GuestPublic 派生值逐字节相等，否则整对象拒收；查找、配额和撤销全部使用派生值，不信任自报别名。Flags 必须 0，明确无 admin/full-membership/gossip/transit 权限。ConnectionLimit 1..16，Rate 非零，ByteBudget 非零；CapabilityCount 必须 1..=4，且 ConnectionLimit>=CapabilityCount，否则结构拒绝；Body 长度必须恰为 128+85*count（213..468B），先验证 count 再分配/除法。按完整字节排序/唯一。每条 85B：`ResourceKind:u8 | ResourceID[16] | MemberID[32] | TargetPort:u16 | Action:u8 | Direction:u8 | PolicyHead[32]`。只允许具体 Service/GuestLocalService、具体成员和端口。每条分别引用当前已解决策略头，避免撤销一个方向误取消另一方向。GuestEpoch 必须等于固定 NetworkScope/AllGuests/ISSUE_GUEST_GRANT/administration key 的当前唯一有效 ALLOW 头 ObjectID，不接受仅是祖先；每条 capability 的 PolicyHead 也必须等于该精确 key 的当前唯一有效头，不能只判祖先。换头使相应绑定失效，须新签；单条 capability 换头不取消其它未换头方向。紧急撤销后新 epoch 不复活旧 Grant，须新签。GrantID 即 ObjectID，Grant 与当前 ACL 两者必须允许。Grant 的基础有效性只检查签名/网络/issuer revision/时间/epoch/整 Grant 撤销；逐 cap 的 PolicyHead 匹配在使用该 cap 时检查，不因另一条 cap 失效把整个 Grant 判无效。

Revocation Body：`TargetKind:u8 | TargetObjectOrPrincipalID[32]`。TargetKind：1 GrantID、2 GuestID、3 ExposureID（前 16B 为 ID、后 16B 零）、4 保留且拒绝（紧急 AllGuests 撤销使用固定网络 epoch PolicyKey 上的 Policy REVOKE）、5 ServiceInstanceObjectID、6 ServiceDefinitionObjectID。1..3 由任一有效 FullMember 签署；5 须目标 publisher 或 Owner；6 须 Owner。Policy 事件本身不按 ObjectID 删除，使用同 key 的 Policy REVOKE/合并覆盖，防止删头后回落旧允许。撤销 tombstone 不驱逐；重新授权需新对象，不能删除 tombstone 重放旧字节。GuestID 整主体撤销使该临时 GuestID 永久退役，重新加入须新临时公钥/GuestID 和新 Grant；ExposureID 撤销也须新 ID 重新创建。紧急 AllGuests 撤销是该固定 epoch PolicyKey 上的 Policy REVOKE，恢复需有效 FullMember 引用撤销头合并 ALLOW，产生不同的新 epoch 与新 Grant，不能清标记恢复旧会话。

GuestConsent Body：`GrantID[32] | GuestLocalServiceID[16] | MemberID[32] | TargetPort:u16 | ConsentRevision:u64 | MappingNonce[16]`，106B。Origin 必须等于该 Grant 的 GuestPublic，只有 Guest 可签，不能走成员 Gossip 入口。Guest 本机配置显式把 LocalServiceID 映射到 127.0.0.1 或 ::1 的相同端口，默认无映射；无 Consent、不同成员/方向/端口、旧 revision/nonce 均拒绝。Consent 撤销/到期关闭对应连接；Grant 不授权任意本地端口。

ExposureLease Body：`ExposureID[16] | ServiceID[16] | ListenFamily:u8 | ListenAddress[16] | ListenPort:u16 | SourceCount:u8(0..4) | (Family:u8,Address[16],PrefixBits:u8)[count] | ConnectionLimit:u16 | RateBytesPerSecond:u32 | PolicyHead[32] | Flags:u8`。IPv4 前 12B 零，CIDR 规范化、严格排序/唯一。Flags bit0 显式公网绑定，bit1 强制关闭既有临时连接且必须 1，其余拒绝。默认 loopback；非 loopback 须显式 bit0、有效本地测试许可、可核验来源/接口/租期/配额，且 SourceCount 必须非零。监听只到固定 ServiceID。随机端口/IP 来源不作为强身份。敏感服务必须后端原生认证，TLS/SSH 原样透传、不在 Edge 终止。

### 6. 承载、资源与持久性

新增 MCTL 0x13：Envelope.header.message_type=0x13（code 不在 Payload 重复编码）；Payload 精确为 `ObjectLen:u16 | M6R1[ObjectLen] | ExtensionsLen:u16 | TLVs[ExtensionsLen]`。ObjectLen 等于完整 M6R1 长度 176..800，800 不包含长度字段或扩展尾；整段 Payload 在所有承载上均 <=989B，因此最大对象时扩展最多 185B，同时遵守既有 32 扩展/1024B 全局上限、严格排序和未知 critical 拒绝。扩展不得承载额外授权；0x8007 只允许 SIGNAL1/step1 上下文，不能出现在 ServiceObject/ACK/其它消息。无自动 ACK，走现有已认证 FullMember 直邻、Cookie/CONTROL 验签/replay、限速和有界 Gossip。未知对端按未知 code 拒绝；用 Node 能力位 1<<16 宣告支持本层对象，仅向已验证宣告支持的成员发送。0x10 不获得任何本层 Registry 写权限。

0x13 唯一新的可选 critical TLV 为 0x8008 HistoricalMembershipProof，value 恰为 189B 原 MTK1，仅在 Policy 对象历史父响应上使用；对应 Payload 字段 historical_ticket。codec 只验证形状，运行时还须本地 pending 父 hash 匹配、原 Authority 签名/网络/Origin/revision/Issued 窗口，以及该对象只作已签子事件祖先。它不是额外正向授权，不得传入 `admit_member_ticket`，不得刷新成员/对象期限。最大 Policy 741B+长度 4B+TLV 193B=938B，仍 <=989。其它消息上的 0x8008 拒绝；无该扩展的普通 ServiceObject 保留空 ExtensionsLen。未来新扩展需单独设计并记录。

关键 TLV 0x8007 `GuestGrant` 只在明确启用的 SIGNAL1 接纳支路使用；先原 Cookie/准入额度，再验证 Grant/当前成员签发权/ACL 和 Guest 外层签名持钥证明，才分配受限握手。检查总帧预算，不能容纳时仅允许已有可靠受控 TCP 承载，不静默超 UDP 预算或减签名检查。Guest 无权发 0x13/0x12 普通 Gossip。未知关键 TLV 由旧节点拒绝，不退回普通成员。

固定上限：64 服务定义、256 实例（每服务 16）、1024 签名策略事件（每 PolicyKey 最多 128 个，包含已过期/冲突/水位，不回收）、32 活 Guest/256 保留 Grant 槽、1024 Consent floor 槽、1024 不可驱逐撤销事实槽（跨世代重签证明也占槽）、16 Exposure、64 活代理连接（每入口 16）、64 传播队列、每对象 32 次扇出/秒、全局 32 控制对象/秒。既有成员网络预算继续独立有效。本层预留 16MiB 协议/代理缓冲预算，连接双向 buffer 每侧 16KiB；实际 RSS/CPU 另测，不由静态预算代替验证。无效/未认证输入不得占持久槽；有效负向决定遇无法保存/容量耗尽，持久标记本层策略不可用并停止新访问和临时连接，不能忽略撤销后继续允许。普通成员 L3 不因此被改成 Guest 权限。

独立持久存储，不能改 MSF1。复用 0600/O_NOFOLLOW/UID/锁/先 sync 后发布、双 slot 且任一损坏拒绝的模式；固定上限，不动态扩盘。最小持久事实与恢复接口在下节定义，具体 slot 字节由存储实现确定，但不能改变本篇授权事实。MSQ1 格式的独立 `m6.sequence` 用于本层内部对象签发，旧 CONTROL 继续自己的 journal；签名域不同，不混用接收高水位。不能新建内存计数器逃避崩溃/重启。Guest 默认每次新临时密钥；若明确持久身份则同样配对 journal/floor，缺失不得重置。所有私钥只进受保护角色文件或本机内存，审计只记公开对象 hash/判定/资源，不记业务内容。

### 6a. 最小持久事实、恢复和例行成员续期

每个本层存储绑定 NetworkID/本地 Owner/格式版本。必须持久化：全部已受理 Policy 对象及父引用（包括过期/缺父/冲突）；各 issuer+类型+逻辑 key 的最高已知 seq/同 seq 内容指纹（Policy 允许未知旧父按上述历史依赖路径补齐，不能用全局 max 误丢其 DAG 边）；适用 DENY/REVOKE 和失效 floor；各 Service 定义/实例最新对象及高水位/拒绝标志；GrantID/GuestID/网络 GuestEpoch 撤销；ConsentRevision/nonce 及其失效 floor；ExposureID 最新对象及关闭决定；容量耗尽的本层不可用标志。普通租约对象更新可替换同逻辑 key 旧 payload，但不能丢 seq/revocation floor；Policy DAG 祖先不回收。总持久逻辑槽 4096，按前述各表上限分区检查，负向状态无法保存时另有固定 header 标志使本层全拒绝，不回退允许。

初始化必须是显式本地动作，且 `m6.sequence` 和本层存储同时新建；普通启动缺任何一个返回 SERVICE_STATE_REQUIRED，配对不一致返回 SERVICE_STATE_PAIR_MISMATCH，不按旧身份静默重置。首次启用允许旧成员状态已存在，不改变其 MSQ1/MSF1。持久提交后才公开新权限；I/O/sync 失败 poison 并终止本层授权。恢复时重新校验文件/双 slot、签名/网络/类型、父引用/floor/冲突和当前成员资格，过期/denied/pending 都不恢复正向权限；重新 Cookie/Noise/READY 并逐连接重验 Grant/ACL/Consent，绝不恢复旧活 Session/Label/Counter。曾受理的负向状态即使其 Origin 现在不再有效也保留；只能由引用该 DENY 的后续有效合并显式覆盖。存储校验不承诺抵抗本地管理员重写/恶意磁盘回滚。

成员 revision 续期会退休旧认证上下文，这是既有语义，不承诺零停顿续租。冻结顺序：新 Authority Ticket 经既有成员验证/PoP/提交生效 → 当前 FullMember 以新 revision 重签 Policy successor（引用当前全部相关头，包括旧 ALLOW/DENY）→ 重签 Definition → 发布引用新定义的 Instances → 以当前精确 PolicyHead/Epoch 重签 Grant/Exposure/Consent。不得提前把未来 revision 当当前成员，不得自动引用不全的旧 ALLOW 续签；持有明确本地期望配置的服务可自动重新发布，Guest/外部授权变更必须满足当前策略。旧 revision 权限立即失效，重建完成前保守拒绝，这是明确可用性代价。

已受理的负向事实不能因原签发者续期而停止传播：仍有效的 FullMember 见证可按自己的当前 revision 重新签发等效 Policy DENY/REVOKE（引用已知旧头，历史父依前述证明解析）或其有权限签发的 Guest/Exposure 撤销，保留原 floor 且只在旧传播凭据失效/世代变化时刷新，不依赖固定周期无限制造新事件。ServiceOwner 专属撤销仍须 Owner 权限；旧 Definition/Instance 自身 revision 已失效时不会继续提供服务。若没有任何可达的当前成员保存撤销见证，只能依赖短期凭据失效边界，不能承诺跨分区瞬时撤销。

每 PolicyKey 128 事件和全局 1024 事件是固定的运行预算，每次重签/合并都消耗预算；不能以租约到期抹水位腾空间。运行时公开剩余预算，达到上限前报告需要受审计 checkpoint 或格式迁移；达到上限即拒绝，不做无限运行承诺。Consent floor 逻辑 key 绑定 GrantID+cap 索引，未列入 Grant 的 LocalService/成员/端口在分配槽前拒绝；接受 Grant 时预留其最多 4 个 floor 槽，任何 floor 无法保存必须拒绝该授权。上述表上限合计 3664 槽，低于全局 4096，不能靠超额驱逐已撤销状态。

### 7. TCP VIP 与 Guest 数据通路

VIP 使用专属 owned namespace 中的 /32、/128 和现有 TUN，不改宿主普通网卡/默认路由。普通应用须真实连接 VIP:Port，localhost-only 代用品独立标记，不能过 VIP Gate。配置拒绝 VIP 与 NodeIP/已有 Service 冲突，或将 backend 解析回 VIP 造成环路。

复用 std TCP socket 与内核 TCP，不引入新用户态 TCP 栈；accept 后 Round Robin 选本地健康且授权的实例，连接固定后端；经现有 NodeIP/TUN/E2E Session/Path 连接 Backend。健康间隔 1s、超时 500ms、最多 4 个并行 probe，全局 16 次每秒；失败后新连接选其它健康实例，不迁移既有连接。connect 超时 3s、idle 30s，半关闭传播 FIN，RST/超时释放双向资源；已转发字节不重试到其它 backend。

Guest 也是同一 Rust 程序的独立模式。选择受限 owned namespace/TUN 加本地 TCP Connector，复用真实内核 TCP 与既有 Noise/IP DATA，而不是把自造字节流塞入原 DATA（Session 严格 validate_ip）。可使用已有 user-namespace helper；环境需要额外 CAP 时如实报告，不安装 VPN 系统服务。

GuestHandshake 可以内部复用既有证书的 7200 秒 crypto 窗口，但这不是授权期限；Guest 包装器在每次 handshake 读写/finish、Path、新连接与数据交付时都检查 Grant/Consent/许可/成员资格的最短有效 deadline，Session 重钥仍遵守原 3600 秒/Counter 阈值。不得因为证书尚有效继续使用过期 Grant，也不为缩短证书而改既有 Noise payload/prologue。

同一 Guest crypto 身份只允许一个活 Grant 上下文；切换 Grant 必须退休旧会话，多个不同 Guest 彼此独立。为不依赖跨节点全局计数共识，Grant ConnectionLimit>=CapabilityCount，额度按规范排序 cap 的索引确定性拆分：q=Limit/count，前 Limit%count 条再加 1；各 cap 只在其指定 Member endpoint 执行此上限，总分配不超 Limit。全局/入口上限可进一步拒绝。每条 cap 绑定独立虚拟目的 IP/端口映射，不能让多个策略资源共享无法区分的 Guest 五元组而选择更宽松授权；回复只匹配既有流。方向撤销对应 cap 的连接，不销毁另一方向仍有效的 cap。

Guest 端 IP/Label 是会话内的受限 leaf 映射，不发布普通 Node/Link/路由；正式成员图仅含 FullMember。成员依据 Grant 创建特定 Guest endpoint 到特定成员的 Path；必要时利用已有成员 Relay，但 Guest 自身绝不能 Transit。所有 Label 由既有唯一分配器拥有，不能另起冲突池。Guest 证书验证投影只允许该 Grant 的 endpoint/有限路径；控制分发按主体类型白名单，普通成员 API 永远不拿 Guest 投影授权。

Guest→Member 的 E2E Noise endpoint 必须是实际服务目标 Member；Member→Guest endpoint 是 Guest，Relay 只转发密文，不能以 Edge 解密再加密冒充同一 E2E。两侧执行 Guest-only IP/TCP 预过滤，但安全边界必须在正式成员的入向 leaf endpoint（不能信任 Guest 自检）；过滤位于 Session 认证/解密之后、TUN 写入与新流建立之前，不修改原 Session::validate_ip。每个新 TCP SYN 在路径/端口建立前检查方向、Grant、当前 ACL、成员资格、配额和 Guest 本地 Consent；回包仅归属于已允许五元组，不能当作反向新连接授权。禁止 IPv4 分片/IPv6 扩展头规避端口 ACL；Guest 只接纳完整无片 TCP，解析失败拒绝。普通成员 L3 语义不变。

临时 Guest/Exposure 在本机已知撤销/到期后 1000ms 内停止新连接并 shutdown 既有连接，回收路径/映射；期限按真实时钟判定，不承诺分区远端瞬时知道。每 Guest 独立计数和撤销，单方向撤销只关闭该方向授权所建连接。全局 64 活代理连接和每入口 16 为更严格的最终上限，Grant 额度不是容量预留，超额在创建后端连接前拒绝。

### 8. 宿主能力许可

网络作用域枚举与 `ControlledPublic` 已删除，改由 `TransportPolicy` 表达：默认 `DirectPolicy` 只做单播形状检查与共享速率上限，需要 allowlist 的部署提供 `--policy FILE`（受保护的 TOML 文档，不接受 JSON、重复键或未知字段）。受保护的主机策略文件绑定 NetworkID、本机公钥、实际接口/地址、允许的 endpoint 与来源、预算；`created_at`／`expires_at`／`cleanup_id`／provenance pins 都是可选项，声明了窗口就按该窗口 fail-closed，两者都不声明时该声明没有时间窗口。构造 Node 与拨号必须使用同一策略值，网络输入不能生成或放宽它。

permit 是至多 64KiB 的 UTF-8 JSON，未知字段/重复键/NaN/错类型拒绝。字段分两类：

- **必需**：`version=1`、`network_id`、`local_node_id`、`hosts`（1..=64 台授权机器的名称/公钥/网络组）、`interfaces`（精确物理网卡及地址）、`allowed_endpoints`（至多 512 个已知 tuple 或由授权观测确认的 NAT tuple）、`listeners`（精确协议/地址/端口/来源）、`max_connections`（1..=4096）、`max_bytes_per_second`（1..=1 GiB/s）、`control_objects_per_second`（1..=4096）。
- **可选**：`purpose`、`source_manifest_sha256`、`review_sha256`、`operator_authorization_sha256`、`created_at`、`expires_at`（可省略；两者都省略时声明没有时间窗口，只给 `expires_at` 时仍按该期限 fail-closed，两者都给时要求 `expires_at > created_at`，没有固定的时长上限）、`cleanup_id`、provenance pins。可选项只是元数据或收窄手段，缺省不放开任何必需检查。

provenance pins 三件一组：只给其中一部分是 `NATIVE_PINS_PARTIAL`，不是"部分生效"。ID、hash 为固定小写 hex，时间与计数为精确整数而非 bool。只从 owned regular 0600/no-follow 本地文件加载；构造时核对已声明的源码/审查 hash、期限、本地身份与授权机器集合，before-bind/dial/send/poll 再次检查适用 tuple/接口和最短 deadline。新 NAT 映射只有已授权机器的实际观测与持钥认证能加入，不能因任意 Gossip Hint 向未知第三方试探。地址证明不足就不发包，不猜测扫描。

许可只授权实际网络运行，不表示已达到生产可用状态。地址范围只是筛选，须用实际 socket 与路由状态判断，不能只凭 100.x 地址数值判 Tailnet（CGNAT 可能真实）。现有 Tailscale/WireGuard/GRE 只作管理，不为 Mesh 业务提供旁路。失败的候选有界冷却后走打洞/原生 TCP 回退/Relay，不要求初始直连；手动 SSH 下发 Peer 候选只计 OOB 组件，不计自治 Bootstrap。只向已授权机器及其真实映射地址发送，不扫网；来源限制、限速、期限和自动清理不可省。

## 未采用

- 墙钟 LWW 结构最小且容易复制，但并发旧 ALLOW 可能覆盖撤销；选有界因果 DAG 与冲突拒绝。代价是分区可用性较低、缺父需同步、达到容量需显式维护而不是回收。
- 直接复用 MTK1 revision/MSF1 可少一份存储，却把 ACL 更新变成成员重新授权，且破坏既有布局；因此采用新对象与新存储，保留既有成员身份语义。
- Guest 进入普通 Members 后逐个加 deny 检查便于复用，但一个漏检就可能获得 Gossip/Transit/admin；因此选单独授权上下文，只在受限路径中投影已验证公钥。
- Guest 自造可靠字节流或新用户态 TCP 栈可以免 TUN，但现有 DATA 只承载 IP，另造流控/重传/半关闭扩大风险；因此复用 owned TUN 与内核 TCP。无 namespace 平台的需求须单独评审，不在当前范围。
- 仅 localhost Forwarder 无需 VIP 资源管理，但无法交付真实 VIP；选用 owned namespace 中的真实地址，避免污染宿主。
- 裸探针或 Tailnet Underlay 容易得到绿色连通，却分别绕过了穿透目标和原生路径要求；因此采用真实 Mesh 路径验证。

## 验证要求

字节与签名向量、未知版本/长度/签名/域/类型的负例必须在编码层拒绝。权限判定、Guest 与服务行为另行验证，不能从 codec 结果推定。

## 限制

任何适用 DENY 均保留到有效合并显式覆盖，恶意但仍有效的 FullMember 可造成拒绝服务，这是全员管理员信任模型的可用性代价。因果事件与 tombstone 不回收使长期运行达到固定容量时会拒绝；VIP 派生也可能碰撞，拒绝后须新 NamespaceKey/ServiceID 而不是隐式改址，不保证 64 个任意 ServiceID 都可同时映射。这些都是当前格式的明确限制，后续须以持久 checkpoint 及抗重放证明单独迁移。受限 Guest 集成触及认证与 Path 共享接缝，权限提升需单独审查，不能因组件易写而绕过。公网可达入口与上游条件由实际 Mesh 与路径观测裁决，许可不等于任意网络可穿透。没有生产 PKI、恶意磁盘回滚或已入侵 FullMember 隔离承诺。

0x13 默认关闭，位置在原外层验签/额度之后、replay/响应/转发之前，不产生任何本层正向状态；重复报文仍受签名/邻居预算限制。显式开启必须先恢复本层持久 seq/floor/Policy 状态，并按对象时效、revision、冲突重验，不能将此前未受理帧当作已授权，也不能仅靠外层 replay 防旧权限复活。0x8008 与 0x8006 是不同枚举字段与分发支路，historical_ticket 不能进入 admit_member_ticket。

承载字节以 [protocol](../protocol.md) 为准，Guest 进程与数据通路见 [guest-runtime](../guest-runtime.md)，启停与资源预算见 [operations](../operations.md)。
