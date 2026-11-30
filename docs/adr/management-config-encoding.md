# 独立配置操作与 CONTROL 编码

本篇定义跨动作配置日志的签名对象、治理 seal 与承载消息的精确字节。配置采用长期有效、显式撤销的语义：已提交配置不靠周期续签维持，只靠治理根确认链推进。

## 问题

既有 `M6R1` 的 625B body、当前成员作者要求及同键因果模型不适用于独立管理员的跨动作配置日志。不能复用 0x12/0x13 或未审计占用的 TLV，不能截断 32B 引用来迁就旧格式。

## 决定

所有整数大端；未知版本、kind、flags、非规范排序、重复父、尾随字节、零标识、超限长度均拒绝。没有字符串路径或 JSON 规范化签名。标识符：Network/Node/Principal/Op/Claim 为 32B，Realm/Pool/Rule/Resource 为 16B；Principal 是独立 newtype，不能在 API 中与 Node 直接互换。

### ConfigOp

规范完整字节：`M8O1[4] | schema:u16=1 | network[32] | epoch:u64 | author_public[32] | author_seq:u64 | issued:u64 | expires:u64 | capability_proof[32] | parent_count:u8 | parents[32]*count | action_len:u16 | action[action_len] | signature[64]`。

固定 201B，parents 最多 4 个（完整 32B、严格升序、非零），action 最多 256B，因此当前实际最大 585B；保留总操作 800B 硬上限，不能靠保留空间默默扩 schema。epoch/seq 从 1 开始，expires=MAX 表示默认无到期；显式有限期限要求 expires>issued，提交时间仍须处于该窗口。允许未来 issued 最多 5 秒。root 提案 proof=0，其他提案 proof 非零且必须含于 parents。签名输入为 `mesh-config-op-v1\0` 加除末尾 signature 外的全部规范字节；OpID=BLAKE3(`mesh-config-op-id-v1\0` || 完整已签操作)。author PrincipalID 从公钥派生，不内联自引用 OpID。

动作 tag=1..13，精确按下表序列化；地址为 `family:u8(4/6) | address[16]`，IPv4 前 12B 必须 0。布尔只接受 0/1，permission mask 只接受 1..127，Scope=`kind:u8(0 Network/1 Resource)|resource[16]`，Network 时 resource 全 0，Resource 时非零。

| tag / 动作 | action tag 后字段 | 资源/权限 |
|---|---|---|
| 1 GrantCapability | subject Principal[32], mask:u16, Scope[17], not_before:u64, expires:u64 | Scope / delegate_admin；根不需 proof |
| 2 RevokeCapability | grant OpID[32] | 原 Grant scope / delegate_admin，检查祖先签发权 |
| 3 AddMember | node[32], expires:u64, relay:u8, data:u8 | Network / manage_members |
| 4 RemoveMember | node[32] | Network / manage_members |
| 5 PutAclRule | rule[16], subject Node[32], resource[16], effect:u8(1 Allow/2 Deny), valid_until:u64 | resource / manage_acl；valid_until=MAX 可长期 |
| 6 RemoveAclRule | rule[16], expected OpID[32] | 当前 rule resource / manage_acl |
| 7 SetIpPool | pool[16], realm[16], address[17], prefix_len:u8, kind:u8(1 Member/2 Guest), lease_secs:u32 | pool / manage_ip_pools；地址必须为规范网络前缀 |
| 8 ReserveAddress | claim[32], realm[16], pool[16], node[32], address[17], kind:u8(1 Static/2 Dynamic/3 Guest/4 Vip), generation:u64, valid_until:u64 | pool / allocate_addresses；业务语义由 IPAM 进一步验证 |
| 9 ReleaseAddress | claim[32] | 原 Claim pool / allocate_addresses，不能靠未知 claim 推导任意 scope |
| 10 SetGuestPolicy | resource[16], enabled:u8, max_lease_secs:u32 | resource / manage_acl；0 期限仅 disabled 时允许 |
| 11 SetConnectivityPolicy | node[32], mapping_allow:u8, dht_allow:u8 (0 Off/1 Lookup/2 Announce) | node resource / manage_peering |
| 12 PutPacketAclRule | rule[16], priority:u16, src[34], dst[34], proto[2], src_start:u16, src_end:u16, dst_start:u16, dst_end:u16, effect:u8, valid_until:u64 | Network / manage_acl |
| 13 RemovePacketAclRule | rule[16], expected OpID[32] | Network / manage_acl；expected 必须为当前版本且包含于 parents |

包地址匹配编码固定 34 字节：`0|zero[33]` 为 Any，`1|node[32]|zero[1]` 为 Node，`2|family:u8|address[16]|prefix:u8|zero[15]` 为 CIDR。CIDR 必须是主机位为零的规范网络前缀；Node 非零。协议为两字节：`0,0` Any、`1,0` TCP、`2,0` UDP、`3,0` ICMP、`4,0` ICMPv6、`5,n` Other(n)。其余保留字节必须为零。端口范围 `(0,0)` 表示任意，否则必须 `1 <= start <= end` 且协议为 TCP 或 UDP。规则 ID 和 valid_until 非零；动作 12 总长 106 字节。最多保留 256 个规则 ID（含删除记录），快照保留版本与删除事实。按 priority 升序匹配，同优先级 Deny 胜出；无匹配不扩大现有访问权限。畸形和分片 IP 包在启用包规则时拒绝。

Rule/Pool/Claim 的零 ID、成员 expires=0、授权空角色、零租期等语义非法；受信宿主传入的 Rust 值也必须走同样 encode/validate，不能让本地签名器签出非法对象。ReserveAddress 为治理保留动作；节点动态签名 AddressClaim 是单独的资源声明，不因此取得管理员权利。

### 治理 seal

`M8C1[4] | op_len:u16 | ConfigOp | commit_seq:u64 | previous_commit_id[32] | committed_at:u64 | root_signature[64]`，额外 118B，硬上限 918B。首条 previous=0，后续必须精确引用上一提交的 CommitID，seq 连续，提交时间不得倒退。root 签名域为 `mesh-config-commit-v1\0`，输入为上述全部字节除末尾签名；CommitID=BLAKE3(`mesh-config-commit-id-v1\0` || 完整 seal)。恢复时按提交时间验证历史提案权限，不能按当前管理员设备 Ticket 误删长期配置。

作者同 seq 异文与根同 seq 异文分别记录 equivocation；未知低 seq 不直接按 max 丢弃，以已知完整指纹和连续提交关系判断。管理员提案重放只返回原结果，不能再次分配提交序号。根签名不能代替因果/授权验证。

### CONTROL

新增 `Payload::Management { message: Vec<u8> }`，消息码 0x14，payload 为 `length:u16 | message[length] | ExtensionsLen:u16=0`，message 长度 1..985，encode/decode 双侧检查总 payload<=989，完整 UDP CONTROL<=1200（25+186+989）。Header 允许消息上限从 0x13 扩至 0x14；不改变既有消息编码、25B CONTROL 结构或 12B DATA 结构。

纯固定字段子消息（不占用新 TLV）：Hello=1、Diff=2、Fetch=3、Record=4、Ack=5、Checkpoint=6、Claim=7、Proposal=8、SnapshotManifest=9、SnapshotFetch=10、SnapshotChunk=11；具体同步字段由[管理同步与存储](management-sync-storage.md)约束。Record 承载一个完整 seal，有界批次通过多条消息实现，不拼成超 MTU 大包。Claim 必须有明确池授权，不可因有效签名直接生效。

新能力位 `1<<17`；外层仅发给已认证且宣告支持的直邻，内层完整根签记录/检查点/Claim 可经这些邻居逐跳转发，外层每跳重新签名、内层字节不改，按内层 ID 去重且最多 8 跳，无自动 ACK 风暴。0x14 是单播，不能加入 envelope 中十进制 13/14/16 的 announce 集合。管理员不需要作为 Mesh 成员，由本地显式 CLI 提交提案，Mesh 承载者仍走原 Cookie/CONTROL 签名/replay/准入额度；不新增匿名公网管理入口。

## 未采用

扩展既有对象 Kind 最省一个分发点，但混入旧持久格式及成员授权语义；拒绝。把新权限字段放入非 critical TLV 会被旧节点忽略，不能做安全协商；因此用明确的新消息码，旧节点拒绝而非误授权。缩短父 hash 易省空间，但没有必要，保留 32B 完整引用并明确限制 4 父。

## 验证要求

需要精确黄金向量，以及签名域、错网络、版本、长度、计数、排序、地址规范等负例；最大配置+seal+CONTROL 不超 1200；既有向量保持逐字节一致。codec 测试不说明日志已持久化或路由已生效。

## 限制

0x14 是有意的管理 CONTROL 扩展，旧对端不支持，不设计降级；功能位本身只是承载协商，绝不是授权证明。若未来动作超过 256B 或需要超过 4 父，必须另立格式决定与 schema，不能静默加长。
