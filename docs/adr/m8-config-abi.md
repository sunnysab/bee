# ADR M8：独立配置操作与 CONTROL 编码

Status: implemented

已按用户确认的长期有效/显式撤销语义冻结并实现；源码与限定验收见M8各阶段及最终Gate。

## Problem

M6R1 的625B body、当前成员作者要求及同键因果模型不适用于独立管理员的跨动作配置日志。不能复用 0x12/0x13 或未审计占用 TLV，不能截断32B引用来迁就旧格式。

## Proposal

所有整数大端；未知版本、kind、flags、非规范排序、重复父、尾随字节、零标识、超限长度均拒绝。没有字符串路径或 JSON 规范化签名。标识符：Network/Node/Principal/Op/Claim 为32B，Realm/Pool/Rule/Resource 为16B；Principal 是独立 newtype，不能在 API 中与 Node 直接互换。

### ConfigOp

规范完整字节：`M8O1[4] | schema:u16=1 | network[32] | epoch:u64 | author_public[32] | author_seq:u64 | issued:u64 | expires:u64 | capability_proof[32] | parent_count:u8 | parents[32]*count | action_len:u16 | action[action_len] | signature[64]`。

固定201B，parents最多4个（完整32B、严格升序、非零），action最多256B，因此当前实际最大585B；保留总操作800B硬上限，不能靠保留空间默默扩 schema。epoch/seq从1开始，expires=MAX表示默认无到期；显式有限期限要求expires>issued，提交时间仍须处于该窗口。允许未来issued最多5秒。root 提案 proof=0，其他提案 proof 非零且必须含于 parents。签名输入为 `mesh-config-op-v1\0` 加除末尾 signature 外的全部规范字节；OpID=BLAKE3(`mesh-config-op-id-v1\0` || 完整已签操作)。author PrincipalID 从公钥派生，不内联自引用 OpID。

动作 tag=1..10，精确按下表序列化；地址为 `family:u8(4/6) | address[16]`，IPv4前12B必须0。布尔只接受0/1，permission mask只接受1..127，Scope=`kind:u8(0 Network/1 Resource)|resource[16]`，Network时resource全0，Resource时非零。

| tag / 动作 | action tag 后字段 | 资源/权限 |
|---|---|---|
| 1 GrantCapability | subject Principal[32], mask:u16, Scope[17], not_before:u64, expires:u64 | Scope / delegate_admin；根不需proof |
| 2 RevokeCapability | grant OpID[32] | 原Grant scope / delegate_admin，检查祖先签发权 |
| 3 AddMember | node[32], expires:u64, relay:u8, data:u8 | Network / manage_members |
| 4 RemoveMember | node[32] | Network / manage_members |
| 5 PutAclRule | rule[16], subject Node[32], resource[16], effect:u8(1 Allow/2 Deny), valid_until:u64 | resource / manage_acl；valid_until=MAX可长期 |
| 6 RemoveAclRule | rule[16], expected OpID[32] | 当前rule resource / manage_acl |
| 7 SetIpPool | pool[16], realm[16], address[17], prefix_len:u8, kind:u8(1 Member/2 Guest), lease_secs:u32 | pool / manage_ip_pools；地址必须为规范网络前缀 |
| 8 ReserveAddress | claim[32], realm[16], pool[16], node[32], address[17], kind:u8(1 Static/2 Dynamic/3 Guest/4 Vip), generation:u64, valid_until:u64 | pool / allocate_addresses；业务语义由IPAM进一步验证 |
| 9 ReleaseAddress | claim[32] | 原Claim pool / allocate_addresses，不能靠未知claim推导任意scope |
| 10 SetGuestPolicy | resource[16], enabled:u8, max_lease_secs:u32 | resource / manage_acl；0期限仅disabled时允许 |

Rule/Pool/Claim 的零ID、成员expires=0、授权空角色、零租期等语义非法；受信宿主传入的 Rust 值也必须走同样 encode/validate，不能让本地签名器签出非法对象。ReserveAddress为治理保留动作；节点动态签名 AddressClaim 是单独的资源声明，不因此取得管理员权利。

### 治理 seal

`M8C1[4] | op_len:u16 | ConfigOp | commit_seq:u64 | previous_commit_id[32] | committed_at:u64 | root_signature[64]`，额外118B，硬上限918B。首条 previous=0，后续必须精确引用上一提交的CommitID，seq连续，提交时间不得倒退。root签名域为 `mesh-config-commit-v1\0`，输入为上述全部字节除末尾签名；CommitID=BLAKE3(`mesh-config-commit-id-v1\0` || 完整seal)。恢复时按提交时间验证历史提案权限，不能按当前管理员设备Ticket误删长期配置。

作者同seq异文与根同seq异文分别记录 equivocation；未知低seq不直接按max丢弃，以已知完整指纹和连续提交关系判断。管理员提案重放只返回原结果，不能再次分配提交序号。根签名不能代替因果/授权验证。

### CONTROL

新增 `Payload::Management { message: Vec<u8> }`，消息码0x14，payload为 `length:u16 | message[length] | ExtensionsLen:u16=0`，message长度1..985，encode/decode双侧检查总payload<=989，完整UDP CONTROL<=1200（25+186+989）。Header允许消息上限从0x13扩至0x14；不改变既有消息编码、25B CONTROL结构或12B DATA结构。

纯固定字段子消息（不占用新TLV）：Hello=1、Diff=2、Fetch=3、Record=4、Ack=5、Checkpoint=6、Claim=7、Proposal=8、SnapshotManifest=9、SnapshotFetch=10、SnapshotChunk=11；具体同步字段由[同步 ADR](m8-sync-storage.md)约束。Record承载一个完整seal，有界批次通过多条消息实现，不拼成超MTU大包。Claim必须有明确池授权，不可因有效签名直接生效。

新能力位 `1<<17`；外层仅发给已认证且宣告支持的直邻，内层完整根签记录/检查点/Claim可经这些邻居逐跳转发，外层每跳重新签名、内层字节不改，按内层ID去重且最多8跳，无自动ACK风暴。0x14是单播，不能加入envelope中十进制13/14/16的announce集合。管理员不需要作为Mesh成员，由本地显式CLI提交提案，Mesh承载者仍走原Cookie/CONTROL签名/replay/准入额度；不新增匿名公网管理入口。

## Alternatives considered

扩展 M6 Kind 最省一个分发点，但混入旧持久格式及成员授权语义；拒绝。把新权限字段放非critical TLV会被旧节点忽略，不能做安全协商；用明确新消息码，旧节点拒绝而非误授权。缩短父hash易省空间，但没有必要，保留32B完整引用并明确限制4父。

## Acceptance criteria

精确黄金向量、签名域/错网络/版本/长度/计数/排序/地址规范负例；最大配置+seal+CONTROL不超1200；旧向量保持逐字节一致。codec测试不宣称日志已持久化或路由已生效。

## Risks

0x14是有意的管理CONTROL扩展，旧对端不支持，不设计降级；功能位本身只是承载协商，绝不是授权证明。若未来动作超过256B或需要超过4父，必须新ADR与schema，不能静默加长。
