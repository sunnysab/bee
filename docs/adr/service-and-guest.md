# 服务所有权、因果策略与受限 Guest

**历史规范说明。** 本文中 Guest TCP 服务授权（GuestGrant、GuestConsent、capability、leaf 绑定与旧 Guest 传输）已退出运行时，仅保留已签事实的只读验签还原与历史编码规范；现行 Guest 网络接入见 [Guest 运行时](../guest-runtime.md)与 [Guest 按需发现 ADR](0016-guest-on-demand-discovery.md)。下文 PolicyKey 与 Service 对象编码继续用于历史事实还原、GuestEpoch 策略和服务策略。

服务委派、外部暴露和 Guest 接入不应将任何主体晋升为普通成员。签发者能限制访问不代表能修改或抢占他人的服务；能传输 TCP 也不等于能转发任意 IP。

**决定。** ServiceID 绑定网络、所有者公钥与 namespace；只接收已委派的实例自报自己的端口。策略保留按 key 的因果 DAG；唯一完整 ALLOW 才扩权，DENY/REVOKE、冲突和过期头拒绝，不回落祖先。历史父对象仅证明依赖，不获得当前成员或单独授权。拒绝按时间戳最后写赢，也不以删除策略头消除冲突。

Guest 由可验证的专用上下文承载，不出现在普通信任、Gossip 或拓扑中。每项 capability 有独立方向、leaf、短租约、访问绑定和额度；按 GuestID 共用地址、额度或接收上下文会造成跨资源授权和撤销牵连。每次投递前先持久预留额度；可靠承载可重传最后确认，但不会因重连重置额度或复活被撤策略。撤销关闭专用 Label、监听和对应内核连接，不清理不相关实例。节点 L3 与 TCP Service 不混用；Exposure 仍需明确租约、服务策略和应用后端认证。

### 3a. 规范 PolicyKey 与绑定查找

| 用途 | 资源 | 主体 | 动作 | 方向 |
| --- | --- | --- | --- | --- |
| GuestEpoch | NetworkScope / zero16 | AllGuests / zero32 | ISSUE_GUEST_GRANT | administration (0) |
| Guest→Member | Service / ServiceID | Guest / 派生 GuestID | CONNECT_TCP | guest_to_member (2) |
| Member→Guest | GuestLocalService / 派生 GuestLocalResourceID | FullMember / cap.MemberID | CONNECT_TCP | member_to_guest (3) |
| ExposureLease.PolicyHead | Service / lease.ServiceID | ExternalClients / zero32 | CONNECT_TCP | external_to_service (4) |
| Exposure 附加限制 | Exposure / ExposureID | FullMember / lease.Origin 的 NodeID | EXPOSE_TCP | external_to_service (4) |
| 成员 Service | Service / ServiceID | FullMember / 发起 MemberID | CONNECT_TCP | member_to_member (1) |

具体 Guest/Member 可有相应组 key（主体 ID 全零）。任一适用负向、冲突或失效头先拒绝；唯一有效正向头优先具体 key，否则用组 key。缺失 key 不生成头；Grant 必须精确绑定选中的头及当前 GuestEpoch，祖先不替代头。RECEIVE_TCP 只在相同资源、接收主体和业务方向补充限制，不能替代 Grant/Consent。反向资源从 GuestID 与 Consent 的 LocalServiceID 派生并匹配本机映射。普通成员服务在没有相应 key 时才可继承既有权利，Guest/External 始终默认拒绝。

取舍的代价是有界策略存储、重验和清理；分区或当前策略不可证明时拒绝，不以静默回收负向事实换取可用性。见[协议](../protocol.md#服务和-guest)及[编码](../protocol-encoding.md#服务与-guest-对象)。
