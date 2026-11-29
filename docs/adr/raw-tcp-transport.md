# 纯 TCP 承载既有 Noise/Mesh 帧

## 问题

Mesh 承载使用纯 TCP 加现有 Noise，不叠加 TLS。既有 SDK Node 不是新增节点角色，因此不引入 mTLS 或额外成员 PKI。

## 决定

- 承载层不包含 Rustls、TLS 握手、证书与相关配置，也不需要测试证书。Framed 使用两字节长度前缀。成员 TCP CONTROL 允许 65535B；DATA 与 Guest 帧限 1472B。队列限 64 帧及 120 KiB；部分帧期限 5 秒、空闲期限 45 秒。只有在消费签名 CONTROL 后才能收取该成员的输入额度，帧解析本身不收取。TCP 只搬运协议帧；Noise 端到端加密、邻接认证、签名 CONTROL、Counter/Replay、HopAuth、Epoch、Path/Label 与 12 字节 DATA 头不变。
- lab TCP 与受 HostPermit 保护的原生 TCP 继续显式分离。原生 raw I/O、缓存交付、设备/tuple/期限/共享额度守卫保留，不因没有 TLS 而绕过准入。原生主动源绑定须精确独立授权，不因此获得额外 listener 权限。
- 传输相关名字、统计、API 与 TransportKind 一律使用 TCP 表述，不留 TLS 兼容别名，也不保留暗中使用 TLS 的路径；现有传输标签的数值编码保留。
- 应用层 TLS/SSH 只作为业务字节流透传，Mesh 不终止业务 TLS。

线上帧格式、长度前缀与 DATA 头字节定义见 [../protocol.md](../protocol.md)。

## 未采用

- 叠加 TLS：可以额外隐藏控制面与头部，但带来不需要的证书和双层承载复杂度，不是选定的目标。
- 另造加密或额外 Noise 流协议：会扩张密码、nonce 与格式的验收面，复用现有 Noise 即可。

## 限制

- 纯 TCP 本身不提供机密性：只有原本由 Noise 加密的内容获得保密，签名控制面与部分元数据仍然可见，不能声称整条流已加密。
- TCP 回退仍有队头阻塞和 TCP-over-TCP 的限制；软件层的 tcp_only 选项不等同于内核阻断 UDP。
- 纯 TCP 承载与 UDP 一样受 `TransportPolicy` 约束：默认 `DirectPolicy` 只做单播形状检查并施加共享速率上限，`--policy FILE` 时由受保护声明收窄。
- 直连（无 permit）的 TCP 承载表也受 `DirectPolicy::limits().max_connections` 约束：超过声明上限的连接以 `TCP_CARRIER_NOT_PERMITTED` 拒绝，tuple 形状不符合单播规则以 `TCP_CARRIER_TUPLE_INVALID` 拒绝。这两个码取代了已删除的 `TCP_LAB_SCOPE_REQUIRED`。

## 发送预算与断连处置

TCP 的 WouldBlock/partial 采用发送前原子预留额度、按实际写入字节退款；原生许可字节额度仍然有效；普通 DATA 不再有通用 Node／Peer 字节桶。普通 peer 的 ENOTCONN 只结束该 carrier；设备、flags、tuple 与许可错误仍共享闭锁。

TCP 的逻辑席位可以共用 UDP 地址，但认证、期限、实际 I/O 与队列分别记录。新流须完成 Cookie/Noise 才参与业务选择；挂接、关闭或替换 TCP 不撤销仍健康的 UDP。旧流的半开握手、挑战、部分写与重传不会复制到新流。
