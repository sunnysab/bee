# ADR M6：纯 TCP 承载既有 Noise/Mesh 帧

Status: implemented

## 问题

Mesh 承载选用纯 TCP 加现有 Noise，不叠加 TLS。TCP/TLS 中的 TLS 不再是目标的一部分；既有 SDK Node 不是新增节点角色，因此不引入 mTLS 或额外成员 PKI。

## 决定

- 删除承载层的 Rustls、TLS 握手/证书/配置、专属依赖和测试证书。现有 Framed 的长度前缀、帧边界、队列、partial/idle、错误与背压规则保持。TCP 只搬运协议帧；Noise 端到端加密、邻接认证、签名 CONTROL、Counter/Replay、HopAuth、Epoch、Path/Label 与 12 字节 DATA 头不变。
- lab TCP 与受 HostPermit 保护的原生 TCP 继续显式分离。原生 raw I/O、缓存交付、设备/tuple/期限/共享额度守卫保留，不因删除 TLS 绕过准入。原生主动源绑定须精确独立授权，不因此获得额外 listener 权限。
- 旧 TLS 名字、统计、API 与 TransportKind 改为 TCP，不留兼容别名，也不保留暗中使用 TLS 的路径；现有传输标签的数值编码保留。
- 应用层 TLS/SSH 只作为业务字节流透传，Mesh 不终止业务 TLS。
- 被本 ADR 取代的历史记录标注为已取代，不改写成纯 TCP 的实测结果。

线上帧格式、长度前缀与 DATA 头字节定义见 [../protocol.md](../protocol.md)。

## 未采用

- 叠加 TLS：可以额外隐藏控制面与头部，但带来不需要的证书和双层承载复杂度，不是选定的目标。
- 另造加密或额外 Noise 流协议：会扩张密码、nonce 与格式的验收面，复用现有 Noise 即可。

## 限制

- 纯 TCP 本身不提供机密性：只有原本由 Noise 加密的内容获得保密，签名控制面与部分元数据仍然可见，不能声称整条流已加密。
- TCP 回退仍有队头阻塞和 TCP-over-TCP 的限制；软件层的 tcp_only 选项不等同于内核阻断 UDP。
- 原生物理/联合解绑仍待专项授权，public_deployment_allowed=false。

## 发送预算与断连处置

TCP 的 WouldBlock/partial 采用发送前原子预留额度、按实际写入字节退款；Control/UDP 预算不变。普通 peer 的 ENOTCONN 只结束该 carrier；设备、flags、tuple 与许可错误仍共享闭锁。
