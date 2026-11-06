# 当前协议与兼容性

本文是当前协议的唯一导航入口，约束本轮审计源码 `5050b66a42ff9a78f27b18bf9486af5cfeb74186`。不是新协议版本，不新增或重定义 ABI；具体编码以本文链接的实现补充、ADR 和对应黄金向量为准。早期设计草案用于了解动机，不能单独证明后续能力已经实现。

## 1. 12 字节 DATA Header

| 字节偏移 | 字段 | 当前规则 |
|---|---|---|
| 0 | Version/Type | `0x11` 为完整 IP DATA，`0x12` 为已注册的加密分片；没有增加头字节 |
| 1 | TTL | 非零，中继转发前验证，逐跳递减 |
| 2..4 | Label | 接收方本地非零 `u16`，大端；中继换成本跳出站 Label |
| 4..12 | Counter | `u64` 大端线上编码，同一 Session/方向跨 Path 共用，不能回退 |

Header 之后是加密 payload 与 16B AEAD tag；HopAuth 另追加 16B HopTag。完整包固定开销分别 28B / 44B，分片另有受 AEAD 保护的分片元数据。不能把分片元数据计成 DATA Header 的扩展。Nonce 中 Counter 的编码是小端，与 Header 的大端编码不同。

实现：[mesh-wire](../crates/mesh-wire/src/lib.rs)、[Session](../crates/mesh-core/src/session.rs)、[HopAuth](../crates/mesh-core/src/hop.rs)。既有字节、AAD、Counter、Label 不因本轮审计发生修改。

## 2. 身份、握手与包认证

- NetworkID、Ed25519 身份和签名的 X25519 静态密钥证书绑定；Noise XX 的 prologue 绑定双方、网络、握手 ID、版本与模式。
- EndToEnd Session 与 NeighborAuth 分离。双方 READY 确认前不发布可用的 Hop keys；邻接认证不自动授予 DATA、Relay 或管理员权限。
- Session 原子预留 Counter 区间；AEAD/MAC 成功前不提交 Replay。换密钥走新握手、新 Epoch、新 Path/Label，不原地覆盖旧密钥或重置 Counter。
- HopAuth 覆盖完整逐跳帧与 network/path/generation/epoch；中继修改 TTL/Label 后重算出站 HopTag，不解密端到端 payload。
- Cookie 只提供受限可达性证明，不是成员资格。TrustedLab 只允许显式 loopback 实验，不能用于公网降级。

详细字节与签名域：[E4 ABI 补充](e4-abi.md)。该文件包含历史实施过程，其中“尚未实现”的阶段描述由后续对应 ADR/当前功能矩阵限定，不能当成当前能力清单。

## 3. CONTROL 与版本扩展

25B CONTROL Header、签名信封、精确长度与有界严格 TLV 的基础定义在 [E4 ABI](e4-abi.md)。线上当前注册消息是 `0x01..0x14`：早期 17 类之外，`0x12` 为 Autonomy、`0x13` 为 ServiceObject、`0x14` 为 Management。注册 codec 不等于启用功能或获得授权。

- `0x8001`：READY 关联原 COMMIT/REFRESH MessageID。
- `0x8002`：SIGNAL 绑定 SessionMode。
- `0x8003`：OFFER 绑定 IngressMode/HopKeyEpoch。
- 未知关键 TLV、错误版本/长度、重复或非规范顺序拒绝；未知非关键 TLV 的转发保留原签名字节。
- 验签、网络与时间检查前不执行业务状态转移。转发 helper 本身不是验签 API，调用方须先完成认证。
- UDP CONTROL 仍以 1200B 为运行时上限；不能因为 wire codec 支持 stream 长度就宣称运行时可收任意超长 CONTROL。

后续编码与授权规则：

| 范围 | 约束文档 |
|---|---|
| 自治成员/拓扑/双向 Link/路径安装 | [ADR-0009](adr/0009-autonomous-control-plane.md)、[路径退休](adr/0010-autonomous-path-retention.md)、[持久授权 floor](adr/0012-durable-authorization-floors.md) |
| 服务/Guest/纯 TCP | [M6 服务](adr/m6-service-and-guest.md)、[Guest runtime](adr/m6-guest-runtime.md)、[纯 TCP 决策](adr/m6-raw-tcp.md) |
| M8 管理操作/签名日志 | [M8 Config ABI](adr/m8-config-abi.md)、[同步与存储](adr/m8-sync-storage.md) |
| IPAM / Guest 地址 | [IPAM](adr/m8-ipam.md)、[Guest addressing](adr/m8-guest-addressing.md) |
| Mapping / DHT | [Connectivity contracts](adr/connectivity-contracts.md)、[Port Mapping](adr/connectivity-portmapping.md)、[DHT discovery](adr/public-dht-discovery.md) |
| Native UPnP 事务/账本 | [UPnP 事务](adr/native-upnp-transactions.md) |

## 4. 包长、分片与承载

[ADR-0006](adr/0006-overlay-fragmentation.md) 定义 `0x12` 分片、Counter 分配、有界重组与经签名 Path 预算校验；TUN MTU 保持 IPv6 的 1280B 下限，不能靠降低到 1156B 隐藏问题。真实出口按 IPv4/IPv6 socket 和 remote 核算，超预算拒绝。动态 PMTUD 尚未实现。

现行外层承载为 UDP 或 [纯 TCP + Noise](adr/m6-raw-tcp.md)。Mesh TLS/mTLS/WSS 不在当前实现内；应用层自身 TLS/SSH 字节透传。历史 [TLS ADR](adr/0007-tls-frame-fallback.md) 与旧 PASS 仅用于追溯，不应覆盖后续纯 TCP 决策。

## 5. 验证边界

Golden vectors、属性测试、真实 loopback、owned namespace、物理网络证据必须分开。它们不是独立实现互操作证明，也不构成公网部署许可。当前可复验命令、ignored 测试清单、未执行 Native Gate 与实际源码哈希见 [本轮复验说明](audit/REPRODUCING.md) 与 [功能矩阵](audit/FEATURE-MATRIX.md)。
