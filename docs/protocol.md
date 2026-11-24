# 协议与兼容性

本文索引当前线上格式、认证、配置与限制，不新增或重定义 ABI。字节细节见 [E4 ABI](e4-abi.md)；各节列出的 ADR 是规则来源。

## 1. 12 字节 DATA Header

| 字节偏移 | 字段 | 当前规则 |
|---|---|---|
| 0 | Version/Type | `0x11` 为完整 IP DATA，`0x12` 为已注册的加密分片；没有增加头字节 |
| 1 | TTL | 非零，中继转发前验证，逐跳递减 |
| 2..4 | Label | 接收方本地非零 `u16`，大端；中继换成本跳出站 Label |
| 4..12 | Counter | `u64` 大端线上编码，同一 Session/方向跨 Path 共用，不能回退 |

Header 之后是加密 payload 与 16B AEAD tag；HopAuth 另追加 16B HopTag。完整包固定开销分别为 28B 和 44B，分片另有受 AEAD 保护的分片元数据，不能计作 DATA Header 的扩展。Nonce 中 Counter 使用小端，与 Header 的大端编码不同。

实现：[mesh-wire](../crates/mesh-wire/src/lib.rs)、[Session](../crates/mesh-core/src/session.rs)、[HopAuth](../crates/mesh-core/src/hop.rs)。

## 2. 身份、握手与包认证

- NetworkID、Ed25519 身份和签名的 X25519 静态密钥证书绑定；Noise XX 的 prologue 绑定双方、网络、握手 ID、版本与模式。
- EndToEnd Session 与 NeighborAuth 分离。双方 READY 确认前不发布可用的 Hop keys；邻接认证不自动授予 DATA、Relay 或管理员权限。
- Session 原子预留 Counter 区间；AEAD/MAC 成功前不提交 Replay。换密钥走新握手、新 Epoch、新 Path/Label，不原地覆盖旧密钥或重置 Counter。
- HopAuth 覆盖完整逐跳帧与 network/path/generation/epoch；中继修改 TTL/Label 后重算出站 HopTag，不解密端到端 payload。
- Cookie 只提供受限可达性证明，不是成员资格。TrustedLab 只用于显式 loopback 实验，不能作为公网降级路径。

字节与签名域见 [E4 ABI](e4-abi.md)。

## 3. CONTROL 与版本扩展

25B CONTROL Header、签名信封、精确长度与有界严格 TLV 的基础定义在 [E4 ABI](e4-abi.md)。线上注册消息为 `0x01..0x15`：`0x12` 为 Autonomy、`0x13` 为 ServiceObject、`0x14` 为 Management、`0x15` 为 Punch。Punch 的字段、阶段与准入约束见[成员间 UDP 打洞协调](member-connectivity.md#成员间-udp-打洞协调)及其线上编码。注册 codec 不等于启用功能或获得授权。

已注册的关键 TLV：

| Type | 消息 | 作用 |
|---|---|---|
| `0x8001` | READY | 关联原 COMMIT/REFRESH 的 MessageID |
| `0x8002` | SIGNAL | 绑定 SessionMode |
| `0x8003` | OFFER | 绑定 IngressMode/HopKeyEpoch |
| `0x8004` | E2E SESSION_READY | 分片能力与帧上限协商 |
| `0x8005` | PATH_REQUEST | 路径帧预算 |

- 未知关键 TLV、错误版本/长度、重复或非规范顺序拒绝；未知非关键 TLV 在转发时保留原签名字节。
- 验签、网络与时间检查前不执行业务状态转移。转发 helper 不是验签 API，调用方须先完成认证。
- UDP CONTROL 以 1200B 为运行时上限；wire codec 支持 stream 长度，不代表运行时可收任意超长 CONTROL。

约束文档：

| 范围 | 约束文档 |
|---|---|
| 自治成员/拓扑/双向 Link/路径安装 | [ADR-0009](adr/0009-autonomous-control-plane.md)、[路径退休](adr/0010-autonomous-path-retention.md)、[持久授权 floor](adr/0012-durable-authorization-floors.md) |
| 服务、Guest 与纯 TCP | [M6 服务](adr/m6-service-and-guest.md)、[Guest runtime](adr/m6-guest-runtime.md)、[纯 TCP 承载](adr/m6-raw-tcp.md) |
| M8 管理操作与签名日志 | [M8 Config ABI](adr/m8-config-abi.md)、[同步与存储](adr/m8-sync-storage.md) |
| IPAM / Guest 地址 | [IPAM](adr/m8-ipam.md)、[Guest addressing](adr/m8-guest-addressing.md) |
| Mapping / DHT | [Connectivity contracts](adr/connectivity-contracts.md)、[Port Mapping](adr/connectivity-portmapping.md)、[DHT discovery](adr/public-dht-discovery.md) |
| Native UPnP 事务/账本 | [UPnP 事务](adr/native-upnp-transactions.md) |
| 异步运行时、队列与关闭 | [Tokio 运行时](adr/tokio-runtime.md) |

## 4. 包长、分片与承载

[ADR-0006](adr/0006-overlay-fragmentation.md) 定义 `0x12` 分片、Counter 分配、有界重组与经签名 Path 预算校验。TUN MTU 保持 IPv6 的 1280B 下限，不能靠降到 1156B 规避问题。出口按 IPv4/IPv6 socket 和 remote 核算，超预算拒绝。预算来自可信隔离拓扑的静态值，动态 PMTUD 尚未实现。

现行外层承载为 UDP 或纯 TCP 加既有 Noise（[决策](adr/m6-raw-tcp.md)）。Mesh 不提供 TLS/mTLS/WSS 承载；应用自身的 TLS/SSH 作为字节流透传，Mesh 不终止也不解析。

## 5. 配置入口

- 成员配置可选 `connectivity`（STUN、Mapping、DHT）。省略或空对象不启动后端；未知字段、类型错误、越界值或缺少编译 feature 明确拒绝，不回退到普通公网 IO。字段见[成员连通性](member-connectivity.md)。
- Guest 配置包含身份、独立 pin 的网络与根、业务 namespace 句柄和签名证明包，见[Guest 运行时](guest-runtime.md)。
- M8 管理配置使用独立 `ConfigOp` 与治理 seal：完整操作固定 201B，action 至多 256B、操作至多 800B；seal 额外 118B、至多 918B；`0x14` payload 1..985B，整帧不超过 1200B；能力位 `1<<17`。未知版本、kind、flags、非规范排序、重复父、尾随字节、零标识和超限长度全部拒绝。见 [M8 Config ABI](adr/m8-config-abi.md)。

配置和签名字节只表达规则，不构成授权。执行仍需成员、ACL、租约与 Native 许可检查。

## 6. 当前限制

| 项目 | 值 |
|---|---|
| DATA 整帧 | stream 65535B；UDP 运行时 1200B |
| DATA 路径预算 | 默认 1200B；签名 Path 显式验证后最大 1472B（IPv6 underlay MTU1500 为 1452B） |
| TUN MTU | 1280B，不降到 1156B |
| 分片 | 12B 头；每组至多 64 片；单节点 32 组/256KiB；单源 4 组/64KiB；期限 5s |
| CONTROL 帧 | 25B 头；UDP 至多 1200B；stream 至多 65535B |
| CONTROL 有效期 | 发送默认 60s；接收签发后至多 300s；未来签发至多容忍 300s |
| MessageID 去重 | 至多 4096 个未过期条目，满时拒绝 |
| HopLimit | 默认 8，范围 1..8 |
| Path | hops 2..8；lease 5..600s；安装/READY 超时 10s；刷新 20s（短租约取 lease/3，至少 1s） |
| Label 生命周期 | Draining 120s，Quarantine 120s，之后可复用 |
| 重放窗口 | 端点 4096 位；Hop 入口每个 Label 独立窗口 |
| Cookie | 42B MCK1；10s 时间片；密钥 60s 轮换，漏两个周期重建 |
| 默认准入上限 | 1024 个 IP、256 个前缀；IPv4 /24、IPv6 /64 |
| Punch 轮次与额度 | 见[成员连通性](member-connectivity.md#成员间-udp-打洞协调) |
| Guest 资源 | 见[Guest 运行时](guest-runtime.md) |

运行时另有本地配置的字节率、包率、签名验证率、握手/路径/Session/重传/队列与内存上限，均为硬上限；超出即拒绝或丢弃。

## 7. 安全前置条件

- 默认监听器要求 HopAuth。`bind_trusted_lab` 仅允许 loopback 监听与目标，不接受 wildcard、公网或私网地址。
- 未完成 Noise 身份校验、模式匹配与双方 READY 前，不发布 Hop keys、动态路由、Session 或可用于业务的 Label。
- Cookie 只证明来源曾可收到挑战，不授予成员资格；资源耗尽时丢弃，不切换到 TrustedLab。
- 收包顺序为已验证 source tuple、Label/ACL/租约、MAC 与 replay，之后才改 TTL/Label 并重算出站 HopTag。
- 成员撤销或邻接失效时立即撤销包含该节点的本地路径，不等定时 tick；已释放事务不能靠重复包重新激活。
- 公网 Relay 仍禁止部署：真实公网压力、独立外部安全审计与完整 G-S1 未完成。

## 8. 验证边界

Golden vectors、属性测试、loopback、owned namespace 与物理网络证据各自成立，不能互相替代。本实现的向量通过只说明格式回归，不是独立互通证明，也不构成公网部署许可。`public_deployment_allowed=false` 仍然有效。
