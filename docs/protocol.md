# 协议与兼容性

本文给出线上格式的组成、认证规则、配置入口和运行时限制，供实现和核对使用。逐字节编码、签名域与预算见[协议编码与认证域](protocol-encoding.md)。

## 1. 12 字节 DATA Header

| 字节偏移 | 字段 | 当前规则 |
|---|---|---|
| 0 | Version/Type | `0x11` 为完整 IP 包或已协商的测速消息，`0x12` 为加密分片；没有增加头字节 |
| 1 | TTL | 非零，中继转发前验证，逐跳递减 |
| 2..4 | Label | 接收方本地非零 `u16`，大端；中继换成本跳出站 Label |
| 4..12 | Counter | `u64` 大端线上编码，同一 Session/方向跨 Path 共用，不能回退 |

Header 之后是加密 payload 与 16B AEAD tag；HopAuth 另追加 16B HopTag。完整包固定开销分别为 28B 和 44B；分片另有受 AEAD 保护的分片元数据，不能计作 DATA Header 的扩展。Nonce 中 Counter 使用小端，与 Header 的大端编码不同。

实现位置：[bee-wire](../crates/bee-wire/src/lib.rs)、[Session](../crates/bee-core/src/session.rs)、[HopAuth](../crates/bee-core/src/hop.rs)。

## 2. 身份、握手与包认证

- NetworkID、Ed25519 身份和签名的 X25519 静态密钥证书绑定；Noise XX 的 prologue 绑定双方、网络、握手 ID、版本与模式。
- EndToEnd Session 与 NeighborAuth 分离。双方 READY 确认前不发布可用的 Hop keys；邻接认证不自动授予 DATA、Relay 或管理员权限。
- Session 原子预留 Counter 区间；AEAD/MAC 成功前不提交 Replay。换密钥走新握手、新 Epoch、新 Path/Label，不原地覆盖旧密钥或重置 Counter。
- HopAuth 覆盖完整逐跳帧与 network/path/generation/epoch；中继修改 TTL/Label 后重算出站 HopTag，不解密端到端 payload。
- Cookie 只提供受限可达性证明，不是成员资格。仅在单元测试或启用 `--features lab` 的构建中提供 `bind_trusted_lab`，且只用于显式 loopback 实验，不能作为公网降级路径：它要求每个监听地址都是回环地址，否则在 `Node::bind_policy` 里以 `TRUSTED_LAB_REQUIRES_LOOPBACK` 拒绝。

## 3. CONTROL 与消息类型

25B CONTROL Header、签名信封、精确长度与有界严格 TLV 的基础定义在[协议编码与认证域](protocol-encoding.md)。线上注册消息为 `0x01..0x15`：`0x12` 为 Autonomy、`0x13` 为 ServiceObject、`0x14` 为 Management、`0x15` 为 Punch。Punch 的字段、阶段与准入约束见[成员间 UDP 打洞协调](member-connectivity.md#成员间-udp-打洞协调)。注册 codec 不等于启用功能或获得授权。

已注册的关键 TLV：

| Type | 消息 | 作用 |
|---|---|---|
| `0x0001` | E2E SESSION_READY | 非关键测速能力；双方声明后可使用。旧端点可忽略 |
| `0x8001` | READY | 对应 COMMIT/REFRESH 的 MessageID |
| `0x8002` | SIGNAL | 绑定 SessionMode |
| `0x8003` | OFFER | 绑定 IngressMode/HopKeyEpoch |
| `0x8004` | E2E SESSION_READY | 分片能力与帧上限协商 |
| `0x8005` | PATH_REQUEST | 路径帧预算 |

- 未知关键 TLV、错误版本/长度、重复或非规范顺序拒绝；未知非关键 TLV 在转发时保留原签名字节。
- 验签、网络与时间检查前不执行业务状态转移。转发 helper 不是验签 API，调用方须先完成认证。
- UDP CONTROL 以 1200B 为运行时上限；wire codec 支持 stream 长度，不代表运行时可收任意超长 CONTROL。

### 规则来源

各协议主题的决策记录（`docs/adr/`）：

| 范围 | 决策记录 |
|---|---|
| 自治成员、拓扑、双向 Link 与路径安装 | [自治控制面](adr/0009-autonomous-control-plane.md)、[路径退休](adr/0010-autonomous-path-retention.md)、[持久授权 floor](adr/0012-durable-authorization-floors.md) |
| 服务、Guest 与纯 TCP 承载 | [服务与 Guest](adr/service-and-guest.md)、[Guest 运行时](adr/guest-runtime.md)、[纯 TCP 承载](adr/raw-tcp-transport.md) |
| 管理操作与签名日志 | [管理配置编码](adr/management-config-encoding.md)、[同步与存储](adr/management-sync-storage.md)、[治理](adr/governance.md) |
| 地址分配与 Guest 地址 | [IPAM](adr/ipam.md)、[Guest 地址](adr/guest-addressing.md) |
| 映射与 DHT | [连通性约定](adr/connectivity-contracts.md)、[端口映射](adr/connectivity-portmapping.md)、[DHT 发现](adr/public-dht-discovery.md) |
| 原生网络 UPnP 事务与账本 | [UPnP 事务](adr/native-upnp-transactions.md) |
| 多路径 | [多路径](adr/multipath.md) |
| 异步运行时、队列与关闭 | [Tokio 运行时](adr/tokio-runtime.md) |

## 4. 包长、分片与承载

[分片决策](adr/0006-overlay-fragmentation.md)定义 `0x12` 分片、Counter 分配、有界重组与经签名 Path 预算校验。TUN MTU 保持 IPv6 的 1280B 下限，不能靠降到 1156B 规避问题。出口按 IPv4/IPv6 socket 和 remote 核算，超预算拒绝。预算来自可信隔离拓扑的静态值，不提供动态 PMTUD。

现行外层承载为 UDP 或纯 TCP 加既有 Noise（[决策](adr/raw-tcp-transport.md)）。Mesh 不提供 TLS/mTLS/WSS 承载；应用自身的 TLS/SSH 作为字节流透传，Mesh 不终止也不解析。

## 5. 配置入口

- 成员配置可选 `connectivity`（STUN、Mapping、DHT）。省略或空对象不启动后端；未知字段、类型错误、越界值或缺少编译 feature 明确拒绝，不回退到普通公网 IO。字段见[成员连通性](member-connectivity.md)。
- Guest 配置包含身份、独立 pin 的网络与根、业务 namespace 句柄和签名证明包，见[Guest 运行时](guest-runtime.md)。
- 管理配置使用独立 `ConfigOp` 与治理 seal：完整操作固定 201B，action 至多 256B、操作至多 800B；seal 额外 118B、至多 918B；`0x14` payload 1..985B，整帧不超过 1200B；能力位 `1<<17`。未知版本、kind、flags、非规范排序、重复父、尾随字节、零标识和超限长度全部拒绝。见[管理配置编码](adr/management-config-encoding.md)。

配置和签名字节只表达规则，不构成授权。执行仍需成员、ACL、租约与传输策略检查。

## 6. 运行限制

| 项目 | 值 |
|---|---|
| DATA 整帧 | ≤ 1472B，UDP 受路径签名预算和实际 MTU 限制 |
| DATA 路径预算 | 默认 1200B；签名 Path 显式验证后最大 1472B（IPv6 underlay MTU1500 为 1452B） |
| TUN MTU | 1280B，不降到 1156B |
| 分片 | 12B 头；每组至多 64 片；单节点 32 组/256KiB；单源 4 组/64KiB；期限 5s |
| CONTROL 帧 | 25B 头；成员 UDP 至多 1200B；成员 TCP 至多 65535B；Guest TCP 至多 1472B |
| CONTROL 有效期 | 发送默认 60s；接收签发后至多 300s；未来签发至多容忍 300s |
| MessageID 去重 | 至多 4096 个未过期条目，满时拒绝 |
| HopLimit | 默认 8，范围 1..8 |
| Path | hops 2..8；lease 5..600s；安装/READY 超时 10s；刷新 20s（短租约取 lease/3，至少 1s） |
| Label 生命周期 | Draining 120s，Quarantine 120s，之后可复用 |
| 重放窗口 | 端点 4096 位；Hop 入口每个 Label 独立窗口 |
| Cookie | 42B MCK1；10s 时间片；密钥 60s 轮换，漏两个周期重建 |
| Cookie Retry | 最多 1024 个来源、256 个前缀（IPv4 /24、IPv6 /64）；默认全局 64 次/秒，每 IP 4 次/秒，每前缀 16 次/秒；回复不超过入站 3 倍 |
| Punch 轮次与额度 | 见[成员连通性](member-connectivity.md#成员间-udp-打洞协调) |
| Node 默认状态容量 | 64 邻接、32 个半开握手（每 Peer 4 个）、128 Session、256 待发送控制事务、512 缓存应答、256 业务接收队列项、1024 路径／Label |
| 传输策略上限 | `max_connections` ≤ 4096（默认 64）、`max_bytes_per_second` ≤ 1 GiB/s（默认 64 MiB/s）、`control_objects_per_second` ≤ 4096（默认 1024）；三者都是 `TransportPolicy` 的声明上限，无 permit 时取 `DirectPolicy` 默认值，要改就用 `--policy FILE` 写出 |
| Node 默认保守内存预算 | 128 MiB 协议状态与临时工作，不是进程 RSS 上限 |
| Guest 资源 | 见[Guest 运行时](guest-runtime.md) |

运行时限制签名验证、握手工作和控制输出，以及路径、Session、重传、队列与内存占用；这些工作预算不限制已经认证的普通 DATA 吞吐。外层 IP 不再有通用包率桶。Guest 持久额度与传输策略上限仍然有效。

## 7. 安全前置条件

- `Node::bind`／`bind_with_limits` 默认 `require_hop_auth = true`，所以默认监听器要求 HopAuth。测试专用的 `bind_trusted_lab` 是唯一关闭它的构造函数，且只接受 loopback 监听与目标，不接受 wildcard、公网或私网地址。此编译门禁不改变 `IngressMode::TrustedLab` 的线上编码。
- 未完成 Noise 身份校验、模式匹配与双方 READY 前，不发布 Hop keys、动态路由、Session 或可用于业务的 Label。
- Cookie 只证明来源曾可收到挑战，不授予成员资格；资源耗尽时丢弃，不切换到 TrustedLab。
- 收包顺序为已验证 source tuple、Label/ACL/租约、MAC 与 replay，之后才改 TTL/Label 并重算出站 HopTag。
- 成员撤销或邻接失效时立即撤销包含该节点的本地路径，不等定时 tick；已释放事务不能靠重复包重新激活。
- 运输策略默认是 `DirectPolicy`：任何单播目标都可配置，只受共享速率上限约束；带 `--policy FILE` 时由那份受保护声明收窄。两种模式都不放宽上面任何一条认证前置。
- 公网 Relay 可用，但中继者必须持有带 `relay` 的票据；中继只转发带逐跳认证的密文，不能解密端到端业务数据。
- 两个独立网络之间不提供联邦互联或路由导入。

## 8. 验证边界

固定向量、属性测试、loopback、自有命名空间与物理网络证据各自成立，不能互相替代。本实现的向量通过只说明格式回归，不是与独立实现的互通证明；互通与部署结论要看对应环境下的实测。
