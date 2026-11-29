# 协议编码与认证域

本文件定义报文的线上与落盘编码、认证域和有界预算。使用规则、运行限制与安全前置条件见[协议与兼容性](protocol.md)。所有整数为无符号大端，唯一例外是 DATA nonce 中的 Counter 使用小端；结构体内存布局不是 ABI。

DATA 的 `0x11` 表示完整 IP 包或已协商的测速消息，`0x12` 表示加密分片。[分片规则](adr/0006-overlay-fragmentation.md)规定签名路径预算，最大 DATA 整帧为 1472B（UDP 还受实际路径 MTU 和签名预算限制）。成员 CONTROL 的整帧上限按承载区分：UDP 1200B、TCP 65535B；Guest TCP 的 DATA 与 CONTROL 均限 1472B。

字节标记、签名域和持久文件名都是兼容性约定。标记中的历史前缀仅用于匹配既有格式，不能当作功能名，也不能在不迁移数据或协商协议版本的情况下改写。

## 标识与证书

```text
NodeID    = BLAKE3("mesh-node-id-v1\0"    || ed25519_public[32])
NetworkID = BLAKE3("mesh-network-v1\0"    || network_root[32])
```

证书恰好 176B：

```text
network[32] || ed25519_public[32] || noise_static[32]
            || not_before:u64 || not_after:u64 || signature[64]
```

签名输入为 `"mesh-identity-bind-v1\0" || 证书前 112B`，签名算法 Ed25519 strict verify。校验条件：

- `network` 必须等于本地 Trust 的 NetworkID；
- `not_before <= now < not_after`，边界上的 `not_before == now` 有效、`not_after == now` 无效；
- `noise_static` 必须等于 Noise 握手中看到的对端静态公钥；
- 由 `ed25519_public` 派生的 NodeID 必须在本地 allowlist 中，且等于预期对端 NodeID。

本实现签发的证书有效期为 `now-1 .. now+7200` 秒；信任只来自本地 Ed25519 allowlist，自签不产生成员资格。

持久私钥文件恰好 132B，只写入调用方指定的受保护输出：

```text
"MKI1" || ed25519_seed[32] || noise_private[32] || noise_public[32]
       || SHA256("mesh-private-identity-v1\0" || 前 100B)[32]
```

读取时校验魔数、校验和、长度与 Noise 公私钥配对，任一项不符即拒绝；不存在自动覆盖。

## Noise 握手

套件固定为 `Noise_XX_25519_ChaChaPoly_BLAKE2s`。发起方明确指定角色，不按 NodeID 排序；本地与对端 NodeID 相同或 `handshake_id` 全 0 时拒绝。EndToEnd 模式还要求双方成员记录都有 data 权限。

```text
prologue = "mesh-noise-v1\0" || network[32] || initiator[32] || responder[32]
                          || handshake_id[16] || 0x01 || 0x01 || session_mode:u8
```

其中 `initiator`、`responder` 是 NodeID，`0x01 || 0x01` 是 data_version 与 control_version，`session_mode` 为 1（EndToEnd）或 2（NeighborAuth）。角色由字段顺序绑定。

第一条 Noise 消息 payload 为空，出现非空 payload 即拒绝。第二、三条 payload：

```text
payload_version:u8=1 || session_mode:u8 || cert_len:u16=176 || cert[176]
                     || contribution_len:u8 || contribution
```

`contribution_len` 必须是 0（EndToEnd）或 32（NeighborAuth），且与证书长度一起决定 payload 总长；长度、版本或模式任一不符立即拒绝。Neighbor 的 32B 贡献只存在于 Noise 加密 payload 内。

```text
EpochContextID = BLAKE3("mesh-epoch-ctx-v1\0" || h_final)[0..16]
```

`h_final` 是 msg3 完成后的完整 Noise handshake hash。会话密钥取 snow 的标准 Split 原始输出，不新增 KDF；`raw split` feature 仅为取用该输出，因为 snow 的 transport 接口不暴露自定义 AAD。initiator→responder 使用 i_key，responder→initiator 使用 r_key。

密钥以 zeroize 容器保管，RustCrypto 密码对象开启 zeroize。

## DATA 加密

```text
AAD   = "mesh-data-v1\0" || type:u8 || network[32] || initiator[32]
                         || responder[32] || direction:u8 || epoch[16]
nonce = 0x00000000 || counter:u64_le        （12B）
```

- `type` 是实际 DATA Type 字节，`0x11` 或 `0x12`，不得两者混用；分片仅替换 AAD 中的这一个字节，其余字节不变。
- `direction` 为 0 表示 initiator→responder，1 表示反向。
- AAD 不含 Label、TTL 与 Counter：Label 与 TTL 是逐跳可变字段，Counter 由 nonce 绑定。
- 密文后接 16B AEAD tag；HopAuth 再追加 16B HopTag，不进入 E2E AAD。

每个发送 Session 持有一个 `AtomicU64`，所有 Path 共用同一 Counter 空间，不按 Path 复制。分片在加密前一次性原子预留整组连续区间，任一片失败也不回滚已烧掉的号。接收侧以 `&mut` 串行化「窗口检查、认证、提交」：`Replay::allows` 失败即拒绝且不提交，AEAD 失败即拒绝且不提交，认证成功才 `commit`。认证成功但内层 IP 非法的 Counter 已被消耗。

重放窗口固定 4096 位。达到 `2^32` 包或会话满 3600 秒后拒绝继续加密，必须重新握手、换新 Epoch 与新 Path/Label；旧 Epoch 通过旧 Label 排空，释放最后引用后才删除并清零 Session。Counter、密钥与 Label 不跨进程重启恢复。

### 测速明文

仅双方通过 E2E `SESSION_READY` 协商后可用。测速消息沿已安装的 HopAuth 路径放入单个 `0x11` 帧，不分片，也不交给 TUN。外层标签、计数器、AEAD 与 HopTag 的编码保持不变；中继按普通 DATA 转发。

明文格式为 `be 4e 43 48 || version:u8=1 || kind:u8 || body`，总长最多 1152B。`run` 为非零 `u32`。

| Kind | 消息 | Body |
|---|---|---|
| 1 | Ping | `run:u32 \|\| seq:u32` |
| 2 | Pong | `run:u32 \|\| seq:u32` |
| 3 | Chunk | `run:u32 \|\| seq:u32 \|\| data[1..1138]` |
| 4 | Begin | `run:u32 \|\| budget_ms:u16 \|\| budget_bytes:u32` |
| 5 | End | `run:u32 \|\| sent_bytes:u32 \|\| elapsed_ms:u32` |
| 6 | Summary | `run:u32 \|\| received_bytes:u32 \|\| received_packets:u16 \|\| elapsed_ms:u16` |

Pong 回显 Ping 的 `run` 与 `seq`。Summary 只统计唯一 Chunk 序号和负载，`elapsed_ms` 由接收端单调时钟计量；为 0 表示时长不可用。吞吐使用 Summary 的时长，不使用 End 的时长。

## CONTROL 信封

固定 25B header、186B 最小 signed body。进入解码器前按实际承载选择上限。先校验 25B 头、两层长度、总帧上限、已注册类型、HopLimit 1..8 与广播/定向 recipient 规则，再提供借用式签名字节视图；未知类型或格式不会先触发验签。core 对原始字节验签、核验成员与时间，然后解析 payload。

- 发送默认有效期 60 秒；接收允许签发后至多 300 秒，未来签发时间最多容忍 300 秒，且不因此延长过期时间。
- sequence 从 1 单调递增；重传保持签名字节完全不变。持久身份的序号必须与身份一同持久化，或改用经认证的 boot 实例域。
- MessageID 去重缓存最多 4096 个未过期条目；每个 Origin 有 8 个保留位置，超出部分竞争共享区。满时拒绝而非驱逐 live 条目；同 origin+ID 但签名字节不同拒绝。RPC 不使用 Origin 的全局 Sequence 高水位拒绝乱序；通告的记录版本另行管理，不复用 RPC 去重缓存。业务幂等由 PathID/generation 与握手 ID 保证。
- ACK 是逐跳传输确认，recipient 为实际上一跳（不一定是原签名者），被确认的 ID 是原信封 ID；它不等于业务成功。ACK 与 PROBE_ACK 不再被确认，READY 才证明状态提交。
- 默认 hop_limit=8；转发只减 hop_limit，不改签名体。预设 NodeID→下一跳的控制路由不依赖 DATA Label。

## CONTROL Payload

每条 payload 末尾均有 `ExtensionsLen:u16` 与有界 TLV，空扩展写 0，无额外 padding；固定数组无长度前缀。Candidate 至多 16 项、Hop 至多 8 个。

| code | 字段（末尾统一追加扩展长度和 TLV） |
|---|---|
| 01 SIGNAL | handshake_id[16], step:u8, cookie[16], noise_len:u16, noise[noise_len]；step2/3 Cookie 必须为 0 |
| 02 SESSION_READY | handshake_id[16], epoch[16], handshake_hash[32], data_version:u8, control_version:u8 |
| 03 CANDIDATE | batch:u64, count:u8, records[count]；每记录 27B：id:u32, family:u8, transport:u8, kind:u8, priority:u16, port:u16, ip[16] |
| 04 PROBE | probe_id[16], path[16], challenge[16], candidate:u32 |
| 05 PROBE_ACK | probe_id[16], path[16], response[16], candidate:u32, observed_family:u8, observed_port:u16, observed_ip[16] |
| 06 REQUEST | path[16], epoch[16], source[32], target[32], count:u8, hops[count][32], lease:u16, policy_hint:u16, generation:u32 |
| 07 OFFER | path[16], hop_index:u8, input_label:u16, downstream_node[32], downstream_label:u16, generation:u32, action:u8, granted_lease:u16 |
| 08 COMMIT | path[16], generation:u32 |
| 09 READY | path[16], generation:u32, granted_lease:u16；必需关键 TLV `0x8001` 携带请求 ID |
| 0A ABORT | path[16], generation:u32, reason:u16（1..5） |
| 0B RELEASE | path[16], generation:u32 |
| 0C REFRESH | path[16], generation:u32, requested_lease:u16 |
| 0D NODE_ANNOUNCE | noise_static[32], features:u64, relay:u8, ttl:u32 |
| 0E LINK_ANNOUNCE | neighbor[32], link[16], status:u8, transport:u8, rtt:u32, loss:u32, cost:u32, ttl:u16 |
| 0F ACK | message_id[16], stage:u8（Received=0, Accepted=1, AlreadyProcessed=2） |
| 10 SERVICE_ANNOUNCE | service[16], instance[16], protocol:u8, port:u16, flags:u16, ttl:u32 |
| 11 ERROR | message_id[16], path[16], reason:u16（1..10） |

`0x12`..`0x15` 见[协议索引](protocol.md#3-control-与消息类型)；Punch 的字段与线上编码见[成员连通性](member-connectivity.md#punch-包格式)。未注册类型被拒绝，不降级为其它消息解析。

REQUEST 的 generation 位于固定字段末尾，必须非 0；PathID 非 0 且每次重建取新随机值。同 PathID 的内容与 generation 不可变，旧世代不得替换已有事务。

## TLV 注册

| Type | 适用消息 | Value |
|---|---|---|
| `0x0001` | E2E SESSION_READY（非关键，可选） | `version:u8=1`（1B）；双方的已验签 READY 均携带时才启用测速 |
| `0x8001` | READY | 对应 COMMIT/REFRESH 的 MessageID[16]，必须存在且非零 |
| `0x8002` | SIGNAL（所有 Noise 步骤） | `SessionMode:u8`，1=EndToEnd、2=NeighborAuth，与 prologue 及已保存 HandshakeID 的模式一致 |
| `0x8003` | OFFER | `IngressMode:u8 || HopKeyEpochID[16]`，1=TrustedLab 且 epoch 全 0；2=HopAuth 且 epoch 必须匹配已认证邻接 |
| `0x8004` | E2E SESSION_READY（可选） | `version:u8=1 || max_inner:u16=65535 || max_frame:u16=1472`（5B）；缺失表示只支持 Type1 |
| `0x8005` | PATH_REQUEST（可选） | `frame_budget:u16`（2B），1200..1472；缺失表示 1200 策略 |

必填项缺失、出现未知值或长度错误、重复，或由错误消息类型携带，均拒绝。`0x8001` 把 READY 关联到具体 COMMIT/REFRESH；仅按 PathID 匹配不能延长租约。

`0x8004` 的交集按 E2E Epoch 冻结：发起方基于本地支持与对端声明求交集后重新构造自己的确认，不盲目回显；响应方检查确认是自己声明的子集。Neighbor 模式不得授予业务能力。`0x8005` 的预算在双方 READY/hash/Epoch 校验后生效，与 PathID/generation 一同不可变。

TLV 集合最多 32 项、1024B，Type 严格升序；未知非关键项可忽略，未知关键项拒绝。忽略不等于允许重编码转发：中继必须转发原始 SignedBody 与 Signature。

## 路径事务

- hops 含源与目标，2..8 且无重复；lease 5..600 秒，不协商，READY 必须回显请求值。全链检查成员与 Relay ACL；每节点验证相邻链段，端点验证对应 Session/Epoch。
- REQUEST、COMMIT、REFRESH、RELEASE 由 source 端到端签名，recipient=target；中间跳按有序 hops 转发原信封。RELEASE 仅 source 有权发起。
- OFFER 由每个接收方签署自己的标签决定，recipient=上一个 hop。只接受来自下一个 hop 且 hop_index 正确的 OFFER；终点 OFFER 的下游 NodeID 与 label 均为 0，其他 OFFER 的下游必须是 hops 中紧接的节点且 label 非 0。source 不验证完整 OFFER 签名链，终点签署 READY。恶意中继仍可拒绝服务，设计不承诺可信转发。
- 每跳本地 ACTIVE 后才向下游转发 COMMIT；终点本地 ACTIVE 后返回自己的 READY，recipient=source。READY 回程逐跳验证同一 PathID/generation，不得伪造成中继的 READY。source 必须匹配等待中的 COMMIT/REFRESH message_id 后才启用或续租出站 Path。
- 租约与安装超时使用本地单调秒。源端 deadline 为发出 COMMIT/REFRESH 的单调时刻加 lease，不以收到 READY 的时刻延后。
- 安装或等待 READY 超过 10 秒则 ABORT。source 每 20 秒刷新，短租约取 lease/3 且至少 1 秒。任一 ACL、邻接或租约失效立即停止使用，不得靠重复包重新激活已释放事务。
- 超时与租约过期使用注册的 Expired=4，撤权使用 ACLDenied=3。
- Draining 可转发或接收在途旧包，但受租约约束；120 秒后 Quarantine，再 120 秒后可复用。撤权立即停止 DATA，同时保留隔离槽位。Pending 不接收 DATA。
- 路径上任意节点可报告 ABORT，仅沿该路径传播；只清理该 Path，不删除共享 Session。先 ACK 不能作为业务成功。

## HopAuth

`bee_core::hop` 实现 HKDF-SHA256 方向密钥、HopKeyEpochID 与覆盖完整 DATA 帧的 16B HMAC-SHA256 HopTag；验证使用恒定时间截断比较，密钥与派生临时输入使用清零容器。

- 入口只接受已被上层选为 HopAuth 的完整帧：检查 44..65535B、版本/TTL/Label，然后校验覆盖整帧的 HopTag 和该 Label 的 2048 位 Replay 窗口。只有认证及运行时授权均成功才提交窗口；失败不改窗口，也不转发。
- 返回不含 HopTag 的 DataFrame 长度，端点只把该前缀交给 E2E AEAD。
- 每个已安装 Label 只注册一个认证实例，禁止按 Worker 各建独立窗口；多 Worker 共享时须用同一把锁覆盖整个验证。
- 中继改 TTL/Label 后以出站方向密钥重算 16B HopTag；Counter、Ciphertext 与 E2E Tag 不变。跨显式承载模式需要增长时才分配新缓冲区。
- HopAuth 原语不验证成员、ACL、lease 或真实 source tuple。运行时先按实际承载与 Label 检查当前成员、撤销、路径租约和管理策略；TTL／Label 改写、Replay 提交和路径计数只发生在这些检查与 HopAuth 均通过之后。读取内层地址和 E2E AEAD 依旧在端点。NAT 重绑定的只读预检验证 MAC 和 Replay 资格后才允许消耗候选额度，不提交 Label 窗口。

## 无状态 Cookie

`bee_wire::cookie::Retry` 精确编码 42B MCK1，拒绝尾随、截断与错误版本；`bee_core::cookie::CookieKeys` 将 Cookie 绑定 NetworkID、真实源地址与端口、HandshakeID 和 10 秒时间片，接受当前与上一时间片及对应密钥，并提供显式轮换。密钥独立由 CSPRNG 生成，60 秒轮换。

Cookie 仅证明该来源曾能收到挑战，不证明成员身份、不授予 Session、Label、路由或 Relay 权限。未验证来源只允许直接 SIGNAL1：零 Cookie 时单包回复 42B MCK1，不验签、不创建 Noise 状态；非零 Cookie 先验证，再进入成员验签与 Noise。只在拟发未验证响应时才使用有界的源 IP／前缀 Retry 表；回复须不超过已收字节的 3 倍。Guest 在 Cookie 验证前只查看有界的借用视图，验签按实际尝试计数；完整 Noise 静态密钥证明之前不发布 Grant／Consent 或发起 Guest IPAM 注册。

## Neighbor 与 EndToEnd 的分离

`Handshake::new` 建立 EndToEnd，`new_neighbor` 建立 NeighborAuth，二者使用不同的认证 prologue 与不同的模式校验。Neighbor 完成后只派生 Hop keys，不生成可用于业务 DATA 的 Session。`finish` 与 `finish_neighbor` 拒绝互换模式。Neighbor 临时密钥只存在于 HalfOpen，双方 READY 确认后才发布到独立 Hop registry，不计入业务 Session，也不授予 DATA、Relay 或管理员权限。

同一 Peer 的 UDP 和 TCP 可各有一个进行中的 Neighbor 握手；同类并发碰撞返回 BUSY 并按超时收敛。Noise 后续步骤、Cookie Retry 与迟到 READY 都匹配该尝试的实际承载及 tuple。

## 分流与承载

- `MCK1` 具有独立分类，但分类不代表合法 Cookie。STUN Binding Request/Indication 通过完整标准头与长度检查后识别；响应必须匹配调用方未完成事务，且调用方另验实际 UDP socket、代次与服务器地址。无事务时 `0x11` 仍按 DATA 处理。同一 STUN 事务复用请求字节和 TransactionID：初始 RTO 500 ms，按指数退避，5 秒或四次尝试封顶。
- 外层为 UDP 或纯 TCP，两者复用同一 Noise 握手（[纯 TCP 承载](adr/raw-tcp-transport.md)）。TCP 只搬运有界帧；长度前缀为 2B，输出队列同时限 64 帧、120 KiB。部分帧期限 5 秒；空闲期限 45 秒，覆盖 20 秒的最长探测周期、一次错过的探测及 5 秒余量。成员 CONTROL 的身份与工作额度在验签消费端处理，不由 TCP 帧解析器判定。身份、机密性与重放保护来自 Noise、Counter/Replay、HopAuth 与 Path/Label。签名控制面和部分元数据仍可见。

## 有界预算

| 项目 | 值 |
|---|---|
| UDP CONTROL 整帧 | ≤ 1200B（payload ≤ 989B） |
| 成员 TCP CONTROL 整帧 | ≤ 65535B（payload ≤ 65324B） |
| Guest TCP CONTROL 整帧 | ≤ 1472B（payload ≤ 1261B） |
| DATA 整帧 | ≤ 1472B，UDP 另受实际路径 MTU 限制 |
| SIGNAL 的 Noise 长度 | UDP ≤ 947B；stream ≤ 65282B |
| DATA 分片 payload | `FragmentID:u64 || TotalLen:u16 || Offset:u16 || Chunk[1..]`，固定头 12B |
| 重组 | 单节点 32 组/256KiB；单源 4 组/64KiB；每组 ≤ 64 片；期限 5 秒 |
| 条目上限 | Candidate ≤ 16 项；Path ≤ 8 节点；TLV ≤ 32 项/1024B |

编码器在写长度前执行整帧上限检查。成员 TCP 的上限不放宽 UDP、DATA、Guest 或特定 CONTROL 消息的预算。建立业务路径后不再经过外层 IP 包率桶、全局/每 Peer DATA 字节桶或 Label 包率桶；队列、重组、表容量，以及签名 Guest 能力与传输策略上限仍然有效。

## 设计参考与验证边界

[RFC 8656 §3](https://www.rfc-editor.org/rfc/rfc8656.html#section-3) 的授权先行、[RFC 8489 §6](https://www.rfc-editor.org/rfc/rfc8489.html#section-6) 的 RTO，以及 [RFC 8838](https://www.rfc-editor.org/rfc/rfc8838.html)／[RFC 8445 §7.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3) 的增量候选与触发检查是设计参考；Mesh 承载、Punch 和权限模型不宣称实现 TURN 或 ICE，STUN 收集器也不宣称完整 RFC 8489 兼容。

固定向量、属性测试与 loopback 测试只说明本实现的格式与状态机回归，不是与独立实现的互通证明。Cookie 准入、HopAuth 与分片的回归结果不能外推为任意公网环境下的安全或可达性结论；公网部署的实测范围见[部署到一台 Linux 主机](deployment.md#12-已实测与未验收)。
