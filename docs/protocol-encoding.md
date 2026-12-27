# 协议编码与认证域

本参考描述当前线格式、认证域和持久编码。授权和状态转移见[协议行为](protocol.md)。除明确标注小端的 DATA nonce Counter 外，整数为无符号大端；结构体内存布局不是 ABI。只接受相应格式的已注册魔数、版本和类型，不根据相似布局猜测协议。

本文中的 GuestGrant、GuestConsent、旧 Guest SIGNAL1/TLV、Guest TCP CONTROL 预算与 `bee-guest-bundle-v1` 属于历史签名格式，仅用于已验证历史事实的还原校验；它们不再授予运行时访问权限，现行 Guest 网络接入使用 `L3P1`/`L3Q1`/`L3R1`/`L3N1`/`L3O1` 证明，见 [Guest 运行时](guest-runtime.md)。

Bee 的四字节魔数只标识对象，由大写 ASCII 字母组成。需要区分布局时使用独立的 `schema` 或 `version` 字段；子类型使用 `kind` 或 `type` 字段。旧魔数不受支持，不能通过改写文件头或重算校验和来恢复存量文件。

## 标识与证书

```text
NodeID    = BLAKE3("mesh-node-id-v1\0"    || ed25519_public[32])
NetworkID = BLAKE3("mesh-network-v2\0"    || network_root[32])[0..6]
```

NetworkID 用 12 位小写十六进制表示。NodeID 与根公钥均为 32 字节。证书恰好 150B：

```text
network[6] || ed25519_public[32] || noise_static[32]
            || not_before:u64 || not_after:u64 || signature[64]
```

签名输入为 `"mesh-identity-bind-v1\0" || 证书前 86B`，签名算法 Ed25519 strict verify。校验条件：

- `network` 必须等于预期的对端 NetworkID；成员会话使用本地 Trust 的 NetworkID；
- `not_before <= now < not_after`，边界上的 `not_before == now` 有效、`not_after == now` 无效；
- `noise_static` 必须等于 Noise 握手中看到的对端静态公钥；
- 由 `ed25519_public` 派生的 NodeID 必须等于预期对端 NodeID。成员会话还须通过本地 allowlist。

Noise 握手生成的证书窗口为 `now.saturating_sub(300) .. now.saturating_add(7200)` 秒。证书自签不产生成员资格；跨网授权来自已验证的成员凭据及委派。

持久私钥文件恰好 132B，只写入调用方指定的受保护输出：

```text
"KEYS" || ed25519_seed[32] || noise_private[32] || noise_public[32]
       || SHA256("mesh-private-identity-v1\0" || 前 100B)[32]
```

读取时校验魔数、校验和、长度与 Noise 公私钥配对，任一项不符即拒绝；不存在自动覆盖。

`TCKT` 成员票据为 163 字节：`magic[4] || network[6] || issuer_public[32] || subject_public[32] || revision:u64 || not_before:u64 || expires:u64 || flags:u8 || signature[64]`。签名域为 `mesh-membership-v1\0`，覆盖前 99 字节。flags 的低三位依次是 `relay`、`data`、`revoked`，其余须为零；撤销不得同时携权。revision 非零，`not_before <= wall < expires`；有限票据最多 3600 秒，`u64::MAX` 显式长期有效。格式有效不替代受信 Authority 验签和持钥证明。

## Noise 握手

套件固定为 `Noise_XX_25519_ChaChaPoly_BLAKE2s`。发起方明确指定角色，不按 NodeID 排序；本地与对端 NodeID 相同或 `handshake_id` 全 0 时拒绝。EndToEnd 模式还要求双方成员记录都有 data 权限。

```text
prologue = "mesh-noise-v1\0" || scope[32] || initiator[32] || responder[32]
                          || handshake_id[16] || 0x01 || 0x01 || session_mode:u8
```

上述 prologue 用于成员会话。`scope` 是 32 字节的会话作用域，成员网络使用 6 字节 NetworkID 后接 26 字节零。DATA 的 AAD 与 CONTROL 信封也采用同一作用域。`initiator`、`responder` 是 NodeID，`0x01 || 0x01` 是 data_version 与 control_version，`session_mode` 为 1（EndToEnd）或 2（NeighborAuth）；3 为已移除的旧跨网模式，收到即拒绝。角色由字段顺序绑定。

第一条 Noise 消息 payload 为空，出现非空 payload 即拒绝。成员会话的第二、三条 payload：

```text
payload_version:u8=1 || session_mode:u8 || cert_len:u16=150 || cert[150]
                     || contribution_len:u8 || contribution
```

`contribution_len` 必须是 0（EndToEnd）或 32（NeighborAuth），且与证书长度一起决定 payload 总长；长度、版本或模式任一不符立即拒绝。32 字节贡献只存在于 Noise 加密 payload 内。

```text
EpochContextID = BLAKE3("mesh-epoch-ctx-v1\0" || h_final)[0..16]
```

`h_final` 是 msg3 完成后的完整 Noise handshake hash。会话密钥取 snow 的标准 Split 原始输出，不新增 KDF；`raw split` feature 仅为取用该输出，因为 snow 的 transport 接口不暴露自定义 AAD。initiator→responder 使用 i_key，responder→initiator 使用 r_key。

密钥以 zeroize 容器保管，RustCrypto 密码对象开启 zeroize。

## DATA 加密

固定头 12 字节：`type:u8 || ttl:u8 || label:u16 || counter:u64`，之后依次为 AEAD 密文、16 字节 AEAD tag、生产路径上的 16 字节 HopTag。`type=0x11` 是完整 IP 包或已协商测速载荷，`0x12` 是加密分片。TTL 和 Label 非零；Label 为接收方本地值，中继可改写这两个字段，但不能改 Counter 或端到端密文。

```text
AAD   = "mesh-data-v1\0" || type:u8 || scope[32] || initiator[32]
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

明文格式为 `"BNCH" || version:u8=1 || kind:u8 || body`，总长最多 1156B。`run` 为非零 `u32`。首字节 `B`（`0x42`）的 IPv4 IHL 低于最小值，也不是 IPv6，因而不会与合法的内层 IP 包混淆。

| Kind | 消息 | Body |
|---|---|---|
| 1 | Ping | `run:u32 \|\| seq:u32` |
| 2 | Pong | `run:u32 \|\| seq:u32` |
| 3 | Chunk | `run:u32 \|\| seq:u32 \|\| data[1..1142]` |
| 4 | Begin | `run:u32 \|\| budget_ms:u16 \|\| budget_bytes:u32` |
| 5 | End | `run:u32 \|\| sent_bytes:u32 \|\| elapsed_ms:u32` |
| 6 | Summary | `run:u32 \|\| received_bytes:u32 \|\| received_packets:u16 \|\| elapsed_ms:u16` |

Pong 回显 Ping 的 `run` 与 `seq`。Summary 只统计唯一 Chunk 序号和负载，`elapsed_ms` 由接收端单调时钟计量；为 0 表示时长不可用。吞吐使用 Summary 的时长，不使用 End 的时长。

## CONTROL 信封

```text
Header[25] = "CTRL" || version:u8=1 || message_type:u8 || hop_limit:u8
                    || body_len:u16 || message_id[16]
Body = scope[32] || origin_public[32] || recipient[32] || sequence:u64
                   || issued:u64 || expires:u64 || payload_len:u16
                   || payload[payload_len] || signature[64]
SignatureInput = "mesh-control-v1\0" || version:u8 || message_type:u8
                   || message_id[16] || BodyWithoutSignature
```

`body_len = 186 + payload_len`；广播仅用于 `0x0D`、`0x0E`、`0x10` 且 recipient 全零，其他类型为定向。魔数与 HopLimit 不在签名域内；转发只减 HopLimit。

固定 25B header、186B 最小 signed body。进入解码器前按实际承载选择上限。先校验 25B 头、两层长度、总帧上限、已注册类型、HopLimit 1..8 与广播/定向 recipient 规则，再提供借用式签名字节视图；未知类型或格式不会先触发验签。业务状态在相应作用域的载荷、原始字节签名、身份和时间验证完成后更新。

- 发送默认有效期 60 秒；接收允许签发后至多 300 秒，未来签发时间最多容忍 300 秒，且不因此延长过期时间。单跳组播控制 `0x1B` 的信封有效期最多 5 秒，接收时剩余期限不超过 6 秒；成员时钟需同步。
- sequence 从 1 单调递增；重传保持签名字节完全不变。持久身份的序号必须与身份一同持久化，或改用经认证的 boot 实例域。
- MessageID 去重缓存最多 4096 个未过期条目；每个 Origin 有 8 个保留位置，超出部分竞争共享区。满时拒绝而非驱逐 live 条目；同 origin+ID 但签名字节不同拒绝。RPC 不使用 Origin 的全局 Sequence 高水位拒绝乱序；通告的记录版本另行管理，不复用 RPC 去重缓存。业务幂等由 PathID/generation 与握手 ID 保证。
- ACK 是逐跳传输确认，recipient 为实际上一跳（不一定是原签名者），被确认的 ID 是原信封 ID；它不等于业务成功。ACK 与 PROBE_ACK 不再被确认，READY 才证明状态提交。
- 默认 hop_limit=8；转发只减 hop_limit，不改签名体。预设 NodeID→下一跳的控制路由不依赖 DATA Label。

成员路径使用签名 PROBE / PROBE_ACK 确认双向可达。信封绑定网络作用域、发送者和接收者，hop_limit 为 1。两端在已认证端点分别维护请求和应答的序号水位；应答须匹配本端尚未确认的 probe_id 和 challenge，确认时同时移除该请求及更早的请求。应答中的观测地址不改变会话端点。跨网关系成员会话与路径质量使用关系密文内的 `PRB1` 探测，不使用该控制消息。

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

扩展消息见[扩展 CONTROL 对象](#扩展-control-对象)。未注册类型拒绝，不降级为其他消息。

REQUEST 的 generation 位于固定字段末尾，必须非 0；PathID 非 0 且每次重建取新随机值。同 PathID 的内容与 generation 不可变，旧世代不得替换已有事务。

## TLV 注册

| Type | 适用消息 | Value |
|---|---|---|
| `0x0001` | E2E SESSION_READY（非关键，可选） | `version:u8=1`（1B）；双方的已验签 READY 均携带时才启用测速 |
| `0x0004` | 静态 PeeringReady（非关键，可选） | `previous_epoch[16]`，须非零且不同于本次 DATA epoch。双方签名确认相同的上一代才可保留连接跟踪，动态成员拒绝该扩展 |
| `0x0005` | 跨网 PROBE（非关键，可选） | 空值。发送端当前无法承载最小 DATA 帧。要求 path 非零、candidate 为零。仅动态会话用于选路 |
| `0x0007` | 成员 UDP SESSION_READY（非关键，可选） | 版本 2、算法集 1 各 1 字节，最大帧长 u16 和非零启动实例 16 字节；邻接确认后生效，不授予业务角色 |
| `0x8001` | READY | 对应 COMMIT/REFRESH 的 MessageID[16]，必须存在且非零 |
| `0x8002` | SIGNAL（所有 Noise 步骤） | `SessionMode:u8`，1=EndToEnd、2=NeighborAuth，与 prologue 及已保存 HandshakeID 的模式一致 |
| `0x8003` | OFFER | `IngressMode:u8 \|\| HopKeyEpochID[16]`，1=TrustedLab 且 epoch 全 0；2=HopAuth 且 epoch 必须匹配已认证邻接 |
| `0x8004` | E2E SESSION_READY、PeeringReady（可选） | `version:u8=1 \|\| max_inner:u16=65535 \|\| max_frame:u16=1472`（5B）；缺失表示只支持 Type1 |
| `0x8005` | PATH_REQUEST（可选） | `frame_budget:u16`（2B），1200..1472；缺失表示 1200 策略 |
| `0x8006` | 成员 SIGNAL1 | 163 字节 TCKT；Cookie 后验 Authority 和原信封签名 |
| `0x8007` | Guest SIGNAL1 | 完整 SERV GuestGrant，与 `0x8009` 成对，与 `0x8006` 互斥 |
| `0x8008` | `0x13` 历史 Policy 祖先 | 163 字节原 TCKT，仅证明当前已签子事件明确请求的祖先，不准入成员 |
| `0x8009` | Guest SIGNAL1 | `grant_id[32] \|\| cap_index:u8 \|\| consent_len:u16 \|\| consent`；方向 2 长度 0，方向 3 长度 255，须匹配签名 Consent 和本地映射 |
| `0x800a` | PeeringReady | `receive_label:u16 \|\| frame_budget:u16`，均为接收方声明 |

必填项缺失、出现未知值或长度错误、重复，或由错误消息类型携带，均拒绝。`0x8001` 把 READY 关联到具体 COMMIT/REFRESH；仅按 PathID 匹配不能延长租约。

`0x8004` 的交集按 E2E Epoch 冻结：发起方基于本地支持与对端声明求交集后重新构造自己的确认，不盲目回显；响应方检查确认是自己声明的子集。Neighbor 模式不得授予业务能力。`0x8005` 的预算在双方 READY/hash/Epoch 校验后生效，与 PathID/generation 一同不可变。

TLV 集合最多 32 项、1024B，Type 严格升序；未知非关键项可忽略，未知关键项拒绝。忽略不等于允许重编码转发：中继必须转发原始 SignedBody 与 Signature。

## 路径事务

- hops 含源与目标，2..8 且无重复；lease 5..600 秒，不协商，READY 必须回显请求值。全链检查成员与 Relay ACL；每节点验证相邻链段，端点验证对应 Session/Epoch。
- REQUEST、COMMIT、REFRESH、RELEASE 由 source 端到端签名，recipient=target；中间跳按有序 hops 转发原信封。RELEASE 仅 source 有权发起。
- OFFER 由每个接收方签署自己的标签决定，recipient=上一个 hop。只接受来自下一个 hop 且 hop_index 正确的 OFFER；终点 OFFER 的下游 NodeID 与 label 均为 0，其他 OFFER 的下游必须是 hops 中紧接的节点且 label 非 0。source 不验证完整 OFFER 签名链，终点签署 READY。恶意中继仍可拒绝服务，设计不承诺可信转发。
- 每跳本地 ACTIVE 后才向下游转发 COMMIT；终点本地 ACTIVE 后返回自己的 READY，recipient=source。READY 回程逐跳验证同一 PathID/generation，不得伪造成中继的 READY。source 必须匹配等待中的 COMMIT/REFRESH message_id 后才启用或续租出站 Path。
- 租约与安装超时使用本地单调秒。源端 deadline 为发出 COMMIT/REFRESH 的单调时刻加 lease，不以收到 READY 的时刻延后。
- 安装或等待 READY 超过 10 秒则 ABORT。源端和中继处理 REQUEST 时即固定相邻各跳的认证模式和密钥代次。即使首份 OFFER 还未到达，待安装路径的任一相邻跳换钥后，维护时也会提前 ABORT。source 每 20 秒刷新，短租约取 lease/3 且至少 1 秒。任一 ACL、邻接或租约失效立即停止使用，不得靠重复包重新激活已释放事务。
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

`bee_wire::cookie::Retry` 精确编码 42B：`"COOK" || version:u8=1 || type:u8=1 || handshake_id[16] || bucket:u32 || cookie[16]`，拒绝尾随、截断与错误版本。`bee_core::cookie::CookieKeys` 将 Cookie 绑定 NetworkID、真实源地址与端口、HandshakeID 和 10 秒时间片，MAC 不含魔数。接受当前与上一时间片及对应密钥；密钥独立由 CSPRNG 生成，60 秒轮换。

Cookie 仅证明该来源曾能收到挑战，不证明成员身份、不授予 Session、Label、路由或 Relay 权限。未验证来源只允许直接 SIGNAL1：零 Cookie 时单包回复 42B COOK，不验签、不创建 Noise 状态；非零 Cookie 先验证，再进入成员验签与 Noise。只在拟发未验证响应时才使用有界的源 IP／前缀 Retry 表；回复须不超过已收字节的 3 倍。Guest 在 Cookie 验证前只查看有界的借用视图，验签按实际尝试计数；完整 Noise 静态密钥证明之前不发布 Grant／Consent 或发起 Guest IPAM 注册。

## Neighbor 与 EndToEnd 的分离

`Handshake::new` 建立 EndToEnd，`new_neighbor` 建立 NeighborAuth，二者使用不同的认证 prologue 与不同的模式校验。Neighbor 完成后只派生 Hop keys，不生成可用于业务 DATA 的 Session。`finish` 与 `finish_neighbor` 拒绝互换模式。Neighbor 临时密钥只存在于 HalfOpen，双方 READY 确认后才发布到独立 Hop registry，不计入业务 Session，也不授予 DATA、Relay 或管理员权限。

同一 Peer 的 UDP 和 TCP 可各有一个进行中的 Neighbor 握手；同类并发碰撞返回 BUSY 并按超时收敛。Noise 后续步骤、Cookie Retry 与迟到 READY 都匹配该尝试的实际承载及 tuple。

## 分流与承载

- `COOK` 具有独立分类，但分类不代表合法 Cookie。STUN Binding Request/Indication 通过完整标准头与长度检查后识别；响应必须匹配调用方未完成事务，且调用方另验实际 UDP socket、代次与服务器地址。无事务时 `0x11` 仍按 DATA 处理。同一 STUN 事务复用请求字节和 TransactionID：初始 RTO 500 ms，按指数退避，5 秒或四次尝试封顶。
- UDP 或纯 TCP 复用 Noise 握手。TCP 长度前缀为 2 字节大端，计完整后续帧，不含前缀；输出队列同时限 64 帧、120 KiB，部分帧期限 5 秒，空闲期限 45 秒。TCP 解析不判身份，签名控制面和流量元数据并不隐蔽。承载选择见[多路径决策](adr/multipath.md)。

## 有界预算

| 项目 | 值 |
|---|---|
| UDP CONTROL 整帧 | ≤ 1200B（payload ≤ 989B） |
| 成员 TCP CONTROL 整帧 | ≤ 65535B（payload ≤ 65324B） |
| Guest TCP CONTROL 整帧 | ≤ 1472B（payload ≤ 1261B） |
| DATA 整帧 | ≤ 1472B，UDP 另受实际路径 MTU 限制 |
| SIGNAL 的 Noise 长度 | UDP ≤ 947B；stream ≤ 65282B |
| DATA 分片 payload | `FragmentID:u64 || TotalLen:u16 || Offset:u16 || Chunk[1..]`，固定头 12B |
| 重组 | 单节点 32 组/256KiB；单源 8 组/64KiB；每组 ≤ 64 片；期限 5 秒 |
| 条目上限 | Candidate ≤ 16 项；Path ≤ 8 节点；TLV ≤ 32 项/1024B |

编码器在写长度前执行整帧上限检查。成员 TCP 的上限不放宽 UDP、DATA、Guest 或特定 CONTROL 消息的预算。建立业务路径后不再经过外层 IP 包率桶、全局/每 Peer DATA 字节桶或 Label 包率桶；队列、重组、表容量，以及签名 Guest 能力与传输策略上限仍然有效。

## 加密分片

`FragmentID` 使用整组一次性预留的第一个 Counter，可为 0；各片各用独立 Counter。`TotalLen` 为完整 IP 长度（IPv4 最少 20，IPv6 最少 40，最大 65535），`Offset + ChunkLen` 不超过 TotalLen。生产路径每片最多 `frame_budget−56` 字节数据：12 字节 DATA 头、12 字节加密分片头、16 字节 AEAD tag、16 字节 HopTag。1200 字节预算下，一个 1280 字节内层包拆成 1144 和 136 字节，每帧分别为 1200、192 字节。生产自动建路的初始签名预算为 1200 字节，确认更大容量后可通过新路径提高预算；IPv4/IPv6 基础 UDP/IP 开销分别为 28/48 字节，1500 MTU 上分别得 1472/1452 帧预算。其他外层隧道和选项须扣实际开销；可归因的 UDP MTU 错误可降低本地出站预算，具体行为见[外层 UDP MTU 降级](member-connectivity.md#外层-udp-mtu-降级)。

重组键为 `(SessionScope, authenticated source NodeID, E2E Epoch, FragmentID)`，与 Path/Label 无关；按声明 TotalLen 预留，5 秒从第一片使用单调时钟固定计算。完全相同的已认证重复片幂等，不同内容、TotalLen 或交叠使整组失效。完成后再校验内层包长度。Epoch 退役或成员撤销清理相关组。

同一会话作用域内，单源的 8 个重组位置都被占用时，新组可以替换同源、同 Epoch 中 FragmentID 最小且比新组更早的未完成组。替换后仍须满足单源和全局配额。没有可替换的组或配额不足时，拒绝新组，保留原组。

## 成员组播

组播整帧与单播 DATA 分流。`0x13 || ttl:u8 || label:u16 || content_epoch:u32 || sequence:u64` 后接内层 IP 密文、16 B ChaCha20-Poly1305 标签、64 B Ed25519 发布者签名和 16 B 逐跳标签。大端编码，固定开销 112 B。接收标签由下游分配，结合认证邻接、代次和树确定唯一入向。逐跳只修改覆盖层 TTL、标签和逐跳认证，不改内层 IP 跳限。内容序号在同一密钥下跨树唯一。接收端先验证逐跳认证和发布者签名，再按订阅资格解密；仅中继不解密。未协商不发送，不回退单播或泛洪。

`sequence` 高 4 位为树号，必须与标签绑定的树一致；低 60 位从 1 开始，按树递增，不得回绕。内容代次和完整 64 位序号组成 nonce，签名也覆盖完整序号。每个新计划更新内容代次及密钥，接收者按树独立维护重放窗口。仅协商 `0x0007` 的成员参与组播。

每棵树只对已认证且去重的数据报统计缺号。落后最高计数至少 64 包或跨过一个完整反馈周期仍未补齐的缺号计入一次，晚到不重复扣减。缺号说明上游路径上未按窗口到达，不能单独定位到某一跳。持续发送而连续空收时，空报告不能一直刷新分支健康状态。

定向 CONTROL `0x1B` 与 CONTROL `0x13` 的服务对象无关。业务头为 `version:u8=2 || subtype:u8 || domain:u32 || publisher[32] || publisher_boot[16] || family:u8 || source || group || protocol:u8=17 || flow_tag:u32`。地址族 4 或 6 决定两个地址各为 4 或 16 B。消息体后接零值 `ExtensionsLen:u16`。时长单位为毫秒，速率为外层 bps，所有列表使用 u8 计数。

| 子类型 | 消息体（按顺序，数字为字节数） |
| --- | --- |
| 1 Publish | 内容代次 4、租期 4 |
| 2 Subscribe | 订阅者启动实例 16、接口 4、订阅版本 8、租期 4、过滤模式 1（0 包含、1 排除）、同族有序来源列表；IPv4 最多 64 个、IPv6 最多 53 个，超限拒绝 |
| 3 Refresh / 4 Withdraw | 订阅者启动实例 16、接口 4、订阅版本 8；仅刷新追加租期 4 |
| 5 Capacity | 启动实例 16、中继意愿 1、出口与中继额度各 8、租期 4 |
| 6 Install | 计划版本 8、树号 1、本机树掩码 2、内容代次 4、租期 4、每个下游线速 8、帧预算 2、本地交付 1、父边 50、下游边列表（最多 16）。每边含对端 32、邻接实例 16、标签 2，父边标签 0 请求分配 |
| 7 Ready | 版本 8、树号 1、已分配接收标签 2、剩余租期 4 |
| 8 Reject | 请求 ID 16、原因 2（1 通用拒绝，2 本地资源或中继预算不足） |
| 9 Activate / 10 Retire | 版本 8，启用追加内容代次 4，撤销追加原因 2 |
| 11 Feedback | 版本 8、树号 1、区间接收字节 8、确认缺号数 4、本地交付队列丢弃数 4、中继限速丢弃数 4、排队时间 4 |
| 12 Key | 版本 8、内容代次 4、E2E 会话代次 16、密封长度 2、双端会话保护的密钥消息，拒绝明文发钥 |
| 13 Activated | 已启用版本 8 |
| 14 Link | 对端 32、邻接实例 16、帧预算 2、外层 IPv6 标识 1、租期 4 |

## 扩展 CONTROL 对象

| code | payload（长度字段不计自身） |
| --- | --- |
| `0x12` Autonomy | `byte_len:u16 \|\| TOPO 或 TCKT \|\| ExtensionsLen:u16=0`；原始内部签名，外层与实际直邻匹配 |
| `0x13` ServiceObject | `byte_len:u16 \|\| SERV \|\| ExtensionsLen:u16 \|\| TLVs`；对象 150–774 字节，payload ≤989，能力位 `1<<16` |
| `0x14` Management | `byte_len:u16 \|\| message \|\| ExtensionsLen:u16=0`；message 1–985 字节，能力位 `1<<17` |
| `0x15` Punch | `id[16] \|\| generation:u64 \|\| announcement:u64 \|\| expires:u64 \|\| phase:u8 \|\| count:u8 \|\| Candidate[count] \|\| ExtensionsLen:u16 \|\| TLVs` |
| `0x1B` Multicast | 仅定向 UDP、HopLimit 1，载荷至多 989 字节。业务确认独立于传输 ACK |

Punch phase：0 中继请求、1 中继确认、2 直发探测、3 直发应答、4 中继最终请求（只提交原已计费的最后一次重复探测）。`id/generation/announcement/expires` 非零，1–4 个 27 字节 UDP Candidate，候选 ID 与 tuple 各自唯一；无扩展时 payload `44+27N` 字节。要求 `now < expires <= now+24`（墙上秒），不发通用 ACK。各 phase 的运行衔接见[邻接与候选](protocol.md#邻接候选与重绑定)。

## 自治拓扑与路由通告

`TOPO || kind:u8 || network[6] || origin_public[32] || sequence:u64 || issued:u64 || expires:u64 || payload_len:u16 || payload || signature[64]`，固定前缀 69 字节，总长 ≤800，签名域 `mesh-topology-v1\0` 加除签名外原字节。sequence 非零，最长 TTL 为 30 秒，未来倾斜 ≤5 秒。

- kind 1（Node）：`noise_static[32] || boot_id[16] || features:u64 || relay:u8 || ticket[163] || hint_count:u8 || hints`。BootID 非零；Ticket subject 为签发公钥，relay 不超出票据。最多四个去重提示：`family:u8 || transport:u8 || port:u16 || ip[16] || priority:u16`（22 字节）。family 4/6，IPv4 前 12 字节为零；transport 1 UDP、2 TCP。
- kind 2（Link）：`neighbor[32] || boot_id[16] || peer_boot_id[16] || neighbor_noise_hash[32] || status:u8 || transport:u8 || cost:u32`（102 字节）。Status 1 Up、2 Down，transport 1/2/3/4 为 UDP4/UDP6/TCP4/TCP6，cost 1–1000000。ID/hash 非零，不允许自环。
- `ROUT` 路由通告：`magic || family:u8 || prefix_len:u8 || flags:u8 || group_len:u8 || metric:u16 || sequence:u64 || expires_at_ms:u64 || advertiser[32] || address[4 or 16] || ASCII group[group_len]`。flags bit0 独占、bit1 masquerade；认证归外层协议，编码自身不签名。

## 服务与 Guest 对象

`SERV || kind:u8 || network[6] || issuer_public[32] || membership_revision:u64 || sequence:u64 || issued:u64 || not_before:u64 || expires:u64 || body_len:u16 || body || signature[64]`。前缀 85 字节，body 1–625 字节；签名域 `mesh-service-object-v1\0` 连接除签名外的字节，ObjectID 为 BLAKE3(`mesh-service-object-id-v1\0` 连接完整对象)。只有 Consent 要求 membership_revision=0，其他对象须匹配原公开票据的非零 revision。期限与签发授权同时验证；重复不续期。

| kind | Body（按字段顺序） |
| --- | --- |
| 1 Policy | `PolicyKey[52] \|\| effect:u8 \|\| parent_count:u8 \|\| parent_ids[count][32]`，effect 1/2/3 为 ALLOW/DENY/REVOKE，父至多 16 个、非零且严格排序 |
| 2 Definition | `service_id[16] \|\| namespace[16] \|\| virtual_port:u16 \|\| count:u8 \|\| (publisher[32],target_port:u16)[count]`，委派 1–8 严格排序 |
| 3 Instance | `service_id[16] \|\| instance_id[16] \|\| definition_id[32] \|\| target_node[32] \|\| target_port:u16 \|\| weight:u16=1`，100 字节 |
| 4 GuestGrant | `guest_public[32] \|\| guest_id[32] \|\| nonce[16] \|\| guest_epoch[32] \|\| connection_limit:u16 \|\| rate:u32 \|\| byte_budget:u64 \|\| flags:u8=0 \|\| count:u8 \|\| cap[count]`；每 cap 85 字节 `resource_kind:u8 \|\| resource[16] \|\| member[32] \|\| target_port:u16 \|\| action:u8 \|\| direction:u8 \|\| policy_head[32]`，1–4 条且按完整字节严格排序 |
| 5 Revocation | `target_kind:u8 \|\| target[32]`，1 Grant、2 Guest、3 Exposure（16 字节 ID + 16 零）、5 Instance、6 Definition；拒绝 4 |
| 6 ExposureLease | `exposure_id[16] \|\| service_id[16] \|\| listen_family:u8 \|\| address[16] \|\| port:u16 \|\| count:u8 \|\| (family:u8,address[16],prefix_bits:u8)[count] \|\| connection_limit:u16 \|\| rate:u32 \|\| policy_head[32] \|\| flags:u8`，来源 0–4 个规范 CIDR，flag bit0 显式公网，bit1 强制关闭且必须置位 |
| 7 GuestConsent | `grant_id[32] \|\| local_service_id[16] \|\| member_id[32] \|\| port:u16 \|\| consent_revision:u64 \|\| nonce[16]`，body 106 字节 |

PolicyKey：`resource_kind:u8 || resource_id[16] || subject_kind:u8 || subject_id[32] || action:u8 || direction:u8`。资源 1 Service、2 GuestLocalService、3 Exposure、4 NetworkScope（ID 全零）；主体 1 Member、2 Guest、3 AllMembers、4 AllGuests、5 ExternalClients（组 ID 全零）；动作 1 CONNECT_TCP、2 EXPOSE_TCP、3 RECEIVE_TCP、4 ISSUE_GUEST_GRANT；方向 0 管理（仅 GuestEpoch 组合）、1 member→member、2 guest→member、3 member→guest、4 external→service。规范绑定见[服务决策 §3a](adr/service-and-guest.md#3a-规范-policykey-与绑定查找)。

ServiceID 为 BLAKE3(`mesh-service-id-v1\0 || network || owner_public || namespace[16]`) 前 16 字节；GuestID 为 BLAKE3(`mesh-guest-id-v1\0 || network || guest_public`) 全 32 字节；GuestLocalResourceID 为 BLAKE3(`mesh-guest-service-id-v1\0 || network || guest_id || local_service[16]`) 前 16 字节。Guest 证明包为 `bee-guest-bundle-v1`，含 `format`、`network`、`grant`、`cap_index`、`tickets`（最多 32）、`policies`（最多 64）；仅在指定能力项的地址经显式准备并为 ACTIVE 时可带 `guest_addresses: {ipv4,ipv6}`，管理 API 导出还要求全网 `ALLOCATE_ADDRESSES`。公开对象用小写十六进制，地址只供选择，不是授权；验证必须用独立配置的根。Guest 的可靠 TCP 不放宽普通成员 UDP 预算，不向成员 Gossip 注入 GuestConsent。

### Guest 凭证拉取

Guest 与目标 Member 使用独立的 Noise TCP 凭证拉取，不使用 Mesh 信封。承载帧以 `0x00 || kind:u8` 开头，kind 依次为 `1` HELLO、`2` CHALLENGE、`3` QUERY、`4` REPLY、`5` CHUNK。签名回复的有效期为 1–30 秒，当前凭证回复还受 Grant 期限限制；回复可表示当前凭证、未变化、Grant 撤销或 Guest 撤销。

### 数据包流授权证明

`L3P1 || version:u8=1 || network[6] || initiator[130] || target[130] || protocol:u8 || source_ports[4] || destination_ports[4] || authorization[32] || generation:u64 || policy_version:u64 || not_before:u64 || expires:u64 || issuer[32] || signature[64]`，整数按大端编码，固定 440 字节；除末尾 64 字节签名外的 376 字节正文参与签名，签名域为 `mesh-l3-proof-v1\0`。它与 `SERV` TCP `GuestGrant`、`PAC1` 是不同记录，接收方不能把旧服务能力解释为流授权通行证。

每个端点固定 130 字节：`kind:u8 || public[32] || id[32] || noise[32] || address[17] || generation:u64 || policy_epoch:u64`。`kind` 1 为 Member、2 为 Guest，其他值拒绝；`id` 必须等于 `NodeID = BLAKE3(mesh-node-id-v1\0 || public)`（Member）或 `GuestID = BLAKE3(mesh-guest-id-v1\0 || network || public)`（Guest），不能把 GuestID 当 NodeID；`noise` 是该主体在最小会话中使用的 Noise 静态公钥，`public` 是 Ed25519 主体公钥。`address` 沿用 `family:u8 || address[16]`（4/6，IPv4 前 12 字节为零），`generation` 非零，`policy_epoch` 随签发时的地址视图绑定。两端点必须属于不同主体和地址，且地址族一致。

`protocol` 为 0 ANY、1 ICMP、6 TCP、17 UDP、58 ICMPv6；port 字段为 `start:u16 || end:u16`，`0/0` 表示不限端口，否则要求 `start` 非零且 `start <= end`。TCP/UDP 可带端口范围；ANY、ICMP、ICMPv6 必须为 `0/0`。`protocol=0` 表示该地址族上的任意 L3 协议（本网规则展开为 TCP/UDP/对应 ICMP），不是只匹配字面协议号 0；ICMP 仅配 IPv4、ICMPv6 仅配 IPv6。

`authorization` 是本次授权对象的非零引用，`generation` 与 `policy_version` 均非零；`not_before < expires`、`expires - not_before <= 300`（墙钟秒）。接收侧必须只信任独立配置的网络根或显式受权的签发公钥，任一普通成员签名不等于许可；Guest 无需取得 TCP `GuestGrant` 也可作为端点被授权。验签还必须核对两端主体派生、地址代次、签发方不在端点内、当前时间窗口和主体类别/角色边界；`(generation, policy_version)` 不高于本地撤销水位时拒绝。裸 wire 解码结果不是授权，只有通过独立信任根验证后的类型才能用于会话或包过滤；回包只沿用连接跟踪，不产生反向新建权限。最小授权会话使用独立 `SessionScope::Authorized(network)` 的 Noise XX 与证明绑定的静态公钥，不读取成员表。

按需签发使用 `L3Q1`/`L3R1` 载荷：`L3Q1 || ver:u8=1 || network[6] || request[16] || guest_public[32] || guest_noise[32] || guest_address[17] || selector:u8 || family:u8 || target_address[17] || protocol:u8 || source_port:u16 || destination_port:u16 || issued_at:u64 || expires:u64 || cookie[16] || target_len:u16 || target[target_len] || signature[64]`；`selector` 1 为精确 IP（`target_len=0`）、2 为精确名称（ASCII 主机名，≤253 字节，目标地址字段清零）。`request` 非零且每次查询随机生成，`issued_at < expires` 且窗口不超过 5 秒；`signature` 是 Guest 对域 `mesh-l3-query-v1\0 || 查询正文（不含 signature）` 的 Ed25519 签名，覆盖网络、Guest 身份/Noise、完整选择器与端口、时效、请求号和 cookie。首次查询的 `cookie` 为全零；Member 只返回现有 `COOK1` 无状态 `Retry`（绑定查询源地址、请求号、网络作用域和 10 秒时间桶），Guest 写入 cookie 后使用同一请求号重新签名发送。Member 对带 cookie 的查询先验证源地址绑定的 cookie，再验签、校验时效、限制每源 10 秒内 16 次并限制全局/有界表项，按 `(guest_public, request)` 做有界去重（同源重放只返回已缓存应答，不重新签发）。`L3R1 || ver:u8=1 || network[6] || request[16] || status:u8 || candidate_present:u8 || candidate[19] || proof_len:u16 || proof[proof_len] || issuer[32] || signature[64]`；`status` 0 表示统一不可用（无 candidate/proof），1 要求 candidate 非零端口且 proof 恰为 440 字节 `L3P1`；`signature` 是签发方对域 `mesh-l3-reply-v1\0 || 应答正文（含 issuer，不含 signature）` 的 Ed25519 签名。Guest 先核对 `issuer` 受独立信任根授权并验签，成功应答还要求 `proof.issuer == reply.issuer`；不可用应答也必须签名，不能借伪造应答影响待处理查询。响应不包含成员表、目录或拒绝原因；成员端默认拒绝无显式 allow 的报文 ACL，证明到期不晚于命中 allow 规则、Guest 地址租约和目标地址租约的剩余期限。

Guest 主动注册使用 `L3N1` 载荷：`L3N1 || ver:u8=1 || network[6] || request[16] || guest_public[32] || guest_noise[32] || guest_address[17] || issued_at:u64 || expires:u64 || cookie[16] || signature[64]`，固定 204 字节；`request` 非零且每次注册随机生成，`issued_at < expires` 且窗口不超过 5 秒，地址非未指定；`signature` 是 Guest 对域 `mesh-l3-register-v1\0 || 注册正文（不含 signature）` 的 Ed25519 签名。首次 `cookie` 为全零，Member 返回绑定源地址和请求号的 `COOK1`；Guest 将 cookie 写入同一注册并重签，Member 仅在验 cookie、验签、校验当前 Guest 地址/主体、限速后记录该源地址为有限期的主动来访物理端点。注册不授予连接权限，也不进入目录或 Gossip；Member 仍须以当前包 ACL 为实际首包签发最小证明。

Member 主动发起的单流授权使用 `L3O1` 载荷：`L3O1 || ver:u8=1 || network[6] || proof[440]`，固定 451 字节；Guest 只接受来自可信 Member、证明目标为本机当前地址代次且通过独立信任根验证的 `L3P1`，并仅安装该外来流的回程；首个回包不得触发反向新建。既有会话续期时 Member 在自身网关 socket 上重新签发同流证明并以 `L3O1` 投递，Guest 只接受配置 bootstrap 来源且与既有会话对端一致的续期，保持 Noise 会话与流表；过期、撤销或地址易主后旧 Offer 与缓存一律拒绝。

精确解析入口只有 Guest 进程 stdin 的 `{"op":"resolve","name":NAME,"protocol":PROTOCOL,"source_port":SPORT,"destination_port":DPORT,"family":FAMILY}`：`NAME` 为单个精确名称（≤253 字节、规范化后匹配），`protocol` 支持 `tcp`/`udp`/`icmp`/`icmpv6`/`any` 或协议号，`destination_port` 可写 `port`，`family` 为 4/6 并按协议或本机地址选择缺省。它映射为一个精确名称 `L3Q1`，不会生成前缀或目录查询；成功回复是单个目标 `L3R1`（含最小 `L3P1` 与候选），失败/未授权/不可见统一为不可用且不泄露目标资料。pending resolve 最多 64 个，单次最多 10 秒、4 次尝试；Member 按来源限速（每源 10 秒 16 次、64 个来源）并按请求号去重 15 秒，证明≤30 秒。该解析与旧 `SERV` 服务 Grant/地址对分域：旧 `GuestGrant`/`guest_addresses` v1 仅服务旧 TCP 能力，不能作为 `L3P1` 或节点级 v2 地址的依据；迁移时保留旧服务限制、Consent、额度和历史数据，但需重新发布节点级地址与策略。

## Peering 对象

统一跨网关系使用独立的签名对象与传输帧；整数按大端编码，地址为 `family:u8 || address[4 或 16]`，其中 4 为 IPv4、6 为 IPv6。Ed25519 签名均覆盖指定域前缀与对象正文，末尾固定 64 字节签名。

关系 ID 为 BLAKE3(`bee-peering-relation-id-v1\0 || low(network[6], root[32]) || high(network[6], root[32])`)，两端按 `(network, root)` 字典序排列后相等。身份与授权对象格式如下：

| 对象 | 规范字节 |
| --- | --- |
| `PID1` 委派证明 | `magic || version:u8=2 || network[6] || relation[32] || issuer[32] || purposes:u8 || not_before:u64 || expires:u64 || scope[43] || signature[64]`；固定 199 字节。用途位 0/1/2/3 分别为访问、中继、发现、成员。全零作用域表示通用服务委派。 |
| `PAC1` 访问凭据 | `magic || version:u8=1 || relation[32] || issuing_network[6] || subject[32] || target[32] || source_ip || destination_ip || protocol:u8 || source_ports || destination_ports || subject_group || generation:u64 || policy_version:u64 || not_before:u64 || expires:u64 || issuer[32] || delegation || signature[64]`；方向固定为 `LocalToRemote`，端口范围为 `start:u16,end:u16`，组为 0 或 `1 || group:u32`，delegation 为 0 或 `1 || PID1`，最大 512 字节 |
| `PAQ1` 访问查询 | `magic || version:u8=2 || relation[32] || direction:u8 || initiator[32] || target[32] || initiator_ip || target_ip || protocol:u8 || source_port:u16 || destination_port:u16 || credential_len:u16 || PAC1`；最大 1024 字节 |
| `PMC1` 关系成员凭据 | `magic || version:u8=1 || relation[32] || issuing_network[6] || member[32] || holder_public[32] || holder_noise[32] || group || permissions:u8 || generation:u64 || policy_version:u64 || not_before:u64 || expires:u64 || issuer[32] || delegation || signature[64]`；权限位 0 为数据、位 1 为中继，组与 delegation 带一字节存在标记，最大 512 字节 |
| `PRC1` 隐私中继凭据 | `magic || version:u8=1 || relation[32] || issuing_network[6] || provider[32] || relay_id[16] || holder_public[32] || holder_noise[32] || generation:u64 || policy_version:u64 || max_circuits:u16 || max_pending:u16 || max_bytes_per_sec:u32 || not_before:u64 || expires:u64 || issuer[32] || delegation || signature[64]`；最大 512 字节 |
| `PDQ1` 目录查询 | `magic || version:u8=1 || relation[32] || requester_network[6] || requester[32] || group || fields:u8 || list:u8 || target || not_before:u64 || expires:u64 || issuer[32] || delegation || signature[64]`；group 为 0 或 `1 || group:u32`，target 为 0 或 `1 || node[32]`，最大 512 字节 |
| `PDR1` 目录记录 | `magic || version:u8=1 || publisher_network[6] || relation[32] || requester[32] || version:u64 || fields:u8 || members[...] || services[...] || candidates[...] || not_before:u64 || expires:u64 || issuer[32] || delegation || signature[64]`；成员最多 256、每成员地址最多 4、服务最多 32、候选最多 64，记录最大 32 KiB，按字段掩码裁剪 |
| `PRV1` 撤销证明 | `magic || version:u8=1 || network[6] || relation[32] || purpose:u8 || generation:u64 || policy_version:u64 || signature[64]`；固定 121 字节，purpose 1 Access、2 Relay、3 Relation |
| `PEF1` 撤销水位 | `magic || count:u16 || entries[count] || checksum[32]`；每项固定 80 字节，为 `key[32] || generation:u64 || policy_version:u64 || digest[32]`，按 key 升序，最多 1024 项，校验为 BLAKE3 |
| `PSQ1` / `PSR1` 签发服务 | 请求为 `magic || version:u8=1 || relation[32] || requester[32] || requester_public[32] || kind:u8 || body_len:u16 || body || signature[64]`，kind 1 成员凭据、2 访问凭据、3 中继凭据、4 目录入口；响应为 `magic || version:u8=2 || kind:u8 || status:u8 || endpoints[...] || rendezvous || material_len:u16 || material` |

成员自用证明的用途掩码为 13。作用域编码为 `generation:u64 || version:u64 || group:u32 || relay:u8 || has_v4:u8 || ipv4[4] || has_v6:u8 || ipv6[16]`，代次和证明版本非零，组 0 表示无组，标志为 0 或 1。至少有一族地址，未指定的地址字节全零。根签名域为 `bee-peering-member-scope-v2\0`，正文从 network 到 scope 末尾。通用服务委派的签名域为 `bee-peering-issuer-delegation-v1\0`，正文从 network 到 expires 末尾，全零作用域只用于传输。两种权限不能互换。成员只能以本人身份签署关系凭据、访问请求或响应和目录消息，不得代签 Guest、其他成员或隐私中继凭据。
关系会话与隐私成员会话使用 Noise_XX：`RLH1` 携带 `relation[32] || peer[32] || message_len:u16 || handshake_message`；`RLT1` 携带 `relation[32] || nonce:u64 || ciphertext_len:u16 || ciphertext`。传输层使用显式 nonce 的无状态 Noise 传输状态，接收方维护 128 位重放窗口，因此丢包、乱序和大跨度 nonce 前进不会使后续帧永久失步，重复或过旧 nonce 被拒绝。`RLM1` 用于隐私通道内成员握手，`PRH1`/`PRT1`/`PRI1` 用于隐私中继临时握手、通道传输和通道内层路由。

`RLH1` 握手同时可作为关系成员身份的往返确认：只有握手来自授权目录观察（候选字段与受众允许的 `PDQ1`）所绑定的成员、socket 与发起时代次，并在完成成员凭据与 Noise 公钥核验后，发起方或匹配该观察的响应方才可把该次收发对应的本机 socket 与远端 tuple 记为短期回程运输地址；`PDQ1` 收包只登记有界观察，握手尝试与凭据处理统一在下一轮 material tick 调度；两侧都先让出短暂窗口给正常业务发起（较小 NodeID 约 250ms、较大 NodeID 约 1s）。握手待处理状态保存该授权上下文，因此最后一次有界尝试之后在握手窗口内到达的合法响应仍可完成确认。该记录不改变帧编码，不绑定关系发现共享密钥，只在内存中保存，并受关系有效期限、发现策略期限与候选字段、关系代次、策略版本、本机 socket 代次和撤销水位约束；每次使用时重新核对，不用于其他成员。已有经授权确认的同一 tuple 回程地址在成员会话重叠续期成功后随新的对端成员凭据期限刷新，普通握手不新增回程地址，已过期条目不会复活。`PDR1` 不携带请求唯一标识，单次 `PDQ1`/`PDR1` 来源或到达地址不能证明入口可达，也不更新最近验证时间；只有完成上述成员身份握手后，才可更新对应已存在候选入口的验证时间。直接 `PDR1` 的到达源地址在候选只指向同一成员时只作为该成员的首选传输提示，不进入已认证回程状态，仍须通过 `RLH1` 成员握手验证。目录回复中的外部候选只来自本关系 DHT 绑定 socket 上经 STUN 或端口映射证明的 Mesh 地址。

关系探测 `PRB1` 为 `magic || response:u8 || nonce:u64 || packet_size:u16 || padding`，总长度等于 `packet_size`；发送方按实际本地出口 UDP 预算、真实外层地址族与封装开销计算上限。接收方回包同样按本侧 TUN 与出口限额收缩 `packet_size`，并在关系密文内回显请求 `nonce`；请求方按 `nonce`/路径关联，记录实际发出大小与探测类型，并拒绝已超时探测的回复；MTU 探测按 `min(实际发出长度, 回包长度)` 更新可承载上限，允许下降或提升，但只接受代次更新的有效回复，较旧回复不能覆盖已应用新值；普通小心跳不得降低 MTU，且不把更大的请求或回包长度当作已验证 MTU。`RLT1` 相对明文固定开销 62 字节；隐私中继 `PRT1` 帧头、Noise 标签与 `PRI1` `Data` 头合计 47 字节，因此经隐私中继承载内层 IP 的完整固定开销为 109 字节。未知出口以当前 TUN MTU 为探测上限；已知出口低于该值时按实际预算收缩，不会虚构预算。超过关系/隐私路径实测预算的报文由路径选择直接拒绝，不长期排队；Windows 上原有的 UDP 分片回退仍保留。

目标网中继的 `RFW1`/`RFL1` kind 5 的 `payload` 只携带端到端关系帧（`RLH1` 或 `RLT1`）或其分片，不携带普通成员转发内容；外层信封由 A-B 已认证关系会话或 B-C 本网加密 Mesh 认证。B 仅按 `relation`、`target`、活动成员、`access_forward`、目录受众/目标可见性和期限检查，将重组后的内层帧转交目标 C 或对端 A；它只确认内层以 `RLH1`/`RLT1` 开头，不解析内层 IP、端口、访问凭据或业务载荷。`credential` 字段不用于 kind 5，内层身份由端到端关系凭据和 Noise 握手核验。A-C 关系握手和 `RLT1` 会话位于载荷内，由 C/A 独立完成 Noise 身份认证与既有访问/流/包/服务 ACL；接收端重组后拒绝嵌套转发信封，不允许多跳中继。kind 5 不承载 `PDQ1`/`PDR1` 目录查询或记录，目录发现不走目标网中继；`PAQ1`/`PAC1` 访问认证继续在 `RLT1` 内独立交换。目标网转发的单帧预算继续使用 `peering_relation_plaintext_limit`、真实成员地址族开销和 `ForwardEnvelope` 分片上限。

Guest 网关控制帧 `GGP1` 为 `magic[4]="GGP1" || version:u8=1 || kind:u8 || message_id:u16 || total_len:u16 || index:u16 || count:u16 || payload`，单分片不超过 600 字节，单消息不超过 32 KiB。kind 9 `DIRECT_HINT` 的 payload 为 `relation[32] || session_id:u32 || family:u8 || address[16] || port:u16`（IPv4 使用 IPv4-mapped 编码），只提示发起该外层关系帧的成员端点，不携带目录或访问授权。Guest 据此以既有 `RLH1`/`RLT1` 与成员直连；直连不可达时回退既有 `GG` 网关关系路径，授权拒绝、撤销、未发布、字段/枚举禁止和无效凭据不触发回退。

普通成员经本网成员或对端成员转发时，同网成员信封使用 `RFL1`、关系转发信封使用 `RFW1`：`magic || kind:u8 || relation[32] || sender[32] || sender_ip || target[32] || target_ip || payload_kind:u8 || fragment_id:u32 || fragment_index:u16 || fragment_count:u16 || credential(flag:u8 + len:u16 + bytes) || payload_len:u16 || payload`。kind 1 控制请求、2 控制响应、3 数据、4 回包、5 目标网中继（`Relayed`）；kind 5 在每跳可重新分片，`sender`、`sender_ip`、`target`、`target_ip` 与端到端关系帧保持不变，`credential` 为空且不参与授权。单帧 payload 按成员跳真实地址族的内层 UDP/IP 开销和关系跳的 62 字节 `RLT1` 开销共同切分，目标端以 `(relation, sender, target, kind, payload_kind, fragment_id)` 有界重组，重组组 10 秒过期，最多 32 组且总字节不超过 32 KiB。转发者保留碎片字段按跳转交，最终目标在重组完整后重新执行成员、访问、流和包 ACL 授权再写入 TUN；目标侧转发复用相同的封装预算接口，超限直接失败而非无限重排。

### 关系 DHT 索引与入口确认

关系发现密钥为恰好 32 字节的原始密钥，不参与上述签名对象；Unix 上密钥文件权限必须为 `0600`。密钥内容不输出到状态、日志或错误。公共 Mainline DHT 的 20 字节 `info_hash` 与入口确认 tag、proof 由 HMAC-SHA256 域分离派生：

```text
entry_key = HMAC-SHA256(secret, "bee-peering-entry-v1\0" || relation[32]
                        || publisher_network[6] || key_generation:u64_be)[0..20]
tag       = HMAC-SHA256(secret, "bee-peering-entry-tag-v1\0" || relation[32]
                        || publisher_network[6] || key_generation:u64_be)[0..8]
proof     = HMAC-SHA256(secret, "bee-peering-entry-reply-v1\0" || tag[8] || nonce[16])[0..32]
```

本侧公告使用本网 NetworkID 作为 `publisher_network`，查询对端公告使用该关系的远端 NetworkID。公共 DHT 中公告的是 Mesh UDP 端口，不是 DHT 监听端口。

入口确认帧为固定长度，不携带成员清单或业务内容：

| 帧 | 规范字节 | 长度 |
| --- | --- | --- |
| `PEV1` 入口确认请求 | `PEV1 || tag[8] || nonce[16]` | 28 字节 |
| `PER1` 入口确认应答 | `PER1 || tag[8] || nonce[16] || proof[32]` | 60 字节 |

`nonce` 为 16 字节随机值。请求方只接受来自同一 UDP socket、同一目标地址、同一关系且未过期的待确认应答，并在校验 proof 匹配后才把该 DHT 候选标记为已确认。应答方只在关系有效、治理发现策略与本机绑定均为 `announce`、持有匹配 tag 的已加载密钥绑定且具备本关系发现签发权限时回复。固定入口和签发服务返回的入口不经过确认即可发送 `PDQ1`；未确认的 DHT 候选只发送 28 字节确认请求，确认后得到的候选本地有效期为 60 秒。入口确认使用关系发现共享密钥，只证明对端持有该关系材料，不能作为成员身份或业务地址归属证明；短期的成员运输地址回程仍由上述 `RLH1` 成员握手确认。目录回复只能在关系本机绑定为 `announce`、有效模式为 `announce` 且外部地址证明有效时发布该绑定 socket 的外部 Mesh 候选；查询与策略未同时开放候选字段时不补发。

## 治理与 IPAM 对象

| 对象 | 规范字节 |
| --- | --- |
| `OPER` ConfigOp | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| author_public[32] \|\| author_seq:u64 \|\| issued:u64 \|\| expires:u64 \|\| capability_proof[32] \|\| parent_count:u8 \|\| parents[count][32] \|\| action_len:u16 \|\| action \|\| signature[64]`；固定开销 175、action ≤256、最多四父、总硬上限 800 |
| `CMIT` Commit | `magic \|\| op_len:u16 \|\| ConfigOp \|\| commit_seq:u64 \|\| previous_commit_id[32] \|\| committed_at:u64 \|\| root_signature[64]`；额外 118 字节，最多 918 |
| `CKPT` Checkpoint | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| seq:u64 \|\| commit_id[32] \|\| state_digest[32] \|\| signature[64]`；156 字节 |
| `SNAP` Snapshot | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| base_seq:u64 \|\| base_commit[32] \|\| state_len:u32 \|\| canonical_state \|\| signature[64]`；状态 ≤4 MiB |
| `ADDR` AddressClaim | `magic \|\| schema:u16=1 \|\| network[6] \|\| realm[16] \|\| pool[16] \|\| node[32] \|\| address[17] \|\| kind:u8 \|\| policy_epoch:u64 \|\| generation:u64 \|\| valid_until:u64 \|\| authority_proof[32] \|\| author_public[32] \|\| signature[64]`；246 字节，只接受 Dynamic、Guest |

签名域分别为 `mesh-config-op-v1\0`、`mesh-config-commit-v1\0`、`mesh-config-checkpoint-v1\0`、`mesh-config-snapshot-v1\0`、`mesh-address-claim-v1\0`，覆盖除末尾签名外的规范字节。相应 ID（Checkpoint 除外）用域里的 `-id-v1` 连接完整签名对象取 BLAKE3。ConfigOp epoch、seq 非零，父为非零且严格升序；root proof 为零，其他 proof 必须在父列表。提交从 seq 1 开始，首条 previous 全零，后续必须精确接续且时间不倒退。地址统一为 `family:u8 || address[16]`，IPv4 前 12 字节零；池前缀必须清主机位。

旧服务级 Guest `authority_proof` 为 BLAKE3(`mesh-guest-address-authority-v1\0 || network[6] || grant_id[32] || cap_index:u8`)，索引小于 4。Guest 编入本地地址键 `(node,pool,family,proof)`，普通 Dynamic 的附加键为零。持久 Guest 地址记录不能代替复验授权与本机租约。

节点级 Guest 地址声明使用独立的 BLAKE3(`mesh-guest-address-authority-v2\0 || network[6] || guest_subject_id[32] || pool[16]`) 作为 authority proof；`guest_subject_id` 是 `SubjectIdentity::guest(network, guest_public).id()`，即网络绑定的 GuestID。它与旧服务级 `mesh-guest-address-authority-v1\0` 域分离，不能把旧 Grant/cap 引用解释为节点级声明。固定地址声明由 IPAM 作为 static claim 物化，本地 claim ID 使用 `mesh-guest-static-claim-version-v1\0` 域派生；动态声明由持有该 Guest 池 `ALLOCATE_ADDRESSES` 的成员签发，generation 不低于声明代次，valid_until 不超过声明期限。两种声明共用 IPAM 冲突检查、代次下限和过期/撤销水位。

`ConfigOp.action` 首字节为 tag，后接固定字段；布尔只接受 0/1，作用域 `kind:u8 || resource[16]` 中 0 是全网（resource 必须全零）、1 是精确资源（非零）：

| tag | 动作 | tag 后字段（按顺序） |
| --- | --- | --- |
| 1 | GrantCapability | `subject[32], mask:u16, scope[17], not_before:u64, expires:u64` |
| 2 | RevokeCapability | `grant[32]` |
| 3 | AddMember（无组） | `node[32], expires:u64, relay:u8, data:u8` |
| 4 | RemoveMember | `node[32]` |
| 5 | PutAclRule | `rule[16], subject[32], resource[16], effect:u8, valid_until:u64` |
| 6 | RemoveAclRule | `rule[16], expected[32]` |
| 7 | SetIpPool | `pool[16], realm[16], address[17], prefix_len:u8, kind:u8, lease_secs:u32`，kind 1 Member、2 Guest |
| 8 | ReserveAddress | `claim[32], realm[16], pool[16], node[32], address[17], kind:u8, generation:u64, valid_until:u64`，kind 1 Static、2 Dynamic、3 Guest、4 Vip |
| 9 | ReleaseAddress | `claim[32]` |
| 10 | SetGuestPolicy | `resource[16], enabled:u8, max_lease_secs:u32`，禁用时期限为零 |
| 11 | SetConnectivityPolicy | `node[32], mapping_allow:u8, dht_allow:u8`；DHT 0 Off、1 Lookup、2 Announce |
| 12 | PutPacketAclRule | `rule[16], priority:u16, src[34], dst[34], proto[2], src_start:u16, src_end:u16, dst_start:u16, dst_end:u16, effect:u8, valid_until:u64` |
| 13 | RemovePacketAclRule | `rule[16], expected[32]`（当前版本，须为父） |
| 19 | AddMember（仅历史记录） | `node[32], expires:u64, relay:u8, data:u8, group:u32`，data 必须为 1，group 非零；新提案不接受该格式 |
| 20 | SetNodeDefault | `effect:u8`，1 允许、2 拒绝；要求网络级 `MANAGE_ACL`，不修改服务资源权限 |
| 21 | SetDnsDomain | 小写 ASCII 单标签后接 `.bee`，只允许治理根签名 |
| 22 | SetNodeName | `node:32` 后接 1–63 字节小写 ASCII DNS 标签；空后缀撤销，只允许治理根签名 |
| 23 | SetServiceName | `service:16` 后接与节点名称同格式的标签；空后缀撤销，只允许治理根签名 |
| 14 | PutPathPolicy | `node[32], peer[32], expected_op[32], enforcement:u8, route:u8, family:u8`；enforcement 0 Advisory、1 Guarded；route 0 PreferDirect、1 PreferRelay、2 DirectOnly、3 RelayOnly；family 0 Any、1 IPv4、2 IPv6 |
| 15 | RemovePathPolicy | `node[32], peer[32], expected_op[32]` |
| 16 | PutFirewallRule | `context[32], rule[16], priority:u16, init_direction:u8, src[18], dst[18], protocol:u8, src_ports:u16,u16, dst_ports:u16,u16, icmp_type:u8, icmp_code:u8, effect:u8, valid_until:u64, expected_op[32]`；前缀为 `address[17] \|\| prefix_len:u8` |
| 17 | RemoveFirewallRule | `context[32], rule[16], expected_op[32]` |
| 24 | SetDnsAlias | `name_len:u8, name[name_len], target`；target 省略表示删除，否则为单标签 ASCII |
| 26 | PutPeeringRelation | `remote_network[6], remote_root[32], generation:u64, not_before:u64, expires:u64, expected_op[32], enabled:u8` |
| 27 | PutPeeringDiscovery | `relation[32], version:u64, visibility:u8, audience[38], targets[38], fields:u8, valid_until:u64, expected_op[32], enabled:u8, dht:u8`；visibility 1 OnDemand、2 ListAllowed、3 SharedDirectory；fields bit0 成员、bit1 服务、bit2 候选、bit3 转发；dht 0 Off、1 Lookup、2 Announce |
| 28 | PutPeeringAccessRule | `relation[32], rule[16], direction:u8, effect:u8, subject[38], target[38], source, destination, protocol:u8, src_ports:u16,u16, dst_ports:u16,u16, version:u64, valid_until:u64, expected_op[32]`；direction 1 LocalToRemote、2 RemoteToLocal；可选 CIDR 为 `0` 或 `1 \|\| address[17] \|\| prefix_len:u8` |
| 29 | RemovePeeringAccessRule | `relation[32], rule[16], expected_op[32]` |
| 30 | PutPeeringRelayPolicy | `relation[32], role:u8, version:u64, members[38], providers[38], max_circuits:u16, max_pending:u16, max_queued_bytes:u32, max_bytes_per_sec:u32, valid_until:u64, expected_op[32], enabled:u8`；role 1 Borrow、2 Provide |
| 31 | PutPeeringResources | `relation[32], version:u64, flags:u8, max_sessions:u16, max_circuits:u16, max_pending:u16, max_queued_bytes:u32, max_bytes_per_sec:u32, valid_until:u64, expected_op[32], enabled:u8`；flags bit0 访问转发、bit1 中继转发 |
| 32 | SetGuestAddress | `claim[32], realm[16], pool[16], guest_public[32], guest_address[17], generation:u64, valid_until:u64`；`guest_address` 为全零表示动态声明，否则为固定 `family:u8 \|\| address[16]`。generation 非零且更新同一 claim 时严格递增；固定与动态声明均要求 pool kind 为 Guest、realm 一致且 `guest_public` 对应的节点身份没有成员历史 |

动作 27 的 tag 后字段固定 160 字节，`dht` 1 字节位于 `enabled` 之后（0 Off、1 Lookup、2 Announce）；旧版不含该字节的 159 字节编码不兼容，按解码错误拒绝。

Peering 的成员选择器固定 38 字节：`kind:u8 || group:u32 || include_future:u8 || node[32]`。kind 1 为固定 `node`（group 和 flag 必须为零）；kind 2 为动态组（group 非零，node 全零，flag 0/1）；kind 3 为全部在籍成员（group/node 全零，flag 0/1）。动态集合必须明确 `include_future`。端口范围 `start:u16 || end:u16`，`start <= end`；非 TCP/UDP 的端口范围必须是 `0..65535`。

治理 ACL effect 1 Allow、2 Deny。包地址为 `0 || zero[33]`、`1 || node[32] || zero[1]` 或 `2 || family:u8 || address[16] || prefix:u8 || zero[15]`；协议两字节为 `(0,0)` Any、`(1,0)` TCP、`(2,0)` UDP、`(3,0)` ICMP、`(4,0)` ICMPv6、`(5,n)` Other(n)。端口 `(0,0)` 匹配任意，否则要求 TCP/UDP 且 `1 <= start <= end`。按 priority 升序，同优先级 Deny 胜出；无匹配不扩大既有授权。

管理子消息共享 `type:u8 || schema:u16=1 || network[6] || epoch:u64 || round:u64`（25 字节）。类型 1 Hello、2 Diff、3 Fetch、4 Record、5 Ack、6 Checkpoint、7 Claim、8 Proposal、9 SnapshotManifest、10 SnapshotFetch、11 SnapshotChunk、16 PeeringServiceRequest、17 PeeringServiceResponse；12–15 已移除且不复用。类型 16、17 仅接受直邻投递，分别携带 `request_id[16] || len:u16 || PSQ1` 与 `request_id[16] || len:u16 || PSR1`。Record 携带单个 `len:u16 || CMIT`；Fetch `start:u64 || count:u8`，批次 1–8；快照 manifest `snapshot_id[32] || total_len:u32`，fetch `snapshot_id[32] || index:u32`，chunk 再追加 `len:u16 || bytes`，每块 ≤922 字节。不在导入校验和持久提交前授权。

16、17 只在本网已认证直邻之间单播，分别携带 `request_id[16] || len:u16 || PSQ1` 与 `request_id[16] || len:u16 || PSR1`，请求 ID 非零。请求与回复长度受 `PSQ1`/`PSR1` 的最大长度限制；接收方核对签发服务身份、请求 ID、关系与凭据内容。

