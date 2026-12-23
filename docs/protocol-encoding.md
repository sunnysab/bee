# 协议编码与认证域

本参考描述当前线格式、认证域和持久编码。授权和状态转移见[协议行为](protocol.md)。除明确标注小端的 DATA nonce Counter 外，整数为无符号大端；结构体内存布局不是 ABI。只接受相应格式的已注册魔数、版本和类型，不根据相似布局猜测协议。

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
- 由 `ed25519_public` 派生的 NodeID 必须等于预期对端 NodeID。成员会话还须通过本地 allowlist；动态跨网会话须匹配已验证 MemberGrant 的 subject。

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

上述 prologue 用于成员和静态跨网会话。`scope` 是 32 字节的会话作用域，成员网络使用 6 字节 NetworkID 后接 26 字节零，静态跨网会话使用完整的 PeerContextId。DATA 的 AAD 与 CONTROL 信封也采用相应作用域。`initiator`、`responder` 是 NodeID，`0x01 || 0x01` 是 data_version 与 control_version，`session_mode` 为 1（EndToEnd）、2（NeighborAuth）或 3（静态 Peering）。角色由字段顺序绑定。

第一条 Noise 消息 payload 为空，出现非空 payload 即拒绝。成员和静态跨网会话的第二、三条 payload：

```text
payload_version:u8=1 || session_mode:u8 || cert_len:u16=150 || cert[150]
                     || contribution_len:u8 || contribution
```

`contribution_len` 必须是 0（EndToEnd）或 32（NeighborAuth、静态 Peering），且与证书长度一起决定 payload 总长；长度、版本或模式任一不符立即拒绝。32 字节贡献只存在于 Noise 加密 payload 内。

动态跨网握手使用版本 2 的独立 prologue，绑定会话实例和附加授权引用。其第二、三条 Noise 认证明文为：

```text
payload_version:u8=2 || session_mode:u8=3 || cert_len:u16=150 || cert[150]
                     || contribution_len:u8=32 || contribution[32]
                     || boot_present:u8 || boot_id[16]
```

两端各在自己的认证明文中声明 BootID。`boot_present=1` 时 BootID 必须非零；`boot_present=0` 时 BootID 必须全零，表示没有可用的真实进程 BootID，不构成有效的 BootID。其他组合拒绝。缺少任一端真实 BootID 时动态会话仍可建立，但不生成 CrossLink 会话事实。接收端验证证书绑定的 Noise 静态公钥、对端网络、NodeID 与 MemberGrant subject；最终 transcript hash 同时绑定双方认证明文。

```text
EpochContextID = BLAKE3("mesh-epoch-ctx-v1\0" || h_final)[0..16]
```

`h_final` 是 msg3 完成后的完整 Noise handshake hash。会话密钥取 snow 的标准 Split 原始输出，不新增 KDF；`raw split` feature 仅为取用该输出，因为 snow 的 transport 接口不暴露自定义 AAD。initiator→responder 使用 i_key，responder→initiator 使用 r_key。

密钥以 zeroize 容器保管，RustCrypto 密码对象开启 zeroize。

## DATA 加密

固定头 12 字节：`type:u8 || ttl:u8 || label:u16 || counter:u64`，之后依次为 AEAD 密文、16 字节 AEAD tag、生产路径上的 16 字节 HopTag。`type=0x11` 是完整 IP 包、已协商测速载荷或动态跨网过境许可，`0x12` 是加密分片。TTL 和 Label 非零；Label 为接收方本地值，中继可改写这两个字段，但不能改 Counter 或端到端密文。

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

### 动态跨网许可续期

只有动态跨网会话接纳 `PTG1` 过境许可、`PTW1` 持有人停用通知、`PTQ1` 撤销查询和 `PTR1` 治理根撤销证明。许可使用单个 `0x11` 帧，TTL 为 1，与业务包共用会话密钥、计数器和重放窗口。接收时仅当前活动通道可以更新许可，旧接收通道不能更新。许可不会进入 IP 收件队列或交给 TUN。

明文为 `"PTG1" || schema:u8=1 || pair[32] || audience[32] || declaration[32] || source[18] || destination[18] || subject[32] || issuer[32] || ticket_revision:u64 || revision:u64 || not_before:u64 || expires:u64 || signature[64]`。地址段编码为地址族、16 字节地址和前缀长度，IPv4 使用映射地址。签名域为 `bee-peering-transit-grant-v1\0`。持有人发送续期，接收方核对当前声明、治理根签名、持有人及其票据，只允许与已配置许可等权且有效期延长的更新。接收方用反向加密通道回送同一许可作为确认。重复收到同一许可时重新确认，过时或越权更新不确认。

停用通知为 `"PTW1" || schema:u8=1 || authorization[32] || signature[64]`，共 101 字节，沿用许可的单帧加密和反向确认方式。`authorization` 是上述 `PTG1` 从 `pair` 到 `revision`（含）的字节串的 BLAKE3 摘要。它不含生效时间、到期时间和签名，因此同一授权的所有续签均受停用约束。签名输入为 `"bee-transit-withdrawal-v1\0" || authorization[32]`，由持有人身份密钥签名。

接收方要求通知匹配当前链路已配置的许可，许可签发者为已知对端治理根，持有人为当前认证的对端。验签后停止接受该授权的代发包、回流及后续续签，回送原通知作为确认。持有人只接受与已发送通知完全一致的确认。该消息不改变治理批准、网关本人地址的权限或其他许可，也不能用于授权。

撤销查询为 `"PTQ1" || schema:u8=1 || approval_key[32] || revision:u64`，共 45 字节。批准键为过境批准的 `import_key`，修订号使用大端序，两者都必须非零。接收方通过同一网络对、同一发布声明和受众的其他活动通道发送查询，不要求代发通道在线。

撤销证明为 `"PTR1" || schema:u8=1 || query_digest[32] || signature[64]`，共 101 字节。`query_digest` 是完整 `PTQ1` 明文的 BLAKE3 摘要。签名输入为 `"bee-transit-revocation-v1\0" || query_digest[32]`，使用发布网络治理根签名。治理记录须匹配当前声明和过境批准键，且查询版本已停用或低于现有版本。其他情况不返回证明。证明只收回匹配的批准版本，不能授权。接收方按已配置许可重新构造查询，核对已知对端治理根和签名。证明不需要回送，丢失时可在下一次保活时重新查询。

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

固定 25B header、186B 最小 signed body。进入解码器前按实际承载选择上限。先校验 25B 头、两层长度、总帧上限、已注册类型、HopLimit 1..8 与广播/定向 recipient 规则，再提供借用式签名字节视图；未知类型或格式不会先触发验签。`0x1A` 只接受 HopLimit 1。业务状态在相应作用域的载荷、原始字节签名、身份和时间验证完成后更新。

- 发送默认有效期 60 秒；接收允许签发后至多 300 秒，未来签发时间最多容忍 300 秒，且不因此延长过期时间。单跳组播控制 `0x1B` 的信封有效期最多 5 秒，接收时剩余期限不超过 6 秒；成员时钟需同步。
- sequence 从 1 单调递增；重传保持签名字节完全不变。持久身份的序号必须与身份一同持久化，或改用经认证的 boot 实例域。
- MessageID 去重缓存最多 4096 个未过期条目；每个 Origin 有 8 个保留位置，超出部分竞争共享区。满时拒绝而非驱逐 live 条目；同 origin+ID 但签名字节不同拒绝。RPC 不使用 Origin 的全局 Sequence 高水位拒绝乱序；通告的记录版本另行管理，不复用 RPC 去重缓存。业务幂等由 PathID/generation 与握手 ID 保证。
- ACK 是逐跳传输确认，recipient 为实际上一跳（不一定是原签名者），被确认的 ID 是原信封 ID；它不等于业务成功。ACK 与 PROBE_ACK 不再被确认，READY 才证明状态提交。
- 默认 hop_limit=8；转发只减 hop_limit，不改签名体。预设 NodeID→下一跳的控制路由不依赖 DATA Label。

静态网关和动态跨网会话使用签名 PROBE / PROBE_ACK 确认双向可达。信封绑定跨网上下文、发送者和接收者，hop_limit 为 1。path 必须等于当前握手 ID，candidate 为 0。两端在已认证端点分别维护请求和应答的序号水位。应答须匹配本端尚未确认的 probe_id 和 challenge，确认时同时移除该请求及更早的请求。待确认窗口覆盖一个 30 秒超时周期。常规 10 秒间隔保留最近三条请求，动态跨网有备用路由时使用 1 秒间隔，最多保留三十条。应答中的观测地址不改变会话端点。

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

扩展消息与动态跨网消息见[扩展 CONTROL 对象](#扩展-control-对象)。未注册类型拒绝，不降级为其他消息。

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
| `0x800d` | 动态 PeeringSignal、PeeringAdmit | `version:u8=2`，必需关键扩展 |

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
| `0x18` PeeringSignal | `instance_len:u16=206 \|\| instance[206] \|\| step:u8 \|\| cookie[16] \|\| noise_len:u16 \|\| noise \|\| grant_len:u16 \|\| grant \|\| ExtensionsLen:u16 \|\| TLVs`；step 0 请求、1 响应 |
| `0x19` PeeringAdmit | `instance_len:u16=206 \|\| instance[206] \|\| noise_len:u16 \|\| noise \|\| grant_len:u16 \|\| grant \|\| ExtensionsLen:u16 \|\| TLVs` |
| `0x1A` CrossLink | `handshake_id[16] \|\| instance_epoch[16] \|\| record_len:u16 \|\| TOPO[record_len] \|\| ExtensionsLen:u16=0`；记录长度 1–800 字节 |
| `0x1B` Multicast | 仅定向 UDP、HopLimit 1，载荷至多 989 字节。业务确认独立于传输 ACK |

导出声明的签名输入为 `bee-peering-export-declaration-v2\0` 连接除末尾签名外的 `PED1` 原始字节。声明依次编码 `PED1 || schema:u8=1 || publisher[6] || publisher_root[32] || recipient[6] || recipient_root[32] || version:u64 || issuer[32] || generation:u64 || not_before:u64 || expires:u64 || direction:u8 || gateways || scope || credential_issuers || signature[64]`。双方分别核对治理根公钥，短编号不充当公钥。

将两个完整根公钥按字节升序排列，`NetworkPairId = BLAKE3("bee-peering-network-pair-v2\0" || low_root[32] || high_root[32])`。`PeerLinkId` 编码为 `pair[32] || local_network[6] || local_root[32] || remote_network[6] || remote_root[32] || local_node[32] || remote_node[32] || local_role:u8 || remote_role:u8`，共 174 字节。`SessionInstance` 在其后追加 `handshake_id[16] || epoch[16]`。

跨网消息的 `instance` 为 SessionInstance 编码，`noise` 最多 1024 字节，`grant` 为 MemberGrant 编码，最多 512 字节；两者在编码层允许为空。PeeringSignal 和 PeeringAdmit 必须携带关键 TLV `0x800d`，值为单字节 `2`；扩展的规范字节为 `0005800d000102`，其中前两字节是扩展总长度。缺失、重复或版本不支持时拒绝；旧实现遇到未知关键 TLV 也会拒绝，不按旧握手格式解析。内容和授权验证由接收方执行；UDP 整帧限制另行适用。

动态跨网握手依次发送 A→B `PeeringSignal(step=0)`、B→A `PeeringSignal(step=1)`、A→B `PeeringAdmit`、B→A `PeeringReady`、A→B `PeeringReady`。两端均需支持这五条消息。跨网 `PeeringReady` 复用 `0x02`，信封中的网络字段为 `PeerContextId`，必需 TLV `0x800a` 为 `receive_label:u16 || frame_budget:u16`，可选 TLV `0x8004` 声明分片能力。`handshake_id` 来自会话实例；`epoch` 由 Noise 握手摘要派生，区别于 `SessionInstance.epoch`。

两端独立分配接收 Label。收到对端有效 READY 且本端 READY 已成功提交 UDP 后，才启用本地 Label，并按对端声明的 Label 发送 DATA。帧预算取双方较小值，分片能力取交集。同一次握手的重复消息沿用已签名的回复和原握手期限；READY 的摘要、epoch、Label、帧预算或能力发生变化时拒绝。

CrossLink 只在当前已授权、双方 READY 的动态 peering 会话上单播，不复用成员 Autonomy 泛洪或 DATA。信封 `scope` 是会话的 PeerContextId，recipient 是对端 NodeID，`hop_limit=1`；签名覆盖消息类型、身份、接收方、时效和完整载荷。载荷中的 `instance_epoch` 是 SessionInstance 的 epoch，区别于 Noise 摘要派生的 DATA epoch。接收端核对有效会话、实际 UDP socket 和来源地址、握手 ID、instance epoch、信封签名与时效，再验证记录签名及其与会话事实的一致性。发送和接收均受 UDP 整帧上限及已协商帧预算约束。

动态会话的已持有期限包括双方 MemberGrant、对端导出声明及双方 Noise 身份证书；本地 Label 另有单调时钟期限。注册调用方负责校验本地签发资格、撤销和上级声明期限；当前会话不单独保存本地上级声明及其期限。

Punch phase：0 中继请求、1 中继确认、2 直发探测、3 直发应答、4 中继最终请求（只提交原已计费的最后一次重复探测）。`id/generation/announcement/expires` 非零，1–4 个 27 字节 UDP Candidate，候选 ID 与 tuple 各自唯一；无扩展时 payload `44+27N` 字节。要求 `now < expires <= now+24`（墙上秒），不发通用 ACK。各 phase 的运行衔接见[邻接与候选](protocol.md#邻接候选与重绑定)。

## 自治拓扑与路由通告

`TOPO || kind:u8 || network[6] || origin_public[32] || sequence:u64 || issued:u64 || expires:u64 || payload_len:u16 || payload || signature[64]`，固定前缀 69 字节，总长 ≤800，签名域 `mesh-topology-v1\0` 加除签名外原字节。sequence 非零，最长 TTL 为 30 秒，未来倾斜 ≤5 秒。

- kind 1（Node）：`noise_static[32] || boot_id[16] || features:u64 || relay:u8 || ticket[163] || hint_count:u8 || hints`。BootID 非零；Ticket subject 为签发公钥，relay 不超出票据。最多四个去重提示：`family:u8 || transport:u8 || port:u16 || ip[16] || priority:u16`（22 字节）。family 4/6，IPv4 前 12 字节为零；transport 1 UDP、2 TCP。
- kind 2（Link）：`neighbor[32] || boot_id[16] || peer_boot_id[16] || neighbor_noise_hash[32] || status:u8 || transport:u8 || cost:u32`（102 字节）。Status 1 Up、2 Down，transport 1/2/3/4 为 UDP4/UDP6/TCP4/TCP6，cost 1–1000000。ID/hash 非零，不允许自环。
- kind 4（CrossLink）：`neighbor[32] || boot_id[16] || peer_boot_id[16] || peering_noise_hash[32] || status:u8 || transport:u8 || cost:u32 || peer_network[6] || peering[16]`（124 字节）。前缀字段和取值规则与 Link 相同；双方网络必须非零且不同，BootID、hash、peering 均须非零。`peering` 为已认证 NetworkPairId 的前 16 字节，标识排序后的完整网络根公钥对，不单独授予权限。直连动态 peering 校验记录后可在本网转发。
- kind 5（Gateways）使用 `boot_id[16] || context_hint[16] * N`。N 由长度推导，范围为 0–32。提示按字节序严格递增，空列表撤销全部。静态会话提示取已认证网关会话的 PeerContextId 前 16 字节。动态代发提示取 `SHA-256("bee-transit-route-v1\0" || proof[32] || owner[32] || declaration[32] || audience[32] || source || destination)` 的前 16 字节。域分隔符末尾是一个零字节。`proof` 是双向 CrossLink 共同确认的握手摘要，`owner` 是源地址持有人的 NodeID，声明摘要和受众取自发布网络的成员凭据。地址按网络字节序编码，IPv4 各 4 字节，IPv6 各 16 字节，不混用地址族。记录经本网 Autonomy 传播，要求签名成员具有 data 权限，使用时绑定同一成员的有效 Node 记录、启动标识和票据版本。提示只用于选择本机配置允许的网关，不携带前缀或授予权限。
- `ROUT` 路由通告：`magic || family:u8 || prefix_len:u8 || flags:u8 || group_len:u8 || metric:u16 || sequence:u64 || expires_at_ms:u64 || advertiser[32] || address[4 or 16] || ASCII group[group_len]`。flags bit0 独占、bit1 masquerade；认证归外层协议，编码自身不签名。

CrossLink 图只收录两个方向均为有效 Up 的声明：两侧网络和节点相互对应，双方 BootID 交叉匹配，peering、传输类型及 Noise transcript hash 一致。若已知本网网关的启动标识，记录还须与该标识一致，重启前的双向声明不能继续用于选路。当前没有跨网 RTT 探测，发布的 cost 为 105。每种传输取双方较大的 cost；同一节点对有多种传输时选择 cost 较小的边。单侧声明不能确认邻接，拓扑记录本身不授予成员资格或转发权限。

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

## 治理与 IPAM 对象

| 对象 | 规范字节 |
| --- | --- |
| `OPER` ConfigOp | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| author_public[32] \|\| author_seq:u64 \|\| issued:u64 \|\| expires:u64 \|\| capability_proof[32] \|\| parent_count:u8 \|\| parents[count][32] \|\| action_len:u16 \|\| action \|\| signature[64]`；固定开销 175、action ≤256、最多四父、总硬上限 800 |
| `CMIT` Commit | `magic \|\| op_len:u16 \|\| ConfigOp \|\| commit_seq:u64 \|\| previous_commit_id[32] \|\| committed_at:u64 \|\| root_signature[64]`；额外 118 字节，最多 918 |
| `CKPT` Checkpoint | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| seq:u64 \|\| commit_id[32] \|\| state_digest[32] \|\| signature[64]`；156 字节 |
| `SNAP` Snapshot | `magic \|\| schema:u16=1 \|\| network[6] \|\| epoch:u64 \|\| base_seq:u64 \|\| base_commit[32] \|\| state_len:u32 \|\| canonical_state \|\| signature[64]`；状态 ≤4 MiB |
| `ADDR` AddressClaim | `magic \|\| schema:u16=1 \|\| network[6] \|\| realm[16] \|\| pool[16] \|\| node[32] \|\| address[17] \|\| kind:u8 \|\| policy_epoch:u64 \|\| generation:u64 \|\| valid_until:u64 \|\| authority_proof[32] \|\| author_public[32] \|\| signature[64]`；246 字节，只接受 Dynamic、Guest |

签名域分别为 `mesh-config-op-v1\0`、`mesh-config-commit-v1\0`、`mesh-config-checkpoint-v1\0`、`mesh-config-snapshot-v1\0`、`mesh-address-claim-v1\0`，覆盖除末尾签名外的规范字节。相应 ID（Checkpoint 除外）用域里的 `-id-v1` 连接完整签名对象取 BLAKE3。ConfigOp epoch、seq 非零，父为非零且严格升序；root proof 为零，其他 proof 必须在父列表。提交从 seq 1 开始，首条 previous 全零，后续必须精确接续且时间不倒退。地址统一为 `family:u8 || address[16]`，IPv4 前 12 字节零；池前缀必须清主机位。

Guest `authority_proof` 为 BLAKE3(`mesh-guest-address-authority-v1\0 || network[6] || grant_id[32] || cap_index:u8`)，索引小于 4。Guest 编入本地地址键 `(node,pool,family,proof)`，普通 Dynamic 的附加键为零。持久 Guest 地址记录不能代替复验授权与本机租约。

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
| 18 | PeeringApproval | `import_key[32], generation:u64, version:u64, digest[32], limits[32], expected_op[32], enabled:u8` |
| 24 | SetDnsAlias | `name_len:u8, name[name_len], target`；target 省略表示删除，否则为单标签 ASCII |
| 25 | PeeringRelay | `remote_network[6], remote_root[32], relay[32], count:u8, nodes[count][32], valid_until:u64, expected_op[32], enabled:u8`；count 1–4，nodes 严格升序且不含 relay |
| 26 | PutPeeringRelation | `remote_network[6], remote_root[32], generation:u64, not_before:u64, expires:u64, expected_op[32], enabled:u8` |
| 27 | PutPeeringDiscovery | `relation[32], version:u64, visibility:u8, audience[38], targets[38], fields:u8, valid_until:u64, expected_op[32], enabled:u8`；visibility 1 OnDemand、2 ListAllowed、3 SharedDirectory；fields bit0 成员、bit1 服务、bit2 候选、bit3 转发 |
| 28 | PutPeeringAccessRule | `relation[32], rule[16], direction:u8, effect:u8, subject[38], target[38], source, destination, protocol:u8, src_ports:u16,u16, dst_ports:u16,u16, version:u64, valid_until:u64, expected_op[32]`；direction 1 LocalToRemote、2 RemoteToLocal；可选 CIDR 为 `0` 或 `1 \|\| address[17] \|\| prefix_len:u8` |
| 29 | RemovePeeringAccessRule | `relation[32], rule[16], expected_op[32]` |
| 30 | PutPeeringRelayPolicy | `relation[32], role:u8, version:u64, members[38], providers[38], max_circuits:u16, max_pending:u16, max_queued_bytes:u32, max_bytes_per_sec:u32, valid_until:u64, expected_op[32], enabled:u8`；role 1 Borrow、2 Provide |
| 31 | PutPeeringResources | `relation[32], version:u64, flags:u8, max_sessions:u16, max_circuits:u16, max_pending:u16, max_queued_bytes:u32, max_bytes_per_sec:u32, valid_until:u64, expected_op[32], enabled:u8`；flags bit0 访问转发、bit1 中继转发 |

统一 Peering 的成员选择器固定 38 字节：`kind:u8 || group:u32 || include_future:u8 || node[32]`。kind 1 为固定 `node`（group 和 flag 必须为零）；kind 2 为动态组（group 非零，node 全零，flag 0/1）；kind 3 为全部在籍成员（group/node 全零，flag 0/1）。动态集合必须明确 `include_future`。端口范围 `start:u16 || end:u16`，`start <= end`；非 TCP/UDP 的端口范围必须是 `0..65535`。

治理 ACL effect 1 Allow、2 Deny。包地址为 `0 || zero[33]`、`1 || node[32] || zero[1]` 或 `2 || family:u8 || address[16] || prefix:u8 || zero[15]`；协议两字节为 `(0,0)` Any、`(1,0)` TCP、`(2,0)` UDP、`(3,0)` ICMP、`(4,0)` ICMPv6、`(5,n)` Other(n)。端口 `(0,0)` 匹配任意，否则要求 TCP/UDP 且 `1 <= start <= end`。按 priority 升序，同优先级 Deny 胜出；无匹配不扩大既有授权。

管理子消息共享 `type:u8 || schema:u16=1 || network[6] || epoch:u64 || round:u64`（25 字节）。类型 1 Hello、2 Diff、3 Fetch、4 Record、5 Ack、6 Checkpoint、7 Claim、8 Proposal、9 SnapshotManifest、10 SnapshotFetch、11 SnapshotChunk、12 PeeringGrantRequest、13 PeeringGrantResponse、14 TransitRenew、15 TransitRenewed、16 PeeringServiceRequest、17 PeeringServiceResponse。类型 16、17 仅接受直邻投递，分别携带 `request_id[16] || len:u16 || PSQ1` 与 `request_id[16] || len:u16 || PSR1`。Record 携带单个 `len:u16 || CMIT`；Fetch `start:u64 || count:u8`，批次 1–8；快照 manifest `snapshot_id[32] || total_len:u32`，fetch `snapshot_id[32] || index:u32`，chunk 再追加 `len:u16 || bytes`，每块 ≤922 字节。不在导入校验和持久提交前授权。

12、13 只在本网已认证直邻之间单播，不经治理同步转发。请求体为 `request_id[16] || recipient[6] || audience[32] || declaration[32] || purpose:u8 || gateway[32]`，其中 `recipient` 是对端 NetworkID，`purpose` 为 1（发布方向接收方）或 2（接收方向发布方），`gateway` 必须等于认证的请求方 NodeID。响应体为 `request_id[16] || len:u16 || PMG1`，请求 ID 非零，长度受 `MEMBER_GRANT_MAX_BYTES` 限制。接收方同时核对签发服务的 NodeID、请求 ID 和凭据内容。

14、15 只在本网已认证直邻之间单播，消息体为 `request_id[16] || PTG1[297]`，请求 ID 非零。请求携带仍在有效期内的原过境许可，签发端核对请求方持有人身份、当前票据、声明、过境批准、撤销和签名。响应回显请求 ID 并携带新许可。持有人只接纳配置的签发节点对未完成请求的应答，地址范围、声明、持有人和批准修订号均不得改变。

## 统一 Peering 对象

| 对象 | 规范字节 |
| --- | --- |
| `PID1` 签发者委派 | `magic \|\| schema:u8=1 \|\| network[6] \|\| relation[32] \|\| issuer[32] \|\| purposes:u8 \|\| not_before:u64 \|\| expires:u64 \|\| signature[64]`，156 字节；purposes bit0 Access、bit1 Relay、bit2 Discovery、bit3 Member。根在 `bee-peering-issuer-delegation-v1\0` 域签名 |
| `PMC1` 跨网成员凭据 | `magic \|\| schema:u8=1 \|\| relation[32] \|\| issuing_network[6] \|\| member[32] \|\| holder_public[32] \|\| holder_noise[32] \|\| group_present:u8 \|\| [group:u32] \|\| permissions:u8 \|\| generation:u64 \|\| policy_version:u64 \|\| not_before:u64 \|\| expires:u64 \|\| issuer[32] \|\| delegation_present:u8 \|\| [PID1] \|\| signature[64]`；permissions bit0 data、bit1 relay，Member 委托或根在 `bee-peering-member-credential-v1\0` 域签名。member 必须等于 `node_id(holder_public)`，TTL ≤300 秒 |
| 关系成员握手 | `Noise_XX_25519_ChaChaPoly_BLAKE2s`，直连关系 prologue 为 `"bee-relation-noise-v1\0" \|\| relation[32] \|\| initiator[32] \|\| responder[32]`；发起方第一消息空载荷，响应方第二消息携带 `PMC1`，发起方第三消息携带 `PMC1`；双方按关系固定远端网络根、成员 NodeID 和噪声静态公钥核验。完成后产出独立传输密钥，不复用实名动态会话 |
| `RLH1` / `RLT1` 关系成员会话帧 | `RLH1 \|\| relation[32] \|\| sender[32] \|\| len:u16 \|\| Noise 握手消息`；`RLT1 \|\| relation[32] \|\| len:u16 \|\| 关系 Noise 传输密文`。节点仅在 Linux 的原始 UDP 入口识别这两个前缀，成员握手成功后对完整 IP 包做本地规则和访问凭据双端执法再交付，长连接关闭或关系撤销后不再接受旧帧 |
| `RLM1` 隐私通道成员握手帧 | `magic \|\| relation[32] \|\| len:u16 \|\| Noise 握手消息`，prologue 为 `"bee-privacy-member-noise-v1\0" \|\| relation[32]`。前两条消息不含成员 NodeID，响应方也不需要预先知道发起者；发起方按预期的对端 NodeID 核验第二消息中的 `PMC1`，响应方在第三消息解密并验证发起方 `PMC1` 后才得到其 NodeID。外层使用与直连关系相同的 `RLT1` 密文，通道内的握手与传输载荷都不向提供者暴露长期身份 |
| `PAC1` 访问凭据 | `magic \|\| schema:u8=1 \|\| relation[32] \|\| issuing_network[6] \|\| subject[32] \|\| target[32] \|\| source[17] \|\| destination[17] \|\| protocol:u8 \|\| source_ports:u16,u16 \|\| destination_ports:u16,u16 \|\| subject_group_present:u8 \|\| [subject_group:u32] \|\| generation:u64 \|\| policy_version:u64 \|\| not_before:u64 \|\| expires:u64 \|\| issuer[32] \|\| delegation_present:u8 \|\| [PID1[156]] \|\| signature[64]`；最长 512 字节，TTL ≤300 秒。原主体、目标、地址族、源/目的地址、协议、端口、关系、授权代次和期限全部进入签名域 `bee-peering-access-credential-v1\0` |
| `PRV1` 撤销证明 | `magic \|\| schema:u8=1 \|\| network[6] \|\| relation[32] \|\| purpose:u8 \|\| generation:u64 \|\| policy_version:u64 \|\| signature[64]`，124 字节；purpose 1 Access、2 Relay、3 整关系。网络根在 `bee-peering-revocation-v1\0` 域签名；水位只前进，低于或等于水位的凭据永久拒绝 |
| `PEF1` 撤销水位文件 | `magic \|\| count:u16 \|\| rows[count][80] \|\| blake3[32]`；每行 `key[32] \|\| generation:u64 \|\| policy_version:u64 \|\| digest[32]`，行按 key 严格升序，最多 1024 行 |
| `PDQ1` 目录查询 | `magic \|\| schema:u8=1 \|\| relation[32] \|\| requester_network[6] \|\| requester[32] \|\| group_present:u8 \|\| [group:u32] \|\| fields:u8 \|\| list:u8 \|\| target_present:u8 \|\| [target[32]] \|\| not_before:u64 \|\| expires:u64 \|\| issuer[32] \|\| delegation_present:u8 \|\| [PID1] \|\| signature[64]`；最长 512 字节，TTL ≤300 秒，根或 Discovery 委派签发者在 `bee-peering-directory-query-v1\0` 域签名 |
| `PDR1` 目录回复 | `magic \|\| schema:u8=1 \|\| publisher_network[6] \|\| relation[32] \|\| requester[32] \|\| version:u64 \|\| fields:u8 \|\| members, services, candidates \|\| not_before:u64 \|\| expires:u64 \|\| issuer[32] \|\| delegation_present:u8 \|\| [PID1] \|\| signature[64]`；每个成员为 `node[32], group_present:u8,[group:u32], address_count:u8, address[count][17], service_count:u8, service[count][19]`，服务为 `service[16], protocol:u8, port:u16`，候选为 `node[32], family:u8, address[16], port:u16`。回复绑定请求受众、字段、版本与有效期，最长 32 KiB；根或 Discovery 委派签发者在 `bee-peering-directory-v1\0` 域签名。UDP 载体的目录回复限制为 1200 字节，超限不发送 |
| `PAQ1` 访问凭据请求 | `magic \|\| schema:u8=2 \|\| relation[32] \|\| direction:u8 \|\| initiator[32] \|\| target[32] \|\| source[17] \|\| destination[17] \|\| protocol:u8 \|\| source_port:u16 \|\| destination_port:u16 \|\| credential_len:u16 \|\| PAC1[credential_len]`；最长 1024 字节。查询不再单独签名：嵌入的 PAC1 签名、字段匹配和有效期构成授权依据，对端从 PAC1 读取已签名的主体组。对端返回本网络签发的 PAC1；该返回帧直接以 `PAC1` 作为 UDP 载荷 |
| `PSQ1` / `PSR1` 本网签发服务 | 请求 `magic \|\| schema:u8=1 \|\| relation[32] \|\| requester[32] \|\| requester_public[32] \|\| kind:u8 \|\| body_len:u16 \|\| body \|\| signature[64]`，最长 512 字节，申请者在 `bee-peering-service-request-v1\0` 域签名；kind 1 成员凭据（body 为 32 字节 Noise 公钥）、2 访问凭据（`source[17] \|\| target[32] \|\| destination[17] \|\| protocol:u8 \|\| source_port:u16 \|\| destination_port:u16`）、3 中继凭据（`provider[32] \|\| holder_public[32] \|\| holder_noise[32]`）、4 目录查询（`fields:u8 \|\| list:u8 \|\| target_present:u8 \|\| [target[32]]`）。响应 `magic \|\| schema:u8=2 \|\| kind:u8 \|\| status:u8 \|\| endpoint_count:u8 \|\| endpoint[count](family:u8 \|\| address \|\| port:u16) \|\| rendezvous_present:u8 \|\| [family:u8 \|\| address \|\| port:u16 \|\| rendezvous_key[32]] \|\| material_len:u16 \|\| material`，最长 1024 字节；`endpoint_count` 0–8，端口不得为 0，目录查询成功时返回该关系全部已配置远端目录入口（最多 8 个），其他用途为空；会合材料只包含本关系在本网配置的会合服务地址和密钥，非零且只在已认证控制路径传输；status 0 成功、1 拒绝、2 不可用、3 限流、4 请求无效；成功 material 为服务以自身身份及根签发委托签名的 `PMC1`/`PAC1`/`PRC1`/`PDQ1` 原始字节 |
| `PRC1` 隐私中继临时凭据 | `magic \|\| schema:u8=1 \|\| relation[32] \|\| issuing_network[6] \|\| provider[32] \|\| relay_id[16] \|\| holder_public[32] \|\| holder_noise[32] \|\| generation:u64 \|\| policy_version:u64 \|\| max_circuits:u16 \|\| max_pending:u16 \|\| max_bytes_per_sec:u32 \|\| not_before:u64 \|\| expires:u64 \|\| issuer[32] \|\| delegation_present:u8 \|\| [PID1] \|\| signature[64]`；绑定提供者、随机 RelayID、临时 Ed25519/Noise 公钥和额度，TTL ≤300 秒 |
| `PRB1` 关系路径探测 | 仅在 `RLT1` 会话密文中作为内部载荷传输：`magic \|\| kind:u8 \|\| nonce:u64 \|\| packet_size:u16 \|\| padding[packet_size]`，kind 0 请求、1 响应；`packet_size` 0–2000，总载荷不超过会话密文上限。对端在密文内回显同一 nonce 与大小，不进入业务授权、TUN 交付或转发计数，用于测量 RTT、丢包与可承载 MTU |
| `PRH1` 隐私中继握手帧 | `magic \|\| relay_id[16] \|\| message_len:u16 \|\| Noise 握手消息[message_len]`；消息 1–1024 字节，仅含临时 RelayID，不含长期成员 NodeID |
| `PRT1` / `PRI1` 隐私中继传输帧 | `PRT1 \|\| relay_id[16] \|\| ciphertext_len:u16 \|\| 隔离 Noise 传输密文`；解密后内层为 `PRI1 \|\| kind:u8 \|\| 控制/数据字段`。`kind` 依次为 1 Connect(target RelayID)、2 ConnectAsk(requester RelayID)、3 ConnectAccept(requester,accept)、4 ConnectResult(accept, CircuitID)、5 ChannelReady(peer RelayID, CircuitID)、6 Data(CircuitID, opaque payload ≤2048)、7 Close(CircuitID)；外层不含真实 NodeID，提供者仅保存随机标识、临时会话和双向局部编号 |
| `PRG1` 隐私中继注册 | `magic \|\| schema:u8=1 \|\| credential_len:u16 \|\| PRC1[credential_len] \|\| nonce[32] \|\| proof[64]`；proof 为临时身份对关系、提供者、RelayID、临时公钥和一次性 nonce 的签名，复制凭据不能接管已有 RelayID |
| `PRF1` 隐私中继帧 | `magic \|\| schema:u8=1 \|\| circuit_id:u32 \|\| counter:u64 \|\| ciphertext`；不含真实 NodeID，payload ≤2048 字节。CircuitID 只在当前相邻会话与代次内有意义 |
| `RLL1` 会合临时位置 | `magic \|\| schema:u8=1 \|\| provider[32] \|\| relay_id[16]`；只含提供者 NodeID 与随机 RelayID，置于 RVS1 密文内，不进入提供者可见字段 |
| `RVS1` 会合密文记录 | `magic \|\| schema:u8=1 \|\| index[16] \|\| nonce[12] \|\| expires:u64 \|\| ciphertext_len:u16 \|\| ciphertext`；密文长度 1–`RENDEZVOUS_MAX_BYTES+16`，服务端不解析内容、不保存成员身份 |
| `RVRQ` / `RVRS` 在线会合存取 | `RVRQ \|\| schema:u8=1 \|\| credential_len:u16 \|\| PMC1[credential_len] \|\| relation[32] \|\| index[16] \|\| issued:u64 \|\| operation:u8 \|\| [record_len:u16 \|\| RVS1] \|\| signature[64]`；operation 1 Get、2 Put、3 Delete，签名为临时持有者 Ed25519 私钥对 `bee-privacy-relay-rendezvous-request-v1\0` 域与请求体的签名。`RVRS \|\| schema:u8=1 \|\| relation[32] \|\| index[16] \|\| status:u8 \|\| [record_len:u16 \|\| RVS1]`；status 0 Miss、1 Hit、2 Stored、3 Deleted、4 Denied。请求最大 3072 字节，服务端检查请求时间在 120 秒窗口内、凭据签发网络、关系有效性、Data/Relay 权限和持有者签名 |
| 隐私中继握手 | `Noise_XX_25519_ChaChaPoly_BLAKE2s`，prologue 为 `"bee-privacy-relay-noise-v1\0" \|\| relation[32] \|\| relay_id[16] \|\| provider[32] \|\| credential_digest[32]`。临时持有者发起，第一消息携带 32 字节挑战；提供者第二消息签名提供者 Ed25519 公钥与 Noise 静态公钥；持有者验证 `node_id(provider_public) == provider` 与远端静态公钥一致；提供者第三消息后核对持有者 Noise 公钥等于 PRC1。握手完成后使用独立 Noise 传输密钥，不能复用实名动态会话 |
| 会合记录 | 16 字节不透明 index（可随机，或由借用网络会合密钥对 `bee-privacy-relay-rendezvous-index-v1\0 || relation[32] || member[32]` 做 HMAC-SHA256 取前 16 字节）加不透明 AEAD 密文；AAD 绑定关系、index 和到期时间，使用独立于提供者的借用网络会合密钥。记录不向提供者暴露长期 NodeID/RelayID 明文，有界容量与期限；节点 `RendezvousStore` API 按关系和索引存查，撤销关系时清理 |

## 重新入网对象

- `RJNQ` 请求（196B）：`magic || schema:u16=1 || network[6] || epoch:u64 || realm[16] || old_node[32] || new_public[32] || nonce[32] || signature[64]`。新身份在 `mesh-member-rejoin-request-v1\0` 域签名。
- `RJNP` 证明（348B）：使用同一 132 字节头（魔数改为 `RJNP`），接 `ticket_sha256[32] || snapshot_sha256[32] || head_seq:u64 || head_commit[32] || state_digest[32] || issued:u64 || expires:u64 || signature[64]`。治理根在 `mesh-member-rejoin-v1\0` 域签名。
- `RJNB` 包：`magic || schema:u16=1 || RJNP[348] || TCKT[163] || snapshot_len:u32 || SNAP[snapshot_len]`。外层包没有独立签名；验签覆盖证明本身及其中绑定的票据、快照摘要。

## 持久文件

| 格式 | 位置与精确边界 |
| --- | --- |
| `SEQJ` | 序号日志，固定前缀 `magic \|\| schema:u16 \|\| network[6] \|\| node[32]`；两槽分别为 `generation:u64 \|\| next_reserved:u64` 加 SHA-256。`service.sequence` 使用 schema 1，总长 140 字节。成员日志 schema 3 在固定前缀后追加 `governance_public[32] \|\| epoch:u64 \|\| realm[16] \|\| path_len:u16 \|\| state_file[path_len]`。摘要覆盖域、完整前缀及无摘要槽，域分别为 `mesh-sequence-journal-v1\0`、`mesh-sequence-journal-v3\0` |
| `AUTH` / `ISSR` | `member.sequence.auth`（成员授权 floor）与 `authority-issuance`（签发账本）；前缀 `magic \|\| network[6] \|\| owner[32]`；两槽各 `generation:u64 \|\| count:u16 \|\| rows[512][164] \|\| sha256[32]`，总长 168062；每行 TCKT 与 flags（member/proven/denied/cached 为 bit0–3），按派生 NodeID 排序，未使用行填零；域 `mesh-authorization-store-v1\0` |
| `FACT` | `service.state` 同样绑定 network/owner；两固定槽各 `generation:u64 || count:u16 || flags:u8 || rows[4096][940] || sha256[32]`，行包含 `record_len:u16`、774 字节对象区域、163 字节票据区域、1 字节 flags；域 `mesh-service-fact-store-v1\0` |
| `BDGT` | `guest.budget` 固定前缀 `magic \|\| schema:u16 \|\| network[6] \|\| owner[32]`；schema 2 两槽各为 `generation:u64 \|\| account_count:u16 \|\| tomb_count:u16 \|\| accounts[1024][49] \|\| tombs[4096][32] \|\| sha256[32]`；行 `{grant[32],cap:u8,limit:u64,reserved:u64}`。schema 1 没有 tomb_count 和墓碑区；schema 1、2 总长分别为 100480、362628 字节，域分别为 `mesh-guest-budget-v1\0`、`mesh-guest-budget-v2\0`；哈希覆盖域、完整前缀及无摘要槽。仅在完整校验 schema 1 的两个槽后迁移至 schema 2，保留已用额度 |
| `BIND` | `.management-mode` 绑定：`magic || json_len:u32 || json || sha256[32]`；域 `mesh-management-binding-v2\0`，JSON 存 network、owner、root、epoch、realm、规范绝对 `state_file` |
| `GOVS` / `GOVL` | `management.state` 等治理文件：82 字节前缀 `magic,network[6],owner[32],root[32],epoch:u64`，加两个 8 MiB 槽 `{generation:u64,image_len:u32,GOVL image,zero_pad,sha256[32]}`；SHA-256 域 `mesh-management-store-v1\0`，覆盖前缀与不含摘要的槽。GOVL 前缀 `magic,network[6],root[32],epoch:u64` 后为 u32 长度及可空 SNAP、u16 条数及每条 u16 长度的 CMIT、unavailable:u8、u16 条数及隔离的 32 字节主体、u16 条数及诊断 `{kind:u8,subject[32]}` |
| `IPAF` / `IPAM` | 治理文件追加 `.ipam`；IPAF 前缀 `magic || network[6] || owner[32] || root[32] || epoch:u64 || realm[16]`（98 字节），每槽 1 MiB：`generation:u64 || image_len:u32 || SHA256[32] || image || zero_pad`；哈希域 `mesh-ipam-slot-v1\0`，覆盖前缀、两个整数和 image。IPAM schema 3 为 `magic, schema:u16,network[6],owner[32],realm[16],wall:u64,clock:u64,floor_count:u16,floors,claim_count:u16,claims`；floor 行 `{node[32],pool[16],family:u8,proof[32],generation:u64,id[32],attempt:u8,bound:u64}`，声明行 `{ADDR,phase:u8,deadline:u64}` 按 ID 排序 |
| `SECR`、`SEED` | `discovery.secret` 为 `magic || network[6] || secret[32] || sha256[32]`（74 字节）；`discovery.seeds` 为 `magic || network[6] || node[32] || count:u8 || tickets[count][163] || sha256[32]`，count 1–4、去重且不含自身。摘要域依次 `mesh-discovery-secret-v1\0`、`mesh-discovery-seeds-v1\0`，覆盖域与摘要前全部文件字节，不替代票据验签 |

固定槽的未用空间不承载额外对象。存储先同步非当前槽再发布，恢复拒绝损坏槽或不相邻世代，不回退到旧允许。精确校验与存储长度从[服务状态](../crates/bee-local-config/src/service_store.rs)、[治理存储](../crates/bee-local-config/src/management_store.rs)、[IPAM 存储](../crates/bee-local-config/src/ipam_store.rs)和[发现材料](../crates/bee-local-config/src/discovery.rs)核对；文件配对与恢复操作见[运维](operations.md)。

固定向量、属性测试与 loopback 测试只覆盖本实现格式与状态机，不证明独立实现互通或任意网络可达。[开发指南](development.md)说明验证入口。
