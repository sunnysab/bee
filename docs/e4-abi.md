# E4 实现 ABI：wire draft 1

本文件补充 `mesh_protocol_design_v0.1.md` 的 O-01/O-04/O-05，记录受控E4 ABI、已确认的关键TLV及HopAuth接线。包含初步G-S0 Cookie准入及有界资源预算，不代表完整公网部署验收；仍不包含TUN、PMTU、NAT发现或持久身份管理。本文件保留分阶段约束，早期缺项以末尾最新G-S0状态覆盖。所有整数无符号大端，除 DATA nonce 的 Counter 使用小端。结构体内存布局不是 ABI。

> M4 扩展：下文 E4 的“只接受0x11/UDP数据1200B/完整IP”限制由 [ADR-0006](adr/0006-overlay-fragmentation.md) 明确扩展：新增0x12加密分片与经签名Path预算验证的DATA最大1472B；CONTROL仍1200B，旧Type1字节/AAD和安全语义不变。

## DATA、身份和密码学

- DATA header 与草案 §4 完全相同。统一整帧上限 65535B，UDP 实验应用上限 1200B；内部 IP 必须完整。0x11 之外的 DATA 类型拒绝。
- NodeID/NetworkID 使用草案域串 BLAKE3。
- 证书：`network[32], ed25519_public[32], noise_static[32], not_before:u64, not_after:u64, signature[64]`（176B）。签名输入 `"mesh-identity-bind-v1\0" || 前112B`；信任来自本地 Ed25519 allowlist，不能自签即获成员资格。严格 `not_before <= now < not_after`，过期或静态 DH 不匹配拒绝。
- Noise 套件仅 `Noise_XX_25519_ChaChaPoly_BLAKE2s`。双方由发起方明确指定角色，不强制 NodeID 排序。
- prologue：`"mesh-noise-v1\0" || network[32] || initiator[32] || responder[32] || handshake_id[16] || data_version:u8=1 || control_version:u8=1 || session_mode:u8`。角色由字段顺序绑定，握手ID不得为0。第一条 Noise 消息 payload 为空；第二/三条为 `payload_version:u8=1 || session_mode:u8 || cert_len:u16=176 || cert[176] || contribution_len:u8 || contribution`。EndToEnd模式贡献长度0，NeighborAuth模式32；长度/版本/模式不符立即拒绝。
- `EpochContextID = BLAKE3("mesh-epoch-ctx-v1\0" || h_final)[0..16]`；`h_final` 是 msg3 完成后的完整 Noise handshake hash。
- 使用 snow 的标准 Split 导出 i→r、r→i 密钥，不新增 KDF；其 raw-split feature 只为支持草案自定义 AAD（snow transport 不提供该 AAD）。密钥以 zeroize 包装保管；RustCrypto 的密码对象开启 zeroize。
- AAD 完全按草案 §5.3，direction 0=i→r、1=r→i。nonce `00000000 || counter:u64_le`。每个发送 Session 共享 AtomicU64；接收 Session 的可变借用串行化认证/窗口提交。伪造包不更新窗口；认证成功但内部 IP 非法的 Counter 会被消耗。
- 发送到 2^32 包或会话 3600 秒必须重新 Noise 握手、新 Epoch、新 Path/Label；没有原地换密钥。旧 Epoch 通过旧 Label 排空；释放最后引用后才删除/清零 Session。实验节点进程重启生成新身份/新 DH/新密钥，不恢复旧 Counter。

## CONTROL

信封、签名范围按草案 §7.1：25B header，186B 最小 signed body，UDP 最大1200B。精确校验 body_len、payload_len、版本、类型、时间、签名、成员；不得保留尾随字节。

- 发送默认有效期60秒，接收允许签发到过期最多300秒；未来签发时间最多容忍300秒，但过期时间不延长。
- sequence 从1单调递增，重传保持签名字节完全不变。实验身份不持久化；未来持久身份必须同时持久化序号或设计经认证的 boot 实例域。
- MessageID 去重缓存最多4096个未过期条目，满时拒绝而非驱逐 live 条目；同 origin+ID 不同签名字节拒绝。RPC 不使用 Origin 的全局 Sequence 高水位拒绝乱序；通告的记录版本另行管理，不复用 RPC 去重缓存。业务幂等最终由 PathID/generation 和握手ID保证。
- ACK 为逐跳传输确认，recipient 是实际上一跳（不一定是原始签名者），被确认的ID是原信封ID；不等于业务状态成功。ACK 和 PROBE_ACK 不再 ACK。READY 证明状态提交。
- 默认 hop_limit=8；转发仅减 hop_limit，不改签名体。预设 NodeID→下一跳控制路由不依赖 DATA Label。

Payload 按 v0.2 迁移后的唯一定义编码，每条末尾均有 `ExtensionsLen:u16` 与有界TLV，无额外padding；固定数组无长度前缀。Candidate不超过16项、Hop不超过8个。三类ANNOUNCE仅接入Codec，不启用Gossip或服务授权。

| code | 字段（末尾统一追加扩展长度和TLV） |
|---|---|
|01 SIGNAL|handshake_id[16], step:u8, cookie[16], noise_len:u16, noise[noise_len]；step2/3 Cookie必须0|
|02 SESSION_READY|handshake_id[16], epoch[16], handshake_hash[32], data_version:u8, control_version:u8|
|03 CANDIDATE|batch:u64, count:u8, records[count]；每记录27B：id:u32,family:u8,transport:u8,kind:u8,priority:u16,port:u16,ip[16]|
|04 PROBE|probe_id[16], path[16], challenge[16], candidate:u32|
|05 PROBE_ACK|probe_id[16], path[16], response[16], candidate:u32, observed_family:u8, observed_port:u16, observed_ip[16]|
|06 REQUEST|path[16], epoch[16], source[32], target[32], count:u8, hops[count][32], lease:u16, policy_hint:u16, generation:u32|
|07 OFFER|path[16], hop_index:u8, input_label:u16, downstream_node[32], downstream_label:u16, generation:u32, action:u8, granted_lease:u16|
|08 COMMIT|path[16], generation:u32|
|09 READY|path[16], generation:u32, granted_lease:u16；必需关键TLV0x8001携带请求ID|
|0A ABORT|path[16], generation:u32, reason:u16（1..5）|
|0B RELEASE|path[16], generation:u32|
|0C REFRESH|path[16], generation:u32, requested_lease:u16|
|0D NODE_ANNOUNCE|noise_static[32], features:u64, relay:u8, ttl:u32|
|0E LINK_ANNOUNCE|neighbor[32], link[16], status:u8, transport:u8, rtt:u32, loss:u32, cost:u32, ttl:u16|
|0F ACK|message_id[16], stage:u8（Received=0,Accepted=1,AlreadyProcessed=2）|
|10 SERVICE_ANNOUNCE|service[16], instance[16], protocol:u8, port:u16, flags:u16, ttl:u32|
|11 ERROR|message_id[16], path[16], reason:u16（1..10）|

上述表格记录 E4 原始迁移范围。当前新增的 CONTROL 类型见[协议索引](protocol.md#3-control-与版本扩展)；`0x15` 的字段、阶段和准入约束见[成员 UDP 打洞](member-connectivity.md#成员间-udp-打洞协调)。

REQUEST的generation在固定字段末尾；generation非0，PathID非0且每次重建随机新值。同PathID内容和generation不可变，旧世代不得替换已有事务。READY请求关联不再作为私有固定字段，见下方关键扩展注册。v0.1实验Payload不再接受，不尝试双格式解析。

## 路径事务

- hops 含源、目标，2..8，无重复；lease 5..600秒，不协商，READY 必须回显请求值。全链成员/Relay ACL 检查；每节点验证相邻链段，端点验证对应 Session/Epoch。
- REQUEST/COMMIT/REFRESH/RELEASE 为 source 端到端签名，recipient=target；中间跳按有序 hops 处理并转发原信封。RELEASE 仅 source 有权发起。
- OFFER 每个接收方签署自己的标签决定，recipient=上一个hop。只接受来自下一个hop且 hop_index 正确的 OFFER；终点 OFFER 下游 NodeID/label 均为0，其他 OFFER 下游必须是 hops 中紧接的节点且 label 非0。不要求 source 验证完整 OFFER 签名链，终点签署 READY。恶意中继仍可拒绝服务，此设计不承诺可信转发。
- 每跳本地 ACTIVE 后才向下游转发 COMMIT；终点本地 ACTIVE 后返回自己的 READY，recipient=source。READY 回程逐跳验证同一 PathID/generation，不得伪造为中继的 READY。source 必须匹配等待中的 COMMIT/REFRESH message_id 后才启用/续租出站 Path。
- 所有租约/安装超时使用本地单调秒。源端 deadline=发出 COMMIT/REFRESH 的单调时刻+lease，不以收到 READY 的时刻延后，确保不会晚于下游授权期限。
- 安装/等待 READY 超时10秒则 ABORT；source 每20秒刷新（短租约用 lease/3，至少1秒）。任一 ACL/邻接/租约失效立即停止使用；不得靠重复包重新激活已释放事务。
- Draining 可转发/接收在途旧包，但仍受原租约约束；120秒后 Quarantine，再120秒后 Free。过期/撤权调用 revoke，立即停止 DATA，仍保留隔离槽位。Pending 不接收 DATA。
- 允许路径上的任意节点报告 ABORT，仅沿该路径传播；只清理该 Path，不删除共享 Session。缺邻接/无标签/状态错误均可失败；不能先 ACK 就声称业务成功。

## 受控 UDP 与证据范围

预设对等 socket，只有验证签名的直接 PROBE/ACK 挑战完成后标记邻接可用。当前运行时仅支持NilPath/未编号候选0的预设端点探测；ACK的observed地址从实际收到的源tuple生成，不直接当作对端候选激活。DATA remote socket→NodeID 只用于受控实验的 ingress 约束，**不提供逐包抗伪造证明**。输入/输出令牌桶、签名验证频率、握手/路径/重传/诊断队列设硬上限；不开放公网 Relay。候选不因控制面签名自动变为已验证邻接，探测仅允许本地配置的目标地址，避免签名反射。

loopback 测试可证明编解码、XX 信令转发、逐跳安装/改标签、双向 AEAD、重传和故障状态；不能证明 R 无公网入口的 NAT 拓扑、运营商打洞成功率或公网安全。

## v0.2 迁移：分流边界

`MCK1` 具有独立分类，但分类不代表合法 Cookie。STUN Binding Request/Indication 经过完整标准头和长度检查后可识别；响应必须匹配调用方未完成事务，且调用方另验实际服务器地址。无事务时 `0x11` 仍按 DATA 处理，不能让伪造 STUN 魔数抢占数据流。此阶段运行时尚无 STUN 客户端。

## v0.2 迁移：HopAuth 密码学原语

`mesh_core::hop` 按补充规范实现 HKDF-SHA256 方向密钥、HopKeyEpochID 和覆盖完整 DATA 的 16B HMAC-SHA256 HopTag，匹配 §9.3/§10.3 固定向量。验证使用库提供的恒定时间截断比较；密钥和派生临时输入使用清零容器，HMAC/SHA256 开启 zeroize。

单独调用这些原语不代表Neighbor已认证。UDP运行时在验证Noise身份/贡献和双方READY后发布key，再在Label/Path绑定固定Epoch；受控实验通过不等于公网Relay安全认证。

## v0.2 迁移：无状态 Cookie 原语

`mesh_wire::cookie::Retry` 精确编码42B MCK1，拒绝尾随/截断/错误版本；`mesh_core::cookie::CookieKeys` 将 Cookie 绑定 NetworkID、真实源地址/端口、HandshakeID 与10秒时间片，接受当前/上一时间片及当前/上一代key，并提供显式轮换。完整 Cookie/MCK1 与 §7.3 向量一致。

Cookie 仅证明该来源曾可收到挑战，不证明成员身份。原语现由下方G-S0监听器接入；逐包响应上界取代地址字节账本，验收证据单独归档。Cookie仍不授予成员资格。


## v0.2 迁移：Neighbor Noise 与 E2E 分离

`Handshake::new` 建立 EndToEnd，`new_neighbor` 建立 NeighborAuth；二者使用不同的认证 prologue。Neighbor msg2/msg3 的32B随机贡献只存在于Noise加密Payload，握手成功且身份绑定验证后才派生Hop keys。`finish`和`finish_neighbor`拒绝互换模式，Neighbor不生成可用于AB业务DATA的Session。成员身份认证与业务DATA权限分开检查；不因建立邻接便授予业务/Relay权限。

UDP节点通过SIGNAL关键TLV选择Neighbor模式，路径标签通过OFFER绑定Hop keys；仍需公网准入/预算/自动重绑定与外部审查后才能关闭完整G-S1。固定Noise回归向量对应当前证书域、prologue和Payload，是本实现回归证据，不是独立互操作验证。

## v0.2 迁移：借用式 Envelope 边界

`mesh_wire::envelope` 先检查25B头、两层长度、总帧上限、已注册类型、HopLimit 1..8及广播/定向Recipient规则，再提供借用式签名字节视图；未知类型或格式不会先触发验签。UDP上限1200，流承载上限65535。core对原始字节验签、核验成员和时间，再解析Payload；控制有效期接收上限300秒，当前发送默认仍60秒。

补充规范230B ACK向量已独立验证完整签名输入/签名和只减HopLimit不改签名的性质。Payload全量迁移尚在进行，不能把Envelope向量通过等同G-C0通过。

## v0.2 迁移：完整 Payload Codec 与关键扩展

`mesh_wire::control` 定义所有 `0x01..0x11` 消息，纯字节 Codec 不依赖密钥、socket 或状态机。每条消息都包含末尾 `ExtensionsLen:u16`，空扩展也写0。Candidate固定27B、最多16项、ID严格递增；Path最多8节点；未知enum、非法地址、lease不在5..600、截断、尾随均拒绝。TLV最多32项/1024B，完整Type严格升序；未知非关键项可忽略，未知关键项拒绝。忽略不是重编码转发许可，中继必须转发原始签名字节。

### 实现扩展注册：0x8001 READY 请求关联

补充规范v0.2的READY固定字段缺少对COMMIT/REFRESH的关联，直接照删原有request_id会让迟到READY错误延长新租约。本实现保留固定字段 `path[16], generation:u32, lease:u16`，将关联ID注册为关键TLV：

```text
Type=0x8001, Length=16, Value=原COMMIT/REFRESH的MessageID
```

该项仅可出现在PATH_READY，必须存在且非零。它是对原v0.2草案的**明确实现补充**，尚未实现此扩展的对端必须拒绝，不宣称与裸草案自动互通。拒绝把字段继续藏在固定部分，也不接受仅按PathID匹配READY。所有后续路径事务测试都必须保留旧READY不能续租的保护。

Codec、core签名入口、PathInstaller和受控UDP调用方已迁移为同一Payload类型；当前不冻结整套control-wire，也不宣称G-C0已通过。


## v0.2 迁移：运行时安全语义

- core重导出wire的Payload/Request，不维护第二份字节Codec。OFFER额外验证action和granted lease与原请求匹配，之后才分配/更新标签。超时/租约过期ABORT统一使用注册的Expired=4；撤权为ACLDenied=3。
- 双方SESSION_READY核对完整握手hash、epoch和版本；发起方收到对端READY后确认一次，响应方收到确认后才公开preferred Session。不把控制ACK当作会话或路径成功。
- Candidate按Origin+CandidateID作用域保存，先校验整批地址和容量再写入；只允许本地配置的UDP目标，通告不会自动授予邻接可达性。有效期受签名Envelope约束。
- 中继转发包含未知非关键TLV的原始SignedBody与Signature，不能通过decode/encode丢弃扩展。
- Neighbor认证已接SIGNAL模式选择、Label固定HopKeyEpoch及受控UDP转发；公开Cookie门禁、完整预算和自动重绑定尚缺，G-S0/G-S1完整公网验收仍未通过。


## Codec 复审处置

只读复审无阻塞发现。主模型进一步修正了policy_hint：按草案保留完整u16，编码/解码和转发不再强制0。Hint仅作不透明建议，不能授权中继、改变ACL或跳过邻接；同PathID的hint也不可变。普通安装默认发0。

needs_ack只说明需要投递跟踪，不能据此回应未经验证来源；当前运行时先检查预设源、限速、签名，再按消息响应，PATH_PROBE仅回PROBE_ACK。UDP Payload 989B由签名Envelope组装方在写长度前检查，纯Payload Codec支持stream 65324B；增加947/948B噪声（含新模式TLV）对应1200/1201B整帧的边界测试。额外测试覆盖READY混合可选/关键TLV和恰好1024B扩展。

## HopAuth 接入准备：共享防重放位图

端点4096-bit窗口和后续Hop入口共用内部有界位图实现，窗口可由本地配置选择64的倍数，范围64..65536 bit；端点仍固定默认4096，Hop初始使用2048。任意大Counter跳号不导致按跳号距离分配/循环；超过窗口宽度的跳变直接清位图。窗口检查/认证/提交必须在同一可变借用或锁内完成，认证失败不得commit。提取共享实现不改变端点nonce/AEAD/Counter约定。

## HopAuth 纯内存入口事务

`mesh_core::hop::IngressAuth` 固定绑定输入Label、PathID、Generation及一个不可变方向HopKey。仅处理已被上层选为HOP_AUTH的完整帧：先检查44..65535B、版本/TTL/Label，再校验覆盖整帧的HopTag，成功后才提交本Label的Replay窗口；失败不改窗口或输入。返回不含HopTag的DataFrame长度，端点应只将该前缀交给E2E AEAD。

每个已安装Label只允许注册一个认证实例，禁止为每个Worker各建独立窗口。实例无Clone；多个Worker共享时须用同一把锁覆盖整个verify。32线程同包的Hop入口和终点Session测试分别最多接受一次；不能把独立实例的各自互斥当作节点级原子性。

纯内存 A→R→B 测试统一Network/Path/Generation，R验证入口、100→42/TTL8→7后换方向key重算HopTag，Counter/Ciphertext/E2E Tag逐字节不变，B可解密。此接口不验证ACL、lease、socket模式或真实source tuple，不创建邻接、不处理NAT重绑定、不发送回应；这些门禁仍必须由Label表和运行时在启用公网前接入。

## 已确认的邻接/标签关键扩展（2026-10-20）

用户确认以下两项必需控制扩展；沿用原Envelope签名范围及TLV排序，不改任何固定字段或12B DATA头。缺失、未知值、长度错误、重复或错误消息类型携带均拒绝，不接受旧格式猜测兼容。

| Type | 消息 | Value |
|---|---|---|
| `0x8002` | SIGNAL，所有Noise步骤 | `SessionMode:u8`，1=EndToEnd、2=NeighborAuth，与Noise prologue及已保存HandshakeID模式一致 |
| `0x8003` | PATH_OFFER | `IngressMode:u8 || HopKeyEpochID[16]`，1=TrustedLab且epoch全0；2=HopAuth且epoch必须匹配已认证邻接 |

SESSION_READY通过已保存HandshakeID上下文确定模式，不猜测或试用其他模式。SIGNAL增加5B TLV后，UDP最大Noise为947B（Payload989B），stream最大Noise为65282B（Payload65324B）。控制Encoder在写长度前继续执行整帧上限。

Codec和全部调用方使用同一契约；可信实验显式选择EndToEnd/TrustedLab，Hop实验通过认证Neighbor和OFFER绑定key。无法验证的模式/epoch直接拒绝，不回退。

### Neighbor SIGNAL 运行时接线

受控UDP节点支持独立的 `begin_neighbor`，仅对预设且已验证的直接端点启动，不经过Relay。SIGNAL的签名模式决定唯一Noise构造器，并在后续每步匹配HalfOpen模式；SESSION_READY从HandshakeID恢复模式，校验对应E2E Epoch或HopKeyEpoch及完整hash。Neighbor临时key只存在HalfOpen，双方READY确认后才发布到独立Hop registry；不计入业务Session、不授予DATA/Relay权限。

同Peer只允许一个进行中的Neighbor握手；并发碰撞明确返回BUSY并按超时收敛，不允许晚到READY悄悄替换另一握手模式。旧Hop epoch在有界registry中按Label/源路径引用生命周期回收，未绑定认证器的Label不能ACTIVE或收发Hop数据。未知UDP来源现按下方G-S0 Cookie门禁处理；未完成Noise/READY不发布动态路由或Hop keys。

### Label / UDP HopAuth 接线

- Access邻接视图同时携带已确认的输入模式/epoch。OFFER必须匹配当前已认证邻接，重复OFFER不得改变已存模式；PENDING路径在COMMIT/READY前再次检查模式，换代期间不一致直接拒绝。ACTIVE旧路径保留原epoch，不原地替换key；退休epoch不能通过REFRESH延长旧标签租约，未迁移路径通过原租约/刷新超时收敛，防止旧key无限保留。
- Label槽位独占不可克隆的IngressAuth。Hop标签PENDING时绑定方向key，未安装认证器不能ACTIVE；重复绑定不重置窗口，不允许改变Network/epoch。Draining/Quarantine保留旧上下文，释放slot才释放最后的入站key引用。
- 默认 `Node::bind` 要求HOP_AUTH；旧可信实验必须显式 `bind_trusted_lab`，且监听和目标地址都仅允许loopback，禁止用wildcard/公网/私网地址绕过默认安全策略。收包按实际socket策略拒绝TrustedLab标签，先核对已验证source tuple，再查Label/ACL/租约、验MAC及replay，最后改TTL/Label并重算出口HopTag。不会从短帧猜另一模式，也不会因MAC有效自动接纳新端口。
- 源端按出站绑定追加16B HopTag；中继通常直接覆盖原缓冲区末尾Tag；跨显式承载模式需要增长时才分配。B剥离HopTag后使用原AB Session验证业务AEAD。Hop模式UDP额外开销44B，当前小包上限1200B，不冒充IPv6最小MTU方案。
- Hop registry按当前邻接、PENDING/ACTIVE源路径及包括Draining/Quarantine在内的Label引用回收；旧epoch引用清空后key的最后Arc释放并清零。容量仍有硬上限。
- 成员撤销/邻接失效事件即时撤销所有包含该节点的本地Path，再处理下一批已排队DATA；不等定时tick才停转发。ABORT发送失败会计数，其他可达方向仍尝试通知，远端失败最终靠租约收敛。

新增真实loopback场景 `hopauth` / `hop_rekey`：双向带HopTag中继、伪造/重放入口不转发、TTL、同AB Counter空间、Neighbor换代新Label并存和隔离后旧key引用释放。仍未完成公网Cookie准入/每IP前缀与每Label预算、自动NAT候选重绑定或外部审计，不标记公网G-S0/G-S1全部通过。


## G-S0：公网 UDP 准入（最新）

[完整实施报告](gs0-implementation.md)与[机器证据](evidence/v02-gs0.json)绑定行为提交`c99f397`。154项测试及九CLI场景通过；这是规范定义的初步抗放大/资源Gate，不是公网部署许可。

- 默认监听器先限长度/字节率/全局、IP和前缀包率。未验证来源仅允许直接SIGNAL1：零Cookie单包回复42B MCK1，之前不验签、不创建Noise、Neighbor、Session、路由或Label；非零Cookie先验证再成员验签/Noise。仅限速桶可有界保存。
- 每请求最多同步一个Retry，强制response<=3*request且不缓存/重传，逐包相加证明每源累计上界。错误Network/非法DATA/未知Label无逐包回应；资源满DROP，绝不切TrustedLab。
- key独立CSPRNG、单调60秒轮换；漏两个周期则重建，只接受当前/上一10秒桶。客户端保持Noise1/HID重签，匹配目的tuple/未完成事务且最多两次；MCK1不恢复旧链路，后续签名/Noise/双方READY不可省。
- 动态Neighbor只作有界临时预留，10秒未完成回收；双方READY后才发布动态控制路由与Hop keys。不覆盖预设路由，不因一个transport到期重置E2E Counter；新tuple仍须后续重绑定协议。
- Limits本地配置Neighbor/握手及每Peer并发/Session/Path/Label/队列/缓存/IP前缀/内存。默认IP1024、前缀256，前缀IPv4 /24和IPv6 /64；IPv4-mapped IPv6合并速率键。只在空闲且能够补满信用后GC，不驱逐live状态重置突发。内存为保守协议预留，不是进程/内核RSS配额。
- 公网启动使用begin_neighbor，probe_all不对未经证明的tuple先验签。IPv4/IPv6各需证明；Node可变paths入口收窄为内部字段，避免绕过预算。12B DATA、Cookie字节、Hop KDF/Tag及PATH迁移保持不变。

前述“未接公网Cookie/预算”的段落描述较早迁移阶段；最新事实以本节为准。仍无真实公网/raw-IP压力或独立审查，完整G-S1/自动重绑定未验收，**禁止部署公网Relay**。
