# ADR-0006：M4 双栈包长、加密分片与有界重组

状态：接受，M4-00 接口冻结；实现和集成 Gate 单独验收。日期：2026-10-21。

## 问题与实际来源

基线 `75549bd` 的 `mesh_wire::envelope::UDP_MAX=1200` 是受控 UDP 应用策略，不是系统或 IPv6 的 MTU。`Node::send_ip` 对 HopAuth 减去 DATA 12B、AEAD 16B、HopTag 16B，得 inner=1156B；TrustedLab 是1172B。外层 UDP/IP 未包含在1200中。Underlay IPv6 MTU1280的基础UDP预算1232B，1200留32B余量；IPv4对应1252B。不降低业务 TUN 的1280最低MTU。

历史决定审计：ADR-0001 的唯一 Session/Counter 所有权、ADR-0004 的只读路径视图、ADR-0005 的十轮隔离验收继续有效。本决定只扩展数据类型、签名控制扩展和显式承载预算，不取代它们。现有 `.agents/notes` 的 E4、frame-demux、十轮验收与本题部分重叠，不删除或改写历史决定。

## 决定与不变量

固定 DATA Header 仍为12B；Label/TTL仍是唯一逐跳可变字段。Type=1 (`0x11`) 完整 IP 的字节、旧 AAD 和测试向量不变。注册 Version=1 Type=2 (`0x12`) 为端到端加密分片。未知 Type 仍拒绝。

Type=2 使用同一 Session/Epoch 的方向密钥、同一个 AtomicU64 Counter 空间和同一4096位接收重放窗口。每片独立分配 Counter 和16B AEAD Tag。nonce仍是 `00000000 || Counter:u64_le`；AAD仅将既有固定 `0x11` 类型字节换成实际 `0x12`，其余网络、两端身份、方向和Epoch绑定不变，禁止类型混淆或另建分片密钥/Counter。分片发送必须先原子预留整组连续 Counter，不能因并发或重试重用；失败可烧号不可回滚。

中继识别两种 DATA Type，继续执行原 Label/ACL/租约、HopAuth 与重放校验，减 TTL、换 Label 和重算 HopTag；永不解密或分配重组状态。完整 Counter/Ciphertext/E2E Tag不变。

## 加密 Payload ABI（所有整数大端）

```text
FragmentID:u64 || TotalLen:u16 || Offset:u16 || Chunk[1..]
```

固定分片头12B，全部在 AEAD 密文内。FragmentID取本组原子预留的首个 Counter，可为0；其他片 Counter 各不相同。重组键 `(authenticated source NodeID, E2E Epoch, FragmentID)`，不包含 Path/Label/underlay，支持跨路径与重绑定。TotalLen为完整 IP 字节数，40..65535（IPv4可20..65535）；编码器拒绝空包/空片、offset+chunk越界，最多64片，拒绝超过65535的IP包和jumbogram。每片最大明文 `frame_budget-44`，Chunk最大 `frame_budget-56`（HopAuth）；不引入尾部填充、last标志或内层IP分片。

字节向量：ID=`0102030405060708`、total=1280、offset=1144、chunk=`aabb`，明文为 `010203040506070805000478aabb`。ID=0、total=1280、offset=0、chunk=1144字节的第一片头为 `000000000000000005000000`；在1200B预算下整帧恰1200B（12+12+1144+16+16），第二片chunk136B、整帧192B。Type2固定头 TTL8/Label100/Counter1为 `120800640000000000000001`。这些向量由codec与Session测试逐字验证，不将明文示例误称为完整密码向量。

## 路径预算与多跳

CONTROL 的1200B限制保持不变。DATA 本地绝对上限1472B（IPv4 MTU1500的基础UDP载荷）；IPv6 MTU1500预算1452B。未显式证明的link和path统一1200B。预算包含HopTag、不含外层UDP/IP；IPv4 subtract28、IPv6 subtract48，承载存在IP options/extension/额外隧道时配置的有效MTU必须先扣除其开销。不凭内层地址族推断underlay族。

本MVP使用可信隔离拓扑提供的静态有效 link MTU，不宣称动态PMTUD已实现。每条Path的签名REQUEST携带源提出的固定预算，路径上各节点在分配/激活前对本地相关link逐一检查；任一不满足即拒绝，不在中继拆片、降预算或转发超长包。源端应以全链最小值提案；信息不足使用1200。切换新Path重新验证预算；切换到较小预算时重新packetize新发送IP，不重用旧密文Counter。Underlay预算突然下降且无新Path时安全丢弃/失败，不能自动涨MTU或靠外层IP分片过关。

IPv6 underlay1280、预算1200：inner1280必须2片；underlay1500的全链预算1452（双族保守值），inner1280整包为1324B，无需分片。mixed1500/1280全链最多1200B。

## 控制面能力协商

复用现有有界、有序、签名TLV，不增固定字段。注册：

- `0x8004`：仅 E2E SESSION_READY，可选但发送Type2前双方必须支持；Value=`version:u8=1 || max_inner:u16=65535 || max_frame:u16=1472`（5B）。缺失表示只支持Type1。运行时必须在现有双方READY/hash/Epoch验证后才发布能力；Neighbor模式不得授予业务能力。未知/畸形关键项直接拒绝，不猜旧格式。响应方声明本地能力，发起方基于本地支持与该声明求交集后重新构造自己的确认（禁止盲目回显对端能力），响应方检查确认是自己声明的子集；按E2E Epoch冻结交集，重传不得改值。它是同一经过Noise认证身份的签名READY协商，不改Noise Split或prologue。
- `0x8005`：仅 PATH_REQUEST，Value=`frame_budget:u16`（2B），范围1200..1472；缺失表示旧1200策略。请求原签名贯穿每跳，预算是同一Path/generation不可变的一部分。READY现有request_id关联对预算一起提供绑定，不另造ACK成功语义。

支持Type2的节点默认声明能力；旧节点遇到未知关键项失败关闭，不承诺与裸v0.2互通。旧Type1加密向量与旧无扩展Codec向量必须保持不变。

## 重组资源、安全与时序

只有完整 HopAuth、ACL、当前Label/租约与 E2E AEAD 成功、Replay提交后才可构造 `AuthenticatedFragment` 交给重组器。未认证明文不能调用重组入口。检查总长/范围/片数后再分配，禁止按攻击者offset或ID扩展数组。

单节点最多32个未完成组、256KiB预留payload；每源最多4组、64KiB；每组最多64片。声明总长计入预留而非仅计实收，固定数组/bitmap和元数据另有常数界。期限从第一片起固定5秒（单调毫秒），重复不得续命；tick/入站时GC。Session/Epoch失效和成员撤销时同步清理；全局配额独立于Session数量。完成、冲突、超时均释放预算。

乱序可接受；完全相同offset/长度/内容的认证重片幂等，不重复计费；任意不同内容、不同total或交叠范围销毁该组并报错。不完整组永不交付；完成后再次校验完整IPv4/IPv6长度。相同密文重放被原Replay挡住；使用新Counter重发同FragmentID的恶意已认证peer仍受配额、片数、期限和速率上限，不承诺抵抗授权peer自行重复发送一份完整IP（Type1同样允许）。缺片不由Overlay重传；TCP负责业务重传，ICMP丢包如实记录。

## 接口与所有权

本次为multi-seam工作：

| Lane | 独立worktree | 唯一写文件/契约 | 验收与交接 |
|---|---|---|---|
| A | `/tmp/bee-m4-packetizer` | wire/fragment.rs、core/packetizer.rs：常量、FragmentHeader、MTU预算和纯Packetizer | 字节向量、1280/1500/mixed、最大长度/片数；父注册模块/执行测试并提交 |
| B | `/tmp/bee-m4-reassembler` | core/fragment.rs：认证token、有界全局Reassembler | 乱序/重复/冲突/恶意/超时/配额/Epoch清理；父注册/测试并提交 |
| C | `/tmp/bee-m4-tun` | apps/mesh-lab/src/tun.rs：Linux非阻塞TUN句柄与IP校验 | 初始1280、IFF_TUN/NO_PI、畸形/超长无崩溃；父负责路由/真实应用集成 |
| D | `/tmp/bee-m4-review` | 只读ADR、组件与集成审查 | 具体漏洞/矩阵/内存分析，禁止修改源码 |
| Parent | 当前仓库 | Session/控制扩展/Path/Node注册与集成、harness、Gate/证据/提交 | 单一核心状态机写者，逐阶段PASS/FAIL，不开放公网 |

子代理只可读取明确文件；file-worker工具仅read/edit/write，file-reviewer仅read；不允许搜索、shell或嵌套代理。父仅在当前仓库与以上明确worktree搜索，代跑命令/提交，保留operator未跟踪文件。TCP/TLS待分片稳定另行独占文件分配。

## 备选与后果

- 全局提升 UDP_MAX 最简单且让1280小于1500，但无法通过underlay1280且破坏控制面安全断言，拒绝；只为DATA显式提高已验证Path预算。
- 把TUN MTU改1156无新协议，违反IPv6最低1280语义，拒绝。
- 整个IP先加密后切密文减少Tag开销，但中间片无法独立认证，资源攻击与丢包处理更复杂，拒绝。
- 在固定Header加FragmentID或分割Counter字段便于中继读，但破坏冻结ABI/nonce语义，拒绝。
- 动态PMTUD/ICMP PTB可处理未知链路变化，但超出本MVP的受控静态预算；不得将本阶段PASS标为动态PMTUD通过。TUN超过1280的报文由接口MTU和严格入口拒绝，不 silently truncate。

收益是完整双栈1280与端到端安全边界；代价是每片额外12B头/16B Tag和有界状态。性能/内存以实测或明确静态界报告，不能从M3小包推导。公网两个许可始终false，旧G-S1/M3安全回归失败立即停止推进；每阶段独立证据不等于完整M4通过。
