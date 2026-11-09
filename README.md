# Bee Mesh — 受控 E4 协议实验

> **当前状态入口：** [正式文档索引](docs/README.md)、[当前协议](docs/protocol.md)、[中期审计](docs/audit/MIDTERM-AUDIT.md)、[审计后跟进](docs/audit/FOLLOWUP.md)、[功能与证据矩阵](docs/audit/FEATURE-MATRIX.md)。本页保留各阶段说明；其中“本轮”、测试数量与 PASS 均有各自历史源码范围，不代表最新 HEAD 已完整通过。M6 未完成、M7 原生聚合收益失败、Connectivity 整体 PARTIAL 的原结论保留。

Rust 自研 Mesh 数据面与控制面，依据 [`mesh_protocol_design_v0.1.md`](mesh_protocol_design_v0.1.md)。**这是实验实现，不是可上线的 VPN 或公网 Relay。** 没有复制候选组网客户端的代码；密码学使用现有库。

## 本轮范围

- 固定 12B DATA header；TRUSTED_LAB 为28B、HOP_AUTH 为44B总开销；接收方本地 Label、逐跳改 Label/TTL，Relay 不持有端到端密钥。
- Ed25519 allowlist + 签名 X25519 绑定证书、Noise XX；共享 Counter、4096 replay window、独立方向密钥、新握手/新标签的 Epoch 更替。
- v0.2确定性签名控制编码、严格TLV、有限重传和MessageID去重；REQUEST/OFFER/COMMIT/READY、刷新/释放/失败清理、租约与标签隔离。
- UDP邻接默认Cookie先于签名/Noise，双方READY后发布Hop keys；显式loopback可信实验保留签名挑战；同时绑定 IPv4/IPv6、复用同一 Session；控制消息可先于 DATA Label 经预设路由投递。
- 运行时限制输入/输出字节率、签名验证率、握手、路径、Session、重传、响应缓存及应用接收队列。

本轮安全与 ABI 的导航入口是 [`docs/protocol.md`](docs/protocol.md)；具体字节补充规则见 [`docs/e4-abi.md`](docs/e4-abi.md)，包含草案尚未明确的字节布局、generation 与 READY 关联规则。已运行的历史测试、实验原始输出和未覆盖场景见 [`docs/e4-results.md`](docs/e4-results.md)。

## M8 管理平面

M8 的历史 Gate 绑定源码 `8fda4bcfda1c8b190d1c84dd3b19c88bd88ef521`，已完成其开发与本地验收范围：独立管理员/能力、签名配置日志、持久反熵、普通/Guest per-cap 双栈IPAM、内建统计及可选OTel。见[交付结论与限制](docs/m8-closeout.md)和[最终Gate](docs/evidence/m8-final/gate.json)；当前 HEAD 的重新验证另见[中期审计](docs/audit/MIDTERM-AUDIT.md)。这不改变项目的实验定位或 `public_deployment_allowed=false`；历史M6缺口、M7原生聚合收益失败仍保留，不宣称物理全网/生产部署通过。

## 构建与运行

使用当前 Rust stable（本机验证 Rust 1.99.1），提交的 `Cargo.lock` 固定已验证依赖：

```bash
rustup component add rustfmt clippy
bash scripts/check.sh
cargo run -p mesh-lab -- --help
cargo run -p mesh-lab -- all
# 单个场景：direct relay multihop dualstack rekey failover faults hopauth hop_rekey
cargo run -p mesh-lab -- relay
```

`--help` 列出已有成员、访客、身份重新入网与实验入口。成员运行使用
`mesh-lab member CONFIG`；已有 Native 许可时使用 `mesh-lab member-native CONFIG PERMIT`。
常驻运行使用 `mesh-lab member-daemon CONFIG`，通过本地 socket 查询和停止，见[常驻成员](docs/member-daemon.md)。
配置、状态文件和退出方式见[运维说明](docs/operations.md)。`fixture` 用于生成一次性测试身份，
不是日常创网或设备邀请命令；当前成员入口仍要求协调器准备业务 namespace。
设备自行生成身份、管理员按公钥签发票据的操作见[身份与成员票据](docs/node-provisioning.md)，
对应 `identity-create`、`identity-show`、`ticket-issue`，不需要传送设备私钥。

构建沿用本机 `~/.cargo/config.toml` 的 linker 配置，不要求 GCC/bfd，也不覆盖你选择的 mold。实验 CLI 使用 `mimalloc 0.1.52` 作为全局分配器；协议库不强制替宿主选择 allocator。

CLI 默认运行全部场景。每个场景生成新的临时 Ed25519/X25519 身份和本地 allowlist，在真实 loopback UDP sockets 上交互；退出即失效，不持久化密钥、序号或标签。实验传入固定 wall clock 和可推进的模拟 monotonic clock，以无 sleep 地验证超时；这不是实时故障耗时测量。`dualstack` 需要本机启用 IPv6 loopback。诊断输出区分HOP_AUTH与显式TRUSTED_LAB，报告实际 `per_packet_ingress_auth` 状态。

| 场景 | 检查 |
|---|---|
| direct | Noise XX + 安装双向独立路径 + IPv4/IPv6 内层包 AEAD 往返 |
| relay | A→R→B 控制信令与 DATA；R 的端点 Session 数为0 |
| multihop | A→R1→R2→B，逐跳标签与 TTL 最小预算 |
| dualstack | 同一 Session 的 IPv4/IPv6 UDP 路径同时可用、Label 不同、Counter 共享 |
| rekey | 重握手新 Epoch/新标签，旧路径排空，不原地替换密钥 |
| failover | 显式注入邻接失效事件后切到预装 ACTIVE 后备路径 |
| faults | 重放/伪造 Counter 拒绝、实际丢掉一个 UDP REQUEST 后重传恢复、成员撤销 |
| hopauth | 认证邻接+逐跳HopTag，入口伪造/重放不转发，AB密文不解密 |
| hop_rekey | Neighbor换代新Epoch/Label，AB Counter不重置，旧key隔离后释放 |

**这些CLI场景是 loopback 协议集成证据，不替代真实NAT实验。** 上表`failover`仍为显式事件注入，不能解释为真实故障检测速度。独立owned namespace实验现已完成三NAT隐藏R、十八格直连/中继、跨进程IPv4/IPv6双活与固定10次双Relay真实故障切换，详见[M3实施记录](docs/m3-implementation.md)及[源码绑定汇总](docs/evidence/m3-completion-progress.json)。十次是用户批准的功能验收，不声称百次或长期稳定性。

真实十轮入口是`mesh-lab/harness/mesh-failover-fixture.py --smoke`，由隔离父控制器启动四个`nat_failover`角色；它不包含在`--json all`里，也不能在普通宿主直接启动。构建、能力要求、一次性有界运行和回收验证见[M3复跑说明](docs/m3-implementation.md#复跑入口)。

## 工程边界

```text
crates/mesh-wire   DATA/CONTROL/TLV/Cookie编解码、严格分流
crates/mesh-core   身份、Noise/Session、标签转发、签名 CONTROL
crates/mesh-path   无 socket/密钥的路径事务与租约状态机
apps/mesh-lab     有界 UDP/TCP 运行时、Linux TUN与复现实验 CLI
fuzz/             独立的 cargo-fuzz targets 与 seeds
mesh-lab/         保留的 R1 研究实验工具与历史数据
```

不提前建九个空 crate；按真实依赖保留上述边界。可信实验Relay不解析Counter；HopAuth入口读取Counter用于逐Label防重放，两种模式都不做端到端解密、不接触AB业务明文。默认监听器拒绝TrustedLab，旧实验显式选择可信模式。密钥仅在端点，路由状态与密码状态解耦。

本轮 v0.2 的实现状态、ABI差异和可复查工件见 [迁移验证记录](docs/v02-progress.md)。

## 许可

除另有声明外，本项目自有代码采用 GPL-3.0-only。

`vendor/` 中的第三方代码及其余第三方组件保留各自原有的许可证、版权和通知；本项目不重新授权这些组件，也不改变其版权归属。

- [GPL 第 3 版许可全文](LICENSE)

## 安全限制与未实现项目

- **尚不能部署公网 Relay**：默认监听器已要求HopAuth，签名关键扩展绑定Noise模式及Label epoch，受控UDP验证逐包MAC和replay；初步Cookie准入与有界预算已通过[G-S0实现验收](docs/gs0-implementation.md)，隔离重绑定、完整[G-S1](docs/gs1-implementation.md)与独立增量技术复核已通过，但真实公网压力和正式外部安全审计仍未完成。不能把已认证邻接等同于无条件中继授权。
- 已启用的自治成员控制器会为目标 peer 检查 `needs_rekey` 并尝试新握手与路径更替；基础实验仍可显式驱动。新握手不保证在底层网络不可达时成功，达到时间/Counter 门限的旧 Session 拒绝继续加密，不能静默复用 nonce。
- 已有设备本地身份、离线 Ticket 签发、持久序号与授权 floor、M8 签名治理同步及新身份重新入网；普通主机 TUN 接入、自动设备邀请和独立外部安全审计仍未完成。静态成员撤销只影响本地视图，M8 撤权须被远端实际接收并持久化；离线节点不能立即获知。Cookie/Retry、HopAuth 的受控回归不代表公网安全结论。
- 已有同socket STUN、有限候选认证、重绑定与流粘滞PathManager的隔离实验；不宣称最优NAT打洞。已实现隔离TUN、Overlay分片与TCP流承载；当前按[纯TCP决策](docs/adr/m6-raw-tcp.md)复用既有Noise，TLS历史组件已删除。[旧源码的M4稳定化Gate曾通过](docs/m4-stabilization.md)，原停工与失败证据保留；已有有界自治拓扑/Gossip 与 M6 Service/Guest 原型；WSS、动态 PMTUD、DNS/联邦及完整三网络验收未完成，M7 原生单流聚合收益失败仍保留。
- 默认UDP预算仍1200B；隔离M4组件已验证1280B IPv6 inner在underlay1280下通过端到端分片传输，稳定化后的完整受控M4验收已通过，仍非公网许可。
- 默认M4路径表保留有界tombstone，满时明确失败而非静默重用；M5 opt-in已按ADR0010加入源配额、双钟/签名窗口/Label引用与replay floor门禁的退休策略，不能借此缩短Label隔离。
- 引入最新稳定密码库不代表完成安全审计；golden vectors 保证本实现格式回归，不替代独立互操作验证。

每次提交前执行 fmt、check、clippy 和相关测试；依赖大版本升级须重跑所有加密与 wire vectors。

## 结构化实验工件

```bash
cargo run -p mesh-lab -- --json all > results.jsonl 2> readable.log
```

每行是一个场景的独立 JSON，包含运行 ID、UTC Unix 时间、运行时工作树 commit/dirty 标志、构建编译器版本、内核、拓扑、模式、收发/转发及分类丢弃计数。即使场景失败也保留现场并继续其他场景，最终退出码非零。commit 是运行时检出的源码版本，不是二进制来源证明；归档前必须对当前提交重新构建。

这是工件采集起点，尚不是新 Gate 的完整验收：真实耗时、性能使用 `null`，逐Path记录包含实际标签、generation和端点Epoch，NAT 字段明确未测；模拟时钟不得解释为真实性能。`serde_json` 用于可靠编码，不手写字符串转义。

计数口径：`sent_packets` 仅统计本地产生并发出的业务DATA，`wire_sent_packets` 包含转发和测试注入，`injected_data_packets` 单列原始注入；`drop_reason_counts` 覆盖所有入站数据报。不得将不同口径的数值直接相减来宣称网络丢包率。

`bind_trusted_lab` 只允许loopback监听及目标，避免把可信模式误挂到公网或wildcard。跨主机实验使用默认HopAuth；未来若要放宽到等效认证承载，需单独定义并审查。

## 异步运行时与宿主接入

应用运行时只使用 Tokio，关闭默认 features，启用 `rt / net / time / sync / macros`；不启用 `full`、`io-util` 或 `rt-multi-thread`，不引入第二个运行时库。异步宿主复用当前 runtime；同步 CLI 按需使用一个共享的后台 current-thread runtime。协议核心仍同步、有界处理，不逐包创建 task。

- Member：`service::runtime::run_async` / `run_native_async`；Guest：`service::run_guest_async` / `run_native_guest_async`。原同步 `run` 入口用于 CLI 等同步调用方，在已有 async 上下文中应使用 async 入口。
- 自行驱动 Node：等待 `node.ready().await` 与维护 timer，再重新采样时钟、调用 `node.poll(wall, now)`；不能只等网络包而停止租约/重传维护。
- **服务发布 API 已改为 async**：`publish_policy`、`publish_service_definition`、`publish_service_instance`、`publish_guest_grant`、`publish_guest_revocation`、`publish_exposure_lease`、`withdraw_service_object` 必须 `.await`，成功仍表示已持久化，不是仅排进后台队列。
- M6 的 Store/序号 Journal 由容量 1 的存储 worker 处理。提交及待处理服务记录期间，授权明确返回 `M6_COMMIT_BUSY`；候选不能提前授权或泛洪。退出前 await `node.shutdown_service()`，确保文件锁释放后再重开。CLI 已完成这些接线。
- 本轮仍以 Linux 为执行目标；没有宣称 Windows/Android 适配、真实公网许可或吞吐收益。M5 水位、Guest 预算和部分 namespace 配置仍存在同步边界，不能把本轮称为全程序无阻塞。

设计取舍、队列/关闭边界及验证入口见 [Tokio 运行时 ADR](docs/adr/tokio-runtime.md)。

## 当前回退承载：纯 TCP + 既有 Noise

Mesh TCP承载不使用TLS/mTLS、证书或Rustls。TCP只提供有界帧传输，身份及业务机密性沿既有Authority/Noise、Counter/Replay、HopAuth和Path/Label；签名控制面和部分元数据仍可见，不声称整个TCP流被加密。详见[决策与验证](docs/adr/m6-raw-tcp.md)。应用自身的TLS/SSH仍是原始字节透传，Mesh不终止它们。

## M4 双栈 L3 隔离验收（历史）

以下TLS采样及测试证书描述属于旧受测源码，历史证据不改写。当前实现已删除Mesh TLS与专用证书；现行脚本对应纯TCP-only策略测试，旧TLS PASS不能冒充新TCP实测。

当时的实现包含：加密Payload内的Overlay分片/有界重组、1280 MTU Linux TUN，以及不绕过Cookie/Noise/ACL/HopAuth的有界TCP/TLS回退。设计与预算见 [ADR-0006](docs/adr/0006-overlay-fragmentation.md) 和 [ADR-0007](docs/adr/0007-tls-frame-fallback.md)；当前结论见 [M4 Stabilization](docs/m4-stabilization.md) 和 [PASS Gate JSON](docs/evidence/m4s-gate.json)；[初轮M4记录](docs/m4-implementation.md)保留历史FAIL。

真实应用fixture使用一个隔离进程中的三个独立Node对象（A→R→B、R无业务Session）和两个owned业务TUN namespace；这是等价受控拓扑，不是三台物理机或进程隔离证明。固定10轮，每轮双栈1280B ping、link断开/精确路由恢复、TUN/路由/owned进程回收；前5轮UDP，后5轮在Node禁用UDP后使用TLS；第0/9轮额外跑固定主机密钥校验的SSH和双族256KiB TCP文件SHA-256。

```bash
cargo build -p mesh-lab --locked
# 在仍可联网的普通环境预取测试依赖；运行期隔离namespace没有外部网络。
uv run --with asyncssh python -c 'import asyncssh'
python3 scripts/m4-l3.py --self-test
# 上限内退出，Ctrl+C/SIGTERM触发owned进程清理；不要在宿主配置任何TUN路由。
timeout --kill-after=5s 150s unshare --user --map-root-user --mount --net \
  uv run --offline --with asyncssh python scripts/m4-l3.py
```

只配置owned namespace中的精确/32和/128路由，不修改宿主或默认路由。业务TUN的MTU固定1280；经验证的underlay1500全链预算1452时，1280B inner可不分片；underlay1280保守预算1200时分成1200B/192B两帧。动态PMTUD、产品级证书/持久身份、WSS、自动RouteGraph与公网部署均不在该MVP内；当时的TLS DER私钥仅为公开测试fixture，当前已删除，绝不能部署。

稳定化修复保留了已有数据链路：实际出口MTU绑定socket/remote，缺邻接仍NO_NEIGHBOR，TLS替换显式区分wall/monotonic；新源码G-S1、376普通测试、全部6个ignored、4×20k ASan/fuzz、真实十轮与独立静态复核均通过。复跑完整门禁和限制见[M4稳定化说明](docs/m4-stabilization.md)。该次M4稳定化不包含M5，两个公网许可仍false。后续M5已进入组件阶段，见下节。


## M5 自治组网：历史本地验证与物理验收阻塞记录

下文保留该阶段的测试数量、PASS与“未进入M6”等当时表述；当前审计后进展见[跟进记录](docs/audit/FOLLOWUP.md)和[功能矩阵](docs/audit/FEATURE-MATRIX.md)，不据此判断最新HEAD的阶段状态。

[阶段记录](docs/m5-implementation.md)与[结构化状态](docs/evidence/m5-progress.json)区分组件、本地安全Gate和物理验收。已实现Authority Ticket、可信Bootstrap、运行时Gossip/反熵、真实双向Link、自动双栈发现与认证、Planner→Noise→Installer/READY/PathManager自动主备、持久身份/接收授权floor和进程恢复，默认M4模式保留。

本地已实际执行发送进程崩溃十轮，以及四真实进程/四独立namespace/内核IPv4 NAT下Relay故障十轮；自动恢复不靠手工Overlay路由或Label，主备共用业务Epoch/Counter，Relay无业务Session。483普通测试、全部7个ignored、14安全场景及5×20k ASan fuzz通过；最后NAT/双栈热点及完整Gate/Actor代码补审已收口，P0/P1=0。本地功能/安全验收为PASS，见[验收汇总](docs/evidence/m5-local-gate/acceptance.json)，不等于完整物理Mesh或公网许可。

三物理机仍缺目标与授权，整体BLOCKED；[物理预检](docs/m5-physical.md)默认不连接机器，namespace不能替代物理机。IPv6 NAT及大图/长期性能也未由本地结果外推。公网两个许可仍false，未进入M6。
