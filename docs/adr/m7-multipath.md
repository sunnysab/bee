# ADR M7：多路径调度、测量与受控 TCP 聚合边界

状态：M7-00 架构、指标与本地协议模型基线已验收；后续调度模式/双 ACTIVE 控制器/聚合实现仍待对应阶段验收。2026-10-27。

## 问题与现状

基线为 `2b029fd29d867eaced52754ae61b068054d55dc8`；[M6 最终限定验收](../evidence/m6-final/README.md)有效，较早文档中的 BLOCKED 保留为历史。

- `mesh_path::manager::Manager` 已有 READY 视图、流粘性、迟滞、冷却和撤销；本轮在原模块扩展，不另造平行 PathScheduler。现有 `select` 保留 failover 行为。
- `controller.rs` 当前对每个 Path 用 `path_transport(false).or_else(true)`，相同 hops 不再安装第二条 Path，且 RTT/Loss 写 0。因此“支持双栈”不等于自动建立、使用双 ACTIVE Path。
- `ReadyPath` 是本地 DTO，不是新的认证来源。所有发送仍须重验 Installer、Label/租期、成员/ACL、当前 Hop/Session epoch 与真实 socket/remote。
- Node 全局字节桶为 4 MiB burst/4 MiB/s；每 Peer 两族共享 1 MiB burst/1 MiB/s；默认 Label 额度为 1024 包 burst/1024 包/s。共享预算可能先于 Underlay 限制吞吐，不得据此宣称两条独立链路没有收益，也不得偷偷放宽生产/Native 授权额度。
- Session 使用共享原子 Counter，整包分片一次预留连续范围；加密或发送失败产生的 Counter 空洞是合法且不可复用的。接收共享 4096-bit Replay Window，`&mut` 串行执行验证与提交。高速快路径可使慢路径合法包落到窗口外。
- 重组按 `(peer, epoch, fragment_id)` 隔离；上限 32 组/256 KiB，全源各 4 组/64 KiB，5 s 超时。M7 不绕过这些边界。
- 原生成员循环固定 sleep(1 ms)，不是无 sleep 的紧密自旋，但空闲仍周期性唤醒、扫描。实际 CPU 成本必须测量，不能仅凭静态阅读称为 CPU 100%。
- 当前 `TransportKind` 为 Udp4/Udp6/Tcp4/Tcp6；TLS 承载已在 M6 删除。报告明确 TLS unavailable/历史，不重新引入 TLS。

## 决定

### 1. 认证 Path 与传输选择

为同一 Node 对、同一 E2E Session 保留按族区分的独立 **Installer PathID**，不是复合伪 ID；两次正常 `install` 各自产生随机 ID、控制事务、Label、generation 与 READY。Managed Path 记录 `family: Option<bool>`：历史 failover 为 None 并保留原选择，显式多路径模式为 Some(v4/v6)，READY 刷新与发送只重验指定族，不得拿另一族的可用性代替。`release`/`invalidate` 仍以那个真实 PathID 精确退休，租期、HopAuth 标签和源路径索引不另造映射。

复用现有 Planner 和双族 NeighborAuth，不把地址 Hint/STUN 结果直接变成 ACTIVE。去重键在多路径模式中为 `(hops, family)`：仅对**完全相同 hops、不同族**开放第二条安装；对不同 hops 的方案继续保留原有“中间 relay 不相交”约束，不为制造独立性而全面放宽。两个族共用相同 Relay 时必须标注共享中继，不将其视为独立瓶颈。初期仍限制每 target 两条 Managed Path；flow_balance 为每个地址族保留一个槽位，不让早到的 IPv4 primary+standby 占满两个槽位后永久挤掉 IPv6。仅有一个可用族时可以暂用单路径；默认 failover 仍保留原有同族 direct/relay 主备。达到上限不再分配，不能借族扩容绕过 Installer/source/Label 配额。

调度仅消费调用方核验的 READY，选择结果只是提示。接口沿用 `Manager`/`ReadyPath`/`Selected`，通过显式本地模式增加 `failover`、`flow_balance`、实验性 `aggregate`。未配置时行为不变。现有 M4/M5/M6 调用无需默认为实验模式。Planner 不增加族参数：Controller 从现有 `PlannedRoute.first_transports` 与 first-hop 真实 READY tuple 生成可用族；`ReadyPath.kind`/`Selected.kind` 继续表达已验证传输，不额外增加重复 family 字段。Installer 以随机 PathID 为事务键，现有 `start` 允许相同 hops 的不同 ID 正常独立安装；仅 Controller 的去重需要调整。`Managed.family=None` 的历史 failover 仍允许同一真实 PathID 在重新核验后从 Udp4 迁往 Udp6，这与显式族固定的多路径实例不同。

- **failover**：保留现有优先级、RTT/Loss 成本、迟滞和冷却，不强制双路径发包。
- **flow_balance**：新流按有界路径权重分配，已存活流保持绑定，不因微小指标波动迁移；无效/过期/撤权立即退出。初期权重是本地显式容量比，归一化到 1..64，未知容量取 1；在可用路径的既有 flow 数除以权重最小者分配新流，用整数交叉相乘比较，平手按既有 priority、有效质量成本、真实 PathID 顺序确定性排序。只在新建/失效流时分配，不为每包重新均衡；权重更新不搬动活流。没有实测容量时报告 equal_weight，而不谎称自适应带宽估计。流表继续限制 1024；到期仅清理空闲流。
- **aggregate**：仅显式启用的受控 TCP 批量流。按字节容量、发送队列和预计到达时间选路，限制两路径在途偏斜；不是无条件逐包轮询。共享瓶颈下可以退回最快路径，但必须如实报告未取得聚合收益。先不承诺任意业务协议的有序交付。

局部发送队列满或本机限速与远端路径故障分别计数，不应仅因局部资源受限使全 Peer 或两族一起失效。当前具体缺口是 `send_mesh_active` 对任意 `send_packet` 错误都 `manager.invalidate`，而 `transmit_on` 把共享桶耗尽归为 `OUTPUT_RESOURCE_LIMITED`；本轮须测试该错误不会使两族依次退出 READY。先明确区分本机背压/限速、需要重建的密钥状态、失效传输和授权拒绝，不把所有 Err 都当远端故障。成员撤权、NativePermit 关闭等真正共享故障仍必须整体 fail-closed。真实发送 I/O 错误只撤掉选中 tuple 的验证与对应 TCP carrier；TCP poll 失败同样先撤单 tuple，仅当已无其它验证传输时才沿原 mark_down 退休整个 Peer。固定族 Path 失去该族 READY 后释放元数据位置，允许控制器复用既有 Planner 重建替代路径，不能用另一族冒充它仍可用。

错误分类契约：

| 错误 | 调度状态与处理 |
|---|---|
| `OUTPUT_RESOURCE_LIMITED` 或 I/O `WouldBlock`（包括 `STREAM_BACKPRESSURE`） | 完全不 invalidate/withdraw READY，仅记本机限速/背压，返回调用者；不暗中重发，TCP 业务自行重传/背压 |
| `MTU_TOO_SMALL`、`PATH_MTU_EXCEEDED`、坏业务包 | 保留可用路径，记录业务/预算错误并返回，不当作路径断连 |
| `REKEY_REQUIRED` | 标记 target 的 rekey_from，撤掉不能继续发送的旧会话路径，复用现有重建状态机 |
| 失效租期、`NO_VALIDATED_TRANSPORT`、`STALE_HOP_EPOCH`、真实断连 | 精确 invalidate 对应 Path/族，重新核验替代路径；不以单族故障调用全 Peer mark_down |
| ACL/成员撤权、NativePermit 关闭 | 沿原正式退休/清理流程 fail-closed，不能保留可发送的 READY 或回退 Lab |

同一包部分分片已经发出后失败也不隐式复制或回滚 Counter；上层看到错误，保留该事实与队列/丢弃计数。

READY 质量接口明确改为 `rtt_us: Option<u32>`、`loss_ppm: Option<u32>`，对应样本数/来源由路径指标快照记录，所有构造者/测试一并迁移；历史提供过样本的夹具显式 Some，产品未采样为 None。failover 对无 RTT 的路径使用保守 100 ms 本地估价（不是测量值），同等未知路径稳定按现有策略顺序选择；loss 未知不额外伪造 loss，报告必须为 null。flow_balance 的初始均分不依赖假 0 RTT。模式更改不得悄悄搬动已有流；Manager 仅无活流时允许切换，Node 入口还要求尚未注册 target，因此 member 的 path_mode 是启动配置，省略即 failover，显式 flow_balance 才启用。M7-01 拒绝 aggregate 配置，不暗开原型。

### 2. Counter、乱序与接收资源

DATA Header 继续 12 字节；Noise、Counter 预留和 nonce、HopAuth、Label 规则不变。同一个 Session 的所有发送继续共用唯一 Counter；失败不回滚、不重用。Counter 不是业务流序号，也不能依据 Counter 空洞推算网络丢包。

受控 TCP 原型优先保留完整加密内层 IP/TCP，利用既有 TCP sequence/SACK 与接收 TCP 栈处理业务顺序、丢包与重传。Mesh 不另造“不知道属于哪个 Flow”的全局 Counter 排序队列。Node inbox 保留 256 包上限，分片沿用全局 32 组/256 KiB、每源 4 组/64 KiB、5 s 超时；全局配额可被多个合法源消耗，是现有共享边界而非新发现的跨 peer 越权。TUN 使用非阻塞写，失败有计数，不新增无界重试队列。初期每 Node 仅一个显式 aggregate TCP Flow，实验 harness 对其业务接收 socket 请求 256 KiB `SO_RCVBUF` 并记录内核实际返回值（Linux 可能加倍），SACK/窗口与重传参数也随环境归档，不替未受控应用自动改配置。

缓存满时允许丢弃后由 TCP 重传，但丢弃/重传必须进入正确性与性能结果，不能宣称 Mesh 无损。TCP 栈重排不等于 Mesh 自有排序能力，证据必须说明这个范围。

E2E 的 4096-bit 共享 Replay 窗口与每 Label 的 2048-bit Hop 窗口先保持不变（`Labels::authenticate` 的实际参数为 2048，不是把两层都称为 4096）。实验须记录总 Session 包速率、路径时延差及超窗拒绝；约束覆盖全部 Flow 的 Session Counter 推进量，同时分别检查每 Label 的到达偏斜。受控原型在冻结的最坏包速率、突发帧数和延迟差下要求 `pps * delay_skew + burst_frames < window_bits`，这是实验适用条件而非未经确认的在线 ACK；条件无法证明时禁用该聚合组合或降回 failover，不声称任意路径都不会超窗。如无法在既有窗口内保持正确性/收益，该组合 Gate FAIL，不能分路径独立 E2E 重放窗口规避安全检查。

若实测表明必须新增 Flow 排序或 ACK 元数据，先另立协议 ADR：优先研究加密 Payload 内可协商扩展，绑定 Session/方向/Flow，校验长度、序号、重开与资源上限；未知/未协商扩展必须拒绝。不得未经决定增大固定 Header、复用保留位或用全局 Counter 代替 Flow 序号。本 ADR 不授权新增线上格式。

### 3. 指标与字节口径

每条 Path 需要独立、有限生命周期的指标：PathID/generation、peer/epoch、直连或 Relay、transport kind、local socket/remote、READY 到期、RTT 样本数/来源、Loss 样本数/定义、发送队列包/字节/峰值、尝试/成功/失败及实际完成 I/O 字节。路径数沿用现有 256 READY、1024 Installer/流状态预算；指标不能无限保留失效 Path。

区分：

1. 业务 payload、完整内层 IP、加密 DATA frame、Underlay UDP/TCP payload、链路抓包字节。
2. UDP `send_to` 完整成功才算实际发出；TCP enqueue、实际写入、对端实际读取分开，enqueue 不是已上线字节。
3. Relay 每跳单独计费，不能把多跳 frame 总数称为重复传输。
4. RTT 明确是本地 Instant 测得的应用回显、路径探测，还是 Underlay RTT；Loss 用明确发送集合与接收/确认集合计算，控制流丢弃和 Counter 空洞不能混入。
5. TCP/TLS 不混称；当前仅 TCP。CPU 用实际进程 CPU 时间差/墙钟，RSS 写明采样源；未测字段为 null，不写推算数。

### 3.1 本地指标接口与 TCP 写入归属

`Node::path_metrics()` 返回按真实 Installer PathID 的有界历史快照，包含 generation、四种传输各自计数、Relay 标记、真实发送队列和质量观测；记录数不超过 Installer Path 表。新增表、完整快照与 GC 引用集合的固定结构体及保守树开销计入 `Limits::validate`，与 Path GC 同步删除；Native operation 观察到 capability 关闭时，随既有正式退休流程清空。只读历史指标不作为 READY 或发送权限证明，不伪装成内存已被回收；关闭尚未被下一次操作消费时，快照与资源计数保持一致。历史 M4 的 tombstone 保留策略不因指标改变。

TCP 的 PathID 只作为本地发送队列项的可选元数据，不写入任何网络字节。普通控制帧/Guest 原有 enqueue 继续不带标签；Node DATA enqueue 带已验证的真实 PathID。Framed 在每次实际 `write` 返回时同步回调归属与字节数，包含 2 B 长度前缀；整帧完成另计数，partial write 不算完成。快照扫描实际未写完队列，分别返回该 Path 的帧数和剩余字节；无需第二份队列、无新增无界事件缓存。Guard/NativePermit 检查仍在每次 I/O 之前，错误后的实际已写字节也保留。

release 是原有优雅 Draining：之前已经排队的帧保留 FIFO，禁止再通过 `send_packet` 加入新帧；不能为了指标删除半写帧并损坏共享 TCP framing。**空闲超时不构成发送队列的绝对寿命上限**，入向活动或缓慢写进展可持续刷新连接活性。

因此 M7 在原 M5 GC 条件上追加显式本地 I/O 引用：`Installer::reap_retired(wall, now, retained_paths)` 跳过仍被 TCP 发送队列引用的 PathID，其它 Path 仍可按原门槛独立回收。Node 在 GC 前从真实队列收集有界引用，不靠额外 tombstone 表；指标与 Installer 元数据同时保留和删除，已有每 source/全局 Path 配额继续计入被保留项。队列排空或连接失败销毁后可正常回收。该条件只延后本地元数据回收，不修改 Label Draining/Quarantine、Counter、HopAuth 或控制重放水位规则。

必须保留 release-带队列-再 poll、单 Path 被保留而其它 Path 可 GC、引用移除后可回收，以及 partial write 后 write/flush/read 错误不会重复计数的回归。

接收计数表示通过现有 Label/Hop 校验的 DATA 帧，**不是** E2E 解密成功/业务交付；两者与实际 socket 收到的所有流量分别对照。未通过源限速或 Hop/Label 验证的包不为其新建指标项。

`Node::record_path_probe(path, rtt_us, now)` 仅接受本地宿主对已 ACTIVE、真实 READY Path 的确认观测；Some 为应用探测 RTT，None 为宿主确认的探测超时，不接受远端自报 RTT 或自动授予探测发送权限。RTT 用首样本及 1/8 EWMA，loss 是探测结果比例而非 DATA 缺号；未观测为 None/null。此阶段不新增线上探测格式或生产默认主动探测。Member status 最多展示 64 项并给出总数/上限，完整有界快照可由 SDK 获取。

### 4. 测量与性能 Gate

先建立无调度修改的本地单路径基线：真实 loopback socket、真实 Noise/HopAuth/Session/Path，分别强制 IPv4/IPv6；复用 `experiment` 建场辅助，新增独立性能入口，不改变历史场景的判定。使用真实单调时钟，不把历史模拟 `pump` 的 now 当成实测时间。数据、CPU、延迟、丢弃和发送失败分别记录。默认预算不改；所有共享桶/Label 额度原样报告。loopback 协议模型性能不是物理链路、普通 TCP 单流聚合或 Underlay 独立性证据。

后续独立瓶颈实验要求：同一二进制/硬件/配置、相同业务大小和时窗、预热与排空单列、至少三组固定样本并保留每组结果，比较聚合中位吞吐与两族单路径中位吞吐中的最大值。报告至少含 `single_v4_median_bps`、`single_v6_median_bps`、`aggregate_median_bps`、`aggregate_gain_ratio`、`correctness_gate`、`performance_gate` 和未通过原因；未测为 null，分母为 0 时不计算比值。默认 1.2 倍阈值不变；共享软件预算若先饱和，必须报告，任何独立实验预算调整须显式冻结、对单路径与聚合一致应用且不突破 NativePermit。

真实机器测试另取本轮设备/接口/许可租期/清理批准。Tailscale 只用于管理，不承载 Mesh DATA/握手/Bootstrap/Relay。故障恢复沿用固定十轮，不扩大次数；不要求无 global IPv6 的第三台机器。

## 备选方案

- **只复用现状**：改动最少且已有双族正确性证据，但控制器不会让同 hops 两族同时成为调度对象，也没有流级均衡和性能测量，不满足 M7。
- **逐包轮询两族**：简单且能看到两条路径计数，但忽视 RTT/容量/队列及 Replay 超窗，不作为聚合完成方案。
- **独立 Session/Counter 或 per-Path Replay**：易于拆流和并行，却破坏同一端到端 Session 的约束或扩大重放接受面，拒绝。
- **先增大固定 DATA Header**：易放序号，但改变所有路径、Hop/解析和协议约束；受控 TCP 已有独立序号，不先做。
- **立即扩大共享桶和 Replay Window**：容易提高测试数字，但掩盖真实基线并改变资源与安全边界；本轮先测量与记录，不静默修改。

## 文件所有权与验收

主 Agent：本 ADR、`controller.rs`、`lib.rs` 集成接缝、运行命令、最终 Gate 与证据。A：经明确授权后独占 `mesh-path/src/manager.rs` 及新增指标模块；B：单流接收/乱序相关新文件，协议接缝先经主 Agent 冻结；C：独立测量模块与实验设计；D：只读安全/证据复核。当前四个首轮子代理均为 DeepSeek file-reviewer，工具白名单仅 read，未授予 Shell/搜索/写入。

新增实现文件逐次明确 owner；父 Agent 提供精确清单并执行编译/测试，不把提示词路径范围称作 OS 文件隔离。历史工作区与证据不删除、不自动加入提交。`public_deployment_allowed=false` 不变。

M7-00 架构、路径计数、单路径模型实测与独立复核见[阶段证据](../evidence/m7-00/README.md)。该阶段 PASS 不等于后续流级/单流聚合、真实网络或 M7 总体 PASS；本 ADR 的存在本身也不构成任何实现 Gate 的证据。
