# 多路径调度、测量与受控 TCP 聚合边界

本篇描述同一 Node 对之间按地址族区分的独立 Path、三种本地调度模式、指标口径，以及受控 TCP 聚合必须满足的 Replay 窗口约束。

## 问题

`bee_path::manager::Manager` 已有 READY 视图、流粘性、迟滞、冷却和撤销，`select` 保持 failover 语义。`controller.rs` 对每个 Path 用 `path_transport(false).or_else(true)`，相同 hops 不安装第二条 Path，所以“支持双栈”不等于自动建立并使用双 ACTIVE Path。调度扩展只能在原模块内进行，不另建平行的 PathScheduler。

约束：

- `ReadyPath` 是本地 DTO，不是认证来源。所有发送仍须重验 Installer、Label/租期、成员/ACL、当前 Hop/Session epoch 与真实 socket/remote。
- 普通 DATA 不再经过 Node／Peer 字节桶或 Label 速率桶，也不按外层 IP 限包。保留有界队列、帧、重组与状态表，Cookie/验签/控制工作仍有独立预算，原生许可与 Guest 签名能力仍受约束。早期使用旧桶的测速不能和此处实现直接对照。
- Session 使用共享原子 Counter，整包分片一次预留连续范围；加密或发送失败产生的 Counter 空洞合法且不可复用。接收端为共享 4096-bit Replay Window，`&mut` 串行执行验证与提交，高速快路径可使慢路径的合法包落到窗口外。
- 重组按 `(peer, epoch, fragment_id)` 隔离，上限 32 组 / 256 KiB，全源各 4 组 / 64 KiB，5 s 超时。多路径不绕过这些边界。
- 原生成员循环固定 sleep(1 ms)，是周期性唤醒扫描而非无 sleep 的紧密自旋；其 CPU 成本须实测，不能仅凭静态阅读判定。
- `TransportKind` 为 Udp4/Udp6/Tcp4/Tcp6；承载层只有 TCP，不使用 TLS。

## 决定

### 1. 认证 Path 与传输选择

同一 Node 对、同一 E2E Session 保留按族区分的独立 Installer PathID，不使用复合伪 ID；两次正常 `install` 各自产生随机 ID、控制事务、Label、generation 与 READY。Managed Path 记录 `family: Option<bool>`：历史 failover 为 None 并保留原选择，显式多路径模式为 Some(v4/v6)，READY 刷新与发送只重验指定族，不得以另一族的可用性代替。`release`/`invalidate` 仍以真实 PathID 精确退休，租期、HopAuth 标签与源路径索引不另造映射。

复用现有 Planner 与双族 NeighborAuth，不把地址 Hint/STUN 结果直接变成 ACTIVE。多路径模式的去重键为 `(hops, family)`：只有完全相同的 hops、不同族才开放第二条安装；不同 hops 的方案继续保留“中间 relay 不相交”约束。两族共用同一 Relay 时标注为共享中继，不视为独立瓶颈。每 target 仍限制两条 Managed Path；flow_balance 为每个地址族保留一个槽位，避免早到的 IPv4 primary+standby 占满槽位后挤掉 IPv6。只有一个可用族时可暂用单路径；默认 failover 保留原有同族 direct/relay 主备。达到上限不再分配，不得借族扩容绕过 Installer/source/Label 配额。

调度只消费调用方已核验的 READY，选择结果只是提示。接口沿用 `Manager`/`ReadyPath`/`Selected`，通过显式本地模式增加 `failover`、`flow_balance` 与 `aggregate`，未配置时行为不变。Planner 不增加族参数：Controller 从 `PlannedRoute.first_transports` 与 first-hop 真实 READY tuple 生成可用族；`ReadyPath.kind`/`Selected.kind` 继续表达已验证传输，不另加重复 family 字段。Installer 以随机 PathID 为事务键，`start` 允许相同 hops 的不同 ID 独立安装，只有 Controller 的去重需要调整。`Managed.family=None` 的历史 failover 允许同一真实 PathID 重新核验后从 Udp4 迁往 Udp6，这与显式族固定的多路径实例不同。

- **failover**：保留现有优先级、RTT/Loss 成本、迟滞与冷却，不强制双路径发包。
- **flow_balance**：新流按有界路径权重分配，已存活流保持绑定，不因指标波动迁移；路径无效、过期或撤权时立即退出。权重是本地显式容量比，归一化到 1..64，未知容量取 1；在可用路径的既有 flow 数除以权重最小者上分配，用整数交叉相乘比较，平手按 priority、有效质量成本、真实 PathID 顺序确定性排序。只在新建或失效时分配，权重更新不搬动活流。没有实测容量时报告 equal_weight，不冒称自适应带宽估计。流表上限 1024，到期只清理空闲流。
- **aggregate**：仅显式启用的受控 TCP 批量流。按字节容量、发送队列与预计到达时间选路，限制两路径的在途偏斜，不做无条件逐包轮询。共享瓶颈下可退回最快路径，但必须如实报告未取得聚合收益。不承诺任意业务协议的有序交付。

局部发送队列满或本机限速与远端路径故障必须分别计数，不能仅因本机资源受限使整个 Peer 或两族一起失效。`send_packet` 返回的错误不能一律 `manager.invalidate`：`transmit_on` 把共享桶耗尽归为 `OUTPUT_RESOURCE_LIMITED`，该错误不得让两族依次退出 READY。成员撤权、NativePermit 关闭等真正共享的故障仍须整体 fail-closed。真实发送 I/O 错误只撤掉选中 tuple 的验证与对应 TCP carrier；TCP poll 失败同样先撤单 tuple，仅在已无其它验证传输时才沿原 mark_down 退休整个 Peer。固定族 Path 失去该族 READY 后释放元数据位置，由控制器复用既有 Planner 重建替代路径，不能用另一族冒充它仍可用。

错误分类契约：

| 错误 | 调度状态与处理 |
|---|---|
| `OUTPUT_RESOURCE_LIMITED` 或 I/O `WouldBlock`（含 `STREAM_BACKPRESSURE`） | 不 invalidate/withdraw READY，只记本机限速/背压并返回调用者；不暗中重发，TCP 业务自行重传或背压 |
| `MTU_TOO_SMALL`、`PATH_MTU_EXCEEDED`、坏业务包 | 保留可用路径，记录业务/预算错误并返回，不当作路径断连 |
| `REKEY_REQUIRED` | 标记 target 的 rekey_from，撤掉不能继续发送的旧会话路径，复用现有重建状态机 |
| 失效租期、`NO_VALIDATED_TRANSPORT`、`STALE_HOP_EPOCH`、真实断连 | 精确 invalidate 对应 Path/族并重新核验替代路径，不以单族故障调用全 Peer mark_down |
| ACL/成员撤权、NativePermit 关闭 | 沿正式退休/清理流程 fail-closed，不保留可发送的 READY，不回退 Lab |

同一包部分分片已发出后失败也不隐式复制或回滚 Counter；上层看到错误，队列与丢弃计数保留该事实。

READY 质量接口为 `rtt_us: Option<u32>`、`loss_ppm: Option<u32>`，样本数与来源由路径指标快照记录。failover 对无 RTT 的路径使用保守的 100 ms 本地估价（不是测量值），同等未知路径按既有策略顺序稳定选择；loss 未知不伪造，报告为 null。flow_balance 的初始均分不依赖假 0 RTT。`path_mode` 的成员配置默认 failover；SDK 可在注册 target 后切换策略。切换保留普通流与 READY 路径，不清空目标。更新 aggregate 模型只退休旧模型所拥有的绑定、排队时间和 Session latch。aggregate 只在受控环境下启用，条件不满足时拒绝该配置，不退回未验证的组合。

### 2. Counter、乱序与接收资源

DATA Header 继续 12 字节；Noise、Counter 预留与 nonce、HopAuth、Label 规则不变，字节定义见 [../protocol.md](../protocol.md)。同一 Session 的所有发送共用唯一 Counter，失败不回滚、不重用。Counter 不是业务流序号，也不能由 Counter 空洞推算网络丢包。

受控 TCP 保留完整加密内层 IP/TCP，利用既有 TCP sequence/SACK 与接收栈处理业务顺序、丢包和重传。Mesh 不另造“不知道属于哪个 Flow”的全局 Counter 排序队列。Node inbox 保留 256 包上限，分片沿用全局 32 组 / 256 KiB、每源 4 组 / 64 KiB、5 s 超时；全局配额可被多个合法源消耗，这是既有共享边界。TUN 使用非阻塞写，失败计数，不新增无界重试队列。每 Node 只允许一个显式 aggregate TCP Flow；接收 socket 请求 256 KiB `SO_RCVBUF` 并记录内核实际返回值（Linux 可能加倍），SACK/窗口与重传参数随环境记录，不自动替未受控应用改配置。

缓存满时允许丢弃由 TCP 重传，但丢弃与重传必须进入正确性和性能结论，不能宣称 Mesh 无损。TCP 栈重排不等于 Mesh 自有排序能力，结论须说明该范围。

E2E 的 4096-bit 共享 Replay 窗口与每 Label 的 2048-bit Hop 窗口保持不变（`Labels::authenticate` 实际参数为 2048，不是两层都称 4096）。受控聚合在选定的最坏包速率、突发帧数和延迟差下要求 `pps * delay_skew + burst_frames < window_bits`；条件无法证明时禁用该组合或降回 failover，不声称任意路径都不会超窗。约束覆盖全部 Flow 的 Session Counter 推进量，同时分别检查每 Label 的到达偏斜。无法在既有窗口内保持正确性与收益时该组合不通过，不得用分路径独立 Replay 窗口规避检查。

若实测表明必须新增 Flow 排序或 ACK 元数据，先另立协议决定：优先研究加密 Payload 内可协商扩展，绑定 Session/方向/Flow 并校验长度、序号、重开与资源上限；未知或未协商的扩展必须拒绝。本篇不授权新增线上格式，也不允许未经决定增大固定 Header、复用保留位或用全局 Counter 代替 Flow 序号。

### 3. 指标与字节口径

每条 Path 需要独立、有限生命周期的指标：PathID/generation、peer/epoch、直连或 Relay、transport kind、local socket/remote、READY 到期、RTT 样本数/来源、Loss 样本数/定义、发送队列包/字节/峰值、尝试/成功/失败及实际完成 I/O 字节。路径数沿用现有 256 READY、1024 Installer/流状态预算，指标不无限保留失效 Path。

口径区分：

1. 业务 payload、完整内层 IP、加密 DATA frame、Underlay UDP/TCP payload、链路抓包字节分别计数。
2. UDP `send_to` 完整成功才算实际发出；TCP enqueue、实际写入、对端实际读取分开，enqueue 不是已上线字节。
3. Relay 每跳单独计费，不把多跳 frame 总数称为重复传输。
4. RTT 标明是本地 Instant 测得的应用回显、路径探测还是 Underlay RTT；Loss 用明确发送集合与接收/确认集合计算，控制流丢弃与 Counter 空洞不混入。
5. TCP 与 TLS 不混称，当前只有 TCP。CPU 用进程 CPU 时间差比墙钟，RSS 写明采样源；未测字段为 null，不写推算数。

#### 3.1 本地指标接口与 TCP 写入归属

`Node::path_metrics()` 返回按真实 Installer PathID 的有界历史快照，包含 generation、四种传输各自计数、Relay 标记、真实发送队列与质量观测；记录数不超过 Installer Path 表。新增表、快照与 GC 引用集合的固定结构体及保守树开销计入 `Limits::validate`，与 Path GC 同步删除；Native operation 观察到 capability 关闭时随正式退休流程清空。只读历史指标不构成 READY 或发送权限证明，也不表示内存已回收。既有 tombstone 保留策略不因指标改变。

TCP 的 PathID 只作为本地发送队列项的可选元数据，不写入任何网络字节。普通控制帧与 Guest 原有 enqueue 不带标签；Node DATA enqueue 带已验证的真实 PathID。Framed 在每次实际 `write` 返回时同步回调归属与字节数，包含 2 字节长度前缀；整帧完成另计数，partial write 不计完成。快照扫描实际未写完队列，分别返回该 Path 的帧数与剩余字节，无需第二份队列，也不新增无界事件缓存。Guard/NativePermit 检查仍在每次 I/O 之前，错误后已写字节同样保留。

release 是原有优雅 Draining：先前已排队的帧保留 FIFO，禁止再通过 `send_packet` 加入新帧；不得为指标删除半写帧而损坏共享 TCP framing。空闲超时不构成发送队列的绝对寿命上限，入向活动或缓慢写进展可继续刷新连接活性。

因此在既有 GC 条件上追加显式本地 I/O 引用：`Installer::reap_retired(wall, now, retained_paths)` 跳过仍被 TCP 发送队列引用的 PathID，其它 Path 照原门槛独立回收。Node 在 GC 前从真实队列收集有界引用，不靠额外 tombstone 表；指标与 Installer 元数据同时保留和删除，每 source/全局 Path 配额继续计入被保留项。队列排空或连接销毁后正常回收。该条件只延后本地元数据回收，不修改 Label Draining/Quarantine、Counter、HopAuth 或控制重放水位规则。

接收计数表示通过现有 Label/Hop 校验的 DATA 帧，不是 E2E 解密成功或业务交付；两者与实际 socket 收到的流量分别对照。未通过承载、成员／管理授权、租约或 Hop/Label 验证的包不会新建路径接收指标。

`Node::record_path_probe(path, rtt_us, now)` 仅在单元测试或 `--features lab` 构建中提供，只接受本地宿主对已 ACTIVE、真实 READY Path 的确认观测：Some 为应用探测 RTT，None 为宿主确认的探测超时；不接受远端自报 RTT，也不因此授予探测发送权限。RTT 用首样本加 1/8 EWMA，loss 是探测结果比例而非 DATA 缺号；未观测为 None/null。不新增线上探测格式，默认不开启主动探测。Member status 最多展示 64 项并给出总数与上限，完整有界快照由 SDK 获取。

### 4. 测量口径

loopback 上的协议模型性能不是物理链路、普通 TCP 单流聚合或 Underlay 独立性的证据。测量使用真实单调时钟，不把模拟 now 当实测时间；数据、CPU、延迟、丢弃与发送失败分别记录，默认预算与所有共享桶/额度原样报告。共享软件预算若先饱和必须说明，任何实验预算调整须显式冻结、对单路径与聚合一致应用且不突破 NativePermit。Tailscale 只用于管理，不承载 Mesh DATA/握手/Bootstrap/Relay。报告字段未测为 null，分母为 0 时不计算比值。

## 未采用

- **只复用现状**：改动最少，但控制器不会让相同 hops 的两族同时成为调度对象，也没有流级均衡。
- **逐包轮询两族**：简单且两条路径都有计数，但忽视 RTT/容量/队列与 Replay 超窗，不作为聚合方案。
- **独立 Session/Counter 或 per-Path Replay**：便于拆流与并行，却破坏同一端到端 Session 的约束或扩大重放接受面。
- **先增大固定 DATA Header**：会改变所有路径、Hop 解析与协议约束；受控 TCP 已有独立序号，不先做。
- **立即扩大共享桶与 Replay Window**：容易提高数字，但掩盖真实基线并改变资源与安全边界，先测量记录，不静默修改。
