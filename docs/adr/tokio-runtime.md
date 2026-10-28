# ADR：Tokio 异步调度与独占 Packet Owner

Status: implemented

## Problem

原运行时用非阻塞 socket、同步 `Node::poll` 和固定 sleep 推进网络；TCP 服务代理为每条连接建立三个系统线程。服务记录提交在 packet 调用链里执行 `write_all/sync_all`，慢盘会延迟收发。仅把函数签名改成 `async`，或再增加一个 runtime，都不能消除这种耦合。

用户选择保留一个异步运行时库 Tokio，并要求最小 feature；协议状态机仍由单一所有者同步、有界推进，不采用逐包 task。

## Decision

### 执行域与依赖

- 只直接依赖 Tokio，关闭默认 features，仅启用 `rt`、`net`、`time`、`sync`、`macros`。`select!`/`join!` 使用 `macros`，没有使用 `AsyncReadExt`，因此不启用 `io-util`；不启用 `full` 或 `rt-multi-thread`。
- 异步宿主复用当前 `Handle`。同步 CLI/测试需要异步服务时，按需建立一个进程级、专用线程驱动的 `current_thread` fallback runtime。它以 `Runtime::block_on` 持续驱动 I/O 和 timer，不能只靠 `Handle::block_on` 驱动 reactor。
- 不创建每节点或每 Peer 的 runtime，不引入 async-io、smol、Compio 或 io_uring 运行时库。可选 OTel 的传递 features 仍由 Cargo feature 合并决定，不能把默认构建的最小集合误称为所有 feature 组合的集合。
- 核心 `mesh-wire`、`mesh-core`、`mesh-path` 不增加 Tokio 依赖。同步状态转换与宿主 I/O 分工不因使用 async 而取消。

### Packet Owner 与 I/O

- `Node` 仍是 socket、Session、Counter、Replay、Label、限流桶与路径状态的独占 owner。每轮有界处理，不逐包 `spawn`，不把整个 Node 放进共享锁。
- `Node::ready` 只等待 I/O；`Node::poll` 同步推进协议。宿主还必须调度维护定时器，并在等待后重新采样 monotonic/wall clock。Member/Guest 主循环等待 UDP/TCP/TUN readiness、命令和维护 timer，不再依靠 `thread::sleep` 扫描。
- 同一 socket 的 DATA/CONTROL/Cookie/STUN 仍只有一个接收入口；分流顺序、Cookie 准入、签名预算、原生许可检查保持原语义。跨 Path 共享 Counter/Replay，不按 Path 复制密码状态。
- 当前 Unix I/O adapter 延迟把原始 owner 注册到 `AsyncFd`，不 dup socket。封闭的 descriptor 类型保证注册期间 FD 不变；只有实际 syscall 返回 `WouldBlock` 才清除 readiness。同步调用在 reactor 初始事件到达前仍可尝试真实 syscall。
- TCP framing 保存 partial read/write offset。完整帧后读到 EOF 或读错误，先交付已解出的完整帧，下一次再报告终止，避免最后一批数据丢失。
- 该 adapter 不是 Windows TUN/IOCP 抽象。本轮实现和执行验证针对 Linux；不宣称 Windows/Android 已编译或互通。

### TCP 代理与 namespace

- 每个 Proxy 有固定 accept/monitor/probe 任务，每个已准入连接一个转发任务；双向 pump 在同一任务内推进，不创建逐包任务或每连接系统线程。
- 每 Proxy 16 条、进程总计 64 条连接上限，双向共享限速、半关闭、idle、generation 撤权、源 guard 在信用等待/每次写前复查保持不变。
- `cancel` 立即撤销准入并关闭登记的 live socket，同时取消监听/监测任务；`Drop` 不同步 join。每条流由 RAII 归还 slot、全局额度与计数。已经开始的 namespace/connect 阻塞操作仍依靠自身有界期限收敛，不能把 Tokio abort 宣称为中断任意系统调用。
- socket 在创建时确定 namespace，不能依赖 Tokio 任务继承调用者线程的 namespace。业务后端通过显式 `start_owned`/`start_native` 选择已验证的 namespace，失败不回落宿主连接。
- `setns` 只发生在新建的 owned setup 线程，不在 Tokio executor 线程执行。setup 线程显式进入原宿主 Handle 上下文，避免在那里误建立另一个 fallback runtime；进入 Handle 上下文本身不改变 socket 的 namespace。

### M6 持久化与发布

- `service/persistence.rs` 的一个专用存储线程独占 M6 Store 与序号 Journal。请求通道和完成通道容量均为 1；同一时刻只受理一个候选，packet loop 不等待磁盘。
- 初始恢复及第一段序号预留在启动阶段执行。后续提交与序号续租交给 worker；未用序号可烧掉，不可重用。
- 候选只有 fsync 成功、主 owner 消费完成事件后，才替换 Policy/Guest/Registry/Exposure 状态并进入泛洪队列。写入失败关闭 M6 允许视图，不回退旧 slot；普通 M5 packet loop 不因此终止。
- 提交及待处理控制记录期间，服务授权返回 `M6_COMMIT_BUSY`，不能用旧允许状态绕过待提交的撤权。既有 Proxy 暂停新入站、字节和 FIN 转发但保留 socket；完成后必须用当前计划重新验权才可恢复。相同 listen/backend 的新 Allow head 不强制重建已重新授权的连接；真实拒绝、空候选、换后端或原 deadline 到期仍关闭。暂停不延长原授权期限，慢提交超过服务 2s、Guest/Exposure 500ms 短门闩时仍会断流。
- 忙时收到的已解码服务记录进入最多 64 条的接收队列；消费时重新检查当前成员/治理/时间。该队列不等同持久受理或成功 ACK；队满明确拒绝并计数，后续依靠既有有界泛洪/反熵重试。待泛洪目标也有固定上限，不能提前传播候选。
- 公开 `publish_*` 和 `withdraw_service_object` 变为 async，成功返回仍表示持久完成，调用方必须 `.await`。CLI 的私有 submit 接口只表示排入队列；CLI 延迟成功响应，同时继续推进 packet I/O。命令输入有界，不无限积压响应。
- Guest 初始 Consent 未提交时不返回已授权 context。Host 每条未认证连接最多保存一帧 pending initial，完成后重新检查；不提前分配业务许可，不因为正常的磁盘等待丢弃这次握手。初始截止时间不续命。
- 服务平面保守内存预留由 16 MiB 调整到 32 MiB，覆盖 committed mirror、worker candidate、待发布状态及有限队列；不能静默提高调用者传入的内存上限。
- 正常退出必须 await `shutdown_service`，等待已受理写入结束并释放文件锁；`Drop` 只断开通道，不阻塞。未等待关闭就立刻重开同一文件，可能仍被正确地拒绝文件锁。

### 命令输出

长期运行的 Member/Guest 的 stdout 由一个有界 writer 线程处理。一次性 `guest-key` 在没有 packet loop 的入口同步完成写出和 flush，不能排队后立刻退出。packet loop 只尝试入队；管道写满不会把 packet owner 挂住。诊断事件可由调用处显式忽略入队失败，必要命令响应遇到背压则报告错误而非无界缓存；退出 flush 有期限。

## Alternatives considered

- 全部改成 async 容易统一外观，但编解码、认证及状态变更本来就不需要等待。保留同步核心，减少 Future 边界，并维持模拟时钟测试。
- 控制、数据分别建立 runtime 可以隔离调度，但不能自动解决同 socket 分流、可变密码状态和撤权顺序。先明确 owner 和慢操作边界；没有测量证据前不增加第二个内部常驻 runtime。
- 原生专用 packet event loop、quinn-udp、批量 syscall、Buffer Pool 有明确优化价值，但需先测 PPS、CPU/包、分配和尾延迟；本轮不引入这些依赖，也不宣称吞吐提升。
- 无界持久化/控制队列能减少短时拒绝，但会失去内存与撤权延迟边界。选择容量 1 提交和有界接收队列；忙时失败关闭服务授权。
- 为保留同步公开发布接口而等待 worker，仍会阻塞调用线程；改为真正等待完成的 async API，而不是后台写入后提前声称发布成功。
- WireGuard/boringtun 是另一项协议选择，不能透明替换现有 Noise XX、HopAuth、Label 和不可解密 Relay。本轮不更改 wire/落盘格式或信任模型。

## Testing

验证使用当前隔离工作树和独立 target，不共享主目录构建产物：

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline -- --test-threads=4
cargo check --workspace --all-targets --all-features --locked --offline
```

新增用例包括：空闲 socket 等待/取消后重新唤醒、已注册 socket 替换、异步宿主复用 executor、真实 TCP 最后一帧+EOF、有界多连接任务与取消回收、暂停期间字节/FIN 不前送、重验后保留 pinned backend、授权到期中断共享限流信用等待、存储门闩期间 packet poll 继续工作且不发布权限、候选独占/故障 poison/序号烧号/关闭释放文件锁、提交期间接收记录的有界排队与重新验证、Guest Consent 提交后才返回正向 context。

进程级额度和线程数测试需按各自 ignored 原因单独执行，不以普通全量测试替代；内核 namespace、物理机、三平台实机、长期负载和性能对比也不能由这些测试推导通过。

## Consequences

本轮把调度与逐包协议处理分开，移出 M6 服务 Store/Journal 的运行期落盘，并保留单 owner 的安全不变量。代价是公开发布 API 的 async 迁移、明确的 busy 门禁和异步关闭责任。

仍有边界：M5 授权水位/序号、Guest 预算账本以及部分 owned 路由/配置操作仍含同步持久化或系统调用；没有宣称整个应用已无阻塞或控制/数据面已完全分离。Guest 提交暂停期间保留的未认证连接仍受 32 个总量上限约束，恢复处理时继续使用原绝对握手期限，不续命；不声称磁盘卡住时可即时回收所有半开连接。它们需要分别迁移、保留原持久性/计费顺序并验证后，才能用于严格尾延迟目标。磁盘系统调用无法由 task abort 强行取消；存储 worker 的耗时也不能被解释为固定上限。

历史决策审计：与 [E4 MVP](../../.agents/notes/implemented/architecture/2026-10-19-e4-mvp.md) 的首阶段同步调度选择部分重叠，本 ADR 接管后续调度决定，不改写历史证据；与 [M8 观测](m8-observability.md) 和 [映射候选设计](connectivity-portmapping.md) 的“不引入业务异步运行时”约束相抵，由本次用户明确选择取代。M8 的旁路观测/可选 exporter 和候选映射不授予路径权限等约束继续有效；这些功能不因本 ADR 自动实现或验收。
