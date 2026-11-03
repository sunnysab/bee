# mainline 本地补丁：严格只读客户端（client-only）

## 受控 datagram I/O 接口（待验证）

新增最小 `DatagramIo` 与 `DhtBuilder::build_with_io`，把已绑定传输的唯一所有权转移给现有 client-only actor；必须显式配置 bootstrap，实际地址必须是具体 IPv4，且与显式 bind 参数一致。`Config` 不保存 socket，SDK 不改提供者的 fd 标志或超时，也不重新绑定。默认路径仍使用原先的 UDP 绑定回退和超时。请求依次经过 generation guard、静态 filter、提供者目标预检，再分配事务及额度；仅受控传输的发送失败或不完整会移除 inflight 并拒绝派发，默认 UDP 发送错误仍保留原有事务语义。接收的异常长度被拒绝。

actor 正常退出或单次 unwind 时，I/O owner 析构后发布完成；实际 join 的干净或 panic 结果由所有并发和后续关闭调用共享，panic 返回持续的 `RequestError::Closed`，不会冒称干净退出。调用线程首次 `local_addr` panic 在启动线程前直接传播；不承诺处理 abort 或 unwind 期间再次 panic。

提供者负责有界收发、发送时再次执行自己的授权与逐包预算；预检不能替代这些检查。此接口不是应用权限入口，也不代表 Native 或公网功能已完成。新增测试覆盖本地真实 actor 收发和回收，以及传输拒绝、错误长度与构造拒绝。本次未执行测试、格式化或构建，须由执行者验证。

## 来源与版本

- crate：`mainline` **8.0.1**（`https://github.com/pubky/mainline`），许可证 **MIT**。
- 本目录是官方发布包（crates.io 打包内容）的完整复制，未删除、未重写任何其他文件。
- 官方包校验：`SHA256 = 43e632c9dd114af78fdccb1169f01b89ccc10590df11e55f07cc56c857537de6`，
  已与 sparse index 中登记的 checksum 核对一致。
- 本补丁只是在该副本上做最小改动；上游源码与协议实现均未改写。

## 宿主适配增补：可撤销的出站请求许可（待验证）

可选 `DhtBuilder::request_guard` 接受非阻塞 `Arc` 回调；默认 `None`，原行为不变。每个 `KrpcSocket::try_request` 在创建 tid、消耗预算、登记 inflight 和发送前检查，覆盖构造期间自动 bootstrap、维护、GET 和 PUT；拒绝不会登记、消耗预算或发送。现有目的范围过滤仍独立生效，逐 PUT 许可也仍独立且更严格。response/error 不受此 guard 约束，client-only 路径依旧不提供入站服务。旧公开 `request` 的兼容签名在拒绝时仍返回未登记的空洞 tid；内部查询使用 `try_request`，不会把它当作真实发送。

Mesh worker 在 open 前捕获 generation 和允许/停止原子状态，并将无锁、无 I/O 回调交给 SDK，因此 open 尚未返回时的 bootstrap 也受约束；恢复许可不会复活旧 generation，worker 还会回收旧 actor。每次检查成功是该次请求的许可线性化点：已通过检查的单次发送可能在并发 stop 后才实际到达 UDP，不能撤回已发包或远端记录。Node 不持锁跨 open，也不等待 join。新增 socket 回归覆盖拒绝不发包、不花预算、不登记，以及允许→撤销→恢复时旧 generation 不复活；已有无 filter/guard 的正控保持原行为。本次修改尚未执行测试、格式化或构建；宿主 open 前/中暂停的确定性生命周期测试尚待补充，不能用 post-open 关闭证明构造期间未发包。

## 宿主适配增补：出站目的过滤

可选 `DhtBuilder::request_filter(fn(SocketAddrV4) -> bool)` 默认 `None`，不改变普通调用方。`KrpcSocket::try_request` 在创建 tid、登记 inflight 和发送 UDP **之前**拒绝不允许的目的地址，覆盖显式 bootstrap 和响应中学到的后续节点，避免被投毒的路由表绕过宿主范围限制。过滤不是身份认证，也不是第二套 BEP5 实现。

私有 testnet 的相关 4 个后端用例和发包前过滤正/负对照通过，证据见 `docs/evidence/connectivity/dht-adapter/`；不代表公共 DHT 或完整宿主生命周期已开放。`Cargo.toml` 的空 `[workspace]` 仅使包在隔离工作树中可独立验证，原始 `Cargo.toml.orig` 保留不改。

## 宿主公告收口：可撤销的逐 PUT 许可（待验证）

新增 `Dht::try_announce_peer_guarded(Id, Option<u16>, Option<Arc<dyn Fn() -> bool + Send + Sync>>)`
与对应 `Rpc::put_guarded`。回调只能做非阻塞快检查，不得 panic、等待或重入 actor；不承载 M8 规则。
`None` 保留普通 PUT 路径、签名与默认 Adaptive 行为，原异步接口不变。带 guard 的同 target 查询不互相合并，
也不与无 guard 查询合并，避免借用另一调用者的许可。

- 登记前、actor 登记时、等待 token/预算期间及每个 PUT 候选发送前都复核 guard；false 是取消，不是暂停。
- actor 直接复用 `Rpc::cancel_put` 释放查询与事务，并取消没有用户 waiter 的 token GET；不依赖宿主控制队列。
- 发送线性化点是每个候选调用 `KrpcSocket::try_request` 前最后一次 guard 判定：true 只提交这一次有界发送尝试，
  不提交后续候选。并发撤销不承诺撤回已提交的这一个 datagram，更不能撤回远端已保存的 BEP5 记录。
- 宿主原子 epoch fence 先失效，Node 不等待 actor、join 或网络 IO；actor 下一轮清理取消，期间每次 PUT 仍受 fence 约束。
- 新增 `src/rpc/put_permit_tests.rs`：None/有效许可正控、发送前撤销、预算待发撤销、逐候选判定与在途事务释放；
  `src/dht/put_permit_tests.rs`：队列登记前撤销、真实 token 查询等待中撤销/资源回收、独立 lookup 不被连带取消、关闭释放 socket。
  均只用 loopback 被动计数，不自研响应器、不接触公网。本次未执行测试或格式化，须由执行者验证，不能据此签 D3。

## 为什么需要补丁

上游 8.0.1 只有两种模式：

1. `server_mode = true`：启动即服务；
2. `server_mode = false`：**Adaptive mode**，运行足够久（路由表刷新到期）且自认为未被防火墙阻挡时，
   会自行升级为服务端，开始应答未请求的入站请求。

对只需要“查询 + 宣告、但绝不接受入站服务职责”的调用方，上游没有强制手段：
`firewalled` 是对网络环境的探测结果，不是配置项，不能用来抑制升级。

本补丁新增一个显式的“永远只做客户端”开关，语义是**负控制**：无论 `server_mode` 怎么设置、
调用顺序如何，都不会进入服务端模式；同时保留上游 Adaptive 行为作为默认（不传该开关即完全等同于上游）。

## 改动内容：第一笔补丁（client-only 开关，仅 4 个源码文件）

| 文件 | 改动 |
| --- | --- |
| `src/rpc/config.rs` | `Config` 新增 `pub client_only: bool`（默认 `false`）；`effective_server_mode()` 定义为 `server_mode && !client_only`，集中判定初始服务端状态。 |
| `src/dht.rs` | `DhtBuilder::client_only()` 设置该标志；无论与 `server_mode()` 的调用先后。 |
| `src/rpc/socket.rs` | 套接字初始 `server_mode` 改用 `config.effective_server_mode()`，从而冲突配置下 `client_only` 获胜；出站请求的 `read_only` 标志随之保持为真。 |
| `src/rpc.rs` | `Rpc` 保存 `client_only`，`try_switching_to_server_mode()` 在 strict 模式下直接返回，禁止 Adaptive 自动升级。 |

未改动：wire 协议、消息编码、枚举、状态机、查询/存储逻辑，以及任何依赖或 `README`/`LICENSE`。

行为说明：

- `client_only = true` 时：仍然发起 `find_node` / `get_peers` / `get_value` / `put`（含 `announce_peer`）等出站查询，
  仍然消费与在途请求匹配的合法入站响应；但不回应任何未请求的入站请求，也不会自行升级。
- `client_only = false`（默认）时：行为与上游 8.0.1 完全一致。

## 新增测试

均使用 loopback 与空 bootstrap，不访问 DNS 或公共 DHT，不实际等待 15 分钟，等待均为有限的 socket 超时。

- `dht::test::client_only_wins_over_server_mode_in_both_orders`
- `rpc::tests::client_only_initial_and_config_conflict`
- `rpc::tests::client_only_never_upgrades_to_server_mode`
- `rpc::tests::client_only_positive_control_adaptive_upgrades`（正控：不带该开关时必须真的升级）
- `rpc::tests::client_only_does_not_answer_unsolicited_requests`（含服务端模式正控）
- `rpc::tests::client_only_still_consumes_expected_response`
- `rpc::socket::test::client_only_outbound_requests_stay_read_only`（出站 `get_peers` / `announce_peer` 仍为 read-only，且 peer 端口显式）
- `rpc::socket::test::client_only_consumes_expected_response`

升级相关测试不靠伪造防火墙状态来“抑制”升级：它们在私有测试里把 `last_table_refresh` 设到刷新间隔之前，
并把 `firewalled` 置为 `false`，满足真实升级前置条件，再多次调用维护；strict 节点必须保持客户端，Adaptive 正控必须升级。

命令（在该包目录内独立运行，使用本包原始 lockfile）：

```sh
cd vendor/mainline
cargo test --locked client_only
cargo test --locked
```

## 第二笔补丁（本阶段）：client-only 查询 / 缓存 / 传输硬限额

触发条件：只有显式 `Config::client_only = true` 才启用下面的固定 profile；默认（Adaptive）路径完全不读这些限额，
行为与上游一致。没有新增配置项，也没有引入 `Limits` 类型：限额集中在新增的私有常量模块 `src/rpc/client_limits.rs`。

### 限额

| 维度 | strict（`client_only = true`）| 默认 |
| --- | --- | --- |
| 单次迭代查询 deadline | 15s，到期在下一个 tick 直接完成，不再发包 | 无 |
| 每查询 visited 地址 | ≤ 256，只计**传输预算接纳的查询尝试**（不等于实际 wire-send 成功数）；被限流的候选进 pending，visited+pending ≤ 256 | 无上限 |
| 每查询 closest / responders | ≤ 128 / ≤ 128；超出容量时保留最接近的候选 | 无上限 |
| 每查询存储的响应 | ≤ 64 | 无上限 |
| 单条 Peers 响应内部存储的地址 | ≤ 64（wire 编码与返回给调用方的响应不变）| 原样 |
| 每查询 public_address_votes | ≤ 256 | 无上限 |
| 每查询 transaction id 表 | inflight ≤ 512，主查询请求 ≤ 256 | 无上限 |
| `Rpc` 缓存迭代查询结果（Lru）| ≤ 64 | 1000 |
| socket 全局 inflight | ≤ 512 | 无上限 |
| 出站 request token bucket | burst 32，16/s（整数单调时间，保留亚间隔 credit）| 不启用 |
| socket write timeout | 50ms | 无 |

传输层限流时的语义：

- `KrpcSocket::try_request() -> Option<u32>` 是给迭代查询用的新入口：`None` 表示 strict socket 拒绝了本次发送。
  拒绝时不发送、不写入 inflight 表；被拒的候选进入查询私有的 pending 集合（去重，且与 `visited` 共享 256 的 visit 预算），
  下个 tick 有额度时重试。strict primary 发出去才记 `visited` 与 primary tid，ping 发出去才记它的 tid。
- `visit_closest()` 一旦遇到拒绝就结束本轮，不再继续尝试后续候选，避免拿不到额度的候选把预算烧光。
- pending 未清且 deadline 未到时查询**不会**因 inflight 为零而宣告完成；15s deadline 仍是终止上界，
  `visited` 满时也不会无限等新候选。限流会延后 `done_get_queries`；期间再次 `Rpc::get` 取得已有增量响应，不能当作查询已完成。
- 旧 `request() -> u32` 保留给尚未迁移的 PUT 查询与 ping：被拒时返回一个未登记的 tid（tid 序列里的空洞），
  **不会**触发 2s 超时，调用方会立刻把它当作已完成。这条兼容语义留待 B 阶段统一收口为 `try_request`。
- 真正的限速来源是 16 请求/s 的 token bucket；256 visited / 512 tid 只是表的上界（tick 太慢时也只会到 pending，不会假计 queried）。
- 单个 strict 查询可以占满全局 512 inflight；此时其它查询与 `ping` 的请求被拒，只能拿到部分或空结果。
  这是 strict 模式的已知取舍，留给 actor 阶段处理。

`Rpc` 的手动淘汰与统计扣减使用缓存实际的 `LruCache::cap()`，而不是构造时写死的常量。

### 涉及文件

`src/rpc.rs`、`src/rpc/client_limits.rs`（新增）、`src/rpc/client_limits_tests.rs`（新增）、
`src/rpc/closest_nodes.rs`、`src/rpc/iterative_query.rs`、`src/rpc/socket.rs`、
`src/rpc/socket/inflight_requests.rs`。

`IterativeQuery::new` 新增 `strict: bool` 参数（唯一生产调用点在 `Rpc::get`）；
`IterativeQuery::visit` 改为返回 `bool`（是否可继续本轮），新增私有 pending 集合与 `defer()`；
`ClosestNodes::new` 的公开签名与行为不变，新增 crate-private 的 `with_limit` 只给 strict 查询用，
普通路由表算法不缩小。`KrpcSocket::request()` 保留原签名作为兼容层，新增 crate-private 的 `try_request()`。

### 第二笔验收当时未覆盖（第三笔继续收口）

- `Rpc::get` / `Rpc::put` 的外层 map 准入（`iterative_queries`、`put_queries`）未改，
  避免 `get_senders` 在没有 `done` 的情况下悬挂；留待后续 actor 补丁。
- `request() -> u32` 的限流兼容语义（返回未登记 tid）未迁移到 `try_request`：PUT 查询与 `ping` 仍走旧接口，B 阶段统一收口。
- `PutQuery` 收到的 closest / extra 数组尚未逐项审计（socket 层的 inflight 与 token 预算只兜住总量）。
- 未限制 actor tick 速度与完整入站 CPU：50ms 只是空闲读等待上限，不能当作入站速率上限。
- 未涉及取消、join 与退出路径；本文件不代表整体 Gate 已通过。

### 新增测试

名称均含 `client_bound`，全部使用 `127.0.0.1:0`、空 bootstrap 与有限的 socket 超时，不访问 DNS 或公共 DHT，
直接设置各模块私有字段（仅新增 cfg(test) 的额度钩子），不 sleep 15s，也不静默跳过：

- `rpc::iterative_query::tests`：候选、responders、visited 与请求 id 上限（满预算时 pending 不积累）、
  限流候选进 pending 且不计 visited/queried（补齐 credit 后真实查询并清理 pending）、
  bootstrap/extra 同址不重复积压、重试后各数组仍不越界、deadline 到期即使有 pending 也完成、
  响应与 Peers 地址上限、地址投票上限、deadline 过期 tick 不发包并完成（含活查询正控）。
- `rpc::closest_nodes::tests`：有界集合保留更近项且缓冲区不增长；默认集合正控仍可超过 strict 上限。
- `rpc::socket::test`：burst 上限（冻结补币，不依赖真实时钟）、亚间隔 credit、补满不超过 burst、
  inflight 满时拒绝且不留假条目、默认 socket 正控、write timeout 仅 strict 设置。
- `rpc::client_limits_tests`：strict 缓存按实际 cap（64）维护，默认正控仍为 1000。

主代理已执行并通过：19 个 `client_bound` 回归、隔离 loopback-only user+net namespace 中的全部 **111 个库测试**，以及 `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`、格式与构建检查。111 包含此前的 92 和新增 19，不能把两次计数相加。原始编译失败、修正和独立限定复核保存在 `docs/evidence/connectivity/query-bounds/`。

## 第三笔补丁（本阶段）：actor / RPC 准入 / PUT / 取消 / 退出

复用现有 actor 线程（同一个 `Rpc`、同一套协议），没有引入运行时、全局 registry/reaper，也没有改 wire 协议。
默认（Adaptive / server）路径的语义与签名保持不变；下面的固定 profile 只在显式 `client_only = true` 时启用。

### 固定限额（`src/rpc/client_limits.rs`）

| 维度 | strict（`client_only = true`）| 默认 |
| --- | --- | --- |
| actor 工作通道 | 8 | 无界 |
| actor 优先控制通道 | 4 | 无界 |
| 每轮处理的消息数 | 控制 4 / 工作 16 | 同 |
| actor 每轮最短时长 | 10ms（切片 5ms 轮询 stop）| 无（保持上游入站吞吐）|
| GET + PUT 活跃条目（依赖查询也算）| 4 | 无上限 |
| 每 target 每类 waiter（GET / PUT）| 4 | 无上限 |
| 结果 stream 通道 | 64 | 无界 |
| 显式 bootstrap 地址 | 8 | 原样 |
| 一次显式播种（SeedRouting）节点 | 8 | 原样 |
| 单次 PUT 目标节点（closest + extra）| 128 | 原样（沿用上游 256 断言）|
| 整个 PUT 生命周期（含等待 token 查询）| 15s | 无 |
| 单个 PUT 记录的不同错误码 | 8 | 无上限 |
| 单次 PUT 入队前 `extra_nodes` | 截断到 128 | 原样 |

上一笔补丁的查询/缓存/传输限额保持有效：查询 15s deadline、256 visited、128 closest/responders、64 响应、
64 Peers/响应、256 地址投票、每查询 inflight 512 / 主请求 256、缓存 64、socket inflight 512、
出站 burst 32 / 16 req·s⁻¹、50ms 写超时。50ms 只是空闲读等待上限，仍然**不是**入站限速。

### 构造与 bootstrap

- strict 构造在**创建线程之前**拒绝 `Config.bootstrap = None`，返回 `io::ErrorKind::InvalidInput`。
  这样就不会进入默认 DNS 解析路径。`Some(vec![])`（`no_bootstrap()`）合法，用于隔离 fixture。
- `DhtBuilder::bootstrap` 的 `ToSocketAddrs` 泛型保持原签名，但文档写明：解析发生在**调用方线程**上，
  可能阻塞在解析器上；需要可预测构造时间的调用方必须传已解析的 literal（如 `"1.2.3.4:6881"`），
  后端（Root）负责给已解析地址。
- bootstrap 列表在 `Rpc::new` 里截断到 8，`SeedRouting` 与 PUT 的 `extra_nodes` 在入队前截断。

### 队列、阻塞与关闭语义

- strict 节点的工作通道有界(8)，控制通道有界(4)；默认节点保持无界，行为不变。
- 所有入队都走非阻塞 `try_send`：工作队列满或 actor 已关闭时，`Dht::send` 立即以诚实结果收尾
  （GET 结果流直接结束；`ClosestNodes` 收到空列表；`MutableDetailed` 收到 `queried == 0` 的默认 outcome；
  PUT 收到 `PutQueryError::Busy` 或 `Cancelled`）。不再 panic，也不会阻塞 actor。
- 结果派发一律 `try_send`：慢速或已丢弃的消费者不会拖住 actor；strict 通道容量 64，写不进就丢。
- 每轮末尾清理（**仅 strict**）：最后一个结果接收者被丢弃后，对应 GET/PUT 尽快取消（`cancelled` 计数 +1）；
  PUT 被取消时，它自己登记、没有任何用户 waiter 的 token 查询会一并清理（与 PUT 的 tid 一起释放，
  不再占用 4 个槽位直到 15s deadline）；但**仍被 PUT 依赖**的 token 查询、以及本节点为自己 id 做的
  内部 bootstrap find_node 不会被当成孤儿。默认（Adaptive/server）profile 不做这一步：丢弃接收者不会
  缩短查询，结果仍会进缓存、影响 `dht_size_estimate`，与上游一致。
- `pace()`（每轮最短 10ms）同样**仅 strict** 启用：默认 profile 不额外限速，入站吞吐与上游一致
  （空闲时本来就阻塞在 50ms socket 读超时上）。
- 内部查询（`populate` / rebootstrap）被预算拒绝时不经过任何 sender，这种拒绝单独计数并合入
  `counters().rejected()`，避免把“路由表一直空”误认为“已经试过了”。
- `Drop`：最后一个 `Dht` 克隆释放时（`AtomicUsize` owner 计数，避免多线程同时 drop 都以为还有别的持有者），
  置 stop、等待线程结束并 join。actor 不会持有 `Arc<Shutdown>`，只持有 stop/finished 两个 `Arc<AtomicBool>`，
  因此既没有引用环，也不会自我保活。

### 新增 API（供 Root 后端）

只增了最小的 fallible 入口，旧无 `Result` 的 API 保持签名：

- `Dht::try_info() -> Result<Info, RequestError>`
- `Dht::try_get_peers(Id) -> Result<(GetIterator<Vec<SocketAddrV4>>, PeersStatus), RequestError>`
- `Dht::try_announce_peer(Id, Option<u16>) -> Result<Id, RequestError>`
- `AsyncDht::{try_info, try_get_peers, try_announce_peer, cancel}`（`AsyncDht::try_get_peers` 同理返回
  `(GetStream<Vec<SocketAddrV4>>, PeersStatus)`）
- `Dht::cancel(Id) -> Result<(), RequestError>`（走优先控制通道，ack 在清理之后）
- `Dht::shutdown_timeout(Duration) -> Result<(), RequestError>`
- `Dht::counters() -> ActorCounters`（固定计数快照：`active_queries` / `waiters` / `rejected` / `cancelled` / `closed`，不含 key/IP 等高基数标签）
- `RequestError { Busy, Closed, Query(PutError) }`、`ActorCounters`、`PeersStatus` 从 crate 根导出。
- `PutQueryError` 新增两个变体：`Busy`（客户端预算已满）与 `Cancelled`（查询被取消）。属于 API 增补。

`PeersStatus` 把“正常结束”与“被拒/被取消”分开，安全路径不再出现“空流到底是没有 peer 还是被限流”的歧义：

| `PeersStatus::recv()` | 含义 |
| --- | --- |
| `Ok(())` | 查询自行跑完（可能一个 peer 都没有）|
| `Err(Busy)` | 固定查询预算或该 target 的 waiter 名额已满，查询未创建 |
| `Err(Cancelled)` | 显式 `cancel`、最后一个接收者被丢弃，或 shutdown |
| `Err(Closed)` | actor 已不在（入队或应答失败）|

局限（诚实说明，不扩大框架）：strict 查询的 15s deadline 到期属于“自行结束”，因此“部分结果 + deadline 到期”
与“遍历完整但无结果”都表现为 `Ok(())`；同样的区分在 legacy 流 API 上根本不存在。

旧 API 的已知限制（未改签名，故只能这样收尾）：

- `info()` / `to_bootstrap()` 在 actor 已消失时仍会 panic（无法凭空构造 `Info`）。Root 后端必须用 `try_*`。
- `get_peers` / `get_immutable` / `get_mutable` / `find_node` / `get_closest_nodes` 无法报告“队列满/查询预算满”，
  只能给出诚实的空结果。
- `put` / `announce_peer` / `put_immutable` / `put_mutable` 会收到 `Busy` / `Cancelled` 错误而不是挂起或 panic。

`shutdown_timeout` 只在线程已结束（因此 socket 已关闭、端口可重新 bind）后返回 `Ok`；超时返回
`Err(RequestError::Busy)` 并**保留**线程句柄，后续调用或最后一次 `Drop` 继续回收同一线程，不会 detach，
也不会提前报成功。

### RPC 准入与 PUT

- `Rpc::admit_get` 统一处理 GET 准入：已有查询时返回现有响应（重复请求不重置原 deadline），
  strict 下活跃条目已满时返回 `Rejected`，不创建查询、不登记 sender。
- `Rpc::put` 先做准入再登记：strict 下按“是否**真正新建** token 查询”预留槽位——已有同 target 的查询
  （无论是否由本 PUT 创建）只算 1 个槽位，需要新建时才算 2 个；内部 token 查询若仍被拒绝，
  直接返回 `Busy` 而**不会**留下一个等不到 token 的 PUT。
- strict 下同 target 已有 PUT 时：**完全相同的请求**复用正在跑的查询（不新建、不重置 deadline，
  新 waiter 会收到它的结果）；**不同的请求**明确返回 `Busy`，不会覆盖旧 `PutQuery` 让它留下无人回收的 tid。
  mutable 的 301/302/CAS 诊断仍先按上游逻辑处理；用户用 matching CAS 主动覆盖时，旧查询的 tid 会被显式释放。
  默认 profile 完全保持上游行为。
- PUT 发送改用 `try_request`：被限流的候选进入有界 pending 集合，之后每次 poll 重试；
  不再产生未登记的假 tid，也不丢候选。整个 PUT（含等待 token 查询）受 15s deadline 约束，
  到期后清理 inflight 与 pending，并为已确认的存储返回真实 `PutOutcome` 或 `Timeout` 错误。
- `ping` 改为 best-effort `try_request`：被拒时不登记任何 inflight。
- 取消/终止会清 socket inflight：迭代查询的请求按“查询 scope”打标（`Id`），`cancel_get` 精确删除该
  查询的 inflight；PUT 清自己记录的 tid；两者都同时清 `get_senders` / `put_senders`。
- PUT 错误数组在 strict 下最多记录 8 种错误码，计数用饱和自增。

### 新增测试

共 **20** 个 `actor_bound_*` 用例：`src/dht/client_tests.rs` **17** 个 + `src/rpc/put_query.rs` **3** 个。
仅用 `127.0.0.1:0`、显式空或私有 bootstrap（黑洞 UDP socket 或本地 Testnet），等待都有界（≤10s），
不 sleep 15s，不静默跳过。

`src/dht/client_tests.rs`（17 个）：

- strict 构造拒绝 `bootstrap = None`，`no_bootstrap()` 可用；
- 工作队列打满后仍能 `cancel` 与 `shutdown_timeout`（控制通道 + 独立 stop 信号）；
- 活跃条目 ≤4、每 target waiter ≤4 且 `rejected` 增长；
- 慢消费者不阻塞 actor，`try_info` 仍及时返回；strict 下丢弃结果流后查询被取消；
- 默认 profile 正控：丢弃结果流后**不**取消，查询继续跑到自行结束（缓存/统计不被截断）；
- 丢弃 PUT waiter 时，PUT 与其无主 token 查询一起释放（黑洞 bootstrap 下 active 从 3 回到 1，
  只留受保护的内部 bootstrap 查询），不依赖本地 Testnet 的响应速度；
- PUT 复用已存在的同 target 查询：3 个活跃条目（含同 target GET）时新 PUT 仍被接纳到 4，
  证明预留按“真正新建的 GET 数”算（P2 正控）；
- 同 target 已有 PUT 时：相同请求被复用（不新建、不重置 deadline），不同请求被明确拒绕，
  活跃条目数不变（不覆盖旧 PutQuery）；
- `try_get_peers` 的终止状态：预算拒绝→`Busy`、显式 `cancel`→`Cancelled`、自行结束→`Ok(())` 且流为空；
- 多克隆关闭：中途丢弃克隆不停机，最后一个 drop 收尾（`closed` 为真）；
- 十次启动/关闭；关闭后 `try_*` 返回错误不 panic；关闭后端口可重新 bind（证明 fd 已释放）；
- strict actor 不会把事件交给全局 tracing 收集器，默认节点仍会（同一测试内的正/负控）；
- 真实 `Testnet::builder(3)` 上 strict 客户端的显式端口 announce + get_peers 正控（PUT 依赖查询必须被保留，否则 announce 会超时）。

`src/rpc/put_query.rs`（3 个）：PUT 限流候选补额度后真实重发、deadline 到期不挂起、错误码数组上限。

### 日志隐私（strict）

- strict actor 的全部运行（包括 `Rpc::new`、socket 构建、查询/响应处理、取消与退出）都在本线程的
  一个静默 subscriber（`lifecycle::SilentSubscriber`）下执行，所以 KRPC 原文、target 与地址不会被进程级
  收集器看到。只换线程局部 dispatcher，不新增依赖、不加日志框架；默认（Adaptive/server）节点保持上游日志。
- `SilentSubscriber` 上报 `Interest::sometimes()`、`enabled() == false`，保留中性的 callsite interest，同时拒绝该 actor 的事件；不对其他 dispatcher 的日志作永久缓存假设。
- 计数快照不变（`active_queries` / `waiters` / `rejected` / `cancelled` / `closed`），无 key/IP/高基数标签。
- 自检：`actor_bound_strict_actor_stays_out_of_the_global_collector` 安装一个按线程计数的全局 subscriber，
  断言 strict actor 线程 0 条事件、默认 actor 线程 >0 条（若安装失败直接失败，不静默跳过）。
  该用例同时守住了上面那个“strict 先日志、默认节点仍能记”的顺序。

### 验证与本阶段限制

- 父代理已完成 default/node-only 构建、all-targets/all-features Clippy 零警告与格式检查；20 个新增 actor 用例全部通过。完整库运行是 **130 passed / 1 failed**；唯一失败是旧 CAS fixture 未标记新增的 `started` 状态，补齐该测试初始化后单独重跑 **1 passed**。没有伪造单次“131 全绿”输出，也未为测试观测修正重复跑已过的 130 项。
- 原始编译错误、快照误用导致的测试失败、CAS fixture 失败与修正日志均保存在 `docs/evidence/connectivity/actor-lifecycle/`。独立最终复核为 `ACCEPT_ACTOR_LIFECYCLE_SCOPED`；这不是 D0 整体或 Mesh 运行时验收。
- 每个查询 15s deadline 到期被视为“自行结束”，因此 `PeersStatus::recv() == Ok(())` 仍可能是部分结果；
  若后端需要区分 deadline，现在是表达不了的（没为此新增框架）。
- strict 的 10ms 最短轮与 16 条/轮的工作上限未做吞吐基准；默认 profile 现已不额外限速，未重新测量。
- 出站 burst 32 / 16 req·s⁻¹ 与 50ms 写超时沿用上一笔补丁，未重新测量。
- 单个 strict 查询仍可占满较多 socket inflight 预算；actor 阶段的准入只限制“条目数”，没有按协议类型分配预算。
- `Rpc::request` 这个公开的 legacy 入口仍会返回未登记的 tid（文档已写明），crate 内已无调用者。

## 第四笔补丁（本阶段）：停止后受理的工作消息排空

### 缺陷

`run_actor`（`src/dht/lifecycle.rs`）退出时只调 `Actor::shutdown()`，它清的是**已受理**查询的
`get_senders`/`put_senders`；工作队列里还没被任何一轮取走的消息无人清理。同时 `try_send_work`
（`src/dht.rs`）不读停止标志，停止之后仍会把新 GET 排进队列。

### 影响

停止后（或停止前一瞬）受理的 GET 永远结束不了：它的响应通道由该消息持有，而 flume 0.12 的队列内容
随共享块存活、不随 `recv` 侧关闭而 drop，队列又被任意存活的 `Dht` handle 保活。于是阻塞的
`GetIterator` 永不返回，调用方线程卡在“读 peer 流”里，退出流程（以及任何 join/关闭预算）跟着超时；
产品侧无法自救，`GetIterator` 没有超时入口，deadline 在 crate 内部。

### 修复（两处，缺一不可）

| 文件 | 改动 |
| --- | --- |
| `src/dht/lifecycle.rs` | 新增 `Shutdown::is_stopping()`；`run_actor` 在 `actor.shutdown()` 之后排空两个队列：work 逐条 `reject(message, false)`（回复 `Closed`），control 直接 drop（各自的响应通道随之关闭）。 |
| `src/dht.rs` | `try_send_work` 在停止标志置位后拒绝新工作：`drop(message)` + `RequestError::Closed`。 |

只做第一处会漏掉“停止前一瞬已入队”的那条；只做第二处会漏掉“排空之后到 receiver drop 之间”的窗口。
排空只回答“不会被处理”，不伪造成功：GET 的 `PeersStatus` 是 `Closed`，PUT 是 `Cancelled`（沿用第二笔的语义）。
`send`（deprecated 的 legacy 入口）仍是上游语义，未改。

### 新增测试

`src/dht/client_tests.rs::actor_bound_stop_refuses_later_work_and_drains_what_was_queued`：只用 loopback、
空 bootstrap，无网络。用既有 `ControlMessage::Stall` 关掉工作受理，使一条 `try_get_peers` 先被受理再停住，
随后 `request_stop()`。断言三点：停止后的 `try_get_peers` 返回 `Closed`；停止前入队的那条 `PeersStatus`
在 2s 内回复 `Closed`；其 peer 流在 2s 内自行结束（不阻塞）。反证：撤掉两处修复，用例在第一条断言失败
（0.10s）；只保留 `try_send_work` 的守卫（不做排空），用例在 peer 流/状态断言处失败（2.05s）。

### 验证

- `cargo test`（本包）：**140 passed / 0 failed**，doc-test 4 passed / 2 ignored。
- `cargo test -p mesh-lab --lib --features connectivity-dht,connectivity-mapping,isolated-kernel-fixture connectivity::dht`：**4 passed / 0 failed**。
- 现场定位与 5/5 复现记录：`docs/evidence/connectivity/dht-close-instrumented/001/`。

### 上游状态

未提交。上游 8.0.1 没有等价行为；这是产品侧的阻塞缺陷，无法在下游绕过。

## 已知限制

- 升级路径由单调时钟驱动。测试通过回溯刷新时间验证真实维护路径；若平台无法表示回溯后的 `Instant`，用例明确失败，不静默跳过。
- `Config` 新增公开字段属于 API 增补；`Config` 结构体字面量若未使用 `..Default::default()`，调用方需要补一个字段。

## 状态

- 第一笔补丁（client-only 开关）、第二笔补丁（查询/缓存/传输硬限额）、第三笔补丁（actor/RPC/PUT/取消/退出）
  与第四笔补丁（停止后队列排空）都只存在于本仓库的 vendored 副本中。
- 上游 PR：**尚未提交**。
- 编译与测试：第一笔补丁的 8 个新用例、独立 loopback-only 网络 namespace 中的全部 92 个库测试、
  `cargo clippy --all-targets --all-features --locked --offline -- -D warnings` 此前均已通过，
  见 `docs/evidence/connectivity/client-only/`。第二笔补丁已通过 19 个新增/111 个全部库用例及 Clippy，
  见 `docs/evidence/connectivity/query-bounds/`。
- 第三笔补丁经过一轮独立复核（`REQUEST_CHANGES`），本版已按其 P1（丢弃 PUT 后无主 token 查询未回收）、
  P2（PUT 槽位预留过度）、P3/L1（默认 profile 被 `prune`/`pace` 改了语义与吞吐）、
  L2（`try_get_peers` 无法区分“无 peer”与“被限流”）、N1–N4 以及 strict 日志隐私要求修正。
  父代理已完成上述构建、Clippy 和 20 个新增用例，全部库的覆盖证据为 130 + 修正后单例 1，不是单次 131 全绿；见 `docs/evidence/connectivity/actor-lifecycle/`。
- Mesh 运行时：**尚未接入**。根 workspace 已 `exclude` 本包，目前 Mesh 尚无 mainline 依赖；后续 D3 才将经审核的包作为可选依赖接入。
- 退出条件：一旦上游发布等价能力（例如官方提供显式的 client-only / 禁止自适应升级的配置），
  删除本目录，恢复对上游 crate 的普通依赖，并移除本文件。

## 增量：KRPC 解码的 fuzz 可见性入口

动机：socket 收到的每个 KRPC 数据报都经 `Message::from_bytes` 解析（含 peer/node 记录），
但它是 crate 私有类型上的方法，仓库外的 `fuzz/` 无法调用，既有 fuzz 覆盖不含该路径。

- `src/lib.rs`：新增 `#[doc(hidden)] pub fn decode_krpc(&[u8]) -> Result<(), errors::DecodeMessageError>`，
  只调用既有 `common::messages::Message::from_bytes` 并丢弃结果。
- `src/lib.rs`：`errors` 模块新增 `pub use super::common::DecodeMessageError`，让调用方能命名错误。

不新增解析、不改校验、不改 socket 行为；复用同一解析函数，因此 fuzz 命中即为线上路径的问题。
该入口仅服务 `fuzz/fuzz_targets/dht_record.rs`，不是稳定 API。

## 增量：KRPC 解码结果的测试可见性

动机：fixture（`apps/mesh-lab/src/connectivity/native_isolated_dht_tests.rs`）要离线证明自己造的数据报
真的会被客户端解码成 `get_peers` 回复，否则只能靠真实窗口一次次试错。既有 `decode_krpc` 只返回
`Result<(), _>`，看不到解码出的变体。

- `src/common/messages.rs`：`pub(crate) struct Message` → `pub struct Message`（仅可见性，无行为变化）。
- `src/lib.rs`：`rpc::messages` 的再导出追加 `Message`、`ResponseSpecific`。

不新增解析、不改校验、不改 socket 行为；目的仅是让仓库内测试能断言“字节 → 变体”这一事实。
