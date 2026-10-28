# mainline 本地补丁：严格只读客户端（client-only）

## 来源与版本

- crate：`mainline` **8.0.1**（`https://github.com/pubky/mainline`），许可证 **MIT**。
- 本目录是官方发布包（crates.io 打包内容）的完整复制，未删除、未重写任何其他文件。
- 官方包校验：`SHA256 = 43e632c9dd114af78fdccb1169f01b89ccc10590df11e55f07cc56c857537de6`，
  已与 sparse index 中登记的 checksum 核对一致。
- 本补丁只是在该副本上做最小改动；上游源码与协议实现均未改写。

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

### 本阶段明确未覆盖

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

## 已知限制

- 升级路径由单调时钟驱动。测试通过回溯刷新时间验证真实维护路径；若平台无法表示回溯后的 `Instant`，用例明确失败，不静默跳过。
- `Config` 新增公开字段属于 API 增补；`Config` 结构体字面量若未使用 `..Default::default()`，调用方需要补一个字段。

## 状态

- 第一笔补丁（client-only 开关）与第二笔补丁（查询/缓存/传输硬限额）都只存在于本仓库的 vendored 副本中。
- 上游 PR：**尚未提交**。
- 编译与测试：第一笔补丁的 8 个新用例、独立 loopback-only 网络 namespace 中的全部 92 个库测试、
  `cargo clippy --all-targets --all-features --locked --offline -- -D warnings` 此前均已通过，
  见 `docs/evidence/connectivity/client-only/`。第二笔补丁已通过 19 个新增/111 个全部库用例及 Clippy，见 `docs/evidence/connectivity/query-bounds/`；整体资源 Gate 仍待 actor/取消/退出收口。
- Mesh 运行时：**尚未接入**。根 workspace 已 `exclude` 本包，目前 Mesh 尚无 mainline 依赖；后续 D3 才将经审核的包作为可选依赖接入。
- 退出条件：一旦上游发布等价能力（例如官方提供显式的 client-only / 禁止自适应升级的配置），
  删除本目录，恢复对上游 crate 的普通依赖，并移除本文件。
