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

## 改动内容（仅 4 个源码文件）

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

## 已知限制

- 升级路径由单调时钟驱动。测试通过回溯刷新时间验证真实维护路径；若平台无法表示回溯后的 `Instant`，用例明确失败，不静默跳过。
- `Config` 新增公开字段属于 API 增补；`Config` 结构体字面量若未使用 `..Default::default()`，调用方需要补一个字段。

## 状态

- 上游 PR：**尚未提交**。本补丁只存在于本仓库的 vendored 副本中。
- 编译与测试：主代理已运行新增 8 用例、独立 loopback-only 网络 namespace 中的全部 92 个库测试、`cargo clippy --all-targets --all-features --locked --offline -- -D warnings`，均通过；初次编译错误及修正后输出分别保留，见 `docs/evidence/connectivity/client-only/`。
- Mesh 运行时：**尚未接入**。根 workspace 已 `exclude` 本包，目前 Mesh 尚无 mainline 依赖；后续 D3 才将经审核的包作为可选依赖接入。
- 退出条件：一旦上游发布等价能力（例如官方提供显式的 client-only / 禁止自适应升级的配置），
  删除本目录，恢复对上游 crate 的普通依赖，并移除本文件。
