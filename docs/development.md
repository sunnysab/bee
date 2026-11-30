# 开发与测试

## 代码结构

| 路径 | 职责 |
| --- | --- |
| [crates/bee-wire](../crates/bee-wire) | 报文分流、编解码和格式校验 |
| [crates/bee-core](../crates/bee-core) | 身份、握手、会话、逐跳认证、标签转发和管理状态 |
| [crates/bee-path](../crates/bee-path) | 路径安装、租约和路径选择，不直接操作 socket |
| [crates/bee-node](../crates/bee-node) | 成员运行时、Tokio executor、网络传输和 Linux TUN |
| [crates/bee-cli](../crates/bee-cli) | 命令行解析、子命令分发和 `--version` 输出 |

改线上格式前先读[协议与兼容性](protocol.md)和[协议编码与认证域](protocol-encoding.md)。改运行时或运维行为时，同时核对[运行、持久状态与恢复](operations.md)中的状态、权限和关闭语义。既有 wire 字节、签名域、文件格式和旧状态兼容不能顺手改动：这些改动会让已部署节点无法互通或无法加载既有状态。

## 构建与检查

在 Linux 上安装 Rust 1.99 或更新版本及 `rustfmt`、`clippy`，从仓库根目录执行：

```bash
bash scripts/check.sh
```

脚本检查格式、默认与全 feature 的所有构建目标（含 `clippy -D warnings`）、`bee-cli --no-default-features` 的 Clippy、独立 fuzz workspace 的编译和 shell 入口的语法。它运行默认与全 feature 的 CLI 测试、协议 crate 测试、`bee-node` 默认测试、需要 `lab` 的测试目标和全 feature 集成测试。最后构建默认连通性功能的 release `bee`，确认顶层帮助不列实验命令，且实验入口退出码为 2。`Cargo.lock` 固定依赖，首次构建需要下载本地尚无缓存的依赖。脚本不运行需要自有 user/network namespace、TUN 或真实主机/公网对端的用例。

CI 另行检查[可选功能组合](../.github/workflows/rust.yml)（`connectivity`、`connectivity-dht`、`connectivity-mapping`、`isolated-kernel-fixture` 等组合），并在一份独立的 loopback 网络命名空间里跑全功能测试；这些任务不执行需要授权的真实主机或公网实验。

`lab` 不属于默认构建。`single-path-baseline`、`network-fixture`、`native-udp-probe` 示例及 `recovery` 集成测试需要显式启用 `lab`；`dht-private-lab` 还需要 `connectivity-dht`。`device-joint` 单独要求 `isolated-kernel-fixture`，fuzz workspace 则为 `bee-node` 启用 `fuzzing`。

## 测试分层

| 层次 | 位置 | 说明 |
| --- | --- | --- |
| 单元、属性与固定向量 | 各 crate 的 `tests` 与 `#[cfg(test)]` | 编解码、签名域、重放窗口、路径状态机回归 |
| CLI 行为 | [crates/bee-cli/tests](../crates/bee-cli/tests) | 帮助与版本的前置退出、退出码、一次性命令的输出完整性、加入与改写的原子性 |
| 隔离集成测试 | `unshare` 创建的 user/network namespace | 真实 socket、命名空间内路由和进程协作 |
| 双机数据面 | [scripts/dual-host-join.py](../scripts/dual-host-join.py) | 自建 user/network namespace 内两个成员的两条 provisioning 路径、认证后双栈 TCP/UDP 往返、`show`／`stats`、SIGKILL 后对端发现与同 state 恢复 |
| 公网连通性后端 | `crates/bee-node/src/connectivity/` | STUN 观察、网关映射（PCP／NAT-PMP／UPnP）、私有与公网 DHT 发现、Punch 协调；默认 feature 已启用 |
| 集成工具 | [scripts/harness/README.md](../scripts/harness/README.md) | NAT、直连、中继、故障切换和观测工具 |
| 模糊测试 | [fuzz/README.md](../fuzz/README.md) | 报文编解码和状态机的定向输入 |
| 多机验证 | 见[成员连通性](member-connectivity.md#多机直连验证) | 多台真实主机上的路径与业务回显，需要物理网络和对端配合 |

最窄的本地入口（权限与隔离要求见各脚本）：

```bash
cargo build -p bee-cli --locked
target/debug/bee --help     # 生产命令与全局选项
target/debug/bee --version  # 版本、构建期提交和 tracked 改动状态

# 单独构建测试二进制，不要把它当作发布材料。
cargo build -p bee-cli --features lab --locked
target/debug/bee direct -h  # 单个实验场景的帮助
target/debug/bee direct     # 只使用 loopback，不创建 TUN，不改路由
python3 -B scripts/member-daemon-check.py --run --binary target/debug/bee
python3 -B scripts/dual-host-join.py --run --binary target/debug/bee --output <dir>
```

不带参数时只显示顶层帮助。`-h`/`--help` 支持当前构建的子命令与场景，帮助先于配置读取、权限检查和 socket 创建；未知子命令带 `--help` 仍以 2 退出。`--features lab` 才编入 `direct` 等实验场景、`all` 和 `fixture`；上面的隔离脚本使用 `fixture` 生成测试材料。要执行全部本机 loopback 场景，运行 `cargo run -p bee-cli --features lab --locked -- all`；这些场景不测试 NAT 穿越或 TUN。

有网络参与的脚本都要显式 `--run`／`--execute`，否则只报错退出；它们自建 user/network namespace，不修改宿主路由。宿主 TUN 入口另需 `/dev/net/tun` 与 `CAP_NET_ADMIN`，并以 root 启动。

`lab` 构建的全局 `--json` 只用于 `bee --json <scenario>` 或 `bee --json all`，必须放在场景名称前，不能和顶层 `--help` 或 `--version` 组合。生产命令 `bee stats --json` 和 `bee bench --json` 的子命令选项不受影响，见各自的 `--help`。

`--version` 和 `--json` 场景结果共用 `build.rs` 在编译期写入的标识：包版本、`rustc --version` 输出、提交号以及 tracked 文件是否有改动。运行时不再执行 `git`，所以换工作目录、清空 `PATH` 或有源码无 `.git` 都不影响这一行；构建时取不到的字段为空，`--version` 会写明没有可识别的构建期 Git 来源，场景 JSON 中的 `commit`/`source_dirty` 相应为 `null`。dirty 状态只记录“有无 tracked 改动”，不记录文件名或内容哈希。

源码归档没有自己的 Git 仓库时不会借用外层仓库的提交号。普通检出和 worktree 都由 Git 报告引用与索引的位置；构建脚本根据这些元数据和已跟踪的文件判断何时刷新版本信息，不递归扫描目录。非常规的引用更新如果没有修改任何已监视文件，Cargo 可能沿用之前的构建标识。

涉及网络、设备和网关的测试只能在有权限的专用环境运行，并在自有 namespace 或隔离主机内配置地址、路由和网关，不影响宿主网络。固定向量、属性测试和 loopback 结果只说明本实现的格式与状态机回归，不能外推为与独立实现互通或任意网络环境下可用。

日志、抓包、临时输出和实验记录放在 `.artifacts/` 或 `.tmp/`，不随代码提交。可重复运行的检查脚本和固定测试输入可以提交。
