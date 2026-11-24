# 开发与测试

## 代码结构

| 路径 | 职责 |
| --- | --- |
| [crates/mesh-wire](../crates/mesh-wire) | 报文分流、编解码和格式校验 |
| [crates/mesh-core](../crates/mesh-core) | 身份、握手、会话、逐跳认证、标签转发和管理状态 |
| [crates/mesh-path](../crates/mesh-path) | 路径安装、租约和路径选择，不直接操作 socket |
| [apps/mesh-lab](../apps/mesh-lab) | 成员和访客命令、Tokio 运行时、网络传输和 Linux TUN |

改线上格式前先读[协议与兼容性](protocol.md)和[协议编码与认证域](protocol-encoding.md)。改运行时或运维行为时，同时核对[运行、持久状态与恢复](operations.md)中的状态、权限和关闭语义。既有 wire 字节、签名域、文件格式和旧状态兼容不能顺手改动：这些改动会让已部署节点无法互通或无法加载既有状态。

## 构建与检查

在 Linux 上安装 Rust 1.99 或更新版本及 `rustfmt`、`clippy`，从仓库根目录执行：

```bash
bash scripts/check.sh
```

脚本依次检查格式、编译、Clippy 和默认功能测试。`Cargo.lock` 固定依赖，首次构建需要下载本地尚无缓存的依赖。CI 另行检查[可选功能组合](../.github/workflows/rust.yml)，并在独立网络命名空间中运行全功能测试。默认检查不运行需要显式执行许可的原生网络用例。

## 测试分层

| 层次 | 位置 | 说明 |
| --- | --- | --- |
| 单元、属性与固定向量 | 各 crate 的 `tests` 与 `#[cfg(test)]` | 编解码、签名域、重放窗口、路径状态机回归 |
| 隔离集成测试 | `unshare` 创建的 user/network namespace | 真实 socket、命名空间内路由和进程协作 |
| 集成工具 | [mesh-lab/README.md](../mesh-lab/README.md) | NAT、直连、中继、故障切换和观测工具 |
| 模糊测试 | [fuzz/README.md](../fuzz/README.md) | 报文编解码和状态机的定向输入 |
| 多机验证 | 见[成员连通性](member-connectivity.md#多机直连验证) | 多台真实主机上的路径与业务回显，需要物理网络和对端配合 |

最窄的本地入口：

```bash
cargo build -p mesh-lab --locked
target/debug/mesh-lab direct        # 只使用 loopback，不创建 TUN，不改路由
```

涉及网络、设备和网关的测试只能在有权限的专用环境运行，并在自有 namespace 或隔离主机内配置地址、路由和网关，不影响宿主网络。固定向量、属性测试和 loopback 结果只说明本实现的格式与状态机回归，不能外推为互通或部署许可。

日志、抓包、临时输出和实验记录放在 `.artifacts/` 或 `.tmp/`，不随代码提交。可重复运行的检查脚本和固定测试输入可以提交。
