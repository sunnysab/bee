# 参与开发

Bee 使用 Rust 编写，公开文档为中文，提交标题和正文统一使用英文的 Conventional Commits 格式。

## 环境

- Rust 1.100.0（见 `rust-toolchain.toml`），最低支持 Rust 1.99。
- Linux 下的完整检查需要 `rustfmt`、`clippy`、Bash、Python 3、`iproute2` 和 `nftables`。真实 TUN、跨网或隔离命名空间用例还需要 `/dev/net/tun`、`sudo` 和相应网络权限。Windows 构建与交叉打包见[打包说明](packaging/README.md)。

## 本地检查

从仓库根目录运行：

```bash
bash scripts/check.sh
```

检查覆盖格式、Clippy、默认和全 feature 测试、裁剪默认 feature 的 CLI、独立 fuzz workspace、shell 语法、发布版本一致性和生产 CLI 命令表。当前 CI 还运行 Rust 1.99 的最低支持版本检查和隔离 loopback 测试。

需要真实 TUN、跨 network namespace 或真实网关的用例默认带 `#[ignore]`，按[开发与测试](docs/development.md)中的对应实验脚本显式执行；CI 不运行这些用例。修改协议、持久格式、错误码、配置或用户可见行为时，同步更新相关文档和测试。不要提交临时日志、抓包、身份、票据或私有配置。

## 提交与合并

- 提交信息使用英文 Conventional Commits，例如 `fix(node): retry the dynamic dns port pair`。
- 一个提交聚焦一个逻辑改动，包含实现、必要文档和受影响的测试。
- 修改公开 API、wire 编码或发布版本前先阅读[开发与测试](docs/development.md)和对应 ADR。
- 安全问题遵循 [SECURITY.md](SECURITY.md)，不要在公开 issue 中披露。
