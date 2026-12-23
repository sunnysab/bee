# 参与开发

请确认你有权按[目标文件适用的许可](README.md#许可)提交贡献。引入第三方代码时保留原始版权和许可声明，并说明来源与改动。

Bee 使用 Rust 编写，公开文档为中文，提交标题和正文统一使用英文的 Conventional Commits 格式。

## 环境

- Rust 1.100.0（见 `rust-toolchain.toml`），最低支持 Rust 1.99。
- Linux 下的完整检查需要 `rustfmt`、`clippy`、Bash、Python 3、`iproute2` 和 `nftables`。真实 TUN、跨网或隔离命名空间用例还需要 `/dev/net/tun`、`sudo` 和相应网络权限。Windows 构建与交叉打包见[打包说明](packaging/README.md)。

## 本地检查

从仓库根目录开始。修改某个 crate 时先运行对应检查，以下命令不需要管理员权限：

```bash
cargo check --locked -p bee-cli
cargo test --locked -p bee --doc
cargo test --locked -p bee-path
```

库的依赖方向和对外接口见[开发指南](docs/development.md#依赖方向与维护边界)。修改 CLI 后按 [README](README.md#本机双成员演示) 验证普通用户流程。只改文档时先核对命令、链接与适用平台，不需要运行涉及宿主网络的实验。

仓库使用 `pre-commit` 在提交前检查暂存改动。首次检出需要 `pre-commit`；Apiary 检查还需要 Node.js、pnpm 和 `protoc`，并在 `apps/apiary` 安装依赖。Rust 改动运行相关 workspace 的 `cargo fmt --check` 和 Clippy（vendor 运行 `cargo check`），Apiary 或控制协议改动运行类型检查和测试，文档、Python/shell 语法和发布版本按各自规则检查：

```bash
uv tool install 'pre-commit==4.5.1'
pre-commit install --install-hooks
pnpm --dir apps/apiary install --frozen-lockfile
```

hook 读取暂存内容，不自动改写业务文件，按改动范围运行对应检查（`docs-policy`、`rust-checks`、`apiary-checks`、`syntax-checks`、`version-sync`）。`git commit --no-verify` 跳过全部 hook，`SKIP=docs-policy git commit` 跳过指定项；本地 hook 可以被跳过，不替代上面的完整检查。需要重跑全部 hook 时执行 `pre-commit run --all-files`。

完整检查需要 Linux 和可非交互执行的 `sudo -n unshare --net`；它只在新命名空间中启用回环，随后以原用户运行测试。环境不支持时可用 `BEE_SKIP_ISOLATED=1 bash scripts/check.sh` 执行其他部分，提交时注明跳过项。具备条件时执行：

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
