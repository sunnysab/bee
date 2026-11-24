# 开发与测试

## 代码结构

| 路径 | 职责 |
| --- | --- |
| [crates/mesh-wire](../crates/mesh-wire) | 报文分流、编解码和格式校验 |
| [crates/mesh-core](../crates/mesh-core) | 身份、握手、会话、逐跳认证、标签转发和管理状态 |
| [crates/mesh-path](../crates/mesh-path) | 路径安装、租约和路径选择，不直接操作 socket |
| [apps/mesh-lab](../apps/mesh-lab) | 成员和访客命令、Tokio 运行时、网络传输和 Linux TUN |

修改线上格式前先读[协议](protocol.md)。修改运行时或运维行为时，同时核对[运维说明](operations.md)中的状态、权限和关闭语义。

## 本地检查

在 Linux 上安装 Rust 1.99 或更新版本及 `rustfmt`、`clippy`，从仓库根目录执行：

```bash
bash scripts/check.sh
```

脚本依次检查格式、编译、Clippy 和默认功能测试。`Cargo.lock` 固定依赖；首次构建需要下载尚无本地缓存的依赖。CI 另行检查[可选功能组合](../.github/workflows/rust.yml)，并在独立网络命名空间中运行全功能测试。默认检查不运行需要显式许可的 Native 实验。

[集成测试工具](../mesh-lab/README.md)和[模糊测试](../fuzz/README.md)独立于成员运行入口。针对网络、设备和网关的测试只应在有权限的专用环境运行。日志和临时输出保存在本地，不随代码提交。
