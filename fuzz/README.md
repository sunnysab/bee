# 模糊测试

`fuzz/` 是独立的 cargo-fuzz 工程，依赖版本由本目录的 `Cargo.lock` 固定。`fuzz_targets/` 包含协议编解码、状态恢复、路径调度和网络输入解析的测试入口；`corpus/` 保存随源码维护的固定种子。

在 Linux 上准备带 ASan 支持的 nightly 和 `cargo-fuzz`，可从仓库根目录检查现有目标：

```bash
cargo +nightly fuzz list
cargo +nightly check --manifest-path fuzz/Cargo.toml --locked
```

运行时使用独立的本地语料目录，避免把新增语料、日志和崩溃样本提交到 Git。`fuzz/artifacts/` 保存失败样本，不应把删除样本当作修复。模糊测试不验证真实网络可用性或部署安全。
