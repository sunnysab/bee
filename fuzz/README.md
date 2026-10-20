# 协议边界模糊测试

这是独立于根 workspace 的 cargo-fuzz 项目，依赖由 `fuzz/Cargo.lock` 固定。

| target | 验证范围 |
|---|---|
| `wire` | DATA、MCK1、借用式 MCTL Envelope、默认/带已知事务的分流；任意输入不 panic |
| `control` | 17种Payload直接解析与canonical roundtrip；真实Ed25519签名Envelope及原字节转发 |

`control` 使用公开ACK测试向量的公钥作为唯一测试Allowlist，完整签名seed能进入验签成功分支；不使用生产身份或秘密。未知可选TLV可以从本地Payload结构丢弃，但中继必须转发原始SignedBody，fuzz会检查转发只修改HopLimit。

## 覆盖引导运行

需要有地址消毒器支持的nightly、cargo-fuzz；生成语料放临时目录，避免把campaign自动生成文件混入提交：

```bash
cargo +nightly install cargo-fuzz --locked
mkdir -p /tmp/bee-wire-corpus /tmp/bee-control-corpus
cp fuzz/corpus/wire/* /tmp/bee-wire-corpus/
cp fuzz/corpus/control/* /tmp/bee-control-corpus/
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run wire /tmp/bee-wire-corpus -- -runs=20000 -max_len=4096
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run control /tmp/bee-control-corpus -- -runs=20000 -max_len=4096
```

应检查日志实际包含覆盖率计数与PC表。发现crash时保留 `fuzz/artifacts/<target>/` 的输入，再归约并补回归测试；不能删掉crash后宣称通过。20,000次属于短程覆盖引导回归，不是充分的长期安全审计。

## 构建和 lint

```bash
cargo +nightly fmt --manifest-path fuzz/Cargo.toml -- --check
cargo +nightly check --manifest-path fuzz/Cargo.toml --locked
cargo +nightly clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
```

直接普通构建后二进制能运行，不代表插桩成功；不能把无覆盖的smoke当作覆盖引导campaign。历史smoke证据保留在 `../docs/e4-results.md`，与本轮新协议证据分开。
