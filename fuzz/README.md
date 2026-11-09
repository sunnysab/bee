# 协议边界模糊测试

这是独立于根 workspace 的 cargo-fuzz 项目，依赖由 `fuzz/Cargo.lock` 固定。

| target | 验证范围 |
|---|---|
| `wire` | DATA、MCK1、借用式 MCTL Envelope、默认/带已知事务的分流；任意输入不 panic |
| `control` | 有界Payload直接解析与canonical roundtrip（含M8 Management承载）；真实Ed25519签名Envelope及原字节转发 |
| `management` | M8O1/M8C1/M8A1解析、M8L1/M8I2恢复；原输入及有界结构变异，公钥fixture/零签名不冒充授权成功 |
| `autonomy` | MTK1/M5R1解析、规范roundtrip、固定测试Authority/Subject签名验证、拓扑重放及容量边界 |
| `fragment` | Overlay分片头/边界/任意输入，不绕E2E验证 |
| `hop` | 固定Label入站验证、任意输入不panic、无效MAC大Counter不移动窗口、有效MAC与重复拒绝 |
| `multipath` | READY 视图驱动的多路径 Manager、聚合调度与容量边界；不执行真实 I/O |
| `mapping_wire` | PCP、NAT-PMP响应与UPnP（SSDP搜索响应、设备描述、IGD SOAP）响应解析；任意字节不panic、不超时 |
| `dht_record` | Mainline KRPC响应（含peer/node记录）、20字节lookup key与MDS1 100B发现记录解码；任意字节不panic、不超时 |
| `ip_bridge` | 直接编译成员 Bridge 的同一份私有 TCP/UDP/ICMP 解析源码；任意字节、双栈正控与畸形长度、端口、头部、ICMP code/引用边界；不执行网络、TUN 或权限验收 |

`ip_bridge` 通过 `#[path]` 编译 `apps/mesh-lab/src/service/bridge/flow.rs`，没有复制解析逻辑，也不为 fuzz 新增 SDK 导出。原公开 `tcp_flow` 只转调同一私有实现，Bridge 的收、发及排队重验使用该模块的 `ip_flow`。每次输入同时尝试原始字节与带有界输入载荷的双栈 TCP、UDP、echo 和允许的 ICMP error，检查提取字段、UDP 精确长度、TCP 基础头及被截断的 ICMP 引用。合成正控不带有效校验和，不能据此声称内核接收、认证、成员 ACL 或地址归属检查通过。

`mapping_wire` 与 `dht_record` 覆盖适配层真正解析网络字节的入口，而不是只覆盖 core 协议：
前者调用 `portmapper::wire::{PcpResponse, NatPmpResponse}`、`igd_next::fuzzing::*`，
后者调用 `mainline::decode_krpc`、`mainline::Id::from_bytes` 与
`mesh_lab::connectivity::fuzzing::{decode_discovery_record, derive_discovery_key}`。
这些是 vendored 解码函数上的 `#[doc(hidden)]` 可见性入口（只加导出，不改解析与校验，
见各 vendored 目录的 `PATCHES.md`）；入口不复制解析逻辑，因此命中即为线上解码路径的问题。
`fuzz/artifacts/<target>/` 里的输入是实际触发的崩溃样本，回归测试与修复判定不以删除样本为通过。

`control` 使用公开ACK测试向量的公钥作为唯一测试Allowlist，完整签名seed能进入验签成功分支；不使用生产身份或秘密。未知可选TLV可以从本地Payload结构丢弃，但中继必须转发原始SignedBody，fuzz会检查转发只修改HopLimit。

## 覆盖引导运行

需要有地址消毒器支持的nightly、cargo-fuzz；生成语料放临时目录，避免把campaign自动生成文件混入提交：

```bash
cargo +nightly install cargo-fuzz --locked
mkdir -p /tmp/bee-wire-corpus /tmp/bee-control-corpus /tmp/bee-hop-corpus
cp fuzz/corpus/wire/* /tmp/bee-wire-corpus/
cp fuzz/corpus/control/* /tmp/bee-control-corpus/
cp fuzz/corpus/wire/data_header.bin /tmp/bee-hop-corpus/
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run wire /tmp/bee-wire-corpus -- -runs=20000 -max_len=4096
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run control /tmp/bee-control-corpus -- -runs=20000 -max_len=4096
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run hop /tmp/bee-hop-corpus -- -runs=20000 -max_len=4096
mkdir -p /tmp/bee-mapping-wire-corpus /tmp/bee-dht-record-corpus
cp fuzz/corpus/mapping_wire/* /tmp/bee-mapping-wire-corpus/
cp fuzz/corpus/dht_record/* /tmp/bee-dht-record-corpus/
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run mapping_wire /tmp/bee-mapping-wire-corpus -- -runs=20000 -max_len=4096
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run dht_record /tmp/bee-dht-record-corpus -- -runs=20000 -max_len=4096
mkdir -p /tmp/bee-ip-bridge-corpus
CARGO_TARGET_DIR=/tmp/bee-fuzz cargo +nightly fuzz run ip_bridge /tmp/bee-ip-bridge-corpus -- -runs=20000 -max_len=4096 -timeout=300
```

应检查日志实际包含覆盖率计数与PC表。发现crash时保留 `fuzz/artifacts/<target>/` 的输入，再归约并补回归测试；不能删掉crash后宣称通过。20,000次属于短程覆盖引导回归，不是充分的长期安全审计。M8新增入口沿用相同规模：`CARGO_TARGET_DIR=target cargo +nightly fuzz run management <临时空语料目录> -- -runs=20000 -max_len=4096`；harness内含canonical结构变异和有效空恢复图像，不保存私钥。有效签名治理语义另由单测及真实UDP集成验证，不由零签名fixture证明。

## 构建和 lint

```bash
cargo +nightly fmt --manifest-path fuzz/Cargo.toml -- --check
cargo +nightly check --manifest-path fuzz/Cargo.toml --locked
cargo +nightly clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
```

直接普通构建后二进制能运行，不代表插桩成功；不能把无覆盖的smoke当作覆盖引导campaign。历史smoke证据保留在 `../docs/e4-results.md`，与本轮新协议证据分开。

`hop`使用公开KDF测试输入构造方向key，并将输入作为合成DATA的密文字节重算有效HopTag，确保每轮进入认证成功及replay分支；占位E2E Tag不代表业务AEAD通过。另对任意原始输入直接调用入口。所有Fixture秘密均为公开测试材料，不用于生产。

M5使用仅含公开Ticket与Node记录的有效签名语料；生成用的临时私钥不入仓库，固定的public key只是测试信任根。autonomy fuzz不是持久状态或真实网络Gate。统一M5复跑入口为`python3 scripts/gate.py m5 --output <新目录> --review <当前源码绑定的审查JSON>`；物理机无授权证据时整体仍BLOCKED。
