# mesh-lab：成员命令与集成测试工具

`apps/mesh-lab` 提供成员、Guest 和实验入口的命令行程序，本目录的 `harness/` 为它提供测试网络、网关和观测工具。成员配置与日常使用见[文档索引](../docs/README.md)。

## 先确认工具本身可用

从仓库根目录运行：

```bash
bash scripts/check.sh
python3 -B mesh-lab/harness/native-mapping.py --selfcheck
```

前者运行默认功能检查，后者检查测试工具的输入、状态和收尾逻辑，不启动任何原生映射实验。只验证协议收发时用 `cargo run -p mesh-lab --locked -- direct`，它只使用 loopback，不创建 TUN，也不改路由。

## 集成工具

| 工具 | 用途 |
|---|---|
| `harness/mesh-*-fixture.py` | 在自有网络命名空间中运行 NAT、直连、中继和故障切换场景 |
| `harness/native-mapping.py` | 端口映射、DHT 和进程生命周期；实际运行需要专用拓扑和有效的执行许可 |
| `harness/connectivity-gateway/` | 网关测试程序，不是部署组件 |
| `harness/connectivity-public-dht/` | DHT 测试程序，不是部署组件 |

这些工具都会创建命名空间、地址、路由或网关状态。先读对应工具的参数与环境检查，只在为之准备的隔离环境运行，不要在已有业务命名空间中直接运行。运行所需权限、残留检查和结果判读写在各自脚本的说明中。

需要 STUN 或真实进程参与的场景使用 Cargo example，成员命令不包含 `nat_*` 和 `tun-forwarding` 子命令。从仓库根目录构建测试程序：

```bash
cargo build -p mesh-lab --locked --example network-fixture
target/debug/examples/network-fixture --help
```

NAT 测试工具默认从 `target/debug/examples/` 加载 `network-fixture`，也识别 `CARGO_TARGET_DIR`；命名空间和角色参数由测试工具传入，不用于成员部署。

Linux 上，`tun-forwarding` 由同一个协调进程启动：两个保活进程和 example 是同级进程，共用一个自有用户命名空间，各自使用独立的网络命名空间。传入两个保活进程的 PID 和各自的网络命名空间 inode；默认用 UDP、外层 MTU 1280。TCP 载体或外层 MTU 1500 仅用于对照实验。

```bash
target/debug/examples/network-fixture tun-forwarding "$a_pid" "$a_inode" "$b_pid" "$b_inode"
```

`MESH_NAT_DIAGNOSTICS=1` 只在启用了 Rust `debug_assertions` 的测试构建中让 durable 测试子进程输出周期快照；release 构建即使设置该变量也不会输出。

测试身份、许可、抓包和运行结果放在 `.artifacts/` 等本地忽略目录，不加入提交。
