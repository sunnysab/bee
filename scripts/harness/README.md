# 集成测试工具

这些工具为 NAT、直连、中继、故障切换、端口映射、DHT 和 Guest 准备测试拓扑，不是部署组件。正式使用从 [Bee 首页](../../README.md)开始。涉及网络变更的入口须显式执行，只在有权操作的隔离主机或自有 user/network namespace 中运行；先读对应的 `--help`，检查角色、端口和回收范围。

## 构建与自检

先在仓库根目录构建测试二进制的正式 CLI 与实验工具：

```bash
cargo build -p bee-cli -p bee-lab --locked
cargo build -p bee-lab --locked --features connectivity-dht
cargo build -p bee-lab --locked --example network-fixture
```

需要私有 DHT 或隔离内核夹具时，按本文末尾的 feature 说明追加构建。脚本通过 `--binary` 和 `--lab-binary` 接受显式路径，不会猜测构建目录。

## 无网络自检与 loopback

```bash
python3 -B scripts/harness/native-mapping.py --selfcheck
python3 -B scripts/guest-kernel-lab.py --self-test
cargo run -p bee-lab --locked -- scenario direct
```

前两条核对脚本逻辑，不操作网关；第三条验证 loopback 协议收发，不开 TUN，不改路由。[开发指南](../../docs/development.md)列出构建与功能组合。

## 内核与连通性验证

| 工具 | 用途 |
| --- | --- |
| [`member-daemon-check.py`](../member-daemon-check.py) | [本机隔离双成员](../../docs/two-member-quickstart.md)，检查双栈业务、控制与停止 |
| [`dual-host-join.py`](../dual-host-join.py) | 在自建命名空间验证双成员的 provisioning、双栈业务与同身份恢复 |
| [`guest-kernel-lab.py`](../guest-kernel-lab.py) | 验证受限 Guest 的真实内核 TCP 与清理；实际执行需 `--execute`、绝对二进制路径和全新输出目录 |
| `mesh-*-fixture.py` | 在自有拓扑检查 NAT、直连、中继和故障切换 |
| [`native-mapping.py`](native-mapping.py) | 在专用拓扑检查端口映射、DHT 和停止结果 |
| [`connectivity-gateway/`](connectivity-gateway) | 网关测试程序 |
| [公共 DHT 工具](connectivity-public-dht/README.md) | 受限只读查询；不验证公网业务或映射回收 |

按工具要求显式传递 `--run` 或 `--execute`、二进制路径及私有输出目录。隔离测试需要 `/dev/net/tun` 和适当的 user/network namespace 权限；宿主助手的用例另需初始 user namespace 的 root。不要为使测试通过而改变宿主 sysctl、DNS、默认路由或防火墙。

需要 STUN、NAT 拓扑或 TUN 的场景还可使用独立 example：

```bash
cargo build -p bee-lab --locked --example network-fixture
target/debug/examples/network-fixture --help
target/debug/examples/network-fixture tun-forwarding "$a_pid" "$a_inode" "$b_pid" "$b_inode"
```

`network-fixture` 默认从 `target/debug/examples/` 查找，可用 `CARGO_TARGET_DIR` 切换。`tun-forwarding` 由同一协调器启动 example 和两个业务 namespace keeper，三者同父、同一自有 user namespace；传入各 keeper 的 PID 和活动 netns inode。默认 UDP、外层 MTU 1280；TCP 与外层 MTU 1500 是可选测试参数。`BEE_TEST_NAT_DIAGNOSTICS=1` 只在开启 `debug_assertions` 的构建中输出 durable 子进程的周期快照。

成功只证明该拓扑内的结果。分别核查进程、监听、TUN、路由和网关租约；本地任务退出不能证明远端映射已删除。把日志、抓包及私有测试材料留在自选的未跟踪目录。
