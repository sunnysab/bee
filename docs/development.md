# 开发与测试

| 模块 | 职责 |
| --- | --- |
| [bee-wire](../crates/bee-wire) | DATA、CONTROL 分流、编解码与格式校验 |
| [bee-core](../crates/bee-core) | 身份、握手、会话、逐跳认证、标签转发、治理和 IPAM 状态 |
| [bee-path](../crates/bee-path) | 路径安装、租约与选择，不直接操作 socket |
| [bee-node](../crates/bee-node) | Packet Owner、Tokio 执行域、传输、连通性与 Linux TUN |
| [bee-cli](../crates/bee-cli) | 命令行、部署入口和构建版本信息 |

## 构建与检查

Linux 上使用 Rust 1.99 或更新版本，安装 `rustfmt` 和 `clippy`。从仓库根目录执行：

```bash
bash scripts/check.sh
```

检查脚本覆盖格式、Clippy、默认和全 feature 测试、裁剪默认 feature 的 CLI、独立 fuzz workspace、shell 语法与生产二进制的命令表。[CI](../.github/workflows/rust.yml) 检查连通性 feature 组合，并提供独立 loopback 环境。行为修改优先运行受影响 crate 或测试目标；需要真实 TUN、跨网络或网关的用例独立运行。

默认构建启用 `connectivity`、`connectivity-dht`、`connectivity-mapping`；`otel` 按需启用。构建测试工具时单独启用 `test-harness`，不要发布这份二进制：

```bash
cargo build -p bee-cli --features test-harness --locked
target/debug/bee tools scenario direct
target/debug/bee tools scenario --json all
```

`tools scenario` 使用 loopback，不创建 TUN 或路由；`tools fixture` 生成本机测试身份和票据。`network-fixture`、`native-udp-probe` 与 `single-path-baseline` examples 需要 `test-harness`，`dht-private-lab` 还需要 `connectivity-dht`，`device-joint` 则需要 `isolated-kernel-fixture`。[模糊测试](../fuzz/README.md)使用独立 workspace 的 `fuzzing` feature。

`bee --version` 与场景 JSON 使用编译期的版本、编译器、提交号和已跟踪文件变更标记；运行时不调用 Git。构建无法识别仓库时提交及变更字段为空，不借用外层工作区身份；dirty 标记不是产物哈希。

### Android APK

Android 工程在 [apps/apiary/src-tauri/gen/android](../apps/apiary/src-tauri/gen/android)，只打包 `arm64-v8a`。`libbee_node.so` 由 Gradle 直接驱动 cargo 交叉编译，不需要先手工构建：

```bash
cd apps/apiary/src-tauri/gen/android
./gradlew :app:assembleDebug
unzip -l app/build/outputs/apk/debug/app-debug.apk | grep libbee_node
```

NDK 由 Gradle 解析：`-PbeeNode.ndk=<路径>` 优先，其次 `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT`，最后取 `$ANDROID_HOME/ndk` 下版本号最大的一个。构建类型决定 cargo profile：`assembleDebug` 用 debug 产物并保留符号表，`assembleRelease` 用 `--release` 产物并由 AGP 剥离。

native 任务声明全部 Rust 源文件与 NDK 链接器为输入、复制后的 `.so` 为输出：Rust 未改动时任务直接 `UP-TO-DATE`，根本不调 cargo；改动后调用一次，再由 cargo 自己的指纹决定重编范围。因此重复执行 `assembleDebug` 不会重编 Rust。

## 选择验证环境

- 编解码、签名域、重放窗口和持久化事务：运行相应 crate 的固定向量、属性测试和状态机测试。对照[协议行为](protocol.md)和[协议编码](protocol-encoding.md)，更新受影响的格式向量、恢复负例与文档；不声称独立实现互通。
- 本机真实 socket、TUN 与内核业务：[双节点快速开始](two-member-quickstart.md)给出非特权隔离用例。需要覆盖安装、恢复、宿主助手和连通性后端时，选用[集成工具](../scripts/harness/README.md)的对应入口。
- 多台主机：按[部署](deployment.md)和[连通性](member-connectivity.md)核对实际外层路径、两端认证路由和应用往返。内部测试网、覆盖网络和公网的结果不能互相替代；涉及本机之外的设备、公共基础设施或网关状态时须先确认操作权限。
- 受管 Guest 生命周期：[guest-managed-check.py](../scripts/guest-managed-check.py) 的 `--selfcheck` 只检查本机依赖与二进制，不启动实验；`--run --binary /绝对路径/bee` 在私有 user/network namespace 内执行，需 Linux、可用的非特权 namespace、TUN、`unshare`、`nsenter`、`ip`、`ss` 和 Bee 二进制。

测试身份、私有策略文件、抓包与临时输出不纳入源码；用可信短路径作为 `TMPDIR`，避免 Unix socket 路径过长。
