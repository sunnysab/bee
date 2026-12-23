# 开发与测试

| 模块 | 职责 |
| --- | --- |
| [bee-wire](../crates/bee-wire) | DATA、CONTROL 分流、编解码与格式校验 |
| [bee-dataplane](../crates/bee-dataplane) | DATA 帧格式常量、AAD 构造与重放窗口 |
| [bee-core](../crates/bee-core) | 身份、握手、会话、逐跳认证、标签转发、治理和 IPAM 状态 |
| [bee-path](../crates/bee-path) | 路径安装、租约与选择，不直接操作 socket |
| [bee-interface](../crates/bee-interface) | 调用线程所在网络命名空间的网卡、地址与路由事实查询 |
| [bee-io](../crates/bee-io) | Unix 和 Windows 套接字就绪通知、Unix 非阻塞帧设备、Linux 路由与邻居变化监听 |
| [bee-local-config](../crates/bee-local-config) | 本地实例注册、受保护存储、配置模型与编解码 |
| [bee-platform](../crates/bee-platform) | 设备接入、路由版本与设备代次、Linux 宿主 TUN/路由/防火墙与 Guest 专用路由、宿主物化后台核对、Linux 内核数据面 Generic Netlink 绑定、Windows Wintun、IP Helper、命名管道和 UDP 套接字接口约束、Linux UDP 套接字选项与身份、原子文件操作 |
| [bee-node](../crates/bee-node) | Packet Owner、Tokio 执行域、传输、连通性、跨网数据面与管理 RPC |
| [bee-provision](../crates/bee-provision) | 离线建网、签发、成员包验证与安装 |
| [bee](../crates/bee) | 应用入口、前台成员运行、本地管理客户端与节点状态 |
| [bee-cli](../crates/bee-cli) | 命令行、部署入口和构建版本信息 |
| [bee-lab](../crates/bee-lab) | 不发布的本地实验、场景与测试工具；不进入正式 CLI |
| [bee-control-protocol](../crates/bee-control-protocol) | 本地控制协议：Protobuf 消息、v2 有界帧、严格解码、认证输入与错误类型 |
| [bee-control-json](../crates/bee-control-json) | CLI 的 JSON 输入输出、旧请求日志与测试夹具的边界转换 |
| [bee-control-client](../crates/bee-control-client) | 本地控制 socket/命名管道客户端：连接权限、挑战签名、帧收发与结果未知语义 |

## 依赖方向与维护边界

`bee-io` 和 `bee-interface` 可分别作为路径依赖使用，不依赖 Bee 的协议、节点或配置。前者处理设备和套接字 I/O，后者查询网卡与路由事实。Bee 授权、路由计划及生效代次由上层处理，不能从可读写通知推断授权仍然有效。

第三方 Rust 应用从 `bee` 接入。`bee-cli` 负责参数、输出和进程退出码；离线签发与安装由 `bee-provision` 执行，运行中的请求由 `bee-node` 处理。不要在 CLI 中另写一套治理规则。`bee` 重新导出的领域类型和响应类型也是 SDK 接口，调整它们前须核对调用方。当前从同一份源码使用路径依赖，不要求用户从 crates.io 安装内部 crate。

协议修改先区分帧格式（`bee-wire`）、会话和治理语义（`bee-core`）与运行时调度（`bee-node`）。`bee-path` 决定路径，不负责发送。设备、路由和系统权限由 `bee-platform` 处理。用户态与内核共用的帧定义在 `bee-dataplane`，不要单独改一端。管理请求以[管理 API](management-api.md)为准，SDK 与服务端共用幂等键校验；管理端已接受请求不等于状态已提交或规则已生效。管理 RPC 与成员本地控制共用 `bee-control-protocol` 的 v2 Protobuf 请求、结果、错误与认证输入；领域记录定义在 `bee-node` 的 `management_rpc` 与 `member_control`，控制请求、响应和订阅事件直接使用生成类型。CLI 仍支持 JSON 输出，Apiary 的控制命令通过 Tauri 原始字节收发 Protobuf。协议 crate 的 `.proto` 是字段编号、类型、存在性和互斥关系的单一来源。

### 本地维护的依赖

| 上游与本地差异 | 保留原因 |
| --- | --- |
| [mainline 8.0.1](../vendor/mainline/PATCHES.md) | 受控数据报、查询许可与队列上限 |
| [portmapper 0.20.0](../vendor/portmapper/PATCHES.md) | 限定映射绑定、确认租约归属和关停释放 |
| [igd-next 0.18.0](../vendor/igd-next/PATCHES.md) | 约束网关发现和 SOAP 传输，限制响应开销 |
| [xml-rs 0.8.29](../vendor/xml-rs-budget/PATCHES.md) | 限制实体展开和命名空间复制的累计开销 |

升级时从各 `PATCHES.md` 指定的上游版本比对差异，只保留上游尚未提供的行为。同步修改来源说明、许可和引用它的锁文件，运行受影响的依赖测试、连通性测试和 fuzz 构建。CLI 打包时核对[第三方声明](../packaging/README.md#第三方声明)，尤其注意新增的原生依赖和未随包提供许可文本的依赖。

Apiary 前端和 Rust 后端必须使用同一份协议定义。安装 `protoc` 后，在 `apps/apiary` 运行 `pnpm install --frozen-lockfile` 和 `pnpm build`。开发、构建、类型检查和测试会先生成消息绑定；单独更新可运行 `pnpm generate:control`。`apiary_rpc` 使用 `DesktopRequest` 与 `DesktopResponse`，`apiary_info` 返回后者的网络列表分支。私钥、网络选择、授权检查和签名留在 Rust 后端。

## Rust 应用接入

应用可通过 `bee` 库创建身份、加入成员包、运行成员和查询状态。依赖路径相对于调用方的 Cargo.toml。Linux 上另有 `bee::network` 和 `bee::network_registry`；`bee::ticket` 在 Linux 和 Windows 都可用。库不依赖 Clap。

```toml
[dependencies]
bee = { path = "/absolute/path/to/bee/crates/bee" }
```

下面的同步函数通过已启动成员的本地控制入口查询公开状态。Linux 使用配置中的 Unix socket，Windows 使用命名管道。请在 Tokio 异步任务之外调用，避免嵌套启动运行时。

```rust
fn status(socket: &std::path::Path) -> Result<bee::NodeStatusResponse, bee::ClientError> {
    bee::Client::new(socket).status()
}
```

`status()` 返回完整节点响应，包含节点、平台、管理面、跨网与连通性字段，缺少的扩展字段与关闭状态分别表达。其他常用查询通过强类型子接口访问，例如 `client.members().list()`、`client.members().get(&node_id)`、`client.firewall().list()`、`client.governance().head()`、`client.governance().op_status(&op_id)`、`client.acl().rules()`、`client.ipam().addresses()`、`client.services().list()`、`client.proxy().status(&service)`、`client.exposure().status(&exposure)`、`client.guest().grant_status(&resource)` 和 `client.config().get()`。治理提交使用 `client.governance().prepare(&op)` 与 `client.governance().submit(&op, token, key)`。可观测性、测速、重新入网、过境许可、请求查询和访客证明也提供强类型入口：`client.observability()`、`client.bench()`、`client.rejoin()`、`client.peering().transit_issue(...)`、`client.requests().get(...)` 与 `client.guest().bundle(...)`。

在新设备上先调用 `bee::identity::create`，仅把返回的公钥提供给签发方。调用 `bee::member::join(bee::member::JoinOptions::new(package, directory))` 安装材料，确认返回的 `config_path` 后可用 `bee::member::run` 阻塞运行。安装成功只表示文件已写入。运行前须按平台准备设备权限，应用可达性仍需通过实际收发确认。

票据入网可用 `bee::network::profile::create` 生成可信配置，再通过 `bee::member::Profile::load` 加载。设备端用 `initialize` 创建身份，并通过 `join_with_ticket` 安装成员配置。需要生成发现材料时为 `bee` 启用 `connectivity`，接入私有 DHT 时启用 `connectivity-dht`。

管理操作使用 `Client::with_admin` 读取身份。强类型子接口已经封装幂等键、游标、分页和常见请求结构；配置校验与热重载使用类型化的 `ConfigPatch`、`ConfigSnapshot`、`ConfigValidation` 和 `ConfigReloadStatus`，可通过 `ConfigPatch::new` 或 `ConfigPatch::from_toml` 构造补丁。列表查询返回 `Listing<T, GovernanceView>`，其中 `items` 和治理视图都已解析为类型化记录；分页中途视图变化或游标过期时返回 `ClientError::ViewChanged`，从第一页重新读取。常规调用使用类型化子接口，直接提交生成的操作可用 `client.exchange_typed(operation, key)`。遇到 `ClientError::WriteUnknown` 时保留方法、幂等键和原始参数，将原写操作作为 `proto::request::Operation` 传给 `client.requests().get(original, key)` 查询写入结果，避免换键重复提交。

## 构建与检查

仓库通过 `rust-toolchain.toml` 固定开发工具链为 Rust 1.100.0，最低支持 Rust 1.99，并需要 `rustfmt` 和 `clippy`。`bee-control-protocol` 在构建时由 `prost-build` 调用 `protoc` 生成 Rust 类型，因此构建主机还需安装 `protoc`（例如 Arch 的 `protobuf` 或 Debian/Ubuntu 的 `protobuf-compiler`）；部署端不需要安装。从仓库根目录执行：

```bash
bash scripts/check.sh
```

检查脚本覆盖格式、Clippy、默认和全 feature 测试、裁剪默认 feature 的 CLI、独立 fuzz workspace、shell 语法与生产二进制的命令表。[CI](../.github/workflows/rust.yml) 检查连通性 feature 组合，并提供独立 loopback 环境。行为修改优先运行受影响 crate 或测试目标；需要真实 TUN、跨网络或网关的用例独立运行。

提交前可用 `pre-commit` 运行本地 hook，按暂存改动检查 Rust workspace 的格式与 Clippy、Apiary 类型检查与测试、文档规则、Python 和 shell 语法以及发布版本一致性；安装与跳过方式见[参与开发](../CONTRIBUTING.md#本地检查)。这些 hook 只提供快速反馈，完整检查仍以 `bash scripts/check.sh` 和 CI 为准。

默认构建启用 `connectivity`、`connectivity-dht`、`connectivity-mapping`、`telemetry`；关闭 `telemetry` 后（例如 `cargo build -p bee-cli --no-default-features`）保留 `telemetry` 的公共类型和快照形状，但计数器、采样与 OTel 导出均不编译，`Registry` 使用零开销空实现并报告零值。`otel` 按需启用并隐含 `telemetry`。本地测试工具由不发布的 `bee-lab` 提供：

```bash
cargo build -p bee-lab --locked
target/debug/bee-lab scenario direct
target/debug/bee-lab scenario --json all
```

`scenario` 使用 loopback，不创建 TUN 或路由；`fixture` 生成本机测试身份和票据。`bee-lab` 的 `network-fixture`、`native-udp-probe` 与 `single-path-baseline` examples 无需额外 feature，`dht-private-lab` 需要 `connectivity-dht`，`device-joint` 需要 `isolated-kernel-fixture`。需要同时运行成员和夹具的脚本用 `--binary` 指定正式 bee，用 `--lab-binary` 指定 bee-lab；基于 `netns-tcp-lab.py` 的实验则要求 bee-lab 与指定的 bee 位于同一目录。[模糊测试](../fuzz/README.md)使用独立 workspace 的 `fuzzing` feature。

`bee --version` 输出产品名和版本号。`bee version --verbose` 还显示构建时的提交号、目标平台和编译器，加 `--json` 可供脚本读取。运行时不调用 Git。源码归档或构建环境无法取得提交号时，详细文本显示“未知”，JSON 的 `commit` 为 `null`。提交号仅标识构建时的 HEAD，不检查工作区是否有改动。

### 发布版本

Bee 库和 CLI 以根 `Cargo.toml` 的 `[workspace.package].version` 为准。`scripts/check.sh` 分别核对 Bee 的 Arch 配方与 Debian 最新条目，以及以 `apps/apiary/package.json` 为准的管理端各包版本。两者独立发版，更新共享库时仍要同步引用它的锁文件。维护 [CHANGELOG.md](../CHANGELOG.md) 时，将尚无发行包的源码变更标为未发布，不移动旧标签。构建见[打包说明](../packaging/README.md)。

### 在 Linux 上交叉打包 ARM64 CLI

[ARM64 打包脚本](../scripts/package-arm64.sh)使用 Cargo、Clang、`llvm-ar` 和 Rust 工具链的 `rust-lld`。Clang 编译 C 依赖时需要 ARM64 musl 头文件。使用 rustup 的 Arch Linux 开发机可执行以下命令，另需系统的 `binutils`、`tar` 和 `gzip`。

```bash
sudo pacman -S --needed clang llvm musl-aarch64 protobuf
rustup target add aarch64-unknown-linux-musl
bash scripts/package-arm64.sh
```

默认查找 `/usr/aarch64-linux-musl/lib/musl/include/stdio.h`。其他发行版可将 `MUSL_SYSROOT` 设为目标系统中包含 `include/stdio.h` 的目录。已有完整交叉编译器时可设置 `CC_aarch64_unknown_linux_musl` 和 `AR_aarch64_unknown_linux_musl`。脚本检查 ELF 的架构和解释器，打印静态二进制与压缩包路径。默认二进制位于 `target/aarch64-unknown-linux-musl/release/bee`，可供 Arch 打包使用。

### Windows 成员库

Windows x64 的 `bee-cli` 发布版在 Linux 上用 `cargo-xwin` 和 `x86_64-pc-windows-msvc` 构建，见 [Windows 打包](../packaging/README.md#windows-x64)。交叉编译不运行 Windows 测试。

在 Windows 11 x64 上使用原生 MSVC 工具链验证时，以有权写入检出目录的普通账户从本地 NTFS 卷上的检出目录执行：

```powershell
cargo test --locked -p bee-local-config -p bee-node -p bee-core -p bee-interface -p bee-io -p bee-platform -p bee-wire -p bee-path
cargo build --locked -p bee-cli
.\target\debug\bee.exe --version
```

Windows 支持成员库的 UDP/TCP、网卡枚举、peering 票据文件和本地控制组件。`bee.exe` 支持 `identity`、`doctor`、`ticket`、`member join/run/status/stop/show/stats/bench`、`service install/uninstall/start/stop/status` 以及离线 `peering declaration/expectation/grant`；成员默认使用 userspace 模式。host 模式使用 Wintun，需要提升权限，详见[Windows 前台成员](member-daemon.md#windows-前台成员)。Windows 系统服务按网络实例注册为 `Bee-<instance>`，由 LocalSystem 账户运行；实例注册表位于 `%ProgramData%\Bee\networks.d`，详见[Windows 服务](member-daemon.md#windows-服务)。

在 Windows 上使用成员库的 peering 票据文件时，先用 `bee_local_config::ProtectedDir::create` 新建专用目录，再将绝对路径传给 `Node::configure_peering`。目录必须从创建起保持私有；已有目录曾经授予过其他账户更改权限时，不能通过收紧 DACL 把它当成新的可信目录。库逐层检查并固定祖先与最终目录；祖先可以允许其他账户创建无关的子项，但不能允许其替换已验证的组件或改变组件安全属性。专用目录和新文件在创建时设置独立的 DACL，运行账户可读写数据，SYSTEM 和本机管理员属于可信主体。UNC、盘符映射到非本地卷、非 NTFS 卷、重解析点及硬链接不受支持。

保留同一目录和票据锁文件即可在进程退出后重开。读回的票据必须通过固定 Authority 的签名校验；遗留暂存文件不参与恢复。首次发布不会覆盖目标，后续更新持独占锁并进行同目录替换。文件内容在发布前刷新，目录项不承诺 POSIX `fsync` 的断电持久性。发布失败时，重新取得状态锁并核验现有状态后才能再次写入。

`bee_control_client::exchange` 和 `bee_control_client::exchange_blocking` 共用本地控制客户端协议；v2 有界帧、Protobuf 消息和认证挑战输入由 `bee-control-protocol` 提供。Windows 服务端为普通控制和管理控制使用不同的本地命名管道。每个管道名只允许一个服务端实例，DACL 在创建时限制账户并拒绝创建额外实例，服务端不接受远程客户端。客户端以数据读写所需的权限打开，检查服务端账户和实例属性；服务端在读取时查询实际客户端 SID，管理请求另须通过签名挑战。同一 Windows 账户内的进程属于同一个信任主体，不以进程名作为授权凭据。协议使用版本 2 有界长度帧，提交结果未知时不会自动重发。普通和管理管道各支持 8 个并发连接。Windows 暂不支持 `events.subscribe` 和 `management.wait_commit`，调用这两个方法会返回 `UNSUPPORTED`。

### Android APK

Android 工程在 [apps/apiary/src-tauri/gen/android](../apps/apiary/src-tauri/gen/android)，只打包 `arm64-v8a`。`libbee_node.so` 由 Gradle 直接驱动 cargo 交叉编译，不需要先手工构建：

```bash
cd apps/apiary
pnpm install --frozen-lockfile
pnpm build
cd src-tauri/gen/android
./gradlew :app:assembleDebug
unzip -l app/build/outputs/apk/debug/app-debug.apk | grep -E 'assets/index.html|libbee_node.so'
```

Gradle 将现有的 `dist` 复制到 APK。修改页面后要重新运行 `pnpm build`。如果缺少前端，应用只能显示缺少资源的提示。准备好[节点和隧道配置](node-provisioning.md#android-离线治理视图)后打开应用，点「启动 VPN」并确认系统授权。通过另一个应用向 Bee 对端发起请求，再点「停止 VPN」确认隧道关闭。

NDK 由 Gradle 解析：`-PbeeNode.ndk=<路径>` 优先，其次 `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT`，最后取 `$ANDROID_HOME/ndk` 下版本号最大的一个。构建类型决定 cargo profile：`assembleDebug` 用 debug 产物并保留符号表，`assembleRelease` 用 `--release` 产物并由 AGP 剥离。

在 Linux 上单独检查 Android 原生代码时，安装 `aarch64-linux-android` Rust target，确保构建主机有 `protoc`（例如 `protobuf` 包），并将 `ANDROID_NDK_HOME` 指向已安装的 NDK 根目录。使用 NDK 自带的目标编译器，它会自动选择 Android sysroot；宿主的普通 clang 不具备 Android 头文件与库。以下命令从仓库根目录运行：

```bash
rustup target add aarch64-linux-android
export PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
export CC_aarch64_linux_android=aarch64-linux-android24-clang
export AR_aarch64_linux_android=llvm-ar
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=aarch64-linux-android24-clang
cargo check --locked -p bee-node --target aarch64-linux-android
cargo test --locked -p bee-node --target aarch64-linux-android --no-run
```

交叉编译只验证测试目标能够构建；运行 Android 测试及验证 VPN 授权、TUN 接管和 `VpnService.protect` 需要 Android 设备或模拟器。

Android VPN 服务在底层网络切换、断开、恢复，或同一网络的接口、地址、路由、DNS 变化时通知节点，保留现有 TUN。底层网络须具备 `INTERNET` 和 `NOT_VPN` 能力，无需通过系统的互联网连通性验证。

Android 12 及以上由系统回调报告最匹配的底层网络。更早版本在收到网络变化回调后重新查询。若回调注册失败，服务每 5 秒查询一次，直到服务停止。旧版和定期查询都优先采用符合条件的默认网络。若默认网络是 VPN 或不符合条件，服务会沿用仍可用的底层网络，否则从系统列出的网络中选择符合条件的网络。

没有可用底层网络时，常驻通知和 `vpn.state` 的 `message` 会显示“本机 VPN 已启动，等待网络恢复”。底层网络恢复后，提示改回“本机 VPN 已启动”。两种情况下 `state` 都是 `ready`，仅表示本机隧道已建立。验证切网恢复时，还需确认应用能与目标成员实际收发数据。

Android 成员使用签名快照和静态配置，支持直连及一个中继的成员数据路径。目标成员与中继成员都须在 `bootstraps` 中提供票据和端点；`routes` 为目标指定中继下一跳，远端及中继也须配置对应的反向控制路由。当前不自动发现多中继路径或同步治理快照。

Android 在静态地址的冲突观察期内，只暂存源、目的地址与待确认预留匹配、成员访问检查通过且有控制路由的出站包。地址生效后，包可以继续等待会话和路径建立。同一 TUN 的所有目标共用一个队列，最多缓存 32 个包，总大小不超过 32 KiB，每包最多等待 5 秒。超过容量时丢弃新包。路径就绪后，节点按同一目标的入队顺序发送，逐包复查成员身份、访问策略和源、目的地址归属。等待超时、目标变更、已绑定的会话失效或更换、TUN 替换或关闭时，相关待发包会被丢弃。丢包仍需由上层协议重传。

native 任务声明全部 Rust 源文件与 NDK 链接器为输入、复制后的 `.so` 为输出：Rust 未改动时任务直接 `UP-TO-DATE`，根本不调 cargo；改动后调用一次，再由 cargo 自己的指纹决定重编范围。因此重复执行 `assembleDebug` 不会重编 Rust。

## 选择验证环境

- 编解码、签名域、重放窗口和持久化事务：运行相应 crate 的固定向量、属性测试和状态机测试。对照[协议行为](protocol.md)和[协议编码](protocol-encoding.md)，更新受影响的格式向量、恢复负例与文档；不声称独立实现互通。
- 本机真实 socket：[双成员快速开始](two-member-quickstart.md)使用 userspace 模式验证连接；TUN 与内核业务需要 Linux、`/dev/net/tun`、必要能力以及适当隔离环境，部署方式见[两台 Linux 主机（host 模式）](two-member-quickstart.md#两台-linux-主机host-模式)。
- 多台主机：按[host 模式部署](two-member-quickstart.md#两台-linux-主机host-模式)和[连通性](member-connectivity.md)核对实际外层路径、两端认证路由和应用往返。内部测试网、覆盖网络和公网的结果不能互相替代；涉及本机之外的设备、公共基础设施或网关状态时须先确认操作权限。
- 受管 Guest 生命周期需要 Linux、可用的非特权 namespace、TUN、`unshare`、`nsenter`、`ip`、`ss` 和 Bee 二进制。

默认 `cargo test` 和常规 CI 不自动运行 `#[ignore]` 用例。先用 `cargo test --locked -p bee-node --lib --all-features -- --ignored --list` 核对完整名称。`--exact` 零命中也可能返回成功，运行单项后必须确认实际执行了一个测试。

Linux 下的 TCP 线程数与配额测试要求进程独占，不需要管理员权限。在允许本机回环通信的环境中分开执行：

```bash
cargo test --locked -p bee-node --lib -- --ignored --exact service::tcp::tests::a_connection_never_starts_an_os_thread --test-threads=1
cargo test --locked -p bee-node --lib -- --ignored --exact service::tcp::tests::process_connection_and_probe_quotas_are_shared_and_released --test-threads=1
```

CLI 权限拒绝和写入重试用例需以普通用户运行，输出失败用例需要 `/dev/full`。连通性网络和性能脚本接受 `bee-node` 的库测试二进制；构建时启用 `connectivity-dht,connectivity-mapping,isolated-kernel-fixture`，默认特性不包含这些测试。编译选项不能替代实验授权。真实 TUN、指定 MTU、网关、服务账户和性能测量各有不同前提，按对应测试的忽略理由与专用脚本逐项运行，不要批量执行全部忽略项。

测试身份、私有策略文件、抓包与临时输出不纳入源码。如果 Unix socket 报路径过长，请缩短测试目录路径。

### Linux 成员集中重连

[重连工具](../scripts/member-reconnect-lab.py)创建六个临时成员，每个成员使用独立的网络命名空间、TUN 和用户态数据面。成员 0 保持运行，成员 1 至 5 同时停止再启动，各自用一次 ICMP Echo 验证到成员 0 的往返。需要 Linux、可用的 `/dev/net/tun`、`sudo`、`util-linux`、`iproute2`、`iputils`、`uv` 和系统 Python 3。仅在可信工作树和自有实验环境执行。

```bash
set -euo pipefail
cargo build --release --locked -p bee-cli
py=$(uv run --offline --no-project --python /usr/bin/python python -c 'import sys; print(sys.executable)')
sudo -n timeout -k 3s 90s unshare -nmpf --mount-proc --propagation private --kill-child bash -c '
  set -euo pipefail
  mount -t sysfs sysfs /sys
  mount -t tmpfs -o size=200m,mode=0700 tmpfs /run
  exec "$1" -I -B scripts/member-reconnect-lab.py --bee target/release/bee
' bash "$py"
```

脚本在独立挂载的 `/run` 内生成临时身份。正常结束输出 `startup` 和 `reconnect` 两行 JSON。各时间均从本次启动计时，单位为毫秒。`management_ms`、`ready_ms` 分别记录首次观察到治理就绪和本机地址可转发的时间。`session_ms`、`path_ms` 分别记录首次观察到会话表、路径表非空的时间，记录可能属于其他对端或上次会话。`bootstrap_transport_ms`、`bootstrap_hop_ms` 和 `bootstrap_path_ms` 仅针对客户端到成员 0，分别记录首次看到未过期的 UDP 地址对验证、邻居密钥已安装和可用路径的时间。仅有地址对通过验证时，双向通信仍可能尚未恢复。`return_path_ms` 按客户端编号记录成员 0 首次看到通往该客户端的新路径的时间，排除本次启动前仍在表中的路径 ID。两端独立采样，短暂出现的路径可能漏记，业务往返以回显为准。`send_ms` 是两端地址就绪后提交 ping 的时间，`reply_ms` 是收到回包并退出的时间。回显失败时，结合 `counters` 的等待、发送和接收计数定位。整次超时时，检查缺失的观测项和 `final` 中的握手、会话及路径数。`echo_ms` 是发起 ping 到命令成功退出的时间。`peaks` 和 `final` 给出采样峰值及末次读数，包括常驻内存 KiB、文件描述符数和[成员资源用量](management-api.md#成员资源用量)。采样可能错过短时峰值。

### Linux 动态跨网联调

[跨网工具](../scripts/peering-lab.py)创建两个网络和三个成员。成员 0 和 1 在同一网络，成员 2 在另一网络。成员 0 可以直连成员 2，也可以通过成员 1 代发。工具使用真实 TUN 和用户态数据面，所有身份、签发材料、规则和服务状态都在独立的 `/run` 中生成，退出后随挂载命名空间释放。

在自有 Linux 实验环境的可信工作树根目录运行。需要可用的 `/dev/net/tun`、系统 Python 3.12 或更新版本（使用 `os.setns`）、`uv`、`iproute2`、`util-linux`、`sudo` 和创建网络、PID、挂载命名空间的权限。命令将单次运行限制在 90 秒内。不要在宿主网络直接启动脚本。

```bash
set -euo pipefail
cargo build --release --locked -p bee-cli
py=$(uv run --offline --no-project --python /usr/bin/python python -c 'import sys; print(sys.executable)')
sudo -n timeout -k 3s 90s unshare -nmpf --mount-proc --propagation private --kill-child bash -c '
  set -euo pipefail
  mount -t sysfs sysfs /sys
  mount -t tmpfs -o size=200m,mode=0700 tmpfs /run
  exec "$1" -I -B scripts/peering-lab.py --bee target/release/bee
' bash "$py"
```

输出为逐行 JSON。依次检查以下结果。

- `alternate` 时成员 0 的命名空间内有一条阻断直连的路由。成员 1 使用本网签发的过境许可代发。
- `direct` 时已恢复直连。`early_failover` 检查两端仍有直连会话时新连接能否改走代发，`direct_recovered` 检查恢复应答后新连接能否重新使用直连。
- `failover` 时工具再次阻断直连，等待原会话保活超时并确认代发仍能收发。`elapsed_ms` 从开始等待到观察到目标状态，包含采样间隔。
- 每次切换后的 `echo` 要求从成员 0 到成员 2 的 TCP 22222 端口新建三条连接，逐条核对往返内容和预期网关的业务发送增量。
- `withdrawal_ack` 表示原许可尚未过期，代发和接收两端均已记录停用，通知已确认。`route_withdrawn` 表示成员 0 已移除经成员 1 的备用映射和对应的 TUN 路由。
- `revoked` 表示成员 1 已同步撤销操作，应用仍在监听，接收端没有待接受的连接，代发会话的业务发送计数未增加。新连接可能超时（`timeout`），也可能因 TUN 路由已撤下而立即失败（`network_unreachable`）。工具会核对撤销前路由存在和撤销后成员地址仍然有效。
- `withdrawal_restored` 表示停止代发网关并重启接收端后，接收端在没有网关重发的情况下恢复了停用记录。

要验证外层地址同时变化，在上述 `exec` 行末尾加 `--dns-rebind`。需要支持 `os.unshare` 的 Linux Python 和可用的 `mount`。工具在另一个私有挂载命名空间内用临时文件覆盖 `/etc/hosts` 和 `/etc/nsswitch.conf`，只通过本地文件模拟动态域名记录。直连建立后先停止代发网关，再更新域名记录并更换两个成员的外层地址。`dns_reconnected` 表示双方在原上下文完成了新握手，还需检查 `direct_after_rebind` 的 TCP 回显。这个模式不运行撤销流程，不覆盖公网 DNS 缓存或真实 NAT。

要单独验证治理根撤销路径，在上述 `exec` 行末尾加 `--offline-relay`。工具在恢复直连后停止代发网关，再提交撤销。此模式跳过失联回退和持有人通知检查。`root_revocation` 表示接收端已在原许可到期前取得治理根证明，随后再次验证直连收发。关闭签发端并重启接收端后，`withdrawal_restored` 的 `field` 应为 `root_revoked`。

安装 `iperf3` 后，在上述 `exec` 行末尾加 `--load`，可在代发和直连时分别运行 8 秒单流 TCP 负载，使用端口 22223。每条 `load` 包含接收吞吐量（Mbps）、发送端重传次数、同时进行的小 TCP 回显延迟中位数和 P95（毫秒）。`queues` 按成员给出 UDP 接收缓冲上限、采样内存峰值（字节）和本次套接字丢包增量。采样可能遗漏短时峰值，结果只适用于当前实验环境。

`gateway` 是本次向成员 2 发送跨网数据的成员编号。`frame_budget_before` 和 `frame_budget_after` 是该方向负载前后的帧预算（字节）。两次预算相同也不能排除中途发生变化。`traffic.tx_packets` 是这段时间内该映射完整发出的 IP 包数，包含并发回显。`traffic.tx_fragmented_packets` 是其中拆成多个 Bee 帧的 IP 包数。结合接收端的 `queues` 判断发生丢包时是否伴有分片。

以启动 iperf3 客户端为时间起点，`echo_peak_at_ms` 是最慢回显请求的发出时间，`echo_peak_ms` 是该次往返耗时。每个成员的 `peak_at_ms` 是首次观测到队列峰值的时间，峰值出现在负载前的初始样本时为 `null`。`first_drop_observed_ms` 和 `last_drop_observed_ms` 是首次和末次观测到丢包计数增长的时间，未增长时为 `null`。队列每三次回显采样一次，时间记录在各节点查询完成时，不能据此确定每个丢包的精确时刻。
