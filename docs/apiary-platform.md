# bee-node 平台拆分清单

本文件按当前代码逐项核对 `crates/bee-node/src` 里每一处 `cfg(target_os = "linux")`
（拆分前共 331 处），区分哪些只是被笼统地一并门控、哪些真正依赖 Linux 机制。
目标是让同一套成员运行时在 Android 上编译并运行，而不是把 Linux 实现换个名字。

结论分三类：

- **A. 纯 libc / 纯 std，可直接放宽到 android**：没有 Linux 专属 syscall、`/proc` 观测、
  netlink、`ip` 命令或 TUN ioctl。放宽后 Android 编译不新增错误。
- **B. 需要平台 trait 抽象**：实现细节依赖内核设施，但运行时的*需求*是平台无关的，
  由 [`crate::platform`] 的四个边界收敛。
- **C. Android 必须禁用**：Linux ABI、网络命名空间或 systemd 激活本身就是实现前提，
  Android 上没有等价物，模块必须保持 linux-only。

推进顺序是两步。**第一步只动模块级门控**：一个模块只有在模块级放宽后 Android 编译零新增
错误时才被放宽，否则宁可保持 linux-only，不留「模块存在但函数体分支被 cfg 掉」的半成品。
**第二步再做函数体级门控**（见 D 节），把 `node.rs`、`native_io.rs`、
`neighbor_transports.rs` 里引用 `permit`/`native` 的具体语句按平台分开——Linux 路径逐字
不变，Android 上对应的能力在编译期就不存在。

## A. 仍放宽到 `cfg(any(target_os = "linux", target_os = "android"))`

放宽的判断标准不只是「Android 编译零错误」，还包括**每个放宽模块在 Android 侧真的有调用者**。
只满足前者的模块会退化成一批没有使用者的代码（`dead_code`），因此下面这张表同时列出
Android 侧的实际调用者；没有调用者的模块已经收回 linux-only，见 A2。

| 模块 | Android 侧调用者 | 平台依赖 | 说明 |
|---|---|---|---|
| `fs.rs` | `bee-cli::provision`（跨平台 CLI） | `renameat2(RENAME_NOREPLACE)` | `pub mod` 且被外部的 `bee-cli::provision` 使用；bionic 有 `SYS_renameat2`，语义是原子替换而非 Linux 编排。 |
| `identity.rs` | `bee-cli`（管理员身份加载/创建） | `open(O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK)`、`geteuid()`、`mkfifo` | `pub mod`；身份文件保护在应用私有目录同样成立。 |
| `management_rpc.rs` | `bee-cli`（管理命令的编解码） | 无 | `pub mod`；纯编解码。模块内只有 `PolicyPut::into_scoped_parts` 与 `decode_base64` 是 `pub(crate)` 且使用者全在 Linux 的 `service`，这两项已单独门控到 `#[cfg(any(test, target_os = "linux"))]`。 |
| `platform.rs`（新增） | 运行时本身；`Node` 的 socket 创建路径 | `fcntl(F_GETFL)`、`libc::if_nametoindex`（仅 Linux 实现） | 平台边界两端都编译，Linux 实现单独门控。这是 Android 接入的**唯一入口**。 |

`fs`、`identity`、`management_rpc` 三个 `pub mod` 在 `bee-node` 内部没有 Android 调用者，
但它们是公开 API，`pub` 项不触发 `dead_code`；为此收回放宽只会缩小 Android 的能力面。
它们真正的接线方是 `bee-cli` 与后续的 Android 宿主工程，而不是本 crate 内部。

### A2. 已收回 linux-only 的模块

| 模块 | 收回理由 |
|---|---|
| `authorization.rs` | 它是票据授权的**持久化落盘**实现，全部公开项（`Store`、`Entry` 及 `PREFIX`/`SLOT`/`LENGTH` 等布局常量）只被 `service`、`enrollment`、`rejoin` 使用，三者都是 linux-only。Android 上放宽它只会产生 12 条 `dead_code` 而没有调用者，因此收回 `#[cfg(target_os = "linux")]`。 |
| `management_rpc::PolicyPut::into_scoped_parts` | 只在 Linux 管理 API 的写路径（`service/mgmt_api`）上使用。 |
| `management_rpc::decode_base64` | 只在 Linux 的管理面输入（票据、rejoin 包、运行时 API 测试）上使用。 |
| `access_gate::ManagementView::address_for` | 只服务于 Linux 的管理面与业务代理（`management`、`service/proxy`）。 |
| `access_gate::AccessGate::project_management_graph` | 只由 `autonomy` 与 `controller` 的 Linux 治理路径调用。 |
| `Node::project_management_graph` | 同上。 |
| `Node::send_new` / `send_new_with` | 调用方是 `autonomy`、`management`、`routing`、`service` 与 `lab` 实验，全部 Linux。 |
| `Node::retire_member` | 只在 Linux 的授权/自治路径上退役成员。 |
| `stun::withdraw_stun_target` | 只由 Linux 的服务连接路径（`service/connectivity`）调用。 |
| `runtime::handle` | 同步消费者的共享执行器，使用者全是 Linux 服务面与测试。 |
| `stream::GUEST_DATA_QUEUE`、`into_guest`、`discard_local_publications`、`Framed::guest` | Guest 数据面由 Linux 的 `service/guest` 承担。 |
| `stream::DirectTcpListener::poll_ready` | 直连监听器只存在于 Linux 的服务传输层。 |
| `tcp::Carrier::poll` / `poll_tracked` / `discard_local_publications` | 调用方是 `service/guest` 与 `autonomy`，均为 Linux。 |
| `path_policy_runtime` 的 `generation`/`blocked`/`fallback_count`/`fallback_paths`/`bind_stale` | 由 `controller` 写入、由 Linux 运行时 API 读取的治理状态。 |

### A3. 关于 `dead_code`

本轮没有新增任何 `#[allow(dead_code)]`。目标平台上的 `dead_code` 只按「调用者是否被
门控掉」处理：有调用者但没放宽的，放宽调用者；调用者只在 Linux 的，把被调用项一起门控。

## B. 需要平台 trait 抽象（`crates/bee-node/src/platform.rs`）

边界 trait `Platform` 收敛四件事，运行时不认识平台名字：

1. **设备接入**——`attach_device(DeviceSpec) -> Result<Self::Device>`。
   `DeviceSpec` 携带一个已打开的描述符、接口名与是否带 `virtio_net_hdr`。
   Linux 实现走 `Tun::from_host_file`（`TUNGETIFF` 回读核验）；Android 的 VpnService
   交付的就是一个已建好的 TUN 描述符，因此另设 `Attached`——**不创建、不 ioctl、只读写**，
   这是 Android 的唯一接入入口。`tun.rs` 本身保持 linux-only。
2. **地址与路由物化**——`apply_routes(&AddressPlan) -> Result<Applied>`。
   `Desired` 的内容被镜像成平台无关的 `AddressPlan`；Linux 实现在已验证的兄弟 netns 里
   逐条跑 `ip`，Android 实现走 `VpnService.Builder`。
3. **外层 socket 初始化**——`prepare_socket(&UdpSocket)`。Linux 实现是
   `configure_mesh_pmtu`；Android 在此 `protect(socket)`，否则外层流量会回灌进 VpnService。
4. **能力报告**——`capabilities() -> Capabilities { icmp, kernel_forwarding, raw_sockets }`。
   运行时按能力选路径，而不是按 `cfg` 猜：Android 应用进程三者皆无（ICMP 与转发只能由
   VpnService 承担），Linux 三者皆有。

`Applied { version, generation }` 是物化的唯一确认形式：**版本 + 设备代次**必须同时匹配。
只比版本会让「换了 TUN 但版本没变」被误认为已物化。

`management/routes.rs` 的 `Desired` 本轮不改结构（其 `version`/`addresses`/`routes` 三个
字段已是平台无关形状）；解耦通过 `AddressPlan` 这一层镜像完成，`Routes::apply` 的实现
逻辑原样保留，Android 实现只需实现 `Platform::apply_routes`。

**没有新增跳过物化检查的开关。** `Node::require_address_routes()` 与
`Node::confirm_address_routes(version)` 的既有语义不变；平台必须在返回 `Applied` 之前
真正应用完整版本，版本没到就返回 `PLATFORM_ROUTES_NOT_MATERIALIZED`。

## C. Android 必须禁用（保持 linux-only）

| 模块 / 组 | 原因 |
|---|---|
| `tun.rs` | `/dev/net/tun` + `TUNSETIFF`/`TUNGETIFF`/`TUNSETOFFLOAD` + `ifreq` 布局 + `setns(CLONE_NEWNET)`。Android 没有 `/dev/net/tun`，TUN 只能由 VpnService 交付。 |
| `permit.rs` 及 `permit/discovery.rs`、`permit/interface.rs`、`permit/isolated.rs` | permit 的核心是「在**某一个**网络命名空间里核对接口与 socket」，依赖 `SO_NETNS_COOKIE`（Android bionic 无此常量）、netlink `RTM_GETADDR`、`SIOCGIFCONF` 与 `/proc/thread-self/ns/*`。 |
| `native.rs` 与其 `native/tcp.rs` | `SO_BINDTODEVICE` 回读、`IP_MTU_DISCOVER`/`IP_RECVERR` 错误队列、`SO_ORIGINAL_DST` 形态的接收核验，以及 `guarded` TCP listener 的 `SO_COOKIE` 绑定。Android 无 `SO_BINDTODEVICE` 的对应语义（VpnService 的 `protect` 是另一回事），也没有错误队列。 |
| `bind.rs` | 通过 netlink 枚举地址与设备类型（`IFA_FLAGS`，Android bionic 缺失该常量）、`/proc/thread-self/net/if_inet6`、`ARPHRD_*` 判物理网卡。Android 的接口集合由 VpnService 决定，没有「选出物理网卡」这一步。 |
| `service/`（含 `service/host.rs`、`service/host/*`、`service/tcp.rs`、`service/guest/*`） | 系统服务面：systemd fd 3 激活（`LISTEN_FDS`/`LISTEN_PID`）、`/proc/self/fd` 交接、`setns` 进入业务命名空间、降权 `setuid`、`/proc/self/task` 计数。Android 没有 systemd，也没有可供 `setns` 的子命名空间。 |
| `management.rs`、`management/routes.rs`、`management/sync.rs` | 地址与路由的物化依赖 `Command::new("ip")` 与在**已有**网络命名空间内逐条应用；Android 的路由只能由 VpnService 在建立隧道时一次性声明，不能事后 `ip route add`。`Desired` 的形状已经平台无关，实现留待 VpnService 平台层。 |
| `enrollment.rs`、`journal.rs`、`rejoin.rs`、`hostconfig.rs` | 全部以 `management::Config`、`service::host::policy` 为前置；这两者都在 C 类。 |
| `controller.rs`、`autonomy.rs`、`bench.rs` | 依赖 `enrollment`/`management` 的成员与治理状态，以及 `bench` 的内核 TCP/UDP 通道；放宽会连带牵出上百处函数体引用。 |
| `connectivity/` | `mapping`（UPnP/NAT-PMP/PCP 网关发现依赖 `/proc/thread-self/net/route` 与物理接口）、`dht`（`native::dht` 的 permit 通道）、`discovery`（`native::member` 的成员栅栏与 `enrollment`）。放宽实测新增 74 处错误，故保持 linux-only。 |
| `netif.rs` | 只服务于 `connectivity-mapping`，随其一起禁用。 |
| `joint.rs`、`device_fault_tests.rs`、`mtu_tests.rs`、`stun_tests.rs` 等测试模块 | 隔离内核夹具，依赖 `unshare`/`setns`/`SO_BINDTODEVICE`；它们本来也只在 Linux 测试轮次运行。 |

## D. Android 编译通过（第二阶段已完成）

第二阶段的改动只做**门控与别名**，不改任何 Linux 代码路径：

| 位置 | 原缺失项 | 修法 |
|---|---|---|
| `lib.rs` | `permit`/`native` 无法引用 | 新增 crate 级 `HostPermit`：Linux 是 `permit::HostPermit` 的再导出，Android 是 `std::convert::Infallible` 的类型别名。 |
| `node.rs` `bind_with_permit` | `permit::HostPermit` 参数 | 整函数 `cfg(linux)`：入口本身就是「加载受保护声明」的特权路径，Android 走 `bind_with_policy`，不存在空 permit 的伪装。 |
| `node.rs` socket 创建 | `native::bind_udp`、`configure_mesh_pmtu` | 按平台分开：Linux 仍走 permit 建 socket 并开启 PMTU 错误归属；Android 直接 `UdpSocket::bind` + `set_nonblocking`，没有错误队列可开。 |
| `node.rs:89` `PmtuSent` | `native::PMTU_QUOTE_LEN` | 结构体 `cfg(linux)`：引用记录只服务于 `IP_RECVERR` 的错误比对。 |
| `node.rs` 反射观测 | `observe_bootstrap_address` | 调用点 `cfg(linux)` 并注明原因：Android 不做 STUN 反射观测，不记录任何外部地址。 |
| `native_io.rs` | `permit::*`、`native::*` | `native` 字段类型改为 `HostPermit` 别名；`transport_policy`/`policy_name`/`check_alive`/`close`/`check_sockets`/`send_udp_checked`/`recv_udp` 的 permit 分支改为 `cfg(linux)` 的提前返回。直接策略计价抽成 `charge_direct_send`，两端共用同一份规则。 |
| `native_io.rs` `clear_closed_native` | `Node::{enrollment, service_plane, management_plane}` | 三个字段的定义本就是 linux-only，把赋值放进同一条 `cfg(linux)` 块。 |
| `neighbor_transports.rs` | `native::{PMTU_QUOTE_LEN, MeshUdpError, mesh_udp_error}` | `pmtu_sent` 字段、`remember_udp_send`、`lower_udp_pmtu`、`apply_udp_error`、`drain_udp_errors` 全部 `cfg(linux)`；`Node::drain_udp_errors` 在非 Linux 上是「没有错误可排空」的等价实现，返回 `false`。 |

### Android 上显式拒绝的能力

Android 没有 permit 与 `IP_RECVERR`，因此下列能力在**编译期**就不存在，而不是运行期
悄悄跳过——调用方拿不到可以「假装成功」的入口：

| 能力 | Android 的状态 | 拒绝形式 |
|---|---|---|
| permit 声明的绑定（`Node::bind_with_permit`） | 不存在 | 符号不存在：编译期错误，不会退化成空 permit。 |
| permit 管辖的 socket 复核（`check_sockets`） | 无声明可复核 | socket 就是它自己，返回 `Ok(())`；不伪造一个「已核验」。 |
| 内核 PMTU 错误归属（`configure_mesh_pmtu`） | 无错误队列 | 不设置任何 sockopt；`drain_udp_errors` 恒为 `false`。 |
| PMTU 观测采纳（`lower_udp_pmtu`） | 无内核证据 | 入口不存在，观测表只能由测试显式注入。 |
| STUN 反射地址观测（`observe_bootstrap_address`） | 不做反射观测 | 调用点不存在，且不写入任何外部地址。 |
| 成员治理面（enrollment/service/management plane） | 字段不存在 | `clear_closed_native` 无需释放，编译期即无此状态。 |

## E. 已实测的验收结果

| 检查 | 结果 |
|---|---|
| `cargo check -p bee-node --lib --locked` | 通过 |
| `cargo clippy -p bee-node --all-targets --locked -- -D warnings` | 通过 |
| `cargo test -p bee-node --lib --locked` | **841 passed / 0 failed / 23 ignored**，与本轮改动前完全一致。 |
| `cargo check -p bee-node --lib --target aarch64-linux-android --no-default-features --features connectivity,connectivity-dht --locked` | **通过，0 error，0 warning**。此前 25 条 `dead_code` 已按「调用者是否被门控掉」逐条处理：调用者只在 Linux 的被调用项一并收回 linux-only（见 A2），没有新增任何 `#[allow]`。 |
| `cargo build -p bee-cli --features lab --locked` | 通过 |
| `scripts/member-daemon-check.py --run` | 通过（所有用例），但需先与成员 VIP 物化同步，见下。 |

`member-daemon-check.py` 在干净基线上同样会以 `OWNED_CHILD_EXITED` 失败：脚本在
`keepers[1]` 里启动 backend 并 `bind(members[1].ipv4, 8080)`，而这个地址要等成员 1
完成地址物化后才会出现在该命名空间里，两者之间没有同步（实测失败原因是
`EADDRNOTAVAIL`）。固定 sleep 不够：地址会在每次重新物化时短暂摘除。把 backend 启动
包成「失败后隔 8 秒重试」之后，基线与本分支都输出 `PASS_OWNED_DAEMON`，用例集合完全
一致（含 `authenticated_tcp_payload` 的 65536 字节 sha256、双栈 UDP/ping、
`stop_sigint_sigterm_cleanup_and_restart`）。这是脚本自身的竞态，不在本次改动范围内，
未修改脚本。

## F. Android 侧尚未实现的部分

`platform.rs` 已经定义了契约，但 `Platform for VpnService` 的具体实现需要在 Android 工程里
写（VpnService.Builder、`protect`、fd 交接），本仓库不包含该工程。`bee-node` 现在可以在
`aarch64-linux-android` 上编译；在真实 Android 上运行成员还差 VpnService 实现本身。

## G. JNI 入口与「Android 缺的不是端口，是治理面」

`crates/bee-node/src/jni.rs`（`cfg(target_os = "android")`）导出
`Java_io_github_sunnysab_apiary_NativeBridge_native*`，与 Kotlin 侧
`NativeBridge` 的 `@JvmStatic external fun` 一一对应。`[lib] crate-type =
["cdylib", "rlib"]` 让 Android 目标产出 `libbee_node.so`，Linux 侧仍然以 rlib 被
`bee-cli`、fuzz 与 harness 引用。

`nativeProtect` 走 Kotlin 注册的 `VpnService.protect(int)` 回调（`GlobalRef` +
`CallBooleanMethod`），因为 Rust 侧无法直接调用 Java 方法；未注册时一律返回 `false`，
调用方必须据此放弃该 socket。这是 VpnService 语义的一部分，不是 bee-node 的功能。

`nativeStart` 在当前 Android 目标上以 `EMBEDDED_RUNTIME_UNAVAILABLE` 失败，
**不启动线程、不建状态机**。原因不是「Android 不支持」，而是 `serve_embedded` 位于
`service` 控制面，而控制面依赖 Linux 治理面状态：

| 缺失项 | 说明 |
|---|---|
| `Node::{enrollment, service_plane, management_plane}` | 三个治理面字段整体 `cfg(linux)`；它们是成员资格、服务注册与治理提交的载体。 |
| `Node::{check_member_lease, address_view, managed_business_ready, send_mesh, …}` | 治理面的读取与推进方法，同样只存在于 Linux。 |
| `tun`、`permit`、`bind`、`enrollment`、`journal`、`rejoin` | `service` 的 crate 级依赖，全部是 C 类模块。 |

实测把 `pub mod service;` 放宽到 Android 会新增三百余条编译错误（E0599 方法不存在约
154 条、E0609 字段不存在约 93 条、E0433 模块不存在 34 条，其余为函数缺失、import 失败与
类型不匹配）。根因不是门控写法，而是 `Node` 的治理面整套缺席。因此这不是「放宽几个类型」
能收的活，而是需要**一套不依赖 Linux 网络命名空间与 Linux 治理面状态的 Android 运行时**：
成员准入、票据验证、IPAM 地址分配、治理提交，以及与之配套的 `Platform for VpnService`。
`Bridge::materialize` 也拿不到 `Desired`——没有地址视图就没有可物化的意图。这是独立的一步。

其余四个入口在 Android 上仍然真实工作：`nativeStop` 幂等返回成功（停机只走控制通道的
`node.stop`，不另造取消通道）；`nativeSetTunFd` 立即接管描述符并在返回前关闭它，代次早于
水位时报 `STALE_GENERATION`；`nativeOnNetworkChanged` 维护代次水位；`nativeProtect` 如上。
`bee-node` 目前没有网络变化通知入口，因此该函数只记录代次，不发明 Rust 侧还不支持的通知
机制。
