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

本轮只动**模块级门控**；函数体内的 `#[cfg(target_os = "linux")]` 保持原样。理由是同一批
hunk 上有并行的数据面改动，函数体级门控留给后续由数据面所有者同步。这也意味着：一个模块
只有在**模块级放宽后 Android 编译零新增错误**时才被放宽，否则宁可保持 linux-only，不留
「模块存在但函数体分支被 cfg 掉」的半成品组合。

## A. 已放宽到 `cfg(any(target_os = "linux", target_os = "android"))`

逐个模块在 Android target 上实测（`aarch64-linux-android`，
`--no-default-features --features connectivity,connectivity-dht`），**新增错误数为 0**：

| 模块 | 平台依赖 | 说明 |
|---|---|---|
| `authorization.rs` | `open(O_NOFOLLOW\|O_CLOEXEC)`、`geteuid()` | 都是 POSIX/Android 具备的 libc；权限模型是文件与 UID，与内核网络栈无关。 |
| `fs.rs` | `renameat2(RENAME_NOREPLACE)` | Android 的 bionic 有 `SYS_renameat2`；语义是原子替换，不是 Linux 编排。 |
| `identity.rs` | `open(O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK)`、`geteuid()`、`mkfifo` | 身份文件保护，Android 应用私有目录同样成立。 |
| `management_rpc.rs` | 无 | 纯编解码，没有任何平台调用；此前只是因为同批模块被一起门控。 |
| `platform.rs`（新增） | `fcntl(F_GETFL)`、`libc::if_nametoindex`（仅 Linux 实现） | 平台边界本身两端都编译；Linux 实现单独门控。 |

`lib.rs` 里另有几处**导出**同步放宽，避免出现「模块在、导出不在」：

- `pub use stun::{MappingSample, MappingSummary}` 保持 linux-only（见 C 类 `stun` 的映射汇总）。
- `stun.rs` 的自由函数与 `StunObservation` 仍是平台无关的，只有 `mapping_summaries`
  这一组 Linux 观测因读取 `/proc` 与 socket cookie 而留在 linux。
- `native`/`permit` 保持 linux-only：放宽它们会牵动 `node.rs`、`native_io.rs`、
  `neighbor_transports.rs` 的**函数体**引用（`native::PMTU_QUOTE_LEN`、
  `native::MeshUdpError`、`permit::HostPermit` 字段），这些是本轮禁改区。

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

## D. 放宽后 Android 编译仍失败的位置（本轮未修，全部在禁改区）

模块级放宽完成后，`aarch64-linux-android` 仍有 **20 个错误**，全部落在本轮不得改动的文件里。
它们与本次放宽无关（放宽前即存在，放宽后数量不变）：

| 位置 | 缺失项 | 归属 |
|---|---|---|
| `neighbor_transports.rs:556,649,655,675,692,705` | `native::PMTU_QUOTE_LEN`、`native::MeshUdpError`、`native::mesh_udp_error` | 函数体引用；`native` 保持 linux-only |
| `node.rs:89,453,457` | `native::PMTU_QUOTE_LEN`、`native::bind_udp`、`native::configure_mesh_pmtu` | 函数体引用 |
| `node.rs:377,396` | `permit::HostPermit` | 函数签名引用 |
| `native_io.rs:6,14,60,128,139` | `permit::HostPermit`、`native::*` | 函数体引用 |
| `native_io.rs:270-272` | `Node::{enrollment, service_plane, management_plane}` 字段 | 字段门控属 `node.rs` |
| `node.rs:4246` | `observe_bootstrap_address`（`autonomy::reflection`，linux-only） | 函数体调用 |

要让 Android target 真正编译通过，需要把 `node.rs`、`native_io.rs`、`neighbor_transports.rs`
里对 `native`/`permit` 的引用改成走 `platform` trait，并给 `Node` 的三个字段一个平台无关的
归属。这是平台化的第二阶段，与并行中的数据面改动在同批 hunk 上，故本轮不做。

## E. 已实测的验收结果

| 检查 | 结果 |
|---|---|
| `cargo check -p bee-node --lib --locked` | 通过 |
| `cargo clippy -p bee-node --lib --locked -- -D warnings` | 通过 |
| `cargo check -p bee-node --lib --target aarch64-linux-android --no-default-features --features connectivity,connectivity-dht --locked` | **失败**，56 处错误定位（20 个 error），与放宽前的错误集合逐行相同，仅 `lib.rs` 行号因新增 `mod platform` 后移 2 行。全部落在 D 类禁改区。 |
| `cargo build -p bee-cli --features lab --locked` | 通过 |
| `scripts/member-daemon-check.py --run` | 通过（所有用例），但需先在 backend 绑定 VIP 前留出成员物化 VIP 的时间，见下。 |

`member-daemon-check.py` 在干净基线上同样会以 `OWNED_CHILD_EXITED` 失败：脚本在
`keepers[1]` 里启动 backend 并 `bind(members[1].ipv4, 8080)`，而这个地址要等成员 1
完成地址物化后才会出现在该命名空间里，两者之间没有同步。给 backend 启动前加 8 秒等待后，
基线与本分支都输出 `PASS_OWNED_DAEMON`，用例集合完全一致（含 `authenticated_tcp_payload`
的 65536 字节 sha256、双栈 UDP/ping、`stop_sigint_sigterm_cleanup_and_restart`）。
这是脚本自身的竞态，不在本次改动范围内，未修改脚本。

## F. Android 侧尚未实现的部分

`platform.rs` 已经定义了契约，但 `Platform for VpnService` 的具体实现需要在 Android 工程里
写（VpnService.Builder、`protect`、fd 交接），本仓库不包含该工程。当前 Android 能编译
`platform.rs` 与 A 类模块；成员完整运行还差 D 类重构与 VpnService 实现。
