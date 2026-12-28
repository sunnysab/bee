# Bee DCO 内核模块

`bee_dco.ko` 是 Linux 可选内核数据面模块，在初始网络命名空间创建三层虚拟网卡 `bee0`。它可以在一个 IPv4 或 IPv6 UDP socket 上中继 Bee DATA，或作为 IPv4 或 IPv6 业务的加密端点。中继逐跳验证和生成 HopAuth，保留端到端密文和计数器。端点使用 ChaCha20-Poly1305 加解密。`bee-dataplane` 为内核和用户态提供相同的 DATA 头编解码、AEAD 附加数据编码和重放窗口算法。

内核模块及其与用户态共享的 `crates/bee-dataplane/src/data.rs`、`replay.rs` 使用 GPL-2.0-or-later 许可证，许可证正文见 [`LICENSE`](LICENSE)。Linux 的 `MODULE_LICENSE("GPL")` 是内核识别的模块许可标志，具体许可版本以源码中的 SPDX 标识为准。

Linux 上的 `Node::bind_relay` 支持专用中继，`bee_platform::dco::Binding` 提供显式控制接口。常规 `Node::bind` 和成员守护进程默认使用用户态后端。纯中继成员可通过 [`kernel_relay`](../docs/member-daemon.md#内核中继) 启用自动授权，端点成员可通过 [`kernel_endpoint`](../docs/member-daemon.md#内核端点) 启用内核数据面。模块仅处理已授权的 Bee DATA，其他 UDP 负载交给用户态。

模块向 Generic Netlink 注册 family `bee_dco`，并声明模块别名 `net-pf-16-proto-16-family-bee_dco`。安装到 `/lib/modules/<kernel.release>/` 并执行 `depmod` 后，成员在 `--mode userspace` 下选择 `kernel_endpoint` 或 `kernel_relay` 时，查询 `bee_dco` family 会触发内核请求 `modprobe` 加载当前内核对应的 `bee_dco`；成员进程不需要 `CAP_SYS_MODULE`，也不需要单独的 systemd 加载服务。模块缺失、签名被拒绝或加载失败时，`"auto"` 按能力检查失败回退用户态，显式 `true` 报错。也可以显式执行 `modprobe bee_dco` 预加载。验证和回归使用隔离 QEMU 客体，避免不匹配模块影响宿主内核。

## 编译

从完整仓库构建，需要 GNU Make、kmod、目标内核构建目录和与该内核 Rust 元数据匹配的编译器。内核需启用 `CONFIG_RUST`、`CONFIG_KEYS`、`CONFIG_NET_UDP_TUNNEL`、`CONFIG_CRYPTO_LIB_SHA256`、模块和模块卸载，并提供 `hmac_sha256_preparekey`、`chacha20poly1305_encrypt_sg_inplace` 和 `chacha20poly1305_decrypt_sg_inplace`。不同发行版构建的同版本 `rustc` 也可能触发 `E0514`。签名强制策略要求目标内核信任模块签名。

```sh
cd kernel-dco
make KDIR=/path/to/guest/kernel/build W=1
modinfo ./bee_dco.ko
```

默认 `KDIR` 是当前运行内核的构建目录。内核模块不使用仓库的用户态 Rust 版本约束。构建时优先使用显式 `RUSTC`；若 `rustc` 是 rustup 代理，按内核 `CONFIG_RUSTC_VERSION_TEXT` 查找已安装的对应版本，找不到时核对本地 stable。不会自动安装工具链。发行版编译器可用 `make KDIR=/path/to/build RUSTC=/path/to/rustc` 指定，DKMS 使用同一 Makefile。加载前须确认模块与目标内核版本和 Rust 元数据匹配；验证和测试使用自有隔离 QEMU 客体，容器和网络命名空间共享宿主内核。

## 节点自动授权

在 Linux 主机加载模块后，使用具有网络管理权限的进程运行专用中继。进程需要能使用进程密钥环、`add_key` 和 `keyctl`。中继身份必须有中继权限，两端必须有数据权限。该入口使用静态成员信任表、单个 IPv4 或 IPv6 UDP socket 和至少两个初始邻居，可通过 `add_peer` 添加其他受信邻居，每个邻居使用同一地址族内独立的地址和端口组合。该入口不接管动态入网、原生传输许可或需要逐包检查内层 ACL 的节点。

```rust
use bee_core::{Result, identity::{Identity, Trust}, NodeId};
use bee_node::Node;
use bee_platform::dco::RelayBackend;
use std::net::SocketAddr;

fn relay(
    local: Identity,
    trust: Trust,
    bind: SocketAddr,
    peers: [(NodeId, SocketAddr); 2],
) -> Result<Node> {
    Node::bind_relay(local, trust, bind, peers, RelayBackend::Kernel)
}
```

1. 两端通过 `add_peer` 和 `set_route` 把对端的下一跳设为中继。三个节点持续调用 `poll(wall, now)`，其中 `wall` 是 Unix 秒，`now` 是单调递增的毫秒。通过 `probe_all` 和 `begin_neighbor` 验证相邻节点及 UDP 地址。
2. 一端通过 `begin_session` 与另一端完成端到端握手。发送端调用 `install` 安装一条经过中继的路径。单向路径激活后即可转发。反向路径及其他邻居的路径可以独立增删。多跳路径允许混用用户态与内核中继，沿途成员均须受信，两端具有数据权限，中间节点具有中继权限。本机只接管入向邻居与出向邻居之间的一跳转发。等待授权期间丢弃 DATA，控制报文仍交给用户态。
3. 中继在 `poll` 中复查路径、标签、邻居身份、HopAuth 代次、地址及帧预算。仅从未接收过 DATA 的标签可交给内核。租约最多 3 秒，受整张表中最早到期的路径和端点限制；运行时每 500 毫秒尝试续约，调用方应以更短间隔轮询。进程密钥的期限受安装时最早到期的路径限制。签名刷新改变该期限后，控制面用 `RELAY_REPLACE` 更换进程密钥，保留仍有效的认证上下文和重放窗口。已过期的授权须重新建路。
4. `kernel_relay_active()` 表示节点最近确认的本地绑定状态。验证转发时，分别发送两个方向的 IP 包，核对接收端 `receive_ip()` 的内容以及 `bee0` 的发送增量。停止轮询超过租约时，内核应独立停止转发。

调用 `set_relay_backend(RelayBackend::Userspace, wall, now)` 或 `set_relay_backend(RelayBackend::Kernel, wall, now)` 切换中继后端。授权仍有效的路径沿用原标签和逐跳重放窗口，端到端计数器由两端继续维护。切换到用户态前，内核先停止接收并等待网络读者退出，再交回完整的窗口。交接结果不确定时停用受影响的路径，重新建路后方可通信。切换期间在途包仍可能丢失。

邻居换钥时，节点在确认新 HopAuth 密钥前撤销经过该邻居的路径。邻居下线或调用 `revoke_relay_peer(peer, wall, now)` 撤销成员信任时，其他邻居之间的路径保留原有重放窗口。发布路径策略前，节点先撤销新策略禁止的路径。若无法安全更新，节点停用整个绑定。进程重启时调用方需提供更新后的信任表。

## Linux Rust 控制接口

调用方提供已绑定的独占 IPv4 或 IPv6 UDP socket。控制请求同步等待内核回复，单次接收等待上限为 1 秒。成功绑定后，通过 `binding.socket()` 处理控制报文，只在授权仍然有效时续约。不要把这个 socket 同时交给用户态 DATA 处理器。

直连成员可使用 `Binding::direct(socket, &trust, endpoint, data, neighbor, seconds)`。其中 `data` 和 `neighbor` 分别是已完成消息交换但未调用 `finish` 和 `finish_neighbor` 的 `bee_core::session::Handshake`。两次握手可以由不同端发起。此调用消耗两个握手，检查成员数据权限、网络、双方节点 ID、证书时间和路径字段。它使用 Linux 进程密钥环创建专用 `logon` 密钥，密钥有效期受双方证书和换钥期限限制。安装失败或绑定对象释放时请求撤销该密钥。运行环境须允许 `add_key` 和 `keyctl`。

`endpoint` 的类型是 `bee_core::session::dco::DirectEndpoint`。调用方从已授权路径提供本端和对端节点 ID、内层 IPv4 或 IPv6 地址对、已验证的远端 UDP 地址、入向和出向路径、帧预算及 TTL。该入口适用于同一成员兼任邻居与端到端对端的直连场景。结构检查不能证明路径授权；调用方仍须核对路径租约、端点归属和包策略，并在成员或路径撤销时立即解绑。需要动态包 ACL、重新绑定或分片协商时使用用户态后端。

已由独立控制程序签发专用密钥时，使用序列号绑定：

```rust
use bee_platform::dco::{Binding, Mode};
use std::{io, net::UdpSocket};

fn attach_relay(socket: UdpSocket, serial: u32) -> io::Result<Binding> {
    Binding::attach(socket, Mode::Relay, serial, 3)
}
```

端点使用 `Mode::Endpoint`。调用 `binding.renew(3)?` 显式续约，调用 `binding.detach()?` 解除绑定并关闭持有的 socket。控制操作失败时检查返回的系统错误；超时意味着执行结果未知，禁止用同一会话重新安装或在用户态继续处理。直接丢弃对象会关闭持有的描述符，释放端口的时机见下文。

## Bee DATA 中继

使用 Generic Netlink family `bee_dco`，版本为 1。配置命令要求管理员权限。`CAPS_GET` 返回的 `FEATURES` 位掩码中，`0x02` 表示支持 `RELAY_SET`，`0x08` 表示续约和解绑会校验绑定身份，`0x10` 表示支持绑定时设置租约。自动授权的中继额外要求 `0x20` 和 `0x40`。中继和端点都要求 `0x08`、`0x10` 及对应的模式能力。缺少所需能力时，显式请求内核后端会返回错误。

1. 在主机中绑定专用 IPv4 或 IPv6 UDP socket。控制程序只为已验证来源地址、路径、方向密钥和有效期的全新路径签发授权，租约不得超过授权剩余期限。
2. 在调用进程可写且归其所有的密钥环中创建专用 `logon` 密钥，描述以 `bee:relay:` 开头。载荷是按入向标签严格递增排列的记录，每条 166 字节，无填充。双向中继分别安装两条记录。
3. 发送 `RELAY_SET`（15），携带 `SOCKET_FD`（21）、`LEASE_SECONDS`（22）和 `KEY_SERIAL`（30），属性均为本机字节序 `u32`。命令一次性绑定整个表并启动租约，活动期间重复绑定返回 `EBUSY`。
4. 加密绑定生效后，续约（`LEASE_SET`）和解绑（`SOCKET_CLEAR`，11）都必须携带原 socket 的 `SOCKET_FD` 和原授权的 `KEY_SERIAL`。只接受同一 socket 对象和序列号，旧绑定的请求返回 `ESTALE`。已过期或撤销的授权不能续约（`ETIME`），仍可显式解绑。
5. 解绑命令停用绑定，等待网络读者退出，撤销专用密钥并清除内存。该密钥只用于一次绑定。更换路径或密钥时使用新的认证上下文；禁止用新序列号重新导入旧上下文来重置窗口。控制程序不能同时在用户态处理已交给内核的 DATA。

能力位 `0x20` 表示支持 `RELAY_REPLACE`（17）。向活动中继提交 `SOCKET_FD`、当前 `KEY_SERIAL`、新的 `LEASE_SECONDS` 和 `NEXT_SERIAL`（33）。新序列号指向描述以 `bee:update:` 开头的完整中继表。沿用标签时前 102 字节必须完全一致，后 64 字节填零，内核共享原有的认证上下文和重放窗口。新增标签使用全新路径及有效的方向密钥，省略的标签停止转发。清空全部路径使用解绑命令。

更新成功后旧序列号失效，后续操作使用新序列号。已过期的授权和端点绑定不支持更新。更新超时时撤销新旧授权，关闭绑定，重新建路。

能力位 `0x40` 表示支持中继重放窗口交接。两条命令都要求管理员权限。

- `RELAY_TAKE`（18）接管用户态中继。控制程序先停止处理该表的 DATA，等待在途处理结束，再提交与 `RELAY_SET` 相同的三个属性和必填的二进制属性 `WINDOWS`（42）。专用 `logon` 密钥的描述必须以 `bee:take:` 开头，载荷沿用完整中继表格式。`RELAY_SET` 只接受 `bee:relay:`。内核核对窗口条数和每条入向标签，初始化全部窗口后才启用绑定和租约。
- `RELAY_RELEASE`（19）只携带 `SOCKET_FD` 和当前 `KEY_SERIAL`。仅活动中继可交回窗口。内核先为整张表预留回复空间，再停止接收并等待网络读者退出，复查授权后导出最终窗口，撤销密钥并完成解绑。成功时返回一条非 multipart 消息，包含 `WINDOWS`。等待期间授权失效时仍完成解绑，返回 `ETIME`，不交回窗口。

`WINDOWS` 按入向标签严格递增，每条 266 字节，无填充。各字段均为大端序，依次为入向标签（`u16`）、最高计数器 `highest`（`u64`）和按数组下标排列的 32 个 `u64`。计数器 `c` 对应第 `(c / 64) % 32` 个字的第 `c % 64` 位，从零和最低位起算。非零的 `highest` 必须已置位。空窗口全零，接收过计数器零后对应位为一。

用户态仅在收到并校验全部最终窗口后恢复处理。回复丢失或交接结果不明时，停止使用旧上下文，撤销授权并重新建路，禁止从旧窗口或空窗口继续转发。

能力位 `0x80` 表示支持外层 IPv6 UDP。单次绑定使用同一地址族，IPv6 必须指定无作用域编号的单播地址，不接受地址映射、链路本地地址和通配地址。IPv6 的授权前缀为 `bee:relay6:`、`bee:update6:`、`bee:take6:` 和 `bee:endpoint6:`。将以下 IPv4 格式开头的两个 4 字节外层地址各替换为 16 字节 IPv6 地址，其余字段偏移增加 24。中继记录为 190 字节，端点记录为 397 字节。窗口记录保持 266 字节。

下表描述外层 IPv4，记录内整数均为网络字节序：

| 偏移 | 字段 | 长度（字节） |
| --- | --- | --- |
| 0 | 来源 IPv4、目标 IPv4 | 4 + 4 |
| 8 | 来源端口、目标端口 | 2 + 2 |
| 12 | 入向标签、出向标签、含 HopAuth 的帧预算（1200–1472） | 2 + 2 + 2 |
| 18 | `SessionScope::bytes()`、路径 ID、非零代次 | 32 + 16 + 4 |
| 70 | 入向 epoch、出向 epoch | 16 + 16 |
| 102 | 入向 HopAuth 密钥、出向 HopAuth 密钥 | 32 + 32 |

绑定期间内核独占 `0x11`、`0x12` 前缀，其他数据报交给用户态。此 socket 不能复用可能与 DATA 前缀冲突的 STUN 事务。内核按入向标签查表，校验来源、帧预算、TTL 和认证码。每条记录有独立的 2048 位窗口，认证后在锁内复查授权并提交计数器。只有成功提交的包才会发往下一跳，TTL 减一，标签和 HopAuth 更新。`bee0` 统计隧道发送，接收端还需核对标签、认证码和解密结果。

租约过期或密钥撤销后，新的认证提交被拒绝，已提交的发送可以完成。后台任务清除过期授权，续约不会恢复旧表。只要外部仍持有 socket，内核继续接收控制报文并丢弃 DATA，直到显式解绑。加密模式下，租约任务每秒检查一次 socket 文件引用；只剩模块自身引用时自动解绑并释放端口。复制或继承的描述符也会保留绑定。需要立即停止时使用 `SOCKET_CLEAR`。

## Bee DATA 端点

`ENDPOINT_SET`（16）要求 `FEATURES` 的 `0x04` 与 `0x100`，后者表示支持双栈地址和分片协商。成员守护进程还要求多端点能力 `0x200`。先在主机中启用 `bee0` 并配置内层地址和路由。命令使用与 `RELAY_SET` 相同的 socket、租约和解绑规则，两种模式互斥。专用 `logon` 密钥描述以 `bee:endpoint:` 开头。外层 IPv4 的载荷为 373 字节：前 166 字节使用中继记录格式，路径 ID 和代次表示入向路径，其后为以下网络字节序字段。

| 偏移 | 字段 | 长度（字节） |
| --- | --- | --- |
| 166 | 内层本地 IPv4、远端 IPv4 | 4 + 4 |
| 174 | 发起方和响应方节点 ID | 32 + 32 |
| 238 | 端到端会话 epoch | 16 |
| 254 | 本端发送方向（发起方 0，响应方 1）、发送 TTL | 1 + 1 |
| 256 | 端到端接收、发送密钥 | 32 + 32 |
| 320 | 出向路径 ID、出向代次 | 16 + 4 |
| 340 | 标志，位 0 表示双方已协商分片，其余位为零 | 1 |
| 341 | 内层本地 IPv6、远端 IPv6 | 16 + 16 |

只可安装从未收发数据的全新会话。内核从序号 0 开始分配，发送上限为 `2^32` 个序号，会话从安装起最多使用 3600 秒。安装程序必须保证同一方向的密钥只安装一次；模块无法识别用不同密钥环对象重复提交的同一密钥。解绑或过期后须重新协商，禁止切回持有旧密钥的用户态会话。

每条记录至少授权一对内层地址，不使用的地址族两个地址均填零。端点校验完整 IP 包的长度和地址对。未协商分片时仅接受完整的 `0x11` DATA 帧，`bee0` 的 MTU 应不超过帧预算减 44 字节。协商分片后，超过预算的报文使用 `0x12` 帧，每片分别认证，同一 IP 包一次预留连续计数器。重组仅接收通过认证和重放检查的分片，单会话最多 8 组、64 KiB，每组最多 64 片，首片开始计时 5 秒。接收端验证 HopAuth、AEAD 和内层地址后，在同一把锁下提交逐跳和端到端窗口。成员守护进程可通过 [`kernel_endpoint`](../docs/member-daemon.md#内核端点) 自动建立直连或经中继的授权。同一 socket 最多同时重组 32 组、256 KiB。逐包过滤使用用户态后端。

`ENDPOINT_ADD`（20）使用同一 socket 的 `SOCKET_FD`、任一有效端点的 `KEY_SERIAL`、待加入端点的 `NEXT_SERIAL` 和 `LEASE_SECONDS`，最多共 4 个端点。入向按标签选择，出向按内层地址对选择。每个端点独立维护计数、重放窗口、重组和租约。`SOCKET_CLEAR` 仅清除指定端点，最后一个端点被清除或回收后自动解绑。

### 端点路径更新

能力位 `0x400` 表示支持 `ENDPOINT_REPLACE`（21）。自动授权端点要求此能力。向活动端点提交原 socket 的 `SOCKET_FD`、当前 `KEY_SERIAL`、新的 `LEASE_SECONDS` 和 `NEXT_SERIAL`。新序列号指向 `bee:paths:` 或 `bee:paths6:` 进程密钥。载荷由当前会话的 16 字节 epoch 和按入向标签严格递增的 1–4 条记录组成。每条记录先写入与首次端点安装相同的逐跳记录（IPv4 为 166 字节，IPv6 为 190 字节），再写入出向路径 ID（16 字节）、大端代次（4 字节）和 TTL（1 字节）。更新不携带端到端密钥。

更新成功后，续约和解绑使用新的序列号。原始会话授权在端点销毁时撤销，任何路径更新都不能延长它。新旧路径表在替换期间共用会话的发送计数器、接收重放窗口和分片重组状态。单路径直接转发，多路径按内层流哈希和出向路径 ID 选择得分最高的路径。同一报文的分片使用同一路径，移除一条路径时其余流保持原选择。

同一时间只能绑定初始网络命名空间中的一个 UDP socket。该 socket 必须尚未设置封装处理器或 `sk_user_data`。接管期间请勿修改 `UDP_ENCAP`、UDP GRO 和组播 loop 设置。卸载前显式解绑或等待最后一个外部文件引用释放后的自动解绑。

## 控制面租约

租约默认关闭，`RELAY_SET`、`RELAY_TAKE`、`ENDPOINT_SET` 和 `ENDPOINT_ADD` 在安装成功时启动租约。`LEASE_SET` 命令号为 12，需要管理员权限；属性 `LEASE_SECONDS` 编号为 22，本机字节序 `u32`，取值为 1 至 60 秒。`LEASE_SET` 显式续约，`RELAY_REPLACE` 同步更新租约。普通配置和查询命令不延长授权。

`LEASE_GET` 命令号为 13，返回属性 `LEASE_SECONDS`（22，`u32`）、`LEASE_ACTIVE`（23，`u8`）、`LEASE_REMAINING_MS`（24，`u32`）和 `LEASE_EXPIRATIONS`（25，`u64`），多字节数值均为本机字节序。该命令查询最近一次安装或续约的槽位。过期后剩余时间为 0，回收或解绑后 `LEASE_ACTIVE` 为 0。`LEASE_EXPIRATIONS` 累计所有槽位的自然过期次数。续约必须带当前绑定的文件描述符和序列号，缺少任一属性返回 `EINVAL`，没有匹配的绑定返回 `ESTALE`。

## Generic Netlink 绑定状态与统计

`STATE_GET`（8）不带请求属性。`BINDING_MODE`（34，`u8`）取值为 0（未绑定）、1（中继）或 2（端点）。`BINDING_ACTIVE`（35，`u8`）为 1 表示当前授权有效。`ACTIVE_ENDPOINTS`（43，`u32`）统计有效端点数。中继授权失效后保留模式直到 socket 解绑。响应不包含密钥或序列号。

计数器均为本机字节序 `u64`，从模块加载开始累计，换表和解绑时保留。并发收发时各项独立读取。UDP 发送成功表示包已交给网络栈，对端交付需另行核实。

| 属性及编号 | 统计口径 |
| --- | --- |
| `TX_PACKETS`（10） | 进入 `bee0` 发送路径的包数 |
| `TX_ENCAPSULATED`（11）、`TX_BYTES`（14） | 端点成功封装的包数和内层 IP 字节数 |
| `TX_NO_ROUTE`（12）、`TX_ERRORS`（13）、`TX_LEASE_EXPIRED`（26） | 无端点、授权或封装失败、租约过期导致的发送丢包 |
| `TX_UDP_SENT`（27）、`TX_UDP_ERRORS`（28） | 端点和中继合计的 UDP 提交次数、提交前失败次数 |
| `RELAY_PACKETS`（36）、`RELAY_BYTES`（37） | 中继成功提交的包数和 DATA 字节数，含 HopAuth，不含外层 IP 和 UDP 头 |
| `RX_PACKETS`（17）、`RX_BYTES`（18） | 端点成功交给接收队列的内层 IP 包数和字节数 |
| `RX_UNKNOWN_LABEL`（38）、`RX_BAD_SOURCE`（29） | 标签查找失败、来源地址或端口不符 |
| `RX_INACTIVE`（39）、`RX_AUTH_ERRORS`（40）、`RX_REPLAY`（41） | 授权无效、HopAuth 或端点解密失败、重放窗口拒绝 |
| `RX_ERRORS`（20） | 其他 DATA 处理失败，包括格式、TTL、帧预算、重组、内层地址、缓冲区和接收队列错误 |

控制报文不计入 DATA 统计。每个被拒绝的 DATA 包只计入一个失败类别。

## QEMU 客体内验证

以下命令仅验证模块加载与卸载，需要客体 root 权限、kmod 和 iproute2。`udp_tunnel` 或 `ip6_udp_tunnel` 编入内核时可省略 `modprobe`。验证真实中继需要按上述格式安装授权，使用匹配的 Bee 端点发送密文并核对解密结果。另可在加载模块后，从 `genl ctrl get name bee_dco` 输出中取出数字 ID 作为 `FAMILY_ID`，用 `python3 socket-test.py "$FAMILY_ID"` 验证旧命令拒绝、HopAuth 转发、控制分流、解绑和卸载。该脚本需要 Python 3、keyutils 和可写的用户密钥环，成功后模块已卸载。

```sh
cd kernel-dco
modprobe udp_tunnel
modprobe ip6_udp_tunnel  # 模块依赖 IPv6 隧道时加载
insmod ./bee_dco.ko
ip link show dev bee0
genl ctrl get name bee_dco
rmmod bee_dco
test ! -e /sys/class/net/bee0
dmesg | tail -n 30
```

检查 `bee0` 随模块创建和移除，内核日志应无异常堆栈或引用计数告警。

### 自动化内核端点端到端验证

`qemu-endpoint.py` 在隔离 QEMU 客体中完整验证内核端点、模块自动加载、回退和真实 UDP 业务流量。宿主端生成临时网络、身份、票据和成员配置，通过 `debugfs` 注入根镜像副本；两台客体仅通过 QEMU 用户态 socket 网卡互联，不接触宿主网卡、路由或防火墙。客体先以尚未安装模块的配置 `kernel_endpoint = "auto"` 启动用户态成员，确认 `DCO_FAMILY_NOT_FOUND` 回退；随后把 `bee_dco` 及依赖安装到模块目录并运行 `depmod`，先以无特权 UID 向 Generic Netlink 查询 `bee_dco` family 验证自动加载，卸载模块后通过 `config.reload` 触发成员查询再次自动加载，检查 `kernel_endpoint.active`、`kernel_dataplane.active_endpoints`、`bee0` 与内核计数器，执行双向 64 次 UDP 回显并核对发送/接收字节，然后停止成员、卸载模块并验证 `bee0` 消失。

前提：宿主机安装 QEMU、`debugfs`、`e2fsck` 和 GNU `cp`；基础 ext4 根镜像包含 Python 3、`ip`、`mount`、`kmod`（提供 `insmod`、`rmmod`、`modinfo`，客体脚本按需建立 `modprobe`/`depmod` 链接）；准备好可执行的 `bee`。模块目录须包含 `failover.ko`、`net_failover.ko`、`virtio_net.ko`、`udp_tunnel.ko` 和 `ip6_udp_tunnel.ko`。`bee_dco.ko` 可用 `--module` 直接提供，或用 `--kernel-build` 在临时目录构建；不同发行版编译内核模块时用 `--rustc` 和 `--rustc-lib-dir` 指定与内核 Rust 元数据匹配的编译器。

```sh
python3 kernel-dco/qemu-endpoint.py \
  --bee target/release/bee \
  --kernel /path/to/guest/kernel/arch/x86/boot/bzImage \
  --rootfs /path/to/guest-rootfs.ext4 \
  --modules /path/to/guest/modules \
  --kernel-build /path/to/guest/kernel/build
```

可用 `--module` 替换 `--kernel-build`，`--accel kvm|tcg` 控制加速方式，`--workdir` 保留生成材料、串口日志和临时根镜像（默认使用临时目录并在结束后删除）。成功时输出 `KERNEL_ENDPOINT_OK`、`BEE_UNLOADED` 和 `QEMU_ENDPOINT_OK`。该环境仅用于离线验证，不连接公网。
