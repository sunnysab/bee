# 从干净发布材料到两台 Linux 已启动

本文给出最短路径：从干净检出构建，把同一份发布材料装到两台 Linux 主机，生成对称的身份与票据，写出两份配置，启动 `bee.service`，并说明已实测与未验收的范围。文中的 A、B 只是称呼，两台地位相同：各自持有自己的身份、票据和一份钉住对方的网络配置，材料可以并行生成，命令可以并行执行。不存在必须先装好其中一台、再装另一台的步骤。

`bee` 是安装脚本发布的包装脚本 `/usr/local/bin/bee`，它执行 `/usr/local/libexec/bee/bee`；下文两者可互换。文中命令在已把 `/usr/local/bin` 放进 `PATH` 的环境里写 `bee`，否则用绝对路径。

## 1. 前提

- Linux 主机，systemd 作为 PID 1。
- 公网部署需要：一个可达的公网 IPv4（或公网 IPv6），内核与上游防火墙放行成员 UDP 端口；要让对端不经中继直连时，该端口必须能从公网到达，或用下一节的网关映射自动开洞。只做被叫方时仍然需要能主动出向。
- `/dev/net/tun` 可用。宿主助手单元只允许读写该设备（`DeviceAllow=/dev/net/tun rw`），能力集限定为 `CAP_NET_ADMIN`。
- `/usr/bin/ip` 存在且可执行。宿主助手固定从该绝对路径打开 `ip`，不通过 `PATH` 或符号链接查找。
- `/usr`、`/usr/bin`、`/usr/lib`、`/usr/lib/systemd`、`/usr/lib/systemd/system`、`/usr/local`、`/usr/local/bin`、`/etc`、`/var`、`/var/lib` 都是 root 所有的目录，且组与其他用户不可写。安装脚本逐个检查这些路径。
- 构建主机需要 Rust 1.99 或更新版本。目标主机只需要二进制和脚本，不需要 Rust 工具链。
- 安装脚本用 `systemd-sysusers` 创建专用服务账户 `bee`：不可登录、非特权 UID 和主组、无额外组、主目录 `/var/lib/bee`。既有账户可使用任意有效主组名。
- 宿主配置目录 `/etc/bee` 由 root 所有、组与其他用户不可写，并且 `bee` 必须能穿过它读到子目录：新建时脚本在 umask 022 下建为 0755。把 `/etc/bee` 收成 0700，`bee.service` 就读不到 `/etc/bee/member/member.toml`。
- 成员配置目录 `/etc/bee/member` 属于 `bee` 及其主组、权限 0700，只装 `member.toml` 与 `--replace-config` 留下的 `member.toml.previous`。管理员在这一层新建的其他子目录同样要用明确的属主与私有权限（0700），不留给组或其他用户。
- 两台的 wall clock 需要同步在约 1 秒内，否则会话证书校验会失败。要求见[运行、持久状态与恢复](operations.md)的时钟一节。

## 2. 构建与安装

### 2.1 构建

```bash
cargo build -p bee-cli --release --locked
```

发布只使用未启用 `lab`、`fuzzing` 或 `isolated-kernel-fixture` 的构建。`direct` 等 loopback 场景、`all` 和 `fixture` 只供启用 `--features lab` 的测试构建使用；`bench` 和 `*-native` 兼容别名仍随生产二进制发布。成员与宿主配置使用 TOML。

`bee` 的默认 feature 集合是 `connectivity`、`connectivity-dht` 与 `connectivity-mapping`，因此 `discovery`、DHT 发现与端口映射都在默认构建里。如果显式裁剪了默认 feature，就要保证装到主机上的二进制与 `discovery`／`join` 使用同一组 feature，否则成员配置里的 `connectivity` 会以 `CONNECTIVITY_DHT_FEATURE_DISABLED` 或 `CONNECTIVITY_MAPPING_FEATURE_DISABLED` 拒绝。

### 2.2 打包发布材料

把整套材料放进 root 独占目录（例如 `/root/bee-release`）。`scripts/` 与 `packaging/` 必须保持相对位置，安装脚本从 `scripts/../packaging/systemd` 推导单元路径：

```bash
sudo install -d -o root -g root -m 0700 /root/bee-release
sudo cp -a scripts packaging /root/bee-release/
sudo install -o root -g root -m 0755 target/release/bee /root/bee-release/bee
sudo chown -R root:root /root/bee-release/scripts /root/bee-release/packaging
```

`cp -a` 会保留原文件的属主，所以复制后要再 `chown` 归 root；安装脚本只接受 root 所有的来源。不要用 `sudo` 直接运行普通用户工作树里的脚本。

### 2.3 二进制 ABI

二进制只要求目标机的 glibc 不低于构建时用到的符号版本。当前本机构建产物的符号版本最高为 `GLIBC_2.39`；Debian 13 与 PVE 的 `2.41` 能运行这种产物（更新版本的 glibc 向后兼容旧符号），比 `2.39` 更老的发行版可能不满足。因此要求在目标发行版本地构建，或使用目标机 glibc 不低于该符号版本的二进制。

安装脚本的前置里有一项实跑校验：`timeout 5 <binary> --version`。这一步只读、不写任何文件，失败时脚本报出退出码、输出首行和目标机的 `getconf GNU_LIBC_VERSION`，并说明要在目标发行版本地构建或换用 ABI 相符的二进制。不要在看过这条报错后继续安装。

### 2.4 安装（只安装）

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/bee
```

安装脚本不接受环境变量形式的接缝，只认真实路径；`scripts/uninstall-bee.sh` 的 `BEE_*` 变量只用于隔离验证，安装脚本不读。

脚本先校验来源，任何一项不满足就拒绝并报出路径：

- 脚本自身、二进制、它的各级父目录、`packaging/systemd` 及其各级父目录都必须由 root 所有、不是符号链接、组与其他用户不可写。
- 二进制必须是可执行的普通文件；`bee.service`、`bee-host.socket`、`bee-host@.service` 必须是 root 所有的普通文件。
- 宿主侧目录与 `/usr/bin/ip` 必须满足第 1 节那些 root 所有、组与其他用户不可写的条件；成员配置目录 `/etc/bee/member` 不在这些路径里，见下面两条。
- 目标已存在同名文件时，要求类型、属主、权限都相符（`bee` 为 `0:0:755`，单元为 `0:0:644`）且字节完全相同（`cmp`），否则拒绝，不做覆盖。
- 已存在的 `bee` 账户必须 UID 与主 GID 非 0、除主组外没有其它组、主目录为 `/var/lib/bee`、登录 shell 为 `nologin`。主组按 NSS 中的数字 GID 识别。
- 持久目录 `/var/lib/bee`：不存在时以 `bee` 及其主组的身份、权限 0700 建立；已存在时必须是 `bee` 及其主组所有的 0700 普通目录。
- 成员配置目录 `/etc/bee/member`：不存在时以 `bee` 及其主组的身份、权限 0700 建立；已存在时必须是 `bee` 及其主组所有的 0700 普通目录。它是 `join` 写 `member.toml` 的位置，脚本不写它的内容。

发布方式是先在目标目录内用 `mktemp` 建临时文件，再用 `ln -T` 原子发布到目标名；发布失败直接报错，不会把别的进程写进去的文件当成本次安装结果。缺失的 `/usr/local/libexec`、`/usr/local/libexec/bee`、`/etc/bee` 由脚本以 root 建立（`mkdir` 按 umask 022 得到 0755，因此 `bee` 能穿过 `/etc/bee`）；`/etc/bee/member` 与 `/var/lib/bee` 则以 `bee` 及其主组的身份、权限 0700 建立。

安装写入的位置固定：

| 路径 | 内容 |
| --- | --- |
| `/usr/local/libexec/bee/bee` | 成员二进制（root:root 0755） |
| `/usr/lib/systemd/system/bee.service`、`bee-host.socket`、`bee-host@.service` | 三个单元（root:root 0644） |
| `/usr/local/bin/bee` | 包装脚本，内容固定为 `#!/bin/sh` 加一行 `exec /usr/local/libexec/bee/bee "$@"`（root:root 0755） |
| `/etc/bee` | 宿主配置目录，由脚本以 root 建立（新建时 root:root 0755，`bee` 能穿过）；`host.toml` 在这里 |
| `/etc/bee/member` | 成员配置目录，属主 `bee`、组为其主组、权限 0700 |
| `/var/lib/bee` | 运行账户的持久目录，属主 `bee`、组为其主组、权限 0700 |

安装结束时脚本明确报告：只安装，未启动、未启用服务，也没有入网。它不读也不改身份、成员配置内容和持久状态；新建的 `/etc/bee/member` 只是个空目录，等待 `join` 写入。重复执行安装是幂等的：内容一致的文件不会被重写。装完先执行 `sudo systemctl daemon-reload`。

`bee` 就是 `/usr/local/bin/bee`，脚本不修改任何 shell 配置；调用环境的 `PATH` 不含 `/usr/local/bin` 时用绝对路径 `/usr/local/bin/bee`。

## 3. 两台对称地准备材料

一台设备需要的材料只有三类：本机身份、管理员签发的票据、一份钉住对方的网络配置。两台按同一形状互相钉住，没有主从之分。

| 材料 | 谁生成 | 依赖 |
| --- | --- | --- |
| Authority 身份 | 管理员，只做一次 | 无 |
| 本机设备身份 | 各自在本机生成 | 无 |
| 设备票据 | 管理员逐台签发 | 该台公钥 |
| 网络配置 | 管理员逐台生成，每台一份 | 对端公钥与对端票据路径 |
| 成员配置 | 各自 `join` 写出 | 本机票据、本机身份、本机网络配置 |

顺序如下，第 2 步两台并行。第一个关键事实：**一台的 profile 用的就是对方的公钥和对方的票据**，所以两台之间没有先后依赖，但 profile 必须在双方公钥与票据都就绪之后才能生成。先装好一台再装另一台不是必需的，也不是更安全的做法。

0. 在签发机上准备两个目录。签票与生成 profile 都不自动创建父目录，路径必须是已存在的真实目录：

   ```bash
   sudo install -d -o root -g root -m 0700 /root/bee-release/tickets /root/bee-release/profiles
   ```

1. 管理员建 Authority（只做一次）：

   ```bash
   sudo bee identity-create /root/bee-release/authority.identity
   ```

   记下输出里的 `public`（Authority 公钥）和 `network`（由该公钥派生的 NetworkID）。`bee network-profile` 会重新从 Authority 公钥派生同一个 NetworkID，不接受外部传入的 network。

2. 两台各自建立设备身份。首装时用 `bee identity-create`：它只写 `<state-dir>/identity`，不读任何 profile，输出 `public` 与 `node`（NodeID）。以服务账户执行，让生成的私钥属于 `bee`：

   ```bash
   sudo -u bee bee identity-create /var/lib/bee/identity
   sudo -u bee bee identity-show /var/lib/bee/identity
   ```

   注意 `identity-show` 输出的 `network` 是把这把设备公钥当作创网根时的派生值，不表示它已经加入那个网络；本次入网用的 NetworkID 只来自 Authority，签票时填 Authority 的派生值。

   `bee init <profile> <state-dir>` 是同一个身份入口的 profile 版本：它先读 profile 取得 NetworkID，再建立 `identity`。两份 profile 要钉对方的公钥，而对方的公钥正是这一步才产生的；profile 又必须带着对方的公钥生成。所以在首装里，第一次身份建立只能用 `identity-create`；profile 到手之后 `bee init` 会因身份已存在返回 `INIT_IDENTITY_EXISTS`。两者写出的身份文件格式相同（MKI1），后续 `join` 只认 `<state-dir>/identity`。

3. 交换公钥。只交换 `public`，不传身份文件本身，也不传 Authority 私钥。双方通过可信渠道核对拿到的公钥确实属于预期的机器。

4. 管理员逐台签发票据，用的是参数形式，不需要写 JSON：

   ```bash
   sudo bee ticket-issue \
     --authority /root/bee-release/authority.identity \
     --network <64 位小写十六进制 NetworkID> \
     --subject <该台公钥> \
     --out /root/bee-release/tickets/node-a.ticket
   ```

   缺省签发长期票（`expires` 为 `u64::MAX`）。需要一小时内的短票时加 `--valid-seconds 3600`（取值 1–3600）。`--network` 必须与该 Authority 对应该网络的 NetworkID，即 `identity-create` 输出的 `network` 或 `network-profile` 输出的 `network`；写成别的网络会签出一张无法用于本次入网的票据。`--revoked` 必须配合 `--no-data`，否则会被 core 规则 `REVOKED_WITH_RIGHTS` 拒绝。签票细节见[身份与成员票据](node-provisioning.md)。

   这一步也能先写一份 TOML 配置再 `bee ticket-issue <config>`，行为不变；参数形式省掉了这一步。

5. 管理员逐台生成网络配置，每台一份，钉住对方：

   ```bash
   sudo bee network-profile \
     --authority /root/bee-release/authority.identity \
     --bootstrap-public <对端公钥> \
     --bootstrap-ticket /var/lib/bee/peer.ticket \
     --bind <本机地址>:<本机端口> \
     --endpoint <对端地址>:<对端端口> \
     /root/bee-release/profiles/node-a.toml
   ```

   `--bind` 是本机监听地址，`--endpoint` 是对端 bootstrap 地址，两者不互相推导；`--endpoint` 至少给一个、最多四个，`--dht-bootstrap` 最多八个。生成的文档不带 `scope` 字段（旧文档里的标签仍被读取，但 `network-profile` 不再写它），`network` 与 `authorities` 都从 Authority 公钥派生。地址只按单播形状校验：公网、私网、共享地址空间与 loopback 都接受，通配、组播与端口 0 拒绝。`--bootstrap-ticket` 的字符串原样写进文档，因此要给目标机上的绝对路径（这里就是第 6 步分发的位置），签发机上不需要存在该文件。B 的 profile 用 A 的公钥、A 的票据路径、B 的地址，形状完全对称。

   公网部署时把 `--bind` 写本机的公网地址、`--endpoint` 写对端的公网地址。要让 DHT 参与发现，再加 `--dht-bootstrap <公网 IPv4:6881>`；公告开关 `announce` 与 `--announce` 的语义见第 10 节。

   生成前这份字节会先过一遍 `onboarding::Profile` 校验，失败返回 `NETWORK_PROFILE_INVALID` 并且不留文件；目标已存在则返回 `NETWORK_PROFILE_EXISTS`，从不覆盖。没有指定 `--alias` 时写 `bee`。

6. 分发。每台拿到：自己的票据、自己的网络配置、对端的票据副本（配置里的 `bootstrap.ticket_file` 指向它）。三类文件都以 `bee` 所有、权限 0600 放到该台主机上：

   ```bash
   sudo install -o bee -g "$(id -g bee)" -m 0600 /root/bee-release/tickets/node-a.ticket /var/lib/bee/device.ticket
   sudo install -o bee -g "$(id -g bee)" -m 0600 /root/bee-release/tickets/node-b.ticket /var/lib/bee/peer.ticket
   sudo install -o bee -g "$(id -g bee)" -m 0600 /root/bee-release/profiles/node-a.toml /var/lib/bee/network.toml
   ```

   `bootstrap.ticket_file` 记录的是该台主机上的绝对路径。生成 profile 时就写目标机路径（`/var/lib/bee/peer.ticket`），而不是签发机的 `/root/bee-release/...`；生成出来的文档里保存的字符串就是该台机器上 `join` 去读的路径。

7. profile 写了 `dht_bootstrap` 时，先按第 10 节在同一状态目录执行 `bee discovery`；缺这一步，`join` 以 `JOIN_DISCOVERY_REQUIRED` 拒绝。然后各自执行 `join`（第 5 节）写出成员配置（带 `--config-output /etc/bee/member/member.toml`），再启动 `bee.service`。

## 4. 本机配置与网络治理声明

- 成员配置是每台主机独有的文档（随包安装用 `member.toml`，自管入口用 `--node-config` 写出的叫 `node.toml`，两者格式相同）：监听地址、身份和票据路径、bootstrap、STUN、`control_socket` 等都只在本机使用，从不随治理同步。随包的 `bee.service` 固定读取 `/etc/bee/member/member.toml`。
- `network-<id>.toml` 声明整个网络的成员、ACL、地址池和保留地址、访客及连通性策略。它不接收本机路径或端点；只有根确认的签名治理提交才会同步，TOML 文件本身不会自动分发或由服务加载。当前支持库级解析、导出和差异规划，见[网络治理声明](operations.md#网络治理声明)。
- 宿主 TUN 入口另外需要 `/etc/bee/host.toml`，由 `bee-host@.service` 的 root 助手读取。这是本机配置，不属于治理声明。

### 4.1 宿主配置用 `host-config` 生成

`bee host-config` 必须以 root 运行（否则 `HOST_CONFIG_REQUIRES_ROOT`），它从 NSS 取 `bee` 账户的 uid 与主组 gid，操作员不再需要手填 UID/GID 或整份宿主 TOML：

```bash
sudo bee host-config /etc/bee/host.toml
```

- 缺省 `member_config` 为 `/etc/bee/member/member.toml`，与随包 `bee.service` 的 `ExecStart` 一致；TUN 名为 `bee`、前缀为 `172.29.0.0/16` 与 `fd42:6::/64`，分别对应成员 NodeIP 的两段派生空间。用 `--member-config PATH`（绝对路径）、`--tun-name NAME`（不超过 15 字符）、`--prefix CIDR`（可重复，最多 16 个）覆盖；给 `--prefix` 时整体替代缺省前缀。这是宿主路由许可范围，不是地址分配配置；自管成员的自动 NodeIP 仍由协议在缺省的两段地址空间内派生。部署前检查它们与宿主现有路由（包括容器桥与 VPN）不重叠。
- 前缀按 IP 与前缀长度解析，不要求固定的 IPv6 大小写或压缩写法；不得包含主机位，且应落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内。例如 `172.29.1.0/16` 因带主机位报 `HOST_PREFIX_HOST_BITS`，`8.8.8.0/24` 报 `HOST_PREFIX_SCOPE`，重复前缀报 `HOST_PREFIX_OVERLAP`。
- 不写 `tun_gso`，宿主入口因而走自动协商：内核支持读侧分段卸载时启用，不支持时回退到普通 TUN。要固定任一行为由管理员手写该字段。
- 生成的字节先过既有的宿主策略校验，再以 `O_EXCL`、0600 落盘；输出文件的父目录必须由 root 所有、不是符号链接、组与其他用户不可写。已存在时返回 `HOST_CONFIG_EXISTS`，不覆盖、不留半份文件。
- 账户缺失为 `HOST_CONFIG_ACCOUNT_MISSING`；uid 或主 gid 为 0 时返回 `HOST_CONFIG_ACCOUNT_INVALID`。
- 输出是一行 `host_config_created`，含实际写入的 `runtime_uid`、`runtime_gid`、`tun_name`、`allowed_prefixes`，以及 `tun_gso: "auto"`（说明该字段没有写进文档）。

字段定义见[常驻成员的宿主 TUN 入口](member-daemon.md#宿主-tun-入口)。生成的文档要求 root 所有、权限恰好 0600、普通文件、不超过 64 KiB；路径必须是绝对路径，且不含 `.`、`..`、空组件或结尾斜杠；每一级父目录必须 root 所有、不是符号链接、组与其他用户不可写。宿主配置因此留在 `/etc/bee/host.toml`，不要放进 `/etc/bee/member`：那个子目录属主是 `bee`，`host-config` 会因为父目录不是 root 所有而拒绝。其中 `runtime_uid`／`runtime_gid` 必须等于本机 `bee` 账户和主组，root 助手按这两个值核对已接受连接的对端凭据，不符返回 `HOST_IPC_PEER_CREDENTIALS`；`member_config` 只做规范绝对路径校验，不会被打开，实际加载的成员配置由 `bee.service` 的 `ExecStart` 决定，把它写成 `/etc/bee/member/member.toml`。

### 4.2 成员配置由 `join` 写出

随包安装的成员配置固定在 `/etc/bee/member/member.toml`：先由第 5 节的 `join` 写出；之后改监听地址或固定 bootstrap 时，按第 8 节选整份重写或只改涉及字段。写入满足属主为运行用户 `bee`、组和其他位为空、普通文件、不跟随符号链接。父目录 `/etc/bee` 由 root 管理，`bee` 只穿过它读子目录，`host.toml` 留在其中；子目录 `/etc/bee/member` 属主 `bee`、组为其主组、权限 0700。身份、票据、`state/` 与发现材料都留在 `/var/lib/bee`，日志与 socket 路径不变。字段定义见[常驻成员与本地控制](member-daemon.md)和[双节点快速开始](two-member-quickstart.md)的成员配置参考。

`ExecStart` 固定把 `/etc/bee/member/member.toml` 交给成员入口，因此成员配置里的 `control_socket` 必须写成 `/run/bee/member.sock`；写成其它路径时服务入口在建立任何状态之前就返回 `HOST_SERVICE_CONTROL_SOCKET_PATH`。随包单元在 `ProtectSystem=strict` 下用 `ReadWritePaths` 为该子目录留出写位，见第 6 节；第 8 节的两种改法都由操作员在单元外执行，不依赖这项授权。

服务入口按宿主入口的规则加载成员配置，所以禁止出现 `business_pid`、`business_inode`、`duration_seconds`、`guest_bind`（`HOST_MEMBER_CONFIG_FORBIDDEN_FIELD`）。旧配置里的 `scope` 字段仍被读取：`"loopback"` 继续把监听与 bootstrap 地址约束在回环，`"isolated"`／`"native"` 被接受并忽略，未知拼写按 `BAD_MEMBER_SCOPE` 拒绝。它不关闭 HopAuth，也不选择运输；`bee join` 写出的成员配置不带该字段。

公网成员的服务器端口、DHT 与端口映射都来自成员配置自己的字段；`bee.service` 本身不需要额外的许可文件。若要收窄运输权限，把 `ExecStart` 改成 `member-daemon [--policy FILE] <config>` 或 `member-host [--policy FILE] <host-config>`，并保证那份文件是运行账户所有、权限正好 0600 的普通文件；不给时使用生产默认的 `DirectPolicy`。

成员 TOML 里 `admin_audit = true` 打开本机 keyed 写审计，日志默认写在 `/var/log/bee/management-audit`；随包的 `bee.service` 用 `LogsDirectory=bee` 准备 `/var/log/bee`。`admin_audit_dir` 是可选的显式覆盖项，写它时指定的也是审计目录本身，不是日志文件。审计目录的直属父目录必须由运行用户 `bee` 所有、组与其他用户不可访问，专用审计目录由服务在该父目录下创建；不经过 `bee.service` 独立启动前，这个父目录要按同一权限要求先建好，服务不替操作方创建父目录。用随包的 systemd 服务时，自定义目录还必须能由该服务访问并写入：单元以 `ProtectSystem=strict` 和 `ProtectHome=yes` 运行，并通过 `LogsDirectory=bee` 为 `/var/log/bee` 提供写权限。使用其他位置时，Bee 不会修改目录权限或放宽服务单元的限制。开启审计还要求同时配置 `admin_socket` 与 `admin_public_key`；审计日志的格式、容量上限、失败处理与轮转见[管理 API 的审计说明](adr/management-api.md)。`admin_audit` 与 `admin_audit_dir` 都在启动时读取，不从热重载更新。

## 5. 首次入网

`join` 用管理员签发的票据和该台的入网 profile 写出本机成员配置。入网 profile 的文件名在本文示例里是 `network.toml`，它与 `network-<id>.toml` 治理声明无关。`join` 不连接任何对端、不发起入网、不启动也不重启 `bee.service`：它只写出成员配置，启动与重启由操作员执行 `systemctl`。profile 里的域名候选地址会在本地做一次有界解析，但最终对端身份只由 profile 钉住的公钥决定。

profile 写了 `dht_bootstrap` 时，先在同一个状态目录执行第 10 节的 `bee discovery` 建立发现材料，再执行下面的 `join`。

以服务账户执行，让生成的文件属于 `bee`：

```bash
sudo -u bee bee join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.toml \
  --config-output /etc/bee/member/member.toml /var/lib/bee
```

- 状态目录参数是 `/var/lib/bee` 本身，必须是 `bee` 所有的 0700 普通目录；身份、票据、`state/` 与发现材料都在这里，`state_dir` 指向 `/var/lib/bee/state`。成员配置不写在这里。
- `--config-output PATH` 决定成员配置写到哪里：它写在 `--replace-config` 之后、状态目录之前；取值必须是绝对路径。正式安装固定写 `/etc/bee/member/member.toml`，随包 `bee.service` 也只读这个路径；该目录在安装时已由脚本以 `bee` 及其主组的身份、权限 0700 建好。显式路径的三项检查见下面的错误码：路径本身必须已经写规范（`BAD_CONFIG_OUTPUT_PATH`），直属目录必须是当前 euid 所有的真实目录且组与其他位为空（`UNSAFE_CONFIG_OUTPUT_DIRECTORY`），已存在的目标必须是普通文件（`UNSAFE_CONFIG_OUTPUT_FILE`）。写出成功不代表随包服务会读这份文件：运行期加载哪份配置由入口参数和 `bee.service` 的 `ExecStart` 决定。
- `--config-output` 与 `--node-config` 互斥，两者占据同一个位置。`--node-config` 是自管入口用的：把配置写成 `<state-dir>/node.toml`，再让入口读取该文件；`--replace-config --node-config` 只替换 `node.toml`，旧文档备份为 `node.toml.previous`。使用随包 `bee.service` 时不要加 `--node-config`。
- `--bind ADDR` 可重复，最多 4 个，取值必须是字面 socket 地址；`--bootstrap HOST:PORT` 只给一个，解析后必须是 1–4 个单播地址。两者分别替换 profile 里的监听地址与候选地址，不给就用 profile 里的值；它们不互相推导：只给 `--bootstrap` 时监听仍取 profile 的 `bind`，只给 `--bind` 时候选仍取 profile 的 `bootstrap_endpoints`。
- profile 里的 `bootstrap.ticket_file` 存在时，它必须同样是由当前 euid 所有的 0600 普通文件，主体必须是钉住的公钥且未撤销，并通过验签，否则 `UNSAFE_TICKET_FILE`、`JOIN_BOOTSTRAP_IDENTITY_MISMATCH` 或验签错误码（`BAD_TICKET_NETWORK`、`UNKNOWN_AUTHORITY`、`TICKET_NOT_VALID_NOW`、`BAD_SIGNATURE`）；文件不存在时 `join` 跳过这项校验（profile 声明了 `dht_bootstrap` 时除外，那时直接返回 `JOIN_BOOTSTRAP_IDENTITY_MISMATCH`），`discovery` 则一律视为不满足条件。
- `--announce` 是公告开关，`join` 与 `discovery` 共用一个字段，取值规则统一见第 10 节。
- `join` 不启动服务，也不修改服务单元。返回的 `member_config` 是实际写入的配置路径，`first_start` 提示用该路径启动成员。随包的 `bee.service` 始终读取 `/etc/bee/member/member.toml`。
- 身份和成员配置都只建立一次：`join` 用 `O_EXCL` 建目标配置，重复执行返回 `JOIN_CONFIG_EXISTS`，不覆盖也不重建。要改监听地址或固定 bootstrap，可选两种做法：一是按第 8 节用 `--replace-config` 整份重写；二是停服务后只手工编辑 `member.toml` 里涉及的 `bind` 或 `bootstraps` 条目，保留 `bee` 属主、0600 权限及其余字段，再启动服务。要换身份不是重跑这些入口，而是按[使用新身份重新入网](member-rejoin.md)处理。

管理员入网 profile 是一份 TOML 文档，字段固定，未知字段直接拒绝（`BAD_NETWORK_PROFILE_FIELD`）：

| 字段 | 取值 |
| --- | --- |
| `alias` | 1–128 个 ASCII 字母、数字、`_`、`-`、`.`；`network-profile` 缺省写 `bee` |
| `network` | 64 位小写十六进制 NetworkID，不能全零 |
| `authorities` | 1–4 个互不相同的 64 位小写十六进制 Authority 公钥；`network-profile` 只写签发者这一把 |
| `bootstrap.public` | 64 位小写十六进制公钥，不能全零 |
| `bootstrap.ticket_file` | 该 bootstrap 的票据文件，绝对路径 |
| `bind` | 1–4 个字面 socket 地址；单播、非未指定、端口非 0 |
| `scope`（可选，旧版） | `loopback`、`isolated`、`native`；`loopback` 仍把地址约束在回环，其它拼写接受并忽略，未知拼写按 `BAD_NETWORK_PROFILE_SCOPE` 拒绝；`network-profile` 不生成该字段 |
| `announce`（可选） | 布尔；`true` 让 `join` 打开 DHT 公告，缺省关闭 |
| `bootstrap_endpoints`（可选） | 1–4 项字面地址或域名；逐项解析后合并去重，最终必须恰好 1–4 个单播地址 |
| `dht_bootstrap`（可选） | 1–8 个 IPv4 字面 `地址:端口` 或 `HOST:PORT`，端口非 0；旧版 loopback scope 只接受回环字面地址 |

网络配置本身还要满足受保护文件检查：root 或当前 euid 所有、权限恰好 0600、普通文件、不跟随符号链接、不超过 64 KiB，否则 `UNSAFE_NETWORK_PROFILE_FILE`。权限由操作系统判定，所以文件被 root 生成后必须 `chown bee:` 并保持 0600；root 所有的 0600 文件 `bee` 账户读不到。票据文件则必须由当前 euid 所有。

常见错误码：

| 错误码 | 含义 |
| --- | --- |
| `BAD_ONBOARDING_ARGUMENTS` | 参数缺失、重复、多余或顺序错误 |
| `BAD_NETWORK_PROFILE` / `BAD_NETWORK_PROFILE_FIELD` | TOML 结构错误／出现未知字段 |
| `BAD_NETWORK_PROFILE_ALIAS`、`BAD_NETWORK_PROFILE_NETWORK`、`BAD_NETWORK_PROFILE_AUTHORITIES`、`BAD_NETWORK_PROFILE_BOOTSTRAP`、`BAD_NETWORK_PROFILE_SCOPE`、`BAD_NETWORK_PROFILE_BIND`、`BAD_NETWORK_PROFILE_ENDPOINTS`、`BAD_NETWORK_PROFILE_DHT` | 对应字段缺失、越界或取值非法 |
| `UNSAFE_NETWORK_PROFILE_FILE` / `UNSAFE_TICKET_FILE` / `BAD_TICKET_LENGTH` | 网络配置或票据不是按规则保护的 0600 普通文件（网络配置可由 root 或当前 euid 所有，票据必须由当前 euid 所有），或票据长度不是 189 字节 |
| `BAD_ONBOARDING_PATH` / `UNSAFE_STATE_DIRECTORY` | 路径不是绝对路径；状态目录不是当前 euid 所有的 0700 普通目录 |
| `BAD_CONFIG_OUTPUT_PATH` | `--config-output` 路径不是绝对路径、以分隔符结尾、含空段或 `.`／`..`，或文件名超过 255 字节 |
| `UNSAFE_CONFIG_OUTPUT_DIRECTORY` | `--config-output` 的直属目录不是当前 euid 所有的真实目录（不存在、是符号链接或属主不符），或组／其他位非 0 |
| `UNSAFE_CONFIG_OUTPUT_FILE` | `--config-output` 目标已存在，但不是普通文件（目录、符号链接等）；`join` 只做检查，不创建父链也不改目录权限 |
| `INIT_IDENTITY_EXISTS` / `JOIN_CONFIG_EXISTS` | 身份或成员配置已存在 |
| `JOIN_IDENTITY_REQUIRED` / `JOIN_TICKET_MISMATCH` | 缺身份；票据主体、网络或撤销状态与设备身份不符 |
| `BAD_TICKET_NETWORK`、`UNKNOWN_AUTHORITY`、`TICKET_NOT_VALID_NOW`、`BAD_SIGNATURE` | 票据验签失败 |
| `JOIN_BIND_ADDRESS` / `JOIN_BOOTSTRAP_ADDRESS` | 命令行地址不是单播目标（或旧文档的 `scope: loopback` 不允许）或无法解析；配置没写 `bootstrap_endpoints` 又没给 `--bootstrap` 也是后者 |
| `JOIN_BOOTSTRAP_IDENTITY_MISMATCH` | 票据文件的主体不是配置钉住的公钥、该票据已撤销，或钉住的就是本机；票据过期不落到这个码，它在验签时以 `TICKET_NOT_VALID_NOW` 拒绝 |
| `JOIN_DISCOVERY_REQUIRED` / `CONNECTIVITY_FEATURE_DISABLED` | 配置声明了 `dht_bootstrap`，但缺发现材料，或当前构建没有 `connectivity-dht` |

## 6. 启动、首启重试与恢复

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bee.service
```

- `join` 不启动、不重启任何服务；每次启动都按入口自己的配置路径加载成员配置，随包 `bee.service` 固定读 `/etc/bee/member/member.toml`。
- 首次启动与后续恢复靠状态目录里的 `service/.first-start` 区分。标记以 `create_new` 建立，本次允许初始化；标记已存在时，即使成员配置写着 `initialize: true`，服务入口也只恢复既有状态，不补建任何缺失文件。
- 整份状态被删除时标记一并消失，才回到允许初始化的状态。只删标记会让下一次重新成为首次启动，这不是修复丢失状态的手段。
- 标记位置不是普通文件（目录、符号链接、设备）时报 `UNSAFE_FIRST_START_MARKER`；`service` 目录被放宽权限报 `UNSAFE_SERVICE_DIRECTORY`。建立或校验标记失败统一回到 `HOST_SERVICE_RESTORE_REQUIRED`，不另开入口。
- 恢复语义下缺成员序号日志、授权 floor 或成对的服务事实文件时，按[运行、持久状态与恢复](operations.md)列出的稳定错误码拒绝启动，不能用 `initialize: true` 补齐。
- `bee.service` 的 `ExecStart` 只读 `/etc/bee/member/member.toml`；手工把成员入口指向别的文件时，重启随包单元会回到这个路径。第 8 节的两种改法也不由 `bee.service` 自己执行：`--replace-config` 是操作员手动跑 `join`，手工编辑则是停服务后用编辑器写回，两种都需要自己重启服务才能生效。
- `RuntimeDirectory=bee`（模式 0700，`RuntimeDirectoryPreserve=no`）由 systemd 管理，控制 socket 固定为 `/run/bee/member.sock`。`StateDirectory=bee` 对应 `/var/lib/bee`。`LogsDirectory=bee`（`LogsDirectoryMode=0700`）由随包单元交给 systemd 在服务启动时建立，`/var/log/bee` 的属主与权限也由 systemd 管理；`ProtectSystem=strict` 下 `/var/log` 里只有该目录可写，Bee 的普通进程日志仍写 journald。`ProtectSystem=strict` 同样把 `/etc` 视为只读，随包单元只为成员配置子目录加一条 `ReadWritePaths=/etc/bee/member`。写权限只覆盖这个子目录：`/etc/bee` 自身与 `host.toml` 保持只读。
- 成员入口启动时先校验自己确实已被降权：非 root 的 uid／euid／gid／egid、`NoNewPrivs` 为 1、五个能力集全为空，否则以 `HOST_CHILD_PRIVILEGED`、`HOST_CHILD_NO_NEW_PRIVS`、`HOST_CHILD_CAPABILITIES` 等码拒绝。`bee.service` 用 `User=` 及账户的主 GID，配合 `NoNewPrivileges=`、`CapabilityBoundingSet=` 满足这些条件；运行于用户命名空间并不自动拒绝，所以该入口只适合由单元启动，不要当作前台命令使用。
- 失败重启受限频：`Restart=on-failure`、`RestartSec=2s`，`StartLimitIntervalSec=60s` 与 `StartLimitBurst=3` 生效后单元进入 failed 并停止重试。排查原因后执行 `sudo systemctl reset-failed bee.service`，再 `systemctl start bee.service`。
- 停止时 `bee.service` 收 SIGTERM 走正常收尾，`TimeoutStopSec=30s`；宿主助手 `bee-host@.service` 的 `TimeoutStopSec=35s`，并用 `Before=bee.service` 在同一停机事务中先给成员机会完成路由和 TUN 收尾。
- 宿主助手由 `bee-host.socket` 激活：`ListenSequentialPacket=/run/bee-host/helper.sock`、`SocketUser=bee`／`SocketGroup=bee`、`SocketMode=0600`、`DirectoryMode=0711`、`Accept=yes`、`MaxConnections=1`、`RemoveOnStop=yes`。`/run/bee-host` 由 root 所有；目录只开放路径查找，不对普通用户开放列表权限。socket 文件仍只有 `bee` 能连接（特权进程除外）。已接受的连接不能重放，成员重连时由 socket 单元拉起新的 `bee-host@` 实例；`bee.service` 通过 `Requires=`、`After=` 依赖该 socket。

### 6.1 首启失败后的重试

如果 `/var/lib/bee/state` 整个目录被删除，服务入口返回 `HOST_SERVICE_RESTORE_REQUIRED`：首启标记的父目录不存在，标记建不出来，入口也不会替操作方创建它。正确做法是保留或重建 `state` 目录本身，属主 `bee` 及其主组，权限 0700，然后再启动：

```bash
sudo install -d -o bee -g "$(id -g bee)" -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

### 6.2 首启半途失败后的续跑

首启已经在 `state/` 里写了 `member.sequence`、`.auth`、`service/*` 之后才失败时，下一次启动会拒绝并报 `SERVICE_STATE_PAIR_MISMATCH`。续跑的方式是在确认没有残留进程的前提下删掉 `state/` 的内容并重建空目录，再启动：

```bash
sudo systemctl stop bee.service bee-host.socket
pgrep -a -f '/usr/local/libexec/bee/bee' || true
sudo rm -rf /var/lib/bee/state
sudo install -d -o bee -g "$(id -g bee)" -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

`bee-host.socket` 停了，它拉起的 `bee-host@<n>` 连接实例也随之停止。

不要用 `initialize` 开关绕过这条检查：`initialize` 决定不了首次启动与恢复，只看 `service/.first-start`。这两条处理只适用于首启没有建立出完整状态的情形；服务一旦正常 `ready` 过，删除 `state/` 就是丢失序号与授权 floor，要按[运行、持久状态与恢复](operations.md)的核对与恢复流程处理。

### 6.3 与 Tailscale 共存

在已运行 Tailscale 的 Linux 宿主上，先确认 Bee 的监听地址只来自实际 LAN／WAN 接口。Tailscale 可能把 `bee` 接口的地址选作外层 UDP 端点；外层流量一旦进入 Bee，原有 Tailscale 会话可能因 MTU 和分片限制而停顿。如果 `ip -4 rule show` 和 `ip -6 rule show` 确认本机用 `0x80000/0xff0000` 标记 Tailscale 外层流量，可在生成宿主配置时启用保护：

```bash
sudo bee host-config --coexist-tailscale /etc/bee/host.toml
```

`host-config` 不覆盖已有文件。已有配置时，停止 Bee 后由管理员把等价的 `[[coexist]]` 条目加到 `/etc/bee/host.toml`（保留 root 属主与 `0600` 权限），再启动服务：

```toml
[[coexist]]
fwmark = "0x80000"
mask = "0xff0000"
priority = 5200
```

选定的优先级要先于会接管这些流量的路由查找规则，并且两族都不能有占用该优先级的其他规则；完全匹配的手工 `prohibit` 规则可保留。如果本机标记或优先级不同，可改用 `--coexist-fwmark MARK/MASK@PRIO`。助手只对 `allowed_prefixes` 中同族的目的前缀安装规则，不改变 Tailscale 规则，也不影响未匹配的流量。省略选项时不启用。

启动后用 `ip -4 rule show`、`ip -6 rule show` 检查 `prohibit` 的顺序，再用 `tailscale status` 和 `tailscale ping` 验证对端未选用 Bee 地址。正常停止时助手只撤销自己添加的规则；需要回滚时删除对应的 `[[coexist]]` 条目并重启。强制杀死助手可能留下规则，先核对归属再按精确规则删除，不要刷新规则表。详见[宿主 TUN 入口](member-daemon.md#宿主-tun-入口)。

## 7. 升级与回滚

升级只替换二进制与三个单元（必要时还包括 `/usr/local/bin/bee` 包装脚本），不碰账户、`/etc/bee`（含 `member/member.toml`）和 `/var/lib/bee`：

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/bee --upgrade
```

- 前置：`bee.service` 与 `bee-host.socket` 都不得处于运行状态，否则脚本列出仍在运行的单元并拒绝。先 `sudo systemctl stop bee.service bee-host.socket`。如果 `/run/bee-host` 已存在且不是 0711 的空目录，用 `sudo rmdir /run/bee-host` 删除空目录，让 socket 单元按 `DirectoryMode=0711` 重建。不要递归删除。
- 前置：`/var/lib/bee` 必须已存在，并已存在 `bee` 账户；本脚本不创建账户或持久目录。
- 备份：旧二进制备份为 `/usr/local/libexec/bee/bee.previous`，三个旧单元备份为同目录的 `<unit>.previous`。备份用 `ln -T` 独占创建，任一 `.previous` 已存在就拒绝整个升级，不会覆盖更早的可回滚版本。旧文件内容与本次发布一致时不建备份。
- 替换：新文件先在目标目录内暂存，再用 `mv -T`（`rename(2)`）原子替换，失败时目标仍是旧内容。替换后执行 `systemctl daemon-reload`；`daemon-reload` 失败时脚本报错并给出回滚文件位置，不假装成功。
- 升级不启动服务，结束时打印新旧二进制的版本首行与备份路径。包装脚本没有 `.previous` 备份；它只在内容与固定内容不一致时被替换。

回滚是手工操作，把备份换回原名即可：

```bash
sudo systemctl stop bee.service bee-host.socket
sudo install -o root -g root -m 0755 /usr/local/libexec/bee/bee.previous /usr/local/libexec/bee/bee
sudo systemctl daemon-reload
sudo systemctl start bee.service
```

单元同时回滚时，把 `/usr/lib/systemd/system/` 下对应单元的 `.previous` 换回原名，再 `daemon-reload`。**回滚只回滚二进制，不恢复授权、序号或撤销状态**：票据、成员序号、授权 floor 与服务事实按升级期间实际发生的情况保留，换回旧二进制不会让它们回到升级前。

## 8. 地址变更

改监听地址或固定 bootstrap 有两条路径，都不需要重建身份。两条的权限要求相同：目录与文件属主、`0600` 权限及其它字段保持原样。

- 按第 3 节第 5 步用 `--bind`／`--endpoint` 重生成 profile（`network-profile` 不覆盖已有文件，旧文档要换到新路径或手工编辑那份 0600 文档），再 `bee join --replace-config` 整份写回。`--replace-config` 会按 profile 重写 `member.toml` 的全部字段（`identity_file`、`ticket_file`、`roots`、`state_dir`、`bind`、`bootstraps`、`connectivity.dht`、`initialize`、`control_socket`），不是只改地址的局部编辑。因此这份配置被手工定制过（例如改了 `control_socket`、补充了 `admin_audit` 或其它字段）时，就用第二条。
- 已手工定制配置时，停服务后直接编辑 `/etc/bee/member/member.toml` 里涉及的 `bind` 或 `bootstraps` 条目，保留其余配置，并让文件仍归 `bee` 所有、权限 0600（服务以 `bee` 身份读它），然后再启动。

```bash
# 路径一：按第 3 步用新版 profile 整份重写，再重启让新文档生效
sudo -u bee bee join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.toml --replace-config \
  --config-output /etc/bee/member/member.toml /var/lib/bee
sudo systemctl restart bee.service

# 路径二：停服务，以 bee 身份只改涉及的监听与固定 bootstrap 字段，再启动
sudo systemctl stop bee.service
sudo -u bee vi /etc/bee/member/member.toml   # 只改 bind 与 bootstraps 里的 endpoints／ticket_file
stat -c '%U:%G %a' /etc/bee/member/member.toml   # 仍是 bee:<主组> 600，否则先改回再做下一步
sudo systemctl start bee.service
```

- 默认仍是「`member.toml` 存在就拒绝」（`JOIN_CONFIG_EXISTS`）。`--replace-config` 先跑完全部既有校验，再把旧文档备份成同目录的 `member.toml.previous`（`create_new`，已存在则整体拒绝并返回 `JOIN_CONFIG_EXISTS`），新文档在内存构造后于同目录 `rename` 原子替换。同目录指 `--config-output` 给出的 `/etc/bee/member`。`.previous` 只是同目录里留下的一份旧文档：它既不是可长期保留的审计记录，也不是只修地址时用的依据——手工加进 `member.toml` 的 `[connectivity.mapping]`（端口映射）和其它字段都不会进入新文档，只在 `.previous` 里留一份旧副本；同一目录只会留下这一份，再次替换前必须人工移走它，否则整体拒绝。
- `--replace-config` 会整份重生成成员配置，所以手工加进 `member.toml` 的字段不会保留。需要保留这些定制时，停服务后只改涉及字段（见上面的路径二）。`bee.service` 的 `ProtectSystem=strict` 与 `ReadWritePaths=/etc/bee/member` 只约束服务进程，本节两条路径都在单元外完成：路径二以 `bee` 身份用编辑器改原文件，属主与 0600 保持不变；路径一由 `join` 以 `bee` 身份在该目录内建暂存文件与 `.previous`。
- 替换与手工编辑都不碰 `state/`、身份、票据与发现材料。新文档里的 `initialize` 仍写 `true`，是否初始化由 `service/.first-start` 决定。
- 只改 profile 而不用 `--replace-config`、也不手工改 `member.toml` 时，`/etc/bee/member/member.toml` 不会变，重启也不会生效。
- 不想改 profile 文件时，`join` 的 `--bind` 与 `--bootstrap` 在这一次重写里同样生效（含义见第 5 节），profile 仍是下次 `join` 的基准。
- 域名只在读配置的那几次做有界解析：`network-profile` 校验自己写出的文档时一次，`join`（含 `--replace-config`）重写成员配置时再一次；结果写进 `member.toml`。运行期不监视 DNS，也不重新解析：把域名指向新地址后，运行中的旧进程仍用 `member.toml` 里的旧地址，实测窗口内没有出现新解析，外层报文也仍然只发向旧地址。那个窗口没有落盘的业务回显，能引用的只有抓包与 DNS 日志。
- 运行期仍能通信不等于重新解析。实测对端换址后，未改配置的旧进程仍能在新地址上和对端收发；抓包只能证明继续收发，不能证明本端改写过保存的对端地址。这不改变上面两条路径的操作约定。

## 9. 观测与分层诊断

`show`、`stats` 都通过本地控制 socket 查询，客户端与服务端只允许当前 euid 的连接，所以和成员本身一样以 `bee` 账户执行：

```bash
sudo -u bee bee show
sudo -u bee bee stats --json
```

- `show` 输出分块文本：`interface: bee` 抬头，然后是成员数、路由计数、bridge 与 mesh 计数、原生能力，之后逐对端列出已安装路径与流量。每个对端有一行 `route:`，取值为 `none`（没有已安装路径）、`direct` 或 `relay via <下一跳>`。`status` 最多报告 64 条路径，被截断时额外写一行 `paths reported: N of M`。
- `stats` 默认输出较窄的文本块：`interface: bee` 抬头（含 `control socket`、`schema`、`scope`、时间戳）、成员数、路由计数、原生能力，再加 `counters`／`gauges`／`drops` 与四类 transport 的收发计数。加 `--json` 输出单行 `bee.stats.v1` 文档，完整字段（含 `paths`、`members_detail`、`scheduler`）只在 JSON 里出现。计数从进程启动累计，只在进程重启后归零，一次查询不清零。
- `statistics` 快照不可得时，`stats` 仍输出 status 部分，把原因写进 `statistics_error`，并以 `STATS_STATISTICS_UNAVAILABLE` 非零退出。
- 退出码沿用控制通道约定：0 成功；3 命令被明确拒绝（`SHOW_CONTROL_REJECTED`／`STATS_CONTROL_REJECTED`）；4 已提交但结果未知（`CONTROL_RESULT_UNKNOWN`，不要重放）；5 只对 `stats` 出现，表示 stdout 仍是完整可解析的 `bee.stats.v1` 文档、仅 `statistics` 部分不可得；1 是其他本地失败；参数错误以 2 退出并打印 `SHOW_STATS_BAD_ARGUMENTS`。

排查按四层走，不要从应用层往下猜：

1. 服务层：`systemctl status bee.service`、`systemctl status bee-host.socket 'bee-host@*'`、`journalctl -u bee.service -u 'bee-host@*'`。先确认单元是否 active、是否 `start-limit-hit`、成员日志是否出现 `ready`。
2. TUN 与路由：`ip -d link show bee`（名字取 `host.toml` 的 `tun_name`）、`ip route | grep bee`。确认接口存在、状态正确、路由指向该接口。
3. 认证路径：`sudo -u bee bee show`，看对端的 `route:` 是否为 `direct`／`relay via`、`active_paths` 是否大于 0。`route: none` 说明没有已安装路径，业务不通。
4. 应用往返：在同一业务网内做一次真实 TCP／UDP。路由在、路径已安装，都不等于业务已交付；只有端到端往返才算。

## 10. DHT 发现材料与公网公告（可选）

只有当成员配置需要 `connectivity.dht` 时才做这一步。`bee` 的默认 feature 集合已包含 DHT 与端口映射；`discovery` 和 `join` 都由实际执行的那个二进制提供，所以装到主机上的 `/usr/local/libexec/bee/bee` 必须与它使用同一组 feature。

成员配置的 `connectivity.dht.bootstrap` 和网络配置的 `dht_bootstrap` 可指定 `HOST:PORT`；后台只解析 IPv4，解析失败可在 DHT 诊断中查看。带 HostPermit 时仍要求字面地址；旧版 `scope = "loopback"` 的网络配置也只允许回环字面地址。可在其他节点使用 `bee discovery --secret <受保护的源文件> <profile> <state-dir>` 复制同一密钥并建立本机种子文件。参见[成员互联](member-connectivity.md)了解 DHT 对等节点的启动方式、公告限制、快照字段与 `dht_secret_rotate` 控制命令。

先用同一份管理员网络配置建立材料。这一步只建材料，`--announce` 也只表达公告意愿，材料内容不变；公告开关的取值在下面那一条统一说明：

```bash
sudo -u bee bee discovery /var/lib/bee/network.toml /var/lib/bee
sudo -u bee bee discovery --announce /var/lib/bee/network.toml /var/lib/bee   # 已存在则拒绝
```

- 它建立两份文件：`discovery.secret`（该网络的发现密钥记录）和 `discovery.seeds`（只收录 profile 钉住的受信 bootstrap）。输出只给路径和网络，不打印密钥字节。
- 只有在成员配置声明了 `connectivity.dht` 时才接线。`join` 在这种情况下要求两份材料已经存在（`JOIN_DISCOVERY_REQUIRED`），并写出 `secret_file`、`seeds_file`、来自 `dht_bootstrap` 的 `bootstrap` 与公告开关。因此 profile 写了 `dht_bootstrap` 时，执行顺序固定为先 `discovery`、后 `join`（见第 3 节第 7 步与第 5 节）。成员启动时只把 `seeds_file` 列出的票据当作 DHT 种子。
- `--announce` 在 `discovery` 和 `join` 里是同一个开关：它与 profile 的 `announce = true` 任一为真就得到 `true`，缺省 `false`；`join` 在写了 `dht` 时把它写进 `connectivity.dht.announce`，`discovery` 在自己的输出里报告同一个取值。它不改其它字段、不触发额外的检查，也不自己打开端口映射。
- 打开公告还不够：需要真实端口映射，或在 DirectPolicy 下使用经同 socket 的 STUN／bootstrap 反射核验的 `public_endpoint`，或一致 STUN 样本；字面公网绑定匹配 `public_endpoint` 也可。细节与发送时撤销约束见[成员互联](member-connectivity.md)。默认的 `DirectPolicy` 允许单播目标，因此公网 bootstrap 与私网 bootstrap 可在同一列表里混用。
- 缺少对应 feature 时，`discovery` 直接返回 `CONNECTIVITY_FEATURE_DISABLED`；`join` 遇到 `dht_bootstrap` 声明也以同一码拒绝。
- profile 没写 `dht_bootstrap` 时为 `DISCOVERY_PROFILE_REQUIRED`；缺身份为 `DISCOVERY_IDENTITY_REQUIRED`；票据文件缺失或与钉住的公钥不符为 `DISCOVERY_BOOTSTRAP_IDENTITY_MISMATCH`；材料已存在为 `DISCOVERY_SECRET_EXISTS`／`DISCOVERY_SEEDS_EXISTS`。
- 种子文件创建失败时撤销本次创建的密钥，已有导入源不受影响。这一步只建立材料与配置接线，不证明向 bootstrap 的查询成功，也不证明两端可以互通。

要让成员真的在公网被找到，还需要在成员配置里打开端口映射，例如 `[connectivity.mapping]` 表中写 `gateway = "auto"`。生产网关设备发现走 `getifaddrs(3)` 匹配 socket 自身地址，再用 `/proc/thread-self/net/route` 确认网关是这条 socket 自己的下一跳；显式写出的 `gateway = "<ipv4>"` 必须能被同一条路由证明可达，否则以 `PORT_MAPPING_BAD_BINDING` 拒绝，而不是把映射发到别人拥有的网关上。映射失败不会阻止成员运行，只是它保留为中继可达的成员；看 `status.connectivity.mapping` 与 `mapping_samples` 判断本机观测。后端的运行期行为、`status` 里对应的观测字段与 feature 组合见[自动发现、直连与中继](member-connectivity.md)。

## 11. 卸载

```bash
sudo bash /root/bee-release/scripts/uninstall-bee.sh
```

- 脚本依次停用并删除 `bee.service`、`bee-host.socket`、`bee-host@.service`，连带删除三个单元的 `*.previous`、`/usr/local/libexec/bee/bee` 与 `bee.previous`，以及 `/usr/local/bin/bee`；`/usr/local/libexec/bee` 变空时删除该目录，最后 `systemctl daemon-reload`。
- 保留 `/var/lib/bee` 下全部内容（身份、`member.sequence`、`.auth`、`service/m6.state`、`service/m6.sequence`、`discovery.secret`、`discovery.seeds`、`.first-start`）和 `/etc/bee` 下的全部内容（`host.toml` 与 `member/member.toml`）。重新安装后可直接沿用。
- 每一步都幂等：单元未安装、文件已不存在都算成功。未检出运行中的 systemd 时改为直接移除单元文件并提示确认残留进程；其他 `systemctl` 失败按错误退出，此时不删除任何文件。
- 默认保留 `bee` 账户与组。只有显式加 `--remove-account` 才删除，且 `/var/lib/bee` 非空、`/etc/bee` 下有文件或 `/run/bee`、`/run/bee-host` 仍存在时拒绝并列出理由。
- 单元或二进制存在但不是预期的 root 所有普通文件（符号链接、权限不符）时，脚本报出路径并拒绝，不做猜测性删除。

完整语义见[运行、持久状态与恢复的卸载一节](operations.md#9-卸载)。

## 12. 已实测与未验收

### 12.1 已实测（隔离 guest，systemd 262，真实 PID 1）

以下结果来自完全私有的 `systemd-nspawn` guest（各自的 rootfs、`/proc`、mount 与 network
namespace），systemd 作为 PID 1，用按本文 §2 构建的二进制与本文流程走完。这份二进制不涉及
物理主机的 systemd 通路；其中各项分别由两 guest 或三 guest 的独立运行得到，不是同一次运行的
全部结果。

- 安装不启动、`bee` 包装脚本，以及脚本对来源、权限、已有同名文件冲突的拒绝。
- 首装按本文 §3 执行：`bee identity-create` 建 Authority 与设备身份，`ticket-issue` 签票，`network-profile` 生成钉住对端公钥的 profile，`join` 写出成员配置，`host-config` 生成宿主配置。身份与票据由本轮临时 Authority 经真实 CLI 签发，不是仅测试构建提供的 `bee fixture`。
- `bee-host@.service` 以 `DevicePolicy=closed` + `DeviceAllow=/dev/net/tun rw` + `CapabilityBoundingSet=cap_net_admin` 运行；`bee.service` 的成员进程 `CapEff=0`、`NoNewPrivs=1`、`Seccomp=2`，且 `/dev/net/tun` 对其不可见。
- `RuntimeDirectory=/run/bee` 在启动时以 `bee` 及其主组、权限 0700 建立；`/run/bee/member.sock` 为 `0600`，停止后被移除；助手 socket 的属主为 `bee`、权限 0600，存放在 root 管理的目录中；连续失败三次后 `start-limit-hit` 生效。
- TUN 设备能创建并完成 fd 交接（成员日志出现 `ready` 事件并含 `node_ipv4`/`node_ipv6`）。
- `stop` 后 `start` 恢复同一身份；强制终止活动助手实例后成员自动重启、重新 `ready`、TUN 地址不变。
- **认证路径与业务往返已通过**：两端 unit 均 `active`、互指 `target_registered`，TUN 双栈地址与 `/32`、`/128` 路由就位。已证明的条目：A→B 的 64 KiB TCP 逐字节一致；A→B 与 B→A 的 IPv4 UDP 逐字节回显一致；A→B 的 IPv6 UDP 逐字节回显一致。
- **固定 DNS 引导已验证**：profile 的 `bootstrap_endpoints` 写主机名，`join` 在本地做一次有界解析后把解析到的 IP 写进 `member.toml`（运行期不再解析）。
- **DNS 换址循环**：三个 guest 里跑真实 `bee.service` 与 `bee-host.socket`，A 的 profile 把 bootstrap 写成域名，`join` 在本地解析一次后把地址写进 `member.toml`；随后只改这条 DNS 记录、对端不动，运行中的旧进程继续用 `member.toml` 里的旧地址，窗口内没有出现任何新解析，外层报文也仍然只发向旧地址。再只把对端搬到一个新地址（改它的网络配置、`--replace-config` 重写成员配置、重启它的服务），本端仍未重解析、配置也未改。最后按 §8 对本端执行 `--replace-config` 并重启。
- **换址后的持久配置与身份**：重启前后是同一设备身份（node 与公钥相同），TUN 的业务地址不变，`state/member.sequence` 与 `state/service/.first-start` 两个 inode 不变，旧文档备份为同目录的 `member.toml.previous`；重启后外层只在新地址上与对端收发，业务 IPv4 UDP 与 IPv4 TCP 都逐字节一致。这一组的业务证据只有这两项 IPv4 回显，且只走了「对端先迁、本端后迁」这一个顺序；身份证据限于记录里两次采到的同一对 node 与公钥，以及上面两个 inode，同目录其余持久文件没有在重启后逐个比对。
- **部分撤路由**：同一台机器上的三个成员里，第三个成员的短时票据到期后，宿主侧的助手在同一成员进程（MainPID 不变）存活期间收到两次路由视图更新，从「两条对端」改成「一条对端」，并由它自己确认；内核里被撤那一方的 `/32` 与 `/128` 消失，另一方的两条保留，另一方的 IPv4 UDP 与 IPv4 TCP 仍然逐字节一致，被撤方的同一业务变成不可达。这里能认定的是「同一个 Bridge 实例、成员进程与助手进程都没有重启、也没有全撤」；两次更新请求各自由哪个线程发出、是否出自同一条连接都没有证明。IPv6 只核对了路由的增删，没有跑 IPv6 业务。

### 12.1.1 已实测（两台物理主机，经既有 WireGuard 隧道承载）

边界要先说清：本节来自两台彼此独立的 Linux 物理主机，各自以 systemd 作为 PID 1，用按本文 §2 构建的同一份二进制与单元按本文流程从零安装。**Bee 外层 UDP 承载在既有的 WireGuard 隧道接口上**，不是裸物理网卡直连，也不经过公网或中继：两机的外层监听地址都绑在该隧道接口的地址上，物理网卡与外部网关都不参与，也没有改动隧道自身的地址、路由或放行规则。因此本节不能当作「不依赖任何隧道的裸网卡直连」的证据。

- 首装按本文 §3 执行：Authority、设备身份、票据与两份 profile 都由本轮临时生成，`join` 与 `host-config` 写出配置后启动真实 `bee.service` 与 socket 激活的 `bee-host.socket`，两端均 `active`，成员日志出现 `ready` 与 `target_registered`，TUN 上按两族同时拿到 `/32` 与 `/128`。
- 业务往返：两次运行分别由相反的一端主动发起。第一次由一端主动、另一端用独立接收进程监听 TUN 地址，IPv4 TCP 64 KiB、IPv4 UDP、IPv6 UDP 三项逐字节一致；第二次由先前的接收端主动、先前的主动端接收，IPv4 TCP 64 KiB 与 IPv4 UDP 两项逐字节一致。因此 IPv4 TCP 与 IPv4 UDP 已双向验证；IPv6 UDP 仍只有第一次那个方向。
- 反向发起所需的准入：接收端要在自己的 Bee 内层接口上定向放行发起端的 Bee 业务地址与测试端口；这是一次性的精确宿主放行，不是产品自动修改防火墙。外层承载没有变化，仍是既有的 WireGuard 隧道。
- 第二次运行使用同一源码提交重建的二进制，版本行相同但产物摘要不同（同提交、不同构建产物）；该轮安装的账户、状态、单元与临时规则均按本轮归属清理，两端回到试点前基线。
- 停启同身份：`stop` 后 `start` 恢复同一身份，TUN 地址不变，首次启动标记仍在。
- 卸载保留状态：执行卸载脚本后单元与 `bee` 命令被移除、`bee` 账户保留，而记录里列出的那几个持久文件（`state/service/m6.state`、`state/member.sequence`、`identity`）的 inode 与大小前后一致。这里核对的是「文件没有被重建、替换或删除」，**不是**逐字节比对。
- **二进制升级与回滚**：两端都是在本文流程下装好并正常运行的主机；按 §7 先停 `bee.service` 与 `bee-host.socket`（升级脚本会拒绝在服务运行中升级），再用 `install-bee.sh --upgrade` 并 `daemon-reload`：二进制被替换，旧二进制落到 `bee.previous`；三个单元与包装脚本的哈希与本次发布一致，所以没有生成单元级 `.previous`（脚本只对内容不同的单元建备份，包装脚本本来就没有 `.previous`）。脚本不启动服务，也不碰账户与 `/var/lib/bee`。启动后两端 `ready`、同一 node 标识、同一 TUN 地址，外层仍只绑隧道接口，业务逐字节一致。随后按 §7 手工回滚：停服务、把 `.previous` 装回、`daemon-reload`、启动；`--version` 回到升级前的提交，两端再次 `ready`，身份与 TUN 地址不变，业务同样逐字节一致。
- **升级不重建状态**：升级前、升级后、回滚后三次取同一组哈希与 inode，`identity`、`member.toml`、`device.ticket`、`peer.ticket`、`network.toml`、`state/service/m6.state`、`state/service/.first-start` 的哈希与 inode 都不变；`state/member.sequence` 与 `state/service/m6.sequence` 内容变、inode 与大小不变。单独的 stop/start 循环对照显示只有这两个序号文件会变，所以升级期间的变化与普通重启同源，是序号日志的合法追加，不是升级改写了状态。

### 12.2 尚未实测的部分

- **公网 DHT 公告与公网端口映射的端到端结果**：公告代码路径、映射客户端与观测投影都有隔离回归，
  但「在真实运营商 NAT 后拿到映射、把该 tuple 公告出去、再由第三方节点经 DHT 找到并直连」
  这一整条链没有留下端到端记录。目前可复核的只有：映射答案本身、DHT 查询链，以及两者各自的
  隔离回归。这条缺口影响的是「公网直连是否成功」，不影响成员经中继可达。
- **单元随版本变化的回滚与二次升级**：第 12.1.1 节升级前后的两个版本之间只有一源文件变化，
  `packaging/` 与 `scripts/` 逐字相同，所以三个单元的哈希在升级前后一致、没有生成单元级
  `.previous`。「单元本身随版本变化时的 `.previous` 备份与单元回滚」因此没有实测；
  「已有 `.previous` 时二次升级应被拒绝」也没有构造。
- **卸载后重装的字节级保留**：另有一次运行在卸载前后比对了十个持久文件的 `sha256`，全部相同；
  这与第 12.1.1 节那次只核对 inode 与大小不是同一轮。卸载后没有重装，因此「重装后沿用同一状态」
  仍未验证。
- **换址只测了一个顺序**：换址那一组只走了「对端先迁到新地址、本端后迁」的顺序，「本端单独迁、
  对端不动」没有做；对端迁址后的那个观察窗口里也只有一条 IPv4 UDP 回显，没有 TCP。
- **不依赖隧道的裸网卡直连在 systemd 下**：裸网卡业务已经通过，但它走的是 `member-host` 前台
  入口，不是本文的 `bee.service`／`bee-host.socket`／`bee-host@.service`，见第 12.2.1 节。
- **成员配置目录的权限与替换行为**：`/etc/bee/member` 的属主、主组与 0700，`--config-output` 写到
  该路径，以及 `--replace-config` 在该目录内建 `member.toml.previous` 并 `rename(2)` 原子替换，都没有
  在本章各项记录中出现。`bee.service` 在 `ProtectSystem=strict` 下靠 `ReadWritePaths=/etc/bee/member`
  写这个目录，目前只有 `systemd-analyze verify` 这类静态核对。这条缺口只涉及该目录的权限与替换，
  不影响本章各项网络与协议结论。
- **`/etc/bee` 的穿过权限与手工编辑路径**：本文要求的 `/etc/bee` 由 root 所有、组与其他用户不可写，
  并留出路径查找位（安装脚本建为 0755），服务账户 `bee` 因此能读到 `/etc/bee/member/member.toml`。
  这条要求与第 8 节「停服后手工只改 `bind`／`bootstraps`」的路径一样，都还没有做过真实 systemd
  实测：目前只按 `scripts/install-bee.sh` 的建目录行为与 `onboarding.rs` 的路径校验核对，不能
  当作已验证。

### 12.2.1 前台 `member-host` 入口的独立实测

`member-host` 由前台 `sudo` 直接启动，**不经过** `bee.service`、`bee-host.socket`、
`bee-host@.service`，因此它的任何结果都不计入本文的 systemd 交付验收。下面两段都只说明这条入口。
（记录里这条入口当时叫 `member-host-native`；现在它是 `member-host --policy FILE` 的历史别名，
走同一段策略加载。）

同交换机裸网卡（不依赖任何隧道）：两台主机各用前台入口与一份限时的主机策略文件，外层 UDP 只绑
物理网卡上的地址与端口。IPv4 TCP 64 KiB、IPv4 UDP、IPv6 UDP 三项由两端各自主动发起，六个方向
全部逐字节一致；外层监听只在该物理网卡地址上，同一过滤条件下隧道接口与 Tailscale 接口的抓包为
0 包，两端 `show` 的路径都是 `direct`，未经过 NAT 或中继。为了让默认放行的那一端不把这个临时
监听暴露给同网其它地址，本轮在两端 IPv4 与 IPv6 的 INPUT 顶部按唯一注释增删了只匹配该接口、
该对端与本试点端口的短期规则（外层规则另匹配对端的二层地址）：启动监听前先插入限制，规则带
自动撤回期限，收尾后两侧 INPUT 与试点前逐字一致。这一步是宿主侧的临时放行，不是产品能力；
默认策略、其它链与其它表都没有改。

跨区：同一入口在一条已建立的 UDP 会话上做到反向 IPv4 TCP 64 KiB 与反向 IPv6 UDP 逐字节一致，
即由接收端先监听、对端主动新建连接与数据报。外层用的是单次端口保持的 NAT-PMP 映射；映射在租期
到期前用映射方自己的撤销请求撤掉并拿到成功回执，没有建立第二个映射，也没有对照映射。放行只在
接收端针对该 TUN、本次两个业务地址与测试端口临时添加，未写永久规则、未 reload。本段只测了两个
协议的反向方向，没有测其他公网端口、其他节点。由第三台主机在私有的既有 ULA 承载上转发的实测
另见第 12.2.3 节，与本段的端口映射不是同一件事。

两段都不代表：`bee.service` 下的 systemd 承载，或产品本身会替操作者改宿主防火墙。

早期还有一次发生在同一类入口上的 `throw` 路由冲突观测：某台试点机的 Tailscale 把 ULA
镜像成策略路由 `throw`，助手据此 fail-closed。当前版本已改为不把明确的 `throw` 当作覆盖前缀，
所以那次观测只说明当时的那个环境，不能当作当前版本的结论；该环境此后没有按同样方式复测。

### 12.2.2 隔离环境里的两条可选验收脚本

这两条都只在本机自有的 user／network namespace 里跑真实进程，需要显式参数才执行，不是默认的
`cargo test` 内容；它们不访问公网、不读真实设备，也不改宿主网络。两者都是测试侧验收手段，不是
产品的一项能力。两条脚本都使用 `bee fixture` 生成临时材料，需用 `cargo build -p bee-cli --features lab --locked`
构建独立的测试二进制（不要安装到生产环境）。`python3`、`unshare`、`ip`、`nsenter`、`nft` 或 `iptables`
由调用方准备。

- **Relay 兜底**：`scripts/relay-fallback-check.py` 起三个真实 `member-daemon` 和真实 TUN，用
  OUTPUT 链精确丢弃两端之间的外层 UDP，依次跑丢弃、放通、再丢弃、再放通四个阶段。中继阶段业务
  经第三个成员逐字节交付、它的中继转发计数增加；直连阶段中继转发增量归零。每个阶段都要求发送侧
  业务 flow 的下一跳明确指向本阶段目标（中继阶段是那个中继，直连阶段是对端本身），两端仍用
  `scheduler.paths[].next_hop` 互证路径，再叠加中继转发增量与应用层逐字节回显。只回包的一侧
  允许暂时没有 flow 条目，不参与这一条判定。
- **私有 DHT 发现**：`scripts/dht-process-check.py` 加 `crates/bee-node/examples/dht-private-lab.rs`
  起两个真实 `member-daemon`，静态配置里的 `bootstraps` 为空，两端只通过一个只绑 loopback、
  只接受 loopback 目标的私有 Mainline testnet 找到彼此。先跑两条负例（合规 key 下没有记录；
  记录在但不在合规 key 下，且此时查询确实发生过、有记录可复核），再跑正例：只经这条发现路径
  装上邻居与路径、1024 字节内核 UDP 逐字节回显，公告计数保持为零。该 fixture 是测试替身，不是
  生产 DHT 服务器；生产公告走的是成员自己的 `connectivity.mapping` 观测，两者不要混用。

### 12.2.3 三台物理主机经既有 Tailscale ULA 的私有中继

边界：三台彼此独立的物理主机，Bee 外层 UDP 各自绑在既有的 Tailscale ULA 地址（IPv6）与同一端口上，
业务是内层 IPv4 TCP 与 UDP；第三个成员只做转发，不承载业务。这一组**不涉及**公网、NAT、主机策略
文件、本文的 systemd 单元或跨区路径，因此既不是三台主机上的 systemd 中继，也不是真实跨区公网中继。
它分两轮实跑，两轮结果合并才覆盖下列项目，任何一轮都没有覆盖全部方向，也不是整个宿主规则集前后
逐字节相同。

- 业务：A→B 与 B→A 两个方向的 IPv4 TCP 64 KiB 与 IPv4 UDP 64 B 都逐字节一致；每条发送侧业务 flow 的
  下一跳只有一个，即转发的那台成员，并且同一中继进程在收发前后的转发计数正增，可与下一跳互证。
- 只经这一台转发：为排除两端直连，实跑期间由两端各自阻断对方的外层测试端点；回程准入在 B 上通过
  firewalld 运行时接口完成：把本次内层接口临时绑进既有的空 block 区域，再加两条只匹配这两端与业务
  端口的规则（该区域原本拒绝一切入站）。外层仍是既有的 ULA 会话。这些规则与接口绑定都是本轮的一次性
  对象，收尾时按本轮归属全部撤销，两端的默认区、默认策略、其他接口、路由与隧道自身的配置都保持原样。
  这是宿主侧的临时放行，不是产品能力，产品不会替操作者改防火墙。
- 停掉那台转发成员之后：两端成员与各自的接收 socket 仍在（复核的是实际持有该 socket 的进程与端口），
  两个方向的 IPv4 TCP 与 IPv4 UDP 共四项都没有回显。随后同批对象按归属回收，三台回到各自试点前状态。

### 12.3 其他证据边界

- 静态 `systemd-analyze verify` 只核对单元语法与已知指令，不证明运行期的沙箱、限频和运行目录行为。
- 隔离 Docker 里用 `systemd-socket-activate` 跑通的是真实 TUN 数据面与服务收尾行为；隔离容器里用真实单元文件加替身二进制核对的是 `bee.service` → `bee-host.socket` → `bee-host@.service` 的接线。这两者是 12.1 之前的历史证据，本身不等于 PID 1 下的验收；第 12.1 节的结果另有独立来源（`systemd-nspawn` guest 内的真实 PID 1），不引用它们。
- 中继本身没有单独的产品入口：一台成员能否转发取决于票据的 `relay` 是否被授予，以及它自己的成员配置是否允许承载业务。要让某台主机作为公网中继，按本文流程把它装成普通成员，并在签票时加 `--relay`。

## 13. 从干净检出执行的验证命令

```bash
bash scripts/check.sh
bash scripts/uninstall-bee-check.sh
```

`bash scripts/uninstall-bee-check.sh` 需要 root；非 root 时脚本会尝试用 `unshare --user --map-root-user` 复现 root 视角，失败则以非零退出。下面两条隔离验收需要用 `--features lab` 构建的 `bee`；DHT 那条还需要 `cargo build -p bee-node --features lab,connectivity-dht --locked --example dht-private-lab` 作为 router。两条脚本都要求本机允许创建自有 user／network namespace。

`bee-node` 的 **all-features 库**测试不在 `scripts/check.sh` 里：它的 fixture-namespace 用例需要自有的网络命名空间和一个活的公网 testnet，普通检出两者都没有。`.github/workflows/rust.yml` 在隔离的 loopback 命名空间里单独跑这组，并额外跑一条 `--no-default-features` 的编译/clippy 腿。

| 命令 | 能证明 | 不能证明 |
| --- | --- | --- |
| `cargo fmt --all -- --check` | 源码符合仓库的 rustfmt 配置 | 任何运行期行为 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 默认 feature 集合（运营商实际安装的那套）下全部目标可编译且无 lint 警告 | 可选 feature 组合（下面几行与 CI 另行检查）；服务接线 |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | 全 feature 组合下全部目标无 lint 警告 | `--no-default-features` 分支 |
| `cargo clippy -p bee-cli --no-default-features --all-targets --locked -- -D warnings` | `bee` 在不带任何可选 feature 时仍编译且无警告，`#[cfg(not(feature = ...))]` 分支因此也被覆盖 | 其它 crate 的同类分支 |
| `cargo check --manifest-path fuzz/Cargo.toml --locked` | `fuzz/` 这个独立 workspace 能编译 | 任何 fuzz 运行 |
| `for script in scripts/*.sh scripts/harness/*.sh; do bash -n "$script"; done` | 每个 shell 入口都能被 bash 解析 | 脚本的语义；它不执行任何命令 |
| `cargo test -p bee-core -p bee-path -p bee-wire -p bee-cli --all-features --locked` | 协议与 CLI crate 在全部 feature 下的单元、属性、固定向量与 CLI 回归 | systemd 接线、跨机互通、NAT 行为 |
| `cargo test -p bee-node --locked` | `bee-node` 在默认 feature 下的库与单元测试，是每个部署共享的那套配置 | 可选连通性后端；命名空间与物理网络用例 |
| `cargo test -p bee-cli --locked` | 默认 CLI 测试，包括顶层帮助与实验命令拒绝 | 启用 `lab` 后的实验行为 |
| `cargo test -p bee-node --features lab --locked --test recovery --example network-fixture` | 启用 `lab` 后的恢复与网络 fixture 回归 | 需要自有 namespace 的显式验收 |
| `cargo test -p bee-node --all-features --locked --test '*'` | `bee-node` 的集成测试在全部 feature 下连通性后端端到端可用 | all-features 库用例（需要命名空间与公网 testnet，CI 单独跑） |
| `cargo build -p bee-cli --bin bee --release --features connectivity,connectivity-dht,connectivity-mapping --locked`，并执行 `scripts/check.sh` 中的 CLI 检查 | release 产物的顶层帮助不列实验命令，实验入口以 2 退出 | 部署到目标机后的系统环境与 ABI |
| `bash scripts/uninstall-bee-check.sh` | 卸载脚本在临时根里的删除范围、幂等、拒绝条件与状态保留，成功输出 `PASS_UNINSTALL_KEEPS_STATE` | 安装脚本本身；真实宿主上的单元与账户操作 |
| `python3 -B scripts/relay-fallback-check.py --binary <bee> --deadline <秒>`、`python3 -B scripts/dht-process-check.py --binary <bee> --router <dht-private-lab> --output <目录> --run` | 自有 user／network namespace 内三个或两个真实 `member-daemon` 的中继回退链与私有 DHT 发现链；两者都要显式参数，不加参数时拒绝而不执行任何实验 | 公网可达、真实 NAT、跨机路径、systemd 承载；DHT 那条用的是仅绑 loopback 的 router fixture，不是生产 DHT 服务器 |

需要真实命名空间、TUN 和业务路径的检查见[常驻成员与本地控制](member-daemon.md)的验证一节和[开发与测试](development.md)。
