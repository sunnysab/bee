# 从干净发布材料到两台 Linux 已启动

本文给出最短路径：从干净检出构建，把同一份发布材料装到两台 Linux 主机，生成对称的身份与票据，写出两份配置，启动 `bee.service`，并说明已实测与未验收的范围。文中的 A、B 只是称呼，两台地位相同：各自持有自己的身份、票据和一份钉住对方的网络配置，材料可以并行生成，命令可以并行执行。不存在必须先装好其中一台、再装另一台的步骤。

`bee` 是安装脚本发布的包装脚本 `/usr/local/bin/bee`，它执行 `/usr/local/libexec/bee/mesh-lab`；下文两者可互换。文中命令在已把 `/usr/local/bin` 放进 `PATH` 的环境里写 `bee`，否则用绝对路径。

## 1. 前提

- Linux 主机，systemd 作为 PID 1。
- `/dev/net/tun` 可用。宿主助手单元只允许读写该设备（`DeviceAllow=/dev/net/tun rw`），能力集限定为 `CAP_NET_ADMIN`。
- `/usr/bin/ip` 存在且可执行。宿主助手固定从该绝对路径打开 `ip`，不通过 `PATH` 或符号链接查找。
- `/usr`、`/usr/bin`、`/usr/lib`、`/usr/lib/systemd`、`/usr/lib/systemd/system`、`/usr/local`、`/usr/local/bin`、`/etc`、`/var`、`/var/lib` 都是 root 所有的目录，且组与其他用户不可写。安装脚本逐个检查这些路径。
- 构建主机需要 Rust 1.99 或更新版本。目标主机只需要二进制和脚本，不需要 Rust 工具链。
- 安装脚本用 `systemd-sysusers` 创建专用服务账户 `bee`：不可登录、主组为 `bee`、无额外组、主目录 `/var/lib/bee`。不要预先手工建同名组，否则脚本会拒绝。
- 两台的 wall clock 需要同步在约 1 秒内，否则会话证书校验会失败。要求见[运行、持久状态与恢复](operations.md)的时钟一节。

## 2. 构建与安装

### 2.1 构建

```bash
cargo build -p mesh-lab --locked
```

需要私有发现材料时改用 `--features connectivity-dht`，装到主机上的二进制必须与 `discovery`／`join` 使用同一个 feature 集合。

### 2.2 打包发布材料

把整套材料放进 root 独占目录（例如 `/root/bee-release`）。`scripts/` 与 `packaging/` 必须保持相对位置，安装脚本从 `scripts/../packaging/systemd` 推导单元路径：

```bash
sudo install -d -o root -g root -m 0700 /root/bee-release
sudo cp -a scripts packaging /root/bee-release/
sudo install -o root -g root -m 0755 target/debug/mesh-lab /root/bee-release/mesh-lab
sudo chown -R root:root /root/bee-release/scripts /root/bee-release/packaging
```

`cp -a` 会保留原文件的属主，所以复制后要再 `chown` 归 root；安装脚本只接受 root 所有的来源。不要用 `sudo` 直接运行普通用户工作树里的脚本。

### 2.3 二进制 ABI

二进制只要求目标机的 glibc 不低于构建时用到的符号版本。当前本机构建产物的符号版本最高为 `GLIBC_2.39`；Debian 13 与 PVE 的 `2.41` 能运行这种产物（更新版本的 glibc 向后兼容旧符号），比 `2.39` 更老的发行版可能不满足。因此要求在目标发行版本地构建，或使用目标机 glibc 不低于该符号版本的二进制。

安装脚本的前置里有一项实跑校验：`timeout 5 <binary> --version`。这一步只读、不写任何文件，失败时脚本报出退出码、输出首行和目标机的 `getconf GNU_LIBC_VERSION`，并说明要在目标发行版本地构建或换用 ABI 相符的二进制。不要在看过这条报错后继续安装。

### 2.4 安装（只安装）

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/mesh-lab
```

安装脚本不接受环境变量形式的接缝，只认真实路径；`scripts/uninstall-bee.sh` 的 `BEE_*` 变量只用于隔离验证，安装脚本不读。

脚本先校验来源，任何一项不满足就拒绝并报出路径：

- 脚本自身、二进制、它的各级父目录、`packaging/systemd` 及其各级父目录都必须由 root 所有、不是符号链接、组与其他用户不可写。
- 二进制必须是可执行的普通文件；`bee.service`、`bee-host.socket`、`bee-host@.service` 必须是 root 所有的普通文件。
- 宿主侧目录与 `/usr/bin/ip` 必须满足第 1 节的条件。
- 目标已存在同名文件时，要求类型、属主、权限都相符（`mesh-lab` 为 `0:0:755`，单元为 `0:0:644`）且字节完全相同（`cmp`），否则拒绝，不做覆盖。
- 没有 `bee` 账户但已存在 `bee` 组时拒绝。已存在的 `bee` 账户必须 UID 与 GID 非 0、主组为 `bee`、除主组外没有其它组、主目录为 `/var/lib/bee`、登录 shell 为 `nologin`。
- 持久目录 `/var/lib/bee`：不存在时以 `bee:bee` 0700 建立；已存在时必须是 `bee:bee` 的 0700 普通目录。

发布方式是先在目标目录内用 `mktemp` 建临时文件，再用 `ln -T` 原子发布到目标名；发布失败直接报错，不会把别的进程写进去的文件当成本次安装结果。缺失的 `/usr/local/libexec`、`/usr/local/libexec/bee`、`/etc/bee` 由脚本以 root 建立。

安装写入的位置固定：

| 路径 | 内容 |
| --- | --- |
| `/usr/local/libexec/bee/mesh-lab` | 成员二进制（root:root 0755） |
| `/usr/lib/systemd/system/bee.service`、`bee-host.socket`、`bee-host@.service` | 三个单元（root:root 0644） |
| `/usr/local/bin/bee` | 包装脚本，内容固定为 `#!/bin/sh` 加一行 `exec /usr/local/libexec/bee/mesh-lab "$@"`（root:root 0755） |
| `/etc/bee` | 宿主配置目录，由脚本建立 |
| `/var/lib/bee` | 运行账户的持久目录，`bee:bee` 0700 |

安装结束时脚本明确报告：只安装，未启动、未启用服务，也没有入网。它不读也不改身份、成员配置和持久状态。重复执行安装是幂等的：内容一致的文件不会被重写。装完先执行 `sudo systemctl daemon-reload`。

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

   这一步也能先写一份 JSON 配置再 `bee ticket-issue <config>`，行为不变；参数形式省掉了这一步。

5. 管理员逐台生成网络配置，每台一份，钉住对方：

   ```bash
   sudo bee network-profile \
     --authority /root/bee-release/authority.identity \
     --bootstrap-public <对端公钥> \
     --bootstrap-ticket /var/lib/bee/peer.ticket \
     --bind <本机地址>:<本机端口> \
     --endpoint <对端地址>:<对端端口> \
     /root/bee-release/profiles/node-a.json
   ```

   `--bind` 是本机监听地址，`--endpoint` 是对端 bootstrap 地址，两者不互相推导；`--endpoint` 至少给一个、最多两个。生成的文档 `scope` 固定为 `isolated`，`network` 与 `authorities` 都从 Authority 公钥派生。`--bootstrap-ticket` 的字符串原样写进文档，因此要给目标机上的绝对路径（这里就是第 6 步分发的位置），签发机上不需要存在该文件。B 的 profile 用 A 的公钥、A 的票据路径、B 的地址，形状完全对称。

   生成前这份字节会先过一遍 `onboarding::Profile` 校验，失败返回 `NETWORK_PROFILE_INVALID` 并且不留文件；目标已存在则返回 `NETWORK_PROFILE_EXISTS`，从不覆盖。没有指定 `--alias` 时写 `bee`。

6. 分发。每台拿到：自己的票据、自己的网络配置、对端的票据副本（配置里的 `bootstrap.ticket_file` 指向它）。三类文件都以 `bee` 所有、权限 0600 放到该台主机上：

   ```bash
   sudo install -o bee -g bee -m 0600 /root/bee-release/tickets/node-a.ticket /var/lib/bee/device.ticket
   sudo install -o bee -g bee -m 0600 /root/bee-release/tickets/node-b.ticket /var/lib/bee/peer.ticket
   sudo install -o bee -g bee -m 0600 /root/bee-release/profiles/node-a.json /var/lib/bee/network.json
   ```

   `bootstrap.ticket_file` 记录的是该台主机上的绝对路径。生成 profile 时就写目标机路径（`/var/lib/bee/peer.ticket`），而不是签发机的 `/root/bee-release/...`；生成出来的文档里保存的字符串就是该台机器上 `join` 去读的路径。

7. 各自执行 `join`（第 5 节）写出成员配置，然后启动 `bee.service`。

## 4. 两份配置

服务需要两份配置：

- `/etc/bee/host.json`：宿主配置，由 `bee-host@.service` 的 root 助手读取。
- `/var/lib/bee/member.json`：成员配置，由 `bee.service` 读取；`ExecStart` 固定把它交给服务入口。

### 4.1 宿主配置用 `host-config` 生成

`bee host-config` 必须以 root 运行（否则 `HOST_CONFIG_REQUIRES_ROOT`），它从 NSS 取 `bee` 账户的 uid 与主组 gid，操作员不再需要手填 UID/GID 或整份宿主 JSON：

```bash
sudo bee host-config /etc/bee/host.json
```

- 缺省 `member_config` 为 `/var/lib/bee/member.json`、TUN 名为 `bee`、前缀为 `172.29.0.0/16` 与 `fd42:6::/64`，分别对应成员 NodeIP 的两段派生空间。用 `--member-config PATH`（绝对路径）、`--tun-name NAME`（不超过 15 字符）、`--prefix CIDR`（可重复，最多 16 个）覆盖；给 `--prefix` 时整体替代缺省前缀。
- 前缀要写成规范形式：小写、不含主机位、完全压缩，且落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内。例如 `172.29.1.0/16` 因带主机位报 `HOST_PREFIX_HOST_BITS`，`8.8.8.0/24` 报 `HOST_PREFIX_SCOPE`，重复前缀报 `HOST_PREFIX_OVERLAP`。
- 不写 `tun_gso`，宿主入口因而保持默认关闭的读侧分段卸载。要打开它必须由管理员手写配置。
- 生成的字节先过既有的宿主策略校验，再以 `O_EXCL`、0600 落盘；输出文件的父目录必须由 root 所有、不是符号链接、组与其他用户不可写。已存在时返回 `HOST_CONFIG_EXISTS`，不覆盖、不留半份文件。
- 账户缺失为 `HOST_CONFIG_ACCOUNT_MISSING`；uid 或 gid 为 0、主组名不是 `bee` 为 `HOST_CONFIG_ACCOUNT_INVALID`。
- 输出是一行 `host_config_created`，含实际写入的 `runtime_uid`、`runtime_gid`、`tun_name`、`allowed_prefixes` 和 `tun_gso: false`。

字段定义见[常驻成员的宿主 TUN 入口](member-daemon.md#宿主-tun-入口)。生成的文档要求 root 所有、权限恰好 0600、普通文件、不超过 64 KiB；路径必须是绝对路径，且不含 `.`、`..`、空组件或结尾斜杠；每一级父目录必须 root 所有、不是符号链接、组与其他用户不可写。其中 `runtime_uid`／`runtime_gid` 必须等于本机 `bee` 账户和主组，root 助手按这两个值核对已接受连接的对端凭据，不符返回 `HOST_IPC_PEER_CREDENTIALS`；`member_config` 只做规范绝对路径校验，不会被打开，实际加载的成员配置由 `bee.service` 的 `ExecStart` 决定，把它写成 `/var/lib/bee/member.json`。

### 4.2 成员配置由 `join` 写出

`/var/lib/bee/member.json` 由第 5 节的 `join` 写出，属主为运行用户 `bee`、组和其他位为空、普通文件、不跟随符号链接。字段定义见[常驻成员与本地控制](member-daemon.md)和[双节点快速开始](two-member-quickstart.md)的成员配置参考。

`ExecStart` 固定把 `/var/lib/bee/member.json` 交给成员入口，因此成员配置里的 `control_socket` 必须写成 `/run/bee/member.sock`；写成其它路径时服务入口在建立任何状态之前就返回 `HOST_SERVICE_CONTROL_SOCKET_PATH`。

服务入口按宿主入口的规则加载成员配置，所以禁止出现 `business_pid`、`business_inode`、`duration_seconds`、`guest_bind`（`HOST_MEMBER_CONFIG_FORBIDDEN_FIELD`）。服务不带原生网络许可，`scope` 只能是 `loopback` 或 `isolated`；写成 `native` 会在启动阶段以 `SERVICE_REAL_NETWORK_PERMIT_REQUIRED` 拒绝。`network-profile` 生成的就是 `isolated`。

## 5. 首次入网

`join` 用管理员签发的票据和该台的网络配置写出成员配置。它不连接任何对端，也不发起入网；配置里的域名候选地址会在本地做一次有界解析，但最终对端身份只由 profile 钉住的公钥决定。

以服务账户执行，让生成的文件属于 `bee`：

```bash
sudo -u bee bee join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.json /var/lib/bee
```

- 状态目录参数是 `/var/lib/bee` 本身，必须是 `bee` 所有的 0700 普通目录；`identity` 与 `member.json` 都写在这里，`state_dir` 指向新建的 `/var/lib/bee/state`。
- `--bootstrap HOST:PORT` 和 `--bind ADDR` 可选，分别替换配置里的候选地址和监听地址；不给就用 profile 里的值。
- profile 里的 `bootstrap.ticket_file` 存在时，它必须同样是由当前 euid 所有的 0600 普通文件并通过验签，主体还必须是钉住的公钥且未撤销，否则 `UNSAFE_TICKET_FILE` 或 `JOIN_BOOTSTRAP_IDENTITY_MISMATCH`；文件不存在时 `join` 跳过这项校验，`discovery` 则视为不满足条件。
- 返回结果里 `first_start` 提示：先让 `bee.service` 启动一次来建立状态，之后的启动只做恢复。
- 身份和成员配置都只建立一次：`join` 用 `O_EXCL` 建 `member.json`，重复执行返回 `JOIN_CONFIG_EXISTS`，不覆盖也不重建。要改监听地址或固定 bootstrap 用 `--replace-config`，见第 8 节；要换身份不是重跑这些入口，而是按[使用新身份重新入网](member-rejoin.md)处理。

管理员网络配置是一份 JSON 文档，字段固定，未知字段直接拒绝（`BAD_NETWORK_PROFILE_FIELD`）：

| 字段 | 取值 |
| --- | --- |
| `alias` | 1–128 个 ASCII 字母、数字、`_`、`-`、`.`；`network-profile` 缺省写 `bee` |
| `network` | 64 位小写十六进制 NetworkID，不能全零 |
| `authorities` | 1–4 个互不相同的 64 位小写十六进制 Authority 公钥；`network-profile` 只写签发者这一把 |
| `bootstrap.public` | 64 位小写十六进制公钥，不能全零 |
| `bootstrap.ticket_file` | 该 bootstrap 的票据文件，绝对路径 |
| `bind` | 1–2 个字面 socket 地址；单播、非未指定、端口非 0，且落在 `scope` 内 |
| `scope` | `loopback` 或 `isolated`；onboard 入口不接受 `native`，`network-profile` 固定生成 `isolated` |
| `bootstrap_endpoints`（可选） | 1–2 项字面地址或域名；逐项解析后合并去重，最终必须恰好 1–2 个落在 `scope` 内的地址 |
| `dht_bootstrap`（可选） | 1–4 个 IPv4 字面 `地址:端口`，端口非 0 且落在 `scope` 内；域名与 IPv6 一律拒绝 |

网络配置本身还要满足受保护文件检查：root 或当前 euid 所有、权限恰好 0600、普通文件、不跟随符号链接、不超过 8 KiB，否则 `UNSAFE_NETWORK_PROFILE_FILE`。权限由操作系统判定，所以文件被 root 生成后必须 `chown bee:bee` 并保持 0600；root 所有的 0600 文件 `bee` 账户读不到。票据文件则必须由当前 euid 所有。

常见错误码：

| 错误码 | 含义 |
| --- | --- |
| `BAD_ONBOARDING_ARGUMENTS` | 参数缺失、重复、多余或顺序错误 |
| `BAD_NETWORK_PROFILE` / `BAD_NETWORK_PROFILE_FIELD` | JSON 结构错误／出现未知字段 |
| `BAD_NETWORK_PROFILE_ALIAS`、`BAD_NETWORK_PROFILE_NETWORK`、`BAD_NETWORK_PROFILE_AUTHORITIES`、`BAD_NETWORK_PROFILE_BOOTSTRAP`、`BAD_NETWORK_PROFILE_SCOPE`、`BAD_NETWORK_PROFILE_BIND`、`BAD_NETWORK_PROFILE_ENDPOINTS`、`BAD_NETWORK_PROFILE_DHT` | 对应字段缺失、越界或取值非法 |
| `UNSAFE_NETWORK_PROFILE_FILE` / `UNSAFE_TICKET_FILE` / `BAD_TICKET_LENGTH` | 配置或票据不是当前 euid 所有的 0600 普通文件，或票据长度不是 189 字节 |
| `BAD_ONBOARDING_PATH` / `UNSAFE_STATE_DIRECTORY` | 路径不是绝对路径；状态目录不是当前 euid 所有的 0700 普通目录 |
| `INIT_IDENTITY_EXISTS` / `JOIN_CONFIG_EXISTS` | 身份或成员配置已存在 |
| `JOIN_IDENTITY_REQUIRED` / `JOIN_TICKET_MISMATCH` | 缺身份；票据主体、网络或撤销状态与设备身份不符 |
| `BAD_TICKET_NETWORK`、`UNKNOWN_AUTHORITY`、`TICKET_NOT_VALID_NOW`、`BAD_SIGNATURE` | 票据验签失败 |
| `JOIN_BIND_ADDRESS` / `JOIN_BOOTSTRAP_ADDRESS` | 命令行地址不在 `scope` 内或无法解析；配置没写 `bootstrap_endpoints` 又没给 `--bootstrap` 也是后者 |
| `JOIN_BOOTSTRAP_IDENTITY_MISMATCH` | 票据文件存在，但主体不是配置钉住的公钥，或该票据已撤销、已过期，或钉住的就是本机 |
| `JOIN_DISCOVERY_REQUIRED` / `CONNECTIVITY_FEATURE_DISABLED` | 配置声明了 `dht_bootstrap`，但缺发现材料，或当前构建没有 `connectivity-dht` |

## 6. 启动、首启重试与恢复

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bee.service
```

- 首次启动与后续恢复靠状态目录里的 `service/.first-start` 区分。标记以 `create_new` 建立，本次允许初始化；标记已存在时，即使成员配置写着 `initialize: true`，服务入口也只恢复既有状态，不补建任何缺失文件。
- 整份状态被删除时标记一并消失，才回到允许初始化的状态。只删标记会让下一次重新成为首次启动，这不是修复丢失状态的手段。
- 标记位置不是普通文件（目录、符号链接、设备）时报 `UNSAFE_FIRST_START_MARKER`；`service` 目录被放宽权限报 `UNSAFE_SERVICE_DIRECTORY`。建立或校验标记失败统一回到 `HOST_SERVICE_RESTORE_REQUIRED`，不另开入口。
- 恢复语义下缺成员序号日志、授权 floor 或成对的服务事实文件时，按[运行、持久状态与恢复](operations.md)列出的稳定错误码拒绝启动，不能用 `initialize: true` 补齐。
- `RuntimeDirectory=bee`（模式 0700，`RuntimeDirectoryPreserve=no`）由 systemd 管理，控制 socket 固定为 `/run/bee/member.sock`。`StateDirectory=bee` 对应 `/var/lib/bee`。
- 成员入口启动时先校验自己确实已被降权：非 root 的 uid／euid／gid／egid、`NoNewPrivs` 为 1、五个能力集全为空、uid 映射为初始命名空间，否则以 `HOST_CHILD_PRIVILEGED`、`HOST_CHILD_NO_NEW_PRIVS`、`HOST_CHILD_CAPABILITIES`、`HOST_CHILD_UID_MAP` 等码拒绝。`bee.service` 的 `User=`、`Group=`、`NoNewPrivileges=`、`CapabilityBoundingSet=` 正好满足这些条件，所以该入口只适合由单元启动，不要当作前台命令使用。
- 失败重启受限频：`Restart=on-failure`、`RestartSec=2s`，`StartLimitIntervalSec=60s` 与 `StartLimitBurst=3` 生效后单元进入 failed 并停止重试。排查原因后执行 `sudo systemctl reset-failed bee.service`，再 `systemctl start bee.service`。
- 停止时 `bee.service` 收 SIGTERM 走正常收尾，`TimeoutStopSec=30s`；宿主助手 `bee-host@.service` 的 `TimeoutStopSec=35s`，并用 `Before=bee.service` 在同一停机事务中先给成员机会完成路由和 TUN 收尾。
- 宿主助手由 `bee-host.socket` 激活：`Accept=yes`、`MaxConnections=1`、`RemoveOnStop=yes`。已接受的连接不能重放，成员重连时由 socket 单元拉起新的 `bee-host@` 实例；`bee.service` 通过 `Requires=`、`After=` 依赖该 socket。

### 6.1 首启失败后的重试

如果 `/var/lib/bee/state` 整个目录被删除，服务入口返回 `HOST_SERVICE_RESTORE_REQUIRED`：首启标记的父目录不存在，标记建不出来，入口也不会替操作方创建它。正确做法是保留或重建 `state` 目录本身，权限 `bee:bee 0700`，然后再启动：

```bash
sudo install -d -o bee -g bee -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

### 6.2 首启半途失败后的续跑

首启已经在 `state/` 里写了 `member.sequence`、`.auth`、`service/*` 之后才失败时，下一次启动会拒绝并报 `SERVICE_STATE_PAIR_MISMATCH`。续跑的方式是在确认没有残留进程的前提下删掉 `state/` 的内容并重建空目录，再启动：

```bash
sudo systemctl stop bee.service bee-host.socket
pgrep -a -f '/usr/local/libexec/bee/mesh-lab' || true
sudo rm -rf /var/lib/bee/state
sudo install -d -o bee -g bee -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

`bee-host.socket` 停了，它拉起的 `bee-host@<n>` 连接实例也随之停止。

不要用 `initialize` 开关绕过这条检查：`initialize` 决定不了首次启动与恢复，只看 `service/.first-start`。这两条处理只适用于首启没有建立出完整状态的情形；服务一旦正常 `ready` 过，删除 `state/` 就是丢失序号与授权 floor，要按[运行、持久状态与恢复](operations.md)的核对与恢复流程处理。

## 7. 升级与回滚

升级只替换二进制与三个单元（必要时还包括 `/usr/local/bin/bee` 包装脚本），不碰账户、`/etc/bee` 和 `/var/lib/bee`：

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/mesh-lab --upgrade
```

- 前置：`bee.service` 与 `bee-host.socket` 都不得处于运行状态，否则脚本列出仍在运行的单元并拒绝。先 `sudo systemctl stop bee.service bee-host.socket`。
- 前置：`/var/lib/bee` 必须已存在，并已存在 `bee` 账户；本脚本不创建账户或持久目录。
- 备份：旧二进制备份为 `/usr/local/libexec/bee/mesh-lab.previous`，三个旧单元备份为同目录的 `<unit>.previous`。备份用 `ln -T` 独占创建，任一 `.previous` 已存在就拒绝整个升级，不会覆盖更早的可回滚版本。旧文件内容与本次发布一致时不建备份。
- 替换：新文件先在目标目录内暂存，再用 `mv -T`（`rename(2)`）原子替换，失败时目标仍是旧内容。替换后执行 `systemctl daemon-reload`；`daemon-reload` 失败时脚本报错并给出回滚文件位置，不假装成功。
- 升级不启动服务，结束时打印新旧二进制的版本首行与备份路径。包装脚本没有 `.previous` 备份；它只在内容与固定内容不一致时被替换。

回滚是手工操作，把备份换回原名即可：

```bash
sudo systemctl stop bee.service bee-host.socket
sudo install -o root -g root -m 0755 /usr/local/libexec/bee/mesh-lab.previous /usr/local/libexec/bee/mesh-lab
sudo systemctl daemon-reload
sudo systemctl start bee.service
```

单元同时回滚时，把 `/usr/lib/systemd/system/` 下对应单元的 `.previous` 换回原名，再 `daemon-reload`。**回滚只回滚二进制，不恢复授权、序号或撤销状态**：票据、成员序号、授权 floor 与服务事实按升级期间实际发生的情况保留，换回旧二进制不会让它们回到升级前。

## 8. 地址变更

改监听地址或固定 bootstrap 只走一条路径：改网络配置 → `bee join --replace-config` → 重启服务。这是地址变更唯一支持的路径，不需要重建身份。

```bash
# 1. 改 /var/lib/bee/network.json 里的 bind / bootstrap_endpoints
# 2. 重新写出成员配置
sudo -u bee bee join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.json --replace-config /var/lib/bee
# 3. 重启
sudo systemctl restart bee.service
```

- 默认仍是「`member.json` 存在就拒绝」（`JOIN_CONFIG_EXISTS`）。`--replace-config` 先跑完全部既有校验，再把旧文档备份成同目录的 `member.json.previous`（`create_new`，已存在则整体拒绝并返回 `JOIN_CONFIG_EXISTS`），新文档在内存构造后于同目录 `rename` 原子替换。
- 替换不碰 `state/`、身份、票据与发现材料。新文档里的 `initialize` 仍写 `true`，是否初始化由 `service/.first-start` 决定。
- 只改配置而不用 `--replace-config`，`member.json` 不会变，重启也不会生效。
- 不想改 profile 文件时，`join` 的 `--bind ADDR` 与 `--bootstrap HOST:PORT` 在这一次重写里同样生效，它们替换的是该次写入的取值；profile 仍是下次 `join` 的基准。
- 域名只在 `join` 读配置的那一次做有界解析，结果写进 `member.json`。运行期不监视 DNS；域名指向新地址后，仍要重做 `--replace-config` 并重启。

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
2. TUN 与路由：`ip -d link show bee`（名字取 `host.json` 的 `tun_name`）、`ip route | grep bee`。确认接口存在、状态正确、路由指向该接口。
3. 认证路径：`sudo -u bee bee show`，看对端的 `route:` 是否为 `direct`／`relay via`、`active_paths` 是否大于 0。`route: none` 说明没有已安装路径，业务不通。
4. 应用往返：在同一业务网内做一次真实 TCP／UDP。路由在、路径已安装，都不等于业务已交付；只有端到端往返才算。

## 10. 私人发现材料（可选）

只有在成员配置需要 `connectivity.dht` 时才做这一步。先构建带发现后端的二进制；`discovery` 和 `join` 都由实际执行的那个二进制提供，所以装到主机上的 `/usr/local/libexec/bee/mesh-lab` 也必须用同一组 feature 构建：

```bash
cargo build -p mesh-lab --locked --features connectivity-dht
```

再用同一份管理员网络配置建立材料：

```bash
sudo -u bee bee discovery /var/lib/bee/network.json /var/lib/bee
```

- 它建立两份文件：`discovery.secret`（该网络的发现密钥记录）和 `discovery.seeds`（只收录 profile 钉住的受信 bootstrap）。输出只给路径和网络，不打印密钥字节。
- 只有在成员配置声明了 `connectivity.dht` 时才接线。`join` 在这种情况下要求两份材料已经存在（`JOIN_DISCOVERY_REQUIRED`），并写出 `secret_file`、`seeds_file`、来自 `dht_bootstrap` 的 `bootstrap`、`announce: false`、`allow_unverified_announce: false`。成员启动时只把 `seeds_file` 列出的票据当作 DHT 种子。
- `announce` 恒为 false：成员只向 profile 钉住的受信 bootstrap 查询，配置里没有公开 DHT 入口，不访问公开 DHT。
- 缺少对应 feature 时，`discovery` 直接返回 `CONNECTIVITY_FEATURE_DISABLED`；`join` 遇到 `dht_bootstrap` 声明也以同一码拒绝。
- profile 没写 `dht_bootstrap` 时为 `DISCOVERY_PROFILE_REQUIRED`；缺身份为 `DISCOVERY_IDENTITY_REQUIRED`；票据文件缺失或与钉住的公钥不符为 `DISCOVERY_BOOTSTRAP_IDENTITY_MISMATCH`；材料已存在为 `DISCOVERY_SECRET_EXISTS`／`DISCOVERY_SEEDS_EXISTS`。
- 两份文件分开建立：密钥成功而种子失败时不回滚。这一步只建立材料与配置接线，不证明向 bootstrap 的查询成功，也不证明两端可以互通。

后端的运行期行为、`status` 里对应的观测字段和 feature 组合见[自动发现、直连与中继](member-connectivity.md)。

## 11. 卸载

```bash
sudo bash /root/bee-release/scripts/uninstall-bee.sh
```

- 脚本依次停用并删除 `bee.service`、`bee-host.socket`、`bee-host@.service`，连带删除三个单元的 `*.previous`、`/usr/local/libexec/bee/mesh-lab` 与 `mesh-lab.previous`，以及 `/usr/local/bin/bee`；`/usr/local/libexec/bee` 变空时删除该目录，最后 `systemctl daemon-reload`。
- 保留 `/var/lib/bee` 下全部内容（身份、`member.json`、`member.sequence`、`.auth`、`service/m6.state`、`service/m6.sequence`、`discovery.secret`、`discovery.seeds`、`.first-start`）和 `/etc/bee` 下的全部文件（含 `host.json`）。重新安装后可直接沿用。
- 每一步都幂等：单元未安装、文件已不存在都算成功。未检出运行中的 systemd 时改为直接移除单元文件并提示确认残留进程；其他 `systemctl` 失败按错误退出，此时不删除任何文件。
- 默认保留 `bee` 账户与组。只有显式加 `--remove-account` 才删除，且 `/var/lib/bee` 非空、`/etc/bee` 下有文件或 `/run/bee`、`/run/bee-host` 仍存在时拒绝并列出理由。
- 单元或二进制存在但不是预期的 root 所有普通文件（符号链接、权限不符）时，脚本报出路径并拒绝，不做猜测性删除。

完整语义见[运行、持久状态与恢复的卸载一节](operations.md#9-卸载)。

## 12. 已实测与未验收

### 12.1 已实测（隔离双实例，systemd 262，真实 PID 1）

以下结果来自两个完全私有的 `systemd-nspawn` guest（各自的 rootfs、`/proc`、mount 与 network
namespace），systemd 作为 PID 1，用按本文 §2 构建的二进制与本文流程走完。不涉及物理主机的
systemd 通路。

- 安装不启动、`bee` 包装脚本，以及脚本对来源、权限、已有同名文件冲突的拒绝。
- **本轮没有重验**：`--upgrade` 的 `.previous` 备份与回滚、幂等重装、卸载与重装后的字节级保留。这些只有安装脚本层面的隔离复验，不属于本次 PID 1 证据。
- 首装按本文 §3 执行：`bee identity-create` 建 Authority 与设备身份，`ticket-issue` 签票，`network-profile` 生成钉住对端公钥的 profile，`join` 写出成员配置，`host-config` 生成宿主配置。身份与票据由本轮临时 Authority 经真实 CLI 签发，不是 `mesh-lab fixture`。
- `bee-host@.service` 以 `DevicePolicy=closed` + `DeviceAllow=/dev/net/tun rw` + `CapabilityBoundingSet=cap_net_admin` 运行；`bee.service` 的成员进程 `CapEff=0`、`NoNewPrivs=1`、`Seccomp=2`，且 `/dev/net/tun` 对其不可见。
- `RuntimeDirectory=/run/bee` 在启动时以 `bee:bee 0700` 建立、`/run/bee/member.sock` 为 `0600`，停止后被移除；助手 socket 为 `root:bee 0660`；连续失败三次后 `start-limit-hit` 生效。
- TUN 设备能创建并完成 fd 交接（成员日志出现 `ready` 事件并含 `node_ipv4`/`node_ipv6`）。
- `stop` 后 `start` 恢复同一身份；强制终止活动助手实例后成员自动重启、重新 `ready`、TUN 地址不变。
- **认证路径与业务往返已通过**：两端 unit 均 `active`、互指 `target_registered`，TUN 双栈地址与 `/32`、`/128` 路由就位。已证明的条目：A→B 的 64 KiB TCP 逐字节一致；A→B 与 B→A 的 IPv4 UDP 逐字节回显一致；A→B 的 IPv6 UDP 逐字节回显一致。
- **固定 DNS 引导已验证**：profile 的 `bootstrap_endpoints` 写主机名，`join` 在本地做一次有界解析后把解析到的 IP 写进 `member.json`（运行期不再解析）。

### 12.1.1 已实测（两台物理主机，经既有 WireGuard 隧道承载）

边界要先说清：本节来自两台彼此独立的 Linux 物理主机，各自以 systemd 作为 PID 1，用按本文 §2 构建的同一份二进制与单元按本文流程从零安装。**Bee 外层 UDP 承载在既有的 WireGuard 隧道接口上**，不是裸物理网卡直连：两机的外层监听地址都绑在该隧道接口的地址上，物理网卡与外部网关都不参与，也没有改动隧道自身的地址、路由或放行规则。因此本节不能当作「不依赖任何隧道的裸网卡直连」的证据。

- 首装按本文 §3 执行：Authority、设备身份、票据与两份 profile 都由本轮临时生成，`join` 与 `host-config` 写出配置后启动真实 `bee.service` 与 socket 激活的 `bee-host.socket`，两端均 `active`，成员日志出现 `ready` 与 `target_registered`，TUN 上按两族同时拿到 `/32` 与 `/128`。
- 业务往返：一台主动发起、另一台用独立接收进程监听 TUN 地址，三项都逐字节一致 —— IPv4 TCP 64 KiB、IPv4 UDP、IPv6 UDP。
- **只测了单向发起**：另一方向（由接收端主动发起新连接）没有测。该机自身的入站策略不放行这类新连接，本轮的放行范围只覆盖外层隧道流量，不能用它代替内层流量。
- 停启同身份：`stop` 后 `start` 恢复同一身份，TUN 地址不变，首次启动标记仍在。
- 卸载保留状态：执行卸载脚本后单元与 `bee` 命令被移除、`bee` 账户保留，而身份、成员配置与持久状态文件的 inode 与大小前后一致。这里核对的是「文件没有被重建、替换或删除」，**不是**逐字节比对。

### 12.2 未验收

- **不依赖隧道的裸网卡直连**：第 12.1.1 节的两台物理主机结果承载在既有 WireGuard 隧道上，物理网卡直接互连的形态没有验证。
- **物理主机上的反向发起**：第 12.1.1 节只测了一台主动发起的方向，另一方向由接收端发起新连接没有测。
- **常驻公网部署**：本文的单元与流程不在公网提供服务，也不提供中继；`public_deployment_allowed`
  在所有输出中恒为 `false`，公共 DHT、公共 STUN、公共 Relay 均未启用。
- **固定 DNS 的换址循环**：域名只在 `join` 那一次解析；域名指向新地址后仍需 `--replace-config`
  并重启，这条循环没有实测。
- **`--upgrade` 的 `.previous` 回滚、幂等重装、卸载后重装的字节级保留**：只有安装脚本层面的
  隔离复验，不属于第 12.1 节的 PID 1 证据。

### 12.2.1 关于 `member-host-native` 的边界

`member-host-native` 是另一条入口：它由前台 `sudo` 直接启动，**不经过** `bee.service`、
`bee-host.socket`、`bee-host@.service`，因此它的任何结果都不计入本文的 systemd 交付验收。

该入口上做过一次短期受控的跨 NAT 试点，用的是按本文 §2 构建、启用 `connectivity-mapping`
的二进制，经一次 NAT-PMP 映射打通外层 UDP。分几次独立试次得到的结果是：正向 IPv4 TCP 与
正向 IPv4 UDP 逐字节一致，反向 IPv4 UDP 在映射有效期内、且对端为该方法临时放行后逐字节一致。
切换放行规则会改变结果，撤销规则后同一负载不再回显。

因此它可以作为「运行期数据能被逐字节交付」的参考，但**不代表**：反向 TCP、反向 IPv6、
物理主机的 systemd 通路、常驻公网服务或中继已经验收。这些能力的现状见第 12.2 节。

早期还有一次发生在同一类入口上的 `throw` 路由冲突观测：某台试点机的 Tailscale 把 ULA
镜像成策略路由 `throw`，助手据此 fail-closed。当前版本已改为不把明确的 `throw` 当作覆盖前缀，
所以那次观测只说明当时的那个环境，不能当作当前版本的结论；该环境此后没有按同样方式复测。

### 12.3 其他证据边界

- 静态 `systemd-analyze verify` 只核对单元语法与已知指令，不证明运行期的沙箱、限频和运行目录行为。
- 隔离 Docker 里用 `systemd-socket-activate` 跑通的是真实 TUN 数据面与服务收尾行为；隔离容器里用真实单元文件加替身二进制核对的是 `bee.service` → `bee-host.socket` → `bee-host@.service` 的接线。这两者是 12.1 之前的历史证据，本身不等于 PID 1 下的验收；第 12.1 节的结果另有独立来源（`systemd-nspawn` guest 内的真实 PID 1），不引用它们。
- 本文不提供公网 Relay、对外服务或原生网络许可的部署路径；`public_deployment_allowed` 在所有输出中恒为 `false`。

## 13. 从干净检出执行的验证命令

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
bash -n scripts/install-bee.sh
bash scripts/uninstall-bee-check.sh
```

最后一条需要 root；非 root 时脚本会尝试用 `unshare --user --map-root-user` 复现 root 视角，失败则以非零退出。

| 命令 | 能证明 | 不能证明 |
| --- | --- | --- |
| `cargo fmt --all -- --check` | 源码符合仓库的 rustfmt 配置 | 任何运行期行为 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 默认 feature 集合下全部目标可编译且无 lint 警告 | 可选 feature 组合（CI 另行检查）；服务接线 |
| `cargo test --workspace --locked` | 默认 feature 下的单元、属性、固定向量与 CLI 回归，与 `scripts/check.sh` 跑的是同一组检查和测试 | systemd 接线、跨机互通、NAT 行为；它不执行需要显式授权、命名空间或物理网络的用例 |
| `bash -n scripts/install-bee.sh` | 安装脚本可被 bash 解析 | 脚本的安装语义；它不执行任何命令 |
| `bash scripts/uninstall-bee-check.sh` | 卸载脚本在临时根里的删除范围、幂等、拒绝条件与状态保留，成功输出 `PASS_UNINSTALL_KEEPS_STATE` | 安装脚本本身；真实宿主上的单元与账户操作 |

需要真实命名空间、TUN 和业务路径的检查见[常驻成员与本地控制](member-daemon.md)的验证一节和[开发与测试](development.md)。
