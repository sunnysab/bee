# 部署到一台 Linux 主机

本文说明如何把 Bee 成员以 systemd 服务的形式装到一台 Linux 主机：构建、安装、准备配置、首次入网、启动与恢复语义、观测、可选的私有发现材料和卸载。文中只描述当前代码与脚本已经实现的行为，第 9 节列出尚未端到端验收的部分。

## 1. 前提

- Linux 主机，systemd 作为 PID 1。
- `/dev/net/tun` 可用。宿主助手单元只允许读写该设备（`DeviceAllow=/dev/net/tun rw`），能力集限定为 `CAP_NET_ADMIN`。
- `/usr/bin/ip` 存在且可执行。宿主助手固定从该绝对路径打开 `ip`，不通过 `PATH` 或符号链接查找。
- `/usr`、`/usr/bin`、`/usr/lib`、`/usr/lib/systemd`、`/usr/lib/systemd/system`、`/usr/local`、`/etc`、`/var`、`/var/lib` 都是 root 所有的目录，且组与其他用户不可写。安装脚本逐个检查这些路径。
- 构建主机需要 Rust 1.99 或更新版本。目标主机只需要二进制和脚本，不需要 Rust 工具链。
- 安装脚本用 `systemd-sysusers` 创建专用服务账户 `bee`：不可登录、主组为 `bee`、无额外组、主目录 `/var/lib/bee`。不要预先手工建同名组，否则脚本会拒绝。

## 2. 构建与安装

构建成员二进制：

```bash
cargo build -p mesh-lab --locked
```

把整套材料放进 root 独占目录（例如 `/root/bee-release`）。`scripts/` 与 `packaging/` 必须保持相对位置，安装脚本从 `scripts/../packaging/systemd` 推导单元路径：

```bash
sudo install -d -o root -g root -m 0700 /root/bee-release
sudo cp -a scripts packaging /root/bee-release/
sudo install -o root -g root -m 0755 target/debug/mesh-lab /root/bee-release/mesh-lab
sudo chown -R root:root /root/bee-release/scripts /root/bee-release/packaging
```

`cp -a` 会保留原文件的属主，所以复制后要再 `chown` 归 root；安装脚本只接受 root 所有的来源。不要用 `sudo` 直接运行普通用户工作树里的脚本。

安装：

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/mesh-lab
```

安装脚本先校验来源，任何一项不满足就拒绝并报出路径：

- 脚本自身、二进制、它的各级父目录、`packaging/systemd` 及其各级父目录都必须由 root 所有、不是符号链接、组与其他用户不可写。
- 二进制必须是可执行的普通文件；`bee.service`、`bee-host.socket`、`bee-host@.service` 必须是 root 所有的普通文件。
- 宿主侧目录与 `/usr/bin/ip` 必须满足第 1 节的条件。
- 目标已存在同名文件时，要求类型、属主、权限都相符（`mesh-lab` 为 `0:0:755`，单元为 `0:0:644`）且字节完全相同（`cmp`），否则拒绝，不做覆盖。
- 没有 `bee` 账户但已存在 `bee` 组时拒绝。已存在的 `bee` 账户必须 UID 与 GID 非 0、主组为 `bee`、除主组外没有其它组、主目录为 `/var/lib/bee`、登录 shell 为 `nologin`。
- 持久目录 `/var/lib/bee`：不存在时以 `bee:bee` 0700 建立；已存在时必须是 `bee:bee` 的 0700 普通目录。

发布方式是先在目标目录内用 `mktemp` 建临时文件，再用 `ln -T` 原子发布到目标名；发布失败直接报错，不会把别的进程写进去的文件当成本次安装结果。缺失的 `/usr/local/libexec`、`/usr/local/libexec/bee`、`/etc/bee` 由脚本以 root 建立。

安装结束时脚本明确报告：只安装，未启动、未启用服务，也没有入网。它不读也不改身份、成员配置和持久状态。装完先执行 `sudo systemctl daemon-reload`，再按第 3、4 节准备配置。

## 3. 准备配置

服务需要两份配置：

- `/etc/bee/host.json`：宿主配置，由 `bee-host@.service` 的 root 助手读取。要求 root 所有、权限恰好 0600、普通文件、不超过 64 KiB；路径必须是绝对路径，且不含 `.`、`..`、空组件或结尾斜杠；每一级父目录必须 root 所有、不是符号链接、组与其他用户不可写。其中 `runtime_uid`／`runtime_gid` 必须等于本机 `bee` 账户和主组，root 助手按这两个值核对已接受连接的对端凭据，不符返回 `HOST_IPC_PEER_CREDENTIALS`；`member_config` 只做规范绝对路径校验，不会被打开，实际加载的成员配置由 `bee.service` 的 `ExecStart` 决定，把它写成 `/var/lib/bee/member.json`。字段定义见[常驻成员的宿主 TUN 入口](member-daemon.md#宿主-tun-入口)。
- `/var/lib/bee/member.json`：成员配置，属主为运行用户 `bee`、组和其他位为空、普通文件、不跟随符号链接。字段定义见[常驻成员与本地控制](member-daemon.md)和[双节点快速开始](two-member-quickstart.md)的成员配置参考；持久文件与恢复要求见[运行、持久状态与恢复](operations.md)。

两份文件都可以手工编写，`member.json` 也可以由第 4 节的 `join` 生成。`bee.service` 的 `ExecStart` 固定把 `/var/lib/bee/member.json` 交给成员入口，因此成员配置里的 `control_socket` 必须写成 `/run/bee/member.sock`；写成其它路径时服务入口在建立任何状态之前就返回 `HOST_SERVICE_CONTROL_SOCKET_PATH`。

服务入口按宿主入口的规则加载成员配置，所以禁止出现 `business_pid`、`business_inode`、`duration_seconds`、`guest_bind`（`HOST_MEMBER_CONFIG_FORBIDDEN_FIELD`）。服务不带原生网络许可，`scope` 只能是 `loopback` 或 `isolated`；写成 `native` 会在启动阶段以 `SERVICE_REAL_NETWORK_PERMIT_REQUIRED` 拒绝。

## 4. 首次入网

入网由两个 onboard 入口完成：`init` 建立本机设备身份，`join` 用管理员签发的票据和你维护的网络配置写出成员配置。两者都不连接任何对端，也不发起入网；域名形式的候选地址会在本地做一次有界解析，但最终对端身份只由 profile 钉住的公钥决定。

管理员网络配置是一份 JSON 文档，字段固定，未知字段直接拒绝（`BAD_NETWORK_PROFILE_FIELD`）：

| 字段 | 取值 |
| --- | --- |
| `alias` | 1–128 个 ASCII 字母、数字、`_`、`-`、`.` |
| `network` | 64 位小写十六进制 NetworkID，不能全零 |
| `authorities` | 1–4 个互不相同的 64 位小写十六进制 Authority 公钥 |
| `bootstrap.public` | 64 位小写十六进制公钥，不能全零 |
| `bootstrap.ticket_file` | 该 bootstrap 的票据文件，绝对路径 |
| `bind` | 1–2 个字面 socket 地址；单播、非未指定、端口非 0，且落在 `scope` 内 |
| `scope` | `loopback` 或 `isolated`；onboard 入口不接受 `native` |
| `bootstrap_endpoints`（可选） | 1–2 项字面地址或域名；逐项解析后合并去重，最终必须恰好 1–2 个落在 `scope` 内的地址 |
| `dht_bootstrap`（可选） | 1–4 个 IPv4 字面 `地址:端口`，端口非 0 且落在 `scope` 内；域名与 IPv6 一律拒绝 |

网络配置本身还要满足受保护文件检查：root 或当前 euid 所有、权限恰好 0600、普通文件、不跟随符号链接、不超过 8 KiB，否则 `UNSAFE_NETWORK_PROFILE_FILE`。文件内容仍受操作系统权限约束，所以以 `bee` 账户执行时，配置和票据都必须由 `bee` 所有并保持 0600。

以服务账户执行，让生成的文件属于 `bee`（`init`／`join` 要求状态目录由当前 euid 所有）：

```bash
sudo chown bee:bee /path/network-profile.json /path/device.ticket
sudo chmod 0600 /path/network-profile.json /path/device.ticket
sudo -u bee /usr/local/libexec/bee/mesh-lab init /path/network-profile.json /var/lib/bee
sudo -u bee /usr/local/libexec/bee/mesh-lab join --ticket /path/device.ticket \
  --network /path/network-profile.json /var/lib/bee
```

`init` 只建立 `/var/lib/bee/identity`，输出一行 JSON 给出 NodeID 与公钥，管理员据此签发票据；它不会写成员配置。票据签好后执行 `join`，它写出 `/var/lib/bee/member.json`，并在状态目录下建立 0700 的 `state/` 子目录，`state_dir` 指向该子目录。`--bootstrap HOST:PORT` 和 `--bind ADDR` 是可选的，分别替换配置里的候选地址和监听地址。配置里的 `bootstrap.ticket_file` 存在时，它必须同样是由当前 euid 所有的 0600 普通文件并通过验签，主体还必须是钉住的公钥且未撤销，否则 `UNSAFE_TICKET_FILE` 或 `JOIN_BOOTSTRAP_IDENTITY_MISMATCH`；文件不存在时 `join` 跳过这项校验，`discovery` 则视为不满足条件。

返回结果里 `first_start` 提示：先让 `bee.service` 启动一次来建立状态，之后的启动只做恢复。

常见错误码：

| 错误码 | 含义 |
| --- | --- |
| `BAD_NETWORK_PROFILE` / `BAD_NETWORK_PROFILE_FIELD` | JSON 结构错误／出现未知字段 |
| `BAD_NETWORK_PROFILE_ALIAS`、`BAD_NETWORK_PROFILE_NETWORK`、`BAD_NETWORK_PROFILE_AUTHORITIES`、`BAD_NETWORK_PROFILE_BOOTSTRAP`、`BAD_NETWORK_PROFILE_SCOPE`、`BAD_NETWORK_PROFILE_BIND`、`BAD_NETWORK_PROFILE_ENDPOINTS`、`BAD_NETWORK_PROFILE_DHT` | 对应字段缺失、越界或取值非法 |
| `UNSAFE_TICKET_FILE` / `BAD_TICKET_LENGTH` | 票据不是当前 euid 所有的 0600 普通文件，或长度不是 189 字节 |
| `BAD_ONBOARDING_PATH` / `UNSAFE_STATE_DIRECTORY` | 路径不是绝对路径；状态目录不是当前 euid 所有的 0700 普通目录 |
| `INIT_IDENTITY_EXISTS` / `JOIN_CONFIG_EXISTS` | 身份或成员配置已存在 |
| `JOIN_IDENTITY_REQUIRED` / `JOIN_TICKET_MISMATCH` | 缺身份；票据主体、网络或撤销状态与设备身份不符 |
| `BAD_TICKET_NETWORK`、`UNKNOWN_AUTHORITY`、`TICKET_NOT_VALID_NOW`、`BAD_SIGNATURE` | 票据验签失败 |
| `JOIN_BIND_ADDRESS` / `JOIN_BOOTSTRAP_ADDRESS` | 命令行地址不在 `scope` 内或无法解析；配置没写 `bootstrap_endpoints` 又没给 `--bootstrap` 也是后者 |
| `JOIN_BOOTSTRAP_IDENTITY_MISMATCH` | 票据文件存在，但主体不是配置钉住的公钥，或该票据已撤销、已过期，或钉住的就是本机 |
| `JOIN_DISCOVERY_REQUIRED` / `CONNECTIVITY_FEATURE_DISABLED` | 配置声明了 `dht_bootstrap`，但缺发现材料，或当前构建没有 `connectivity-dht` |
| `BAD_ONBOARDING_ARGUMENTS` | 参数缺失、重复、多余或顺序错误 |

身份和成员配置都只建立一次：`init` 发现已有 `identity` 就拒绝，`join` 用 `O_EXCL` 建 `member.json`，重复执行不会覆盖或重建任何既有状态。要换身份不是重跑这两个入口，而是按[使用新身份重新入网](member-rejoin.md)处理。

## 5. 启动与重启语义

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

## 6. 观测

两个命令都通过本地控制 socket 查询，客户端与服务端只允许当前 euid 的连接，所以和成员本身一样以 `bee` 账户执行：

```bash
sudo -u bee /usr/local/libexec/bee/mesh-lab show
sudo -u bee /usr/local/libexec/bee/mesh-lab stats --json
```

- `show` 输出分块文本：`interface: bee` 抬头，然后是成员数、路由计数、bridge 与 mesh 计数、原生能力，之后逐对端列出已安装路径与流量。每个对端有一行 `route:`，取值为 `none`（没有已安装路径）、`direct` 或 `relay via <下一跳>`。`status` 最多报告 64 条路径，被截断时额外写一行 `paths reported: N of M`。
- `stats` 默认输出较窄的文本块：`interface: bee` 抬头（含 `control socket`、`schema`、`scope`、时间戳）、成员数、路由计数、原生能力，再加 `counters`／`gauges`／`drops` 与四类 transport 的收发计数。加 `--json` 输出单行 `bee.stats.v1` 文档，字段声明顺序就是输出顺序；完整字段（含 `paths`、`members_detail`、`scheduler`）只在 JSON 里出现。文档固定声明 `scope: process_lifetime` 与 `reset_on: process_restart`，`units` 给出各量的单位：`bytes` 是字节，`frames` 是帧数，`rtt_us` 是 `microseconds`，`loss_ppm` 是 `parts_per_million`，`expires_in_ms` 是 `milliseconds_relative_to_monotonic_ms`（相对同一响应里 `monotonic_ms` 的剩余毫秒数）。计数从进程启动累计，只在进程重启后归零，一次查询不清零。
- `statistics` 快照不可得时，`stats` 仍输出 status 部分，把原因写进 `statistics_error`，并以 `STATS_STATISTICS_UNAVAILABLE` 非零退出。
- 两者都只读既有的 `status` 与 `statistics` 控制命令，不新增协议、不探测对端、不为缺失值补零。`--socket <path>` 覆盖默认的 `/run/bee/member.sock`；`--json` 只对 `stats` 有效。
- 退出码沿用控制通道约定：0 成功；3 命令被明确拒绝（`SHOW_CONTROL_REJECTED`／`STATS_CONTROL_REJECTED`）；4 已提交但结果未知（`CONTROL_RESULT_UNKNOWN`，不要重放）；5 只对 `stats` 出现，表示 stdout 仍是完整可解析的 `bee.stats.v1` 文档、仅 `statistics` 部分不可得（原因在 `statistics_error` 里），码为 `STATS_STATISTICS_UNAVAILABLE`；1 是其他本地失败，与 5 的区别在于 5 的 stdout 仍构成完整文档；参数错误以 2 退出并打印 `SHOW_STATS_BAD_ARGUMENTS`。

## 7. 私人发现材料（可选）

只有在成员配置需要 `connectivity.dht` 时才做这一步。先构建带发现后端的二进制；`discovery` 和 `join` 都由实际执行的那个二进制提供，所以装到主机上的 `/usr/local/libexec/bee/mesh-lab` 也必须用同一组 feature 构建：

```bash
cargo build -p mesh-lab --locked --features connectivity-dht
```

再用同一份管理员网络配置建立材料：

```bash
sudo -u bee /usr/local/libexec/bee/mesh-lab discovery /path/network-profile.json /var/lib/bee
```

- 它建立两份文件：`discovery.secret`（该网络的发现密钥记录）和 `discovery.seeds`（只收录 profile 钉住的受信 bootstrap）。输出只给路径和网络，不打印密钥字节。
- 只有在成员配置声明了 `connectivity.dht` 时才接线。`join` 在这种情况下要求两份材料已经存在（`JOIN_DISCOVERY_REQUIRED`），并写出 `secret_file`、`seeds_file`（指向状态目录下的 `discovery.seeds`）、来自 `dht_bootstrap` 的 `bootstrap`、`announce: false`、`allow_unverified_announce: false`。成员启动时只把 `seeds_file` 列出的票据当作 DHT 种子，这些票据与 bootstrap 票据同为操作者钉住并被准入为受信成员；加载或准入失败不回退到全部成员。
- `announce` 恒为 false：成员只向 profile 钉住的受信 bootstrap 查询，配置里没有公开 DHT 入口，不访问公开 DHT。
- `discovery` 入口需要 `connectivity` feature，`join` 的 DHT 接线需要 `connectivity-dht`（它包含 `connectivity`）。缺少对应 feature 时，`discovery` 直接返回 `CONNECTIVITY_FEATURE_DISABLED`；`join` 遇到 `dht_bootstrap` 声明也以同一码拒绝，不会悄悄丢掉私有发现声明。上面带 `connectivity-dht` 的构建同时满足两者。
- profile 没写 `dht_bootstrap` 时为 `DISCOVERY_PROFILE_REQUIRED`；缺身份为 `DISCOVERY_IDENTITY_REQUIRED`；票据文件缺失或与钉住的公钥不符为 `DISCOVERY_BOOTSTRAP_IDENTITY_MISMATCH`；材料已存在为 `DISCOVERY_SECRET_EXISTS`／`DISCOVERY_SEEDS_EXISTS`。
- 两份文件分开建立：密钥成功而种子失败时不回滚，状态目录可能只含其中一个文件；重试会因存在性检查被拒绝，需要操作方核验后手工处理。
- 这一步只建立材料与配置接线，不证明向 bootstrap 的查询成功，也不证明两端可以互通。

后端的运行期行为、`status` 里对应的观测字段和 feature 组合见[自动发现、直连与中继](member-connectivity.md)。

## 8. 卸载

卸载步骤和卸载脚本的完整语义见[运行、持久状态与恢复的卸载一节](operations.md#9-卸载)，脚本本身是 `scripts/uninstall-bee.sh`：

```bash
sudo bash /root/bee-release/scripts/uninstall-bee.sh
```

- 脚本只停用并删除三个单元和 `/usr/local/libexec/bee/mesh-lab`，不删除身份、成员配置或持久状态；重新安装后可以直接沿用。
- 默认保留 `bee` 账户与组。只有显式加 `--remove-account` 才删除，且 `/var/lib/bee` 非空、`/etc/bee` 下有文件或 `/run/bee`、`/run/bee-host` 仍存在时拒绝并列出理由。
- 单元或二进制存在但不是预期的 root 所有普通文件（符号链接、权限不符）时，脚本报出路径并拒绝，不做猜测性删除。

## 9. 已知限制与未验收项

- 真实 systemd PID 1 下的服务启动尚未端到端验收。自动重启限频（`StartLimitIntervalSec=60s`／`StartLimitBurst=3`）、`RuntimeDirectory=bee` 的建立与清理、以及单元沙箱（`DevicePolicy=closed` 加 `/dev/net/tun` 白名单在内的设备控制器、`ProtectSystem=strict`、`ProtectHome=yes`、两个单元各自收紧的 `CapabilityBoundingSet`）都还没有在具备隔离可写 cgroup 的环境中跑通端到端。
- 静态 `systemd-analyze verify` 只核对单元语法与已知指令，不证明运行期的沙箱、限频和运行目录行为。
- 现有证据限于两处：隔离 Docker 里用 `systemd-socket-activate` 跑通真实 TUN 数据面与服务收尾行为；隔离容器里用真实单元文件加替身二进制核对 `bee.service` → `bee-host.socket` → `bee-host@.service` 的接线。两者都不等于 PID 1 下的验收。
- 双机真实路由与业务往返、卸载脚本在真实宿主机上的执行、真实 NAT 环境下的直连与中继判定都还没有端到端结果。第 10 节的命令不覆盖这些。
- 本文不提供公网 Relay、对外服务或原生网络许可的部署路径；`public_deployment_allowed` 在所有输出中恒为 `false`。

## 10. 从干净检出执行的验证命令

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
