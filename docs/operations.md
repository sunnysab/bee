# 运行、持久状态与恢复

本文列出成员运行时的约束：进程形态、时钟要求、持久文件与上限、备份与恢复、退出语义和容量耗尽行为。这里的默认值和上限来自当前源码，改动运行时预算时同步更新本文。

## 1. 运行形态

- 常驻入口为 `member-daemon [--policy FILE] CONFIG`，通过同用户 Unix socket 控制，SIGINT/SIGTERM 进入收尾；进程运行在前台，不安装 systemd 单元。配置与限制见[常驻成员](member-daemon.md)。需要普通宿主 TUN 时使用 `member-host [--policy FILE] HOST_CONFIG`，它以 root 启动并把协议子进程降权。
- `member-daemon-native`、`member-host-native`、`member-native`、`guest-native` 是同一条入口的历史别名：它们接受同一组参数并走同一段策略加载，`--policy FILE` 是唯一的区别来源。
- 不带 `--policy` 时运输策略是 `DirectPolicy`：任何单播目标都可配置，只受第 6 节的共享速率上限约束。带 `--policy` 时改为那份受保护的主机策略文件，它只能收窄、不能放宽。`ready` 事件与 `show`／`stats` 里的 `"policy"` 取值是 `"direct"` 或 `"file"`。
- 非常驻的 `member`、`guest`、`fixture` 入口仍可用。`member`／`guest` 的运行期查询与命令走 stdin 的 JSON 行，例如 `{"op":"status"}`、`{"op":"statistics"}`、`{"op":"stop"}`；配置里的 `duration_seconds` 上限 900 秒。这些入口不安装 SIGTERM 处理器，见第 7 节。
- 本机成员配置是 `node.toml`，已有 `member.toml` 使用同一格式；随包的 systemd 服务保留旧路径。身份、票据、监听、bootstrap、STUN 和控制 socket 等字段不随治理同步，也不要复制到 `network-<id>.toml`。治理声明的使用见[下节](#网络治理声明)。
- 本文不涉及查看或导出凭据、密钥文件内容，也不建议改动宿主网络配置。

### 网络治理声明

`network-<id>.toml` 按 `network`（64 位十六进制）和 `epoch` 区分治理上下文；`realm`（32 位十六进制）与 `description` 是可选文档元数据。它描述网络范围内的 `members`、`acl`、`ip_pools`、`ip_reservations`、`guest_policies` 和 `connectivity_policies`。有效期可写 `"permanent"`、Unix 秒整数或十进制字符串；超出 TOML 有符号整数范围的 `epoch` / `generation` 也用十进制字符串。ACL 必须指定 `rule`（32 位十六进制）或稳定的 `id`（1–128 位 ASCII 字母、数字、`_`、`-`、`.`），以及 `target_node` 或 `resource`，每组只能选一个。地址池 CIDR 不得含主机位。

`bee_node::network_config` 可严格解析、从已确认状态导出，以及生成无副作用的差异计划。省略现有成员、ACL 或保留地址会计划移除；省略访客或连通性策略会恢复为禁用，省略地址池则保留（没有删除地址池的治理动作）。应用前应检查 `to_add`、`to_update`、`to_remove` 和 `unchanged`。计划不签名、不提交；只有根确认的签名提交才会同步。当前没有从文件自动加载或提交的 CLI，`join --network` 继续接收入网 profile（旧部署可能把它命名为 `network.toml`），不接收治理声明。

`[[packet_acl]]` 的语法和限制见[本机成员配置](member-daemon.md#配置与启动)。网络声明在计划中单列为 `packet_acl_specs`，不转换成节点/资源 ACL，也不会被当前运行时执行。

## 2. 工作目录与编译缓存

- `target/` 只放可再生的编译产物；运行状态、日志、授权材料、抓包与虚拟机磁盘放 `.artifacts/`。临时源码 worktree 不放在 `target/`。
- 不要把 `target/` 里的缓存路径当作运行入口，也不要为了复用旧产物创建符号链接指回旧位置。
- 清理 Cargo 缓存不会删除 `.artifacts`、授权消费账本或含未提交内容的 worktree。迁移这些材料时要重新准备源码与授权绑定，不要修改旧材料让检查通过。

## 3. 时钟与证书窗口

- 每次握手重新生成证书（`crates/bee-core/src/session.rs`）：`not_before = 当前 wall clock − 1` 秒，`not_after = 当前 wall clock + 7200` 秒。
- 接收侧（`crates/bee-core/src/identity.rs::verify_certificate`）在 `begin > now` 或 `end <= now` 时拒绝，错误为 `CERT_EXPIRED_OR_STATIC_MISMATCH`。
- 因此两端 wall clock 需要在约 1 秒内一致；对端时钟快 2 秒以上即可导致握手失败。上线前先确认时间同步，不要在节点运行期间手工改表。
- 票据与 Policy 同样按 wall clock 过期：`authorization` 的 `expire(wall)` 会把过期条目标记为 `denied`，该标记不可清除，只能由更高 revision 的新票据恢复。时钟大幅前跳等价于一次性作废当前授权。

## 4. 持久文件、双槽与备份

| 文件 | 结构与已知上限 | 常见错误 |
|---|---|---|
| 治理状态（配置中的 `management.state_file`） | 双槽，每槽 8 MiB；单槽镜像上限 8,388,564 字节；文件固定 16,777,324 字节 | `MANAGEMENT_STATE_RECOVERY_REQUIRED`、`MANAGEMENT_STATE_CORRUPT`、`MANAGEMENT_STATE_CONTEXT`、`MANAGEMENT_STATE_GENERATION_EXHAUSTED` |
| 地址状态（`management.state_file` 后追加 `.ipam`） | 独立双槽，每槽 1 MiB；与治理状态及 realm 配套 | `IPAM_CORRUPT`、`IPAM_CONTEXT`、`IPAM_STATE_REQUIRED` |
| 服务事实存储（`state_dir/service` 下的 `m6.state`） | 每槽 4096 行，单行记录 176–800 字节；授权公钥集合 1–4 个 | `SERVICE_STATE_REQUIRED`、`SERVICE_STATE_PAIR_MISMATCH`、`SERVICE_STATE_CORRUPT`、`SERVICE_STATE_FULL`、`SERVICE_STATE_FACT_DROPPED` |
| 序号日志 `member.sequence` 及 `state_dir/service/m6.sequence` | 新成员为 MSQ2、固定 166 字节，保留不可降级的 managed 位；旧成员与 Guest／服务为 MSQ1、固定 164 字节；分别预留成员 CONTROL 和事实序号，单次预留 1–65,536 个；预留区间均不回退 | `SEQUENCE_JOURNAL_REQUIRED`（受管成员与 `initialize=false` 恢复入口）、`SEQUENCE_JOURNAL_CORRUPT`、`SEQUENCE_EXHAUSTED` |
| 接收侧授权 floor | 512 条条目上限 | `AUTHORIZATION_STORE_REQUIRED`、`AUTHORIZATION_STORE_CORRUPT`、`AUTHORIZATION_STORE_FULL` |
| 模式绑定 `member.sequence.m8-mode` | 记录治理公钥、epoch、realm 与 `state_file` 的绝对路径 | `MANAGEMENT_BINDING_REQUIRED`、`MANAGEMENT_BINDING_INVALID`、`MANAGEMENT_BINDING_CONFLICT` |

- 表中治理状态、服务事实、序号日志和授权 floor 采用双槽，新槽的 generation 为旧槽加 1；打开时两槽都完整解码，任一槽损坏、长度不符、末尾多余字节或跨槽回滚都拒绝，不会退回旧槽。`member.sequence.m8-mode` 是单份不可变绑定，不是双槽存储。
- 治理和 Guest 额度存储区分写入前失败、写入后结果不明以及 generation 耗尽。写入前失败可重试且不改变已提交状态；部分写入或同步失败要求关闭后独占重开，验证两槽和世代关系并同步后才恢复。只剩一个有效槽不能证明最近撤销或额度预留仍然有效，不得回退。Guest `M6B2` 账本与服务状态一起备份，不能靠新建账本补回已经保留或耗尽的额度。
- 备份必须整套、在停止写入之后进行：先停进程，再复制 `state_dir`、`management.state_file` **及其追加 `.ipam` 的地址状态文件**，并记录每个文件的 SHA-256。不能假定治理状态文件一定位于 `state_dir` 内；管理状态和地址状态缺一不可。不要只取单个文件，也不要从不同时刻的备份里各取一半。混用可能触发 `*_CONTEXT` 或配对错误，但同一身份下跨时刻的文件组合**不保证被拒绝**：文件之间没有共同快照代号，成功加载不能证明一致或新鲜。
- 上表不涵盖配置另外指向的身份、票据与治理凭据。恢复必须仍能提供与状态一致的原身份和经核对的授权；凭据备份需要另行明确授权与访问保护，不能因为复制了 `state_dir` 就假定身份也已备份，更不能为核验而输出秘密内容。
- 不承诺在线、无停机备份：双槽存储在进程存活期间持有独占锁（`MANAGEMENT_STATE_LOCKED`、`SERVICE_STATE_LOCKED`、`AUTHORIZATION_STORE_LOCKED`、`SEQUENCE_JOURNAL_LOCKED`），运行中复制可能得到跨代字节。不可变的模式绑定没有这种常驻独占锁，也应作为整套状态保留。
- 恢复后的文件必须仍是普通文件、属主为运行用户、权限 0600、不是符号链接；治理状态还要求配置里的 `state_file` 与绑定记录中的绝对路径一致，换路径会 `MANAGEMENT_BINDING_CONFLICT`。
- 显式配置管理面且 `initialize=false` 时，缺少 `.m8-mode` 返回 `MANAGEMENT_BINDING_REQUIRED`，不会从配置重建绑定。CLI 在创建成员状态与网络资源前拒绝，直接 SDK 恢复在打开治理状态前拒绝。新 MSQ2 未受管成员可首次 `initialize=true` 启用管理；旧 MSQ1 缺绑定不能首次启用，返回 `MEMBER_MODE_MIGRATION_REQUIRED`，当前不提供迁移工具。
- 普通、native 与 host 入口的 `initialize=false` 是恢复语义：成员序号日志与授权 floor 只读既有文件。缺 `member.sequence` 返回 `SEQUENCE_JOURNAL_REQUIRED`，缺 `.auth` 返回 `AUTHORIZATION_STORE_REQUIRED`，即使日志看似 pristine 也不得新建或补齐。该拒绝先于成员序号预留、成员 socket 创建和其它身份状态写入；既有成员的正常重启按原格式恢复。未受管成员在 `initialize=true` 下仍可首次创建 MSQ2 与授权 floor；SDK 的 `bind_member` 等新建入口行为不变。
- 受管绑定存在时，成员序号日志及其 `.auth` 必须存在；缺序号为 `SEQUENCE_JOURNAL_REQUIRED`，缺授权 floor 为 `AUTHORIZATION_STORE_REQUIRED`。即使两者同时缺失，或序号日志看似 pristine，也不得为该受管身份重新初始化。该拒绝同样先于序号预留和成员 socket 创建；保留文件的字节不变，缺失文件不补齐。这不代表 Guest 与服务侧的其它日志入口采用同样策略，也不证明另一份合法旧文件足够新鲜。
- 新成员使用 MSQ2。日志为 managed 而绑定文件缺失时，即使省略管理配置也返回 `MANAGEMENT_BINDING_REQUIRED`；日志为 unmanaged 却存在绑定则返回 `MEMBER_MODE_CONFLICT`。这些检查先于授权文件更新、序号预留和成员 socket 创建。不要删除文件后用 `initialize=true` 补建。
- 旧 MSQ1 不自动迁移。有有效绑定可按原管理配置恢复；无绑定时默认 `MEMBER_MODE_REQUIRED`。仅在操作方核实该身份原本未受管后，CLI 可设置顶层 `legacy_management_mode: "unmanaged"`，SDK 设置 `enrollment::Config.legacy_mode = Some(LegacyMemberMode::Unmanaged)`；旧格式每次启动都需要保留该声明。`managed` 声明仍须原绑定，不能修复绑定丢失。错误声明旧模式无法靠 MSQ1 字节识别。
- SDK 必须先调用 `enable_management`，成功后再创建 Service／Guest／Exposure 工作对象。已启用 Service 时首次启用管理返回 `MANAGEMENT_ENABLE_REQUIRES_SERVICE_STOPPED`，不提升日志。CLI 已按此顺序执行。
- 开始持久提升后，日志写入、治理 Plane 打开或绑定保存任一步失败，当前 Node 实例永久拒绝业务，返回 `MANAGEMENT_VIEW_UNAVAILABLE`，不能忽略错误继续使用或同实例重试。销毁 Node，保留状态再核对恢复条件。若提升在任何写入之前失败、磁盘仍是完整 unmanaged，新进程仍可合法按 unmanaged 启动；已经持久化 managed 的实例缺绑定则拒绝启动。
- 服务事实有独立的配对规则：在权限有效的既有目录中，`initialize=false` 时，`m6.state`、`m6.sequence` 缺任一或同时缺失均为 `SERVICE_STATE_REQUIRED`，目录本身缺失也是该稳定错误而不是 IO 失败；不能把 `initialize=true` 当作丢失状态的修复手段。恢复只打开既有 `m6.sequence`，枚举与创建入口分离，即使文件在检查后消失也不补建。回归只覆盖目录不被并发修改的情形，不保证合法旧文件的新鲜性。
- 普通、native 与 host 入口的 `initialize=false` 除了成员序号日志与授权 floor，还要求 Service 目录及其 `m6.sequence`、`m6.state` 已存在。目录安全与成对存在性由同一个只读检查完成，检查在成员日志与授权 floor 都已打开并校验、但尚未过期/重写授权 floor 和预留成员序号时调用，因此成员状态齐全而 Service 目录或成对文件缺失均返回 `SERVICE_STATE_REQUIRED`，`member.sequence` 与 `.auth` 字节不变。先拒绝的仍是既有的成员状态错误：缺 `member.sequence` 为 `SEQUENCE_JOURNAL_REQUIRED`，缺 `.auth` 为 `AUTHORIZATION_STORE_REQUIRED`，受管日志与绑定不匹配为 `MANAGEMENT_BINDING_REQUIRED` 或 `MEMBER_MODE_CONFLICT`。该检查只判定必需文件是否缺失，不读取文件内容，不验证长度、校验和、generation 或新鲜度，也不构成整套状态的恢复原子性；缺失以外的 I/O 错误照常上报。`initialize=true` 与 SDK 公共成员绑定不执行它，所以 SDK 调用方不会被强制要求 Service 存储。
- 历史管理模式判据只覆盖仍保有 MSQ2 的成员；旧 MSQ1 缺绑定默认拒绝，由操作方核实旧模式。整套状态回滚无法仅靠这些文件判新鲜，恢复前必须核对 manifest、治理与撤销事实，启动后确认 `config_status` 可用，不能只看 `ready`。

### 4.1 首启失败后重建状态目录

首次启动靠 `state/` 里的 `service/.first-start` 标记区分初始化与恢复，标记用 `create_new` 建立。如果 `/var/lib/bee/state` 整个目录被删除，父目录不存在，标记建不出来，服务入口返回 `HOST_SERVICE_RESTORE_REQUIRED`，也不会替操作方创建该目录。恢复方式是保留或重建 `state` 目录本身（`bee` 及其主组，权限 0700）后再启动：

```bash
sudo install -d -o bee -g "$(id -g bee)" -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

### 4.2 首启半途失败后的续跑

首启已经在 `state/` 里写了 `member.sequence`、`.auth`、`service/*` 之后才失败时，下一次启动会因为成对事实文件不完整而拒绝，报 `SERVICE_STATE_PAIR_MISMATCH`。续跑的前提是确认没有残留进程，然后删掉 `state/` 的内容、重建空目录再启动：

```bash
sudo systemctl stop bee.service bee-host.socket
pgrep -a -f '/usr/local/libexec/bee/bee' || true
sudo rm -rf /var/lib/bee/state
sudo install -d -o bee -g "$(id -g bee)" -m 0700 /var/lib/bee/state
sudo systemctl start bee.service
```

`bee-host.socket` 停了，它拉起的 `bee-host@<n>` 连接实例也随之停止。

不要用 `initialize` 开关绕过这些检查：是否初始化只由 `service/.first-start` 决定，`initialize` 改不了它。这两条处理只适用于首启没有建立出完整状态的情形；成员一旦正常 `ready` 过，删除 `state/` 就是丢失序号与授权 floor，要按第 8 节处理。部署路径中的对应步骤见[部署到一台 Linux 主机](deployment.md#61-首启失败后的重试)。

### 4.3 地址变更

改监听地址或固定 bootstrap：改该主机的入网 profile 里的 `bind`／`bootstrap_endpoints`，用 `join --replace-config` 重写本机 `member.toml`，再重启服务。不需要重建身份或提交治理变更；自管入口使用 `node.toml` 时加 `--replace-config --node-config`，备份名为 `node.toml.previous`。

```bash
sudo -u bee bee join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.toml --replace-config /var/lib/bee
sudo systemctl restart bee.service
```

- 默认行为仍是「`member.toml` 存在就拒绝」（`JOIN_CONFIG_EXISTS`）。`--replace-config` 先跑完全部既有校验，再把旧文档备份为同目录的 `member.toml.previous`（`create_new`，已存在则整体拒绝并返回 `JOIN_CONFIG_EXISTS`），新文档在内存构造后于同目录 `rename` 原子替换。
- 替换不碰 `state/`、身份、票据与发现材料；新文档的 `initialize` 仍写 `true`，是否初始化只看 `service/.first-start`。
- 只改入网 profile 而不执行 `--replace-config`，`member.toml` 不会变，重启不会生效。
- 域名只在 `join` 读配置的那一次做有界解析，解析结果写进 `member.toml`。运行期不监视 DNS，没有 watcher：域名指向新地址后，仍要重做 `--replace-config` 并重启。

完整步骤与诊断分层见[部署到一台 Linux 主机](deployment.md#8-地址变更)。

## 5. 只读诊断

日常状态用 `bee status`；`bee node status` 是同一条查询保留的旧名字，已有脚本不必改写。

| 目的 | 命令 | 输出与权限 |
|---|---|---|
| 日常状态 | `bee status` | 本机成员运行状态（JSON，可加 `--json` 输出单行） |
| 对端、路由与路径流量 | `bee show [--socket <path>]` | WireGuard 风格视图，只走成员控制 socket（默认 `/run/bee/member.sock`），不接受 `--admin-key`；退出码 0 正常、3 被拒绝、4 结果未知、1 本地失败 |
| 脚本取数 | `bee stats --json [--socket <path>]` | 单份 `bee.stats.v1` 文档；统计不可得时 stdout 仍是完整文档，退出码 5 |
| 单项诊断 | `bee peers`、`bee paths` | 邻居表与路径表（含 RTT），可加 `--json`；走配置的管理 socket 并需 `--admin-key`，控制 socket 的六个只读 RPC 不包含这两项 |

这些输出都是本地观测，发送计数不等于对端收到，不能用于确认业务流量是否通，业务结论按端到端结果判定。

`bee show` 与 `bee stats` 只连成员控制 socket，默认 `/run/bee/member.sock`，`--socket PATH` 可改。`bee peers` 与 `bee paths` 走管理 socket：带 `--admin-key FILE` 时默认 `/run/bee/admin.sock`，成员配置需同时声明 `admin_socket` 与 `admin_public_key`，管理员权限要求不变。

- 进程内诊断只用已有命令：`{"op":"status"}` 看路径、能力位、丢弃原因与 scheduler 状态。不要为了排查去打开或改写状态文件。
- 离线诊断在副本上做：核对文件大小（见上表固定长度）、权限、`sha256sum` 与 `cmp`。原件保持不动，副本核对完成前不当作可用备份。
- 任一存储报 `*_CORRUPT`、`*_CONTEXT`、`*_POISONED` 时按失败关闭处理：进程不应继续对外提供授权视图。

## 6. 容量上限与耗尽行为

- 治理状态镜像超过 8,388,564 字节拒绝提交（`MANAGEMENT_STATE_IMAGE_TOO_LARGE`）；generation 用尽后存储被标记为 poisoned，不再发布候选状态。
- 服务事实存储满 4096 行后拒绝新增（`SERVICE_STATE_FULL`）；Policy、GuestGrant、Revocation 属于不可变事实，不能被删除；`unavailable` 标志一旦置位不可回退。
- 授权 floor 满 512 条后拒绝新节点（`AUTHORIZATION_STORE_FULL`），既有条目不会被驱逐；新 revision 的票据只更新自身条目。
- Policy 平面（`crates/bee-core/src/service/policy.rs`）全局 1024 事件、每 key 128 事件、每条最多 16 个父事件。超限时置 `unavailable` 并返回 `CapacityDenied`，此后写入得到 `POLICY_UNAVAILABLE`；该标志在存储层同样粘滞（`SERVICE_STATE_UNAVAILABLE_STICKY`），没有回收接口。
- 运行时并发项：`bind` 最多 4 项，每个 bootstrap 的 `endpoints` 最多 4 个，`roots`、`bootstraps` 各不超过 4；DHT `bootstrap` 不超过 8 个路由器（`MAX_BOOTSTRAP = 8`）；`connectivity.stun` 不超过 8 项；proxy 与 exposure 各不超过 16；stdin 单行 JSON 不超过 64 KiB；命令体不超过 1250 个十六进制字符；状态报告只列 64 条路径、128 条流。
- 运输策略上限：`max_connections` 默认 64、范围 1..=4096；`max_bytes_per_second` 默认 64 MiB/s、上限 1 GiB/s；`control_objects_per_second` 默认 1024、上限 4096。`max_connections` 与邻居表规模 `neighbors`（1..=64）是两个独立字段，不是别名：`max_connections` 只看 `DirectPolicy` 的连接上限，`neighbors` 只看邻居表。两者都在 `member.toml` 的 `limits` 里可调，并在启动前校验，越界或为零即拒绝；字节与控制对象速率不是 `member.toml` 的 `limits` 键，无 permit 时取 `DirectPolicy` 默认值，要自定义就用 `--policy FILE` 写出。
- 容量耗尽时先停止继续消耗并保留状态；降低负载不能清除已经粘滞的 unavailable/poisoned 状态。需要新的治理域、身份或容量方案时必须走明确授权流程，不能删除状态文件或驱逐 live replay/dedup 条目来恢复服务，否则会解除反回滚保护。

## 7. 退出语义

下列 stdin、运行期限和默认 SIGTERM 行为适用于非常驻的 `member`／`guest` 入口，不适用于 `member-daemon`，也不规定 SDK 宿主的信号或整体退出策略。

- 正常退出：stdin 关闭、发送 `{"op":"stop"}`，或 `duration_seconds` 到期。此时依次关闭 TCP 承载、释放主机策略文件、关闭 Guest、取消 exposure 代理、`shutdown_service`，最后输出 `stopped` 事件。
- SIGTERM：非常驻的 `member`／`guest` 入口未安装信号处理器，默认直接终止，不执行上述异步收尾，因此不保证日志落盘、任务 join 或远端资源释放。`member-daemon` 已处理 SIGINT/SIGTERM 并进入收尾，边界见[常驻成员](member-daemon.md)。
- SIGKILL：不可捕获，必然跳过全部收尾。
- 正常退出按各模块执行本地停止与释放尝试；存储系统调用依赖内核返回，不承诺整体有硬退出上限。daemon 还显式等待管理 writer 关闭，不能把所有入口的 `stopped`、返回或 future 取消统一解释为所有 worker 已退出。也不保证远端网关已删除映射。SIGKILL、响应丢失或网关拒绝可能遗留租约，只有经授权的独立网关状态核验才能确认远端结果。
- bound SDK 提供 `Client::shutdown_and_wait(&self) -> Result<(), BindingError>`，`shutdown` 方法保持不变。新方法持有主任务 owner 等待 join，再等待同一 tracker 中已登记的子任务 future 及未领取结果完成析构；空 handle 重入仍继续等待，历史 `Err` 不改写成 `Ok`。它没有硬退出期限，调用方必须持续驱动等待 future 和 runtime；unbound 返回 `NotBound`。返回不证明远端删除、外部 Client/Factory 或 Node 主 socket 已释放，也不等于逐个 child join。Node、正式运行入口和 Discovery 未使用该 API。
- 前台进程异常退出后，先确认进程已消失再动状态目录，避免与残留进程的文件锁冲突。

## 8. 复验与恢复步骤

1. 停止写入：非常驻的 `member`／`guest` 优先通过 stdin 发送 `{"op":"stop"}` 并等待 `stopped`；daemon 使用[本地控制 socket](member-daemon.md)停止。无响应时按第 7 节理解残留，不要在进程仍存活时改文件。
2. 保留原字节：整目录复制到新位置并记录 SHA-256；原件不修改、不删除。
3. 在副本上核验：使用单独配置，明确设置 `initialize=false`；恢复核验不得使用初始化模式。状态文件或配对缺失时停止并标记 BLOCKED，不能初始化补齐。再把 `state_dir` 指向副本，用 `bee member <config>` 前台启动。管理面的 `state_file` 还受绑定文件中的绝对路径约束，换路径会报 `MANAGEMENT_BINDING_CONFLICT`，需在隔离主机保持同一绝对路径才可核验。启动仍会写文件、创建网络资源，只能在隔离环境的副本上做，不对原目录执行。
4. 判断结果：能 `ready` 且 `status` 正常，只证明副本满足本地加载条件，**不证明它是最新状态，也不证明可以安全重新加入原网络**。整份旧快照可能内部一致，但丢失后来的撤销和序号预留；未经权威端及其他可信状态核对，不得把它作为可上线的回退点。报 `*_CORRUPT`、generation 不连续或跨槽回滚，则连本地加载条件也不成立。
5. 当前没有旧身份损坏状态修复实现：不存在重建损坏槽、回退到旧槽或重算校验的受支持流程。这种情况把状态标记为 BLOCKED，保留全部原字节与哈希作为证据，不要手改字节、不要清空目录、不要删文件来解除 floor 或腾容量。
6. 无法证明原状态可安全继续使用时，由治理方先处理旧身份的撤销与残留，再为新身份显式签发新授权并配置所需权限。新身份对应新的 Subject，不能假定继承旧身份的 revision、ACL、地址或事实；更高 revision 只用于同一 Subject 的票据更新。更换身份不是修复损坏数据，也不保证原事实延续。

受管成员可使用[一次性新身份重新入网入口](member-rejoin.md)：在同一活会话内向当前可信治理方申请固定证明，构建全新目录并最后发布新私钥。它不读取旧目录，不修复旧身份，也不证明离线节点已撤销永久旧凭据。失败目录不能补建或续写；`REJOIN_PUBLISH_UNCERTAIN` 只允许 existing-only 逐项核验。

## 9. 卸载

`scripts/uninstall-bee.sh` 只拆除运行设施，不处理身份与持久状态。以 root 执行，不下载任何内容：

```bash
sudo bash scripts/uninstall-bee.sh
```

脚本依次停用并删除 `bee.service`、`bee-host.socket`、`bee-host@.service`，删除三个单元的 `*.previous` 升级备份、`/usr/local/libexec/bee/bee` 与 `bee.previous`、`/usr/local/bin/bee` 包装脚本，并在 `/usr/local/libexec/bee` 变空时删除该目录，最后执行 `systemctl daemon-reload`。每一步都幂等：单元未安装、文件已不存在都算成功，`systemctl disable` 报单元不存在也按成功处理。未检出运行中的 systemd 时（例如容器里报 `System has not been booted with systemd`）改为直接移除单元文件并提示确认残留进程；其他 `systemctl` 失败按错误退出，此时不会删除任何文件。

保留的路径：`/var/lib/bee` 下全部内容（身份、`member.sequence`、`.auth`、`service/m6.state`、`service/m6.sequence`、`discovery.secret`、`discovery.seeds`、`.first-start`），以及 `/etc/bee` 下的全部文件（含 `host.toml`、`member.toml`）。脚本没有删除状态的选项，也不接受 `--force`。

单元路径存在但不是 root 所有的 0644 普通文件（例如符号链接、权限不符）时，脚本报出该路径并拒绝执行；`bee`、`bee.previous` 与 `/usr/local/bin/bee` 同理，必须是 root 所有的 0755 普通文件才会删除。脚本不做猜测性 `rm`。

默认保留 `bee` 账户与组。显式加 `--remove-account` 才删除，且下列任一项仍存在时拒绝并列出理由：`/var/lib/bee` 非空、`/etc/bee` 下有文件、`/run/bee` 或 `/run/bee-host` 存在。删除用 `userdel`/`groupdel`。注意 `bee-host.socket` 的 `RemoveOnStop=yes` 只移除 socket 本身，`/run/bee-host` 目录会留下；它也会挡住 `--remove-account`，需要操作方确认目录已空后自行删除。

重新安装时 `scripts/install-bee.sh` 会沿用这些状态文件；要重建身份必须自行处理 `/var/lib/bee`，卸载脚本不提供该路径。

`scripts/uninstall-bee-check.sh` 在 `mktemp -d` 临时根里验证上述语义（不接触宿主单元、状态或账户）：三个单元、`bee`、包装脚本与升级备份被删除、无关单元与无关文件保留、六个状态文件与两个配置文件字节不变、执行目录被删除、替身 `systemctl` 收到 `disable --now bee.service`、`disable --now bee-host.socket`、`daemon-reload`、重复执行成功、符号链接与宽权限的单元、包装脚本或备份被拒绝、`systemctl` 其他失败时报错且不删文件。成功输出 `PASS_UNINSTALL_KEEPS_STATE`。脚本通过 `BEE_UNIT_DIR`、`BEE_EXEC_DIR`、`BEE_BIN_DIR`、`BEE_STATE_DIR`、`BEE_CONFIG_DIR`、`BEE_RUN_DIRS`、`BEE_SYSTEMCTL` 把路径指向临时根，这些变量只用于隔离验证，安装脚本不读取。

```bash
sudo bash scripts/uninstall-bee-check.sh
```
