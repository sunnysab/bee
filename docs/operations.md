# 运维说明：实验定位、时钟、持久状态与容量

本文整理审计后仍然生效的运维约束。数字取自当前源码与 [中期审计](audit/MIDTERM-AUDIT.md)、[审计后跟进](audit/FOLLOWUP.md)；未实际验证的部分在结尾单列。项目仍是受控实验实现，不构成生产运行手册。

## 实验资料与编译缓存

- `target/` 只放可再生编译产物；实验状态、日志、授权、抓包、crash artifact、固定二进制与虚拟机磁盘放 `.artifacts/`，已审查公开材料放 `docs/evidence/`。临时源码 worktree 不放在 `target/`。
- 旧 `target` 的保留内容已迁到 `.artifacts/cleanup-migrations/target-20261112T083339Z/`，详见[整理报告](audit/CLEANUP-REPORT.md)。历史记录里的旧绝对路径是来源信息，不是新的运行入口；不要创建符号链接让编译缓存重新指向证据。
- 清理 Cargo 缓存不代表可以删除 `.artifacts`、授权消费账本、crash 输入或含未提交内容的 worktree。历史冻结工具要迁移运行路径时，必须重新准备其源码/授权绑定，不改旧 pins 求通过。

## 1. 实验定位

- `apps/mesh-lab/src/main.rs` 的 JSON 上下文与结束横幅、`service/runtime.rs` 的 `ready` 事件都输出 `public_deployment_allowed=false`，受控公网 Relay 许可同样为 `false`（见[中期审计](audit/MIDTERM-AUDIT.md)）。不要据此部署公网 Relay 或对外服务。
- 成员常驻入口为 `member-daemon CONFIG`、`member-daemon-native CONFIG PERMIT`，通过同用户 Unix socket 控制，SIGINT/SIGTERM 进入收尾；仍运行在前台，不安装 systemd 单元。具体配置与限制见[常驻成员](member-daemon.md)。原 member、guest、fixture 和实验入口保留。
- 原 member/guest 运行期查询与命令走 stdin 的 JSON 行，例如 `{"op":"status"}`、`{"op":"statistics"}`、`{"op":"stop"}`；配置里的 `duration_seconds` 上限 900 秒。

## 2. 时钟与证书窗口

- 每次握手重新生成证书（`crates/mesh-core/src/session.rs`）：`not_before = 当前 wall clock − 1` 秒，`not_after = 当前 wall clock + 7200` 秒。
- 接收侧（`crates/mesh-core/src/identity.rs::verify_certificate`）在 `begin > now` 或 `end <= now` 时拒绝，错误为 `CERT_EXPIRED_OR_STATIC_MISMATCH`。
- 因此两端 wall clock 需要在约 1 秒内一致；对端时钟快 2 秒以上即可导致握手失败。上线前先确认时间同步，不要在节点运行期间手工改表。
- ticket 与 Policy 同样按 wall clock 过期：`authorization` 的 `expire(wall)` 会把过期条目标记为 `denied`，且该标记不可清除，只能由更高 revision 的新 ticket 恢复。时钟大幅前跳等价于一次性作废当前授权。

## 3. 持久文件、双槽与备份

| 文件 | 结构与已知上限 | 打开失败时的错误 |
|---|---|---|
| M8 治理状态（配置中的 `management.state_file`） | 双槽，每槽 8 MiB；单槽镜像上限 8,388,564 字节；文件固定 16,777,324 字节 | `M8_STATE_CORRUPT`、`M8_STATE_CONTEXT`、`M8_STATE_GENERATION_EXHAUSTED` |
| M8 地址状态（`management.state_file` 后追加 `.ipam`） | 独立双槽，每槽 1 MiB；与治理状态及 realm 配套 | `M8_IPAM_CORRUPT`、`M8_IPAM_CONTEXT`、`M8_IPAM_STATE_REQUIRED` |
| M6 事实存储（`state_dir/service` 下的 `m6.state`） | 每槽 4096 行，单行记录 176–800 字节；授权公钥集合 1–4 个 | `M6_STATE_REQUIRED`、`M6_STATE_PAIR_MISMATCH`、`M6_STATE_CORRUPT`、`M6_STATE_FULL`、`M6_STATE_FACT_DROPPED` |
| 序号日志 `member.sequence` 及 `state_dir/service/m6.sequence` | 新成员为 MSQ2、固定 166 字节，保留不可降级的 managed 位；旧成员与 M6/Guest 为 MSQ1、固定 164 字节；分别预留成员 CONTROL 和 M6 事实的序号，单次预留 1–65,536 个；预留区间均不回退 | `SEQUENCE_JOURNAL_REQUIRED`（受管成员恢复）、`SEQUENCE_JOURNAL_CORRUPT`、`SEQUENCE_EXHAUSTED` |
| 接收侧授权 floor | 512 条条目上限 | `AUTHORIZATION_STORE_REQUIRED`、`AUTHORIZATION_STORE_CORRUPT`、`AUTHORIZATION_STORE_FULL` |
| M8 模式绑定 `member.sequence.m8-mode` | 记录治理公钥、epoch、realm 与 `state_file` 的绝对路径 | `M8_BINDING_REQUIRED`、`M8_BINDING_INVALID`、`M8_BINDING_CONFLICT` |

- 表中 M8/M6 状态、序号日志和授权 floor 采用双槽，新槽的 generation 为旧槽加 1；打开时两槽都完整解码，任一槽损坏、长度不符、末尾多余字节或跨槽回滚都拒绝，不会退回旧槽。`member.sequence.m8-mode` 则是单份不可变绑定，不是双槽存储。
- 备份必须整套、在停止写入之后进行：先停进程，再复制 `state_dir`、`management.state_file` **及其追加 `.ipam` 的地址状态文件**，并记录每个文件的 SHA-256。不能假定治理状态文件一定位于 `state_dir` 内；管理状态和地址状态缺一不可。不要只取单个文件，也不要从不同时刻的备份里各取一半。混用可能触发 `*_CONTEXT` 或配对错误，但同一身份下跨时刻的文件组合**不保证被拒绝**：文件之间没有共同快照代号，成功加载不能证明一致或新鲜。
- 上表不涵盖配置另外指向的身份、票据与治理凭据。恢复必须仍能提供与状态一致的原身份和经核对的授权；凭据备份需要另行明确授权与访问保护，不能因为复制了 `state_dir` 就假定身份也已备份，更不能为核验而输出秘密内容。
- 不承诺在线、无停机备份：双槽存储在进程存活期间持有独占锁（`M8_STATE_LOCKED`、`M6_STATE_LOCKED`、`AUTHORIZATION_STORE_LOCKED`、`SEQUENCE_JOURNAL_LOCKED`），运行中复制可能得到跨代字节。不可变的 `m8-mode` 绑定没有这种常驻独占锁，也应作为整套状态保留。
- 恢复后的文件必须仍是普通文件、属主为运行用户、权限 0600、不是符号链接；M8 还要求配置里的 `state_file` 与绑定记录中的绝对路径一致，换路径会 `M8_BINDING_CONFLICT`。
- 显式配置 management 且 `initialize=false` 时，缺少 `.m8-mode` 返回 `M8_BINDING_REQUIRED`，不会从配置重建绑定。CLI 在创建成员状态/网络资源前拒绝，直接 SDK 恢复在打开治理状态前拒绝。新 MSQ2 未受管成员可首次 `initialize=true` 启用管理；旧 MSQ1 缺绑定不能首次启用，返回 `MEMBER_MODE_MIGRATION_REQUIRED`，本次不提供迁移工具。
- 已有有效 `.m8-mode` 时，成员序号日志及其 `.auth` 必须存在；缺序号为 `SEQUENCE_JOURNAL_REQUIRED`，缺授权 floor 为 `AUTHORIZATION_STORE_REQUIRED`。即使两者同时缺失，或序号日志看似 pristine，也不得为该受管身份重新初始化。该拒绝先于成员序号预留和成员 socket 创建；保留文件的字节不变，缺失文件不补齐。这不代表 M6/Guest 的其它日志入口已采用同样策略，也不证明另一份合法旧文件足够新鲜。
- 新成员使用 MSQ2。Journal 为 managed 而 `.m8-mode` 缺失时，即使省略 management 配置也返回 `M8_BINDING_REQUIRED`；Journal 为 unmanaged 却存在绑定则返回 `MEMBER_MODE_CONFLICT`。这些检查先于授权文件更新、序号预留和成员 socket 创建。不要删除文件后用 `initialize=true` 补建。
- 旧 MSQ1 不自动迁移。有有效绑定可按原管理配置恢复；无绑定时默认 `MEMBER_MODE_REQUIRED`。仅在操作方核实该身份原本未受管后，CLI 可设置顶层 `legacy_management_mode: "unmanaged"`，SDK 设置 `enrollment::Config.legacy_mode = Some(LegacyMemberMode::Unmanaged)`；旧格式每次启动都需要保留该声明。`managed` 声明仍须原绑定，不能修复绑定丢失。错误声明旧模式无法靠 MSQ1 字节识别。
- SDK 必须先调用 `enable_management`，成功后再创建 Service/Guest/Exposure 工作对象。已启用 Service 时首次启用管理返回 `M8_ENABLE_REQUIRES_SERVICE_STOPPED`，不提升 Journal。CLI 已按此顺序执行。
- 开始持久提升后，Journal 写入、治理 Plane 打开或绑定保存任一步失败，当前 Node 实例永久拒绝业务，返回 `M8_VIEW_UNAVAILABLE`，不能忽略错误继续使用或同实例重试。销毁 Node，保留状态再核对恢复条件。若提升在任何写入之前失败、磁盘仍是完整 unmanaged，新进程仍可合法按 unmanaged 启动；已经持久化 managed 的实例缺绑定则拒绝启动。该判据不证明整套旧快照的新鲜性，也不提供安全重新入网。
- M6 有独立的既有配对规则：在权限有效的既有目录中，`initialize=false` 时，`m6.state`、`m6.sequence` 缺任一或同时缺失均为 `M6_STATE_REQUIRED`；不能把 `initialize=true` 当作丢失状态的修复手段。新增普通 Node API 回归验证了三种缺失组合不补文件、保留字节不变及完整配套恢复和序号区间不复用，产品策略未改。该验证只覆盖目录不被并发修改的情形，不是 M8 CLI/TUN 端到端恢复，也不保证合法旧文件的新鲜性。
- 历史管理模式判据只覆盖仍保有 MSQ2 的成员；旧 MSQ1 缺绑定默认拒绝，由操作方核实旧模式。整套状态回滚仍无法仅靠这些文件判新鲜，恢复前必须核对 manifest、治理与撤销事实，启动后确认 `config_status` 可用，不能只看 ready。

## 4. 只读诊断

- 进程内诊断只用已有命令：`{"op":"status"}` 看路径、能力位、丢弃原因与 scheduler 状态。不要为了排查去打开或改写状态文件。
- 离线诊断在副本上做：核对文件大小（上表固定长度）、权限、`sha256sum` 与 `cmp`。原件保持不动，副本核对完成前不当作可用备份。
- 任一存储报 `*_CORRUPT`、`*_CONTEXT`、`*_POISONED` 时按失败关闭处理：进程不应继续对外提供授权视图。

## 5. 容量上限与耗尽行为

- 治理状态镜像超过 8,388,564 字节拒绝提交（`M8_STATE_IMAGE_TOO_LARGE`）；generation 用尽后存储被标记为 poisoned，不再发布候选状态。
- M6 事实存储满 4096 行后拒绝新增（`M6_STATE_FULL`）；Policy、GuestGrant、Revocation 属于不可变事实，不能被删除；`unavailable` 标志一旦置位不可回退。
- 授权 floor 满 512 条后拒绝新节点（`AUTHORIZATION_STORE_FULL`），既有条目不会被驱逐；新 revision 的 ticket 只更新自身条目。
- Policy 平面（`crates/mesh-core/src/service/policy.rs`）全局 1024 事件、每 key 128 事件、每条最多 16 个父事件。超限时置 `unavailable` 并返回 `CapacityDenied`，此后写入得到 `POLICY_UNAVAILABLE`；该标志在存储层同样粘滞（`M6_STATE_UNAVAILABLE_STICKY`），没有回收接口。
- 运行时并发项：roots、binds、bootstraps 各不超过 4；proxy 与 exposure 各不超过 16；stdin 单行 JSON 不超过 64 KiB；命令体不超过 1250 个十六进制字符；状态报告只列 64 条路径、128 条流。
- 容量耗尽时先停止继续消耗并保留状态；降低负载不能清除已经粘滞的 unavailable/poisoned 状态。需要新的治理域、身份或容量方案时必须走明确授权流程，不能删除状态文件或驱逐 live replay/dedup 条目来恢复服务，否则会解除反回滚保护。

## 6. 退出语义

下列stdin、运行期限和默认SIGTERM行为适用于原member/guest入口，不适用于member-daemon/member-daemon-native，也不规定SDK宿主的信号或整体退出策略。

- 正常退出：stdin 关闭、发送 `{"op":"stop"}`，或 `duration_seconds` 到期。此时依次关闭 TCP 承载、退休 Native 能力、关闭 Guest、取消 exposure 代理、`shutdown_service`，最后输出 `stopped` 事件。
- SIGTERM：原member/guest入口未安装信号处理器，默认直接终止，不执行上述异步收尾，因此不保证日志落盘、任务join或远端资源释放。member-daemon/member-daemon-native已处理SIGINT/SIGTERM并进入收尾，具体边界见[常驻成员](member-daemon.md)。
- SIGKILL：不可捕获，必然跳过全部收尾。
- 正常退出按各模块执行本地停止与释放尝试；存储系统调用依赖内核返回，不承诺SDK整体有硬退出上限。daemon还显式等待管理writer关闭，不能把所有入口的`stopped`、返回或future取消统一解释为所有worker已退出。也不保证远端网关已删除映射。SIGKILL、响应丢失或网关拒绝可能遗留租约；只有经授权的独立网关状态核验才能确认远端结果。
- bound SDK 新增 `Client::shutdown_and_wait(&self) -> Result<(), BindingError>`，旧 `shutdown` 方法体逐字保留。新方法持有主任务 owner 等待 join，再等待同一 tracker 中已登记的子任务 future 及未领取结果完成析构；空 handle 重入仍继续等待，历史 `Err` 不改成 `Ok`。它没有硬退出期限，调用方必须持续驱动等待 future 和 runtime；unbound 返回 `NotBound`。返回不证明远端删除、外部 Client/Factory 或 Node 主 socket 已释放，也不等于逐个 child join。该 API 尚未接入 Node、正式 run 或 Discovery，详见[设计决定](adr/portmapper-owned-shutdown.md)与[035 实施证据](evidence/post-audit/035-portmapper-owned-shutdown/README.md)。
- 前台进程异常退出后，先确认进程已消失再动状态目录，避免与残留进程的文件锁冲突。

## 7. 复验与恢复步骤

1. 停止写入：原member/guest优先通过stdin发送 `{"op":"stop"}` 并等待 `stopped`；daemon使用[本地控制socket](member-daemon.md)停止。无响应时按第6节理解残留，不要在进程仍存活时改文件。
2. 保留原字节：整目录复制到新位置并记录 SHA-256；原件不修改、不删除。
3. 在副本上核验：使用单独配置，明确设置 `initialize=false`；恢复核验不得使用初始化模式。状态文件或配对缺失时停止并标记 BLOCKED，不能初始化补齐。再把 `state_dir` 指向副本，用 `mesh-lab member <config>` 前台启动。management 的 `state_file` 还受绑定文件中的绝对路径约束，换路径会报 `M8_BINDING_CONFLICT`，需在隔离主机保持同一绝对路径才可核验。启动仍会写文件、创建网络资源，只能在隔离环境的副本上做，不对原目录执行。
4. 判断结果：能 `ready` 且 `status` 正常，只证明副本满足本地加载条件，**不证明它是最新状态，也不证明可以安全重新加入原网络**。整份旧快照可能内部一致，但丢失后来的撤销和序号预留；未经权威端及其他可信状态核对，不得把它作为可上线的回退点。报 `*_CORRUPT`、generation 不连续或跨槽回滚，则连本地加载条件也不成立。
5. 当前没有旧身份损坏状态修复实现：不存在重建损坏槽、回退到旧槽或重算校验的受支持流程。这种情况把状态标记为 BLOCKED，保留全部原字节与哈希作为证据，不要手改字节、不要清空目录、不要删文件来解除 floor 或腾容量。
6. 无法证明原状态可安全继续使用时，由治理方先处理旧身份的撤销与残留，再为新身份显式签发新授权并配置所需权限。新身份对应新的 Subject，不能假定继承旧身份的 revision、ACL、地址或事实；更高 revision 只用于同一 Subject 的票据更新。更换身份不是修复损坏数据，也不保证原事实延续，不能绕过反回滚检查后继续使用旧文件。

受管成员可使用[一次性新身份重新入网入口](member-rejoin.md)：在同一活会话内向当前可信治理方申请固定证明，构建全新目录并最后发布新私钥。它不读取旧目录，不修复旧身份，也不证明离线节点已撤销永久旧凭据。失败目录不能补建或续写；`REJOIN_PUBLISH_UNCERTAIN` 只允许 existing-only 逐项核验。

## 8. 已验证范围与未覆盖项

- [006历史受控离线演练](evidence/post-audit/006-offline-recovery/validation.json)已在其固定源码上完成：[执行方式](recovery-drill.md)使用正式 `member` 进程正常停止后备份整套状态，通过 mount namespace 保持绝对路径，在副本上验证完整加载、精确损坏/缺失拒绝、manifest 混用拦截和旧快照不得据 ready 入网。原件及快照摘要与 inode/mtime/ctime 不变。这不实现损坏数据修复，不证明安全重新入网；首次 queued/committed 协调失败保留，结果以对应证据为准。
- 后续[028](evidence/post-audit/028-member-rejoin-error-boundaries/README.md)补充发布与签发错误，[030](evidence/post-audit/030-member-rejoin-owned-state/README.md)核验真实完整旧树不变及无资源继承，均为普通测试，不是S0副本恢复。[029](evidence/post-audit/029-recovery-msq2-manifest/README.md)修正协调器前置判断后，[032](evidence/post-audit/032-current-offline-recovery/README.md)在32532c2a以新fixture实际执行原八case，承担原M6 Definition恢复／新Instance及TUN回收验证。[034 B v1](evidence/post-audit/034-owned-rejoin-recovery/README.md)另在501e447b完成四case的loopback隔离副本与新身份联合执行，父监督／协调器exit0、46.272秒，无超时或强杀；旧原件及两快照共27文件、11份不可变证据摘要相等，36个已知owned PID读回时不存在。mixed仅由manifest阻止old Node，不是产品自动检测；fresh worker仍完整运行。执行后独审已给出`ACCEPT_EXECUTION_RECORD_SCOPE`、无blocking／important，A+B在可信独立current治理方未整套回滚／分叉前提下覆盖限定safe-recovery-rejoin合同，该任务按此合同完成，父任务工具确认整体3/8。A／B各自绑定原执行pins，不改写A来源；两次许可均已消费，[协调器说明](rejoin-recovery.md)不授予复验许可。
- B只验证可信独立current治理方未整套回滚／分叉前提下的联合合同，`safe_rejoin_proven`与`global_freshness_proven`仍false；没有本轮新DATA、Native、物理三网络或穷尽FD／内核资源审计。SDK owned shutdown已按另批API v2完成窄实施与软件验证，见[035](evidence/post-audit/035-portmapper-owned-shutdown/README.md)；Node／正式run／Discovery接线、配置、总预算与Native仍未获实施批准，不因B或该API交付推进。
- 没有生产验证。范围内的物理四机公网连通已有 [061](evidence/post-audit/061-m6-full-binary-pins/README.md) 固定十轮，Native 现场回执见 [060](evidence/post-audit/060-native-runtime-receipts/README.md)，单台真实 UPnP 删除见 [056](evidence/post-audit/056-real-nat-delete/README.md)；它们不合成生产、完整 D6 或整体 M6 Gate。M5 当前源码十轮见 059，旧失败原因仍 NOT_IDENTIFIED。
- 容量已有默认预算 100,000 包准入压力和 [062](evidence/post-audit/062-owned-runtime-soak/README.md) 固定 600 秒真实成员进程采样：600 个回显、FD 始终 17、最大采样 RSS 63,111,168B。该负载下的通过不是多日耐久性或所有输入下的堆/RSS 上界；admission 的 128MiB 是记账预算，不是内核 RSS 硬限制。
- 新 Native 的审查实收回执与执行现场回执须分别记录真实 wall/monotonic；不要用批量材料生成时间、文件 mtime 推算或已消费 grant 代替。当前汇总见 [063](evidence/post-audit/063-final-delivery/README.md)。
- 不涉及凭据、密钥文件内容的查看或导出，也不建议改动宿主网络配置；这些不属于本文件的运维范围。
