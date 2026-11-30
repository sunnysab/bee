# 公共 DHT 发现

状态：现行契约参考。默认关闭，但可以启用：查询侧只需要成员配置；公告侧还要求本机拿到真实端口映射观测、`Announce` 管理策略与有效成员身份。两个历史门闩常量（`PUBLIC_DEPLOYMENT_ALLOWED`、`CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED`）已从代码与输出中删除。

本文定发现侧的接口、状态、信任与清理边界；观测类型、后台交接、`DiscoverySecret` 文件布局与管理面策略动作见[跨模块契约](connectivity-contracts.md)，公告所用的映射期限见[端口映射](connectivity-portmapping.md)。

## 1 基本定位

DHT 只提供不可信地址提示。

- 提示不带 `NodeId`，不创建候选表之外的授权事实，不写 `configured`，不改变任何已验证路径；感知不到提示也不影响既有 Session。
- 身份只走既有认证：提示地址与预先信任的种子身份做有界组合尝试，对应关系必须通过 Cookie、签名身份 + Noise、READY 及成员/ACL 校验，不能由 DHT 声称。
- 不能先使用需要认证上下文的 rebind probe；组合拨号入口是 `Node::begin_discovered_neighbor`（未知身份拒绝，新地址零 deadline，具体边界见跨模块契约 §7）。
- 不复用受信主机准入：`add_bootstrap`/`admit_member_ticket`/`add_peer`/`seed_bootstrap` 对可信本地输入保持原语义，DHT 输入不接入这些入口，也不占 `Directory` 的签名 sequence 空间。
- 可信种子身份来自邀请或受保护配置，宿主最多 `MAX_POLL_SEEDS = 4` 个；地址本身不携带身份，候选与种子尝试共用同一组合上限（`RATE_BURST = 8/1000ms`、`PEER_COOLDOWN = 2000ms`、每 hint 3 次尝试、每 /24 前缀与每 seed 上限），不新开第二条拨号预算。

不改动的协议面见[跨模块契约 §8](connectivity-contracts.md)。

## 2 公告资格

公告必须在同一时刻满足：

1. `connectivity-dht` 编译特性、成员配置里的本地 `announce` opt-in、以及管理面已提交视图的 `Announce` 策略三者同时成立；
2. 当前成员资格有效，managed 网络还要求管理面已提交视图健康；
3. 实际 Mesh UDP socket 的映射新鲜未过期；
4. DHT 出站 socket 的出口 IPv4 与映射外网 IPv4 吻合；
5. 当前 generation 与 permit epoch 一致；
6. 有效且 revision 匹配的 live binding。

公开公告还要求公告的 WAN 与外网观测与 Mesh 自己的 socket 上拿到的 WAN 一致。`verify_announce` 拿的是 `ObservedWan { vote, mesh }`：`vote` 是 mainline 对未认证 KRPC 响应做的多数票，`mesh` 才是本机 socket 上真实观测到的地址。没有 mesh 侧观测时，一个能在投票里取胜的节点集合不足以让公告通过；允许无守卫公告的历史口令 `allow_unverified_announce` 已退役，成员配置里仍接受该键只为向后兼容，它不再改变任何判定。

公告使用 `Some(external_mesh_port)`，不能用 DHT socket 端口或 `implied_port`。`reachable` 不参与公告许可，`Unknown` 也可能公告；`Verified` 的口径见[端口映射](connectivity-portmapping.md) §3，不构成公网可达或 external tuple 已验证的证明。

策略面只有 `dht_allow = Announce` 构成公告许可，`Lookup` 与 `Off` 都不足；不把“不等于 `Off`”当成可公告。lookup 与公告权限独立；`discoverable`（≠ relay/admin）是独立标记。

门闩是 `compile feature ∩ 本地 opt-in ∩ 管理面 allow` 三者的交集：没有编译期"实验授权"，也没有第二个部署开关。查询侧只需要成员配置；公告侧在上面的公告资格之外还要求 Mesh 侧 WAN 观测。需要收窄运输权限时用 `--policy FILE`，它只能收紧、不能放开这里的任何一条。

## 3 撤销与稳定期限

- 撤销或替换先同步推进共享原子 permit epoch/fence，再尝试入队；队满失败即关闭，队列不是授权。
- SDK guard 在登记、token/预算等待和每个候选 PUT dispatch 前复查；默认 `None` 不附带宿主 guard，也不新增默认模式资源滞留。
- 取消不依赖控制队列有空位：释放 PUT 及其依赖 GET，保留另有独立 waiter 的 GET。
- 一个映射事实的首次实时时限保存在 Node 私有单槽，用 `Instant`，不用某个 worker 的 elapsed 毫秒。相同事实只能保留或缩短这个绝对期限；revoke、stop、cleanup 与重新 enable 都不清空它。投影到新 worker 时只取剩余时间，并把保守缩短后的绝对期限写回单槽；未知 worker 原点拒绝公告，已捕获窗口自然流逝，过界立即拒绝；零逻辑时间不是“未知”，时间加法溢出即失败关闭。
- 稳定身份包含 mapping slot generation、仅真实新 watch 观测才递增的私有 revision，以及 socket/local/external tuple。冻结逻辑时间下，同端口真实续约仍可获得新的有限窗口，重复 poll 不行。revision 溢出拒绝新观测，不回绕复用身份；公开 `MappingObservation` 不变。
- 线性化边界是逐候选 `try_request` 之前最后一次 guard 判定：此前同步撤销能阻止后续新派发，已提交的单次 packet 和远端已有 BEP5 记录无法收回。

## 4 提示期限、诊断与关闭

- 一个批次的本地有效期是 `HINT_TTL_MS = 30_000`，从本机首次观察该 `sequence` 起算；查询周期是 `LOOKUP_PERIOD_MS = 60_000`。TTL 短于周期是故意的保守过期策略。
- Node 暂停 polling 时，worker 不按自己的墙钟缩短 Node 定义的 TTL；旧 generation 不回写，过期批次不因反复读取复活，未观察批次遵循 latest-value 覆盖语义。
- 保留判断、轮次推进与必要的 Snapshot 替换在同一个 `results` guard 内完成；持锁分支不重入该锁。`Discovery::take` 从读取 generation/sequence 到有界 Admission 选择、首次观察写入和单向过期都在同一 `try_lock` 临界区；锁忙就跳过，不虚构首次观察，不等待锁。
- 一次后台 lookup 成功结束、去重与 scope 过滤后为空时，发布固定 `DISCOVERY_LOOKUP_EMPTY`，可从公开 `Node::stats.drop_reasons` 观察。它只表示本次单 key 查询无候选，不是双 key 轮次、完整遍历或 JOIN 终局失败；当前与旧 key 仍轮流共用每 60s 一次查询预算。
- 配对的 3 次上限是准入尝试，不是 3 次完整握手。全部组合因次数、容器或前缀容量永久拒绝时报 `DISCOVERY_ADMISSION_EXHAUSTED`；短暂限速与 cooldown 不冒充耗尽，`HOP_HANDSHAKE_BUSY` 不冒充认证失败。后端错误、取消、关闭优先于空结果或预算诊断；旧 generation 不输出诊断。
- 诊断按 `(generation, sequence)` 最多记录一次，不逐 poll 增长；健康已认证 seed 不触发空结果或预算诊断，不被断开或重建会话；后续有效结果按 latest-value 规则清除批次错误，累计 drop 统计不回滚。
- `enable_discovery* → Ok` 只表示 worker 已注册，不表示 DNS、查询或加入成功；`begin_session → NO_CONTROL_ROUTE` 只表示该次业务请求无路由。二者都不替代查询诊断。
- 启动时名称解析在既有单个 blocking worker 内后台执行一次，结果或错误通过异步诊断传递。系统 DNS 不可强制取消：超时保留原 cleanup owner，退出前不启动第二个 worker。
- cleanup future 的 `use<>` 不借用 Node；诊断锁忙时需要后续 Node 的 poll、enable 或 reap 驱动，单独等待 cleanup 不更新 Node 统计。5s 预算与 `DISCOVERY_CLOSE_TIMEOUT` 语义见跨模块契约 §2。

## 5 出站边界

SDK 对每个新出站请求按 open generation 检查，覆盖 bootstrap、维护、GET 与 PUT；既有地址过滤和逐 PUT guard 独立生效。检查通过的请求可能在 stop 之后物理发送，不能承诺撤回已获准请求或远端记录。

公网出站沿用 `default_target`，拒绝 loopback、私有、保留、组播等非公网地址；显式私网范围仍用 `lab_target` 检查单播地址形状。HostPermit 仍按许可逐包检查。对等参与不改变这些过滤规则，也不绕过公告守卫。

## 6 受保护可信种子

本地显式入口：

```text
connectivity::DiscoverySeeds::{create, load}
Node::enable_discovery_with_seeds(seeds, config, runtime, wall, now)
```

Linux 的 `connectivity-dht` feature 另提供 `connectivity::NetworkProfile::select(alias, profiles)` 与选中记录的 `start(runtime, wall, now)`。

### 6.1 alias 选择

alias 只用于本地精确选择操作员预置的完整保护记录，不参与网络 ID 或密钥派生、授权、路径拼接，也不作为日志或指标标签；选择不从 DHT 接受记录，也不扫描目录。

集合至多 16 条，alias 最长 128 字节，只接受 ASCII 字母、数字、点、下划线和连字符，大小写精确匹配；空、非法、重复或未知值拒绝。`start` 在 poll 外复用受保护身份与票据读取、票据验证、MST1 加载及现有成员绑定和 discovery 启动；`Config.seeds` 被 MST1 覆盖而不是合并。`MDS1` 仍由 worker 异步读取，坏或缺失记录可能在返回成功后报告 `DISCOVERY_SECRET_MISSING`。成功只表示 Node 与 worker 已提交，不表示查询或 JOIN 完成。

### 6.2 MST1 格式与文件边界

```text
MST1[4] || raw NetworkId[32] || host NodeId[32] || count[1] || count * MTK1[189] || checksum[32]
```

`count` 只能为 1–4，因此总长严格为 290、479、668 或 857 字节；没有可变票据长度。checksum 是 `SHA256("mesh-discovery-seeds-v1\0" || checksum 前的全部字节)`，用于完整性检测，不替代 Authority 签名。

拒绝错误网络或宿主、重复 subject、自身、revoked、损坏、尾随及超限输入；票据结构复用既有 `Ticket::decode`。不存 Mesh IP、管理权限、TUN/VIP、名字或新的身份；`MDS1` 的 100B 编码、MTK1、Control/DATA、22B hint 与 Noise ABI 均不改。

文件保护复用 `secret.rs` 的 `private`、`check_private_file`、`open_lock`、`Temp` 与目录 fsync：0600、当前有效 UID、普通文件、`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`、安全父目录以及稳定 `.lock` sidecar。创建在受保护临时 inode 写完并 fsync 后，以硬链接原子发布且不覆盖已有路径，再 fsync 目录；文件系统不支持时直接报错，不降级。加载只读已有文件，并持锁至集合被消费或丢弃；缺失或损坏不自动创建、修复或退回无保护模式。启用后不轮询文件，修改文件不会动态替换已启用种子。

### 6.3 应用顺序

前提：宿主已通过原有 `Node::bind_member` 持有合法 credential 和 pinned roots，操作员已从可信邀请渠道选定 1–4 张既有编码票据，并准备好当前 UID 所有、不可被组或其他用户写入的私有父目录。票据不要来自 DHT，也不要打印票据、secret 或派生 key。

`load` 是同步启动期文件 IO，必须在 `Node::poll` 外调用；需要避免阻塞异步调用者时，调用方可用自己已有的 `Handle::spawn_blocking` 一次性加载，返回后再借用 Node 应用，不另建 runtime。

`config` 沿用宿主原有 `discovery::Config`（包括独立 secret 路径、显式私有 DHT routers 及公告选项），入口只替换 `seeds`，不自动打开 `announce`；`allow_unverified_announce` 已是退役键，构造时既不读取也不写出，普通 lookup 仍把 `announce` 设为 `false`。不传任何 Mesh endpoint，不调用 `add_bootstrap`，也不启动 Bootstrap。

应用时在 cloned `Members` 上完整预检全部票据，并在任何准入前复用纯 `validate_discovery_start` 校验宿主、`connectivity-dht` 特性、IPv4、secret 路径、配置与管理面 lookup 资格，再逐张走原 `Node::admit_member_ticket`，最后调用 `enable_discovery`，只启动一次 worker。实际 secret 加载仍在 worker，seed 文件加载仍在 poll 外；严格 `Announce`、本地 opt-in、真实 mesh tuple/WAN/期限等动态公告门闩沿用 tick/worker 路径，不因 seed 加载变为默认许可。

预检重验 roots/签名、有效期、revision/conflict、成员容量和本地 deny；自身须为当前成员，managed 网络还须经 `authorized_config` 的当前成员视图与原 discovery policy gate。不把诊断 `management_state` 当授权，不直接写 `trust.add`，不预建 Peer/Path/Session。任一预检失败不写成员、不启 DHT；若逐张持久化期间发生 IO 或授权存储容量故障，之前已合法授权的成员可能保留，但不会启动 DHT，也不会留下未授权种子。这不是跨票据磁盘事务，不回滚或重建原授权库。

## 7 依赖与已知限制

- `mainline` 固定 8.0.1（`vendor/` 与 lockfile）；`connectivity-dht` 后端为可选依赖，其阻塞 API 只能在后台使用，不能放进 `Node::poll`。
- 公共 DHT 对 IP 与查询行为不保密，稳定 key 可被第三方观察，不能宣称匿名。
- 投毒与放大：接入仍依赖既有 Cookie、准入与 ACL，但候选过滤失败会变成对内的端口探测面，必须限速并拒绝内网地址。
- 困难 NAT 双方无 rendezvous 时 DHT 无法保证连通，必须显式报错而非无限重试。
- HostPermit 和显式 `read_only = true` 强制 `client_only()`，不应答第三方请求。DirectPolicy 默认对等参与：空 bootstrap、私有目标或显式监听端口／公网 IP 的节点立即应答；其余动态端口的公网节点使用 Adaptive，判定可达后才应答。
- 库内 flume 通道无界；有效上限由适配层的在途查询数量与响应消费速率约束，完整峰值容量未作保证。
- 公共查询与公告在成员配置的显式 opt-in 下启用：查询只看 `connectivity.dht` 是否声明，公告还要有真实映射观测、`Announce` 策略与有效成员身份。
- 公告频率、双 key 公告顺序与每 Network 配额不作为稳定契约；已定型的结构常量见跨模块契约 §2。
