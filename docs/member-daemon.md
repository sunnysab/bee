# 常驻成员与本地控制

Linux 成员可以常驻前台运行，由终端或服务管理器监督。进程不 fork，不自行安装系统服务。`member-daemon` 使用协调器创建的自有 user/network namespace，支持双栈 TCP、UDP、ping 与限定 ICMP 错误报文；需要普通宿主 TUN 时使用独立的 `member-host` 入口，它以 root 启动、把协议子进程降权，见[宿主 TUN 入口](#宿主-tun-入口)。Bootstrap、UDP 直连与可选连通性配置见[成员连通性](member-connectivity.md)。

## 配置与启动

`node.toml` 是本机成员配置：身份、票据、监听地址、bootstrap、STUN 和控制 socket 都只在本机使用，不随治理同步。旧文件名 `member.toml` 完全兼容，随包的 `bee.service` 仍读取旧路径。`network-<id>.toml` 是[网络治理声明](operations.md#网络治理声明)，不作为 `member-daemon` 的配置参数。

先按[身份与成员票据](node-provisioning.md)准备本设备身份、票据和受信任 Authority。沿用已有成员配置中的身份、状态、监听地址、bootstrap、治理以及业务 namespace 字段，再做三处调整：

1. 删除 `duration_seconds`；常驻配置禁止出现该字段。
2. 增加 `control_socket`，使用当前用户拥有的可信 0700 目录中的绝对路径，例如 `/absolute/device/control/member.sock`。父目录必须已存在，采用无符号链接的规范路径。
3. 首次创建状态才用 `initialize: true`，恢复必须用 `false`，不得重建缺失状态来绕过恢复检查。受管网络仍需既有的治理授权、ACL 和地址分配。

```bash
set -euo pipefail
cargo build -p bee-cli --locked
target/debug/bee member-daemon /absolute/device/node.toml
# 用一份受保护的主机策略文件收窄运输权限：
target/debug/bee member-daemon --policy /absolute/device/host.policy.toml /absolute/device/node.toml
```

常驻本机配置可启用独立的管理 socket，必须同时声明 `admin_socket` 和 `admin_public_key`；两者都不声明时不创建管理 socket。`admin_socket` 使用与 `control_socket` 相同的可信目录和绝对路径要求，`admin_public_key` 是管理员 Ed25519 公钥的 32 字节十六进制编码，不能全为零。可选布尔字段 `admin_local_operator` 默认为 `false`，仅在配置管理公钥时可声明：

```toml
admin_socket = "/absolute/device/control/admin.sock"
admin_public_key = "<64位十六进制管理员公钥>"
admin_local_operator = false
```

日常查看本机成员状态不需要管理员密钥，默认连接 `/run/bee/member.sock`：

```bash
target/debug/bee status
```

`bee node status` 与该入口等价，保留作兼容写法。管理客户端使用已有 identity 格式的私钥文件，通过 `--admin-key FILE` 在本地签名证明持钥，私钥不通过 socket 发送。带该参数时默认连接 `/run/bee/admin.sock`，不带时默认连接 `/run/bee/member.sock`；`--socket PATH` 可覆盖默认路径。例如，使用具备全网 `DELEGATE_ADMIN` 能力的管理员经管理 socket 查询状态：

```bash
target/debug/bee --socket /absolute/device/control/admin.sock --admin-key /absolute/device/admin.identity status
```

治理写入另需 `--signer FILE`，其公钥须与管理密钥的公钥一致；委派作者还需 `--proof OP_ID`。管理 socket 在同 euid 检查之外验证配置公钥的持钥证明，并按当前治理状态检查方法所需能力和范围。全网列表要求对应的全网能力；资源级能力用于有精确目标范围的方法，以及持有效 proof 的本人作者序号查询。`config.get` 和 `config.reload_status` 要求 `admin_local_operator = true` 及全网 `MANAGE_PEERING`、`MANAGE_ACL`；`config.validate` 和 `config.reload` 要求 local operator 和全网 `MANAGE_PEERING`，修改 `packet_acl` 时还需全网 `MANAGE_ACL`。CLI 未显式提供 `--base-generation` 时会先调用 `config.get`。

本地 admin RPC 支持 `services.definition_put`、`services.instance_put`、`services.policy_put`、`services.withdraw`、`services.list`、`services.candidates`、`guest.grant`、`guest.revoke` 和 `exposure.lease`；详细字段见[管理 API](adr/management-api.md)。服务写操作、`guest.grant`、`guest.revoke` 和 `exposure.lease` 要求幂等 key。服务定义、实例和撤销要求管理员与实际本机成员签名者均具备目标服务的 `PUBLISH_SERVICES`；未知撤销目标要求全网权限，授权通过后返回 `NOT_FOUND`。服务策略只接受服务资源，管理员对该精确资源同时需要 `PUBLISH_SERVICES` 和 `MANAGE_ACL`，包括 `deny` 和 `revoke`；本机成员签名者发布 `allow` 时还需要该资源的 `MANAGE_ACL`，其他策略仍检查成员身份和签名。成员租约、服务所有权和委派继续按现有规则检查。可确认的服务注册容量不足返回 `RESOURCE_EXHAUSTED`，并作为终态供同 key 回读首次结果；注册或策略状态不可用返回 `MANAGEMENT_UNAVAILABLE`，只有引用的定义 ID 与当前版本不符时返回 `STALE_VERSION`。写入成功的 `committed` 表示健康的已发布本机服务存储含该对象，不表示治理提交或远端已收到。序号用尽时，请求在签发服务对象前启动后台序号预留；请求日志确认删除 intent 后返回可重试的 `RESOURCE_EXHAUSTED`，可以用相同 key 和参数再次请求。该响应不确认预留已完成；后续写入仍检查服务存储健康，预留失败会使存储拒绝写入。请求日志删除无法确认，以及其他提交后服务存储仍在处理或持久证明缺失时，结果可能未知，应先对账，不盲目换 key。候选不代表健康或连接权限；当前 CLI 不提供这些 typed 服务注册或服务策略命令。

合法的服务策略主体可以是非成员，策略签发者仍须是当前成员。接受记录不等于授予连接权限：启用管理面时，成员服务访问判定拒绝 `subject_kind != 1`；服务代理和 Exposure 仍按各自路径检查相关策略组合，还要满足身份、租约及其他授权要求。当前没有 typed 服务策略直接读回接口；`acl.evaluate` 是治理 ACL 查询，`services.list` 和 `services.candidates` 也不能证明策略写入是否发生。`services.policy_put` 的结果未知时，同 key、相同参数只有在日志已有已知 outcome 时才能回读原结果，未终结 intent 仍报告 `RESULT_UNKNOWN`。通过适当的外部事实核实，不能换新 key 盲目重发；回读仍须通过当前认证、权限及服务状态检查。

`guest.grant` 只签发本机成员签名的访客授权声明。`grant` 的能力项数量为 1 到 4，按完整能力字节严格升序；`guest_id`、GuestEpoch 与每个能力的 PolicyHead 由服务端按 Core 规则重新校验，`flags` 只接受 0。管理员和实际本机成员签名者都要对每个能力项的精确资源持有 `MANAGE_ACL`，该资源必须启用 `guest_policy`，声明期限夹取到签发者权限期限和 `max_lease_secs` 之内。签发成功只表示这条声明已进入健康的服务存储，不产生访客会话、Consent、监听或地址分配，也不构成治理提交。结果未知时用 `guest.grant_status {resource,cursor?,limit?}` 按精确服务资源回读：`resource` 为 16 字节 ID，只在 admin socket 提供，当前没有对应 CLI，也不要求幂等 key；每页按当前状态重新要求该精确服务资源（kind 1）的 `MANAGE_ACL`，这个范围不扩到全网。返回条目含 `object_id`、`resource`、`expires`、`expired`、`revocation` 和 `revoked_by`，只列出在该资源上声明了能力项的记录，`expires` 是声明期限上限，不是会话期限。该查询只读：不推进时钟、不写存储、不分配地址、不导出凭证，也不表示访客会话、Consent、监听、地址分配、策略条件或声明可用。保留但无法读取的授权或撤销记录使整次查询返回 `MANAGEMENT_UNAVAILABLE`，不给部分条目。缺失条目不区分从未写入、容量拒绝和存储丢失，`RESULT_UNKNOWN` 同样不能证明原请求未执行；没有已知对象 ID 时它不能作为唯一的对账依据。按对象与授权声明的实际状态核对后再决定后续动作，不要换新 key 盲目重发。

`guest.revoke {kind,target}` 提交一条 Grant 或 Guest 的永久撤销声明，`kind` 为 `grant` 或 `guest`，`target` 为 32 字节 ID；ExposureID、服务对象及其他目标一律拒绝。撤销 Grant 时按本地现有能力项要求每个精确资源的 `MANAGE_ACL`；Guest 目标以及本地未知的 Grant 目标要求全网 `MANAGE_ACL`，未知目标仍会写入撤销记录，不返回 `NOT_FOUND`。管理员和实际本机成员签名者都要分别满足这些检查，同一条撤销记录已经存在时也一样。这里的整身份和本地未知 Grant 的全网要求只适用于这条本机 typed RPC；legacy 的 `revoke` 命令和同步接收仍按原有签名、成员与收紧规则处理。已知 Grant 的逐项范围包含由 Guest 身份与本地服务反向派生的 GuestLocalResourceID。同一个 body 换新的幂等 key 可能再写入一条同类永久撤销记录。访客容量拒绝与访客状态不可用共用 `GUEST_STATE_UNAVAILABLE`，对外映射为 `MANAGEMENT_UNAVAILABLE`；该错误码不能证明只是容量不足，拒绝前已经推进时钟或消耗序号，实际结果仍需按对象状态核对。请求日志在 intent 落盘后、执行前会再次按当前状态授权，这次失败会作为终态保存，不同于落盘之前因管理视图不可用而返回的可重试 `MANAGEMENT_UNAVAILABLE`。撤销单条 Grant 记录后可以用新的 nonce 重新签发同一身份；撤销 GuestID 后本机再为该身份签发会在 Core 的能力检查阶段被拒绝，声明不会写入服务存储，不能笼统认为本地新签发一定成功。只有该精确资源的 `MANAGE_ACL` 不能撤销未知目标或整个身份。同步接收的已签声明即使被本地接受，也不因接受而可用。

`exposure.lease {lease}` 只保存本机成员签发的 Exposure 租约声明，字段为 `exposure_id`、`service_id`、`listen`、`sources`、`connection_limit`、`rate_bytes_per_second`、`policy_head`、`public_bind` 和 `expires`。`sources` 为按声明顺序解析的 `addr/prefix` 文本数组，服务端不排序、不归一 host bits；结构、严格 CIDR、顺序、重复和限额由 Core 的租约编码器校验；`public_bind` 为 JSON bool。管理员和实际本机成员签名者分别需要该租约所声明服务资源的 `PUBLISH_SERVICES`，不按 ExposureID 授权。本机 `exposure_enabled` 默认 `false`，是启动时读取的静态配置，不是热重载项；禁用时请求在写 intent 之前返回 `UNSUPPORTED`，重启后改为禁用时同 key 回读也如此。已知拒绝中，容量不足作为终态返回 `RESOURCE_EXHAUSTED`，已撤销的租约 ID 返回 `CONFLICT`，签发者状态不符返回 `PERMISSION_DENIED`，非法字段返回 `INVALID_ARGUMENT`；提交后无法确认的结果仍是 `RESULT_UNKNOWN`，保留 intent 并对账。成功 `committed` 只表示健康的已发布本机服务存储含这条声明：不打开监听，不新增 listener 或状态 RPC，不接业务流量，标识是否冲突、策略、policy head、backend 和 host permit 仍由既有启动监听路径判定。legacy 的 `exposure_lease` 与 `expose` 命令保持原行为。

分页游标绑定认证的网络、管理员公钥、方法、查询和视图，每页重新授权；过期或绑定变化时从头查询。daemon 当前只配置一个管理公钥，切换公钥需要重启，重启后原游标也会失效。

`member list`、`member add` 和 `member remove` 只有显式提供 `--admin-key` 时才作为管理命令处理。管理 CLI 返回退出码 4 表示执行结果未知，或已收到的结果未能输出。先查询实际状态，避免直接重试写操作。`node.stop` 在保留期内使用相同 key 回读时返回旧停止结果，不会停止后来启动的进程；要发起新的停止，先通过 `node.status` 区分当前状态，再使用新 key。遇到 `RESULT_UNKNOWN` 时先对账，不要盲目更换 key 重试。

持久配置热重载的文件替换和同步在后台执行。写入期间 `config.get` 显示旧运行时配置，`effective.state` 为 `applying` 且 `effective.durable` 为 `false`；已授权只读查询和已确认的历史结果仍可处理。重载结果顶层 `durable` 表示本次 patch 已写入并确认目录同步；`effective.durable` 表示整份配置与已同步文件一致且已完成激活，运行期 overlay 或激活失败时为 `false`。单次重载成功时，其他未修复组件仍使 `effective.state` 保持 `degraded`；修正后需对该组件发起成功的更改或关闭请求，或按恢复要求重启。`config.reload_status` 的 `effective` 初始与重载返回一致，并在异步激活结束后更新。配置视图描述声明，bootstrap 安装失败可能已部分增加新 pin，实际后端与 pin 不一定和声明一致。

若文件已替换但目录同步失败，结果报告 `CONFIG_DIRECTORY_SYNC_FAILED`、`degraded` 和 `durable: false`；激活失败时文件也可能已含尚未激活的声明。检查并修正文件及运行状态后，再发起新的重载请求，或在满足原有恢复条件时重启；重启会读取磁盘声明。DHT 和 mapping 失败后不恢复旧后端，也不自动重试。

如果持久写入发现配置文件被外部更改或删除，CAS 返回 `STALE_VERSION`，此前运行配置和 generation 保持不变，`config.get` 标记 `effective.source_changed: true`、状态 `degraded`、`effective.durable: false`。服务不会轮询或自动采用外部编辑；校正文件并遵守恢复要求后重启，编辑才会生效。同一个 key 的终态不会重放；正常完成持久写入会重新确认磁盘状态。处于 applying 或确定文件锁冲突且尚无文件副作用时返回可重试的 `RESOURCE_EXHAUSTED`。

配置文件须由当前 euid 所有，不能向组或其他用户开放，并使用 no-follow 打开；父目录本身必须是无符号链接及 `..` 的规范路径，由当前 euid 所有且不能由组或其他用户写入。保留已有 bootstrap pin 时更改其票据或端点，以及新旧 pin 重叠或暂态容量超出限制的替换，需要重启；无需放宽这些保护要求。停机等待在途写入和已摘除后端的清理结束，不启动新的配置激活；清理失败计入停机结果，未发布的结果返回 `RESULT_UNKNOWN`，重启不会自动重放该请求。

`control_socket` 保留原有请求和六个版本化只读 RPC 的权限，新增管理 RPC 仅在 `admin_socket` 提供。两个 socket 的版本化请求均要求 `id` 为 1..128 字节的字符串，`method` 不超过 64 字节，按 UTF-8 字节计量。同 euid 与单一配置公钥的组合不提供同主机进程间强隔离；旧 `member.sock` 的既有权限也保持不变。需要强隔离时应使用更强的操作系统隔离。持久请求 journal、强操作系统隔离和多主体能力尚未验收；管理 API 的实现范围和设计见[管理 API](adr/management-api.md)。

启用管理 socket 的 daemon 启动时必须打开持久请求日志；日志权限不安全、被另一进程锁定、内容损坏或网络及节点身份与原上下文不符时，daemon 拒绝启动。日志位于 `state_dir/management-requests/`，其中 `records.json` 保存请求记录，`lock` 用于独占访问。检查状态目录及日志目录、文件的所有者和权限，恢复当前运行用户所需的基本访问权限并保持目录仅所有者可访问、文件不对组或其他用户开放；排除另一进程重复占用，并使用该节点原有的状态目录和身份启动。损坏或上下文不符时保留日志和状态，先确认原因与恢复方式，不通过删除旧日志绕过去重。

若需要先恢复业务，可从成员配置中同时移除 `admin_socket`、`admin_public_key` 和已声明的 `admin_local_operator`，再按上文既有的 `member-daemon` 方式启动；恢复管理功能前仍需处理日志问题。此时 `control_socket` 保留既有权限和只读 RPC，不能作为新版管理 socket 使用。

本机和网络都可声明 `[[packet_acl]]`，两处各自校验：`rule` 为 32 位十六进制，`priority` 为无符号 32 位整数，`src` / `dst` 为 `"any"` 或无主机位的 CIDR。`proto` 支持 `"any"`、`"tcp"`、`"udp"`、`"icmp"`、`"icmpv6"`；两端明确指定 CIDR 时须同地址族，ICMP 协议也须与地址族相符。仅 TCP/UDP 可指定 `src_ports` / `dst_ports`：1–65535 的单个整数或 `"起始-结束"` 闭区间。`effect` 为 `"allow"` 或 `"deny"`；`valid_until` 省略时为 `"permanent"`。成员启动时将本机规则安装到节点；网络规则通过治理管理。

它不读取 stdin，关闭 stdin 不会退出；stdout 输出有界 JSON 事件，正常情况下看到 `ready` 即进入业务循环。stdout 只是日志与观测通道：读端关闭、管道断开或写满都不会让 `member-daemon` 退出，也不影响转发、命令执行和收尾；这类行直接丢弃，不重试，也不会延长或阻塞业务循环（既有的一次有界日志 writer 仍然存在）。`ready` 行本身也可能在这种情况下丢失，所以不要把 stdout 当作就绪或存活依据，判断进程状态与停止服务始终用控制 socket。查询和停止从另一个终端进行：

```bash
target/debug/bee control /absolute/device/control/member.sock '{"op":"status"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"statistics"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"config_status"}'
target/debug/bee control /absolute/device/control/member.sock '{"op":"stop"}'
```

`config_status` 要求该成员已启用治理管理面。签名治理、Service、Guest 与 Exposure 命令沿用同一分派和授权检查；控制通道不会把本地同用户身份转换成远端成员权限。一次调用只提交一条 JSON，结果中的 `command_error` 表示命令执行被拒绝，对应的退出码是 3，见[退出码](#退出码)。

`--policy FILE` 是给同一条入口的一份受保护 TOML 主机策略文件（0600、当前 euid 所有、`O_NOFOLLOW` 打开，并核对声明的接口与 namespace）；不接受 JSON、重复键或未知字段。不给 `--policy` 时使用生产默认的 `DirectPolicy`：任何单播目标都可配置，只受共享速率上限约束。`member-daemon-native` 是历史别名，接受同样的 `[--policy FILE] <config>`，也可以继续用旧的 `<config> <policy>` 位置写法。策略文件只能收窄、不能放宽 Cookie／Noise／READY 与逐跳认证；文件缺失是拒绝，不会静默回退到 `DirectPolicy`。`show`／`stats` 报告当前策略是 `direct` 还是 `file`，主机策略的能力状态是 `absent`／`open`／`closed`。

### Magic DNS

需要在成员自己的业务 namespace 内按节点 ID 查地址时，可以增加只含 `listen` 的 `[dns]` 表：

```toml
[dns]
listen = "127.0.0.1:5353"
```

它默认关闭，只适用于启用治理管理面、由 `member-daemon` 管理业务 namespace 的常驻成员。`member-host` 拒绝该字段，报 `HOST_MEMBER_CONFIG_FORBIDDEN_FIELD`；一次性 `member` 入口报 `DNS_REQUIRES_MEMBER_DAEMON`；未启用管理面时报 `DNS_REQUIRES_MANAGEMENT`。`listen` 必须是 loopback 地址且端口非零，否则报 `BAD_DNS_LISTEN`。监听在业务 namespace 内同时打开同一地址和端口的 UDP 与 TCP，只在启动时建立，修改该表需要重启生效。

域为 `bee`，TTL 30 秒。每个已有确认业务地址的成员按节点 ID 前 8 位和前 16 位十六进制前缀各发布一个名字，查询它得到该成员已确认的 A 与 AAAA；这些地址还有指向前 16 位名字的 PTR。查询前需要业务 namespace 的 `lo` 已启用、本机已安装 `dig`，且当前用户有进入该 namespace 的权限。`dig` 按自身的本地 resolver 配置处理搜索域、`ndots` 一类选项，产品不读取也不修改这份配置：

```bash
nsenter -t <business_pid> -n -- dig +short @127.0.0.1 -p 5353 <8位前缀>.bee A
nsenter -t <business_pid> -n -- dig +short @127.0.0.1 -p 5353 -x <节点业务地址>
```

它不发布服务名和别名，不做递归和转发；`bee` 之外的名称返回 `REFUSED`，未收录的名称返回 `NXDOMAIN`。回答只来自已确认的成员地址快照，成员视图暂不可用时为空，因此能查到名字只表示地址已进入这份视图，不表示对端已连通。

## 控制权限与结果

Socket 为 0600，服务端和客户端均检查实际 Unix peer uid；只允许当前 euid。已有路径一律拒绝，包括残留 socket，不会自动删除。正常退出只删除本进程记录的 socket 对象；同名替换文件保留。

最多同时处理 8 条连接，每条只接受一个换行结束的 JSON。输入上限 64 KiB，响应上限 256 KiB；普通请求的客户端和服务端分别使用覆盖 IO、排队和回复的 5 秒单调期限。`management.wait_commit` 使用单独的等待额度和较长期限。无自动重试。

命令提交后，如果连接中断、超时或结果无法完整交付，客户端报告 `CONTROL_RESULT_UNKNOWN`，即操作可能已经执行并落盘。查询实际状态再决定后续动作，不能直接重放变更。`config_queued` 仍只代表排队，`committed: false` 不表示治理已完成。

### 退出码

`control` 用退出码区分四种结果，JSON 协议本身不变：

| 退出码 | 含义 |
| --- | --- |
| 0 | 拿到结果，且不是 `command_error` |
| 3 | 拿到结果，内容是 `command_error`，即命令被明确拒绝 |
| 4 | 命令可能已经提交，但结果未知或未能交付 |
| 1 | 连接、socket 权限、命令格式等本地失败，命令没有提交 |

只有 3 是确定的拒绝；4 不能重试，先查询实际状态。`CONTROL_STOPPING` 也在 `command_error` 之列，停止过程中被拒绝的排队命令同样以 3 退出。

成功时 stdout 只有那一行 JSON 结果。结果已经拿到却写 stdout 失败（例如管道提前关闭）也以 4 退出，stderr 只给出 `CONTROL_RESULT_UNDELIVERED: <IO 原因>`，不重复结果内容；命令已经执行，只是没有交到调用方的 stdout。本地失败则以 `CONTROL_FAILED: <原因>` 写到 stderr，stdout 为空。

## 停止与恢复

`stop`、SIGINT、SIGTERM 均先停止接纳，再清理 Guest、Exposure、TCP transport、代理任务和持久化 worker。`stop` 仅在收尾成功后回复 `stopped`，收尾失败使进程非零退出；`stopped` 日志行写不出去只是少一条观测，不改变这个结果。停止回复交付之后若控制连接任务异常，进程仍非零退出，已发出的结果无法撤回。慢磁盘操作依赖内核返回，5 秒客户端期限不保证停止已经失败或完成。

`ready` 与 `stopped` 行同样是观测：进入业务循环之后 stdout 才断，进程继续运转，调用方用控制 socket 确认状态。一次性 `member`、`member-native` 与 Guest 入口相反，自己的主要响应和最终 flush 仍是交付条件，写失败即非零退出。

SIGKILL 无法优雅清理，可能留下 socket。确认原进程已经退出并核对该路径确属本实例后，由操作方删除残留；程序拒绝猜测和自动删除。状态文件按[运行、持久状态与恢复](operations.md)处理，不删除或回退序号和授权 floor。

另外的 `member` 入口（`member-native` 是它的历史别名）仍使用 stdin、1～900 秒期限，并拒绝 `control_socket`。

## 通道测速

```bash
bee bench fd42:6::1234
bee bench fd42:6::1234 --channel udp6 --json
```

目标可以是对端的 Bee 内网 IP 或完整 Node ID。默认逐条测量已就绪的通道；`--channel` 可筛选 `udp4`、`udp6`、`tcp4` 或 `tcp6`。筛选的是外层承载，与目标 IP 的地址族无关。若成员使用非默认控制 socket，通过 `--socket <path>` 指定。

测速复用成员现有的加密会话和 socket，无需另开监听，也不依赖 `ping` 或 `iperf3`。对端未协商测速能力时，命令返回 `BENCH_UNSUPPORTED`。受管网络暂不支持此命令，以免绕过内层 IP ACL。

RTT 是往返时间。每轮最多发送 1 MiB，分批连续发送，批次之间不按固定速率等待。结果分别报告发端投送速率、对端接收吞吐和未计入的块数。两端各自计时；短测结果不代表持续吞吐或链路峰值。中继结果中的承载和下一跳描述发端首跳；回程与之不同时，`reply` 描述本端观察到的入站末跳。

## 宿主 TUN 入口

`member-host [--policy FILE] HOST_CONFIG` 建普通宿主 TUN；`--policy` 语义与 `member-daemon` 相同，`member-host-native` 是同一入口的历史别名。入口需要完整的两份配置：宿主配置（管理员持有，0600）和它指向的成员配置。

宿主进程必须以 root（euid 0）启动，因为独占创建 TUN、在宿主命名空间添加地址和宿主路由都需要该特权（设备侧还需要 `/dev/net/tun` 与 `CAP_NET_ADMIN`）；随后它把实际协议子进程降权到配置指定的 `runtime_uid`／`runtime_gid`。非 root 启动在任何 TUN 创建前就被拒绝。

```bash
set -euo pipefail
cargo build -p bee-cli --locked
# 生产默认策略（DirectPolicy），宿主配置与成员配置分开持有
sudo target/debug/bee member-host /absolute/device/host.toml
# 再收窄到一份受保护的主机策略文件
sudo target/debug/bee member-host --policy /absolute/device/host.policy.toml /absolute/device/host.toml
```

成员配置沿用常驻入口的字段，不放业务命名空间字段。最小示例：

```toml
identity_file = "/absolute/device/identity"
ticket_file = "/absolute/device/device.ticket"
roots = ["<64位小写十六进制Authority公钥>"]
state_dir = "/absolute/device/state"
bind = ["10.203.0.1:47817"]
initialize = true
control_socket = "/absolute/device/control/member.sock"

[[bootstraps]]
ticket_file = "/absolute/home/home.ticket"
endpoints = ["10.203.0.2:47817"]
```

`identity_file`、`ticket_file`、`state_dir`、`control_socket` 必须是绝对路径；`roots`、`bind` 非空，`bootstraps` 可为空数组；首次创建状态用 `initialize: true`，恢复用 `false`。成员配置不允许出现 `duration_seconds`、`business_pid`、`business_inode` 或 `guest_bind`，后者由入口自己创建和管理。不带 `--policy FILE` 时 `guest_bind` 必须是 loopback 地址（`BAD_GUEST_BIND` / `SERVICE_GUEST_LOOPBACK_REQUIRED`）；非 loopback 监听只能由 `--policy FILE` 显式批准。

旧配置里的 `scope` 字段仍被接受，但只是向后兼容的标签：`"loopback"` 依然把每个 `bind` 与 bootstrap 地址约束在 loopback 上，`"isolated"`／`"native"` 被接受并忽略，其它拼写按 `BAD_MEMBER_SCOPE` 拒绝。它不选择运输、也不关闭 HopAuth。

宿主配置与成员配置分离：

```toml
member_config = "/absolute/device/node.toml"
runtime_uid = 1000
runtime_gid = 1000
tun_name = "bee0"
allowed_prefixes = ["172.29.0.0/16", "fd42:6::/32"]
```

- `member_config` 必须是绝对路径。
- `runtime_uid`／`runtime_gid` 不能为 0；协议子进程降权到该 uid/gid，清空补充组、能力集，并置 `no_new_privs`。校验数字身份和 IPC 凭据，不要求特定组名或初始 user namespace。
- `tun_name` 为 1～15 个 ASCII 字母、数字、`_` 或 `-`；已存在的普通接口或同名 TUN 一律拒绝，不会被改动。
- `allowed_prefixes` 为 1～16 个互不重叠的前缀，接受等价 IP 拼写，但不得含主机位，且必须落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内；`bee host-config` 的缺省值是成员 NodeIP 的两段派生空间 `172.29.0.0/16` 与 `fd42:6::/64`。
- `tun_gso` 为可选布尔值，`bee host-config` 默认不写该字段。缺省时自动协商 TCP GSO，内核不支持所需能力时在交接设备前回退到普通 TUN；其他错误仍使启动失败。显式 `true` 强制启用，协商失败时启动失败；显式 `false` 使用普通 TUN。只接受 TOML 布尔值，`null`、字符串或数字按 `HOST_CONFIG_JSON` 拒绝。启用时 TUN 带 `IFF_VNET_HDR`，读侧按 10 字节 `virtio_net_hdr` 解析，IPv4／IPv6 TCP 超大包由 `tun-rs` 分段后逐包检查和转发。写侧逐包前置 10 字节全零头；UDP 内层 offload、ECN 与 TUN GRO 暂不启用。运行中遇到无效头或未知帧会丢弃，不会切换设备格式。

可选的 `[[coexist]]` 由宿主助手在交接 TUN 前生效，不从成员配置或 IPC 读取。每个条目为 `allowed_prefixes` 的每个同族目的前缀各安装一条 `fwmark … to … prohibit` 规则。省略或设为 `coexist = []` 时，不读取也不修改内核规则表。例如 `bee host-config --coexist-tailscale /etc/bee/host.toml` 生成：

```toml
[[coexist]]
fwmark = "0x80000"
mask = "0xff0000"
priority = 5200
```

- 最多 8 个条目；`fwmark` 和 `mask` 接受无符号 32 位 TOML 整数或十进制／`0x` 十六进制字符串。`mask` 不得为 0，且 `fwmark` 在掩码之外不得置位。`priority` 为互不重复的 `1..=32765` 整数，不使用内核保留的 `0`、`32766`、`32767`。目的范围只来自 `allowed_prefixes`，不能单独指定。
- 可重复指定 `--coexist-fwmark MARK/MASK@PRIO`，也可和 Tailscale 预设一起使用。预设只匹配相应标记；自定义 `fwmark = 0` 也会匹配未标记流量。规则必须排在相关的路由查找之前才会生效，参见[部署指南](deployment.md#63-与-tailscale-共存)。
- 助手保留已存在的完全匹配规则，只添加缺失规则。所选优先级有其他规则时以 `HOST_COEXIST_RULE_CONFLICT` 拒绝启动；查询或添加失败也不会继续交接。退出时只撤销本实例确认添加成功的规则。不要在助手运行期间并发改动这些优先级；若检测到冲突，收尾会保留该优先级的规则并记录 `HOST_COEXIST_CLEANUP_FAILED`。强制终止或内核操作未能确认时，可能需要管理员核对残留规则。

启动按顺序校验宿主配置、成员配置、TUN 独占创建，任一失败都在创建 TUN 前返回 `HOST_CONFIG_JSON`、`HOST_CONFIG_MODE`、`HOST_MEMBER_CONFIG_PATH`、`HOST_RUNTIME_UID`、`HOST_TUN_NAME`、`HOST_PREFIX_SCOPE`、`HOST_PREFIX_OVERLAP` 或 `HOST_MEMBER_CONFIG_FORBIDDEN_FIELD` 等稳定标识。宿主上已有覆盖同一前缀的路由时以 `HOST_ROUTE_CONFLICT` fail-closed 拒绝。TUN 的 MTU 固定 1280，只安装业务地址和对端的宿主路由，不设默认路由。`ready` 事件给出实际 TUN 名、绑定和节点地址，不含业务命名空间字段。该入口仍运行在前台，收尾由 `stop`、SIGINT、SIGTERM 触发。宿主进程被 SIGKILL 时，TUN 随降权协议子进程退出由内核回收，控制 socket 与其它残留路径需按上节核对后处理。

## IP 桥接范围

正式成员的 TCP 继续接受 Service 权限检查。UDP 与 ICMP 按节点 L3 权限授权，受管网络仍检查成员、节点 ACL、地址归属和有效租约；没有 UDP 端口级 ACL，TCP Service 端口规则不限制同数字的 UDP 端口。往返通信需要双向节点 ACL。Guest 与 Exposure 的范围不变。

MTU 保持 1280。IPv4 仅接受无选项、未分片的基础头；IPv6 仅接受直接 TCP、UDP 或 ICMPv6，不遍历扩展头。ICMP 接受 echo、destination unreachable、time exceeded、parameter problem，以及 IPv6 packet too big。不接收 redirect、邻居发现或路由器公告。该范围还不能视作任意 IP 协议透传。

## 验证

普通回归覆盖真实 socket 的并发、权限、大小上限、慢连接、断开和停止行为，以及 CLI 退出码 0／3／4 与结果一致、stdout 写失败时的提示。业务验证需要 Linux user/network namespace、`/dev/net/tun`、`unshare`、`nsenter`、`ip`、`ping` 及 Python 3：

```bash
set -euo pipefail
cargo build -p bee-cli --features lab --locked
python3 -B scripts/member-daemon-check.py --run --binary target/debug/bee
```

脚本使用 `lab` 构建中的 `bee fixture` 创建全新测试身份，并创建自有 namespace，仅在这些 namespace 中设置地址与路由；验证实际认证路径、64 KiB TCP、双栈 1024B UDP 原样往返与 ping、持久化回复、并发 CLI 的 0／3 退出码、活动代理停止、受管成员查询、启动失败清理、三种正常停止、重启和 SIGKILL 残留负例，还包括 stdout 无读端时 daemon 不退出、仍能应答 `status` 并正常 `stop`。持久请求与停止并发时，分别记录回复交付和最终落盘，不从结果未知推断已经接纳或提交。它不修改宿主网络，也不代替跨网络或通用 IP 验证。不同 uid 的实际连接拒绝与主机策略文件的退役时机尚需相应执行环境；同 uid 的恶意进程不属于此控制通道的隔离边界。

宿主 TUN 入口另有自有命名空间检查，只在该脚本创建并回收的 mount/pid/net namespace 内配置 veth、地址和 TUN，不修改宿主路由或防火墙。`--run` 需要 root 以及 `unshare`、`nsenter`、`setpriv`、`mount`、`ip`、`ping`；`--self-test` 只用 mock 和临时目录，不需要 root。

```bash
set -euo pipefail
cargo build -p bee-cli --features lab --locked
python3 -B scripts/member-host-check.py --self-test
sudo python3 -B scripts/member-host-check.py --run \
  --binary target/debug/bee --binary-sha256 "$(sha256sum target/debug/bee | cut -d' ' -f1)"
```

不带 `--run` 时脚本不执行任何动作，`--self-test` 只跑钩子断言。`--run` 要求初始 user namespace 的 root 身份，校验二进制摘要后在自有命名空间内验证宿主配置拒绝、TUN 独占创建、协议子进程降权、双栈 TCP／UDP 与 ping、`stop`／SIGINT／SIGTERM 收尾及 SIGKILL 后的 TUN 回收，并保留残留 socket 作为异常结果。环境禁止非特权 ICMP 时，ping 用例记为 `blocked` 而不调整 sysctl，整轮状态为 PARTIAL。PASS 只表示自有命名空间内的权限与清理结果，不表示真实宿主上的公网验收。
