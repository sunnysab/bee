# 本地管理 API

本地控制协议为版本 2：Linux Unix socket 与 Windows 命名管道上使用有界长度帧承载 Protobuf RPC（不使用 gRPC）。成员配置见[成员本地控制](member-daemon.md#控制权限与结果)。此页描述各方法的逻辑参数与结果；传输与消息定义见 `crates/bee-control-protocol`，不提供远程管理、多个配置公钥、强同 UID 隔离、事件历史重放或 Guest 私钥导出。

升级时请同步更新本地控制客户端和成员服务。`local.status` 的可选字段 `ready`（编号 39）表示本地启动就绪，不表示路由已安装或应用已经连通。未报告该字段时应显示未知。旧客户端会拒绝包含未知字段的响应，即使双方帧版本相同，也不能据此判断服务已停止。管理查询 `node.status` 的 `ready` 仍使用编号 14。

Linux 和 Windows 上，`member status`、`member show`、`member stats`、`member bench`、`member stop` 和在线管理命令可以用 `--socket PATH` 直接连接，也可以用 `--instance NAME` 选择已启用的实例。两个选项互斥。使用管理身份时，注册实例必须配置 `admin_socket`。显式指定路径会跳过注册表。Windows 的 `member connectivity` 尚不提供。

未指定目标时，Linux 读取 `/etc/bee/networks.d`（root:root 0755、文件 0644），Windows 读取 `%ProgramData%\Bee\networks.d`（SYSTEM 和 Administrators 可写，普通登录用户只读），只启用一个实例时自动选中。多个实例同时启用时，可以在其中一个注册项写入 `default = true`；默认实例不唯一或存在无法读取、格式错误或重复网络的注册项时，自动选择报错。显式 `--instance` 不受其他无关注册项错误影响，但所选注册项无效或禁用时仍会报错。注册表不存在或不可读时不会猜测实例或套接字路径。

普通 socket 命令只读取公开注册项，不读取成员配置或票据。要使用自动选择或 `--instance`，注册项必须提供与成员配置的 `control_socket` 一致的 `member_socket` 绝对路径，例如 `/etc/bee/networks.d/office.toml`：

```toml
instance = "office"
name = "Office"
network = "0123456789ab"
member_config = "/etc/bee/member/office/member.toml"
member_socket = "/run/bee/office/member.sock"
# default = true
```

目录必须为 `root:root 0755`，注册文件必须为 `root:root 0644` 且不能是符号链接；只有受信管理员应维护这些路径。普通选择信任注册项中的路径，并不会验证成员配置或票据；完整注册表加载会检查配置、票据网络以及两个 socket 路径是否一致。既有注册项未填写 `member_socket` 时，普通选择会报错；管理员可补充该字段，或客户端用 `--socket` 显式指定。管理 socket 的选择仍需读取受保护的成员配置和票据，管理认证与授权要求不变。离线治理轮换不读取注册表。


## 连接与消息

- `member.sock`（实例路径 `/run/bee/<实例名>/member.sock`）在打包服务中为 `bee:bee`、权限 `0666`，父目录为 `0755`；任意本机用户可连接。版本 2 API 支持 `node.status`、`connectivity.status`、无作者参数的 `management.head`、`management.op_status`、`members.get`、`acl.evaluate` 六项公开读取。非服务 UID 通过成员 socket 只允许这些公开读取以及本地 `local.status`、`local.statistics`；`local.stop` 等其他本地控制仍只允许服务 UID（`bee`）或 root。
- `admin.sock`（由成员配置指定，权限 `0666`）可由任意本机用户连接，不比较调用者 UID，且需证明持有 `admin_public_key` 对应私钥。服务端先发送挑战帧（`Challenge`：6 字节网络标识和 32 字节 CSPRNG nonce，正文上限 128 字节）。客户端核对网络并用 Ed25519 签名 `"bee-admin-request-v2\0" || network[6] || nonce[32] || SHA-256(raw Request bytes)[32]`，再发送 `signature[64] || raw Request bytes` 的签名请求帧。服务端只验证收到的原始字节，验证通过后解码同一段字节，再检查当前治理权限；私钥不通过 socket，配置公钥签名不替代治理能力。使用管理 CLI 时 `--admin-key FILE` 选本地签名文件，`--socket PATH` 可覆盖默认地址。
- 线上的 `Request` / `Response` 是 `crates/bee-control-protocol/proto/bee/control/` 中按业务域定义的 Protobuf 消息；本页的 JSON 是方法参数和结果的逻辑表示，也是 CLI `--json` 的输出格式。Apiary 桌面控制 IPC 使用 Protobuf 二进制消息。请求 ID 为 1–128 UTF-8 字节，幂等键为 16–128 可打印 ASCII 字节；需要幂等的请求使用 `idempotency_key`。方法由 `Request.operation` 唯一分支标识，响应成功分支必须与方法和请求 ID 一致。解码在业务执行前拒绝未知字段、重复单值、冲突 `oneof`、错误线类型、非法长度、截断和超限输入。失败体保留 `code`、`reason`、`message`、`retryable` 和可选已知 `details`；超长响应替换为同 ID 的 `RESOURCE_EXHAUSTED` 错误，不截断消息。`code` 是稳定失败类别，`reason` 是具体业务原因或短码，`message` 是固定的人类可读补充说明，`retryable` 表示此次请求能否按原参数重试；`WAIT_TIMEOUT` 的 `details` 是当前操作状态，无法获取时为 `null`。客户端优先按 `reason` 匹配恢复提示，再按 `code` 分类。
- 每帧为 `length:u32_be || version:u8(=2) || kind:u8 || payload`；`length` 包含版本与种类，不含四字节长度自身。种类区分挑战、普通请求、签名请求、响应和事件；普通请求正文上限 64 KiB，响应与单个事件上限 256 KiB，签名请求上限为请求加 64 字节。种类或版本不匹配、长度不足、截断或超限时停止处理且不回显输入。普通连接一请求一响应，最多八个连接，普通期限 5 秒，`management.wait_commit` 期限 35 秒；订阅连接独立配额并最多保留 60 秒。定长标识符在 Protobuf 中为固定长度 `bytes`，JSON 边界用小写十六进制（少数既有数组字段保持数字数组）；秒与较大的序号按字段用规范十进制字符串（无前导零，零写 `"0"`）。
- 本页列出的 `bee admin` 命令可用 `--help` 查看完整参数，查询默认向 stdout 写入文本，脚本读取结构化结果时请显式指定 `--json`。退出码 `0` 表示结果已交付，`2` 为参数错误，`3` 为服务端明确拒绝，`4` 为结果未知或写结果无法交付，`5` 表示结果不完整，例如已经提交但尚未确认物化、缺少票据、rejoin 请求或完整的终态 bench 测量。其他本机错误为 `1`。
- `queued` 只表示受理。等待超时（`WAIT_TIMEOUT`）或观察失败（`WAIT_FAILED`）不表示操作被拒绝。未确认提交时退出 `4`，已确认提交但等待未完成时退出 `5`。JSON 保留 `op_id`、`query`、`wait_for`、`receipt` 和 `status`，不可用的回执或状态为 `null`。用原入口执行 `bee admin governance op-status <op_id>`，不要换键重发。`materialized` 只表示本机治理视图就绪。

## Rust 客户端

`bee` 库的 `Client` 是同步管理客户端：`Client::new(socket)` 连接成员或管理 socket，`Client::with_admin(key_file)` 加载管理认证身份，`Client::with_network(network)` 要求管理挑战网络与预期一致。节点状态、成员、治理、ACL、IPAM、服务、Guest、Exposure、Proxy、可观测性、测速和配置重载均通过强类型子接口访问；传输层只处理连接、期限与 v2 帧，协议层解码并核对响应 ID 和方法分支。错误响应解析为 `ClientError::Rejected { code, reason, message, details }`，恢复逻辑应优先按 `reason` 判断，再按 `code` 分类。分页查询对同一治理视图合并记录，视图变化或游标过期返回 `ClientError::ViewChanged`；写入结果无法确认时返回 `ClientError::WriteUnknown` 或带 `UncertainOperation` 的错误，应保留原幂等键和参数并用 `client.requests().get(original, key)` 查询，不能直接重放。

直接调用协议时，`Client::exchange_typed(operation, key)` 从 `Operation` 分支确定方法并返回对应的 `Outcome`。`requests().get(original, key)` 接收原写操作 `bee_control_protocol::proto::request::Operation` 和幂等键，返回 `proto::RequestResult`。`requests.get` 的 Protobuf 请求通过 `original` 分支指定原方法及其参数，客户端与节点须同步更新。配置补丁使用类型化的 `ConfigPatch`，与 `config.get`、`config.validate`、`config.reload` 的返回记录共用同一组模型。

成员本地控制通过 `client.local_control()` 提供 `status`、`statistics`、`stop`、`bench_start` 与 `bench_status` 类型化方法；`bee tools control` 保留为接收 JSON 信封、转换为 v2 请求并把响应还原为 JSON 的调试入口。直接连接 socket 的工具必须使用 v2 二进制帧与 `bee-control-protocol` 定义，不能发送逐行 JSON。

## 方法与作用域

记号 `page` 表示可选参数 `{cursor?,limit?}`，默认 50，范围 1–100；返回 `{items,next_cursor,view}`。每页重新授权，游标绑定网络、主体、方法、查询与视图（部分查询也绑定条目或窗口）。最多在同一进程内有效 60 秒；遇 `CURSOR_EXPIRED` 应重新查询，不拼接不同视图。分页按实际 Protobuf 编码长度计费（包含重复字段标签与长度、游标和视图），保留 224 KiB 条目预算，并在返回前按最长请求 ID 复核完整响应不超过 256 KiB；单项超限返回 `RESOURCE_EXHAUSTED`，不返回无法前进的空页。全网列表不按资源授权逐行过滤。以下权限未注明资源时均为全网权限。

| 方法 | 参数 | 使用 admin socket 所需权限及结果 |
| --- | --- | --- |
| `node.status` | `{peering_target?}` | `DELEGATE_ADMIN`；节点、网络、监听、业务地址、治理与物化就绪状态，以及治理容量与不可用原因（无 admin 身份时也可从 member socket 读到同一块，见[治理容量与不可用原因](#治理容量与不可用原因)） |
| `connectivity.status` | `{}` | `MANAGE_PEERING`；本机发现、Mapping、STUN 与 Punch 观察，不证明可达 |
| `management.head` | `{author_public?,capability_proof?}` | `DELEGATE_ADMIN`；本人查询可用当前有效的 `capability_proof`，返回 `next_author_seq`，不能查询他人的序号 |
| `management.self` | `{}` | `DELEGATE_ADMIN`；只返回调用方自己的身份与授权，无参数可扩大范围 |
| `management.op_status` | `{op_id}` | `DELEGATE_ADMIN`；本机对指定治理操作的认识，排队、持久提交和物化是不同事实 |
| `management.commits` | `page` | `DELEGATE_ADMIN`；本机保留的提交，不保证完整历史。`view.retained_from` 是保留窗口的第一条 `seq`：压缩后它大于 1，而 `items` 为空——据此区分「已压缩到 seq N」与「从未提交」 |
| `management.capabilities` | `page` | `DELEGATE_ADMIN`；能力授权、范围、有效性与撤销引用 |
| `management.connectivity_policies` | `page` | `MANAGE_PEERING`；节点的映射与 DHT 治理开关 |
| `members.get`、`members.list` | `{node}`；`page` | `MANAGE_MEMBERS`；分别读当前成员与配置表。`get` 无当前记录时 `NOT_FOUND` |
| `acl.rules`、`acl.evaluate` | `page`；`{subject,resource,target_node?}` | `MANAGE_ACL`；后者只需精确 resource，返回 `allow` / `deny` / `absent`，不代替连接或服务策略验证 |
| `ipam.pools` | `page` | `MANAGE_IP_POOLS`；治理池 |
| `ipam.claims`、`ipam.addresses` | `page` | `ALLOCATE_ADDRESSES`；分别读治理声明和本机地址视图，不代表全网状态或业务可用 |
| `guest.address_status` | `{guest_public?,cursor?,limit?}` | `ALLOCATE_ADDRESSES`；节点级 Guest 声明与**本机** IPAM 阶段，区分仅声明、已提交/提案、ACTIVE 生效；可按 32 字节 `guest_public` 过滤，不返回凭据或业务可达性 |
| `guest.allocate_address` | `{guest_public,pool}` | 管理员需全网 `ALLOCATE_ADDRESSES`，本机成员签名者需对所选 Guest 池资源有 `ALLOCATE_ADDRESSES`；为动态声明签发或续期当前节点级 Guest claim，返回 `pending`/`active`。无幂等 key，可重复调用查询准备结果；固定声明不接受分配 |
| `observability.statistics` | `{}` | `DELEGATE_ADMIN`；读本机已有遥测，不主动采样 |
| `observability.paths`、`observability.neighbors`、`observability.topology` | `page` | `DELEGATE_ADMIN`；本机已有路径、邻接及公告，不能替代远端观测 |
| `observability.routing` | `page` | `DELEGATE_ADMIN`；本机路由广告的运行时观察。与 `config.get` 的 `[routing]` 声明不同，这是解析结果：一次快照、`items` 恒为 1 项、不分页。`items[0].routing` 为 `null` 表示本机未启用路由广告 |
| `network.export` | `page` | `DELEGATE_ADMIN`、`MANAGE_MEMBERS`、`MANAGE_ACL`、`MANAGE_IP_POOLS`、`ALLOCATE_ADDRESSES`、`MANAGE_PEERING`；顺次拼接 `items[].toml`，得到治理声明，不是入网 profile |

### 节点状态与跨网目标提示

通过类型化客户端或 `bee tools control` 发送下面的逻辑请求；入口会将其转换为 v2 Protobuf 请求。可选参数 `peering_target` 只接受 IPv4 或 IPv6 地址字符串。查询使用本机当前运行状态，不向目标发包。

```json
{"v":1,"id":"route","method":"node.status","params":{"peering_target":"10.42.0.8"}}
```

当前实现保留该参数用于请求兼容，返回的 `result.peering.relations[]` 仍是本机全部跨网关系，不按目标过滤或推导单条路径。核对某条业务是否已选路，应查看关系状态中的 `ready_paths`、`selected_path`、`active_flows` 和转发计数，并用实际流/应用收发验证。

### 统一 Peering 关系状态

`result.peering.relations[]` 来自本机当前治理视图与运行状态，无统一关系时整个字段省略。每项包含 `relation`（32 字节关系 ID）、`remote_network`、`remote_root`、`generation`、`active`、`expires`、`discovery`、`dht`、`access`、`relay`、`resources`、`member_sessions`、`relation_sessions`、`privacy_member_sessions`、`forward_routes`、`ready_paths`、`active_flows`、`remote_members`、`peer_candidates`、`has_directory`、`local_member_credential`、`peer_access_credentials`、`selected_path`、`forwarded_frames`、`forwarded_bytes`、可选的 `target_delivered` 和 `missing[]`。四类用途各自报告 `approved`、`state`、`reason`、`version`、`expires`、`rules`；`state` 为 `approved`、`relation_revoked`、`relation_expired`、`relation_not_yet_active`、`policy_missing`、`policy_disabled` 或 `policy_expired`。`dht` 对象字段见下文。

`missing[]` 使用固定类别解释缺少的环节：`member_session` 表示没有已建立的关系成员或隐私内层成员会话，`path_unavailable` 表示路径控制器尚无就绪路径，`member_credential` 表示尚无有效本网成员凭据，`peer_access_credential` 表示尚无有效对端访问凭据；中继已批准但既无临时凭据会话也无提供方注册时同时报告 `privacy_relay_credential` 与 `relay_registration`。列表不会暴露远端真实成员、虚拟地址或提供者的临时身份映射。`selected_path` 只由活跃业务流或该关系路径发送字节形成，已建立会话本身不算已选路；`target_delivered` 没有远端回执时省略。`forwarded_frames` 与 `forwarded_bytes` 是本机成功检查并转发的计数，治理提交、`active` 或本地计数都不证明目标应用已经收包。

每项关系的 `dht` 对象报告关系 DHT 的配置与运行状态：`configured_mode`（发现策略已启用且有效时取其 DHT 权限，否则为 `off`）、`local_mode`（本机绑定模式，未绑定为 `off`）、`effective_mode`（两层交集及运行条件后的有效模式）、`blocked_reason`、`partial`、`fixed_endpoints`、`dht_candidates`、`service_candidates` 和 `confirmed_candidates`。`ipv4`、`ipv6` 各自报告 `socket`、`source`、`local`、`state`、`effective_mode`、`blocked_reason`、`retry_in_ms`、`bootstrap_ready`、`has_announce_proof`、`lookup_results`、`last_lookup_error`、`last_lookup_age_ms`、`last_announce_error`、`last_announce_age_ms`、`announced_external` 和 `announce_renewals`。模式值为 `off`、`lookup` 或 `announce`；`blocked_reason` 使用 `DHT_UNSUPPORTED`、`DHT_NATIVE_UNSUPPORTED`、`DHT_POLICY_DENIED`、`DHT_LOCAL_OFF`、`DHT_ISSUER_NOT_DELEGATED`、`DHT_SOCKET_UNAVAILABLE`、`DHT_KEY_*` 或 `DHT_WAN_UNVERIFIED` 等短码。候选计数只统计当前有效来源；`last_lookup_error` 与 `last_lookup_age_ms` 是最近一次查询的错误和距今毫秒数，`last_announce_error` 是最近公告错误，`announced_external` 为最近成功公告的外部 Mesh 地址，`announce_renewals` 为同一外部地址的续期次数。状态不包含关系发现密钥或完整 DHT 索引。

### 提交日志的保留窗口

`management.commits` 的 `view` 在通用五个键（`network`/`epoch`/`head_seq`/`head_id`/`digest`）之外多一个 `retained_from`：本机保留的第一条 `seq`（十进制字符串）。语义：

- 从未压缩过：`retained_from` 为 `"1"`，`items` 从 seq 1 开始。
- 压缩过：本机原生提交日志被清空，`retained_from` 是检查点 head 之后的第一条，`items` 可能为空。`retained_from - 1` 就是「已压缩到」的 `seq`。
- 它进入游标的视图绑定，所以压缩后旧游标必然返回 `CURSOR_EXPIRED`；按文档要求重读即可，不要拼接两轮的条目。

压缩只清本机日志与 image 预算，不释放 material 额度（见「治理容量与不可用原因」），也不影响检查点里已被压缩的治理事实。

### 路由观察

`observability.routing` 返回 `items[0].routing`，一次快照、不分页（`next_cursor` 恒为 `null`）。字段形状由 `crates/bee-node/src/service/runtime.rs` 的 `routing_view` 生成，与 `bee_node::routing::Observation` 同源：

```json
{
  "version": 1,
  "materialized": 1,
  "now_ms": 1500,
  "exit_node": "hex32 | null",
  "exit_allow_lan": false,
  "blocked_prefixes": ["10.0.0.0/8"],
  "candidates": [{ "prefix": "10.4.0.0/24", "group": "site", "advertiser": "hex32",
                   "mode": "exclusive|failover", "metric": 0, "masquerade": false, "sequence": 1 }],
  "routes": [{ "…同上": "…", "status": "active|conflict_suppressed", "standbys": ["hex32"] }],
  "conflicts": [{ "prefix": "10.4.0.0/24", "groups": ["site", "lab"] }],
  "expiries": [{ "prefix": "10.4.0.0/24", "group": "site", "advertiser": "hex32", "expires": 1800000030 }],
  "withdrawn": 0,
  "refused": { "signature": 0, "unauthorized": 0, "stale": 0, "versioned": 0, "expired": 0, "capacity": 0 }
}
```

`version` 是解析版本，`materialized` 是数据面已安装的版本；`materialized < version` 表示内核转发表尚未跟上。`refused` 的键是固定的六个拒绝原因，不含 peer 或前缀。该视图只读，不触发探测、不改路由，也不代表远端状态。修改 `[routing]` 仍需重启 `bee@office.service`（`config.reload` 对 `routing` 返回 `RESTART_REQUIRED`）。

### 成员行的派生字段

`members.get` 与 `members.list` 的每个 `member` 行带两个派生字段：

| 字段 | 值 |
| --- | --- |
| `resource` | `node_resource(node)` = `BLAKE3("mesh-node-resource-v1\0" ‖ node)[..16]`，即 `PutAclRule.resource` 要填的 16 字节资源 ID |
| `principal` | 恒为 `null` |

`resource` 由 NodeID 直接派生，永远可算。`principal` 则**无法**从成员声明派生：声明只存 `NodeID`，而 `NodeID = BLAKE3("mesh-node-id-v1\0" ‖ 公钥)` 是单向散列，拿不到公钥就算不出 `principal_id(公钥)`。因此授权表单里的主体仍需外部提供（CLI 的 `grant-capability` 输出，或用公钥自行计算），本机不会编造一个值。字段保留在响应里是为形状稳定。

### 成员资源用量

Linux 和 Windows 的 `bee member status --json` 与 `node.status` 均用 `node_id` 和 `network_id` 标识节点和网络。`node_ipv4`、`node_ipv6` 为已确认的本机业务地址，缺失时为 `null`。`management_ready` 表示治理视图可用，`address_forwarding_ready` 表示地址转发视图就绪。确认应用可达还需检查实际收发。

Rust 客户端的 `Client::status()` 返回完整 `NodeStatusResponse`，平台与管理面字段已强类型化。其中的 `node.resources` 对应 `ResourceUsage`，各字段是查询时的非负整数，进程重启后重新统计。

- `handshakes`、`sessions` 统计握手和会话，包含跨网会话。换钥时新旧两代会分别占用资源。`hop_epochs` 是成员间逐跳密钥代数。
- `paths`、`labels`、`path_metrics` 分别是路径表、标签表和路径指标的记录数。路径可能尚未就绪或正在退出，不能据此判断业务已恢复。
- `pending` 统计待确认的控制报文。`reassembly_groups` 和 `reassembly_reserved_bytes` 统计正在重组的组数及预留字节数。`retained_packet_bytes` 统计缓存报文占用的容量，包含重组预留，不能与其相加。

### 治理容量与不可用原因

`node.status.result.management` 是本机治理面的容量与终态，**不走 `authorized()`**：`node.status` 在 member socket 上可用，因此治理面冻结后仍能读到。字段形状：

```json
"management": {
  "enabled": true,
  "ready": false,
  "unavailable_reason": "capacity",
  "capacity": {
    "ops": 14364,
    "material_used": 4194012,
    "material_limit": 4194304,
    "image_used": 5673472,
    "image_limit": 8388564,
    "exhausted": "material",
    "table": null
  }
}
```

- `enabled`：本机是否配置了治理面（受管入网即配置）。状态文件打不开时仍为 `true`，但 `ready` 为 `false`、原因为 `corrupt`。
- `ready`：与顶层 `management_ready` 同源（写入者空闲、物化完成、状态未冻结）。
- `unavailable_reason`：`ok` / `busy` / `capacity` / `fork` / `corrupt` / `disabled`。
  - `busy` 是瞬时的（写入在途或有待物化的成员声明）；其余除 `ok` 外都是终态。
  - `capacity`：一条合法且已授权、已封签的记录不再放得下编码预算或某张有界表（成员、报文 ACL、地址声明、跨网防火墙等共用这一个原因）。**不可回滚**，重启无效，唯一恢复路径是换 epoch。
  - `fork`：根签名的记录或检查点与已提交历史冲突。
  - `corrupt`：配置了治理面但状态文件无法打开或解码（启动即失败，不会降级运行）。`disabled`：未配置治理面，或宿主撤下了写入者。
- `capacity`：四个数与写入闸门 `State::exhausted` 同源，前端自己算消耗条，不依赖后端推导的 op 上限。`material_used` 是闸门用的估算值（从最近一次压缩起，每条操作预留一行，覆盖已有记录时可能高估）；`image_used` 精确。`ops` 是已提交 op 数，`material_limit` / `image_limit` 是两个编码预算。
- `exhausted` / `table`：只在 `unavailable_reason` 为 `capacity` 时有值，说明是哪一项耗尽：`"material"`、`"image"`，或 `"table"` 加 `table` 里的表名（`members` 或 `claims`）。`exhausted` 为 `null` 表示重启后无法还原具体原因——`GOVL` 只存了 `MANAGEMENT_CAPACITY` 一个短码；`table` 只在 `exhausted` 为 `"table"` 时非空。

治理作者、委托授权与撤销、节点 ACL、地址池、访客策略、连接策略、路径策略与跨网批准共用治理编码预算。节点 ACL 按主体和资源查找，有效拒绝优先。

治理报文 ACL 按治理材料和存储镜像的字节预算计量。按源节点、目标节点和协议分组匹配，CIDR 和端口范围仍需在组内逐条核对。同优先级拒绝优先。

同网和跨网防火墙也共用上述字节预算。规则按跨网关系、发起方向、地址族、协议和目标端口分组。精确端口和端口范围同时命中时按优先级选择，同级拒绝优先。报文 ACL 和跨网防火墙规则到期或删除后不再匹配，历史仍占治理预算。

成员表最多容纳 256 个未删除的声明，过期后仍需显式移除才释放名额。移除历史保留在签名快照内。可以预先为未入网节点配置连接策略，只有有效成员才能使用。

普通成员地址按节点计数，IPv4 与 IPv6 共用一个名额，可用节点数与成员表上限一致（256）。访客另计，最多 32 个节点。IPAM 按地址域核算 512 KiB 预算，固定开销 80 字节，每条地址声明 255 字节，每条防止旧代重新生效的记录 130 字节。静态和自动固定地址从治理状态恢复，只占运行时预算，无需重复写盘。每个地址域最多预留 2055 条静态声明，实际可用数量还取决于动态声明和旧代记录。释放的静态预留只占治理历史空间。

成员移除不会自动释放其 `static` 或 `pinned` 地址预留；该地址仍阻止其他节点动态占用，并在原成员重新加入时继续有效。需要释放时，手工 `static` 预留可从声明文件移除或执行 `ipam release`，自动 `pinned` 预留执行 `bee admin ipam release`；释放后地址才可由其他成员重新申请。

扩容前须先升级所有副本。旧版 IPAM 合计最多 1024 条声明和旧代记录。旧版成员表会计入移除记录，连接策略最多 256 条。旧版普通成员地址最多同时覆盖 128 个节点。旧版报文 ACL 最多 256 条，跨网防火墙曾按全网或单个跨网关系限制 256 条，部分版本也计入已删除的规则。旧版分别限制 128 个作者、512 条授权和撤销、1024 条节点 ACL、路径策略和跨网批准、64 条访客策略及 16 个地址池。旧节点可能拒绝后续提交或无法恢复检查点。使用 `ALLOCATE_OWN_ADDRESS` 和 `pinned` 自动固定前须先升级所有节点，旧版本无法解析新增权限位或声明类型。

材料预算为 4 MiB，镜像使用 8 MiB 存储槽，扣除槽头后可用 8,388,564 字节。两者都必须留有空间。压缩会清除旧提交日志，按实际保留的事实行重新计算材料用量。每条操作的历史索引仍会保留。已进入 `capacity` 状态的节点不能再压缩，处理步骤见[运维](operations.md#治理日志容量与前向兼容)。

### 治理错误码

`INVALID_ARGUMENT` 只表示「参数本身不成立」。治理写入的语义化拒绝映射到更具体的顶层码，界面据此决定文案与是否可重试：

| 短码 | 顶层码 |
| --- | --- |
| `MANAGEMENT_CAPACITY`、`MANAGEMENT_STORE_CAPACITY`、`MANAGEMENT_ACTIVE_CAPACITY`、`MANAGEMENT_GUEST_CAPACITY`、`NETWORK_CONFIG_CAPACITY` | `RESOURCE_EXHAUSTED`。先核对具体容量和治理状态，已停写时重试无效 |
| `MANAGEMENT_NOT_ENABLED`、`MANAGEMENT_UNAVAILABLE`、`MANAGEMENT_VIEW_UNAVAILABLE` | `MANAGEMENT_UNAVAILABLE`，核对实例配置、治理停写原因和视图就绪状态 |
| `MANAGEMENT_MISSING_DEPS` | `MISSING_DEPENDENCY`，等待前置操作同步 |
| `MANAGEMENT_BAD_PROOF`、`MANAGEMENT_PROOF_REQUIRED`、`MANAGEMENT_EXPIRED_CAPABILITY`、`MANAGEMENT_REVOKED_CAPABILITY` | `PERMISSION_DENIED`，需要有效授权 |
| `PATH_POLICY_VERSION_CONFLICT`、`FIREWALL_RULE_VERSION_CONFLICT`、`PEERING_VERSION_CONFLICT`、`MANAGEMENT_RULE_REMOVED` | `CONFLICT`，重新查询目标及其版本后再提交 |
| `MANAGEMENT_OP_RESUBMITTED`、`MANAGEMENT_STALE_RULE_EXPECTED`、`MANAGEMENT_RULE_EXPECTED_NOT_PARENT`、`MANAGEMENT_NOT_ANCESTOR`、`MANAGEMENT_AUTHOR_EQUIVOCATION`、`MANAGEMENT_ROOT_EQUIVOCATION`、`MANAGEMENT_MEMBER_REMOVED`、`MANAGEMENT_CAPABILITY_REVOKED` | `CONFLICT`（目标版本已变或已失效） |
| `MANAGEMENT_SCOPE_ESCALATION`、`MANAGEMENT_MASK_ESCALATION`、`MANAGEMENT_TERM_ESCALATION`、`MANAGEMENT_PROOF_SUBJECT`、`MANAGEMENT_PROOF_DEPTH` | `PERMISSION_DENIED`（越权） |
| `MANAGEMENT_UNKNOWN_MEMBER` | `NOT_FOUND` |
| `MANAGEMENT_POOL_OVERLAP`、`MANAGEMENT_VIP_OVERLAP`、`MANAGEMENT_BAD_PREFIX` | `INVALID_ARGUMENT`（地址本身不成立） |

客户端按顶层 `code` 判断错误类别。`message` 提供固定短句或容量、标识符等错误的具体短码。授权不足时返回通用拒绝信息。管理员提交提案时，缺少委托证明会直接拒绝，只有已获授权但缺少前置操作时才可等待同步。

### 本机签名者与自身授权

`management.self {}` 返回调用方（`admin_public_key`）自己的身份与授权，不接受任何参数。它以 `DELEGATE_ADMIN` 授权，且只按调用方主体过滤——不存在能读取他人身份的入口，因此它不扩大暴露面。

```json
{
  "public": "hex32",
  "principal": "hex32",
  "root": false,
  "local_root": true,
  "next_author_seq": "12",
  "grants": [
    { "grant": "hex32", "mask": 64,
      "scope": { "kind": "network" },
      "not_before": "0", "expires": "18446744073709551615",
      "revoked_by": null, "active": true }
  ]
}
```

| 字段 | 含义 |
| --- | --- |
| `public` | 本机 admin 公钥，即 GUI 提交时 op 的 `author_public` 必须等于的值 |
| `principal` | `BLAKE3("mesh-principal-v1\0" ‖ public)`；治理授权的真正主体，与 NodeID 不同 |
| `root` | 该 admin 公钥是否等于治理根 `governance_public` |
| `local_root` | 本机节点是否持有根签名密钥（`config_root_local`）；与 `root` 独立 |
| `next_author_seq` | 该主体的下一个作者序号（与 `management.head {author_public}` 同源） |
| `grants[]` | 仅 `subject == principal` 的授权条目；`active` 是当前时刻有效性，不含 scope 覆盖判定 |

`root` 为假表示这把密钥只能提交其授权范围内的动作；界面据此提示「非治理根」而不是隐藏入口。`grants` 只含自有条目，因此不能用它枚举能力表——那需要 `management.capabilities`。

**取作者序号用 `management.self`，不要用 `management.head {author_public}`。** Apiary 把 `management.head` 固定在成员 socket 上（免认证直通），并在转发前本地拒绝 `author_public`/`capability_proof` 两个参数，所以经 Apiary 调用 `head {author_public}` 永远拿不到序号。`management.self` 对任何已认证 admin 都返回自己的 `next_author_seq`，覆盖同一用途，且不需要额外参数。

### 成员治理

`members.add`、`members.remove` 都接收 `{signed_op}`，分别只接受 `add_member`、`remove_member` 的签名操作。要求全网 `MANAGE_MEMBERS`，操作签名者必须是当前认证管理员，治理状态仍校验签名、能力证明及操作约束。两者均需幂等 key；新受理返回 `{op_id,state:"queued",committed:false}`，已有提交则返回与 `management.op_status` 相同的状态。写入成功不等于业务已生效。

`bee admin acl set-default --effect allow` 或 `--effect deny` 设置本网成员之间的默认访问策略，须有全网 `MANAGE_ACL` 权限。用 `bee admin governance head --json` 查看 `node_default`。旧网络尚未设置时为 `null`，按原签名历史计算权限。首次设置前核对原有效访问关系，必要时先补显式规则；升级全部成员后再提交，旧节点无法解析新操作。设置后互通组不再参与授权。

`bee admin acl evaluate SUBJECT node:DESTINATION` 查询两个节点之间的授权。RPC 必须同时提供 `target_node` 和对应的节点资源 ID。双方都必须是有效的数据成员。显式拒绝优先，其次是显式允许，最后才看网络默认值。单独查询资源 ID 只评估显式规则。默认允许不授予中继、跨网、服务或访客权限，也不绕过报文过滤。

`bee admin firewall set --members` 管理同网成员 IP 流量的有状态规则。`--members` 与跨网参数 `--context`、`--direction` 互斥；源和目的按连接发起方填写。示例只允许一个管理网段向机器人发起 TCP 连接：

```bash
bee admin firewall set --members --new-rule --source 10.99.0.0/24 \
  --destination 10.99.1.0/24 --protocol tcp --priority 100 --effect allow \
  --permanent --admin-key "$KEY" --socket "$ADMIN" --wait
```

启用前升级网络内所有成员，并确认两端具有双向节点授权。第一条成员防火墙规则生效后，未匹配的同网 IP 连接默认拒绝；规则全部过期仍默认拒绝，删除最后一条规则才停用。TCP、UDP 和 ICMP Echo 分别配置。合法回包沿用发起方向的规则；原有逐包 ACL 仍可拒绝回包。普通中继只转发密文，按会话认证的原始端点执行连接跟踪，不把中继节点当作发起方。规则变更可能中断现有连接。启用后无 IP 头的成员测速不可用，内核端点自动模式切回用户态；强制内核模式与此功能不兼容。

`bee admin firewall list` 中，同网规则的上下文为 6 字节网络 ID 后补 26 个零字节；它不授权跨网。管理员以 `bee admin firewall remove --members --rule ID --expected-op OP_ID` 删除指定版本的规则，需同样提供签名及管理参数。治理命令受理后，还须核对 `op-status`、各端同步版本和实际收发。

### 网络声明的预览与迁移

以下命令在 Linux 上运行。`ADMIN` 为本机管理入口，`KEY` 为有相应权限的管理身份。认证与治理签名使用同一身份时只传 `--admin-key`。委派签名另传 `--proof`，不能用成员身份代替治理根。导出目录必须不存在。

```bash
bee admin network export --socket "$ADMIN" --admin-key "$KEY" --split-dir desired
bee admin network plan desired/network.toml --socket "$ADMIN" --admin-key "$KEY" --json
```

`network.toml` 通过 `access_file = "access.toml"` 引用同目录策略。引用相对主文件解析，不递归包含。策略文件的 `network`、`epoch` 必须匹配；不要同时内联策略。单文件导出使用 `--output FILE`，与 `--split-dir` 互斥。保留导出的版本元数据，不要把管理员声明当成成员包分发。

`plan` 和 `apply` 各自读取当前治理视图，不会复用上一次预览。新版导出在主文件中用 `declaration_versions = true` 标明 `policy_versions` 也覆盖普通声明；即使导出时集合为空，也会检查之后新增的记录。拆分文件应成对编辑，不要混用不同批次的主文件和策略文件。

- 只核对文件中指定的 `node_default`、`dns_domain` 和列出的地址池。成员、节点名、服务名、别名、静态预留、访客地址、访客服务策略和连接策略分别按完整集合核对新增、修改和删除。只想改默认访问时，省略成员集合，其他人新增成员就不会阻止这次修改。
- ACL、逐包规则、路径、防火墙和跨网策略沿用各自的范围检查。完整范围检查所有受管键，增量只检查列出的键。`governance_root` 在版本表为空时仍标识导出来源。

版本冲突会在首次签署前返回 `NETWORK_CONFIG_STALE_POLICY`。旧节点导出缺少声明版本，或用旧导出管理普通声明时，可能返回 `NETWORK_CONFIG_INCOMPLETE_EXPORT`。请使用新版节点和 CLI 重新导出，合并预期修改后再预览，不要手工补标记或删除版本信息。逐项提交不是原子操作。

v0.6.6 的旧导出无法和没有版本信息的手写文件区分。优先从新版重新导出并合并修改。无版本文件仍可运行 `plan`；执行 `apply` 时必须加 `--expected-head HEX`，使用本次预览显示的治理头（JSON 的 `view.head_id`）。请核对所有删除、默认策略和权限变化，文件有修改时重新预览。该条件只核对治理头，不校验文件内容；预览后的任何治理提交都会使条件失效。新版声明也可指定该条件。

省略集合和对应的范围字段表示不管理，现有记录保持不变。单文件和拆分文件遵守相同规则。成员、名称与别名、ACL、逐包规则、`path_policies`、静态预留、访客地址、访客服务策略和连接策略按完整集合比较。即使数组非空，缺项也会撤销；例如 `packet_acl = []` 移除全部逐包规则。访客服务和连接策略只能关闭，地址池 `ip_pools` 只能新增或更新，缺项不删除。省略 `dns_domain` 或 `node_default` 不重置已有值。

防火墙和跨网策略各有独立的 `<集合名>_scope`，与集合写在同一个文件的顶层，放在第一张表之前。拆分时 `peering_relations` 和 `peering_relations_scope` 留在主文件，其余策略和范围移到策略文件。

- `firewall` 默认完整管理规则中出现的 `context`；`peering_access` 默认完整管理规则中出现的 `relation`。同一范围内未列出的规则会被删除。只想增改列出的规则时，显式写 `firewall_scope = "incremental"` 或 `peering_access_scope = "incremental"`。
- `peering_relations`、`peering_discovery`、`peering_resources`、`peering_relay` 默认增量更新。要单独停用，保留该项并写 `enabled = false`。停用关系会阻断该关系的全部用途，但不自动删除关联策略；重新启用前核对仍保留的授权。中继按关系和角色分别管理。
- 指定完整范围时，`firewall_scope` 填 context 数组，`peering_access_scope`、`peering_discovery_scope`、`peering_resources_scope`、`peering_relay_scope` 填关系 ID 数组。每个 ID 为 64 位十六进制，数组不能为空、不能重复，规则不得超出范围。比如在顶层写 `peering_access_scope = ["<关系 ID>"]`（替换为实际 ID），下一行写 `peering_access = []`，只清空该关系的访问规则。关系本身不接受 ID 数组。
- **导出使用 `"all"`，完整管理该集合的所有范围。** 例如 `firewall_scope = "all"` 配合 `firewall = []` 会删除所有 context 的防火墙规则；`peering_relations_scope = "all"` 时缺项会停用关系。若只编辑部分范围，先缩小范围，再删减规则。要放弃管理，集合和范围一起省略。以上六个集合的空数组必须同时指定 `"all"` 或有效的 ID 数组；只写范围不写集合也会报错。

编辑策略后重新运行 `plan`，核对 `summary.preview`、移除项及规则方向。若出现非预期的成员、地址或其他关系变更，停止并检查管理范围。核对无误后才执行：

```bash
bee admin network apply desired/network.toml --socket "$ADMIN" --admin-key "$KEY" --wait-materialized --json
```

中断时核对 `operations`、`interrupted_at` 和 `unexecuted`；已受理不等于已提交。用 `bee admin governance op-status "$OP_ID" --socket "$ADMIN" --admin-key "$KEY" --json` 查询原操作，确认后再规划剩余项。不要换键重发未知结果的写入。

离线迁移使用 `bee admin network migrate old.toml --output-dir desired`。它只写新目录，不改现场配置、治理记录或成员证明。切换前比较身份、地址和有效策略，并用上述 `plan` 检查差异。

`bee admin network apply` 逐项提交。从默认允许切换到默认拒绝时，先提交收紧访问的变更；从默认拒绝切换到默认允许时，先配置必要的拒绝规则。应用过程不是原子切换。检查已提交的操作和当前成员声明后再继续。声明文件中的 `ip_reservations` 只比较手工 `static` 记录：省略整个集合不释放地址。管理该集合时，先在预览中检查缺项导致的释放。运行时维护的地址不能作为静态预留回写。

网络声明还可包含 `[[guest_addresses]]` 节点级访客地址声明，每项字段为 `claim`（32 字节声明 ID）、`realm`、`pool`、`guest_public`（32 字节公钥）、可选 `guest_address`（固定地址，省略为动态）、`generation`（非零，更新同一 claim 时必须递增）和 `valid_until`（Unix 秒或 `permanent`）。管理该集合时，缺少已有声明会计划 `release_address`；固定地址需位于所选 Guest 池内，Guest 公钥对应的节点身份不能有成员历史。动态声明仍需由持有池分配权限的可信成员通过 `guest.allocate_address` 选址和续期；固定声明由各节点 IPAM 以 static claim 物化并参与统一冲突检查。声明本身不创建业务会话，也不代表地址已经 ACTIVE。

`bee admin member add|remove` 保留 `--signer`、委派 `--proof` 和 `--wait [--timeout MS]`；`member list` 仍读 `members.list`，不发送 key。

### 统一 Peering 关系与策略

`management.prepare_op` / `management.submit_op` 新增六种动作，均为网络级 `MANAGE_PEERING`，并沿用签名、能力证明、父依赖与幂等 key。更新或删除使用 `--expected-op` 指向当前操作 ID，且该 ID 必须出现在父操作中；首次创建使用 32 字节全零值。CLI 可以按同一治理视图推导关系、当前操作和版本。多条关系无法唯一确定时须指定 `--relation`。使用 `--enabled` 启用，`--disabled` 禁用；省略时保留当前状态，新建默认禁用。

| 动作 / CLI | 字段 |
| --- | --- |
| `put_peering_relation` / `put-relation` | `remote_network`、`remote_root`、`generation`、`not_before`、`expires`、`expected_op`、`enabled`；关系 ID 由双方网络与根派生，入口、地址和会话变化不改变它。`expires` 可用 Unix 秒或 `never` |
| `put_peering_discovery` / `put-discovery` | `relation`、`version`、`visibility`（`on-demand`、`list-allowed`、`shared-directory`）、`audience`、`targets`、`fields`（bit0 成员、bit1 服务、bit2 候选、bit3 转发）、`dht`（`off`、`lookup`、`announce`，必填）、`valid_until`、`expected_op`、`enabled` |
| `put_peering_access_rule` / `put-access` | `rule`、`relation`、`direction`（`local-to-remote`/`remote-to-local`）、`effect`、`subject`、`target`、可选源/目的 CIDR、`protocol`（0/1/6/17/58）、可选源/目的端口范围、`version`、`valid_until`、`expected_op` |
| `remove_peering_access_rule` / `remove-access` | `relation`、`rule`、`expected_op` |
| `put_peering_relay_policy` / `put-relay-policy` | `relation`、`role`（`borrow`/`provide`）、`version`、`members`、`providers`、最大通道/待建连接/队列字节/每秒字节、`valid_until`、`expected_op`、`enabled` |
| `put_peering_resources` / `put-resources` | `relation`、`version`、是否参与访问转发/中继转发、最大会话/通道/待建连接/队列字节/每秒字节、`valid_until`、`expected_op`、`enabled`。`access_forward` 控制是否替其他成员转发；策略启用时目标关闭该位仍可接收转发业务 |

选择器参数格式为 `node:HEX`、`group:N`、`group:N:future`、`all` 或 `all:future`。固定选择器只匹配明确身份；动态选择器按当前在籍成员或组匹配，`future` 明确表示未来加入该范围的成员也适用。隐私中继的 `provide` 策略只接受 `all:future` 成员范围，不保存借用者真实名单。四类策略与两种中继角色各自拥有版本和 `expected_op`，撤销其中一项不清除其余项；`put-relation --enabled` 以更高 `generation` 禁用整关系时保留历史事实。

`put-discovery` 的 DHT 权限属于整条发现策略，CLI 必须显式给出 `--dht off|lookup|announce`；更新时须重新提交完整的可见级别、受众、目标、字段掩码和有效期，不能只修改这一项。该动作在规范编码末尾增加 1 字节 DHT 模式，不兼容旧编码。

这些动作使用治理动作 tag 26–31；旧版本遇到未知 tag 会拒绝，提交前必须升级所有治理写入、同步、恢复和执行节点。节点状态投影在 `result.peering.relations[]`，没有关系时返回空的 `relations`。节点级 Guest 地址声明使用独立的治理动作 tag 32，见下文 Guest 小节；同样需要先升级所有治理写入、同步、恢复和执行节点。

### 能力授权与地址池

`bee admin governance grant-capability` 和 `revoke-capability` 使用现有 `management.prepare_op` / `management.submit_op`：前者编码 `grant_capability`，后者以 `--capability` 指定原授权的 OpId。两者沿用 `--signer`、`--admin-key`、`--socket`、委派签名的 `--proof OP_ID`、生成的幂等 key、`--wait [--timeout MS]`、`--wait-materialized [--timeout MS]` 和 `--json`。返回的 `op_id` 与 `committed` / `state` 表示提案状态；`--wait-materialized` 还会等待 `materialized` 生效标记，但业务交付仍需核对状态与端到端证据。撤销只允许治理根或满足范围、祖先约束的委派签名者。

`--subject` 是 32 字节 principal ID，即 BLAKE3(`mesh-principal-v1\0` || Ed25519 公钥)，不是 NodeID，也不是公钥。`--mask` 是权限位的十进制组合，详见 `grant-capability --help`；`ALLOCATE_ADDRESSES` 是 4，用于管理地址池预留、释放和访客地址；`ALLOCATE_OWN_ADDRESS` 是 128，只允许成员为自己申请动态成员地址。范围必须在 `--scope-network` 和 `--scope-resource`（16 字节资源 ID）中选一个。`--not-before` 和 `--expires` 是 Unix 秒，默认分别为当前时间和 `never`；委派授权不得超出 proof 的权限、范围和期限。

例如，在受管网络的管理 socket 所在主机，准备好治理根身份文件、目标成员公钥派生的 principal ID 和非零 16 字节池 ID；管理员身份必须与节点配置的管理公钥匹配。以下变量替换成实际值：

```bash
ADMIN=/secure/root.identity
PRINCIPAL=member-principal-id-hex
POOL=pool-id-hex
bee admin ipam set-pool --admin-key "$ADMIN" --pool "$POOL" --cidr 10.88.0.0/24 --kind member --lease-secs 3600 --wait
bee admin governance grant-capability --admin-key "$ADMIN" --principal "$PRINCIPAL" --mask 128 --scope-network --wait
bee admin ipam addresses --admin-key "$ADMIN" --json
```

上面的 `--mask 128` 只授予成员为自身申请动态地址的权限；需要管理静态预留或访客地址时再授予 `ALLOCATE_ADDRESSES`（4）。地址自动分配还要求目标是具备 data 权限的有效治理成员，以及运行节点具备相应条件；列表只反映本机地址视图。若管理 socket 使用其他路径，所有命令加 `--socket PATH`。需要撤销时，以授权结果的 `op_id` 执行 `bee admin governance revoke-capability --admin-key "$ADMIN" --capability "$GRANT_OP_ID" --wait`。

### 观测

`observability.nodes`（`bee admin observability nodes [--limit N] [--cursor TOKEN]`）需全网 `DELEGATE_ADMIN`，只读一页，不发送 key。`items` 按 NodeID 排序，包括本机 `source:"local"` 与当前活跃的远端治理成员 `source:"local_governance"`。本机行报告 `node_id,network,epoch,head_seq,head_id,digest,ready,business_materialized`；远端只给 NodeID、网络和该 `member` 声明，epoch、head、digest、ready 与业务物化字段均为 `null`。不探测远端，也不报告远端健康。

### Bench

两个方法都需 `admin_local_operator` 和全网 `MANAGE_PEERING`。测速在已验证的成员路径上发送有限诊断负载，不经内核 TUN。受管成员在收发时分别校验双方的有效成员资格、双向节点数据 ACL 和同一地址族的已确认成员地址。地址未确认时报 `BENCH_ADDRESS_UNCONFIRMED`。测速帧没有内层 IP 头；任一端启用了本地 IP 包过滤规则或有效的治理 IP 包过滤规则，该端拒绝测速（`BENCH_MANAGED_IP_POLICY_REQUIRED`）。

Windows 用户态成员可通过普通控制管道运行 `bee member bench --socket <PIPE> --channel udp4 --json <NODE_ID|IP>`。`<PIPE>` 使用成员配置中的 `control_socket`。待两端成员地址和路径准备就绪后再提交测速。

| 方法 | 参数及结果 |
| --- | --- |
| `node.bench_start` | `{target,channel?}`，需 key。`target` 是 32 字节 NodeID 或规范字面量 IP（经本机桥接解析为成员）；`channel` 可选 `udp4`、`udp6`、`tcp4`、`tcp6`，缺省选当前可用路径。已启动时返回 `{run_id,state:"started"}`。CLI：`bee admin bench start TARGET`。 |
| `node.bench_status` | `{run_id}`，4 字节非零小写十六进制；无 key。返回本机保留的 run 的 `{run_id,state,measurements}`，状态为 `running`、`completed` 或 `failed`；各路径只报告实际获得的发送、RTT、接收等指标。CLI：`bee admin bench status RUN_ID`。 |

### 统一跨网材料安装

`peering.install_access_credential` 和 `peering.install_revocation` 是带幂等 key 的本机管理写请求，均需要 `admin_local_operator` 和网络级 `MANAGE_PEERING`。参数分别为 `{credential}` 和 `{revocation}`，字段是原始 PAC1 或 PRV1 字节的标准 Base64 编码。访问凭据只接受关系远端网络根签发的 PAC1；撤销证明可来自关系远端根或本网根，前者约束对端签发材料，后者约束本网成员凭据，节点从已提交关系与治理视图取得信任根并校验签名、关系和网络，不接受请求指定的信任根。访问凭据成功返回 `{accepted:true}`；撤销证明成功返回 `{accepted:true,changed}`，`changed` 表示撤销水位是否推进。相同 key 重放返回原始结果，不同 key 重复提交同一撤销证明返回 `changed:false`。

Linux 和 Windows 均可通过上述管理请求在线安装，也可使用 `bee peering install-access-credential FILE [--key KEY]` 和 `bee peering install-revocation FILE [--key KEY]`，文件为原始二进制，支持 `--socket`、`--instance`、`--admin-key`，结果为 JSON。不指定 key 时客户端生成随机 key。访问凭据只保存在运行中的节点内存；重启后须用新 key 重新安装仍有效的凭据，重放旧 key 只返回原收据，不重新执行安装。撤销水位由节点持久化。

`peering.install_issuer_delegation`、`peering.set_bootstrap_endpoint`、`peering.remove_bootstrap_endpoint`、`peering.set_rendezvous_endpoint` 和 `peering.set_dht`也是需要幂等 key、`admin_local_operator` 和网络级 `MANAGE_PEERING` 的本机写请求。

- 委托：参数 `{delegation}` 为原始 PID1 委托的标准 Base64，节点验证本网治理根、已提交关系、有效期及受委托者是否为本节点。
- 固定入口：`set_bootstrap_endpoint` 参数 `{relation,socket,endpoint}`，其中 `relation` 是 32 字节关系 ID 的 64 位小写十六进制，`socket` 是本机 UDP 绑定索引的十进制字符串，`endpoint` 是 IPv4 `IP:port` 或 IPv6 `[IP]:port` 字面地址。`remove_bootstrap_endpoint` 使用相同参数，精确移除该固定声明并返回 `{accepted:true,changed}`，同一地址若仍有 DHT 或签发服务提示则保留。
- 会合：`set_rendezvous_endpoint` 在固定入口参数上增加 `{key}`（32 字节原始会合密钥的标准 Base64），用于在本网成员间派生不透明索引和加解密位置记录；密钥只保存在运行内存，不应交给提供者。
- 密钥路径：`set_dht` 的 `key_file` 必须是绝对路径；节点在运行调度时读取并校验该文件，失败时报告对应 `blocked_reason` 且不执行该关系 DHT。
- 关系 DHT：`set_dht` 参数 `{relation,ipv4_socket?,ipv6_socket?,mode,key_file?,key_generation?,bootstrap}`，`mode` 为 `off`、`lookup`、`announce`；`key_file` 是 32 字节原始关系发现密钥文件路径，`key_generation` 为规范十进制字符串，`bootstrap` 为至多 8 个 `host:port` 字符串。`lookup` 或 `announce` 需提供或沿用已有的密钥文件路径和非零代次；`off` 可省略两者并保留已有绑定。`bootstrap` 为空时沿用已有列表，从未配置时使用公共 Mainline 默认路由器。回执为 `{accepted:true,changed,durable,save_error?}`。`changed` 表示本机绑定是否变化，`accepted:true` 仅表示运行时已接受，只有 `durable:true` 才能确认保存成功。`durable:false` 时查看 `save_error`：`CONFIG_RUNTIME_ONLY` 表示仅在内存生效，`CONFIG_PERMISSION_DENIED` 表示权限不足，`CONFIG_WRITE_FAILED` 表示写入失败，`CONFIG_DIRECTORY_SYNC_FAILED` 表示文件已发布但目录同步失败。不要据此假定重启后仍能恢复本次设置。

委托、固定入口和会合端点成功返回 `{accepted:true}`；移除固定入口和设置关系 DHT 还会返回 `changed`，持久化结果须另看 `durable`。Linux 和 Windows 均提供 `bee peering install-issuer-delegation FILE [--key KEY]`（FILE 为原始二进制 PID1）、`set-bootstrap-endpoint`、`remove-bootstrap-endpoint`、`set-rendezvous-endpoint` 和 `set-dht`。关系 DHT 独立于成员自身的 DHT 配置。命令形式：

```bash
bee peering remove-bootstrap-endpoint --relation HEX --bind-socket N --endpoint ADDR [--key KEY]
bee peering set-dht --relation HEX [--ipv4-socket N] [--ipv6-socket M] --mode off|lookup|announce \
  [--key-file FILE] [--key-generation N] [--bootstrap HOST:PORT ...] [--key KEY]
```

`set-dht` 每次替换完整的出口集合，至少指定一族，不能重复使用同一索引。原 `socket` 字段已移除，外部管理客户端须同步升级。`--bootstrap` 可重复，最多 8 项。上述命令均支持管理连接选项 `--socket PATH`、`--instance`、`--admin-key`；`--bind-socket` 是数据面的 UDP 绑定索引，不是管理 socket。`set-bootstrap-endpoint` 为同一关系登记固定入口，单关系候选总数上限为 32，每轮目录查询最多发送 8 个入口；在签发服务节点配置的入口和会合材料会随认证 `PSR1` 响应下发给普通成员，普通成员收到后作为 60 秒有效的服务提示使用。委托、固定入口声明、关系 DHT 本地绑定、会合配置和管理员显式安装的访问凭据在保存成功时写入由 `management.state_file` 派生的 `peering-control` 文件（版本 4；Linux 权限 `0600`，Windows 要求目录和文件均使用受保护的私有 DACL）；其中关系 DHT 本地绑定只记录密钥文件路径和密钥代次，不记录密钥内容，文件也不保存 DHT 查询结果、签发服务返回地址或入口确认状态。旧格式须先[离线转换](peering.md#离线转换控制文件)，Windows 已有 v4 文件也须先核对权限。自动协商的短期 `PAC1` 不写盘，重启后按需重新申请。重启时委托、会合材料和显式安装的访问凭据只恢复仍通过当前治理关系、有效期、权限和撤销水位验证的条目，固定入口声明和关系 DHT 本地绑定按声明加载；活动会话与临时注册仍在运行内存中重新建立，旧 key 只回读收据。

### 票据

四个 `tickets.*` 方法都需全网 `MANAGE_MEMBERS`，`admit` 还需 `admin_local_operator`。票据用带标准填充的 Base64 传输原始 163 字节 `TCKT`。

| 方法 | 参数及结果 |
| --- | --- |
| `tickets.inspect` | `{ticket}`，无 key。返回 `{subject,network,revision,valid_from,expires,revoked,verified}`；`verified` 是对本机网络、Authority 集合、签名及当前时间的验证，不读取或更新接纳 floor。CLI：`bee admin tickets inspect FILE`，输入二进制 TCKT。 |
| `tickets.admit` | `{ticket,subject_proof}`，需 key。proof 是票据主体的 Ed25519 签名：`"bee-admin-ticket-admit-v1\0" \|\| receiving_node_id[32] \|\| SHA-256(ticket_bytes)[32]`，RPC 传 64 字节小写十六进制。接受当前治理成员的有效非撤销票据，更新本机接纳，返回 `{node,revision,state:"admitted_local"}`；不提交治理成员变更。CLI：`bee admin tickets admit FILE --subject-proof FILE`，proof 文件是 64 个原始签名字节。 |
| `tickets.issue`、`tickets.revoke` | `{authority_ref,claims}`，需 key。`authority_ref` 是所选 Authority 的 32 字节公钥。`claims` 含 `network,subject,revision,valid_from,expires`；network 是本机的 12 位小写十六进制网络标识，subject 是 32 字节公钥，后三项为十进制字符串，revision 非零、有效窗口覆盖当前时刻且不超过 3600 秒。`issue` 必须附布尔 `relay,data`；`revoke` 不得附这两项。返回 `{ticket,ticket_sha256,revision,state}`。这两个底层 API 均不提交治理动作；`tickets.revoke` 只签发并传播短期撤销票。 |

签发和撤销要求节点已配置受信的 `[admin_authority]`（`signer_file`，首次创建签发账本可显式设 `initialize = true`）。`issue` 不修改接纳 floor；`revoke` 发布时会更新本机接纳记录并传播。签发账本按主体记录 revision，不应把同一签发身份复制到多个独立签发节点。请求日志只存收据；同 key 回读只在票据还有效、账本仍持有该主体的相同正本时附带 `ticket`。`requests.get` 不返回正本。

`bee admin tickets revoke` 在上述票据字段外要求 `--signer FILE`（委派时另给 `--proof OP_ID`），并始终等待 `members.remove` 的 `RemoveMember` 持久提交，然后才调用 `tickets.revoke`。`--timeout MS` 控制等待时间；`--key` 用于票据请求。输出分别包含 `governance` 和 `ticket` 结果。等待超时或提交失败时不会发票；超时不证明治理未提交，应按返回的 OpId 查询。票据失败时输出已提交的治理结果及票据错误，并以非零状态退出；可通过底层 `tickets.revoke` API 单独重试，不要重新提交移除。治理根签名器在本机时可无需网络提交；否则需要能够联系治理根。`bee admin member remove` 仍只提交治理动作。成员可由后续 `members.add` 重新添加，但还需要有效的成员票据。

仍获授权的离线成员重新连接后，可通过治理同步获取别人的移除事实。被移除的节点若错过传播窗口，已更新的邻居会在发现时拒绝它，它不能经这些邻居建链并拉取自己的移除事实；它会继续尝试连接，但被已更新的成员拒绝，本机不会因此主动停止。要使它主动获知并退役，需要另行设计只允许拉取治理材料的受限同步入口及安全评审。

在线节点若收到自己的移除，治理视图更新后即会拒绝其业务访问和新的发现连接，原生成员授权检查也会失败；治理变更本身不调用票据撤销所用的完整成员退役清理，也不停止进程。通过票据快速通道收到自身撤销时，现有票据退役路径会执行清理。

### Rejoin

两个方法都需 `admin_local_operator` 和全网 `MANAGE_MEMBERS`，并带幂等 key。这里的活会话由运行中的节点持有，不是 [一次性 `bee member rejoin` 进程](member-rejoin.md)。

- `rejoin.prepare {checkpoint_id?}`：可指定当前 32 字节治理 `checkpoint_id`；服务端生成新身份并持有单一活会话，返回 `{rejoin_id,request,state:"prepared",requirements}`。`rejoin_id` 为 16 字节，`request` 是标准 Base64 的公开签名 `RJNQ`；`requirements` 含 `input_format:"RJNB"`、`max_package_bytes:48576`、`live_seconds:60` 和起始 `checkpoint_id`。同 key 可回读收据，只有原会话仍存活时附带 `request`。CLI：`bee admin rejoin prepare [--checkpoint-id HEX]`。
- `rejoin.import {rejoin_id,package}`：调用者须和准备者相同，传入仍存活的原会话 ID 和标准 Base64 的 `RJNB`；校验对请求的绑定、Authority 票据、治理快照与检查点。包原文至多 48,576 字节。成功返回 `{state:"published",owner,head:{seq,commit_id},directory}`，新状态独立发布在 `state_dir/rejoin-<rejoin_id>`，不切换当前运行身份。CLI：`bee admin rejoin import FILE --rejoin-id HEX`，FILE 是 `bee member rejoin issue` 输出的小写十六进制 RJNB 行。该签发命令读取小写十六进制 RJNQ 文件；先把 `prepare` 返回的 Base64 `request` 解码后转成单行十六进制。私钥不导出，会话不跨重启恢复。

### 请求查询

`requests.get {method,idempotency_key,params}` 仅查当前网络、认证管理员和原方法对应的请求日志；外层不带 key。`method` 必须是可带 key 的写方法，`params` 是原请求的完整 JSON 参数对象。查询按原方法重新授权；参数不符返回 `IDEMPOTENCY_CONFLICT`，可读日志中没有记录返回 `NOT_FOUND`，日志不可用不是未执行的证据。返回 `{state:"succeeded",result,op_id?}`、`{state:"failed",error}` 或 `{state:"unknown"}`；不会重放请求或重新装配票据和 rejoin 请求。CLI：`bee admin requests get --method METHOD --key KEY --params FILE`，FILE 只含参数对象，不含 RPC 信封。

### 服务

| 方法 | 参数及前置条件 |
| --- | --- |
| `services.list` | `page`；全网 `PUBLISH_SERVICES`；只列当前有效定义 |
| `services.candidates` | `{service,cursor?,limit?}`；精确服务 `PUBLISH_SERVICES`；候选含 `node,port,definition,instance`，不说明健康或连接权 |
| `services.definition_put` | `{definition}`，内含 `service,namespace,virtual_port,delegates,expires`；`delegates` 元素为 `{node,port}`，期限为 Unix 秒字符串。ID 按网络、本机公钥与 namespace 派生 |
| `services.instance_put` | `{instance}`，内含 `service,id,definition,target,target_port,weight`；`target` 必须是本机，weight 为 1 |
| `services.policy_put` | 接受且只接受 `{policy}`、`{guest_epoch}` 之一；两者内容均为 `resource_kind,resource_id,subject_kind,subject_id,action,direction,effect,parents,expires`。对应资源 kind 分别为 1（Service）、4（全网 GuestEpoch）；规范组合见[PolicyKey](protocol-encoding.md#服务与-guest-对象)。effect 是 `allow` / `deny` / `revoke`；父 ID 为最多 16 个严格升序非零 32 字节 ID，expires 为 Unix 秒字符串。CLI：`bee admin guest policy-put service|epoch FILE`，FILE 是该策略对象 JSON。 |
| `services.withdraw` | `{kind,target}`，kind 为 `definition` / `instance`，target 为 32 字节对象 ID；未知目标需全网权限，并在授权后返回 `NOT_FOUND` |

四个服务写方法需幂等 key。定义、实例和撤销要求管理员及本机成员签名者分别有对应 `PUBLISH_SERVICES`；策略要求管理员在对应范围同时有 `PUBLISH_SERVICES` 与 `MANAGE_ACL`：GuestEpoch 为全网范围，Service 为精确资源。本机成员签署 Service 的 `allow` 或 GuestEpoch 策略也需对应范围的 `MANAGE_ACL`。本机签名者始终需当前成员资格，所有权、版本和委派独立验证。`{object_id,state:"committed"}` 只证明健康的本机服务存储包含该记录，不是治理提交或对端已接收。服务策略没有专用读回；`acl.evaluate`、服务列表与候选均不能证明策略记录是否写入。

### Guest

Guest 网络接入只使用节点级 Guest 地址与精确数据包授权；管理 API 不提供 Guest 服务能力签发、代理控制、查询或导出接口。

- 通过 `management.prepare_op` / `management.submit_op` 提交 `set_guest_address`（动作 tag 32），签名者需在目标 Guest 池资源上持有 `ALLOCATE_ADDRESSES`；固定地址与动态声明都校验池类型、realm、非零 generation/有效期和无成员历史。CLI：`bee admin guest set-address --claim ID --pool ID --guest-public HEX [--address IP] [--generation N] [--valid-until SECS|permanent] --signer KEY --wait`；也可写入网络声明 TOML 后执行 `bee admin network plan/apply`。撤销用 `bee admin guest remove-address --claim ID` 或 `bee admin ipam release --claim ID`，两者都提交 `release_address`。
- 固定声明由每个节点在 IPAM 中物化为 static claim；动态声明只接受匹配当前治理声明及池 `ALLOCATE_ADDRESSES` 签发的节点级 Guest claim。`guest.allocate_address {guest_public,pool}` 由选定的受权成员调用（CLI：`bee admin guest allocate-address --guest-public HEX --pool ID`），以本地节点身份签发或续期动态 claim；返回 `{state:"pending"}` 表示本机已受理提案/尚未 ACTIVE，`active` 表示已有 ACTIVE 地址；管理写或声明变更在途时返回 `MANAGEMENT_COMMIT_BUSY`，可重试，不应把 `pending` 当成地址可用。
- `guest.address_status {guest_public?,cursor?,limit?}` 返回分页记录 `claim,realm,pool,guest_public,guest_address,generation,valid_until,op,phase,effective_address,expired`。`guest_address` 是声明值（固定地址或 `null`）；`phase` 和 `effective_address` 只反映本机当前已发布 IPAM 视图：无 claim 时为 `null`，`proposed/tentative/renumbering/conflict` 不代表生效，只有 `active` 且未过期、经当前治理授权时给出 `effective_address`。状态查询需全网 `ALLOCATE_ADDRESSES`，只读本机视图，不代表所有成员已同步或业务可用；Guest 运行侧没有导出全网状态的入口。CLI：`bee admin guest addresses [--guest-public HEX] [--limit N] [--cursor TOKEN]`。
- 节点级 `set_guest_address` 的地址授权证明使用 `mesh-guest-address-authority-v2` 域；历史已签 `GuestGrant`、`GuestConsent` 与 Guest 撤销记录只作为治理事实保留验签还原，不提供管理接口或任何连接、数据包授权，不能与节点级地址证明互换。`GuestEpoch` 与服务策略继续保留完整验签、网络声明往返与导入导出。
- Guest 网络接入的精确解析不是管理 RPC：由运行中的 Guest 进程 stdin 发送 `{"op":"resolve","name":"target.example","protocol":"tcp","source_port":49152,"destination_port":443,"family":4}`（`destination_port` 可写 `port`，协议/端口/family 缺省规则见 [Guest 运行时](guest-runtime.md)），只输出 `guest_resolved` 的单个 `target`、`public`、`address`、`candidate` 和 `expires`；未授权、不存在和不可见都返回 `available:false` 且地址/证明/候选为 `null`。管理 API 不提供 Guest 目录枚举、前缀展开、批量 resolve 或订阅整张目录的入口；`guest.address_status` 仍要求全网 `ALLOCATE_ADDRESSES` 且只读本机 IPAM 视图。Guest 侧最多 64 个 pending resolve、单次 10 秒/最多 4 次重试，Member 按来源限速并去重，证明最长 30 秒。

### 代理与 Exposure

| 方法 | 参数及效果 |
| --- | --- |
| `proxy.start` | `{service,ipv6}`；`ipv6` 为必填布尔，监听与后端由代理方案派生，不配置地址/路由；返回 `{service,listen,state:"started"}` |
| `proxy.stop` | `{service}`；移出运行表，交既有退役队列；已不在运行表也可返回 `stopped` |
| `proxy.status` | `{service}`；只读本机运行表与已发布定义，返回 `running`，有运行项时另含本地监听、后端及计数 |
| `exposure.lease` | `{lease}`，内含 `exposure_id,service_id,listen,sources,connection_limit,rate_bytes_per_second,policy_head,public_bind,expires`；listen 为 socket 文本，sources 为严格 CIDR 文本数组（不排序，不清主机位），public_bind 为布尔；持久保存声明，不打开监听 |
| `exposure.start`、`exposure.stop` | `{exposure}`；按现有租约选择并启停本机运行项，回复 `{exposure,state}`；已知却未运行的项可返回 `stopped` |
| `exposure.status` | `{exposure}`；只读运行表与验签的有效租约索引，返回对应 `service,running,listening`，运行项另给监听地址和计数 |

在已配置管理端点和管理员身份的实例上，使用 `bee admin proxy start --service ID [--ipv6]` 启动代理，使用 `bee admin proxy status --service ID` 查询，使用 `bee admin proxy stop --service ID` 停止。已有有效租约时，使用 `bee admin exposure start --exposure ID` 启动监听，查询和停止分别把 `start` 换成 `status` 和 `stop`。两类 ID 均输入 32 位十六进制字符串。启动命令不会创建服务定义或签发租约。

代理要求 `host` 模式，且宿主管理员已在本机配置服务 VIP。IPv4 将服务 ID 的最后两个字节作为 `198.18.0.0/16` 的主机部分，IPv6 将最后四个字节作为 `fd6e:6d36::/96` 的主机部分。启动前用 Linux `ip address show` 或 Windows `Get-NetIPAddress` 核对该地址，确认没有其他服务使用相同地址和端口。Bee 只绑定派生的地址，不安装或删除 VIP、路由，也不会回退到通配监听。系统拒绝绑定未分配地址时返回 `SERVICE_PROXY_VIP_UNAVAILABLE`，地址端口已占用时返回 `SERVICE_PROXY_ADDRESS_CONFLICT`。

服务和 Exposure ID 为 16 字节，policy_head 是 32 字节；expires 为 Unix 秒字符串。要求目标服务的精确 `PUBLISH_SERVICES`，Exposure 从已验证租约确定唯一服务，不按 ExposureID 授权；未知、过期、撤销或歧义返回 `PERMISSION_DENIED`。`exposure.lease` / `start` 另外检查本机成员签名者的对应权限，且要求静态 `exposure_enabled = true`；停止不受该开关限制。所有启停和保存租约均需幂等 key。启停只改本机运行表，不生成签名对象或服务序号。`started`、`running`、`listening` 不是端到端可用承诺，`stopped` 不证明端口已释放。代理监听地址随计划变化时须显式停止再启动；回读旧成功不重开监听。

## 热重载

| 方法 | 参数 | 行为 |
| --- | --- | --- |
| `config.get` | `{}` | 读当前声明、generation 与有效状态；受保护路径脱敏 |
| `config.validate` | `{base_generation,patch}` | 验证 patch，不写文件 |
| `config.reload` | `{base_generation,patch,durable?}`，需幂等 key | 默认更新运行期；`durable: true` 请求持久写入 |
| `config.reload_status` | `{reload_id}` | 查询此次重载与后端激活状态 |

这四项都需 `admin_local_operator` 和全网 `MANAGE_PEERING`；读配置、读重载状态或修改 `packet_acl` 还需全网 `MANAGE_ACL`。`base_generation` 为规范十进制字符串。两个平台均可修改 `bootstraps`、`connectivity.stun`、`connectivity.mapping`、`connectivity.dht`（仅 `mode` / `bootstrap`）及 `connectivity.seeds`（受保护种子文件或该文件中的子集）。Linux 还支持 `packet_acl`、`guest_publications`、`path_policy`、专用中继的 `kernel_relay` 和[已配置端点](member-daemon.md#端点在线切换)的 `kernel_endpoint`。Windows 对这些 Linux 专用热更新字段返回 `RESTART_REQUIRED`，这不表示 Windows 启动配置一定支持该字段。其余不可热更新的字段也需要重启。保留 pin 时更改其票据或端点、替换超出暂态容量时也需要重启。

运行时按 `base_generation` 检查并发修改。持久更新会核对磁盘原文，外部编辑不会自动应用。Windows 通过同目录 `.bee-config.lock` 串行化协作写入；未使用该锁的编辑器仍可能在最后一次核对与替换之间写入，导致外部改动被覆盖。请勿同时手工编辑配置和提交持久更新。

显式请求 `kernel_relay = true` 或 `kernel_endpoint = true` 时，`config.validate` 和 `config.reload` 会先检查内核能力。检查被拒绝时不改变配置代次或当前后端。`error.message` 给出[具体原因和恢复条件](operations.md#数据面回退与恢复)对应的标识符。未找到模块或能力不足时 `error.code` 为 `UNSUPPORTED`，查询权限不足为 `PERMISSION_DENIED`，查询超时为 `MANAGEMENT_UNAVAILABLE`。选择 `"auto"` 时，这些原因通过对应角色的 `fallback_reason` 返回。

写文件和同步在后台执行。`applying` 时声明可能仍是旧配置；返回顶层 `durable` 只说明该 patch 文件写入并确认目录同步，`effective.durable` 才表示整份有效配置与磁盘一致并已经激活。临时 overlay 不随别的持久 patch 写入文件。Windows 在受保护目录内核对原文件、刷新暂存文件并同卷替换，但不能确认目录项的断电持久性。因此，即使替换成功，`--durable` 也会返回 `durable:false` 和 `CONFIG_DIRECTORY_SYNC_FAILED`，CLI 退出码为 5。不要把这个结果当作文件未改变。目录同步或后端激活失败时文件可能已变更；对照 `config.reload_status` 与实际文件再修正，重启会读盘。后端失败不自动恢复旧允许或重试，`degraded` 可能来自其他尚未恢复的组件。

### 成员发现密钥轮换

Linux 和 Windows 的 `connectivity.dht_secret_rotate` 要求启用 `connectivity-dht`、本机操作员权限、全网 `MANAGE_PEERING` 和幂等 key。`overlap_ms` 默认为 0，最大为 600000，指定旧密钥在当前进程内的重叠窗口。`queued` 仅表示请求已入队，不表示工作线程已替换本机记录，也不会向其他成员分发新密钥。每个地址族的工作线程按各自的控制队列顺序处理轮换。两个地址族共享记录锁，但切换来源时不保证跨队列的受理顺序。处理时若后端未就绪或轮换失败，不自动重试。节点在后续轮询或清理时汇总失败次数。只有编译并启用遥测采集时，`discovery_rotation_failures_total` 才累计这次汇总；关闭采集期间已消费的失败不会补记。单独等待停机完成不保证统计已更新，该指标不能作为单次轮换的持久回执。Windows 要求受保护的本地 NTFS 目录和支持按句柄替换的文件系统；替换后若无法确认新记录身份，不继续使用旧记录。不要把排队回执当成轮换成功的依据。

### 本地运行期连通性

下列快捷写入要求 `admin_local_operator`、全网 `MANAGE_PEERING`、对应编译功能和幂等 key；只改本机运行期 overlay，不写配置文件，不替代 `bee admin connectivity list|set` 所操作的治理策略。

| 方法 | 参数及 CLI |
| --- | --- |
| `connectivity.mapping_set` | `{enabled,base_generation?,local_addr?,gateway_addr?,interface?}`。启用时要求三个地址/接口参数；禁用时都不传。`bee admin connectivity mapping-set --enabled true\|false [--local-addr IP --gateway-addr IP --interface NAME] [--base-generation N]`。 |
| `connectivity.dht_set` | `{mode,bootstrap,base_generation?}`。`mode` 为 `off`、`lookup`、`announce`；`bootstrap` 为至多八个 `host:port` 字符串（单播 IPv4 地址或可解析到 IPv4 的主机名）。`bee admin connectivity dht-set --mode MODE [--base-generation N] [BOOTSTRAP ...]`，省略地址传空数组。 |
| `connectivity.seeds_replace` | `{seeds,base_generation}`。`seeds` 为 1–4 项非零、严格升序的 32 字节 NodeID，仅选择现有受保护种子文件里已经钉住的条目，不接收路径、票据或端点；要求已配置且未关闭 DHT。`bee admin connectivity seeds-replace --base-generation N NODE_ID ...`。 |

`base_generation` 用十进制字符串；省略时由服务端使用执行时的配置代次。三项均返回热重载结果，含 `reload_id,generation,changes,durable,state,effective`；`applying` 与 `degraded` 不表示后端已激活，使用 `config.reload_status` 查询。

## 幂等写入与审计

每个写操作供调用方生成 16–128 个可打印 ASCII 字符作为 key。同网络、主体和方法的同 key 相同参数只回读已确认结果，不再执行；参数差异返回 `IDEMPOTENCY_CONFLICT`。受保护的 `state_dir/management-requests/records.json` 先同步 intent，再执行，已知 outcome 同步后回执。Linux 能读取旧版 JSON 回执，Windows 不接受旧版 JSON 回执；新记录使用规范化的 Protobuf 操作摘要和移除敏感字段的 Protobuf 回执，旧版节点不能读取新记录。断开不取消已受理操作；重启不会重放未终结 intent，返回 `RESULT_UNKNOWN`。回读重新认证授权。日志最多 4096 项、10 MiB，终态保留 24 小时，未终结不逐出；同时间只处理一项带 key 的写。容量、暂态与可否复用 key 按 `retryable` 和可观察结果判定。结果未知时先核实资源、声明或监听，不能换 key 盲重试。

重新入网时，若身份文件已发布但目录同步未确认，服务返回 `REJOIN_PUBLISH_UNCERTAIN`。CLI 以退出码 `4` 结束。请按[重新入网说明](member-rejoin.md)在原绝对路径核对现有状态，不要重新初始化。

非治理写命令可用 `--key KEY` 指定原 key；省略时 CLI 生成 32 位十六进制 key。这些写不是治理提案，不使用 `--signer`、`--proof` 或 `--wait`；签名或证明按各 RPC 要求提供。所有只读命令均不产生信封幂等 key。

静态 `admin_audit = true` 启用 keyed 写审计，需要管理端点。Linux 的 `admin_audit_dir` 默认是 `/var/log/bee/management-audit`，审计目录 0700，日志和锁 0600，不能跟随符号链接。Windows 默认使用 `state_dir/management-audit`，要求本地受保护目录和私有 DACL。显式目录须使用规范绝对路径，父目录必须预先存在并受保护。`admin_audit_rotate_segments` 可选 2–8（含活动段）；每段 ≤16 MiB，轮转不删除、不覆盖，达到总容量拒绝新的审计写。启动校验网络、节点、段头、序号、结构和尾部；已有目录里的日志缺失或损坏会拒绝启动，不补建、不截断。应和节点状态整套保存。

Linux 和 Windows 都用 `admin_socket` 和 `admin_public_key` 配置管理端点，两项必须同时提供。Windows 旧配置中的 `admin_public` 须改名为 `admin_public_key`。`admin_local_operator` 默认关闭；显式设为 `true` 也不能替代签名验证和治理授权。

Windows 支持 `management.submit_op`、`members.add`、`members.remove` 和 `node.disconnect`。

Windows 上，`node.stop` 同时要求本机操作员权限和全网 `MANAGE_PEERING`。治理状态不可用时，Windows 不适用 Linux 的紧急停机例外。

- 写入请求意图失败时，服务返回 `INTERNAL` 或 `RESOURCE_EXHAUSTED`，该请求尚未交给运行时执行。
- 运行时接手后，只有关闭节点、释放宿主设备（如有）并持久化审计终态（如已启用）和请求终态后，才能确认停机成功。关闭失败或无法确认终态落盘时，服务返回 `RESULT_UNKNOWN`。若管道连接先超时，客户端可能收不到回执，不能据此断定停机未执行。

显式授予本机操作员权限且具有全网 `MANAGE_PEERING` 的管理员还可发起测速和 STUN 探测、安装跨网访问凭据、签发者委派及撤销证明、增删固定引导端点和设置会合端点。可用 `requests.get` 核对原请求，查询时重新检查权限。首次创建请求日志时若中断，已有目录缺失 `records.json` 会报 `REQUEST_JOURNAL_MISSING`。审计轮换期间若中断，缺少活动段 `audit.ndjson` 或段头损坏会报 `MANAGEMENT_AUDIT_MISSING` 或 `MANAGEMENT_AUDIT_CORRUPT`。这些情况都会阻止启动。保留现场，核对同一节点的完整状态和日志，从一致的副本恢复。不要清空目录、把暂存文件当成正式记录或重发结果未知的操作。

记录不含参数、签名和凭证；通过准入的新 keyed 请求先持久化 `attempt`，再记已知 `succeeded`、`failed`、`cancelled` 或 `unknown`，审计终态先于请求日志 outcome。`succeeded` 不等同结果送达或物化，只有 `cancelled` 证明没有交给 owner；缺终态不能断言未执行。`audit.list {cursor?,limit?,after_seq?}` 需全网 `DELEGATE_ADMIN`，只读本机最近持久化的 4096 条内存摘要。`after_seq` 是排他下界的规范十进制字符串；早于窗口返回 `CURSOR_EXPIRED`，关闭审计返回 `UNSUPPORTED`，审计不可读不以空窗口冒充正常。

如果日志出现 `MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED`，表示终态未能确认写入。请检查审计目录的容量、权限和存储错误，再用原幂等键核对请求结果与实际资源状态。不能仅根据审计记录缺失判断操作失败。

## 提交事件

`events.subscribe {"event":"commit_persisted"}` 需全网 `DELEGATE_ADMIN`，不用 key，只在 admin socket。首帧用普通响应信封，`result` 为 `{event:"subscribed",network,epoch,head_seq,head_id}`；后续帧为顶层 `{v,id,event:"commit_persisted",network,epoch,seq,commit_id}`，seq 从 head 下一条连续递增。客户端保持连接、不再发送数据，也不半关闭写侧。两条独立订阅槽，最长 60 秒，每帧最多 5 秒；停止、超时或连接错误可以只看到 EOF。

每次发放重新鉴权；撤权切断订阅，epoch 改变、对应记录不可得或落后超过八条提交返回 `CURSOR_EXPIRED`。事件只证明本机持久提交，不表示路由或应用物化。重连从当前 head 开始，不补旧事件；需要对账时查询 `management.commits`。
