# 管理 API：认证、结构化操作与运行时重配置

**Status: Proposed; Phase 1 partially implemented (selected read-only RPCs and CLI commands).**

当前实现仅支持本地同 UID 控制 socket 上的 `node.status`、`connectivity.status`、`management.head`、`management.op_status`、`members.get` 和 `acl.evaluate` JSON-RPC 请求；其他 RPC 方法返回 `UNSUPPORTED`。CLI 支持 `node status`、`network status`、`mgmt head`、`mgmt op-status` 和 `acl evaluate`。此入口沿用现有 socket 权限，不提供独立 principal 认证、RBAC 或管理员隔离。独立 `admin.sock`、请求 journal、签名治理操作、热重载、等待提交和其余 typed CLI 均未实现；不能将此有限入口视为 Phase 1 验收完成。

## 背景与范围

需求是完备的管理 API；除上述有限的只读入口外，本文仍是设计，不声明其余入口、配置字段或协议已实现。现有行为以源码和现行文档为准，本文中的 `v1`、端点、限制和状态机都是拟议契约。与 [治理](governance.md)、[配置编码](management-config-encoding.md)、[同步和存储](management-sync-storage.md)、[连通性契约](connectivity-contracts.md)、[服务与 Guest](service-and-guest.md)、[IPAM](ipam.md)、[纯 TCP](raw-tcp-transport.md)、[常驻成员与本地控制](../member-daemon.md)共同阅读。仓库目前没有 `docs/adr/member-daemon-control.md`；本设计链接实际存在的成员控制文档，不创建悬空链接。

### 现状与缺口

* `member.sock` 是同 euid 的 0600 Unix socket，一连接一条 JSON 行，8 并发、输入 64 KiB、输出 256 KiB、5 秒期限。`service/runtime.rs` 的 29 个操作是 `status`, `statistics`, `config_submit`, `config_status`, `stun`, `stun_status`, `disconnect`, `definition`, `instance`, `policy`, `candidates`, `proxy`, `stop_proxy`, `proxy_status`, `guest_resource`, `guest_grant`, `guest_bundle`, `guest_status`, `exposure_lease`, `withdraw`, `revoke`, `expose`, `exposure_status`, `stop_exposure`, `stop`, `bench_start`, `bench_status`, `dht_secret_rotate`, `dht_seeds_refresh`。它不是独立管理员认证或远程管理边界；同 UID 恶意进程不在其隔离范围。
* `management::Plane` 支持有界提案队列、根确认链、持久化先于发布和反熵；`submit_config` 成功只意味着排队，不是提交。`management::State` 有 13 种 Action、7 个稳定能力位，`M8O1`/`M8C1` 是固定二进制签名对象；tag 11 由连通性契约补充，tag 12/13 定义包过滤规则。
* `config_submit` 和 `definition`、`instance`、`policy`、`guest_grant`、`exposure_lease` 依赖原始 hex；没有完整 typed 管理界面。成员 TOML 配置（`member.toml`）主要在启动时读取并校验，无通用安全热重载；现有状态/统计有截断而不是稳定分页。没有持久审计日志、订阅事件流、通用远程控制面或等待本地提交的 read-your-writes 原语。断线后结果可能未知；管理员既非一定是成员，也不应被同 UID 自动提升为治理根。
* 当前成员配置（`member_config.rs`）已采用受保护的 TOML（`member.toml`，通过 `toml_edit` 解析与带中文注释渲染，不再接受 JSON 配置文件）。本设计要求管理 API 的配置读写与增量变更保持 TOML 注释往返和既有安全校验；现有本地命令与 `member.sock` 兼容保留，迁移不允许扩大其权限。

## 决策：架构与边界

```text
 local operator ── peer credentials + principal proof ── admin.sock ─┐
 remote operator ── optional mTLS / reviewed mesh gateway ──────────┤
    typed API / auth / limits / audit ── bounded owner commands ────┤
                         member owner ── Plane / service / connectivity
 lifecycle client ── member.sock (existing same-UID semantics) ─────┘
 privileged host helper ── existing private IPC / TUN / routes
```

`member.sock` 及 host helper 仍负责本地生命周期和数据面，保留既有安全及关闭契约；管理 socket 是独立路径、权限、监听器和请求队列，不能让 API 直接取得 TUN、任意文件或 host IPC。owner 串行执行命令，协议维护不等待客户端或慢输出。迁移期间旧 socket 仍可执行其现有命令，因而不能声称新 RBAC 隔离同 UID 进程；部署若需要此隔离，必须把旧 socket 和 runtime UID 放入更强的操作系统隔离，或经另行评审限制旧入口，不能仅隐藏路径。

默认仅本地 Unix `admin.sock`；可信目录和 socket 使用不低于现有目录固定、no-follow、owner/mode、已有路径拒绝及按 inode 清理规则。API 不以任意传入路径打开密钥或配置。远程默认关闭；Phase 3 首选独立监听的 mTLS HTTP/JSON-RPC，明确证书信任和管理授权，与 Mesh listener、业务端口及数据帧隔离。可替代方案是经评审的签名 mesh CONTROL 网关，需另行定义版本、消息码/协商、端到端加密及分片、重放、路由和限额；已有 0x14 仅承载固定管理同步消息，不能塞 JSON 或假设提供机密性。两个方案均不改变 raw TCP 只承载现有 Noise/Mesh 帧、不在 Mesh TCP 上叠 TLS 的决定；mTLS 仅属于独立管理服务。CONTROL 的 985B message、UDP 1200B 等上限及原 Cookie/认证/额度继续适用，不能为管理 RPC 透支。

## 身份、授权和签名者

`PrincipalId = BLAKE3("mesh-principal-v1\\0" || Ed25519 public key)`，不是 NodeId、UID 或证书 subject 字符串。新管理服务只在 managed state 健康时开放治理授权，未托管模式默认拒绝治理 API；不将旧平权成员权限自动转换为管理能力。

* 本地使用内核 peer UID 加受保护、启动时配置的 `uid -> Ed25519 public key` 精确映射，或在该 UID 的基础上以一次性服务端随机 challenge 签名证明持钥。挑战绑定协议版本、网络、socket 会话和到期，单次消费；同 UID 凭据映射本身不能抵御同 UID 冒用，强隔离使用独立 UID/密钥和 PoP。绑定配置由本地受保护配置及其文件系统权限建立，不允许调用者自报 UID 或 PrincipalId。
* 远程 mTLS 校验证书链、用途、时效和吊销策略，并以受保护的显式证书 SPKI 指纹到 Ed25519 公钥映射得出 PrincipalId；不从可自行选择的 CN 推断。禁用未知、过期、撤销和歧义映射；连接中的证书轮换、撤销和授权变更应终止或重验会话。网关必须验证原调用者签名/绑定，不能把网关 NodeId 作为调用者或接受可伪造的转发头。审计可同时记录网关身份。
* 映射不是能力授予。每次访问及执行前，按当前可用 `State::permits(principal, bits, scope, now)` 检查，且由目标当前已提交对象推导 scope；不能相信请求自报范围。写入再由 `State::validate_proposal`/根在提交时按提交前状态核验签名、proof、scope、时效、父、委派和资源。排队后撤权可使操作拒绝，不得以入队时的检查代替提交检查。根只按现有 `State` 规则特权处理；隔离作者、不可用状态仍拒绝。

真实 bit 是 `MANAGE_MEMBERS` (1)、`MANAGE_ACL` (2)、`ALLOCATE_ADDRESSES` (4)、`MANAGE_IP_POOLS` (8)、`PUBLISH_SERVICES` (16)、`MANAGE_PEERING` (32)、`DELEGATE_ADMIN` (64)。需求中的 `MANAGE_GUESTS`、`MANAGE_SERVICES` **不是现有 bit**：拟议端点分类别名分别要求 `MANAGE_ACL`（Guest policy/grant）和 `PUBLISH_SERVICES`（service/instance/proxy/exposure）；Guest 涉及地址另需 `ALLOCATE_ADDRESSES`，服务策略另需 `MANAGE_ACL`。这些检查是新 API 的附加门禁，不改变 M6 对象所有权、成员 revision、Policy、Grant 和 Exposure 现行签名规则，不能让一个独立管理员公钥冒充 M6 成员签名者。治理 tag 11 用 `MANAGE_PEERING`；旧治理文档中 peering 无动作的描述以当前代码及连通性契约为准。未知 mask 位拒绝，不创建新 bit。

| 操作族 | 访问控制（`N`=Network；`R(x)`=精确 Resource） |
|---|---|
| 成员、票据、rejoin | `MANAGE_MEMBERS`, N；Authority 私钥及票据签发是独立信任角色，不由能力自动取得 |
| ACL、GuestPolicy | `MANAGE_ACL`, R(目标 resource)；规则替换同时覆盖旧和新 resource，删除从已提交规则取范围 |
| 包过滤 ACL | `MANAGE_ACL`, N；CIDR、节点和通配符规则可以影响整个网络 |
| 池 / 地址保留或释放 | `MANAGE_IP_POOLS`, R(pool) / `ALLOCATE_ADDRESSES`, R(pool)；释放从已提交 claim 取池 |
| 连通性 | `MANAGE_PEERING`, R(node_resource(node))；本地配置替换涉及全局策略时 N |
| 授权委派/撤销 | `DELEGATE_ADMIN`, 目标 scope；子 mask、期限、scope、深度和祖先约束仍由 State 校验 |
| service/instance/proxy/exposure | `PUBLISH_SERVICES`, R(service)；policy 另需 `MANAGE_ACL`；暴露监听还须本机 opt-in 和原 permit |
| Guest grant/revoke/bundle | `MANAGE_ACL`, R(resource)；多 resource 每个均检查，相关 IPAM 再检查池能力；bundle 是敏感凭证 |
| 状态、列表、事件、审计 | 无通用 READ bit：按所读对象对应上述能力与 scope 过滤；node 全局诊断、审计使用 N 的 `DELEGATE_ADMIN`。不泄漏未授权对象数量、游标或目标存在性 |
| 本机 reload、stop、主动 STUN、secret rotation、bench | 只允许本地 socket 的显式 local-operator UID allowlist，且分别要求 N 的 `MANAGE_PEERING`（reload 按变更字段再逐项检查）；`stop`、`stun`、`dht_secret_rotate`、`bench_*` 永不远程转发。local-operator 不是新治理 bit |

`disconnect` 属于影响本机连接的操作：本地或远程均需 `MANAGE_PEERING` R(node_resource(peer))，只撤本机 intent，不改变 Trust。允许本地 stop 的例外是在 managed state 不可用时由 allowlist 执行安全关闭；不得由此打开任何其他 API。初始身份绑定/恢复由带文件权限的离线操作完成，不提供无认证的 bootstrap API。

## 结构化 DTO 与规范字节

API v1 对象使用封闭字段、明确类型：ID 用定长小写 hex（32B ID 64 字符，16B ID 32 字符），IP/CIDR 用解析后规范值；布尔为 JSON bool，u64（包括时间、序号和 `18446744073709551615` 永久值）用无前导零十进制字符串，u16/u32 可用 JSON 整数，禁止浮点、负数、溢出、重复键、未知字段、未知枚举及非规范集合。时间是 Unix 秒；单调期限不对外伪装成墙钟。`Scope` 为 `{"kind":"network"}` 或 `{"kind":"resource","resource_id":"…"}`；数组按 codec 要求排序和去重，超限拒绝而非截断。TOML adapter 映射到同一 DTO 和验证器；对不能安全表达的整数使用十进制字符串。绝不对 JSON/TOML 原文签名或哈希来充当协议 ID。

治理提案 DTO：`{claims:{network,epoch,author_seq,issued,expires,capability_proof,parents}, author_public, action:{type,...}, signature}`。`capability_proof` 是完整 OpId，root 才可用全零；非零 proof 必须是已提交 parent，parents 最多 4、严格升序非零。`action` 只能是下列精确字段（ID 类型同 core）：

| type | 必需字段 |
|---|---|
| `grant_capability` | `subject,mask,scope,not_before,expires` |
| `revoke_capability` | `grant` |
| `add_member` | `node,expires,relay,data` |
| `remove_member` | `node` |
| `put_acl_rule` | `rule,subject,resource,effect,valid_until`；effect `allow|deny` |
| `remove_acl_rule` | `rule,expected`；expected 也是 parent |
| `set_ip_pool` | `pool,realm,address,prefix_len,kind,lease_secs`；kind `member|guest` |
| `reserve_address` | `claim,realm,pool,node,address,kind,generation,valid_until`；宿主治理提案仅接受 `static` |
| `release_address` | `claim` |
| `set_guest_policy` | `resource,enabled,max_lease_secs` |
| `set_connectivity_policy` | `node,mapping_allow,dht_allow`；后者 `off|lookup|announce` |
| `put_packet_acl_rule` | `rule,priority,src,dst,proto,src_port_start,src_port_end,dst_port_start,dst_port_end,effect,valid_until`；地址支持 Any、Node、规范 CIDR；协议支持 Any、TCP、UDP、ICMP、ICMPv6、Other |
| `remove_packet_acl_rule` | `rule,expected`；expected 为当前版本且也是 parent |

包规则在受管状态中随已签快照和反熵同步；节点本地规则另外收紧 TX/RX，不能覆盖受管 Deny 或既有节点/服务 ACL。匹配按 priority 升序，同优先级 Deny 胜出，无匹配默认不添加限制。本地规则由调用者负责按期限更新。畸形包和 IP 分片在启用包规则时拒绝。

创建流程：客户端先请求 `management.prepare_op`，提供完整 claims、author_public、action；服务端验证和编码**不含 signature** 的规范记录并返回签名输入（base64，明确包含 `mesh-config-op-v1\0` 域）和短期 prepare token。客户端用自己的 Ed25519 私钥签名，`management.submit_op` 带原 DTO、signature 和 token；服务端重新编码并比对 token 中的摘要、网络、principal 和期限，验证签名、`principal_id(author_public)` 等于认证调用者，重新检查权限/状态，才提交原有 Plane。客户端也可离线按同一 codec 构造 signed DTO，token 可省略；不能由服务端替换 author 或暗用 root key。客户端必须持久且独占分配每作者 `author_seq`，不可多设备复用；prepare 不分配或消耗序号。准备结果不是预留，竞争后可能拒绝。唯一根签发者按既有规则准备和持久化 Commit，不暴露根私钥或远程根签名接口。

提交时由严格 codec 生成并验证 `M8O1`，限 `MAX_OP=800`、action 256B、parents 4；根 seal 为 `M8C1`、`MAX_COMMIT=918`。返回 OpId 和真实状态；读取 Commit 返回 typed `{op,seq,previous,committed_at,signature,commit_id}`，可重新编码验签，不接受 API 用伪造的 typed Commit 推进状态。签名和 ID 域、规范布局均以[配置编码](management-config-encoding.md)为准；不扩 schema 或隐藏 wire 变更。

服务 DTO 同样不能只是 body hex。结构（字段、范围、排序、签名域及期限的最终权威是 [M6 ADR](service-and-guest.md)）：

* `definition`: `{service_id,namespace_key,virtual_port,delegates:[{publisher_node,target_port}],expires}`；服务 ID 和 owner 验证、1..8 排序委托。
* `instance`: `{service_id,instance_id,definition_object_id,target_node,target_port,weight}`，weight 必须 1；由合格 publisher 以自己的 M6 成员身份签名，有限租期由现有规则决定。
* `policy`: `{resource_kind,resource_id,subject_kind,subject_id,action,direction,effect,parents,expires}`；严格 PolicyKey 组合与父 DAG，不能用管理 ACL 绕开 M6 DENY。
* `guest_grant`: `{guest_public,guest_id,nonce,guest_epoch,connection_limit,rate_bytes_per_second,byte_budget,flags,capabilities:[{resource_kind,resource_id,member_id,target_port,action,direction,policy_head}],expires}`；GuestId 必须重新派生，cap 1..4，逐项授权。
* `exposure_lease`: `{exposure_id,service_id,listen,sources,connection_limit,rate_bytes_per_second,policy_head,flags,expires}`；严格 CIDR、端口、本地 opt-in/permit 和 lease 验证。

上述 DTO 编译成现有 M6 body，使用现有成员持久序号和 `M6R1` 签名域、现有所有权及持久化/有效期验证；管理 principal 授权只是附加门禁，不把它转换成 member。仅本机明确配置的 M6 成员 signer 可执行需要代签的 service 操作；无 signer 返回 `SIGNER_UNAVAILABLE`，不得替换身份。外部签名支持须另行定义持久序号和完整验签路径。服务及 Guest 对象不是 M8 Op/Commit，不宣称根确认。`guest_bundle` 含能力材料，只经认证加密通道交付一次或由具权调用者重新获取，禁止进入日志/事件。示例 M8 请求：

```json
{"v":1,"id":"req-1","method":"management.prepare_op","params":{"claims":{"network":"<32-byte-hex>","epoch":"1","author_seq":"7","issued":"1700000000","expires":"18446744073709551615","capability_proof":"<32-byte-op-id>","parents":["<same-op-id>"]},"author_public":"<32-byte-ed25519-public>","action":{"type":"set_connectivity_policy","node":"<32-byte-node-id>","mapping_allow":false,"dht_allow":"lookup"}}}
```

占位符仅示意，不是可执行请求。服务端最终 codec 校验始终优先，类型转换不能绕过 M8/M6、IPAM 或成员规则。

## API 形状与操作目录

本地 JSON-RPC 风格：一连接一请求一响应的 NDJSON（订阅例外），请求 `{v:1,id:string,method:string,params:object,idempotency_key?:string}`；响应 `{v:1,id,result}` 或 `{v:1,id,error:{code,message,retryable,details?}}`。远程 HTTP POST `/v1/rpc` 使用相同 envelope；HTTP 状态只作传输辅助，错误码为权威。只读接口无 key；所有有副作用方法必须带 key，`prepare_op`、`validate` 不产生副作用。下表 `→` 后为 `result` 必需字段；可加版本化的非敏感只读字段。`Page<T>={items:[T],next_cursor:string|null,view:{network,epoch,head_seq,head_id,digest,observed_at}}`；未启用治理的只读本机状态 `view` 为 null。

### Node 与生命周期

| method / params | result / 行为 |
|---|---|
| `node.status {}` | `{node_id,network_id,ready,management_ready,business_materialized,head,connectivity_summary}`；不返回 secret |
| `node.disconnect {peer}` | `{peer,state:"requested"}`；不表示远端断开 |
| `node.stop {}` | local-only；成功仅清理完成时 `{state:"stopped"}`，丢回复结果未知 |
| `node.bench_start {target,channel?}` / `node.bench_status {run_id}` | local-only；`{run_id,state}` / `{run_id,state,measurements}`，遵守既有限制，managed 不得绕过 ACL |

### Configuration 与热重载

| method / params | result / 行为 |
|---|---|
| `config.get {}` | `{generation,source_format,config:redacted,effective,head}`；敏感值仅有 `configured`/公开 fingerprint |
| `config.validate {base_generation,patch}` | `{valid,changes:[{field,classification}],warnings}`；只验证、不写文件/不发包 |
| `config.reload {base_generation,patch,durable}` | `{reload_id,generation,state,changes}`；CAS + 下述状态机；`durable=false` 仅运行期 overlay，重启丢失 |
| `config.reload_status {reload_id}` | `{reload_id,state,generation,error?,effective}`；不以排队冒充生效 |

patch 是按完整字段名的 typed 局部替换，数组整体替换；显式 null 表示删除可选字段，缺失表示不变，禁止 RFC 6902 任意路径访问。敏感 secret 不经通用 patch 注入，使用下述本地轮换。不可热重载字段整次拒绝并返回 `RESTART_REQUIRED`，不做部分应用。

### Membership、Ticket、Rejoin

| method / params | result / 行为 |
|---|---|
| `members.list {cursor?,limit?}` / `members.get {node}` | `Page<MemberView>` / `{member,head}`，member 含 `node,expires,relay,data,op` |
| `members.add {signed_op}` / `members.remove {signed_op}` | 只能分别接受对应 `add_member`/`remove_member` 的 signed DTO；返回 `{op_id,state}`，不能代替 ticket |
| `tickets.inspect {ticket}` | `{subject,network,revision,valid_from,expires,revoked,verified}`；编码采用明确版本的 base64 public ticket，验证 Authority/网络/时钟 |
| `tickets.admit {ticket}` | `{node,revision,state}`；遵循现有票据、PoP、持久 floor，非新成员信任旁路 |
| `tickets.issue {claims,authority_ref}` / `tickets.revoke {claims,authority_ref}` | `{ticket,revision}`；仅本机已配置的 Authority 签名角色，缺失则 `SIGNER_UNAVAILABLE`，不得从用户路径加载私钥；不等于治理 add/remove |
| `rejoin.prepare {new_public,checkpoint_id}` / `rejoin.import {package}` | `{rejoin_id,requirements}` / `{state,owner,head}`；新身份、可信 checkpoint、持久 floor 与目录原子初始化依 [rejoin](../member-rejoin.md)，只在本地离线/显式初始化上下文，运行中不可覆盖现有状态 |

### 管理 Plane、ACL、IPAM 与 read-your-writes

| method / params | result / 行为 |
|---|---|
| `management.prepare_op {claims,author_public,action}` | `{signing_input_base64,prepare_token,expires_at}`，无状态副作用 |
| `management.submit_op {op,prepare_token?}` | `{op_id,state:"queued",committed:false}`；不接受任意 Commit、不能同步保证根在线 |
| `management.op_status {op_id}` | `{op_id,state,commit?:{seq,commit_id},materialized,head}`；未知不能证明未提交 |
| `management.wait_commit {op_id,timeout_ms,require_materialized?}` | `{op_id,state,commit?,head,materialized,business_materialized}`；只等待本节点，细节如下 |
| `management.head {}` / `management.commits {cursor?,limit?}` | `{network,epoch,seq,commit_id,digest,ready}` / `Page<Commit>`；只读真实已持久连续链 |
| `acl.rules`, `ipam.pools`, `ipam.claims`, `management.capabilities`, `management.connectivity_policies` | 每个参数 `{cursor?,limit?}`，返回对应 `Page`，含对象 ID、字段和产生版本的 OpId；不可用时不返回空列表冒充正常 |
| `acl.evaluate {subject,resource}` | `{verdict:"allow|deny|absent",head}`；按当前管理 ACL，不能视作完整 Service/Guest 判定 |
| `ipam.addresses {cursor?,limit?}` | `Page<{node,pool,address,kind,phase,valid_until,proof}>`；仅本地视图，动态 claim 非根确认，冲突和路由实际状态须分别报告 |

所有 Action 的提交通过统一 `management.submit_op`，包括 capability grant/revoke、成员、ACL、IP pool、reserve/release、GuestPolicy 和 connectivity；无隐式批量或跨 Op 原子事务。`wait_commit` 最长 30 秒，等待数量每 principal 4、全局 32；在注册等待器前后各查一次当前 view 避免丢唤醒，以单调 deadline 取消监听不取消提案。只有本机已验证、持久、连续且 `op_sequence(op_id)` 存在才返回 `committed`，同时携带确切 seq/CommitId；`require_materialized` 再要求该提交所在或后继的本地健康物化视图，business route 另报，不推断内核已安装。超时返回 `WAIT_TIMEOUT` 和最后可见状态，非拒绝；断线/重启后按 OpId 重查，队列可能丢失。若 State 不可用立即 `MANAGEMENT_UNAVAILABLE`；网络/epoch 不同拒绝。该保证不代表别的节点收到或全网一致。

### Connectivity

| method / params | result / 行为 |
|---|---|
| `connectivity.status {}` | `{stun,mapping,dht,seeds_generation,policy}`；映射观测不是可达证明 |
| `connectivity.stun {socket,server}` | local-only；`{state:"started",socket,server}`，现有 literal 地址、permit、速率检查 |
| `connectivity.mapping_set {enabled,local_addr?,gateway_addr?,interface?}` | `{state,generation}`；校验本地 opt-in ∩ 已提交策略 ∩ permit，关闭先撤发布资格 |
| `connectivity.seeds_replace {seeds,base_generation}` | `{generation,state}`；只接受受保护配置中的可信身份和有界地址，不能把 DHT hint 变为信任 |
| `connectivity.dht_set {mode,bootstrap}` | `{state,generation}`；mode `off|lookup|announce`，managed policy 与本地 opt-in 取交 |
| `connectivity.dht_secret_rotate {overlap_ms}` | local-only；`{generation,state}`，后端生成 secret，不接收/返回 secret；最大 600000ms，旧 key 仅进程内，先持久后发布 |

这些操作需要新 hooks；绝不改变 [连通性契约](connectivity-contracts.md) 的发现来源、权限、代次、速率与关闭规则。

### Services、Proxy、Exposure、Guest

| method / params | result / 行为 |
|---|---|
| `services.definition_put {definition}` / `services.instance_put {instance}` | `{object_id,state}`；typed M6 对象，状态报告服务存储事实而非 M8 Commit |
| `services.policy_put {policy}` | `{object_id,state}`，仍执行 M6 DAG 与治理交集 |
| `services.list {cursor?,limit?}` / `services.candidates {service,cursor?,limit?}` | `Page<Service>` / `Page<{node,port,definition,instance}>`；候选不等于健康或有权连接 |
| `services.withdraw {kind,target}` | `{object_id,state}`；kind 使用 M6 明确枚举及 owner/publisher 校验 |
| `proxy.start {service,ipv6}` / `proxy.stop {service}` / `proxy.status {service}` | `{service,listen,state}` / `{service,state}` / `{service,active,accepted,rejected,bytes,backends}`；受本地绑定/资源限制 |
| `guest.resource {guest,local_service}` | `{resource_id}`，只做确定派生 |
| `guest.grant {grant}` / `guest.revoke {kind,target}` | `{object_id,state}`，M6 Grant/revocation 及每个资源的授权 |
| `guest.bundle {grant,index}` / `guest.status {}` | `{bundle}` 敏感且禁止缓存；`{enabled,bindings}` 需按资源过滤 |
| `exposure.lease {lease}` | `{object_id,state}`，需要显式本地启用与现有 M6 约束 |
| `exposure.start {exposure}` / `exposure.stop {exposure}` / `exposure.status {exposure}` | `{exposure,listen,state}` / `{exposure,state}` / `{listening,active,accepted,rejected,bytes}`；非 loopback 必须符合本地 permit |

### Observability 与 Audit

| method / params | result / 行为 |
|---|---|
| `observability.statistics {}` | `{mode,snapshot,counter_names,gauge_names,histogram_bounds_us,transport_order}`；原 telemetry 原子快照不是跨计数事务，OTel 为显式本地 opt-in、feature 可用 |
| `observability.paths`, `observability.neighbors`, `observability.topology`, `observability.nodes` | `{cursor?,limit?}` → `Page`；分别给出本地 path/neighbor/拓扑/多节点摘要，不用静默截断 |
| `events.subscribe {after?,types?}` | 长连接 NDJSON；远程可用 SSE；首帧 `{subscription_id,oldest_seq,latest_seq}`，后续 `{seq,ts,type,view,payload}`，有界和重连语义见下 |
| `audit.list {cursor?,limit?,after_seq?}` | `Page<AuditRecord>`；仅授权管理员，可看保留边界和缺口，不返回 secret |
| `requests.get {idempotency_key}` | `{state,result?,op_id?}`；只看当前 principal、网络的键，支持恢复不确定结果 |

### 一致性、分页、限流与错误

* 列表缺省 `limit=50`，上限 100；服务端不得先构造无界列表再分页。按稳定 ID 升序，游标是服务端 MAC 保护的 base64url token，绑定 principal、方法、过滤器、network/epoch、视图版本、最后 key 和 60 秒过期；不信任客户端偏移。最多 16 个固定上限的快照句柄、总计 8 MiB，满时拒绝新快照；支持按 immutable `Arc` 视图与有界增量扫描实现。视图变化或快照失效返回 `CURSOR_EXPIRED`，从头重查，不混用两版本。每页按授权过滤，不能暴露其他资源的数量。网络状态快速变化时也明确可过期，不保证无界快照存活。
* key 为 16..128 个可打印 ASCII 字符，作用域 `(network,principal,method,key)`；同键同规范 DTO 摘要返回原状态/结果，不同摘要 `IDEMPOTENCY_CONFLICT`。身份认证和当前权限每次重验。Phase 1 为本地受保护的有界持久请求 journal（最多 4096 项、24 小时；满时拒绝新写，不能逐出未终结项），先持久 intent，再调用 owner；完成持久 outcome。重启对未终结 intent 返回 `RESULT_UNKNOWN` 并按 OpId/对象/实际状态对账，不自动重执行不可证明幂等的操作；M8 保存原已签字节/OpId，重复只能使用原序号和原字节，并由日志去重。达到保留期可删除终结项，客户端不能在窗口后假设同键有去重保证；跨重启、跨节点及外部副作用不承诺 exactly-once。避免把 bundle/secret 存进 journal，敏感响应仅存对象引用或结果已交付标记。
* 建议 v1 初始硬上限：普通请求 64 KiB、响应 256 KiB、16 连接、owner 队列 64、单请求 5 秒（wait 单独最多 30 秒）；每 principal 读 20/s burst 40、写 4/s burst 8，另有全局读 100/s、写 20/s；令牌按单调时间计，未认证连接另限 8 并设置 5 秒握手。仅可配置更严格，不绕过现有 Plane、transport 或 host 限额。排队满立即拒绝，不阻塞 poll。最大订阅 16、每 principal 2，每订阅队列 128 帧/256 KiB；慢消费者断开并给可恢复 gap，不反压 owner。
* 稳定错误 `INVALID_ARGUMENT`, `UNAUTHENTICATED`, `PERMISSION_DENIED`, `NOT_FOUND`（或统一隐藏的权限拒绝）, `CONFLICT`, `IDEMPOTENCY_CONFLICT`, `CURSOR_EXPIRED`, `RATE_LIMITED`, `RESOURCE_EXHAUSTED`, `RESTART_REQUIRED`, `SIGNER_UNAVAILABLE`, `MANAGEMENT_UNAVAILABLE`, `MISSING_DEPENDENCY`, `STALE_VERSION`, `WAIT_TIMEOUT`, `RESULT_UNKNOWN`, `UNSUPPORTED`, `INTERNAL`。HTTP 对应 400/401/403/404/409/429/503/500；`retryable` 和可选 `retry_after_ms` 明确指引，敏感字段、原始密钥、路径和未经净化的内部错误不进入 message。明确拒绝与已发出后未知结果不可混淆；`RESULT_UNKNOWN` 不允许创建新 key 盲重试。底层安全错误可在受控 `details.reason` 映射为稳定非敏感代码，不承诺任意 Rust 错误字符串为 API ABI。

## 热重载状态机与 TOML

本节是新增 hooks 的设计，不是现有实现。变更分为：

| 参数 | 处理 | 安全前提 |
|---|---|---|
| bootstraps / endpoints | 热替换 | 预验票据、身份、目标、上限及策略；先安装受限新 intent，再撤旧 intent，不从 hint 升信任 |
| Trust roots / 本机和 peer tickets | 条件热替换 | 验网络、Authority、revision、PoP/floor；撤销先关闭旧授权/会话再公布；根集合改变仅在已有持久 floor 与安全迁移可证明时支持，否则 `RESTART_REQUIRED`，不能覆写治理根 |
| discovery seeds | 热替换 | 可信种子身份来自受保护配置/票据；代次使旧查询失效，仍走 admission |
| discovery secret | 专用轮换 | 先 fsync 新 current，旧 key 仅内存、单调重叠 ≤600s；重启不恢复旧 key；远端永不调用 |
| STUN endpoint / mapping binding | 条件热替换 | 家族、socket、scope、permit 和策略检查；撤旧公告、停 worker/释放 mapping，再启动新代次；失败不声称新 mapping 可达 |
| service / ACL / IPAM | 既有签名操作在线生效 | 走 M6 或 M8 各自持久化与重验；不是 config patch 中的直接表替换，提交、物化和路由确认分开 |
| identity、Network、governance root/epoch/realm、state 路径/模式绑定、`control_socket`/admin socket 路径、bind、UID/GID、TUN/namespace、host permit 与 privilege 边界 | 启动不可变 | 修改需显式停机、恢复/迁移及必要的独立 ADR；不可用 reload 改写持久绑定或自动 initialize |

`RECEIVED → VALIDATING → PREPARED → QUIESCING → PERSISTING → APPLYING → ACTIVE`；失败进入 `REJECTED`（尚无副作用）、`ROLLED_BACK`（仅能证明旧安全状态仍有效时）或 `DEGRADED`（不可逆/持久性不确定、撤销允许视图）。CAS `base_generation` 与当前 generation 不等返回 `STALE_VERSION`，一次只有一个 reload，generation 不回绕。验证先建立完整候选和资源计划，检查所有变更权限；执行前重验权限。`QUIESCING` 先撤可能过宽的旧权限/公告、停相关 worker，保持原 host/transport 安全检查；慢任务不阻塞 owner。可回滚对象在提交前失败保留旧代次，提交后失败不能把已撤销或已持久的新安全状态倒退成旧允许；进入 degraded 并显示所需修复。新配置文件 durable 替换须同目录安全临时文件、mode/owner/no-follow/锁、sync 文件、原子 rename、sync 父目录，再发布对应代次；外部进程同时编辑则 CAS 失败。重启读取已提交配置并按既有持久 floor 恢复，不自动重放未完成外部副作用。多种子、映射、内核路由无法跨系统原子事务：逐项结果可观测但禁止声称全局原子，安全相关中间态默认拒绝。`durable=false` overlay 不改文件，明确标识重启会丢失；安全撤销仍不能回退持久 floor。

TOML 成员配置继续按 `member_config.rs` 的受保护文件检查、重复键、未知字段和既有校验器读写，禁止静默迁移或回退接受 JSON 配置。管理 API 对配置写回同样使用 `toml_edit` 保留注释、字段顺序和格式文本；语义上未知字段与重复键仍拒绝，不能为保留注释绕过校验。只修改声明的字段，重解析产物并与候选 DTO 比较，通过相同安全文件写入；保留人为中文注释和可读布局，失败不写。API 不把 TOML 文本本身作为签名材料。

## 事件、审计与多节点视图

事件仅含公开 ID/状态：固定枚举至少 `config_queued`, `commit_persisted`, `materialized`, `reload_state`, `membership_changed`, `connectivity_changed`, `service_changed`, `audit_gap`。事件 `(seq,ts,type,view,payload)` 中 seq 是本节点单调序号，不是 Commit seq；持久审计和事件是不同流。固定内存 ring 4096 条/4 MiB，超额淘汰最旧条；启动 ID 变化、过旧 `after` 或慢消费者导致缺口时返回 `EVENT_GAP {oldest_seq,boot_id}`，客户端重读快照再订阅。先注册订阅再获取快照/屏障以防空窗，按权限过滤，权限变化重验并断开；单调心跳不泄露其他主体事件。不得通过事件传输 Ticket、bundle、secret、完整签名请求或任意业务内容。

Phase 2 审计是**本节点**独立受保护的 append-only 有界日志；记录 `{seq,ts,actor_uid,principal_id,op,target_id,op_id,outcome}`，另可含 `network,request_id,transport,commit_id,reason_code`。UID 对远程为 null；未认证拒绝的 principal 为 null，字段只能来自内核/经验证绑定而非请求。`outcome` 区分 `attempt`, `denied`, `accepted`, `committed`, `materialized`, `failed`, `unknown`；长操作用相同 request_id 多条关联，不能以 accepted 冒充成功。绝不记录密钥、secret、challenge、token、bundle、ticket 内容、原始 body 或流量；ID/时间也需受访问控制。

实现建议固定 16 MiB 分段、每段 append 顺序序号，记录长度/校验及前段 hash；0600、可信目录、no-follow、独占锁。每个副作用写入前先 sync `attempt`，结果写 outcome 后 sync 再确认；审计 I/O 不可用、容量满或无法保留意图时拒绝新管理写（安全 stop 和使权限更严的紧急本地处置例外，必须向 OS 日志告警并标记审计缺口）。失败拒绝可能也无法记录，不能宣称绝对完整。轮转只删除已通过显式操作导出并确认的完整最旧段，记录保留起点/丢失区间；未导出时满则停写，不覆盖旧段。崩溃时不完整尾部必须检测；若不能证明 outcome 则 `unknown` 并对账，不能用截断掩盖已确认记录。hash 链仅检测部分篡改，不能防有本地管理员权限者重写整个日志；需要外部锚定/集中归档才有更强完整性。Phase 1 只有请求 journal 与必要的 OS 安全告警，不声称完整审计已经具备。

`observability.nodes` 只聚合显式授权可查询节点的 `{node_id,network,epoch,head_seq,head_id,digest,ready,business_materialized,observed_at,age_ms,source}`；本地返回已知事实及缺失/超时/权限拒绝节点，不把未响应当空或健康。远程轮询是 Phase 3 可选组件，按上限分页并限制 fanout；不进行分布式提交。相同 network/epoch 和 head 的 digest 不同报告 `DIGEST_MISMATCH`；同 seq 不同有效根签 Commit 是分叉证据，按现有状态验证和 fail-closed，不以未经验证的远端自报关闭本地授权。较低 head 表示可能落后，不判断为错误或将 ACK 当成本地提交。离线、分区和时钟偏差由 `observed_at`/本地 age 表示；read-your-writes 仅在指定节点 `wait_commit`，不保证全网或多数派。

## 实施阶段与验收

1. **Phase 1：本地认证、typed API、热重载 hooks。** 独立 socket、绑定/PoP、per-op RBAC、typed M8/M6 编解码、bounded request journal、`wait_commit`、配置 validate/reload 和明确的 local-only 操作。验收：不同 UID/错误密钥/越权 scope/被撤销与隔离主体均拒绝；root 和委派 proof 边界正确；13 动作与 M6 DTO 对既有黄金字节、签名域和负例一致；只排队不报告 committed，根离线超时、持久失败、路由未物化均正确；断线/崩溃恢复和同 key 冲突无重复执行；热重载 CAS、不可变字段、撤销优先、文件故障及重启恢复均经故障注入；现有 TOML 注释往返、`member.toml` 安全校验与既有 `member.sock` 操作不破坏。不可安全支持的热重载字段必须明确返回 `RESTART_REQUIRED`，不是无声忽略。
2. **Phase 2：审计、事件、分页。** 验收：每个成功副作用前 durable intent、结果关联；磁盘满/损坏 fail closed，安全停止例外有缺口告警；导出/轮转/重启缺口可检测；拒绝、未知结果可区分且日志不含敏感数据；快照过期、越权游标、变更中分页、慢订阅、环溢出及订阅屏障均有有界真实测试；telemetry label 基数仍固定。
3. **Phase 3：可选远程 mTLS 或单独评审的 mesh 网关。** 验收：默认关闭，证书/密钥轮换和撤销、身份映射、跨网络重放、错误 principal、隔离服务端口及机密性端到端测试通过；local-only 方法不可通过任何转发路径触达；遥测聚合报告落后/不可达/冲突，不把远端 ACK 视为本地提交；Mesh wire、预算与 raw TCP 既有向量不变。mesh 网关如需要新 wire，先有单独 ADR、兼容设计和安全审查，不因本 ADR 默认批准。

## 安全检查与未解决事项

- [ ] 所有入口、转发、重试和执行时都重验认证、权限、scope、撤销和状态；不得把 NodeId、UID、证书名称或有效签名直接当授权。
- [ ] 签名只覆盖现有规范二进制，私钥不通过 API 上传；作者序号、root 单写、proof、历史 floor 与签名域均不回退。
- [ ] 原成员票据/服务所有权/ACL、Guest、Exposure、HostPermit、Noise/CONTROL 规则仍为独立必要条件；无 API 能扩大它们。
- [ ] 内存、磁盘、连接、等待器、快照、日志和输出严格有界；DoS、过期游标、丢回复、崩溃、满盘、锁/路径替换和慢客户端均覆盖。
- [ ] 不记录或返回 secret；审计、订阅和列表按资源过滤；TLS 与本地密钥仅用可信文件及明确轮换。
- [ ] 禁止依靠回滚或删除状态恢复旧允许；治理不可用时撤销允许，停止和诊断例外不能变成授权旁路。
- [ ] 面向远程的证书 CA/吊销部署方式、密钥托管、长期外部审计归档、跨 epoch 迁移和实际速率容量仍需单独威胁建模及运维决策。本文不承诺分区瞬时撤销、全局事务、无限审计保留或 exactly-once。
