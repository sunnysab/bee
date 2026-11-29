# 有界反熵、独立持久日志与原子物化

本篇定义管理平面同步子消息的形式约束、持久化与恢复规则、压缩与快照格式，以及物化视图的发布条件。

## 问题

周期泛洪不能证明没有漏日志；Peer 的进度也不能当作本地已拥有的数据。既有固定存储不能扩写为配置 WAL，正常恢复更不能选择旧允许快照掩盖坏状态。

## 决定

### 同步

所有子消息先通过 0x14 固定 payload 的长度门禁，再解析。字段均大端、无任意字符串。每消息含 type:u8、schema:u16=1、Network[32]、Epoch:u64、round:u64，共同头 51B；新 round 不清本地持久水位。

Hello 带本地 base(seq,hash)、head(seq,hash)、物化摘要[32]；Diff 带可提供的有界连续 seq 区间与 base/hash；Fetch 带 start:u64/count:u8（1..8）；Record 带单条完整 seal；Ack 带本地真正 COMMITTED 的 head/hash。子消息共同头 51B 加 918B 最大 seal 及 2B 长度为 971B，在 985B message 上限内。每轮最多 8 条 Record，发送队列 64 消息、每 Peer 最多 8 在途，按原全局 32 控制对象/秒共享计费，不另外开旁路配额。

只有实际验签且已持久的连续提交才能推进本地 head；对端虚报更高 seq/hash 或 Ack 只能触发有界差分，不能覆盖游标或删除待同步项。定期 Hello 全量检查 head/hash 与物化摘要，相同 head 却不同摘要立即 fail-closed 诊断。中断/超时从本地连续 head 重新请求，不以 Peer 自报完成结束反熵。检查点只能由根签发，普通 Hello 不能证明授权；没有在线新鲜证明或周期续签要求。内层根签对象在已认证邻居间原样有界泛洪，覆盖多跳节点。

根确认过的乱序 Record 在有界等待表暂存，缺前驱/父/proof 不生效，补齐后从连续位置推进；重复幂等。伪造输入不占持久槽；已验证缺依赖最多 64 项/64KiB/每 Peer 8 项，有界超时后可丢等待副本并重抓，不丢已提交事实。proposal 队列 64 项；诊断环 64 项，保存错误码与公开指纹，不保存敏感内容。

提交后必须先对账：相同副本删除，不同有效 seal 保留为根分叉 fail-closed 候选，不能把所有旧 seq 直接丢弃。磁盘 busy 期间不执行等待表 TTL 清理（数量/字节/每 Peer 上限仍不变），否则慢 I/O 可能在可判断冲突前删掉有效分叉证据。完成发布后再过期仍缺依赖的副本。

### 持久化与恢复

独立受保护目录，固定 Network、owner NodeID、governance public/Epoch、模式与最低 checkpoint。初始化是显式本地动作，普通重启缺失状态失败关闭；不借既有成员 journal 重新初始化。文件 0600、O_NOFOLLOW/O_CLOEXEC、regular/UID/独占锁检查复用已有模式，目录由宿主信任。

采用完整候选状态的双 slot 等效事务，不引入数据库依赖：每 slot 为 generation、格式/上下文、base 检查点、root 确认记录、author 指纹/撤销 floor/冲突标志、同步本地 head、摘要及 SHA256。每 slot 最大 8MiB，总文件固定上限 16MiB 加固定 header；每次只写 inactive slot，sync_all 成功后发布内存视图。新文件同步父目录；编码、generation 耗尽、写/sync 失败 poison。恢复必须两 slot 都合法且 generation 相邻；撕裂/损坏/长度异常拒绝，不选旧 slot 继续授权。

治理 Epoch 内最多 4096 条已确认操作及 4096 个作者 seq 完整指纹；最多 128 作者、512 授权（含撤销）、256 成员槽（含失效）、1024 规则槽（含删除）、16 池、1024 Claim 槽、64 GuestPolicy 槽、512 撤销授权墓碑。保留集不能因压缩突破各上限，容量耗尽明确停写/不可用，不承诺无界 Epoch 寿命。Node 内保守预留 32MiB RAM 并计入 `limits.memory_bytes`，包含候选、视图、依赖队列、暂存快照和诊断；磁盘状态文件 16MiB 加 header，快照传输暂存另限 4MiB 加固定前缀。

槽内日志是最多 4096 条 seal 的有界操作日志，采用候选整槽原子提交，不是独立 append WAL。已提交对象、作者 seq 指纹、capability 撤销、成员/claim/规则删除水位不得在普通 commit 丢失。压缩只缩小镜像中的日志载荷，不能解除 4096 条/每 Epoch 的安全指纹硬上限；满时明确停写，不无限扩盘，不 LRU 驱逐安全事实。Epoch 迁移不自动执行，也不能通过删除模式绑定/水位绕过。materialized view 由相同纯求值器恢复，版本绑定 `(seq,CommitID,digest)`，数据面只读完整不可变快照。

快照由根签名，绑定 Network/Epoch/base seq/hash、规范状态摘要与全部仍需保留的授权/撤销/每作者 seq 指纹及最小依赖证明；导入完整重验签名、状态与本地 floor。低于本地 base/head、同 seq 异 hash、丢本地撤销或指纹的快照拒绝。首次引导必须使用本地明确配置的可信最低检查点，不能要求新空节点凭空知道历史撤销。压缩仅在快照包含所有物化事实/拒绝水位和剩余日志依赖已满足后原子切换，旧快照不覆盖更新日志；不实现跨 Epoch 自动迁移。

`RECEIVED → VALIDATED → WAITING_DEPS/READY → COMMITTED → MATERIALIZED` 分别记录。只有已持久且完整构造的物化视图才能发布；物化/路由执行失败报告 COMMITTED_NOT_MATERIALIZED 并撤销允许视图，重试不重签操作。同步进度只以 COMMITTED 为准，不用 ACK 代替内核路由安装证据。

### 托管启动与运行时接线

成员 sequence 路径固定追加 `.m8-mode` 作为不可覆盖绑定。绑定格式使用非零 Realm，SHA256 域为 v2，不兼容旧模式文件。0600/no-follow/UID 校验，记录规范绝对状态路径、Network/Owner/治理公钥/Epoch/Realm。绑定存在时 `bind_member` 必须恢复托管模式，状态缺失/损坏或内存预算不足均启动失败，不能自动回退平权模式。根签发私钥不写进绑定；恢复默认不带签发者，可由操作员显式 attach 正确密钥。

显式 management 且 `initialize=false` 的恢复必须保留原绑定：CLI 在打开成员 Journal/auth 及成员 socket/TUN 之前检查，直接 `enable_management` 在打开治理状态之前检查。缺失返回 `MANAGEMENT_BINDING_REQUIRED`，治理公钥/Epoch/Realm/规范路径冲突返回 `MANAGEMENT_BINDING_CONFLICT`；恢复模式的 save 也不得创建缺失绑定。SDK 恢复时若原绑定路径缺失，由治理状态加载器保留原 `MANAGEMENT_STATE_REQUIRED`；文件存在但规范路径变化时在状态打开前拒绝，不因配置路径字符串相等而跳过核验。`initialize=true` 首次启用管理不受此检查限制。

省略 management 的自动入口由[成员历史管理模式](member-management-history.md)补充：新成员序号保留不可降级 managed 位，缺绑定不降级；旧格式无绑定默认未知，操作方须显式核实旧模式，不从序号或 generation 猜测。旧格式不自动迁移且不能首次启用管理。整套状态回滚及并发替换本地文件的安全性仍不由这些模式判据证明。

已读取并验证管理绑定时，统一成员入口只打开既有成员序号日志和授权 floor：序号缺失返回 `SEQUENCE_JOURNAL_REQUIRED`，授权 floor 缺失返回 `AUTHORIZATION_STORE_REQUIRED`，两者同时缺失也不得重新创建。即使序号日志为 pristine，也不能据此给受管身份初始化新的授权 floor。实现使用不带 create 标志的日志打开路径及已有授权 store 的禁止创建模式；新开失败不会预留新的成员序号或打开成员 socket。首次未受管启动及 Guest 等其它 Journal 调用保留原入口行为。该规则不检测另一份格式合法的旧文件组合，也不抵御本地管理员同时替换绑定和全部状态，恢复仍需外部新鲜性核验。

Node 只读 `Arc<State>` 与可用性标记在磁盘 worker 成功后整体发布，pending 期间数据许可关闭但保留路径规划提示，避免单纯 IP 配置变化重置身份/Session。发送公共入口、完整已认证路径的成员/Relay 角色、解密投递及无时钟 `receive_ip` 缓存读取都重验本层状态。Installer 仅新增只读 `hops(path)` 访问器供 app 权限检查，不改 PathManager 状态流、DATA/Noise/Counter/Label/HopAuth/Replay 或路径调度语义。

托管模式独立预留 32MiB，既有默认资源上限不自动提高；显式启用托管模式的宿主配置需提供对应额外预算。管理平面输出子预算 8 对象/秒，仍受现有 transport/native 硬预算约束；最大快照传输截止据此为 900 秒，不是授权有效期。Peer 未签名摘要不同只拒绝该提示；仅根签检查点/有效 seal 证明的冲突才关闭允许视图。

`submit_config` 成功表示进入有界内存待提交队列，不等于 COMMITTED 或持久确认；客户端保留签名 Op 并可在重启后重提交，OpID 幂等。无签发者/无 Peer 时保留最多 64 个提案并周期转发；只有签名确认日志和其同步进度有持久承诺。ACK 只在持久写入及 ACL 物化后发送，Peer ACK 不推进本地 head。

托管模式与访客授权可共存：首次启用须先托管模式后访客授权（见[成员历史管理模式](member-management-history.md)），每次视图发布重新绑定既有授权平面，旧写/接收逐资源检查管理权限，Guest context 同时检查共享 ready/version，旧授权只能进一步拒绝。Guest 实际地址映射按 [Guest 地址粒度](guest-addressing.md) 实现。

IPAM 本地镜像是 Realm 绑定的：124B 上下文前缀及两个固定 1MiB 槽，父对两槽逐个解码验签并比较 generation/attempt/终态水位。Config 和 IPAM 共用容量 1 后台 worker；候选先落盘后发布；治理存储能确认未写入时保留旧已提交视图供重试，部分写入、同步失败或跨文件提交结果不明时闭锁。同步 ACK 只说明 COMMITTED head 及 ACL 物化，不代表外部内核已完成；member 运行时显式 `require_address_routes`，只有 owned adapter 执行成功且版本相符才 `confirm_address_routes` 并报告 business_materialized。

### 宿主恢复错误边界

核心 `merge_history` 验证内存完整历史并保留本地前缀；宿主启动恢复返回任何错误均不得构造可用 Node。运行时导入先验根签快照，再处理有界内容：已确认有效状态无法留存时必须撤下允许视图，不能忽略 CAPACITY 继续运行；未验签的超长/畸形输入只拒绝，不能让 Peer 通过无效输入 poison 业务。局部诊断/隔离事实也要持久保留，不能仅保存已提交日志后丢掉它们。

### 补充对象与快照传输

Checkpoint 固定为 `M8K1|schema:u16|network[32]|epoch:u64|seq:u64|commit_id[32]|state_digest[32]|signature[64]`，签名域 `mesh-config-checkpoint-v1\0`，覆盖除签名外全部规范字节。它不含 expires，不是业务运行心跳。

Snapshot 固定外壳 `M8S1|schema:u16|network[32]|epoch:u64|base_seq:u64|base_commit[32]|state_len:u32|canonical_state[state_len]|signature[64]`，state≤4MiB。签名域 `mesh-config-snapshot-v1\0`；SnapshotID=BLAKE3(`mesh-config-snapshot-id-v1\0`||完整快照)。canonical_state 按有界 typed 表和完整 ID 严格排序编码，包含前述全部撤销/删除/作者 seq 事实；具体表的固定字段复用 ConfigAction，不接受无类型任意 JSON。

SnapshotManifest 含 SnapshotID[32] 和 total_len:u32；SnapshotFetch 含 SnapshotID[32] 和 chunk_index:u32；SnapshotChunk 含 SnapshotID[32]、chunk_index:u32、length:u16 及最多 896B 字节（共同头 51+32+4+2+896=985）。一次只接收一个本地请求的快照、在途最多 8 块、总量 4MiB 加固定前缀；先写 owned 临时文件、完整校验 ID/签名/floor 后原子导入，不边接块边授权。重启通过持久 base/head 重抓，不把未确认片段视为续传成功。

## 未采用

SQLite 能减少手写存储逻辑，但当前固定有界日志可复用成熟文件防护与双 slot 恢复模式，不新增依赖。普通 append WAL 较省写放大，但需要额外的 durable-head 与损坏尾部判定；采用等效原子双 slot，不静默丢弃可能包含已确认撤销的坏尾。只重发最新对象不能补丢失依赖，拒绝。

模式绑定缺失时按已有成员 Journal 一律拒绝，会误拒正常未受管重启；另存模式标记或重解释 Journal/auth 字段会改变持久契约。因此仅收紧显式恢复意图，不扩大格式范围。

## 验证要求

以下事实必须成立：未验签或未持久的提交不推进本地 head；假 ACK 与虚报进度不改变游标；缺依赖请求与等待表不超界；两 slot 任一破损、写失败、旧快照或同 seq 异 hash 均拒绝并关闭允许视图。

## 限制

固定双 slot 写放大和 4096 条容量需要实测，不宣称长期生产吞吐；签名快照不能抵抗本地管理员同时替换根与全部磁盘状态。在线压缩不是清空安全墓碑，若无法证明保留完整则不压缩、明确停写。

配置与地址的状态边界见 [operations](../operations.md)，协议字节见 [protocol](../protocol.md)。
