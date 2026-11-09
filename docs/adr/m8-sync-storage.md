# ADR M8：有界反熵、独立持久日志与原子物化

Status: implemented

已实现签名检查点/压缩、宿主持久化、反熵与原子ACL视图，未包含后续IPAM/Guest/OTel；验收范围见M8-02 Gate。

## Problem

周期泛洪不能证明没有漏日志；Peer的进度也不能当作本地已拥有的数据。M6固定存储不能扩写为配置WAL，正常恢复更不能选择旧允许快照掩盖坏状态。

## Decision

### 同步

所有子消息先通过0x14固定payload的长度门禁，再解析。字段均大端、无任意字符串。每消息含type:u8、schema:u16=1、Network[32]、Epoch:u64、round:u64，共同头51B；新round不清本地持久水位。

Hello带本地base(seq,hash)、head(seq,hash)、物化摘要[32]；Diff带可提供的有界连续seq区间与base/hash；Fetch带start:u64/count:u8（1..8）；Record带单条完整seal；Ack带本地真正COMMITTED的head/hash。子消息共同头51B加918B最大seal及2B长度为971B，在985B message上限内。每轮最多8条Record，发送队列64消息、每Peer最多8在途，按原全局32控制对象/秒共享计费，不另外开旁路配额。

只有实际验签且已持久的连续提交才能推进本地head；对端虚报更高seq/hash或Ack只能触发有界差分，不能覆盖游标或删除待同步项。定期Hello全量检查head/hash与物化摘要，相同head却不同摘要立即fail-closed诊断。中断/超时从本地连续head重新请求，不以Peer自报完成结束反熵。检查点只能由根签发，普通Hello不能证明授权；没有在线新鲜证明或周期续签要求。内层根签对象在已认证邻居间原样有界泛洪，覆盖多跳节点。

根确认过的乱序Record在有界等待表暂存，缺前驱/父/proof不生效，补齐后从连续位置推进；重复幂等。伪造输入不占持久槽；已验证缺依赖最多64项/64KiB/每Peer8项，有界超时后可丢等待副本并重抓，不丢已提交事实。proposal队列64项；诊断环64项，保存错误码与公开指纹，不保存敏感内容。

M8-05真实内核分区揭示了一个已确认设计的实现缺陷：记录产生候选后、磁盘发布前收到的重复副本，会以旧head重新暂存；发布后旧项不会自动清理。修复先按**已持久head与完整commit指纹**对账：相同副本删除，不同有效seal交给Core保留根分叉fail-closed候选，不能把所有旧seq直接丢弃。磁盘busy期间不执行等待表TTL清理（数量/字节/每Peer上限仍不变）；否则慢I/O可能在可判断冲突前删掉有效分叉证据。完成发布后先对账、再过期仍缺依赖的副本。此变更不更改消息、权限或持久格式；RED/green及10轮日志单独保留，不重写M8-02历史结论。

### 持久化与恢复

独立受保护目录，固定Network、owner NodeID、governance public/Epoch、模式与最低checkpoint。初始化是显式本地动作，普通重启缺失状态失败关闭；不借旧成员journal重新初始化M8。文件0600、O_NOFOLLOW/O_CLOEXEC、regular/UID/独占锁检查复用已有模式，目录由宿主信任。

采用完整候选状态的双slot等效事务，不引入数据库依赖：每slot为generation、格式/上下文、base检查点、root确认记录、author指纹/撤销floor/冲突标志、同步本地head、摘要及SHA256。每slot最大8MiB，总文件固定上限16MiB加固定header；每次只写inactive slot，sync_all成功后发布内存视图。新文件同步父目录；编码、generation耗尽、写/sync失败poison。恢复必须两slot都合法且generation相邻；撕裂/损坏/长度异常拒绝，不选旧slot继续授权。

治理Epoch内最多4096条已确认操作及4096个作者seq完整指纹；最多128作者、512授权（含撤销）、256成员槽（含失效）、1024规则槽（含删除）、16池、1024Claim槽、64GuestPolicy槽、512撤销授权墓碑。保留集不能因压缩突破各上限，容量耗尽明确停写/不可用，不承诺无界Epoch寿命。M8在Node内保守预留32MiB RAM并计入limits.memory_bytes，包含候选、视图、依赖队列、暂存快照和诊断；磁盘状态文件16MiB加header，快照传输暂存另限4MiB加固定前缀。

槽内日志是最多4096条seal的有界操作日志，采用候选整槽原子提交而不是声称实现了独立append WAL。已提交对象、作者seq指纹、capability撤销、成员/claim/规则删除水位不得在普通commit丢失。压缩只缩小镜像中的日志载荷，不能解除4096条/每Epoch的安全指纹硬上限；满时明确停写，不无限扩盘，不LRU驱逐安全事实。Epoch迁移不自动执行，也不能通过删除模式绑定/水位绕过。materialized view由相同纯求值器恢复，版本绑定(seq,CommitID,digest)，数据面只读完整不可变快照。

快照由根签名，绑定Network/Epoch/base seq/hash、规范状态摘要与全部仍需保留的授权/撤销/每作者seq指纹及最小依赖证明；导入完整重验签名、状态与本地floor。低于本地base/head、同seq异hash、丢本地撤销或指纹的快照拒绝。首次引导必须使用本地明确配置的可信最低检查点，不能要求新空节点凭空知道历史撤销。压缩仅在快照包含所有物化事实/拒绝水位和剩余日志依赖已满足后原子切换，旧快照不覆盖更新日志；不实现跨Epoch自动迁移。

`RECEIVED → VALIDATED → WAITING_DEPS/READY → COMMITTED → MATERIALIZED`分别记录。只有已持久且完整构造的物化视图才能发布；物化/路由执行失败报告COMMITTED_NOT_MATERIALIZED并撤销允许视图，重试不重签操作。同步进度只以COMMITTED为准，不用ACK代替内核路由安装证据。

### 托管启动与运行时接线

M5 sequence路径固定追加`.m8-mode`作为不可覆盖绑定。M8-02使用M8B1；M8-03当前格式M8B2增加非零Realm，SHA256域升级v2，不静默兼容旧模式文件。0600/no-follow/UID校验，记录规范绝对M8状态路径、Network/Owner/治理公钥/Epoch/Realm。绑定存在时bind_member必须恢复M8，状态缺失/损坏或内存预算不足均启动失败，不能自动回退平权模式。根签发私钥不写进绑定；恢复默认不带签发者，可由操作员显式attach正确密钥。

显式management且`initialize=false`的恢复必须保留原绑定：CLI在打开成员Journal/auth及成员socket/TUN之前检查，直接`enable_management`在打开治理状态之前检查。缺失返回`M8_BINDING_REQUIRED`，治理公钥/Epoch/Realm/规范路径冲突返回`M8_BINDING_CONFLICT`；恢复模式的save也不得创建缺失绑定。直接SDK恢复的原绑定路径确实缺失时，让治理状态加载器保留原`M8_STATE_REQUIRED`等错误；若文件存在但实际规范路径变化，则在状态打开前拒绝，不能因配置路径字符串相等而跳过核验。显式CLI恢复仍在成员持久状态打开前检查治理路径存在，保留原缺路径错误和无成员写入的顺序。`initialize=true`首次启用管理不受此缺失检查限制，文件格式、内存额度和授权floor不变。

上述显式恢复规则原先不覆盖省略 management 的自动入口。当前由[成员历史管理模式](member-management-history.md)补充：新成员 MSQ2 保留不可降级 managed 位，缺绑定不降级；旧 MSQ1 无绑定默认未知，操作方须显式核实旧模式，不从序号或 generation 猜测。MSQ1 不自动迁移且不能首次启用管理。整套状态回滚及并发替换本地文件的安全性仍不由这些模式判据证明。

已读取并验证管理绑定时，统一成员入口只打开既有成员序号日志和授权floor：序号缺失返回`SEQUENCE_JOURNAL_REQUIRED`，授权floor缺失返回`AUTHORIZATION_STORE_REQUIRED`，两者同时缺失也不得重新创建。即使序号日志为pristine，也不能据此给受管身份初始化新的授权floor。实现使用不带create标志的日志打开路径及已有授权store的禁止创建模式，不用exists后再创建的检查；新开失败不会预留新的成员序号或打开成员socket。首次未受管启动及M6/Guest等其它Journal调用仍保留原入口行为，不新增持久字段或公开配置。此规则不检测另一份格式合法的旧文件组合，也不抵御本地管理员同时替换绑定和全部状态，恢复仍需外部新鲜性核验。

Node只读Arc<State>与可用性标记在磁盘worker成功后整体发布，pending期间数据许可关闭但保留路径规划提示，避免单纯IP配置变化重置身份/Session。发送公共入口、完整已认证路径的成员/Relay角色、解密投递及无时钟receive_ip缓存读取都重验M8。Installer仅新增只读hops(path)访问器供app权限检查，不改PathManager状态流、DATA/Noise/Counter/Label/HopAuth/Replay或M7调度语义。

M8独立预留32MiB，旧默认资源上限不自动提高；显式启用M8的宿主配置需提供对应额外预算。M8输出子预算8对象/秒，仍受现有transport/native硬预算约束；最大快照传输截止据此为900秒，不是授权有效期。Peer未签名摘要不同只拒绝该提示；仅根签检查点/有效seal证明的冲突才关闭允许视图。

submit_config成功表示进入有界内存待提交队列，不等于COMMITTED或持久确认；客户端保留签名Op并可在重启后重提交，OpID幂等。无签发者/无Peer时保留最多64个提案并周期转发；只有签名确认日志和其同步进度有持久承诺。ACK只在持久写入及ACL物化后发送，Peer ACK不推进本地head。

M8-02阶段M6/M8共存曾显式拒绝。M8-03已有能力上限；当前首次启用须先 M8 后 M6（见[模式决定](member-management-history.md)），每次视图发布重新绑定M6 Plane，旧写/接收逐资源检查M8管理权限，Guest context同时检查共享ready/version，M6只能进一步拒绝；已解除互斥。Guest实际地址映射已按用户批准的per-cap ADR实现，范围见M8-03 Gate；权限组件通过与Guest内核地址验证仍分别归档。

M8P1为Realm绑定的IPAM本地镜像：124B上下文前缀及两个固定1MiB槽，父对两槽逐个解码验签并比较generation/attempt/终态水位。Config和IPAM共用容量1后台worker；候选先落盘后发布，任一I/O失败关闭允许视图。同步ACK只说明COMMITTED head及ACL物化，不代表外部内核已完成；member运行时显式require_address_routes，只有owned adapter执行成功且版本相符才confirm_address_routes并报告business_materialized。

### 宿主恢复错误边界

核心merge_history验证内存完整历史并保留本地前缀；宿主启动恢复返回任何错误均不得构造可用Node。运行时导入先验根签快照，再处理有界内容：已确认有效状态无法留存时必须撤下M8允许视图，不能忽略CAPACITY继续运行；未验签的超长/畸形输入只拒绝，不能让Peer通过无效输入poison业务。局部诊断/隔离事实也要持久保留，不能仅保存已提交日志后丢掉它们。

### 补充对象与快照传输

Checkpoint固定为 `M8K1|schema:u16|network[32]|epoch:u64|seq:u64|commit_id[32]|state_digest[32]|signature[64]`，签名域 `mesh-config-checkpoint-v1\0`，覆盖除签名外全部规范字节。它不含expires，不是业务运行心跳。

Snapshot固定外壳 `M8S1|schema:u16|network[32]|epoch:u64|base_seq:u64|base_commit[32]|state_len:u32|canonical_state[state_len]|signature[64]`，state≤4MiB。签名域 `mesh-config-snapshot-v1\0`；SnapshotID=BLAKE3(`mesh-config-snapshot-id-v1\0`||完整快照)。canonical_state按有界typed表和完整ID严格排序编码，包含第2节规定的全部撤销/删除/作者seq事实；具体表的固定字段复用ConfigAction，不接受无类型任意JSON。

SnapshotManifest含SnapshotID[32]和total_len:u32；SnapshotFetch含SnapshotID[32]和chunk_index:u32；SnapshotChunk含SnapshotID[32]、chunk_index:u32、length:u16及最多896B字节（共同头51+32+4+2+896=985）。一次只接收一个本地请求的快照、在途最多8块、总量4MiB加固定前缀；先写owned临时文件、完整校验ID/签名/floor后原子导入，不边接块边授权。重启通过持久base/head重抓，不把未确认片段视为续传成功。

## Alternatives considered

SQLite能减少手写存储逻辑，但当前固定有界日志可复用成熟文件防护与双slot恢复模式，不新增依赖。普通append WAL较省写放大，但需要额外的durable-head与损坏尾部判定；首版采用等效原子双slot，不静默丢弃可能包含已确认撤销的坏尾。只重发最新对象不能补丢失依赖，拒绝。

模式绑定缺失时按已有成员Journal一律拒绝，会误拒正常未受管重启；另存模式标记或重解释Journal/auth字段会改变持久契约。本轮仅收紧显式恢复意图，不采用上述两种扩大范围的方案。

## Verification

[源码绑定的阶段Gate](../evidence/m8-02/gate-final.json)：core29项、app管理23项（21项完整集成+2项审查修正定向）、既有Path31项通过，workspace build/fmt/Clippy通过；独立ACCEPT_PERSISTENCE_SCOPED与ACCEPT_RUNTIME_SCOPED，未决P0/P1=0。原失败、审查原文与父修正闭环见验证索引，不重跑既有昂贵Gate。

分区、乱序、重复、丢失及重启后相同head和物化摘要；假ACK/进度不漏同步；海量缺失请求/依赖不越界；真实文件重开、破损任一slot、写失败poison、旧快照/丢撤销/同seq异hash均拒绝。源码未变不重复跑重型测试。

## Consequences

固定双slot写放大和4096条容量均需实测，不宣称长期生产吞吐；签名快照不能抵抗本地管理员同时替换根与全部磁盘状态。在线压缩不是清空安全墓碑，若无法证明保留完整则不压缩、明确停写。
