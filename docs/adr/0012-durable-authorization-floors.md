# ADR 0012：持久化接收授权水位

## 状态与范围

采用。此组件独立于 Node，父集成负责注册模块、验证 Authority 签名、连接接收路径与重启恢复流程。本决策补齐 MSQ1 出站序号日志不能覆盖的接收授权 revision、过期和本地撤权水位。

只保存已由宿主验证的公开 Ticket 及授权状态标志，不保存私钥、业务密钥、Session、Label、Counter，也不恢复活邻接。epoch 与 boot 在启动时重建；重启后可从经Authority重新验签且proven的行恢复身份公钥授权，但不能把持久Ticket/proven直接当活跃连接；所有邻接、业务Session与Path仍必须重新Cookie/Noise/READY。pending行只恢复floor，须新的Subject证明才授予角色。proven还包含显式operator配置的Bootstrap公钥授权这一可信宿主例外；它不是远程可下发的准入配置，不证明活邻接，后续通信依旧必须Cookie/Noise。

## 文件格式

固定文件长度为 194712 字节，所有整数使用大端序：

- 68 字节前缀：`MSF1 | network[32] | owner[32]`。
- 两个固定的 97322 字节 slot，各为 `generation:u64 | count:u16 | rows[512][190] | sha256[32]`。
- 每行保存 189 字节 Ticket 与 1 字节 flags：bit0 member、bit1 proven、bit2 denied、bit3 cached；未知位拒绝。
- 有效行按从 subject 导出的 NodeID 严格递增，不允许重复；未使用行全部为零。Ticket 必须结构合法且属于前缀指定的网络；已撤销 Ticket 必须带 denied。
- 哈希为 SHA-256，输入依次为 `mesh-authorization-store-v1\0`、完整前缀、slot 除末尾哈希的全部字节。

初始两个 slot 分别为 generation 1 和 0 的空表。每次更新完整写入 inactive slot，`sync_all` 成功后才发布内存状态。加载要求两个 slot 均合法且 generation 相邻，再选择较新的版本；任何一个 slot 损坏、截断、异常长度或撕裂均失败关闭，绝不静默选择旧 slot。

最多保存 512 个不同 subject，即 member 表与 Authority cache 的有界并集。floor 永不驱逐，过期及撤权不删除，容量耗尽拒绝新增 subject，仍可更新已有 subject。

## 接口契约与状态转换

`Store::open` 绑定网络和本地 owner。`entries` 用Result提供持久提交后的快照条目，`resources(&self)` 返回占用的 subject 数，`ensure_healthy` 检查实例是否仍可用于授权。

`check_ticket` 只检查低 revision 和同 revision 异文，不代替签名、Authority、网络或时效校验。`remember` 的调用者必须事先完成签名和信任根验证；组件另做 Ticket 结构与网络校验。

- 低 revision 返回 `STALE_REVISION`；同 revision 异文返回 `REVISION_CONFLICT`。
- 更高 revision 可恢复权限：proven 使用入参，denied 重设为 Ticket.revoked。member 与 cached 保留历史 true 或本次入参。
- 同票合并标志，原 denied 不会被清除；试图以 proven=true 恢复已 denied 的同票返回 `LOCAL_MEMBER_REVOKED`。
- `deny` 只标记已知 subject；未知 subject 不建立预置 denylist。
- `expire(wall)` 将 expires <= wall 的所有条目标为 denied，不删除任何水位。
- `pending_proof` 仅对相同 Ticket、尚未 proven、未 denied 且未 revoked 的条目成立。`denied` 按当前 revision 判断。

提交期间的编码、generation 耗尽、写入或同步失败会 poison 实例；不发布候选状态、不回退重试，后续有 Result 的授权操作拒绝。poison 后 `entries` 返回错误而不是空表、`denied` 为 true、`pending_proof` 为 false，宿主应终止使用并报告错误。输入验证、revision 冲突和容量拒绝不改变已提交状态，也不 poison 健康实例。

## 文件与状态配对策略

沿用序号日志的 Linux 文件防护：0600 创建、O_NOFOLLOW、O_CLOEXEC、有效 UID 属主检查、regular-file 检查、禁止 group/other 权限、非阻塞独占 `File.try_lock`。新建文件先同步文件，再同步父目录。宿主必须提供可信且由其拥有的父目录。

缺文件且 allow_create=false 返回 `AUTHORIZATION_STORE_REQUIRED`。require_new=true 而路径已存在返回 `STATE_PAIR_MISMATCH`，避免序号日志被删除重建、授权文件却仍保留时错误地拼接状态。宿主负责协调 journal 与本文件的初始化策略；本组件不对共享文件实施事务或自行删除状态。

## 威胁边界与拒绝的方案

哈希用于检测损坏和不完整写入，不是秘密认证码。恶意磁盘回滚、管理员同时删除所有持久状态、能重写文件并重新计算哈希的攻击者，不在本承诺内；需要抵抗这些攻击时应另行设计可信硬件或外部单调水位。

拒绝以下方案：

1. 只持久化出站序号：无法阻止重启后的旧接收授权重放。
2. 仅存最新快照、损坏时回退旧 slot：可能重新接纳已经撤销或过期的权限。
3. 对容量进行 LRU 驱逐或删除过期记录：会丢失 subject 的 revision floor。
4. 持久化业务密钥或活连接状态：扩大秘密暴露面，也不能代替本次启动的 PoP 与 epoch/boot 重建。
5. 由组件直接恢复信任或接入 Node：越过边界；接收 floor 查询、签名验证及 PoP 恢复由宿主接线。

## 验证

组件包含回归自测：重开后的 revision/deny、同票不可恢复而新 revision 可恢复、pending/proven 区分、到期保留水位、两个 slot 各自损坏及异常长度拒绝、并发锁定、错网络/owner、权限与软链接拒绝、创建配对策略、512 容量不驱逐，以及提交失败 poison 不发布候选状态。

本次实现代理未运行命令。父集成应注册模块后运行格式化、编译、clippy 与组件测试，并检查 Node 接收入口是否在应用权限前查询 floor、重启是否强制重新 PoP，以及 journal/store 缺失组合是否失败关闭。

## 宿主实际接线

Node将接收文件固定为sequence文件名追加`.auth`，不使用替换extension以免不同journal碰撞。journal仅未发过租约时允许首次初始化接收文件；若journal是此次新创建而auth已存在，或journal已释放过范围却缺auth，均失败关闭，不静默重建。所有保留Ticket在载入时按固定Authority集合及其原NotBefore重新验签，时效过期的行仍保留floor且标记denied；墙钟回拨不清denied。

成员表有专用trusted restore_floor：proven且未denied可恢复身份授权，pending保持非活跃直到apply在Subject证明后提升，而且不延长恢复时锚定的单调期限；denied只能由更高revision恢复。旧成员槽新授权与pending提升同样受128有效/256总槽限制，不能靠重授绕过活跃上限。Identity自身配置票据必须不低于持久floor且不能是同rev denied。

接收统一入口先check durable floor、cache floor与Authority/Subject证明；先在临时Members验证配额/时效，再sync持久状态，之后才提交Trust/角色。Authority独立grant先持久化pending floor再退休旧权限，不把缓存当Subject证明。显式本地撤权和已观察到期保存denied；内部版本/Boot退休不伪造成本地永久deny。旧成员revision到期时仅deny相同revision的持久行，不能误伤已经缓存的新pending授权。

授权store写入失败使实例poison：下一次poll在收包前返回错误，公共发送/会话/建路入口的租约检查也先ensure_healthy，不继续使用缓存Trust。失败的持久操作不能当作已接受授权/已持久撤销；宿主必须处理错误，不用旧slot兜底。全部接收状态、解码临时表及snapshot额外保守预留1MiB，durable_floors纳入资源计数。恶意磁盘回滚、任意未来时钟和管理员删除所有配对文件仍不在本威胁模型内。

单调期限在新进程中按当前可信wall与票面Expires重锚；不承诺不同进程本地Instant数值可比较，也不突破票面Expires。相同票在同一进程内的apply/PoP提升不续原deadline，已经写入denied的到期或撤权在重开后也不恢复。长期墙钟恶意回拨/磁盘回滚不由这项本地双slot完整性机制解决。

资源报告的durable_floors是实际保留条目数，不是授权可用性；另报authorization_healthy明确区分poison状态。不能以“计数非零”作为权限判断。
