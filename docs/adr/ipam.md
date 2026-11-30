# 双栈地址声明、冲突冻结与路由视图

本篇定义地址租约的唯一性域、声明对象字节、冲突裁决顺序，以及地址视图如何接入现有发送/接收路径。

## 问题

当前 Node IP 由身份派生、Bridge 每次重建映射，没有可独立更新的地址租约管理器。地址需要与身份分开，又不能把未经授权的签名声明当有效路由，也不能因重编号重建 Noise 或重用 Counter。

## 决定

唯一性域为 `(NetworkID, RealmID, IP)`，RealmID 是非零 16B。最多 16 池、1024 保留 Claim、128 ACTIVE 普通成员、32 活 Guest；每 `(node,pool,family)` 最多一个普通 ACTIVE 租约，Member 和 Guest 池均可使用 IPv4 或 IPv6 ULA，attempt 最多 16。所有 Claim/队列/到期水位纳入管理资源预算。VIP 保留原 ServiceID 绑定，普通 Pool 不能覆盖现有 VIP 空间或重叠的同 Realm 池；跨 Realm 重复数值 IP 必须通过显式 Realm 上下文区分，不能在一个 TUN 视图混入歧义路由。

池前缀必须规范化，IPv4 拒绝组播/广播/未指定/loopback，/30 及更大排除池网络与广播端点，/31 遵循 RFC3021、/32 单地址可用；IPv6 仅 ULA 池，默认随机 RFC4193 /48 后按 /64 划分，随机使用 OS CSPRNG，不能从 NodeID 伪造随机全局前缀。地址候选为 BLAKE3(domain,Network,Realm,Node,Pool,attempt) 在可用 host 空间确定映射，不遍历超大 IPv6 空间。

AddressClaim 是独立域分离签名资源对象，字段包括 ClaimID、Network、Realm、Pool、Node、IP、kind、policy_epoch、generation、valid_until、authority_proof 及签发公钥/签名。ClaimID 从规范签名字节派生，不自引用。动态声明必须由对应 Node 公钥签，且该公钥对应的 Principal 拥有该池当前 `allocate_addresses` 能力；身份域仍不同，不把成员资格自动转换为分配能力。静态保留由经治理确认的 ReserveAddress 产生，保留其操作/根 seal 证明。普通签名声明不得伪造静态 kind；Guest 还必须匹配当前已验有期限服务授权及 GuestPolicy，由该授权的实际 Member Host 以其 Guest 池分配能力代签并绑定 Guest crypto NodeID；Guest 自己不因此取得管理能力或正式成员身份。VIP 必须绑定实际 ServiceID，不能作为普通 NodeIP。

治理单写者只确认池/保留/权限，不为每个动态候选提供全局唯一仲裁。动态声明在有效池委派及原成员授权下本地选择：`UNASSIGNED → PROPOSED → TENTATIVE`（至少 2 秒观察窗口）`→ ACTIVE`。观察窗口不证明分区期间全网唯一；短分区仍可有双 ACTIVE。治理签发者离线不会撤销已有池委派；节点可继续按最后确认池配置管理动态候选，不要求每 Claim 根确认或在线证明。收到有效撤销或显式租约到期后立即停止，不承诺断网远端即时获知撤销。

冲突先从原子有效路由视图撤下同地址的所有冲突声明，再裁决：两份静态保留冻结为 CONFLICT，必须治理 Release/新保留解决，不按 Node 排序选静态赢家；静态与动态冲突静态优先，动态输家进入 RENUMBERING；动态按更高 policy_epoch 优先，再按较小 NodeID、较小 ClaimID 优先。赢家也必须重新经过无冲突 TENTATIVE 才 ACTIVE；generation 仅在同 Node/池的显式续租/重编号增加，不允许借任意大 generation 压过其它 Node。输家 attempt 单调递增并避开该次重编号时已知占用地址，16 次耗尽停在 UNASSIGNED 并报警，不无限振荡。到期/撤销/RELEASED 先失去权限和路由，再回收可用地址，旧 generation/已撤销 ClaimID 不能重放复活。

### 自动选池与 `preferred_ip`

节点按 PoolID 顺序发现本 Realm 已确认的 Member 池，只在当前成员允许 `data` 且持有覆盖该池的有效 `allocate_addresses` grant 时申请。同一 Realm 的 IPv4、IPv6 池分别申请；Guest 池和本节点已有静态保留的池不走普通动态申请。运行时默认启用自动申请，调用方可通过 `Node::set_auto_claim_policy` 为每个地址族设置本地偏好或关闭自动申请。关闭不提前释放现有租约，偏好变更在后续申请或续租时生效。

`preferred_ip` 只影响本地候选选择，不加入 `M8A1`，也不赋予额外权限或裁决优先级。偏好应用于包含该地址的已授权池；若该地址族还没有已授权池，则等待授权。已指定池的偏好若不在池内、地址族不匹配，或属于网络、广播等不可用端点，则返回 `MANAGEMENT_OUT_OF_POOL`。未占用的初始偏好仍需经过 `TENTATIVE` 观察。若偏好已被本地视图中的其他声明占用，或分区合并后本节点输掉该地址，普通模式先保留仍无冲突的当前最高世代 live 地址并原位续租，没有这样的地址才改用避开已知占用的确定性候选，保留与候选都不可得时返回 `MANAGEMENT_ATTEMPTS`；严格模式拒绝替代地址并返回 `MANAGEMENT_PREFERRED_IP_CONFLICT`，不影响其它池的租约更新。

首选地址空闲且 `attempt` 未满时，按当前最高世代声明的状态和地址（live 即 `PROPOSED`、`TENTATIVE`、`ACTIVE`、`CONFLICT`）决定计数：没有 live 声明就直接采用首选地址，`attempt` 不变，首次选择即取 0；现有 live 声明就在该地址上则原位续租，同样不变；现有 live 声明在别的地址上则采用首选地址并加一。这一步只看该 `(node, pool, family)` 键最高世代的那条记录，更早世代的 `ACTIVE` 记录不参与判断。上一条记录处于 `EXPIRED`、`RELEASED` 或 `UNASSIGNED` 时同样视为没有 live 声明，再选首选地址不加一；`RENUMBERING` 不是 live 记录，但再选首选地址仍加一，避免借撤回绕过上限。最高世代记录处于 `EXPIRED` 或 `RELEASED` 时，更早世代的 `ACTIVE` 仍可能留在发布的地址视图里，但候选选择不把它当作续租或保留的依据。确定性候选每选一次加一，因此没有 live 声明、也没有可用首选地址的首次选择是第 1 次。`attempt` 只在本节点提出申请时变化，远端冲突与撤销不改变它，修改 `preferred_ip` 也不重置计数，计数持久保存在既有 floor 中且只增不减，上限 16。

预算用尽（`attempt` 已达 16）后的实际结果：

- 首选地址被其它 live 声明或静态保留占用：严格模式返回 `MANAGEMENT_PREFERRED_IP_CONFLICT`，这一判断先于预算判断；普通模式先保留仍无冲突的当前最高世代 live 地址并原位续租，不加一，没有这样的地址才改走确定性候选并加一，保留与候选都不可得时返回 `MANAGEMENT_ATTEMPTS`。
- 首选地址空闲且就是现有 live 地址：两种模式都原位续租，不加一、不报错。
- 首选地址空闲但需要迁移：严格模式返回 `MANAGEMENT_ATTEMPTS`；普通模式改走保留分支，只有现有 live 地址未被占用时才保留并原位续租，否则返回 `MANAGEMENT_ATTEMPTS`。
- `attempt` 从 15 增到 16 的候选仍可进入观察，已达 16 后不再接受需要计费的新候选。
- 未设置首选地址时严格模式与普通模式一致：有 live 记录就原位续租，此时不再做占用检查，冲突交给仲裁；没有则走确定性候选，`attempt` 到 16 后返回 `MANAGEMENT_ATTEMPTS`。

普通成员的自动申请不传播 `MANAGEMENT_ATTEMPTS`：每个池只把 `MANAGEMENT_OUT_OF_POOL` 和 `MANAGEMENT_PREFERRED_IP_CONFLICT` 返回给调用方，其余拒绝（含 attempt 与容量耗尽）按池丢弃，其它池的申请照常提交并落盘，因此普通成员的自动申请下预算耗尽没有错误返回；直接调用 `propose_with_preference` 才会看到该错误。此时既有声明若在仲裁中失败并处于 `RENUMBERING`，会在下一次刷新停在 `UNASSIGNED`，只能从本地阶段统计看到。

此规则把需要计费的候选选择限制在 16 次，不能保证地址完全不发生切换。显式修改用户偏好与原配置的首选地址暂时恢复空闲，目前没有新的持久信号加以区分；如需区分两者，应另行确定语义。

分区内两个节点仍可能同时将同一偏好置为 `ACTIVE`。合并时先从有效视图撤下该地址，继续执行原有静态优先及 `(policy_epoch DESC, NodeID ASC, ClaimID ASC)` 裁决；赢家重新观察后才恢复路由。严格模式只阻止输家改用替代地址，不能阻止撤回冲突路由，也不提供分区期间的全网唯一性。

### 资源声明编码

Node 签名声明规范字节为 `M8A1|schema:u16=1|network[32]|realm[16]|pool[16]|node[32]|address[17]|kind:u8|policy_epoch:u64|generation:u64|valid_until:u64|authority_proof[32]|author_public[32]|signature[64]`，固定 272B。签名域 `mesh-address-claim-v1\0` 覆盖签名前全部字节；ClaimID=BLAKE3(`mesh-address-claim-id-v1\0`||完整已签字节)，不内联自引用 ID。该对象仅接纳 Dynamic/Guest，不接纳伪装 Static/Vip；Static 由 ReserveAddress seal 产生，VIP 保持原 Registry ServiceID 的只读绑定并校验保留/普通池不冲突，不因 kind 字段自报获得优先级。

### 路由与发送路径接线

只有 ACTIVE、当前授权有效且无冲突的 Claim 才进入完整不可变版本化地址视图；Bridge 在一次 pump 及 FIFO 重验期间使用同一版本，排队包在版本变化后重验源/目的/授权，不复用旧地址缓存。原 Session 仍绑定 NodeID，地址变化不触及 Noise、HopAuth、Label、Counter 或路径调度。

Guard 必须同时覆盖 `Node::send_ip_active`、`send_packet_active`（加密/消耗 Counter 之前）以及解密后 inbox 入队、`receive_ip` 交付处，不能只检查 Bridge，也不能放入 Linux 专用 cfg。无时钟的 `receive_ip` 使用托管视图版本及本地单调 deadline 二次校验，丢弃撤销/变址后旧队列；不改变公共 DATA 字节。既有 service_policy/policy_frontier/Guest/Exposure/Registry 路径取本层允许交集，托管模式下既有策略只能进一步否决、不能单独授予。

不新造与现有 controller 重复的 PathManager/RouteManager；增加管理物化适配器，计算 owned namespace 中地址/路由 delta，并对每次操作核验命名空间所有权。撤销旧路由与允许映射先于新增；内核更新失败时不发布新允许视图，保留错误并报告未物化。TUN 驱动仍只处理合法 IP 包，不新增宿主地址、默认路由或跨网 NAT。ACL 使用认证 peer NodeID 和资源，不以源 IP 单独授权。

Guest 保持独立 leaf，默认禁止 Gossip、Transit、管理和横向访问；无 L3 需求的 HTTPS 访客不分配 IP，也不提供 HTTPS Edge。

### 落地约束

普通成员 IPAM 包括纯 Core、Realm 绑定的双槽本地镜像、CONTROL Claim 接收、单一有界后台 worker 及完整原子地址视图。静态物化条目的内部 ID 是 network/raw ReserveAddress ID/root OpID/pool 版本的域分离 hash，防止管理员可选的静态资源 ID 与 Node 签名 Claim 指纹互相覆盖；管理 Release 仍使用原始治理 ClaimID。地址版本变更不改身份/Session：epoch 不变，拒绝旧地址不消耗 Counter，新地址继续单调计数。

owned namespace 适配器先撤旧 host routes/addresses 再增加，仅 /32 和 /128，不改 TUN 驱动、默认路由、NAT、sysctl 或宿主网络。相同已物化版本不执行 ip 命令；配置/磁盘 pending 时撤回本适配器安装的业务地址/路由，保留内核自身 link-local 状态；内核失败不确认新允许视图。TCP 只新增只读 queued DATA 识别，旧授权版本的加密排队帧不能拆半截删改，必要时经原 endpoint 撤退关闭该 carrier，E2E Session/Counter 不重建。

Guest 按[Guest 地址粒度](guest-addressing.md) 实现：proof 引用 Grant/cap，Host 逐池检查根分配能力，Guest lease/floor/key 独立；实际独立双栈地址经 Bundle 与 opaque context 绑定到原 leaf。Guest 不入普通成员/普通路由，管理 I/O pending 暂停数据，过期/撤销关闭对应 tuple 与 owned 地址，不误删另一 cap。

## 未采用

根为每个动态租约在线仲裁能严格唯一，却失去分区冲突/合并场景；采用有界观察加确定性冲突恢复，明确不承诺全网严格唯一。直接按签名 hash 选静态赢家最省事，但会悄悄改变静态地址所有权，拒绝。继续将 IP 从 NodeID 派生不能实现静态池与重编号，改用独立 Claim 视图。

## 验证要求

双栈候选与租约；有效签名但池/能力/Node 不匹配拒绝；并发动态声明及分区合并先撤冲突路由再收敛；静态冲突冻结；Guest 到期和旧租约重放拒绝；owned TUN 地址变更时旧路由清理、排队包失效，身份/Session/Counter 语义不变。容量/attempt 耗尽显式拒绝，不无限等待。

## 容量失败

根已确认的有效静态保留若因 payload+floor 总额 1024 无法留存，必须返回 MANAGEMENT_CAPACITY 并撤下旧 ACTIVE 视图，而不是静默跳过并报告正常。refresh 保留全部安全 floor，tick/accept/decode_store 均传播错误；宿主沿用 materialization_failed 关闭允许视图，饱和镜像重启也拒绝。永久 floor 不为继续分配而回收，长期运维必须考虑 Epoch/容量上限；本保存格式未定义自动迁移。

## 限制

观察窗口不是严格唯一性证明；业务如需严格唯一必须另选独占地址块或在线仲裁方案，不能声称本模式满足该要求。内核地址/路由不是跨多对象事务，适配器以先撤销和失败关闭补偿，纯内存视图测试不能当作内核成功。

地址与路由的运维边界见 [operations](../operations.md)，Claim 字节与传输见 [protocol](../protocol.md)，Guest 启用时的地址绑定见 [guest-runtime](../guest-runtime.md)。
