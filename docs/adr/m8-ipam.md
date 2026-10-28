# ADR M8：双栈地址声明、冲突冻结与路由视图

Status: implemented

用户确认长期有效/显式撤销及Guest per-cap方案后实现。范围见[阶段Gate](../evidence/m8-03/gate-final.json)；观测和最终联合测试不在本ADR验收内。

## Problem

当前Node IP由身份派生、Bridge每次重建映射；没有可独立更新的地址租约管理器。M8必须将身份与IP分开，又不能把未经授权的签名声明当有效路由，或因重编号重建Noise/重用Counter。

## Decision

唯一性域为(NetworkID,RealmID,IP)，RealmID是非零16B。最多16池、1024保留Claim、128 ACTIVE普通成员、32活Guest；每(node,pool,family)最多一个普通ACTIVE租约，Member和Guest池均可使用IPv4或IPv6 ULA，attempt最多16。所有Claim/队列/到期水位纳入管理资源预算。VIP保留原ServiceID绑定，普通Pool不能覆盖现有VIP空间或重叠的同Realm池；跨Realm重复数值IP必须通过显式Realm上下文区分，不能在一个TUN视图混入歧义路由。

池前缀必须规范化，IPv4拒绝组播/广播/未指定/loopback，/30及更大排除池网络与广播端点，/31遵循RFC3021、/32单地址可用；IPv6仅ULA池，默认随机RFC4193 /48后按/64划分，随机使用OS CSPRNG，不能从NodeID伪造随机全局前缀。地址候选为BLAKE3(domain,Network,Realm,Node,Pool,attempt)在可用host空间确定映射，不遍历超大IPv6空间。

AddressClaim是独立域分离签名资源对象，字段包括ClaimID、Network、Realm、Pool、Node、IP、kind、policy_epoch、generation、valid_until、authority_proof及签发公钥/签名。ClaimID从规范签名字节派生，不自引用。动态声明必须由对应Node公钥签，且该公钥对应的Principal拥有该池当前allocate_addresses能力；身份域仍不同，不把成员资格自动转换为分配能力。静态保留由经治理确认的ReserveAddress产生，保留其操作/根seal证明。普通签名声明不得伪造静态kind；Guest还必须匹配当前已验有期限服务授权及GuestPolicy，由该授权的实际Member Host以其Guest池allocate_addresses能力代签并绑定Guest crypto NodeID；Guest自己不因此取得管理能力或正式成员身份。VIP必须绑定实际ServiceID，不能作为普通NodeIP。

治理单写者只确认池/保留/权限，不为每个动态候选提供全局唯一仲裁。动态声明在有效池委派及原成员授权下本地选择：UNASSIGNED→PROPOSED→TENTATIVE（至少2秒观察窗口）→ACTIVE。观察窗口不证明分区期间全网唯一；短分区仍可有双ACTIVE。治理签发者离线不会撤销已有池委派；节点可继续按最后确认池配置管理动态候选，不要求每Claim根确认或在线证明。收到有效撤销或显式租约到期后立即停止，不承诺断网远端即时获知撤销。

冲突先从原子有效路由视图撤下同地址的所有冲突声明，再裁决：两份静态保留冻结为CONFLICT，必须治理Release/新保留解决，不按Node排序选静态赢家；静态与动态冲突静态优先，动态输家进入RENUMBERING；动态按更高policy_epoch优先，再按较小NodeID、较小ClaimID优先。赢家也必须重新经过无冲突TENTATIVE才ACTIVE；generation仅在同Node/池的显式续租/重编号增加，不允许借任意大generation压过其它Node。输家attempt单调递增并避开本轮已知占用地址，16次耗尽停在UNASSIGNED并报警，不无限振荡。到期/撤销/RELEASED先失去权限和路由，再回收可用地址，旧generation/已撤销ClaimID不能重放复活。

### 资源声明编码

Node签名声明规范字节为 `M8A1|schema:u16=1|network[32]|realm[16]|pool[16]|node[32]|address[17]|kind:u8|policy_epoch:u64|generation:u64|valid_until:u64|authority_proof[32]|author_public[32]|signature[64]`，固定272B（旧草稿372B是长度求和错误，字段序列和签名语义不变，不补未定义padding）。签名域 `mesh-address-claim-v1\0` 覆盖签名前全部字节；ClaimID=BLAKE3(`mesh-address-claim-id-v1\0`||完整已签字节)，不内联自引用ID。该对象仅接纳Dynamic/Guest，不接纳伪装Static/Vip；Static由ReserveAddress seal产生，VIP保持原Registry ServiceID的只读绑定并校验保留/普通池不冲突，不因kind字段自报获得优先级。

### 路由与现有代码接线

只有ACTIVE、当前授权有效且无冲突的Claim才进入完整不可变版本化地址视图；Bridge在一次pump及FIFO重验期间使用同一版本，排队包在版本变化后重验源/目的/授权，不复用旧地址缓存。原Session仍绑定NodeID，地址变化不触及Noise、HopAuth、Label、Counter或M7流调度。

Guard必须同时覆盖Node::send_ip_active、send_packet_active（加密/消耗Counter之前）以及解密后inbox入队、receive_ip交付处，不能只检查Bridge，也不能放入Linux专用cfg。无时钟的receive_ip使用托管视图版本及本地单调deadline二次校验，丢弃撤销/变址后旧队列；不改变公共DATA字节。旧service_policy/policy_frontier/Guest/Exposure/Registry路径取M8允许交集，M6 Policy在托管模式只能进一步否决、不能单独授予。

不新造与现有controller重复的PathManager/RouteManager；增加管理物化适配器，计算owned namespace中地址/路由delta，并对每次操作核验命名空间所有权。撤销旧路由与允许映射先于新增；内核更新失败时不发布新允许视图，保留错误并报告未物化。TUN驱动仍只处理合法IP包，不新增宿主地址、默认路由或跨网NAT。ACL使用认证peer NodeID和资源，不以源IP单独授权。

原M6 Guest保持独立leaf，默认禁止Gossip、Transit、管理和横向访问；无L3需求的未来HTTPS访客不分配IP。本阶段不新增HTTPS Edge。

## Alternatives considered

根为每个动态租约在线仲裁能严格唯一，却失去计划要求的分区冲突/合并场景；采用有界观察加确定性冲突恢复，明确不承诺全网严格唯一。直接按签名hash选静态赢家最省事，但会悄悄改变静态地址所有权，拒绝。继续将IP从NodeID派生不能实现静态池与重编号，改用独立Claim视图。

## 当前实现与待决边界

普通成员IPAM已有纯Core、M8P1局部双槽镜像、CONTROL Claim接收、单一有界后台worker及完整原子地址视图。静态物化条目的内部ID是network/raw ReserveAddress ID/root OpID/pool版本的域分离hash，防止管理员可选的静态资源ID与Node签名Claim指纹互相覆盖；管理Release仍使用原始治理ClaimID。地址版本变更不改身份/Session，实际UDP定向用例核对epoch不变、拒绝旧地址不消耗Counter、新地址继续单调计数。

owned namespace适配器先撤旧host routes/addresses再增加，仅/32和/128，不改TUN驱动、默认路由、NAT、sysctl或宿主网络。相同已物化版本不执行ip命令；配置/磁盘pending时撤回本适配器安装的业务地址/路由，保留内核自身link-local状态；内核失败不确认新允许视图。TCP只新增只读queued DATA识别，旧授权版本的加密排队帧不能拆半截删改，必要时经原endpoint撤退关闭该carrier，E2E Session/Counter不重建。

Guest按[已批准的per-cap地址ADR](m8-guest-addressing.md)实现：proof引用Grant/cap，Host逐池检查Root ALLOCATE能力，Guest lease/floor/key独立；实际独立双栈地址经Bundle与opaque context绑定到原leaf。Guest不入普通成员/普通路由，管理I/O pending暂停数据，过期/撤销关闭对应tuple与owned地址，不误删另一cap。

## Verification

双栈候选与租约；有效签名但池/能力/Node不匹配拒绝；并发动态声明及分区合并先撤冲突路由再收敛；静态冲突冻结；Guest到期和旧租约重放拒绝；真实owned TUN地址变更、旧路由清理、排队包失效及原身份/Session/Counter语义不变。容量/attempt耗尽显式拒绝，不无限等待。

## 容量失败与恢复

M8-05补齐静态保留物化的边界：Root已经确认的有效静态保留若因payload+floor总额1024无法留存，必须返回M8_CAPACITY并撤下旧ACTIVE视图，而不是静默跳过并报告正常。refresh保留全部安全floor，tick/accept/decode_store均传播错误；宿主沿用materialization_failed关闭允许视图，饱和镜像重启也拒绝。新增RED/green与恢复拒绝断言见最终证据。永久floor不为继续分配而回收，长期运维必须考虑Epoch/容量上限，未实现自动迁移。

## Consequences

观察窗口不是严格唯一性证明；业务如需严格唯一必须另选独占地址块或在线仲裁ADR，不伪称本模式满足。内核地址/路由不是跨多对象事务，适配器以先撤销和失败关闭补偿，不把纯内存视图测试冒充内核成功。
