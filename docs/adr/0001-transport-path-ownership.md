# ADR-0001：TransportPath、重绑定与双栈路径管理的边界

状态：已接受接口约定；功能与G-S1/M3仍待实现验收。日期：2026-10-20。

## 背景与不变量

L0在干净checkout `fb474d5`复跑154项测试和九CLI成功，但自动重绑定、raw-IP威胁实验及独立审核仍缺。现有PROBE仅支持nil Path/候选0，不能直接将MAC合法等同新tuple可达。启动横幅仍错误声称Cookie未实现，且未显示两个关闭的部署许可；本轮同步修正文案和机器字段，不改变许可。

DATA12B、MCTL25B、MCK142B、HopTag16B及HKDF/AEAD不变。本ADR不新增消息类型、TLV或MAC-only探测，不改变PATH事务。

## 公共契约和所有权

公共类型位于`mesh_core::transport`，都是本地Rust DTO，不是线格式：

| 类型 | 契约与所有权 |
|---|---|
| NeighborId | NodeId别名；身份/成员/撤销由Trust及已完成Neighbor Noise负责 |
| TransportPathId | 非零u64、本进程内稳定，不是PathID或nonce，不能重启恢复旧认证 |
| Candidate | Network/Peer、interface/socket实例、UDP4/6、local/remote tuple及观测时间；observed_external_addr是我方映射观测，不是已验证Peer目的地 |
| PathChallenge | 本地pending记录绑定network、peer、path/path_generation、label、hop_epoch、local socket/tuple、remote tuple、随机id/token及到期；generation是u64 transport CAS世代，不是u32 PATH generation |
| PathState | Candidate/Challenged/Validated/Active/Rejected，仅描述transport；不得替代mesh-path的PATH_READY或Label生命周期 |
| NetScope | LoopbackLab、IsolatedLab、ControlledPublic；当前ensure_lab拒绝ControlledPublic，不能通过配置枚举或环境变量自动解锁 |

时间统一本地单调毫秒。库结构持有普通字段并通过`&mut`串行事务；多Worker调用方必须用同一锁覆盖检查/提交，不为每Worker复制窗口或候选表。Session/Counter/密钥仍由现有模块唯一拥有，候选/调度器不得复制密码状态。

## 监听范围门禁

Node默认LoopbackLab，监听/Peer/入站来源均限制loopback。隔离NAT fixture使用显式bind_in_scope(IsolatedLab)，只准具体private/ULA/loopback地址，仍拒绝wildcard和global地址；ControlledPublic无条件返回PUBLIC_TEST_GATE_CLOSED。TrustedLab继续只允许loopback，不因IsolatedLab放宽。范围策略是地址约束，不是NAT/防火墙证明；隔离环境必须另由harness/ns证据确认，管理员不能把真实外部服务误标为Lab。

## B1 重绑定边界

- 未知tuple的DATA先做有界速率、固定Label的HOP模式/ACL/租约/当前Neighbor Epoch及MAC检查。只能使用该Label已固定的key，不尝试多个key或TrustedLab。
- 候选认证是**只读预检**：不提交Hop replay、不修改Label/TTL、不缓存/转发触发DATA。已接受的旧Counter不得创建候选。正常已验证来源仍执行原认证后replay提交事务。
- 仅经验证预检的上下文可以传入重绑定状态机。候选总数/每Peer数/生存期/发送次数与字节均受限。相同候选重复观察不重置nonce、期限或已用信用。
- 既有签名PATH_PROBE字段id/path/challenge/candidate映射到PathChallenge本地记录；回复使用现有PATH_PROBE_ACK原样回显。完整上下文保存在pending记录，并在回复时重新检查当前Epoch/Label/租约/撤销和generation；不依赖未签名地址声明。
- 发到新tuple的挑战必须满足累计发送<=3*该候选实际收到的认证DATA字节，并受G-S0全局/IP/前缀/Neighbor预算。小包不能支付较大的签名PROBE时，只积累有界信用等待后续包，不能放宽3倍上限或伪称已迁移。
- ACK必须从候选remote tuple到达实际指定local socket，签名Origin/Recipient和token/id/path/candidate一致，Epoch和generation未变；单一事务最多提交一个候选，提交后旧generation回复无效。旧tuple继续工作直到切换，超时保留旧Active，提交后有冷却限制，不能收到旧包就覆盖新Active。
- 切换只改变Neighbor的已验证传输选择，不新建业务Session、不重置Counter、不改Path/Label/密文，不把旧key写成新key。目标socket必须是原收包socket，不能仅选同地址族第一个socket冒充绑定。

重绑定纯状态机位于`mesh_core::rebind`，不负责验签或发包；Node是唯一集成/发布者。外层需要提供已认证上下文及随机数；任何界面问题在集成前回报，不自行追加线上字段。

## C1 PathManager边界

`mesh_path::manager`只维护已READY路径的只读视图、质量、5-tuple流粘滞、有界Flow缓存与冷却/失效选择。候选/STUN观测不能直接产生可发送路径。视图包括PathID、目标Peer、业务Epoch、TransportPathId、地址族、next_hop及本地验证/到期时间、RTT/loss。

入口接受已校验的FlowKey，不另写不完整的IP分片/扩展头解析器。只在现有Installer仍ACTIVE且Epoch一致时调用Node.send_ip；PathManager不分配Counter或Label，不复制Session，不执行单流聚合。首次实现仅限LoopbackLab/IsolatedLab；M3 Gate仍需自己的NAT矩阵和真实测量，不能以选择器单测替代。

## 工作流与分工

这是multi-seam工作，主Agent是唯一集成者：

| Lane | 隔离目录/所有权 | 下一验收 |
|---|---|---|
| Security-1 | `/tmp/bee-v03-rebind`；只写core/rebind.rs及其单测 | 纯状态机容量/credit/超时/Epoch/generation与并发，再由主Agent接Node |
| Security-2 | `/tmp/bee-v03-security-tests`；只写apps/security_tests.rs和隔离raw-IP harness | 真实UDP负例、raw-IP opt-in、合法/恶意混合实测 |
| Network | `/tmp/bee-v03-pathmanager`；只写path/manager.rs及apps/manager_tests.rs | 双栈同Session/Counter和Flow粘滞；不操作公网或宿主路由 |
| Reviewer | `/tmp/bee-v03-l0`只读冻结基线；后续新context复核集成HEAD | 有行号/可复现反例的独立审查，无未决高危才Go |
| Parent | 当前主树；shared DTO、模块注册、Hop预检/Label门禁、Node集成、命令、证据和提交 | 全量集成与Gate裁决 |

子代理全部DeepSeek，file-worker只有read/edit/write，file-reviewer只有read，不允许shell/搜索/嵌套代理/提交。父Agent核验命令并代各lane提交。不能把提示词目录限制声称成额外文件系统沙箱；工具白名单是配置事实，具体文件边界仍须父Agent检查diff。

## 备选与后果

- MAC-only小探测更省字节，但需要另定义ABI/KDF和独立审核；本阶段不采用。
- 收到合法MAC即更新tuple最省状态，但无法证明可达，允许记录包重放制造重定向，不采用。
- 将IP地址写入DATA或Hop KDF可绑定来源，但破坏冻结ABI或NAT切换/端到端解耦，不采用。
- 先独立模块后Node集成增加一次验收边界，但避免并行改核心入口。raw-IP可在user/net namespace中取得权限，不等于已通过安全场景；任何隔离准备失败标BLOCKED。

受控公网许可与生产许可分别保持false；新建公共DTO或一个单测通过不能关闭G-S1。小包等待挑战信用、表满拒绝和调度缓存到限行为必须如实报告，不以失败降级改善连通率。


## 实际socket契约补充

运行时Endpoint是(remote address, local socket index)，Datagram在签名/缓存时固定它。poll、Cookie、Neighbor HalfOpen、Probe challenge及READY都使用真实index；本进程socket最多2个，Peer初始remote最多2个，验证对最多4个。Received.socket是实际收包index，供外层地址族与路径证据核对。便捷测试适配器调用同一生产校验核心，不以cfg(test)隐藏安全检查。

默认begin_neighbor_at保留显式remote选择；同族多网卡可用begin_neighbor_on选定本地socket。重绑定必须继续核验local地址/index与当前Epoch、源tuple，不以“同family第一个socket”代替。transport key仍属Neighbor/Epoch，不改KDF。
