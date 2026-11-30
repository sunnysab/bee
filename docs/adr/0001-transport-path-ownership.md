# ADR-0001：TransportPath、重绑定与双栈路径管理的边界

TransportPath 描述对端地址与本地 socket 的组合，不代表业务路径已安装。
DATA12B、MCTL25B、MCK142B、HopTag16B及HKDF/AEAD不变。本ADR不新增消息类型、TLV或MAC-only探测，不改变PATH事务。

## 公共契约和所有权

公共类型位于`bee_core::transport`，都是本地Rust DTO，不是线格式：

| 类型 | 契约与所有权 |
|---|---|
| NeighborId | NodeId别名；身份/成员/撤销由Trust及已完成Neighbor Noise负责 |
| TransportPathId | 非零u64、本进程内稳定，不是PathID或nonce，不能重启恢复旧认证 |
| Candidate | Network/Peer、interface/socket实例、UDP4/6、local/remote tuple及观测时间；observed_external_addr是我方映射观测，不是已验证Peer目的地 |
| PathChallenge | 本地pending记录绑定network、peer、path/path_generation、label、hop_epoch、local socket/tuple、remote tuple、随机id/token及到期；generation是u64 transport CAS世代，不是u32 PATH generation |
| PathState | Candidate/Challenged/Validated/Active/Rejected，仅描述transport；不得替代mesh-path的PATH_READY或Label生命周期 |
| 地址判定 | `is_unicast_ip`／`is_unicast_target` 只做形状检查（拒绝 unspecified、multicast、IPv4有限广播与端口 0）；`is_shared_address_space` 单独识别 `100.64.0.0/10`。可达性、授权与 allowlist 由 `TransportPolicy` 负责 |

时间统一本地单调毫秒。库结构持有普通字段并通过`&mut`串行事务；多Worker调用方必须用同一锁覆盖检查/提交，不为每Worker复制窗口或候选表。Session/Counter/密钥仍由现有模块唯一拥有，候选/调度器不得复制密码状态。

## 监听范围门禁

`Node::bind`／`bind_with_limits` 默认 `require_hop_auth = true`，并按 `DirectPolicy` 检查：任何单播目标都可配置，只拒绝 unspecified、multicast、IPv4有限广播与端口 0，同时受共享速率上限约束。需要 allowlist 的部署用 `--policy FILE` 载入受保护的主机策略文件，它只能收窄。`bind_trusted_lab` 仅在单元测试或 `--features lab` 构建中存在，是关闭 HopAuth 的唯一入口，只允许 loopback 监听与目标。TrustedLab 的线上编码不因编译门禁改变。地址形状不是 NAT/防火墙证明；隔离环境必须另由 harness 的 namespace 证据确认。

## 重绑定边界

- 未知tuple的DATA先按固定Label检查HOP模式/ACL/租约/当前Neighbor Epoch及MAC与重放预检，再分配/扣减Label速率。只能使用该Label已固定的key，不尝试多个key或TrustedLab。
- 候选认证是**只读预检**：不提交Hop replay、不修改Label/TTL、不缓存/转发触发DATA。已接受的旧Counter不得创建候选。正常已验证来源仍执行原认证后replay提交事务。
- 仅经验证预检的上下文可以传入重绑定状态机。候选总数/每Peer数/生存期/发送次数与字节均受限。相同候选重复观察不重置nonce、期限或已用信用。
- 既有签名PATH_PROBE字段id/path/challenge/candidate映射到PathChallenge本地记录；回复使用现有PATH_PROBE_ACK原样回显。完整上下文保存在pending记录，并在回复时重新检查当前Epoch/Label/租约/撤销和generation；不依赖未签名地址声明。
- 发到新tuple的挑战必须满足累计发送<=3*该候选实际收到的认证DATA字节，并受全局/IP/前缀/Neighbor预算约束。小包不能支付较大的签名PROBE时，只积累有界信用等待后续包，不能放宽3倍上限或伪称已迁移。
- ACK必须从候选remote tuple到达实际指定local socket，签名Origin/Recipient和token/id/path/candidate一致，Epoch和generation未变；单一事务最多提交一个候选，提交后旧generation回复无效。旧tuple继续工作直到切换，超时保留旧Active，提交后有冷却限制，不能收到旧包就覆盖新Active。
- 切换只改变Neighbor的已验证传输选择，不新建业务Session、不重置Counter、不改Path/Label/密文，不把旧key写成新key。目标socket必须是原收包socket，不能仅选同地址族第一个socket冒充绑定。

重绑定纯状态机位于`bee_core::rebind`，不负责验签或发包；Node是唯一集成/发布者。外层需要提供已认证上下文及随机数；任何界面问题在集成前回报，不自行追加线上字段。

## PathManager 边界

`bee_path::manager`只维护已READY路径的只读视图、质量、5-tuple流粘滞、有界Flow缓存与冷却/失效选择。候选/STUN观测不能直接产生可发送路径。视图包括PathID、目标Peer、业务Epoch、TransportPathId、地址族、next_hop及本地验证/到期时间、RTT/loss。

入口只接受已校验的 FlowKey。调用方只在 Installer 仍为 ACTIVE 且 Epoch 一致时发送；PathManager 不分配 Counter 或 Label，也不复制 Session。

## 备选与后果

- MAC-only小探测更省字节，但需要另定义ABI/KDF和独立审核；不采用。
- 收到合法MAC即更新tuple最省状态，但无法证明可达，允许记录包重放制造重定向，不采用。
- 将IP地址写入DATA或Hop KDF可绑定来源，但破坏冻结ABI或NAT切换/端到端解耦，不采用。

## 实际 socket 契约

运行时Endpoint是(remote address, local socket index)，Datagram在签名/缓存时固定它。poll、Cookie、Neighbor HalfOpen、Probe challenge及READY都使用真实index；本进程socket最多2个，Peer初始remote最多2个，验证对最多4个。Received.socket是实际收包index，供外层地址族与路径证据核对。便捷测试适配器调用同一生产校验核心，不以cfg(test)隐藏安全检查。

默认begin_neighbor_at保留显式remote选择；同族多网卡可用begin_neighbor_on选定本地socket。重绑定必须继续核验local地址/index与当前Epoch、源tuple，不以“同family第一个socket”代替。transport key仍属Neighbor/Epoch，不改KDF。
