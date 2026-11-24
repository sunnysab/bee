# ADR：成员桥接支持 UDP 与 ICMP

状态：已实现

## 问题

`service::bridge::Bridge` 的收发与排队重验只调用 `tcp_flow`，普通 UDP 和 ping 在桥接处被丢弃。`send_mesh` 与包级成员、节点 ACL、地址所有权检查已支持 IP；测试 actor 的有限 UDP/ICMP 解析不能替代正式成员入口。

接收侧 `service_tcp_allowed` 还检查已声明 TCP Service 的端口，把所有协议直接套用会混淆 TCP/UDP 端口权限，直接删除又会丢掉既有 TCP 保护。

## 决定

### 成员数据与授权

正式成员 Bridge 在现有 IPv4/IPv6 TCP 之外接入 UDP、ICMPv4、ICMPv6。原公开 `tcp_flow` 保留语义，新增私有 `ip_flow` 供 Bridge 收、发与排队重验共用；不新增 CLI、配置项、SDK 公共函数、线上编码或持久格式。

- 所有协议都保留实际认证 peer、有效成员/data 资格、源地址属于该 peer、目的地址属于本机的检查。管理面启用时仍须健康已物化视图、当前节点资源 ACL 与有效地址租约；加密前、解密接纳与 inbox 交付的检查不变。
- TCP 继续调用原 `service_tcp_allowed`，保留 Registry、服务策略与 Service 允许交集。
- UDP 与 ICMP 使用成员节点的 L3 授权，不把 TCP Service 的数字端口当作 UDP Service 权限。当前不提供 UDP Service Registry、UDP Exposure、Guest UDP 或 DNS 配置；同一节点的 UDP 访问由节点 ACL 授权，不存在新的端口级 UDP ACL。
- 回复方向同样按原节点 ACL 检查，不自动授予反向流量；受管 ping 与 UDP 往返需要双向允许。
- Guest 仍走原独立 leaf 与授权，不因成员 Bridge 支持新协议而获得普通成员或横向访问权限。Native 仍使用原 scope/permit，不延长任何许可。

### 派生地址重合

非受管成员的 IPv4 由 NodeID 末两字节派生，只有 65536 种取值，两个以上有效成员可能与彼此或与本机重合。重合不得结束进程，也不得按 NodeID 顺序静默选中一个声明者。

- 每次物化按当前数据成员与有效租约重算。未重合地址占地址表一格，只有重合地址才另存一份短声明表。
- 同一地址有多个声明者时整体拒绝：既不作为本机地址，也不映射到任何对端。IPv6 用同一规则。其他地址仍可收发，本机至少有一个可用地址时仍能完成启动。
- 声明者减少后重算：仍是两个以上就继续拒绝，不退回给存活方；只剩一个时归这唯一声明者。
- 宿主路由与手工地址语义一致：冲突地址不进本机地址集，也不作为对端路由下发，绝不指向任一声明者。受管网络用治理分配的地址，不报告冲突。

重合是本地事实，不新增线上字段、配置项或持久格式。`Bridge::address_conflicts` 直接返回数组，每项为 `{"address":"<文本地址>","nodes":["<64 位小写十六进制>", ...]}`，地址升序，无冲突为空数组，发布为 `status.bridge.address_conflicts`。

### 宿主确认与冲突隔离

非受管宿主入口的两个时序问题各自独立处理，仍沿用原 host guard、受管分支的全停语义与每次收发前的会话/租约/授权重验。

- 等待宿主确认期间不停整个桥、不清空发往无关对端的队列。桥只持一张最近安全转发图：未确认时 `retain` 地址与 owner 都相等的条目（只删不加），精确 ACK 且版本与内容完全一致后才恢复完整图，内容未变则不复制。因此中间一次申请撤掉地址、最终申请恰好恢复它，也不会在确认前重新放行。
- 一旦观测到冲突，桥就从转发视图中排除该地址；队列重验、新包和接收共用这份视图。冲突解除后，宿主可以先恢复该地址的路由，桥仍需等待读空 TUN 才恢复转发。
- 即使没有观测到同时冲突，同一地址从一个成员改归另一个成员时也进入隔离。桥记住每个地址最近一次的唯一归属，即使中间没有任何成员使用该地址也保留。
- 只有本轮拥有可用的转发视图、宿主不再等待确认且一次非阻塞 TUN 读取确实返回空，才解除已无歧义地址的隔离。读预算仍为每轮 16 个包；若队列一直读不到空，该地址会继续隔离。
- 正式成员入口的授权记录最多 512 条，到期后不删除旧条目。每成员最多贡献两个派生地址，因此历史归属和隔离集的规模均有限。不经过成员授权的 `Bridge::new` 调用不受这个上限约束。

### 有界 IP 解析

先调用原 `validate_ip` 核验完整 IP 包。保留 IPv4 IHL=5、不接受 IP 分片；IPv6 只接受无扩展头的直接传输协议，不新增重组或扩展头遍历。未知协议与格式不完整的包明确拒绝，不借内核容错替代解析边界。

- TCP 使用原解析器，继续验证最小 20 字节、data offset 与非零端口。
- UDP 至少 8 字节，UDP length 必须等于 IP payload 长度，目的端口非零；源端口 0 按 UDP 标准允许。FlowKey 保留实际协议号与端口，不能与同端口 TCP 混用调度状态。
- ICMP 至少 8 字节，FlowKey 端口为 0。ICMPv4 接受 echo types 0/8（code=0）、destination unreachable type 3（code 0～15）、time exceeded type 11（code 0～1）、parameter problem type 12（code 0～2）；ICMPv6 接受 destination unreachable type 1（code 0～6）、packet too big type 2（code=0）、time exceeded type 3（code 0～1）、parameter problem type 4（code 0～2）与 echo 128/129（code=0）。更晚定义的 code 不在支持范围。按类型校验保留字段，拒绝 redirect、路由器/邻居发现、未知类型与非法 code。
- ICMP error 至少包含同族的完整被引用基础 IP header 与原报文前 8 字节；引用 IPv4 时 IHL 必须为 5，引用 IPv6 不遍历扩展头。引用头只用于结构核验，不作为身份或授权依据，也不据其为引用中的另一节点授予权限。引用包不要求完整原 payload，允许声明的原长度大于实际引用内容，但必须足以容纳完整基础头与前 8 字节。
- 不改变 TUN MTU=1280、校验和/offload 设置、12 字节 DATA 头、Counter、HopAuth、调度、队列容量与每轮收发上限。校验和仍由接收内核按协议检查。

线上 DATA 头与帧格式见 [../protocol.md](../protocol.md)，成员常驻运行与验证见 [../member-daemon.md](../member-daemon.md) 与 [../operations.md](../operations.md)。

### 实现位置

只调整 `apps/mesh-lab/src/service/bridge.rs` 的私有解析、接收侧分派与派生地址取舍。派生地址在 `derived_addresses`，冲突投影为 `Bridge::address_conflicts`，状态命令接线在 `service::runtime`。宿主等待确认的单调收缩是 `shrink_to_requested`，隔离与视图滤除是 `note_conflicts`/`note_reassignments`/`without_quarantine`/`release_quarantine`。TCP、IP 与 ICMP 解析体在私有 `service/bridge/flow.rs`，供 `Bridge` 与 `ip_bridge` fuzz 目标编译同一份源码；公开 `tcp_flow` 保留签名并转调私有实现。该 fuzz 目标不执行 I/O、身份加载或授权判定。

主机 TUN 的独占创建、地址/路由所有权与权限分离是独立接入项，不通过删除 owned namespace 检查来完成；namespace 内的业务通过不等同于普通主机环境下的可用性。

## 未采用

- 直接复用测试 actor：已有 UDP/ICMP 正控，但 actor 固定角色与地址、不维护正式成员服务授权，不能代替产品入口；只借鉴解析边界。
- 所有协议统一调用 TCP Service 端口检查：把同数字 UDP 端口误认作 TCP Service 权限；保留 TCP 检查，UDP/ICMP 明确使用节点 L3 权限。
- 新增协议区分的端口级 ACL 或 UDP Service：需要新的资源模型与持久/线上格式；现有节点 L3 ACL 足以承载成员组网，本决策不扩展服务发布协议。
- 先支持所有扩展头、分片与任意 ICMP 类型：覆盖更广，但新增重组预算、路由控制消息与解析状态；维持固定 MTU 与不重组边界，让常见 UDP、ping 和必要错误报文可用。

## 影响

节点资源 ACL 表示完整 L3 节点访问，涵盖 UDP 与所列 ICMP；需要端口级 UDP 隔离的网络应等待独立协议设计，当前 TCP Service ACL 不覆盖 UDP。ICMP error 的引用是非可信数据，须有界解析，不把引用中的节点当作认证主体。固定 MTU、无 IP 分片与无扩展头是使用前提。

派生 IPv4 重合时，参与的节点会少一个可用 IPv4，需用 IPv6 或等重合消失后再用该地址；进程、认证、路径与 IPv6 业务不受影响。受管网络不使用派生地址，不受此限制。

本 ADR 与常驻运行、既有地址及包级授权各自独立约束，不替代或解除旧网络许可。受控聚合只匹配显式配置的 TCP flow，不会自动把 UDP/ICMP 加入。
