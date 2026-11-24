# ADR：成员桥接支持 UDP 与 ICMP

Status: implemented

## 问题

成员常驻运行已实现，但 `service::bridge::Bridge` 的收发与排队重验只调用 `tcp_flow`，普通 UDP 和 ping 在桥接处被丢弃。`send_mesh` 与 M8 包级成员、节点 ACL、地址所有权检查已支持 IP；测试 actor 的有限 UDP/ICMP 解析不能替代正式成员入口。

接收侧 `service_tcp_allowed` 还检查已声明 TCP Service 的端口，把所有协议直接套用会混淆 TCP/UDP 端口权限，直接删除又会丢掉既有 TCP 保护。

## 决定

### 成员数据与授权

正式成员 Bridge 在现有 IPv4/IPv6 TCP 之外接入 UDP、ICMPv4、ICMPv6。原公开 `tcp_flow` 保留语义，新增私有 `ip_flow` 供 Bridge 收、发与排队重验共用；不新增 CLI、配置项、SDK 公共函数、线上编码或持久格式。

- 所有协议都保留实际认证 peer、有效成员/data 资格、源地址属于该 peer、目的地址属于本机的检查。M8 启用时仍须健康已物化视图、当前节点资源 ACL 与有效地址租约；加密前、解密接纳与 inbox 交付的检查不变。
- TCP 继续调用原 `service_tcp_allowed`，保留 Registry、M6 Policy 与 M8 Service 允许交集。
- UDP 与 ICMP 使用成员节点的 L3 授权，不把 TCP Service 的数字端口当作 UDP Service 权限。当前不提供 UDP Service Registry、UDP Exposure、Guest UDP 或 DNS 配置；同一节点的 UDP 访问由节点 ACL 授权，不存在新的端口级 UDP ACL。
- 回复方向同样按原节点 ACL 检查，不自动授予反向流量；受管 ping 与 UDP 往返需要双向允许。
- Guest 仍走原独立 leaf 与授权，不因成员 Bridge 支持新协议而获得普通成员或横向访问权限。Native 仍使用原 scope/permit，不延长任何许可。

### 有界 IP 解析

先调用原 `validate_ip` 核验完整 IP 包。保留 IPv4 IHL=5、不接受 IP 分片；IPv6 只接受无扩展头的直接传输协议，不新增重组或扩展头遍历。未知协议与格式不完整的包明确拒绝，不借内核容错替代解析边界。

- TCP 使用原解析器，继续验证最小 20 字节、data offset 与非零端口。
- UDP 至少 8 字节，UDP length 必须等于 IP payload 长度，目的端口非零；源端口 0 按 UDP 标准允许。FlowKey 保留实际协议号与端口，不能与同端口 TCP 混用调度状态。
- ICMP 至少 8 字节，FlowKey 端口为 0。ICMPv4 接受 echo types 0/8（code=0）、destination unreachable type 3（code 0～15）、time exceeded type 11（code 0～1）、parameter problem type 12（code 0～2）；ICMPv6 接受 destination unreachable type 1（code 0～6）、packet too big type 2（code=0）、time exceeded type 3（code 0～1）、parameter problem type 4（code 0～2）与 echo 128/129（code=0）。更晚定义的 code 不在支持范围。按类型校验保留字段，拒绝 redirect、路由器/邻居发现、未知类型与非法 code。
- ICMP error 至少包含同族的完整被引用基础 IP header 与原报文前 8 字节；引用 IPv4 时 IHL 必须为 5，引用 IPv6 不遍历扩展头。引用头只用于结构核验，不作为身份或授权依据，也不据其为引用中的另一节点授予权限。引用包不要求完整原 payload，允许声明的原长度大于实际引用内容，但必须足以容纳完整基础头与前 8 字节。
- 不改变 TUN MTU=1280、校验和/offload 设置、12 字节 DATA 头、Counter、HopAuth、调度、队列容量与每轮收发上限。校验和仍由接收内核按协议检查。

线上 DATA 头与帧格式见 [../protocol.md](../protocol.md)，成员常驻运行与验证见 [../member-daemon.md](../member-daemon.md) 与 [../operations.md](../operations.md)。

### 实现位置

只调整 `apps/mesh-lab/src/service/bridge.rs` 的私有解析与接收侧按协议分派，沿用现有 Node 的授权与发送路径。TCP、IP 与 ICMP 解析函数体原样移到私有 `service/bridge/flow.rs`，供 `Bridge` 与 `ip_bridge` fuzz 目标编译同一份源码；公开 `tcp_flow` 保留原签名并转调私有实现，便于覆盖引导模糊测试直接进入正式解析路径。该 fuzz 目标不执行 I/O、身份加载或授权判定，合成校验和不代表内核验收。

主机 TUN 的独占创建、地址/路由所有权与权限分离仍是独立接入项，不通过删除 owned namespace 检查来完成；namespace 内的业务通过不等同于普通主机或三网络验收。

## 未采用

- 直接复用测试 actor：已有 UDP/ICMP 正控，但 actor 固定角色与地址、不维护正式成员服务授权，不能代替产品入口；只借鉴解析边界。
- 所有协议统一调用 TCP Service 端口检查：把同数字 UDP 端口误认作 TCP Service 权限；保留 TCP 检查，UDP/ICMP 明确使用节点 L3 权限。
- 新增协议区分的端口级 ACL 或 UDP Service：需要新的资源模型与持久/线上格式；现有节点 L3 ACL 足以承载成员组网，本次不扩展服务发布协议。
- 先支持所有扩展头、分片与任意 ICMP 类型：覆盖更广，但新增重组预算、路由控制消息与解析状态；先维持固定 MTU 与不重组边界，让常见 UDP、ping 和必要错误报文可用。

## 影响

节点资源 ACL 表示完整 L3 节点访问，涵盖 UDP 与所列 ICMP；需要端口级 UDP 隔离的网络应等待独立协议设计，当前 TCP Service ACL 不覆盖 UDP。ICMP error 的引用是非可信数据，须有界解析，不把引用中的节点当作认证主体。固定 MTU、无 IP 分片与无扩展头的范围需在使用说明中明确。

本 ADR 与常驻运行、既有 M8 地址及包级授权各自独立约束，不替代或解除旧网络许可。M7 的受控聚合只匹配显式配置的 TCP flow，不会自动把 UDP/ICMP 加入。
