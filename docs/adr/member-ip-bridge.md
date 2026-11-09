# Agent Note: 成员桥接支持 UDP 与 ICMP

Status: implemented

## Problem

成员常驻运行已实现，但 `service::bridge::Bridge` 的收发及排队重验仅调用 `tcp_flow`，普通 UDP 和 ping 在桥接处丢弃。SDK 的 `send_mesh` 与 M8 包级成员、节点 ACL、地址所有权检查已经支持 IP，测试 actor 也有有限的 UDP/ICMP 解析；不能用测试 actor 替代正式成员入口。

接收侧的 `service_tcp_allowed` 还检查已声明 TCP Service 的端口。把所有协议直接套用此检查会混淆 TCP/UDP 端口权限；直接删除检查则会丢掉既有 TCP 保护。

## Decision

### 成员数据与授权

正式成员 Bridge 在现有 IPv4/IPv6 TCP 外，接入 UDP、ICMPv4、ICMPv6。原公开 `tcp_flow` 保留原语义，新增私有 `ip_flow` 供 Bridge 收、发和排队重验共用；不新增 CLI、配置项、SDK 公共函数、线上编码或持久格式。

- 所有协议都保留实际认证 peer、有效成员/data 资格、源地址属于该 peer、目的地址属于本机的检查。M8 启用时仍须健康已物化视图、当前节点资源 ACL 及有效地址租约；加密前、解密接纳和 inbox 交付原检查不变。
- TCP 继续调用原 `service_tcp_allowed`，保留 Registry、M6 Policy 与 M8 Service 允许交集，不改变 TCP 服务授权。
- UDP 与 ICMP 使用成员节点的 L3 授权，不把 TCP Service 的数字端口当作 UDP Service 权限。本次不提供 UDP Service Registry、UDP Exposure、Guest UDP 或 DNS 配置。对同一节点的 UDP 服务访问需由节点 ACL 授权；不存在新的端口级 UDP ACL。
- 回复方向也按原节点 ACL 检查，不自动授予反向流量。受管 ping 和 UDP 往返需要相应双向允许。
- Guest 仍走原独立 leaf 与授权，不能因为成员 Bridge 支持新协议而获得普通成员或横向访问权限。Native 仍使用原 scope/permit，不延长任何许可。

owner 已单独批准此协议范围与节点访问权限覆盖；不扩大 Guest、Exposure 或公网许可。

### 有界 IP 解析

先调用原 `validate_ip` 核验完整 IP 包。保留 IPv4 IHL=5、不接受 IP 分片的范围；IPv6 只接受无扩展头的直接传输协议，不新增重组或扩展头遍历。明确拒绝未知协议和格式不完整的包，不借内核容错替代解析边界。

- TCP 使用原解析器，继续验证最小 20B、data offset 与非零端口。
- UDP 至少 8B，UDP length 必须等于 IP payload 长度，目的端口非零；源端口 0 按 UDP 标准允许。FlowKey 保留实际协议号和端口，不能与同端口 TCP 混用调度状态。
- ICMP 至少 8B，FlowKey 端口为 0。ICMPv4 接受 echo types 0/8（code=0）、destination unreachable type 3（code 0～15）、time exceeded type 11（code 0～1）、parameter problem type 12（code 0～2）；ICMPv6 接受 destination unreachable type 1（code 0～6）、packet too big type 2（code=0）、time exceeded type 3（code 0～1）、parameter problem type 4（code 0～2）与 echo 128/129（code=0）。更晚扩展的 code 不在本次支持范围。按类型校验保留字段，拒绝 redirect、路由器/邻居发现、未知类型及非法 code。
- ICMP error 至少包含同族的完整被引用基础 IP header 及原报文前 8B；引用 IPv4 的 IHL 必须为 5，引用 IPv6 不遍历扩展头。引用头只用于结构核验，不作为身份或授权依据，也不据其为引用中的另一节点授予权限。引用包不要求完整原 payload，允许声明的原长度大于实际引用内容，但必须足以容纳完整基础头和前 8B。
- 不改变 TUN MTU=1280、校验和/offload 设置、DATA 12B ABI、Counter、HopAuth、调度、队列容量和每轮收发上限。校验和仍由接收内核按协议检查；测试解析不冒充内核已接收。

### 实现位置

仅调整 `apps/mesh-lab/src/service/bridge.rs` 的私有解析与接收侧按协议分派，沿用现有 Node 的授权和发送路径。测试扩展现有 `scripts/member-daemon-check.py` 的自有 namespace 场景，覆盖 IPv4/IPv6 UDP 往返与 ping；不建立另一套生命周期或身份生成工具。

主机 TUN 的独占创建、地址/路由所有权和权限分离仍为下一项独立接入，不通过删除 owned namespace 检查完成。本阶段不把 namespace 内业务通过写成普通主机或三网络验收。

## Alternatives considered

- 直接复用测试 actor：已有 UDP/ICMP 正控，但 actor 固定角色和地址、不维护正式成员服务授权，不能代替产品入口；仅借鉴解析边界。
- 所有协议统一调用 TCP Service 端口检查：改动少，却把同数字 UDP 端口误认作 TCP Service；保持 TCP 检查，UDP/ICMP 明确使用节点 L3 权限。
- 本次新增协议区分的端口级 ACL/UDP Service：可以细分 UDP 应用授权，但需要新的资源模型及持久/线上格式。现有节点 L3 ACL 足以承载成员组网，本次不扩展服务发布协议。
- 先支持所有扩展头、分片和任意 ICMP 类型：覆盖更广，但新增重组预算、路由控制消息和解析状态；先维持已有固定 MTU 与不重组边界，并让常见 UDP、ping 和必要错误报文实际可用。

## Testing

为让覆盖引导模糊测试直接进入正式解析路径，TCP、IP 和 ICMP 解析函数体原样移到私有 `service/bridge/flow.rs`。`Bridge` 和新 `ip_bridge` fuzz 目标都编译这份源码；公开 `tcp_flow` 保留原签名并转调私有实现，不增加 SDK API、不改变错误或授权语义。相比复制函数或仅 fuzz 原 TCP 导出，这种方式能直接覆盖新 UDP/ICMP 边界，后续修改也会同时进入产品与 fuzz。

`ip_bridge` 对任意原始字节检查无 panic 及成功结果的字段约束，并以有界输入载荷构造双栈 TCP、UDP（含源端口 0）、echo 和允许的 ICMP error 正控；错误引用允许原声明长度大于实际引用内容。派生长度、零目的端口、TCP 头、fragment/options、IPv6 扩展头、ICMP code 及截断引用反控。目标不执行 I/O、身份加载或授权判定，合成校验和不代表内核验收；具体运行结果另以实际日志记录，不由 harness 存在推定通过。

本次[短程 ASan 实测证据](../evidence/post-audit/022-member-ip-parser-fuzz/README.md)记录实际运行 20,000 次、执行前后源码及二进制摘要不变，并有解析回归 10/10 通过；这些结果不代表完整安全验证。

- 私有解析测试覆盖双栈 UDP（含源端口 0）、echo、允许的错误 type/code、原包声明长度大于引用内容，以及不同协议同端口的 FlowKey；畸形长度、fragment/options、扩展头、错族引用、非法 type/code 与保留字段被拒绝。原 TCP 测试保持。
- `scripts/member-daemon-check.py` 经真实正式 daemon、内核 TUN、两个自有业务 namespace 完成双栈 1024B UDP 原样往返和各两次 ping。原 64KiB TCP、签名 Service、并发控制、持久化和停止场景通过；总期限仍为 150 秒。
- `management::tests::real_udp_config_sync_and_issuer_offline_data_use_the_last_confirmed_state` 使用真实成员、认证会话和实际路径完成 UDP/ICMP 交付，拒绝错源/目的地址与撤权；真实持久治理变更及同步后，用推进的调用时钟验证成员过期，实际停止管理 worker 后验证视图不可用。拒绝时 DATA 计数保持不变。这是 SDK/M8 路径验证，不是 daemon 受管双栈实测；校验和及完整内核交付由上一项独立覆盖。
- 默认完整检查 1073 项通过、0 失败、15 ignored；清 capabilities、NNP1 的自有 user/net namespace 全功能回归 1388 项通过、0 失败、65 ignored。workspace 全 target/feature Clippy `-D warnings`、fmt 与 diff 检查通过。没有执行新 Native 实验、配置宿主网络或调整公网许可；不同真实网络仍需可传载荷的原生入口。

## Consequences

节点资源 ACL 表示完整 L3 节点访问，批准本方案后会涵盖 UDP 和所列 ICMP；需要端口级 UDP 隔离的网络应等待独立协议设计，不能把当前 TCP Service ACL 误认为覆盖 UDP。ICMP error 引用是非可信数据，必须有界解析；不把引用中的节点当认证主体。固定 MTU、无 IP 分片和扩展头的范围仍需在使用说明中明确。

本方案接续[常驻运行](member-daemon-control.md)，与[既有 M8 地址及包级授权](m8-ipam.md)部分相接，保留两者独立约束，没有替代或解除旧网络许可。现有 [M7 聚合](m7-aggregate.md)只匹配原明确配置的 TCP flow，不自动把 UDP/ICMP 加入受控聚合。
