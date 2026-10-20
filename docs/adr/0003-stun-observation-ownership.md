# ADR-0003：同socket STUN观测与授权状态隔离

状态：接口冻结，实现在独立工作树，尚未验收。

## 问题

M3的18格NAT环境已自证，但Node没有真实STUN事务/映射观测入口；另开探测socket会改变NAT mapping。已有Candidate代表特定Peer的未验证路径，不应把STUN server或本机映射冒充Peer已验证地址。Cookie、Hop MAC、观测地址均不能替代可达性与PATH_READY。

## 决定

- mesh-wire新增独立STUN Binding request/XOR-MAPPED-ADDRESS标准codec，只支持明确类型/长度/族/事务；不改DATA/MCTL/MCK1/HopTag，不猜旧格式。
- Node拥有有界STUN事务和观测表，最多各8；事务TTL5s、观测TTL30s，单调毫秒。STUN server必须由本机调用方显式指定，Scope与实际socket族匹配、非零端口、非wildcard/non-multicast。独立请求预算8/s（burst8）加既有字节输出预算，不作自动重传或端口预测。
- `begin_stun(socket: usize, server: SocketAddr, now: u64) -> Result<[u8;12]>`只从该Node实际已绑定socket发送20B request，生成独立随机TransactionID；只有成功发送才发布pending，失败不留状态。
- 接收仍先Scope/全局/IP/前缀输入预算；仅严格命中尚未过期的`(socket, actual_local_addr, server, transaction_id)`才可在未知tuple的Cookie/DATA入口前分流STUN。错误来源、族、token、长度、过期/重复响应不消费好pending、不触发业务状态；响应不得误分类为DATA或放宽原分流规则。
- `stun_observations(now: u64) -> Vec<StunObservation>`最多8项。字段：socket(u32)、local_addr、server、external_addr、observed_at、expires_at。观测按(socket,server)区分，避免ADM/EDM目的相关映射被当作整个Node属性；同socket不同server不能无痕覆盖。只接受同族、Scope允许的非零映射地址。Node实际local_addr变化时旧事务与观测不可再用。
- StunObservation为mesh-lab导出的本地事实，不是成员凭据、Neighbor/PathState或Core Candidate的代用品。禁止改neighbors/configured/validated/endpoints/routes、现有Probe candidate表、Rebindings、Session/Epoch/Counter/Label/READY；后续经认证候选交换再构造既有Candidate。
- Resources公开pending/observations条目数；Admission保守内存预留显式增加16KiB（无新配置旋钮、不放宽原预算）；Stats只增加数值、不输出txid/密钥/业务。两个公网许可false。

## 替代方案

另开STUN socket可复用旧脚本，但mapping与真实Mesh传输不一致，拒绝。STUN成功即更新Endpoint能少一步状态机，但它只证明与STUN server的地址观测，不证明对某Peer的可达性或成员授权，拒绝。将server塞入Candidate.peer会混淆两个身份域，因此保留小型独立观测类型。

## 验证

父代理测试IPv4/IPv6实际UDP、来源/TransactionID/socket混淆、TTL/重复/畸形、Scope与资源/请求速率饱和、send错误回滚；证明零Neighbor/Label/Session/业务授权变化，原ABI与安全Gate回归。自有NAT中同socket实测及跨namespace节点控制驱动留后续，不能用loopback单测签M3穿透。所有原始G-S1证据保持其冻结源码身份，新增Rust代码合并前需独立delta复核及重新绑定Gate manifest。
