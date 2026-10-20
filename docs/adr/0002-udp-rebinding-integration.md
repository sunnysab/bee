# ADR-0002：B1 的 UDP 集成边界与固定接口

状态：接口已接受；UDP重绑定未验收。沿用[ADR-0001](0001-transport-path-ownership.md)，不新增线上消息、TLV或密码学域。

## 冻结接口

- `IngressAuth::preview(&[u8]) -> Result<usize>`：固定一个Hop key验MAC/检查当前Label replay，不提交、不改输入。正常`verify`复用它后才commit。
- `Labels::preview_candidate(network, frame, now_seconds, policy) -> Result<CandidateIngress>`：同正常入站共享Mode/Network/state/lease/Relay ACL/next-hop/TTL检查，强制HopAuth。返回label/peer/path/generation/hop_epoch/counter，不返回密钥。
- Runtime在调用前还须廉价核对Trust成员、该Peer当前hop_preferred与Label epoch一致、来源scope及全局/IP/前缀/Label/Neighbor预算；不能为每Worker新建replay。
- `Installer::sends_to(path, peer)`只是本地可用有向路径的只读下一跳关系，供挑战接收者校验。候选不能创建路径。
- `Rebindings`提供observe/by_tuple/pending/reserve_probe/commit/expire/invalidate_peer/invalidate_epoch/forget_peer，具体签名以源码为准。seat按(network,peer,local socket)，每Peer最多2个。
- Endpoint是remote address+actual local socket，socket index来自poll。缓存Datagram与Neighbor握手均固定它。Received.socket可用于逐包外层family证据。
- Limits增加rebind_candidates=128、rebind_per_peer=4，内存显式预留每candidate4KiB和每Peer双socket metadata；零/超配失败，不从远端协商预算。

## Node唯一发布权

1. 对未在实际(socket,remote)验证的DATA，按Header Label选一个固定binding/key做只读预检；keyholder≠新tuple可达。unknown label/bad MAC/过期/错epoch/非成员静默drop，不创建候选或回应。若来源tuple已属于不同Peer，拒绝认领。
2. 合法且新鲜MAC只能创建有界candidate。不要commit replay、改TTL/Label、转发或缓存触发DATA。相同tuple用by_tuple取回旧descriptor/id/token，重复观察不延长nonce期限；ID由本机非零单调counter分配，probe ID/token来自CSPRNG。
3. generation取该seat当前generation+1，同一当前generation的竞争候选得到相同下一generation，不为每个候选另自增。跨Epoch/撤销不能复用旧probe ID/token；若显式forget，必须先令全部旧认证上下文/候选失效。
4. 发送签名Probe前走层级探测速率与Neighbor/global出站字节预算，并用reserve_probe按实际编码长度计费。小包不足3倍信用只能等后续认证字节。签名Probe本身缓存固定字节，重传保持MessageID/Body/签名不变；不要放进普通pending RPC，因为其重传不会经过candidate信用检查。缓存与candidate同上限并同步GC。
5. 线上复用Probe{id,path,challenge,candidate}与ProbeAck{id,path,response,candidate,observed_*}。candidate非零且path为已安装路径。接收方要求直接已认证Neighbor、本机在该有向Path向它发送（sends_to），以实际Endpoint返回签名ACK；observed来自实际收包source，不能自动拿它当Peer映射。
6. 新tuple的ProbeAck只可凭既存pending descriptor的tuple/socket/id/path/candidate关联，进入有界Ed25519检查；不是给陌生MCTL绕过Cookie。Origin/Recipient/Network由Envelope验证。ACK时重查原Label存在、仍Active/Draining、lease/ACL/成员及当前Hop Epoch，再把实际local address/socket、remote source和收到的token字段交commit。不能把ACK里没有的Epoch等当远端声明。
7. 只有commit成功才原子发布Neighbor新传输。旧tuple在此之前保持可用；失败/超时保留旧选择。替换同一local socket的旧验证对，不覆盖另一族/另一local socket。初始配置最多2个remote、Active最多每socket1个，相关endpoint/缓存表必须有界，不能留下每次port churn的零期限条目。
8. 切换不Noise重握手、不改A-B Session/Epoch/Counter、Path/Label或业务密文。已有packet触发过候选的Counter不算已接收；未来从验证tuple正常DATA仍走原replay事务。
9. mark_down/revoke、Label失效和Neighbor rekey必须清pending候选/探测缓存；旧Epoch不能迁移，旧ACK不能重开transport。forget_peer仅在无pending/Active时使用。不能为通过测试放宽这些检查。

## 第一轮实现范围

由独立DeepSeek接线工单只写Node UDP入口与`rebind_tests.rs`，复用上述已独立测试的模块，不改core/wire/Installer/密钥算法。先交付RB-01（真实UDP源端口变化、挑战前不激活、验证后双向DATA/Counter延续）和RB-02（错误/重放ACK不改Active）再结束，父代理编译反馈后继续RB03..06。不要一轮堆满全部矩阵并无测试地反复改写。

测试可以替换/保留测试拥有的socket来模拟外部source tuple变化，必须明确是controlled source-port-change而非真实运营商NAT；后续M3仍需usernat自证与18格。所有进程仅loopback或显式隔离private/ULA，两个公网许可均false。

## 备选与风险

- MAC成功即更新、预检先commit replay、根据长度猜TrustedLab：均拒绝，分别破坏可达性、旧路径窗口或认证隔离。
- 每tuple新建Hop KDF需要改安全关系且妨碍透明重绑定，拒绝；当前Epoch仍来自Neighbor Noise。
- 紧凑MAC-only探测较小但要另案ABI；现签名Probe约265B，小DATA可能需累计两包才可探测，不能牺牲3倍上界。
- Node本身没有常驻异步工作队列，&mut覆盖事务；高并发调用方仍须同一锁。内核已发/已交付内容不能撤回，队列和候选资源到限必须可观测失败。
