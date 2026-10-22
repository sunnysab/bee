# ADR-0014：M5 已认证邻接的有界健康探测

状态：私有Lab采用；NAT/Relay和物理Gate尚未完成。

## 问题与决定

发送进程重启会主动向Bootstrap发起新Noise，但Bootstrap/接收进程重启时，幸存发送方仍可能保留旧Hop/tuple直到原60秒期限结束；新进程没有旧临时密钥，双方会互等。单纯重复业务发送不能证明控制/业务连接已恢复。

仅M5节点复用既有nil-Path PROBE/PROBE_ACK：已完成Neighbor Noise且tuple仍已验证时，每5秒探测，挑战deadline为5秒。来源、签名、challenge/token和实际tuple验证仍由原处理函数负责，不新增wire类型、不把Gossip或新Hint当活邻接。默认M4仍保持20秒调度与10秒挑战，原重绑定PathChallenge不变。

未获匹配ACK时，仅退休该实际(socket,remote) tuple，停止对应pending Probe；同Peer其它仍已验证的族/tuple保留。只有没有其它有效tuple时才mark_down这个本地邻接，不撤销成员身份/业务E2E权限。随后Directory在原有效签名Hint/原全局与每版本预算内重走Cookie/Noise；只有新Hop/Path真正READY才恢复业务，不复用旧Hop来伪造恢复。

此为短时故障恢复，不延长Hint TTL、不增加每版本3次探测信用。超过候选有效期或全部探测信用耗尽的长期孤立节点仍需新的已签Hint或operator刷新引导信息；不能凭已知NodeID无限扫描地址。网络可能丢ACK，因此这是保守失效检测，不声称零误报或生产最佳参数；资源上限和冷却仍必须保留。

## 拒绝方案与验证

不等待一次业务UDP send成功作为可达性（UDP可写不代表远端在线），也不在旧validated/Noise状态上直接拼新Boot；不改变默认M4计时器或用全局成员撤销代替单tuple故障。

真实独立进程测试保持发送方存活、SIGKILL接收/Bootstrap进程并在其已知Endpoint重新exec；发送方无手工mark_down、begin_neighbor、route或Path调用，健康失败触发自动再认证、新E2E与新Path后实际交付。日志记录真实耗时，仅是loopback进程测试，不替代NAT/Relay十轮或三物理机验收。

PROBE本身进入原pending重试，5秒窗口内包含初发与0.2/0.6/1.4/3.0秒的相同签名重发；一次Probe或ProbeAck丢失不会立即拆邻接，接收端缓存的匹配ProbeAck可答复重复帧。容量/发送错误在M5调度中累计control_errors；计数不伪装成入站丢包。
