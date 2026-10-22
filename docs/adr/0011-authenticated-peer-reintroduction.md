# ADR-0011：M5 新进程与已认证主体的邻接重建

状态：M5本地接线决定；真实进程/物理重启Gate仍待验证，默认M4不变。

## 问题

持久身份重启会换Boot、临时Noise上下文和UDP源端口。旧Peer配置不能把任何新Endpoint当身份，但仅给本机保留的旧tuple例外也会把持有合法Ticket/私钥的新实例永久挡在REBINDING_REQUIRES_CHALLENGE之外。新Boot记录还可能在旧活内容过期后到达；必须保留Boot/sequence事实，不能从图缺失推断“没有旧上下文”。

## 决定

M5专用的新tuple Neighbor SIGNAL1必须仍先过原无状态Cookie、固定Authority Ticket、Subject外层原始签名、当前撤权/版本水位与CONTROL replay。只在全部成功后，且确实为带票的Neighbor SIGNAL1时，允许以已证明持有身份的主体重建本地候选tuple。先退休旧本地相邻段/transport，再走原Noise/双向READY；不从Hint、NodeID或单个Cookie直接取得Hop/Label。不能在replay检查前退休，否则旧SIGNAL重放可以打断当前邻接。新tuple不直接重置业务Session/Counter：它可能只是同进程更换邻接；业务上下文只在更高授权或新Boot等明确事件时退休。

Node Record也须在任何成员/Boot副作用之前完成签名与拓扑sequence/fingerprint预检。过期后保留的Boot参与变更判定；旧签名Boot记录被拒时不得先清掉当前活记录/业务上下文。新Boot退休所有包含该Peer的业务Path、E2E Session、旧事务与收件箱。若本地Neighbor Epoch已不同于上一次接受该Peer Node记录时观察的Epoch，保留这条刚完成的新Noise邻接，避免“重连完成→收到新Boot→再次杀死刚重连邻接”的循环；否则旧Hop/tuple也退休。图仍要求新Boot下的新双向Link与当前Noise hash，不能靠保留的单侧Hop事实激活路径。

高NodeID只延迟首次自动发起，不永久禁止：低ID先尝试，未建立时高ID也在有界目录预算内反向尝试。否则权限更新/单侧候选可见或重启时双方会永久互等。就绪/在建/不适合发起的候选在Directory分配信用之前排除。

## 拒绝方案与后果

开放任意新tuple或复用旧Hop/E2E上下文最省事，但会把地址变更变成认证旁路，拒绝。强制每次重启改Authority revision可解决一部分问题，却把常规恢复变成离线签票运维，不采用。新增Boot关键TLV并改变Noise prologue会扩大冻结协议面，本轮不做；复用现有Cookie+Subject签名+真正新Noise，Boot仍由独立签名记录说明。

代价是严格区分邻接失效、授权撤销与业务实例退休，另留有界Peer Epoch观察元数据。此策略不能代替持久接收水位、生产身份存储或真实进程/物理故障验收；不能把fresh本地Node对象当进程重启通过，也不允许公网部署。
