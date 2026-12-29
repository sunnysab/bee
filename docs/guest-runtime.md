# 受限 Guest 运行时

Guest 只提供受限三层网络接入：按精确目标、协议、端口和策略收发，不转发他人流量，不加入成员 Trust、Gossip、路径规划或治理，不提供 Guest VIP 或任意三层路由。接入证据与逐帧授权见[协议行为](protocol.md#服务和-guest)。

## 成员侧入口

Guest 网络接入复用 Member 的既有 `bind` UDP 绑定作为注册、发现签发与跨网转发入口。`bind` 支持字面 `IP:PORT` 或接口名；在私有隔离 veth 等虚拟接口上使用 `--policy FILE` 时，策略的 `interfaces` 条目必须显式标记 `virtual = true` 并声明 UDP listener 与来源范围。Member 的 host 模式在其当前 network namespace 运行；Guest 的业务隔离 namespace 要求见下方配置。

## 身份、授权与证明

```bash
bee guest key-create --json NETWORK_ID /absolute/private/guest.id
```

只交付公开密钥与 GuestID。Guest 地址由治理中的 `[[guest_addresses]]`（固定或动态）绑定到 Guest 公钥，并在目标 Member 的 IPAM 视图处于 ACTIVE；地址证明绑定 Guest 公钥、地址池和地址代次。跨网访问需双边关系存在、精确访问规则与 `packet_acl`（或等价包策略）允许；双边分别签发并核验授权凭据，不把地址存在当作授权。Guest 地址、代次、策略版本或发布关系失效后，既有证明不再有效。

## 启动与配置

```bash
bee guest run [--policy FILE] [--json] <config>
```

配置是同 UID 的 0600 普通 TOML（≤64 KiB），不跟随符号链接；路径必须是绝对路径。Guest 顶层字段如下：

| 键 | 含义 |
| --- | --- |
| `identity_file` | Guest 本地私钥绝对路径 |
| `network`、`roots` | 独立核验的 NetworkID 与 Authority 公钥，分别使用 12 位和 64 位小写十六进制 |
| `bind` | Linux 直连模式可指定一张网卡，如 `wlP1p1s0:14797`。套接字只在该设备收发，由内核选择当前源地址。也可指定字面 `IP:PORT`。使用 `--policy FILE` 时只能省略或填写策略声明的精确监听地址，不能改用网卡名。注册、发现和跨网转发复用同一套接字。 |
| `address` 或 `addresses` | 一个地址，或 IPv4/IPv6 各至多一个地址；必须由当前治理的 Guest 地址绑定且 ACTIVE |
| `bootstrap` | 可信 Member 的既有 `bind` 地址，可写单个地址、地址数组或 `{ ipv4 = "...", ipv6 = "..." }` |
| `bootstrap_member` | 可选，入口 Member 的 64 位十六进制 NodeID，不是治理根公钥。仅当授权证明中的目标是该成员时，Guest 使用对应地址族的 `bootstrap` 端点建连和续期。适用于入口在 NAT 后、监听地址从 Guest 侧不可达的情况；其他目标仍使用签名回复中的候选地址。 |
| `routes` | 本网授权目标前缀；仅需跨网或仅入站时可空或省略 |
| `peering_routes` | 本地授权跨网前缀；不与其他路由或本机地址重叠，禁止默认路由 |
| `names` | 可选，精确名称到目标地址的映射；仅本网 `routes`，首次包按名称查询 |
| `business_pid`、`business_inode` | 可选但必须成对；本地存活业务 namespace keeper 的 PID 和 netns inode。省略时在当前 network namespace 运行 |
| `duration_seconds` | 可选正整数秒；只限制进程运行期限，不延长 Guest 地址、策略或授权期限 |

示例：

```toml
identity_file = "/absolute/private/guest.id"
network = "0123456789ab"
roots = ["<trusted issuer/root public key>"]
bind = "10.0.0.2:48118"
addresses = ["10.240.1.2", "fd00::2"]
bootstrap = "10.0.0.2:48117"
routes = ["172.29.0.1/32", "fd00::1/128"]
peering_routes = ["10.98.0.0/16", "fd98::/64"]
names = { "server.bee" = "172.29.0.1" }
```

Guest 事件默认输出文本；`--json` 每个事件一行。常驻模式下 SIGINT/SIGTERM 和 `{"op":"stop"}` 会走实际清理后退出；stdin EOF 不停止常驻进程。`duration_seconds` 模式下到期退出并保留 stdin EOF 停止语义。Guest stdin 接受 `{"op":"status"}`、`{"op":"stop"}`，以及精确解析命令 `{"op":"resolve","name":"target.example","protocol":"tcp","source_port":49152,"destination_port":443,"family":4}`；`resolve` 只接受单个精确主机名，未授权、不存在或不可见统一返回 `available:false`。

## 网络接入

启动后 Guest 在配置地址族上建立 ingress：带 permit 时绑定策略声明的唯一同族 UDP listener；无 permit 时使用显式配置的绑定地址。Guest 以自身签名向 `bootstrap` 注册该物理端点；注册只暴露可达性，不授予业务权限。Member 在目录发现策略允许的受众、目标和字段范围内，发布 ACTIVE Guest 地址与已注册网关候选；额外 Guest 发布仍要求显式精确的远端到本地 Guest Allow 规则，任何覆盖该 Guest 的 Deny 均优先阻止。

Member 向 Guest 的首包路径：目录把目标地址解析到 Guest 主体及网关注册的 Member `bind` 候选；本侧按当前具体五元组（TCP/UDP 含实际源/目的端口）申请最小授权凭据，发往目标 Member 既有 `bind` 入口上的 Guest 网关。目标 Member 核验地址 ACTIVE、Guest 注册、关系与规则后，把网关路由和授权转交 Guest；Member 以 Guest 身份完成双边授权和关系握手，排队报文在出队/写入 TUN 前重新检查关系、规则、凭据、撤销水位、会话与 ACL。Guest 主动跨网仅在目标命中本地 `peering_routes` 时发起，不借已建立的反向连接自动获得新方向权限；失败或超时直接丢弃首包，不回退宿主明文转发。

## 同网成员经注册网关访问 Guest

Linux 主机模式下，发起成员在配置文件顶层设置 `guest_relay_gateway`，值为注册网关的 64 位十六进制节点 ID。网关在顶层设置 `guest_relay_client`，值为发起成员的节点 ID。两项互斥，默认关闭，修改后重启对应实例。发起成员、网关和 Guest 都应使用支持中继确认的版本。

网关必须持有目标 Guest 的有效注册。另需在包 ACL 中明确允许发起成员到目标 Guest 的业务方向，并在本机允许对应路由前缀。接口仍使用单地址掩码；聚合路由只决定选路，不授予访问权限。网关转交报文，Guest 看到的是发起成员的原地址。已有流的回包不授予 Guest 反向新建连接的权限。

用 `ip route get <Guest 地址>` 检查出口和首选源，再从发起成员绑定 Bee 地址访问已授权的服务，在 Guest 上核对来源。首次握手期间可能丢包。检查撤权时，应等规则生效后同时核对接收端流量，不能只看发起端超时。

## 解析、限制与撤销

Guest 入口按精确目标 IP 或 `names` 中的单个精确名称查询；目标网 Member 只返回该目标的签名应答、最小流授权凭据和物理候选，不提供批量枚举或前缀展开。TCP、UDP、ICMP/ICMPv6 都受双边访问规则、包 ACL、流表与反向回复窗口约束；分片、带选项或不完整引文的 ICMP 差错按严格规则处理，不创建新流或延长关联。

续期与撤销按当前证明和撤销水位执行：地址易主、访问规则撤销、Guest 注册失效或证明过期会在下一次轮询检查关闭对应会话并清除流表与路由，不影响其他 Guest 流。Member 到 Guest 的续期通知是单向的，UDP 持续丢失时可能需等待旧证明过期后重建流。公网可达性、NAT 打洞、关系 DHT 入口与中继切换由关系路径能力按既有条件提供；Guest 场景不以它们替代基础授权与包路径核验。
