# 跨网 peering

跨网 peering 通过两个网络各自指定的成员网关连接成员地址。配置在各成员本地静态生效，网关之间建立独立认证会话；它不合并网络、成员资格或治理。业务路径为源成员 → 本网网关 → 对端网关 → 目标成员。

## 地址与信任规划

Linux 静态网关为每个 Mesh UDP 套接字请求 16 MiB 接收缓冲区，普通成员和仅配置动态跨网的成员请求 2 MiB。接口换址后重新绑定时沿用相同的请求值。Linux 按系统 `net.core.rmem_max` 截断后将请求值加倍，以计入内核开销。Bee 不修改系统上限。用 `bee member stats` 查看[实际接收上限和丢包计数](operations.md#udp-接收队列)。

两边使用互不重叠的成员地址网段，例如 A 为 `10.40.0.0/24`，B 为 `10.50.0.0/24`。前缀不得覆盖外层监听、bootstrap、TCP 或 peering endpoint，也不得与冲突的路由规则重叠。不同静态映射可以导出完全相同的本网前缀，导入前缀仍须互不重叠；不同映射的导出前缀不能部分重叠，导入和导出之间也不能重叠，同一映射内不得重复或重叠。每侧 import、export 均为 1–32 个规范 CIDR，不能是默认路由；双方必须在每个使用的地址族都有对应前缀。双方分别配置本侧 export 和对侧 import，并保持互相对应。

网关需要有效且带 data 权限的本网成员票据。两边通过可信渠道交换 NetworkID、网关 NodeID、对端 Authority 公钥和可达 UDP endpoint。网关的外层监听必须支持 endpoint 的地址族；endpoint 不得与本地监听、bootstrap 或其他 peering endpoint 冲突。host 配置的允许范围还须覆盖需要安装的地址与路由。

## 成员配置

以下是 A 侧网关的 `member.toml` 片段。`remote_network` 填 12 位小写十六进制 NetworkID，网关 NodeID 与 Authority 公钥填 64 位小写十六进制；endpoint 替换为可达的 B 网关外层地址：

```toml
[[peering]]
local_gateway = "A_GATEWAY_NODE_ID"
remote_network = "B_NETWORK_ID"
remote_gateway = "B_GATEWAY_NODE_ID"
remote_authority = "B_AUTHORITY_PUBLIC_KEY"
endpoints = ["192.0.2.20:51820"]
export_prefixes = ["10.40.0.0/24"]
import_prefixes = ["10.50.0.0/24"]
```

`local_gateway` 等于本机 NodeID 时，必须配置 `remote_authority` 和 `endpoints`。B 网关将 A、B 的网络与网关互换，信任 A 的 Authority，export 为 B 网段、import 为 A 网段。

如果 A 的公网地址经常变化，B 有稳定且可从 A 访问的 UDP 地址，A 沿用上面的配置，B 明确写 `endpoints = []`。B 只响应指定网关的握手，不保存 A 的公网地址。A 的 IP 或端口变化后，由 A 重新发起握手。B 验证身份、票据并完成双方 READY 确认后才切换业务地址，旧地址随会话释放。B 无需重启。

填写 1–8 个地址时，网关主动轮询这些地址，也只接受列表中的对端地址。两端都填空列表且都未配置 `dns_endpoint` 时没有发起方。若两边的 NAT 都需要先向对方发包才能接收，单侧被动接入无法完成打洞。

如果两侧公网 IP 都会变化，各自在外部动态 DNS 服务更新自己的 A 或 AAAA 记录，并保持公网 UDP 端口固定。在各自的 `[[peering]]` 中保留网关身份、Authority 和前缀，把固定地址改为以下配置。域名和端口填写对端的值。

```toml
endpoints = []
dns_endpoint = "gateway.example.org:51820"
```

每条映射可指定一个完整的 ASCII 域名和非零端口，不能同时配置固定地址。Bee 通过系统解析器异步查询，不代为更新记录。节点每秒最多启动一次查询，最多并发两次，同一映射通常间隔 30 秒，监听地址变化、路由变化或休眠恢复会触发提前查询。每次检查前 64 个结果，保留最多 8 个不重复、监听支持且通过单播、路由、地址冲突和传输策略检查的地址。实际发现时间还受 DNS 缓存和系统解析耗时影响。

解析失败或没有可用地址时停止新的主动拨号，后续解析成功后自动恢复。超过 30 秒的查询结果会被丢弃，候选最多保留 60 秒。解析调用在返回前仍占用并发名额。新候选不再包含当前地址时，网关尝试重新握手。DNS 只提供拨号候选，网关仍可被动响应指定身份的握手。只有通过原有 Cookie、签名、票据、Noise 和双方 READY 确认才能切换通道。解析失败或地址变化不会撤销有效会话。公网端口变化、NAT 无法互通或系统无法解析域名时，动态 DNS 无法保证重连。

验证时，在隔离环境让双方公网地址同时变化并更新记录，检查双方 `node.status` 的 `peering` 会话和应用双向收发。记录暂时不可解析或指向无关节点时，确认原通道仍可用，恢复正确记录后再检查重连。

主动网关可为握手使用的 UDP socket 配置[两个不同 IP 的 STUN 服务器](member-connectivity.md#stun-与-bootstrap-反射)。当有效观测一致且本机公网 IP 或端口发生变化时，网关按握手重试间隔重新认证，无需等到保活超时。STUN 不提供对端地址。未配置 STUN 或观测不一致时，仍可通过保活超时重新连接。

两侧网关均可发起握手，同时发起时按网络和节点标识确定保留的一次尝试。会话建立后，两侧每 10 秒发送一次签名保活请求；连续 30 秒没有收到匹配当前会话的有效回应时，撤销该会话并重新握手。保活需要双方均支持此协议，10 秒间隔对部分 NAT 有效，具体连通性取决于设备和网络策略。

A 网络中需要跨网通信的普通成员配置同一映射，但其 `local_gateway` 是 A 网关的 NodeID，不是自己的 NodeID；普通成员不得配置 `remote_authority`、`endpoints` 或 `dns_endpoint`：

```toml
[[peering]]
local_gateway = "A_GATEWAY_NODE_ID"
remote_network = "B_NETWORK_ID"
remote_gateway = "B_GATEWAY_NODE_ID"
export_prefixes = ["10.40.0.0/24"]
import_prefixes = ["10.50.0.0/24"]
```

### 网关故障切换

Linux 普通成员可在同一 `[[peering]]` 下追加以下配置，为同一对网络和前缀指定备用网关对。主网关仍由 `local_gateway` 和 `remote_gateway` 指定。

```toml
alternatives = [{ local_gateway = "A_BACKUP_NODE_ID", remote_gateway = "B_BACKUP_NODE_ID" }]
```

可配置 1–7 对备用网关，每侧的网关身份不得重复。对侧普通成员把本地与远端标识互换，保持同一优先顺序。每对网关单独配置相同的前缀范围，各自建立会话，并在两个网络分别授权自己的 context。网关本身不填写 `alternatives`。

网关在本网发布有签名的可达性公告。普通成员从主网关开始按配置顺序选择。候选必须符合成员权限，公告包含对应上下文，且本网控制路由和符合路径策略的业务路径都可用。即使能经中继收到主网关公告，若本机策略要求直连且当前没有直连路径，成员仍会跳过它。没有符合要求的网关时不转用普通路由。公告最长有效 30 秒，网关失联后需等待路径或公告失效。当前网关失效后，成员直接选择优先级最高的可用网关。防火墙连接状态不在网关间复制，切换后已有 TCP 连接可能需要重建。单网关配置不依赖公告。

当前网关仍可用时，成员会等优先级更高的网关再次发布有效公告后再切回。两次公告必须来自同一启动实例，后一次序号必须更大。若候选网关重启、失去资格或被更高优先级的候选取代，成员会重新确认。网关通常每 10 秒刷新公告，两端收到公告的时间可能不同。

在 `bee member status --json` 的 `peering.mappings[]` 中，`gateway_candidates` 列出候选。`advertised` 表示收到有效的对应上下文公告，`path_ready` 表示当前能通过本网业务路径向该网关发送。两者都不能保证远端回程可用。`selected_gateway` 和 `selected_context` 表示实际选择。没有可用候选时两者均为 `null`。`recovering_gateway` 表示正在等待再次确认的网关，没有等待中的网关时为 `null`。


B 网络的普通成员按对称关系配置。每份成员配置最多 32 项 peering；修改后重启成员生效。

## 三段授权

1. 源成员到本网网关：检查本网成员身份和租约、本地地址归属、导出和导入前缀及成员数据包授权。映射不授予一般成员通信权限。
2. 网关到网关：双方验证各自网络的网关票据、固定的对端 Authority、网络与网关身份，并检查本地治理中该 peering context 的有状态 firewall 规则。没有匹配的允许规则时拒绝；双向发起分别需要符合各侧规则。配置映射或建立会话本身不授予转发权限。
3. 对端网关到目标成员：检查对端侧导入与导出前缀、目标地址和成员租约、数据包授权；目标为网关本机时，TCP 还需对应服务授权。返回流量也经过对应方向检查。

每侧管理员须通过其治理链提交匹配该 context 的 firewall 规则；成员级 ACL、packet ACL、Service 授权及网关 firewall 分别生效。`bee member status --json` 的 `peering.mappings[].context` 给出规则所需的 context，`role`、`handshake` 和 `last_rejection` 报告本机状态。治理 API 的 `management.prepare_op` / `management.submit_op` 接受 `put_firewall_rule` 操作，规则包含 context、规则 ID、优先级、发起方向、源目的前缀、协议、端口或 ICMP 类型、效果及有效期；签名和提交方式见[管理 API](management-api.md)。确认两边的规则和会话均有效，再以两端应用往返检查交付。

### 多网络宿主的私有路由表

同一主机同时运行多个网络实例时，在对应实例的 `host.toml` 增加 `[peering_routing]`，为它分配独占的私有路由表（1..=252）、位于 `main`（`32766`）之前的源规则带和目的规则带起始优先级，例如 `table = 100`、`source_priority = 10000`、`fallback_priority = 10256`。两个规则带各预留 256 个优先级且必须依次排在 `main` 之前。配置后该实例的 `import_prefixes` 只装入带 `protocol 66` 标记的私有表路由，`export_prefixes` 安装源规则，`import_prefixes` 各安装一对目的规则：先查 `main` 并抑制默认路由（`suppress_prefixlength 0`），未命中具体主表路由时再查私有表。路由与每条规则均由实例持有清理，其他 Bee 实例的主表冲突检查会跳过带该标记的私有表路由。

主表仍保存本地成员路由，未绑定源地址的普通主机流量对导入前缀先查主表具体路由，保留本地成员路由与中继选择；主表只有默认路由或没有匹配时静态进入该实例的私有表。该配置允许私有表导入前缀覆盖其他实例的本地地址和主表路由，但仍拒绝覆盖本实例地址、传输端点、占用同一张外部路由表或与 `coexist` 优先级冲突。每个实例最多生成 256 条策略规则（每个导入前缀占两条），所有源/导入前缀仍须位于该实例的 `allowed_prefixes` 内。该机制不提供路径或中继失效后的动态切换，完整语义与验证见[多网络策略路由 ADR](adr/0014-multi-network-policy-routing.md)。

### 允许 A 访问 B 的 TCP 端口

以下操作允许 A 网段向 B 网段的 TCP 22222 发起连接，有效期一小时。两侧管理员分别执行，使用各自网络具有 `MANAGE_PEERING` 权限的签名身份。将 `KEY` 设为本网管理员身份文件路径，`CTX` 取本网目标网关对的 context。使用非默认管理套接字时，给每条管理命令加上 `--socket "$ADMIN"`。委派签名还需提供 `--proof` 指定授权操作 ID。

先查看两侧现有规则。若已有覆盖全部端口的允许规则，新增单端口允许规则不会收窄原有权限。优先级数值越小越优先，同优先级拒绝优先。

```bash
bee admin firewall list --admin-key "$KEY" --json
```

A 侧设置 `DIRECTION=local-to-remote`，B 侧设置 `DIRECTION=remote-to-local`。两侧都按发起连接的方向填写源和目的地址。省略目的端口会匹配任意目的端口。

```bash
bee admin firewall set --context "$CTX" --new-rule \
  --direction "$DIRECTION" --source 10.40.0.0/24 --destination 10.50.0.0/24 \
  --protocol tcp --destination-ports 22222 --priority 100 --effect allow --ttl 3600 \
  --admin-key "$KEY" --signer "$KEY" --wait --json
```

分别记录两侧返回的 `rule` 和 `op_id`，保存到各自的 `RULE` 和 `OP`。写命令的 `--wait` 只等治理提交。用以下命令确认本机已将该操作应用到治理视图。超时时先查询原操作的状态，避免重复创建规则。

```bash
bee admin governance wait --require-materialized --timeout 4000 "$OP" --admin-key "$KEY" --json
bee admin governance op-status "$OP" --admin-key "$KEY" --json
```

确认两侧成员的地址、转发表和所选网关均已就绪，再从 A 连接 B 的监听服务并核对请求和回复。若要验证端口限制，先确认对照端口也有服务监听且没有其他放行规则，再对比请求前后的网关 `PEERING_FIREWALL_DENIED` 计数和服务端收包记录。仅凭超时无法判断拒绝发生在哪一层。详见[运行排障](operations.md)。

### 更新与撤销

变更可能中断已有连接。操作前重新列出规则，按 context 核对同一条记录的 `items[].rule.rule` 和 `items[].op`，分别作为 `RULE` 和 `OP`。更新时把上述命令的 `--new-rule` 换成 `--rule "$RULE" --expected-op "$OP"`，填写完整的新规则。若版本已变化，先核对其他管理员的修改。

Linux 内置桥接器在地址版本和转发会话身份不变、没有跳过治理视图版本时，按以下范围清理连接跟踪记录。

- 单条防火墙规则变更时，清理匹配变更前或变更后规则的连接。按发起方向核对协议、源和目标地址、端口等条件，回包沿用发起方向。
- 网关与本地成员之间一条节点 ACL 变更时，清理涉及该成员地址的连接。两个方向的 ACL 变更都会影响双向收发。主体或资源改变、无法确定成员地址时，清空整个跨网上下文的连接跟踪。

受影响的 TCP 连接需要重新建立，即使随后撤销拒绝规则也不会恢复原连接。保留连接跟踪的流量在写盘期间仍可能短暂停顿。跳过视图版本、地址版本变化或会话身份变化时，整个跨网上下文的旧连接跟踪失效。

撤销时在两侧分别使用各自的最新版本。删除一条规则后，其他匹配规则仍可能允许访问。

```bash
bee admin firewall remove --context "$CTX" --rule "$RULE" --expected-op "$OP" \
  --admin-key "$KEY" --signer "$KEY" --wait --json
```

更新或撤销后，用本次返回的 `op_id` 重新执行上面的等待和状态查询，再用新连接验证访问结果。

## 动态成员直连

`[[peering_dynamic]]` 与 `[[peering]]` 互斥。每个对端配置一项，最多 64 项；单条链路也可使用 `[peering_dynamic]`。以下为 A1 主动连接 B1 的配置片段。B1 侧交换网络和前缀、固定 A 的治理根，使用 B1 本机凭据和 A1 的声明、预期及本地观察记录。四个文件都应由运行成员的用户拥有，权限设为 `0600`。

动态直连只使用成员地址，IPv4 写 `/32`，IPv6 写 `/128`。成员直连时，导出地址必须属于本机且列在本机 grant 中，导入地址必须列在该对端握手出示的 grant 中。不同链路可以重复导出同一个本机地址。例如 A1 连接 B2 时，另加一项，保留 `10.40.0.1/32`，将导入地址改为 `10.50.0.2/32`，并使用 B2 对应的预期和 endpoint。两条直连不能同时声明同一导入地址。导入地址不能与导出或底层地址重叠。同一项内不能重复前缀。静态映射与动态直连的前缀共享规则互不适用。

```toml
[[peering_dynamic]]
remote_network = "B_NETWORK_ID"
remote_root = "B_GOVERNANCE_PUBLIC_KEY"
declaration_file = "/var/lib/bee/peering/remote-declaration"
observations_file = "/var/lib/bee/peering/observations"
expectation_file = "/var/lib/bee/peering/expectation"
grant_file = "/var/lib/bee/peering/grant"
endpoints = ["192.0.2.20:51820"]
export_prefixes = ["10.40.0.1/32"]
import_prefixes = ["10.50.0.1/32"]
```

两侧的 `endpoints` 都填写对端可达的 UDP 地址（经 NAT 时用外部映射），角色由 grant 方向决定。发起方发送 Noise 握手；接收方未建立会话时，每 3 秒轮询一个候选地址，使用 Mesh socket 发送 20 字节 STUN Binding 请求。接收方未配置固定地址和 `dns_endpoint` 时只被动接收握手。接收方验证 Signal 后在该 socket 和来源地址上完成握手。冷启动请求只用于维持 NAT 映射，Bee 对端不回复，也不据此学习地址。

双方各自从首帧起等待 Noise 握手最多 3 秒。发起方超时后等待 1 秒再发起新握手。接收方验证 Admit 后，可等到首帧起第 10 秒接收最终 READY。重发不会延长期限。启动时若静态地址仍在观察期，节点保留未超时的握手，确认地址归属后才能安装路由。

会话建立后，双方默认每 10 秒在已认证路径上发送签名保活请求。连续 30 秒没有收到匹配当前会话的有效应答时，节点撤下该会话及其直连路由，发起方重新握手。有已授权的可用备用路径时，新连接可以改走备用路径。发出 DATA 或开始换钥都不会延后保活。两端需同时支持签名保活，只发送 STUN Binding 的旧版动态成员会触发超时。

### 两端公网地址都会变化

在双方各自的 `[[peering_dynamic]]` 中，把 `endpoints` 替换为对端域名和固定 UDP 端口。身份、治理根、声明、许可和地址范围保持不变。

```toml
dns_endpoint = "peer.example.org:51820"
```

两端通过外部动态 DNS 服务更新各自的 A 或 AAAA 记录。Bee 只查询域名。与静态网关共用系统解析器、候选上限和查询间隔，不能同时指定非空的 `endpoints`。发起方轮询通过本机地址族、单播、地址冲突、路由范围和传输策略检查的候选。接收方用候选维持 NAT 映射，不主动发起 Noise 握手。解析结果不包含现有通道地址时，发起方会尝试替换握手。只有通过身份和授权检查并完成双方 READY 后才切换业务通道。解析失败时清空候选，已经认证的通道仍按保活和凭据期限运行。

初次连接至少需要发起方能找到接收方。若接收方的 NAT 要求先向对端发包，接收方也需要能找到发起方。两端都没有可用候选、外部 UDP 端口也会变化或 NAT 阻止直连时，仅靠域名无法建立连接。STUN 只报告本端映射，不会替另一端更新域名。

当接收方有固定且可达的公网地址时，只在发起方填写该地址，接收方省略 `endpoints`，无需维护发起方的动态公网 IP。发起方在已建立会话的 Mesh socket 上获得至少两个不同 STUN 服务器 IP 的一致观测后，若后续一致观测显示外部 IP 或端口改变，会向原网关重新握手。STUN 只触发握手，不提供网关地址。双方完成新的 READY 后才切换，原通道在授权和会话仍有效时可继续转发。配置与观测要求见[成员连通性](member-connectivity.md#stun-与-bootstrap-反射)。

Linux 两端各用 `transit_grants` 指定最多 16 个过境许可文件。代发网关还需通过 `renewal.declaration_file` 提供本网声明，并在本地治理中批准对应的过境范围。网关的成员票据和治理记录都须允许中继。登记链路时，节点核验每份过境许可的签名，代发网关还核验本网导出声明的签名。签名无效会导致登记失败。续签时，新许可必须重新验签。转发请求和回包时，网关逐包核对原始成员到对端的地址对、当前批准、声明、许可期限和会话使用的票据修订号。批准撤销生效或许可到期后，即使跨网会话仍在，该成员也不能继续经此网关转发。

接收方检查代发成员出示的凭据。代发地址不在对端成员 grant 中时，握手要求对端治理根签发给该代发成员的有效许可覆盖导入地址和至少一个本地导出地址。收包时再检查实际源地址和目的地址是否同时落在同一份许可内。许可可以覆盖网段，路由仍须逐个列出主机地址。若接收方缺少对端治理视图，且未收到持有人停用通知或治理根撤销证明，仍须依赖签名许可的有效期，最长 300 秒。

接收方可以同时配置地址持有人和一个代发成员。例如 B1 从 A1 直连导入 `10.40.0.1/32`，也从 A2 导入该地址。两条链路须使用相同的网络对、导出声明、受众和本地导出地址列表。B1 只在与 A2 的链路上配置覆盖该地址和 B1 目的地址的过境许可。握手时会核验许可，两个成员都用自己的成员凭据声明同一个地址时，后来的声明会被拒绝。

B1 优先使用 A1 的健康直连。直连保活连续失败或路由撤下后，B1 可以选择 A2，并在回包时按原始请求方向重新核验许可。许可过期或地址超出范围时拒绝回包。直连重新建立后优先使用 A1。切换期间两端的路由可能暂时不一致，原会话的防火墙连接状态不会转移到另一条链路。

Linux 成员可以从双向签名的跨网邻接记录中发现备用网关。本网成员轮流补发尚在有效期内的拓扑记录，晚加入的成员也能收到两端已签名的邻接公告。补发沿用原签名和有效期。候选必须连接已配置的对端节点，匹配同一网络对，具备本网数据和中继权限，且控制路由和业务路径都可用。

代发网关向本网发布签名提示。每个提示绑定当前跨网握手、原始地址持有人、本网声明、受众和一对同地址族的源与目的主机地址。备用路由沿用整条直连的导入和导出地址，因此候选必须覆盖这条路由上的全部同族地址对。网关只公布当前许可允许代发的地址对。静态会话和动态地址对共用每个网关 32 个提示的容量，静态会话优先。容量不足时，缺少提示的路由无法自动切到该网关。源成员和代发网关都要支持动态提示。

网关重启或重新握手后，旧会话的提示失效。过境批准被撤销或许可到期时，代发网关立即拒绝不再获准的转发，控制器在下一轮检查时更新公告。源成员收到撤回公告或旧记录失效后重新选路。多条直连共用本机地址时，各自的备用路由可以同时安装。每条备用路由只能与对应的直连共享导入地址。邻接公告不能代替跨网转发所需的授权。

同一主机地址同时安装直连和代发路由时，地址持有人的直连每秒发送一次签名保活，过境许可同步仍按原周期执行。发出下一次请求时，若前三次请求均未获应答，优先使用该地址的代发路由。直连会话仍按 30 秒期限失效。待确认请求降至三条以内且两端均未报告帧预算不足时恢复直连优先。两端独立判断，切换期间可能丢包。替代路径仍须通过各自的授权和防火墙检查。

即使小型保活包仍能通过，只要本机确认 UDP 载荷上限低于 1200 字节，下一次动态保活也会通知对端，并降低有备用路由的直连优先级。对端只接受当前会话、已认证端点上序号更新的签名请求。出口恢复后，下一次不带该标记的有效请求清除对应方向的告警。大帧探测超时但基础预算仍可用时，不触发这项切换。两端需同时支持这项扩展，旧版本会忽略该标记。若代发和直连共用受限出口，切换后业务仍可能失败。

`bee member show` 的 `peering keepalive` 对应 `peering.mappings[].keepalive`。`interval_ms` 是发送间隔，`pending` 包括刚发出、仍在等应答的请求，`deprioritized` 表示已降低直连优先级。`local_mtu_blocked` 是本机最近发起保活时的发送限制，`remote_mtu_blocked` 是对端最近一次有效保活请求报告的发送限制。握手仍为 `established` 时也可能走代发，实际路径请核对两侧的业务包计数。

`bee member status --json` 的 `peering.mappings` 列出已配置的动态链路，包括尚未安装路由的链路。`role` 表示本机角色：发起方为 `member`，接收方为 `gateway`。`handshake` 为 `waiting` 时正在等待发起或重试，`handshaking` 包括 Noise 和 READY，`established` 表示有可转发的会话。续签期间只要原会话仍可用，就保持 `established`。`last_rejection` 显示当前凭据或批准问题，或最近一次失败的错误码；新会话成功建立后清除旧错误。`traffic` 按链路统计收发的 DATA 帧数和字节数，包含分片。

1. 双方通过可信渠道分别核对并固定对端 NetworkID 和治理根公钥。各自用治理根签署 `ExportDeclaration`，签名覆盖双方的短编号和完整治理根公钥，在 `credential_issuers` 列出获委派的签发公钥。发布方是出示 grant 的网络，接收方是另一网络；A 的方向为 `PublisherToRecipient`，B 的方向为 `RecipientToPublisher`。两份声明的 `scope.sources` 均覆盖 A 的来源范围，`scope.destinations` 均覆盖 B 的目标范围。
2. 每侧验证对端声明的根签名、有效期和范围，保存完整的 `PED1` 编码。用 `peering_content_digest` 计算完整编码的 BLAKE3 摘要。`PeeringObservationKey` 使用声明的发布方、接收方、方向和 grant 的 `audience` 作为 `scope`。将核实后的代次、版本及摘要写入本地 `PeeringObservationStore` 并持久化，保留已有拒绝和暂停状态。通过本地治理提交 `peering_approval`，以该键的 `digest()` 为 `import_key`，批准相同代次、版本及声明摘要。
3. 用 `bee peering grant` 生成本机凭据，用 `bee peering expectation` 生成对端预期；各自的 `--declaration` 使用对应发布方的声明摘要。两端更新材料后重启成员，再检查应用往返。

### 签发、观察和批准

以下 Bash 示例在 Linux 上以各自治理服务的运行账户执行。`A`、`B` 为 12 位小写十六进制 NetworkID，`RA`、`RB` 为独立核实的治理根公钥，`AUD` 是双方约定的非零准入组标识；公钥和准入组标识均为 64 位小写十六进制。`KEY` 为本侧治理根身份文件，`DIR` 为本侧独占的 `0700` 目录。示例使用治理根签发本网 grant，也可以将 `--credential-issuer` 换成获委派的签发公钥。`--credential-issuer`、`--source` 和 `--destination` 可以重复，每项传一个值。

`bee peering declaration`、`expectation` 和 `grant` 是离线命令，在 Linux 与 Windows 均可用；Windows 的输出须放在当前用户的私有目录。`observation`、`approve` 和 `transit-*` 依赖运行中的本地跨网与管理入口，仅 Linux 提供。

```bash
# A 侧。B 侧改为 LOCAL=$B REMOTE=$A ROOT=$RB OTHER=$RA SEND=recipient-to-publisher RECV=publisher-to-recipient
LOCAL=$A REMOTE=$B ROOT=$RA OTHER=$RB SEND=publisher-to-recipient RECV=recipient-to-publisher
pair=(--local-network "$LOCAL" --remote-network "$REMOTE")
local_digest=$(bee peering declaration "${pair[@]}" --signer "$KEY" --remote-root "$OTHER" \
  --generation 1 --version 1 --valid-seconds 86400 --purpose "$SEND" \
  --credential-issuer "$ROOT" --source 10.40.0.0/24 --destination 10.50.0.0/24 \
  --out "$DIR/local-declaration")
```

双方只交换签好的声明，在本地以 `0600` 保存为 `$DIR/remote-declaration`。`STATE` 指向本侧运行中治理服务的 `management.state`，`CONTROL` 和 `ADMIN` 分别是该服务的成员和管理 socket。治理服务与转发成员可以分开部署。执行以下命令时保持观察文件由单一写入者维护：

```bash
remote=("${pair[@]}" --remote-root "$OTHER" --audience "$AUD" \
  --purpose "$RECV" --declaration-file "$DIR/remote-declaration")
observe=("${remote[@]}" --socket "$CONTROL" --state-file "$STATE" --out "$DIR/observations")
bee peering observation "${observe[@]}" --initialize
# 核对输出的签发者、范围、期限、版本和对端提供的摘要，将确认的摘要设为 REMOTE_DIGEST。
bee peering approve "${remote[@]}" --declaration "$REMOTE_DIGEST" \
  --observations-file "$DIR/observations" --admin-key "$KEY" --signer "$KEY" \
  --socket "$ADMIN" --wait
bee peering observation "${observe[@]}"
```

`--initialize` 仅用于首次新建观察文件。后续观察省略它，缺失、损坏或权限不符的文件会报错。同版本异文会持久化暂停并返回 `PEERING_VERSION_CONFLICT`。批准引用完整声明作为范围上限，转发仍受本地前缀限制。更新批准时加 `--expected-op`，值取自观察结果的 `expected_op`。已批准的声明更新后，旧权限会被拒绝；治理确认更高版本的批准后，显式执行 `bee peering observation "${observe[@]}" --clear-denial` 解除拒绝。该操作会核验拒绝时记录的治理操作、代次、版本和摘要。确认 `permitted` 为 `true` 后，将对端声明和观察文件分发给本侧转发成员。若提交后等待时出错，用错误中给出的 `OpId` 执行 `bee admin governance op-status OP_ID --socket "$ADMIN" --admin-key "$KEY"` 核实提交结果。

本侧 `grant` 使用 `--declaration "$local_digest" --purpose "$SEND"` 和本侧设备公钥，`expectation` 使用 `--declaration "$REMOTE_DIGEST" --purpose "$RECV"` 和对端设备公钥；各自的代次、版本和签发者均与对应声明一致。`grant` 的有效期最多 300 秒。签发者私钥保留在签发端。

未配置 `renewal` 时，成员在本机凭据剩余 60 秒起每 5 秒重读 `grant_file`。手工续签时，在签发端核对授权和地址租约，使用更大的 `--sequence` 签发到期时间更晚的凭据。先更新接收方，再更新发起方：在同目录写入 `0600` 的新文件，用 `mv -T` 原子替换 `grant_file`，保持原属主。除序号、生效时间、到期时间和签名外，其余字段须与当前凭据一致。读取或校验失败时，原凭据仍按原期限生效。变更委派、Ticket 修订号或地址租约时，重新核对材料并重启成员。

成员启动时读取委派及观察记录，在握手和数据转发时复核本地批准。启用自动续签的链路支持下文的等权声明轮换。缺少委派字段返回 `PEERING_DELEGATION_REQUIRED`，签发者未获委派返回 `PEERING_ISSUER_NOT_DELEGATED`，签名无效返回 `BAD_SIGNATURE`，本地批准与观察记录不符或已拒绝返回 `PEERING_APPROVAL_REQUIRED`。每侧会话最晚在双方 grant 和该侧验证的对端声明三者中最早的期限结束。对端缩权或撤销由治理侧验签并更新观察记录，再重启成员加载；成员不自动订阅对端撤销通告。

## 统一 Peering 关系与双端访问

`bee peering status [--relation HEX] [--target IP]` 读取实际状态投影：分别显示关系用途批准、本网成员凭据、对端访问凭据、目录/成员/候选、关系与隐私会话、公共路径控制器就绪路径、活跃流、本地转发计数、目标交付未知以及缺失环节。

Apiary 的“诊断 → 跨网管理”展示同一份关系、用途、材料、路径与交付状态，并提供关系、发现、访问、中继、资源策略及规则删除的治理草稿表单；更新和删除时需填写当前 `expected_op`，首次创建保持全零。成员选择器接受 64 位节点十六进制或 `group:N` / `group:any` / `all` 动态集合。

统一关系把“两个网络是否同意某种用途”与入口、成员动态会话和实际路径分开保存。关系 ID 只由双方 NetworkID、完整治理根公钥派生，换地址、换会话或更换网关不会改变它。管理员通过 `bee peering put-relation`、`put-discovery`、`put-access`、`remove-access`、`put-relay-policy`、`put-resources` 分别提交 `put_peering_relation`、`put_peering_discovery`、`put_peering_access_rule`、`remove_peering_access_rule`、`put_peering_relay_policy`、`put_peering_resources` 六类治理动作；它们需要网络级 `MANAGE_PEERING`，使用当前操作 ID 作 `--expected-op` 并放进父依赖；普通设备自动通过本网签发服务取得材料，`--help` 只列出关系、发现、访问、借用与提供、资源和状态操作，原始材料安装与旧模型迁移命令不再暴露在默认帮助中。字段和编码见[协议编码](protocol-encoding.md#治理与-ipam-对象)与[管理 API](management-api.md#统一-peering-关系与策略)。

对一条由 A 成员 `a1` 发往 B 成员 `b1` 的业务连接，两端分别解出本地允许范围再取交集：A 的 `local-to-remote` 规则只决定本网成员可发起的范围，B 的 `remote-to-local` 规则独立决定允许哪些远端成员访问；匹配的 `deny` 优先于 `allow`，不因对端概括允许而放行本侧具体禁止。固定选择器只匹配指定 NodeID，动态选择器包含 `future` 时才把未来加入该范围的成员纳入。撤销一项用途不删除其他用途的关系事实；关系被禁用或到期后，周期调度会清理该关系的运行时凭据、会话、缓存和待交付队列，但保留本机发现入口、签发委托与会合配置，以便关系恢复后复用。

访问许可使用短期签名凭据 `PAC1`，绑定关系、原主体和目标、源/目的地址、协议/端口、方向、签发网络、授权代次与期限。若签发者不是根，必须附带根签发的 `PID1` 委派。签发凭据前先按本侧全部有效规则合并允许并扣除拒绝，凭据只携带有效范围内的安全端口子范围，不会把命中的单条允许规则原样当作授权结果；对端返回的凭据再与本侧有效范围取交集。成员组只来自已验证的目录记录或签发凭据，规则要求的组不构成成员资格事实。节点在接受数据前同时检查本侧规则、对端签发凭据、当前撤销水位和有效期；回包只匹配已允许连接的五元组与本地规则，TCP SYN 或没有匹配流的方向不能作为回包。流表分别记录授权期限与业务关联期限：TCP 在凭据或规则到期前由周期续签按当前有效规则扩展授权期限，业务关联期限受关系、成员和资源上级事实约束，续签中断时随旧授权到期失效；TCP 收到 FIN/RST 后进入短暂收尾期，新的 SYN 按当前许可重新建立关联；UDP 与 ICMP Echo 使用固定的有限回复窗口，反向流量不延长窗口，过期关联不会被后来的新凭据复活；ICMP Echo 流键区分标识与序号。关联的 ICMP 差错必须完整引用一条仍有效的已允许流、通过当前规则与凭据复核，并且只作为该流的回复，不创建新流或延长原关联期限；分片、带选项或不完整的引文直接拒绝。撤销证明 `PRV1` 推进本机持久水位 `PEF1`，低于或等于水位的凭据和旧流立即失效；成员在启动或提交前先落盘新水位，读取或写入失败时不发布允许视图。撤销按用途分别清理：仅撤销 Access 时清理跨网业务凭据、流、会话、队列、挂起请求和流表，不影响基于独立中继权限的同网隐私中继路径；仅撤销 Relay 时关闭中继注册、通道、会话和会合运行态，不清除跨网业务；整关系撤销清理全部运行时状态，但保留本机发现入口、签发委托与会合配置，便于关系恢复后复用。成员凭据、流表、隐私会话和签发服务挂起请求都按用途核对水位，迟到响应、旧握手和重启恢复的记录不能绕过已生效的撤销。

凭据和撤销材料可通过本地安装接口交给节点；Linux 在线成员可分别使用 `bee peering install-access-credential FILE` 和 `bee peering install-revocation FILE` 安装原始二进制 PAC1、PRV1 文件，按需指定 `--socket`、`--instance`、`--admin-key` 和幂等 `--key`。节点接口会再核对本地治理关系中固定的远端网络与根，不能凭凭据自带公钥建立信任。关闭关系会撤销全部用途，禁用或删除单项规则不清除其他用途的中继。

本机通过 `bee peering install-issuer-delegation FILE` 安装治理根签发给本节点的原始二进制 PID1 委托；通过 `bee peering set-bootstrap-endpoint --relation HEX --bind-socket N --endpoint ADDR` 登记关系入口（同一关系可登记多个 IPv4/IPv6 入口，按地址去重并保留最多 8 项）；通过 `bee peering set-rendezvous-endpoint --relation HEX --bind-socket N --endpoint ADDR --key-file FILE` 登记隐私中继会合服务和 32 字节本网共享会合密钥。`HEX` 是 32 字节关系 ID 的 64 位小写十六进制，`N` 是本机 UDP 绑定索引，`ADDR` 是 IPv4 `IP:port` 或 IPv6 `[IP]:port`。三个命令支持 `--socket PATH`、`--instance`、`--admin-key` 和幂等 `--key`。委托、入口、会合配置和访问凭据写入管理状态目录的 `peering-control` 文件（`0600`），重启时只恢复仍通过当前治理关系、有效期、权限和撤销水位验证的条目；活动会话和临时注册不持久化，重启后重新建立，旧 key 只回读收据。

持有根签名委托的节点以自身服务身份签发成员凭据 `PMC1`、访问凭据 `PAC1`、临时中继凭据 `PRC1` 和目录查询 `PDQ1`；普通成员不持有签发私钥，而是通过已认证的本网管理直邻发送由自己签名的 `PSQ1` 请求，服务只按已提交且本机生效的治理状态核对申请者、成员组、地址声明、规则和额度后返回 `PSR1`。请求只表达意图，临时中继凭据只绑定借用端本地生成的临时公钥，提供者看到的是服务身份而不是借用成员身份。签发服务在同一已认证控制路径上随成功响应下发表格中的远程目录入口列表（最多 8 项）和关系已配置的本网会合材料；成员在响应匹配本地挂起请求、关系当前有效且材料受众与字段通过校验后安装并持久化入口，不记录会合密钥。申请只向当前已认证且已声明治理同步能力的本网服务直邻广播，按关系、用途和请求内容合并挂起；单个服务入口返回拒绝、限流或不可用不会取消其他入口的挂起请求，失败后按 5 秒间隔重新申请，服务不可用期间已有有效材料继续使用到自身截止时间。

周期调度和首个业务包都会触发签名的 `PDQ1` 目录查询，发送到关系的全部有效配置入口，校验并按关系、关系代次、策略版本、主体和字段隔离缓存受限 `PDR1`；对端目录候选按地址族分别保留，同一对端更新时不会丢弃仍有效的其他候选，缺少本机某地址族 socket 时只清理该族候选。业务包驱动按需授权和建链：TUN 收到尚无关系路由的包时，若本机持有源地址且有活动关系，会先触发最小发现查询并在有界队列等待（最长 5 秒），不把业务载荷交给未获准路径；目录把目的地址唯一解析到对端成员后，按本侧 `local-to-remote` 规则、真实成员组和治理地址声明计算实际有效范围，只对当前具体五元组申请并签发所需的最小 `PAC1`，通过本机委托或签发服务取得后用 `PAQ1` 发往该对端入口；`PAQ1` 本身不再单独签名，对端依据 `PAC1` 签名、请求字段匹配和本地规则独立评估后安装本侧凭据，返回本网络签发的 `PAC1`。目录包含大量成员或规则覆盖范围很宽时不会提前为无关成员签发材料或建立会话；等待中的报文在出队发送前重新核对关系、规则、凭据、撤销水位和会话，凭据到期前按活跃流续签。每端仍须核对本地规则、撤销水位和凭据期限。

成员间关系会话使用独立 `PMC1` 身份凭据和关系内 `Noise_XX` 握手，凭据由网络根或 `PID1` Member 委派签发并绑定关系、网络、成员 NodeID 和 Noise 静态公钥。节点通过 `peering_prepare_member_credential`、`install_peering_member_credential` 或签发服务准备和续签身份；关系会话只在真实业务需求触发或旧会话凭据轮换前建立，不因目录列出成员而全量建链。直接关系会话和隐私成员会话都注册到公共 `bee-path` 路径控制器，由同一控制器按流选择与粘滞、撤销失效路径和冷却后切换；真实加密探测 `PRB1` 只在已认证会话密文内传输，周期测量 RTT、丢包和成功载荷 MTU，未知指标保持未知并由控制器保守处理，发送字节同时计入路径负载，超过实测 MTU 的报文不会选择该路径。普通跨网地址若存在本地、保留/受保护或重复归属冲突会直接拒绝，不依赖最近一次目录更新猜测身份；目录成员地址同时合并当前有效的动态成员租约，Guest 和失效地址不进入发布视图。会话在旧凭据到期前由 NodeID 较小一侧发起重叠握手，双方核验当前成员凭据与撤销水位后替换旧会话；握手完成后关系会话保存双方成员凭据，`peering_relation_send_ip` 在发送前复核成员权限的撤销水位并执行本侧规则、访问凭据、流表、地址归属和包 ACL 检查，经 `RLT1` 加密传输给对端；对端同样复核成员凭据水位并执行独立的入站规则、凭据、包/服务 ACL 和反向回包关联检查，排队待交付的报文（包括发现等待和按需授权队列）在出队发送或写入 TUN 前重新核对当前关系、授权代次、规则、凭据和 ACL。Linux 桥接在 TUN 出站时按目录/凭据索引选择关系目标，无直连成员路径且存在已就绪隐私中继通道时改经隐私中继内层成员会话交付，已有隐私回退流在路径健康时保持选择而新流优先健康直连，入站把已授权完整 IP 包写入 TUN；Windows 内核快速路径、通用路径质量比较与提前切换和跨网关系宿主路由尚未实现，节点状态仍不把 API 队列等同于应用收包。

隐私中继不把真实成员身份交给提供者：借用 A 侧成员以 `PRC1` 临时凭据和随机 `RelayID` 注册；普通成员通过本网签发服务取得由服务身份签名的 `PRC1`，提供者看到的是服务签发者而不是借用成员，凭据只包含临时 Ed25519/Noise 公钥、关系、提供者、额度与期限；提供者只保存临时标识并用 `PRG1`/持钥证明确认，不保存借用者真实名单。同一关系轮换重叠期最多保留两个有效或待完成临时身份，超出返回 `RATE_LIMITED`。两侧通过独立 `Noise_XX` 临时身份握手，提供者在握手中签名自己的 Ed25519/Noise 公钥并由借用者按预期的 `NodeID` 核验；握手产出独立传输密钥，不复用与 B 的实名跨网会话。节点间 UDP 承载使用 `PRH1` 临时握手帧和 `PRT1` 加密传输帧，通道控制与数据头在内层 `PRI1` 中只引用 `RelayID` 和局部 `CircuitID`；提供者按入站会话、代次和编号查双向映射，注册、会合待处理表和响应缓存有界并在过期后清理，半开握手机和待建连接超过 10 秒释放，关闭通道同时移除两侧，重连不恢复旧通道；撤销仅清理该关系的待交付队列和会话，不丢弃其他关系的隐私流量。核心测试覆盖持有者经提供者建立成员端到端 Noise 会话并转发加密 IP 报文；内层成员会话保存双方成员凭据并在收发完整 IP 包前复核撤销水位，同时执行本网成员 ACL、包 ACL、地址归属和服务端口检查，完整 IP 包通过 Linux 桥接 TUN 收发，现有桥接在无直连路径时优先使用已就绪的隐私通道。会合记录由 `RendezvousStore` 保存随机索引下的不透明密文；节点以本网成员 `PMC1` 签发 `RVRQ` 存取请求并返回 `RVRS` 响应，在线服务只校验请求成员身份、当前成员权限与关系状态，不接触密文密钥。内层隐私成员握手与通道收发均要求双方当前仍在籍且具备数据与中继权限；借用、提供、资源策略或关系到期后，已有握手、转发和会合发布都会停止。端到端测试覆盖在线发布与查询临时中继位置后再建立隐私通道。周期调度在已验证目录候选符合借用策略时自动启动临时身份注册与提供者握手；本机具备 Relay 签发资格时直接签发，普通成员向本网签发服务申请。旧临时身份到期前 30 秒会使用新随机 RelayID 和临时密钥注册新会话，旧会话只保留到原期限；新会话的实际内层通道仍需由本网会合机制发布/查询位置后建立。提供者按资源策略的 `max_sessions`、`max_pending` 和 `max_circuits` 限制跨轮换的注册、会话、待建连接和通道总量，避免新 RelayID 绕过额度；转发数据额外按关系实时核对当前资源策略（启用状态、截止时间、`relay_forward`、字节速率、通道数量和单帧/队列字节上限），关系级速率窗口绑定关系而非 RelayID，换临时身份或建立新通道不能重置关系额度，策略收紧在下一帧立即生效。节点通过 `privacy_relay_set_rendezvous_endpoint` 登记会合服务与共享密钥后，周期调度会以会合密钥和成员身份派生不透明索引，自动发布本机位置、在按需发送时查询目标位置并在提供者通道建立后自动发起内层成员握手；Windows 用户态 host 等待队列也接入同一按需路径。会合服务与共享密钥由管理员在签发服务节点通过 `bee peering set-rendezvous-endpoint --key-file` 或管理 API 配置一次，保存在其本机 `peering-control` 文件中（`0600`），再随认证 `PSR1` 响应自动分发到普通成员本机控制文件；密钥只用于本网密文索引与加解密，不交给提供者。实际状态在 `bee member status --json` 的 `peering.relations[]` 中给出关系、四类用途、成员/网关会话、路径与转发计数以及缺失类别；`privacy_relay_credential`、`relay_registration`、`member_session` 等提示可区分“只有网关会话”和中继认证缺失。

## 本网自动续签

两侧分别批准各自的导出声明。使用上文的变量，`--local-root` 选择本网为发布方，根公钥须与当前治理根一致。导入对端声明的批准不能代替此操作。

```bash
export_args=("${pair[@]}" --local-root "$ROOT" --audience "$AUD" \
  --purpose "$SEND" --declaration-file "$DIR/local-declaration")
observe=("${export_args[@]}" --socket "$CONTROL" --state-file "$STATE" --out "$DIR/local-observations")
bee peering observation "${observe[@]}" --initialize
bee peering approve "${export_args[@]}" --declaration "$local_digest" \
  --observations-file "$DIR/local-observations" --admin-key "$KEY" --signer "$KEY" \
  --socket "$ADMIN" --wait
bee peering observation "${observe[@]}"
```

确认 `permitted` 为 `true`。在本网络唯一的治理写入节点（已配置 `management.signer_file`）启用签发服务，私钥须在本网声明的 `credential_issuers` 中。签发节点只连接本网成员，可配置最多 32 个不同的导出范围。

```toml
[peering_grants]
signer_file = "/var/lib/bee/grant-issuer.key"
initialize = true

[[peering_grants.delegations]]
declaration_file = "/var/lib/bee/peering/local-declaration"
observations_file = "/var/lib/bee/peering/local-observations"
audience = "<64 位十六进制准入组标识>"
```

仅在确认从未启用该服务时设置 `initialize = true`，首次启动后删除这一行。治理文件旁的 `.peering-grants/issuer`（以治理文件名为前缀）保存序号、撤销记录和占用；必须与治理、IPAM 状态一同保留，不能回退。停用签发配置后，已有占用仍阻止提前释放和转配。若曾手工签发，先停止手工签发并等待旧凭据过期，确保其地址在到期前保留。

申请方保留 `peering_dynamic.grant_file` 作为初始签名凭据，使用与签发服务相同的委派公钥和声明。初始凭据可过期，首次部署建议使用序号 1。将本网声明及观察文件以 `0600` 分发给申请方，增加：

```toml
[peering_dynamic.renewal]
authority = "<本网签发节点的 64 位十六进制 NodeID>"
declaration_file = "/var/lib/bee/peering/local-declaration"
observations_file = "/var/lib/bee/peering/local-observations"
```

申请方须与签发服务建立已认证的本网直邻连接；同机时直接调用签发函数。Ticket 和治理成员均须有 `data`、`relay` 权限。只签发一个在声明范围内、已物化的本网静态保留 IPv4 地址，按地址升序选择；动态地址和 Guest 地址不符合占用条件。凭据有效期受 Ticket、成员、地址、声明和 300 秒上限共同约束。剩余 60 秒时申请新凭据，失败后每 5 秒重试。签发与安装时重新读取本网观察文件并验证当前批准。启用自动续签后，常规续签只更新内存；声明轮换后，成员将首张新版凭据写回 `grant_file`，供下次启动使用。

## 借用异网节点中继同网流量

A1、A2 是 A 网成员，B1 是 B 网成员。A1、A2 需要相互信任，并各自与 B1 建立动态 UDP peering 会话。两条会话都可用时，B1 可以在它们之间转发 A 网的成员帧。A1 与 A2 仍在本网完成会话认证和业务加解密。B1 能看到成员标识、帧长度和时序，不持有 A1 与 A2 的业务会话密钥。该授权不允许 B 网主动访问 A 网业务，也不允许转发到第三个网络。

中继默认关闭。普通 peering 批准和过境许可都不能代替中继授权。在两个网络分别使用全网 `MANAGE_PEERING` 权限提交以下操作。两侧的 `A1`、`A2`、`B1` 都填相同的节点 ID；在 A 侧将 `REMOTE_NETWORK` 和 `REMOTE_ROOT` 设为 B 的网络 ID 和治理公钥，在 B 侧则填写 A 的值。`KEY` 和 `ADMIN` 指向本侧的管理签名密钥和管理 socket。

```bash
relay=(--remote-network "$REMOTE_NETWORK" --remote-root "$REMOTE_ROOT" \
  --relay "$B1" --nodes "$A1,$A2" --admin-key "$KEY" --signer "$KEY" \
  --socket "$ADMIN" --wait --json)
bee peering relay-approve "${relay[@]}" --valid-seconds 3600
```

分别保存两侧返回的 `op_id`，确认操作已提交且相关节点已应用。用 `bee member status --json` 核对 `peering.relay`，并从 A1 向 A2 发送实际业务，检查 B1 的[分链路流量](operations.md)和 A2 的接收结果。已有直连时，不能仅根据批准记录判断业务经过了 B1。

要停用时，将 `OP` 设为本侧当前的操作编号，在相同的 Bash 环境执行：

```bash
bee peering relay-revoke "${relay[@]}" --expected-op "$OP"
```

撤销在本侧治理变更生效后阻止本侧继续使用或提供中继，不会替另一网络删除批准。更新或重新批准也要带上本侧最新的 `--expected-op`。

## 批准与撤销过境范围

在 A 侧完成本网声明的观察和批准后，使用具有网络级 `MANAGE_PEERING` 权限的身份执行以下命令。沿用上文的 Bash 变量。源和目的按原始请求方向填写，必须分别在声明的源和目的范围内。每对地址段独立批准。批准范围不会自动签发许可或添加防火墙规则。

```bash
transit=("${export_args[@]}" --declaration "$local_digest" \
  --source 10.40.0.1/32 --destination 10.50.0.1/32 \
  --admin-key "$KEY" --signer "$KEY" --socket "$ADMIN" --wait --json)
bee peering transit-approve "${transit[@]}" --revision 1 \
  --observations-file "$DIR/local-observations"
```

确认返回的 `committed` 为 `true`，保留 `op_id`。需要停止代发时，将该值赋给 `OP`，使用相同的声明、地址段和修订号撤销。撤销不依赖观察文件，声明文件仍需通过签名和有效期检查。

```bash
bee peering transit-revoke "${transit[@]}" --revision 1 --expected-op "$OP"
```

代发网关同步到明确的撤销或更高批准版本后，立即在本地拒绝旧许可的流量。若当前动态会话仍可用，网关还会签署停用通知发给接收方，未收到确认时随保活重发。接收方验签后拒绝该许可对应的请求和回包，保留网关自身及其他获准流量。同一授权的旧许可或续签无法重新启用代发。

持有人停用只影响它自己的授权。即使代发网关离线，接收端也可以通过另一条动态会话向治理根查询。例如 A2 代发 A1 的流量到 B1，若 A1 是启用了治理签名的写入节点，B1 可以经 B1 与 A1 的直连查询 A2 的许可。两条链路须对应同一网络对、发布声明和受众。无需把治理私钥或完整过境许可交给其他成员。

接收方在签名保活时查询未过期、未停用的批准版本。每条可用会话每轮最多查询 16 项，超出时轮换查询。治理根仅在已撤销该版本或已批准更高版本时签署撤销证明。接收端核对签名后，停用匹配该批准版本的代发许可，包括后续等权续签。更高修订号的许可不受旧证明影响。

查询无响应不能证明批准仍然有效。若没有到治理签名节点的匹配会话，且持有人没有发出停用通知，接收端无法提前获知撤销。请在接收端检查 `transit.withdrawn` 和 `transit.root_revoked`，在代发网关检查 `transit.pending_ack`。

重新批准时使用撤销返回的 `op_id` 作为 `--expected-op`，并把 `--revision` 提高到 2。旧修订号或过时的操作编号都会被拒绝。若返回 `PERMISSION_DENIED`，除检查签名和治理权限外，还应核对这两个值。治理提交成功后，其他成员仍需同步该变更。

### 签发过境许可

在已启用 `peering_grants` 的治理写入节点上，使用具有 `admin_local_operator` 和全网 `MANAGE_PEERING` 权限的身份申请许可。以下示例假设上文修订号 1 的批准仍有效。把 `HOLDER` 设为 A2 的 NodeID。签发节点须已接纳该成员，票据和治理记录均须允许数据与中继。

```bash
bee peering transit-issue "${export_args[@]}" --declaration "$local_digest" \
  --source 10.40.0.1/32 --destination 10.50.0.1/32 --revision 1 \
  --holder "$HOLDER" --out "$DIR/transit-grant" \
  --admin-key "$KEY" --socket "$ADMIN" --json
```

CLI 核验签名、持有人、范围和期限后创建 `0600` 文件，不覆盖已有文件。标准输出只含签发结果信息。把该文件安全分发给 A2 和 B1，分别在它们之间的动态链路上配置 `transit_grants = ["/var/lib/bee/peering/transit-grant"]`。

过境许可最长有效 300 秒。配置了 `renewal` 的代发网关在剩余 60 秒时向本网签发节点申请续签，失败后每 5 秒重试，过期后停止。签发端要求旧许可仍有效，且持有人、票据修订号和治理批准未变化。续签成功后，网关在下次签名保活时通过已建立的加密通道发送新许可。接收方只更新已配置的同一项许可。未收到确认时，网关在后续保活时重发。两端必须支持过境续签，且须在原许可到期前保持跨网通道可用。

Linux 成员服务保留初始许可文件，另将续签结果、持有人停用通知和治理根撤销证明写入成员状态目录下的 `service/transit-<context>.ptg`，权限为 `0600`。服务每 5 秒检查一次变更，正常退出时等待写入完成。确认消息只代表内存已更新，突然断电可能丢失尚未写入的状态。服务启动时重新验证停用通知和撤销证明。已有状态文件不可读、格式损坏或停用签名无效会阻止启动，避免静默恢复旧授权。

重启时仍需读取初始许可文件。服务只恢复与配置的持有人、签发者、声明、地址范围、批准版本和票据修订号一致，且签名有效、尚未到期、期限更晚的许可。代发网关还要核对当前治理批准。建立新会话后，网关会重新同步本机许可。如果两份许可都过期，请重新签发并部署到两端。

运行 `bee member show` 查看 `peering transit`，或用 `bee member status --json` 查看 `peering.mappings[].transit`。其中 `configured` 是许可总数，`earliest_expires` 是最早到期的 Unix 秒数，`expired` 是已过期数量，`withdrawn` 是已停用数量，包含其中已取得治理根撤销证明的 `root_revoked` 项。已过期和已停用的数量可能重叠。`pending_ack` 是仍在有效期内且正等待对端确认许可或停用通知的数量。业务转发仍受当前授权和防火墙限制。

默认每次命令生成新的幂等 key。显式指定 `--key` 并重复同一请求时，只能取得历史结果信息，CLI 返回 `MANAGEMENT_ARTIFACT_UNAVAILABLE`。若首次写文件失败，确认目标目录和批准状态后，用新 key 申请并保存到新路径。

## 运行中延长声明期限

Linux 自动续签链路支持同一代内提高版本并延长到期时间。双方网络、方向、治理根、受众、主体、凭据签发者、网关和地址范围保持一致。成员沿用 TOML 中的文件路径，无需发送 SIGHUP。更换信任根、签发者、路由或文件路径需要重新配置并重启。撤销、缩权、跨代更新没有旧批准宽限期。

运行 `bee member show` 或查看 `bee member status --json` 的 `peering.mappings[].declaration`。动态链路在首次握手前就会报告本网成员凭据到期时间 `local_expires` 和对端声明到期时间 `remote_expires`，均为 Unix 秒数。手动更新凭据时，`auto_renew` 为 `false`，`local_declaration_expires` 为 `null`。这些期限描述当前加载的材料，不能证明跨网会话已经建立。

操作前确认各成员和签发服务已经运行支持轮换的程序，目标映射的 `auto_renew` 为 `true`，并核对本网声明到期时间 `local_declaration_expires`。确认旧凭据刚续签，治理同步正常。启动凭据所在目录须归服务账户所有、可写且组和其他用户无写权限。使用同目录临时文件和 `mv -T` 发布，保持文件属主和 `0600` 权限。轮换中避免重启；按以下顺序分别处理两个网络：

1. 将当前导入、导出观察文件分别复制到仅服务账户可读写的候选目录。按上文对新声明执行 `peering observation`，`--out` 指向候选观察文件，保留原水位。使用 `peering expectation` 为每条映射生成新版预期，仅改变版本和声明摘要。
2. 先处理双方导入。将对端新声明和新版预期发布到各接收成员的 `declaration_file`、`expectation_file`，仍保留原 `observations_file`。在每侧治理服务上用候选文件和原 `expected_op` 执行 `peering approve`。等待成员治理头同步，确认 `declaration.phase` 为 `pending`。
3. 对每份候选导入观察记录执行 `peering observation --clear-denial`，确认 `permitted` 后发布到 `observations_file`。成员每秒检查待切换的材料。等所有接收方显示 `dual_open` 后再切换签发。
4. 先处理网关侧导出，再处理发起侧导出。每侧按上文批准本网新声明，等待治理头同步，显式解除候选观察记录的拒绝，向签发服务和申请成员发布本网新声明及观察文件。签发服务只为当前批准签发。申请方立即请求新版凭据；旧通道继续转发到替换握手完成或原授权到期。
5. 逐条核对 `handshake=established`、`declaration.phase=active`，并确认 `local_version`、`remote_version`、`session_local_version`、`session_remote_version` 对应各自的目标版本。核对 `grant_file` 已更新后再重启。

旧批准的时限从批准提交起最多 360 秒，受原声明和凭据期限限制；延迟同步不会重置时限。每条链路完成新版 READY 后停止接受旧版握手，旧接收通道最多保留 10 秒。`previous_until` 是窗口上限，`expired` 表示材料仍未就绪且旧权限已结束。此时补齐与当前批准匹配的观察记录和预期。切换需要在旧凭据到期前完成，网络故障、审批延迟或提前替换原观察记录都可能导致中断。

## 会话替换

### 静态网关换钥

静态网关在当前密钥到期前 10 秒开始换钥。双方都在签名的 READY 中确认同一上一代 DATA 会话，且旧会话仍有效、网关票据和端点未变、没有重新绑定时，防火墙可保留已建立的连接。新一代使用独立的密钥、包序号和重放窗口。切换后只用新密钥发送。连续换钥时，上一代最多再接收 10 秒内的在途包，仍受原密钥、票据和保活期限限制。准备下一代密钥或当前会话失效时关闭旧接收窗口。

网关重启、旧会话过期或任一方未确认上一代时，连接跟踪重新开始。每次握手都验证本代证书。旧证书到期不影响已完成换钥的新会话。连接仍受双方票据、规则和协议空闲期限限制。规则变化对已有连接的影响见[更新与撤销](#更新与撤销)。验证时让同一条 TCP 连接持续双向传输，核对两侧的 `peering_handshake_established` 日志和应用接收序号，确保未自动重连。

### 动态成员续签

发起方安装新凭据后，使用已认证的对端地址发起替换握手。若对端凭据先到期，发起方也会在到期前 10 秒尝试重新握手。准备期间继续使用原会话。完成双方 READY 后，发送切到新会话，上一代仅接收数据，最多保留 10 秒，并受原凭据和会话期限限制。每个数据报按解密它的那一代凭据核对来源。再次切换时，立即回收更早的一代。

两代会话都有效，且治理视图、对端委派、Ticket 修订号和地址代次一致时，防火墙保留等待回复的 ICMP Echo 请求。回复仍须匹配请求的地址、方向、标识和序号，并满足原期限与当前规则；每个请求只接受一次回复。

验证时保持声明和 Ticket 有效，在两端持续 `ping` 对端成员地址，覆盖续签前后和旧凭据到期时刻。接收窗口只覆盖在途数据；READY 丢失或乱序、网络延迟超过窗口和 NAT 映射失效仍可能丢包。已建立的 TCP 连接可能因会话授权变化而中断。

## 跨网数据帧与路径 MTU

静态网关和动态成员分别测量自己发往对端的 UDP 路径。READY 声明接收端能处理的最大 DATA 帧，发送端从 1200 字节起步。会话建立后尽早探测基础帧长。收到有效的基础帧应答后，只要发送配额允许，下一轮轮询就可以探测更大的帧。只有在出口支持禁止 IP 分片、对端声明更大上限且当前会话收到匹配的认证探测应答后，发送端才会提高预算，最多 1472 字节。控制信封仍受原有长度限制。

探测使用当前端点、socket 代次和逐跳密钥。换钥、换端点或确认过期后，发送端重新确认可用帧长。Linux 接收可归属到该路径的报文过大反馈时会下调上限。触发反馈的业务包可能丢失，Bee 不自动重发。双方出口独立探测，一个方向能发大帧不代表反向也能。

如果中间链路静默丢弃大帧，发送端在已确认帧长的首次复核超时后暂时退回 1200 字节。通常在确认后 30 秒发起复核，等待应答 16 秒。这段时间内大包仍可能丢失。重试收到匹配的认证应答后可恢复原预算。尝试探测更大帧时超时，不影响已确认的较小帧。

Linux 成员服务会在刷新绑定网卡时核对每个 UDP 出口的 MTU。检测到变化即清除该出口的旧确认，按新上限重新探测。在刷新之前或中间链路发生变化时，首个超限报文仍可能丢失。

网关转发给其他成员的包按下一段的预算分片，不受网关本机 TUN 的 MTU 限制。目标是网关本机时，已授权的 IPv4 禁止分片报文或 IPv6 报文如果超过 TUN 的 MTU，网关会尝试沿跨网会话返回 ICMP Fragmentation Needed 或 ICMPv6 Packet Too Big。回程仍须通过逐包授权及原流关联检查，差错不会创建或续期连接。IPv4 未设置 DF 时不生成该反馈。

在网关运行 `bee member show`，查看 `peering pmtu` 的 `budget`（当前发送帧预算）、`local_max`（本机出口上限，未知时取协议上限）、`peer_max`（对端声明）、`confirmed`（已确认大小）和 `cap`（观测到的上限）。单位是 UDP 载荷字节，包含 Bee 帧头和认证标签。预算低于协议下限时显示 `unusable`。用 `bee member status --json` 查看 `peering.mappings[].pmtu`，用同一映射的 `traffic` 核对实际分片和重组计数。

普通邻居和跨网映射都显示当前在途探测的帧长 `probe`、当前探测尝试的失败次数 `failures`（JSON 中为 `probe_count`）、可用确认的剩余毫秒数 `valid_for_ms` 和最近事件 `event`。失败次数会随探测重试状态重置，不能用来计算丢包率。没有可用确认时，剩余时间显示 `unknown`。

在 `bee member status --json` 中，`pmtu.socket` 是本机出口在 `bind` 数组中的下标。用这个编号匹配 `bee member stats --json` 的 `mesh.udp_sockets[].socket`，核对绑定地址和[接收队列](operations.md#udp-接收队列)。跨次采样时还要核对套接字的 `cookie`，重绑后编号可能复用。探测结果描述发送方向。排查对端收包时，在对端另查其本机队列。多个映射可能共用一个套接字，无法仅凭套接字丢包数判断哪个映射丢包。

## 限制

- 网关间 peering 使用 UDP；过境到普通成员也要求 UDP 承载，TCP 承载的排队不计作投送。
- 跨网路径 MTU 只覆盖该跨网段。其他成员段、内层 IP 路径及分片能力仍可能限制报文大小。
- 地址范围必须是已确认的成员地址，不提供任意外部网段的透明转发。受支持的 IP 格式见[IP 桥接范围](member-daemon.md#ip-桥接范围)。
- 网关处理跨网流量，不能以端到端加密跨网关作安全假设；治理、前缀和数据包规则需要双方管理员协调。
- 统一关系当前在已认证的成员动态会话上执行双端访问检查；静态网关不证明最终成员身份，因此存在匹配统一关系的静态路径会被拒绝，不会把网关当作业务访问者。成员动态会话的候选、保活和 `[[peering_dynamic]]` 文件仍按现有流程配置。根节点、持 `PID1` 委托的成员和不持签发私钥的普通成员都支持受限发现、成员/访问/中继材料申请与续签；普通成员经已认证管理直邻从本网签发服务取得材料、多个远程发现入口和关系会合材料，关系成员会话 (`PMC1`/`RLH1`/`RLT1`) 按真实业务需求建链、续签并在两端执行规则/凭据/ACL 检查，支持 Linux/Windows 用户态 TUN 双向 IP 收发；Windows 不自动添加远端关系前缀的宿主路由，由管理员按本机策略配置。关系与隐私流量固定走完整检查的用户态路径，不启用内核快速路径；会合服务端点与密钥由管理员在签发服务节点配置一次，再经认证响应下发到普通成员。旧 `[[peering]]`/`[[peering_dynamic]]` 配置与状态机保留给尚未迁移的关系，正式网络完成迁移后再移除。当前路径选择基于健康可达性、直连优先、流粘滞和失效切换，不提供连续时延、丢包和负载评分。
