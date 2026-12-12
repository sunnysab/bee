# 跨网 peering

跨网 peering 通过两个网络各自指定的成员网关连接成员地址。配置在各成员本地静态生效，网关之间建立独立认证会话；它不合并网络、成员资格或治理。业务路径为源成员 → 本网网关 → 对端网关 → 目标成员。

## 地址与信任规划

两边使用互不重叠的成员地址网段，例如 A 为 `10.40.0.0/24`，B 为 `10.50.0.0/24`。前缀不得覆盖外层监听、bootstrap、TCP 或 peering endpoint；也不得与其他 peering 前缀及冲突的路由规则重叠。每侧 import、export 均为 1–32 个规范 CIDR，不能是默认路由；双方必须在每个使用的地址族都有对应前缀。双方分别配置本侧 export 和对侧 import，并保持互相对应。

网关需要有效且带 data 权限的本网成员票据。两边通过可信渠道交换 NetworkID、网关 NodeID、对端 Authority 公钥和可达 UDP endpoint。网关的外层监听必须支持 endpoint 的地址族；endpoint 不得与本地监听、bootstrap 或其他 peering endpoint 冲突。host 配置的允许范围还须覆盖需要安装的地址与路由。

## 成员配置

以下是 A 侧网关的 `member.toml` 片段。大写占位符应替换为实际的 32 字节小写十六进制标识或公钥；endpoint 替换为可达的 B 网关外层地址：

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

`local_gateway` 等于本机 NodeID 时，必须配置 `remote_authority` 和 1–8 个 `endpoints`，并建立网关会话。B 网关使用对称配置：A、B 的网络与网关互换，信任 A 的 Authority，export 为 B 网段、import 为 A 网段。

A 网络中需要跨网通信的普通成员配置同一映射，但其 `local_gateway` 是 A 网关的 NodeID，不是自己的 NodeID；普通成员不得配置 `remote_authority` 或 `endpoints`：

```toml
[[peering]]
local_gateway = "A_GATEWAY_NODE_ID"
remote_network = "B_NETWORK_ID"
remote_gateway = "B_GATEWAY_NODE_ID"
export_prefixes = ["10.40.0.0/24"]
import_prefixes = ["10.50.0.0/24"]
```

B 网络的普通成员按对称关系配置。每份成员配置最多 32 项 peering；修改后重启成员生效。

## 三段授权

1. 源成员到本网网关：检查本网成员身份和租约、本地地址归属、导出和导入前缀及成员数据包授权。映射不授予一般成员通信权限。
2. 网关到网关：双方验证各自网络的网关票据、固定的对端 Authority、网络与网关身份，并检查本地治理中该 peering context 的有状态 firewall 规则。没有匹配的允许规则时拒绝；双向发起分别需要符合各侧规则。配置映射或建立会话本身不授予转发权限。
3. 对端网关到目标成员：检查对端侧导入与导出前缀、目标地址和成员租约、数据包授权；目标为网关本机时，TCP 还需对应服务授权。返回流量也经过对应方向检查。

每侧管理员须通过其治理链提交匹配该 context 的 firewall 规则；成员级 ACL、packet ACL、Service 授权及网关 firewall 分别生效。`bee member status --json` 的 `peering.mappings[].context` 给出规则所需的 context，`role`、`handshake` 和 `last_rejection` 报告本机状态。治理 API 的 `management.prepare_op` / `management.submit_op` 接受 `put_firewall_rule` 操作，规则包含 context、规则 ID、优先级、发起方向、源目的前缀、协议、端口或 ICMP 类型、效果及有效期；签名和提交方式见[管理 API](management-api.md)。确认两边的规则和会话均有效，再以两端应用往返检查交付。

## 动态成员到网关的委派

`[peering_dynamic]` 与 `[[peering]]` 互斥。以下为 A 成员主动连接 B 网关的配置片段。B 侧交换网络和前缀、固定 A 的治理根，省略 `endpoints`，使用 B 本机凭据和 A 的声明、预期及本地观察记录。四个文件都应由运行成员的用户拥有，权限设为 `0600`。

```toml
[peering_dynamic]
remote_network = "B_NETWORK_ID"
remote_root = "B_GOVERNANCE_PUBLIC_KEY"
declaration_file = "/var/lib/bee/peering/remote-declaration"
observations_file = "/var/lib/bee/peering/observations"
expectation_file = "/var/lib/bee/peering/expectation"
grant_file = "/var/lib/bee/peering/grant"
endpoints = ["192.0.2.20:51820"]
export_prefixes = ["10.40.0.0/24"]
import_prefixes = ["10.50.0.0/24"]
```

1. 双方通过可信渠道分别核对并固定对端 NetworkID 和治理根公钥。各自用治理根签署 `ExportDeclaration`，在 `credential_issuers` 列出获委派的签发公钥。发布方是出示 grant 的网络，接收方是另一网络；A 的方向为 `PublisherToRecipient`，B 的方向为 `RecipientToPublisher`。两份声明的 `scope.sources` 均覆盖 A 的来源范围，`scope.destinations` 均覆盖 B 的目标范围。
2. 每侧验证对端声明的根签名、有效期和范围，保存完整的 `PED1` 编码。用 `peering_content_digest` 计算完整编码的 BLAKE3 摘要。`PeeringObservationKey` 使用声明的发布方、接收方、方向和 grant 的 `audience` 作为 `scope`。将核实后的代次、版本及摘要写入本地 `PeeringObservationStore` 并持久化，保留已有拒绝和暂停状态。通过本地治理提交 `peering_approval`，以该键的 `digest()` 为 `import_key`，批准相同代次、版本及声明摘要。
3. 用 `bee peering grant` 生成本机凭据，用 `bee peering expectation` 生成对端预期；各自的 `--declaration` 使用对应发布方的声明摘要。声明及观察记录由治理侧通过 `bee-core` 生成，以上两条 CLI 命令只生成凭据和预期。两端更新材料后重启成员，再检查应用往返。

成员在启动时读取委派及观察记录，在握手和数据转发时复核本地批准。缺少委派字段返回 `PEERING_DELEGATION_REQUIRED`，签发者未获委派返回 `PEERING_ISSUER_NOT_DELEGATED`，签名无效返回 `BAD_SIGNATURE`，本地批准与观察记录不符或已拒绝返回 `PEERING_APPROVAL_REQUIRED`。每侧会话最晚在双方 grant 和该侧验证的对端声明三者中最早的期限结束。对端缩权或撤销由治理侧验签并更新观察记录，再重启成员加载；成员不自动订阅对端撤销通告。

## 限制

- 网关间 peering 使用 UDP；过境到普通成员也要求 UDP 承载，TCP 承载的排队不计作投送。
- 当前没有完整的端到端 PMTU 机制；转发有 MTU 和分片能力约束，较大报文可能被拒绝。
- 地址范围必须是已确认的成员地址，不提供任意外部网段的透明转发。受支持的 IP 格式见[IP 桥接范围](member-daemon.md#ip-桥接范围)。
- 网关处理跨网流量，不能以端到端加密跨网关作安全假设；治理、前缀和数据包规则需要双方管理员协调。
