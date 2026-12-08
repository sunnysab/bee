# 成员配置、运行与本地控制

Linux 成员运行在前台，不安装服务。按业务 TUN 的所有者选择模式：

| 模式 | 命令 | 业务接口与控制 |
| --- | --- | --- |
| 一次性 | `bee member run --mode once [--policy FILE] <config>` | 自有业务 namespace，必须设置 `duration_seconds`（1–900），stdin 逐行 JSON，不配置 `control_socket` |
| 常驻 | `bee member run --mode daemon [--policy FILE] <config>` | 自有业务 namespace，必须配置 `control_socket`，不读 stdin，不设 `duration_seconds` |
| 受监督常驻 | `bee member supervise [--policy FILE] <config>` | 自动创建并回收业务 namespace 的 keeper，daemon 仍使用原有外层网络 |
| 宿主 | `bee member run --mode host [--policy FILE] <host-config>` | root 助手拥有宿主 TUN，协议子进程降权，控制使用成员配置中的 socket |

[双节点快速开始](two-member-quickstart.md)给出常驻隔离示例，[部署指南](deployment.md)说明打包的 systemd 单元。[Guest](guest-runtime.md)使用独立配置和运行命令。`node.toml` 和 `member.toml` 是同一种本机配置；不随治理同步，也不是入网 profile 或网络治理声明。

## 本机成员 TOML

配置是普通文件、当前 euid 所有、不向组或其他用户开放、无符号链接，最多 64 KiB。未知或重复字段被拒绝。用绝对路径提供由调用方保护的身份、票据、目录和 socket；错误指出字段位置，不回显配置值。

| 字段 | 值与限制 |
| --- | --- |
| `identity_file`、`ticket_file`、`roots` | 本机身份、189 字节票据、1–4 个受信 Authority 公钥（32 字节小写十六进制），必须含本机签发者 |
| `state_dir`、`initialize` | 预先准备的状态目录；首次创建才用 `true`，其他情况严格 existing-only，见[备份与恢复](operations.md#备份与恢复) |
| `alias` | 本机别名，缺省 `bee`；1–128 字节 ASCII 字母、数字或 `_-.`。`status` 输出该值 |
| `bind`、`bootstraps` | 1–4 个 Mesh UDP 监听条目，可用 `IFACE:PORT`（首选，随接口地址变化自动跟随）或字面 `IP:PORT`（仅当地址稳定且需钉住某一地址时）；接口名为 1–15 字节 ASCII 字母、数字或 `_-.`。启动时接口展开为其当时所有全局单播 IPv4 和 IPv6 地址，含私网 IPv4 与 IPv6 ULA，不含回环、链路本地和组播；按声明顺序、接口内地址排序并去重，展开后最多 8 个地址。接口没有合适地址返回 `BIND_INTERFACE_EMPTY`，展开过多返回 `TOO_MANY_BIND_ADDRESSES`。0–4 个 bootstrap `{ticket_file,endpoints}`，每项 1–4 个字面候选地址。字面地址要求单播、非通配，端口均非零 |
| `[auto_claim]` | 可选的自动成员地址申请策略，仅受管成员可配置：`enabled` 默认 `true`；`prefer_v4`、`prefer_v6` 可选非未指定的首选 IPv4、IPv6 地址；`strict_preferred` 默认 `false`，控制首选地址不可用时是否拒绝回退。详见[地址分配](member-connectivity.md) |
| `business_pid`、`business_inode` | `once` / `daemon` 必填；`supervise` 与宿主模式禁止。显式 keeper 与成员进程必须同父、同 user namespace 与 UID 映射，业务 netns 必须不同于成员进程的 netns |
| `guest_bind`、`exposure_enabled` | 默认不启用；前者用于[GuestHost](guest-runtime.md)，宿主模式禁止；Exposure 默认 `false`，静态开关 |
| `tcp` | 可选纯 TCP 承载 `{listen,dial}`；两表分别最多 4 项。`dial` 的 `peer` 是 NodeID，`source` 和 `endpoint` 同族且互不相同，各项 `source` 不重复且不得等于监听地址；同一 `peer` 可分别有一项普通拨号和一项同时打开。可选 `simultaneous_open_at` 为非零 Unix 秒整数，见[连通性说明](member-connectivity.md#tcp-同时打开)。 |
| `connectivity` | STUN、映射、DHT；默认关闭，详见[连通性配置](member-connectivity.md#连通性配置) |
| `path_mode`、`aggregate` | 默认 `failover`；另可选 `flow_balance`、`aggregate`。仅支持 TCP 聚合，协议固定为 6；需要明确 `source`、`destination`、`source_port`、`destination_port` 及两项数组 `capacity_bps`（位/秒）、`latency_us`（单向微秒），按 IPv4、IPv6 排列 |
| `limits` | 可调容量项：`neighbors`、`handshakes`、`sessions`、`pending`、`responses`、`inbox`、`paths`、`labels`、`rebind_candidates`、`ip_entries`、`prefix_entries`；运输连接上限另用 `max_connections` |
| `management` | 必填 `{state_file, root, epoch, realm, signer_file, initialize}`；前四项必填，路径绝对，`root` 32 字节、`realm` 16 字节十六进制。授权与地址来自治理状态。`initialize` 可省略，默认沿用顶层值；显式设置后只控制治理存储的创建或恢复，顶层 `initialize` 独立控制成员日志等状态。治理已预置、成员日志尚未创建时，可用顶层 `true` 与 `[management].initialize = false` |
| `statistics` | 默认 `{mode = "builtin"}`；`off` 关闭，`otel` 需对应 feature，端点仅允许无用户信息、查询或片段的 `http://` |
| `[routing]` | 可选路由广告声明；缺省时整项关闭，不创建状态文件也不改变数据面。`interval_ms` 默认 10000；`accept_subnets` 默认 `false`；`accepted_groups` 为空表示不按 group 过滤；`blocked_prefixes` 拒绝经过默认路由的网段；`exit_node` 是本机授权的出口成员，`exit_allow_lan` 控制私网/ULA 是否走出口；`grants` 声明“哪个成员可以代表哪个 group 发布哪个前缀”，`publish` 声明本机发布的 `{prefix,group,mode,metric,masquerade,ttl_secs}`。路由广告与授权在启动时读取，不支持热重载；`config.reload` 遇到 `routing` patch 返回 `RESTART_REQUIRED`。本机发布前缀即为网关：内核路由、转发开关与 masquerade 由特权 helper 按版本原子应用。转发开关只在网关版本到来时单向打开，停用不写回 0（该 sysctl 属于主机，可能被其他服务共用）。masquerade 只来自本机 `publish` 的 `masquerade` 位，远端广告里的同名位不参与。NAT 位于固定的 `inet bee_nat` 表；同名但非本产品创建的表会让 helper 拒绝启动而不是覆盖 |

`supervise` 必须在非初始 user namespace 中运行，并在该 user namespace 中具有 `CAP_SYS_ADMIN`（创建 network namespace）和 `CAP_NET_ADMIN`（业务网络配置）。它在独立业务 netns 中持有 keeper，让 daemon 保持在启动时的外层 netns；配置文件中不得出现 `business_pid` 或 `business_inode` 中的任何一个。daemon 退出时回收 keeper；supervisor 意外退出时内核终止其两个子进程。受监督运行仍从原配置路径加载，持久 `config.reload` 更新原文件。

手工运行时，如果 supervisor 被 `SIGKILL`，keeper 和 daemon 因父进程死亡信号退出，但它们的 `/proc` 条目可能保留到收养者执行 `wait`。systemd 单元可使用 `KillMode=control-group` 终止同一单元中残留的进程；孤儿僵尸的最终回收仍由收养者负责。

`publish` 里 `masquerade = false` 是合法的纯宣告：其他成员仍会据其建立路由，但本机不为该前缀做 NAT，也不转发进入它的成员流量——这是「只告知不转发」的中继角色。`masquerade` 与 `mode` 正交：`mode` 只决定解析时的竞争方式（`failover` 保留备选、`exclusive` 抑制子孙前缀），与是否做 NAT 无关。

`[routing].publish` 里 `prefix = "0.0.0.0/0"`（或 `::/0`）的出口节点只转发公网目的。经出口访问私网（RFC 1918）或 ULA 是另一份授权，本版本不提供：即便出口默认路由覆盖了这些地址，网关也会拒绝它们，因此 `exit_allow_lan` 无法被成员自行伪造的包绕过。发布具体私网前缀（如 `10.20.0.0/24`）的网关不受此限，成员可经它访问该前缀——但该前缀的网络地址、定向广播地址与非单播地址一律不转发。

网关发布的 LAN 属于网关所在主机的信任边界内部：能与该 LAN 通信的主机可以经网关联通到成员的地址；回程只按 `(源, 目的)` 在 30 秒窗口内匹配，不绑定端口与协议，因此网关 LAN 内的主机可以向成员已建立的流中注入流量。

`--policy FILE` 额外收窄外层运输。不给时使用 `DirectPolicy`，允许配置有效单播地址，仍受速率、连接和协议授权检查。策略文件是受保护 TOML，核对实际接口和 namespace；缺失不回退。`show` / `stats` 显示 `direct` 或 `file`。`neighbors` 范围 1–64，与 `max_connections`（默认 64，范围 1–4096）无关；默认 64 MiB/s 与 1024 控制对象/秒仅能用主机策略收窄或配置（上限 1 GiB/s 与 4096），不是成员 `limits` 键。

`limits` 只校验协议容量与速率参数，不估算总内存，也不限制进程 RSS。需要进程内存隔离时，请配置 systemd `MemoryMax` 或 cgroup 内存上限。

Guest 使用独立配置，而非成员 TOML。其 `capabilities[]` 可选 `credential_pin`，填目标 Member 的 32 字节公钥小写十六进制；公钥派生的 NodeID 必须等于该能力的 Member。配置后 Guest 通过该 Member 的 Guest listener 拉取更新的凭证，并持久保存防回退状态。真实网络（使用 `--policy`）的能力还须指定精确的 `source` 和不同的 `credential_source` socket 地址；未配置 pin 时不得指定 `credential_source`。初始 bundle、信任根和业务 namespace 配置仍然必需，见 [Guest 运行时](guest-runtime.md)。

`[[packet_acl]]` 的 `rule` 为 16 字节十六进制，`priority` 为无符号 32 位整数；`src` / `dst` 为 `"any"` 或无主机位的 CIDR，两侧明确地址族时须相同。`proto` 为 `any`、`tcp`、`udp`、`icmp` 或 `icmpv6`，仅 TCP/UDP 接受 `src_ports` / `dst_ports`（1–65535 整数或 `"起-止"`）。`effect` 为 `allow` / `deny`，`valid_until` 缺省 `"permanent"`。本机配置校验并安装本机规则；网络规则经治理确认，不由子节点自行加载。

## 控制权限与结果

常驻模式的 `control_socket` 是规范的绝对路径，父目录为当前运行用户所有的 0700 目录。socket 为 0600，双方检查实际 Unix peer UID；同 UID 进程不构成隔离边界。已存在的路径不会覆盖。日常用同一运行 UID 执行：

```bash
bee member status --socket PATH
bee member show --socket PATH
bee member stats --socket PATH --json
bee member stop --socket PATH
```

服务缺省 socket `/run/bee/home/member.sock`。`bee tools control PATH '<JSON>'` 精确传入单条本机控制请求。普通连接最多八个；一行输入最多 64 KiB，输出 ≤256 KiB，客户端与服务端普通期限各为 5 秒。退出 0 表示结果送达且成功，1 为请求未提交的本地错误，3 为明确拒绝，4 为结果未知或交付失败；不要盲重放。`stats` 退出 5 时仍有状态文档但统计部分不可用；`bench` 的 5 表示测量不完整。

用 `admin_socket` 与 `admin_public_key` 成对开启独立管理 socket；后者为非零 32 字节 Ed25519 公钥十六进制。`admin_local_operator` 默认 `false`，要求同时配置管理公钥。socket、权限、审计与热重载契约见[管理 API](management-api.md)。

停止、SIGINT、SIGTERM 使常驻成员停止接纳并进入清理；控制响应成功只在清理成功后送达。日志 `ready` / `stopped` 只是观察，管道断开或写满不使常驻节点停机。强杀可能遗留 socket，确认原进程退出且路径确属该实例后才清理。一次性模式用 stdin 的 `{"op":"stop"}`、EOF 或时限触发收尾；不依赖 SIGTERM 触发优雅退出。

## Magic DNS

仅启用治理管理面的 `daemon` 支持 `[dns]`，表中只有 `listen`，必须是 loopback 与非零端口，例如 `127.0.0.1:5353`。在业务 namespace 同时监听 TCP/UDP，静态启动配置。已确认的成员地址发布为节点十六进制 ID 前 8 或 16 位加 `.bee`，TTL 30 秒，PTR 使用 16 位名。不发布服务名、不递归、不转发。先启用对应 `lo`，在业务 namespace 用 `dig @127.0.0.1 -p 5353 前缀.bee A` 验证；解析到地址不证明连通。

## 宿主 TUN 入口

`bee member host-config [--member-config PATH] [--tun-name NAME] [--prefix CIDR]... <output>` 以 root 运行，从 NSS 读取非特权 `bee` UID/GID，向 root 所有且不可被其他用户写入的目录独占创建 0600 文件。成员路径缺省 `/etc/bee/member/member.toml`，与 `bee.service` 的 `ExecStart` 一致；二者仍须逐字相同，早期版本生成过 `member_config = "/var/lib/bee/member.toml"` 的 `host.toml`，命令又拒绝覆盖已存在的输出，升级后必须核对这一行或重新生成。手工宿主配置需 `member_config`（绝对路径）、非零 `runtime_uid` / `runtime_gid`、`tun_name`（1–15 ASCII 字母数字或 `_-`）、`allowed_prefixes`（1–16 个互不重叠、无主机位的私有 IPv4 / ULA 前缀；默认 `172.29.0.0/16` 与 `fd42:6::/64`）。

助手需要 root、`/dev/net/tun`、`CAP_NET_ADMIN`；它验证配置后独占创建 MTU 1280 的 TUN，安装已确认的业务地址及路由，不设默认路由。已有同名接口或冲突路由时拒绝；两个地址族都必须在允许范围内。协议子进程清空补充组及能力，设置 `no_new_privs`。宿主成员配置禁止 `business_pid`、`business_inode`、`duration_seconds`、`guest_bind` 与 `dns`。

`tun_gso` 可省略（优先协商 TCP GSO，不支持时在交接前回退）、`true`（强制）、`false`（普通 TUN）。不支持内层 UDP offload、ECN 或 TUN GRO。可选 `--coexist-tailscale` 或多项 `--coexist-fwmark MARK/MASK@PRIO` 写入 `[[coexist]]`；助手只对相应 `allowed_prefixes` 安装 `fwmark … to … prohibit`，保持现有完全匹配规则，并只清理本实例已确认添加的规则。最多 8 项，mask 非零，mark 不超出 mask，priority 为不同的 1–32765；规则应先于相应路由查找。部署及核对见[与 Tailscale 共存](deployment.md#与-tailscale-共存)。

## IP 桥接范围

TCP 使用 Service 权限检查；UDP、ICMP 走节点 L3 授权，受管时还需有效的成员、地址与租约，往返需双向允许。TCP 服务端口规则不会自动限制同号 UDP。IPv4 仅支持无选项、未分片的基础头；IPv6 仅支持直接 TCP、UDP、ICMPv6，不遍历扩展头。ICMP 支持 echo、不可达、超时、参数错误及 IPv6 packet too big，不支持重定向与邻居/路由器发现。

`bee member bench [--channel udp4|udp6|tcp4|tcp6] [--json] <NodeID|IP>` 用现有 Session 和 socket 测已就绪通道，要求双方协商能力且目标已获准；受管网络禁用，避免绕过内层授权。承载筛选不等于目标地址族。短测出口投送速率与对端接收吞吐分开报告，不代表链路峰值。路径选择与判读见[成员连通性](member-connectivity.md)。
