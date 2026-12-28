# 用公共 DHT 发现动态公网地址

以下 systemd 命令以已注册的 `office` 实例为例，请替换为本机的实例名。

本文主要说明已加入同一个 Bee 网络的两个 Linux 成员如何用公共 Mainline DHT 发现动态公网地址；文末另述跨网关系入口发现与它的区别。示例中的发布端有动态公网 IPv4，能在 Mesh UDP 端口接收入站；查询端可以主动向它发包。双方都能从所选接口访问公共 Mainline DHT。查询端只需知道发布端的受信身份，不用在 `member.toml` 里填写它的公网地址。

公共 DHT 只交换地址。**它不能转发业务，也不能保证两个严格 NAT 之间可以直连。** 要求隐藏成员公网地址、无法访问公共 DHT 或需要限制信息传播范围时，请使用[自建 DHT 入口或同网中继](member-connectivity.md)。

## 选择 DHT 地址族

以下规则适用于 Linux 同网发现。DHT 引导地址使用路由器的 UDP 端口，不是 Mesh 业务端口。IPv6 地址带端口时必须加方括号，例如 `[2001:db8::10]:6881`。该地址只用于说明语法，不可直接部署。

- 仅用 IPv6：在 `bind` 中绑定可用的 IPv6 地址，将 `source_socket` 指向它，并指定可通过 IPv6 到达的引导节点。域名必须有可用的 AAAA 记录。启用公告时也需要该出口的外部地址证明。
- 双栈自动选择：DirectPolicy 下，在两个地址族各绑定一个明确的 Mesh 出口，提供两族引导地址，不指定 `source_socket`、`public_ip` 和 `public_endpoint`。两族分别维护 UDP 套接字和路由表，共用发现键、候选上限和身份验证流程。多网卡环境如需限制出口，应显式指定 `source_socket`。HostPermit 只使用获准的单个来源。
- 检查结果：运行 `bee member connectivity --json`，分别查看 `dht.ipv4` 和 `dht.ipv6` 的选源、实际监听、重试和查询公告结果。单族故障时，另一族仍可查询和公告。收到候选后，还须检查对应成员的已验证端点和实际业务回包。

Mainline 的 `announce_peer` 从报文源地址取得 IP，不能把任意 IPv6 地址填进 IPv4 公告。Bee 双栈路由器在两族属于同一引导范围时共享经令牌验证的 peer 记录，可向请求双族候选的查询端返回另一族的地址。两个独立的公共 DHT 不保证互通。只有 IPv4 的设备也无法直接拨号到 IPv6 端点。

## 1. 确认条件

- 先按[本机双成员演示](../README.md#本机双成员演示)构建默认的 `bee`。本文使用 DirectPolicy、已有治理状态和 `bee@office.service`。使用 `--policy FILE` 的节点受 HostPermit 限制，不能直接套用主机名列表，详见[后端配置差异](member-connectivity.md#dht-查询与公告)。
- 保留现有入口，直到两端均收到最新治理提交、发布端已成功公告。安排独立于 Bee 的管理连接，再执行停机和冷启动检查。
- 以下示例使用 Bash、GNU coreutils、OpenSSH 和 `jq`，假设 `bee` 在 PATH 中。除治理命令、跨机传输和 `systemctl` 外，在各自成员的运行账号下执行。`/var/lib/bee/device` 是该设备存放 `identity` 的私有目录，权限 `0700`；按实际路径替换。它与成员配置中的 `state_dir` 可以不同。
- 确保两端持有对方的当前有效成员票据。用 `bee identity show /var/lib/bee/device/identity` 获取本机公钥，经可信渠道核对对端公钥和 NodeID。身份私钥只留在本机。

```bash
bee member status --json
bee member connectivity --json
```

确认 `ready`、`management_ready` 为 `true`，两端 `network_id` 相同。记下各自 `node_id`、`bind` 的实际顺序和发布端的 Mesh 端口。域名能解析、STUN 有响应，都不能证明公共 DHT 的 UDP 请求能收到响应。

## 2. 只授予必要的治理权限

在有权管理连通性策略的管理员节点上执行。将 `ADMIN` 设为已授权的本地管理员签名身份文件绝对路径，`PUBLISHER`、`READER` 分别设为两个成员的完整 NodeID。示例使用同一身份进行本地管理认证和治理签名；自定义管理 socket 需加 `--socket PATH`。

```bash
bee admin connectivity list --admin-key "$ADMIN" --json
bee admin connectivity set --node-id "$PUBLISHER" --mapping false --dht announce \
    --admin-key "$ADMIN" --signer "$ADMIN" --wait --json
bee admin connectivity set --node-id "$READER" --mapping false --dht lookup \
    --admin-key "$ADMIN" --signer "$ADMIN" --wait --json
bee admin connectivity list --admin-key "$ADMIN" --json
```

`set` 同时写入映射权限和 DHT 权限。上例不使用端口映射；已有业务依赖治理允许的端口映射时，按原有授权保留 `--mapping` 的值。每条操作确认提交后再执行下一条。若命令返回了 `op_id` 但结果不明，用 `bee admin governance op-status "$OP_ID" --json` 核实，避免重复提交。确认两端 `bee member status --json` 的 `head` 已同步、管理面可用。仅修改本机 TOML 无法代替治理授权。

## 3. 准备同网发现密钥和各自的种子

每台机器分别准备一份权限为 `0600` 的 `/var/lib/bee/device/discovery-profile.toml`。下面是供 `bee member discovery` 使用的 profile，替换占位值和实际绑定。`network` 与 `authorities` 来自受信的网络资料，`bootstrap.public` 是**对端身份公钥**，不是 NodeID；`ticket_file` 是对端票据在本机的绝对路径。两个 profile 的对端身份正好相反。

```toml
alias = "bee"
network = "<64 位十六进制 NetworkID>"
authorities = ["<受信 Authority 公钥>"]
bind = ["eno1:47822"]
dht_bootstrap = ["router.bittorrent.com:6881", "dht.transmissionbt.com:6881"]

[bootstrap]
public = "<对端身份公钥>"
ticket_file = "/var/lib/bee/device/peer.tckt"
```

先在发布端创建发现材料。`discovery.secret` 由两端共享；`discovery.seeds` 绑定本机身份，保存经过核验的对端票据。

```bash
D=/var/lib/bee/device
bee member discovery --announce "$D/discovery-profile.toml" "$D"
```

用已核验主机密钥的 SSH 连接传输 **`discovery.secret` 这一个文件**。以下命令由发布端的运维账号执行；假设两机服务账号均为 `bee`，可使用 `sudo -n`，查询端 SSH 名为 `reader`，且已创建私有目录。目标文件必须不存在。保持标准输出直接连接 SSH，勿将密钥内容输出到终端、日志或公共 DHT。

```bash
set -euo pipefail
sudo -n -u bee dd if=/var/lib/bee/device/discovery.secret status=none |
  ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes reader \
    "sudo -n -u bee bash -c 'set -euo pipefail; umask 077; dd of=/var/lib/bee/device/discovery.secret conv=excl,fsync status=none'"
```

在查询端导入接收的密钥，生成自己的 `discovery.seeds`：

```bash
D=/var/lib/bee/device
bee member discovery --secret "$D/discovery.secret" "$D/discovery-profile.toml" "$D"
stat -c '%U %a %n' "$D/discovery.secret" "$D/discovery.seeds"
```

两端的文件都应归各自运行账号所有、权限 `0600`。两端独立生成的随机密钥会导出不同的发现键。已有发现文件时先核实其所属网络和用途，避免覆盖其他实例的材料。运行时使用的是下文 `member.toml` 中的配置，profile 本身不启动发现服务。

## 4. 配置发布端

编辑已有 `member.toml`，保留本机 `bind`、身份、票据、治理、状态路径和其他业务配置。下面的 STUN 服务器使用文档保留地址，须替换为实际可用的两个不同服务器 IP。已有合适的 STUN 配置时直接复用，避免重复配置相同的 `(socket, server)`。

```toml
[[connectivity.stun]]
socket = 0
server = "192.0.2.11:3478"

[[connectivity.stun]]
socket = 0
server = "192.0.2.12:3478"

[connectivity.dht]
mode = "announce"
read_only = true
source_socket = 0
secret_file = "/var/lib/bee/device/discovery.secret"
seeds_file = "/var/lib/bee/device/discovery.seeds"
bootstrap = [
  "router.bittorrent.com:6881",
  "dht.transmissionbt.com:6881",
  "router.utorrent.com:6881",
  "dht.libtorrent.org:25401",
]
```

`source_socket` 是 Mesh UDP 套接字在实际 `bind` 列表中的索引，从 0 开始。指定后只使用该套接字所属地址族的 DHT。多网卡时核对出口、地址族和接口展开顺序。单独的 DHT socket 默认尝试 UDP `6881`，绑定失败时使用临时端口。`read_only = true` 让节点作为客户端，不应答其他 DHT 节点的请求；它仍可按本机模式和治理许可发出公告。

动态公网地址无需配置 `public_ip` 或 `public_endpoint`。上述 STUN 方案要求同一个 Mesh socket、同一代次、至少两个不同服务器 IP 的有效观测一致，外部端口和本地端口相同，且没有冲突的反射观测。其他映射方式见[成员连通性](member-connectivity.md#网关映射)。

重启发布端，确认 `mapping_samples` 显示预期的公网 Mesh 地址，且 `dht_announce_success_total` 增长：

```bash
sudo systemctl restart bee@office.service
bee member connectivity --json
bee member stats --json | jq '.counters[] | select(.name | startswith("dht_"))'
```

## 5. 配置查询端，移除动态入口

在查询端加入以下配置。查询端不需要为发现对方而发布自己的地址。

```toml
[connectivity.dht]
mode = "lookup"
read_only = true
source_socket = 0
secret_file = "/var/lib/bee/device/discovery.secret"
seeds_file = "/var/lib/bee/device/discovery.seeds"
bootstrap = ["router.bittorrent.com:6881", "dht.transmissionbt.com:6881"]
```

删除两端 `bootstraps` 中指向动态公网地址的条目。没有其他同网固定入口时，删除原有的 `[[bootstraps]]` 表及其字段，在第一个 TOML 表头之前设置：

```toml
bootstraps = []
```

这里的顶层 `bootstraps` 是同网 Mesh 入口；`[connectivity.dht].bootstrap` 是公共 DHT 路由器。跨网关系不在公共 DHT 发布成员目录；其入口发现可在治理授权后使用独立的关系 DHT 绑定，见下文第 8 节。检查两端治理关系与运行状态后，再通过业务地址核对应用收发。

## 6. 验证冷启动和地址变化

按顺序重启两端时，仍在运行的一端可能记得旧地址。要验证真正的冷启动，在允许短暂中断且具有独立管理连接的条件下，按下面的顺序分别在指定主机操作。

```bash
sudo systemctl stop bee@office.service     # 查询端
sudo systemctl restart bee@office.service  # 发布端
bee member show                     # 发布端：确认没有到查询端的活动路径
sudo systemctl start bee@office.service    # 查询端
```

在两端分别运行以下命令，将 `PEER_MESH_IP` 设为对方的 Bee 业务地址：

```bash
bee member status --json | jq '.head, .connectivity_summary.dht'
bee member stats --json | jq '.counters[] | select(.name | startswith("dht_") or startswith("discovery_candidates_"))'
bee member show
ping -c 5 "$PEER_MESH_IP"
```

查询端应有 `hints_count > 0`，`discovery_candidates_authenticated_total` 增长，`当前端点` 显示发布端真实外部地址，并建立 `路由  直连`。用双向 ping 或实际业务往返确认连通性。`hints_count` 是候选地址数量，不是 DHT 路由表大小。发布端可能只查到自己的公告，过滤后显示 `DISCOVERY_LOOKUP_EMPTY`，应单独核对公告成功计数。

### 恢复断开的邻居连接

同机有多个实例时，在上面的 `bee member` 子命令后加 `--instance 实例名`，分别核对两端的网络和实例。先查看服务日志中的 `discovery_neighbor_lost`，再按同一 `peer` 查看后续事件。

- 已连接的发现成员失去最后一条可用路径后，节点立即请求查询，并在仍未恢复时于失联后第 5、20、50 秒再次请求。多个成员共用查询，额外请求至少间隔 5 秒。工作线程会合并积压的请求，不会中断正在进行的查询或覆盖待发布的有效公告。首分钟后恢复常规周期。
- `discovery_recovery_dial` 记录 DHT 候选的握手开始、超时或认证成功。每个成员与地址组合通常可尝试三次。首分钟内，失联前最后使用的 UDP IPv4 端点如果仍在有效查询结果中，可多试一次。地址前缀和全局限流、成员冷却、握手认证仍然生效。
- `discovery_neighbor_recovered` 表示已重新获得可用的认证邻居端点。`elapsed_ms` 从节点观察到失联时算起。该事件不能单独证明是 DHT 恢复了连接，也不代表业务已经畅通，仍需验证双向通信。

公网地址变化时，核对发布端新的 STUN 观测和公告成功计数，再检查查询端是否向新地址完成认证。常规查询间隔为 60 秒，查询和公告本身也需要时间。地址变化重新获准后会提前查询并公告；距离上次尝试不足 5 秒时合并变化。公共 DHT 可能暂时保留旧记录。重启后的进程计数从头开始，新进程也可能读到上一个进程发布的地址。

| 现象 | 检查方法 |
| --- | --- |
| `DHT_BOOTSTRAP_UNRESOLVED`、`DHT_BOOTSTRAP_LIMIT` | 在运行机器核实每个域名是否能解析出与本机出口同族的单播地址；配置项与解析后的去重地址均有 8 项上限。 |
| `DISCOVERY_POLICY_DENIED` 或发现材料加载失败 | 核对成员有效期、已提交的治理权限、两端的网络和本机种子归属、文件属主及权限。 |
| `DHT_PUT_NO_CLOSEST`、`DHT_CANCELLED` | 前者表示本次公告没有可用的目标节点；后者表示操作被取消。观察后续周期的成功计数，检查 UDP 出站、映射有效期和授权变化。 |
| 查询不到地址 | 核对公告是否真的成功、两端是否导入同一份发现密钥、网络 ID 是否相同。公共路由器的可用性和记录传播时间会变化。 |
| 已查到地址但认证计数为零 | 分别确认查询端是否向正确的 Mesh 端口发包、发布端有没有收到及回复，再核对票据、NAT 和防火墙。DHT 端口可用不表示 Mesh 端口可达。 |

## 7. 公共 DHT 能看到什么

Bee 使用 BEP 5 的 `announce_peer` / `get_peers`。发现键是 20 字节的 `info_hash`，按下式计算：

```text
HMAC-SHA256(共享发现密钥, b"mesh-mainline-discovery-v1\0" || NetworkID 原始 32 字节)[0:20]
```

公共 DHT 节点可以看到请求来自哪个公网 IP 和 DHT 端口、KRPC 节点标识以及查询键。公告接收者根据请求来源 IP 和明确给出的 Mesh 端口保存候选地址。知道该发现键的人也能查询这些地址，并可能关联使用同一键的活动。公网地址和通信关系具有隐私价值；HMAC 不能隐藏这些元数据。

`NetworkID` 只在本机参与带密钥的计算，不以明文进入 DHT 请求。没有共享发现密钥，仅知道一个网络 ID 也不能直接算出对应的查询键。Bee 不把完整节点记录、Bee NodeID、成员票据、内网地址列表、发现密钥或身份私钥发布到公共 DHT。KRPC 节点标识与 Bee NodeID 是不同的标识。

**公共 DHT 不具有成员授权能力。** 查询结果可能过期、错误或被伪造。Bee 只把候选地址与已有受信身份配对，仍须通过 Cookie、签名、成员资格与治理检查、Neighbor Noise 和双方 READY，之后才能建立认证邻接及路径。参见[公共 DHT 的信任边界](adr/public-dht-discovery.md)。

## 8. 跨网关系入口发现

跨网 peering 的入口发现也可使用公共 Mainline DHT，但与前面同网成员发现是两条独立路径：治理权限由 `put-discovery --dht off|lookup|announce` 给出，本机执行节点用 `bee peering set-dht --relation ... --ipv4-socket N --ipv6-socket M --mode ... --key-file ... --key-generation ...` 登记绑定。它使用关系专用 32 字节发现密钥，不读取 `[connectivity.dht]` 的 `secret_file`、种子、模式或监听。`[connectivity.dht].bootstrap` 的空列表规则也不适用于关系 DHT：关系绑定未给出 `--bootstrap` 且没有已有列表时，使用公共 Mainline 默认路由器。

- Linux 和 Windows 的 `bee peering set-dht` 均接受 `--mode off|lookup|announce`。Windows 的 `--key-file` 须指向本地受保护目录中的私有文件。设置成功不代表已公告，请用 `bee peering status` 检查有效模式和公告结果。
- 每条关系一次指定一个或两个不同族的出口，各自使用同族引导节点。显式引导缺少某族可用地址时，该族等待重试，不改用公共默认路由器。关系 DHT 不支持 Native 许可。未启用 `connectivity-dht` 的构建不能执行本机关系 DHT，`effective_mode` 为 `off` 且 `blocked_reason` 为 `DHT_UNSUPPORTED`，Native 许可下为 `DHT_NATIVE_UNSUPPORTED`；普通成员仍可通过本网签发服务取得具体入口，不需要持有关系发现密钥。
- 公告的是 Mesh UDP 端口，且还要求本机绑定 socket 具备 STUN 或端口映射外部地址证明。公告许可不会长于当前有效证明：节点采样时把证明剩余时间换算为绝对截止时刻，2 秒心跳持续更新最新截止时刻，公告 guard 始终读取当前截止，证明缩短或失效时在途公告立即中止，证明到期即停止续告。公告成功仍按 60 秒续期，外部地址变化后按 5 秒窗口合并；发布失败按 5、10、20、40、60 秒退避，成功后恢复常规续期。
- Mainline 索引由 `HMAC-SHA256(关系发现密钥, "bee-peering-entry-v1\0" || relation[32] || publisher_network[6] || key_generation:u64_be)` 前 20 字节派生；本侧公告使用本网 NetworkID，查询对端公告使用关系的远端 NetworkID。入口确认 `PEV1`/`PER1` 帧与 tag/proof 派生见[协议编码](protocol-encoding.md#关系-dht-索引与入口确认)。
- DHT 只返回地址提示。候选须先完成 `PEV1`/`PER1` 确认，才允许发送 `PDQ1`；固定入口和签发服务返回地址直接使用。DHT 提示本地有效 60 秒，单关系候选上限 32，每轮目录查询最多发送 8 个，按最久未尝试轮转，同时间优先固定与签发服务来源。
- DHT 入口确认有独立的 60 秒有效期：查询结果每 10 秒续期只延长提示期限，不延长已经完成的确认。确认到期后该地址退回未确认状态并重新探测；确认探测每轮最多 4 个、单关系最多 16 个在途、全局最多 256 个，按最近探测时间轮转，失败间隔从 5 秒指数退避到 60 秒。入口确认请求发出后 5 秒未收到应答即失效，不会占用新的确认名额。
- 候选总量达到 32 时，新 DHT 地址只替换仅由 DHT 支撑的候选，固定声明与签发服务提示始终优先保留；签发服务提示也可替换仅由 DHT 支撑的候选。来自 DHT 的地址在同一 IPv4 `/24`（IPv6 `/64`）前缀内最多保留 4 个；前缀已满时替换该前缀内较旧或已失败的仅 DHT 候选，不永久拒绝新地址。同一轮导入的新地址受到保护，不会刚插入就被同批结果挤走。目录查询的每次发送尝试都会更新轮转顺序；只有短时间内连续尝试未完成 RLH1 验证时才按 5、10、20、40 秒递增退避（上限 40 秒，小于目录 45 秒刷新间隔），相邻尝试间隔达到 30 秒时视为新的尝试序列，正常 45 秒目录刷新不会因收到 `PDR1` 或持续发送而被累计成连续失败；完成 RLH1 关系握手后记录最近验证并清除失败计数。退避中的候选让出轮转名额，全部候选不可用时仍可回退到本网签发服务。
- 关系代次、发现策略版本、关系发现密钥（路径、代次或文件元数据变化）、DHT 绑定配置或本机 socket 代次变化，会使该关系的旧 DHT 提示、已排队查询结果、在途入口确认和旧公告许可失效；旧输入返回的迟到结果不会写入候选。失效只影响对应关系，其他关系和同网发现的调度继续。
- 每条关系的每个启用族分别使用独立工作线程和 DHT 后端，不与同网发现或其他关系共享。全节点同时最多 16 个关系 DHT 工作线程，配额只有在线程真正退出后才归还，反复启停不会累积线程；超过配额的新关系任务会延后重试。节点关闭时先取消所有关系任务，再等待工作线程释放后端并退出。
- 调度位分别记录目录记录、可发送入口、活动会话、转发路由和 peer candidate 是否可用；任一位从可用降为不可用时请求一次提前查询，避免长期缺失的一项掩盖另一项下降。冷启动由立即执行的首次查询覆盖；重复触发在 5 秒窗口内合并，正常查询仍保持 10 秒周期，不因提前刷新而推迟后续常规查询。
- 公共 DHT 结果和入口确认都不构成身份或访问授权。入口确认只证明对端持有同一关系发现密钥；仍需有效目录回复、成员凭据、访问规则和路径检查。

关系 ID 和 NetworkID 不以明文进入 DHT 请求，但公共 DHT 节点仍可观察查询来源、端口、时间与键的关联；持有关系发现密钥者可查询对应入口。配置、密钥分发和排障见[跨网 peering](peering.md#关系-dht-入口发现)与[管理 API](management-api.md#统一跨网材料安装)。
