# 成员自动发现、UDP 直连与中继

## 工作方式

普通成员可通过已配置的 bootstrap 发现同一网络中的其它成员，交换签名地址记录，并自动尝试 Cookie／Noise／READY 认证。业务由现有控制器选择直连或已授权的私有中继；不需要操作者安装邻居、Session、路径或 READY 状态。

显式 bootstrap 的 UDP ProbeAck 可以提供本成员实际使用的外部地址。仅在签名、成员身份、来源 endpoint、本地 socket、挑战值和期限验证通过后保存；与已公告本地 tuple 相同的响应不产生额外公告。不同的反射地址成为本成员签名记录中的候选。观察最多八项、有效期30秒，正常探测刷新；bootstrap 撤权、绑定或已验证 endpoint 改变时撤回。

双方获知候选后分别主动尝试连接，能够适应部分要求先出站的状态防火墙。当对端只能经已授权中继到达时，双方用下文的最小 Punch 协调消息在同一有界轮次内互探对方的签名公告 tuple。反射、STUN、映射、DHT 和 Punch 都不直接授予成员权限、READY 或路由，也不证明公网可达。直连失效时现有控制器回退中继，条件恢复后重新选择可用直连。对称 NAT、运营商过滤等环境不保证能直连。

## 手工 bootstrap

沿用[成员配置](member-daemon.md)与[设备身份和票据](node-provisioning.md)。home 作为双方 bootstrap；若还要承担中继，必须拥有原成员票据允许的中继角色。节点间业务仍受原成员、ACL 和租约约束。

至少一个 bootstrap 必须可由参与节点通过 Mesh 传输连接。管理 SSH／Tailscale 可用不等于 Mesh 入口可达，也不用于代替发现或业务。仅有 DHT、无可达入口并不能保证组网。

Native 仍要求原有效许可、设备绑定和预算；动态发现的 UDP 端点必须通过已批准 peer 的发现端点检查。没有新增不受约束的网络访问或长期许可。

## 成员间 UDP 打洞协调

普通成员需要直连、且当前存在到对端的已授权控制路由或可用 relay seed 时，用 `0x15` Punch 在一个有界轮次内协调双方互相探测各自签名公告中的 UDP tuple。协调与探测沿用现有签名信封、成员与租约检查、Native scope 和共享 IO 账本；打洞只把 tuple 交给原 Cookie／Noise／READY 认证，不创建 Session、Label、路由或 READY，也不改变控制器选择 next-hop 的权限。

- 只在现有 Node owner poll 中推进，复用同一个 Mesh UDP socket 及其代次，不新增后台接收任务、第二个数据 socket 或 permit。仅在默认 HopAuth、非 TCP-only、双方均有 data 角色、本端有可发布的签名 UDP 公告，且存在到对端的控制路由或可用 relay seed 时开始；对端是本端显式 bootstrap seed 时不发起。
- 额度来自既有 `Directory`：最多128 peer、每 peer 4 个候选、每 tuple 每轮3次、每 peer 每轮12次、peer 冷却2秒、全局8次/秒；轮次窗口24秒，退避依次2／4／8／16／30秒。公告 sequence 与 expires 只更新新鲜度，候选重排或续期不清空尝试历史，也不补发额度。
- 每轮最多主动发3次请求、发3次确认，最多记录4个待探测 tuple，每个 tuple每轮最多计3次尝试；最多对4个不同 tuple 计回执，每 tuple最多3次。事务 `id` 在轮次创建时随机生成，到期后不复活。接收远端请求不预支探测额度，也不会因此新建可探测轮次。轮次到期后保留最多30秒墓碑，记住旧远端 `(id, generation)`；相同标识的远端请求与迟到确认按 `PUNCH_EXPIRED` 拒绝。不同标识的新 phase 0 可以在本端退避期间建立新的有界待定事务，以免阻断对端协调，但不能复活旧本地 id、立即发送直接探测或补发 Directory 额度。只有本端后续获得公平尝试额度才主动探测；重复请求不延长期限、不重置响应预算。本轮尚未建立且未满128 peer 时，远端 phase 0 只创建一个等待本端公平尝试的待定条目，直接收到 phase 2／3 则按 `PUNCH_UNSOLICITED` 拒绝；打洞不复用既有 `Probe`／`ProbeAck` 的预设端点探测，也不写入它们的挑战状态。

阶段（`phase`）：

| 值 | 名称 | 通道与作用 |
|---|---|---|
| 0 | request | 经已授权 relay 转发的签名请求：事务 `id`、`announcement`、`generation` 和至多4个27B候选 |
| 1 | confirm | 沿同一控制路径返回的签名确认，携带确认方自己的候选，数量不超过请求的 count；`id` 必须匹配本端轮次 |
| 2 | probe | 直接发往对端已公告且本轮关联的 tuple，携带1个候选 |
| 3 | probe_ack | 从探测的实际来源 tuple 直接回执，携带1个候选；不得大于对应探测 |

- relay 只转发原签名字节，并要求本节点具备仍有效的 relay 角色、管理 relay 允许、存在到 recipient 的控制路由且下一跳不是入站来源，否则拒绝。
- 阶段0／1经已认证控制路径接收，验签、成员、租约与重放检查属于原 CONTROL 准入；打洞另核 `expires` 窗口、成员 data 角色、`announcement` 不高于本端记录的该成员公告 sequence，以及每个候选都出现在该公告的有效 hint 与本地允许的 UDP scope 内。阶段2／3 在验签前先用未认证的 25B 控制头、网络、本轮 `(id, generation)` 和已发探测 tuple 做廉价拒绝；通过后先扣共享全局验签额度，完成原 `Envelope` 验签后才扣被声明成员的输入／验签额度，再检查 `ControlReplay`。未通过任何一项的包不进入轮次状态，重复或重放包不改状态，也不会返回通用 ACK。
- 直接探测不能开轮次：phase 2 只在本轮已收到同一对端请求 `(id, generation)` 后处理；phase 3 只在本端确实探测过该 tuple 时接受。收到 phase 3 才把 tuple 标为 `proved`，并将实际成功的 socket 一并交给原邻接认证；NodeID 较小一侧作为认证发起方。若本地已有完成的 HopAuth，且该精确 `(socket, address)` 的验证仍有效，只记录命中和原有计数，不重复启动 NeighborAuth；验证过期、新 tuple 或缺少 HopAuth 时仍走原链路。探测命中不等于认证成功，路径安装仍由原握手、Label 和 Controller 完成。
- 撤权、成员租约或 Native permit 失效、socket 代次／本地地址／公告地址集合变化都会清空本代轮次；这些变化不产生新的 IO 或序号。
- 显式配置的 bootstrap 地址独立于 home 的签名端点公告保留；空公告不会使其丢失。已有签名候选保持顺序与优先级，配置地址仅补入4条候选上限内的空位。公告自然失效后允许按原配置重试，但保留的高序列墓碑仍拒绝低序列更新，不清除尝试历史，也不延长旧公告或扩大 Native scope。

线上编码（无扩展时）：

```text
CONTROL 0x15 Punch
id[16] || generation:u64 || announcement:u64 || expires:u64
        || phase:u8 || count:u8 || Candidate[count] || ExtensionsLen:u16
```

- `Candidate` 是既有的 27B 记录：`id:u32, family:u8, transport:u8, kind:u8, priority:u16, port:u16, ip[16]`；Punch 要求 `transport=1`，候选 `id` 与 `(family,port,ip)` 在报内唯一。
- `count` 为1～4；`id`、`generation`、`announcement`、`expires` 非零；`phase` 只能0～3。截断、尾随字节、重复候选、非法 family／端口／IP 形状和错误长度全部拒绝。
- 空扩展 payload 为 `44+27N` 字节（71～152B），签名 CONTROL 帧为 282～363B，仍在 UDP 1200B 运行时上限内。
- `expires` 是墙上秒，接收要求 `now < expires ≤ now+24`；本节点每轮最多运行24秒。
- Punch 不请求通用 ACK（`needs_ack=false`）。实现 `0x15` 之前的节点把该类型当作未知 CONTROL 拒绝，不会降级成其它消息解析；本轮不声明滚动升级或跨版本兼容。

打洞、反射、STUN、映射和 DHT 都不授予成员权限、路径或 READY，也不证明公网可达；本模块不自动访问公共 STUN 列表。对称 NAT、目标相关映射和运营商过滤等环境仍可能只能走中继。本地已有 HopAuth 与 tuple 持续可达，也不能证明对端仍持同一 epoch；同一启动实例中单边 READY 已完成、两端 epoch 不一致但探测仍可达时，自动恢复未验证。

## 可选 connectivity 配置

`member`、`member-native`、`member-daemon`、`member-daemon-native` 及普通宿主入口的成员配置均接受可选 `connectivity`。省略或空对象不启动任何可选后端；bootstrap 反射不需要配置公共 STUN。

以下只是对象结构示例，不是可直接运行的完整成员配置。地址、接口和文件必须替换为本次环境中明确允许的值；可以只保留其中一种后端。

```json
{
  "connectivity": {
    "stun": [
      {"socket": 0, "server": "127.0.0.1:3478"}
    ],
    "mapping": {
      "local_addr": "10.23.0.2",
      "gateway_addr": "10.23.0.1",
      "interface": "eth0"
    },
    "dht": {
      "secret_file": "/absolute/device/discovery.secret",
      "bootstrap": ["127.0.0.1:6881"],
      "announce": false,
      "allow_unverified_announce": false
    }
  }
}
```

- **STUN**：最多八个不同的 `(socket, server)`；`socket` 是现有 Mesh UDP socket 的索引，`server` 为 literal socket 地址。每20秒按原限额从该 socket 请求一次，匹配与过期检查沿用原模块；不创建第二个数据 socket。
- **Mapping**：需要 `connectivity-mapping` feature。必须明确指定实际 IPv4、网关和接口；仅映射本 Node 已绑定的 Mesh UDP socket，不提供任意端口字段，沿用原 scope、M8、Native Factory 与清理检查。配置不代表映射成功。
- **DHT**：需要 `connectivity-dht` feature。`secret_file` 必须是已存在的受保护 MDS1 文件的绝对路径，参与成员必须使用同一网络的发现秘密；入口不会自行创建或替换。`bootstrap` 是1～4个 IPv4 literal socket 地址，不解析 DNS。查询地址只与当前已受信任的其它成员配对，不能从 DHT 学到成员权限。两个公告开关缺省为 false，实际公告仍受原映射、策略和双重 opt-in 限制。

开启所需编译能力：

```bash
set -euo pipefail
cargo build -p mesh-lab --locked --features connectivity-dht,connectivity-mapping
```

未知字段、类型错误、越界配置或缺少编译 feature 明确拒绝，不会静默忽略，也不会回退到普通公网 IO。对于已启用 M8 的 Mapping／DHT，启动先等待必要的地址／路由物化与原管理确认，使用统一5秒准备期限；`ready` 不代表远端已发现、映射成功或跨网业务通过。

**一般 Native 映射现可进入已有受控 Factory。** 有效 HostPermit 只是前置条件；还必须通过实际唯一 IPv4 Mesh socket、命名空间、设备、本地 tuple、声明网关／协议、当前成员及健康已确认 M8 mapping policy 检查。所有 Native 映射都使用受控 Client，没有普通网络 IO 回退；无 Native 的 ControlledPublic 仍拒绝，固定隔离夹具仍执行原精确 FD 检查。配置与源码放行不等于执行授权或映射成功，真实网关操作仍需精确限定本实例端口、协议、期限及回收。

[原提案](adr/member-connectivity-runtime.md)中的完整模块预算、MST1 新准入和整体故障退出合同尚未全部实现。早期 Home／校园／work 实验只通过了私有中继；当前直连结果见[真实网络验收](#真实网络验收)。

现有 SDK 的 PCP 请求租期为3600秒，NAT-PMP 为7200秒。实验进程的运行期限不等于网关映射租期；退出会尝试回收本实例拥有的映射，但删除失败必须报告，不能保证映射随短实验结束立即消失。实际执行前应将协议、Mesh UDP tuple、请求租期和删除失败风险纳入本次授权，不覆盖或删除其它实例的映射。

## 查询与停止

使用原本地控制命令：

```bash
set -euo pipefail
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"status"}'
target/debug/mesh-lab control /absolute/device/control/member.sock '{"op":"stop"}'
```

`status` 的 `diagnostics.bootstrap_observations` 显示有效反射的 bootstrap、socket、本地／外部 tuple 和期限；无 NAT 的相同 tuple 不显示为额外反射。

`diagnostics.connectivity` 包含 `dht`、`mapping`、`mapping_samples`、`punch`、`punch_announcement_rejections`、`stun`：

- `dht`／`mapping`／`stun` 沿用原诊断：启用与清理状态、受控 Mapping 事实和 STUN 观察。
- `punch` 是上文打洞轮次摘要：每个 peer 的 `peer`、`generation`、`transaction`、`candidates`（`address`、`socket`、`generation`、`proved`）、`state`、`reason`、`sent`、`received`、`deadline_ms`。`state` 取 `probing`、`authenticating`、`direct`、`backoff`，`reason` 取 `none`、`no_response`、`authorization_expired`；`direct` 只表示该 peer 当前仍是 active 且存在本地优选下一跳，不代表已建立一次物理直连。`backoff` 同时覆盖轮次到期与成员／permit 失效。这里不输出 Cookie、票据或许可材料。
- `mapping_samples` 按本节点每个实际 Mesh UDP socket 汇总：`socket`、`generation`、`local` 相同的 STUN 与 bootstrap 样本才参与同一条目；字段为 `state`、`distinct_target_ips`、`distinct_target_endpoints`，以及每条样本的 `source`（`stun` 或 `bootstrap`）、`observer`、`target`、`external`、`observed_at`、`expires_at`。少于2个不同目标 IP 时为 `insufficient_observations`；样本外部 tuple 一致为 `consistent_samples`，随目标变化为 `target_dependent_samples`。缺少第二个获准目标时保持证据不足。
- `punch_announcement_rejections` 保留最近最多 8 条 `PUNCH_NO_ANNOUNCEMENT` 记录，仅来自已验签且发给本机的协调消息。报文引用序列、本地候选目录序列和条数，以及本地节点公告序列，用于判断当时能看到哪份公告；记录不包含报文内容，也不授予额外尝试。

上述观察都不是可达证明；直连／中继要同时看原路径、next-hop、调度状态与业务结果。映射摘要只是本机观测，不是 NAT 分类结论，也不证明公网可达。

停止或启动失败时，先同步撤销 Discovery 公告和 Mapping 观察，再分别等待既有停止结果；不会因第一项失败跳过另一项。可选后端在 Guest／TCP 传输成功打开后才启动，启用后端本身出错也进入统一清理；后端停止先于 TCP transport 关闭共享 Native permit。任一错误使停止失败，不将远端映射删除、后台完成或公网可达写成成功。沿用既有 SDK 的错误及清理能力，不新增整体硬退出保证。

## 验证范围

确定性回归包括：

- 同 socket UDP 地址反射，错误挑战、非 bootstrap、非法地址、过期、绑定变化及撤权负例；不额外授予路径。
- 三节点用户态 UDP 地址翻译与双向出站过滤：只配置 bootstrap，业务先走 home 中继；`autonomy::punch_tests` 验证同轮协调后自动升级为直连，再次限制后回退中继，再开放后恢复直连。
- 打洞负例：伪造、未公告、错误事务、过期、改签名或未知来源 tuple 的 phase 3 不得进入邻接认证，撤权后的迟到包不复活；Native permit 关闭与 socket 代次替换取消轮次且不产生新 IO；目标相关映射夹具不出现 `direct`，home 业务转发继续增长；全部由同一用户态夹具自动完成，不手工注入 Session 或 READY。
- DATA 双向原样交付，检查实际 next-hop、外部 tuple，以及直连阶段 home 的业务转发计数不增长。
- 正式配置拒绝、同 socket STUN 定期请求、受保护 DHT 配置、`connectivity` 的 `punch`／`mapping_samples` 投影和既有 Mapping／Discovery 生命周期回归。

上述确定性测试运行在本机隔离环境，与物理网络验收分开。常驻成员还通过了 `scripts/member-daemon-check.py` 的隔离业务和清理检查，包括双栈 UDP、ping 和 65,536 字节 TCP。

### 真实网络验收

三组各以 Home／dockers 为唯一 bootstrap，逐对运行。六个方向各做 4 次 512 字节回显并逐字节比较；实际业务下一跳均为对端 UDP/IPv4，两端抓包与发送计数一致，Home 和 Tailscale 没有承载验收业务。

| 成员对 | 通过轮次 | 实际路径 |
| --- | --- | --- |
| `work ↔ workstation` | `home-work-workstation-10` | UDP/IPv4，`work` 使用无线接口 |
| `work ↔ archlinux30` | `home-work-campus-06` | UDP/IPv4，`work` 使用有线接口 |
| `workstation ↔ archlinux30` | `home-workstation-campus-01` | UDP/IPv4；另建立了 IPv6 认证路径，未验收 IPv6 业务 |

三个通过轮次均收到与本轮租约对应的 Home 网关成功删除响应，并确认三端 SDK `stopped`、任务退出、FD 关闭和实验目录回收。`workstation ↔ archlinux30` 当轮还核对了临时出口规则已删除、原有规则恢复。每对只使用一个获准的反射观察目标，状态为 `insufficient_observations`，不据此分类 NAT。原始 `verification.json` 和抓包本地保存在 `.tmp/member-three/` 的对应轮次下；这些是历史记录，不是可复用的运行配置或许可。

本次没有验证三对同时跑、常驻部署、真实公共 DHT 或跨网 Guest／Exposure，也不保证任意 NAT 能直连。端口预测、多 socket 并行及 TCP simultaneous open 未实现。

在 Linux 安装 Rust、`unshare`、`ip` 并允许创建自有 user/network namespace 后，可运行最窄的确定性验证；仅在新 namespace 启用 loopback，不改变宿主网络：

```bash
set -euo pipefail
mkdir -p .tmp
export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp"
cargo test -p mesh-lab --lib --locked --no-run
timeout 90s unshare --user --map-root-user --net -- bash -c '
  set -euo pipefail
  ip link set lo up
  cargo test -p mesh-lab --lib --locked autonomy::reflection_tests
  cargo test -p mesh-lab --lib --locked autonomy::punch_tests
'
```

现有正式 daemon 的 TCP／双栈 UDP／ping、M8 查询、持久化、信号停止和恢复检查使用[常驻成员验证](member-daemon.md#验证)，不作为上述物理三节点验收的替代。
