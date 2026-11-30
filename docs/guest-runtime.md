# 受限 Guest 运行时

同一 `bee` 二进制提供 Member GuestHost 与独立 Guest 角色。Guest 不创建普通 Member Node，不加入普通 Trust、Gossip、路由或管理接口；业务是内核 TCP，经私有双 Noise、SessionReady 与 deliver-only Label 承载在原 IP DATA/HopAuth 上。协议规则见[协议与兼容性](protocol.md)，授权模型见[服务与 Guest](adr/service-and-guest.md)和 [Guest 运行时](adr/guest-runtime.md)。

## 限制

- `guest` 连接的目标来自每个 cap 的 `endpoint`；带 `--policy FILE` 时（`guest-native` 是历史别名）连接地址还必须符合那份主机策略，不带时按单播形状与共享速率上限放行。两种模式都不放宽 Guest 的资源和方向限制。
- 每个身份只允许一个当前 Grant，至多四个不重复 cap；每个 cap 的两个方向分别授权。
- Guest 无普通成员权限：不参与准入、Trust、Gossip、路径与管理，不产生 Transit，其私有 crypto 投影不作为 Member 身份。
- 不提供 Guest VIP 前端，也不授予任意三层路由。
- 关闭错误必须上报，超时不等于受控终止。

## 环境要求

- Linux 需要用户命名空间、网络命名空间和 TUN 支持，以及 `ip`、`ss`（支持在自有命名空间内销毁 socket）、`nsenter`、`unshare` 和 Python。不重挂载 `/proc`，不增加宿主权限。
- Member 与业务 namespace keeper 是同一协调器创建的存活兄弟进程，处于同一 user namespace；目标 PID、netns inode 与 UID 映射会重新核验。
- Guest 配置文件为同 UID、0600、非符号链接的 TOML，最多 64KiB，路径使用绝对路径；不接受 JSON 或重复键。成员身份与服务控制面必须先按[身份与成员票据](node-provisioning.md)、[常驻成员](member-daemon.md)完成初始化。

## Member 侧配置

```json
{"guest_bind": "127.0.0.1:47823"}
```

未配置时不创建 Guest listener，传播 Grant 本身不会启用它。不带 `--policy FILE` 时 `guest_bind` 必须是 loopback 地址：公开或私网地址以 `BAD_GUEST_BIND`（配置预检）或 `SERVICE_GUEST_LOOPBACK_REQUIRED`（Host 装机时的同一检查）拒绝。要在一个非 loopback 地址上监听 Guest 控制面，必须显式提供 `--policy FILE`，由那份受保护声明批准该精确 tuple；这不是默认行为，也不从"主机策略存在"推断。端点必须是 cap 指定且当前具有 DATA 权限的 Member。接纳顺序为 Cookie／来源与前缀预算、Noise 与验签预算、当前 Grant、ACL、epoch、Consent、Registry 校验，全部通过后才分配私有握手。

本地运维命令通过既有 Member stdin 提供：`guest_resource`（由 GuestID 与 LocalServiceID 派生公开资源 ID）、`guest_grant`（导入冻结 Grant body，由当前 FullMember 检查并签发）、`guest_bundle`（导出所选 Grant/index 的最小公开证明包，仅含必要 epoch／PolicyHead 因果祖先及其签发者、目标 Member 的公开 Ticket）、`guest_status`（查看绑定、成对地址、代理健康与受限错误摘要）。它们是受保护的本地入口，不是 Guest 管理接口；任何当前 FullMember 可按既有 `policy`／`revoke`／`withdraw` 路径收紧或撤销。

## Guest 侧配置

### 1. 生成身份

```text
bee guest-key NETWORK_ID /absolute/private/guest.id
```

仅输出公钥与派生 GuestID，不输出私钥；已有文件不自动覆盖。

### 2. 取得授权

把公钥交给 FullMember，通过网络 ACL 与短期 Grant 授予具体资源、Member、端口和方向。导出所选 cap 的 `m6-guest-bundle-v1`。Guest 的 `network`、`roots` 来自独立保护的运维 pin，不能采信证明包自报的根。

### 3. 启动

```text
bee guest CONFIG
bee guest --policy /absolute/private/host.policy.toml CONFIG
```

CONFIG 字段：

| 字段 | 类型 | 说明 |
|---|---|---|
| `identity_file` | 绝对路径 | 由 `guest-key` 生成的 132B 私钥文件 |
| `sequence_file` | 绝对路径 | 持久序号文件 |
| `network` | 32B hex | 独立 pin 的 NetworkID |
| `roots` | 32B hex 数组 | 独立 pin 的 Authority 公钥 |
| `initialize` | bool | 仅全新 sequence 文件用 `true`；重开用 `false`，文件缺失不重置计数 |
| `business_pid` | 整数 | 存活的业务 namespace keeper PID |
| `business_inode` | 整数 | 已持有的 netns inode |
| `duration_seconds` | 整数 | 本次运行期限 |
| `capabilities` | 数组 | 1..4 项，每项一个 cap |

`capabilities` 的每一项：

| 字段 | 类型 | 说明 |
|---|---|---|
| `bundle` | 对象 | 已签名的 `m6-guest-bundle-v1` 证明 |
| `endpoint` | socket 地址 | 目标 Member 的 Guest listener 地址 |
| `local_service` | 16B hex，可选 | 仅 Member→Guest 方向需要 |
| `backend` | socket 地址，可选 | 仅 Member→Guest 方向需要，必须是 loopback，端口须等于已签 TargetPort |

示例结构（尖括号处为运维生成的真实签名值，不能直接运行）：

```toml
identity_file = "/absolute/private/guest.id"
sequence_file = "/absolute/private/guest.sequence"
network = "independently-pinned-network-hex"
roots = ["independently-pinned-authority-public-hex"]
initialize = true
business_pid = 1234 # 换成自有 keeper 的 PID
business_inode = 1234 # 换成已持有的 netns inode
duration_seconds = 120

[[capabilities]]
endpoint = "127.0.0.1:47823"
# bundle 是公开 JSON 证明包中各字段组成的 TOML 表；必须填入真实签名值。
bundle = { format = "m6-guest-bundle-v1", network = "...", grant = "...", cap_index = 0, tickets = [], policies = [] }

[[capabilities]]
endpoint = "127.0.0.1:47823"
local_service = "explicit-local-service-id-hex"
backend = "127.0.0.1:8443"
bundle = { format = "m6-guest-bundle-v1", network = "...", grant = "...", cap_index = 1, tickets = [], policies = [] }
```

### 4. 运行期接口

Guest stdin 仅接受 `status`、`stop_cap`（附 index）与 `stop`。`status` 返回 `member4/member6`、`guest4/guest6` 与已签端口。Guest→Member 使用该 cap 的 Member leaf 地址与 TargetPort；Member→Guest 仅由指定 Member 访问 Guest leaf 地址与 TargetPort。

Member→Guest 必须同时具备成员 ACL、Grant 与 Guest 本地显式映射；缺少映射不生成 Consent。Consent 的 revision/sequence 从持久 Journal 预留，nonce 每次新随机；重连重新握手，不重用 Counter 或 Label。本地 `stop_cap` 只关闭该方向的 listener／flow／载体，其它 cap 不因此获得反方向授权。

## 资源与清理

- 仅在专属非持久 `bee-guest0` 安装本端 /32 与 /128、精确对端路由，preferred source 为本端 leaf，MSS 1096。不新增 default 路由，不修改宿主接口或防火墙。
- 只登记成功添加的地址与路由用于逆向删除，冲突失败项不删除。每条 `ip` 子进程上限 500ms，原命令与错误写入角色 stderr。
- 至多 32 个 pending/active 载体、64 个活动 TCP tuple；单 cap 另受签名连接份额限制。承载发送队列 64 帧，明文待交付队列 32 包。
- Cookie 响应和 Noise 准入有独立工作预算；CONTROL 按实际验签工作计费，未通过认证的帧不扣已验证 peer 的控制额度。Guest DATA 不受外层 IP 或全进程包率限制；签名的 IP 字节速率与总量仍按 cap 拆分。
- Guest 字节账本在发送载体或交付 TUN 前持久预留，计入双向 IP 字节与 TCP 控制开销；以 64 KiB 块预留，重启烧掉未用 credit，不能靠重连清零。`M6B2` 从完整的旧账本迁移并保留已用额度。不可逆过期或撤销后可持久回收账户，保留 GrantID 墓碑防止重新接纳；部分写入或同步结果不明时不回退旧槽。
- 关闭顺序：撤销本实例 Label，停止 Proxy，在已验证的 owned namespace 内精确销毁本 cap 地址对与 service port 的内核 TCP socket，再退役地址与路由。不匹配宿主、其它 cap 或 NodeIP backend。退出关闭非持久 TUN；结束后还需独立检查 PID、namespace、listener、工作目录与宿主路由，不能只看退出码。

## 自检

```bash
python3 -B scripts/guest-kernel-lab.py --self-test
```

自检不执行网络。实际运行必须显式 `--execute`、使用绝对路径的二进制与全新输出目录，并在执行前完成角色、端口、来源、期限、资源与恢复通道登记。
