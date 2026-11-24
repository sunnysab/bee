# 受限 Guest 运行时

同一 `mesh-lab` 二进制提供 Member GuestHost 与独立 Guest 角色。Guest 不创建普通 Member Node，不加入普通 Trust、Gossip、路由或管理接口；业务是内核 TCP，经私有双 Noise、SessionReady 与 deliver-only Label 承载在原 IP DATA/HopAuth 上。协议规则见[协议与兼容性](protocol.md)，授权模型见 [M6 服务 ADR](adr/m6-service-and-guest.md) 与 [Guest runtime ADR](adr/m6-guest-runtime.md)。

## 当前限制

- 完整 M6 与原生网络未通过验收，`public_deployment_allowed=false`。必要的原生 Underlay、独立外部 Client、Guest 双向与物理故障多轮属 M6-06，尚未执行。
- Guest carrier 仅支持 loopback TCP。非 loopback 需要独立的 RealNetworkTestPermit 设计与审查，不能用组件结果代替。
- 每个身份只允许一个当前 Grant，至多四个不重复 cap；每个 cap 的两个方向分别授权。
- Guest 无普通成员权限：不参与准入、Trust、Gossip、路径与管理，不产生 Transit，其私有 crypto 投影不作为 Member 身份。
- 不提供 Guest VIP 前端，也不授予任意三层路由。
- 关闭错误必须上报，timeout 不算受控终止。

## 环境要求

- Linux 支持本次用户及网络 namespace 与 TUN；需要 `ip`、`ss`（支持 owned netns 的 socket destroy）、`nsenter`、`unshare` 和 Python。不重挂载 `/proc`，不增加宿主权限。
- Member 与业务 namespace keeper 是同一协调器创建的存活兄弟进程，处于同一 user namespace；目标 PID、netns inode 与 UID 映射会重新核验。
- 配置文件为同 UID、0600、非符号链接 JSON，最多 64KiB，路径使用绝对路径。成员身份与服务控制面必须先按既有流程初始化。

## Member 侧配置

```json
{"guest_bind": "127.0.0.1:47823"}
```

未配置时不创建 Guest listener，传播 Grant 本身不会启用它。端点必须是 cap 指定且当前具有 DATA 权限的 Member。接纳顺序为 Cookie／来源与前缀预算、Noise 与验签预算、当前 Grant、ACL、epoch、Consent、Registry 校验，全部通过后才分配私有握手。

本地运维命令通过既有 Member stdin 提供：`guest_resource`（由 GuestID 与 LocalServiceID 派生公开资源 ID）、`guest_grant`（导入冻结 Grant body，由当前 FullMember 检查并签发）、`guest_bundle`（导出所选 Grant/index 的最小公开证明包，仅含必要 epoch／PolicyHead 因果祖先及其签发者、目标 Member 的公开 Ticket）、`guest_status`（查看绑定、成对地址、代理健康与受限错误摘要）。它们是受保护的本地入口，不是 Guest 管理接口；任何当前 FullMember 可按既有 `policy`／`revoke`／`withdraw` 路径收紧或撤销。

## Guest 侧配置

### 1. 生成身份

```text
mesh-lab guest-key NETWORK_ID /absolute/private/guest.id
```

仅输出公钥与派生 GuestID，不输出私钥；已有文件不自动覆盖。

### 2. 取得授权

把公钥交给 FullMember，通过网络 ACL 与短期 Grant 授予具体资源、Member、端口和方向。导出所选 cap 的 `m6-guest-bundle-v1`。Guest 的 `network`、`roots` 来自独立保护的运维 pin，不能采信证明包自报的根。

### 3. 启动

```text
mesh-lab guest CONFIG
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

```text
{
  "identity_file": "/absolute/private/guest.id",
  "sequence_file": "/absolute/private/guest.sequence",
  "network": "independently-pinned-network-hex",
  "roots": ["independently-pinned-authority-public-hex"],
  "initialize": true,
  "business_pid": <owned-live-keeper-pid>,
  "business_inode": <held-netns-inode>,
  "duration_seconds": 120,
  "capabilities": [
    {"bundle": <signed-dir2-proof>, "endpoint": "127.0.0.1:47823"},
    {"bundle": <signed-dir3-proof>, "endpoint": "127.0.0.1:47823",
     "local_service": "explicit-local-service-id-hex", "backend": "127.0.0.1:8443"}
  ]
}
```

### 4. 运行期接口

Guest stdin 仅接受 `status`、`stop_cap`（附 index）与 `stop`。`status` 返回 `member4/member6`、`guest4/guest6` 与已签端口。Guest→Member 使用该 cap 的 Member leaf 地址与 TargetPort；Member→Guest 仅由指定 Member 访问 Guest leaf 地址与 TargetPort。

Member→Guest 必须同时具备成员 ACL、Grant 与 Guest 本地显式映射；缺少映射不生成 Consent。Consent 的 revision/sequence 从持久 Journal 预留，nonce 每次新随机；重连重新握手，不重用 Counter 或 Label。本地 `stop_cap` 只关闭该方向的 listener／flow／载体，其它 cap 不因此获得反方向授权。

## 资源与清理

- 仅在专属非持久 `m6guest0` 安装本端 /32 与 /128、精确对端路由，preferred source 为本端 leaf，MSS 1096。不新增 default 路由，不修改宿主接口或防火墙。
- 只登记成功添加的地址与路由用于逆向删除，冲突失败项不删除。每条 `ip` 子进程上限 500ms，原命令与错误写入角色 stderr。
- 至多 32 个 pending/active 载体、64 个活动 TCP tuple；单 cap 另受签名连接份额限制。承载发送队列 64 帧，明文待交付队列 32 包。
- Cookie/CONTROL 沿用原分层额度；Guest DATA 有独立的全进程 4096 帧/秒额度，不消耗普通未认证来源预算。IP 字节的速率与总量按 cap 保守拆分。
- M6B1 ledger 在发送载体或交付 TUN 前持久预留，计入双向 IP 字节与 TCP 控制开销；以 64KiB 块预留，重启烧掉未用 credit，不能靠重连清零。I/O poison 关闭 Guest，不让普通 M5 继续使用受损授权。
- 关闭顺序：撤销本实例 Label，停止 Proxy，在已验证的 owned namespace 内精确销毁本 cap 地址对与 service port 的内核 TCP socket，再退役地址与路由。不匹配宿主、其它 cap 或 NodeIP backend。退出关闭非持久 TUN；实验结束后还需独立检查 PID、namespace、listener、工作目录与宿主路由，不能只看退出码。

## 验证入口

`scripts/m6-guest.py --self-test` 不执行网络。实验必须显式 `--execute`、使用绝对 binary 与全新 output，并在执行前完成角色、端口、来源、期限、资源与恢复通道登记。
