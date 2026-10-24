# M6 受限 Guest 运行时（本机组件已验收，原生网络未验收）

目前已实现同一 `mesh-lab` 二进制的 Member GuestHost 和独立 Guest 角色。Guest 不创建普通 Member Node，不加入普通 Trust、Gossip、路由或管理接口。业务仍是内核 TCP，经私有双 Noise／SessionReady／Deliver-only Label 和原 IP DATA／HopAuth 传输。

**本机 owned-kernel M6-05 组件已通过，完整 M6 与原生网络尚未通过。** 正式源码 `1a6b1a4` 的双栈正向／故障组与十四组边界组通过，合并当前同 Rust 输入的 669 项 workspace、独立安全及证据审阅、129 项输入锁、最终 checker 和 27 项主路径负测。见 [限定组件收据](evidence/m6-05/acceptance.json)。`public_deployment_allowed=false`。

## 环境与假设

- Linux 支持本次用户及网络 namespace、TUN；已有 `ip`、`ss`（支持 owned netns 的 socket destroy）、`nsenter`、`unshare` 和 Python。无需重挂载 `/proc`，不增加宿主权限。
- Member 和业务 namespace keeper 为同一协调器创建的存活兄弟进程，处于相同 user namespace；目标 PID、netns inode 和 UID 映射会重新核验。
- 所有配置文件为同 UID、0600、非符号链接的 JSON，最多 64KiB；路径使用绝对路径。成员身份及服务控制面必须先按现有流程初始化。
- 当前 Guest carrier **仅 loopback TCP**。非 loopback 必须先完成独立的 RealNetworkTestPermit 设计与审查，不能用本机组件结果代替。

## Member 侧

在原 Member 配置中显式添加：

```json
{"guest_bind": "127.0.0.1:47823"}
```

未配置时不创建 Guest listener；单纯传播 Grant 不会启用它。端点必须是 cap 实际指定且具有当前 DATA 权限的 Member。接纳在 Cookie／源和前缀／Noise 与验签预算、当前 Grant、ACL、epoch、Consent、Registry 校验之后，才分配私有握手。

既有 Member stdin 的新增本地命令：

- `guest_resource`：输入 GuestID、LocalServiceID，派生所需的公开资源 ID。
- `guest_grant`：导入冻结 Grant body，由当前 FullMember 检查并签发。
- `guest_bundle`：导出所选 Grant/index 的最小公开证明包，仅包含必要 epoch／PolicyHead 因果祖先及其签发者、目标 Member 的公开 Ticket。
- `guest_status`：查看绑定、成对地址、代理健康与受限错误摘要。

这些是受保护本地运维入口，不是 Guest 的管理接口。任何当前 FullMember 可按现有 `policy`／`revoke`／`withdraw` 路径收紧或撤销。

## Guest 侧

1. 显式生成全新的 Guest 身份：

   ```text
   mesh-lab guest-key NETWORK_ID /absolute/private/guest.id
   ```

   仅输出公钥和派生 GuestID，不输出私钥。已有文件不自动覆盖。
2. 将公钥提供给 FullMember，通过网络 ACL 与短期 Grant 授予具体资源、Member、端口和方向；两个方向分别授权。
3. 导出所选 cap 的 `m6-guest-bundle-v1`。Guest 的 `network`、`roots` 来自独立保护的运维 pin，**不能信任证明包自报根**。
4. 使用保护的配置启动 `mesh-lab guest CONFIG`。配置结构如下，省略号仅表示运维提供的真实签名证明，不能直接运行：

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

   `initialize=true` 仅用于全新 sequence 文件；重开用 `false`，缺失文件不重置计数。每个身份只允许一个当前 Grant，最多四个不重复 cap。
5. `status` 返回 `member4/member6`、`guest4/guest6` 和已签端口。Guest→Member 访问该 cap 的 Member leaf 地址与 TargetPort；Member→Guest 仅由指定 Member 访问 Guest leaf 地址与 TargetPort。不额外增加 Guest VIP 前端，也不授予任意三层路由。

Member→Guest 必须同时具有成员 ACL、Grant 和 Guest 本地显式映射。`backend` 必须是 loopback，端口必须与已签 TargetPort 相同。缺少映射不会生成 Consent。Consent revision／sequence 从持久 Journal 预留、nonce 新随机；重连重新握手，不能重用 Counter／Label。

Guest stdin 仅接受 `status`、`stop_cap`（附 index）和 `stop`。本地停用关闭该方向的 listener／flow／载体；其它 cap 不因此得到反方向授权。

## 资源与清理

- 仅在专属非持久 `m6guest0` 安装本端 /32、/128 地址及精确对端路由，preferred source 为本端 leaf，MSS1096。无 default／宿主接口／防火墙修改。
- 成功添加的地址／路由才登记逆向删除；冲突失败项不删除。每条 `ip` 子进程有 500ms 上限，原命令及错误进入角色 stderr。
- 至多 32 个 pending/active 载体、64 个活动 TCP tuple；单 cap 还受签名连接份额限制。承载发送队列 64 帧，明文待交付队列 32 包。
- Cookie/CONTROL 保留原分层工作额度；Guest DATA 独立全进程 4096 帧/秒额度，不消耗普通未认证源地址预算。IP 字节的 rate／总量按 cap 保守拆分。
- M6B1 ledger 在发送载体／交付 TUN 前持久预留，计双向 IP 字节和 TCP 控制开销；以 64KiB 块预留，重启烧掉未用 credit，不能靠重连清零。I/O poison 关闭 Guest，不使普通 M5 继续使用受损授权。
- 关闭先撤销本实例 Label、停止 Proxy，在验证过的 owned namespace 内精确销毁本 cap 地址对及 service port 的内核 TCP socket，再退役地址／路由；不匹配宿主、其它 cap 或 NodeIP backend。退出关闭非持久 TUN；关闭错误上报，不能把 timeout 当受控终止。实验还须独立检查 PID、namespace、listener、工作目录与宿主路由，不能只看退出码。

## 验证范围

`scripts/m6-guest.py --self-test` 不执行网络；实验必须显式 `--execute`、绝对 binary 和全新 output，并在执行前完成角色、端口、来源、期限、资源与恢复通道登记。

`docs/evidence/m6-05/kernel-development-3/` 保存正常双栈双向组件结果，失败启动和最后 ACK 回归分别保留在 earlier attempt。它不覆盖全部 A11～A15；终止序号／ACK 与事务交付修正已有单元故障注入、受控丢帧恢复、4MiB 摘要／FIN 和三秒暂停烟测；暂停耗时不能单独归因于端到端背压。十四组开发实验已覆盖双 Guest 独立配额、缺 Consent、其它端口、单方向／Grant／GuestID／紧急 epoch／服务／TTL 与旧 bundle 重连；预算首次及同账户重连均实际 abort，不把 timeout 算成功。跨网、普通成员冒充与 Consent nonce/revision 持久 floor 另有集成单元测试。合法但不在 Grant 目标内的 DATA Member 元数据端点拒绝也已补测，不将其称为内核三层路由验收。正式 Guest 组件 Gate 已按下表合并签收；必要 native N 项仍未通过。

### A11～A15 证据映射（本机组件范围）

下表合并正式本机采样与当前源码等价的单元／集成证据。旧开发结果保留自己的源清单和范围，不因文档更新而成为正式采样。

| 项目 | 已执行的公开证据 | 仍须保持的边界 |
|---|---|---|
| A11：Guest→Member 的指定服务、端口与目标 | `formal-3/positive/result.json` 的双栈传输、同 cap 丢帧恢复及两次 4MiB；`formal-3/boundary/result.json` 的 `04_wrong_target_port` 与正确端口正控；`data_member_outside_the_grant_cannot_be_guest_endpoint` | 第三个合法 DATA 成员的测试验证真实 Node 授权入口拒绝，尚非第三台物理机或任意三层路由实验；Noise 错身份另由 crypto 单元覆盖 |
| A12：Member→Guest 的独立 ACL、Grant 与本地同意 | 双栈反向摘要与 FIN；boundary 02 缺本地映射不生成反向能力、03 显式映射及同 journal 重启后成功；09 在有效 Consent 下反向 DENY 关闭既有连接，正向不受影响 | 缺少 Guest 映射与成员显式 DENY 是不同负例，不能把其中一个当成另一个；本地 `stop_cap` 关闭其所属路径，不推导其它方向授权 |
| A13：独立撤销与受控终止 | 正向 DENY 后反向仍通；boundary 06／09／10／12／13／14 分别覆盖 Grant、反向 ACL、全局 epoch、TTL、GuestID 与服务撤回，持有连接实际 EOF/reset/abort；11 旧 epoch Grant 不因恢复 ALLOW 复活 | 撤销观察不接受 timeout；普通 Member NodeIP 正控、未过期新 Grant 与独立 Guest 正控用于排除预算、TTL 或整体功能关闭混淆 |
| A14：Guest 无普通成员权限 | `granted_guest_signed_ordinary_udp_admin_gossip_route_and_path_controls_never_admit` 实际 Guest 签名的五类普通 UDP 控制注入；运行时成员数量保持三，Guest 本地管理命令拒绝；三个 compile-fail doctest | 普通准入、Trust、Gossip、路径与管理仍使用原成员边界；Guest 的私有 crypto 投影不作为 Member 身份，也不产生 Transit |
| A15：跨网络凭据隔离 | `signed_foreign_network_ticket_service_and_guest_grant_stay_domain_isolated`；最小证明包 pin／错误根／错误网络测试；Guest crypto 的网络绑定测试 | Ticket 部分是直接域校验，Service/Grant 经本地已认证 Member 的真实控制入口拒绝，不将其表述为 Ticket 已经经过同一传播实验 |

补充安全证据：`guest_cookie_admission_retains_consent_nonce_floor_across_service_store_reopen` 验证新 Consent revision/nonce 生效后，旧 Consent 即使置于新签名外层并带有效 Cookie，也在 protected store 重开前后拒绝。这是元数据准入／持久 floor 覆盖，不冒称完整进程重启后的内核连接重放测试。权威 M6B1 额度、Cookie 前置、HopAuth／Replay、终止 ACK／FIN、TUN WouldBlock 与队列接受后提交另有定向单元。

本次正式本机组件验收已冻结完整源码与 helper，绑定 release 构建，并以全新 positive/fault 和 boundary fixture 执行。所有 Actor、原始命令与 stdout、业务及关闭结果、严格四条 pre/postflight 均通过，独立审查和输入锁检查器通过。131 项脚本单元负测与 27 项离线主路径负测不创建额外网络，不能代替真实采样。必要的原生 Underlay、独立外部 Client、Guest 双向及物理故障十轮仍属 M6-06；历史本机或 Tailnet 结果均不替代。

首次正式本机正向采样保留于 `docs/evidence/m6-05/formal/`：业务驱动成功且独立清理全部确认，但故障 helper 因连接复位退出 1，被冻结角色检查器拒绝。boundary 组未启动，未因此升级 M6-05；原始文件及失败清单不覆盖。恢复后仅允许先修复测试 helper、独立审查，再以新冻结源码和全新 attempt 验证，不能接受 exit1 或将此次失败改为成功。

第二次正式尝试因 Member2 启动 EADDRINUSE 保留为失败，历史占用者未知；受控 syscall 诊断与更严格 UDP 预检／清理前失败快照收口后，第三次新冻结源码、新 fixture 的两组采样完成组件签收。原始 raw 状态仍保留驱动独立不结项的 NOT_ACCEPTED／NOT_COMPLETE，最终限定签收以 acceptance.json 为准。
