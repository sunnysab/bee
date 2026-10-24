# M6 受限 Guest 运行时（开发阶段）

目前已实现同一 `mesh-lab` 二进制的 Member GuestHost 和独立 Guest 角色。Guest 不创建普通 Member Node，不加入普通 Trust、Gossip、路由或管理接口。业务仍是内核 TCP，经私有双 Noise／SessionReady／Deliver-only Label 和原 IP DATA／HopAuth 传输。

**当前只有本机 owned namespace 开发组件证据，不是完整 M6-05、原生网络或生产许可。** 正常双向 IPv4/IPv6、摘要及 FIN、受控丢帧恢复、两次 4MiB、三秒暂停及十四组拒绝／撤销／资源边界已有开发证据；正式源码冻结与完整 Guest 组件 Gate 尚未完成。`public_deployment_allowed=false`。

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

`docs/evidence/m6-05/kernel-development-3/` 保存正常双栈双向组件结果，失败启动和最后 ACK 回归分别保留在 earlier attempt。它不覆盖全部 A11～A15；终止序号／ACK 与事务交付修正已有单元故障注入、受控丢帧恢复、4MiB 摘要／FIN 和三秒暂停烟测；暂停耗时不能单独归因于端到端背压。十四组开发实验已覆盖双 Guest 独立配额、缺 Consent、其它端口、单方向／Grant／GuestID／紧急 epoch／服务／TTL 与旧 bundle 重连；预算首次及同账户重连均实际 abort，不把 timeout 算成功。跨网、普通成员冒充与 Consent nonce/revision 持久 floor 另有集成单元测试。合法但不在 Grant 目标内的 DATA Member 元数据端点拒绝也已补测，不将其称为内核三层路由验收。正式 Guest 组件 Gate 仍待完成。必要 native N 项也仍未通过。
