# 成员自检

`bee doctor` 读取成员配置、材料和运行中的本地成员状态，不修改成员配置或治理状态。Linux 上以能够读取受保护配置、材料和控制 socket 的成员运行用户执行，打包服务通常可用 `sudo -u bee`；默认按[实例注册表](management-api.md)选择配置，可用 `--instance NAME` 指定实例或用 `--config FILE` 直接指定配置，并用 `--socket PATH` 覆盖控制入口。Windows 上以成员运行账号执行，须用 `--config FILE` 指定受保护目录中的配置；没有 `--instance` 注册表，控制入口为配置中的本地命名管道，也可用 `--socket '\\.\pipe\...'` 显式覆盖。

```bash
sudo -u bee bee doctor
sudo -u bee bee doctor --instance office --only ports
sudo -u bee bee doctor --only dataplane
sudo -u bee bee doctor --only connectivity
sudo -u bee bee doctor --json
sudo -u bee bee doctor --target 10.42.0.8 --tcp 443
```

Windows：

```powershell
bee doctor --config C:\path\to\member.toml
bee doctor --config C:\path\to\member.toml --only dataplane
```

`--only` 接受 `version`、`config`、`ports`、`governance`、`connectivity`、`dataplane` 或 `firewall`。检查出现错误时退出码为 1，参数错误为 2，仅有警告时为 0。JSON 输出的 `schema` 为 `bee.doctor.v1`，`checks` 中每项包含 `name`、`status`（`ok`、`warning` 或 `error`）和 `detail`，顶层还包含 `errors` 和 `warnings` 数量。

指定 `--target` 后按目标地址和端口检查本机状态，需同时指定 `--tcp PORT` 或 `--udp PORT`，如需指定 `--only`，只接受 `--only connectivity`。命令不会连接对端。详见[按目标地址和端口诊断](operations.md#按目标地址和端口诊断)。

## 检查范围

- 版本是执行 `doctor` 的二进制版本，不代表其他成员或正在运行的服务版本。
- 配置检查解析 TOML；运行服务时还有其他语义校验。监听检查比较配置的端口与运行状态返回的实际 UDP 监听（Linux 使用控制 socket，Windows 使用 `node.status` 的 `bind`）；显式 IP 地址同时进行比较。Linux 接口名只比较端口，无法确认监听地址属于所声明的接口；显式地址使用端口 `0` 时只核对 IP，实际端口由系统分配。
- 材料检查身份、成员票据、状态目录和配置中的治理状态文件是否存在，以及属主和权限（Linux 核对属主和权限位，Windows 核验私有目录的所有者和 DACL）；不读取身份私钥。成员票据检查受信根、签名、有效期及票据自身的撤销标志，并与运行中的成员身份和网络比较；不能确认是否存在之后发布的撤销票据。
- 治理检查报告服务运行视图是否就绪和 head 序号；它不重新读取磁盘链，也不核对其他成员的 head。动态跨网链路检查本网成员凭据和对端导出声明的有效期。启用自动续签时，还检查本网导出声明。过期时报告错误，应有的期限未报告时给出警告。静态网关和经本网网关转发的路由不检查动态声明。无法读取治理运行视图时报告错误。
- 数据面检查读取运行状态，显示用户态、内核端点或内核中继。主动选择用户态时检查通过；[自动选择](member-daemon.md#自动选择数据面)回退到用户态时报告警告，列出角色、原因和原始 `fallback_reason`。选择内核后，检查核对内核报告的模式和绑定状态，端点还须报告有效对端；状态查询失败、无有效绑定或无法确定模式时报告警告，无法读取成员状态时报告错误。用户态检查通过不能证明业务可达，也不能单凭它判断是否曾回退。处理方法见[数据面回退与恢复](operations.md#数据面回退与恢复)。
- 配置 `dns_endpoint` 时，连通性检查用 `peering_dns` 单独报告域名解析结果，候选数量不能证明对端可达。各状态的处理方法见[动态跨网故障排查](operations.md#动态跨网故障排查)。
- 连通性检查报告已有的活动路径、跨网网关握手和 DHT 状态，不主动探测 bootstrap 或证明 DHT bootstrap 成功。没有活动路径并不等于对端不可达。动态跨网链路报告已安装的备用路由和对应的本网网关，同时保留直连握手状态。最近一次拒绝原因及处理建议见[动态跨网故障排查](operations.md#动态跨网故障排查)。
- 普通成员报告 `gateway_candidates` 时，连通性检查会列出各候选网关、上下文、可达性公告和本网业务路径状态。即使本机握手不适用，也会检查 `selected_gateway` 和 `selected_context`。两者均为空时，`peering_gateway` 报告未选中网关并给出警告。若 `recovering_gateway` 有值，检查结果会指出正在等待哪台网关再次发布公告。此时业务仍走已选网关。已选网关的公告或业务路径失效时，检查也会警告。若其他候选仍有可用路径，稍后复查是否已切换。公告有效或选中网关都不能证明业务已获授权。发生[网关切换](peering.md#网关故障切换)后，请按已选上下文核对两侧网关的会话和生效的防火墙规则，并验证应用收发。
- 防火墙检查仅显示已有 STUN 观测和监听地址；请自行检查宿主防火墙、持久规则及外部 UDP 可达性。STUN 地址不证明入站可达。公网映射变化时，请核对对端网关上的地址。若业务包已经到达虚拟接口，应用仍未收到数据，检查该接口的宿主入站规则和应用监听地址。

## Windows 差异

- Windows 成员报告本机治理视图和链头。`doctor` 检查本机治理状态，不代替与其他成员核对 `head.seq` 和 `head.commit_id`。
- Windows 数据面按运行状态的 `mode` 和 Wintun `applied` 状态报告 userspace 或 host 模式。
- Windows 报告对端、已安装路径、邻居诊断、STUN 观测和静态跨网成员映射。DHT 标为不可用。普通成员不执行网关握手，`handshake = "not_applicable"` 不代表跨网可达；应检查到本网网关的路径并验证应用收发。Windows 防火墙规则请在操作系统中按应用、接口和端口核对。
