# 变更记录

本文件记录面向用户的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。更早的打包记录见 [packaging/debian/changelog](packaging/debian/changelog)。

## 0.7.0（未发布）

### 升级前必读

- 先按[软件包升级说明](packaging/README.md)停止相关服务。Arch 若需在替换前强制检查，必须预先安装事务钩子。先保留原有材料，不要直接用新程序重启旧实例。
- 按[跨网控制文件迁移说明](docs/peering.md)将旧文件转换到新位置。v2 需要按原监听顺序指定地址族。需要重签的凭据不能直接沿用，请确认签发服务可用并安排重新安装。同步更新通信双方和管理客户端；关系 DHT 绑定已区分 IPv4、IPv6。
- 旧成员包请由管理员重新签发，见[设备接入](docs/node-provisioning.md)。已安装成员不需要重新生成身份。多实例请核对[策略路由优先级](docs/member-daemon.md)。

### 使用变化

- 使用 `bee network invite`、`bee join`、`bee up`、`bee status` 接入；`bee doctor --target` 区分本侧策略、凭据、路径和未知的远端状态。
- 支持分文件声明与受管范围预览。治理等待未确认提交退出 4，已提交但等待未完成退出 5；请按原操作 ID 查询，不要重新提交。见[管理接口](docs/management-api.md)。
- 改进双栈发现、中继切换和跨网首包等待，修正 Linux 多网络成员的回程选表。

## [0.6.6](https://github.com/sunnysab/bee/releases/tag/v0.6.6) - 2026-12-27

### 安全修复

- 修复 0.6.5 中受管网络的服务写入未检查治理权限的问题。成员发布服务或修改策略时必须具备相应权限，治理状态不可用时拒绝写入。建议运行 0.6.5 的节点尽快升级。

### 修复

- 修复成员配置三个及以上有效监听地址时启动失败的问题。Linux 上同机运行多个成员实例时，系统分别为其分配 Guest 网关隧道设备，避免设备名冲突。

## [0.6.5](https://github.com/sunnysab/bee/releases/tag/v0.6.5) - 2026-12-27

### 升级注意

- 本版本不兼容已发布 `v0.6.4` 的旧 Guest 配置，升级前须迁移：Member 配置删除 `guest_bind`、`guest_l3_bind`、`guest_l3_targets`（含 `node`/`address` 项）、`guest_l3_relay_binds`，Guest 网络入口改为复用 Member 既有 `bind` UDP 监听；Guest 配置移除旧 TCP 服务字段 `sequence_file`、`initialize`、`capabilities`（含 `endpoint`、`bundle` 及能力项内的 `local_service`、`backend`、`credential_pin`、`credential_source`），并将原 `[l3]` 表的 `address`/`addresses`、`bootstrap`、`routes`、`peering_routes`、`names` 提升为顶层字段；原 `[l3].peering_bind` 由顶层 `bind` 取代，`bootstrap` 改指可信 Member 的既有 `bind` 地址。Member 配置仍拒绝已移除的 `duration_seconds`、`business_pid`、`business_inode`（`v0.6.4` 已采用同样限制）。
- 旧 Guest TCP 服务代理、`GuestGrant`、Guest 同意、capability 与证明包及对应入口已移除：本地控制方法 `local.guest_resource`、`local.guest_grant`、`local.guest_bundle`、`local.guest_status`，管理 RPC 方法 `guest.grant`、`guest.revoke`、`guest.grant_status`、`guest.status`、`guest.resource`、`guest.bundle`、`guest.prepare_addresses`，以及 CLI `bee admin guest grants`、`bindings`、`resource`、`grant`、`revoke`、`prepare-addresses`、`bundle` 和 `policy-put local` 均不再提供；历史管理状态中的旧 Guest 事实只用于严格验签还原与审核，不再授予运行时访问权限。节点级 Guest 地址、`guest_publications`、GuestEpoch/服务策略、Exposure 租约与撤销，以及 `guest.address_status`、`guest.allocate_address` 保留。

### 变更

- Guest 网络接入统一为受限三层网络，Member 与 Guest 共享同一 UDP 运输：Member 复用既有 `bind` 监听和平台 permit，支持 IPv4/IPv6、精确 IP 或单个名称解析、按流授权、双边访问规则和包 ACL；Guest 注册、目录查询、跨网 Peering 授权（精确 Guest 与目标、双边凭据、直接提示、转发/中继）以及排队报文均绑定当前活跃路径。
- TCP 流按证明期限续期；撤销、地址易主、注册失效或证明过期会关闭会话并清除流表与路由，续期与撤销竞态不再恢复旧流或继承旧授权。
- 自动宿主引流：当前治理中对本成员生效、明确写出目的前缀且本机到远端的 `allow` 规则会自动安装目的前缀路由，受 `allowed_prefixes` 及既有路由、本机地址、端点前缀排除约束，不安装默认路由；`host.toml` 配置 `[peering_routing]` 时仅写入实例私有表并维持主表与私有表互斥，否则写入主表。自动路由只影响宿主引流，不预授权、不枚举目录，Guest 仍按精确目标发现和具体五元组授权。
- Guest 路由随 HostIo 地址视图 fence 或本机地址变化先回收精确源路由，再按当前有效注册与会话重建；修复 Guest 源路由回收遗漏，并避免主机路由变更覆盖既有路由。

## [0.6.4](https://github.com/sunnysab/bee/releases/tag/v0.6.4) - 2026-12-25

### 升级注意

- 0.6.4 不自动兼容包含 159 字节 tag-27（关系发现策略）旧编码的 `management.state`。已有该格式状态的节点须先按迁移流程将旧状态迁移为新的 160 字节编码（DHT 模式为 `off`）并重新签署相关操作与提交；未迁移的旧状态不能直接由 0.6.4 加载。

### 变更

- 新增节点级 Guest 地址治理与 L3 运行时：支持固定/动态 `guest_addresses` 声明、地址分配与状态查询、Guest L3 证明（`L3P1`）和最小 L3 传输，支持双栈、路由归属与重连换址；节点级 L3 Guest 省略 `duration_seconds` 时可常驻运行。旧 TCP `GuestGrant`、capability 与节点级 L3 授权分域独立，不能互相替代。
- 新增 Guest 名称发布和受信任侧单目标精确解析：Guest 进程通过标准输入的 `resolve` 命令精确查询单个目标，按当前源/目标流授权返回单个目标的证明与候选；未授权、不存在和不可见统一返回不可用，不暴露完整成员目录或提供前缀枚举。
- 跨网 Peering 支持精确 Guest 与 GuestAny 主体，Guest 目标可经目录发布、双边访问凭据（按具体流端口收窄）、`GGP1` `DIRECT_HINT` 直连提示、转发和投递；Guest 主动跨网仍只按本地 `peering_routes` 授权，不借已有反向连接或目录响应扩展方向。
- Guest L3 的 UDP 监听与数据面由 permit 精确授权：Linux 与 Windows 共享经 permit 校验的 UDP 授权；Member/Guest L3 监听可在不同远端流与目标端口间复用；新增 `guest_l3_bind`、`guest_l3_targets`、`guest_l3_relay_binds` 与 Guest `peering_bind` 配置。使用私有隔离 veth 等虚拟接口时，受保护策略的对应条目必须显式标记 `virtual = true`，并精确列出 listener、接口和来源范围。

## [0.6.3](https://github.com/sunnysab/bee/releases/tag/v0.6.3) - 2026-12-24

### 变更

- 跨网关系入口支持通过公共 Mainline DHT 发现：发现策略新增 `--dht off|lookup|announce`，本机可用 `bee peering set-dht` 登记关系发现密钥与绑定；固定入口和签发服务提示优先于 DHT 提示，DHT 候选须经入口确认后才用于目录查询。
- 支持分别管理固定入口、DHT 提示和签发服务入口的有效期与确认状态，新增 `bee peering remove-bootstrap-endpoint`，本地发现控制与治理权限取交集。
- 目标成员直连不可达时，同一关系内具备 `access_forward` 的目标网活动成员可转交端到端关系握手与业务密文；中继成员不解析内层 IP、端口、凭据或业务载荷，目标成员继续独立执行访问、流、包和服务 ACL 检查。
- 统一隧道 MTU 预算：按实际绑定地址族、活动关系与隐私会话计算 TUN MTU，关系与隐私路径探测按本地出口和封装开销收缩，路径 MTU 只接受更新代次的有效回复。

### 修复

- 目录查询按来源记录候选并优先最近验证的入口；回程候选仅在完成成员身份握手后生效，`PDQ1` 观察按有界队列和代次调度。目录刷新会重新记录回复源地址，不再把已有成员候选当作本地保护地址。
- 关系会话在成员凭据续签期间保留旧会话，握手完成后原子替换，跨过凭据截止时间的长连接保持不中断。
- 修正 ICMP 回包与已存请求流的匹配，使已授权请求对应的回包通过流表检查。
- 修正 Windows 发送超过路径 MTU 的 UDP 探测帧时因禁止分片失败的问题，必要时允许系统分片并重试。

## [0.6.0](https://github.com/sunnysab/bee/releases/tag/v0.6.0) - 2026-12-24

### 变更

- 跨网互联统一为网络关系与发现、访问、中继、资源四类策略；普通成员通过本网签发服务按需申请和续签材料，不再逐成员安装网关或授权文件。
- 访问凭据按两侧有效授权范围的交集签发，支持宽泛允许中的具体拒绝例外；业务流区分授权期限与关联期限，过期流不能继承新凭据。
- 隐私中继改用绑定临时身份的委派凭据和独立会话，借用成员不向提供者暴露长期身份、虚拟地址或内层认证信息。
- 新增业务驱动的按需发现、建链、路径质量测量、稳定切换和多候选访问转发；Linux 与 Windows 成员使用相同的授权与选路规则，Windows 宿主模式支持跨网关系与转发。
- `bee peering` 提供关系、策略、签发服务、发现入口、会合和状态管理；`bee network create --authority` 可复用既有治理根身份创建新纪元。
- 旧静态网关、动态 Peering、成员 Grant、过境批准和实名中继配置及运行路径已移除。升级既有网络需重建当前版本的签名治理与成员配置，不能直接加载旧管理状态。

### 修复

- 修正已有业务流的合法回包被要求重新申请出站访问凭据的问题。
- 修正资源策略启用的目标节点必须同时开启 `access_forward` 才能接收转发业务的问题。
- 将等待报文超时归类为传输超时，不再使用无效配置错误。
- 修正 Windows 成员管理同步、自治记录和宿主模式关系转发。

## [0.5.0](https://github.com/sunnysab/bee/releases/tag/v0.5.0) - 2026-12-22

### 变更

- 本地管理 RPC 与成员控制切换为 v2 Protobuf 有界帧协议，CLI 的 JSON 输出保持不变；Apiary 控制 IPC 改用二进制 Protobuf，前端与桌面外壳须同步升级。直接读写本地 socket 或命名管道的工具须与守护进程同步升级，见[管理 API](docs/management-api.md#连接与消息)。构建主机需要安装 `protoc`。
- 新增跨网加密流量中继。经双方网络批准并持有有效凭据后，可通过已认证的对等网络转发成员加密流量；支持到期、撤销和逐链路流量计数，见[跨网互联](docs/peering.md)。
- Windows 成员支持服务模式，提供 `bee service install/uninstall/start/stop/status/run` 和实例选择，并持久保存适配器编号。安装程序升级前停止指向当前安装目录的服务，替换后恢复；卸载时移除这些服务，见[成员守护进程](docs/member-daemon.md#windows-前台成员)。
- Linux UDP 数据面使用 UDP_SEGMENT/GSO 批量发送并接收 GRO 段，复用已选出口并在 GSO 预检失败时回退逐包发送；加密与分片帧按预留帧头原地构造，TUN 批次固定发送 CPU 以保持队列顺序。
- 配置、成员状态、事件和管理记录改为类型化结构，保持现有 RPC 与 CLI 输出。

### 修复

- 修正 Windows 成员在管理快照暂时不确定时退出的问题。私有目录 ACL 不再拒绝保留 `WRITE_DAC` 或 `WRITE_OWNER` 的管理员与 SYSTEM 条目，普通用户仍受限制。
- 修正管理写入进行中丢失 latch 证据的问题。
- Android 拒绝的 TUN 描述符不再泄漏；含 NUL 的路径保留无效路径错误分类。

## [0.4.1](https://github.com/sunnysab/bee/releases/tag/v0.4.1) - 2026-12-20

### 变更

- Linux 同时运行多个网络时，可在 `[peering_routing]` 中为各实例分配独立路由表。已有主表非默认路由优先，配置示例见[多网络与共存](docs/two-member-quickstart.md#多网络与共存)。升级前检查表号、优先级和已有 VPN 的规则是否冲突。
- 本机普通用户可连接成员控制入口读取公开状态。连接管理入口不代表已获管理权限，管理读写仍需签名与授权。升级前请确认主机上的账户信任边界。
- 默认构建包含本地遥测。自定义构建关闭默认 feature 时，如需计数和采样请显式启用 `telemetry`。`otel` 会启用它。
- 可选 Linux 内核模块支持通过 Generic Netlink 别名按需加载。能否加载取决于内核配置、模块安装及签名策略，见[内核模块说明](kernel-dco/README.md)。
- Bee 与 Apiary 独立发版。此版本号仅用于 Bee 库与 CLI，不表示存在同版本的桌面安装包。

### 修复

- 修正 Linux 跨网回退路由的优先级和内核端点在管理视图短暂不可用时的处理。
- CLI 遇到非 UTF-8 参数时不再在参数解析前崩溃。安装包分别报告文件更新和成员服务重启结果。

## [0.4.0]

### 变更

- 更新成员与桌面管理端版本。
- 安装分域 DNS 服务模板，并在升级时自动重启运行中的成员实例。

## 版本号

Bee 的版本以根 `Cargo.toml` 的 `[workspace.package].version` 为准。各平台安装包见 [GitHub Releases](https://github.com/sunnysab/bee/releases)。
