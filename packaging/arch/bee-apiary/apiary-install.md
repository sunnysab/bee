# 安装 Apiary 桌面管理端

Apiary 是 Bee 的图形管理端。桌面进程通过本机 `/run/apiary/apiary.sock` 连接管理桥；桥按注册项访问对应成员的控制 socket 和管理 socket，不在界面进程中运行成员。桥不生成管理密钥，也不管理成员进程的生命周期。

## 前提

准备运行中的本机成员、管理桥及桌面程序。成员的 `admin_socket` 与 `admin_public_key` 必须成对配置；管理密钥由桥运行用户读取，并须满足文件属主及权限要求。管理密钥对应的身份还需要治理授权，详见[管理 API](../../../docs/management-api.md)。成员本身按[部署指南](../../../docs/deployment.md)配置。

在使用 systemd 的 Linux 桌面上，随桥提供的 socket 单元监听 `/run/apiary/apiary.sock`。登录用户需要 `apiary` 组访问权限；管理员可执行：

```bash
sudo usermod -aG apiary "$USER"
sudo systemctl enable --now bee-apiary.socket
```

重新登录后组关系生效。桥服务用户需要能够访问成员 socket 和签名密钥；确认 GUI 用户被授予此访问权限后再加入组。

## 注册网络

桥从 `/etc/bee/networks.d` 读取本机网络。目录为 `root:root 0755`，只放注册项，文件为 `root:root 0644` 且不能是符号链接。以网络短名 `office` 为例，入网时指定 `--instance office`，创建 `/etc/bee/networks.d/office.toml`：

```toml
instance = "office"
name = "办公网络"
network = "0123456789ab"
member_config = "/etc/bee/member/office/member.toml"
member_socket = "/run/bee/office/member.sock"
signer_file = "/etc/bee/member/office/admin.key"
```

将 `network` 替换为成员票据对应的 12 位小写十六进制网络标识。`member_socket` 应与成员配置的 `control_socket` 一致，普通用户的 CLI 用它选择控制入口。管理入口另在成员配置中指定，例如 `admin_socket = "/run/bee/office/admin.sock"`。`signer_file` 可省略；省略时需要签名的操作不可用。密钥由桥用户所有，不能向组或其他用户开放。桥核对密钥与成员配置的管理公钥。

## 验证

启动成员并确保桥 socket 已启用后，以有权限的桌面用户运行 `apiary`。可用 `apiary.upstreams` 查看注册项及错误；注册表为空时没有可用上游，多个上游启用时请求须指定 `upstreamId`。成员 socket 不可达时检查运行 UID、socket 路径和目录权限；签名不可用时核对密钥路径、权限、公钥和治理授权。桥的协议与方法白名单见[桥说明](../../../crates/bee-apiary-bridge/README.md)。

## 查看数据面与跨网状态

选中要排查的网络，打开“诊断 → 数据面与跨网”。页面只读，连接期间每 10 秒读取一次本机成员的 `node.status`，也可点击“刷新”。

“端点策略”或“中继策略”显示节点报告的 `requested`，包括自动选择（`auto`）、指定内核（`kernel`）和指定用户态（`userspace`）。未配置的角色不显示策略，缺少字段时显示“未报告”。自动选择回退到用户态时，策略下方显示原因和原始 `fallback_reason` 代码，含义见[自动选择数据面](../../../docs/member-daemon.md#自动选择数据面)。

“节点选择”显示实际使用的用户态、内核端点或内核中继，以及节点报告的内核角色活动状态。“内核绑定”显示内核返回的模式和激活状态。核对两者是否一致，端点模式还要看有效对端数是否大于零。若显示“内核查询失败”，请保留错误码，此时无法确认绑定状态。展开“内核计数器”可查看收发和丢包等累计值。

“跨网映射”按上下文列出本机角色、本地网关、握手状态和最后拒绝码。握手显示“不适用”时，该映射无需本机握手。最后拒绝码和当前握手状态分别展示，即使握手已建立，也可能看到拒绝记录。“无”表示节点明确返回空的拒绝记录，“—”表示缺少该字段。

配置了[备用网关](../../../docs/peering.md#网关故障切换)的普通成员会按配置顺序列出候选网关和对应上下文。“可达性公告”显示成员是否收到了该上下文的有效公告。成员还会检查路径和成员权限。以“已选网关”和“已选上下文”为准，切换后它们可能与主网关及其上下文不同。“未选中网关”表示当前没有选中的跨网路径。单网关映射不依赖公告，也不显示候选列表。

公告有效或成员已选中网关，都不能证明具体业务已获授权。请按已选上下文核对两侧网关的会话和生效的防火墙规则。若映射提供收发计数，可在业务请求前后刷新，比较同一上下文的发送和接收帧数。握手已建立或计数增加都不能单独证明业务连通，仍需核对应用实际收发。

## 升级后注册已有网络

按上面的注册格式为实际运行的成员创建注册项，并核对其 NetworkID、socket 和签名密钥。注册本身不启动成员。
