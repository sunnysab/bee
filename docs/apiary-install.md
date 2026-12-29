# 安装 Apiary 桌面管理端

Apiary 是 Bee 的图形管理端。桌面进程直接读取 `/etc/bee/networks.d` 的公开注册项，按需连接对应成员的控制 socket 和管理 socket；不在界面进程中运行成员，也不经过后台桥进程。Apiary 不生成、不轮换管理密钥，也不管理成员进程的生命周期。

## 前提

Apiary 复用 `bee-cli` 提供的 `bee` 账户和组，不创建独立账户或组。准备运行中的本机成员和桌面程序。成员配置里的 `admin_socket` 与 `admin_public_key` 必须成对存在；注册项需要列出成员 socket、管理 socket、管理公钥和签名密钥路径。管理密钥由 `bee` 或 root 所有、属组为 `bee`、权限为 `0640`（或 `0440`），其他用户无权限；密钥目录 `/var/lib/bee/apiary` 为 `bee:bee 0750`，父目录 `/var/lib/bee` 为 `0711` 以便 `bee` 组穿越。管理密钥对应的身份还需要治理授权，详见[管理 API](management-api.md)。成员本身按[成员配置](member-daemon.md)配置。

成员与管理 socket 允许本机用户连接，但 admin 读取和写操作仍需私钥签名。登录用户必须属于 `bee` 组才能读取 admin 密钥；管理员可执行：

```bash
sudo usermod -aG bee "$USER"
```

重新登录后组关系生效。`bee` 组成员可读取管理密钥并签名，只应授予受信任的管理员。

升级前先核对 `bee` 组现有成员。安装包不迁移旧 `apiary` 组成员，不删除旧组，也不改写已有目录和密钥。由管理员逐个确认授权，将管理密钥目录调整为 `bee:bee 0750`，仅将专用 admin 密钥的属组改为 `bee`，保留符合要求的属主和权限。不要递归改动 `/var/lib/bee`。

## 注册网络

Apiary 从 `/etc/bee/networks.d` 读取本机网络。目录为 `root:root 0755`，只放注册项，文件为 `root:root 0644` 且不能是符号链接。以网络短名 `office` 为例，入网时指定 `--instance office`，创建 `/etc/bee/networks.d/office.toml`：

```toml
instance = "office"
name = "办公网络"
network = "0123456789ab"
member_config = "/etc/bee/member/office/member.toml"
member_socket = "/run/bee/office/member.sock"
admin_socket = "/run/bee/office/admin.sock"
admin_public_key = "<成员配置中的 admin_public_key>"
signer_file = "/var/lib/bee/apiary/admin.key"
```

将 `network` 替换为成员票据对应的 12 位小写十六进制网络标识。`member_socket` 应与成员配置的 `control_socket` 一致，普通用户的 CLI 用它选择控制入口；`admin_socket` 与 `admin_public_key` 必须与成员配置一致。注册项里的 `admin_socket` 与 `admin_public_key` 必须成对出现。`signer_file` 可省略，但省略时只有成员 socket 的公开读取可用，admin 读取和写操作会报 `SIGNER_UNAVAILABLE`。Apiary 会核对签名密钥的公钥与 `admin_public_key` 一致。

## 准备 admin 密钥

Apiary 只读取密钥，不创建也不轮换。用 bee 自己的身份工具生成独立的 Ed25519 身份，再把它设为 bee 组可读：

```bash
sudo install -d -o bee -g bee -m 0750 /var/lib/bee/apiary
sudo -u bee bee identity create /var/lib/bee/apiary/admin.key
sudo -u bee bee identity show /var/lib/bee/apiary/admin.key   # 取 public；须在放宽组权限前读取
sudo chgrp bee /var/lib/bee/apiary/admin.key
sudo chmod 0640 /var/lib/bee/apiary/admin.key
```

文件是 `bee identity create` 的 132 字节私有身份格式（`KEYS` + Ed25519 种子 + Noise 密钥 + 摘要），Apiary 也接受 32 字节裸 Ed25519 种子文件；Apiary 只使用其中的 Ed25519 种子。把 `public` 写入成员配置的 `admin_public_key` 并保持注册项一致，然后重启对应成员实例。密钥缺失、未指定、属主/属组/权限不符或损坏时，读操作照常，写操作返回 `SIGNER_UNAVAILABLE`，`apiary.health` 给出 `signer_state`。

成员身份、治理根密钥和成员配置的 `[management].signer_file` 保持 `0600`，不要复制到组可读目录或放宽权限。只为独立的管理身份授予所需治理能力。

## 验证

启动成员后，以属于 `bee` 组的桌面用户运行 `apiary`。`apiary_info` / `apiary.upstreams` 返回注册项及逐项错误；注册表为空时没有可用上游，多个上游启用时请求须指定 `upstreamId`。成员 socket 不可达时检查 socket 路径和目录权限；签名不可用时核对密钥路径、属主、属组、权限、公钥和治理授权；admin socket 请求失败时检查成员配置的 `admin_socket`、`admin_public_key` 与治理能力。`apiary.health` 返回当前网络的成员/admin 可达性与 `signer_ready` / `signer_state` / `signer_path`。

## 支持的方法

Apiary 不转发未知方法。成员 socket 免认证受理的只读方法直通：`node.status`、`connectivity.status`、`management.head`、`management.op_status`、`members.get`、`acl.evaluate`。其余只读方法经 admin socket 签名：`config.get`、`config.reload_status`、`config.validate`、`management.capabilities`、`management.commits`、`management.self`、`management.connectivity_policies`、`management.wait_commit`、`members.list`、`acl.rules`、`ipam.*`、`observability.*`、`audit.list`、`services.definition_template`、`services.list`、`services.candidates`、`requests.get`、`network.export`、`proxy.status`、`exposure.status`、`guest.address_status`、`tickets.inspect`。显式允许的写方法为 `node.stop`、`node.disconnect`、`config.reload`、`management.prepare_op`、`management.submit_op`、`members.add`、`members.remove`、`services.definition_put`、`services.instance_put`、`services.policy_put`、`services.withdraw`、`guest.allocate_address`、`tickets.issue`、`tickets.revoke`。Apiary 自己的本机方法为 `apiary.upstreams`、`apiary.health`、`apiary.sign_op`。`guest.address_status` 需要全网 `ALLOCATE_ADDRESSES`；`guest.allocate_address` 还要求本机成员签名者持有目标 Guest 池的 `ALLOCATE_ADDRESSES`。`events.subscribe`、设备重入与暴露类写操作不在直连白名单里。

`apiary.sign_op {signing_input_base64}` 用当前网络注册项的 `signer_file` 对 `management.prepare_op` 返回的治理 op 签名输入做裸 Ed25519 签名，先校验签名域、网络和作者公钥与 `admin_public_key` 一致，返回 `{"signature":<128 hex>,"public":<64 hex>}`；不组装提案、不返回私钥。

## 查看数据面与跨网状态

选中要排查的网络，打开“诊断 → 数据面与跨网”。页面只读，连接期间每 10 秒读取一次本机成员的 `node.status`，也可点击“刷新”。

“端点策略”或“中继策略”显示节点报告的 `requested`，包括自动选择（`auto`）、指定内核（`kernel`）和指定用户态（`userspace`）。未配置的角色不显示策略，缺少字段时显示“未报告”。自动选择回退到用户态时，策略下方显示原因和原始 `fallback_reason` 代码，含义见[自动选择数据面](member-daemon.md#自动选择数据面)。

“节点选择”显示实际使用的用户态、内核端点或内核中继，以及节点报告的内核角色活动状态。“内核绑定”显示内核返回的模式和激活状态。核对两者是否一致，端点模式还要看有效对端数是否大于零。若显示“内核查询失败”，请保留错误码，此时无法确认绑定状态。展开“内核计数器”可查看收发和丢包等累计值。

“跨网关系”逐条显示关系 ID、远端网络与根、关系状态、四类用途、材料、会话、路径、本机转发计数和缺失环节。关系状态与用途状态只说明治理批准和时效；材料显示本网成员凭据、对端访问凭据、目录/远端成员/候选；会话列出成员、关系、隐私会话；路径列出就绪路径、转发路由、活跃流和是否已为流选路。

已选路或本地转发计数不能单独证明目标应用已收到业务，`target_delivered` 没有远端回执时保持未知。排查时打开对应关系的缺失类别，按[跨网故障排查](peering.md#状态诊断与验证)核对签发服务、发现入口、访问规则、撤销水位和实际应用收发。Apiary 的“诊断 → 跨网管理”在同一页下方提供关系、发现、访问、中继和资源策略的治理草稿入口。

## 升级后注册已有网络

按上面的注册格式为实际运行的成员创建注册项，并核对其 NetworkID、socket 和签名密钥。注册本身不启动成员。
