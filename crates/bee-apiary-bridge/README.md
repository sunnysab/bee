# bee-apiary-bridge

按需拉起的 bee 管理 API 特权桥。桌面 GUI 以登录用户运行，而 bee 的 control socket
要求同 UID：`/run/bee` 是 0700、socket 是 0600，服务端还比对 `peer_cred().uid()`，
而 `bee.service` 以 `User=bee` 运行。桥由 systemd socket 单元按需拉起单个进程、以
`bee` 身份运行，在同一进程内并发服务所有客户端连接，并按请求选择注册表中的网络，
把 GUI 的请求转给对应 bee 的成员/admin socket。

- 按需启动、单进程：socket 保持监听，首个连接拉起桥进程；进程内并发服务所有连接。
- 每个连接在客户端断开或 30 秒没有新请求后关闭；最后一个连接结束后进程正常退出。
- 不接信号托管、不写日志文件：诊断信息只走 stderr（由 journal 收集）。
- 不生成密钥：密钥的生成与配置属于安装流程；缺失时 `apiary.health` 报
  `signer_ready: false`，写操作返回 `SIGNER_UNAVAILABLE`。
- 不实现未知方法透传：方法必须先出现在 `src/policy.rs` 的白名单里。

## 文件

| 文件 | 作用 |
| --- | --- |
| `packaging/systemd/bee-apiary.socket` | 监听 `/run/apiary/apiary.sock`，0660 `bee:apiary`，`Accept=no` |
| `packaging/systemd/bee-apiary.service` | 单实例桥，`User=bee`，从 fd 3 接管监听套接字并并发服务所有连接 |
| `packaging/sysusers/apiary.conf` | 创建 `apiary` 组并把 `bee` 加进去 |
| `packaging/tmpfiles/bee-apiary.conf` | 以 `root:apiary 0750` 创建 `/run/apiary` |

## 安装

需要先安装 bee 本体（`bee.service`、`bee` 账户）。然后：

```sh
# 1. 二进制
sudo install -D -m0755 target/release/bee-apiary-bridge \
  /usr/local/libexec/bee/bee-apiary-bridge

# 2. 组与目录
sudo install -m0644 packaging/sysusers/apiary.conf /usr/lib/sysusers.d/
sudo install -m0644 packaging/tmpfiles/bee-apiary.conf /usr/lib/tmpfiles.d/
sudo systemd-sysusers
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/bee-apiary.conf

# 3. socket 单元与服务单元
sudo install -m0644 packaging/systemd/bee-apiary.socket \
  packaging/systemd/bee-apiary.service /usr/lib/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bee-apiary.socket
```

GUI 用户必须加入 `apiary` 组，重新登录后生效：

```sh
sudo usermod -aG apiary "$USER"
```

`systemd-sysusers` 会把 `bee` 设为 `apiary` 的成员以访问桥的 socket 目录；不要手工把 `bee` 移出该组。

## 生成 admin 密钥

桥只读取密钥，不创建也不轮换。用 bee 自己的身份工具生成独立的 Ed25519 身份：

```sh
sudo install -d -o bee -g bee -m0700 /var/lib/bee/apiary
sudo -u bee bee identity create /var/lib/bee/apiary/admin.key
sudo -u bee bee identity show /var/lib/bee/apiary/admin.key   # 取 "public"
```

文件是 `bee identity create` 的 132 字节私有身份格式（`KEYS` + Ed25519 种子 +
Noise 密钥 + 摘要），权限必须是 `0600` 或更严、属主是 `bee`；桥也接受 32 字节裸
Ed25519 种子文件。桥只使用其中的 Ed25519 种子，Noise 字段不参与管理签名。

把公钥写进 bee 的成员配置 `/etc/bee/member/member.toml`：

```toml
admin_socket = "/run/bee/office/admin.sock"
admin_public_key = "<上一步的 public>"
# 可选：允许 node.stop（停止节点）。不开启时 bee 会拒绝该请求。
admin_local_operator = true
```

然后 `sudo systemctl restart bee.service`，并在该网络注册项中设置 `signer_file = "/var/lib/bee/apiary/admin.key"`。密钥缺失、未指定或权限不安全时桥照常启动，但写操作会得到 `SIGNER_UNAVAILABLE`，`apiary.health` 给出 `signer_state`（`missing` / `permissions` / `checksum` / …）。

## 从 GUI 使用

连 `/run/apiary/apiary.sock`，逐行发送 JSON-RPC v1，方法与 bee 一致：

```sh
printf '%s\n' '{"v":1,"id":"1","method":"apiary.health","params":{}}' |
  socat - UNIX-CONNECT:/run/apiary/apiary.sock
```

多网络部署与注册表权限见[部署指南](../../docs/deployment.md#多网络与共存)。`apiary.upstreams` 枚举网络（包括禁用项）并报告逐项注册错误；请求可在原有 JSON-RPC 信封中增加 `upstreamId`，也可用 `idempotencyKey` 指定幂等键。多个实例启用时必须指定 `upstreamId`。注册表缺失时枚举为空；没有启用项时其余请求返回 `NO_UPSTREAM`。升级时必须[注册已有网络](../../docs/apiary-install.md#升级后注册已有网络)。

`apiary.upstreams` 同时返回 `bridge` 身份信息（版本、PID、socket 和空闲期限）。桌面端 `apiary_info` 读取同一次枚举，将 `upstreams` 与注册表逐项 `errors` 原样返回给界面。注册表错误与已加载上游的探测错误分别报告。

成员 socket 的 `node.status.network_id` 必须与所选注册项一致；不一致时请求拒绝，`apiary.upstreams` 将成员状态标为 `unreachable` 并在 `memberError` 给出原因，`apiary.health` 在 `bee.member_error` 给出原因。桥按成员 socket 和存活的成员进程缓存已核验身份，多个连接共享同一缓存，不能安全取得进程句柄时逐次核验。

`apiary.health` 返回桥版本、两个 bee socket 的可达性与密钥状态，例如：

```json
{"v":1,"id":"1","result":{
  "bridge":{"version":"0.1.0","pid":812,"socket":"/run/apiary/apiary.sock","idle_seconds":30},
  "upstreamId":"office","networkId":"<network-id>",
  "bee":{"member_socket":"/run/bee/office/member.sock","member_reachable":true,"member_error":null,
         "admin_socket":"/run/bee/office/admin.sock","admin_reachable":true},
  "signer_ready":true,"signer_path":"/var/lib/bee/apiary/admin.key","signer_state":"ready"
}}
```

桥不管理已注册网络的 systemd 生命周期；`apiary.node.start` 和 `apiary.node.lifecycle` 返回 `UNSUPPORTED`。现有 `bee.service` 仍可由管理员直接管理。

`apiary.sign_op {signing_input_base64}` 用同一把 admin 私钥对治理 op 的签名输入做
裸 Ed25519 签名，返回 `{"signature":<128 hex>,"public":<64 hex>}`。输入就是
`management.prepare_op` 的 `signing_input_base64`（`OP_SIGN_DOMAIN ‖ body`，域已由
服务端拼好）。桥在落签前校验签名域和提案的规范编码，并核对提案的网络和作者
公钥与选定网络及其 `admin_public_key` 一致。输入须为标准 base64；`MAX_OP`
限制的是含 64 字节签名的完整提案（800 字节）。密钥未就绪时返回
`SIGNER_UNAVAILABLE`。桥不组装提案、不验证 `prepare_token`、不返回私钥；节点
在接收提案时判断治理权限。

## 方法白名单

只读方法分两档：成员 socket 免认证受理的 6 个只读方法直通（`Route::Member`），其余
只读方法经 admin socket 签名（`Route::AdminRead`）。写方法必须显式列在
`ADMIN_WRITES` 里（`Route::AdminWrite`），否则一律 `UNSUPPORTED`：

- 直通：`node.status`、`connectivity.status`、`management.head`、
  `management.op_status`、`members.get`、`acl.evaluate`。
- admin 只读：`config.get`、`config.reload_status`、`config.validate`、
  `management.capabilities`、`management.commits`、
  `management.connectivity_policies`、`management.wait_commit`、`members.list`、
  `acl.rules`、`ipam.*`、`observability.*`、`audit.list`、`services.definition_template`、
  `services.list`、`services.candidates`、`requests.get`、`network.export`、`proxy.status`、
  `exposure.status`、`guest.status`、`guest.grant_status`、`tickets.inspect`。
- 桥本地：`apiary.upstreams`、`apiary.health`、`apiary.sign_op`。
- 允许的写：`node.stop`、`node.disconnect`、`config.reload`、
  `management.prepare_op`、`management.submit_op`、`members.add`、
  `members.remove`、`services.definition_put`、`services.instance_put`、
  `services.policy_put`、`services.withdraw`、`tickets.issue`、`tickets.revoke`。

`events.subscribe` 这类流式方法、设备重入（`rejoin.*`、`tickets.admit`）、访客与暴露类
写操作不在白名单里；它们要么不适合一行一响应的协议，要么要求 `admin.local_operator`
（本机 root 流程）。新增方法只需改 `src/policy.rs` 的一行，并同步本节。

票据签发与撤销为什么在写名单里：bee 的 `authorize()` 对
`tickets.inspect | tickets.issue | tickets.revoke` 只要求 `MANAGE_MEMBERS`，与成员增删
同一档，没有 `local_operator` 门控；票据有效期硬性 ≤ 3600 秒，`authority_ref` 必须是
本机 `[admin_authority].signer_file` 对应的公钥，签发只写入本机签发账本，不改变准入
floor，也不新增对外监听。两者都要求幂等键（`audit::Method::parse` 返回 `Some`），缺少
时服务端回 `INVALID_ARGUMENT`，所以调用方必须带 `idempotency_key`。

方法名一致不代表参数集一致：bee 的成员 socket 拒绝匿名调用者携带
`management.head` 的 `author_public` 与 `capability_proof`，桥在转发前本地回
`INVALID_ARGUMENT`（消息写明"成员 socket 不接受该参数，请改用需要签名的读取"），
不会把这个必然失败的请求送出去。约束表在 `MEMBER_FORBIDDEN_PARAMS`。

三档名单与 `crates/bee-node/src/service/mgmt_api.rs` 的对照结论见 `src/policy.rs`
的模块文档：6 个直通方法与 `admin.is_none()` 分支完全一致，`AdminRead`/`AdminWrite`
里的方法都需要 admin 签名，`node.stop`（要求 `admin_local_operator`）只在写档，
`events.subscribe` 不在任何名单里。

## 生命周期

桥不管理 systemd 单元。`node.stop` 仍由已选注册网络的成员处理；启动和单元状态由管理员直接管理。

## 构建与测试

```sh
cargo test -p bee-apiary-bridge --locked
cargo clippy -p bee-apiary-bridge --all-targets --locked -- -D warnings
cargo build -p bee-apiary-bridge --release --locked
```

测试覆盖桥信封、注册选择、socket 帧与签名；固定签名向量来自 `crates/bee-apiary-core/tests/auth.rs`。
