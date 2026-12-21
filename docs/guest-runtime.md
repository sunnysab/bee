# 受限 Guest 运行时

Guest 只取得具体 TCP 资源、目标成员、端口和单一方向的能力，不加入成员 Trust、Gossip、路径规划或治理，不转发普通成员数据，也不提供 Guest VIP 或任意三层路由。接入证据和逐帧授权见[协议行为](protocol.md#服务和-guest)。

## 启用成员侧入口

先按[成员配置](member-daemon.md)以 host 模式配置服务面。Member 可添加：

```toml
guest_bind = "127.0.0.1:47823"
```

省略即不监听，签发 Grant 也不会创建 listener。`guest_bind` 只接受字面 `IP:PORT`（不像成员 `bind` 那样接受接口名），因此这里的地址必须已经在本机存在；不带 `--policy FILE` 时只能绑定 loopback，其他精确监听 tuple 必须由受保护的主机策略显式允许，不能从策略存在推导授权。成员的 host 模式在其当前 network namespace 运行。Guest 自身的业务 namespace 要求见下方配置。

## 身份、授权与证明

```bash
bee guest key-create --json NETWORK_ID /absolute/private/guest.id
```

只交付公开密钥与 GuestID。一个 Guest 身份同时只允许一个当前 Grant，含 1–4 个唯一的 capability。管理员为每项资源和方向取得授权后签发，可用[本地管理 RPC](management-api.md#guest)操作。签发不会准备地址；受管 Guest 在目标成员上先为所选能力显式准备地址：

```bash
bee admin --admin-key /absolute/private/admin.id guest prepare-addresses --grant GRANT_ID --index 0
```

管理员需要全网 `ALLOCATE_ADDRESSES` 和该能力资源的精确 `MANAGE_ACL`；目标成员还须有两个地址族对应 Guest 地址池的分配权限。返回 `pending` 表示尚未就绪，返回 `active` 后可在管理 socket 上按相同 Grant 对象 ID 与能力索引导出公开证明包：

```bash
bee admin --admin-key /absolute/private/admin.id guest bundle --grant GRANT_ID --index 0 --output bundle.json
```

将 `bundle.json` 中的证明对象（`bee-guest-bundle-v1`）交给 Guest；不指定 `--output` 时加 `--json`，取 stdout 的 `bundle` 字段。此操作只读，不分配地址；未显式准备地址时不含 `guest_addresses`，只有管理员有全网 `ALLOCATE_ADDRESSES` 且已有 ACTIVE 地址对时才附带。证明包含所需签名、票据和策略祖先；通过可信渠道交付，不写标准日志。Guest 的网络和受信 Authority 必须独立配置，不信任证明包自报的根。

## 启动和查看

```bash
bee guest run [--policy FILE] [--json] <config>
```

配置是同 UID 的 0600 普通 TOML（≤64 KiB），不跟随符号链接。路径为绝对路径：

| 键 | 含义 |
| --- | --- |
| `identity_file`、`sequence_file` | 本地私钥与序号文件；`initialize` 只在首次建序号时为 `true`，之后 `false`，不补缺失日志 |
| `network`、`roots` | 独立核验的 NetworkID 与 Authority 公钥，分别使用 12 位和 64 位小写十六进制 |
| `business_pid`、`business_inode` | 本地存活业务 namespace keeper 的 PID 和 netns inode |
| `duration_seconds` | 一次性运行的服务期限，1–900 秒 |
| `capabilities` | 1–4 项，每项含 `endpoint`（指定 Member 的 Guest listener）和 `bundle`（导出 JSON 字段转换为 TOML 表，`format = "bee-guest-bundle-v1"`） |
| `capabilities[].local_service`、`capabilities[].backend` | 仅 Member→Guest 方向：Guest 本地显式服务 ID（16 字节小写十六进制）和 loopback 后端；端口等于签名的 TargetPort |
| `capabilities[].credential_pin` | 可选的目标 Member Ed25519 公钥，32 字节小写十六进制；其派生 NodeID 必须等于该能力的 `member`。配置后从目标成员拉取凭证续期 |
| `capabilities[].credential_source` | 使用主机策略的原生模式下，配置 `credential_pin` 时必填的凭证拉取本地 socket 地址；须为非零端口的精确地址，且不同于数据连接的 `source` |

访客事件默认输出文本。脚本读取 stdout 时使用 `--json`，每个事件占一行。输入格式与输出选项独立。

Guest stdin 接受逐行 JSON：`{"op":"status"}`、`{"op":"stop_cap","index":0}`、`{"op":"stop"}`。`status` 给出 `member4/member6`、`guest4/guest6` 和签名端口；Guest→Member 访问该 cap 的 Member leaf 与端口，Member→Guest 仅由授权 Member 连接对应 Guest leaf 与端口。反向需要 Guest 明确配置后端并创建 Consent；缺映射时不产生 Consent。`stop_cap` 只停对应项，不授予反向权利。该 stdin 行协议只属于 Guest 进程，独立于成员的版本化本地控制 RPC；Guest 在入口把命令解析为类型化命令，事件与状态由类型化记录在输出边界编码。

配置 `credential_pin` 后，同一 Grant 的凭证变化可就地更新；同 lineage 的后续 Grant 沿用额度，不因续期重置。Grant 撤销关闭对应能力，Guest 撤销关闭该身份的能力并退役 GuestID。拉取只由已准备好 ACTIVE 地址对的受管目标成员提供；协议见[Guest 凭证拉取](protocol-encoding.md#guest-凭证拉取)。

受管模式需为 Guest 配置可分配的 IPv4 与 IPv6 ULA 地址池；缺任一族时无法准备地址，不回退到普通成员地址。地址是已授权 capability 的专用事实，重启或重分配后应重新取得对应证明包，不复用失效 tuple。

## 限额与回收

每项能力独占地址对、路由、连接和额度；非持久 `bee-guest0` 只安装对应主机路由（MSS 1096），不改默认路由或防火墙。至多 32 个 pending/active 载体及 64 个活动 TCP tuple，仍受每 cap 的签名连接限额。双向 IP 字节（含 TCP 控制开销）在发送或交付前按 64 KiB 持久预留，重启不返还 credit。`guest.budget` 不能独立重建或回退，备份见[运行与恢复](operations.md#备份与恢复)。

撤销或结束先关闭 Label 和代理，再在拥有的 namespace 中精确清除该 cap 对应的 socket、路由和地址。关闭失败须检查 PID、入口和 namespace 内的残留；超时不证明已经停止。隔离内核验证入口见[集成工具](../scripts/harness/README.md)。
