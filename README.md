# Bee Mesh

Bee 是用 Rust 实现的点对点 Mesh 网络。Linux 成员经 TUN 交换 IP 流量，用本机生成的密钥与 Authority 签发的票据证明成员资格。成员优先使用已认证的直连；直连不可用时可经有权中继的成员转发，中继不能解密端到端业务数据。只需访问指定 TCP 服务时，可签发不具备成员资格的 Guest 授权。

直连取决于两端网络；DHT 与端口映射须显式启用，也不保证 NAT 穿越。Bee 不是任意 IP 协议透传：TCP、UDP 和 ICMP 支持的范围及授权条件见[成员配置](docs/member-daemon.md#ip-桥接范围)。宿主运行需要 Linux、`/dev/net/tun`、root 与 `CAP_NET_ADMIN`，协议子进程降权运行。

## 快速开始

需要 Linux 和 Rust 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p bee-cli --release --locked
target/release/bee --help
```
最短的离线入网流程如下。以下变量均为绝对路径，目录父级须已存在；`DEVICE` 为已有 0700 目录，`NET`、`PKG` 和 `PKG_NEW` 均不存在。`PUBLIC` 是设备执行 `bee identity create "$DEVICE/identity"` 输出的 `public`，通过可信渠道交给管理员。先在设备创建身份，管理员执行三条建网和签发命令：

```bash
bee network create --name two --cidr 10.95.0.0/24 "$NET"
bee network member add --network "$NET" --public "$PUBLIC" --out "$PKG"
bee network member refresh --network "$NET" --public "$PUBLIC" --out "$PKG_NEW"
```

将新包安全交付设备。设备入网需要身份和包；身份已在签发前创建，以下给出完整的两条设备准备命令，请勿重复创建已有身份：

```bash
bee identity create "$DEVICE/identity"  # 签发前执行一次
bee member join --package "$PKG_NEW" "$DEVICE"
```

按[双成员快速开始](docs/two-member-quickstart.md)配置 namespace、监听、对端票据和 bootstrap 后启动：

```bash
bee member run --mode daemon "$DEVICE/member.toml"
```

先签发的成员须在后续成员加入后重新 refresh 才能认识它们；单次 refresh 后新加入的成员不会自动出现在旧包中。两台 Linux 主机的安装和宿主模式见[部署指南](docs/deployment.md)。

## 命令入口

- `bee member run [--mode once|daemon|host] [--policy FILE] <config>` 启动成员，缺省为 `daemon`；同组用 `status`、`stop`、`show`、`stats`、`bench`、`connectivity` 查询或操作，用 `init`、`join`、`discovery`、`host-config`、`rejoin` 准备入网与运行。
- `bee guest run [--policy FILE] <config>` 和 `bee guest key-create <network-id> <path>` 用于受限 Guest；`bee identity create|show`、`bee ticket issue`、`bee network profile` 用于准备材料。
- `bee admin <组> <动作>` 管理本机节点与治理，包括本机连通性、成员票据、rejoin、请求查询、Guest、bench 与观测。用 `bee admin --help` 查命令组，参数与权限见[管理 API](docs/management-api.md)。安装和卸载由部署脚本负责。
- `bee tools control` 发送原始本机控制请求；`bee tools fixture` 和 `bee tools scenario [--json]` 只在测试构建提供。

## 管理界面

Apiary 是 bee 的桌面与移动管理端，Tauri 2 + React。它连本机的特权桥 `/run/apiary/apiary.sock`（由 `packaging/systemd/bee-apiary.socket` 创建），经桥访问 bee-node 的成员与 admin socket，不在界面进程里内嵌 bee 成员。

### 装包后使用

Arch Linux 上 `bee-apiary` 包装着 GUI、桥、socket 单元与启动器；`bee-cli` 提供
`bee` 账户与 `/run/bee/*.sock`。安装后需要三步人工操作：把用户加入 `apiary` 组、
生成 admin 密钥、启用 `bee-apiary.socket`。完整步骤、密钥格式、polkit 判定与排障见
[安装 Apiary](docs/apiary-install.md)。

```bash
sudo usermod -aG apiary "$USER"        # 重新登录后生效
sudo systemctl enable --now bee-apiary.socket
apiary                                  # 或从应用菜单启动
```

### 从源码开发

开发模式同样需要本机已启用桥，并让当前用户属于 `apiary` 组：

```bash
sudo systemctl enable --now bee-apiary.socket
cd apps/apiary
pnpm install
pnpm dev
```

安卓端用 `pnpm tauri android dev`，打包见[开发与测试](docs/development.md#android-apk)。

界面只管理本机节点：所有数据来自本机 socket，不代表远端状态，也不能替代远端观测。目前只提供 Linux 桌面与 Android 构建。

## 文档

| 我想做什么 | 从哪里开始 |
| --- | --- |
| 签发成员票据、生成入网 profile | [身份与入网材料](docs/node-provisioning.md) |
| 配置成员、宿主 TUN、Magic DNS 或本地控制 | [成员配置与运行](docs/member-daemon.md) |
| 配置 bootstrap、STUN、DHT 或网关映射，判断直连与中继 | [成员连通性](docs/member-connectivity.md) |
| 授权或运行受限访客 | [Guest 运行时](docs/guest-runtime.md) |
| 通过本地管理 socket 查询或管理节点 | [管理 API](docs/management-api.md) |
| 查容量和日志，备份、停机或恢复既有状态 | [运行与恢复](docs/operations.md) |
| 无法继续使用原身份，安全重新入网 | [以新身份重新入网](docs/member-rejoin.md) |
| 理解授权、会话、转发与治理 | [协议行为](docs/protocol.md)；具体字节格式见[协议编码](docs/protocol-encoding.md) |
| 修改代码、选择检查或搭建测试拓扑 | [开发与测试](docs/development.md)、[集成工具](scripts/harness/README.md) |
| 安装桌面管理端并配置密钥、组与桥 | [安装 Apiary](docs/apiary-install.md) |
| 开发桌面或安卓界面 | [管理界面](#管理界面)；构建见[开发与测试](docs/development.md) |

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留各自许可证与版权声明。
