# Bee Mesh

Bee 是用 Rust 实现的点对点 Mesh 网络。Linux 成员使用身份、Authority 票据和治理授权建立连接；host 模式通过 TUN 交换受支持的 IP 流量，userspace 模式不创建 TUN。成员可以使用直连或经授权的中继；跨网络连接使用双方网关的 peering。Guest 只获得指定 TCP 服务的受限访问权。

直连和 NAT 穿越取决于网络环境；DHT 与端口映射需要显式配置。Bee 不透传任意 IP 协议，支持范围和授权见[成员配置](docs/member-daemon.md#ip-桥接范围)。host 模式需要 Linux、`/dev/net/tun` 和 `CAP_NET_ADMIN`。

## 快速开始

需要 Rust/Cargo 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p bee-cli --release --locked
target/release/bee --help
```

[双成员快速开始](docs/two-member-quickstart.md)在本机创建两个 userspace 成员并检查连接，不需要 TUN 权限。两台 Linux 主机的业务通信见[部署指南](docs/deployment.md)。成员在前台运行，默认使用 host 模式；不需要内核接口时用 `bee member run --mode userspace <member.toml>`。停止使用本地控制 socket 或 SIGINT、SIGTERM。

## 命令与文档

使用 `bee --help` 和各子命令的 `--help` 查看参数。[成员自检](docs/doctor.md)检查运行中的成员监听、材料和连通性状态。

| 用途 | 文档 |
| --- | --- |
| 成员配置、运行与本地控制 | [成员配置](docs/member-daemon.md) |
| 成员自检 | [成员自检](docs/doctor.md) |
| 两个成员的入网与连接 | [双成员快速开始](docs/two-member-quickstart.md) |
| 两台 Linux 主机部署 | [部署指南](docs/deployment.md) |
| 跨网网关与 peering | [跨网 peering](docs/peering.md) |
| 身份与入网材料 | [身份与入网材料](docs/node-provisioning.md) |
| bootstrap、STUN、DHT 和路径诊断 | [成员连通性](docs/member-connectivity.md) |
| 受限 Guest | [Guest 运行时](docs/guest-runtime.md) |
| 管理 socket | [管理 API](docs/management-api.md) |
| 状态和恢复 | [运行与恢复](docs/operations.md) |
| 身份重新入网 | [成员重新入网](docs/member-rejoin.md) |
| 协议及编码 | [协议行为](docs/protocol.md)、[协议编码](docs/protocol-encoding.md) |
| 桌面管理端 | [安装 Apiary](docs/apiary-install.md) |
| 开发和检查 | [开发与测试](docs/development.md) |

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留各自许可证与版权声明。
