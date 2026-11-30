# Bee Mesh

Bee 是一个用 Rust 实现的点对点 Mesh 网络，面向公网部署：成员在自建 TUN 上收发 IP 流量，用本机生成的密钥和管理员签发的票据加入网络；节点优先建立已认证的 UDP 直连，直连不可用时经已授权的中继转发，中继无法解密端到端业务数据。公网部署可以用 DHT 发现/公告、STUN 反射和网关端口映射（PCP／NAT-PMP／UPnP）打通 NAT。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/bee-node/` | 节点运行时：成员状态机、TUN 接入、连通性后端、Guest 服务与本地控制 |
| `crates/bee-cli/` | 命令行入口，构建出 `bee` 可执行文件 |
| `crates/bee-wire/` | DATA 与 CONTROL 报文编解码 |
| `crates/bee-core/` | 身份、Cookie 准入、握手、会话、逐跳认证、标签转发与传输策略 |
| `crates/bee-path/` | 路径安装、租约与路径选择 |
| `crates/bee-node/examples/` | 网络 fixture、打洞探测和单路径基准程序 |
| `crates/bee-cli/tests/` | CLI 行为、持久状态、恢复与进程级集成测试 |
| `scripts/harness/` | NAT、直连、中继、故障切换和观测工具 |
| `docs/` | 接入、运维、协议和开发文档 |

## 适用范围与限制

- 运输策略默认是 `DirectPolicy`：任何单播目标都可以配置，只受共享速率上限约束；带 `--policy FILE` 时改由受保护的主机策略文件收窄，报告为 `file`。两种模式都不放宽 Cookie／Noise／READY 和逐跳认证。
- 公网 DHT 发现与公告、端口映射都是成员配置里的显式开关，默认关闭。公告只在拿到本机真实映射观测后才发布，不会把映射答案当成可达性证明。
- 直连取决于两端的网络条件。对称 NAT、目标相关映射和运营商过滤等环境可能只能走中继；完成打洞探测也仍需通过身份认证和路径安装才会承载业务。
- 业务层是有限范围的 IP 桥接：TCP 走 Service 权限检查，UDP 与 ICMP 按节点 L3 权限授权。IPv4 仅接受无选项、未分片的基础头；IPv6 仅接受直接 TCP、UDP 或 ICMPv6，不遍历扩展头。这不是任意 IP 协议透传。
- 宿主 TUN 入口会修改本机接口和相关路由：需要 `/dev/net/tun`、`CAP_NET_ADMIN`，并以 root 启动，随后把协议子进程降权运行。
- 两端 wall clock 需要在约 1 秒内一致，否则会话证书校验会失败；运行期间不要手工改表。
- `DirectPolicy` 真的会执行它声明的边界，而不只是记录：绑定形状（拒绝 unspecified、multicast、IPv4 有限广播与端口 0）、直接 TCP 承载数量上限、以及字节/控制对象速率预算都在默认（无 permit）路径上生效。需要 allowlist 时用 `--policy FILE`，它只能收紧。
- `member.toml` 的 `limits` 有两个彼此独立的字段：`neighbors`（1..=64，邻居表规模）与 `max_connections`（1..=4096，运输策略的连接上限）。它们不互相派生，也不互为别名；`max_connections` 只影响 `DirectPolicy` 的连接上限。字节与控制对象速率不是 `member.toml` 的键：无 permit 时用 `DirectPolicy` 的默认 64 MiB/s 与 1024 次/秒，要改就用 `--policy FILE` 声明（上限 1 GiB/s 与 4096 次/秒）。

## 快速开始

需要 Linux 和 Rust 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p bee-cli --release --locked
target/release/bee --help
```

生产构建不包含 loopback 实验或 `fixture`。要在本机验证协议收发，可单独运行 `cargo run -p bee-cli --features lab --locked -- direct`；该场景只使用 loopback，不创建 TUN 接口，也不修改路由。提交前运行完整检查：

```bash
bash scripts/check.sh
```

最短的公网成员路径（单机先准备好三类材料，细节见[身份与成员票据](docs/node-provisioning.md)和[双节点快速开始](docs/two-member-quickstart.md)）：

```bash
bee identity-create /root/bee/authority.identity       # 管理员，只做一次
bee identity-create /srv/bee/identity                  # 本机设备身份
bee ticket-issue --authority /root/bee/authority.identity \
  --network <NetworkID> --subject <本机公钥> --out /srv/bee/device.ticket
bee network-profile --authority /root/bee/authority.identity \
  --bootstrap-public <对端公钥> --bootstrap-ticket /srv/bee/peer.ticket \
  --bind <本机公网地址>:47817 --endpoint <对端公网地址>:47817 \
  /srv/bee/network.toml
bee discovery /srv/bee/network.toml /srv/bee           # profile 声明了 dht_bootstrap 时
bee join --ticket /srv/bee/device.ticket --network /srv/bee/network.toml /srv/bee
sudo bee host-config /etc/bee/host.toml                # 宿主 TUN 配置，需要 root 与 bee 服务账户
sudo bee member-host /etc/bee/host.toml                # 需要 /dev/net/tun、CAP_NET_ADMIN 与 root
```

`join` 从 `<state-dir>/identity` 读设备身份，所以设备身份要正好放在这个位置；`member.toml` 只有 `bind`、`bootstraps`、`control_socket` 等字段，没有 `business_pid`／`business_inode`，因此它在 systemd／宿主入口下运行。要在协调器自建的 user/network namespace 里跑 `member-daemon`，还需按[双节点快速开始](docs/two-member-quickstart.md)补上业务命名空间的两个字段。

装到真实主机：`sudo bash scripts/install-bee.sh <已核验的 bee 二进制>`。这条命令只安装、不启动服务；完整路径与前置检查见[从干净发布材料到两台 Linux 已启动](docs/deployment.md)。

## 接入多台机器

1. 安装服务并准备宿主配置：[部署到一台 Linux 主机](docs/deployment.md)。
2. 在每台设备上生成身份，由管理员签发票据：[身份与成员票据](docs/node-provisioning.md)。
3. 配置并启动成员：[常驻成员与本地控制](docs/member-daemon.md)。需要普通宿主 TUN 时使用同一文档中的宿主入口。从两份票据到两个成员完成业务往返的最短路径和配置字段参考见[双节点快速开始](docs/two-member-quickstart.md)。
4. 配置 bootstrap、DHT、端口映射并确认实际承载路径：[自动发现、直连与中继](docs/member-connectivity.md)。
5. 只访问指定服务而不授予成员资格：[受限 Guest 运行时](docs/guest-runtime.md)。
6. 原身份的持久状态无法恢复：[使用新身份重新入网](docs/member-rejoin.md)。
7. 公网部署的端口、DNS、观测与升级：[运行、持久状态与恢复](docs/operations.md)。

## 文档

- [文档索引](docs/README.md)：按接入、运维、协议和开发任务组织。
- [部署与运维](docs/deployment.md)：从干净发布材料到两台 Linux 已启动、安装与升级、首启重试、地址变更、观测与卸载。
- [协议与兼容性](docs/protocol.md)：包格式、认证、路径与当前限制。
- [开发与测试](docs/development.md)：代码结构、检查命令、隔离测试与多机验证要求。
- [集成测试工具](scripts/harness/README.md)：在自有命名空间中运行 NAT、直连、中继和故障切换实验。

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留原许可证和版权声明。
