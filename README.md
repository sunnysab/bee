# Bee Mesh

Bee 是一个用 Rust 实现的实验性 Mesh 网络。成员在本机 TUN 上收发 IP 流量，用本地生成的密钥和管理员签发的票据加入网络。节点优先建立已认证的 UDP 直连；直连不可用时，可以经获授权的私有中继转发。中继不能解密端到端业务数据。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/bee-node/` | 节点运行时：成员状态机、TUN 接入、Guest 服务与本地控制 |
| `crates/bee-cli/` | 命令行入口，构建出 `bee` 可执行文件 |
| `crates/bee-wire/` | DATA 与 CONTROL 报文编解码 |
| `crates/bee-core/` | 身份、Cookie 准入、握手、会话、逐跳认证和标签转发 |
| `crates/bee-path/` | 路径安装、租约与路径选择 |
| `examples/` | 网络 fixture、打洞探测和单路径基准程序 |
| `tests/` | CLI 行为、持久状态、恢复与进程级集成测试 |
| `scripts/harness/` | NAT、直连、中继、故障切换和观测工具 |
| `docs/` | 接入、运维、协议和开发文档 |

## 适用范围与限制

- 面向受控网络，不用于生产 VPN，也不部署公网 Relay 或对外服务。
- 直连取决于两端的网络条件。对称 NAT、目标相关映射和运营商过滤等环境可能只能走中继；完成打洞探测也仍需通过身份认证和路径安装才会承载业务。
- 业务层是有限范围的 IP 桥接：TCP 走 Service 权限检查，UDP 与 ICMP 按节点 L3 权限授权。IPv4 仅接受无选项、未分片的基础头；IPv6 仅接受直接 TCP、UDP 或 ICMPv6，不遍历扩展头。这不是任意 IP 协议透传。
- 宿主 TUN 入口会修改本机接口和相关路由，需要 root 启动，随后把协议子进程降权运行。
- 原生网络入口只在有效的许可文件与设备绑定下运行；Guest 的承载通道目前只接受 loopback TCP。

## 快速开始

需要 Linux 和 Rust 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p bee-cli --locked
target/debug/bee --help
target/debug/bee direct
```

`direct` 在本机 loopback 上运行，不创建 TUN 接口，也不修改路由。提交前运行完整检查：

```bash
bash scripts/check.sh
```

装到真实主机：`sudo bash scripts/install-bee.sh <已核验的 bee 二进制>`。这条命令只安装、不启动服务；完整路径与前置检查见[从干净发布材料到两台 Linux 已启动](docs/deployment.md)。

## 接入多台机器

1. 安装服务并准备宿主配置：[部署到一台 Linux 主机](docs/deployment.md)。
2. 在每台设备上生成身份，由管理员签发票据：[身份与成员票据](docs/node-provisioning.md)。
3. 配置并启动成员：[常驻成员与本地控制](docs/member-daemon.md)。需要普通宿主 TUN 时使用同一文档中的宿主入口。从两份票据到两个成员完成业务往返的最短路径和配置字段参考见[双节点快速开始](docs/two-member-quickstart.md)。
4. 配置 bootstrap 并确认实际承载路径：[自动发现、直连与中继](docs/member-connectivity.md)。
5. 只访问指定服务而不授予成员资格：[受限 Guest 运行时](docs/guest-runtime.md)。
6. 原身份的持久状态无法恢复：[使用新身份重新入网](docs/member-rejoin.md)。

## 文档

- [文档索引](docs/README.md)：按接入、运维、协议和开发任务组织。
- [部署与运维](docs/deployment.md)：从干净发布材料到两台 Linux 已启动、安装与升级、首启重试、地址变更、观测与卸载。
- [协议与兼容性](docs/protocol.md)：包格式、认证、路径与当前限制。
- [开发与测试](docs/development.md)：代码结构、检查命令、隔离测试与多机验证要求。
- [集成测试工具](scripts/harness/README.md)：在自有命名空间中运行 NAT、直连、中继和故障切换实验。

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留原许可证和版权声明。
