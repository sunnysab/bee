# Bee Mesh

Bee 是用 Rust 实现的点对点 Mesh 网络。成员通过身份、Authority 票据和治理授权建立连接；Linux host 模式通过 TUN 传送受支持的 IP 流量，userspace 模式不创建 TUN，也不投送业务 IP。成员可以直连或经授权的中继通信；跨网络访问需要双方网关配置 peering。Guest 只能访问获授权的 TCP 服务。

如果要让分处不同网络的设备互相访问，可以先在本机试用，再按[双机教程](docs/two-member-quickstart.md)部署。Rust 应用可以直接使用 [Bee SDK](docs/development.md#rust-应用接入)。**0.4.1 尚未发布**，请从源码构建；系统安装和升级见[打包说明](packaging/README.md)。

## 试用前须知

- 下面的本机演示适用于 Linux 普通用户，需要 Bash、Python 3、GNU Coreutils（`timeout`、`tail`、`realpath`）、可执行的 `bee` 和空闲的 UDP 回环端口 51820、51821；不需要 TUN 或管理员权限。它只检查两个成员的认证路径，不证明业务数据交付。
- 两台 Linux 主机之间传送业务需要 host 模式、`/dev/net/tun`、`CAP_NET_ADMIN`，以及可继承所需权限的 `ip`、`nft`。双方还需要可达的外层 UDP、可信身份材料、治理授权和不冲突的地址。NAT 穿越不保证成功，必要时需要获授权的中继。
- Bee 不透传任意 IP 协议；支持范围和授权见[成员配置](docs/member-daemon.md#ip-桥接范围)。Windows host 模式使用 Wintun，见 [Windows 前台成员](docs/member-daemon.md#windows-前台成员)。

## 本机双成员演示

在仓库根目录构建；仓库固定 Rust 1.100.0，参见 `rust-toolchain.toml`：

```bash
cargo build -p bee-cli --release --locked
./scripts/local-demo.sh ./target/release/bee
```

脚本在私有目录创建网络、两个身份和成员包，用 loopback UDP 启动两个 userspace 成员，并等待**双方分别出现通往指定对端的活动路径**。成功后显示双方路径并停止它创建的进程；失败时显示成员日志并停止进程。按 Ctrl+C 也会停止进程。脚本不配置 TUN、宿主路由或防火墙。

脚本输出保留材料的目录。它含管理员私钥、成员私钥和永久证书，仅供试用；不再需要时由创建者删除该目录。邀请票默认有效期为 1 小时，但包内永久证书不会随邀请过期，不能把材料交给不可信的人。

要在两台主机上完成签发、交付、运行、应用请求与响应以及停止，见[双成员快速开始](docs/two-member-quickstart.md)。路径建立、单端发送计数或本机就绪都不等于应用实际收到数据。

## 文档

通过 `bee --help` 和子命令的 `--help` 查看参数。

| 用途 | 文档 |
| --- | --- |
| 成员配置、运行与本地控制 | [成员配置](docs/member-daemon.md) |
| 两台主机入网和应用往返 | [双成员快速开始](docs/two-member-quickstart.md) |
| 身份、票据和成员包 | [身份与入网材料](docs/node-provisioning.md) |
| 发现、直连、中继与路径诊断 | [成员连通性](docs/member-connectivity.md) |
| 成员自检 | [成员自检](docs/doctor.md) |
| 跨网网关 | [跨网 peering](docs/peering.md) |
| 受限 Guest | [Guest 运行时](docs/guest-runtime.md) |
| 管理 socket | [管理 API](docs/management-api.md) |
| 状态和恢复 | [运行与恢复](docs/operations.md)、[成员重新入网](docs/member-rejoin.md) |
| 协议 | [协议行为](docs/protocol.md)、[协议编码](docs/protocol-encoding.md) |
| 桌面管理端 | [安装 Apiary](docs/apiary-install.md) |
| 开发和检查 | [开发与测试](docs/development.md) |

贡献流程见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题按 [SECURITY.md](SECURITY.md) 私下报告，行为准则见 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)，版本变更见 [CHANGELOG.md](CHANGELOG.md)。

## 许可

Copyright © Bee Mesh contributors。除另有声明外，Bee 自有代码按 [GNU GPL 第 3 版](LICENSE)（`GPL-3.0-only`）分发，不提供任何担保。

Linux 内核模块和与用户态共用的 [DATA 帧](crates/bee-dataplane/src/data.rs)、[重放窗口](crates/bee-dataplane/src/replay.rs) 实现采用 [GPL 第 2 版或更高版本](kernel-dco/LICENSE)（`GPL-2.0-or-later`）。第三方代码保留各自的许可证与版权声明。分发二进制时请同时提供[对应源码及构建说明](packaging/README.md)。
