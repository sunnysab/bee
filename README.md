# Bee Mesh

Bee 用 Rust 实现了一个点对点虚拟网络。你可以给家里的服务器、办公室的工作站和随身的笔记本分配固定的内网地址，通过这些地址访问 SSH、HTTP 等服务。设备换了接入网络，应用仍然使用原来的 Bee 地址。

[下载 Bee](https://github.com/sunnysab/bee/releases/latest) · [连接两台 Linux 主机](docs/two-member-quickstart.md) · [Rust SDK](docs/development.md#rust-应用接入) · [变更记录](CHANGELOG.md)

## 连接方式

- **设备之间直连。** 成员相互认证后优先使用直连路径。可以配置已知地址，也可以启用 [DHT 发现](docs/public-dht.md)。NAT 穿越无法保证成功，直连不可用时可配置[授权中继](docs/member-connectivity.md)。
- **连接两个网络。** 通过 [Peering](docs/peering.md) 让两个独立管理的网络互访。双方分别提交网络关系和访问规则，普通成员按授权自动发现、申请材料并选择路径，不必把所有设备并入同一个网络。
- **只开放受限访问。** 访客可以使用 [Guest](docs/guest-runtime.md) 的旧 TCP 服务能力，也可以作为节点级 L3 终点按精确目标、端口和方向访问，无需分配完整的成员权限；旧服务 Grant 不等同于 L3 授权。

## 安装

从 [GitHub Releases](https://github.com/sunnysab/bee/releases/latest) 下载与你的系统和处理器匹配的文件。下面的安装命令假定下载目录中只有这一个软件包。

| 平台 | 下载文件 | 安装方式 |
| --- | --- | --- |
| Debian / Ubuntu | `bee_*.deb` | 在下载目录运行 `sudo apt install ./bee_*.deb` |
| Arch Linux | `bee-cli-*.pkg.tar.zst` | 在下载目录运行 `sudo pacman -U ./bee-cli-*.pkg.tar.zst` |
| Linux ARM64 | `bee-aarch64-unknown-linux-musl.tar.gz` | 解压后直接运行 `./bee` |
| Windows x64 | `bee-cli-windows-x64-setup.exe` | 运行安装程序，在安装目录使用 `bee.exe` |

Linux 软件包提供 `bee` 命令和 systemd 服务模板。安装后运行 `bee version` 查看版本，运行 `bee --help` 查看命令。Windows 安装程序不修改 `PATH`，网络接口需要单独准备 Wintun；管理员可用 `bee service install` 按网络实例注册服务，见 [Windows 服务](docs/member-daemon.md#windows-服务)。

## 本机双成员演示

在 Linux 上用普通用户运行以下命令。需要 Git、Bash、Python 3、GNU Coreutils，以及可用的 UDP 回环端口 51820 和 51821。

```bash
git clone https://github.com/sunnysab/bee.git
cd bee
./scripts/local-demo.sh "$(command -v bee)"
```

如果没有安装 `bee`，可以在仓库根目录用 [Rust 工具链](docs/development.md) 构建并运行：

```bash
cargo build --release --locked -p bee-cli
./scripts/local-demo.sh ./target/release/bee
```

脚本在本机创建一个网络，启动两个成员。看到双方都列出通往对端的活动路径，就说明身份认证和路径建立成功。脚本随后停止两个进程。若启动失败，请检查端口占用和脚本打印的日志。演示目录包含私钥和证书，试用结束后请删除，不要分享。

## 让应用通过 Bee 通信

本机演示使用 `userspace` 模式，不创建网卡，也不转发应用流量。要让两台机器上的应用互访，请使用 `host` 模式。

[双机教程](docs/two-member-quickstart.md) 从签发成员包开始，分别在两台 Linux 主机上创建 TUN 接口，最后通过 Bee 地址发起 HTTP 请求并验证响应。需要双方外层 UDP 可达、`/dev/net/tun` 和网络管理权限。可转发的协议及限制见 [IP 桥接范围](docs/member-daemon.md#ip-桥接范围)。

## 文档

| 要做的事 | 入口 |
| --- | --- |
| 创建网络、加入设备 | [身份与入网材料](docs/node-provisioning.md) · [成员配置](docs/member-daemon.md) |
| 部署、升级和恢复 | [软件包与系统服务](packaging/README.md) · [运维](docs/operations.md) · [重新入网](docs/member-rejoin.md) |
| 排查连接问题 | [成员自检](docs/doctor.md) · [路径与连通性](docs/member-connectivity.md) |
| 管理网络 | [管理 API](docs/management-api.md) · [Apiary 桌面端](docs/apiary-install.md) |
| 开发和集成 | [SDK 与构建](docs/development.md) · [协议](docs/protocol.md) · [编码格式](docs/protocol-encoding.md) |

## 参与项目

提交改动前请阅读[贡献指南](CONTRIBUTING.md)和[行为准则](CODE_OF_CONDUCT.md)。发现安全问题时，请按[安全策略](SECURITY.md)私下报告。

## 许可

Bee 自有代码采用 [GNU GPL 第 3 版](LICENSE)（`GPL-3.0-only`）。Linux 内核模块及共用的 [DATA 帧](crates/bee-dataplane/src/data.rs)和[重放窗口](crates/bee-dataplane/src/replay.rs)实现采用 [GPL 第 2 版或更高版本](kernel-dco/LICENSE)。第三方组件保留各自的许可证和版权声明，详见[分发说明](packaging/README.md#许可和对应源码)。
