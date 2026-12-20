# Bee Mesh

Bee 是用 Rust 实现的点对点 Mesh 网络。Linux 成员使用身份、Authority 票据和治理授权建立连接；host 模式通过 TUN 交换受支持的 IP 流量，userspace 模式不创建 TUN。成员可以使用直连或经授权的中继；跨网络连接使用双方网关的 peering。Guest 只获得指定 TCP 服务的受限访问权。

直连和 NAT 穿越取决于网络环境；DHT 与端口映射需要显式配置。Bee 不透传任意 IP 协议，支持范围和授权见[成员配置](docs/member-daemon.md#ip-桥接范围)。Linux 的 host 模式需要 `/dev/net/tun` 和 `CAP_NET_ADMIN`；Windows 的 host 模式使用 Wintun，见 [Windows 前台成员](docs/member-daemon.md#windows-前台成员)。

## 快速开始

需要 Rust/Cargo 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p bee-cli --release --locked
target/release/bee --help
```

### 用成员包加入并启动

在 Linux 上用普通用户操作。假设当前目录下的 `device` 归当前用户所有，权限为 `0700`，已有本机生成的 `identity`，管理员为该身份签发的成员包放在 `package`。没有成员包时，可以直接试用下方的本机双成员示例。

下面的命令在本机回环地址上试运行单个成员，不需要 TUN 权限。请确保 UDP 端口 51820 可用。

```bash
set -euo pipefail
BEE="$PWD/target/release/bee"
DEVICE="$PWD/device"
"$BEE" member join --package "$PWD/package" --bind 127.0.0.1:51820 --local-socket "$DEVICE"
"$BEE" member run --mode userspace "$DEVICE"
```

入网成功后，输出的 `member_config` 是配置文件的实际路径。成员包入网不会覆盖已有配置、票据或状态目录。启动时传入成员目录的绝对路径只读取其中的 `member.toml`。用 `--config-output` 自定义位置时，启动直接传配置文件路径。再次启动只需执行 `member run`。

成员在前台运行，按 Ctrl+C 停止。另开终端在仓库根目录执行 `target/release/bee member status --socket "$PWD/device/member.sock" --json` 查看状态。`--local-socket` 把控制套接字放在成员目录，省略时使用 `/run/bee/<实例名>/member.sock`，实例名默认为网络 ID。省略 `--mode` 会使用需要 TUN 权限的 host 模式。

### 本机双成员互连

在 Linux 上从仓库根目录执行，需要上面构建的 `bee`、Bash、Python 3 和空闲的 UDP 端口 51820、51821。示例在私有临时目录中创建管理员私钥、成员私钥和永久证书，仅供本机试用。添加对端后刷新本机成员包，让双方都拿到完整的治理状态。

```bash
set -euo pipefail
BEE="$PWD/target/release/bee"
mkdir -p .tmp
LAB=$(mktemp -d "$PWD/.tmp/bee.XXXXXX")
mkdir -m 700 "$LAB/local" "$LAB/peer"
"$BEE" network create --name demo --cidr 10.95.0.0/24 "$LAB/net"
for member in local peer; do
  public=$("$BEE" identity create --json "$LAB/$member/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
  "$BEE" network member add --network "$LAB/net" --public "$public" --out "$LAB/$member-package"
done
local_key=$("$BEE" identity show --json "$LAB/local/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
"$BEE" network member refresh --network "$LAB/net" --public "$local_key" --out "$LAB/refreshed"
"$BEE" member join --package "$LAB/refreshed" --bind 127.0.0.1:51820 \
  --bootstrap "$LAB/peer-package/member.tckt" 127.0.0.1:51821 --local-socket "$LAB/local"
"$BEE" member join --package "$LAB/peer-package" --bind 127.0.0.1:51821 \
  --bootstrap "$LAB/refreshed/member.tckt" 127.0.0.1:51820 --local-socket "$LAB/peer"
"$BEE" member run --mode userspace "$LAB/local" >"$LAB/local/log" 2>&1 & local_pid=$!
"$BEE" member run --mode userspace "$LAB/peer" >"$LAB/peer/log" 2>&1 & peer_pid=$!
```

等两个成员启动后，在同一终端查看对端路径并停止进程。若启动失败，查看各自目录中的 `log`。

```bash
"$BEE" member show --socket "$LAB/local/member.sock"
"$BEE" member show --socket "$LAB/peer/member.sock"
"$BEE" member stop --socket "$LAB/local/member.sock"
"$BEE" member stop --socket "$LAB/peer/member.sock"
wait "$local_pid" "$peer_pid"
```

userspace 模式不投送业务 IP 流量。两台 Linux 主机的业务通信见[两台 Linux 主机（host 模式）](docs/two-member-quickstart.md#两台-linux-主机host-模式)。

## 命令与文档

使用 `bee --help` 和各子命令的 `--help` 查看参数。[成员自检](docs/doctor.md)检查运行中的成员监听、材料和连通性状态。

| 用途 | 文档 |
| --- | --- |
| 成员配置、运行与本地控制 | [成员配置](docs/member-daemon.md) |
| 成员自检 | [成员自检](docs/doctor.md) |
| 两个成员的入网、连接与 host 模式部署 | [双成员快速开始](docs/two-member-quickstart.md) |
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

## 参与开发

贡献流程与本地检查见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题按 [SECURITY.md](SECURITY.md) 私下报告，项目行为准则见 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)，版本变更见 [CHANGELOG.md](CHANGELOG.md)。

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留各自许可证与版权声明。
