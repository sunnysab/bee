# 双成员快速开始

本文先提供一台 Linux 主机上的普通用户路径演示，再给出两台 Linux 主机上从创网到应用请求和响应的完整步骤。本机演示不需要管理员权限；双机 host 模式会创建 TUN、地址和路由，须先取得两台主机的网络管理授权。

## 一台主机：验证认证路径

在仓库根目录构建并运行：

```bash
cargo build -p bee-cli --release --locked
./scripts/local-demo.sh ./target/release/bee
```

需要仓库指定的 Rust 1.100.0、Bash、Python 3、GNU Coreutils（`timeout`、`tail`、`realpath`） 和空闲的 loopback UDP 端口 51820、51821。脚本也接受其他已构建的 `bee` 可执行文件路径。它创建两个独立身份与成员包，刷新先签发的包，启动两个 userspace 成员，最多等待 60 秒，直到双方分别报告到指定对端的活动路径；退出前停止自己启动的成员。启动失败或超时会输出日志；Ctrl+C 也会停止成员。

输出的私有目录含管理员私钥、成员私钥和永久证书，须妥善保护，用完由创建者删除。邀请票默认 1 小时过期，但包中永久证书不会随之失效。userspace 不创建 TUN，也不投送业务 IP；此演示只验证认证路径，不验证应用收发。

## 两台 Linux 主机（host 模式）

### 前提与规划

以下示例由管理员、主机 A 和主机 B 三个角色操作；管理员可以是独立主机。先确认：

- A、B 均为 Linux，已部署与各自架构兼容的 `bee` 到 `/usr/local/bin/bee`，并有 Python 3、`ip`、`nft` 和 `/dev/net/tun`。构建方法为 `cargo build -p bee-cli --release --locked`；仓库固定 Rust 1.100.0。
- 主机操作者可以使用 `sudo`。示例把身份、配置和成员进程都交给 root，`ip`、`nft` 子进程也继承网络管理权限。仅给 Bee 文件设置 capability 不足以保证子进程具有权限。
- 双方 UDP 51820 在外层网络上可达，时钟同步，且宿主防火墙允许经 Bee 接口的示例 TCP 18080。先按实际环境取得授权并配置；本文不自动修改防火墙。若直连受 NAT 或网络过滤阻碍，需排查或配置[获授权中继](member-connectivity.md)。
- 示例成员池 `172.29.0.0/24`、地址 `172.29.0.1`、`172.29.0.2` 不与两台主机现有网络、路由和其他 Bee 实例冲突。外层地址不能是 Bee 业务地址。若冲突，请统一替换下文中的网段和地址。
- 管理员可通过 SSH 访问 A、B 的普通账户，SSH 别名分别为 `bee-a`、`bee-b`。SSH 只用于交付材料，不承载 Bee 业务。两台主机上的 `~/bee-incoming` 和 `/var/lib/bee-demo` 必须不存在；不要覆盖已有部署。

下文用 `A_OUTER` 和 `B_OUTER` 表示各主机实际本地 IPv4 地址及 UDP 端口；用 `A_ENDPOINT` 和 `B_ENDPOINT` 表示对方实际可达的外层地址及端口。在同一局域网直连时，各自的 endpoint 通常与对应的 OUTER 相同；经过 NAT 时外部地址可能不同。不能直接使用文档保留地址作为实际 endpoint。

### 准备并接入两台设备

本例使用固定 bootstrap；动态地址发现需要额外的发现密钥、种子和治理授权，见[用公共 DHT 发现动态公网地址](public-dht.md)。

#### 1. 各主机创建身份

分别在 A、B 的 root shell 中执行（`sudo -s` 进入、`exit` 退出）：

```bash
sudo -s
umask 077
mkdir -m 700 /var/lib/bee-demo
/usr/local/bin/bee identity create --json /var/lib/bee-demo/identity
exit
```

通过可信渠道将各自输出的 `public` 交给管理员，记录 A、B 对应关系。身份私钥留在各自主机，不要复制或发送。保留输出中的 `node`，供核对身份。

#### 2. 管理员创建网络并签发

在管理员主机的普通用户 shell 中，先将下列两个值替换为上一步取得的公钥，然后执行。运行目录须可写，`mktemp` 创建独立的私有目录；请记录输出的路径。

```bash
set -euo pipefail
umask 077
BEE=/usr/local/bin/bee
A_PUBLIC='替换为 A 的 public'
B_PUBLIC='替换为 B 的 public'
LAB=$(mktemp -d "$PWD/bee-admin.XXXXXX")
echo "管理员材料：$LAB"
"$BEE" network create --json --name two --cidr 172.29.0.0/24 "$LAB/net"
"$BEE" network member add --network "$LAB/net" --public "$A_PUBLIC" \
  --address 172.29.0.1 --out "$LAB/pkg-a"
"$BEE" network member add --network "$LAB/net" --public "$B_PUBLIC" \
  --address 172.29.0.2 --out "$LAB/pkg-b"
"$BEE" network member refresh --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a-current"
```

A 的包在 B 加入后刷新，使两份包都包含双方的治理状态。命令输出目录必须不存在。管理员须保管 `$LAB/net/authority.identity`，并通过独立可信渠道向两端提供 `network create --json` 输出的 `network` 和 `authority_public`，供入网时核对。成员包包含限时邀请票和永久成员证书；邀请过期不会使永久证书失效，旧包也必须保护或销毁。有关凭据、撤销和有效期的限制见[身份与入网材料](node-provisioning.md)。

#### 3. 交付成员包和对端票据

以下命令在管理员同一 shell 中执行。先确认 SSH 主机身份及接收账户，且远端 `~/bee-incoming` 不存在；如果中途失败，不要盲目覆盖残留目录。每端只接收自己的成员包和对端的公开成员票据，不发送另一端的身份私钥或管理员私钥。

```bash
ssh bee-a 'umask 077; mkdir -m 700 ~/bee-incoming'
ssh bee-b 'umask 077; mkdir -m 700 ~/bee-incoming'
scp -r "$LAB/pkg-a-current" bee-a:bee-incoming/package
scp "$LAB/pkg-b/member.tckt" bee-a:bee-incoming/peer.tckt
scp -r "$LAB/pkg-b" bee-b:bee-incoming/package
scp "$LAB/pkg-a-current/member.tckt" bee-b:bee-incoming/peer.tckt
```

在 A、B 各自以接收账户运行以下命令，再进入 root shell。`INCOMING` 展开为该账户的绝对路径；不要用其他用户可写的目录作为交付入口。

```bash
INCOMING="$HOME/bee-incoming"
printf '%s\n' "$INCOMING"
sudo -s
# 将下面路径替换为接收账户打印的 $INCOMING，例如 /home/alice/bee-incoming。
INCOMING=/home/接收账户/bee-incoming
install -d -m 700 /var/lib/bee-demo/package
for f in invite.tckt member.tckt governance.snap network.toml member.toml.template; do
  install -m 600 "$INCOMING/package/$f" "/var/lib/bee-demo/package/$f"
done
install -m 600 "$INCOMING/peer.tckt" /var/lib/bee-demo/peer.tckt
```

后续各端命令都在这个 root shell 中执行。各端查看 `/var/lib/bee-demo/package/member.toml.template` 中的 `root`，与独立渠道取得的 Authority 公钥比较；入网后还要核对输出的网络 ID 和节点。不要只依赖与包一起传来的声明。包导入后可在确认备份和接收目录归属后删除传输副本；管理员也应按凭据策略处理旧包。

#### 4. 各端入网并配置 TUN

在 A 的 root shell 填入实际地址后执行：

```bash
A_OUTER='替换为 A 本机外层 IPv4:51820'
B_ENDPOINT='替换为从 A 可达的 B 外层 IPv4:端口'
/usr/local/bin/bee member join --json --package /var/lib/bee-demo/package \
  --bind "$A_OUTER" --bootstrap /var/lib/bee-demo/peer.tckt "$B_ENDPOINT" \
  --local-socket /var/lib/bee-demo
/usr/local/bin/bee member host-config --tun-name bee --prefix 172.29.0.0/24 /var/lib/bee-demo/host.toml
sed -i '1i host_config = "/var/lib/bee-demo/host.toml"' /var/lib/bee-demo/member.toml
```

在 B 的 root shell 对调本机与对端：

```bash
B_OUTER='替换为 B 本机外层 IPv4:51820'
A_ENDPOINT='替换为从 B 可达的 A 外层 IPv4:端口'
/usr/local/bin/bee member join --json --package /var/lib/bee-demo/package \
  --bind "$B_OUTER" --bootstrap /var/lib/bee-demo/peer.tckt "$A_ENDPOINT" \
  --local-socket /var/lib/bee-demo
/usr/local/bin/bee member host-config --tun-name bee --prefix 172.29.0.0/24 /var/lib/bee-demo/host.toml
sed -i '1i host_config = "/var/lib/bee-demo/host.toml"' /var/lib/bee-demo/member.toml
```

`join` 只生成配置和状态，不启动进程；它会把对端票据导入本机状态目录。核对 `joined` 输出中的网络和节点与事先确认的信息一致，再继续。自定义 host 配置避免依赖机器已有的 `/etc/bee/host.toml`。`bee` TUN 名也必须未被其他接口占用；需要不同名称时，两端可分别修改 `--tun-name`。

### 5. 启动与检查

在 A、B 各自的 root shell 前台运行：

```bash
/usr/local/bin/bee member run --mode host /var/lib/bee-demo/member.toml
```

保持两个进程运行，另开各自的终端检查（控制目录为 root 私有目录，因此这里用 `sudo`）：

```bash
sudo /usr/local/bin/bee member status --socket /var/lib/bee-demo/member.sock --json
sudo /usr/local/bin/bee member show --socket /var/lib/bee-demo/member.sock
ip address show dev bee
ip route get 172.29.0.2   # 在 A 执行；在 B 改为 172.29.0.1
```

分别核对 A、B 的 `node_ipv4` 为 `172.29.0.1`、`172.29.0.2`，治理就绪、本机 TUN 地址和到对端的路由正确，`show` 中出现到对方的活动路径。路径尚在建立时等待；若进程退出或长期无路径，查看前台日志，检查端口、地址、票据、治理状态和防火墙。不要把本机 `ready` 或路径建立当成业务送达。

### 6. 验证应用请求和响应

在 B 的普通用户终端启动临时 HTTP 服务。它只绑定 B 的 Bee 业务地址，目录只含示例文件；保持该终端运行。

```bash
DATA=$(mktemp -d)
printf 'bee-round-trip\n' > "$DATA/index.html"
python3 -m http.server 18080 --bind 172.29.0.2 --directory "$DATA"
```

在 A 的普通用户终端直接连接 B 的业务地址并检查响应正文：

```bash
python3 - <<'PY'
import http.client
conn = http.client.HTTPConnection('172.29.0.2', 18080, timeout=10)
conn.request('GET', '/')
response = conn.getresponse()
body = response.read()
print('HTTP', response.status, repr(body))
assert response.status == 200 and body == b'bee-round-trip\n'
conn.close()
PY
```

A 收到 `HTTP 200 b'bee-round-trip\n'` 且断言通过，才表明本次 TCP 请求和响应完成了应用往返；B 的 HTTP 日志可辅助核对请求。失败时先检查两端进程、路径、TUN、业务地址、路由和接收端防火墙。成功不代表其他协议、端口或反向新建连接也已获授权。

### 7. 停止与清理

在 B 的 HTTP 服务终端按 Ctrl+C；确认目录是上一步创建的临时目录后可执行 `rm -r -- "$DATA"`。在 A、B 各自的另一终端请求对应成员停止：

```bash
sudo /usr/local/bin/bee member stop --socket /var/lib/bee-demo/member.sock
```

等待两个前台 `member run` 进程退出；也可在各自前台终端按 Ctrl+C。停止响应成功表示成员清理已完成。强制终止可能留下 socket；只有确认实例已退出且路径属于该实例后才可处理残留。身份、状态、管理员密钥和成员包仍保留，需要继续使用时按长期凭据保护；确定不再需要时由各自所有者在确认路径后删除。重新使用已有身份和状态时不要重复首次 `join` 或覆盖文件，见[运行与恢复](operations.md)。

### 多网络与共存

多实例和跨网部署需要独立身份、状态、监听、socket 和 TUN；跨网还要按 [peering 文档](peering.md)配置双方授权。仅启动多个成员不会自动连通不同网络。双网络宿主上，为每个需要导入前缀的实例配置独占的 `[peering_routing]` 私有表；静态优先级不会在成员路径或中继失效后自动切换，详见[多网络策略路由 ADR](adr/0014-multi-network-policy-routing.md)。

与其他覆盖网络共存时，先检查宿主路由和策略规则，按 `bee member host-config --help` 配置合适的 fwmark 共存规则，避免 Bee 的外层流量进入自己的 TUN。修改后核对实际路由与业务往返。
