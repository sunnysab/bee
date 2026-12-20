# 双成员快速开始

在一台 Linux 主机上创建两个本地 userspace 成员，使用 loopback UDP 建立认证路径并查询状态。此示例不创建 TUN，不验证业务 IP 投送；两台 Linux 主机的业务通信见下文[「两台 Linux 主机（host 模式）」](#两台-linux-主机host-模式)。需要 Rust/Cargo 1.99 或更新版本、Python 3，以及可用的 UDP 端口 51820 和 51821。

## 建网与入网

从仓库根目录执行。示例材料含管理员私钥、成员私钥和永久证书，须按长期凭据保护，不能用于生产。

```bash
set -euo pipefail
cargo build -p bee-cli --locked
export BEE="$PWD/target/debug/bee"
mkdir -p .tmp
export LAB="$(mktemp -d "$PWD/.tmp/bee-two.XXXXXX")"
mkdir -m 700 "$LAB/a" "$LAB/b"
"$BEE" network create --name two --cidr 10.95.0.0/24 "$LAB/net"
"$BEE" identity create "$LAB/a/identity"
"$BEE" identity create "$LAB/b/identity"
A_PUBLIC=$("$BEE" identity show --json "$LAB/a/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
B_PUBLIC=$("$BEE" identity show --json "$LAB/b/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
"$BEE" network member add --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a"
"$BEE" network member add --network "$LAB/net" --public "$B_PUBLIC" --out "$LAB/pkg-b"
"$BEE" network member refresh --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a2"
"$BEE" member join --package "$LAB/pkg-a2" --bind 127.0.0.1:51820 \
  --bootstrap "$LAB/pkg-b/member.tckt" 127.0.0.1:51821 --local-socket "$LAB/a"
"$BEE" member join --package "$LAB/pkg-b" --bind 127.0.0.1:51821 \
  --bootstrap "$LAB/a/member.tckt" 127.0.0.1:51820 --local-socket "$LAB/b"
```

A 的包需要在 B 加入后刷新，才能取得包含 B 的治理状态。`refresh` 的输出目录必须不存在。入网时写入对方票据路径，两台设备都完成入网后再启动，服务会读取并校验票据。

## 启动

`--local-socket` 把控制套接字放在各自的设备目录中。同一主机上的成员还要使用不同的监听端口。

```bash
"$BEE" member run --mode userspace "$LAB/a/member.toml" >"$LAB/a/log" 2>&1 & A_PID=$!
"$BEE" member run --mode userspace "$LAB/b/member.toml" >"$LAB/b/log" 2>&1 & B_PID=$!
```

## 检查和停止

等待成员启动及路径建立后执行：

```bash
"$BEE" member status --socket "$LAB/a/member.sock" --json
"$BEE" member status --socket "$LAB/b/member.sock" --json
"$BEE" member show --socket "$LAB/a/member.sock"
"$BEE" member show --socket "$LAB/b/member.sock"
"$BEE" member stop --socket "$LAB/a/member.sock"
"$BEE" member stop --socket "$LAB/b/member.sock"
wait "$A_PID"
wait "$B_PID"
```

`status` 可显示 `ready`、`management_ready` 与成员地址；userspace 模式的 `business_materialized` 为 `false`。`show` 可查看对端和路径。启动失败时检查 `$LAB/a/log` 和 `$LAB/b/log`；路径建立不等于业务流量已投送。

实际两台设备各自生成身份，管理员签发并安全交付成员包；将 `bind` 改成本机可用的外层地址或接口，将 bootstrap 的票据和 endpoint 改为本机保存的对端票据与可达地址。host 模式的 TUN 和地址规划见下文[「两台 Linux 主机（host 模式）」](#两台-linux-主机host-模式)。

## 两台 Linux 主机（host 模式）

两台设备分别运行一个前台成员，使用各自的身份、票据、状态和控制 socket。host 模式在进程当前 network namespace 创建 TUN；需要 Linux、`/dev/net/tun`、`CAP_NET_ADMIN` 和系统中的 `ip`、`nft`。成员启动的 `ip` 和 `nft` 子进程也必须继承所需能力；仅给 Bee 可执行文件设置 file capability 不足以保证它们能执行网络操作。部署前规划互不冲突的业务地址与外层地址，确保时钟同步、两端 UDP 可达，并按环境控制防火墙。NAT 穿越不保证成功，见[连通性](member-connectivity.md)。

### 构建

在源码仓库根目录执行：

```bash
cargo build -p bee-cli --release --locked
target/release/bee --version
```

将二进制部署到每台目标机。目标机还需准备各自受保护的状态目录和配置目录；身份私钥不离开设备。安装和服务编排须与实际二进制的前台运行模型及所需权限一致。

### 准备并接入两台设备

按本文[建网与入网](#建网与入网)或[身份与入网材料](node-provisioning.md)创建网络、分别生成身份、签发成员包并安全交付。先签发的成员包在后续成员加入后需要刷新。入网后在每台设备的 `member.toml` 设置本机监听、独立 `control_socket`，以及对端票据本地副本和可达的外层 bootstrap endpoint。`join` 不启动成员；票据方式的入网配置还需按治理方提供的值填写 `[management]`。

对端使用动态公网地址时，可按[用公共 DHT 发现动态公网地址](public-dht.md)配置治理权限、分发发现材料、移除固定对端地址并验证冷启动。自建 DHT 和中继的配置见[成员连通性](member-connectivity.md)。

### 启动、检查与停止

缺省宿主配置允许 `172.29.0.0/16` 与 `fd42:6::/64`，TUN 名为 `bee`。业务地址超出这些前缀时，管理员应按[宿主 TUN 配置](member-daemon.md#宿主-tun-入口)生成宿主配置，并在成员 TOML 的 `host_config` 指向该文件。配置及身份文件须符合运行 UID 的权限要求。

以拥有所需权限且能读取成员配置的用户在每台主机上运行，`CONFIG` 和 `SOCKET` 分别是该主机的成员配置及其中的控制 socket 绝对路径：

```bash
bee member run --mode host "$CONFIG"
```

成员保持在前台。另开终端，以任意本机用户查询；`member stop` 需要成员运行 UID 或 root：

```bash
bee member status --socket "$SOCKET" --json
bee member show --socket "$SOCKET"
bee member stats --socket "$SOCKET" --json
bee member stop --socket "$SOCKET"
```

检查两个成员的治理状态、成员地址、TUN 和路由，再在两端业务地址之间进行已授权的应用往返。单端发送计数、路径建立或 DNS 解析成功不证明交付。若启动失败，查看进程日志并核对权限、地址、票据、治理与 bootstrap。受强制终止影响的残留 socket 只有在确认实例已退出、路径归属明确时才可清理。

### 多网络与共存

每个成员实例应使用独立身份、状态、监听、控制 socket 和 TUN 名，且地址范围与外层路由不冲突。需要跨网访问时按[跨网 peering](peering.md)配置双方网关及授权；仅运行多个成员不会自动连通网络。双网络宿主同时配置跨网 peering 时，为每个需要导入前缀的实例配置独占的 `[peering_routing]` 私有表，避免与另一实例的成员地址和主表路由冲突；静态优先级不会在成员路径或中继失效后自动切换，详见[多网络策略路由 ADR](adr/0014-multi-network-policy-routing.md)。

需要与其他覆盖网络共存时，先检查系统路由和策略规则，按 `bee member host-config --help` 配置合适的 fwmark 共存规则，避免 Bee 的外层流量进入自己的 TUN。修改后核对实际路由与业务往返。
