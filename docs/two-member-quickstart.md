# 双成员快速开始

在一台 Linux 主机上创建两个本地 userspace 成员，使用 loopback UDP 建立认证路径并查询状态。此示例不创建 TUN，不验证业务 IP 投送；真实业务通信见[部署指南](deployment.md)。需要 Rust/Cargo 1.99 或更新版本、Python 3，以及可用的 UDP 端口 51820 和 51821。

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

实际两台设备各自生成身份，管理员签发并安全交付成员包；将 `bind` 改成本机可用的外层地址或接口，将 bootstrap 的票据和 endpoint 改为本机保存的对端票据与可达地址。host 模式的 TUN 和地址规划见[部署指南](deployment.md)。
