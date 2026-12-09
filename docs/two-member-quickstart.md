# 双成员快速开始

在一台 Linux 主机上创建两个本地 userspace 成员，使用 loopback UDP 建立认证路径并查询状态。此示例不创建 TUN，不验证业务 IP 投送；真实业务通信见[部署指南](deployment.md)。需要 Rust/Cargo 1.99 或更新版本、Python 3，以及可用的 UDP 端口 51820 和 51821。

## 建网与入网

从仓库根目录执行。示例材料含管理员私钥、成员私钥和永久证书，须按长期凭据保护，不能用于生产。

```bash
set -eu
cargo build -p bee-cli --locked
export BEE="$PWD/target/debug/bee"
mkdir -p .tmp
export LAB="$(mktemp -d "$PWD/.tmp/bee-two.XXXXXX")"
mkdir -m 700 "$LAB/a" "$LAB/b"
"$BEE" network create --name two --cidr 10.95.0.0/24 "$LAB/net"
"$BEE" identity create "$LAB/a/identity"
"$BEE" identity create "$LAB/b/identity"
A_PUBLIC=$("$BEE" identity show "$LAB/a/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
B_PUBLIC=$("$BEE" identity show "$LAB/b/identity" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public"])')
"$BEE" network member add --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a"
"$BEE" network member add --network "$LAB/net" --public "$B_PUBLIC" --out "$LAB/pkg-b"
"$BEE" network member refresh --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a2"
"$BEE" member join --package "$LAB/pkg-a2" "$LAB/a"
"$BEE" member join --package "$LAB/pkg-b" "$LAB/b"
```

先添加的 A 需要在 B 加入后刷新成员包，才能取得包含 B 的治理状态。`refresh` 的输出目录必须不存在。

## 配置并启动

两个成员使用各自的监听端口和控制 socket，并以对方票据及 endpoint 配置 bootstrap。以下脚本编辑刚生成的配置：

```bash
python3 - <<'PY'
import os
from pathlib import Path
p = Path(os.environ['LAB'])
for local, remote, port, peer_port in [('a', 'b', 51820, 51821), ('b', 'a', 51821, 51820)]:
    f = p / local / 'member.toml'
    text = f.read_text()
    text = text.replace('bind = ["eth0:51820"] # Replace with this device\'s interface and port.', f'bind = ["127.0.0.1:{port}"]')
    text = text.replace('control_socket = "/run/bee/home/member.sock"', f'control_socket = "{p / local}/member.sock"')
    text = text.replace('bootstraps = [] # Add peer tickets and endpoints for multiple members.', f'bootstraps = [{{ ticket_file = "{p / remote}/member.tckt", endpoints = ["127.0.0.1:{peer_port}"] }}]')
    f.write_text(text)
PY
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
