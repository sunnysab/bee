# 双成员建网与验收

下面在一台 Linux 主机上用两个隔离业务 namespace 完整验证建网、离线入网、直连和双向 ping；不改宿主路由或防火墙。真实两台主机的材料交付与地址替换见文末。

## 前置条件

需要 Linux、Rust/Cargo 1.99 或更新、`/dev/net/tun`、可创建非初始 user namespace 和 network namespace 的权限，以及 `unshare`、`nsenter`、`ip`、`ping`、Python 3。daemon 在非初始 user namespace 中需要 `CAP_NET_ADMIN`，还要有进入业务 network namespace 的权限。业务 namespace 的 keeper 和 daemon 必须同父、处于同一 user namespace 和 UID 映射；业务 namespace 必须不同于 daemon 所在的 network namespace。不能仅在初始 user namespace 中以 root 运行 daemon。

## 创建网络和成员包

从仓库根目录执行。目录自动创建在 `/tmp`；请妥善保护管理员私钥和成员包，不要用于生产。

```bash
set -eu
cargo build -p bee-cli --locked
export BEE="$PWD/target/debug/bee"
export LAB="$(mktemp -d /tmp/bee-two.XXXXXX)"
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

成员按顺序添加时，A 的第一个包不包含后加入的 B；必须在添加 B 后 refresh A，再让 A 用新包入网。refresh 的 `--out` 必须是新目录，已存在会报 `File exists`。新成员与已有成员会自动取得双向允许 ACL，旧网络已有成员对不会自动补齐。成员包含永久证书，须按长期凭据保护。

## 配置和启动

在同一个终端进入非初始 user namespace：

```bash
unshare --user --map-root-user bash
```

在新 shell 复制执行以下命令。两个 keeper 与两个 daemon 都由该 shell 直接创建。示例使用 loopback 作为本机外层传输，两个实例使用不同 UDP 端口、state 目录和 `control_socket`。多实例不能共用默认的 `/run/bee/home/member.sock`。

```bash
set -eu
unshare --net sleep 86400 & A_PID=$!
unshare --net sleep 86400 & B_PID=$!
trap 'kill "$A_PID" "$B_PID" ${DAEMON_A:-} ${DAEMON_B:-} 2>/dev/null || true' EXIT
sleep 1
export A_PID B_PID
export A_INODE="$(stat -Lc %i /proc/$A_PID/ns/net)"
export B_INODE="$(stat -Lc %i /proc/$B_PID/ns/net)"
cp "$LAB/b/member.tckt" "$LAB/a/state/peer.tckt"
cp "$LAB/a/member.tckt" "$LAB/b/state/peer.tckt"
python3 -c 'import os,pathlib
p=pathlib.Path(os.environ["LAB"])
for x,port,peer in [("a",51820,51821),("b",51821,51820)]:
    f=p/x/"member.toml"; lines=f.read_text().splitlines()
    pid=os.environ[x.upper()+"_PID"]; inode=os.environ[x.upper()+"_INODE"]
    lines=[("bind = [\"127.0.0.1:%s\"]" % port if l.startswith("bind =") else "control_socket = \"%s/member.sock\"\nbusiness_pid = %s\nbusiness_inode = %s" % (p/x,pid,inode) if l.startswith("control_socket =") else "[[bootstraps]]\nticket_file = \"%s/state/peer.tckt\"\nendpoints = [\"127.0.0.1:%s\"]" % (p/x,peer) if l.startswith("bootstraps =") else l) for l in lines]
    f.write_text("\n".join(lines)+"\n")'
"$BEE" member run --mode daemon "$LAB/a/member.toml" >"$LAB/a/log" 2>&1 & DAEMON_A=$!
"$BEE" member run --mode daemon "$LAB/b/member.toml" >"$LAB/b/log" 2>&1 & DAEMON_B=$!
sleep 3
```

上面的配置替换了生成文件中的 `bootstraps = []`，每台成员填写对方票据的本地副本和对端外层 IP、端口，准确形状为：

```toml
[[bootstraps]]
ticket_file = "/路径/peer.tckt"
endpoints = ["对端IP:51820"]
```

`business_pid` 和 `business_inode` 必须对应当前存活的 keeper；每次重新创建 namespace 时都要更新。首次启动后不能继续用 `initialize = true` 恢复已有状态；详见[成员配置](member-daemon.md)。

## 双向验收和清理

受管成员会自动为 `bee0` 配置已确认的地址和对端路由，不要重复添加。仍在上述 shell 中执行：

```bash
"$BEE" member status --socket "$LAB/a/member.sock" --json
"$BEE" member status --socket "$LAB/b/member.sock" --json
"$BEE" member show --socket "$LAB/a/member.sock"
"$BEE" member show --socket "$LAB/b/member.sock"
A_V4=$("$BEE" member status --socket "$LAB/a/member.sock" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_ipv4"])')
B_V4=$("$BEE" member status --socket "$LAB/b/member.sock" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["node_ipv4"])')
nsenter --net="/proc/$A_PID/ns/net" -- ip link set lo up
nsenter --net="/proc/$B_PID/ns/net" -- ip link set lo up
nsenter --net="/proc/$A_PID/ns/net" -- ping -4 -n -c 2 -W 3 "$B_V4"
nsenter --net="/proc/$B_PID/ns/net" -- ping -4 -n -c 2 -W 3 "$A_V4"
"$BEE" member stop --socket "$LAB/a/member.sock"
"$BEE" member stop --socket "$LAB/b/member.sock"
kill "$A_PID" "$B_PID"
trap - EXIT
exit
```

`status` 应显示 `ready` 和 `management_ready`，`show` 应显示对端、`active paths: 1` 及 `route: direct`。路径建立不等于业务交付，**两个方向都要 ping**；单向通过不代表配置正确。失败时查看 `$LAB/a/log` 与 `$LAB/b/log`。退出 namespace 后确认材料不再需要，再安全删除 `$LAB`。

## 两台实际主机

分别在设备上创建身份，只把公钥交给管理员；管理员按上述顺序签发包、添加 B 后 refresh A，再通过安全渠道把各自包交回设备。设备互换 `member.tckt` 的副本，在各自配置中使用本机副本路径。将 `bind` 改为本机接口及端口，将 `endpoints` 改为对端可达的外层 IP 和端口；不要使用上例的 `127.0.0.1`。两台机器分别按本机环境创建 keeper、设置 namespace 字段并启动，网络需允许相应 UDP 通信。在两台设备各自的业务 namespace 中双向 ping。真实 NAT 环境可能无法直连，另见[连通性](member-connectivity.md)和[部署指南](deployment.md)。
