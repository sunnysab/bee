# 受限公网 DHT 只读探测

仅在操作者明确许可公网测试后运行，不属于默认构建或 `all` 场景。复用已审 mainline strict-client，不实现 BEP5、不启动服务端、不公告、不映射路由器、不载入任何 Mesh 凭据。外部节点能看到本机公网源地址与随机合成 infohash；输出不包含真实 WAN 地址或查询 Key。

目的只有确认公网 bootstrap 是否能回复：只允许三个固定 IPv4:6881 元组，分别来自执行前 DNS 解析的 router.bittorrent.com、router.utorrent.com、dht.transmissionbt.com。响应里学到的任何地址均被发送前过滤，不会跟随遍历或访问私网。IP 是实验快照，DNS 变更后需操作者重新核对，不自动扩大范围。

```bash
cargo test --manifest-path scripts/harness/connectivity-public-dht/Cargo.toml --offline
cargo run --manifest-path scripts/harness/connectivity-public-dht/Cargo.toml --offline -- --allow-public-read-only
```

SDK strict profile 提供固定发送预算和 15s 查询截止，额外 2s 关闭确认；调用方仍应包 `timeout 25s`。退出0要求学到路由条目或观察到出口地址；DHT规模估计不单独作为响应证据。退出2表示没有得到足够证据（可能UDP被限），不伪称故障根因。随机 Key 没有 peer 是正常情况，不算 JOIN 失败。

这不是完整公共 DHT 遍历、Mesh 加入或 WAN 可达性见证：输出里的 `reachability` 恒为 `unknown`，`announce_sent` 恒为 false，`mesh_join_tested` 恒为 false。探针只说明 bootstrap 有没有回复，不说明本机能否被对端拨通。

生产成员的公网 DHT 公告与端口映射不经过这个探针：它们在 `bee member` 的 `connectivity.dht` / `connectivity.mapping` 配置里单独声明，并由 `TransportPolicy`（无策略文件时是 `DirectPolicy`）按单播形状与共享速率上限放行。
