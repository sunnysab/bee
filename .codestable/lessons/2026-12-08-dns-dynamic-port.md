---
status: validated
scope: Magic DNS 动态端口与测试套接字
date: 2026-12-08
---
规则：排查 DNS 动态端口测试的 `AddrInUse` 时，同时检查 TCP 和 UDP 的同号端口占用；不要把 TCP 成功绑定的动态端口视为 UDP 也可用。

适用 / 不适用：`DnsServer::bind` 接收端口 0 时，先绑定 TCP，再将 UDP 绑定到 TCP 选出的端口；其他 UDP socket 已占用该端口时可能发生低频 `AddrInUse`。生产成员服务配置使用固定端口，不存在这一动态分配风险，但固定端口本身仍可能被占用。

证据：`crates/bee-node/src/service/dns.rs`、`crates/bee-node/src/service/dns/tests.rs`、`crates/bee-node/src/service/runtime.rs`；本机回环 socket 实验观察到 TCP 动态端口与已有 UDP 端口相同，随后 UDP bind 返回 `EADDRINUSE`。本次据此排除仅设置 `SO_REUSEADDR` 的方案，并验证 `service::dns` 测试通过。

修复：动态端口的 UDP 绑定遇到 `AddrInUse` 时最多重试整对 TCP/UDP 绑定 8 次；固定端口保留原有失败语义。对应提交：`fix(node): retry the dynamic dns port pair`。

候选归宿：test
