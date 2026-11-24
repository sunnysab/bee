# 集成测试工具

本目录的 `harness/` 为 `apps/mesh-lab` 提供测试网络、网关和观测工具。成员配置、启动和日常运维见[使用手册](../docs/README.md)。

## 本机检查

从仓库根目录运行：

```bash
bash scripts/check.sh
python3 -B mesh-lab/harness/native-mapping.py --selfcheck
```

前者运行默认功能检查，后者检查测试工具的输入、状态和收尾逻辑，不启动 Native 实验。仅需验证协议收发时，可以运行 `cargo run -p mesh-lab --locked -- direct`，它只使用 loopback。

## 集成场景

- `harness/mesh-*-fixture.py`：在自有网络命名空间中运行 NAT、直连、中继和故障切换。先阅读对应工具的参数与环境检查，不直接在已有业务命名空间中运行。
- `harness/native-mapping.py`：端口映射、DHT 和进程生命周期。实际运行需要专用拓扑及有效执行许可。
- `harness/connectivity-gateway/`、`harness/connectivity-public-dht/`：网关和 DHT 测试程序，不是部署组件。

不要把测试身份、许可、抓包或运行结果加入提交。
