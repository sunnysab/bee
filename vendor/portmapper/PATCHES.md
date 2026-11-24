# portmapper 本地修改

源码来自 [portmapper 0.20.0](https://github.com/n0-computer/net-tools) 的 crates.io 发布包，保留 MIT OR Apache-2.0 许可。UPnP 使用本仓库的 [igd-next 副本](../igd-next/PATCHES.md)。

- 支持按本地地址、接口和网关绑定，并在网络绑定变化时撤回旧映射事实。受控客户端可注入 PCP、NAT-PMP 和 UPnP I/O；缺少受控传输时不回退。
- 申请、续期和恢复共用同一客户端，输出带来源的映射记录与结构化失败原因。只操作本客户端有归属依据的映射。永久 UPnP 租约不受支持。
- 停止时取消并等待本地任务，尝试释放已拥有的映射。完成本地关闭不代表网关已经删除租约。
- 保留响应解析及映射生命周期的测试入口。

升级时检查绑定变化、旧租约回收、响应边界及[本地任务退出语义](../../docs/adr/portmapper-owned-shutdown.md)。
