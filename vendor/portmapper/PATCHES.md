# portmapper 本地修改

源码来自 [portmapper 0.20.0](https://github.com/n0-computer/net-tools) 的 crates.io 发布包，保留 MIT OR Apache-2.0 许可。UPnP 使用本仓库的 [igd-next 副本](../igd-next/PATCHES.md)。

- 支持按本地地址、接口和网关绑定，并在网络绑定变化时撤回旧映射事实。受控客户端可注入 PCP、NAT-PMP 和 UPnP I/O；缺少受控传输时不回退。
- 申请、续期和恢复共用同一客户端，输出带来源的映射记录与结构化失败原因。只操作本客户端有归属依据的映射。永久 UPnP 租约不受支持。
- 停止时取消并等待本地任务，尝试释放已拥有的映射。完成本地关闭不代表网关已经删除租约。
- 保留响应解析及映射生命周期的测试入口。

Bound 客户端的 `shutdown_and_wait()` 保有主任务 handle，等待其 join，再等同一 tracker 的子任务和未领取输出析构；只 join 主任务或只计 future 都会遗漏资源。取消等待不转移所有权，再次调用继续等待，已有错误不被改写为成功。Unbound 返回 `NotBound`；这个 SDK 方法没有硬期限，不保证远端删除，也不覆盖外部 Client/Factory、Node socket 或上层运行入口。

升级时检查网络绑定变化、旧租约回收、响应边界和本地任务退出语义。
