# ADR：Portmapper 本地任务退出完成

Status: implemented — 窄 SDK 能力已实现；正式接线与总预算仍待批准

## 问题

旧 `Client::shutdown` 有既有总截止，超时会请求 abort 主 Service 并保留 handle，历史失败保持 sticky，等锁超时不改 sticky。它不能单独证明异常路径中子任务 future 与已完成未领取的结果均已析构：只 join 主任务、或只等待 TaskTracker future 计数，都会遗漏仍由子任务输出持有的资源。

正式 Connectivity 运行入口需要一个本地完成判据，它必须保留 owner，不能把取消等待当作释放资源，也不能把历史错误改写成成功。

## 范围

只在 bound Client 增加：

```rust
pub async fn shutdown_and_wait(&self) -> Result<(), BindingError>
```

不新增错误类型；unbound 仍返回 `NotBound`。旧 `shutdown` 的期限、abort、锁竞争与 sticky 语义不变。没有新的 Node 方法、正式 run/Discovery 接线、配置、预算额度、持久格式或 Native 授权。

## 决定

复用已有 `tokio-util` 的 TaskTracker。每个 bound Service 及其共享 ServiceHandle 持有同一 tracker，unbound 不分配。创建、续租、probe 与 listener 的初建/重建均在 spawn 前登记。主 Service 不登记自身，避免自等；不增加后台监督 task。

业务子任务的私有返回值还携带同一 tracker 的 token。值字段先于 token 析构，覆盖已完成但未领取结果的资源。消费者取得结果时把值移入 Service 所有权，再释放 token；之后由主任务 join 覆盖其生命期。listener 返回 unit，只需跟踪 future。

新方法先单调 stop，再持共享 join 锁等待主任务；handle 始终留在 slot 中跨 await。主任务 join 结束后才清空 slot、close 同一 tracker 并 wait。取消只释放锁，不转移 owner；即使重入时主 handle 已空，也必须继续等待 tracker。任何历史错误都在资源完成后才返回。

## 后置条件与限制

bound 调用返回时，主任务已 join，已登记子 future 与未转交结果的析构已结束，无论返回 `Ok` 还是历史 `Err`。它不等于逐个 join child 的 JoinHandle，不证明远端映射已删除，也不证明外部 Client/Factory、Node 主 socket 等资源全部释放。

没有新的总截止。调用方必须持续驱动等待 future 与 runtime；不合作的本地任务可能使等待一直持续。该语义是 owner 选择的方向，不以假成功或全局隔离替代。

tracker/token 的固定开销仍须计入后续模块预算；API 完成不使 Mapping/Discovery 总额或正式接线自动获批。

## 未采用

- 重试旧 `shutdown` 直到 Ok：改动小，但 sticky 错误永不转 Ok，不能提供完成判断。
- 只 join 主 handle：接口简单，但主任务 panic/abort 可能留下仍在析构的 child 与输出。
- 只跟踪 future：复用简单，但任务返回值可能在 future 结束后仍持有资源。
- 全局 quarantine/单实例：能限制 caller 的返还时机，但改变所有权与并发范围；owner 已选择由原 run 继续持有。
