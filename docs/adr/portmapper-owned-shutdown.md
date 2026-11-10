# Portmapper本地任务退出完成

Status: implemented — 窄SDK能力已实现并完成软件验证；正式接线与总预算仍未批准

## 问题

旧`Client::shutdown`有既有总截止。超时会请求abort主Service并保留handle，历史失败保持sticky；等锁超时不改sticky。它不能单独证明异常路径中子任务future和已完成未领取结果均已析构。只join主任务、只等待TaskTracker future计数，都会遗漏仍由子任务输出持有的资源。

正式Connectivity运行入口需要一个本地完成判据。它必须保留owner，不能把取消等待当作释放资源，也不能把历史错误改写为成功。

## 已批准的范围

只在bound Client增加：

```rust
pub async fn shutdown_and_wait(&self) -> Result<(), BindingError>
```

不新增错误类型；unbound仍返回`NotBound`。旧`shutdown`的期限、abort、锁竞争和sticky语义不变。没有新的Node方法、正式run/Discovery接线、配置、预算额度、持久格式或Native授权。

## 决定

复用已有`tokio-util`的TaskTracker。每个bound Service及其共享ServiceHandle持有同一tracker；unbound不分配。创建、续租、probe和listener初建/重建均在spawn前登记。主Service不登记自身，避免自等；本实现不增加后台监督task。

业务子任务的私有返回值还携带同一tracker的token。值字段先于token析构，覆盖已完成但未领取结果的资源。消费者取得结果时将值移入Service所有权，再释放token；之后由主任务join覆盖其生命期。listener返回unit，仅需跟踪future。

新方法先单调stop，再持共享join锁等待主任务；handle始终留在slot中跨await。主join结束后才清空slot、close同一tracker并wait。取消仅释放锁，不转移owner；即使重入时主handle已空，也必须继续等待tracker。任何历史错误均等资源完成后再返回。

## 后置条件与限制

bound调用返回时，主任务已经join，已登记子future和未转交结果的析构已经结束，不论返回`Ok`还是历史`Err`。它不等于逐个child JoinHandle join，不证明远端映射已删，不证明外部Client/Factory、Node主socket等资源全部释放。

没有新总截止。调用方必须持续驱动等待future及runtime；不合作的本地任务可能使等待一直持续。该语义是owner选择的方向，不以假成功或全局隔离替代。

tracker/token固定开销仍须计入后续模块预算；API完成不使Mapping/Discovery总额或正式接线自动获批。

## 备选方案

- 重试旧shutdown直到Ok：改动小，但sticky错误永不转Ok，不能提供完成判断。
- 只join主handle：接口简单，但主panic/abort可能留下尚在析构的child和输出。
- 只跟踪future：复用简单，但任务返回值可能晚于future结束仍持资源。
- 全局quarantine/单实例：能限制caller返还时机，但改变所有权及并发范围；owner已选择原run继续持有，不采用。

## 验证

先用缺失方法的编译失败记录新feature的前置状态，不把它写成产品缺陷RED。实施后使用无网络确定性测试验证正常停止、panic、旧bounded abort、锁竞争、取消重入、空handle残留、输出析构、未首次poll取消和各生产登记点；保留全部旧deadline/terminal断言。

新增14项无网络确定性产品测试通过，涵盖上述退出与所有权边界；真实create/renew/probe由内存Factory驱动，listener只执行两次真实登记helper，不代签内核重建。SDK完整普通套件在自有user/net loopback、清cap与NNP条件下138/0/2 ignored；新14包含其中，不重复累加。宿主环境同套件134/4/2的失败记录保留，不能由隔离通过唯一归因。

当前源码的workspace默认1082/0/15、隔离all-features1398/0/65各18组实际通过，7个Feature的14条check/Clippy、SDK及workspace Clippy和fmt通过。独立源码审查限定接受本实现，无blocking/important，不代签父执行或哈希。对应提交CI由交付后实际HEAD与run核验，旧CI不代签。

删除输出token的测试对照实际以tracker计数0而非1失败，原源已逐字恢复；这是回归敏感性验证，不是新产品缺陷。材料见[035软件证据](../evidence/post-audit/035-portmapper-owned-shutdown/README.md)。普通软件验证不代签Native生命周期或完整Connectivity，真实场景仍按逐次授权执行。
