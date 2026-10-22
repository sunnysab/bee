# ADR-0010：M5 Path 容量公平与安全回收

状态：接受本地M5策略，独立复核与自动Path Gate待完成；M4默认不变。

## 问题

M4明确保留Path tombstone直到重启，表上限1024、满时失败关闭；M4约定验收已PASS，不撤销。M5长期自动建路会把这项已知限制变成真实容量问题，且单个已授权source可用不同PathID占满共享安装表。不能为了腾位直接在20秒后删除：CONTROL接收允许300秒未来倾斜与300秒有效区间，租约最长600秒，Label还要120秒Draining+120秒Quarantine。

## 决定

仅fresh M5 Node显式启用策略，原Installer::new及M4 Node不启用，不改变DATA、CONTROL签名规则或Label状态机。

- 每个source（REQUEST里经签名验证的source，等于hops[0]）最多64个Path槽，计入Pending/Active/Draining/Dead；新槽先受总1024上限和source额度约束，不驱逐已ACTIVE。source不能用别人的NodeID绕额度，原origin/ACL验证仍在分配前执行。
- 只回收Dead或Draining的Path控制元数据。首次退休时锚定**本地单调秒**与**本地协议wall秒**，两域至少各经过1440秒：300+300+600+120+120。时间回拨不能提前越过门槛。
- 还须超过该Path退休前及导致首次退休时所有已接受/本机已签CONTROL的最大expires（退休后的幂等通知不得延长保留期限），并且本地Label槽不再引用该Path。收到验签通过且语义接受的控制后才更新expires水位；不能用无关成员的非法消息无限续水位。
- 双时钟门槛不是把wall用于租约：正常租约/安装超时仍只用原单调秒。wall仅是“旧签名窗口已经结束”的额外GC条件，墙钟停住/回拨时宁可暂不回收，不打开旧RPC复活窗口。
- 1440秒覆盖现有CONTROL时间模型和最长滞留/Label寿命，不承诺防御已授权私钥持有者伪造任意未来签发时间；此类成员也能新签等价请求，仍受source额度和当前ACL/Epoch/每跳认证约束。M5 Controller必须沿用随机新PathID，不能为省状态重用旧ID。
- 本地source在分配时锚定本机拟签发时间，即使后续签名/发送失败也能安全退休，不泄漏永久配额槽。回收前必须把该事务所有已接受REQUEST的最大Issued与退休wall锚中的较大值再加原协议300秒未来倾斜窗口，纳入有界的每source时间水位（最多256个source；水位无槽时不回收）。回收后只拒绝该source针对未知PathID且Issued不超过水位的新REQUEST；不以全局Sequence水位拒绝乱序RPC，已存在事务的其它RPC不受影响。这样即使之后wall回拨，已接受的旧REQUEST仍不能重新分配槽；新REQUEST在健康时钟下已晚于至少1440秒，不会误伤正常乱序。
- 每次回收返回已删除ID，Node同步删除source_paths的对应索引，避免Path表有界但外围索引无界。Node内存预算仍按原最大1024记录保守预留。

策略和时钟须由本地宿主显式传入。新Installer API启用时要求表为空；原RPC乱序不引入全局Sequence拒绝，不改成员/拓扑floor，不缩短Label隔离期；kill按保存的numeric Label操作前必须核对binding的PathID/generation，避免旧Draining元数据误撤销已复用给另一个Path的槽，不原地替换Hop/E2E密钥。

## 拒绝方案

20秒按install_at删除最短，但旧签名仍有效、远端租约和Label可能未排空，拒绝。单纯把MAX_PATHS调大只延后问题，拒绝。单纯TTL回收而无source额度仍可被同一source持续占满，拒绝。永久全局旧ID集合可以永不复用，却引入无界内存，不采用。

## 验收

M4默认不回收/原限制不变；M5单source满额不阻塞另一source、ACTIVE不被GC；mono/wall任一未过或回拨不GC；最大signed expiry未过不GC；Label尚引用不GC；正常退休后最终可回收、source索引同步清理。实际旧RPC过期、延迟/重放、10轮自动建路恢复与资源仍须在M5-04..06集成验证，不能只凭此组件签M5通过。
