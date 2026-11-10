# 使用新身份安全重新入网

此入口用于受管成员丢失或损坏本地状态后的显式重新入网。它生成全新 NodeID，不读取旧私钥或旧目录，也不修复旧状态。正常、新鲜的备份继续使用 existing-only 恢复。设计与信任前提见[决定记录](adr/member-rejoin-fresh-identity.md)。

## 环境与前提

使用 Linux 和当前 workspace 构建的 `mesh-lab`，无需新依赖。治理方必须持有当前健康管理 store 和治理签名权限；其状态未整体回滚、没有分叉属于操作方必须确认的外部前提。网络、治理公钥、epoch、realm 和 Authority 集合来自可信外部配置。

先隔离旧实例。治理撤销不能保证离线节点立即拒绝永久旧 Ticket；需要推动受影响节点持久接受撤销。重新入网成功不能作为旧身份已全网退役的证明。

## SDK 流程

1. 用可信锚构建 `mesh_lab::rejoin::Context`，调用 `Session::begin`，取 `request()` 的公开 MRQ1 申请。会话不支持 Clone、Serialize 或磁盘恢复，不提前导出私钥。
2. Authority 根据申请中的新公钥签发有限的新 `mesh_core::membership::Ticket`，继续遵守原 3600 秒上限。管理员核对申请，再调用 `rejoin::issue`，明确指定现有治理 store、owner 和治理 Identity。不能把普通成员申请当作管理员授权。
3. 在原活会话内调用 `session.complete(bundle, wall, new_directory)`。目标父目录必须可信且由调用方拥有，目标叶目录必须不存在。成功返回 `Published`：identity/ticket 路径、state_dir、network、owner、Authority 和 `initialize=false` 的 management 配置。
4. 用这些新文件正常 existing-only 启动，先管理、后 Service。地址、ACL、服务和 Guest 权限都按新 NodeID 重新申请。返回值不包含私钥或已运行的 Node。

会话与证明最长 60 秒。错误、超时或退出消耗本次会话；再次申请必须生成另一身份并使用另一目录。治理提交后输出失败也不能复用该身份，因为它已在成员历史中登记。

## CLI 交换

两个一次性命令为：

```bash
set -euo pipefail
mesh-lab member-rejoin begin.json
mesh-lab member-rejoin-issue issue.json
```

`begin.json` 有 `anchors` 与 `target` 两个字段。`anchors` 的字段为 `network`、`governance_public`、`epoch`、`realm`、`old_node`、`authorities`。32 字节值使用含 32 个整数的 JSON 数组，realm 使用 16 个整数；authorities 是公钥数组，最多四个，不接受零公钥或重复公钥。target 为可信父目录下的全新目录。配置及输入文件必须为调用方所有的普通文件，权限不开放给组或其他用户，不接受符号链接。

`member-rejoin` 的 stdout 只输出一行小写十六进制 MRQ1。上层协调程序应保留这个进程，通过管道取得公开申请，并在同一进程的 stdin 送回一行小写十六进制 MRB1；不要把大 bundle 粘贴到存在行长限制的终端。输入、输出等待共用原 60 秒单调时限。该流程不创建 Node、业务 socket 或 TUN。

`issue.json` 包含相同的 `anchors`，另有 `state_file`、`owner`、`governance_identity_file`、`ticket_file`、`request_file`。owner 同样为 32 整数数组；request_file 为上述十六进制申请，ticket_file 为原始 189 字节 Ticket。Authority 签发使用现有 `Ticket::sign` API，不能直接复用旧 subject 的票据。签发命令只输出一行公开 MRB1，协调程序将其转交仍存活的申请进程。所有文件路径都应使用明确的绝对路径。

此版没有跨机器的自动管理协议。公开申请和 bundle 的传递方式由管理员安排，签发权限不交给普通申请方。CLI 退出码 0 表示本次完成；错误使用稳定 ASCII 标识符。期限耗尽时，stderr 的错误诊断可能不再输出，应以退出码判断失败。普通恢复入口仍必须逐项核验状态。

## 持久化失败与恢复

新目录先建立 MSQ2 managed 位、授权 floor、已验证的管理 snapshot、新 IPAM、管理绑定和空 Service 状态对，全部同步后才原子发布 identity。绑定使用最终绝对路径，因此不能整体重命名目录。发布前失败的目录不能正常启动，也不能补建或续写。

`REJOIN_PUBLISH_UNCERTAIN` 表示私钥原子发布后目录同步失败，目录可能已经完整。只允许使用原 existing-only 加载逐项检查，禁止重新初始化、补文件或重试构建。同步文件系统调用仍依赖内核和存储返回；60 秒约束会话有效性和管道等待，不承诺能中断挂起的磁盘系统调用。

## 验证范围

测试使用新生成的 Identity、真实治理 store、Authority、签名 snapshot、原格式重开和 loopback 认证 DATA。DATA 夹具另外显式提交新 ACL 和新地址，再向两端导入当前治理状态；它不冒充 M8 网络同步验收。失败点使用内部 checkpoint 注入 IO 错误，检查私钥发布前拒绝启动与发布后不确定情况；这不是每个实际磁盘故障的穷举，CLI 测试通过真实子进程管道完成申请与签发。Native 生命周期和真实三网络验收保持独立。

[034 B v1联合执行](evidence/post-audit/034-owned-rejoin-recovery/README.md)在冻结501e447b上以真实隔离副本完成stale_s0、missing_ipam、corrupt_m8、mixed四case，均为EXPECTED、helper exit0；父监督／协调器exit0，用时46.272秒，无超时、中断或强杀。独立current issuer在RAM持有root，从S1 head7正常撤旧增新，连续签发head9、10、11、12，不回滚、不重加old。每case新Session／target／ID均独立，完整existing-only加载精确匹配Proof及head/digest，无旧ACL、capability、地址或M6记录继承，旧服务发布精确`M8_SERVICE_UNAUTHORIZED`，分别正常关闭两writer。mixed只由manifest阻止old Node，fresh worker仍跑完整流程，不代表产品自动检测混用。本轮没有新DATA投递。

034执行后独立审查给出`ACCEPT_EXECUTION_RECORD_SCOPE`，无blocking／important；A+B在可信独立current治理方未整套回滚／分叉前提下覆盖限定safe-recovery-rejoin合同，该任务按此合同完成，父任务工具确认整体3/8。`safe_rejoin_proven`／`global_freshness_proven`仍false，可信治理方未整体回滚／分叉仍是外部前提，不证明离线立即全网撤销、SDK正式接线或整个Goal。原八case、原M6 Definition恢复／新Instance与TUN回收由[032](evidence/post-audit/032-current-offline-recovery/README.md)承担，仍绑定32532c2a，不能改写为B源码。A／B一次许可均已消费，后续复验须新授权、新目录、新pins。
