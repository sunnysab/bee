# 使用新身份安全重新入网

受管成员无法证明原状态完整且新鲜时，用一套全新的 NodeID 和目录重新申请授权。此流程不读取或修复旧目录，也不继承旧权限。若仍有可证明新鲜的整套备份，应走[既有状态恢复](operations.md#备份与恢复)。

## 前提

先停用并隔离旧实例。治理方应确认自己的状态未整体回滚、未分叉；从可信外部配置取得 NetworkID、治理公钥、epoch、realm 及 Authority 集合。向相关节点传播并确认旧身份的撤销，不能从新身份入网成功推定离线节点已撤销旧身份。Authority 与治理签名者各自授权，不向申请方交出私钥。

## 在同一活会话交换申请与证明

Linux 上运行这两条一次性命令。由协调程序保持申请进程及其管道存活：

```bash
bee member rejoin begin /absolute/request/begin.toml
bee member rejoin issue /absolute/admin/issue.toml
```

两条命令默认输出一行小写十六进制文本。使用 `--json` 时，申请和证明分别放在单行 JSON 的 `request` 和 `bundle` 字段。协调程序应提取字段值，写入请求文件或原申请进程的 stdin，末尾加换行。输入格式不随输出选项变化。

1. `begin.toml` 含 `anchors`（`network`、`governance_public`、`epoch`、`realm`、`old_node`、`authorities`）和 `target`。`network` 用 6 个 TOML 整数组成的数组，32 字节值用 32 个整数，`realm` 用 16 个整数，`authorities` 为 1–4 个不同的非零公钥。`target` 是可信父目录下尚不存在的绝对目录。申请进程创建新密钥，只在 stdout 发出一行小写十六进制 `RJNQ`，随后等待证明。
2. Authority 核对申请中的新公钥，为其签发最长 3600 秒的票据。管理员的 `issue.toml` 使用同样的 `anchors`，另有 `state_file`、`owner`（32 整数数组）、`governance_identity_file`、`ticket_file`、`request_file`。后二者分别为 163 字节票据和上述公开申请；签发命令输出一行小写十六进制 `RJNB`。配置与输入文件须由调用方所有，不向组或其他用户开放，不跟随符号链接。
3. 通过可信运维渠道将 `RJNB` 送回**原申请进程** stdin；不要经有行长限制的终端粘贴。会话和证明最长 60 秒，申请、输出与输入共享时限。超时、出错或进程退出后不能恢复会话；重新申请须另生成身份、另选目录。治理已提交而输出失败时也不能复用已登记的身份。
4. CLI 退出 0 后，以新目录及 `initialize = false` 启动；先管理后服务。重新分配地址、ACL、服务和 Guest 权限。旧主体的发布、票据 revision 和授权不随身份迁移。

公共库的 `bee::member::rejoin` 提供 `begin_from_file` 和 `issue_from_file`。直接传入材料时依次调用 `rejoin::Session::begin`、`request()`、治理方 `rejoin::issue`、原会话 `complete`；不支持克隆、序列化、恢复活会话或在完成前导出私钥。

## 发布不确定

发布前先同步成员序号、授权 floor、治理快照、IPAM、模式绑定与服务状态，最后原子发布身份。绑定记录绝对路径，不能整体重命名。发布前失败的目录不补建或续写。`REJOIN_PUBLISH_UNCERTAIN` 表示身份发布后的目录同步未确认，CLI 以退出码 `4` 结束。只按原绝对路径和 existing-only 规则核对，禁止重新初始化。磁盘操作依赖内核返回；会话期限不是磁盘硬超时。无论结果如何，申请本身不创建业务 socket 或 TUN。
