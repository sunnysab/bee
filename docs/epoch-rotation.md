# 换 epoch

以下 systemd 命令以已注册的 `office` 实例为例，请替换为本机的实例名。

治理链有硬容量上限。撞顶后节点**无法自救**，唯一出路是换 epoch。本文说明何时该换、换会丢什么、每一步怎么做，以及工具能自动化到哪一步。容量本身的计算见[运行与持久状态](operations.md#治理日志容量与前向兼容)。

## 什么时候需要换 epoch

唯一可靠的判断是节点自己报告的原因字段，而不是估算条目数：

```bash
bee member status --json | jq '.management'
```

需要换 epoch 的唯一信号是：

```json
"unavailable_reason": "capacity"
```

它**持久且不可回滚**：进程重启读回同一个标志，`compact()` 只释放 image 预算（实测 material 前后不变），而 image 预算永不先耗尽；`install_snapshot` 在不可用时直接拒绝，且后继快照必须包含全部旧项（`ensure_successor`），所以连根签发的 SNAP 也减不掉 material。

同一字段的其他取值不要换 epoch：

| `unavailable_reason` | 含义 | 处理 | `epoch-apply` |
| --- | --- | --- | --- |
| `capacity` | 一条合法且已授权的记录再也放不下编码预算或某张有界表 | **本文** | 允许 |
| `fork` | 两个根签名记录或检查点与已提交历史矛盾 | 先查分叉来源，不是容量问题 | 需 `--force-reason fork` |
| `corrupt` | `state_file` 根本打不开或解码失败 | 先按[备份与恢复](operations.md#备份与恢复)核对文件 | 不适用：工具读不到文件，无法制定计划 |
| `disabled` | 未配置治理面，或宿主撤走了写入者 | 重启通常可恢复 | 需 `--force-reason disabled` |
| `busy` / `ok` | 暂态或健康 | 等待即可 | 拒绝（`MANAGEMENT_STORE_HEALTHY`） |

`epoch-plan` 与 `epoch-backup` 对任何已锁死的状态都可用；只有不可逆的 `epoch-apply` 默认只接受 `capacity`。其他原因必须用 `--force-reason <reason>` 显式覆盖，且该值必须与工具从磁盘读到的原因一致。

`management.capacity` 会附四个预算数字（`ops`、`material_used`/`material_limit`、`image_used`/`image_limit`），用来说明撞在哪个预算上，但**判定只看 `unavailable_reason`**。

## 换 epoch 会丢失什么

一次性、不可逆：

- **全部治理历史**：所有 commit、op、检查点、诊断。新链从 `seq 0` 开始。
- **成员表、ACL、地址池与保留、Guest 策略、连通性策略、路径策略**：必须在新区块链里重新签名提交。
- **能力授权与撤销记录**：`GrantCapability` / `RevokeCapability` 是旧 epoch 的治理事实，不继承。
- **IPAM 地址状态**：`management.state.ipam` 的前缀含 epoch，无法复用；地址需要重新分配。

可以保留：

- 网络 ID、治理根公钥、realm。它们不因换 epoch 改变。
- 成员的身份文件与票据（`identity`、`ticket`）。换的是治理链，不是成员身份。
- 旧 `state_file` 与其 `.ipam` 的**备份**。它们是唯一的审计证据。

> 换 epoch **不是**恢复手段，也**不能**用删文件代替。它是治理根主动发起的一次重置。任何"删了再跑"都等价于丢失全部治理事实且没有备份。

## 能自动化到哪一步

| 步骤 | 能否自动化 | 说明 |
| --- | --- | --- |
| 判断是否需要换 | 能 | 读 `node.status.management.unavailable_reason`，或离线 `epoch-inspect` |
| 导出旧治理声明 | 能 | `epoch-export`，**锁死状态下也能跑** |
| 停全网成员 | **不能** | 需要人工协调；工具不会连网 |
| 每台备份并校验 | 能 | `epoch-backup`，逐文件 SHA-256 比对 |
| 删除 epoch 绑定文件 | 能，但需显式确认 | `epoch-apply --confirm rotate-epoch`，先验证备份；非 `capacity` 原因还需 `--force-reason <reason>` |
| 改 `[management].epoch` | **不能** | 需要改成员 toml，工具只生成建议值 |
| 重建成员表 / ACL / IPAM | 部分 | 从导出的 TOML 用 `network apply` 重新提交，**签名与逐条审批要人做** |
| 重新 bootstrap 与验证收敛 | 部分 | 启动与观察能自动化，收敛判定要人看 |

工具**不会**删除任何东西，除非同时满足：给了绝对路径的 `--backup-dir`、备份逐文件 SHA-256 校验通过、命令行带 `--confirm rotate-epoch`。若原因不是 `capacity`，还必须用 `--force-reason <reason>` 明确覆盖——工具不会把「先查分叉」或「重启试试」当成已完成的判断。它不做网络操作，也不改成员 toml。

## 分步操作

下面的命令全部在**成员停止**后执行。读路径不加锁，运行中的成员会持续写这些文件；工具无法仅凭改只读打开证明成员已停。

### 1. 停全网成员

```bash
sudo systemctl stop bee@office.service
```

确认进程真的退出（`systemctl status bee@office.service` 显示 inactive，且没有残留 `bee` 进程）。系统调用可能阻塞，停止响应超时不等于停止成功。

### 2. 每台先只读核对

在任何写入之前，确认每台读到的是同一个治理上下文、且确实锁死：

```bash
bee admin governance epoch-inspect /var/lib/bee/state/management.state
```

```text
state_file          /var/lib/bee/state/management.state
network             0324627c...
owner               819d4d34...
governance key      c81ed8a1...
epoch               1
head                21 944c8c98...
unavailable         true
reason              capacity
capacity (ops 21)
  material  4194103 / 4194304
  image     5881589 / 8388564
  [epoch-bound       ] /var/lib/bee/state/management.state (16777324 bytes)
```

把所有节点的 `network`、`governance key`、`epoch` 对一遍。不一致就先停下——那不是容量问题，是分叉或配置错误。

### 3. 每台导出旧治理

```bash
bee admin governance epoch-export /var/lib/bee/state/management.state \
  --realm <REALM> --output /root/epoch-<OLD>/network.toml
```

`--realm` 取成员 toml 的 `[management].realm`。不带 `--output` 时写到 stdout。

这一步是安全的，随时可跑：它只读双槽并挑选 generation 较新的那一份，不改任何字节。**锁死的链也能导出**，因为导出走的是跳过 `unavailable` 拦截的抢救视图，而线上 `network.export` 在锁死时一定拒绝。

导出的 TOML 就是重建的输入，格式与 `network.export` 完全相同。

### 4. 每台备份并校验

```bash
bee admin governance epoch-backup /var/lib/bee/state/management.state \
  --backup-dir /root/epoch-<OLD>/backup
```

```text
backed up 3 file(s) to /root/epoch-1/backup; each copy verified by SHA-256
```

（`3` 是该成员实际存在的 `drop` 文件数，逐台不同；实测一台只有 `management.state` 时输出 `backed up 1 file(s)`。）

它逐个复制并比对 SHA-256，任何一份不一致就失败。备份目录里保留了相对 `state_dir` 的结构（`service/x` 不会和顶层 `x` 冲突），并拒绝覆盖已有备份。

独立核对一次：

```bash
sha256sum /var/lib/bee/state/management.state \
          /root/epoch-<OLD>/backup/management.state
```

两个哈希必须相同。

### 5. 每台换 state

先看计划，它不写任何东西：

```bash
bee admin governance epoch-plan /var/lib/bee/state/management.state \
  --backup-dir /root/epoch-<OLD>/backup --epoch <NEW>
```

```text
epoch rotation plan
  state_file   /var/lib/bee/state/management.state
  from epoch   1
  to epoch     2
  backup dir   /root/epoch-1/backup

  drop:
    - /var/lib/bee/state/management.state (epoch-bound, 16777324 bytes)

  keep:
```

`drop` 里有三类文件，原因不同：

| 原因 | 文件 | 为什么必须删 |
| --- | --- | --- |
| `epoch-bound` | `management.state`、`management.state.ipam`、`member.sequence` | 前缀直接含 epoch。新 epoch 下重开会以 `MANAGEMENT_STATE_CONTEXT`（治理/地址）或 `MANAGEMENT_BINDING_CONFLICT`（成员日志）拒绝 |
| `initialize-blocked` | `member.sequence.auth`、`service/service.sequence`、`service/service.state`、`service/guest.budget` | 前缀**不含** epoch，内容在新 epoch 下仍可读，但成对检查拒绝"预置伙伴 + 新建一半"，一次性首启无法表达"新建成员日志、复用服务事实" |
| `preserved` | `identity`、`ticket` | 成员身份不因换 epoch 改变 |

确认无误后执行，必须带确认短语：

```bash
bee admin governance epoch-apply /var/lib/bee/state/management.state \
  --backup-dir /root/epoch-<OLD>/backup --epoch <NEW> --confirm rotate-epoch
```

原因不是 `capacity` 时，`epoch-plan` 会先打印警告，`epoch-apply` 也会拒绝，直到你补上与磁盘一致的原因：

```bash
bee admin governance epoch-apply /var/lib/bee/state/management.state \
  --backup-dir /root/epoch-<OLD>/backup --epoch <NEW> --confirm rotate-epoch \
  --force-reason disabled
```

这是刻意的摩擦：`fork` 应先查分叉来源，`disabled` 往往重启即可恢复。`--force-reason` 只覆盖这一个判断，不跳过备份校验。

```text
removed 1 epoch-bound file(s); start the member with the new [management].epoch to create a fresh state
```

（`1` 是实测值：那台只存在 `management.state`。计数是实际删掉的文件数。）

`epoch-apply` 会**重新读盘重算计划**，再逐文件复核备份哈希，全部通过才开始删。它们全部成功后才 `fsync` 各父目录。任一环失败都不会留下"删了一半"的状态：删除前已经把要删的集合验证过一遍。

它**不创建**新 epoch 的 state 文件；那由成员下次以 `initialize = true` 启动时完成（实测新 epoch 建出 `head=0` 的空链，旧 epoch 重开被 `MANAGEMENT_STATE_CONTEXT` 拒绝）。

### 6. 改配置

成员 toml 的 `[management]` 里只改 `epoch`：

```toml
[management]
state_file     = "/var/lib/bee/state/management.state"
root           = "<GOVERNANCE_PUBLIC>"
epoch          = 2          # ← 只改这里
realm          = "<REALM>"
signer_file    = "/run/bee/admin.id"
initialize     = true       # ← 首次启动新区块链时必须为 true
```

`epoch-inspect` 已经打印了 `governance key`，`epoch-export` 的 TOML 里有 `network` 与 `realm`，用它们填充，不要手抄。

`initialize = true` 只在这**一次**启动有效。它让治理、成员日志、服务对与 Guest 账本一起以新建模式打开。

**注意**：如果成员配置顶层还有 `initialize`，它独立控制成员日志等状态，两个开关不能混用。首次启动 `.first-start` 标记的判定不受配置的 `initialize` 覆盖，见[只用于未投入使用的首启失败](operations.md#只用于未投入使用的首启失败)。

### 7. 重建治理

先从某个成员启动，拿到管理 socket，再按导出的 TOML 提交：

```bash
bee admin network plan /root/epoch-<OLD>/network.toml
bee admin network apply /root/epoch-<OLD>/network.toml \
  --signer <ROOT_IDENTITY> --admin-key <ROOT_IDENTITY> --wait
```

导出文件里的 `epoch` 是**旧值**，这是刻意的：它是旧链的事实记录。新区块链的 `state.epoch()` 是 `<NEW>`，直接提交会以 `NETWORK_CONFIG_CONTEXT_MISMATCH` 拒绝（比较在 `plan_network_declarations` 里，`desired.epoch != current.epoch`）。提交前只改这一个字段：

```bash
sed -i 's/^epoch = .*/epoch = <NEW>/' /root/epoch-<OLD>/network.toml
```

`network` 与 `realm` 不要动。改 epoch 是操作者的显式决定，不是工具替你做的。

重建顺序受依赖约束：`network apply` 会按成员的依赖顺序排列 action，但**授权仍是逐条治理判断**。`apply` 不是原子操作，中途失败会打印已提交的 OpId，重跑前先核对 head。

地址池与保留会随 `[[ip_pools]]` / `[[ip_reservations]]` 重建，但 `.ipam` 的本地地址状态是空的：地址需要重新按策略分配。Guest 预算账本同理从零开始。

### 8. 重新 bootstrap 与验证

逐台以新配置启动：

```bash
sudo systemctl start bee@office.service
bee member status --json | jq '.management'
```

要看到：

```json
{"enabled": true, "ready": true, "unavailable_reason": "ok", ...}
```

然后确认收敛：

```bash
bee admin governance head          # 每台 head 应一致
bee admin member list              # 重建后的成员表
bee admin acl list                 # 重建后的 ACL
bee admin ipam pools               # 重建后的地址池
```

最后做**双端业务往返**。单端发送计数、TUN ready 或网关租约都不等于交付。

## 排障

| 错误码 | 含义 | 处理 |
| --- | --- | --- |
| `MANAGEMENT_BINDING_CONFLICT` | `member.sequence` 的前缀里记录的治理公钥、epoch、realm 或 `state_file` 与当前配置不符 | 换 epoch 后必然出现，说明旧的 `member.sequence` 没删。用 `epoch-inspect` 看 `epoch-bound` 列表，补做 `epoch-apply` |
| `MANAGEMENT_BAD_EPOCH` | 收到同步包里的 epoch 与本地不同 | 旧 epoch 节点会被静默拒绝。逐台确认都换到了同一 epoch |
| `MANAGEMENT_STATE_CONTEXT` | `management.state` 的前缀（network/owner/root/epoch）与打开参数不符 | 通常是新 epoch 指向了旧文件。确认 `state_file` 已删且 `epoch` 已改 |
| `IPAM_CONTEXT` | `.ipam` 的前缀（多一个 `realm`）不符 | 同上的 `.ipam` 版本：确认 `management.state.ipam` 已删 |
| `MANAGEMENT_STATE_EXISTS` | `initialize = true` 但文件已存在 | 上一步没删干净，或成员被启动了两次 |
| `MANAGEMENT_STORE_HEALTHY` | 对健康链执行 `epoch-plan`/`epoch-apply` | 工具拒绝用删文件代替治理。健康的链用 `network apply` 前进 |
| `MANAGEMENT_ROTATION_NOT_CAPACITY` | 对非 `capacity` 原因执行 `epoch-apply`，且没有提供匹配的 `--force-reason` | 先按上表确认该原因没有更便宜的恢复路径；确实要删时补 `--force-reason <reason>` |
| `BACKUP_MISSING` / `BACKUP_DIGEST_MISMATCH` | 备份不存在或与原件不一致 | 先补做 `epoch-backup`。不要跳过校验强行删 |
| `MANAGEMENT_RESET_NOT_CONFIRMED` | `--confirm` 不是 `rotate-epoch` | 这是刻意的：防止脚本或手滑误删 |
| `MANAGEMENT_EPOCH_NOT_ADVANCED` | `--epoch` 不大于文件里的 epoch | 新 epoch 必须严格更大 |
| `MEMBER_STATE_FORMAT_INCOMPATIBLE` | `member.sequence` schema 不匹配 | 旧版本文件；换 epoch 时本就会删，若出现说明该删的没删 |

## 回滚

只有在**备份完好**时才能回滚。工具删掉的是 epoch 绑定文件，备份目录里是它们的字节副本。

1. 停成员：`sudo systemctl stop bee@office.service`
2. 把 `epoch-apply` 删掉的文件按原相对路径拷贝回去：

   ```bash
   cp -a /root/epoch-<NEW>-failed/backup/. /var/lib/bee/state/
   ```

3. 校验：

   ```bash
   bee admin governance epoch-inspect /var/lib/bee/state/management.state
   ```

   `epoch` 应回到旧值，`unavailable` 仍为 `true`、`reason` 仍是 `capacity`——**回滚是把锁死的旧链放回去，不是修好它**。

4. 把 `[management].epoch` 改回旧值，`initialize = false`，再启动。

回滚的边界：

- 旧链仍是锁死的。回滚只在需要保留旧链做审计、或新 epoch 建错想重来时有用。
- 已经在新 epoch 里提交过的治理事实不会因为回滚旧文件而消失，也不会被合并回来——它们是两条独立的链。
- `identity` 与 `ticket` 从未被删，不需要回滚。
- 如果备份也丢了，就没有回滚路径。这正是不让工具自动删除、并要求显式确认的原因。

## 工具边界

`bee admin governance epoch-*` 全部**离线**运行：不连 socket、不读写除目标文件外的任何持久状态。`epoch-inspect`、`epoch-export`、`epoch-plan` 是只读的，随时可跑；`epoch-backup` 只写 `--backup-dir`；只有 `epoch-apply` 会删文件，且必须同时具备备份、哈希校验、确认短语，以及（非 `capacity` 原因时）匹配的 `--force-reason`。

它们**不做**的事：停进程、改成员 toml、连网、签名、提交治理、判断收敛。这些需要人工协调与治理根签名。
