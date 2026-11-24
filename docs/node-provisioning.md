# 创建设备身份与签发成员票据

设备在自己机器上生成私钥，管理员只接收公钥并签发成员票据。设备私钥不需要交给管理员。本流程使用身份文件（MKI1）和 MTK1 票据，命令只在 Linux 上可用。

## 准备

从仓库构建：

```bash
set -euo pipefail
cargo build -p mesh-lab --locked
target/debug/mesh-lab --help
```

以下用 `mesh-lab` 代表该可执行文件。每台机器自行选择可信、当前用户拥有的绝对目录，权限设为 0700；目录及其父目录不能由其他用户任意替换。命令不自动创建父目录，文件路径必须是绝对路径，创建命令拒绝覆盖现有文件。

## 1. 管理员准备 Authority

首次创网时，管理员在自己的机器上创建并保留 Authority 身份：

```bash
mesh-lab identity-create /absolute/admin/authority.identity
```

输出 JSON 含 `event`、`public`、`node`、`network`。创网时可选用其中派生的 `network` 作为 NetworkID，并记录 `public` 作为受信任 Authority。加入既有网络时使用该网络已经确认的 NetworkID 和 Authority 集合，不因换一个签发者就更换网络。

Authority 私钥保留在原 0600 身份文件里。以后查看其公开信息：

```bash
mesh-lab identity-show /absolute/admin/authority.identity
```

## 2. 设备自己生成身份

每台设备在自己的机器上执行：

```bash
mesh-lab identity-create /absolute/device/identity
mesh-lab identity-show /absolute/device/identity
```

只把输出中的 `public` 提交给管理员，并核对接收公钥属于预期设备。输出中的 `node` 是该公钥派生的 NodeID。这里的 `network` 是这个公钥作为创网根时的派生值，**不表示设备已经加入那个网络**；本次加入的网络由管理员签发的票据确定。

## 3. 管理员签发票据

管理员创建 0600 的 JSON 配置，例如 `/absolute/admin/issue.json`：

```json
{
  "authority_file": "/absolute/admin/authority.identity",
  "output_file": "/absolute/admin/device.ticket",
  "network": "<网络的64位小写十六进制NetworkID>",
  "subject_public": "<设备提交的64位小写十六进制公钥>",
  "revision": 1,
  "not_before": 1794200000,
  "expires": 18446744073709551615,
  "relay": false,
  "data": true,
  "revoked": false
}
```

`not_before` 必须改为当前有效的 UNIX 秒数，可用 `date +%s` 查询。示例中的最大 `expires` 表示既有的长期成员资格；有限票据的 `expires - not_before` 必须大于零且不超过 3600 秒，签发时尚未生效或已经过期均拒绝。需要一小时票据时用 `not_before + 3600` 的实际整数值，JSON 不接受算式。

所有字段都必填，未知字段、重复字段、错误类型和大写十六进制均拒绝。`relay`、`data` 分别控制中继与业务资格；成员资格不自动赋予管理员或服务访问权限。

```bash
mesh-lab ticket-issue /absolute/admin/issue.json
```

成功输出 `ticket_issued` 和公开授权摘要，189 字节票据写入 `output_file`，stdout 不输出票据正文。将票据文件交给对应设备，并通过可信渠道核对 NetworkID 和 Authority 公钥。不要传送 Authority 或设备私钥。

修改同一设备的票据时，必须使用比已签发版本更高的 `revision`，并选择新的输出路径；工具不会猜测或重置接收方的持久授权 floor。撤销票据使用更高 revision、`revoked: true`、`relay: false`、`data: false`；生成文件不会自动把撤销传播给其他节点。

## 4. 接到成员运行入口

设备使用已有成员配置中的 `identity_file`、`ticket_file`、`roots` 和 `bootstraps`。运行入口和状态要求见[运行、持久状态与恢复](operations.md)，配置细节见[常驻成员](member-daemon.md)。票据只证明 Authority 授权，实际连接仍要完成 Cookie、Noise 和 READY。

受管网络还必须由有权限的管理员通过管理端提交 AddMember，并按需配置 ACL 和地址池。这三个命令不会替代该治理提交，也不会自动建立主机 TUN 或路由。常驻运行业务 namespace 由协调器准备；需要普通宿主 TUN 时使用 `member-host`。

## 出错和重试

- 文件存在时拒绝覆盖；符号链接、宽权限身份或不合要求的配置文件拒绝读取。
- 普通失败返回非零退出码，stderr 以 `PROVISION_FAILED` 开头，不打印配置或私钥。
- 票据采用不覆盖的原子发布；`PROVISION_PUBLISH_UNCERTAIN` 表示发布后的目录同步失败，目标可能已经完整存在。保留文件，按公开授权信息和原票据校验规则核验，不能自动覆盖重试。
- 状态丢失或损坏后的恢复使用[安全重新入网](member-rejoin.md)。给旧身份重新签票不能修复序号、授权 floor 或管理状态。
