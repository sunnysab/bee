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

### 3.1 不写 JSON 的签发形式

同一份签票逻辑还有一个参数形式，不需要落一份 JSON 配置：

```bash
mesh-lab ticket-issue --authority FILE --network HEX --subject HEX --out FILE \
  [--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]
```

- 四个必选选项 `--authority`、`--network`、`--subject`、`--out` 必须按这个顺序给出；可选选项在它们之后、顺序任意。重复、未知或缺值的选项一律按参数错误拒绝（`BAD_PROVISION_ARGUMENTS`），不会静默忽略。
- `--revision` 缺省为 1。
- `--valid-seconds N` 的取值是 1–3600，`expires` 取签票时的 wall clock 加 N 秒。不给该项时签发长期票，`expires` 为 `u64::MAX`。
- `--relay` 授予中继资格；`--no-data` 不授予业务承载资格（`data` 为 false）；`--revoked` 把票据标记为撤销。
- `--revoked` 不能与默认的 `data` 同用：带资格又声明撤销的票据会命中 core 规则 `REVOKED_WITH_RIGHTS`。撤销票据要同时给 `--no-data`，也不要加 `--relay`，并配一个比已签发版本更高的 `--revision`。生成文件不会自动把撤销传播给其他节点。
- 旧的 JSON 形式 `mesh-lab ticket-issue <config>` 行为完全不变，两种形式共用同一段构造、签名、自校验与不覆盖发布代码。
- 输出同样只有 `ticket_issued` 与公开授权摘要，票据正文 189 字节写入 `--out`，不打印到 stdout。

## 4. 生成网络配置

设备在 `join` 之前需要一份管理员维护的网络配置。`network-profile` 从 Authority 身份直接生成这份文档，不需要手写 JSON：

```bash
mesh-lab network-profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE \
  --bind ADDR --endpoint HOST:PORT [--endpoint HOST:PORT] \
  [--dht-bootstrap IP:PORT]... [--alias NAME] <output>
```

- 必选选项 `--authority`、`--bootstrap-public`、`--bootstrap-ticket`、`--bind` 按此顺序；`--endpoint` 与 `--dht-bootstrap` 是紧随其后的重复选项，`--alias` 再次之，最后一个位置参数是输出路径。形状不符即 `BAD_PROVISION_ARGUMENTS`。
- `--bind` 是本机监听地址，`--endpoint` 是本机要钉住的对端 bootstrap 地址。两者是不同机器的地址，不互相推导，也不从其一派生其二。profile 总要钉一个 bootstrap，所以 `--endpoint` 至少一个、最多两个，缺了就是参数错误，而不是生成一份指向自己的文档。
- `--dht-bootstrap` 最多 4 项，只接受 IPv4 字面 `地址:端口`。给了才写进文档。
- `--alias` 缺省为 `bee`。
- network 由 Authority 公钥派生，不接受外部传入的 NetworkID；`authorities` 只写这一把签发公钥；`scope` 固定为 `isolated`。首装固定私网 bootstrap，不生成公网监听入口。
- 生成前先用 `onboarding::Profile` 校验将要写出的字节，失败返回 `NETWORK_PROFILE_INVALID`，磁盘上不留文件。
- 输出文件绝不覆盖：目标已存在时返回 `NETWORK_PROFILE_EXISTS`。输出文件的父目录必须由 root 或当前 euid 所有、不是符号链接、组与其他用户不可写，否则 `UNSAFE_PROVISION_CONFIG_FILE`。
- 成功输出 `network_profile_created`，含 `network`、`alias`、`authorities`、`bootstrap`、`bootstrap_endpoints`、`scope`、`path` 和下一步提示。

字段含义与 `join` 的读取规则见[部署到一台 Linux 主机](deployment.md#5-首次入网)。

## 5. 生成宿主 TUN 策略

以普通宿主 TUN 运行成员时，宿主助手读 `/etc/bee/host.json`。这份文档由 `host-config` 生成，操作员不需要手填 UID/GID：

```bash
sudo mesh-lab host-config [--member-config PATH] [--tun-name NAME] [--prefix CIDR]... <output>
```

- 必须由 root 执行，否则返回 `HOST_CONFIG_REQUIRES_ROOT`。
- 从 NSS 解析 `bee` 账户的登录 uid 与主组 gid：查不到账户返回 `HOST_CONFIG_ACCOUNT_MISSING`；uid 或 gid 为 0、或主组名不是 `bee`，返回 `HOST_CONFIG_ACCOUNT_INVALID`。
- 缺省 `--member-config /var/lib/bee/member.json`、`--tun-name bee`、`--prefix 172.29.0.0/16` 与 `--prefix fd42:6::/64`（成员 NodeIP 的两段派生空间）。`--member-config` 必须是绝对路径；`--tun-name` 不超过 15 个字符；`--prefix` 可重复、最多 16 个，给了就整体替代缺省前缀。
- 前缀必须是规范形式：小写、不含主机位、完全压缩，且落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内，重复前缀也拒绝。越界分别对应 `HOST_PREFIX_FORMAT`、`HOST_PREFIX_HOST_BITS`、`HOST_PREFIX_SCOPE`、`HOST_PREFIX_OVERLAP`。
- 不写 `tun_gso` 字段，宿主入口因而保持默认关闭的读侧分段卸载。
- 生成的字节先过既有的宿主策略校验，再以 `O_EXCL`、0600 落盘。输出已存在时返回 `HOST_CONFIG_EXISTS`；输出文件的父目录必须 root 所有、不是符号链接、组与其他用户不可写。
- 成功输出 `host_config_created`，含 `path`、`member_config`、`runtime_uid`、`runtime_gid`、`tun_name`、`allowed_prefixes` 与 `tun_gso: false`。

## 5. 接入 `bee` 服务

设备入网到以 systemd 服务运行的形态时，使用 `identity-create`、`ticket-issue`、`network-profile`、`host-config` 与 `join` 这一组入口，完整路径见[部署到一台 Linux 主机](deployment.md)。其中 `host-config` 与 `network-profile` 分别取代了手写宿主 JSON 与手写管理员网络配置，不再需要手填 UID/GID 或 NetworkID。

## 6. 接到成员运行入口

设备使用已有成员配置中的 `identity_file`、`ticket_file`、`roots` 和 `bootstraps`。运行入口和状态要求见[运行、持久状态与恢复](operations.md)，配置细节见[常驻成员](member-daemon.md)。票据只证明 Authority 授权，实际连接仍要完成 Cookie、Noise 和 READY。

受管网络还必须由有权限的管理员通过管理端提交 AddMember，并按需配置 ACL 和地址池。这三个命令不会替代该治理提交，也不会自动建立主机 TUN 或路由。常驻运行业务 namespace 由协调器准备；需要普通宿主 TUN 时使用 `member-host`。

## 出错和重试

- 文件存在时拒绝覆盖；符号链接、宽权限身份或不合要求的配置文件拒绝读取。
- 普通失败返回非零退出码，stderr 以 `PROVISION_FAILED` 开头，不打印配置或私钥。
- 票据采用不覆盖的原子发布；`PROVISION_PUBLISH_UNCERTAIN` 表示发布后的目录同步失败，目标可能已经完整存在。保留文件，按公开授权信息和原票据校验规则核验，不能自动覆盖重试。
- 状态丢失或损坏后的恢复使用[安全重新入网](member-rejoin.md)。给旧身份重新签票不能修复序号、授权 floor 或管理状态。
