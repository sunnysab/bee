# 创建设备身份与签发成员票据

设备在自己机器上生成私钥，管理员只接收公钥并签发成员票据。设备私钥不需要交给管理员。本流程使用身份文件（MKI1）和 MTK1 票据，命令只在 Linux 上可用。

## 准备

从仓库构建：

```bash
set -euo pipefail
cargo build -p bee-cli --locked
target/debug/bee --help
```

以下用 `bee` 代表该可执行文件。每台机器自行选择可信、当前用户拥有的绝对目录，权限设为 0700；目录及其父目录不能由其他用户任意替换。命令不自动创建父目录，文件路径必须是绝对路径，创建命令拒绝覆盖现有文件。

## 1. 管理员准备 Authority

首次创网时，管理员在自己的机器上创建并保留 Authority 身份：

```bash
bee identity-create /absolute/admin/authority.identity
```

输出 JSON 含 `event`、`public`、`node`、`network`。创网时可选用其中派生的 `network` 作为 NetworkID，并记录 `public` 作为受信任 Authority。加入既有网络时使用该网络已经确认的 NetworkID 和 Authority 集合，不因换一个签发者就更换网络。

Authority 私钥保留在原 0600 身份文件里。以后查看其公开信息：

```bash
bee identity-show /absolute/admin/authority.identity
```

## 2. 设备自己生成身份

每台设备在自己的机器上执行：

```bash
bee identity-create /absolute/device/identity
bee identity-show /absolute/device/identity
```

只把输出中的 `public` 提交给管理员，并核对接收公钥属于预期设备。输出中的 `node` 是该公钥派生的 NodeID。这里的 `network` 是这个公钥作为创网根时的派生值，**不表示设备已经加入那个网络**；本次加入的网络由管理员签发的票据确定。

## 3. 管理员签发票据

管理员创建 0600 的 TOML 配置，例如 `/absolute/admin/issue.toml`：

```toml
authority_file = "/absolute/admin/authority.identity"
output_file = "/absolute/admin/device.ticket"
network = "<网络的64位小写十六进制NetworkID>"
subject_public = "<设备提交的64位小写十六进制公钥>"
revision = 1
not_before = 1794200000
expires = "never"
relay = false
data = true
revoked = false
```

`not_before` 必须改为当前有效的 UNIX 秒数，可用 `date +%s` 查询。`expires = "never"` 或省略 `expires` 表示既有的长期成员资格；有限票据的 `expires` 是不超过 `9223372036854775807` 的 TOML 整数，`expires - not_before` 必须大于零且不超过 3600 秒，签发时尚未生效或已经过期均拒绝。需要一小时票据时用 `not_before + 3600` 的实际整数值，TOML 不接受算式。

除 `expires` 外所有字段都必填，未知字段、重复字段、错误类型和大写十六进制均拒绝。`relay`、`data` 分别控制中继与业务资格；成员资格不自动赋予管理员或服务访问权限。

```bash
bee ticket-issue /absolute/admin/issue.toml
```

成功输出 `ticket_issued` 和公开授权摘要，189 字节票据写入 `output_file`，stdout 不输出票据正文。将票据文件交给对应设备，并通过可信渠道核对 NetworkID 和 Authority 公钥。不要传送 Authority 或设备私钥。

修改同一设备的票据时，必须使用比已签发版本更高的 `revision`，并选择新的输出路径；工具不会猜测或重置接收方的持久授权 floor。撤销票据使用更高 revision、`revoked: true`、`relay: false`、`data: false`；生成文件不会自动把撤销传播给其他节点。

### 3.1 不写 JSON 的签发形式

同一份签票逻辑还有一个参数形式，不需要落一份 JSON 配置：

```bash
bee ticket-issue --authority FILE --network HEX --subject HEX --out FILE \
  [--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]
```

- 四个必选选项 `--authority`、`--network`、`--subject`、`--out` 必须按这个顺序给出；可选选项在它们之后、顺序任意。重复、未知或缺值的选项一律按参数错误拒绝（`BAD_PROVISION_ARGUMENTS`），不会静默忽略。
- `--revision` 缺省为 1。
- `--valid-seconds N` 的取值是 1–3600，`expires` 取签票时的 wall clock 加 N 秒。不给该项时签发长期票，`expires` 为 `u64::MAX`。
- `--relay` 授予中继资格；`--no-data` 不授予业务承载资格（`data` 为 false）；`--revoked` 把票据标记为撤销。
- `--revoked` 不能与默认的 `data` 同用：带资格又声明撤销的票据会命中 core 规则 `REVOKED_WITH_RIGHTS`。撤销票据要同时给 `--no-data`，也不要加 `--relay`，并配一个比已签发版本更高的 `--revision`。生成文件不会自动把撤销传播给其他节点。
- TOML 配置形式 `bee ticket-issue <config>` 与参数形式共用同一段构造、签名、自校验与不覆盖发布代码；不接受 JSON 配置。
- 输出同样只有 `ticket_issued` 与公开授权摘要，票据正文 189 字节写入 `--out`，不打印到 stdout。

## 4. 生成网络配置

设备在 `join` 之前需要一份管理员维护的网络配置。`network-profile` 从 Authority 身份直接生成这份文档，不需要手写 JSON：

```bash
bee network-profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE \
  --bind ADDR --endpoint HOST:PORT [--endpoint HOST:PORT] \
  [--dht-bootstrap IP:PORT]... [--alias NAME] <output>
```

- 必选选项 `--authority`、`--bootstrap-public`、`--bootstrap-ticket`、`--bind` 按此顺序；`--endpoint` 与 `--dht-bootstrap` 是紧随其后的重复选项，`--alias` 再次之，最后一个位置参数是输出路径。形状不符即 `BAD_PROVISION_ARGUMENTS`。
- `--bind` 是本机监听地址，`--endpoint` 是本机要钉住的对端 bootstrap 地址。两者是不同机器的地址，不互相推导，也不从其一派生其二。profile 总要钉一个 bootstrap，所以 `--endpoint` 至少一个、最多四个，缺了就是参数错误，而不是生成一份指向自己的文档。
- `--endpoint` 可以是字面 `地址:端口`，也可以是可解析的 `域名:端口`：`join` 稍后读回同一个字段时走的就是这条有界解析规则，`network-profile` 因此不拒绝一个它自己会写进文档、加载器又会接受的写法。解不出来的名字仍是 `NETWORK_PROFILE_INVALID`，且不留下文件。`--bind` 与 `--dht-bootstrap` 仍然只接受字面地址。
- `--endpoint` 最多 4 项，`--dht-bootstrap` 最多 8 项；后者只接受 IPv4 字面 `地址:端口`。给了才写进文档。
- 所有地址只按单播形状校验：公网、私网、共享地址空间与 loopback 都接受，通配、组播与端口 0 拒绝。
- `--alias` 缺省为 `bee`。
- network 由 Authority 公钥派生，不接受外部传入的 NetworkID；`authorities` 只写这一把签发公钥。文档不带 `scope` 字段；需要自动打开 DHT 公告时，在生成的文档里加 `"announce": true`，或用 `bee discovery --announce`／`bee join --announce` 逐次打开。
- 生成前先用 `onboarding::Profile` 校验将要写出的字节，失败返回 `NETWORK_PROFILE_INVALID`，磁盘上不留文件。
- 输出文件绝不覆盖：目标已存在时返回 `NETWORK_PROFILE_EXISTS`。输出文件的父目录必须由 root 或当前 euid 所有、不是符号链接、组与其他用户不可写，否则 `UNSAFE_PROVISION_CONFIG_FILE`。
- 成功输出 `network_profile_created`，含 `network`、`alias`、`authorities`、`bootstrap`、`bootstrap_endpoints`（有 `--dht-bootstrap` 时还有 `dht_bootstrap`）、`path` 和下一步提示。

字段含义与 `join` 的读取规则见[部署到一台 Linux 主机](deployment.md#5-首次入网)。

## 5. 生成宿主 TUN 策略

以普通宿主 TUN 运行成员时，宿主助手读 `/etc/bee/host.json`。这份文档由 `host-config` 生成，操作员不需要手填 UID/GID：

```bash
sudo bee host-config [--member-config PATH] [--tun-name NAME] [--prefix CIDR]... <output>
```

- 必须由 root 执行，否则返回 `HOST_CONFIG_REQUIRES_ROOT`。
- 从 NSS 解析 `bee` 账户的登录 uid 与主组 gid：查不到账户返回 `HOST_CONFIG_ACCOUNT_MISSING`；uid 或主 gid 为 0 时返回 `HOST_CONFIG_ACCOUNT_INVALID`。
- 缺省 `--member-config /var/lib/bee/member.json`、`--tun-name bee`、`--prefix 172.29.0.0/16` 与 `--prefix fd42:6::/64`（成员 NodeIP 的两段派生空间）。`--member-config` 必须是绝对路径；`--tun-name` 不超过 15 个字符；`--prefix` 可重复、最多 16 个，给了就整体替代缺省前缀。
- 前缀按语义解析，接受等价 IPv6 拼写；不得包含主机位，且应落在 IPv4 私有地址或 IPv6 ULA（`fc00::/7`）内，重复前缀也拒绝。越界分别对应 `HOST_PREFIX_FORMAT`、`HOST_PREFIX_HOST_BITS`、`HOST_PREFIX_SCOPE`、`HOST_PREFIX_OVERLAP`。
- 不写 `tun_gso` 字段，宿主入口因而走自动协商（内核支持则启用读侧分段卸载，否则回退到普通 TUN）。要固定行为需管理员手写该字段。
- 生成的字节先过既有的宿主策略校验，再以 `O_EXCL`、0600 落盘。输出已存在时返回 `HOST_CONFIG_EXISTS`；输出文件的父目录必须 root 所有、不是符号链接、组与其他用户不可写。
- 成功输出 `host_config_created`，含 `path`、`member_config`、`runtime_uid`、`runtime_gid`、`tun_name`、`allowed_prefixes` 与 `tun_gso: "auto"`（该字段没有写进文档）。

## 5. 接入 `bee` 服务

设备入网到以 systemd 服务运行的形态时，使用 `identity-create`、`ticket-issue`、`network-profile`、`host-config` 与 `join` 这一组入口，完整路径见[部署到一台 Linux 主机](deployment.md)。其中 `host-config` 与 `network-profile` 分别取代了手写宿主 JSON 与手写管理员网络配置，不再需要手填 UID/GID 或 NetworkID。

## 6. 接到成员运行入口

设备使用已有成员配置中的 `identity_file`、`ticket_file`、`roots` 和 `bootstraps`。运行入口和状态要求见[运行、持久状态与恢复](operations.md)，配置细节见[常驻成员](member-daemon.md)。票据只证明 Authority 授权，实际连接仍要完成 Cookie、Noise 和 READY。

受管网络还必须由有权限的管理员通过管理端提交 AddMember，并按需配置 ACL 和地址池。这几个命令不会替代该治理提交，也不会自动建立主机 TUN 或路由。常驻运行业务 namespace 由协调器准备；需要普通宿主 TUN 时使用 `member-host [--policy FILE] <host-config>`，公网发现与端口映射的开关写在成员配置的 `connectivity` 里，见[自动发现、直连与中继](member-connectivity.md)。

## 出错和重试

- 文件存在时拒绝覆盖；符号链接、宽权限身份或不合要求的配置文件拒绝读取。
- 普通失败返回非零退出码，stderr 以 `PROVISION_FAILED` 开头，不打印配置或私钥。
- 票据采用不覆盖的原子发布；`PROVISION_PUBLISH_UNCERTAIN` 表示发布后的目录同步失败，目标可能已经完整存在。保留文件，按公开授权信息和原票据校验规则核验，不能自动覆盖重试。
- 状态丢失或损坏后的恢复使用[安全重新入网](member-rejoin.md)。给旧身份重新签票不能修复序号、授权 floor 或管理状态。
