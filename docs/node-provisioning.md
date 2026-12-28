# 身份、成员票据与入网材料

设备在本机生成并持有私钥，Authority 只接收公开密钥。创网时先选定 NetworkID 与受信任的 Authority；加入既有网络时，从可信渠道独立核对这些值。成员票据不授予管理员、服务或地址分配权限，受管网络还需根确认的成员、ACL 和地址治理状态。

NetworkID 是 6 字节的短编号，配置与命令行使用 12 位小写十六进制。旧的 32 字节 NetworkID 与当前协议和持久化格式不兼容。部署时须重新建网、签发票据和生成治理及跨网材料；直接截短旧编号无法转换签名对象。

## 创网与创建设备身份

用 `bee network create home [--name NAME] [--cidr CIDR]...` 创建新网络。这里的 home 是管理员目录，默认显示名取目录名，既不是本地注册实例名，也不能替代网络 ID。输出目录必须不存在，父目录必须已存在。命令生成 `authority.identity`、`network.toml` 和签名的 `genesis.snap`，其中同一管理员身份同时作为 Authority 和治理根；妥善备份并保护该私钥。初始快照没有成员、票据或 ACL，也不生成设备配置。网络声明 `network.toml` 最多 8 MiB，离线签发时它和 `genesis.snap` 均须为当前用户或 root 持有的 0600 普通文件。使用 `--authority FILE` 可复用既有治理根身份创建新纪元目录，网络 ID 保持由该根公钥派生；旧治理状态与成员配置需按当前格式重新签发。

如需让成员通过名称访问，创建网络时指定 `--dns-domain office.bee`，签发时用 `bee network invite --name laptop` 指定节点短名。名称绑定到成员身份，地址由治理视图提供，不需要逐台维护静态地址表。成员还需启用[本地 DNS 监听](member-daemon.md#magic-dns)。

`network create`、`network profile`、`network invite` 和 `network member refresh` 默认显示文本。脚本读取时加 `--json`。

可以重复使用 `--cidr` 指定不重叠的 IPv4 或 IPv6 地址池，支持双栈；未指定 `--cidr` 时自动生成随机 IPv6 ULA `/48`，每个地址池都会以 `CIDR: 地址/前缀` 输出，便于复制。地址必须是规范网络前缀，不能带主机位；IPv4 不允许默认路由、未指定、广播、组播、回环或链路本地地址，不能与保留 VIP 段重叠。IPv6 必须位于 `fd00::/8`，前缀长度至少为 `/48`，且不能与保留 VIP 段重叠。

在各自的 Linux 主机上先建立受保护的目录（0700）。以下路径均为绝对路径；创建命令不补父目录、不覆盖已有文件。

```bash
# Authority 主机：查看由 network create 创建的管理员身份
bee identity show /absolute/admin/network/authority.identity

# 设备主机；可以用 member init 根据可信 profile 创建同一位置的身份
bee identity create /absolute/device/identity
bee identity show /absolute/device/identity
```

默认显示身份文件路径、公钥和标识符。脚本读取时请加 `--json`。JSON 中的 `public` 是签发所需公钥，`node` 是派生 NodeID。只有用某公钥作为创网根时，输出的 `network` 才是所建网络的 NetworkID；设备身份输出该字段不表示设备已加入网络。不要传输私钥。用入网 profile 创建设备身份的命令为 `bee member init <profile> <state-dir>`，它在该目录内创建 `identity`。

`member init`、`member discovery`、`member join` 和 `member host-config` 默认显示文本。自动化脚本请显式指定 `--json`。

Linux 上，`member join --instance NAME` 将新配置的控制入口设为 `/run/bee/NAME/member.sock`。实例名由 1 到 32 个小写字母、数字或连字符组成，首字符不能是连字符。未指定时使用网络 ID 的 12 位小写十六进制文本。票据模式下使用 `--replace-config` 更新已有配置时，省略 `--instance` 会保留原控制入口。成员包模式用 `bee join`，默认控制入口为设备目录内的 `member.sock`，可用 `--instance NAME` 改用服务控制入口。入网只写设备文件，不会注册或启动系统服务。

## 离线成员包

`network invite` 和 `network member refresh` 先检查完整的命令行参数，再检查业务参数。存在未知参数时，命令优先报告未知参数；参数格式正确但地址无效时，仍返回 `NETWORK_BAD_ADDRESS`。

管理员从设备取得公钥后，执行 `bee network invite /absolute/admin/network --public HEX --out /absolute/member-package`。可选 `--address IP`、`--relay`、`--no-data` 与 `--valid-seconds N`（1–3600，默认 3600）。命令推进签名治理快照。显式指定 `--address IP` 时写入静态预留；未指定地址时，数据成员默认获得全网 `ALLOCATE_OWN_ADDRESS` 授权，设备启动后由该成员在成员池内自行申请动态地址，离线签发不再按地址顺序挑选或预留地址。该授权只允许成员为自己申请动态成员地址，不能创建或释放静态预留，也不能管理访客地址。`--no-data` 成员不获得地址分配授权。在线持有治理根签名器且未关闭 `auto_claim.auto_pin` 的节点会在首次观察到有效动态地址后自动写入 `pinned` 保留；声明文件中省略 `pinned` 记录不会释放它，需显式执行 `bee admin ipam release`。没有在线根签名节点时，动态地址只在运行时续租，不会自动固定为永久预留。包目录为 0700，包含 0600 的 `invite.tckt`、`member.tckt`、`governance.snap` 和 `membership.toml`，不含管理员声明或 Authority 私钥。使用 `--bootstrap TICKET IP:PORT` 后，包内另有 `bootstrap.tckt`。`--json` 结果的 `address` 只在成员存在 `static` 或 `pinned` 保留时为地址字符串，否则为 `null`。管理员离线后设备仍可兑换。设备目录必须已有受保护的 `identity`，使用 `bee join /absolute/member-package /absolute/device`；配置默认写到该目录的 `member.toml`，也可用 `--config-output` 指定绝对路径。可在兑换时直接指定[监听地址和引导节点](#linux-双栈与多个引导节点)。

成员包中的 `membership.toml` 只记录根公钥、纪元、地址域和可选固定引导地址。它不是可信 profile，也不是可编辑的管理员声明。旧包请重新签发。先运行 `bee join PACKAGE DEVICE --check`，通过独立渠道核对 `root` 和 `network`；未提供根公钥时，包内签名只能证明材料相符，不能证明来源。安装时加 `--expect-root HEX --expect-network HEX`，不匹配时不写盘。设备目录默认为当前目录。Linux 可通过 `--host-config /absolute/host.toml` 选用已有宿主策略；显式 `bee up --config /absolute/device/member.toml --mode host` 才以 host 模式前台启动。

Linux 从成员配置文件所在目录解析省略的路径，不使用启动命令的工作目录。例如 `/srv/robot/member.toml` 默认使用同目录的 `identity`、`member.tckt`、`state/` 和 `member.sock`。`management.state_file` 默认是实际 `state_dir` 下的 `management.state`。显式路径优先；用 `--config-output` 把配置放在设备目录之外时，安装器会写出设备文件位置。多个实例应使用各自的私有目录，或显式指定不同路径。不要只移动省略路径的配置文件。

### 机器人使用普通成员配置

管理员执行 `bee network invite home --public HEX --address 10.97.0.2 --bootstrap /absolute/server/member.tckt 192.0.2.1:51820 --out robot`，把示例端点换成服务器实际可达的地址。机器人在已有身份的私有设备目录中执行 `bee join /absolute/robot --expect-root HEX --expect-network HEX`，再用 `bee up --config "$PWD/member.toml"` 前台试用。已注册的实例可用 `bee up NAME`。

以下示意设备目录为 `/srv/robot` 时生成的配置。尖括号代表从已验证材料取得的值；请使用安装器输出，不要照抄占位符。`initialize = true` 允许成员首次启动，治理部分的 `false` 要求恢复已安装的治理状态。

```toml
roots = ["<根公钥>"]
initialize = true
bootstraps = [{ ticket_file = "/srv/robot/state/bootstrap-<服务器节点ID>.tckt", endpoints = ["192.0.2.1:51820"] }]

[management]
root = "<根公钥>"
epoch = 1
realm = "<地址域>"
initialize = false
```

示例不授予签发、目录、中继或公开公告职责。固定入口只用于发现对端，不限制可访问的成员；机器人间隔离需另配访问规则。默认 userspace 不创建 TUN。

本机根据已验证材料和设备选项生成运行配置。Linux 省略 `--bind` 时在启动时自动选择可用网卡。若只希望监听某个接口或回环地址，请显式指定 `--bind`。Windows 默认使用本地回环临时端口。

新网络默认通过签名治理允许有效数据成员之间的节点访问；建网时可用 `--node-default deny` 改为默认拒绝。显式节点 ACL 优先于默认策略；默认策略不授予服务和访客等精确资源权限，报文过滤仍然生效。

旧网络缺少节点默认策略时，不会在离线签发或刷新时自动设置默认允许，已有签名治理权限保持不变。新成员声明不再指定互通组；刷新成员包不会改变权限。

按顺序添加多个成员后，先加入的成员需要使用 `bee network member refresh /absolute/admin/network --public HEX --out /absolute/new-package` 获取含后加入成员的最新快照，再使用新包入网。输出目录必须不存在，已存在会报 `File exists`。完整双成员流程见[快速开始](two-member-quickstart.md)。

**安全限制：**包内同时包含限时邀请票和永久证书。邀请过期只会阻止正常兑换，不能阻止持有旧包的人直接使用其中的永久证书；必须保护、销毁旧包并在需要时发布撤销。入网仍要求证明设备私钥的持有权，但没有在线裁决：同一设备私钥的多份副本可以同时使用同一证书。在线管理接口的 `tickets.issue` 仍仅签发限时票据。

撤销通过签名票据在网络中传播。票据本身有有效期（最长 1 小时），因此只有在该窗口内收到票据的节点才会执行撤销。离线超过该窗口的节点无法再验收这条撤销，永久证书仍可能被这些节点接受。需要可靠撤销时，应让节点在窗口内定期与网络同步，或使用治理链的 `RemoveMember`（要求在线同步）。当前不支持持久撤销同步：离线节点重新上线时不会先同步治理状态再接受业务。

Linux 上，`bee member join` 在终端中会为常见错误追加处理建议。重定向标准错误时只输出原有错误行。遇到 `JOIN_IDENTITY_REQUIRED`，请核对设备目录中的 `identity` 是否为签发时使用的身份。重新生成身份会改变公钥，原包无法用于新身份。遇到 `JOIN_CONFIG_EXISTS`，请核对配置输出路径及设备目录中的 `member.tckt` 和 `state`，避免覆盖已入网设备。

### 为在线治理已批准的成员签发包

Linux 管理员可以从节点当前已落盘的治理状态签发标准五文件包，无须也不得用旧 `genesis.snap` 添加成员。先确认在线治理操作已提交并物化、目标公钥对应的成员仍有效；停止持有该状态文件的节点。只读读取不获取节点锁，因此停机是必要前提。通过可信渠道核对网络 ID、epoch、realm、治理根和当前链头，`epoch-inspect` 可以查看本地存储的链头及上下文：

```bash
bee admin governance epoch-inspect /absolute/node/state/management.state --json
bee network member issue-committed \
  --state /absolute/node/state/management.state \
  --authority /absolute/admin/network/authority.identity \
  --network NETWORK_HEX --epoch EPOCH --realm REALM_HEX \
  --head-sequence HEAD_SEQUENCE --head HEAD_COMMIT_ID \
  --public DEVICE_PUBLIC_HEX --revision INVITE_REVISION \
  --out /absolute/packages/member-package
```

所有路径均为绝对路径，输出父目录须已存在，输出目录必须不存在，且输出不能位于状态文件目录或 Authority 私钥所在目录内。`--head-sequence` 与 `--head` 必须精确匹配读取到的链头，`--realm` 必须对应状态中的地址池。签发者必须同时是治理根与该网络的 Authority；命令验证公钥、有效成员及治理状态，在内存中生成当前状态的签名快照和声明，不写管理状态、不改离线网络目录。快照只保证所读状态与指定链头一致，不能自行证明链头是整个网络最新状态；若签发后治理继续变化，包不会自动更新。

`--revision` 是邀请票修订号，永久成员证书使用其后的修订号。此命令不维护修订号记录，管理员必须保证这两个修订号高于该主体此前所有已签发票据，并协调并发签发；不能与离线 `add`/`refresh` 的修订号分配独立重复使用。邀请有效期可通过 `--valid-seconds` 设置为 1–3600 秒，默认 3600 秒。签发结果与上面的离线成员包相同，可按下方 Windows 流程导入。证书永久有效，治理成员过期或撤销仍受治理状态约束；保护旧包并及时同步撤销。

### Linux 双栈与多个引导节点

使用离线成员包时，可在入网命令中直接写入监听和引导设置。可交替指定 `--bind` 和 `--bootstrap`，`--config-output` 各限一次。下面的示例假设设备已生成身份，使用文档示例地址，部署时换成本机地址和可信对端地址。

```bash
bee join /absolute/member-package \
  --bind 192.0.2.10:51820 --bind '[2001:db8::10]:51820' \
  --bootstrap /absolute/peers/east.tckt 192.0.2.11:51820 \
  --bootstrap /absolute/peers/east.tckt '[2001:db8::11]:51820' \
  --bootstrap /absolute/peers/west.tckt 192.0.2.12:51820 \
  /absolute/device
```

可重复指定 `--bind`，监听项按声明顺序保存，不能重复。Linux 支持字面地址或接口名，Windows 成员包入网只接受字面地址。监听项不设四项上限，生成的配置仍须符合文件大小限制，启动时还须能绑定相应端口。最多声明四个引导节点，每个引导节点最多四个候选地址。同一路径的票据归为一个节点，候选地址按输入顺序保存。不同节点不能共用同一端点。Linux 和 Windows 使用成员包入网时，`--bootstrap` 指定的对端票据必须已就位。Bee 核对网络、签名、有效期和对端身份，将票据保存到本机 `state` 目录，生成的配置不再依赖导入路径。Linux 上输入票据须归当前用户所有，权限为 `0600`。详见[双成员快速开始](two-member-quickstart.md)。

### Windows 用户态成员

`bee member init <profile> <state-dir>` 只适用于首次初始化。设备目录须已存在并受保护；若已有 `identity` 或 `state`，命令会拒绝创建身份。身份遗失时请保留状态，从同一设备的一致备份恢复，不要删除状态后重试。

Windows 的 `bee member join` 使用完整成员包中的 `member.tckt` 作为 `--ticket`，还需要同包的治理快照和 profile 指定的引导票据。单独一张票据不能提供治理上下文。请使用本地受保护目录和字面监听地址。此入口不支持替换已有配置、指定实例名、设置公告或使用声明私有 DHT 引导的 profile。

在 Windows MSVC 上用 `cargo build --locked -p bee-cli` 构建 `bee.exe`。以下示例使用 Windows PowerShell 5.1 和本地 NTFS。首次入网时，让 Bee 在当前账号的 `LOCALAPPDATA` 下创建专用目录。已有身份请用 `identity show` 读取公钥，保留原身份和状态。

```powershell
$bee = '.\target\debug\bee.exe'
$device = "$env:LOCALAPPDATA\BeeMember"
$identity = & $bee identity create --json "$device\identity" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw '身份创建失败' }
$identity.public
```

如需准备私有 DHT 发现材料，先取得可信网络 profile。它必须声明 `dht_bootstrap`，且 `bootstrap.ticket_file` 须指向本机可验证的引导节点票据。profile、票据和导入的密钥均使用受保护的本地绝对路径。已有共享密钥时执行：

```powershell
& $bee member discovery --json --secret "$device\shared.secret" "$device\network.toml" $device
if ($LASTEXITCODE -ne 0) { throw '发现材料准备失败' }
```

仅在首次生成共享密钥时省略 `--secret` 及其参数。确认输出 `discovery_ready` 并核对 `network`。命令在 `$device` 下创建 `discovery.secret` 和 `discovery.seeds`，不覆盖已有文件。`--announce` 或 profile 中的 `announce = true` 表示允许公告；此命令不启动 DHT，也不修改运行配置。

只把 `public` 交给 Linux 管理员。通过可信渠道取得对应的离线成员包，独立核对网络和 Authority。将 `$source` 指向仅可信账号可访问的已解包目录。普通复制或解压可能丢失受保护的 DACL。以下命令复用 Bee 创建的目录和身份文件的访问权限，在创建目标时设置 `OWNER RIGHTS`，不会复制私钥或覆盖已有文件。

```powershell
$source = "$env:LOCALAPPDATA\BeeIncoming"
$ErrorActionPreference = 'Stop'
$package = Join-Path $device 'package'
if (Test-Path -LiteralPath $package) { throw '目标包目录已存在' }
$dirAcl = [IO.Directory]::GetAccessControl($device)
$fileAcl = [IO.File]::GetAccessControl("$device\identity")
[IO.Directory]::CreateDirectory($package, $dirAcl) | Out-Null
$files = @('invite.tckt','member.tckt','governance.snap','membership.toml')
if (Test-Path -LiteralPath (Join-Path $source 'bootstrap.tckt')) { $files += 'bootstrap.tckt' }
foreach ($name in $files) {
    $inputFile = [IO.File]::OpenRead((Join-Path $source $name))
    try {
        $outputFile = [IO.FileStream]::new(
            (Join-Path $package $name), [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None,
            4096, [IO.FileOptions]::None, $fileAcl)
        try { $inputFile.CopyTo($outputFile) } finally { $outputFile.Dispose() }
    } finally { $inputFile.Dispose() }
}
& $bee join $package $device
if ($LASTEXITCODE -ne 0) { throw '成员包导入失败' }
```

输出 `joined` 后，核对 `network` 和 `node`。如果出现 `unsafe protected object`，检查整个路径的权限和重解析点。即使新目录的权限正确，`TEMP` 等上级目录也可能不满足要求。详见[Windows 成员库](development.md#windows-成员库)。

在当前终端执行 `& $bee member run --mode userspace "$device\member.toml"`。在另一个终端使用同一账号，从仓库根目录查询状态和停止成员。

```powershell
$bee = '.\target\debug\bee.exe'
$identity = & $bee identity show --json "$env:LOCALAPPDATA\BeeMember\identity" | ConvertFrom-Json
$pipe = "\\.\pipe\bee-member-$($identity.node)"
& $bee member status --socket $pipe --json
& $bee member stop --socket $pipe
```

可按原配置重启；前台也响应 Ctrl+C 和 Ctrl+Break。生成的配置默认监听 loopback 临时端口；与其他设备建立连接时，须配置本机的具体监听地址及对端的 bootstrap 票据和端点。Windows 使用受保护的治理、IPAM、成员序号与授权状态，可选签名管理端点只支持查询。本入口不打开 TUN，不装载 Linux 服务注册表，也不支持 host、Guest、DHT 或端口映射配置。

### Android 离线治理视图

Android 节点使用签名的 `governance.snap` 建立只读治理视图，并通过内存中的 IPAM 仲裁静态地址；成员权限、ACL 和地址校验仍由数据面执行。Android 不在线同步治理状态，也不接收动态地址声明。快照仅反映签发时的状态：管理员后续更改成员或策略后，需要运行 `bee network member refresh` 并重新向设备导入刷新后的成员材料。首次导入只验证快照的签名与网络上下文，不能证明它是最新版本，也不能防止首次导入旧快照。

Android 的 `node.toml` 需要 `[management]` 中的 `snapshot_file`、`root`、`epoch` 和 `realm`。治理根必须是本机配置的受信 Authority。快照文件必须由应用 UID 所有，仅允许该 UID 访问。

启动前需要在应用私有的 `files` 目录准备 `node.toml` 和 `tunnel.conf`。前者指向身份、票据和治理快照，后者配置 Android VPN。下面的示例假设治理已为本机分配 `10.82.0.2`，对端位于 `10.82.0.0/24`。按实际授权替换地址和路由。

```ini
address=10.82.0.2/32
route=10.82.0.0/24
```

Apiary 的「启动 VPN」只启动已配置的成员。授权后，`VpnService` 建立 MTU 为 1280 的 TUN 并交给节点。Apiary 自身流量绕过 VPN。界面显示本机隧道状态，跨设备连通性需用其他应用验证。

## 签发、更新与撤销票据

```bash
bee ticket issue --authority FILE --network HEX --public HEX --out FILE \
  [--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]
```

各选项顺序不限。脚本读取签发摘要时请加 `--json`。`--network` 为 12 个小写十六进制字符，`--public` 为 64 个小写十六进制字符。默认 revision 为 1，默认授予业务资格、不授予中继；`--valid-seconds` 取 1–3600，不给则签发长期票据。更新必须使用更大 revision 和新输出文件。签发撤销票据加 `--revoked --no-data`，不要加 `--relay`；生成文件并不自动将撤销传播给其他节点。

也可用 `bee ticket issue /absolute/admin/issue.toml`，输入为 0600 TOML：`authority_file`、`output_file`、`network`、`subject_public`、`revision`、`not_before`、`relay`、`data`、`revoked` 均必填。`not_before` 是已生效的 Unix 秒；`expires` 可省略、填 `"never"`，或填 `not_before` 后最多 3600 秒的未过期 Unix 秒整数。输出是 163 字节的票据文件，stdout 只有公开摘要。将票据交给对应设备，核对签发者、网络、主体和有效期。

Linux 与 Windows 均提供 `bee ticket issue`。Linux 的输入与输出文件须为当前用户所有的 0600 普通文件；Windows 须放在当前用户的私有目录中，工具核验目录所有者和 DACL。输出文件不可覆盖已有文件。

## 创建入网 profile

为每台设备分别生成 profile：`--bind` 是设备本机监听地址，`--endpoint` 是钉住的 bootstrap 的远端地址，不是本机的外部地址。

`--bind` 首选 `IFACE:PORT`（例 `eno1:47817`）：成员在启动时把接口展开为该接口当时的全局单播地址，前缀轮换、地址增减都不需要改配置。只有当地址确实稳定且必须精确钉住某一个时才写字面 `IP:PORT`——内网固定地址，或带公网固定地址的机器；其余情况（尤其 DHCP、SLAAC、上联前缀会轮换的主机）写死字面地址会在换址后拒绝启动，例如对着已轮换掉的 IPv6 前缀启动会报 `Cannot assign requested address`。

```bash
bee network profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE \
  --bind ADDR [--bind ADDR]... --endpoint HOST:PORT [--endpoint HOST:PORT]... \
  [--dht-bootstrap ROUTER]... [--alias NAME] <output>
```

选项可以按任意顺序给出；多个 `--bind`、`--endpoint` 和 `--dht-bootstrap` 按各自的出现顺序保存。

地址只接受有效单播形状（非通配、非组播且端口非零）。监听数量受配置文件大小和系统套接字资源约束，endpoint 限 1–4 项；监听既接受 `IFACE:PORT`，也接受字面 `IP:PORT`；接口名为 1–15 字节 ASCII 字母、数字或 `_-.`。接口条目在普通用户态 Direct UDP 成员中作为持续声明保存，按当前网卡快照展开为全局单播 IPv4 和 IPv6 地址（含私网和 ULA，不含回环、链路本地与组播），按声明顺序、接口内地址排序并去重；地址暂缺时成员进入等待，不再以 `BIND_INTERFACE_EMPTY` 退出，`bee doctor` 与 `node.status` 给出等待原因。字面地址固定使用该 IP，不跟随接口变化；其他受限后端仍在启动时严格展开。endpoint 可用可解析的域名，解析结果最终限 1–4 个。DHT bootstrap 最多八项，可用 `IPv4:PORT`、`[IPv6]:PORT` 或 `HOST:PORT`，运行条件见[连通性](member-connectivity.md#dht-查询与公告)。`--alias` 缺省 `bee`，允许 1–128 个 ASCII 字母、数字或 `_-.`。生成器从 Authority 派生 `network`，将公钥写入 `authorities`，并写入 `bootstrap.public`、`bootstrap.ticket_file`、`bind`、`bootstrap_endpoints` 和可选 `dht_bootstrap`。输入的对端票据路径在设备上也须指向正确的本地副本；两端目录布局不同则由管理员在交付前调整。

profile 本身须是 root 或调用方所有、权限 0600、≤64 KiB 的普通文件；命令不会跟随符号链接。受信任 Authority 列表为 1–4 个去重的公开密钥。可选 `announce = true` 表达 DHT 公告意愿，不等于取得公告资格，见[连通性](member-connectivity.md)。profile 不含宿主配置、治理 ACL 或管理员密钥。

## 写出设备配置

`bee member join --ticket FILE --network PROFILE <state-dir>` 读取 `<state-dir>/identity`；先核实目录为本用户所有的 0700 目录。可用 `--bind IFACE:PORT` 或 `--bind IP:PORT`（可重复指定）与 `--bootstrap-endpoint HOST:PORT` 分别整体覆盖监听和候选列表。接口条目保留到成员启动时展开；`scope = "loopback"` profile 的监听只接受 loopback 字面地址。域名只在生成本机配置时解析，不是运行期 watcher。配置 `dht_bootstrap` 时先执行 `bee member discovery`，再运行 `join`；密钥和种子的分发见[双成员快速开始](two-member-quickstart.md#准备并接入两台设备)。

`join` 验证本机票据、网络与身份，检查 bootstrap 公钥及已有票据；启用发现时 bootstrap 票据和发现材料必须存在。它将 profile 的 `alias` 写入成员 TOML 顶层，只生成本机配置，不启动进程或修改治理。缺省输出 `<state-dir>/member.toml`；`--node-config` 改用 `node.toml`，`--config-output PATH` 允许指定规范的绝对路径，两者互斥。直接运行所需字段见[成员配置](member-daemon.md)。

`--config-output` 仅决定文件写到哪里，不修改 systemd 单元，也不重启服务。随包模板通过注册表选取成员配置。以 `office` 为例，入网时指定 `--instance office --config-output /etc/bee/member/office/member.toml`，以 `bee` 身份执行，再按[原生软件包指南](../packaging/README.md#安装后的人工步骤)建立注册项。该选项的直属父目录须已存在、属于执行用户且不允许组和其他用户访问。离线成员包方式同样支持该选项，缺省也写入 `<state-dir>/member.toml`。不同路径的文件彼此独立，修改状态目录里的文件不会改变服务读取的配置。已有目标文件时不要直接重复首次入网；票据方式可用 `--replace-config` 替换目标配置并将旧文件保存为 `<name>.previous`，离线成员包方式不支持该选项。

配置、票据和身份必须具有各自要求的属主和权限。不覆盖是默认行为；遇到 `PROVISION_PUBLISH_UNCERTAIN`（CLI 以退出码 4 结束），目标可能已经完整发布，核验实际文件，不要盲目重试或覆盖。旧身份状态丢失不是票据续签能修复的问题，见[备份与恢复](operations.md)。
