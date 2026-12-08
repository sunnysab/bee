# 安装 Apiary 桌面管理端（Arch Linux 软件包）

Apiary 是 bee 的桌面管理端。它不直接访问 bee 的成员 socket，而是连本机的特权桥
`/run/apiary/apiary.sock`：桌面进程以登录用户运行，桥由 systemd socket 按连接拉起、
以 `bee` 身份运行，把请求转给 bee 的成员/admin socket。桥只做转发，不生成密钥。

本指南面向 **Arch Linux 软件包** 安装。从源码直接跑 `pnpm dev` 的开发流程见根
[README](../../README.md#管理界面) 与[开发与测试](../development.md)；桥的实现与白名单见
[crates/bee-apiary-bridge/README.md](../../crates/bee-apiary-bridge/README.md)。

## 两个包

| 包 | 内容 | 谁需要 |
| --- | --- | --- |
| `bee-cli` | `bee` 二进制、`bee.service`、`bee-host.socket`、`bee-host@.service`、`bee` 系统账户 | 每台成员机 |
| `bee-apiary` | `apiary` GUI、`bee-apiary-bridge`、`bee-apiary.socket`、`bee-apiary@.service`、`apiary` 组、`/run/apiary` 的 tmpfiles、polkit 规则、`.desktop` 与图标 | 需要图形管理端的机器 |

`bee-apiary` 依赖 `bee-cli`：桥以 `bee` 账户运行，并且 `apiary.conf` 用
`m bee apiary` 把 `bee` 加进 `apiary` 组；没有 `bee` 账户时 sysusers 不会创建成员关系。

### 包名从 `bee` 改成 `bee-cli`

旧包名是 `bee`。现在 `bee-cli` 声明了：

```
provides=('bee')
replaces=('bee')
```

- `replaces`：已安装 `bee` 的机器执行 `pacman -Syu` 时，pacman 把 `bee` 视为被
  `bee-cli` 取代，自动换成新包并删除旧包文件；不需要先手工卸载，也不会出现
  “文件属于另一个包”的冲突。
- `provides`：任何依赖 `bee` 的第三方配方（或 AUR 包）仍能由本包满足，命名改动不会
  让依赖解析失败。

相比只在文档里写“请先 `pacman -R bee` 再装 `bee-cli`”，声明这两项是唯一不会让
自动升级路径中断的做法：pacman 不读文档，只读元数据。

## 从预编译产物打包

两个 PKGBUILD 都是**二进制包**：不编译 Rust/前端，只把 `packaging/arch/prepare.sh`
准备的产物、单元、sysusers/tmpfiles、polkit 规则、图标和许可证装进包。Tauri + pnpm
的构建依赖很重，放在 `makepkg` 里跑既慢又容易碰到 WebKitGTK/Node 版本问题；构建与
打包分开后，`makepkg` 只做可重复的装配。

```sh
# 1. 构建产物（Rust 与前端），复制打包输入并写入校验和清单
packaging/arch/prepare.sh --build

# 2. 打两个包
(cd packaging/arch/bee-cli    && makepkg -f)
(cd packaging/arch/bee-apiary && makepkg -f)
```

`prepare.sh` 不带参数时只复制已存在的产物（`target/release/bee`、
`target/release/bee-apiary-bridge`、`apps/apiary/src-tauri/target/release/apiary`），
适合已经构建过一次的机器。arm64 的 `bee` 由 `scripts/package-arm64.sh` 产出
（musl 静态链接）；没有它时 `bee-cli` 的 aarch64 源标记为 `SKIP`，在 arm64 上
`makepkg` 会因校验失败而拒绝打包，而不是装错架构的二进制。

单元、sysusers/tmpfiles、polkit 规则、许可证与图标都由 `prepare.sh` 复制到打包目录，
副本的 SHA-256 记在 `SOURCES` 里并由 PKGBUILD 校验；改了仓库里的源文件却没重跑
`prepare.sh` 时，`makepkg` 会直接报校验失败，而不是静默打出旧内容。用复制而非符号
链接，是因为本仓库的 `core.symlinks=false` 会让符号链接在新检出里变成文本文件。

## 安装

```sh
sudo pacman -U bee-cli-0.1.0-1-x86_64.pkg.tar.zst bee-apiary-0.1.0-1-x86_64.pkg.tar.zst
```

软件包**不启用、不启动任何服务**。安装钩子只做 `systemd-sysusers`、
`systemd-tmpfiles --create`、目录核对和 `systemctl daemon-reload`，其余步骤交给管理员，
因为装包时通常还缺成员配置与管理密钥。

`bee-cli` 的安装钩子创建 `bee` 系统账户，按 `/usr/lib/tmpfiles.d/bee-cli.conf`
建好 `/etc/bee`（`root:root 0755`）、`/etc/bee/member` 与 `/var/lib/bee`
（`bee:bee 0700`），并逐项核对结果：缺目录、属主或权限不符时会把实际值打印到
stderr 并给出修复命令，不会静默通过。`post_upgrade` 同样执行这套流程——旧包没有
tmpfiles 规则，升级往往是这些目录第一次出现的机会。

这一步不能省：`bee.service` 用 `ProtectSystem=strict` 加
`ReadWritePaths=/etc/bee/member`，目录不存在时 systemd 直接以 `226/NAMESPACE`
拒绝启动，日志里只会看到命名空间错误，不会提示缺目录。

`bee-apiary` 的安装钩子创建 `apiary` 组、把 `bee` 加进该组、建好 `/run/apiary`
（`root:apiary 0750`），然后提示把 GUI 用户加入组。它不重复处理 `/etc/bee/*` 与
`/var/lib/bee`，那些属于 `bee-cli`。提示里的命令会写入安装钩子推断出的登录用户名：
优先取 `SUDO_USER`（`sudo pacman -U` 时存在），其次 `PKEXEC_UID`（`pkexec` 安装时），
再次 `logname`；都取不到时才退回 `<user>` 占位符。

装完后先核对安装钩子的产物：

```sh
stat -c '%n %U:%G %a' /etc/bee /etc/bee/member /var/lib/bee
# /etc/bee root:root 755
# /etc/bee/member bee:bee 700
# /var/lib/bee bee:bee 700
systemctl is-enabled bee.service
# 新装机器上是 disabled；这里若已 enabled，说明之前手工启用过，包不会替你启用
systemctl is-active bee.service bee-apiary.socket
# inactive（两个都是；安装不启动任何单元）
```

`stat` 输出不符时按其提示重跑：
`sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/bee-cli.conf`，然后再核对一次。

## 加入 `apiary` 组

桥 socket `/run/apiary/apiary.sock` 是 `bee:apiary 0660`，所以运行 Apiary 的登录
用户必须在 `apiary` 组里。装包**不会**修改任何用户账户，只打印命令；两种加入方式
任选其一。

### 命令行

```sh
sudo usermod -aG apiary "$USER"
```

重新登录（或对当前终端 `newgrp apiary`）后才生效，因为组关系是登录会话里的快照。
`id -nG` 可以查看当前会话的组。

### Apiary 界面按钮

Apiary 界面检测到当前用户不在 `apiary` 组时会在连接错误里提示。界面提供「加入
apiary 组」入口时，它经 polkit action `io.github.sunnysab.apiary.join-group` 调用
`/usr/lib/bee-apiary/join-group`，不需要在终端里输入命令；界面版本没有该入口时用
上面的命令行方式。两种方式改的都是同一个组关系，且都只把**发起请求的登录用户**
加入组。

该 action 使用 `auth_admin`：把用户加入 `apiary` 组等于授予本地管理桥的访问权
（桥能读写 bee 的 admin socket），属于权限提升，而不是由用户自己确认即可。默认的
`50-default.rules` 把管理员身份定为 `unix-group:wheel`，因此**能完成这次授权的只有
wheel 组账户的凭据**：wheel 用户输入自己的密码即可；非 wheel 用户在授权对话框里必须
提供一台 wheel 账户的凭据，否则请走上面的命令行方式。

无论谁提供凭据，被加入组的都是发起请求的登录用户——helper 只读 `pkexec` 设置的
`PKEXEC_UID`，不接受任何参数，因此它既不能替别人加组，也不能被当作任意命令执行器。
加入成功后同样需要重新登录，新会话才会带上 `apiary` 组。

## 从安装到可用的完整流程

装包只创建账户与目录，身份、票据、成员配置和管理密钥都必须由人准备：票据与网络参数
来自外部材料，脚本无法自行生成。下面是一条可逐步核对的流程，每一步都给出验证命令与
期望输出；失败时就停在那一步，不要带着错误继续往下走。

约定：`bee` 由 `bee-cli` 装在 `/usr/local/bin/bee`；配置路径一律写绝对路径；成员与桥
都以 `bee` 账户运行，因此它们要读的文件必须是 `bee:bee` 且 `0600` 的普通文件。

### 准备 `apiary` 组与密钥目录

```sh
sudo usermod -aG apiary "$USER"            # 之后必须重新登录
sudo install -d -o bee -g bee -m 0700 /var/lib/bee/apiary
```

```sh
id -nG | tr ' ' '\n' | grep -x apiary
# apiary
stat -c '%U:%G %a' /var/lib/bee/apiary
# bee:bee 700
```

组关系是登录会话的快照：没重新登录时 `id -nG` 仍看不到 `apiary`。这一步只影响 GUI
能否连桥，不影响 bee 本身。

### 生成设备身份并确认 public

```sh
sudo -u bee bee identity create /var/lib/bee/identity
```

期望输出一行 JSON（字段顺序不固定，值因机器而异）：

```json
{"event":"identity_created","network":"…","node":"…","public":"<64 位小写十六进制>"}
```

再读一次，确认 `public` 与上面一致——签发票据用的是这个值，不是 `node`：

```sh
sudo -u bee bee identity show /var/lib/bee/identity
# {"event":"identity_info","network":"…","node":"…","public":"…"}
stat -c '%U:%G %a' /var/lib/bee/identity
# bee:bee 600
```

命令不会覆盖已有文件，`public` 变了说明读的不是刚创建的那个文件。身份文件不可恢复，
先备份 `/var/lib/bee/identity`。

### 取得票据与入网 profile

由持有 Authority 的一方为上面的 `public` 签发有 `data` 资格的票据，并用
`bee network profile` 生成该设备的 profile。把 `device.ticket` 与 `network.toml` 以
`bee:bee 0600` 放到目标机，例如 `/var/lib/bee/device.ticket` 与
`/var/lib/bee/network.toml`。

profile 的监听地址写**接口名**，例如 `--bind eno1:47822`：成员在启动时才展开接口，前缀
轮换或地址增减都不需要改配置。写死的字面 `IP:PORT` 只在地址确实固定（内网静态，或带
公网固定地址）且必须钉住某一地址时使用；否则换址后成员会以
`Cannot assign requested address` 拒绝启动。

```sh
stat -c '%U:%G %a' /var/lib/bee/device.ticket /var/lib/bee/network.toml
# bee:bee 600（两行）
```

票据主体应与本机身份一致（用 `bee ticket`/`bee admin tickets inspect` 核对受信 Authority
与主体，不要只看时长）。

### 写出成员配置

```sh
sudo -u bee bee member join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.toml \
  --config-output /etc/bee/member/member.toml /var/lib/bee
```

期望输出含 `"event":"joined"`、`"member_config":"/etc/bee/member/member.toml"` 和
`"first_start":"start the member with the reported member_config path; join does not change service configuration"`。

`join` 读 `/var/lib/bee/identity`，要求 `/var/lib/bee` 是 `bee` 所有的 0700 目录，并在其中
建立 `state/`；它不启动进程、不写治理，也**不写 `[management]` 段**——这是已知缺口，
缺了它 `bee.service` 会以 `MANAGEMENT_REQUIRED` 拒绝启动，所以下一步必须手工补，不能跳过。

核对产物：

```sh
ls -l /etc/bee/member/member.toml
# -rw------- 1 bee bee … /etc/bee/member/member.toml
sudo -u bee grep -E '^(bind|control_socket|initialize)' /etc/bee/member/member.toml
# bind = ["eno1:47822"]                        ← 接口名，不是字面地址
# control_socket = "/run/bee/home/member.sock"      ← 必须是这个值
# initialize = true
```

随包的 `bee.service` 使用 `/run/bee/home/member.sock`。常驻宿主入口也允许形状为 `/run/bee/<instance>/member.sock` 的其他实例路径，但当前宿主助手仍只服务一个网络。

### 手工补 `[management]`

`[management]` 描述本机加入的治理链：`state_file`、治理根公钥 `root`、`epoch` 与 `realm`，
必须与治理方给出的值逐字一致（`root` 32 字节、`realm` 16 字节小写十六进制，`epoch` ≥ 1）。
`join` 不生成这一段，只能追加。用 `sudo -u bee` 编辑，保证文件仍归 `bee` 所有、权限不变：

```toml
# 追加到 /etc/bee/member/member.toml

[management]
state_file = "/var/lib/bee/state/management.state"
root = "<治理根公钥，64 位十六进制>"
epoch = 1
realm = "<realm，32 位十六进制>"
# 本机确实承担治理写入时才写；该身份的公钥必须等于 root。
signer_file = "/var/lib/bee/apiary/admin.key"
```

三条约束，任一条不符都会在启动时拒绝：

- `signer_file` 指向的身份公钥必须等于 `root`，否则 `MANAGEMENT_SIGNER_CONTEXT`；该文件
  由 `bee` 读取，必须是 `bee:bee 0600`。不打算让本机写治理就去掉这一行。
- `[management].initialize` 省略时沿用顶层 `initialize = true`，首次启动新建空治理链；
  已有治理状态时必须显式写 `initialize = false`，否则 `MANAGEMENT_STATE_EXISTS`。
- 同一份 `state_file` 只允许一个写者。多个成员共用同一治理根时应只让一个节点写、其余节点
  写 `initialize = false` 且不配 `signer_file`。

先确认 TOML 语法与关键字段无误（完整模式校验发生在服务启动时，错误码见下一节）：

```sh
sudo -u bee python3 -c 'import tomllib,sys; d=tomllib.load(open("/etc/bee/member/member.toml","rb")); print(sorted(d)); print(sorted(d["management"]))'
# ['alias', 'bind', 'bootstraps', 'control_socket', 'identity_file', 'initialize', 'management', 'roots', 'state_dir', 'ticket_file']
# ['epoch', 'realm', 'root', 'signer_file', 'state_file']
```

### 生成宿主配置

宿主助手读 `host.toml`，其中 `member_config` 必须指向同一份成员配置：

```sh
sudo bee member host-config \
  --member-config /etc/bee/member/member.toml /etc/bee/host.toml
```

期望输出含 `"event":"host_config_created"` 与
`"member_config":"/etc/bee/member/member.toml"`。随后核对：

```sh
stat -c '%U:%G %a' /etc/bee/host.toml
# root:root 600
sudo grep '^member_config' /etc/bee/host.toml
# member_config = "/etc/bee/member/member.toml"
```

**这一行必须与单元一致。** `bee.service` 的 `ExecStart` 读
`/etc/bee/member/member.toml`，`host.toml` 的 `member_config` 是助手侧校验的同一路径。
两者不一致说明 `host.toml` 是旧版本生成的——旧默认值是 `/var/lib/bee/member.toml`。当前
代码的默认值已与单元一致，但 `bee member host-config` 拒绝覆盖已存在的输出
（`HOST_CONFIG_EXISTS`），旧文件不会被自动纠正。处理方式：

```sh
sudo cp -a /etc/bee/host.toml /root/host.toml.previous
sudo rm /etc/bee/host.toml
sudo bee member host-config --member-config /etc/bee/member/member.toml /etc/bee/host.toml
```

### 生成管理签名密钥

桥只读密钥，不创建也不轮换。管理 socket 的每个请求都用这把私钥签名，成员配置里的
`admin_public_key` 是它的公开对应：

```sh
sudo -u bee bee identity create /var/lib/bee/apiary/admin.key
sudo -u bee bee identity show /var/lib/bee/apiary/admin.key
# {"event":"identity_info",…,"public":"<64 位十六进制>"}
stat -c '%U:%G %a' /var/lib/bee/apiary/admin.key
# bee:bee 600
```

顺序不能颠倒：先创建密钥拿到 `public`，再写进 `member.toml`，最后重启服务。管理 API 按
治理能力授权：治理根的 principal 天然拥有全部能力；若这里用独立身份，必须先由治理根给
它授权（`bee admin governance grant-capability --subject <principal> --mask … --scope-network`，
subject 是 principal，不是 NodeID），否则连读取类方法也会被拒绝。单机单操作者的最短可用
路径是让这把密钥就是治理根（`admin_public_key` 与 `[management].root` 相同，`signer_file`
指向该文件）。

### 写 `admin_socket` 与 `admin_public_key`

两个字段必须成对出现，只写其中一个会得到配置错误。它们属于顶层表，必须写在第一个
`[table]` 之前，否则会被解析进那张表：

```sh
PUBLIC=<上一步输出的 public，64 位小写十六进制>
sudo -u bee python3 - /etc/bee/member/member.toml "$PUBLIC" <<'PY'
import sys
path, public = sys.argv[1], sys.argv[2]
text = open(path).read()
insert = f'admin_socket = "/run/bee/home/admin.sock"\nadmin_public_key = "{public}"\n'
# 顶层键必须落在第一个 [table] 之前，否则会成为那张表的字段。
cut = text.find("\n[")
text = text.rstrip("\n") + "\n" + insert if cut < 0 else text[: cut + 1] + insert + text[cut + 1 :]
open(path, "w").write(text)
PY
```

改完核对：

```sh
sudo -u bee grep -nE '^(admin_socket|admin_public_key)' /etc/bee/member/member.toml
# 1:admin_socket = "/run/bee/home/admin.sock"
# 2:admin_public_key = "<…>"
```

`/run/bee/home/admin.sock` 是随包单网络部署的管理 socket；桥从成员配置读取实际路径。
`admin_local_operator = true` 只在需要经管理 API 停止本机节点（`node.stop`）时添加；
默认关闭更安全。

### 启动成员并核对

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bee.service
systemctl is-active bee.service bee-host.socket
# active
# active
```

失败时先读错误码，不要靠重启碰运气：

```sh
sudo journalctl -u bee.service -u 'bee-host@*' -n 40 --no-pager
```

常见错误码与处理（都来自配置校验，改配置即可，不需要重装）：

| 错误码 | 原因 |
| --- | --- |
| `MANAGEMENT_REQUIRED` | `member.toml` 缺 `[management]`，回到「手工补 `[management]`」 |
| `MANAGEMENT_STATE_EXISTS` | `initialize = true` 但 `state_file` 已存在；已有治理链时写 `false` |
| `MANAGEMENT_ZERO_REALM` | `realm` 全零或缺失 |
| `MANAGEMENT_SIGNER_CONTEXT` | `signer_file` 的公钥不等于 `root` |
| `UNSAFE_MEMBER_CONFIG_FILE` | 不是 `bee:bee 0600` 普通文件，或父链 `bee` 不可穿越 |
| `HOST_SERVICE_CONTROL_SOCKET_PATH` | `control_socket` 不是 `/run/bee/home/member.sock` |
| `Cannot assign requested address` | `bind` 写死了已不存在的字面地址；改成 `IFACE:PORT` |

启动成功后用成员自己的报告确认，而不是只看 `is-active`：

```sh
sudo -u bee bee member show
# interface: bee
#   control socket: /run/bee/home/member.sock
#   members: <非零>
sudo -u bee bee member status --json | jq '.management'
# {"enabled":true,"ready":true,"unavailable_reason":"ok","capacity":{…}}
```

`unavailable_reason` 为 `ok` 才说明治理面可用；`disabled` 表示没有可用治理面，`busy` 是
尚未物化的暂态。

### 升级后注册已有网络


旧的单网络安装必须把成员配置顶层 `control_socket = "/run/bee/member.sock"` 改为 `control_socket = "/run/bee/home/member.sock"`，否则启动会报 `HOST_SERVICE_CONTROL_SOCKET_PATH`。如果配置了旧的 `/run/bee/admin.sock`，也要迁移到 `/run/bee/home/admin.sock`。先停服务，备份配置，再对使用标准双引号格式的旧配置执行：

```sh
sudo sed -i \
  -e '1,/^[[:space:]]*\[/ s|^control_socket = "/run/bee/member.sock"\([[:space:]]*\(#.*\)\?\)$|control_socket = "/run/bee/home/member.sock"\1|' \
  -e '1,/^[[:space:]]*\[/ s|^admin_socket = "/run/bee/admin.sock"\([[:space:]]*\(#.*\)\?\)$|admin_socket = "/run/bee/home/admin.sock"\1|' \
  /etc/bee/member/member.toml
sudo -u bee grep -nE '^(control_socket|admin_socket)' /etc/bee/member/member.toml
```

替换只作用于第一个 TOML 表之前、整行值恰为旧路径的顶层字段，并保留尾随注释；其他字段与表内同名文本不变。若原文件用不同空格或单引号，上述命令不会匹配，必须手工编辑后再次核对。先安装并应用 `bee-cli.conf` 的 tmpfiles 条目，确认 `/run/bee` 为 `bee:bee 0755`，再重启服务。运行中的成员可用下述 `network_id` 命令取得注册值。

桥从 `/etc/bee/networks.d/*.toml` 读取本机网络。升级后必须创建至少一个注册项，否则 `apiary.upstreams` 返回空列表，其他请求返回 `NO_UPSTREAM`。单网络最小注册项保存为 `/etc/bee/networks.d/home.toml`：

```toml
instance = "home"
name = "家庭网络"
network = "<32 字节网络标识的小写十六进制>"
member_config = "/etc/bee/member/member.toml"
```

成员已运行时，可由成员进程同 UID 的账户读取 `node.status` 的 `network_id`，例如：

```sh
sudo -u bee bee member status --socket /run/bee/home/member.sock --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["network_id"])'
```

或者从成员包的 `network.toml` 顶层 `network` 字段取得；`bee identity show` 输出的是该身份派生的标识，不能代替成员所属网络的标识。注册目录须为 `root:root 0755`，文件须为 `root:root 0644`。桥读取成员配置引用的票据并核对网络标识。

注册项可指定该网络的 `signer_file`。省略时该网络的管理写操作不可用，`apiary.upstreams` 报告 `signer: unavailable`。需使用 admin 签名时，注册项还须指定 `signer_file = "/var/lib/bee/apiary/admin.key"`；该文件必须由 `bee` 拥有且组及其他用户不可访问，公钥必须与成员配置的 `admin_public_key` 一致。多网络应为每个实例准备独立的 admin 签名密钥，不要使用治理根密钥。
先在受保护的位置编辑 `home.toml` 并填入实际网络标识，再安装注册项：

```sh
sudo install -d -o root -g root -m 0755 /etc/bee/networks.d
sudo install -o root -g root -m 0644 home.toml /etc/bee/networks.d/home.toml
```

目前 GUI 尚未接入多网络枚举和空列表提示；请先用本节及 `apiary.upstreams` 检查注册状态。


### 启用桥并核对健康

```sh
sudo systemctl enable --now bee-apiary.socket
systemctl is-active bee-apiary.socket
# active
```

```sh
printf '%s\n' '{"v":1,"id":"1","method":"apiary.health","params":{}}' |
  socat - UNIX-CONNECT:/run/apiary/apiary.sock
```

期望结果（字段齐全，值依本机而定）：

```json
{"v":1,"id":"1","result":{"bridge":{"version":"0.1.0","pid":0,"socket":"/run/apiary/apiary.sock","idle_seconds":30},"bee":{"member_socket":"/run/bee/home/member.sock","member_reachable":true,"admin_socket":"/run/bee/home/admin.sock","admin_reachable":true},"signer_ready":true,"signer_path":"/var/lib/bee/apiary/admin.key","signer_state":"ready"}}
```

`member_reachable`、`admin_reachable` 为 `true` 且 `signer_state` 为 `ready` 才算桥这一层
就绪。`missing` 表示密钥文件不存在，`permissions` 表示权限不是 `bee:bee 0600`，
`owner`/`checksum`/`magic` 分别指属主、摘要和格式问题。`socat` 报 `Permission denied`
说明当前会话不在 `apiary` 组。

最后在图形会话里打开 Apiary（`/usr/share/applications/apiary.desktop`）：它应直接显示
节点与治理面板，而不是「加入 apiary 组」或连接错误提示。终端验证以 `apiary.health` 为准。

## 验证

```sh
printf '%s\n' '{"v":1,"id":"1","method":"apiary.health","params":{}}' |
  socat - UNIX-CONNECT:/run/apiary/apiary.sock
```

`apiary.health` 返回桥版本、两个 bee socket 的可达性与密钥状态。`bee` 侧未运行时
`member_reachable`/`admin_reachable` 为 `false`，`signer_state` 为 `missing` 也属正常
——桥本身是活的，缺的是它背后的东西。

## 桥与生命周期

桥不再通过 systemd 管理注册网络的生命周期。`apiary.node.start` 和 `apiary.node.lifecycle` 不受支持；管理员仍可直接管理现有 `bee.service`。注册网络的 `node.stop` 请求由对应成员处理。若此前手工安装过 `/usr/share/polkit-1/rules.d/50-bee-apiary.rules`，升级时由管理员删除这条旧的 Bee 授权规则；包管理器安装的旧规则则随包升级移除。

## 排障

| 现象 | 原因与处理 |
| --- | --- |
| `socat` 报 `Permission denied` | 当前用户不在 `apiary` 组，或未重新登录。`id -nG` 确认；`getent group apiary` 应含 `bee` 与你的用户。 |
| `No such file or directory` 连不上 socket | `bee-apiary.socket` 未启动：`systemctl status bee-apiary.socket`。`/run/apiary` 由 tmpfiles 建，重装后执行 `sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/bee-apiary.conf`。 |
| `apiary.health` 里 `signer_state=permissions` | 密钥文件不是 `bee:bee 0600`。`sudo chown bee:bee /var/lib/bee/apiary/admin.key && sudo chmod 600 ...`。 |
| 写操作返回 `SIGNER_UNAVAILABLE` | 未生成密钥，或公钥没写进 `member.toml` 的 `admin_public_key`，或写完没 `systemctl restart bee.service`。 |
| `apiary.node.start` 返回 `UNSUPPORTED` | 桥不管理 systemd 生命周期；由管理员直接管理 `bee.service`。 |
| 任务栏没有图标 / 显示成通用图标 | 启动器缺 `StartupWMClass`，或窗口 WM_CLASS 与它不一致。本包固定写 `apiary`；用 `xprop WM_CLASS` 核实窗口。 |
| 卸载后组还在 | 这是有意的：`apiary` 组与 `/var/lib/bee/apiary` 保留，避免删包时丢掉密钥。真正清理由管理员手工做。 |

## 卸载

```sh
sudo pacman -R bee-apiary     # 停止并禁用 bee-apiary.socket
sudo pacman -R bee-cli        # 停止 bee.service 与 bee-host.socket
```

两个 `pre_remove` 都只停服务，不删账户、组、`/etc/bee`、`/var/lib/bee`。
`/var/lib/bee/apiary/admin.key` 需要手工删除；删除后记得同步移除
`member.toml` 里的 `admin_public_key`。
