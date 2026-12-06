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
`systemd-tmpfiles --create` 和 `systemctl daemon-reload`，其余步骤交给管理员，因为
装包时通常还缺成员配置与管理密钥。

`bee-cli` 的安装钩子创建 `bee` 系统账户并提示准备 `/etc/bee/member/member.toml`。
`bee-apiary` 的安装钩子创建 `apiary` 组、把 `bee` 加进该组、建好 `/run/apiary`
（`root:apiary 0750`），然后提示把 GUI 用户加入组。提示里的命令会写入安装钩子推断
出的登录用户名：优先取 `SUDO_USER`（`sudo pacman -U` 时存在），其次
`PKEXEC_UID`（`pkexec` 安装时），再次 `logname`；都取不到时才退回 `<user>` 占位符。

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

## 运行前的人工步骤

### 1. 加入 `apiary` 组

见上一节。完成后重新登录。

### 2. 生成 admin 密钥

桥只读取密钥，不创建也不轮换。用 bee 自己的身份工具生成独立的 Ed25519 身份：

```sh
sudo install -d -o bee -g bee -m0700 /var/lib/bee/apiary
sudo -u bee bee identity create /var/lib/bee/apiary/admin.key
sudo -u bee bee identity show /var/lib/bee/apiary/admin.key   # 取 "public"
```

文件是 `bee identity create` 的 132 字节私有身份格式（`KEYS` + Ed25519 种子 +
Noise 密钥 + 摘要），权限必须是 `0600` 或更严、属主是 `bee`；桥也接受 32 字节裸
Ed25519 种子文件。桥只使用其中的 Ed25519 种子，Noise 字段不参与管理签名。

### 3. 把公钥写进成员配置

```toml
# /etc/bee/member/member.toml
admin_socket = "/run/bee/admin.sock"
admin_public_key = "<上一步的 public>"
# 可选：允许 node.stop（停止节点）。不开启时 bee 会拒绝该请求。
admin_local_operator = true
```

然后 `sudo systemctl restart bee.service`。密钥缺失或权限不安全时桥照常启动，但写
操作会得到 `SIGNER_UNAVAILABLE`，`apiary.health` 会给出 `signer_state`
（`missing` / `permissions` / `checksum` / …）。

### 4. 启用桥

```sh
sudo systemctl enable --now bee-apiary.socket
```

`socket` 单元监听 `/run/apiary/apiary.sock`（`0660 bee:apiary`，`Accept=yes`）；
每个连接由 `bee-apiary@.service` 拉起一个以 `bee` 运行的桥实例，客户端断开或空闲
30 秒后退出。

## 验证

```sh
printf '%s\n' '{"v":1,"id":"1","method":"apiary.health","params":{}}' |
  socat - UNIX-CONNECT:/run/apiary/apiary.sock
```

`apiary.health` 返回桥版本、两个 bee socket 的可达性与密钥状态。`bee` 侧未运行时
`member_reachable`/`admin_reachable` 为 `false`，`signer_state` 为 `missing` 也属正常
——桥本身是活的，缺的是它背后的东西。

桌面启动器是 `/usr/share/applications/apiary.desktop`，`StartupWMClass=apiary` 与
Tauri 在 X11 上报告的 WM_CLASS（`apiary`, `Apiary`）一致；任务栏图标靠它归组。

## polkit 规则为什么按桥的身份判定

`manage-units` 的授权对象是**发起 D-Bus 调用的进程**。桥以 `User=bee` 运行，因此
polkit 看到的 subject 是 `bee`（带补充组 `apiary`），而不是发起 RPC 请求的桌面用户。
规则因此检查 `subject.isInGroup("apiary")`、`action.lookup("unit") == "bee.service"`
与 `action.lookup("verb") == "start"`，只放行启动；桌面用户自己在 polkit 里依旧没有
`manage-units` 权限，拿不到绕过桥的入口。停止不经过 systemd：GUI 调 `node.stop` RPC，
由 bee 自己处理，所以规则不授权 stop。

## 排障

| 现象 | 原因与处理 |
| --- | --- |
| `socat` 报 `Permission denied` | 当前用户不在 `apiary` 组，或未重新登录。`id -nG` 确认；`getent group apiary` 应含 `bee` 与你的用户。 |
| `No such file or directory` 连不上 socket | `bee-apiary.socket` 未启动：`systemctl status bee-apiary.socket`。`/run/apiary` 由 tmpfiles 建，重装后执行 `sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/bee-apiary.conf`。 |
| `apiary.health` 里 `signer_state=permissions` | 密钥文件不是 `bee:bee 0600`。`sudo chown bee:bee /var/lib/bee/apiary/admin.key && sudo chmod 600 ...`。 |
| 写操作返回 `SIGNER_UNAVAILABLE` | 未生成密钥，或公钥没写进 `member.toml` 的 `admin_public_key`，或写完没 `systemctl restart bee.service`。 |
| `apiary.node.start` 被拒绝 | polkit 规则要求桥进程的组里有 `apiary`。`systemd-sysusers /usr/lib/sysusers.d/apiary.conf` 后 `systemctl restart bee-apiary.socket` 让新实例带上组；不要手工把 `bee` 移出 `apiary` 组。 |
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
