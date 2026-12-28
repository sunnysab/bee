# 原生软件包

## 许可和对应源码

Bee 用户态代码及 Apiary 自有代码使用 GPL-3.0-only，完整许可见仓库根目录的 `LICENSE`。Arch、Debian、ARM64 压缩包和 Windows 安装包均携带该许可；第三方组件仍遵循各自的许可证。Linux 内核模块及其两份共享数据面文件使用 GPL-2.0-or-later，不能将用户态许可替代为内核模块的许可。

这些配方使用预编译二进制，生成的二进制包或 `SOURCES` 校验清单本身不是对应源码。分发者须为每个 CLI、Apiary 或内核模块二进制提供与该构建完全对应的源码，包括本地修改、相关构建与安装脚本、锁文件以及构建所需的相应依赖源码和许可声明；适用时还须提供 GPL 要求的安装信息。内核模块可保留下述 `bee-dco.tar`，但仍须核对它与实际发布的模块及构建输入一致。源码与二进制应以相同版本或提交标识关联，并按各组件许可提供。

通过下载服务发布二进制时，在同一发布页同时提供对应源码归档及获取方式，在发布说明中标出对应的二进制、源码版本、构建脚本和构建命令；确保接收者可以在同一地点获取完整对应源码。通过其他渠道分发时，也须按适用许可证提供对应源码及获取说明。

## 第三方声明

CLI 打包需要 Python 3.9 以上和 Cargo。`python3 packaging/notices.py` 按锁文件汇总 Linux x86_64、ARM64 和 Windows x64 默认构建的普通依赖，去重相同许可文本，输出 `THIRD-PARTY`。首次运行可能下载锁定的依赖，离线构建前先运行 `cargo fetch --locked`。使用自定义 feature 或另行链接原生库时，分发者须另外核对所含组件及其声明。源码中的本地补丁见[依赖维护说明](../docs/development.md#本地维护的依赖)。

Arch 将声明安装在 `/usr/share/licenses/bee-cli/`，Debian 将声明压缩为 `/usr/share/doc/bee/THIRD-PARTY.gz`，ARM64 压缩包和 Windows 安装目录将它与程序放在一起。Windows 使用自定义 `INPUT_DIR` 时也要把 `THIRD-PARTY` 放入该目录。此生成器不覆盖 Apiary；分发 Apiary 时须另行核对并提供其包含的第三方组件声明。

## CLI 从 v0.6.6 升级到 0.7

先记录各实例的运行状态、身份、地址和访问规则。升级期间避免并发启动或自动拉起。安装器只能检查部分服务是否停机，不解析成员配置，不判断控制文件版本，也不代为迁移。即使没有旧文件或已经迁移，也请先停机。全新安装无需迁移。

- Debian：`bee.preinst` 在解包前检查旧版 `bee@*.service`，有活动实例或查询失败就退出。若 dpkg 在中止升级时调用旧包的恢复脚本，旧包仍可能重启实例，不能依赖此次检查保证不断线。
- Arch：`bee-cli.install` 只能警告，不能可靠阻止 pacman 替换程序。要在事务前阻止带活动实例的升级，管理员须在运行 pacman **之前**，从已核验的源码将 [检查脚本](arch/check-bee-stopped) 安装为 `/usr/local/libexec/check-bee-stopped`（root:root，0755），将 [钩子](arch/bee-cli-upgrade.hook) 安装为 `/etc/pacman.d/hooks/bee-cli-upgrade.hook`（root:root，0644），确保父目录仅管理员可写、路径未被占用且 pacman 加载该钩子。`PreTransaction` 配合 `AbortOnFail` 对 `bee-cli` 的每次 Upgrade 生效，不覆盖旧包 `bee` 改名替换。若未部署钩子就升级，旧进程可能仍在运行，磁盘程序已是新版；停机核对前不要重启。
- Linux 两种检查只在 systemd 运行时查询标准实例。Windows 覆盖安装在写入程序前查询 `Bee-*` 服务，匹配以带双引号的安装目录 `bee.exe` 路径开头的命令行；匹配服务未停止或查询失败时退出。前台进程、自定义服务与特殊路径写法须自行检查。

停机后按[运维指南](../docs/operations.md)保护原状态。逐个核对实际配置和 `management.state_file` 派生的 `peering-control`，包括原本已停的实例。无文件或已是有效 v4 时不转换；旧文件及独立 PID1 按[离线转换说明](../docs/peering.md#离线转换控制文件)处理。升级前可用同版源码的 [迁移工具](../scripts/migrate-peering-control.py)；安装后在 Linux 使用 `/usr/share/bee/migrate-peering-control.py`，Windows 使用安装目录中的同名文件。工具不附带 Python 环境；Windows 上不要假定文件模式和 ACL 等价，须在支持工具权限检查的受控环境中转换，再核对目标 ACL。

转换只写新位置。无法确认监听顺序、转换失败或权限不符时，保留原件，不安装输出、不启动新版。核对结果并确认后由管理员安装到原控制文件位置，按需重新签发并安装不能转换的凭据。升级不会自动启动已停的成员。手动启动原先运行的实例，核对实际程序版本、成员状态、身份、地址、访问权限和双向应用收发是否符合原策略；原先停止的实例保持停止，首次启动前同样核对。

## Windows x64

在 Arch Linux 上用 cargo-xwin 交叉编译 MSVC 目标，再用 [NSIS 3 脚本](windows/installer.nsi) 生成安装包。需要已安装 Rust、rustup 和 makensis。在仓库根目录执行：

```bash
sudo pacman -S --needed clang llvm lld cmake ninja protobuf
rustup target add x86_64-pc-windows-msvc
cargo install --locked cargo-xwin
XWIN_SDK_VERSION=10.0.22621 cargo xwin build --locked --release --target x86_64-pc-windows-msvc -p bee-cli
python3 packaging/notices.py > target/x86_64-pc-windows-msvc/release/THIRD-PARTY
makensis -WX packaging/windows/installer.nsi
```

首次构建需要下载微软 CRT 和 Windows SDK。cargo-xwin 0.21.4 自动选择 SDK 26100 时可能找不到 x86_64 头文件，以上命令指定已验证的 SDK 22621。构建和打包无需 Wine。

输出为 `target/x86_64-pc-windows-msvc/release/bee-cli-windows-x64-setup.exe`。安装和卸载均需管理员权限，通过 UAC 提权；安装到 64 位系统的 `Program Files\Bee`，注册到 64 位卸载项。用 64 位 PowerShell 执行 `& "$env:ProgramFiles\Bee\bee.exe" version` 核对。安装程序不修改 PATH，不自动创建成员实例，也不安装驱动；实例由管理员用 `bee service install` 注册为 `Bee-<instance>` 服务。覆盖安装前须手动停止实例，升级后手动恢复；卸载会停止并移除这些服务，保留用户配置、身份和状态。host 模式的 Wintun 和权限要求见 [Windows 前台成员](../docs/member-daemon.md#windows-前台成员)。

此配方只生成 x64 二进制和安装程序，不是原生 ARM64 包。Windows 11 ARM64 需要系统提供 x64 模拟；应在目标设备验证程序和所需驱动兼容性。32 位进程中的 `ProgramFiles` 可能指向 `Program Files (x86)`，在 ARM64 上尤其不要据此推断安装目录；请从 64 位 PowerShell 使用 `$env:ProgramFiles` 或从「已安装的应用」启动卸载程序。

`makensis -WX -DAPIARY packaging/windows/installer.nsi` 使用 `apps\apiary\src-tauri\target\x86_64-pc-windows-msvc\release\apiary.exe`，在同目录生成 `apiary-windows-x64-setup.exe`，安装到 `$env:ProgramFiles\Apiary` 并创建开始菜单快捷方式。此入口只封装已有的独立 Windows 可执行文件，不移植或安装本机管理链路。当前仓库的桌面管理链路依赖 Linux，不能据此构建可用的 Windows Apiary；缺少产物时脚本拒绝打包。

两种包都可在脚本名之前指定 `-DINPUT_DIR=绝对路径` 和 `-DOUTPUT_DIR=绝对路径`，目录须已存在。关闭程序再运行安装包即可覆盖更新。通过 Windows「已安装的应用」卸载，或执行安装目录下的 `Uninstall.exe`。安装和卸载支持 `/S` 静默模式。卸载只移除本产品的程序、快捷方式和卸载项，保留用户配置、身份和状态。

## Linux 运行环境

两套配方均使用当前源码构建的预编译二进制，要求支持 `member run --instance`：x86_64（Debian 称为 amd64）动态链接 glibc，要求 glibc 2.39 以上；aarch64（Debian 称为 arm64）以 musl 静态链接，不依赖 glibc。musl 使用内置域名解析器，不读取 `/etc/nsswitch.conf`。使用此静态二进制打包的 arm64 `.deb` 不会因为在 Ubuntu 22.04 上打包而产生 glibc 2.35 依赖；如果另行使用在该系统动态链接的二进制，则须另行检查并说明其 glibc 下限。需要运行 systemd、`/dev/net/tun`、`CAP_NET_ADMIN` 以及 `iproute2` 和 `nftables`。宿主模式启动时需要 `ip` 和 `nft`，无需启用 nftables 服务。Bee 只在 `/usr/bin` 和 `/usr/sbin` 查找工具，要求实际使用的文件和父目录归 root 所有、不是符号链接且组和其他用户不可写。更多网络与主机要求见[两台 Linux 主机（host 模式）](../docs/two-member-quickstart.md#两台-linux-主机host-模式)。

两个包都创建服务账户和公共目录，不启用、不启动新实例。从 0.7 之前升级时不自动重启成员；从 0.7 正式版升级时只尝试重启正在运行的 `bee@*.service` 实例。`bee-cli` 同时安装分域 DNS 模板，并在实例已有 `/etc/bee/dns.d/<实例名>.conf` 与 `/etc/bee/networks.d/<实例名>.toml` 时启用对应的 `bee-dns@<实例名>.service`。systemd 未运行时不会重启或启用这些服务；reload、DNS 启用或重启失败时安装脚本报告错误。Arch 的 pacman 事务仍可能完成，请检查事务输出及实例状态；Debian 配置脚本失败后须排查并重新配置软件包。服务模板使用 `ProtectSystem=strict`。请在启动前创建对应的 `/etc/bee/member/<实例名>`，否则 systemd 可能以 `226/NAMESPACE` 拒绝启动。安装之前若已存在 `bee` 账户，管理员须确认它是无额外组、不可登录、以 `/var/lib/bee` 为主目录的非 root 账户，主组也必须是非 root 的 `bee` 组。与安装脚本不同，软件包不会校验既有账户或路径，也不会备份被替换的旧二进制和单元；升级前应停服务并按[运维指南](../docs/operations.md)备份状态。

## Linux 内核模块

CLI 与 GUI 包均不包含 `bee_dco`。每个发行版可选 DKMS 源码包或预编译包。两种包互斥，避免同一内核出现两份同名模块。不同内核版本的预编译包可以并存。

| 打包参数 | 软件包 | 安装位置 |
| --- | --- | --- |
| `arch-dkms` | `bee-dco-dkms`（any） | `/usr/src/bee-dco-0.1.0/` |
| `deb-dkms` | `bee-dco-dkms`（all） | `/usr/src/bee-dco-0.1.0/` |
| `arch` | `bee-dco-<kernel.release>` | `/usr/lib/modules/<kernel.release>/extramodules/bee_dco.ko` |
| `deb` | `bee-dco-<kernel.release>` | `/lib/modules/<kernel.release>/updates/bee_dco.ko` |

在仓库根目录使用 Bash、GNU make 和 GNU tar。Arch 使用同架构的非 root 构建环境和 `base-devel`，`makepkg` 会检查包依赖（DKMS 包需要 `dkms` 和 `rust`）。Debian 使用 `dpkg-deb`。每条命令使用新目录，保留 `bee-dco.tar`。归档包含 Kbuild、C 和 Rust 源码、共享数据面文件及 GPL-2.0-or-later 许可证。制作 DKMS 包无需指定内核。

```bash
set -euo pipefail
mkdir -p .tmp
export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp"
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
out=$(mktemp -d .tmp/bee-dist.XXXXXX)
bash packaging/kernel-module.sh source "$out/source"
tar -tf "$out/source/bee-dco.tar"

# 按发行版选择对应命令。
bash packaging/kernel-module.sh arch-dkms "$out/arch-dkms"
bsdtar -tf "$out"/arch-dkms/*.pkg.tar.zst
bash packaging/kernel-module.sh deb-dkms "$out/deb-dkms"
dpkg-deb -c "$out"/deb-dkms/*.deb
dpkg-deb -e "$out"/deb-dkms/*.deb "$out/dkms-control"

# 预编译包需要目标内核的构建目录。
export KDIR="${KDIR:?请指定目标内核构建目录}"
bash packaging/kernel-module.sh arch "$out/arch"
bsdtar -tf "$out"/arch/*.pkg.tar.zst
bash packaging/kernel-module.sh deb "$out/deb"
dpkg-deb -c "$out"/deb/*.deb
dpkg-deb -e "$out"/deb/*.deb "$out/module-control"
```

预编译时在构建环境、使用 DKMS 时在目标主机准备[模块编译环境](../kernel-dco/README.md#编译)，包括目标内核构建目录（含 `CONFIG_RUST=y`、`Module.symvers`、Rust 元数据及目标描述）、匹配的 C 和 Rust 工具链、binutils 和 kmod。DKMS 使用目标内核的构建目录，生成 `kernel-dco/bee_dco.ko`，由 DKMS 安装到对应内核的 `updates/dkms/`。升级目标内核时须同步准备对应的内核头文件和工具链。预编译包则须为新内核重新打包。

DKMS 配置通过 `BUILD_EXCLUSIVE_CONFIG="CONFIG_RUST"` 限制构建目标。在 DKMS 3.5.1 中，目标内核未启用该选项时，构建命令返回 77，`dkms autoinstall` 会跳过该模块。DKMS 需要能读取目标内核配置。旧版 DKMS 对该指令的支持及发行版安装钩子对退出码的处理可能不同，请查阅目标系统的手册。

Arch 由 pacman 的 DKMS 钩子处理安装、升级与移除，并在需要时调用 `depmod`。即使只是发行修订号变化，升级钩子也会先移除旧构建，再按相同的 DKMS 模块版本重新编译。检查安装输出里的钩子错误，并用下文的 `dkms status` 和 `modinfo` 确认结果。

在 Arch 目标内核启用 Rust 时，使用与该内核头文件匹配的发行版 Rust 编译器。可以在目标主机对照以下两项。即使版本号相同，`rustup` 提供的编译器也可能无法读取 Arch 内核的 Rust 元数据。遇到 `E0514` 时先核对执行 DKMS 的账户实际使用的编译器和内核构建目录。

```bash
set -euo pipefail
grep '^CONFIG_RUSTC_VERSION_TEXT=' "/usr/lib/modules/$(uname -r)/build/.config"
rustc -Vv
```

Debian 的 DKMS 包在配置时调用 `/usr/lib/dkms/common.postinst` 注册并按发行版策略构建，移除或升级前通过 `dkms remove --all` 注销该版本。Debian 预编译包在配置和移除时对包名对应的内核运行 `depmod`。

预编译脚本检查模块的 ELF 架构及 `vermagic` 中的内核版本。支持 x86_64 和 arm64，内核版本名须以小写字母或数字开头，其余字符可包含小写字母、数字、点、加号和连字符。比较两次构建时，固定源码、`SOURCE_DATE_EPOCH`、内核构建目录、工具链和构建参数，用 `cmp` 比较源码包、`build/kernel-dco/bee_dco.ko` 和发行包。Arch 的 `.BUILDINFO` 还记录绝对路径、打包者和已安装软件包，复现整个包须固定这些输入。遇到 Rust 元数据不兼容时，使用构建目标内核时的同发行版编译器和对应元数据，仅版本号相同不足以保证兼容。

### Secure Boot 与模块签名

打包脚本不自动安装或加载模块。安装、签名验证、启停和移除需要目标 Linux 环境的管理员权限；验证模块时先核对目标内核身份、启动链和架构，隔离测试环境不能代替对分发目标的核对。宿主、容器和网络命名空间不能替代目标内核。包签名用于软件包管理器，内核另行验证模块签名。

- **预编译包**默认不签名。脚本读取目标构建目录的 `include/config/auto.conf`，遇到 `CONFIG_MODULE_SIG_FORCE=y` 会拒绝无签名构建。Secure Boot、内核锁定策略或启动参数 `module.sig_enforce=1` 也可能要求签名，打包时无法据此判断目标环境运行策略。
- **签名构建**仅对 `arch` 或 `deb` 命令同时设置 `BEE_MODULE_SIGN_KEY` 和 `BEE_MODULE_SIGN_CERT`，分别传入已有私钥和配套 X.509 证书的绝对路径。材料放在源码和输出目录外。目标内核须启用 `CONFIG_MODULE_SIG`，支持 SHA-256 验签。脚本在封装前调用目标内核的 `scripts/sign-file`，再检查 PKCS#7 和摘要算法。签名后不要再剥离符号或改写模块。私钥不得随包分发。
- **DKMS** 是否在编译时签名取决于目标主机的 DKMS 配置。安装前按目标 DKMS 版本核对 `/etc/dkms/framework.conf` 中的 `mok_signing_key`、`mok_certificate` 和 `sign_file`，确保已有配对材料及目标内核的签名工具可用。部分版本在材料缺失时自动生成密钥，未确认配置时不要安装或重建。源码包不接受预编译签名参数。
- **证书信任**取决于目标内核。Debian 使用 shim 时，可用已有的 `mokutil --sb-state` 查看固件状态，用 `mokutil --test-key` 加 DER 公钥证书路径检查 MOK 登记。还须确认内核将该证书用于模块验签。Arch 直接通过 UEFI 启动时，不能假定固件信任的启动镜像证书可用于模块验签，应核实目标内核内置信任的证书或发行版支持的导入机制。包不会登记证书或更改启动策略。

如果启动镜像已通过 Secure Boot，而 `modprobe` 仍报告 `Key was rejected by service`，先在目标主机检查 `modinfo -F signer bee_dco` 和 `cat /sys/module/module/parameters/sig_enforce`。后者为 `Y` 表示内核要求模块签名，其他安全策略也可能要求签名。安装了 `keyutils` 且有查看权限时，可以用 `keyctl list %:.platform` 和 `keyctl list %:.machine` 核对公钥所在的密钥环。仅出现在 `.platform` 的证书不能证明已获得模块签名信任。若目标内核不接受该证书，使用用户态后端，或按发行版支持的方法建立模块信任后再验证。普通用户态成员无需模块签名。

### 主机内安装与启停

在目标主机以 root 操作。安装前备齐本地依赖，DKMS 还需要与目标内核匹配的头文件（如 Arch 的 `linux-headers`、Debian 的 `linux-headers-$(uname -r)`）和上述 Rust 编译环境。先确认内核满足[编译要求](../kernel-dco/README.md#编译)。将 `pkg` 设为目标主机上单个本地包的绝对路径，预编译包须匹配 `uname -r`。按发行版选择一条命令。

| 发行版 | 安装 | 移除 DKMS 包 | 移除当前内核的预编译包 |
| --- | --- | --- | --- |
| Arch | `pacman -U "$pkg"` | `pacman -R bee-dco-dkms` | `pacman -R "bee-dco-$(uname -r)"` |
| Debian | `dpkg -i "$pkg"` | `dpkg -r bee-dco-dkms` | `dpkg -r "bee-dco-$(uname -r)"` |

DKMS 包安装后用 `dkms status -m bee-dco -k "$(uname -r)"` 确认当前内核条目为 `installed`。若发行版跳过了该内核，先确认内核启用 `CONFIG_RUST`，再确认构建环境和签名配置，之后可用 `dkms install -m bee-dco -v 0.1.0 -k "$(uname -r)"`。不支持 Rust 的内核无法安装该模块。两种包都要检查实际选中的模块。

```bash
set -euo pipefail
modinfo -n bee_dco
modinfo -F vermagic bee_dco
modinfo -F signer bee_dco
modinfo -F sig_key bee_dco
modinfo -F sig_hashalgo bee_dco
```

核对路径和内核版本。要求签名时，签名信息缺失或与预期不符就停止。元数据只能说明文件携带的签名信息。确认没有旧模块驻留、没有同名网卡后，用 `modprobe bee_dco` 加载，再用 `ip link show bee0` 检查设备。若内核拒绝密钥，查看内核日志，核对证书信任、签名和模块完整性。只有在强制验签的目标内核上成功加载，才能确认该环境接受签名。

包不安装单独的服务或开机加载项。安装模块并执行 `depmod` 后，成员按[自动选择数据面](../docs/member-daemon.md#自动选择数据面)以 `--mode userspace` 启动并选择 `kernel_endpoint` 或 `kernel_relay` 时，Generic Netlink family 查询会触发内核按模块别名请求 `modprobe` 加载 `bee_dco`；模块缺失、签名拒绝或加载失败时，`"auto"` 回退用户态，显式 `true` 报错。成员进程不需要 `CAP_SYS_MODULE`。随包的 `bee@.service` 保持 `--mode host`；使用内核角色的实例需在实例配置和启动参数中使用 `--mode userspace`，并在启动后核对 `bee member status` 的 `enabled` 和 `active`。

升级、切换包或移除前，先停止使用该模块的成员和控制程序，确认绑定已释放，再执行 `modprobe -r bee_dco`，确认 `/sys/module/bee_dco` 已消失。若模块仍被占用，停止操作并检查引用，禁止强制卸载。按表移除软件包后重新核对模块；磁盘文件更新不会替换运行中的模块，下次成员启动或重载、或手动加载时使用新文件。

## 下载发布包

从 [GitHub Releases](https://github.com/sunnysab/bee/releases/latest) 选择系统和处理器架构。也可以用 GitHub CLI 列出最新版本的文件，再下载所需的软件包：

```sh
gh release view -R sunnysab/bee --json assets --jq '.assets[].name'
# 以 Debian amd64 为例：
gh release download -R sunnysab/bee -p '*_amd64.deb'
```

从源码构建 ARM64 的 musl 静态二进制见[交叉打包 ARM64 CLI](../docs/development.md#在-linux-上交叉打包-arm64-cli)，再按下文的 Debian 或 Arch 配方打包。

## Arch Linux

Arch 的用户态程序分成两个包，取代原来的单个 `bee`：

| 包 | 内容 |
| --- | --- |
| `bee-cli` | `bee` 二进制、`bee@.service`、`bee-dns@.service`、`bee` 系统账户与 `/etc/bee`、`/etc/bee/member`、`/var/lib/bee`、`/run/bee` 的 tmpfiles、许可证 |
| `bee-apiary` | `apiary` GUI、`apiary` 组与 `/var/lib/bee/apiary` 的 tmpfiles、polkit 规则、`.desktop` 与各档图标、[安装指南](../docs/apiary-install.md) |

`bee-apiary` 依赖 `bee-cli`（提供 `bee` 账户、成员/admin socket 和成员服务）。`apiary.conf`
只创建 `apiary` 组；`/var/lib/bee/apiary` 为 `bee:apiary 0750`，供 `apiary` 组读取
权限为 `0640` 的 admin 密钥。`bee-cli` 声明 `provides=('bee')` 与 `replaces=('bee')`：已安装旧 `bee`
的机器 `pacman -Syu` 时由 pacman 自动换成 `bee-cli`，依赖 `bee` 的第三方配方也仍被满足。
只有一个 `PKGBUILD`、靠 `pkgname=('bee-cli' 'bee-apiary')` 多包输出会把 GUI 的
WebKitGTK/pnpm 依赖塞进 CLI 的构建环境，两个包依赖与架构面（GUI 只有 x86_64）也不同，
所以分成 `packaging/arch/bee-cli/` 与 `packaging/arch/bee-apiary/` 两个目录。

前置：`base-devel`、`systemd`；`bee-cli` 另需 `iproute2` 和 `nftables`，x86_64 还需 `libgcc` 和 glibc 2.39 以上；
`bee-apiary` 运行时要 GTK3、WebKitGTK 4.1、polkit。

两个 PKGBUILD 均使用预编译产物。只构建 CLI 时，在 x86_64 开发机的仓库根目录执行以下命令，无需安装前端工具或构建 Apiary。已有 `target/release/bee` 时可以省略 `--build`。如果设置了 `CARGO_TARGET_DIR`，构建和准备软件包时应使用同一个目录。

```sh
packaging/arch/prepare.sh --cli-only --build
(cd packaging/arch/bee-cli && makepkg)
```

同时打包 CLI 和 Apiary 时执行以下命令。

```sh
packaging/arch/prepare.sh --build     # cargo build + pnpm tauri build，然后复制输入并写入 SOURCES
(cd packaging/arch/bee-cli    && makepkg -f)
(cd packaging/arch/bee-apiary && makepkg -f)
```

不带参数运行 `prepare.sh` 只复制已有产物（`target/release/bee`、
`apps/apiary/src-tauri/target/release/apiary`）。
arm64 的 `bee` 由 `scripts/package-arm64.sh` 产出（musl 静态链接）；缺失时 `bee-cli`
的 aarch64 源校验失败，不会误装 x86_64 二进制。

单元、sysusers/tmpfiles、polkit 规则、许可证与图标都由 `prepare.sh` 从仓库里的唯一
源文件复制到打包目录（`makepkg` 不接受子目录或 `..` 形式的 source），并逐项记进
`SOURCES`。PKGBUILD 的 `sha256sums` 从 `SOURCES` 读取，可检查准备后的副本是否被改动；
它不能检测仓库原文件是否更新，因此每次打包前都必须重新运行 `prepare.sh`。

这里用普通复制而不是符号链接：本仓库设置了 `core.symlinks=false`，符号链接在全新
检出里会变成内容为链接目标字符串的几字节文本文件，`makepkg` 会把它当成单元文件打进包。
`prepare.sh` 是刷新副本的唯一入口。

安装：

```sh
sudo pacman -U ./bee-cli-*-x86_64.pkg.tar.zst
```

`bee-cli` 把程序安装到 `/usr/bin/bee`，模板安装到 `/usr/lib/systemd/system/bee@.service` 和 `/usr/lib/systemd/system/bee-dns@.service`。本机定制请使用 `systemctl edit bee@实例名.service` 或 `/etc/systemd/system` 下的覆盖单元，避免升级时覆盖。账户和目录规则分别安装在 `/usr/lib/sysusers.d/bee.conf` 和 `/usr/lib/tmpfiles.d/bee-cli.conf`，由 pacman 钩子重新加载 systemd 配置。

## Debian / Ubuntu

在目标架构上安装 `dpkg-dev`、`debhelper`（compat 13）、`make` 和 Rust 工具链。使用干净工作树，在仓库根目录准备二进制后，以 `packaging/` 为 dpkg 源目录执行以下命令；不要复制 `debian/` 到仓库根目录。ARM64 使用[交叉构建脚本](../scripts/package-arm64.sh)生成 musl 产物，需先按该脚本说明准备工具链。

```bash
set -euo pipefail
arch=$(dpkg-architecture -qDEB_HOST_ARCH)
version=$(dpkg-parsechangelog -l packaging/debian/changelog -S Version)
case "$arch" in
  amd64)
    cargo build --release --locked -p bee-cli
    binary=${CARGO_TARGET_DIR:-target}/release/bee
    ;;
  arm64)
    scripts/package-arm64.sh
    binary=${CARGO_TARGET_DIR:-target}/aarch64-unknown-linux-musl/release/bee
    ;;
  *) exit 1 ;;
esac
binary=$(realpath "$binary")
python3 packaging/notices.py > packaging/debian/bee-prebuilt-notices
cd packaging
install -m755 "$binary" "debian/bee-prebuilt-$arch"
dpkg-buildpackage -b -us -uc -tc \
  --buildinfo-file="debian/bee_${version}_${arch}.buildinfo" \
  --changes-file="debian/bee_${version}_${arch}.changes"
mv "../bee_${version}_${arch}.deb" debian/
rm -f "debian/bee-prebuilt-$arch" debian/bee-prebuilt-notices
```

Debian 包将程序放到 `/usr/lib/bee/bee`，由 `/usr/bin/bee` 链接。模板位于 `/usr/lib/systemd/system/bee@.service` 和 `/usr/lib/systemd/system/bee-dns@.service`。安装时由 sysusers 创建账户，按 `/usr/lib/tmpfiles.d/bee.conf` 建立目录；从 0.7 正式版升级时尝试重启正在运行的 `bee@*.service` 实例。安装和升级均按已有的 DNS 配置启用对应模板。生成的二进制包移到 `packaging/debian/`，与配方放在一起且不纳入 Git。

## 安装后的人工步骤

手工安装使用 `scripts/install-bee.sh`，程序在 `/usr/local/libexec/bee/bee`，包装命令在 `/usr/local/bin/bee`。不要将手工安装与原生包混装，先用 `type -a bee` 和 `systemctl cat bee@.service` 确认实际程序和模板来源。

以下以新实例 `office` 为例。安装会准备 `/etc/bee/networks.d`（root 所有，0755）、`/etc/bee/member` 和 `/var/lib/bee`（bee 所有，0711 以便 apiary 组穿越到受控子目录），并通过 tmpfiles 创建 `/run/bee`（bee 所有，0755）。只有在新实例目录尚不存在时才执行下面的初始化。已有实例保留身份、票据、治理状态和序号。

```bash
set -euo pipefail
sudo -u bee mkdir -m 0700 /etc/bee/member/office /var/lib/bee/office
sudo -u bee bee identity create /var/lib/bee/office/identity
```

按[入网指南](../docs/node-provisioning.md)向管理员提供公钥，取得成员包并放在服务账户可读的受保护目录。将下例中的包路径替换为真实路径，确认引导节点与网段符合部署要求。

```bash
sudo -u bee bee join /absolute/path/to/package --instance office \
  --config-output /etc/bee/member/office/member.toml /var/lib/bee/office
```

以 root 身份新建 `/etc/bee/networks.d/office.toml`，属主 root:root，权限 0644。将示例网络 ID 换成入网结果的 `network`，不能用设备身份的派生网络 ID 代替。

```toml
instance = "office"
name = "办公网络"
network = "0123456789ab"
member_config = "/etc/bee/member/office/member.toml"
member_socket = "/run/bee/office/member.sock"
enabled = true
default = true
```

同一网络只能注册一次，多个已启用实例只应有一个默认项。模板通过注册表选择配置，服务运行目录、持久状态和日志目录分别为 `/run/bee/office`、`/var/lib/bee/office` 和 `/var/log/bee/office`。各实例共享服务账户和宿主网络命名空间，使用不同的 TUN 名称、监听地址和无冲突的路由。按[两台 Linux 主机（host 模式）](../docs/two-member-quickstart.md#两台-linux-主机host-模式)准备宿主策略，确认主机允许创建接口和路由后再启动。

```bash
sudo -u bee bee doctor --instance office --only config
sudo systemctl daemon-reload
sudo systemctl enable --now bee@office.service
sudo -u bee bee member status --instance office
```

升级前先停止旧服务并核对原配置中的身份、票据、控制入口和状态目录。旧 `bee.service`、启用链接、配置与状态不会自动转换为实例注册项。手工安装升级不修改已有配置目录。若缺少注册表目录，请按上述权限新建。沿用既有状态时须确认服务对原路径具有必要写权限，必要时使用实例 drop-in 明确授权。禁止新旧服务同时打开同一状态目录。

实例改名时，统一修改注册文件名、`instance`、`member_socket` 和成员配置中的 `control_socket`、`admin_socket`，例如 `/run/bee/office/member.sock` 与 `/run/bee/office/admin.sock`。不要随实例名移动既有 `state_file`：成员序号日志绑定其规范绝对路径。路径变化可能触发 `MANAGEMENT_BINDING_CONFLICT` 或 `SEQUENCE_JOURNAL_CORRUPT`，应先核对原路径，不要删除日志。

卸载时先停止并禁用已启用的实例。包和手工卸载脚本保留配置与持久状态。手工安装只用配套的 `scripts/uninstall-bee.sh` 卸载。
