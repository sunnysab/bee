# 原生软件包

这两套配方使用 v0.1.0 预编译二进制，不编译 Rust：x86_64（Debian 称为 amd64）动态链接 glibc，要求 glibc 2.39 以上；aarch64（Debian 称为 arm64）以 musl 静态链接，不依赖 glibc。musl 使用内置域名解析器，不读取 `/etc/nsswitch.conf`。使用此静态二进制打包的 arm64 `.deb` 不会因为在 Ubuntu 22.04 上打包而产生 glibc 2.35 依赖；如果另行使用在该系统动态链接的二进制，则须另行检查并说明其 glibc 下限。需要运行 systemd、`/dev/net/tun`、`CAP_NET_ADMIN` 以及 `iproute2` 和 `nftables`。宿主模式启动时需要 `ip` 和 `nft`，无需启用 nftables 服务。Bee 只在 `/usr/bin` 和 `/usr/sbin` 查找工具，要求实际使用的文件和父目录归 root 所有、不是符号链接且组和其他用户不可写。更多网络与主机要求见[部署指南](../docs/deployment.md)。

这两个包均不启用、不启动服务，也不在升级时主动重启已经运行的服务。安装钩子运行 `systemd-sysusers` 创建 `bee` 系统账户、按 tmpfiles 规则建好 `/etc/bee`、`/etc/bee/member` 与 `/var/lib/bee` 并核对属主和权限，然后执行 `systemctl daemon-reload`；需要运行中的 systemd。`/etc/bee/member` 必须存在：`bee.service` 的 `ProtectSystem=strict` 只把它列为 `ReadWritePaths`，缺目录时 systemd 以 `226/NAMESPACE` 拒绝启动。安装之前若已存在 `bee` 账户，管理员须确认它是无额外组、不可登录、以 `/var/lib/bee` 为主目录的非 root 账户，主组也必须是非 root 的 `bee` 组。与安装脚本不同，软件包不会校验既有账户或路径，也不会备份被替换的旧二进制和单元；升级前应停服务并按[运维指南](../docs/operations.md)备份状态。

## Linux 内核模块

CLI 与 GUI 包均不包含 `bee_dco`。每个发行版可选 DKMS 源码包或预编译包。两种包互斥，避免同一内核出现两份同名模块。不同内核版本的预编译包可以并存。

| 打包参数 | 软件包 | 安装位置 |
| --- | --- | --- |
| `arch-dkms` | `bee-dco-dkms`（any） | `/usr/src/bee-dco-0.1.0/` |
| `deb-dkms` | `bee-dco-dkms`（all） | `/usr/src/bee-dco-0.1.0/` |
| `arch` | `bee-dco-<kernel.release>` | `/usr/lib/modules/<kernel.release>/extramodules/bee_dco.ko` |
| `deb` | `bee-dco-<kernel.release>` | `/lib/modules/<kernel.release>/updates/bee_dco.ko` |

在仓库根目录使用 Bash、GNU make 和 GNU tar。Arch 使用同架构的非 root 构建环境和 `base-devel`，`makepkg` 会检查包依赖（DKMS 包需要 `dkms` 和 `rust`）。Debian 使用 `dpkg-deb`。每条命令使用新目录，保留 `bee-dco.tar`。归档包含 Kbuild、C 和 Rust 源码、共享数据面文件及 GPL 第 2 版或更高版本许可证。制作 DKMS 包无需指定内核。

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

# 预编译包需要目标客体内核的构建目录。
export KDIR="${KDIR:?请指定目标内核构建目录}"
bash packaging/kernel-module.sh arch "$out/arch"
bsdtar -tf "$out"/arch/*.pkg.tar.zst
bash packaging/kernel-module.sh deb "$out/deb"
dpkg-deb -c "$out"/deb/*.deb
dpkg-deb -e "$out"/deb/*.deb "$out/module-control"
```

预编译时在构建环境、使用 DKMS 时在客体内准备[模块编译环境](../kernel-dco/README.md#编译)，包括目标内核构建目录（含 `CONFIG_RUST=y`、`Module.symvers`、Rust 元数据及目标描述）、匹配的 C 和 Rust 工具链、binutils 和 kmod。DKMS 使用目标内核的构建目录，生成 `kernel-dco/bee_dco.ko`，由 DKMS 安装到对应内核的 `updates/dkms/`。客体升级内核时须同步准备对应的内核头文件和工具链。预编译包则须为新内核重新打包。

DKMS 配置通过 `BUILD_EXCLUSIVE_CONFIG="CONFIG_RUST"` 限制构建目标。在 DKMS 3.5.1 中，目标内核未启用该选项时，构建命令返回 77，`dkms autoinstall` 会跳过该模块。DKMS 需要能读取目标内核配置。旧版 DKMS 对该指令的支持及发行版安装钩子对退出码的处理可能不同，请查阅目标系统的手册。

Arch 由 pacman 的 DKMS 钩子处理安装、升级与移除，并在需要时调用 `depmod`。即使只是发行修订号变化，升级钩子也会先移除旧构建，再按相同的 DKMS 模块版本重新编译。检查安装输出里的钩子错误，并用下文的 `dkms status` 和 `modinfo` 确认结果。

在 Arch 客体内核启用 Rust 时，使用与该内核头文件匹配的发行版 Rust 编译器。可以在客体内对照以下两项。即使版本号相同，`rustup` 提供的编译器也可能无法读取 Arch 内核的 Rust 元数据。遇到 `E0514` 时先核对执行 DKMS 的账户实际使用的编译器和内核构建目录。

```bash
set -euo pipefail
grep '^CONFIG_RUSTC_VERSION_TEXT=' "/usr/lib/modules/$(uname -r)/build/.config"
rustc -Vv
```

Debian 的 DKMS 包在配置时调用 `/usr/lib/dkms/common.postinst` 注册并按发行版策略构建，移除或升级前通过 `dkms remove --all` 注销该版本。Debian 预编译包在配置和移除时对包名对应的内核运行 `depmod`。

预编译脚本检查模块的 ELF 架构及 `vermagic` 中的内核版本。支持 x86_64 和 arm64，内核版本名须以小写字母或数字开头，其余字符可包含小写字母、数字、点、加号和连字符。比较两次构建时，固定源码、`SOURCE_DATE_EPOCH`、内核构建目录、工具链和构建参数，用 `cmp` 比较源码包、`build/kernel-dco/bee_dco.ko` 和发行包。Arch 的 `.BUILDINFO` 还记录绝对路径、打包者和已安装软件包，复现整个包须固定这些输入。遇到 Rust 元数据不兼容时，使用构建目标内核时的同发行版编译器和对应元数据，仅版本号相同不足以保证兼容。

### Secure Boot 与模块签名

打包脚本不安装或加载模块。下文的安装、签名验证、启停和移除仅限已获授权的自有隔离 QEMU 客体。先核对客体身份、启动链和目标内核。宿主、容器和网络命名空间均不能替代客体。包签名用于软件包管理器，内核另行验证模块签名。

- **预编译包**默认不签名。脚本读取目标构建目录的 `include/config/auto.conf`，遇到 `CONFIG_MODULE_SIG_FORCE=y` 会拒绝无签名构建。Secure Boot、内核锁定策略或启动参数 `module.sig_enforce=1` 也可能要求签名，打包时无法据此判断客体运行策略。
- **签名构建**仅对 `arch` 或 `deb` 命令同时设置 `BEE_MODULE_SIGN_KEY` 和 `BEE_MODULE_SIGN_CERT`，分别传入已有私钥和配套 X.509 证书的绝对路径。材料放在源码和输出目录外。目标内核须启用 `CONFIG_MODULE_SIG`，支持 SHA-256 验签。脚本在封装前调用目标内核的 `scripts/sign-file`，再检查 PKCS#7 和摘要算法。签名后不要再剥离符号或改写模块。私钥不得随包分发。
- **DKMS** 是否在客体编译时签名取决于客体的 DKMS 配置。安装前按客体 DKMS 版本核对 `/etc/dkms/framework.conf` 中的 `mok_signing_key`、`mok_certificate` 和 `sign_file`，确保已有配对材料及目标内核的签名工具可用。部分版本在材料缺失时自动生成密钥，未确认配置时不要安装或重建。源码包不接受预编译签名参数。
- **证书信任**取决于客体内核。Debian 使用 shim 时，可用已有的 `mokutil --sb-state` 查看固件状态，用 `mokutil --test-key` 加 DER 公钥证书路径检查 MOK 登记。还须确认内核将该证书用于模块验签。Arch 直接通过 UEFI 启动时，不能假定固件信任的启动镜像证书可用于模块验签，应核实目标内核内置信任的证书或发行版支持的导入机制。包不会登记证书或更改启动策略。

如果启动镜像已通过 Secure Boot，而 `modprobe` 仍报告 `Key was rejected by service`，先在客体内检查 `modinfo -F signer bee_dco` 和 `cat /sys/module/module/parameters/sig_enforce`。后者为 `Y` 表示内核要求模块签名，其他安全策略也可能要求签名。安装了 `keyutils` 且有查看权限时，可以用 `keyctl list %:.platform` 和 `keyctl list %:.machine` 核对公钥所在的密钥环。仅出现在 `.platform` 的证书不能证明已获得模块签名信任。若目标内核不接受该证书，使用用户态后端，或按发行版支持的方法建立模块信任后再验证。普通用户态成员无需模块签名。

### 客体内安装与启停

在客体内以 root 操作。安装前备齐本地依赖，DKMS 还需要与目标内核匹配的头文件（如 Arch 的 `linux-headers`、Debian 的 `linux-headers-$(uname -r)`）和上述 Rust 编译环境。先确认内核满足[编译要求](../kernel-dco/README.md#编译)。将 `pkg` 设为客体内单个本地包的绝对路径，预编译包须匹配 `uname -r`。按发行版选择一条命令。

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

核对路径和内核版本。要求签名时，签名信息缺失或与预期不符就停止。元数据只能说明文件携带的签名信息。确认没有旧模块驻留、没有同名网卡后，用 `modprobe bee_dco` 加载，再用 `ip link show bee0` 检查设备。若内核拒绝密钥，查看客体内核日志，核对证书信任、签名和模块完整性。只有在强制验签的目标内核上成功加载，才能确认该环境接受签名。

包未配置开机加载。需要随客体启动时，可在客体专用的 `/etc/modules-load.d/bee-dco.conf` 中单独写一行 `bee_dco`。加载模块只创建设备，成员须按[自动选择数据面](../docs/member-daemon.md#自动选择数据面)以 `--mode userspace` 启动并核对 `bee member status` 的 `enabled` 和 `active`。默认 `bee.service` 使用 `--mode host`。

升级、切换包或移除前，先停止使用该模块的成员和控制程序，确认绑定已释放，再执行 `modprobe -r bee_dco`，确认 `/sys/module/bee_dco` 已消失。若模块仍被占用，停止操作并检查引用，禁止强制卸载。永久停用时撤销自行添加的开机加载项，再按表移除软件包。升级后重新核对模块并加载，磁盘文件更新不会替换运行中的模块。

## 下载发布包

发布资产位于私有仓库 `sunnysab/bee`，需要有仓库访问权限的 GitHub 凭据：先执行 `gh auth login`，或设置 `GH_TOKEN` 环境变量。下载可用的软件包：

```sh
gh release download v0.1.0 -R sunnysab/bee -p '*.deb' -p '*.pkg.tar.zst'
```

v0.1.0 只提供软件包，不再提供裸二进制资产；重打包时从对应架构的软件包中提取并校验二进制。arm64 Debian 包由 musl 静态二进制和 Debian 软件包文件手工组装，尚未在 arm64 上安装验证。

## Arch Linux

Arch 的用户态程序分成两个包，取代原来的单个 `bee`：

| 包 | 内容 |
| --- | --- |
| `bee-cli` | `bee` 二进制、`bee.service`、`bee` 系统账户与 `/etc/bee`、`/etc/bee/member`、`/var/lib/bee`、`/run/bee` 的 tmpfiles、许可证 |
| `bee-apiary` | `apiary` GUI、`bee-apiary-bridge`、`bee-apiary.socket`、`bee-apiary@.service`、`apiary` 组与 `/run/apiary` 的 tmpfiles、polkit 规则、`.desktop` 与各档图标、[安装指南](../docs/apiary-install.md) |

`bee-apiary` 依赖 `bee-cli`（桥以 `bee` 账户运行，`apiary.conf` 用 `m bee apiary` 建立
组成员关系）。`bee-cli` 声明 `provides=('bee')` 与 `replaces=('bee')`：已安装旧 `bee`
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
`target/release/bee-apiary-bridge`、`apps/apiary/src-tauri/target/release/apiary`）。
arm64 的 `bee` 由 `scripts/package-arm64.sh` 产出（musl 静态链接）；缺失时 `bee-cli`
的 aarch64 源校验失败，不会误装 x86_64 二进制。

单元、sysusers/tmpfiles、polkit 规则、许可证与图标都由 `prepare.sh` 从仓库里的唯一
源文件复制到打包目录（`makepkg` 不接受子目录或 `..` 形式的 source），并逐项记进
`SOURCES`。PKGBUILD 的 `sha256sums` 只从 `SOURCES` 读取：改了源文件却忘了重跑
`prepare.sh` 时，`makepkg` 会在校验阶段直接失败，而不会静默打包旧内容。

这里用普通复制而不是符号链接：本仓库设置了 `core.symlinks=false`，符号链接在全新
检出里会变成内容为链接目标字符串的几字节文本文件，`makepkg` 会把它当成单元文件打进包。
`prepare.sh` 是刷新副本的唯一入口。

安装：

```sh
sudo pacman -U bee-cli-0.1.0-4-x86_64.pkg.tar.zst bee-apiary-0.1.0-1-x86_64.pkg.tar.zst
```

`bee-cli` 将服务单元作为受 pacman `backup` 保护的 `/etc/systemd/system/bee.service` 安装，并在 `/usr/lib/systemd/system/bee.service` 提供指向它的链接，兼容已有启用链接。包提供 `/usr/lib/sysusers.d/bee.conf` 和 `/usr/lib/tmpfiles.d/bee-cli.conf`。安装、升级与开机使用同一份账户和目录规则，开机时会重建位于 tmpfs 的 `/run/bee`。
两个包都不启用、不启动服务；`bee-cli` 的钩子创建账户、按 tmpfiles 建好 `/etc/bee`、`/etc/bee/member` 与 `/var/lib/bee` 并核对属主权限。systemd 的 pacman 钩子负责 `daemon-reload`。
`bee-apiary` 的钩子创建 `apiary` 组、建好 `/run/apiary` 并提示把用户加组。之后的人工
步骤（含每步验证）见[docs/apiary-install.md](../docs/apiary-install.md)。

与安装脚本的差异：软件包不校验既有 `bee` 账户或路径，也不备份被替换的旧二进制和单元；
用 `scripts/install-bee.sh` 装过的机器上，那些文件不属于任何包，首次 `pacman -U` 需要
`--overwrite` 接管 `/usr/local/bin/bee`、`/usr/local/libexec/bee/bee`、`/etc/systemd/system/bee.service`、`/usr/lib/systemd/system/bee.service` 和 `/usr/lib/tmpfiles.d/bee-cli.conf` 中与现有手工安装冲突的路径。

## Debian / Ubuntu

前置：amd64 或 arm64，`dpkg-dev`、`debhelper`（提供 debhelper compat 13）和 `make`；目标机需 systemd、iproute2 和 nftables，amd64 还需 glibc 2.39 以上。使用完整、匹配发布版本的仓库，在仓库根目录运行；不要覆盖已有的 `bee-prebuilt-amd64`、`bee-prebuilt-arm64` 或根目录 `debian/`。如需重打包，从已下载的对应 `.deb` 提取并校验二进制；规则按 `DEB_HOST_ARCH` 选择 `bee-prebuilt-amd64` 或 `bee-prebuilt-arm64`：

```sh
case "$(dpkg-architecture -qDEB_HOST_ARCH)" in
  amd64) hash=6fccea771c7c964f1df009a1af50ecfce219b912cb54a1785ef82b7db11961ee; arch=amd64 ;;
  arm64) hash=57417d1c2bfd5972484fb11992f278ba3ac1f2af9fb5a023262fd8f990d39eaf; arch=arm64 ;;
  *) echo '不支持的架构' >&2; exit 1 ;;
esac
dpkg-deb --fsys-tarfile "bee_0.1.0_$arch.deb" | tar -xO ./usr/lib/bee/bee > "bee-prebuilt-$arch"
printf '%s  %s\n' "$hash" "bee-prebuilt-$arch" | sha256sum -c - || exit 1
cp -a packaging/debian debian
dpkg-buildpackage -b -us -uc
```

生成的 `.deb` 在仓库的父目录。此配方只面向二进制包构建，预编译二进制与匹配版本的仓库单元必须由构建者提供，不生成可独立重建的 Debian 源码包。确认后用系统包管理器手动安装；这些检查不涵盖安装后服务运行。

Debian 包遵循 `/usr` 布局：程序放在 `/usr/lib/bee/bee`，命令是 `/usr/bin/bee`；服务单元也使用 `/usr/lib/bee/bee`。安装时先创建系统账户，再用 `/usr/lib/tmpfiles.d/bee.conf` 创建成员配置目录、状态目录和运行目录。Arch 包与脚本使用 `/usr/local/libexec/bee/bee` 和 `/usr/local/bin/bee`。Debian 的 systemd 单元位于 `/usr/lib/systemd/system`；Arch 的 `bee.service` 位于 `/etc/systemd/system`，并由 `/usr/lib/systemd/system` 中的链接指向。配置与状态路径不变。不要把软件包与 `scripts/install-bee.sh` 当作可互换的覆盖升级方式：脚本只识别自己的 `/usr/local` 布局和受保护路径。

## 安装后的人工步骤

`bee-cli` 的 tmpfiles 规则 `/usr/lib/tmpfiles.d/bee-cli.conf` 建立 `/etc/bee`（`root:root 0755`）、`/etc/bee/member` 与 `/var/lib/bee`（`bee:bee 0700`）以及 `/run/bee`（`bee:bee 0755`）。安装钩子在 `post_install` 与 `post_upgrade` 都执行一次并逐项核对；手工安装脚本安装同一规则，只对 `/run/bee` 执行 tmpfiles。`bee.service` 的 `StateDirectory`、`RuntimeDirectory`、`LogsDirectory` 分别管理 `/var/lib/bee`、`/run/bee/home`、`/var/log/bee`，不创建 `/etc/bee/member`。

只有在需要自建路径（例如把成员配置放到别处）时才手工建目录，且已有目录先核查属主、
权限和内容，不要盲目覆盖或重设：

```sh
sudo install -d -o root -g root -m 0755 /etc/bee
sudo install -d -o bee -g bee -m 0700 /etc/bee/member /var/lib/bee
sudo -u bee bee identity create /var/lib/bee/identity
```

确保 `/etc/bee` 可由 `bee` 遍历、不可由组或其他用户写入，两个私有目录均属于 `bee:bee` 且为 0700。通过可信渠道完成设备票据及对端 profile 的签发和配置，再按[部署指南](../docs/deployment.md#准备并接入两台设备)执行 `bee member join` 和 `bee member host-config`，生成 `/etc/bee/member/member.toml`、`/etc/bee/host.toml` 及所需状态。仅在这些准备工作完成后，管理员手动执行 `sudo systemctl enable --now bee.service`；该单元在当前网络命名空间中运行。随后按部署指南检查服务、接口、路由和两端业务连通性。
