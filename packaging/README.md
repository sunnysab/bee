# 原生软件包

这两套配方使用 v0.1.0 预编译二进制，不编译 Rust：x86_64（Debian 称为 amd64）动态链接 glibc，要求 glibc 2.39 以上；aarch64（Debian 称为 arm64）以 musl 静态链接，不依赖 glibc。musl 使用内置域名解析器，不读取 `/etc/nsswitch.conf`。使用此静态二进制打包的 arm64 `.deb` 不会因为在 Ubuntu 22.04 上打包而产生 glibc 2.35 依赖；如果另行使用在该系统动态链接的二进制，则须另行检查并说明其 glibc 下限。需要运行 systemd、`/dev/net/tun`、`CAP_NET_ADMIN` 和可执行的 `/usr/bin/ip`。Debian 将 `iproute2` 列为推荐依赖，但实际运行时必须安装。更多网络与主机要求见[部署指南](../docs/deployment.md)。

这两个包均不启用、不启动服务，也不在升级时主动重启已经运行的服务。安装钩子运行 `systemd-sysusers` 创建 `bee` 系统账户并执行 `systemctl daemon-reload`；需要运行中的 systemd。安装之前若已存在 `bee` 账户，管理员须确认它是无额外组、不可登录、以 `/var/lib/bee` 为主目录的非 root 账户，主组也必须是非 root 的 `bee` 组。与安装脚本不同，软件包不会校验既有账户或路径，也不会备份被替换的旧二进制和单元；升级前应停服务并按[运维指南](../docs/operations.md)备份状态。

## 下载发布包

发布资产位于私有仓库 `sunnysab/bee`，需要有仓库访问权限的 GitHub 凭据：先执行 `gh auth login`，或设置 `GH_TOKEN` 环境变量。下载可用的软件包：

```sh
gh release download v0.1.0 -R sunnysab/bee -p '*.deb' -p '*.pkg.tar.zst'
```

v0.1.0 只提供软件包，不再提供裸二进制资产；重打包时从对应架构的软件包中提取并校验二进制。arm64 Debian 包由 musl 静态二进制和 Debian 软件包文件手工组装，尚未在 arm64 上安装验证。

## Arch Linux

前置：x86_64 或 aarch64 Arch Linux，已安装 `base-devel`、`systemd` 和 `iproute2`；x86_64 还需要 glibc 2.39 以上。PKGBUILD 使用本目录中的 systemd 单元和 GPL 第 3 版许可证副本，避免 source 路径跨出构建目录。修改 `packaging/systemd/` 中的单元或仓库根目录的 `LICENSE` 后，须同步副本：

```sh
install -m644 packaging/systemd/bee.service packaging/systemd/bee-host.socket \
  packaging/systemd/bee-host@.service LICENSE packaging/arch/
```

在普通用户下从 `packaging/arch` 运行 `makepkg`。PKGBUILD 只使用本地输入并校验预编译二进制的固定 SHA-256，不依赖裸二进制发布资产；本地单元、sysusers 声明和许可证不校验散列。例如先下载对应的 Arch 包，在仓库根目录提取二进制：

```sh
case "$(uname -m)" in
  x86_64) arch=x86_64; binary=bee ;;
  aarch64) arch=aarch64; binary=bee-aarch64 ;;
  *) echo '不支持的架构' >&2; exit 1 ;;
esac
bsdtar -xOf "bee-0.1.0-1-$arch.pkg.tar.zst" usr/local/libexec/bee/bee > "packaging/arch/$binary"
cd packaging/arch
makepkg
```

`makepkg --nodeps` 可在已确认依赖的构建环境中跳过依赖检查，但不替代目标系统的依赖准备。包只重用预编译二进制，不能从 Rust 源码独立重建它；确认来源后用系统包管理器手动安装，安装行为不会自动启动 Bee。

## Debian / Ubuntu

前置：amd64 或 arm64，`dpkg-dev`、`debhelper`（提供 debhelper compat 13）和 `make`；目标机需 systemd，amd64 还需 glibc 2.39 以上。使用完整、匹配发布版本的仓库，在仓库根目录运行；不要覆盖已有的 `bee-prebuilt-amd64`、`bee-prebuilt-arm64` 或根目录 `debian/`。如需重打包，从已下载的对应 `.deb` 提取并校验二进制；规则按 `DEB_HOST_ARCH` 选择 `bee-prebuilt-amd64` 或 `bee-prebuilt-arm64`：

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

Debian 包遵循 `/usr` 布局：程序放在 `/usr/lib/bee/bee`，命令是 `/usr/bin/bee`；两个服务单元的可执行路径也在构建时改为 `/usr/lib/bee/bee`。Arch 包与脚本使用 `/usr/local/libexec/bee/bee` 和 `/usr/local/bin/bee`。三个 systemd 单元均位于 `/usr/lib/systemd/system`，配置与状态路径不变。不要把软件包与 `scripts/install-bee.sh` 当作可互换的覆盖升级方式：脚本只识别自己的 `/usr/local` 布局和受保护路径。

## 安装后的人工步骤

新安装时，脚本会创建 `/var/lib/bee` 和 `/etc/bee/member`，但软件包不会。`bee.service` 的 `StateDirectory`、`RuntimeDirectory`、`LogsDirectory` 在启动时分别管理 `/var/lib/bee`、`/run/bee`、`/var/log/bee`，**并不创建 `/etc/bee/member`**；生成身份和成员配置又必须发生在首次启动之前，因此管理员需先准备目录。以下只用于路径尚不存在的新安装；已有目录先核查属主、权限和内容，不要盲目覆盖或重设：

```sh
sudo install -d -o root -g root -m 0755 /etc/bee
sudo install -d -o bee -g bee -m 0700 /etc/bee/member /var/lib/bee
sudo -u bee bee identity create /var/lib/bee/identity
```

确保 `/etc/bee` 可由 `bee` 遍历、不可由组或其他用户写入，两个私有目录均属于 `bee:bee` 且为 0700。通过可信渠道完成设备票据及对端 profile 的签发和配置，再按[部署指南](../docs/deployment.md#准备并接入两台设备)执行 `bee member join` 和 `bee member host-config`，生成 `/etc/bee/member/member.toml`、`/etc/bee/host.toml` 及所需状态。仅在这些准备工作完成后，管理员手动执行 `sudo systemctl enable --now bee.service`；该单元依赖并按需启动宿主助手 socket。随后按部署指南检查服务、接口、路由和两端业务连通性。
