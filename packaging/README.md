# 原生软件包

这两套配方使用 GitHub Release 的 v0.1.0 预编译二进制，不编译 Rust：x86_64（Debian 称为 amd64）使用 `bee`，动态链接 glibc，要求 glibc 2.39 以上；aarch64（Debian 称为 arm64）使用 `bee-aarch64`，以 musl 静态链接，不依赖 glibc。musl 使用内置域名解析器，不读取 `/etc/nsswitch.conf`。需要运行 systemd、`/dev/net/tun`、`CAP_NET_ADMIN` 和可执行的 `/usr/bin/ip`。Debian 将 `iproute2` 列为推荐依赖，但实际运行时必须安装。更多网络与主机要求见[部署指南](../docs/deployment.md)。

这两个包均不启用、不启动服务，也不在升级时主动重启已经运行的服务。安装钩子运行 `systemd-sysusers` 创建 `bee` 系统账户并执行 `systemctl daemon-reload`；需要运行中的 systemd。安装之前若已存在 `bee` 账户，管理员须确认它是无额外组、不可登录、以 `/var/lib/bee` 为主目录的非 root 账户，主组也必须是非 root 的 `bee` 组。与安装脚本不同，软件包不会校验既有账户或路径，也不会备份被替换的旧二进制和单元；升级前应停服务并按[运维指南](../docs/operations.md)备份状态。

## Arch Linux

前置：x86_64 或 aarch64 Arch Linux，已安装 `base-devel`、`systemd`、`iproute2` 和 GitHub CLI（`gh`）；x86_64 还需要 glibc 2.39 以上。发布资产位于私有仓库 `sunnysab/bee`，下载需要有仓库访问权限的 GitHub 凭据：先执行 `gh auth login`，或设置 `GH_TOKEN` 环境变量。匿名下载会得到 404；若由 `makepkg` 调用 `curl` 下载，必须确保下载请求能带上有效凭据，`gh` 的登录状态不会自动传给 `curl`。推荐使用下面的 `gh` 命令预先下载。PKGBUILD 使用本目录中的 systemd 单元和 GPL 第 3 版许可证副本，避免 source 路径跨出构建目录。修改 `packaging/systemd/` 中的单元或仓库根目录的 `LICENSE` 后，须同步副本：

```sh
install -m644 packaging/systemd/bee.service packaging/systemd/bee-host.socket \
  packaging/systemd/bee-host@.service LICENSE packaging/arch/
```

在普通用户下从 `packaging/arch` 运行 `makepkg`。PKGBUILD 使用固定的 SHA-256 校验预编译二进制，本地单元、sysusers 声明和许可证不校验散列。推荐在仓库根目录执行以下命令，使用 `gh` 的认证获取发布资产，再构建：

```sh
cd packaging/arch
# x86_64 使用 bee；aarch64 改为 bee-aarch64。
gh release download v0.1.0 -R sunnysab/bee -p bee -D .
makepkg
```

如果网络下载失败，可先按上述方式将对应资产下载到 `packaging/arch/`，保持资产原名 `bee` 或 `bee-aarch64`；`makepkg` 会直接使用同名本地源文件并校验 SHA-256，不再发起该资产的网络下载。x86_64 的此用法已验证可构建成功。

本机已使用以下命令成功构建并检查 x86_64 包内容，其中 `--nodeps` 跳过依赖检查，不替代正常构建时的依赖准备：

```sh
install -m755 target/release/bee packaging/arch/bee
cd packaging/arch
makepkg -f --nodeps --noconfirm
```

本机使用的 `target/release/bee` 与 x86_64 发布资产的 SHA-256 相同；makepkg 校验通过，包内容与包内二进制的 SHA-256 均已核对。aarch64 二进制已在真实 aarch64 主机上验证 `--version`、`--help` 和 `member show --help`，Arch aarch64 包尚未实际构建。这些检查不涵盖安装后服务运行。确认生成的包与来源后，用系统包管理器手动安装；安装行为不会自动启动 Bee。

## Debian / Ubuntu

前置：amd64 或 arm64，`dpkg-dev`、`debhelper`（提供 debhelper compat 13）、`make`、GitHub CLI（`gh`）、`sha256sum`；目标机需 systemd，amd64 还需 glibc 2.39 以上。发布资产位于私有仓库 `sunnysab/bee`，下载需要有仓库访问权限的 GitHub 凭据：先执行 `gh auth login`，或设置 `GH_TOKEN` 环境变量。匿名下载会得到 404；若改用 `curl`，须显式在下载请求中带上有效凭据，`gh` 的登录状态不会自动传给 `curl`。使用完整、匹配发布版本的仓库，在仓库根目录运行；不要覆盖已有下载文件、`bee-prebuilt-amd64`、`bee-prebuilt-arm64` 或根目录 `debian/`。

根据目标架构下载并校验对应资产；规则按 `DEB_HOST_ARCH` 选择 `bee-prebuilt-amd64` 或 `bee-prebuilt-arm64`：

```sh
case "$(dpkg-architecture -qDEB_HOST_ARCH)" in
  amd64) asset=bee; hash=6fccea771c7c964f1df009a1af50ecfce219b912cb54a1785ef82b7db11961ee; arch=amd64 ;;
  arm64) asset=bee-aarch64; hash=57417d1c2bfd5972484fb11992f278ba3ac1f2af9fb5a023262fd8f990d39eaf; arch=arm64 ;;
  *) echo '不支持的架构' >&2; exit 1 ;;
esac
gh release download v0.1.0 -R sunnysab/bee -p "$asset" -D .
printf '%s  %s\n' "$hash" "$asset" | sha256sum -c - || exit 1
mv "$asset" "bee-prebuilt-$arch"
cp -a packaging/debian debian
dpkg-buildpackage -b -us -uc
```

生成的 `.deb` 在仓库的父目录，确认后用系统包管理器手动安装。此配方只面向二进制包构建，发布二进制与匹配版本的仓库单元必须由构建者提供，不生成可独立重建的 Debian 源码包。已在 Debian 13 amd64 上实际构建，并核对包元数据、文件清单、服务单元路径和包内二进制的 SHA-256；arm64 二进制已在真实主机冒烟，但 Debian arm64 包尚未实际构建。未安装软件包，也未验证安装后服务运行。

Debian 包遵循 `/usr` 布局：程序放在 `/usr/lib/bee/bee`，命令是 `/usr/bin/bee`；两个服务单元的可执行路径也在构建时改为 `/usr/lib/bee/bee`。Arch 包与脚本使用 `/usr/local/libexec/bee/bee` 和 `/usr/local/bin/bee`。三个 systemd 单元均位于 `/usr/lib/systemd/system`，配置与状态路径不变。不要把软件包与 `scripts/install-bee.sh` 当作可互换的覆盖升级方式：脚本只识别自己的 `/usr/local` 布局和受保护路径。

## 安装后的人工步骤

新安装时，脚本会创建 `/var/lib/bee` 和 `/etc/bee/member`，但软件包不会。`bee.service` 的 `StateDirectory`、`RuntimeDirectory`、`LogsDirectory` 在启动时分别管理 `/var/lib/bee`、`/run/bee`、`/var/log/bee`，**并不创建 `/etc/bee/member`**；生成身份和成员配置又必须发生在首次启动之前，因此管理员需先准备目录。以下只用于路径尚不存在的新安装；已有目录先核查属主、权限和内容，不要盲目覆盖或重设：

```sh
sudo install -d -o root -g root -m 0755 /etc/bee
sudo install -d -o bee -g bee -m 0700 /etc/bee/member /var/lib/bee
sudo -u bee bee identity create /var/lib/bee/identity
```

确保 `/etc/bee` 可由 `bee` 遍历、不可由组或其他用户写入，两个私有目录均属于 `bee:bee` 且为 0700。通过可信渠道完成设备票据及对端 profile 的签发和配置，再按[部署指南](../docs/deployment.md#准备并接入两台设备)执行 `bee member join` 和 `bee member host-config`，生成 `/etc/bee/member/member.toml`、`/etc/bee/host.toml` 及所需状态。仅在这些准备工作完成后，管理员手动执行 `sudo systemctl enable --now bee.service`；该单元依赖并按需启动宿主助手 socket。随后按部署指南检查服务、接口、路由和两端业务连通性。
