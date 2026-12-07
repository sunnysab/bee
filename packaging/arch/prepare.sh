#!/usr/bin/env bash
# Prepare every input the two PKGBUILDs in this directory consume.
#
# makepkg resolves a `source` entry by its basename inside the build directory:
# a subdirectory, a `..` path and a directory are all rejected, so the units,
# sysusers/tmpfiles declarations, polkit rule and join-group action, licenses,
# icons and install guide have to sit next to the PKGBUILD. `prepare.sh` copies
# them from their single source in the repository and records every SHA-256 it
# copies in `SOURCES`; the PKGBUILDs verify against that file, so an un-refreshed
# copy fails `makepkg` instead of silently packaging stale bytes.
#
# The copies are committed as regular files rather than as symlinks: git's
# `core.symlinks=false` (set in this repository) materialises a symlink as a
# small text file in a fresh checkout, which would otherwise be packaged as the
# unit's contents. A plain copy behaves identically on every checkout, and
# `SOURCES` is what keeps it honest.
#
# Usage:
#   packaging/arch/prepare.sh            # refresh copies from the tree, copy binaries
#   packaging/arch/prepare.sh --build    # build the binaries first (cargo + pnpm tauri)
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../.." && pwd)
build=0
for arg in "$@"; do
    case $arg in
        --build) build=1 ;;
        -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) printf 'prepare.sh: 未知参数：%s\n' "$arg" >&2; exit 1 ;;
    esac
done

if (( build )); then
    # bee-cli 的发布开关由 crate 的默认 features 提供；--locked 与 CI 一致。
    ( cd "$repo" && cargo build --release --locked -p bee-cli -p bee-apiary-bridge )
    # 只编二进制，不打 deb/rpm：Arch 的元数据由本目录的 PKGBUILD 决定。
    ( cd "$repo/apps/apiary" && pnpm install --frozen-lockfile && \
        pnpm exec tauri build --no-bundle )
fi

# 文本源文件：仓库内唯一一份，复制到打包目录（不能是符号链接，见文件头）。
copy_source() {
    install -Dm644 -- "$1" "$2"
}

copy_source "$repo/packaging/systemd/bee.service"         "$here/bee-cli/bee.service"
copy_source "$repo/packaging/systemd/bee-host.socket"     "$here/bee-cli/bee-host.socket"
copy_source "$repo/packaging/systemd/bee-host@.service"   "$here/bee-cli/bee-host@.service"
copy_source "$repo/packaging/sysusers/bee.conf"           "$here/bee-cli/bee.sysusers"
copy_source "$repo/packaging/tmpfiles/bee-cli.conf"       "$here/bee-cli/bee-cli.conf"
copy_source "$repo/LICENSE"                           "$here/bee-cli/LICENSE"

copy_source "$repo/packaging/systemd/bee-apiary.socket"   "$here/bee-apiary/bee-apiary.socket"
copy_source "$repo/packaging/systemd/bee-apiary@.service" "$here/bee-apiary/bee-apiary@.service"
copy_source "$repo/packaging/sysusers/apiary.conf"        "$here/bee-apiary/apiary.conf"
copy_source "$repo/packaging/tmpfiles/bee-apiary.conf"    "$here/bee-apiary/bee-apiary.conf"
copy_source "$repo/packaging/polkit/50-bee-apiary.rules"  "$here/bee-apiary/50-bee-apiary.rules"
copy_source "$repo/packaging/polkit/io.github.sunnysab.apiary.policy" \
    "$here/bee-apiary/io.github.sunnysab.apiary.policy"
# 助手以 root 运行，必须保留可执行位。
install -Dm755 -- "$repo/packaging/bee-apiary/join-group" "$here/bee-apiary/join-group"
copy_source "$repo/docs/apiary-install.md"                "$here/bee-apiary/apiary-install.md"
copy_source "$repo/LICENSE"                           "$here/bee-apiary/LICENSE"

# 图标按 hicolor 规范命名（`256x256`），不是打包器 deb 里的 `256x256@2`。
for size in 32 128 256 512; do
    install -m644 -- "$repo/apps/apiary/src-tauri/icons/${size}x${size}.png" \
        "$here/bee-apiary/${size}x${size}.png"
done
install -m644 -- "$repo/apps/apiary/src-tauri/icons/apiary.svg" "$here/bee-apiary/apiary.svg"

x86_64_bee=$repo/target/release/bee
aarch64_bee=$repo/target/aarch64-unknown-linux-musl/release/bee
bridge=$repo/target/release/bee-apiary-bridge
apiary=$repo/apps/apiary/src-tauri/target/release/apiary

missing=0
for pair in \
    "$x86_64_bee:bee-cli/bee" \
    "$bridge:bee-apiary/bee-apiary-bridge" \
    "$apiary:bee-apiary/apiary"; do
    src=${pair%:*}
    dest=$here/${pair#*:}
    if [[ -x $src ]]; then
        install -Dm755 -- "$src" "$dest"
    else
        printf 'prepare.sh: 缺少构建产物：%s\n' "$src" >&2
        missing=1
    fi
done
if (( missing )); then
    printf '先构建，或运行 packaging/arch/prepare.sh --build：\n' >&2
    printf '  cargo build --release --locked -p bee-cli -p bee-apiary-bridge\n' >&2
    printf '  (cd apps/apiary && pnpm install && pnpm exec tauri build --no-bundle)\n' >&2
    exit 1
fi

# aarch64 的 bee 由 scripts/package-arm64.sh 产出（musl 静态链接）；没有时
# bee-cli 的 aarch64 散列留空，makepkg 会在 arm64 上校验失败而不是装错二进制。
if [[ -x $aarch64_bee ]]; then
    install -m755 -- "$aarch64_bee" "$here/bee-cli/bee-aarch64"
else
    rm -f -- "$here/bee-cli/bee-aarch64"
    printf 'prepare.sh: 未找到 aarch64 的 bee；arm64 打包需先运行 scripts/package-arm64.sh\n' >&2
fi

# SOURCES 记录本次复制的全部输入；PKGBUILD 以它为唯一散列来源，任何未重新运行
# prepare.sh 的手工修改都会在校验阶段失败。
(
    cd "$here/bee-cli"
    sha256sum bee bee.service bee-host.socket bee-host@.service bee.sysusers \
        bee-cli.conf LICENSE > SOURCES
    # 只有存在时才追加；`[[ ]] &&` 在没有该文件时返回 1，`set -e` 会中止整个脚本。
    if [[ -f bee-aarch64 ]]; then
        sha256sum bee-aarch64 >> SOURCES
    fi
)
(
    cd "$here/bee-apiary"
    sha256sum apiary bee-apiary-bridge bee-apiary.socket bee-apiary@.service \
        apiary.conf bee-apiary.conf 50-bee-apiary.rules \
        io.github.sunnysab.apiary.policy join-group apiary.desktop \
        apiary-install.md 32x32.png 128x128.png 256x256.png 512x512.png apiary.svg \
        LICENSE > SOURCES
)

printf '已准备打包输入：\n'
ls -l "$here/bee-cli/bee" "$here/bee-apiary/apiary"
cat "$here/bee-cli/SOURCES" "$here/bee-apiary/SOURCES"
