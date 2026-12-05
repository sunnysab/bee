#!/usr/bin/env bash
# Prepare the build inputs the two PKGBUILDs in this directory consume.
#
# makepkg resolves every `source` entry by its basename inside the build
# directory: neither a subdirectory (`source=('units/bee.service')`) nor a `..`
# path works, and a directory is not accepted either. The units, sysusers and
# tmpfiles declarations, the polkit rule, both license texts and the icons are
# therefore committed here as relative symbolic links to their single source in
# the repository — makepkg follows them and packages the resolved content, so
# there is no second copy that can drift.
#
# What a symlink cannot carry are the compiled artifacts. This script builds
# them on request and copies them here, then records their SHA-256 in SHA256SUMS
# (which the PKGBUILDs read, so the checksum can never be stale by hand).
#
# Usage:
#   packaging/arch/prepare.sh            # copy existing build artifacts
#   packaging/arch/prepare.sh --build    # build them first (cargo + pnpm tauri)
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../.." && pwd)
build=0
for arg in "$@"; do
    case $arg in
        --build) build=1 ;;
        -h|--help) sed -n '2,21p' "${BASH_SOURCE[0]}"; exit 0 ;;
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

(
    cd "$here/bee-cli"
    { sha256sum bee; [[ -f bee-aarch64 ]] && sha256sum bee-aarch64; } > SHA256SUMS
)
(
    cd "$here/bee-apiary"
    sha256sum apiary bee-apiary-bridge > SHA256SUMS
)

printf '已准备打包输入：\n'
ls -l "$here/bee-cli/bee" "$here/bee-apiary/apiary" "$here/bee-apiary/bee-apiary-bridge"
cat "$here/bee-cli/SHA256SUMS" "$here/bee-apiary/SHA256SUMS"
