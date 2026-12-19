#!/usr/bin/env bash
# makepkg 要求输入文件与 PKGBUILD 同目录。普通复制也适用于 core.symlinks=false 的检出。
# 只为本次准备的文件生成 SOURCES，避免误用以前留下的其他架构产物。
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../.." && pwd)
build=0
cli_only=0
for arg in "$@"; do
    case $arg in
        --build) build=1 ;;
        --cli-only) cli_only=1 ;;
        -h|--help)
            printf '%s\n' '用法：packaging/arch/prepare.sh [--cli-only] [--build]' \
                '默认准备 CLI 和 Apiary 的已有产物。--cli-only 只准备 CLI，--build 先构建所选组件。'
            exit 0
            ;;
        *) printf 'prepare.sh: 未知参数：%s\n' "$arg" >&2; exit 1 ;;
    esac
done

target_dir=${CARGO_TARGET_DIR:-$repo/target}
if [[ $target_dir != /* ]]; then
    export CARGO_TARGET_DIR="$PWD/$target_dir"
    target_dir=$CARGO_TARGET_DIR
fi
if (( build && cli_only )); then
    ( cd "$repo" && cargo build --release --locked -p bee-cli )
elif (( build )); then
    ( cd "$repo" && cargo build --release --locked -p bee-cli -p bee-apiary-bridge )
    ( cd "$repo/apps/apiary" && pnpm install --frozen-lockfile && \
        pnpm exec tauri build --no-bundle )
fi

# 文本源文件：仓库内唯一一份，复制到打包目录（不能是符号链接，见文件头）。
copy_source() {
    install -Dm644 -- "$1" "$2"
}

copy_source "$repo/packaging/systemd/bee@.service"         "$here/bee-cli/bee@.service"
copy_source "$repo/packaging/systemd/bee-dns@.service"     "$here/bee-cli/bee-dns@.service"
copy_source "$repo/packaging/sysusers/bee.conf"           "$here/bee-cli/bee.sysusers"
copy_source "$repo/packaging/tmpfiles/bee-cli.conf"       "$here/bee-cli/bee-cli.conf"
copy_source "$repo/LICENSE"                           "$here/bee-cli/LICENSE"

x86_64_bee=$target_dir/release/bee
aarch64_bee=$target_dir/aarch64-unknown-linux-musl/release/bee
if [[ ! -x $x86_64_bee ]]; then
    printf '缺少 %s，请先运行 packaging/arch/prepare.sh --cli-only --build\n' "$x86_64_bee" >&2
    exit 1
fi
install -Dm755 -- "$x86_64_bee" "$here/bee-cli/bee"
(
    cd "$here/bee-cli"
    inputs=(bee bee@.service bee-dns@.service bee.sysusers bee-cli.conf LICENSE)
    if [[ -x $aarch64_bee ]]; then
        install -m755 -- "$aarch64_bee" bee-aarch64
        inputs+=(bee-aarch64)
    else
        printf '未准备 ARM64 产物。如需交叉打包，请先运行 scripts/package-arm64.sh。\n' >&2
    fi
    sha256sum "${inputs[@]}" > SOURCES
    cat SOURCES
)
if (( cli_only )); then
    exit 0
fi

copy_source "$repo/packaging/systemd/bee-apiary.socket"   "$here/bee-apiary/bee-apiary.socket"
copy_source "$repo/packaging/systemd/bee-apiary@.service" "$here/bee-apiary/bee-apiary@.service"
copy_source "$repo/packaging/sysusers/apiary.conf"        "$here/bee-apiary/apiary.conf"
copy_source "$repo/packaging/tmpfiles/bee-apiary.conf"    "$here/bee-apiary/bee-apiary.conf"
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

bridge=$target_dir/release/bee-apiary-bridge
apiary=${CARGO_TARGET_DIR:-$repo/apps/apiary/src-tauri/target}/release/apiary
if [[ ! -x $bridge || ! -x $apiary ]]; then
    printf '缺少 Apiary 或桥接程序，请运行 packaging/arch/prepare.sh --build 或使用 --cli-only。\n' >&2
    exit 1
fi
install -Dm755 -- "$bridge" "$here/bee-apiary/bee-apiary-bridge"
install -Dm755 -- "$apiary" "$here/bee-apiary/apiary"
(
    cd "$here/bee-apiary"
    sha256sum apiary bee-apiary-bridge bee-apiary.socket bee-apiary@.service \
        apiary.conf bee-apiary.conf \
        io.github.sunnysab.apiary.policy join-group apiary.desktop \
        apiary-install.md 32x32.png 128x128.png 256x256.png 512x512.png apiary.svg \
        LICENSE > SOURCES
)

cat "$here/bee-apiary/SOURCES"
