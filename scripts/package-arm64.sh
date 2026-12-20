#!/usr/bin/env bash
# 构建并校验 ARM64 musl 静态发行包。
set -euo pipefail
cd "$(dirname "$0")/.."

root=$PWD
target_dir=${CARGO_TARGET_DIR:-"$root/target"}
mkdir -p "$target_dir"
target_dir=$(cd "$target_dir" && pwd)
export CARGO_TARGET_DIR=$target_dir

# Cargo 的 C 依赖用 Clang 交叉编译，链接时使用 Rust 自带的 LLD 和 musl。
if [[ -z ${CC_aarch64_unknown_linux_musl:-} ]]; then
    sysroot=${MUSL_SYSROOT:-/usr/aarch64-linux-musl/lib/musl}
    if [[ ! -f $sysroot/include/stdio.h ]]; then
        echo '缺少 ARM64 musl 头文件。请安装 musl-aarch64 或设置 MUSL_SYSROOT。' >&2
        exit 1
    fi
    export CC_aarch64_unknown_linux_musl=clang
    export CFLAGS_aarch64_unknown_linux_musl="--sysroot=$sysroot ${CFLAGS_aarch64_unknown_linux_musl:-}"
fi
export AR_aarch64_unknown_linux_musl="${AR_aarch64_unknown_linux_musl:-llvm-ar}"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-rust-lld}"

cargo build -p bee-cli --bin bee --release --locked \
    --target aarch64-unknown-linux-musl \
    --features connectivity,connectivity-dht,connectivity-mapping

binary="$target_dir/aarch64-unknown-linux-musl/release/bee"
elf_header=$(LC_ALL=C readelf -h "$binary")
if ! grep -Eq 'Machine:[[:space:]]+AArch64' <<<"$elf_header"; then
    echo 'Expected an AArch64 release binary' >&2
    exit 1
fi
program_headers=$(LC_ALL=C readelf -l "$binary")
if grep -q 'INTERP' <<<"$program_headers"; then
    echo 'Expected a static musl binary, found an ELF interpreter' >&2
    exit 1
fi
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
out=$(mktemp -d "$target_dir/bee-arm64.XXXXXXXX")
archive="$out/bee-aarch64-unknown-linux-musl.tar.gz"
python3 packaging/notices.py > "$out/THIRD-PARTY"
tar -czf "$archive" LICENSE -C "$out" THIRD-PARTY -C "$(dirname "$binary")" bee
printf 'SHA-256: %s\nBinary: %s\nArchive: %s\n' "$binary_sha" "$binary" "$archive"
printf 'Arch CLI 打包：运行 `packaging/arch/prepare.sh --cli-only` 复制 %s，然后在 packaging/arch/bee-cli 运行 makepkg。\n' "$binary"
