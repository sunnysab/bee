#!/usr/bin/env bash
# Build and validate an aarch64 musl release archive.
set -euo pipefail
cd "$(dirname "$0")/.."

root=$PWD
target_dir=${CARGO_TARGET_DIR:-"$root/target"}
mkdir -p "$target_dir"
target_dir=$(cd "$target_dir" && pwd)
export CARGO_TARGET_DIR=$target_dir

cargo zigbuild -p bee-cli --bin bee --release --locked \
    --target aarch64-unknown-linux-musl \
    --features connectivity,connectivity-dht,connectivity-mapping

binary="$target_dir/aarch64-unknown-linux-musl/release/bee"
elf_header=$(readelf -h "$binary")
if ! grep -Eq 'Machine:[[:space:]]+AArch64' <<<"$elf_header"; then
    echo 'Expected an AArch64 release binary' >&2
    exit 1
fi
program_headers=$(readelf -l "$binary")
if grep -q 'INTERP' <<<"$program_headers"; then
    echo 'Expected a static musl binary, found an ELF interpreter' >&2
    exit 1
fi
binary_sha=$(sha256sum "$binary" | cut -d' ' -f1)
out=$(mktemp -d "$target_dir/bee-arm64.XXXXXXXX")
archive="$out/bee-aarch64-unknown-linux-musl.tar.gz"
tar -C "$(dirname "$binary")" -czf "$archive" bee
printf 'SHA-256: %s\nBinary: %s\nArchive: %s\n' "$binary_sha" "$binary" "$archive"
printf 'Arch package: `packaging/arch/prepare.sh` copies %s to packaging/arch/bee-cli/bee-aarch64; then run makepkg in packaging/arch/bee-cli.\n' "$binary"
