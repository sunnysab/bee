#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022

if [[ $# != 2 || ! $1 =~ ^(source|arch|deb)$ ]]; then
    echo '用法：bash packaging/kernel-module.sh source|arch|deb 新输出目录' >&2
    exit 2
fi
format=$1
mkdir -- "$2"
out=$(realpath -- "$2")
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || exit 2
archive=$out/bee-dco.tar
make -C kernel-dco dist ARCHIVE="$archive"
[[ $format != source ]] || exit 0

kdir=$(realpath -e -- "${KDIR:?请指定目标内核构建目录的绝对路径}")
release=$(<"$kdir/include/config/kernel.release")
if [[ ! $release =~ ^[a-z0-9][a-z0-9.+-]*$ ]]; then
    echo "软件包不支持此内核版本名：$release" >&2
    exit 1
fi
mkdir "$out/build"
tar -xf "$archive" -C "$out/build"
make -C "$out/build/kernel-dco" KDIR="$kdir" W=1 \
    KCFLAGS="${KCFLAGS:-} -ffile-prefix-map=$out/build=." \
    KRUSTFLAGS="${KRUSTFLAGS:-} --remap-path-prefix=$out/build=."
module=$out/build/kernel-dco/bee_dco.ko
if [[ -n ${BEE_MODULE_SIGN_KEY:-} || -n ${BEE_MODULE_SIGN_CERT:-} ]]; then
    : "${BEE_MODULE_SIGN_KEY:?请指定模块签名私钥}"
    : "${BEE_MODULE_SIGN_CERT:?请指定模块签名证书}"
    "$kdir/scripts/sign-file" sha256 "$BEE_MODULE_SIGN_KEY" "$BEE_MODULE_SIGN_CERT" "$module"
    [[ $(modinfo -F sig_hashalgo "$module") == sha256 ]] || exit 1
fi
vermagic=$(modinfo -F vermagic "$module")
[[ ${vermagic%% *} == "$release" ]] || { echo '模块与目标内核版本不一致' >&2; exit 1; }
case "$(readelf -h "$module" | awk '/Machine:/ {print $NF}')" in
    X86-64) arch=x86_64; debarch=amd64 ;;
    AArch64) arch=aarch64; debarch=arm64 ;;
    *) echo '不支持的模块架构' >&2; exit 1 ;;
esac

if [[ $format == arch ]]; then
    [[ $(uname -m) == "$arch" ]] || { echo 'Arch 包需要同架构构建环境' >&2; exit 1; }
    cp packaging/arch/bee-dco/PKGBUILD "$module" "$out/build/kernel-dco/LICENSE" "$out/"
    cd "$out"
    sha256sum bee_dco.ko LICENSE > SOURCES
    BUILDDIR="$out" PKGDEST="$out" SRCDEST="$out" makepkg --nosign
else
    name=bee-dco-$release
    root=$out/pkg
    install -Dm644 "$module" "$root/usr/lib/modules/$release/updates/bee_dco.ko"
    install -Dm644 "$out/build/kernel-dco/LICENSE" "$root/usr/share/doc/$name/copyright"
    mkdir "$root/DEBIAN"
    sed -e "s/@PACKAGE@/$name/" -e "s/@ARCH@/$debarch/" \
        packaging/debian/bee-dco.control > "$root/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$root" "$out/"
fi
