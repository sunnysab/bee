#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 022

if [[ $# != 2 || ! $1 =~ ^(source|arch|deb|arch-dkms|deb-dkms)$ ]]; then
    echo '用法：bash packaging/kernel-module.sh source|arch|deb|arch-dkms|deb-dkms 新输出目录' >&2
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

build_arch() {
    local recipe=$1
    shift
    cp "packaging/arch/$recipe/PKGBUILD" "$out/"
    cd "$out"
    sha256sum "$@" > SOURCES
    BUILDDIR="$out" PKGDEST="$out" SRCDEST="$out" makepkg --nosign
}

build_deb() {
    local recipe=$1
    shift
    install -Dm644 "$out/build/kernel-dco/LICENSE" "$root/usr/share/doc/$name/copyright"
    mkdir "$root/DEBIAN"
    local file
    for file in control "$@"; do
        sed -e "s/@PACKAGE@/$name/g" -e "s/@ARCH@/$debarch/g" \
            -e "s/@VERSION@/$version/g" -e "s/@RELEASE@/${release:-}/g" \
            "packaging/debian/$recipe.$file" > "$root/DEBIAN/$file"
        if [[ $file != control ]]; then chmod 755 "$root/DEBIAN/$file"; fi
    done
    dpkg-deb --root-owner-group --build "$root" "$out/"
}

if [[ $format == arch-dkms ]]; then
    cp packaging/dkms.conf "$out/"
    build_arch bee-dco-dkms bee-dco.tar dkms.conf
    exit 0
fi

version=0.1.0
root=$out/pkg
mkdir "$out/build"
tar -xf "$archive" -C "$out/build"
if [[ $format == deb-dkms ]]; then
    name=bee-dco-dkms
    debarch=all
    dest=$root/usr/src/bee-dco-$version
    mkdir -p "$dest"
    cp -r "$out/build/"{kernel-dco,crates} "$dest/"
    sed "s/@VERSION@/$version/g" packaging/dkms.conf > "$dest/dkms.conf"
    build_deb "$name" postinst prerm
    exit 0
fi

kdir=$(realpath -e -- "${KDIR:?请指定目标内核构建目录的绝对路径}")
release=$(<"$kdir/include/config/kernel.release")
if [[ ! $release =~ ^[a-z0-9][a-z0-9.+-]*$ ]]; then
    echo "软件包不支持此内核版本名：$release" >&2
    exit 1
fi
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
    cp "$module" "$out/build/kernel-dco/LICENSE" "$out/"
    build_arch bee-dco bee_dco.ko LICENSE
else
    name=bee-dco-$release
    install -Dm644 "$module" "$root/lib/modules/$release/updates/bee_dco.ko"
    build_deb bee-dco postinst postrm
fi
