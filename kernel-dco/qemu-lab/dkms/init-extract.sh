#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/sbin PYTHONHOME=/usr LC_ALL=C HOME=/root TMPDIR=/tmp TMP=/tmp TEMP=/tmp
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
trap 'echo o >/proc/sysrq-trigger; while :;do read -t 1 </dev/console || true;done' EXIT
trap 'echo "CHECK FAILED $LINENO"; for f in /var/lib/dkms/bee-dco/*/build/make.log; do if [[ -f "$f" ]];then tail -30 "$f";fi;done' ERR
mount -t sysfs sys /sys
test "$$" = 1
k=$(uname -r)
test "$k" = 7.3.6-arch1-2.1
ln -s /proc/self/fd /dev/fd 2>/dev/null || true
touch /lib/modules/$k/{modules.builtin,modules.order,modules.builtin.modinfo}
echo 'HOME = /root' >/etc/ssl/openssl.cnf
depmod -a "$k"
opts=(--noconfirm)
for dep in bash coreutils gawk gcc kmod make patch sed rust; do opts+=(--assume-installed "$dep"); done
pacman "${opts[@]}" -U /packages/dkms-*.pkg.tar.zst
pacman "${opts[@]}" -U /packages/current/bee-dco-dkms-0.1.0-2-any.pkg.tar.zst
test -f /usr/lib/modules/$k/updates/dkms/bee_dco.ko
modinfo -n bee_dco
echo MODULE_BUILT
