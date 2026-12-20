#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/sbin PYTHONHOME=/usr LC_ALL=C HOME=/root TMPDIR=/tmp TMP=/tmp TEMP=/tmp
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
trap 'echo o >/proc/sysrq-trigger; while :;do read -t 1 </dev/console || true;done' EXIT
trap 'echo "CHECK FAILED $LINENO"' ERR
mount -t sysfs sys /sys
test "$$" = 1
test "$(</sys/class/dmi/id/sys_vendor)" = QEMU
test "$(echo /sys/class/net/*)" = /sys/class/net/lo
k=$(uname -r)
test "$k" = 7.3.6-arch1-2.1
ln -s /proc/self/fd /dev/fd 2>/dev/null || true
touch /lib/modules/$k/{modules.builtin,modules.order,modules.builtin.modinfo}
depmod -a "$k"
ip link set lo up
opts=(--noconfirm)
for dep in bash coreutils gawk kmod; do opts+=(--assume-installed "$dep"); done
pacman "${opts[@]}" -U /packages/prebuilt/bee-dco-*.pkg.tar.zst
depmod -a "$k"
modinfo -n bee_dco
modprobe bee_dco
family=$(genl ctrl get name bee_dco | awk '/ID:/ && !found {print $2; found=1}')
test -n "$family"
python3 -S /socket-test.py "$family"
test ! -d /sys/class/net/bee0
pacman "${opts[@]}" -R bee-dco-7.3.6-arch1-2.1
test ! -e /lib/modules/$k/updates/bee_dco.ko
echo QEMU_DCO_PREBUILT_OK
