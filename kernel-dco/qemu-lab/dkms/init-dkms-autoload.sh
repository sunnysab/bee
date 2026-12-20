#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/sbin PYTHONHOME=/usr LC_ALL=C HOME=/root TMPDIR=/tmp TMP=/tmp TEMP=/tmp
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
mount -t proc proc /proc
trap 'sync; echo o >/proc/sysrq-trigger; while :; do read -t 1 </dev/console || true; done' EXIT
trap 'echo "CHECK FAILED $LINENO"; for f in /var/lib/dkms/bee-dco/*/build/make.log; do if [[ -f "$f" ]]; then tail -60 "$f"; fi; done' ERR
mount -t sysfs sys /sys
test "$$" = 1
test "$(</sys/class/dmi/id/sys_vendor)" = QEMU
test "$(echo /sys/class/net/*)" = /sys/class/net/lo
k=$(uname -r)
test "$k" = 7.3.6-arch1-2.1
echo "ISOLATED $k"
ln -s /proc/self/fd /dev/fd 2>/dev/null || true
touch /lib/modules/$k/{modules.builtin,modules.order,modules.builtin.modinfo}
echo 'HOME = /root' > /etc/ssl/openssl.cnf
rustc -Vv
gcc --version
awk --version | sed -n '1p'
depmod -a "$k"
opts=(--noconfirm)
for dep in bash coreutils gawk gcc kmod make patch sed rust dkms; do opts+=(--assume-installed "$dep"); done
mkdir -p /var/lib/pacman/local
printf '9\n' > /var/lib/pacman/local/ALPM_DB_VERSION
rm -f /var/lib/pacman/db.lck
depmod -a "$k"
pacman "${opts[@]}" -U /packages/dkms-3.5.1-1-any.pkg.tar.zst
dkms --version
ip link set lo up

# 未安装 DKMS 模块时，Generic Netlink 查询失败，成员据此回退用户态。
if genl ctrl get name bee_dco >/dev/null 2>&1; then
    echo "UNEXPECTED_FAMILY_WITHOUT_MODULE"
    exit 1
fi
test ! -e /sys/module/bee_dco
test ! -e /sys/class/net/bee0
echo "FAMILY_ABSENT_OK"

# 安装当前源码构建的 DKMS 包。
pacman "${opts[@]}" -U /packages/current/bee-dco-dkms-0.1.0-2-any.pkg.tar.zst
pacman -Q bee-dco-dkms | grep -Fx 'bee-dco-dkms 0.1.0-2'
grep -Fx 'BUILD_EXCLUSIVE_CONFIG="CONFIG_RUST"' /usr/src/bee-dco-0.1.0/dkms.conf
dkms status -m bee-dco -k "$k" | grep -F 'installed'
modinfo -n bee_dco
alias=$(modinfo -F alias bee_dco)
echo "MODULE_ALIAS $alias"
echo "$alias" | grep -Fx 'net-pf-16-proto-16-family-bee_dco'
modinfo -F signer bee_dco | grep -F 'DKMS'
srcversion=$(modinfo -F srcversion bee_dco)
test -n "$srcversion"
echo "DKMS_BUILT 0.1.0-2 $srcversion"
test ! -e /sys/module/bee_dco
test ! -e /sys/class/net/bee0

# 先用内核标准的 Generic Netlink 查询触发内核自动加载模块。
echo "ROOT_QUERY_START"
if genl ctrl get name bee_dco >/tmp/root.out 2>/tmp/root.err; then
    echo "ROOT_QUERY_OK"
else
    echo "ROOT_QUERY_FAIL"
fi
head -5 /tmp/root.out || true
head -5 /tmp/root.err || true
echo "ROOT_MODULE $(test -e /sys/module/bee_dco && echo yes || echo no)"
if [[ -e /sys/module/bee_dco ]]; then
    rmmod bee_dco
    sleep 0.2
fi

# 再以无特权 UID 查询 Generic Netlink family，验证同样能触发自动加载。
echo "UNPRIV_QUERY_START"
python3 -S - <<'PY'
import os, socket, struct, time
name = b"bee_dco\0"
attr = struct.pack("HH", len(name) + 4, 2) + name
genl = struct.pack("BBH", 3, 1, 0) + attr
header = struct.pack("IHHII", 16 + len(genl), 16, 1, 0, 0)
pid = os.fork()
if pid == 0:
    os.setgid(65534)
    os.setuid(65534)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16)
    s.bind((0, 0))
    s.settimeout(3)
    try:
        s.send(header + genl)
        data = s.recv(4096)
        print("UNPRIV_REPLY", len(data), data[:32].hex(), flush=True)
    except Exception as exc:
        print("UNPRIV_ERROR", repr(exc), flush=True)
    os._exit(0)
_, status = os.waitpid(pid, 0)
print("UNPRIV_EXIT", os.WEXITSTATUS(status), flush=True)
time.sleep(1)
PY
echo "UNPRIV_QUERY_DONE"
for _ in {1..100}; do
    if [[ -d /sys/module/bee_dco && -d /sys/class/net/bee0 ]]; then
        break
    fi
    sleep 0.05
done
test -d /sys/module/bee_dco
test -d /sys/class/net/bee0
family=$(genl ctrl get name bee_dco | awk '/ID:/ && !found {print $2; found=1}')
test -n "$family"
echo "AUTOLOADED family=$family"
rmmod bee_dco
for _ in {1..100}; do
    [[ ! -e /sys/module/bee_dco ]] && break
    sleep 0.05
done
test ! -e /sys/module/bee_dco
test ! -e /sys/class/net/bee0

# 移除软件包后，模块文件和 DKMS 记录应消失。
pacman "${opts[@]}" -R bee-dco-dkms
test ! -d /var/lib/dkms/bee-dco/0.1.0
test ! -e /usr/src/bee-dco-0.1.0/dkms.conf
test ! -e /lib/modules/$k/updates/dkms/bee_dco.ko
if modprobe bee_dco; then
    echo "UNEXPECTED_LOAD_AFTER_REMOVE"
    exit 1
fi
echo "QEMU_DKMS_AUTOLOAD_OK"
