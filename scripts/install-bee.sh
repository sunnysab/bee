#!/bin/bash
# 只以 root 执行已核验的安装包。保留 scripts/ 和 packaging/systemd/ 布局，
# 将整套材料放在 root 独占的目录下，例如 /root/bee-release；不要用 sudo 运行普通用户的工作树。
# 需要 systemd 的 /usr/lib/systemd/system 布局和不可由其他用户或组写入的 /usr/local。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

fail() {
    printf '安装 Bee：%s\n' "$*" >&2
    exit 1
}

[[ $# == 1 ]] || fail "用法：$0 <已核验的 mesh-lab 二进制>"
for tool in id systemd-sysusers nologin getent stat cmp install mktemp ln realpath mkdir rm; do
    command -v "$tool" >/dev/null || fail "缺少命令：$tool"
done
[[ $(id -u) == 0 ]] || fail '请以 root 安装。'

binary=$(realpath -ms -- "$1")
script=$(realpath -ms -- "$0")
scripts_dir=${script%/*}
units=${scripts_dir%/*}/packaging/systemd
unit_names=(bee.service bee-host.socket bee-host@.service)
unit_dir=/usr/lib/systemd/system
exec_dir=/usr/local/libexec/bee
state_dir=/var/lib/bee

root_owned() {
    local path=$1 mode
    [[ ! -L $path && $(stat -c %u -- "$path") == 0 ]] || fail "路径必须由 root 所有且不能是符号链接：$path"
    mode=$(stat -c %a -- "$path")
    (( (8#$mode & 022) == 0 )) || fail "路径不能由其他用户或组写入：$path"
}

root_dir() {
    [[ -d $1 ]] || fail "缺少目录：$1"
    root_owned "$1"
}

root_dir_chain() {
    [[ -n $1 ]] || return 0
    root_dir_chain "${1%/*}"
    root_dir "$1"
}

root_file() {
    [[ -f $1 ]] || fail "缺少普通文件：$1"
    root_owned "$1"
}

# 先检查父目录，再读取文件；受保护的文件也不能放在可被替换的目录里。
root_dir /
for path in "$scripts_dir" "${binary%/*}" "$units"; do
    root_dir_chain "$path"
done
root_file "$script"
root_file "$binary"
[[ -x $binary ]] || fail "二进制不可执行：$binary"
for unit in "${unit_names[@]}"; do
    root_file "$units/$unit"
done

for path in /usr /usr/bin /usr/lib /usr/lib/systemd "$unit_dir" /usr/local /etc /var /var/lib; do
    root_dir "$path"
done
# 当前宿主助手固定从该路径打开 ip，不通过 PATH 或符号链接寻找它。
root_file /usr/bin/ip
[[ -x /usr/bin/ip ]] || fail '/usr/bin/ip 不可执行。'
install_dirs=(/usr/local/libexec "$exec_dir" /etc/bee)
for path in "${install_dirs[@]}"; do
    if [[ -e $path || -L $path ]]; then
        root_dir "$path"
    fi
done

check_file() {
    local src=$1 dest=$2 mode=$3
    [[ -e $dest || -L $dest ]] || return 1
    [[ -f $dest && ! -L $dest && $(stat -c '%u:%g:%a' -- "$dest") == "0:0:$mode" ]] ||
        fail "不会覆盖已有文件（类型、属主或权限不符）：$dest"
    cmp -s -- "$src" "$dest" || fail "不会覆盖已有文件（内容无法确认一致）：$dest"
}
check_file "$binary" "$exec_dir/mesh-lab" 755 || :
for unit in "${unit_names[@]}"; do
    check_file "$units/$unit" "$unit_dir/$unit" 644 || :
done

nologin=$(command -v nologin)
if ! getent passwd bee >/dev/null; then
    if getent group bee >/dev/null; then
        fail '已存在 bee 组但没有同名服务账户；请先核对账户归属。'
    fi
    systemd-sysusers --inline "u bee - \"Bee Mesh\" $state_dir $nologin"
fi
IFS=: read -r _ _ uid gid _ home shell < <(getent passwd bee) || fail '无法查到 bee 服务账户。'
IFS=: read -r _ _ group_gid _ < <(getent group bee) || fail '无法查到 bee 服务组。'
[[ $uid != 0 && $gid != 0 && $gid == "$group_gid" && $(id -G bee) == "$gid" &&
    $home == "$state_dir" && $shell -ef $nologin ]] ||
    fail "已有 bee 账户必须不可登录，主组为 bee，无额外组，主目录为 $state_dir。"
if [[ ! -e $state_dir && ! -L $state_dir ]]; then
    install -d -o "$uid" -g "$gid" -m 0700 -- "$state_dir"
fi
[[ -d $state_dir && ! -L $state_dir && $(stat -c '%u:%g:%a' -- "$state_dir") == "$uid:$gid:700" ]] ||
    fail "持久目录必须为 bee:bee 所有的 0700 普通目录：$state_dir"

for path in "${install_dirs[@]}"; do
    if [[ ! -e $path && ! -L $path ]]; then
        mkdir -- "$path"
    fi
    root_dir "$path"
done

staged=
trap 'if [[ -n $staged ]]; then rm -f -- "$staged"; fi' EXIT
install_file() {
    local src=$1 dest=$2 mode=$3
    if check_file "$src" "$dest" "$mode"; then
        return
    fi
    staged=$(mktemp -- "$dest.install.XXXXXX")
    install -o 0 -g 0 -m "0$mode" -- "$src" "$staged"
    # 发布失败也必须报错，不能把另一进程写入的文件当作本次安装结果。
    ln -T -- "$staged" "$dest" || fail "未能发布文件：$dest"
    rm -- "$staged"
    staged=
}
install_file "$binary" "$exec_dir/mesh-lab" 755
for unit in "${unit_names[@]}"; do
    install_file "$units/$unit" "$unit_dir/$unit" 644
done

printf '已安装 Bee，未启动或启用服务。\n服务账户：bee:bee（UID %s，GID %s）。\n' "$uid" "$gid"
printf '请准备 /etc/bee/host.json、/var/lib/bee/member.json 和已有成员状态，再执行 systemctl daemon-reload 并启动 bee.service。\n'
