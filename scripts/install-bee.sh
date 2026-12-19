#!/bin/bash
# 只以 root 执行已核验的安装包。保留 scripts/ 和 packaging/systemd/ 布局，
# 将整套材料放在 root 独占的目录下，例如 /root/bee-release；不要用 sudo 运行普通用户的工作树。
# 需要 systemd 的 /usr/lib/systemd/system 布局和不可由其他用户或组写入的 /usr/local。
# 默认只安装、不启动。--upgrade 替换 bee、服务单元、tmpfiles 与 /usr/local/bin/bee，
# 旧二进制、单元和 tmpfiles 备份为 *.previous；不改动 bee 账户、/etc/bee 与 /var/lib/bee。
# 升级要求已存在符合新安装布局的 /etc/bee/member。
# /etc/bee 须由 root 所有、组和其他不可写，并且组和其他都有搜索权限（如 0755 或 0711）；
# bee 服务账户要穿过它才能读取 /etc/bee/member，不符合时脚本报错，不改已有目录的权限和归属。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

fail() {
    # 部分错误信息会带多行的现场描述，逐行加前缀，保持原有单行格式不变。
    local line
    while IFS= read -r line; do
        printf '安装 Bee：%s\n' "$line" >&2
    done <<< "$*"
    exit 1
}

usage="用法：$0 <已核验的 bee 二进制> [--upgrade]"
upgrade=0
binary_arg=
while (( $# )); do
    case $1 in
        --upgrade) upgrade=1 ;;
        -h|--help) printf '%s\n' "$usage"; exit 0 ;;
        -*) fail "未知参数：$1。$usage" ;;
        *)
            [[ -z $binary_arg ]] || fail "参数过多。$usage"
            binary_arg=$1
            ;;
    esac
    shift
done
[[ -n $binary_arg ]] || fail "缺少二进制定位参数。$usage"

for tool in id systemd-sysusers systemd-tmpfiles nologin getent stat cmp install mktemp ln realpath mkdir chown rm timeout; do
    command -v "$tool" >/dev/null || fail "缺少命令：$tool"
done
if (( upgrade )); then
    # mv 用于把暂存文件原子替换到目标；systemctl 用于检查单元状态并在替换后 daemon-reload。
    for tool in mv systemctl; do
        command -v "$tool" >/dev/null || fail "缺少命令：$tool（--upgrade 需要）"
    done
fi
[[ $(id -u) == 0 ]] || fail '请以 root 安装。'

binary=$(realpath -ms -- "$binary_arg")
script=$(realpath -ms -- "$0")
scripts_dir=${script%/*}
units=${scripts_dir%/*}/packaging/systemd
tmpfiles_source=${scripts_dir%/*}/packaging/tmpfiles/bee-cli.conf
tmpfiles_target=/usr/lib/tmpfiles.d/bee-cli.conf
previous_tmpfiles=$tmpfiles_target.previous
unit_names=(bee@.service)
unit_dir=/usr/lib/systemd/system
exec_dir=/usr/local/libexec/bee
bin_dir=/usr/local/bin
wrapper=$bin_dir/bee
previous_binary=$exec_dir/bee.previous
config_dir=/etc/bee
member_dir=$config_dir/member
state_dir=/var/lib/bee

staged=
published=
wrapper_tmp=
uid=
gid=
# 替换阶段是可逐个目标发布的，中途失败会停在混合状态；这两个变量只为让错误信息
# 能说清换到哪一步、以及 daemon-reload 处于哪一态。
replaced=()
reload_state=untried
cleanup() {
    # 任何退出路径都不留暂存文件；已发布的目标文件不受影响。
    if [[ -n $published ]]; then rm -f -- "$published"; fi
    if [[ -n $staged ]]; then rm -f -- "$staged"; fi
    if [[ -n $wrapper_tmp ]]; then rm -f -- "$wrapper_tmp"; fi
}
trap cleanup EXIT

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
for path in "$scripts_dir" "${binary%/*}" "$units" "${tmpfiles_source%/*}"; do
    root_dir_chain "$path"
done
root_file "$script"
root_file "$binary"
root_file "$tmpfiles_source"
[[ -x $binary ]] || fail "二进制不可执行：$binary"
for unit in "${unit_names[@]}"; do
    root_file "$units/$unit"
done

# /usr/local/bin 由安装包发布 bee 包装脚本，必须和 /usr/local 一样不可被替换。
for path in /usr /usr/bin /usr/lib /usr/lib/systemd /usr/lib/tmpfiles.d "$unit_dir" /usr/local "$bin_dir" /etc /run /var /var/lib; do
    root_dir "$path"
done
# 与宿主模式使用相同的固定候选目录，拒绝经由符号链接执行工具。
for tool in ip nft; do
    path=/usr/bin/$tool
    if [[ ! -e $path || -L $path ]]; then
        root_dir /usr/sbin
        path=/usr/sbin/$tool
    fi
    root_file "$path"
    [[ -x $path ]] || fail "$path 不可执行。"
done
install_dirs=(/usr/local/libexec "$exec_dir" "$config_dir")
for path in "${install_dirs[@]}"; do
    if [[ -e $path || -L $path ]]; then
        root_dir "$path"
    fi
done
if [[ -e $config_dir/networks.d || -L $config_dir/networks.d ]]; then
    root_dir "$config_dir/networks.d"
    [[ $(stat -c '%u:%g:%a' -- "$config_dir/networks.d") == 0:0:755 ]] ||
        fail "注册表目录必须为 root:root 0755：$config_dir/networks.d"
elif (( ! upgrade )); then
    install_dirs+=("$config_dir/networks.d")
fi

# 目标不存在时返回 1；存在但不是 root 所有的约定权限普通文件则立即拒绝。
check_installed_file() {
    local dest=$1 mode=$2
    [[ -e $dest || -L $dest ]] || return 1
    [[ -f $dest && ! -L $dest && $(stat -c '%u:%g:%a' -- "$dest") == "0:0:$mode" ]] ||
        fail "不会覆盖已有文件（类型、属主或权限不符）：$dest"
    return 0
}

# 写入前的目标检查：类型与属主合规；内容不同时只有 --upgrade 允许继续。
check_destination() {
    local src=$1 dest=$2 mode=$3
    if ! check_installed_file "$dest" "$mode"; then
        return 0
    fi
    if cmp -s -- "$src" "$dest"; then
        return 0
    fi
    if (( upgrade )); then
        return 0
    fi
    fail "不会覆盖已有文件（内容无法确认一致）：$dest"
}

nologin=$(command -v nologin)
check_account() {
    IFS=: read -r _ _ uid gid _ home shell < <(getent passwd bee) || fail '无法查到 bee 服务账户。'
    [[ $uid != 0 && $gid != 0 && $(id -G bee) == "$gid" &&
        $home == "$state_dir" && $shell -ef $nologin ]] ||
        fail "已有 bee 账户必须不可登录，使用非 root 主组，无额外组，主目录为 $state_dir。"
}

check_state_dir() {
    [[ -d $state_dir && ! -L $state_dir && $(stat -c '%u:%g:%a' -- "$state_dir") == "$uid:$gid:711" ]] ||
        fail "持久目录必须为 bee 服务账户及其主组所有的 0711 普通目录：$state_dir"
}

check_member_dir() {
    [[ -d $member_dir && ! -L $member_dir && $(stat -c '%u:%g:%a' -- "$member_dir") == "$uid:$gid:700" ]] ||
        fail "成员配置目录必须为 bee 服务账户及其主组所有的 0700 普通目录：$member_dir"
}

# root_dir 只要求 root 所有且组和其他不可写，0700 的 root 目录同样合规；但 bee 服务账户
# 读取 /etc/bee/member 时必须先穿过 /etc/bee，所以父目录还要对组和其他开放搜索权限。
check_traversable_dir() {
    local path=$1 mode
    mode=$(stat -c %a -- "$path")
    (( (8#$mode & 011) == 011 )) ||
        fail "目录不允许 bee 服务账户穿过，需要组和其他都具备搜索权限（例如 0755 或 0711），本脚本不改动已有目录权限：$path（当前权限 $mode）"
}

# 账户检查保持只读；真正的创建放到所有前置校验之后。
account_exists=0
if getent passwd bee >/dev/null; then
    account_exists=1
    check_account
elif (( upgrade )); then
    fail '升级要求已存在 bee 服务账户；本脚本不创建、不修改账户。'
fi

state_exists=0
if [[ -e $state_dir || -L $state_dir ]]; then
    state_exists=1
    [[ -d $state_dir && ! -L $state_dir ]] || fail "持久目录必须是普通目录：$state_dir"
    # 账户已存在时提前拦下归属不符的持久目录，不会先建账户再失败。
    if (( account_exists )); then
        check_state_dir
    fi
fi

member_exists=0
if [[ -e $config_dir || -L $config_dir ]]; then
    # 父目录已通过 root_dir，但服务账户还要能穿过它读取 member 目录。
    check_traversable_dir "$config_dir"
    # 只有在可信父目录下才检查子目录。
    if [[ -e $member_dir || -L $member_dir ]]; then
        member_exists=1
        (( account_exists )) || fail "已有成员配置目录，但无法校验不存在的 bee 账户：$member_dir"
        check_member_dir
    fi
fi

previous_units=()
for unit in "${unit_names[@]}"; do
    previous_units+=("$unit_dir/$unit.previous")
done

if (( upgrade )); then
    if (( ! state_exists )); then
        fail "升级要求已存在持久目录：$state_dir；本脚本不创建、不修改持久状态。"
    fi
    if (( ! member_exists )); then
        fail "升级要求已存在成员配置目录：$member_dir；本脚本不创建、不修改配置目录。"
    fi
    for path in "${install_dirs[@]}"; do
        # 升级不改目录归属，只确认它们已经是安装时约定的 root 独占目录。
        root_dir "$path"
    done
    # 更早的升级备份不能顺手覆盖，否则会丢掉上一版可回滚的文件。
    for path in "$previous_binary" "$previous_tmpfiles" "${previous_units[@]}"; do
        [[ ! -e $path && ! -L $path ]] ||
            fail "已存在更早的升级备份，拒绝覆盖；请人工确认后移除：$path"
    done
fi

# 判定单元是否 active；systemd 未启动或总线不可达时只能按未运行处理，并给出提示。
systemctl_unreachable=0
unit_is_active() {
    local unit=$1 detail rc=0
    detail=$(systemctl is-active --quiet "$unit" 2>&1 >/dev/null) || rc=$?
    if (( rc == 0 )); then
        return 0
    fi
    case $detail in
        '') return 1 ;;                                 # 明确的 inactive（--quiet 不输出）
        *'not been booted'*|*'Failed to connect'*)       # systemd 未运行或总线不可达
            systemctl_unreachable=1
            return 1
            ;;
        *'could not be found'*|*'does not exist'*|*'not loaded'*|*'No such file'*)
            return 1                                     # 单元未安装，按未运行处理
            ;;
        *) fail "无法确认单元是否在运行：$unit（systemctl is-active 输出：$detail）" ;;
    esac
}

if (( upgrade )); then
    running=()
    for unit in 'bee@*.service' bee.service bee-host.socket; do
        if unit_is_active "$unit"; then
            running+=("$unit")
        fi
    done
    if (( ${#running[@]} )); then
        fail "以下单元仍在运行：${running[*]}。请先停止这些实例与单元，再以 --upgrade 重试。"
    fi
    if (( systemctl_unreachable )); then
        printf '未检出运行中的 systemd，已假定 bee 单元未运行；替换后仍会执行 systemctl daemon-reload，若 systemd 不可用会报错。\n' >&2
    fi
fi

# 产物可能来自构建机；先实际执行一次，避免把 ABI 不符的二进制装到目标机。
# 这一步只读，不写任何文件，因此放在账户与目录创建之前。
glibc_version() {
    local value
    if command -v getconf >/dev/null; then
        value=$(getconf GNU_LIBC_VERSION 2>/dev/null) || :
        if [[ -n $value ]]; then
            printf '%s' "$value"
            return
        fi
    fi
    printf 'unknown'
}

verify_rc=0
verify_out=$(timeout 5 "$binary" --version 2>&1) || verify_rc=$?
if (( verify_rc != 0 )); then
    fail "候选二进制无法在本机执行（退出码 $verify_rc，目标机 glibc：$(glibc_version)，输出首行：${verify_out%%$'\n'*}）。这是成功安装的前置校验，未写入任何文件；请在目标发行版上本地构建，或改用与本机 ABI 相符的二进制。"
fi
verify_first=${verify_out%%$'\n'*}
printf '已核验二进制可在本机执行：%s\n' "${verify_first:-无输出}"

# 在任何写入之前检查全部目标，避免建过账户、备份之后才发现不能覆盖。
check_destination "$binary" "$exec_dir/bee" 755
for unit in "${unit_names[@]}"; do
    check_destination "$units/$unit" "$unit_dir/$unit" 644
done
check_destination "$tmpfiles_source" "$tmpfiles_target" 644

# 包装脚本内容固定，不带额外行。重装时通常已一致，先直接比较而不落临时文件；
# 内容不同时只有 --upgrade 允许替换。
wrapper_content=$'#!/bin/sh\nexec /usr/local/libexec/bee/bee "$@"\n'
wrapper_pending=0
if ! check_installed_file "$wrapper" 755; then
    wrapper_pending=1
elif ! printf '%s' "$wrapper_content" | cmp -s - "$wrapper"; then
    if (( ! upgrade )); then
        fail "不会覆盖已有文件（内容无法确认一致）：$wrapper"
    fi
    wrapper_pending=1
fi

# 替换阶段不是一次原子的：每个目标单独发布，中途失败会停在混合状态。
# 这里把已替换的清单、旧文件位置和 daemon-reload 状态拼成一段，附在 fail 信息后面。
partial_state() {
    # 非升级安装没有旧文件与 reload 流程；静默返回，保持原来的错误文案不变。
    if (( ! upgrade )); then
        return 0
    fi
    local list
    if (( ${#replaced[@]} )); then
        list=$(printf '%s、' "${replaced[@]}")
        list=${list%、}
    else
        list='尚未替换任何文件'
    fi
    printf '\n已替换：%s' "$list"
    printf '\n旧文件位置：%s、%s 与 %s 下对应单元的 .previous' "$previous_binary" "$previous_tmpfiles" "$unit_dir"
    case $reload_state in
        done) printf '\nsystemctl daemon-reload：已尝试并成功' ;;
        failed) printf '\nsystemctl daemon-reload：已尝试并失败' ;;
        *) printf '\nsystemctl daemon-reload：尚未尝试' ;;
    esac
    printf '\n请按上述状态手工完成后续步骤或回滚。'
}

install_file() {
    local src=$1 dest=$2 mode=$3
    # 目标不存在（返回 1）或类型、属主、权限不合规时在这里再确认一次。
    check_installed_file "$dest" "$mode" || :
    # 内容已经一致就不动它：既不重写，也不产生升级备份。
    if [[ -e $dest || -L $dest ]] && cmp -s -- "$src" "$dest"; then
        return 0
    fi
    # 内容不同的目标在前面的检查里已经报错；这里再防一次直接进发布路径。
    if [[ -e $dest || -L $dest ]] && (( ! upgrade )); then
        fail "不会覆盖已有文件（内容无法确认一致）：$dest"
    fi
    staged=$(mktemp -- "$dest.install.XXXXXX")
    install -o 0 -g 0 -m "0$mode" -- "$src" "$staged"
    if (( upgrade )) && [[ -e $dest || -L $dest ]]; then
        # 目标是已存在文件，ln -T 不能覆盖它。先在同一目录硬链接出临时名，
        # 再用 mv -T（rename(2)）原子替换目标：同一文件系统内 rename 不会留下半截文件，
        # 失败时目标仍是旧内容。不能先删除目标，否则失败就没有可回滚的旧文件。
        # 冲突名先确认空闲再交给 trap：否则 trap 会把别人留下的同名文件删掉。
        local conflict=$dest.upgrade.$$
        [[ ! -e $conflict && ! -L $conflict ]] ||
            fail "暂存替换名已存在，请人工清理：$conflict$(partial_state)"
        published=$conflict
        ln -T -- "$staged" "$published" || fail "未能暂存替换文件：$dest$(partial_state)"
        mv -T -- "$published" "$dest" || fail "未能原子替换文件：$dest$(partial_state)"
        published=
        replaced+=("$dest")
    else
        ln -T -- "$staged" "$dest" || fail "未能发布文件：$dest$(partial_state)"
    fi
    rm -f -- "$staged"
    staged=
}

# 用 ln -T 独占创建备份名：.previous 已存在时不会覆盖更早的可回滚版本。
# 已安装内容与本次发布一致时不建备份，免得白白占掉唯一可回滚的位置。
backup_file() {
    local src=$1 dest=$2 mode=$3 release=$4
    if [[ ! -e $src && ! -L $src ]]; then
        return 0
    fi
    if cmp -s -- "$src" "$release"; then
        return 0
    fi
    staged=$(mktemp -- "$dest.backup.XXXXXX")
    install -o 0 -g 0 -m "0$mode" -- "$src" "$staged"
    ln -T -- "$staged" "$dest" || fail "未能创建升级备份（可能已存在更早的备份）：$dest$(partial_state)"
    rm -f -- "$staged"
    staged=
}

# 前置校验通过后才落盘。
if (( ! account_exists )); then
    systemd-sysusers --inline "u bee - \"Bee Mesh\" $state_dir $nologin"
    check_account
fi
if (( ! state_exists )); then
    install -d -o "$uid" -g "$gid" -m 0711 -- "$state_dir"
fi
check_state_dir

for path in "${install_dirs[@]}"; do
    if [[ ! -e $path && ! -L $path ]]; then
        mkdir -- "$path"
    fi
    root_dir "$path"
done
# 父目录可能是刚由上面的 mkdir 按 umask 022 创建的 0755，也可能是已存在的 root 目录；
# 在创建 member 目录之前统一确认服务账户能穿过去。
check_traversable_dir "$config_dir"

if (( ! member_exists )); then
    # mkdir 独占创建；只修改本次创建的目录，不调整已有目录的归属或权限。
    mkdir -m 0700 -- "$member_dir"
    chown -- "$uid:$gid" "$member_dir"
fi
check_member_dir

if (( upgrade )); then
    backup_file "$exec_dir/bee" "$previous_binary" 755 "$binary"
    for unit in "${unit_names[@]}"; do
        backup_file "$unit_dir/$unit" "$unit_dir/$unit.previous" 644 "$units/$unit"
    done
    backup_file "$tmpfiles_target" "$previous_tmpfiles" 644 "$tmpfiles_source"
fi

install_file "$binary" "$exec_dir/bee" 755
for unit in "${unit_names[@]}"; do
    install_file "$units/$unit" "$unit_dir/$unit" 644
done
install_file "$tmpfiles_source" "$tmpfiles_target" 644
# Limit tmpfiles to /run/bee: do not change preexisting /etc/bee or persistent state.
systemd-tmpfiles --create --prefix=/run/bee "$tmpfiles_target" || fail "无法创建 /run/bee。$(partial_state)"
[[ -d /run/bee && ! -L /run/bee && $(stat -c '%u:%g:%a' -- /run/bee) == "$uid:$gid:755" ]] ||
    fail "运行目录必须为 bee:bee 0755 普通目录：/run/bee。$(partial_state)"
if (( wrapper_pending )); then
    # 源内容在 root 独占的临时文件里生成后立即发布并删除，异常退出由 trap 兜底。
    # 临时文件与目标同目录，保证 ln -T 不跨文件系统。
    wrapper_tmp=$(mktemp -- "$bin_dir/.bee-wrapper.XXXXXX")
    printf '%s' "$wrapper_content" > "$wrapper_tmp"
    install_file "$wrapper_tmp" "$wrapper" 755
    rm -f -- "$wrapper_tmp"
    wrapper_tmp=
fi

if (( upgrade )); then
    # 单元已换，先重新加载；systemd 不可用时明确报错，不假装成功。
    reload_detail=
    if ! reload_detail=$(systemctl daemon-reload 2>&1); then
        reload_state=failed
        fail "单元与二进制已替换，但 systemctl daemon-reload 失败：${reload_detail:-无输出}。$(partial_state)"
    fi
    reload_state=done

    version_first_line() {
        local out rc=0
        out=$(timeout 5 "$1" --version 2>/dev/null) || rc=$?
        if (( rc != 0 )); then
            printf '无法执行（退出码 %s）' "$rc"
            return 0
        fi
        out=${out%%$'\n'*}
        printf '%s' "${out:-无输出}"
    }

    printf '已升级 Bee：已替换 bee、服务单元与 %s，已执行 systemctl daemon-reload，未启动服务。\n' "$wrapper"
    printf '请按打包指南核对已有实例注册表和服务路径，旧单元和成员材料不会自动迁移。\n'
    printf '未改动 bee 账户、%s 与 %s。\n' "$config_dir" "$state_dir"
    if [[ -e $previous_binary ]]; then
        printf '旧二进制路径：%s\n' "$previous_binary"
        printf '旧二进制版本（首行）：%s\n' "$(version_first_line "$previous_binary")"
    else
        printf '旧二进制路径：未生成备份（bee 内容未变或升级前未安装）\n'
    fi
    printf '新二进制：%s\n' "$exec_dir/bee"
    printf '新二进制版本（首行）：%s\n' "$(version_first_line "$exec_dir/bee")"
    printf '命令：bee 已在 PATH 中（%s）。\n' "$wrapper"
    printf '回滚只回滚二进制，不恢复授权、序号或撤销状态。\n'
else
    printf '已安装 Bee，未启动或启用服务。\n服务账户：bee（UID %s，GID %s）。\n' "$uid" "$gid"
    printf '命令：bee 已在 PATH 中（%s），它执行 %s/bee。\n' "$wrapper" "$exec_dir"
    printf '请准备 /etc/bee/member/实例名/member.toml、成员状态和 /etc/bee/networks.d/实例名.toml，再执行 systemctl daemon-reload 并启动 bee@实例名.service。\n'
fi
