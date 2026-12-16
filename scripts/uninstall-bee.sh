#!/bin/bash
# 只用于删除 Bee 的运行设施：三个 systemd 单元、执行目录里的 bee 与升级备份、
# /usr/local/bin/bee 包装脚本。
# 不删除身份、配置或持久状态，也不删除 bee 账户（除非显式 --remove-account）。
# 不下载任何东西；必须以 root 执行。
# 与 install-bee.sh 对称：只处理安装脚本会写入的那些文件，别的一律不碰。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

# 下面这些路径变量只用于隔离验证（scripts/uninstall-bee-check.sh），
# 平时不要设置；install-bee.sh 不读它们。BEE_BIN_DIR 指向安装脚本发布包装脚本的目录。
unit_dir=${BEE_UNIT_DIR:-/usr/lib/systemd/system}
exec_dir=${BEE_EXEC_DIR:-/usr/local/libexec/bee}
tmpfiles_dir=${BEE_TMPFILES_DIR:-/usr/lib/tmpfiles.d}
bin_dir=${BEE_BIN_DIR:-/usr/local/bin}
state_dir=${BEE_STATE_DIR:-/var/lib/bee}
config_dir=${BEE_CONFIG_DIR:-/etc/bee}
systemctl=${BEE_SYSTEMCTL:-systemctl}
read -r -a run_dirs <<< "${BEE_RUN_DIRS:-/run/bee /run/bee-host}"

fail() {
    printf '卸载 Bee：%s\n' "$*" >&2
    exit 1
}

# 在子 shell 里判断，不改变调用方的通配符选项。
dir_has_entries() (
    shopt -s nullglob dotglob
    local entries=("$1"/*)
    (( ${#entries[@]} ))
)

usage="用法：$0 [--remove-account]"
remove_account=0
account_removed=0
while (( $# )); do
    case $1 in
        --remove-account) remove_account=1 ;;
        -h|--help) printf '%s\n' "$usage"; exit 0 ;;
        *) fail "未知参数：$1。$usage" ;;
    esac
    shift
done

for tool in id stat rm rmdir cmp getent; do
    command -v "$tool" >/dev/null || fail "缺少命令：$tool"
done
command -v "$systemctl" >/dev/null || fail "缺少命令：$systemctl"
[[ $(id -u) == 0 ]] || fail '请以 root 卸载。'

unit_names=(bee@.service bee.service bee-host.socket bee-host@.service)
unit_paths=()
unit_previous_paths=()
for unit in "${unit_names[@]}"; do
    unit_paths+=("$unit_dir/$unit")
    unit_previous_paths+=("$unit_dir/$unit.previous")
done
binary=$exec_dir/bee
previous_binary=$exec_dir/bee.previous
wrapper=$bin_dir/bee
tmpfiles=$tmpfiles_dir/bee-cli.conf
previous_tmpfiles=$tmpfiles.previous

# 只移除安装脚本写入的文件。类型、属主或权限不符时拒绝并报出路径，不做猜测性删除。
for path in "${unit_paths[@]}" "${unit_previous_paths[@]}" "$tmpfiles" "$previous_tmpfiles"; do
    [[ -e $path || -L $path ]] || continue
    [[ -f $path && ! -L $path && $(stat -c '%u:%g:%a' -- "$path") == 0:0:644 ]] ||
        fail "拒绝移除（不是 root 所有的 0644 普通文件）：$path"
done
if [[ -e $exec_dir || -L $exec_dir ]]; then
    [[ -d $exec_dir && ! -L $exec_dir ]] || fail "拒绝处理（不是普通目录）：$exec_dir"
    for path in "$binary" "$previous_binary"; do
        [[ -e $path || -L $path ]] || continue
        [[ -f $path && ! -L $path && $(stat -c '%u:%g:%a' -- "$path") == 0:0:755 ]] ||
            fail "拒绝移除（不是 root 所有的 0755 普通文件）：$path"
    done
fi
if [[ -e $wrapper || -L $wrapper ]]; then
    [[ -f $wrapper && ! -L $wrapper && $(stat -c '%u:%g:%a' -- "$wrapper") == 0:0:755 ]] ||
        fail "拒绝移除（不是 root 所有的 0755 普通文件）：$wrapper"
fi

no_systemd=0
systemctl_call() {
    local detail rc=0
    if (( no_systemd )); then
        return 0
    fi
    detail=$("$systemctl" "$@" 2>&1 >/dev/null) || rc=$?
    if (( rc == 0 )); then
        return 0
    fi
    if [[ $detail == *'not been booted'* ]]; then
        no_systemd=1
        printf '未检出运行中的 systemd，已直接移除单元文件；请确认无残留进程。\n' >&2
        return 0
    fi
    # 单元本来就没装过时 systemctl 会报不存在，按幂等处理。
    if [[ $1 == disable && ( $detail == *'does not exist'* || $detail == *'not loaded'* ||
        $detail == *'No such file'* ) ]]; then
        return 0
    fi
    fail "$systemctl $* 失败：${detail:-无输出}"
}

if [[ -f $unit_dir/bee@.service ]]; then
    systemctl_call stop 'bee@*.service'
    systemctl_call disable bee@.service
fi
systemctl_call disable --now bee.service
systemctl_call disable --now bee-host.socket

removed=()
for path in "${unit_paths[@]}" "${unit_previous_paths[@]}" "$tmpfiles" "$previous_tmpfiles" "$binary" "$previous_binary" "$wrapper"; do
    if [[ -e $path || -L $path ]]; then
        rm -f -- "$path"
        removed+=("$path")
    fi
done
if [[ -d $exec_dir && ! -L $exec_dir ]]; then
    if rmdir -- "$exec_dir" 2>/dev/null; then
        removed+=("$exec_dir")
    else
        printf '未删除目录（非空或不可移除，保留原样）：%s\n' "$exec_dir" >&2
    fi
fi

systemctl_call daemon-reload

if (( remove_account )); then
    if ! getent passwd bee >/dev/null; then
        printf 'bee 账户不存在，跳过账户删除。\n'
    else
        for tool in userdel groupdel; do
            command -v "$tool" >/dev/null || fail "缺少命令：$tool"
        done
        blockers=()
        if [[ -e $state_dir ]] && dir_has_entries "$state_dir"; then
            blockers+=("持久状态目录非空：$state_dir")
        fi
        if [[ -e $config_dir ]] && dir_has_entries "$config_dir"; then
            blockers+=("配置目录仍有文件：$config_dir")
        fi
        for dir in "${run_dirs[@]}"; do
            if [[ -e $dir || -L $dir ]]; then
                blockers+=("运行目录仍存在：$dir")
            fi
        done
        if (( ${#blockers[@]} )); then
            {
                printf '卸载 Bee：拒绝删除 bee 账户，下列内容仍然存在：\n'
                printf '  %s\n' "${blockers[@]}"
                printf '请先自行处理身份、配置和残留运行目录；本次只移除了运行设施。\n'
            } >&2
            exit 1
        fi
        # sysusers.d 的 r 行只声明 UID 分配范围，不能删账户，所以这里用 userdel/groupdel。
        userdel bee || fail '删除 bee 账户失败（可能仍有进程或残留文件引用它）。'
        if getent group bee >/dev/null; then
            groupdel bee || fail '删除 bee 组失败（可能仍被其他账户用作主组）。'
        fi
        getent passwd bee >/dev/null && fail 'bee 账户仍然存在，删除未生效。'
        account_removed=1
        printf '已删除 bee 账户与 bee 组。\n'
    fi
fi

printf '已卸载 Bee 运行设施。\n'
if (( ${#removed[@]} )); then
    printf '已移除：\n'
    printf '  %s\n' "${removed[@]}"
else
    printf '没有需要移除的单元、二进制或包装脚本（此前已卸载）。\n'
fi
printf '保留的持久状态：%s（身份、member.sequence、.auth、service/service.state、service/service.sequence、service/guest.budget、discovery.secret、discovery.seeds、.first-start）\n' "$state_dir"
printf '保留的配置：%s（host.toml、member.toml 等全部文件）\n' "$config_dir"
if getent passwd bee >/dev/null; then
    printf 'bee 账户与组：保留（本次未删除）。\n'
elif (( account_removed )); then
    printf 'bee 账户与组：已删除。\n'
else
    printf 'bee 账户与组：本机不存在该账户。\n'
fi
printf '下一步：卸载不删除身份与持久状态，重新安装后可直接沿用。若确要重建，请自行备份或显式清理 %s 与 %s，本脚本不提供删除状态的选项。\n' "$state_dir" "$config_dir"
