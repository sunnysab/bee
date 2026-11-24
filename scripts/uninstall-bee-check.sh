#!/bin/bash
# 在临时安装根里验证 scripts/uninstall-bee.sh 的语义，不接触宿主单元、状态或账户。
# 只用 BEE_UNIT_DIR/BEE_EXEC_DIR/BEE_STATE_DIR/BEE_CONFIG_DIR/BEE_RUN_DIRS/BEE_SYSTEMCTL
# 这几个隔离验证接缝把路径指向 mktemp -d 出来的目录，并用替身 systemctl 记录调用。
# 非 root 时尝试借用户命名空间复现 root 视角；失败则以非零退出。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

fail() {
    printf '验证卸载：%s\n' "$*" >&2
    exit 1
}

if [[ $(id -u) != 0 ]]; then
    if command -v unshare >/dev/null && unshare --user --map-root-user true 2>/dev/null; then
        exec unshare --user --map-root-user -- bash "$0" "$@"
    fi
    fail '请以 root 运行，或安装 util-linux 的 unshare 以使用隔离的用户命名空间。'
fi

script=$(realpath -ms -- "$0")
uninstall=${script%/*}/uninstall-bee.sh
[[ -f $uninstall ]] || fail "缺少被测脚本：$uninstall"

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
unit_dir=$root/units
exec_dir=$root/exec
state_dir=$root/state
config_dir=$root/config
run_dirs=$root/run-bee\ $root/run-bee-host
log=$root/systemctl.log

mkdir -p -- "$unit_dir" "$state_dir/service" "$config_dir" "$root/bin"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\nexit 0\n' "$log" > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"

for unit in bee.service bee-host.socket bee-host@.service unrelated.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
printf 'state:member.sequence\n' > "$state_dir/member.sequence"
printf 'state:auth\n' > "$state_dir/.auth"
printf 'state:m6.state\n' > "$state_dir/service/m6.state"
printf 'state:m6.sequence\n' > "$state_dir/service/m6.sequence"
printf 'state:discovery.secret\n' > "$state_dir/discovery.secret"
printf 'state:discovery.seeds\n' > "$state_dir/discovery.seeds"
printf '{"node":"host"}\n' > "$config_dir/host.json"
printf '{"member":"x"}\n' > "$config_dir/member.json"
chmod 0600 -- "$state_dir/member.sequence" "$state_dir/.auth" \
    "$state_dir/service/m6.state" "$state_dir/service/m6.sequence" \
    "$state_dir/discovery.secret" "$state_dir/discovery.seeds"

make_binary() {
    mkdir -p -- "$exec_dir"
    printf '#!/bin/sh\nexit 0\n' > "$exec_dir/mesh-lab"
    chmod 0755 -- "$exec_dir/mesh-lab"
}
make_binary

state_files=(member.sequence .auth service/m6.state service/m6.sequence discovery.secret discovery.seeds)
snapshot() {
    local f
    for f in "${state_files[@]}"; do
        sha256sum -- "$state_dir/$f"
    done
    sha256sum -- "$config_dir/host.json" "$config_dir/member.json"
}
before=$(snapshot)

run_uninstall() {
    local out=$root/out.$1
    shift
    BEE_UNIT_DIR=$unit_dir BEE_EXEC_DIR=$exec_dir BEE_STATE_DIR=$state_dir \
        BEE_CONFIG_DIR=$config_dir BEE_RUN_DIRS=$run_dirs BEE_SYSTEMCTL=$root/bin/systemctl \
        bash "$uninstall" "$@" >"$out" 2>&1
}

expect_failure() {
    local label=$1 out=$root/out.fail.$RANDOM
    shift
    if BEE_UNIT_DIR=$unit_dir BEE_EXEC_DIR=$exec_dir BEE_STATE_DIR=$state_dir \
        BEE_CONFIG_DIR=$config_dir BEE_RUN_DIRS=$run_dirs BEE_SYSTEMCTL=$root/bin/systemctl \
        bash "$uninstall" "$@" >"$out" 2>&1; then
        printf '%s\n' '--- 失败片段 ---' >&2
        cat -- "$out" >&2
        fail "$label：应当拒绝执行，但返回成功。"
    fi
    printf '已按预期拒绝：%s\n' "$label"
    printf '%s\n' '--- 拒绝输出 ---'
    cat -- "$out"
}

# 1. 首次卸载
run_uninstall first || { cat -- "$root/out.first" >&2; fail '首次卸载返回非零。'; }
cat -- "$root/out.first"
for unit in bee.service bee-host.socket bee-host@.service; do
    [[ ! -e $unit_dir/$unit ]] || fail "单元未删除：$unit_dir/$unit"
done
[[ ! -e $exec_dir/mesh-lab ]] || fail "mesh-lab 未删除：$exec_dir/mesh-lab"
[[ -f $unit_dir/unrelated.service ]] || fail '无关单元被删除：unrelated.service'
[[ ! -d $exec_dir ]] || fail "空执行目录未删除：$exec_dir"
# 2. 状态与配置原样保留
for f in "${state_files[@]}"; do
    [[ -f $state_dir/$f ]] || fail "持久状态文件被删除：$state_dir/$f"
done
for f in host.json member.json; do
    [[ -f $config_dir/$f ]] || fail "配置文件被删除：$config_dir/$f"
done
[[ $(snapshot) == "$before" ]] || fail '持久状态或配置的字节发生变化。'
# 4. 替身 systemctl 收到预期调用
grep -Fxq 'disable --now bee.service' "$log" || fail '未调用 disable --now bee.service。'
grep -Fxq 'disable --now bee-host.socket' "$log" || fail '未调用 disable --now bee-host.socket。'
grep -Fxq 'daemon-reload' "$log" || fail '未调用 daemon-reload。'

# 5. 幂等
run_uninstall second || { cat -- "$root/out.second" >&2; fail '第二次卸载返回非零。'; }

# 6. mesh-lab 为符号链接时拒绝，且链接保留
mkdir -p -- "$exec_dir"
ln -s -- /etc/passwd "$exec_dir/mesh-lab"
expect_failure 'mesh-lab 是符号链接'
[[ -L $exec_dir/mesh-lab ]] || fail '拒绝后符号链接被删除。'
rm -f -- "$exec_dir/mesh-lab"

# 7. 单元权限不符时拒绝，且文件保留
make_binary
for unit in bee.service bee-host.socket bee-host@.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
chmod 0666 -- "$unit_dir/bee.service"
expect_failure 'bee.service 权限为 0666'
[[ -f $unit_dir/bee.service ]] || fail '拒绝后单元文件被删除。'
[[ -f $unit_dir/bee-host.socket ]] || fail '拒绝后提前删除了其他单元。'
[[ -x $exec_dir/mesh-lab && ! -L $exec_dir/mesh-lab ]] || fail '拒绝后提前删除了 mesh-lab。'
chmod 0644 -- "$unit_dir/bee.service"

# 8. systemd 不可用时（容器）直接移除单元而不失败
printf '#!/bin/sh\nprintf "System has not been booted with systemd as init system (PID 1).\\n" >&2\nexit 1\n' \
    > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"
run_uninstall nosystemd || { cat -- "$root/out.nosystemd" >&2; fail '未检出 systemd 时应成功。'; }
cat -- "$root/out.nosystemd"
for unit in bee.service bee-host.socket bee-host@.service; do
    [[ ! -e $unit_dir/$unit ]] || fail "systemd 不可用时单元未删除：$unit_dir/$unit"
done
[[ ! -e $exec_dir/mesh-lab ]] || fail 'systemd 不可用时 mesh-lab 未删除。'
[[ $(snapshot) == "$before" ]] || fail 'systemd 不可用路径改动了持久状态或配置。'

# 9. --remove-account 在持久内容仍存在时拒绝；没有 bee 账户时该分支不适用，跳过并说明。
mkdir -p -- "$root/run-bee"
if getent passwd bee >/dev/null; then
    before_account=$(getent passwd bee)
    expect_failure '状态目录非空时 --remove-account' --remove-account
    [[ -d $root/run-bee ]] || fail '拒绝删除账户时改动了运行目录。'
    [[ $(snapshot) == "$before" ]] || fail '拒绝删除账户时改动了持久状态或配置。'
    [[ $(getent passwd bee) == "$before_account" ]] || fail '拒绝时仍然改动了 bee 账户。'
else
    printf '跳过 --remove-account 拒绝断言：本机没有 bee 账户（隔离根无法创建宿主账户）。\n'
fi
rmdir -- "$root/run-bee"

# 10. systemctl 其他失败必须报错退出，且不动文件
for unit in bee.service bee-host.socket bee-host@.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
make_binary
printf '#!/bin/sh\nprintf "Failed to connect to bus: Permission denied\\n" >&2\nexit 1\n' \
    > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"
expect_failure 'systemctl 非 systemd 未启动的失败'
for unit in bee.service bee-host.socket bee-host@.service; do
    [[ -f $unit_dir/$unit ]] || fail "systemctl 失败后单元被删除：$unit_dir/$unit"
done
[[ -x $exec_dir/mesh-lab ]] || fail 'systemctl 失败后 mesh-lab 被删除。'
[[ $(snapshot) == "$before" ]] || fail 'systemctl 失败时改动了持久状态或配置。'

printf 'PASS_UNINSTALL_KEEPS_STATE\n'
