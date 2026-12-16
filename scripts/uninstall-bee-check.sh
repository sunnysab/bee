#!/bin/bash
# 在临时安装根里验证 scripts/uninstall-bee.sh 的语义，不接触宿主单元、状态或账户。
# 只用 BEE_UNIT_DIR/BEE_EXEC_DIR/BEE_BIN_DIR/BEE_STATE_DIR/BEE_CONFIG_DIR/BEE_RUN_DIRS/BEE_SYSTEMCTL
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
bin_dir=$root/local-bin
tmpfiles_dir=$root/tmpfiles
state_dir=$root/state
config_dir=$root/config
run_dirs=$root/run-bee\ $root/run-bee-host
log=$root/systemctl.log

mkdir -p -- "$unit_dir" "$state_dir/service" "$config_dir" "$root/bin" "$bin_dir" "$tmpfiles_dir"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\nexit 0\n' "$log" > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"

for unit in bee@.service bee.service bee-host.socket bee-host@.service unrelated.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
printf 'd /run/bee 0755 bee bee -\n' > "$tmpfiles_dir/bee-cli.conf"
chmod 0644 -- "$tmpfiles_dir/bee-cli.conf"
printf 'state:member.sequence\n' > "$state_dir/member.sequence"
printf 'state:auth\n' > "$state_dir/.auth"
printf 'state:service.state\n' > "$state_dir/service/service.state"
printf 'state:service.sequence\n' > "$state_dir/service/service.sequence"
printf 'state:guest.budget\n' > "$state_dir/service/guest.budget"
printf 'state:discovery.secret\n' > "$state_dir/discovery.secret"
printf 'state:discovery.seeds\n' > "$state_dir/discovery.seeds"
printf 'node = "host"\n' > "$config_dir/host.toml"
printf 'member = "x"\n' > "$config_dir/member.toml"
chmod 0600 -- "$state_dir/member.sequence" "$state_dir/.auth" \
    "$state_dir/service/service.state" "$state_dir/service/service.sequence" "$state_dir/service/guest.budget" \
    "$state_dir/discovery.secret" "$state_dir/discovery.seeds"

make_binary() {
    mkdir -p -- "$exec_dir"
    printf '#!/bin/sh\nexit 0\n' > "$exec_dir/bee"
    chmod 0755 -- "$exec_dir/bee"
}
make_binary

# 安装脚本发布的包装脚本内容固定，卸载只按类型、属主与权限处理它。
make_wrapper() {
    printf '#!/bin/sh\nexec /usr/local/libexec/bee/bee "$@"\n' > "$bin_dir/bee"
    chmod 0755 -- "$bin_dir/bee"
}
make_wrapper

make_previous() {
    printf 'old\n' > "$exec_dir/bee.previous"
    chmod 0755 -- "$exec_dir/bee.previous"
    local unit
    for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
        printf '[Unit]\nDescription=old %s\n' "$unit" > "$unit_dir/$unit.previous"
        chmod 0644 -- "$unit_dir/$unit.previous"
    done
    printf 'old tmpfiles\n' > "$tmpfiles_dir/bee-cli.conf.previous"
    chmod 0644 -- "$tmpfiles_dir/bee-cli.conf.previous"
}

state_files=(member.sequence .auth service/service.state service/service.sequence service/guest.budget discovery.secret discovery.seeds)
snapshot() {
    local f
    for f in "${state_files[@]}"; do
        sha256sum -- "$state_dir/$f"
    done
    sha256sum -- "$config_dir/host.toml" "$config_dir/member.toml"
}
before=$(snapshot)

run_uninstall() {
    local out=$root/out.$1
    shift
    BEE_UNIT_DIR=$unit_dir BEE_EXEC_DIR=$exec_dir BEE_BIN_DIR=$bin_dir BEE_STATE_DIR=$state_dir \
        BEE_CONFIG_DIR=$config_dir BEE_RUN_DIRS=$run_dirs BEE_SYSTEMCTL=$root/bin/systemctl BEE_TMPFILES_DIR=$tmpfiles_dir \
        bash "$uninstall" "$@" >"$out" 2>&1
}

expect_failure() {
    local label=$1 out=$root/out.fail.$RANDOM
    shift
    if BEE_UNIT_DIR=$unit_dir BEE_EXEC_DIR=$exec_dir BEE_BIN_DIR=$bin_dir BEE_STATE_DIR=$state_dir \
        BEE_CONFIG_DIR=$config_dir BEE_RUN_DIRS=$run_dirs BEE_SYSTEMCTL=$root/bin/systemctl BEE_TMPFILES_DIR=$tmpfiles_dir \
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
[[ ! -e $tmpfiles_dir/bee-cli.conf ]] || fail 'tmpfiles 配置未删除'
cat -- "$root/out.first"
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    [[ ! -e $unit_dir/$unit ]] || fail "单元未删除：$unit_dir/$unit"
done
[[ ! -e $exec_dir/bee ]] || fail "bee 未删除：$exec_dir/bee"
[[ ! -e $bin_dir/bee ]] || fail "包装脚本未删除：$bin_dir/bee"
[[ -f $unit_dir/unrelated.service ]] || fail '无关单元被删除：unrelated.service'
[[ ! -d $exec_dir ]] || fail "空执行目录未删除：$exec_dir"
# 2. 状态与配置原样保留
for f in "${state_files[@]}"; do
    [[ -f $state_dir/$f ]] || fail "持久状态文件被删除：$state_dir/$f"
done
for f in host.toml member.toml; do
    [[ -f $config_dir/$f ]] || fail "配置文件被删除：$config_dir/$f"
done
[[ $(snapshot) == "$before" ]] || fail '持久状态或配置的字节发生变化。'
# 4. 替身 systemctl 收到预期调用
grep -Fxq 'disable --now bee.service' "$log" || fail '未调用 disable --now bee.service。'
grep -Fxq 'disable --now bee-host.socket' "$log" || fail '未调用 disable --now bee-host.socket。'
grep -Fxq 'daemon-reload' "$log" || fail '未调用 daemon-reload。'

# 5. 幂等
run_uninstall second || { cat -- "$root/out.second" >&2; fail '第二次卸载返回非零。'; }

# 6. bee 为符号链接时拒绝，且链接保留
mkdir -p -- "$exec_dir"
ln -s -- /etc/passwd "$exec_dir/bee"
expect_failure 'bee 是符号链接'
[[ -L $exec_dir/bee ]] || fail '拒绝后符号链接被删除。'
rm -f -- "$exec_dir/bee"

# 7. 单元权限不符时拒绝，且文件保留
make_binary
make_wrapper
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
chmod 0666 -- "$unit_dir/bee.service"
expect_failure 'bee.service 权限为 0666'
[[ -f $unit_dir/bee.service ]] || fail '拒绝后单元文件被删除。'
[[ -f $unit_dir/bee-host.socket ]] || fail '拒绝后提前删除了其他单元。'
[[ -x $exec_dir/bee && ! -L $exec_dir/bee ]] || fail '拒绝后提前删除了 bee。'
[[ -x $bin_dir/bee && ! -L $bin_dir/bee ]] || fail '拒绝后提前删除了包装脚本。'
chmod 0644 -- "$unit_dir/bee.service"

# 8. 包装脚本类型或权限不符时拒绝，且文件保留
chmod 0777 -- "$bin_dir/bee"
expect_failure '包装脚本权限为 0777'
[[ -f $bin_dir/bee ]] || fail '拒绝后包装脚本被删除。'
[[ -x $exec_dir/bee ]] || fail '拒绝包装脚本时提前删除了 bee。'
rm -f -- "$bin_dir/bee"
ln -s -- /etc/passwd "$bin_dir/bee"
expect_failure '包装脚本是符号链接'
[[ -L $bin_dir/bee ]] || fail '拒绝后包装脚本的符号链接被删除。'
rm -f -- "$bin_dir/bee"
[[ $(snapshot) == "$before" ]] || fail '拒绝包装脚本时改动了持久状态或配置。'

# 9. 升级备份（bee.previous 与三个单元 .previous）随运行设施一并移除
make_binary
make_wrapper
make_previous
# 无害的额外文件，验证卸载只删安装脚本写入的文件。
printf '#!/bin/sh\nexit 0\n' > "$bin_dir/unrelated"
chmod 0755 -- "$bin_dir/unrelated"
run_uninstall previous || { cat -- "$root/out.previous" >&2; fail '删除升级备份时卸载返回非零。'; }
cat -- "$root/out.previous"
[[ ! -e $exec_dir/bee.previous ]] || fail "升级备份未删除：$exec_dir/bee.previous"
[[ ! -e $tmpfiles_dir/bee-cli.conf.previous ]] || fail 'tmpfiles 升级备份未删除'
[[ ! -e $bin_dir/bee ]] || fail "包装脚本未删除：$bin_dir/bee"
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    [[ ! -e $unit_dir/$unit.previous ]] || fail "升级备份未删除：$unit_dir/$unit.previous"
done
[[ ! -e $exec_dir ]] || fail "清空升级备份后执行目录未删除：$exec_dir"
[[ -f $bin_dir/unrelated ]] || fail '无关文件被删除：unrelated'
[[ $(snapshot) == "$before" ]] || fail '删除升级备份时改动了持久状态或配置。'

# 10. bee.previous 权限不符时拒绝，且不删除备份
make_binary
make_wrapper
make_previous
chmod 0644 -- "$exec_dir/bee.previous"
expect_failure 'bee.previous 权限为 0644'
[[ -f $exec_dir/bee.previous ]] || fail '拒绝后备份被删除。'
[[ -x $exec_dir/bee ]] || fail '拒绝后 bee 被删除。'
chmod 0755 -- "$exec_dir/bee.previous"

# 11. 单元 .previous 权限不符时拒绝
chmod 0600 -- "$unit_dir/bee-host.socket.previous"
expect_failure '单元 bee-host.socket.previous 权限为 0600'
[[ -f $unit_dir/bee-host.socket.previous ]] || fail '拒绝后单元备份被删除。'
[[ -x $exec_dir/bee ]] || fail '拒绝单元备份时删除了 bee。'
chmod 0644 -- "$unit_dir/bee-host.socket.previous"
chmod 0600 -- "$tmpfiles_dir/bee-cli.conf.previous"
expect_failure 'tmpfiles 升级备份权限为 0600'
[[ -f $tmpfiles_dir/bee-cli.conf.previous && -x $exec_dir/bee ]] || fail '拒绝 tmpfiles 备份时删除了文件。'
chmod 0644 -- "$tmpfiles_dir/bee-cli.conf.previous"
rm -f -- "$unit_dir"/*.previous "$exec_dir"/bee.previous "$tmpfiles_dir"/bee-cli.conf.previous

# 12. systemd 不可用时（容器）直接移除单元而不失败
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
make_binary
make_wrapper
printf '#!/bin/sh\nprintf "System has not been booted with systemd as init system (PID 1).\\n" >&2\nexit 1\n' \
    > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"
run_uninstall nosystemd || { cat -- "$root/out.nosystemd" >&2; fail '未检出 systemd 时应成功。'; }
cat -- "$root/out.nosystemd"
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    [[ ! -e $unit_dir/$unit ]] || fail "systemd 不可用时单元未删除：$unit_dir/$unit"
done
[[ ! -e $exec_dir/bee ]] || fail 'systemd 不可用时 bee 未删除。'
[[ ! -e $bin_dir/bee ]] || fail 'systemd 不可用时包装脚本未删除。'
[[ $(snapshot) == "$before" ]] || fail 'systemd 不可用路径改动了持久状态或配置。'

# 13. --remove-account 在持久内容仍存在时拒绝；没有 bee 账户时该分支不适用，跳过并说明。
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

# 14. systemctl 其他失败必须报错退出，且不动文件
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$unit_dir/$unit"
    chmod 0644 -- "$unit_dir/$unit"
done
make_binary
make_wrapper
make_previous
printf '#!/bin/sh\nprintf "Failed to connect to bus: Permission denied\\n" >&2\nexit 1\n' \
    > "$root/bin/systemctl"
chmod 0755 -- "$root/bin/systemctl"
expect_failure 'systemctl 非 systemd 未启动的失败'
for unit in bee@.service bee.service bee-host.socket bee-host@.service; do
    [[ -f $unit_dir/$unit ]] || fail "systemctl 失败后单元被删除：$unit_dir/$unit"
    [[ -f $unit_dir/$unit.previous ]] || fail "systemctl 失败后单元备份被删除：$unit_dir/$unit.previous"
done
[[ -x $exec_dir/bee ]] || fail 'systemctl 失败后 bee 被删除。'
[[ -x $exec_dir/bee.previous ]] || fail 'systemctl 失败后 bee.previous 被删除。'
[[ -f $bin_dir/bee ]] || fail 'systemctl 失败后包装脚本被删除。'
[[ $(snapshot) == "$before" ]] || fail 'systemctl 失败时改动了持久状态或配置。'

printf 'PASS_UNINSTALL_KEEPS_STATE\n'
