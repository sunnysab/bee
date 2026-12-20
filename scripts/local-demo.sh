#!/usr/bin/env bash
# 在本机回环地址运行两个独立成员，只检查认证路径。
set -euo pipefail
umask 077

if [[ $# != 1 || ! -x $1 || -d $1 ]]; then
  echo "用法：$0 /绝对或相对路径/bee" >&2
  exit 2
fi
BEE=$(realpath "$1")
LAB=$(realpath "$(mktemp -d "${TMPDIR:-/tmp}/bee-demo.XXXXXX")")
A_PID= B_PID=
cleanup() {
  local result=$?
  trap - EXIT INT TERM
  if (( result != 0 )); then
    echo "演示失败，日志和材料保留在 $LAB" >&2
    for log in "$LAB/a/log" "$LAB/b/log"; do
      if [[ -f $log ]]; then
        echo "--- $log ---" >&2
        cat "$log" >&2
      fi
    done
  fi
  # 只向自己的子进程请求停机。失败时仍要处理另一端，并向调用方返回失败。
  for entry in "a:$A_PID" "b:$B_PID"; do
    member=${entry%%:*}; pid=${entry#*:}
    [[ -n $pid ]] || continue
    if kill -0 "$pid" 2>/dev/null &&
       ! timeout 5 "$BEE" member stop --socket "$LAB/$member/member.sock" >/dev/null; then
      echo "成员 $member 未确认停止，请检查 $LAB/$member/log" >&2
      kill "$pid" 2>/dev/null || true
      if (( result == 0 )); then result=1; fi
    fi
  done
  for pid in "$A_PID" "$B_PID"; do
    [[ -n $pid ]] || continue
    if ! timeout 6 tail --pid="$pid" -s 0.1 -f /dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      if (( result == 0 )); then result=1; fi
    fi
    if ! wait "$pid" && (( result == 0 )); then result=1; fi
  done
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -m 700 "$LAB/a" "$LAB/b"
"$BEE" network create --name demo --cidr 172.29.0.0/24 "$LAB/net"
A_ID=$("$BEE" identity create --json "$LAB/a/identity")
B_ID=$("$BEE" identity create --json "$LAB/b/identity")
json_field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
A_PUBLIC=$(json_field public <<<"$A_ID")
B_PUBLIC=$(json_field public <<<"$B_ID")
A_NODE=$(json_field node <<<"$A_ID")
B_NODE=$(json_field node <<<"$B_ID")
"$BEE" network member add --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a"
"$BEE" network member add --network "$LAB/net" --public "$B_PUBLIC" --out "$LAB/pkg-b"
"$BEE" network member refresh --network "$LAB/net" --public "$A_PUBLIC" --out "$LAB/pkg-a-current"
"$BEE" member join --package "$LAB/pkg-a-current" --bind 127.0.0.1:51820 \
  --bootstrap "$LAB/pkg-b/member.tckt" 127.0.0.1:51821 --local-socket "$LAB/a"
"$BEE" member join --package "$LAB/pkg-b" --bind 127.0.0.1:51821 \
  --bootstrap "$LAB/pkg-a-current/member.tckt" 127.0.0.1:51820 --local-socket "$LAB/b"
"$BEE" member run --mode userspace "$LAB/a" >"$LAB/a/log" 2>&1 & A_PID=$!
"$BEE" member run --mode userspace "$LAB/b" >"$LAB/b/log" 2>&1 & B_PID=$!

has_path() {
  local member=$1 peer=$2
  timeout 3 "$BEE" member show --socket "$LAB/$member/member.sock" --json 2>/dev/null |
    python3 -c 'import json,sys
try:
    data = json.load(sys.stdin)
    rows = data["diagnostics"]["reachable"]
    ok = any(row["peer"] == sys.argv[1] and row["active_paths"] > 0 for row in rows)
except (ValueError, KeyError, TypeError):
    ok = False
sys.exit(0 if ok else 1)' "$peer"
}

# 每次同时检查两端对指定对端的活动路径，而非仅等待 socket 出现。
deadline=$((SECONDS + 60))
while :; do
  if ! kill -0 "$A_PID" 2>/dev/null || ! kill -0 "$B_PID" 2>/dev/null; then
    echo '成员提前退出。' >&2
    exit 1
  fi
  if has_path a "$B_NODE" && has_path b "$A_NODE"; then
    break
  fi
  if (( SECONDS >= deadline )); then
    echo '等待双方认证路径超时。' >&2
    exit 1
  fi
  sleep 1
done
printf '\n双方到指定对端均有活动路径：\n'
"$BEE" member show --socket "$LAB/a/member.sock"
"$BEE" member show --socket "$LAB/b/member.sock"
echo 'userspace 不投送业务 IP；本演示未验证应用往返。'
echo "停止成员；私有试用材料保留在 $LAB，请在不再需要时删除。"
