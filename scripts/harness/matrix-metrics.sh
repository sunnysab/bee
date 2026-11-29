#!/usr/bin/env bash
# MAPPING x FILTERING matrix with separated metrics (establishment / survival / gap).
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
HARNESS="$PWD/scripts/harness"
OUT=${1:-data/matrix-metrics.json}
[[ $# -gt 0 ]] || mkdir -p data
tmp=$(mktemp -- "$OUT.XXXXXXXX")
RID=

cleanup_cell() {
  if [[ -n "$RID" ]]; then
    sudo systemctl stop "${RID}-a" "${RID}-b" 2>/dev/null || true
  fi
  sudo systemctl stop mm-probe mm-rend 2>/dev/null || true
  sudo "$HARNESS/usernat-lab.sh" down >/dev/null 2>&1
}
trap 'cleanup_cell || :; rm -f -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

journal_metrics() {
  sudo journalctl -u "$1" --no-pager -o cat | awk '/^\{.*\}$/ {line=$0} END {print line}' |
    python3 -c 'import json, sys; print(json.dumps(json.loads(sys.stdin.read().strip() or "null")))'
}

echo '[' > "$tmp"; first=1
for M in EIM ADM EDM; do
  for F in EIF ADF EDF; do
    TAG="${M}-${F}"
    echo "=== $TAG ===" >&2
    cleanup_cell
    sleep 1
    RID="mm$(date +%s%N)"
    sudo MAPPING="$M" FILTERING="$F" ALLOC="${ALLOC:-random}" "$HARNESS/usernat-lab.sh" up >/dev/null
    sudo systemd-run --unit=mm-probe --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 "$HARNESS/probe-node.py" \
      192.168.170.10:3478,192.168.170.10:3479,192.168.170.11:3478,192.168.170.11:3479 0.0.0.0:9999
    sudo systemd-run --unit=mm-rend --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 "$HARNESS/rendezvous.py" 0.0.0.0:8080
    sleep 1.5
    if ! sudo ip netns exec nlA python3 "$HARNESS/axis-selfcheck.py" --expect "$M" >/dev/null 2>&1; then
      echo "  !! AXIS MISMATCH $TAG - refusing to record" >&2
      exit 1
    fi
    BAR=$(python3 -c "import time;print(time.time()+4)")
    sudo systemd-run --unit=${RID}-a --collect --quiet --property=Type=simple \
      ip netns exec nlA python3 "$HARNESS/punch-metrics.py" --side A --run $RID --self-ip 192.168.170.2 \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --barrier $BAR --duration 10
    sudo systemd-run --unit=${RID}-b --collect --quiet --property=Type=simple \
      ip netns exec nlB python3 "$HARNESS/punch-metrics.py" --side B --run $RID --self-ip 192.168.170.3 \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --barrier $BAR --duration 10
    sleep 18
    # A quiet journal yields null metrics; a journal read error aborts the run.
    AJ=$(journal_metrics "${RID}-a")
    BJ=$(journal_metrics "${RID}-b")
    [ $first -eq 1 ] || echo ',' >> "$tmp"; first=0
    printf '{"mapping":"%s","filtering":"%s","a":%s,"b":%s}\n' "$M" "$F" "$AJ" "$BJ" >> "$tmp"
    echo "  a=$AJ" >&2
    echo "  b=$BJ" >&2
    sleep 0.5
  done
done
echo ']' >> "$tmp"
cleanup_cell
mv -f -- "$tmp" "$OUT"
trap - EXIT
echo "wrote $OUT" >&2
