#!/usr/bin/env bash
# Full MAPPING x FILTERING matrix on the faithful userspace NAT.
# Each cell: rebuild topology, run a simultaneous punch, record both sides.
set -euo pipefail
cd -- "$(dirname -- "$0")/../.."
HARNESS="$PWD/scripts/harness"
OUT=${1:-data/matrix-usernat.json}
[[ $# -gt 0 ]] || mkdir -p data
tmp=$(mktemp -- "$OUT.XXXXXXXX")
RID=

cleanup_cell() {
  if [[ -n "$RID" ]]; then
    sudo systemctl stop "${RID}-a" "${RID}-b" 2>/dev/null || true
  fi
  sudo systemctl stop un-probe un-rend 2>/dev/null || true
  sudo "$HARNESS/usernat-lab.sh" down >/dev/null 2>&1
}
trap 'cleanup_cell || :; rm -f -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo '[' > "$tmp"
first=1
for M in EIM ADM EDM; do
  for F in EIF ADF EDF; do
    echo "=== $M / $F ===" >&2
    cleanup_cell
    sleep 1
    RID="mx$(date +%s%N)"
    sudo MAPPING="$M" FILTERING="$F" SUFFIX="-${RID}" "$HARNESS/usernat-lab.sh" up >/dev/null
    sudo systemd-run --unit=un-probe --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 "$HARNESS/probe-node.py" \
      192.168.170.10:3478,192.168.170.10:3479,192.168.170.11:3478,192.168.170.11:3479 \
      0.0.0.0:9999
    sudo systemd-run --unit=un-rend --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 "$HARNESS/rendezvous.py" 0.0.0.0:8080
    sleep 1.5
    # refuse to measure a cell whose NAT does not implement the requested axis
    if ! sudo ip netns exec nlA python3 "$HARNESS/axis-selfcheck.py" --expect "$M" >/dev/null 2>&1; then
      echo "  !! AXIS MISMATCH for $M/$F - refusing to record" >&2
      exit 1
    fi
    BAR=$(python3 -c "import time;print(time.time()+4)")
    sudo systemd-run --unit=${RID}-a --collect --quiet --property=Type=simple \
      ip netns exec nlA python3 "$HARNESS/punch-nonce.py" --side A --run $RID \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 8 --barrier $BAR
    sudo systemd-run --unit=${RID}-b --collect --quiet --property=Type=simple \
      ip netns exec nlB python3 "$HARNESS/punch-nonce.py" --side B --run $RID \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 8 --barrier $BAR
    sleep 16
    Aj=$(sudo journalctl -u "${RID}-a" --no-pager -o cat)
    Bj=$(sudo journalctl -u "${RID}-b" --no-pager -o cat)
    A=$(awk '/^\[A\] verified_received=[0-9]+ connected=/ {split($2, n, "="); count=n[2]} END {print count+0}' <<< "$Aj")
    Bv=$(awk '/^\[B\] verified_received=[0-9]+ connected=/ {split($2, n, "="); count=n[2]} END {print count+0}' <<< "$Bj")
    AM=$(awk 'match($0, /mapped=[0-9.]+:[0-9]+/) {print substr($0, RSTART, RLENGTH); exit}' <<< "$Aj")
    BM=$(awk 'match($0, /mapped=[0-9.]+:[0-9]+/) {print substr($0, RSTART, RLENGTH); exit}' <<< "$Bj")
    # Zero matches are a legitimate count; an unreadable journal aborts instead.
    NATJ=$(sudo journalctl -u "nlA-nat-${RID}" --no-pager -o cat)
    read -r PNAT DROP < <(awk '/PASS inbound/ {pass++} /DROP inbound/ {drop++} END {print pass+0, drop+0}' <<< "$NATJ")
    ok=false
    if (( A > 0 && Bv > 0 )); then ok=true; fi
    [ $first -eq 1 ] || echo ',' >> "$tmp"
    first=0
    printf '{"mapping":"%s","filtering":"%s","a_verified":%s,"b_verified":%s,"a_mapped":"%s","b_mapped":"%s","a_pass":%s,"a_drop":%s,"punch_ok":%s}' \
      "$M" "$F" "$A" "$Bv" "$AM" "$BM" "$PNAT" "$DROP" "$ok" >> "$tmp"
    echo "  -> a=$A b=$Bv pass=$PNAT drop=$DROP ok=$ok" >&2
    sleep 0.5
  done
done
printf '\n]\n' >> "$tmp"
cleanup_cell
mv -f -- "$tmp" "$OUT"
trap - EXIT
echo "wrote $OUT" >&2
