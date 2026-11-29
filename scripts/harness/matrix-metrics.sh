#!/usr/bin/env bash
# MAPPING x FILTERING matrix with separated metrics (establishment / survival / gap).
set -uo pipefail
cd /home/sunnysab/Code/bee/mesh-lab
OUT=${1:-data/matrix-metrics.json}
echo '[' > "$OUT"; first=1
for M in EIM ADM EDM; do
  for F in EIF ADF EDF; do
    TAG="${M}-${F}"
    echo "=== $TAG ===" >&2
    sudo ./harness/usernat-lab.sh down >/dev/null 2>&1
    for u in mm-probe mm-rend; do sudo systemctl stop $u 2>/dev/null; done
    sudo systemctl reset-failed 2>/dev/null
    for pid in $(sudo ip netns exec nlpub ps aux 2>/dev/null | grep -E 'rendezvous\.py|probe-node\.py' | grep -v grep | awk '{print $2}'); do sudo kill -9 $pid 2>/dev/null; done
    sleep 1
    sudo MAPPING=$M FILTERING=$F ALLOC="${ALLOC:-random}" ./harness/usernat-lab.sh up >/dev/null 2>&1
    sudo systemd-run --unit=mm-probe --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 $PWD/harness/probe-node.py \
      192.168.170.10:3478,192.168.170.10:3479,192.168.170.11:3478,192.168.170.11:3479 0.0.0.0:9999
    sudo systemd-run --unit=mm-rend --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 $PWD/harness/rendezvous.py 0.0.0.0:8080
    sleep 1.5
    if ! sudo ip netns exec nlA python3 $PWD/harness/axis-selfcheck.py --expect "$M" >/dev/null 2>&1; then
      echo "  !! AXIS MISMATCH $TAG" >&2
    fi
    RID="mm$(date +%s%N | tail -c 8)"
    BAR=$(python3 -c "import time;print(time.time()+4)")
    sudo systemd-run --unit=${RID}-a --collect --quiet --property=Type=simple \
      ip netns exec nlA python3 $PWD/harness/punch-metrics.py --side A --run $RID --self-ip 192.168.170.2 \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --barrier $BAR --duration 10
    sudo systemd-run --unit=${RID}-b --collect --quiet --property=Type=simple \
      ip netns exec nlB python3 $PWD/harness/punch-metrics.py --side B --run $RID --self-ip 192.168.170.3 \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --barrier $BAR --duration 10
    sleep 18
    AJ=$(sudo journalctl -u ${RID}-a --no-pager -o cat 2>/dev/null | grep -oE '\{.*\}' | tail -1)
    BJ=$(sudo journalctl -u ${RID}-b --no-pager -o cat 2>/dev/null | grep -oE '\{.*\}' | tail -1)
    [ $first -eq 1 ] || echo ',' >> "$OUT"; first=0
    printf '{"mapping":"%s","filtering":"%s","a":%s,"b":%s}\n' "$M" "$F" "${AJ:-null}" "${BJ:-null}" >> "$OUT"
    echo "  a=${AJ:-null}" >&2
    echo "  b=${BJ:-null}" >&2
    sleep 0.5
  done
done
echo ']' >> "$OUT"
echo "wrote $OUT" >&2
