#!/usr/bin/env bash
# Full MAPPING x FILTERING matrix on the faithful userspace NAT.
# Each cell: rebuild topology, run a simultaneous punch, record both sides.
set -uo pipefail
cd /home/sunnysab/Code/bee/mesh-lab
OUT=${1:-data/matrix-usernat.json}
echo '[' > "$OUT"
first=1
for M in EIM ADM EDM; do
  for F in EIF ADF EDF; do
    echo "=== $M / $F ===" >&2
    sudo ./harness/usernat-lab.sh down >/dev/null 2>&1
    for u in un-probe un-rend; do sudo systemctl stop $u 2>/dev/null; done
    sudo systemctl reset-failed 2>/dev/null
    for pid in $(sudo ip netns exec nlpub ps aux 2>/dev/null | grep -E 'rendezvous\.py|probe-node\.py' | grep -v grep | awk '{print $2}'); do sudo kill -9 $pid 2>/dev/null; done
    sleep 1
    TAG="${M}-${F}"
    sudo MAPPING=$M FILTERING=$F SUFFIX="-${TAG}" ./harness/usernat-lab.sh up >/dev/null 2>&1
    sudo systemd-run --unit=un-probe --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 $PWD/harness/probe-node.py \
      192.168.170.10:3478,192.168.170.10:3479,192.168.170.11:3478,192.168.170.11:3479 \
      0.0.0.0:9999
    sudo systemd-run --unit=un-rend --collect --quiet --property=Type=simple \
      ip netns exec nlpub python3 $PWD/harness/rendezvous.py 0.0.0.0:8080
    sleep 1.5
    # refuse to measure a cell whose NAT does not implement the requested axis
    if ! sudo ip netns exec nlA python3 $PWD/harness/axis-selfcheck.py --expect "$M" >/dev/null 2>&1; then
      echo "  !! AXIS MISMATCH for $M/$F - refusing to record" >&2
    fi
    RID="mx$(date +%s%N | tail -c 8)"
    BAR=$(python3 -c "import time;print(time.time()+4)")
    sudo systemd-run --unit=${RID}-a --collect --quiet --property=Type=simple \
      ip netns exec nlA python3 $PWD/harness/punch-nonce.py --side A --run $RID \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 8 --barrier $BAR
    sudo systemd-run --unit=${RID}-b --collect --quiet --property=Type=simple \
      ip netns exec nlB python3 $PWD/harness/punch-nonce.py --side B --run $RID \
      --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 8 --barrier $BAR
    sleep 16
    A=$(sudo journalctl -u ${RID}-a --no-pager -o cat 2>/dev/null | grep -oE 'verified_received=[0-9]+' | cut -d= -f2)
    Bv=$(sudo journalctl -u ${RID}-b --no-pager -o cat 2>/dev/null | grep -oE 'verified_received=[0-9]+' | cut -d= -f2)
    AM=$(sudo journalctl -u ${RID}-a --no-pager -o cat 2>/dev/null | grep -oE 'mapped=[0-9.]+:[0-9]+' | head -1)
    BM=$(sudo journalctl -u ${RID}-b --no-pager -o cat 2>/dev/null | grep -oE 'mapped=[0-9.]+:[0-9]+' | head -1)
    # per-cell counts: scope the journal query to this cell only, otherwise the
    # unit name is reused across cells and the counters accumulate.
    PNAT=$(sudo journalctl -u nlA-nat-${TAG} --no-pager -o cat 2>/dev/null | grep -c 'PASS inbound')
    DROP=$(sudo journalctl -u nlA-nat-${TAG} --no-pager -o cat 2>/dev/null | grep -c 'DROP inbound')
    ok=false; [ "${A:-0}" -gt 0 ] && [ "${Bv:-0}" -gt 0 ] && ok=true
    [ $first -eq 1 ] || echo ',' >> "$OUT"
    first=0
    printf '{"mapping":"%s","filtering":"%s","a_verified":%s,"b_verified":%s,"a_mapped":"%s","b_mapped":"%s","a_pass":%s,"a_drop":%s,"punch_ok":%s}' \
      "$M" "$F" "${A:-0}" "${Bv:-0}" "$AM" "$BM" "$PNAT" "$DROP" "$ok" >> "$OUT"
    echo "  -> a=${A:-0} b=${Bv:-0} pass=$PNAT drop=$DROP ok=$ok" >&2
    sleep 0.5
  done
done
echo '' >> "$OUT"
echo ']' >> "$OUT"
echo "wrote $OUT" >&2
