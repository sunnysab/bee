#!/usr/bin/env bash

# DEPRECATED - do not use for measurements.
# This netfilter lab cannot separate the MAPPING and FILTERING axes (delivering
# an inbound packet to the client IS the filtering decision), and any raw-table
# conntrack match creates state that perturbs SNAT port selection. It produced
# the false result "EIM+EDF cannot punch". Use harness/usernat-lab.sh instead.
# See data/NAT-LAB-CALIBRATION.md (final section).
# One instrumented brand: topology assumed up. Starts services, self-checks,
# runs the punch, and dumps conntrack BEFORE tearing anything down.
set -uo pipefail
cd "$(dirname "$0")/.."; W=$(pwd)
R="nl$(date +%H%M%S)"
echo "### MAPPING=${MAPPING:-?} FILTERING=${FILTERING:-?} run=$R"

sudo systemd-run --unit=$R-probe --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/probe-node.py" 0.0.0.0:3478 0.0.0.0:9999
sudo systemd-run --unit=$R-rend --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/rendezvous.py" 0.0.0.0:8080
sleep 3
echo -n "self-check: "
sudo ip netns exec nlA python3 "$W/harness/nat-selfcheck.py" \
  --stun 192.168.170.10:3478 --pub 192.168.170.10:9999 2>/dev/null \
  | grep '"verdict"' | tr -d '\n' | sed 's/  */ /g'; echo

sudo ip netns exec nlna conntrack -F 2>/dev/null
sudo ip netns exec nlnb conntrack -F 2>/dev/null

sudo systemd-run --unit=$R-a --collect --quiet --property=Type=simple \
  ip netns exec nlA python3 "$W/harness/punch-runner.py" --side A \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 20
sudo systemd-run --unit=$R-b --collect --quiet --property=Type=simple \
  ip netns exec nlB python3 "$W/harness/punch-runner.py" --side B \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 20
sleep 26

echo "-- punch result --"
for s in a b; do
  r=$(sudo journalctl -u $R-$s --no-pager -o cat 2>/dev/null | grep -E 'SUCCESS|FAILED|never|mapped|target' | tail -3 | tr '\n' ' | ')
  printf "  %s: %s\n" "$s" "$r"
done
echo "-- natA conntrack (A-side view) --"
sudo ip netns exec nlna conntrack -L 2>/dev/null | grep '192.168.170.3' | head -4
echo "-- natB conntrack (B-side view) --"
sudo ip netns exec nlnb conntrack -L 2>/dev/null | grep '192.168.170.2' | head -4
# keep units running for follow-up; caller stops them
