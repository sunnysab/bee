#!/usr/bin/env bash

# DEPRECATED - do not use for measurements.
# This netfilter lab cannot separate the MAPPING and FILTERING axes (delivering
# an inbound packet to the client IS the filtering decision), and any raw-table
# conntrack match creates state that perturbs SNAT port selection. It produced
# the false result "EIM+EDF cannot punch". Use harness/usernat-lab.sh instead.
# See data/NAT-LAB-CALIBRATION.md (final section).
# Run one calibrated NAT profile end-to-end and report whether punching succeeded.
set -uo pipefail
cd "$(dirname "$0")/.."
W=$(pwd)
RUN="nl$(date +%H%M%S)"
M="${MAPPING:-EIM}"; F="${FILTERING:-EIF}"; T="${MAPPING_TTL:-none}"
echo "### profile MAPPING=$M FILTERING=$F TTL=$T  (run=$RUN)"

sudo MAPPING="$M" FILTERING="$F" MAPPING_TTL="$T" ./harness/nat-lab.sh up >/dev/null 2>&1
sudo ip netns exec nlpub ip addr add 192.168.170.11/24 dev nlpub0 2>/dev/null || true
sudo ip netns exec nlpub ip addr add 192.168.170.12/24 dev nlpub0 2>/dev/null || true

sudo systemd-run --unit=${RUN}-probe --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/probe-node.py" 0.0.0.0:3478 0.0.0.0:9999 \
  192.168.170.11:9999 192.168.170.12:9999
sudo systemd-run --unit=${RUN}-rend --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/rendezvous.py" 0.0.0.0:8080
sleep 2

echo "-- self-check A (must match the label) --"
sudo ip netns exec nlA python3 "$W/harness/nat-selfcheck.py" \
  --stun 192.168.170.10:3478 --pub 192.168.170.10:9999 \
  --extra-dst 192.168.170.11:3478 \
  --alt-src 192.168.170.11:9999 192.168.170.12:9999 2>/dev/null \
  | grep -E '"verdict"' | tr -d '\n' | sed 's/  */ /g'; echo

sudo systemd-run --unit=${RUN}-a --collect --quiet --property=Type=simple \
  ip netns exec nlA python3 "$W/harness/punch-runner.py" --side A \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 25
sudo systemd-run --unit=${RUN}-b --collect --quiet --property=Type=simple \
  ip netns exec nlB python3 "$W/harness/punch-runner.py" --side B \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 25

sleep 32
echo "-- result --"
for s in a b; do
  r=$(sudo journalctl -u ${RUN}-$s --no-pager -o cat 2>/dev/null | grep -E 'SUCCESS|FAILED|never' | tail -1)
  printf "  %s: %s\n" "$s" "${r:-<no output>}"
done
sudo systemctl stop ${RUN}-probe ${RUN}-rend ${RUN}-a ${RUN}-b 2>/dev/null || true
sudo systemctl reset-failed ${RUN}-probe ${RUN}-rend ${RUN}-a ${RUN}-b 2>/dev/null || true
