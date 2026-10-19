#!/usr/bin/env bash

# DEPRECATED - do not use for measurements.
# This netfilter lab cannot separate the MAPPING and FILTERING axes (delivering
# an inbound packet to the client IS the filtering decision), and any raw-table
# conntrack match creates state that perturbs SNAT port selection. It produced
# the false result "EIM+EDF cannot punch". Use harness/usernat-lab.sh instead.
# See data/NAT-LAB-CALIBRATION.md (final section).
# One calibrated brand: build the topology, start probe+rendezvous, self-check, punch.
# No extra pub IPs (avoids source ambiguity). Assumes topology already 'up'.
set -uo pipefail
cd "$(dirname "$0")/.."; W=$(pwd)
RUN="nl$(date +%H%M%S)"
M="${MAPPING:-EIM}"; F="${FILTERING:-EIF}"; T="${MAPPING_TTL:-none}"
echo "### MAPPING=$M FILTERING=$F TTL=$T run=$RUN"

for u in $(systemctl list-units 'nl[0-9]*' --no-legend --plain 2>/dev/null | awk '{print $1}'); do
  sudo systemctl stop "$u" 2>/dev/null; done
sudo systemctl reset-failed 2>/dev/null; sleep 1

sudo systemd-run --unit=${RUN}-probe --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/probe-node.py" 0.0.0.0:3478 0.0.0.0:9999
sudo systemd-run --unit=${RUN}-rend --collect --quiet --property=Type=simple \
  ip netns exec nlpub python3 "$W/harness/rendezvous.py" 0.0.0.0:8080
sleep 2

echo -n "self-check: "
sudo ip netns exec nlA python3 "$W/harness/nat-selfcheck.py" \
  --stun 192.168.170.10:3478 --pub 192.168.170.10:9999 2>/dev/null \
  | grep -E '"verdict"' | tr -d '\n' | sed 's/  */ /g'; echo

sudo systemd-run --unit=${RUN}-a --collect --quiet --property=Type=simple \
  ip netns exec nlA python3 "$W/harness/punch-runner.py" --side A \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 25
sudo systemd-run --unit=${RUN}-b --collect --quiet --property=Type=simple \
  ip netns exec nlB python3 "$W/harness/punch-runner.py" --side B \
  --rendezvous 192.168.170.10:8080 --stun 192.168.170.10:3478 --timeout 25
sleep 32
for s in a b; do
  r=$(sudo journalctl -u ${RUN}-$s --no-pager -o cat 2>/dev/null | grep -E 'SUCCESS|FAILED|never' | tail -1)
  printf "  %s: %s\n" "$s" "${r:-<no output>}"
done
for u in ${RUN}-probe ${RUN}-rend ${RUN}-a ${RUN}-b; do
  sudo systemctl stop $u 2>/dev/null; sudo systemctl reset-failed $u 2>/dev/null; done
