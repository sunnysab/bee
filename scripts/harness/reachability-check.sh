#!/usr/bin/env bash
# Bidirectional reachability precondition for REAL-NETWORK punch experiments.
#
# Why this exists: on 2026-10-17 an E1 comparison concluded "our punch beats
# Tailscale" because a punch succeeded in one time window. Hours later the same
# command failed 3/3 and the cause was not the algorithm: A->work worked while
# work->A dropped 100% of packets. A one-way path cannot be punched, so the
# earlier comparison was invalid.
#
# "Mapping is correct" is NOT "the link works". Run this BEFORE any punch and
# refuse to interpret a failed punch if a direction is already dead.
#
# Usage: reachability-check.sh <local-src-ip> <peer-host> [peer-ssh]
set -uo pipefail

src=${1:?local source ip}
peer=${2:?peer host/ip}
peer_ssh=${3:-}

echo "== bidirectional reachability: $src <-> $peer =="
fail=0

# outbound: we -> peer
if ping -c3 -W3 "$peer" >/dev/null 2>&1; then
  echo "  us -> peer      OK"
else
  echo "  us -> peer      FAIL"; fail=1
fi

# inbound: peer -> us (needs a shell on the peer)
if [ -n "$peer_ssh" ]; then
  r=$(timeout 25 ssh -o ConnectTimeout=8 -o BatchMode=yes "$peer_ssh" \
        "ping -c3 -W3 $src 2>&1 | grep -oE '[0-9]+% packet loss'" 2>/dev/null)
  if [ "$r" = "0% packet loss" ]; then
    echo "  peer -> us      OK"
  else
    echo "  peer -> us      FAIL (${r:-no reply}) - ONE-WAY LINK, punching is impossible"; fail=1
  fi
else
  echo "  peer -> us      SKIPPED (no ssh target given; result cannot be interpreted)"
  fail=1
fi

echo
if [ $fail -eq 0 ]; then
  echo "REACHABILITY OK - a failed punch here would mean something"
else
  echo "REACHABILITY FAILED - do NOT interpret punch results on this path"
fi
exit $fail
