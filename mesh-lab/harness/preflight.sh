#!/usr/bin/env bash
# MUST pass before any punch test is trusted. Refuses to run otherwise.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
chk() { printf "  %-46s %s\n" "$1" "$2"; [ "$2" = OK ] || fail=1; }

# 1) topology exists
for ns in nlA nlB nlna nlnb nlpub; do
  ip netns list 2>/dev/null | grep -q "^$ns " && r=OK || r=MISSING
  chk "netns $ns" "$r"
done
# 2) pub node reachable from client
if sudo ip netns exec nlA ping -c1 -W2 192.168.170.10 >/dev/null 2>&1; then r=OK; else r=UNREACHABLE; fi
chk "nlA -> nlpub" "$r"
# 3) STUN service answering
if sudo ip netns exec nlA python3 - "$PWD" <<'PY' >/dev/null 2>&1
import socket,struct,os,sys
M=0x2112A442
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(struct.pack('>HHI',1,0,M)+os.urandom(12),('192.168.170.10',3478))
d,_=s.recvfrom(1024)
assert len(d)>=20 and d[8:20]
PY
then r=OK; else r=NO_STUN; fi
chk "STUN on nlpub:3478" "$r"
# 4) rendezvous answering, tested from where the clients actually run:
#    the host has no route into 192.168.170.0/24 (it would leave via the real
#    LAN gateway), so probing from the host produces false NO_RENDEZVOUS.
if timeout 5 sudo ip netns exec nlA curl -sS -o /dev/null "http://192.168.170.10:8080/peer/preflight" 2>/dev/null; then r=OK; else r=NO_RENDEZVOUS; fi
chk "rendezvous on nlpub:8080" "$r"
# 5) if a MAPPING axis is requested, prove the live NAT implements it.
#    A stale NAT answering with the previous cell's axes silently invalidates
#    every measurement that follows.
if [ -n "${MAPPING:-}" ]; then
  if sudo ip netns exec nlA python3 harness/axis-selfcheck.py --expect "$MAPPING" \
       --host-b "${AXIS_HOST_B:-192.168.170.11}" >/dev/null 2>&1; then r=OK; else r=AXIS_MISMATCH; fi
  chk "live NAT implements MAPPING=$MAPPING" "$r"
fi

echo
if [ $fail -eq 0 ]; then echo "PREFLIGHT OK"; else echo "PREFLIGHT FAILED - do not trust any result"; fi
exit $fail
