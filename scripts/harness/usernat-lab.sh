#!/usr/bin/env bash
# Topology with a faithful USERSPACE NAT (harness/usernat.py).
#
# Why not netfilter: any rule that delivers an inbound packet to the client IS
# the filtering decision, so MAPPING and FILTERING collapse into one axis; and
# every raw-table conntrack match creates state that perturbs SNAT port choice.
#
# Usage: sudo MAPPING=EIM FILTERING=EDF ./usernat-lab.sh up|down
set -uo pipefail
HARNESS=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1
[ "$(id -u)" -eq 0 ] || { echo "must be root" >&2; exit 1; }
PFX=nl
BR=${PFX}br0
MAPPING="${MAPPING:-EIM}"
FILTERING="${FILTERING:-EDF}"
# SUFFIX lets the matrix give every cell its own unit names, so a journal query
# for one cell can never pick up another cell's lines (unit names are reused).
SUFFIX="${SUFFIX:-}"
ALLOC="${ALLOC:-random}"
BLOCK_UDP="${BLOCK_UDP:-}"
# SIDES lets E2 add R as a third NAT'd client ("A B R").
SIDES="${SIDES:-A B}"
action="${1:-}"

cleanup() {
  for n in ${PFX}pub; do ip netns del "$n" 2>/dev/null; done
  for s in A B R; do ip netns del "${PFX}$s" 2>/dev/null; ip netns del "${PFX}n${s,,}" 2>/dev/null; done
  # Deleting a bridge does NOT delete its slaves, and a leftover name makes the
  # next `ip link add ... peer name` fail with "File exists" - the peer end then
  # never appears, the public node silently has no interface, and every
  # measurement taken afterwards is meaningless. Remove the slave ends too.
  for i in ${PFX}bA ${PFX}bB ${PFX}bR pubb; do ip link del "$i" 2>/dev/null; done
  ip link del "$BR" 2>/dev/null
}

if [ "$action" = down ]; then
  for u in $(systemctl list-units "${PFX}[ABR]-nat*" --no-legend --plain 2>/dev/null | awk '{print $1}'); do
    systemctl stop "$u" 2>/dev/null
  done
  systemctl reset-failed 2>/dev/null
  cleanup; echo "down"; exit 0
fi

# Evict any NAT process left from a previous cell: unit names are reused, so a
# surviving process would answer with the PREVIOUS cell's axes.
for u in $(systemctl list-units "${PFX}[ABR]-nat*" --no-legend --plain 2>/dev/null | awk '{print $1}'); do
  systemctl stop "$u" 2>/dev/null
done
systemctl reset-failed 2>/dev/null

cleanup
ip netns add ${PFX}pub
for s in $SIDES; do ip netns add ${PFX}$s; ip netns add ${PFX}n${s,,}; done
ip link add "$BR" type bridge; ip link set "$BR" up

setup_side() { # $1=A|B  $2=client cidr  $3=public ip
  local s=$1 cidr=$2 pub=$3 ns=${PFX}$1 rn=${PFX}n${1,,}
  ip link add ${PFX}c$s type veth peer name ${PFX}g$s
  ip link set ${PFX}c$s netns "$ns"; ip link set ${PFX}g$s netns "$rn"
  ip link add ${PFX}p$s type veth peer name ${PFX}b$s
  ip link set ${PFX}b$s master "$BR"; ip link set ${PFX}b$s up
  ip link set ${PFX}p$s netns "$rn"

  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip addr add "$cidr" dev ${PFX}c$s
  ip netns exec "$ns" ip link set ${PFX}c$s up
  ip netns exec "$ns" ip route add default via "${cidr%.*}.1"

  ip netns exec "$rn" ip link set lo up
  ip netns exec "$rn" ip addr add "${cidr%.*}.1/24" dev ${PFX}g$s
  ip netns exec "$rn" ip link set ${PFX}g$s up
  ip netns exec "$rn" ip addr add "$pub/24" dev ${PFX}p$s
  ip netns exec "$rn" ip link set ${PFX}p$s up
  ip netns exec "$rn" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$rn" sysctl -qw net.ipv4.conf.all.rp_filter=0
  ip netns exec "$rn" sysctl -qw net.ipv4.conf.default.rp_filter=0
}

pub_ip() { case "$1" in A) echo 192.168.170.2;; B) echo 192.168.170.3;; R) echo 192.168.170.4;; esac; }
# Per-side overrides: E2 needs heterogeneous NAT (e.g. A and B both symmetric so
# they cannot punch each other, while R is cone so it can punch with each of them
# and thus forward). Set MAPPING_A / FILTERING_A etc. to override the global value.
side_mapping() { local v="MAPPING_$1"; echo "${!v:-$MAPPING}"; }
side_filtering() { local v="FILTERING_$1"; echo "${!v:-$FILTERING}"; }
cli_cidr() { case "$1" in A) echo 10.221.1.2/24;; B) echo 10.222.1.2/24;; R) echo 10.223.1.2/24;; esac; }
for s in $SIDES; do setup_side "$s" "$(cli_cidr $s)" "$(pub_ip $s)"; done

ip netns exec ${PFX}pub ip link set lo up
ip link add pubp type veth peer name pubb \
  || { echo "error: cannot create public veth (leftover interface?)" >&2; exit 1; }
ip link set pubb master "$BR" || { echo "error: cannot enslave pubb to $BR" >&2; exit 1; }
ip link set pubb up
ip link set pubp netns ${PFX}pub
ip netns exec ${PFX}pub ip addr add 192.168.170.10/24 dev pubp
ip netns exec ${PFX}pub ip link set pubp up
# the public node must be able to answer the un-translated client subnets
# (the TCP rendezvous is plain routed traffic, not NAT)
for s in $SIDES; do
  case "$s" in A) cidr=10.221.1.0/24;; B) cidr=10.222.1.0/24;; R) cidr=10.223.1.0/24;; esac
  ip netns exec ${PFX}pub ip route add "$cidr" via "$(pub_ip $s)"
done

# client traffic is steered into the TUN instead of being routed normally
for s in $SIDES; do
  rn=${PFX}n${s,,}
  ip netns exec "$rn" ip tuntap add dev ${PFX}t$s mode tun
  ip netns exec "$rn" ip link set ${PFX}t$s up
  # Only UDP is steered through the NAT: STUN and the punch itself need it, while
  # the TCP rendezvous has no reason to be translated (usernat.py is UDP-only).
  ip netns exec "$rn" ip rule add iif ${PFX}g$s ipproto udp lookup 100 pref 100
  ip netns exec "$rn" ip route add default dev ${PFX}t$s table 100
done

for s in $SIDES; do
  rn=${PFX}n${s,,}; pub=$(pub_ip "$s")
  systemd-run --unit=${PFX}$s-nat${SUFFIX} --collect --quiet --property=Type=simple \
    ip netns exec "$rn" python3 "$HARNESS/usernat.py" \
    --tun ${PFX}t$s --public "$pub" --clients "${s}A" \
    --mapping "$(side_mapping $s)" --filtering "$(side_filtering $s)" --alloc "$ALLOC" \
    $([ -n "$BLOCK_UDP" ] && echo "--block-udp") \
    >/dev/null 2>&1 || { echo "error: NAT for side $s failed to start" >&2; exit 1; }
done
sleep 1
# 3) fail loudly if the NAT died right after starting; otherwise every later
#    measurement is taken on a topology with no NAT at all.
for s in $SIDES; do
  systemctl is-active --quiet ${PFX}$s-nat${SUFFIX} \
    || { echo "error: ${PFX}$s-nat${SUFFIX} is not active after up" >&2; exit 1; }
done
# 4) prove the requested MAPPING axis is what the NAT actually implements.
#    A stale process with the previous cell's axes produced wrong results before.
# A second public address, so the mapping-axis self-check can compare external
# ports across destinations. Each STUN listener binds its OWN address: binding
# 0.0.0.0 would make the kernel answer from .10 even for a request that arrived
# on .11, which the NAT then (correctly) drops as an unknown source.
ip netns exec ${PFX}pub ip addr add 192.168.170.11/24 dev pubp 2>/dev/null
ip netns exec ${PFX}pub ip route add 10.221.1.0/24 via 192.168.170.2 2>/dev/null
ip netns exec ${PFX}pub ip route add 10.222.1.0/24 via 192.168.170.3 2>/dev/null
STUN_BINDS="192.168.170.10:3478,192.168.170.10:3479,192.168.170.11:3478,192.168.170.11:3479"
ip netns exec ${PFX}pub ip -o link show pubp >/dev/null 2>&1 \
  || { echo "error: public node has no pubp interface; topology is broken" >&2; exit 1; }
echo "up  MAPPING=$MAPPING  FILTERING=$FILTERING  ALLOC=$ALLOC  (userspace NAT)"
for s in $SIDES; do echo "  side $s: mapping=$(side_mapping $s) filtering=$(side_filtering $s) pub=$(pub_ip $s)"; done
echo "  pub node 192.168.170.10"
