#!/usr/bin/env bash
# Build/destroy a two-sided NAT topology for E1 (docs/design/network-v0.1.md §15.1).
#
#   nsA 10.201.1.2 --(natA 192.168.150.2)--\
#                                          br0 192.168.150.1   <-- "internet"
#   nsB 10.202.1.2 --(natB 192.168.150.3)--/
#
# NAT_BEHAVIOR=eim (default)  -> plain MASQUERADE, endpoint-independent (easy NAT)
# NAT_BEHAVIOR=edm            -> MASQUERADE --random-fully, endpoint-dependent (hard NAT)
#
# Requires root (uses network namespaces).
set -euo pipefail

BEHAVIOR="${NAT_BEHAVIOR:-eim}"
NAT_MODE="${NAT_MODE:-masq}"   # masq = MASQUERADE (dynamic); static = 1:1 SNAT (port-preserving cone)
BR=etbr0
PREFIX=et

# Whatever `net.ipv4.ip_forward` was before `up` is recorded here and restored by `cleanup`.
# The host-wide sysctl has to be written for the bridge to route between the two NAT routers,
# so this is the one knob the harness touches on the host; `down` puts it back byte-for-byte.
STATE_DIR="${XDG_RUNTIME_DIR:-/run}/bee-nat-topology"
FORWARD_STATE="$STATE_DIR/ip_forward"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "must run as root"

cleanup() {
  for ns in ${PREFIX}A ${PREFIX}B ${PREFIX}na ${PREFIX}nb ${PREFIX}pub; do
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del "$BR" 2>/dev/null || true
  # Restore the host forwarding flag this run changed, and only when a prior value was saved.
  if [ -r "$FORWARD_STATE" ]; then
    sysctl -qw "net.ipv4.ip_forward=$(cat "$FORWARD_STATE")"
    rm -f "$FORWARD_STATE"
    rmdir "$STATE_DIR" 2>/dev/null || true
  fi
}

# Record the host's current forwarding flag before writing it. A second `up` overwrites the
# saved value with itself, so a repeated `up` still leaves the *original* value restorable.
save_forward_state() {
  mkdir -p "$STATE_DIR"
  sysctl -n net.ipv4.ip_forward > "$FORWARD_STATE"
}

case "${1:-}" in
up)
  cleanup
  ip link add "$BR" type bridge
  ip addr add 192.168.150.1/24 dev "$BR"
  ip link set "$BR" up
  save_forward_state
  sysctl -qw net.ipv4.ip_forward=1

  # side: A -> nsA, B -> nsB ; NAT router namespaces: na, nb
  setup_side() {
    local side=$1 client_ip=$2 nat_ip=$3 pub_ip=$4
    ip netns add "${PREFIX}$side"
    ip netns add "${PREFIX}n${side,,}"

    # client <-> nat router
    ip link add "${PREFIX}c$side" type veth peer name "${PREFIX}g$side"
    ip link set "${PREFIX}c$side" netns "${PREFIX}$side"
    ip link set "${PREFIX}g$side" netns "${PREFIX}n${side,,}"

    # nat router <-> internet bridge
    ip link add "${PREFIX}p$side" type veth peer name "${PREFIX}b$side"
    ip link set "${PREFIX}b$side" master "$BR"
    ip link set "${PREFIX}b$side" up
    ip link set "${PREFIX}p$side" netns "${PREFIX}n${side,,}"

    ip netns exec "${PREFIX}$side" ip link set lo up
    ip netns exec "${PREFIX}$side" ip addr add "$client_ip" dev "${PREFIX}c$side"

    local rn="${PREFIX}n${side,,}"
    ip netns exec "$rn" ip link set lo up
    ip netns exec "$rn" ip addr add "$nat_ip/24" dev "${PREFIX}g$side"
    ip netns exec "$rn" ip addr add "$pub_ip/24" dev "${PREFIX}p$side"
    ip netns exec "$rn" sysctl -qw net.ipv4.ip_forward=1
    # Keep default UDP conntrack lifetimes. Shortening nf_conntrack_udp_timeout
    # expires NAT mappings in ~1s and makes every punch attempt fail.
    ip netns exec "$rn" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=30
    ip netns exec "$rn" sysctl -qw net.netfilter.nf_conntrack_udp_timeout_stream=120

    # Carrier must be up on both ends of each veth before routes referencing it are added.
    ip netns exec "${PREFIX}$side" ip link set "${PREFIX}c$side" up
    ip netns exec "$rn" ip link set "${PREFIX}g$side" up
    ip netns exec "$rn" ip link set "${PREFIX}p$side" up

    ip netns exec "${PREFIX}$side" ip route add default via "$nat_ip"
    ip netns exec "$rn" ip route add default via 192.168.150.1

    # the NAT itself
    ip netns exec "$rn" iptables -A FORWARD -i "${PREFIX}g$side" -j ACCEPT
    ip netns exec "$rn" iptables -A FORWARD -o "${PREFIX}g$side" -j ACCEPT
    if [ "$NAT_MODE" = static ]; then
      # 1:1 SNAT to the router's public address. Linux conntrack rewrites the source
      # port only on collision, so a client keeping a fixed local port keeps it here.
      # This is the deterministic, port-preserving cone NAT used for punch tests.
      ip netns exec "$rn" iptables -t nat -A POSTROUTING -o "${PREFIX}p$side" -j SNAT --to-source "$pub_ip"
    elif [ "$BEHAVIOR" = edm ]; then
      ip netns exec "$rn" iptables -t nat -A POSTROUTING -o "${PREFIX}p$side" -j MASQUERADE --random-fully
    else
      ip netns exec "$rn" iptables -t nat -A POSTROUTING -o "${PREFIX}p$side" -j MASQUERADE
    fi
  }
  # Public node on the simulated internet: STUN + bootstrap rendezvous.
  ip netns add "${PREFIX}pub"
  ip link add "${PREFIX}pub0" type veth peer name "${PREFIX}pubb"
  ip link set "${PREFIX}pubb" master "$BR"
  ip link set "${PREFIX}pubb" up
  ip link set "${PREFIX}pub0" netns "${PREFIX}pub"
  ip netns exec "${PREFIX}pub" ip link set lo up
  ip netns exec "${PREFIX}pub" ip addr add 192.168.150.10/24 dev "${PREFIX}pub0"
  ip netns exec "${PREFIX}pub" ip link set "${PREFIX}pub0" up
  ip netns exec "${PREFIX}pub" ip route add default via 192.168.150.1

  setup_side A 10.201.1.2/24 10.201.1.1 192.168.150.2
  setup_side B 10.202.1.2/24 10.202.1.1 192.168.150.3
  echo "topology up (NAT_BEHAVIOR=$BEHAVIOR, NAT_MODE=$NAT_MODE)"
  echo "  A client=10.201.1.2  A public=192.168.150.2"
  echo "  B client=10.202.1.2  B public=192.168.150.3"
  echo "  public=192.168.150.10 (STUN 3478/3479 + bootstrap 11010)"
  ;;
down)
  cleanup
  echo "topology down"
  ;;
*)
  echo "usage: $0 {up|down}" >&2; exit 2;;
esac
