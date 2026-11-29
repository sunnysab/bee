#!/usr/bin/env bash

# DEPRECATED - do not use for measurements.
# This netfilter lab cannot separate the MAPPING and FILTERING axes (delivering
# an inbound packet to the client IS the filtering decision), and any raw-table
# conntrack match creates state that perturbs SNAT port selection. It produced
# the false result "EIM+EDF cannot punch". Use harness/usernat-lab.sh instead.
# See data/NAT-LAB-CALIBRATION.md (final section).
# Generic NAT behaviour lab for hole-punch research (RFC 4787 dimensions).
#
# Two INDEPENDENT axes:
#   MAPPING  (which external port you get)      : EIM | ADM | EDM
#   FILTERING(whose packets can come back in)   : EIF | ADF | EDF
#
#   EIM = endpoint-independent mapping  (same ext port for all destinations)  -> cone
#   ADM = address-dependent mapping     (ext port varies by destination ADDRESS)
#   EDM = endpoint-dependent mapping    (ext port varies by address AND port) -> symmetric
#   EIF = endpoint-independent filtering(anyone who knows the port gets in)
#   ADF = address-dependent filtering   (only the address you sent to may reply)
#   EDF = endpoint-dependent filtering  (only the exact addr:port you sent to)
#
# Also models MAPPING LIFETIME, which is a separate failure mode:
#   MAPPING_TTL=none|short        short = drop mappings fast (forces re-punch)
#
# Topology:
#   ns_A --(nat_A)-- br0 --(nat_B)-- ns_B
#   ns_pub on br0: STUN + rendezvous
#
# Usage: sudo MAPPING=EDM FILTERING=ADF ./nat-lab.sh up|down
set -euo pipefail

BR=nlbr0; PFX=nl
MAPPING="${MAPPING:-EIM}"
FILTERING="${FILTERING:-EIF}"
MAPPING_TTL="${MAPPING_TTL:-none}"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "must be root"

cleanup() {
  for n in ${PFX}A ${PFX}B ${PFX}na ${PFX}nb ${PFX}pub; do ip netns del "$n" 2>/dev/null || true; done
  ip link del "$BR" 2>/dev/null || true
}

# --- mapping axis: how the external port is chosen -------------------------
# Linux conntrack picks the source port; we shape it with iptables nat flags.
mapping_rule() { # $1=netns $2=outif $3=pubip
  local ns=$1 oif=$2 pub=$3
  case "$MAPPING" in
    EIM) # same external port regardless of destination (port-preserving cone)
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$oif" -j SNAT --to-source "$pub" ;;
    ADM) # varies by destination address -> use random source port
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$oif" -j MASQUERADE --random-fully ;;
    EDM) # varies by address and port -> also random
      ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$oif" -j MASQUERADE --random-fully ;;
    *) die "unknown MAPPING=$MAPPING" ;;
  esac
}

# --- filtering axis: who may send inbound --------------------------------
filtering_rules() { # $1=netns $2=internal iface $3=external iface $4=pubip $5=client ip
  # conntrack's reverse-tuple match already behaves like endpoint-DEPENDENT
  # filtering (EDF): only the exact 5-tuple we contacted may reply.
  #   EDF = keep that default.
  #   EIF = additionally DNAT inbound UDP aimed at our public address to the
  #         client, preserving the port (valid because 1:1 SNAT preserves it).
  #         That is what an endpoint-independent-filtering NAT does.
  local ns=$1 iif=$2 oif=$3 pub=$4 cip=$5
  ip netns exec "$ns" iptables -A FORWARD -i "$iif" -j ACCEPT
  ip netns exec "$ns" iptables -A FORWARD -o "$iif" -j ACCEPT
  case "$FILTERING" in
    EDF) : ;;
    EIF)
      ip netns exec "$ns" iptables -t nat -A PREROUTING -i "$oif" -p udp \
        --dport 32768:60999 -j DNAT --to-destination "$cip" ;;
    *) die "unknown FILTERING=$FILTERING" ;;
  esac
}

# --- mapping lifetime ------------------------------------------------------
ttl_rules() { # $1=netns
  local ns=$1
  case "$MAPPING_TTL" in
    none)  : ;;
    short) # force mappings to expire quickly (a distinct, under-tested failure mode)
      ip netns exec "$ns" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=3
      ip netns exec "$ns" sysctl -qw net.netfilter.nf_conntrack_udp_timeout_stream=3 ;;
    *) die "unknown MAPPING_TTL=$MAPPING_TTL" ;;
  esac
}

setup_side() { # side client_cidr gw pubip peerpub
  local s=$1 ccidr=$2 gw=$3 pub=$4 peerpub=$5
  local ns=${PFX}$s rn=${PFX}n${s,,}
  ip netns add "$ns"; ip netns add "$rn"
  ip link add ${PFX}c$s type veth peer name ${PFX}g$s
  ip link set ${PFX}c$s netns "$ns"; ip link set ${PFX}g$s netns "$rn"
  ip link add ${PFX}p$s type veth peer name ${PFX}b$s
  ip link set ${PFX}b$s master "$BR"; ip link set ${PFX}b$s up; ip link set ${PFX}p$s netns "$rn"

  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip addr add "$ccidr" dev ${PFX}c$s
  ip netns exec "$rn" ip link set lo up
  ip netns exec "$rn" ip addr add "$gw/24" dev ${PFX}g$s
  ip netns exec "$rn" ip addr add "$pub/24" dev ${PFX}p$s
  ip netns exec "$rn" sysctl -qw net.ipv4.ip_forward=1

  ip netns exec "$ns"  ip link set ${PFX}c$s up
  ip netns exec "$rn" ip link set ${PFX}g$s up
  ip netns exec "$rn" ip link set ${PFX}p$s up
  ip netns exec "$ns"  ip route add default via "$gw"
  ip netns exec "$rn" ip route add default via 192.168.170.1

  ip netns exec "$rn" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=30
  ip netns exec "$rn" sysctl -qw net.netfilter.nf_conntrack_udp_timeout_stream=120
  local cip="${ccidr%%/*}"
  mapping_rule "$rn" ${PFX}p$s "$pub"
  filtering_rules "$rn" ${PFX}g$s ${PFX}p$s "$pub" "$cip"
  ttl_rules "$rn"
}

case "${1:-}" in
up)
  cleanup
  ip link add "$BR" type bridge
  ip addr add 192.168.170.1/24 dev "$BR"; ip link set "$BR" up
  sysctl -qw net.ipv4.ip_forward=1
  setup_side A 10.221.1.2/24 10.221.1.1 192.168.170.2 192.168.170.3
  setup_side B 10.222.1.2/24 10.222.1.1 192.168.170.3 192.168.170.2
  ip netns add ${PFX}pub
  ip link add ${PFX}pub0 type veth peer name ${PFX}pubb
  ip link set ${PFX}pubb master "$BR"; ip link set ${PFX}pubb up
  ip link set ${PFX}pub0 netns ${PFX}pub
  ip netns exec ${PFX}pub ip link set lo up
  ip netns exec ${PFX}pub ip addr add 192.168.170.10/24 dev ${PFX}pub0
  ip netns exec ${PFX}pub ip link set ${PFX}pub0 up
  ip netns exec ${PFX}pub ip route add default via 192.168.170.1
  echo "up  MAPPING=$MAPPING  FILTERING=$FILTERING  MAPPING_TTL=$MAPPING_TTL"
  echo "  A 10.221.1.2 pub 192.168.170.2 | B 10.222.1.2 pub 192.168.170.3 | pub node 192.168.170.10"
  ;;
down)
  cleanup; echo "down"
  ;;
*) die "usage: $0 up|down" ;;
esac
