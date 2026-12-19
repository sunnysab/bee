//! Isolated kernel fixture topologies, compiled only with `isolated-kernel-fixture`.
//!
//! A fixture runs several role labels on one physical host inside an unshared user/net
//! namespace pair. That is the only place a loopback-only or fixed-testnet topology exists, and
//! nothing outside this feature can name one: the variants, the reserved ports, the recorded
//! namespace facts and every constructor live here.
use super::{
    Fixture, Host, HostBinding, Protocol, Source, Spec, Topology, ip_bits, require, usable_socket,
};
use crate::{Error, Result, identity::node_id};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

/// Whether `ip` is one of the two loopback addresses of this namespace.
pub(super) fn isolated_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v == std::net::Ipv4Addr::LOCALHOST,
        IpAddr::V6(v) => v == std::net::Ipv6Addr::LOCALHOST,
    }
}

/// A loopback tuple with no IPv6 scope or flow annotation.
fn loopback_socket(address: SocketAddr) -> bool {
    isolated_ip(address.ip())
        && match address {
            SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
            SocketAddr::V4(_) => true,
        }
}

/// Only the three jitter-free loopback ports of the isolated joint experiment.
pub(super) fn isolated_socket(address: SocketAddr) -> bool {
    loopback_socket(address) && matches!(address.port(), 47817 | 47819 | 47821)
}

/// Loopback plus the reserved discovery testnet addresses of this layer.
fn sandbox_ip(ip: IpAddr) -> bool {
    isolated_ip(ip) || discovery_ip(ip)
}

pub(super) fn discovery_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if matches!(v.octets(), [11, 0, 0, 1..=3]))
}

pub(super) fn mesh_port(port: u16) -> bool {
    matches!(port, 47817 | 47819 | 47821 | 47900..=47915)
}

fn dht_port(port: u16) -> bool {
    (6881..=6883).contains(&port)
}

/// Tuple shape for a discovery or mapping fixture that also declares the DHT ports.
pub(super) fn discovery_socket(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(v) => {
            sandbox_ip(IpAddr::V4(*v.ip())) && (mesh_port(v.port()) || dht_port(v.port()))
        }
        SocketAddr::V6(_) => loopback_socket(address) && mesh_port(address.port()),
    }
}

/// Tuple shape for a mapping-only fixture: Mesh ports only, no DHT listener.
pub(super) fn mapping_socket(address: SocketAddr) -> bool {
    discovery_socket(address) && mesh_port(address.port())
}

/// Declared source authority of a fixture: the exact host address, never a prefix.
pub(super) fn source(source: &Source) -> bool {
    source.prefix == ip_bits(source.network).1 && sandbox_ip(source.network)
}

/// A fixture DHT target is one reserved discovery address on a reserved DHT port.
pub(super) fn dht_target(address: SocketAddrV4) -> bool {
    discovery_ip(IpAddr::V4(*address.ip()))
        && dht_port(address.port())
        && usable_socket(SocketAddr::V4(address))
}

/// A fixture dynamic peer target is one reserved discovery address on a Mesh port.
pub(super) fn peer_target(address: SocketAddrV4) -> bool {
    discovery_ip(IpAddr::V4(*address.ip()))
        && mesh_port(address.port())
        && usable_socket(SocketAddr::V4(address))
}

/// A discovery precheck may only name a reserved discovery tuple on a Mesh port.
pub(super) fn discovery_static_target(address: SocketAddr) -> bool {
    !discovery_ip(address.ip()) || mesh_port(address.port())
}

/// An isolated fixture is one physical host wearing several role labels, so every role must
/// stay in the group the protected configuration gave this node's own identity. The group
/// spelling is configuration data; no fixed group name is assumed here.
pub(super) fn check_host_groups(spec: &Spec, local: &HostBinding) -> Result<()> {
    require(
        spec.hosts.iter().all(|host| host.group == local.group),
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )
}

/// A fixture may only declare the loopback device it actually owns.
pub(super) fn check_interface_name(name: &str) -> Result<()> {
    require(
        name == "lo",
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )
}

/// The isolated DHT role is an explicit build-authorized capability, never inferred from the
/// shape of the endpoints a caller happens to declare.
pub(super) fn isolated_for(spec: &Spec, isolated_dht: bool) -> Topology {
    let discovery = spec.public_dht || spec.discovery_peers || isolated_dht;
    if spec.gateway_mapping.is_some() {
        Topology::IsolatedMapping { discovery }
    } else if discovery {
        Topology::IsolatedDiscovery
    } else {
        Topology::Isolated
    }
}

impl Fixture {
    /// A recorded pair only counts when both namespaces are real, distinct and unprivileged.
    pub(super) fn valid(&self) -> bool {
        self.host_uid != 0
            && self.userns != 0
            && self.netns != 0
            && self.host_userns != 0
            && self.host_netns != 0
            && self.userns != self.host_userns
            && self.netns != self.host_netns
    }
}

/// The isolated DHT remote candidates declared by one layer: UDP endpoints on the isolated
/// testnet DHT ports that belong to a host other than this layer's own node.
///
/// `Endpoint` de-duplicates on the host label too, so the same address may be declared twice
/// under different hosts. That ambiguity is rejected rather than resolved, because otherwise a
/// local source could be re-labelled into a remote target.
pub(super) fn isolated_remote_candidates(
    spec: &Spec,
    topology: Topology,
) -> Result<Vec<SocketAddrV4>> {
    let mut by_address: BTreeMap<SocketAddrV4, Host> = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    for endpoint in &spec.allowed_endpoints {
        let SocketAddr::V4(address) = endpoint.address else {
            continue;
        };
        if endpoint.protocol != Protocol::Udp || !topology.dht_target(address) {
            continue;
        }
        if by_address.insert(address, endpoint.host).is_some() {
            return Err(Error::Rpc(crate::RpcFailure::Conflict));
        }
        let local = spec.hosts.iter().any(|host| {
            host.host == endpoint.host && node_id(&host.public_key) == spec.local_node_id
        });
        if !local {
            candidates.insert(address);
        }
    }
    Ok(candidates.into_iter().collect())
}

/// An isolated authorization must describe the same role as the request it authorizes.
pub(super) fn authority_topology(
    topology: Topology,
    request: &Spec,
    authority: &Spec,
    isolated_dht: &[SocketAddrV4],
) -> Result<Topology> {
    if !topology.is_isolated() {
        return Ok(topology);
    }
    require(
        topology == isolated_for(request, !isolated_dht.is_empty()),
        Error::Rpc(crate::RpcFailure::PermissionDenied),
    )?;
    Ok(isolated_for(authority, !isolated_dht.is_empty()))
}
