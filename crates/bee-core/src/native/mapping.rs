//! Gateway mapping declarations and pure metadata checks; no socket authority.
#[cfg(feature = "isolated-kernel-fixture")]
use super::fixture::discovery_ip;
use super::*;
use std::net::Ipv4Addr;

/// The only IGD HTTP ports an isolated fixture may serve.
#[cfg(feature = "isolated-kernel-fixture")]
pub const FIXTURE_UPNP_PORTS: std::ops::RangeInclusive<u16> = 49_152..=49_155;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MappingProtocol {
    Pcp,
    NatPmp,
    Upnp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayMapping {
    pub gateway: Ipv4Addr,
    pub mesh: SocketAddrV4,
    pub protocols: Vec<MappingProtocol>,
    pub upnp_http_ports: Vec<u16>,
}

impl GatewayMapping {
    /// Validate declaration shape only; this does not attest a socket or authorize I/O.
    pub fn validate_declaration(&self) -> Result<()> {
        let protocols: BTreeSet<_> = self.protocols.iter().copied().collect();
        let ports: BTreeSet<_> = self.upnp_http_ports.iter().copied().collect();
        let first = self.gateway.octets()[0];
        // The gateway answers on the same link as the Mesh address, so it is a concrete
        // on-link unicast address: never loopback, a wildcard, a group or a special-use block.
        require(
            usable_ip(IpAddr::V4(self.gateway))
                && !self.gateway.is_loopback()
                && first != 0
                && first < 224
                && self.gateway != *self.mesh.ip()
                && usable_socket(SocketAddr::V4(self.mesh))
                && (1..=3).contains(&self.protocols.len())
                && protocols.len() == self.protocols.len()
                && self.upnp_http_ports.len() <= 4
                && ports.len() == self.upnp_http_ports.len()
                && self.upnp_http_ports.iter().all(|port| *port != 0)
                && (protocols.contains(&MappingProtocol::Upnp) == !ports.is_empty()),
            Error::Decode(crate::DecodeError::InvalidValue {
                field: "gateway mapping",
                reason: "invalid gateway, mesh address, protocols, or ports",
            }),
        )
    }

    /// Compare declarations only; each declaration must also be independently validated.
    pub fn is_subset_of(&self, parent: &Self) -> bool {
        self.gateway == parent.gateway
            && self.mesh == parent.mesh
            && self.protocols.iter().all(|p| parent.protocols.contains(p))
            && self
                .upnp_http_ports
                .iter()
                .all(|p| parent.upnp_http_ports.contains(p))
    }
}

pub(super) fn subset(child: Option<&GatewayMapping>, parent: Option<&GatewayMapping>) -> bool {
    match (child, parent) {
        (None, _) => true,
        (Some(child), Some(parent)) => child.is_subset_of(parent),
        (Some(_), None) => false,
    }
}

fn mesh_owned(spec: &Spec, mesh: SocketAddrV4) -> bool {
    let address = SocketAddr::V4(mesh);
    spec.interfaces
        .iter()
        .filter(|i| i.addresses.contains(&address.ip()))
        .count()
        == 1
        && spec.allowed_endpoints.iter().any(|endpoint| {
            endpoint.protocol == Protocol::Udp
                && endpoint.address == address
                && spec.hosts.iter().any(|host| {
                    host.host == endpoint.host && node_id(&host.public_key) == spec.local_node_id
                })
        })
        && spec
            .listeners
            .iter()
            .any(|listener| listener.protocol == Protocol::Udp && listener.address == address)
}

pub(super) fn validate(spec: &Spec, topology: Topology) -> Result<()> {
    let Some(mapping) = &spec.gateway_mapping else {
        return Ok(());
    };
    mapping.validate_declaration()?;
    require(
        topology.socket(SocketAddr::V4(mapping.mesh)) && mesh_owned(spec, mapping.mesh),
        Error::Decode(crate::DecodeError::InvalidValue {
            field: "gateway mapping",
            reason: "mesh endpoint is not owned by this declaration",
        }),
    )?;
    #[cfg(feature = "isolated-kernel-fixture")]
    if topology.is_isolated() {
        require(
            matches!(topology, Topology::IsolatedMapping { .. })
                && discovery_ip(IpAddr::V4(*mapping.mesh.ip()))
                && mapping.gateway == Ipv4Addr::new(11, 0, 0, 3)
                && mapping
                    .upnp_http_ports
                    .iter()
                    .all(|port| FIXTURE_UPNP_PORTS.contains(port)),
            Error::Rpc(crate::RpcFailure::PortMappingPolicyDenied),
        )?;
    }
    Ok(())
}

impl NativePermit {
    /// Borrow declared metadata for the exact local Mesh UDP tuple; not an FD attestation.
    pub fn mapping_for_mesh(&self, mesh: SocketAddrV4) -> Result<&GatewayMapping> {
        self.check()?;
        let spec = &self.inner.spec;
        let mapping = spec
            .gateway_mapping
            .as_ref()
            .ok_or(Error::Rpc(crate::RpcFailure::PortMappingPolicyDenied))?;
        require(
            mapping.mesh == mesh && mesh_owned(spec, mesh),
            Error::Rpc(crate::RpcFailure::PortMappingPolicyDenied),
        )?;
        Ok(mapping)
    }

    /// Check only a declared mapping control destination; no I/O or response authority.
    pub fn check_mapping_target(
        &self,
        mapping_protocol: MappingProtocol,
        transport: Protocol,
        target: SocketAddr,
    ) -> Result<()> {
        self.check()?;
        let mapping = self
            .inner
            .spec
            .gateway_mapping
            .as_ref()
            .ok_or(Error::Rpc(crate::RpcFailure::PortMappingPolicyDenied))?;
        let allowed = match (mapping_protocol, transport, target) {
            (
                MappingProtocol::Pcp | MappingProtocol::NatPmp,
                Protocol::Udp,
                SocketAddr::V4(address),
            ) => *address.ip() == mapping.gateway && address.port() == 5351,
            (MappingProtocol::Upnp, Protocol::Udp, SocketAddr::V4(address)) => {
                (*address.ip() == mapping.gateway
                    || *address.ip() == Ipv4Addr::new(239, 255, 255, 250))
                    && address.port() == 1900
            }
            (MappingProtocol::Upnp, Protocol::Tcp, SocketAddr::V4(address)) => {
                *address.ip() == mapping.gateway
                    && mapping.upnp_http_ports.contains(&address.port())
            }
            _ => false,
        };
        require(
            mapping.protocols.contains(&mapping_protocol) && allowed,
            Error::Rpc(crate::RpcFailure::PortMappingPolicyDenied),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCAL: Host = Host::from_static("local");
    const WORK: Host = Host::from_static("work");
    #[cfg(feature = "isolated-kernel-fixture")]
    const LAN_A: Host = Host::from_static("lan-a");
    const LOCAL_GROUP: Group = Group::from_static("local");
    const WORK_GROUP: Group = Group::from_static("work");

    fn spec() -> Spec {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mesh: SocketAddr = "100.64.1.2:4000".parse().unwrap();
        Spec {
            network_id: [1; 6],
            local_node_id: node_id(&[2; 32]),
            pins: Some(Pins {
                source: [3; 32],
                review: [4; 32],
                authorization: [5; 32],
            }),
            created_at: Some(now),
            expires_at: Some(now + 100),
            hosts: vec![
                HostBinding {
                    host: LOCAL,
                    public_key: [2; 32],
                    group: LOCAL_GROUP,
                },
                HostBinding {
                    host: WORK,
                    public_key: [6; 32],
                    group: WORK_GROUP,
                },
            ],
            interfaces: vec![Interface {
                name: "eth0".into(),
                index: 2,
                addresses: vec![mesh.ip()],
            }],
            allowed_endpoints: vec![Endpoint {
                host: LOCAL,
                protocol: Protocol::Udp,
                address: mesh,
            }],
            listeners: vec![Listener {
                protocol: Protocol::Udp,
                address: mesh,
                sources: vec![Source {
                    network: "100.64.0.0".parse().unwrap(),
                    prefix: 10,
                }],
            }],
            limits: Limits {
                max_connections: 1,
                max_bytes_per_second: 10,
                control_objects_per_second: 2,
            },
            cleanup_id: Some([8; 16]),
            public_dht: false,
            discovery_peers: false,
            gateway_mapping: Some(GatewayMapping {
                gateway: "100.64.1.1".parse().unwrap(),
                mesh: "100.64.1.2:4000".parse().unwrap(),
                protocols: vec![
                    MappingProtocol::Pcp,
                    MappingProtocol::NatPmp,
                    MappingProtocol::Upnp,
                ],
                upnp_http_ports: vec![49000, 49001],
            }),
        }
    }
    fn mint(spec: &Spec, authority: &Spec) -> Result<NativePermit> {
        NativePermit::authorize(spec.clone(), authority)
    }

    #[test]
    fn grant_requires_local_udp_tuple_and_valid_sets() {
        let valid = spec();
        assert!(mint(&valid, &valid).is_ok());
        let changes: &[fn(&mut Spec)] = &[
            |s| s.allowed_endpoints.clear(),
            |s| s.allowed_endpoints[0].host = WORK,
            |s| s.allowed_endpoints[0].protocol = Protocol::Tcp,
            |s| s.listeners.clear(),
            |s| s.listeners[0].protocol = Protocol::Tcp,
            |s| s.interfaces[0].addresses[0] = "100.64.1.3".parse().unwrap(),
            |s| s.gateway_mapping.as_mut().unwrap().mesh.set_port(0),
            |s| s.gateway_mapping.as_mut().unwrap().mesh.set_port(4001),
            |s| s.gateway_mapping.as_mut().unwrap().gateway = "100.64.1.2".parse().unwrap(),
            |s| s.gateway_mapping.as_mut().unwrap().gateway = "127.0.0.1".parse().unwrap(),
            |s| s.gateway_mapping.as_mut().unwrap().gateway = "224.0.0.1".parse().unwrap(),
            |s| s.gateway_mapping.as_mut().unwrap().protocols.clear(),
            |s| {
                s.gateway_mapping
                    .as_mut()
                    .unwrap()
                    .protocols
                    .push(MappingProtocol::Pcp)
            },
            |s| s.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![],
            |s| s.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![0],
            |s| s.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![1, 1],
            |s| s.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![1, 2, 3, 4, 5],
            |s| {
                s.gateway_mapping
                    .as_mut()
                    .unwrap()
                    .protocols
                    .retain(|p| *p != MappingProtocol::Upnp)
            },
        ];
        for change in changes {
            let mut bad = valid.clone();
            change(&mut bad);
            assert!(mint(&bad, &bad).is_err());
            assert!(mint(&valid, &bad).is_err());
        }
        // The historical personal port is an ordinary service port; only 0 stays reserved.
        let mut assigned = valid.clone();
        assigned.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![47818];
        assert!(mint(&assigned, &assigned).is_ok());
    }

    #[test]
    fn grant_subset_and_independent_authority_validation() {
        let parent = spec();
        let mut child = parent.clone();
        child
            .gateway_mapping
            .as_mut()
            .unwrap()
            .protocols
            .retain(|p| *p != MappingProtocol::NatPmp);
        child
            .gateway_mapping
            .as_mut()
            .unwrap()
            .upnp_http_ports
            .pop();
        assert!(mint(&child, &parent).is_ok());
        child.gateway_mapping = None;
        assert!(mint(&child, &parent).is_ok());
        assert!(mint(&parent, &child).is_err());
        for change in [("gateway", "100.64.1.3"), ("mesh", "100.64.1.3")] {
            let mut bad = parent.clone();
            if change.0 == "gateway" {
                bad.gateway_mapping.as_mut().unwrap().gateway = change.1.parse().unwrap();
            } else {
                bad.gateway_mapping
                    .as_mut()
                    .unwrap()
                    .mesh
                    .set_ip(change.1.parse().unwrap());
            }
            assert!(mint(&bad, &parent).is_err());
        }
        let mut bad = parent.clone();
        bad.gateway_mapping
            .as_mut()
            .unwrap()
            .upnp_http_ports
            .push(49002);
        assert!(mint(&bad, &parent).is_err());
        let mut bad_parent = parent.clone();
        bad_parent
            .gateway_mapping
            .as_mut()
            .unwrap()
            .protocols
            .push(MappingProtocol::Pcp);
        assert!(mint(&child, &bad_parent).is_err());
        for change in [0, 1, 2, 3] {
            let mut bad = parent.clone();
            match change {
                0 => bad.pins.as_mut().unwrap().source[0] ^= 1,
                1 => bad.cleanup_id.as_mut().unwrap()[0] ^= 1,
                2 => bad.expires_at = Some(bad.expires_at.unwrap() + 1),
                // Dropping a bounded authority never becomes unbounded authority.
                _ => bad.expires_at = None,
            }
            assert!(mint(&bad, &parent).is_err());
        }
    }

    #[test]
    fn target_matrix_does_not_expand_existing_authority_or_spend_budget() {
        let s = spec();
        let p = mint(&s, &s).unwrap();
        let mapping = s.gateway_mapping.as_ref().unwrap();
        assert_eq!(p.mapping_for_mesh(mapping.mesh).unwrap(), mapping);
        assert!(
            p.mapping_for_mesh("100.64.1.2:4001".parse().unwrap())
                .is_err()
        );
        let check = |m, t, a: &str| p.check_mapping_target(m, t, a.parse().unwrap()).is_ok();
        for m in [MappingProtocol::Pcp, MappingProtocol::NatPmp] {
            assert!(check(m, Protocol::Udp, "100.64.1.1:5351"));
            assert!(!check(m, Protocol::Tcp, "100.64.1.1:5351"));
            assert!(!check(m, Protocol::Udp, "100.64.1.3:5351"));
            assert!(!check(m, Protocol::Udp, "100.64.1.1:1900"));
        }
        for address in ["100.64.1.1:1900", "239.255.255.250:1900"] {
            assert!(check(MappingProtocol::Upnp, Protocol::Udp, address));
            assert!(
                p.check_endpoint(Protocol::Udp, address.parse().unwrap())
                    .is_err()
            );
            assert!(
                p.check_peer(Protocol::Udp, node_id(&[2; 32]), address.parse().unwrap())
                    .is_err()
            );
        }
        assert!(check(
            MappingProtocol::Upnp,
            Protocol::Tcp,
            "100.64.1.1:49000"
        ));
        for address in [
            "100.64.1.1:47818",
            "100.64.1.1:49002",
            "100.64.1.3:49000",
            "[::1]:49000",
        ] {
            assert!(!check(MappingProtocol::Upnp, Protocol::Tcp, address));
        }
        assert!(
            p.check_bind(Protocol::Udp, "100.64.1.2:0".parse().unwrap())
                .is_err()
        );
        assert!(
            p.check_outbound_source(Protocol::Udp, "100.64.1.2:49000".parse().unwrap())
                .is_err()
        );
        let tick = p.state().unwrap().last_tick;
        p.charge_at(10, false, tick).unwrap();
        p.charge_at(2, true, tick).unwrap();
        assert!(p.mapping_for_mesh(mapping.mesh).is_ok());
        assert!(check(
            MappingProtocol::Pcp,
            Protocol::Udp,
            "100.64.1.1:5351"
        ));
        {
            let state = p.inner.state.lock().unwrap();
            let elapsed = state.last_tick.duration_since(tick).as_nanos();
            assert_eq!(state.bytes, (elapsed * 10).min(10 * UNIT));
            assert_eq!(state.control, (elapsed * 2).min(2 * UNIT));
        }
        p.close();
        assert!(p.mapping_for_mesh(mapping.mesh).is_err());
        assert!(!check(
            MappingProtocol::Pcp,
            Protocol::Udp,
            "100.64.1.1:5351"
        ));
        let mut without = s.clone();
        without
            .gateway_mapping
            .as_mut()
            .unwrap()
            .protocols
            .retain(|p| *p != MappingProtocol::Pcp);
        let p = mint(&without, &s).unwrap();
        assert!(
            p.check_mapping_target(
                MappingProtocol::Pcp,
                Protocol::Udp,
                "100.64.1.1:5351".parse().unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn expired_metadata_queries_fail() {
        let mut s = spec();
        let created_at = s.created_at.unwrap() - 100;
        s.created_at = Some(created_at);
        s.expires_at = Some(created_at + 1);
        let wall = Duration::from_secs(created_at);
        let tick = Instant::now() - Duration::from_secs(2);
        let p = NativePermit::authorize_at(s.clone(), &s, wall, tick).unwrap();
        assert!(p.mapping_for_mesh(s.gateway_mapping.unwrap().mesh).is_err());
        assert!(
            p.check_mapping_target(
                MappingProtocol::Pcp,
                Protocol::Udp,
                "100.64.1.1:5351".parse().unwrap()
            )
            .is_err()
        );
    }

    #[cfg(feature = "isolated-kernel-fixture")]
    #[test]
    fn isolated_roles_validate_independently_and_keep_targets_separate() {
        let mut s = spec();
        s.expires_at = Some(s.created_at.unwrap() + 80);
        s.hosts[1].group = LOCAL_GROUP;
        s.hosts.push(HostBinding {
            host: LAN_A,
            public_key: [7; 32],
            group: LOCAL_GROUP,
        });
        s.interfaces[0].name = "lo".into();
        s.interfaces[0].index = 1;
        s.interfaces[0].addresses = vec!["11.0.0.1".parse().unwrap()];
        let mesh: SocketAddr = "11.0.0.1:47817".parse().unwrap();
        s.allowed_endpoints[0].address = mesh;
        s.listeners[0].address = mesh;
        s.listeners[0].sources[0] = Source {
            network: mesh.ip(),
            prefix: 32,
        };
        let mapping = s.gateway_mapping.as_mut().unwrap();
        mapping.mesh = "11.0.0.1:47817".parse().unwrap();
        mapping.gateway = "11.0.0.3".parse().unwrap();
        mapping.upnp_http_ports = vec![49_152];
        let facts = Fixture {
            host_uid: 1000,
            userns: 11,
            netns: 12,
            host_userns: 13,
            host_netns: 14,
        };
        let mint = |child: &Spec, parent: &Spec| {
            NativePermit::authorize_isolated_fixture(child.clone(), parent, facts)
        };
        assert!(matches!(
            super::fixture::isolated_for(&s, false),
            Topology::IsolatedMapping { discovery: false }
        ));
        // The same bindings are legal under the normal topology as well; only the isolated
        // constructor selects the fixture mapping targets and reserved ports.
        assert!(
            NativePermit::authorize(s.clone(), &s)
                .unwrap()
                .fixture()
                .is_none()
        );
        let p = mint(&s, &s).unwrap();
        assert!(
            p.check_mapping_target(
                MappingProtocol::Pcp,
                Protocol::Udp,
                "11.0.0.3:5351".parse().unwrap()
            )
            .is_ok()
        );
        assert!(
            p.check_public_dht_endpoint("11.0.0.3:6883".parse().unwrap())
                .is_err()
        );
        assert!(
            p.check_discovery_peer(
                Protocol::Udp,
                node_id(&[6; 32]),
                "11.0.0.3:47819".parse().unwrap()
            )
            .is_err()
        );
        let mut both = s.clone();
        both.public_dht = true;
        both.discovery_peers = true;
        assert!(matches!(
            super::fixture::isolated_for(&both, false),
            Topology::IsolatedMapping { discovery: true }
        ));
        let p = mint(&both, &both).unwrap();
        assert!(
            p.check_public_dht_endpoint("11.0.0.3:6883".parse().unwrap())
                .is_ok()
        );
        assert!(
            p.check_public_dht_endpoint("11.0.0.3:5351".parse().unwrap())
                .is_err()
        );
        assert!(
            p.check_discovery_peer(
                Protocol::Udp,
                node_id(&[6; 32]),
                "11.0.0.3:47819".parse().unwrap()
            )
            .is_ok()
        );
        assert!(
            p.check_discovery_peer(
                Protocol::Udp,
                node_id(&[6; 32]),
                "11.0.0.3:5351".parse().unwrap()
            )
            .is_err()
        );
        let mut no_mapping = both.clone();
        no_mapping.gateway_mapping = None;
        assert!(matches!(
            super::fixture::isolated_for(&no_mapping, false),
            Topology::IsolatedDiscovery
        ));
        assert!(mint(&no_mapping, &both).is_ok());
        assert!(mint(&both, &no_mapping).is_err());
        no_mapping.public_dht = false;
        no_mapping.discovery_peers = false;
        assert!(matches!(
            super::fixture::isolated_for(&no_mapping, false),
            Topology::Isolated
        ));
        assert!(mint(&no_mapping, &both).is_err());
        let mut bad = s.clone();
        bad.gateway_mapping.as_mut().unwrap().gateway = "11.0.0.2".parse().unwrap();
        assert!(mint(&bad, &bad).is_err());
        bad = s.clone();
        bad.gateway_mapping.as_mut().unwrap().upnp_http_ports = vec![49_156];
        assert!(mint(&bad, &bad).is_err());
    }
}
