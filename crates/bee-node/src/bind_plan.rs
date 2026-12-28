//! Declared UDP listeners and their resolution against one interface snapshot.
//!
//! Declarations are user intent. Resolved addresses describe what is currently possible;
//! losing an interface or its addresses must not discard the declaration.

use bee_core::{Error, Result};
use bee_interface::{Address, InterfaceInfo};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
};

/// UDP listen port used by automatic discovery and portless interface declarations.
pub(crate) const DEFAULT_LISTEN_PORT: u16 = 51830;

/// One user-declared listener. Only the explicit `bind` spelling is represented; automatic
/// selection is kept separately by [`BindPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BindDeclaration {
    Address(SocketAddr),
    Interface { name: String, port: u16 },
}

/// Parsed listener intent, including declarations that currently resolve to nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindPlan {
    pub automatic: bool,
    pub automatic_port: u16,
    pub declarations: Vec<BindDeclaration>,
}

impl BindPlan {
    pub(crate) fn automatic(automatic: bool, declarations: Vec<BindDeclaration>) -> Self {
        Self {
            automatic,
            automatic_port: DEFAULT_LISTEN_PORT,
            declarations,
        }
    }

    pub(crate) fn with_automatic_port(mut self, port: u16) -> Self {
        self.automatic_port = port;
        self
    }
}

/// Why a declaration has no current candidate. Configuration errors are returned as `Err`
/// by resolution and never become waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindWait {
    InterfaceEmpty,
    InterfaceNotFound,
    AutoEmpty,
    AddressUnavailable,
}

impl BindWait {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::InterfaceEmpty => "BIND_INTERFACE_EMPTY",
            Self::InterfaceNotFound => "BIND_INTERFACE_NOT_FOUND",
            Self::AutoEmpty => "BIND_AUTO_EMPTY",
            Self::AddressUnavailable => "BIND_ADDRESS_UNAVAILABLE",
        }
    }
}

/// One resolved listener together with the declaration that owns it. Fixed literals have no
/// device provenance and are never replaced merely because another interface has the same IP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BindCandidate {
    pub address: SocketAddr,
    pub interface: Option<String>,
    pub declaration: Option<usize>,
}

/// Current resolution of a plan. `waits` is ordered like the declarations; an automatic plan
/// has one wait with no declaration index when nothing is eligible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedBinds {
    pub automatic: bool,
    pub literals: Vec<SocketAddr>,
    pub candidates: Vec<BindCandidate>,
    pub waits: Vec<(Option<usize>, BindWait)>,
}

impl ResolvedBinds {
    pub(crate) fn addresses(&self) -> Vec<SocketAddr> {
        self.candidates.iter().map(|candidate| candidate.address).collect()
    }

    pub(crate) fn interfaces(&self) -> Vec<Option<String>> {
        self.candidates
            .iter()
            .map(|candidate| candidate.interface.clone())
            .collect()
    }
}

fn usable(address: &Address) -> bool {
    let ip = address.ip;
    let flags = address.flags;
    !flags.tentative
        && !flags.duplicate
        && !flags.deprecated
        && !(ip.is_ipv6() && flags.temporary)
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast() && ip.octets()[0] != 0 && ip.octets()[0] < 224,
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

fn permitted(interface: &InterfaceInfo) -> bool {
    interface.up && !interface.loopback
}

fn eligible(interface: &InterfaceInfo) -> bool {
    permitted(interface) && bee_interface::is_eligible(interface)
}

fn addresses(interface: &InterfaceInfo) -> Vec<IpAddr> {
    let mut addresses: Vec<_> = interface
        .addresses
        .iter()
        .filter(|address| usable(address))
        .map(|address| address.ip)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

#[derive(Default)]
struct Collector {
    positions: HashMap<SocketAddr, usize>,
    candidates: Vec<BindCandidate>,
}

impl Collector {
    fn push(&mut self, address: SocketAddr, interface: Option<String>, declaration: Option<usize>) {
        if let Some(&index) = self.positions.get(&address) {
            let existing = &mut self.candidates[index];
            if existing.interface.is_none() && interface.is_some() {
                existing.interface = interface;
            }
            return;
        }
        self.positions.insert(address, self.candidates.len());
        self.candidates.push(BindCandidate {
            address,
            interface,
            declaration,
        });
    }
}

/// 自动选择按快照顺序，显式绑定按声明顺序。接口暂缺或没有可用地址时保留等待原因。
pub(crate) fn resolve(plan: &BindPlan, interfaces: &[InterfaceInfo]) -> Result<ResolvedBinds> {
    let mut collector = Collector::default();
    let mut literals = Vec::new();
    let mut waits = Vec::new();
    if plan.automatic {
        for interface in interfaces {
            if !eligible(interface) {
                continue;
            }
            for ip in addresses(interface) {
                collector.push(
                    SocketAddr::new(ip, plan.automatic_port),
                    Some(interface.name.clone()),
                    None,
                );
            }
        }
        if collector.candidates.is_empty() {
            waits.push((None, BindWait::AutoEmpty));
        }
        return Ok(ResolvedBinds {
            automatic: true,
            literals,
            candidates: collector.candidates,
            waits,
        });
    }

    let mut by_name = HashMap::new();
    let mut present = HashSet::new();
    for interface in interfaces {
        by_name.entry(interface.name.as_str()).or_insert(interface);
        if permitted(interface) {
            present.extend(interface.addresses.iter().map(|address| address.ip));
        }
    }
    let mut seen = HashSet::new();
    for (index, declaration) in plan.declarations.iter().enumerate() {
        match declaration {
            BindDeclaration::Address(address) => {
                if !seen.insert(*address) {
                    return Err(Error::Invalid("BAD_BIND_ADDRESSES"));
                }
                literals.push(*address);
                if !address.ip().is_loopback() && !present.contains(&address.ip()) {
                    waits.push((Some(index), BindWait::AddressUnavailable));
                } else {
                    collector.push(*address, None, Some(index));
                }
            }
            BindDeclaration::Interface { name, port } => {
                let Some(&interface) = by_name.get(name.as_str()) else {
                    waits.push((Some(index), BindWait::InterfaceNotFound));
                    continue;
                };
                if !permitted(interface) {
                    waits.push((Some(index), BindWait::InterfaceEmpty));
                    continue;
                }
                let addresses = addresses(interface);
                if addresses.is_empty() {
                    waits.push((Some(index), BindWait::InterfaceEmpty));
                    continue;
                }
                for ip in addresses {
                    collector.push(SocketAddr::new(ip, *port), Some(name.clone()), Some(index));
                }
            }
        }
    }
    Ok(ResolvedBinds {
        automatic: false,
        literals,
        candidates: collector.candidates,
        waits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_interface::{AddressFlags, InterfaceKind, Medium};

    fn interface(name: &str, ips: &[&str], up: bool) -> InterfaceInfo {
        InterfaceInfo {
            name: name.to_owned(),
            stable_id: None,
            index: 1,
            mtu: Some(1500),
            kind: InterfaceKind::Wired,
            up,
            loopback: false,
            point_to_point: false,
            medium: Medium::Ethernet,
            addresses: ips
                .iter()
                .map(|ip| Address {
                    ip: ip.parse().unwrap(),
                    flags: AddressFlags::default(),
                })
                .collect(),
        }
    }

    #[test]
    fn waits_are_per_declaration_and_do_not_hide_other_listeners() {
        let plan = BindPlan::automatic(
            false,
            vec![
                BindDeclaration::Interface {
                    name: "wlan0".into(),
                    port: 42,
                },
                BindDeclaration::Address("192.0.2.10:43".parse().unwrap()),
                BindDeclaration::Interface {
                    name: "eth0".into(),
                    port: 44,
                },
            ],
        );
        let interfaces = [
            interface("wlan0", &[], true),
            interface("eth0", &["10.0.0.2"], true),
            interface("fixed", &["192.0.2.10"], true),
        ];
        let resolved = resolve(&plan, &interfaces).unwrap();
        assert_eq!(resolved.waits, vec![(Some(0), BindWait::InterfaceEmpty)],);
        assert_eq!(
            resolved.candidates,
            vec![
                BindCandidate {
                    address: "192.0.2.10:43".parse().unwrap(),
                    interface: None,
                    declaration: Some(1),
                },
                BindCandidate {
                    address: "10.0.0.2:44".parse().unwrap(),
                    interface: Some("eth0".into()),
                    declaration: Some(2),
                },
            ]
        );
    }

    #[test]
    fn automatic_empty_and_explicit_empty_have_distinct_causes() {
        let interfaces = [interface("eth0", &["fe80::1"], true)];
        let automatic = resolve(&BindPlan::automatic(true, Vec::new()), &interfaces).unwrap();
        assert_eq!(automatic.waits, vec![(None, BindWait::AutoEmpty)]);
        let explicit = BindPlan::automatic(
            false,
            vec![BindDeclaration::Interface {
                name: "eth0".into(),
                port: 42,
            }],
        );
        assert_eq!(
            resolve(&explicit, &interfaces).unwrap().waits,
            vec![(Some(0), BindWait::InterfaceEmpty)]
        );
        let missing = BindPlan::automatic(
            false,
            vec![BindDeclaration::Interface {
                name: "wlan0".into(),
                port: 42,
            }],
        );
        assert_eq!(
            resolve(&missing, &interfaces).unwrap().waits,
            vec![(Some(0), BindWait::InterfaceNotFound)]
        );
    }

    #[test]
    fn resolution_keeps_literal_provenance_and_all_addresses() {
        let plan = BindPlan::automatic(
            false,
            vec![
                BindDeclaration::Interface {
                    name: "dual".into(),
                    port: 42,
                },
                BindDeclaration::Address("10.0.0.1:42".parse().unwrap()),
            ],
        );
        let interfaces = [interface("dual", &["fd20::5", "10.0.0.1", "10.0.0.3"], true)];
        let resolved = resolve(&plan, &interfaces).unwrap();
        assert_eq!(
            resolved.candidates,
            vec![
                BindCandidate {
                    address: "10.0.0.1:42".parse().unwrap(),
                    interface: Some("dual".into()),
                    declaration: Some(0),
                },
                BindCandidate {
                    address: "10.0.0.3:42".parse().unwrap(),
                    interface: Some("dual".into()),
                    declaration: Some(0),
                },
                BindCandidate {
                    address: "[fd20::5]:42".parse().unwrap(),
                    interface: Some("dual".into()),
                    declaration: Some(0),
                },
            ]
        );
        let ips: Vec<String> = (1..=9).map(|i| format!("10.0.1.{i}")).collect();
        let refs: Vec<&str> = ips.iter().map(String::as_str).collect();
        let interfaces = [interface("dual", &refs, true)];
        let plan = BindPlan::automatic(
            false,
            vec![BindDeclaration::Interface {
                name: "dual".into(),
                port: 42,
            }],
        );
        assert_eq!(
            resolve(&plan, &interfaces).unwrap().candidates,
            ips.iter()
                .map(|ip| BindCandidate {
                    address: format!("{ip}:42").parse().unwrap(),
                    interface: Some("dual".into()),
                    declaration: Some(0)
                })
                .collect::<Vec<_>>()
        );
    }
}
