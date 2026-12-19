//! Peer-level path constraints, separate from interface and address-family preferences.

use crate::{Error, NodeId, Result};
use std::collections::BTreeMap;

/// Maximum number of peers in a compiled local policy.
pub const MAX_PATH_PEERS: usize = 128;

/// Route preference or hard hop-count constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutePolicy {
    PreferDirect,
    PreferRelay,
    DirectOnly,
    RelayOnly,
}

/// Hard constraint on the local outer transport's address family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
}

/// Address family of the actual local outer transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

/// Enforcement requested by a governance rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforcement {
    Advisory,
    Guarded,
}

/// Local authority granted to governance path rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAuthority {
    Off,
    Advisory,
    Guarded,
}

/// One explicit local rule shared by a set of peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathRule {
    pub peers: Vec<NodeId>,
    pub route: RoutePolicy,
    pub family: PathFamily,
}

/// Parsed policy; compile it before using peer lookups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathPolicy {
    pub rules: Vec<PathRule>,
}

/// Validated immutable rules and their peer index.
#[derive(Clone, Debug, Default)]
pub struct CompiledPathPolicy {
    rules: Vec<PathRule>,
    peers: BTreeMap<NodeId, usize>,
}

impl PathPolicy {
    /// Consume the parsed rules, rejecting duplicate peers and oversized policies.
    pub fn compile(self) -> Result<CompiledPathPolicy> {
        let mut peers = BTreeMap::new();
        for (index, rule) in self.rules.iter().enumerate() {
            for peer in &rule.peers {
                if peers.insert(*peer, index).is_some() {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "path policy peers",
                        reason: "duplicate peer",
                    }));
                }
                if peers.len() > MAX_PATH_PEERS {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "path policy peers",
                        reason: "peer limit exceeded",
                    }));
                }
            }
        }
        Ok(CompiledPathPolicy {
            rules: self.rules,
            peers,
        })
    }
}

impl CompiledPathPolicy {
    /// Whether no peer has an explicit rule, including declarations with empty peer lists.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Find a peer's rule in logarithmic time, without scanning or allocating.
    pub fn rule_for(&self, peer: &NodeId) -> Option<(&PathRule, RoutePolicy, PathFamily)> {
        let rule = &self.rules[*self.peers.get(peer)?];
        Some((rule, rule.route, rule.family))
    }
}

/// Sources that contributed to an effective rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Local,
    Governance,
    GovernanceDowngraded,
    LocalAndGovernance,
}

/// Composition result. A conflict must reject activation, never fall back to a wider rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effective {
    Rule {
        route: RoutePolicy,
        family: PathFamily,
        origin: Origin,
    },
    Conflict,
}

/// Compose explicit local policy and governance without weakening local hard constraints.
///
/// `None` means neither source applies. Advisory governance contributes only route
/// preferences, never family filters, and loses to every explicit local rule. Guarded
/// governance intersects hard constraints; incompatible route or family constraints return
/// [`Effective::Conflict`]. Local route preferences survive soft governance preferences.
pub fn effective(
    local: Option<&PathRule>,
    governance: Option<(Enforcement, RoutePolicy, PathFamily)>,
    authority: PolicyAuthority,
) -> Option<Effective> {
    let local_effective = || {
        local.map(|rule| Effective::Rule {
            route: rule.route,
            family: rule.family,
            origin: Origin::Local,
        })
    };
    let Some((enforcement, route, family)) = governance else {
        return local_effective();
    };
    if authority == PolicyAuthority::Off {
        return local_effective();
    }
    if authority == PolicyAuthority::Advisory || enforcement == Enforcement::Advisory {
        return local_effective().or(Some(Effective::Rule {
            route: preference(route),
            family: PathFamily::Any,
            origin: if enforcement == Enforcement::Guarded {
                Origin::GovernanceDowngraded
            } else {
                Origin::Governance
            },
        }));
    }
    let Some(local) = local else {
        return Some(Effective::Rule {
            route,
            family,
            origin: Origin::Governance,
        });
    };
    let merged_route = match (local.route, route) {
        (RoutePolicy::DirectOnly, RoutePolicy::RelayOnly)
        | (RoutePolicy::RelayOnly, RoutePolicy::DirectOnly) => return Some(Effective::Conflict),
        (RoutePolicy::DirectOnly | RoutePolicy::RelayOnly, _) => local.route,
        (_, RoutePolicy::DirectOnly | RoutePolicy::RelayOnly) => route,
        _ => local.route,
    };
    let merged_family = match (local.family, family) {
        (PathFamily::Ipv4Only, PathFamily::Ipv6Only)
        | (PathFamily::Ipv6Only, PathFamily::Ipv4Only) => return Some(Effective::Conflict),
        (PathFamily::Any, _) => family,
        _ => local.family,
    };
    Some(Effective::Rule {
        route: merged_route,
        family: merged_family,
        origin: if (merged_route, merged_family) == (local.route, local.family) {
            Origin::Local
        } else {
            Origin::LocalAndGovernance
        },
    })
}

const fn preference(route: RoutePolicy) -> RoutePolicy {
    match route {
        RoutePolicy::DirectOnly | RoutePolicy::PreferDirect => RoutePolicy::PreferDirect,
        RoutePolicy::RelayOnly | RoutePolicy::PreferRelay => RoutePolicy::PreferRelay,
    }
}

/// Whether a route permits this hop count. A direct path has exactly one hop.
pub const fn allows_hop_count(route: RoutePolicy, hops: usize) -> bool {
    match route {
        RoutePolicy::DirectOnly => hops == 1,
        RoutePolicy::RelayOnly => hops >= 2,
        RoutePolicy::PreferDirect | RoutePolicy::PreferRelay => true,
    }
}

/// Whether a peer rule permits this local outer transport family.
pub const fn allows_family(family: PathFamily, outer: Family) -> bool {
    matches!(
        (family, outer),
        (PathFamily::Any, _)
            | (PathFamily::Ipv4Only, Family::Ipv4)
            | (PathFamily::Ipv6Only, Family::Ipv6)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_policy_means_no_indexed_peers() {
        assert!(CompiledPathPolicy::default().is_empty());
        let mut rule = PathRule {
            peers: vec![],
            route: RoutePolicy::DirectOnly,
            family: PathFamily::Ipv4Only,
        };
        assert!(
            PathPolicy {
                rules: vec![rule.clone()],
            }
            .compile()
            .unwrap()
            .is_empty()
        );
        rule.peers.push([1; 32]);
        assert!(
            !PathPolicy { rules: vec![rule] }
                .compile()
                .unwrap()
                .is_empty()
        );
    }

    const ROUTES: [RoutePolicy; 4] = [
        RoutePolicy::PreferDirect,
        RoutePolicy::PreferRelay,
        RoutePolicy::DirectOnly,
        RoutePolicy::RelayOnly,
    ];
    const FAMILIES: [PathFamily; 3] = [PathFamily::Any, PathFamily::Ipv4Only, PathFamily::Ipv6Only];
    const AUTHORITIES: [PolicyAuthority; 3] = [
        PolicyAuthority::Off,
        PolicyAuthority::Advisory,
        PolicyAuthority::Guarded,
    ];

    fn rule(route: RoutePolicy, family: PathFamily) -> PathRule {
        PathRule {
            peers: vec![],
            route,
            family,
        }
    }

    fn result(route: RoutePolicy, family: PathFamily, origin: Origin) -> Option<Effective> {
        Some(Effective::Rule {
            route,
            family,
            origin,
        })
    }

    #[test]
    fn compiled_lookup_expands_groups_and_preserves_rule_identity() {
        let policy = PathPolicy {
            rules: vec![
                PathRule {
                    peers: vec![[1; 32], [2; 32]],
                    route: RoutePolicy::RelayOnly,
                    family: PathFamily::Ipv6Only,
                },
                PathRule {
                    peers: vec![[3; 32]],
                    route: RoutePolicy::PreferDirect,
                    family: PathFamily::Ipv4Only,
                },
            ],
        }
        .compile()
        .unwrap();
        let (first, route, family) = policy.rule_for(&[1; 32]).unwrap();
        let (second, _, _) = policy.rule_for(&[2; 32]).unwrap();
        assert!(std::ptr::eq(first, second));
        assert_eq!(route, RoutePolicy::RelayOnly);
        assert_eq!(family, PathFamily::Ipv6Only);
        let (_, route, family) = policy.rule_for(&[3; 32]).unwrap();
        assert_eq!(route, RoutePolicy::PreferDirect);
        assert_eq!(family, PathFamily::Ipv4Only);
        assert_eq!(policy.rule_for(&[4; 32]), None);
        assert_eq!(
            PathPolicy::default().compile().unwrap().rule_for(&[1; 32]),
            None
        );
    }

    #[test]
    fn compile_rejects_duplicate_peers_within_and_across_rules() {
        let mut first = rule(RoutePolicy::DirectOnly, PathFamily::Any);
        first.peers = vec![[1; 32], [1; 32]];
        assert!(matches!(
            PathPolicy { rules: vec![first] }.compile(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "path policy peers",
                reason: "duplicate peer"
            }))
        ));
        let mut first = rule(RoutePolicy::PreferDirect, PathFamily::Any);
        first.peers = vec![[1; 32]];
        let mut second = rule(RoutePolicy::RelayOnly, PathFamily::Ipv6Only);
        second.peers = vec![[1; 32]];
        assert!(matches!(
            PathPolicy {
                rules: vec![first, second]
            }
            .compile(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "path policy peers",
                reason: "duplicate peer"
            }))
        ));
    }

    #[test]
    fn compile_bounds_expanded_peers_across_rules() {
        let rules: Vec<_> = (0..MAX_PATH_PEERS)
            .map(|id| PathRule {
                peers: vec![[id as u8; 32]],
                route: RoutePolicy::PreferDirect,
                family: PathFamily::Any,
            })
            .collect();
        let compiled = PathPolicy {
            rules: rules.clone(),
        }
        .compile()
        .unwrap();
        for (id, rule) in rules.iter().enumerate() {
            assert_eq!(compiled.rule_for(&[id as u8; 32]).unwrap().0, rule);
        }
        let mut rules = rules;
        rules[0].peers.push([MAX_PATH_PEERS as u8; 32]);
        assert!(matches!(
            PathPolicy { rules }.compile(),
            Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "path policy peers",
                reason: "peer limit exceeded"
            }))
        ));
    }

    #[test]
    fn absent_governance_preserves_every_local_rule() {
        for authority in AUTHORITIES {
            assert_eq!(effective(None, None, authority), None);
            for route in ROUTES {
                for family in FAMILIES {
                    assert_eq!(
                        effective(Some(&rule(route, family)), None, authority),
                        result(route, family, Origin::Local)
                    );
                }
            }
        }
    }

    #[test]
    fn off_ignores_all_governance_constraints() {
        for enforcement in [Enforcement::Advisory, Enforcement::Guarded] {
            for route in ROUTES {
                for family in FAMILIES {
                    let governance = Some((enforcement, route, family));
                    assert_eq!(effective(None, governance, PolicyAuthority::Off), None);
                    for local_route in ROUTES {
                        for local_family in FAMILIES {
                            assert_eq!(
                                effective(
                                    Some(&rule(local_route, local_family)),
                                    governance,
                                    PolicyAuthority::Off,
                                ),
                                result(local_route, local_family, Origin::Local)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn advisory_governance_is_soft_and_loses_to_explicit_local_rules() {
        let cases = [
            (
                PolicyAuthority::Advisory,
                Enforcement::Advisory,
                Origin::Governance,
            ),
            (
                PolicyAuthority::Guarded,
                Enforcement::Advisory,
                Origin::Governance,
            ),
            (
                PolicyAuthority::Advisory,
                Enforcement::Guarded,
                Origin::GovernanceDowngraded,
            ),
        ];
        let expected_routes = [
            RoutePolicy::PreferDirect,
            RoutePolicy::PreferRelay,
            RoutePolicy::PreferDirect,
            RoutePolicy::PreferRelay,
        ];
        for (authority, enforcement, origin) in cases {
            for (route, expected_route) in ROUTES.into_iter().zip(expected_routes) {
                for family in FAMILIES {
                    let governance = Some((enforcement, route, family));
                    assert_eq!(
                        effective(None, governance, authority),
                        result(expected_route, PathFamily::Any, origin)
                    );
                    for local_route in ROUTES {
                        for local_family in FAMILIES {
                            assert_eq!(
                                effective(
                                    Some(&rule(local_route, local_family)),
                                    governance,
                                    authority,
                                ),
                                result(local_route, local_family, Origin::Local)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn guarded_governance_without_local_rule_keeps_hard_constraints() {
        for route in ROUTES {
            for family in FAMILIES {
                assert_eq!(
                    effective(
                        None,
                        Some((Enforcement::Guarded, route, family)),
                        PolicyAuthority::Guarded,
                    ),
                    result(route, family, Origin::Governance)
                );
            }
        }
    }

    #[test]
    fn guarded_intersection_never_widens_local_and_rejects_empty_intersections() {
        use PathFamily::{Any, Ipv4Only, Ipv6Only};
        use RoutePolicy::{DirectOnly, PreferDirect, PreferRelay, RelayOnly};

        // Rows are local constraints, columns governance. None is an empty intersection.
        let route_intersections = [
            [
                Some(PreferDirect),
                Some(PreferDirect),
                Some(DirectOnly),
                Some(RelayOnly),
            ],
            [
                Some(PreferRelay),
                Some(PreferRelay),
                Some(DirectOnly),
                Some(RelayOnly),
            ],
            [Some(DirectOnly), Some(DirectOnly), Some(DirectOnly), None],
            [Some(RelayOnly), Some(RelayOnly), None, Some(RelayOnly)],
        ];
        let family_intersections = [
            [Some(Any), Some(Ipv4Only), Some(Ipv6Only)],
            [Some(Ipv4Only), Some(Ipv4Only), None],
            [Some(Ipv6Only), None, Some(Ipv6Only)],
        ];
        for (local_index, local_route) in ROUTES.into_iter().enumerate() {
            for (governance_index, governance_route) in ROUTES.into_iter().enumerate() {
                for (local_family_index, local_family) in FAMILIES.into_iter().enumerate() {
                    for (governance_family_index, governance_family) in
                        FAMILIES.into_iter().enumerate()
                    {
                        let expected = match (
                            route_intersections[local_index][governance_index],
                            family_intersections[local_family_index][governance_family_index],
                        ) {
                            (Some(route), Some(family)) => result(
                                route,
                                family,
                                if (route, family) == (local_route, local_family) {
                                    Origin::Local
                                } else {
                                    Origin::LocalAndGovernance
                                },
                            ),
                            _ => Some(Effective::Conflict),
                        };
                        assert_eq!(
                            effective(
                                Some(&rule(local_route, local_family)),
                                Some((Enforcement::Guarded, governance_route, governance_family)),
                                PolicyAuthority::Guarded,
                            ),
                            expected,
                            "local={local_route:?}/{local_family:?}, governance={governance_route:?}/{governance_family:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn hop_constraints_cover_zero_direct_relay_and_large_paths() {
        for hops in [0, 1, 2, 3, usize::MAX] {
            assert!(allows_hop_count(RoutePolicy::PreferDirect, hops));
            assert!(allows_hop_count(RoutePolicy::PreferRelay, hops));
            assert_eq!(allows_hop_count(RoutePolicy::DirectOnly, hops), hops == 1);
            assert_eq!(allows_hop_count(RoutePolicy::RelayOnly, hops), hops >= 2);
        }
    }

    #[test]
    fn family_constraints_filter_only_the_requested_outer_family() {
        let cases = [
            (PathFamily::Any, Family::Ipv4, true),
            (PathFamily::Any, Family::Ipv6, true),
            (PathFamily::Ipv4Only, Family::Ipv4, true),
            (PathFamily::Ipv4Only, Family::Ipv6, false),
            (PathFamily::Ipv6Only, Family::Ipv4, false),
            (PathFamily::Ipv6Only, Family::Ipv6, true),
        ];
        for (policy, outer, expected) in cases {
            assert_eq!(allows_family(policy, outer), expected);
        }
    }
}
