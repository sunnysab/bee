//! Pure units plus one opt-in owned-kernel test launched only by the isolated harness.
use super::*;
use std::net::Ipv4Addr;

fn ips(names: &[&str]) -> Vec<IpAddr> {
    names.iter().map(|name| name.parse().unwrap()).collect()
}

fn set(names: &[&str]) -> BTreeSet<IpAddr> {
    ips(names).into_iter().collect()
}

fn prefixes(names: &[&str]) -> BTreeSet<CidrPrefix> {
    names
        .iter()
        .map(|name| {
            let (address, len) = name.split_once('/').unwrap_or((name, ""));
            let len = if len.is_empty() {
                if address.contains(':') { 128 } else { 32 }
            } else {
                len.parse().unwrap()
            };
            CidrPrefix::new(address.parse().unwrap(), len).unwrap()
        })
        .collect()
}

fn desired(version: u64, addresses: &[&str], routes: &[&str]) -> Desired {
    Desired {
        version,
        addresses: set(addresses),
        routes: prefixes(routes),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    }
}

fn count(total: u32) -> BTreeSet<IpAddr> {
    (0..total)
        .map(|index| {
            IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ))
        })
        .collect()
}

#[test]
#[ignore = "requires scripts/owned-netns-test.py inside a fresh user/network namespace"]
fn actual_owned_dual_stack_replacement_and_fencing() {
    assert_eq!(std::env::var("BEE_TEST_OWNED_KERNEL").as_deref(), Ok("1"));
    let pid = std::env::var("BEE_TEST_OWNED_ROUTES_PID")
        .unwrap()
        .parse()
        .unwrap();
    let inode = std::env::var("BEE_TEST_OWNED_ROUTES_INODE")
        .unwrap()
        .parse()
        .unwrap();
    let _tun = crate::tun::Tun::open_in_owned_namespace(pid, inode, "route_test0").unwrap();
    let mut routes = Routes::new(pid, inode, "route_test0").unwrap();
    let inspect = || {
        in_owned_namespace(pid, inode, move || {
            let mut values = Vec::new();
            for args in [
                vec!["-j", "address", "show", "dev", "route_test0"],
                vec!["-j", "-4", "route", "show", "dev", "route_test0"],
                vec!["-j", "-6", "route", "show", "dev", "route_test0"],
            ] {
                let output = Command::new("timeout")
                    .arg("5s")
                    .arg("ip")
                    .args(args)
                    .output()?;
                if !output.status.success() {
                    return Err(Error::Invalid("MANAGEMENT_KERNEL_INSPECTION_FAILED"));
                }
                values.push(
                    serde_json::from_slice::<serde_json::Value>(&output.stdout)
                        .map_err(|_| Error::Invalid("MANAGEMENT_KERNEL_JSON"))?,
                );
            }
            Ok(values)
        })
        .unwrap()
    };
    routes
        .apply(&desired(
            1,
            &["10.81.0.1", "fd81::1"],
            &["10.81.0.2", "fd81::2"],
        ))
        .unwrap();
    let first = inspect();
    println!("MANAGEMENT_KERNEL_FIRST:{}", serde_json::json!(first));
    assert!(
        first[0][0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .any(|address| address["local"] == "10.81.0.1")
    );
    routes
        .apply(&desired(
            2,
            &["10.81.0.3", "fd81::3"],
            &["10.81.0.4", "fd81::4"],
        ))
        .unwrap();
    let second = inspect();
    println!("MANAGEMENT_KERNEL_RENUMBERED:{}", serde_json::json!(second));
    let local: Vec<_> = second[0][0]["addr_info"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|address| address["local"].as_str())
        .collect();
    assert!(local.contains(&"10.81.0.3") && local.contains(&"fd81::3"));
    assert!(!local.contains(&"10.81.0.1") && !local.contains(&"fd81::1"));
    for (index, old, new) in [(1, "10.81.0.2", "10.81.0.4"), (2, "fd81::2", "fd81::4")] {
        let destinations: Vec<_> = second[index]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|route| route["dst"].as_str())
            .map(|dst| dst.split('/').next().unwrap())
            .collect();
        assert!(!destinations.contains(&old));
        assert!(destinations.contains(&new));
        assert!(!destinations.contains(&"default"));
    }
    routes.fence().unwrap();
    assert_eq!(routes.version(), None);
    let fenced = inspect();
    println!("MANAGEMENT_KERNEL_FENCED:{}", serde_json::json!(fenced));
    assert!(fenced[1].as_array().unwrap().is_empty());
    assert!(fenced[2].as_array().unwrap().iter().all(|route| {
        route["dst"]
            .as_str()
            .is_some_and(|dst| dst.starts_with("fe80:"))
    }));
    assert!(
        fenced[0][0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .all(|address| address["scope"] == "link")
    );
    routes
        .apply(&desired(
            2,
            &["10.81.0.3", "fd81::3"],
            &["10.81.0.4", "fd81::4"],
        ))
        .unwrap();
    assert_eq!(routes.version(), Some(2));
    assert!(
        Routes::new(pid, inode + 1, "route_test0")
            .unwrap()
            .apply(&desired(1, &[], &[]))
            .is_err()
    );
}

#[test]
fn desired_accepts_host_unicast_and_unique_local_six_only() {
    assert!(
        desired(1, &["10.20.0.1", "fc00::1"], &["10.20.0.2", "fd00::2"])
            .validate()
            .is_ok()
    );
    // Addresses stay host unicast with ULA-only IPv6; a route may be any steerable prefix,
    // which is what a published subnet or an exit default needs.
    for bad in [
        "0.0.0.0",         // unspecified
        "127.0.0.1",       // loopback
        "224.0.0.1",       // multicast
        "255.255.255.255", // broadcast
        "::",              // unspecified
        "::1",             // loopback
        "fe80::1",         // link-local, not unique-local
        "2001:db8::1",     // global
        "ff02::1",         // multicast
    ] {
        assert!(
            matches!(
                desired(1, &[bad], &[]).validate(),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "owned addresses or routes",
                    ..
                }))
            ),
            "{bad}"
        );
    }
    for bad in [
        "0.0.0.0",         // unspecified
        "127.0.0.1",       // loopback
        "224.0.0.1",       // multicast
        "255.255.255.255", // broadcast
        "169.254.1.1",     // link-local
        "::",              // unspecified
        "::1",             // loopback
        "fe80::1",         // link-local
        "ff02::1",         // multicast
    ] {
        assert!(
            matches!(
                desired(1, &[], &[bad]).validate(),
                Err(Error::Decode(DecodeError::InvalidValue {
                    field: "owned addresses or routes",
                    ..
                }))
            ),
            "{bad}"
        )
    }
    // A wider prefix and a default are routable; a global IPv6 prefix is a legitimate exit.
    for good in [
        "10.20.0.0/16",
        "0.0.0.0/0",
        "fd00::/64",
        "::/0",
        "2001:db8::/32",
    ] {
        assert!(desired(1, &[], &[good]).validate().is_ok(), "{good}");
    }
}

#[test]
fn desired_rejects_overlap_and_oversized_sets() {
    assert!(matches!(
        desired(1, &["10.20.0.1"], &["10.20.0.1"]).validate(),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "owned routes",
            ..
        }))
    ));
    let limit = u32::try_from(MAX_ENTRIES).unwrap();
    let full = Desired {
        version: 1,
        addresses: count(limit),
        routes: BTreeSet::new(),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    };
    assert_eq!(full.addresses.len(), MAX_ENTRIES);
    assert!(full.validate().is_ok());
    let over = Desired {
        version: 1,
        addresses: count(limit + 1),
        routes: BTreeSet::new(),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    };
    assert!(matches!(
        over.validate(),
        Err(Error::Host(HostError::OwnedRoutesTooLarge))
    ));
    let routes = Desired {
        version: 1,
        addresses: BTreeSet::new(),
        routes: count(limit + 1)
            .iter()
            .flat_map(|address| prefixes(&[&address.to_string()]))
            .collect(),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    };
    assert!(routes.validate().is_err());
}

#[test]
fn prefixes_are_single_host_and_family_is_explicit() {
    assert_eq!(host_prefix("10.20.0.1".parse().unwrap()), "10.20.0.1/32");
    assert_eq!(host_prefix("fc00::1".parse().unwrap()), "fc00::1/128");
    assert_eq!(family("10.20.0.1".parse().unwrap()), "-4");
    assert_eq!(family("fc00::1".parse().unwrap()), "-6");
}

#[test]
fn interface_names_are_strict_ascii_constants() {
    for name in ["bee0", "m", "tun_1", "_", "0123456789abcde"] {
        assert!(Routes::new(1, 1, name).is_ok(), "{name}");
    }
    for name in [
        "",
        "0123456789abcdef",
        "tun-0",
        "tun.0",
        "tun 0",
        "tünn",
        "tun:0",
        "-6",
    ] {
        assert!(Routes::new(1, 1, name).is_err(), "{name}");
    }
}

#[test]
fn delta_withdraws_stale_entries_and_never_repeats_shared_ones() {
    let addresses = set(&["10.20.0.1", "fc00::1"]);
    let routes = prefixes(&["10.20.0.2", "fc00::2"]);
    let next = desired(2, &["fc00::1", "10.20.0.3"], &["fc00::2", "fd00::3"]);
    let diff = delta(&addresses, &routes, &next);
    assert_eq!(
        diff.stale_routes.into_iter().collect::<BTreeSet<_>>(),
        prefixes(&["10.20.0.2"])
    );
    assert_eq!(diff.stale_addresses, ips(&["10.20.0.1"]));
    assert_eq!(diff.new_addresses, ips(&["10.20.0.3"]));
    assert_eq!(
        diff.new_routes.into_iter().collect::<BTreeSet<_>>(),
        prefixes(&["fd00::3"])
    );
    // Same content again is an empty delta, so a retry of a completed version does nothing.
    let same = Desired {
        version: 3,
        addresses: next.addresses.clone(),
        routes: next.routes.clone(),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    };
    let diff = delta(&same.addresses, &same.routes, &same);
    assert!(
        diff.stale_routes.is_empty()
            && diff.stale_addresses.is_empty()
            && diff.new_addresses.is_empty()
            && diff.new_routes.is_empty()
    );
}

#[test]
fn an_unchanged_materialized_view_never_spawns_an_ip_command() {
    let mut routes = Routes::new(0, 0, "route_test0").unwrap();
    let view = desired(7, &["10.20.0.1"], &["10.20.0.2"]);
    routes.addresses = view.addresses.clone();
    routes.routes = view.routes.clone();
    routes.version = Some(7);
    routes.accepted = Some((
        7,
        Pinned {
            addresses: view.addresses.clone(),
            routes: view.routes.clone(),
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        },
    ));
    routes.apply(&view).unwrap();
    assert_eq!(routes.version(), Some(7));
}

#[test]
fn a_same_version_rewrite_is_refused_while_a_new_version_is_not() {
    let mut routes = Routes::new(1, 1, "bee0").unwrap();
    assert_eq!(routes.version(), None);
    routes.accepted = Some((
        3,
        Pinned {
            addresses: set(&["10.20.0.1"]),
            routes: prefixes(&["10.20.0.2"]),
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        },
    ));
    assert!(
        routes
            .check_version(&desired(3, &["10.20.0.1"], &["10.20.0.2"]))
            .is_ok()
    );
    for rewritten in [
        desired(3, &["10.20.0.1"], &[]),
        desired(3, &[], &["10.20.0.2"]),
        desired(3, &["10.20.0.9"], &["10.20.0.2"]),
    ] {
        assert!(
            matches!(
                routes.check_version(&rewritten),
                Err(Error::Host(HostError::OwnedRoutesVersionConflict))
            ),
            "{rewritten:?}"
        );
    }
    assert!(
        routes
            .check_version(&desired(4, &["10.20.0.9"], &[]))
            .is_ok()
    );
}

#[test]
fn host_install_version_tracks_the_route_restored_after_endpoint_removal() {
    let mut routes = Routes::new(1, 1, "bee0").unwrap();
    let mut before = desired(0, &["172.29.0.1"], &[]);
    routes.assign_host_version(&mut before).unwrap();
    assert_eq!(before.version, 1);
    routes.accepted = Some((
        before.version,
        Pinned {
            addresses: before.addresses.clone(),
            routes: before.routes.clone(),
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        },
    ));
    let mut unchanged = before.clone();
    routes.assign_host_version(&mut unchanged).unwrap();
    assert_eq!(unchanged.version, before.version);

    // 底层端点消失，原先被排除的前缀恢复，治理地址与路由来源本身未变。
    let mut restored = Desired {
        routes: prefixes(&["10.42.0.0/24"]),
        ..before
    };
    assert!(matches!(
        routes.check_version(&restored),
        Err(Error::Host(HostError::OwnedRoutesVersionConflict))
    ));
    routes.assign_host_version(&mut restored).unwrap();
    assert_eq!(restored.version, 2);
    routes.check_version(&restored).unwrap();
}

/// An unverified pid must fail before `ip` is spawned, and the completed state and version stay
/// exactly where they were: nothing is claimed as applied.
#[test]
fn a_failed_apply_changes_neither_the_state_nor_the_version() {
    let mut routes = Routes::new(u32::MAX, 1, "bee0").unwrap();
    assert!(
        routes
            .apply(&desired(1, &["10.20.0.1"], &["10.20.0.2"]))
            .is_err()
    );
    assert_eq!(routes.version(), None);
    assert!(routes.addresses.is_empty() && routes.routes.is_empty());
}

/// A version bump that drops two of four routes must withdraw exactly those two: the shared routes
/// stay installed, the addresses are untouched, and the completed version advances to 2.
#[test]
#[ignore = "requires scripts/owned-netns-test.py inside a fresh user/network namespace"]
fn actual_owned_partial_route_withdrawal_keeps_the_other() {
    assert_eq!(std::env::var("BEE_TEST_OWNED_KERNEL").as_deref(), Ok("1"));
    let pid = std::env::var("BEE_TEST_OWNED_ROUTES_PID")
        .unwrap()
        .parse()
        .unwrap();
    let inode = std::env::var("BEE_TEST_OWNED_ROUTES_INODE")
        .unwrap()
        .parse()
        .unwrap();
    let _tun = crate::tun::Tun::open_in_owned_namespace(pid, inode, "route_test0").unwrap();
    let mut routes = Routes::new(pid, inode, "route_test0").unwrap();
    let inspect = || {
        in_owned_namespace(pid, inode, move || {
            let mut values = Vec::new();
            for args in [
                vec!["-j", "address", "show", "dev", "route_test0"],
                vec!["-j", "-4", "route", "show", "dev", "route_test0"],
                vec!["-j", "-6", "route", "show", "dev", "route_test0"],
            ] {
                let output = Command::new("timeout")
                    .arg("5s")
                    .arg("ip")
                    .args(args)
                    .output()?;
                if !output.status.success() {
                    return Err(Error::Invalid("MANAGEMENT_KERNEL_INSPECTION_FAILED"));
                }
                values.push(
                    serde_json::from_slice::<serde_json::Value>(&output.stdout)
                        .map_err(|_| Error::Invalid("MANAGEMENT_KERNEL_JSON"))?,
                );
            }
            Ok(values)
        })
        .unwrap()
    };
    let locals = |view: &[serde_json::Value]| {
        view[0][0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|address| address["local"].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let destinations = |view: &[serde_json::Value], index: usize| {
        view[index]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|route| route["dst"].as_str())
            .map(|dst| dst.split('/').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    routes
        .apply(&desired(
            1,
            &["10.81.0.11", "fd81::11"],
            &["10.81.0.12", "10.81.0.13", "fd81::12", "fd81::13"],
        ))
        .unwrap();
    let first = inspect();
    println!("PARTIAL_FIRST:{}", serde_json::json!(first));
    assert_eq!(routes.version(), Some(1));
    for dst in ["10.81.0.12", "10.81.0.13"] {
        assert!(destinations(&first, 1).iter().any(|it| it == dst), "{dst}");
    }
    for dst in ["fd81::12", "fd81::13"] {
        assert!(destinations(&first, 2).iter().any(|it| it == dst), "{dst}");
    }
    for address in ["10.81.0.11", "fd81::11"] {
        assert!(locals(&first).iter().any(|it| it == address), "{address}");
    }
    routes
        .apply(&desired(
            2,
            &["10.81.0.11", "fd81::11"],
            &["10.81.0.12", "fd81::12"],
        ))
        .unwrap();
    let second = inspect();
    println!("PARTIAL_SECOND:{}", serde_json::json!(second));
    assert_eq!(routes.version(), Some(2));
    let v4 = destinations(&second, 1);
    let v6 = destinations(&second, 2);
    assert!(v4.iter().any(|dst| dst == "10.81.0.12"));
    assert!(!v4.iter().any(|dst| dst == "10.81.0.13"));
    assert!(v6.iter().any(|dst| dst == "fd81::12"));
    assert!(!v6.iter().any(|dst| dst == "fd81::13"));
    let kept = locals(&second);
    assert!(kept.iter().any(|address| address == "10.81.0.11"));
    assert!(kept.iter().any(|address| address == "fd81::11"));
    routes.fence().unwrap();
    assert_eq!(routes.version(), None);
    let fenced = inspect();
    println!("PARTIAL_FENCED:{}", serde_json::json!(fenced));
    assert!(fenced[1].as_array().unwrap().is_empty());
    assert!(fenced[2].as_array().unwrap().iter().all(|route| {
        route["dst"]
            .as_str()
            .is_some_and(|dst| dst.starts_with("fe80:"))
    }));
    assert!(
        fenced[0][0]["addr_info"]
            .as_array()
            .unwrap()
            .iter()
            .all(|address| address["scope"] == "link")
    );
}

/// 网关计划只装「通往别处」的前缀：本机自己发布的前缀是本机已有的网络，默认路由更不能
/// 装进下发链路的 TUN，否则出口节点会把自己所有公网流量再绕回 mesh。
#[test]
fn gateway_routes_skip_published_prefixes_and_the_default_route() {
    let advertised = prefixes(&["10.30.0.0/24", "0.0.0.0/0", "192.168.5.0/24"]);
    let published = prefixes(&["192.168.5.0/24"]);
    let selected: BTreeSet<_> = advertised
        .iter()
        .copied()
        .filter(|prefix| !prefix.is_default() && !published.iter().any(|own| own.overlaps(prefix)))
        .collect();
    assert_eq!(
        selected.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["10.30.0.0/24"]
    );
}

/// 内核转发开关与 NAT 必须成对出现：只有 NAT 而没有转发，回包永远出不去。
#[test]
fn desired_refuses_nat_without_forwarding() {
    let mut plan = Desired {
        version: 1,
        addresses: BTreeSet::new(),
        routes: BTreeSet::new(),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: prefixes(&["10.30.0.0/24"]),
        forward: false,
    };
    assert!(matches!(
        plan.validate(),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "owned masquerade routes",
            ..
        }))
    ));
    plan.forward = true;
    assert!(plan.validate().is_ok());
}

/// 子网前缀与默认路由都必须能进 `Desired`，但保留地址不能。
#[test]
fn gateway_prefixes_are_routable_but_reserved_ones_are_not() {
    let accepted = Desired {
        version: 1,
        addresses: BTreeSet::new(),
        routes: prefixes(&["10.30.0.0/24", "0.0.0.0/0", "fc00:30::/48"]),
        peering_routes: BTreeSet::new(),
        peering_sources: BTreeSet::new(),
        masquerade: BTreeSet::new(),
        forward: false,
    };
    assert!(accepted.validate().is_ok());

    for reserved in ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "fe80::/10"] {
        let refused = Desired {
            version: 1,
            addresses: BTreeSet::new(),
            routes: prefixes(&[reserved]),
            peering_routes: BTreeSet::new(),
            peering_sources: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        };
        assert!(
            refused.validate().is_err(),
            "{reserved} must not be routable through the mesh"
        );
    }
}

/// 主机前缀的 argv 拼写必须与改动前逐字相同：既有部署的 `ip route` 行为不能变。
#[test]
fn host_prefix_spelling_is_unchanged() {
    for (address, expected) in [("10.20.0.1", "10.20.0.1/32"), ("fc00::1", "fc00::1/128")] {
        assert_eq!(host_prefix(address.parse().unwrap()), expected);
        let prefix = CidrPrefix::new(
            address.parse().unwrap(),
            if address.contains(':') { 128 } else { 32 },
        )
        .unwrap();
        assert_eq!(prefix.to_string(), expected);
    }
}

#[test]
fn desired_keeps_private_peering_routes_disjoint_from_local_and_main_routes() {
    let mut covered = desired(1, &["10.20.0.1"], &["10.20.0.2"]);
    covered.peering_routes = prefixes(&["10.20.0.0/16"]);
    covered.peering_sources = prefixes(&["10.21.0.0/16"]);
    assert!(matches!(
        covered.validate(),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "owned peering routes",
            reason: "route covers a local address"
        }))
    ));

    let mut overlap = desired(1, &[], &["10.20.0.0/24"]);
    overlap.peering_routes = prefixes(&["10.20.0.0/16"]);
    assert!(matches!(
        overlap.validate(),
        Err(Error::Decode(DecodeError::InvalidValue {
            field: "owned peering routes",
            reason: "route overlaps main route"
        }))
    ));

    let mut default = desired(1, &[], &[]);
    default.peering_routes = prefixes(&["0.0.0.0/0"]);
    assert!(default.validate().is_err());

    let mut valid = desired(1, &["10.20.0.1"], &["10.20.0.2"]);
    valid.peering_routes = prefixes(&["10.99.0.0/16"]);
    valid.peering_sources = prefixes(&["10.20.0.0/16"]);
    assert!(valid.validate().is_ok());
}

#[test]
fn owned_namespace_refuses_private_peering_routes() {
    let mut routes = Routes::new(1, 1, "bee0").unwrap();
    let mut view = desired(1, &["10.20.0.1"], &["10.20.0.2"]);
    view.peering_sources = prefixes(&["10.20.0.0/16"]);
    assert!(matches!(
        routes.apply(&view),
        Err(Error::Host(HostError::PolicyRoutingUnconfigured))
    ));
}
