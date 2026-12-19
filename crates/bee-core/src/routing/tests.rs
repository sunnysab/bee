use super::*;

fn ip(addr: &str) -> IpAddr {
    addr.parse().unwrap()
}

fn prefix(addr: &str, len: u8) -> CidrPrefix {
    CidrPrefix::new(ip(addr), len).unwrap()
}

fn group(name: &str) -> AdvertiseGroup {
    AdvertiseGroup::new(name).unwrap()
}

fn ad(addr: &str, len: u8, peer: u8, name: &str) -> RouteAdvertisement {
    RouteAdvertisement {
        prefix: prefix(addr, len),
        advertiser: [peer; 32],
        group: group(name),
        mode: AdvertiseMode::Failover,
        metric: 10,
        masquerade: false,
        sequence: 1,
        expires_at_ms: 100,
    }
}

fn healthy(peer: u8, rtt_us: Option<u64>) -> PeerHealth {
    PeerHealth {
        node: [peer; 32],
        reachable: true,
        rtt_us,
    }
}

fn subnet_policy() -> AcceptPolicy {
    AcceptPolicy {
        accept_subnets: true,
        ..Default::default()
    }
}

#[test]
fn canonical_cidrs_include_defaults_and_host_routes() {
    for (addr, len) in [
        ("10.1.2.3", 24),
        ("0.0.0.1", 0),
        ("0.0.0.0", 33),
        ("2001:db8::1", 64),
        ("::1", 0),
        ("::", 129),
        ("::", 255),
    ] {
        assert!(CidrPrefix::new(ip(addr), len).is_err(), "{addr}/{len}");
    }
    let v4 = prefix("0.0.0.0", 0);
    let v6 = prefix("::", 0);
    let host4 = prefix("192.168.1.1", 32);
    let host6 = prefix("fd00::ffff", 128);
    assert!(v4.is_default() && v6.is_default());
    assert!(!v4.overlaps(&v6) && !v6.overlaps(&v4));
    assert!(v4.contains(host4.addr()) && v6.contains(host6.addr()));
    assert!(v4.overlaps(&host4) && host6.overlaps(&v6));
    assert!(!v4.contains(host6.addr()) && !v6.contains(host4.addr()));
    assert!(host4.contains(ip("192.168.1.1")) && !host4.contains(ip("192.168.1.2")));
    assert!(host6.contains(ip("fd00::ffff")) && !host6.contains(ip("fd00::fffe")));
    assert_eq!(host4.prefix_len(), 32);
    assert_eq!(host6.prefix_len(), 128);
    assert!(prefix("192.168.1.0", 24).overlaps(&prefix("192.168.1.128", 25)));
    assert!(!prefix("192.168.1.0", 25).overlaps(&prefix("192.168.1.128", 25)));
    assert!(prefix("fd00:0:0:1:8000::", 65).contains(ip("fd00:0:0:1:ffff::")));
    assert!(!prefix("fd00:0:0:1:8000::", 65).contains(ip("fd00:0:0:1:7fff::")));
}

#[test]
fn group_identifiers_are_bounded_ascii_and_case_sensitive() {
    assert_eq!(group("A9.z_-").as_str(), "A9.z_-");
    assert_ne!(group("Campus"), group("campus"));
    assert_eq!(group(&"a".repeat(32)).as_str().len(), 32);
    for name in ["", "a/b", "a b", "a\0", "é", &"a".repeat(33)] {
        assert!(AdvertiseGroup::new(name).is_err(), "{name:?}");
    }
}

#[test]
fn failover_ranks_metric_rtt_and_node_and_promotes_healthy_standbys() {
    let mut ads = [
        ad("192.168.100.0", 24, 1, "campus"),
        ad("192.168.100.0", 24, 2, "campus"),
        ad("192.168.100.0", 24, 3, "campus"),
        ad("192.168.100.0", 24, 4, "campus"),
        ad("192.168.100.0", 24, 5, "campus"),
    ];
    ads[4].metric += 1;
    ads[1].expires_at_ms = 50;
    let mut health = [
        healthy(1, None),
        healthy(2, Some(20)),
        healthy(3, Some(20)),
        healthy(4, Some(u64::MAX)),
        healthy(5, Some(1)),
    ];
    let assert_winner = |now, health: &[PeerHealth], winner, standbys: &[u8]| {
        let result = resolve_routes(&ads, health, &subnet_policy(), now);
        assert!(result.conflicts().is_empty());
        let [route] = result.routes() else {
            panic!("expected exactly one route")
        };
        assert_eq!(route.status, RouteStatus::Active);
        assert_eq!(route.advertisement.advertiser, [winner; 32]);
        let table = ForwardingTable::new(BTreeMap::new(), &result);
        assert_eq!(
            table.lookup(ip("192.168.100.50")),
            ForwardingDecision::Subnet(&route.advertisement)
        );
        assert_eq!(
            route.standbys,
            standbys.iter().map(|n| [*n; 32]).collect::<Vec<_>>()
        );
    };
    assert_winner(49, &health, 2, &[3, 4, 1, 5]);
    assert_winner(50, &health, 3, &[4, 1, 5]);
    health[1].reachable = false;
    assert_winner(49, &health, 3, &[4, 1, 5]);
    health[1].reachable = true;
    health[2].rtt_us = Some(10);
    assert_winner(49, &health, 3, &[2, 4, 1, 5]);
    let initial = resolve_routes(&ads, &health, &subnet_policy(), 49);
    ads.reverse();
    health.reverse();
    assert_eq!(resolve_routes(&ads, &health, &subnet_policy(), 49), initial);
    assert!(
        resolve_routes(&ads, &health, &subnet_policy(), 100)
            .routes()
            .is_empty()
    );
}

#[test]
fn duplicates_do_not_inflate_standbys_or_revive_old_advertisements() {
    let old = ad("10.0.0.0", 24, 1, "site");
    let mut new = old.clone();
    new.sequence += 1;
    new.expires_at_ms = 20;
    let backup = ad("10.0.0.0", 24, 2, "site");
    let mut ads = [old, new.clone(), new, backup];
    let mut peers = vec![healthy(1, Some(1)), healthy(2, None)];
    let resolve = |ads: &[RouteAdvertisement], peers: &[PeerHealth], now| {
        resolve_routes(ads, peers, &subnet_policy(), now)
    };
    let result = resolve(&ads, &peers, 19);
    assert_eq!(result.routes()[0].advertisement.sequence, 2);
    assert_eq!(result.routes()[0].standbys, vec![[2; 32]]);
    let result = resolve(&ads, &peers, 20);
    assert_eq!(result.routes()[0].advertisement.advertiser, [2; 32]);
    ads[1].masquerade = true; // Equivocation at the highest sequence.
    assert_eq!(resolve(&ads, &peers, 19), result);
    ads.reverse();
    assert_eq!(resolve(&ads, &peers, 19), result);
    ads[2].masquerade = false;
    peers.push(PeerHealth {
        reachable: false,
        ..peers[0]
    });
    assert_eq!(resolve(&ads, &peers, 19), result);
    assert_eq!(resolve(&ads, &peers[1..2], 19), result);
}

#[test]
fn overlaps_fail_closed_for_unset_and_multiple_groups_until_locally_selected() {
    let ads = [
        ad("192.168.0.0", 16, 1, "home"),
        ad("192.168.1.0", 24, 2, "work"),
        ad("192.168.1.0", 24, 3, "campus"),
        ad("192.169.0.0", 24, 4, "other"),
        ad("0.0.0.0", 0, 5, "exit"),
    ];
    let health: Vec<_> = (1..=5).map(|n| healthy(n, None)).collect();
    let mut policy = AcceptPolicy {
        exit_node: Some([5; 32]),
        exit_allow_lan: true,
        ..subnet_policy()
    };
    for accepted_groups in [
        BTreeSet::new(),
        BTreeSet::from([
            group("campus"),
            group("home"),
            group("work"),
            group("other"),
        ]),
    ] {
        policy.accepted_groups = accepted_groups;
        let result = resolve_routes(&ads, &health, &policy, 0);
        assert_eq!(
            result.conflicts(),
            &[RouteConflict {
                prefix: ads[1].prefix,
                groups: BTreeSet::from([group("campus"), group("home"), group("work")]),
            }]
        );
        assert!(
            result.routes()[..3]
                .iter()
                .all(|r| r.status == RouteStatus::ConflictSuppressed)
        );
        assert_eq!(result.routes()[3].status, RouteStatus::Active);
        let table = ForwardingTable::new(BTreeMap::from([(ip("192.168.1.2"), [9; 32])]), &result);
        assert_eq!(
            table.lookup(ip("192.168.1.2")),
            ForwardingDecision::Member([9; 32])
        );
        assert_eq!(
            table.lookup(ip("192.168.1.3")),
            ForwardingDecision::Rejected
        );
        assert_eq!(
            table.lookup(ip("192.169.0.1")),
            ForwardingDecision::Subnet(&ads[3])
        );
        assert_eq!(
            table.lookup(ip("8.8.8.8")),
            ForwardingDecision::ExitNode(&ads[4])
        );
    }
    policy.accepted_groups = BTreeSet::from([group("work")]);
    let result = resolve_routes(&ads, &health, &policy, 0);
    assert!(result.conflicts().is_empty());
    assert_eq!(result.routes().len(), 2);
    let table = ForwardingTable::new(BTreeMap::new(), &result);
    assert_eq!(
        table.lookup(ip("192.168.1.3")),
        ForwardingDecision::Subnet(&ads[1])
    );
    assert_eq!(
        table.lookup(ip("192.168.2.3")),
        ForwardingDecision::LanBypass
    );
    assert_eq!(
        table.lookup(ip("192.169.0.1")),
        ForwardingDecision::ExitNode(&ads[4])
    );
}

#[test]
fn exclusive_claims_conflict_across_peers_even_within_one_group() {
    let mut a = ad("10.0.0.0", 24, 1, "site");
    a.mode = AdvertiseMode::Exclusive;
    let mut b = ad("10.0.0.0", 24, 2, "site");
    let policy = AcceptPolicy {
        accepted_groups: BTreeSet::from([group("site")]),
        ..subnet_policy()
    };
    let mut health = [healthy(1, None), healthy(2, None)];
    for b_prefix in [a.prefix, prefix("10.0.0.128", 25)] {
        b.prefix = b_prefix;
        for b_mode in [AdvertiseMode::Exclusive, AdvertiseMode::Failover] {
            b.mode = b_mode;
            let result = resolve_routes(&[a.clone(), b.clone()], &health, &policy, 0);
            assert_eq!(
                result.conflicts(),
                &[RouteConflict {
                    prefix: b_prefix,
                    groups: BTreeSet::from([group("site")])
                }]
            );
            assert!(
                result
                    .routes()
                    .iter()
                    .all(|r| r.status == RouteStatus::ConflictSuppressed)
            );
        }
    }
    health[1].reachable = false;
    let result = resolve_routes(&[a.clone(), b.clone()], &health, &policy, 0);
    assert!(result.conflicts().is_empty());
    assert_eq!(result.routes()[0].advertisement, a);
    // The same exclusive peer can own nested prefixes without claiming a second next hop.
    b.advertiser = a.advertiser;
    let result = resolve_routes(&[a, b], &health, &policy, 0);
    assert!(result.conflicts().is_empty());
    assert_eq!(result.routes().len(), 2);
}

#[test]
fn conflict_cannot_fall_through_to_a_compatible_covering_subnet() {
    let mut exclusive = ad("192.168.1.128", 25, 1, "site");
    exclusive.mode = AdvertiseMode::Exclusive;
    let covering = ad("192.168.1.0", 24, 1, "site");
    let contesting = ad("192.168.1.200", 32, 2, "site");
    let result = resolve_routes(
        &[exclusive, covering.clone(), contesting],
        &[healthy(1, None), healthy(2, None)],
        &subnet_policy(),
        0,
    );
    let table = ForwardingTable::new(BTreeMap::new(), &result);
    assert_eq!(
        table.lookup(ip("192.168.1.200")),
        ForwardingDecision::Rejected
    );
    assert_eq!(
        table.lookup(ip("192.168.1.199")),
        ForwardingDecision::Subnet(&covering)
    );
}

#[test]
fn exact_member_then_longest_prefix_then_family_default() {
    let ads = [
        ad("192.168.1.201", 32, 1, "site"),
        ad("192.168.1.128", 25, 2, "site"),
        ad("192.168.1.0", 24, 3, "site"),
        ad("fd00:1::", 48, 3, "site"),
        ad("0.0.0.0", 0, 4, "wan"),
        ad("::", 0, 4, "wan"),
    ];
    let health: Vec<_> = (1..=4).map(|n| healthy(n, None)).collect();
    let policy = AcceptPolicy {
        exit_node: Some([4; 32]),
        ..subnet_policy()
    };
    let result = resolve_routes(&ads, &health, &policy, 0);
    let table = ForwardingTable::new(BTreeMap::from([(ip("192.168.1.201"), [9; 32])]), &result);
    for (dest, expected) in [
        ("192.168.1.201", ForwardingDecision::Member([9; 32])),
        ("192.168.1.200", ForwardingDecision::Subnet(&ads[1])),
        ("192.168.1.50", ForwardingDecision::Subnet(&ads[2])),
        ("fd00:1::a", ForwardingDecision::Subnet(&ads[3])),
        ("8.8.8.8", ForwardingDecision::ExitNode(&ads[4])),
        ("2606:4700::1111", ForwardingDecision::ExitNode(&ads[5])),
    ] {
        assert_eq!(table.lookup(ip(dest)), expected);
    }
    let no_members = ForwardingTable::new(BTreeMap::new(), &result);
    assert_eq!(
        no_members.lookup(ip("192.168.1.201")),
        ForwardingDecision::Subnet(&ads[0])
    );
}

#[test]
fn exit_selection_is_explicit_per_family_and_independent_of_subnets() {
    let ads = [
        ad("0.0.0.0", 0, 1, "exit"),
        ad("::", 0, 2, "exit"),
        ad("0.0.0.0", 0, 2, "exit"),
        ad("192.168.1.0", 24, 1, "exit"),
    ];
    let mut health = [healthy(1, None), healthy(2, None)];
    let mut policy = AcceptPolicy::default();
    assert!(
        resolve_routes(&ads, &health, &policy, 0)
            .routes()
            .is_empty()
    );
    policy.exit_node = Some([1; 32]);
    policy.accepted_groups.insert(group("not-exit"));
    let result = resolve_routes(&ads, &health, &policy, 0);
    assert_eq!(result.routes().len(), 1);
    assert_eq!(result.routes()[0].advertisement, ads[0]);
    let table = ForwardingTable::new(BTreeMap::new(), &result);
    assert_eq!(
        table.lookup(ip("2606:4700::1111")),
        ForwardingDecision::NoRoute
    );
    health[0].reachable = false;
    assert!(
        resolve_routes(&ads, &health, &policy, 0)
            .routes()
            .is_empty()
    );
    policy.exit_node = Some([2; 32]);
    assert_eq!(resolve_routes(&ads, &health, &policy, 0).routes().len(), 2);
    assert!(
        resolve_routes(&ads, &health, &policy, 100)
            .routes()
            .is_empty()
    );
    policy.blocked_prefixes.push(prefix("::", 0));
    let result = resolve_routes(&ads, &health, &policy, 0);
    assert_eq!(result.routes().len(), 1);
    assert_eq!(result.routes()[0].advertisement, ads[2]);
}

#[test]
fn exit_lan_bypass_is_family_specific_and_cannot_override_denials() {
    let ads = [
        ad("192.168.1.0", 24, 1, "site"),
        ad("10.0.0.0", 8, 1, "site"),
        ad("0.0.0.0", 0, 2, "exit"),
        ad("::", 0, 2, "exit"),
    ];
    let health = [healthy(1, None), healthy(2, None)];
    let mut policy = AcceptPolicy {
        exit_node: Some([2; 32]),
        blocked_prefixes: vec![prefix("10.2.0.0", 16), prefix("1.2.3.4", 32)],
        ..subnet_policy()
    };
    let never_tunnel = [
        "10.2.0.1",
        "1.2.3.4",
        "0.0.0.0",
        "0.5.4.3",
        "127.0.0.1",
        "169.254.1.1",
        "224.1.1.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "ff02::1",
        "fe80::1",
        "::ffff:10.0.0.1",
        "::192.168.1.1",
    ];
    for allowed in [false, true] {
        policy.exit_allow_lan = allowed;
        let result = resolve_routes(&ads, &health, &policy, 0);
        assert!(
            !result
                .routes()
                .iter()
                .any(|route| route.advertisement == ads[1])
        );
        let table = ForwardingTable::new(BTreeMap::from([(ip("10.2.0.1"), [7; 32])]), &result);
        let lan = if allowed {
            ForwardingDecision::LanBypass
        } else {
            ForwardingDecision::Rejected
        };
        for dest in [
            "10.3.1.1",
            "172.16.1.1",
            "172.31.1.1",
            "192.168.2.1",
            "fc00::a",
            "fd00::a",
        ] {
            assert_eq!(table.lookup(ip(dest)), lan, "{dest}");
        }
        for dest in never_tunnel {
            assert_eq!(
                table.lookup(ip(dest)),
                ForwardingDecision::Rejected,
                "{dest}"
            );
        }
        assert_eq!(
            table.lookup(ip("192.168.1.20")),
            ForwardingDecision::Subnet(&ads[0])
        );
        assert_eq!(
            table.lookup(ip("172.32.1.1")),
            ForwardingDecision::ExitNode(&ads[2])
        );
    }
    let result = resolve_routes(&ads[..3], &health, &policy, 0);
    let table = ForwardingTable::new(BTreeMap::new(), &result);
    assert_eq!(table.lookup(ip("fd00::a")), ForwardingDecision::NoRoute);
    assert_eq!(
        table.lookup(ip("172.16.1.1")),
        ForwardingDecision::LanBypass
    );
}

#[test]
fn route_advertisement_wire_bytes_and_size_are_canonical() {
    let mut v4 = ad("0.0.0.0", 0, 7, "A");
    v4.mode = AdvertiseMode::Exclusive;
    v4.masquerade = true;
    v4.metric = 0x1234;
    v4.sequence = 0x0102030405060708;
    v4.expires_at_ms = 0x1112131415161718;
    let mut golden = b"ROUT\x04\x00\x03\x01\x12\x34\x01\x02\x03\x04\x05\x06\x07\x08\x11\x12\x13\x14\x15\x16\x17\x18".to_vec();
    golden.extend([7; 32]);
    golden.extend(b"\x00\x00\x00\x00A");
    assert_eq!(v4.encode(), golden);
    assert_eq!(RouteAdvertisement::decode(&golden).unwrap(), v4);
    let v6 = ad("::", 0, 1, &"a".repeat(32));
    assert_eq!(v6.encode().len(), MAX_ADV_BYTES);
    for a in [
        v6,
        ad("fd00::", 64, 1, "my.group"),
        ad("10.9.8.7", 32, 1, "site"),
    ] {
        let bytes = a.encode();
        let decoded = RouteAdvertisement::decode(&bytes).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(decoded.encode(), bytes);
    }
}

#[test]
fn route_advertisement_rejects_bad_lengths_flags_families_and_noncanonical_values() {
    let bytes = ad("10.0.0.0", 24, 1, "site").encode();
    for len in 0..bytes.len() {
        assert!(RouteAdvertisement::decode(&bytes[..len]).is_err());
    }
    for (offset, bad) in [
        (0, b'X'),
        (4, 5),
        (4, 6),
        (5, 33),
        (5, 0),
        (6, 4),
        (6, 255),
        (7, 0),
        (7, 33),
        (7, 3),
        (61, 1),
        (62, b'/'),
        (62, 0xff),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = bad;
        assert!(
            RouteAdvertisement::decode(&malformed).is_err(),
            "offset {offset} value {bad}"
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(RouteAdvertisement::decode(&trailing).is_err());
    let mut oversized = ad("::", 0, 1, &"a".repeat(32)).encode();
    oversized.push(b'a');
    assert!(RouteAdvertisement::decode(&oversized).is_err());
    let mut bad_v6 = ad("fd00::", 64, 1, "site").encode();
    bad_v6[73] = 1;
    assert!(RouteAdvertisement::decode(&bad_v6).is_err());
    bad_v6[5] = 129;
    assert!(RouteAdvertisement::decode(&bad_v6).is_err());
}

#[test]
fn signed_record_binds_advertiser_network_window_and_bytes() {
    use crate::identity::Identity;
    let identity = Identity::generate().unwrap();
    let mut claim = ad("10.0.0.0", 24, 1, "site");
    claim.advertiser = identity.id();
    let record = RouteRecord::sign(claim.clone(), &identity, [7; 6], [3; 16], 100, 160).unwrap();
    let bytes = record.encode().unwrap();
    assert!(is_route_record(&bytes));
    assert_eq!(RouteRecord::decode(&bytes).unwrap(), record);
    assert!(record.verify_origin([7; 6], 100).is_ok());
    // 跨网络、窗口外、未来签发与篡改都必须失败。
    assert!(matches!(
        record.verify_origin([8; 6], 100),
        Err(Error::ManagementState(
            ManagementStateError::NetworkMismatch
        ))
    ));
    assert!(matches!(
        record.verify_origin([7; 6], 160),
        Err(Error::ManagementState(ManagementStateError::Expired))
    ));
    assert!(matches!(
        record.verify_origin([7; 6], 0),
        Err(Error::ManagementState(ManagementStateError::IssuedInFuture))
    ));
    let mut corrupted = bytes.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(matches!(
        RouteRecord::decode(&corrupted)
            .unwrap()
            .verify_origin([7; 6], 100),
        Err(Error::Rpc(RpcFailure::BadSignature))
    ));
    // 一个广告者不能签下另一个广告者的前缀。
    let mut foreign = claim.clone();
    foreign.advertiser = [9; 32];
    assert!(matches!(
        RouteRecord::sign(foreign, &identity, [7; 6], [3; 16], 100, 160),
        Err(Error::Rpc(RpcFailure::PermissionDenied))
    ));
    // 窗口必须有限且非空。
    assert!(RouteRecord::sign(claim.clone(), &identity, [7; 6], [3; 16], 100, 100).is_err());
    assert!(
        RouteRecord::sign(
            claim.clone(),
            &identity,
            [7; 6],
            [3; 16],
            0,
            MAX_ADVERTISEMENT_TTL_SECS + 1
        )
        .is_err()
    );
    // 截断、尾随字节与非法标志都被解码拒绝。
    for len in [0, 4, bytes.len() - 1] {
        assert!(RouteRecord::decode(&bytes[..len]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(RouteRecord::decode(&trailing).is_err());
    let mut flags = bytes.clone();
    flags[75] |= 2;
    assert!(RouteRecord::decode(&flags).is_err());
    // 撤销记录必须是更高的版本，且窗口同样受限。
    let withdrawal = RouteRecord::withdraw(claim.clone(), &identity, [7; 6], [3; 16], 100, 160);
    let withdrawal = withdrawal.unwrap();
    assert!(withdrawal.withdraw);
    assert_eq!(
        RouteRecord::decode(&withdrawal.encode().unwrap()).unwrap(),
        withdrawal
    );
}

#[test]
fn coverage_is_one_family_and_never_wider_than_the_delegate() {
    let campus = prefix("10.0.0.0", 16);
    assert!(campus.covers(&prefix("10.0.1.0", 24)));
    assert!(campus.covers(&campus));
    assert!(!prefix("10.0.1.0", 24).covers(&campus));
    assert!(!campus.covers(&prefix("10.1.0.0", 24)));
    assert!(!prefix("0.0.0.0", 0).covers(&prefix("fd00::", 64)));
    assert!(prefix("0.0.0.0", 0).covers(&prefix("8.8.8.0", 24)));
}

/// `is_lan` decides what an exit default may never carry, so it must cover every address space
/// that is not ordinary public unicast. `Ipv4Addr::is_private` deliberately excludes CGNAT (it is
/// not an RFC 1918 network), but `100.64.0.0/10` sits inside a carrier's network and is never a
/// public destination: letting an exit default carry it would let a member probe the operator's
/// shared address space through a gateway with no business routing there.
#[test]
fn a_lan_is_private_carrier_shared_or_ula() {
    // RFC 1918.
    for address in ["10.0.0.1", "172.16.0.1", "192.168.1.1"] {
        assert!(is_lan(address.parse().unwrap()), "{address}");
    }
    // RFC 6598, the whole /10 including both edges.
    for address in ["100.64.0.0", "100.64.0.1", "100.100.1.1", "100.127.255.255"] {
        assert!(is_lan(address.parse().unwrap()), "{address} is CGNAT");
    }
    // One address outside each edge stays public.
    for address in ["100.63.255.255", "100.128.0.0"] {
        assert!(!is_lan(address.parse().unwrap()), "{address} is public");
    }
    // ULA.
    for address in ["fc00::1", "fd42:6::1"] {
        assert!(is_lan(address.parse().unwrap()), "{address}");
    }
    // `fec0::/10` was site-local and is deprecated by RFC 3879. It is not in use, and
    // `CidrPrefix::routable` already refuses it, so `is_lan` does not widen to cover it: doing so
    // would make a retired range an exception to the exit rule instead of rejecting it earlier.
    assert!(!is_lan("fec0::5".parse().unwrap()));
    // Ordinary public unicast is not a LAN, in either family.
    for address in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
        assert!(!is_lan(address.parse().unwrap()), "{address}");
    }
}
