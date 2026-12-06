//! Local authorization, version ordering and forwarding decisions, without OS routing.
use super::*;
use crate::autonomy::tests::Lab;
use bee_core::{
    control::Envelope,
    identity::{Identity, Trust},
    routing::{AdvertiseMode, RouteRecord},
};

const WALL: u64 = 1_800_000_000;
const NET: NetworkId = [7; 32];

fn group(name: &str) -> AdvertiseGroup {
    AdvertiseGroup::new(name).unwrap()
}

fn prefix(address: &str, len: u8) -> CidrPrefix {
    CidrPrefix::new(address.parse().unwrap(), len).unwrap()
}

fn identity() -> Identity {
    Identity::generate().unwrap()
}

/// One member set where every named identity is a full member.
fn trust(identities: &[&Identity]) -> Trust {
    let mut trust = Trust::new(NET);
    for identity in identities {
        trust.add(identity.public(), true, true);
    }
    trust
}

fn grant_for(advertiser: &Identity, name: &str, prefix: CidrPrefix) -> PrefixGrant {
    PrefixGrant {
        advertiser: advertiser.id(),
        group: group(name),
        prefix,
    }
}

fn config(grants: Vec<PrefixGrant>) -> Config {
    Config {
        accept: AcceptPolicy {
            accept_subnets: true,
            ..AcceptPolicy::default()
        },
        grants,
        publish: Vec::new(),
        interval_ms: 1_000,
    }
}

fn advertisement(
    advertiser: &Identity,
    name: &str,
    prefix: CidrPrefix,
    sequence: u64,
    now: u64,
    ttl_secs: u64,
) -> RouteAdvertisement {
    RouteAdvertisement {
        prefix,
        advertiser: advertiser.id(),
        group: group(name),
        mode: AdvertiseMode::Failover,
        metric: 10,
        masquerade: false,
        sequence,
        expires_at_ms: now.saturating_add(ttl_secs.saturating_mul(1_000)),
    }
}

fn record(
    advertiser: &Identity,
    advertisement: RouteAdvertisement,
    issued: u64,
    expires: u64,
) -> Vec<u8> {
    RouteRecord::sign(advertisement, advertiser, NET, [3; 16], issued, expires)
        .unwrap()
        .encode()
        .unwrap()
}

fn health(identities: &[&Identity]) -> Vec<PeerHealth> {
    identities
        .iter()
        .map(|identity| PeerHealth {
            node: identity.id(),
            reachable: true,
            rtt_us: Some(10),
        })
        .collect()
}

fn router(grants: Vec<PrefixGrant>, now: u64) -> Routes {
    Routes::new(config(grants), NET, [3; 16], now).unwrap()
}

#[test]
fn signature_membership_prefix_and_network_are_all_required() {
    let local = identity();
    let peer = identity();
    let stranger = identity();
    let mut routes = router(vec![grant_for(&peer, "site", prefix("10.0.0.0", 24))], 0);
    let signed = |advertisement: RouteAdvertisement, wall: u64| {
        RouteRecord::sign(advertisement, &peer, NET, [3; 16], wall, wall + 60)
            .unwrap()
            .encode()
            .unwrap()
    };
    let good = signed(
        advertisement(&peer, "site", prefix("10.0.0.0", 24), 1, 0, 60),
        WALL,
    );

    // 一份签名正确但未获成员资格的记录不得被接受。
    assert!(matches!(
        routes.receive(&good, &trust(&[&local]), WALL, 0),
        Err(Error::Invalid("ROUTE_UNAUTHORIZED_ADVERTISER"))
    ));
    // 成员身份不授予前缀；未出现在授权表中的前缀被拒。
    let members = trust(&[&local, &peer, &stranger]);
    assert!(matches!(
        routes.receive(
            &signed(
                advertisement(&peer, "site", prefix("10.9.0.0", 24), 1, 0, 60),
                WALL
            ),
            &members,
            WALL,
            0
        ),
        Err(Error::Invalid("ROUTE_UNAUTHORIZED_PREFIX"))
    ));
    // 同一前缀但另一 group 同样是另一项授权。
    assert!(matches!(
        routes.receive(
            &signed(
                advertisement(&peer, "other", prefix("10.0.0.0", 24), 1, 0, 60),
                WALL
            ),
            &members,
            WALL,
            0
        ),
        Err(Error::Invalid("ROUTE_UNAUTHORIZED_PREFIX"))
    ));
    // 跨网络的记录即使签名正确也不能进入本网络视图。
    let foreign = RouteRecord::sign(
        advertisement(&peer, "site", prefix("10.0.0.0", 24), 1, 0, 60),
        &peer,
        [9; 32],
        [3; 16],
        WALL,
        WALL + 60,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(matches!(
        routes.receive(&foreign, &members, WALL, 0),
        Err(Error::Invalid("ROUTE_BAD_NETWORK"))
    ));
    // 被篡改的签名字节必须被拒，且不能留下任何已接受状态。
    let mut corrupted = good.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(matches!(
        routes.receive(&corrupted, &members, WALL, 0),
        Err(Error::Invalid("ROUTE_BAD_SIGNATURE"))
    ));
    assert!(routes.observation().candidates.is_empty());
    // 伪造广告者：以自己的身份签下他人署名，签名阶段就必须失败。
    let forged = RouteRecord::sign(
        advertisement(&local, "site", prefix("10.0.0.0", 24), 1, 0, 60),
        &peer,
        NET,
        [3; 16],
        WALL,
        WALL + 60,
    );
    assert!(matches!(
        forged,
        Err(Error::Invalid("ROUTE_FORGED_ADVERTISER"))
    ));
    routes.receive(&good, &members, WALL, 0).unwrap();
    assert_eq!(routes.observation().candidates.len(), 1);
}

#[test]
fn versions_order_expiry_withdrawal_and_restart_replay() {
    let peer = identity();
    let members = trust(&[&peer]);
    let key = (prefix("10.1.0.0", 24), group("site"), peer.id());
    let mut routes = router(vec![grant_for(&peer, "site", prefix("10.1.0.0", 24))], 0);
    let at = |sequence: u64, ttl: u64, metric: u16, now: u64| {
        let mut advertisement =
            advertisement(&peer, "site", prefix("10.1.0.0", 24), sequence, now, ttl);
        advertisement.metric = metric;
        advertisement
    };
    let first = record(&peer, at(1, 60, 10, 0), WALL, WALL + 60);
    routes.receive(&first, &members, WALL, 0).unwrap();
    // 同序号的等价重放是幂等的。
    routes.receive(&first, &members, WALL, 0).unwrap();
    // 同序号而异内容属于矛盾，不得覆盖已接受的最新版本。
    let equivocation = record(&peer, at(1, 60, 11, 0), WALL, WALL + 60);
    assert!(matches!(
        routes.receive(&equivocation, &members, WALL, 0),
        Err(Error::Invalid("ROUTE_SEQUENCE_CONFLICT"))
    ));
    // 撤销必须是更新的版本；撤销后重放旧版本被拒。
    let withdrawal = RouteRecord::withdraw(at(2, 1, 10, 0), &peer, NET, [3; 16], WALL, WALL + 60)
        .unwrap()
        .encode()
        .unwrap();
    routes.receive(&withdrawal, &members, WALL, 0).unwrap();
    assert!(routes.observation().candidates.is_empty());
    assert!(matches!(
        routes.receive(&first, &members, WALL, 0),
        Err(Error::Invalid("ROUTE_STALE_SEQUENCE"))
    ));
    // 更新版本过期删除后，旧版本仍不能复活：版本下限独立于过期。
    let newer = record(&peer, at(3, 1, 10, 0), WALL, WALL + 1);
    routes.receive(&newer, &members, WALL, 0).unwrap();
    routes.expire(WALL + 1, 0).unwrap();
    assert!(routes.accepted.is_empty());
    assert!(matches!(
        routes.receive(&first, &members, WALL + 1, 0),
        Err(Error::Invalid("ROUTE_STALE_SEQUENCE"))
    ));
    // 跨重启：版本下限持久化后，新进程同样拒绝旧版本重放。
    let rows: Vec<_> = routes.floors().collect();
    assert_eq!(routes.floors.get(&key).map(|floor| floor.sequence), Some(3));
    drop(routes);
    let mut restarted = router(vec![grant_for(&peer, "site", prefix("10.1.0.0", 24))], 0);
    restarted.restore_floors(rows);
    assert!(matches!(
        restarted.receive(&first, &members, WALL + 1, 0),
        Err(Error::Invalid("ROUTE_STALE_SEQUENCE"))
    ));
    // 与下限同序号的记录在新进程里没有已接受内容，因此不是幂等重放。
    assert!(matches!(
        restarted.receive(
            &record(&peer, at(3, 60, 10, WALL + 1), WALL + 1, WALL + 61),
            &members,
            WALL + 1,
            0
        ),
        Err(Error::Invalid("ROUTE_SEQUENCE_CONFLICT"))
    ));
}

#[test]
fn longest_prefix_members_and_conflicts_decide_together() {
    let a = identity();
    let b = identity();
    let exit = identity();
    let mut accept = AcceptPolicy {
        accept_subnets: true,
        exit_node: Some(exit.id()),
        ..AcceptPolicy::default()
    };
    accept.blocked_prefixes.push(prefix("192.168.0.0", 16));
    let mut routes = Routes::new(
        Config {
            accept,
            grants: vec![
                grant_for(&a, "site", prefix("10.0.0.0", 8)),
                grant_for(&b, "site", prefix("10.0.0.0", 8)),
                grant_for(&exit, "wan", prefix("0.0.0.0", 0)),
            ],
            publish: Vec::new(),
            interval_ms: 1_000,
        },
        NET,
        [3; 16],
        0,
    )
    .unwrap();
    let members = trust(&[&a, &b, &exit]);
    let mut wide = advertisement(&a, "site", prefix("10.0.0.0", 8), 1, 0, 60);
    wide.metric = 20;
    routes
        .receive(
            &record(&a, wide.clone(), WALL, WALL + 60),
            &members,
            WALL,
            0,
        )
        .unwrap();
    let mut narrow = advertisement(&a, "site", prefix("10.1.0.0", 24), 1, 0, 60);
    narrow.metric = 30;
    routes
        .receive(
            &record(&a, narrow.clone(), WALL, WALL + 60),
            &members,
            WALL,
            0,
        )
        .unwrap();
    let mut default = advertisement(&exit, "wan", prefix("0.0.0.0", 0), 1, 0, 60);
    default.metric = 1;
    routes
        .receive(&record(&exit, default, WALL, WALL + 60), &members, WALL, 0)
        .unwrap();
    let members_seen = BTreeMap::from([("10.1.0.9".parse().unwrap(), b.id())]);
    routes.observe(members_seen.clone(), health(&[&a, &b, &exit]), 0);
    // 成员精确地址优先于任何前缀，包括更长的前缀。
    assert_eq!(
        routes.lookup("10.1.0.9".parse().unwrap()),
        ForwardingDecision::Member(b.id())
    );
    // 最长前缀匹配：更具体的公告胜出。
    assert_eq!(
        routes.lookup("10.1.0.10".parse().unwrap()),
        ForwardingDecision::Subnet(&narrow)
    );
    assert_eq!(
        routes.lookup("10.2.0.1".parse().unwrap()),
        ForwardingDecision::Subnet(&wide)
    );
    // 被阻断的本地前缀不会被出口默认路由接收。
    assert_eq!(
        routes.lookup("192.168.1.1".parse().unwrap()),
        ForwardingDecision::Rejected
    );
    assert_eq!(
        routes.lookup("8.8.8.8".parse().unwrap()),
        ForwardingDecision::ExitNode(
            &routes
                .observation()
                .routes
                .iter()
                .find(|route| route.advertisement.prefix.is_default())
                .unwrap()
                .advertisement
        )
    );
    // 同一 group 的两条排他公告在重叠处失败关闭，并且不得落回出口默认路由。
    let mut exclusive = advertisement(&b, "site", prefix("10.1.0.0", 24), 1, 0, 60);
    exclusive.mode = AdvertiseMode::Exclusive;
    routes
        .receive(&record(&b, exclusive, WALL, WALL + 60), &members, WALL, 0)
        .unwrap();
    routes.observe(members_seen, health(&[&a, &b, &exit]), 0);
    let observation = routes.observation();
    assert!(
        observation
            .conflicts
            .iter()
            .any(|conflict| conflict.prefix == prefix("10.1.0.0", 24))
    );
    assert_eq!(
        routes.lookup("10.1.0.10".parse().unwrap()),
        ForwardingDecision::Rejected
    );
    assert_eq!(
        routes.lookup("8.8.8.8".parse().unwrap()),
        ForwardingDecision::ExitNode(
            &observation
                .routes
                .iter()
                .find(|route| route.advertisement.prefix.is_default())
                .unwrap()
                .advertisement
        )
    );
}

#[test]
fn subnet_and_exit_returns_need_the_advertising_deliverer() {
    let exit = identity();
    let origin = identity();
    let mut routes = Routes::new(
        Config {
            accept: AcceptPolicy {
                accept_subnets: true,
                exit_node: Some(exit.id()),
                ..AcceptPolicy::default()
            },
            grants: vec![
                grant_for(&origin, "lan", prefix("10.7.0.0", 24)),
                grant_for(&exit, "wan", prefix("0.0.0.0", 0)),
            ],
            publish: Vec::new(),
            interval_ms: 1_000,
        },
        NET,
        [3; 16],
        0,
    )
    .unwrap();
    let members = trust(&[&exit, &origin]);
    for (advertiser, advertisement) in [
        (
            &origin,
            advertisement(&origin, "lan", prefix("10.7.0.0", 24), 1, 0, 60),
        ),
        (
            &exit,
            advertisement(&exit, "wan", prefix("0.0.0.0", 0), 1, 0, 60),
        ),
    ] {
        routes
            .receive(
                &record(advertiser, advertisement, WALL, WALL + 60),
                &members,
                WALL,
                0,
            )
            .unwrap();
    }
    routes.observe(BTreeMap::new(), health(&[&origin, &exit]), 0);
    let destination: IpAddr = "10.7.0.5".parse().unwrap();
    let public: IpAddr = "8.8.4.4".parse().unwrap();
    // 未发出的包没有期待回程；出口不能凭空注入公网源地址。
    assert!(!routes.returns(exit.id(), public, destination, 100));
    routes.note_return(destination, public, exit.id(), 100);
    assert!(routes.returns(exit.id(), public, destination, 100));
    assert!(!routes.returns(exit.id(), public, destination, 100 + RETURN_WINDOW_MS));
    routes.note_return(destination, public, exit.id(), 200);
    // 只有公告该路由的那个邻居才能交付回程。
    assert!(routes.authorizes_return(exit.id(), public, destination, 200));
    assert!(!routes.authorizes_return(origin.id(), public, destination, 200));
    assert!(!routes.authorizes_return(exit.id(), public, "1.1.1.1".parse().unwrap(), 200));
    // 撤销后即使用同一个邻居也不再授权。
    routes.prune(&trust(&[&origin]), 200);
    assert!(!routes.authorizes_return(exit.id(), public, destination, 200));
    routes.observe(BTreeMap::new(), health(&[&origin]), 200);
    assert_eq!(routes.lookup(public), ForwardingDecision::NoRoute);
}

#[test]
fn every_resolution_input_moves_the_version_queues_recheck() {
    let peer = identity();
    let mut routes = router(vec![grant_for(&peer, "site", prefix("10.2.0.0", 24))], 0);
    let members = trust(&[&peer]);
    let advertisement = advertisement(&peer, "site", prefix("10.2.0.0", 24), 1, 0, 60);
    routes
        .receive(
            &record(&peer, advertisement, WALL, WALL + 60),
            &members,
            WALL,
            0,
        )
        .unwrap();
    routes.observe(BTreeMap::new(), health(&[&peer]), 0);
    let installed = routes.version();
    assert_eq!(
        routes.next_hop("10.2.0.5".parse().unwrap()),
        Some(RoutingNextHop::Peer(peer.id()))
    );
    // 失联：同一份公告不再可达，表必须更换版本。
    routes.observe(
        BTreeMap::new(),
        vec![PeerHealth {
            node: peer.id(),
            reachable: false,
            rtt_us: None,
        }],
        0,
    );
    assert_ne!(routes.version(), installed);
    assert_eq!(routes.next_hop("10.2.0.5".parse().unwrap()), None);
    let unreachable = routes.version();
    // 撤权：成员资格消失，公告被清除，版本再次推进。
    routes.prune(&trust(&[]), 0);
    assert_ne!(routes.version(), unreachable);
    // 新版本的已安装结果可能变化；旧版本号不再匹配，排队包据此重验。
    assert!(!routes.returns(
        peer.id(),
        "10.2.0.5".parse().unwrap(),
        "10.2.0.1".parse().unwrap(),
        0
    ));
}

#[test]
fn version_floors_round_trip_through_the_store() {
    let peer = identity();
    let key = (prefix("10.3.0.0", 24), group("site"), peer.id());
    let mut routes = router(vec![grant_for(&peer, "site", prefix("10.3.0.0", 24))], 0);
    let members = trust(&[&peer]);
    routes
        .receive(
            &record(
                &peer,
                advertisement(&peer, "site", prefix("10.3.0.0", 24), 7, 0, 60),
                WALL,
                WALL + 60,
            ),
            &members,
            WALL,
            0,
        )
        .unwrap();
    let path = std::env::temp_dir().join(format!(
        "bee-routing-floors-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(peer.public()[..8].try_into().unwrap())
    ));
    let store = Store::open(&path).unwrap();
    assert!(store.load().unwrap().is_empty());
    store.save(routes.floors()).unwrap();
    let rows = store.load().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, key);
    assert_eq!(rows[0].1, 7);
    let mut restarted = router(vec![grant_for(&peer, "site", prefix("10.3.0.0", 24))], 0);
    restarted.restore_floors(rows);
    assert_eq!(
        restarted.floors.get(&key).map(|floor| floor.sequence),
        Some(7)
    );
    // 存档本身不可被截断或篡改：任何长度不符都失败关闭。
    std::fs::write(&path, b"RTFL\x01\x00\x00\x00\x01").unwrap();
    assert!(matches!(
        store.load(),
        Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"))
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tmp"));
}

/// The gateway rows are the security boundary: a member may only have its *own* source address
/// forwarded into a prefix we publish, and only a published source may come back to it. Each
/// clause below is the exact condition that widens `MANAGEMENT_ADDRESS_DENIED`, so every one gets
/// a negative case that must still be refused.
///
/// The fixtures mirror one real shape: we publish `10.7.0.0/24` (a private LAN) and are members
/// of `172.29.0.0/16`; `10.7.0.0` and `10.7.0.255` are its network and broadcast addresses.
#[test]
fn gateway_transit_and_return_are_narrow_and_fail_closed() {
    let published = BTreeSet::from([prefix("10.7.0.0", 24)]);
    let local_set: BTreeSet<IpAddr> = ["172.29.0.2".parse().unwrap()].into_iter().collect();
    let peer_set: BTreeSet<IpAddr> = [
        "172.29.0.1".parse::<IpAddr>().unwrap(),
        "172.29.0.3".parse().unwrap(),
    ]
    .into_iter()
    .collect();
    let local = |ip: IpAddr| local_set.contains(&ip);
    let peer_owns = |ip: IpAddr| peer_set.contains(&ip);
    // The real lookup, not a copy of it: a test fixture with its own `find` would keep the
    // first-match bug after `RoutingPlan::publishes` was fixed.
    let plan = RoutingPlan {
        routes: BTreeSet::new(),
        masquerade: published.clone(),
        forward: true,
    };
    let publishes = |ip: IpAddr| plan.publishes(ip);
    let own_member: IpAddr = "172.29.0.1".parse().unwrap();
    let inside: IpAddr = "10.7.0.5".parse().unwrap();
    let outside: IpAddr = "10.9.0.5".parse().unwrap();
    let wan: IpAddr = "8.8.8.8".parse().unwrap();
    let my_address: IpAddr = "172.29.0.2".parse().unwrap();

    // Transit: member address -> a host inside a prefix we publish.
    assert!(gateway_transit(
        own_member, inside, &local, &peer_owns, &publishes
    ));
    // A source the peer does not own (a spoofed member address) is refused.
    assert!(!gateway_transit(
        "172.29.0.9".parse().unwrap(),
        inside,
        &local,
        &peer_owns,
        &publishes
    ));
    // A source outside any published prefix and any peer address is refused.
    assert!(!gateway_transit(
        wan, inside, &local, &peer_owns, &publishes
    ));
    // Our own address as a source is never forwarded.
    assert!(!gateway_transit(
        my_address, inside, &local, &peer_owns, &publishes
    ));
    // A destination outside the published set is not transit.
    assert!(!gateway_transit(
        own_member, outside, &local, &peer_owns, &publishes
    ));
    // A destination that is our own address is local delivery, never transit.
    assert!(!gateway_transit(
        own_member, my_address, &local, &peer_owns, &publishes
    ));
    // The peer that must own `other`'s address cannot speak for it through `peer_owns`.
    assert!(!gateway_transit(
        "172.29.0.3".parse().unwrap(),
        inside,
        &local,
        &|ip: IpAddr| peer_set.contains(&ip) && ip != "172.29.0.3".parse::<IpAddr>().unwrap(),
        &publishes
    ));
    // A source inside the published prefix (LAN -> LAN) is never a peer's *member* address:
    // `peer_owns` is built from the address view, which carries member claims only, so a LAN
    // host cannot own a source and the row is refused. That is what stops one LAN host from
    // reaching another through the gateway.
    assert!(!gateway_transit(
        "10.7.0.7".parse().unwrap(),
        inside,
        &local,
        &peer_owns,
        &publishes
    ));
    // The network address and the directed broadcast address are not hosts.
    assert!(!gateway_transit(
        own_member,
        "10.7.0.0".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    assert!(!gateway_transit(
        own_member,
        "10.7.0.255".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // A reserved (class E) destination inside a prefix that covers it is not unicast either, so a
    // wide publish cannot become a hole into non-unicast space.
    let class_e = |ip: IpAddr| {
        prefix("240.0.0.0", 4)
            .contains(ip)
            .then(|| prefix("240.0.0.0", 4))
    };
    assert!(!gateway_transit(
        own_member,
        "240.0.0.1".parse().unwrap(),
        &local,
        &peer_owns,
        &class_e
    ));

    // Exit default: publishing `0.0.0.0/0` reaches the public Internet only. A private or ULA
    // destination must be refused even though the default prefix contains it.
    let default = |ip: IpAddr| {
        prefix("0.0.0.0", 0)
            .contains(ip)
            .then(|| prefix("0.0.0.0", 0))
    };
    assert!(!gateway_transit(
        own_member, inside, &local, &peer_owns, &default
    ));
    // The same rule for IPv6: a ULA destination behind a v6 default is refused, while publishing
    // `fd42:6::/64` itself is this gateway's own LAN and stays reachable.
    let default_v6 = |ip: IpAddr| prefix("::", 0).contains(ip).then(|| prefix("::", 0));
    assert!(!gateway_transit(
        own_member,
        "fd42:6::5".parse().unwrap(),
        &local,
        &peer_owns,
        &default_v6
    ));
    assert!(gateway_transit(
        own_member,
        "fd42:6::5".parse().unwrap(),
        &local,
        &peer_owns,
        &|ip: IpAddr| prefix("fd42:6::", 64)
            .contains(ip)
            .then(|| prefix("fd42:6::", 64))
    ));
    // A public destination through the same default is the exit's whole purpose.
    assert!(gateway_transit(
        own_member, wan, &local, &peer_owns, &default
    ));

    // Return: a host inside a prefix we publish -> the member address that asked.
    assert!(gateway_return(
        inside, own_member, &local, &peer_owns, &publishes
    ));
    // A source outside the published set is not a return we authorized.
    assert!(!gateway_return(
        outside, own_member, &local, &peer_owns, &publishes
    ));
    // A destination the peer does not own is refused.
    assert!(!gateway_return(
        inside,
        "172.29.0.9".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // A destination that is our own address is local delivery, not a mesh return.
    assert!(!gateway_return(
        inside, my_address, &local, &peer_owns, &publishes
    ));
    // The network address and the broadcast address of our own prefix never come back as a
    // source: replies carry a host.
    assert!(!gateway_return(
        "10.7.0.0".parse().unwrap(),
        own_member,
        &local,
        &peer_owns,
        &publishes
    ));
    // An exit default never returns a LAN source to anyone.
    assert!(!gateway_return(
        inside, own_member, &local, &peer_owns, &default
    ));
}

/// One gateway may publish an exit default *and* its own LAN. `CidrPrefix` orders by address
/// first, so `/0` sorts before every concrete prefix; taking the first match made the exit default
/// shadow the LAN, and `exit_blocked` then refused `10.20.0.5` as "LAN through an exit" — the
/// private network this gateway exists to serve became unreachable through its own gateway.
#[test]
fn the_most_specific_published_prefix_wins() {
    let published = BTreeSet::from([prefix("0.0.0.0", 0), prefix("10.20.0.0", 24)]);
    let local = |ip: IpAddr| ip == "172.29.0.2".parse::<IpAddr>().unwrap();
    let peer_owns = |ip: IpAddr| ip == "172.29.0.1".parse::<IpAddr>().unwrap();
    let plan = RoutingPlan {
        routes: BTreeSet::new(),
        masquerade: published.clone(),
        forward: true,
    };
    let publishes = |ip: IpAddr| plan.publishes(ip);
    let own_member: IpAddr = "172.29.0.1".parse().unwrap();

    // Longest-prefix match picks the concrete prefix for an address it covers.
    assert_eq!(
        plan.publishes("10.20.0.5".parse().unwrap()),
        Some(prefix("10.20.0.0", 24))
    );
    assert_eq!(
        plan.publishes("8.8.8.8".parse().unwrap()),
        Some(prefix("0.0.0.0", 0))
    );
    // Both prefixes match `10.20.0.5`, and the narrower one must win.
    assert!(
        published
            .iter()
            .filter(|candidate| candidate.contains("10.20.0.5".parse().unwrap()))
            .count()
            == 2
    );

    // Our own LAN: served by the `/24`, so the exit rule never applies.
    assert!(gateway_transit(
        own_member,
        "10.20.0.5".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // Public unicast through the exit default.
    assert!(gateway_transit(
        own_member,
        "8.8.8.8".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // Somebody else's private network through the exit default: still refused.
    assert!(!gateway_transit(
        own_member,
        "192.168.5.5".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // The carrier's shared space is not public either, so the exit default does not carry it.
    assert!(!gateway_transit(
        own_member,
        "100.64.0.1".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // Protocol-assignment blocks are never ordinary destinations, so an exit default does not
    // carry them. Refused on its own, without any published prefix naming them.
    for special in ["192.0.0.5", "192.88.99.1"] {
        assert!(
            !gateway_transit(
                own_member,
                special.parse().unwrap(),
                &local,
                &peer_owns,
                &publishes
            ),
            "{special} is special-use"
        );
    }
    // The Service VIP space is *not* blocked as a range: a VIP published explicitly stays
    // reachable, because the rule is about the exit default, not the address block.
    let behind_vip = |ip: IpAddr| {
        prefix("198.18.0.0", 16)
            .contains(ip)
            .then(|| prefix("198.18.0.0", 16))
    };
    assert!(gateway_transit(
        own_member,
        "198.18.1.5".parse().unwrap(),
        &local,
        &peer_owns,
        &behind_vip
    ));
    // A documentation block is a legitimate lab link, so it is not refused by the exit rule.
    let lab = |ip: IpAddr| {
        prefix("198.51.100.0", 24)
            .contains(ip)
            .then(|| prefix("198.51.100.0", 24))
    };
    assert!(gateway_transit(
        own_member,
        "198.51.100.5".parse().unwrap(),
        &local,
        &peer_owns,
        &lab
    ));
    // Our LAN's network address is not a host, even though the `/24` now wins.
    assert!(!gateway_transit(
        own_member,
        "10.20.0.0".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));
    // The broadcast address of our own LAN is refused for the same reason.
    assert!(!gateway_transit(
        own_member,
        "10.20.0.255".parse().unwrap(),
        &local,
        &peer_owns,
        &publishes
    ));

    // Return direction mirrors it: the LAN's host may come back, the Internet's may come back,
    // another private network's may not.
    assert!(gateway_return(
        "10.20.0.5".parse().unwrap(),
        own_member,
        &local,
        &peer_owns,
        &publishes
    ));
    assert!(gateway_return(
        "8.8.8.8".parse().unwrap(),
        own_member,
        &local,
        &peer_owns,
        &publishes
    ));
    assert!(!gateway_return(
        "192.168.5.5".parse().unwrap(),
        own_member,
        &local,
        &peer_owns,
        &publishes
    ));

    // Without forwarding the plan publishes nothing, whatever it is configured with.
    let idle = RoutingPlan {
        routes: BTreeSet::new(),
        masquerade: published.clone(),
        forward: false,
    };
    assert_eq!(idle.publishes("10.20.0.5".parse().unwrap()), None);
}

/// A published prefix that is not masqueraded decides nothing *for this node's own forwarding*:
/// `publishes` reads the masquerade set, which only a `masquerade = true` publish populates.
///
/// This is the design, not a gap. `masquerade` is orthogonal to `mode`: mode selects how claims
/// compete during resolution (failover keeps standbys, exclusive suppresses descendants), while
/// masquerade only says whether *this* node performs NAT for the prefix. A `masquerade = false`
/// publish is a pure announcement: other members still resolve it into a route and can reach the
/// network through whoever does forward it, and this node simply is not that forwarder. Refusing
/// the combination would remove that role.
#[test]
fn a_publish_without_masquerade_opens_nothing() {
    let published: BTreeSet<CidrPrefix> = BTreeSet::new();
    let local = |ip: IpAddr| ip == "172.29.0.2".parse::<IpAddr>().unwrap();
    let peer_owns = |ip: IpAddr| ip == "172.29.0.1".parse::<IpAddr>().unwrap();
    let plan = RoutingPlan {
        routes: BTreeSet::new(),
        masquerade: published.clone(),
        forward: true,
    };
    let publishes = |ip: IpAddr| plan.publishes(ip);
    let own_member: IpAddr = "172.29.0.1".parse().unwrap();
    let inside: IpAddr = "10.7.0.5".parse().unwrap();
    assert!(!gateway_transit(
        own_member, inside, &local, &peer_owns, &publishes
    ));
    assert!(!gateway_return(
        inside, own_member, &local, &peer_owns, &publishes
    ));
}

/// A node with routing enabled but no published prefix must still get a plan, so it can install
/// the prefixes it accepted; only the gateway half stays empty. The `None` case is "routing off".
#[test]
fn a_client_gets_a_steering_plan_and_a_publisher_also_masquerades() {
    let origin = identity();
    let mut client = router(vec![grant_for(&origin, "site", prefix("10.7.0.0", 24))], 0);
    let members = trust(&[&origin]);
    client
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 1, 0, 60),
                WALL,
                WALL + 60,
            ),
            &members,
            WALL,
            0,
        )
        .unwrap();
    client.observe(BTreeMap::new(), health(&[&origin]), 0);
    let plan = client.routing_plan();
    assert_eq!(plan.routes, BTreeSet::from([prefix("10.7.0.0", 24)]));
    assert!(plan.masquerade.is_empty());
    assert!(!plan.forward, "a client never forwards");
    assert!(
        client
            .routing_publishes("10.7.0.5".parse().unwrap())
            .is_none()
    );

    let publisher = identity();
    let mut gateway = Routes::new(
        Config {
            accept: AcceptPolicy {
                accept_subnets: true,
                ..AcceptPolicy::default()
            },
            grants: vec![grant_for(&origin, "site", prefix("10.7.0.0", 24))],
            publish: vec![Published {
                prefix: prefix("10.20.0.0", 24),
                group: group("site"),
                mode: AdvertiseMode::Failover,
                metric: 0,
                masquerade: true,
                ttl_secs: 60,
            }],
            interval_ms: 1_000,
        },
        NET,
        [3; 16],
        0,
    )
    .unwrap();
    gateway
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 1, 0, 60),
                WALL,
                WALL + 60,
            ),
            &members,
            WALL,
            0,
        )
        .unwrap();
    gateway.observe(BTreeMap::new(), health(&[&origin]), 0);
    let plan = gateway.routing_plan();
    assert_eq!(plan.routes, BTreeSet::from([prefix("10.7.0.0", 24)]));
    assert_eq!(plan.masquerade, BTreeSet::from([prefix("10.20.0.0", 24)]));
    assert!(plan.forward);
    // Only local config decides what is published: a remote advertisement's bit never widens it.
    assert!(
        gateway
            .routing_publishes("10.20.0.9".parse().unwrap())
            .is_some()
    );
    assert!(
        gateway
            .routing_publishes("10.7.0.5".parse().unwrap())
            .is_none()
    );
    assert!(
        gateway
            .routing_publishes("8.8.8.8".parse().unwrap())
            .is_none()
    );
    let _ = publisher;

    // Routing disabled: no plan at all.
    let node = Routes::new(
        Config {
            accept: AcceptPolicy::default(),
            grants: Vec::new(),
            publish: Vec::new(),
            interval_ms: 1_000,
        },
        NET,
        [3; 16],
        0,
    )
    .unwrap();
    assert!(
        node.routing_publishes("10.20.0.9".parse().unwrap())
            .is_none()
    );
}

/// The plan is a cache, so every path that can change the resolution must refresh it. Each case
/// below mutates one input and asserts the cache equals a fresh derivation from the same state —
/// a stale cache would silently keep a withdrawn route steered, or a published prefix closed.
#[test]
fn the_cached_plan_follows_every_resolution_change() {
    let origin = identity();
    let peers = trust(&[&origin]);
    let mut routes = router(vec![grant_for(&origin, "site", prefix("10.7.0.0", 24))], 0);
    // Health is an input to the resolution: an advertiser this receiver cannot reach resolves to
    // no active route at all, so every case below needs the origin reachable.
    routes.observe(BTreeMap::new(), health(&[&origin]), 0);
    let consistent = |routes: &Routes| {
        let derived = routes.derive_plan();
        assert_eq!(
            *routes.routing_plan(),
            derived,
            "cache diverged from a fresh derivation"
        );
    };

    // receive: a new active route appears in the plan immediately.
    routes
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 1, 0, 120),
                WALL,
                WALL + 120,
            ),
            &peers,
            WALL,
            0,
        )
        .unwrap();
    consistent(&routes);
    assert!(
        routes
            .routing_publishes("10.7.0.5".parse().unwrap())
            .is_none()
    );
    assert_eq!(
        routes.routing_plan().routes,
        BTreeSet::from([prefix("10.7.0.0", 24)])
    );

    // withdraw: a strictly newer withdrawal drops the record out of the plan.
    let withdrawal = RouteRecord::withdraw(
        advertisement(&origin, "site", prefix("10.7.0.0", 24), 2, 0, 120),
        &origin,
        NET,
        [7; 16],
        WALL,
        WALL + 120,
    )
    .unwrap()
    .encode()
    .unwrap();
    routes.receive(&withdrawal, &peers, WALL, 0).unwrap();
    consistent(&routes);
    assert!(routes.routing_plan().routes.is_empty());

    // expire: a record that reaches its deadline is gone, and so is its route.
    routes
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 3, 0, 60),
                WALL,
                WALL + 60,
            ),
            &peers,
            WALL,
            0,
        )
        .unwrap();
    consistent(&routes);
    assert!(!routes.routing_plan().routes.is_empty());
    routes.expire(WALL + 61, 61_000).unwrap();
    consistent(&routes);
    assert!(routes.routing_plan().routes.is_empty());

    // prune: losing membership drops the advertiser's routes.
    routes
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 4, 0, 300),
                WALL,
                WALL + 300,
            ),
            &peers,
            WALL,
            0,
        )
        .unwrap();
    consistent(&routes);
    assert!(!routes.routing_plan().routes.is_empty());
    routes.prune(&trust(&[]), WALL);
    consistent(&routes);
    assert!(routes.routing_plan().routes.is_empty());

    // observe: health is an input to the resolution, so it refreshes the cache too.
    let mut routes = router(vec![grant_for(&origin, "site", prefix("10.7.0.0", 24))], 0);
    routes
        .receive(
            &record(
                &origin,
                advertisement(&origin, "site", prefix("10.7.0.0", 24), 1, 0, 300),
                WALL,
                WALL + 300,
            ),
            &peers,
            WALL,
            0,
        )
        .unwrap();
    // Health arrives after the record: this is the observe path refreshing the cache.
    routes.observe(BTreeMap::new(), health(&[&origin]), 0);
    consistent(&routes);
    assert_eq!(
        routes.routing_plan().routes,
        BTreeSet::from([prefix("10.7.0.0", 24)])
    );
    routes.observe(BTreeMap::new(), Vec::new(), 0);
    consistent(&routes);
    assert!(routes.routing_plan().routes.is_empty());
}

#[test]
fn a_route_payload_reaches_its_own_branch_not_the_unsupported_fallback() {
    let mut lab = Lab::new(2);
    lab.pump(0, 1_500);
    let peer = lab.nodes[0].id();
    let target = lab.nodes[1].id();
    let network = lab.nodes[1].trust.network;
    let boot = lab.nodes[0].boot_id();
    let bytes = RouteRecord::sign(
        advertisement(
            &lab.nodes[0].identity,
            "site",
            prefix("10.4.0.0", 24),
            1,
            1_500,
            60,
        ),
        &lab.nodes[0].identity,
        network,
        boot,
        WALL,
        WALL + 60,
    )
    .unwrap()
    .encode()
    .unwrap();
    lab.nodes[1]
        .enable_routing(
            Config {
                accept: AcceptPolicy {
                    accept_subnets: true,
                    ..AcceptPolicy::default()
                },
                grants: vec![PrefixGrant {
                    advertiser: peer,
                    group: group("site"),
                    prefix: prefix("10.4.0.0", 24),
                }],
                publish: Vec::new(),
                interval_ms: 1_000,
            },
            None,
            1_500,
        )
        .unwrap();
    let endpoint = lab.nodes[1]
        .udp_endpoint(peer, lab.nodes[0].addresses().unwrap()[0])
        .unwrap();
    let envelope = Envelope {
        id: [1; 16],
        origin: peer,
        recipient: target,
        sequence: 1,
        issued: WALL,
        expires: WALL + 30,
        hop_limit: 8,
        payload: Payload::Route {
            record: bytes.clone(),
        },
    };
    let result = lab.nodes[1].control_at(&envelope, peer, (endpoint, false), &[], WALL + 1, 1_500);
    assert!(
        !matches!(result, Err(Error::Invalid("UNSUPPORTED_CONTROL"))),
        "Payload::Route must not fall through the unsupported-control fallback"
    );
    // 记录本身合法，因此这条分支真正执行到了接收与重算。
    result.unwrap();
    assert_eq!(
        lab.nodes[1].routing_observation().unwrap().candidates.len(),
        1
    );
    // 直连邻居校验：同一份记录换个 ingress 投递仍被拒，且不依赖兜底。
    assert!(matches!(
        lab.nodes[1].control_at(&envelope, target, (endpoint, false), &[], WALL + 1, 1_500),
        Err(Error::Invalid("ROUTE_REQUIRES_DIRECT_NEIGHBOR"))
    ));
}
