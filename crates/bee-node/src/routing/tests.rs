//! Node-level route advertisement and persisted floor tests.
use super::*;
use crate::autonomy::tests::Lab;
use bee_core::{
    NetworkId,
    control::{Envelope, Payload},
    identity::{Identity, Trust},
    routing::{
        AcceptPolicy, AdvertiseGroup, AdvertiseMode, Config, PrefixGrant, RouteAdvertisement,
        RouteRecord,
    },
};
use bee_platform::floors::FloorStore;
const WALL: u64 = 1_800_000_000;
const NET: NetworkId = [7; 6];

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

fn router(grants: Vec<PrefixGrant>, now: u64) -> Routes {
    Routes::new(config(grants), NET, [3; 16], now).unwrap()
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
    let store = FloorStore::open(&path).unwrap();
    assert!(store.load().unwrap().is_empty());
    store.save(routes.floors()).unwrap();
    let rows = store.load().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, key);
    assert_eq!(rows[0].1, 7);
    let mut restarted = router(vec![grant_for(&peer, "site", prefix("10.3.0.0", 24))], 0);
    restarted.restore_floors(rows);
    assert!(
        restarted
            .floors()
            .any(|(row, sequence, _)| row == key && sequence == 7)
    );
    // 存档本身不可被截断或篡改：任何长度不符都失败关闭。
    std::fs::write(&path, b"RTFL\x01\x00\x00\x00\x01").unwrap();
    assert!(matches!(
        store.load(),
        Err(Error::Store(bee_core::StoreError::RouteFloorStoreCorrupt))
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tmp"));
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
