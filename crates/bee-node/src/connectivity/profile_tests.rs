//! The public profile entry drives the existing protected files and real discovery worker.
use super::*;
use crate::{
    Limits,
    connectivity::{DiscoverySeeds, NetworkProfile, discovery::Config, test_fixtures},
};
use bee_core::membership::{Ticket, TicketClaims};
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, time::Instant};

struct Fixture {
    a: Scratch,
    b: Scratch,
    root: Identity,
    a_id: [u8; 32],
    b_id: [u8; 32],
    key: [u8; 20],
}
impl Fixture {
    fn new() -> Result<Self> {
        let a = Scratch::new()?;
        let b = Scratch::new()?;
        let root = Identity::generate()?;
        let ai = crate::identity::create(&a.0.join("identity"))?;
        let bi = crate::identity::create(&b.0.join("identity"))?;
        let network = network_id(&root.public());
        let ticket = |identity: &Identity| {
            Ticket::sign(
                TicketClaims {
                    network,
                    subject: identity.public(),
                    revision: 1,
                    not_before: WALL,
                    expires: WALL + 60,
                    relay: true,
                    data: true,
                    revoked: false,
                },
                &root,
            )
        };
        let at = ticket(&ai)?;
        let bt = ticket(&bi)?;
        for (dir, ticket) in [(&a, &at), (&b, &bt)] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.0.join("ticket"))?
                .write_all(&ticket.encode()?)?;
        }
        let state = test_fixtures::management_state(
            &root,
            network,
            &[
                (ai.id(), Ipv4Addr::new(10, 0, 0, 1)),
                (bi.id(), Ipv4Addr::new(10, 0, 0, 2)),
            ],
            false,
        )?;
        for (dir, owner) in [(&a, ai.id()), (&b, bi.id())] {
            test_fixtures::management_config(&state, owner, dir.0.join("management"))?;
        }
        drop(DiscoverySeeds::create(
            &a.0.join("seeds"),
            network,
            ai.id(),
            &[bt],
        )?);
        drop(DiscoverySeeds::create(
            &b.0.join("seeds"),
            network,
            bi.id(),
            &[at],
        )?);
        let key = protected_key(&a, network)?;
        std::fs::copy(a.record(), b.record())?;
        std::fs::set_permissions(b.record(), std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            a,
            b,
            root,
            a_id: ai.id(),
            b_id: bi.id(),
            key,
        })
    }
    fn management(&self, alias: &str) -> crate::management::Config {
        let dir = if alias == "a" { &self.a } else { &self.b };
        crate::management::Config {
            state_file: dir.0.join("management"),
            governance_public: self.root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: false,
        }
    }
    fn profile(&self, alias: &str, bootstrap: Vec<SocketAddrV4>) -> NetworkProfile {
        let dir = if alias == "a" { &self.a } else { &self.b };
        NetworkProfile {
            alias: alias.into(),
            identity_file: dir.0.join("identity"),
            ticket_file: dir.0.join("ticket"),
            authorities: vec![self.root.public()],
            sequence_file: dir.0.join("sequence"),
            bind_addresses: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            limits: Limits::default(),
            discovery: Config {
                secret: dir.record(),
                seeds: vec![[0x77; 32]],
                bootstrap,
                bootstrap_names: Vec::new(),
                options: Default::default(),
                source_socket: None,
                announce: false,
            },
            seeds_file: dir.0.join("seeds"),
        }
    }
    fn profiles(&self, bootstrap: Vec<SocketAddrV4>) -> Vec<NetworkProfile> {
        vec![
            self.profile("a", bootstrap.clone()),
            self.profile("b", bootstrap),
        ]
    }
}

#[test]
fn selects_exact_bounded_aliases_and_rejects_bad_sets() -> Result<()> {
    let f = Fixture::new()?;
    assert_eq!(NetworkProfile::select("a", f.profiles(vec![]))?.alias, "a");
    for (alias, code) in [
        ("", "NETWORK_PROFILE_ALIAS_EMPTY"),
        ("A", "NETWORK_PROFILE_ALIAS_UNKNOWN"),
        ("a/b", "NETWORK_PROFILE_ALIAS_INVALID"),
    ] {
        assert!(
            matches!(NetworkProfile::select(alias, f.profiles(vec![])), Err(Error::Invalid(actual)) if actual == code)
        );
    }
    assert!(matches!(
        NetworkProfile::select(&"x".repeat(129), f.profiles(vec![])),
        Err(Error::Invalid("NETWORK_PROFILE_ALIAS_INVALID"))
    ));
    assert!(matches!(
        NetworkProfile::select("a", vec![f.profile("a", vec![]), f.profile("a", vec![])]),
        Err(Error::Invalid("NETWORK_PROFILE_ALIAS_DUPLICATE"))
    ));
    assert!(matches!(
        NetworkProfile::select("a", (0..17).map(|_| f.profile("a", vec![])).collect()),
        Err(Error::Invalid("NETWORK_PROFILE_LIMIT"))
    ));
    Ok(())
}

#[test]
fn profiles_start_real_workers_and_authenticate_data() -> Result<()> {
    // The runtime outlives every Node, including on error or unwind.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let f = Fixture::new()?;
    let (_testnet, bootstrap) = testnet();
    let b = NetworkProfile::select("b", f.profiles(bootstrap.clone()))?.start(
        runtime.handle(),
        f.management("b"),
        WALL,
        0,
    )?;
    assert_eq!(b.id(), f.b_id);
    let mesh = mesh_addr(&b)?;
    let announcer = backend(&bootstrap)?;
    settle();
    let _wan = announcer.lookup(f.key)?;
    announcer.announce(f.key, mesh)?;
    announcer.close()?;
    let a = NetworkProfile::select("a", f.profiles(bootstrap))?.start(
        runtime.handle(),
        f.management("a"),
        WALL,
        0,
    )?;
    assert_eq!(a.id(), f.a_id);
    let mut nodes = vec![a, b];
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline
        && (nodes[0].neighbor_epoch(f.b_id).is_none() || nodes[1].neighbor_epoch(f.a_id).is_none())
    {
        pump(&mut nodes, 0)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(nodes[0].neighbor_epoch(f.b_id).is_some());
    assert_eq!(
        nodes[0].neighbor_epoch(f.b_id),
        nodes[1].neighbor_epoch(f.a_id)
    );
    assert!(nodes[1].stats.cookie_retries_sent > 0 && nodes[1].stats.cookies_validated > 0);
    assert!(nodes[1].stats.signature_checks > 0 && nodes[1].stats.noise_started > 0);
    assert!(nodes[0].transports.neighbors[&f.b_id].configured.is_empty());
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let now = test_fixtures::activate_addresses(&mut nodes)?;
    let packet = ipv4(b"local profile to authenticated DATA");
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert_eq!(
        nodes[1].receive_ip().map(|received| received.packet),
        Some(packet)
    );
    for node in &mut nodes {
        let dht = node.discovery_local_addr();
        let cleanup = node.stop_discovery();
        runtime.block_on(cleanup.wait())?;
        if let Some(addr) = dht {
            std::net::UdpSocket::bind(addr)?;
        }
    }
    let sockets: Vec<_> = nodes
        .iter()
        .map(|node| node.addresses().unwrap()[0])
        .collect();
    drop(nodes);
    for address in sockets {
        std::net::UdpSocket::bind(address)?;
    }
    Ok(())
}

#[test]
fn invalid_credentials_and_seed_context_fail_before_worker() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let f = Fixture::new()?;
    for case in 0..7 {
        let mut p = f.profile("a", vec![]);
        match case {
            0 => p.identity_file = f.a.0.join("missing"),
            1 => p.ticket_file = f.a.0.join("missing"),
            2 => p.ticket_file = f.b.0.join("ticket"),
            3 => p.authorities = vec![Identity::generate()?.public()],
            4 => p.seeds_file = f.b.0.join("seeds"),
            5 => p.seeds_file = f.a.0.join("missing"),
            _ => {
                std::fs::set_permissions(&p.ticket_file, std::fs::Permissions::from_mode(0o644))?;
            }
        }
        assert!(
            NetworkProfile::select("a", vec![p])?
                .start(runtime.handle(), f.management("a"), WALL, 0)
                .is_err()
        );
    }
    std::fs::set_permissions(f.a.0.join("ticket"), std::fs::Permissions::from_mode(0o600))?;
    for field in 0..3 {
        let p = f.profile("a", vec![]);
        let file = match field {
            0 => &p.identity_file,
            1 => &p.ticket_file,
            _ => &p.seeds_file,
        };
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644))?;
        assert!(
            NetworkProfile::select("a", vec![p])?
                .start(runtime.handle(), f.management("a"), WALL, 0)
                .is_err()
        );
        let path = match field {
            0 => f.a.0.join("identity"),
            1 => f.a.0.join("ticket"),
            _ => f.a.0.join("seeds"),
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    for field in 0..2 {
        let fifo = f.a.0.join(format!("fifo-{field}"));
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is a live NUL-terminated path inside the fixture directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let mut p = f.profile("a", vec![]);
        if field == 0 {
            p.identity_file = fifo;
        } else {
            p.ticket_file = fifo;
        }
        let started = Instant::now();
        assert!(
            NetworkProfile::select("a", vec![p])?
                .start(runtime.handle(), f.management("a"), WALL, 0)
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }
    let foreign = Scratch::new()?;
    let other_root = Identity::generate()?;
    let peer = Identity::generate()?;
    let other_network = network_id(&other_root.public());
    let foreign_ticket = Ticket::sign(
        TicketClaims {
            network: other_network,
            subject: peer.public(),
            revision: 1,
            not_before: WALL,
            expires: WALL + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        &other_root,
    )?;
    drop(DiscoverySeeds::create(
        &foreign.0.join("seeds"),
        other_network,
        f.a_id,
        &[foreign_ticket],
    )?);
    let mut p = f.profile("a", vec![]);
    p.seeds_file = foreign.0.join("seeds");
    assert!(matches!(
        NetworkProfile::select("a", vec![p])?.start(runtime.handle(), f.management("a"), WALL, 0),
        Err(Error::Invalid("DISCOVERY_SEEDS_CONTEXT"))
    ));
    Ok(())
}

#[test]
fn bad_secret_reports_asynchronously_and_cleans_up() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let f = Fixture::new()?;
    let mut p = f.profile("a", vec![]);
    p.discovery.secret = f.a.0.join("missing-secret");
    let mut node = NetworkProfile::select("a", vec![p])?.start(
        runtime.handle(),
        f.management("a"),
        WALL,
        0,
    )?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline
        && !node
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_SECRET_MISSING")
    {
        node.poll(WALL, 0)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        node.stats
            .drop_reasons
            .contains_key("DISCOVERY_SECRET_MISSING")
    );
    let address = node.addresses()?[0];
    let cleanup = node.stop_discovery();
    runtime.block_on(cleanup.wait())?;
    assert!(cleanup.is_finished());
    drop(node);
    std::net::UdpSocket::bind(address)?;
    Ok(())
}
