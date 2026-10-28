//! Protected operator pins plus the real worker and authenticated UDP/DATA chain.
use super::*;
use crate::{
    Limits,
    connectivity::{DiscoverySeeds, discovery::Config},
};
use mesh_core::membership::{TICKET_LEN, Ticket, TicketClaims};
use sha2::Digest;
use std::time::Instant;

pub(super) fn member(root: &Identity, scratch: &Scratch, name: &str) -> Result<(Node, Ticket)> {
    member_with_limits(root, scratch, name, Limits::default())
}

fn member_with_limits(
    root: &Identity,
    scratch: &Scratch,
    name: &str,
    limits: Limits,
) -> Result<(Node, Ticket)> {
    let identity = Identity::generate()?;
    let ticket = Ticket::sign(
        TicketClaims {
            network: network_id(&root.public()),
            subject: identity.public(),
            revision: 1,
            not_before: WALL,
            expires: WALL + 60,
            relay: true,
            data: true,
            revoked: false,
        },
        root,
    )?;
    let node = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root.public()],
            sequence_file: scratch.0.join(name),
        },
        &[SocketAddr::from(([127, 0, 0, 1], 0))],
        NetScope::LoopbackLab,
        limits,
        WALL,
        0,
    )?;
    Ok((node, ticket))
}

pub(super) fn config(scratch: &Scratch, bootstrap: Vec<SocketAddrV4>) -> Config {
    Config {
        secret: scratch.record(),
        seeds: Vec::new(),
        bootstrap,
        announce: false,
        allow_unverified_announce: false,
    }
}

pub(super) fn seed_file(scratch: &Scratch, node: &Node, tickets: &[Ticket]) -> Result<PathBuf> {
    let path = scratch.0.join("seeds");
    drop(DiscoverySeeds::create(
        &path,
        node.trust.network,
        node.id(),
        tickets,
    )?);
    Ok(path)
}

#[test]
fn protected_seed_files_reject_context_corruption_duplicates_and_unsafe_files() -> Result<()> {
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let (node, own) = member(&root, &scratch, "a")?;
    let (_, ticket) = member(&root, &scratch, "b")?;
    let network = node.trust.network;
    let owner = node.id();
    let path = seed_file(&scratch, &node, std::slice::from_ref(&ticket))?;
    let bytes = std::fs::read(&path)?;
    assert_eq!(bytes.len(), 69 + TICKET_LEN + 32);
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o7777,
        0o600
    );
    let loaded = DiscoverySeeds::load(&path, network, owner)?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    assert!(DiscoverySeeds::create(&path, network, owner, std::slice::from_ref(&ticket)).is_err());
    drop(loaded);
    assert!(DiscoverySeeds::load(&path, [8; 32], owner).is_err());
    assert!(DiscoverySeeds::load(&path, network, [8; 32]).is_err());
    let missing = scratch.0.join("missing");
    assert!(DiscoverySeeds::load(&missing, network, owner).is_err());
    assert!(!missing.exists());
    assert!(DiscoverySeeds::create(&missing, network, owner, &[]).is_err());
    assert!(DiscoverySeeds::create(&missing, network, owner, &[own]).is_err());
    assert!(DiscoverySeeds::create(&missing, network, owner, &vec![ticket.clone(); 5]).is_err());
    assert!(
        DiscoverySeeds::create(&missing, network, owner, &[ticket.clone(), ticket.clone()])
            .is_err()
    );
    let mut foreign = ticket.claims.clone();
    foreign.network = [8; 32];
    assert!(
        DiscoverySeeds::create(&missing, network, owner, &[Ticket::sign(foreign, &root)?]).is_err()
    );
    let mut four = vec![ticket.clone()];
    for _ in 0..3 {
        let mut claims = ticket.claims.clone();
        claims.subject = Identity::generate()?.public();
        four.push(Ticket::sign(claims, &root)?);
    }
    let full = scratch.0.join("four");
    drop(DiscoverySeeds::create(&full, network, owner, &four)?);
    assert_eq!(std::fs::metadata(&full)?.len(), 857);
    assert!(DiscoverySeeds::load(&full, network, owner).is_ok());
    for offset in [0, 4, 36, 68, 69, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        std::fs::write(&path, bad)?;
        assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    }
    for bad in [
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.clone(), vec![0]].concat(),
        vec![0; 858],
    ] {
        std::fs::write(&path, bad)?;
        assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    }
    // Even with a valid checksum, a duplicated subject is rejected during structural loading.
    let mut duplicate = bytes[..bytes.len() - 32].to_vec();
    duplicate[68] = 2;
    duplicate.extend_from_slice(&ticket.encode()?);
    let mut hash = sha2::Sha256::new();
    hash.update(b"mesh-discovery-seeds-v1\0");
    hash.update(&duplicate);
    duplicate.extend_from_slice(&hash.finalize());
    std::fs::write(&path, duplicate)?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    std::fs::write(&path, &bytes)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::symlink(&path, scratch.0.join("link"))?;
    assert!(DiscoverySeeds::load(&scratch.0.join("link"), network, owner).is_err());
    let pipe = scratch.0.join("pipe");
    let name = std::ffi::CString::new(pipe.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: name is a NUL-terminated fixture path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(DiscoverySeeds::load(&pipe, network, owner).is_err());
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o770))?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    std::fs::set_permissions(&scratch.0, std::fs::Permissions::from_mode(0o700))?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_ok());
    Ok(())
}

#[test]
fn protected_seed_batch_preflights_every_ticket_before_admission() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let (mut node, _) = member(&root, &scratch, "a")?;
    let (_, good) = member(&root, &scratch, "b")?;
    let (_, other) = member(&root, &scratch, "c")?;
    let network = node.trust.network;
    let owner = node.id();
    for case in 0..5 {
        let mut bad = other.clone();
        match case {
            0 => bad.signature[0] ^= 1,
            1 => bad = Ticket::sign(bad.claims, &Identity::generate()?)?,
            2 => {
                bad.claims.not_before = WALL - 60;
                bad.claims.expires = WALL;
                bad = Ticket::sign(bad.claims, &root)?;
            }
            3 => {
                node.admit_member_ticket(other.clone(), WALL, 0)?;
                node.revoke_member(mesh_core::identity::node_id(&other.claims.subject), WALL, 0);
            }
            _ => {
                let mut newer = other.claims.clone();
                newer.revision = 2;
                node.admit_member_ticket(Ticket::sign(newer, &root)?, WALL, 0)?;
            }
        }
        let path = scratch.0.join(format!("batch-{case}"));
        drop(DiscoverySeeds::create(
            &path,
            network,
            owner,
            &[good.clone(), bad],
        )?);
        let loaded = DiscoverySeeds::load(&path, network, owner)?;
        assert!(
            node.enable_discovery_with_seeds(
                loaded,
                config(&scratch, Vec::new()),
                runtime.handle(),
                WALL,
                0
            )
            .is_err()
        );
        assert!(
            node.trust
                .member(&mesh_core::identity::node_id(&good.claims.subject))
                .is_err()
        );
        assert!(!node.discovery_enabled());
        assert!(node.neighbors.is_empty() && node.sessions.is_empty() && node.routes.is_empty());
    }
    // Loading is not admission: a previously loaded file cannot be applied to another host.
    let path = seed_file(&scratch, &node, &[good])?;
    let loaded = DiscoverySeeds::load(&path, network, owner)?;
    let (mut other_host, _) = member(&root, &scratch, "other-host")?;
    assert!(
        other_host
            .enable_discovery_with_seeds(
                loaded,
                config(&scratch, Vec::new()),
                runtime.handle(),
                WALL,
                0
            )
            .is_err()
    );
    assert_eq!(other_host.member_count(), Some(1));
    Ok(())
}

#[test]
fn protected_seed_start_validation_precedes_admission() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    for case in 0..3 {
        let scratch = Scratch::new()?;
        let root = Identity::generate()?;
        let (mut node, _) = member(&root, &scratch, "a")?;
        let (_, ticket) = member(&root, &scratch, "b")?;
        let remote = mesh_core::identity::node_id(&ticket.claims.subject);
        let file = seed_file(&scratch, &node, &[ticket])?;
        let seeds = DiscoverySeeds::load(&file, node.trust.network, node.id())?;
        let mut options = config(&scratch, Vec::new());
        let expected = match case {
            0 => {
                options.secret = PathBuf::new();
                "DISCOVERY_SECRET_PATH"
            }
            1 => {
                options
                    .bootstrap
                    .push(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                "DISCOVERY_BOOTSTRAP_PORT"
            }
            _ => {
                node.require_tcp();
                "DISCOVERY_UNSUPPORTED"
            }
        };
        assert!(matches!(
            node.enable_discovery_with_seeds(seeds, options, runtime.handle(), WALL, 0),
            Err(mesh_core::Error::Invalid(code)) if code == expected
        ));
        assert!(node.trust.member(&remote).is_err());
        assert_eq!(node.member_count(), Some(1));
        assert!(!node.discovery_enabled());
        assert!(node.neighbors.is_empty() && node.sessions.is_empty() && node.routes.is_empty());
    }
    Ok(())
}

#[test]
fn protected_seed_tickets_do_not_grant_managed_membership() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let limits = Limits {
        memory_bytes: Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
        ..Default::default()
    };
    let (mut node, _) = member_with_limits(&root, &scratch, "a", limits)?;
    let (_, ticket) = member(&root, &scratch, "b")?;
    let remote = mesh_core::identity::node_id(&ticket.claims.subject);
    let path_on_disk = seed_file(&scratch, &node, &[ticket])?;
    node.enable_management(
        crate::management::Config {
            state_file: scratch.0.join("management"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16],
            initialize: true,
        },
        None,
        WALL,
        0,
    )?;
    // A healthy but empty committed view is not management authorization for local tickets.
    assert!(node.authorized_config()?.member(&remote, WALL).is_none());
    let loaded = DiscoverySeeds::load(&path_on_disk, node.trust.network, node.id())?;
    assert!(
        node.enable_discovery_with_seeds(
            loaded,
            config(&scratch, Vec::new()),
            runtime.handle(),
            WALL,
            0,
        )
        .is_err()
    );
    assert!(node.trust.member(&remote).is_err());
    assert_eq!(node.member_count(), Some(1));
    assert!(!node.discovery_enabled());
    assert!(node.neighbors.is_empty() && node.sessions.is_empty() && node.routes.is_empty());
    Ok(())
}

#[test]
fn protected_seed_load_then_worker_lookup_authenticates_real_udp_and_data() -> Result<()> {
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let (a, _) = member(&root, &scratch, "a")?;
    let (b, ticket) = member(&root, &scratch, "b")?;
    let (a_id, b_id) = (a.id(), b.id());
    let mut nodes = vec![a, b];
    assert_eq!(nodes[0].member_count(), Some(1));
    assert!(nodes[0].trust.member(&b_id).is_err());
    let path_on_disk = seed_file(&scratch, &nodes[0], &[ticket])?;
    let key = protected_key(&scratch, nodes[0].trust.network)?;
    let (_testnet, bootstrap) = testnet();
    let mesh = mesh_addr(&nodes[1])?;
    let announcer = backend(&bootstrap)?;
    settle();
    let _wan = announcer.lookup(key)?;
    announcer.announce(key, mesh)?;
    announcer.close()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let loaded = DiscoverySeeds::load(&path_on_disk, nodes[0].trust.network, a_id)?;
    let mut options = config(&scratch, bootstrap);
    options.seeds = vec![a_id]; // Replaced, not merged; caller-owned options otherwise stay intact.
    nodes[0].enable_discovery_with_seeds(loaded, options, runtime.handle(), WALL, 0)?;
    assert!(nodes[0].neighbors.is_empty() && nodes[0].routes.is_empty());
    assert!(nodes[1].trust.member(&a_id).is_err());
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline && nodes[0].neighbor_epoch(b_id).is_none() {
        std::thread::sleep(Duration::from_millis(200));
        pump(&mut nodes, 0)?;
    }
    assert!(
        nodes[0].neighbor_epoch(b_id).is_some(),
        "seed did not authenticate"
    );
    assert_eq!(nodes[0].neighbor_epoch(b_id), nodes[1].neighbor_epoch(a_id));
    assert!(nodes[1].stats.cookie_retries_sent > 0);
    assert!(nodes[1].stats.signature_checks > 0 && nodes[1].stats.noise_started > 0);
    assert!(nodes[0].neighbors[&b_id].configured.is_empty());
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let packet = ipv4(b"protected ticket file to real worker to authenticated DATA");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert!(
        nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[0].authorized_config().is_err() && nodes[1].authorized_config().is_err());
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}

#[test]
fn protected_seed_same_key_stranger_and_wrong_key_grant_no_channel() -> Result<()> {
    for wrong_key in [false, true] {
        let scratch = Scratch::new()?;
        let root = Identity::generate()?;
        let (a, _) = member(&root, &scratch, "a")?;
        let (b, ticket) = member(&root, &scratch, "b")?;
        let (c, _) = member(&root, &scratch, "c")?;
        let (a_id, b_id, c_id) = (a.id(), b.id(), c.id());
        let mut nodes = vec![a, if wrong_key { b } else { c }];
        let path_on_disk = seed_file(&scratch, &nodes[0], &[ticket])?;
        let key = protected_key(&scratch, nodes[0].trust.network)?;
        let (_testnet, bootstrap) = testnet();
        let mesh = mesh_addr(&nodes[1])?;
        let announcer = backend(&bootstrap)?;
        let announced_key = if wrong_key { OTHER_KEY } else { key };
        settle();
        let _wan = announcer.lookup(announced_key)?;
        announcer.announce(announced_key, mesh)?;
        announcer.close()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let loaded = DiscoverySeeds::load(&path_on_disk, nodes[0].trust.network, a_id)?;
        nodes[0].enable_discovery_with_seeds(
            loaded,
            config(&scratch, bootstrap),
            runtime.handle(),
            WALL,
            0,
        )?;
        let deadline = Instant::now() + Duration::from_secs(if wrong_key { 6 } else { 25 });
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
            pump(&mut nodes, 0)?;
            if !wrong_key && !nodes[0].neighbors.is_empty() {
                break;
            }
        }
        assert!(nodes[0].discovery_local_addr().is_some());
        if !wrong_key {
            assert!(
                nodes[0].neighbors.contains_key(&b_id),
                "poisoned hint was not attempted"
            );
        } else {
            assert!(nodes[0].neighbors.is_empty());
        }
        assert!(nodes[0].trust.member(&c_id).is_err());
        assert!(nodes[1].trust.member(&a_id).is_err());
        for node in &nodes {
            assert!(node.hop_keys.is_empty() && node.sessions.is_empty() && node.routes.is_empty());
            assert_eq!(node.paths.path_count(), 0);
            assert!(node.authorized_config().is_err());
        }
        assert!(nodes[0].neighbor_epoch(b_id).is_none());
        assert_eq!(nodes[0].member_count(), Some(2));
        assert_eq!(nodes[1].member_count(), Some(1));
        assert!(nodes[0].begin_session(b_id, WALL, 0).is_err());
        runtime.block_on(nodes[0].disable_discovery())?;
    }
    Ok(())
}

#[test]
fn bad_seed_file_and_empty_lookup_preserve_bootstrap_relay_session_and_counter() -> Result<()> {
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let mut nodes = Vec::new();
    let mut tickets = Vec::new();
    for name in ["a", "relay", "b"] {
        let (node, ticket) = member(&root, &scratch, name)?;
        nodes.push(node);
        tickets.push(ticket);
    }
    // Reuse the public bootstrap entry and real handshakes, not synthetic healthy Path state.
    for (a, b) in [(0, 1), (1, 2)] {
        let address = nodes[b].addresses()?;
        let id = nodes[a].add_bootstrap(tickets[b].clone(), address, WALL, 0)?;
        nodes[a].begin_neighbor(id, WALL, 0)?;
        pump(&mut nodes, 0)?;
    }
    let (a_id, relay_id, b_id) = (nodes[0].id(), nodes[1].id(), nodes[2].id());
    nodes[0].admit_member_ticket(tickets[2].clone(), WALL, 0)?;
    nodes[2].admit_member_ticket(tickets[0].clone(), WALL, 0)?;
    nodes[0].set_route(b_id, relay_id)?;
    nodes[2].set_route(a_id, relay_id)?;
    session(&mut nodes, 0, 2, 0)?;
    let route = path(&mut nodes, &[0, 1, 2], 0)?;
    let epoch = nodes[0].session_epoch(b_id);
    let configured = nodes[0].neighbors[&relay_id].configured.clone();
    let file = seed_file(&scratch, &nodes[0], &[tickets[1].clone()])?;
    let mut bytes = std::fs::read(&file)?;
    bytes[69] ^= 1;
    std::fs::write(&file, bytes)?;
    assert!(DiscoverySeeds::load(&file, nodes[0].trust.network, a_id).is_err());
    assert!(!nodes[0].discovery_enabled());
    let forwarded = nodes[1].stats.forwarded;
    let packet = ipv4(b"bad discovery file leaves authenticated relay traffic running");
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert!(
        nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[1].stats.forwarded > forwarded);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(nodes[0].session_epoch(b_id), epoch);
    assert_eq!(nodes[0].neighbors[&relay_id].configured, configured);

    // A separate, lawful seed has never run a Node and has no announced mesh endpoint.
    let offline = Identity::generate()?;
    let offline_id = offline.id();
    let mut claims = tickets[1].claims.clone();
    claims.subject = offline.public();
    let offline_ticket = Ticket::sign(claims, &root)?;
    let file = scratch.0.join("offline-seeds");
    drop(DiscoverySeeds::create(
        &file,
        nodes[0].trust.network,
        a_id,
        &[offline_ticket],
    )?);
    let _key = protected_key(&scratch, nodes[0].trust.network)?;
    let (_testnet, bootstrap) = testnet();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let loaded = DiscoverySeeds::load(&file, nodes[0].trust.network, a_id)?;
    let started = Instant::now();
    nodes[0].enable_discovery_with_seeds(
        loaded,
        config(&scratch, bootstrap),
        runtime.handle(),
        WALL,
        0,
    )?;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "startup waited for discovery"
    );
    assert!(nodes[0].discovery_enabled());
    assert!(matches!(
        nodes[0].begin_session(offline_id, WALL, 0),
        Err(Error::Invalid("NO_CONTROL_ROUTE"))
    ));
    // Stop waiting at the first completed lookup, well before the next 60-second period.
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline
        && !nodes[0]
            .stats
            .drop_reasons
            .contains_key("DISCOVERY_LOOKUP_EMPTY")
    {
        std::thread::sleep(Duration::from_millis(100));
        pump(&mut nodes, 0)?;
    }
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_EMPTY"),
        Some(&1)
    );
    pump(&mut nodes, 0)?;
    assert_eq!(
        nodes[0].stats.drop_reasons.get("DISCOVERY_LOOKUP_EMPTY"),
        Some(&1)
    );
    assert!(nodes[0].neighbor_epoch(offline_id).is_none());
    assert!(!nodes[0].neighbors.contains_key(&offline_id));
    assert!(matches!(
        nodes[0].begin_session(offline_id, WALL, 0),
        Err(Error::Invalid("NO_CONTROL_ROUTE"))
    ));

    let binding = nodes[0].paths.route(route, 0)?;
    let (peer, session_epoch, label) = (binding.peer, binding.epoch, binding.label);
    let probe = nodes[0]
        .sessions
        .get_mut(&(peer, session_epoch))
        .expect("existing session")
        .encrypt(&packet, label, 8, 0)?;
    let counter = mesh_wire::DataHeader::decode(&probe)?.counter;
    let forwarded = nodes[1].stats.forwarded;
    nodes[0].send_ip(route, &packet, 8, None, 0)?;
    pump(&mut nodes, 0)?;
    assert!(
        nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[1].stats.forwarded > forwarded);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(nodes[0].session_epoch(b_id), epoch);
    assert_eq!(nodes[0].neighbors[&relay_id].configured, configured);
    let probe = nodes[0]
        .sessions
        .get_mut(&(peer, session_epoch))
        .expect("same session")
        .encrypt(&packet, label, 8, 0)?;
    assert_eq!(mesh_wire::DataHeader::decode(&probe)?.counter, counter + 2);
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}
