//! Protected operator pins plus the real worker and authenticated UDP/DATA chain.
use super::*;
use crate::{
    Limits,
    connectivity::{DiscoverySecret, DiscoverySeeds, discovery::Config, test_fixtures},
    telemetry::DropReason,
};
use bee_core::RpcFailure;
use bee_core::membership::{TICKET_LEN, Ticket};
use sha2::Digest;
use std::time::Instant;

pub(super) fn member(root: &Identity, scratch: &Scratch, name: &str) -> Result<(Node, Ticket)> {
    let identity = Identity::generate()?;
    let state = test_fixtures::management_state(
        root,
        network_id(&root.public()),
        &[(identity.id(), Ipv4Addr::new(10, 0, 0, 1))],
        false,
    )?;
    bind_member(root, scratch, name, Limits::default(), identity, &state)
}

fn bind_member(
    root: &Identity,
    scratch: &Scratch,
    name: &str,
    limits: Limits,
    identity: Identity,
    state: &bee_core::management::State,
) -> Result<(Node, Ticket)> {
    let management = test_fixtures::management_config(
        state,
        identity.id(),
        scratch.0.join(format!("{name}.management")),
    )?;
    let ticket =
        test_fixtures::member_ticket(state.network(), identity.public(), root, WALL, WALL + 60)?;
    let node = Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket: ticket.clone(),
            authorities: vec![root.public()],
            sequence_file: scratch.0.join(name),
            management,
        },
        &[SocketAddr::from(([127, 0, 0, 1], 0))],
        limits,
        WALL,
        0,
    )?;
    Ok((node, ticket))
}

/// One member whose ticket claims an explicit `NetworkId`: two deployments can share that raw id
/// (and therefore the protected secret and its 20-byte key) while pinning different authorities.
fn member_of_network(
    root: &Identity,
    network: NetworkId,
    scratch: &Scratch,
    name: &str,
) -> Result<(Node, Ticket)> {
    let identity = Identity::generate()?;
    let state = test_fixtures::management_state(
        root,
        network,
        &[(identity.id(), Ipv4Addr::new(10, 0, 0, 1))],
        false,
    )?;
    bind_member(root, scratch, name, Limits::default(), identity, &state)
}

/// Each host opens the same signed governance chain, but admits only its own ticket.
pub(super) fn members(
    root: &Identity,
    bindings: &[(&Scratch, &str, u8)],
    additional: &[(bee_core::NodeId, Ipv4Addr)],
    publish: bool,
) -> Result<Vec<(Node, Ticket)>> {
    let identities = bindings
        .iter()
        .map(|_| Identity::generate())
        .collect::<Result<Vec<_>>>()?;
    let governed: Vec<_> = identities
        .iter()
        .zip(bindings)
        .map(|(identity, (_, _, address))| (identity.id(), Ipv4Addr::new(10, 0, 0, *address)))
        .chain(additional.iter().copied())
        .collect();
    let state =
        test_fixtures::management_state(root, network_id(&root.public()), &governed, publish)?;
    identities
        .into_iter()
        .zip(bindings)
        .map(|(identity, (scratch, name, _))| {
            bind_member(root, scratch, name, Limits::default(), identity, &state)
        })
        .collect()
}

pub(super) fn config(scratch: &Scratch, bootstrap: Vec<SocketAddrV4>) -> Config {
    Config {
        secret: scratch.record(),
        seeds: Vec::new(),
        bootstrap,
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: false,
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
    assert_eq!(bytes.len(), 43 + TICKET_LEN + 32);
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o7777,
        0o600
    );
    let loaded = DiscoverySeeds::load(&path, network, owner)?;
    assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    assert!(DiscoverySeeds::create(&path, network, owner, std::slice::from_ref(&ticket)).is_err());
    drop(loaded);
    assert!(DiscoverySeeds::load(&path, [8; 6], owner).is_err());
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
    foreign.network = [8; 6];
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
    assert_eq!(std::fs::metadata(&full)?.len(), 727);
    assert!(DiscoverySeeds::load(&full, network, owner).is_ok());
    for offset in [0, 4, 10, 42, 43, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        std::fs::write(&path, bad)?;
        assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    }
    for bad in [
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.clone(), vec![0]].concat(),
        vec![0; 728],
    ] {
        std::fs::write(&path, bad)?;
        assert!(DiscoverySeeds::load(&path, network, owner).is_err());
    }
    // Even with a valid checksum, a duplicated subject is rejected during structural loading.
    let mut duplicate = bytes[..bytes.len() - 32].to_vec();
    duplicate[42] = 2;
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
    let (mut nodes, tickets): (Vec<_>, Vec<_>) = members(
        &root,
        &[(&scratch, "a", 1), (&scratch, "b", 2), (&scratch, "c", 3)],
        &[],
        false,
    )?
    .into_iter()
    .unzip();
    let mut node = nodes.remove(0);
    let (good, other) = (tickets[1].clone(), tickets[2].clone());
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
                node.revoke_member(bee_core::identity::node_id(&other.claims.subject), WALL, 0);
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
                .member(&bee_core::identity::node_id(&good.claims.subject))
                .is_err()
        );
        assert!(!node.discovery_enabled());
        assert!(
            node.transports.neighbors.is_empty()
                && node.session_engine.sessions.is_empty()
                && node.path_runtime.routes.is_empty()
        );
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
        let (mut nodes, tickets): (Vec<_>, Vec<_>) =
            members(&root, &[(&scratch, "a", 1), (&scratch, "b", 2)], &[], false)?
                .into_iter()
                .unzip();
        let mut node = nodes.remove(0);
        let ticket = tickets[1].clone();
        let remote = bee_core::identity::node_id(&ticket.claims.subject);
        let file = seed_file(&scratch, &node, &[ticket])?;
        let seeds = DiscoverySeeds::load(&file, node.trust.network, node.id())?;
        let mut options = config(&scratch, Vec::new());
        let expected: fn(&Error) -> bool = match case {
            0 => {
                options.secret = PathBuf::new();
                |error| matches!(error, Error::Invalid("DISCOVERY_SECRET_PATH"))
            }
            1 => {
                options
                    .bootstrap
                    .push(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                |error| matches!(error, Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"))
            }
            _ => {
                node.require_tcp();
                |error| {
                    matches!(
                        error,
                        Error::Discovery(bee_core::DiscoveryError::Unsupported)
                    )
                }
            }
        };
        let result = node.enable_discovery_with_seeds(seeds, options, runtime.handle(), WALL, 0);
        assert!(
            matches!(&result, Err(error) if expected(error)),
            "{result:?}"
        );
        assert!(node.trust.member(&remote).is_err());
        assert_eq!(node.member_count(), Some(1));
        assert!(!node.discovery_enabled());
        assert!(
            node.transports.neighbors.is_empty()
                && node.session_engine.sessions.is_empty()
                && node.path_runtime.routes.is_empty()
        );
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
    let (mut node, _) = member(&root, &scratch, "a")?;
    let (_, ticket) = member(&root, &scratch, "b")?;
    let remote = bee_core::identity::node_id(&ticket.claims.subject);
    let path_on_disk = seed_file(&scratch, &node, &[ticket])?;
    // The committed view authorizes only this host, not the seed's local ticket.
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
    assert!(
        node.transports.neighbors.is_empty()
            && node.session_engine.sessions.is_empty()
            && node.path_runtime.routes.is_empty()
    );
    Ok(())
}

#[test]
fn protected_seed_load_then_worker_lookup_authenticates_real_udp_and_data() -> Result<()> {
    let scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let (mut nodes, tickets): (Vec<_>, Vec<_>) =
        members(&root, &[(&scratch, "a", 1), (&scratch, "b", 2)], &[], false)?
            .into_iter()
            .unzip();
    let (a_id, b_id) = (nodes[0].id(), nodes[1].id());
    let ticket = tickets[1].clone();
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
    assert!(nodes[0].transports.neighbors.is_empty() && nodes[0].path_runtime.routes.is_empty());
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
    assert!(nodes[0].transports.neighbors[&b_id].configured.is_empty());
    session(&mut nodes, 0, 1, 0)?;
    let route = path(&mut nodes, &[0, 1], 0)?;
    let now = test_fixtures::activate_addresses(&mut nodes)?;
    let packet = ipv4(b"protected ticket file to real worker to authenticated DATA");
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert!(
        nodes[1]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[0].authorized_config()?.member(&b_id, WALL).is_some());
    assert!(nodes[1].authorized_config()?.member(&a_id, WALL).is_some());
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}

#[test]
fn protected_seed_same_key_stranger_and_wrong_key_grant_no_channel() -> Result<()> {
    for wrong_key in [false, true] {
        let scratch = Scratch::new()?;
        let root = Identity::generate()?;
        let mut pair = members(&root, &[(&scratch, "a", 1), (&scratch, "b", 2)], &[], false)?;
        let (b, ticket) = pair.pop().unwrap();
        let (a, _) = pair.pop().unwrap();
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
            if !wrong_key && !nodes[0].transports.neighbors.is_empty() {
                break;
            }
        }
        assert!(nodes[0].discovery_local_addr().is_some());
        if !wrong_key {
            assert!(
                nodes[0].transports.neighbors.contains_key(&b_id),
                "poisoned hint was not attempted"
            );
        } else {
            assert!(nodes[0].transports.neighbors.is_empty());
        }
        assert!(nodes[0].trust.member(&c_id).is_err());
        assert!(nodes[1].trust.member(&a_id).is_err());
        for node in &nodes {
            assert!(
                node.session_engine.hop_keys.is_empty()
                    && node.session_engine.sessions.is_empty()
                    && node.path_runtime.routes.is_empty()
            );
            assert_eq!(node.path_runtime.paths.path_count(), 0);
            assert_eq!(
                node.authorized_config()?.member(&c_id, WALL).is_some(),
                node.id() == c_id,
            );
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
    let offline = Identity::generate()?;
    let offline_id = offline.id();
    let (mut nodes, tickets): (Vec<_>, Vec<_>) = members(
        &root,
        &[
            (&scratch, "a", 1),
            (&scratch, "relay", 3),
            (&scratch, "b", 2),
        ],
        &[(offline_id, Ipv4Addr::new(10, 0, 0, 4))],
        false,
    )?
    .into_iter()
    .unzip();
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
    let now = test_fixtures::activate_addresses(&mut nodes)?;
    let epoch = nodes[0].session_epoch(b_id);
    let configured = nodes[0].transports.neighbors[&relay_id].configured.clone();
    let file = seed_file(&scratch, &nodes[0], &[tickets[1].clone()])?;
    let mut bytes = std::fs::read(&file)?;
    bytes[43] ^= 1;
    std::fs::write(&file, bytes)?;
    assert!(DiscoverySeeds::load(&file, nodes[0].trust.network, a_id).is_err());
    assert!(!nodes[0].discovery_enabled());
    let forwarded = nodes[1].stats.forwarded;
    let packet = ipv4(b"bad discovery file leaves authenticated relay traffic running");
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert!(
        nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[1].stats.forwarded > forwarded);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(nodes[0].session_epoch(b_id), epoch);
    assert_eq!(
        nodes[0].transports.neighbors[&relay_id].configured,
        configured
    );

    // A separate, lawful seed has never run a Node and has no announced mesh endpoint.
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
        now,
    )?;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "startup waited for discovery"
    );
    assert!(nodes[0].discovery_enabled());
    assert!(matches!(
        nodes[0].begin_session(offline_id, WALL, now),
        Err(Error::Path(bee_core::PathError::NoPath))
    ));
    // Stop waiting at the first completed lookup, well before the next 60-second period.
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline && !nodes[0].stats.drop_reasons.contains_key(&DropReason::Other)
    {
        std::thread::sleep(Duration::from_millis(100));
        pump(&mut nodes, now)?;
    }
    assert_eq!(
        nodes[0].stats.drop_reasons.get(&DropReason::Other),
        Some(&1)
    );
    pump(&mut nodes, now)?;
    assert_eq!(
        nodes[0].stats.drop_reasons.get(&DropReason::Other),
        Some(&1)
    );
    assert!(nodes[0].neighbor_epoch(offline_id).is_none());
    assert!(!nodes[0].transports.neighbors.contains_key(&offline_id));
    assert!(matches!(
        nodes[0].begin_session(offline_id, WALL, now),
        Err(Error::Path(bee_core::PathError::NoPath))
    ));

    let binding = nodes[0].path_runtime.paths.route(route, now / 1000)?;
    let (peer, session_epoch, label) = (binding.peer, binding.epoch, binding.label);
    let probe = nodes[0]
        .session_engine
        .sessions
        .get_mut(&(peer, session_epoch))
        .expect("existing session")
        .encrypt(&packet, label, 8, now / 1000)?;
    let counter = bee_wire::DataHeader::decode(&probe)?.counter;
    let forwarded = nodes[1].stats.forwarded;
    nodes[0].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert!(
        nodes[2]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    assert!(nodes[1].stats.forwarded > forwarded);
    assert_eq!(nodes[1].session_count(), 0);
    assert_eq!(nodes[0].session_epoch(b_id), epoch);
    assert_eq!(
        nodes[0].transports.neighbors[&relay_id].configured,
        configured
    );
    let probe = nodes[0]
        .session_engine
        .sessions
        .get_mut(&(peer, session_epoch))
        .expect("same session")
        .encrypt(&packet, label, 8, now / 1000)?;
    assert_eq!(bee_wire::DataHeader::decode(&probe)?.counter, counter + 2);
    runtime.block_on(nodes[0].disable_discovery())?;
    Ok(())
}

#[test]
fn one_discovery_key_shared_by_two_memberships_authorizes_neither_side() -> Result<()> {
    let (files_one, files_two) = (Scratch::new()?, Scratch::new()?);
    let (authority_one, authority_two) = (Identity::generate()?, Identity::generate()?);
    // The raw NetworkId is a value, not an authorization proof: both deployments claim it.
    let network: NetworkId = [0x42; 6];
    let (a, _) = member_of_network(&authority_one, network, &files_one, "a")?;
    let (b, _) = member_of_network(&authority_two, network, &files_two, "b")?;
    let (a_id, b_id) = (a.id(), b.id());
    // One secret record copied between hosts plus the same NetworkId is exactly one 20-byte key.
    let key = protected_key(&files_one, network)?;
    assert_eq!(std::fs::copy(files_one.record(), files_two.record())?, 74);
    std::fs::set_permissions(files_two.record(), std::fs::Permissions::from_mode(0o600))?;
    let shared = *DiscoverySecret::load(&files_two.record(), network)?
        .current()?
        .as_bytes();
    assert_eq!(shared, key, "both sides share one discovery key");
    let (a_addr, b_addr) = (mesh_addr(&a)?, mesh_addr(&b)?);
    let mut nodes = vec![a, b];
    // The key is a rendezvous only: identity still comes from each side's own pinned authority.
    assert_eq!(nodes[0].member_count(), Some(1));
    assert_eq!(nodes[1].member_count(), Some(1));
    assert!(nodes[0].trust.member(&b_id).is_err());
    assert!(nodes[1].trust.member(&a_id).is_err());
    // A's real socket is exactly what a lookup under the shared key can return; delivery itself is
    // covered by the existing worker fixture. The identity is still refused by the existing
    // discovered-Neighbor entry before any tuple, Handshake or Neighbor is created.
    assert!(matches!(
        nodes[1].begin_discovered_neighbor(a_id, SocketAddr::from(a_addr), WALL, 0),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    assert!(matches!(
        nodes[0].begin_discovered_neighbor(b_id, SocketAddr::from(b_addr), WALL, 0),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    pump(&mut nodes, 0)?;
    for (index, peer) in [b_id, a_id].into_iter().enumerate() {
        assert!(nodes[index].begin_session(peer, WALL, 0).is_err());
        let node = &nodes[index];
        assert!(node.neighbor_epoch(peer).is_none());
        assert!(node.session_epoch(peer).is_none());
        assert!(
            !node.transports.neighbors.contains_key(&peer),
            "a refused hint leaves no placeholder"
        );
        assert!(node.session_engine.sessions.is_empty() && node.session_engine.hop_keys.is_empty());
        assert!(!node.path_runtime.routes.contains_key(&peer));
        assert_eq!(node.path_runtime.paths.path_count(), 0);
        assert_eq!(node.member_count(), Some(1));
        assert!(node.authorized_config()?.member(&node.id(), WALL).is_some());
        assert!(node.authorized_config()?.member(&peer, WALL).is_none());
    }
    Ok(())
}

#[test]
fn a_network_name_without_ticket_seed_or_secret_starts_no_discovery() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let scratch = Scratch::new()?;
    let authority = Identity::generate()?;
    let network = network_id(&authority.public());
    // Only the network is known here: no ticket, so no enrollment, member term or management view.
    // A display name has no authorization role, so this is the whole identity of the node.
    let identity = Identity::generate()?;
    let mut trust = Trust::new(network);
    trust.add(identity.public(), true, true);
    let mut node = Node::bind(identity, trust, &[SocketAddr::from(([127, 0, 0, 1], 0))])?;
    assert!(node.enrollment.is_none() && node.member_count().is_none());
    // A name cannot be turned into a seed either: the protected collection refuses an empty batch
    // and never creates or repairs a file on its own.
    let seeds = scratch.0.join("seeds");
    assert!(matches!(
        DiscoverySeeds::create(&seeds, network, node.id(), &[]),
        Err(Error::Invalid("DISCOVERY_SEED_LIMIT"))
    ));
    assert!(!seeds.exists());
    assert!(DiscoverySeeds::load(&seeds, network, node.id()).is_err());
    assert!(!seeds.exists());
    let options = |seeds: Vec<[u8; 32]>, secret: PathBuf| Config {
        secret,
        seeds,
        bootstrap: Vec::new(),
        bootstrap_names: Vec::new(),
        options: Default::default(),
        source_socket: None,
        announce: false,
    };
    // Both entry points stop at their existing configuration gate, before any worker exists.
    assert!(matches!(
        node.enable_discovery(options(Vec::new(), PathBuf::new()), runtime.handle()),
        Err(Error::Invalid("DISCOVERY_SECRET_PATH"))
    ));
    let stranger = bee_core::identity::node_id(&Identity::generate()?.public());
    assert!(matches!(
        node.enable_discovery(options(vec![stranger], scratch.record()), runtime.handle()),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    assert!(!node.discovery_enabled() && node.discovery_cleanup.is_none());
    assert!(
        node.transports.neighbors.is_empty()
            && node.session_engine.sessions.is_empty()
            && node.path_runtime.routes.is_empty()
    );
    assert!(node.session_engine.hop_keys.is_empty() && node.path_runtime.paths.path_count() == 0);
    assert_eq!(node.trust.members.len(), 1);
    assert!(node.authorized_config().is_err());
    Ok(())
}

/// One discovery key shared with a stranger that pins another authority grants nothing here: no
/// management request, no Relay/forwarding slot, no Session and no business DATA, while the members
/// of this deployment keep working.
///
/// Two gates refuse the stranger's real management frame before any management state is read: the
/// transport admission refuses a tuple that never completed Cookie/Noise (`COOKIE_REQUIRED`),
/// and `Envelope::decode` refuses an origin that is not a member (`NOT_AUTHORIZED`), so
/// `Node::receive_management` is never entered. A DATA frame carrying this deployment's real Label
/// is refused by the missing Hop key (`BAD_HOP_MAC`) and never reaches the forwarding branch.
#[test]
fn owned_unauthenticated_same_key_peer_gets_no_management_relay_or_data_rights() -> Result<()> {
    let scratch = Scratch::new()?;
    let stranger_scratch = Scratch::new()?;
    let root = Identity::generate()?;
    let other = Identity::generate()?;
    let (mut nodes, tickets): (Vec<_>, Vec<_>) = members(
        &root,
        &[
            (&scratch, "owner", 4),
            (&scratch, "a", 1),
            (&scratch, "relay", 3),
            (&scratch, "b", 2),
        ],
        &[],
        false,
    )?
    .into_iter()
    .unzip();
    let (a_ticket, relay_ticket, b_ticket) =
        (tickets[1].clone(), tickets[2].clone(), tickets[3].clone());
    // The stranger is ticketed by a second authority while claiming the same raw NetworkId: both
    // sides derive one discovery key, and neither side's Trust holds the other.
    let (stranger, _) = member_of_network(
        &other,
        nodes[0].trust.network,
        &stranger_scratch,
        "stranger",
    )?;
    let (owner_id, a_id, relay_id, b_id, stranger_id) = (
        nodes[0].id(),
        nodes[1].id(),
        nodes[2].id(),
        nodes[3].id(),
        stranger.id(),
    );
    assert_eq!(nodes[0].trust.network, stranger.trust.network);
    assert!(nodes[0].trust.member(&stranger_id).is_err());
    assert!(stranger.trust.member(&owner_id).is_err());
    nodes.push(stranger);
    // Every public projection of the committed state, for a whole-chain comparison.
    let fingerprint = |state: &bee_core::management::State| {
        (
            state.epoch(),
            state.head(),
            state.commits(),
            state.rules(),
            state.pools(),
            state.claims(),
            state.member(&owner_id, WALL),
            state.member(&stranger_id, WALL),
            state.acl(
                &owner_id,
                &bee_core::management::node_resource(&owner_id),
                WALL,
            ),
        )
    };
    let authorized = fingerprint(nodes[0].authorized_config()?);
    // Members of this deployment with a Relay in the middle: the chain the stranger must not join.
    for (upstream, downstream, ticket) in [
        (1usize, 2usize, relay_ticket.clone()),
        (2, 3, b_ticket.clone()),
    ] {
        let address = nodes[downstream].addresses()?;
        let peer = nodes[upstream].add_bootstrap(ticket, address, WALL, 0)?;
        nodes[upstream].begin_neighbor(peer, WALL, 0)?;
        pump(&mut nodes, 0)?;
    }
    nodes[1].admit_member_ticket(b_ticket.clone(), WALL, 0)?;
    nodes[3].admit_member_ticket(a_ticket, WALL, 0)?;
    nodes[1].set_route(b_id, relay_id)?;
    nodes[3].set_route(a_id, relay_id)?;
    session(&mut nodes, 1, 3, 0)?;
    let route = path(&mut nodes, &[1, 2, 3], 0)?;
    let now = test_fixtures::activate_addresses(&mut nodes)?;
    let label = nodes[1].path_runtime.paths.route(route, now / 1000)?.label;
    let owner_addr = SocketAddr::from(mesh_addr(&nodes[0])?);
    let relay_addr = SocketAddr::from(mesh_addr(&nodes[2])?);
    // Positive control before the attacks: member DATA crosses the real Relay.
    let packet = ipv4(b"member DATA before the stranger's attempts");
    nodes[1].send_ip(route, &packet, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert!(
        nodes[3]
            .receive_ip()
            .is_some_and(|received| received.packet == packet)
    );
    let forwarded = nodes[2].stats.forwarded;
    assert!(forwarded > 0, "the member's DATA reached the Relay");
    // A real management frame: the product's own codec, this deployment's NetworkId/Epoch and the
    // managing node as recipient, signed by the stranger's identity.
    let message = crate::management::sync::Packet {
        network: nodes[0].trust.network,
        epoch: 1,
        round: 1,
        message: crate::management::sync::Message::Hello {
            base: (0, bee_core::management::CommitId::EMPTY),
            head: (0, bee_core::management::CommitId::EMPTY),
            digest: [0; 32],
        },
    }
    .encode()?;
    let frame = bee_core::control::ControlSender::default().encode(
        &nodes[4].identity,
        nodes[0].trust.network,
        owner_id,
        &bee_core::control::Payload::Management { message },
        WALL,
    )?;
    // The stranger's own Node refuses to address a deployment it is not a member of, so the attack
    // frame is posted on its real bound socket, exactly as a foreign host would send it.
    assert!(matches!(
        nodes[4].add_peer(owner_id, vec![owner_addr]),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    let refused = nodes[0]
        .stats
        .drop_reasons
        .get(&DropReason::Unauthorized)
        .copied()
        .unwrap_or(0);
    nodes[4].transports.sockets[0].send_to(&frame, owner_addr)?;
    pump(&mut nodes, now)?;
    assert_eq!(
        nodes[0]
            .stats
            .drop_reasons
            .get(&DropReason::Unauthorized)
            .copied()
            .unwrap_or(0),
        refused + 1,
        "a stranger's management frame never passes transport admission"
    );
    // Past admission the same bytes still cannot become a control Envelope for this node: an
    // identity that is not a member is refused before any signature, payload or management state.
    assert!(matches!(
        bee_core::control::Envelope::decode(&frame, &nodes[0].trust, WALL),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    assert_eq!(
        fingerprint(nodes[0].authorized_config()?),
        authorized,
        "no member, ACL, pool, claim or commit changed"
    );
    assert_eq!(nodes[0].member_count(), Some(1));
    assert_eq!(nodes[0].trust.members.len(), 1);
    assert!(
        !nodes[0].transports.neighbors.contains_key(&stranger_id)
            && !nodes[0]
                .session_engine
                .hop_preferred
                .contains_key(&stranger_id)
            && nodes[0].session_epoch(stranger_id).is_none()
            && !nodes[0].path_runtime.routes.contains_key(&stranger_id)
            && nodes[0].path_runtime.paths.path_count() == 0
    );
    // The Relay attempt: a DATA frame carrying this deployment's real Label, so only the missing
    // Hop key and the unauthenticated tuple stand between the stranger and a forwarding slot.
    let mut forged = bee_wire::DataHeader {
        ttl: 8,
        label,
        counter: 1,
    }
    .encode_prefix()?
    .to_vec();
    forged.extend([0x5a; 32]);
    let relay_paths = nodes[2].path_runtime.paths.path_count();
    let relay_sessions = nodes[2].session_count();
    let mac_drops = nodes[2]
        .stats
        .drop_reasons
        .get(&DropReason::HopAuth)
        .copied()
        .unwrap_or(0);
    nodes[4].transports.sockets[0].send_to(&forged, relay_addr)?;
    pump(&mut nodes, now)?;
    assert_eq!(
        nodes[2].stats.forwarded, forwarded,
        "nothing was forwarded for the stranger"
    );
    assert_eq!(
        nodes[2]
            .stats
            .drop_reasons
            .get(&DropReason::HopAuth)
            .copied()
            .unwrap_or(0),
        mac_drops + 1,
        "the guessed Label had no Hop key for this ingress"
    );
    assert!(
        nodes[3].receive_ip().is_none(),
        "no business DATA reached the far end"
    );
    assert_eq!(nodes[2].path_runtime.paths.path_count(), relay_paths);
    assert_eq!(nodes[2].session_count(), relay_sessions);
    assert!(
        !nodes[2].transports.neighbors.contains_key(&stranger_id)
            && !nodes[2].path_runtime.routes.contains_key(&stranger_id)
            && nodes[2].session_epoch(stranger_id).is_none()
            && nodes[2]
                .session_engine
                .hop_keys
                .keys()
                .all(|key| key.0 != stranger_id)
    );
    // The unauthorized side keeps no Session or Neighbor right inside its own Node either.
    let a_addresses = nodes[1].addresses()?;
    assert!(matches!(
        nodes[4].add_peer(a_id, a_addresses),
        Err(Error::Rpc(RpcFailure::NotAuthorized))
    ));
    assert!(nodes[4].begin_session(a_id, WALL, now).is_err());
    // Positive control after the attacks: member DATA still crosses the same Relay.
    let after = ipv4(b"member DATA after the refused same-key peer");
    nodes[1].send_ip(route, &after, 8, None, now)?;
    pump(&mut nodes, now)?;
    assert!(
        nodes[3]
            .receive_ip()
            .is_some_and(|received| received.packet == after)
    );
    assert!(
        nodes[2].stats.forwarded > forwarded,
        "the Relay still carries member DATA"
    );
    Ok(())
}
