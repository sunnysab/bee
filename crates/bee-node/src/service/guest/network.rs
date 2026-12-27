//! Guest 侧网络接入运行时：首包按需精确查询、有界排队、短证明续期、
//! Guest 注册与外来授权流的最小回程；失败或超时绝不回退到宿主明文路由。

use super::super::{
    NodeEvent,
    runtime::{commands, decode, emit, hex, keys, text, wait, wall},
};
use crate::{
    peer_session::{FeedOutcome, PeerSession, SessionIndex, parse_data_label, parse_handshake_frame},
    peering::guest::GuestPeering,
    udp::UdpSocketHandle,
};
use bee_core::{
    Error, NetworkId, NodeId, Result, RpcFailure,
    authorization::{self, Flow, ProofVersions, SubjectIdentity, Trust, VerifiedProof},
    identity::{Identity, SubjectKind, verify_signature},
    packet::PacketView,
    routing::{CidrPrefix, reserved_destination},
};
use bee_local_config::toml_config::ConfigValue;
use bee_platform::host::guest::Network as GuestNetwork;
use bee_platform::tun::Tun;
use bee_wire::authorization as wire;
use bee_wire::cookie::Retry as CookieRetry;
use serde_json::Value;
use std::{
    collections::{BTreeMap, VecDeque},
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::signal::unix::{SignalKind, signal};

const MAX_PENDING_FLOWS: usize = 64;
const MAX_PENDING_RESOLVES: usize = 64;
const MAX_PENDING_PACKETS: usize = 32;
const MAX_TUN_BATCH: usize = 64;
const MAX_DELIVERY: usize = 32;
const MAX_QUERY_DATAGRAMS: usize = 16;
const RESOLVE_DEADLINE_MS: u64 = 10_000;
const QUERY_RETRY_MS: u64 = 300;
const QUERY_DEADLINE_MS: u64 = 2_500;
const QUERY_ATTEMPTS: u8 = 4;
const QUERY_TTL_SECS: u64 = wire::MAX_QUERY_TTL_SECS;
const PROOF_REFRESH_MARGIN_SECS: u64 = 8;
const REGISTER_REFRESH_MS: u64 = 4_000;
const REGISTER_RETRY_MS: u64 = 500;
const REGISTER_ATTEMPTS: u8 = 4;
const MAX_OFFER_SESSIONS: usize = 32;
const MAX_RETURN_ROUTES: usize = 64;

fn bad() -> Error {
    Error::Invalid("BAD_GUEST_NETWORK_CONFIG")
}

fn send_udp(socket: &UdpSocketHandle, to: SocketAddr, query: &wire::Query) -> Result<()> {
    let bytes = query.encode().map_err(|_| Error::Invalid("NETWORK_QUERY"))?;
    socket.send_to(None, to, &bytes)?;
    Ok(())
}

fn sign_query(identity: &Identity, query: &mut wire::Query) -> Result<()> {
    let input = query.signing_input().map_err(|_| Error::Invalid("NETWORK_QUERY"))?;
    query.signature = identity.sign(&input);
    Ok(())
}

fn sign_register(identity: &Identity, register: &mut wire::Register) -> Result<()> {
    let input = register
        .signing_input()
        .map_err(|_| Error::Invalid("NETWORK_REGISTER"))?;
    register.signature = identity.sign(&input);
    Ok(())
}

fn wildcard(family: u8) -> SocketAddr {
    if family == 4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

fn text_list(value: &ConfigValue, allow_scalar: bool) -> Result<Vec<&str>> {
    if let Some(text) = value.as_str() {
        return if allow_scalar { Ok(vec![text]) } else { Err(bad()) };
    }
    let array = value.as_array().ok_or_else(bad)?;
    if array.is_empty() || array.len() > 2 {
        return Err(bad());
    }
    array.iter().map(|item| item.as_str().ok_or_else(bad)).collect()
}

pub(super) struct Config {
    bind: Vec<SocketAddr>,
    bind_device: Option<(String, u16)>,
    pub addresses: Vec<IpAddr>,
    pub bootstraps: BTreeMap<u8, SocketAddr>,
    bootstrap_member: Option<NodeId>,
    pub routes: Vec<CidrPrefix>,
    pub peering_routes: Vec<CidrPrefix>,
    pub names: BTreeMap<String, IpAddr>,
}

impl Config {
    pub(super) fn parse(value: &ConfigValue) -> Result<Self> {
        let object = value.as_object().ok_or_else(bad)?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "identity_file"
                    | "network"
                    | "roots"
                    | "bind"
                    | "address"
                    | "addresses"
                    | "bootstrap"
                    | "bootstrap_member"
                    | "routes"
                    | "peering_routes"
                    | "names"
                    | "business_pid"
                    | "business_inode"
                    | "duration_seconds"
            )
        }) {
            return Err(bad());
        }
        let mut bind = Vec::new();
        let mut bind_device = None;
        if let Some(value) = value.get("bind") {
            let declarations = text_list(value, true)?;
            for text in &declarations {
                if let Ok(address) = text.parse::<SocketAddr>() {
                    if address.ip().is_unspecified() || address.port() == 0 || bind.contains(&address) {
                        return Err(bad());
                    }
                    bind.push(address);
                } else {
                    let Some(crate::bind_plan::BindDeclaration::Interface { name, port }) =
                        crate::service::member_config::bind_declaration(text, crate::bind_plan::DEFAULT_LISTEN_PORT)
                    else {
                        return Err(bad());
                    };
                    if declarations.len() != 1 || name == "bee-guest0" {
                        return Err(bad());
                    }
                    bind_device = Some((name, port));
                }
            }
        }
        let address_values = match (value.get("address"), value.get("addresses")) {
            (Some(value), None) => text_list(value, true)?,
            (None, Some(value)) => text_list(value, false)?,
            _ => return Err(bad()),
        };
        let mut addresses = Vec::new();
        let mut families = BTreeMap::new();
        for text in address_values {
            let address: IpAddr = text.parse().map_err(|_| bad())?;
            if address.is_unspecified() {
                return Err(bad());
            }
            let family = if address.is_ipv4() { 4 } else { 6 };
            if families.insert(family, address).is_some() {
                return Err(bad());
            }
            addresses.push(address);
        }
        if addresses.is_empty() || addresses.len() > 2 {
            return Err(bad());
        }
        let bootstrap_member = value
            .get("bootstrap_member")
            .map(|id| decode::<32>(id.as_str().ok_or_else(bad)?))
            .transpose()?;
        if bootstrap_member == Some([0; 32]) {
            return Err(bad());
        }
        let bootstrap_value = value.get("bootstrap").ok_or_else(bad)?;
        let mut bootstraps = BTreeMap::new();
        let mut insert_bootstrap = |text: &str, expected: Option<u8>| -> Result<()> {
            let bootstrap: SocketAddr = text.parse().map_err(|_| bad())?;
            if bootstrap.ip().is_unspecified() || bootstrap.port() == 0 {
                return Err(bad());
            }
            let family = if bootstrap.is_ipv4() { 4 } else { 6 };
            if expected.is_some_and(|expected| expected != family) || bootstraps.insert(family, bootstrap).is_some() {
                return Err(bad());
            }
            Ok(())
        };
        if let Some(object) = bootstrap_value.as_object() {
            if object.is_empty() || object.keys().any(|key| !matches!(key.as_str(), "ipv4" | "ipv6")) {
                return Err(bad());
            }
            for (family, entry) in object {
                let expected = if family == "ipv4" { 4 } else { 6 };
                insert_bootstrap(entry.as_str().ok_or_else(bad)?, Some(expected))?;
            }
        } else {
            for text in text_list(bootstrap_value, true)? {
                insert_bootstrap(text, None)?;
            }
        }
        let mut parsed = Vec::new();
        if let Some(routes) = value.get("routes") {
            let routes = routes.as_array().ok_or_else(bad)?;
            if routes.len() > 32 {
                return Err(bad());
            }
            for route in routes {
                let text = route.as_str().ok_or_else(bad)?;
                let (address_text, length_text) = text.split_once('/').ok_or_else(bad)?;
                let route_address: IpAddr = address_text.parse().map_err(|_| bad())?;
                let length: u8 = length_text.parse().map_err(|_| bad())?;
                let route = CidrPrefix::new(route_address, length)?;
                let family = if route.addr().is_ipv4() { 4 } else { 6 };
                if route.is_default() || !route.routable() || !families.contains_key(&family) || parsed.contains(&route)
                {
                    return Err(bad());
                }
                parsed.push(route);
            }
        }
        let mut peering_routes = Vec::new();
        if let Some(routes) = value.get("peering_routes") {
            let routes = routes.as_array().ok_or_else(bad)?;
            if routes.len() > 32 {
                return Err(bad());
            }
            for route in routes {
                let text = route.as_str().ok_or_else(bad)?;
                let (address_text, length_text) = text.split_once('/').ok_or_else(bad)?;
                let route_address: IpAddr = address_text.parse().map_err(|_| bad())?;
                let length: u8 = length_text.parse().map_err(|_| bad())?;
                let route = CidrPrefix::new(route_address, length)?;
                let family = if route.addr().is_ipv4() { 4 } else { 6 };
                if route.is_default()
                    || !route.routable()
                    || !families.contains_key(&family)
                    || peering_routes.contains(&route)
                    || parsed
                        .iter()
                        .any(|local| local.contains(route.addr()) || route.contains(local.addr()))
                    || addresses.iter().any(|address| route.contains(*address))
                {
                    return Err(bad());
                }
                peering_routes.push(route);
            }
        }
        let mut names = BTreeMap::new();
        if let Some(table) = value.get("names") {
            let table = table.as_object().ok_or_else(bad)?;
            if table.len() > 32 {
                return Err(bad());
            }
            for (name, target) in table {
                let target: IpAddr = target.as_str().ok_or_else(bad)?.parse().map_err(|_| bad())?;
                let family = if target.is_ipv4() { 4 } else { 6 };
                if !wire::valid_name(name)
                    || target.is_unspecified()
                    || !families.contains_key(&family)
                    || !parsed.iter().any(|route| route.contains(target))
                    || names.values().any(|existing| *existing == target)
                {
                    return Err(bad());
                }
                names.insert(name.to_ascii_lowercase(), target);
            }
        }
        Ok(Self {
            bind,
            bind_device,
            addresses,
            bootstraps,
            bootstrap_member,
            routes: parsed,
            peering_routes,
            names,
        })
    }

    fn address_for(&self, family: u8) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|address| address.is_ipv4() == (family == 4))
    }

    fn bootstrap_for(&self, family: u8) -> Option<SocketAddr> {
        self.bootstraps
            .get(&family)
            .copied()
            .or_else(|| self.bootstraps.get(&4).copied())
            .or_else(|| self.bootstraps.get(&6).copied())
    }

    fn bootstrap_for_outer(&self, outer_family: u8) -> Option<SocketAddr> {
        self.bootstraps.get(&outer_family).copied()
    }

    fn query_outer(&self, inner_family: u8) -> Option<(u8, SocketAddr)> {
        let bootstrap = self.bootstrap_for(inner_family)?;
        Some((if bootstrap.is_ipv4() { 4 } else { 6 }, bootstrap))
    }

    fn tun_routes(&self) -> Vec<CidrPrefix> {
        let mut routes = self.routes.clone();
        routes.extend(self.peering_routes.iter().copied());
        routes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    destination: IpAddr,
    protocol: u8,
    source_port: u16,
    destination_port: u16,
}

struct PendingFlow {
    query: wire::Query,
    packets: VecDeque<Vec<u8>>,
    attempts: u8,
    next_send: u64,
    deadline: u64,
}

struct Refresh {
    query: wire::Query,
    attempts: u8,
    next_send: u64,
    deadline: u64,
}

struct PendingResolve {
    name: String,
    query: wire::Query,
    attempts: u8,
    next_send: u64,
    deadline: u64,
}

struct Session {
    flow: Option<FlowKey>,
    selector: Option<wire::TargetSelector>,
    peer: PeerSession,
    outer: u8,
    expires: u64,
    refresh: Option<Refresh>,
}

struct Listener {
    family: u8,
    outer: u8,
    registration: Option<wire::Register>,
    next_refresh: u64,
    next_send: u64,
    attempts: u8,
}

struct Runtime {
    identity: Arc<Identity>,
    network: NetworkId,
    config: Config,
    trust: Arc<Trust>,
    guest_network: GuestNetwork,
    tun: Tun,
    ingress: BTreeMap<u8, UdpSocketHandle>,
    listeners: BTreeMap<u8, Listener>,
    sessions: Vec<Session>,
    session_index: SessionIndex,
    pending: BTreeMap<FlowKey, PendingFlow>,
    pending_resolves: BTreeMap<[u8; 16], PendingResolve>,
    peering: Option<GuestPeering>,
    return_routes: BTreeMap<IpAddr, u64>,
    versions: ProofVersions,
    local_epochs: BTreeMap<IpAddr, (u64, u64)>,
}

impl Runtime {
    fn open(
        identity: Arc<Identity>,
        network: NetworkId,
        roots: Vec<[u8; 32]>,
        config: Config,
        namespace: Option<(u32, u64)>,
        #[cfg(target_os = "linux")] permit: Option<crate::permit::HostPermit>,
    ) -> Result<Self> {
        let bootstrap = config
            .bootstraps
            .get(&4)
            .or_else(|| config.bootstraps.get(&6))
            .copied()
            .ok_or_else(bad)?;
        let peering_outer = if bootstrap.is_ipv4() { 4 } else { 6 };
        #[cfg(target_os = "linux")]
        let has_permit = permit.is_some();
        #[cfg(not(target_os = "linux"))]
        let has_permit = false;
        if has_permit && config.bind_device.is_some() {
            // HostPermit 只允许它声明的精确 listener，不能换成通配地址。
            return Err(bad());
        }
        if has_permit {
            #[cfg(target_os = "linux")]
            if let Some(permit) = &permit {
                for bootstrap in config.bootstraps.values() {
                    permit
                        .core()
                        .check_endpoint(bee_core::native::Protocol::Udp, *bootstrap)?;
                }
            }
        } else if config.bind.is_empty() && config.bind_device.is_none() {
            return Err(Error::Service(
                bee_core::ServiceError::ServiceGuestRealNetworkPermitRequired,
            ));
        }
        let trust = Arc::new(Trust::new(network, roots.clone(), Vec::new())?);
        let (tun, network_guard) = match namespace {
            Some((pid, inode)) => {
                let tun = Tun::open_in_owned_namespace(pid, inode, "bee-guest0")?;
                let guard = GuestNetwork::open_routed(pid, inode, &config.addresses, &config.tun_routes())?;
                (tun, guard)
            }
            None => {
                let tun = Tun::open("bee-guest0")?;
                let guard = GuestNetwork::open_routed_current(&config.addresses, &config.tun_routes())?;
                (tun, guard)
            }
        };
        #[cfg(target_os = "linux")]
        let ingress = {
            let mut ingress = BTreeMap::new();
            for outer in config.bootstraps.keys().copied() {
                if let Some((name, port)) = &config.bind_device {
                    let mut local = wildcard(outer);
                    local.set_port(*port);
                    ingress.insert(outer, UdpSocketHandle::bind_device(name, local)?);
                    continue;
                }
                let bind = if config.bind.is_empty() {
                    match &permit {
                        Some(permit) => {
                            let mut candidates = permit
                                .udp_listeners()
                                .into_iter()
                                .filter(|address| address.is_ipv4() == (outer == 4));
                            let address = candidates.next().ok_or_else(bad)?;
                            if candidates.next().is_some() {
                                return Err(bad());
                            }
                            address
                        }
                        None => wildcard(outer),
                    }
                } else {
                    let mut candidates = config
                        .bind
                        .iter()
                        .copied()
                        .filter(|address| address.is_ipv4() == (outer == 4));
                    let address = candidates.next().ok_or_else(bad)?;
                    if candidates.next().is_some() {
                        return Err(bad());
                    }
                    if let Some(permit) = &permit {
                        permit.core().check_bind(bee_core::native::Protocol::Udp, address)?;
                    }
                    address
                };
                ingress.insert(outer, UdpSocketHandle::bind(permit.clone(), bind)?);
            }
            ingress
        };
        #[cfg(not(target_os = "linux"))]
        let ingress = {
            let mut ingress = BTreeMap::new();
            for outer in config.bootstraps.keys().copied() {
                let bind = if config.bind.is_empty() {
                    wildcard(outer)
                } else {
                    let mut candidates = config
                        .bind
                        .iter()
                        .copied()
                        .filter(|address| address.is_ipv4() == (outer == 4));
                    let address = candidates.next().ok_or_else(bad)?;
                    if candidates.next().is_some() {
                        return Err(bad());
                    }
                    address
                };
                ingress.insert(outer, UdpSocketHandle::bind(None, bind)?);
            }
            ingress
        };
        let peering_sender = ingress.get(&peering_outer).ok_or_else(bad)?.sender();
        let peering = Some(GuestPeering::open(
            Arc::clone(&identity),
            network,
            roots.clone(),
            config.addresses.clone(),
            bootstrap,
            config.peering_routes.clone(),
            config.names.clone(),
            peering_sender,
        )?);
        let mut listeners = BTreeMap::new();
        for address in &config.addresses {
            let family = if address.is_ipv4() { 4 } else { 6 };
            let bootstrap = config.bootstrap_for(family).ok_or_else(bad)?;
            let outer = if bootstrap.is_ipv4() { 4 } else { 6 };
            if !ingress.contains_key(&outer) {
                return Err(bad());
            }
            listeners.insert(
                family,
                Listener {
                    family,
                    outer,
                    registration: None,
                    next_refresh: 0,
                    next_send: 0,
                    attempts: 0,
                },
            );
        }
        Ok(Self {
            identity,
            network,
            config,
            trust,
            guest_network: network_guard,
            tun,
            ingress,
            listeners,
            sessions: Vec::new(),
            session_index: SessionIndex::default(),
            pending: BTreeMap::new(),
            pending_resolves: BTreeMap::new(),
            peering,
            return_routes: BTreeMap::new(),
            versions: ProofVersions::new(),
            local_epochs: BTreeMap::new(),
        })
    }

    fn rebuild_session_index(&mut self) -> Result<()> {
        let Self {
            session_index,
            sessions,
            ..
        } = self;
        session_index.rebuild(sessions.iter().map(|session| &session.peer))
    }

    fn remove_session_at(&mut self, index: usize) -> Session {
        let session = self.sessions.remove(index);
        let _ = self.rebuild_session_index();
        session
    }

    fn local_epoch(proof: &VerifiedProof, local_public: [u8; 32]) -> Option<(IpAddr, (u64, u64))> {
        let endpoint = if proof.target().subject().public() == local_public
            && proof.target().subject().kind() == SubjectKind::Guest
        {
            proof.target()
        } else if proof.initiator().subject().public() == local_public
            && proof.initiator().subject().kind() == SubjectKind::Guest
        {
            proof.initiator()
        } else {
            return None;
        };
        let address = endpoint.address();
        Some((address.address(), (address.generation(), address.policy_epoch())))
    }

    /// 承认一份已被信任根验证的证明：同一授权的证明代次只能前进，本机地址代次
    /// 变化时立即撤销使用旧代次的会话，防止撤销后的旧证明借新会话复活。
    fn admit_proof(&mut self, proof: &VerifiedProof, wall: u64) -> bool {
        let local_public = self.identity.public();
        let Some((address, epoch)) = Self::local_epoch(proof, local_public) else {
            return false;
        };
        let current = self.local_epochs.get(&address).copied();
        if current.is_some_and(|current| epoch < current) {
            return false;
        }
        if !self.versions.admit(proof, wall) {
            return false;
        }
        if current.is_none_or(|current| epoch > current) {
            if current.is_some() {
                self.supersede_local_epoch(address, epoch, wall);
            }
            self.local_epochs.insert(address, epoch);
        }
        true
    }

    fn supersede_local_epoch(&mut self, address: IpAddr, epoch: (u64, u64), wall: u64) {
        let local_public = self.identity.public();
        let mut index = 0usize;
        while index < self.sessions.len() {
            let stale = self.sessions[index].peer.outbound_proof().is_some_and(|proof| {
                Self::local_epoch(&proof, local_public)
                    .is_some_and(|(local, current)| local == address && current < epoch)
            }) || self.sessions[index].peer.inbound_proof().is_some_and(|proof| {
                Self::local_epoch(&proof, local_public)
                    .is_some_and(|(local, current)| local == address && current < epoch)
            });
            if stale {
                let mut session = self.remove_session_at(index);
                if let Some(proof) = session.peer.outbound_proof().or(session.peer.inbound_proof()) {
                    let _ =
                        session
                            .peer
                            .revoke(proof.authorization(), proof.generation(), proof.policy_version(), wall);
                }
            } else {
                index += 1;
            }
        }
    }

    fn selector_for(&self, destination: IpAddr) -> wire::TargetSelector {
        self.config
            .names
            .iter()
            .find(|(_, address)| **address == destination)
            .map_or(wire::TargetSelector::Ip(destination), |(name, _)| {
                wire::TargetSelector::Name(name.clone())
            })
    }

    fn query(&self, flow: FlowKey, selector: wire::TargetSelector, wall: u64) -> Result<wire::Query> {
        let family = if flow.destination.is_ipv4() { 4 } else { 6 };
        let address = self.config.address_for(family).ok_or_else(bad)?;
        let request = loop {
            let request = bee_core::random::<16>()?;
            if request != [0; 16] {
                break request;
            }
        };
        let mut query = wire::Query {
            network: self.network,
            request,
            guest_public: self.identity.public(),
            guest_noise: self.identity.noise_public(),
            guest_address: address,
            selector,
            family,
            protocol: flow.protocol,
            source_port: flow.source_port,
            destination_port: flow.destination_port,
            issued_at: wall,
            expires: wall.saturating_add(QUERY_TTL_SECS),
            cookie: [0; 16],
            signature: [0; 64],
        };
        sign_query(&self.identity, &mut query)?;
        Ok(query)
    }

    fn reply_authentic(&self, reply: &wire::Reply) -> bool {
        if !self.trust.authorizes(&reply.issuer) {
            return false;
        }
        let Ok(input) = reply.signing_input() else {
            return false;
        };
        verify_signature(&reply.issuer, &input, &reply.signature).is_ok()
    }

    fn verified_target(&self, reply: &wire::Reply, wall: u64) -> Result<(VerifiedProof, SocketAddr)> {
        let proof_bytes = reply.proof.ok_or_else(bad)?;
        let candidate = reply.candidate.ok_or_else(bad)?;
        let outer = if candidate.is_ipv4() { 4 } else { 6 };
        let bootstrap = self.config.bootstrap_for_outer(outer).ok_or_else(bad)?;
        if candidate.ip().is_unspecified() {
            return Err(bad());
        }
        let proof = self.trust.verify(&proof_bytes, wall)?;
        if proof.issuer() != reply.issuer {
            return Err(bad());
        }
        // 签发者可能是治理根。只有证明中的目标就是配置的入口成员时，才复用其 NAT 外部地址。
        let target = proof.target().subject();
        let endpoint = if target.kind() == SubjectKind::Member && self.config.bootstrap_member == Some(target.id()) {
            bootstrap
        } else {
            candidate
        };
        Ok((proof, endpoint))
    }

    fn validate_reply(&self, reply: &wire::Reply, flow: FlowKey, wall: u64) -> Result<(VerifiedProof, SocketAddr)> {
        let (proof, candidate) = self.verified_target(reply, wall)?;
        let family = if flow.destination.is_ipv4() { 4 } else { 6 };
        let local = self.config.address_for(family).ok_or_else(bad)?;
        if proof.initiator().subject().public() != self.identity.public()
            || proof.initiator().subject().kind() != SubjectKind::Guest
            || proof.initiator().address().address() != local
            || proof.initiator().noise() != self.identity.noise_public()
            || proof.target().address().address() != flow.destination
        {
            return Err(bad());
        }
        let matches = proof.matches_flow(
            &Flow {
                initiator_public: self.identity.public(),
                target_public: proof.target().subject().public(),
                source: local,
                destination: flow.destination,
                protocol: flow.protocol,
                source_port: flow.source_port,
                destination_port: flow.destination_port,
            },
            wall,
        );
        if proof.protocol() != flow.protocol || !matches {
            return Err(bad());
        }
        Ok((proof, candidate))
    }

    fn install(
        &mut self,
        verified: VerifiedProof,
        candidate: SocketAddr,
        wall: u64,
        label: u16,
    ) -> Result<PeerSession> {
        let address = verified.initiator().address();
        let outer = if candidate.is_ipv4() { 4 } else { 6 };
        let sender = self.ingress.get(&outer).ok_or_else(bad)?.sender();
        let mut peer = PeerSession::new(
            Arc::clone(&self.identity),
            SubjectKind::Guest,
            address.address(),
            address.generation(),
            address.policy_epoch(),
            Arc::clone(&self.trust),
            sender,
        )?;
        peer.set_local_label(label)?;
        peer.set_peer(candidate)?;
        peer.install_verified_proof(verified, wall)?;
        Ok(peer)
    }

    fn accept_offer(&mut self, family: u8, offer: wire::Offer, from: SocketAddr, wall: u64) -> Result<bool> {
        if offer.network != self.network {
            return Ok(false);
        }
        // Offer 只能由本机为该地址族配置的可信 Member 入口发来，避免未授权来源
        // 通过合法证明把会话的物理对端指向其他地址。
        if self.config.bootstrap_for(family) != Some(from) {
            return Ok(false);
        }
        let Some(listener) = self.listeners.get(&family) else {
            return Ok(false);
        };
        let outer = listener.outer;
        if (from.is_ipv4() && outer != 4) || (from.is_ipv6() && outer != 6) {
            return Ok(false);
        }
        let proof = self.trust.verify(&offer.proof, wall)?;
        let target = proof.target();
        let address = target.address().address();
        if target.subject().public() != self.identity.public()
            || target.subject().kind() != SubjectKind::Guest
            || target.noise() != self.identity.noise_public()
            || address.is_ipv4() != (family == 4)
            || self.config.address_for(family) != Some(address)
        {
            return Ok(false);
        }
        let protocol = proof.protocol();
        let (source_port, destination_port) = match protocol {
            authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP => {
                let source = proof.source_ports();
                let destination = proof.destination_ports();
                if source == authorization::PortRange::ANY
                    || destination == authorization::PortRange::ANY
                    || source.start != source.end
                    || destination.start != destination.end
                    || source.start == 0
                    || destination.start == 0
                {
                    return Ok(false);
                }
                (source.start, destination.start)
            }
            authorization::PROTOCOL_ICMP | authorization::PROTOCOL_ICMPV6 => {
                if proof.source_ports() != authorization::PortRange::ANY
                    || proof.destination_ports() != authorization::PortRange::ANY
                {
                    return Ok(false);
                }
                (0, 0)
            }
            _ => return Ok(false),
        };
        let flow = Flow {
            initiator_public: proof.initiator().subject().public(),
            target_public: self.identity.public(),
            source: proof.initiator().address().address(),
            destination: address,
            protocol,
            source_port,
            destination_port,
        };
        if !proof.matches_flow(&flow, wall) {
            return Ok(false);
        }
        if !self.admit_proof(&proof, wall) {
            return Ok(false);
        }
        // 同一授权的续期 Offer 必须在既有 Noise 会话上更新证明，不能新建一条
        // 平行会话抢走长连接；只有物理对端变化或证明端点代次变化才重建。
        if let Some(index) = self.sessions.iter().position(|session| {
            session.flow.is_none()
                && session
                    .peer
                    .inbound_proof()
                    .is_some_and(|old| old.authorization() == proof.authorization())
        }) {
            let old = self.sessions[index]
                .peer
                .inbound_proof()
                .expect("checked inbound proof");
            let old_epoch = (
                old.initiator().address().generation(),
                old.initiator().address().policy_epoch(),
            );
            let new_epoch = (
                proof.initiator().address().generation(),
                proof.initiator().address().policy_epoch(),
            );
            if new_epoch < old_epoch {
                return Ok(false);
            }
            let remote_changed = old.initiator() != proof.initiator() || old.target() != proof.target();
            if remote_changed {
                if new_epoch == old_epoch && old.initiator().noise() != proof.initiator().noise() {
                    return Ok(false);
                }
                let mut old_session = self.remove_session_at(index);
                let _ = old_session
                    .peer
                    .revoke(old.authorization(), old.generation(), old.policy_version(), wall);
            } else if self.sessions[index].peer.peer_addr().is_some_and(|peer| peer != from) {
                let mut old_session = self.remove_session_at(index);
                let _ = old_session
                    .peer
                    .revoke(old.authorization(), old.generation(), old.policy_version(), wall);
            } else {
                match self.sessions[index].peer.refresh_verified_proof(proof, wall) {
                    Ok(true) => {
                        self.sessions[index].expires = proof.expires();
                        self.sessions[index].refresh = None;
                        return Ok(true);
                    }
                    Ok(false) => return Ok(false),
                    Err(_) => {
                        let mut old_session = self.remove_session_at(index);
                        let _ =
                            old_session
                                .peer
                                .revoke(old.authorization(), old.generation(), old.policy_version(), wall);
                    }
                }
            }
        }
        if self.sessions.iter().filter(|session| session.flow.is_none()).count() >= MAX_OFFER_SESSIONS {
            return Ok(false);
        }
        let sender = self.ingress.get(&outer).ok_or_else(bad)?.sender();
        let label = self.session_index.allocate_label()?;
        let mut peer = PeerSession::new(
            Arc::clone(&self.identity),
            SubjectKind::Guest,
            address,
            target.address().generation(),
            target.address().policy_epoch(),
            Arc::clone(&self.trust),
            sender,
        )?;
        peer.set_local_label(label)?;
        peer.set_peer(from)?;
        peer.install_verified_proof(proof, wall)?;
        self.sessions.push(Session {
            flow: None,
            selector: None,
            peer,
            outer,
            expires: proof.expires(),
            refresh: None,
        });
        let _ = self.rebuild_session_index();
        Ok(true)
    }

    fn handle_cookie(&mut self, retry: &CookieRetry, now: u64) {
        let identity = Arc::clone(&self.identity);
        for pending in self.pending.values_mut() {
            if pending.query.request == retry.handshake {
                pending.query.cookie = retry.cookie;
                if sign_query(&identity, &mut pending.query).is_ok() {
                    pending.attempts = 0;
                    pending.next_send = now;
                }
                return;
            }
        }
        for pending in self.pending_resolves.values_mut() {
            if pending.query.request == retry.handshake {
                pending.query.cookie = retry.cookie;
                if sign_query(&identity, &mut pending.query).is_ok() {
                    pending.attempts = 0;
                    pending.next_send = now;
                }
                return;
            }
        }
        for session in &mut self.sessions {
            if let Some(refresh) = session.refresh.as_mut()
                && refresh.query.request == retry.handshake
            {
                refresh.query.cookie = retry.cookie;
                if sign_query(&identity, &mut refresh.query).is_ok() {
                    refresh.attempts = 0;
                    refresh.next_send = now;
                }
                return;
            }
        }
    }

    fn handle_listener_cookie(&mut self, family: u8, retry: &CookieRetry, now: u64) -> Result<()> {
        let identity = Arc::clone(&self.identity);
        if let Some(listener) = self.listeners.get_mut(&family)
            && let Some(register) = listener.registration.as_mut()
            && register.request == retry.handshake
        {
            register.cookie = retry.cookie;
            sign_register(&identity, register)?;
            // The cookie-authenticated registration has no application ack; send it once
            // and let the next periodic refresh retry if it was lost. Retrying here would
            // burn the shared per-source registration rate budget on dual-stack listeners.
            listener.attempts = REGISTER_ATTEMPTS.saturating_sub(1);
            listener.next_send = now;
        }
        Ok(())
    }

    fn handle_reply(&mut self, reply: &wire::Reply, wall: u64, now: u64) {
        if !self.reply_authentic(reply) {
            return;
        }
        if let Some(pending) = self.pending_resolves.remove(&reply.request) {
            self.finish_resolve(pending, reply, wall);
            return;
        }
        if let Some(index) = self.sessions.iter().position(|session| {
            session
                .refresh
                .as_ref()
                .is_some_and(|refresh| refresh.query.request == reply.request)
        }) {
            match reply.status {
                wire::ReplyStatus::Unavailable => {
                    let _ = self.remove_session_at(index);
                }
                wire::ReplyStatus::Ok => {
                    let flow = self.sessions[index].flow;
                    let Some(flow) = flow else {
                        let _ = self.remove_session_at(index);
                        return;
                    };
                    let Ok((proof, candidate)) = self.validate_reply(reply, flow, wall) else {
                        let _ = self.remove_session_at(index);
                        return;
                    };
                    let local_public = self.identity.public();
                    let Some((address, epoch)) = Self::local_epoch(&proof, local_public) else {
                        let _ = self.remove_session_at(index);
                        return;
                    };
                    let current = self.local_epochs.get(&address).copied();
                    if current.is_some_and(|current| epoch < current) {
                        return;
                    }
                    if current.is_some_and(|current| epoch > current) {
                        let _ = self.admit_proof(&proof, wall);
                        return;
                    }
                    if !self.versions.admit(&proof, wall) {
                        return;
                    }
                    if current.is_none() {
                        self.local_epochs.insert(address, epoch);
                    }
                    let outer = if candidate.is_ipv4() { 4 } else { 6 };
                    let old_target = self.sessions[index].peer.outbound_proof().map(|old| old.target());
                    let target_changed = old_target.is_some_and(|old| old != proof.target());
                    if target_changed {
                        let old = old_target.expect("checked");
                        let old_epoch = (old.address().generation(), old.address().policy_epoch());
                        let new_epoch = (
                            proof.target().address().generation(),
                            proof.target().address().policy_epoch(),
                        );
                        if new_epoch < old_epoch {
                            return;
                        }
                    }
                    if target_changed || self.sessions[index].peer.peer_addr() != Some(candidate) {
                        let label = self.sessions[index].peer.local_label();
                        let Ok(peer) = self.install(proof, candidate, wall, label) else {
                            let _ = self.remove_session_at(index);
                            return;
                        };
                        self.sessions[index].peer = peer;
                        self.sessions[index].outer = outer;
                        let _ = self.rebuild_session_index();
                    } else {
                        match self.sessions[index].peer.refresh_verified_proof(proof, wall) {
                            Ok(true) => {}
                            Ok(false) => return,
                            Err(_) => {
                                let _ = self.remove_session_at(index);
                                return;
                            }
                        }
                    }
                    self.sessions[index].expires = proof.expires();
                    self.sessions[index].refresh = None;
                }
            }
            return;
        }
        let Some(key) = self
            .pending
            .iter()
            .find(|(_, pending)| pending.query.request == reply.request)
            .map(|(key, _)| *key)
        else {
            return;
        };
        match reply.status {
            wire::ReplyStatus::Unavailable => {
                self.pending.remove(&key);
            }
            wire::ReplyStatus::Ok => {
                let Some(pending) = self.pending.remove(&key) else {
                    return;
                };
                let Ok((proof, candidate)) = self.validate_reply(reply, key, wall) else {
                    return;
                };
                if !self.admit_proof(&proof, wall) {
                    return;
                }
                let Ok(label) = self.session_index.allocate_label() else {
                    return;
                };
                let mut peer = match self.install(proof, candidate, wall, label) {
                    Ok(peer) => peer,
                    Err(_) => return,
                };
                for packet in pending.packets {
                    let _ = peer.send_ip(&packet, wall, now);
                }
                let outer = if candidate.is_ipv4() { 4 } else { 6 };
                self.sessions.push(Session {
                    flow: Some(key),
                    selector: Some(pending.query.selector.clone()),
                    peer,
                    outer,
                    expires: proof.expires(),
                    refresh: None,
                });
                let _ = self.rebuild_session_index();
            }
        }
    }

    fn pump_registrations(&mut self, wall: u64, now: u64) -> Result<()> {
        let identity = Arc::clone(&self.identity);
        for listener in self.listeners.values_mut() {
            if listener.registration.is_none() || now >= listener.next_refresh {
                let address = self.config.address_for(listener.family).ok_or_else(bad)?;
                let request = loop {
                    let request = bee_core::random::<16>()?;
                    if request != [0; 16] {
                        break request;
                    }
                };
                let mut register = wire::Register {
                    network: self.network,
                    request,
                    guest_public: identity.public(),
                    guest_noise: identity.noise_public(),
                    guest_address: address,
                    issued_at: wall,
                    expires: wall.saturating_add(QUERY_TTL_SECS),
                    cookie: [0; 16],
                    signature: [0; 64],
                };
                sign_register(&identity, &mut register)?;
                listener.registration = Some(register);
                listener.next_refresh = now.saturating_add(REGISTER_REFRESH_MS);
                listener.next_send = 0;
                listener.attempts = 0;
            }
            if now < listener.next_send || listener.attempts >= REGISTER_ATTEMPTS {
                continue;
            }
            let Some(register) = listener.registration.as_ref() else {
                continue;
            };
            let Some(bootstrap) = self.config.bootstrap_for(listener.family) else {
                continue;
            };
            let Ok(encoded) = register.encode() else {
                continue;
            };
            let Some(ingress) = self.ingress.get(&listener.outer) else {
                continue;
            };
            match ingress.send_to(None, bootstrap, &encoded) {
                Ok(_) => {
                    listener.attempts = listener.attempts.saturating_add(1);
                    listener.next_send = now.saturating_add(REGISTER_RETRY_MS);
                }
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    listener.next_send = now.saturating_add(100);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn pump_ingress(&mut self, wall: u64, now: u64) -> Result<()> {
        let mut buffer = [0u8; 2048];
        for outer in [4u8, 6u8] {
            for _ in 0..MAX_QUERY_DATAGRAMS {
                let (length, from) = {
                    let Some(socket) = self.ingress.get(&outer) else {
                        break;
                    };
                    match socket.recv_from(&mut buffer) {
                        Ok(value) => value,
                        Err(Error::Rpc(RpcFailure::PermissionDenied)) => continue,
                        Err(Error::Io(error))
                            if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::ConnectionRefused) =>
                        {
                            break;
                        }
                        Err(Error::Io(error)) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    }
                };
                let datagram = &buffer[..length];
                if self.config.bootstrap_for_outer(outer) == Some(from) {
                    if let Ok(retry) = CookieRetry::decode(datagram) {
                        self.handle_cookie(&retry, now);
                        let families: Vec<u8> = self
                            .listeners
                            .values()
                            .filter(|listener| listener.outer == outer)
                            .map(|listener| listener.family)
                            .collect();
                        for family in families {
                            let _ = self.handle_listener_cookie(family, &retry, now);
                        }
                        continue;
                    }
                    if let Ok(reply) = wire::Reply::decode(datagram) {
                        if reply.network == self.network {
                            self.handle_reply(&reply, wall, now);
                        }
                        continue;
                    }
                }
                // 已解码的 Cookie/Reply 只接受配置 bootstrap 来源；其他来源
                // 不得落入通用会话分发再被当作握手或数据帧解析。
                if CookieRetry::decode(datagram).is_ok() || wire::Reply::decode(datagram).is_ok() {
                    continue;
                }
                if let Ok(offer) = wire::Offer::decode(datagram) {
                    let families: Vec<u8> = self
                        .listeners
                        .values()
                        .filter(|listener| listener.outer == outer)
                        .map(|listener| listener.family)
                        .collect();
                    for family in families {
                        if self.accept_offer(family, offer.clone(), from, wall).unwrap_or(false) {
                            break;
                        }
                    }
                    // 已解码的 Offer 只允许走 guest_offer 校验入口，不再回落到
                    // 通用会话分发或握手解析，防止未授权来源绕过入口检查。
                    continue;
                }
                match self
                    .dispatch_guest_datagram(outer, datagram, from, wall, now)
                    .unwrap_or(FeedOutcome::NotMine)
                {
                    FeedOutcome::Consumed | FeedOutcome::AuthFailed => continue,
                    FeedOutcome::NotMine => {}
                }
                if (datagram.starts_with(b"GGP1") || datagram.starts_with(b"RLH1") || datagram.starts_with(b"RLT1"))
                    && let Some(peering) = self.peering.as_mut()
                {
                    let _ = peering.feed(from, datagram, wall, now);
                }
            }
        }
        Ok(())
    }

    fn dispatch_guest_datagram(
        &mut self,
        outer: u8,
        datagram: &[u8],
        from: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<FeedOutcome> {
        let index = if let Some((handshake, _, _)) = parse_handshake_frame(datagram) {
            self.session_index.lookup_handshake(&handshake)
        } else if let Some(label) = parse_data_label(datagram) {
            self.session_index.lookup_label(label)
        } else {
            return Ok(FeedOutcome::NotMine);
        };
        let Some(index) = index else {
            return Ok(FeedOutcome::NotMine);
        };
        let Some(session) = self.sessions.get_mut(index) else {
            return Ok(FeedOutcome::NotMine);
        };
        if session.outer != outer {
            return Ok(FeedOutcome::NotMine);
        }
        session.peer.feed(datagram, from, wall, now)
    }

    fn pump_pending(&mut self, now: u64) {
        let flows: Vec<FlowKey> = self.pending.keys().copied().collect();
        for flow in flows {
            let Some(entry) = self.pending.get_mut(&flow) else {
                continue;
            };
            if now >= entry.deadline {
                self.pending.remove(&flow);
                continue;
            }
            if entry.attempts >= QUERY_ATTEMPTS || now < entry.next_send {
                continue;
            }
            let inner = if entry.query.guest_address.is_ipv4() { 4 } else { 6 };
            let Some((outer, bootstrap)) = self.config.query_outer(inner) else {
                continue;
            };
            let Some(socket) = self.ingress.get(&outer) else {
                continue;
            };
            let query = entry.query.clone();
            match send_udp(socket, bootstrap, &query) {
                Ok(()) => {
                    entry.attempts = entry.attempts.saturating_add(1);
                    entry.next_send = now.saturating_add(QUERY_RETRY_MS);
                }
                Err(Error::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    entry.next_send = now.saturating_add(50);
                }
                Err(_) => {
                    entry.next_send = now.saturating_add(QUERY_RETRY_MS);
                }
            }
        }
    }

    fn pump_sessions(&mut self, wall: u64, now: u64) {
        let mut index = 0usize;
        while index < self.sessions.len() {
            let result = self.sessions[index].peer.tick(wall, now);
            if result.is_err() {
                let _ = self.remove_session_at(index);
                continue;
            }
            let mut delivered = 0usize;
            while delivered < MAX_DELIVERY {
                let packet = self.sessions[index].peer.receive_ip(wall, now);
                let Some(packet) = packet else {
                    break;
                };
                delivered += 1;
                if !self.accept_inbound(&packet, wall) {
                    continue;
                }
                match self.tun.write_packet(&packet) {
                    Ok(()) => {}
                    Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            if self.sessions[index].peer.outbound_proof().is_none()
                && self.sessions[index].peer.inbound_proof().is_none()
            {
                let _ = self.remove_session_at(index);
                continue;
            }
            let Some(flow) = self.sessions[index].flow else {
                index += 1;
                continue;
            };
            let expires = self.sessions[index].expires;
            let retry = match &self.sessions[index].refresh {
                Some(refresh) if now >= refresh.deadline => Some(Err(())),
                Some(refresh) if refresh.attempts < QUERY_ATTEMPTS && now >= refresh.next_send => {
                    Some(Ok(refresh.query.clone()))
                }
                Some(_) => None,
                None if wall.saturating_add(PROOF_REFRESH_MARGIN_SECS) >= expires => None,
                None => None,
            };
            match retry {
                Some(Err(())) => {
                    self.sessions[index].refresh = None;
                }
                Some(Ok(query)) => {
                    let inner = if query.guest_address.is_ipv4() { 4 } else { 6 };
                    let sent = self.config.query_outer(inner).is_some_and(|(outer, bootstrap)| {
                        self.ingress
                            .get(&outer)
                            .is_some_and(|socket| send_udp(socket, bootstrap, &query).is_ok())
                    });
                    if let Some(refresh) = self.sessions[index].refresh.as_mut() {
                        if sent {
                            refresh.attempts = refresh.attempts.saturating_add(1);
                        }
                        refresh.next_send = now.saturating_add(QUERY_RETRY_MS);
                    }
                }
                None if self.sessions[index].refresh.is_none()
                    && wall.saturating_add(PROOF_REFRESH_MARGIN_SECS) >= expires =>
                {
                    let selector = self.sessions[index].selector.clone();
                    if let Some(selector) = selector
                        && let Ok(query) = self.query(flow, selector, wall)
                    {
                        let inner = if query.guest_address.is_ipv4() { 4 } else { 6 };
                        let sent = self.config.query_outer(inner).is_some_and(|(outer, bootstrap)| {
                            self.ingress
                                .get(&outer)
                                .is_some_and(|socket| send_udp(socket, bootstrap, &query).is_ok())
                        });
                        if sent {
                            self.sessions[index].refresh = Some(Refresh {
                                query,
                                attempts: 1,
                                next_send: now.saturating_add(QUERY_RETRY_MS),
                                deadline: now.saturating_add(QUERY_DEADLINE_MS),
                            });
                        }
                    }
                }
                _ => {}
            }
            index += 1;
        }
    }

    fn ensure_return_route(&mut self, source: IpAddr, wall: u64) -> bool {
        let family = if source.is_ipv4() { 4 } else { 6 };
        let Some(local) = self.config.address_for(family) else {
            return false;
        };
        if source.is_unspecified()
            || source == local
            || reserved_destination(source)
            || self.config.addresses.contains(&source)
            || self
                .config
                .bootstraps
                .values()
                .any(|bootstrap| bootstrap.ip() == source)
        {
            return false;
        }
        if self.config.routes.iter().any(|route| route.contains(source))
            || self.config.peering_routes.iter().any(|route| route.contains(source))
        {
            return true;
        }
        if let Some(last_seen) = self.return_routes.get_mut(&source) {
            *last_seen = wall;
            return true;
        }
        if self.return_routes.len() >= MAX_RETURN_ROUTES {
            let Some(oldest) = self
                .return_routes
                .iter()
                .min_by_key(|(_, last_seen)| **last_seen)
                .map(|(source, _)| *source)
            else {
                return false;
            };
            if self.guest_network.remove_return_route(oldest).is_err() {
                return false;
            }
            self.return_routes.remove(&oldest);
        }
        if self.guest_network.add_return_route(local, source).is_ok() {
            self.return_routes.insert(source, wall);
            true
        } else {
            false
        }
    }

    fn accept_inbound(&mut self, packet: &[u8], wall: u64) -> bool {
        let Ok(view) = PacketView::parse(packet) else {
            return false;
        };
        let family = if view.destination().is_ipv4() { 4 } else { 6 };
        if self.config.address_for(family) != Some(view.destination()) {
            return false;
        }
        self.ensure_return_route(view.source(), wall)
    }

    fn pump_peering(&mut self, wall: u64, now: u64) -> Result<()> {
        let mut packets = VecDeque::new();
        if let Some(peering) = self.peering.as_mut() {
            peering.poll(wall, now)?;
            for _ in 0..MAX_DELIVERY {
                let Some(packet) = peering.receive_ip(wall, now) else {
                    break;
                };
                packets.push_back(packet);
            }
        }
        for packet in packets {
            if !self.accept_inbound(&packet, wall) {
                continue;
            }
            match self.tun.write_packet(&packet) {
                Ok(()) => {}
                Err(Error::Io(error)) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn pump_tun(&mut self, wall: u64, now: u64) -> Result<()> {
        for _ in 0..MAX_TUN_BATCH {
            let Some(packet) = self.tun.read_packet()? else {
                break;
            };
            let Ok(view) = PacketView::parse(&packet) else {
                continue;
            };
            let family = if view.source().is_ipv4() { 4 } else { 6 };
            let Some(local) = self.config.address_for(family) else {
                continue;
            };
            // 先匹配已有跨网回包、出站流或待处理查询；不会因本网查询失败而回退跨网。
            if self
                .peering
                .as_mut()
                .is_some_and(|peering| peering.send_existing_ip(&packet, wall, now).unwrap_or(false))
            {
                continue;
            }
            if view.source() != local || view.destination().is_ipv4() != (family == 4) {
                continue;
            }
            let destination = view.destination();
            // 新跨网流必须由 GuestPeering 的本地授权跨网前缀显式允许；拒绝或不可用也不落入本网查询。
            if self
                .config
                .peering_routes
                .iter()
                .any(|route| route.contains(destination))
            {
                if let Some(peering) = self.peering.as_mut()
                    && peering.allows_destination(destination)
                {
                    let _ = peering.send_ip(&packet, wall, now);
                }
                continue;
            }
            let Some(transport) = view.firewall_transport() else {
                continue;
            };
            let (source_port, destination_port) = transport.ports().unwrap_or((0, 0));
            if matches!(
                transport.protocol(),
                authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP
            ) && (source_port == 0 || destination_port == 0)
            {
                continue;
            }
            let flow = FlowKey {
                destination,
                protocol: transport.protocol(),
                source_port,
                destination_port,
            };
            // 先允许已有外来授权流的连接跟踪回包，即使目标未配置本网 routes（仅入站模式）。
            // ICMP 的出站 FlowKey 端口恒为零，必须优先按入站证明的 connmark 回包匹配，
            // 否则会误把入站 ping 的 echo reply 送进另一条同目标的出站会话。
            let mut handled = false;
            for session in &mut self.sessions {
                if session.flow.is_none() && session.peer.send_ip(&packet, wall, now).is_ok() {
                    handled = true;
                    break;
                }
            }
            if handled {
                continue;
            }
            if let Some(session) = self.sessions.iter_mut().find(|session| session.flow == Some(flow)) {
                let _ = session.peer.send_ip(&packet, wall, now);
                continue;
            }
            if !self.config.routes.iter().any(|route| route.contains(destination)) {
                continue;
            }
            if let Some(entry) = self.pending.get_mut(&flow) {
                if entry.packets.len() < MAX_PENDING_PACKETS {
                    entry.packets.push_back(packet);
                }
                continue;
            }
            if self.pending.len() >= MAX_PENDING_FLOWS {
                continue;
            }
            let selector = self.selector_for(destination);
            let query = self.query(flow, selector, wall)?;
            let inner = if query.guest_address.is_ipv4() { 4 } else { 6 };
            let sent = self.config.query_outer(inner).is_some_and(|(outer, bootstrap)| {
                self.ingress
                    .get(&outer)
                    .is_some_and(|socket| send_udp(socket, bootstrap, &query).is_ok())
            });
            let mut packets = VecDeque::new();
            packets.push_back(packet);
            self.pending.insert(
                flow,
                PendingFlow {
                    query,
                    packets,
                    attempts: u8::from(sent),
                    next_send: now.saturating_add(if sent { QUERY_RETRY_MS } else { 50 }),
                    deadline: now.saturating_add(QUERY_DEADLINE_MS),
                },
            );
        }
        Ok(())
    }

    fn emit_resolve(
        &self,
        name: &str,
        available: bool,
        proof: Option<&VerifiedProof>,
        address: Option<IpAddr>,
        candidate: Option<SocketAddr>,
    ) {
        let _ = emit(NodeEvent::GuestResolved {
            name: name.to_owned(),
            available,
            target: proof.map(|proof| hex(&proof.target().subject().id())),
            public: proof.map(|proof| hex(&proof.target().subject().public())),
            address: address.map(|address| address.to_string()),
            candidate: candidate.map(|candidate| candidate.to_string()),
            expires: proof.map(|proof| proof.expires()),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn request_resolve(
        &mut self,
        name: &str,
        protocol: u8,
        source_port: u16,
        destination_port: u16,
        family: u8,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if !wire::valid_name(name) || !matches!(family, 4 | 6) {
            return Err(bad());
        }
        if self.pending_resolves.len() >= MAX_PENDING_RESOLVES {
            return Err(bad());
        }
        let local = self.config.address_for(family).ok_or_else(bad)?;
        let request = loop {
            let request = bee_core::random::<16>()?;
            if request != [0; 16] {
                break request;
            }
        };
        let mut query = wire::Query {
            network: self.network,
            request,
            guest_public: self.identity.public(),
            guest_noise: self.identity.noise_public(),
            guest_address: local,
            selector: wire::TargetSelector::Name(name.trim_end_matches('.').to_ascii_lowercase()),
            family,
            protocol,
            source_port,
            destination_port,
            issued_at: wall,
            expires: wall.saturating_add(QUERY_TTL_SECS),
            cookie: [0; 16],
            signature: [0; 64],
        };
        sign_query(&self.identity, &mut query)?;
        query.validate().map_err(|_| bad())?;
        let (outer, bootstrap) = self.config.query_outer(family).ok_or_else(bad)?;
        let socket = self.ingress.get(&outer).ok_or_else(bad)?;
        send_udp(socket, bootstrap, &query)?;
        self.pending_resolves.insert(
            request,
            PendingResolve {
                name: name.trim_end_matches('.').to_ascii_lowercase(),
                query,
                attempts: 1,
                next_send: now.saturating_add(QUERY_RETRY_MS),
                deadline: now.saturating_add(RESOLVE_DEADLINE_MS),
            },
        );
        Ok(())
    }

    fn pump_resolves(&mut self, wall: u64, now: u64) {
        let _ = wall;
        let requests = self.pending_resolves.keys().copied().collect::<Vec<_>>();
        for request in requests {
            let Some(pending) = self.pending_resolves.get(&request) else {
                continue;
            };
            if now >= pending.deadline {
                let pending = self.pending_resolves.remove(&request).expect("checked");
                self.emit_resolve(&pending.name, false, None, None, None);
                continue;
            }
            if pending.attempts >= QUERY_ATTEMPTS || now < pending.next_send {
                continue;
            }
            let inner = pending.query.family;
            let Some((outer, bootstrap)) = self.config.query_outer(inner) else {
                continue;
            };
            let Some(socket) = self.ingress.get(&outer) else {
                continue;
            };
            let query = pending.query.clone();
            if send_udp(socket, bootstrap, &query).is_ok()
                && let Some(pending) = self.pending_resolves.get_mut(&request)
            {
                pending.attempts = pending.attempts.saturating_add(1);
                pending.next_send = now.saturating_add(QUERY_RETRY_MS);
            }
        }
    }

    fn finish_resolve(&mut self, pending: PendingResolve, reply: &wire::Reply, wall: u64) {
        if reply.status == wire::ReplyStatus::Unavailable {
            self.emit_resolve(&pending.name, false, None, None, None);
            return;
        }
        let result = (|| -> Result<(VerifiedProof, IpAddr, SocketAddr)> {
            let (proof, candidate) = self.verified_target(reply, wall)?;
            let family = pending.query.family;
            let local = self.config.address_for(family).ok_or_else(bad)?;
            let target = proof.target();
            let destination = target.address().address();
            if proof.initiator().subject().public() != self.identity.public()
                || proof.initiator().subject().kind() != SubjectKind::Guest
                || proof.initiator().address().address() != local
                || proof.initiator().noise() != self.identity.noise_public()
                || destination.is_ipv4() != (family == 4)
                || destination == local
                || proof.protocol() != pending.query.protocol
            {
                return Err(bad());
            }
            let matches = proof.matches_flow(
                &Flow {
                    initiator_public: self.identity.public(),
                    target_public: target.subject().public(),
                    source: local,
                    destination,
                    protocol: pending.query.protocol,
                    source_port: pending.query.source_port,
                    destination_port: pending.query.destination_port,
                },
                wall,
            );
            if !matches {
                return Err(bad());
            }
            Ok((proof, destination, candidate))
        })();
        match result {
            Ok((proof, address, candidate)) => {
                if !self.admit_proof(&proof, wall) {
                    self.emit_resolve(&pending.name, false, None, None, None);
                    return;
                }
                self.emit_resolve(&pending.name, true, Some(&proof), Some(address), Some(candidate));
            }
            Err(_) => self.emit_resolve(&pending.name, false, None, None, None),
        }
    }

    fn pump(&mut self, wall: u64, now: u64) -> Result<()> {
        self.pump_registrations(wall, now)?;
        self.pump_ingress(wall, now)?;
        self.pump_peering(wall, now)?;
        self.pump_tun(wall, now)?;
        self.pump_pending(now);
        self.pump_resolves(wall, now);
        self.pump_sessions(wall, now);
        Ok(())
    }
}

async fn stop_signal(interrupt: &mut tokio::signal::unix::Signal, terminate: &mut tokio::signal::unix::Signal) {
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(super) struct RunArgs {
    pub identity: Arc<Identity>,
    pub network: NetworkId,
    pub roots: Vec<[u8; 32]>,
    pub config: Config,
    pub namespace: Option<(u32, u64)>,
    pub duration: Option<Duration>,
    pub start: Instant,
    #[cfg(target_os = "linux")]
    pub permit: Option<crate::permit::HostPermit>,
}

pub(super) async fn run(args: RunArgs) -> Result<()> {
    let RunArgs {
        identity,
        network,
        roots,
        config,
        namespace,
        duration,
        start,
        #[cfg(target_os = "linux")]
        permit,
    } = args;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut runtime = Runtime::open(
        Arc::clone(&identity),
        network,
        roots,
        config,
        namespace,
        #[cfg(target_os = "linux")]
        permit,
    )?;
    let tun_name = runtime.tun.name().to_owned();
    let (business_pid, business_inode) = namespace.unwrap_or((0, 0));
    emit(NodeEvent::GuestReady {
        guest: super::super::runtime::hex(&SubjectIdentity::guest(network, identity.public())?.id()),
        public: super::super::runtime::hex(&identity.public()),
        network: super::super::runtime::hex(&network),
        tun: tun_name,
        ordinary_member_node_created: false,
        business_pid,
        business_inode,
        caps: 0,
        pending_credentials: 0,
    })?;
    let mut input = commands();
    let mut queued_command = None;
    let mut stdin_open = true;
    let mut stop = false;
    while !stop && duration.is_none_or(|limit| start.elapsed() < limit) {
        let now = elapsed_ms(start);
        let wall = wall()?;
        runtime.pump(wall, now)?;
        for _ in 0..16 {
            let next = match queued_command.take() {
                Some(command) => Ok(command),
                None if stdin_open => input.try_recv(),
                None => break,
            };
            let bytes = match next {
                Ok(Some(bytes)) => bytes,
                Ok(None) | Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    stdin_open = false;
                    if duration.is_some() {
                        stop = true;
                    }
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
            };
            let command = (|| -> Result<Option<NodeEvent>> {
                let value: Value =
                    serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("BAD_GUEST_CONFIG_OR_COMMAND"))?;
                match text(&value, "op")? {
                    "status" => {
                        keys(&value, &["op"])?;
                        Ok(Some(NodeEvent::GuestStatus {
                            pending_credentials: Vec::new(),
                            caps: Vec::new(),
                        }))
                    }
                    "stop" => {
                        keys(&value, &["op"])?;
                        stop = true;
                        Ok(Some(NodeEvent::Stopping))
                    }
                    "resolve" => {
                        keys(
                            &value,
                            &[
                                "op",
                                "name",
                                "protocol",
                                "family",
                                "source_port",
                                "destination_port",
                                "port",
                            ],
                        )?;
                        let name = text(&value, "name")?;
                        let protocol = match value.get("protocol") {
                            None => authorization::PROTOCOL_TCP,
                            Some(Value::String(value)) => match value.as_str() {
                                "tcp" => authorization::PROTOCOL_TCP,
                                "udp" => authorization::PROTOCOL_UDP,
                                "icmp" => authorization::PROTOCOL_ICMP,
                                "icmpv6" | "icmp6" => authorization::PROTOCOL_ICMPV6,
                                "any" => authorization::PROTOCOL_ANY,
                                _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                            },
                            Some(Value::Number(value)) => u8::try_from(
                                value
                                    .as_u64()
                                    .ok_or(Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            )
                            .map_err(|_| Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                        };
                        let destination = match value.get("destination_port").or_else(|| value.get("port")) {
                            None => 0u16,
                            Some(Value::Number(value)) => u16::try_from(
                                value
                                    .as_u64()
                                    .ok_or(Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            )
                            .map_err(|_| Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                        };
                        let source = match value.get("source_port") {
                            None => {
                                if matches!(protocol, authorization::PROTOCOL_TCP | authorization::PROTOCOL_UDP) {
                                    1
                                } else {
                                    0
                                }
                            }
                            Some(Value::Number(value)) => u16::try_from(
                                value
                                    .as_u64()
                                    .ok_or(Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            )
                            .map_err(|_| Error::Rpc(bee_core::RpcFailure::InvalidArgument))?,
                            _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                        };
                        let family = match value.get("family") {
                            None if protocol == authorization::PROTOCOL_ICMPV6 => 6,
                            None if protocol == authorization::PROTOCOL_ICMP => 4,
                            None => {
                                if runtime.config.address_for(4).is_some() {
                                    4
                                } else {
                                    6
                                }
                            }
                            Some(Value::Number(value)) => match value.as_u64() {
                                Some(4) => 4,
                                Some(6) => 6,
                                _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                            },
                            _ => return Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                        };
                        runtime.request_resolve(name, protocol, source, destination, family, wall, now)?;
                        Ok(None)
                    }
                    _ => Err(Error::Rpc(bee_core::RpcFailure::InvalidArgument)),
                }
            })();
            match command {
                Ok(Some(event)) => emit(event)?,
                Ok(None) => {}
                Err(error) => emit(NodeEvent::CommandError {
                    reason: error.to_string(),
                })?,
            }
        }
        if stop {
            break;
        }
        queued_command = tokio::select! {
            biased;
            _ = stop_signal(&mut interrupt, &mut terminate) => {
                stop = true;
                None
            }
            waited = wait(&mut input, stdin_open, Duration::from_millis(20), |cx| {
                let mut readiness = crate::runtime::Readiness::default();
                readiness.add(runtime.tun.poll_ready(cx));
                readiness.finish()
            }) => waited?,
        };
    }
    drop(runtime);
    emit(NodeEvent::GuestStopped {
        ordinary_member_node_created: false,
    })
}
