use super::{
    KEEPALIVE_INTERVAL_MS, Keepalive, Peering, PeeringRoute, RETRY_MS, RemoteReady, peering_ready,
};
#[cfg(target_os = "linux")]
use crate::status::{PeeringKeepaliveStatus, PeeringRole};
use crate::{Endpoint, HALF_OPEN_TTL_MS, Node, Received};
use bee_core::RpcFailure;
#[cfg(target_os = "linux")]
use bee_core::topology::CrossLinkSession;
use bee_core::{
    EpochId, Error, NetworkId, NodeId, PeerContextId, Result, SessionScope,
    control::{IngressMode, Payload},
    label::{Action, Binding, State as LabelState},
    management::{
        PeeringObservationKey, PeeringObservationStore, PeeringVersion, peering_content_digest,
    },
    peering::{
        ExportDeclaration, GrantExpectation, GrantPurpose, MemberGrant, NetworkPairId, PeerLinkId,
        Role, SessionInstance,
    },
    routing::CidrPrefix,
    session::{DynamicPeeringHandshake, DynamicPeeringSession},
};
use bee_wire::envelope::{SignedFrame, UDP_MAX};
use std::{net::SocketAddr, sync::Arc};

mod channel;
mod cross_link;
mod data;
mod receive;
mod register;
#[cfg(target_os = "linux")]
pub(super) mod rotation;
mod session;
mod tick;
#[cfg(target_os = "linux")]
mod transit;

pub(crate) const DYNAMIC_SESSION_LIMIT: usize = 64;
const DYNAMIC_FIRST_LABEL: u16 = 0x8000;
const NOISE_TIMEOUT_MS: u64 = 3_000;
const FAILOVER_INTERVAL_MS: u64 = 1_000;
const PUNCH_INTERVAL_MS: u64 = 3_000;

/// 对端治理根签发、本地治理已批准的精确委派。只能通过 `Node::authorize_dynamic_peering` 取得。
#[derive(Clone)]
pub struct DynamicPeeringTrust {
    pub(super) expected: GrantExpectation,
    pub(super) declaration: Arc<ExportDeclaration>,
    approval_key: [u8; 32],
    approval_op: bee_core::management::OpId,
}

impl DynamicPeeringTrust {
    pub(super) fn check_approval(&self, node: &Node) -> Result<()> {
        if !node
            .authorized_config()?
            .peering_approval(&self.approval_key)
            .is_some_and(|entry| entry.op == self.approval_op && entry.approval.enabled)
        {
            return Err(Error::Rpc(RpcFailure::PeeringApprovalRequired));
        }
        Ok(())
    }

    fn check_live_approval(&self, node: &Node, wall: u64, now: u64) -> Result<()> {
        let Err(error) = self.check_approval(node) else {
            return Ok(());
        };
        #[cfg(target_os = "linux")]
        if self.in_rotation(node, wall, now) {
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (wall, now);
        Err(error)
    }

    fn check_grant(&self, node: &Node, grant: &MemberGrant, wall: u64, now: u64) -> Result<()> {
        self.check_live_approval(node, wall, now)?;
        if !(self.declaration.not_before..self.declaration.expires).contains(&wall)
            || grant.not_before < self.declaration.not_before
        {
            return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
        }
        #[cfg(target_os = "linux")]
        {
            let context = PeerContextId::derive(
                (node.trust.network, node.id()),
                (grant.publisher, grant.node_id()),
            )?;
            // 首次握手尚未发布路由，替换握手也必须核对新凭据。
            if let Some(route) = node
                .peering
                .dynamic_links
                .get(&context.bytes())
                .and_then(|link| link.route.as_ref())
                .or_else(|| {
                    node.peering
                        .routes
                        .iter()
                        .find(|route| route.context == context)
                })
            {
                self.check_routes(&route.export_prefixes, &route.import_prefixes)?;
                node.check_import_grant(route, grant, wall)?;
            }
        }
        let allowed = match grant.purpose {
            GrantPurpose::PublisherToRecipient => &self.declaration.scope.sources,
            GrantPurpose::RecipientToPublisher => &self.declaration.scope.destinations,
        };
        if grant
            .addresses
            .iter()
            .any(|a| !allowed.iter().any(|p| p.contains(a.address)))
        {
            return Err(Error::Rpc(RpcFailure::PeeringGrantOutOfScope));
        }
        Ok(())
    }

    pub(super) fn check_routes(&self, export: &[CidrPrefix], import: &[CidrPrefix]) -> Result<()> {
        let (sources, destinations) = match self.expected.purpose {
            GrantPurpose::PublisherToRecipient => (import, export),
            GrantPurpose::RecipientToPublisher => (export, import),
        };
        for (routes, allowed) in [
            (sources, &self.declaration.scope.sources),
            (destinations, &self.declaration.scope.destinations),
        ] {
            if routes
                .iter()
                .any(|p| !allowed.iter().any(|limit| limit.covers(p)))
            {
                return Err(Error::Rpc(RpcFailure::PeeringPrefixDenied));
            }
        }
        Ok(())
    }
}

/// 等待对端响应的跨网发起握手。调用方负责将收到的数据报交给 `finish_dynamic_peering`。
pub struct DynamicPeeringAttempt {
    state: DynamicPeeringHandshake,
    instance: SessionInstance,
    grant: MemberGrant,
    trust: DynamicPeeringTrust,
    endpoint: Endpoint,
    flight: DynamicFlight,
}

/// 每步只签名一次。发起端至多缓存首帧、Admit、最终 READY，接收端缓存 Signal 1 和 READY。
struct DynamicFlight {
    deadline_ms: u64,
    replies: Vec<(Option<Payload>, Arc<[u8]>)>,
}

impl DynamicFlight {
    fn new(input: Option<Payload>, output: Arc<[u8]>, now: u64) -> Self {
        Self {
            deadline_ms: now.saturating_add(NOISE_TIMEOUT_MS),
            replies: vec![(input, output)],
        }
    }

    fn output(&self) -> Arc<[u8]> {
        Arc::clone(&self.replies.last().expect("握手首帧").1)
    }

    fn reply(&self, input: &Payload) -> Option<Arc<[u8]>> {
        self.replies.iter().find_map(|(request, output)| {
            (request.as_ref() == Some(input)).then(|| Arc::clone(output))
        })
    }
}

/// 已登记的动态跨网会话，时间分别使用 Unix 秒和节点单调毫秒。
pub struct DynamicPeeringEntry {
    pub instance: SessionInstance,
    pub local_label: u16,
    pub(super) remote_ready: Option<RemoteReady>,
    pub(super) local_grant: MemberGrant,
    continuity: [u8; 16],
    generation: u64,
    flight: DynamicFlight,
    not_before: u64,
    pub(super) endpoint: Endpoint,
    pub established_at_ms: u64,
    pub last_active_ms: u64,
    keepalive: Keepalive,
    // 直连具备备用路由时缩短保活周期，但过境许可同步仍按原周期执行。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    has_backup: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    local_mtu_blocked: bool,
    remote_mtu_blocked: bool,
    next_probe: u64,
    pub(super) trust: DynamicPeeringTrust,
    pub credential_expires: u64,
    pub expires_at_ms: u64,
    pub session: DynamicPeeringSession,
}

/// 一条动态链路的本地凭据、对端委派和可达地址。角色由双方凭据的方向决定。
pub struct DynamicLinkConfig {
    pub local_grant: MemberGrant,
    pub transit_grants: Vec<bee_core::peering::transit::TransitGrant>,
    pub local_declaration: Option<Arc<ExportDeclaration>>,
    pub trust: DynamicPeeringTrust,
    pub endpoints: Vec<SocketAddr>,
    pub export_prefixes: Vec<CidrPrefix>,
    pub import_prefixes: Vec<CidrPrefix>,
}

struct RetiringChannel {
    channel: DynamicPeeringEntry,
    retire_at_ms: u64,
}

#[cfg(target_os = "linux")]
pub(crate) struct DynamicIngress<'a> {
    pub(crate) context: PeerContextId,
    pub(crate) grant: &'a MemberGrant,
    pub(crate) forwarding: super::ForwardingSession,
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct DynamicGovernance {
    pub(crate) transit_dirty: bool,
    transit_pending: std::collections::BTreeSet<usize>,
    pub(crate) transit_withdrawals:
        std::collections::BTreeMap<usize, bee_core::peering::transit::TransitWithdrawal>,
    pub(crate) renewal: Option<crate::management::peering_grants::GrantRenewal>,
    rotation: rotation::Rotation,
}

pub(crate) struct DynamicLink {
    pub(super) id: PeerLinkId,
    pub(super) trust: DynamicPeeringTrust,
    pub(crate) local_grant: MemberGrant,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) transit_grants: Vec<bee_core::peering::transit::VerifiedTransitGrant>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) local_declaration: Option<(Arc<ExportDeclaration>, [u8; 32])>,
    #[cfg(target_os = "linux")]
    pub(crate) governance: DynamicGovernance,
    pub(super) endpoints: Vec<SocketAddr>,
    // 解析结果不占用静态端点，也不改变已经认证的通道。
    dns_candidates: Vec<SocketAddr>,
    // 手动发起的单次会话由调用方安装路由，关闭时一并释放链路。
    pub(super) route: Option<PeeringRoute>,
    attempt: Option<DynamicAttempt>,
    pub(super) active: Option<DynamicPeeringEntry>,
    retiring: Option<RetiringChannel>,
    last_rejection: Option<String>,
    traffic: super::PeeringTraffic,
    // 仅用于判断发起方的本机映射是否改变，发送目标仍是已认证的网关。
    rebind_pending: bool,
    // 握手重传和冷启动独立于现有通道的保活。
    next_attempt_ms: u64,
}

impl DynamicLink {
    fn new(
        id: PeerLinkId,
        trust: DynamicPeeringTrust,
        local_grant: MemberGrant,
        transit_grants: Vec<bee_core::peering::transit::VerifiedTransitGrant>,
        local_declaration: Option<(Arc<ExportDeclaration>, [u8; 32])>,
        endpoints: Vec<SocketAddr>,
        route: Option<PeeringRoute>,
    ) -> Self {
        Self {
            id,
            trust,
            local_grant,
            transit_grants,
            local_declaration,
            #[cfg(target_os = "linux")]
            governance: DynamicGovernance::default(),
            endpoints,
            dns_candidates: Vec::new(),
            route,
            attempt: None,
            active: None,
            retiring: None,
            last_rejection: None,
            traffic: Default::default(),
            rebind_pending: false,
            next_attempt_ms: 0,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn keepalive_status(&self) -> Option<PeeringKeepaliveStatus> {
        let entry = self.active.as_ref()?;
        Some(PeeringKeepaliveStatus {
            interval_ms: entry.keepalive_interval(),
            pending: entry.keepalive.pending.len(),
            local_mtu_blocked: entry.local_mtu_blocked,
            remote_mtu_blocked: entry.remote_mtu_blocked,
            deprioritized: entry.deprioritized(),
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn status(&self, node: &Node, wall: u64, now: u64) -> super::PeeringLinkStatus<'_> {
        let role = match self.id.local_role {
            Role::Member => PeeringRole::Member,
            Role::Gateway => PeeringRole::Gateway,
        };
        // 续签握手期间原通道仍可转发，只有新通道完成 READY 后才切换。
        let established = self
            .active
            .as_ref()
            .is_some_and(|entry| node.live_dynamic_forwarding(entry, wall, now));
        let last_rejection =
            if !(self.local_grant.not_before..self.local_grant.expires).contains(&wall) {
                Some("PEERING_GRANT_EXPIRED".to_string())
            } else if !(self.trust.declaration.not_before..self.trust.declaration.expires)
                .contains(&wall)
            {
                Some("PEERING_DELEGATION_EXPIRED".to_string())
            } else {
                self.trust
                    .check_live_approval(node, wall, now)
                    .err()
                    .as_ref()
                    .map(|error| error.to_string())
                    .or_else(|| self.last_rejection.clone())
            };
        super::PeeringLinkStatus {
            role,
            handshake: super::handshake_state(established, self.attempt.is_some()),
            last_rejection,
            traffic: Some(&self.traffic),
            control: None,
        }
    }

    fn channels(&self) -> impl Iterator<Item = &DynamicPeeringEntry> {
        self.active
            .iter()
            .chain(self.retiring.iter().map(|old| &old.channel))
    }

    fn has_channel(&self) -> bool {
        self.active.is_some() || self.retiring.is_some()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn dial_dns(&self) -> bool {
        !self.dns_candidates.is_empty()
            && self
                .active
                .as_ref()
                .is_none_or(|entry| !self.dns_candidates.contains(&entry.endpoint.address))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn refresh_dns(&mut self, candidates: Vec<SocketAddr>, now: u64) {
        // 保持轮询进度，解析器可能只改变了返回顺序。
        if candidates.len() == self.dns_candidates.len()
            && candidates
                .iter()
                .all(|address| self.dns_candidates.contains(address))
        {
            return;
        }
        self.dns_candidates = candidates;
        if self.attempt.is_none() && self.dial_dns() {
            self.next_attempt_ms = now;
        }
    }

    // 接收方的凭据也可能先到期。给对端一次出示新凭据的机会，避免短期会话重复发起。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn replace_at_ms(&self) -> Option<u64> {
        let active = self.active.as_ref()?;
        if self.id.local_role != Role::Member || self.route.is_none() {
            return None;
        }
        if self.rebind_pending || self.local_grant.sequence > active.local_grant.sequence {
            return Some(0);
        }
        let due = active.expires_at_ms.saturating_sub(HALF_OPEN_TTL_MS);
        (active.credential_expires < self.local_grant.expires.min(self.trust.declaration.expires)
            && due > active.established_at_ms)
            .then_some(due)
    }

    fn schedule_retry(&mut self, now: u64) {
        // 握手可能在首个探测间隔内失败。接收方恢复探测时仍须遵守发送间隔。
        let delay = match self.id.local_role {
            Role::Member => 1_000,
            Role::Gateway => PUNCH_INTERVAL_MS,
        };
        self.next_attempt_ms = now.saturating_add(delay);
    }
}

enum DynamicAttempt {
    Noise(Box<DynamicPeeringAttempt>),
    // 已安装 Hop 接收密钥；双方确认 READY 后才开放 DATA。
    Pending(Box<DynamicPeeringEntry>),
}

impl DynamicAttempt {
    fn endpoint(&self) -> Endpoint {
        match self {
            Self::Noise(attempt) => attempt.endpoint,
            Self::Pending(entry) => entry.endpoint,
        }
    }

    fn flight(&self) -> &DynamicFlight {
        match self {
            Self::Noise(attempt) => &attempt.flight,
            Self::Pending(entry) => &entry.flight,
        }
    }
}

fn dynamic_roles(local: GrantPurpose, remote: GrantPurpose) -> Result<(Role, Role)> {
    use GrantPurpose::{PublisherToRecipient, RecipientToPublisher};
    match (local, remote) {
        (PublisherToRecipient, RecipientToPublisher) => Ok((Role::Member, Role::Gateway)),
        (RecipientToPublisher, PublisherToRecipient) => Ok((Role::Gateway, Role::Member)),
        _ => Err(bee_core::DecodeError::InvalidValue {
            field: "peering roles",
            reason: "grant purposes must be complementary",
        }
        .into()),
    }
}

impl Peering {
    // 只复用身份的确定性派生结果。出队与转发仍按当前链路、代次和授权检查。
    fn ingress_context(&self, link: &PeerLinkId) -> Result<PeerContextId> {
        match &self.last_ingress_context {
            Some((id, context)) if id == link => Ok(*context),
            _ => link.context(),
        }
    }

    pub(super) fn rebind_dynamic_socket(&mut self, socket: usize, now: u64) {
        for link in self.dynamic_links.values_mut() {
            if link.id.local_role == Role::Member
                && link.route.is_some()
                && link
                    .active
                    .as_ref()
                    .is_some_and(|entry| entry.endpoint.socket == socket)
            {
                link.rebind_pending = true;
                if link.attempt.is_none() {
                    link.next_attempt_ms = now;
                }
            }
        }
    }

    pub(super) fn record_dynamic_rejection(&mut self, key: &[u8], error: &Error) {
        if let Some(link) = self.dynamic_links.get_mut(key) {
            link.last_rejection = Some(error.to_string());
        }
    }

    pub(super) fn dynamic_endpoints(
        &self,
        except: Option<[u8; 32]>,
    ) -> impl Iterator<Item = SocketAddr> + '_ {
        self.dynamic_links
            .iter()
            .filter(move |(key, _)| Some(**key) != except)
            .flat_map(|(_, link)| {
                link.endpoints
                    .iter()
                    .copied()
                    .chain(link.channels().map(|entry| entry.endpoint.address))
                    .chain(
                        link.attempt
                            .as_ref()
                            .map(|attempt| attempt.endpoint().address),
                    )
            })
    }

    pub(super) fn dynamic_punch_source(&self, address: SocketAddr) -> bool {
        self.dynamic_endpoints(None).any(|other| other == address)
            || self
                .dynamic_links
                .values()
                .any(|link| link.dns_candidates.contains(&address))
    }

    pub(super) fn dynamic_handshakes(&self) -> usize {
        self.dynamic_links
            .values()
            .filter(|link| link.attempt.is_some())
            .count()
    }

    pub(super) fn dynamic_session_count(&self) -> usize {
        self.dynamic_links
            .values()
            .map(|link| {
                usize::from(link.active.is_some())
                    + usize::from(link.retiring.is_some())
                    + usize::from(matches!(link.attempt, Some(DynamicAttempt::Pending(_))))
            })
            .sum()
    }

    fn dynamic_active_mut(&mut self, key: &[u8; 32]) -> Result<&mut DynamicPeeringEntry> {
        self.dynamic_links
            .get_mut(key)
            .and_then(|link| link.active.as_mut())
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn update_failover_probes(&mut self) {
        // 只在路由或会话变化时重算。动态路由只允许直连和代发共享同一主机地址。
        let mut imports = std::collections::BTreeMap::new();
        for route in &self.routes {
            for prefix in &route.import_prefixes {
                *imports.entry(prefix.addr()).or_insert(0usize) += 1;
            }
        }
        for link in self.dynamic_links.values_mut() {
            let (Some(entry), Some(route)) = (&mut link.active, &link.route) else {
                continue;
            };
            entry.has_backup = entry.session.grant.addresses.iter().any(|address| {
                imports.get(&address.address).is_some_and(|&n| n > 1)
                    && route.imports(address.address)
            });
        }
    }

    pub(super) fn dynamic_session(&self, context: PeerContextId) -> Option<&DynamicPeeringEntry> {
        self.dynamic_links.get(&context.bytes())?.active.as_ref()
    }

    pub(super) fn dynamic_sessions(&self) -> impl Iterator<Item = &DynamicPeeringEntry> {
        self.dynamic_links
            .values()
            .filter_map(|link| link.active.as_ref())
    }
}

#[cfg(target_os = "linux")]
fn same_cross_link(a: &CrossLinkSession, b: &CrossLinkSession) -> bool {
    (
        a.local,
        a.peer,
        a.peer_network,
        a.local_boot,
        a.peer_boot,
        a.peering,
        a.transport,
        a.proof,
        a.expires,
        a.deadline,
    ) == (
        b.local,
        b.peer,
        b.peer_network,
        b.local_boot,
        b.peer_boot,
        b.peering,
        b.transport,
        b.proof,
        b.expires,
        b.deadline,
    )
}

fn verify_dynamic_control(
    frame: &SignedFrame<'_>,
    link: PeerLinkId,
    trust: &DynamicPeeringTrust,
    wall: u64,
) -> Result<()> {
    if frame.network != &link.context()?.bytes()
        || frame.recipient != &link.local_node
        || frame.origin_public != &trust.expected.subject
        || frame.header.hop_limit != 1
        || frame.header.message_id == [0; 16]
        || frame.sequence == 0
        || frame.issued > wall.saturating_add(bee_core::control::FUTURE_ISSUE_SKEW_SECS)
        || frame.expires <= wall
        || frame.expires <= frame.issued
        || frame.expires - frame.issued > 300
    {
        return Err(Error::Invalid("BAD_PEERING_CONTROL"));
    }
    bee_core::identity::verify_signature(
        frame.origin_public,
        &frame.signature_input(),
        frame.signature,
    )
}

// 有效期、序号和签名随续签变化。地址按协议规定的 IPv4、IPv6 顺序编码。
fn same_grant_scope(a: &MemberGrant, b: &MemberGrant, rotated: bool) -> bool {
    a.publisher == b.publisher
        && a.recipient == b.recipient
        && a.subject == b.subject
        && a.issuer == b.issuer
        && a.audience == b.audience
        && a.purpose == b.purpose
        && a.generation == b.generation
        && (rotated || (a.version == b.version && a.declaration == b.declaration))
        && a.ticket_revision == b.ticket_revision
        && a.addresses
            .iter()
            .map(|g| (g.address, g.generation))
            .eq(b.addresses.iter().map(|g| (g.address, g.generation)))
}

impl DynamicPeeringEntry {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn keepalive_interval(&self) -> u64 {
        if self.has_backup {
            FAILOVER_INTERVAL_MS
        } else {
            KEEPALIVE_INTERVAL_MS
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn deprioritized(&self) -> bool {
        // 当前刚发出的请求不算丢失，前三次都没有收到匹配应答才切换。
        self.has_backup
            && (self.local_mtu_blocked
                || self.remote_mtu_blocked
                || self.keepalive.pending.len() > 3)
    }

    fn continues(&self, previous: &Self, link: &DynamicLink) -> bool {
        #[cfg(target_os = "linux")]
        let (local, remote) = link.rotated_grants(previous, self);
        #[cfg(not(target_os = "linux"))]
        let (local, remote) = {
            let _ = link;
            (false, false)
        };
        self.instance.link == previous.instance.link
            && self.trust.approval_key == previous.trust.approval_key
            && (remote || self.trust.approval_op == previous.trust.approval_op)
            && self.trust.declaration.scope == previous.trust.declaration.scope
            && same_grant_scope(&self.local_grant, &previous.local_grant, local)
            && same_grant_scope(&self.session.grant, &previous.session.grant, remote)
    }

    fn expired(&self, wall: u64, now: u64) -> bool {
        wall >= self.credential_expires
            || now >= self.expires_at_ms
            || now >= self.keepalive.deadline
    }

    #[cfg(target_os = "linux")]
    pub(super) fn forwarding(&self) -> super::ForwardingSession {
        super::ForwardingSession {
            identity: super::ForwardingIdentity::Dynamic(self.continuity),
            generation: self.generation,
            data_epoch: self.session.data.epoch,
            authorized_until: self.credential_expires,
            expires_at_ms: self.expires_at_ms,
            remote: self.instance.link.remote_node,
        }
    }

    fn ready(&self, fragmentation: bool) -> Payload {
        peering_ready(
            self.instance.handshake_id,
            &self.session.data,
            self.local_label,
            fragmentation,
            None,
        )
    }

    fn check_pending(&self, node: &Node, wall: u64, now: u64) -> Result<()> {
        if self.session.link != self.instance.link
            || self.session.grant.node_id() != self.instance.link.remote_node
        {
            return Err(Error::Invalid("IDENTITY_MISMATCH"));
        }
        if !(self.not_before..self.credential_expires).contains(&wall)
            || now >= self.expires_at_ms
            || now >= self.flight.deadline_ms
        {
            return Err(Error::Rpc(RpcFailure::PeeringSessionExpired));
        }
        self.trust.check_grant(node, &self.session.grant, wall, now)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
