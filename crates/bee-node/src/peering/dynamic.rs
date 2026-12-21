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

#[cfg(target_os = "linux")]
pub(super) mod rotation;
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

impl Node {
    fn dynamic_local_boot(&self) -> Option<[u8; 16]> {
        #[cfg(target_os = "linux")]
        {
            self.enrollment.as_ref().map(|e| e.autonomy.boot_id())
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub(crate) fn dynamic_link_id(
        &self,
        grant: &MemberGrant,
        trust: &DynamicPeeringTrust,
    ) -> Result<PeerLinkId> {
        let expected = &trust.expected;
        let local_root = trust.declaration.recipient_root;
        let remote_root = trust.declaration.publisher_root;
        let (local_role, remote_role) = dynamic_roles(grant.purpose, expected.purpose)?;
        if grant.publisher != self.trust.network
            || grant.recipient != expected.publisher
            || grant.subject != self.identity.public()
            || expected.recipient != self.trust.network
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        Ok(PeerLinkId {
            pair: NetworkPairId::derive(
                self.trust.network,
                &local_root,
                expected.publisher,
                &remote_root,
            )?,
            local_root,
            remote_root,
            local_network: self.trust.network,
            remote_network: expected.publisher,
            local_node: self.id(),
            remote_node: bee_core::identity::node_id(&expected.subject),
            local_role,
            remote_role,
        })
    }

    /// 注册长期链路。调用方负责核验本地授权的签发资格、撤销状态和上级有效期限。
    pub fn register_dynamic_link(&mut self, config: DynamicLinkConfig) -> Result<PeerContextId> {
        Ok(self.register_dynamic_links(vec![config])?[0])
    }

    /// 全部候选通过校验后再注册，避免配置顺序决定哪条链路先占用路由。
    pub(crate) fn register_dynamic_links(
        &mut self,
        configs: Vec<DynamicLinkConfig>,
    ) -> Result<Vec<PeerContextId>> {
        if configs.is_empty() {
            return Ok(Vec::new());
        }
        let mut contexts = Vec::with_capacity(configs.len());
        let mut links = Vec::with_capacity(configs.len());
        for config in configs {
            let DynamicLinkConfig {
                transit_grants,
                local_declaration,
                local_grant,
                trust,
                endpoints,
                export_prefixes,
                import_prefixes,
            } = config;
            let id = self.dynamic_link_id(&local_grant, &trust)?;
            let context = id.context()?;
            let key = context.bytes();
            if self.peering.peers.contains_key(&key)
                || self.peering.dynamic_links.contains_key(&key)
                || contexts.contains(&context)
            {
                return Err(Error::Rpc(RpcFailure::PeeringContextCollision));
            }
            if transit_grants.len() > 16
                || transit_grants.iter().enumerate().any(|(i, grant)| {
                    transit_grants[..i]
                        .iter()
                        .any(|prior| prior.same_authorization(grant))
                })
            {
                return Err(Error::Invalid("PEERING_BAD_TRANSIT_GRANT"));
            }
            trust.check_approval(self)?;
            trust.check_routes(&export_prefixes, &import_prefixes)?;
            local_grant.encode()?;
            let local_declaration = if let Some(declaration) = local_declaration
                && transit_grants.iter().any(|g| g.node_id() == id.local_node)
            {
                let view = self
                    .access_gate
                    .management_view
                    .as_ref()
                    .ok_or(Error::Governance(
                        bee_core::management::GovernanceError::NotEnabled,
                    ))?;
                declaration.verify_for_network(
                    id.local_network,
                    id.remote_network,
                    view.wall_at(None),
                )?;
                let digest = peering_content_digest(&declaration.encode()?);
                Some((declaration, digest))
            } else {
                None
            };
            contexts.push(context);
            links.push(DynamicLink::new(
                id,
                trust,
                local_grant,
                transit_grants
                    .into_iter()
                    .map(|grant| grant.verify())
                    .collect::<Result<_>>()?,
                local_declaration,
                endpoints,
                Some(PeeringRoute {
                    context,
                    local_gateway: id.local_node,
                    export_prefixes,
                    import_prefixes,
                }),
            ));
        }
        #[cfg(target_os = "linux")]
        self.validate_peering_routes(&[], &links)?;
        self.peering
            .dynamic_links
            .extend(contexts.iter().map(|context| context.bytes()).zip(links));
        Ok(contexts)
    }

    /// `remote_root` 须从可信渠道独立固定；声明内的公钥不提供信任依据。
    /// 观察记录须由调用方在验证声明、处理撤销后持久化。
    pub fn authorize_dynamic_peering(
        &self,
        expected: GrantExpectation,
        remote_root: [u8; 32],
        declaration: ExportDeclaration,
        observations: &PeeringObservationStore,
        wall: u64,
    ) -> Result<DynamicPeeringTrust> {
        if expected.recipient != self.trust.network
            || declaration.issuer != remote_root
            || declaration.publisher_root != remote_root
            || declaration.recipient_root != self.authorized_config()?.root()
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        declaration.verify_for_network(expected.publisher, expected.recipient, wall)?;
        if declaration.direction != expected.purpose
            || declaration.generation != expected.generation
            || declaration.version != expected.version
            || peering_content_digest(&declaration.encode()?) != expected.declaration
            || !declaration.credential_issuers.contains(&expected.issuer)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated));
        }
        let key = PeeringObservationKey {
            publisher: expected.publisher,
            recipient: expected.recipient,
            direction: expected.purpose,
            scope: expected.audience,
        };
        let version = PeeringVersion {
            generation: expected.generation,
            version: expected.version,
        };
        let governance = self.authorized_config()?;
        if observations.highest_seen(key) != Some((version, expected.declaration, false))
            || !observations.permits(key, governance)
        {
            return Err(Error::Rpc(RpcFailure::PeeringApprovalRequired));
        }
        let approval_key = key.digest()?;
        let approval_op = governance
            .peering_approval(&approval_key)
            .ok_or(Error::Rpc(RpcFailure::PeeringApprovalRequired))?
            .op;
        Ok(DynamicPeeringTrust {
            expected,
            declaration: Arc::new(declaration),
            approval_key,
            approval_op,
        })
    }

    /// 向指定网关发送跨网握手首帧。双方使用协议版本 2 和空的附加授权引用。
    /// 调用方负责核验本地授权的签发资格、撤销状态及其上级有效期限。
    /// 单次发起由调用方管理重试和路由。
    pub fn start_dynamic_peering(
        &mut self,
        remote_network: NetworkId,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<DynamicPeeringAttempt> {
        let link = self.dynamic_link_id(&grant, &trust)?;
        if link.remote_network != remote_network
            || link.local_role != Role::Member
            || !(grant.not_before..grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.check_live_approval(self, wall, now)?;
        if !(trust.declaration.not_before..trust.declaration.expires).contains(&wall) {
            return Err(Error::Rpc(RpcFailure::PeeringDelegationExpired));
        }
        let instance = SessionInstance {
            link,
            handshake_id: bee_core::random()?,
            epoch: bee_core::random()?,
        };
        self.peering_handshake_capacity()?;
        self.admission.handshake(now)?;
        let endpoint = self.peering_endpoint(address)?;
        let mut state = DynamicPeeringHandshake::new(
            &self.identity,
            instance,
            bee_wire::control::DYNAMIC_PEERING_VERSION,
            &[],
            true,
            wall,
            self.dynamic_local_boot(),
        )?;
        let payload = Payload::PeeringSignal {
            instance: Box::new(instance.encode()?),
            step: 0,
            cookie: [0; 16],
            noise: state.write()?,
            grant: grant.encode()?,
        };
        let output = self.encode_dynamic(link, &payload, wall)?;
        self.send_dynamic_peering(endpoint, link, &output, now)?;
        Ok(DynamicPeeringAttempt {
            state,
            instance,
            grant,
            trust,
            endpoint,
            flight: DynamicFlight::new(None, output, now),
        })
    }

    /// 校验响应并发送 Admit。后续 READY 交给节点的 UDP 接收路径，确认后才能查询会话。
    pub fn finish_dynamic_peering(
        &mut self,
        attempt: DynamicPeeringAttempt,
        source: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if source != attempt.endpoint.address {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let link = attempt.instance.link;
        let key = link.context()?.bytes();
        if self.peering.peers.contains_key(&key)
            || self
                .peering
                .dynamic_links
                .get(&key)
                .is_some_and(|registered| registered.id != link || registered.attempt.is_some())
        {
            return Err(Error::Rpc(RpcFailure::PeeringContextCollision));
        }
        self.reap_dynamic_peering_sessions(wall, now);
        let result = (|| {
            let frame = SignedFrame::decode(bytes, UDP_MAX)?;
            self.admission.signature(now)?;
            verify_dynamic_control(&frame, link, &attempt.trust, wall)?;
            let payload = Payload::decode_peering(frame.header.message_type, frame.payload)?;
            self.finish_dynamic_noise(attempt, payload, wall, now)
        })();
        result.inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))
    }

    fn finish_dynamic_noise(
        &mut self,
        mut attempt: DynamicPeeringAttempt,
        payload: Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = attempt.instance.link;
        let key = link.context()?.bytes();
        let grant = match (&payload, link.local_role) {
            (Payload::PeeringSignal { step: 1, grant, .. }, Role::Member)
            | (Payload::PeeringAdmit { grant, .. }, Role::Gateway) => MemberGrant::decode(grant)?,
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        if now >= attempt.flight.deadline_ms {
            return Err(Error::Rpc(RpcFailure::PeeringHandshakeTimeout));
        }
        #[cfg(target_os = "linux")]
        if link.local_role == Role::Member
            && let Some(registered) = self.peering.dynamic_links.get(&key)
        {
            attempt.trust = registered.handshake_trust(&grant, wall, now)?.clone();
        }
        attempt
            .state
            .read(&payload, &grant, &attempt.trust.expected, wall)?;
        let admit = if link.local_role == Role::Member {
            Some(Payload::PeeringAdmit {
                instance: Box::new(attempt.instance.encode()?),
                noise: attempt.state.write()?,
                grant: attempt.grant.encode()?,
            })
        } else {
            None
        };
        let session = attempt.state.finish(wall, now)?;
        if link.local_role == Role::Gateway {
            // 仅通过 Noise 认证后才等待最终 READY，仍从首帧起算半开期限。
            attempt.flight.deadline_ms = attempt
                .flight
                .deadline_ms
                .saturating_add(HALF_OPEN_TTL_MS - NOISE_TIMEOUT_MS);
        }
        let mut entry = self.prepare_dynamic_channel(
            attempt.instance,
            session,
            attempt.endpoint,
            &attempt.grant,
            (attempt.trust, attempt.flight),
            (wall, now),
        )?;
        let reply = admit.unwrap_or_else(|| entry.ready(true));
        let output = self.encode_dynamic(link, &reply, wall).and_then(|output| {
            self.send_dynamic_peering(entry.endpoint, link, &output, now)?;
            Ok(output)
        });
        let output = match output {
            Ok(output) => output,
            Err(error) => {
                self.retire_dynamic_channel(&entry, now);
                return Err(error);
            }
        };
        entry.flight.replies.push((Some(payload), output));
        let registered = self.peering.dynamic_links.entry(key).or_insert_with(|| {
            DynamicLink::new(
                link,
                entry.trust.clone(),
                attempt.grant,
                Vec::new(),
                None,
                Vec::new(),
                None,
            )
        });
        registered.next_attempt_ms = now.saturating_add(RETRY_MS);
        registered.attempt = Some(DynamicAttempt::Pending(Box::new(entry)));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn local_peering_grant(
        &self,
        purpose: GrantPurpose,
    ) -> Result<(PeerContextId, &MemberGrant)> {
        let mut matches = self
            .peering
            .dynamic_links
            .values()
            .filter(|link| link.route.is_some() && link.local_grant.purpose == purpose);
        let link = matches
            .next()
            .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?;
        if matches.next().is_some() {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        Ok((link.id.context()?, &link.local_grant))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn replace_local_peering_grant(
        &mut self,
        context: PeerContextId,
        grant: MemberGrant,
    ) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?;
        link.local_grant = grant;
        if link.id.local_role == Role::Member && link.attempt.is_none() {
            link.next_attempt_ms = 0;
        }
        Ok(())
    }

    /// 周期发起握手的便捷入口，至少需要一个可拨号地址。
    pub fn configure_dynamic_peering_initiator(
        &mut self,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        endpoints: Vec<SocketAddr>,
        export_prefixes: Vec<CidrPrefix>,
        import_prefixes: Vec<CidrPrefix>,
    ) -> Result<()> {
        if grant.purpose != GrantPurpose::PublisherToRecipient || endpoints.is_empty() {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        self.register_dynamic_link(DynamicLinkConfig {
            transit_grants: Vec::new(),
            local_declaration: None,
            local_grant: grant,
            trust,
            endpoints,
            export_prefixes,
            import_prefixes,
        })?;
        Ok(())
    }

    /// 配置一个只接收握手的网关。
    pub fn configure_dynamic_peering_receiver(
        &mut self,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        export_prefixes: Vec<CidrPrefix>,
        import_prefixes: Vec<CidrPrefix>,
    ) -> Result<()> {
        if grant.purpose != GrantPurpose::RecipientToPublisher {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        self.register_dynamic_link(DynamicLinkConfig {
            transit_grants: Vec::new(),
            local_declaration: None,
            local_grant: grant,
            trust,
            endpoints: Vec::new(),
            export_prefixes,
            import_prefixes,
        })?;
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn peering_dynamic_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_dynamic_peering_sessions(wall, now);
        // 出站 DATA 和未完成的换钥都不能证明双向可达，旧通道继续独立探测。
        let pending: Vec<_> = self
            .peering
            .dynamic_links
            .iter()
            .filter_map(|(&key, link)| {
                let probe = link.active.as_ref().is_some_and(|entry| {
                    now >= entry.next_probe && (entry.has_backup || now >= entry.keepalive.next)
                });
                let dial = now >= link.next_attempt_ms
                    && (link.attempt.is_some()
                        || link.dial_dns()
                        || (link.active.is_none() && !link.endpoints.is_empty())
                        || link.replace_at_ms().is_some_and(|due| now >= due));
                (probe || dial).then_some((key, probe, dial))
            })
            .collect();
        let mut result = Ok(());
        for (key, probe, dial) in pending {
            if probe {
                result = result.and(self.send_dynamic_keepalive(key, wall, now));
            }
            if dial {
                let tick = self
                    .tick_dynamic_link(key, wall, now)
                    .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error));
                result = result.and(tick);
            }
        }
        result
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn send_dynamic_keepalive(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let entry = self.peering.dynamic_active_mut(&key)?;
        let interval = entry.keepalive_interval();
        entry.next_probe = now.saturating_add(FAILOVER_INTERVAL_MS);
        let sync = now >= entry.keepalive.next;
        if sync {
            entry.keepalive.next = now.saturating_add(KEEPALIVE_INTERVAL_MS);
        }
        let entry = self.peering.dynamic_links[&key]
            .active
            .as_ref()
            .expect("active session");
        if !self.live_dynamic_forwarding(entry, wall, now) {
            return Ok(());
        }
        let endpoint = entry.endpoint;
        let id = entry.instance.link;
        let path = self.peering_key(id.remote_node, endpoint, &entry.session.hop);
        let mtu_blocked = path.zip(entry.remote_ready).is_some_and(|(path, ready)| {
            matches!(
                self.peering_budget(path, ready.budget, now),
                Err(Error::Transport(bee_core::TransportError::MtuTooSmall))
            )
        });
        let payload = Keepalive::probe(entry.instance.handshake_id, mtu_blocked)?;
        self.peering.dynamic_active_mut(&key)?.local_mtu_blocked = mtu_blocked;
        let frame = self.encode_dynamic(id, &payload, wall)?;
        self.send_dynamic_peering(endpoint, id, &frame, now)?;
        self.peering
            .dynamic_active_mut(&key)?
            .keepalive
            .sent(payload, interval);
        #[cfg(target_os = "linux")]
        if sync {
            self.send_transit_updates(key, wall, now)?;
            self.query_transit_revocations(key, wall, now)?;
        }
        Ok(())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn tick_dynamic_link(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        if link.attempt.is_some() {
            return self.flush_dynamic(key, wall, now);
        }
        let id = link.id;
        // 凭据换代优先使用已认证地址。本机换址后仍需从 DNS 重新发现对端。
        let dns = link.dial_dns()
            && (link.rebind_pending || link.replace_at_ms().is_none_or(|due| now < due));
        let address = if dns {
            let address = link.dns_candidates[0];
            link.dns_candidates.rotate_left(1);
            address
        } else if let Some(entry) = &link.active {
            entry.endpoint.address
        } else {
            // 冷启动每次只选一个地址，即使发送失败也按间隔轮换。
            let address = link.endpoints[0];
            link.endpoints.rotate_left(1);
            address
        };
        link.next_attempt_ms = now.saturating_add(PUNCH_INTERVAL_MS);
        if !(link.local_grant.not_before..link.local_grant.expires).contains(&wall)
            || !(link.trust.declaration.not_before..link.trust.declaration.expires).contains(&wall)
        {
            return Ok(());
        }
        if dns && !self.gateway_candidate_available(key, address) {
            return Err(Error::Rpc(RpcFailure::PeeringEndpointCollision));
        }
        let link = &self.peering.dynamic_links[&key];
        if id.local_role == Role::Gateway {
            link.trust.check_live_approval(self, wall, now)?;
            return self.send_dynamic_punch(id, self.peering_endpoint(address)?, now);
        }
        let attempt = self.start_dynamic_peering(
            id.remote_network,
            link.local_grant.clone(),
            link.trust.clone(),
            address,
            wall,
            now,
        )?;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        link.attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
        link.next_attempt_ms = now.saturating_add(RETRY_MS);
        #[cfg(target_os = "linux")]
        crate::service::output::emit_level("info", || {
            crate::service::NodeEvent::PeeringHandshakeStarted {
                context: crate::management_rpc::hex(&SessionScope::Dynamic(id).bytes()),
                remote_network: crate::management_rpc::hex(&id.remote_network),
                remote_gateway: crate::management_rpc::hex(&id.remote_node),
                endpoint: address.to_string(),
            }
        });
        Ok(())
    }

    /// 发往 Bee 对端的单向小数据报，无 STUN 服务器、响应或重传状态。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn send_dynamic_punch(&mut self, link: PeerLinkId, endpoint: Endpoint, now: u64) -> Result<()> {
        let frame = bee_wire::stun::binding_request(&bee_core::random()?);
        self.send_dynamic_peering(endpoint, link, &frame, now)
    }

    /// 重发当前步骤的原始签名帧。接收方的 READY 已随 Admit 处理成功发出。
    fn flush_dynamic(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let id = link.id;
        let attempt = link
            .attempt
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
        let endpoint = match attempt {
            DynamicAttempt::Noise(noise) => {
                noise.trust.check_live_approval(self, wall, now)?;
                if !(noise.grant.not_before..noise.grant.expires).contains(&wall)
                    || !(noise.trust.declaration.not_before..noise.trust.declaration.expires)
                        .contains(&wall)
                {
                    return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
                }
                noise.endpoint
            }
            DynamicAttempt::Pending(entry) if entry.remote_ready.is_some() => {
                return self.activate_dynamic_channel(key, wall, now);
            }
            DynamicAttempt::Pending(entry) => {
                entry.check_pending(self, wall, now)?;
                entry.endpoint
            }
        };
        let output = attempt.flight().output();
        self.peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link")
            .next_attempt_ms = now.saturating_add(RETRY_MS);
        self.send_dynamic_peering(endpoint, id, &output, now)
    }

    /// 登记已收到最终 READY 的接收方会话，容量不足时保留待登记会话。
    pub fn take_dynamic_peering_session(
        &mut self,
        wall: u64,
        now: u64,
    ) -> Result<Option<&DynamicPeeringSession>> {
        self.reap_dynamic_peering_sessions(wall, now);
        let Some((&key, _)) = self.peering.dynamic_links.iter().find(|(_, link)| {
            link.id.local_role == Role::Gateway
                && matches!(&link.attempt, Some(DynamicAttempt::Pending(entry)) if entry.remote_ready.is_some())
        }) else {
            return Ok(None);
        };
        self.activate_dynamic_channel(key, wall, now)
            .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        Ok(Some(
            &self.peering.dynamic_links[&key]
                .active
                .as_ref()
                .expect("activated channel")
                .session,
        ))
    }

    fn activate_dynamic_channel(&mut self, key: [u8; 32], wall: u64, now: u64) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if entry.remote_ready.is_none() {
            return Err(Error::Rpc(RpcFailure::PeeringNotReady));
        }
        entry.check_pending(self, wall, now)?;
        self.dynamic_peering_capacity(link.id)?;
        #[cfg(target_os = "linux")]
        let route = self.dynamic_candidate_route(key)?.cloned();
        // 路由在链路存续期间固定，已发布的路由由 dynamic_candidate_route 再次核对。
        // 必须在双方 READY 成功时仍有重叠；不能从已退役的通道恢复连接状态。
        let renewal = link
            .active
            .as_ref()
            .filter(|old| {
                self.live_dynamic_forwarding(old, wall, now) && entry.continues(old, link)
            })
            .map(|old| {
                let generation = old
                    .generation
                    .checked_add(1)
                    .ok_or(Error::Rpc(RpcFailure::PeeringGenerationExhausted))?;
                Ok::<_, Error>((old.continuity, generation))
            })
            .transpose()?;
        let label = entry.local_label;
        let path = entry.instance.handshake_id;
        #[cfg(target_os = "linux")]
        let previous_fact = link
            .active
            .as_ref()
            .filter(|old| self.live_dynamic_cross_link(old, wall, now))
            .and_then(|old| self.dynamic_cross_link_fact(old));
        if link.id.local_role == Role::Member {
            let (endpoint, id, output) = (entry.endpoint, link.id, entry.flight.output());
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link")
                .next_attempt_ms = now.saturating_add(RETRY_MS);
            self.send_dynamic_peering(endpoint, id, &output, now)?;
        }
        // 最后一个可失败的步骤。只有完成双方 READY 后才开放新 Label。
        self.path_runtime
            .paths
            .labels
            .activate_ms(label, path, 1, now)?;
        #[cfg(target_os = "linux")]
        if let Some(fact) = previous_fact {
            let sent = self.publish_cross_link_down(&fact, wall, now);
            // 策略关闭或回收会改变会话状态；普通发送错误不阻断仍有效的换代。
            self.check_native()?;
            let link = self
                .peering
                .dynamic_links
                .get(&key)
                .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
            let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
                return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
            };
            entry.check_pending(self, wall, now)?;
            if entry.local_label != label
                || entry.instance.handshake_id != path
                || !self
                    .path_runtime
                    .paths
                    .labels
                    .get(label)
                    .is_ok_and(|binding| {
                        binding.state == LabelState::Active
                            && binding.scope == SessionScope::Dynamic(entry.instance.link)
                            && binding.path == path
                            && now < binding.lease_until_ms()
                    })
            {
                return Err(Error::Rpc(RpcFailure::PeeringNotReady));
            }
            if let Err(error) = sent {
                self.record_drop(error);
            }
        }
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringHandshake))?;
        let Some(DynamicAttempt::Pending(mut entry)) = link.attempt.take() else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if let Some((continuity, generation)) = renewal {
            entry.continuity = continuity;
            entry.generation = generation;
        }
        entry.keepalive = Keepalive::new(now);
        entry.next_probe = now.saturating_add(FAILOVER_INTERVAL_MS);
        entry.established_at_ms = now;
        entry.last_active_ms = now;
        let subject = entry.session.grant.subject;
        let displaced = link.retiring.take();
        let mut previous = link.active.replace(*entry);
        #[cfg(target_os = "linux")]
        {
            let id = link.id;
            // 重启可能发生在本地保存和对端确认之间。新会话重新同步本机许可。
            if renewal.is_none() && link.governance.renewal.is_some() {
                for (index, grant) in link.transit_grants.iter().enumerate() {
                    if grant.node_id() == id.local_node {
                        link.governance.transit_pending.insert(index);
                    }
                }
            }
            crate::service::output::emit_level("info", || {
                crate::service::NodeEvent::PeeringHandshakeEstablished {
                    context: crate::management_rpc::hex(&SessionScope::Dynamic(id).bytes()),
                    remote_gateway: crate::management_rpc::hex(&id.remote_node),
                    role: if id.local_role == Role::Member {
                        "initiator"
                    } else {
                        "responder"
                    },
                }
            });
        }
        link.last_rejection = None;
        link.rebind_pending = false;
        if renewal.is_some()
            && let Some(old) = previous.take()
        {
            // Draining 会立即拒收 DATA，因此只在授权连续时保留旧 Label。
            link.retiring = Some(RetiringChannel {
                retire_at_ms: old.expires_at_ms.min(now.saturating_add(HALF_OPEN_TTL_MS)),
                channel: old,
            });
        }
        link.next_attempt_ms = 0;
        self.peering.schedule_initial_mtu_probe(now);
        #[cfg(target_os = "linux")]
        if let Some(fact) = previous_fact {
            self.withdraw_cross_link(&fact);
        }
        if let Some(old) = displaced {
            self.retire_dynamic_channel(&old.channel, now);
        }
        if let Some(old) = previous {
            self.retire_dynamic_channel(&old, now);
        }
        self.trust.add_external(subject, false, true);
        #[cfg(target_os = "linux")]
        {
            if let Some(route) = route {
                self.peering.routes.push(route);
            }
            self.peering.update_failover_probes();
        }
        Ok(())
    }

    /// 校验候选路由时尚未发布会话；提交前再检查一次并发握手安装的前缀。
    #[cfg(target_os = "linux")]
    fn dynamic_candidate_route(&self, key: [u8; 32]) -> Result<Option<&PeeringRoute>> {
        let Some(link) = self.peering.dynamic_links.get(&key) else {
            return Ok(None);
        };
        let Some(route) = &link.route else {
            return Ok(None);
        };
        if let Some(installed) = self
            .peering
            .routes
            .iter()
            .find(|r| r.context == route.context)
        {
            if installed != route {
                return Err(Error::Invalid("BAD_PEERING_ROUTE"));
            }
            self.check_direct_route(route, link, false)?;
            return Ok(None);
        }
        self.validate_peering_routes(&[], std::slice::from_ref(link))?;
        Ok(Some(route))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn withdraw_unavailable_cross_links(&mut self, wall: u64, now: u64) {
        let unavailable: Vec<_> = self
            .peering
            .dynamic_sessions()
            .filter(|entry| !self.live_dynamic_cross_link(entry, wall, now))
            .filter_map(|entry| self.dynamic_cross_link_fact(entry))
            .collect();
        for fact in unavailable {
            self.withdraw_cross_link(&fact);
        }
    }

    /// 清理到期会话。长期链路保留配置，等待下一次握手。
    pub fn reap_dynamic_peering_sessions(&mut self, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        self.withdraw_unavailable_cross_links(wall, now);
        let mut retired = Vec::new();
        let mut unused = Vec::new();
        for (&key, link) in &mut self.peering.dynamic_links {
            if let Some(reason) = link.attempt.as_ref().and_then(|attempt| {
                if now >= attempt.flight().deadline_ms {
                    return Some("PEERING_HANDSHAKE_TIMEOUT");
                }
                match attempt {
                    DynamicAttempt::Noise(a) => (wall
                        >= a.grant.expires.min(a.trust.declaration.expires))
                    .then_some("PEERING_GRANT_EXPIRED"),
                    DynamicAttempt::Pending(entry) => entry
                        .expired(wall, now)
                        .then_some("PEERING_SESSION_EXPIRED"),
                }
            }) {
                #[cfg(target_os = "linux")]
                crate::service::output::emit_level("warn", || {
                    crate::service::NodeEvent::PeeringHandshakeFailed {
                        context: crate::management_rpc::hex(
                            &SessionScope::Dynamic(link.id).bytes(),
                        ),
                        reason: reason.to_owned(),
                    }
                });
                link.last_rejection
                    .get_or_insert_with(|| reason.to_string());
                if let Some(DynamicAttempt::Pending(entry)) = link.attempt.take() {
                    retired.push(*entry);
                }
                link.schedule_retry(now);
            }
            let was_live = link.has_channel();
            if link
                .active
                .as_ref()
                .is_some_and(|entry| entry.expired(wall, now))
            {
                let entry = link.active.take().expect("expired session");
                if now >= entry.keepalive.deadline {
                    link.last_rejection = Some("PEERING_KEEPALIVE_TIMEOUT".to_string());
                    #[cfg(target_os = "linux")]
                    crate::service::output::emit_level("warn", || {
                        crate::service::NodeEvent::PeeringSessionRevoked {
                            context: crate::management_rpc::hex(&key),
                            reason: "PEERING_KEEPALIVE_TIMEOUT",
                            idle_secs: None,
                        }
                    });
                }
                retired.push(entry);
                if link.attempt.is_none() {
                    link.schedule_retry(now);
                }
            }
            if link
                .retiring
                .as_ref()
                .is_some_and(|old| now >= old.retire_at_ms || old.channel.expired(wall, now))
            {
                retired.push(link.retiring.take().expect("retiring session").channel);
            }
            #[cfg(target_os = "linux")]
            link.retire_rotation(wall, now);
            if !link.has_channel() && (was_live || (link.route.is_none() && link.attempt.is_none()))
            {
                unused.push((key, link.id));
            }
        }
        for entry in retired {
            self.retire_dynamic_channel(&entry, now);
        }
        for (key, id) in unused {
            self.release_dynamic_peering_link(key, id);
        }
    }

    fn retire_dynamic_channel(&mut self, entry: &DynamicPeeringEntry, now: u64) {
        let link = entry.instance.link;
        self.retire_peering_epoch(
            SessionScope::Dynamic(link),
            link.remote_node,
            entry.session.data.epoch,
            entry.local_label,
            now,
        );
    }

    pub(super) fn close_dynamic_link(&mut self, link: DynamicLink, now: u64) {
        #[cfg(target_os = "linux")]
        if let Some(fact) = link
            .active
            .as_ref()
            .and_then(|entry| self.dynamic_cross_link_fact(entry))
        {
            self.withdraw_cross_link(&fact);
        }
        for entry in link.channels() {
            self.retire_dynamic_channel(entry, now);
        }
        if let Some(DynamicAttempt::Pending(entry)) = link.attempt {
            self.retire_dynamic_channel(&entry, now);
        }
        self.trust.external.remove(&link.id.remote_node);
    }

    fn dynamic_peering_capacity(&self, link: PeerLinkId) -> Result<()> {
        let key = link.context()?.bytes();
        // 同一条链路的替换握手复用链路名额，但仍单独占用会话和 Label 预算。
        let occupied = self
            .peering
            .dynamic_links
            .iter()
            .filter(|(k, link)| {
                **k != key
                    && (link.has_channel()
                        || matches!(link.attempt, Some(DynamicAttempt::Pending(_))))
            })
            .count();
        if occupied >= DYNAMIC_SESSION_LIMIT {
            return Err(Error::Rpc(RpcFailure::PeeringSessionCapacity));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn live_dynamic_cross_link(&self, entry: &DynamicPeeringEntry, wall: u64, now: u64) -> bool {
        entry.remote_ready.is_some()
            && entry.session.local_boot().is_some()
            && entry.session.peer_boot().is_some()
            && self.dynamic_local_boot() == entry.session.local_boot()
            && !entry.endpoint.tcp
            && !self.transports.tcp_only
            && self.native_io.check_alive().is_ok()
            && self.check_management_available().is_ok()
            && self
                .enrollment
                .as_ref()
                .is_some_and(|enrollment| enrollment.members.get(&self.id(), wall, now).is_ok())
            && self.check_member_lease(self.id(), now, true).is_ok()
            && self.live_dynamic_forwarding(entry, wall, now)
            && entry
                .trust
                .check_grant(self, &entry.session.grant, wall, now)
                .is_ok()
            && self
                .transports
                .udp_local(entry.endpoint.socket)
                .is_ok_and(|local| local.is_ipv6() == entry.endpoint.address.is_ipv6())
            && self
                .native_io
                .transport_policy()
                .check_peer(
                    bee_core::native::Protocol::Udp,
                    entry.instance.link.remote_node,
                    entry.endpoint.address,
                )
                .is_ok()
    }

    #[cfg(target_os = "linux")]
    fn dynamic_cross_link_fact(&self, entry: &DynamicPeeringEntry) -> Option<CrossLinkSession> {
        let local_boot = entry.session.local_boot()?;
        let peer_boot = entry.session.peer_boot()?;
        // pair 已对排序后的完整网络根公钥作域分离哈希；截短值仅标识这一对根，不授予权限。
        let pair = entry.instance.link.pair.bytes();
        let peering: [u8; 16] = pair[..16].try_into().expect("fixed length");
        let proof = entry.session.proof();
        if peering == [0; 16] || proof == [0; 32] {
            return None;
        }
        let deadline = self
            .path_runtime
            .paths
            .labels
            .get(entry.local_label)
            .map_or(entry.expires_at_ms, |binding| {
                entry.expires_at_ms.min(binding.lease_until_ms())
            });
        Some(CrossLinkSession {
            local: entry.instance.link.local_node,
            peer: entry.instance.link.remote_node,
            peer_network: entry.instance.link.remote_network,
            local_boot,
            peer_boot,
            peering,
            transport: entry.endpoint.kind(),
            proof,
            expires: entry.credential_expires,
            deadline,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn cross_link_sessions(&mut self, wall: u64, now: u64) -> Vec<CrossLinkSession> {
        self.reap_dynamic_peering_sessions(wall, now);
        self.peering
            .dynamic_sessions()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .filter_map(|entry| self.dynamic_cross_link_fact(entry))
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_cross_link(
        &mut self,
        session: &CrossLinkSession,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        self.reap_dynamic_peering_sessions(wall, now);
        let entry = self
            .peering
            .dynamic_sessions()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .find(|entry| {
                self.dynamic_cross_link_fact(entry)
                    .is_some_and(|actual| same_cross_link(&actual, session))
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        let budget =
            usize::from(super::FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget))
                .min(UDP_MAX);
        let frame = self.signer.encode_cross_link(
            &self.identity,
            instance.link.context()?.bytes(),
            instance.link.remote_node,
            &bee_wire::control::CrossLink {
                handshake: instance.handshake_id,
                epoch: instance.epoch,
                record: bytes,
            },
            wall,
        )?;
        if frame.len() > budget {
            return Err(Error::Transport(
                bee_core::TransportError::PeeringMtuExceeded,
            ));
        }
        self.send_dynamic_peering(endpoint, instance.link, &frame, now)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn receive_dynamic_cross_link(
        &mut self,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Rpc(RpcFailure::PeeringIngressForbidden));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
        if frame.header.message_type != bee_wire::control::CROSS_LINK_CODE {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        let payload = bee_wire::control::decode_cross_link(frame.payload)?;
        self.reap_dynamic_peering_sessions(wall, now);
        let key = *frame.network;
        // 最终 READY 已验证后，同批记录须先通过来源与签名检查，才能触发激活。
        let pending_ready = self.peering.dynamic_links.get(&key).is_some_and(|link| {
            link.id.local_role == Role::Gateway
                && matches!(&link.attempt, Some(DynamicAttempt::Pending(entry))
                    if entry.remote_ready.is_some()
                        && entry.endpoint == endpoint
                        && entry.instance.handshake_id == payload.handshake
                        && entry.instance.epoch == payload.epoch)
        });
        if pending_ready {
            let link = &self.peering.dynamic_links[&key];
            let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
                unreachable!()
            };
            entry.check_pending(self, wall, now)?;
            let budget =
                usize::from(super::FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget))
                    .min(UDP_MAX);
            if bytes.len() > budget {
                return Err(bee_core::DecodeError::OutOfRange {
                    field: "peering datagram length",
                    actual: bytes.len() as u64,
                }
                .into());
            }
            self.native_io.check_ingress(
                local,
                endpoint.address,
                Some(link.id.remote_node),
                Some(endpoint.kind()),
            )?;
            self.native_io.transport_policy().check_peer(
                bee_core::native::Protocol::Udp,
                link.id.remote_node,
                endpoint.address,
            )?;
            self.admission.signature(now)?;
            verify_dynamic_control(&frame, link.id, &entry.trust, wall)?;
            self.activate_dynamic_channel(key, wall, now)
                .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        }
        let link = self
            .peering
            .dynamic_links
            .get(frame.network)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotConfigured))?;
        let entry = link
            .active
            .as_ref()
            .filter(|entry| self.live_dynamic_cross_link(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
        let budget =
            usize::from(super::FRAME_BUDGET.min(entry.remote_ready.expect("ready").budget))
                .min(UDP_MAX);
        if bytes.len() > budget
            || endpoint != entry.endpoint
            || payload.handshake != entry.instance.handshake_id
            || payload.epoch != entry.instance.epoch
        {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(link.id.remote_node),
            Some(endpoint.kind()),
        )?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.id.remote_node,
            endpoint.address,
        )?;
        if !pending_ready {
            self.admission.signature(now)?;
            verify_dynamic_control(&frame, link.id, &entry.trust, wall)?;
        }
        let session = self
            .dynamic_cross_link_fact(entry)
            .ok_or(Error::Rpc(RpcFailure::PeeringBootUnavailable))?;
        self.receive_cross_link(&session, payload.record, wall, now)
    }

    /// 按网络和节点筛选会话；None 表示不限制该字段。查询前清理到期项。
    pub fn dynamic_peering_sessions(
        &mut self,
        network: Option<NetworkId>,
        node: Option<NodeId>,
        wall: u64,
        now: u64,
    ) -> impl Iterator<Item = &DynamicPeeringEntry> {
        self.reap_dynamic_peering_sessions(wall, now);
        let local = &*self;
        local.peering.dynamic_sessions().filter(move |entry| {
            entry.trust.check_live_approval(local, wall, now).is_ok()
                && network.is_none_or(|id| entry.instance.link.remote_network == id)
                && node.is_none_or(|id| entry.instance.link.remote_node == id)
        })
    }

    /// 更新活跃时间并提供会话的可变访问；仅在成功处理有效流量时调用。
    pub fn dynamic_peering_session_mut(
        &mut self,
        link: PeerLinkId,
        wall: u64,
        now: u64,
    ) -> Option<&mut DynamicPeeringSession> {
        self.reap_dynamic_peering_sessions(wall, now);
        let context = link.context().ok()?;
        let entry = self.peering.dynamic_session(context)?;
        if entry.instance.link != link {
            return None;
        }
        entry.trust.check_live_approval(self, wall, now).ok()?;
        let entry = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())?
            .active
            .as_mut()?;
        entry.last_active_ms = entry.last_active_ms.max(now);
        Some(&mut entry.session)
    }

    /// 显式关闭会话。
    pub fn close_dynamic_peering_session(&mut self, link: PeerLinkId) -> bool {
        let Ok(context) = link.context() else {
            return false;
        };
        let key = context.bytes();
        #[cfg(target_os = "linux")]
        let old_fact = self
            .peering
            .dynamic_links
            .get(&key)
            .filter(|registered| registered.id == link)
            .and_then(|registered| registered.active.as_ref())
            .and_then(|entry| self.dynamic_cross_link_fact(entry));
        let Some(registered) = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .filter(|registered| registered.id == link && registered.has_channel())
        else {
            return false;
        };
        let active = registered.active.take();
        let retiring = registered.retiring.take();
        #[cfg(target_os = "linux")]
        if let Some(fact) = old_fact {
            self.withdraw_cross_link(&fact);
        }
        for entry in active.iter().chain(retiring.iter().map(|old| &old.channel)) {
            self.retire_dynamic_channel(entry, entry.expires_at_ms);
        }
        self.release_dynamic_peering_link(key, link);
        true
    }

    fn release_dynamic_peering_link(&mut self, key: [u8; 32], link: PeerLinkId) {
        if self.peering.dynamic_links[&key].route.is_none()
            && self.peering.dynamic_links[&key].attempt.is_none()
        {
            self.peering.dynamic_links.remove(&key);
        }
        #[cfg(target_os = "linux")]
        if !self.peering.peers.contains_key(&key) {
            self.peering.routes.retain(|route| {
                route.context.bytes() != key || route.local_gateway != link.local_node
            });
            self.peering.update_failover_probes();
        }
        let node = link.remote_node;
        if !self
            .peering
            .dynamic_links
            .values()
            .any(|other| other.id.remote_node == node && other.has_channel())
        {
            self.trust.external.remove(&node);
        }
    }

    fn prepare_dynamic_channel(
        &mut self,
        instance: SessionInstance,
        session: DynamicPeeringSession,
        endpoint: Endpoint,
        local_grant: &MemberGrant,
        (trust, flight): (DynamicPeeringTrust, DynamicFlight),
        (wall, now): (u64, u64),
    ) -> Result<DynamicPeeringEntry> {
        let link = instance.link;
        if self.dynamic_link_id(local_grant, &trust)? != link {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        local_grant.verify_signature_at(wall)?;
        // 本地上级资格、撤销和期限依赖注册调用方履行现有校验契约。
        // Noise read 已核验对端签名和精确预期。续签只影响后续握手。
        let credential_expires = local_grant
            .expires
            .min(session.grant.expires)
            .min(trust.declaration.expires)
            .min(session.certificate_expires());
        let mut entry = DynamicPeeringEntry {
            instance,
            endpoint,
            flight,
            local_label: 0,
            remote_ready: None,
            local_grant: local_grant.clone(),
            continuity: bee_core::random()?,
            generation: 1,
            established_at_ms: now,
            last_active_ms: now,
            keepalive: Keepalive::new(now),
            has_backup: false,
            local_mtu_blocked: false,
            remote_mtu_blocked: false,
            next_probe: now.saturating_add(FAILOVER_INTERVAL_MS),
            not_before: local_grant
                .not_before
                .max(session.grant.not_before)
                .max(trust.declaration.not_before)
                .max(session.certificate_not_before()),
            credential_expires,
            expires_at_ms: now
                .saturating_add(credential_expires.saturating_sub(wall).saturating_mul(1000)),
            trust,
            session,
        };
        entry.check_pending(self, wall, now)?;
        self.dynamic_peering_capacity(link)?;
        if self.session_engine.session_count() + self.peering.sessions() >= self.limits.sessions
            || self.path_runtime.paths.labels.occupied() >= self.limits.labels
        {
            return Err(Error::Rpc(RpcFailure::PeeringSessionResourceLimited));
        }
        #[cfg(target_os = "linux")]
        if let Some(registered) = self.peering.dynamic_links.get(&link.context()?.bytes())
            && let Some(route) = registered.route.as_ref()
        {
            self.check_export_grant(route, registered, local_grant)?;
            self.dynamic_candidate_route(link.context()?.bytes())?;
        }
        self.prepare_dynamic_label(&mut entry, now)?;
        Ok(entry)
    }

    fn prepare_dynamic_label(&mut self, entry: &mut DynamicPeeringEntry, now: u64) -> Result<()> {
        let link = entry.instance.link;
        let path = entry.instance.handshake_id;
        let hop = &entry.session.hop.receive;
        let binding = Binding::pending_scoped(
            SessionScope::Dynamic(link),
            path,
            1,
            link.remote_node,
            Action::Deliver {
                peer: link.remote_node,
                epoch: entry.session.data.epoch,
            },
            IngressMode::HopAuth { epoch: hop.epoch() },
            entry.expires_at_ms,
        );
        let labels = &mut self.path_runtime.paths.labels;
        let label = labels.allocate_from(DYNAMIC_FIRST_LABEL, binding)?;
        if let Err(error) = labels.authenticate(label, Arc::clone(hop)) {
            let _ = labels.revoke_ms(label, now);
            return Err(error);
        }
        entry.local_label = label;
        Ok(())
    }

    pub(super) fn receive_dynamic_peering(
        &mut self,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.peering.dynamic_links.is_empty() {
            return Err(Error::Rpc(RpcFailure::PeeringNotConfigured));
        }
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Rpc(RpcFailure::PeeringIngressForbidden));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
        let key = *frame.network;
        self.reap_dynamic_peering_sessions(wall, now);
        let link = self
            .peering
            .dynamic_links
            .get(&key)
            .ok_or(Error::Rpc(RpcFailure::PeeringNotConfigured))?;
        let id = link.id;
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(id.remote_node),
            Some(endpoint.kind()),
        )?;
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.admission.signature(now)?;
        verify_dynamic_control(&frame, id, &link.trust, wall)?;
        let payload = Payload::decode_peering(frame.header.message_type, frame.payload)?;
        if matches!(payload, Payload::Probe { .. } | Payload::ProbeAck { .. }) {
            let entry = link
                .active
                .as_ref()
                .filter(|entry| {
                    entry.endpoint == endpoint && self.live_dynamic_forwarding(entry, wall, now)
                })
                .ok_or(Error::Rpc(RpcFailure::PeeringNotReady))?;
            self.transport_policy().check_peer(
                bee_core::native::Protocol::Udp,
                id.remote_node,
                endpoint.address,
            )?;
            let path = entry.instance.handshake_id;
            let entry = self.peering.dynamic_active_mut(&key)?;
            if let Some(reply) =
                entry
                    .keepalive
                    .receive(&payload, path, endpoint, frame.sequence, now)?
            {
                // 只有当前通道通过序号检查的新请求才能更新对端发送方向的状态。
                entry.remote_mtu_blocked = matches!(
                    payload,
                    Payload::Probe {
                        mtu_blocked: true,
                        ..
                    }
                );
                let out = self.encode_dynamic(id, &reply, wall)?;
                self.send_dynamic_peering(endpoint, id, &out, now)?;
            }
            return Ok(());
        }
        if let Payload::PeeringReady {
            id: path,
            previous_epoch,
            ..
        } = payload
        {
            if previous_epoch.is_some() {
                return Err(Error::Invalid("BAD_PEERING_READY"));
            }
            if let Some(active) = &link.active
                && active.instance.handshake_id == path
            {
                if endpoint != active.endpoint || !self.live_dynamic_forwarding(active, wall, now) {
                    return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
                }
                RemoteReady::verify(&payload, path, &active.session.data, active.remote_ready)?;
                if id.local_role == Role::Member {
                    let confirm = active.flight.output();
                    return self.send_dynamic_peering(endpoint, id, &confirm, now);
                }
                return Ok(());
            }
            return self.receive_dynamic_ready(key, endpoint, payload, wall, now);
        }
        let encoded = match &payload {
            Payload::PeeringSignal { instance, .. } | Payload::PeeringAdmit { instance, .. } => {
                instance
            }
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        let mut instance = SessionInstance::decode(encoded.as_ref())?;
        let remote = &mut instance.link;
        std::mem::swap(&mut remote.local_network, &mut remote.remote_network);
        std::mem::swap(&mut remote.local_root, &mut remote.remote_root);
        std::mem::swap(&mut remote.local_node, &mut remote.remote_node);
        std::mem::swap(&mut remote.local_role, &mut remote.remote_role);
        if instance.link != id {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if let Some(active) = &link.active
            && active.instance.handshake_id == instance.handshake_id
        {
            if active.endpoint != endpoint || !self.live_dynamic_forwarding(active, wall, now) {
                return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
            }
            let output = active
                .flight
                .reply(&payload)
                .ok_or(Error::Rpc(RpcFailure::PeeringControlReplay))?;
            return self.send_dynamic_peering(endpoint, id, &output, now);
        }
        if link
            .retiring
            .as_ref()
            .is_some_and(|old| old.channel.instance.handshake_id == instance.handshake_id)
        {
            return Err(Error::Rpc(RpcFailure::PeeringControlReplay));
        }
        if let Some(attempt) = &link.attempt {
            let (expected, source) = match attempt {
                DynamicAttempt::Noise(a) => (a.instance, a.endpoint),
                DynamicAttempt::Pending(entry) => (entry.instance, entry.endpoint),
            };
            if expected != instance || source != endpoint {
                return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
            }
            if let Some(output) = attempt.flight().reply(&payload) {
                link.trust.check_live_approval(self, wall, now)?;
                return self.send_dynamic_peering(endpoint, id, &output, now);
            }
        }
        match (&payload, id.local_role) {
            (Payload::PeeringSignal { step: 0, grant, .. }, Role::Gateway) => {
                if link.attempt.is_some() {
                    return Err(Error::Rpc(RpcFailure::PeeringHandshakeBusy));
                }
                let local_grant = link.local_grant.clone();
                if !(local_grant.not_before..local_grant.expires).contains(&wall) {
                    return Err(Error::Rpc(RpcFailure::PeeringGrantExpired));
                }
                let grant = MemberGrant::decode(grant)?;
                #[cfg(target_os = "linux")]
                let trust = link.handshake_trust(&grant, wall, now)?.clone();
                #[cfg(not(target_os = "linux"))]
                let trust = link.trust.clone();
                trust.check_grant(self, &grant, wall, now)?;
                self.peering_handshake_capacity()?;
                self.admission.handshake(now)?;
                let mut state = DynamicPeeringHandshake::new(
                    &self.identity,
                    instance,
                    bee_wire::control::DYNAMIC_PEERING_VERSION,
                    &[],
                    false,
                    wall,
                    self.dynamic_local_boot(),
                )?;
                state.read(&payload, &grant, &trust.expected, wall)?;
                let reply = Payload::PeeringSignal {
                    instance: Box::new(instance.encode()?),
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    grant: local_grant.encode()?,
                };
                let output = self.encode_dynamic(id, &reply, wall)?;
                self.send_dynamic_peering(endpoint, id, &output, now)?;
                let attempt = DynamicPeeringAttempt {
                    grant: local_grant,
                    trust,
                    state,
                    endpoint,
                    instance,
                    flight: DynamicFlight::new(Some(payload), output, now),
                };
                let link = self
                    .peering
                    .dynamic_links
                    .get_mut(&key)
                    .expect("registered link");
                link.attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
                link.next_attempt_ms = now.saturating_add(RETRY_MS);
                Ok(())
            }
            (Payload::PeeringAdmit { .. }, Role::Gateway)
            | (Payload::PeeringSignal { step: 1, .. }, Role::Member) => {
                if !matches!(link.attempt, Some(DynamicAttempt::Noise(_))) {
                    return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
                }
                if id.local_role == Role::Gateway {
                    self.admission.handshake(now)?;
                }
                // 静态地址仍在观察时保留 Noise 状态，让同一握手的重发继续推进。
                #[cfg(target_os = "linux")]
                if link.active.is_none()
                    && let Some(route) = &link.route
                {
                    self.check_direct_route(route, link, false)?;
                }
                let link = self
                    .peering
                    .dynamic_links
                    .get_mut(&key)
                    .expect("registered link");
                let Some(DynamicAttempt::Noise(attempt)) = link.attempt.take() else {
                    unreachable!()
                };
                link.schedule_retry(now);
                self.finish_dynamic_noise(*attempt, payload, wall, now)
            }
            _ => Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        }
    }

    fn receive_dynamic_ready(
        &mut self,
        key: [u8; 32],
        endpoint: Endpoint,
        payload: Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = &self.peering.dynamic_links[&key];
        let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
            return Err(Error::Rpc(RpcFailure::UnknownPeeringHandshake));
        };
        if endpoint != entry.endpoint {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        entry.check_pending(self, wall, now)?;
        let remote = RemoteReady::verify(
            &payload,
            entry.instance.handshake_id,
            &entry.session.data,
            entry.remote_ready,
        )?;
        let initiator = link.id.local_role == Role::Member;
        if entry.remote_ready.is_none() {
            // 与静态跨网会话相同，本地支持分片；最终确认取双方能力的交集。
            let confirm = if initiator {
                Some(self.encode_dynamic(link.id, &entry.ready(remote.fragmentation), wall)?)
            } else {
                None
            };
            let link = self
                .peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link");
            let Some(DynamicAttempt::Pending(entry)) = &mut link.attempt else {
                unreachable!()
            };
            entry
                .session
                .data
                .negotiate_fragmentation(remote.fragmentation)?;
            entry.remote_ready = Some(remote);
            link.next_attempt_ms = now;
            if let Some(output) = confirm {
                entry.flight.replies.push((Some(payload), output));
            }
        }
        if initiator {
            self.flush_dynamic(key, wall, now)?;
        }
        Ok(())
    }

    fn encode_dynamic(
        &mut self,
        link: PeerLinkId,
        payload: &Payload,
        wall: u64,
    ) -> Result<Arc<[u8]>> {
        let mut frame = self.signer.encode_context(
            &self.identity,
            link.context()?.bytes(),
            link.remote_node,
            payload,
            wall,
        )?;
        frame[6] = 1;
        Ok(frame.into())
    }

    fn send_dynamic_peering(
        &mut self,
        endpoint: Endpoint,
        link: PeerLinkId,
        frame: &[u8],
        now: u64,
    ) -> Result<()> {
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(endpoint.address.ip().to_canonical())?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.remote_node,
            endpoint.address,
        )?;
        if !self.output.take(frame.len(), now) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited));
        }
        if self.send_udp_checked(
            endpoint.socket,
            Some(link.remote_node),
            endpoint.address,
            frame,
        )? != frame.len()
        {
            return Err(Error::Transport(bee_core::TransportError::PartialDatagram));
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), frame.len(), true);
        Ok(())
    }

    pub(super) fn dynamic_ingress_channel(
        &self,
        link: PeerLinkId,
        data_epoch: EpochId,
        (wall, now): (u64, u64),
    ) -> Result<(PeerContextId, &DynamicPeeringEntry)> {
        let context = self.peering.ingress_context(&link)?;
        let entry = self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .filter(|registered| registered.id == link)
            .and_then(|registered| {
                let old = registered
                    .retiring
                    .as_ref()
                    .filter(|old| now < old.retire_at_ms)
                    .map(|old| &old.channel);
                registered
                    .active
                    .iter()
                    .chain(old)
                    .find(|entry| entry.session.data.epoch == data_epoch)
            })
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::PeeringWrongOrigin))?;
        Ok((context, entry))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn dynamic_ingress_session(
        &self,
        link: PeerLinkId,
        data_epoch: EpochId,
        clock: (u64, u64),
    ) -> Result<DynamicIngress<'_>> {
        let (context, entry) = self.dynamic_ingress_channel(link, data_epoch, clock)?;
        if self.peering.peers.contains_key(&context.bytes()) {
            return Err(Error::Rpc(RpcFailure::PeeringWrongOrigin));
        }
        Ok(DynamicIngress {
            context,
            grant: &entry.session.grant,
            forwarding: entry.forwarding(),
        })
    }

    pub(super) fn live_dynamic_forwarding(
        &self,
        entry: &DynamicPeeringEntry,
        wall: u64,
        now: u64,
    ) -> bool {
        wall >= entry.not_before
            && !entry.expired(wall, now)
            && entry.trust.check_live_approval(self, wall, now).is_ok()
            && self
                .path_runtime
                .paths
                .labels
                .get(entry.local_label)
                .is_ok_and(|binding| {
                    binding.state == LabelState::Active
                        && binding.scope == SessionScope::Dynamic(entry.instance.link)
                        && binding.path == entry.instance.handshake_id
                        && now < binding.lease_until_ms()
                })
    }

    pub(crate) fn send_dynamic_peering_relay(
        &mut self,
        context: PeerContextId,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        let entry = self
            .peering
            .dynamic_session(context)
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
        let remote = entry.remote_ready.expect("active peering ready");
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        let key = self
            .peering_key(instance.link.remote_node, endpoint, &entry.session.hop)
            .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
        let budget = self.peering_budget(key, remote.budget, now)?;
        let mut frames = entry.session.data.encrypt_relay_frame(
            frame,
            remote.label,
            budget,
            true,
            now / 1000,
        )?;
        let hop = &entry.session.hop.send;
        for frame in &mut frames {
            frame.extend(hop.tag(instance.handshake_id, 1, frame)?);
        }
        let mut tx_frames = 0;
        let mut tx_bytes = 0;
        let sent: Result<()> = frames.into_iter().try_for_each(|frame| {
            self.send_peering_frame(
                key,
                crate::native_io::UdpPayload::AuthenticatedData(&frame),
                now,
            )?;
            tx_frames += 1;
            tx_bytes += frame.len() as u64;
            self.stats.wire_sent_data += 1;
            Ok(())
        });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("active link");
        link.traffic.tx_frames += tx_frames;
        link.traffic.tx_bytes += tx_bytes;
        sent?;
        // 外层 DATA 按分片计；完整中继信封只记一次，不属于跨网 IP 包。
        link.traffic.relay_tx_frames += 1;
        link.traffic.relay_tx_bytes += frame.len() as u64;
        self.stats.sent_data += 1;
        let entry = link.active.as_mut().expect("active session");
        entry.last_active_ms = entry.last_active_ms.max(now);
        Ok(())
    }

    pub(super) fn send_dynamic_peering_ip(
        &mut self,
        context: PeerContextId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        let entry = self
            .peering
            .dynamic_session(context)
            .filter(|entry| self.live_dynamic_forwarding(entry, wall, now))
            .ok_or(Error::Rpc(RpcFailure::UnknownPeeringContext))?;
        let remote = entry.remote_ready.expect("active peering ready");
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        if self.transports.tcp_only || endpoint.tcp {
            return Err(Error::Rpc(RpcFailure::PeeringOutputUnavailable));
        }
        if !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Rpc(RpcFailure::PeeringOutputInvalidTarget));
        }
        let key = self
            .peering_key(instance.link.remote_node, endpoint, &entry.session.hop)
            .ok_or(Error::Rpc(RpcFailure::PeeringOutputUnavailable))?;
        let mut frames = entry.session.data.encrypt_packet(
            packet,
            remote.label,
            1,
            self.peering_budget(key, remote.budget, now)?,
            true,
            now / 1000,
        )?;
        let hop = &entry.session.hop.send;
        for frame in &mut frames {
            frame.extend(hop.tag(instance.handshake_id, 1, frame)?);
        }
        let frame_count = frames.len();
        let mut tx_frames = 0;
        let mut tx_bytes = 0;
        let sent: Result<()> = frames.into_iter().try_for_each(|frame| {
            self.send_peering_frame(
                key,
                crate::native_io::UdpPayload::AuthenticatedData(&frame),
                now,
            )?;
            tx_frames += 1;
            tx_bytes += frame.len() as u64;
            self.stats.wire_sent_data += 1;
            Ok(())
        });
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("active link");
        // 后续分片失败时，已发出的 DATA 仍计入链路流量。
        link.traffic.tx_frames += tx_frames;
        link.traffic.tx_bytes += tx_bytes;
        sent?;
        link.traffic.sent_packet(frame_count);
        self.stats.sent_data += 1;
        let entry = link.active.as_mut().expect("active session");
        entry.last_active_ms = entry.last_active_ms.max(now);
        Ok(())
    }

    pub(super) fn dynamic_peering_data(
        &mut self,
        link: PeerLinkId,
        label: u16,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let context = self.peering.ingress_context(&link)?;
        let key = context.bytes();
        // 一批 UDP 可能依次包含最终 READY 和首个 DATA，定时调度在整批读完后才运行。
        if link.local_role == Role::Gateway
            && let Some(DynamicAttempt::Pending(entry)) = self
                .peering
                .dynamic_links
                .get(&key)
                .and_then(|registered| registered.attempt.as_ref())
            && entry.remote_ready.is_some()
            && entry.local_label == label
            && entry.endpoint == endpoint
        {
            self.activate_dynamic_channel(key, wall, now)
                .inspect_err(|error| self.peering.record_dynamic_rejection(&key, error))?;
        }
        // 分流前已经按双时钟回收；只使用帧中 Label 对应的这一代密钥和地址。
        let entry = self
            .peering
            .dynamic_links
            .get(&key)
            .filter(|registered| registered.id == link)
            .and_then(|registered| {
                registered
                    .channels()
                    .find(|entry| entry.local_label == label)
            })
            .ok_or(Error::Rpc(RpcFailure::PeeringSessionExpired))?;
        entry.trust.check_live_approval(self, wall, now)?;
        if entry.endpoint != endpoint
            || endpoint.tcp
            || self.transports.tcp_only
            || entry.expired(wall, now)
        {
            return Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated));
        }
        if bytes.len() > bee_wire::DATA_FRAME_MAX {
            return Err(bee_core::DecodeError::OutOfRange {
                field: "peering datagram length",
                actual: bytes.len() as u64,
            }
            .into());
        }
        if self.inbox.len() + self.peering.inbox.len() >= self.limits.inbox {
            return Err(Error::Transport(bee_core::TransportError::InboxLimited));
        }
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(link.remote_node),
            Some(endpoint.kind()),
        )?;
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.remote_node,
            endpoint.address,
        )?;
        let scope = SessionScope::Dynamic(link);
        let (source, epoch, len) = self.path_runtime.paths.labels.receive_scoped(
            scope,
            link.remote_node,
            entry.local_label,
            bytes,
            now,
        )?;
        if epoch != entry.session.data.epoch {
            return Err(Error::Rpc(RpcFailure::PeeringEpochMismatch));
        }
        let registered = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("checked link");
        registered.traffic.rx_frames += 1;
        registered.traffic.rx_bytes += bytes.len() as u64;
        let entry = registered
            .active
            .iter_mut()
            .chain(registered.retiring.iter_mut().map(|old| &mut old.channel))
            .find(|entry| entry.local_label == label)
            .expect("checked channel");
        let payload = entry.session.data.decrypt_e2e(&bytes[..len])?;
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::TransitQuery(query) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_query(key, label, query, wall, now);
        }
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::TransitWithdrawal(withdrawal) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_withdrawal(key, label, withdrawal, wall, now);
        }
        #[cfg(target_os = "linux")]
        if let bee_core::session::E2ePayload::Transit(grant) = payload {
            self.admission.signature(now)?;
            self.telemetry.rx(endpoint.kind(), bytes.len());
            return self.receive_transit_update(key, label, *grant, wall, now);
        }
        let Some(peer_payload) = registered.traffic.receive_packet(
            &mut self.reassembler,
            scope,
            source,
            epoch,
            payload,
            now,
        )?
        else {
            return Ok(());
        };
        entry.last_active_ms = entry.last_active_ms.max(now);
        match peer_payload {
            super::PeerPayload::Packet(packet) => {
                self.peering.last_ingress_context = Some((link, context));
                self.telemetry.rx(endpoint.kind(), bytes.len());
                self.peering.inbox.push_back(Received {
                    scope,
                    socket: endpoint.socket,
                    ingress: source,
                    peer: source,
                    epoch,
                    packet,
                });
                self.stats.delivered += 1;
                Ok(())
            }
            super::PeerPayload::Relay(raw) => {
                registered.traffic.relay_rx_frames += 1;
                registered.traffic.relay_rx_bytes += raw.len() as u64;
                self.telemetry.rx(endpoint.kind(), bytes.len());
                self.receive_relay_frame(link, key, endpoint.socket, raw, wall, now)
            }
        }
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
mod tests {
    use super::super::Peer;
    use super::super::tests::{WALL, observation_key, packet, setup_with_roots};
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{identity::Identity, peering::AddressScope};
    use bee_wire::{FrameKind, classify};
    use std::path::Path;

    fn dynamic_grant(
        subject: &Identity,
        issuer: &Identity,
        declaration: &ExportDeclaration,
    ) -> MemberGrant {
        MemberGrant {
            publisher: declaration.publisher,
            recipient: declaration.recipient,
            audience: [3; 32],
            declaration: peering_content_digest(&declaration.encode().unwrap()),
            subject: subject.public(),
            issuer: issuer.public(),
            generation: 1,
            version: 1,
            ticket_revision: 1,
            sequence: 1,
            not_before: WALL - 1,
            expires: WALL + 200,
            purpose: declaration.direction,
            addresses: vec![bee_core::peering::GrantAddress {
                address: [10, declaration.publisher[0], 0, 1].into(),
                generation: 1,
                expires: WALL + 200,
            }],
            signature: [0; 64],
        }
        .sign(issuer)
        .unwrap()
    }

    fn dynamic_expectation(grant: &MemberGrant) -> GrantExpectation {
        GrantExpectation {
            publisher: grant.publisher,
            recipient: grant.recipient,
            audience: grant.audience,
            declaration: grant.declaration,
            subject: grant.subject,
            issuer: grant.issuer,
            generation: grant.generation,
            version: grant.version,
            purpose: grant.purpose,
        }
    }

    fn declaration(
        root: &Identity,
        other_root: &Identity,
        issuer: &Identity,
        direction: GrantPurpose,
        expires: u64,
    ) -> ExportDeclaration {
        let (publisher, recipient) = match direction {
            GrantPurpose::PublisherToRecipient => ([1; 6], [2; 6]),
            GrantPurpose::RecipientToPublisher => ([2; 6], [1; 6]),
        };
        let (publisher_root, recipient_root) = (root.public(), other_root.public());
        let prefix = CidrPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap();
        ExportDeclaration {
            publisher,
            publisher_root,
            recipient,
            recipient_root,
            direction,
            version: 1,
            generation: 1,
            issuer: root.public(),
            not_before: WALL - 10,
            expires,
            gateways: vec![],
            scope: AddressScope {
                sources: vec![prefix],
                destinations: vec![prefix],
            },
            credential_issuers: vec![issuer.public()],
            signature: [0; 64],
        }
        .sign(root)
        .unwrap()
    }

    fn observed(node: &Node, declaration: &ExportDeclaration) -> PeeringObservationStore {
        let mut store = PeeringObservationStore::new();
        store
            .observe(
                observation_key(declaration),
                PeeringVersion {
                    generation: declaration.generation,
                    version: declaration.version,
                },
                peering_content_digest(&declaration.encode().unwrap()),
                node.authorized_config().unwrap(),
            )
            .unwrap();
        store
    }

    struct DynamicSide {
        static_peer: Peer,
        node: Node,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
    }

    fn dynamic_pair(dir: &Path, expires: u64) -> (DynamicSide, DynamicSide, Identity) {
        let issuer = Identity::generate().unwrap();
        let a_root = Identity::generate().unwrap();
        let b_root = Identity::generate().unwrap();
        let a_pin = a_root.public();
        let b_pin = b_root.public();
        let local = declaration(
            &a_root,
            &b_root,
            &issuer,
            GrantPurpose::PublisherToRecipient,
            expires,
        );
        let remote = declaration(
            &b_root,
            &a_root,
            &issuer,
            GrantPurpose::RecipientToPublisher,
            expires,
        );
        let ([mut a, mut b], _, _, _) =
            setup_with_roots(dir, a_root, b_root, Some([&local, &remote]));
        let a_grant = dynamic_grant(&a.identity, &issuer, &local);
        let b_grant = dynamic_grant(&b.identity, &issuer, &remote);
        let a_observed = observed(&a, &remote);
        let b_observed = observed(&b, &local);
        let a_trust = a
            .authorize_dynamic_peering(
                dynamic_expectation(&b_grant),
                b_pin,
                remote,
                &a_observed,
                WALL,
            )
            .unwrap();
        let b_trust = b
            .authorize_dynamic_peering(
                dynamic_expectation(&a_grant),
                a_pin,
                local,
                &b_observed,
                WALL,
            )
            .unwrap();
        (
            DynamicSide {
                static_peer: a.peering.peers.pop_first().unwrap().1,
                node: a,
                grant: a_grant,
                trust: a_trust,
            },
            DynamicSide {
                static_peer: b.peering.peers.pop_first().unwrap().1,
                node: b,
                grant: b_grant,
                trust: b_trust,
            },
            issuer,
        )
    }

    #[test]
    fn peering_dynamic_rejects_valid_signature_without_delegation() {
        let dir = TempDir::new("bee-undelegated");
        let root = Identity::generate().unwrap();
        let authorized = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let local = declaration(
            &root,
            &other,
            &authorized,
            GrantPurpose::PublisherToRecipient,
            WALL + 60,
        );
        let remote = declaration(
            &other,
            &root,
            &authorized,
            GrantPurpose::RecipientToPublisher,
            WALL + 60,
        );
        let pin = root.public();
        let ([a, b], _, _, _) = setup_with_roots(dir.path(), root, other, Some([&local, &remote]));
        let mut store = observed(&b, &local);
        let grant = dynamic_grant(&a.identity, &Identity::generate().unwrap(), &local);
        let expected = dynamic_expectation(&grant);
        bee_core::peering::verify_for_network(&grant, &expected, WALL).unwrap();
        assert!(matches!(
            b.authorize_dynamic_peering(expected, pin, local.clone(), &store, WALL),
            Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))
        ));
        let delegated = dynamic_grant(&a.identity, &authorized, &local);
        let expected = dynamic_expectation(&delegated);
        assert!(matches!(
            b.authorize_dynamic_peering(expected, authorized.public(), local.clone(), &store, WALL),
            Err(Error::Rpc(RpcFailure::PeeringIssuerNotDelegated))
        ));
        store
            .deny(observation_key(&local), b.authorized_config().unwrap())
            .unwrap();
        assert!(matches!(
            b.authorize_dynamic_peering(expected, pin, local.clone(), &store, WALL),
            Err(Error::Rpc(RpcFailure::PeeringApprovalRequired))
        ));
        let mut bad = local;
        bad.signature[0] ^= 1;
        assert!(matches!(
            b.authorize_dynamic_peering(expected, pin, bad, &store, WALL),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
    }

    #[test]
    fn peering_dynamic_delegated_issuer_bounds_both_sessions() {
        let dir = TempDir::new("bee-delegated");
        let (mut a, mut b, _) = registered_until(dir.path(), WALL + 12);
        for node in [&mut a, &mut b] {
            let entry = node
                .dynamic_peering_sessions(None, None, WALL, 1)
                .next()
                .unwrap();
            assert_eq!(entry.session.grant.expires, WALL + 200);
            assert_eq!(entry.credential_expires, WALL + 12);
            assert_eq!(entry.expires_at_ms, 12_001);
            assert_eq!(
                node.dynamic_peering_sessions(None, None, WALL - 1, 12_001)
                    .count(),
                0
            );
        }
    }

    #[test]
    fn peering_dynamic_initiator_sends_and_completes_handshake() {
        let dir = TempDir::new("bee-dynamic-peering");
        let (left, right, _) = dynamic_pair(dir.path(), WALL + 300);
        let (mut a, mut b) = (left.node, right.node);
        let (local_grant, remote_grant) = (left.grant, right.grant);
        let context = PeerContextId::derive(([1; 6], a.id()), ([2; 6], b.id())).unwrap();
        let b_address = b.addresses().unwrap()[0];
        let attempt = a
            .start_dynamic_peering([2; 6], local_grant.clone(), left.trust, b_address, WALL, 0)
            .unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        assert_eq!(source, a.addresses().unwrap()[0]);
        let frame = SignedFrame::decode(&buffer[..n], UDP_MAX).unwrap();
        bee_core::identity::verify_signature(
            frame.origin_public,
            &frame.signature_input(),
            frame.signature,
        )
        .unwrap();
        let first = Payload::decode_peering(frame.header.message_type, frame.payload).unwrap();
        let (instance, grant) = match &first {
            Payload::PeeringSignal {
                instance,
                step: 0,
                grant,
                ..
            } => (
                SessionInstance::decode(instance.as_ref()).unwrap(),
                MemberGrant::decode(grant).unwrap(),
            ),
            _ => panic!("预期收到发起帧"),
        };
        assert_eq!(instance.link.local_role, Role::Member);
        assert_eq!(instance.link.remote_role, Role::Gateway);
        assert_eq!(grant, local_grant);
        assert_ne!(instance.handshake_id, [0; 16]);
        let mut remote_instance = instance;
        std::mem::swap(
            &mut remote_instance.link.local_network,
            &mut remote_instance.link.remote_network,
        );
        std::mem::swap(
            &mut remote_instance.link.local_root,
            &mut remote_instance.link.remote_root,
        );
        std::mem::swap(
            &mut remote_instance.link.local_node,
            &mut remote_instance.link.remote_node,
        );
        std::mem::swap(
            &mut remote_instance.link.local_role,
            &mut remote_instance.link.remote_role,
        );
        let mut responder = DynamicPeeringHandshake::new(
            &b.identity,
            remote_instance,
            bee_wire::control::DYNAMIC_PEERING_VERSION,
            &[],
            false,
            WALL,
            b.dynamic_local_boot(),
        )
        .unwrap();
        responder
            .read(
                &first,
                &local_grant,
                &dynamic_expectation(&local_grant),
                WALL,
            )
            .unwrap();
        let response = Payload::PeeringSignal {
            instance: Box::new(remote_instance.encode().unwrap()),
            step: 1,
            cookie: [0; 16],
            noise: responder.write().unwrap(),
            grant: remote_grant.encode().unwrap(),
        };
        let mut response = b
            .signer
            .encode_context(&b.identity, context.bytes(), a.id(), &response, WALL)
            .unwrap();
        response[6] = 1;
        a.finish_dynamic_peering(attempt, b_address, &response, WALL, 1)
            .unwrap();
        let (n, _) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        let frame = SignedFrame::decode(&buffer[..n], UDP_MAX).unwrap();
        let admit = Payload::decode_peering(frame.header.message_type, frame.payload).unwrap();
        responder
            .read(
                &admit,
                &local_grant,
                &dynamic_expectation(&local_grant),
                WALL,
            )
            .unwrap();
        let other = responder.finish(WALL, 1).unwrap();
        let ready = peering_ready(instance.handshake_id, &other.data, 0x8005, true, None);
        let mut bytes = b
            .encode_dynamic(remote_instance.link, &ready, WALL)
            .unwrap()
            .to_vec();
        a.datagram_at(0, b_address, &mut bytes, WALL, 1, true)
            .unwrap();
        let session = &a.peering.dynamic_session(context).unwrap().session;
        assert_eq!(session.data.hash, other.data.hash);
        assert_eq!(session.hop.hash, other.hop.hash);
    }

    fn prefixes() -> Vec<CidrPrefix> {
        vec![CidrPrefix::new([10, 1, 0, 1].into(), 32).unwrap()]
    }

    fn import_prefixes() -> Vec<CidrPrefix> {
        vec![CidrPrefix::new([10, 2, 0, 1].into(), 32).unwrap()]
    }

    fn peering_dynamic_fixture(
        dir: &Path,
    ) -> (Node, Node, MemberGrant, DynamicPeeringTrust, Identity) {
        let (a, b, grant, trust, issuer, _) = fixture_until(dir, WALL + 300);
        (a, b, grant, trust, issuer)
    }

    fn fixture_until(
        dir: &Path,
        expires: u64,
    ) -> (
        Node,
        Node,
        MemberGrant,
        DynamicPeeringTrust,
        Identity,
        [Peer; 2],
    ) {
        let (left, mut right, issuer) = dynamic_pair(dir, expires);
        right
            .node
            .configure_dynamic_peering_receiver(
                right.grant,
                right.trust,
                import_prefixes(),
                prefixes(),
            )
            .unwrap();
        // 该地址未在接收方的既有 PeeringTrust 地址表中登记。
        right.node.peering.endpoints.clear();
        (
            left.node,
            right.node,
            left.grant,
            left.trust,
            issuer,
            [left.static_peer, right.static_peer],
        )
    }

    fn datagram(node: &Node) -> (SocketAddr, Vec<u8>) {
        let mut buf = [0; UDP_MAX];
        let (n, source) = node.transports.sockets[0].recv_from(&mut buf).unwrap();
        (source, buf[..n].to_vec())
    }

    fn deliver(node: &mut Node, now: u64) -> Vec<u8> {
        let (source, mut bytes) = datagram(node);
        node.datagram_at(0, source, &mut bytes, WALL, now, true)
            .unwrap();
        bytes
    }

    fn exchange_ready(a: &mut Node, b: &mut Node, now: u64) {
        deliver(a, now);
        deliver(b, now);
    }

    fn only_link(node: &Node) -> &DynamicLink {
        assert_eq!(node.peering.dynamic_links.len(), 1);
        node.peering.dynamic_links.values().next().unwrap()
    }

    fn only_link_mut(node: &mut Node) -> &mut DynamicLink {
        assert_eq!(node.peering.dynamic_links.len(), 1);
        node.peering.dynamic_links.values_mut().next().unwrap()
    }

    fn rekey_session(node: &mut Node, old: PeerLinkId, id: PeerLinkId) {
        let mut link = node
            .peering
            .dynamic_links
            .remove(&old.context().unwrap().bytes())
            .unwrap();
        link.id = id;
        let entry = link.active.as_mut().unwrap();
        entry.instance.link = id;
        entry.session.link = id;
        node.peering
            .dynamic_links
            .insert(id.context().unwrap().bytes(), link);
    }

    fn peering_dynamic_first(
        a: &mut Node,
        b: &Node,
        local: MemberGrant,
        remote: &DynamicPeeringTrust,
    ) -> (DynamicPeeringAttempt, Vec<u8>, SocketAddr) {
        let attempt = a
            .start_dynamic_peering(
                [2; 6],
                local,
                remote.clone(),
                b.addresses().unwrap()[0],
                WALL,
                0,
            )
            .unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        (attempt, buffer[..n].to_vec(), source)
    }

    fn link_config(side: &DynamicSide, endpoints: Vec<SocketAddr>) -> DynamicLinkConfig {
        DynamicLinkConfig {
            transit_grants: Vec::new(),
            local_declaration: None,
            local_grant: side.grant.clone(),
            trust: side.trust.clone(),
            endpoints,
            export_prefixes: vec![CidrPrefix::new(side.grant.addresses[0].address, 32).unwrap()],
            import_prefixes: if side.grant.purpose == GrantPurpose::PublisherToRecipient {
                import_prefixes()
            } else {
                prefixes()
            },
        }
    }

    #[test]
    fn registration_rejects_static_and_dynamic_context_collisions() {
        let dir = TempDir::new("bee-dynamic-collision");
        let (mut a, mut b, _) = dynamic_pair(dir.path(), WALL + 300);
        let config = link_config(&a, vec![]);
        let key = a.static_peer.config.trust.context().bytes();
        a.node.peering.peers.insert(key, a.static_peer);
        assert!(matches!(
            a.node.register_dynamic_link(config),
            Err(Error::Rpc(RpcFailure::PeeringContextCollision))
        ));
        b.node
            .register_dynamic_link(link_config(&b, vec![]))
            .unwrap();
        assert!(matches!(
            b.node.register_dynamic_link(link_config(&b, vec![])),
            Err(Error::Rpc(RpcFailure::PeeringContextCollision))
        ));
        assert_eq!(b.node.peering.dynamic_links.len(), 1);
    }

    #[test]
    fn registration_checks_all_direct_routes_before_installing_any_link() {
        let dir = TempDir::new("bee-direct-routes");
        let (mut a, _, issuer) = dynamic_pair(dir.path(), WALL + 300);
        let other = Identity::generate().unwrap().public();
        let second = CidrPrefix::new([10, 2, 0, 2].into(), 32).unwrap();
        for (exports, imports, endpoint, expected) in [
            (
                prefixes(),
                import_prefixes(),
                None,
                "BAD_PEERING_ROUTE_PREFIX",
            ),
            (prefixes(), prefixes(), None, "BAD_PEERING_ROUTE_PREFIX"),
            (
                [prefixes(), prefixes()].concat(),
                vec![second],
                None,
                "BAD_PEERING_ROUTE_PREFIX",
            ),
            (
                prefixes(),
                vec![second, second],
                None,
                "BAD_PEERING_ROUTE_PREFIX",
            ),
            (
                prefixes(),
                vec![second],
                Some("10.2.0.1:10000"),
                "PEERING_UNDERLAY_PREFIX_CONFLICT",
            ),
        ] {
            let first = link_config(&a, vec![]);
            let mut next = link_config(
                &a,
                endpoint.map(|ip| ip.parse().unwrap()).into_iter().collect(),
            );
            next.trust.expected.subject = other;
            next.export_prefixes = exports;
            next.import_prefixes = imports;
            let result = a.node.register_dynamic_links(vec![first, next]);
            match expected {
                "PEERING_UNDERLAY_PREFIX_CONFLICT" => assert!(matches!(
                    result,
                    Err(Error::Rpc(RpcFailure::PeeringUnderlayPrefixConflict))
                )),
                code => assert!(matches!(result, Err(Error::Invalid(reason)) if reason == code)),
            }
            assert!(a.node.peering.dynamic_links.is_empty());
        }
        let mut wrong = link_config(&a, vec![]);
        wrong.local_grant.addresses[0].address = [10, 1, 0, 2].into();
        wrong.local_grant = wrong.local_grant.sign(&issuer).unwrap();
        wrong.export_prefixes = vec![CidrPrefix::new([10, 1, 0, 2].into(), 32).unwrap()];
        assert!(matches!(
            a.node.register_dynamic_link(wrong),
            Err(Error::Rpc(RpcFailure::PeeringExportNotLocal))
        ));
        let first = link_config(&a, vec![]);
        let mut next = link_config(&a, vec![]);
        next.trust.expected.subject = other;
        next.import_prefixes = vec![second];
        assert_eq!(
            a.node
                .register_dynamic_links(vec![first, next])
                .unwrap()
                .len(),
            2
        );
        assert!(a.node.peering_routes().is_empty());
        // 两条直连共用本机地址，各自的备用路由也应能同时安装。
        let gateway = [43; 32];
        let backups: Vec<_> = a
            .node
            .configured_dynamic_routes()
            .map(|(link, direct)| PeeringRoute {
                context: PeerContextId::derive(
                    (link.local_network, gateway),
                    (link.remote_network, link.remote_node),
                )
                .unwrap(),
                local_gateway: gateway,
                ..direct.clone()
            })
            .collect();
        for route in backups {
            a.node.add_peering_route(route).unwrap();
        }
        assert_eq!(a.node.peering_routes().len(), 2);
    }

    #[test]
    fn static_reservation_can_register_during_ipam_observation_but_cannot_publish() {
        let dir = TempDir::new("bee-direct-ipam");
        let (mut side, mut peer, _) = dynamic_pair(dir.path(), WALL + 300);
        let owner = side.node.id();
        let view = side.node.access_gate.management_view.as_mut().unwrap();
        let stored = view.addresses.encode_store().unwrap();
        view.addresses = Arc::new(
            bee_core::ipam::State::decode_store(
                &stored,
                &view.state,
                owner,
                view.addresses.realm(),
                WALL,
                0,
            )
            .unwrap(),
        );
        assert_eq!(
            view.addresses.entries()[0].phase,
            bee_core::ipam::Phase::Tentative
        );
        let context = side
            .node
            .register_dynamic_link(link_config(&side, peer.node.addresses().unwrap()))
            .unwrap();
        assert!(matches!(
            side.node.dynamic_candidate_route(context.bytes()),
            Err(Error::Rpc(RpcFailure::PeeringExportNotLocal))
        ));
        peer.node
            .register_dynamic_link(link_config(&peer, vec![]))
            .unwrap();
        side.node.peering_dynamic_tick(WALL, 0).unwrap();
        deliver(&mut peer.node, 0);
        let (source, mut reply) = datagram(&side.node);
        assert!(matches!(
            side.node.datagram_at(0, source, &mut reply, WALL, 1, true),
            Err(Error::Rpc(RpcFailure::PeeringExportNotLocal))
        ));
        assert!(only_link(&side.node).attempt.is_some());
        assert!(side.node.peering_routes().is_empty());
        let view = side.node.access_gate.management_view.as_mut().unwrap();
        Arc::make_mut(&mut view.addresses)
            .tick(&view.state, WALL, bee_core::ipam::OBSERVE_MS)
            .unwrap();
        assert!(
            side.node
                .dynamic_candidate_route(context.bytes())
                .unwrap()
                .is_some()
        );
        // 地址确认后，接收方重发的同一握手回复应能完成原会话。
        let now = bee_core::ipam::OBSERVE_MS;
        peer.node.peering_dynamic_tick(WALL, now).unwrap();
        deliver(&mut side.node, now);
        deliver(&mut peer.node, now);
        finish_handshake(&mut side.node, &mut peer.node, now + 1);
        assert!(side.node.peering.dynamic_session(context).is_some());
    }

    #[test]
    fn registration_rejects_equal_grant_purposes() {
        let dir = TempDir::new("bee-dynamic-purpose");
        let (a, b, _) = dynamic_pair(dir.path(), WALL + 300);
        for mut side in [a, b] {
            let mut config = link_config(&side, vec![]);
            config.local_grant.purpose = config.trust.expected.purpose;
            assert!(matches!(
                side.node.register_dynamic_link(config),
                Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                    field: "peering roles",
                    ..
                }))
            ));
            assert!(side.node.peering.dynamic_links.is_empty());
        }
    }

    #[test]
    fn multiple_links_keep_independent_roles_attempts_and_sessions() {
        let dir = TempDir::new("bee-dynamic-multiple");
        let (mut a, mut b, _) = dynamic_pair(dir.path(), WALL + 300);
        let mut dormant = link_config(&a, vec![]);
        dormant.trust.expected.subject = Identity::generate().unwrap().public();
        dormant.import_prefixes = vec![CidrPrefix::new([10, 2, 0, 2].into(), 32).unwrap()];
        let dormant = a.node.register_dynamic_link(dormant).unwrap();
        let context = a
            .node
            .register_dynamic_link(link_config(&a, b.node.addresses().unwrap()))
            .unwrap();
        assert_eq!(
            b.node
                .register_dynamic_link(link_config(&b, a.node.addresses().unwrap()))
                .unwrap(),
            context
        );
        let (mut a, mut b) = (a.node, b.node);
        b.peering_dynamic_tick(WALL, 0).unwrap();
        assert_eq!(only_link(&b).id.local_role, Role::Gateway);
        assert!(only_link(&b).attempt.is_none());
        for now in 0..4 {
            a.poll(WALL, now).unwrap();
            b.poll(WALL, now).unwrap();
        }
        let mut replacement = a.peering.dynamic_links[&dormant.bytes()]
            .local_grant
            .clone();
        replacement.sequence += 1;
        a.replace_local_peering_grant(dormant, replacement.clone())
            .unwrap();
        assert_ne!(
            a.peering.dynamic_links[&context.bytes()]
                .local_grant
                .sequence,
            replacement.sequence
        );
        let idle = &a.peering.dynamic_links[&dormant.bytes()];
        assert_eq!(idle.local_grant, replacement);
        assert_eq!(idle.id.local_role, Role::Member);
        assert!(idle.attempt.is_none() && idle.active.is_none());
        assert_eq!(a.peering.dynamic_links.len(), 2);
        assert_eq!(a.peering.dynamic_sessions().count(), 1);
        for node in [&a, &b] {
            assert_eq!(node.peering_routes()[0].context, context);
            assert_eq!(
                node.peering.dynamic_session(context).unwrap().local_label,
                0x8000
            );
        }
        a.send_peering_ip(context, &packet(20), WALL, 4).unwrap();
        b.poll(WALL, 4).unwrap();
        assert_eq!(b.receive_peering_ip(WALL, 4).unwrap().packet, packet(20));
        b.send_peering_ip(context, &packet(20), WALL, 5).unwrap();
        a.poll(WALL, 5).unwrap();
        assert_eq!(a.receive_peering_ip(WALL, 5).unwrap().packet, packet(20));
    }

    struct TwoLinks {
        a: Node,
        c: Node,
        gateway: Node,
        root: Identity,
        gateway_root: Identity,
        issuer: Identity,
        local: ExportDeclaration,
        scope: bee_core::peering::transit::TransitScope,
        contexts: Vec<PeerContextId>,
    }

    fn two_links(dir: &TempDir) -> TwoLinks {
        use super::super::tests::{approve, bind_member};
        use bee_core::membership::{Ticket, TicketClaims};
        use bee_core::peering::transit::{TransitGrant, TransitScope};

        let issuer = Identity::generate().unwrap();
        let root = Identity::generate().unwrap();
        let gateway_root = Identity::generate().unwrap();
        let local = declaration(
            &root,
            &gateway_root,
            &issuer,
            GrantPurpose::PublisherToRecipient,
            WALL + 300,
        );
        let remote = declaration(
            &gateway_root,
            &root,
            &issuer,
            GrantPurpose::RecipientToPublisher,
            WALL + 300,
        );
        let leaf = Identity::generate().unwrap();
        let relay = Identity::generate().unwrap();
        let receiver = Identity::generate().unwrap();
        let scope = TransitScope::for_declaration(
            &local,
            [3; 32],
            CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap(),
            import_prefixes()[0],
        )
        .unwrap();
        approve(
            dir.path(),
            &[("a", leaf.id()), ("c", relay.id())],
            &root,
            &remote,
            &[receiver.id()],
            Some(scope),
        );
        approve(
            dir.path(),
            &[("b", receiver.id())],
            &gateway_root,
            &local,
            &[leaf.id(), relay.id()],
            None,
        );
        let bind = |identity: Identity, signer: &Identity, network, name, relay| {
            let ticket = Ticket::sign(
                TicketClaims {
                    subject: identity.public(),
                    network,
                    revision: 1,
                    not_before: WALL,
                    expires: u64::MAX,
                    relay,
                    data: true,
                    revoked: false,
                },
                signer,
            )
            .unwrap();
            bind_member(dir.path(), identity, &ticket, signer.public(), name)
        };
        let mut a = bind(leaf, &root, local.publisher, "a", false);
        let mut c = bind(relay, &root, local.publisher, "c", true);
        let mut gateway = bind(receiver, &gateway_root, remote.publisher, "b", false);
        c.admit_member_ticket(a.enrollment.as_ref().unwrap().own.clone(), WALL, 0)
            .unwrap();
        let gateway_grant = dynamic_grant(&gateway.identity, &issuer, &remote);
        let mut contexts = Vec::new();
        for (member, octet) in [(&mut a, 1), (&mut c, 2)] {
            let mut grant = dynamic_grant(&member.identity, &issuer, &local);
            grant.addresses[0].address = [10, 1, 0, octet].into();
            let grant = grant.sign(&issuer).unwrap();
            let mut local_prefix = vec![CidrPrefix::new(grant.addresses[0].address, 32).unwrap()];
            if octet == 2 {
                local_prefix.extend(prefixes());
            }
            let remote_prefix = import_prefixes();
            for (node, own, peer, declaration, endpoints, export, import) in [
                (
                    &mut *member,
                    &grant,
                    &gateway_grant,
                    &remote,
                    gateway.addresses().unwrap(),
                    &local_prefix,
                    &remote_prefix,
                ),
                (
                    &mut gateway,
                    &gateway_grant,
                    &grant,
                    &local,
                    vec![],
                    &remote_prefix,
                    &local_prefix,
                ),
            ] {
                let trust = node
                    .authorize_dynamic_peering(
                        dynamic_expectation(peer),
                        declaration.issuer,
                        declaration.clone(),
                        &observed(node, declaration),
                        WALL,
                    )
                    .unwrap();
                let mut transit_grants = Vec::new();
                if octet == 2 {
                    transit_grants.push(
                        TransitGrant {
                            scope,
                            subject: grant.subject,
                            issuer: root.public(),
                            ticket_revision: grant.ticket_revision,
                            revision: 1,
                            not_before: WALL,
                            expires: WALL + 60,
                            signature: [0; 64],
                        }
                        .sign(&root)
                        .unwrap(),
                    );
                }
                node.register_dynamic_link(DynamicLinkConfig {
                    transit_grants,
                    local_declaration: (octet == 2 && own.subject == grant.subject)
                        .then(|| Arc::new(local.clone())),
                    local_grant: own.clone(),
                    trust,
                    endpoints,
                    export_prefixes: export.clone(),
                    import_prefixes: import.clone(),
                })
                .unwrap();
            }
            contexts.push(only_link(member).id.context().unwrap());
        }
        for now in 0..4 {
            for node in [&mut a, &mut c, &mut gateway] {
                node.poll(WALL, now).unwrap();
            }
        }
        assert_eq!(gateway.peering.dynamic_sessions().count(), 2);
        assert_eq!(gateway.peering_routes().len(), 2);
        TwoLinks {
            a,
            c,
            gateway,
            root,
            gateway_root,
            issuer,
            local,
            scope,
            contexts,
        }
    }

    #[test]
    fn peering_relay_requires_bilateral_approval_and_counts_each_link() {
        use bee_core::management::{Action, Op, OpId, OperationClaims, PERMANENT, PeeringRelay};
        let dir = TempDir::new("bee-peering-relay");
        let TwoLinks {
            mut a,
            mut c,
            mut gateway,
            root,
            gateway_root,
            contexts,
            ..
        } = two_links(&dir);
        a.admit_member_ticket(c.enrollment.as_ref().unwrap().own.clone(), WALL, 4)
            .unwrap();
        let relay = gateway.id();
        let mut members = vec![a.id(), c.id()];
        members.sort_unstable();
        let approve = |node: &mut Node, signer: &Identity, remote: &Node, enabled: bool, now| {
            let state = node.authorized_config().unwrap();
            let network = node.trust.network;
            let mut rule = PeeringRelay {
                remote_network: remote.trust.network,
                remote_root: remote.authorized_config().unwrap().root(),
                relay,
                nodes: members.clone(),
                valid_until: WALL + 30,
                expected_op: OpId::NONE,
                enabled,
            };
            let key = rule.key(network);
            let mut parents = Vec::new();
            if let Some(entry) = state.peering_relay(&key) {
                rule.expected_op = entry.op;
                parents.push(entry.op);
            }
            let op = Op::signed(
                signer,
                OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: OpId::NONE,
                    parents,
                },
                Action::PeeringRelay(rule),
            )
            .unwrap();
            if enabled {
                let mut private = Vec::new();
                signer.write_private(&mut private).unwrap();
                node.attach_management_signer(
                    Identity::read_private(&mut private.as_slice()).unwrap(),
                )
                .unwrap();
            }
            node.submit_config(op, WALL, now).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !node.authorized_config().is_ok_and(|s| {
                s.peering_relay(&key)
                    .is_some_and(|e| e.relay.enabled == enabled)
            }) {
                node.management_tick(WALL, now).unwrap();
                assert!(std::time::Instant::now() < deadline);
            }
        };
        let pump = |a: &mut Node, c: &mut Node, b: &mut Node, now| {
            for _ in 0..16 {
                for n in [&mut *a, &mut *b, &mut *c] {
                    n.poll(WALL, now).unwrap();
                }
            }
        };
        assert!(a.peering.relay.peers.is_empty());
        approve(&mut a, &root, &gateway, true, 5);
        approve(&mut c, &root, &gateway, true, 5);
        pump(&mut a, &mut c, &mut gateway, 6);
        assert_eq!(gateway.peering.relay.forwarded_frames, 0);
        assert!(gateway.peering.relay.rejected_frames > 0);
        approve(&mut gateway, &gateway_root, &a, true, 7);
        let peer = c.id();
        for now in [100, 300, 600, 1000, 1500, 2000] {
            pump(&mut a, &mut c, &mut gateway, now);
        }
        if a.session_epoch(peer).is_none() {
            a.begin_session(peer, WALL, 2001).unwrap();
            pump(&mut a, &mut c, &mut gateway, 2002);
        }
        assert!(a.session_epoch(peer).is_some());
        assert_eq!(a.session_epoch(peer), c.session_epoch(a.id()));
        let id = a.install(vec![a.id(), peer], 20, WALL, 2003).unwrap();
        pump(&mut a, &mut c, &mut gateway, 2004);
        let counts = |b: &Node| {
            contexts
                .iter()
                .map(|ctx| b.peering.dynamic_links[&ctx.bytes()].traffic.status())
                .collect::<Vec<_>>()
        };
        let before = counts(&gateway);
        let forwarded = gateway.peering.relay.forwarded_frames;
        let mut ip = crate::fixture_packet::ipv4(b"peering relay");
        ip[12..16].copy_from_slice(&[10, 1, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 1, 0, 2]);
        ip[10..12].fill(0);
        let checksum = !tun_rs::checksum(&ip[..20], 0);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        a.send_ip(id, &ip, 8, Some(false), 2005).unwrap();
        pump(&mut a, &mut c, &mut gateway, 2006);
        assert_eq!(c.receive_ip().unwrap().packet, ip);
        assert!(gateway.receive_ip().is_none());
        assert!(gateway.receive_peering_ip(WALL, 2006).is_none());
        let after = counts(&gateway);
        assert_eq!(after[0].relay_rx_frames - before[0].relay_rx_frames, 1);
        assert_eq!(after[1].relay_tx_frames - before[1].relay_tx_frames, 1);
        let bytes = after[0].relay_rx_bytes - before[0].relay_rx_bytes;
        assert!(bytes > ip.len() as u64);
        assert_eq!(bytes, after[1].relay_tx_bytes - before[1].relay_tx_bytes);
        assert_eq!(gateway.peering.relay.forwarded_frames, forwarded + 1);
        assert_eq!(after[0].rx_packets, before[0].rx_packets);
        assert_eq!(after[1].tx_packets, before[1].tx_packets);
        approve(&mut gateway, &gateway_root, &a, false, 2007);
        let denied = gateway.peering.relay.rejected_frames;
        a.send_ip(id, &ip, 8, Some(false), 2008).unwrap();
        pump(&mut a, &mut c, &mut gateway, 2009);
        assert!(gateway.peering.relay.rejected_frames > denied);
        assert_eq!(gateway.peering.relay.forwarded_frames, forwarded + 1);
        assert!(c.receive_ip().is_none());
        assert_eq!(gateway.peering.dynamic_sessions().count(), 2);
        a.peering_relay_tick(WALL + 30, 30000).unwrap();
        assert!(a.peering.relay.peers.is_empty());
    }

    #[test]
    fn two_dynamic_links_use_independent_receive_labels_for_bidirectional_data() {
        let dir = TempDir::new("bee-dynamic-two-live-links");
        let TwoLinks {
            mut a,
            mut c,
            mut gateway,
            root,
            issuer,
            local,
            scope,
            contexts,
            ..
        } = two_links(&dir);
        for (i, context) in contexts.iter().enumerate() {
            let route = gateway
                .peering_import([10, 1, 0, (i + 1) as u8].into())
                .unwrap();
            assert_eq!(route.context, *context);
            assert_eq!(route.export_prefixes, import_prefixes());
        }
        let transit = |context, src: [u8; 4], dst: [u8; 4], wall| {
            let session = gateway.peering.dynamic_session(context).unwrap();
            gateway.transit_authorizes(
                context,
                &session.session.grant,
                src.into(),
                dst.into(),
                wall,
            )
        };
        let source = [10, 1, 0, 1];
        let destination = [10, 2, 0, 1];
        transit(contexts[1], source, destination, WALL).unwrap();
        assert!(transit(contexts[0], source, destination, WALL).is_err());
        assert!(transit(contexts[1], [10, 1, 2, 1], destination, WALL).is_err());
        assert!(transit(contexts[1], source, [10, 2, 0, 2], WALL).is_err());
        assert!(transit(contexts[1], source, destination, WALL + 60).is_err());
        let can_forward = |now| {
            c.peering_gateway_member_shape(
                contexts[1],
                a.id(),
                source.into(),
                destination.into(),
                now,
            )
        };
        assert!(can_forward(5));
        let view = c.access_gate.management_view.as_ref().unwrap();
        let deadline = view.now + (WALL + 60 - view.wall) * 1000;
        assert!(can_forward(deadline - 1));
        assert!(!can_forward(deadline));
        let mut duplicate = gateway
            .peering
            .dynamic_session(contexts[1])
            .unwrap()
            .session
            .grant
            .clone();
        duplicate.addresses[0].address = source.into();
        let duplicate = duplicate.sign(&issuer).unwrap();
        let relay_route = gateway.peering_import([10, 1, 0, 2].into()).unwrap();
        assert!(matches!(
            gateway.check_import_grant(relay_route, &duplicate, WALL),
            Err(Error::Rpc(RpcFailure::PeeringImportNotGranted))
        ));
        // 无论安装顺序如何，回程优先使用地址持有人的直连。
        gateway.peering.routes.reverse();
        assert_eq!(
            gateway.peering_import(source.into()).unwrap().context,
            contexts[0]
        );
        let mut labels = Vec::new();
        for (member, context) in [&mut a, &mut c].into_iter().zip(contexts.iter().copied()) {
            let member_label = member.peering.dynamic_session(context).unwrap().local_label;
            let gateway_label = gateway
                .peering
                .dynamic_session(context)
                .unwrap()
                .local_label;
            assert_eq!(member_label, DYNAMIC_FIRST_LABEL);
            labels.push(gateway_label);
            let exchange = |sender: &mut Node, receiver: &mut Node, label: u16| {
                let ip = packet(64);
                sender.send_peering_ip(context, &ip, WALL, 5).unwrap();
                let (source, mut bytes) = datagram(receiver);
                assert_eq!(bee_wire::hop_fields(&bytes).unwrap(), (1, label));
                receiver
                    .datagram_at(0, source, &mut bytes, WALL, 5, true)
                    .unwrap();
                let data = receiver.receive_peering_ip(WALL, 5).unwrap();
                assert_eq!(data.peer, sender.id());
                assert_eq!(data.packet, ip);
                assert_eq!(
                    data.scope,
                    SessionScope::Dynamic(receiver.peering.dynamic_links[&context.bytes()].id)
                );
            };
            exchange(member, &mut gateway, gateway_label);
            exchange(&mut gateway, member, member_label);
        }
        labels.sort_unstable();
        assert_eq!(labels, [0x8000, 0x8001]);
        let mut sender = TcpSide::new(a);
        let mut receiver = TcpSide::new(gateway);
        exchange_over_tun(&mut sender, &mut receiver, None, 6, 30000);
        let a = &mut sender.node;
        let gateway = &mut receiver.node;
        let direct = gateway.peering.dynamic_links[&contexts[0].bytes()].id;
        assert!(gateway.close_dynamic_peering_session(direct));
        let fallback = gateway
            .peering_egress(destination.into(), source.into(), WALL)
            .unwrap()
            .context;
        assert_eq!(fallback, contexts[1]);
        let mut reply = packet(20);
        reply[12..16].copy_from_slice(&destination);
        reply[16..20].copy_from_slice(&source);
        gateway.send_peering_ip(fallback, &reply, WALL, 10).unwrap();
        c.poll(WALL, 11).unwrap();
        assert_eq!(c.receive_peering_ip(WALL, 11).unwrap().packet, reply);
        assert!(
            gateway
                .peering_egress(destination.into(), source.into(), WALL + 60)
                .is_err()
        );
        assert!(
            gateway
                .peering_egress([10, 2, 0, 2].into(), source.into(), WALL)
                .is_err()
        );
        // 续期走已建立的代发会话。首次确认丢失后可以重复发送，不进入业务收件队列。
        let prior = only_link(&c).transit_grants[0].original().clone();
        let mut renewed = prior.clone();
        renewed.expires = WALL + 160;
        let renewed = renewed.sign(&root).unwrap();
        only_link_mut(&mut c).publish_transit(0, renewed.clone().verify().unwrap());
        c.send_transit_updates(fallback.bytes(), WALL, 11).unwrap();
        deliver(gateway, 11);
        let _lost = datagram(&c);
        assert!(gateway.receive_peering_ip(WALL, 11).is_none());
        assert!(only_link(&c).governance.transit_pending.contains(&0));
        let pending = only_link(&c).transit_status(WALL).unwrap();
        assert_eq!(pending.pending_ack, 1);
        assert_eq!(pending.earliest_expires, renewed.expires);
        let expired = only_link(&c).transit_status(renewed.expires).unwrap();
        assert_eq!(expired.expired, 1);
        assert_eq!(expired.pending_ack, 0);
        assert_eq!(
            gateway
                .peering_egress(destination.into(), source.into(), WALL + 60)
                .unwrap()
                .context,
            fallback
        );
        c.send_transit_updates(fallback.bytes(), WALL, 11).unwrap();
        deliver(gateway, 11);
        deliver(&mut c, 11);
        assert!(only_link(&c).governance.transit_pending.is_empty());
        assert_eq!(only_link(&c).transit_status(WALL).unwrap().pending_ack, 0);
        assert!(c.receive_peering_ip(WALL, 11).is_none());
        let label = gateway
            .peering
            .dynamic_session(fallback)
            .unwrap()
            .local_label;
        assert!(matches!(
            gateway.receive_transit_update(fallback.bytes(), label, prior, WALL, 11),
            Err(Error::Rpc(RpcFailure::PeeringStaleGrant))
        ));
        let mut invalid = renewed.clone();
        invalid.expires += 1;
        assert!(matches!(
            gateway.receive_transit_update(fallback.bytes(), label, invalid, WALL, 11),
            Err(Error::Rpc(RpcFailure::TransitSignatureDenied))
        ));
        assert_eq!(
            *gateway.peering.dynamic_links[&fallback.bytes()].transit_grants[0],
            renewed
        );
        assert!(a.close_dynamic_peering_session(only_link(a).id));
        // 模拟原直连持续中断，留出完整的跨网邻接公告周期。
        let retry = 2 * KEEPALIVE_INTERVAL_MS;
        only_link_mut(a).next_attempt_ms = retry;
        a.add_bootstrap(
            c.enrollment.as_ref().unwrap().own.clone(),
            c.addresses().unwrap(),
            WALL,
            12,
        )
        .unwrap();
        a.connect_mesh(c.id()).unwrap();
        c.connect_mesh(a.id()).unwrap();
        let mut bridge = crate::service::bridge::Bridge::default();
        let ready = (13..retry).step_by(50).find(|&now| {
            let wall = WALL + now / 1000;
            for node in [&mut *a, &mut c, &mut *gateway] {
                node.poll(wall, now).unwrap();
            }
            bridge.pump(&mut c, wall, now).unwrap();
            a.mesh_path_ready(c.id(), now)
                && c.mesh_path_ready(a.id(), now)
                && a.peering_import(destination.into())
                    .is_some_and(|route| route.local_gateway == c.id())
        });
        assert!(
            ready.is_some(),
            "mesh={:?}, routes={:?}, retry={retry}",
            (
                a.mesh_path_ready(c.id(), retry),
                c.mesh_path_ready(a.id(), retry)
            ),
            a.peering_routes().len()
        );
        let start = ready.unwrap() + 1;
        assert!(start + 3 < retry);
        // 代发网关建立会话后源成员才上线，须在下一轮跨网签发前补齐双向公告。
        assert!(start < 10_000, "备用路由在 {start} ms 才就绪");
        let direct = only_link(a).route.as_ref().unwrap();
        let proof = only_link(&c).active.as_ref().unwrap().session.proof();
        assert!(a.transit_advertised(direct, c.id(), proof, WALL + start / 1000, start));
        assert!(!a.transit_advertised(direct, c.id(), [0; 32], WALL + start / 1000, start));
        exchange_over_tun(&mut sender, &mut receiver, Some(&mut c), start, 30001);
        let wall = WALL + retry / 1000;
        for now in retry..retry + 6 {
            c.poll(wall, now).unwrap();
            sender.node.poll(wall, now).unwrap();
            receiver.node.poll(wall, now).unwrap();
        }
        assert_eq!(receiver.node.peering.dynamic_sessions().count(), 2);
        assert_eq!(
            receiver
                .node
                .peering_egress(destination.into(), source.into(), wall)
                .unwrap()
                .context,
            contexts[0]
        );
        exchange_over_tun(&mut sender, &mut receiver, None, retry + 6, 30002);
        let a = sender.node;
        // 在两条链路仍有效、过境许可尚未过期时撤销本地批准。
        use bee_core::management::{Action, Op, OperationClaims, PERMANENT};
        let state = c.authorized_config().unwrap();
        let key = scope
            .approval(1, bee_core::management::OpId::NONE, true)
            .unwrap()
            .import_key;
        let current = state.peering_approval(&key).unwrap();
        let revoke = Op::signed(
            &root,
            OperationClaims {
                network: local.publisher,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: wall,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            Action::PeeringApproval(scope.approval(1, current.op, false).unwrap()),
        )
        .unwrap();
        let now = retry + 10;
        let forwarded = |relay: &Node| {
            relay.peering_gateway_member_shape(
                contexts[1],
                a.id(),
                source.into(),
                destination.into(),
                now,
            )
        };
        assert!(forwarded(&c));
        assert_eq!(c.gateway_advertisement(wall, now, false).unwrap().len(), 1);
        let query = bee_core::peering::transit::TransitQuery::for_grant(&renewed);
        c.attach_management_signer(root).unwrap();
        assert!(c.answer_transit_query(query, scope.declaration).is_none());
        c.submit_config(revoke, wall, now).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !c.authorized_config().is_ok_and(|state| {
            state
                .peering_approval(&key)
                .is_some_and(|entry| !entry.approval.enabled)
        }) {
            c.management_tick(wall, now).unwrap();
            assert!(std::time::Instant::now() < deadline);
        }
        assert!(c.peering_forwarding_session(contexts[1], wall, now).is_ok());
        assert!(!forwarded(&c));
        assert!(
            c.gateway_advertisement(wall, now, false)
                .unwrap()
                .is_empty()
        );
        // 接收方没有本网治理视图，停用前后只改变代发权限，直连和会话都保留。
        let gateway = &mut receiver.node;
        let can_import = |node: &Node| {
            let entry = node.peering.dynamic_session(fallback).unwrap();
            node.transit_authorizes(
                fallback,
                &entry.session.grant,
                source.into(),
                destination.into(),
                wall,
            )
            .is_ok()
        };
        assert!(can_import(gateway));
        c.withdraw_revoked_transit(wall, now);
        let notice = &only_link(&c).governance.transit_withdrawals[&0];
        let mut altered = notice.encode();
        *altered.last_mut().unwrap() ^= 1;
        let invalid = bee_core::peering::transit::TransitWithdrawal::decode(&altered).unwrap();
        assert!(
            gateway
                .receive_transit_withdrawal(fallback.bytes(), label, invalid, wall, now)
                .is_err()
        );
        assert!(can_import(gateway));
        let mut newer = renewed.clone();
        newer.revision += 1;
        assert!(!notice.matches(&newer));
        gateway.poll(wall, now + 1).unwrap();
        assert!(!can_import(gateway));
        assert!(
            gateway
                .receive_transit_update(fallback.bytes(), label, renewed, wall, now + 1)
                .is_err()
        );
        assert_eq!(
            gateway
                .peering_egress(destination.into(), source.into(), wall)
                .unwrap()
                .context,
            contexts[0]
        );
        c.poll(wall, now + 2).unwrap();
        assert!(only_link(&c).governance.transit_pending.is_empty());
        assert!(
            gateway
                .peering_forwarding_session(fallback, wall, now + 2)
                .is_ok()
        );
        assert!(c.answer_transit_query(query, [0; 32]).is_none());
        let proof = c.answer_transit_query(query, scope.declaration).unwrap();
        assert!(proof.from_root());
        assert!(!proof.matches(&newer));
        let direct = contexts[0];
        let label = gateway.peering.dynamic_session(direct).unwrap().local_label;
        let mut forged = proof.encode();
        *forged.last_mut().unwrap() ^= 1;
        let invalid = bee_core::peering::transit::TransitWithdrawal::decode(&forged).unwrap();
        assert!(matches!(
            gateway.receive_transit_withdrawal(direct.bytes(), label, invalid, wall, now + 3),
            Err(Error::Rpc(RpcFailure::TransitSignatureDenied))
        ));
        assert!(
            !gateway.peering.dynamic_links[&fallback.bytes()]
                .governance
                .transit_withdrawals[&0]
                .from_root()
        );
        gateway
            .receive_transit_withdrawal(direct.bytes(), label, proof, wall, now + 3)
            .unwrap();
        assert!(
            gateway.peering.dynamic_links[&fallback.bytes()]
                .governance
                .transit_withdrawals[&0]
                .from_root()
        );
    }

    fn exchange_over_tun(
        sender: &mut TcpSide,
        receiver: &mut TcpSide,
        mut relay: Option<&mut Node>,
        start: u64,
        port: u16,
    ) {
        let relayed = relay.is_some();
        let mut bridge = crate::service::bridge::Bridge::default();
        let mut received = [0; 1500];
        let ttl = if relayed { 63 } else { 64 };

        for (offset, mut packet) in [
            tcp(2, 10, 0, &[]),
            tcp(0x12, 50, 11, &[]),
            tcp(0x10, 11, 51, &[]),
            tcp(0x18, 11, 51, b"member data"),
        ]
        .into_iter()
        .enumerate()
        {
            let now = start + offset as u64;
            let wall = WALL + now / 1000;
            let reply = packet[33] == 0x12;
            let port_offset = if reply { 22 } else { 20 };
            packet[port_offset..port_offset + 2].copy_from_slice(&port.to_be_bytes());
            let (from, to) = if reply {
                (&mut *receiver, &mut *sender)
            } else {
                (&mut *sender, &mut *receiver)
            };
            from.tun.send(&packet).unwrap();
            from.bridge
                .test_tun_io(&mut from.node, (wall, now))
                .unwrap();
            if let Some(node) = relay.as_deref_mut() {
                node.poll(wall, now).unwrap();
                bridge.pump(node, wall, now).unwrap();
            }
            to.node.poll(wall, now).unwrap();
            if relayed && reply {
                to.bridge.test_tun_io(&mut to.node, (wall, now)).unwrap();
            } else {
                to.bridge
                    .test_peering_receive(&mut to.node, (wall, now))
                    .unwrap();
            }
            let size = to.tun.recv(&mut received).unwrap();
            assert_eq!(&received[12..size], &packet[12..]);
            assert_eq!(received[8], ttl);
        }
    }

    fn pending_pair(dir: &Path) -> (Node, Node, PeerContextId) {
        let (a, b, context, _) = pending_with_issuer(dir);
        (a, b, context)
    }

    fn pending_with_issuer(dir: &Path) -> (Node, Node, PeerContextId, Identity) {
        let (mut a, mut b, local, trust, issuer) = peering_dynamic_fixture(dir);
        a.configure_dynamic_peering_initiator(
            local,
            trust,
            b.addresses().unwrap(),
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        let context = only_link(&a).id.context().unwrap();
        start_handshake(&mut a, &mut b, 0);
        (a, b, context, issuer)
    }

    fn start_handshake(a: &mut Node, b: &mut Node, now: u64) {
        a.peering_dynamic_tick(WALL, now).unwrap();
        deliver(b, now);
        deliver(a, now + 1);
        deliver(b, now + 1);
    }

    fn receive_down(node: &mut Node, now: u64) {
        let mut peek = [0; UDP_MAX];
        let (len, source) = match node.transports.sockets[0].peek_from(&mut peek) {
            Ok(received) => received,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(error) => panic!("读取跨网控制帧失败：{error}"),
        };
        if !peek[..len].starts_with(b"CTRL")
            || peek.get(5) != Some(&bee_wire::control::CROSS_LINK_CODE)
        {
            return;
        }
        let frame = SignedFrame::decode(&peek[..len], UDP_MAX).unwrap();
        let payload = bee_wire::control::decode_cross_link(frame.payload).unwrap();
        let record = bee_core::topology::Record::decode(payload.record).unwrap();
        assert!(matches!(
            record.body,
            bee_core::topology::Body::CrossLink { up: false, .. }
        ));
        let active = node
            .peering
            .dynamic_links
            .get(frame.network)
            .and_then(|link| link.active.as_ref());
        let ready = active.is_some_and(|entry| node.live_dynamic_cross_link(entry, WALL, now));
        let matches_session = active.is_some_and(|entry| {
            entry.endpoint
                == (Endpoint {
                    socket: 0,
                    address: source,
                    tcp: false,
                })
                && entry.instance.handshake_id == payload.handshake
                && entry.instance.epoch == payload.epoch
        });
        let (received_source, mut bytes) = datagram(node);
        assert_eq!(received_source, source);
        let result = node.datagram_at(0, source, &mut bytes, WALL, now, true);
        if !ready {
            assert!(
                matches!(&result, Err(Error::Rpc(RpcFailure::PeeringNotReady))),
                "{result:?}"
            );
        } else if !matches_session {
            assert!(
                matches!(
                    &result,
                    Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated))
                ),
                "{result:?}"
            );
        } else {
            result.unwrap();
        }
    }

    fn finish_handshake(a: &mut Node, b: &mut Node, now: u64) {
        exchange_ready(a, b, now);
        receive_down(b, now);
        b.peering_dynamic_tick(WALL, now).unwrap();
        receive_down(a, now);
    }

    fn maintain_dynamic_pair(a: &mut Node, b: &mut Node, start: u64, end: u64) {
        for now in (start..end).step_by(KEEPALIVE_INTERVAL_MS as usize) {
            let wall = WALL + now / 1000;
            let exchange = |sender: &mut Node, receiver: &mut Node| {
                sender.peering_dynamic_tick(wall, now).unwrap();
                let (source, mut probe) = datagram(receiver);
                receiver
                    .datagram_at(0, source, &mut probe, wall, now, true)
                    .unwrap();
                let (source, mut ack) = datagram(sender);
                sender
                    .datagram_at(0, source, &mut ack, wall, now, true)
                    .unwrap();
            };
            exchange(a, b);
            exchange(b, a);
        }
    }

    fn renew_grants(a: &mut Node, b: &mut Node, issuer: &Identity) {
        for node in [a, b] {
            let link = only_link(node);
            let mut grant = link.local_grant.clone();
            grant.sequence += 1;
            grant.expires += 10;
            grant.addresses[0].expires = grant.expires;
            node.replace_local_peering_grant(
                link.id.context().unwrap(),
                grant.sign(issuer).unwrap(),
            )
            .unwrap();
        }
    }

    fn pending(node: &Node) -> &DynamicPeeringEntry {
        let Some(DynamicAttempt::Pending(entry)) = &only_link(node).attempt else {
            panic!("等待 READY 的会话")
        };
        entry
    }

    fn mapping(node: &Node, now: u64) -> serde_json::Value {
        let status = crate::service::runtime::peering_status(node, WALL, now, None);
        assert!(status.configured);
        assert_eq!(status.mappings.len(), 1);
        serde_json::to_value(&status.mappings[0]).unwrap()
    }

    #[test]
    fn dynamic_status_tracks_both_roles_before_and_after_route_installation() {
        let dir = TempDir::new("bee-dynamic-status");
        let (mut a, mut b, context) = pending_pair(dir.path());
        let target_route = |node: &Node, now| {
            let target = Some([10, 2, 0, 1].into());
            let status = crate::service::runtime::peering_status(node, WALL, now, target);
            serde_json::to_value(&status).unwrap()["mappings"][0]["target_route"].clone()
        };
        assert_eq!(target_route(&a, 1), "pending");
        assert!(target_route(&b, 1).is_null());
        for node in [&a, &b] {
            assert!(node.peering_routes().is_empty());
            let entry = mapping(node, 1);
            assert_eq!(entry["handshake"], "handshaking");
            let declaration = &entry["declaration"];
            let link = only_link(node);
            assert_eq!(declaration["auto_renew"], false);
            assert!(declaration["local_declaration_expires"].is_null());
            assert_eq!(declaration["local_expires"], link.local_grant.expires);
            assert_eq!(
                declaration["remote_expires"],
                link.trust.declaration.expires
            );
        }
        finish_handshake(&mut a, &mut b, 2);
        a.send_peering_ip(context, &packet(20), WALL, 3).unwrap();
        let bytes = deliver(&mut b, 3).len();
        let member = mapping(&a, 3);
        let gateway = mapping(&b, 3);
        assert!(member.get("target_route").is_none());
        assert_eq!(target_route(&a, 3), "preferred");
        for (entry, role) in [(&member, "member"), (&gateway, "gateway")] {
            assert_eq!(entry["role"], role);
            assert_eq!(entry["handshake"], "established");
            assert_eq!(entry.get("last_rejection"), Some(&serde_json::Value::Null));
        }
        assert_eq!(member["traffic"]["tx_packets"], 1);
        assert_eq!(member["traffic"]["tx_fragmented_packets"], 0);
        assert_eq!(gateway["traffic"]["rx_packets"], 1);
        assert_eq!(gateway["traffic"]["rx_reassembled_packets"], 0);
        assert_eq!(member["traffic"]["tx_frames"], 1);
        assert_eq!(member["traffic"]["tx_bytes"], bytes);
        assert_eq!(gateway["traffic"]["rx_frames"], 1);
        assert_eq!(gateway["traffic"]["rx_bytes"], bytes);
    }

    #[test]
    fn cross_link_autonomy_exchanges_bilateral_records_and_withdraws() {
        use bee_core::topology::{Body, Record};

        let dir = TempDir::new("bee-cross-autonomy");
        let (mut a, mut b, _, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        let third = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        third.set_nonblocking(true).unwrap();
        let queued = [
            a.autonomy_resources().unwrap().queued_objects,
            b.autonomy_resources().unwrap().queued_objects,
        ];
        let graph = |node: &Node, now| {
            node.enrollment
                .as_ref()
                .unwrap()
                .autonomy
                .topology
                .cross_adjacency(WALL, now)
        };
        for node in [&mut a, &mut b] {
            node.autonomy_tick(WALL, 3).unwrap();
            assert!(graph(node, 4).edges.is_empty());
        }
        let deliver_record = |sender: &Node, receiver: &mut Node, now| {
            let (source, mut bytes) = datagram(receiver);
            assert_eq!(source, sender.addresses().unwrap()[0]);
            let frame = SignedFrame::decode(&bytes, UDP_MAX).unwrap();
            assert_eq!(
                frame.header.message_type,
                bee_wire::control::CROSS_LINK_CODE
            );
            assert_eq!(frame.header.hop_limit, 1);
            assert_eq!(*frame.recipient, receiver.id());
            let payload = bee_wire::control::decode_cross_link(frame.payload).unwrap();
            let record = Record::decode(payload.record).unwrap();
            assert_eq!(record.id(), sender.id());
            record.verify_origin(sender.trust.network, WALL).unwrap();
            assert!(matches!(record.body, Body::CrossLink { up: true, .. }));
            receiver
                .datagram_at(0, source, &mut bytes, WALL, now, true)
                .unwrap();
        };
        deliver_record(&a, &mut b, 4);
        deliver_record(&b, &mut a, 4);
        for (node, before) in [(&a, queued[0]), (&b, queued[1])] {
            let adjacency = graph(node, 4);
            assert_eq!(adjacency.edges.len(), 1);
            assert_eq!(adjacency.edges.values().next().unwrap().cost, 105);
            assert_eq!(node.autonomy_resources().unwrap().queued_objects, before);
            assert!(
                node.enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .topology
                    .records(WALL, 4)
                    .iter()
                    .all(|record| !matches!(record.body, Body::CrossLink { .. }))
            );
        }
        assert!(matches!(
            third.recv_from(&mut [0; UDP_MAX]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        let old = a.cross_link_sessions(WALL, 4)[0];
        renew_grants(&mut a, &mut b, &issuer);
        start_handshake(&mut a, &mut b, 1000);
        deliver(&mut a, 1002);
        let (ready_source, mut ready) = datagram(&b);
        b.datagram_at(0, ready_source, &mut ready, WALL, 1002, true)
            .unwrap();
        assert_eq!(graph(&b, 1002).edges.len(), 1);
        let (down_source, mut down) = datagram(&b);
        let frame = SignedFrame::decode(&down, UDP_MAX).unwrap();
        let payload = bee_wire::control::decode_cross_link(frame.payload).unwrap();
        let record = Record::decode(payload.record).unwrap();
        assert!(
            matches!(record.body, Body::CrossLink { up: false, proof, .. } if proof == old.proof)
        );
        b.datagram_at(0, down_source, &mut down, WALL, 1002, true)
            .unwrap();
        assert!(graph(&b, 1002).edges.is_empty());

        b.peering_dynamic_tick(WALL, 1002).unwrap();
        let (late_source, mut late_down) = datagram(&a);
        assert!(matches!(
            a.datagram_at(0, late_source, &mut late_down, WALL, 1002, true),
            Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated))
        ));
        assert_ne!(a.cross_link_sessions(WALL, 1002)[0].proof, old.proof);
        for node in [&mut a, &mut b] {
            node.autonomy_tick(WALL, 1003).unwrap();
        }
        deliver_record(&a, &mut b, 1004);
        deliver_record(&b, &mut a, 1004);
        for node in [&a, &b] {
            assert_eq!(graph(node, 1004).edges.len(), 1);
        }
        assert!(matches!(
            b.datagram_at(0, down_source, &mut down, WALL, 1004, true),
            Err(Error::Rpc(RpcFailure::PeeringIngressNotAuthenticated))
        ));
        assert_eq!(graph(&b, 1004).edges.len(), 1);

        let (a_link, b_link) = (only_link(&a).id, only_link(&b).id);
        assert!(a.close_dynamic_peering_session(a_link));
        assert!(graph(&a, 1004).edges.is_empty());
        assert!(b.close_dynamic_peering_session(b_link));
        assert!(graph(&b, 1004).edges.is_empty());
    }

    #[test]
    fn cross_link_replacement_does_not_send_down_for_invalid_old_session() {
        let dir = TempDir::new("bee-cross-invalid-old");
        let (mut a, mut b, _, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        // 模拟墙钟回退到旧会话有效窗口之前，新凭据仍满足当前时钟。
        only_link_mut(&mut a).active.as_mut().unwrap().not_before = WALL + 1;
        renew_grants(&mut a, &mut b, &issuer);
        start_handshake(&mut a, &mut b, 1000);
        deliver(&mut a, 1002);
        let (source, mut ready) = datagram(&b);
        let frame = SignedFrame::decode(&ready, UDP_MAX).unwrap();
        assert_eq!(frame.header.message_type, 0x02);
        b.datagram_at(0, source, &mut ready, WALL, 1002, true)
            .unwrap();
        assert!(matches!(
            b.transports.sockets[0].peek_from(&mut [0; UDP_MAX]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn cross_link_facts_require_ready_and_both_real_boot_ids() {
        let dir = TempDir::new("bee-cross-facts");
        let (mut a, mut b, _) = pending_pair(dir.path());
        assert!(a.cross_link_sessions(WALL, 1).is_empty());
        assert!(b.cross_link_sessions(WALL, 1).is_empty());
        finish_handshake(&mut a, &mut b, 2);
        let left = a.cross_link_sessions(WALL, 2)[0];
        let right = b.cross_link_sessions(WALL, 2)[0];
        assert_eq!((left.local, left.peer), (right.peer, right.local));
        assert_eq!(
            (left.local_boot, left.peer_boot),
            (right.peer_boot, right.local_boot)
        );
        assert_ne!(left.local_boot, [0; 16]);
        assert_ne!(left.peer_boot, [0; 16]);
        assert_eq!(
            (left.peering, left.proof, left.transport),
            (right.peering, right.proof, right.transport)
        );
        let enrollment = a.enrollment.take();
        assert!(a.cross_link_sessions(WALL, 2).is_empty());
        a.enrollment = enrollment;
        assert_eq!(a.cross_link_sessions(WALL, 2).len(), 1);
        assert!(a.cross_link_sessions(WALL, left.deadline).is_empty());
    }

    #[test]
    fn cross_link_frame_is_bound_to_ready_source_and_generation() {
        use bee_core::topology::{Body, Record};
        let dir = TempDir::new("bee-cross-frame");
        let (mut a, mut b, _, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        let fact = b.cross_link_sessions(WALL, 2)[0];
        let record = Record::sign(
            Body::CrossLink {
                peer_network: fact.peer_network,
                neighbor: fact.peer,
                boot: fact.local_boot,
                peer_boot: fact.peer_boot,
                proof: fact.proof,
                up: true,
                transport: fact.transport,
                cost: 1,
                peering: fact.peering,
            },
            &b.identity,
            b.trust.network,
            1,
            WALL,
            WALL + 30,
        )
        .unwrap()
        .encode()
        .unwrap();
        b.send_cross_link(&fact, &record, WALL, 3).unwrap();
        let (source, frame) = datagram(&a);
        assert_eq!(classify(&frame), FrameKind::Control);
        let signed = SignedFrame::decode(&frame, UDP_MAX).expect("跨网帧的签名信封");
        assert_eq!(
            signed.header.message_type,
            bee_wire::control::CROSS_LINK_CODE
        );
        let payload =
            bee_wire::control::decode_cross_link(signed.payload).expect("跨网帧的专用载荷");
        let sent_instance = only_link(&b).active.as_ref().unwrap().instance;
        assert_eq!(
            (payload.handshake, payload.epoch),
            (sent_instance.handshake_id, sent_instance.epoch)
        );
        assert_eq!(payload.record, record);
        let local = a.addresses().unwrap()[0];
        let endpoint = Endpoint {
            socket: 0,
            address: source,
            tcp: false,
        };
        let wrong_socket = Endpoint {
            socket: 1,
            ..endpoint
        };
        assert!(
            a.receive_dynamic_cross_link(wrong_socket, local, &frame, WALL, 3)
                .is_err()
        );
        let mut wrong_address = endpoint;
        wrong_address
            .address
            .set_port(source.port().wrapping_add(1));
        assert!(
            a.receive_dynamic_cross_link(wrong_address, local, &frame, WALL, 3)
                .is_err()
        );
        let instance = only_link(&b).active.as_ref().unwrap().instance;
        for (handshake, epoch) in [([9; 16], instance.epoch), (instance.handshake_id, [9; 16])] {
            let bad = b
                .signer
                .encode_cross_link(
                    &b.identity,
                    instance.link.context().unwrap().bytes(),
                    instance.link.remote_node,
                    &bee_wire::control::CrossLink {
                        handshake,
                        epoch,
                        record: &record,
                    },
                    WALL,
                )
                .unwrap();
            assert!(
                a.receive_dynamic_cross_link(endpoint, local, &bad, WALL, 3)
                    .is_err()
            );
        }
        let queued = a.autonomy_resources().unwrap().queued_objects;
        let result = a.peering_datagram(endpoint, local, &FrameKind::Control, &frame, (WALL, 3));
        assert!(matches!(&result, Some(Ok(()))), "{result:?}");
        assert_eq!(a.autonomy_resources().unwrap().queued_objects, queued);
        let mut stale = fact;
        stale.proof[0] ^= 1;
        assert!(b.send_cross_link(&stale, &record, WALL, 3).is_err());
        renew_grants(&mut a, &mut b, &issuer);
        start_handshake(&mut a, &mut b, 1000);
        finish_handshake(&mut a, &mut b, 1002);
        assert!(b.send_cross_link(&fact, &record, WALL, 1003).is_err());
        assert!(
            a.receive_dynamic_cross_link(endpoint, local, &frame, WALL, 1003)
                .is_err()
        );
    }

    #[test]
    fn cross_link_after_ready_activates_gateway_for_first_and_replacement_sessions() {
        use bee_core::topology::{Body, Record};

        let dir = TempDir::new("bee-cross-ready-batch");
        let (mut a, mut b, _, issuer) = pending_with_issuer(dir.path());
        for generation in 0..2 {
            let now = 2 + generation * 1000;
            if generation == 1 {
                renew_grants(&mut a, &mut b, &issuer);
                start_handshake(&mut a, &mut b, now - 2);
            }
            let old_proof = only_link(&b)
                .active
                .as_ref()
                .map(|entry| entry.session.proof());
            deliver(&mut a, now);
            let fact = a.cross_link_sessions(WALL, now)[0];
            let sequence = a.next_record_sequence().unwrap();
            let record = Record::sign(
                Body::CrossLink {
                    peer_network: fact.peer_network,
                    neighbor: fact.peer,
                    boot: fact.local_boot,
                    peer_boot: fact.peer_boot,
                    proof: fact.proof,
                    up: true,
                    transport: fact.transport,
                    cost: 1,
                    peering: fact.peering,
                },
                &a.identity,
                a.trust.network,
                sequence,
                WALL,
                WALL + 30,
            )
            .unwrap()
            .encode()
            .unwrap();
            a.send_cross_link(&fact, &record, WALL, now).unwrap();
            let (ready_source, mut ready) = datagram(&b);
            if generation == 1 {
                let (source, mut down) = datagram(&b);
                let frame = SignedFrame::decode(&down, UDP_MAX).unwrap();
                let payload = bee_wire::control::decode_cross_link(frame.payload).unwrap();
                let record = Record::decode(payload.record).unwrap();
                assert!(matches!(record.body, Body::CrossLink { up: false, .. }));
                b.datagram_at(0, source, &mut down, WALL, now, true)
                    .unwrap();
            }
            let (frame_source, mut frame) = datagram(&b);

            assert!(
                b.datagram_at(0, frame_source, &mut frame, WALL, now, true)
                    .is_err()
            );
            assert!(pending(&b).remote_ready.is_none());
            assert_eq!(
                only_link(&b)
                    .active
                    .as_ref()
                    .map(|entry| entry.session.proof()),
                old_proof
            );

            b.datagram_at(0, ready_source, &mut ready, WALL, now, true)
                .unwrap();
            assert!(pending(&b).remote_ready.is_some());
            assert_eq!(
                only_link(&b)
                    .active
                    .as_ref()
                    .map(|entry| entry.session.proof()),
                old_proof
            );
            let mut forged = frame.clone();
            *forged.last_mut().unwrap() ^= 1;
            assert!(
                b.datagram_at(0, frame_source, &mut forged, WALL, now, true)
                    .is_err()
            );
            let mut wrong_source = frame_source;
            wrong_source.set_port(frame_source.port().wrapping_add(1));
            assert!(
                b.datagram_at(0, wrong_source, &mut frame, WALL, now, true)
                    .is_err()
            );
            assert!(pending(&b).remote_ready.is_some());
            assert_eq!(
                only_link(&b)
                    .active
                    .as_ref()
                    .map(|entry| entry.session.proof()),
                old_proof
            );
            b.datagram_at(0, frame_source, &mut frame, WALL, now, true)
                .unwrap();
            assert_eq!(
                only_link(&b).active.as_ref().unwrap().session.proof(),
                fact.proof
            );
            assert!(only_link(&b).attempt.is_none());
        }
    }

    #[test]
    fn dynamic_ready_requires_both_peer_confirmation_and_successful_local_send() {
        let dir = TempDir::new("bee-dynamic-ready-commit");
        let (mut a, mut b, context) = pending_pair(dir.path());
        for node in [&mut a, &mut b] {
            assert!(node.peering.dynamic_session(context).is_none());
            assert!(node.peering_routes().is_empty());
            assert_eq!(
                node.path_runtime
                    .paths
                    .labels
                    .get(pending(node).local_label)
                    .unwrap()
                    .state,
                LabelState::Pending
            );
            assert!(matches!(
                node.send_peering_ip(context, &packet(20), WALL, 2),
                Err(Error::Rpc(RpcFailure::UnknownPeeringContext))
            ));
        }
        assert!(b.take_dynamic_peering_session(WALL, 2).unwrap().is_none());
        let (source, mut ready) = datagram(&a);
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(1, 1));
        assert!(matches!(
            a.datagram_at(0, source, &mut ready, WALL, 2, true),
            Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited))
        ));
        assert!(a.peering.dynamic_session(context).is_none());
        assert_eq!(
            mapping(&a, 2)["last_rejection"],
            "The peering output is rate limited"
        );
        let confirm = pending(&a).flight.output();
        a.output = output;
        a.peering_dynamic_tick(WALL, 2 + RETRY_MS).unwrap();
        assert!(a.peering.dynamic_session(context).is_some());
        assert!(mapping(&a, 502)["last_rejection"].is_null());
        assert_eq!(deliver(&mut b, 502), confirm.as_ref());
        b.peering_dynamic_tick(WALL, 502).unwrap();
        assert!(b.peering.dynamic_session(context).is_some());
        a.send_peering_ip(context, &packet(1400), WALL, 503)
            .unwrap();
        b.poll(WALL, 503).unwrap();
        assert_eq!(
            b.receive_peering_ip(WALL, 503).unwrap().packet,
            packet(1400)
        );
    }

    #[test]
    fn dynamic_retransmits_identical_signed_frames_and_freezes_ready() {
        let dir = TempDir::new("bee-dynamic-ready-replay");
        let (mut a, mut b, local, trust, _) = peering_dynamic_fixture(dir.path());
        a.configure_dynamic_peering_initiator(
            local,
            trust,
            b.addresses().unwrap(),
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        a.peering_dynamic_tick(WALL, 0).unwrap();
        let mut first = deliver(&mut b, 0);
        let mut second = deliver(&mut a, 1);
        let mut admit = deliver(&mut b, 2);
        let (address_b, mut ready) = datagram(&a);
        let address_a = a.addresses().unwrap()[0];
        b.datagram_at(0, address_a, &mut first, WALL, 3, true)
            .unwrap();
        assert_eq!(datagram(&a).1, second);
        a.datagram_at(0, address_b, &mut second, WALL, 4, true)
            .unwrap();
        assert_eq!(datagram(&b).1, admit);
        b.datagram_at(0, address_a, &mut admit, WALL, 5, true)
            .unwrap();
        assert_eq!(datagram(&a).1, ready);
        assert_eq!(pending(&a).flight.deadline_ms, 3000);
        assert_eq!(pending(&b).flight.deadline_ms, HALF_OPEN_TTL_MS);
        a.datagram_at(0, address_b, &mut ready, WALL, 6, true)
            .unwrap();
        let (_, confirm) = datagram(&b); // 丢弃最终 READY，网关按原期限重发。
        b.peering_dynamic_tick(WALL, 502).unwrap();
        assert_eq!(deliver(&mut a, 503), ready);
        assert_eq!(deliver(&mut b, 504), confirm);
        b.peering_dynamic_tick(WALL, 504).unwrap();
        a.datagram_at(0, address_b, &mut ready, WALL, 505, true)
            .unwrap();
        assert_eq!(deliver(&mut b, 506), confirm);
        for node in [&a, &b] {
            assert_eq!(node.path_runtime.paths.labels.occupied(), 1);
            assert_eq!(node.peering.dynamic_sessions().count(), 1);
        }
        let frame = SignedFrame::decode(&ready, UDP_MAX).unwrap();
        let original = Payload::decode_peering(frame.header.message_type, frame.payload).unwrap();
        for field in 0..5 {
            let mut changed = original.clone();
            let Payload::PeeringReady {
                epoch,
                hash,
                receive_label,
                fragmentation,
                frame_budget,
                ..
            } = &mut changed
            else {
                unreachable!()
            };
            match field {
                0 => *epoch = only_link(&a).active.as_ref().unwrap().instance.epoch,
                1 => hash[0] ^= 1,
                2 => *receive_label += 1,
                3 => *fragmentation = !*fragmentation,
                _ => *frame_budget -= 1,
            }
            let mut signed = b
                .encode_dynamic(only_link(&b).id, &changed, WALL)
                .unwrap()
                .to_vec();
            assert!(matches!(
                a.datagram_at(0, address_b, &mut signed, WALL, 507, true),
                Err(Error::Invalid("BAD_PEERING_READY"))
            ));
        }
    }

    struct TcpSide {
        node: Node,
        bridge: crate::service::bridge::Bridge,
        tun: std::os::unix::net::UnixDatagram,
    }

    impl TcpSide {
        fn new(node: Node) -> Self {
            let (device, tun) = bee_platform::tun::Tun::test_pair().unwrap();
            let routes = bee_platform::routes::Routes::new(std::process::id(), 1, "test").unwrap();
            Self {
                node,
                bridge: crate::service::bridge::Bridge::host(device, routes),
                tun,
            }
        }

        fn consume_retiring_down_error(sender: &Node, receiver: &Node, wall: u64) -> bool {
            use std::{mem::size_of, os::fd::AsRawFd};

            let link = only_link(receiver);
            let (Some(active), Some(old)) = (&link.active, &link.retiring) else {
                return false;
            };
            let old = &old.channel;
            if old.endpoint.address == active.endpoint.address
                || !sender
                    .addresses()
                    .is_ok_and(|addresses| addresses.as_slice() == [active.endpoint.address])
                || old.endpoint.socket != 0
                || !old.endpoint.address.is_ipv4()
            {
                return false;
            }
            let mut quote = [0u8; UDP_MAX];
            let mut vector = libc::iovec {
                iov_base: quote.as_mut_ptr().cast(),
                iov_len: quote.len(),
            };
            // SAFETY: 全零是 sockaddr_in 的有效初始值。
            let mut target: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            // SAFETY: 全零是 msghdr 的有效初始值。
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            let mut control = [0usize; 96 / size_of::<usize>()];
            message.msg_name = std::ptr::from_mut(&mut target).cast();
            message.msg_namelen = size_of::<libc::sockaddr_in>() as _;
            message.msg_iov = &mut vector;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = std::mem::size_of_val(&control) as _;
            // SAFETY: 地址、载荷和控制缓冲在调用期间可写，长度与实际分配一致。
            let len = unsafe {
                libc::recvmsg(
                    receiver.transports.sockets[0].as_raw_fd(),
                    &mut message,
                    libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
                )
            };
            if len < 0
                || len as usize > quote.len()
                || message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
                || message.msg_controllen as u64 > std::mem::size_of_val(&control) as u64
                || message.msg_namelen as usize != size_of::<libc::sockaddr_in>()
                || i32::from(target.sin_family) != libc::AF_INET
            {
                return false;
            }
            let destination = SocketAddr::new(
                std::net::Ipv4Addr::from(target.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(target.sin_port),
            );
            if destination != old.endpoint.address {
                return false;
            }
            // SAFETY: recvmsg 填充了对齐的控制区，访问错误结构前检查报头和长度。
            let refusal = unsafe {
                let header = libc::CMSG_FIRSTHDR(&message);
                if header.is_null() {
                    return false;
                }
                let needed = libc::CMSG_LEN(size_of::<libc::sock_extended_err>() as u32);
                let length = (*header).cmsg_len;
                if (*header).cmsg_level != libc::IPPROTO_IP
                    || (*header).cmsg_type != libc::IP_RECVERR
                    || length < needed as _
                    || length as u64 > message.msg_controllen as u64
                {
                    return false;
                }
                let error = libc::CMSG_DATA(header)
                    .cast::<libc::sock_extended_err>()
                    .read_unaligned();
                error.ee_errno == libc::ECONNREFUSED as u32
                    && (error.ee_origin, error.ee_type, error.ee_code)
                        == (libc::SO_EE_ORIGIN_ICMP, 3, 3)
            };
            if !refusal {
                return false;
            }
            let Ok(frame) = SignedFrame::decode(&quote[..len as usize], UDP_MAX) else {
                return false;
            };
            if frame.header.message_type != bee_wire::control::CROSS_LINK_CODE
                || frame.origin_public != &receiver.identity.public()
                || frame.recipient != &sender.id()
                || !old
                    .instance
                    .link
                    .context()
                    .is_ok_and(|context| frame.network == &context.bytes())
                || bee_core::identity::verify_signature(
                    frame.origin_public,
                    &frame.signature_input(),
                    frame.signature,
                )
                .is_err()
            {
                return false;
            }
            let Ok(payload) = bee_wire::control::decode_cross_link(frame.payload) else {
                return false;
            };
            let Ok(record) = bee_core::topology::Record::decode(payload.record) else {
                return false;
            };
            payload.handshake == old.instance.handshake_id
                && payload.epoch == old.instance.epoch
                && record.id() == receiver.id()
                && record.verify_origin(receiver.trust.network, wall).is_ok()
                && matches!(record.body, bee_core::topology::Body::CrossLink {
                    up: false, proof, ..
                } if proof == old.session.proof())
        }

        fn transmit(&mut self, receiver: &mut Self, bytes: &[u8], now: u64) -> Result<()> {
            let clock = (WALL + now / 1000, now);
            self.bridge
                .test_peering_send(&mut self.node, bytes, clock)?;
            let mut buffer = [0; UDP_MAX];
            let socket = &receiver.node.transports.sockets[0];
            let received = match socket.recv_from(&mut buffer) {
                Err(error)
                    if error.raw_os_error() == Some(libc::ECONNREFUSED)
                        && Self::consume_retiring_down_error(
                            &self.node,
                            &receiver.node,
                            clock.0,
                        ) =>
                {
                    socket.recv_from(&mut buffer)
                }
                result => result,
            };
            let (len, source) = received.unwrap_or_else(|error| {
                let link = only_link(&receiver.node);
                panic!(
                    "UDP 接收失败: now={now}, sender={:?}, receiver={:?}, active={:?}, retiring={:?}, error={error}",
                    self.node.addresses(),
                    receiver.node.addresses(),
                    link.active.as_ref().map(|entry| entry.endpoint.address),
                    link.retiring.as_ref().map(|old| old.channel.endpoint.address),
                );
            });
            let mut frame = buffer[..len].to_vec();
            receiver
                .node
                .datagram_at(0, source, &mut frame, clock.0, now, true)?;
            receiver
                .bridge
                .test_peering_receive(&mut receiver.node, clock)?;
            let mut buf = [0; 1500];
            let n = receiver.tun.recv(&mut buf)?;
            assert_eq!(&buf[..n], bytes);
            Ok(())
        }
    }

    fn tcp(flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let mut ip = packet(40 + payload.len());
        ip[8] = 64;
        ip[9] = 6;
        let (from, to, src, dst): (_, _, u16, u16) = if flags == 0x12 {
            (2, 1, 8443, 30000)
        } else {
            (1, 2, 30000, 8443)
        };
        ip[12..20].copy_from_slice(&[10, from, 0, 1, 10, to, 0, 1]);
        ip[20..22].copy_from_slice(&src.to_be_bytes());
        ip[22..24].copy_from_slice(&dst.to_be_bytes());
        ip[24..28].copy_from_slice(&seq.to_be_bytes());
        ip[28..32].copy_from_slice(&ack.to_be_bytes());
        ip[32] = 0x50;
        ip[33] = flags;
        ip[40..].copy_from_slice(payload);
        ip
    }

    fn established_tcp(dir: &Path) -> (TcpSide, TcpSide, Identity) {
        let (mut a, mut b, _, issuer) = pending_with_issuer(dir);
        finish_handshake(&mut a, &mut b, 2);
        let (mut a, mut b) = (TcpSide::new(a), TcpSide::new(b));
        a.transmit(&mut b, &tcp(2, 10, 0, &[]), 3).unwrap();
        b.transmit(&mut a, &tcp(0x12, 50, 11, &[]), 4).unwrap();
        a.transmit(&mut b, &tcp(0x10, 11, 51, b"abc"), 5).unwrap();
        (a, b, issuer)
    }

    #[test]
    fn tcp_survives_noise_replacement_and_original_grant_expiry() {
        let dir = TempDir::new("bee-tcp-renew");
        let (mut a, mut b, issuer) = established_tcp(dir.path());
        let old = only_link(&a.node).active.as_ref().unwrap();
        let (label, session) = (old.local_label, old.forwarding());
        let original = only_link(&b.node).active.as_ref().unwrap().endpoint.address;
        let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        replacement.set_nonblocking(true).unwrap();
        let address = replacement.local_addr().unwrap();
        assert_ne!(address, original);
        a.node.transports.sockets[0] = replacement.into();
        renew_grants(&mut a.node, &mut b.node, &issuer);
        start_handshake(&mut a.node, &mut b.node, 2000);
        finish_handshake(&mut a.node, &mut b.node, 2002);
        let new = only_link(&a.node).active.as_ref().unwrap();
        assert_eq!(
            only_link(&b.node).active.as_ref().unwrap().endpoint.address,
            address
        );
        assert_ne!(new.local_label, label);
        assert_ne!(new.session.data.epoch, session.data_epoch);
        assert_eq!(session.identity, new.forwarding().identity);
        assert_eq!(session.authorized_until, WALL + 200);
        assert!(session.expires_at_ms < 201_000);
        for (i, now) in [2003, 199_999, 200_001, 201_000].into_iter().enumerate() {
            if i == 1 {
                maintain_dynamic_pair(&mut a.node, &mut b.node, 2002 + KEEPALIVE_INTERVAL_MS, now);
            }
            a.transmit(
                &mut b,
                &tcp(0x18, 14 + i as u32 * 256, 51, &[i as u8; 256]),
                now,
            )
            .unwrap();
        }
    }

    #[test]
    fn tcp_rejects_changed_authorization_or_interrupted_renewal() {
        for change in ["declaration", "address", "ticket", "expired"] {
            let dir = TempDir::new("bee-tcp-reauthorize");
            let (mut a, mut b, issuer) = established_tcp(dir.path());
            let old = only_link(&a.node).active.as_ref().unwrap().forwarding();
            let mut now = 2000;
            match change {
                "declaration" => {
                    // 模拟首代已经批准另一份声明，保持下一代实际握手与信任配置一致。
                    let previous = &mut only_link_mut(&mut a.node)
                        .active
                        .as_mut()
                        .unwrap()
                        .local_grant;
                    previous.declaration[0] ^= 1;
                    *previous = previous.clone().sign(&issuer).unwrap();
                }
                "address" => only_link_mut(&mut a.node).local_grant.addresses[0].generation += 1,
                "ticket" => only_link_mut(&mut b.node).local_grant.ticket_revision += 1,
                "expired" => {
                    now = old.expires_at_ms + 1000;
                    for node in [&mut a.node, &mut b.node] {
                        node.reap_dynamic_peering_sessions(WALL + 200, old.expires_at_ms);
                    }
                }
                _ => unreachable!(),
            }
            renew_grants(&mut a.node, &mut b.node, &issuer);
            start_handshake(&mut a.node, &mut b.node, now);
            finish_handshake(&mut a.node, &mut b.node, now + 2);
            let link = only_link(&a.node);
            assert_ne!(
                old.identity,
                link.active.as_ref().unwrap().forwarding().identity,
                "{change}"
            );
            assert!(link.retiring.is_none());
            assert!(
                matches!(
                    a.transmit(&mut b, &tcp(0x18, 14, 51, b"def"), now + 3),
                    Err(Error::Rpc(RpcFailure::PeeringFirewallDenied))
                ),
                "{change}"
            );
        }
    }

    #[test]
    fn rotation_preserves_packets_and_limits_the_previous_approval() {
        use bee_core::management::{Action, Op, OperationClaims, PERMANENT, PeeringApproval};
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = TempDir::new("bee-rotation");
        let root = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let issuer = Identity::generate().unwrap();
        let local = declaration(
            &root,
            &other,
            &issuer,
            GrantPurpose::PublisherToRecipient,
            WALL + 900,
        );
        let remote = declaration(
            &other,
            &root,
            &issuer,
            GrantPurpose::RecipientToPublisher,
            WALL + 900,
        );
        let next = ExportDeclaration {
            version: 2,
            expires: WALL + 1800,
            ..remote.clone()
        }
        .sign(&other)
        .unwrap();
        let ([mut a, mut b], context, root, _) =
            setup_with_roots(dir.path(), root, other, Some([&local, &remote]));
        a.peering.peers.clear();
        b.peering.peers.clear();
        let mut left = dynamic_grant(&a.identity, &issuer, &local);
        let right = dynamic_grant(&b.identity, &issuer, &remote);
        let old = a
            .authorize_dynamic_peering(
                dynamic_expectation(&right),
                remote.issuer,
                remote.clone(),
                &observed(&a, &remote),
                WALL,
            )
            .unwrap();
        let trust = b
            .authorize_dynamic_peering(
                dynamic_expectation(&left),
                local.issuer,
                local.clone(),
                &observed(&b, &local),
                WALL,
            )
            .unwrap();
        a.configure_dynamic_peering_initiator(
            left.clone(),
            old.clone(),
            b.addresses().unwrap(),
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        b.configure_dynamic_peering_receiver(right.clone(), trust, import_prefixes(), prefixes())
            .unwrap();
        start_handshake(&mut a, &mut b, 0);
        finish_handshake(&mut a, &mut b, 2);
        let identity = only_link(&a).active.as_ref().unwrap().forwarding().identity;
        let send = |a: &mut Node, b: &mut Node, now| {
            let ip = packet(64);
            a.send_peering_ip(context, &ip, WALL, now).unwrap();
            deliver(b, now);
            assert_eq!(b.receive_peering_ip(WALL, now).unwrap().packet, ip);
        };
        send(&mut a, &mut b, 3);
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let mut store = observed(&a, &remote);
        let obs = write("observations", &store.encode());
        let data = next.encode().unwrap();
        let digest = peering_content_digest(&data);
        let mut fresh = right.clone();
        fresh.version = next.version;
        fresh.sequence += 1;
        fresh.declaration = digest;
        let fresh = fresh.sign(&issuer).unwrap();
        only_link_mut(&mut a).watch_import(
            write("declaration", &data),
            obs.clone(),
            write("expectation", &dynamic_expectation(&fresh).encode()),
        );
        assert_eq!(only_link(&a).rotation_status(WALL, 4).phase, "active");
        let state = a.authorized_config().unwrap();
        let key = observation_key(&next);
        store
            .observe(
                key,
                PeeringVersion {
                    generation: 1,
                    version: 2,
                },
                digest,
                state,
            )
            .unwrap();
        let op = Op::signed(
            &root,
            OperationClaims {
                network: local.publisher,
                epoch: 1,
                author_seq: state.next_root_sequence().unwrap(),
                issued: WALL,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: vec![],
            },
            Action::PeeringApproval(PeeringApproval {
                import_key: old.approval_key,
                generation: 1,
                version: 2,
                digest,
                limits: digest,
                expected_op: old.approval_op,
                enabled: true,
            }),
        )
        .unwrap();
        let version = a.address_view().unwrap().version;
        a.attach_management_signer(root).unwrap();
        a.submit_config(op, WALL, 5).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            a.management_tick(WALL, 5).unwrap();
            assert_eq!(a.address_view().unwrap().version, version);
            send(&mut a, &mut b, 5);
            if old.check_approval(&a).is_err() {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
        }
        assert_eq!(only_link(&a).rotation_status(WALL, 6).phase, "pending");
        assert!(a.refresh_import(context, WALL).is_err());
        store
            .clear_denial(key, a.authorized_config().unwrap())
            .unwrap();
        store.save(&obs).unwrap();
        a.refresh_import(context, WALL).unwrap();
        let link = only_link(&a);
        assert_eq!(link.rotation_status(WALL, 7).phase, "dual_open");
        for grant in [&right, &fresh] {
            let trust = link.handshake_trust(grant, WALL, 7).unwrap();
            bee_core::peering::verify_for_network(grant, &trust.expected, WALL).unwrap();
            trust.check_grant(&a, grant, WALL, 7).unwrap();
        }
        let published = a.access_gate.management_view.as_ref().unwrap();
        let deadline = published.now + (WALL + 360 - published.wall) * 1000;
        assert!(
            old.check_live_approval(&a, WALL + 359, deadline - 1)
                .is_ok()
        );
        assert!(old.check_live_approval(&a, WALL + 360, 7).is_err());
        assert!(old.check_live_approval(&a, WALL, deadline).is_err());
        send(&mut b, &mut a, 8);
        only_link_mut(&mut b).rotating_local(right.declaration, digest);
        b.replace_local_peering_grant(context, fresh).unwrap();
        left.sequence += 1;
        a.replace_local_peering_grant(context, left.sign(&issuer).unwrap())
            .unwrap();
        start_handshake(&mut a, &mut b, 10);
        send(&mut a, &mut b, 12);
        finish_handshake(&mut a, &mut b, 13);
        send(&mut b, &mut a, 14);
        assert_eq!(
            only_link(&a).active.as_ref().unwrap().forwarding().identity,
            identity
        );
        assert!(only_link(&a).handshake_trust(&right, WALL, 15).is_err());
        a.reap_dynamic_peering_sessions(WALL, 11_000);
        assert!(old.check_live_approval(&a, WALL, 11_002).is_err());
        // 旧凭据本身仍在有效期内，退役后由当前委派明确拒绝。
        right.verify_signature_at(WALL + 11).unwrap();
        let trust = only_link(&a)
            .handshake_trust(&right, WALL + 11, 11_002)
            .unwrap();
        assert!(bee_core::peering::verify_for_network(&right, &trust.expected, WALL + 11).is_err());
        send(&mut a, &mut b, 11_003);
    }

    #[test]
    fn renewal_delivers_every_packet_across_ready_and_uses_the_decrypting_grant() {
        use crate::service::bridge::Bridge;
        let dir = TempDir::new("bee-renew-data");
        let (mut a, mut b, context, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        let link = only_link(&b);
        let id = link.id;
        let old = link.active.as_ref().unwrap();
        let old_epoch = old.session.data.epoch;
        let old_forwarding = old.forwarding();
        let old_grant = old.session.grant.clone();
        let ip = |n| {
            let mut ip = packet(64);
            ip[12..16].copy_from_slice(&[10, 1, 0, 1]);
            ip[16..20].copy_from_slice(&[10, 2, 0, 1]);
            ip[63] = n;
            ip
        };
        a.send_peering_ip(context, &ip(0), WALL, 3).unwrap();
        deliver(&mut b, 3);
        assert_eq!(b.receive_peering_ip(WALL, 3).unwrap().packet, ip(0));
        renew_grants(&mut a, &mut b, &issuer);
        // DNS 指向尚未握手的新地址时，原会话仍须能按期换钥。
        let stale = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        only_link_mut(&mut a).endpoints.clear();
        a.refresh_gateway_candidates(context, vec![stale.local_addr().unwrap()], 4);
        assert!(only_link(&a).dial_dns());
        // 持续出站不能推迟续签。第一个包留在 inbox，第二个包留在网络中。
        a.send_peering_ip(context, &ip(1), WALL, 1999).unwrap();
        deliver(&mut b, 1999);
        start_handshake(&mut a, &mut b, 2000);
        a.send_peering_ip(context, &ip(2), WALL, 2002).unwrap();
        let (source, mut late) = datagram(&b);
        deliver(&mut a, 2003);
        // 此时发起方已切换，接收方还在用旧 Label 发送。
        b.send_peering_ip(context, &packet(48), WALL, 2004).unwrap();
        deliver(&mut a, 2004);
        assert_eq!(a.receive_peering_ip(WALL, 2004).unwrap().packet, packet(48));
        // 最终 READY 和新 DATA 进入同一轮 UDP 读取，直到这一批处理完才执行 tick。
        a.send_peering_ip(context, &ip(3), WALL, 2005).unwrap();
        let ready = deliver(&mut b, 2005);
        assert_eq!(
            SignedFrame::decode(&ready, UDP_MAX)
                .unwrap()
                .header
                .message_type,
            0x02
        );
        let down = deliver(&mut b, 2005);
        let frame = SignedFrame::decode(&down, UDP_MAX).unwrap();
        assert_eq!(
            frame.header.message_type,
            bee_wire::control::CROSS_LINK_CODE
        );
        let payload = bee_wire::control::decode_cross_link(frame.payload).unwrap();
        let record = bee_core::topology::Record::decode(payload.record).unwrap();
        assert!(matches!(
            record.body,
            bee_core::topology::Body::CrossLink { up: false, .. }
        ));
        let data = deliver(&mut b, 2005);
        assert_eq!(classify(&data), FrameKind::Data);
        receive_down(&mut a, 2005);
        b.peering_dynamic_tick(WALL, 2005).unwrap();
        let new = b.peering.dynamic_session(context).unwrap();
        let new_epoch = new.session.data.epoch;
        assert_ne!(old_epoch, new_epoch);
        assert_eq!(old_forwarding.identity, new.forwarding().identity);
        assert_eq!(old_forwarding.generation + 1, new.forwarding().generation);
        assert_eq!(new.session.grant.sequence, old_grant.sequence + 1);
        assert_eq!(
            b.peering_forwarding_session(context, WALL, 2005).unwrap(),
            new.forwarding()
        );
        let now = 2005 + HALF_OPEN_TTL_MS - 1;
        b.datagram_at(0, source, &mut late, WALL, now, true)
            .unwrap();
        for (n, epoch) in [(1, old_epoch), (3, new_epoch), (2, old_epoch)] {
            let received = b.receive_peering_ip(WALL, now).unwrap();
            assert_eq!(received.packet, ip(n));
            assert_eq!(received.epoch, epoch);
            let ingress = b.dynamic_ingress_session(id, epoch, (WALL, now)).unwrap();
            if epoch == old_epoch {
                assert_eq!(ingress.grant, &old_grant);
                assert_eq!(ingress.forwarding, old_forwarding);
            } else {
                assert_eq!(ingress.grant.sequence, old_grant.sequence + 1);
            }
            // 无 TUN 的测试桥在检查完来源和路由后才会拒绝空的本地地址表。
            assert!(matches!(
                Bridge::peering_test_ingress(&mut b, received, (WALL, now)),
                Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied))
            ));
        }
        assert!(b.peering.inbox.is_empty());
    }

    #[test]
    fn retiring_deadline_rejects_late_data_and_removes_only_its_inbox_and_fragments() {
        let dir = TempDir::new("bee-renew-expire");
        let (mut a, mut b, context, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        let old = b.peering.dynamic_session(context).unwrap();
        let (label, epoch) = (old.local_label, old.session.data.epoch);
        let id = old.instance.link;
        a.send_peering_ip(context, &packet(24), WALL, 3).unwrap();
        deliver(&mut b, 3);
        a.send_peering_ip(context, &packet(1400), WALL, 4).unwrap();
        deliver(&mut b, 4);
        assert_eq!(b.reassembler.resources().0, 1);
        let (source, mut late) = datagram(&b);
        renew_grants(&mut a, &mut b, &issuer);
        start_handshake(&mut a, &mut b, 2000);
        finish_handshake(&mut a, &mut b, 2002);
        a.send_peering_ip(context, &packet(40), WALL, 2003).unwrap();
        deliver(&mut b, 2003);
        let deadline = 2002 + HALF_OPEN_TTL_MS;
        assert_eq!(
            b.path_runtime.paths.labels.get(label).unwrap().state,
            LabelState::Active
        );
        assert_eq!(b.peering.inbox.len(), 2);
        assert!(
            b.dynamic_ingress_session(id, epoch, (WALL, deadline))
                .is_err()
        );
        assert!(
            b.datagram_at(0, source, &mut late, WALL, deadline, true)
                .is_err()
        );
        assert_eq!(
            b.path_runtime.paths.labels.get(label).unwrap().state,
            LabelState::Draining
        );
        assert_eq!(b.reassembler.resources(), (0, 0));
        assert_eq!(b.peering.inbox.len(), 1);
        assert_eq!(
            b.receive_peering_ip(WALL, deadline).unwrap().packet,
            packet(40)
        );
        assert!(b.trust.is_external(&a.id()));
        assert_eq!(b.peering_routes().len(), 1);
    }

    #[test]
    fn repeated_renewals_hold_two_receive_channels_and_release_quarantined_slots() {
        let dir = TempDir::new("bee-renew-budget");
        let (mut a, mut b, context, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        for round in 1..=3 {
            let now = round * 2000;
            let old = b.peering.dynamic_session(context).unwrap().local_label;
            a.send_peering_ip(context, &packet(20), WALL, now - 1)
                .unwrap();
            deliver(&mut b, now - 1);
            renew_grants(&mut a, &mut b, &issuer);
            start_handshake(&mut a, &mut b, now);
            assert_eq!(b.peering.sessions(), if round == 1 { 2 } else { 3 });
            finish_handshake(&mut a, &mut b, now + 2);
            assert_eq!(
                only_link(&b).retiring.as_ref().unwrap().channel.local_label,
                old
            );
            assert_eq!(b.peering.inbox.len(), 1);
            for node in [&a, &b] {
                assert_eq!(node.peering.sessions(), 2);
                assert_eq!(node.peering_routes().len(), 1);
                let labels = &node.path_runtime.paths.labels;
                assert_eq!(labels.occupied(), round as usize + 1);
                assert_eq!(
                    labels
                        .bindings()
                        .filter(|(_, b)| b.state == LabelState::Active)
                        .count(),
                    2
                );
            }
        }
        for node in [&mut a, &mut b] {
            node.reap_dynamic_peering_sessions(WALL, 6002 + HALF_OPEN_TTL_MS);
            assert_eq!(node.peering.sessions(), 1);
            assert!(node.peering.inbox.is_empty());
            node.reap_dynamic_peering_sessions(WALL + 230, 236_002);
            assert_eq!(node.peering.sessions(), 0);
            assert!(!node.trust.is_external(&only_link(node).id.remote_node));
            node.path_runtime.paths.labels.reap_ms(236_002 + 240_000);
            assert_eq!(node.path_runtime.paths.labels.occupied(), 0);
        }
    }

    #[test]
    fn changed_route_rejects_replacement_before_final_ready() {
        let dir = TempDir::new("bee-renew-route");
        let (mut a, mut b, context, issuer) = pending_with_issuer(dir.path());
        finish_handshake(&mut a, &mut b, 2);
        let old = a.peering.dynamic_session(context).unwrap().instance;
        renew_grants(&mut a, &mut b, &issuer);
        start_handshake(&mut a, &mut b, 2000);
        let (source, mut ready) = datagram(&a);
        a.peering.routes[0].local_gateway = b.id();
        assert!(matches!(
            a.datagram_at(0, source, &mut ready, WALL, 2002, true),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        assert_eq!(a.peering.dynamic_session(context).unwrap().instance, old);
        assert!(only_link(&a).retiring.is_none());
        assert_eq!(
            a.path_runtime
                .paths
                .labels
                .get(pending(&a).local_label)
                .unwrap()
                .state,
            LabelState::Pending
        );
        a.peering.routes[0].local_gateway = a.id();
        a.send_peering_ip(context, &packet(64), WALL, 2003).unwrap();
        assert_eq!(classify(&deliver(&mut b, 2003)), FrameKind::Data);
        assert_eq!(b.receive_peering_ip(WALL, 2003).unwrap().packet, packet(64));
    }

    #[test]
    fn file_renewal_pins_authorization_and_preserves_active_session_on_failure() {
        use crate::service::runtime::refresh_grant_file;
        use std::{fs, os::unix::fs::PermissionsExt};
        let dir = TempDir::new("bee-renew-file");
        let (mut a, mut b, mut next, trust, issuer) = peering_dynamic_fixture(dir.path());
        let mut old = next.clone();
        old.expires -= 10;
        let old = old.sign(&issuer).unwrap();
        a.configure_dynamic_peering_initiator(
            old.clone(),
            trust,
            b.addresses().unwrap(),
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        let context = only_link(&a).id.context().unwrap();
        start_handshake(&mut a, &mut b, 0);
        finish_handshake(&mut a, &mut b, 2);
        let file = dir.path().join("grant");
        next.not_before = WALL + 140;
        next.sequence += 1;
        let next = next.sign(&issuer).unwrap();
        let mut changed = next.clone();
        changed.addresses[0].generation += 1;
        fs::write(&file, changed.sign(&issuer).unwrap().encode().unwrap()).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            refresh_grant_file(&mut a, context, &file, WALL + 140),
            Err(Error::Rpc(RpcFailure::PeeringGrantUntrusted))
        ));
        let mut invalid = next.clone();
        invalid.signature[0] ^= 1;
        fs::write(&file, invalid.encode().unwrap()).unwrap();
        assert!(matches!(
            refresh_grant_file(&mut a, context, &file, WALL + 140),
            Err(Error::Rpc(RpcFailure::BadSignature))
        ));
        assert_eq!(only_link(&a).local_grant.sequence, old.sequence);
        fs::write(&file, next.encode().unwrap()).unwrap();
        refresh_grant_file(&mut a, context, &file, WALL + 140).unwrap();
        assert_eq!(only_link(&a).local_grant, next);
        assert_eq!(only_link(&a).next_attempt_ms, 0);
        assert_eq!(
            a.peering
                .dynamic_session(context)
                .unwrap()
                .local_grant
                .sequence,
            old.sequence
        );
    }

    #[test]
    fn dynamic_failed_replacement_keeps_old_label_and_data() {
        let dir = TempDir::new("bee-dynamic-failed-replacement");
        let (mut a, mut b, context) = pending_pair(dir.path());
        exchange_ready(&mut a, &mut b, 2);
        b.peering_dynamic_tick(WALL, 2).unwrap();
        let link = only_link(&a);
        let old = link.active.as_ref().unwrap().instance;
        let grant = link.local_grant.clone();
        let trust = link.trust.clone();
        a.limits.labels = 1;
        let attempt = a
            .start_dynamic_peering([2; 6], grant, trust, b.addresses().unwrap()[0], WALL, 100)
            .unwrap();
        deliver(&mut b, 100);
        let (source, bytes) = datagram(&a);
        assert!(matches!(
            a.finish_dynamic_peering(attempt, source, &bytes, WALL, 101),
            Err(Error::Rpc(RpcFailure::PeeringSessionResourceLimited))
        ));
        assert_eq!(only_link(&a).active.as_ref().unwrap().instance, old);
        assert!(only_link(&a).attempt.is_none());
        let status = mapping(&a, 101);
        assert_eq!(status["handshake"], "established");
        assert_eq!(
            status["last_rejection"],
            "The peering session resource limit was reached"
        );
        assert_eq!(a.path_runtime.paths.labels.occupied(), 1);
        a.send_peering_ip(context, &packet(20), WALL, 102).unwrap();
        deliver(&mut b, 102);
        assert_eq!(b.receive_peering_ip(WALL, 102).unwrap().packet, packet(20));
    }

    #[test]
    fn dynamic_ready_timeout_revokes_pending_labels_on_both_clocks() {
        let dir = TempDir::new("bee-dynamic-ready-expiration");
        let (mut a, mut b, context) = pending_pair(dir.path());
        let (_, mut ready) = datagram(&a);
        for (node, wall, now) in [(&mut a, WALL, 3000), (&mut b, WALL + 200, 2)] {
            let label = pending(node).local_label;
            node.peering_dynamic_tick(wall, now).unwrap();
            assert!(only_link(node).attempt.is_none());
            assert!(node.peering.dynamic_session(context).is_none());
            assert_eq!(
                node.path_runtime.paths.labels.get(label).unwrap().state,
                LabelState::Draining
            );
        }
        assert!(
            a.datagram_at(0, b.addresses().unwrap()[0], &mut ready, WALL, 3000, true)
                .is_err()
        );
    }

    #[test]
    fn dynamic_control_checks_roles_even_when_context_matches() {
        let dir = TempDir::new("bee-dynamic-control-roles");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let (_, first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        let frame = SignedFrame::decode(&first, UDP_MAX).unwrap();
        let mut payload =
            Payload::decode_peering(frame.header.message_type, frame.payload).unwrap();
        let Payload::PeeringSignal { instance, .. } = &mut payload else {
            unreachable!()
        };
        let mut remote = SessionInstance::decode(instance.as_ref()).unwrap();
        std::mem::swap(&mut remote.link.local_role, &mut remote.link.remote_role);
        assert_eq!(remote.link.context().unwrap().bytes(), *frame.network);
        **instance = remote.encode().unwrap();
        let mut bytes = a
            .signer
            .encode_context(&a.identity, *frame.network, b.id(), &payload, WALL)
            .unwrap();
        bytes[6] = 1;
        assert!(matches!(
            b.datagram_at(0, source, &mut bytes, WALL, 0, true),
            Err(Error::Invalid("BAD_PEERING_CONTROL"))
        ));
        assert!(only_link(&b).attempt.is_none());
    }

    #[test]
    fn dynamic_route_failure_keeps_registered_initiator() {
        let dir = TempDir::new("bee-dynamic-route-failure");
        let (mut a, mut b, local, trust, _) = peering_dynamic_fixture(dir.path());
        let endpoints = b.addresses().unwrap();
        let context = a
            .register_dynamic_link(DynamicLinkConfig {
                transit_grants: Vec::new(),
                local_declaration: None,
                local_grant: local.clone(),
                trust,
                endpoints: endpoints.clone(),
                export_prefixes: prefixes(),
                import_prefixes: vec![CidrPrefix::new([10, 2, 0, 2].into(), 32).unwrap()],
            })
            .unwrap();
        a.peering_dynamic_tick(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        assert!(matches!(
            a.datagram_at(0, source, &mut buffer[..n], WALL, 1, true),
            Err(Error::Rpc(RpcFailure::PeeringImportNotGranted))
        ));
        let link = &a.peering.dynamic_links[&context.bytes()];
        assert_eq!(link.local_grant, local);
        assert_eq!(link.endpoints, endpoints);
        assert!(link.attempt.is_none());
        assert!(a.peering_routes().is_empty());
    }

    #[test]
    fn peering_dynamic_initiator_rejects_wrong_direction() {
        let dir = TempDir::new("bee-dynamic-initiator-direction");
        let (mut a, b, local, remote, _) = peering_dynamic_fixture(dir.path());
        assert!(matches!(
            a.configure_dynamic_peering_initiator(
                only_link(&b).local_grant.clone(),
                only_link(&b).trust.clone(),
                vec![b.addresses().unwrap()[0]],
                prefixes(),
                prefixes(),
            ),
            Err(Error::Invalid("BAD_PEERING_CONTEXT"))
        ));
        assert!(matches!(
            a.configure_dynamic_peering_initiator(
                local,
                remote.clone(),
                vec![],
                prefixes(),
                prefixes(),
            ),
            Err(Error::Invalid("BAD_PEERING_CONTEXT"))
        ));
    }

    #[test]
    fn receiver_punches_from_mesh_socket_without_stun_or_peer_state() {
        use bee_wire::stun::is_binding_request;
        let dir = TempDir::new("bee-direct-punch");
        let (mut left, mut right, _) = dynamic_pair(dir.path(), WALL + 300);
        let alternate = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        alternate.set_nonblocking(true).unwrap();
        let alternate_addr = alternate.local_addr().unwrap();
        let a_addr = left.node.addresses().unwrap()[0];
        let b_addr = right.node.addresses().unwrap()[0];
        let context = left
            .node
            .register_dynamic_link(link_config(&left, vec![b_addr]))
            .unwrap();
        right
            .node
            .register_dynamic_link(link_config(&right, vec![a_addr, alternate_addr]))
            .unwrap();
        let (mut a, mut b) = (left.node, right.node);
        b.peering_dynamic_tick(WALL, 0).unwrap();
        let (source, mut request) = datagram(&a);
        assert_eq!(source, b_addr);
        assert!(is_binding_request(&request));
        a.datagram_at(0, source, &mut request, WALL, 0, true)
            .unwrap();
        for node in [&mut a, &mut b] {
            assert!(only_link(node).attempt.is_none());
            assert!(only_link(node).active.is_none());
            assert!(node.peering_routes().is_empty());
            assert!(!node.trust.is_external(&only_link(node).id.remote_node));
            assert_eq!(node.path_runtime.paths.labels.occupied(), 0);
            assert_eq!(node.stats.stun_requests, 0);
            assert_eq!(node.stats.stun_replies, 0);
            assert!(node.stun_observations(0).is_empty());
        }
        assert_eq!(a.stats.udp_sent_frames, 0);
        assert_eq!(only_link(&a).next_attempt_ms, 0);
        b.peering_dynamic_tick(WALL, PUNCH_INTERVAL_MS - 1).unwrap();
        assert_eq!(b.stats.udp_sent_frames, 1);
        b.peering_dynamic_tick(WALL, PUNCH_INTERVAL_MS).unwrap();
        let mut buf = [0; 64];
        let (n, source) = alternate.recv_from(&mut buf).unwrap();
        assert_eq!(source, b_addr);
        assert!(is_binding_request(&buf[..n]));
        b.peering_dynamic_tick(WALL, 2 * PUNCH_INTERVAL_MS).unwrap();
        assert!(is_binding_request(&deliver(&mut a, 6000)));

        a.peering_dynamic_tick(WALL, 6001).unwrap();
        deliver(&mut b, 6001);
        deliver(&mut a, 6001);
        deliver(&mut b, 6001);
        exchange_ready(&mut a, &mut b, 6002);
        b.peering_dynamic_tick(WALL, 6002).unwrap();
        let entry = b.peering.dynamic_session(context).unwrap();
        let (pinned, instance) = (entry.endpoint, entry.instance);
        assert_eq!(pinned.address, a_addr);
        assert_eq!(pinned.socket, 0);
        let sent = b.stats.udp_sent_frames;
        b.datagram_at(0, alternate_addr, &mut request, WALL, 7000, true)
            .unwrap();
        b.peering_dynamic_tick(WALL, 6002 + KEEPALIVE_INTERVAL_MS - 1)
            .unwrap();
        let entry = b.peering.dynamic_session(context).unwrap();
        assert_eq!(entry.instance, instance);
        assert_eq!(entry.endpoint, pinned);
        assert_eq!(entry.last_active_ms, 6002);
        assert_eq!(b.stats.udp_sent_frames, sent);
        b.peering_dynamic_tick(WALL, 6002 + KEEPALIVE_INTERVAL_MS)
            .unwrap();
        let (source, keepalive) = datagram(&a);
        assert_eq!(source, b_addr);
        assert_eq!(
            SignedFrame::decode(&keepalive, UDP_MAX)
                .unwrap()
                .header
                .message_type,
            0x04
        );
        assert_eq!(b.stats.udp_sent_frames, sent + 1);
        assert_eq!(b.stats.stun_requests, 0);
        assert_eq!(
            b.peering.dynamic_session(context).unwrap().last_active_ms,
            6002
        );
    }

    #[test]
    fn failed_admit_does_not_accelerate_receiver_punches() {
        let dir = TempDir::new("bee-direct-punch-retry");
        let (mut left, mut right, _) = dynamic_pair(dir.path(), WALL + 300);
        left.node
            .register_dynamic_link(link_config(&left, right.node.addresses().unwrap()))
            .unwrap();
        right
            .node
            .register_dynamic_link(link_config(&right, left.node.addresses().unwrap()))
            .unwrap();
        let (mut a, mut b) = (left.node, right.node);
        b.peering_dynamic_tick(WALL, 0).unwrap();
        assert!(bee_wire::stun::is_binding_request(&deliver(&mut a, 0)));
        a.peering_dynamic_tick(WALL, 1).unwrap();
        deliver(&mut b, 1);
        deliver(&mut a, 2);
        let (source, mut admit) = datagram(&b);
        let output = std::mem::replace(&mut b.output, crate::Bucket::new(1, 1));
        assert!(matches!(
            b.datagram_at(0, source, &mut admit, WALL, 3, true),
            Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited))
        ));
        b.output = output;
        let sent = b.stats.udp_sent_frames;
        b.peering_dynamic_tick(WALL, PUNCH_INTERVAL_MS - 1).unwrap();
        assert_eq!(b.stats.udp_sent_frames, sent);
        b.peering_dynamic_tick(WALL, 3 + PUNCH_INTERVAL_MS).unwrap();
        assert!(bee_wire::stun::is_binding_request(&datagram(&a).1));
    }

    #[test]
    fn consistent_stun_change_restarts_the_initiator_with_a_passive_gateway() {
        let dir = TempDir::new("bee-dynamic-stun-change");
        let (mut a, mut b, context) = pending_pair(dir.path());
        assert!(only_link(&b).endpoints.is_empty());
        let servers = ["127.0.0.1:0", "127.0.0.2:0"]
            .map(|address| std::net::UdpSocket::bind(address).unwrap());
        let observe = |node: &mut Node, index: usize, ip: &str, now: u64| {
            let source = servers[index].local_addr().unwrap();
            let tx = node.begin_stun(0, source, now).unwrap();
            let external =
                SocketAddr::new(ip.parse().unwrap(), node.addresses().unwrap()[0].port());
            let reply = bee_wire::stun::binding_success(&tx, external);
            node.stun_at(0, source, &reply, now).unwrap().unwrap();
        };
        observe(&mut a, 0, "192.0.2.1", 1);
        observe(&mut a, 1, "192.0.2.1", 2);
        finish_handshake(&mut a, &mut b, 3);
        let original = only_link(&a).active.as_ref().unwrap().instance;
        observe(&mut a, 0, "192.0.2.2", 5);
        a.peering_dynamic_tick(WALL, 5).unwrap();
        assert!(only_link(&a).attempt.is_none());
        observe(&mut a, 1, "192.0.2.2", 6);
        start_handshake(&mut a, &mut b, 6);
        assert_eq!(only_link(&a).active.as_ref().unwrap().instance, original);
        finish_handshake(&mut a, &mut b, 8);
        assert_ne!(only_link(&a).active.as_ref().unwrap().instance, original);
        observe(&mut a, 0, "192.0.2.2", 9);
        a.peering_dynamic_tick(WALL, 9).unwrap();
        assert!(only_link(&a).attempt.is_none());
        a.send_peering_ip(context, &packet(20), WALL, 10).unwrap();
        deliver(&mut b, 10);
        assert_eq!(b.receive_peering_ip(WALL, 10).unwrap().packet, packet(20));
    }

    #[test]
    fn outgoing_data_does_not_defer_authenticated_keepalive_and_output_denial_is_rate_limited() {
        let dir = TempDir::new("bee-direct-keepalive");
        let (mut a, mut b, context) = pending_pair(dir.path());
        exchange_ready(&mut a, &mut b, 2);
        b.peering_dynamic_tick(WALL, 2).unwrap();
        a.send_peering_ip(context, &packet(20), WALL, 5000).unwrap();
        deliver(&mut b, 5000);
        let sent = a.stats.udp_sent_frames;
        let due = 2 + KEEPALIVE_INTERVAL_MS;
        a.peering_dynamic_tick(WALL, due - 1).unwrap();
        assert_eq!(a.stats.udp_sent_frames, sent);
        a.peering_dynamic_tick(WALL, due).unwrap();
        deliver(&mut b, due);
        let mut ack = deliver(&mut a, due);
        let deadline = due + super::super::KEEPALIVE_TIMEOUT_MS;
        assert_eq!(
            a.peering
                .dynamic_session(context)
                .unwrap()
                .keepalive
                .deadline,
            deadline
        );
        assert!(
            a.datagram_at(0, b.addresses().unwrap()[0], &mut ack, WALL, due + 1, true)
                .is_err()
        );
        assert_eq!(a.stats.udp_sent_frames, sent + 1);
        assert_eq!(
            only_link(&b).active.as_ref().unwrap().keepalive.next,
            2 + KEEPALIVE_INTERVAL_MS
        );
        // 较新的保活确认恢复后，先前签过名的 MTU 告警也不能重新降低优先级。
        let instance = a.peering.dynamic_session(context).unwrap().instance;
        let source = a.addresses().unwrap()[0];
        let mut probe = |blocked| {
            let payload = Keepalive::probe(instance.handshake_id, blocked).unwrap();
            a.encode_dynamic(instance.link, &payload, WALL)
                .unwrap()
                .to_vec()
        };
        let mut blocked = probe(true);
        let mut recovered = probe(false);
        b.datagram_at(0, source, &mut blocked, WALL, due, true)
            .unwrap();
        let entry = b.peering.dynamic_session(context).unwrap();
        assert!(entry.remote_mtu_blocked);
        assert!(!entry.deprioritized());
        b.datagram_at(0, source, &mut recovered, WALL, due, true)
            .unwrap();
        assert!(
            b.datagram_at(0, source, &mut blocked, WALL, due, true)
                .is_err()
        );
        assert!(
            !b.peering
                .dynamic_session(context)
                .unwrap()
                .remote_mtu_blocked
        );
        b.output = crate::Bucket::new(1, 1);
        assert!(matches!(
            b.peering_dynamic_tick(WALL, due),
            Err(Error::Rpc(RpcFailure::PeeringOutputRateLimited))
        ));
        b.peering_dynamic_tick(WALL, due + 1).unwrap();
        assert_eq!(
            only_link(&b).active.as_ref().unwrap().keepalive.next,
            due + KEEPALIVE_INTERVAL_MS
        );
        assert_eq!(
            b.peering.dynamic_session(context).unwrap().last_active_ms,
            5000
        );
        a.reap_dynamic_peering_sessions(WALL, deadline - 1);
        assert!(a.peering.dynamic_session(context).is_some());
        a.reap_dynamic_peering_sessions(WALL, deadline);
        assert!(a.peering.dynamic_session(context).is_none());
        assert!(a.peering_routes().is_empty());
    }

    #[test]
    fn peering_dynamic_tick_starts_attempt_and_retries_after_timeout() {
        let dir = TempDir::new("bee-dynamic-initiator-tick");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        a.configure_dynamic_peering_initiator(
            local,
            remote.clone(),
            vec![b.addresses().unwrap()[0]],
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        a.peering_dynamic_tick(WALL, 0).unwrap();
        assert!(only_link(&a).attempt.is_some());
        assert_eq!(classify(&deliver(&mut b, 1)), FrameKind::Control);
        // 单向丢包，接收方已回复，但发起方没收到。
        let _ = datagram(&a);
        a.peering_dynamic_tick(WALL, 3000).unwrap();
        assert!(only_link(&a).attempt.is_none());
        let waiting = mapping(&a, 3000);
        assert_eq!(waiting["handshake"], "waiting");
        assert_eq!(waiting["last_rejection"], "PEERING_HANDSHAKE_TIMEOUT");
        a.peering_dynamic_tick(WALL, 3999).unwrap();
        assert!(only_link(&a).attempt.is_none());
        a.peering_dynamic_tick(WALL, 4000).unwrap();
        assert!(only_link(&a).attempt.is_some());
        assert_eq!(mapping(&a, 4000)["handshake"], "handshaking");
        deliver(&mut b, 4001);
        deliver(&mut a, 4002);
        deliver(&mut b, 4003);
        finish_handshake(&mut a, &mut b, 4004);
        assert_eq!(mapping(&a, 4005)["handshake"], "established");
        assert_eq!(mapping(&b, 4005)["handshake"], "established");
    }

    #[test]
    fn peering_dynamic_automatically_registers_both_sessions() {
        let dir = TempDir::new("bee-dynamic-automatic");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        a.configure_dynamic_peering_initiator(
            local,
            remote.clone(),
            vec![b.addresses().unwrap()[0]],
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        a.peering_dynamic_tick(WALL, 0).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source, &mut buffer[..n], WALL, 0, true)
            .unwrap();
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.datagram_at(0, source, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        b.peering_dynamic_tick(WALL, 1).unwrap();
        let first = a.peering.dynamic_sessions().next().unwrap();
        let second = b.peering.dynamic_sessions().next().unwrap();
        assert_eq!(first.session.data.hash, second.session.data.hash);
        assert_eq!(first.session.hop.hash, second.session.hop.hash);

        // DNS 候选与当前身份独立。地址更新只发起替换，错误结果不能中断原会话。
        let context = first.instance.link.context().unwrap();
        let active = first.instance;
        let current = first.endpoint.address;
        only_link_mut(&mut a).endpoints.clear();
        a.refresh_gateway_candidates(
            context,
            vec![
                current,
                current,
                "10.2.0.1:51820".parse().unwrap(),
                a.addresses().unwrap()[0],
            ],
            2,
        );
        assert_eq!(only_link(&a).dns_candidates, [current]);
        a.peering_dynamic_tick(WALL, 2).unwrap();
        assert!(only_link(&a).attempt.is_none());
        let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = replacement.local_addr().unwrap();
        a.refresh_gateway_candidates(context, vec![target], 3);
        a.peering_dynamic_tick(WALL, 3).unwrap();
        assert_eq!(
            only_link(&a).attempt.as_ref().unwrap().endpoint().address,
            target
        );
        a.refresh_gateway_candidates(context, vec![], 4);
        a.peering_dynamic_tick(WALL, HALF_OPEN_TTL_MS + 4).unwrap();
        assert!(only_link(&a).attempt.is_none());
        assert_eq!(only_link(&a).active.as_ref().unwrap().instance, active);
        a.send_peering_ip(context, &packet(20), WALL, HALF_OPEN_TTL_MS + 5)
            .unwrap();
        // 握手确认可能先于 DATA 排队，由正常轮询处理整批数据报。
        b.poll(WALL, HALF_OPEN_TTL_MS + 5).unwrap();
        assert_eq!(
            b.receive_peering_ip(WALL, HALF_OPEN_TTL_MS + 5)
                .unwrap()
                .packet,
            packet(20)
        );
    }

    #[test]
    fn peering_dynamic_poll_installs_and_expires_routes_on_both_sides() {
        let dir = TempDir::new("bee-dynamic-poll");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        a.peering.peers.clear();
        b.peering.peers.clear();
        a.peering.endpoints.clear();
        b.peering.endpoints.clear();
        a.configure_dynamic_peering_initiator(
            local,
            remote.clone(),
            vec![b.addresses().unwrap()[0]],
            prefixes(),
            import_prefixes(),
        )
        .unwrap();
        for now in 0..4 {
            a.poll(WALL, now).unwrap();
            b.poll(WALL, now).unwrap();
        }
        let first = a.peering.dynamic_sessions().next().unwrap();
        let second = b.peering.dynamic_sessions().next().unwrap();
        assert_eq!(first.session.data.hash, second.session.data.hash);
        let expiry = first.credential_expires;
        let deadline = second.expires_at_ms;
        assert_eq!(a.peering_routes().len(), 1);
        assert_eq!(b.peering_routes().len(), 1);

        // 无后续流量时，发起方和纯接收方也应分别按两个时钟回收。
        a.poll(expiry, 4).unwrap();
        b.poll(WALL, deadline).unwrap();
        for node in [&a, &b] {
            assert!(node.peering.dynamic_sessions().next().is_none());
            assert!(node.peering_routes().is_empty());
        }
    }

    #[test]
    fn peering_dynamic_expiry_preserves_static_routes() {
        let dir = TempDir::new("bee-dynamic-static-routes");
        let (mut a, mut b, _) = peering_dynamic_registered(dir.path());
        let context = b.peering_routes()[0].context;
        assert!(a.peering.peers.contains_key(&context.bytes()));
        a.configure_peering_routes(vec![PeeringRoute {
            context,
            local_gateway: a.id(),
            export_prefixes: prefixes(),
            import_prefixes: import_prefixes(),
        }])
        .unwrap();
        let status = mapping(&a, 1);
        assert_eq!(status["role"], "gateway");
        assert_eq!(status["handshake"], "waiting");
        a.reap_dynamic_peering_sessions(WALL + 200, 2);
        assert!(a.peering.dynamic_sessions().next().is_none());
        assert_eq!(a.peering_routes()[0].context, context);

        // 普通成员的静态映射没有本机 peer 或会话。
        b.peering.peers.clear();
        let member = PeerContextId::derive(([3; 6], [4; 32]), ([5; 6], [6; 32])).unwrap();
        b.add_peering_route(PeeringRoute {
            context: member,
            local_gateway: [4; 32],
            export_prefixes: vec![CidrPrefix::new([10, 3, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, 4, 0, 0].into(), 24).unwrap()],
        })
        .unwrap();
        b.reap_dynamic_peering_sessions(WALL + 200, 2);
        assert_eq!(b.peering_routes().len(), 1);
        assert_eq!(b.peering_routes()[0].context, member);
    }

    #[test]
    fn peering_dynamic_opposite_roles_collide_without_displacing_live_session() {
        let dir = TempDir::new("bee-dynamic-shared-route");
        let (_, mut b, _) = peering_dynamic_registered(dir.path());
        b.peering.peers.clear();
        let live = only_link(&b).id;
        let context = live.context().unwrap();
        let mut config = DynamicLinkConfig {
            transit_grants: Vec::new(),
            local_declaration: None,
            trust: only_link(&b).trust.clone(),
            local_grant: only_link(&b).local_grant.clone(),
            endpoints: vec![],
            export_prefixes: prefixes(),
            import_prefixes: import_prefixes(),
        };
        std::mem::swap(
            &mut config.local_grant.purpose,
            &mut config.trust.expected.purpose,
        );
        assert!(matches!(
            b.register_dynamic_link(config),
            Err(Error::Rpc(RpcFailure::PeeringContextCollision))
        ));
        b.reap_dynamic_peering_sessions(WALL, 2);
        assert_eq!(b.peering.dynamic_sessions().count(), 1);
        assert_eq!(
            b.peering.dynamic_session(context).unwrap().instance.link,
            live
        );
        b.peering_forwarding_session(context, WALL, 2).unwrap();
        assert_eq!(b.peering_routes()[0].context, context);
        b.reap_dynamic_peering_sessions(WALL + 200, 3);
        assert!(b.peering_routes().is_empty());
    }

    #[test]
    fn peering_renewal_preserves_the_grant_sent_in_the_handshake() {
        let dir = TempDir::new("bee-renew-in-flight");
        let (mut a, mut b, local, remote, issuer) = peering_dynamic_fixture(dir.path());
        let context = only_link(&b).id.context().unwrap();
        let mut renewed = only_link(&b).local_grant.clone();
        let mut first_grant = renewed.clone();
        first_grant.expires = WALL + 50;
        b.replace_local_peering_grant(context, first_grant.sign(&issuer).unwrap())
            .unwrap();
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source, &mut first, WALL, 0, true).unwrap();
        renewed.sequence += 1;
        b.replace_local_peering_grant(context, renewed.sign(&issuer).unwrap())
            .unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source_b) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source_b, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source_a) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source_a, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        b.take_dynamic_peering_session(WALL, 1).unwrap().unwrap();
        let entry = b
            .dynamic_peering_sessions(None, None, WALL, 1)
            .next()
            .unwrap();
        assert_eq!(entry.credential_expires, WALL + 50);
        assert_eq!(entry.expires_at_ms, 50_001);
    }

    #[test]
    fn peering_unknown_source_completes_dynamic_handshake_with_initiator() {
        let dir = TempDir::new("bee-dynamic-receiver");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        assert!(!b.peering.occupies(source));
        b.datagram_at(0, source, &mut first, WALL, 0, true).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source_b) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source_b, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source_a) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source_a, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        let session = &only_link(&a).active.as_ref().unwrap().session;
        let other = b.take_dynamic_peering_session(WALL, 1).unwrap().unwrap();
        assert_eq!(session.data.hash, other.data.hash);
        assert_eq!(session.hop.hash, other.hop.hash);
        assert!(b.take_dynamic_peering_session(WALL, 1).unwrap().is_none());
        let a_id = a.id();
        let b_id = b.id();
        assert_eq!(a.trust.external(&b_id).unwrap().public, b.identity.public());
        assert_eq!(b.trust.external(&a_id).unwrap().public, a.identity.public());
        assert!(a.trust.is_external(&b_id));
        assert!(b.trust.is_external(&a_id));
        assert!(a.trust.external(&a_id).is_err());
        let entries: Vec<_> = a
            .dynamic_peering_sessions(Some([2; 6]), Some(b_id), WALL, 1)
            .collect();
        assert_eq!(entries.len(), 1);
        let link = entries[0].instance.link;
        assert_eq!(entries[0].credential_expires, WALL + 200);
        assert_eq!(entries[0].established_at_ms, 1);
        assert_eq!(entries[0].expires_at_ms, 200_001);
        assert_eq!(
            b.dynamic_peering_sessions(Some([1; 6]), Some(a_id), WALL, 1)
                .count(),
            1
        );
        assert_eq!(
            a.dynamic_peering_sessions(Some([9; 6]), None, WALL, 1)
                .count(),
            0
        );
        assert_eq!(
            a.dynamic_peering_sessions(None, Some([9; 32]), WALL, 1)
                .count(),
            0
        );
        assert!(a.dynamic_peering_session_mut(link, WALL, 2).is_some());
        assert_eq!(
            a.dynamic_peering_sessions(None, None, WALL, 2)
                .next()
                .unwrap()
                .last_active_ms,
            2
        );
        assert_eq!(
            a.dynamic_peering_sessions(None, None, WALL - 5, 200_001)
                .count(),
            0
        );
        assert!(a.trust.external(&b_id).is_err());
        assert!(!a.trust.is_external(&b_id));
        b.peering.peers.clear();
        assert_eq!(b.peering_routes().len(), 1);
        assert!(b.close_dynamic_peering_session(only_link(&b).id));
        assert!(b.peering_routes().is_empty());
        assert!(b.trust.external(&a_id).is_err());
        assert!(!b.trust.is_external(&a_id));
    }

    fn peering_dynamic_registered(dir: &Path) -> (Node, Node, SocketAddr) {
        registered_until(dir, WALL + 300)
    }

    fn registered_until(dir: &Path, expires: u64) -> (Node, Node, SocketAddr) {
        let (mut a, mut b, local, remote, _, [left, right]) = fixture_until(dir, expires);
        let (attempt, mut first, source_a) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source_a, &mut first, WALL, 0, true)
            .unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source_b) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source_b, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source_a) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source_a, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        b.take_dynamic_peering_session(WALL, 1).unwrap().unwrap();
        // 构造旧的静态优先场景；正常注册已禁止静态和动态链路共用 context。
        a.peering
            .peers
            .insert(left.config.trust.context().bytes(), left);
        b.peering
            .peers
            .insert(right.config.trust.context().bytes(), right);
        (a, b, source_a)
    }

    #[test]
    fn peering_external_survives_until_last_session_closes() {
        let dir = TempDir::new("bee-dynamic-external-multiple");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let (attempt, mut first, source) =
            peering_dynamic_first(&mut a, &b, local.clone(), &remote);
        b.datagram_at(0, source, &mut first, WALL, 0, true).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        b.take_dynamic_peering_session(WALL, 1).unwrap();
        let original = only_link(&a).id;
        let second = PeerLinkId {
            remote_network: [3; 6],
            ..original
        };
        rekey_session(&mut a, original, second);
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source, &mut first, WALL, 2_000, true)
            .unwrap();
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source, &buffer[..n], WALL, 2_001)
            .unwrap();
        deliver(&mut b, 2_001);
        exchange_ready(&mut a, &mut b, 2_001);
        b.take_dynamic_peering_session(WALL, 2_001)
            .unwrap()
            .unwrap();
        assert!(a.close_dynamic_peering_session(original));
        assert!(a.trust.is_external(&b.id()));
        a.reap_dynamic_peering_sessions(WALL + 200, 2_002);
        assert!(!a.trust.is_external(&b.id()));
    }

    #[test]
    fn peering_rejects_mismatched_external_identity_before_registration() {
        let dir = TempDir::new("bee-dynamic-external-mismatch");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source, &mut first, WALL, 0, true).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source, &mut buffer[..n], WALL, 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, 1);
        let subject = b.identity.public();
        let Some(DynamicAttempt::Pending(entry)) = &mut only_link_mut(&mut b).attempt else {
            panic!("等待登记的会话")
        };
        entry.session.grant.subject = subject;
        assert!(matches!(
            b.take_dynamic_peering_session(WALL, 1),
            Err(Error::Invalid("IDENTITY_MISMATCH"))
        ));
        assert!(b.peering.dynamic_sessions().next().is_none());
        assert!(!b.trust.is_external(&a.id()));
    }

    #[test]
    fn peering_dynamic_forwarding_session_requires_live_registration_and_prefers_static() {
        let dir = TempDir::new("bee-dynamic-forwarding");
        let (mut peer, mut node, _) = peering_dynamic_registered(dir.path());
        let entry = node.peering.dynamic_sessions().next().unwrap();
        let context = entry.instance.link.context().unwrap();
        let expected = entry.forwarding();
        assert_eq!(expected.data_epoch, entry.session.data.epoch);
        assert_eq!(expected.generation, 1);
        let expiry = entry.credential_expires;
        let deadline = entry.expires_at_ms;
        let label = entry.local_label;

        assert!(matches!(
            node.peering_forwarding_session(context, WALL, 1),
            Err(Error::Rpc(RpcFailure::PeeringNotReady))
        ));
        node.peering.peers.remove(&context.bytes()).unwrap();
        node.peering.own = None;
        peer.peering.peers.remove(&context.bytes()).unwrap();
        assert_eq!(
            node.peering_forwarding_session(context, WALL, 1).unwrap(),
            expected
        );
        maintain_dynamic_pair(&mut peer, &mut node, 1 + KEEPALIVE_INTERVAL_MS, deadline);
        assert_eq!(
            node.peering_forwarding_session(context, expiry - 1, deadline - 1)
                .unwrap(),
            expected
        );
        for (wall, now) in [(expiry, 1), (WALL, deadline)] {
            assert!(matches!(
                node.peering_forwarding_session(context, wall, now),
                Err(Error::Rpc(RpcFailure::UnknownPeeringContext))
            ));
        }
        node.path_runtime.paths.labels.revoke_ms(label, 2).unwrap();
        assert!(matches!(
            node.peering_forwarding_session(context, WALL, 2),
            Err(Error::Rpc(RpcFailure::UnknownPeeringContext))
        ));
    }

    #[test]
    fn peering_dynamic_ingress_requires_exact_granted_source_and_route() {
        use crate::service::bridge::Bridge;

        let dir = TempDir::new("bee-dynamic-ingress");
        let (a, mut b, source_a) = peering_dynamic_registered(dir.path());
        let a_entry = a.peering.dynamic_sessions().next().unwrap();
        let b_entry = b.peering.dynamic_sessions().next().unwrap();
        let context = b_entry.instance.link.context().unwrap();
        let local_label = b_entry.local_label;
        b.peering.peers.remove(&context.bytes()).unwrap();

        let ingress = |node: &mut Node, src: [u8; 4], dst: [u8; 4]| {
            let mut ip = packet(20);
            ip[12..16].copy_from_slice(&src);
            ip[16..20].copy_from_slice(&dst);
            let mut frame = a_entry
                .session
                .data
                .encrypt(&ip, local_label, 1, 1)
                .unwrap();
            frame.extend(
                a_entry
                    .session
                    .hop
                    .send
                    .tag(a_entry.instance.handshake_id, 1, &frame)
                    .unwrap(),
            );
            node.datagram_at(0, source_a, &mut frame, WALL, 2, true)
                .unwrap();
            let received = node.receive_peering_ip(WALL, 2).unwrap();
            Bridge::peering_test_ingress(node, received, (WALL, 2))
        };
        let source = [10, 1, 0, 1];
        let destination = [10, 2, 0, 1];
        let route = b.peering.routes.pop().unwrap();
        assert!(matches!(
            ingress(&mut b, source, destination),
            Err(Error::Rpc(RpcFailure::PeeringPrefixDenied))
        ));
        b.configure_peering_routes(vec![route]).unwrap();
        assert_eq!(b.peering_import(source.into()).unwrap().context, context);
        assert!(matches!(
            ingress(&mut b, source, destination),
            Err(Error::Rpc(RpcFailure::PeeringMemberEgressDenied))
        ));
        assert!(matches!(
            ingress(&mut b, [10, 1, 0, 2], destination),
            Err(Error::Rpc(RpcFailure::PeeringSourceNotGranted))
        ));
        assert!(matches!(
            ingress(&mut b, source, [10, 3, 0, 1]),
            Err(Error::Rpc(RpcFailure::PeeringPrefixDenied))
        ));
    }

    #[test]
    fn peering_routes_validate_static_dynamic_unknown_and_duplicate_contexts() {
        let dir = TempDir::new("bee-peering-route-contexts");
        let (mut a, mut b, _) = peering_dynamic_registered(dir.path());
        let context = only_link(&a).id.context().unwrap();
        // 会话登记后已自动装上路由；这里从空表开始验证一次性配置的拒绝路径。
        a.peering.routes.clear();
        b.peering.routes.clear();
        let unknown = PeerContextId::derive(([3; 6], [4; 32]), ([5; 6], [6; 32])).unwrap();
        let route = PeeringRoute {
            context,
            local_gateway: a.id(),
            export_prefixes: vec![CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, 2, 0, 0].into(), 24).unwrap()],
        };
        a.peering.dynamic_links.clear();
        let unknown_route = PeeringRoute {
            context: unknown,
            ..route.clone()
        };
        assert!(matches!(
            a.configure_peering_routes(vec![PeeringRoute {
                local_gateway: b.id(),
                ..unknown_route.clone()
            }]),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        assert!(matches!(
            a.configure_peering_routes(vec![unknown_route]),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        assert!(matches!(
            a.configure_peering_routes(vec![route.clone(), route.clone()]),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        a.configure_peering_routes(vec![route]).unwrap();

        let route = PeeringRoute {
            context,
            local_gateway: b.id(),
            export_prefixes: import_prefixes(),
            import_prefixes: prefixes(),
        };
        b.peering.peers.remove(&context.bytes()).unwrap();
        assert!(b.has_peering_context(context));
        assert!(matches!(
            b.configure_peering_routes(vec![route.clone(), route.clone()]),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        let unknown_route = PeeringRoute {
            context: unknown,
            ..route.clone()
        };
        assert!(matches!(
            b.configure_peering_routes(vec![unknown_route]),
            Err(Error::Invalid("BAD_PEERING_ROUTE"))
        ));
        b.configure_peering_routes(vec![route]).unwrap();
    }

    #[test]
    fn peering_dynamic_send_data_and_receiver_decrypts() {
        let dir = TempDir::new("bee-dynamic-send");
        let (mut a, mut b, _) = peering_dynamic_registered(dir.path());
        let context = only_link(&a).id.context().unwrap();
        let ip = packet(20);
        assert!(matches!(
            a.send_peering_ip(context, &ip, WALL, 2),
            Err(Error::Rpc(RpcFailure::PeeringNotReady))
        ));
        for node in [&mut a, &mut b] {
            node.peering.peers.remove(&context.bytes()).unwrap();
            node.peering.endpoints.clear();
            node.peering.own = None;
        }

        let exchange = |sender: &mut Node, receiver: &mut Node, ip: &[u8], now| {
            let entry = receiver.peering.dynamic_sessions().next().unwrap();
            let scope = SessionScope::Dynamic(entry.instance.link);
            assert_eq!(entry.local_label, 0x8000);
            sender.send_peering_ip(context, ip, WALL, now).unwrap();
            let mut frame = [0; bee_wire::DATA_FRAME_MAX];
            let (n, source) = receiver.transports.sockets[0]
                .recv_from(&mut frame)
                .unwrap();
            assert_eq!(source, sender.addresses().unwrap()[0]);
            assert_eq!(classify(&frame[..n]), FrameKind::Data);
            assert_eq!(bee_wire::hop_fields(&frame[..n]).unwrap(), (1, 0x8000));
            receiver
                .datagram_at(0, source, &mut frame[..n], WALL, now, true)
                .unwrap();
            let received = receiver.receive_peering_ip(WALL, now).unwrap();
            assert_eq!(received.scope, scope);
            assert_eq!(received.peer, sender.id());
            assert_eq!(received.packet, ip);
        };
        exchange(&mut a, &mut b, &ip, 2);
        exchange(&mut b, &mut a, &ip, 2);

        // 仅发送方确认的当前出口可用大帧，接收方向不继承这个预算。
        a.transports.pmtu_socket_ready[0] = Some(a.transports.sockets[0].generation());
        for (now, size) in [
            (1000, bee_wire::DATA_FRAME_MIN),
            (1001, bee_wire::DATA_FRAME_MAX),
        ] {
            a.poll_peering_mtu(WALL, now);
            let status = a.peering_mtu_status(context, now).unwrap();
            assert_eq!(status.base.socket, 0);
            assert_eq!(status.frame_budget, Some(bee_wire::DATA_FRAME_MIN));
            assert_eq!(
                status.base.probe_size_bytes,
                Some(u16::try_from(size).unwrap())
            );
            assert_eq!(status.base.probe_count, 0);
            assert_eq!(status.base.last_event, "sent");
            let mut request = [0; bee_wire::DATA_FRAME_MAX];
            let (len, source) = b.transports.sockets[0].recv_from(&mut request).unwrap();
            assert_eq!(len, size);
            b.datagram_at(0, source, &mut request[..len], WALL, now, true)
                .unwrap();
            let (source, mut ack) = datagram(&a);
            let mut invalid = ack.clone();
            *invalid.last_mut().unwrap() ^= 1;
            assert!(
                a.datagram_at(0, source, &mut invalid, WALL, now, true)
                    .is_err()
            );
            a.datagram_at(0, source, &mut ack, WALL, now, true).unwrap();
            assert!(matches!(
                a.datagram_at(0, source, &mut ack, WALL, now, true),
                Err(Error::Transport(
                    bee_core::TransportError::PmtuUnsolicitedAck
                ))
            ));
        }
        exchange(&mut a, &mut b, &packet(1280), 2001);
        assert_eq!(only_link(&a).traffic.tx_frames, 2);
        assert_eq!(only_link(&b).traffic.rx_reassembled_packets, 0);
        assert!(b.transports.peering_mtu.is_empty());
    }

    #[test]
    fn peering_send_rejects_missing_or_expired_dynamic_session() {
        let dir = TempDir::new("bee-dynamic-send-unavailable");
        let (mut node, _, _) = peering_dynamic_registered(dir.path());
        let entry = node.peering.dynamic_sessions().next().unwrap();
        let link = entry.instance.link;
        let context = link.context().unwrap();
        let deadlines = [(entry.credential_expires, 2), (WALL, entry.expires_at_ms)];
        node.peering.peers.remove(&context.bytes()).unwrap();
        node.peering.own = None;
        let ip = packet(20);
        for (wall, now) in deadlines {
            assert!(matches!(
                node.send_peering_ip(context, &ip, wall, now),
                Err(Error::Rpc(RpcFailure::UnknownPeeringContext))
            ));
        }
        assert!(node.close_dynamic_peering_session(link));
        assert!(matches!(
            node.send_peering_ip(context, &ip, WALL, 2),
            Err(Error::Rpc(RpcFailure::UnknownPeeringContext))
        ));
    }

    #[test]
    fn peering_dynamic_data_registers_label_and_delivers() {
        let dir = TempDir::new("bee-dynamic-data");
        let (mut a, mut b, source_a) = peering_dynamic_registered(dir.path());
        let a_entry = a.peering.dynamic_sessions().next().unwrap();
        let b_entry = b.peering.dynamic_sessions().next().unwrap();
        assert!(a_entry.local_label >= 0x8000 && b_entry.local_label >= 0x8000);
        assert_eq!(
            b.path_runtime
                .paths
                .labels
                .get(b_entry.local_label)
                .unwrap()
                .scope,
            SessionScope::Dynamic(b_entry.instance.link)
        );
        let ip = packet(20);
        let mut frame = a_entry
            .session
            .data
            .encrypt(&ip, b_entry.local_label, 1, 1)
            .unwrap();
        frame.extend(
            a_entry
                .session
                .hop
                .send
                .tag(a_entry.instance.handshake_id, 1, &frame)
                .unwrap(),
        );
        let scope = SessionScope::Dynamic(b_entry.instance.link);
        b.datagram_at(0, source_a, &mut frame, WALL, 2, true)
            .unwrap();
        assert_eq!(b.peering.inbox.front().unwrap().scope, scope);
        let received = b.receive_peering_ip(WALL, 2).unwrap();
        assert_eq!(received.scope, scope);
        assert_eq!(received.packet, ip);
        assert!(
            b.datagram_at(0, source_a, &mut frame, WALL, 2, true)
                .is_err()
        );

        // 同时存在动态会话时，静态跨网 DATA 仍由静态会话处理。
        let context = a
            .peering
            .peers
            .values()
            .next()
            .unwrap()
            .config
            .trust
            .context();
        b.peering.endpoints.insert(source_a, context.bytes());
        for _ in 0..6 {
            a.poll(WALL, 2).unwrap();
            b.poll(WALL, 2).unwrap();
        }
        assert!(a.verified_gateway(context, WALL, 2).is_some());
        assert!(b.verified_gateway(context, WALL, 2).is_some());
        a.send_peering_ip(context, &ip, WALL, 2).unwrap();
        b.poll(WALL, 2).unwrap();
        let static_packet = b.receive_peering_ip(WALL, 2).unwrap();
        assert_eq!(static_packet.scope, SessionScope::Peering(context));
        assert_eq!(static_packet.packet, ip);

        // 同时存在动态会话时，本网成员 DATA 仍由成员路径接收。
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        crate::experiment::session(&mut nodes, 0, 1, 0).unwrap();
        let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
        let (key, mut link) = b.peering.dynamic_links.pop_first().unwrap();
        let dynamic = link.active.as_mut().unwrap();
        dynamic.credential_expires = crate::experiment::WALL + 200;
        nodes[1].prepare_dynamic_label(dynamic, 1).unwrap();
        nodes[1]
            .path_runtime
            .paths
            .labels
            .activate_ms(dynamic.local_label, dynamic.instance.handshake_id, 1, 1)
            .unwrap();
        nodes[1].peering.dynamic_links.insert(key, link);
        let member_ip = crate::experiment::ipv4(b"member data with dynamic session");
        nodes[0]
            .send_ip(path, &member_ip, 8, Some(false), 0)
            .unwrap();
        crate::experiment::pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, member_ip);
        assert_eq!(nodes[1].peering.dynamic_sessions().count(), 1);
    }

    #[test]
    fn peering_dynamic_session_capacity_and_duplicate_key() {
        let dir = TempDir::new("bee-dynamic-capacity");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let mut original = None;
        for i in 0..DYNAMIC_SESSION_LIMIT {
            let now = (i as u64) * 400;
            let attempt = a
                .start_dynamic_peering(
                    [2; 6],
                    local.clone(),
                    remote.clone(),
                    b.addresses().unwrap()[0],
                    WALL,
                    now,
                )
                .unwrap();
            let link = attempt.instance.link;
            let mut buf = [0; UDP_MAX];
            let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
            b.datagram_at(0, source, &mut buf[..n], WALL, now, true)
                .unwrap();
            let (n, source) = a.transports.sockets[0].recv_from(&mut buf).unwrap();
            a.finish_dynamic_peering(attempt, source, &buf[..n], WALL, now + 1)
                .unwrap();
            let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
            b.datagram_at(0, source, &mut buf[..n], WALL, now + 1, true)
                .unwrap();
            exchange_ready(&mut a, &mut b, now + 1);
            b.take_dynamic_peering_session(WALL, now + 1)
                .unwrap()
                .unwrap();
            receive_down(&mut a, now + 1);
            let id = PeerLinkId {
                remote_node: [i as u8 + 1; 32],
                ..link
            };
            if i == 0 {
                original = Some(id);
            }
            rekey_session(&mut a, link, id);
        }
        let now = (DYNAMIC_SESSION_LIMIT as u64) * 400;
        let existing = original.unwrap();
        assert!(a.dynamic_peering_capacity(existing).is_ok());
        let mut new_link = existing;
        new_link.remote_node = [255; 32];
        assert!(a.dynamic_peering_capacity(new_link).is_err());
        let attempt = a
            .start_dynamic_peering(
                [2; 6],
                local.clone(),
                remote.clone(),
                b.addresses().unwrap()[0],
                WALL,
                now,
            )
            .unwrap();
        let real_link = attempt.instance.link;
        let mut buf = [0; UDP_MAX];
        let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
        b.datagram_at(0, source, &mut buf[..n], WALL, now, true)
            .unwrap();
        let (n, source) = a.transports.sockets[0].recv_from(&mut buf).unwrap();
        assert!(matches!(
            a.finish_dynamic_peering(attempt, source, &buf[..n], WALL, now + 1),
            Err(Error::Rpc(RpcFailure::PeeringSessionCapacity))
        ));
        assert_eq!(a.peering.dynamic_sessions().count(), DYNAMIC_SESSION_LIMIT);

        only_link_mut(&mut b).attempt = None;
        rekey_session(&mut a, existing, real_link);
        let now = now + 2_000;
        let attempt = a
            .start_dynamic_peering(
                [2; 6],
                local,
                remote.clone(),
                b.addresses().unwrap()[0],
                WALL,
                now,
            )
            .unwrap();
        let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
        b.datagram_at(0, source, &mut buf[..n], WALL, now, true)
            .unwrap();
        let (n, source) = a.transports.sockets[0].recv_from(&mut buf).unwrap();
        a.finish_dynamic_peering(attempt, source, &buf[..n], WALL, now + 1)
            .unwrap();
        assert_eq!(a.peering.dynamic_sessions().count(), DYNAMIC_SESSION_LIMIT);
        let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
        b.datagram_at(0, source, &mut buf[..n], WALL, now + 1, true)
            .unwrap();
        exchange_ready(&mut a, &mut b, now + 1);
        receive_down(&mut b, now + 1);
        assert!(b.close_dynamic_peering_session(only_link(&b).id));
        // 把满额会话移给接收方，避开正在登记的真实 context。
        rekey_session(&mut a, real_link, existing);
        b.peering.dynamic_links.append(&mut a.peering.dynamic_links);
        assert!(matches!(
            b.take_dynamic_peering_session(WALL, now + 1),
            Err(Error::Rpc(RpcFailure::PeeringSessionCapacity))
        ));
        assert!(matches!(
            b.peering.dynamic_links[&real_link.context().unwrap().bytes()].attempt,
            Some(DynamicAttempt::Pending(_))
        ));
        b.reap_dynamic_peering_sessions(WALL + 200, now);
        assert!(b.peering.dynamic_sessions().next().is_none());
    }

    #[test]
    fn peering_rejects_invalid_grant_signature() {
        let dir = TempDir::new("bee-dynamic-bad-grant");
        let (mut a, mut b, mut local, remote, _) = peering_dynamic_fixture(dir.path());
        local.signature[0] ^= 1;
        let (_, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        assert!(b.datagram_at(0, source, &mut first, WALL, 0, true).is_err());
        assert!(only_link(&b).attempt.is_none());
        assert!(b.take_dynamic_peering_session(WALL, 1).unwrap().is_none());
    }

    #[test]
    fn peering_rejects_grant_network_mismatch() {
        let dir = TempDir::new("bee-dynamic-wrong-network");
        let (mut a, mut b, local, remote, issuer) = peering_dynamic_fixture(dir.path());
        let (_, first, source) = peering_dynamic_first(&mut a, &b, local.clone(), &remote);
        let parsed = SignedFrame::decode(&first, UDP_MAX).unwrap();
        let mut payload =
            Payload::decode_peering(parsed.header.message_type, parsed.payload).unwrap();
        let Payload::PeeringSignal { grant, .. } = &mut payload else {
            unreachable!()
        };
        *grant = MemberGrant {
            publisher: [3; 6],
            ..local
        }
        .sign(&issuer)
        .unwrap()
        .encode()
        .unwrap();
        let mut forged = a
            .signer
            .encode_context(&a.identity, *parsed.network, b.id(), &payload, WALL)
            .unwrap();
        forged[6] = 1;
        assert!(
            b.datagram_at(0, source, &mut forged, WALL, 0, true)
                .is_err()
        );
        assert!(only_link(&b).attempt.is_none());
    }

    #[test]
    fn peering_invalid_frames_never_fall_back_to_member_protocol() {
        let dir = TempDir::new("bee-dynamic-no-fallback");
        let (mut a, mut b, local, remote, _) = peering_dynamic_fixture(dir.path());
        let (_, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        first.truncate(10);
        let endpoint = Endpoint {
            address: source,
            socket: 0,
            tcp: false,
        };
        let local_address = b.addresses().unwrap()[0];
        assert!(matches!(
            b.peering_datagram(
                endpoint,
                local_address,
                &classify(&first),
                &first,
                (WALL, 0)
            ),
            Some(Err(_))
        ));
        b.peering.dynamic_links.clear();
        assert!(matches!(
            b.peering_datagram(
                endpoint,
                local_address,
                &classify(&first),
                &first,
                (WALL, 0)
            ),
            Some(Err(Error::Rpc(RpcFailure::PeeringNotConfigured)))
        ));
    }
}
