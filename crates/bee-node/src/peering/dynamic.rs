use super::{FRAME_BUDGET, Peering, PeeringRoute};
use crate::{Endpoint, HALF_OPEN_TTL_MS, Node, Received};
use bee_core::{
    Error, NetworkId, NodeId, PeerContextId, Result, SessionScope,
    control::{IngressMode, Payload},
    label::{Action, Binding, State as LabelState},
    management::{
        PeeringObservationKey, PeeringObservationStore, PeeringVersion, peering_content_digest,
    },
    peering::{
        AddressScope, ExportDeclaration, GrantExpectation, GrantPurpose, MemberGrant,
        NetworkPairId, PeerLinkId, Role, SessionInstance,
    },
    routing::CidrPrefix,
    session::{DynamicPeeringHandshake, DynamicPeeringSession, E2ePayload},
};
use bee_wire::envelope::{SignedFrame, UDP_MAX};
use std::{net::SocketAddr, sync::Arc};

pub(crate) const DYNAMIC_SESSION_LIMIT: usize = 64;
const DYNAMIC_FIRST_LABEL: u16 = 0x8000;

/// 对端治理根签发、本地治理已批准的精确委派。只能通过 `Node::authorize_dynamic_peering` 取得。
#[derive(Clone)]
pub struct DynamicPeeringTrust {
    expected: GrantExpectation,
    scope: AddressScope,
    not_before: u64,
    expires: u64,
    approval_key: [u8; 32],
    approval_op: [u8; 32],
}

impl DynamicPeeringTrust {
    pub(super) fn check_approval(&self, node: &Node) -> Result<()> {
        if !node
            .authorized_config()?
            .peering_approval(&self.approval_key)
            .is_some_and(|entry| entry.op == self.approval_op && entry.approval.enabled)
        {
            return Err(Error::Invalid("PEERING_APPROVAL_REQUIRED"));
        }
        Ok(())
    }

    fn check_grant(&self, node: &Node, grant: &MemberGrant, wall: u64) -> Result<()> {
        self.check_approval(node)?;
        if !(self.not_before..self.expires).contains(&wall) || grant.not_before < self.not_before {
            return Err(Error::Invalid("PEERING_DELEGATION_EXPIRED"));
        }
        #[cfg(target_os = "linux")]
        {
            let context = PeerContextId::derive(
                (node.trust.network, node.id()),
                (grant.publisher, grant.node_id()),
            )?;
            if let Some(route) = node
                .peering
                .routes
                .iter()
                .find(|route| route.context == context)
            {
                self.check_routes(&route.export_prefixes, &route.import_prefixes)?;
            }
        }
        let allowed = match grant.purpose {
            GrantPurpose::PublisherToRecipient => &self.scope.sources,
            GrantPurpose::RecipientToPublisher => &self.scope.destinations,
        };
        if grant
            .addresses
            .iter()
            .any(|a| !allowed.iter().any(|p| p.contains(a.address)))
        {
            return Err(Error::Invalid("PEERING_GRANT_OUT_OF_SCOPE"));
        }
        Ok(())
    }

    pub(super) fn check_routes(&self, export: &[CidrPrefix], import: &[CidrPrefix]) -> Result<()> {
        let (sources, destinations) = match self.expected.purpose {
            GrantPurpose::PublisherToRecipient => (import, export),
            GrantPurpose::RecipientToPublisher => (export, import),
        };
        for (routes, allowed) in [
            (sources, &self.scope.sources),
            (destinations, &self.scope.destinations),
        ] {
            if routes
                .iter()
                .any(|p| !allowed.iter().any(|limit| limit.covers(p)))
            {
                return Err(Error::Invalid("PEERING_PREFIX_DENIED"));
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
    deadline_ms: u64,
}

/// 已登记的动态跨网会话，时间分别使用 Unix 秒和节点单调毫秒。
pub struct DynamicPeeringEntry {
    pub instance: SessionInstance,
    pub local_label: u16,
    endpoint: Endpoint,
    pub established_at_ms: u64,
    pub last_active_ms: u64,
    pub(super) trust: DynamicPeeringTrust,
    pub credential_expires: u64,
    pub expires_at_ms: u64,
    pub session: DynamicPeeringSession,
}

/// 一条动态链路的本地凭据、对端委派和可达地址。角色由双方凭据的方向决定。
pub struct DynamicLinkConfig {
    pub local_grant: MemberGrant,
    pub trust: DynamicPeeringTrust,
    pub endpoints: Vec<SocketAddr>,
    pub export_prefixes: Vec<CidrPrefix>,
    pub import_prefixes: Vec<CidrPrefix>,
}

pub(crate) struct DynamicLink {
    id: PeerLinkId,
    trust: DynamicPeeringTrust,
    pub(crate) local_grant: MemberGrant,
    #[cfg(target_os = "linux")]
    pub(crate) renewal: Option<crate::management::peering_grants::GrantRenewal>,
    endpoints: Vec<SocketAddr>,
    // 手动发起的单次会话由调用方安装路由，关闭时一并释放链路。
    pub(super) route: Option<PeeringRoute>,
    attempt: Option<DynamicAttempt>,
    active: Option<DynamicPeeringEntry>,
    next_attempt_ms: u64,
}

enum DynamicAttempt {
    Noise(Box<DynamicPeeringAttempt>),
    // 接收方已完成 Noise，等待登记 Label 和路由。
    Pending(Box<DynamicPeeringEntry>),
}

fn dynamic_roles(local: GrantPurpose, remote: GrantPurpose) -> Result<(Role, Role)> {
    use GrantPurpose::{PublisherToRecipient, RecipientToPublisher};
    match (local, remote) {
        (PublisherToRecipient, RecipientToPublisher) => Ok((Role::Member, Role::Gateway)),
        (RecipientToPublisher, PublisherToRecipient) => Ok((Role::Gateway, Role::Member)),
        _ => Err(Error::Invalid("BAD_PEERING_ROLE")),
    }
}

impl Peering {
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
    fn dynamic_link_id(
        &self,
        grant: &MemberGrant,
        expected: &GrantExpectation,
    ) -> Result<PeerLinkId> {
        let (local_role, remote_role) = dynamic_roles(grant.purpose, expected.purpose)?;
        if grant.publisher != self.trust.network
            || grant.recipient != expected.publisher
            || grant.subject != self.identity.public()
            || expected.recipient != self.trust.network
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        Ok(PeerLinkId {
            pair: NetworkPairId::derive(self.trust.network, expected.publisher)?,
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
        let DynamicLinkConfig {
            local_grant,
            trust,
            endpoints,
            export_prefixes,
            import_prefixes,
        } = config;
        let id = self.dynamic_link_id(&local_grant, &trust.expected)?;
        let context = id.context()?;
        let key = context.bytes();
        if self.peering.peers.contains_key(&key) || self.peering.dynamic_links.contains_key(&key) {
            return Err(Error::Invalid("PEERING_CONTEXT_COLLISION"));
        }
        trust.check_approval(self)?;
        trust.check_routes(&export_prefixes, &import_prefixes)?;
        local_grant.encode()?;
        self.peering.dynamic_links.insert(
            key,
            DynamicLink {
                id,
                trust,
                local_grant,
                endpoints,
                #[cfg(target_os = "linux")]
                renewal: None,
                route: Some(PeeringRoute {
                    context,
                    local_gateway: id.local_node,
                    export_prefixes,
                    import_prefixes,
                }),
                attempt: None,
                active: None,
                next_attempt_ms: 0,
            },
        );
        Ok(context)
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
        if expected.recipient != self.trust.network || declaration.issuer != remote_root {
            return Err(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"));
        }
        declaration.verify_for_network(expected.publisher, expected.recipient, wall)?;
        if declaration.direction != expected.purpose
            || declaration.generation != expected.generation
            || declaration.version != expected.version
            || peering_content_digest(&declaration.encode()?) != expected.declaration
            || !declaration.credential_issuers.contains(&expected.issuer)
        {
            return Err(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"));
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
            return Err(Error::Invalid("PEERING_APPROVAL_REQUIRED"));
        }
        let approval_key = key.digest()?;
        let approval_op = governance
            .peering_approval(&approval_key)
            .ok_or(Error::Invalid("PEERING_APPROVAL_REQUIRED"))?
            .op;
        Ok(DynamicPeeringTrust {
            expected,
            scope: declaration.scope,
            not_before: declaration.not_before,
            expires: declaration.expires,
            approval_key,
            approval_op,
        })
    }

    /// 向指定网关发送跨网握手首帧。双方使用协议版本 1 和空的附加授权引用。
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
        let link = self.dynamic_link_id(&grant, &trust.expected)?;
        if link.remote_network != remote_network
            || link.local_role != Role::Member
            || !(grant.not_before..grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.check_approval(self)?;
        if !(trust.not_before..trust.expires).contains(&wall) {
            return Err(Error::Invalid("PEERING_DELEGATION_EXPIRED"));
        }
        let instance = SessionInstance {
            link,
            handshake_id: bee_core::random()?,
            epoch: bee_core::random()?,
        };
        self.peering_handshake_capacity()?;
        self.admission.handshake(now)?;
        let endpoint = self.peering_endpoint(address)?;
        let mut state = DynamicPeeringHandshake::new(&self.identity, instance, 1, &[], true, wall)?;
        let payload = Payload::PeeringSignal {
            instance: Box::new(instance.encode()?),
            step: 0,
            cookie: [0; 16],
            noise: state.write()?,
            grant: grant.encode()?,
        };
        self.send_dynamic_peering(endpoint, instance.link, &payload, wall, now)?;
        Ok(DynamicPeeringAttempt {
            state,
            instance,
            grant,
            trust,
            endpoint,
            deadline_ms: now.saturating_add(3000),
        })
    }

    /// 校验响应并发送第三条 Noise 消息，返回已建立的会话。
    pub fn finish_dynamic_peering(
        &mut self,
        attempt: DynamicPeeringAttempt,
        source: SocketAddr,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<&DynamicPeeringSession> {
        self.finish_dynamic_response(
            attempt,
            source,
            SignedFrame::decode(frame, UDP_MAX)?,
            wall,
            now,
        )
    }

    fn finish_dynamic_response(
        &mut self,
        mut attempt: DynamicPeeringAttempt,
        source: SocketAddr,
        frame: SignedFrame<'_>,
        wall: u64,
        now: u64,
    ) -> Result<&DynamicPeeringSession> {
        if source != attempt.endpoint.address
            || !(attempt.grant.not_before..attempt.grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let link = attempt.instance.link;
        if link.local_node != self.identity.id() || link.local_network != self.trust.network {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let context = link.context()?;
        let key = context.bytes();
        if self.peering.peers.contains_key(&key)
            || self
                .peering
                .dynamic_links
                .get(&key)
                .is_some_and(|registered| registered.id != link)
        {
            return Err(Error::Invalid("PEERING_CONTEXT_COLLISION"));
        }
        if frame.network != &key
            || frame.recipient != &link.local_node
            || frame.origin_public != &attempt.trust.expected.subject
            || frame.header.hop_limit != 1
            || frame.issued > wall.saturating_add(bee_core::control::FUTURE_ISSUE_SKEW_SECS)
            || frame.sequence == 0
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
        )?;
        let payload = Payload::decode_peering(frame.header.message_type, frame.payload)?;
        let remote_grant = match &payload {
            Payload::PeeringSignal { grant, .. } => MemberGrant::decode(grant)?,
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        attempt
            .state
            .read(&payload, &remote_grant, &attempt.trust.expected, wall)?;
        attempt.trust.check_grant(self, &remote_grant, wall)?;
        self.dynamic_peering_capacity(link, wall, now)?;
        let admit = Payload::PeeringAdmit {
            instance: Box::new(attempt.instance.encode()?),
            noise: attempt.state.write()?,
            grant: attempt.grant.encode()?,
        };
        let session = attempt.state.finish(wall, now)?;
        self.send_dynamic_peering(attempt.endpoint, link, &admit, wall, now)?;
        let mut entry = DynamicPeeringEntry::new(
            attempt.instance,
            session,
            attempt.endpoint,
            attempt.grant.expires,
            attempt.trust,
            wall,
            now,
        );
        Self::validate_dynamic_identity(&entry)?;
        self.register_dynamic_label(&mut entry, now)?;
        self.peering
            .dynamic_links
            .entry(key)
            .or_insert_with(|| DynamicLink {
                id: link,
                trust: entry.trust.clone(),
                local_grant: attempt.grant,
                endpoints: Vec::new(),
                #[cfg(target_os = "linux")]
                renewal: None,
                route: None,
                attempt: None,
                active: None,
                next_attempt_ms: 0,
            });
        Ok(self.activate_dynamic_session(key, entry, now))
    }

    fn activate_dynamic_session(
        &mut self,
        key: [u8; 32],
        entry: DynamicPeeringEntry,
        now: u64,
    ) -> &DynamicPeeringSession {
        self.trust
            .add_external(entry.session.grant.subject, false, true);
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        if let Some(old) = link.active.replace(entry) {
            let _ = self
                .path_runtime
                .paths
                .labels
                .revoke_ms(old.local_label, now);
        }
        &link.active.as_ref().expect("inserted session").session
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
        self.peering
            .dynamic_links
            .get_mut(&context.bytes())
            .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?
            .local_grant = grant;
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
            local_grant: grant,
            trust,
            endpoints: Vec::new(),
            export_prefixes,
            import_prefixes,
        })?;
        Ok(())
    }

    pub(crate) fn peering_dynamic_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        self.reap_dynamic_peering_sessions(wall, now);
        let mut pending = Vec::new();
        for (&key, link) in &mut self.peering.dynamic_links {
            match &link.attempt {
                Some(DynamicAttempt::Pending(_)) => pending.push(key),
                Some(DynamicAttempt::Noise(attempt)) if now >= attempt.deadline_ms => {
                    link.attempt = None;
                    link.next_attempt_ms = now.saturating_add(1000);
                }
                None if link.id.local_role == Role::Member && link.route.is_some() => {
                    if let Some(entry) = &mut link.active {
                        entry.last_active_ms = now;
                    } else if now >= link.next_attempt_ms && !link.endpoints.is_empty() {
                        pending.push(key);
                    }
                }
                _ => {}
            }
        }
        // 一条链路登记失败时，继续处理其他链路，向调用方报告第一个错误。
        let mut result = Ok(());
        for key in pending {
            let link = &self.peering.dynamic_links[&key];
            if link.id.local_role == Role::Gateway {
                result = result.and(self.take_dynamic_session(key, wall, now).map(|_| ()));
                continue;
            }
            let attempt = (0..link.endpoints.len()).find_map(|index| {
                let link = &self.peering.dynamic_links[&key];
                self.start_dynamic_peering(
                    link.id.remote_network,
                    link.local_grant.clone(),
                    link.trust.clone(),
                    link.endpoints[index],
                    wall,
                    now,
                )
                .ok()
            });
            let link = self
                .peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link");
            if let Some(attempt) = attempt {
                link.attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
            } else {
                link.next_attempt_ms = now.saturating_add(1000);
            }
        }
        result
    }

    /// 登记一个已完成的接收方会话，容量不足时保留待登记会话。
    pub fn take_dynamic_peering_session(
        &mut self,
        wall: u64,
        now: u64,
    ) -> Result<Option<&DynamicPeeringSession>> {
        let Some((&key, _)) = self
            .peering
            .dynamic_links
            .iter()
            .find(|(_, link)| matches!(link.attempt, Some(DynamicAttempt::Pending(_))))
        else {
            return Ok(None);
        };
        self.take_dynamic_session(key, wall, now).map(Some)
    }

    fn take_dynamic_session(
        &mut self,
        key: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<&DynamicPeeringSession> {
        let link = &self.peering.dynamic_links[&key];
        let Some(DynamicAttempt::Pending(entry)) = &link.attempt else {
            return Err(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"));
        };
        if wall >= entry.credential_expires || now >= entry.expires_at_ms {
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link")
                .attempt = None;
            return Err(Error::Invalid("PEERING_SESSION_EXPIRED"));
        }
        entry.trust.check_approval(self)?;
        Self::validate_dynamic_identity(entry)?;
        self.dynamic_peering_capacity(link.id, wall, now)?;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        let Some(DynamicAttempt::Pending(mut entry)) = link.attempt.take() else {
            unreachable!()
        };
        if let Err(error) = self.register_dynamic_label(&mut entry, now) {
            self.peering
                .dynamic_links
                .get_mut(&key)
                .expect("registered link")
                .attempt = Some(DynamicAttempt::Pending(entry));
            return Err(error);
        }
        self.activate_dynamic_session(key, *entry, now);
        self.install_dynamic_peering_route(key)?;
        Ok(&self.peering.dynamic_links[&key]
            .active
            .as_ref()
            .expect("inserted session")
            .session)
    }

    /// 清理到期会话。长期链路保留配置，等待下一次握手。
    pub fn reap_dynamic_peering_sessions(&mut self, wall: u64, now: u64) {
        let mut expired = Vec::new();
        for (&key, link) in &mut self.peering.dynamic_links {
            if link
                .active
                .as_ref()
                .is_some_and(|entry| wall >= entry.credential_expires || now >= entry.expires_at_ms)
            {
                let entry = link.active.take().expect("expired session");
                let _ = self
                    .path_runtime
                    .paths
                    .labels
                    .revoke_ms(entry.local_label, now);
                link.next_attempt_ms = now.saturating_add(1000);
                expired.push((key, link.id));
            }
        }
        for (key, id) in expired {
            self.release_dynamic_peering_link(key, id);
        }
    }

    fn dynamic_peering_capacity(&mut self, link: PeerLinkId, wall: u64, now: u64) -> Result<()> {
        self.reap_dynamic_peering_sessions(wall, now);
        if self.peering.dynamic_session(link.context()?).is_none()
            && self.peering.dynamic_sessions().count() >= DYNAMIC_SESSION_LIMIT
        {
            return Err(Error::Invalid("PEERING_SESSION_CAPACITY"));
        }
        Ok(())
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
            entry.trust.check_approval(local).is_ok()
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
        entry.trust.check_approval(self).ok()?;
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
        let Some(entry) = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .filter(|registered| registered.id == link)
            .and_then(|registered| registered.active.take())
        else {
            return false;
        };
        let _ = self
            .path_runtime
            .paths
            .labels
            .revoke_ms(entry.local_label, entry.expires_at_ms);
        self.release_dynamic_peering_link(key, link);
        true
    }

    fn validate_dynamic_identity(entry: &DynamicPeeringEntry) -> Result<()> {
        if entry.session.link != entry.instance.link
            || entry.session.grant.node_id() != entry.instance.link.remote_node
        {
            return Err(Error::Invalid("IDENTITY_MISMATCH"));
        }
        Ok(())
    }

    fn release_dynamic_peering_link(&mut self, key: [u8; 32], link: PeerLinkId) {
        if self.peering.dynamic_links[&key].route.is_none() {
            self.peering.dynamic_links.remove(&key);
        }
        #[cfg(target_os = "linux")]
        if !self.peering.peers.contains_key(&key) {
            self.peering.routes.retain(|route| {
                route.context.bytes() != key || route.local_gateway != link.local_node
            });
        }
        let node = link.remote_node;
        if !self
            .peering
            .dynamic_sessions()
            .any(|entry| entry.instance.link.remote_node == node)
        {
            self.trust.external.remove(&node);
        }
    }

    fn register_dynamic_label(&mut self, entry: &mut DynamicPeeringEntry, now: u64) -> Result<()> {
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
        // 双方独立登记接收 Label；出站 DATA 使用双方首个槽位的固定约定。
        let label = labels.allocate_from(DYNAMIC_FIRST_LABEL, binding)?;
        if let Err(error) = labels
            .authenticate(label, Arc::clone(hop))
            .and_then(|()| labels.activate_ms(label, path, 1, now))
        {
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
            return Err(Error::Invalid("PEERING_NOT_CONFIGURED"));
        }
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Invalid("PEERING_INGRESS_FORBIDDEN"));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
        let key = *frame.network;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .ok_or(Error::Invalid("PEERING_NOT_CONFIGURED"))?;
        if link.id.local_role == Role::Member {
            if !matches!(&link.attempt, Some(DynamicAttempt::Noise(attempt)) if attempt.endpoint.address == endpoint.address && attempt.instance.link == link.id)
            {
                return Err(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"));
            }
            let Some(DynamicAttempt::Noise(attempt)) = link.attempt.take() else {
                unreachable!()
            };
            link.next_attempt_ms = now.saturating_add(1000);
            #[cfg(target_os = "linux")]
            self.native_io.check_ingress(
                local,
                endpoint.address,
                Some(link.id.remote_node),
                Some(endpoint.kind()),
            )?;
            self.admission.signature(now)?;
            self.finish_dynamic_response(*attempt, endpoint.address, frame, wall, now)?;
            return self.install_dynamic_peering_route(key);
        }
        let receiver = &self.peering.dynamic_links[&key];
        let payload = Payload::decode_peering(frame.header.message_type, frame.payload)?;
        let (encoded, grant) = match &payload {
            Payload::PeeringSignal {
                instance,
                step: 0,
                grant,
                ..
            }
            | Payload::PeeringAdmit {
                instance, grant, ..
            } => (instance, grant),
            _ => return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL")),
        };
        let mut instance = SessionInstance::decode(encoded.as_ref())?;
        let id = &mut instance.link;
        std::mem::swap(&mut id.local_network, &mut id.remote_network);
        std::mem::swap(&mut id.local_node, &mut id.remote_node);
        std::mem::swap(&mut id.local_role, &mut id.remote_role);
        // context 不包含角色；收到的完整链路身份须与注册的本地方向一致。
        if instance.link != receiver.id
            || frame.recipient != &self.identity.id()
            || frame.origin_public != &receiver.trust.expected.subject
            || frame.header.hop_limit != 1
            || frame.header.message_id == [0; 16]
            || frame.sequence == 0
            || frame.issued > wall.saturating_add(bee_core::control::FUTURE_ISSUE_SKEW_SECS)
            || frame.expires <= wall
            || frame.expires <= frame.issued
            || frame.expires - frame.issued > 300
            || !(receiver.local_grant.not_before..receiver.local_grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(receiver.id.remote_node),
            Some(endpoint.kind()),
        )?;
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.admission.signature(now)?;
        bee_core::identity::verify_signature(
            frame.origin_public,
            &frame.signature_input(),
            frame.signature,
        )?;
        let grant = MemberGrant::decode(grant)?;
        bee_core::peering::verify_for_network(&grant, &receiver.trust.expected, wall)?;
        receiver.trust.check_grant(self, &grant, wall)?;
        let receiver = self
            .peering
            .dynamic_links
            .get_mut(&key)
            .expect("registered link");
        if matches!(&receiver.attempt, Some(DynamicAttempt::Noise(attempt)) if now >= attempt.deadline_ms)
        {
            receiver.attempt = None;
        }
        match payload {
            Payload::PeeringSignal { .. } => {
                if receiver.attempt.is_some() {
                    return Err(Error::Invalid("PEERING_HANDSHAKE_BUSY"));
                }
                let trust = receiver.trust.clone();
                let local_grant = receiver.local_grant.clone();
                self.peering_handshake_capacity()?;
                self.admission.handshake(now)?;
                let mut state =
                    DynamicPeeringHandshake::new(&self.identity, instance, 1, &[], false, wall)?;
                state.read(&payload, &grant, &trust.expected, wall)?;
                // 发起方先接收 Signal 1，再发送承载第三条 Noise 消息的 Admit。
                let reply = Payload::PeeringSignal {
                    instance: Box::new(instance.encode()?),
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    grant: local_grant.encode()?,
                };
                self.send_dynamic_peering(endpoint, instance.link, &reply, wall, now)?;
                let attempt = DynamicPeeringAttempt {
                    grant: local_grant,
                    trust,
                    state,
                    endpoint,
                    deadline_ms: now.saturating_add(HALF_OPEN_TTL_MS),
                    instance,
                };
                self.peering
                    .dynamic_links
                    .get_mut(&key)
                    .expect("registered link")
                    .attempt = Some(DynamicAttempt::Noise(Box::new(attempt)));
                Ok(())
            }
            Payload::PeeringAdmit { .. } => {
                if !matches!(&receiver.attempt, Some(DynamicAttempt::Noise(attempt)) if attempt.endpoint == endpoint)
                {
                    return Err(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"));
                }
                self.admission.handshake(now)?;
                let Some(DynamicAttempt::Noise(mut attempt)) = receiver.attempt.take() else {
                    unreachable!()
                };
                attempt
                    .state
                    .read(&payload, &grant, &attempt.trust.expected, wall)?;
                let session = attempt.state.finish(wall, now)?;
                receiver.attempt =
                    Some(DynamicAttempt::Pending(Box::new(DynamicPeeringEntry::new(
                        attempt.instance,
                        session,
                        endpoint,
                        attempt.grant.expires,
                        attempt.trust,
                        wall,
                        now,
                    ))));
                Ok(())
            }
            _ => unreachable!(),
        }
    }

    fn send_dynamic_peering(
        &mut self,
        endpoint: Endpoint,
        link: PeerLinkId,
        payload: &Payload,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.transports.tcp_only || !bee_core::transport::is_unicast_target(endpoint.address) {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
        }
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(endpoint.address.ip().to_canonical())?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            link.remote_node,
            endpoint.address,
        )?;
        let context = link.context()?;
        let mut frame = self.signer.encode(
            &self.identity,
            context.bytes(),
            link.remote_node,
            payload,
            wall,
        )?;
        frame[6] = 1;
        if !self.output.take(frame.len(), now) {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
        }
        if self.send_udp_checked(
            endpoint.socket,
            Some(link.remote_node),
            endpoint.address,
            &frame,
        )? != frame.len()
        {
            return Err(Error::Invalid("PARTIAL_DATAGRAM"));
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), frame.len(), true);
        Ok(())
    }

    pub(super) fn live_dynamic_forwarding(
        &self,
        entry: &DynamicPeeringEntry,
        wall: u64,
        now: u64,
    ) -> bool {
        wall < entry.credential_expires
            && now < entry.expires_at_ms
            && entry.trust.check_approval(self).is_ok()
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
            .ok_or(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))?;
        // shortcut: 签发的 Grant 不含接收 Label，双方须各自占用首个槽位 0x8000。
        // 发送仅支持这一会话，不处理多会话并发发送、Label 协商或失败重试。
        if entry.local_label != DYNAMIC_FIRST_LABEL {
            return Err(Error::Invalid("PEERING_REMOTE_LABEL_UNKNOWN"));
        }
        let endpoint = entry.endpoint;
        let instance = entry.instance;
        if self.transports.tcp_only
            || endpoint.tcp
            || !bee_core::transport::is_unicast_target(endpoint.address)
        {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
        }
        let mut frames = entry.session.data.encrypt_packet(
            packet,
            DYNAMIC_FIRST_LABEL,
            1,
            usize::from(FRAME_BUDGET),
            true,
            now / 1000,
        )?;
        let hop = &entry.session.hop.send;
        for frame in &mut frames {
            frame.extend(hop.tag(instance.handshake_id, 1, frame)?);
        }
        for frame in frames {
            if self.send_udp_checked(
                endpoint.socket,
                Some(instance.link.remote_node),
                endpoint.address,
                &frame,
            )? != frame.len()
            {
                return Err(Error::Invalid("PARTIAL_DATAGRAM"));
            }
            self.stats.udp_sent_frames += 1;
            self.stats.wire_sent_data += 1;
            self.telemetry.tx(endpoint.kind(), frame.len(), true);
        }
        self.stats.sent_data += 1;
        Ok(())
    }

    pub(super) fn dynamic_peering_data(
        &mut self,
        link: PeerLinkId,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let context = link.context()?;
        self.peering
            .dynamic_session(context)
            .filter(|entry| entry.instance.link == link)
            .ok_or(Error::Invalid("PEERING_SESSION_EXPIRED"))?
            .trust
            .check_approval(self)?;
        let entry = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .and_then(|link| link.active.as_mut())
            .expect("checked session");
        if entry.endpoint != endpoint
            || endpoint.tcp
            || self.transports.tcp_only
            || wall >= entry.credential_expires
            || now >= entry.expires_at_ms
        {
            return Err(Error::Invalid("PEERING_INGRESS_NOT_AUTHENTICATED"));
        }
        if bytes.len() > usize::from(FRAME_BUDGET) {
            return Err(Error::Invalid("DATAGRAM_TOO_LARGE"));
        }
        if self.inbox.len() + self.peering.inbox.len() >= self.limits.inbox {
            return Err(Error::Invalid("INBOX_RESOURCE_LIMITED"));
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
            return Err(Error::Invalid("PEERING_EPOCH_MISMATCH"));
        }
        let packet = match entry.session.data.decrypt_e2e(&bytes[..len])? {
            E2ePayload::Packet(packet) => packet,
            E2ePayload::Fragment(fragment) => {
                let Some(packet) = self
                    .reassembler
                    .insert_scoped(scope, source, epoch, fragment, now)?
                else {
                    return Ok(());
                };
                packet
            }
            E2ePayload::Bench(_) => return Err(Error::Invalid("PEERING_BENCH_FORBIDDEN")),
        };
        entry.last_active_ms = entry.last_active_ms.max(now);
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
}

impl DynamicPeeringEntry {
    fn new(
        instance: SessionInstance,
        session: DynamicPeeringSession,
        endpoint: Endpoint,
        local_expires: u64,
        trust: DynamicPeeringTrust,
        wall: u64,
        now: u64,
    ) -> Self {
        let credential_expires = local_expires.min(session.grant.expires).min(trust.expires);
        Self {
            instance,
            local_label: 0,
            endpoint,
            established_at_ms: now,
            last_active_ms: now,
            trust,
            credential_expires,
            expires_at_ms: now
                .saturating_add(credential_expires.saturating_sub(wall).saturating_mul(1000)),
            session,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::Peer;
    use super::super::tests::{WALL, observation_key, packet, setup_with_roots};
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::identity::Identity;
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
                address: "10.1.0.1".parse().unwrap(),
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
        issuer: &Identity,
        direction: GrantPurpose,
        expires: u64,
    ) -> ExportDeclaration {
        let (publisher, recipient) = match direction {
            GrantPurpose::PublisherToRecipient => ([1; 32], [2; 32]),
            GrantPurpose::RecipientToPublisher => ([2; 32], [1; 32]),
        };
        let prefix = CidrPrefix::new("10.0.0.0".parse().unwrap(), 8).unwrap();
        ExportDeclaration {
            publisher,
            recipient,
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
            &issuer,
            GrantPurpose::PublisherToRecipient,
            expires,
        );
        let remote = declaration(
            &b_root,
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
            &authorized,
            GrantPurpose::PublisherToRecipient,
            WALL + 60,
        );
        let remote = declaration(
            &other,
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
            Err(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"))
        ));
        let delegated = dynamic_grant(&a.identity, &authorized, &local);
        let expected = dynamic_expectation(&delegated);
        assert!(matches!(
            b.authorize_dynamic_peering(expected, authorized.public(), local.clone(), &store, WALL),
            Err(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"))
        ));
        store
            .deny(observation_key(&local), b.authorized_config().unwrap())
            .unwrap();
        assert!(matches!(
            b.authorize_dynamic_peering(expected, pin, local.clone(), &store, WALL),
            Err(Error::Invalid("PEERING_APPROVAL_REQUIRED"))
        ));
        let mut bad = local;
        bad.signature[0] ^= 1;
        assert!(matches!(
            b.authorize_dynamic_peering(expected, pin, bad, &store, WALL),
            Err(Error::Invalid("BAD_SIGNATURE"))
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
        let context = PeerContextId::derive(([1; 32], a.id()), ([2; 32], b.id())).unwrap();
        let b_address = b.addresses().unwrap()[0];
        let attempt = a
            .start_dynamic_peering([2; 32], local_grant.clone(), left.trust, b_address, WALL, 0)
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
            &mut remote_instance.link.local_node,
            &mut remote_instance.link.remote_node,
        );
        std::mem::swap(
            &mut remote_instance.link.local_role,
            &mut remote_instance.link.remote_role,
        );
        let mut responder =
            DynamicPeeringHandshake::new(&b.identity, remote_instance, 1, &[], false, WALL)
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
            .encode(&b.identity, context.bytes(), a.id(), &response, WALL)
            .unwrap();
        response[6] = 1;
        let session = a
            .finish_dynamic_peering(attempt, b_address, &response, WALL, 1)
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
        assert_eq!(session.data.hash, other.data.hash);
        assert_eq!(session.hop.hash, other.hop.hash);
    }

    /// 一对最小的 IPv4 前缀：两侧不能重叠，所以取两个不同的网段。
    fn prefixes() -> Vec<CidrPrefix> {
        vec![CidrPrefix::new("10.91.0.0".parse().unwrap(), 24).unwrap()]
    }

    fn import_prefixes() -> Vec<CidrPrefix> {
        vec![CidrPrefix::new("10.92.0.0".parse().unwrap(), 24).unwrap()]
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
                prefixes(),
                import_prefixes(),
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
                [2; 32],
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
            local_grant: side.grant.clone(),
            trust: side.trust.clone(),
            endpoints,
            export_prefixes: prefixes(),
            import_prefixes: import_prefixes(),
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
            Err(Error::Invalid("PEERING_CONTEXT_COLLISION"))
        ));
        b.node
            .register_dynamic_link(link_config(&b, vec![]))
            .unwrap();
        assert!(matches!(
            b.node.register_dynamic_link(link_config(&b, vec![])),
            Err(Error::Invalid("PEERING_CONTEXT_COLLISION"))
        ));
        assert_eq!(b.node.peering.dynamic_links.len(), 1);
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
                Err(Error::Invalid("BAD_PEERING_ROLE"))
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
            .encode(&a.identity, *frame.network, b.id(), &payload, WALL)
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
                local_grant: local.clone(),
                trust,
                endpoints: endpoints.clone(),
                export_prefixes: prefixes(),
                import_prefixes: prefixes(),
            })
            .unwrap();
        a.peering_dynamic_tick(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        let mut buffer = [0; UDP_MAX];
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        assert!(matches!(
            a.datagram_at(0, source, &mut buffer[..n], WALL, 1, true),
            Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"))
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
    fn peering_dynamic_tick_starts_attempt_and_retries_after_timeout() {
        let dir = TempDir::new("bee-dynamic-initiator-tick");
        let (mut a, b, local, remote, _) = peering_dynamic_fixture(dir.path());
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
        let mut buffer = [0; UDP_MAX];
        let (n, _) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        assert_eq!(classify(&buffer[..n]), FrameKind::Control);
        a.peering_dynamic_tick(WALL, 3000).unwrap();
        assert!(only_link(&a).attempt.is_none());
        a.peering_dynamic_tick(WALL, 3999).unwrap();
        assert!(only_link(&a).attempt.is_none());
        a.peering_dynamic_tick(WALL, 4000).unwrap();
        assert!(only_link(&a).attempt.is_some());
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
        b.peering_dynamic_tick(WALL, 1).unwrap();
        let first = a.peering.dynamic_sessions().next().unwrap();
        let second = b.peering.dynamic_sessions().next().unwrap();
        assert_eq!(first.session.data.hash, second.session.data.hash);
        assert_eq!(first.session.hop.hash, second.session.hop.hash);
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
        a.reap_dynamic_peering_sessions(WALL + 200, 2);
        assert!(a.peering.dynamic_sessions().next().is_none());
        assert_eq!(a.peering_routes()[0].context, context);

        // 普通成员的静态映射没有本机 peer 或会话。
        b.peering.peers.clear();
        let member = PeerContextId::derive(([3; 32], [4; 32]), ([5; 32], [6; 32])).unwrap();
        b.add_peering_route(PeeringRoute {
            context: member,
            local_gateway: [4; 32],
            export_prefixes: vec![CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, 2, 0, 0].into(), 24).unwrap()],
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
            Err(Error::Invalid("PEERING_CONTEXT_COLLISION"))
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
        let session = a
            .finish_dynamic_peering(attempt, source_b, &buffer[..n], WALL, 1)
            .unwrap();
        let (n, source_a) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        b.datagram_at(0, source_a, &mut buffer[..n], WALL, 1, true)
            .unwrap();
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
            .dynamic_peering_sessions(Some([2; 32]), Some(b_id), WALL, 1)
            .collect();
        assert_eq!(entries.len(), 1);
        let link = entries[0].instance.link;
        assert_eq!(entries[0].credential_expires, WALL + 200);
        assert_eq!(entries[0].established_at_ms, 1);
        assert_eq!(entries[0].expires_at_ms, 200_001);
        assert_eq!(
            b.dynamic_peering_sessions(Some([1; 32]), Some(a_id), WALL, 1)
                .count(),
            1
        );
        assert_eq!(
            a.dynamic_peering_sessions(Some([9; 32]), None, WALL, 1)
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
        b.take_dynamic_peering_session(WALL, 1).unwrap();
        let original = only_link(&a).id;
        let second = PeerLinkId {
            remote_network: [3; 32],
            ..original
        };
        rekey_session(&mut a, original, second);
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source, &mut first, WALL, 2_000, true)
            .unwrap();
        let (n, source) = a.transports.sockets[0].recv_from(&mut buffer).unwrap();
        a.finish_dynamic_peering(attempt, source, &buffer[..n], WALL, 2_001)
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
        let (_, mut node, _) = peering_dynamic_registered(dir.path());
        let entry = node.peering.dynamic_sessions().next().unwrap();
        let context = entry.instance.link.context().unwrap();
        let expected = (
            entry.instance.epoch,
            entry.credential_expires,
            entry.instance.link.remote_node,
        );
        let expiry = entry.credential_expires;
        let deadline = entry.expires_at_ms;
        let label = entry.local_label;

        assert!(matches!(
            node.peering_forwarding_session(context, WALL, 1),
            Err(Error::Invalid("PEERING_NOT_READY"))
        ));
        node.peering.peers.remove(&context.bytes()).unwrap();
        node.peering.own = None;
        assert_eq!(
            node.peering_forwarding_session(context, WALL, 1).unwrap(),
            expected
        );
        assert_eq!(
            node.peering_forwarding_session(context, expiry - 1, deadline - 1)
                .unwrap(),
            expected
        );
        for (wall, now) in [(expiry, 1), (WALL, deadline)] {
            assert!(matches!(
                node.peering_forwarding_session(context, wall, now),
                Err(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))
            ));
        }
        node.path_runtime.paths.labels.revoke_ms(label, 2).unwrap();
        assert!(matches!(
            node.peering_forwarding_session(context, WALL, 2),
            Err(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))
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
        assert!(matches!(
            ingress(&mut b, source, destination),
            Err(Error::Invalid("PEERING_PREFIX_DENIED"))
        ));

        let route = PeeringRoute {
            context,
            local_gateway: b.id(),
            export_prefixes: vec![CidrPrefix::new([10, 2, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap()],
        };
        // 会话登记已自动装上路由；这里换一组前缀验证精确匹配。
        b.peering.routes.clear();
        b.configure_peering_routes(vec![route]).unwrap();
        assert!(matches!(
            ingress(&mut b, source, destination),
            Err(Error::Invalid("PEERING_MEMBER_EGRESS_DENIED"))
        ));
        assert!(matches!(
            ingress(&mut b, [10, 1, 0, 2], destination),
            Err(Error::Invalid("PEERING_SOURCE_NOT_GRANTED"))
        ));
        assert!(matches!(
            ingress(&mut b, source, [10, 3, 0, 1]),
            Err(Error::Invalid("PEERING_PREFIX_DENIED"))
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
        let unknown = PeerContextId::derive(([3; 32], [4; 32]), ([5; 32], [6; 32])).unwrap();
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
            export_prefixes: vec![CidrPrefix::new([10, 2, 0, 0].into(), 24).unwrap()],
            import_prefixes: vec![CidrPrefix::new([10, 1, 0, 0].into(), 24).unwrap()],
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
            Err(Error::Invalid("PEERING_NOT_READY"))
        ));
        for node in [&mut a, &mut b] {
            node.peering.peers.remove(&context.bytes()).unwrap();
            node.peering.endpoints.clear();
            node.peering.own = None;
        }

        let exchange = |sender: &mut Node, receiver: &mut Node| {
            let entry = receiver.peering.dynamic_sessions().next().unwrap();
            let scope = SessionScope::Dynamic(entry.instance.link);
            assert_eq!(entry.local_label, 0x8000);
            sender.send_peering_ip(context, &ip, WALL, 2).unwrap();
            let mut frame = [0; UDP_MAX];
            let (n, source) = receiver.transports.sockets[0]
                .recv_from(&mut frame)
                .unwrap();
            assert_eq!(source, sender.addresses().unwrap()[0]);
            assert_eq!(classify(&frame[..n]), FrameKind::Data);
            assert_eq!(bee_wire::hop_fields(&frame[..n]).unwrap(), (1, 0x8000));
            receiver
                .datagram_at(0, source, &mut frame[..n], WALL, 2, true)
                .unwrap();
            let received = receiver.receive_peering_ip(WALL, 2).unwrap();
            assert_eq!(received.scope, scope);
            assert_eq!(received.peer, sender.id());
            assert_eq!(received.packet, ip);
        };
        exchange(&mut a, &mut b);
        exchange(&mut b, &mut a);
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
                Err(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))
            ));
        }
        assert!(node.close_dynamic_peering_session(link));
        assert!(matches!(
            node.send_peering_ip(context, &ip, WALL, 2),
            Err(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))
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
        nodes[1].register_dynamic_label(dynamic, 1).unwrap();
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
            let now = (i as u64) * 2_000;
            let attempt = a
                .start_dynamic_peering(
                    [2; 32],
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
            only_link_mut(&mut b).attempt = None;
            let id = PeerLinkId {
                remote_node: [i as u8 + 1; 32],
                ..link
            };
            if i == 0 {
                original = Some(id);
            }
            rekey_session(&mut a, link, id);
        }
        let now = (DYNAMIC_SESSION_LIMIT as u64) * 2_000;
        let existing = original.unwrap();
        assert!(a.dynamic_peering_capacity(existing, WALL, now).is_ok());
        let mut new_link = existing;
        new_link.remote_node = [255; 32];
        assert!(a.dynamic_peering_capacity(new_link, WALL, now).is_err());
        let attempt = a
            .start_dynamic_peering(
                [2; 32],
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
            Err(Error::Invalid("PEERING_SESSION_CAPACITY"))
        ));
        assert_eq!(a.peering.dynamic_sessions().count(), DYNAMIC_SESSION_LIMIT);

        only_link_mut(&mut b).attempt = None;
        rekey_session(&mut a, existing, real_link);
        let now = now + 2_000;
        let attempt = a
            .start_dynamic_peering(
                [2; 32],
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
        // 把满额会话移给接收方，避开正在登记的真实 context。
        rekey_session(&mut a, real_link, existing);
        b.peering.dynamic_links.append(&mut a.peering.dynamic_links);
        assert!(matches!(
            b.take_dynamic_peering_session(WALL, now + 1),
            Err(Error::Invalid("PEERING_SESSION_CAPACITY"))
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
            publisher: [3; 32],
            ..local
        }
        .sign(&issuer)
        .unwrap()
        .encode()
        .unwrap();
        let mut forged = a
            .signer
            .encode(&a.identity, *parsed.network, b.id(), &payload, WALL)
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
            Some(Err(Error::Invalid("PEERING_NOT_CONFIGURED")))
        ));
    }
}
