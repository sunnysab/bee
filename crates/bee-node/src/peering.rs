use crate::{Endpoint, HALF_OPEN_TTL_MS, Node, Received};
use bee_core::{
    Error, NetworkId, NodeId, PathId, PeerContextId, Result, SessionScope,
    control::IngressMode,
    control::{Payload, SessionMode},
    label::{Action, Binding, State as LabelState},
    management::{
        PeeringObservationKey, PeeringObservationStore, PeeringVersion, peering_content_digest,
    },
    membership::{TICKET_LEN, Ticket},
    peering::{
        AddressScope, ExportDeclaration, GrantExpectation, GrantPurpose, MemberGrant,
        NetworkPairId, PeerLinkId, PeeringTrust, Role, SessionInstance, VerifiedGateway,
        VerifiedPeeringControl,
    },
    routing::CidrPrefix,
    session::{
        DynamicPeeringHandshake, DynamicPeeringSession, E2ePayload, PeeringHandshake,
        PeeringSession, REKEY_SECS,
    },
};
use bee_wire::{
    DATA_FRAME_MIN, FrameKind, classify,
    envelope::{SignedFrame, UDP_MAX},
};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const DYNAMIC_SESSION_LIMIT: usize = 64;
const DYNAMIC_FIRST_LABEL: u16 = 0x8000;
const RETRY_MS: u64 = 500;
const FRAME_BUDGET: u16 = DATA_FRAME_MIN as u16;

#[cfg(target_os = "linux")]
mod routes;
#[cfg(target_os = "linux")]
pub use routes::PeeringRoute;

#[cfg(target_os = "linux")]
pub(crate) fn validate_forwarding_mtu(mtu: usize, member_fragmentation: bool) -> Result<()> {
    let whole = usize::from(FRAME_BUDGET)
        - bee_wire::HEADER_LEN
        - bee_wire::TAG_LEN
        - bee_wire::HOP_TAG_LEN;
    let chunk = whole - bee_wire::fragment::HEADER_LEN;
    if mtu > bee_wire::fragment::MAX_PACKET_LEN
        || mtu.div_ceil(chunk) > bee_wire::fragment::MAX_FRAGMENTS
        || (mtu > whole && !member_fragmentation)
    {
        return Err(Error::Invalid("PEERING_MTU_UNSUPPORTED"));
    }
    Ok(())
}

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
    fn check_approval(&self, node: &Node) -> Result<()> {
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

    fn check_routes(&self, export: &[CidrPrefix], import: &[CidrPrefix]) -> Result<()> {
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
}

/// 已登记的动态跨网会话，时间分别使用 Unix 秒和节点单调毫秒。
pub struct DynamicPeeringEntry {
    pub instance: SessionInstance,
    pub local_label: u16,
    endpoint: Endpoint,
    pub established_at_ms: u64,
    pub last_active_ms: u64,
    trust: DynamicPeeringTrust,
    pub credential_expires: u64,
    pub expires_at_ms: u64,
    pub session: DynamicPeeringSession,
}

struct DynamicPeeringInitiator {
    grant: MemberGrant,
    trust: DynamicPeeringTrust,
    endpoints: Vec<SocketAddr>,
    export_prefixes: Vec<CidrPrefix>,
    import_prefixes: Vec<CidrPrefix>,
    attempt: Option<DynamicPeeringAttempt>,
    session: Option<PeerLinkId>,
    next_attempt_ms: u64,
    attempt_deadline_ms: u64,
}

struct DynamicPeeringReceiver {
    grant: MemberGrant,
    trust: DynamicPeeringTrust,
    export_prefixes: Vec<CidrPrefix>,
    import_prefixes: Vec<CidrPrefix>,
    attempt: Option<DynamicPeeringIncoming>,
    session: Option<DynamicPeeringEntry>,
}

struct DynamicPeeringIncoming {
    local_expires: u64,
    state: DynamicPeeringHandshake,
    endpoint: Endpoint,
    deadline: u64,
    instance: SessionInstance,
}

impl Node {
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
    /// 未实现重试、退避、多地址并发、与 PeeringTrust 路径互斥和会话路由安装。
    pub fn start_dynamic_peering(
        &mut self,
        remote_network: NetworkId,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        address: SocketAddr,
        wall: u64,
        now: u64,
    ) -> Result<DynamicPeeringAttempt> {
        let expected = trust.expected;
        if grant.publisher != self.trust.network
            || grant.recipient != remote_network
            || grant.subject != self.identity.public()
            || grant.purpose != GrantPurpose::PublisherToRecipient
            || !(grant.not_before..grant.expires).contains(&wall)
            || expected.publisher != remote_network
            || expected.recipient != self.trust.network
            || expected.purpose != GrantPurpose::RecipientToPublisher
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.check_approval(self)?;
        if !(trust.not_before..trust.expires).contains(&wall) {
            return Err(Error::Invalid("PEERING_DELEGATION_EXPIRED"));
        }
        let remote_node = bee_core::identity::node_id(&expected.subject);
        let instance = SessionInstance {
            link: PeerLinkId {
                pair: NetworkPairId::derive(self.trust.network, remote_network)?,
                local_network: self.trust.network,
                remote_network,
                local_node: self.identity.id(),
                remote_node,
                local_role: Role::Member,
                remote_role: Role::Gateway,
            },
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
        })
    }

    /// 校验响应并发送第三条 Noise 消息，返回已建立的会话。
    pub fn finish_dynamic_peering(
        &mut self,
        mut attempt: DynamicPeeringAttempt,
        source: SocketAddr,
        frame: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<&DynamicPeeringSession> {
        if source != attempt.endpoint.address
            || !(attempt.grant.not_before..attempt.grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let frame = SignedFrame::decode(frame, UDP_MAX)?;
        let link = attempt.instance.link;
        if link.local_node != self.identity.id() || link.local_network != self.trust.network {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        let context = PeerContextId::derive(
            (link.local_network, link.local_node),
            (link.remote_network, link.remote_node),
        )?;
        if frame.network != &context.bytes()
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
        self.trust
            .add_external(entry.session.grant.subject, false, true);
        if let Some(old) = self.peering.dynamic_sessions.insert(link, entry) {
            let _ = self
                .path_runtime
                .paths
                .labels
                .revoke_ms(old.local_label, now);
        }
        Ok(&self
            .peering
            .dynamic_sessions
            .get(&link)
            .expect("inserted session")
            .session)
    }

    /// 会话建立后装路由。重复调用同一条链路是幂等的。
    fn install_dynamic_peering_route(
        &mut self,
        link: PeerLinkId,
        export_prefixes: &[CidrPrefix],
        import_prefixes: &[CidrPrefix],
    ) -> Result<()> {
        let context = PeerContextId::derive(
            (link.local_network, link.local_node),
            (link.remote_network, link.remote_node),
        )?;
        if self
            .peering
            .routes
            .iter()
            .any(|route| route.context == context)
        {
            return Ok(());
        }
        self.add_peering_route(crate::peering::PeeringRoute {
            context,
            local_gateway: link.local_node,
            export_prefixes: export_prefixes.to_vec(),
            import_prefixes: import_prefixes.to_vec(),
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn local_peering_grant(
        &self,
        purpose: GrantPurpose,
    ) -> Result<(PeerContextId, &MemberGrant)> {
        let (grant, remote) = match purpose {
            GrantPurpose::PublisherToRecipient => self
                .peering
                .dynamic_initiator
                .as_ref()
                .map(|link| (&link.grant, link.trust.expected)),
            GrantPurpose::RecipientToPublisher => self
                .peering
                .dynamic
                .as_ref()
                .map(|link| (&link.grant, link.trust.expected)),
        }
        .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?;
        let context = PeerContextId::derive(
            (self.trust.network, self.id()),
            (
                remote.publisher,
                bee_core::identity::node_id(&remote.subject),
            ),
        )?;
        Ok((context, grant))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn replace_local_peering_grant(&mut self, grant: MemberGrant) -> Result<()> {
        let slot = match grant.purpose {
            GrantPurpose::PublisherToRecipient => self
                .peering
                .dynamic_initiator
                .as_mut()
                .map(|link| &mut link.grant),
            GrantPurpose::RecipientToPublisher => {
                self.peering.dynamic.as_mut().map(|link| &mut link.grant)
            }
        }
        .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?;
        *slot = grant;
        Ok(())
    }

    /// 配置周期发起的动态跨网握手。调用方负责核验本地授权的签发资格及撤销状态。
    pub fn configure_dynamic_peering_initiator(
        &mut self,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        endpoints: Vec<SocketAddr>,
        export_prefixes: Vec<CidrPrefix>,
        import_prefixes: Vec<CidrPrefix>,
    ) -> Result<()> {
        let expected = trust.expected;
        if grant.publisher != self.trust.network
            || grant.recipient != expected.publisher
            || grant.subject != self.identity.public()
            || grant.purpose != GrantPurpose::PublisherToRecipient
            || expected.recipient != self.trust.network
            || expected.purpose != GrantPurpose::RecipientToPublisher
            || endpoints.is_empty()
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.check_approval(self)?;
        trust.check_routes(&export_prefixes, &import_prefixes)?;
        grant.encode()?;
        self.peering.dynamic_initiator = Some(DynamicPeeringInitiator {
            grant,
            trust,
            endpoints,
            export_prefixes,
            import_prefixes,
            attempt: None,
            session: None,
            next_attempt_ms: 0,
            attempt_deadline_ms: 0,
        });
        Ok(())
    }

    pub(crate) fn peering_dynamic_tick(&mut self, wall: u64, now: u64) -> Result<()> {
        // 纯接收方在没有新握手和流量时也要回收过期会话和路由。
        self.reap_dynamic_peering_sessions(wall, now);
        if self
            .peering
            .dynamic
            .as_ref()
            .is_some_and(|receiver| receiver.session.is_some())
        {
            self.take_dynamic_peering_session(wall, now)?;
        }
        let Some(mut initiator) = self.peering.dynamic_initiator.take() else {
            return Ok(());
        };
        if let Some(link) = initiator.session {
            if let Some(entry) = self.peering.dynamic_sessions.get_mut(&link) {
                entry.last_active_ms = now;
                self.peering.dynamic_initiator = Some(initiator);
                return Ok(());
            }
            initiator.session = None;
            initiator.next_attempt_ms = now.saturating_add(1000);
        }
        if initiator.attempt.is_some() {
            if now < initiator.attempt_deadline_ms {
                self.peering.dynamic_initiator = Some(initiator);
                return Ok(());
            }
            initiator.attempt = None;
            initiator.next_attempt_ms = now.saturating_add(1000);
        }
        if now >= initiator.next_attempt_ms {
            for &address in &initiator.endpoints {
                if let Ok(attempt) = self.start_dynamic_peering(
                    initiator.trust.expected.publisher,
                    initiator.grant.clone(),
                    initiator.trust.clone(),
                    address,
                    wall,
                    now,
                ) {
                    initiator.attempt = Some(attempt);
                    initiator.attempt_deadline_ms = now.saturating_add(3000);
                    break;
                }
            }
            if initiator.attempt.is_none() {
                initiator.next_attempt_ms = now.saturating_add(1000);
            }
        }
        self.peering.dynamic_initiator = Some(initiator);
        Ok(())
    }

    /// 配置一个跨网接收方。调用方负责核验本地授权的签发资格、撤销状态和上级有效期限。
    /// 未实现路由安装、与 PeeringTrust 路径互斥及多个并发握手。
    /// 尚未实现 Cookie 地址验证和跨握手重放检查；预期中的成员公钥须由调用方事先提供。
    pub fn configure_dynamic_peering_receiver(
        &mut self,
        grant: MemberGrant,
        trust: DynamicPeeringTrust,
        export_prefixes: Vec<CidrPrefix>,
        import_prefixes: Vec<CidrPrefix>,
    ) -> Result<()> {
        let expected = trust.expected;
        if grant.publisher != self.trust.network
            || grant.recipient != expected.publisher
            || grant.subject != self.identity.public()
            || grant.purpose != GrantPurpose::RecipientToPublisher
            || expected.recipient != self.trust.network
            || expected.purpose != GrantPurpose::PublisherToRecipient
        {
            return Err(Error::Invalid("BAD_PEERING_CONTEXT"));
        }
        trust.check_approval(self)?;
        trust.check_routes(&export_prefixes, &import_prefixes)?;
        grant.encode()?;
        self.peering.dynamic = Some(DynamicPeeringReceiver {
            grant,
            trust,
            export_prefixes,
            import_prefixes,
            attempt: None,
            session: None,
        });
        Ok(())
    }

    /// 登记已完成的接收方会话，容量不足时保留待登记会话。
    pub fn take_dynamic_peering_session(
        &mut self,
        wall: u64,
        now: u64,
    ) -> Result<Option<&DynamicPeeringSession>> {
        let Some(entry) = self
            .peering
            .dynamic
            .as_ref()
            .and_then(|r| r.session.as_ref())
        else {
            return Ok(None);
        };
        let link = entry.instance.link;
        if wall >= entry.credential_expires || now >= entry.expires_at_ms {
            self.peering
                .dynamic
                .as_mut()
                .expect("receiver exists")
                .session = None;
            return Err(Error::Invalid("PEERING_SESSION_EXPIRED"));
        }
        entry.trust.check_approval(self)?;
        Self::validate_dynamic_identity(entry)?;
        self.dynamic_peering_capacity(link, wall, now)?;
        let mut entry = self
            .peering
            .dynamic
            .as_mut()
            .expect("receiver exists")
            .session
            .take()
            .expect("session exists");
        if let Err(error) = self.register_dynamic_label(&mut entry, now) {
            self.peering
                .dynamic
                .as_mut()
                .expect("receiver exists")
                .session = Some(entry);
            return Err(error);
        }
        self.trust
            .add_external(entry.session.grant.subject, false, true);
        let prefixes = self
            .peering
            .dynamic
            .as_ref()
            .map(|receiver| {
                (
                    receiver.export_prefixes.clone(),
                    receiver.import_prefixes.clone(),
                )
            })
            .unwrap_or_default();
        if let Some(old) = self.peering.dynamic_sessions.insert(link, entry) {
            let _ = self
                .path_runtime
                .paths
                .labels
                .revoke_ms(old.local_label, now);
        }
        self.install_dynamic_peering_route(link, &prefixes.0, &prefixes.1)?;
        Ok(Some(
            &self
                .peering
                .dynamic_sessions
                .get(&link)
                .expect("inserted session")
                .session,
        ))
    }

    /// 清理到期会话。调用方须在查询、使用会话及周期维护时传入当前双时钟。
    /// 本地治理批准在使用时复核；外部撤销记录在载入配置时读取。
    pub fn reap_dynamic_peering_sessions(&mut self, wall: u64, now: u64) {
        let labels = &mut self.path_runtime.paths.labels;
        let mut removed = Vec::new();
        self.peering.dynamic_sessions.retain(|link, entry| {
            let live = wall < entry.credential_expires && now < entry.expires_at_ms;
            if !live {
                let _ = labels.revoke_ms(entry.local_label, now);
                removed.push(*link);
            }
            live
        });
        for link in removed {
            self.release_dynamic_peering_link(link);
        }
    }

    fn dynamic_peering_capacity(&mut self, link: PeerLinkId, wall: u64, now: u64) -> Result<()> {
        self.reap_dynamic_peering_sessions(wall, now);
        if !self.peering.dynamic_sessions.contains_key(&link)
            && self.peering.dynamic_sessions.len() >= DYNAMIC_SESSION_LIMIT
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
        local
            .peering
            .dynamic_sessions
            .values()
            .filter(move |entry| {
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
        self.peering
            .dynamic_sessions
            .get(&link)?
            .trust
            .check_approval(self)
            .ok()?;
        let entry = self.peering.dynamic_sessions.get_mut(&link)?;
        entry.last_active_ms = entry.last_active_ms.max(now);
        Some(&mut entry.session)
    }

    /// 显式关闭会话。
    pub fn close_dynamic_peering_session(&mut self, link: PeerLinkId) -> bool {
        if let Some(entry) = self.peering.dynamic_sessions.remove(&link) {
            let _ = self
                .path_runtime
                .paths
                .labels
                .revoke_ms(entry.local_label, entry.expires_at_ms);
            self.release_dynamic_peering_link(link);
            true
        } else {
            false
        }
    }

    fn validate_dynamic_identity(entry: &DynamicPeeringEntry) -> Result<()> {
        if entry.session.link != entry.instance.link
            || entry.session.grant.node_id() != entry.instance.link.remote_node
        {
            return Err(Error::Invalid("IDENTITY_MISMATCH"));
        }
        Ok(())
    }

    fn release_dynamic_peering_link(&mut self, link: PeerLinkId) {
        // 路由由同一上下文的链路和静态 peer 共享，普通成员经其他网关的映射独立保留。
        #[cfg(target_os = "linux")]
        if let Ok(context) = link.context()
            && !self.has_peering_context(context)
        {
            self.peering
                .routes
                .retain(|route| route.context != context || route.local_gateway != link.local_node);
        }
        let node = link.remote_node;
        if !self
            .peering
            .dynamic_sessions
            .keys()
            .any(|link| link.remote_node == node)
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

    fn receive_dynamic_peering(
        &mut self,
        receiver: &mut DynamicPeeringReceiver,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if endpoint.tcp || self.transports.tcp_only {
            return Err(Error::Invalid("PEERING_INGRESS_FORBIDDEN"));
        }
        let frame = SignedFrame::decode(bytes, UDP_MAX)?;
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
        let remote = SessionInstance::decode(encoded.as_ref())?;
        let link = remote.link;
        let expected_node = bee_core::identity::node_id(&receiver.trust.expected.subject);
        if link.local_network != receiver.trust.expected.publisher
            || link.remote_network != self.trust.network
            || link.local_node != expected_node
            || link.remote_node != self.identity.id()
            || link.local_role != Role::Member
            || link.remote_role != Role::Gateway
            || frame.network
                != &PeerContextId::derive(
                    (link.local_network, link.local_node),
                    (link.remote_network, link.remote_node),
                )?
                .bytes()
            || frame.recipient != &self.identity.id()
            || frame.origin_public != &receiver.trust.expected.subject
            || frame.header.hop_limit != 1
            || frame.header.message_id == [0; 16]
            || frame.sequence == 0
            || frame.issued > wall.saturating_add(bee_core::control::FUTURE_ISSUE_SKEW_SECS)
            || frame.expires <= wall
            || frame.expires <= frame.issued
            || frame.expires - frame.issued > 300
            || !(receiver.grant.not_before..receiver.grant.expires).contains(&wall)
        {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        #[cfg(target_os = "linux")]
        self.native_io.check_ingress(
            local,
            endpoint.address,
            Some(expected_node),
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
        if receiver
            .attempt
            .as_ref()
            .is_some_and(|attempt| now >= attempt.deadline)
        {
            receiver.attempt = None;
        }
        match payload {
            Payload::PeeringSignal { .. } => {
                if receiver.attempt.is_some() || receiver.session.is_some() {
                    return Err(Error::Invalid("PEERING_HANDSHAKE_BUSY"));
                }
                self.peering_handshake_capacity()?;
                self.admission.handshake(now)?;
                let mut instance = remote;
                std::mem::swap(
                    &mut instance.link.local_network,
                    &mut instance.link.remote_network,
                );
                std::mem::swap(
                    &mut instance.link.local_node,
                    &mut instance.link.remote_node,
                );
                std::mem::swap(
                    &mut instance.link.local_role,
                    &mut instance.link.remote_role,
                );
                let mut state =
                    DynamicPeeringHandshake::new(&self.identity, instance, 1, &[], false, wall)?;
                state.read(&payload, &grant, &receiver.trust.expected, wall)?;
                // 发起方先接收 Signal 1，再发送承载第三条 Noise 消息的 Admit。
                let reply = Payload::PeeringSignal {
                    instance: Box::new(instance.encode()?),
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    grant: receiver.grant.encode()?,
                };
                self.send_dynamic_peering(endpoint, instance.link, &reply, wall, now)?;
                receiver.attempt = Some(DynamicPeeringIncoming {
                    local_expires: receiver.grant.expires,
                    state,
                    endpoint,
                    deadline: now.saturating_add(HALF_OPEN_TTL_MS),
                    instance,
                });
                Ok(())
            }
            Payload::PeeringAdmit { .. } => {
                if receiver
                    .attempt
                    .as_ref()
                    .is_none_or(|attempt| attempt.endpoint != endpoint)
                {
                    return Err(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"));
                }
                self.admission.handshake(now)?;
                let mut attempt = receiver.attempt.take().expect("checked handshake");
                attempt
                    .state
                    .read(&payload, &grant, &receiver.trust.expected, wall)?;
                let session = attempt.state.finish(wall, now)?;
                receiver.session = Some(DynamicPeeringEntry::new(
                    attempt.instance,
                    session,
                    endpoint,
                    attempt.local_expires,
                    receiver.trust.clone(),
                    wall,
                    now,
                ));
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
        let context = PeerContextId::derive(
            (link.local_network, link.local_node),
            (link.remote_network, link.remote_node),
        )?;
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

pub struct GatewayConfig {
    pub trust: PeeringTrust,
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Default)]
pub(crate) struct Peering {
    #[cfg(target_os = "linux")]
    pub(crate) renewal: Option<crate::management::peering_grants::GrantRenewal>,
    peers: BTreeMap<[u8; 32], Peer>,
    dynamic_sessions: BTreeMap<PeerLinkId, DynamicPeeringEntry>,
    endpoints: BTreeMap<SocketAddr, [u8; 32]>,
    inbox: VecDeque<Received>,
    dynamic: Option<DynamicPeeringReceiver>,
    dynamic_initiator: Option<DynamicPeeringInitiator>,
    own: Option<LocalTicket>,
    #[cfg(target_os = "linux")]
    routes: Vec<PeeringRoute>,
}

struct LocalTicket {
    ticket: Ticket,
    deadline: u64,
}

struct Peer {
    config: GatewayConfig,
    traffic: crate::metrics::TransportMetrics,
    tickets: TicketStore,
    attempt: Option<Attempt>,
    active: Option<Channel>,
    next_dial: u64,
    endpoint_cursor: usize,
    last: Option<Accepted>,
    #[cfg(target_os = "linux")]
    last_rejection: Option<&'static str>,
}

struct TicketStore {
    path: PathBuf,
    _lock: File,
    saved_revision: Option<u64>,
}

impl TicketStore {
    fn open(directory: &Path, trust: &mut PeeringTrust) -> Result<Self> {
        let mut name = format!("peering-{}-", u8::from(trust.initiates()));
        for byte in trust.context().bytes().into_iter().chain(trust.authority()) {
            write!(name, "{byte:02x}").expect("String writes cannot fail");
        }
        let path = directory.join(name).with_extension("ticket");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.with_extension("lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
        }
        lock.try_lock()
            .map_err(|_| Error::Invalid("PEERING_TICKET_STORE_LOCKED"))?;
        let saved_revision = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => {
                if !file.metadata()?.is_file() {
                    return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
                }
                let mut bytes = Vec::new();
                file.take((TICKET_LEN + 1) as u64).read_to_end(&mut bytes)?;
                let ticket = Ticket::decode(&bytes)?;
                let revision = ticket.claims.revision;
                // 较新的本地票据优先，磁盘票据仍须通过固定 authority 的签名校验。
                match trust.observe_ticket(ticket) {
                    Ok(()) | Err(Error::Invalid("PEERING_STALE_REVISION")) => Some(revision),
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let mut store = Self {
            path,
            _lock: lock,
            saved_revision,
        };
        store.save(trust)?;
        Ok(store)
    }

    fn save(&mut self, trust: &PeeringTrust) -> Result<()> {
        let Some(ticket) = trust.known_ticket() else {
            return Ok(());
        };
        let revision = Some(ticket.claims.revision);
        if revision == self.saved_revision {
            return Ok(());
        }
        let next = self.path.with_extension("next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&next)?;
        if !file.metadata()?.is_file() {
            return Err(Error::Invalid("BAD_PEERING_TICKET_STORE"));
        }
        file.write_all(&ticket.encode()?)?;
        file.sync_all()?;
        fs::rename(next, &self.path)?;
        File::open(self.path.parent().expect("ticket state directory"))?.sync_all()?;
        self.saved_revision = revision;
        Ok(())
    }
}

struct Accepted {
    sequence: u64,
    id: PathId,
    endpoint: Endpoint,
    bytes: Vec<u8>,
}

struct Attempt {
    id: PathId,
    endpoint: Endpoint,
    deadline: u64,
    local_revision: u64,
    next_send: u64,
    output: Vec<u8>,
    phase: Phase,
}

enum Phase {
    Noise(Box<NoisePhase>),
    Ready(Box<Channel>),
}

struct NoisePhase {
    state: PeeringHandshake,
    ticket: Option<Ticket>,
    initial: Option<Payload>,
    retries: u8,
}

struct Channel {
    endpoint: Endpoint,
    id: PathId,
    local_label: u16,
    local_revision: u64,
    local_fragmentation: bool,
    remote_ready: Option<(u16, u16, bool)>,
    ticket: Ticket,
    keys: PeeringSession,
    lease: u64,
    confirm: Option<Vec<u8>>,
}

impl Channel {
    fn live(&self, trust: &PeeringTrust, revision: u64, wall: u64, now: u64) -> bool {
        self.local_revision == revision
            && now < self.lease
            && trust.allows(&self.keys.gateway, wall, now)
    }

    fn ready(&self, fragmentation: bool) -> Payload {
        Payload::PeeringReady {
            id: self.id,
            epoch: self.keys.data.epoch,
            hash: self.keys.data.hash,
            data_version: 1,
            control_version: 1,
            fragmentation,
            receive_label: self.local_label,
            frame_budget: FRAME_BUDGET,
        }
    }
}

impl Peering {
    pub(crate) fn handshakes(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.attempt.is_some())
            .count()
    }

    pub(crate) fn sessions(&self) -> usize {
        self.peers
            .values()
            .map(|peer| {
                usize::from(peer.active.is_some())
                    + usize::from(
                        peer.attempt
                            .as_ref()
                            .is_some_and(|a| matches!(a.phase, Phase::Ready(_))),
                    )
            })
            .sum()
    }

    pub(crate) fn inbox_len(&self) -> usize {
        self.inbox.len()
    }

    pub(crate) fn member_limits(&self, limits: &crate::Limits) -> crate::Limits {
        let mut available = limits.clone();
        available.handshakes = available.handshakes.saturating_sub(self.handshakes());
        available.sessions = available.sessions.saturating_sub(self.sessions());
        available
    }

    pub(crate) fn occupies(&self, address: SocketAddr) -> bool {
        self.endpoints.contains_key(&address)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn endpoint_ips(&self) -> impl Iterator<Item = std::net::IpAddr> + '_ {
        self.endpoints
            .keys()
            .map(|address| address.ip().to_canonical())
    }
}

impl Node {
    /// `state_dir` 是调用方管理的私有状态目录，重启后应继续使用同一目录。
    pub fn configure_peering(
        &mut self,
        configs: Vec<GatewayConfig>,
        local_ticket: Ticket,
        authorities: &[[u8; 32]],
        state_dir: &Path,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "linux")]
        if !self.peering.routes.is_empty() {
            return Err(Error::Invalid("PEERING_ROUTES_ALREADY_CONFIGURED"));
        }
        if self.peering.own.is_some()
            || !self.transports.require_hop_auth
            || self.transports.tcp_only
            || configs.is_empty()
            || configs.len() > self.limits.sessions.min(self.limits.handshakes)
        {
            return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
        }
        local_ticket.verify(self.trust.network, authorities, wall)?;
        let claims = &local_ticket.claims;
        if claims.subject != self.identity.public()
            || claims.revoked
            || !claims.data
            || !self.trust.member(&self.id())?.data
        {
            return Err(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"));
        }
        let local = (self.trust.network, self.id());
        let state_dir = state_dir.canonicalize()?;
        let mut state = Peering::default();
        for mut config in configs {
            let context = config.trust.context().bytes();
            if config.trust.local() != local
                || context == local.0
                || state.peers.contains_key(&context)
                || !(1..=crate::MAX_BIND_ADDRESSES).contains(&config.endpoints.len())
            {
                return Err(Error::Invalid("BAD_PEERING_CONFIGURATION"));
            }
            for &address in &config.endpoints {
                if state.endpoints.insert(address, context).is_some()
                    || self.tuple_owner(address).is_some()
                    || self
                        .transports
                        .neighbors
                        .values()
                        .any(|n| n.endpoints.contains_key(&address))
                {
                    return Err(Error::Invalid("PEERING_ENDPOINT_COLLISION"));
                }
                self.peering_endpoint(address)?;
                self.check_peering_transport(&config.trust, address)?;
            }
            let tickets = TicketStore::open(&state_dir, &mut config.trust)?;
            state.peers.insert(
                context,
                Peer {
                    config,
                    traffic: Default::default(),
                    tickets,
                    attempt: None,
                    active: None,
                    next_dial: now,
                    endpoint_cursor: 0,
                    last: None,
                    #[cfg(target_os = "linux")]
                    last_rejection: None,
                },
            );
        }
        state.own = Some(LocalTicket {
            deadline: now.saturating_add((claims.expires - wall).saturating_mul(1000)),
            ticket: local_ticket,
        });
        self.peering = state;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_link_status(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Option<(
        &'static str,
        Option<&'static str>,
        &crate::metrics::TransportMetrics,
    )> {
        let peer = self.peering.peers.get(&context.bytes())?;
        let state = if self.verified_gateway(context, wall, now).is_some() {
            "established"
        } else if peer.attempt.is_some() {
            "handshaking"
        } else {
            "waiting"
        };
        let rejection = self
            .live_local_peering(wall, now)
            .err()
            .map(|_| "PEERING_LOCAL_TICKET_DENIED")
            .or_else(|| {
                peer.config
                    .trust
                    .known_ticket()
                    .filter(|ticket| ticket.claims.revoked)
                    .map(|_| "PEERING_REMOTE_TICKET_REVOKED")
            })
            .or(peer.last_rejection);
        Some((state, rejection, &peer.traffic))
    }

    /// 接收部署方已验证来源的远端签发材料；不广播，也不更新成员表。
    pub fn observe_peering_ticket(
        &mut self,
        context: PeerContextId,
        ticket: Ticket,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.with_peering(context.bytes(), |node, peer| {
            peer.config.trust.observe_ticket(ticket)?;
            node.expire_peering(peer, wall, now);
            peer.tickets.save(&peer.config.trust)
        })
    }

    pub fn verified_gateway(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Option<&VerifiedGateway> {
        let (ticket, _) = self.live_local_peering(wall, now).ok()?;
        let peer = self.peering.peers.get(&context.bytes())?;
        let channel = peer
            .active
            .as_ref()
            .filter(|c| c.live(&peer.config.trust, ticket.claims.revision, wall, now))?;
        Some(&channel.keys.gateway)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_forwarding_session(
        &self,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Result<(bee_core::EpochId, u64, bee_core::NodeId)> {
        let Some(peer) = self.peering.peers.get(&context.bytes()) else {
            let entry = self
                .peering
                .dynamic_sessions
                .values()
                .find(|entry| {
                    entry.instance.link.context().is_ok_and(|id| id == context)
                        && self.live_dynamic_forwarding(entry, wall, now)
                })
                .ok_or(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))?;
            return Ok((
                entry.instance.epoch,
                entry.credential_expires,
                entry.instance.link.remote_node,
            ));
        };
        let (ticket, local_deadline) = self.live_local_peering(wall, now)?;
        let channel = peer
            .active
            .as_ref()
            .filter(|c| c.live(&peer.config.trust, ticket.claims.revision, wall, now))
            .ok_or(Error::Invalid("PEERING_NOT_READY"))?;
        let (_, budget, remote_fragmentation) = channel.remote_ready.expect("active peering ready");
        let whole = usize::from(budget.min(FRAME_BUDGET))
            - bee_wire::HEADER_LEN
            - bee_wire::TAG_LEN
            - bee_wire::HOP_TAG_LEN;
        if self.transports.tun_mtu > whole && !(channel.local_fragmentation && remote_fragmentation)
        {
            return Err(Error::Invalid("PEERING_MTU_UNSUPPORTED"));
        }
        let deadline = channel
            .lease
            .min(local_deadline)
            .min(channel.keys.gateway.deadline());
        let expires = channel
            .keys
            .gateway
            .expires()
            .min(ticket.claims.expires)
            .min(wall.saturating_add((deadline - now).div_ceil(1000)));
        Ok((
            channel.keys.data.epoch,
            expires,
            channel.keys.gateway.peer(),
        ))
    }

    fn live_dynamic_forwarding(&self, entry: &DynamicPeeringEntry, wall: u64, now: u64) -> bool {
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

    #[cfg(target_os = "linux")]
    pub(crate) fn peering_dynamic_grant(
        &self,
        context: PeerContextId,
        link: PeerLinkId,
        instance_epoch: bee_core::EpochId,
        data_epoch: bee_core::EpochId,
        (wall, now): (u64, u64),
    ) -> Option<&MemberGrant> {
        if self.peering.peers.contains_key(&context.bytes()) {
            return None;
        }
        let entry = self.peering.dynamic_sessions.get(&link)?;
        // DATA 使用 Noise 握手摘要派生的 epoch，会话实例则使用握手首帧声明的 epoch。
        (entry.instance.epoch == instance_epoch
            && entry.session.data.epoch == data_epoch
            && self.live_dynamic_forwarding(entry, wall, now))
        .then_some(&entry.session.grant)
    }

    pub fn receive_peering_ip(&mut self, wall: u64, now: u64) -> Option<Received> {
        while let Some(packet) = self.peering.inbox.pop_front() {
            let valid = match packet.scope {
                SessionScope::Peering(context) => {
                    self.verified_gateway(context, wall, now).is_some()
                        && self.peering.peers[&context.bytes()]
                            .active
                            .as_ref()
                            .is_some_and(|c| c.keys.data.epoch == packet.epoch)
                }
                SessionScope::Dynamic(link) => self
                    .peering
                    .dynamic_sessions
                    .get(&link)
                    .is_some_and(|entry| {
                        entry.trust.check_approval(self).is_ok()
                            && wall < entry.credential_expires
                            && now < entry.expires_at_ms
                            && entry.session.data.epoch == packet.epoch
                            && link.remote_node == packet.peer
                    }),
                SessionScope::Member(_) => false,
            };
            if valid {
                return Some(packet);
            }
        }
        None
    }

    /// 只发送已通过上层授权的完整 IP 包，不选择业务路由或跨网转接。
    /// 有静态配置时沿用静态会话；仅在没有静态配置时查找动态会话。
    pub fn send_peering_ip(
        &mut self,
        context: PeerContextId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_native()?;
        if !self.peering.peers.contains_key(&context.bytes()) {
            return self.send_dynamic_peering_ip(context, packet, wall, now);
        }
        let revision = self.live_local_peering(wall, now)?.0.claims.revision;
        self.with_peering(context.bytes(), |node, peer| {
            let trust = &peer.config.trust;
            let channel = peer
                .active
                .as_ref()
                .filter(|c| c.live(trust, revision, wall, now))
                .ok_or(Error::Invalid("PEERING_NOT_READY"))?;
            let (label, budget, _) = channel.remote_ready.expect("active peering ready");
            let frames = channel.keys.data.encrypt_packet(
                packet,
                label,
                1,
                usize::from(budget.min(FRAME_BUDGET)),
                true,
                now / 1000,
            )?;
            for mut frame in frames {
                frame.extend(channel.keys.hop.send.tag(channel.id, 1, &frame)?);
                node.peering_send(trust, channel.endpoint, &frame, now)?;
                peer.traffic.tx_frames += 1;
                peer.traffic.tx_bytes += frame.len() as u64;
                node.stats.wire_sent_data += 1;
            }
            node.stats.sent_data += 1;
            Ok(())
        })
    }

    fn send_dynamic_peering_ip(
        &mut self,
        context: PeerContextId,
        packet: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.check_management_available()?;
        let entry = self
            .peering
            .dynamic_sessions
            .values()
            .find(|entry| {
                entry.instance.link.context().is_ok_and(|id| id == context)
                    && self.live_dynamic_forwarding(entry, wall, now)
            })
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

    fn live_local_peering(&self, wall: u64, now: u64) -> Result<(&Ticket, u64)> {
        self.native_io.check_alive()?;
        self.check_management_available()?;
        let own = self
            .peering
            .own
            .as_ref()
            .ok_or(Error::Invalid("PEERING_NOT_CONFIGURED"))?;
        let local = self.id();
        if !self.trust.member(&local)?.data {
            return Err(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"));
        }
        #[cfg(target_os = "linux")]
        if let Some(enrollment) = &self.enrollment {
            self.check_member_lease(local, now, true)?;
            let remaining = enrollment.members.remaining(&local, wall, now)?;
            let ticket = enrollment
                .members
                .ticket(&local)
                .ok_or(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"))?;
            if !ticket.claims.data || ticket.claims.subject != self.identity.public() {
                return Err(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"));
            }
            return Ok((ticket, now.saturating_add(remaining)));
        }
        let claims = &own.ticket.claims;
        if now >= own.deadline || !(claims.not_before..claims.expires).contains(&wall) {
            return Err(Error::Invalid("PEERING_LOCAL_TICKET_DENIED"));
        }
        Ok((&own.ticket, own.deadline))
    }

    fn with_peering<T>(
        &mut self,
        context: [u8; 32],
        f: impl FnOnce(&mut Node, &mut Peer) -> Result<T>,
    ) -> Result<T> {
        let mut peer = self
            .peering
            .peers
            .remove(&context)
            .ok_or(Error::Invalid("UNKNOWN_PEERING_CONTEXT"))?;
        let result = f(self, &mut peer);
        #[cfg(target_os = "linux")]
        if let Err(error) = &result {
            peer.last_rejection = Some(match error {
                Error::Invalid(code) => code,
                Error::Wire(_) | Error::Control(_) => "BAD_PEERING_FRAME",
                Error::Noise(_) => "PEERING_NOISE_REJECTED",
                Error::Io(_) => "PEERING_IO_ERROR",
            });
        }
        self.peering.peers.insert(context, peer);
        result
    }

    fn peering_endpoint(&self, address: SocketAddr) -> Result<Endpoint> {
        let socket = self
            .transports
            .sockets
            .iter()
            .position(|s| {
                s.local_addr()
                    .is_ok_and(|local| local.is_ipv6() == address.is_ipv6())
            })
            .ok_or(Error::Invalid("NO_SOCKET_FAMILY"))?;
        Ok(Endpoint {
            address,
            socket,
            tcp: false,
        })
    }

    fn check_peering_transport(&mut self, trust: &PeeringTrust, address: SocketAddr) -> Result<()> {
        if !bee_core::transport::is_unicast_target(address) {
            return Err(Error::Invalid("BAD_PEERING_ENDPOINT"));
        }
        #[cfg(target_os = "linux")]
        self.check_host_endpoint(address.ip().to_canonical())?;
        self.native_io.transport_policy().check_peer(
            bee_core::native::Protocol::Udp,
            trust.remote().1,
            address,
        )
    }

    fn peering_send(
        &mut self,
        trust: &PeeringTrust,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        if self.transports.tcp_only
            || endpoint.tcp
            || bytes.len() > UDP_MAX
            || (matches!(classify(bytes), FrameKind::Control | FrameKind::Cookie)
                && !self.output.take(bytes.len(), now))
        {
            return Err(Error::Invalid("PEERING_OUTPUT_DENIED"));
        }
        self.check_peering_transport(trust, endpoint.address)?;
        if self.send_udp_checked(
            endpoint.socket,
            Some(trust.remote().1),
            endpoint.address,
            bytes,
        )? != bytes.len()
        {
            return Err(Error::Invalid("PARTIAL_DATAGRAM"));
        }
        self.stats.udp_sent_frames += 1;
        self.telemetry.tx(endpoint.kind(), bytes.len(), true);
        Ok(())
    }

    pub(crate) fn peering_datagram(
        &mut self,
        arrival: Endpoint,
        local: SocketAddr,
        kind: &FrameKind,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Option<Result<()>> {
        // 按原始类型分流，格式损坏或验证失败的跨网帧也不能进入本网协议。
        if *kind == FrameKind::Control
            && bytes.starts_with(b"CTRL")
            && matches!(bytes.get(5), Some(0x18 | 0x19))
        {
            if self
                .peering
                .dynamic_initiator
                .as_ref()
                .is_some_and(|initiator| {
                    initiator.attempt.as_ref().is_some_and(|attempt| {
                        !arrival.tcp && arrival.address == attempt.endpoint.address
                    })
                })
            {
                let mut initiator = self
                    .peering
                    .dynamic_initiator
                    .take()
                    .expect("initiator exists");
                let attempt = initiator.attempt.take().expect("attempt exists");
                let link = attempt.instance.link;
                let result = (|| {
                    #[cfg(target_os = "linux")]
                    self.native_io.check_ingress(
                        local,
                        arrival.address,
                        Some(link.remote_node),
                        Some(arrival.kind()),
                    )?;
                    self.admission.signature(now)?;
                    self.finish_dynamic_peering(attempt, arrival.address, bytes, wall, now)?;
                    Ok(())
                })();
                let result = match result {
                    Ok(_) => {
                        let route = self.install_dynamic_peering_route(
                            link,
                            &initiator.export_prefixes,
                            &initiator.import_prefixes,
                        );
                        if route.is_err() {
                            return Some(route);
                        }
                        initiator.session = Some(link);
                        Ok(())
                    }
                    Err(error) => {
                        initiator.next_attempt_ms = now.saturating_add(1000);
                        Err(error)
                    }
                };
                self.peering.dynamic_initiator = Some(initiator);
                return Some(result);
            }
            let Some(mut receiver) = self.peering.dynamic.take() else {
                return Some(Err(Error::Invalid("PEERING_NOT_CONFIGURED")));
            };
            let result =
                self.receive_dynamic_peering(&mut receiver, arrival, local, bytes, wall, now);
            self.peering.dynamic = Some(receiver);
            return Some(result);
        }
        if *kind == FrameKind::Data {
            self.reap_dynamic_peering_sessions(wall, now);
            if let Ok((_, label)) = bee_wire::hop_fields(bytes)
                && let Some(link) = self
                    .peering
                    .dynamic_sessions
                    .iter()
                    .find_map(|(link, entry)| (entry.local_label == label).then_some(*link))
            {
                return Some(self.dynamic_peering_data(link, arrival, local, bytes, wall, now));
            }
        }
        if self.peering.peers.is_empty() {
            return None;
        }
        let endpoint_context = (!arrival.tcp)
            .then(|| self.peering.endpoints.get(&arrival.address).copied())
            .flatten();
        let control_context = (*kind == FrameKind::Control)
            .then(|| {
                let key = bytes
                    .get(bee_wire::envelope::HEADER_LEN..bee_wire::envelope::HEADER_LEN + 32)?;
                self.peering
                    .peers
                    .get_key_value(key)
                    .map(|(context, _)| *context)
            })
            .flatten();
        let context = control_context.or(endpoint_context)?;
        Some((|| {
            if endpoint_context != Some(context)
                || (*kind == FrameKind::Control && control_context != Some(context))
                || arrival.tcp
                || bytes.len() > UDP_MAX
            {
                return Err(Error::Invalid("PEERING_INGRESS_FORBIDDEN"));
            }
            self.live_local_peering(wall, now)?;
            self.with_peering(context, |node, peer| {
                #[cfg(target_os = "linux")]
                node.native_io.check_ingress(
                    local,
                    arrival.address,
                    Some(peer.config.trust.remote().1),
                    Some(arrival.kind()),
                )?;
                #[cfg(not(target_os = "linux"))]
                let _ = local;
                node.check_peering_transport(&peer.config.trust, arrival.address)?;
                node.expire_peering(peer, wall, now);
                match kind {
                    FrameKind::Control => node.peering_control(peer, arrival, bytes, (wall, now)),
                    FrameKind::Cookie => node.peering_cookie(peer, arrival, bytes, wall, now),
                    FrameKind::Data => node.peering_data(peer, arrival, bytes, now),
                    _ => Err(Error::Invalid("PEERING_INGRESS_FORBIDDEN")),
                }
            })
        })())
    }

    fn peering_control(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let parsed = SignedFrame::decode(bytes, UDP_MAX)?;
        let payload = Payload::decode_peering(parsed.header.message_type, parsed.payload)?;
        let (id, step) = match &payload {
            Payload::Signal { id, step, .. } => (*id, *step),
            Payload::PeeringReady { id, .. } => (*id, 4),
            _ => unreachable!("peering payload types"),
        };
        if id == [0; 16]
            || parsed.network != &peer.config.trust.context().bytes()
            || parsed.recipient != &self.id()
            || parsed.header.hop_limit != 1
            || bee_core::identity::node_id(parsed.origin_public) != peer.config.trust.remote().1
        {
            return Err(Error::Invalid("BAD_PEERING_CONTROL"));
        }
        if let Some(last) = &peer.last
            && parsed.sequence <= last.sequence
        {
            if last.bytes == bytes
                && last.endpoint == endpoint
                && last.id == id
                && parsed.expires > wall
            {
                if peer.attempt.as_ref().is_some_and(|a| a.id == id) {
                    return self.flush_peering(peer, wall, now);
                }
                if let Some(channel) = peer.active.as_ref().filter(|c| c.id == id)
                    && let Some(confirm) = &channel.confirm
                {
                    return self.peering_send(&peer.config.trust, endpoint, confirm, now);
                }
                return Ok(());
            }
            return Err(Error::Invalid("PEERING_CONTROL_REPLAY"));
        }
        let initiator = peer.config.trust.initiates();
        if step == 1 {
            let Payload::Signal { cookie, noise, .. } = &payload else {
                unreachable!()
            };
            if initiator
                || peer.attempt.is_some()
                || noise.len() != 32
                || noise.iter().all(|&b| b == 0)
            {
                return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
            }
            self.stats.unverified_input_bytes += bytes.len() as u64;
            if *cookie == [0; 16] {
                self.admission
                    .retry(endpoint.address.ip(), now, &self.limits)?;
                let retry = self
                    .session_engine
                    .cookies()
                    .retry(*parsed.network, endpoint.address, id, wall)?
                    .encode()?;
                if retry.len() > bytes.len() {
                    return Err(Error::Invalid("AMPLIFICATION_RESOURCE_LIMITED"));
                }
                self.peering_send(&peer.config.trust, endpoint, &retry, now)?;
                self.stats.cookie_retries_sent += 1;
                self.stats.unverified_response_bytes += retry.len() as u64;
                return Ok(());
            }
            if !self.session_engine.cookies().verify(
                *parsed.network,
                endpoint.address,
                id,
                cookie,
                wall,
            ) {
                return Err(Error::Invalid("COOKIE_INVALID"));
            }
            self.stats.cookies_validated += 1;
            self.peering_handshake_capacity()?;
        } else {
            let attempt = peer
                .attempt
                .as_ref()
                .filter(|a| a.id == id && a.endpoint == endpoint)
                .ok_or(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"))?;
            let expected = match &attempt.phase {
                Phase::Noise(_) => {
                    if initiator {
                        2
                    } else {
                        3
                    }
                }
                Phase::Ready(_) => 4,
            };
            if step != expected {
                return Err(Error::Invalid("PEERING_UNEXPECTED_SIGNAL"));
            }
        }
        self.admission.signature(now)?;
        self.stats.signature_checks += 1;
        let pending_ticket = peer.attempt.as_ref().and_then(|a| match &a.phase {
            Phase::Noise(phase) => phase.ticket.as_ref(),
            Phase::Ready(channel) => Some(&channel.ticket),
        });
        let control = peer
            .config
            .trust
            .decode_control(bytes, pending_ticket, wall)?;
        if step < 4 {
            self.admission.handshake(now)?;
        }
        self.advance_peering(peer, (endpoint, id), control, (wall, now))?;
        peer.last = Some(Accepted {
            sequence: parsed.sequence,
            id,
            endpoint,
            bytes: bytes.to_vec(),
        });
        self.flush_peering(peer, wall, now)
    }

    fn advance_peering(
        &mut self,
        peer: &mut Peer,
        (endpoint, id): (Endpoint, PathId),
        control: VerifiedPeeringControl,
        (wall, now): (u64, u64),
    ) -> Result<()> {
        let (own_ticket, own_deadline) = self.live_local_peering(wall, now)?;
        let local_revision = own_ticket.claims.revision;
        let trust = &mut peer.config.trust;
        match *control.payload() {
            Payload::Signal { step: 1, .. } => {
                let ticket = control.ticket().clone();
                let mut state = PeeringHandshake::new(&self.identity, trust, false, id, wall)?;
                state.read(control, trust, wall)?;
                trust.observe_ticket(ticket.clone())?;
                peer.tickets.save(trust)?;
                let reply = Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 2,
                    cookie: [0; 16],
                    noise: state.write()?,
                    ticket: Some(own_ticket.encode()?),
                };
                let output = self
                    .signer
                    .encode_peering(&self.identity, trust, &reply, wall)?;
                peer.attempt = Some(Attempt {
                    id,
                    endpoint,
                    deadline: now.saturating_add(HALF_OPEN_TTL_MS),
                    local_revision,
                    next_send: now,
                    output,
                    phase: Phase::Noise(Box::new(NoisePhase {
                        state,
                        ticket: Some(ticket),
                        initial: None,
                        retries: 0,
                    })),
                });
                self.stats.noise_started += 1;
            }
            Payload::Signal { step, .. } => {
                let ticket = control.ticket().clone();
                let mut attempt = peer.attempt.take().expect("checked handshake");
                let Phase::Noise(phase) = attempt.phase else {
                    unreachable!()
                };
                let mut state = phase.state;
                state.read(control, trust, wall)?;
                let noise = if step == 2 {
                    Some(state.write()?)
                } else {
                    None
                };
                let keys = state.finish(trust, wall, now)?;
                peer.tickets.save(trust)?;
                if self.session_engine.session_count()
                    + self.peering.sessions()
                    + usize::from(peer.active.is_some())
                    >= self.limits.sessions
                    || self.path_runtime.paths.labels.occupied() >= self.limits.labels
                {
                    return Err(Error::Invalid("PEERING_SESSION_RESOURCE_LIMITED"));
                }
                let lease = keys
                    .gateway
                    .deadline()
                    .min(own_deadline)
                    .min(now.saturating_add(REKEY_SECS * 1000));
                let binding = Binding::pending_peering(
                    trust.context(),
                    id,
                    trust.remote().1,
                    keys.data.epoch,
                    keys.hop.receive.epoch(),
                    lease,
                );
                let labels = &mut self.path_runtime.paths.labels;
                let local_label = labels.allocate(binding)?;
                let ch = Channel {
                    endpoint,
                    id,
                    local_label,
                    local_revision,
                    local_fragmentation: true,
                    remote_ready: None,
                    ticket,
                    keys,
                    lease,
                    confirm: None,
                };
                let reply = noise.map_or_else(
                    || ch.ready(ch.local_fragmentation),
                    |noise| Payload::Signal {
                        mode: SessionMode::Peering,
                        id,
                        step: 3,
                        cookie: [0; 16],
                        noise,
                        ticket: None,
                    },
                );
                let setup = labels
                    .authenticate(local_label, Arc::clone(&ch.keys.hop.receive))
                    .and_then(|()| {
                        self.signer
                            .encode_peering(&self.identity, trust, &reply, wall)
                    });
                attempt.output = match setup {
                    Ok(output) => output,
                    Err(error) => {
                        labels.revoke_ms(local_label, now)?;
                        return Err(error);
                    }
                };
                attempt.phase = Phase::Ready(Box::new(ch));
                peer.attempt = Some(attempt);
            }
            Payload::PeeringReady {
                id,
                epoch,
                hash,
                fragmentation,
                receive_label,
                frame_budget,
                ..
            } => {
                let attempt = peer.attempt.as_mut().expect("checked handshake");
                let Phase::Ready(ch) = &mut attempt.phase else {
                    unreachable!()
                };
                let remote = (receive_label, frame_budget, fragmentation);
                if ch.id != id
                    || ch.keys.data.epoch != epoch
                    || ch.keys.data.hash != hash
                    || !ch.live(trust, local_revision, wall, now)
                    || (!trust.initiates() && fragmentation && !ch.local_fragmentation)
                    || ch.remote_ready.is_some_and(|existing| existing != remote)
                {
                    return Err(Error::Invalid("BAD_PEERING_READY"));
                }
                if ch.remote_ready.is_none() {
                    let negotiated = ch.local_fragmentation && fragmentation;
                    if trust.initiates() {
                        attempt.output = self.signer.encode_peering(
                            &self.identity,
                            trust,
                            &ch.ready(negotiated),
                            wall,
                        )?;
                    } else {
                        attempt.output.clear();
                    }
                    ch.keys.data.negotiate_fragmentation(negotiated)?;
                    ch.remote_ready = Some(remote);
                }
            }
            _ => return Err(Error::Invalid("BAD_PEERING_CONTROL")),
        }
        Ok(())
    }

    fn flush_peering(&mut self, peer: &mut Peer, wall: u64, now: u64) -> Result<()> {
        let local_revision = self.live_local_peering(wall, now)?.0.claims.revision;
        let Some(attempt) = peer.attempt.as_mut() else {
            return Ok(());
        };
        let trust = &peer.config.trust;
        attempt.next_send = now.saturating_add(RETRY_MS);
        if !attempt.output.is_empty() {
            self.peering_send(trust, attempt.endpoint, &attempt.output, now)?;
        }
        if let Phase::Ready(ch) = &attempt.phase
            && ch.remote_ready.is_some()
            && ch.live(trust, local_revision, wall, now)
        {
            self.path_runtime
                .paths
                .labels
                .activate_ms(ch.local_label, ch.id, 1, now)?;
            let attempt = peer.attempt.take().expect("checked attempt");
            let Phase::Ready(mut ch) = attempt.phase else {
                unreachable!()
            };
            ch.confirm = trust.initiates().then_some(attempt.output);
            if let Some(old) = peer.active.replace(*ch) {
                self.retire_peering_channel(trust.context(), &old, now);
            }
        }
        Ok(())
    }

    fn peering_cookie(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let retry = bee_wire::cookie::Retry::decode(bytes)?;
        let attempt = peer
            .attempt
            .as_mut()
            .filter(|a| a.id == retry.handshake && a.endpoint == endpoint)
            .ok_or(Error::Invalid("UNKNOWN_PEERING_HANDSHAKE"))?;
        let Phase::Noise(phase) = &mut attempt.phase else {
            return Err(Error::Invalid("UNSOLICITED_PEERING_COOKIE"));
        };
        let Some(payload @ Payload::Signal { .. }) = &mut phase.initial else {
            return Err(Error::Invalid("UNSOLICITED_PEERING_COOKIE"));
        };
        let bucket = wall / 10;
        let issued = u64::from(retry.bucket);
        if phase.retries >= 2
            || retry.cookie == [0; 16]
            || (issued != bucket && issued + 1 != bucket)
        {
            return Err(Error::Invalid("BAD_PEERING_COOKIE_RETRY"));
        }
        let Payload::Signal { cookie, .. } = payload else {
            unreachable!()
        };
        *cookie = retry.cookie;
        attempt.output =
            self.signer
                .encode_peering(&self.identity, &peer.config.trust, payload, wall)?;
        phase.retries += 1;
        self.flush_peering(peer, wall, now)
    }

    fn dynamic_peering_data(
        &mut self,
        link: PeerLinkId,
        endpoint: Endpoint,
        local: SocketAddr,
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        self.peering
            .dynamic_sessions
            .get(&link)
            .ok_or(Error::Invalid("PEERING_SESSION_EXPIRED"))?
            .trust
            .check_approval(self)?;
        let entry = self
            .peering
            .dynamic_sessions
            .get_mut(&link)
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

    fn peering_data(
        &mut self,
        peer: &mut Peer,
        endpoint: Endpoint,
        bytes: &[u8],
        now: u64,
    ) -> Result<()> {
        if bytes.len() > usize::from(FRAME_BUDGET) {
            return Err(Error::Invalid("DATAGRAM_TOO_LARGE"));
        }
        let ch = peer
            .active
            .as_mut()
            .filter(|c| c.endpoint == endpoint)
            .ok_or(Error::Invalid("PEERING_INGRESS_NOT_AUTHENTICATED"))?;
        if self.inbox.len() + self.peering.inbox.len() >= self.limits.inbox {
            return Err(Error::Invalid("INBOX_RESOURCE_LIMITED"));
        }
        let trust = &peer.config.trust;
        let (source, epoch, len) = self.path_runtime.paths.labels.receive_peering(
            &ch.keys.gateway,
            ch.local_label,
            bytes,
            now,
        )?;
        if epoch != ch.keys.data.epoch {
            return Err(Error::Invalid("PEERING_EPOCH_MISMATCH"));
        }
        // 和成员路径一样，按 Hop/Label 校验通过的 DATA 帧计数，包含每个分片。
        peer.traffic.rx_frames += 1;
        peer.traffic.rx_bytes += bytes.len() as u64;
        let scope = SessionScope::Peering(trust.context());
        let packet = match ch.keys.data.decrypt_e2e(&bytes[..len])? {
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

    fn peering_handshake_capacity(&self) -> Result<()> {
        if self.session_engine.handshakes.len() + self.peering.handshakes()
            >= self.limits.handshakes
        {
            return Err(Error::Invalid("PEERING_HANDSHAKE_RESOURCE_LIMITED"));
        }
        Ok(())
    }

    fn retire_peering_channel(&mut self, context: PeerContextId, channel: &Channel, now: u64) {
        let _ = self
            .path_runtime
            .paths
            .labels
            .revoke_ms(channel.local_label, now);
        let scope = SessionScope::Peering(context);
        let epoch = channel.keys.data.epoch;
        self.reassembler
            .remove_epoch(scope, channel.keys.gateway.peer(), epoch);
        self.peering
            .inbox
            .retain(|p| p.scope != scope || p.epoch != epoch);
    }

    fn expire_peering(&mut self, peer: &mut Peer, wall: u64, now: u64) {
        #[cfg(target_os = "linux")]
        if peer
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.deadline <= now)
        {
            peer.last_rejection
                .get_or_insert("PEERING_HANDSHAKE_TIMEOUT");
        }
        let trust = &peer.config.trust;
        let revision = self
            .live_local_peering(wall, now)
            .ok()
            .map(|(ticket, _)| ticket.claims.revision);
        if peer.attempt.as_ref().is_some_and(|a| {
            revision != Some(a.local_revision)
                || a.deadline <= now
                || match &a.phase {
                    Phase::Noise(phase) => phase
                        .ticket
                        .as_ref()
                        .is_some_and(|t| !trust.keeps_ticket(t, wall)),
                    Phase::Ready(ch) => !ch.live(trust, a.local_revision, wall, now),
                }
        }) && let Some(Attempt {
            phase: Phase::Ready(ch),
            ..
        }) = peer.attempt.take()
        {
            self.retire_peering_channel(trust.context(), &ch, now);
        }
        if peer
            .active
            .as_ref()
            .is_some_and(|ch| revision.is_none_or(|revision| !ch.live(trust, revision, wall, now)))
            && let Some(ch) = peer.active.take()
        {
            self.retire_peering_channel(trust.context(), &ch, now);
        }
    }

    pub(crate) fn close_peering(&mut self, now: u64) {
        let state = std::mem::take(&mut self.peering);
        for peer in state.peers.into_values() {
            let context = peer.config.trust.context();
            if let Some(active) = peer.active {
                self.retire_peering_channel(context, &active, now);
            }
            if let Some(Attempt {
                phase: Phase::Ready(staged),
                ..
            }) = peer.attempt
            {
                self.retire_peering_channel(context, &staged, now);
            }
        }
    }

    pub(crate) fn peering_tick(&mut self, wall: u64, now: u64) {
        let contexts: Vec<_> = self.peering.peers.keys().copied().collect();
        for context in contexts {
            let result = self.with_peering(context, |node, peer| {
                node.expire_peering(peer, wall, now);
                if node.live_local_peering(wall, now).is_err() {
                    return Ok(());
                }
                if let Some(attempt) = &peer.attempt {
                    return if attempt.next_send <= now {
                        node.flush_peering(peer, wall, now)
                    } else {
                        Ok(())
                    };
                }
                if !peer.config.trust.initiates()
                    || now < peer.next_dial
                    || peer.active.as_ref().is_some_and(|ch| {
                        ch.lease > now.saturating_add(HALF_OPEN_TTL_MS)
                            && !ch.keys.data.needs_rekey(now / 1000)
                    })
                {
                    return Ok(());
                }
                peer.next_dial = now.saturating_add(HALF_OPEN_TTL_MS);
                node.peering_handshake_capacity()?;
                node.admission.handshake(now)?;
                let endpoints = &peer.config.endpoints;
                let endpoint = node.peering_endpoint(endpoints[peer.endpoint_cursor])?;
                peer.endpoint_cursor = (peer.endpoint_cursor + 1) % endpoints.len();
                let trust = &peer.config.trust;
                let id = bee_core::random()?;
                let mut state = PeeringHandshake::new(&node.identity, trust, true, id, wall)?;
                let (ticket, _) = node.live_local_peering(wall, now)?;
                let local_revision = ticket.claims.revision;
                let payload = Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 1,
                    cookie: [0; 16],
                    noise: state.write()?,
                    ticket: Some(ticket.encode()?),
                };
                let output = node
                    .signer
                    .encode_peering(&node.identity, trust, &payload, wall)?;
                peer.attempt = Some(Attempt {
                    id,
                    endpoint,
                    deadline: now.saturating_add(HALF_OPEN_TTL_MS),
                    local_revision,
                    next_send: now,
                    output,
                    phase: Phase::Noise(Box::new(NoisePhase {
                        state,
                        ticket: None,
                        initial: Some(payload),
                        retries: 0,
                    })),
                });
                node.stats.noise_started += 1;
                node.flush_peering(peer, wall, now)
            });
            if let Err(error) = result {
                self.record_drop(error);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{
        control::Envelope, identity::Identity, membership::TicketClaims, routing::CidrPrefix,
    };
    use bee_wire::DataHeader;

    const WALL: u64 = 10_000;

    fn bind_member(
        dir: &Path,
        identity: Identity,
        ticket: &Ticket,
        root: [u8; 32],
        name: &str,
    ) -> Node {
        let sequence_file = dir.join(name);
        let initialize = !sequence_file.with_extension("management").exists();
        Node::bind_member(
            identity,
            crate::enrollment::Config {
                ticket: ticket.clone(),
                authorities: vec![root],
                management: crate::management::Config {
                    state_file: sequence_file.with_extension("management"),
                    governance_public: root,
                    realm: [1; 16],
                    epoch: 1,
                    initialize,
                },
                sequence_file,
            },
            &["127.0.0.1:0".parse().unwrap()],
            crate::Limits::default(),
            WALL,
            0,
        )
        .unwrap()
    }

    fn setup(dir: &Path) -> ([Node; 2], PeerContextId, Identity, Ticket) {
        setup_with_roots(
            dir,
            Identity::generate().unwrap(),
            Identity::generate().unwrap(),
            None,
        )
    }

    fn observation_key(d: &ExportDeclaration) -> PeeringObservationKey {
        PeeringObservationKey {
            publisher: d.publisher,
            recipient: d.recipient,
            direction: d.direction,
            scope: [3; 32],
        }
    }

    fn approve(
        dir: &Path,
        name: &str,
        node: &Identity,
        root: &Identity,
        declaration: &ExportDeclaration,
    ) {
        use bee_core::management::{Action, Claims, Op, PERMANENT, PeeringApproval, State};
        let network = declaration.recipient;
        let mut state = State::new(network, root.public(), 1).unwrap();
        let op = Op::signed(
            root,
            Claims {
                network,
                epoch: 1,
                author_seq: 1,
                issued: WALL,
                expires: PERMANENT,
                capability_proof: [0; 32],
                parents: vec![],
            },
            Action::PeeringApproval(PeeringApproval {
                import_key: observation_key(declaration).digest().unwrap(),
                generation: declaration.generation,
                version: declaration.version,
                digest: peering_content_digest(&declaration.encode().unwrap()),
                limits: [5; 32],
                expected_op: [0; 32],
                enabled: true,
            }),
        )
        .unwrap();
        let commit = state.prepare(op, root, WALL).unwrap();
        state.accept(commit).unwrap();
        crate::management::initialize_rejoin(
            &crate::management::Config {
                state_file: dir.join(name).with_extension("management"),
                governance_public: root.public(),
                realm: [1; 16],
                epoch: 1,
                initialize: true,
            },
            network,
            node.id(),
            state,
        )
        .unwrap();
    }

    fn setup_with_roots(
        dir: &Path,
        a_root: Identity,
        b_root: Identity,
        declarations: Option<[&ExportDeclaration; 2]>,
    ) -> ([Node; 2], PeerContextId, Identity, Ticket) {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let a_id = ([1; 32], a.id());
        let b_id = ([2; 32], b.id());
        let ticket = |issuer: &Identity, network, subject| {
            Ticket::sign(
                TicketClaims {
                    network,
                    subject,
                    revision: 1,
                    not_before: WALL,
                    expires: u64::MAX,
                    relay: false,
                    data: true,
                    revoked: false,
                },
                issuer,
            )
            .unwrap()
        };
        let a_ticket = ticket(&a_root, a_id.0, a.public());
        let b_ticket = ticket(&b_root, b_id.0, b.public());
        if let Some([local, remote]) = declarations {
            approve(dir, "a", &a, &a_root, remote);
            approve(dir, "b", &b, &b_root, local);
        }
        let mut a = bind_member(dir, a, &a_ticket, a_root.public(), "a");
        let mut b = bind_member(dir, b, &b_ticket, b_root.public(), "b");
        let pin_a = PeeringTrust::new(a_id, b_id, b_root.public()).unwrap();
        let context = pin_a.context();
        let pin_b = PeeringTrust::new(b_id, a_id, a_root.public()).unwrap();
        a.configure_peering(
            vec![GatewayConfig {
                trust: pin_a,
                endpoints: b.addresses().unwrap(),
            }],
            a_ticket.clone(),
            &[a_root.public()],
            dir,
            WALL,
            0,
        )
        .unwrap();
        b.configure_peering(
            vec![GatewayConfig {
                trust: pin_b,
                endpoints: a.addresses().unwrap(),
            }],
            b_ticket,
            &[b_root.public()],
            dir,
            WALL,
            0,
        )
        .unwrap();
        ([a, b], context, a_root, a_ticket)
    }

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
        let ([a, b], _, _, _) = setup_with_roots(dir, a_root, b_root, Some([&local, &remote]));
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
                node: a,
                grant: a_grant,
                trust: a_trust,
            },
            DynamicSide {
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
        fixture_until(dir, WALL + 300)
    }

    fn fixture_until(
        dir: &Path,
        expires: u64,
    ) -> (Node, Node, MemberGrant, DynamicPeeringTrust, Identity) {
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
        (left.node, right.node, left.grant, left.trust, issuer)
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

    #[test]
    fn peering_dynamic_initiator_rejects_wrong_direction() {
        let dir = TempDir::new("bee-dynamic-initiator-direction");
        let (mut a, b, local, remote, _) = peering_dynamic_fixture(dir.path());
        assert!(matches!(
            a.configure_dynamic_peering_initiator(
                b.peering.dynamic.as_ref().unwrap().grant.clone(),
                b.peering.dynamic.as_ref().unwrap().trust.clone(),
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
        assert!(
            a.peering
                .dynamic_initiator
                .as_ref()
                .unwrap()
                .attempt
                .is_some()
        );
        let mut buffer = [0; UDP_MAX];
        let (n, _) = b.transports.sockets[0].recv_from(&mut buffer).unwrap();
        assert_eq!(classify(&buffer[..n]), FrameKind::Control);
        a.peering_dynamic_tick(WALL, 3000).unwrap();
        assert!(
            a.peering
                .dynamic_initiator
                .as_ref()
                .unwrap()
                .attempt
                .is_none()
        );
        a.peering_dynamic_tick(WALL, 3999).unwrap();
        assert!(
            a.peering
                .dynamic_initiator
                .as_ref()
                .unwrap()
                .attempt
                .is_none()
        );
        a.peering_dynamic_tick(WALL, 4000).unwrap();
        assert!(
            a.peering
                .dynamic_initiator
                .as_ref()
                .unwrap()
                .attempt
                .is_some()
        );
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
        let first = a.peering.dynamic_sessions.values().next().unwrap();
        let second = b.peering.dynamic_sessions.values().next().unwrap();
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
        let first = a.peering.dynamic_sessions.values().next().unwrap();
        let second = b.peering.dynamic_sessions.values().next().unwrap();
        assert_eq!(first.session.data.hash, second.session.data.hash);
        let expiry = first.credential_expires;
        let deadline = second.expires_at_ms;
        assert_eq!(a.peering_routes().len(), 1);
        assert_eq!(b.peering_routes().len(), 1);

        // 无后续流量时，发起方和纯接收方也应分别按两个时钟回收。
        a.poll(expiry, 4).unwrap();
        b.poll(WALL, deadline).unwrap();
        for node in [&a, &b] {
            assert!(node.peering.dynamic_sessions.is_empty());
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
        assert!(a.peering.dynamic_sessions.is_empty());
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
    fn peering_dynamic_expiry_waits_for_last_link_in_context() {
        let dir = TempDir::new("bee-dynamic-shared-route");
        let (mut a, mut b, _) = peering_dynamic_registered(dir.path());
        b.peering.peers.clear();
        let live = *b.peering.dynamic_sessions.keys().next().unwrap();
        let context = live.context().unwrap();
        // 模拟同一对节点以相反角色建立的另一条链路先到期。
        let other = PeerLinkId {
            local_role: live.remote_role,
            remote_role: live.local_role,
            ..live
        };
        let (_, mut expired) = a.peering.dynamic_sessions.pop_first().unwrap();
        expired.instance.link = other;
        expired.session.link = other;
        expired.expires_at_ms = 2;
        expired.local_label = 0; // 对端的 Label 不属于本机。
        b.peering.dynamic_sessions.insert(other, expired);
        b.reap_dynamic_peering_sessions(WALL, 2);
        assert_eq!(b.peering.dynamic_sessions.len(), 1);
        assert!(b.peering.dynamic_sessions.contains_key(&live));
        b.peering_forwarding_session(context, WALL, 2).unwrap();
        assert_eq!(b.peering_routes()[0].context, context);
        b.reap_dynamic_peering_sessions(WALL + 200, 3);
        assert!(b.peering_routes().is_empty());
    }

    #[test]
    fn peering_renewal_preserves_the_grant_sent_in_the_handshake() {
        let dir = TempDir::new("bee-renew-in-flight");
        let (mut a, mut b, local, remote, issuer) = peering_dynamic_fixture(dir.path());
        let mut renewed = b.peering.dynamic.as_ref().unwrap().grant.clone();
        let mut first_grant = renewed.clone();
        first_grant.expires = WALL + 50;
        b.replace_local_peering_grant(first_grant.sign(&issuer).unwrap())
            .unwrap();
        let (attempt, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        b.datagram_at(0, source, &mut first, WALL, 0, true).unwrap();
        renewed.sequence += 1;
        b.replace_local_peering_grant(renewed.sign(&issuer).unwrap())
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
        assert!(b.close_dynamic_peering_session(
            b.peering.dynamic_sessions.keys().next().copied().unwrap()
        ));
        assert!(b.peering_routes().is_empty());
        assert!(b.trust.external(&a_id).is_err());
        assert!(!b.trust.is_external(&a_id));
    }

    fn peering_dynamic_registered(dir: &Path) -> (Node, Node, SocketAddr) {
        registered_until(dir, WALL + 300)
    }

    fn registered_until(dir: &Path, expires: u64) -> (Node, Node, SocketAddr) {
        let (mut a, mut b, local, remote, _) = fixture_until(dir, expires);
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
        let original = *a.peering.dynamic_sessions.keys().next().unwrap();
        let mut entry = a.peering.dynamic_sessions.remove(&original).unwrap();
        entry.instance.link.remote_network = [3; 32];
        entry.session.link = entry.instance.link;
        let second = entry.instance.link;
        a.peering.dynamic_sessions.insert(second, entry);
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
        b.peering
            .dynamic
            .as_mut()
            .unwrap()
            .session
            .as_mut()
            .unwrap()
            .session
            .grant
            .subject = b.identity.public();
        assert!(matches!(
            b.take_dynamic_peering_session(WALL, 1),
            Err(Error::Invalid("IDENTITY_MISMATCH"))
        ));
        assert!(b.peering.dynamic_sessions.is_empty());
        assert!(!b.trust.is_external(&a.id()));
    }

    #[test]
    fn peering_dynamic_forwarding_session_requires_live_registration_and_prefers_static() {
        let dir = TempDir::new("bee-dynamic-forwarding");
        let (_, mut node, _) = peering_dynamic_registered(dir.path());
        let entry = node.peering.dynamic_sessions.values().next().unwrap();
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
        let a_entry = a.peering.dynamic_sessions.values().next().unwrap();
        let b_entry = b.peering.dynamic_sessions.values().next().unwrap();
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
        let context = a
            .peering
            .dynamic_sessions
            .keys()
            .next()
            .unwrap()
            .context()
            .unwrap();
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
        a.peering.dynamic_sessions.clear();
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
        let context = a
            .peering
            .dynamic_sessions
            .keys()
            .next()
            .unwrap()
            .context()
            .unwrap();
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
            let entry = receiver.peering.dynamic_sessions.values().next().unwrap();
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
        let entry = node.peering.dynamic_sessions.values().next().unwrap();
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
        let a_entry = a.peering.dynamic_sessions.values().next().unwrap();
        let b_entry = b.peering.dynamic_sessions.values().next().unwrap();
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
        let mut dynamic = b.peering.dynamic_sessions.pop_first().unwrap().1;
        dynamic.credential_expires = crate::experiment::WALL + 200;
        nodes[1].register_dynamic_label(&mut dynamic, 1).unwrap();
        nodes[1]
            .peering
            .dynamic_sessions
            .insert(dynamic.instance.link, dynamic);
        let member_ip = crate::experiment::ipv4(b"member data with dynamic session");
        nodes[0]
            .send_ip(path, &member_ip, 8, Some(false), 0)
            .unwrap();
        crate::experiment::pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, member_ip);
        assert_eq!(nodes[1].peering.dynamic_sessions.len(), 1);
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
            b.peering.dynamic.as_mut().unwrap().session = None;
            let mut entry = a.peering.dynamic_sessions.remove(&link).unwrap();
            entry.instance.link.remote_node = [i as u8 + 1; 32];
            entry.session.link = entry.instance.link;
            if i == 0 {
                original = Some(entry.instance.link);
            }
            a.peering
                .dynamic_sessions
                .insert(entry.instance.link, entry);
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
        assert_eq!(a.peering.dynamic_sessions.len(), DYNAMIC_SESSION_LIMIT);

        b.peering.dynamic.as_mut().unwrap().attempt = None;
        let mut entry = a.peering.dynamic_sessions.remove(&existing).unwrap();
        entry.instance.link = real_link;
        entry.session.link = real_link;
        a.peering.dynamic_sessions.insert(real_link, entry);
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
        assert_eq!(a.peering.dynamic_sessions.len(), DYNAMIC_SESSION_LIMIT);
        let (n, source) = b.transports.sockets[0].recv_from(&mut buf).unwrap();
        b.datagram_at(0, source, &mut buf[..n], WALL, now + 1, true)
            .unwrap();
        b.peering.dynamic_sessions = std::mem::take(&mut a.peering.dynamic_sessions);
        assert!(matches!(
            b.take_dynamic_peering_session(WALL, now + 1),
            Err(Error::Invalid("PEERING_SESSION_CAPACITY"))
        ));
        assert!(b.peering.dynamic.as_ref().unwrap().session.is_some());
        b.reap_dynamic_peering_sessions(WALL + 200, now);
        assert!(b.peering.dynamic_sessions.is_empty());
    }

    #[test]
    fn peering_rejects_invalid_grant_signature() {
        let dir = TempDir::new("bee-dynamic-bad-grant");
        let (mut a, mut b, mut local, remote, _) = peering_dynamic_fixture(dir.path());
        local.signature[0] ^= 1;
        let (_, mut first, source) = peering_dynamic_first(&mut a, &b, local, &remote);
        assert!(b.datagram_at(0, source, &mut first, WALL, 0, true).is_err());
        assert!(b.peering.dynamic.as_ref().unwrap().attempt.is_none());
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
        assert!(b.peering.dynamic.as_ref().unwrap().attempt.is_none());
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
        b.peering.dynamic = None;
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

    fn packet(len: usize) -> Vec<u8> {
        let mut packet = vec![0; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet
    }

    #[test]
    fn peering_revocation_survives_node_restart_and_rejects_conflicting_revision() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, root, old) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..4 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        assert!(b.verified_gateway(context, WALL, 0).is_some());
        assert_eq!(b.peering.peers[&key].tickets.saved_revision, Some(1));
        let revoked = Ticket::sign(
            TicketClaims {
                revision: 2,
                revoked: true,
                data: false,
                ..old.claims.clone()
            },
            &root,
        )
        .unwrap();
        b.observe_peering_ticket(context, revoked.clone(), WALL, 0)
            .unwrap();
        let mut identity = Vec::new();
        b.identity.write_private(&mut identity).unwrap();
        let enrollment = b.enrollment.as_ref().unwrap();
        let local_ticket = enrollment.own.clone();
        let local_root = enrollment.roots[0];
        let (local, remote) = ((b.trust.network, b.id()), (a.trust.network, a.id()));
        drop(b);

        let b_identity = Identity::read_private(&mut identity.as_slice()).unwrap();
        let mut restarted = bind_member(dir.path(), b_identity, &local_ticket, local_root, "b");
        restarted
            .configure_peering(
                vec![GatewayConfig {
                    trust: PeeringTrust::new(local, remote, root.public()).unwrap(),
                    endpoints: a.addresses().unwrap(),
                }],
                local_ticket,
                &[local_root],
                dir.path(),
                WALL,
                0,
            )
            .unwrap();
        let trust = &restarted.peering.peers[&key].config.trust;
        assert_eq!(trust.known_ticket(), Some(&revoked));
        let fresh = PeeringTrust::new(local, remote, root.public()).unwrap();
        let a_trust = &a.peering.peers[&key].config.trust;
        let id = [9; 16];
        let mut noise = PeeringHandshake::new(&a.identity, a_trust, true, id, WALL).unwrap();
        let bytes = a
            .signer
            .encode_peering(
                &a.identity,
                a_trust,
                &Payload::Signal {
                    mode: SessionMode::Peering,
                    id,
                    step: 1,
                    cookie: [0; 16],
                    noise: noise.write().unwrap(),
                    ticket: Some(old.encode().unwrap()),
                },
                WALL,
            )
            .unwrap();
        assert!(fresh.decode_control(&bytes, None, WALL).is_ok());
        assert!(matches!(
            trust.decode_control(&bytes, None, WALL),
            Err(Error::Invalid("PEERING_STALE_REVISION"))
        ));
        let conflict = Ticket::sign(
            TicketClaims {
                revision: 2,
                ..old.claims
            },
            &root,
        )
        .unwrap();
        assert!(matches!(
            restarted.observe_peering_ticket(context, conflict, WALL, 0),
            Err(Error::Invalid("PEERING_REVISION_CONFLICT"))
        ));
    }

    #[test]
    fn peering_ready_cannot_confirm_unadvertised_fragmentation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, _, _) = setup(dir.path());
        let key = context.bytes();
        for _ in 0..3 {
            a.poll(WALL, 0).unwrap();
            b.poll(WALL, 0).unwrap();
        }
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        let responder = b.peering.peers.get_mut(&key).unwrap();
        let attempt = responder.attempt.as_mut().unwrap();
        let Phase::Ready(ch) = &mut attempt.phase else {
            panic!("READY 未准备")
        };
        ch.local_fragmentation = false;
        let mut offer = b
            .signer
            .encode_peering(&b.identity, &responder.config.trust, &ch.ready(false), WALL)
            .unwrap();
        attempt.output.clone_from(&offer);
        a.datagram_at(0, b_addr, &mut offer, WALL, 0, true).unwrap();
        let peer = &a.peering.peers[&key];
        let active = peer.active.as_ref().unwrap();
        let confirm = active.confirm.as_ref().unwrap();
        let parsed = SignedFrame::decode(confirm, UDP_MAX).unwrap();
        assert!(matches!(
            Payload::decode_peering(parsed.header.message_type, parsed.payload).unwrap(),
            Payload::PeeringReady {
                fragmentation: false,
                ..
            }
        ));
        let mut inconsistent = a
            .signer
            .encode_peering(&a.identity, &peer.config.trust, &active.ready(true), WALL)
            .unwrap();
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut inconsistent, WALL, 0, true),
            Err(Error::Invalid("BAD_PEERING_READY"))
        ));
        assert!(b.verified_gateway(context, WALL, 0).is_none());
        b.poll(WALL, 0).unwrap();
        assert!(b.verified_gateway(context, WALL, 0).is_some());
        assert!(a.send_peering_ip(context, &packet(1280), WALL, 0).is_err());
        assert!(b.send_peering_ip(context, &packet(1280), WALL, 0).is_err());
    }

    #[test]
    fn peering_endpoint_conflicts_with_member_route_before_installation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, _], context, root, ticket) = setup(dir.path());
        let pin = a.peering.peers[&context.bytes()].config.trust.clone();
        a.close_peering(0);
        a.enable_host_guard();
        let endpoint: SocketAddr = "192.0.2.21:51820".parse().unwrap();
        let route = CidrPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap();
        assert!(!a.host_endpoints().unwrap().contains(&endpoint.ip()));
        a.configure_peering(
            vec![GatewayConfig {
                trust: pin,
                endpoints: vec![endpoint],
            }],
            ticket,
            &[root.public()],
            dir.path(),
            WALL,
            0,
        )
        .unwrap();
        assert!(a.host_endpoints().unwrap().contains(&endpoint.ip()));
        assert!(matches!(
            a.protect_host_routes([route].into(), true),
            Err(Error::Invalid("HOST_UNDERLAY_ROUTE_CONFLICT"))
        ));
    }

    #[test]
    fn direct_udp_peering_ready_data_rekey_and_revocation() {
        let dir = TempDir::new("bee-peering");
        let ([mut a, mut b], context, root, ticket) = setup(dir.path());
        let key = context.bytes();
        let a_addr = a.addresses().unwrap()[0];
        let b_addr = b.addresses().unwrap()[0];
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        let second = &b.peering.peers[&key]
            .attempt
            .as_ref()
            .expect("signed step 2")
            .output;
        assert_eq!(second.len(), 755);
        assert!(SignedFrame::decode(second, UDP_MAX).is_ok());
        assert!(Envelope::decode(second, &a.trust, WALL).is_err());
        a.poll(WALL, 0).unwrap();
        b.poll(WALL, 0).unwrap();
        assert!(a.verified_gateway(context, WALL, 0).is_none());
        assert!(b.verified_gateway(context, WALL, 0).is_none());
        assert!(a.send_peering_ip(context, &packet(20), WALL, 0).is_err());
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(0, 0));
        a.poll(WALL, 0).unwrap();
        assert!(a.verified_gateway(context, WALL, 0).is_none());
        let peer = &b.peering.peers[&key];
        let attempt = peer.attempt.as_ref().unwrap();
        let mut original = attempt.output.clone();
        let Phase::Ready(channel) = &attempt.phase else {
            panic!("READY 未准备")
        };
        let mut changed = channel.ready(channel.local_fragmentation);
        let Payload::PeeringReady { receive_label, .. } = &mut changed else {
            unreachable!()
        };
        *receive_label = if *receive_label == 1 { 2 } else { 1 };
        let mut forged = b
            .signer
            .encode_peering(&b.identity, &peer.config.trust, &changed, WALL)
            .unwrap();
        assert!(matches!(
            a.datagram_at(0, b_addr, &mut forged, WALL, 0, true),
            Err(Error::Invalid("BAD_PEERING_READY"))
        ));
        a.output = output;
        a.datagram_at(0, b_addr, &mut original, WALL, 0, true)
            .unwrap();
        b.poll(WALL, 0).unwrap();
        assert_eq!(a.verified_gateway(context, WALL, 0).unwrap().peer(), b.id());
        assert_eq!(b.verified_gateway(context, WALL, 0).unwrap().peer(), a.id());
        assert!(a.trust.member(&b.id()).is_err());
        assert!(b.trust.member(&a.id()).is_err());
        assert!(!a.enrollment.as_ref().unwrap().members.has_history(&b.id()));
        assert!(!b.enrollment.as_ref().unwrap().members.has_history(&a.id()));
        assert!(a.session_engine.sessions.is_empty() && b.session_engine.sessions.is_empty());

        let ip = packet(1280);
        let output = std::mem::replace(&mut a.output, crate::Bucket::new(0, 0));
        a.send_peering_ip(context, &ip, WALL, 0).unwrap();
        a.output = output;
        b.poll(WALL, 0).unwrap();
        assert!(b.receive_ip().is_none());
        let received = b.receive_peering_ip(WALL, 0).unwrap();
        assert_eq!(
            (received.scope, received.peer, received.packet),
            (SessionScope::Peering(context), a.id(), ip.clone())
        );
        b.send_peering_ip(context, &ip, WALL, 0).unwrap();
        a.poll(WALL, 0).unwrap();
        assert_eq!(a.receive_peering_ip(WALL, 0).unwrap().packet, ip);
        let sent = &a.peering.peers[&key].traffic;
        let received = &b.peering.peers[&key].traffic;
        assert!(sent.tx_frames > 1 && sent.tx_bytes > ip.len() as u64);
        assert_eq!(
            (sent.tx_frames, sent.tx_bytes),
            (received.rx_frames, received.rx_bytes)
        );
        assert_eq!(
            (sent.rx_frames, sent.rx_bytes),
            (received.tx_frames, received.tx_bytes)
        );
        assert!(a.path_metrics().is_empty() && b.path_metrics().is_empty());

        let channel = a.peering.peers[&key].active.as_ref().unwrap();
        let old_epoch = channel.keys.data.epoch;
        let old_label = channel.remote_ready.unwrap().0;
        let mut frame = channel
            .keys
            .data
            .encrypt(&packet(20), old_label, 1, 0)
            .unwrap();
        let tag = channel.keys.hop.send.tag(channel.id, 1, &frame).unwrap();
        assert!(
            channel
                .keys
                .hop
                .receive
                .verify(channel.id, 1, &frame, &tag)
                .is_err()
        );
        frame.extend(tag);
        let mut wrong_scope = frame.clone();
        let member_label = b
            .path_runtime
            .paths
            .labels
            .allocate(Binding::pending_ms(
                b.trust.network,
                [9; 16],
                1,
                a.id(),
                bee_core::label::Action::Deliver {
                    peer: a.id(),
                    epoch: old_epoch,
                },
                bee_core::control::IngressMode::TrustedLab,
                100_000,
            ))
            .unwrap();
        b.path_runtime
            .paths
            .labels
            .activate_ms(member_label, [9; 16], 1, 0)
            .unwrap();
        wrong_scope[2..4].copy_from_slice(&member_label.to_be_bytes());
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut wrong_scope, WALL, 0, true),
            Err(Error::Invalid("INGRESS_FORBIDDEN"))
        ));
        b.datagram_at(0, a_addr, &mut frame, WALL, 0, true).unwrap();
        assert!(b.receive_peering_ip(WALL, 0).is_some());
        assert!(matches!(
            b.datagram_at(0, a_addr, &mut frame, WALL, 0, true),
            Err(Error::Invalid("REPLAY_OR_TOO_OLD"))
        ));

        let now = REKEY_SECS * 1000 - HALF_OPEN_TTL_MS;
        let wall = WALL + now / 1000;
        for _ in 0..8 {
            a.poll(wall, now).unwrap();
            b.poll(wall, now).unwrap();
        }
        let new = b.peering.peers[&key].active.as_ref().unwrap();
        assert_ne!(new.keys.data.epoch, old_epoch);
        assert_ne!(new.local_label, old_label);
        assert_eq!(DataHeader::decode(&frame).unwrap().label, old_label);
        assert!(
            b.datagram_at(0, a_addr, &mut frame, wall, now, true)
                .is_err()
        );
        a.send_peering_ip(context, &ip, wall, now).unwrap();
        b.poll(wall, now).unwrap();
        assert_eq!(b.peering.inbox.len(), 1);
        let revoke = Ticket::sign(
            TicketClaims {
                revision: 2,
                revoked: true,
                data: false,
                ..ticket.claims
            },
            &root,
        )
        .unwrap();
        b.observe_peering_ticket(context, revoke, wall, now)
            .unwrap();
        assert!(b.verified_gateway(context, wall, now).is_none());
        assert!(b.receive_peering_ip(wall, now).is_none());
    }
}
