//! 本网签发与申请共用已认证的管理直邻。签发占用与治理、IPAM 候选提交由 Plane 串行处理。
use super::{Message, Plane};
use crate::Node;
use bee_core::{
    Error, NetworkId, NodeId, PeerContextId, Result,
    identity::Identity,
    ipam::{
        self,
        issuer::{GrantIssuer, GrantRequest, Limits},
    },
    management::{
        ClaimKind, PeeringObservationKey, PeeringObservationStore, PeeringVersion, State,
        peering_content_digest,
    },
    peering::{
        ExportDeclaration, GrantAddress, GrantExpectation, GrantPurpose, MEMBER_GRANT_MAX_TTL_SECS,
        MemberGrant, verify_for_network,
    },
};
use std::path::{Path, PathBuf};

mod transit;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeeringGrantRequest {
    pub request_id: [u8; 16],
    pub recipient: NetworkId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub purpose: GrantPurpose,
    pub gateway: NodeId,
}

impl PeeringGrantRequest {
    pub(super) fn validate(&self) -> Result<()> {
        if self.request_id == [0; 16]
            || self.recipient == [0; 6]
            || [self.audience, self.declaration, self.gateway].contains(&[0; 32])
        {
            return Err(Error::Invalid("PEERING_BAD_GRANT_REQUEST"));
        }
        Ok(())
    }
}

/// 本网导出声明和显式批准的范围。每次使用都重读观察记录，立即执行暂停和拒绝。
pub struct LocalGrantDelegation {
    pub declaration: ExportDeclaration,
    pub observations_file: PathBuf,
    pub audience: [u8; 32],
}

impl LocalGrantDelegation {
    fn key(&self) -> PeeringObservationKey {
        PeeringObservationKey {
            publisher: self.declaration.publisher,
            recipient: self.declaration.recipient,
            direction: self.declaration.direction,
            scope: self.audience,
        }
    }

    fn check(&self, state: &State, issuer: [u8; 32], wall: u64) -> Result<PeeringObservationStore> {
        let d = &self.declaration;
        if d.issuer != state.root()
            || d.publisher_root != state.root()
            || !d.credential_issuers.contains(&issuer)
        {
            return Err(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"));
        }
        d.verify_for_network(state.network(), d.recipient, wall)?;
        let observations = PeeringObservationStore::decode(&crate::fs::read_protected(
            &self.observations_file,
            bee_core::management::MAX_PEERING_OBSERVATIONS_BYTES,
        )?)?;
        let key = self.key();
        let digest = peering_content_digest(&d.encode()?);
        let version = PeeringVersion {
            generation: d.generation,
            version: d.version,
        };
        if !observations.permits(key, state)
            || observations.highest_seen(key) != Some((version, digest, false))
            || state
                .peering_approval(&key.digest()?)
                .is_none_or(|entry| entry.approval.limits != digest)
        {
            return Err(Error::Invalid("PEERING_APPROVAL_REQUIRED"));
        }
        Ok(observations)
    }

    // 仅在治理批准发生变化时读新文件，沿用原来的签发者、受众和观察记录。
    fn refresh(
        &mut self,
        file: &Path,
        state: &State,
        issuer: [u8; 32],
        wall: u64,
    ) -> Result<Option<[u8; 32]>> {
        let approval = state
            .peering_approval(&self.key().digest()?)
            .ok_or(Error::Invalid("PEERING_APPROVAL_REQUIRED"))?;
        if approval.approval.version == self.declaration.version {
            return Ok(None);
        }
        let next = Self {
            declaration: crate::peering::successor(file, &self.declaration, approval, wall)?,
            observations_file: self.observations_file.clone(),
            audience: self.audience,
        };
        next.check(state, issuer, wall)?;
        *self = next;
        Ok(Some(approval.approval.digest))
    }

    fn address(
        &self,
        ipam: &ipam::State,
        state: &State,
        peer: NodeId,
        wall: u64,
    ) -> Result<GrantAddress> {
        let d = &self.declaration;
        let allowed = match d.direction {
            GrantPurpose::PublisherToRecipient => &d.scope.sources,
            GrantPurpose::RecipientToPublisher => &d.scope.destinations,
        };
        let entries = ipam
            .validated_member_entries_at(state, wall)
            .ok_or(Error::Invalid("PEERING_BAD_VIEW"))?;
        let entry = entries
            .into_iter()
            .find(|entry| {
                entry.node == peer
                    && entry.kind == ClaimKind::Static
                    && entry.address.is_ipv4()
                    && allowed.iter().any(|p| p.contains(entry.address))
            })
            .ok_or(Error::Invalid("PEERING_RESERVATION_REQUIRED"))?;
        if d.direction == GrantPurpose::RecipientToPublisher
            && !d.gateways.is_empty()
            && !d.gateways.iter().any(|gateway| {
                gateway.gateway_id == peer && gateway.own_member_addresses.contains(&entry.address)
            })
        {
            return Err(Error::Invalid("PEERING_GATEWAY_DENIED"));
        }
        Ok(GrantAddress {
            address: entry.address,
            generation: entry.generation,
            expires: entry.valid_until,
        })
    }
}

pub(super) struct PeeringGrantService {
    pub(super) issuer: GrantIssuer,
    signing: Option<(Identity, Vec<LocalGrantDelegation>)>,
    requests: crate::Bucket,
}

impl PeeringGrantService {
    /// 独立目录保留启用事实。即使移除签发配置，也必须继续保护未到期的占用。
    pub(super) fn open(
        state_file: &Path,
        network: NetworkId,
        initialize: bool,
    ) -> Result<Option<Self>> {
        let mut path = state_file.as_os_str().to_owned();
        path.push(".peering-grants");
        let dir = PathBuf::from(path);
        let create = !dir.try_exists()?;
        if create {
            if !initialize {
                return Ok(None);
            }
            std::fs::create_dir(&dir)?;
            std::fs::File::open(
                dir.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        let issuer = GrantIssuer::open(
            &dir.join("issuer"),
            Limits {
                network,
                max_revocations: 4096,
                initialize: create,
            },
        )?;
        Ok(Some(Self {
            issuer,
            signing: None,
            requests: crate::Bucket::new(8, 8),
        }))
    }
}

impl Plane {
    fn issue_member_grant(
        &mut self,
        node: &Node,
        peer: NodeId,
        request: &PeeringGrantRequest,
        wall: u64,
        now: u64,
    ) -> Result<MemberGrant> {
        request.validate()?;
        if self.signer.is_none()
            || self.busy
            || self.disabled
            || self.materialization_failed
            || self.has_pending_member_claims()
        {
            return Err(Error::Invalid("PEERING_BAD_VIEW"));
        }
        let view = node.grant_view(wall, now)?;
        let state = view.state.as_ref();
        let service = self
            .grants
            .as_mut()
            .ok_or(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"))?;
        if !service.requests.take(1, now) {
            return Err(Error::Invalid("PEERING_ISSUER_RATE_LIMITED"));
        }
        let (signer, delegations) = service
            .signing
            .as_ref()
            .ok_or(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"))?;
        // 本地凭据仅代表认证主体自身，不能借另一个网关 ID 绕过撤销。
        if request.gateway != peer {
            return Err(Error::Invalid("PEERING_GATEWAY_DENIED"));
        }
        let delegation = delegations
            .iter()
            .find(|item| {
                item.declaration.recipient == request.recipient
                    && item.declaration.direction == request.purpose
                    && item.audience == request.audience
            })
            .ok_or(Error::Invalid("PEERING_ISSUER_NOT_DELEGATED"))?;
        let d = &delegation.declaration;
        if peering_content_digest(&d.encode()?) != request.declaration {
            return Err(Error::Invalid("PEERING_DECLARATION_MISMATCH"));
        }
        let observations = delegation.check(state, signer.public(), wall)?;
        node.check_member_lease(peer, now, false)?;
        let enrollment = node
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?;
        let ticket = enrollment
            .members
            .ticket(&peer)
            .ok_or(Error::Invalid("PEERING_BAD_ISSUER_TICKET"))?;
        if bee_core::identity::node_id(&ticket.claims.subject) != peer {
            return Err(Error::Invalid("PEERING_BAD_ISSUER_TICKET"));
        }
        let member = state
            .member(&peer, wall)
            .ok_or(Error::Invalid("PEERING_MEMBER_INACTIVE"))?;
        let address = delegation.address(&self.addresses, state, peer, wall)?;
        let ttl =
            MEMBER_GRANT_MAX_TTL_SECS.min(enrollment.members.remaining(&peer, wall, now)? / 1000);
        let expires = wall
            .saturating_add(ttl)
            .min(member.expires)
            .min(address.expires)
            .min(d.expires);
        let grant = MemberGrant {
            publisher: state.network(),
            recipient: request.recipient,
            audience: request.audience,
            declaration: request.declaration,
            subject: ticket.claims.subject,
            issuer: signer.public(),
            generation: d.generation,
            version: d.version,
            ticket_revision: ticket.claims.revision,
            sequence: service.issuer.next_sequence()?.max(wall),
            not_before: wall,
            expires,
            purpose: request.purpose,
            addresses: vec![address],
            signature: [0; 64],
        };
        service.issuer.issue(GrantRequest {
            ipam: &self.addresses,
            governance: state,
            ticket,
            ticket_authorities: &enrollment.roots,
            observations: &observations,
            observation_key: delegation.key(),
            gateway: peer,
            pair: d.pair()?,
            grant,
            signer,
            wall,
        })
    }

    pub(super) fn answer_grant(
        &mut self,
        node: &Node,
        peer: NodeId,
        request: PeeringGrantRequest,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.outgoing.len() >= super::QUEUE {
            return Err(Error::Invalid("MANAGEMENT_QUEUE_FULL"));
        }
        let grant = self.issue_member_grant(node, peer, &request, wall, now)?;
        let packet = self.packet(Message::PeeringGrantResponse {
            request_id: request.request_id,
            grant: grant.encode()?,
        })?;
        self.queue(peer, packet);
        Ok(())
    }
}

pub(crate) struct GrantRenewal {
    authority: NodeId,
    context: PeerContextId,
    delegation: LocalGrantDelegation,
    digest: [u8; 32],
    request_id: Option<[u8; 16]>,
    retry_at: u64,
}

impl GrantRenewal {
    pub(crate) fn declaration_expires(&self) -> u64 {
        self.delegation.declaration.expires
    }
}

impl Node {
    fn grant_view(&self, wall: u64, now: u64) -> Result<&crate::ManagementView> {
        self.authorized_config()?;
        let view = self
            .access_gate
            .management_view
            .as_ref()
            .expect("authorized view");
        if now < view.now || wall < view.wall_at(Some(now)) {
            return Err(Error::Invalid("PEERING_CLOCK_ROLLBACK"));
        }
        Ok(view)
    }

    /// 只有唯一持有治理写入权的本网节点可启用；首次初始化须确认此前从未签发。
    pub fn enable_peering_grants(
        &mut self,
        signer: Identity,
        delegations: Vec<LocalGrantDelegation>,
        initialize: bool,
        wall: u64,
    ) -> Result<()> {
        let state = self.authorized_config()?;
        if !self.config_root_local() || delegations.is_empty() || delegations.len() > 32 {
            return Err(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"));
        }
        for (i, item) in delegations.iter().enumerate() {
            item.check(state, signer.public(), wall)?;
            if delegations[..i]
                .iter()
                .any(|prior| prior.key() == item.key())
            {
                return Err(Error::Invalid("PEERING_DUPLICATE_DELEGATION"));
            }
        }
        let plane = self
            .management_plane
            .as_mut()
            .ok_or(Error::Invalid("MANAGEMENT_NOT_ENABLED"))?;
        if plane.grants.is_none() && initialize {
            let config = &self
                .enrollment
                .as_ref()
                .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
                .management_config;
            plane.grants = PeeringGrantService::open(&config.state_file, self.trust.network, true)?;
        }
        let service = plane
            .grants
            .as_mut()
            .ok_or(Error::Invalid("PEERING_ISSUER_STORE_REQUIRED"))?;
        if service.signing.is_some() {
            return Err(Error::Invalid("PEERING_ISSUER_ALREADY_ENABLED"));
        }
        service.signing = Some((signer, delegations));
        Ok(())
    }

    /// 由已配置的链路固定对端身份和本网签发者。初始凭据可以过期，以便重启后重新申请。
    pub fn enable_peering_grant_renewal(
        &mut self,
        authority: NodeId,
        delegation: LocalGrantDelegation,
        wall: u64,
    ) -> Result<()> {
        let (context, _) = self.local_peering_grant(delegation.declaration.direction)?;
        self.enable_link_grant_renewal(context, authority, delegation, wall)
    }

    pub(crate) fn enable_link_grant_renewal(
        &mut self,
        context: PeerContextId,
        authority: NodeId,
        delegation: LocalGrantDelegation,
        wall: u64,
    ) -> Result<()> {
        let grant = &self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?
            .local_grant;
        if authority == [0; 32]
            || (authority == self.id()
                && self
                    .management_plane
                    .as_ref()
                    .and_then(|p| p.grants.as_ref())
                    .and_then(|s| s.signing.as_ref())
                    .is_none_or(|(signer, items)| {
                        signer.public() != grant.issuer
                            || !items.iter().any(|item| item.key() == delegation.key())
                    }))
        {
            return Err(Error::Invalid("PEERING_ISSUER_UNAVAILABLE"));
        }
        delegation.check(self.authorized_config()?, grant.issuer, wall)?;
        let expected = self.local_expectation(&delegation, grant.issuer)?;
        verify_for_network(grant, &expected, grant.not_before)?;
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("checked link");
        link.renewal = Some(GrantRenewal {
            authority,
            context,
            delegation,
            digest: expected.declaration,
            request_id: None,
            retry_at: 0,
        });
        Ok(())
    }

    pub(crate) fn refresh_issuer(&mut self, files: &[PathBuf], wall: u64) -> Result<()> {
        let Some((signer, items)) = self
            .management_plane
            .as_mut()
            .and_then(|plane| plane.grants.as_mut())
            .and_then(|service| service.signing.as_mut())
        else {
            return Ok(());
        };
        let state = &self
            .access_gate
            .management_view
            .as_ref()
            .expect("authorized view")
            .state;
        let mut result = Ok(());
        for (item, file) in items.iter_mut().zip(files) {
            result = result.and(item.refresh(file, state, signer.public(), wall).map(|_| ()));
        }
        result
    }

    pub(crate) fn refresh_renewal(
        &mut self,
        context: PeerContextId,
        file: &Path,
        wall: u64,
    ) -> Result<()> {
        let state = &self
            .access_gate
            .management_view
            .as_ref()
            .ok_or(Error::Invalid("MANAGEMENT_NOT_ENABLED"))?
            .state;
        let Some(link) = self.peering.dynamic_links.get_mut(&context.bytes()) else {
            return Ok(());
        };
        let Some(renewal) = link.renewal.as_mut() else {
            return Ok(());
        };
        if let Some(next) =
            renewal
                .delegation
                .refresh(file, state, link.local_grant.issuer, wall)?
        {
            let previous = renewal.digest;
            renewal.digest = next;
            renewal.request_id = None;
            renewal.retry_at = 0;
            link.rotating_local(previous, next);
        }
        Ok(())
    }

    fn local_expectation(
        &self,
        delegation: &LocalGrantDelegation,
        issuer: [u8; 32],
    ) -> Result<GrantExpectation> {
        let d = &delegation.declaration;
        Ok(GrantExpectation {
            publisher: self.trust.network,
            recipient: d.recipient,
            audience: delegation.audience,
            declaration: peering_content_digest(&d.encode()?),
            subject: self.identity.public(),
            issuer,
            generation: d.generation,
            version: d.version,
            purpose: d.direction,
        })
    }

    /// 仅替换下一次握手使用的凭据。已经建立或正在协商的会话保留原期限。
    pub fn install_local_grant(
        &mut self,
        context: PeerContextId,
        grant: MemberGrant,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let link = self
            .peering
            .dynamic_links
            .get(&context.bytes())
            .ok_or(Error::Invalid("BAD_PEERING_CONTEXT"))?;
        let renewal = link
            .renewal
            .as_ref()
            .ok_or(Error::Invalid("PEERING_RENEWAL_NOT_CONFIGURED"))?;
        let delegation = &renewal.delegation;
        let current = &link.local_grant;
        let view = self.grant_view(wall, now)?;
        let state = view.state.as_ref();
        delegation.check(state, current.issuer, wall)?;
        verify_for_network(
            &grant,
            &self.local_expectation(delegation, current.issuer)?,
            wall,
        )?;
        let local = self.id();
        self.check_member_lease(local, now, true)?;
        let members = &self
            .enrollment
            .as_ref()
            .ok_or(Error::Invalid("MEMBERSHIP_NOT_ENABLED"))?
            .members;
        let ticket = members.get(&local, wall, now)?;
        let member = state
            .member(&local, wall)
            .ok_or(Error::Invalid("PEERING_MEMBER_INACTIVE"))?;
        let address = delegation.address(&view.addresses, state, local, wall)?;
        if !ticket.relay
            || !member.data
            || !member.relay
            || ticket.revision != grant.ticket_revision
            || grant.not_before < ticket.not_before.max(delegation.declaration.not_before)
            || grant.expires
                > ticket
                    .expires
                    .min(member.expires)
                    .min(delegation.declaration.expires)
            || grant.addresses != [address]
        {
            return Err(Error::Invalid("PEERING_GRANT_UNTRUSTED"));
        }
        if grant == *current {
            return Ok(());
        }
        if grant.sequence <= current.sequence || grant.ticket_revision < current.ticket_revision {
            return Err(Error::Invalid("PEERING_STALE_GRANT"));
        }
        self.replace_local_peering_grant(context, grant)
    }

    pub(super) fn receive_grant(
        &mut self,
        peer: NodeId,
        request_id: [u8; 16],
        bytes: &[u8],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let renewal = self
            .peering
            .dynamic_links
            .values()
            .filter_map(|link| link.renewal.as_ref())
            .find(|r| r.authority == peer && r.request_id == Some(request_id))
            .ok_or(Error::Invalid("PEERING_UNEXPECTED_RESPONSE"))?;
        self.install_local_grant(renewal.context, MemberGrant::decode(bytes)?, wall, now)
    }

    pub(super) fn renew_peering_grant(
        &mut self,
        plane: &mut Plane,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if self.peering.dynamic_links.is_empty() || !self.management_ready() {
            return Ok(());
        }
        let due: Vec<_> = self
            .peering
            .dynamic_links
            .values()
            .filter_map(|link| {
                let renewal = link.renewal.as_ref()?;
                (now >= renewal.retry_at
                    && (link.local_grant.declaration != renewal.digest
                        || link.local_grant.expires <= wall.saturating_add(60)))
                .then_some(renewal.context)
            })
            .collect();
        let mut result = Ok(());
        for context in due {
            result = result.and(self.renew_link_grant(plane, context, wall, now));
        }
        result
    }

    fn renew_link_grant(
        &mut self,
        plane: &mut Plane,
        context: PeerContextId,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let gateway = self.id();
        let link = self
            .peering
            .dynamic_links
            .get_mut(&context.bytes())
            .expect("scheduled link");
        let renewal = link.renewal.as_mut().expect("scheduled renewal");
        let current = &link.local_grant;
        let authority = renewal.authority;
        let request = PeeringGrantRequest {
            request_id: bee_core::random()?,
            recipient: current.recipient,
            audience: current.audience,
            declaration: renewal.digest,
            purpose: current.purpose,
            gateway,
        };
        renewal.retry_at = now.saturating_add(5_000);
        if authority == request.gateway {
            let grant = plane.issue_member_grant(self, self.id(), &request, wall, now)?;
            return self.install_local_grant(context, grant, wall, now);
        }
        if !self.session_engine.hop_preferred.contains_key(&authority) {
            return Ok(());
        }
        renewal.request_id = Some(request.request_id);
        let packet = plane.packet(Message::PeeringGrantRequest(request))?;
        plane.queue(authority, packet);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
