//! 动态链路与 peering 授权的注册、发起和配置。
use super::*;

impl Node {
    pub(super) fn dynamic_local_boot(&self) -> Option<[u8; 16]> {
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

    pub(super) fn finish_dynamic_noise(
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
}
