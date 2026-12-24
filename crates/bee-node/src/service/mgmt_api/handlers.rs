use super::*;

fn parse_submit(method: Method, params: Operation) -> Result<(Op, Option<String>)> {
    let (signed_op, prepare_token) = match params {
        Operation::ManagementSubmitOp(p) => (p.op.ok_or(BAD)?, p.prepare_token),
        Operation::MembersAdd(p) => (p.signed_op.ok_or(BAD)?, None),
        Operation::MembersRemove(p) => (p.signed_op.ok_or(BAD)?, None),
        _ => return Err(BAD),
    };
    let dto: OpDto = wire(signed_op)?;
    let op: Op = dto.into();
    if method == Method::ManagementSubmitOp {
        return Ok((op, prepare_token));
    }
    match (method, &op.action) {
        (Method::MembersAdd, Action::AddMember(_)) | (Method::MembersRemove, Action::RemoveMember(_)) => Ok((op, None)),
        _ => Err(BAD),
    }
}

fn config_table<const N: usize>(entries: [(&str, ConfigValue); N]) -> ConfigValue {
    ConfigValue::Table(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn config_patch(field: &str, value: ConfigValue) -> ConfigPatch {
    let mut fields = BTreeMap::new();
    fields.insert(field.to_owned(), value);
    ConfigPatch::new(fields)
}

pub(super) fn connectivity_patch(method: Method, params: Operation, reload: &Reload) -> Result<(u64, ConfigPatch)> {
    let (field, value, base) = match method {
        Method::ConnectivityMappingSet => {
            let Operation::ConnectivityMappingSet(p) = params else {
                return Err(BAD);
            };
            let local_addr: Option<std::net::IpAddr> = p.local_addr.map(wire).transpose()?;
            let gateway_addr: Option<std::net::IpAddr> = p.gateway_addr.map(wire).transpose()?;
            let value = match (p.enabled.ok_or(BAD)?, local_addr, gateway_addr, p.interface) {
                (false, None, None, None) => ConfigValue::Null,
                (true, Some(local), Some(gateway), Some(interface)) => {
                    let mut entries = BTreeMap::new();
                    entries.insert("local_addr".into(), ConfigValue::String(local.to_string()));
                    entries.insert("gateway_addr".into(), ConfigValue::String(gateway.to_string()));
                    entries.insert("interface".into(), ConfigValue::String(interface));
                    if let Some(socket) = reload.mapping_source_socket() {
                        entries.insert("source_socket".into(), ConfigValue::Integer(socket as i64));
                    }
                    ConfigValue::Table(entries)
                }
                _ => return Err(BAD),
            };
            if !cfg!(feature = "connectivity-mapping") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            ("connectivity.mapping", value, p.base_generation)
        }
        Method::ConnectivityDhtSet => {
            let Operation::ConnectivityDhtSet(p) = params else {
                return Err(BAD);
            };
            let mode = match p.mode.ok_or(BAD)? {
                1 => "off",
                2 => "lookup",
                3 => "announce",
                _ => return Err(BAD),
            };
            let bootstrap = p.bootstrap.ok_or(BAD)?.items;
            if !cfg!(feature = "connectivity-dht") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            (
                "connectivity.dht",
                config_table([
                    ("mode", ConfigValue::String(mode.into())),
                    (
                        "bootstrap",
                        ConfigValue::Array(bootstrap.into_iter().map(ConfigValue::String).collect()),
                    ),
                ]),
                p.base_generation,
            )
        }
        Method::ConnectivitySeedsReplace => {
            let Operation::ConnectivitySeedsReplace(p) = params else {
                return Err(BAD);
            };
            let seeds = p
                .seeds
                .ok_or(BAD)?
                .items
                .into_iter()
                .map(|seed| -> Result<_> {
                    let seed: [u8; 32] = wire(seed)?;
                    Ok(ConfigValue::String(hex(&seed)))
                })
                .collect::<Result<_>>()?;
            let base = p.base_generation.ok_or(BAD)?;
            if !cfg!(feature = "connectivity-dht") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            (
                "connectivity.seeds",
                config_table([("seed_ids", ConfigValue::Array(seeds))]),
                Some(base),
            )
        }
        _ => unreachable!("connectivity reload shortcut"),
    };
    Ok((base.unwrap_or_else(|| reload.generation()), config_patch(field, value)))
}

fn guest_resource(params: &Operation, network: [u8; 6]) -> Result<[u8; 16]> {
    let Operation::GuestResource(p) = params else {
        return Err(BAD);
    };
    let guest: [u8; 32] = wire(p.guest.clone().ok_or(BAD)?)?;
    let local_service: [u8; 16] = wire(p.local_service.clone().ok_or(BAD)?)?;
    if guest == [0; 32] || local_service == [0; 16] {
        return Err(BAD);
    }
    Ok(bee_core::service::grant::guest_service_id(
        network,
        &guest,
        &local_service,
    ))
}

struct GuestBundle {
    grant: Hex<32>,
    index: u8,
}

fn guest_bundle(params: Operation) -> Result<GuestBundle> {
    let p = match params {
        Operation::GuestBundle(p) | Operation::GuestPrepareAddresses(p) => p,
        _ => return Err(BAD),
    };
    let p = GuestBundle {
        grant: wire(p.grant.ok_or(BAD)?)?,
        index: wire(p.index.ok_or(BAD)?)?,
    };
    if p.grant.0 == [0; 32] || p.index >= 4 {
        return Err(BAD);
    }
    Ok(p)
}
impl Dispatcher {
    pub(super) fn execute(
        &mut self,
        method: Method,
        params: Operation,
        target: &mut Authorized,
        admin: Option<AdminAccess>,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let running = &context.running;
        let node = &mut *context.node;
        match method {
            Method::NodeStatus => {
                let Operation::NodeStatus(p) = &params else { return Err(BAD) };
                let target = p.peering_target.as_deref().map(|value| value.parse().map_err(|_| BAD)).transpose()?;
                Ok(Reply::NodeStatus(wire(NodeStatusResponse {
                    node: node.status(wall),
                    platform: node.platform_status(now),
                    alias: Some(node.alias.clone()),
                    ready: Some(true),
                    peers: Some(crate::status::peer_status(node)),
                    management: Some(management_status(node)),
                    peering: Some(runtime::peering_status(node, wall, now, target)),
                    head: Some(node.management_state().map(head_ref)),
                    bind: Some(node.addresses()?),
                    transport: node.transport_status.clone(),
                    connectivity_summary: Some(connectivity::status(node, now)),
                    mode: None,
                    tun: None,
                    members: None,
                    neighbors: None,
                })?))
            }
            Method::NodeStop => Err(BAD),
            Method::NodeBenchStart => {
                let Operation::NodeBenchStart(p) = params else { return Err(BAD) };
                let target = p.target.ok_or(BAD)?;
                let channel = p
                    .channel
                    .as_deref()
                    .map(crate::bench::channel)
                    .transpose()
                    .map_err(|_| BAD)?;
                let peer = match target.parse::<std::net::IpAddr>() {
                    Ok(address) if address.to_string() == target => {
                        context.bridge.bench_resolve(node, address, now)?
                    }
                    Ok(_) => return Err(BAD),
                    Err(_) => decode::<32>(&target).map_err(|_| BAD)?,
                };
                if peer == [0; 32] || peer == node.id() {
                    return Err(BAD);
                }
                let started = node.bench_start(peer, channel, now)?;
                Ok(Reply::NodeBenchStart(wire(BenchStarted {
                    run_id: started.run_id,
                    state: BenchStartState::Started,
                })?))
            }
            Method::NodeBenchStatus => {
                let Operation::NodeBenchStatus(p) = params else { return Err(BAD) };
                let id = u32::from_be_bytes(wire(p.run_id.ok_or(BAD)?)?);
                if id == 0 {
                    return Err(BAD);
                }
                let view = node.bench_status(id)?;
                Ok(Reply::NodeBenchStatus(wire(view.status)?))
            }
            Method::GuestResource => Ok(Reply::GuestResource(wire(GuestResourceStatus {
                resource_id: guest_resource(&params, node.trust.network)?,
            })?)),
            Method::GuestBundle => {
                let p = guest_bundle(params)?;
                let state = authorized(node)?;
                let include_addresses = state.permits(
                    principal_id(&admin.ok_or(DENIED)?.public),
                    ALLOCATE_ADDRESSES,
                    Scope::Network,
                    wall,
                );
                Ok(Reply::GuestBundle(wire(GuestBundleResult {
                    bundle: node.guest_bundle_read(
                        p.grant.0,
                        usize::from(p.index),
                        wall,
                        now,
                        include_addresses,
                    )?,
                })?))
            }
            Method::GuestPrepareAddresses => {
                let p = guest_bundle(params)?;
                let prepared =
                    node.prepare_guest_addresses(p.grant.0, usize::from(p.index), wall, now)?;
                Ok(Reply::GuestPrepareAddresses(wire(GuestAddressPreparation {
                    state: if prepared {
                        PreparationState::Active
                    } else {
                        PreparationState::Pending
                    },
                })?))
            }
            Method::PeeringInstallAccessCredential => {
                let Operation::PeeringInstallAccessCredential(p) = params else { return Err(BAD) };
                let bytes = p.credential.ok_or(BAD)?;
                let credential = bee_core::peering::authorization::PeeringAccessCredential::decode(&bytes)?;
                let relation = authorized(node)?
                    .peering_relation(&credential.relation.bytes())
                    .filter(|entry| entry.relation.remote_network == credential.issuing_network)
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                let remote_root = relation.relation.remote_root;
                node.install_peering_access_credential(&bytes, credential.issuing_network, credential.relation, remote_root, wall)?;
                Ok(Reply::PeeringInstallAccessCredential(proto::PeeringMaterialAccepted {
                    accepted: Some(true), changed: None,
                }))
            }
            Method::PeeringInstallIssuerDelegation => {
                let Operation::PeeringInstallIssuerDelegation(p) = params else { return Err(BAD) };
                let bytes = p.delegation.ok_or(BAD)?;
                node.install_peering_issuer_delegation(&bytes, wall)?;
                Ok(Reply::PeeringInstallIssuerDelegation(proto::PeeringMaterialAccepted {
                    accepted: Some(true), changed: None,
                }))
            }
            Method::PeeringSetBootstrapEndpoint => {
                let Operation::PeeringSetBootstrapEndpoint(p) = params else { return Err(BAD) };
                let relation = bee_core::peering::authorization::PeeringRelationId::from_bytes(
                    p.relation.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                )?;
                let socket = usize::try_from(p.socket.ok_or(BAD)?).map_err(|_| BAD)?;
                let endpoint = p.endpoint.ok_or(BAD)?.parse().map_err(|_| BAD)?;
                node.peering_set_bootstrap_endpoint(relation, socket, endpoint, wall)?;
                Ok(Reply::PeeringSetBootstrapEndpoint(proto::PeeringMaterialAccepted {
                    accepted: Some(true), changed: None,
                }))
            }
            Method::PeeringSetRendezvousEndpoint => {
                let Operation::PeeringSetRendezvousEndpoint(p) = params else { return Err(BAD) };
                let relation = bee_core::peering::authorization::PeeringRelationId::from_bytes(
                    p.relation.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                )?;
                let socket = usize::try_from(p.socket.ok_or(BAD)?).map_err(|_| BAD)?;
                let endpoint = p.endpoint.ok_or(BAD)?.parse().map_err(|_| BAD)?;
                let key: [u8; 32] = p.key.ok_or(BAD)?.try_into().map_err(|_| BAD)?;
                node.privacy_relay_set_rendezvous_endpoint(relation, endpoint, socket, key, wall)?;
                Ok(Reply::PeeringSetRendezvousEndpoint(proto::PeeringMaterialAccepted {
                    accepted: Some(true), changed: None,
                }))
            }
            Method::PeeringRemoveBootstrapEndpoint => {
                let Operation::PeeringRemoveBootstrapEndpoint(p) = params else { return Err(BAD) };
                let relation = bee_core::peering::authorization::PeeringRelationId::from_bytes(
                    p.relation.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                )?;
                let socket = usize::try_from(p.socket.ok_or(BAD)?).map_err(|_| BAD)?;
                let endpoint = p.endpoint.ok_or(BAD)?.parse().map_err(|_| BAD)?;
                let changed = node.peering_remove_bootstrap_endpoint(relation, socket, endpoint, wall)?;
                Ok(Reply::PeeringRemoveBootstrapEndpoint(proto::PeeringMaterialAccepted {
                    accepted: Some(true),
                    changed: Some(changed),
                }))
            }
            Method::PeeringSetDht => {
                let Operation::PeeringSetDht(p) = params else { return Err(BAD) };
                let relation = bee_core::peering::authorization::PeeringRelationId::from_bytes(
                    p.relation.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                )?;
                let socket = usize::try_from(p.socket.ok_or(BAD)?).map_err(|_| BAD)?;
                let mode: bee_core::management::DhtMode =
                    wire::<crate::management_rpc::DhtModeName>(p.mode.ok_or(BAD)?)?.into();
                let key_file = p.key_file.map(std::path::PathBuf::from);
                let changed = node.peering_set_dht_binding(
                    relation,
                    socket,
                    mode,
                    key_file,
                    p.key_generation,
                    p.bootstrap,
                    wall,
                )?;
                Ok(Reply::PeeringSetDht(proto::PeeringMaterialAccepted {
                    accepted: Some(true),
                    changed: Some(changed),
                }))
            }
            Method::PeeringInstallRevocation => {
                let Operation::PeeringInstallRevocation(p) = params else { return Err(BAD) };
                let bytes = p.revocation.ok_or(BAD)?;
                let revocation = bee_core::peering::authorization::PeeringRevocation::decode(&bytes)?;
                let state = authorized(node)?;
                let relation = state
                    .peering_relation(&revocation.relation.bytes())
                    .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
                let (root, network) = if revocation.network == relation.relation.remote_network {
                    (relation.relation.remote_root, revocation.network)
                } else if revocation.network == state.network() {
                    (state.root(), revocation.network)
                } else {
                    return Err(Error::Rpc(RpcFailure::PeeringDenied));
                };
                let changed = node.install_peering_revocation(&bytes, root, network, revocation.relation)?;
                Ok(Reply::PeeringInstallRevocation(proto::PeeringMaterialAccepted {
                    accepted: Some(true), changed: Some(changed),
                }))
            }
            Method::TicketsInspect => admin_artifacts::inspect(params, node, wall),
            Method::TicketsAdmit => admin_artifacts::admit(params, node, wall, now),
            Method::RejoinPrepare => self.rejoin.prepare(
                params,
                node,
                authorized(node)?,
                principal_id(&admin.ok_or(DENIED)?.public).0,
            ),
            Method::NodeDisconnect => {
                let peer = target.peer(&params)?;
                if peer == node.id() {
                    return Err(BAD);
                }
                node.disconnect_mesh(peer, wall, now)?;
                Ok(Reply::NodeDisconnect(wire(NodeDisconnectResponse {
                    peer,
                    state: NodeDisconnectState::Requested,
                })?))
            }
            Method::ConnectivityStatus => {
                Ok(Reply::ConnectivityStatus(wire(connectivity::status(node, now))?))
            }
            Method::ConnectivityStun => {
                let Operation::ConnectivityStun(p) = params else { return Err(BAD) };
                let socket = usize::try_from(p.socket.ok_or(BAD)?).map_err(|_| BAD)?;
                let server = p.server.ok_or(BAD)?.parse().map_err(|_| BAD)?;
                node.begin_stun(socket, server, now)?;
                Ok(Reply::ConnectivityStun(wire(StunStarted {
                    state: StunStartState::Started,
                    socket,
                    server,
                })?))
            }
            Method::ConnectivityDhtSecretRotate => {
                let Operation::ConnectivityDhtSecretRotate(p) = params else { return Err(BAD) };
                let overlap = p.overlap_ms.unwrap_or(0);
                if overlap > 600_000 {
                    return Err(BAD);
                }
                #[cfg(feature = "connectivity-dht")]
                {
                    node.rotate_discovery_secret(overlap)?;
                    Ok(Reply::ConnectivityDhtSecretRotate(wire(SecretRotation {
                        state: OperationState::Queued,
                        overlap_ms: overlap,
                    })?))
                }
                #[cfg(not(feature = "connectivity-dht"))]
                {
                    Err(Error::Rpc(RpcFailure::Unsupported))
                }
            }
            Method::ConfigGet => {
                let mut snapshot = self.reload.as_ref().ok_or(INTERNAL)?.get();
                snapshot.head = node.management_state().map(head_ref);
                Ok(Reply::ConfigGet(wire(snapshot)?))
            }
            Method::ConfigValidate => {
                let Operation::ConfigValidate(request) = params else { return Err(BAD) };
                let patch: ConfigPatch = wire(request.patch.ok_or(BAD)?)?;
                let result = self.reload.as_ref().ok_or(INTERNAL)?
                    .validate(request.base_generation.ok_or(BAD)?, &patch, node, wall, now)?;
                Ok(Reply::ConfigValidate(wire(result)?))
            }
            Method::ConfigReloadStatus => {
                let Operation::ConfigReloadStatus(p) = params else { return Err(BAD) };
                let result = self.reload.as_ref().ok_or(INTERNAL)?.status(&p.reload_id.ok_or(BAD)?)?;
                Ok(Reply::ConfigReloadStatus(wire(result)?))
            }
            Method::ManagementHead => {
                let state = authorized(node)?;
                let mut head = head(node, state)?;
                let Operation::ManagementHead(p) = &params else { return Err(BAD) };
                if p.author_public.is_some() {
                    let public = target.author_public(&params)?;
                    if admin.is_none_or(|access| access.public != public) {
                        return Err(DENIED);
                    }
                    head.next_author_seq = Some(state.next_author_sequence(principal_id(&public))?);
                }
                Ok(Reply::ManagementHead(wire(head)?))
            }
            Method::ManagementSelf => {
                let state = authorized(node)?;
                let admin = admin.ok_or(DENIED)?;
                let principal = principal_id(&admin.public);
                // Only this subject's own grants; another admin's rows stay invisible, so
                // the method cannot be used to enumerate the capability table.
                let grants: Vec<CapabilityGrant> = state
                    .configured_capabilities()
                    .filter(|(_, grant, _)| grant.subject == principal)
                    .map(|(id, grant, revoked)| CapabilityGrant {
                        grant: id,
                        mask: grant.mask,
                        scope: grant.scope,
                        not_before: grant.not_before,
                        expires: grant.expires,
                        revoked_by: revoked,
                        active: state.capability(&id, wall).is_some(),
                    })
                    .collect();
                Ok(Reply::ManagementSelf(wire(ManagementSelf {
                    public: admin.public,
                    principal,
                    root: admin.public == state.root(),
                    local_root: node.config_root_local(),
                    next_author_seq: state.next_author_sequence(principal)?,
                    grants,
                })?))
            }
            Method::ManagementOpStatus => {
                let Operation::ManagementOpStatus(p) = params else { return Err(BAD) };
                let id: OpId = wire(p.op_id.ok_or(BAD)?)?;
                Ok(Reply::ManagementOpStatus(op_status(node, &id)?))
            }
            Method::ManagementPrepareOp => {
                let Operation::ManagementPrepareOp(p) = params else { return Err(BAD) };
                let dto: PrepareOp = wire(p)?;
                let op = dto.into_unsigned();
                let state = authorized(node)?;
                if op.claims.network != state.network() || op.claims.epoch != state.epoch() {
                    return Err(BAD);
                }
                let input = op.signing_input()?;
                Ok(Reply::ManagementPrepareOp(wire(PreparedOperation {
                    signing_input_base64: signing_input_base64(&input),
                    prepare_token: self.new_token(b"prepare", &Sha256::digest(&input), now, 0),
                    expires_at: wall.saturating_add(TOKEN_MS / 1000),
                })?))
            }
            Method::ManagementSubmitOp | Method::MembersAdd | Method::MembersRemove => {
                let (op, prepare_token) = parse_submit(method, params)?;
                let state = authorized(node)?;
                let id = op.id()?;
                if state.has_op(&id) {
                    let status = op_status(node, &id)?;
                    let submission = proto::Submission { kind: Some(proto::submission::Kind::Status(status)) };
                    return Ok(match method {
                        Method::ManagementSubmitOp => Reply::ManagementSubmitOp(submission),
                        Method::MembersAdd => Reply::MembersAdd(submission),
                        Method::MembersRemove => Reply::MembersRemove(submission),
                        _ => return Err(BAD),
                    });
                }
                let (network, epoch) = (state.network(), state.epoch());
                let action = op.action.clone();
                let submitted = (|| {
                    if let Some(token) = prepare_token {
                        let input = op.signing_input()?;
                        if self
                            .token_body(b"prepare", &Sha256::digest(&input), &token, now)
                            .is_none()
                        {
                            return Err(BAD);
                        }
                    }
                    op.verify(network, epoch, wall)?;
                    node.submit_config(op, wall, now)
                })();
                if let Err(error) = &submitted {
                    let reason = match error {
                        Error::Governance(_)
                        | Error::ManagementState(_)
                        | Error::Capacity(_)
                        | Error::Identifier(_)
                        | Error::Invalid(_)
                        | Error::Rpc(_) => "GOVERNANCE_SUBMISSION_REJECTED",
                        _ => "GOVERNANCE_SUBMISSION_FAILED",
                    };
                    crate::management::log_governance_action(&action, "rejected", Some(reason));
                }
                submitted?;
                let submission = proto::Submission { kind: Some(proto::submission::Kind::Queued(wire(QueuedSubmission::new(id))?)) };
                Ok(match method { Method::ManagementSubmitOp => Reply::ManagementSubmitOp(submission), Method::MembersAdd => Reply::MembersAdd(submission), Method::MembersRemove => Reply::MembersRemove(submission), _ => return Err(BAD) })
            }
            Method::MembersGet => {
                let state = authorized(node)?;
                let Operation::MembersGet(p) = params else { return Err(BAD) };
                let member = state
                    .member(&wire(p.node.ok_or(BAD)?)?, wall)
                    .ok_or(Error::Rpc(RpcFailure::NotFound))?;
                Ok(Reply::MembersGet(wire(MemberDetail {
                    head: head_ref(state),
                    member: MemberRecord::from(member),
                })?))
            }
            Method::AclEvaluate => {
                let state = authorized(node)?;
                let Operation::AclEvaluate(p) = &params else { return Err(BAD) };
                let subject = wire(p.subject.clone().ok_or(BAD)?)?;
                let resource = target.resource(&params, "resource")?.try_into()?;
                let access = if let Some(destination) = &p.target_node {
                    let destination = wire(destination.clone())?;
                    if node_resource(&destination) != resource {
                        return Err(BAD);
                    }
                    state
                        .node_acl(&subject, &destination, wall)
                        .unwrap_or(Access::Deny)
                } else {
                    state.acl(&subject, &resource, wall)
                };
                let verdict = match access {
                    Access::Allow => "allow",
                    Access::Deny => "deny",
                    Access::Absent => "absent",
                };
                let verdict = match verdict {
                    "allow" => AclVerdict::Allow,
                    "deny" => AclVerdict::Deny,
                    _ => AclVerdict::Absent,
                };
                Ok(Reply::AclEvaluate(wire(AclEvaluation {
                    head: head_ref(state),
                    verdict,
                })?))
            }
            // 两个只读运行状态：只读本机当前运行表与既有租约索引。
            Method::ProxyStatus => {
                let service = target.resource(&params, "service")?;
                if let Some(view) = running.proxy(&service) {
                    return Ok(Reply::ProxyStatus(wire(view)?));
                }
                // 授权已确认；此处才检查该服务是否有可证明的已发布定义，未知与无权一致。
                if !node.service_definition_published(service, wall)? {
                    return Err(DENIED);
                }
                Ok(Reply::ProxyStatus(wire(ProxyStatus {
                    service,
                    running: false,
                    listen: None,
                    active: None,
                    accepted: None,
                    rejected: None,
                    bytes: None,
                    selections: None,
                    healthy: None,
                    backends: None,
                })?))
            }
            Method::ExposureStatus => {
                let id = target.resource(&params, "exposure")?;
                let service = exposure_service(&id, node, running, wall)?;
                Ok(Reply::ExposureStatus(wire(running.exposure(&id).unwrap_or(ExposureStatus {
                    exposure: id,
                    service,
                    running: false,
                    listening: false,
                    listen: None,
                    active: None,
                    accepted: None,
                    rejected: None,
                    bytes: None,
                    selections: None,
                }))?))
            }
            // 只读当前本机已配置的转发绑定：按该精确服务资源（kind 1）过滤 Host 快照与已安装
            // 网络的交集。不报告 host 全局状态、地址、访客身份或公钥、密钥、日志、同一 Grant
            // 的其他能力项；配置已安装不保证可连通。
            Method::GuestStatus => {
                // 管理或服务写入在途时运行表可能尚未重建，不把过时快照当作当前配置态。
                if node.management_pending() || node.service_pending() {
                    return Err(UNAVAILABLE);
                }

                let resource = target.resource(&params, "resource")?;
                let bindings = running
                    .guest_bindings(&resource)
                    .into_iter()
                    .map(|(object_id, index)| GuestBindingStatus { object_id, index })
                    .collect::<Vec<_>>();
                Ok(Reply::GuestStatus(wire(GuestStatus { resource, bindings })?))
            }
            // Exposure 启停只改本机运行表。启动沿用授权时同一映射：plan、来源、期限和原生
            // permit 都由既有 owner 路径给出，plan 解析出的服务与授权范围不同即拒绝。
            Method::ExposureStart => {
                let id = target.resource(&params, "exposure")?;
                let service = exposure_service(&id, node, &context.running, wall)?;
                context
                    .running
                    .bind_exposure(node, id, Some(service), wall, now)?;
                Ok(Reply::ExposureStart(wire(ExposureStateChange {
                    exposure: id,
                    state: ServiceLifecycle::Started,
                })?))
            }
            // 已知但不在运行表时原位返回同一结果；未知仍由第一道授权按既有状态语义拒绝。
            Method::ExposureStop => {
                let id = target.resource(&params, "exposure")?;
                context.running.stop_exposure(id);
                Ok(Reply::ExposureStop(wire(ExposureStateChange {
                    exposure: id,
                    state: ServiceLifecycle::Stopped,
                })?))
            }
            // 本机代理启停只改运行表：监听地址与 backend 全由既有 plan 派生，不接受自报。
            Method::ProxyStart => {
                let service = target.resource(&params, "service")?;
                let Operation::ProxyStart(p) = &params else { return Err(BAD) };
                let family6 = p.ipv6.ok_or(BAD)?;
                let listen = context
                    .running
                    .bind_proxy(node, service, family6, wall, now)?;
                Ok(Reply::ProxyStart(wire(ProxyStateChange {
                    service,
                    state: ServiceLifecycle::Started,
                    listen: Some(listen),
                })?))
            }
            // 已授权但当前不在运行表时同样报告 `stopped`：不以未命中运行表拒绝。
            Method::ProxyStop => {
                let service = target.resource(&params, "service")?;
                let _ = context.running.stop_proxy(service);
                Ok(Reply::ProxyStop(wire(ProxyStateChange {
                    service,
                    state: ServiceLifecycle::Stopped,
                    listen: None,
                })?))
            }
            Method::ServicesDefinitionTemplate => {
                Ok(Reply::ServicesDefinitionTemplate(wire(ServiceDefinitionTemplate {
                    network: node.trust.network,
                    member_public: node.identity.public(),
                    usage: "service = first 16 bytes of BLAKE3(\"mesh-service-id-v1\\0\" || network || member_public || namespace)".to_owned(),
                })?))
            }
            Method::ServicesList | Method::ServicesCandidates => {
                self.service_list(method, params, admin.ok_or(DENIED)?, context)
            }
            Method::AuditList => self.audit_list(params, admin.ok_or(DENIED)?, wall, now),
            Method::GuestGrantStatus => {
                self.grant_status(params, target, admin.ok_or(DENIED)?, context)
            }
            Method::GuestAddressStatus => {
                self.guest_address_status(params, admin.ok_or(DENIED)?, context)
            }
            Method::GuestAllocateAddress => {
                let Operation::GuestAllocateAddress(p) = params else {
                    return Err(BAD);
                };
                let guest_public: [u8; 32] = wire(p.guest_public.ok_or(BAD)?)?;
                if guest_public == [0; 32] {
                    return Err(BAD);
                }
                let pool: PoolId = wire(p.pool.ok_or(BAD)?)?;
                if pool.as_bytes().iter().all(|byte| *byte == 0) {
                    return Err(BAD);
                }
                let active = node.prepare_guest_address(guest_public, pool, wall, now)?;
                Ok(Reply::GuestAllocateAddress(wire(GuestAddressPreparation {
                    state: if active {
                        PreparationState::Active
                    } else {
                        PreparationState::Pending
                    },
                })?))
            }
            // 本机固定形状的统计快照：直接读固定原子表，不触发主动采样，也不报告
            // endpoint、relay punch 事件或任何 peer、flow 个体内容。
            Method::ObservabilityStatistics => {
                let snapshot = node.statistics_registry().snapshot(wall, now);
                Ok(Reply::ObservabilityStatistics(wire(crate::management_rpc::observability_statistics(
                    self.statistics_mode,
                    snapshot,
                )?)?))
            }
            Method::ManagementCommits
            | Method::ManagementDns
            | Method::ManagementFirewallRules
            | Method::MembersList
            | Method::AclRules
            | Method::IpamPools
            | Method::IpamClaims
            | Method::IpamAddresses
            | Method::ManagementCapabilities
            | Method::ManagementConnectivityPolicies
            | Method::ObservabilityPaths
            | Method::ObservabilityNeighbors
            | Method::ObservabilityTopology
            | Method::ObservabilityRouting
            | Method::ObservabilityNodes
            | Method::NetworkExport => self.list(method, params, admin.ok_or(DENIED)?, context),
            Method::RequestsGet
            | Method::ManagementWaitCommit
            | Method::EventsSubscribe
            | Method::ConnectivityMappingSet
            | Method::ConnectivityDhtSet
            | Method::ConnectivitySeedsReplace
            | Method::ConfigReload
            | Method::ServicesDefinitionPut
            | Method::ServicesInstancePut
            | Method::ServicesPolicyPut
            | Method::ServicesWithdraw
            | Method::ExposureLease
            | Method::GuestGrant
            | Method::GuestRevoke
            | Method::TicketsIssue
            | Method::TicketsRevoke
            | Method::RejoinImport => Err(Error::Rpc(RpcFailure::Unsupported)),
        }
    }
}
fn service_definition(dto: ServiceDefinitionPut, node: &Node) -> Result<(registry::Definition, u64)> {
    let service = registry::service_id(node.trust.network, &node.identity.public(), &dto.definition.namespace.0);
    if dto.definition.service.is_some_and(|provided| provided.0 != service) {
        return Err(BAD);
    }
    Ok(dto.definition.into_parts(service))
}

fn service_scope(method: Method, params: &Operation, node: &Node, wall: u64, recorded: bool) -> Result<Scope> {
    // 服务存储必须可用；管理账号的授权不替代本机成员的签名权限。
    node.service_store_healthy()?;
    match method {
        Method::ServicesDefinitionPut => {
            let Operation::ServicesDefinitionPut(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceDefinitionPut = wire(p.clone())?;
            let (definition, expires) = service_definition(dto, node)?;
            definition.encode_body().map_err(|_| BAD)?;
            if !recorded && expires <= wall {
                return Err(BAD);
            }
            Ok(Scope::Resource(definition.service.try_into()?))
        }
        Method::ServicesInstancePut => {
            let Operation::ServicesInstancePut(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceInstancePut = wire(p.clone())?;
            let instance: registry::Instance = dto.instance.into();
            instance.encode_body().map_err(|_| BAD)?;
            if instance.target != node.id() {
                return Err(BAD);
            }
            Ok(Scope::Resource(instance.service.try_into()?))
        }
        Method::ServicesWithdraw => {
            let Operation::ServicesWithdraw(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceWithdraw = wire(p.clone())?;
            let revoke: bee_core::service::grant::Revocation = dto.into();
            revoke.encode_body().map_err(|_| BAD)?;
            node.service_revocation_scope(&revoke)
                .map(|scope| scope.unwrap_or(Scope::Network))
        }
        _ => Err(BAD),
    }
}

/// 访客授权声明：按 Core 的 wire 校验派生 GuestID、能力数量与顺序，并返回记录期限。
fn guest_grant(params: &Operation, node: &Node, wall: u64, recorded: bool) -> Result<(Grant, u64)> {
    node.service_store_healthy()?;
    let Operation::GuestGrant(p) = params else {
        return Err(BAD);
    };
    let dto: GuestGrantPut = wire(p.clone())?;
    let (grant, expires) = dto.grant.into_parts()?;
    grant.encode_body(node.trust.network).map_err(|_| BAD)?;
    // 已持久化的结果可以晚于声明期限回读，仍按当前权限重新授权。
    if !recorded && expires <= wall {
        return Err(BAD);
    }
    Ok((grant, expires))
}

/// Exposure 租约声明：存储健康与 Core 的结构校验先于授权；期限只在新请求验证。
///
/// 回读已持久结果时仍经过本函数与当前授权；晚期声明不因回读重新变成新请求，也不能因回读
/// 获得超出当前授权的权限。
fn exposure_lease(params: &Operation, node: &Node, wall: u64, recorded: bool) -> Result<(Lease, u64)> {
    node.service_store_healthy()?;
    let Operation::ExposureLease(p) = params else {
        return Err(BAD);
    };
    let dto: ExposureLeasePut = wire(p.clone())?;
    let (lease, expires) = dto.lease.into_parts()?;
    // 结构、严格 CIDR、顺序、重复和限额上限的唯一校验入口。
    lease.encode_body().map_err(|_| BAD)?;
    if !recorded && expires <= wall {
        return Err(BAD);
    }
    Ok((lease, expires))
}

/// 本机代理启动时监听已被占用属于状态冲突；其余已知拒绝在产生点已是强类型错误。
pub(super) fn proxy_failure(err: Error) -> Error {
    match err {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AddrInUse => Error::Rpc(RpcFailure::Conflict),
        other => other,
    }
}

/// ExposureID 到服务资源的唯一映射：优先当前运行项，其次已验证的纯读租约索引。
///
/// 运行项来自已经通过 `exposure_plan` 校验的 plan；未运行时只读接收或恢复时已验签的索引，
/// 不重新验签、不推进时钟。缺失、过期和歧义都与无权一致，绝不改写成别的服务；
/// 只有事实存储本身的读取失败保留为不可用。
fn exposure_service(id: &[u8; 16], node: &Node, running: &runtime::Running<'_>, wall: u64) -> Result<[u8; 16]> {
    match running.exposure_service(id) {
        Some(service) => Ok(service),
        None => node.exposure_lease_service(*id, wall),
    }
}

pub(super) fn submit_object(method: Method, params: Operation, context: &mut Context<'_>) -> Result<[u8; 32]> {
    let (wall, now) = (context.wall, context.now);
    match method {
        Method::ExposureLease => {
            let Operation::ExposureLease(p) = params else {
                return Err(BAD);
            };
            let dto: ExposureLeasePut = wire(p)?;
            let (lease, expires) = dto.lease.into_parts()?;
            context.node.submit_exposure_lease(lease, expires, wall, now)
        }
        Method::GuestGrant => {
            let Operation::GuestGrant(p) = params else {
                return Err(BAD);
            };
            let dto: GuestGrantPut = wire(p)?;
            let (grant, expires) = dto.grant.into_parts()?;
            context.node.submit_guest_grant(grant, expires, wall, now)
        }
        Method::GuestRevoke => {
            let Operation::GuestRevoke(p) = params else {
                return Err(BAD);
            };
            let dto: GuestRevoke = wire(p)?;
            context.node.submit_guest_revocation(dto.into(), wall, now)
        }
        Method::ServicesDefinitionPut => {
            let Operation::ServicesDefinitionPut(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceDefinitionPut = wire(p)?;
            let (definition, expires) = service_definition(dto, context.node)?;
            context.node.submit_service_definition(definition, expires, wall, now)
        }
        Method::ServicesInstancePut => {
            let Operation::ServicesInstancePut(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceInstancePut = wire(p)?;
            context.node.submit_service_instance(dto.instance.into(), wall, now)
        }
        Method::ServicesPolicyPut => {
            let Operation::ServicesPolicyPut(p) = params else {
                return Err(BAD);
            };
            let dto: crate::management_rpc::PolicyPut = wire(p)?;
            let (event, expires, _) = dto.into_scoped_parts()?;
            context.node.submit_policy(event, expires, wall, now)
        }
        Method::ServicesWithdraw => {
            let Operation::ServicesWithdraw(p) = params else {
                return Err(BAD);
            };
            let dto: ServiceWithdraw = wire(p)?;
            context
                .node
                .submit_service_withdrawal(dto.kind.into(), dto.target.0, wall, now)
        }
        _ => Err(BAD),
    }
}

pub(super) fn authorize(
    method: Method,
    input: (&Operation, &mut Authorized),
    admin: Option<AdminAccess>,
    node: &Node,
    wall: u64,
    recorded: bool,
    running: Option<&runtime::Running<'_>>,
) -> Result<()> {
    let (params, target) = input;
    let Some(admin) = admin else {
        if !method.is_public_read() {
            return Err(Error::Rpc(RpcFailure::Unsupported));
        }
        if matches!(params, Operation::ManagementHead(p) if p.author_public.is_some() || p.capability_proof.is_some()) {
            return Err(BAD);
        }
        return Ok(());
    };
    if admin.network != node.trust.network {
        return Err(DENIED);
    }
    if method == Method::NodeStop && !admin.local_operator {
        return Err(DENIED);
    }
    let state = match authorized(node) {
        Ok(state) => state,
        Err(_) if method == Method::NodeStop && admin.local_operator => return Ok(()),
        // 写盘期间只用已提交的权限判断能否排队，返回状态前由 tick 按新视图重新鉴权。
        Err(_)
            if method == Method::ManagementWaitCommit
                && node.management_pending()
                && !node.management_materialization_failed() =>
        {
            node.check_management_available().map_err(|_| UNAVAILABLE)?;
            committed(node)?
        }
        Err(err) => return Err(err),
    };
    if state.network() != admin.network {
        return Err(DENIED);
    }
    let principal = principal_id(&admin.public);
    let permits = |permission, scope| state.permits(principal, permission, scope, wall);
    let network = |permission| permits(permission, Scope::Network);
    let local = || {
        if admin.local_operator { Ok(()) } else { Err(DENIED) }
    };
    let permitted = match method {
        Method::NodeDisconnect => permits(MANAGE_PEERING, Scope::Resource(node_resource(&target.peer(params)?))),
        Method::ConnectivityStatus | Method::ManagementConnectivityPolicies | Method::ManagementFirewallRules => {
            network(MANAGE_PEERING)
        }
        Method::NodeStop
        | Method::NodeBenchStart
        | Method::NodeBenchStatus
        | Method::ConnectivityStun
        | Method::ConnectivityDhtSecretRotate
        | Method::ConnectivityMappingSet
        | Method::ConnectivityDhtSet
        | Method::ConnectivitySeedsReplace
        | Method::PeeringInstallAccessCredential
        | Method::PeeringInstallRevocation
        | Method::PeeringInstallIssuerDelegation
        | Method::PeeringSetBootstrapEndpoint
        | Method::PeeringSetRendezvousEndpoint
        | Method::PeeringRemoveBootstrapEndpoint
        | Method::PeeringSetDht => {
            local()?;
            network(MANAGE_PEERING)
        }
        Method::ConfigGet | Method::ConfigReloadStatus => {
            local()?;
            network(MANAGE_PEERING) && network(MANAGE_ACL)
        }
        Method::ConfigValidate | Method::ConfigReload => {
            local()?;
            if !network(MANAGE_PEERING) {
                return Err(DENIED);
            }
            let patch = match params {
                Operation::ConfigValidate(p) => p.patch.clone(),
                Operation::ConfigReload(p) => p.patch.clone(),
                _ => return Err(BAD),
            };
            let patch: ConfigPatch = wire(patch.ok_or(BAD)?)?;
            let patch = reload::flatten(&patch)?;
            !patch.contains_key("packet_acl") || network(MANAGE_ACL)
        }
        Method::MembersGet | Method::MembersList => network(MANAGE_MEMBERS),
        Method::TicketsInspect | Method::TicketsIssue | Method::TicketsRevoke => network(MANAGE_MEMBERS),
        Method::TicketsAdmit | Method::RejoinPrepare | Method::RejoinImport => {
            local()?;
            network(MANAGE_MEMBERS)
        }
        Method::AclEvaluate => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        Method::AclRules => network(MANAGE_ACL),
        Method::IpamPools => network(MANAGE_IP_POOLS),
        Method::IpamAddresses | Method::IpamClaims => network(ALLOCATE_ADDRESSES),
        Method::ManagementHead => {
            let Operation::ManagementHead(p) = params else {
                return Err(BAD);
            };
            if p.author_public.is_some() {
                let public = target.author_public(params)?;
                if public != admin.public {
                    return Err(DENIED);
                }
            }
            if network(DELEGATE_ADMIN) {
                true
            } else if p.author_public.is_some() && p.capability_proof.is_some() {
                let proof: OpId = wire(p.capability_proof.clone().ok_or(BAD)?)?;
                state
                    .capability(&proof, wall)
                    .is_some_and(|grant| grant.subject == principal)
            } else {
                false
            }
        }
        // Any authenticated admin may read its own identity: the response is filtered to the
        // caller's own principal and takes no parameters, so it widens no exposure. Requiring
        // a capability here would hide "what may I do" from exactly the admins who need it.
        Method::ManagementSelf => true,
        Method::ManagementPrepareOp | Method::ManagementSubmitOp | Method::MembersAdd | Method::MembersRemove => {
            if matches!(method, Method::MembersAdd | Method::MembersRemove) && !network(MANAGE_MEMBERS) {
                return Err(DENIED);
            }
            let op = if method == Method::ManagementPrepareOp {
                match params {
                    Operation::ManagementPrepareOp(p) => {
                        let dto: PrepareOp = wire(p.clone())?;
                        dto.into_unsigned()
                    }
                    _ => return Err(BAD),
                }
            } else {
                parse_submit(method, params.clone())?.0
            };
            if matches!(
                &op.action,
                Action::SetDnsDomain(_)
                    | Action::SetNodeName { .. }
                    | Action::SetServiceName { .. }
                    | Action::SetDnsAlias { .. }
            ) {
                op.action.encode()?;
            }
            if op.author_public != admin.public {
                return Err(DENIED);
            }
            if method.is_proposal() && (recorded || state.has_op(&op.id()?)) {
                state
                    .recheck_recorded_proposal_authority(&op, wall)
                    .map_err(|_| DENIED)?;
            } else {
                state.check_unsigned_authorization(&op, wall).map_err(|err| match err {
                    // 仅返回已通过对应权限和范围校验的对象冲突。
                    Error::Governance(
                        GovernanceError::Unavailable
                        | GovernanceError::MissingDependency
                        | GovernanceError::StaleRule
                        | GovernanceError::MissingRuleParent
                        | GovernanceError::RuleRemoved
                        | GovernanceError::PathVersionConflict
                        | GovernanceError::FirewallVersionConflict
                        | GovernanceError::DnsNameConflict
                        | GovernanceError::DnsNameAbsent
                        | GovernanceError::DnsServiceLimit
                        | GovernanceError::DnsAliasLimit
                        | GovernanceError::DnsAliasCycle
                        | GovernanceError::PeeringVersionConflict,
                    )
                    | Error::Capacity(_) => err,
                    Error::Governance(GovernanceError::UnknownMember | GovernanceError::MemberRemoved)
                        if method == Method::MembersRemove =>
                    {
                        err
                    }
                    Error::Invalid("MANAGEMENT_BAD_MEMBER_TERM") if method == Method::MembersAdd => BAD,
                    _ => DENIED,
                })?;
            }
            true
        }
        Method::ServicesDefinitionPut | Method::ServicesInstancePut | Method::ServicesWithdraw => {
            let scope = service_scope(method, params, node, wall, recorded)?;
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        Method::ServicesPolicyPut => {
            node.service_store_healthy()?;
            let Operation::ServicesPolicyPut(p) = params else {
                return Err(BAD);
            };
            let dto: crate::management_rpc::PolicyPut = wire(p.clone())?;
            let (event, expires, scope) = dto.into_scoped_parts()?;
            if !recorded && expires <= wall {
                return Err(BAD);
            }
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope)
                && permits(MANAGE_ACL, scope)
                && ((event.key.resource_kind == 1 && event.effect != policy::Effect::Allow)
                    || state.permits(signer, MANAGE_ACL, scope, wall))
        }
        // 两个只读运行状态：授权只看治理 `PUBLISH_SERVICES` 的精确服务范围，未知与无权一致。
        // 运行项本身不解宽任何权限，也不代表服务可连通。
        Method::ProxyStatus => permits(
            PUBLISH_SERVICES,
            Scope::Resource(target.resource(params, "service")?.try_into()?),
        ),
        // 本机代理启停：管理员在精确服务资源上持有 `PUBLISH_SERVICES` 即可。启动的本机成员
        // 租约、治理 ACL、策略、监听地址和后端判定全留在既有 `service_proxy_plan` 路径，
        // 授权不提前检查对象是否存在。
        Method::ProxyStart | Method::ProxyStop => permits(
            PUBLISH_SERVICES,
            Scope::Resource(target.resource(params, "service")?.try_into()?),
        ),
        Method::ExposureStatus => {
            let running = running.ok_or(DENIED)?;
            let id = target.resource(params, "exposure")?;
            let service = exposure_service(&id, node, running, wall)?;
            permits(PUBLISH_SERVICES, Scope::Resource(service.try_into()?))
        }
        Method::ServicesList | Method::ServicesDefinitionTemplate => network(PUBLISH_SERVICES),
        // 审计摘要窗口只读 admin socket 的本机日志：逐页按当前状态要求全网 DELEGATE_ADMIN。
        Method::AuditList => network(DELEGATE_ADMIN),
        // 本机单类提交事件订阅：首帧与每帧发放都按当前全网 `DELEGATE_ADMIN` 鉴权。
        Method::EventsSubscribe => network(DELEGATE_ADMIN),
        // The query performs the looked-up method's authorization before reading its outcome.
        Method::RequestsGet => true,
        // 访客授权声明查询只覆盖该精确资源：逐页仍按当前状态要求同一资源上的 `MANAGE_ACL`。
        Method::GuestGrantStatus => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        // 访客运行绑定查询同范围：只看该精确服务资源（kind 1）当前下发的绑定。
        Method::GuestStatus => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        Method::GuestResource => permits(
            MANAGE_ACL,
            Scope::Resource(guest_resource(params, state.network())?.try_into()?),
        ),
        Method::GuestBundle => {
            let p = guest_bundle(params.clone())?;
            let descriptor = node.guest_bundle_descriptor(p.grant.0)?;
            if !descriptor.capabilities.iter().all(|cap| {
                bee_core::management::ResourceId::new(cap.resource)
                    .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
            }) {
                return Err(DENIED);
            }
            if usize::from(p.index) >= descriptor.capabilities.len() {
                return Err(BAD);
            }
            true
        }
        Method::GuestPrepareAddresses => {
            let p = guest_bundle(params.clone())?;
            if !network(ALLOCATE_ADDRESSES) {
                return Err(DENIED);
            }
            let descriptor = node.guest_bundle_descriptor(p.grant.0)?;
            descriptor.capabilities.get(usize::from(p.index)).is_some_and(|cap| {
                cap.member == node.id()
                    && bee_core::management::ResourceId::new(cap.resource)
                        .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
            })
        }
        Method::GuestAddressStatus => network(ALLOCATE_ADDRESSES),
        Method::GuestAllocateAddress => {
            let Operation::GuestAllocateAddress(p) = params else {
                return Err(BAD);
            };
            let pool: PoolId = wire(p.pool.clone().ok_or(BAD)?)?;
            let signer = principal_id(&node.identity.public());
            network(ALLOCATE_ADDRESSES)
                && state.permits(signer, ALLOCATE_ADDRESSES, Scope::Resource(pool.resource()), wall)
        }
        Method::ServicesCandidates => {
            let Operation::ServicesCandidates(p) = params else {
                return Err(BAD);
            };
            let service: [u8; 16] = wire(p.service.clone().ok_or(BAD)?)?;
            permits(PUBLISH_SERVICES, Scope::Resource(service.try_into()?))
        }
        // 管理调用者对每个能力项的精确资源分别重新检查，不要求全网范围。
        Method::GuestGrant => {
            let (grant, _) = guest_grant(params, node, wall, recorded)?;
            grant.capabilities.iter().all(|cap| {
                bee_core::management::ResourceId::new(cap.resource)
                    .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
            })
        }
        // 访客撤销：已知 Grant 按现有能力项的精确资源，Guest 和本地未知目标要求全网范围。
        // 管理员与本机成员签名者都在当前状态上分别重验，已存在的同一撤销记录也不例外。
        Method::GuestRevoke => {
            let Operation::GuestRevoke(p) = params else {
                return Err(BAD);
            };
            let dto: GuestRevoke = wire(p.clone())?;
            let revoke: Revocation = dto.into();
            revoke.encode_body().map_err(|_| BAD)?;
            let scopes = node.guest_revocation_scopes(&revoke)?;
            let signer = principal_id(&node.identity.public());
            scopes
                .into_iter()
                .all(|(mask, scope)| permits(mask, scope) && state.permits(signer, mask, scope, wall))
        }
        // 本机 Exposure 租约声明只保存声明：管理员与本机成员签名者分别需要该租约所声明服务
        // 资源的 `PUBLISH_SERVICES`，与 ExposureID 无关。
        Method::ExposureLease => {
            let (lease, _) = exposure_lease(params, node, wall, recorded)?;
            let scope = Scope::Resource(lease.service.try_into()?);
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        // 启动要求管理员和实际本机成员签名者都在该 ExposureID 唯一可证明的服务资源上持有
        // `PUBLISH_SERVICES`。映射与 `exposure.status` 相同：未知、过期和歧义与无权一致，
        // 读取运行表和已验签租约索引都不推进时钟。
        Method::ExposureStart => {
            let running = running.ok_or(DENIED)?;
            let service = exposure_service(&target.resource(params, "exposure")?, node, running, wall)?;
            let scope = Scope::Resource(service.try_into()?);
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        // 停止只要求管理员在同一映射上持有 `PUBLISH_SERVICES`：不要求本机签名者，也没有
        // `local_operator` 例外；治理视图不可用时整条请求不可用。
        Method::ExposureStop => {
            let running = running.ok_or(DENIED)?;
            let service = exposure_service(&target.resource(params, "exposure")?, node, running, wall)?;
            permits(PUBLISH_SERVICES, Scope::Resource(service.try_into()?))
        }
        Method::NetworkExport => [
            DELEGATE_ADMIN,
            MANAGE_MEMBERS,
            MANAGE_ACL,
            MANAGE_IP_POOLS,
            ALLOCATE_ADDRESSES,
            MANAGE_PEERING,
        ]
        .into_iter()
        .all(network),
        Method::NodeStatus
        | Method::ManagementOpStatus
        | Method::ManagementWaitCommit
        | Method::ManagementCommits
        | Method::ManagementDns
        | Method::ManagementCapabilities
        | Method::ObservabilityPaths
        | Method::ObservabilityNeighbors
        | Method::ObservabilityTopology
        | Method::ObservabilityRouting
        | Method::ObservabilityStatistics
        | Method::ObservabilityNodes => network(DELEGATE_ADMIN),
    };
    if permitted { Ok(()) } else { Err(DENIED) }
}
