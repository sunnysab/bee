use super::*;
use bee_control_protocol::Message;

struct Page<T, V> {
    method: Method,
    binding: [u8; 32],
    items: Vec<T>,
    start: usize,
    more: bool,
    view: Option<V>,
    now: u64,
}

macro_rules! finish {
    ($dispatcher:expr, $page:expr, $name:ident) => {
        $dispatcher.page(
            $page,
            |items, next_cursor, view| proto::$name {
                items,
                next_cursor,
                view,
            },
            IntoReply::into_reply,
        )
    };
}

trait IntoReply {
    fn into_reply(self) -> Reply;
}
macro_rules! reply_types {
    ($($message:ident => $variant:ident),* $(,)?) => {$ (impl IntoReply for proto::$message {
        fn into_reply(self) -> Reply { Reply::$variant(self) }
    })*};
}
reply_types! {
    ManagementCommitsResult => ManagementCommits, MembersListResult => MembersList,
    AclRulesResult => AclRules, IpamPoolsResult => IpamPools, IpamClaimsResult => IpamClaims,
    ManagementConnectivityPoliciesResult => ManagementConnectivityPolicies,
    ManagementDnsResult => ManagementDns, ManagementFirewallRulesResult => ManagementFirewallRules,
    NetworkExportResult => NetworkExport, ServicesListResult => ServicesList,
    ServicesCandidatesResult => ServicesCandidates, GuestGrantStatusResult => GuestGrantStatus,
    AuditListResult => AuditList, ObservabilityPathsResult => ObservabilityPaths,
    ObservabilityNeighborsResult => ObservabilityNeighbors, ObservabilityTopologyResult => ObservabilityTopology,
    ObservabilityRoutingResult => ObservabilityRouting, ObservabilityNodesResult => ObservabilityNodes,
    IpamAddressesResult => IpamAddresses, ManagementCapabilitiesResult => ManagementCapabilities,
    GuestAddressStatusResult => GuestAddressStatus,
}

fn view(state: &State, method: Method) -> Result<proto::GovernanceView> {
    let (seq, id) = state.head();
    Ok(proto::GovernanceView {
        network: Some(wire(state.network())?),
        epoch: Some(state.epoch()),
        head_seq: Some(seq),
        head_id: Some(wire(id)?),
        digest: Some(wire(state.digest()?)?),
        retained_from: (method == Method::ManagementCommits).then(|| state.retained_from()),
        observed_at: None,
    })
}

fn bind_view(binding: &mut Sha256, view: Option<&impl Message>) {
    if let Some(view) = view {
        binding.update(Sha256::digest(view.encode_to_vec()));
    } else {
        binding.update(Sha256::digest([]));
    }
}
fn bind_items<T: Message>(binding: &mut Sha256, items: &[T]) {
    for item in items {
        binding.update(Sha256::digest(item.encode_to_vec()));
    }
}
fn page_limit(limit: Option<u32>, max: usize) -> Result<usize> {
    let limit = limit.unwrap_or(50) as usize;
    if !(1..=max).contains(&limit) {
        return Err(BAD);
    }
    Ok(limit)
}

impl Dispatcher {
    pub(super) fn service_list(
        &self,
        method: Method,
        params: Operation,
        admin: AdminAccess,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let state = authorized(context.node)?;
        let v = view(state, method)?;
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        bind_view(&mut binding, Some(&v));
        match (method, params) {
            (Method::ServicesList, Operation::ServicesList(p)) => {
                let limit = page_limit(p.limit, 100)?;
                let mut items: Vec<proto::ServiceDefinitionRecord> = context
                    .node
                    .current_service_definitions(wall, now)?
                    .into_iter()
                    .map(|(id, definition)| {
                        wire(ServiceDefinitionRecord {
                            object_id: id,
                            service: definition.service,
                            namespace: definition.namespace,
                            virtual_port: definition.virtual_port,
                            delegates: definition
                                .delegates
                                .into_iter()
                                .map(|delegate| ServiceDelegateRecord {
                                    node: delegate.node,
                                    port: delegate.port,
                                })
                                .collect(),
                        })
                    })
                    .collect::<Result<_>>()?;
                items.sort_unstable_by(compare_definitions);
                bind_items(&mut binding, &items);
                let binding: [u8; 32] = binding.finalize().into();
                let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
                let more = start.saturating_add(limit) < items.len();
                finish!(
                    self,
                    Page {
                        method,
                        binding,
                        items: items.into_iter().skip(start).take(limit).collect(),
                        start,
                        more,
                        view: Some(observed(v, wall)),
                        now
                    },
                    ServicesListResult
                )
            }
            (Method::ServicesCandidates, Operation::ServicesCandidates(p)) => {
                let limit = page_limit(p.limit, 100)?;
                let service: [u8; 16] = wire(p.service.ok_or(BAD)?)?;
                binding.update(service);
                let mut items: Vec<proto::ServiceCandidateRecord> = context
                    .node
                    .service_candidates(service, wall, now)?
                    .into_iter()
                    .map(|candidate| {
                        wire(ServiceCandidateRecord {
                            node: candidate.target,
                            port: candidate.port,
                            definition: candidate.definition,
                            instance: candidate.instance,
                        })
                    })
                    .collect::<Result<_>>()?;
                items.sort_unstable_by(|a, b| {
                    a.definition
                        .cmp(&b.definition)
                        .then_with(|| a.instance.cmp(&b.instance))
                        .then_with(|| a.node.cmp(&b.node))
                        .then_with(|| decimal_order(a.port, b.port))
                });
                bind_items(&mut binding, &items);
                let binding: [u8; 32] = binding.finalize().into();
                let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
                let more = start.saturating_add(limit) < items.len();
                finish!(
                    self,
                    Page {
                        method,
                        binding,
                        items: items.into_iter().skip(start).take(limit).collect(),
                        start,
                        more,
                        view: Some(observed(v, wall)),
                        now
                    },
                    ServicesCandidatesResult
                )
            }
            _ => Err(BAD),
        }
    }

    pub(super) fn grant_status(
        &self,
        params: Operation,
        target: &mut Authorized,
        admin: AdminAccess,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let state = authorized(context.node)?;
        let v = view(state, Method::GuestGrantStatus)?;
        let resource = target.resource(&params, "resource")?;
        let Operation::GuestGrantStatus(p) = params else {
            return Err(BAD);
        };
        let limit = page_limit(p.limit, 100)?;
        let items: Vec<proto::GuestGrantStatusRecord> = context
            .node
            .guest_grant_status(resource, wall)?
            .into_iter()
            .map(|row| {
                wire(GuestGrantStatusRecord {
                    object_id: row.object_id,
                    resource,
                    expires: row.expires,
                    expired: row.expired,
                    revocation: row.revocation,
                    revoked_by: row.revoked_by,
                })
            })
            .collect::<Result<_>>()?;
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        bind_view(&mut binding, Some(&v));
        binding.update(resource);
        bind_items(&mut binding, &items);
        let binding: [u8; 32] = binding.finalize().into();
        let method = Method::GuestGrantStatus;
        let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
        let more = start.saturating_add(limit) < items.len();
        finish!(
            self,
            Page {
                method,
                binding,
                items: items.into_iter().skip(start).take(limit).collect(),
                start,
                more,
                view: Some(observed(v, wall)),
                now
            },
            GuestGrantStatusResult
        )
    }

    pub(super) fn guest_address_status(&self, params: Operation, admin: AdminAccess, context: &Context<'_>) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let Operation::GuestAddressStatus(p) = params else {
            return Err(BAD);
        };
        let guest = p
            .guest_public
            .map(|bytes| -> Result<[u8; 32]> {
                let bytes: [u8; 32] = wire(bytes)?;
                if bytes == [0; 32] {
                    return Err(BAD);
                }
                Ok(bytes)
            })
            .transpose()?;
        let limit = page_limit(p.limit, 100)?;
        let state = authorized(context.node)?;
        let v = view(state, Method::GuestAddressStatus)?;
        let items: Vec<proto::GuestAddressStatusRecord> = context
            .node
            .guest_address_statuses(wall)?
            .into_iter()
            .filter(|status| guest.is_none_or(|guest| status.declaration.guest_public == guest))
            .map(|status| {
                wire(GuestAddressStatusRecord {
                    claim: status.declaration.claim,
                    realm: status.declaration.realm,
                    pool: status.declaration.pool,
                    guest_public: status.declaration.guest_public,
                    guest_address: status.declaration.guest_address,
                    generation: status.declaration.generation,
                    valid_until: status.declaration.valid_until,
                    op: status.declaration.op,
                    phase: status.phase.map(AddressPhase::from),
                    effective_address: status.effective_address,
                    expired: status.declaration.valid_until != PERMANENT && status.declaration.valid_until <= wall,
                })
            })
            .collect::<Result<_>>()?;
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        bind_view(&mut binding, Some(&v));
        binding.update(guest.unwrap_or([0; 32]));
        bind_items(&mut binding, &items);
        let binding: [u8; 32] = binding.finalize().into();
        let method = Method::GuestAddressStatus;
        let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
        let more = start.saturating_add(limit) < items.len();
        finish!(
            self,
            Page {
                method,
                binding,
                items: items.into_iter().skip(start).take(limit).collect(),
                start,
                more,
                view: Some(observed(v, wall)),
                now
            },
            GuestAddressStatusResult
        )
    }

    pub(super) fn audit_list(&self, params: Operation, admin: AdminAccess, _wall: u64, now: u64) -> Outcome {
        let Operation::AuditList(p) = params else {
            return Err(BAD);
        };
        let limit = page_limit(p.limit, 100)?;
        let Some(audit) = self.audit.as_ref().filter(|audit| !audit.degraded()) else {
            return if self.audit_enabled {
                Err(UNAVAILABLE)
            } else {
                Err(Error::Rpc(RpcFailure::Unsupported))
            };
        };
        let window = audit.window();
        let (oldest, latest) = window.unwrap_or((0, 0));
        let after = p.after_seq.unwrap_or(0);
        if p.after_seq.is_some_and(|seq| seq < oldest.saturating_sub(1)) {
            return Err(Error::Rpc(RpcFailure::CursorExpired));
        }
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        binding.update(oldest.to_be_bytes());
        binding.update(latest.to_be_bytes());
        binding.update(after.to_be_bytes());
        let binding: [u8; 32] = binding.finalize().into();
        let method = Method::AuditList;
        let matched = audit.retained().iter().filter(|record| record.seq > after).count();
        let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
        if start > matched {
            return Err(Error::Rpc(RpcFailure::CursorExpired));
        }
        let items: Vec<proto::AuditRecord> = audit
            .retained()
            .iter()
            .filter(|record| record.seq > after)
            .skip(start)
            .take(limit)
            .map(|record| {
                wire(AuditRecord {
                    seq: record.seq,
                    wall: record.wall,
                    principal: PrincipalId(record.principal),
                    method: record.method,
                    outcome: record.outcome,
                    attempt: record.attempt,
                    reason: record.reason,
                })
            })
            .collect::<Result<_>>()?;
        let more = start.saturating_add(items.len()) < matched;
        let view = proto::AuditWindow {
            oldest_seq: window.map(|v| v.0),
            latest_seq: window.map(|v| v.1),
        };
        finish!(
            self,
            Page {
                method,
                binding,
                items,
                start,
                more,
                view: Some(view),
                now
            },
            AuditListResult
        )
    }

    pub(super) fn list(&self, method: Method, params: Operation, admin: AdminAccess, context: &Context<'_>) -> Outcome {
        let p = match (method, params) {
            (Method::ManagementCommits, Operation::ManagementCommits(p))
            | (Method::ManagementFirewallRules, Operation::ManagementFirewallRules(p))
            | (Method::ManagementCapabilities, Operation::ManagementCapabilities(p))
            | (Method::ManagementConnectivityPolicies, Operation::ManagementConnectivityPolicies(p))
            | (Method::ManagementDns, Operation::ManagementDns(p))
            | (Method::MembersList, Operation::MembersList(p))
            | (Method::AclRules, Operation::AclRules(p))
            | (Method::IpamPools, Operation::IpamPools(p))
            | (Method::IpamClaims, Operation::IpamClaims(p))
            | (Method::IpamAddresses, Operation::IpamAddresses(p))
            | (Method::ObservabilityPaths, Operation::ObservabilityPaths(p))
            | (Method::ObservabilityNeighbors, Operation::ObservabilityNeighbors(p))
            | (Method::ObservabilityTopology, Operation::ObservabilityTopology(p))
            | (Method::ObservabilityRouting, Operation::ObservabilityRouting(p))
            | (Method::ObservabilityNodes, Operation::ObservabilityNodes(p))
            | (Method::NetworkExport, Operation::NetworkExport(p)) => p,
            _ => return Err(BAD),
        };
        let limit = page_limit(p.limit, PAGE_LIMIT)?;
        let node = &*context.node;
        let (wall, now) = (context.wall, context.now);
        let local = method.is_observability();
        let state = if local {
            node.management_state().filter(|state| !state.is_unavailable())
        } else {
            Some(authorized(node)?)
        };
        let v = state.map(|state| view(state, method)).transpose()?;
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        bind_view(&mut binding, v.as_ref());
        let output_view = v.map(|v| observed(v, wall));
        if method.is_declaration_page() {
            let state = state.ok_or(UNAVAILABLE)?;
            let binding: [u8; 32] = binding.finalize().into();
            let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
            let (items, more) = declarations::page(method, state, node.config_realm(), start, limit)?;
            macro_rules! emit {
                ($items:expr, $name:ident) => {
                    finish!(
                        self,
                        Page {
                            method,
                            binding,
                            items: $items,
                            start,
                            more,
                            view: output_view,
                            now
                        },
                        $name
                    )
                };
            }
            return match items {
                declarations::Items::Commits(v) => emit!(v, ManagementCommitsResult),
                declarations::Items::Members(v) => emit!(v, MembersListResult),
                declarations::Items::Rules(v) => emit!(v, AclRulesResult),
                declarations::Items::Pools(v) => emit!(v, IpamPoolsResult),
                declarations::Items::Claims(v) => emit!(v, IpamClaimsResult),
                declarations::Items::ConnectivityPolicies(v) => {
                    emit!(v, ManagementConnectivityPoliciesResult)
                }
                declarations::Items::Dns(v) => emit!(v, ManagementDnsResult),
                declarations::Items::FirewallRules(v) => emit!(v, ManagementFirewallRulesResult),
                declarations::Items::NetworkExport(v) => emit!(v, NetworkExportResult),
            };
        }
        macro_rules! emit {
            ($items:expr, $name:ident) => {{
                let items = $items;
                bind_items(&mut binding, &items);
                let binding: [u8; 32] = binding.finalize().into();
                let start = self.offset(method, p.cursor.as_deref(), &binding, now)?;
                let more = start.saturating_add(limit) < items.len();
                finish!(
                    self,
                    Page {
                        method,
                        binding,
                        items: items.into_iter().skip(start).take(limit).collect(),
                        start,
                        more,
                        view: output_view,
                        now
                    },
                    $name
                )
            }};
        }
        match method {
            Method::ObservabilityPaths => emit!(
                path_values(node, now)?
                    .into_values()
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>(),
                ObservabilityPathsResult
            ),
            Method::ObservabilityNeighbors => emit!(neighbor_values(node, wall, now)?, ObservabilityNeighborsResult),
            Method::ObservabilityTopology => emit!(topology_values(node, wall, now)?, ObservabilityTopologyResult),
            Method::ObservabilityRouting => emit!(
                vec![proto::ObservabilityRoutingRecord {
                    routing: node
                        .routing_observation()
                        .map(|v| wire(RoutingObservation::from(v)))
                        .transpose()?
                }],
                ObservabilityRoutingResult
            ),
            Method::ObservabilityNodes => {
                let state = state.ok_or(UNAVAILABLE)?;
                let mut nodes = BTreeMap::new();
                let (seq, head) = state.head();
                nodes.insert(
                    node.id(),
                    ObservabilityNodeRecord {
                        node_id: node.id(),
                        network: state.network(),
                        epoch: Some(state.epoch()),
                        head_seq: Some(seq),
                        head_id: Some(head),
                        digest: Some(state.digest()?),
                        ready: Some(node.management_ready()),
                        address_forwarding_ready: Some(node.managed_business_ready()),
                        kernel_route_version: node.kernel_route_version(),
                        business_materialized: Some(node.kernel_route_version().is_some()),
                        source: ObservabilityNodeSource::Local,
                        member: None,
                    },
                );
                for member in state.configured_members() {
                    if member.node != node.id() && state.member(&member.node, wall).is_some() {
                        let node_id = member.node;
                        nodes.insert(
                            node_id,
                            ObservabilityNodeRecord {
                                node_id,
                                network: state.network(),
                                epoch: None,
                                head_seq: None,
                                head_id: None,
                                digest: None,
                                ready: None,
                                address_forwarding_ready: None,
                                kernel_route_version: None,
                                business_materialized: None,
                                source: ObservabilityNodeSource::LocalGovernance,
                                member: Some(MemberRecord::from(member)),
                            },
                        );
                    }
                }
                emit!(
                    nodes
                        .into_values()
                        .map(wire)
                        .collect::<Result<Vec<proto::ObservabilityNodeRecord>>>()?,
                    ObservabilityNodesResult
                )
            }
            Method::IpamAddresses => {
                let mut address_view = node.address_view().ok_or(UNAVAILABLE)?;
                address_view.entries.sort_unstable_by_key(|entry| entry.id);
                emit!(
                    address_view
                        .entries
                        .into_iter()
                        .map(|entry| wire(AddressRecord::from(entry)))
                        .collect::<Result<Vec<proto::AddressRecord>>>()?,
                    IpamAddressesResult
                )
            }
            Method::ManagementCapabilities => {
                let state = state.ok_or(UNAVAILABLE)?;
                emit!(
                    state
                        .configured_capabilities()
                        .map(|(id, grant, revoked)| wire(CapabilityRecord {
                            grant: id,
                            subject: grant.subject,
                            mask: grant.mask,
                            scope: grant.scope,
                            not_before: grant.not_before,
                            expires: grant.expires,
                            revoked_by: revoked,
                            active: state.capability(&id, wall).is_some()
                        }))
                        .collect::<Result<Vec<proto::CapabilityRecord>>>()?,
                    ManagementCapabilitiesResult
                )
            }
            _ => Err(BAD),
        }
    }

    fn offset(&self, method: Method, cursor: Option<&str>, binding: &[u8], now: u64) -> Result<usize> {
        cursor
            .map(|cursor| {
                self.token_body(method.as_str().as_bytes(), binding, cursor, now)
                    .map(|offset| offset as usize)
                    .ok_or(Error::Rpc(RpcFailure::CursorExpired))
            })
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn page<T: Message, V: Clone, R: Message>(
        &self,
        mut page: Page<T, V>,
        make: impl Fn(Vec<T>, Option<String>, Option<V>) -> R,
        wrap: impl Fn(R) -> Reply,
    ) -> Outcome {
        let probe = "0".repeat(88);
        let fit = |cursor: Option<String>, items: &[T]| {
            let mut used = make(Vec::new(), cursor, page.view.clone()).encoded_len();
            items
                .iter()
                .take_while(|item| {
                    let len = item.encoded_len();
                    let cost = 1 + varint_len(len) + len;
                    if used.saturating_add(cost) > PAGE_BYTES {
                        false
                    } else {
                        used += cost;
                        true
                    }
                })
                .count()
        };
        let mut count = fit(page.more.then(|| probe.clone()), &page.items);
        if count < page.items.len() {
            if count == 0 {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            page.items.truncate(count);
            page.more = true;
        }
        if page.more {
            count = fit(Some(probe), &page.items);
            if count == 0 && !page.items.is_empty() {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            page.items.truncate(count);
        }
        let cursor = page.more.then(|| {
            self.new_token(
                page.method.as_str().as_bytes(),
                &page.binding,
                page.now,
                (page.start + count) as u32,
            )
        });
        let result = make(page.items, cursor, page.view);
        if result.encoded_len() > PAGE_BYTES {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        let reply = wrap(result);
        // 最长响应 ID 占 128 字节，另含字段标签和两字节长度。
        if 131 + reply.encoded_len() > bee_control_protocol::frame::MAX_RESPONSE {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        Ok(reply)
    }
}
// The former JSON objects were sorted lexically; preserve that ordering without JSON records.
fn decimal_order(a: Option<u32>, b: Option<u32>) -> std::cmp::Ordering {
    a.map(|v| format!("{v}}}")).cmp(&b.map(|v| format!("{v}}}")))
}
fn compare_definitions(a: &proto::ServiceDefinitionRecord, b: &proto::ServiceDefinitionRecord) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let delegates = if a.delegates.is_empty() || b.delegates.is_empty() {
        a.delegates.len().cmp(&b.delegates.len())
    } else {
        a.delegates
            .iter()
            .zip(&b.delegates)
            .map(|(a, b)| a.node.cmp(&b.node).then_with(|| decimal_order(a.port, b.port)))
            .find(|order| *order != Ordering::Equal)
            .unwrap_or_else(|| b.delegates.len().cmp(&a.delegates.len()))
    };
    delegates
        .then_with(|| a.namespace.cmp(&b.namespace))
        .then_with(|| a.object_id.cmp(&b.object_id))
        .then_with(|| a.service.cmp(&b.service))
        .then_with(|| decimal_order(a.virtual_port, b.virtual_port))
}
fn varint_len(mut value: usize) -> usize {
    let mut n = 1;
    while value >= 128 {
        value >>= 7;
        n += 1;
    }
    n
}
fn observed(mut view: proto::GovernanceView, wall: u64) -> proto::GovernanceView {
    view.observed_at = Some(wall);
    view
}

fn path_values(node: &Node, now: u64) -> Result<BTreeMap<bee_core::PathId, (NodeId, proto::ObservabilityPathRecord)>> {
    let metrics: BTreeMap<_, _> = node.path_metrics().into_iter().collect();
    node.mesh_path_views(now)
        .into_iter()
        .map(|path| {
            let (origin, route, family, fallback) = node.path_policy_status(&path, now);
            let origin = match origin {
                None => None,
                Some("local") => Some(1),
                Some("governance") => Some(2),
                Some("governance_downgraded") => Some(3),
                Some("local_and_governance") => Some(4),
                _ => return Err(INTERNAL),
            };
            let route = match route {
                None => None,
                Some("prefer_direct") => Some(1),
                Some("prefer_relay") => Some(2),
                Some("direct_only") => Some(3),
                Some("relay_only") => Some(4),
                _ => return Err(INTERNAL),
            };
            let family = match family {
                "any" => 1,
                "ipv4_only" => 2,
                "ipv6_only" => 3,
                _ => return Err(INTERNAL),
            };
            let record = proto::ObservabilityPathRecord {
                path: Some(wire(path.path)?),
                peer: Some(wire(path.peer)?),
                next_hop: Some(wire(path.next_hop)?),
                kind: Some(if path.next_hop == path.peer { 1 } else { 2 }),
                transport: Some(wire(path.kind)?),
                scheduler_mode: node.path_mode().map(|mode| mode.as_str().to_owned()),
                local: Some(wire(path.local_addr)?),
                remote: Some(wire(path.remote_addr)?),
                rule_origin: origin,
                route_constraint: route,
                family_constraint: Some(family),
                outer_family: Some(if path.remote_addr.is_ipv6() { 2 } else { 1 }),
                fallback_reason: fallback.map(str::to_owned),
                generation: Some(path.generation),
                expires_at_ms: Some(path.expires_at),
                rtt_us: metrics.get(&path.path).and_then(|m| m.rtt_us).map(u64::from),
            };
            Ok((path.path, (path.peer, record)))
        })
        .collect()
}

fn neighbor_values(node: &Node, wall: u64, now: u64) -> Result<Vec<proto::ObservabilityNeighborRecord>> {
    let mut paths: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (peer, value) in path_values(node, now)?.into_values() {
        paths.entry(peer).or_default().push(value);
    }
    node.trust
        .members
        .keys()
        .filter(|peer| **peer != node.id())
        .map(|peer| {
            let mut endpoints = BTreeSet::new();
            if let Some(neighbor) = node.transports.neighbors.get(peer) {
                endpoints.extend(neighbor.configured.iter().copied());
                endpoints.extend(neighbor.live_endpoints(now));
            }
            Ok(proto::ObservabilityNeighborRecord {
                node: Some(wire(*peer)?),
                alias: None,
                node_ipv4: node.business_ip(*peer, false, wall).map(|v| v.to_string()),
                node_ipv6: node.business_ip(*peer, true, wall).map(|v| v.to_string()),
                endpoints: endpoints.into_iter().map(wire).collect::<Result<_>>()?,
                neighbor: Some(node.neighbor_epoch(*peer).is_some()),
                active_paths: paths.remove(peer).unwrap_or_default(),
            })
        })
        .collect()
}

fn topology_values(node: &Node, wall: u64, now: u64) -> Result<Vec<proto::ObservabilityTopologyRecord>> {
    use proto::observability_topology_record::Kind;
    let crate::member_status::TopologyStatus::Enabled(view) = runtime::topology_view(node, wall, now)? else {
        return Ok(Vec::new());
    };
    let view = *view;
    let mut nodes = view.nodes;
    nodes.sort_unstable_by_key(|item| item.node);
    let mut links = view.links;
    links.sort_unstable_by(|a, b| (&a.a, &a.b, &a.transport).cmp(&(&b.a, &b.b, &b.transport)));
    let mut routes = view.routes;
    routes.sort_unstable_by_key(|item| (item.next, item.peer));
    let mut result = Vec::with_capacity(nodes.len() + links.len() + routes.len());
    for item in nodes {
        result.push(proto::ObservabilityTopologyRecord {
            kind: Some(Kind::Node(proto::TopologyNodeKind {
                node: Some(wire(item.node)?),
                relay: Some(item.relay),
            })),
        });
    }
    for item in links {
        let transport = match item.transport.as_str() {
            "udp4" => 1,
            "udp6" => 2,
            "tcp4" => 3,
            "tcp6" => 4,
            _ => return Err(INTERNAL),
        };
        result.push(proto::ObservabilityTopologyRecord {
            kind: Some(Kind::Link(proto::TopologyLinkKind {
                a: Some(wire(item.a)?),
                b: Some(wire(item.b)?),
                transport: Some(transport),
            })),
        });
    }
    for item in routes {
        result.push(proto::ObservabilityTopologyRecord {
            kind: Some(Kind::Route(proto::TopologyRouteKind {
                peer: Some(wire(item.peer)?),
                next: Some(wire(item.next)?),
            })),
        });
    }
    Ok(result)
}
