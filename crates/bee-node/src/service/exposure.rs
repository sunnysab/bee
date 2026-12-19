//! Bounded signed Exposure metadata and local authorization, never an automatic listener.
use super::*;
use bee_core::RpcFailure;
use bee_core::service::exposure::Lease;
use bee_local_config::service_store as store;
use std::collections::BTreeMap;
use std::net::SocketAddr;
const MAX_IDS: usize = 16;
#[derive(Clone)]
struct Slot {
    sequence: u64,
    rows: Vec<store::Row>,
    deadline: u64,
    expired: bool,
}
#[derive(Clone)]
pub(super) struct Table {
    network: [u8; 6],
    entries: BTreeMap<[u8; 16], BTreeMap<[u8; 32], Slot>>,
    wall: u64,
    clock: u64,
}
impl Table {
    pub(super) fn new(network: [u8; 6]) -> Self {
        Self {
            network,
            entries: BTreeMap::new(),
            wall: 0,
            clock: 0,
        }
    }
    pub(super) fn tick(&mut self, wall: u64, now: u64) {
        self.wall = self.wall.max(wall);
        self.clock = self.clock.max(now);
        for group in self.entries.values_mut() {
            for slot in group.values_mut() {
                slot.expired |= self.clock >= slot.deadline
                    || slot
                        .rows
                        .iter()
                        .any(|r| self.wall >= r.record.claims.expires);
            }
        }
    }
    pub(super) fn snapshot(&self) -> Vec<store::Row> {
        self.entries
            .values()
            .flat_map(|group| group.values())
            .flat_map(|slot| {
                slot.rows.iter().map(|row| {
                    let mut row = row.clone();
                    row.expired = slot.expired;
                    row
                })
            })
            .collect()
    }
    fn put(&mut self, row: store::Row, wall: u64, now: u64) -> Result<Apply> {
        let lease = Lease::decode_body(&row.record.body)?;
        let id = row.record.id()?;
        let origin = row.record.origin;
        let sequence = row.record.claims.sequence;
        if !self.entries.contains_key(&lease.id) && self.entries.len() >= MAX_IDS {
            return Err(Error::Rpc(RpcFailure::ExposureCapacity));
        }
        let group = self.entries.entry(lease.id).or_default();
        if !group.contains_key(&origin) && group.len() == 2 {
            let largest = *group.last_key_value().expect("two origins").0;
            if origin > largest {
                return Ok(Apply::Conflict);
            }
            group.remove(&largest);
        }
        let deadline = now.saturating_add(
            row.record
                .claims
                .expires
                .saturating_sub(wall)
                .saturating_mul(1000),
        );
        let slot = group.entry(origin).or_insert(Slot {
            sequence: 0,
            rows: Vec::new(),
            deadline,
            expired: false,
        });
        if sequence < slot.sequence {
            return Err(Error::Invalid("STALE_SEQUENCE"));
        }
        if sequence == slot.sequence {
            if slot
                .rows
                .iter()
                .any(|r| r.record.id().is_ok_and(|known| known == id))
            {
                return Ok(Apply::Duplicate);
            }
            slot.expired |= row.expired;
            slot.rows.push(row);
            slot.rows
                .sort_by_cached_key(|r| r.record.id().expect("validated record"));
            slot.rows.truncate(2);
        } else {
            slot.sequence = sequence;
            slot.deadline = deadline;
            slot.expired = row.expired || wall >= row.record.claims.expires;
            slot.rows = vec![row];
        }
        Ok(
            if group.len() > 1 || group.values().any(|s| s.rows.len() > 1) {
                Apply::Conflict
            } else {
                Apply::Inserted
            },
        )
    }
    pub(super) fn accept(&mut self, r: Record, m: &Members, wall: u64, now: u64) -> Result<Apply> {
        self.tick(wall, now);
        r.verify_signature(self.network)?;
        r.check_time(self.wall)?;
        if r.claims.kind != Kind::ExposureLease {
            return Err(Error::Invalid("NOT_EXPOSURE_LEASE"));
        }
        let member = m.get(&node_id(&r.origin), self.wall, self.clock)?;
        if member.subject != r.origin
            || member.revision != r.claims.issuer_revision
            || r.claims.issued < member.not_before
            || r.claims.issued >= member.expires
        {
            return Err(Error::Rpc(RpcFailure::ExposureIssuerNotCurrent));
        }
        let lease = Lease::decode_body(&r.body)?;
        if self
            .entries
            .get(&lease.id)
            .and_then(|group| group.get(&r.origin))
            .is_some_and(|slot| slot.expired && r.claims.sequence <= slot.sequence)
        {
            return Err(Error::Rpc(RpcFailure::ExposureExpired));
        }
        let ticket = m
            .ticket(&node_id(&r.origin))
            .ok_or(Error::Service(
                bee_core::ServiceError::ServiceMemberProofRequired,
            ))?
            .clone();
        self.put(
            store::Row {
                record: r,
                ticket: Some(ticket),
                expired: false,
                historical: false,
            },
            self.wall,
            self.clock,
        )
    }
    pub(super) fn restore(
        network: [u8; 6],
        rows: Vec<store::Row>,
        m: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        if rows.len() > MAX_IDS * 4 {
            return Err(Error::Rpc(RpcFailure::ExposureRestoreCapacity));
        }
        let mut table = Self::new(network);
        for row in rows {
            row.record.verify_signature(network)?;
            let t = row.ticket.as_ref().ok_or(Error::Service(
                bee_core::ServiceError::ServiceMemberProofRequired,
            ))?;
            m.verify_historical_ticket(t, row.record.claims.issued)?;
            if row.historical
                || row.record.claims.kind != Kind::ExposureLease
                || t.claims.subject != row.record.origin
                || t.claims.revision != row.record.claims.issuer_revision
                || t.claims.revoked
            {
                return Err(Error::Invalid("BAD_EXPOSURE_RESTORE"));
            }
            let lease = Lease::decode_body(&row.record.body)?;
            if table
                .entries
                .get(&lease.id)
                .and_then(|g| g.get(&row.record.origin))
                .is_some_and(|slot| slot.sequence != row.record.claims.sequence)
            {
                return Err(Error::Invalid("BAD_EXPOSURE_RESTORE_FLOOR"));
            }
            if table.put(row, wall, now)? == Apply::Duplicate {
                return Err(Error::Invalid("BAD_EXPOSURE_RESTORE"));
            }
        }
        table.tick(wall, now);
        Ok(table)
    }
    fn resolve(
        &mut self,
        id: [u8; 16],
        m: &Members,
        wall: u64,
        now: u64,
    ) -> Result<(Record, Lease, u64)> {
        self.tick(wall, now);
        let group = self
            .entries
            .get(&id)
            .ok_or(Error::Rpc(RpcFailure::ExposureUnknown))?;
        if group.len() != 1 {
            return Err(Error::Rpc(RpcFailure::ExposureConflict));
        }
        let slot = group.first_key_value().expect("one origin").1;
        if slot.rows.len() != 1 {
            return Err(Error::Rpc(RpcFailure::ExposureConflict));
        }
        let row = &slot.rows[0];
        let r = &row.record;
        if slot.expired {
            return Err(Error::Rpc(RpcFailure::ExposureExpired));
        }
        r.check_time(self.wall)?;
        let member = m.get(&node_id(&r.origin), self.wall, self.clock)?;
        if member.subject != r.origin || member.revision != r.claims.issuer_revision {
            return Err(Error::Rpc(RpcFailure::ExposureIssuerNotCurrent));
        }
        Ok((r.clone(), Lease::decode_body(&r.body)?, slot.deadline))
    }
    /// 纯读：按 ExposureID 取唯一有效租约声明的服务资源。
    ///
    /// 索引行在接收或恢复时已验签并按时间校验；这里不重新验签、不推进时钟、不写入。缺失、
    /// 过期和多个 origin 或记录造成的歧义分别失败，绝不替换成别的服务。
    pub(super) fn lease_service(&self, id: [u8; 16], wall: u64) -> Result<[u8; 16]> {
        let group = self
            .entries
            .get(&id)
            .ok_or(Error::Rpc(RpcFailure::ExposureUnknown))?;
        if group.len() != 1 {
            return Err(Error::Rpc(RpcFailure::ExposureConflict));
        }
        let (_, slot) = group.first_key_value().expect("one origin");
        if slot.rows.len() != 1 {
            return Err(Error::Rpc(RpcFailure::ExposureConflict));
        }
        let row = &slot.rows[0];
        if slot.expired || row.expired || row.record.claims.expires <= wall {
            return Err(Error::Rpc(RpcFailure::ExposureExpired));
        }
        Lease::decode_body(&row.record.body)
            .map(|lease| lease.service)
            .map_err(|_| Error::Rpc(RpcFailure::ServiceStateUnavailable))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub object: [u8; 32],
    pub lease: Lease,
    pub backends: Vec<SocketAddr>,
    pub deadline: u64,
    pub expires: u64,
}
impl Plane {
    pub(super) fn accept_exposure(
        &mut self,
        r: Record,
        m: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Apply> {
        let lease = Lease::decode_body(&r.body)?;
        if self.guests.exposure_retired(lease.id) {
            return Err(Error::Rpc(RpcFailure::ExposureRetired));
        }
        let mut exposures = self.exposures.clone();
        let result = exposures.accept(r, m, wall, now)?;
        if result != Apply::Duplicate {
            self.persist_components(
                self.policy.clone(),
                self.guests.clone(),
                self.registry.clone(),
                exposures,
            )?;
        }
        Ok(result)
    }
}
impl Node {
    /// Publishes a signed temporary descriptor; no socket is opened by publication or Gossip.
    pub async fn publish_exposure_lease(
        &mut self,
        lease: Lease,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_exposure_lease(lease, expires, wall, now)
        })
        .await
    }

    pub(crate) fn submit_exposure_lease(
        &mut self,
        lease: Lease,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        let r = p.make_record(
            &self.identity,
            &e.members,
            (Kind::ExposureLease, lease.encode_body()?),
            expires,
            wall,
            now,
        )?;
        p.accept_exposure(r.clone(), &e.members, wall, now)?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// 纯读：该 ExposureID 声明的服务资源。
    ///
    /// 优先由调用方从当前运行项取；这里回答未运行或已停止时的同一映射。只读既有已验证索引，
    /// 不重新验签、不推进时钟、不写入，也不报告监听、健康或可用性。
    pub(super) fn exposure_lease_service(&self, id: [u8; 16], wall: u64) -> Result<[u8; 16]> {
        // 与写入路径共用同一健康判断：写入 worker 毒化后不再回答已发布事实。
        self.service_store_healthy()
            .map_err(|_| Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        plane.exposures.lease_service(id, wall)
    }
    /// Authenticates the descriptor and current ACL; caller still needs explicit local bind permission.
    pub fn exposure_plan(&mut self, id: [u8; 16], wall: u64, now: u64) -> Result<Plan> {
        self.check_member_lease(self.id(), now, true)?;
        let (record, lease, deadline) = {
            let e = self
                .enrollment
                .as_ref()
                .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
            let p = self
                .service_plane
                .as_mut()
                .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
            p.advance(wall, now)?;
            if p.guests.exposure_retired(id) {
                return Err(Error::Rpc(RpcFailure::ExposureRetired));
            }
            let tuple = p.exposures.resolve(id, &e.members, wall, now)?;
            let external = Key {
                resource_kind: 1,
                resource: tuple.1.service,
                subject_kind: 5,
                subject: [0; 32],
                action: 1,
                direction: 4,
            };
            if p.policy.authorize(external, &e.members, wall, now)
                != Decision::Allow(tuple.1.policy_head)
            {
                return Err(Error::Service(
                    bee_core::ServiceError::ExposurePolicyNotCurrent,
                ));
            }
            let admin = Key {
                resource_kind: 3,
                resource: id,
                subject_kind: 1,
                subject: node_id(&tuple.0.origin),
                action: 2,
                direction: 4,
            };
            if !matches!(
                p.policy.authorize(admin, &e.members, wall, now),
                Decision::Absent | Decision::Allow(_)
            ) {
                return Err(Error::Service(bee_core::ServiceError::ExposureAdminDenied));
            }
            tuple
        };
        let (mut member, targets) =
            self.service_proxy_plan_with_targets(lease.service, lease.listen.is_ipv6(), wall, now)?;
        let e = self.enrollment.as_ref().expect("checked enrollment");
        let p = self.service_plane.as_mut().expect("checked service");
        member.backends.retain(|address| {
            let Some(&target) = targets.get(&address.ip()) else {
                return false;
            };
            let key = Key {
                resource_kind: 1,
                resource: lease.service,
                subject_kind: 1,
                subject: target,
                action: 3,
                direction: 4,
            };
            matches!(
                p.policy.authorize(key, &e.members, wall, now),
                Decision::Absent | Decision::Allow(_)
            )
        });
        if member.backends.is_empty() {
            return Err(Error::Service(bee_core::ServiceError::ExposureNoBackend));
        }
        Ok(Plan {
            object: record.id()?,
            expires: record.claims.expires,
            lease,
            backends: member.backends,
            deadline,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::{identity::network_id, membership::TicketClaims};
    const WALL: u64 = 1_800_000_000;
    fn fixture() -> ([u8; 6], Members, Identity, Identity) {
        let root = Identity::generate().unwrap();
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let net = network_id(&root.public());
        let mut members = Members::new(net, vec![root.public()]).unwrap();
        for who in [&a, &b] {
            members
                .apply(
                    Ticket::sign(
                        TicketClaims {
                            network: net,
                            subject: who.public(),
                            revision: 1,
                            not_before: WALL,
                            expires: WALL + 3600,
                            relay: true,
                            data: false,
                            revoked: false,
                        },
                        &root,
                    )
                    .unwrap(),
                    WALL,
                    0,
                )
                .unwrap();
        }
        (net, members, a, b)
    }
    fn lease(id: u8) -> Lease {
        Lease {
            id: [id; 16],
            service: [9; 16],
            listen: "127.0.0.1:47822".parse().unwrap(),
            sources: vec![],
            connection_limit: 4,
            rate: 65536,
            policy_head: [8; 32],
            public_bind: false,
        }
    }
    fn signed(who: &Identity, network: [u8; 6], lease: &Lease, sequence: u64) -> Record {
        Record::signed(
            who,
            RecordClaims {
                kind: Kind::ExposureLease,
                network,
                issuer_revision: 1,
                sequence,
                issued: WALL,
                not_before: WALL,
                expires: WALL + 20,
            },
            lease.encode_body().unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn replay_expiry_restore_and_clock_rollback_never_reopen_a_lease() {
        let (net, m, a, _) = fixture();
        let mut table = Table::new(net);
        let l = lease(1);
        let r = signed(&a, net, &l, 1);
        assert_eq!(
            table.accept(r.clone(), &m, WALL, 0).unwrap(),
            Apply::Inserted
        );
        assert!(table.resolve(l.id, &m, WALL, 0).is_ok());
        assert_eq!(
            table.accept(r.clone(), &m, WALL + 5, 5000).unwrap(),
            Apply::Duplicate
        );
        table.tick(WALL + 21, 21_000);
        assert!(table.resolve(l.id, &m, WALL, 22_000).is_err());
        let mut restored = Table::restore(net, table.snapshot(), &m, WALL, 22_000).unwrap();
        assert!(restored.resolve(l.id, &m, WALL, 22_000).is_err());
        assert!(restored.accept(r, &m, WALL, 22_000).is_err());
    }
    #[test]
    fn same_issuer_conflicts_need_higher_sequence_and_foreign_origin_conflicts_stay_closed() {
        let (net, m, a, b) = fixture();
        let mut table = Table::new(net);
        let mut l = lease(2);
        table.accept(signed(&a, net, &l, 1), &m, WALL, 0).unwrap();
        l.rate += 1;
        assert_eq!(
            table.accept(signed(&a, net, &l, 1), &m, WALL, 0).unwrap(),
            Apply::Conflict
        );
        assert!(table.resolve(l.id, &m, WALL, 0).is_err());
        table.accept(signed(&a, net, &l, 2), &m, WALL, 0).unwrap();
        assert!(table.resolve(l.id, &m, WALL, 0).is_ok());
        assert_eq!(
            table.accept(signed(&b, net, &l, 1), &m, WALL, 0).unwrap(),
            Apply::Conflict
        );
        table.accept(signed(&a, net, &l, 3), &m, WALL, 0).unwrap();
        assert!(table.resolve(l.id, &m, WALL, 0).is_err());
        let mut restored = Table::restore(net, table.snapshot(), &m, WALL, 0).unwrap();
        assert!(restored.resolve(l.id, &m, WALL, 0).is_err());
    }
    #[test]
    fn exposure_uses_managed_proxy_backends_without_bypassing_receive_policy() {
        use bee_core::management::{
            Action, AddMember, AddressClaimKind, GrantCapability, Op, PERMANENT, PoolKind,
            PutAclRule, ReserveAddress, SetIpPool,
        };
        use bee_core::service::{
            policy::Effect,
            registry::{Delegate, service_id},
        };
        use std::time::Instant;

        let mut lab = crate::autonomy::tests::Lab::with_limits(1, true, crate::Limits::default());
        let node = &mut lab.nodes[0];
        let (wall, now) = (1002, 2000);
        let network = node.trust.network;
        let target = node.id();
        let public = node.identity.public();
        let namespace = [9; 16];
        let service = service_id(network, &public, &namespace);
        let realm = [1; 16].try_into().unwrap();
        let mut state = management::State::new(network, lab.root.public(), 1).unwrap();
        let mut apply = |action| {
            let op = Op::signed(
                &lab.root,
                management::OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: state.head().0 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &lab.root, wall).unwrap();
            state.accept(commit).unwrap();
        };
        apply(Action::AddMember(AddMember {
            group: None,
            node: target,
            expires: PERMANENT,
            relay: true,
            data: true,
        }));
        apply(Action::GrantCapability(GrantCapability {
            subject: principal_id(&public),
            mask: MANAGE_ACL | PUBLISH_SERVICES,
            scope: Scope::Resource(service.try_into().unwrap()),
            not_before: wall,
            expires: PERMANENT,
        }));
        apply(Action::PutAclRule(PutAclRule {
            rule: [1; 16].try_into().unwrap(),
            subject: target,
            resource: service.try_into().unwrap(),
            effect: management::Effect::Allow,
            valid_until: PERMANENT,
        }));
        let families = [
            (1, "10.42.0.0", 24, "10.42.0.9:8080", "127.0.0.1:47822"),
            (2, "fd43::", 64, "[fd43::9]:8080", "[::1]:47822"),
        ];
        for (tag, subnet, prefix_len, backend, _) in families {
            apply(Action::SetIpPool(SetIpPool {
                pool: [tag; 16].try_into().unwrap(),
                realm,
                address: subnet.parse().unwrap(),
                prefix_len,
                kind: PoolKind::Member,
                lease_secs: 3600,
            }));
            apply(Action::ReserveAddress(ReserveAddress {
                claim: bee_core::management::AddressClaimId::new([tag; 32]).unwrap(),
                realm,
                pool: [tag; 16].try_into().unwrap(),
                node: target,
                address: backend.parse::<SocketAddr>().unwrap().ip(),
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
        }
        let mut addresses = bee_core::ipam::State::new(network, target, realm).unwrap();
        addresses.tick(&state, wall, 0).unwrap();
        addresses.tick(&state, wall, now).unwrap();
        node.access_gate.management_view = Some(crate::ManagementView {
            state: Arc::new(state),
            ready: Arc::new(AtomicBool::new(true)),
            version: Arc::new(AtomicU64::new(1)),
            addresses: Arc::new(addresses),
            routes_required: true,
            routes_version: 1,
            transport_version: 1,
            wall,
            now,
            observed: Instant::now(),
            simulated_clock: false,
        });
        node.enable_service_plane(&lab.dir.join("exposure-ipam"), true, wall, now)
            .unwrap();
        let rt = crate::runtime::handle();
        let definition = rt
            .block_on(node.publish_service_definition(
                Definition {
                    service,
                    namespace,
                    virtual_port: 8443,
                    delegates: vec![Delegate {
                        node: target,
                        port: 8080,
                    }],
                },
                wall + 600,
                wall,
                now,
            ))
            .unwrap();
        rt.block_on(node.publish_service_instance(
            Instance {
                service,
                id: [1; 16],
                definition,
                target,
                target_port: 8080,
                weight: 1,
            },
            wall,
            now,
        ))
        .unwrap();
        let policy_head = rt
            .block_on(node.publish_policy(
                Event {
                    key: Key {
                        resource_kind: 1,
                        resource: service,
                        subject_kind: 5,
                        subject: [0; 32],
                        action: 1,
                        direction: 4,
                    },
                    effect: Effect::Allow,
                    parents: vec![],
                },
                PERMANENT,
                wall,
                now,
            ))
            .unwrap();
        for (tag, _, _, backend, listen) in families {
            let l = Lease {
                service,
                listen: listen.parse().unwrap(),
                policy_head,
                ..lease(tag)
            };
            let backend = backend.parse::<SocketAddr>().unwrap();
            let object = rt
                .block_on(node.publish_exposure_lease(l.clone(), wall + 20, wall, now))
                .unwrap();
            assert_eq!(
                node.service_proxy_plan(service, backend.is_ipv6(), wall, now)
                    .unwrap()
                    .backends,
                [backend]
            );
            let plan = node.exposure_plan(l.id, wall, now).unwrap();
            assert_eq!(plan.object, object);
            assert_eq!(plan.backends, [backend]);
        }

        node.access_gate
            .management_view
            .as_mut()
            .unwrap()
            .routes_version = 0;
        assert!(matches!(
            node.exposure_plan(lease(1).id, wall, now),
            Err(Error::Service(bee_core::ServiceError::ExposureNoBackend))
        ));
        node.access_gate
            .management_view
            .as_mut()
            .unwrap()
            .routes_version = 1;
        rt.block_on(node.publish_policy(
            Event {
                key: Key {
                    resource_kind: 1,
                    resource: service,
                    subject_kind: 1,
                    subject: target,
                    action: 3,
                    direction: 4,
                },
                effect: Effect::Deny,
                parents: vec![],
            },
            PERMANENT,
            wall,
            now,
        ))
        .unwrap();
        assert_eq!(
            node.service_proxy_plan(service, false, wall, now)
                .unwrap()
                .backends,
            ["10.42.0.9:8080".parse::<SocketAddr>().unwrap()]
        );
        assert!(matches!(
            node.exposure_plan(lease(1).id, wall, now),
            Err(Error::Service(bee_core::ServiceError::ExposureNoBackend))
        ));
    }

    #[test]
    fn capacity_signature_network_and_revision_checks_precede_publication() {
        let (net, m, a, _) = fixture();
        let mut table = Table::new(net);
        let mut bad = signed(&a, net, &lease(1), 1);
        bad.signature[0] ^= 1;
        assert!(table.accept(bad, &m, WALL, 0).is_err());
        let mut other = net;
        other[0] ^= 1;
        assert!(
            table
                .accept(signed(&a, other, &lease(1), 1), &m, WALL, 0)
                .is_err()
        );
        let outsider = Identity::generate().unwrap();
        assert!(
            table
                .accept(signed(&outsider, net, &lease(1), 1), &m, WALL, 0)
                .is_err()
        );
        let good = signed(&a, net, &lease(1), 1);
        let bad = Record::signed(
            &a,
            RecordClaims {
                issuer_revision: 2,
                ..good.claims
            },
            good.body,
        )
        .unwrap();
        assert!(table.accept(bad, &m, WALL, 0).is_err());
        assert!(table.snapshot().is_empty());
        for id in 1..=16 {
            table
                .accept(signed(&a, net, &lease(id), 1), &m, WALL, 0)
                .unwrap();
        }
        let before = table.snapshot();
        assert!(
            table
                .accept(signed(&a, net, &lease(17), 1), &m, WALL, 0)
                .is_err()
        );
        assert_eq!(before, table.snapshot());
        assert_eq!(table.entries.len(), 16);
    }
}
