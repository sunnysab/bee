//! 历史 Guest 服务对象的只读治理事实。
//!
//! 只用于还原和校验既有已签 `GuestGrant`、`GuestConsent` 与 Guest 撤销记录，以及保留
//! Exposure 撤销（`target_kind = 3`）的否定事实。这里不再接收旧 Guest 授权，也不提供
//! 能力选择、Consent 准入、租约额度或 Guest TCP 服务代理授权；新的 Guest 网络接入授权
//! 由 `crate::authorization` 与节点级 Guest 地址管理负责。
use super::{
    Kind, Record,
    grant::{Consent, Grant, Revocation, guest_service_id},
    policy::Apply,
};
use crate::{
    Error, NetworkId, Result, ServiceError,
    identity::node_id,
    membership::{Members, Ticket},
};
use std::collections::BTreeMap;

/// 历史 GuestGrant 保留上限（还原校验用，不提供新写入）。
const MAX_GRANTS: usize = 256;
const MAX_REVOKES: usize = 1024;
const MAX_CONSENTS: usize = 1024;
type Id = [u8; 32];
type ConsentKey = ([u8; 32], [u8; 16], [u8; 32]);
type ConsentVersion = (u64, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub record: Record,
    pub ticket: Option<Ticket>,
    pub expired: bool,
}

#[derive(Clone)]
struct Entry {
    fact: Snapshot,
    deadline: u64,
}

#[derive(Clone)]
pub struct State {
    network: NetworkId,
    facts: BTreeMap<Id, Entry>,
    clock: u64,
    wall: u64,
    unavailable: bool,
}

fn malformed() -> Error {
    Error::Service(ServiceError::RestoreMalformed)
}

impl State {
    fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField { field: "network id" }));
        }
        Ok(Self {
            network,
            facts: BTreeMap::new(),
            clock: 0,
            wall: 0,
            unavailable: false,
        })
    }

    pub fn snapshot(&self) -> Vec<Snapshot> {
        self.facts.values().map(|entry| entry.fact.clone()).collect()
    }

    pub fn unavailable(&self) -> bool {
        self.unavailable
    }

    pub fn tick(&mut self, wall: u64, now: u64) {
        self.wall = self.wall.max(wall);
        self.clock = self.clock.max(now);
        for entry in self.facts.values_mut() {
            if self.wall >= entry.fact.record.claims.expires || self.clock >= entry.deadline {
                entry.fact.expired = true;
            }
        }
    }

    fn current(record: &Record, members: &Members, wall: u64, now: u64) -> bool {
        members.get(&node_id(&record.origin), wall, now).is_ok_and(|member| {
            member.network == record.claims.network
                && member.subject == record.origin
                && member.revision == record.claims.issuer_revision
                && record.claims.issued >= member.not_before
                && record.claims.issued < member.expires
        })
    }

    fn revoked(&self, kind: u8, target: Id) -> bool {
        self.facts
            .values()
            .filter(|entry| entry.fact.record.claims.kind == Kind::Revocation)
            .any(|entry| {
                Revocation::decode_body(&entry.fact.record.body)
                    .is_ok_and(|revoke| revoke.target_kind == kind && revoke.target == target)
            })
    }

    /// Exposure 撤销（历史 Guest 撤销记录 target_kind=3，16 字节 ID 补零）仍然生效。
    pub fn exposure_retired(&self, id: [u8; 16]) -> bool {
        let mut target = [0; 32];
        target[..16].copy_from_slice(&id);
        self.unavailable || self.revoked(3, target)
    }

    fn grant(&self, id: Id) -> Result<(&Entry, Grant)> {
        let entry = self.facts.get(&id).ok_or_else(malformed)?;
        if entry.fact.record.claims.kind != Kind::GuestGrant {
            return Err(malformed());
        }
        Ok((entry, Grant::decode_body(&entry.fact.record.body, self.network)?))
    }

    /// 运行时只接收 Exposure 撤销（kind=3）。旧 GuestGrant、GuestConsent 与
    /// Guest/Grant 撤销只保留历史还原，不能重新进入运行时授权状态。
    pub fn accept(&mut self, record: Record, members: &Members, wall: u64, now: u64) -> Result<Apply> {
        if self.unavailable {
            return Err(Error::Rpc(crate::RpcFailure::ServiceStateUnavailable));
        }
        self.tick(wall, now);
        record.verify_signature(self.network)?;
        record.check_time(self.wall)?;
        if record.claims.kind != Kind::Revocation {
            return Err(Error::Service(ServiceError::RetiredGuestRecord));
        }
        let revoke = Revocation::decode_body(&record.body)?;
        if revoke.target_kind != 3 {
            return Err(Error::Service(ServiceError::RetiredGuestRecord));
        }
        if !Self::current(&record, members, self.wall, self.clock) {
            return Err(Error::Service(ServiceError::IssuerNotCurrentMember));
        }
        let ticket = members
            .ticket(&node_id(&record.origin))
            .ok_or(Error::Service(ServiceError::ServiceMemberProofRequired))?
            .clone();
        self.insert(
            Snapshot {
                record,
                ticket: Some(ticket),
                expired: false,
            },
            true,
        )
    }

    fn insert(&mut self, mut fact: Snapshot, revocations_only: bool) -> Result<Apply> {
        let id = fact.record.id()?;
        if self.facts.contains_key(&id) {
            return Ok(Apply::Duplicate);
        }
        let kind = fact.record.claims.kind;
        if revocations_only && kind != Kind::Revocation {
            return Err(Error::Service(ServiceError::RetiredGuestRecord));
        }
        let cap = match kind {
            Kind::GuestGrant => MAX_GRANTS,
            Kind::Revocation => MAX_REVOKES,
            Kind::GuestConsent => MAX_CONSENTS,
            _ => return Err(malformed()),
        };
        let count = self
            .facts
            .values()
            .filter(|entry| entry.fact.record.claims.kind == kind)
            .count();
        if count >= cap {
            return Ok(Apply::CapacityDenied);
        }
        let deadline = self.clock.saturating_add(
            fact.record
                .claims
                .expires
                .saturating_sub(self.wall)
                .saturating_mul(1000),
        );
        fact.expired |= self.wall >= fact.record.claims.expires || self.clock >= deadline;
        self.facts.insert(id, Entry { fact, deadline });
        Ok(Apply::Inserted)
    }

    fn consent_scope(r: &Record, c: &Consent, grant: &Entry, g: &Grant, network: NetworkId) -> Result<()> {
        if r.origin != g.guest_public
            || r.claims.expires > grant.fact.record.claims.expires
            || r.claims.not_before < grant.fact.record.claims.not_before
        {
            return Err(malformed());
        }
        let resource = guest_service_id(network, &g.guest_id, &c.local_service);
        if !g
            .capabilities
            .iter()
            .any(|cap| cap.direction == 3 && cap.resource == resource && cap.member == c.member && cap.port == c.port)
        {
            return Err(malformed());
        }
        Ok(())
    }

    /// 同一条 Consent 键（Grant、Guest 本地服务、成员）的多个历史版本必须具有唯一且
    /// 严格递增的 revision 与 sequence；不满足时拒绝整份还原。
    fn validate_consents(&self) -> Result<()> {
        let mut groups: BTreeMap<ConsentKey, Vec<ConsentVersion>> = BTreeMap::new();
        for entry in self
            .facts
            .values()
            .filter(|entry| entry.fact.record.claims.kind == Kind::GuestConsent)
        {
            let consent = Consent::decode_body(&entry.fact.record.body)?;
            groups
                .entry((consent.grant, consent.local_service, consent.member))
                .or_default()
                .push((consent.revision, entry.fact.record.claims.sequence));
        }
        for (_, mut versions) in groups {
            versions.sort_by_key(|(revision, _)| *revision);
            if versions
                .windows(2)
                .any(|pair| pair[0].0 == pair[1].0 || pair[0].1 >= pair[1].1)
            {
                return Err(malformed());
            }
        }
        Ok(())
    }

    /// 只从可信本地快照还原历史已签记录：逐行验签、核验历史成员票据与结构，保留全部
    /// GuestGrant、Revocation 与 Consent 行；非法或重复记录使整份还原失败。
    pub fn restore(
        network: NetworkId,
        rows: Vec<Snapshot>,
        unavailable: bool,
        members: &Members,
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        let mut state = Self::new(network)?;
        state.tick(wall, now);
        for pass in [false, true] {
            for row in rows
                .iter()
                .filter(|row| (row.record.claims.kind == Kind::GuestConsent) == pass)
            {
                let record = &row.record;
                record.verify_signature(network)?;
                if pass {
                    if row.ticket.is_some() {
                        return Err(malformed());
                    }
                    let consent = Consent::decode_body(&record.body)?;
                    let (entry, grant) = state.grant(consent.grant)?;
                    Self::consent_scope(record, &consent, entry, &grant, network)?;
                } else {
                    let ticket = row
                        .ticket
                        .as_ref()
                        .ok_or(Error::Service(ServiceError::ServiceMemberProofRequired))?;
                    members.verify_historical_ticket(ticket, record.claims.issued)?;
                    if ticket.claims.network != network
                        || ticket.claims.subject != record.origin
                        || ticket.claims.revision != record.claims.issuer_revision
                        || ticket.claims.revoked
                    {
                        return Err(malformed());
                    }
                    match record.claims.kind {
                        Kind::GuestGrant => {
                            Grant::decode_body(&record.body, network)?;
                        }
                        Kind::Revocation => {
                            let revoke = Revocation::decode_body(&record.body)?;
                            if !matches!(revoke.target_kind, 1..=3) {
                                return Err(malformed());
                            }
                        }
                        _ => return Err(malformed()),
                    }
                }
                if matches!(
                    state.insert(row.clone(), false)?,
                    Apply::Duplicate | Apply::CapacityDenied
                ) {
                    return Err(malformed());
                }
            }
        }
        state.validate_consents()?;
        state.unavailable = unavailable;
        Ok(state)
    }
}
