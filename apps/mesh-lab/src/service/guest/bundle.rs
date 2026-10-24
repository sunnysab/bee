//! Minimal public Guest proof closure; never ordinary Guest membership or a directory dump.
use super::super::{
    runtime::{decode, hex, keys, number, text},
    *,
};
use mesh_core::service::{
    channel::{GuestVerifier, VerifiedGuestContext},
    grant::{Consent, Grant},
    guest::State as Guests,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
const MAX_POLICIES: usize = 64;
const MAX_TICKETS: usize = 32;
fn bad() -> Error {
    Error::Invalid("BAD_GUEST_BUNDLE")
}
pub(super) fn bytes(value: &str, max: usize) -> Result<Vec<u8>> {
    if value.len() > max * 2
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}
fn list<'a>(value: &'a Value, key: &str, max: usize) -> Result<&'a [Value]> {
    let v = value.get(key).and_then(Value::as_array).ok_or_else(bad)?;
    if v.is_empty() || v.len() > max {
        return Err(bad());
    }
    Ok(v)
}
/// Local verification data only. There is no ordinary Node, listener, route or membership grant.
pub(in crate::service) struct Proof {
    pub grant: Record,
    pub descriptor: Grant,
    pub index: usize,
    pub members: Members,
    pub policy: policy::State,
    pub guests: Guests,
    pub consent: Option<Record>,
    pub local: Option<[u8; 16]>,
}
impl Proof {
    /// Network and roots MUST come from protected operator pins, not from this imported bundle.
    pub fn read(
        value: &Value,
        network: [u8; 32],
        roots: Vec<[u8; 32]>,
        guest: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<Self> {
        keys(
            value,
            &[
                "format",
                "network",
                "grant",
                "cap_index",
                "tickets",
                "policies",
            ],
        )?;
        if text(value, "format")? != "m6-guest-bundle-v1"
            || decode::<32>(text(value, "network")?)? != network
        {
            return Err(bad());
        }
        let grant = Record::decode(&bytes(text(value, "grant")?, 800)?)?;
        let descriptor = Grant::decode_body(&grant.body, network)?;
        let index = usize::try_from(number(value, "cap_index")?).map_err(|_| bad())?;
        if grant.claims.kind != Kind::GuestGrant
            || descriptor.guest_public != guest
            || index >= descriptor.capabilities.len()
        {
            return Err(bad());
        }
        let mut members = Members::new(network, roots)?;
        let mut ids = BTreeSet::new();
        for value in list(value, "tickets", MAX_TICKETS)? {
            let ticket = Ticket::decode(&bytes(value.as_str().ok_or_else(bad)?, 189)?)?;
            if !ids.insert(node_id(&ticket.claims.subject)) {
                return Err(bad());
            }
            members.apply(ticket, wall, now)?;
        }
        let mut rows = Vec::new();
        let mut policy_ids = BTreeSet::new();
        for value in list(value, "policies", MAX_POLICIES)? {
            keys(value, &["record", "ticket", "expired", "historical"])?;
            let record = Record::decode(&bytes(text(value, "record")?, 800)?)?;
            if record.claims.kind != Kind::Policy || !policy_ids.insert(record.id()?) {
                return Err(bad());
            }
            rows.push(policy::Snapshot {
                record,
                ticket: Ticket::decode(&bytes(text(value, "ticket")?, 189)?)?,
                expired: value
                    .get("expired")
                    .and_then(Value::as_bool)
                    .ok_or_else(bad)?,
                historical: value
                    .get("historical")
                    .and_then(Value::as_bool)
                    .ok_or_else(bad)?,
            });
        }
        // Reject unrelated directory facts even when the bundle has valid signatures.
        let mut required = BTreeSet::new();
        let mut pending = vec![
            descriptor.guest_epoch,
            descriptor.capabilities[index].policy_head,
        ];
        while let Some(id) = pending.pop() {
            if required.insert(id) {
                let row = rows
                    .iter()
                    .find(|r| r.record.id().is_ok_and(|v| v == id))
                    .ok_or_else(bad)?;
                pending.extend(Event::decode_body(&row.record.body)?.parents);
            }
        }
        if required != policy_ids {
            return Err(Error::Invalid("GUEST_UNRELATED_POLICY_DISCLOSURE"));
        }
        let mut used = BTreeSet::from([
            node_id(&grant.origin),
            descriptor.capabilities[index].member,
        ]);
        used.extend(rows.iter().map(|r| node_id(&r.record.origin)));
        if used != ids {
            return Err(Error::Invalid("GUEST_UNRELATED_MEMBER_DISCLOSURE"));
        }
        let mut policy = policy::State::restore(network, rows, false, &members, wall, now)?;
        let mut guests = Guests::new(network)?;
        guests.accept(grant.clone(), &members, wall, now)?;
        guests.capability(grant.id()?, index, &members, &mut policy, wall, now)?;
        Ok(Self {
            grant,
            descriptor,
            index,
            members,
            policy,
            guests,
            consent: None,
            local: None,
        })
    }
    pub fn context(&mut self, wall: u64, now: u64) -> Result<VerifiedGuestContext> {
        GuestVerifier::new(&mut self.guests, &self.members, &mut self.policy).authorize(
            self.grant.id()?,
            self.index,
            self.local,
            wall,
            now,
        )
    }
    pub fn admit_consent(
        &mut self,
        record: Record,
        local: [u8; 16],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        if record.claims.kind != Kind::GuestConsent
            || Consent::decode_body(&record.body)?.local_service != local
        {
            return Err(bad());
        }
        self.guests
            .accept(record.clone(), &self.members, wall, now)?;
        self.local = Some(local);
        self.consent = Some(record);
        self.context(wall, now)?;
        Ok(())
    }
    pub fn admission(&self) -> Result<mesh_wire::guest::Admission> {
        Ok(mesh_wire::guest::Admission {
            grant: self.grant.encode()?,
            grant_id: self.grant.id()?,
            cap_index: self.index as u8,
            consent: self.consent.as_ref().map(Record::encode).transpose()?,
        })
    }
}
impl Node {
    /// Exports only a selected cap's signed authorization closure, never the ordinary directory.
    pub fn guest_bundle(
        &mut self,
        grant: [u8; 32],
        index: usize,
        wall: u64,
        now: u64,
    ) -> Result<Value> {
        self.guest_capability(grant, index, wall, now)?;
        let plane = self.service_plane.as_ref().ok_or_else(bad)?;
        let members = &self.enrollment.as_ref().ok_or_else(bad)?.members;
        let record = plane
            .guests
            .snapshot()
            .into_iter()
            .find(|r| r.record.id().is_ok_and(|id| id == grant))
            .ok_or_else(bad)?
            .record;
        let descriptor = Grant::decode_body(&record.body, self.trust.network)?;
        let snapshots = plane.policy.snapshot();
        let mut selected = BTreeMap::new();
        let mut pending = vec![
            descriptor.guest_epoch,
            descriptor.capabilities[index].policy_head,
        ];
        while let Some(id) = pending.pop() {
            if selected.contains_key(&id) {
                continue;
            }
            if selected.len() >= MAX_POLICIES {
                return Err(Error::Invalid("GUEST_PROOF_RESOURCE_LIMIT"));
            }
            let row = snapshots
                .iter()
                .find(|r| r.record.id().is_ok_and(|v| v == id))
                .ok_or_else(bad)?;
            pending.extend(Event::decode_body(&row.record.body)?.parents);
            selected.insert(id, row);
        }
        let mut needed = BTreeSet::from([
            node_id(&record.origin),
            descriptor.capabilities[index].member,
        ]);
        needed.extend(selected.values().map(|r| node_id(&r.record.origin)));
        if needed.len() > MAX_TICKETS {
            return Err(Error::Invalid("GUEST_PROOF_RESOURCE_LIMIT"));
        }
        let tickets = needed
            .into_iter()
            .map(|id| {
                members
                    .ticket(&id)
                    .ok_or_else(bad)?
                    .encode()
                    .map(|b| json!(hex(&b)))
            })
            .collect::<Result<Vec<_>>>()?;
        let rows=selected.values().map(|r|Ok(json!({"record":hex(&r.record.encode()?),"ticket":hex(&r.ticket.encode()?),"expired":r.expired,"historical":r.historical}))).collect::<Result<Vec<Value>>>()?;
        let bundle = json!({"format":"m6-guest-bundle-v1","network":hex(&self.trust.network),"grant":hex(&record.encode()?),"cap_index":index,"tickets":tickets,"policies":rows});
        if bundle.to_string().len() > 64 * 1024 {
            return Err(Error::Invalid("GUEST_PROOF_RESOURCE_LIMIT"));
        }
        Ok(bundle)
    }
}
