//! Minimal public Guest proof closure; never ordinary Guest membership or a directory dump.
use super::super::runtime::decode;
use super::*;
use crate::management_rpc::{GuestBundle, GuestBundleAddresses, GuestBundlePolicy};
use bee_core::RpcFailure;
use bee_core::membership::TICKET_LEN;
use bee_core::service::{
    channel::{GuestVerifier, VerifiedGuestContext},
    grant::{Consent, Grant},
    guest::State as Guests,
};
use bee_local_config::toml_config::ConfigValue;
use bee_wire::control::SERVICE_OBJECT_MAX;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, Ipv6Addr},
};
const MAX_POLICIES: usize = 64;
const MAX_TICKETS: usize = 32;
const BUNDLE_FORMAT: &str = "bee-guest-bundle-v1";

#[path = "refresh.rs"]
pub(super) mod refresh;

fn bad() -> Error {
    Error::Invalid("BAD_GUEST_BUNDLE")
}
fn keys(value: &ConfigValue, allowed: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or_else(bad)?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(bad());
    }
    Ok(())
}
fn text<'a>(value: &'a ConfigValue, key: &str) -> Result<&'a str> {
    value.get(key).and_then(ConfigValue::as_str).ok_or_else(bad)
}
fn number(value: &ConfigValue, key: &str) -> Result<u64> {
    value.get(key).and_then(ConfigValue::as_u64).ok_or_else(bad)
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
    bee_core::encoding::decode_vec(value.as_bytes()).ok_or_else(bad)
}
fn list<'a>(value: &'a ConfigValue, key: &str, max: usize) -> Result<&'a [ConfigValue]> {
    let v = value
        .get(key)
        .and_then(ConfigValue::as_array)
        .ok_or_else(bad)?;
    if v.is_empty() || v.len() > max {
        return Err(bad());
    }
    Ok(v)
}
/// One exact optional address-selection hint; the same unicast/ULA rule a bound context enforces.
fn addresses(value: &ConfigValue) -> Result<(Ipv4Addr, Ipv6Addr)> {
    keys(value, &["ipv4", "ipv6"])?;
    let ipv4: Ipv4Addr = text(value, "ipv4")?.parse().map_err(|_| bad())?;
    let ipv6: Ipv6Addr = text(value, "ipv6")?.parse().map_err(|_| bad())?;
    if ipv4.is_unspecified()
        || ipv4.is_broadcast()
        || ipv4.is_multicast()
        || ipv4.is_loopback()
        || ipv4.is_link_local()
        || ipv6.octets()[0] != 0xfd
        || ipv6.is_unspecified()
        || ipv6.is_loopback()
        || ipv6.is_multicast()
    {
        return Err(bad());
    }
    Ok((ipv4, ipv6))
}
/// The protected bootstrap pins identity and scope even after its authorization expires.
/// This never makes the returned Grant current; only `Proof::read` can do that.
pub(super) fn descriptor(
    value: &ConfigValue,
    network: bee_core::NetworkId,
    guest: [u8; 32],
) -> Result<(Record, Grant, usize)> {
    if text(value, "format")? != BUNDLE_FORMAT || decode::<6>(text(value, "network")?)? != network {
        return Err(bad());
    }
    let grant = Record::decode(&bytes(text(value, "grant")?, SERVICE_OBJECT_MAX)?)?;
    let descriptor = Grant::decode_body(&grant.body, network)?;
    let index = usize::try_from(number(value, "cap_index")?).map_err(|_| bad())?;
    if grant.claims.network != network
        || grant.claims.kind != Kind::GuestGrant
        || descriptor.guest_public != guest
        || index >= descriptor.capabilities.len()
    {
        return Err(bad());
    }
    Ok((grant, descriptor, index))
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
    /// Optional per-cap address hint from this Bundle; never an eligibility source.
    addresses: Option<(Ipv4Addr, Ipv6Addr)>,
}
impl Proof {
    /// Network and roots MUST come from protected operator pins, not from this imported bundle.
    pub fn read(
        value: &ConfigValue,
        network: bee_core::NetworkId,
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
                "guest_addresses",
            ],
        )?;
        let addresses = value.get("guest_addresses").map(addresses).transpose()?;
        let (grant, descriptor, index) = descriptor(value, network, guest)?;
        let mut members = Members::new(network, roots)?;
        let mut ids = BTreeSet::new();
        for value in list(value, "tickets", MAX_TICKETS)? {
            let ticket = Ticket::decode(&bytes(value.as_str().ok_or_else(bad)?, TICKET_LEN)?)?;
            if !ids.insert(node_id(&ticket.claims.subject)) {
                return Err(bad());
            }
            members.apply(ticket, wall, now)?;
        }
        let mut rows = Vec::new();
        let mut policy_ids = BTreeSet::new();
        for value in list(value, "policies", MAX_POLICIES)? {
            keys(value, &["record", "ticket", "expired", "historical"])?;
            let record = Record::decode(&bytes(text(value, "record")?, SERVICE_OBJECT_MAX)?)?;
            if record.claims.kind != Kind::Policy || !policy_ids.insert(record.id()?) {
                return Err(bad());
            }
            rows.push(policy::Snapshot {
                record,
                ticket: Ticket::decode(&bytes(text(value, "ticket")?, TICKET_LEN)?)?,
                expired: value
                    .get("expired")
                    .and_then(ConfigValue::as_bool)
                    .ok_or_else(bad)?,
                historical: value
                    .get("historical")
                    .and_then(ConfigValue::as_bool)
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
            return Err(Error::Guest(
                bee_core::GuestError::UnrelatedPolicyDisclosure,
            ));
        }
        let mut used = BTreeSet::from([
            node_id(&grant.origin),
            descriptor.capabilities[index].member,
        ]);
        used.extend(rows.iter().map(|r| node_id(&r.record.origin)));
        if used != ids {
            return Err(Error::Guest(
                bee_core::GuestError::UnrelatedMemberDisclosure,
            ));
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
            addresses,
        })
    }
    pub fn context(&mut self, wall: u64, now: u64) -> Result<VerifiedGuestContext> {
        let mut context = GuestVerifier::new(&mut self.guests, &self.members, &mut self.policy)
            .authorize(self.grant.id()?, self.index, self.local, wall, now)?;
        // Only after this context was authorized: the hint selects addresses, it never grants.
        if let Some((ipv4, ipv6)) = self.addresses {
            context.set_remote_guest_addresses(ipv4, ipv6)?;
        }
        Ok(context)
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
    pub fn admission(&self) -> Result<bee_wire::guest::Admission> {
        Ok(bee_wire::guest::Admission {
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
    ) -> Result<GuestBundle> {
        self.guest_capability(grant, index, wall, now)?;
        // Before the immutable plane borrow: a managed Member persists its own ACTIVE pair here.
        let addresses = self.guest_address_pair(grant, index, wall, now)?;
        self.export_guest_bundle_record(grant, index, addresses)
    }

    pub(in crate::service) fn guest_bundle_descriptor(&self, grant: [u8; 32]) -> Result<Grant> {
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        self.service_store_healthy()?;
        if plane.guests.unavailable() || plane.policy.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        plane
            .guests
            .grant_record(grant)
            .map(|(_, descriptor)| descriptor)
    }

    pub(in crate::service) fn guest_bundle_read(
        &self,
        grant: [u8; 32],
        index: usize,
        wall: u64,
        now: u64,
        include_addresses: bool,
    ) -> Result<GuestBundle> {
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        self.service_store_healthy()?;
        self.check_member_lease(self.id(), now, false)?;
        if plane.guests.unavailable() || plane.policy.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        let members = &self.enrollment.as_ref().ok_or_else(bad)?.members;
        plane
            .guests
            .capability_read(grant, index, members, &plane.policy, wall, now)?;
        let addresses = if include_addresses {
            self.published_guest_address_pair(grant, index, wall)?
        } else {
            None
        };
        self.export_guest_bundle_record(grant, index, addresses)
    }

    fn export_guest_bundle_record(
        &self,
        grant: [u8; 32],
        index: usize,
        addresses: Option<(Ipv4Addr, Ipv6Addr)>,
    ) -> Result<GuestBundle> {
        let plane = self.service_plane.as_ref().ok_or_else(bad)?;
        let members = &self.enrollment.as_ref().ok_or_else(bad)?.members;
        let (record, descriptor) = plane.guests.grant_record(grant)?;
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
                return Err(Error::Rpc(RpcFailure::GuestProofResourceLimit));
            }
            let row = plane.policy.proof_row(&id).ok_or_else(bad)?;
            pending.extend(Event::decode_body(&row.record.body)?.parents);
            selected.insert(id, row);
        }
        let mut needed = BTreeSet::from([
            node_id(&record.origin),
            descriptor.capabilities[index].member,
        ]);
        needed.extend(selected.values().map(|r| node_id(&r.record.origin)));
        if needed.len() > MAX_TICKETS {
            return Err(Error::Rpc(RpcFailure::GuestProofResourceLimit));
        }
        let tickets = needed
            .into_iter()
            .map(|id| members.ticket(&id).ok_or_else(bad)?.encode())
            .collect::<Result<Vec<_>>>()?;
        let policies = selected
            .values()
            .map(|row| {
                Ok(GuestBundlePolicy {
                    record: row.record.encode()?,
                    ticket: row.ticket.encode()?,
                    expired: row.expired,
                    historical: row.historical,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let bundle = GuestBundle {
            format: BUNDLE_FORMAT.to_owned(),
            network: self.trust.network,
            grant: record.encode()?,
            cap_index: index,
            tickets,
            policies,
            guest_addresses: addresses.map(|(ipv4, ipv6)| GuestBundleAddresses { ipv4, ipv6 }),
        };
        if serde_json::to_vec(&bundle).map_err(|_| bad())?.len()
            > bee_wire::guest::refresh::MAX_BUNDLE
        {
            return Err(Error::Rpc(RpcFailure::GuestProofResourceLimit));
        }
        Ok(bundle)
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;
    mod serde_json {
        pub use crate::__bee_config_json as json;
    }
    use self::serde_json::json;

    #[test]
    fn address_hints_are_strict_and_never_expand_bundle_keys() {
        assert!(addresses(&json!({"ipv4":"10.90.0.1","ipv6":"fd90::1"})).is_ok());
        for value in [
            json!({"ipv4":"127.0.0.1","ipv6":"fd90::1"}),
            json!({"ipv4":"10.90.0.1","ipv6":"2001:db8::1"}),
            json!({"ipv4":"10.90.0.1"}),
            json!({"ipv4":"10.90.0.1","ipv6":"fd90::1","root":"untrusted"}),
            json!(null),
        ] {
            assert!(addresses(&value).is_err());
        }
    }
}
