//! Mapping ownership facts and private prepared transport; metadata is not I/O authority.
mod transport;
use super::member::MemberFence;
use portmapper::controlled::{
    NatPmpRequestView, NatPmpResponseView, PcpRequestView, PcpResponseView, Purpose,
};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
pub(crate) use transport::{Factory, MappingFence};

const CAPACITY: usize = 32;
const MAX_LEASE: u32 = 7200;
/// IGD `NewPortMappingDescription` is at most 64 bytes; a longer one cannot be proven later.
const MAX_DESCRIPTION: usize = 64;

/// One authorized UPnP exchange. A search only discovers; the IGD action that actually maps a port
/// carries the tuple, so the same record model can own it and match it on cleanup.
///
/// Deletion never opens a record: it is gated by `Policy::upnp_cleanable` and a fresh proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpnpRequestView {
    Search,
    Map {
        internal_port: u16,
        /// External port the Add request names; absent for `AddAnyPortMapping`.
        requested: Option<u16>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    Pcp(PcpRequestView),
    Pmp(NatPmpRequestView),
    Upnp(UpnpRequestView),
}

/// Host ownership window for one UPnP attempt, counted from the earliest possible send.
const UPNP_LEASE_SECS: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Token {
    epoch: u64,
    binding: u64,
    socket: u64,
    operation: u64,
}

#[derive(Clone, Debug)]
struct Record {
    token: Token,
    request: Request,
    sent_at: Option<Instant>,
    wire: Option<Vec<u8>>,
    superseded: bool,
    publication_withdrawn: bool,
    external: Option<u16>,
    expires: Instant,
}

struct Policy {
    mesh_ip: Ipv4Addr,
    mesh_port: u16,
    fence: Option<MemberFence>,
    binding: Option<u64>,
    live: bool,
    epoch: u64,
    last_operation: Option<u64>,
    terminal: bool,
    records: Vec<Record>,
}

impl Policy {
    fn new(mesh_ip: Ipv4Addr, mesh_port: u16) -> Self {
        Self {
            mesh_ip,
            mesh_port,
            fence: None,
            binding: None,
            live: false,
            epoch: 0,
            last_operation: None,
            terminal: mesh_port == 0,
            records: Vec::new(),
        }
    }

    fn invalidate(&mut self) -> bool {
        match self.epoch.checked_add(1).filter(|n| *n != u64::MAX) {
            Some(next) => {
                self.epoch = next;
                true
            }
            None => {
                self.terminal = true;
                false
            }
        }
    }

    fn revoke(&mut self) {
        self.live = false;
        self.invalidate();
    }

    fn poison(&mut self) {
        self.terminal = true;
        self.live = false;
    }

    fn refresh(&mut self, next: MemberFence, binding: u64, valid: bool, now: Instant) -> bool {
        if self.terminal {
            return false;
        }
        if binding == u64::MAX {
            self.poison();
            return false;
        }
        if self.binding.is_some_and(|high| binding < high) {
            self.revoke();
            return false;
        }
        let binding_changed = self.binding != Some(binding);
        self.binding = Some(binding);
        if !valid || !next.current_at(now) {
            self.revoke();
            return false;
        }
        let merged = match self.fence {
            Some(old) => match old.merge(next, now) {
                Ok(merged) => {
                    let extends = merged.deadline > old.deadline
                        || match (old.management_deadline, merged.management_deadline) {
                            (Some(a), Some(b)) => b > a,
                            (Some(_), None) => true,
                            _ => false,
                        };
                    if (!self.live || !old.current_at(now) || extends || binding_changed)
                        && !self.invalidate()
                    {
                        return false;
                    }
                    merged
                }
                Err(_) => {
                    self.revoke();
                    return false;
                }
            },
            None => {
                if !self.invalidate() {
                    return false;
                }
                next
            }
        };
        self.fence = Some(merged);
        if !merged.current_at(now) {
            self.revoke();
            return false;
        }
        self.live = true;
        true
    }

    fn current(&self, token: Token, binding: Option<(u64, bool)>, now: Instant) -> bool {
        !self.terminal
            && self.live
            && token.epoch == self.epoch
            && self.binding == Some(token.binding)
            && binding == Some((token.binding, true))
            && self.fence.is_some_and(|f| f.current_at(now))
    }

    fn prune(&mut self, now: Instant) {
        self.records.retain(|r| now < r.expires);
    }

    fn begin(
        &mut self,
        socket: u64,
        operation: u64,
        request: Request,
        binding: Option<(u64, bool)>,
        now: Instant,
    ) -> Option<Token> {
        let token = Token {
            epoch: self.epoch,
            binding: self.binding?,
            socket,
            operation,
        };
        if !self.current(token, binding, now) {
            return None;
        }
        let lease = match request {
            Request::Pcp(PcpRequestView::Map {
                client_ip,
                internal_port,
                lifetime,
                ..
            }) if client_ip == self.mesh_ip && internal_port == self.mesh_port => lifetime,
            Request::Pmp(NatPmpRequestView::Map {
                internal_port,
                lifetime,
                ..
            }) if internal_port == self.mesh_port => lifetime,
            // UPnP opens its own record through `upnp_begin`: its granted port is only known
            // after a scan proves the gateway entry, so it cannot share this reservation shape.
            _ => return None,
        };
        if !(1..=MAX_LEASE).contains(&lease) {
            return None;
        }
        self.prune(now);
        if self.records.len() >= CAPACITY
            // One datagram socket opens at most one record, and HTTP scopes come from the same
            // allocator, so a shared number is always a contradiction, whatever its state.
            || self.records.iter().any(|r| r.token.socket == socket)
            || self.last_operation.is_some_and(|last| operation <= last)
            || operation == u64::MAX
        {
            return None;
        }
        let expires = now.checked_add(Duration::from_secs(u64::from(lease)))?;
        self.last_operation = Some(operation);
        self.records.push(Record {
            token,
            request,
            sent_at: None,
            wire: None,
            superseded: false,
            publication_withdrawn: false,
            // A reservation owns no port: PCP/NAT-PMP learn theirs from the reply and UPnP only
            // after a scan proves the entry the gateway created.
            external: None,
            expires,
        });
        Some(token)
    }

    // Reserve a checked MAP exchange and retain the actual request bytes for retry matching.
    fn begin_exchange(
        &mut self,
        socket: u64,
        operation: u64,
        request: Request,
        wire: &[u8],
        binding: Option<(u64, bool)>,
        now: Instant,
    ) -> Option<Token> {
        let checked = match request {
            Request::Pcp(_) => Request::Pcp(portmapper::controlled::pcp_request(wire).ok()?),
            Request::Pmp(_) => Request::Pmp(portmapper::controlled::nat_pmp_request(wire).ok()?),
            // HTTP has no wire exchange to match; UPnP records are opened by the request itself.
            Request::Upnp(_) => return None,
        };
        if checked != request {
            return None;
        }
        let token = self.begin(socket, operation, request, binding, now)?;
        self.records.last_mut()?.wire = Some(wire.to_vec());
        Some(token)
    }

    // Records an observed complete retry without moving the first-send lease ceiling.
    fn retry_sent(
        &mut self,
        token: Token,
        socket: u64,
        wire: &[u8],
        binding: Option<(u64, bool)>,
        now: Instant,
    ) -> bool {
        let Some(index) = self.records.iter().position(|r| r.token == token) else {
            self.poison();
            return false;
        };
        let record = &self.records[index];
        if socket != token.socket || record.wire.as_deref() != Some(wire) {
            // An observed send with an unproven request identity cannot preserve any owner.
            self.poison();
            return false;
        }
        let request = record.request;
        let valid = self.current(token, binding, now)
            && record.sent_at.is_some_and(|sent| now >= sent)
            && record.external.is_none()
            && !record.superseded
            && now < record.expires;
        for (other, record) in self.records.iter_mut().enumerate() {
            if other != index && same_mapping(record.request, request) {
                record.superseded = true;
            }
        }
        self.records[index].superseded |= !valid;
        valid
    }

    // Records an observed complete send; the result only says whether it can be confirmed.
    fn full_sent(&mut self, token: Token, binding: Option<(u64, bool)>, now: Instant) -> bool {
        let Some(index) = self.records.iter().position(|r| r.token == token) else {
            // Without the request key, no existing cleanup right can be proven safe.
            self.poison();
            return false;
        };
        let record = self.records[index].clone();
        let confirmable = self.current(token, binding, now)
            && record.sent_at.is_none()
            && !record.superseded
            && now < record.expires;
        let request = record.request;
        let lease = match request {
            Request::Pcp(PcpRequestView::Map { lifetime, .. })
            | Request::Pmp(NatPmpRequestView::Map { lifetime, .. }) => lifetime,
            _ => {
                self.poison();
                return false;
            }
        };
        for (other_index, record) in self.records.iter_mut().enumerate() {
            if other_index != index && same_mapping(record.request, request) {
                record.superseded = true;
            }
        }
        // A repeated observation lacks a distinct dispatch identity, so it cannot confirm.
        self.records[index].superseded |= !confirmable;
        self.records[index].sent_at = Some(now);
        let Some(expires) = now.checked_add(Duration::from_secs(u64::from(lease))) else {
            self.poison();
            return false;
        };
        self.records[index].expires = expires;
        confirmable
    }

    fn failed_before_send(&mut self, token: Token) {
        self.records
            .retain(|r| r.token != token || r.sent_at.is_some());
    }

    // UPnP owns one attempt per host-minted scope. `scope` is a correlation label, not authority:
    // every transition re-checks the live policy and the record itself.

    /// Opens the reserved record of one attempt; the granted port is unknown until a scan proves
    /// the gateway entry.
    ///
    /// `token` carries the host-minted scope with its epoch, binding and the Add's operation, and
    /// `request` carries the tuple the Add body named. Neither is authority: the live policy and
    /// the observed binding are re-checked here.
    fn upnp_begin(
        &mut self,
        token: Token,
        request: UpnpRequestView,
        description: &str,
        binding: Option<(u64, bool)>,
        now: Instant,
    ) -> bool {
        let UpnpRequestView::Map {
            internal_port,
            requested,
        } = request
        else {
            return false;
        };
        if token.socket == 0
            || token.socket == u64::MAX
            || token.operation == u64::MAX
            || description.is_empty()
            || description.len() > MAX_DESCRIPTION
            || internal_port != self.mesh_port
            || requested == Some(0)
            || !self.current(token, binding, now)
            || self
                .records
                .iter()
                .any(|record| record.token.socket == token.socket)
            || self
                .last_operation
                .is_some_and(|last| token.operation <= last)
        {
            return false;
        }
        self.prune(now);
        if self.records.len() >= CAPACITY {
            return false;
        }
        let Some(expires) = now.checked_add(Duration::from_secs(u64::from(UPNP_LEASE_SECS))) else {
            self.poison();
            return false;
        };
        self.last_operation = Some(token.operation);
        self.records.push(Record {
            token,
            request: Request::Upnp(request),
            sent_at: None,
            wire: None,
            superseded: false,
            publication_withdrawn: false,
            external: None,
            expires,
        });
        true
    }

    /// Marks the earliest possible send; the window starts here and is never moved forward.
    fn upnp_sent(&mut self, scope: u64, now: Instant) -> bool {
        let Some(index) = self.records.iter().position(|record| {
            matches!(record.request, Request::Upnp(_)) && record.token.socket == scope
        }) else {
            return false;
        };
        if self.records[index].sent_at.is_some() {
            // A repeated observation cannot extend the first send's window.
            return true;
        }
        let Some(expires) = now.checked_add(Duration::from_secs(u64::from(UPNP_LEASE_SECS))) else {
            self.poison();
            return false;
        };
        self.records[index].sent_at = Some(now);
        self.records[index].expires = expires;
        true
    }

    /// A parsed SOAP refusal releases the pending UPnP record so this scope may retry another shape.
    fn upnp_refuse(&mut self, scope: u64) -> bool {
        let before = self.records.len();
        self.records.retain(|record| {
            !(matches!(record.request, Request::Upnp(_))
                && record.token.socket == scope
                && record.external.is_none())
        });
        self.records.len() != before
    }

    /// Records the port a post-Add scan proved. The expiry still starts at the first send.
    fn upnp_grant(&mut self, scope: u64, external: u16, now: Instant) -> bool {
        if external == 0 || self.terminal || !self.live {
            return false;
        }
        let Some(index) = self.records.iter().position(|record| {
            matches!(record.request, Request::Upnp(_)) && record.token.socket == scope
        }) else {
            return false;
        };
        let record = &self.records[index];
        if record.token.epoch != self.epoch
            || self.binding != Some(record.token.binding)
            || record.sent_at.is_none()
            || record.external.is_some()
            || record.superseded
            || now >= record.expires
        {
            return false;
        }
        let Request::Upnp(UpnpRequestView::Map { internal_port, .. }) = record.request else {
            return false;
        };
        self.records[index].external = Some(external);
        // A renewal on the same tuple retires the older owner, which may then never delete it.
        for (other, record) in self.records.iter_mut().enumerate() {
            if other != index
                && matches!(record.request, Request::Upnp(UpnpRequestView::Map { internal_port: port, .. }) if port == internal_port)
            {
                record.superseded = true;
            }
        }
        true
    }

    /// A post-connect failure keeps a bounded `Attempted` record; a pre-connect one is removed.
    fn upnp_abandon(&mut self, scope: u64, now: Instant) {
        self.records.retain(|record| {
            !(matches!(record.request, Request::Upnp(_))
                && record.token.socket == scope
                && record.external.is_none()
                && !(record.sent_at.is_some() && now < record.expires))
        });
    }

    /// The record may be deleted only while it is the live, unsuperseded UPnP owner of `external`.
    fn upnp_cleanable(&self, scope: u64, external: u16, now: Instant) -> bool {
        !self.terminal
            && external != 0
            && self.records.iter().any(|record| {
                matches!(record.request, Request::Upnp(_))
                    && record.token.socket == scope
                    && record.external == Some(external)
                    && !record.superseded
                    && now < record.expires
            })
    }

    /// Removes the owned UPnP record after a 200, or after the `714` race-defence reply.
    fn upnp_deleted(&mut self, scope: u64) -> bool {
        let before = self.records.len();
        self.records.retain(|record| {
            !(matches!(record.request, Request::Upnp(_)) && record.token.socket == scope)
        });
        self.records.len() != before
    }

    /// A post-connect attempt without a grant blocks a new scope on the same tuple, but only
    /// inside its own epoch and binding: re-authorization must not inherit an old `Unknown`.
    fn upnp_isolated(&self, now: Instant) -> bool {
        let Some(binding) = self.binding else {
            return false;
        };
        self.live
            && !self.terminal
            && self.records.iter().any(|record| {
                record.token.epoch == self.epoch
                    && record.token.binding == binding
                    && record.sent_at.is_some()
                    && record.external.is_none()
                    && !record.superseded
                    && now < record.expires
                    && matches!(record.request, Request::Upnp(UpnpRequestView::Map { internal_port, .. }) if internal_port == self.mesh_port)
            })
    }

    fn confirm(
        &mut self,
        token: Token,
        response: Response,
        binding: Option<(u64, bool)>,
        now: Instant,
    ) -> bool {
        if !self.current(token, binding, now) {
            return false;
        }
        let Some(record) = self.records.iter_mut().find(|r| {
            r.token == token
                && r.sent_at.is_some()
                && !r.superseded
                && r.external.is_none()
                && now < r.expires
        }) else {
            return false;
        };
        let (port, lifetime, requested) = match (record.request, response) {
            (
                Request::Pcp(PcpRequestView::Map {
                    nonce,
                    internal_port,
                    lifetime,
                    ..
                }),
                Response::Pcp(PcpResponseView::Map {
                    nonce: got,
                    internal_port: port,
                    external_port,
                    external_ip,
                    lifetime: granted,
                    ..
                }),
            ) if nonce == got && internal_port == port && !external_ip.is_unspecified() => {
                (external_port, granted, lifetime)
            }
            (
                Request::Pmp(NatPmpRequestView::Map {
                    internal_port,
                    lifetime,
                    ..
                }),
                Response::Pmp(NatPmpResponseView::Map {
                    internal_port: port,
                    external_port,
                    lifetime: granted,
                    ..
                }),
            ) if internal_port == port => (external_port, granted, lifetime),
            _ => return false,
        };
        if port == 0 || lifetime == 0 || lifetime > requested {
            return false;
        }
        let Some(expires) = record
            .sent_at
            .and_then(|sent| sent.checked_add(Duration::from_secs(u64::from(lifetime))))
        else {
            return false;
        };
        if now >= expires {
            return false;
        }
        record.expires = record.expires.min(expires);
        record.external = Some(port);
        true
    }

    // Cleanup remains possible after member withdrawal, but never treats Purpose as ownership.
    #[cfg(test)]
    fn cleanup(&mut self, purpose: Purpose, request: Request, now: Instant) -> bool {
        self.cleanup_with_scope(purpose, request, now, None)
    }

    fn cleanup_with_scope(
        &mut self,
        purpose: Purpose,
        request: Request,
        now: Instant,
        scope: Option<u64>,
    ) -> bool {
        if self.terminal {
            return false;
        }
        self.prune(now);
        let Purpose::Cleanup {
            internal_port,
            external_port,
            nonce,
        } = purpose
        else {
            return false;
        };
        if internal_port != self.mesh_port || external_port == 0 {
            return false;
        }
        self.records.iter().any(|record| {
            if scope.is_some_and(|scope| scope != record.token.socket)
                || record.superseded
                || record.external != Some(external_port)
            {
                return false;
            }
            match (record.request, request) {
                (
                    Request::Pcp(PcpRequestView::Map { nonce: owned, .. }),
                    Request::Pcp(PcpRequestView::Map {
                        client_ip,
                        nonce: wire,
                        internal_port: port,
                        suggested_external_port,
                        suggested_external_ip,
                        lifetime,
                    }),
                ) => {
                    nonce == Some(owned)
                        && wire == owned
                        && client_ip == self.mesh_ip
                        && port == internal_port
                        && suggested_external_port == 0
                        && suggested_external_ip.is_unspecified()
                        && lifetime == 0
                }
                (
                    Request::Pmp(NatPmpRequestView::Map { .. }),
                    Request::Pmp(NatPmpRequestView::Map {
                        internal_port: port,
                        suggested_external_port,
                        lifetime,
                    }),
                ) => {
                    nonce.is_none()
                        && port == internal_port
                        && suggested_external_port == 0
                        && lifetime == 0
                }
                // UPnP deletion is decided by `upnp_cleanable` plus a fresh same-scope proof, not
                // by a `Purpose` tuple: see `Policy::upnp_cleanable`.
                _ => false,
            }
        })
    }
}

fn same_mapping(a: Request, b: Request) -> bool {
    // Neither wire protocol proves that this gateway keeps independent UDP mapping tables.
    let port = |request| match request {
        Request::Pcp(PcpRequestView::Map { internal_port, .. })
        | Request::Pmp(NatPmpRequestView::Map { internal_port, .. })
        | Request::Upnp(UpnpRequestView::Map { internal_port, .. }) => Some(internal_port),
        _ => None,
    };
    port(a).zip(port(b)).is_some_and(|(a, b)| a == b)
}

#[derive(Clone, Copy)]
enum Response {
    Pcp(PcpResponseView),
    Pmp(NatPmpResponseView),
}

#[cfg(test)]
mod tests {
    use super::*;
    use portmapper::controlled::{nat_pmp_request, nat_pmp_response, pcp_request, pcp_response};

    #[test]
    fn competing_map_protocols_retire_the_same_mesh_tuple() {
        // Conservative metadata contract, not evidence of a particular router's shared table.
        let now = Instant::now();
        let mut retained = Vec::new();
        for (case, (old, ack, new)) in [
            (pmp(120, 4242), pmp_ack(4242, 60), pcp(120, 7)),
            (pcp(120, 7), pcp_ack(7), pmp(120, 4242)),
        ]
        .into_iter()
        .enumerate()
        {
            let mut policy = setup(now);
            let binding = Some((1, true));
            let first = policy.begin(1, 1, old, binding, now).unwrap();
            assert!(policy.full_sent(first, binding, now));
            assert!(policy.confirm(first, ack, binding, now));
            let second = policy.begin(2, 2, new, binding, now).unwrap();
            assert!(policy.full_sent(second, binding, now));
            if !policy
                .records
                .iter()
                .find(|record| record.token == first)
                .unwrap()
                .superseded
            {
                retained.push(case);
            }
        }
        assert!(
            retained.is_empty(),
            "competing protocol retained old owner: {retained:?}"
        );
    }

    fn fence(now: Instant) -> MemberFence {
        MemberFence {
            revision: 1,
            deadline: now + Duration::from_secs(10),
            management_head: (1, bee_core::management::CommitId::from_bytes([1; 32])),
            management_deadline: Some(now + Duration::from_secs(10)),
            wall: 100,
            sampled: now,
        }
    }
    fn setup(now: Instant) -> Policy {
        let mut policy = Policy::new(Ipv4Addr::new(11, 0, 0, 1), 47817);
        assert!(policy.refresh(fence(now), 1, true, now));
        policy
    }
    // One UPnP attempt's private label: the scope, its epoch, the observed binding and the Add's
    // operation, exactly the token the record keeps.
    fn upnp_token(p: &Policy, scope: u64, operation: u64) -> Token {
        Token {
            epoch: p.epoch,
            binding: 1,
            socket: scope,
            operation,
        }
    }
    // One UPnP attempt on the mesh tuple, through the same binding every other case uses.
    fn upnp_begin(
        p: &mut Policy,
        scope: u64,
        operation: u64,
        requested: Option<u16>,
        now: Instant,
    ) -> bool {
        let token = upnp_token(p, scope, operation);
        p.upnp_begin(
            token,
            UpnpRequestView::Map {
                internal_port: 47817,
                requested,
            },
            "pm-0123456789abcdef",
            Some((1, true)),
            now,
        )
    }

    #[test]
    fn upnp_attempt_owns_only_the_tuple_a_post_add_scan_proved() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, Some(49_152), now));
        // Reserved: the requested port is not owned and cannot be deleted.
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(p.upnp_sent(7, now));
        // Attempted: still nothing, until a scan proves the gateway entry.
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(p.upnp_grant(7, 49_152, now));
        assert!(p.upnp_cleanable(7, 49_152, now));
        assert!(!p.upnp_cleanable(7, 49_153, now));
        assert!(!p.upnp_cleanable(8, 49_152, now));
        assert!(p.upnp_deleted(7));
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(!p.upnp_deleted(7));
    }

    #[test]
    fn upnp_unknown_is_bounded_isolated_and_never_published() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, None, now));
        assert!(p.upnp_sent(7, now));
        // A lost response or a cancelled future stays Attempted for one bounded window.
        p.upnp_abandon(7, now);
        assert!(p.upnp_isolated(now));
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(!p.upnp_isolated(now + Duration::from_secs(60)));
        // One record per scope, and a second attempt cannot reuse the label.
        assert!(!upnp_begin(&mut p, 7, 2, None, now));
        // Re-authorization advances the epoch, so an old Unknown never blocks the new one.
        p.revoke();
        assert!(!p.upnp_isolated(now));
        assert!(p.refresh(fence(now), 1, true, now));
        assert!(!p.upnp_isolated(now));
        assert!(upnp_begin(&mut p, 8, 2, None, now));
    }

    #[test]
    fn upnp_pre_connect_failure_leaves_no_owner_and_never_isolates() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, Some(49_152), now));
        p.upnp_abandon(7, now);
        assert!(!p.upnp_isolated(now));
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(upnp_begin(&mut p, 8, 2, Some(49_152), now));
    }

    #[test]
    fn upnp_grant_and_cancel_never_extend_the_first_send_window() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, Some(49_152), now));
        assert!(p.upnp_sent(7, now));
        let granted = now + Duration::from_secs(50);
        assert!(p.upnp_grant(7, 49_152, granted));
        assert!(p.upnp_cleanable(7, 49_152, granted));
        assert!(!p.upnp_cleanable(7, 49_152, now + Duration::from_secs(60)));

        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, None, now));
        assert!(p.upnp_sent(7, now));
        // A repeated send observation cannot move the ceiling either.
        assert!(p.upnp_sent(7, now + Duration::from_secs(30)));
        assert!(p.upnp_grant(7, 49_152, now + Duration::from_secs(30)));
        assert!(!p.upnp_cleanable(7, 49_152, now + Duration::from_secs(60)));
    }

    #[test]
    fn upnp_refusal_releases_pending_and_a_renewal_retires_the_old_scope() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 7, 1, Some(49_152), now));
        assert!(p.upnp_sent(7, now));
        assert!(p.upnp_refuse(7));
        assert!(!p.upnp_isolated(now));
        // The same scope may retry after a parsed refusal.
        assert!(upnp_begin(&mut p, 7, 2, Some(49_152), now));
        assert!(p.upnp_sent(7, now));
        assert!(p.upnp_grant(7, 49_152, now));
        assert!(upnp_begin(&mut p, 8, 3, Some(49_152), now));
        assert!(p.upnp_sent(8, now));
        assert!(p.upnp_grant(8, 49_152, now));
        // The renewal owns the tuple, and the superseded scope can never delete it.
        assert!(!p.upnp_cleanable(7, 49_152, now));
        assert!(p.upnp_cleanable(8, 49_152, now));
    }

    #[test]
    fn upnp_record_requires_the_mesh_tuple_a_live_policy_and_a_current_binding() {
        let now = Instant::now();
        let mut p = setup(now);
        let description = "pm-0123456789abcdef";
        let binding = Some((1, true));
        let view = |internal_port: u16, requested: Option<u16>| UpnpRequestView::Map {
            internal_port,
            requested,
        };
        assert!(!p.upnp_begin(
            upnp_token(&p, 7, 1),
            view(47816, None),
            description,
            binding,
            now
        ));
        assert!(!p.upnp_begin(
            upnp_token(&p, 0, 1),
            view(47817, None),
            description,
            binding,
            now
        ));
        assert!(!p.upnp_begin(
            upnp_token(&p, u64::MAX, 1),
            view(47817, None),
            description,
            binding,
            now
        ));
        assert!(!p.upnp_begin(
            upnp_token(&p, 7, 1),
            view(47817, Some(0)),
            description,
            binding,
            now
        ));
        assert!(!p.upnp_begin(upnp_token(&p, 7, 1), view(47817, None), "", binding, now));
        assert!(!p.upnp_begin(
            upnp_token(&p, 7, 1),
            view(47817, None),
            &"x".repeat(65),
            binding,
            now
        ));
        // The token's binding, epoch and the observed binding must all be current, not inherited.
        let stale = Token {
            binding: 2,
            ..upnp_token(&p, 7, 1)
        };
        assert!(!p.upnp_begin(stale, view(47817, None), description, binding, now));
        let stale_epoch = Token {
            epoch: p.epoch.wrapping_sub(1),
            ..upnp_token(&p, 7, 1)
        };
        assert!(!p.upnp_begin(stale_epoch, view(47817, None), description, binding, now));
        assert!(!p.upnp_begin(
            upnp_token(&p, 7, 1),
            view(47817, None),
            description,
            Some((1, false)),
            now
        ));
        assert!(!p.upnp_begin(
            upnp_token(&p, 7, 1),
            view(47817, None),
            description,
            None,
            now
        ));
        assert!(upnp_begin(&mut p, 7, 1, None, now));
        assert!(!upnp_begin(&mut p, 7, 2, None, now));
        assert!(!upnp_begin(&mut p, 8, 1, None, now));
        assert!(upnp_begin(&mut p, 8, 2, Some(49_152), now));
        p.poison();
        assert!(!upnp_begin(&mut p, 9, 3, None, now));
    }

    #[test]
    fn a_shared_socket_number_never_holds_two_ownerships() {
        let now = Instant::now();
        let binding = Some((1, true));
        let mut p = setup(now);
        // A granted PCP record owns socket 1 for this Factory.
        let pcp_token = p.begin(1, 1, pcp(60, 7), binding, now).unwrap();
        assert!(p.full_sent(pcp_token, binding, now));
        assert!(p.confirm(pcp_token, pcp_ack(7), binding, now));
        // The UPnP attempt may not reuse the number, whatever the older record's state is.
        assert!(!upnp_begin(&mut p, 1, 2, Some(49_152), now));
        // Neither a UPnP delete nor a UPnP refusal removes a PCP owner on the same number.
        assert!(!p.upnp_deleted(1));
        assert!(!p.upnp_refuse(1));
        assert!(p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 7), now));
        // The other direction: a granted UPnP record blocks a new datagram socket number.
        let mut p = setup(now);
        assert!(upnp_begin(&mut p, 1, 1, Some(49_152), now));
        assert!(p.upnp_sent(1, now));
        assert!(p.upnp_grant(1, 49_152, now));
        assert!(p.begin(1, 2, pcp(60, 7), binding, now).is_none());
        assert!(p.begin(1, 3, pmp(60, 0), binding, now).is_none());
        assert!(p.upnp_cleanable(1, 49_152, now));
    }

    fn pmp(lifetime: u32, external: u16) -> Request {
        let mut bytes = [0u8; 12];
        bytes[1] = 1;
        bytes[4..6].copy_from_slice(&47817u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&external.to_be_bytes());
        bytes[8..12].copy_from_slice(&lifetime.to_be_bytes());
        Request::Pmp(nat_pmp_request(&bytes).unwrap())
    }
    fn pmp_ack(external: u16, lifetime: u32) -> Response {
        let mut bytes = [0u8; 16];
        bytes[1] = 129;
        bytes[8..10].copy_from_slice(&47817u16.to_be_bytes());
        bytes[10..12].copy_from_slice(&external.to_be_bytes());
        bytes[12..16].copy_from_slice(&lifetime.to_be_bytes());
        Response::Pmp(nat_pmp_response(&bytes).unwrap())
    }
    fn pcp(lifetime: u32, nonce: u8) -> Request {
        let mut bytes = [0u8; 60];
        bytes[0] = 2;
        bytes[1] = 1;
        bytes[4..8].copy_from_slice(&lifetime.to_be_bytes());
        bytes[18..20].copy_from_slice(&[255, 255]);
        bytes[20..24].copy_from_slice(&[11, 0, 0, 1]);
        bytes[24..36].fill(nonce);
        bytes[36] = 17;
        bytes[40..42].copy_from_slice(&47817u16.to_be_bytes());
        bytes[54..56].copy_from_slice(&[255, 255]);
        Request::Pcp(pcp_request(&bytes).unwrap())
    }
    fn pcp_ack(nonce: u8) -> Response {
        let mut bytes = [0u8; 60];
        bytes[0] = 2;
        bytes[1] = 129;
        bytes[4..8].copy_from_slice(&60u32.to_be_bytes());
        bytes[24..36].fill(nonce);
        bytes[36] = 17;
        bytes[40..42].copy_from_slice(&47817u16.to_be_bytes());
        bytes[42..44].copy_from_slice(&4242u16.to_be_bytes());
        bytes[54..56].copy_from_slice(&[255, 255]);
        bytes[56..60].copy_from_slice(&[203, 0, 113, 7]);
        Response::Pcp(pcp_response(&bytes).unwrap())
    }
    fn purpose(nonce: Option<[u8; 12]>, external_port: u16) -> Purpose {
        Purpose::Cleanup {
            internal_port: 47817,
            external_port,
            nonce,
        }
    }

    #[test]
    fn cleanup_scope_distinguishes_same_port_renewal_and_failed_send() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let old = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(old, binding, now));
        assert!(p.confirm(old, pmp_ack(4242, 60), binding, now));
        let cleanup = purpose(None, 4242);
        let unsent = p.begin(2, 2, pmp(60, 4242), binding, now).unwrap();
        p.failed_before_send(unsent);
        assert!(p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(1)));
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(2)));
        let new = p.begin(3, 3, pmp(60, 4242), binding, now).unwrap();
        assert!(p.full_sent(new, binding, now));
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(1)));
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(3)));
        assert!(p.confirm(new, pmp_ack(4242, 60), binding, now));
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(1)));
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(2)));
        assert!(p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(3)));
        p.revoke();
        assert!(!p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(1)));
        assert!(p.cleanup_with_scope(cleanup, pmp(0, 0), now, Some(3)));
    }

    #[test]
    fn cleanup_scope_distinguishes_same_nonce_and_expires_without_reviving_old_scope() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let old = p.begin(1, 1, pcp(60, 7), binding, now).unwrap();
        assert!(p.full_sent(old, binding, now));
        assert!(p.confirm(old, pcp_ack(7), binding, now));
        let cleanup = purpose(Some([7; 12]), 4242);
        let new = p.begin(2, 2, pcp(60, 7), binding, now).unwrap();
        assert!(p.full_sent(new, binding, now));
        assert!(!p.cleanup_with_scope(cleanup, pcp(0, 7), now, Some(1)));
        assert!(p.confirm(new, pcp_ack(7), binding, now));
        assert!(!p.cleanup_with_scope(cleanup, pcp(0, 7), now, Some(1)));
        assert!(p.cleanup_with_scope(cleanup, pcp(0, 7), now, Some(2)));
        let expired = now + Duration::from_secs(61);
        assert!(!p.cleanup_with_scope(cleanup, pcp(0, 7), expired, Some(1)));
        assert!(!p.cleanup_with_scope(cleanup, pcp(0, 7), expired, Some(2)));
    }

    #[test]
    fn pmp_ack_survives_address_failure_and_cleanup_is_only_attempted() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let token = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        assert!(!p.confirm(token, pmp_ack(4242, 60), binding, now));
        assert!(p.full_sent(token, binding, now));
        assert!(!p.confirm(token, pmp_ack(0, 60), binding, now));
        assert!(!p.confirm(token, pmp_ack(4242, 61), binding, now));
        assert!(!p.confirm(token, pcp_ack(7), binding, now));
        assert!(p.confirm(token, pmp_ack(4242, 60), binding, now));
        // No public address response arrives; the MAP acknowledgement is already owned.
        p.revoke();
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        assert!(!p.cleanup(purpose(None, 4243), pmp(0, 0), now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(1, 0), now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 4242), now));
        assert!(!p.cleanup(purpose(Some([1; 12]), 4242), pmp(0, 0), now));
    }

    #[test]
    fn pcp_wire_nonce_and_response_must_match() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        let token = p.begin(1, 1, pcp(60, 7), b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        assert!(!p.confirm(token, pcp_ack(8), b, now));
        assert!(!p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 7), now));
        assert!(p.confirm(token, pcp_ack(7), b, now));
        assert!(p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 7), now));
        assert!(!p.cleanup(purpose(Some([8; 12]), 4242), pcp(0, 7), now));
        assert!(!p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 8), now));
        assert!(!p.cleanup(purpose(Some([7; 12]), 4242), pcp(1, 7), now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now));
    }

    #[test]
    fn old_tokens_never_revive_after_renewal_or_binding_change() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        let token = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        let mut next = fence(now);
        next.deadline += Duration::from_secs(20);
        assert!(p.refresh(next, 1, true, now));
        assert!(p.current(token, b, now)); // Same ticket cannot extend the ceiling.
        next.revision = 2;
        assert!(p.refresh(next, 1, true, now));
        assert!(!p.confirm(token, pmp_ack(4242, 60), b, now));
        assert!(!p.current(token, b, now));
        let fresh = p.begin(2, 2, pmp(60, 0), b, now).unwrap();
        assert!(!p.current(fresh, None, now));
        assert!(!p.current(fresh, Some((2, true)), now));
        assert!(p.refresh(next, 2, true, now));
        assert!(!p.current(fresh, Some((2, true)), now));
        let later = now + Duration::from_secs(11);
        let old = p.begin(3, 3, pmp(60, 0), Some((2, true)), now).unwrap();
        let mut renewed = fence(later);
        renewed.revision = 3;
        renewed.management_head = (2, bee_core::management::CommitId::from_bytes([2; 32]));
        assert!(p.refresh(renewed, 2, true, later));
        assert!(!p.current(old, Some((2, true)), later));
    }

    #[test]
    fn policy_regression_revoke_preserves_same_revision_ceilings() {
        let now = Instant::now();
        let original = fence(now);
        let mut p = setup(now);
        p.revoke();
        let mut later = original;
        later.deadline += Duration::from_secs(20);
        later.management_deadline = later
            .management_deadline
            .map(|deadline| deadline + Duration::from_secs(20));
        assert!(p.refresh(later, 1, true, now));
        let restored = p.fence.unwrap();
        assert!(restored.deadline <= original.deadline);
        assert!(restored.management_deadline <= original.management_deadline);
    }

    #[test]
    fn policy_regression_max_binding_revision_is_terminal() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(!p.refresh(fence(now), u64::MAX, true, now));
        assert!(!p.refresh(fence(now), 2, true, now));
    }

    #[test]
    fn policy_regression_pmp_old_cleanup_rejected_after_new_send() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let old = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(old, binding, now));
        assert!(p.confirm(old, pmp_ack(4242, 60), binding, now));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        let new = p.begin(2, 2, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(new, binding, now));
        let old_allowed_while_pending = p.cleanup(purpose(None, 4242), pmp(0, 0), now);
        assert!(p.confirm(new, pmp_ack(4243, 60), binding, now));
        let old_allowed_after_confirm = p.cleanup(purpose(None, 4242), pmp(0, 0), now);
        let new_allowed = p.cleanup(purpose(None, 4243), pmp(0, 0), now);
        assert!(
            !old_allowed_while_pending,
            "old owner survived an unknown new MAP"
        );
        assert!(
            !old_allowed_after_confirm,
            "old owner survived the new MAP acknowledgement"
        );
        assert!(new_allowed);
    }

    #[test]
    fn policy_regression_cleanup_expires_with_granted_lease() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let token = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(token, binding, now));
        assert!(p.confirm(token, pmp_ack(4242, 1), binding, now));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(2)));
    }

    #[test]
    fn superseded_pending_ack_and_expiry_never_restore_old_owner() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        let old = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(old, b, now));
        let new = p.begin(2, 2, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(new, b, now));
        assert!(!p.confirm(old, pmp_ack(4242, 60), b, now));
        assert!(p.confirm(new, pmp_ack(4243, 1), b, now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        assert!(!p.cleanup(purpose(None, 4243), pmp(0, 0), now + Duration::from_secs(2)));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(2)));

        let mut p = setup(now);
        let old = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(old, b, now));
        assert!(p.confirm(old, pmp_ack(4242, 60), b, now));
        let new = p.begin(2, 2, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(new, b, now));
        assert!(p.confirm(new, pmp_ack(4243, 1), b, now));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(2)));
    }

    #[test]
    fn unsent_failure_preserves_owner_but_pcp_send_supersedes_it() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        let old = p.begin(1, 1, pcp(60, 7), b, now).unwrap();
        assert!(p.full_sent(old, b, now));
        assert!(p.confirm(old, pcp_ack(7), b, now));
        let unsent = p.begin(2, 2, pcp(60, 7), b, now).unwrap();
        p.failed_before_send(unsent);
        assert!(p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 7), now));
        let new = p.begin(3, 3, pcp(60, 7), b, now).unwrap();
        assert!(p.full_sent(new, b, now));
        assert!(!p.cleanup(purpose(Some([7; 12]), 4242), pcp(0, 7), now));
    }

    #[test]
    fn binding_high_water_survives_revoke_and_invalid_update() {
        let now = Instant::now();
        let mut p = setup(now);
        assert!(p.refresh(fence(now), 3, true, now));
        p.revoke();
        assert!(!p.refresh(fence(now), 2, true, now));
        assert!(!p.refresh(fence(now), 4, false, now));
        assert!(!p.refresh(fence(now), 3, true, now));
        assert!(p.refresh(fence(now), 4, true, now));
        assert!(!p.refresh(fence(now), u64::MAX, false, now));
        assert!(!p.refresh(fence(now), 4, true, now));
    }

    #[test]
    fn granted_deadline_is_measured_from_send_not_ack() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        let token = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        assert!(p.confirm(token, pmp_ack(4242, 3), b, now + Duration::from_secs(2)));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(2)));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(3)));
    }

    #[test]
    fn policy_regression_stale_full_send_invalidates_old_cleanup() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let old = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(old, binding, now));
        assert!(p.confirm(old, pmp_ack(4242, 60), binding, now));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        let next = p.begin(2, 2, pmp(60, 0), binding, now).unwrap();
        p.revoke();
        // This event models a complete send observed after revocation, not network I/O.
        let _ = p.full_sent(next, binding, now + Duration::from_millis(1));
        assert!(!p.cleanup(
            purpose(None, 4242),
            pmp(0, 0),
            now + Duration::from_millis(1)
        ));
    }

    #[test]
    fn policy_regression_reverse_full_send_invalidates_earlier_owner() {
        let now = Instant::now();
        let mut p = setup(now);
        let binding = Some((1, true));
        let a = p.begin(1, 1, pmp(60, 0), binding, now).unwrap();
        let b = p.begin(2, 2, pmp(60, 0), binding, now).unwrap();
        assert!(p.full_sent(b, binding, now));
        assert!(p.confirm(b, pmp_ack(4243, 60), binding, now));
        assert!(p.cleanup(purpose(None, 4243), pmp(0, 0), now));
        // A complete send is observed after B even though A's reservation was superseded.
        let _ = p.full_sent(a, binding, now + Duration::from_millis(1));
        assert!(!p.confirm(
            a,
            pmp_ack(4242, 60),
            binding,
            now + Duration::from_millis(1)
        ));
        assert!(!p.confirm(
            b,
            pmp_ack(4243, 60),
            binding,
            now + Duration::from_millis(1)
        ));
        assert!(!p.cleanup(
            purpose(None, 4243),
            pmp(0, 0),
            now + Duration::from_millis(1)
        ));
    }

    #[test]
    fn full_send_without_record_is_terminal_after_cancel_or_prune() {
        for prune in [false, true] {
            let now = Instant::now();
            let mut p = setup(now);
            let b = Some((1, true));
            let old = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
            assert!(p.full_sent(old, b, now));
            assert!(p.confirm(old, pmp_ack(4242, 60), b, now));
            let next = p.begin(2, 2, pmp(1, 0), b, now).unwrap();
            let at = if prune {
                let later = now + Duration::from_secs(1);
                p.prune(later);
                later
            } else {
                p.failed_before_send(next);
                now
            };
            assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), at));
            assert!(!p.full_sent(next, b, at));
            assert!(p.terminal);
            assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), at));
            assert!(!p.refresh(fence(now), 1, true, at));
        }
    }

    #[test]
    fn expired_full_send_and_duplicate_send_invalidate_owner() {
        let now = Instant::now();
        let b = Some((1, true));
        let mut p = setup(now);
        let old = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(old, b, now));
        assert!(p.confirm(old, pmp_ack(4242, 60), b, now));
        let next = p.begin(2, 2, pmp(1, 0), b, now).unwrap();
        let at = now + Duration::from_secs(1);
        assert!(!p.full_sent(next, b, at));
        assert!(!p.confirm(next, pmp_ack(4243, 1), b, at));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), at));

        let mut p = setup(now);
        let token = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        assert!(p.confirm(token, pmp_ack(4242, 60), b, now));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now));
        assert!(!p.full_sent(token, b, now + Duration::from_millis(1)));
        assert!(!p.confirm(token, pmp_ack(4242, 60), b, now + Duration::from_millis(1)));
        assert!(!p.cleanup(
            purpose(None, 4242),
            pmp(0, 0),
            now + Duration::from_millis(1)
        ));
    }

    #[test]
    fn same_wire_retry_keeps_first_send_deadline() {
        let now = Instant::now();
        let b = Some((1, true));
        let mut wire = [0u8; 12];
        wire[1] = 1;
        wire[4..6].copy_from_slice(&47817u16.to_be_bytes());
        wire[8..12].copy_from_slice(&60u32.to_be_bytes());
        let request = Request::Pmp(nat_pmp_request(&wire).unwrap());
        let mut p = setup(now);
        let token = p.begin_exchange(1, 1, request, &wire, b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        assert!(p.retry_sent(token, 1, &wire, b, now + Duration::from_secs(1)));
        assert!(p.confirm(token, pmp_ack(4242, 3), b, now + Duration::from_secs(2)));
        assert!(p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(2)));
        assert!(!p.cleanup(purpose(None, 4242), pmp(0, 0), now + Duration::from_secs(3)));

        let mut p = setup(now);
        let token = p.begin_exchange(1, 1, request, &wire, b, now).unwrap();
        assert!(p.full_sent(token, b, now));
        assert!(p.retry_sent(token, 1, &wire, b, now + Duration::from_secs(2)));
        assert!(!p.confirm(token, pmp_ack(4242, 1), b, now + Duration::from_secs(2)));
    }

    #[test]
    fn retry_requires_actual_bytes_socket_and_current_epoch() {
        let now = Instant::now();
        let b = Some((1, true));
        let mut wire = [0u8; 12];
        wire[1] = 1;
        wire[4..6].copy_from_slice(&47817u16.to_be_bytes());
        wire[8..12].copy_from_slice(&60u32.to_be_bytes());
        let request = Request::Pmp(nat_pmp_request(&wire).unwrap());
        for mismatch in 0..3 {
            let mut p = setup(now);
            let token = p.begin_exchange(1, 1, request, &wire, b, now).unwrap();
            assert!(p.full_sent(token, b, now));
            let mut sent = wire;
            if mismatch == 0 {
                sent[7] = 1;
            }
            if mismatch == 2 {
                p.revoke();
            }
            assert!(!p.retry_sent(token, if mismatch == 1 { 2 } else { 1 }, &sent, b, now));
            assert!(!p.confirm(token, pmp_ack(4242, 60), b, now));
        }
    }

    #[test]
    fn retry_never_revives_a_superseded_exchange() {
        let now = Instant::now();
        let b = Some((1, true));
        let mut wire = [0u8; 12];
        wire[1] = 1;
        wire[4..6].copy_from_slice(&47817u16.to_be_bytes());
        wire[8..12].copy_from_slice(&60u32.to_be_bytes());
        let request = Request::Pmp(nat_pmp_request(&wire).unwrap());
        let mut p = setup(now);
        let old = p.begin_exchange(1, 1, request, &wire, b, now).unwrap();
        assert!(p.full_sent(old, b, now));
        let new = p.begin_exchange(2, 2, request, &wire, b, now).unwrap();
        assert!(p.full_sent(new, b, now));
        assert!(!p.confirm(old, pmp_ack(4242, 60), b, now));
        assert!(!p.retry_sent(old, 1, &wire, b, now));
        assert!(!p.confirm(old, pmp_ack(4242, 60), b, now));
        assert!(!p.confirm(new, pmp_ack(4243, 60), b, now));
    }

    #[test]
    fn failures_bounds_and_terminal_state_fail_closed() {
        let now = Instant::now();
        let mut p = setup(now);
        let b = Some((1, true));
        assert!(p.begin(1, 1, pmp(0, 0), b, now).is_none());
        assert!(p.begin(1, 1, pmp(MAX_LEASE + 1, 0), b, now).is_none());
        let t = p.begin(1, 1, pmp(60, 0), b, now).unwrap();
        p.failed_before_send(t);
        assert!(p.begin(1, 1, pmp(60, 0), b, now).is_none());
        assert!(!p.confirm(t, pmp_ack(4242, 60), b, now));
        assert!(nat_pmp_response(&[0, 129, 0, 1]).is_err());
        assert!(nat_pmp_response(&[0, 129]).is_err());
        for i in 0..CAPACITY {
            assert!(
                p.begin(i as u64, i as u64 + 2, pmp(60, 0), b, now)
                    .is_some()
            );
        }
        assert!(p.begin(100, 100, pmp(60, 0), b, now).is_none());
        p.poison();
        assert!(!p.refresh(fence(now), 1, true, now));
        let mut p = setup(now);
        p.epoch = u64::MAX - 1;
        p.revoke();
        assert!(p.terminal);
        assert!(!p.refresh(fence(now), 1, true, now));
    }
}
