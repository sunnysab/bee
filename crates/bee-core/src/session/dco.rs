use super::{Handshake, NeighborSession, REKEY_SECS, Session};
use crate::{Error, NodeId, PathId, Result, SessionScope, identity::Trust, random};
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(crate) struct Authorization {
    from: NodeId,
    to: NodeId,
    start: u64,
    end: u64,
}

impl Handshake {
    pub(super) fn authorization(&self, outgoing: bool) -> Authorization {
        let (from, to) = if self.noise.is_initiator() == outgoing {
            (self.initiator, self.responder)
        } else {
            (self.responder, self.initiator)
        };
        Authorization {
            from,
            to,
            start: self
                .certificate_not_before
                .max(self.peer_certificate_not_before.unwrap_or(u64::MAX)),
            end: self
                .certificate_expires
                .min(self.peer_verified_until.unwrap_or(0)),
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct Path {
    pub id: PathId,
    pub generation: u32,
    pub label: u16,
}

#[derive(PartialEq, Eq)]
pub struct DirectEndpoint {
    pub local: NodeId,
    pub peer: NodeId,
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
    pub ipv6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub remote: SocketAddr,
    pub inbound: Path,
    pub outbound: Path,
    pub budget: u16,
    pub ttl: u8,
}

pub struct KernelKey(u32);

/// 内核记录不携带 IPv6 接口索引和流标签。
pub fn valid_outer(address: SocketAddr) -> bool {
    crate::transport::is_unicast_target(address)
        && match address {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) => {
                v6.scope_id() == 0
                    && v6.flowinfo() == 0
                    && !v6.ip().is_unicast_link_local()
                    && v6.ip().to_ipv4_mapped().is_none()
            }
        }
}

pub(crate) fn append_outer(record: &mut Vec<u8>, address: SocketAddr) {
    match address {
        SocketAddr::V4(v4) => record.extend(v4.ip().octets()),
        SocketAddr::V6(v6) => record.extend(v6.ip().octets()),
    }
}

impl KernelKey {
    pub fn serial(&self) -> u32 {
        self.0
    }
}

impl Drop for KernelKey {
    fn drop(&mut self) {
        unsafe { libc::syscall(libc::SYS_keyctl, libc::KEYCTL_REVOKE, self.0) };
    }
}

impl DirectEndpoint {
    pub fn authorize(
        self,
        trust: &Trust,
        data: Handshake,
        neighbor: Handshake,
    ) -> Result<KernelKey> {
        self.authorize_session(
            trust,
            data.finish(0)?,
            self.peer,
            &neighbor.finish_neighbor()?,
            0,
        )
    }

    /// 消耗已确认但从未用于 DATA 的会话。挂起的加解密任务也会阻止移交。
    pub fn authorize_session(
        &self,
        trust: &Trust,
        data: Session,
        next: NodeId,
        neighbor: &NeighborSession,
        monotonic_secs: u64,
    ) -> Result<KernelKey> {
        if !valid_outer(self.remote)
            || (self.ipv4.is_none() && self.ipv6.is_none())
            || self.ipv4.is_some_and(|(a, b)| {
                a == b
                    || [a, b]
                        .iter()
                        .any(|ip| !crate::transport::is_unicast_ip((*ip).into()))
            })
            || self.ipv6.is_some_and(|(a, b)| {
                a == b
                    || [a, b].iter().any(|ip| {
                        ip.is_unspecified() || ip.is_multicast() || ip.to_ipv4_mapped().is_some()
                    })
            })
            || self.ttl == 0
            || !(bee_wire::DATA_FRAME_MIN..=bee_wire::DATA_FRAME_MAX)
                .contains(&usize::from(self.budget))
            || [&self.inbound, &self.outbound]
                .iter()
                .any(|path| path.label == 0 || path.generation == 0 || path.id == [0; 16])
        {
            return Err(Error::Invalid("DCO_BAD_ENDPOINT"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invalid("BAD_CLOCK"))?
            .as_secs();
        let scope = SessionScope::Member(trust.network);
        if !trust.member(&self.local)?.data || !trust.member(&self.peer)?.data {
            return Err(Error::Invalid("DATA_DENIED"));
        }
        if next != self.peer && (!trust.member(&next)?.relay || self.ttl < 2) {
            return Err(Error::Invalid("DCO_RELAY_DENIED"));
        }
        if data.counter.into_inner() != 0
            || !data.replay.unused()
            || std::sync::Arc::strong_count(&data.send) != 1
            || std::sync::Arc::strong_count(&data.recv) != 1
        {
            return Err(Error::Invalid("DCO_SESSION_IN_USE"));
        }
        if data.aad.scope != scope
            || data.epoch != data.aad.epoch
            || neighbor.send.scope() != scope
            || neighbor.receive.scope() != scope
            || neighbor.send.epoch() != neighbor.receive.epoch()
        {
            return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
        }
        let age = monotonic_secs
            .checked_sub(data.born)
            .ok_or(Error::Invalid("BAD_CLOCK"))?;
        let mut expires = now + REKEY_SECS.saturating_sub(age);
        for (proof, from, to) in [
            (Some(&data.authorization), self.local, self.peer),
            (neighbor.send.authorization.as_ref(), self.local, next),
            (neighbor.receive.authorization.as_ref(), next, self.local),
        ] {
            let proof = proof.ok_or(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"))?;
            if (proof.from, proof.to) != (from, to) {
                return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
            }
            if proof.start > now {
                return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
            }
            expires = expires.min(proof.end);
        }
        let lifetime = expires.saturating_sub(now).saturating_sub(1);
        if lifetime == 0 {
            return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
        }
        let ipv6 = self.remote.is_ipv6();
        let size = if ipv6 { 397 } else { 373 };
        let mut record = Zeroizing::new(Vec::with_capacity(size));
        append_outer(&mut record, self.remote);
        append_outer(&mut record, self.remote);
        record.extend(self.remote.port().to_be_bytes());
        record.extend(self.remote.port().to_be_bytes());
        record.extend(self.inbound.label.to_be_bytes());
        record.extend(self.outbound.label.to_be_bytes());
        record.extend(self.budget.to_be_bytes());
        record.extend(scope.bytes());
        record.extend(self.inbound.id);
        record.extend(self.inbound.generation.to_be_bytes());
        record.extend(neighbor.receive.epoch());
        record.extend(neighbor.send.epoch());
        neighbor.receive.append_kernel_key(&mut record);
        neighbor.send.append_kernel_key(&mut record);
        let (local, peer) = self
            .ipv4
            .unwrap_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED));
        record.extend(local.octets());
        record.extend(peer.octets());
        record.extend(data.aad.initiator);
        record.extend(data.aad.responder);
        record.extend(data.epoch);
        record.extend([data.aad.send_direction, self.ttl]);
        record.extend_from_slice(&data.recv[..]);
        record.extend_from_slice(&data.send[..]);
        record.extend(self.outbound.id);
        record.extend(self.outbound.generation.to_be_bytes());
        record.push(u8::from(data.fragmentation == Some(true)));
        let (local, peer) = self
            .ipv6
            .unwrap_or((Ipv6Addr::UNSPECIFIED, Ipv6Addr::UNSPECIFIED));
        record.extend(local.octets());
        record.extend(peer.octets());
        debug_assert_eq!(record.len(), size);
        KernelKey::install("endpoint", ipv6, &record, lifetime)
    }
}

impl KernelKey {
    pub(crate) fn install(role: &str, ipv6: bool, record: &[u8], lifetime: u64) -> Result<Self> {
        let suffix = if ipv6 { "6" } else { "" };
        let name = CString::new(format!(
            "bee:{role}{suffix}:{:032x}",
            u128::from_ne_bytes(random()?)
        ))
        .map_err(|_| Error::Invalid("DCO_KEY_NAME"))?;
        let serial = unsafe {
            libc::syscall(
                libc::SYS_add_key,
                c"logon".as_ptr(),
                name.as_ptr(),
                record.as_ptr(),
                record.len(),
                libc::KEY_SPEC_PROCESS_KEYRING,
            )
        };
        if serial < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let key = Self(serial as u32);
        if unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                libc::KEYCTL_SET_TIMEOUT,
                key.0,
                lifetime as libc::c_ulong,
            )
        } < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(key)
    }
}
