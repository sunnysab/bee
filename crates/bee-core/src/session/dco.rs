use super::{Handshake, NeighborSession, REKEY_SECS, Session};
use crate::RpcFailure;
use crate::{Error, NodeId, PathId, Result, SessionScope, identity::Trust, random};
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// 内核 `bee_hop_record` 加上两端外层地址后的记录长度。
pub const HOP_RECORD_IPV4: usize = 166;
pub const HOP_RECORD_IPV6: usize = 190;
/// 多路径记录中每条路径尾部的出向路径 ID、代次和 TTL。
pub const EGRESS_RECORD_BYTES: usize = 16 + 4 + 1;
/// 首次端点授权记录的总长度，包含前面的逐跳记录和尾部会话字段。
const ENDPOINT_SESSION_BYTES: usize = 4 + 4 + 32 + 32 + 16 + 2 + 32 + 32 + 16 + 4 + 1 + 16 + 16;
pub const ENDPOINT_RECORD_IPV4: usize = HOP_RECORD_IPV4 + ENDPOINT_SESSION_BYTES;
pub const ENDPOINT_RECORD_IPV6: usize = HOP_RECORD_IPV6 + ENDPOINT_SESSION_BYTES;
/// 多路径授权记录以会话 epoch 开头。
pub const PATHS_HEADER_BYTES: usize = 16;
/// 内核中继交回的重放窗口记录长度。
pub const WINDOW_RECORD_BYTES: usize = 2 + 8 + bee_dataplane::replay::HOP_WINDOW_BITS / 8;

pub const fn hop_record_len(ipv6: bool) -> usize {
    if ipv6 {
        HOP_RECORD_IPV6
    } else {
        HOP_RECORD_IPV4
    }
}

pub const fn endpoint_record_len(ipv6: bool) -> usize {
    if ipv6 {
        ENDPOINT_RECORD_IPV6
    } else {
        ENDPOINT_RECORD_IPV4
    }
}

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
        self.validate_endpoint(trust, next)?;
        let now = unix_seconds()?;
        let scope = SessionScope::Member(trust.network);
        if data.counter.into_inner() != 0
            || !data.replay.unused()
            || std::sync::Arc::strong_count(&data.send) != 1
            || std::sync::Arc::strong_count(&data.recv) != 1
        {
            return Err(Error::Invalid("DCO_SESSION_IN_USE"));
        }
        if data.scope != scope
            || data.aad.scope_bytes != scope.bytes()
            || data.epoch != data.aad.epoch
        {
            return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
        }
        let age = monotonic_secs
            .checked_sub(data.born)
            .ok_or(Error::Invalid("BAD_CLOCK"))?;
        let expires = (now + REKEY_SECS.saturating_sub(age))
            .min(data.authorization.expires(self.local, self.peer, now)?)
            .min(self.neighbor_expires(scope, next, neighbor, now)?);
        let lifetime = key_lifetime(expires, now)?;
        let ipv6 = self.remote.is_ipv6();
        let size = endpoint_record_len(ipv6);
        let mut record = Zeroizing::new(Vec::with_capacity(size));
        self.append_hop(&mut record, scope, neighbor);
        let (local, peer) = self
            .ipv4
            .unwrap_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED));
        record.extend(local.octets());
        record.extend(peer.octets());
        record.extend(data.aad.initiator);
        record.extend(data.aad.responder);
        record.extend(data.epoch);
        record.extend([data.aad.send_direction, self.ttl]);
        record.extend_from_slice(&data.recv.raw[..]);
        record.extend_from_slice(&data.send.raw[..]);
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

    fn validate_endpoint(&self, trust: &Trust, next: NodeId) -> Result<()> {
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
            return Err(crate::DecodeError::InvalidValue {
                field: "direct endpoint",
                reason: "invalid address, path, TTL, or frame budget",
            }
            .into());
        }
        if !trust.member(&self.local)?.data || !trust.member(&self.peer)?.data {
            return Err(Error::Rpc(RpcFailure::DataDenied));
        }
        if next != self.peer && (!trust.member(&next)?.relay || self.ttl < 2) {
            return Err(Error::Invalid("DCO_RELAY_DENIED"));
        }
        Ok(())
    }

    fn neighbor_expires(
        &self,
        scope: SessionScope,
        next: NodeId,
        neighbor: &NeighborSession,
        now: u64,
    ) -> Result<u64> {
        if neighbor.send.scope() != scope
            || neighbor.receive.scope() != scope
            || neighbor.send.epoch() != neighbor.receive.epoch()
        {
            return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
        }
        let mut expires = u64::MAX;
        for (key, from, to) in [
            (&neighbor.send, self.local, next),
            (&neighbor.receive, next, self.local),
        ] {
            let proof = key
                .authorization
                .as_ref()
                .ok_or(Error::Invalid("HANDSHAKE_NOT_AUTHENTICATED"))?;
            expires = expires.min(proof.expires(from, to, now)?);
        }
        Ok(expires)
    }

    fn append_hop(
        &self,
        record: &mut Zeroizing<Vec<u8>>,
        scope: SessionScope,
        neighbor: &NeighborSession,
    ) {
        append_outer(record, self.remote);
        append_outer(record, self.remote);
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
        neighbor.receive.append_kernel_key(record);
        neighbor.send.append_kernel_key(record);
    }
}

impl Authorization {
    fn expires(&self, from: NodeId, to: NodeId, now: u64) -> Result<u64> {
        if (self.from, self.to) != (from, to) {
            return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
        }
        if self.start > now {
            return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
        }
        Ok(self.end)
    }
}

fn unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("BAD_CLOCK"))?
        .as_secs())
}

fn key_lifetime(expires: u64, now: u64) -> Result<u64> {
    let lifetime = expires.saturating_sub(now).saturating_sub(1);
    if lifetime == 0 {
        return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
    }
    Ok(lifetime)
}

/// 为已安装的 DATA 会话授权完整路径集。调用方须继续持有原端点授权，
/// 仅在内核确认替换后释放旧路径授权。
pub fn authorize_paths(
    trust: &Trust,
    epoch: crate::EpochId,
    paths: &[(&DirectEndpoint, crate::NodeId, &NeighborSession)],
) -> Result<KernelKey> {
    if !(1..=4).contains(&paths.len()) {
        return Err(crate::DecodeError::OutOfRange {
            field: "direct path count",
            actual: paths.len() as u64,
        }
        .into());
    }
    if epoch == [0; 16] {
        return Err(crate::DecodeError::ZeroField {
            field: "direct path epoch",
        }
        .into());
    }
    let mut paths = paths.to_vec();
    paths.sort_unstable_by_key(|(endpoint, _, _)| endpoint.inbound.label);
    let base = paths[0].0;
    let ipv6 = base.remote.is_ipv6();
    let scope = SessionScope::Member(trust.network);
    let now = unix_seconds()?;
    let mut expires = now + REKEY_SECS;
    let hop_size = hop_record_len(ipv6);
    let size = PATHS_HEADER_BYTES + paths.len() * (hop_size + EGRESS_RECORD_BYTES);
    let mut record = Zeroizing::new(Vec::with_capacity(size));
    record.extend(epoch);
    for (index, &(endpoint, next, neighbor)) in paths.iter().enumerate() {
        if endpoint.local != base.local
            || endpoint.peer != base.peer
            || endpoint.ipv4 != base.ipv4
            || endpoint.ipv6 != base.ipv6
            || endpoint.remote.is_ipv6() != ipv6
            || paths[..index].iter().any(|(other, _, _)| {
                other.inbound.label == endpoint.inbound.label
                    || other.outbound.id == endpoint.outbound.id
            })
        {
            return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
        }
        endpoint.validate_endpoint(trust, next)?;
        expires = expires.min(endpoint.neighbor_expires(scope, next, neighbor, now)?);
        endpoint.append_hop(&mut record, scope, neighbor);
        record.extend(endpoint.outbound.id);
        record.extend(endpoint.outbound.generation.to_be_bytes());
        record.push(endpoint.ttl);
    }
    debug_assert_eq!(record.len(), size);
    KernelKey::install("paths", ipv6, &record, key_lifetime(expires, now)?)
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
