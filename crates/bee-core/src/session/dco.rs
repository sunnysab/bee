use super::{Handshake, Mode, REKEY_SECS};
use crate::{Error, NodeId, PathId, Result, SessionScope, identity::Trust, random};
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub struct Path {
    pub id: PathId,
    pub generation: u32,
    pub label: u16,
}

pub struct DirectEndpoint {
    pub local: NodeId,
    pub peer: NodeId,
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    pub remote: SocketAddrV4,
    pub inbound: Path,
    pub outbound: Path,
    pub budget: u16,
    pub ttl: u8,
}

pub struct KernelKey(u32);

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
        if !crate::transport::is_unicast_target(self.remote.into())
            || !crate::transport::is_unicast_ip(self.local_ip.into())
            || !crate::transport::is_unicast_ip(self.remote_ip.into())
            || self.local_ip == self.remote_ip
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
        let mut expires = now + REKEY_SECS;
        for (handshake, mode) in [(&data, Mode::EndToEnd), (&neighbor, Mode::NeighborAuth)] {
            handshake.authenticated(mode)?;
            let pair = if handshake.noise.is_initiator() {
                (handshake.initiator, handshake.responder)
            } else {
                (handshake.responder, handshake.initiator)
            };
            if handshake.scope != scope || pair != (self.local, self.peer) {
                return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
            }
            if handshake.certificate_not_before > now
                || handshake
                    .peer_certificate_not_before
                    .is_none_or(|start| start > now)
            {
                return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
            }
            expires = expires
                .min(handshake.certificate_expires)
                .min(handshake.peer_verified_until.unwrap_or(0));
        }
        let lifetime = expires.saturating_sub(now).saturating_sub(1);
        if lifetime == 0 {
            return Err(Error::Invalid("DCO_CERTIFICATE_TIME"));
        }
        let data = data.finish(0)?;
        let neighbor = neighbor.finish_neighbor()?;
        let mut record = Zeroizing::new(Vec::with_capacity(340));
        record.extend(self.remote.ip().octets());
        record.extend(self.remote.ip().octets());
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
        record.extend(self.local_ip.octets());
        record.extend(self.remote_ip.octets());
        record.extend(data.aad.initiator);
        record.extend(data.aad.responder);
        record.extend(data.epoch);
        record.extend([data.aad.send_direction, self.ttl]);
        record.extend_from_slice(&data.recv[..]);
        record.extend_from_slice(&data.send[..]);
        record.extend(self.outbound.id);
        record.extend(self.outbound.generation.to_be_bytes());
        debug_assert_eq!(record.len(), 340);
        KernelKey::install("endpoint", &record, lifetime)
    }
}

impl KernelKey {
    pub(crate) fn install(role: &str, record: &[u8], lifetime: u64) -> Result<Self> {
        let name = CString::new(format!(
            "bee:{role}:{:032x}",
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
