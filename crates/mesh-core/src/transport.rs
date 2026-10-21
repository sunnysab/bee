//! Local transport contracts. These types are not wire encodings or membership credentials.
use crate::{EpochId, Error, NetworkId, NodeId, PathId, Result};
use std::net::{IpAddr, SocketAddr};

pub type NeighborId = NodeId;
pub type TransportPathId = u64;
pub const CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED: bool = false;
pub const PUBLIC_DEPLOYMENT_ALLOWED: bool = false;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetScope {
    LoopbackLab,
    IsolatedLab,
    ControlledPublic,
}
impl NetScope {
    /// Explicit isolated fixtures may use private/ULA addresses, never a wildcard or global IP.
    /// This is an address policy; the harness must separately prove network isolation.
    pub fn permits_address(self, address: IpAddr) -> bool {
        match (self, address.to_canonical()) {
            (Self::LoopbackLab, ip) => ip.is_loopback(),
            (Self::IsolatedLab, IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
            (Self::IsolatedLab, IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
            (Self::ControlledPublic, _) => false,
        }
    }

    /// Controlled-public permission requires a separate reviewed Go decision.
    pub fn ensure_lab(self) -> Result<()> {
        match self {
            Self::LoopbackLab | Self::IsolatedLab => Ok(()),
            Self::ControlledPublic => Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportKind {
    Udp4,
    Udp6,
    TcpTls4,
    TcpTls6,
}

/// Observations never imply reachability, PATH_READY, or authorization.
/// Times are local monotonic milliseconds; socket IDs are stable within one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub id: TransportPathId,
    pub network: NetworkId,
    pub peer: NeighborId,
    pub local_interface: u32,
    pub socket: u32,
    pub transport: TransportKind,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    /// Our mapped address observed independently, not a verified peer destination.
    pub observed_external_addr: Option<SocketAddr>,
    pub observed_at: u64,
    pub expires_at: u64,
    pub scope: NetScope,
}

/// Transport state only; mesh-path remains the owner of overlay/Label state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathState {
    Candidate,
    Challenged,
    Validated,
    Active,
    Rejected,
}

/// Local pending context for existing signed PATH_PROBE/ACK; never serialized as a new frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathChallenge {
    pub id: PathId,
    pub candidate_id: u32,
    pub transport: TransportPathId,
    pub generation: u64,
    pub network: NetworkId,
    pub peer: NeighborId,
    pub path: PathId,
    pub path_generation: u32,
    pub label: u16,
    pub hop_epoch: EpochId,
    pub socket: u32,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub token: PathId,
    pub expires_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_scope_cannot_be_enabled_by_selecting_an_enum() {
        assert!(NetScope::LoopbackLab.ensure_lab().is_ok());
        assert!(NetScope::IsolatedLab.ensure_lab().is_ok());
        assert!(matches!(
            NetScope::ControlledPublic.ensure_lab(),
            Err(Error::Invalid("PUBLIC_TEST_GATE_CLOSED"))
        ));
    }
}
