//! Controlled, allowlisted Mesh protocol core; not a public relay or a full VPN.
pub mod control;
pub mod cookie;
pub mod discovery;
pub mod fragment;
pub mod hop;
pub mod identity;
pub mod ipam;
pub mod label;
pub mod management;
pub mod membership;
pub mod native;
pub mod packetizer;
mod replay;
pub mod service;
pub mod session;
pub mod topology;
pub mod transport;
pub type NodeId = [u8; 32];
pub type NetworkId = [u8; 32];
pub type PathId = [u8; 16];
pub type EpochId = [u8; 16];
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("wire: {0:?}")]
    Wire(mesh_wire::WireError),
    #[error("control: {0}")]
    Control(#[from] mesh_wire::control::ControlError),
    #[error("Noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}
impl From<mesh_wire::WireError> for Error {
    fn from(e: mesh_wire::WireError) -> Self {
        Self::Wire(e)
    }
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Invalid("OS_RANDOM_FAILED"))?;
    Ok(bytes)
}

pub mod rebind;
