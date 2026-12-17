//! Windows socket interface identity, egress/ingress binding and received-interface checks.
pub mod interface;
pub mod permit;
pub mod receive;
pub use permit::HostPermit;
