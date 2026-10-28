//! Connectivity extension contracts, compiled only behind the `connectivity` feature.
//!
//! Only the protected `DiscoverySecret` record and its derived mainline query keys live here so
//! far; file IO stays out of `Node::poll` and is driven by the caller's background task.
mod secret;
#[cfg(test)]
mod secret_tests;
pub use secret::{DISCOVERY_OVERLAP_MS_MAX, DiscoveryKey20, DiscoverySecret};
