//! Opt-in connectivity backends; all file and DHT IO stays off the Node polling path.
//! Address observations never grant identity, membership or path authorization.
#[cfg(feature = "connectivity")]
mod candidate;
#[cfg(all(test, feature = "connectivity"))]
mod candidate_tests;
#[cfg(feature = "connectivity-mapping")]
pub mod mapping;
#[cfg(feature = "connectivity")]
mod secret;
#[cfg(all(test, feature = "connectivity"))]
mod secret_tests;
#[cfg(feature = "connectivity")]
pub use secret::{DISCOVERY_OVERLAP_MS_MAX, DiscoveryKey20, DiscoverySecret, DiscoverySeeds};

#[cfg(feature = "connectivity-dht")]
pub mod dht;
#[cfg(all(test, feature = "connectivity-dht"))]
mod dht_tests;
#[cfg(feature = "connectivity-dht")]
pub mod discovery;
#[cfg(all(test, feature = "connectivity-dht"))]
mod discovery_tests;
#[cfg(all(test, feature = "connectivity", feature = "connectivity-dht"))]
mod join_tests;
#[cfg(all(test, feature = "connectivity-dht"))]
mod rotation_tests;
