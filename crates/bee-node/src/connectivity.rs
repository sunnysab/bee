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

/// Protected discovery-record decoders exposed for out-of-tree fuzzing only; not a stable API.
///
/// Both are the functions the secret manager itself uses: no parsing, validation or IO is added
/// here, so a fuzz finding is a finding in the shipped path.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use super::secret;
    use bee_core::{NetworkId, Result};

    /// Parses one `SECR` record from `bytes`; a shorter or longer input is rejected.
    pub fn decode_discovery_record(bytes: &[u8], network: NetworkId) -> Result<()> {
        secret::read_record(&mut &bytes[..], network).map(drop)
    }

    /// Derives the 20-byte Mainline key from a raw secret; the key is never formatted.
    pub fn derive_discovery_key(secret_bytes: &[u8; 32], network: NetworkId) -> [u8; 20] {
        *secret::derive(secret_bytes, network).as_bytes()
    }
}

#[cfg(feature = "connectivity-dht")]
mod profile;
#[cfg(feature = "connectivity-dht")]
pub use profile::NetworkProfile;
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
#[cfg(all(test, feature = "connectivity", feature = "connectivity-dht"))]
mod test_fixtures;
#[cfg(all(
    test,
    feature = "connectivity-dht",
    feature = "isolated-kernel-fixture"
))]
mod test_support;

#[cfg(all(test, feature = "connectivity-dht"))]
fn management_config(
    state_file: std::path::PathBuf,
    governance_public: [u8; 32],
) -> crate::management::Config {
    crate::management::Config {
        state_file,
        governance_public,
        epoch: 1,
        realm: [1; 16].try_into().unwrap(),
        initialize: true,
    }
}
