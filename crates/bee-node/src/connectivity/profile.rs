//! Exact local selection of operator-provisioned lab discovery records.
//! `start` requires caller-supplied governance context; the profile does not carry it.
use super::{DiscoverySeeds, discovery};
use crate::{Limits, Node, enrollment, fs::read_protected as protected};
use bee_core::{
    Error, Result,
    membership::{TICKET_LEN, Ticket},
};
use bee_local_config::identity;
use std::{collections::BTreeSet, net::SocketAddr, path::PathBuf};

/// Trusted host input, not a persistent format or a network authorization.
///
/// The profile starts an ordinary member, so it runs under the production direct policy: the
/// addresses it names are admitted by their unicast shape, and a permit-backed member goes
/// through `member.toml` instead.
pub struct NetworkProfile {
    pub alias: String,
    pub identity_file: PathBuf,
    pub ticket_file: PathBuf,
    pub authorities: Vec<[u8; 32]>,
    pub sequence_file: PathBuf,
    pub bind_addresses: Vec<SocketAddr>,
    pub limits: Limits,
    /// `seeds` is replaced by identities from `seeds_file`, not merged.
    pub discovery: discovery::Config,
    pub seeds_file: PathBuf,
}

fn valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 128
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl NetworkProfile {
    /// Consume at most 16 trusted records and select one exact, case-sensitive alias.
    /// Aliases contain 1–128 ASCII bytes: letters, digits, dots, underscores or hyphens.
    pub fn select(alias: &str, profiles: Vec<Self>) -> Result<Self> {
        if alias.is_empty() {
            return Err(Error::Invalid("NETWORK_PROFILE_ALIAS_EMPTY"));
        }
        if !valid_alias(alias) {
            return Err(Error::Invalid("NETWORK_PROFILE_ALIAS_INVALID"));
        }
        if profiles.len() > 16 {
            return Err(Error::Invalid("NETWORK_PROFILE_LIMIT"));
        }
        let mut seen = BTreeSet::new();
        for profile in &profiles {
            if profile.alias.is_empty() {
                return Err(Error::Invalid("NETWORK_PROFILE_ALIAS_EMPTY"));
            }
            if !valid_alias(&profile.alias) {
                return Err(Error::Invalid("NETWORK_PROFILE_ALIAS_INVALID"));
            }
            if !seen.insert(&profile.alias) {
                return Err(Error::Invalid("NETWORK_PROFILE_ALIAS_DUPLICATE"));
            }
        }
        profiles
            .into_iter()
            .find(|profile| profile.alias == alias)
            .ok_or(Error::Invalid("NETWORK_PROFILE_ALIAS_UNKNOWN"))
    }

    /// Load protected startup records outside `Node::poll` and submit the existing worker.
    /// Success is not discovery or JOIN completion. The worker loads SECR asynchronously;
    /// journal and seed admission may persist partial progress on later failures.
    pub fn start(
        self,
        runtime: &tokio::runtime::Handle,
        management: bee_local_config::management_store::Config,
        wall: u64,
        now: u64,
    ) -> Result<Node> {
        let identity = identity::load(&self.identity_file)?;
        let ticket = Ticket::decode(&protected(&self.ticket_file, TICKET_LEN)?)?;
        if ticket.claims.subject != identity.public() || ticket.claims.revoked {
            return Err(Error::Rpc(bee_core::RpcFailure::SelfTicketMismatch));
        }
        let network = ticket.claims.network;
        ticket.verify(network, &self.authorities, wall)?;
        let seeds = DiscoverySeeds::load(&self.seeds_file, network, identity.id())?;
        let mut node = Node::bind_member(
            identity,
            enrollment::Config {
                ticket,
                authorities: self.authorities,
                sequence_file: self.sequence_file,
                management,
            },
            &self.bind_addresses,
            self.limits,
            wall,
            now,
        )?;
        node.enable_discovery_with_seeds(seeds, self.discovery, runtime, wall, now)?;
        Ok(node)
    }
}
