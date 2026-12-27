//! Manage announced peers for info_hashes

use std::{net::SocketAddr, num::NonZeroUsize};

use crate::common::Id;

use lru::LruCache;

const SAMPLE_SIZE: usize = 10;

#[derive(Debug, Clone)]
/// An LRU cache of "Peers" per info hashes.
///
/// Read [BEP_0005](https://www.bittorrent.org/beps/bep_0005.html) for more information.
pub struct PeersStore {
    info_hashes: LruCache<Id, LruCache<(Id, bool), SocketAddr>>,
    max_peers: NonZeroUsize,
}

impl PeersStore {
    /// Create a new store of peers announced on info hashes.
    pub fn new(max_info_hashes: NonZeroUsize, max_peers: NonZeroUsize) -> Self {
        Self {
            info_hashes: LruCache::new(max_info_hashes),
            max_peers,
        }
    }

    /// Add a peer for an info hash.
    pub fn add_peer(&mut self, info_hash: Id, peer: (&Id, SocketAddr)) {
        if let Some(info_hash_lru) = self.info_hashes.get_mut(&info_hash) {
            info_hash_lru.put((*peer.0, peer.1.is_ipv6()), peer.1);
        } else {
            let mut info_hash_lru = LruCache::new(self.max_peers);
            info_hash_lru.put((*peer.0, peer.1.is_ipv6()), peer.1);
            self.info_hashes.put(info_hash, info_hash_lru);
        };
    }

    /// 只在允许返回的地址中抽样，额外空间不随公告数增长。
    pub fn get_random_peers(&mut self, info_hash: &Id, allow: impl Fn(SocketAddr) -> bool) -> Option<Vec<SocketAddr>> {
        let peers = self.info_hashes.get(info_hash)?;
        let eligible = peers.iter().map(|(_, addr)| *addr).filter(|addr| allow(*addr));
        let mut remaining = eligible.clone().count();
        if remaining == 0 {
            return None;
        }
        let mut sample = Vec::with_capacity(SAMPLE_SIZE.min(remaining));
        for addr in eligible {
            let slots = SAMPLE_SIZE - sample.len();
            if slots >= remaining || getrandom::u64().expect("getrandom") % (remaining as u64) < slots as u64 {
                sample.push(addr);
                if sample.len() == SAMPLE_SIZE {
                    break;
                }
            }
            remaining -= 1;
        }
        Some(sample)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn max_info_hashes() {
        let mut store = PeersStore::new(NonZeroUsize::new(1).unwrap(), NonZeroUsize::new(100).unwrap());

        let info_hash_a = Id::random();
        let info_hash_b = Id::random();

        store.add_peer(info_hash_a, (&info_hash_a, SocketAddr::new([127, 0, 1, 1].into(), 0)));
        store.add_peer(info_hash_b, (&info_hash_b, SocketAddr::new([127, 0, 1, 1].into(), 0)));

        assert_eq!(store.info_hashes.len(), 1);
        assert_eq!(
            store.get_random_peers(&info_hash_b, |_| true),
            Some([SocketAddr::new([127, 0, 1, 1].into(), 0)].into())
        );
    }

    #[test]
    fn all_peers() {
        let mut store = PeersStore::new(NonZeroUsize::new(1).unwrap(), NonZeroUsize::new(2).unwrap());

        let info_hash_a = Id::random();
        let info_hash_b = Id::random();
        let info_hash_c = Id::random();

        store.add_peer(info_hash_a, (&info_hash_a, SocketAddr::new([127, 0, 1, 1].into(), 0)));
        store.add_peer(info_hash_a, (&info_hash_b, SocketAddr::new([127, 0, 1, 2].into(), 0)));
        store.add_peer(info_hash_a, (&info_hash_c, SocketAddr::new([127, 0, 1, 3].into(), 0)));

        assert_eq!(
            store.get_random_peers(&info_hash_a, |_| true),
            Some(
                [
                    SocketAddr::new([127, 0, 1, 3].into(), 0),
                    SocketAddr::new([127, 0, 1, 2].into(), 0),
                ]
                .into()
            )
        );
    }

    #[test]
    fn random_peers_subset() {
        let mut store = PeersStore::new(NonZeroUsize::new(1).unwrap(), NonZeroUsize::new(200).unwrap());

        let info_hash = Id::random();

        for i in 0..200 {
            store.add_peer(info_hash, (&Id::random(), SocketAddr::new([127, 0, 1, i].into(), 0)))
        }

        assert_eq!(store.info_hashes.get(&info_hash).unwrap().len(), 200);

        let sample = store.get_random_peers(&info_hash, |_| true).unwrap();

        assert_eq!(sample.len(), 10);
    }
}
