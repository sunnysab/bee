//! Offline catalogue of fake, publicly signed member test objects.
//!
//! Everything here is generated in the trusted parent process memory: one throwaway
//! Authority-signed TCKT ticket per fake Subject plus the Node/Link records a real
//! receiver verifies. Nothing is written to disk, sent anywhere, or turned into a live
//! adjacency, Path or Label; the Link proofs are fixed public test hashes, never keys.
use bee_core::identity::Identity;
use bee_core::membership::{Ticket, TicketClaims};
use bee_core::topology::{Body, Record};
use bee_core::transport::TransportKind;
use bee_core::{Error, PathError, Result, TopologyError};

/// One spare Subject beyond the 128-member live cap, so quota tests can overflow it.
const SUBJECTS: usize = 129;
/// Authority grants last an hour; records are re-signed per request with <= 30s leases.
const TICKET_SECS: u64 = 3600;
/// Topology accepts a record window of at most 30s.
const MAX_TTL: u64 = 30;

pub struct Catalog {
    network: [u8; 6],
    wall: u64,
    expires: u64,
    identities: Vec<Identity>,
    /// Encoded 163-byte TCKT tickets, indexed like `identities`.
    tickets: Vec<Vec<u8>>,
}

impl Catalog {
    /// One temporary Authority grant per Subject; the root key stays with the caller and
    /// is never stored, exported or persisted here.
    pub fn new(authority: &Identity, network: [u8; 6], wall: u64) -> Result<Self> {
        let expires = wall
            .checked_add(TICKET_SECS)
            .ok_or(Error::Invalid("TICKET_WINDOW_OVERFLOW"))?;
        let mut identities = Vec::with_capacity(SUBJECTS);
        let mut tickets = Vec::with_capacity(SUBJECTS);
        for _ in 0..SUBJECTS {
            let identity = Identity::generate()?;
            let ticket = Ticket::sign(
                TicketClaims {
                    network,
                    subject: identity.public(),
                    revision: 1,
                    not_before: wall,
                    expires,
                    relay: false,
                    data: true,
                    revoked: false,
                },
                authority,
            )?;
            tickets.push(ticket.encode()?);
            identities.push(identity);
        }
        Ok(Self {
            network,
            wall,
            expires,
            identities,
            tickets,
        })
    }

    /// Public `NodeId` of one fake Subject.
    pub fn id(&self, index: usize) -> Result<[u8; 32]> {
        Ok(self.identity(index)?.id())
    }

    /// A DATA-only Node record with an empty endpoint set; `features` makes same-sequence
    /// records differ in content, which an ingest must reject as a sequence conflict.
    pub fn node(
        &self,
        index: usize,
        sequence: u64,
        issued: u64,
        ttl: u64,
        features: u64,
    ) -> Result<Vec<u8>> {
        let identity = self.identity(index)?;
        let expires = window(issued, ttl)?;
        // The Noise static is public certificate material, not secret state.
        let certificate = identity.certificate(self.network, self.wall, self.expires);
        let noise_static: [u8; 32] = certificate[38..70]
            .try_into()
            .map_err(|_| Error::Invalid("BAD_CERTIFICATE"))?;
        let body = Body::Node {
            noise_static,
            boot: boot(index),
            features,
            relay: false,
            ticket: self.ticket(index)?.to_vec(),
            endpoints: Vec::new(),
        };
        Record::sign(body, identity, self.network, sequence, issued, expires)?.encode()
    }

    /// One-sided public Up claim from `origin` about `neighbor`; the graph still needs the
    /// matching reverse record before any edge exists.
    pub fn link(
        &self,
        origin: usize,
        neighbor: usize,
        sequence: u64,
        issued: u64,
    ) -> Result<Vec<u8>> {
        if origin == neighbor {
            return Err(Error::Invalid("SELF_LINK"));
        }
        let identity = self.identity(origin)?;
        let peer = self.id(neighbor)?;
        let expires = window(issued, MAX_TTL)?;
        let body = Body::Link {
            neighbor: peer,
            boot: boot(origin),
            peer_boot: boot(neighbor),
            proof: [0x99; 32],
            up: true,
            transport: TransportKind::Udp6,
            cost: 1,
        };
        Record::sign(body, identity, self.network, sequence, issued, expires)?.encode()
    }

    fn identity(&self, index: usize) -> Result<&Identity> {
        self.identities
            .get(index)
            .ok_or(Error::Invalid("BAD_INDEX"))
    }

    fn ticket(&self, index: usize) -> Result<&[u8]> {
        self.tickets
            .get(index)
            .map(Vec::as_slice)
            .ok_or(Error::Invalid("BAD_INDEX"))
    }
}

/// Wire windows are UNIX seconds capped at 30s; the sum must not wrap.
fn window(issued: u64, ttl: u64) -> Result<u64> {
    if !(1..=MAX_TTL).contains(&ttl) {
        return Err(Error::Invalid("BAD_TTL"));
    }
    issued
        .checked_add(ttl)
        .ok_or(Error::Invalid("TTL_OVERFLOW"))
}

/// Fixed non-zero per-index boot/instance identity so records map back to a row.
fn boot(index: usize) -> [u8; 16] {
    let mut boot = [0u8; 16];
    boot[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
    boot[8..].copy_from_slice(b"meshboot");
    boot
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: [u8; 6] = [0x31; 6];
    const WALL: u64 = 1_700_000_000;

    fn fixture() -> (Catalog, Identity) {
        let authority = Identity::generate().unwrap();
        (Catalog::new(&authority, NET, WALL).unwrap(), authority)
    }

    #[test]
    fn ids_are_unique_and_every_index_is_bounded() {
        let (catalog, _) = fixture();
        let ids: std::collections::BTreeSet<_> =
            (0..SUBJECTS).map(|i| catalog.id(i).unwrap()).collect();
        assert_eq!(ids.len(), SUBJECTS);
        assert!(matches!(catalog.id(SUBJECTS), Err(Error::Invalid(_))));
        assert!(matches!(
            catalog.node(SUBJECTS, 1, WALL, 10, 0),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            catalog.link(SUBJECTS, 0, 1, WALL),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            catalog.link(0, SUBJECTS, 1, WALL),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn node_records_decode_verify_and_bind_subject_ticket_and_noise_static() {
        let (catalog, authority) = fixture();
        let bytes = catalog.node(7, 3, WALL, 10, 0x2a).unwrap();
        let record = Record::decode(&bytes).unwrap();
        assert_eq!(record.id(), catalog.id(7).unwrap());
        assert_eq!(record.network, NET);
        assert_eq!(record.sequence, 3);
        assert_eq!((record.issued, record.expires), (WALL, WALL + 10));
        record.verify_origin(NET, WALL).unwrap();
        assert!(matches!(
            record.verify_origin(NET, WALL + 10),
            Err(Error::Path(PathError::Expired))
        ));
        assert!(matches!(
            record.verify_origin(NET, WALL - 10),
            Err(Error::Topology(TopologyError::IssuedInFuture))
        ));
        assert!(record.verify_origin([4; 6], WALL).is_err());

        let Body::Node {
            noise_static,
            boot,
            features,
            relay,
            ticket,
            endpoints,
        } = &record.body
        else {
            panic!("expected a node record");
        };
        assert_eq!(*features, 0x2a);
        assert_ne!(*boot, [0; 16]);
        assert_eq!(*boot, super::boot(7));
        assert!(!relay);
        assert!(endpoints.is_empty());
        assert_eq!(ticket.as_slice(), catalog.ticket(7).unwrap());
        assert_eq!(&ticket[..4], b"TCKT");
        assert_eq!(ticket.len(), 163);

        let parsed = Ticket::decode(ticket).unwrap();
        assert_eq!(parsed.claims.subject, record.public);
        assert_eq!(parsed.claims.revision, 1);
        assert!(parsed.claims.data && !parsed.claims.relay && !parsed.claims.revoked);
        assert_eq!(
            (parsed.claims.not_before, parsed.claims.expires),
            (WALL, WALL + TICKET_SECS)
        );
        parsed.verify(NET, &[authority.public()], WALL).unwrap();
        // Only the Authority that signed it verifies it.
        assert!(parsed.verify(NET, &[catalog.id(0).unwrap()], WALL).is_err());

        // The advertised Noise static is exactly the subject certificate's bound key.
        let certificate = catalog.identities[7].certificate(NET, WALL, WALL + TICKET_SECS);
        assert_eq!(&certificate[6..38], &record.public);
        assert_eq!(&certificate[38..70], noise_static);
    }

    #[test]
    fn same_sequence_different_features_differs_and_records_are_reproducible() {
        let (catalog, _) = fixture();
        let left = catalog.node(1, 5, WALL, 20, 1).unwrap();
        let right = catalog.node(1, 5, WALL, 20, 2).unwrap();
        assert_ne!(left, right);
        assert_eq!(left, catalog.node(1, 5, WALL, 20, 1).unwrap());
        let (a, b) = (
            Record::decode(&left).unwrap(),
            Record::decode(&right).unwrap(),
        );
        assert_eq!((a.id(), a.sequence), (b.id(), b.sequence));
        assert_ne!(a, b);
    }

    #[test]
    fn ttl_windows_outside_one_to_thirty_and_overflow_are_rejected() {
        let (catalog, _) = fixture();
        for ttl in [0, MAX_TTL + 1, u64::MAX] {
            assert!(
                catalog.node(0, 1, WALL, ttl, 0).is_err(),
                "ttl {ttl} accepted"
            );
        }
        assert!(catalog.node(0, 1, WALL, MAX_TTL, 0).is_ok());
        assert!(matches!(
            catalog.node(0, 1, u64::MAX, 1, 0),
            Err(Error::Invalid("TTL_OVERFLOW"))
        ));
    }

    #[test]
    fn link_records_name_the_catalogue_neighbour_and_its_boots() {
        let (catalog, _) = fixture();
        let record = Record::decode(&catalog.link(3, 4, 1, WALL).unwrap()).unwrap();
        assert_eq!(record.id(), catalog.id(3).unwrap());
        record.verify_origin(NET, WALL).unwrap();
        assert_eq!(record.expires - record.issued, MAX_TTL);
        let Body::Link {
            neighbor,
            boot,
            peer_boot,
            proof,
            up,
            transport,
            cost,
        } = &record.body
        else {
            panic!("expected a link record");
        };
        assert_eq!(*neighbor, catalog.id(4).unwrap());
        assert_eq!((*boot, *peer_boot), (super::boot(3), super::boot(4)));
        assert_ne!(*proof, [0; 32]);
        assert!(*up);
        assert_eq!(*transport, TransportKind::Udp6);
        assert_eq!(*cost, 1);
        // A self link is refused before any record exists.
        assert!(matches!(
            catalog.link(3, 3, 1, WALL),
            Err(Error::Invalid("SELF_LINK"))
        ));
        assert!(matches!(
            catalog.link(3, 4, 1, u64::MAX),
            Err(Error::Invalid("TTL_OVERFLOW"))
        ));
    }
}
