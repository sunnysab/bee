//! Short Guest credential exchanges and the local rollback floor. No admin RPC or gossip.
use crate::{Node, fs::read_protected as protected, service::runtime::wall, tcp::Carrier};
use bee_core::service::guest::{CredentialRevocation, credential_version};
use bee_core::{
    Error, NetworkId, Result,
    identity::Identity,
    service::guest_control::refresh::{self, Handshake, Query, Reply, Status},
};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const FLOOR_DATA: usize = 1 + 32 + 16 + 8 + 32 + 32;
const FLOOR_BYTES: usize = FLOOR_DATA + 32;

pub(in crate::service::guest) fn answer(
    node: &Node,
    guest: [u8; 32],
    query: Query,
    wall: u64,
    now: u64,
) -> Result<(Reply, Vec<u8>)> {
    node.service_store_healthy()?;
    node.check_member_lease(node.id(), now, false)?;
    let plane = node.service_plane.as_ref().ok_or_else(bad)?;
    let (current, revoked) =
        plane
            .guests
            .credential_head(query.grant, usize::from(query.index), guest, node.id())?;
    let (grant, _) = plane.guests.grant_record(current)?;
    let version = credential_version(grant);
    if let Some(revoked) = revoked {
        return Ok((
            Reply {
                status: match revoked {
                    CredentialRevocation::Grant => Status::Revoked,
                    CredentialRevocation::Guest => Status::GuestRevoked,
                },
                issued: wall,
                expires: wall.saturating_add(refresh::LIFETIME),
                version,
                digest: [0; 32],
                len: 0,
            },
            Vec::new(),
        ));
    }
    // No state advancement, claims, or initial admission (and no Consent installation).
    // A refresh is only offered by a managed receiver with its own confirmed cap pair.
    let bundle = node.guest_bundle_read(current, usize::from(query.index), wall, now, true)?;
    if bundle.guest_addresses.is_none() {
        return Err(Error::Rpc(
            bee_core::RpcFailure::ManagementGuestAddressPending,
        ));
    }
    let expires = wall
        .saturating_add(refresh::LIFETIME)
        .min(grant.claims.expires);
    let bytes = serde_json::to_vec(&bundle).map_err(|_| bad())?;
    let digest = refresh::digest(&bytes);
    let unchanged = digest == query.known;
    Ok((
        Reply {
            status: if unchanged {
                Status::Unchanged
            } else {
                Status::Current
            },
            issued: wall,
            expires,
            version,
            digest,
            len: if unchanged { 0 } else { bytes.len() },
        },
        if unchanged { Vec::new() } else { bytes },
    ))
}

pub(in crate::service::guest) struct Update {
    pub reply: Reply,
    pub bundle: Vec<u8>,
    pub requested_at: u64,
}

pub(in crate::service::guest) async fn fetch(
    mut io: Carrier,
    identity: &Identity,
    scope: Scope,
    known: [u8; 32],
    start: Instant,
    requested_at: u64,
) -> Result<Update> {
    let (handshake, hello) = Handshake::initiate(identity, scope.network)?;
    io.charge_control()?;
    io.enqueue(&hello)?;
    let mut frames = VecDeque::new();
    let challenge = next_frame(&mut io, &mut frames, start).await?;
    let query = Query {
        grant: scope.grant,
        index: scope.index,
        known,
    };
    let (mut channel, request) = handshake.query(
        identity,
        scope.network,
        scope.pin,
        &challenge,
        query,
        wall()?,
    )?;
    io.charge_control()?;
    io.enqueue(&request)?;
    let frame = next_frame(&mut io, &mut frames, start).await?;
    io.charge_control()?;
    let reply = channel.read_reply(scope.pin, &frame, wall()?)?;
    let mut bundle = Vec::with_capacity(reply.len);
    while bundle.len() < reply.len {
        let frame = next_frame(&mut io, &mut frames, start).await?;
        channel.read_chunk(&frame, reply.len - bundle.len(), &mut bundle)?;
    }
    if !frames.is_empty()
        || match reply.status {
            Status::Current => refresh::digest(&bundle) != reply.digest,
            Status::Unchanged => known == [0; 32] || known != reply.digest,
            Status::Revoked | Status::GuestRevoked => false,
        }
    {
        return Err(bad());
    }
    Ok(Update {
        reply,
        bundle,
        requested_at,
    })
}

async fn next_frame(
    io: &mut Carrier,
    frames: &mut VecDeque<Vec<u8>>,
    start: Instant,
) -> Result<Vec<u8>> {
    loop {
        if let Some(frame) = frames.pop_front() {
            return Ok(frame);
        }
        frames.extend(io.poll(start.elapsed().as_millis() as u64)?);
        if frames.is_empty() {
            std::future::poll_fn(|cx| io.poll_ready(cx)).await?;
            // A persistently readable partial socket must not starve the query deadline.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

fn bad() -> Error {
    Error::Invalid("BAD_GUEST_CREDENTIAL_STATE")
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Withdrawal {
    None,
    Grant,
    Guest,
}

pub(in crate::service::guest) struct Floor {
    path: PathBuf,
    scope: [u8; 32],
    version: [u64; 2],
    issued: u64,
    digest: [u8; 32],
    grant: [u8; 32],
    withdrawal: Withdrawal,
}

impl Floor {
    /// The running Guest owns the sequence journal lock, so only that process can replace this
    /// adjacent file. Missing or mismatched state is not a new floor after initialization.
    pub(in crate::service::guest) fn open(
        sequence: &Path,
        scope: Scope,
        initialize: bool,
    ) -> Result<Self> {
        let mut path = sequence.as_os_str().to_os_string();
        path.push(format!(".credential-{}", scope.index));
        let path = PathBuf::from(path);
        let mut bytes = [0; 103];
        bytes[..6].copy_from_slice(&scope.network);
        bytes[6..38].copy_from_slice(&scope.guest);
        bytes[38..70].copy_from_slice(&scope.pin);
        bytes[70..102].copy_from_slice(&scope.grant);
        bytes[102] = scope.index;
        let scope = refresh::digest(&bytes);
        let mut floor = Self {
            path,
            scope,
            version: [0; 2],
            issued: 0,
            digest: [0; 32],
            grant: [0; 32],
            withdrawal: Withdrawal::None,
        };
        if initialize {
            if floor.path.try_exists()? {
                return Err(bad());
            }
            floor.persist([0; 2], 0, [0; 32], [0; 32], Withdrawal::None)?;
        } else {
            let raw = protected(&floor.path, FLOOR_BYTES)?;
            if raw.len() != FLOOR_BYTES
                || raw[1..33] != scope
                || raw[FLOOR_DATA..] != refresh::digest(&raw[..FLOOR_DATA])
            {
                return Err(bad());
            }
            floor.withdrawal = match raw[0] {
                0 => Withdrawal::None,
                1 => Withdrawal::Grant,
                2 => Withdrawal::Guest,
                _ => return Err(bad()),
            };
            floor.version = [
                u64::from_be_bytes(raw[33..41].try_into().expect("checked width")),
                u64::from_be_bytes(raw[41..49].try_into().expect("checked width")),
            ];
            floor.issued = u64::from_be_bytes(raw[49..57].try_into().expect("checked width"));
            floor.digest.copy_from_slice(&raw[57..89]);
            floor.grant.copy_from_slice(&raw[89..FLOOR_DATA]);
        }
        Ok(floor)
    }

    pub(in crate::service::guest) fn terminal(&self) -> bool {
        self.withdrawal == Withdrawal::Guest
    }

    pub(in crate::service::guest) fn accept(
        &mut self,
        reply: Reply,
        grant: [u8; 32],
    ) -> Result<()> {
        let withdrawal = match reply.status {
            Status::Revoked => Withdrawal::Grant,
            Status::GuestRevoked => Withdrawal::Guest,
            _ => Withdrawal::None,
        };
        if (grant == [0; 32]) != (withdrawal != Withdrawal::None) {
            return Err(bad());
        }
        if self.terminal()
            || (withdrawal != Withdrawal::Guest && reply.version < self.version)
            || (withdrawal == Withdrawal::None
                && reply.version == self.version
                && (self.withdrawal != Withdrawal::None
                    || self.grant != grant
                    || reply.issued < self.issued
                    || (reply.issued == self.issued && self.digest != reply.digest)))
        {
            return Err(Error::Service(
                bee_core::ServiceError::GuestCredentialRollback,
            ));
        }
        if withdrawal != Withdrawal::None {
            // A disk error must still disable this process. Never mint eligibility until the
            // fresh proof and its floor have been durably replaced.
            self.withdrawal = withdrawal;
            self.version = self.version.max(reply.version);
        }
        if reply.version != self.version
            || reply.issued != self.issued
            || withdrawal != Withdrawal::None
        {
            let version = self.version.max(reply.version);
            self.persist(version, reply.issued, reply.digest, grant, withdrawal)?;
            self.version = version;
            self.issued = reply.issued;
            self.digest = reply.digest;
            self.grant = grant;
            self.withdrawal = withdrawal;
        }
        Ok(())
    }

    fn persist(
        &self,
        version: [u64; 2],
        issued: u64,
        digest: [u8; 32],
        grant: [u8; 32],
        withdrawal: Withdrawal,
    ) -> Result<()> {
        let parent = File::open(self.path.parent().ok_or_else(bad)?)?;
        let random = bee_core::random::<8>()?;
        let mut temporary = self.path.as_os_str().to_os_string();
        temporary.push(format!(".tmp-{:016x}", u64::from_be_bytes(random)));
        let temporary = PathBuf::from(temporary);
        let mut data = [0; FLOOR_BYTES];
        data[0] = withdrawal as u8;
        data[1..33].copy_from_slice(&self.scope);
        data[33..41].copy_from_slice(&version[0].to_be_bytes());
        data[41..49].copy_from_slice(&version[1].to_be_bytes());
        data[49..57].copy_from_slice(&issued.to_be_bytes());
        data[57..89].copy_from_slice(&digest);
        data[89..FLOOR_DATA].copy_from_slice(&grant);
        let checksum = refresh::digest(&data[..FLOOR_DATA]);
        data[FLOOR_DATA..].copy_from_slice(&checksum);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| -> Result<()> {
            file.write_all(&data)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &self.path)?;
            parent.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
}

#[derive(Clone, Copy)]
pub(in crate::service::guest) struct Scope {
    pub network: NetworkId,
    pub guest: [u8; 32],
    pub pin: [u8; 32],
    pub grant: [u8; 32],
    pub index: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_credential_client_reassembles_the_authenticated_bundle() {
        crate::runtime::handle().block_on(async {
            let start = Instant::now();
            let guest = Identity::generate().unwrap();
            let member = Identity::generate().unwrap();
            let scope = Scope {
                network: [1; 6],
                guest: guest.public(),
                pin: member.public(),
                grant: [4; 32],
                index: 2,
            };
            let bundle = (0..2_050).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let proof = bundle.as_slice();
            let (client, server) = crate::stream::lab_pair(0).unwrap();
            let answer = async {
                let mut server = Carrier::Lab(server);
                let mut frames = VecDeque::new();
                let hello = next_frame(&mut server, &mut frames, start).await?;
                let now = wall()?;
                let (handshake, challenge) =
                    Handshake::respond(&member, scope.network, &hello, now)?;
                server.enqueue(&challenge)?;
                let request = next_frame(&mut server, &mut frames, start).await?;
                let (mut channel, held_key, query) =
                    handshake.accept(scope.network, &request, now)?;
                assert_eq!(held_key, scope.guest);
                assert_eq!((query.grant, query.index), (scope.grant, scope.index));
                let reply = Reply {
                    status: Status::Current,
                    issued: now,
                    expires: now + refresh::LIFETIME,
                    version: [1, 42],
                    digest: refresh::digest(proof),
                    len: proof.len(),
                };
                server.enqueue(&channel.reply(&member, reply)?)?;
                for chunk in proof.chunks(bee_wire::guest::refresh::CHUNK_BYTES) {
                    server.enqueue(&channel.chunk(chunk)?)?;
                }
                while server.queued_frames() > 0 {
                    server.poll(start.elapsed().as_millis() as u64)?;
                    tokio::task::yield_now().await;
                }
                Ok::<_, Error>(())
            };
            let (update, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::try_join!(
                    fetch(Carrier::Lab(client), &guest, scope, [0; 32], start, 0),
                    answer
                )
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(update.bundle, bundle);
            assert_eq!(update.reply.version, [1, 42]);
        });
    }

    #[test]
    fn guest_credential_floor_survives_restart_and_revocation() {
        let dir = std::env::temp_dir().join(format!(
            "bee-credential-{:016x}",
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        let sequence = dir.join("sequence");
        let scope = Scope {
            network: [1; 6],
            guest: [2; 32],
            pin: [3; 32],
            grant: [4; 32],
            index: 0,
        };
        let current = Reply {
            status: Status::Current,
            issued: 110,
            expires: 140,
            version: [1, 19],
            digest: [7; 32],
            len: 1,
        };
        Floor::open(&sequence, scope, true)
            .unwrap()
            .accept(current, scope.grant)
            .unwrap();
        let mut floor = Floor::open(&sequence, scope, false).unwrap();
        assert!(
            floor
                .accept(
                    Reply {
                        version: [1, 18],
                        issued: 111,
                        ..current
                    },
                    scope.grant
                )
                .is_err()
        );
        assert!(
            floor
                .accept(
                    Reply {
                        issued: 109,
                        ..current
                    },
                    scope.grant
                )
                .is_err()
        );
        assert!(
            floor
                .accept(
                    Reply {
                        digest: [8; 32],
                        ..current
                    },
                    scope.grant
                )
                .is_err()
        );
        assert!(
            floor
                .accept(
                    Reply {
                        issued: 111,
                        ..current
                    },
                    [55; 32]
                )
                .is_err()
        );
        floor
            .accept(
                Reply {
                    issued: 111,
                    digest: [55; 32],
                    ..current
                },
                scope.grant,
            )
            .unwrap();
        let other_identity = Scope {
            guest: [9; 32],
            ..scope
        };
        assert!(Floor::open(&sequence, other_identity, false).is_err());
        let other_grant = Scope {
            grant: [11; 32],
            ..scope
        };
        assert!(Floor::open(&sequence, other_grant, false).is_err());
        let persisted = dir.join("sequence.credential-0");
        std::fs::copy(&persisted, dir.join("sequence.credential-1")).unwrap();
        let other_cap = Scope { index: 1, ..scope };
        assert!(Floor::open(&sequence, other_cap, false).is_err());
        floor
            .accept(
                Reply {
                    status: Status::Revoked,
                    digest: [0; 32],
                    len: 0,
                    ..current
                },
                [0; 32],
            )
            .unwrap();
        let mut restarted = Floor::open(&sequence, scope, false).unwrap();
        assert!(restarted.accept(current, scope.grant).is_err());
        let next = Reply {
            version: [2, 20],
            issued: 120,
            ..current
        };
        restarted.accept(next, [12; 32]).unwrap();
        restarted
            .accept(
                Reply {
                    status: Status::GuestRevoked,
                    digest: [0; 32],
                    len: 0,
                    ..next
                },
                [0; 32],
            )
            .unwrap();
        let mut restarted = Floor::open(&sequence, scope, false).unwrap();
        assert!(restarted.terminal());
        assert!(
            restarted
                .accept(
                    Reply {
                        version: [2, 21],
                        ..next
                    },
                    [13; 32]
                )
                .is_err()
        );
        let mut damaged = std::fs::read(&persisted).unwrap();
        damaged[0] ^= 1;
        std::fs::write(&persisted, damaged).unwrap();
        assert!(Floor::open(&sequence, scope, false).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
