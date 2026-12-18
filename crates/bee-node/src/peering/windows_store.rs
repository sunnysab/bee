//! Windows 上由私有目录及独占锁保护的 peering 票据。

use super::{Error, PeeringTrust, Result, load_ticket, ticket_name};
use bee_local_config::ProtectedDir;
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Write},
    path::Path,
};

pub(super) struct TicketStore {
    _lock: File,
    directory: ProtectedDir,
    name: String,
    saved_revision: Option<u64>,
    failed: bool,
}

fn open_or_create(directory: &ProtectedDir, name: &OsStr) -> io::Result<File> {
    match directory.open_file(name, true) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match directory.create_file(name) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    directory.open_file(name, true)
                }
                result => result,
            }
        }
        result => result,
    }
}

impl TicketStore {
    pub(super) fn open(path: &Path, trust: &mut PeeringTrust) -> Result<Self> {
        let directory = ProtectedDir::open(path)?;
        let name = ticket_name(trust);
        let lock =
            open_or_create(&directory, OsStr::new(&format!("{name}.lock"))).map_err(|error| {
                use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) {
                    Error::Rpc(bee_core::RpcFailure::PeeringTicketStoreLocked)
                } else {
                    error.into()
                }
            })?;
        lock.try_lock()
            .map_err(|_| Error::Rpc(bee_core::RpcFailure::PeeringTicketStoreLocked))?;
        let saved_revision = match directory.open_file(OsStr::new(&format!("{name}.ticket")), false)
        {
            Ok(file) => Some(load_ticket(file, trust)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let mut store = Self {
            _lock: lock,
            directory,
            name,
            saved_revision,
            failed: false,
        };
        store.save(trust)?;
        Ok(store)
    }

    pub(super) fn save(&mut self, trust: &PeeringTrust) -> Result<()> {
        if self.failed {
            return Err(Error::Rpc(
                bee_core::RpcFailure::PeeringTicketStoreReopenRequired,
            ));
        }
        let Some(ticket) = trust.known_ticket() else {
            return Ok(());
        };
        let revision = Some(ticket.claims.revision);
        if revision == self.saved_revision {
            return Ok(());
        }
        let bytes = ticket.encode()?;
        let staging = format!("{}.next", self.name);
        let destination = format!("{}.ticket", self.name);
        let staging = OsStr::new(&staging);
        let destination = OsStr::new(&destination);
        self.failed = true;
        // 重开时可以丢弃崩溃前遗留的暂存内容；只从已发布的票据恢复 revision。
        let mut file = open_or_create(&self.directory, staging)?;
        file.set_len(0)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        self.directory
            .publish(staging, destination, self.saved_revision.is_some())?;
        self.saved_revision = revision;
        self.failed = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::{
        identity::Identity,
        membership::{Ticket, TicketClaims},
    };
    use std::{fs, path::PathBuf};

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let nonce = u64::from_be_bytes(bee_core::random().unwrap());
            let path = std::env::current_dir()
                .unwrap()
                .join(format!("bee-peering-test-{nonce:x}"));
            ProtectedDir::create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn locked_reopen_ignores_staging_and_preserves_signed_revision() {
        let dir = Directory::new();
        let root = Identity::generate().unwrap();
        let local = Identity::generate().unwrap();
        let remote = Identity::generate().unwrap();
        let pin =
            PeeringTrust::new(([1; 6], local.id()), ([2; 6], remote.id()), root.public()).unwrap();
        let ticket = |revision| {
            Ticket::sign(
                TicketClaims {
                    network: [2; 6],
                    subject: remote.public(),
                    revision,
                    not_before: 0,
                    expires: u64::MAX,
                    relay: false,
                    data: true,
                    revoked: false,
                },
                &root,
            )
            .unwrap()
        };
        let mut trust = pin.clone();
        trust.observe_ticket(ticket(1)).unwrap();
        let store = TicketStore::open(&dir.0, &mut trust).unwrap();
        assert!(matches!(
            TicketStore::open(&dir.0, &mut pin.clone()),
            Err(Error::Rpc(bee_core::RpcFailure::PeeringTicketStoreLocked))
        ));
        let staged = format!("{}.next", ticket_name(&pin));
        store
            .directory
            .create_file(OsStr::new(&staged))
            .unwrap()
            .write_all(b"partial")
            .unwrap();
        drop(store);

        let mut trust = pin.clone();
        let mut store = TicketStore::open(&dir.0, &mut trust).unwrap();
        assert_eq!(trust.known_ticket().unwrap().claims.revision, 1);
        let second = ticket(2);
        trust.observe_ticket(second.clone()).unwrap();
        store.save(&trust).unwrap();
        drop(store);

        let mut trust = pin;
        let _store = TicketStore::open(&dir.0, &mut trust).unwrap();
        assert_eq!(trust.known_ticket(), Some(&second));
        assert!(!dir.0.join(staged).exists());
    }
}
