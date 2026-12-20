//! 每条链路只保存最近一组许可。配置文件决定允许恢复的授权范围。
use super::{Node, hex};
use crate::{fs::read_protected, peering::DynamicLinkConfig};
use bee_core::{
    Error, Result,
    peering::transit::{
        TRANSIT_GRANT_BYTES, TRANSIT_WITHDRAWAL_BYTES, TransitGrant, TransitWithdrawal,
    },
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use tokio::task::JoinHandle;

type Key = [u8; 32];

fn path(dir: &Path, key: &Key) -> PathBuf {
    dir.join(format!("transit-{}.ptg", hex(key)))
}

pub(super) fn restore(
    node: &mut Node,
    dir: &Path,
    config: &mut DynamicLinkConfig,
    wall: u64,
) -> Result<Vec<TransitWithdrawal>> {
    let mut withdrawals = Vec::new();
    if config.transit_grants.is_empty() {
        return Ok(withdrawals);
    }
    let key = node
        .dynamic_link_id(&config.local_grant, &config.trust)?
        .context()?
        .bytes();
    let bytes = match read_protected(
        &path(dir, &key),
        16 * (TRANSIT_GRANT_BYTES + TRANSIT_WITHDRAWAL_BYTES),
    ) {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(withdrawals),
        result => result?,
    };
    let mut remaining = bytes.as_slice();
    let bad = Error::Invalid("PEERING_BAD_TRANSIT_LENGTH");
    for _ in 0..16 {
        let Some((record, tail)) = remaining.split_first_chunk::<TRANSIT_GRANT_BYTES>() else {
            return Err(bad);
        };
        let grant = TransitGrant::decode(record)?;
        remaining = tail;
        if TransitWithdrawal::is_notice(remaining) {
            let Some((record, tail)) = remaining.split_first_chunk::<TRANSIT_WITHDRAWAL_BYTES>()
            else {
                return Err(bad);
            };
            let notice = TransitWithdrawal::decode(record)?;
            notice.verify(&grant)?;
            if config
                .transit_grants
                .iter()
                .any(|current| current.issuer == grant.issuer && notice.matches(current))
            {
                withdrawals.push(notice);
            }
            remaining = tail;
        }
        if let Err(error) = node.restore_transit(config, grant, wall) {
            node.record_drop(error);
        }
        if remaining.is_empty() {
            return Ok(withdrawals);
        }
    }
    Err(bad)
}

fn save(dir: &Path, key: &Key, grants: &[(TransitGrant, Option<TransitWithdrawal>)]) -> Result<()> {
    let target = path(dir, key);
    let temp = dir.join(format!(".transit-{}", hex(&bee_core::random::<16>()?)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result: Result<()> = (|| {
        for (grant, withdrawal) in grants {
            file.write_all(&grant.encode()?)?;
            if let Some(notice) = withdrawal {
                file.write_all(&notice.encode())?;
            }
        }
        file.sync_all()?;
        fs::rename(&temp, target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[derive(Default)]
pub(super) struct Writer {
    task: Option<JoinHandle<Vec<(Key, Error)>>>,
}

impl Writer {
    pub(super) async fn flush(&mut self, node: &mut Node, dir: &Path, closing: bool) -> Result<()> {
        if let Some(task) = &self.task {
            if !closing && !task.is_finished() {
                return Ok(());
            }
            for (key, error) in self.finish().await? {
                node.record_drop(error);
                if let Some(link) = node.peering.dynamic_links.get_mut(&key) {
                    link.governance.transit_dirty = true;
                }
            }
        }
        let updates: Vec<_> = node
            .peering
            .dynamic_links
            .iter_mut()
            .filter_map(|(&key, link)| {
                std::mem::take(&mut link.governance.transit_dirty).then(|| {
                    (
                        key,
                        link.transit_grants
                            .iter()
                            .enumerate()
                            .map(|(index, grant)| {
                                // 本机停用由治理视图重建，接收方需要保留对端签名。
                                let notice = link
                                    .governance
                                    .transit_withdrawals
                                    .get(&index)
                                    .filter(|_| grant.subject != link.local_grant.subject)
                                    .cloned();
                                (grant.original().clone(), notice)
                            })
                            .collect::<Vec<_>>(),
                    )
                })
            })
            .collect();
        if updates.is_empty() {
            return Ok(());
        }
        let dir = dir.to_owned();
        self.task = Some(tokio::task::spawn_blocking(move || {
            updates
                .into_iter()
                .filter_map(|(key, grants)| save(&dir, &key, &grants).err().map(|e| (key, e)))
                .collect()
        }));
        if closing && let Some((_, error)) = self.finish().await?.pop() {
            return Err(error);
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<Vec<(Key, Error)>> {
        self.task
            .take()
            .expect("写入任务已启动")
            .await
            .map_err(|_| Error::Invalid("TRANSIT_STORE_FAILED"))
    }
}
