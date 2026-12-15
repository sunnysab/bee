//! 每条链路只保存最近一组许可。配置文件决定允许恢复的授权范围。
use super::{Node, hex};
use crate::{fs::read_protected, peering::DynamicLinkConfig};
use bee_core::{
    Error, Result,
    peering::transit::{TRANSIT_GRANT_BYTES, TransitGrant},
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
) -> Result<()> {
    if config.transit_grants.is_empty() {
        return Ok(());
    }
    let key = node
        .dynamic_link_id(&config.local_grant, &config.trust)?
        .context()?
        .bytes();
    let bytes = match read_protected(&path(dir, &key), 16 * TRANSIT_GRANT_BYTES) {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let (records, tail) = bytes.as_chunks::<TRANSIT_GRANT_BYTES>();
    if records.is_empty() || !tail.is_empty() {
        return Err(Error::Invalid("PEERING_BAD_TRANSIT_LENGTH"));
    }
    for record in records {
        if let Err(error) =
            TransitGrant::decode(record).and_then(|grant| node.restore_transit(config, grant, wall))
        {
            node.record_drop(error);
        }
    }
    Ok(())
}

fn save(dir: &Path, key: &Key, grants: &[TransitGrant]) -> Result<()> {
    let target = path(dir, key);
    let temp = dir.join(format!(".transit-{}", hex(&bee_core::random::<16>()?)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result: Result<()> = (|| {
        for grant in grants {
            file.write_all(&grant.encode()?)?;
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
                    link.transit_dirty = true;
                }
            }
        }
        let updates: Vec<_> = node
            .peering
            .dynamic_links
            .iter_mut()
            .filter_map(|(&key, link)| {
                std::mem::take(&mut link.transit_dirty).then(|| {
                    (
                        key,
                        link.transit_grants
                            .iter()
                            .map(|grant| grant.original().clone())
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
