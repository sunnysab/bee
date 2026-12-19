//! 跨网声明的持久水位、分歧和拒绝状态。
//!
//! 调用方先验证声明签名及签发资格，传入稳定的声明范围标识；更新后必须先
//! 持久化本状态，再发布任何授权视图。读取或持久化失败时须关闭对应关系。

use super::{OpId, State};
use crate::RpcFailure;
use crate::peering::GrantPurpose;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

/// 水位表最多保留的范围数，拒绝和暂停不会被自动淘汰。
pub const MAX_PEERING_OBSERVATIONS: usize = 1024;
const ROW: usize = 32 + 16 + 32 + 1 + 16 + 32;
/// 持久化编码的最大字节数。
pub const MAX_PEERING_OBSERVATIONS_BYTES: usize = 6 + MAX_PEERING_OBSERVATIONS * ROW + 32;
const BAD: Error = Error::Decode(crate::DecodeError::InvalidValue {
    field: "peering observations",
    reason: "invalid observation data or store encoding",
});

/// 声明流的稳定身份。scope 是准入组等稳定标识，而非会随版本变化的 CIDR 摘要。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeeringObservationKey {
    pub publisher: [u8; 6],
    pub recipient: [u8; 6],
    pub direction: GrantPurpose,
    pub scope: [u8; 32],
}

impl PeeringObservationKey {
    /// 返回用于 PeeringApproval.import_key 的规范标识。
    pub fn digest(&self) -> Result<[u8; 32]> {
        if self.publisher == [0; 6]
            || self.recipient == [0; 6]
            || self.publisher == self.recipient
            || self.scope == [0; 32]
        {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering observation key",
                reason: "networks and scope must be nonzero and networks distinct",
            }));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"bee-peering-observation-key-v1\0");
        hash.update(&self.publisher);
        hash.update(&self.recipient);
        hash.update(&[self.direction as u8]);
        hash.update(&self.scope);
        Ok(*hash.finalize().as_bytes())
    }
}

/// 发布代次和声明版本按照字典序递增。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeeringVersion {
    pub generation: u64,
    pub version: u64,
}
impl PeeringVersion {
    fn valid(self) -> bool {
        self.generation != 0 && self.version != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    version: PeeringVersion,
    digest: [u8; 32],
    paused: bool,
    denied: Option<(PeeringVersion, OpId)>,
}

/// 拒绝保留批准操作的 CAS 水位，即使通告过期也不会自动解除。
#[derive(Clone, Default)]
pub struct PeeringObservationStore {
    entries: BTreeMap<[u8; 32], Entry>,
}

impl PeeringObservationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 调用前必须验证声明及其签发者资格。返回 true 表示检测到同版本异文。
    /// 新版声明先关闭整范围；新声明批准前不保留旧权限。
    pub fn observe(
        &mut self,
        key: PeeringObservationKey,
        version: PeeringVersion,
        digest: [u8; 32],
        governance: &State,
    ) -> Result<bool> {
        let key = key.digest()?;
        if !version.valid() || digest == [0; 32] {
            return Err(BAD);
        }
        let approval = governance.peering_approval(&key);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_PEERING_OBSERVATIONS {
            return Err(Error::Invalid("PEERING_OBSERVATION_CAPACITY"));
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            self.entries.insert(
                key,
                Entry {
                    version,
                    digest,
                    paused: false,
                    denied: None,
                },
            );
            return Ok(false);
        };
        if version < entry.version {
            return Err(Error::Sequence(crate::SequenceError::StaleSequence));
        }
        if version == entry.version {
            if digest != entry.digest {
                entry.paused = true;
            }
            return Ok(entry.paused);
        }
        if entry.denied.is_none()
            && let Some(approval) = approval
        {
            entry.denied = Some((entry.version, approval.op));
        }
        entry.version = version;
        entry.digest = digest;
        entry.paused = false;
        Ok(false)
    }

    /// 持久保留整范围拒绝；调用方须先验证拒绝事实及其签发者。
    pub fn deny(&mut self, key: PeeringObservationKey, governance: &State) -> Result<()> {
        let key = key.digest()?;
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or(Error::Invalid("PEERING_UNKNOWN_SCOPE"))?;
        let op = governance
            .peering_approval(&key)
            .map_or(OpId::NONE, |a| a.op);
        // 后续拒绝提高水位，旧批准不能解除较新的拒绝。
        entry.denied = Some((entry.version, op));
        Ok(())
    }

    /// 显式解除拒绝：必须引用拒绝时的治理操作，并批准更高的当前版本。
    pub fn clear_denial(&mut self, key: PeeringObservationKey, governance: &State) -> Result<()> {
        let key = key.digest()?;
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or(Error::Invalid("PEERING_UNKNOWN_SCOPE"))?;
        let (floor, op) = entry.denied.ok_or(Error::Invalid("PEERING_NO_DENIAL"))?;
        let approval = governance
            .peering_approval(&key)
            .ok_or(Error::Rpc(RpcFailure::PeeringApprovalRequired))?;
        let a = &approval.approval;
        if entry.paused
            || !a.enabled
            || a.expected_op != op
            || entry.version <= floor
            || (a.generation, a.version) != (entry.version.generation, entry.version.version)
            || a.digest != entry.digest
        {
            return Err(Error::Invalid("PEERING_CLEAR_DENIED"));
        }
        entry.denied = None;
        Ok(())
    }

    /// 仅判定版本与治理引用；签名、有效期和本地范围仍由调用方检查。
    pub fn permits(&self, key: PeeringObservationKey, governance: &State) -> bool {
        let Ok(key) = key.digest() else {
            return false;
        };
        let Some(entry) = self.entries.get(&key) else {
            return false;
        };
        let Some(approval) = governance.peering_approval(&key) else {
            return false;
        };
        let a = &approval.approval;
        !entry.paused
            && entry.denied.is_none()
            && a.enabled
            && a.digest == entry.digest
            && (a.generation, a.version) == (entry.version.generation, entry.version.version)
    }

    pub fn highest_seen(
        &self,
        key: PeeringObservationKey,
    ) -> Option<(PeeringVersion, [u8; 32], bool)> {
        self.entries
            .get(&key.digest().ok()?)
            .map(|e| (e.version, e.digest, e.paused))
    }

    /// 从文件读取已持久化状态；缺失文件和损坏均返回错误。
    pub fn load(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.take((MAX_PEERING_OBSERVATIONS_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        Self::decode(&bytes)
    }

    /// 同目录原子替换并同步文件和目录；失败后调用方须关闭受影响的关系。
    /// Windows 目录刷新使用目录句柄的 `sync_all`，不承诺与 POSIX `fsync` 等价的断电持久性。
    /// 路径必须由单一写入者管理，不允许并发写入或回滚文件。
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = crate::random::<16>()?;
        let temp = parent.join(format!(".peering-{:032x}.tmp", u128::from_be_bytes(name)));
        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(&temp)?;
        let result = (|| -> Result<()> {
            file.write_all(&self.encode())?;
            file.sync_all()?;
            std::fs::rename(&temp, path)?;
            crate::sync_directory(parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }

    /// 编码为 PEO1、条目数、按 key 排序的定长记录和 BLAKE3 校验。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"PEO1".to_vec();
        out.extend((self.entries.len() as u16).to_be_bytes());
        for (key, e) in &self.entries {
            out.extend(key);
            out.extend(e.version.generation.to_be_bytes());
            out.extend(e.version.version.to_be_bytes());
            out.extend(e.digest);
            out.push(u8::from(e.paused) | (u8::from(e.denied.is_some()) << 1));
            let (v, op) = e.denied.unwrap_or((
                PeeringVersion {
                    generation: 0,
                    version: 0,
                },
                OpId::NONE,
            ));
            out.extend(v.generation.to_be_bytes());
            out.extend(v.version.to_be_bytes());
            out.extend_from_slice(op.as_bytes());
        }
        let checksum = blake3::hash(&out);
        out.extend(checksum.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 38
            || bytes.len() > MAX_PEERING_OBSERVATIONS_BYTES
            || &bytes[..4] != b"PEO1"
        {
            return Err(BAD);
        }
        let count = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        if count > MAX_PEERING_OBSERVATIONS || bytes.len() != 6 + count * ROW + 32 {
            return Err(BAD);
        }
        let end = bytes.len() - 32;
        if blake3::hash(&bytes[..end]).as_bytes() != &bytes[end..] {
            return Err(BAD);
        }
        let mut entries = BTreeMap::new();
        let mut last = None;
        for row in bytes[6..end].as_chunks::<ROW>().0 {
            let key: [u8; 32] = row[..32].try_into().map_err(|_| BAD)?;
            let num = |p| u64::from_be_bytes(row[p..p + 8].try_into().expect("定长记录"));
            let version = PeeringVersion {
                generation: num(32),
                version: num(40),
            };
            let digest = row[48..80].try_into().map_err(|_| BAD)?;
            let flags = row[80];
            let dv = PeeringVersion {
                generation: num(81),
                version: num(89),
            };
            let op = OpId::from_bytes(row[97..129].try_into().map_err(|_| BAD)?);
            if key == [0; 32]
                || last.is_some_and(|previous| previous >= key)
                || !version.valid()
                || digest == [0; 32]
                || flags > 3
            {
                return Err(BAD);
            }
            let denied = if flags & 2 != 0 {
                if !dv.valid() || dv > version {
                    return Err(BAD);
                }
                Some((dv, op))
            } else {
                if dv.generation != 0 || dv.version != 0 || op != OpId::NONE {
                    return Err(BAD);
                }
                None
            };
            entries.insert(
                key,
                Entry {
                    version,
                    digest,
                    paused: flags & 1 != 0,
                    denied,
                },
            );
            last = Some(key);
        }
        Ok(Self { entries })
    }
}

#[cfg(test)]
#[path = "peering_observation_tests.rs"]
mod tests;
