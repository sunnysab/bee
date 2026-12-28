//! 本地管理请求的有界持久记录。
use super::mgmt_api::Unique;
#[cfg(target_os = "linux")]
use crate::fs::read_protected as protected;
use crate::management_rpc::Method;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bee_control_protocol::{
    Message,
    proto::{Response, response::Outcome},
};
use bee_core::RpcFailure;
use bee_core::{Error, Result};
#[cfg(windows)]
use bee_local_config::ProtectedDir;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::Write, path::Path, sync::Arc};
#[cfg(target_os = "linux")]
use std::{
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};

const LIMIT: usize = 4096;
const MAX_OUTCOME: usize = 2048;
const MAX_FILE: usize = 10 * 1024 * 1024;
const WINDOW: u64 = 86_400;
const CORRUPT: Error = Error::Invalid("REQUEST_JOURNAL_CORRUPT");

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub digest: [u8; 32],
    pub created: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protobuf: bool,
    pub outcome: Option<Stored>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    version: u8,
    network: [u8; 6],
    owner: [u8; 32],
    #[serde(deserialize_with = "deserialize_records", serialize_with = "serialize_records")]
    records: Arc<BTreeMap<String, Record>>,
}

// 旧日志是信封对象，新回执只保存去除敏感字段的 Protobuf 分支。
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum Stored {
    Protobuf(String),
    Legacy(#[serde(deserialize_with = "legacy_outcome")] Value),
}
fn legacy_outcome<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Value, D::Error> {
    Unique::deserialize(d).map(|v| v.0)
}
impl Stored {
    pub fn from_response(response: &Response) -> Self {
        let mut reply = response.outcome.clone().expect("管理响应必须有结果分支");
        match &mut reply {
            Outcome::TicketsIssue(value) | Outcome::TicketsRevoke(value) => value.ticket = None,
            Outcome::RejoinPrepare(value) => value.request = None,
            _ => {}
        }
        let mut bytes = Vec::with_capacity(reply.encoded_len());
        reply.encode(&mut bytes);
        Self::Protobuf(STANDARD.encode(bytes))
    }
    pub fn reply(&self, method: Method) -> Result<Outcome> {
        let meta = bee_control_protocol::method_meta(method.as_str()).ok_or(CORRUPT)?;
        let response = match self {
            Self::Protobuf(text) => {
                let bytes = STANDARD.decode(text).map_err(|_| CORRUPT)?;
                let parsed = bee_control_protocol::schema::parse_wire_message(
                    bee_control_protocol::schema::schema(),
                    "bee.control.Response",
                    &bytes,
                )
                .map_err(|_| CORRUPT)?;
                if parsed.fields.len() != 1
                    || !parsed.fields.contains_key(&2) && !parsed.fields.contains_key(&(meta.result_field as i32))
                {
                    return Err(CORRUPT);
                }
                Response::decode(bytes.as_slice()).map_err(|_| CORRUPT)?
            }
            #[cfg(target_os = "linux")]
            Self::Legacy(value) => {
                let mut value = value.clone();
                value["id"] = Value::String("journal".into());
                bee_control_json::response_from_value(Some(meta), &value).map_err(|_| CORRUPT)?
            }
            #[cfg(windows)]
            Self::Legacy(_) => return Err(CORRUPT),
        };
        response.outcome.ok_or(CORRUPT)
    }
}

fn serialize_records<S: serde::Serializer>(
    records: &Arc<BTreeMap<String, Record>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    records.as_ref().serialize(serializer)
}

fn deserialize_records<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Arc<BTreeMap<String, Record>>, D::Error> {
    struct Records;
    impl<'de> serde::de::Visitor<'de> for Records {
        type Value = BTreeMap<String, Record>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("有界请求记录")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
            let mut records = BTreeMap::new();
            while let Some((key, record)) = map.next_entry::<String, Record>()? {
                if records.len() >= LIMIT || records.insert(key, record).is_some() {
                    return Err(serde::de::Error::custom("请求记录重复或超限"));
                }
            }
            Ok(records)
        }
    }
    deserializer.deserialize_map(Records).map(Arc::new)
}

/// 已退役 guest.grant / guest.revoke 的持久回执只读结构：公开协议已移除字段 63/64，
/// 这里仅按严格 protobuf 字段与 ObjectCommit 结构校验旧记录，不参与请求分派或回放。
fn retired_guest_receipt(bytes: &[u8]) -> bool {
    use bee_control_protocol::schema::{ParsedValue, parse_wire_message, schema};
    fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
        let mut value = 0u64;
        for index in 0..10 {
            let byte = *bytes.get(*at)?;
            *at += 1;
            if index == 9 && byte > 1 {
                return None;
            }
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    let mut at = 0;
    let Some(tag) = varint(bytes, &mut at) else {
        return false;
    };
    let field = u32::try_from(tag >> 3).ok();
    if tag & 7 != 2 || !matches!(field, Some(63 | 64)) {
        return false;
    }
    let Some(len) = varint(bytes, &mut at).and_then(|len| usize::try_from(len).ok()) else {
        return false;
    };
    if bytes.len().checked_sub(at) != Some(len) {
        return false;
    }
    let payload = &bytes[at..];
    let Ok(parsed) = parse_wire_message(schema(), "bee.control.ObjectCommit", payload) else {
        return false;
    };
    parsed.fields.len() == 2
        && matches!(
            parsed.fields.get(&1).map(Vec::as_slice),
            Some([ParsedValue::Bytes(id)]) if id.len() == 32 && id.iter().any(|byte| *byte != 0)
        )
        && matches!(parsed.fields.get(&2).map(Vec::as_slice), Some([ParsedValue::I32(1)]))
}

fn valid_outcome(outcome: &Stored) -> bool {
    let outcome = match outcome {
        Stored::Protobuf(text) => {
            return STANDARD.decode(text).is_ok_and(|bytes| {
                bee_control_protocol::schema::parse_wire_message(
                    bee_control_protocol::schema::schema(),
                    "bee.control.Response",
                    &bytes,
                )
                .is_ok_and(|msg| msg.fields.len() == 1)
                    || retired_guest_receipt(&bytes)
            });
        }
        Stored::Legacy(value) => value,
    };
    let Some(response) = outcome.as_object() else {
        return false;
    };
    if response.len() != 3 || response.get("v") != Some(&Value::from(1)) || response.get("id") != Some(&Value::Null) {
        return false;
    }
    match (response.get("result"), response.get("error")) {
        (Some(result), None) => result.is_object(),
        (None, Some(error)) => error.as_object().is_some_and(|error| {
            (3..=5).contains(&error.len())
                && error
                    .keys()
                    .all(|key| matches!(key.as_str(), "code" | "reason" | "message" | "retryable" | "details"))
                && error.get("code").is_some_and(Value::is_string)
                && error.get("reason").is_none_or(Value::is_string)
                && error.get("message").is_some_and(Value::is_string)
                && error.get("retryable").is_some_and(Value::is_boolean)
        }),
        _ => false,
    }
}

pub(super) struct Journal {
    #[cfg(windows)]
    dir: ProtectedDir,
    #[cfg(target_os = "linux")]
    dir: File,
    #[cfg(target_os = "linux")]
    path: PathBuf,
    _lock: File,
    contents: Contents,
    initialized: bool,
    poisoned: bool,
}

pub(super) fn identity(network: &[u8; 6], principal: &[u8; 32], method: &str, key: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"bee-request-journal-key-v1\0");
    for part in [
        network.as_slice(),
        principal.as_slice(),
        method.as_bytes(),
        key.as_bytes(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    crate::management_rpc::hex(&hash.finalize())
}

impl Journal {
    pub fn open(parent: &Path, network: [u8; 6], owner: [u8; 32]) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let (dir, path, lock, existing) = {
            let parent = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(parent)?;
            let metadata = parent.metadata()?;
            if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
                return Err(Error::Invalid("UNSAFE_REQUEST_JOURNAL"));
            }
            let directory = PathBuf::from(format!("/proc/self/fd/{}/management-requests", parent.as_raw_fd()));
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => parent.sync_all()?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&directory)?;
            let metadata = dir.metadata()?;
            if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
                return Err(Error::Invalid("UNSAFE_REQUEST_JOURNAL"));
            }
            let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path.join("lock"))?;
            let metadata = lock.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.mode() & 0o077 != 0
            {
                return Err(Error::Invalid("UNSAFE_REQUEST_JOURNAL"));
            }
            lock.try_lock().map_err(|_| Error::Invalid("REQUEST_JOURNAL_LOCKED"))?;
            let tmp = path.join("tmp");
            match fs::symlink_metadata(&tmp) {
                Ok(_) => {
                    protected(&tmp, MAX_FILE)?;
                    fs::remove_file(&tmp)?;
                    dir.sync_all()?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            let target = path.join("records.json");
            let existing = protected(&target, MAX_FILE);
            (dir, path, lock, existing)
        };
        #[cfg(windows)]
        let (dir, lock, existing) = {
            use std::io::Read;
            let (dir, created) = ProtectedDir::open(parent)?.child("management-requests".as_ref())?;
            let lock = super::lock_private(&dir, "REQUEST_JOURNAL_LOCKED")?;
            // 已有目录丢失正式记录时不能从空日志重新开始。临时文件从未发布，不代表已提交的 intent。
            let existing = if created {
                Err(Error::Io(std::io::ErrorKind::NotFound.into()))
            } else {
                let file = dir.open_file("records.json".as_ref(), false).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        Error::Invalid("REQUEST_JOURNAL_MISSING")
                    } else {
                        error.into()
                    }
                })?;
                let len = file.metadata()?.len();
                if len > MAX_FILE as u64 {
                    return Err(CORRUPT);
                }
                let mut bytes = Vec::with_capacity(len as usize);
                file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 != len {
                    return Err(CORRUPT);
                }
                Ok(bytes)
            };
            (dir, lock, existing)
        };
        let (contents, created) = match existing {
            Ok(bytes) => {
                let contents: Contents = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
                if contents.version != 1
                    || contents.network != network
                    || contents.owner != owner
                    || contents.records.len() > LIMIT
                {
                    return Err(CORRUPT);
                }
                #[cfg(windows)]
                if contents
                    .records
                    .values()
                    .any(|r| !r.protobuf || matches!(r.outcome, Some(Stored::Legacy(_))))
                {
                    return Err(CORRUPT);
                }
                for (key, record) in contents.records.iter() {
                    if key.len() != 64
                        || !key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        || record.outcome.as_ref().is_some_and(|outcome| {
                            !valid_outcome(outcome)
                                || serde_json::to_vec(outcome).map_or(true, |v| v.len() > MAX_OUTCOME)
                        })
                    {
                        return Err(CORRUPT);
                    }
                }
                (contents, false)
            }
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => (
                Contents {
                    version: 1,
                    network,
                    owner,
                    records: Arc::new(BTreeMap::new()),
                },
                true,
            ),
            Err(error) => return Err(error),
        };
        let mut journal = Self {
            dir,
            #[cfg(target_os = "linux")]
            path,
            _lock: lock,
            contents,
            initialized: !created,
            poisoned: false,
        };
        #[cfg(windows)]
        if !created {
            match journal.dir.open_for_rename("tmp".as_ref()) {
                Ok(file) if file.metadata()?.len() <= MAX_FILE as u64 => ProtectedDir::discard(&file)?,
                Ok(_) => return Err(CORRUPT),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        if created {
            journal.persist()?;
        }
        Ok(journal)
    }

    pub fn run_write(&mut self, operation: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let records = self.contents.records.clone();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| operation(self))) {
            Ok(result) => result,
            Err(_) => {
                self.contents.records = records;
                self.poisoned = true;
                Err(Error::Invalid("REQUEST_JOURNAL_UNAVAILABLE"))
            }
        }
    }

    pub fn view(&self) -> Arc<BTreeMap<String, Record>> {
        Arc::clone(&self.contents.records)
    }

    pub fn healthy(&self) -> bool {
        !self.poisoned
    }

    pub fn get(&self, key: &str, wall: u64) -> Option<&Record> {
        Self::get_view(&self.contents.records, key, wall)
    }

    pub fn get_view<'a>(records: &'a BTreeMap<String, Record>, key: &str, wall: u64) -> Option<&'a Record> {
        records
            .get(key)
            .filter(|record| record.outcome.is_none() || wall < record.created.saturating_add(WINDOW))
    }

    pub fn begin(&mut self, key: String, digest: [u8; 32], wall: u64) -> Result<()> {
        if self.poisoned {
            return Err(Error::Invalid("REQUEST_JOURNAL_UNAVAILABLE"));
        }
        Arc::make_mut(&mut self.contents.records)
            .retain(|_, record| record.outcome.is_none() || wall < record.created.saturating_add(WINDOW));
        if self.contents.records.len() >= LIMIT {
            return Err(Error::Rpc(RpcFailure::ResourceExhausted));
        }
        if self.contents.records.contains_key(&key) {
            return Err(CORRUPT);
        }
        Arc::make_mut(&mut self.contents.records).insert(
            key.clone(),
            Record {
                digest,
                created: wall,
                protobuf: true,
                outcome: None,
            },
        );
        let result = self.persist();
        if result.is_err() {
            // owner 尚未收到请求；保留 poison，避免当前进程继续写入日志。
            Arc::make_mut(&mut self.contents.records).remove(&key);
        }
        result
    }

    pub fn complete(&mut self, key: &str, outcome: Stored) -> Result<()> {
        if !valid_outcome(&outcome) || serde_json::to_vec(&outcome).map_err(|_| CORRUPT)?.len() > MAX_OUTCOME {
            return Err(CORRUPT);
        }
        if self.poisoned {
            return Err(Error::Invalid("REQUEST_JOURNAL_UNAVAILABLE"));
        }
        let record = Arc::make_mut(&mut self.contents.records).get_mut(key).ok_or(CORRUPT)?;
        if record.outcome.is_some() {
            return Err(CORRUPT);
        }
        record.outcome = Some(outcome);
        let result = self.persist();
        if result.is_err() {
            Arc::make_mut(&mut self.contents.records)
                .get_mut(key)
                .expect("intent 存在")
                .outcome = None;
        }
        result
    }

    pub fn forget(&mut self, key: &str) -> Result<()> {
        if self.poisoned {
            return Err(Error::Invalid("REQUEST_JOURNAL_UNAVAILABLE"));
        }
        let record = Arc::make_mut(&mut self.contents.records).remove(key).ok_or(CORRUPT)?;
        if record.outcome.is_some() {
            Arc::make_mut(&mut self.contents.records).insert(key.to_owned(), record);
            return Err(CORRUPT);
        }
        let result = self.persist();
        if result.is_err() {
            Arc::make_mut(&mut self.contents.records).insert(key.to_owned(), record);
        }
        result
    }

    fn persist(&mut self) -> Result<()> {
        self.poisoned = true;
        let bytes = serde_json::to_vec(&self.contents).map_err(|_| CORRUPT)?;
        if bytes.len() > MAX_FILE {
            return Err(CORRUPT);
        }
        #[cfg(target_os = "linux")]
        {
            let temporary = self.path.join("tmp");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            match fs::symlink_metadata(self.path.join("records.json")) {
                Ok(metadata)
                    if self.initialized
                        && metadata.is_file()
                        && metadata.uid() == rustix::process::geteuid().as_raw()
                        && metadata.mode() & 0o077 == 0 => {}
                Err(error) if !self.initialized && error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(_) => return Err(Error::Invalid("UNSAFE_REQUEST_JOURNAL")),
            }
            fs::rename(&temporary, self.path.join("records.json"))?;
            self.dir.sync_all()?;
        }
        #[cfg(windows)]
        {
            let mut file = self.dir.create_file("tmp".as_ref())?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            self.dir.verify_file("tmp".as_ref(), &file)?;
            drop(file);
            self.dir
                .publish("tmp".as_ref(), "records.json".as_ref(), self.initialized)?;
        }
        self.initialized = true;
        self.poisoned = false;
        Ok(())
    }
}
