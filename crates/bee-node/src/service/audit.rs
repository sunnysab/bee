//! 本机管理 keyed 写的有界持久审计日志。
//!
//! 日志位于指定审计目录下的 `audit.ndjson`，默认目录名为 `management-audit`：
//! 首行绑定版本、网络和节点，
//! 其后每个 keyed 写先写一条 `attempt`，完成后写一条且仅一条终态。记录只含已认证
//! principal_id、固定方法枚举、墙钟、序号、枚举结果和非敏感原因码；不写请求原文、
//! 摘要、签名、token、鉴权材料或凭证。目录 0700，文件与锁 0600 且 nlink 为 1；
//! 路径经已有目录描述符和 O_NOFOLLOW 打开，读写只使用已验证的描述符。
//!
//! 打开时校验上下文、段链、序号、行长、结构、尾部以及 attempt 与终态的关联；
//! 无效则拒绝，不截断、不覆盖、不清理。已存在的审计目录缺少
//! `audit.ndjson` 时拒绝启动，不补建；整个目录被删除时无法与首次启用区分。
//! 每段上限 16 MiB；仅 attempt 连同一条最大终态无法容纳时按配置切段。
//! 写入、同步、轮转失败或元数据异常后，该实例拒绝继续追加；不支持外部写入或轮转。
//!
//! `open` 和 `append` 是阻塞调用，必须在 journal 的阻塞 worker 中执行，不能在 owner
//! 任务内同步调用。锁只协调同一 euid 的实例，不构成跨 euid 的隔离声明。
//!
//! 进程内另外保留最近 4096 条已持久记录，按序号升序供 `audit.list` 的只读摘要窗口使用：
//! 启动校验时解析出的记录直接播种，追加在写入并同步成功后才进入。该窗口不读磁盘、
//! 不轮转、不保存快照，也不参与日志校验。
pub(super) use crate::management_rpc::{AuditMethod as Method, AuditOutcome as Outcome, AuditReason as Reason};
use bee_core::{Error, Result};
use serde::{Deserialize, Serialize};

/// 审计日志中的方法标签：当前方法沿用公开枚举，已退役方法仅用于只读解析既有日志，
/// 不能进入请求分派，也不作为公开枚举变体暴露。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogMethod {
    Active(Method),
    Retired(RetiredMethod),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetiredMethod {
    GuestGrant,
    GuestRevoke,
}

impl LogMethod {
    fn name(self) -> &'static str {
        match self {
            Self::Active(method) => method.name(),
            Self::Retired(RetiredMethod::GuestGrant) => "guest.grant",
            Self::Retired(RetiredMethod::GuestRevoke) => "guest.revoke",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Method::parse(name).map(Self::Active).or(match name {
            "guest.grant" => Some(Self::Retired(RetiredMethod::GuestGrant)),
            "guest.revoke" => Some(Self::Retired(RetiredMethod::GuestRevoke)),
            _ => None,
        })
    }
}

impl Serialize for LogMethod {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for LogMethod {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::parse(&name).ok_or_else(|| serde::de::Error::custom("unknown audit method"))
    }
}
#[cfg(windows)]
use bee_local_config::ProtectedDir;
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::OsStr,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
#[cfg(target_os = "linux")]
use std::{
    ffi::CString,
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};

const FILE: &str = "audit.ndjson";
#[cfg(target_os = "linux")]
const LOCK: &str = "lock";
const MAX_FILE: u64 = 16 * 1024 * 1024;
pub(super) const MAX_SEGMENTS: usize = 8;
const MAX_LINE: usize = 512;
/// `audit.list` 可见窗口保留的最近记录数；查询不另存磁盘历史或快照。
const RETAINED: usize = crate::management_rpc::AUDIT_WINDOW_LIMIT;

const UNSAFE: Error = Error::Invalid("UNSAFE_MANAGEMENT_AUDIT");
#[cfg(target_os = "linux")]
const LOCKED: Error = Error::Invalid("MANAGEMENT_AUDIT_LOCKED");
const CORRUPT: Error = Error::Invalid("MANAGEMENT_AUDIT_CORRUPT");
const INVALID: Error = Error::Invalid("MANAGEMENT_AUDIT_INVALID");
const FULL: Error = Error::Invalid("MANAGEMENT_AUDIT_FULL");
const UNAVAILABLE: Error = Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE");
const MISSING: Error = Error::Invalid("MANAGEMENT_AUDIT_MISSING");

/// keyed 写的唯一终态。
pub(super) enum Terminal {
    /// owner 方法已得到成功结果；不保证 journal outcome、客户端交付或治理提交/业务物化。
    Succeeded {
        attempt: u64,
    },
    Failed {
        attempt: u64,
        reason: Reason,
    },
    /// 可证本次请求未执行。
    Cancelled {
        attempt: u64,
        reason: Reason,
    },
    /// 结果观察终态；不表示成功或失败。
    Unknown {
        attempt: u64,
        reason: Reason,
    },
}

/// 一次 keyed 写；`terminal` 为 `None` 时是 attempt，否则是该 attempt 的终态。
pub(super) struct Event {
    pub principal: [u8; 32],
    pub method: Method,
    pub wall: u64,
    pub terminal: Option<Terminal>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentContext {
    v: u8,
    network: [u8; 6],
    node: [u8; 32],
    segment: usize,
    previous_seq: u64,
}

/// 一条持久记录；`audit.list` 直接把这些字段作为摘要输出，不附加任何请求内容。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) seq: u64,
    pub(super) wall: u64,
    pub(super) principal: [u8; 32],
    method: LogMethod,
    pub(super) outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) attempt: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<Reason>,
}

impl Record {
    pub(super) fn method_name(&self) -> &'static str {
        self.method.name()
    }

    fn valid(&self) -> bool {
        if self.seq == 0 || self.principal == [0; 32] {
            return false;
        }
        match self.outcome {
            Outcome::Attempt => self.attempt.is_none() && self.reason.is_none(),
            Outcome::Succeeded => self.attempt.is_some() && self.reason.is_none(),
            Outcome::Failed | Outcome::Cancelled | Outcome::Unknown => self.attempt.is_some() && self.reason.is_some(),
        }
    }
}

/// 尚未写终态的 attempt，用于关联同主体、同方法的终态。
struct Open {
    principal: [u8; 32],
    method: LogMethod,
}

/// 独占打开的审计日志；`open` 完成校验，`append` 是唯一写入入口。
pub(super) struct Audit {
    file: File,
    /// 保持锁文件描述符存活，实例销毁时内核释放锁。
    _lock: File,
    #[cfg(windows)]
    dir: ProtectedDir,
    #[cfg(target_os = "linux")]
    dir: File,
    network: [u8; 6],
    node: [u8; 32],
    segment: usize,
    rotate_segments: Option<usize>,
    written: u64,
    last: u64,
    open: BTreeMap<u64, Open>,
    failed: bool,
    /// 最近 `RETAINED` 条已持久记录，按序号升序；只服务本机只读摘要窗口。
    recent: VecDeque<Record>,
}

impl Audit {
    /// 打开或创建审计日志，并校验已有内容。
    ///
    /// 目录不存在时只在本次成功创建目录后创建日志文件；已存在目录缺少日志文件时拒绝。
    /// 目录或文件不安全、锁被占用、内容与上下文或结构不符时返回错误，调用方不得
    /// 把审计视为可用。
    pub fn open(
        parent: &Path,
        directory_name: &OsStr,
        network: [u8; 6],
        node: [u8; 32],
        rotate_segments: Option<usize>,
    ) -> Result<Self> {
        let name = directory_name.as_encoded_bytes();
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
            return Err(INVALID);
        }
        if rotate_segments.is_some_and(|cap| !(2..=MAX_SEGMENTS).contains(&cap)) {
            return Err(INVALID);
        }
        #[cfg(target_os = "linux")]
        let (dir, path, lock, mut file, created) = {
            let parent = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(parent)?;
            let metadata = parent.metadata()?;
            if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
                return Err(UNSAFE);
            }
            let directory = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(directory_name);
            let created_directory = match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => {
                    parent.sync_all()?;
                    true
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(error) => return Err(error.into()),
            };
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&directory)?;
            if !valid_dir(&dir.metadata()?) {
                return Err(UNSAFE);
            }
            let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path.join(LOCK))?;
            if !valid_file(&lock.metadata()?) {
                return Err(UNSAFE);
            }
            lock.try_lock().map_err(|_| LOCKED)?;

            let target = path.join(FILE);
            let (file, created) = if created_directory {
                match OpenOptions::new()
                    .read(true)
                    .append(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&target)
                {
                    Ok(file) => (file, true),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(UNSAFE);
                    }
                    Err(error) => return Err(error.into()),
                }
            } else {
                match OpenOptions::new()
                    .read(true)
                    .append(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&target)
                {
                    Ok(file) => (file, false),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Err(MISSING);
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            (dir, path, lock, file, created)
        };
        #[cfg(windows)]
        let (dir, lock, mut file, created) = {
            let (dir, created) = ProtectedDir::open(parent)?.child(directory_name)?;
            let lock = super::lock_private(&dir, "MANAGEMENT_AUDIT_LOCKED")?;
            let file = if created {
                dir.create_staging_file(FILE.as_ref())?
            } else {
                dir.open_for_rename(FILE.as_ref()).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        MISSING
                    } else {
                        error.into()
                    }
                })?
            };
            (dir, lock, file, created)
        };
        let metadata = file.metadata()?;
        #[cfg(target_os = "linux")]
        if !valid_file(&metadata) {
            return Err(UNSAFE);
        }
        if metadata.len() > MAX_FILE || (created && metadata.len() != 0) {
            return Err(CORRUPT);
        }
        let segment = if created {
            1
        } else {
            let mut prefix = Vec::new();
            (&mut file).take((MAX_LINE + 1) as u64).read_to_end(&mut prefix)?;
            file.seek(SeekFrom::Start(0))?;
            let end = prefix.iter().position(|&byte| byte == b'\n').ok_or(CORRUPT)?;
            let context: SegmentContext = serde_json::from_slice(&prefix[..end]).map_err(|_| CORRUPT)?;
            if context.v != 2
                || context.network != network
                || context.node != node
                || !(1..=MAX_SEGMENTS).contains(&context.segment)
            {
                return Err(CORRUPT);
            }
            context.segment
        };
        if rotate_segments.is_some_and(|cap| cap < segment) {
            return Err(CORRUPT);
        }
        // 所有 audit.* 名称均属于审计日志，拒绝多余、非规范或游离的段。
        let mut found = [false; MAX_SEGMENTS];
        #[cfg(target_os = "linux")]
        let names = fs::read_dir(&path)?.map(|entry| entry.map(|item| item.file_name()));
        #[cfg(windows)]
        let names = dir.entries()?;
        for name in names {
            let name = name?;

            let bytes = name.as_encoded_bytes();
            #[cfg(target_os = "linux")]
            let reserved = bytes.starts_with(b"audit.");
            #[cfg(windows)]
            let reserved = bytes
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"audit."));
            if !reserved || bytes == FILE.as_bytes() {
                continue;
            }
            let index = (1..segment)
                .find(|&index| bytes == segment_name(index).as_bytes())
                .ok_or(CORRUPT)?;
            if found[index] {
                return Err(CORRUPT);
            }
            found[index] = true;
        }
        if (1..segment).any(|index| !found[index]) {
            return Err(MISSING);
        }
        let mut audit = Self {
            file,
            _lock: lock,
            dir,
            network,
            node,
            segment,
            rotate_segments,
            written: 0,
            last: 0,
            open: BTreeMap::new(),
            failed: false,
            recent: VecDeque::new(),
        };
        if created {
            audit.write_context()?;
            #[cfg(target_os = "linux")]
            audit.dir.sync_all()?;
        } else {
            for index in 1..segment {
                #[cfg(target_os = "linux")]
                let mut history = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(path.join(segment_name(index)))?;
                #[cfg(windows)]
                let mut history = audit.dir.open_file(segment_name(index).as_ref(), false)?;
                audit.load_file(&mut history, index)?;
            }
            let mut active = audit.file.try_clone()?;
            audit.load_file(&mut active, segment)?;
        }
        Ok(audit)
    }

    /// 追加 attempt 或它的唯一终态并同步，成功返回本次持久序号。
    ///
    /// 只有完整写入并 `sync_all` 成功后才返回 `Ok`。容量不足返回
    /// `MANAGEMENT_AUDIT_FULL` 且不写字节；参数或关联不合法返回
    /// `MANAGEMENT_AUDIT_INVALID`，实例仍可用；写入、同步失败或元数据异常后，
    /// 该实例此后返回 `MANAGEMENT_AUDIT_UNAVAILABLE`。
    pub fn append(&mut self, event: Event) -> Result<u64> {
        if self.failed {
            return Err(UNAVAILABLE);
        }
        let seq = self.last.checked_add(1).ok_or(CORRUPT)?;
        let (outcome, attempt, reason) = match event.terminal {
            None => (Outcome::Attempt, None, None),
            Some(Terminal::Succeeded { attempt }) => (Outcome::Succeeded, Some(attempt), None),
            Some(Terminal::Failed { attempt, reason }) => (Outcome::Failed, Some(attempt), Some(reason)),
            Some(Terminal::Cancelled { attempt, reason }) => (Outcome::Cancelled, Some(attempt), Some(reason)),
            Some(Terminal::Unknown { attempt, reason }) => (Outcome::Unknown, Some(attempt), Some(reason)),
        };
        let record = Record {
            seq,
            wall: event.wall,
            principal: event.principal,
            method: LogMethod::Active(event.method),
            outcome,
            attempt,
            reason,
        };
        if !record.valid() || !self.check(&record) {
            return Err(INVALID);
        }
        let mut line = serde_json::to_vec(&record).map_err(|_| INVALID)?;
        line.push(b'\n');
        if line.len() > MAX_LINE {
            return Err(INVALID);
        }
        #[cfg(target_os = "linux")]
        let length = match (self.file.metadata(), self.dir.metadata()) {
            (Ok(metadata), Ok(directory)) if valid_file(&metadata) && valid_dir(&directory) => {
                let path = format!("/proc/self/fd/{}/{}", self.dir.as_raw_fd(), FILE);
                match fs::symlink_metadata(path) {
                    Ok(named)
                        if valid_file(&named) && named.dev() == metadata.dev() && named.ino() == metadata.ino() =>
                    {
                        metadata.len()
                    }
                    _ => {
                        self.failed = true;
                        return Err(UNAVAILABLE);
                    }
                }
            }
            _ => {
                self.failed = true;
                return Err(UNAVAILABLE);
            }
        };
        #[cfg(windows)]
        let length = match self
            .dir
            .verify_file(FILE.as_ref(), &self.file)
            .and_then(|()| self.file.metadata())
        {
            Ok(metadata) => metadata.len(),
            Err(_) => {
                self.failed = true;
                return Err(UNAVAILABLE);
            }
        };
        if length != self.written {
            self.failed = true;
            return Err(UNAVAILABLE);
        }
        // 接入保证同一 owner 一次只处理一个 keyed 写；attempt 落盘前为它预留
        // 一条最大终态的空间，容量预留不保证 fsync 成功。
        let reserve = if record.outcome == Outcome::Attempt {
            MAX_LINE as u64
        } else {
            0
        };
        if self.written + line.len() as u64 + reserve > MAX_FILE {
            if record.outcome != Outcome::Attempt || self.rotate_segments.is_none_or(|cap| self.segment >= cap) {
                return Err(FULL);
            }
            if let Err(error) = self.rotate() {
                self.failed = true;
                return Err(error);
            }
        }
        #[cfg(windows)]
        if !matches!(self.file.seek(SeekFrom::End(0)), Ok(position) if position == self.written) {
            self.failed = true;
            return Err(UNAVAILABLE);
        }
        let result = self.file.write_all(&line).and_then(|()| self.file.sync_all());
        if let Err(error) = result {
            self.failed = true;
            return Err(error.into());
        }
        self.written += line.len() as u64;
        self.last = seq;
        self.apply(&record);
        self.keep(record);
        Ok(seq)
    }

    /// 按序号升序返回进程内保留的最近记录；不读磁盘，也不构造副本。
    pub(super) fn retained(&self) -> &VecDeque<Record> {
        &self.recent
    }

    /// 可见窗口的最早与最新序号；日志还没有任何记录时返回 `None`。
    pub(super) fn window(&self) -> Option<(u64, u64)> {
        Some((self.recent.front()?.seq, self.recent.back()?.seq))
    }

    /// 写入、同步或元数据异常后实例拒绝继续追加，此时摘要窗口同样不可用。
    pub(super) fn degraded(&self) -> bool {
        self.failed
    }

    fn keep(&mut self, record: Record) {
        if self.recent.len() == RETAINED {
            self.recent.pop_front();
        }
        self.recent.push_back(record);
    }

    fn write_context(&mut self) -> Result<()> {
        let mut line = serde_json::to_vec(&SegmentContext {
            v: 2,
            network: self.network,
            node: self.node,
            segment: self.segment,
            previous_seq: self.last,
        })
        .map_err(|_| CORRUPT)?;
        line.push(b'\n');
        if line.len() > MAX_LINE {
            return Err(CORRUPT);
        }
        let result = self.file.write_all(&line).and_then(|()| self.file.sync_all());
        match result {
            Ok(()) => {
                self.written = line.len() as u64;
                Ok(())
            }
            Err(error) => {
                self.failed = true;
                Err(error.into())
            }
        }
    }

    fn rotate(&mut self) -> Result<()> {
        self.file.sync_all()?;
        #[cfg(target_os = "linux")]
        {
            let source = CString::new(FILE).map_err(|_| CORRUPT)?;
            let destination = CString::new(segment_name(self.segment)).map_err(|_| CORRUPT)?;
            bee_platform::fs::rename_noreplace(self.dir.as_raw_fd(), &source, self.dir.as_raw_fd(), &destination)?;
            self.dir.sync_all()?;
            let path = PathBuf::from(format!("/proc/self/fd/{}/{}", self.dir.as_raw_fd(), FILE));
            self.file = OpenOptions::new()
                .read(true)
                .append(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path)?;
            if !valid_file(&self.file.metadata()?) {
                return Err(UNSAFE);
            }
        }
        #[cfg(windows)]
        {
            self.dir.publish_file(&self.file, segment_name(self.segment).as_ref())?;
            self.file.sync_all()?;
            self.file = self.dir.create_staging_file(FILE.as_ref())?;
        }
        self.segment += 1;
        self.write_context()?;
        #[cfg(target_os = "linux")]
        self.dir.sync_all()?;
        Ok(())
    }

    /// 每次只保留一个文件的读取缓冲；关联表和查询窗口跨段共用。
    fn load_file(&mut self, file: &mut File, segment: usize) -> Result<()> {
        let metadata = file.metadata()?;
        #[cfg(target_os = "linux")]
        if !valid_file(&metadata) {
            return Err(UNSAFE);
        }
        if metadata.len() == 0 || metadata.len() > MAX_FILE {
            return Err(CORRUPT);
        }
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        (&mut *file).take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != metadata.len() || bytes.len() as u64 > MAX_FILE {
            return Err(CORRUPT);
        }
        let after = file.metadata()?;
        #[cfg(target_os = "linux")]
        if !valid_file(&after) || after.len() != metadata.len() {
            return Err(UNSAFE);
        }
        #[cfg(windows)]
        if after.len() != metadata.len() {
            return Err(UNSAFE);
        }
        self.load(&bytes, segment)
    }

    /// 解析已有文件，并执行与运行期相同的关联校验。
    fn load(&mut self, bytes: &[u8], segment: usize) -> Result<()> {
        // 不完整尾部无法证明最后一条记录完整，直接拒绝，不做截断。
        let body = bytes.strip_suffix(b"\n").ok_or(CORRUPT)?;
        if body.is_empty() {
            return Err(CORRUPT);
        }
        let mut lines = body.split(|&byte| byte == b'\n');
        let header = lines.next().ok_or(CORRUPT)?;
        if header.len() > MAX_LINE {
            return Err(CORRUPT);
        }
        let context: SegmentContext = serde_json::from_slice(header).map_err(|_| CORRUPT)?;
        if context.v != 2
            || context.network != self.network
            || context.node != self.node
            || context.segment != segment
            || context.previous_seq != self.last
        {
            return Err(CORRUPT);
        }
        let before = self.last;
        for line in lines {
            if line.is_empty() || line.len() > MAX_LINE {
                return Err(CORRUPT);
            }
            let record: Record = serde_json::from_slice(line).map_err(|_| CORRUPT)?;
            let seq = self.last.checked_add(1).ok_or(CORRUPT)?;
            if record.seq != seq
                || !record.valid()
                || !self.check(&record)
                || (segment > 1 && self.last == before && record.outcome != Outcome::Attempt)
            {
                return Err(CORRUPT);
            }
            self.apply(&record);
            self.last = seq;
            self.keep(record);
        }
        if self.last == before && (segment > 1 || self.segment > 1) {
            return Err(CORRUPT);
        }
        self.written = bytes.len() as u64;
        Ok(())
    }

    /// 终态必须引用同主体、同方法且尚未终结的 attempt。
    fn check(&self, record: &Record) -> bool {
        match record.outcome {
            Outcome::Attempt => true,
            Outcome::Succeeded | Outcome::Failed | Outcome::Cancelled | Outcome::Unknown => {
                record.attempt.is_some_and(|attempt| {
                    self.open
                        .get(&attempt)
                        .is_some_and(|open| open.principal == record.principal && open.method == record.method)
                })
            }
        }
    }

    fn apply(&mut self, record: &Record) {
        match record.outcome {
            Outcome::Attempt => {
                self.open.insert(
                    record.seq,
                    Open {
                        principal: record.principal,
                        method: record.method,
                    },
                );
            }
            Outcome::Succeeded | Outcome::Failed | Outcome::Cancelled | Outcome::Unknown => {
                if let Some(attempt) = record.attempt {
                    self.open.remove(&attempt);
                }
            }
        }
    }
}

fn segment_name(segment: usize) -> String {
    format!("audit.{segment:06}.ndjson")
}

#[cfg(target_os = "linux")]
fn valid_file(metadata: &fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == rustix::process::geteuid().as_raw()
        && metadata.mode() & 0o7777 == 0o600
        && metadata.nlink() == 1
}

#[cfg(target_os = "linux")]
fn valid_dir(metadata: &fs::Metadata) -> bool {
    metadata.is_dir() && metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o7777 == 0o700
}
