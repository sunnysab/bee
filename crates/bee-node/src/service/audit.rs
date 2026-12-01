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
use bee_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::{CString, OsStr},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
};

const FILE: &str = "audit.ndjson";
const LOCK: &str = "lock";
const MAX_FILE: u64 = 16 * 1024 * 1024;
pub(super) const MAX_SEGMENTS: usize = 8;
const MAX_LINE: usize = 512;
/// `audit.list` 可见窗口保留的最近记录数；查询不另存磁盘历史或快照。
const RETAINED: usize = 4096;

const UNSAFE: Error = Error::Invalid("UNSAFE_MANAGEMENT_AUDIT");
const LOCKED: Error = Error::Invalid("MANAGEMENT_AUDIT_LOCKED");
const CORRUPT: Error = Error::Invalid("MANAGEMENT_AUDIT_CORRUPT");
const INVALID: Error = Error::Invalid("MANAGEMENT_AUDIT_INVALID");
const FULL: Error = Error::Invalid("MANAGEMENT_AUDIT_FULL");
const UNAVAILABLE: Error = Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE");
const MISSING: Error = Error::Invalid("MANAGEMENT_AUDIT_MISSING");

/// owner 侧判定的结果；`Succeeded` 只表示 owner 方法已得到成功结果，不保证 journal
/// outcome、客户端交付或治理提交/业务物化。`Cancelled` 表示可证未执行；`Unknown` 是
/// 观察终态，不表示成功或失败。
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Attempt,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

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

/// 会进入审计日志的 keyed 写方法；固定枚举，未知字符串一律拒绝。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    NodeDisconnect,
    NodeStop,
    ConnectivityStun,
    ConnectivityDhtSecretRotate,
    ConnectivityMappingSet,
    ConnectivityDhtSet,
    ConnectivitySeedsReplace,
    NodeBenchStart,
    TicketsAdmit,
    TicketsIssue,
    TicketsRevoke,
    RejoinPrepare,
    RejoinImport,
    ManagementSubmitOp,
    MembersAdd,
    MembersRemove,
    ConfigReload,
    ServicesDefinitionPut,
    ServicesInstancePut,
    ServicesPolicyPut,
    ServicesWithdraw,
    GuestGrant,
    GuestRevoke,
    ExposureStart,
    ExposureStop,
    ExposureLease,
    ProxyStart,
    ProxyStop,
}

impl Method {
    /// 协议方法名到固定枚举的稳定映射。
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "node.disconnect" => Self::NodeDisconnect,
            "node.stop" => Self::NodeStop,
            "connectivity.stun" => Self::ConnectivityStun,
            "connectivity.dht_secret_rotate" => Self::ConnectivityDhtSecretRotate,
            "connectivity.mapping_set" => Self::ConnectivityMappingSet,
            "connectivity.dht_set" => Self::ConnectivityDhtSet,
            "connectivity.seeds_replace" => Self::ConnectivitySeedsReplace,
            "node.bench_start" => Self::NodeBenchStart,
            "tickets.admit" => Self::TicketsAdmit,
            "tickets.issue" => Self::TicketsIssue,
            "tickets.revoke" => Self::TicketsRevoke,
            "rejoin.prepare" => Self::RejoinPrepare,
            "rejoin.import" => Self::RejoinImport,
            "management.submit_op" => Self::ManagementSubmitOp,
            "members.add" => Self::MembersAdd,
            "members.remove" => Self::MembersRemove,
            "config.reload" => Self::ConfigReload,
            "services.definition_put" => Self::ServicesDefinitionPut,
            "services.instance_put" => Self::ServicesInstancePut,
            "services.policy_put" => Self::ServicesPolicyPut,
            "services.withdraw" => Self::ServicesWithdraw,
            "guest.grant" => Self::GuestGrant,
            "guest.revoke" => Self::GuestRevoke,
            "exposure.start" => Self::ExposureStart,
            "exposure.stop" => Self::ExposureStop,
            "exposure.lease" => Self::ExposureLease,
            "proxy.start" => Self::ProxyStart,
            "proxy.stop" => Self::ProxyStop,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::NodeDisconnect => "node.disconnect",
            Self::NodeStop => "node.stop",
            Self::ConnectivityStun => "connectivity.stun",
            Self::ConnectivityDhtSecretRotate => "connectivity.dht_secret_rotate",
            Self::ConnectivityMappingSet => "connectivity.mapping_set",
            Self::ConnectivityDhtSet => "connectivity.dht_set",
            Self::ConnectivitySeedsReplace => "connectivity.seeds_replace",
            Self::NodeBenchStart => "node.bench_start",
            Self::TicketsAdmit => "tickets.admit",
            Self::TicketsIssue => "tickets.issue",
            Self::TicketsRevoke => "tickets.revoke",
            Self::RejoinPrepare => "rejoin.prepare",
            Self::RejoinImport => "rejoin.import",
            Self::ManagementSubmitOp => "management.submit_op",
            Self::MembersAdd => "members.add",
            Self::MembersRemove => "members.remove",
            Self::ConfigReload => "config.reload",
            Self::ServicesDefinitionPut => "services.definition_put",
            Self::ServicesInstancePut => "services.instance_put",
            Self::ServicesPolicyPut => "services.policy_put",
            Self::ServicesWithdraw => "services.withdraw",
            Self::GuestGrant => "guest.grant",
            Self::GuestRevoke => "guest.revoke",
            Self::ExposureStart => "exposure.start",
            Self::ExposureStop => "exposure.stop",
            Self::ExposureLease => "exposure.lease",
            Self::ProxyStart => "proxy.start",
            Self::ProxyStop => "proxy.stop",
        }
    }
}

impl Serialize for Method {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Name;
        impl<'de> serde::de::Visitor<'de> for Name {
            type Value = Method;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("固定管理方法名")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                text: &str,
            ) -> std::result::Result<Self::Value, E> {
                Method::parse(text).ok_or_else(|| E::custom("未知管理方法"))
            }
        }
        deserializer.deserialize_str(Name)
    }
}

/// 允许写入的原因码：管理 API 稳定错误码，以及审计使用的 `CANCELLED` 观察码；
/// 不含自由文本。
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Reason {
    InvalidArgument,
    PermissionDenied,
    NotFound,
    Conflict,
    IdempotencyConflict,
    RateLimited,
    ResourceExhausted,
    RequestTooLarge,
    RestartRequired,
    SignerUnavailable,
    ManagementUnavailable,
    MissingDependency,
    StaleVersion,
    ResultUnknown,
    Cancelled,
    Unsupported,
    Internal,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentContext {
    v: u8,
    network: [u8; 32],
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
    pub(super) method: Method,
    pub(super) outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) attempt: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<Reason>,
}

impl Record {
    fn valid(&self) -> bool {
        if self.seq == 0 || self.principal == [0; 32] {
            return false;
        }
        match self.outcome {
            Outcome::Attempt => self.attempt.is_none() && self.reason.is_none(),
            Outcome::Succeeded => self.attempt.is_some() && self.reason.is_none(),
            Outcome::Failed | Outcome::Cancelled | Outcome::Unknown => {
                self.attempt.is_some() && self.reason.is_some()
            }
        }
    }
}

/// 尚未写终态的 attempt，用于关联同主体、同方法的终态。
struct Open {
    principal: [u8; 32],
    method: Method,
}

/// 独占打开的审计日志；`open` 完成校验，`append` 是唯一写入入口。
pub(super) struct Audit {
    file: File,
    /// 保持锁文件描述符存活，实例销毁时内核释放锁。
    _lock: File,
    dir: File,
    network: [u8; 32],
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
        network: [u8; 32],
        node: [u8; 32],
        rotate_segments: Option<usize>,
    ) -> Result<Self> {
        let name = directory_name.as_bytes();
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(INVALID);
        }
        if rotate_segments.is_some_and(|cap| !(2..=MAX_SEGMENTS).contains(&cap)) {
            return Err(INVALID);
        }
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(parent)?;
        let metadata = parent.metadata()?;
        // SAFETY: geteuid 只读取当前进程的有效用户 ID。
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(UNSAFE);
        }
        let directory =
            PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(directory_name);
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
        let (mut file, created) = if created_directory {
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
        let metadata = file.metadata()?;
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
            (&mut file)
                .take((MAX_LINE + 1) as u64)
                .read_to_end(&mut prefix)?;
            file.seek(SeekFrom::Start(0))?;
            let end = prefix
                .iter()
                .position(|&byte| byte == b'\n')
                .ok_or(CORRUPT)?;
            let context: SegmentContext =
                serde_json::from_slice(&prefix[..end]).map_err(|_| CORRUPT)?;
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
        for entry in fs::read_dir(&path)? {
            let name = entry?.file_name();
            let bytes = name.as_bytes();
            if !bytes.starts_with(b"audit.") || bytes == FILE.as_bytes() {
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
            audit.dir.sync_all()?;
        } else {
            for index in 1..segment {
                let mut history = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(path.join(segment_name(index)))?;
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
            Some(Terminal::Failed { attempt, reason }) => {
                (Outcome::Failed, Some(attempt), Some(reason))
            }
            Some(Terminal::Cancelled { attempt, reason }) => {
                (Outcome::Cancelled, Some(attempt), Some(reason))
            }
            Some(Terminal::Unknown { attempt, reason }) => {
                (Outcome::Unknown, Some(attempt), Some(reason))
            }
        };
        let record = Record {
            seq,
            wall: event.wall,
            principal: event.principal,
            method: event.method,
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
        let length = match (self.file.metadata(), self.dir.metadata()) {
            (Ok(metadata), Ok(directory)) if valid_file(&metadata) && valid_dir(&directory) => {
                let path = format!("/proc/self/fd/{}/{}", self.dir.as_raw_fd(), FILE);
                match fs::symlink_metadata(path) {
                    Ok(named)
                        if valid_file(&named)
                            && named.dev() == metadata.dev()
                            && named.ino() == metadata.ino() =>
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
            if record.outcome != Outcome::Attempt
                || self.rotate_segments.is_none_or(|cap| self.segment >= cap)
            {
                return Err(FULL);
            }
            if let Err(error) = self.rotate() {
                self.failed = true;
                return Err(error);
            }
        }
        let result = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_all());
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
        let result = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_all());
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
        let source = CString::new(FILE).map_err(|_| CORRUPT)?;
        let destination = CString::new(segment_name(self.segment)).map_err(|_| CORRUPT)?;
        // SAFETY: 描述符与两个 C 字符串在调用期间有效，renameat2 不写入指针。
        let result = unsafe {
            libc::renameat2(
                self.dir.as_raw_fd(),
                source.as_ptr(),
                self.dir.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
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
        self.segment += 1;
        self.write_context()?;
        self.dir.sync_all()?;
        Ok(())
    }

    /// 每次只保留一个文件的读取缓冲；关联表和查询窗口跨段共用。
    fn load_file(&mut self, file: &mut File, segment: usize) -> Result<()> {
        let metadata = file.metadata()?;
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
        if !valid_file(&after) || after.len() != metadata.len() {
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
                    self.open.get(&attempt).is_some_and(|open| {
                        open.principal == record.principal && open.method == record.method
                    })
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

fn valid_file(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid 只读取当前进程的有效用户 ID。
    metadata.is_file()
        && metadata.uid() == unsafe { libc::geteuid() }
        && metadata.mode() & 0o7777 == 0o600
        && metadata.nlink() == 1
}

fn valid_dir(metadata: &fs::Metadata) -> bool {
    // SAFETY: 同上。
    metadata.is_dir()
        && metadata.uid() == unsafe { libc::geteuid() }
        && metadata.mode() & 0o7777 == 0o700
}
