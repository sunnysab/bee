//! CLI 失败的语义分类、稳定错误文本和退出类别。
//!
//! 退出码是对外契约：`1` 本机或对端失败，`2` 参数或输入错误，`3` 服务端或治理规则明确拒绝，
//! `4` 结果未知或结果无法交付，`5` 已输出结果但缺少产物。`CliError` 的变体决定退出类别，
//! `Display` 输出对外稳定的错误文本，底层原因保留在 `source` 链里。
//!
//! 命令编排使用 anyhow 附加操作上下文（例如操作 ID、等待提示）；输出失败时，
//! 语义根因给出稳定文本和退出类别，外层 anyhow 上下文按附加顺序跟在后面。

use std::error::Error as StdError;
use std::process::ExitCode as ProcessExit;

use super::diagnostic::{Exit, hint, hint_key};
use super::endpoint::EndpointError;

/// 命令失败的语义原因。`Display` 就是 stderr 上的稳定错误文本。
#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    /// 命令行参数、选项或输入文件不符合命令约束，命令尚未发出请求。
    #[error("{code}")]
    BadArguments {
        code: &'static str,
        /// 输入文件内容无法解析时保留原始解析错误。
        #[source]
        source: Option<Box<dyn StdError + Send + Sync>>,
    },

    /// 本地控制入口无法解析。
    #[error(transparent)]
    Endpoint(#[from] EndpointError),

    /// 管理 RPC 请求失败；文本和退出类别由 `ClientError` 的类别决定。
    #[error("{}", client_text(.0))]
    Client(#[source] Box<bee::ClientError>),

    /// 等待失败不改变原操作的执行结果。
    #[error(
        "{code}: 等待 {target} 未完成。{progress}请用 bee admin governance op-status {op_id} 核对原操作，不要重复提交。"
    )]
    GovernanceWait {
        code: &'static str,
        target: &'static str,
        progress: &'static str,
        op_id: bee::OpId,
        committed: bool,
        receipt: Option<Box<bee::Submission>>,
        #[source]
        source: Box<bee::ClientError>,
    },

    /// 治理操作或本地管理状态返回的错误；文本和退出类别由错误类别决定。
    #[error("{}", core_text(.0))]
    Core(#[source] Box<bee_core::Error>),

    /// 管理响应缺少命令需要的字段或无法按预期解释。
    #[error("MANAGEMENT_BAD_RESPONSE")]
    BadResponse,

    /// 命令要求的产物（票据、rejoin 请求或过境许可）不可得。
    #[error("MANAGEMENT_ARTIFACT_UNAVAILABLE: {artifact}")]
    MissingArtifact { artifact: &'static str },

    /// 终态 bench 测量缺少完整样本。
    #[error("BENCH_INCOMPLETE")]
    BenchIncomplete,

    #[error("CONFIG_SAVE_UNCONFIRMED: 当前设置已生效，但未确认保存。请检查目录权限和可用空间，核对磁盘配置后再保存。")]
    SaveUnconfirmed,

    /// 命令与当前状态冲突或缺少必要前提，操作没有生效。
    #[error("{code}")]
    Precondition { code: &'static str },

    /// 成员移除已提交但票据撤销失败；退出类别沿用票据请求的失败类别。
    #[error("TICKET_REVOCATION_FAILED  成员移除已提交，票据撤销失败。")]
    TicketRevocationFailed {
        #[source]
        source: Box<CliError>,
    },

    /// 结果已产生但无法交付给调用方；写入可能已经生效。
    #[error("{code}: {source}")]
    Undelivered {
        code: &'static str,
        #[source]
        source: std::io::Error,
    },

    /// 本机文件读写失败。
    #[error("{source}")]
    Io {
        #[source]
        source: std::io::Error,
    },

    /// 输出 JSON 序列化失败。
    #[error("{source}")]
    Encode {
        #[source]
        source: serde_json::Error,
    },
}

impl CliError {
    pub(crate) fn bad_arguments(code: &'static str) -> Self {
        Self::BadArguments { code, source: None }
    }

    /// 参数或输入文件的内容无法解析：稳定错误码不变，同时保留解析错误。
    pub(crate) fn invalid_input(code: &'static str, source: impl StdError + Send + Sync + 'static) -> Self {
        Self::BadArguments {
            code,
            source: Some(Box::new(source)),
        }
    }

    pub(crate) fn bad_response() -> Self {
        Self::BadResponse
    }

    pub(crate) fn precondition(code: &'static str) -> Self {
        Self::Precondition { code }
    }

    pub(crate) fn missing_artifact(artifact: &'static str) -> Self {
        Self::MissingArtifact { artifact }
    }

    pub(crate) fn undelivered(code: &'static str, source: std::io::Error) -> Self {
        Self::Undelivered { code, source }
    }

    /// 对外退出类别。
    pub(crate) fn exit(&self) -> Exit {
        match self {
            Self::BadArguments { .. } => Exit::Usage,
            Self::Client(source) => client_exit(source),
            Self::GovernanceWait { committed: true, .. } => Exit::Incomplete,
            Self::GovernanceWait { .. } => Exit::Unknown,
            Self::Core(source) => core_exit(source),
            Self::BadResponse
            | Self::Precondition { .. }
            | Self::Io { .. }
            | Self::Encode { .. }
            | Self::Endpoint(_) => Exit::Failure,
            Self::MissingArtifact { .. } | Self::BenchIncomplete | Self::SaveUnconfirmed => Exit::Incomplete,
            Self::TicketRevocationFailed { source } => source.exit(),
            Self::Undelivered { .. } => Exit::Unknown,
        }
    }
}

impl From<bee::ClientError> for CliError {
    fn from(source: bee::ClientError) -> Self {
        Self::Client(Box::new(source))
    }
}

impl From<bee_core::Error> for CliError {
    fn from(source: bee_core::Error) -> Self {
        Self::Core(Box::new(source))
    }
}

impl From<std::io::Error> for CliError {
    fn from(source: std::io::Error) -> Self {
        Self::Io { source }
    }
}

impl From<serde_json::Error> for CliError {
    fn from(source: serde_json::Error) -> Self {
        Self::Encode { source }
    }
}

/// 管理 RPC 错误的退出类别。
fn client_exit(error: &bee::ClientError) -> Exit {
    match error {
        bee::ClientError::InvalidKey | bee::ClientError::TooLarge => Exit::Usage,
        bee::ClientError::Rejected { .. } | bee::ClientError::ViewChanged => Exit::Rejected,
        bee::ClientError::WaitTimeout {
            status: Some(status), ..
        } if status.committed => Exit::Incomplete,
        bee::ClientError::WaitTimeout { .. }
        | bee::ClientError::Unknown { .. }
        | bee::ClientError::WriteUnknown { .. } => Exit::Unknown,
        bee::ClientError::Transport(_) | bee::ClientError::InvalidResponse => Exit::Failure,
    }
}

/// 管理 RPC 错误的稳定文本：保留 `ClientError` 的呈现，并在有对应提示时附加。
fn client_text(error: &bee::ClientError) -> String {
    match error {
        bee::ClientError::ViewChanged => "CURSOR_EXPIRED  查询期间视图已变化或游标已过期，请重新查询。".to_owned(),
        bee::ClientError::Rejected { code, reason, .. } => {
            let base = error.to_string();
            let specific = (reason != code).then(|| hint(reason)).flatten();
            match specific.or_else(|| hint(code)) {
                Some(hint) => format!("{base}  {hint}"),
                None => base,
            }
        }
        _ => match error.uncertain_operation() {
            Some(bee::UncertainOperation::RejoinPublish) => {
                format!("{error}  身份文件可能已发布。请按原绝对路径核对现有状态，不要重新初始化。")
            }
            Some(_) if matches!(error, bee::ClientError::WriteUnknown { .. }) => {
                format!("{error}  写入可能已生效，请先查询当前状态，不要更换幂等键重试。")
            }
            _ => error.to_string(),
        },
    }
}

/// 管理面核心错误的退出类别：治理规则拒绝、标识符参数和结果未知各有专门退出码。
fn core_exit(error: &bee_core::Error) -> Exit {
    match error {
        bee_core::Error::Governance(_) => Exit::Rejected,
        bee_core::Error::Identifier(_) => Exit::Usage,
        bee_core::Error::OutcomeUnknown { .. } => Exit::Unknown,
        _ => Exit::Failure,
    }
}

/// 管理面核心错误的稳定文本：错误显示加上对应的恢复提示。
fn core_text(error: &bee_core::Error) -> String {
    if let bee_core::Error::Capacity(reason) = error {
        use bee::CapacityError::*;
        let hint = match *reason {
            Governance(bee::CapacityKind::Table(table)) => {
                format!("治理表 {} 已满，请核对当前配置。", table.name())
            }
            Governance(_) => "治理存储空间不足，请查看节点状态中的容量和停写原因。".to_owned(),
            NetworkConfig => "网络配置超过容量，请核对成员、地址预留和报文规则数量。".to_owned(),
            AddressState | AddressStore => "地址状态空间不足，请核对声明和保留的历史记录。".to_owned(),
            AddressOwners => "可用的地址持有人名额已满。".to_owned(),
        };
        return format!("{error}  {hint}");
    }
    match hint_key(error).and_then(hint) {
        Some(hint) => format!("{error}  {hint}"),
        None => error.to_string(),
    }
}

/// 输出一条已归类的命令失败并返回退出码。
pub(crate) fn report(error: &CliError) -> ProcessExit {
    eprintln!("{error}");
    error.exit().process()
}

/// 输出命令编排失败：稳定文本来自语义根因，外层操作上下文按附加顺序接在后面。
pub(crate) fn report_anyhow(error: &anyhow::Error) -> ProcessExit {
    let (text, exit) = describe(error);
    eprintln!("{text}");
    exit.process()
}

/// 命令编排失败的完整对外文本和退出类别。
pub(crate) fn describe(error: &anyhow::Error) -> (String, Exit) {
    // 已分类的根因使用稳定文案，外层操作提示从内向外追加。
    let mut contexts = Vec::new();
    for layer in error.chain() {
        if let Some((mut text, exit)) = classify(layer) {
            for context in contexts.into_iter().rev() {
                use std::fmt::Write;
                write!(text, "{context}").expect("写入 String 不会失败");
            }
            return (text, exit);
        }
        contexts.push(layer);
    }
    // anyhow 的备用格式已经包含完整错误链，不再追加一次上下文。
    (format!("{error:#}"), Exit::Failure)
}

/// 只取对外文本，用于把失败原因写入 JSON 结果字段。
pub(crate) fn text(error: &anyhow::Error) -> String {
    describe(error).0
}

/// 识别链上的已知语义错误；anyhow 直接收下的底层错误也按管理面契约归类。
fn classify(layer: &(dyn StdError + 'static)) -> Option<(String, Exit)> {
    if let Some(error) = layer.downcast_ref::<CliError>() {
        return Some((error.to_string(), error.exit()));
    }
    if let Some(error) = layer.downcast_ref::<bee::ClientError>() {
        return Some((client_text(error), client_exit(error)));
    }
    if let Some(error) = layer.downcast_ref::<bee_core::Error>() {
        return Some((core_text(error), core_exit(error)));
    }
    #[cfg(any(target_os = "linux", windows))]
    if let Some(error) = layer.downcast_ref::<bee::network_registry::SelectionError>() {
        return Some((error.to_string(), Exit::Usage));
    }
    if let Some(error) = layer.downcast_ref::<std::io::Error>() {
        return Some((error.to_string(), Exit::Failure));
    }
    if let Some(error) = layer.downcast_ref::<serde_json::Error>() {
        return Some((error.to_string(), Exit::Failure));
    }
    None
}
