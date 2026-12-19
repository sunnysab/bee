//! 已认证分片的组内冲突、数量与重组容量失败；分片头的字段校验复用 [`DecodeError`]。
use crate::DecodeError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReassemblyScope {
    Global,
    Source,
}

impl std::fmt::Display for ReassemblyScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Global => "global",
            Self::Source => "per-source",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FragmentError {
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error("fragment overlaps an existing range")]
    Overlap,
    #[error("fragment retransmission conflicts with stored bytes")]
    Conflict,
    #[error("fragment count exceeds the per-group limit")]
    TooManyFragments,
    #[error("reassembly capacity exceeded ({scope})")]
    ReassemblyLimitExceeded { scope: ReassemblyScope },
}
