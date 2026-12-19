//! 拓扑和发现记录的反重放下限冲突；记录格式校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SequenceError {
    #[error("sequence is stale")]
    StaleSequence,
    #[error("sequence conflict")]
    SequenceConflict,
}
