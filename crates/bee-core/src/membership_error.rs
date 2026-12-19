//! 成员表容量与授权下限的运行时失败；票据字段和格式校验仍保留在通用 Invalid。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    #[error("membership is full")]
    Full,
    #[error("authorization floor already exists")]
    DuplicateFloor,
}
