//! 成员表容量与授权下限的运行时失败；票据字段和格式校验仍保留在通用 Invalid。
crate::domain_error::domain_errors! {
    MembershipError,
    Full => "MEMBERSHIP_FULL",
    DuplicateFloor => "DUPLICATE_AUTHORIZATION_FLOOR",
}
