//! 治理标识符在协议中使用固定长度字节，在文本中使用小写十六进制。
use std::fmt;

/// 错误只携带标识符种类和失败原因，不保留输入内容。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifierError {
    MalformedCommit,
    MalformedOperation,
    MalformedClaim,
    ZeroClaim,
    MalformedResource,
    ZeroResource,
    MalformedPool,
    ZeroPool,
    MalformedRealm,
    ZeroRealm,
    MalformedRule,
    ZeroRule,
}

impl IdentifierError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedOperation => "MANAGEMENT_BAD_OP_ID",
            Self::MalformedCommit => "MANAGEMENT_BAD_COMMIT_ID",
            Self::MalformedClaim => "MANAGEMENT_BAD_CLAIM_ID",
            Self::ZeroClaim => "MANAGEMENT_ZERO_CLAIM",
            Self::MalformedResource => "MANAGEMENT_BAD_RESOURCE_ID",
            Self::ZeroResource => "MANAGEMENT_ZERO_RESOURCE",
            Self::MalformedPool => "MANAGEMENT_BAD_POOL_ID",
            Self::ZeroPool => "MANAGEMENT_ZERO_POOL",
            Self::MalformedRealm => "MANAGEMENT_BAD_REALM_ID",
            Self::ZeroRealm => "MANAGEMENT_ZERO_REALM",
            Self::MalformedRule => "MANAGEMENT_BAD_RULE_ID",
            Self::ZeroRule => "MANAGEMENT_ZERO_RULE",
        }
    }
}

impl fmt::Display for IdentifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for IdentifierError {}

macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident, $size:literal, $bad:ident, $parse:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name([u8; $size]);

        impl $name {
            pub const fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl std::str::FromStr for $name {
            type Err = crate::Error;
            fn from_str(value: &str) -> crate::Result<Self> {
                let bad = IdentifierError::$bad;
                if value.len() != 2 * $size
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(bad.into());
                }
                let mut bytes = [0; $size];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| bad)?;
                }
                ($parse)(bytes)
            }
        }
    };
}

macro_rules! nonzero_id {
    ($(#[$meta:meta])* $name:ident, $size:literal, $bad:ident, $zero:ident) => {
        identifier!($(#[$meta])* $name, $size, $bad, Self::try_from);
        impl $name {
            pub const fn new(bytes: [u8; $size]) -> Option<Self> {
                let mut index = 0;
                while index < bytes.len() {
                    if bytes[index] != 0 {
                        return Some(Self(bytes));
                    }
                    index += 1;
                }
                None
            }
        }

        impl TryFrom<[u8; $size]> for $name {
            type Error = crate::Error;
            fn try_from(bytes: [u8; $size]) -> crate::Result<Self> {
                Self::new(bytes).ok_or(IdentifierError::$zero.into())
            }
        }
    };
}

identifier!(
    /// 治理提交的签名摘要。空链和首条提交的前驱使用 EMPTY。
    CommitId,
    32,
    MalformedCommit,
    |bytes| Ok(Self(bytes))
);

impl CommitId {
    pub const EMPTY: Self = Self([0; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 只有尚无提交时，链头才允许使用全零值。
    pub fn valid_at(self, sequence: u64) -> bool {
        (sequence == 0) == (self == Self::EMPTY)
    }
}

nonzero_id!(
    /// 动态地址声明从签名内容派生，静态预留由治理操作指定。
    AddressClaimId,
    32,
    MalformedClaim,
    ZeroClaim
);
nonzero_id!(
    /// 访问控制中的授权对象，包括成员、服务、地址池和访客资源。
    ResourceId,
    16,
    MalformedResource,
    ZeroResource
);

nonzero_id!(
    /// 地址池在所属网络中的标识符。
    PoolId,
    16,
    MalformedPool,
    ZeroPool
);

impl PoolId {
    /// 地址分配授权按地址池的原始标识符限定范围。
    pub const fn resource(self) -> ResourceId {
        ResourceId(self.0)
    }
}

nonzero_id!(
    /// 地址域限定地址池和租约的冲突检查范围。
    RealmId,
    16,
    MalformedRealm,
    ZeroRealm
);

nonzero_id!(
    /// 节点 ACL、报文 ACL 和跨网防火墙规则的标识符。
    RuleId,
    16,
    MalformedRule,
    ZeroRule
);

impl RuleId {
    pub(super) const MIN: Self = Self(1u128.to_be_bytes());
    pub(super) const MAX: Self = Self([u8::MAX; 16]);
}

identifier!(
    /// 已签名治理提案的摘要。是否已提交由治理状态决定。
    OpId,
    32,
    MalformedOperation,
    |bytes| Ok(Self(bytes))
);

impl OpId {
    /// 根签名无委托证明，首次写入无前一版本。父操作列表禁止使用此值。
    pub const NONE: Self = Self([0; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
