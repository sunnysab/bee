//! 治理标识符在协议中使用固定长度字节，在文本中使用小写十六进制。
macro_rules! nonzero_id {
    ($(#[$meta:meta])* $name:ident, $size:literal, $bad:literal, $zero:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name([u8; $size]);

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

            pub const fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }
        }

        impl TryFrom<[u8; $size]> for $name {
            type Error = crate::Error;
            fn try_from(bytes: [u8; $size]) -> crate::Result<Self> {
                Self::new(bytes).ok_or(crate::Error::Invalid($zero))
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
                let bad = || crate::Error::Invalid($bad);
                if value.len() != 2 * $size
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(bad());
                }
                let mut bytes = [0; $size];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| bad())?;
                }
                Self::try_from(bytes)
            }
        }
    };
}

nonzero_id!(
    /// 动态地址声明从签名内容派生，静态预留由治理操作指定。
    AddressClaimId,
    32,
    "MANAGEMENT_BAD_CLAIM_ID",
    "MANAGEMENT_ZERO_CLAIM"
);
nonzero_id!(
    /// 访问控制中的授权对象，包括成员、服务、地址池和访客资源。
    ResourceId,
    16,
    "MANAGEMENT_BAD_RESOURCE_ID",
    "MANAGEMENT_ZERO_RESOURCE"
);

nonzero_id!(
    /// 地址池在所属网络中的标识符。
    PoolId,
    16,
    "MANAGEMENT_BAD_POOL_ID",
    "MANAGEMENT_ZERO_POOL"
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
    "MANAGEMENT_BAD_REALM_ID",
    "MANAGEMENT_ZERO_REALM"
);
