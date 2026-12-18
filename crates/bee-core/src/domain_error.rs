//! 同一份声明定义领域错误、稳定诊断码及管理 API 分类。
macro_rules! domain_errors {
    ($domain:ident, $($name:ident => ($code:literal, $category:ident),)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
        #[error("{}", self.code())]
        pub enum $domain {
            $($name,)*
        }

        impl $domain {
            pub const fn code(self) -> &'static str {
                match self { $(Self::$name => $code,)* }
            }

            pub const fn category(self) -> $crate::RpcFailure {
                match self { $(Self::$name => $crate::RpcFailure::$category,)* }
            }
        }
    };
}

pub(crate) use domain_errors;
