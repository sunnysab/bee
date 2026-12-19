//! 领域错误与稳定诊断码；管理 API 的分类在调用边界显式声明。
macro_rules! domain_errors {
    ($domain:ident, $($name:ident => $code:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
        #[error("{}", self.code())]
        pub enum $domain {
            $($name,)*
        }

        impl $domain {
            pub const fn code(&self) -> &'static str {
                match self { $(Self::$name => $code,)* }
            }
        }
    };
}

pub(crate) use domain_errors;
