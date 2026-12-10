//! 没有实现的平台。
//!
//! 返回 `Unsupported`，不提供"按名字猜类型"的兜底：那正是抽象层要消掉的东西。
//! Windows 后端的落地前提是成员运行时本身先能在 Windows 上编译通过。
use crate::{InterfaceSource, info::LinkFacts};
use std::io;

/// 本平台的取数入口。没有后端，因此永远返回 `Unsupported`。
pub(crate) struct Platform;

impl InterfaceSource for Platform {
    fn links(&self) -> io::Result<Vec<LinkFacts>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface enumeration has no backend for this platform",
        ))
    }
}
