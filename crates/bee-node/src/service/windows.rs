//! Windows 前台成员、命名管道和本机 L3 数据面。
pub mod dns;
#[path = "bridge/flow.rs"]
mod flow;
#[path = "host/windows.rs"]
mod host;
pub(crate) mod output;
pub use output::set_event_writer;
#[path = "legacy_control.rs"]
mod legacy_control;
mod run;
#[path = "runtime/windows.rs"]
pub mod runtime;
