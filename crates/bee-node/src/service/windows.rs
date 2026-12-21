//! Windows 前台成员、命名管道和本机 L3 数据面。
pub mod dns;
#[path = "event.rs"]
mod event;
pub use event::NodeEvent;
#[path = "bridge/flow.rs"]
mod flow;
#[path = "host/windows.rs"]
mod host;
pub(crate) mod output;
pub use output::{PublishedEvent, set_event_writer};
#[path = "legacy_control.rs"]
mod legacy_control;
#[path = "local_protocol.rs"]
mod local_protocol;
mod run;
#[path = "runtime/windows.rs"]
pub mod runtime;
pub mod windows_service;
