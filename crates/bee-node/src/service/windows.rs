//! Windows 前台成员、命名管道和本机 L3 数据面。
pub mod dns;
mod guest;
pub use guest::runtime::{run as run_guest, run_async as run_guest_async};
#[path = "event.rs"]
mod event;
pub(crate) mod first_packet;
pub use event::{NodeEvent, StoppedDetails};
#[path = "bridge/flow.rs"]
mod flow;
#[path = "host/windows.rs"]
mod host;
pub(crate) mod output;
pub use output::{PublishedEvent, set_event_writer};
mod connectivity;
#[path = "local_protocol.rs"]
mod local_protocol;
use crate::local_control as control;
mod member_plan;
mod mgmt_api;
mod run;
pub use runtime::inspect_member_config;
#[path = "runtime/windows.rs"]
pub mod runtime;
pub mod windows_service;

impl crate::Node {
    /// Windows 成员不提供本机服务代理端口，外网流量没有服务端口限制层。
    pub(crate) fn service_external_tcp_allowed(&mut self, _port: u16, _wall: u64, _now: u64) -> bee_core::Result<bool> {
        Ok(true)
    }
}
