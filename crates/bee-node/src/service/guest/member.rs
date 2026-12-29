//! Member-side Guest network gateway on the node's existing network sockets.
use super::gateway::Gateway;
use crate::Node;
use bee_core::Result;
use bee_platform::host::guest::Device;
use bee_platform::host::policy::Config;
use bee_platform::tun::{MTU, Tun};
use std::{collections::BTreeMap, sync::Arc};

pub(in crate::service) struct Member {
    tun: Tun,
    reading: bool,
}

impl Member {
    pub fn open(
        node: &mut Node,
        policy: Config,
        relay: Option<crate::service::member_config::GuestRelay>,
    ) -> Result<Self> {
        let binds = node.addresses()?;
        // 复用成员现有 UDP bind；TUN 由内核分配唯一名称，避免多实例撞名。
        if binds.is_empty() {
            return Err(bee_core::Error::Invalid("GUEST_BIND_REQUIRED"));
        }
        let tun = Tun::create_dynamic(false, MTU)?;
        let device = Device::open(tun.name())?;
        let mut gateway = Gateway::bind(node, binds, BTreeMap::new(), Arc::new(policy), device)?;
        gateway.configure_relay(relay);
        node.install_guest_gateway(gateway);
        Ok(Self { tun, reading: false })
    }

    pub(crate) fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if !self.reading {
            return std::task::Poll::Pending;
        }
        let mut readiness = crate::runtime::Readiness::default();
        readiness.add(self.tun.poll_ready(cx));
        readiness.finish()
    }

    pub fn pump(&mut self, node: &mut Node, wall: u64, now: u64) -> Result<()> {
        self.reading = false;
        if node.management_pending() || node.service_pending() {
            return Ok(());
        }
        node.poll_guest_gateway(&mut self.tun, wall, now)?;
        self.reading = true;
        for _ in 0..32 {
            let Some(packet) = self.tun.read_packet()? else {
                break;
            };
            let _ = node.send_guest_gateway_from_tun(&packet, wall, now);
        }
        Ok(())
    }

    pub fn close(&mut self, node: &mut Node, _wall: u64, _now: u64) -> Result<()> {
        node.clear_guest_gateway();
        Ok(())
    }
}
