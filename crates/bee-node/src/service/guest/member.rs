//! Member-side Guest network gateway on the node's existing network sockets.
use super::gateway::Gateway;
use crate::Node;
use bee_core::Result;
use bee_platform::host::guest::Device;
use bee_platform::host::policy::Config;
use bee_platform::tun::{MTU, Tun, create_exclusive_with_mtu};
use std::{collections::BTreeMap, sync::Arc};

pub(in crate::service) struct Member {
    tun: Tun,
    reading: bool,
}

impl Member {
    pub fn open(node: &mut Node, policy: Config) -> Result<Self> {
        let binds = node.addresses()?;
        if binds.is_empty() || binds.len() > 2 {
            return Err(bee_core::Error::Invalid("GUEST_BIND_REQUIRED"));
        }
        let file = create_exclusive_with_mtu("bee-guest0", false, MTU)?;
        let device = Device::current()?;
        let tun = Tun::from_file(file, "bee-guest0", device.index(), false)?;
        let gateway = Gateway::bind(node, binds, BTreeMap::new(), Arc::new(policy), device)?;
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
