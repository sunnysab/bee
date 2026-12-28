//! Linux Guest 的设备与路由在同一业务网络命名空间中创建。
use bee_core::{Result, routing::CidrPrefix};
use bee_platform::{host::guest::Network as GuestNetwork, tun::Tun};
use std::net::IpAddr;
use tokio::signal::unix::{SignalKind, signal};

pub(super) struct Device {
    network: GuestNetwork,
    tun: Tun,
}
impl Device {
    pub async fn open(
        namespace: Option<(u32, u64)>,
        addresses: &[IpAddr],
        routes: &[CidrPrefix],
        _guest: &[u8],
    ) -> Result<Self> {
        let (tun, network_guard) = match namespace {
            Some((pid, inode)) => {
                let tun = Tun::open_in_owned_namespace(pid, inode, "bee-guest0")?;
                let guard = GuestNetwork::open_routed(pid, inode, addresses, routes)?;
                (tun, guard)
            }
            None => {
                let tun = Tun::open("bee-guest0")?;
                let guard = GuestNetwork::open_routed_current(addresses, routes)?;
                (tun, guard)
            }
        };
        Ok(Self {
            network: network_guard,
            tun,
        })
    }
    pub fn name(&self) -> &str {
        self.tun.name()
    }
    pub async fn ready(&mut self) -> std::io::Result<()> {
        std::future::poll_fn(|cx| self.tun.poll_ready(cx)).await
    }
    pub fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        self.tun.read_packet()
    }
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        self.tun.write_packet(packet)
    }
    pub fn add_return_route(&mut self, local: IpAddr, remote: IpAddr) -> Result<()> {
        self.network.add_return_route(local, remote)
    }
    pub fn remove_return_route(&mut self, remote: IpAddr) -> Result<()> {
        self.network.remove_return_route(remote)
    }
    pub async fn close(self) -> Result<()> {
        drop(self);
        Ok(())
    }
}

pub(super) fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}
