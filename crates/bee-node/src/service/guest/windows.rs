//! Windows Guest 独占 Wintun，按完整地址计划安装配置路由与已授权的回程主机路由。
use bee_core::{Error, Result, routing::CidrPrefix};
use bee_platform::{
    AddressPlan,
    tun::{Tunnel, TunnelIdentity, host_prefix, require_admin},
};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, time::Duration};

pub(super) struct Device {
    tun: Tunnel,
    plan: AddressPlan,
}
impl Device {
    pub async fn open(
        namespace: Option<(u32, u64)>,
        addresses: &[IpAddr],
        routes: &[CidrPrefix],
        guest: &[u8],
    ) -> Result<Self> {
        if namespace.is_some() {
            return Err(Error::Invalid("GUEST_NAMESPACE_LINUX_ONLY"));
        }
        require_admin()?;
        let digest = Sha256::new()
            .chain_update(b"bee/windows/guest/v1")
            .chain_update(guest)
            .finalize();
        let identity =
            TunnelIdentity::prepare(*digest.first_chunk::<16>().expect("SHA-256"), None, "Bee Guest").await?;
        let mut device = Self {
            tun: Tunnel::create(identity).await?,
            plan: AddressPlan::new(1, addresses.iter().copied(), routes.iter().copied()),
        };
        if let Err(error) = device.configure().await {
            device.close().await?;
            return Err(error);
        }
        Ok(device)
    }
    async fn configure(&mut self) -> Result<()> {
        self.tun.apply(&self.plan)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.tun.verify(&self.plan)?.is_none() {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Invalid("GUEST_ADDRESS_NOT_READY"));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }
    pub fn name(&self) -> &str {
        self.tun.name()
    }
    pub async fn ready(&mut self) -> std::io::Result<()> {
        self.tun.ready().await
    }
    pub fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.tun.read()?)
    }
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<()> {
        Ok(self.tun.write(packet)?)
    }
    fn update(&mut self, mut plan: AddressPlan) -> Result<()> {
        plan.version += 1;
        self.tun.apply(&plan)?;
        self.plan = plan;
        Ok(())
    }
    pub fn add_return_route(&mut self, _local: IpAddr, remote: IpAddr) -> Result<()> {
        let mut plan = self.plan.clone();
        plan.routes.insert(host_prefix(remote));
        self.update(plan)
    }
    pub fn verify_return_route(&self, remote: IpAddr) -> Result<()> {
        Ok(self.tun.verify_host_route(remote)?)
    }
    pub fn remove_return_route(&mut self, remote: IpAddr) -> Result<()> {
        let mut plan = self.plan.clone();
        plan.routes.remove(&host_prefix(remote));
        self.update(plan)
    }
    pub async fn close(self) -> Result<()> {
        Ok(self.tun.close().await?)
    }
}

pub(super) fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} }
    })
}
