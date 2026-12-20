//! Windows 进程令牌和传输策略构成的运行时权限。
use super::{interface, receive};
use bee_core::policy::TransportPolicy;
use bee_core::{Error, Result, RpcFailure};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use windows::Win32::{
    Foundation::{CloseHandle, ERROR_NO_TOKEN, HANDLE, LUID},
    Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_STATISTICS, TokenStatistics},
    System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
};

#[derive(Clone, Copy, PartialEq)]
struct TokenIdentity {
    token_id: LUID,
    modified_id: LUID,
}

fn current_token() -> Result<TokenIdentity> {
    let mut token = HANDLE::default();
    // SAFETY: 伪句柄有效，输出句柄指向可写存储；仅无线程令牌时读取进程令牌。
    let opened = unsafe {
        match OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) {
            Ok(()) => true,
            Err(error) if error.code().0 == (0x80070000u32 | ERROR_NO_TOKEN.0) as i32 => {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok()
            }
            Err(_) => false,
        }
    };
    if !opened {
        return Err(Error::Rpc(RpcFailure::WindowsTokenQuery));
    }
    struct OwnedToken(HANDLE);
    impl Drop for OwnedToken {
        fn drop(&mut self) {
            // SAFETY: 句柄由成功的 OpenThreadToken 或 OpenProcessToken 独占持有。
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
    let token = OwnedToken(token);
    let mut stats = TOKEN_STATISTICS::default();
    let mut returned = 0;
    // SAFETY: 缓冲区与长度对应 TOKEN_STATISTICS，且在调用期间有效。
    let result = unsafe {
        GetTokenInformation(
            token.0,
            TokenStatistics,
            Some(std::ptr::from_mut(&mut stats).cast()),
            std::mem::size_of::<TOKEN_STATISTICS>() as u32,
            &mut returned,
        )
    };
    if result.is_err() || returned as usize != std::mem::size_of::<TOKEN_STATISTICS>() {
        return Err(Error::Rpc(RpcFailure::WindowsTokenQuery));
    }
    Ok(TokenIdentity {
        token_id: stats.TokenId,
        modified_id: stats.ModifiedId,
    })
}

/// 将传输策略绑定到创建时的有效 Windows 令牌。
///
/// 此凭证不授予管理员权限；系统仍负责 socket 权限。
#[derive(Clone)]
pub struct HostPermit {
    token: TokenIdentity,
    policy: Arc<dyn TransportPolicy>,
    closed: Arc<AtomicBool>,
    interfaces: Vec<(interface::Interface, u64)>,
}

impl HostPermit {
    /// 当前线程模拟令牌优先；无模拟时使用进程令牌。
    pub fn new(policy: Arc<dyn TransportPolicy>) -> Result<Self> {
        policy.check_alive()?;
        if let Err(error) = interface::snapshot()
            && !interface::is_snapshot_unavailable(&error)
        {
            return Err(error);
        }
        Ok(Self {
            token: current_token()?,
            policy,
            closed: Arc::new(AtomicBool::new(false)),
            interfaces: Vec::new(),
        })
    }

    /// 等待网卡事实就绪；调用方可在移动身份及策略前异步完成启动检查。
    pub async fn ready(&self) -> Result<()> {
        self.check()?;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            std::future::poll_fn(interface::poll_snapshot),
        )
        .await
        .map_err(|_| Error::Rpc(RpcFailure::WindowsInterfaceTimeout))??;
        self.check()
    }

    pub fn check(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Rpc(RpcFailure::WindowsPermitClosed));
        }
        let result = current_token().and_then(|token| {
            if token != self.token {
                return Err(Error::Rpc(RpcFailure::WindowsTokenChanged));
            }
            self.policy.check_alive()
        });
        if result.is_err() && !matches!(result, Err(Error::Rpc(RpcFailure::WindowsTokenQuery))) {
            self.close();
        }
        result
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub fn bind_udp(
        &self,
        address: std::net::SocketAddr,
    ) -> Result<(std::net::UdpSocket, interface::Interface)> {
        self.check()?;
        let socket = std::net::UdpSocket::bind(address)?;
        let interface = interface::Interface::bind(&socket, &*self.policy)?;
        Ok((socket, interface))
    }

    pub fn with_interfaces(mut self, interfaces: Vec<(interface::Interface, u64)>) -> Self {
        self.interfaces = interfaces;
        self
    }

    pub fn check_sockets(&self, sockets: &[bee_io::Io<std::net::UdpSocket>]) -> Result<()> {
        self.check()?;
        let result = interface::check_sockets(&self.interfaces, sockets, &*self.policy);
        if result
            .as_ref()
            .is_err_and(|error| !interface::is_snapshot_unavailable(error))
        {
            self.close();
        }
        result
    }

    pub fn check_socket(
        &self,
        socket: &bee_io::Io<std::net::UdpSocket>,
    ) -> Result<interface::SnapshotLease> {
        self.check()?;
        let result = interface::check_socket(&self.interfaces, socket, &*self.policy);
        if result
            .as_ref()
            .is_err_and(|error| !interface::is_snapshot_unavailable(error))
        {
            self.close();
        }
        result
    }

    pub fn shares_state(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.closed, &other.closed)
    }

    pub fn tcp_bind(
        &self,
        socket: &impl std::os::windows::io::AsRawSocket,
        local: std::net::SocketAddr,
        outbound: bool,
    ) -> Result<interface::Interface> {
        self.check()?;
        interface::Interface::bind_for(
            socket,
            local,
            &*self.policy,
            bee_core::native::Protocol::Tcp,
            outbound,
        )
    }

    pub fn tcp_check(
        &self,
        socket: &impl std::os::windows::io::AsRawSocket,
        local: std::net::SocketAddr,
        interface: &interface::Interface,
        outbound: bool,
    ) -> Result<interface::SnapshotLease> {
        self.check()?;
        let lease = interface::snapshot()?;
        interface.check_for(
            socket,
            local,
            &lease,
            &*self.policy,
            bee_core::native::Protocol::Tcp,
            outbound,
        )?;
        lease.ensure_fresh()?;
        Ok(lease)
    }

    pub fn tcp_check_accept(
        &self,
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        interface: &interface::Interface,
    ) -> Result<()> {
        self.check()?;
        let index = self
            .policy
            .check_accept(bee_core::native::Protocol::Tcp, local, remote)?;
        if index != 0 && index != interface.index() {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        Ok(())
    }

    pub fn tcp_matches_udp(
        &self,
        udp: &bee_io::Io<std::net::UdpSocket>,
        interface: &interface::Interface,
        lease: &interface::SnapshotLease,
    ) -> Result<()> {
        self.check()?;
        interface::check_socket_with_snapshot(&self.interfaces, udp, &*self.policy, lease)?;
        let (bound, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == udp.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        if !bound.same_device(interface) {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        lease.ensure_fresh()
    }

    pub fn tcp_check_udp_alias(
        &self,
        udp: &std::net::UdpSocket,
        generation: u64,
        interface: &interface::Interface,
        lease: &interface::SnapshotLease,
    ) -> Result<()> {
        self.check()?;
        let (bound, _) = self
            .interfaces
            .iter()
            .find(|(_, bound_generation)| *bound_generation == generation)
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        bound.check(udp, lease, &*self.policy)?;
        if !bound.same_device(interface) {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        lease.ensure_fresh()
    }

    pub fn recv_udp(
        &self,
        socket: &bee_io::Io<std::net::UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, std::net::SocketAddr, interface::SnapshotLease)> {
        let lease = self.check_socket(socket)?;
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        let (length, remote) =
            crate::socket::try_udp(socket, tokio::io::Interest::READABLE, |socket| {
                let received = receive::recv(socket, buffer, interface.local(), interface.index())?;
                if lease.ensure_fresh().is_err() {
                    return Err(Error::Transport(
                        bee_core::TransportError::PolicyDatagramDenied,
                    ));
                }
                Ok(received)
            })?;
        Ok((length, remote, lease))
    }

    pub fn check_udp_send(
        &self,
        socket: &bee_io::Io<std::net::UdpSocket>,
    ) -> Result<interface::SnapshotLease> {
        let lease = self.check_socket(socket)?;
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        let index = self
            .policy
            .check_outbound_source(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
        if index != 0 && index != interface.index() {
            return Err(Error::Rpc(RpcFailure::WindowsInterfaceDenied));
        }
        lease.ensure_fresh()?;
        Ok(lease)
    }

    pub fn check_udp_accept(
        &self,
        socket: &bee_io::Io<std::net::UdpSocket>,
        remote: std::net::SocketAddr,
    ) -> Result<()> {
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Rpc(RpcFailure::WindowsSocketUnauthorized))?;
        let index = self.policy.check_accept(
            bee_core::native::Protocol::Udp,
            socket.local_addr()?,
            remote,
        )?;
        if index != 0 && index != interface.index() {
            return Err(Error::Transport(
                bee_core::TransportError::PolicyDatagramDenied,
            ));
        }
        self.policy
            .check_endpoint(bee_core::native::Protocol::Udp, remote)
    }

    pub fn policy(&self) -> Arc<dyn TransportPolicy> {
        Arc::clone(&self.policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::policy::DirectPolicy;

    #[test]
    fn current_token_is_stable_and_detects_changes() {
        let permit = HostPermit::new(Arc::new(DirectPolicy::default())).unwrap();
        assert!(permit.check().is_ok());
        let mut changed = permit.clone();
        changed.token.modified_id.LowPart ^= 1;
        assert!(matches!(
            changed.check(),
            Err(Error::Rpc(RpcFailure::WindowsTokenChanged))
        ));
        assert!(matches!(
            permit.check(),
            Err(Error::Rpc(RpcFailure::WindowsPermitClosed))
        ));
    }
}
