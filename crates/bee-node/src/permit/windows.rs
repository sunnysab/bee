//! Windows 进程令牌和传输策略构成的运行时权限。
#[path = "windows/interface.rs"]
pub(crate) mod interface;
#[path = "windows/receive.rs"]
pub(crate) mod receive;
use crate::{Error, Result, TransportPolicy};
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
        return Err(Error::Invalid("WINDOWS_TOKEN_QUERY"));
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
        return Err(Error::Invalid("WINDOWS_TOKEN_QUERY"));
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
        .map_err(|_| Error::Invalid("WINDOWS_INTERFACE_TIMEOUT"))??;
        self.check()
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Invalid("WINDOWS_PERMIT_CLOSED"));
        }
        let result = current_token().and_then(|token| {
            if token != self.token {
                return Err(Error::Invalid("WINDOWS_TOKEN_CHANGED"));
            }
            self.policy.check_alive()
        });
        if result.is_err() && !matches!(result, Err(Error::Invalid("WINDOWS_TOKEN_QUERY"))) {
            self.close();
        }
        result
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn bind_udp(
        &self,
        address: std::net::SocketAddr,
    ) -> Result<(std::net::UdpSocket, interface::Interface)> {
        self.check()?;
        let socket = std::net::UdpSocket::bind(address)?;
        let interface = interface::Interface::bind(&socket, &*self.policy)?;
        Ok((socket, interface))
    }

    pub(crate) fn with_interfaces(mut self, interfaces: Vec<(interface::Interface, u64)>) -> Self {
        self.interfaces = interfaces;
        self
    }

    pub(crate) fn check_sockets(
        &self,
        sockets: &[crate::runtime::Io<std::net::UdpSocket>],
    ) -> Result<()> {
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

    pub(crate) fn check_socket(
        &self,
        socket: &crate::runtime::Io<std::net::UdpSocket>,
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

    pub(crate) fn shares_state(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.closed, &other.closed)
    }

    pub(crate) fn tcp_bind(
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

    pub(crate) fn tcp_check(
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

    pub(crate) fn tcp_check_accept(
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
            return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
        }
        Ok(())
    }

    pub(crate) fn tcp_matches_udp(
        &self,
        udp: &crate::runtime::Io<std::net::UdpSocket>,
        interface: &interface::Interface,
        lease: &interface::SnapshotLease,
    ) -> Result<()> {
        self.check()?;
        interface::check_socket_with_snapshot(&self.interfaces, udp, &*self.policy, lease)?;
        let (bound, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == udp.generation())
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        if !bound.same_device(interface) {
            return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
        }
        lease.ensure_fresh()
    }

    pub(crate) fn tcp_check_udp_alias(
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
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        bound.check(udp, lease, &*self.policy)?;
        if !bound.same_device(interface) {
            return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
        }
        lease.ensure_fresh()
    }

    pub(crate) fn recv_udp(
        &self,
        socket: &crate::runtime::Io<std::net::UdpSocket>,
        buffer: &mut [u8],
    ) -> Result<(usize, std::net::SocketAddr, interface::SnapshotLease)> {
        let lease = self.check_socket(socket)?;
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        let (length, remote) = socket.try_core(tokio::io::Interest::READABLE, |socket| {
            let received = receive::recv(socket, buffer, interface.local(), interface.index())?;
            if lease.ensure_fresh().is_err() {
                return Err(Error::Invalid("NATIVE_ACCEPT_DENIED"));
            }
            Ok(received)
        })?;
        Ok((length, remote, lease))
    }

    pub(crate) fn check_udp_send(
        &self,
        socket: &crate::runtime::Io<std::net::UdpSocket>,
    ) -> Result<interface::SnapshotLease> {
        let lease = self.check_socket(socket)?;
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        let index = self
            .policy
            .check_outbound_source(bee_core::native::Protocol::Udp, socket.local_addr()?)?;
        if index != 0 && index != interface.index() {
            return Err(Error::Invalid("WINDOWS_INTERFACE_DENIED"));
        }
        lease.ensure_fresh()?;
        Ok(lease)
    }

    pub(crate) fn check_udp_accept(
        &self,
        socket: &crate::runtime::Io<std::net::UdpSocket>,
        remote: std::net::SocketAddr,
    ) -> Result<()> {
        let (interface, _) = self
            .interfaces
            .iter()
            .find(|(_, generation)| *generation == socket.generation())
            .ok_or(Error::Invalid("WINDOWS_SOCKET_UNAUTHORIZED"))?;
        let index = self.policy.check_accept(
            bee_core::native::Protocol::Udp,
            socket.local_addr()?,
            remote,
        )?;
        if index != 0 && index != interface.index() {
            return Err(Error::Invalid("NATIVE_ACCEPT_DENIED"));
        }
        self.policy
            .check_endpoint(bee_core::native::Protocol::Udp, remote)
    }

    pub(crate) fn policy(&self) -> Arc<dyn TransportPolicy> {
        Arc::clone(&self.policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DirectPolicy;

    #[test]
    fn current_token_is_stable_and_detects_changes() {
        let permit = HostPermit::new(Arc::new(DirectPolicy::default())).unwrap();
        assert!(permit.check().is_ok());
        let mut changed = permit.clone();
        changed.token.modified_id.LowPart ^= 1;
        assert!(matches!(
            changed.check(),
            Err(Error::Invalid("WINDOWS_TOKEN_CHANGED"))
        ));
        assert!(matches!(
            permit.check(),
            Err(Error::Invalid("WINDOWS_PERMIT_CLOSED"))
        ));
    }

    #[test]
    fn udp_policy_allows_unicast_and_refuses_broadcast() {
        use crate::{
            native_io::{NativeIo, UdpPayload},
            runtime::Io,
        };
        use std::net::UdpSocket;
        interface::wait_for_snapshot();
        let policy = Arc::new(DirectPolicy::default());
        let permit = HostPermit::new(policy.clone()).unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let (socket, interface) = permit.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket: Io<UdpSocket> = socket.into();
        let permit = permit.with_interfaces(vec![(interface, socket.generation())]);
        let io = NativeIo::new(Some(permit), policy);
        let destination = receiver.local_addr().unwrap();
        io.send_udp_checked(&socket, None, destination, UdpPayload::Metered(b"ok"))
            .unwrap();
        let mut buf = [0; 8];
        assert_eq!(receiver.recv_from(&mut buf).unwrap().0, 2);
        assert!(
            io.send_udp_checked(
                &socket,
                None,
                "255.255.255.255:42".parse().unwrap(),
                UdpPayload::Metered(b"no")
            )
            .is_err()
        );
        assert!(
            io.check_received_udp(destination, "255.255.255.255:42".parse().unwrap())
                .is_err()
        );
    }
}
