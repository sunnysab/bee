//! Windows 进程令牌和传输策略构成的运行时权限。
use crate::{Error, Result, TransportPolicy};
use std::{
    ffi::c_void,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Luid {
    low: u32,
    high: i32,
}

#[repr(C)]
struct TokenStatistics {
    token_id: Luid,
    authentication_id: Luid,
    expiration_time: i64,
    token_type: i32,
    impersonation_level: i32,
    dynamic_charged: u32,
    dynamic_available: u32,
    group_count: u32,
    privilege_count: u32,
    modified_id: Luid,
}

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenThreadToken(thread: Handle, access: u32, open_as_self: i32, token: *mut Handle) -> i32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TokenIdentity {
    token_id: Luid,
    modified_id: Luid,
}

fn current_token() -> Result<TokenIdentity> {
    const TOKEN_QUERY: u32 = 0x0008;
    const ERROR_NO_TOKEN: u32 = 1008;
    const TOKEN_STATISTICS: u32 = 10;
    let mut token = std::ptr::null_mut();
    // SAFETY: 伪句柄有效，token 指向可写的句柄存储；失败时只在无模拟令牌时使用进程令牌。
    let opened = unsafe {
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0 {
            true
        } else if GetLastError() == ERROR_NO_TOKEN {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0
        } else {
            false
        }
    };
    if !opened {
        return Err(Error::Invalid("WINDOWS_TOKEN_QUERY"));
    }
    struct OwnedToken(Handle);
    impl Drop for OwnedToken {
        fn drop(&mut self) {
            // SAFETY: 此句柄由成功的 OpenThreadToken 或 OpenProcessToken 独占持有。
            unsafe { CloseHandle(self.0) };
        }
    }
    let token = OwnedToken(token);
    let mut stats = std::mem::MaybeUninit::<TokenStatistics>::uninit();
    let mut returned = 0;
    // SAFETY: 缓冲区与长度对应 TOKEN_STATISTICS；成功后系统填充整个结构。
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_STATISTICS,
            stats.as_mut_ptr().cast(),
            std::mem::size_of::<TokenStatistics>() as u32,
            &mut returned,
        )
    };
    if ok == 0 || returned as usize != std::mem::size_of::<TokenStatistics>() {
        return Err(Error::Invalid("WINDOWS_TOKEN_QUERY"));
    }
    // SAFETY: 上面的系统调用成功并返回了完整结构。
    let stats = unsafe { stats.assume_init() };
    Ok(TokenIdentity {
        token_id: stats.token_id,
        modified_id: stats.modified_id,
    })
}

/// 将传输策略绑定到创建时的有效 Windows 令牌。
///
/// 此凭证不授予管理员权限，也不校验网卡的实时身份或地址；系统仍负责 socket 权限。
#[derive(Clone)]
pub struct HostPermit {
    token: TokenIdentity,
    policy: Arc<dyn TransportPolicy>,
    closed: Arc<AtomicBool>,
}

impl HostPermit {
    /// 当前线程模拟令牌优先；无模拟时使用进程令牌。
    pub fn new(policy: Arc<dyn TransportPolicy>) -> Result<Self> {
        policy.check_alive()?;
        Ok(Self {
            token: current_token()?,
            policy,
            closed: Arc::new(AtomicBool::new(false)),
        })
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
        if result.is_err() {
            self.close();
        }
        result
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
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
        changed.token.modified_id.low ^= 1;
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
        let policy = Arc::new(DirectPolicy::default());
        let permit = HostPermit::new(policy.clone()).unwrap();
        let io = NativeIo::new(Some(permit), policy);
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket: Io<UdpSocket> = socket.into();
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
