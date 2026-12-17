//! Windows 进程令牌和传输策略构成的运行时权限。
pub use bee_platform::socket::win_net::HostPermit;
pub(crate) use bee_platform::socket::win_net::{interface, receive};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DirectPolicy,
        native_io::{NativeIo, UdpPayload},
        runtime::Io,
    };
    use std::{net::UdpSocket, sync::Arc};

    #[test]
    fn udp_policy_allows_unicast_and_refuses_broadcast() {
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
