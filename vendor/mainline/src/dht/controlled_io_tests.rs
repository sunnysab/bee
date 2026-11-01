//! Owned I/O stays with one client actor and is released on shutdown.
use super::*;
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Debug)]
struct CountingIo {
    socket: UdpSocket,
    sent: flume::Sender<()>,
    received: flume::Sender<()>,
}
impl DatagramIo for CountingIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let result = self.socket.recv_from(buffer);
        if result.is_ok() {
            let _ = self.received.try_send(());
        }
        result
    }
    fn send_to(&mut self, bytes: &[u8], target: SocketAddrV4) -> io::Result<usize> {
        let result = self.socket.send_to(bytes, target);
        if result.is_ok() {
            let _ = self.sent.try_send(());
        }
        result
    }
}

#[test]
fn owned_loopback_io_sends_receives_and_releases_port() {
    let testnet = Testnet::builder(3).build().unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let local = socket.local_addr().unwrap();
    let (send_tx, send_rx) = flume::bounded(1);
    let (recv_tx, recv_rx) = flume::bounded(1);
    let io = CountingIo {
        socket,
        sent: send_tx,
        received: recv_tx,
    };
    let mut builder = Dht::builder();
    builder
        .client_only()
        .bootstrap(&testnet.bootstrap)
        .bind_address(Ipv4Addr::LOCALHOST)
        .port(local.port());
    let dht = builder.build_with_io(Box::new(io)).unwrap();
    assert_eq!(SocketAddr::V4(dht.try_info().unwrap().local_addr()), local);
    send_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("actual send");
    recv_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("actual receive");
    dht.shutdown_timeout(Duration::from_secs(2)).unwrap();
    assert!(UdpSocket::bind(local).is_ok());
}

#[derive(Debug)]
struct AddressIo(SocketAddr);
impl DatagramIo for AddressIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.0)
    }
    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn send_to(&mut self, bytes: &[u8], _: SocketAddrV4) -> io::Result<usize> {
        Ok(bytes.len())
    }
}

#[test]
fn owned_io_rejects_invalid_configuration_before_actor_start() {
    let valid = SocketAddr::from(([127, 0, 0, 1], 12345));
    let mut builder = Dht::builder();
    assert!(builder.build_with_io(Box::new(AddressIo(valid))).is_err());
    let mut non_client = Dht::builder();
    non_client.no_bootstrap();
    assert!(non_client
        .build_with_io(Box::new(AddressIo(valid)))
        .is_err());
    builder.client_only();
    assert!(builder.build_with_io(Box::new(AddressIo(valid))).is_err());
    builder.no_bootstrap();
    for invalid in [
        SocketAddr::from(([0, 0, 0, 0], 12345)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 12345),
    ] {
        assert!(builder.build_with_io(Box::new(AddressIo(invalid))).is_err());
    }
    let mut wrong_ip = builder.clone();
    wrong_ip.bind_address(Ipv4Addr::new(127, 0, 0, 2));
    assert!(wrong_ip.build_with_io(Box::new(AddressIo(valid))).is_err());
    let mut wrong_port = builder.clone();
    wrong_port.port(12346);
    assert!(wrong_port
        .build_with_io(Box::new(AddressIo(valid)))
        .is_err());
}

#[derive(Debug)]
struct PanicIo {
    socket: Option<UdpSocket>,
    armed: Arc<AtomicBool>,
    entered: flume::Sender<()>,
    panic_local: bool,
    panic_drop: bool,
}
impl DatagramIo for PanicIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        assert!(!self.panic_local, "local address panic");
        self.socket.as_ref().unwrap().local_addr()
    }
    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if !self.panic_drop && self.armed.load(Ordering::Acquire) {
            let _ = self.entered.try_send(());
            panic!("receive panic");
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn send_to(&mut self, bytes: &[u8], _: SocketAddrV4) -> io::Result<usize> {
        Ok(bytes.len())
    }
}
impl Drop for PanicIo {
    fn drop(&mut self) {
        drop(self.socket.take());
        if self.panic_drop && self.armed.load(Ordering::Acquire) {
            let _ = self.entered.try_send(());
            panic!("provider drop panic");
        }
    }
}

#[test]
fn provider_panic_reports_sticky_unclean_join_and_releases_socket() {
    for panic_drop in [false, true] {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local = socket.local_addr().unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let (entered, received) = flume::bounded(1);
        let io = PanicIo {
            socket: Some(socket),
            armed: Arc::clone(&armed),
            entered,
            panic_local: false,
            panic_drop,
        };
        let mut builder = Dht::builder();
        builder.client_only().no_bootstrap();
        let dht = builder.build_with_io(Box::new(io)).unwrap();
        armed.store(true, Ordering::Release);
        if !panic_drop {
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("callback reached");
        }
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let callers: Vec<_> = (0..2)
            .map(|_| {
                let node = dht.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    node.shutdown_timeout(Duration::from_secs(2))
                })
            })
            .collect();
        barrier.wait();
        for caller in callers {
            assert!(matches!(caller.join().unwrap(), Err(RequestError::Closed)));
        }
        assert!(dht.counters().closed());
        assert_eq!(dht.counters().active_queries(), 0);
        assert_eq!(dht.counters().waiters(), 0);
        assert!(UdpSocket::bind(local).is_ok());
        assert!(matches!(
            dht.shutdown_timeout(Duration::from_secs(2)),
            Err(RequestError::Closed)
        ));
        if panic_drop {
            received
                .recv_timeout(Duration::from_secs(2))
                .expect("provider dropped");
        }
    }
}

#[test]
fn initial_local_address_panic_unwinds_before_spawn_and_releases_socket() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = socket.local_addr().unwrap();
    let (entered, _received) = flume::bounded(1);
    let io = PanicIo {
        socket: Some(socket),
        armed: Arc::new(AtomicBool::new(false)),
        entered,
        panic_local: true,
        panic_drop: false,
    };
    let mut builder = Dht::builder();
    builder.client_only().no_bootstrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        builder.build_with_io(Box::new(io))
    }));
    assert!(result.is_err());
    assert!(UdpSocket::bind(local).is_ok());
}
