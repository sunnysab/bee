//! Controlled I/O plumbing tests; no host authorization is modeled here.
use super::*;
use crate::binding_tests::{bound_lo, next_request, pmp_address_response, pmp_map_response, stub};
use igd_next::aio::controlled::{Datagram, Factory, IoFuture, Protocol as IoProtocol, Purpose};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Mutex,
};

#[derive(Debug)]
struct LoopbackFactory {
    expected: GatewayBinding,
    protocol: IoProtocol,
    purposes: Mutex<Vec<Purpose>>,
}

#[derive(Debug)]
struct LoopbackSocket(UdpSocket);

impl Datagram for LoopbackSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.0.connect(target)
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move { self.0.send(bytes) })
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            // A larger buffer detects truncation before returning any data to the decoder.
            let mut buffer = [0u8; 65536];
            loop {
                match self.0.recv(&mut buffer) {
                    Ok(n) if n <= bytes.len() => {
                        bytes[..n].copy_from_slice(&buffer[..n]);
                        return Ok(n);
                    }
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized datagram",
                        ));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await
                    }
                    Err(e) => return Err(e),
                }
            }
        })
    }
}

impl Factory for LoopbackFactory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        if binding != &self.expected || protocol != self.protocol {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected binding or protocol",
            ));
        }
        self.purposes.lock().unwrap().push(purpose);
        let socket = UdpSocket::bind((binding.local_addr, 0))?;
        socket.set_nonblocking(true)?;
        Ok(Box::new(LoopbackSocket(socket)))
    }
}

#[tokio::test]
async fn controlled_nat_pmp_map_and_owned_cleanup_use_factory() {
    let gateway = Ipv4Addr::new(127, 0, 2, 1);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 2, 2), gateway);
    let server = stub(gateway).await;
    let factory = Arc::new(LoopbackFactory {
        expected: bound.clone(),
        protocol: IoProtocol::NatPmp,
        purposes: Mutex::new(Vec::new()),
    });
    let guard = RequestGuard::new(|| Ok(())).with_io(factory.clone());
    let task = tokio::spawn(async move {
        let mut buf = [0; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        server
            .send_to(&pmp_map_response(45000, 42424, 60), peer)
            .await
            .unwrap();
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(&buf[..n], &[0, 0]);
        server
            .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
            .await
            .unwrap();
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[8..12], &[0; 4]);
    });
    let mapping = nat_pmp::Mapping::new(
        Protocol::Udp,
        bound.local_addr,
        NonZeroU16::new(45000).unwrap(),
        gateway,
        None,
        Some(&bound),
        Some(&guard),
    )
    .await
    .unwrap();
    mapping.release(Some(&bound)).await.unwrap();
    task.await.unwrap();
    assert_eq!(
        *factory.purposes.lock().unwrap(),
        vec![
            Purpose::Live,
            Purpose::Cleanup {
                internal_port: 45000,
                external_port: 42424,
                nonce: None
            }
        ]
    );
}

#[tokio::test]
async fn controlled_binding_mismatch_never_calls_factory() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 2, 3), Ipv4Addr::new(127, 0, 2, 4));
    let factory = Arc::new(LoopbackFactory {
        expected: bound.clone(),
        protocol: IoProtocol::NatPmp,
        purposes: Mutex::new(Vec::new()),
    });
    let guard = RequestGuard::new(|| Ok(())).with_io(factory.clone());
    assert!(
        nat_pmp::probe_available(
            bound.local_addr,
            Ipv4Addr::new(127, 0, 2, 5),
            Some(&bound),
            Some(&guard)
        )
        .await
        .is_err()
    );
    assert!(factory.purposes.lock().unwrap().is_empty());
}

#[derive(Debug)]
struct RejectFactory;
impl Factory for RejectFactory {
    fn datagram(
        &self,
        _: &GatewayBinding,
        protocol: IoProtocol,
        _: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        if protocol == IoProtocol::UpnpSsdp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SSDP not implemented",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "rejected by test factory",
        ))
    }
}

#[tokio::test]
async fn factory_rejection_does_not_fall_back_and_upnp_requires_ssdp() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 2, 6), Ipv4Addr::new(127, 0, 2, 7));
    let guard = RequestGuard::new(|| Ok(())).with_io(Arc::new(RejectFactory));
    assert!(
        nat_pmp::probe_available(
            bound.local_addr,
            bound.gateway_addr,
            Some(&bound),
            Some(&guard)
        )
        .await
        .is_err()
    );
    assert!(
        pcp::probe_available(
            bound.local_addr,
            bound.gateway_addr,
            Some(&bound),
            Some(&guard)
        )
        .await
        .is_err()
    );
    let probe = Probe::from_output(
        Config {
            enable_upnp: true,
            enable_pcp: false,
            enable_nat_pmp: false,
            protocol: Protocol::Udp,
        },
        ProbeOutput {
            upnp: false,
            pcp: false,
            nat_pmp: false,
        },
        bound.local_addr,
        bound.gateway_addr,
        Some(Arc::new(bound)),
        Some(guard),
        Arc::new(Metrics::default()),
    )
    .await;
    assert!(!probe.output().upnp);
    assert_eq!(probe.failure, Some(MappingFailureKind::Other));
}

#[tokio::test]
async fn pcp_map_renew_and_cleanup_keep_owned_nonce_on_both_transports() {
    for controlled in [false, true] {
        let gateway = Ipv4Addr::new(127, 0, 2, if controlled { 10 } else { 12 });
        let local = Ipv4Addr::new(127, 0, 2, if controlled { 11 } else { 13 });
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = Arc::new(LoopbackFactory {
            expected: bound.clone(),
            protocol: IoProtocol::Pcp,
            purposes: Mutex::new(Vec::new()),
        });
        let guard = RequestGuard::new(|| Ok(()));
        let guard = if controlled {
            guard.with_io(factory.clone())
        } else {
            guard
        };
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let mut original_nonce = [0u8; 12];
            for step in 0..3 {
                let (n, peer) = next_request(&server, &mut buf).await;
                assert_eq!(peer.ip(), local);
                assert_ne!(peer.port(), 0);
                assert_eq!(n, 60);
                assert_eq!(&buf[..2], &[2, 1]);
                assert_eq!(buf[36], 17);
                assert_eq!(u16::from_be_bytes([buf[40], buf[41]]), 45010);
                let lifetime = u32::from_be_bytes(buf[4..8].try_into().unwrap());
                if step == 0 {
                    original_nonce.copy_from_slice(&buf[24..36]);
                } else {
                    assert!(buf[24..36] == original_nonce, "PCP nonce changed");
                }
                if step == 2 {
                    assert_eq!(lifetime, 0);
                    break;
                }
                assert_ne!(lifetime, 0);
                let mut response = [0u8; 60];
                response[0] = 2;
                response[1] = 0x81;
                response[4..8].copy_from_slice(&60u32.to_be_bytes());
                response[24..60].copy_from_slice(&buf[24..60]);
                response[42..44].copy_from_slice(&42434u16.to_be_bytes());
                response[44..60]
                    .copy_from_slice(&Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped().octets());
                server.send_to(&response, peer).await.unwrap();
            }
            original_nonce
        });
        let mapping = pcp::Mapping::new(
            Protocol::Udp,
            local,
            NonZeroU16::new(45010).unwrap(),
            gateway,
            None,
            Some(&bound),
            Some(&guard),
        )
        .await
        .unwrap();
        let renewed = mapping.renew(Some(&bound), Some(&guard)).await.unwrap();
        assert_eq!(renewed.info().external.port(), 42434);
        renewed.release(Some(&bound)).await.unwrap();
        let nonce = task.await.unwrap();
        let purposes = factory.purposes.lock().unwrap();
        if controlled {
            assert_eq!(purposes.len(), 3);
            assert!(matches!(purposes[0], Purpose::Live));
            assert!(matches!(purposes[1], Purpose::Live));
            match purposes[2] {
                Purpose::Cleanup {
                    internal_port: 45010,
                    external_port: 42434,
                    nonce: Some(cleanup_nonce),
                } => {
                    assert!(cleanup_nonce == nonce, "cleanup purpose nonce changed");
                }
                _ => panic!("unexpected cleanup purpose"),
            }
        } else {
            assert!(purposes.is_empty());
        }
    }
}

#[derive(Clone, Copy)]
enum AddressFailure {
    Decode,
    Timeout,
    Oversized,
}

#[tokio::test]
async fn nat_pmp_address_failures_release_only_owned_mapping_and_keep_error() {
    for (index, controlled, failure) in [
        (0, true, AddressFailure::Decode),
        (1, false, AddressFailure::Timeout),
        (2, true, AddressFailure::Oversized),
        (3, true, AddressFailure::Timeout),
    ] {
        let gateway = Ipv4Addr::new(127, 0, 3, 10 + index * 2);
        let local = Ipv4Addr::new(127, 0, 3, 11 + index * 2);
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = Arc::new(LoopbackFactory {
            expected: bound.clone(),
            protocol: IoProtocol::NatPmp,
            purposes: Mutex::new(Vec::new()),
        });
        let guard = RequestGuard::new(|| Ok(()));
        let guard = if controlled {
            guard.with_io(factory.clone())
        } else {
            guard
        };
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_ne!(peer.port(), 0);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45011);
            assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            server
                .send_to(&pmp_map_response(45011, 42435, 60), peer)
                .await
                .unwrap();
            let (n, address_peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer, address_peer);
            assert_eq!(&buf[..n], &[0, 0]);
            match failure {
                AddressFailure::Decode => {
                    server.send_to(&[0], peer).await.unwrap();
                }
                AddressFailure::Timeout => {}
                AddressFailure::Oversized => {
                    server.send_to(&[0u8; 128], peer).await.unwrap();
                }
            }
            let (n, cleanup_peer) = next_request(&server, &mut buf).await;
            assert_eq!(cleanup_peer.ip(), local);
            assert_ne!(cleanup_peer.port(), 0);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45011);
            assert_eq!(&buf[6..12], &[0; 6]);
        });
        let error = nat_pmp::Mapping::new(
            Protocol::Udp,
            local,
            NonZeroU16::new(45011).unwrap(),
            gateway,
            None,
            Some(&bound),
            Some(&guard),
        )
        .await
        .unwrap_err();
        match failure {
            AddressFailure::Decode => assert!(matches!(error, nat_pmp::Error::Protocol { .. })),
            AddressFailure::Timeout => assert!(
                matches!(error, nat_pmp::Error::Io { source, .. } if source.kind() == io::ErrorKind::TimedOut)
            ),
            AddressFailure::Oversized => assert!(
                matches!(error, nat_pmp::Error::Io { source, .. } if source.kind() == io::ErrorKind::InvalidData)
            ),
        }
        task.await.unwrap();
        let purposes = factory.purposes.lock().unwrap();
        if controlled {
            assert_eq!(
                *purposes,
                vec![
                    Purpose::Live,
                    Purpose::Cleanup {
                        internal_port: 45011,
                        external_port: 42435,
                        nonce: None
                    }
                ]
            );
        } else {
            assert!(purposes.is_empty());
        }
    }
}

#[derive(Debug)]
struct DenyCleanup(Arc<LoopbackFactory>);
impl Factory for DenyCleanup {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        if matches!(purpose, Purpose::Cleanup { .. }) {
            self.0.purposes.lock().unwrap().push(purpose);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cleanup denied",
            ));
        }
        self.0.datagram(binding, protocol, purpose)
    }
}

#[tokio::test]
async fn nat_pmp_cleanup_denial_preserves_address_error() {
    let gateway = Ipv4Addr::new(127, 0, 3, 20);
    let local = Ipv4Addr::new(127, 0, 3, 21);
    let bound = bound_lo(local, gateway);
    let server = stub(gateway).await;
    let factory = Arc::new(LoopbackFactory {
        expected: bound.clone(),
        protocol: IoProtocol::NatPmp,
        purposes: Mutex::new(Vec::new()),
    });
    let guard = RequestGuard::new(|| Ok(())).with_io(Arc::new(DenyCleanup(factory.clone())));
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 32];
        let (_, peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer.ip(), local);
        server
            .send_to(&pmp_map_response(45012, 42436, 60), peer)
            .await
            .unwrap();
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(&buf[..n], &[0, 0]);
        server.send_to(&[0], peer).await.unwrap();
        server
    });
    let error = nat_pmp::Mapping::new(
        Protocol::Udp,
        local,
        NonZeroU16::new(45012).unwrap(),
        gateway,
        None,
        Some(&bound),
        Some(&guard),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, nat_pmp::Error::Protocol { .. }));
    assert_eq!(
        *factory.purposes.lock().unwrap(),
        vec![
            Purpose::Live,
            Purpose::Cleanup {
                internal_port: 45012,
                external_port: 42436,
                nonce: None
            }
        ]
    );
    let server = task.await.unwrap();
    assert!(server.try_recv_from(&mut [0u8; 32]).is_err());
}

#[tokio::test]
async fn service_withdraws_nat_pmp_renewal_after_address_failure_even_if_cleanup_denied() {
    for deny_cleanup in [false, true] {
        let gateway = Ipv4Addr::new(127, 0, 4, if deny_cleanup { 3 } else { 1 });
        let local = Ipv4Addr::new(127, 0, 4, if deny_cleanup { 4 } else { 2 });
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = Arc::new(LoopbackFactory {
            expected: bound.clone(),
            protocol: IoProtocol::NatPmp,
            purposes: Mutex::new(Vec::new()),
        });
        let io: Arc<dyn Factory> = if deny_cleanup {
            Arc::new(DenyCleanup(factory.clone()))
        } else {
            factory.clone()
        };
        let (_tx, rx) = mpsc::channel(1);
        let (mut service, mut address, mut info) = Service::new(
            Config {
                enable_upnp: false,
                enable_pcp: false,
                enable_nat_pmp: true,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(bound)),
            rx,
            None,
            None,
            Default::default(),
        );
        service.io_factory = Some(io);
        service.binding_tx.send_modify(|state| state.valid = true);
        service.local_port = NonZeroU16::new(45101);
        service.full_probe.last_nat_pmp = Some(Instant::now());
        service.get_mapping(None);
        let task = service.mapping_task.take().unwrap();
        let answer_creation = async {
            let mut buf = [0u8; 32];
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(n, 12);
            assert_eq!(peer.ip(), local);
            server
                .send_to(&pmp_map_response(45101, 42501, 60), peer)
                .await
                .unwrap();
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(&buf[..n], &[0, 0]);
            server
                .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(task, answer_creation);
        service.on_mapping_result(result).await;
        assert_eq!(address.borrow_and_update().unwrap().port(), 42501);
        assert!(info.borrow_and_update().is_some());
        let mut snapshot = service.snapshot_tx.subscribe();
        let original_sequence = snapshot.borrow_and_update().info_sequence;
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let task = service.mapping_task.take().unwrap();
        let answer_renewal = async {
            let mut buf = [0u8; 32];
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(n, 12);
            assert_eq!(peer.ip(), local);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45101);
            assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
            assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            server
                .send_to(&pmp_map_response(45101, 42501, 60), peer)
                .await
                .unwrap();
            let (n, address_peer) = next_request(&server, &mut buf).await;
            assert_eq!(address_peer, peer);
            assert_eq!(&buf[..n], &[0, 0]);
            if !deny_cleanup {
                server.send_to(&[0], peer).await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(task, answer_renewal);
        let error = result.as_ref().unwrap().as_ref().unwrap_err();
        assert!(error.lease_uncertain());
        assert_eq!(
            error.failure_kind(),
            if deny_cleanup {
                MappingFailureKind::Timeout
            } else {
                MappingFailureKind::Other
            }
        );
        service.on_mapping_result(result).await;
        if !deny_cleanup {
            let mut buf = [0u8; 32];
            let (n, cleanup_peer) = next_request(&server, &mut buf).await;
            assert_eq!(cleanup_peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45101);
            assert_eq!(&buf[6..12], &[0; 6]);
        }
        assert!(address.has_changed().unwrap());
        assert!(address.borrow_and_update().is_none());
        assert!(info.has_changed().unwrap());
        assert!(info.borrow_and_update().is_none());
        assert!(service.current_mapping.current().is_none());
        let latest = snapshot.borrow_and_update().clone();
        assert!(latest.info.is_none());
        assert_eq!(latest.info_sequence, original_sequence);
        assert_eq!(
            latest.failure,
            Some(if deny_cleanup {
                MappingFailureKind::Timeout
            } else {
                MappingFailureKind::Other
            })
        );
        assert!(service.retry_at.is_some());
        assert!(service.retry_delay <= RETRY_MAX);
        assert_eq!(
            *factory.purposes.lock().unwrap(),
            vec![
                Purpose::Live,
                Purpose::Live,
                Purpose::Cleanup {
                    internal_port: 45101,
                    external_port: 42501,
                    nonce: None
                },
            ]
        );
        assert!(server.try_recv_from(&mut [0u8; 32]).is_err());
        service.shutdown().await;
    }
}

#[derive(Debug)]
struct ScopeFactory {
    inner: LoopbackFactory,
    next: std::sync::atomic::AtomicU64,
    requests: Mutex<Vec<(Purpose, Option<u64>)>>,
}

#[derive(Debug)]
struct ScopeDatagram {
    inner: Box<dyn Datagram>,
    scope: Option<u64>,
}

impl Datagram for ScopeDatagram {
    fn mapping_scope(&self) -> Option<u64> {
        self.scope
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.inner.connect(target)
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        self.inner.send(bytes)
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        self.inner.recv(bytes)
    }
}

impl Factory for ScopeFactory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        self.datagram_scoped(binding, protocol, purpose, None)
    }
    fn datagram_scoped(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
        scope: Option<u64>,
    ) -> io::Result<Box<dyn Datagram>> {
        self.requests.lock().unwrap().push((purpose, scope));
        let socket_scope = if purpose == Purpose::Live {
            Some(self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        } else {
            None
        };
        Ok(Box::new(ScopeDatagram {
            inner: self.inner.datagram(binding, protocol, purpose)?,
            scope: socket_scope,
        }))
    }
}

fn scope_factory(bound: GatewayBinding, protocol: IoProtocol) -> Arc<ScopeFactory> {
    Arc::new(ScopeFactory {
        inner: LoopbackFactory {
            expected: bound,
            protocol,
            purposes: Mutex::new(Vec::new()),
        },
        next: std::sync::atomic::AtomicU64::new(1),
        requests: Mutex::new(Vec::new()),
    })
}

// The loopback factory labels sockets; it does not model native host authorization.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn coalesced_deactivate_and_same_port_update_get_a_fresh_mapping() {
    async fn next_map(
        server: &tokio::net::UdpSocket,
        local: Ipv4Addr,
        cleanups: &mut usize,
    ) -> Result<SocketAddr, String> {
        let mut buf = [0u8; 32];
        for _ in 0..12 {
            let (n, peer) =
                tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                    .await
                    .map_err(|_| "timed out waiting for a PMP request".to_string())?
                    .map_err(|e| e.to_string())?;
            if peer.ip() != local || peer.port() == 0 {
                return Err(format!("unexpected request source: {peer}"));
            }
            if buf[..n] == [0, 0] {
                server
                    .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
                    .await
                    .map_err(|e| e.to_string())?;
            } else if n == 12 && buf[..2] == [0, 1] && u16::from_be_bytes([buf[4], buf[5]]) == 4000
            {
                if buf[8..12] == [0; 4] {
                    if buf[6..8] != [0; 2] {
                        return Err("unexpected cleanup port".into());
                    }
                    *cleanups += 1;
                } else {
                    return Ok(peer);
                }
            } else {
                return Err(format!("unexpected PMP request: {:?}", &buf[..n]));
            }
        }
        Err("too many PMP requests before MAP".into())
    }

    async fn finish_map(server: &tokio::net::UdpSocket, peer: SocketAddr) -> Result<(), String> {
        server
            .send_to(&pmp_map_response(4000, 42501, 7200), peer)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 32];
        let (n, query_peer) =
            tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await
                .map_err(|_| "timed out waiting for MAP address query".to_string())?
                .map_err(|e| e.to_string())?;
        if query_peer != peer || buf[..n] != [0, 0] {
            return Err(format!(
                "unexpected MAP address query from {query_peer}: {:?}",
                &buf[..n]
            ));
        }
        server
            .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn success(
        watch: &mut watch::Receiver<MappingSnapshot>,
        after: u64,
    ) -> Result<MappingSnapshot, String> {
        loop {
            let snapshot = watch.borrow_and_update().clone();
            if snapshot.info.is_some() && snapshot.info_sequence > after {
                return Ok(snapshot);
            }
            tokio::time::timeout(Duration::from_secs(2), watch.changed())
                .await
                .map_err(|_| "timed out waiting for mapping publication".to_string())?
                .map_err(|e| e.to_string())?;
        }
    }

    tokio::time::timeout(Duration::from_secs(15), async {
        let local = Ipv4Addr::new(127, 0, 14, 2);
        let gateway = Ipv4Addr::new(127, 0, 14, 1);
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let client = Client::new_bound_controlled(
            Config {
                enable_upnp: false,
                enable_pcp: false,
                enable_nat_pmp: true,
                protocol: Protocol::Udp,
            },
            bound,
            factory.clone(),
        )
        .expect("real network listener must start in the owned namespace");
        let mut snapshots = client.watch_mapping_snapshot();
        let address = client.watch_external_address();
        let info = client.watch_mapping_info();
        let port = NonZeroU16::new(4000).unwrap();
        let mut cleanups = 0;
        let scenario = tokio::time::timeout(Duration::from_secs(7), async {
            client.update_local_port(port);
            let peer = next_map(&server, local, &mut cleanups).await?;
            finish_map(&server, peer).await?;
            let first = success(&mut snapshots, 0).await?;
            let first_address = *address.borrow();
            client.deactivate();
            let inactive = client.service.active.load(Ordering::Acquire) == INACTIVE;
            client.update_local_port(port);
            let control = *client.service.control.as_ref().unwrap().borrow();
            let second_peer = next_map(&server, local, &mut cleanups).await?;
            let during = snapshots.borrow().clone();
            let during_address = *address.borrow();
            let during_info = info.borrow().clone();
            let requests_before_ack = factory.requests.lock().unwrap().clone();
            let cleanups_before_ack = cleanups;
            finish_map(&server, second_peer).await?;
            let second = success(&mut snapshots, first.info_sequence).await?;
            Ok::<_, String>((
                first,
                first_address,
                inactive,
                control,
                during,
                during_address,
                during_info,
                requests_before_ack,
                cleanups_before_ack,
                second,
            ))
        })
        .await;
        let shutdown = client.shutdown().await;
        let stopped = snapshots.borrow().clone();
        let stopped_address = *address.borrow();
        let stopped_info = info.borrow().clone();
        let mut buf = [0u8; 32];
        let final_cleanup =
            tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf)).await;
        let requests = factory.requests.lock().unwrap().clone();

        assert!(
            shutdown.is_ok(),
            "client and listener must be joined: {shutdown:?}"
        );
        let (
            first,
            first_address,
            inactive,
            control,
            during,
            during_address,
            during_info,
            before,
            count,
            second,
        ) = scenario
            .expect("reactivation scenario timed out")
            .expect("PMP fixture failed");
        let scope_a = first.mapping_scope.expect("first MAP scope");
        let scope_b = second.mapping_scope.expect("second MAP scope");
        assert!(
            inactive && control == Control::Run,
            "Deactivate and Run must coalesce before the service runs"
        );
        assert_ne!(scope_a, scope_b);
        assert!(second.info_sequence > first.info_sequence);
        assert_eq!(first.info, second.info);
        assert_eq!(
            first_address,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42501))
        );
        assert!(
            during.info.is_none()
                && during.mapping_scope.is_none()
                && during_address.is_none()
                && during_info.is_none()
        );
        let cleanup = Purpose::Cleanup {
            internal_port: 4000,
            external_port: 42501,
            nonce: None,
        };
        let old_cleanup = before
            .iter()
            .position(|entry| *entry == (cleanup, Some(scope_a)))
            .expect("old cleanup must precede replacement MAP");
        assert!(before[old_cleanup + 1..].contains(&(Purpose::Live, None)));
        assert_eq!(
            count, 1,
            "old cleanup must reach the gateway before replacement MAP"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|entry| **entry == (cleanup, Some(scope_a)))
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|entry| **entry == (cleanup, Some(scope_b)))
                .count(),
            1
        );
        let (n, peer) = final_cleanup
            .expect("final cleanup timed out")
            .expect("final cleanup receive failed");
        assert_eq!(peer.ip(), local);
        assert_ne!(peer.port(), 0);
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
        assert_eq!(&buf[6..12], &[0; 6]);
        assert!(
            stopped.info.is_none()
                && stopped.mapping_scope.is_none()
                && stopped_address.is_none()
                && stopped_info.is_none()
        );
    })
    .await
    .expect("the coalesced reactivation scenario finishes in time");
}

#[tokio::test]
async fn mapping_scopes_follow_request_sockets_and_owned_cleanup() {
    for (index, protocol) in [IoProtocol::Pcp, IoProtocol::NatPmp]
        .into_iter()
        .enumerate()
    {
        tokio::time::timeout(Duration::from_secs(5), async {
            let gateway = Ipv4Addr::new(127, 0, 6, 1 + index as u8 * 2);
            let local = Ipv4Addr::new(127, 0, 6, 2 + index as u8 * 2);
            let bound = bound_lo(local, gateway);
            let server = stub(gateway).await;
            let factory = scope_factory(bound.clone(), protocol);
            let guard = RequestGuard::new(|| Ok(())).with_io(factory.clone());
            let server_task = tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let mut nonce = [0; 12];
                for step in 0..if protocol == IoProtocol::Pcp { 4 } else { 5 } {
                    let (n, peer) = next_request(&server, &mut buf).await;
                    if protocol == IoProtocol::Pcp {
                        assert_eq!(n, 60);
                        if step == 0 {
                            nonce.copy_from_slice(&buf[24..36]);
                        }
                        assert_eq!(&buf[24..36], &nonce);
                        if step >= 2 {
                            assert_eq!(&buf[4..8], &[0; 4]);
                            continue;
                        }
                        let mut response = [0u8; 60];
                        response[0] = 2;
                        response[1] = 0x81;
                        response[4..8].copy_from_slice(&7200u32.to_be_bytes());
                        response[24..60].copy_from_slice(&buf[24..60]);
                        response[42..44].copy_from_slice(&42501u16.to_be_bytes());
                        response[44..60]
                            .copy_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
                        server.send_to(&response, peer).await.unwrap();
                    } else {
                        assert_eq!(n, 12);
                        if step == 2 || step == 3 {
                            assert_eq!(&buf[6..12], &[0; 6]);
                            continue;
                        }
                        server
                            .send_to(&pmp_map_response(4000, 42501, 7200), peer)
                            .await
                            .unwrap();
                        let (n, query_peer) = next_request(&server, &mut buf).await;
                        assert_eq!(query_peer, peer);
                        assert_eq!(&buf[..n], &[0, 0]);
                        if step == 4 {
                            server.send_to(&[0], peer).await.unwrap();
                            let (n, _) = next_request(&server, &mut buf).await;
                            assert_eq!(n, 12);
                            assert_eq!(&buf[6..12], &[0; 6]);
                        } else {
                            server
                                .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
                                .await
                                .unwrap();
                        }
                    }
                }
            });
            if protocol == IoProtocol::Pcp {
                let first = pcp::Mapping::new(
                    Protocol::Udp,
                    local,
                    NonZeroU16::new(4000).unwrap(),
                    gateway,
                    None,
                    Some(&bound),
                    Some(&guard),
                )
                .await
                .unwrap();
                let old = first.clone();
                let renewed = first.renew(Some(&bound), Some(&guard)).await.unwrap();
                old.release(Some(&bound)).await.unwrap();
                renewed.release(Some(&bound)).await.unwrap();
            } else {
                let first = nat_pmp::Mapping::new(
                    Protocol::Udp,
                    local,
                    NonZeroU16::new(4000).unwrap(),
                    gateway,
                    None,
                    Some(&bound),
                    Some(&guard),
                )
                .await
                .unwrap();
                let old = first.clone();
                let renewed = first.renew(Some(&bound), Some(&guard)).await.unwrap();
                old.release(Some(&bound)).await.unwrap();
                renewed.release(Some(&bound)).await.unwrap();
                assert!(first.renew(Some(&bound), Some(&guard)).await.is_err());
            }
            server_task.await.unwrap();
            let requests = factory.requests.lock().unwrap();
            assert_eq!(requests[0], (Purpose::Live, None));
            assert_eq!(requests[1], (Purpose::Live, None));
            assert!(matches!(requests[2], (Purpose::Cleanup { .. }, Some(1))));
            assert!(matches!(requests[3], (Purpose::Cleanup { .. }, Some(2))));
            if protocol == IoProtocol::NatPmp {
                assert_eq!(requests[4], (Purpose::Live, None));
                assert!(matches!(requests[5], (Purpose::Cleanup { .. }, Some(3))));
                assert_eq!(requests.len(), 6);
            } else {
                assert_eq!(requests.len(), 4);
            }
        })
        .await
        .expect("the scope scenario finishes in time");
    }
}

#[tokio::test]
async fn cancel_renewal_passes_provisional_then_old_scope_for_same_external_port() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let gateway = Ipv4Addr::new(127, 0, 6, 5);
        let local = Ipv4Addr::new(127, 0, 6, 6);
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (_tx, rx) = mpsc::channel(1);
        let (mut service, _, _) = Service::new(
            Config {
                enable_upnp: false,
                enable_pcp: false,
                enable_nat_pmp: true,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(bound)),
            rx,
            None,
            None,
            Default::default(),
        );
        service.io_factory = Some(factory.clone());
        // The binding watch is a test fixture, not native authority.
        service.binding_tx.send_modify(|state| state.valid = true);
        service.local_port = NonZeroU16::new(4000);
        service.full_probe.last_nat_pmp = Some(Instant::now());
        service.get_mapping(None);
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        server
            .send_to(&pmp_map_response(4000, 42501, 7200), peer)
            .await
            .unwrap();
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(&buf[..n], &[0, 0]);
        server
            .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
            .await
            .unwrap();
        let task = service.mapping_task.take().unwrap();
        service.on_mapping_result(task.await).await;
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        server
            .send_to(&pmp_map_response(4000, 42501, 7200), peer)
            .await
            .unwrap();
        let (n, address_peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer, address_peer);
        assert_eq!(&buf[..n], &[0, 0]);
        assert!(!service.mapping_task.as_ref().unwrap().is_finished());
        service.update_local_port(None).await;
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
        {
            let requests = factory.requests.lock().unwrap();
            assert_eq!(requests.len(), 4);
            assert_eq!(requests[0], (Purpose::Live, None));
            assert_eq!(requests[1], (Purpose::Live, None));
            assert_eq!(
                requests[2],
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42501,
                        nonce: None
                    },
                    Some(2)
                )
            );
            assert_eq!(
                requests[3],
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42501,
                        nonce: None
                    },
                    Some(1)
                )
            );
            assert_eq!(factory.next.load(std::sync::atomic::Ordering::Relaxed), 3);
        }
        service.shutdown().await;
    })
    .await
    .expect("the cancellation scenario finishes in time");
}

// This fixture uses a simulated binding watch and loopback I/O, not native authorization.
async fn provisional_renewal_fixture(
    gateway: Ipv4Addr,
    local: Ipv4Addr,
    renewed_port: u16,
) -> (
    Service,
    tokio::net::UdpSocket,
    Arc<ScopeFactory>,
    watch::Receiver<Option<SocketAddrV4>>,
    watch::Receiver<Option<MappingInfo>>,
) {
    let bound = bound_lo(local, gateway);
    let server = stub(gateway).await;
    let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, address, info) = Service::new(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        Some(Arc::new(bound)),
        rx,
        None,
        None,
        Default::default(),
    );
    service.io_factory = Some(factory.clone());
    service.binding_tx.send_modify(|state| state.valid = true);
    service.local_port = NonZeroU16::new(4000);
    service.full_probe.last_nat_pmp = Some(Instant::now());
    service.get_mapping(None);

    let mut buf = [0u8; 32];
    let (n, peer) = next_request(&server, &mut buf).await;
    assert_eq!(peer.ip(), local);
    assert_eq!(n, 12);
    assert_eq!(&buf[..2], &[0, 1]);
    assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
    server
        .send_to(&pmp_map_response(4000, 42501, 7200), peer)
        .await
        .unwrap();
    let (n, address_peer) = next_request(&server, &mut buf).await;
    assert_eq!(address_peer, peer);
    assert_eq!(&buf[..n], &[0, 0]);
    server
        .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
        .await
        .unwrap();
    let task = service.mapping_task.take().unwrap();
    service.on_mapping_result(task.await).await;
    assert_eq!(address.borrow().unwrap().port(), 42501);
    assert_eq!(info.borrow().as_ref().unwrap().external.port(), 42501);
    assert_eq!(
        service
            .snapshot_tx
            .borrow()
            .info
            .as_ref()
            .unwrap()
            .external
            .port(),
        42501
    );

    let (ip, port) = service.current_mapping.external().unwrap();
    service.renew_mapping(ip, port);
    let (n, peer) = next_request(&server, &mut buf).await;
    assert_eq!(peer.ip(), local);
    assert_eq!(n, 12);
    assert_eq!(&buf[..2], &[0, 1]);
    assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
    assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
    assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
    server
        .send_to(&pmp_map_response(4000, renewed_port, 7200), peer)
        .await
        .unwrap();
    let (n, address_peer) = next_request(&server, &mut buf).await;
    assert_eq!(address_peer, peer);
    assert_eq!(&buf[..n], &[0, 0]);
    assert!(!service.mapping_task.as_ref().unwrap().is_finished());
    assert_eq!(service.current_mapping.external().unwrap().1.get(), 42501);
    assert_eq!(factory.next.load(std::sync::atomic::Ordering::Relaxed), 3);
    (service, server, factory, address, info)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_deactivate_withdraws_before_listener_join() {
    struct HeldDrop {
        stopping: Arc<tokio::sync::Notify>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl Drop for HeldDrop {
        fn drop(&mut self) {
            self.stopping.notify_one();
            let _ = self.release.recv_timeout(Duration::from_secs(2));
        }
    }

    tokio::time::timeout(Duration::from_secs(6), async {
        let gateway = Ipv4Addr::new(127, 0, 11, 1);
        let local = Ipv4Addr::new(127, 0, 11, 2);
        let (mut service, server, factory, address, info) =
            provisional_renewal_fixture(gateway, local, 42502).await;
        let snapshot = service.snapshot_tx.subscribe();
        let ready = Arc::new(tokio::sync::Notify::new());
        let stopping = Arc::new(tokio::sync::Notify::new());
        let (release, released) = std::sync::mpsc::channel();
        let listener_task = tokio::spawn({
            let ready = ready.clone();
            let stopping = stopping.clone();
            async move {
                let _held = HeldDrop {
                    stopping,
                    release: released,
                };
                ready.notify_one();
                std::future::pending::<()>().await;
            }
        });
        // This exercises Listener::stop and a simulated binding watch, not kernel netlink latency.
        service.network_managed = true;
        service.listener = Some(network::Listener::from_test_task(listener_task));
        tokio::time::timeout(Duration::from_secs(2), ready.notified())
            .await
            .expect("the listener task constructs its drop guard");

        let driver = tokio::spawn(async move {
            service.update_local_port(None).await;
            let cleaned = service.mapping_task.is_none()
                && service.mapping_pending.is_none()
                && service.probing_task.is_none()
                && service.current_mapping.current().is_none()
                && service.listener.is_none();
            service.shutdown().await;
            cleaned
        });
        let joined_listener = tokio::time::timeout(Duration::from_secs(2), stopping.notified())
            .await
            .is_ok();
        let address_withdrawn = address.borrow().is_none();
        let info_withdrawn = info.borrow().is_none();
        let snapshot_withdrawn = snapshot.borrow().info.is_none();
        let released = release.send(()).is_ok();
        let cleaned = driver.await.expect("the service driver ends without panic");
        let requests = { factory.requests.lock().unwrap().clone() };
        assert!(joined_listener && released && cleaned);
        assert_eq!(
            requests,
            vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42502,
                        nonce: None
                    },
                    Some(2)
                ),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42501,
                        nonce: None
                    },
                    Some(1)
                ),
            ]
        );
        let mut buf = [0u8; 32];
        for _ in 0..2 {
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
            assert_eq!(&buf[6..12], &[0; 6]);
        }
        assert!(server.try_recv_from(&mut buf).is_err());
        assert!(
            address.borrow().is_none()
                && info.borrow().is_none()
                && snapshot.borrow().info.is_none()
        );
        assert!(
            address_withdrawn,
            "the external address must be withdrawn before joining the listener"
        );
        assert!(
            info_withdrawn,
            "mapping info must be withdrawn before joining the listener"
        );
        assert!(
            snapshot_withdrawn,
            "the snapshot must be withdrawn before joining the listener"
        );
    })
    .await
    .expect("the managed deactivation scenario finishes in time");
}

#[tokio::test]
async fn deactivate_cleans_confirmed_provisional_before_old_mapping() {
    for (index, renewed_port) in [42501, 42502].into_iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let gateway = Ipv4Addr::new(127, 0, 7, 1 + index as u8 * 2);
            let local = Ipv4Addr::new(127, 0, 7, 2 + index as u8 * 2);
            let (mut service, server, factory, address, info) =
                provisional_renewal_fixture(gateway, local, renewed_port).await;
            service.update_local_port(None).await;
            let requests = { factory.requests.lock().unwrap().clone() };
            let withdrawn = address.borrow().is_none()
                && info.borrow().is_none()
                && service.snapshot_tx.borrow().info.is_none()
                && service.current_mapping.current().is_none();
            service.shutdown().await;

            assert!(withdrawn);
            assert_eq!(
                requests,
                vec![
                    (Purpose::Live, None),
                    (Purpose::Live, None),
                    (
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: renewed_port,
                            nonce: None
                        },
                        Some(2)
                    ),
                    (
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: 42501,
                            nonce: None
                        },
                        Some(1)
                    ),
                ],
                "confirmed provisional cleanup must precede old mapping cleanup"
            );
            // Check requests first so a missing cleanup fails without waiting for a packet.
            let mut buf = [0u8; 32];
            for _ in 0..2 {
                let (n, peer) = next_request(&server, &mut buf).await;
                assert_eq!(peer.ip(), local);
                assert_eq!(n, 12);
                assert_eq!(&buf[..2], &[0, 1]);
                assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
                assert_eq!(&buf[6..12], &[0; 6]);
            }
        })
        .await
        .expect("the deactivate scenario finishes in time");
    }
}

#[tokio::test]
async fn cancelled_renewal_join_withdraws_old_publication_and_cleans_provisional() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let gateway = Ipv4Addr::new(127, 0, 7, 5);
        let local = Ipv4Addr::new(127, 0, 7, 6);
        let (mut service, server, factory, address, info) =
            provisional_renewal_fixture(gateway, local, 42502).await;
        let task = service.mapping_task.take().unwrap();
        task.abort_handle().abort();
        let result = task.await;
        assert!(result.as_ref().unwrap_err().is_cancelled());
        service.on_mapping_result(result).await;
        let snapshot = service.snapshot_tx.borrow().clone();
        let withdrawn = address.borrow().is_none()
            && info.borrow().is_none()
            && service.current_mapping.current().is_none();
        let retry_scheduled = service.retry_at.is_some();
        let requests = { factory.requests.lock().unwrap().clone() };
        service.shutdown().await;

        assert!(
            snapshot.info.is_none(),
            "a confirmed renewal invalidates the old snapshot"
        );
        assert!(withdrawn, "old mapping and publications must be withdrawn");
        assert!(retry_scheduled);
        assert_eq!(
            requests,
            vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42502,
                        nonce: None
                    },
                    Some(2)
                ),
            ]
        );
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer.ip(), local);
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
        assert_eq!(&buf[6..12], &[0; 6]);
    })
    .await
    .expect("the cancelled join scenario finishes in time");
}

#[tokio::test]
async fn provisional_cleanup_precedes_current_on_binding_change_and_shutdown() {
    for shutdown in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let gateway = Ipv4Addr::new(127, 0, 7, if shutdown { 9 } else { 7 });
            let local = Ipv4Addr::new(127, 0, 7, if shutdown { 10 } else { 8 });
            let (mut service, server, factory, _, _) =
                provisional_renewal_fixture(gateway, local, 42502).await;
            if shutdown {
                service.shutdown().await;
            } else {
                service.binding_tx.send_modify(|state| state.valid = false);
                service.binding_changed().await;
                service.shutdown().await;
            }
            let requests = { factory.requests.lock().unwrap().clone() };
            assert_eq!(
                requests,
                vec![
                    (Purpose::Live, None),
                    (Purpose::Live, None),
                    (
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: 42502,
                            nonce: None
                        },
                        Some(2)
                    ),
                    (
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: 42501,
                            nonce: None
                        },
                        Some(1)
                    ),
                ]
            );
            let mut buf = [0u8; 32];
            for _ in 0..2 {
                let (n, peer) = next_request(&server, &mut buf).await;
                assert_eq!(peer.ip(), local);
                assert_eq!(n, 12);
                assert_eq!(&buf[6..12], &[0; 6]);
            }
        })
        .await
        .expect("the teardown scenario finishes in time");
    }
}

// These tests wrap real loopback datagrams; scope labels are not native authorization.
#[derive(Debug, Clone, Copy)]
enum HoldSend {
    RenewQuery,
    FirstCleanup,
}

#[derive(Debug)]
struct HoldFactory {
    inner: Arc<ScopeFactory>,
    mode: HoldSend,
    held: Arc<std::sync::atomic::AtomicBool>,
    sent: Arc<tokio::sync::Notify>,
}

#[derive(Debug)]
struct HoldDatagram {
    inner: Box<dyn Datagram>,
    mode: HoldSend,
    purpose: Purpose,
    cleanup_scope: Option<u64>,
    held: Arc<std::sync::atomic::AtomicBool>,
    sent: Arc<tokio::sync::Notify>,
}

impl Factory for HoldFactory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        self.datagram_scoped(binding, protocol, purpose, None)
    }

    fn datagram_scoped(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
        scope: Option<u64>,
    ) -> io::Result<Box<dyn Datagram>> {
        Ok(Box::new(HoldDatagram {
            inner: self
                .inner
                .datagram_scoped(binding, protocol, purpose, scope)?,
            mode: self.mode,
            purpose,
            cleanup_scope: scope,
            held: self.held.clone(),
            sent: self.sent.clone(),
        }))
    }
}

impl Datagram for HoldDatagram {
    fn mapping_scope(&self) -> Option<u64> {
        self.inner.mapping_scope()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.inner.connect(target)
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        self.inner.recv(bytes)
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let n = self.inner.send(bytes).await?;
            let target = match self.mode {
                HoldSend::RenewQuery => {
                    self.purpose == Purpose::Live
                        && self.mapping_scope() == Some(2)
                        && bytes == [0, 0]
                }
                HoldSend::FirstCleanup => {
                    matches!(self.purpose, Purpose::Cleanup { .. }) && self.cleanup_scope == Some(2)
                }
            };
            if n == bytes.len()
                && target
                && !self.held.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                self.sent.notify_one();
                std::future::pending::<()>().await;
            }
            Ok(n)
        })
    }
}

async fn initial_pmp_fixture(
    bound: GatewayBinding,
    factory: Arc<dyn Factory>,
) -> (
    Service,
    tokio::net::UdpSocket,
    watch::Receiver<Option<SocketAddrV4>>,
    watch::Receiver<Option<MappingInfo>>,
) {
    let server = stub(bound.gateway_addr).await;
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, address, info) = Service::new(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        Some(Arc::new(bound.clone())),
        rx,
        None,
        None,
        Default::default(),
    );
    service.io_factory = Some(factory);
    service.binding_tx.send_modify(|state| state.valid = true);
    service.local_port = NonZeroU16::new(4000);
    service.full_probe.last_nat_pmp = Some(Instant::now());
    service.get_mapping(None);
    let mut buf = [0u8; 32];
    let (n, peer) = next_request(&server, &mut buf).await;
    assert_eq!(peer.ip(), bound.local_addr);
    assert_eq!(n, 12);
    assert_eq!(&buf[..2], &[0, 1]);
    assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
    server
        .send_to(&pmp_map_response(4000, 42501, 7200), peer)
        .await
        .unwrap();
    let (n, query_peer) = next_request(&server, &mut buf).await;
    assert_eq!(query_peer, peer);
    assert_eq!(&buf[..n], &[0, 0]);
    server
        .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
        .await
        .unwrap();
    let task = service.mapping_task.take().unwrap();
    service.on_mapping_result(task.await).await;
    assert_eq!(address.borrow().unwrap().port(), 42501);
    assert_eq!(info.borrow().as_ref().unwrap().external.port(), 42501);
    (service, server, address, info)
}

#[tokio::test]
async fn mapping_snapshot_keeps_the_published_map_scope_until_next_success() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let gateway = Ipv4Addr::new(127, 0, 12, 1);
        let local = Ipv4Addr::new(127, 0, 12, 2);
        let bound = bound_lo(local, gateway);
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (mut service, server, _, _) = initial_pmp_fixture(bound, factory.clone()).await;
        let mut watch = service.snapshot_tx.subscribe();
        let first = watch.borrow_and_update().clone();

        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer.ip(), local);
        assert_ne!(peer.port(), 0);
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
        assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
        server
            .send_to(&pmp_map_response(4000, 42501, 7200), peer)
            .await
            .unwrap();
        let (n, query_peer) = next_request(&server, &mut buf).await;
        assert_eq!(query_peer, peer);
        assert_eq!(&buf[..n], &[0, 0]);
        server
            .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
            .await
            .unwrap();
        let result = service.mapping_task.take().unwrap().await;
        assert!(matches!(&result, Ok(Ok(_))));
        let before = watch.borrow().clone();
        let changed_before = watch.has_changed().unwrap();
        let allocated = factory.next.load(std::sync::atomic::Ordering::Relaxed);
        service.on_mapping_result(result).await;
        let changed_after = watch.has_changed().unwrap();
        let after = watch.borrow_and_update().clone();
        service.shutdown().await;

        let requests = factory.requests.lock().unwrap().clone();
        assert_eq!(allocated, 3);
        assert_eq!(
            requests,
            vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42501,
                        nonce: None,
                    },
                    Some(2),
                ),
            ]
        );
        let (n, cleanup_peer) = next_request(&server, &mut buf).await;
        assert_eq!(cleanup_peer.ip(), local);
        assert_ne!(cleanup_peer.port(), 0);
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
        assert_eq!(&buf[6..12], &[0; 6]);
        assert!(server.try_recv_from(&mut buf).is_err());
        assert!(!changed_before);
        assert!(changed_after);
        assert_eq!(before.info_sequence, first.info_sequence);
        assert_eq!(before.info, first.info);
        assert_eq!(after.info_sequence, first.info_sequence + 1);
        assert_eq!(after.info, first.info);
        assert_eq!(
            (
                first.mapping_scope,
                before.mapping_scope,
                after.mapping_scope
            ),
            (Some(1), Some(1), Some(2)),
            "published success must carry its own MAP socket scope"
        );
    })
    .await
    .expect("the snapshot origin scenario finishes in time");
}

#[tokio::test]
async fn pcp_snapshot_tracks_the_published_map_socket_scope() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let gateway = Ipv4Addr::new(127, 0, 13, 1);
        let local = Ipv4Addr::new(127, 0, 13, 2);
        let bound = bound_lo(local, gateway);
        let server = stub(gateway).await;
        let factory = scope_factory(bound.clone(), IoProtocol::Pcp);
        let (_tx, rx) = mpsc::channel(1);
        let (mut service, _, _) = Service::new(
            Config {
                enable_upnp: false,
                enable_pcp: true,
                enable_nat_pmp: false,
                protocol: Protocol::Udp,
            },
            Some(Arc::new(bound)),
            rx,
            None,
            None,
            Default::default(),
        );
        service.io_factory = Some(factory.clone());
        // This fixture models the binding watch, not native authorization.
        service.binding_tx.send_modify(|state| state.valid = true);
        service.local_port = NonZeroU16::new(4000);
        service.full_probe.last_pcp = Some(Instant::now());
        service.get_mapping(None);
        let mut watch = service.snapshot_tx.subscribe();
        let mut buf = [0u8; 128];
        let mut nonce = [0u8; 12];
        let mut first = None;
        let mut before = None;
        let mut changed_before = false;
        for step in 0..2 {
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_ne!(peer.port(), 0);
            assert_eq!(n, 60);
            assert_eq!(&buf[..2], &[2, 1]);
            assert_eq!(&buf[8..24], &local.to_ipv6_mapped().octets());
            assert_eq!(buf[36], 17);
            assert_eq!(u16::from_be_bytes([buf[40], buf[41]]), 4000);
            assert_ne!(u32::from_be_bytes(buf[4..8].try_into().unwrap()), 0);
            if step == 0 {
                nonce.copy_from_slice(&buf[24..36]);
            } else {
                assert_eq!(&buf[24..36], &nonce);
                assert_eq!(u16::from_be_bytes([buf[42], buf[43]]), 42501);
            }
            let mut response = [0u8; 60];
            response[0] = 2;
            response[1] = 0x81;
            response[4..8].copy_from_slice(&7200u32.to_be_bytes());
            response[24..60].copy_from_slice(&buf[24..60]);
            response[42..44].copy_from_slice(&42501u16.to_be_bytes());
            response[44..60].copy_from_slice(&Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
            server.send_to(&response, peer).await.unwrap();
            let result = service.mapping_task.take().unwrap().await;
            assert!(matches!(&result, Ok(Ok(_))));
            if step == 1 {
                before = Some(watch.borrow().clone());
                changed_before = watch.has_changed().unwrap();
            }
            service.on_mapping_result(result).await;
            if step == 0 {
                first = Some(watch.borrow_and_update().clone());
                let (ip, port) = service.current_mapping.external().unwrap();
                service.renew_mapping(ip, port);
            }
        }
        let changed_after = watch.has_changed().unwrap();
        let after = watch.borrow_and_update().clone();
        service.shutdown().await;
        let stopped = watch.borrow().clone();
        let requests = factory.requests.lock().unwrap().clone();
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer.ip(), local);
        assert_ne!(peer.port(), 0);
        assert_eq!(n, 60);
        assert_eq!(&buf[..2], &[2, 1]);
        assert_eq!(&buf[4..8], &[0; 4]);
        assert_eq!(&buf[24..36], &nonce);
        assert!(server.try_recv_from(&mut buf).is_err());
        assert_eq!(
            requests,
            vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42501,
                        nonce: Some(nonce),
                    },
                    Some(2),
                ),
            ]
        );
        let first = first.unwrap();
        let before = before.unwrap();
        assert!(!changed_before);
        assert!(changed_after);
        assert_eq!(before.info_sequence, first.info_sequence);
        assert_eq!(before.info, first.info);
        assert_eq!(after.info_sequence, first.info_sequence + 1);
        assert_eq!(after.info, first.info);
        assert_eq!(
            (
                first.mapping_scope,
                before.mapping_scope,
                after.mapping_scope
            ),
            (Some(1), Some(1), Some(2)),
            "published success must carry its own MAP socket scope"
        );
        assert!(stopped.info.is_none());
        assert_eq!(stopped.mapping_scope, None);
    })
    .await
    .expect("the PCP snapshot origin scenario finishes in time");
}

#[tokio::test]
async fn provisional_and_old_cleanup_share_one_deadline() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut published_during_cleanup = Vec::new();
        for case in 0..3u8 {
            let gateway = Ipv4Addr::new(127, 0, 9, 1 + case * 2);
            let local = Ipv4Addr::new(127, 0, 9, 2 + case * 2);
            let bound = bound_lo(local, gateway);
            let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
            let sent = Arc::new(tokio::sync::Notify::new());
            let wrapper = Arc::new(HoldFactory {
                inner: factory.clone(),
                mode: HoldSend::FirstCleanup,
                held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                sent: sent.clone(),
            });
            let (mut service, server, address, info) = initial_pmp_fixture(bound, wrapper).await;
            let snapshot = service.snapshot_tx.subscribe();
            let (ip, port) = service.current_mapping.external().unwrap();
            service.renew_mapping(ip, port);
            let mut buf = [0u8; 32];
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
            assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
            assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            server
                .send_to(&pmp_map_response(4000, 42502, 7200), peer)
                .await
                .unwrap();
            let (n, query_peer) = next_request(&server, &mut buf).await;
            assert_eq!(query_peer, peer);
            assert_eq!(&buf[..n], &[0, 0]);
            assert!(!service.mapping_task.as_ref().unwrap().is_finished());

            let started = Instant::now();
            let (elapsed, (during, packet, cleanup_peer, withdrawn)) = tokio::join!(
                async {
                    match case {
                        0 => {
                            service.update_local_port(None).await;
                            let elapsed = started.elapsed();
                            assert!(service.mapping_task.is_none());
                            assert!(service.mapping_pending.is_none());
                            assert!(service.current_mapping.current().is_none());
                            service.shutdown().await;
                            elapsed
                        }
                        1 => {
                            service.binding_tx.send_modify(|state| state.valid = false);
                            service.binding_changed().await;
                            let elapsed = started.elapsed();
                            assert!(service.mapping_task.is_none());
                            assert!(service.mapping_pending.is_none());
                            assert!(service.current_mapping.current().is_none());
                            service.shutdown().await;
                            elapsed
                        }
                        _ => {
                            service.shutdown().await;
                            started.elapsed()
                        }
                    }
                },
                async {
                    sent.notified().await;
                    let during = { factory.requests.lock().unwrap().clone() };
                    let mut packet = [0u8; 32];
                    let (n, peer) = next_request(&server, &mut packet).await;
                    let withdrawn = address.borrow().is_none()
                        && info.borrow().is_none() && snapshot.borrow().info.is_none();
                    (during, packet[..n].to_vec(), peer, withdrawn)
                }
            );
            if !withdrawn {
                published_during_cleanup.push(case);
            }
            let after = { factory.requests.lock().unwrap().clone() };
            let expected = vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42502,
                        nonce: None,
                    },
                    Some(2),
                ),
            ];
            assert_eq!(during, expected, "no replacement may start during cleanup");
            assert_eq!(
                after, expected,
                "expired shared budget must not start old cleanup"
            );
            assert_eq!(cleanup_peer.ip(), local);
            assert_eq!(packet.len(), 12);
            assert_eq!(&packet[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 4000);
            assert_eq!(&packet[6..12], &[0; 6]);
            assert!(server.try_recv_from(&mut buf).is_err());
            assert!(address.borrow().is_none());
            assert!(info.borrow().is_none());
            assert!(snapshot.borrow().info.is_none());
            let budget = if case == 2 {
                TEARDOWN_BUDGET
            } else {
                RELEASE_TIMEOUT
            };
            assert!(
                elapsed < budget + Duration::from_secs(2),
                "teardown exceeded its shared budget"
            );
        }
        assert!(published_during_cleanup.is_empty(),
            "all publications must be withdrawn before pending cleanup: {published_during_cleanup:?}");
    })
    .await
    .expect("the shared deadline scenarios finish in time");
}

#[tokio::test]
async fn expired_cleanup_deadline_does_not_construct_or_send() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 8, 2), Ipv4Addr::new(127, 0, 8, 1));
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (mut service, server, address, info) =
            initial_pmp_fixture(bound, factory.clone()).await;
        let before = { factory.requests.lock().unwrap().clone() };
        let old_mapping = service.withdraw_mapping().unwrap();
        service
            .release_discarded(old_mapping, Instant::now() - Duration::from_millis(1))
            .await;
        let after = { factory.requests.lock().unwrap().clone() };
        let withdrawn = address.borrow().is_none()
            && info.borrow().is_none()
            && service.snapshot_tx.borrow().info.is_none()
            && service.current_mapping.current().is_none();
        let no_wire = server.try_recv_from(&mut [0u8; 32]).is_err();
        service.shutdown().await;
        assert_eq!(before, vec![(Purpose::Live, None)]);
        assert!(withdrawn);
        assert_eq!(after, before, "expired deadline must not construct cleanup");
        assert!(no_wire, "expired deadline must not send cleanup");
    })
    .await
    .expect("the expired deadline scenario finishes in time");
}

#[tokio::test]
async fn no_ack_cancelled_join_keeps_old_publication() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 8, 4), Ipv4Addr::new(127, 0, 8, 3));
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (mut service, server, address, info) =
            initial_pmp_fixture(bound, factory.clone()).await;
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let mut buf = [0u8; 32];
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
        let task = service.mapping_task.take().unwrap();
        task.abort_handle().abort();
        let result = task.await;
        assert!(result.as_ref().unwrap_err().is_cancelled());
        service.on_mapping_result(result).await;
        let retained = address.borrow().as_ref().map(|v| v.port()) == Some(42501)
            && info.borrow().as_ref().map(|v| v.external.port()) == Some(42501)
            && service
                .snapshot_tx
                .borrow()
                .info
                .as_ref()
                .map(|v| v.external.port())
                == Some(42501)
            && service
                .current_mapping
                .external()
                .map(|(_, port)| port.get())
                == Some(42501);
        let retry = service.retry_at.is_some();
        let pending_empty = service.mapping_pending.is_none();
        let before_shutdown = { factory.requests.lock().unwrap().clone() };
        service.shutdown().await;
        let after_shutdown = { factory.requests.lock().unwrap().clone() };
        assert!(retained && retry && pending_empty);
        assert_eq!(
            before_shutdown,
            vec![(Purpose::Live, None), (Purpose::Live, None)]
        );
        assert!(matches!(
            after_shutdown.as_slice(),
            [
                _,
                _,
                (
                    Purpose::Cleanup {
                        external_port: 42501,
                        ..
                    },
                    Some(1)
                )
            ]
        ));
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
    })
    .await
    .expect("the no-ack scenario finishes in time");
}

#[tokio::test]
async fn completed_mapping_result_deduplicates_pending_clone() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 8, 6), Ipv4Addr::new(127, 0, 8, 5));
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (mut service, server, _, _) = initial_pmp_fixture(bound, factory.clone()).await;
        let before = { factory.requests.lock().unwrap().clone() };
        let cleared = service.mapping_pending.is_none();
        service.update_local_port(None).await;
        let after = { factory.requests.lock().unwrap().clone() };
        service.shutdown().await;
        assert!(cleared);
        assert_eq!(before, vec![(Purpose::Live, None)]);
        assert!(matches!(
            after.as_slice(),
            [
                _,
                (
                    Purpose::Cleanup {
                        external_port: 42501,
                        ..
                    },
                    Some(1)
                )
            ]
        ));
        let mut buf = [0u8; 32];
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
        assert!(server.try_recv_from(&mut buf).is_err());
    })
    .await
    .expect("the completed result scenario finishes in time");
}

#[tokio::test]
async fn failed_query_retains_provisional_until_service_takeover() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 8, 8), Ipv4Addr::new(127, 0, 8, 7));
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let (mut service, server, address, info) =
            initial_pmp_fixture(bound, factory.clone()).await;
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        server
            .send_to(&pmp_map_response(4000, 42502, 7200), peer)
            .await
            .unwrap();
        let (n, query_peer) = next_request(&server, &mut buf).await;
        assert_eq!(query_peer, peer);
        assert_eq!(&buf[..n], &[0, 0]);
        server.send_to(&[0], peer).await.unwrap();
        let task = service.mapping_task.take().unwrap();
        let result = task.await;
        assert!(result.as_ref().unwrap().is_err());
        let retained = service
            .mapping_pending
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .is_some();
        let no_early_cleanup = factory
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|(purpose, _)| *purpose == Purpose::Live);
        service.on_mapping_result(result).await;
        let withdrawn = address.borrow().is_none()
            && info.borrow().is_none()
            && service.snapshot_tx.borrow().info.is_none()
            && service.current_mapping.current().is_none();
        let cleared = service.mapping_pending.is_none();
        let retry = service.retry_at.is_some();
        let requests = { factory.requests.lock().unwrap().clone() };
        service.shutdown().await;
        assert!(retained && no_early_cleanup && withdrawn && cleared && retry);
        let attempts = requests
            .iter()
            .filter(|(purpose, scope)| {
                matches!(
                    purpose,
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42502,
                        nonce: None
                    }
                ) && *scope == Some(2)
            })
            .count();
        assert_eq!(attempts, 1, "the Service takes over the retained lease");
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
    })
    .await
    .expect("the failed query handoff finishes in time");
}

#[tokio::test]
async fn query_failure_withdraws_publication_before_cleanup_wait() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let gateway = Ipv4Addr::new(127, 0, 10, 1);
        let local = Ipv4Addr::new(127, 0, 10, 2);
        let bound = bound_lo(local, gateway);
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let sent = Arc::new(tokio::sync::Notify::new());
        let wrapper = Arc::new(HoldFactory {
            inner: factory.clone(),
            mode: HoldSend::FirstCleanup,
            held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sent: sent.clone(),
        });
        // This binding watch and loopback factory do not model native authorization.
        let (mut service, server, address, info) = initial_pmp_fixture(bound, wrapper).await;
        let snapshot = service.snapshot_tx.subscribe();
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(peer.ip(), local);
        assert_eq!(n, 12);
        assert_eq!(&buf[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
        assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
        server
            .send_to(&pmp_map_response(4000, 42502, 7200), peer)
            .await
            .unwrap();
        let (n, query_peer) = next_request(&server, &mut buf).await;
        assert_eq!(query_peer, peer);
        assert_eq!(&buf[..n], &[0, 0]);
        assert_eq!(address.borrow().unwrap().port(), 42501);
        assert_eq!(info.borrow().as_ref().unwrap().external.port(), 42501);
        assert_eq!(
            snapshot.borrow().info.as_ref().unwrap().external.port(),
            42501
        );

        let task = service.mapping_task.take().unwrap();
        let abort = task.abort_handle();
        let driver = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(4), async {
                service.on_mapping_result(task.await).await;
                service.shutdown().await;
            })
            .await
        });
        server.send_to(&[0], peer).await.unwrap();
        let held = tokio::time::timeout(Duration::from_secs(2), sent.notified())
            .await
            .is_ok();
        let requests = { factory.requests.lock().unwrap().clone() };
        let withdrawn_before_abort = address.borrow().is_none()
            && info.borrow().is_none()
            && snapshot.borrow().info.is_none();
        abort.abort();
        let joined = driver.await;

        assert!(
            joined.expect("the service driver does not panic").is_ok(),
            "the service driver finishes within its deadline"
        );
        assert!(held, "the confirmed renewal cleanup send was held");
        assert_eq!(
            requests,
            vec![
                (Purpose::Live, None),
                (Purpose::Live, None),
                (
                    Purpose::Cleanup {
                        internal_port: 4000,
                        external_port: 42502,
                        nonce: None
                    },
                    Some(2)
                ),
            ]
        );
        let (n, cleanup_peer) =
            tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
                .await
                .expect("the held cleanup reaches the loopback gateway in time")
                .expect("the loopback gateway receives the cleanup");
        let packet = &buf[..n];
        assert_eq!(cleanup_peer.ip(), local);
        assert_eq!(packet.len(), 12);
        assert_eq!(&packet[..2], &[0, 1]);
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 4000);
        assert_eq!(&packet[6..12], &[0; 6]);
        assert!(
            withdrawn_before_abort,
            "confirmed renewal publication must be withdrawn before cleanup waits"
        );
    })
    .await
    .expect("the query failure scenario finishes in time");
}

#[tokio::test]
async fn outer_timeout_after_confirmed_renewal_withdraws_and_cleans() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 8, 10), Ipv4Addr::new(127, 0, 8, 9));
        let factory = scope_factory(bound.clone(), IoProtocol::NatPmp);
        let sent = Arc::new(tokio::sync::Notify::new());
        let wrapper = Arc::new(HoldFactory {
            inner: factory.clone(),
            mode: HoldSend::RenewQuery,
            held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sent: sent.clone(),
        });
        let (mut service, server, address, info) = initial_pmp_fixture(bound, wrapper).await;
        let (ip, port) = service.current_mapping.external().unwrap();
        service.renew_mapping(ip, port);
        let mut buf = [0u8; 32];
        let (n, peer) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        server
            .send_to(&pmp_map_response(4000, 42502, 7200), peer)
            .await
            .unwrap();
        let (n, query_peer) = next_request(&server, &mut buf).await;
        assert_eq!(query_peer, peer);
        assert_eq!(&buf[..n], &[0, 0]);
        sent.notified().await;
        let task = service.mapping_task.take().unwrap();
        let result = task.await;
        assert!(matches!(&result, Ok(Err(mapping::Error::Timeout { .. }))));
        service.on_mapping_result(result).await;
        let withdrawn = address.borrow().is_none()
            && info.borrow().is_none()
            && service.snapshot_tx.borrow().info.is_none()
            && service.current_mapping.current().is_none();
        let retry = service.retry_at.is_some();
        let cleared = service.mapping_pending.is_none();
        let requests = { factory.requests.lock().unwrap().clone() };
        service.shutdown().await;
        assert!(withdrawn && retry && cleared);
        assert!(requests.iter().any(|(purpose, scope)| matches!(
            purpose,
            Purpose::Cleanup {
                internal_port: 4000,
                external_port: 42502,
                nonce: None
            }
        ) && *scope == Some(2)));
        let (n, _) = next_request(&server, &mut buf).await;
        assert_eq!(n, 12);
        assert_eq!(&buf[6..12], &[0; 6]);
    })
    .await
    .expect("the actual operation timeout scenario finishes in time");
}

#[tokio::test]
async fn default_socket_and_legacy_factory_have_no_scope() {
    let default = binding::request_udp(
        None,
        Ipv4Addr::LOCALHOST,
        None,
        IoProtocol::NatPmp,
        Purpose::Live,
    )
    .unwrap();
    assert_eq!(default.mapping_scope(), None);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 6, 8), Ipv4Addr::new(127, 0, 6, 7));
    let factory = LoopbackFactory {
        expected: bound.clone(),
        protocol: IoProtocol::NatPmp,
        purposes: Mutex::new(Vec::new()),
    };
    let purpose: crate::controlled::Purpose = Purpose::Cleanup {
        internal_port: 4000,
        external_port: 42501,
        nonce: None,
    };
    let socket = binding::request_udp_scoped(
        Some(&bound),
        bound.local_addr,
        Some(&factory),
        IoProtocol::NatPmp,
        purpose,
        Some(9),
    )
    .unwrap();
    assert_eq!(socket.mapping_scope(), None);
    assert_eq!(*factory.purposes.lock().unwrap(), vec![purpose]);
}

#[derive(Debug, PartialEq, Eq)]
enum TraceEvent {
    Send(IoProtocol, Purpose, Vec<u8>),
    Recv(IoProtocol, Purpose, Vec<u8>),
}

#[derive(Debug)]
struct TraceFactory {
    inner: LoopbackFactory,
    events: Arc<Mutex<Vec<TraceEvent>>>,
}

#[derive(Debug)]
struct TraceDatagram {
    inner: Box<dyn Datagram>,
    protocol: IoProtocol,
    purpose: Purpose,
    events: Arc<Mutex<Vec<TraceEvent>>>,
}

impl Factory for TraceFactory {
    fn datagram(
        &self,
        binding: &GatewayBinding,
        protocol: IoProtocol,
        purpose: Purpose,
    ) -> io::Result<Box<dyn Datagram>> {
        Ok(Box::new(TraceDatagram {
            inner: self.inner.datagram(binding, protocol, purpose)?,
            protocol,
            purpose,
            events: self.events.clone(),
        }))
    }
}

impl Datagram for TraceDatagram {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.inner.connect(target)
    }

    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let n = self.inner.send(bytes).await?;
            if n == bytes.len() {
                self.events.lock().unwrap().push(TraceEvent::Send(
                    self.protocol,
                    self.purpose,
                    bytes.to_vec(),
                ));
            }
            Ok(n)
        })
    }

    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            let n = self.inner.recv(bytes).await?;
            self.events.lock().unwrap().push(TraceEvent::Recv(
                self.protocol,
                self.purpose,
                bytes[..n].to_vec(),
            ));
            Ok(n)
        })
    }
}

#[tokio::test]
async fn cancelling_pmp_renewal_releases_provisional_and_old_after_confirmed_map() {
    for (index, renewed_port) in [42501, 42502].into_iter().enumerate() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let gateway = Ipv4Addr::new(127, 0, 5, 1 + index as u8 * 2);
            let local = Ipv4Addr::new(127, 0, 5, 2 + index as u8 * 2);
            let bound = bound_lo(local, gateway);
            let server = stub(gateway).await;
            let events = Arc::new(Mutex::new(Vec::new()));
            let factory = Arc::new(TraceFactory {
                inner: LoopbackFactory {
                    expected: bound.clone(),
                    protocol: IoProtocol::NatPmp,
                    purposes: Mutex::new(Vec::new()),
                },
                events: events.clone(),
            });
            let (_tx, rx) = mpsc::channel(1);
            let (mut service, address, _) = Service::new(
                Config {
                    enable_upnp: false,
                    enable_pcp: false,
                    enable_nat_pmp: true,
                    protocol: Protocol::Udp,
                },
                Some(Arc::new(bound)),
                rx,
                None,
                None,
                Default::default(),
            );
            service.io_factory = Some(factory);
            // This fixture simulates the binding watch; it is not a native host integration.
            service.binding_tx.send_modify(|state| state.valid = true);
            service.local_port = NonZeroU16::new(4000);
            service.full_probe.last_nat_pmp = Some(Instant::now());
            service.get_mapping(None);

            let mut buf = [0u8; 32];
            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
            server
                .send_to(&pmp_map_response(4000, 42501, 7200), peer)
                .await
                .unwrap();
            let (n, address_peer) = next_request(&server, &mut buf).await;
            assert_eq!(address_peer, peer);
            assert_eq!(&buf[..n], &[0, 0]);
            server
                .send_to(&pmp_address_response(Ipv4Addr::LOCALHOST), peer)
                .await
                .unwrap();
            let task = service.mapping_task.take().unwrap();
            service.on_mapping_result(task.await).await;
            assert_eq!(address.borrow().unwrap().port(), 42501);
            let (ip, port) = service.current_mapping.external().unwrap();
            service.renew_mapping(ip, port);

            let (n, peer) = next_request(&server, &mut buf).await;
            assert_eq!(peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
            assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 42501);
            assert_ne!(u32::from_be_bytes(buf[8..12].try_into().unwrap()), 0);
            let renewal_request = buf[..n].to_vec();
            let ack = pmp_map_response(4000, renewed_port, 7200);
            server.send_to(&ack, peer).await.unwrap();
            let (n, address_peer) = next_request(&server, &mut buf).await;
            assert_eq!(address_peer, peer);
            assert_eq!(&buf[..n], &[0, 0]);
            assert_eq!(service.current_mapping.external().unwrap().1.get(), 42501);
            assert!(!service.mapping_task.as_ref().unwrap().is_finished());

            // Leave the address query unanswered so cancellation joins the renewal task.
            service.update_local_port(None).await;
            assert!(service.mapping_task.is_none());
            assert!(service.current_mapping.current().is_none());
            assert!(address.borrow().is_none());
            let (n, cleanup_peer) = next_request(&server, &mut buf).await;
            assert_eq!(cleanup_peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..2], &[0, 1]);
            assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 4000);
            assert_eq!(&buf[6..12], &[0; 6]);
            let cleanup = buf[..n].to_vec();
            let (n, cleanup_peer) = next_request(&server, &mut buf).await;
            assert_eq!(cleanup_peer.ip(), local);
            assert_eq!(n, 12);
            assert_eq!(&buf[..n], cleanup.as_slice());
            {
                let trace = events.lock().unwrap();
                assert_eq!(trace.len(), 9);
                assert_eq!(
                    trace[4],
                    TraceEvent::Send(IoProtocol::NatPmp, Purpose::Live, renewal_request)
                );
                assert_eq!(
                    trace[5],
                    TraceEvent::Recv(IoProtocol::NatPmp, Purpose::Live, ack)
                );
                assert_eq!(
                    trace[6],
                    TraceEvent::Send(IoProtocol::NatPmp, Purpose::Live, vec![0, 0])
                );
                assert_eq!(
                    trace[7],
                    TraceEvent::Send(
                        IoProtocol::NatPmp,
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: renewed_port,
                            nonce: None
                        },
                        cleanup.clone(),
                    )
                );
                assert_eq!(
                    trace[8],
                    TraceEvent::Send(
                        IoProtocol::NatPmp,
                        Purpose::Cleanup {
                            internal_port: 4000,
                            external_port: 42501,
                            nonce: None
                        },
                        cleanup,
                    )
                );
            }
            service.shutdown().await;
            assert!(server.try_recv_from(&mut buf).is_err());
        })
        .await
        .expect("the complete cancellation scenario finishes in time");
    }
}

#[derive(Debug)]
struct BadSocket {
    oversized: bool,
}
impl Datagram for BadSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok((Ipv4Addr::LOCALHOST, 1).into())
    }
    fn connect(&self, _: SocketAddr) -> io::Result<()> {
        Ok(())
    }
    fn send<'a>(&'a self, bytes: &'a [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move {
            Ok(if self.oversized {
                bytes.len()
            } else {
                bytes.len() - 1
            })
        })
    }
    fn recv<'a>(&'a self, bytes: &'a mut [u8]) -> IoFuture<'a, usize> {
        Box::pin(async move { Ok(bytes.len() + 1) })
    }
}

#[tokio::test]
async fn controlled_partial_send_and_invalid_receive_length_fail_closed() {
    let socket = binding::RequestSocket::Controlled(Box::new(BadSocket { oversized: false }));
    assert_eq!(
        socket.send(b"ab").await.unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    let socket = binding::RequestSocket::Controlled(Box::new(BadSocket { oversized: true }));
    assert_eq!(
        socket.recv(&mut [0; 4]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
