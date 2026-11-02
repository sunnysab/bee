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
                let (n, cleanup_peer) = next_request(&server, &mut buf).await;
                assert_eq!(cleanup_peer.ip(), local);
                assert_eq!(n, 12);
                assert_eq!(&buf[..2], &[0, 1]);
                assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 45101);
                assert_eq!(&buf[6..12], &[0; 6]);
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
