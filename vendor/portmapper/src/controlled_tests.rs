use std::{net::Ipv4Addr, sync::Arc};

use crate::{controlled::*, nat_pmp::protocol as pmp, pcp::protocol as pcp};

#[test]
fn controlled_reexports_keep_type_identity() {
    fn factory(value: Arc<dyn igd_next::aio::controlled::Factory>) -> Arc<dyn Factory> {
        value
    }
    fn datagram(value: Box<dyn igd_next::aio::controlled::Datagram>) -> Box<dyn Datagram> {
        value
    }
    fn guard(value: Arc<igd_next::aio::RequestGuard>) -> Arc<igd_next::aio::RequestGuard> {
        value
    }
    let _ = (factory, datagram, guard);
    let _: Protocol = igd_next::aio::controlled::Protocol::Pcp;
    let _: Purpose = igd_next::aio::controlled::Purpose::Live;
}

#[test]
fn request_views_and_strict_boundaries() {
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let announce = pcp::Request::announce(ip.to_ipv6_mapped()).encode();
    let pmp_addr = pmp::Request::ExternalAddress.encode();
    assert_eq!(
        pcp_request(&announce),
        Ok(PcpRequestView::Announce { client_ip: ip })
    );
    assert_eq!(
        nat_pmp_request(&pmp_addr),
        Ok(NatPmpRequestView::ExternalAddress)
    );
    let mut requests = vec![(announce, true), (pmp_addr, false)];
    for (lifetime, external) in [(7200, 0), (3600, 2345), (0, 0)] {
        let packet = pcp::Request::mapping(
            [7; 12],
            pcp::MapProtocol::Udp,
            1234,
            ip,
            Some(external),
            None,
            lifetime,
        )
        .encode();
        assert_eq!(
            pcp_request(&packet),
            Ok(PcpRequestView::Map {
                client_ip: ip,
                nonce: [7; 12],
                internal_port: 1234,
                suggested_external_port: external,
                suggested_external_ip: Ipv4Addr::UNSPECIFIED,
                lifetime
            })
        );
        requests.push((packet, true));
        let packet = pmp::Request::Mapping {
            proto: pmp::MapProtocol::Udp,
            local_port: 1234,
            external_port: external,
            lifetime_seconds: lifetime,
        }
        .encode();
        assert_eq!(
            nat_pmp_request(&packet),
            Ok(NatPmpRequestView::Map {
                internal_port: 1234,
                suggested_external_port: external,
                lifetime
            })
        );
        requests.push((packet, false));
    }
    for (packet, pcp) in &requests {
        let inspect = |b: &[u8]| {
            if *pcp {
                pcp_request(b).is_ok()
            } else {
                nat_pmp_request(b).is_ok()
            }
        };
        for n in 0..packet.len() {
            assert!(!inspect(&packet[..n]), "truncated {n}");
        }
        let mut extended = packet.clone();
        extended.extend_from_slice(&[1, 0, 0, 0]);
        assert!(!inspect(&extended));
    }
    let pcp_map = &requests[2].0;
    for (offset, value) in [
        (0, 3),
        (1, 129),
        (1, 2),
        (2, 1),
        (3, 1),
        (8, 1),
        (36, 6),
        (37, 1),
        (38, 1),
        (39, 1),
        (44, 1),
    ] {
        let mut bad = pcp_map.clone();
        bad[offset] = value;
        assert!(pcp_request(&bad).is_err(), "offset {offset}");
    }
    let mut bad = pcp_map.clone();
    bad[40..42].fill(0);
    assert!(pcp_request(&bad).is_err());
    let mut bad = requests[0].0.clone();
    bad[7] = 1;
    assert!(pcp_request(&bad).is_err());
    let pmp_map = &requests[3].0;
    for (offset, value) in [(0, 1), (1, 129), (1, 2), (1, 3), (2, 1), (3, 1)] {
        let mut bad = pmp_map.clone();
        bad[offset] = value;
        assert!(nat_pmp_request(&bad).is_err());
    }
    let mut bad = pmp_map.clone();
    bad[4..6].fill(0);
    assert!(nat_pmp_request(&bad).is_err());
}

#[test]
fn response_views_and_strict_boundaries() {
    let mut announce = vec![0; 24];
    announce[0] = 2;
    announce[1] = 128;
    announce[11] = 9;
    let mut map = vec![0; 60];
    map[0] = 2;
    map[1] = 129;
    map[7] = 10;
    map[11] = 9;
    map[24..36].fill(7);
    map[36] = 17;
    map[40..42].copy_from_slice(&1234u16.to_be_bytes());
    map[42..44].copy_from_slice(&2345u16.to_be_bytes());
    map[54..56].fill(255);
    map[56..60].copy_from_slice(&[192, 0, 2, 1]);
    let addr = vec![0, 128, 0, 0, 0, 0, 0, 9, 192, 0, 2, 1];
    let pmp_map = vec![0, 129, 0, 0, 0, 0, 0, 9, 4, 210, 9, 41, 0, 0, 0, 10];
    assert_eq!(
        pcp_response(&announce),
        Ok(PcpResponseView::Announce { epoch: 9 })
    );
    assert_eq!(
        pcp_response(&map),
        Ok(PcpResponseView::Map {
            nonce: [7; 12],
            internal_port: 1234,
            external_port: 2345,
            external_ip: Ipv4Addr::new(192, 0, 2, 1),
            lifetime: 10,
            epoch: 9
        })
    );
    assert_eq!(
        nat_pmp_response(&addr),
        Ok(NatPmpResponseView::PublicAddress {
            ip: Ipv4Addr::new(192, 0, 2, 1),
            epoch: 9
        })
    );
    assert_eq!(
        nat_pmp_response(&pmp_map),
        Ok(NatPmpResponseView::Map {
            internal_port: 1234,
            external_port: 2345,
            lifetime: 10,
            epoch: 9
        })
    );
    for (packet, pcp) in [
        (&announce, true),
        (&map, true),
        (&addr, false),
        (&pmp_map, false),
    ] {
        let inspect = |b: &[u8]| {
            if pcp {
                pcp_response(b).is_ok()
            } else {
                nat_pmp_response(b).is_ok()
            }
        };
        for n in 0..packet.len() {
            assert!(!inspect(&packet[..n]), "truncated {n}");
        }
        let mut extended = packet.clone();
        extended.push(0);
        assert!(!inspect(&extended));
    }
    for (offset, value) in [
        (0, 3),
        (1, 1),
        (1, 130),
        (2, 1),
        (12, 1),
        (23, 1),
        (36, 6),
        (37, 1),
        (38, 1),
        (39, 1),
        (44, 1),
    ] {
        let mut bad = map.clone();
        bad[offset] = value;
        assert!(pcp_response(&bad).is_err(), "offset {offset}");
    }
    for offset in 12..24 {
        let mut bad = map.clone();
        bad[offset] = 1;
        assert!(pcp_response(&bad).is_err());
    }
    for (offset, value) in [(0, 1), (1, 1), (1, 130), (1, 131)] {
        let mut bad = pmp_map.clone();
        bad[offset] = value;
        assert!(nat_pmp_response(&bad).is_err());
    }
    let mut bad = map.clone();
    bad[3] = 1;
    assert_eq!(pcp_response(&bad), Err(InspectError::NonSuccess));
    let mut bad = pmp_map.clone();
    bad[3] = 1;
    assert_eq!(nat_pmp_response(&bad), Err(InspectError::NonSuccess));
    let mut zero = map.clone();
    zero[42..44].fill(0);
    zero[4..8].fill(0);
    assert!(pcp_response(&zero).is_ok());
    let mut zero = pmp_map.clone();
    zero[10..16].fill(0);
    assert!(nat_pmp_response(&zero).is_ok());
    let mut options = map.clone();
    options.extend_from_slice(&[1, 0, 0, 0]);
    assert!(pcp::Response::decode(&options).is_ok());
    assert!(pcp_response(&options).is_err());
}
