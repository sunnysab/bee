use crate::experiment::{WALL, path, pump, session, setup_hop};
use crate::telemetry::DropReason;
use bee_core::management::{Effect, PERMANENT, PacketAddrMatch, PacketFilterRule, PacketProto};
use bee_core::{Error, RpcFailure};

fn rule(proto: PacketProto) -> PacketFilterRule {
    PacketFilterRule {
        rule: [1; 16].try_into().unwrap(),
        priority: 1,
        src: PacketAddrMatch::Any,
        dst: PacketAddrMatch::Any,
        proto,
        src_port_start: 0,
        src_port_end: 0,
        dst_port_start: 0,
        dst_port_end: 0,
        effect: Effect::Deny,
        valid_until: PERMANENT,
    }
}
fn packet(proto: u8) -> Vec<u8> {
    let len = if proto == 6 { 40 } else { 28 };
    let mut p = vec![0; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    match proto {
        6 => {
            p[20..22].copy_from_slice(&123u16.to_be_bytes());
            p[22..24].copy_from_slice(&443u16.to_be_bytes());
            p[32] = 0x50;
        }
        17 => {
            p[20..22].copy_from_slice(&123u16.to_be_bytes());
            p[22..24].copy_from_slice(&53u16.to_be_bytes());
            p[24..26].copy_from_slice(&8u16.to_be_bytes());
        }
        1 => p[20] = 8,
        _ => unreachable!(),
    }
    p
}
#[test]
fn local_policy_denies_real_tx_and_rx_for_tcp_udp_and_icmp() {
    let mut nodes = setup_hop(2, &[(0, 1)], false).unwrap();
    nodes[0].set_statistics_enabled(true);
    nodes[1].set_statistics_enabled(true);
    session(&mut nodes, 0, 1, 0).unwrap();
    let path = path(&mut nodes, &[0, 1], 0).unwrap();
    let bucket = DropReason::PacketAclDenied as usize;
    for (index, (number, proto)) in [
        (6, PacketProto::Tcp),
        (17, PacketProto::Udp),
        (1, PacketProto::Icmp),
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = packet(number);
        nodes[0].set_local_packet_acl(vec![rule(proto)]);
        assert!(matches!(
            nodes[0].send_packet(path, &bytes, 8, None, 0),
            Err(Error::Rpc(RpcFailure::PacketAclDenied))
        ));
        assert_eq!(
            nodes[0].statistics_snapshot(WALL, 0).drops[bucket],
            index as u64 + 1
        );
        nodes[0].set_local_packet_acl(vec![]);
        nodes[1].set_local_packet_acl(vec![rule(proto)]);
        nodes[0].send_packet(path, &bytes, 8, None, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert!(nodes[1].receive_ip().is_none());
        assert_eq!(
            nodes[1].statistics_snapshot(WALL, 0).drops[bucket],
            index as u64 + 1
        );
        nodes[1].set_local_packet_acl(vec![]);
        nodes[0].send_packet(path, &bytes, 8, None, 0).unwrap();
        pump(&mut nodes, 0).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, bytes);
    }
}
