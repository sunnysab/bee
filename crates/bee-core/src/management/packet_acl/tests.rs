use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn rule(effect: Effect, priority: u16) -> PacketFilterRule {
    PacketFilterRule {
        rule: [1; 16].try_into().unwrap(),
        priority,
        src: PacketAddrMatch::Any,
        dst: PacketAddrMatch::Any,
        proto: PacketProto::Any,
        src_port_start: 0,
        src_port_end: 0,
        dst_port_start: 0,
        dst_port_end: 0,
        effect,
        valid_until: u64::MAX,
    }
}
fn ipv4_udp() -> Vec<u8> {
    let mut bytes = vec![0; 28];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&[10, 1, 2, 3]);
    bytes[16..20].copy_from_slice(&[192, 0, 2, 1]);
    bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&53u16.to_be_bytes());
    bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
    bytes
}
fn verdict(rules: &[PacketFilterRule], packet: &[u8]) -> Access {
    evaluate_packet_rules(rules, [1; 32], [2; 32], packet)
}

#[test]
fn priority_and_deny_ties_are_order_independent() {
    let packet = ipv4_udp();
    let allow = rule(Effect::Allow, 3);
    let deny = rule(Effect::Deny, 3);
    assert_eq!(
        verdict(&[allow.clone(), deny.clone()], &packet),
        Access::Deny
    );
    assert_eq!(
        verdict(&[deny.clone(), allow.clone()], &packet),
        Access::Deny
    );
    let later = rule(Effect::Deny, 4);
    assert_eq!(verdict(&[later, allow], &packet), Access::Allow);
    assert_eq!(verdict(&[], &packet), Access::Absent);
}

#[test]
fn match_nodes_prefixes_protocol_and_ports() {
    let packet = ipv4_udp();
    let mut r = rule(Effect::Deny, 1);
    r.src = PacketAddrMatch::Node([1; 32]);
    r.dst = PacketAddrMatch::Cidr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
    r.proto = PacketProto::Udp;
    r.src_port_start = 1000;
    r.src_port_end = 1234;
    r.dst_port_start = 53;
    r.dst_port_end = 53;
    assert_eq!(verdict(&[r.clone()], &packet), Access::Deny);
    r.dst_port_start = 54;
    r.dst_port_end = 54;
    assert_eq!(verdict(&[r.clone()], &packet), Access::Absent);
    r.dst = PacketAddrMatch::Cidr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24);
    assert_eq!(verdict(&[r], &packet), Access::Deny);
}

#[test]
fn truncated_and_fragmented_packets_fail_closed() {
    let packet = ipv4_udp();
    for n in 0..packet.len() {
        assert_eq!(verdict(&[], &packet[..n]), Access::Deny);
    }
    let mut fragment = packet.clone();
    fragment[6] = 0x20;
    assert_eq!(verdict(&[], &fragment), Access::Deny);
    let mut bad = packet;
    bad[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(verdict(&[], &bad), Access::Deny);
}

#[test]
fn ipv6_extensions_tcp_and_icmp() {
    let mut p = vec![0u8; 68];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&28u16.to_be_bytes());
    p[6] = 0;
    p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    p[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    p[40] = 6;
    p[48..50].copy_from_slice(&1234u16.to_be_bytes());
    p[50..52].copy_from_slice(&443u16.to_be_bytes());
    p[60] = 0x50;
    let mut r = rule(Effect::Allow, 0);
    r.proto = PacketProto::Tcp;
    r.dst_port_start = 443;
    r.dst_port_end = 443;
    assert_eq!(verdict(&[r], &p), Access::Allow);
    p[6] = 44;
    assert_eq!(verdict(&[], &p), Access::Deny);
    let mut icmp = vec![0u8; 44];
    icmp[0] = 0x60;
    icmp[4..6].copy_from_slice(&4u16.to_be_bytes());
    icmp[6] = 58;
    let mut r = rule(Effect::Deny, 0);
    r.proto = PacketProto::Icmpv6;
    assert_eq!(verdict(&[r], &icmp), Access::Deny);
}

#[test]
fn packet_view_separates_ip_shell_tun_and_tracking() {
    let mut udp = ipv4_udp();
    let view = PacketView::parse(&udp).unwrap();
    assert_eq!(view.firewall_transport().unwrap().ports(), Some((1234, 53)));
    udp[20..22].fill(0);
    let view = PacketView::parse(&udp).unwrap();
    assert!(view.tun_transport().is_ok());
    assert!(view.firewall_transport().is_none());
    udp[24..26].copy_from_slice(&7u16.to_be_bytes());
    let malformed = PacketView::parse(&udp).unwrap();
    assert!(malformed.tun_transport().is_err());
    assert!(malformed.firewall_transport().is_none());
    assert!(PacketView::parse(&udp[..27]).is_err());
    udp[0] = 0x44;
    assert!(PacketView::parse(&udp).is_err());
    udp[0] = 0x45;
    udp[6] = 0x20;
    assert!(PacketView::parse(&udp).unwrap().is_fragment());

    let mut echo = [0; 56];
    echo[0] = 0x60;
    echo[5] = 16;
    echo[6] = 60;
    echo[40] = 58;
    echo[48] = 128;
    echo[52..56].copy_from_slice(&[0, 23, 0, 7]);
    let view = PacketView::parse(&echo).unwrap();
    assert!(view.has_ipv6_extensions());
    assert_eq!(view.protocol(), 60);
    assert!(view.tun_transport().is_err());
    let transport = view.firewall_transport().unwrap();
    assert_eq!(transport.protocol(), 58);
    assert_eq!(transport.echo().unwrap().identifier, 23);
    assert_eq!(transport.echo().unwrap().sequence, 7);
    echo[53] = 24;
    let view = PacketView::parse(&echo).unwrap();
    assert_eq!(
        view.firewall_transport()
            .unwrap()
            .echo()
            .unwrap()
            .identifier,
        24
    );
    echo[6] = 44;
    let fragment = PacketView::parse(&echo).unwrap();
    assert!(fragment.is_fragment());
    assert!(fragment.firewall_transport().is_none());
}
