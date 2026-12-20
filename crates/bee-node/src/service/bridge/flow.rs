//! 将已验证的 IP 传输头转换为成员链路流键。
use bee_core::{
    Result,
    packet::{PacketView, TransportView},
};
use bee_path::manager::FlowKey;

#[cfg(target_os = "linux")]
pub fn tcp_flow(packet: &[u8]) -> Result<FlowKey> {
    let packet = PacketView::parse(packet)?;
    Ok(flow_key(packet, packet.tun_tcp()?))
}

pub fn ip_flow(packet: &[u8]) -> Result<FlowKey> {
    from_view(PacketView::parse(packet)?)
}

pub(super) fn from_view(packet: PacketView<'_>) -> Result<FlowKey> {
    Ok(flow_key(packet, packet.tun_transport()?))
}

fn flow_key(packet: PacketView<'_>, transport: TransportView<'_>) -> FlowKey {
    let (source_port, destination_port) = transport.ports().unwrap_or_default();
    FlowKey {
        source: packet.source(),
        destination: packet.destination(),
        source_port,
        destination_port,
        protocol: transport.protocol(),
    }
}
