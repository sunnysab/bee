//! bee_dco Generic Netlink ABI 常量，与 `kernel-dco/src/netlink.h` 保持同值。

pub const CMD_CAPS_GET: u8 = 1;
pub const CMD_STATE_GET: u8 = 8;
pub const CMD_SOCKET_CLEAR: u8 = 11;
pub const CMD_LEASE_SET: u8 = 12;
pub const CMD_LEASE_GET: u8 = 13;
pub const CMD_RELAY_SET: u8 = 15;
pub const CMD_ENDPOINT_SET: u8 = 16;
pub const CMD_RELAY_REPLACE: u8 = 17;
pub const CMD_RELAY_TAKE: u8 = 18;
pub const CMD_RELAY_RELEASE: u8 = 19;
pub const CMD_ENDPOINT_ADD: u8 = 20;
pub const CMD_ENDPOINT_REPLACE: u8 = 21;

pub const ATTR_FEATURES: u16 = 1;
pub const ATTR_TX_PACKETS: u16 = 10;
pub const ATTR_TX_ENCAPSULATED: u16 = 11;
pub const ATTR_TX_NO_ROUTE: u16 = 12;
pub const ATTR_TX_ERRORS: u16 = 13;
pub const ATTR_TX_BYTES: u16 = 14;
pub const ATTR_PAD: u16 = 15;
pub const ATTR_RX_PACKETS: u16 = 17;
pub const ATTR_RX_BYTES: u16 = 18;
pub const ATTR_RX_ERRORS: u16 = 20;
pub const ATTR_SOCKET_FD: u16 = 21;
pub const ATTR_LEASE_SECONDS: u16 = 22;
pub const ATTR_LEASE_ACTIVE: u16 = 23;
pub const ATTR_LEASE_REMAINING_MS: u16 = 24;
pub const ATTR_LEASE_EXPIRATIONS: u16 = 25;
pub const ATTR_TX_LEASE_EXPIRED: u16 = 26;
pub const ATTR_TX_UDP_SENT: u16 = 27;
pub const ATTR_TX_UDP_ERRORS: u16 = 28;
pub const ATTR_RX_BAD_SOURCE: u16 = 29;
pub const ATTR_KEY_SERIAL: u16 = 30;
pub const ATTR_NEXT_SERIAL: u16 = 33;
pub const ATTR_BINDING_MODE: u16 = 34;
pub const ATTR_BINDING_ACTIVE: u16 = 35;
pub const ATTR_RELAY_PACKETS: u16 = 36;
pub const ATTR_RELAY_BYTES: u16 = 37;
pub const ATTR_RX_UNKNOWN_LABEL: u16 = 38;
pub const ATTR_RX_INACTIVE: u16 = 39;
pub const ATTR_RX_AUTH_ERRORS: u16 = 40;
pub const ATTR_RX_REPLAY: u16 = 41;
pub const ATTR_WINDOWS: u16 = 42;
pub const ATTR_ACTIVE_ENDPOINTS: u16 = 43;

pub const FEATURE_RELAY: u32 = 1 << 1;
pub const FEATURE_ENDPOINT: u32 = 1 << 2;
pub const FEATURE_BOUND_CONTROL: u32 = 1 << 3;
pub const FEATURE_BIND_LEASE: u32 = 1 << 4;
pub const FEATURE_RELAY_REPLACE: u32 = 1 << 5;
pub const FEATURE_RELAY_HANDOFF: u32 = 1 << 6;
pub const FEATURE_IPV6: u32 = 1 << 7;
pub const FEATURE_ENDPOINT_IP: u32 = 1 << 8;
pub const FEATURE_MULTI_ENDPOINT: u32 = 1 << 9;
pub const FEATURE_ENDPOINT_REPLACE: u32 = 1 << 10;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const HEADER: &str = include_str!("../../../../kernel-dco/src/netlink.h");
    const OFFLOAD: &str = include_str!("../../../../kernel-dco/src/offload.c");

    fn enum_values(name: &str) -> BTreeMap<String, u32> {
        let start = HEADER
            .find(&format!("enum {name} {{"))
            .expect("enum exists")
            + format!("enum {name} {{").len();
        let block = &HEADER[start..start + HEADER[start..].find("};").expect("enum closes")];
        let mut values = BTreeMap::new();
        let mut next = 0u32;
        for entry in block.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (name, explicit) = entry
                .split_once('=')
                .map_or((entry, None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            if let Some(value) = explicit {
                next = value.parse().expect("enum value");
            } else if values.is_empty() {
                continue;
            } else {
                next += 1;
            }
            if !name.starts_with("__") {
                values.insert(name.to_owned(), next);
            }
        }
        values
    }

    fn feature(name: &str) -> u32 {
        let prefix = format!("#define {name} (1U << ");
        let line = HEADER
            .lines()
            .find(|line| line.starts_with(&prefix))
            .expect("feature macro");
        let shift = line[prefix.len()..]
            .split(')')
            .next()
            .expect("feature shift")
            .trim()
            .parse::<u32>()
            .expect("numeric shift");
        1 << shift
    }

    #[test]
    fn kernel_header_matches_userspace_abi_constants() {
        let commands = [
            ("BEE_DCO_CMD_CAPS_GET", CMD_CAPS_GET),
            ("BEE_DCO_CMD_STATE_GET", CMD_STATE_GET),
            ("BEE_DCO_CMD_SOCKET_CLEAR", CMD_SOCKET_CLEAR),
            ("BEE_DCO_CMD_LEASE_SET", CMD_LEASE_SET),
            ("BEE_DCO_CMD_LEASE_GET", CMD_LEASE_GET),
            ("BEE_DCO_CMD_RELAY_SET", CMD_RELAY_SET),
            ("BEE_DCO_CMD_ENDPOINT_SET", CMD_ENDPOINT_SET),
            ("BEE_DCO_CMD_RELAY_REPLACE", CMD_RELAY_REPLACE),
            ("BEE_DCO_CMD_RELAY_TAKE", CMD_RELAY_TAKE),
            ("BEE_DCO_CMD_RELAY_RELEASE", CMD_RELAY_RELEASE),
            ("BEE_DCO_CMD_ENDPOINT_ADD", CMD_ENDPOINT_ADD),
            ("BEE_DCO_CMD_ENDPOINT_REPLACE", CMD_ENDPOINT_REPLACE),
        ];
        let expected: BTreeMap<_, _> = commands
            .into_iter()
            .map(|(name, value)| (name.to_owned(), u32::from(value)))
            .collect();
        assert_eq!(enum_values("bee_dco_cmd"), expected);

        let attrs = [
            ("BEE_DCO_A_FEATURES", ATTR_FEATURES),
            ("BEE_DCO_A_TX_PACKETS", ATTR_TX_PACKETS),
            ("BEE_DCO_A_TX_ENCAPSULATED", ATTR_TX_ENCAPSULATED),
            ("BEE_DCO_A_TX_NO_ROUTE", ATTR_TX_NO_ROUTE),
            ("BEE_DCO_A_TX_ERRORS", ATTR_TX_ERRORS),
            ("BEE_DCO_A_TX_BYTES", ATTR_TX_BYTES),
            ("BEE_DCO_A_PAD", ATTR_PAD),
            ("BEE_DCO_A_RX_PACKETS", ATTR_RX_PACKETS),
            ("BEE_DCO_A_RX_BYTES", ATTR_RX_BYTES),
            ("BEE_DCO_A_RX_ERRORS", ATTR_RX_ERRORS),
            ("BEE_DCO_A_SOCKET_FD", ATTR_SOCKET_FD),
            ("BEE_DCO_A_LEASE_SECONDS", ATTR_LEASE_SECONDS),
            ("BEE_DCO_A_LEASE_ACTIVE", ATTR_LEASE_ACTIVE),
            ("BEE_DCO_A_LEASE_REMAINING_MS", ATTR_LEASE_REMAINING_MS),
            ("BEE_DCO_A_LEASE_EXPIRATIONS", ATTR_LEASE_EXPIRATIONS),
            ("BEE_DCO_A_TX_LEASE_EXPIRED", ATTR_TX_LEASE_EXPIRED),
            ("BEE_DCO_A_TX_UDP_SENT", ATTR_TX_UDP_SENT),
            ("BEE_DCO_A_TX_UDP_ERRORS", ATTR_TX_UDP_ERRORS),
            ("BEE_DCO_A_RX_BAD_SOURCE", ATTR_RX_BAD_SOURCE),
            ("BEE_DCO_A_KEY_SERIAL", ATTR_KEY_SERIAL),
            ("BEE_DCO_A_NEXT_SERIAL", ATTR_NEXT_SERIAL),
            ("BEE_DCO_A_BINDING_MODE", ATTR_BINDING_MODE),
            ("BEE_DCO_A_BINDING_ACTIVE", ATTR_BINDING_ACTIVE),
            ("BEE_DCO_A_RELAY_PACKETS", ATTR_RELAY_PACKETS),
            ("BEE_DCO_A_RELAY_BYTES", ATTR_RELAY_BYTES),
            ("BEE_DCO_A_RX_UNKNOWN_LABEL", ATTR_RX_UNKNOWN_LABEL),
            ("BEE_DCO_A_RX_INACTIVE", ATTR_RX_INACTIVE),
            ("BEE_DCO_A_RX_AUTH_ERRORS", ATTR_RX_AUTH_ERRORS),
            ("BEE_DCO_A_RX_REPLAY", ATTR_RX_REPLAY),
            ("BEE_DCO_A_WINDOWS", ATTR_WINDOWS),
            ("BEE_DCO_A_ACTIVE_ENDPOINTS", ATTR_ACTIVE_ENDPOINTS),
        ];
        let expected: BTreeMap<_, _> = attrs
            .into_iter()
            .map(|(name, value)| (name.to_owned(), u32::from(value)))
            .collect();
        assert_eq!(enum_values("bee_dco_attr"), expected);

        for (name, value) in [
            ("BEE_DCO_FEATURE_RELAY", FEATURE_RELAY),
            ("BEE_DCO_FEATURE_ENDPOINT", FEATURE_ENDPOINT),
            ("BEE_DCO_FEATURE_BOUND_CONTROL", FEATURE_BOUND_CONTROL),
            ("BEE_DCO_FEATURE_BIND_LEASE", FEATURE_BIND_LEASE),
            ("BEE_DCO_FEATURE_RELAY_REPLACE", FEATURE_RELAY_REPLACE),
            ("BEE_DCO_FEATURE_RELAY_HANDOFF", FEATURE_RELAY_HANDOFF),
            ("BEE_DCO_FEATURE_IPV6", FEATURE_IPV6),
            ("BEE_DCO_FEATURE_ENDPOINT_IP", FEATURE_ENDPOINT_IP),
            ("BEE_DCO_FEATURE_MULTI_ENDPOINT", FEATURE_MULTI_ENDPOINT),
            ("BEE_DCO_FEATURE_ENDPOINT_REPLACE", FEATURE_ENDPOINT_REPLACE),
        ] {
            assert_eq!(feature(name), value, "{name}");
        }
    }

    #[test]
    fn kernel_offload_layout_matches_userspace_record_lengths() {
        use bee_core::session::dco::{
            EGRESS_RECORD_BYTES, ENDPOINT_RECORD_IPV4, ENDPOINT_RECORD_IPV6, HOP_RECORD_IPV4,
            HOP_RECORD_IPV6, WINDOW_RECORD_BYTES,
        };

        let expected = [
            (
                "sizeof(struct bee_hop_record) + 2 * sizeof(__be32)",
                HOP_RECORD_IPV4,
            ),
            (
                "sizeof(struct bee_hop_record) + 2 * sizeof(struct in6_addr)",
                HOP_RECORD_IPV6,
            ),
            (
                "166 + sizeof(struct bee_endpoint_record)",
                ENDPOINT_RECORD_IPV4,
            ),
            (
                "190 + sizeof(struct bee_endpoint_record)",
                ENDPOINT_RECORD_IPV6,
            ),
            ("sizeof(struct bee_egress)", EGRESS_RECORD_BYTES),
            ("sizeof(struct bee_window)", WINDOW_RECORD_BYTES),
        ];
        for (expression, value) in expected {
            let assertion = format!("{expression} == {value})");
            assert!(
                OFFLOAD.lines().any(|line| {
                    line.trim_start().starts_with("static_assert(") && line.contains(&assertion)
                }),
                "kernel-dco/src/offload.c does not assert {assertion}"
            );
        }
    }
}
