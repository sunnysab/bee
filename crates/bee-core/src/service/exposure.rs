//! Pure ExposureLease body codec.
//!
//! Structural validity grants no permission: callers still check signatures, current
//! membership, policy heads, lease lifetime, local configuration and bind permits.
//! `public_bind` is metadata, not a real-network permit. Empty sources mean no IP
//! filter, never strong identity; backends remain responsible for authentication.
use super::array;
use crate::prefix::{Prefix, address_bits};
use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const PREFIX_LEN: usize = 52;
const SOURCE_LEN: usize = 18;
const SUFFIX_LEN: usize = 39;
const MAX_SOURCES: usize = 4;

fn address(ip: IpAddr) -> (u8, [u8; 16]) {
    match ip {
        IpAddr::V4(ip) => {
            let mut bytes = [0; 16];
            bytes[12..].copy_from_slice(&ip.octets());
            (4, bytes)
        }
        IpAddr::V6(ip) => (6, ip.octets()),
    }
}

fn decode_address(family: u8, bytes: [u8; 16]) -> Result<IpAddr> {
    match family {
        4 if bytes[..12] == [0; 12] => Ok(Ipv4Addr::from(array::<4>(&bytes, 12)).into()),
        4 => Err(Error::Service(crate::ServiceError::Decode(
            crate::DecodeError::InvalidValue {
                field: "ipv4-mapped address",
                reason: "the leading 12 bytes must be zero",
            },
        ))),
        6 => Ok(Ipv6Addr::from(bytes).into()),
        _ => Err(Error::Service(crate::ServiceError::Decode(
            crate::DecodeError::OutOfRange {
                field: "address family",
                actual: u64::from(family),
            },
        ))),
    }
}

/// A family-preserving CIDR. IPv4-mapped IPv6 addresses remain IPv6.
#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
pub struct Source {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Source {
    /// IP filtering only, not identity or authorization. Invalid prefixes never match.
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.prefix <= address_bits(self.ip) && Prefix::covering(self.ip, self.prefix).contains(ip)
    }

    fn tuple(&self) -> [u8; SOURCE_LEN] {
        let (family, bytes) = address(self.ip);
        let mut tuple = [0; SOURCE_LEN];
        tuple[0] = family;
        tuple[1..17].copy_from_slice(&bytes);
        tuple[17] = self.prefix;
        tuple
    }

    /// Checks that the range is canonically masked and its prefix fits its family.
    pub fn validate(&self) -> Result<()> {
        if Prefix::new(self.ip, self.prefix).is_none() {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "source prefix",
                    reason: "prefix length does not fit the address",
                },
            )));
        }
        Ok(())
    }
}

/// ExposureLease body, exactly 91 + 18 * source count bytes (91..=163).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub id: [u8; 16],
    pub service: [u8; 16],
    pub listen: SocketAddr,
    pub sources: Vec<Source>,
    pub connection_limit: u16,
    pub rate: u32,
    pub policy_head: [u8; 32],
    pub public_bind: bool,
}

impl Lease {
    /// Validates structure only; the public flag does not authorize a socket bind.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(PREFIX_LEN + SOURCE_LEN * self.sources.len() + SUFFIX_LEN);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.service);
        let (family, bytes) = address(self.listen.ip());
        out.push(family);
        out.extend_from_slice(&bytes);
        out.extend_from_slice(&self.listen.port().to_be_bytes());
        out.push(self.sources.len() as u8);
        for source in &self.sources {
            out.extend_from_slice(&source.tuple());
        }
        out.extend_from_slice(&self.connection_limit.to_be_bytes());
        out.extend_from_slice(&self.rate.to_be_bytes());
        out.extend_from_slice(&self.policy_head);
        out.push(2 | u8::from(self.public_bind));
        Ok(out)
    }

    /// Checks count and exact length before decoding fields or allocating sources.
    /// No signature, lifetime, policy freshness, local permit or authorization check.
    pub fn decode_body(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PREFIX_LEN + SUFFIX_LEN {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::length("exposure body", PREFIX_LEN + SUFFIX_LEN, bytes.len()),
            )));
        }
        let count = usize::from(bytes[51]);
        if count > MAX_SOURCES {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::OutOfRange {
                    field: "source count",
                    actual: count as u64,
                },
            )));
        }
        let suffix = PREFIX_LEN + SOURCE_LEN * count;
        if bytes.len() != suffix + SUFFIX_LEN {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::length("exposure body", suffix + SUFFIX_LEN, bytes.len()),
            )));
        }
        let flags = bytes[suffix + 38];
        if !matches!(flags, 2 | 3) {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::UnknownBits { field: "flags" },
            )));
        }
        let listen = SocketAddr::new(
            decode_address(bytes[32], array(bytes, 33))?,
            u16::from_be_bytes(array(bytes, 49)),
        );
        let mut sources = Vec::with_capacity(count);
        for chunk in bytes[PREFIX_LEN..suffix].as_chunks::<SOURCE_LEN>().0 {
            sources.push(Source {
                ip: decode_address(chunk[0], array(chunk, 1))?,
                prefix: chunk[17],
            });
        }
        let lease = Self {
            id: array(bytes, 0),
            service: array(bytes, 16),
            listen,
            sources,
            connection_limit: u16::from_be_bytes(array(bytes, suffix)),
            rate: u32::from_be_bytes(array(bytes, suffix + 2)),
            policy_head: array(bytes, suffix + 6),
            public_bind: flags == 3,
        };
        lease.validate()?;
        Ok(lease)
    }

    fn validate(&self) -> Result<()> {
        if self.id == [0; 16] || self.service == [0; 16] || self.policy_head == [0; 32] {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::ZeroField {
                    field: if self.id == [0; 16] {
                        "exposure id"
                    } else if self.service == [0; 16] {
                        "service id"
                    } else {
                        "policy head"
                    },
                },
            )));
        }
        if self.sources.len() > MAX_SOURCES {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::OutOfRange {
                    field: "source count",
                    actual: self.sources.len() as u64,
                },
            )));
        }
        if !(1..=16).contains(&self.connection_limit) || self.rate == 0 {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "connection limit or rate",
                    reason: "limit must be 1..=16 and rate must be non-zero",
                },
            )));
        }
        let ip = self.listen.ip();
        // Mapped listeners retain their IPv6 encoding but still target IPv4 sockets.
        let invalid_mapped = matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped()
            .is_some_and(|ip| ip.is_multicast() || ip.is_broadcast()));
        if self.listen.port() == 0
            || ip.is_multicast()
            || invalid_mapped
            || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
            || (!ip.is_loopback() && !self.public_bind)
        {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "listen address",
                    reason: "public bindings must be public addresses without scope or flow info",
                },
            )));
        }
        // Scope IDs and flow labels have no representation in the frozen body.
        if let SocketAddr::V6(listen) = self.listen
            && (listen.scope_id() != 0 || listen.flowinfo() != 0)
        {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::InvalidValue {
                    field: "listen address",
                    reason: "public bindings must be public addresses without scope or flow info",
                },
            )));
        }
        for source in &self.sources {
            source.validate()?;
        }
        if self
            .sources
            .windows(2)
            .any(|pair| pair[0].tuple() >= pair[1].tuple())
        {
            return Err(Error::Service(crate::ServiceError::Decode(
                crate::DecodeError::Unordered { field: "sources" },
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(ip: &str, prefix: u8) -> Source {
        Source {
            ip: ip.parse().unwrap(),
            prefix,
        }
    }

    fn lease() -> Lease {
        Lease {
            id: [1; 16],
            service: [2; 16],
            listen: "127.0.0.1:8443".parse().unwrap(),
            sources: vec![source("127.0.0.1", 32)],
            connection_limit: 4,
            rate: 1_048_576,
            policy_head: [3; 32],
            public_bind: false,
        }
    }

    #[test]
    fn pinned_exposure_round_trip() {
        let line = include_str!("../../tests/data/service-objects.txt")
            .lines()
            .find(|line| line.starts_with("exposure "))
            .unwrap();
        let hex = line.split_whitespace().nth(2).unwrap().as_bytes();
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("invalid fixture hex"),
        };
        assert_eq!(hex.len() % 2, 0);
        let record: Vec<u8> = hex
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| nibble(pair[0]) * 16 + nibble(pair[1]))
            .collect();
        let len = usize::from(u16::from_be_bytes(array(&record, 83)));
        assert_eq!(len, 109);
        let body = &record[85..85 + len];
        let decoded = Lease::decode_body(body).unwrap();
        assert_eq!(decoded.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(decoded.sources, vec![source("127.0.0.1", 32)]);
        assert_eq!(decoded.id, [0x51; 16]);
        assert_eq!(decoded.connection_limit, 4);
        assert_eq!(decoded.rate, 1_048_576);
        assert!(!decoded.public_bind);
        assert_eq!(decoded.encode_body().unwrap(), body);
    }

    #[test]
    fn exact_lengths_counts_and_flags() {
        let body = lease().encode_body().unwrap();
        assert_eq!(body.len(), 109);
        for len in 0..body.len() {
            assert!(Lease::decode_body(&body[..len]).is_err(), "length {len}");
        }
        let mut extra = body.clone();
        extra.push(0);
        assert!(Lease::decode_body(&extra).is_err());
        for count in [0, 2, 4, 5, 255] {
            let mut bad = body.clone();
            bad[51] = count;
            assert!(Lease::decode_body(&bad).is_err());
        }
        for flag in 0..=255 {
            let mut changed = body.clone();
            *changed.last_mut().unwrap() = flag;
            assert_eq!(Lease::decode_body(&changed).is_ok(), matches!(flag, 2 | 3));
        }
        let mut value = lease();
        value.sources.clear();
        let empty = value.encode_body().unwrap();
        assert_eq!(empty.len(), 91);
        assert_eq!(Lease::decode_body(&empty).unwrap(), value);
        value.sources = vec![
            source("0.0.0.0", 0),
            source("10.0.0.0", 8),
            source("::", 0),
            source("::1", 128),
        ];
        let full = value.encode_body().unwrap();
        assert_eq!(full.len(), 163);
        assert_eq!(Lease::decode_body(&full).unwrap(), value);
        value.sources.push(source("::2", 128));
        assert!(value.encode_body().is_err());
    }

    #[test]
    fn malformed_addresses_and_fields() {
        let body = lease().encode_body().unwrap();
        // Family, IPv4 padding (listen and source), prefix overflow and host bits.
        for (offset, byte) in [(32, 5), (52, 5), (33, 1), (53, 1), (69, 33), (69, 31)] {
            let mut bad = body.clone();
            bad[offset] = byte;
            assert!(Lease::decode_body(&bad).is_err(), "offset {offset}");
        }
        for (start, end) in [(0, 16), (16, 32), (49, 51), (70, 72), (72, 76), (76, 108)] {
            let mut bad = body.clone();
            bad[start..end].fill(0);
            assert!(Lease::decode_body(&bad).is_err(), "zero field {start}");
        }
        let mut bad = body;
        bad[71] = 17;
        assert!(Lease::decode_body(&bad).is_err());
        let mut value = lease();
        value.sources = vec![source("::1", 129)];
        assert!(value.encode_body().is_err());
        value.sources = vec![source("2001:db8::1", 64)];
        assert!(value.encode_body().is_err());
    }

    #[test]
    fn source_order_and_duplicates_rejected_in_both_directions() {
        let mut value = lease();
        value.sources = vec![source("10.0.0.0", 8), source("192.0.2.0", 24)];
        let good = value.encode_body().unwrap();
        assert_eq!(Lease::decode_body(&good).unwrap(), value);
        value.sources.swap(0, 1);
        assert!(value.encode_body().is_err());
        let mut bad = good.clone();
        bad[52..88].rotate_left(18);
        assert!(Lease::decode_body(&bad).is_err());
        value.sources[1] = value.sources[0].clone();
        assert!(value.encode_body().is_err());
        bad = good;
        bad.copy_within(52..70, 70);
        assert!(Lease::decode_body(&bad).is_err());
    }

    #[test]
    fn listener_metadata_is_not_permission() {
        for ip in [
            "0.0.0.0",
            "192.0.2.1",
            "::",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ] {
            let mut value = lease();
            value.listen = SocketAddr::new(ip.parse().unwrap(), 8443);
            assert!(value.encode_body().is_err());
            value.public_bind = true;
            let body = value.encode_body().unwrap();
            assert_eq!(Lease::decode_body(&body).unwrap(), value);
            let mut bad = body;
            *bad.last_mut().unwrap() = 2;
            assert!(Lease::decode_body(&bad).is_err());
        }
        for ip in [
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            let mut value = lease();
            value.listen = SocketAddr::new(ip.parse().unwrap(), 8443);
            value.public_bind = true;
            assert!(value.encode_body().is_err());
        }
        let mut value = lease();
        value.listen = "[::1]:8443".parse().unwrap();
        assert_eq!(
            Lease::decode_body(&value.encode_body().unwrap()).unwrap(),
            value
        );
        value.listen = SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 1, 0));
        assert!(value.encode_body().is_err());
        value.listen = SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8443, 0, 1));
        assert!(value.encode_body().is_err());
    }

    #[test]
    fn cidr_matching_preserves_families_and_prefix_edges() {
        for (network, prefix, candidate, expected) in [
            ("0.0.0.0", 0, "255.255.255.255", true),
            ("0.0.0.0", 0, "::ffff:192.0.2.1", false),
            ("192.0.2.0", 24, "192.0.2.255", true),
            ("192.0.2.0", 24, "192.0.3.0", false),
            ("192.0.2.1", 32, "192.0.2.1", true),
            ("192.0.2.1", 32, "192.0.2.2", false),
            ("192.0.2.1", 33, "192.0.2.1", false),
            ("::", 0, "ffff::1", true),
            ("::", 0, "192.0.2.1", false),
            ("2001:db8::", 64, "2001:db8::ffff", true),
            ("2001:db8::", 64, "2001:db8:0:1::", false),
            ("::1", 128, "::1", true),
            ("::1", 128, "::2", false),
            ("::1", 129, "::1", false),
            ("::ffff:192.0.2.0", 120, "::ffff:192.0.2.1", true),
            ("::ffff:192.0.2.0", 120, "192.0.2.1", false),
            ("::ffff:192.0.2.1", 128, "::ffff:192.0.2.1", true),
        ] {
            assert_eq!(
                source(network, prefix).matches(candidate.parse().unwrap()),
                expected,
                "{network}/{prefix} vs {candidate}"
            );
        }
    }
}
