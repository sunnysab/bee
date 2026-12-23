//! 解析完整的内层 IP 包。调用方须先移除 TUN 元信息，并完成 GSO 分段和 Bee 分片重组。
use crate::{DecodeError, Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddressFamily {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    family: AddressFamily,
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    header_len: usize,
    v4_fragment_field: u16,
    payload: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct TransportView<'a> {
    family: AddressFamily,
    protocol: u8,
    payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub flags: u8,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub payload_len: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo {
    pub request: bool,
    pub kind: u8,
    pub code: u8,
    pub identifier: u16,
    pub sequence: u16,
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

impl<'a> PacketView<'a> {
    /// 只检查外层 IP 头和总长度；不限制上层协议、选项或 IP 分片。
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let bad = Error::Decode(DecodeError::InvalidValue {
            field: "inner IP packet",
            reason: "invalid version, header, or total length",
        });
        match bytes.first().map(|byte| byte >> 4) {
            Some(4) if bytes.len() >= 20 => {
                let header_len = usize::from(bytes[0] & 15) * 4;
                if !(20..=bytes.len()).contains(&header_len) || usize::from(word(bytes, 2)) != bytes.len() {
                    return Err(bad);
                }
                Ok(Self {
                    family: AddressFamily::V4,
                    source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).into(),
                    destination: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]).into(),
                    protocol: bytes[9],
                    header_len,
                    v4_fragment_field: word(bytes, 6),
                    payload: &bytes[header_len..],
                })
            }
            Some(6) if bytes.len() >= 40 && 40 + usize::from(word(bytes, 4)) == bytes.len() => {
                let addr = |bytes: &[u8]| Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap());
                Ok(Self {
                    family: AddressFamily::V6,
                    source: addr(&bytes[8..24]).into(),
                    destination: addr(&bytes[24..40]).into(),
                    protocol: bytes[6],
                    header_len: 40,
                    v4_fragment_field: 0,
                    payload: &bytes[40..],
                })
            }
            _ => Err(bad),
        }
    }

    pub fn family(self) -> AddressFamily {
        self.family
    }

    pub fn source(self) -> IpAddr {
        self.source
    }

    pub fn destination(self) -> IpAddr {
        self.destination
    }

    /// IPv6 返回基本头中的 Next Header；遍历后的协议由 `TransportView` 提供。
    pub fn protocol(self) -> u8 {
        self.protocol
    }

    pub fn has_ipv4_options(self) -> bool {
        self.family == AddressFamily::V4 && self.header_len > 20
    }

    pub fn has_ipv6_extensions(self) -> bool {
        self.family == AddressFamily::V6
            && matches!(self.protocol, 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254)
    }

    /// IPv6 识别可遍历扩展链声明的分片头，包括原子分片。
    pub fn is_fragment(self) -> bool {
        self.v4_fragment_field & 0x3fff != 0
            || self.family == AddressFamily::V6 && self.walk_ipv6(false) == Err(ErrorKind::Fragment)
    }

    fn walk_ipv6(self, tracking: bool) -> std::result::Result<(u8, &'a [u8]), ErrorKind> {
        let (mut protocol, mut payload) = (self.protocol, self.payload);
        // 每次至少消耗 8 字节，因此遍历次数受 IP 包长度限制。
        loop {
            let len = match protocol {
                0 | 43 | 60 => (usize::from(*payload.get(1).ok_or(ErrorKind::Header)?) + 1) * 8,
                51 => {
                    let len = (usize::from(*payload.get(1).ok_or(ErrorKind::Header)?) + 2) * 4;
                    if len < 12 {
                        return Err(ErrorKind::Header);
                    }
                    len
                }
                44 => return Err(ErrorKind::Fragment),
                _ => return Ok((protocol, payload)),
            };
            let (extension, next) = payload.split_at_checked(len).ok_or(ErrorKind::Header)?;
            // 跟踪只接收不改写端点语义的填充选项。旧 ACL 保持原有扩展头遍历规则。
            if tracking && (!matches!(protocol, 0 | 60) || !only_ipv6_padding(&extension[2..])) {
                return Err(ErrorKind::Header);
            }
            protocol = extension[0];
            payload = next;
        }
    }

    fn transport(self, protocol: u8, payload: &'a [u8]) -> TransportView<'a> {
        TransportView {
            family: self.family,
            protocol,
            payload,
        }
    }

    pub(crate) fn acl_transport(self) -> Option<TransportView<'a>> {
        self.inspect_transport(false)
    }

    fn inspect_transport(self, tracking: bool) -> Option<TransportView<'a>> {
        if self.v4_fragment_field & 0xbfff != 0 {
            return None;
        }
        let (protocol, payload) = if self.family == AddressFamily::V6 {
            self.walk_ipv6(tracking).ok()?
        } else {
            (self.protocol, self.payload)
        };
        let transport = self.transport(protocol, payload);
        match protocol {
            6 => transport.tcp_header_len().ok().map(|_| transport),
            17 => transport.udp_valid().then_some(transport),
            1 | 58 if payload.len() < 4 => None,
            _ => Some(transport),
        }
    }

    /// 跨网跟踪接受 TCP/UDP 和对应地址族的 ICMP Echo；不能跟踪 IP 分片和 ICMP 差错。
    pub fn firewall_transport(self) -> Option<TransportView<'a>> {
        if self.has_ipv4_options() {
            return None;
        }
        let transport = self.inspect_transport(true)?;
        match transport.ports() {
            Some((src, dst)) if src != 0 && dst != 0 => Some(transport),
            _ => transport.echo().map(|_| transport),
        }
    }

    /// 跨网关联检查接受 TCP/UDP、ICMP Echo 和引文可完整解析的 ICMP 差错；分片与不完整头仍拒绝。
    pub fn firewall_related_transport(self) -> Option<TransportView<'a>> {
        if self.has_ipv4_options() {
            return None;
        }
        let transport = self.inspect_transport(true)?;
        match transport.ports() {
            Some((src, dst)) if src != 0 && dst != 0 => Some(transport),
            _ => (transport.echo().is_some() || transport.icmp_quote().is_ok()).then_some(transport),
        }
    }

    /// 与现有 bridge 的 `ip_flow` 判定一致，包括对 UDP 零源端口和 ICMP 差错的处理。
    pub fn tun_transport(self) -> Result<TransportView<'a>> {
        if self.has_ipv4_options() || self.v4_fragment_field & 0xbfff != 0 {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "service IP header",
                reason: "options or fragmentation are unsupported",
            }));
        }
        if self.protocol == 6 {
            return self.tun_tcp();
        }
        if self.payload.len() < 8 {
            return Err(Error::Decode(DecodeError::InvalidLength {
                field: "service IP payload",
                expected: 8,
                actual: self.payload.len(),
            }));
        }
        let transport = self.transport(self.protocol, self.payload);
        if self.protocol == 17 {
            if !transport.udp_valid() || word(self.payload, 2) == 0 {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "service UDP header",
                    reason: "invalid length or destination port",
                }));
            }
        } else if transport.is_icmp() {
            if transport.echo().is_none() {
                transport.icmp_quote()?;
            }
        } else {
            return Err(Error::Decode(DecodeError::OutOfRange {
                field: "service IP protocol",
                actual: u64::from(self.protocol),
            }));
        }
        Ok(transport)
    }

    pub fn tun_tcp(self) -> Result<TransportView<'a>> {
        if self.protocol != 6 || self.has_ipv4_options() || self.v4_fragment_field & 0xbfff != 0 {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "service IP header",
                reason: "expected unfragmented TCP without IPv4 options",
            }));
        }
        let transport = self.transport(self.protocol, self.payload);
        transport.tcp_header_len()?;
        if word(self.payload, 0) == 0 || word(self.payload, 2) == 0 {
            return Err(Error::Decode(DecodeError::ZeroField {
                field: "service TCP port",
            }));
        }
        Ok(transport)
    }
}

#[derive(PartialEq, Eq)]
enum ErrorKind {
    Fragment,
    Header,
}

fn only_ipv6_padding(mut options: &[u8]) -> bool {
    while let Some((&kind, rest)) = options.split_first() {
        options = match (kind, rest) {
            (0, _) => rest,
            (1, [len, rest @ ..]) => {
                let Some((padding, tail)) = rest.split_at_checked(usize::from(*len)) else {
                    return false;
                };
                if padding.iter().any(|&byte| byte != 0) {
                    return false;
                }
                tail
            }
            _ => return false,
        };
    }
    true
}

impl<'a> TransportView<'a> {
    pub fn protocol(self) -> u8 {
        self.protocol
    }

    pub fn ports(self) -> Option<(u16, u16)> {
        matches!(self.protocol, 6 | 17).then(|| (word(self.payload, 0), word(self.payload, 2)))
    }

    fn udp_valid(self) -> bool {
        self.payload.len() >= 8 && usize::from(word(self.payload, 4)) == self.payload.len()
    }

    fn tcp_header_len(self) -> Result<usize> {
        if self.payload.len() < 20 {
            return Err(Error::Decode(DecodeError::InvalidLength {
                field: "service TCP header",
                expected: 20,
                actual: self.payload.len(),
            }));
        }
        let len = usize::from(self.payload[12] >> 4) * 4;
        if !(20..=self.payload.len()).contains(&len) {
            return Err(Error::Decode(DecodeError::OutOfRange {
                field: "service TCP header length",
                actual: len as u64,
            }));
        }
        Ok(len)
    }

    pub fn tcp(self) -> Option<TcpHeader> {
        if self.protocol != 6 {
            return None;
        }
        let header = usize::from(self.payload[12] >> 4) * 4;
        let number = |offset| u32::from_be_bytes(self.payload[offset..offset + 4].try_into().unwrap());
        Some(TcpHeader {
            flags: self.payload[13],
            sequence: number(4),
            acknowledgement: number(8),
            payload_len: (self.payload.len() - header) as u16,
        })
    }

    fn is_icmp(self) -> bool {
        matches!(
            (self.family, self.protocol),
            (AddressFamily::V4, 1) | (AddressFamily::V6, 58)
        )
    }

    pub fn icmp_type_code(self) -> Option<(u8, u8)> {
        self.is_icmp().then(|| (self.payload[0], self.payload[1]))
    }

    pub fn echo(self) -> Option<Echo> {
        let (kind, code) = self.icmp_type_code()?;
        if self.payload.len() < 8 || code != 0 {
            return None;
        }
        let request = match (self.family, kind) {
            (AddressFamily::V4, 8) | (AddressFamily::V6, 128) => true,
            (AddressFamily::V4, 0) | (AddressFamily::V6, 129) => false,
            _ => return None,
        };
        Some(Echo {
            request,
            kind,
            code,
            identifier: word(self.payload, 4),
            sequence: word(self.payload, 6),
        })
    }

    /// 只返回 ICMP 差错中实际引用的原包前缀；引文不能证明来源身份。
    pub fn icmp_quote(self) -> Result<&'a [u8]> {
        let bad_header = Error::Decode(DecodeError::InvalidValue {
            field: "service ICMP header",
            reason: "invalid type, code, length, or reserved fields",
        });
        let (kind, code) = self.icmp_type_code().ok_or(bad_header)?;
        if self.payload.len() < 8 {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "service ICMP header",
                reason: "invalid type, code, length, or reserved fields",
            }));
        }
        let payload = self.payload;
        let valid = match (self.family, kind) {
            (AddressFamily::V4, 3) => code <= 15 && payload[4..6] == [0, 0] && (code == 4 || payload[6..8] == [0, 0]),
            (AddressFamily::V4, 11) | (AddressFamily::V6, 3) => code <= 1 && payload[4..8] == [0, 0, 0, 0],
            (AddressFamily::V4, 12) => code <= 2 && payload[5..8] == [0, 0, 0],
            (AddressFamily::V6, 1) => code <= 6 && payload[4..8] == [0, 0, 0, 0],
            (AddressFamily::V6, 2) => code == 0,
            (AddressFamily::V6, 4) => code <= 2,
            _ => false,
        };
        if !valid {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "service ICMP header",
                reason: "invalid type, code, length, or reserved fields",
            }));
        }
        let quote = &payload[8..];
        let declared = match self.family {
            AddressFamily::V4 if quote.len() >= 28 && quote[0] == 0x45 && word(quote, 2) >= 28 => {
                usize::from(word(quote, 2))
            }
            AddressFamily::V6 if quote.len() >= 48 && quote[0] >> 4 == 6 && word(quote, 4) >= 8 => {
                40 + usize::from(word(quote, 4))
            }
            _ => {
                return Err(Error::Decode(DecodeError::InvalidValue {
                    field: "service ICMP quote",
                    reason: "invalid IP header or truncated transport prefix",
                }));
            }
        };
        Ok(&quote[..declared.min(quote.len())])
    }
}

/// 从 ICMP 差错的引文中还原原始流端点；要求无选项、无分片且传输层头足够定位端口或标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotedTransport {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub echo: Option<(u16, u16)>,
}

/// 解析 ICMP 引用的原始 IP 头与传输层前缀；不完整、带选项、分片或非流的引文一律拒绝。
pub fn parse_quoted_transport(bytes: &[u8]) -> Result<QuotedTransport> {
    let bad = || {
        Error::Decode(DecodeError::InvalidValue {
            field: "ICMP quoted packet",
            reason: "invalid or incomplete quoted header",
        })
    };
    let word = |offset: usize| u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
    let (v4, header_len, declared_len, protocol, source, destination) = match bytes.first().map(|byte| byte >> 4) {
        Some(4) if bytes.len() >= 28 => {
            if bytes[0] & 15 != 5 || word(6) & 0x3fff != 0 {
                return Err(bad());
            }
            let declared = usize::from(word(2));
            if declared < 28 {
                return Err(bad());
            }
            (
                true,
                20usize,
                declared,
                bytes[9],
                IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])),
                IpAddr::V4(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19])),
            )
        }
        Some(6) if bytes.len() >= 48 => {
            let payload_len = usize::from(word(4));
            if payload_len < 8 || matches!(bytes[6], 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140 | 253 | 254) {
                return Err(bad());
            }
            (
                false,
                40usize,
                40 + payload_len,
                bytes[6],
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap())),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).unwrap())),
            )
        }
        _ => return Err(bad()),
    };
    let available = bytes.len().min(declared_len);
    if available < header_len + 4 {
        return Err(bad());
    }
    let payload = &bytes[header_len..available];
    match protocol {
        6 | 17 => {
            let source_port = u16::from_be_bytes([payload[0], payload[1]]);
            let destination_port = u16::from_be_bytes([payload[2], payload[3]]);
            if source_port == 0 || destination_port == 0 {
                return Err(bad());
            }
            Ok(QuotedTransport {
                source,
                destination,
                protocol,
                source_port,
                destination_port,
                echo: None,
            })
        }
        1 | 58 => {
            if payload.len() < 8 || payload[1] != 0 {
                return Err(bad());
            }
            if !matches!((v4, payload[0]), (true, 8) | (false, 128) | (true, 0) | (false, 129)) {
                return Err(bad());
            }
            Ok(QuotedTransport {
                source,
                destination,
                protocol,
                source_port: 0,
                destination_port: 0,
                echo: Some((
                    u16::from_be_bytes([payload[4], payload[5]]),
                    u16::from_be_bytes([payload[6], payload[7]]),
                )),
            })
        }
        _ => Err(bad()),
    }
}
