//! L3 最小授权证明的固定长度线格式。
//!
//! 该记录与 `SERV` TCP `GuestGrant` 以及跨网 `PAC1` 是不同记录类型，
//! 只绑定一对端点、一个地址代次、一个流和一条授权引用。接收方必须先用
//! 独立固定的信任根验签，不能把这里解码出的裸记录当作已授权结果。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAGIC: [u8; 4] = *b"L3P1";
pub const VERSION: u8 = 1;
/// `kind:u8 || public[32] || id[32] || noise[32] || address[17] || generation:u64 || policy_epoch:u64`
pub const ENDPOINT_LEN: usize = 1 + 32 + 32 + 32 + 17 + 8 + 8;
/// 除末尾签名外的固定正文长度。
pub const BODY_LEN: usize = 4 + 1 + 6 + ENDPOINT_LEN * 2 + 1 + 4 + 4 + 32 + 8 * 4 + 32;
pub const SIGNATURE_LEN: usize = 64;
pub const RECORD_LEN: usize = BODY_LEN + SIGNATURE_LEN;
pub const SIGNING_DOMAIN: &[u8] = b"mesh-l3-proof-v1\0";
pub const SIGNING_INPUT_LEN: usize = SIGNING_DOMAIN.len() + BODY_LEN;
pub const MAX_TTL_SECS: u64 = 300;

pub const PROTOCOL_ANY: u8 = 0;
pub const PROTOCOL_ICMP: u8 = 1;
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;
pub const PROTOCOL_ICMPV6: u8 = 58;

const NETWORK_AT: usize = 5;
const INITIATOR_AT: usize = 11;
const TARGET_AT: usize = INITIATOR_AT + ENDPOINT_LEN;
const PROTOCOL_AT: usize = TARGET_AT + ENDPOINT_LEN;
const SOURCE_PORTS_AT: usize = PROTOCOL_AT + 1;
const DESTINATION_PORTS_AT: usize = SOURCE_PORTS_AT + 4;
const AUTHORIZATION_AT: usize = DESTINATION_PORTS_AT + 4;
const GENERATION_AT: usize = AUTHORIZATION_AT + 32;
const POLICY_VERSION_AT: usize = GENERATION_AT + 8;
const NOT_BEFORE_AT: usize = POLICY_VERSION_AT + 8;
const EXPIRES_AT: usize = NOT_BEFORE_AT + 8;
const ISSUER_AT: usize = EXPIRES_AT + 8;
const SIGNATURE_AT: usize = ISSUER_AT + 32;

const _: () = assert!(ENDPOINT_LEN == 130);
const _: () = assert!(BODY_LEN == 376);
const _: () = assert!(RECORD_LEN == 440);
const _: () = assert!(SIGNATURE_AT == BODY_LEN);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum L3Error {
    #[error("L3 记录长度不匹配")]
    Length,
    #[error("L3 记录魔数不匹配")]
    Magic,
    #[error("不支持的 L3 记录版本")]
    Version,
    #[error("未知的 L3 主体类别")]
    SubjectKind,
    #[error("无效的 L3 记录字段：{0}")]
    Invalid(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SubjectKind {
    Member = 1,
    Guest = 2,
}

impl SubjectKind {
    pub fn decode(value: u8) -> Result<Self, L3Error> {
        match value {
            1 => Ok(Self::Member),
            2 => Ok(Self::Guest),
            _ => Err(L3Error::SubjectKind),
        }
    }
}

/// 端口范围；`start == end == 0` 表示不限端口，其余为闭区间。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const ANY: Self = Self { start: 0, end: 0 };

    pub fn validate(self) -> Result<(), L3Error> {
        if (self.start == 0 && self.end == 0) || (self.start != 0 && self.start <= self.end) {
            Ok(())
        } else {
            Err(L3Error::Invalid("port range"))
        }
    }

    pub fn contains(self, port: u16) -> bool {
        self == Self::ANY || (self.start..=self.end).contains(&port)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub kind: SubjectKind,
    pub public: [u8; 32],
    pub id: [u8; 32],
    /// 会话 Noise 静态公钥；由授权证明签发方绑定到主体。
    pub noise: [u8; 32],
    pub address: IpAddr,
    pub generation: u64,
    pub policy_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub network: [u8; 6],
    pub initiator: Endpoint,
    pub target: Endpoint,
    pub protocol: u8,
    pub source_ports: PortRange,
    pub destination_ports: PortRange,
    pub authorization: [u8; 32],
    pub generation: u64,
    pub policy_version: u64,
    pub not_before: u64,
    pub expires: u64,
    pub issuer: [u8; 32],
    pub signature: [u8; 64],
}

fn address_bytes(address: IpAddr) -> [u8; 17] {
    let mut out = [0; 17];
    match address {
        IpAddr::V4(v4) => {
            out[0] = 4;
            out[13..].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out[0] = 6;
            out[1..].copy_from_slice(&v6.octets());
        }
    }
    out
}

fn address_from(bytes: &[u8]) -> Result<IpAddr, L3Error> {
    match bytes[0] {
        4 if bytes[1..13].iter().all(|byte| *byte == 0) => {
            Ok(IpAddr::V4(Ipv4Addr::new(bytes[13], bytes[14], bytes[15], bytes[16])))
        }
        6 => Ok(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&bytes[1..17]).expect("固定地址宽度"),
        ))),
        4 => Err(L3Error::Invalid("IPv4 padding")),
        _ => Err(L3Error::Invalid("address family")),
    }
}

fn put_u64(out: &mut [u8], at: usize, value: u64) {
    out[at..at + 8].copy_from_slice(&value.to_be_bytes());
}

fn get_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().expect("固定字段宽度"))
}

fn put_endpoint(out: &mut [u8], at: usize, endpoint: &Endpoint) {
    out[at] = endpoint.kind as u8;
    out[at + 1..at + 33].copy_from_slice(&endpoint.public);
    out[at + 33..at + 65].copy_from_slice(&endpoint.id);
    out[at + 65..at + 97].copy_from_slice(&endpoint.noise);
    out[at + 97..at + 114].copy_from_slice(&address_bytes(endpoint.address));
    put_u64(out, at + 114, endpoint.generation);
    put_u64(out, at + 122, endpoint.policy_epoch);
}

fn endpoint_at(bytes: &[u8], at: usize) -> Result<Endpoint, L3Error> {
    let kind = SubjectKind::decode(bytes[at])?;
    Ok(Endpoint {
        kind,
        public: bytes[at + 1..at + 33].try_into().expect("固定端点宽度"),
        id: bytes[at + 33..at + 65].try_into().expect("固定端点宽度"),
        noise: bytes[at + 65..at + 97].try_into().expect("固定端点宽度"),
        address: address_from(&bytes[at + 97..at + 114])?,
        generation: get_u64(bytes, at + 114),
        policy_epoch: get_u64(bytes, at + 122),
    })
}

fn put_ports(out: &mut [u8], at: usize, ports: PortRange) {
    out[at..at + 2].copy_from_slice(&ports.start.to_be_bytes());
    out[at + 2..at + 4].copy_from_slice(&ports.end.to_be_bytes());
}

fn ports_at(bytes: &[u8], at: usize) -> PortRange {
    PortRange {
        start: u16::from_be_bytes([bytes[at], bytes[at + 1]]),
        end: u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]),
    }
}

fn ports_valid(protocol: u8, ports: PortRange) -> bool {
    match protocol {
        PROTOCOL_TCP | PROTOCOL_UDP => ports.validate().is_ok(),
        PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_ICMPV6 => ports == PortRange::ANY,
        _ => false,
    }
}

impl Record {
    pub fn validate(&self) -> Result<(), L3Error> {
        if !matches!(
            self.protocol,
            PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMPV6
        ) {
            return Err(L3Error::Invalid("protocol"));
        }
        if !ports_valid(self.protocol, self.source_ports) || !ports_valid(self.protocol, self.destination_ports) {
            return Err(L3Error::Invalid("ports"));
        }
        let ipv4 = self.initiator.address.is_ipv4();
        if ipv4 != self.target.address.is_ipv4() {
            return Err(L3Error::Invalid("address family"));
        }
        if !matches!(
            (self.protocol, ipv4),
            (PROTOCOL_ICMP, true) | (PROTOCOL_ICMPV6, false) | (PROTOCOL_ANY | PROTOCOL_TCP | PROTOCOL_UDP, _)
        ) {
            return Err(L3Error::Invalid("protocol address family"));
        }
        Ok(())
    }

    pub fn encode_body(&self, out: &mut [u8; BODY_LEN]) -> Result<(), L3Error> {
        self.validate()?;
        out[..4].copy_from_slice(&MAGIC);
        out[4] = VERSION;
        out[NETWORK_AT..NETWORK_AT + 6].copy_from_slice(&self.network);
        put_endpoint(out, INITIATOR_AT, &self.initiator);
        put_endpoint(out, TARGET_AT, &self.target);
        out[PROTOCOL_AT] = self.protocol;
        put_ports(out, SOURCE_PORTS_AT, self.source_ports);
        put_ports(out, DESTINATION_PORTS_AT, self.destination_ports);
        out[AUTHORIZATION_AT..GENERATION_AT].copy_from_slice(&self.authorization);
        put_u64(out, GENERATION_AT, self.generation);
        put_u64(out, POLICY_VERSION_AT, self.policy_version);
        put_u64(out, NOT_BEFORE_AT, self.not_before);
        put_u64(out, EXPIRES_AT, self.expires);
        out[ISSUER_AT..SIGNATURE_AT].copy_from_slice(&self.issuer);
        Ok(())
    }

    pub fn encode_into(&self, out: &mut [u8; RECORD_LEN]) -> Result<(), L3Error> {
        let (body, signature) = out.split_at_mut(BODY_LEN);
        let body: &mut [u8; BODY_LEN] = body.try_into().expect("固定正文长度");
        self.encode_body(body)?;
        signature.copy_from_slice(&self.signature);
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; RECORD_LEN], L3Error> {
        let mut out = [0; RECORD_LEN];
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// 签名输入；固定数组避免为每个证明再分配多个缓冲区。
    pub fn signing_input(&self) -> Result<[u8; SIGNING_INPUT_LEN], L3Error> {
        let mut out = [0; SIGNING_INPUT_LEN];
        let (domain, body) = out.split_at_mut(SIGNING_DOMAIN.len());
        domain.copy_from_slice(SIGNING_DOMAIN);
        let body: &mut [u8; BODY_LEN] = body.try_into().expect("固定签名输入长度");
        self.encode_body(body)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() != RECORD_LEN {
            return Err(L3Error::Length);
        }
        if bytes[..4] != MAGIC {
            return Err(L3Error::Magic);
        }
        if bytes[4] != VERSION {
            return Err(L3Error::Version);
        }
        let record = Self {
            network: bytes[NETWORK_AT..NETWORK_AT + 6].try_into().expect("固定网络宽度"),
            initiator: endpoint_at(bytes, INITIATOR_AT)?,
            target: endpoint_at(bytes, TARGET_AT)?,
            protocol: bytes[PROTOCOL_AT],
            source_ports: ports_at(bytes, SOURCE_PORTS_AT),
            destination_ports: ports_at(bytes, DESTINATION_PORTS_AT),
            authorization: bytes[AUTHORIZATION_AT..GENERATION_AT].try_into().expect("固定授权宽度"),
            generation: get_u64(bytes, GENERATION_AT),
            policy_version: get_u64(bytes, POLICY_VERSION_AT),
            not_before: get_u64(bytes, NOT_BEFORE_AT),
            expires: get_u64(bytes, EXPIRES_AT),
            issuer: bytes[ISSUER_AT..SIGNATURE_AT].try_into().expect("固定签发方宽度"),
            signature: bytes[SIGNATURE_AT..].try_into().expect("固定签名宽度"),
        };
        record.validate()?;
        Ok(record)
    }
}

pub const QUERY_MAGIC: [u8; 4] = *b"L3Q1";
pub const REPLY_MAGIC: [u8; 4] = *b"L3R1";
pub const SELECTOR_IP: u8 = 1;
pub const SELECTOR_NAME: u8 = 2;
pub const MAX_NAME_LEN: usize = 253;
pub const MAX_QUERY_TTL_SECS: u64 = 5;
pub const QUERY_SIGNING_DOMAIN: &[u8] = b"mesh-l3-query-v1\0";
pub const REPLY_SIGNING_DOMAIN: &[u8] = b"mesh-l3-reply-v1\0";
pub const STATUS_UNAVAILABLE: u8 = 0;
pub const STATUS_OK: u8 = 1;
const QUERY_FIXED: usize = 4 + 1 + 6 + 16 + 32 + 32 + 17 + 1 + 1 + 17 + 1 + 2 + 2 + 8 + 8 + 16 + 2;
const REPLY_FIXED: usize = 4 + 1 + 6 + 16 + 1 + 1 + 19 + 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetSelector {
    Ip(IpAddr),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub network: [u8; 6],
    pub request: [u8; 16],
    pub guest_public: [u8; 32],
    pub guest_noise: [u8; 32],
    pub guest_address: IpAddr,
    pub selector: TargetSelector,
    pub family: u8,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub issued_at: u64,
    pub expires: u64,
    pub cookie: [u8; 16],
    pub signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyStatus {
    Unavailable,
    Ok,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub network: [u8; 6],
    pub request: [u8; 16],
    pub status: ReplyStatus,
    pub candidate: Option<std::net::SocketAddr>,
    pub proof: Option<[u8; RECORD_LEN]>,
    pub issuer: [u8; 32],
    pub signature: [u8; 64],
}

fn port_pair_valid(protocol: u8, source: u16, destination: u16) -> bool {
    match protocol {
        PROTOCOL_TCP | PROTOCOL_UDP => (source == 0) == (destination == 0),
        PROTOCOL_ANY | PROTOCOL_ICMP | PROTOCOL_ICMPV6 => source == 0 && destination == 0,
        _ => false,
    }
}

pub fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn socket_bytes(address: std::net::SocketAddr) -> [u8; 19] {
    let mut out = [0; 19];
    out[0..17].copy_from_slice(&address_bytes(address.ip()));
    out[17..19].copy_from_slice(&address.port().to_be_bytes());
    out
}

fn socket_from(bytes: &[u8]) -> Result<std::net::SocketAddr, L3Error> {
    let ip = address_from(&bytes[..17])?;
    let port = u16::from_be_bytes([bytes[17], bytes[18]]);
    if port == 0 {
        return Err(L3Error::Invalid("candidate port"));
    }
    Ok(std::net::SocketAddr::new(ip, port))
}

impl Query {
    fn validate_fields(&self) -> Result<(), L3Error> {
        if self.network == [0; 6]
            || self.request == [0; 16]
            || self.guest_public == [0; 32]
            || self.guest_noise == [0; 32]
        {
            return Err(L3Error::Invalid("query identity"));
        }
        if self.family != 4 && self.family != 6 {
            return Err(L3Error::Invalid("family"));
        }
        if self.guest_address.is_ipv4() != (self.family == 4) {
            return Err(L3Error::Invalid("guest address family"));
        }
        if !port_pair_valid(self.protocol, self.source_port, self.destination_port) {
            return Err(L3Error::Invalid("ports"));
        }
        if self.issued_at == 0 || self.expires <= self.issued_at || self.expires - self.issued_at > MAX_QUERY_TTL_SECS {
            return Err(L3Error::Invalid("query validity"));
        }
        match &self.selector {
            TargetSelector::Ip(address) => {
                if address.is_ipv4() != (self.family == 4) || address.is_unspecified() {
                    return Err(L3Error::Invalid("target address"));
                }
            }
            TargetSelector::Name(name) => {
                if !valid_name(name) {
                    return Err(L3Error::Invalid("target name"));
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), L3Error> {
        self.validate_fields()?;
        if self.signature == [0; 64] {
            return Err(L3Error::Invalid("query signature"));
        }
        Ok(())
    }

    fn body(&self) -> Result<Vec<u8>, L3Error> {
        self.validate_fields()?;
        let (selector, target_address, name) = match &self.selector {
            TargetSelector::Ip(address) => (SELECTOR_IP, *address, &[][..]),
            TargetSelector::Name(name) => (SELECTOR_NAME, IpAddr::V4(Ipv4Addr::UNSPECIFIED), name.as_bytes()),
        };
        let length = u16::try_from(name.len()).map_err(|_| L3Error::Invalid("target name"))?;
        let mut out = Vec::with_capacity(QUERY_FIXED + name.len());
        out.extend_from_slice(&QUERY_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.request);
        out.extend_from_slice(&self.guest_public);
        out.extend_from_slice(&self.guest_noise);
        out.extend_from_slice(&address_bytes(self.guest_address));
        out.push(selector);
        out.push(self.family);
        out.extend_from_slice(&address_bytes(target_address));
        out.push(self.protocol);
        out.extend_from_slice(&self.source_port.to_be_bytes());
        out.extend_from_slice(&self.destination_port.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.cookie);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(name);
        Ok(out)
    }

    pub fn signing_input(&self) -> Result<Vec<u8>, L3Error> {
        let mut out = Vec::with_capacity(QUERY_SIGNING_DOMAIN.len() + QUERY_FIXED + MAX_NAME_LEN);
        out.extend_from_slice(QUERY_SIGNING_DOMAIN);
        out.extend_from_slice(&self.body()?);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, L3Error> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() < QUERY_FIXED + SIGNATURE_LEN {
            return Err(L3Error::Length);
        }
        if bytes[..4] != QUERY_MAGIC {
            return Err(L3Error::Magic);
        }
        if bytes[4] != VERSION {
            return Err(L3Error::Version);
        }
        let body = &bytes[..bytes.len() - SIGNATURE_LEN];
        let signature: [u8; SIGNATURE_LEN] = bytes[bytes.len() - SIGNATURE_LEN..].try_into().expect("固定签名宽度");
        let network = body[5..11].try_into().expect("固定网络宽度");
        let request = body[11..27].try_into().expect("固定请求宽度");
        let guest_public = body[27..59].try_into().expect("固定公钥宽度");
        let guest_noise = body[59..91].try_into().expect("固定噪声宽度");
        let guest_address = address_from(&body[91..108])?;
        let selector = body[108];
        let family = body[109];
        let target_address = address_from(&body[110..127])?;
        let protocol = body[127];
        let source_port = u16::from_be_bytes([body[128], body[129]]);
        let destination_port = u16::from_be_bytes([body[130], body[131]]);
        let issued_at = u64::from_be_bytes(body[132..140].try_into().expect("固定时间宽度"));
        let expires = u64::from_be_bytes(body[140..148].try_into().expect("固定时间宽度"));
        let cookie = body[148..164].try_into().expect("固定 cookie 宽度");
        let length = usize::from(u16::from_be_bytes([body[164], body[165]]));
        if body.len() != QUERY_FIXED + length {
            return Err(L3Error::Length);
        }
        let selector = match selector {
            SELECTOR_IP if length == 0 => TargetSelector::Ip(target_address),
            SELECTOR_NAME
                if length > 0 && length <= MAX_NAME_LEN && target_address == IpAddr::V4(Ipv4Addr::UNSPECIFIED) =>
            {
                let name = std::str::from_utf8(&body[QUERY_FIXED..])
                    .map_err(|_| L3Error::Invalid("target name"))?
                    .to_owned();
                TargetSelector::Name(name)
            }
            SELECTOR_IP => return Err(L3Error::Invalid("target address")),
            SELECTOR_NAME => return Err(L3Error::Invalid("target name")),
            _ => return Err(L3Error::Invalid("selector")),
        };
        let query = Self {
            network,
            request,
            guest_public,
            guest_noise,
            guest_address,
            selector,
            family,
            protocol,
            source_port,
            destination_port,
            issued_at,
            expires,
            cookie,
            signature,
        };
        query.validate()?;
        Ok(query)
    }
}

impl Reply {
    pub fn unavailable(network: [u8; 6], request: [u8; 16]) -> Self {
        Self {
            network,
            request,
            status: ReplyStatus::Unavailable,
            candidate: None,
            proof: None,
            issuer: [0; 32],
            signature: [0; 64],
        }
    }

    fn validate_fields(&self) -> Result<(), L3Error> {
        if self.network == [0; 6] || self.request == [0; 16] {
            return Err(L3Error::Invalid("reply identity"));
        }
        if self.issuer == [0; 32] {
            return Err(L3Error::Invalid("reply issuer"));
        }
        match (self.status, self.candidate, self.proof) {
            (ReplyStatus::Unavailable, None, None) => Ok(()),
            (ReplyStatus::Unavailable, _, _) => Err(L3Error::Invalid("unavailable reply fields")),
            (ReplyStatus::Ok, Some(_), Some(proof)) => Record::decode(&proof).map(|_| ()),
            (ReplyStatus::Ok, _, _) => Err(L3Error::Invalid("ok reply fields")),
        }
    }

    pub fn validate(&self) -> Result<(), L3Error> {
        self.validate_fields()?;
        if self.signature == [0; 64] {
            return Err(L3Error::Invalid("reply signature"));
        }
        Ok(())
    }

    fn body(&self) -> Result<Vec<u8>, L3Error> {
        self.validate_fields()?;
        let mut out = Vec::with_capacity(REPLY_FIXED + self.proof.map_or(0, |_| RECORD_LEN) + 32);
        out.extend_from_slice(&REPLY_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.request);
        out.push(if self.status == ReplyStatus::Ok {
            STATUS_OK
        } else {
            STATUS_UNAVAILABLE
        });
        out.push(u8::from(self.candidate.is_some()));
        let candidate = self.candidate.map(socket_bytes).unwrap_or([0; 19]);
        out.extend_from_slice(&candidate);
        let proof_len = u16::try_from(self.proof.map_or(0, |_| RECORD_LEN)).map_err(|_| L3Error::Invalid("proof"))?;
        out.extend_from_slice(&proof_len.to_be_bytes());
        if let Some(proof) = &self.proof {
            out.extend_from_slice(proof);
        }
        out.extend_from_slice(&self.issuer);
        Ok(out)
    }

    pub fn signing_input(&self) -> Result<Vec<u8>, L3Error> {
        let body = self.body()?;
        let mut out = Vec::with_capacity(REPLY_SIGNING_DOMAIN.len() + body.len());
        out.extend_from_slice(REPLY_SIGNING_DOMAIN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, L3Error> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() < REPLY_FIXED + 32 + SIGNATURE_LEN {
            return Err(L3Error::Length);
        }
        if bytes[..4] != REPLY_MAGIC {
            return Err(L3Error::Magic);
        }
        if bytes[4] != VERSION {
            return Err(L3Error::Version);
        }
        let network = bytes[5..11].try_into().expect("固定网络宽度");
        let request = bytes[11..27].try_into().expect("固定请求宽度");
        let status = match bytes[27] {
            STATUS_UNAVAILABLE => ReplyStatus::Unavailable,
            STATUS_OK => ReplyStatus::Ok,
            _ => return Err(L3Error::Invalid("reply status")),
        };
        let candidate = match bytes[28] {
            0 => None,
            1 => Some(socket_from(&bytes[29..48])?),
            _ => return Err(L3Error::Invalid("candidate")),
        };
        let proof_len = usize::from(u16::from_be_bytes([bytes[48], bytes[49]]));
        let expected = REPLY_FIXED
            .checked_add(proof_len)
            .and_then(|length| length.checked_add(32 + SIGNATURE_LEN))
            .ok_or(L3Error::Length)?;
        if bytes.len() != expected {
            return Err(L3Error::Length);
        }
        let proof = match proof_len {
            0 => None,
            RECORD_LEN => Some(
                bytes[REPLY_FIXED..REPLY_FIXED + RECORD_LEN]
                    .try_into()
                    .expect("固定证明宽度"),
            ),
            _ => return Err(L3Error::Invalid("proof length")),
        };
        let issuer_at = REPLY_FIXED + proof_len;
        let issuer = bytes[issuer_at..issuer_at + 32].try_into().expect("固定签发方宽度");
        let signature = bytes[issuer_at + 32..].try_into().expect("固定签名宽度");
        let reply = Self {
            network,
            request,
            status,
            candidate,
            proof,
            issuer,
            signature,
        };
        reply.validate()?;
        Ok(reply)
    }
}

pub const REGISTER_MAGIC: [u8; 4] = *b"L3N1";
pub const REGISTER_SIGNING_DOMAIN: &[u8] = b"mesh-l3-register-v1\0";
pub const OFFER_MAGIC: [u8; 4] = *b"L3O1";
const REGISTER_FIXED: usize = 4 + 1 + 6 + 16 + 32 + 32 + 17 + 8 + 8 + 16;
const OFFER_LEN: usize = 4 + 1 + 6 + RECORD_LEN;

/// Guest 向可信 Member 注册自己可供主动来访的物理监听端点（不授予业务权限）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Register {
    pub network: [u8; 6],
    pub request: [u8; 16],
    pub guest_public: [u8; 32],
    pub guest_noise: [u8; 32],
    pub guest_address: IpAddr,
    pub issued_at: u64,
    pub expires: u64,
    pub cookie: [u8; 16],
    pub signature: [u8; 64],
}

impl Register {
    fn validate_fields(&self) -> Result<(), L3Error> {
        if self.network == [0; 6]
            || self.request == [0; 16]
            || self.guest_public == [0; 32]
            || self.guest_noise == [0; 32]
            || self.guest_address.is_unspecified()
        {
            return Err(L3Error::Invalid("register identity"));
        }
        if self.issued_at == 0 || self.expires <= self.issued_at || self.expires - self.issued_at > MAX_QUERY_TTL_SECS {
            return Err(L3Error::Invalid("register validity"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), L3Error> {
        self.validate_fields()?;
        if self.signature == [0; 64] {
            return Err(L3Error::Invalid("register signature"));
        }
        Ok(())
    }

    fn body(&self) -> Result<Vec<u8>, L3Error> {
        self.validate_fields()?;
        let mut out = Vec::with_capacity(REGISTER_FIXED);
        out.extend_from_slice(&REGISTER_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.request);
        out.extend_from_slice(&self.guest_public);
        out.extend_from_slice(&self.guest_noise);
        out.extend_from_slice(&address_bytes(self.guest_address));
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.cookie);
        Ok(out)
    }

    pub fn signing_input(&self) -> Result<Vec<u8>, L3Error> {
        let body = self.body()?;
        let mut out = Vec::with_capacity(REGISTER_SIGNING_DOMAIN.len() + body.len());
        out.extend_from_slice(REGISTER_SIGNING_DOMAIN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, L3Error> {
        let mut out = self.body()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() != REGISTER_FIXED + SIGNATURE_LEN {
            return Err(L3Error::Length);
        }
        if bytes[..4] != REGISTER_MAGIC {
            return Err(L3Error::Magic);
        }
        if bytes[4] != VERSION {
            return Err(L3Error::Version);
        }
        let network = bytes[5..11].try_into().expect("固定网络宽度");
        let request = bytes[11..27].try_into().expect("固定请求宽度");
        let guest_public = bytes[27..59].try_into().expect("固定公钥宽度");
        let guest_noise = bytes[59..91].try_into().expect("固定噪声宽度");
        let guest_address = address_from(&bytes[91..108])?;
        let issued_at = u64::from_be_bytes(bytes[108..116].try_into().expect("固定时间宽度"));
        let expires = u64::from_be_bytes(bytes[116..124].try_into().expect("固定时间宽度"));
        let cookie = bytes[124..140].try_into().expect("固定 cookie 宽度");
        let signature = bytes[140..].try_into().expect("固定签名宽度");
        let register = Self {
            network,
            request,
            guest_public,
            guest_noise,
            guest_address,
            issued_at,
            expires,
            cookie,
            signature,
        };
        register.validate()?;
        Ok(register)
    }
}

/// Member 主动发起时投递的单条最小授权证明；Guest 验证后只建立该外来流的回程。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub network: [u8; 6],
    pub proof: [u8; RECORD_LEN],
}

impl Offer {
    pub fn validate(&self) -> Result<(), L3Error> {
        if self.network == [0; 6] {
            return Err(L3Error::Invalid("offer network"));
        }
        Record::decode(&self.proof).map(|_| ())
    }

    pub fn encode(&self) -> Result<[u8; OFFER_LEN], L3Error> {
        self.validate()?;
        let mut out = [0; OFFER_LEN];
        out[..4].copy_from_slice(&OFFER_MAGIC);
        out[4] = VERSION;
        out[5..11].copy_from_slice(&self.network);
        out[11..].copy_from_slice(&self.proof);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, L3Error> {
        if bytes.len() != OFFER_LEN {
            return Err(L3Error::Length);
        }
        if bytes[..4] != OFFER_MAGIC {
            return Err(L3Error::Magic);
        }
        if bytes[4] != VERSION {
            return Err(L3Error::Version);
        }
        let offer = Self {
            network: bytes[5..11].try_into().expect("固定网络宽度"),
            proof: bytes[11..].try_into().expect("固定证明宽度"),
        };
        offer.validate()?;
        Ok(offer)
    }
}
