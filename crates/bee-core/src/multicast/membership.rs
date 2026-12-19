//! IGMPv3 / MLDv2 本地成员报告解析与有界成员状态表。
//!
//! 本模块只消费本机 TUN 读出的成员报告，不转发原始 IGMP/MLD，也不授予远端发布、
//! 订阅或转发权限。解析器按报文结构、校验和、选项/扩展、地址族、来源列表和作用域
//! 做严格校验；成员表按 RFC 9776/9777 的当前状态、模式变化和来源增量更新状态。
use crate::packet::AddressFamily;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 控制报文最大长度；超过即拒绝，避免用超大记录列表占用解析资源。
pub const MAX_CONTROL_BYTES: usize = 4096;
/// 单条报告最大记录数。
pub const MAX_GROUP_RECORDS: usize = 64;
/// 单条记录最大来源数。
pub const MAX_RECORD_SOURCES: usize = 64;
/// 单条记录最大辅助数据字数（32 位字）。
pub const MAX_AUX_WORDS: usize = 64;
/// 默认表内最大活跃/显式组数。
pub const DEFAULT_MAX_GROUPS: usize = 256;
/// 默认每组最大来源数。
pub const DEFAULT_MAX_SOURCES_PER_GROUP: usize = 64;
/// 默认表内总来源数上限。
pub const DEFAULT_MAX_TOTAL_SOURCES: usize = 1024;
const MAX_IPV6_EXT_BYTES: usize = 256;
const IGMP_REPORT_V3: u8 = 0x22;
const IGMPV3_ALL_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);
const MLD2_ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);
const ICMPV6_MLD2_REPORT: u8 = 143;
const IPV6_HOP_BY_HOP: u8 = 0;
const IPV6_ICMPV6: u8 = 58;
const IPV4_ROUTER_ALERT: u8 = 148;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipError {
    PacketTooLarge { length: usize, limit: usize },
    UnsupportedIpVersion { version: u8 },
    Truncated,
    LengthMismatch { declared: usize, actual: usize },
    Fragmented,
    BadIpv4Header,
    BadIpv4Checksum,
    UnsupportedIpv4Option { kind: u8 },
    MalformedIpv4Option,
    MissingRouterAlert,
    UnsupportedIpv6Header,
    UnsupportedIpv6Extension,
    MalformedIpv6Option { kind: u8 },
    BadIpv6Source,
    WrongDestination,
    WrongTtl { actual: u8 },
    WrongHopLimit { actual: u8 },
    SourceNotLocal,
    InvalidControlSource,
    UnsupportedMessage { family: AddressFamily, kind: u8 },
    BadReserved,
    BadChecksum,
    BadRecordType { kind: u8 },
    MalformedRecord,
    TooManyRecords { count: usize, limit: usize },
    TooManyRecordSources { count: usize, limit: usize },
    SourceNotUnicast,
    DuplicateSource,
    GroupNotMulticast,
    GroupFamilyMismatch,
    SourceFamilyMismatch,
    ScopeNotAllowed,
    GroupLimitReached { limit: usize },
    SourceLimitReached { limit: usize },
    TotalSourceLimitReached { limit: usize },
}

impl MembershipError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PacketTooLarge { .. } => "MEMBERSHIP_PACKET_TOO_LARGE",
            Self::UnsupportedIpVersion { .. } => "MEMBERSHIP_UNSUPPORTED_IP_VERSION",
            Self::Truncated => "MEMBERSHIP_TRUNCATED",
            Self::LengthMismatch { .. } => "MEMBERSHIP_LENGTH_MISMATCH",
            Self::Fragmented => "MEMBERSHIP_FRAGMENTED",
            Self::BadIpv4Header => "MEMBERSHIP_BAD_IPV4_HEADER",
            Self::BadIpv4Checksum => "MEMBERSHIP_BAD_IPV4_CHECKSUM",
            Self::UnsupportedIpv4Option { .. } => "MEMBERSHIP_UNSUPPORTED_IPV4_OPTION",
            Self::MalformedIpv4Option => "MEMBERSHIP_MALFORMED_IPV4_OPTION",
            Self::MissingRouterAlert => "MEMBERSHIP_MISSING_ROUTER_ALERT",
            Self::UnsupportedIpv6Header => "MEMBERSHIP_UNSUPPORTED_IPV6_HEADER",
            Self::UnsupportedIpv6Extension => "MEMBERSHIP_UNSUPPORTED_IPV6_EXTENSION",
            Self::MalformedIpv6Option { .. } => "MEMBERSHIP_MALFORMED_IPV6_OPTION",
            Self::BadIpv6Source => "MEMBERSHIP_BAD_IPV6_SOURCE",
            Self::WrongDestination => "MEMBERSHIP_WRONG_DESTINATION",
            Self::WrongTtl { .. } => "MEMBERSHIP_WRONG_TTL",
            Self::WrongHopLimit { .. } => "MEMBERSHIP_WRONG_HOP_LIMIT",
            Self::SourceNotLocal => "MEMBERSHIP_SOURCE_NOT_LOCAL",
            Self::InvalidControlSource => "MEMBERSHIP_INVALID_CONTROL_SOURCE",
            Self::UnsupportedMessage { .. } => "MEMBERSHIP_UNSUPPORTED_MESSAGE",
            Self::BadReserved => "MEMBERSHIP_BAD_RESERVED",
            Self::BadChecksum => "MEMBERSHIP_BAD_CHECKSUM",
            Self::BadRecordType { .. } => "MEMBERSHIP_BAD_RECORD_TYPE",
            Self::MalformedRecord => "MEMBERSHIP_MALFORMED_RECORD",
            Self::TooManyRecords { .. } => "MEMBERSHIP_TOO_MANY_RECORDS",
            Self::TooManyRecordSources { .. } => "MEMBERSHIP_TOO_MANY_RECORD_SOURCES",
            Self::SourceNotUnicast => "MEMBERSHIP_SOURCE_NOT_UNICAST",
            Self::DuplicateSource => "MEMBERSHIP_DUPLICATE_SOURCE",
            Self::GroupNotMulticast => "MEMBERSHIP_GROUP_NOT_MULTICAST",
            Self::GroupFamilyMismatch => "MEMBERSHIP_GROUP_FAMILY_MISMATCH",
            Self::SourceFamilyMismatch => "MEMBERSHIP_SOURCE_FAMILY_MISMATCH",
            Self::ScopeNotAllowed => "MEMBERSHIP_SCOPE_NOT_ALLOWED",
            Self::GroupLimitReached { .. } => "MEMBERSHIP_GROUP_LIMIT_REACHED",
            Self::SourceLimitReached { .. } => "MEMBERSHIP_SOURCE_LIMIT_REACHED",
            Self::TotalSourceLimitReached { .. } => "MEMBERSHIP_TOTAL_SOURCE_LIMIT_REACHED",
        }
    }
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::PacketTooLarge { length, limit } => write!(f, ": {length} > {limit}"),
            Self::UnsupportedIpVersion { version } => write!(f, ": version {version}"),
            Self::LengthMismatch { declared, actual } => write!(f, ": {declared} != {actual}"),
            Self::UnsupportedIpv4Option { kind } => write!(f, ": option {kind}"),
            Self::BadIpv6Source => Ok(()),
            Self::WrongDestination => Ok(()),
            Self::WrongTtl { actual } => write!(f, ": ttl {actual}"),
            Self::WrongHopLimit { actual } => write!(f, ": hop limit {actual}"),
            Self::UnsupportedMessage { kind, .. } => write!(f, ": type {kind}"),
            Self::BadRecordType { kind } => write!(f, ": type {kind}"),
            Self::TooManyRecords { count, limit } => write!(f, ": {count} > {limit}"),
            Self::TooManyRecordSources { count, limit } => write!(f, ": {count} > {limit}"),
            Self::GroupLimitReached { limit } | Self::SourceLimitReached { limit } => {
                write!(f, ": {limit}")
            }
            Self::TotalSourceLimitReached { limit } => write!(f, ": {limit}"),
            Self::MalformedIpv6Option { kind } => write!(f, ": option {kind}"),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for MembershipError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipContext<'a> {
    /// 本接口当前拥有的单播地址；IGMP 报告源地址必须属于其中之一。
    pub local_addresses: &'a [IpAddr],
}

/// 过滤状态：INCLUDE 只接受集合中的来源；EXCLUDE 接受集合外来源；空 EXCLUDE 接受
/// 符合其他规则的所有来源；空 INCLUDE 语义上等价于不接受（表中规范化为 None）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FilterState {
    #[default]
    None,
    Include(BTreeSet<IpAddr>),
    Exclude(BTreeSet<IpAddr>),
}

impl FilterState {
    pub fn accepts(&self, source: IpAddr) -> bool {
        match self {
            Self::None => false,
            Self::Include(sources) => sources.contains(&source),
            Self::Exclude(sources) => !sources.contains(&source),
        }
    }

    /// 是否存在有效接收意愿；空 INCLUDE 没有接收意愿，空 EXCLUDE 接受所有允许来源。
    pub fn subscribed(&self) -> bool {
        match self {
            Self::None => false,
            Self::Include(sources) => !sources.is_empty(),
            Self::Exclude(_) => true,
        }
    }

    pub(crate) fn source_count(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Include(sources) | Self::Exclude(sources) => sources.len(),
        }
    }

    fn normalize(self) -> Self {
        match self {
            Self::Include(sources) if sources.is_empty() => Self::None,
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MembershipRecordType {
    CurrentInclude,
    CurrentExclude,
    ChangeToInclude,
    ChangeToExclude,
    AllowNew,
    BlockOld,
}

impl MembershipRecordType {
    fn from_code(code: u8) -> Result<Self, MembershipError> {
        match code {
            1 => Ok(Self::CurrentInclude),
            2 => Ok(Self::CurrentExclude),
            3 => Ok(Self::ChangeToInclude),
            4 => Ok(Self::ChangeToExclude),
            5 => Ok(Self::AllowNew),
            6 => Ok(Self::BlockOld),
            other => Err(MembershipError::BadRecordType { kind: other }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipRecord {
    pub kind: MembershipRecordType,
    pub group: IpAddr,
    pub sources: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipReport {
    pub family: AddressFamily,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub records: Vec<MembershipRecord>,
}

/// 业务组播不应把链路本地/接口本地控制组写入业务成员表。
pub fn is_business_multicast_group(group: IpAddr) -> bool {
    match group {
        IpAddr::V4(group) => {
            let octets = group.octets();
            group.is_multicast() && !(octets[0] == 224 && octets[1] == 0 && octets[2] == 0)
        }
        IpAddr::V6(group) => {
            if !group.is_multicast() {
                return false;
            }
            let scope = group.segments()[0] & 0x000f;
            scope > 2
        }
    }
}

fn is_unicast_source(source: IpAddr) -> bool {
    match source {
        IpAddr::V4(source) => {
            !source.is_unspecified() && !source.is_multicast() && !source.is_broadcast()
        }
        IpAddr::V6(source) => !source.is_unspecified() && !source.is_multicast(),
    }
}

fn fold_sum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn add_sum(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    fold_sum(sum) as u32
}

fn checksum_valid(bytes: &[u8]) -> bool {
    fold_sum(add_sum(0, bytes)) == 0xffff
}

fn ipv6_checksum_valid(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    payload: &[u8],
    next_header: u8,
) -> bool {
    let length = match u32::try_from(payload.len()) {
        Ok(length) => length,
        Err(_) => return false,
    };
    let mut sum = 0u32;
    sum = add_sum(sum, &source.octets());
    sum = add_sum(sum, &destination.octets());
    sum = add_sum(sum, &length.to_be_bytes());
    sum = add_sum(sum, &[0, 0, 0, next_header]);
    sum = add_sum(sum, payload);
    fold_sum(sum) == 0xffff
}

fn parse_ipv4_options(options: &[u8]) -> Result<bool, MembershipError> {
    let mut index = 0usize;
    let mut router_alert = false;
    while index < options.len() {
        let kind = options[index];
        match kind {
            0 => {
                if options[index + 1..].iter().any(|byte| *byte != 0) {
                    return Err(MembershipError::MalformedIpv4Option);
                }
                break;
            }
            1 => index += 1,
            IPV4_ROUTER_ALERT => {
                let length = *options
                    .get(index + 1)
                    .ok_or(MembershipError::MalformedIpv4Option)?;
                if length != 4 {
                    return Err(MembershipError::MalformedIpv4Option);
                }
                let value = options
                    .get(index + 2..index + 4)
                    .ok_or(MembershipError::MalformedIpv4Option)?;
                if value != [0, 0] || router_alert {
                    return Err(MembershipError::MalformedIpv4Option);
                }
                router_alert = true;
                index += 4;
            }
            other => return Err(MembershipError::UnsupportedIpv4Option { kind: other }),
        }
    }
    Ok(router_alert)
}

fn parse_ipv4(
    packet: &[u8],
    context: &MembershipContext<'_>,
) -> Result<MembershipReport, MembershipError> {
    if packet.len() < 20 {
        return Err(MembershipError::Truncated);
    }
    if packet[0] >> 4 != 4 {
        return Err(MembershipError::BadIpv4Header);
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return Err(MembershipError::BadIpv4Header);
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() {
        return Err(MembershipError::LengthMismatch {
            declared: total_len,
            actual: packet.len(),
        });
    }
    if !checksum_valid(&packet[..header_len]) {
        return Err(MembershipError::BadIpv4Checksum);
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return Err(MembershipError::Fragmented);
    }
    let ttl = packet[8];
    if ttl != 1 {
        return Err(MembershipError::WrongTtl { actual: ttl });
    }
    if packet[9] != crate::multicast::IPPROTO_IGMP {
        return Err(MembershipError::UnsupportedMessage {
            family: AddressFamily::V4,
            kind: packet[9],
        });
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    if !is_unicast_source(IpAddr::V4(source)) {
        return Err(MembershipError::InvalidControlSource);
    }
    if !context.local_addresses.contains(&IpAddr::V4(source)) {
        return Err(MembershipError::SourceNotLocal);
    }
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if destination != IGMPV3_ALL_ROUTERS {
        return Err(MembershipError::WrongDestination);
    }
    let router_alert = parse_ipv4_options(&packet[20..header_len])?;
    if !router_alert {
        return Err(MembershipError::MissingRouterAlert);
    }
    let payload = &packet[header_len..];
    parse_igmp_v3(payload, source.into(), destination.into())
}

fn parse_igmp_v3(
    payload: &[u8],
    source: IpAddr,
    destination: IpAddr,
) -> Result<MembershipReport, MembershipError> {
    if payload.len() < 8 {
        return Err(MembershipError::Truncated);
    }
    if payload[0] != IGMP_REPORT_V3 {
        return Err(MembershipError::UnsupportedMessage {
            family: AddressFamily::V4,
            kind: payload[0],
        });
    }
    if payload[1] != 0 {
        return Err(MembershipError::BadReserved);
    }
    if !checksum_valid(payload) {
        return Err(MembershipError::BadChecksum);
    }
    if payload[4..6] != [0, 0] {
        return Err(MembershipError::BadReserved);
    }
    let count = usize::from(u16::from_be_bytes([payload[6], payload[7]]));
    if count > MAX_GROUP_RECORDS {
        return Err(MembershipError::TooManyRecords {
            count,
            limit: MAX_GROUP_RECORDS,
        });
    }
    let records = parse_records(&payload[8..], count, AddressFamily::V4)?;
    Ok(MembershipReport {
        family: AddressFamily::V4,
        source,
        destination,
        records,
    })
}

fn parse_ipv6(
    packet: &[u8],
    _context: &MembershipContext<'_>,
) -> Result<MembershipReport, MembershipError> {
    if packet.len() < 40 {
        return Err(MembershipError::Truncated);
    }
    if packet[0] >> 4 != 6 {
        return Err(MembershipError::UnsupportedIpv6Header);
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len != packet.len() - 40 {
        return Err(MembershipError::LengthMismatch {
            declared: payload_len + 40,
            actual: packet.len(),
        });
    }
    if packet[6] != IPV6_HOP_BY_HOP {
        return Err(MembershipError::UnsupportedIpv6Extension);
    }
    let hop_limit = packet[7];
    if hop_limit != 1 {
        return Err(MembershipError::WrongHopLimit { actual: hop_limit });
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).expect("width checked"));
    if !is_unicast_source(IpAddr::V6(source)) || (source.segments()[0] & 0xffc0) != 0xfe80 {
        return Err(MembershipError::BadIpv6Source);
    }
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).expect("width checked"));
    if destination != MLD2_ALL_ROUTERS {
        return Err(MembershipError::WrongDestination);
    }
    let extension_len = (usize::from(packet[41]) + 1) * 8;
    if !(8..=MAX_IPV6_EXT_BYTES).contains(&extension_len) {
        return Err(MembershipError::UnsupportedIpv6Extension);
    }
    let extension_end = 40usize
        .checked_add(extension_len)
        .ok_or(MembershipError::Truncated)?;
    if extension_end > packet.len() {
        return Err(MembershipError::Truncated);
    }
    let extension = &packet[40..extension_end];
    if extension[0] != IPV6_ICMPV6 {
        return Err(MembershipError::UnsupportedIpv6Extension);
    }
    let mut router_alert = false;
    let mut index = 2usize;
    while index < extension.len() {
        let kind = extension[index];
        match kind {
            0 => index += 1,
            1 => {
                let length = *extension
                    .get(index + 1)
                    .ok_or(MembershipError::MalformedIpv6Option { kind })?;
                let end = index
                    .checked_add(2)
                    .and_then(|start| start.checked_add(usize::from(length)))
                    .ok_or(MembershipError::MalformedIpv6Option { kind })?;
                if end > extension.len() {
                    return Err(MembershipError::MalformedIpv6Option { kind });
                }
                index = end;
            }
            5 => {
                if extension.get(index + 1) != Some(&2) {
                    return Err(MembershipError::MalformedIpv6Option { kind });
                }
                let value = extension
                    .get(index + 2..index + 4)
                    .ok_or(MembershipError::MalformedIpv6Option { kind })?;
                if value != [0, 0] || router_alert {
                    return Err(MembershipError::MalformedIpv6Option { kind });
                }
                router_alert = true;
                index += 4;
            }
            other => return Err(MembershipError::MalformedIpv6Option { kind: other }),
        }
    }
    if !router_alert {
        return Err(MembershipError::MissingRouterAlert);
    }
    let payload = &packet[extension_end..];
    if payload.len() < 8 {
        return Err(MembershipError::Truncated);
    }
    if payload[0] != ICMPV6_MLD2_REPORT {
        return Err(MembershipError::UnsupportedMessage {
            family: AddressFamily::V6,
            kind: payload[0],
        });
    }
    if payload[1] != 0 {
        return Err(MembershipError::BadReserved);
    }
    if !ipv6_checksum_valid(source, destination, payload, IPV6_ICMPV6) {
        return Err(MembershipError::BadChecksum);
    }
    if payload[4..6] != [0, 0] {
        return Err(MembershipError::BadReserved);
    }
    let count = usize::from(u16::from_be_bytes([payload[6], payload[7]]));
    if count > MAX_GROUP_RECORDS {
        return Err(MembershipError::TooManyRecords {
            count,
            limit: MAX_GROUP_RECORDS,
        });
    }
    let records = parse_records(&payload[8..], count, AddressFamily::V6)?;
    Ok(MembershipReport {
        family: AddressFamily::V6,
        source: IpAddr::V6(source),
        destination: IpAddr::V6(destination),
        records,
    })
}

fn validate_group(group: IpAddr, family: AddressFamily) -> Result<(), MembershipError> {
    let actual_family = if group.is_ipv4() {
        AddressFamily::V4
    } else {
        AddressFamily::V6
    };
    if actual_family != family {
        return Err(MembershipError::GroupFamilyMismatch);
    }
    if !group.is_multicast() {
        return Err(MembershipError::GroupNotMulticast);
    }
    if !is_business_multicast_group(group) {
        return Err(MembershipError::ScopeNotAllowed);
    }
    Ok(())
}

fn validate_sources(sources: &[IpAddr], family: AddressFamily) -> Result<(), MembershipError> {
    if sources.len() > MAX_RECORD_SOURCES {
        return Err(MembershipError::TooManyRecordSources {
            count: sources.len(),
            limit: MAX_RECORD_SOURCES,
        });
    }
    let mut seen = BTreeSet::new();
    for &source in sources {
        let actual_family = if source.is_ipv4() {
            AddressFamily::V4
        } else {
            AddressFamily::V6
        };
        if actual_family != family {
            return Err(MembershipError::SourceFamilyMismatch);
        }
        if !is_unicast_source(source) {
            return Err(MembershipError::SourceNotUnicast);
        }
        if !seen.insert(source) {
            return Err(MembershipError::DuplicateSource);
        }
    }
    Ok(())
}

fn parse_records(
    mut bytes: &[u8],
    count: usize,
    family: AddressFamily,
) -> Result<Vec<MembershipRecord>, MembershipError> {
    let address_len = match family {
        AddressFamily::V4 => 4usize,
        AddressFamily::V6 => 16usize,
    };
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let fixed = 2 + 2 + address_len;
        if bytes.len() < fixed {
            return Err(MembershipError::MalformedRecord);
        }
        let kind = MembershipRecordType::from_code(bytes[0])?;
        let aux_words = usize::from(bytes[1]);
        if aux_words > MAX_AUX_WORDS {
            return Err(MembershipError::MalformedRecord);
        }
        let source_count = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if source_count > MAX_RECORD_SOURCES {
            return Err(MembershipError::TooManyRecordSources {
                count: source_count,
                limit: MAX_RECORD_SOURCES,
            });
        }
        let mut offset = 4usize;
        let group = if address_len == 4 {
            let octets: [u8; 4] = bytes[offset..offset + 4]
                .try_into()
                .map_err(|_| MembershipError::MalformedRecord)?;
            offset += 4;
            IpAddr::V4(Ipv4Addr::from(octets))
        } else {
            let octets: [u8; 16] = bytes[offset..offset + 16]
                .try_into()
                .map_err(|_| MembershipError::MalformedRecord)?;
            offset += 16;
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        let sources_bytes = source_count
            .checked_mul(address_len)
            .ok_or(MembershipError::MalformedRecord)?;
        let aux_bytes = aux_words
            .checked_mul(4)
            .ok_or(MembershipError::MalformedRecord)?;
        let end = offset
            .checked_add(sources_bytes)
            .and_then(|value| value.checked_add(aux_bytes))
            .ok_or(MembershipError::MalformedRecord)?;
        if end > bytes.len() {
            return Err(MembershipError::MalformedRecord);
        }
        let mut sources = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            let source = if address_len == 4 {
                let octets: [u8; 4] = bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| MembershipError::MalformedRecord)?;
                offset += 4;
                IpAddr::V4(Ipv4Addr::from(octets))
            } else {
                let octets: [u8; 16] = bytes[offset..offset + 16]
                    .try_into()
                    .map_err(|_| MembershipError::MalformedRecord)?;
                offset += 16;
                IpAddr::V6(Ipv6Addr::from(octets))
            };
            sources.push(source);
        }
        let _ = aux_bytes;
        validate_group(group, family)?;
        validate_sources(&sources, family)?;
        bytes = &bytes[end..];
        records.push(MembershipRecord {
            kind,
            group,
            sources,
        });
    }
    if !bytes.is_empty() {
        return Err(MembershipError::MalformedRecord);
    }
    Ok(records)
}

/// 严格解析并校验一条本地 IGMPv3 或 MLDv2 成员报告。
pub fn parse_membership_report(
    packet: &[u8],
    context: &MembershipContext<'_>,
) -> Result<MembershipReport, MembershipError> {
    if packet.len() > MAX_CONTROL_BYTES {
        return Err(MembershipError::PacketTooLarge {
            length: packet.len(),
            limit: MAX_CONTROL_BYTES,
        });
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4(packet, context),
        Some(6) => parse_ipv6(packet, context),
        Some(version) => Err(MembershipError::UnsupportedIpVersion { version }),
        None => Err(MembershipError::Truncated),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MembershipKey {
    pub interface: u32,
    pub group: IpAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MembershipLimits {
    pub max_groups: usize,
    pub max_sources_per_group: usize,
    pub max_total_sources: usize,
}

impl Default for MembershipLimits {
    fn default() -> Self {
        Self {
            max_groups: DEFAULT_MAX_GROUPS,
            max_sources_per_group: DEFAULT_MAX_SOURCES_PER_GROUP,
            max_total_sources: DEFAULT_MAX_TOTAL_SOURCES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipTransition {
    pub key: MembershipKey,
    pub previous: FilterState,
    pub current: FilterState,
}

/// 本机接口聚合成员状态；不同接口、不同组互不混淆，同一组的重发报告是幂等更新。
#[derive(Clone, Debug, Default)]
pub struct MembershipTable {
    limits: MembershipLimits,
    entries: BTreeMap<MembershipKey, FilterState>,
    total_sources: usize,
}

impl MembershipTable {
    pub fn new(limits: MembershipLimits) -> Self {
        Self {
            limits,
            entries: BTreeMap::new(),
            total_sources: 0,
        }
    }

    pub fn limits(&self) -> MembershipLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_sources(&self) -> usize {
        self.total_sources
    }

    pub fn state(&self, interface: u32, group: IpAddr) -> FilterState {
        self.entries
            .get(&MembershipKey { interface, group })
            .cloned()
            .unwrap_or(FilterState::None)
    }

    pub fn accepts(&self, interface: u32, group: IpAddr, source: IpAddr) -> bool {
        self.entries
            .get(&MembershipKey { interface, group })
            .is_some_and(|state| state.accepts(source))
    }

    /// 有效接受集合 = 本机成员过滤状态 ∩ 调用者已验证的来源授权集合。
    pub fn accepts_authorized(
        &self,
        interface: u32,
        group: IpAddr,
        source: IpAddr,
        authorized_sources: &BTreeSet<IpAddr>,
    ) -> bool {
        authorized_sources.contains(&source) && self.accepts(interface, group, source)
    }

    pub fn iter(&self) -> impl Iterator<Item = (MembershipKey, &FilterState)> {
        self.entries.iter().map(|(key, state)| (*key, state))
    }

    fn validate_report(report: &MembershipReport) -> Result<(), MembershipError> {
        if report.records.len() > MAX_GROUP_RECORDS {
            return Err(MembershipError::TooManyRecords {
                count: report.records.len(),
                limit: MAX_GROUP_RECORDS,
            });
        }
        let source_family = if report.source.is_ipv4() {
            AddressFamily::V4
        } else {
            AddressFamily::V6
        };
        if source_family != report.family || !is_unicast_source(report.source) {
            return Err(MembershipError::InvalidControlSource);
        }
        for record in &report.records {
            validate_group(record.group, report.family)?;
            validate_sources(&record.sources, report.family)?;
        }
        Ok(())
    }

    fn transition_state(current: FilterState, record: &MembershipRecord) -> FilterState {
        let incoming: BTreeSet<IpAddr> = record.sources.iter().copied().collect();
        match record.kind {
            MembershipRecordType::CurrentInclude | MembershipRecordType::ChangeToInclude => {
                FilterState::Include(incoming)
            }
            MembershipRecordType::CurrentExclude | MembershipRecordType::ChangeToExclude => {
                FilterState::Exclude(incoming)
            }
            MembershipRecordType::AllowNew => match current {
                FilterState::None => FilterState::Include(incoming),
                FilterState::Include(mut sources) => {
                    sources.extend(incoming);
                    FilterState::Include(sources)
                }
                FilterState::Exclude(mut excluded) => {
                    excluded.retain(|source| !incoming.contains(source));
                    FilterState::Exclude(excluded)
                }
            },
            MembershipRecordType::BlockOld => match current {
                FilterState::None => FilterState::None,
                FilterState::Include(mut sources) => {
                    sources.retain(|source| !incoming.contains(source));
                    FilterState::Include(sources)
                }
                FilterState::Exclude(mut excluded) => {
                    excluded.extend(incoming);
                    FilterState::Exclude(excluded)
                }
            },
        }
        .normalize()
    }

    /// 以事务方式应用一条已校验报告；容量不足或记录非法时不留下部分状态。
    pub fn apply_report(
        &mut self,
        interface: u32,
        report: &MembershipReport,
    ) -> Result<Vec<MembershipTransition>, MembershipError> {
        Self::validate_report(report)?;
        let mut working = self.clone();
        let mut touched = BTreeSet::new();
        for record in &report.records {
            let key = MembershipKey {
                interface,
                group: record.group,
            };
            touched.insert(key);
            let previous = working
                .entries
                .get(&key)
                .cloned()
                .unwrap_or(FilterState::None);
            let next = Self::transition_state(previous.clone(), record);
            if next.source_count() > working.limits.max_sources_per_group {
                return Err(MembershipError::SourceLimitReached {
                    limit: working.limits.max_sources_per_group,
                });
            }
            let previous_sources = previous.source_count();
            let next_sources = next.source_count();
            let total = working
                .total_sources
                .saturating_sub(previous_sources)
                .saturating_add(next_sources);
            if total > working.limits.max_total_sources {
                return Err(MembershipError::TotalSourceLimitReached {
                    limit: working.limits.max_total_sources,
                });
            }
            if matches!(next, FilterState::None) {
                working.entries.remove(&key);
            } else {
                if !working.entries.contains_key(&key)
                    && working.entries.len() >= working.limits.max_groups
                {
                    return Err(MembershipError::GroupLimitReached {
                        limit: working.limits.max_groups,
                    });
                }
                working.entries.insert(key, next);
            }
            working.total_sources = total;
        }
        let mut transitions = Vec::new();
        for key in touched {
            let previous = self.entries.get(&key).cloned().unwrap_or(FilterState::None);
            let current = working
                .entries
                .get(&key)
                .cloned()
                .unwrap_or(FilterState::None);
            if previous != current {
                transitions.push(MembershipTransition {
                    key,
                    previous,
                    current,
                });
            }
        }
        *self = working;
        Ok(transitions)
    }

    /// 接口重建或撤销地址视图时清掉该接口的全部本地订阅。
    pub fn clear_interface(&mut self, interface: u32) -> Vec<MembershipTransition> {
        let keys: Vec<MembershipKey> = self
            .entries
            .keys()
            .filter(|key| key.interface == interface)
            .copied()
            .collect();
        let mut transitions = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(previous) = self.entries.remove(&key) {
                self.total_sources = self.total_sources.saturating_sub(previous.source_count());
                transitions.push(MembershipTransition {
                    key,
                    previous,
                    current: FilterState::None,
                });
            }
        }
        transitions
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_sources = 0;
    }
}
