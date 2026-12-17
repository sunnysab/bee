use super::NetworkPairId;
use crate::RpcFailure;
use crate::peering::{AddressScope, GrantPurpose, PeeringScope, effective_scope};
use crate::{
    Error, NetworkId, NodeId, Result,
    identity::{self, Identity},
    routing::CidrPrefix,
};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

pub const EXPORT_DECLARATION_MAX_BYTES: usize = 16 * 1024;
const MAX_GATEWAYS: usize = 16;
const MAX_ADDRESSES: usize = 8;
const MAX_ISSUERS: usize = 32;
const DECL_DOMAIN: &[u8] = b"bee-peering-export-declaration-v2\0";
const WITHDRAW_DOMAIN: &[u8] = b"bee-peering-withdrawal-v1\0";
const BAD: Error = Error::Invalid("PEERING_BAD_DECLARATION");

fn ordered<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|v| v[0] < v[1])
}
fn key(public: &[u8; 32]) -> Result<()> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public)
        .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
    if key.is_weak() {
        return Err(Error::Rpc(RpcFailure::BadPublicKey));
    }
    Ok(())
}
fn validate_prefixes(prefixes: &[CidrPrefix]) -> Result<()> {
    if !ordered(prefixes) {
        return Err(BAD);
    }
    let scope = PeeringScope {
        publisher_to_recipient: AddressScope {
            sources: prefixes.to_vec(),
            destinations: vec![],
        },
        ..Default::default()
    };
    effective_scope(&scope, &PeeringScope::default())?;
    Ok(())
}
fn validate_scope(scope: &AddressScope) -> Result<()> {
    validate_prefixes(&scope.sources)?;
    validate_prefixes(&scope.destinations)
}
fn valid_ip(ip: IpAddr) -> Result<()> {
    if matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some()) {
        return Err(BAD);
    }
    validate_prefixes(&[CidrPrefix::new(ip, if ip.is_ipv4() { 32 } else { 128 })?])
}
fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v) => {
            out.push(4);
            out.extend(v.to_ipv6_mapped().octets());
        }
        IpAddr::V6(v) => {
            out.push(6);
            out.extend(v.octets());
        }
    }
}
fn put_prefixes(out: &mut Vec<u8>, values: &[CidrPrefix]) {
    out.push(values.len() as u8);
    for p in values {
        put_ip(out, p.addr());
        out.push(p.prefix_len());
    }
}
fn put_scope(out: &mut Vec<u8>, scope: &AddressScope) {
    put_prefixes(out, &scope.sources);
    put_prefixes(out, &scope.destinations);
}
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.pos.checked_add(N).ok_or(BAD)?;
        let value = self
            .bytes
            .get(self.pos..end)
            .ok_or(BAD)?
            .try_into()
            .map_err(|_| BAD)?;
        self.pos = end;
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.byte()? as usize;
        if n > max {
            return Err(BAD);
        }
        Ok(n)
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take()?))
    }
    fn ip(&mut self) -> Result<IpAddr> {
        let family = self.byte()?;
        let raw = Ipv6Addr::from(self.take::<16>()?);
        match family {
            4 => Ok(IpAddr::V4(raw.to_ipv4_mapped().ok_or(BAD)?)),
            6 if raw.to_ipv4_mapped().is_none() => Ok(IpAddr::V6(raw)),
            _ => Err(BAD),
        }
    }
    fn prefixes(&mut self) -> Result<Vec<CidrPrefix>> {
        let count = self.count(32)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let ip = self.ip()?;
            out.push(CidrPrefix::new(ip, self.byte()?)?);
        }
        validate_prefixes(&out)?;
        Ok(out)
    }
    fn scope(&mut self) -> Result<AddressScope> {
        Ok(AddressScope {
            sources: self.prefixes()?,
            destinations: self.prefixes()?,
        })
    }
    fn done(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            Err(BAD)
        } else {
            Ok(())
        }
    }
}
fn input(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend(body);
    out
}
fn check_length(bytes: &[u8], magic: &[u8; 4]) -> Result<()> {
    if bytes.len() < 5
        || bytes.len() > EXPORT_DECLARATION_MAX_BYTES
        || &bytes[..4] != magic
        || bytes[4] != 1
    {
        return Err(BAD);
    }
    Ok(())
}

/// 已获声明签发者授权的单个网关；地址和范围采用严格递增顺序。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayEntry {
    pub gateway_id: NodeId,
    pub subject_public: [u8; 32],
    pub own_member_addresses: Vec<IpAddr>,
    pub endpoints: Vec<SocketAddr>,
    pub ranges: Vec<CidrPrefix>,
}
impl GatewayEntry {
    fn validate(&self) -> Result<()> {
        key(&self.subject_public)?;
        if identity::node_id(&self.subject_public) != self.gateway_id
            || self.own_member_addresses.len() > 2
            || !ordered(&self.own_member_addresses)
            || self.endpoints.len() > MAX_ADDRESSES
            || !ordered(&self.endpoints)
        {
            return Err(BAD);
        }
        if self
            .own_member_addresses
            .iter()
            .filter(|a| a.is_ipv4())
            .count()
            > 1
            || self
                .own_member_addresses
                .iter()
                .filter(|a| a.is_ipv6())
                .count()
                > 1
        {
            return Err(BAD);
        }
        for &ip in &self.own_member_addresses {
            valid_ip(ip)?;
        }
        for endpoint in &self.endpoints {
            valid_ip(endpoint.ip())?;
            if endpoint.port() == 0
                || matches!(endpoint, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0)
            {
                return Err(BAD);
            }
        }
        validate_prefixes(&self.ranges)
    }
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.gateway_id);
        out.extend(self.subject_public);
        out.push(self.own_member_addresses.len() as u8);
        for &ip in &self.own_member_addresses {
            put_ip(out, ip);
        }
        out.push(self.endpoints.len() as u8);
        for ep in &self.endpoints {
            put_ip(out, ep.ip());
            out.extend(ep.port().to_be_bytes());
        }
        put_prefixes(out, &self.ranges);
    }
    fn get(r: &mut Reader<'_>) -> Result<Self> {
        let gateway_id = r.take()?;
        let subject_public = r.take()?;
        let n = r.count(2)?;
        let mut own_member_addresses = Vec::with_capacity(n);
        for _ in 0..n {
            own_member_addresses.push(r.ip()?);
        }
        let n = r.count(MAX_ADDRESSES)?;
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            let ip = r.ip()?;
            let port = u16::from_be_bytes(r.take()?);
            endpoints.push(match ip {
                IpAddr::V4(v) => SocketAddr::from((v, port)),
                IpAddr::V6(v) => SocketAddr::V6(SocketAddrV6::new(v, port, 0, 0)),
            });
        }
        let entry = Self {
            gateway_id,
            subject_public,
            own_member_addresses,
            endpoints,
            ranges: r.prefixes()?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = b"PGE1\x01".to_vec();
        self.put(&mut out);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_length(bytes, b"PGE1")?;
        let mut r = Reader { bytes, pos: 5 };
        let entry = Self::get(&mut r)?;
        r.done()?;
        Ok(entry)
    }
}

/// 导出方的签名声明；签发者资格由调用方独立核验。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportDeclaration {
    pub publisher: NetworkId,
    pub publisher_root: [u8; 32],
    pub recipient: NetworkId,
    pub recipient_root: [u8; 32],
    pub version: u64,
    pub issuer: [u8; 32],
    pub generation: u64,
    pub not_before: u64,
    pub expires: u64,
    pub gateways: Vec<GatewayEntry>,
    pub scope: AddressScope,
    pub credential_issuers: Vec<[u8; 32]>,
    pub direction: GrantPurpose,
    pub signature: [u8; 64],
}
impl ExportDeclaration {
    /// 配对身份只取决于两个完整根公钥，短编号仅用于寻址。
    pub fn pair(&self) -> Result<NetworkPairId> {
        NetworkPairId::derive(
            self.publisher,
            &self.publisher_root,
            self.recipient,
            &self.recipient_root,
        )
    }
    fn validate(&self) -> Result<()> {
        self.pair()?;
        key(&self.publisher_root)?;
        key(&self.recipient_root)?;
        key(&self.issuer)?;
        if self.version == 0
            || self.generation == 0
            || self.not_before == 0
            || self.expires <= self.not_before
            || self.gateways.len() > MAX_GATEWAYS
            || !self
                .gateways
                .windows(2)
                .all(|v| v[0].gateway_id < v[1].gateway_id)
            || self.credential_issuers.len() > MAX_ISSUERS
            || !ordered(&self.credential_issuers)
        {
            return Err(BAD);
        }
        for gateway in &self.gateways {
            gateway.validate()?;
        }
        for issuer in &self.credential_issuers {
            key(issuer)?;
        }
        validate_scope(&self.scope)
    }
    fn body(&self) -> Vec<u8> {
        let mut out = b"PED1\x01".to_vec();
        out.extend(self.publisher);
        out.extend(self.publisher_root);
        out.extend(self.recipient);
        out.extend(self.recipient_root);
        out.extend(self.version.to_be_bytes());
        out.extend(self.issuer);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.push(self.direction as u8);
        out.push(self.gateways.len() as u8);
        for gateway in &self.gateways {
            gateway.put(&mut out);
        }
        put_scope(&mut out, &self.scope);
        out.push(self.credential_issuers.len() as u8);
        for issuer in &self.credential_issuers {
            out.extend(issuer);
        }
        out
    }
    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        let body = self.body();
        if body.len() + 64 > EXPORT_DECLARATION_MAX_BYTES {
            return Err(BAD);
        }
        self.signature = issuer.sign(&input(DECL_DOMAIN, &body));
        Ok(self)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = self.body();
        if out.len() + 64 > EXPORT_DECLARATION_MAX_BYTES {
            return Err(BAD);
        }
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_length(bytes, b"PED1")?;
        let mut r = Reader { bytes, pos: 5 };
        let publisher = r.take()?;
        let publisher_root = r.take()?;
        let recipient = r.take()?;
        let recipient_root = r.take()?;
        let version = r.number()?;
        let issuer = r.take()?;
        let generation = r.number()?;
        let not_before = r.number()?;
        let expires = r.number()?;
        let direction = match r.byte()? {
            1 => GrantPurpose::PublisherToRecipient,
            2 => GrantPurpose::RecipientToPublisher,
            _ => return Err(BAD),
        };
        let n = r.count(MAX_GATEWAYS)?;
        let mut gateways = Vec::with_capacity(n);
        for _ in 0..n {
            gateways.push(GatewayEntry::get(&mut r)?);
        }
        let scope = r.scope()?;
        let n = r.count(MAX_ISSUERS)?;
        let mut credential_issuers = Vec::with_capacity(n);
        for _ in 0..n {
            credential_issuers.push(r.take()?);
        }
        let signature = r.take()?;
        r.done()?;
        let result = Self {
            publisher,
            publisher_root,
            recipient,
            recipient_root,
            version,
            issuer,
            generation,
            not_before,
            expires,
            gateways,
            scope,
            credential_issuers,
            direction,
            signature,
        };
        result.validate()?;
        Ok(result)
    }
    /// 核验内容和签名；调用方还需确认签发者获得该网络的授权。
    pub fn verify_for_network(
        &self,
        expected_publisher: NetworkId,
        expected_recipient: NetworkId,
        now: u64,
    ) -> Result<()> {
        self.validate()?;
        let body = self.body();
        if body.len() + 64 > EXPORT_DECLARATION_MAX_BYTES
            || self.publisher != expected_publisher
            || self.recipient != expected_recipient
            || !(self.not_before..self.expires).contains(&now)
        {
            return Err(BAD);
        }
        identity::verify_signature(&self.issuer, &input(DECL_DOMAIN, &body), &self.signature)
    }
}

/// 撤销对象的身份；整对撤销使用空范围。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawalTarget {
    Gateway(NodeId),
    Issuer([u8; 32]),
    Pair,
}
/// 有序的缩权声明；接收方须持久维护代次和序号水位。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub pair: NetworkPairId,
    pub target: WithdrawalTarget,
    pub generation: u64,
    pub sequence: u64,
    pub issuer: [u8; 32],
    pub scope: AddressScope,
    pub signature: [u8; 64],
}
impl Withdrawal {
    fn validate(&self) -> Result<()> {
        key(&self.issuer)?;
        if self.pair.bytes() == [0; 32]
            || self.generation == 0
            || self.sequence == 0
            || matches!(self.target, WithdrawalTarget::Gateway(v) | WithdrawalTarget::Issuer(v) if v == [0; 32])
            || matches!(self.target, WithdrawalTarget::Pair)
                && (!self.scope.sources.is_empty() || !self.scope.destinations.is_empty())
        {
            return Err(BAD);
        }
        validate_scope(&self.scope)
    }
    fn body(&self) -> Vec<u8> {
        let mut out = b"PWD1\x01".to_vec();
        out.extend(self.pair.bytes());
        match self.target {
            WithdrawalTarget::Gateway(v) => {
                out.push(1);
                out.extend(v);
            }
            WithdrawalTarget::Issuer(v) => {
                out.push(2);
                out.extend(v);
            }
            WithdrawalTarget::Pair => {
                out.push(3);
                out.extend([0; 32]);
            }
        }
        out.extend(self.generation.to_be_bytes());
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.issuer);
        put_scope(&mut out, &self.scope);
        out
    }
    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        self.signature = issuer.sign(&input(WITHDRAW_DOMAIN, &self.body()));
        Ok(self)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = self.body();
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_length(bytes, b"PWD1")?;
        let mut r = Reader { bytes, pos: 5 };
        let pair = NetworkPairId(r.take()?);
        let tag = r.byte()?;
        let id = r.take()?;
        let target = match tag {
            1 => WithdrawalTarget::Gateway(id),
            2 => WithdrawalTarget::Issuer(id),
            3 if id == [0; 32] => WithdrawalTarget::Pair,
            _ => return Err(BAD),
        };
        let generation = r.number()?;
        let sequence = r.number()?;
        let issuer = r.take()?;
        let scope = r.scope()?;
        let signature = r.take()?;
        r.done()?;
        let result = Self {
            pair,
            target,
            generation,
            sequence,
            issuer,
            scope,
            signature,
        };
        result.validate()?;
        Ok(result)
    }
    /// `authorized_issuers` 必须来自已验证的原签发者或上级根，范围和水位由调用方提供。
    pub fn verify_restriction(
        &self,
        pair: NetworkPairId,
        target: WithdrawalTarget,
        generation: u64,
        after_sequence: u64,
        authorized_issuers: &[[u8; 32]],
        previous: &AddressScope,
    ) -> Result<()> {
        self.validate()?;
        validate_scope(previous)?;
        if self.pair != pair
            || self.target != target
            || self.generation != generation
            || self.sequence <= after_sequence
            || !authorized_issuers.contains(&self.issuer)
        {
            return Err(BAD);
        }
        for (new, old) in [
            (&self.scope.sources, &previous.sources),
            (&self.scope.destinations, &previous.destinations),
        ] {
            if new.iter().any(|p| !old.iter().any(|o| o.covers(p))) {
                return Err(BAD);
            }
        }
        identity::verify_signature(
            &self.issuer,
            &input(WITHDRAW_DOMAIN, &self.body()),
            &self.signature,
        )
    }
}

#[cfg(test)]
mod tests;
