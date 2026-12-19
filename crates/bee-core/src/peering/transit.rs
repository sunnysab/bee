//! 双边 peering 的短期代发许可。它只授权指定方向的地址范围，成员身份、
//! 原始发包者的地址归属和会话认证仍由各自的检查负责。

use super::{ExportDeclaration, NetworkPairId, scope};
use crate::RpcFailure;
use crate::{
    DecodeError, Error, NodeId, Result,
    identity::{self, Identity},
    management::{OpId, PeeringApproval, State, peering_content_digest},
    routing::CidrPrefix,
};
use std::net::{IpAddr, Ipv6Addr};

const HEADER: &[u8; 5] = b"PTG1\x01";
const DOMAIN: &[u8] = b"bee-peering-transit-grant-v1\0";
const WITHDRAW: &[u8; 5] = b"PTW1\x01";
const QUERY: &[u8; 5] = b"PTQ1\x01";
const REVOKE: &[u8; 5] = b"PTR1\x01";
const REVOKE_DOMAIN: &[u8] = b"bee-transit-revocation-v1\0";
const WITHDRAW_DOMAIN: &[u8] = b"bee-transit-withdrawal-v1\0";
pub const TRANSIT_WITHDRAWAL_BYTES: usize = WITHDRAW.len() + 32 + 64;
const SCOPE_BYTES: usize = 32 * 3 + 18 * 2;
pub const TRANSIT_GRANT_BYTES: usize = HEADER.len() + SCOPE_BYTES + 32 * 2 + 8 * 4 + 64;
pub const TRANSIT_GRANT_MAX_TTL_SECS: u64 = 300;

/// 每份许可绑定一对同族 CIDR。完整声明摘要同时绑定两侧根、短编号、方向和声明版本。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitScope {
    pub pair: NetworkPairId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub source: CidrPrefix,
    pub destination: CidrPrefix,
}

impl TransitScope {
    /// 从已核验的导出声明收窄范围。两侧声明都按业务包的实际源和目的解释。
    pub fn for_declaration(
        declaration: &ExportDeclaration,
        audience: [u8; 32],
        source: CidrPrefix,
        destination: CidrPrefix,
    ) -> Result<Self> {
        let scope = Self::narrow(
            &declaration.scope,
            declaration.pair()?,
            peering_content_digest(&declaration.encode()?),
            audience,
            source,
            destination,
        )?;
        scope.validate()?;
        Ok(scope)
    }

    fn narrow(
        limits: &super::AddressScope,
        pair: NetworkPairId,
        declaration: [u8; 32],
        audience: [u8; 32],
        source: CidrPrefix,
        destination: CidrPrefix,
    ) -> Result<Self> {
        if !limits.sources.iter().any(|p| p.covers(&source))
            || !limits.destinations.iter().any(|p| p.covers(&destination))
        {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        Ok(Self {
            pair,
            audience,
            declaration,
            source,
            destination,
        })
    }

    /// 与动态跨网边共用网络对的前 16 字节；验签还要核对完整网络对。
    pub fn peering(&self) -> [u8; 16] {
        self.pair.bytes()[..16].try_into().expect("fixed length")
    }

    fn validate(&self) -> Result<()> {
        if self.peering() == [0; 16]
            || [self.audience, self.declaration].contains(&[0; 32])
            || self.source.addr().is_ipv4() != self.destination.addr().is_ipv4()
        {
            return Err(DecodeError::InvalidValue {
                field: "transit scope",
                reason: "identities must be nonzero and address families must match",
            }
            .into());
        }
        scope::validate(&[self.source])?;
        scope::validate(&[self.destination])
    }

    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.pair.bytes());
        out.extend(self.audience);
        out.extend(self.declaration);
        for prefix in [self.source, self.destination] {
            match prefix.addr() {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend(ip.to_ipv6_mapped().octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend(ip.octets());
                }
            }
            out.push(prefix.prefix_len());
        }
    }

    fn approval_key(&self) -> [u8; 32] {
        let mut body = b"bee-peering-transit-approval-v1\0".to_vec();
        self.put(&mut body);
        *blake3::hash(&body).as_bytes()
    }

    /// 提交为独立的 `Action::PeeringApproval`。声明与范围已固定在键中，
    /// 因此代次固定为 1，版本只表示过境修订号。撤销用当前版本和 `enabled=false`，
    /// 恢复须提高版本。该批准适用于符合成员条件的转发者，不指定静态网关。
    pub fn approval(
        &self,
        revision: u64,
        expected_op: OpId,
        enabled: bool,
    ) -> Result<PeeringApproval> {
        self.validate()?;
        if revision == 0 {
            return Err(Error::Rpc(RpcFailure::TransitRevisionDenied));
        }
        let key = self.approval_key();
        Ok(PeeringApproval {
            import_key: key,
            generation: 1,
            version: revision,
            digest: self.declaration,
            limits: key,
            expected_op,
            enabled,
        })
    }

    /// 从签发网络的当前治理视图读取修订号。缺失、已撤销或不可用时一律拒绝。
    pub fn approved_revision(&self, state: &State) -> Result<u64> {
        let key = self.approval_key();
        state
            .peering_approval(&key)
            .map(|entry| &entry.approval)
            .filter(|a| {
                a.enabled && a.generation == 1 && a.digest == self.declaration && a.limits == key
            })
            .map(|a| a.version)
            .ok_or(Error::Rpc(RpcFailure::TransitApprovalDenied))
    }
}

/// 来自独立可信视图的核验条件。`issuer` 是发布网络的治理根，不能使用普通
/// 成员地址签发者替代。`revision` 来自当前批准；撤销或缺少可信水位时传 `None`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitExpectation {
    pub scope: TransitScope,
    pub issuer: [u8; 32],
    pub ticket_revision: u64,
    pub revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitGrant {
    pub scope: TransitScope,
    /// 经认证的代发成员公钥，区别于原始源地址的所有者。
    pub subject: [u8; 32],
    pub issuer: [u8; 32],
    pub ticket_revision: u64,
    pub revision: u64,
    pub not_before: u64,
    pub expires: u64,
    pub signature: [u8; 64],
}

impl TransitGrant {
    fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        if [self.ticket_revision, self.revision, self.not_before].contains(&0)
            || self.expires <= self.not_before
            || self.expires - self.not_before > TRANSIT_GRANT_MAX_TTL_SECS
        {
            return Err(DecodeError::InvalidValue {
                field: "transit grant lifetime and revisions",
                reason: "revisions and start time must be nonzero and lifetime must be positive and bounded",
            }.into());
        }
        for public in [&self.subject, &self.issuer] {
            let key = ed25519_dalek::VerifyingKey::from_bytes(public)
                .map_err(|_| Error::Rpc(RpcFailure::BadPublicKey))?;
            if key.is_weak() {
                return Err(Error::Rpc(RpcFailure::BadPublicKey));
            }
        }
        Ok(())
    }

    /// 等权续签仅改变生效时间、期限和签名。调用方仍须独立验签。
    pub fn same_authorization(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.subject == other.subject
            && self.issuer == other.issuer
            && self.revision == other.revision
            && self.ticket_revision == other.ticket_revision
    }

    pub fn node_id(&self) -> NodeId {
        identity::node_id(&self.subject)
    }

    fn put_authorization(&self, out: &mut Vec<u8>) {
        self.scope.put(out);
        out.extend(self.subject);
        out.extend(self.issuer);
        out.extend(self.ticket_revision.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
    }

    fn put_body(&self, out: &mut Vec<u8>) {
        out.extend(HEADER);
        self.put_authorization(out);
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
    }

    fn signing_input(&self) -> Vec<u8> {
        let mut input = DOMAIN.to_vec();
        self.put_body(&mut input);
        input
    }

    /// 调用方先核实治理批准、成员资格及撤销状态，再用本网治理根签名。
    pub fn sign(mut self, issuer: &Identity) -> Result<Self> {
        self.issuer = issuer.public();
        self.validate()?;
        self.signature = issuer.sign(&self.signing_input());
        Ok(self)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(TRANSIT_GRANT_BYTES);
        self.put_body(&mut out);
        out.extend(self.signature);
        Ok(out)
    }

    /// 仅检查固定布局及字段规范性。接纳凭证须调用 `authorize`。
    pub fn decode(mut bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TRANSIT_GRANT_BYTES {
            return Err(crate::DecodeError::length(
                "transit grant",
                TRANSIT_GRANT_BYTES,
                bytes.len(),
            )
            .into());
        }
        if !bytes.starts_with(HEADER) {
            return Err(crate::DecodeError::InvalidMagic {
                field: "transit grant",
            }
            .into());
        }
        fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
            let (field, rest) = bytes
                .split_first_chunk()
                .ok_or(DecodeError::UnexpectedEof {
                    needed: N.saturating_sub(bytes.len()),
                })?;
            *bytes = rest;
            Ok(*field)
        }
        fn prefix(bytes: &mut &[u8]) -> Result<CidrPrefix> {
            let [family] = take(bytes)?;
            let ip = Ipv6Addr::from(take::<16>(bytes)?);
            let addr = match family {
                4 => IpAddr::V4(ip.to_ipv4_mapped().ok_or(DecodeError::InvalidValue {
                    field: "transit prefix address",
                    reason: "IPv4 address must use IPv4-mapped encoding",
                })?),
                6 if ip.to_ipv4_mapped().is_none() => IpAddr::V6(ip),
                _ => {
                    return Err(DecodeError::InvalidValue {
                        field: "transit prefix address",
                        reason: "unknown family or IPv4-mapped IPv6 address",
                    }
                    .into());
                }
            };
            CidrPrefix::new(addr, take::<1>(bytes)?[0])
        }
        bytes = &bytes[HEADER.len()..];
        let grant = Self {
            scope: TransitScope {
                pair: NetworkPairId::from_bytes(take(&mut bytes)?),
                audience: take(&mut bytes)?,
                declaration: take(&mut bytes)?,
                source: prefix(&mut bytes)?,
                destination: prefix(&mut bytes)?,
            },
            subject: take(&mut bytes)?,
            issuer: take(&mut bytes)?,
            ticket_revision: u64::from_be_bytes(take(&mut bytes)?),
            revision: u64::from_be_bytes(take(&mut bytes)?),
            not_before: u64::from_be_bytes(take(&mut bytes)?),
            expires: u64::from_be_bytes(take(&mut bytes)?),
            signature: take(&mut bytes)?,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn check_signature(&self) -> Result<()> {
        identity::verify_signature(&self.issuer, &self.signing_input(), &self.signature)
            .map_err(|_| Error::Rpc(RpcFailure::TransitSignatureDenied))
    }

    /// 固定已验签的许可内容。签名不能证明签发者可信，也不能替代逐包授权。
    pub fn verify(self) -> Result<VerifiedTransitGrant> {
        self.validate()?;
        self.check_signature()?;
        Ok(VerifiedTransitGrant(self))
    }

    /// 查询已认证的会话对端能否在指定 peering 内代表 `source` 向 `destination` 发包。
    /// 调用方须使用仍有效的声明构造 `scope`，不得复制凭证自带的 scope。签发方的
    /// `revision` 来自本机治理视图；接收方缺少对端网络视图时用签名覆盖的修订号，
    /// 该许可到期前无法即时感知撤销。
    pub fn authorize(
        &self,
        expected: &TransitExpectation,
        peer: NodeId,
        peering: [u8; 16],
        source: IpAddr,
        destination: IpAddr,
        wall: u64,
    ) -> Result<()> {
        self.validate()?;
        self.check(expected, peer, peering, source, destination, wall)?;
        self.check_signature()
    }

    fn check(
        &self,
        expected: &TransitExpectation,
        peer: NodeId,
        peering: [u8; 16],
        source: IpAddr,
        destination: IpAddr,
        wall: u64,
    ) -> Result<()> {
        if self.issuer != expected.issuer {
            return Err(Error::Rpc(RpcFailure::TransitIssuerDenied));
        }
        if self.scope.pair != expected.scope.pair || self.scope.peering() != peering {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        if self.scope != expected.scope {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        if self.node_id() != peer {
            return Err(Error::Rpc(RpcFailure::TransitHolderDenied));
        }
        if expected.revision != Some(self.revision)
            || self.ticket_revision != expected.ticket_revision
        {
            return Err(Error::Rpc(RpcFailure::TransitRevisionDenied));
        }
        if !(self.not_before..self.expires).contains(&wall) {
            return Err(Error::Rpc(RpcFailure::TransitTimeDenied));
        }
        if !self.scope.source.contains(source) {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        if !self.scope.destination.contains(destination) {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        Ok(())
    }
}

/// 只查询特定批准版本是否已失效，无需向其他成员发送持有人的许可。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransitQuery {
    key: [u8; 32],
    revision: u64,
}

impl TransitQuery {
    pub fn for_grant(grant: &TransitGrant) -> Self {
        Self {
            key: grant.scope.approval_key(),
            revision: grant.revision,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        [QUERY.as_slice(), &self.key, &self.revision.to_be_bytes()].concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = bytes.strip_prefix(QUERY).ok_or(DecodeError::InvalidMagic {
            field: "transit query",
        })?;
        let (key, rest) = body.split_first_chunk().ok_or(DecodeError::UnexpectedEof {
            needed: 32usize.saturating_sub(body.len()),
        })?;
        let revision = u64::from_be_bytes(
            rest.try_into()
                .map_err(|_| DecodeError::length("transit query revision", 8, rest.len()))?,
        );
        if revision == 0 || *key == [0; 32] {
            return Err(DecodeError::InvalidValue {
                field: "transit query",
                reason: "approval key and revision must be nonzero",
            }
            .into());
        }
        Ok(Self {
            key: *key,
            revision,
        })
    }

    fn revoked(&self, state: &State, declaration: [u8; 32]) -> bool {
        state.peering_approval(&self.key).is_some_and(|entry| {
            let approval = &entry.approval;
            approval.generation == 1
                && approval.digest == declaration
                && approval.limits == self.key
                && (approval.version > self.revision
                    || (approval.version == self.revision && !approval.enabled))
        })
    }

    /// 只为已撤销或被更高版本取代的批准签名。沉默不表示许可有效。
    pub fn revocation(
        &self,
        root: &Identity,
        state: &State,
        declaration: [u8; 32],
    ) -> Option<TransitWithdrawal> {
        if root.public() != state.root() || !self.revoked(state, declaration) {
            return None;
        }
        let authorization = peering_content_digest(&self.encode());
        Some(TransitWithdrawal {
            root: true,
            authorization,
            signature: root.sign(&[REVOKE_DOMAIN, &authorization].concat()),
        })
    }
}

/// 持有人只能停用自己的授权，治理根能撤销同一批准版本的全部许可。两者都不能恢复授权。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitWithdrawal {
    root: bool,
    authorization: [u8; 32],
    signature: [u8; 64],
}

impl TransitWithdrawal {
    fn authorization(grant: &TransitGrant) -> [u8; 32] {
        let mut bytes = Vec::new();
        grant.put_authorization(&mut bytes);
        peering_content_digest(&bytes)
    }

    pub fn from_root(&self) -> bool {
        self.root
    }

    pub fn is_notice(bytes: &[u8]) -> bool {
        bytes.starts_with(WITHDRAW) || bytes.starts_with(REVOKE)
    }

    pub fn matches(&self, grant: &TransitGrant) -> bool {
        self.authorization
            == if self.root {
                peering_content_digest(&TransitQuery::for_grant(grant).encode())
            } else {
                Self::authorization(grant)
            }
    }

    pub fn verify(&self, grant: &TransitGrant) -> Result<()> {
        if !self.matches(grant) {
            return Err(Error::Rpc(RpcFailure::TransitScopeDenied));
        }
        let (signer, domain) = if self.root {
            (&grant.issuer, REVOKE_DOMAIN)
        } else {
            (&grant.subject, WITHDRAW_DOMAIN)
        };
        identity::verify_signature(
            signer,
            &[domain, &self.authorization].concat(),
            &self.signature,
        )
        .map_err(|_| Error::Rpc(RpcFailure::TransitSignatureDenied))
    }

    pub fn encode(&self) -> Vec<u8> {
        let header = if self.root { REVOKE } else { WITHDRAW };
        [header.as_slice(), &self.authorization, &self.signature].concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let root = bytes.starts_with(REVOKE);
        let body = bytes
            .strip_prefix(if root { REVOKE } else { WITHDRAW })
            .ok_or(DecodeError::InvalidMagic {
                field: "transit withdrawal",
            })?;
        let (authorization, signature) =
            body.split_first_chunk().ok_or(DecodeError::UnexpectedEof {
                needed: 32usize.saturating_sub(body.len()),
            })?;
        Ok(Self {
            root,
            authorization: *authorization,
            signature: signature.try_into().map_err(|_| {
                DecodeError::length("transit withdrawal signature", 64, signature.len())
            })?,
        })
    }
}

/// 只读的验签结果，续期或更改任意字段后必须重新验签。
#[derive(Debug)]
pub struct VerifiedTransitGrant(TransitGrant);

impl std::ops::Deref for VerifiedTransitGrant {
    type Target = TransitGrant;
    fn deref(&self) -> &TransitGrant {
        &self.0
    }
}

impl VerifiedTransitGrant {
    /// 只有明确的撤销或更高的批准修订号才能触发。短暂缺失治理视图时不得停用整代许可。
    pub fn withdrawal(&self, holder: &Identity, state: &State) -> Option<TransitWithdrawal> {
        if self.subject != holder.public() || self.issuer != state.root() {
            return None;
        }
        if !TransitQuery::for_grant(self).revoked(state, self.scope.declaration) {
            return None;
        }
        let authorization = TransitWithdrawal::authorization(self);
        Some(TransitWithdrawal {
            root: false,
            signature: holder.sign(&[WITHDRAW_DOMAIN, &authorization].concat()),
            authorization,
        })
    }

    pub fn original(&self) -> &TransitGrant {
        &self.0
    }

    /// 由当前已验证声明的范围、网络对和摘要构造核验条件。两个前缀已在验签时检查。
    pub fn expected_scope(
        &self,
        limits: &super::AddressScope,
        pair: NetworkPairId,
        declaration: [u8; 32],
        audience: [u8; 32],
    ) -> Result<TransitScope> {
        TransitScope::narrow(
            limits,
            pair,
            declaration,
            audience,
            self.scope.source,
            self.scope.destination,
        )
    }

    /// 与 [TransitGrant::authorize] 使用相同的逐包检查，复用不可变许可的验签结果。
    pub fn authorize(
        &self,
        expected: &TransitExpectation,
        peer: NodeId,
        peering: [u8; 16],
        source: IpAddr,
        destination: IpAddr,
        wall: u64,
    ) -> Result<()> {
        self.0
            .check(expected, peer, peering, source, destination, wall)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(ip: &str, bits: u8) -> CidrPrefix {
        CidrPrefix::new(ip.parse().unwrap(), bits).unwrap()
    }

    fn grant() -> TransitGrant {
        let root = Identity::fixture([1; 32], [0; 32], [0; 32]);
        let member = Identity::fixture([2; 32], [0; 32], [0; 32]);
        TransitGrant {
            scope: TransitScope {
                pair: NetworkPairId::derive([1; 6], &root.public(), [2; 6], &[4; 32]).unwrap(),
                audience: [3; 32],
                declaration: [4; 32],
                source: prefix("10.0.1.0", 24),
                destination: prefix("10.0.2.30", 32),
            },
            subject: member.public(),
            issuer: root.public(),
            ticket_revision: 12,
            revision: 7,
            not_before: 100,
            expires: 400,
            signature: [0; 64],
        }
        .sign(&root)
        .unwrap()
    }

    #[test]
    fn fixed_layout_rejects_noncanonical_prefix_and_tampering() {
        let original = grant();
        let bytes = original.encode().unwrap();
        assert_eq!(bytes.len(), 297);
        assert_eq!(TransitGrant::decode(&bytes).unwrap(), original);
        assert!(TransitGrant::decode(&bytes[1..]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(TransitGrant::decode(&longer).is_err());
        let mut malformed = bytes.clone();
        malformed[101] = 6;
        assert!(TransitGrant::decode(&malformed).is_err());
        malformed[101] = 4;
        malformed[117] = 1;
        assert!(TransitGrant::decode(&malformed).is_err());
        for index in [5, 37, 69, 116, 135, 137, 169, 208, 216, 224, 232, 233] {
            let mut altered = bytes.clone();
            altered[index] ^= 1;
            if let Ok(value) = TransitGrant::decode(&altered) {
                assert!(value.clone().verify().is_err());
                assert!(
                    identity::verify_signature(
                        &value.issuer,
                        &value.signing_input(),
                        &value.signature
                    )
                    .is_err()
                );
            }
        }
        let root = Identity::fixture([1; 32], [0; 32], [0; 32]);
        let mut v6 = original;
        v6.scope.source = prefix("fd00:1::", 64);
        assert!(v6.encode().is_err());
        v6.scope.destination = prefix("fd00:2::", 64);
        let v6 = v6.sign(&root).unwrap();
        assert_eq!(TransitGrant::decode(&v6.encode().unwrap()).unwrap(), v6);
    }

    #[test]
    fn authorization_binds_session_scope_revision_and_packet_direction() {
        let grant = grant();
        let expected = TransitExpectation {
            scope: grant.scope,
            issuer: grant.issuer,
            ticket_revision: 12,
            revision: Some(7),
        };
        let peer = grant.node_id();
        let peering = expected.scope.peering();
        let src = [10, 0, 1, 55].into();
        let dst = [10, 0, 2, 30].into();
        let verified = grant.clone().verify().unwrap();
        let check = |e: &TransitExpectation| {
            let result = grant.authorize(e, peer, peering, src, dst, 100);
            assert_eq!(
                result.is_ok(),
                verified.authorize(e, peer, peering, src, dst, 100).is_ok()
            );
            result
        };
        check(&expected).unwrap();
        assert!(
            grant
                .authorize(&expected, [5; 32], peering, src, dst, 100)
                .is_err()
        );
        assert!(
            grant
                .authorize(&expected, peer, [1; 16], src, dst, 100)
                .is_err()
        );
        assert!(
            grant
                .authorize(&expected, peer, peering, dst, src, 100)
                .is_err()
        );
        assert!(
            grant
                .authorize(&expected, peer, peering, src, src, 100)
                .is_err()
        );
        for wall in [99, 400] {
            assert!(
                grant
                    .authorize(&expected, peer, peering, src, dst, wall)
                    .is_err()
            );
        }
        for revision in [None, Some(6), Some(8)] {
            assert!(
                check(&TransitExpectation {
                    revision,
                    ..expected
                })
                .is_err()
            );
        }
        assert!(
            check(&TransitExpectation {
                ticket_revision: 13,
                ..expected
            })
            .is_err()
        );
        assert!(
            check(&TransitExpectation {
                issuer: grant.subject,
                ..expected
            })
            .is_err()
        );
        let mut other = expected;
        let mut pair = other.scope.pair.bytes();
        pair[31] ^= 1;
        other.scope.pair = NetworkPairId::from_bytes(pair);
        assert!(check(&other).is_err());
        let mut forged = grant;
        forged.signature[0] ^= 1;
        assert!(matches!(
            forged.authorize(&expected, peer, peering, src, dst, 100),
            Err(Error::Rpc(RpcFailure::TransitSignatureDenied))
        ));
    }
}
