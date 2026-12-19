//! 按摘要保存跨网声明正文；治理记录仍只携带摘要。
//!
//! 本类型不授予权限。调用方须独立验证声明签名、签发者、版本和治理批准，
//! 并在发布任何授权状态之前持久化更新后的内容库。

use crate::peering::{EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration};
use crate::{Error, Result};
use std::collections::BTreeMap;

/// 每个内容库最多保存的声明数。
pub const MAX_PEERING_CONTENT: usize = 32;
/// 内容库的最大编码字节数。
pub const MAX_PEERING_CONTENT_BYTES: usize =
    6 + MAX_PEERING_CONTENT * (32 + 2 + EXPORT_DECLARATION_MAX_BYTES);
const BAD: Error = Error::Decode(crate::DecodeError::InvalidValue {
    field: "peering content store",
    reason: "invalid declaration, digest or store encoding",
});

/// 对完整的规范声明编码计算内容地址。
pub fn peering_content_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// 有界、可序列化的声明正文集合。
#[derive(Clone, Default)]
pub struct PeeringContentStore {
    entries: BTreeMap<[u8; 32], Vec<u8>>,
}

impl PeeringContentStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 仅接受规范声明和与其编码相符的摘要；不验证签发者资格。
    pub fn insert(&mut self, digest: [u8; 32], bytes: &[u8]) -> Result<()> {
        if bytes.len() > EXPORT_DECLARATION_MAX_BYTES || peering_content_digest(bytes) != digest {
            return Err(BAD);
        }
        let declaration = ExportDeclaration::decode(bytes)?;
        if declaration.encode()? != bytes {
            return Err(BAD);
        }
        if !self.entries.contains_key(&digest) && self.entries.len() == MAX_PEERING_CONTENT {
            return Err(Error::Invalid("PEERING_CONTENT_CAPACITY"));
        }
        self.entries.insert(digest, bytes.to_vec());
        Ok(())
    }

    pub fn get(&self, digest: &[u8; 32]) -> Option<&[u8]> {
        self.entries.get(digest).map(Vec::as_slice)
    }

    /// 编码为 `PEC1 | count:u16 | (digest[32] | len:u16 | body)*`。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"PEC1".to_vec();
        out.extend((self.entries.len() as u16).to_be_bytes());
        for (digest, bytes) in &self.entries {
            out.extend(digest);
            out.extend((bytes.len() as u16).to_be_bytes());
            out.extend(bytes);
        }
        out
    }

    /// 恢复时重新检查数量、正文格式和摘要，拒绝截断和尾随数据。
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 || bytes.len() > MAX_PEERING_CONTENT_BYTES || &bytes[..4] != b"PEC1" {
            return Err(BAD);
        }
        let count = u16::from_be_bytes(bytes[4..6].try_into().map_err(|_| BAD)?) as usize;
        if count > MAX_PEERING_CONTENT {
            return Err(BAD);
        }
        let mut pos = 6usize;
        let mut store = Self::new();
        for _ in 0..count {
            let header = bytes.get(pos..pos.checked_add(34).ok_or(BAD)?).ok_or(BAD)?;
            let digest: [u8; 32] = header[..32].try_into().map_err(|_| BAD)?;
            let len = u16::from_be_bytes(header[32..].try_into().map_err(|_| BAD)?) as usize;
            pos += 34;
            let end = pos.checked_add(len).ok_or(BAD)?;
            let body = bytes.get(pos..end).ok_or(BAD)?;
            if store.entries.contains_key(&digest) {
                return Err(BAD);
            }
            store.insert(digest, body)?;
            pos = end;
        }
        if pos != bytes.len() {
            return Err(BAD);
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::peering::{AddressScope, GrantPurpose};

    fn declaration() -> Vec<u8> {
        let issuer = Identity::fixture([7; 32], [8; 32], [9; 32]);
        ExportDeclaration {
            publisher: [1; 6],
            publisher_root: Identity::fixture([1; 32], [0; 32], [0; 32]).public(),
            recipient: [2; 6],
            recipient_root: Identity::fixture([2; 32], [0; 32], [0; 32]).public(),
            version: 1,
            issuer: issuer.public(),
            generation: 1,
            not_before: 1,
            expires: 100,
            gateways: vec![],
            scope: AddressScope::default(),
            credential_issuers: vec![],
            direction: GrantPurpose::PublisherToRecipient,
            signature: [0; 64],
        }
        .sign(&issuer)
        .unwrap()
        .encode()
        .unwrap()
    }

    #[test]
    fn peering_content_round_trip() {
        let body = declaration();
        let digest = peering_content_digest(&body);
        let mut store = PeeringContentStore::new();
        store.insert(digest, &body).unwrap();
        let recovered = PeeringContentStore::decode(&store.encode()).unwrap();
        assert_eq!(recovered.get(&digest), Some(body.as_slice()));
        assert_eq!(recovered.get(&[0; 32]), None);
    }

    #[test]
    fn peering_content_rejects_digest_mismatch_and_corruption() {
        let body = declaration();
        let mut store = PeeringContentStore::new();
        assert!(store.insert([0; 32], &body).is_err());
        store.insert(peering_content_digest(&body), &body).unwrap();
        let mut image = store.encode();
        *image.last_mut().unwrap() ^= 1;
        assert!(PeeringContentStore::decode(&image).is_err());
    }
}
