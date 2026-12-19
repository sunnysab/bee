//! End-to-end multicast content encryption and publisher authentication.
use crate::{
    Error, NetworkId, NodeId, Result,
    identity::{self, Identity},
    random,
};
use bee_wire::multicast::{self, Frame};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// Authenticated stream and tree context, obtained from the installed plan.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Context {
    pub network: NetworkId,
    pub domain: u32,
    pub publisher: NodeId,
    pub publisher_boot: [u8; 16],
    pub source: IpAddr,
    pub group: IpAddr,
    pub protocol: u8,
    pub flow_tag: u32,
    pub plan: u64,
    pub tree: u8,
}

impl Context {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.publisher == [0; 32]
            || self.publisher_boot == [0; 16]
            || self.tree >= 16
            || self.plan == 0
            || self.protocol != 17
            || !(self.group.is_multicast()
                || matches!(self.group, IpAddr::V4(v) if !v.is_unspecified()))
        {
            return Err(Error::Multicast(crate::MulticastError::ProtectionContext));
        }
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.domain.to_be_bytes());
        out.extend_from_slice(&self.publisher);
        out.extend_from_slice(&self.publisher_boot);
        match (self.source, self.group) {
            (IpAddr::V4(source), IpAddr::V4(group)) => {
                out.push(4);
                out.extend_from_slice(&source.octets());
                out.extend_from_slice(&group.octets());
            }
            (IpAddr::V6(source), IpAddr::V6(group)) => {
                out.push(6);
                out.extend_from_slice(&source.octets());
                out.extend_from_slice(&group.octets());
            }
            _ => return Err(Error::Multicast(crate::MulticastError::ProtectionContext)),
        }
        out.push(self.protocol);
        out.extend_from_slice(&self.flow_tag.to_be_bytes());
        out.extend_from_slice(&self.plan.to_be_bytes());
        out.push(self.tree);
        Ok(out)
    }
}

/// Bounded replay state. Authenticate the frame before committing its sequence.
#[derive(Default)]
pub struct ReplayWindow(crate::replay::Replay);

impl ReplayWindow {
    pub fn allows(&self, sequence: u64) -> bool {
        self.0.allows(sequence)
    }
    pub fn commit(&mut self, sequence: u64) -> bool {
        self.0.commit(sequence)
    }
}

/// A content key belongs to one stream and content epoch. Never log or serialize it.
/// Callers must never reuse an (epoch, sequence) pair under the same key, including
/// across trees and plan changes.
pub struct ContentKey {
    raw: Zeroizing<[u8; 32]>,
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    cipher: aws_lc_rs::aead::LessSafeKey,
}

impl ContentKey {
    pub fn generate() -> Result<Self> {
        Self::from_bytes(Zeroizing::new(random()?))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.raw
    }
    pub(crate) fn from_bytes(raw: Zeroizing<[u8; 32]>) -> Result<Self> {
        #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
        let cipher = {
            use aws_lc_rs::aead::{CHACHA20_POLY1305, LessSafeKey, UnboundKey};
            LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &raw[..])
                    .map_err(|_| Error::Multicast(crate::MulticastError::KeySetup))?,
            )
        };
        Ok(Self {
            raw,
            #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
            cipher,
        })
    }

    /// Returns a frame without its per-hop tag, initially addressed to label 1.
    pub fn seal(
        &self,
        identity: &Identity,
        context: &Context,
        epoch: u32,
        sequence: u64,
        packet: &[u8],
    ) -> Result<Vec<u8>> {
        if identity.id() != context.publisher {
            return Err(Error::Multicast(crate::MulticastError::PublisherMismatch));
        }
        if epoch == 0 {
            return Err(Error::Multicast(crate::MulticastError::InvalidEpoch));
        }
        crate::session::validate_ip(packet)?;
        if packet.len() + multicast::OVERHEAD > bee_wire::DATA_FRAME_MAX {
            return Err(Error::Transport(crate::TransportError::MtuTooSmall));
        }
        let aad = aad(context, epoch, sequence)?;
        let mut out = Vec::with_capacity(multicast::OVERHEAD + packet.len());
        out.push(multicast::DATA_PREFIX);
        out.push(8);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(packet);
        let tag = seal_aead(
            self,
            nonce(epoch, sequence),
            &aad,
            &mut out[multicast::HEADER_LEN..],
        )?;
        out.extend_from_slice(&tag);
        let input = signature_input(&aad, &out[multicast::HEADER_LEN..], &[]);
        out.extend_from_slice(&identity.sign(&input));
        Ok(out)
    }

    /// Verifies the publisher before opening content; callers must separately
    /// enforce replay, authorization and inner packet policy before delivery.
    pub fn open(
        &self,
        publisher_public: &[u8; 32],
        context: &Context,
        whole_frame: &[u8],
    ) -> Result<Vec<u8>> {
        let frame = Frame::decode(whole_frame, bee_wire::DATA_FRAME_MAX)?;
        verify_frame(publisher_public, context, &frame)?;
        let aad = aad(context, frame.content_epoch, frame.sequence)?;
        let mut encrypted = Vec::with_capacity(frame.ciphertext.len() + bee_wire::TAG_LEN);
        encrypted.extend_from_slice(frame.ciphertext);
        encrypted.extend_from_slice(frame.content_tag);
        let packet = open_aead(
            self,
            nonce(frame.content_epoch, frame.sequence),
            &aad,
            &encrypted,
        )?;
        crate::session::validate_ip(&packet)?;
        Ok(packet)
    }
}

/// Verifies publisher identity and immutable content without the content key.
pub fn verify_source(
    publisher_public: &[u8; 32],
    context: &Context,
    whole_frame: &[u8],
) -> Result<()> {
    let frame = Frame::decode(whole_frame, bee_wire::DATA_FRAME_MAX)?;
    verify_frame(publisher_public, context, &frame)
}

fn verify_frame(public: &[u8; 32], context: &Context, frame: &Frame<'_>) -> Result<()> {
    if identity::node_id(public) != context.publisher {
        return Err(Error::Multicast(crate::MulticastError::PublisherMismatch));
    }
    let aad = aad(context, frame.content_epoch, frame.sequence)?;
    identity::verify_signature(
        public,
        &signature_input(&aad, frame.ciphertext, frame.content_tag),
        frame.signature,
    )
}

fn aad(context: &Context, epoch: u32, sequence: u64) -> Result<Vec<u8>> {
    if epoch == 0 {
        return Err(Error::Multicast(crate::MulticastError::InvalidEpoch));
    }
    if sequence >> multicast::COUNTER_BITS != u64::from(context.tree)
        || sequence & multicast::COUNTER_MAX == 0
    {
        return Err(Error::Multicast(crate::MulticastError::InvalidSequence));
    }
    let mut out = b"mesh-multicast-content-v1\0".to_vec();
    out.extend_from_slice(&context.encode()?);
    out.push(multicast::DATA_PREFIX);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    Ok(out)
}

fn signature_input(aad: &[u8], ciphertext: &[u8], tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + aad.len() + ciphertext.len() + tag.len());
    out.extend_from_slice(b"mesh-multicast-signature-v1\0");
    out.extend_from_slice(aad);
    out.extend_from_slice(ciphertext);
    out.extend_from_slice(tag);
    out
}

fn nonce(epoch: u32, sequence: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&epoch.to_be_bytes());
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
fn seal_aead(key: &ContentKey, nonce: [u8; 12], aad: &[u8], data: &mut [u8]) -> Result<[u8; 16]> {
    use aws_lc_rs::aead::{Aad, Nonce};
    let tag = key
        .cipher
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), data)
        .map_err(|_| Error::Multicast(crate::MulticastError::Encryption))?;
    Ok(tag.as_ref().try_into().expect("fixed tag"))
}

#[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
fn open_aead(key: &ContentKey, nonce: [u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::aead::{Aad, Nonce};
    let mut out = data.to_vec();
    let len = key
        .cipher
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut out,
        )
        .map_err(|_| Error::Multicast(crate::MulticastError::Authentication))?
        .len();
    out.truncate(len);
    Ok(out)
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
fn seal_aead(key: &ContentKey, nonce: [u8; 12], aad: &[u8], data: &mut [u8]) -> Result<[u8; 16]> {
    use chacha20poly1305::{
        ChaCha20Poly1305,
        aead::{AeadInOut, KeyInit},
    };
    ChaCha20Poly1305::new((&*key.raw).into())
        .encrypt_inout_detached(&nonce.into(), aad, data.into())
        .map(Into::into)
        .map_err(|_| Error::Multicast(crate::MulticastError::Encryption))
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
fn open_aead(key: &ContentKey, nonce: [u8; 12], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::{
        ChaCha20Poly1305,
        aead::{Aead, KeyInit, Payload},
    };
    ChaCha20Poly1305::new((&*key.raw).into())
        .decrypt(&nonce.into(), Payload { msg: data, aad })
        .map_err(|_| Error::Multicast(crate::MulticastError::Authentication))
}
