//! Stateless source reachability cookies; successful validation does not grant membership.
use crate::{Error, PathId, Result, hop::mac, random};
use bee_wire::cookie::Retry;
use hmac::Mac;
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub struct CookieKeys {
    current: Zeroizing<[u8; 32]>,
    previous: Option<Zeroizing<[u8; 32]>>,
}

impl CookieKeys {
    pub fn new() -> Result<Self> {
        Ok(Self {
            current: Zeroizing::new(random()?),
            previous: None,
        })
    }

    /// Scheduling belongs to the listener; only one previous generation is retained.
    pub fn rotate(&mut self) -> Result<()> {
        let next = Zeroizing::new(random()?);
        self.previous = Some(std::mem::replace(&mut self.current, next));
        Ok(())
    }

    /// `scope` 是 32 字节会话作用域：成员流量是补零的短网络编号，跨网对等是配对上下文。
    pub fn retry(
        &self,
        scope: [u8; 32],
        source: SocketAddr,
        handshake: PathId,
        now: u64,
    ) -> Result<Retry> {
        let bucket = time_bucket(now).ok_or(Error::Invalid("COOKIE_TIME_OVERFLOW"))?;
        if source.port() == 0 {
            return Err(crate::DecodeError::ZeroField {
                field: "cookie source port",
            }
            .into());
        }
        if handshake == [0; 16] {
            return Err(crate::DecodeError::ZeroField {
                field: "cookie handshake",
            }
            .into());
        }
        let cookie = cookie_mac(&self.current, scope, source, handshake, bucket)
            .finalize()
            .into_bytes();
        Ok(Retry {
            handshake,
            bucket,
            cookie: cookie[..16].try_into().expect("fixed size"),
        })
    }

    /// SIGNAL carries only the tag; test both permitted time buckets and key generations.
    pub fn verify(
        &self,
        scope: [u8; 32],
        source: SocketAddr,
        handshake: PathId,
        cookie: &[u8; 16],
        now: u64,
    ) -> bool {
        let Some(bucket) = time_bucket(now) else {
            return false;
        };
        if source.port() == 0 || handshake == [0; 16] || *cookie == [0; 16] {
            return false;
        }
        let mut valid = false;
        for key in std::iter::once(&self.current).chain(self.previous.iter()) {
            for bucket in std::iter::once(bucket).chain(bucket.checked_sub(1)) {
                valid |= cookie_mac(key, scope, source, handshake, bucket)
                    .verify_truncated_left(cookie)
                    .is_ok();
            }
        }
        valid
    }
}

fn time_bucket(now: u64) -> Option<u32> {
    (now / 10).try_into().ok()
}

fn cookie_mac(
    key: &[u8; 32],
    scope: [u8; 32],
    source: SocketAddr,
    handshake: PathId,
    bucket: u32,
) -> hmac::Hmac<sha2::Sha256> {
    let (family, ip) = match source.ip() {
        IpAddr::V4(ip) => {
            let mut out = [0; 16];
            out[12..].copy_from_slice(&ip.octets());
            (4, out)
        }
        IpAddr::V6(ip) => (6, ip.octets()),
    };
    mac(
        key,
        &[
            b"mesh-cookie-v1\0",
            &scope,
            &[family],
            &ip,
            &source.port().to_be_bytes(),
            &handshake,
            &bucket.to_be_bytes(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope(network: [u8; 6]) -> [u8; 32] {
        crate::SessionScope::Member(network).bytes()
    }
    fn keys() -> CookieKeys {
        CookieKeys {
            current: Zeroizing::new(std::array::from_fn(|i| i as u8)),
            previous: None,
        }
    }

    #[test]
    fn cookie_retry_matches_published_vector() {
        let keys = keys();
        let source = "203.0.113.9:40000".parse().unwrap();
        let retry = keys
            .retry(scope([0x11; 6]), source, [1; 16], 1_700_000_000)
            .unwrap();
        let expected =
            "434f4f4b0101010101010101010101010101010101010a21fe80d0be16196566a070821e064e8c533a23";
        let frame = retry.encode().unwrap();
        for (index, byte) in frame.iter().enumerate() {
            assert_eq!(
                *byte,
                u8::from_str_radix(&expected[index * 2..index * 2 + 2], 16).unwrap()
            );
        }
        assert!(keys.verify(
            scope([0x11; 6]),
            source,
            [1; 16],
            &retry.cookie,
            1_700_000_000
        ));
        assert!(keys.verify(
            scope([0x11; 6]),
            source,
            [1; 16],
            &retry.cookie,
            1_700_000_010
        ));
        assert!(!keys.verify(
            scope([0x11; 6]),
            source,
            [1; 16],
            &retry.cookie,
            1_700_000_020
        ));
        assert!(!keys.verify(
            scope([0x11; 6]),
            source,
            [1; 16],
            &retry.cookie,
            1_699_999_990
        ));
        for other in [
            "203.0.113.9:40001",
            "203.0.113.10:40000",
            "[2001:db8::9]:40000",
        ] {
            assert!(!keys.verify(
                scope([0x11; 6]),
                other.parse().unwrap(),
                [1; 16],
                &retry.cookie,
                1_700_000_000
            ));
        }
        assert!(!keys.verify(
            scope([0x12; 6]),
            source,
            [1; 16],
            &retry.cookie,
            1_700_000_000
        ));
        assert!(!keys.verify(
            scope([0x11; 6]),
            source,
            [2; 16],
            &retry.cookie,
            1_700_000_000
        ));
    }

    #[test]
    fn accepts_only_current_and_previous_key_generations() {
        let mut keys = keys();
        let source = "[2001:db8::1]:40000".parse().unwrap();
        let retry = keys.retry(scope([1; 6]), source, [1; 16], 100).unwrap();
        keys.rotate().unwrap();
        assert!(keys.verify(scope([1; 6]), source, [1; 16], &retry.cookie, 100));
        keys.rotate().unwrap();
        assert!(!keys.verify(scope([1; 6]), source, [1; 16], &retry.cookie, 100));
        assert!(!keys.verify(scope([1; 6]), source, [1; 16], &[0; 16], 100));
        assert!(
            keys.retry(scope([1; 6]), source, [1; 16], u64::MAX)
                .is_err()
        );
    }
}
