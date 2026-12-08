//! Decode the bridge-only upstream selector without weakening RPC validation.
use bee_apiary_core::{
    ErrorCode,
    rpc::{self, Request, Response},
};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{collections::BTreeSet, fmt};

struct Envelope {
    upstream: Option<String>,
    request: Vec<u8>,
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnvelopeVisitor;
        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = Envelope;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bridge request object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Envelope, M::Error> {
                let mut keys = BTreeSet::new();
                let mut upstream = None;
                let mut body = String::from("{");
                let mut first = true;
                while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    let canonical = if key == "idempotencyKey" {
                        "idempotency_key"
                    } else {
                        key.as_str()
                    };
                    if !keys.insert(canonical.to_owned()) {
                        return Err(de::Error::custom("duplicate request field"));
                    }
                    if key == "upstreamId" {
                        upstream = Some(
                            serde_json::from_str::<String>(value.get())
                                .map_err(de::Error::custom)?,
                        );
                    } else {
                        if !first {
                            body.push(',');
                        }
                        first = false;
                        body.push_str(
                            &serde_json::to_string(canonical).map_err(de::Error::custom)?,
                        );
                        body.push(':');
                        body.push_str(value.get());
                    }
                }
                body.push('}');
                Ok(Envelope {
                    upstream,
                    request: body.into_bytes(),
                })
            }
        }
        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

pub(crate) fn decode(body: &[u8]) -> Result<(Option<String>, Request), Response> {
    if body.len() > rpc::MAX_INPUT {
        return Err(Response::error(
            None,
            ErrorCode::RequestTooLarge,
            "The request exceeds the input limit",
        ));
    }
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|_| Response::error(None, ErrorCode::InvalidArgument, "Invalid bridge request"))?;
    let request = rpc::decode_request(&envelope.request).map_err(Response::from)?;
    Ok((envelope.upstream, request))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selectors_do_not_weaken_rpc_validation() {
        let (upstream, request) = decode(br#"{"v":1,"id":"x","upstreamId":"home","method":"node.status","params":{},"idempotencyKey":"0123456789abcdef"}"#).unwrap();
        assert_eq!(upstream.as_deref(), Some("home"));
        assert!(request.idempotency_key().is_some());
        assert!(decode(br#"{"v":1,"id":"x","upstreamId":"a","upstreamId":"b","method":"node.status","params":{}}"#).is_err());
        assert!(
            decode(br#"{"v":1,"id":"x","method":"node.status","params":{"x":1,"x":2}}"#).is_err()
        );
        assert!(decode(br#"{"v":1,"id":"x","method":"node.status","params":{},"idempotencyKey":"0123456789abcdef","idempotency_key":"0123456789abcdef"}"#).is_err());
    }
}
