//! Minimal read-only management RPC on the existing local control boundary.
//!
//! This does not provide the separate principal authentication or authorization described in
//! the management API design. No mutating method is exposed here.
use crate::Node;
use serde::Deserialize;
use serde_json::{Value, json};

use super::runtime::hex;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    v: u8,
    id: String,
    method: String,
    params: Value,
    #[serde(default)]
    idempotency_key: Option<String>,
}

fn error(id: Value, code: &'static str, message: &'static str) -> Value {
    json!({"v": 1, "id": id, "error": {"code": code, "message": message, "retryable": false}})
}

/// Returns a response only for requests selecting the versioned envelope. Parsing the
/// envelope again with serde rejects duplicate and unknown top-level fields.
pub(super) fn dispatch(bytes: &[u8], node: &mut Node, now: u64) -> Option<Value> {
    let envelope: Value = serde_json::from_slice(bytes).ok()?;
    envelope.as_object()?.get("v")?;
    let request: Request = match serde_json::from_slice(bytes) {
        Ok(request) => request,
        Err(_) => return Some(error(Value::Null, "INVALID_ARGUMENT", "Invalid request")),
    };
    let id = json!(request.id);
    if request.v != 1
        || request.id.is_empty()
        || !request.params.is_object()
        || request.idempotency_key.as_ref().is_some_and(|key| {
            !(16..=128).contains(&key.len())
                || !key.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        })
    {
        return Some(error(id, "INVALID_ARGUMENT", "Invalid request"));
    }
    let result = match request.method.as_str() {
        "node.status" => {
            if !request
                .params
                .as_object()
                .expect("checked object")
                .is_empty()
            {
                return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
            }
            let head = node.management_state().map(|state| {
                let (sequence, commit_id) = state.head();
                json!({"seq": sequence.to_string(), "commit_id": hex(&commit_id)})
            });
            json!({
                "node_id": hex(&node.id()),
                "network_id": hex(&node.trust.network),
                "ready": true,
                "management_ready": node.management_ready(),
                "business_materialized": node.managed_business_ready(),
                "head": head,
                "connectivity_summary": super::connectivity::status(node, now),
            })
        }
        _ => return Some(error(id, "UNSUPPORTED", "Method not implemented")),
    };
    Some(json!({"v": 1, "id": id, "result": result}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_versioned_requests_are_dispatched_and_writes_are_refused() {
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        assert!(dispatch(br#"{"op":"status"}"#, node, 0).is_none());
        let response = dispatch(
            br#"{"v":1,"id":"a","method":"node.status","params":{}}"#,
            node,
            0,
        )
        .unwrap();
        assert_eq!(response["id"], "a");
        assert_eq!(response["result"]["node_id"], hex(&node.id()));
        assert_eq!(response["result"]["network_id"], hex(&node.trust.network));
        for method in ["node.stop", "management.submit_op", "config.reload"] {
            let request = json!({"v":1,"id":"b","method":method,"params":{},"idempotency_key":"0123456789abcdef"});
            let response = dispatch(&serde_json::to_vec(&request).unwrap(), node, 0).unwrap();
            assert_eq!(response["error"]["code"], "UNSUPPORTED");
        }
    }

    #[test]
    fn socket_roundtrip_uses_existing_control_boundary() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "bee-rpc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("member.sock");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let mut lab = crate::autonomy::tests::Lab::new(1);
                let node = &mut lab.nodes[0];
                let mut server = super::super::control::Server::bind(&path).unwrap();
                let client_path = path.clone();
                let client = tokio::spawn(async move {
                    super::super::control::client(
                        &client_path,
                        r#"{"v":1,"id":"socket-test","method":"node.status","params":{}}"#,
                    )
                    .await
                    .unwrap()
                });
                let request = server.receiver.recv().await.unwrap().unwrap();
                let response = dispatch(&request.bytes, node, 0).unwrap();
                request.reply.send(response).unwrap();
                let response = client.await.unwrap();
                assert_eq!(response["id"], "socket-test");
                assert_eq!(response["result"]["node_id"], hex(&node.id()));
                server.close().await.unwrap();
                assert!(!path.exists());
            });
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn malformed_envelopes_and_status_parameters_are_rejected() {
        let mut lab = crate::autonomy::tests::Lab::new(1);
        let node = &mut lab.nodes[0];
        for request in [
            r#"{"v":1,"v":1,"id":"a","method":"node.status","params":{}}"#,
            r#"{"v":1,"id":"a","id":"b","method":"node.status","params":{}}"#,
            r#"{"v":1,"id":"a","method":"node.status","params":{},"op":"stop"}"#,
            r#"{"v":2,"id":"a","method":"node.status","params":{}}"#,
            r#"{"v":1,"id":"a","method":"node.status","params":{"extra":true}}"#,
            r#"{"v":1,"id":"a","method":"node.status","params":null}"#,
        ] {
            let response = dispatch(request.as_bytes(), node, 0).unwrap();
            assert_eq!(response["error"]["code"], "INVALID_ARGUMENT", "{request}");
        }
    }
}
