//! Read-only management RPC on the existing local control boundary.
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
        "connectivity.status" => {
            if !request
                .params
                .as_object()
                .expect("checked object")
                .is_empty()
            {
                return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
            }
            super::connectivity::status(node, now)
        }
        "management.head" | "management.op_status" => {
            let Some(state) = node
                .management_state()
                .filter(|state| !state.is_unavailable())
            else {
                return Some(error(
                    id,
                    "MANAGEMENT_UNAVAILABLE",
                    "Management unavailable",
                ));
            };
            if !node.management_ready() {
                return Some(error(
                    id,
                    "MANAGEMENT_UNAVAILABLE",
                    "Management unavailable",
                ));
            }
            let (seq, commit_id) = state.head();
            let head = json!({
                "network": hex(&state.network()),
                "epoch": state.epoch().to_string(),
                "seq": seq.to_string(),
                "commit_id": hex(&commit_id),
                "digest": match state.digest() {
                    Ok(digest) => hex(&digest),
                    Err(_) => return Some(error(id, "INTERNAL", "Management digest unavailable")),
                },
                "ready": true,
            });
            if request.method == "management.head" {
                if !request
                    .params
                    .as_object()
                    .expect("checked object")
                    .is_empty()
                {
                    return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
                }
                head
            } else {
                let params = request.params.as_object().expect("checked object");
                let op_id = params
                    .get("op_id")
                    .and_then(Value::as_str)
                    .and_then(|value| super::runtime::decode::<32>(value).ok());
                let Some(op_id) = op_id.filter(|_| params.len() == 1) else {
                    return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
                };
                let sequence = state.op_sequence(&op_id);
                let commit = sequence.and_then(|seq| {
                    state.commit_id(seq).map(
                        |commit_id| json!({"seq": seq.to_string(), "commit_id": hex(&commit_id)}),
                    )
                });
                json!({"op_id": hex(&op_id), "state": if sequence.is_some() { "committed" } else { "unknown" }, "commit": commit,
                    "materialized": sequence.is_some() && node.management_ready(),
                    "business_materialized": sequence.is_some() && node.managed_business_ready(), "head": head})
            }
        }
        "members.get" | "acl.evaluate" => {
            let Some(state) = node
                .management_state()
                .filter(|state| !state.is_unavailable())
            else {
                return Some(error(
                    id,
                    "MANAGEMENT_UNAVAILABLE",
                    "Management unavailable",
                ));
            };
            if !node.management_ready() {
                return Some(error(
                    id,
                    "MANAGEMENT_UNAVAILABLE",
                    "Management unavailable",
                ));
            }
            let at = match super::runtime::wall() {
                Ok(at) => at,
                Err(_) => return Some(error(id, "INTERNAL", "Clock unavailable")),
            };
            let (seq, commit_id) = state.head();
            let head = json!({"seq":seq.to_string(),"commit_id":hex(&commit_id)});
            let params = request.params.as_object().expect("checked object");
            if request.method == "members.get" {
                let member_id = params
                    .get("node")
                    .and_then(Value::as_str)
                    .and_then(|value| super::runtime::decode::<32>(value).ok());
                let Some(member_id) = member_id.filter(|_| params.len() == 1) else {
                    return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
                };
                let Some(member) = state.member(&member_id, at) else {
                    return Some(error(id, "NOT_FOUND", "Member not found"));
                };
                json!({"head":head,"member":{"node":hex(&member.node),"expires":member.expires.to_string(),"relay":member.relay,"data":member.data,"op":hex(&member.op)}})
            } else {
                let subject = params
                    .get("subject")
                    .and_then(Value::as_str)
                    .and_then(|value| super::runtime::decode::<32>(value).ok());
                let resource = params
                    .get("resource")
                    .and_then(Value::as_str)
                    .and_then(|value| super::runtime::decode::<16>(value).ok());
                let (Some(subject), Some(resource)) = (subject, resource) else {
                    return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
                };
                if params.len() != 2 {
                    return Some(error(id, "INVALID_ARGUMENT", "Invalid parameters"));
                }
                let verdict = match state.acl(&subject, &resource, at) {
                    bee_core::management::Access::Allow => "allow",
                    bee_core::management::Access::Deny => "deny",
                    bee_core::management::Access::Absent => "absent",
                };
                json!({"head":head,"verdict":verdict})
            }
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
    fn management_head_and_unknown_operation_reflect_real_state() {
        let limits = crate::Limits {
            memory_bytes: crate::Limits::default().memory_bytes + crate::management::MEMORY_BOUND,
            ..Default::default()
        };
        let mut lab = crate::autonomy::tests::Lab::with_limits(1, true, limits);
        let root = bee_core::identity::Identity::generate().unwrap();
        let node = &mut lab.nodes[0];
        node.enable_management(
            crate::management::Config {
                state_file: lab.dir.join("rpc-management.state"),
                governance_public: root.public(),
                epoch: 1,
                realm: [1; 16],
                initialize: true,
            },
            None,
            1000,
            0,
        )
        .unwrap();
        assert!(node.management_ready());
        let head = dispatch(
            br#"{"v":1,"id":"head","method":"management.head","params":{}}"#,
            node,
            0,
        )
        .unwrap();
        assert_eq!(head["result"]["seq"], "0");
        assert_eq!(
            head["result"]["digest"],
            hex(&node.management_state().unwrap().digest().unwrap())
        );
        let op_id = "01".repeat(32);
        let request =
            json!({"v":1,"id":"op","method":"management.op_status","params":{"op_id":op_id}});
        let status = dispatch(&serde_json::to_vec(&request).unwrap(), node, 0).unwrap();
        assert_eq!(status["result"]["state"], "unknown");
        assert_eq!(status["result"]["materialized"], false);
        assert_eq!(status["result"]["commit"], Value::Null);
        let request = json!({"v":1,"id":"acl","method":"acl.evaluate","params":{"subject":"01".repeat(32),"resource":"02".repeat(16)}});
        let acl = dispatch(&serde_json::to_vec(&request).unwrap(), node, 0).unwrap();
        assert_eq!(acl["result"]["verdict"], "absent");
        let request =
            json!({"v":1,"id":"member","method":"members.get","params":{"node":"01".repeat(32)}});
        let member = dispatch(&serde_json::to_vec(&request).unwrap(), node, 0).unwrap();
        assert_eq!(member["error"]["code"], "NOT_FOUND");
        crate::runtime::handle()
            .block_on(node.shutdown_management())
            .unwrap();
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
