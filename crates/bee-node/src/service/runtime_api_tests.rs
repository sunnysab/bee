use super::super::{
    control::{self, AdminAccess},
    local_protocol::{self, Command as LocalCommand},
    mgmt_api::{Context, Dispatcher, parse_decoded},
    reload::Reload,
    request_journal::Journal,
};
use super::*;
use crate::{
    autonomy::tests::Lab,
    management_rpc::{Hex, OpDto, decode_base64, signing_input_base64},
};
use bee_core::{
    identity::node_id,
    management::{self as gov, Action, AddMember, Op, OperationClaims, PERMANENT, RemoveMember, State},
    membership::TicketClaims,
};
use sha2::Digest;
use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

const WALL: u64 = 1003;
const NOW: u64 = 3500;
const NET: [u8; 6] = [7; 6];
const KEY: &str = "durable-request-key";

const METHODS: [(&str, bool); 24] = [
    ("connectivity.mapping_set", true),
    ("connectivity.dht_set", true),
    ("connectivity.seeds_replace", true),
    ("members.add", true),
    ("members.remove", true),
    ("tickets.inspect", false),
    ("tickets.admit", true),
    ("peering.install_access_credential", true),
    ("peering.install_revocation", true),
    ("peering.install_issuer_delegation", true),
    ("peering.set_bootstrap_endpoint", true),
    ("peering.set_rendezvous_endpoint", true),
    ("peering.remove_bootstrap_endpoint", true),
    ("peering.set_dht", true),
    ("tickets.issue", true),
    ("tickets.revoke", true),
    ("rejoin.prepare", true),
    ("rejoin.import", true),
    ("requests.get", false),
    ("guest.bundle", false),
    ("guest.resource", false),
    ("node.bench_start", true),
    ("node.bench_status", false),
    ("observability.nodes", false),
];

fn envelope(method: &str, params: Value, key: Option<&str>) -> Value {
    let mut result = json!({"v":1,"id":"contract","method":method,"params":params});
    if let Some(key) = key {
        result["idempotency_key"] = json!(key);
    }
    result
}

fn check_error(response: &Value, code: &str) {
    assert_eq!(response["error"]["code"], code, "unexpected response: {response}");
}

fn add(node: NodeId) -> Action {
    Action::AddMember(AddMember {
        group: None,
        node,
        expires: PERMANENT,
        relay: true,
        data: true,
    })
}

fn proposal(root: &Identity, seq: u64, action: Action) -> Op {
    Op::signed(
        root,
        OperationClaims {
            network: NET,
            epoch: 1,
            author_seq: seq,
            issued: WALL,
            expires: WALL + 60,
            capability_proof: bee_core::management::OpId::NONE,
            parents: vec![],
        },
        action,
    )
    .unwrap()
}

fn seal(state: &mut State, root: &Identity, action: Action) {
    let seq = state.next_root_sequence().unwrap();
    let commit = state.prepare(proposal(root, seq, action), root, WALL).unwrap();
    state.accept(commit).unwrap();
}

fn copy_key(identity: &Identity) -> Identity {
    let mut private = Vec::new();
    identity.write_private(&mut private).unwrap();
    Identity::read_private(&mut private.as_slice()).unwrap()
}

fn ticket(root: &Identity, subject: [u8; 32], revision: u64) -> Ticket {
    Ticket::sign(
        TicketClaims {
            network: NET,
            subject,
            revision,
            not_before: WALL - 1,
            expires: WALL + 600,
            relay: true,
            data: true,
            revoked: false,
        },
        root,
    )
    .unwrap()
}

fn prepared_configs(
    root: &Identity,
    identities: &[Identity],
    dir: &Path,
    extra: &[Action],
) -> (Vec<bee_local_config::management_store::Config>, State) {
    let mut state = State::new(NET, root.public(), 1).unwrap();
    for peer in identities {
        seal(&mut state, root, add(peer.id()));
    }
    for action in extra {
        seal(&mut state, root, action.clone());
    }
    let configs = Lab::management_configs(root, identities, dir, &state);
    (configs, state)
}

fn managed_with(extra: impl FnOnce(&[Identity]) -> Vec<Action>, delegate: bool) -> (Lab, State) {
    let mut prepared = None;
    let mut lab = Lab::with_prepared_management(2, true, crate::Limits::default(), |root, identities, dir| {
        let (configs, state) = prepared_configs(root, identities, dir, &extra(identities));
        prepared = Some(state);
        configs
    });
    for (i, node) in lab.nodes.iter().enumerate() {
        let config = &node.enrollment.as_ref().unwrap().management_config;
        let view = node.access_gate.management_view.as_ref().unwrap();
        assert!(!view.state.is_unavailable());
        assert!(view.ready.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(config.state_file, lab.dir.join(format!("{i}.management")));
        assert_eq!(config.epoch, view.state.epoch());
        assert_eq!(config.realm.as_bytes(), &[1; 16]);
        assert_eq!(config.governance_public, view.state.root());
    }
    if delegate {
        lab.nodes[0].attach_management_signer(copy_key(&lab.root)).unwrap();
    }
    (lab, prepared.unwrap())
}

fn managed(extra: &[Action], delegate: bool) -> (Lab, State) {
    managed_with(|_| extra.to_vec(), delegate)
}

fn make_lab() -> Lab {
    managed(&[], false).0
}

fn dispatcher(lab: &Lab, local: usize, declaration: &str) -> Dispatcher {
    std::fs::set_permissions(&lab.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let source = member_config::Source::parse(lab.dir.join("member.toml"), declaration.as_bytes().to_vec()).unwrap();
    let mut rpc = Dispatcher::new(
        Some(Reload::new(source, vec![None; lab.nodes[local].addresses().unwrap().len()]).unwrap()),
        false,
        "off",
        lab.dir.clone(),
    )
    .unwrap();
    rpc.install_journal(Journal::open(&lab.dir, NET, lab.nodes[local].id()).unwrap());
    rpc
}

fn parse_local(
    bytes: &[u8],
    authorized: bool,
) -> Option<std::result::Result<local_protocol::LocalRequest, bee_control_protocol::proto::Response>> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let request = bee_control_json::request_from_envelope_json(&value).ok()?;
    let wire = bee_control_protocol::encode_request(&request).ok()?;
    let decoded = bee_control_protocol::decode_request(&wire).ok()?;
    local_protocol::parse_decoded(&decoded, authorized)
}

async fn call(
    rpc: &mut Dispatcher,
    node: &mut Node,
    dir: &Path,
    actor: Option<&Identity>,
    local_operator: bool,
    command: Value,
) -> Value {
    let legacy = dir.join("c.sock");
    let admin = dir.join("a.sock");
    let access = actor.map(|actor| AdminAccess {
        network: NET,
        public: actor.public(),
        local_operator,
    });
    let mut server = control::Server::bind_pair(&legacy, access.map(|access| (admin.as_path(), access))).unwrap();
    let raw = command.to_string();
    let client = async {
        if let Some(actor) = actor {
            crate::local_control::fixture::admin_client(&admin, &raw, actor).await
        } else {
            crate::local_control::fixture::client(&legacy, &raw).await
        }
    };
    tokio::pin!(client);
    let input = tokio::select! {
        biased;
        result = &mut client => match result {
            Err(bee_core::Error::Invalid("BAD_CONTROL_COMMAND")) => {
                return json!({
                    "v": 1,
                    "id": command.get("id").cloned().unwrap_or(Value::Null),
                    "error": {
                        "code": "INVALID_ARGUMENT",
                        "reason": "INVALID_ARGUMENT",
                        "message": "Invalid request",
                        "retryable": false,
                    },
                });
            }
            other => panic!("client did not reach owner: {other:?}"),
        },
        input = server.receiver.recv() => input.unwrap().unwrap(),
    };
    let bridge = Bridge::default();
    let mut connectivity = super::super::connectivity::Config::default();
    let mut proxies = BTreeMap::new();
    let mut exposures = BTreeMap::new();
    let mut retiring = RetiringProxies::default();
    let mut context = Context {
        node,
        connectivity: &mut connectivity,
        wall: WALL,
        now: NOW,
        running: Running::new(&mut proxies, &mut exposures, &mut retiring, true, None),
        bridge: &bridge,
    };
    let decoded = input.decoded.as_ref().expect("decoded request");
    match parse_decoded(decoded, input.admin.is_some()).unwrap() {
        Ok(request) => assert!(
            rpc.handle(request, input.reply, input.admin, None, &mut context)
                .is_none()
        ),
        Err(error) => input.reply.send(error).unwrap(),
    }
    let response = loop {
        tokio::select! {
            result = &mut client => break result.unwrap(),
            _ = tokio::time::sleep(Duration::from_millis(1)) => {
                rpc.tick(context.node,WALL,NOW).await;
                if context.node.service_pending() {
                    context.node.flush_service().await.unwrap();
                }
                assert!(rpc.poll_journal(&mut context).await.is_none());
            }
        }
    };
    server.close().await.unwrap();
    response
}

async fn root(lab: &mut Lab, rpc: &mut Dispatcher, method: &str, params: Value, key: Option<&str>) -> Value {
    call(
        rpc,
        &mut lab.nodes[0],
        &lab.dir,
        Some(&lab.root),
        true,
        envelope(method, params, key),
    )
    .await
}

#[test]
fn management_peering_material_installation_uses_committed_relation() {
    use bee_core::peering::authorization::{
        AccessDirection, AccessRequest, PeeringAccessCredential, PeeringRelationId, PeeringRevocation,
        RevocationPurpose,
    };

    let remote_root = Identity::generate().unwrap();
    let stranger = Identity::generate().unwrap();
    let (mut lab, _) = managed(
        &[Action::PutPeeringRelation(gov::PeeringRelation {
            remote_network: [2; 6],
            remote_root: remote_root.public(),
            generation: 1,
            not_before: WALL - 1,
            expires: WALL + 300,
            expected_op: gov::OpId::NONE,
            enabled: true,
        })],
        false,
    );
    let relation = PeeringRelationId::derive(NET, &lab.root.public(), [2; 6], &remote_root.public()).unwrap();
    let request = AccessRequest {
        relation,
        direction: AccessDirection::LocalToRemote,
        initiator: [8; 32],
        target: lab.nodes[0].id(),
        initiator_address: "10.2.0.1".parse().unwrap(),
        target_address: "10.1.0.1".parse().unwrap(),
        protocol: 6,
        source_port: 12000,
        destination_port: 443,
    };
    let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, WALL - 1, WALL + 100)
        .unwrap()
        .sign(&remote_root)
        .unwrap();
    let params = |credential: &PeeringAccessCredential| json!({"credential": signing_input_base64(&credential.encode().unwrap())});
    let mut rpc = dispatcher(&lab, 0, "");
    crate::runtime::handle().block_on(async {
        let method = "peering.install_access_credential";
        let good = params(&credential);
        for (actor, local) in [(&lab.root, false), (&stranger, true)] {
            let response = call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(actor),
                local,
                envelope(method, good.clone(), Some(KEY)),
            )
            .await;
            check_error(&response, "PERMISSION_DENIED");
        }
        let mut mismatch = credential.clone();
        mismatch.issuing_network = [3; 6];
        let response = root(
            &mut lab,
            &mut rpc,
            method,
            params(&mismatch),
            Some("mismatch-network-key"),
        )
        .await;
        assert!(response.get("error").is_some(), "{response}");
        let mut unknown = credential.clone();
        unknown.relation = PeeringRelationId::from_bytes([9; 32]).unwrap();
        let response = root(
            &mut lab,
            &mut rpc,
            method,
            params(&unknown),
            Some("unknown-relation-key"),
        )
        .await;
        assert!(response.get("error").is_some(), "{response}");
        let mut invalid = credential.clone();
        invalid.signature[0] ^= 1;
        let response = root(
            &mut lab,
            &mut rpc,
            method,
            params(&invalid),
            Some("invalid-signature-key"),
        )
        .await;
        assert!(response.get("error").is_some(), "{response}");
        assert!(lab.nodes[0].peering.enforcement.credentials.is_empty());
        let response = root(&mut lab, &mut rpc, method, good.clone(), Some(KEY)).await;
        assert_eq!(response["result"], json!({"accepted": true}));
        assert!(
            lab.nodes[0]
                .peering
                .enforcement
                .credentials
                .contains_key(&credential.digest().unwrap())
        );
        let replay = root(&mut lab, &mut rpc, method, good.clone(), Some(KEY)).await;
        assert_eq!(response["result"], replay["result"]);
        let lookup = root(
            &mut lab,
            &mut rpc,
            "requests.get",
            json!({
                "method": method, "idempotency_key": KEY, "params": good,
            }),
            None,
        )
        .await;
        assert_eq!(lookup["result"]["state"], "succeeded");
        assert_eq!(lookup["result"]["result"], response["result"]);

        let revocation = PeeringRevocation::unsigned(relation, [2; 6], RevocationPurpose::Access, 1, 1)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        let revoked = json!({"revocation": signing_input_base64(&revocation.encode())});
        let method = "peering.install_revocation";
        for (actor, local) in [(&lab.root, false), (&stranger, true)] {
            let response = call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(actor),
                local,
                envelope(method, revoked.clone(), Some(KEY)),
            )
            .await;
            check_error(&response, "PERMISSION_DENIED");
        }
        let mut invalid = revocation.clone();
        invalid.signature[0] ^= 1;
        let params = json!({"revocation": signing_input_base64(&invalid.encode())});
        let response = root(&mut lab, &mut rpc, method, params, Some("invalid-revocation-key")).await;
        assert!(response.get("error").is_some(), "{response}");
        let mut mismatch = revocation.clone();
        mismatch.network = [3; 6];
        let params = json!({"revocation": signing_input_base64(&mismatch.encode())});
        let response = root(&mut lab, &mut rpc, method, params, Some("mismatched-revoke-key")).await;
        assert!(response.get("error").is_some(), "{response}");
        let mut unknown = revocation.clone();
        unknown.relation = PeeringRelationId::from_bytes([9; 32]).unwrap();
        let params = json!({"revocation": signing_input_base64(&unknown.encode())});
        let response = root(&mut lab, &mut rpc, method, params, Some("unknown-revoke-key")).await;
        assert!(response.get("error").is_some(), "{response}");
        let first = root(
            &mut lab,
            &mut rpc,
            method,
            revoked.clone(),
            Some("revocation-first-key"),
        )
        .await;
        assert_eq!(first["result"], json!({"accepted": true, "changed": true}));
        let replay = root(
            &mut lab,
            &mut rpc,
            method,
            revoked.clone(),
            Some("revocation-first-key"),
        )
        .await;
        assert_eq!(first["result"], replay["result"]);
        let lookup = root(
            &mut lab,
            &mut rpc,
            "requests.get",
            json!({
                "method": method, "idempotency_key": "revocation-first-key", "params": revoked.clone(),
            }),
            None,
        )
        .await;
        assert_eq!(lookup["result"]["state"], "succeeded");
        assert_eq!(lookup["result"]["result"], first["result"]);
        let repeat = root(&mut lab, &mut rpc, method, revoked, Some("revocation-next-key")).await;
        assert_eq!(repeat["result"], json!({"accepted": true, "changed": false}));
    });
}

#[test]
fn peering_delegation_and_bootstrap_are_authorized_journaled_writes() {
    use bee_core::peering::authorization::{DELEGATION_PURPOSE_DISCOVERY, PeeringIssuerDelegation, PeeringRelationId};

    let remote_root = Identity::generate().unwrap();
    let stranger = Identity::generate().unwrap();
    let (mut lab, _) = managed(
        &[Action::PutPeeringRelation(gov::PeeringRelation {
            remote_network: [2; 6],
            remote_root: remote_root.public(),
            generation: 1,
            not_before: WALL - 1,
            expires: WALL + 300,
            expected_op: gov::OpId::NONE,
            enabled: true,
        })],
        false,
    );
    let relation = PeeringRelationId::derive(NET, &lab.root.public(), [2; 6], &remote_root.public()).unwrap();
    let delegation = PeeringIssuerDelegation::sign(
        &lab.root,
        NET,
        relation,
        lab.nodes[0].identity.public(),
        DELEGATION_PURPOSE_DISCOVERY,
        WALL - 1,
        WALL + 100,
    )
    .unwrap();
    let good_delegation = json!({"delegation": signing_input_base64(&delegation.encode())});
    let good_endpoint = json!({"relation": Hex(relation.bytes()), "socket": "0", "endpoint": "[::1]:1234"});
    let good_rendezvous = json!({
        "relation": Hex(relation.bytes()),
        "socket": "0",
        "endpoint": "127.0.0.1:1234",
        "key": signing_input_base64(&[7; 32]),
    });
    let mut rpc = dispatcher(&lab, 0, "");
    crate::runtime::handle().block_on(async {
        for (method, good) in [
            ("peering.install_issuer_delegation", good_delegation.clone()),
            ("peering.set_bootstrap_endpoint", good_endpoint.clone()),
            ("peering.set_rendezvous_endpoint", good_rendezvous.clone()),
        ] {
            for (actor, local) in [(&lab.root, false), (&stranger, true)] {
                let response = call(
                    &mut rpc,
                    &mut lab.nodes[0],
                    &lab.dir,
                    Some(actor),
                    local,
                    envelope(method, good.clone(), Some(KEY)),
                )
                .await;
                check_error(&response, "PERMISSION_DENIED");
            }
            let response = root(&mut lab, &mut rpc, method, good.clone(), None).await;
            check_error(&response, "INVALID_ARGUMENT");
            let first = root(&mut lab, &mut rpc, method, good.clone(), Some(KEY)).await;
            assert_eq!(first["result"], json!({"accepted": true}), "{first}");
            match method {
                "peering.install_issuer_delegation" => {
                    lab.nodes[0].peering.enforcement.issuer_delegations.remove(&relation);
                }
                "peering.set_bootstrap_endpoint" => {
                    lab.nodes[0].peering.enforcement.endpoints.clear();
                }
                _ => {
                    lab.nodes[0]
                        .peering
                        .enforcement
                        .privacy
                        .rendezvous_controls
                        .remove(&relation);
                }
            }
            let replay = root(&mut lab, &mut rpc, method, good.clone(), Some(KEY)).await;
            assert_eq!(replay["result"], first["result"]);
            match method {
                "peering.install_issuer_delegation" => {
                    assert!(lab.nodes[0].peering_issuer_delegation(relation).is_none());
                }
                "peering.set_bootstrap_endpoint" => {
                    assert!(lab.nodes[0].peering.enforcement.endpoints.fixed(relation).is_empty());
                }
                _ => {
                    assert!(
                        !lab.nodes[0]
                            .peering
                            .enforcement
                            .privacy
                            .rendezvous_controls
                            .contains_key(&relation)
                    );
                }
            }
            let lookup = root(
                &mut lab,
                &mut rpc,
                "requests.get",
                json!({"method": method, "idempotency_key": KEY, "params": good.clone()}),
                None,
            )
            .await;
            assert_eq!(lookup["result"]["state"], "succeeded");
            assert_eq!(lookup["result"]["result"], first["result"]);
            let other = root(&mut lab, &mut rpc, method, good, Some("another-request-key")).await;
            assert_eq!(other["result"], first["result"]);
        }
        let remove_endpoint = json!({
            "relation": Hex(relation.bytes()),
            "socket": "0",
            "endpoint": "[::1]:1234",
        });
        let removed = root(
            &mut lab,
            &mut rpc,
            "peering.remove_bootstrap_endpoint",
            remove_endpoint.clone(),
            Some("remove-endpoint-key"),
        )
        .await;
        assert_eq!(
            removed["result"],
            json!({"accepted": true, "changed": true}),
            "{removed}"
        );
        assert!(lab.nodes[0].peering.enforcement.endpoints.fixed(relation).is_empty());
        let replay = root(
            &mut lab,
            &mut rpc,
            "peering.remove_bootstrap_endpoint",
            remove_endpoint.clone(),
            Some("remove-endpoint-key"),
        )
        .await;
        assert_eq!(replay["result"], removed["result"]);
        let lookup = root(
            &mut lab,
            &mut rpc,
            "requests.get",
            json!({
                "method": "peering.remove_bootstrap_endpoint",
                "idempotency_key": "remove-endpoint-key",
                "params": remove_endpoint.clone(),
            }),
            None,
        )
        .await;
        assert_eq!(lookup["result"]["state"], "succeeded");
        assert_eq!(lookup["result"]["result"], removed["result"]);
        let repeated = root(
            &mut lab,
            &mut rpc,
            "peering.remove_bootstrap_endpoint",
            remove_endpoint,
            Some("remove-endpoint-next-key"),
        )
        .await;
        assert_eq!(repeated["result"], json!({"accepted": true, "changed": false}));
        let restored = root(
            &mut lab,
            &mut rpc,
            "peering.set_bootstrap_endpoint",
            good_endpoint.clone(),
            Some("restore-endpoint-key"),
        )
        .await;
        assert_eq!(restored["result"], json!({"accepted": true}));

        let dht_lookup = json!({
            "relation": Hex(relation.bytes()),
            "socket": "0",
            "mode": "lookup",
            "key_file": "/secure/relation-discovery.key",
            "key_generation": "1",
            "bootstrap": ["127.0.0.1:5353"],
        });
        let configured = root(
            &mut lab,
            &mut rpc,
            "peering.set_dht",
            dht_lookup.clone(),
            Some("set-dht-first-key"),
        )
        .await;
        assert_eq!(
            configured["result"],
            json!({"accepted": true, "changed": true}),
            "{configured}"
        );
        let binding = lab.nodes[0]
            .peering
            .enforcement
            .relation_dht_bindings
            .get(&relation)
            .expect("dht binding");
        assert_eq!(binding.socket, 0);
        assert_eq!(binding.mode, bee_core::management::DhtMode::Lookup);
        assert_eq!(
            binding.key_file,
            std::path::PathBuf::from("/secure/relation-discovery.key")
        );
        assert_eq!(binding.key_generation, 1);
        assert_eq!(binding.bootstrap, vec!["127.0.0.1:5353".to_owned()]);
        lab.nodes[0].peering.enforcement.relation_dht_bindings.remove(&relation);
        let replay = root(
            &mut lab,
            &mut rpc,
            "peering.set_dht",
            dht_lookup.clone(),
            Some("set-dht-first-key"),
        )
        .await;
        assert_eq!(replay["result"], configured["result"]);
        assert!(
            !lab.nodes[0]
                .peering
                .enforcement
                .relation_dht_bindings
                .contains_key(&relation)
        );
        let reapply = root(
            &mut lab,
            &mut rpc,
            "peering.set_dht",
            dht_lookup.clone(),
            Some("set-dht-second-key"),
        )
        .await;
        assert_eq!(reapply["result"], configured["result"]);
        assert!(
            lab.nodes[0]
                .peering
                .enforcement
                .relation_dht_bindings
                .contains_key(&relation)
        );
        let lookup = root(
            &mut lab,
            &mut rpc,
            "requests.get",
            json!({
                "method": "peering.set_dht",
                "idempotency_key": "set-dht-first-key",
                "params": dht_lookup,
            }),
            None,
        )
        .await;
        assert_eq!(lookup["result"]["state"], "succeeded");
        assert_eq!(lookup["result"]["result"], configured["result"]);
        let dht_off = json!({
            "relation": Hex(relation.bytes()),
            "socket": "0",
            "mode": "off",
            "bootstrap": [],
        });
        let disabled = root(
            &mut lab,
            &mut rpc,
            "peering.set_dht",
            dht_off.clone(),
            Some("set-dht-off-first-key"),
        )
        .await;
        assert_eq!(disabled["result"], json!({"accepted": true, "changed": true}));
        let binding = lab.nodes[0]
            .peering
            .enforcement
            .relation_dht_bindings
            .get(&relation)
            .expect("dht binding");
        assert_eq!(binding.mode, bee_core::management::DhtMode::Off);
        assert_eq!(
            binding.key_file,
            std::path::PathBuf::from("/secure/relation-discovery.key")
        );
        assert_eq!(binding.key_generation, 1);
        assert_eq!(binding.bootstrap, vec!["127.0.0.1:5353".to_owned()]);
        let repeated = root(
            &mut lab,
            &mut rpc,
            "peering.set_dht",
            dht_off,
            Some("set-dht-off-second-key"),
        )
        .await;
        assert_eq!(repeated["result"], json!({"accepted": true, "changed": false}));
        let wrong_issuer = PeeringIssuerDelegation::sign(
            &lab.root,
            NET,
            relation,
            stranger.public(),
            DELEGATION_PURPOSE_DISCOVERY,
            WALL - 1,
            WALL + 100,
        )
        .unwrap();
        let response = root(
            &mut lab,
            &mut rpc,
            "peering.install_issuer_delegation",
            json!({"delegation": signing_input_base64(&wrong_issuer.encode())}),
            Some("wrong-issuer-key"),
        )
        .await;
        assert!(response.get("error").is_some(), "{response}");
        let mut invalid = delegation.encode();
        invalid[155] ^= 1;
        let response = root(
            &mut lab,
            &mut rpc,
            "peering.install_issuer_delegation",
            json!({"delegation": signing_input_base64(&invalid)}),
            Some("bad-delegation-key"),
        )
        .await;
        assert!(response.get("error").is_some(), "{response}");
        assert_eq!(lab.nodes[0].peering_issuer_delegation(relation), Some(&delegation));
        let conflict = root(
            &mut lab,
            &mut rpc,
            "peering.install_issuer_delegation",
            json!({"delegation": signing_input_base64(&wrong_issuer.encode())}),
            Some(KEY),
        )
        .await;
        check_error(&conflict, "IDEMPOTENCY_CONFLICT");
        let conflict = root(
            &mut lab,
            &mut rpc,
            "peering.set_bootstrap_endpoint",
            json!({"relation": Hex(relation.bytes()), "socket": "1", "endpoint": "127.0.0.1:99"}),
            Some(KEY),
        )
        .await;
        check_error(&conflict, "IDEMPOTENCY_CONFLICT");
        for bad in [
            json!({"relation": "01", "socket": "0", "endpoint": "127.0.0.1:1"}),
            json!({"relation": Hex(relation.bytes()), "socket": "0", "endpoint": "example.com:1"}),
            json!({"relation": Hex([9; 32]), "socket": "0", "endpoint": "127.0.0.1:1"}),
        ] {
            let response = root(
                &mut lab,
                &mut rpc,
                "peering.set_bootstrap_endpoint",
                bad,
                Some("invalid-endpoint-key"),
            )
            .await;
            assert!(response.get("error").is_some(), "{response}");
        }
        assert_eq!(
            lab.nodes[0].peering.enforcement.endpoints.fixed(relation),
            vec![(0, "[::1]:1234".parse().unwrap())]
        );
    });
}

#[test]
fn wait_timeout_includes_the_current_operation_status() {
    let mut lab = make_lab();
    let mut rpc = dispatcher(&lab, 0, "");
    let op_id = Hex([0xff; 32]);
    crate::runtime::handle().block_on(async {
        let response = root(
            &mut lab,
            &mut rpc,
            "management.wait_commit",
            json!({"op_id": op_id, "timeout_ms": 0}),
            None,
        )
        .await;
        check_error(&response, "WAIT_TIMEOUT");
        assert_eq!(response["error"]["retryable"], true);
        assert_eq!(response["error"]["details"]["state"], "unknown");
        let status = root(
            &mut lab,
            &mut rpc,
            "management.op_status",
            json!({"op_id": op_id}),
            None,
        )
        .await;
        assert_eq!(response["error"]["details"], status["result"]);
    });
}

#[test]
fn service_definition_derives_id_and_template_describes_its_inputs() {
    use bee_core::service::registry::service_id;

    let (mut lab, _) = managed_with(
        |identities| {
            vec![Action::GrantCapability(gov::GrantCapability {
                subject: gov::principal_id(&identities[0].public()),
                mask: gov::PUBLISH_SERVICES,
                scope: gov::Scope::Network,
                not_before: WALL,
                expires: PERMANENT,
            })]
        },
        true,
    );
    lab.pump(0, 1000);
    lab.nodes[0]
        .enable_service_plane(&lab.dir.join("service"), true, WALL, NOW)
        .unwrap();
    lab.pump(1000, 2000);
    crate::runtime::handle().block_on(async {
        let mut rpc = dispatcher(&lab, 0, "");
        let public = lab.nodes[0].identity.public();
        let template = root(&mut lab, &mut rpc, "services.definition_template", json!({}), None).await;
        assert_eq!(template["result"]["network"], json!(Hex(NET)));
        assert_eq!(template["result"]["member_public"], json!(Hex(public)));
        assert_eq!(
            template["result"]["usage"],
            "service = first 16 bytes of BLAKE3(\"mesh-service-id-v1\\0\" || network || member_public || namespace)"
        );
        let stranger = Identity::generate().unwrap();
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&stranger),
                false,
                envelope("services.definition_template", json!({}), None),
            )
            .await,
            "PERMISSION_DENIED",
        );

        let namespace = [0x68; 16];
        let service = service_id(NET, &public, &namespace);
        let mut params = json!({"definition":{
            "namespace":Hex(namespace),"virtual_port":443,
            "delegates":[{"node":Hex(lab.nodes[0].id()),"port":8080}],
            "expires":(WALL + 120).to_string()
        }});
        let created = root(
            &mut lab,
            &mut rpc,
            "services.definition_put",
            params.clone(),
            Some("definition-derived"),
        )
        .await;
        assert!(created.get("result").is_some(), "{created}");
        let listed = root(&mut lab, &mut rpc, "services.list", json!({}), None).await;
        assert!(
            listed["result"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| { item["namespace"] == json!(Hex(namespace)) && item["service"] == json!(Hex(service)) }),
            "{listed}"
        );

        params["definition"]["service"] = json!(Hex([0x42; 16]));
        check_error(
            &root(
                &mut lab,
                &mut rpc,
                "services.definition_put",
                params.clone(),
                Some("definition-wrong"),
            )
            .await,
            "INVALID_ARGUMENT",
        );
        params["definition"]["service"] = json!(Hex(service));
        let explicit = root(
            &mut lab,
            &mut rpc,
            "services.definition_put",
            params,
            Some("definition-explicit"),
        )
        .await;
        assert!(explicit.get("result").is_some(), "{explicit}");
    });
}

fn signed_member_op(action: Value) -> Value {
    json!({
        "claims": {
            "network": Hex(NET),
            "epoch": "1",
            "author_seq": "1",
            "issued": "1",
            "expires": "2",
            "capability_proof": Hex([0; 32]),
            "parents": [],
        },
        "author_public": Hex([0; 32]),
        "action": action,
        "signature": Hex([0; 64]),
    })
}

fn minimal_valid_params(method: &str) -> Value {
    match method {
        "connectivity.mapping_set" => json!({"enabled": false}),
        "connectivity.dht_set" => json!({"mode": "off", "bootstrap": []}),
        "connectivity.seeds_replace" => json!({"seeds": [], "base_generation": "0"}),
        "members.add" => json!({
            "signed_op": signed_member_op(json!({
                "type": "add_member",
                "node": Hex([0; 32]),
                "expires": "2",
                "relay": true,
                "data": true,
            })),
        }),
        "members.remove" => json!({
            "signed_op": signed_member_op(json!({
                "type": "remove_member",
                "node": Hex([0; 32]),
            })),
        }),
        "tickets.inspect" => json!({"ticket": ""}),
        "tickets.admit" => json!({"ticket": "", "subject_proof": Hex([0; 64])}),
        "peering.install_access_credential" => json!({"credential": ""}),
        "peering.install_revocation" => json!({"revocation": ""}),
        "peering.install_issuer_delegation" => json!({"delegation": ""}),
        "peering.set_bootstrap_endpoint" => {
            json!({"relation": Hex([1; 32]), "socket": "0", "endpoint": "127.0.0.1:1234"})
        }
        "peering.remove_bootstrap_endpoint" => {
            json!({"relation": Hex([1; 32]), "socket": "0", "endpoint": "127.0.0.1:1234"})
        }
        "peering.set_dht" => json!({
            "relation": Hex([1; 32]),
            "socket": "0",
            "mode": "off",
            "bootstrap": [],
        }),
        "peering.set_rendezvous_endpoint" => json!({
            "relation": Hex([1; 32]),
            "socket": "0",
            "endpoint": "127.0.0.1:1234",
            "key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
        }),
        "tickets.issue" | "tickets.revoke" => json!({
            "authority_ref": Hex([0; 32]),
            "claims": {
                "network": Hex(NET),
                "subject": Hex([0; 32]),
                "revision": "1",
                "valid_from": "1",
                "expires": "2",
            },
        }),
        "rejoin.prepare" => json!({}),
        "rejoin.import" => json!({"rejoin_id": Hex([0; 16]), "package": ""}),
        "requests.get" => json!({"method": "node.stop", "idempotency_key": KEY, "params": {}}),
        "guest.bundle" => json!({"grant": Hex([12; 32]), "index": 0}),
        "guest.resource" => json!({"guest": Hex([14; 32]), "local_service": Hex([15; 16])}),
        "node.bench_start" => json!({"target": "127.0.0.1:9"}),
        "node.bench_status" => json!({"run_id": Hex([0; 4])}),
        "observability.nodes" => json!({}),
        _ => json!({}),
    }
}

#[test]
fn new_typed_methods_validate_parameters_and_guard_operator_privilege() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        lab.nodes[0]
            .enable_service_plane(&lab.dir.join("service"), true, WALL, NOW)
            .unwrap();
        let mut rpc = dispatcher(&lab, 0, "");
        let stranger = Identity::generate().unwrap();
        for (method, keyed) in METHODS {
            let params = minimal_valid_params(method);
            check_error(
                &call(
                    &mut rpc,
                    &mut lab.nodes[0],
                    &lab.dir,
                    Some(&stranger),
                    false,
                    envelope(method, params.clone(), keyed.then_some(KEY)),
                )
                .await,
                "PERMISSION_DENIED",
            );
            check_error(
                &root(
                    &mut lab,
                    &mut rpc,
                    method,
                    json!({"unexpected":true}),
                    keyed.then_some(KEY),
                )
                .await,
                "INVALID_ARGUMENT",
            );
            if matches!(
                method,
                "connectivity.mapping_set"
                    | "connectivity.dht_set"
                    | "connectivity.seeds_replace"
                    | "tickets.admit"
                    | "peering.install_access_credential"
                    | "peering.install_revocation"
                    | "peering.install_issuer_delegation"
                    | "peering.set_bootstrap_endpoint"
                    | "peering.set_rendezvous_endpoint"
                    | "peering.remove_bootstrap_endpoint"
                    | "peering.set_dht"
                    | "rejoin.prepare"
                    | "rejoin.import"
                    | "node.bench_start"
                    | "node.bench_status"
            ) {
                check_error(
                    &call(
                        &mut rpc,
                        &mut lab.nodes[0],
                        &lab.dir,
                        Some(&lab.root),
                        false,
                        envelope(method, params, keyed.then_some(KEY)),
                    )
                    .await,
                    "PERMISSION_DENIED",
                );
            }
            if !keyed {
                let with_null = json!({"v":1,"id":"contract","method":method,"params":{}, "idempotency_key":null});
                check_error(
                    &call(&mut rpc, &mut lab.nodes[0], &lab.dir, Some(&lab.root), true, with_null).await,
                    "INVALID_ARGUMENT",
                );
            }
        }
    });
}

#[test]
fn proxy_start_denies_unauthorized_and_rejects_malformed_parameters() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let mut rpc = dispatcher(&lab, 0, "");
        let stranger = Identity::generate().unwrap();
        let valid = json!({"service": Hex([12; 16]), "ipv6": false});
        let denied = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&stranger),
            false,
            envelope("proxy.start", valid, Some(KEY)),
        )
        .await;
        check_error(&denied, "PERMISSION_DENIED");
        let malformed = json!({"service": Hex([12; 16]), "ipv6": "invalid"});
        let rejected = root(&mut lab, &mut rpc, "proxy.start", malformed, Some(KEY)).await;
        check_error(&rejected, "INVALID_ARGUMENT");
    });
}

/// `management.self` 只回调用方自己的身份与授权：主体由公钥派生，根标志与治理根比较，
/// grants 按 subject 过滤，绝不回别人的行。方法本身要 `DELEGATE_ADMIN`。
#[test]
fn management_self_reports_only_the_callers_identity_and_grants() {
    crate::runtime::handle().block_on(async {
        let entitled = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let entitled_principal = gov::principal_id(&entitled.public());
        let stranger_principal = gov::principal_id(&stranger.public());
        let (mut lab, _) = managed_with(
            move |_| {
                vec![
                    // 能调用本方法：DELEGATE_ADMIN。
                    Action::GrantCapability(gov::GrantCapability {
                        subject: entitled_principal,
                        mask: gov::DELEGATE_ADMIN,
                        scope: gov::Scope::Network,
                        not_before: 0,
                        expires: PERMANENT,
                    }),
                    // 同主体的第二条，用于证明过滤按 subject 而非「第一条」。
                    Action::GrantCapability(gov::GrantCapability {
                        subject: entitled_principal,
                        mask: gov::MANAGE_ACL,
                        scope: gov::Scope::Network,
                        not_before: 0,
                        expires: PERMANENT,
                    }),
                    // 别人的授权：不得出现在 entitled 的响应里。
                    Action::GrantCapability(gov::GrantCapability {
                        subject: stranger_principal,
                        mask: gov::MANAGE_MEMBERS,
                        scope: gov::Scope::Network,
                        not_before: 0,
                        expires: PERMANENT,
                    }),
                ]
            },
            true,
        );
        let mut rpc = dispatcher(&lab, 0, "");

        // 治理根本人：root=true，principal 与 principal_id(public) 一致。
        let as_root = root(&mut lab, &mut rpc, "management.self", json!({}), None).await;
        let body = &as_root["result"];
        assert_eq!(body["public"], json!(Hex(lab.root.public())));
        assert_eq!(
            body["principal"],
            json!(Hex(gov::principal_id(&lab.root.public()).0)),
            "principal 必须由公钥按治理域派生"
        );
        assert_eq!(body["root"], json!(true), "该密钥就是治理根");
        assert_eq!(body["local_root"], json!(true), "本机持有根签名密钥");
        assert!(body["next_author_seq"].is_string(), "作者序号是十进制字符串");
        assert_eq!(body["grants"], json!([]), "根没有自有授权条目");

        // 非根但持 DELEGATE_ADMIN：root=false，只看到自己那两条。
        let as_entitled = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&entitled),
            false,
            envelope("management.self", json!({}), None),
        )
        .await;
        let body = &as_entitled["result"];
        assert_eq!(body["public"], json!(Hex(entitled.public())));
        assert_eq!(body["principal"], json!(Hex(entitled_principal.0)));
        assert_eq!(body["root"], json!(false), "非治理根");
        let grants = body["grants"].as_array().expect("grants 必须是数组");
        assert_eq!(grants.len(), 2, "只回自己的授权，不含别人的");
        let masks: Vec<u64> = grants.iter().map(|g| g["mask"].as_u64().unwrap()).collect();
        assert!(masks.contains(&u64::from(gov::MANAGE_ACL)));
        assert!(masks.contains(&u64::from(gov::DELEGATE_ADMIN)));
        assert!(
            !masks.contains(&u64::from(gov::MANAGE_MEMBERS)),
            "另一主体的授权绝不能出现"
        );
        for grant in grants {
            assert_eq!(grant["scope"], json!({"kind": "network"}));
            assert_eq!(grant["active"], json!(true));
            assert!(grant["grant"].is_string() && grant["not_before"].is_string());
        }

        // 已认证、无 DELEGATE_ADMIN 但持有 MANAGE_MEMBERS 的主体：仍能读到自己的身份，
        // 且只看到自己那一条。这正是本方法的用途——「我能做什么」对每个持钥管理员可见。
        let as_stranger = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&stranger),
            false,
            envelope("management.self", json!({}), None),
        )
        .await;
        let body = &as_stranger["result"];
        assert_eq!(body["public"], json!(Hex(stranger.public())));
        assert_eq!(body["principal"], json!(Hex(stranger_principal.0)));
        assert_eq!(body["root"], json!(false));
        let grants = body["grants"].as_array().expect("grants 必须是数组");
        assert_eq!(grants.len(), 1, "只回自己那一条，不含 entitled 的两条");
        assert_eq!(grants[0]["mask"], json!(u64::from(gov::MANAGE_MEMBERS)));

        // 完全没有授权的已认证主体：能读到身份，grants 为空。
        let outsider = Identity::generate().unwrap();
        let as_outsider = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&outsider),
            false,
            envelope("management.self", json!({}), None),
        )
        .await;
        let body = &as_outsider["result"];
        assert_eq!(body["public"], json!(Hex(outsider.public())));
        assert_eq!(body["grants"], json!([]), "无授权主体看到空列表，不是别人的行");

        // 未认证的成员 socket：同样不提供。
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                None,
                false,
                envelope("management.self", json!({}), None),
            )
            .await,
            "UNSUPPORTED",
        );

        // 带参数一律 INVALID_ARGUMENT：这个方法不接受任何参数。
        check_error(
            &root(
                &mut lab,
                &mut rpc,
                "management.self",
                json!({"subject": Hex([1; 32])}),
                None,
            )
            .await,
            "INVALID_ARGUMENT",
        );
    });
}

/// 被撤销的授权必须带上 `revoked_by` 的 OpId，而不是恒为 `null`：字段来自
/// `configured_capabilities()` 的第三项 `Option<OpId>`，界面据此显示撤销来源。
#[test]
fn management_self_reports_the_revoking_op_of_a_revoked_grant() {
    crate::runtime::handle().block_on(async {
        let subject = Identity::generate().unwrap();
        let principal = gov::principal_id(&subject.public());
        let (mut lab, _) = managed_with(
            move |_| {
                vec![Action::GrantCapability(gov::GrantCapability {
                    subject: principal,
                    mask: gov::DELEGATE_ADMIN,
                    scope: gov::Scope::Network,
                    not_before: 0,
                    expires: PERMANENT,
                })]
            },
            true,
        );
        // 找到这条授权，再以治理根撤销它。
        let state = lab.nodes[0].authorized_config().unwrap().clone();
        let grant = state
            .configured_capabilities()
            .find(|(_, g, _)| g.subject == principal)
            .map(|(id, _, _)| id)
            .expect("fixture 里应有该授权");
        let revoke = proposal(
            &lab.root,
            state.next_root_sequence().unwrap(),
            Action::RevokeCapability(gov::RevokeCapability { grant }),
        );
        let revoke_id = revoke.id().unwrap();
        lab.nodes[0].submit_config(revoke, WALL, NOW).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                lab.nodes[0].management_tick(WALL, NOW).unwrap();
                if lab.nodes[0]
                    .authorized_config()
                    .is_ok_and(|state| state.has_op(&revoke_id))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        let mut rpc = dispatcher(&lab, 0, "");
        let reply = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&subject),
            false,
            envelope("management.self", json!({}), None),
        )
        .await;
        let grants = reply["result"]["grants"].as_array().expect("grants 数组");
        assert_eq!(grants.len(), 1, "撤销不删除条目");
        assert_eq!(grants[0]["grant"], json!(grant.to_string()));
        assert_eq!(grants[0]["active"], json!(false), "撤销后不再当前有效");
        assert_eq!(
            grants[0]["revoked_by"],
            json!(revoke_id.to_string()),
            "被撤销的授权必须带上撤销它的 OpId"
        );
    });
}

/// 成员行的派生字段：`resource` 必须等于 `node_resource(node)`；`principal` 恒为 null，
/// 因为成员声明只存 NodeID，而 NodeID 是公钥的单向散列。
#[test]
fn member_rows_expose_the_acl_resource_and_no_principal() {
    crate::runtime::handle().block_on(async {
        let (mut lab, _) = managed(&[], true);
        let mut rpc = dispatcher(&lab, 0, "");
        let reply = root(&mut lab, &mut rpc, "members.list", json!({"limit": 100}), None).await;
        let items = reply["result"]["items"].as_array().expect("items 数组");
        assert!(!items.is_empty(), "fixture 里至少有一个成员");
        for row in items {
            let raw = row["node"].as_str().unwrap();
            let node = bee_core::encoding::decode_mixed::<32>(raw).unwrap();
            assert_eq!(
                row["resource"],
                json!(gov::node_resource(&node).to_string()),
                "resource 必须是 node_resource(node)"
            );
            assert_eq!(row["principal"], json!(null), "无公钥，principal 不可派生");
        }
    });
}

#[test]
fn member_proposals_and_authorized_lookup_keep_durable_distinct_method_results() {
    crate::runtime::handle().block_on(async {
        let (mut lab, _) = managed(&[], true);
        let former = lab.nodes[1].id();
        let admin_peer = Identity::generate().unwrap();
        let added = add(admin_peer.id());
        let seq = lab.nodes[0].authorized_config().unwrap().next_root_sequence().unwrap();
        let add_op = proposal(&lab.root,seq,added);
        let add_params = json!({"signed_op":OpDto::from(add_op.clone())});
        let remove_op = proposal(&lab.root,seq+1,Action::RemoveMember(RemoveMember { node:former }));
        let remove_params = json!({"signed_op":OpDto::from(remove_op.clone())});
        let mut rpc = dispatcher(&lab,0,"");
        let accepted = root(&mut lab,&mut rpc,"members.add",add_params.clone(),Some(KEY)).await;
        assert_eq!(accepted["result"]["op_id"],json!(add_op.id().unwrap().to_string()));
        assert_eq!(accepted["result"]["committed"],false);
        check_error(&root(&mut lab,&mut rpc,"members.remove",add_params.clone(),Some(KEY)).await,"INVALID_ARGUMENT");
        let removed = root(&mut lab,&mut rpc,"members.remove",remove_params.clone(),Some(KEY)).await;
        assert_eq!(removed["result"]["op_id"],json!(remove_op.id().unwrap().to_string()));
        drop(rpc);
        let mut fresh_rpc = dispatcher(&lab,0,"");
        assert_eq!(root(&mut lab,&mut fresh_rpc,"members.add",add_params.clone(),Some(KEY)).await,accepted);
        let query = json!({"method":"members.remove","idempotency_key":KEY,"params":remove_params});
        let found = root(&mut lab,&mut fresh_rpc,"requests.get",query,None).await;
        assert_eq!(found["result"]["state"],"succeeded");
        assert_eq!(found["result"]["result"], removed["result"]);
        let query = json!({"method":"members.add","idempotency_key":KEY,"params":{"signed_op":OpDto::from(proposal(&lab.root,seq,add([66;32])))}});
        check_error(&root(&mut lab,&mut fresh_rpc,"requests.get",query,None).await,"IDEMPOTENCY_CONFLICT");
    });
}

#[test]
fn verified_ticket_admission_and_authority_issuance_are_separate_and_durable() {
    crate::runtime::handle().block_on(async {
        let subject = Identity::generate().unwrap();
        let (mut lab, _) = managed(&[add(subject.id())], false);
        let mut rpc = dispatcher(&lab,0,"");
        let claims = json!({"network":Hex(NET),"subject":Hex(subject.public()),"revision":"1",
            "valid_from":(WALL-1).to_string(),"expires":(WALL+600).to_string(),"relay":true,"data":true});
        let authority = Hex(lab.root.public());
        let issue_params = json!({"authority_ref":authority,"claims":claims});
        check_error(&root(&mut lab,&mut rpc,"tickets.issue",issue_params.clone(),Some("missing-signer-key")).await,"SIGNER_UNAVAILABLE");
        rpc.install_authority(super::super::admin_artifacts::Authority::open(&lab.dir,NET,copy_key(&lab.root),true).unwrap());
        let issued = root(&mut lab,&mut rpc,"tickets.issue",issue_params.clone(),Some(KEY)).await;
        let encoded = issued["result"]["ticket"].as_str().unwrap().to_string();
        let inspected = root(&mut lab,&mut rpc,"tickets.inspect",json!({"ticket":encoded}),None).await;
        assert_eq!(inspected["result"]["verified"],true);
        assert_eq!(inspected["result"]["subject"],json!(Hex(subject.public())));
        let wrong = json!({"ticket":encoded,"subject_proof":Hex([0;64])});
        check_error(&root(&mut lab,&mut rpc,"tickets.admit",wrong,Some("wrong-subject-proof")).await,"PERMISSION_DENIED");
        assert!(lab.nodes[0].enrollment.as_ref().unwrap().authorization.entry(&subject.id()).unwrap().is_none());
        let bytes = decode_base64(&encoded, bee_core::membership::TICKET_LEN).unwrap();
        let mut proof_input = b"bee-admin-ticket-admit-v1\0".to_vec();
        proof_input.extend_from_slice(&lab.nodes[0].id());
        proof_input.extend_from_slice(&sha2::Sha256::digest(&bytes));
        let admitted = json!({"ticket":encoded,"subject_proof":Hex(subject.sign(&proof_input))});
        let accepted = root(&mut lab,&mut rpc,"tickets.admit",admitted.clone(),Some(KEY)).await;
        assert_eq!(accepted["result"]["state"],"admitted_local");
        assert!(lab.nodes[0].enrollment.as_ref().unwrap().authorization.entry(&subject.id()).unwrap().unwrap().proven);
        let revoke_params = json!({"authority_ref":authority,"claims":{"network":Hex(NET),"subject":Hex(subject.public()),"revision":"2",
            "valid_from":WALL.to_string(),"expires":(WALL+600).to_string()}});
        let revoked = root(&mut lab,&mut rpc,"tickets.revoke",revoke_params.clone(),Some(KEY)).await;
        assert_eq!(revoked["result"]["state"],"revoked");
        let entry = lab.nodes[0].enrollment.as_ref().unwrap().authorization.entry(&subject.id()).unwrap().unwrap();
        assert_eq!(entry.ticket.claims.revision, 2);
        assert!(entry.ticket.claims.revoked);
        drop(rpc);
        let mut rpc = dispatcher(&lab,0,"");
        rpc.install_authority(super::super::admin_artifacts::Authority::open(&lab.dir,NET,copy_key(&lab.root),false).unwrap());
        assert_eq!(root(&mut lab,&mut rpc,"tickets.admit",admitted,Some(KEY)).await,accepted);
        assert_eq!(root(&mut lab,&mut rpc,"tickets.revoke",revoke_params.clone(),Some(KEY)).await,revoked);
        for (method,params,first) in [("tickets.issue",issue_params.clone(),issued),("tickets.revoke",revoke_params,revoked)] {
            let recorded = root(&mut lab,&mut rpc,"requests.get",json!({"method":method,"idempotency_key":KEY,"params":params}),None).await;
            assert_eq!(recorded["result"]["state"],"succeeded");
            assert_eq!(recorded["result"]["result"]["ticket_sha256"],first["result"]["ticket_sha256"]);
            assert!(recorded["result"]["result"].get("ticket").is_none());
        }
        check_error(&root(&mut lab,&mut rpc,"tickets.issue",issue_params,Some("older-revision-key")).await,"STALE_VERSION");
    });
}

#[test]
fn rejoin_import_requires_live_session_and_publishes_to_fresh_directory() {
    crate::runtime::handle().block_on(async {
        let (mut lab, state) = managed(&[], false);
        let old = lab.nodes[0].id();
        let mut rpc = dispatcher(&lab, 0, "");
        let prepared = root(
            &mut lab,
            &mut rpc,
            "rejoin.prepare",
            json!({"checkpoint_id":state.head().1.to_string()}),
            Some(KEY),
        )
        .await;
        assert_eq!(prepared["result"]["state"], "prepared", "{prepared}");
        let session_id = prepared["result"]["rejoin_id"].clone();
        let request = decode_base64(
            prepared["result"]["request"].as_str().unwrap(),
            bee_provision::rejoin::REQUEST_LEN,
        )
        .unwrap();
        assert_eq!(
            root(
                &mut lab,
                &mut rpc,
                "rejoin.prepare",
                json!({"checkpoint_id":state.head().1.to_string()}),
                Some(KEY)
            )
            .await,
            prepared
        );
        let max = prepared["result"]["requirements"]["max_package_bytes"]
            .as_u64()
            .unwrap() as usize;
        let oversized = json!({"rejoin_id":session_id,"package":"A".repeat(max.div_ceil(3)*4+4)});
        check_error(
            &root(
                &mut lab,
                &mut rpc,
                "rejoin.import",
                oversized,
                Some("oversize-package-key"),
            )
            .await,
            "REQUEST_TOO_LARGE",
        );
        let request_subject = bee_provision::rejoin::Request::decode(&request).unwrap().new_public;
        let state_file = lab.dir.join("issuer.state");
        {
            let mut store = bee_local_config::management_store::Store::open(
                &state_file,
                NET,
                lab.root.id(),
                lab.root.public(),
                1,
                true,
            )
            .unwrap();
            store.commit(state.clone()).unwrap();
        }
        let package = bee_provision::rejoin::issue(
            &request,
            ticket(&lab.root, request_subject, 1),
            bee_provision::rejoin::IssueConfig {
                state_file,
                owner: lab.root.id(),
                context: bee_provision::rejoin::Context {
                    network: NET,
                    governance_public: lab.root.public(),
                    epoch: 1,
                    realm: [1; 16].try_into().unwrap(),
                    old_node: old,
                    authorities: vec![lab.root.public()],
                },
            },
            &lab.root,
            WALL,
        )
        .unwrap();
        let params = json!({"rejoin_id":session_id,"package":signing_input_base64(&package)});
        let imported = root(&mut lab, &mut rpc, "rejoin.import", params.clone(), Some(KEY)).await;
        assert_eq!(imported["result"]["owner"], json!(Hex(node_id(&request_subject))));
        let subdir = lab.dir.join(imported["result"]["directory"].as_str().unwrap());
        assert_eq!(
            bee_local_config::identity::load(&subdir.join("identity"))
                .unwrap()
                .public(),
            request_subject
        );
        assert_eq!(lab.nodes[0].id(), old);
        assert_eq!(lab.nodes[0].authorized_config().unwrap().head(), state.head());
        drop(rpc);
        let mut rpc = dispatcher(&lab, 0, "");
        let historical = root(
            &mut lab,
            &mut rpc,
            "rejoin.prepare",
            json!({"checkpoint_id":state.head().1.to_string()}),
            Some(KEY),
        )
        .await;
        assert_eq!(historical["result"]["rejoin_id"], session_id);
        assert!(historical["result"].get("request").is_none());
        assert_eq!(
            root(&mut lab, &mut rpc, "rejoin.import", params.clone(), Some(KEY)).await,
            imported
        );
        check_error(
            &root(&mut lab, &mut rpc, "rejoin.import", params, Some("session-used-key")).await,
            "NOT_FOUND",
        );
    });
}

#[test]
fn local_observability_and_bench_do_not_infer_remote_health_or_bypass_policy() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let peer = lab.nodes[1].id();
        let mut rpc = dispatcher(&lab, 0, "");
        let first = root(&mut lab, &mut rpc, "observability.nodes", json!({"limit":1}), None).await;
        let second = root(
            &mut lab,
            &mut rpc,
            "observability.nodes",
            json!({"cursor":first["result"]["next_cursor"]}),
            None,
        )
        .await;
        let rows = [&first["result"]["items"][0], &second["result"]["items"][0]];
        let remote = rows.into_iter().find(|row| row["node_id"] == json!(Hex(peer))).unwrap();
        assert_eq!(remote["source"], "local_governance");
        assert_eq!(remote["ready"], Value::Null);
        assert_eq!(remote["head_id"], Value::Null);
        let resource = root(
            &mut lab,
            &mut rpc,
            "guest.resource",
            json!({"guest":Hex([9;32]),"local_service":Hex([10;16])}),
            None,
        )
        .await;
        assert_eq!(
            resource["result"]["resource_id"],
            json!(Hex(bee_core::service::grant::guest_service_id(
                NET, &[9; 32], &[10; 16]
            )))
        );
        // A managed target must pass the business ACL; benchmarking is not a bypass.
        let bench = json!({"target":Hex(peer),"channel":"udp4"});
        check_error(
            &root(&mut lab, &mut rpc, "node.bench_start", bench.clone(), Some(KEY)).await,
            "PERMISSION_DENIED",
        );
        drop(rpc);
        let mut rpc = dispatcher(&lab, 0, "");
        check_error(
            &root(&mut lab, &mut rpc, "node.bench_start", bench, Some(KEY)).await,
            "PERMISSION_DENIED",
        );
        check_error(
            &root(
                &mut lab,
                &mut rpc,
                "node.bench_status",
                json!({"run_id":"01020304"}),
                None,
            )
            .await,
            "NOT_FOUND",
        );
        let local = lab.nodes[0].addresses().unwrap()[0];
        let remote = lab.nodes[1].addresses().unwrap()[0];
        let transport = crate::ReadyTransport {
            path: [1; 16],
            peer,
            epoch: [2; 16],
            next_hop: peer,
            hop_epoch: [3; 16],
            generation: 1,
            label: 1,
            socket: 0,
            kind: crate::TransportKind::Udp4,
            local_addr: local,
            remote_addr: remote,
            expires_at: NOW + 60_000,
        };
        // Model a retained run. The typed read does not send frames or start another one.
        lab.nodes[0]
            .bench
            .start(0x01020304, peer, vec![(transport, 1)], NOW)
            .unwrap();
        let run_id = json!({"run_id":"01020304"});
        let running = root(&mut lab, &mut rpc, "node.bench_status", run_id.clone(), None).await;
        assert_eq!(running["result"]["state"], "running");
        assert_eq!(running["result"]["measurements"][0]["status"], "running");
        let local = parse_local(
            br#"{"v":1,"id":"local-run","method":"local.bench_status","params":{"run_id":"01020304"}}"#,
            true,
        )
        .unwrap()
        .unwrap();
        let LocalCommand::BenchStatus(local_id) = local.command else {
            panic!("bench status command")
        };
        let local_status = local_protocol::bench_status(&lab.nodes[0], local_id).unwrap();
        assert_eq!(local_status.peer.0, peer);
        assert_eq!(local_status.status.state, crate::management_rpc::BenchRunState::Running);
        let local_status_request = parse_local(
            br#"{"v":1,"id":"local-status","method":"local.status","params":{}}"#,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(local_status_request.command, LocalCommand::Status));
        let local_statistics_request = parse_local(
            br#"{"v":1,"id":"local-statistics","method":"local.statistics","params":{}}"#,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(local_statistics_request.command, LocalCommand::Statistics));
        let denied =
            match parse_local(br#"{"v":1,"id":"local-stop","method":"local.stop","params":{}}"#, false).unwrap() {
                Err(response) => response,
                Ok(_) => panic!("untrusted local stop was accepted"),
            };
        assert_eq!(bee_control_json::response_json(&denied)["error"]["code"], "UNSUPPORTED");
        let statistics = crate::member_status::MemberStatistics::capture(&mut lab.nodes[0], NOW, NOW, "builtin");
        assert_eq!(statistics.mode, "builtin");
        assert_eq!(statistics.counter_names.len(), crate::telemetry::Counter::COUNT);
        lab.nodes[0].bench_tick(NOW + 26_000);
        let failed = root(&mut lab, &mut rpc, "node.bench_status", run_id, None).await;
        assert_eq!(failed["result"]["state"], "failed");
        assert_eq!(failed["result"]["measurements"][0]["error"], "BENCH_TIMEOUT");
    });
}

#[test]
fn reload_stun_interface_uses_opened_socket_order_and_preserves_old_config_on_error() {
    use super::super::reload::Apply;
    use std::net::UdpSocket;

    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let extra = UdpSocket::bind("127.0.0.1:0").unwrap();
        extra.set_nonblocking(true).unwrap();
        lab.nodes[0].transports.sockets.push(extra.into());
        let addresses = lab.nodes[0].addresses().unwrap();
        assert_eq!(addresses.len(), 2);
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let patch = crate::management_rpc::ConfigPatch::from_value(
            member_config::fixture_value(json!({"connectivity":{"stun":[{"interface":"eno1","server":server.local_addr().unwrap().to_string()}]}})),
        )
        .unwrap();
        let bad = crate::management_rpc::ConfigPatch::from_value(
            member_config::fixture_value(json!({"connectivity":{"stun":[{"interface":"missing","server":server.local_addr().unwrap().to_string()}]}})),
        )
        .unwrap();
        for (names, expected) in [
            (vec![Some("eno2".to_owned()), Some("eno1".to_owned())], 1),
            (vec![Some("eno1".to_owned()), Some("eno2".to_owned())], 0),
        ] {
            let source = member_config::Source::parse(lab.dir.join("member.toml"), Vec::new()).unwrap();
            let mut reload = Reload::new(source, names).unwrap();
            assert!(reload.validate(1, &patch, &lab.nodes[0], WALL, NOW).unwrap().valid);
            let before = reload.get();
            assert!(reload.validate(1, &bad, &lab.nodes[0], WALL, NOW).unwrap_err().to_string().contains(".interface"));
            assert_eq!(reload.get(), before);
            let bridge = Bridge::default();
            let mut connectivity = super::super::connectivity::Config::default();
            let mut proxies = BTreeMap::new();
            let mut exposures = BTreeMap::new();
            let mut retiring = RetiringProxies::default();
            let mut context = Context {
                node: &mut lab.nodes[0], connectivity: &mut connectivity, wall: WALL, now: NOW,
                bridge: &bridge,
                running: Running::new(&mut proxies, &mut exposures, &mut retiring, true, None),
            };
            assert!(matches!(reload.apply(1, &patch, false, &mut context).unwrap(), Apply::Complete(_)));
            let applied = reload.get();
            assert!(reload.apply(2, &bad, false, &mut context).is_err());
            assert_eq!(reload.get(), applied);
            context.connectivity.poll(context.node, NOW).unwrap();
            let mut bytes = [0; 128];
            let from = (0..100).find_map(|_| match server.recv_from(&mut bytes) {
                Ok((_, from)) => Some(from),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                    None
                }
                Err(error) => panic!("{error}"),
            }).expect("STUN 请求未到达本地接收端");
            assert_eq!(from, addresses[expected]);
        }
    });
}

#[test]
fn reload_shortcuts_use_config_generations_and_do_not_reapply_after_restart() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let mut rpc = dispatcher(&lab, 0, "");
        let mapping = json!({"enabled":false});
        let dht = json!({"mode":"off","bootstrap":[]});
        let first = root(
            &mut lab,
            &mut rpc,
            "connectivity.mapping_set",
            mapping.clone(),
            Some(KEY),
        )
        .await;
        if cfg!(feature = "connectivity-mapping") {
            assert_eq!(first["result"]["generation"], "2");
            assert_eq!(first["result"]["state"], "applying");
            assert_eq!(first["result"]["durable"], false);
        } else {
            check_error(&first, "UNSUPPORTED");
        }
        let second = root(&mut lab, &mut rpc, "connectivity.dht_set", dht.clone(), Some(KEY)).await;
        if cfg!(feature = "connectivity-dht") {
            assert_eq!(
                second["result"]["generation"],
                if cfg!(feature = "connectivity-mapping") {
                    "3"
                } else {
                    "2"
                }
            );
            assert_eq!(second["result"]["state"], "applying");
        } else {
            check_error(&second, "UNSUPPORTED");
        }
        drop(rpc);
        let mut restarted = dispatcher(&lab, 0, "");
        assert_eq!(
            root(&mut lab, &mut restarted, "connectivity.mapping_set", mapping, Some(KEY)).await,
            first
        );
        assert_eq!(
            root(&mut lab, &mut restarted, "connectivity.dht_set", dht, Some(KEY)).await,
            second
        );
        assert_eq!(
            root(&mut lab, &mut restarted, "config.get", json!({}), None).await["result"]["generation"],
            "1"
        );
    });
}

#[cfg(feature = "connectivity-dht")]
#[test]
fn seed_selection_only_narrows_preflighted_protected_pins_and_reports_activation_failure() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        std::fs::set_permissions(&lab.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let peer = lab.nodes[1].id();
        let link = lab.nodes[1].enrollment.as_ref().unwrap().own.clone();
        let file = lab.dir.join("operator-seeds");
        drop(crate::connectivity::DiscoverySeeds::create(&file, NET, lab.nodes[0].id(), &[link]).unwrap());
        let config = format!(
            "[connectivity.dht]\nmode = 'lookup'\nseeds_file = '{}'\nsecret_file = '{}'\nbootstrap = ['127.0.0.1:9']\n",
            file.display(),
            lab.dir.join("missing-secret").display()
        );
        let mut rpc = dispatcher(&lab, 0, &config);
        let wrong = json!({"seeds":[Hex([4;32])],"base_generation":"1"});
        check_error(
            &root(
                &mut lab,
                &mut rpc,
                "connectivity.seeds_replace",
                wrong,
                Some("unprotected-seed-key"),
            )
            .await,
            "NOT_FOUND",
        );
        let selection = json!({"seeds":[Hex(peer)],"base_generation":"1"});
        let selected = root(
            &mut lab,
            &mut rpc,
            "connectivity.seeds_replace",
            selection.clone(),
            Some(KEY),
        )
        .await;
        assert_eq!(selected["result"]["generation"], "2");
        assert_eq!(selected["result"]["state"], "applying");
        assert!(!lab.nodes[0].discovery_enabled());
        let status = root(
            &mut lab,
            &mut rpc,
            "config.reload_status",
            json!({"reload_id":selected["result"]["reload_id"]}),
            None,
        )
        .await;
        assert_eq!(status["result"]["state"], "degraded");
        drop(rpc);
        let mut restarted = dispatcher(&lab, 0, &config);
        assert_eq!(
            root(
                &mut lab,
                &mut restarted,
                "connectivity.seeds_replace",
                selection,
                Some(KEY)
            )
            .await,
            selected
        );
        assert!(!lab.nodes[0].discovery_enabled());
    });
}

#[test]
fn guest_bundle_is_read_only_and_reuses_the_exact_signed_proof_closure() {
    let (mut lab, guest, grant, _) = crate::service::tests::guest_carrier_fixture_unallocated();
    crate::runtime::handle().block_on(async {
        let mut rpc = dispatcher(&lab, 1, "");
        let stored = lab.nodes[1].service_record_count().unwrap();
        assert!(
            lab.nodes[1]
                .published_guest_address_pair(grant, 0, WALL)
                .unwrap()
                .is_none()
        );
        let params = json!({"grant":Hex(grant),"index":0});
        let result = call(
            &mut rpc,
            &mut lab.nodes[1],
            &lab.dir,
            Some(&lab.root),
            true,
            envelope("guest.bundle", params, None),
        )
        .await;
        let bundle = &result["result"]["bundle"];
        assert_eq!(bundle["policies"].as_array().unwrap().len(), 2);
        assert_eq!(bundle["cap_index"], 0);
        assert!(bundle.get("guest_addresses").is_none());
        let roots = lab.nodes[1].enrollment.as_ref().unwrap().roots.clone();
        let mut proof = crate::service::guest::bundle::Proof::read(
            &member_config::fixture_value(bundle.clone()),
            NET,
            roots,
            guest.public(),
            WALL,
            NOW,
        )
        .unwrap();
        assert!(proof.context(WALL, NOW).is_ok());
        assert_eq!(lab.nodes[1].service_record_count().unwrap(), stored);
    });
    // A read must not queue address allocation that appears only on later ticks.
    lab.pump(NOW, NOW + 2500);
    assert!(
        lab.nodes[1]
            .published_guest_address_pair(grant, 0, WALL + 3)
            .unwrap()
            .is_none()
    );
}

#[test]
fn request_lookup_rechecks_resource_scope_after_governance_revocation() {
    crate::runtime::handle().block_on(async {
        let actor = Identity::generate().unwrap();
        let service = [19; 16];
        let grant = Action::GrantCapability(gov::GrantCapability {
            subject: gov::principal_id(&actor.public()),
            mask: gov::PUBLISH_SERVICES,
            scope: gov::Scope::Resource(service.try_into().unwrap()),
            not_before: WALL,
            expires: PERMANENT,
        });
        let (mut lab, state) = managed(&[grant], true);
        let proof = state.configured_capabilities().next().unwrap().0;
        let mut rpc = dispatcher(&lab, 0, "");
        let params = json!({"service":Hex(service)});
        let submitted = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&actor),
            false,
            envelope("proxy.stop", params.clone(), Some(KEY)),
        )
        .await;
        assert_eq!(submitted["result"]["state"], "stopped");
        let lookup = envelope(
            "requests.get",
            json!({"method":"proxy.stop","idempotency_key":KEY,"params":params}),
            None,
        );
        assert_eq!(
            call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&actor),
                false,
                lookup.clone()
            )
            .await["result"]["result"],
            submitted["result"]
        );
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&lab.root),
                true,
                lookup.clone(),
            )
            .await,
            "NOT_FOUND",
        );
        let revoke = proposal(
            &lab.root,
            state.next_root_sequence().unwrap(),
            Action::RevokeCapability(gov::RevokeCapability { grant: proof }),
        );
        let id = revoke.id().unwrap();
        lab.nodes[0].submit_config(revoke, WALL, NOW).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                lab.nodes[0].management_tick(WALL, NOW).unwrap();
                if lab.nodes[0].authorized_config().is_ok_and(|state| state.has_op(&id)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        check_error(
            &call(&mut rpc, &mut lab.nodes[0], &lab.dir, Some(&actor), false, lookup).await,
            "PERMISSION_DENIED",
        );
    });
}

#[derive(Clone, Copy)]
enum GuestPools {
    Dual,
    NoIpv6,
    Contested,
}

fn guest_wall(node: &Node, now: u64) -> u64 {
    (WALL + now.saturating_sub(NOW) / 1000).max(node.access_gate.management_view.as_ref().unwrap().wall_at(Some(now)))
}

async fn signed_guest(pools: GuestPools) -> (Lab, Dispatcher, Identity, Value, Value) {
    use crate::management_rpc::Decimal;
    use bee_core::service::grant::{guest_id, guest_service_id};

    let guest = Identity::generate().unwrap();
    let guest_id = guest_id(NET, &guest.public());
    let local = [61; 16];
    let resource = guest_service_id(NET, &guest_id, &local);
    let (mut lab, _) = managed_with(
        |identities| {
            let target = identities[0].id();
            let mut actions = vec![
                Action::GrantCapability(gov::GrantCapability {
                    subject: gov::principal_id(&identities[0].public()),
                    mask: gov::MANAGE_ACL | gov::ALLOCATE_ADDRESSES,
                    scope: gov::Scope::Network,
                    not_before: WALL,
                    expires: PERMANENT,
                }),
                Action::GrantCapability(gov::GrantCapability {
                    subject: gov::principal_id(&identities[1].public()),
                    mask: gov::MANAGE_ACL,
                    scope: gov::Scope::Resource(resource.try_into().unwrap()),
                    not_before: WALL,
                    expires: PERMANENT,
                }),
                Action::SetGuestPolicy(gov::SetGuestPolicy {
                    resource: resource.try_into().unwrap(),
                    enabled: true,
                    max_lease_secs: 300,
                }),
            ];
            let v4 = if matches!(pools, GuestPools::Contested) {
                ([71; 16], "10.90.0.1", 32)
            } else {
                ([71; 16], "10.90.0.0", 24)
            };
            for (id, address, prefix_len) in [v4, ([72; 16], "fd90::", 64)] {
                if matches!(pools, GuestPools::NoIpv6) && prefix_len == 64 {
                    break;
                }
                actions.push(Action::SetIpPool(gov::SetIpPool {
                    pool: id.try_into().unwrap(),
                    realm: [1; 16].try_into().unwrap(),
                    address: address.parse().unwrap(),
                    prefix_len,
                    kind: gov::PoolKind::Guest,
                    lease_secs: 300,
                }));
            }
            if matches!(pools, GuestPools::Contested) {
                for (claim, node) in [([81; 32], target), ([82; 32], identities[1].id())] {
                    actions.push(Action::ReserveAddress(gov::ReserveAddress {
                        claim: gov::AddressClaimId::new(claim).unwrap(),
                        realm: [1; 16].try_into().unwrap(),
                        pool: [71; 16].try_into().unwrap(),
                        node,
                        address: "10.90.0.1".parse().unwrap(),
                        kind: gov::AddressClaimKind::Static,
                        generation: 1,
                        valid_until: PERMANENT,
                    }));
                }
            }
            actions
        },
        false,
    );
    let target = lab.nodes[0].id();
    let view = lab.nodes[0].access_gate.management_view.as_mut().unwrap();
    view.simulated_clock = true;
    // Simulate a long scheduling pause: elapsed real time must not expire the grant.
    view.observed = std::time::Instant::now() - Duration::from_secs(600);
    assert_eq!(view.wall_at(Some(NOW)), WALL);
    lab.nodes[0]
        .enable_service_plane(&lab.dir.join("typed-guest-service"), true, WALL, NOW)
        .unwrap();
    let mut rpc = dispatcher(&lab, 0, "");
    rpc.install_audit(super::super::audit::Audit::open(&lab.dir, "guest-audit".as_ref(), NET, target, None).unwrap());
    let epoch = json!({
        "resource_kind":4,"resource_id":Hex([0;16]),"subject_kind":4,"subject_id":Hex([0;32]),
        "action":4,"direction":0,"effect":"allow","parents":[],"expires":Decimal(guest_wall(&lab.nodes[0], NOW)+240),
    });
    check_error(
        &root(
            &mut lab,
            &mut rpc,
            "services.policy_put",
            json!({"policy":epoch}),
            Some("reject-generic-epoch"),
        )
        .await,
        "INVALID_ARGUMENT",
    );
    let epoch = root(
        &mut lab,
        &mut rpc,
        "services.policy_put",
        json!({"guest_epoch":epoch}),
        Some("managed-guest-epoch"),
    )
    .await;
    assert_eq!(epoch["result"]["state"], "committed", "{epoch}");
    let reverse = json!({
        "resource_kind":2,"resource_id":Hex(resource),"subject_kind":1,"subject_id":Hex(target),
        "action":1,"direction":3,"effect":"allow","parents":[],"expires":Decimal(guest_wall(&lab.nodes[0], NOW)+240),
    });
    let reverse = root(
        &mut lab,
        &mut rpc,
        "services.policy_put",
        json!({"guest_local_service":reverse}),
        Some("managed-reverse-policy"),
    )
    .await;
    assert_eq!(reverse["result"]["state"], "committed", "{reverse}");
    let params = json!({"grant":{
        "guest_public":Hex(guest.public()),"guest_id":Hex(guest_id),"nonce":Hex([15;16]),
        "guest_epoch":epoch["result"]["object_id"],"connection_limit":4,"rate_bytes_per_second":64_000,
        "byte_budget":Decimal(1 << 20),"flags":0,"expires":Decimal(guest_wall(&lab.nodes[0], NOW)+120),
        "capabilities":[{"resource_kind":2,"resource_id":Hex(resource),"member_id":Hex(target),"target_port":8080,"action":1,"direction":3,"policy_head":reverse["result"]["object_id"]}],
    }});
    let first = root(
        &mut lab,
        &mut rpc,
        "guest.grant",
        params.clone(),
        Some("managed-guest-original"),
    )
    .await;
    assert_eq!(first["result"]["state"], "committed", "{first}");
    let selected = json!({"grant":first["result"]["object_id"],"index":0});
    (lab, rpc, guest, params, selected)
}

async fn settled_guest_tick(node: &mut Node, now: u64) -> u64 {
    loop {
        let wall = guest_wall(node, now);
        node.management_tick(wall, now).unwrap();
        // Keep simulated time fixed until the durable candidate is published.
        // A successful tick may merely have skipped IPAM while its worker was busy.
        if node
            .access_gate
            .management_view
            .as_ref()
            .unwrap()
            .ready
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return wall;
        }
        tokio::task::yield_now().await;
    }
}

async fn active_guest_pair(node: &mut Node, grant: [u8; 32], from: u64) -> u64 {
    tokio::time::timeout(Duration::from_secs(30), async {
        for now in (from..from + 6_000).step_by(100) {
            let wall = settled_guest_tick(node, now).await;
            if node
                .published_guest_address_pair(grant, 0, wall)
                .is_ok_and(|pair| pair.is_some())
            {
                return now;
            }
        }
        let wall = guest_wall(node, from + 5_900);
        panic!(
            "managed address pair never became ACTIVE: wall={wall}, now={}, statistics={:?}",
            from + 5_900,
            node.management_statistics(wall)
        )
    })
    .await
    .expect("management persistence did not complete")
}

fn pull_test_credential(
    host: &mut crate::service::guest::host::Host,
    node: &mut Node,
    guest: &Identity,
    query: bee_core::service::guest_control::refresh::Query,
    now: u64,
) -> Result<(bee_core::service::guest_control::refresh::Reply, Vec<u8>)> {
    use bee_core::service::guest_control::refresh::{self, Handshake};
    use bee_wire::guest::refresh as wire;
    let socket = std::net::TcpStream::connect_timeout(&host.address()?, Duration::from_secs(1))?;
    let mut io = crate::stream::Framed::guest(socket, now)?;
    let (handshake, hello) = Handshake::initiate(guest, NET)?;
    let mut handshake = Some(handshake);
    let mut channel = None;
    let mut reply = None;
    let mut bundle = Vec::new();
    io.enqueue(&hello)?;
    let pin = node.identity.public();
    for tick in now..now + 256 {
        let wall = guest_wall(node, tick);
        host.poll(node, wall, tick)?;
        for frame in io.poll(tick)? {
            match wire::kind(&frame) {
                Some(wire::CHALLENGE) => {
                    let (state, request) = handshake.take().unwrap().query(guest, NET, pin, &frame, query, wall)?;
                    channel = Some(state);
                    io.enqueue(&request)?;
                }
                Some(wire::REPLY) => reply = Some(channel.as_mut().unwrap().read_reply(pin, &frame, wall)?),
                Some(wire::CHUNK) => {
                    let remaining = reply.unwrap().len - bundle.len();
                    channel.as_mut().unwrap().read_chunk(&frame, remaining, &mut bundle)?;
                }
                _ => panic!("unexpected query response"),
            }
        }
        if let Some(reply) = reply
            && bundle.len() == reply.len
        {
            if reply.len != 0 {
                assert_eq!(refresh::digest(&bundle), reply.digest);
            }
            return Ok((reply, bundle));
        }
    }
    Err(Error::Invalid("TEST_GUEST_PULL_NOT_COMPLETED"))
}

#[test]
fn managed_guest_prepare_refuses_missing_ipv6_and_unauthorized_admin() {
    crate::runtime::handle().block_on(async {
        let (mut lab, mut rpc, _, _, selected) = signed_guest(GuestPools::NoIpv6).await;
        let outsider = Identity::generate().unwrap();
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&outsider),
                false,
                envelope("guest.prepare_addresses", selected.clone(), None),
            )
            .await,
            "PERMISSION_DENIED",
        );
        check_error(
            &root(&mut lab, &mut rpc, "guest.prepare_addresses", selected.clone(), None).await,
            "CONFLICT",
        );
        assert_eq!(lab.nodes[0].management_statistics(WALL).1, 0);
        let exported = root(&mut lab, &mut rpc, "guest.bundle", selected, None).await;
        assert!(
            exported["result"]["bundle"].get("guest_addresses").is_none(),
            "{exported}"
        );
    });
}

#[test]
fn managed_guest_cannot_export_a_contested_address_pair() {
    crate::runtime::handle().block_on(async {
        let (mut lab, mut rpc, _, _, selected) = signed_guest(GuestPools::Contested).await;
        let prepared = root(&mut lab, &mut rpc, "guest.prepare_addresses", selected.clone(), None).await;
        assert_eq!(prepared["result"]["state"], "pending", "{prepared}");
        tokio::time::timeout(Duration::from_secs(30), async {
            for now in (NOW..NOW + 3_500).step_by(100) {
                settled_guest_tick(&mut lab.nodes[0], now).await;
            }
        })
        .await
        .expect("management persistence did not complete");
        let wall = guest_wall(&lab.nodes[0], NOW + 3_500);
        let (_, _, phases, _) = lab.nodes[0].management_statistics(wall);
        assert_eq!(phases[4], 2, "both static claims must really conflict");
        assert!(phases[3] > 0, "IPv6 confirmation alone must not authorize the cap");
        let exported = root(&mut lab, &mut rpc, "guest.bundle", selected, None).await;
        assert!(exported["result"]["bundle"].is_object(), "{exported}");
        assert!(
            exported["result"]["bundle"].get("guest_addresses").is_none(),
            "{exported}"
        );
    });
}

async fn connect_test_guest(
    host: &mut crate::service::guest::host::Host,
    node: &mut Node,
    guest: &Identity,
    mut proof: crate::service::guest::bundle::Proof,
    from: u64,
) -> crate::stream::TcpFrames {
    use bee_core::{
        control::ControlSender,
        label::Labels,
        service::{
            Kind, Record, RecordClaims,
            grant::Consent,
            link::{Env, Link},
        },
    };
    let wall = guest_wall(node, from);
    let grant = proof.grant.id().unwrap();
    let cap = proof.descriptor.capabilities[proof.index];
    let local = [61; 16];
    let consent = Consent {
        grant,
        local_service: local,
        member: cap.member,
        port: cap.port,
        revision: from,
        mapping_nonce: [1; 16],
    };
    let record = Record::signed(
        guest,
        RecordClaims {
            kind: Kind::GuestConsent,
            network: NET,
            issuer_revision: 0,
            sequence: from,
            issued: wall,
            not_before: wall,
            expires: proof.grant.claims.expires,
        },
        consent.encode_body().unwrap(),
    )
    .unwrap();
    proof.admit_consent(record, local, wall, from).unwrap();
    let ctx = proof.context(wall, from).unwrap();
    let socket = std::net::TcpStream::connect_timeout(&host.address().unwrap(), Duration::from_secs(1)).unwrap();
    let mut io = crate::stream::Framed::guest(socket, from).unwrap();
    let mut sender = ControlSender::default();
    let mut labels = Labels::default();
    let mut env = Env {
        identity: guest,
        sender: &mut sender,
        labels: &mut labels,
    };
    let mut link = Link::initiate(&mut env, &ctx, proof.admission().unwrap(), wall, from).unwrap();
    for now in from..from + 400 {
        if node.service_pending() {
            node.flush_service().await.unwrap();
        }
        let wall = guest_wall(node, now);
        host.poll(node, wall, now).unwrap();
        let ctx = proof.context(wall, now).unwrap();
        for frame in link.drain_outgoing(&mut env, &ctx, wall, now).unwrap() {
            io.enqueue(&frame).unwrap();
        }
        for frame in io.poll(now).unwrap() {
            match bee_wire::classify(&frame) {
                bee_wire::FrameKind::Cookie => {
                    let retry = bee_wire::cookie::Retry::decode(&frame).unwrap();
                    link.apply_retry(&mut env, &ctx, retry.cookie, wall, now).unwrap();
                }
                bee_wire::FrameKind::Control => link.handle_control(&mut env, &ctx, &frame, wall, now).unwrap(),
                _ => panic!("unexpected business initial frame"),
            }
        }
        if link.ready(&mut env, &ctx, wall, now).unwrap()
            && host.bindings().iter().any(|binding| binding.grant == grant)
        {
            return io;
        }
    }
    panic!("prepared Guest cap was not admitted: {:?}", host.diagnostics());
}

#[test]
fn managed_guest_daemon_issue_prepare_pull_renew_and_withdraw() {
    use crate::{
        management_rpc::Decimal,
        service::guest::{bundle::Proof, host::Host},
    };
    use bee_core::service::guest_control::refresh::{Query, Status};

    crate::runtime::handle().block_on(async {
        let (mut lab, mut rpc, guest, mut params, selected) = signed_guest(GuestPools::Dual).await;
        let grant = decode::<32>(selected["grant"].as_str().unwrap()).unwrap();
        assert_eq!(
            lab.nodes[0].management_statistics(guest_wall(&lab.nodes[0], NOW)).1,
            0,
            "issuance must not prepare"
        );
        let exported = root(&mut lab, &mut rpc, "guest.bundle", selected.clone(), None).await;
        assert!(
            exported["result"]["bundle"].get("guest_addresses").is_none(),
            "{exported}"
        );
        assert_eq!(
            lab.nodes[0].management_statistics(guest_wall(&lab.nodes[0], NOW)).1,
            0,
            "export must not prepare"
        );
        let prepared = root(&mut lab, &mut rpc, "guest.prepare_addresses", selected.clone(), None).await;
        assert_eq!(prepared["result"]["state"], "pending", "{prepared}");
        let now = active_guest_pair(&mut lab.nodes[0], grant, NOW).await;
        let operator = copy_key(&lab.nodes[1].identity);
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&operator),
                false,
                envelope("guest.prepare_addresses", selected.clone(), None),
            )
            .await,
            "PERMISSION_DENIED",
        );
        let proof_only = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            Some(&operator),
            false,
            envelope("guest.bundle", selected.clone(), None),
        )
        .await;
        assert!(proof_only["result"]["bundle"].is_object(), "{proof_only}");
        assert!(
            proof_only["result"]["bundle"].get("guest_addresses").is_none(),
            "{proof_only}"
        );
        let exported = root(&mut lab, &mut rpc, "guest.bundle", selected, None).await;
        assert!(
            exported["result"]["bundle"]["guest_addresses"].is_object(),
            "{exported}"
        );

        let target = lab.nodes[0].id();
        let mut host = Host::bind(
            "127.0.0.1:0".parse().unwrap(),
            &lab.dir.join("guest-refresh-budget"),
            NET,
            target,
            true,
        )
        .unwrap();
        let query = Query {
            grant,
            index: 0,
            known: [0; 32],
        };
        let head = lab.nodes[0].management_state().unwrap().head();
        let generation = lab.nodes[0].service_plane.as_ref().unwrap().store.generation().unwrap();
        let journal = lab.dir.join("management-requests/records.json");
        let audit = lab.dir.join("guest-audit/audit.ndjson");
        let before = (std::fs::read(&journal).unwrap(), std::fs::read(&audit).unwrap());
        let (first, bytes) = pull_test_credential(&mut host, &mut lab.nodes[0], &guest, query, now).unwrap();
        assert_eq!(first.status, Status::Current);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            exported["result"]["bundle"]
        );
        let known = Query {
            known: first.digest,
            ..query
        };
        let (unchanged, empty) = pull_test_credential(&mut host, &mut lab.nodes[0], &guest, known, now + 300).unwrap();
        assert_eq!(unchanged.status, Status::Unchanged);
        assert!(empty.is_empty());
        let other = Identity::generate().unwrap();
        assert!(pull_test_credential(&mut host, &mut lab.nodes[0], &other, query, now + 600).is_err());
        assert!(
            pull_test_credential(
                &mut host,
                &mut lab.nodes[0],
                &guest,
                Query { index: 1, ..query },
                now + 900
            )
            .is_err()
        );
        assert_eq!(lab.nodes[0].management_state().unwrap().head(), head);
        assert_eq!(
            lab.nodes[0].service_plane.as_ref().unwrap().store.generation().unwrap(),
            generation
        );
        assert_eq!(
            (std::fs::read(&journal).unwrap(), std::fs::read(&audit).unwrap()),
            before
        );
        let roots = lab.nodes[0].enrollment.as_ref().unwrap().roots.clone();
        let original = Proof::read(
            &member_config::fixture_value(exported["result"]["bundle"].clone()),
            NET,
            roots.clone(),
            guest.public(),
            guest_wall(&lab.nodes[0], now),
            now,
        )
        .unwrap();
        let _original_carrier = connect_test_guest(&mut host, &mut lab.nodes[0], &guest, original, now + 1_200).await;

        params["grant"]["expires"] = json!(Decimal(guest_wall(&lab.nodes[0], NOW) + 180));
        let renewed = root(&mut lab, &mut rpc, "guest.grant", params, Some("managed-guest-renewal")).await;
        assert_eq!(renewed["result"]["state"], "committed", "{renewed}");
        let new = decode::<32>(renewed["result"]["object_id"].as_str().unwrap()).unwrap();
        let prepared = root(
            &mut lab,
            &mut rpc,
            "guest.prepare_addresses",
            json!({"grant":Hex(new),"index":0}),
            None,
        )
        .await;
        assert_eq!(prepared["result"]["state"], "pending", "{prepared}");
        let now = active_guest_pair(&mut lab.nodes[0], new, now + 1_800).await;
        let (next, bytes) = pull_test_credential(&mut host, &mut lab.nodes[0], &guest, known, now).unwrap();
        assert_eq!(next.status, Status::Current);
        assert!(next.version > first.version);
        let proof = Proof::read(
            &serde_json::from_slice(&bytes).unwrap(),
            NET,
            roots,
            guest.public(),
            guest_wall(&lab.nodes[0], now),
            now,
        )
        .unwrap();
        assert_eq!(proof.grant.id().unwrap(), new);
        let (catch_up, _) = pull_test_credential(&mut host, &mut lab.nodes[0], &guest, query, now + 300).unwrap();
        assert_eq!(
            catch_up.version, next.version,
            "a disconnected Guest starts from its old anchor"
        );
        let wall = guest_wall(&lab.nodes[0], now);
        assert!(lab.nodes[0].guest_capability(grant, 0, wall, now).is_err());
        let _renewed_carrier = connect_test_guest(&mut host, &mut lab.nodes[0], &guest, proof, now + 600).await;
        assert!(host.bindings().iter().all(|binding| binding.grant != grant));
        let retired_predecessor = root(
            &mut lab,
            &mut rpc,
            "guest.revoke",
            json!({"kind":"grant","target":Hex(grant)}),
            Some("managed-guest-old-version-withdrawal"),
        )
        .await;
        assert_eq!(
            retired_predecessor["result"]["state"], "committed",
            "{retired_predecessor}"
        );
        let (current, _) = pull_test_credential(
            &mut host,
            &mut lab.nodes[0],
            &guest,
            Query {
                known: next.digest,
                ..query
            },
            now + 1_200,
        )
        .unwrap();
        assert_eq!((current.status, current.version), (Status::Unchanged, next.version));
        assert!(host.bindings().iter().any(|binding| binding.grant == new));

        let revoke = root(
            &mut lab,
            &mut rpc,
            "guest.revoke",
            json!({"kind":"grant","target":Hex(new)}),
            Some("managed-guest-withdrawal"),
        )
        .await;
        assert_eq!(revoke["result"]["state"], "committed", "{revoke}");
        let (withdrawn, empty) =
            pull_test_credential(&mut host, &mut lab.nodes[0], &guest, query, now + 1_500).unwrap();
        assert_eq!(withdrawn.status, Status::Revoked);
        assert!(empty.is_empty());
        assert_eq!(lab.nodes[0].management_state().unwrap().head(), head);
        assert!(host.bindings().is_empty());
        let guest_id = bee_core::service::grant::guest_id(NET, &guest.public());
        let revoke_guest = root(
            &mut lab,
            &mut rpc,
            "guest.revoke",
            json!({"kind":"guest","target":Hex(guest_id)}),
            Some("managed-guest-identity-withdrawal"),
        )
        .await;
        assert_eq!(revoke_guest["result"]["state"], "committed", "{revoke_guest}");
        let (terminal, empty) = pull_test_credential(&mut host, &mut lab.nodes[0], &guest, query, now + 1_800).unwrap();
        assert_eq!(terminal.status, Status::GuestRevoked);
        assert!(empty.is_empty());
        let wall = guest_wall(&lab.nodes[0], now + 2_100);
        host.close(&mut lab.nodes[0], wall, now + 2_100);
    });
}

#[test]
fn routing_observation_is_a_single_item_snapshot_that_survives_absence() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let mut rpc = dispatcher(&lab, 0, "");

        // 未启用路由广告：item 仍在，`routing` 是 null，不是整个 item 消失。
        let disabled = root(&mut lab, &mut rpc, "observability.routing", json!({"limit":1}), None).await;
        assert_eq!(
            disabled["result"]["items"].as_array().map(Vec::len),
            Some(1),
            "{disabled}"
        );
        assert_eq!(disabled["result"]["items"][0]["routing"], Value::Null);
        assert_eq!(disabled["result"]["next_cursor"], Value::Null);

        // 授权级别与 observability.topology 一致：只读但必须 DELEGATE_ADMIN。
        let stranger = Identity::generate().unwrap();
        check_error(
            &call(
                &mut rpc,
                &mut lab.nodes[0],
                &lab.dir,
                Some(&stranger),
                true,
                envelope("observability.routing", json!({"limit":1}), None),
            )
            .await,
            "PERMISSION_DENIED",
        );

        // 启用后返回同一份单元素快照，且带解析结果。
        lab.nodes[0]
            .enable_routing(
                bee_core::routing::Config {
                    accept: bee_core::routing::AcceptPolicy {
                        accept_subnets: true,
                        ..bee_core::routing::AcceptPolicy::default()
                    },
                    grants: Vec::new(),
                    publish: Vec::new(),
                    interval_ms: 1_000,
                },
                None,
                NOW,
            )
            .unwrap();
        let enabled = root(&mut lab, &mut rpc, "observability.routing", json!({"limit":1}), None).await;
        let items = enabled["result"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{enabled}");
        let view = &items[0]["routing"];
        assert_eq!(view["version"], json!(0));
        assert_eq!(view["materialized"], json!(0));
        assert_eq!(view["candidates"], json!([]));
        assert_eq!(view["routes"], json!([]));
        assert_eq!(view["conflicts"], json!([]));
        assert_eq!(view["withdrawn"], json!(0));
        assert_eq!(view["exit_allow_lan"], json!(false));
        assert_eq!(view["exit_node"], Value::Null);
        // 拒绝计数只按固定原因名累计；没有拒绝时是空表，不补 0。
        let refused = view["refused"].as_object().expect("{enabled}");
        for (reason, count) in refused {
            assert!(
                ["signature", "unauthorized", "stale", "versioned", "expired", "capacity"].contains(&reason.as_str()),
                "unexpected refusal reason {reason}"
            );
            assert!(count.as_u64().is_some(), "{enabled}");
        }
    });
}

/// "Not configured" and "configured but never opened" must not share one answer: an
/// operator looking at `disabled` would stop looking, while `corrupt` is an incident.
#[test]
fn management_status_distinguishes_not_configured_from_never_opened() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();

        // Enrolled, but the plane was never published: the state file failed to open.
        lab.nodes[0].management_plane = None;
        lab.nodes[0].access_gate.management_view = None;
        let never_opened = super::mgmt_api::management_status(&lab.nodes[0]);
        assert!(never_opened.enabled, "{never_opened:?}");
        assert!(!never_opened.ready, "{never_opened:?}");
        assert_eq!(
            never_opened.condition,
            crate::status::ManagementCondition::Corrupt,
            "{never_opened:?}"
        );
        assert!(never_opened.capacity.is_none(), "{never_opened:?}");

        // No enrollment at all: governance is simply not configured here.
        let mut unmanaged = make_lab();
        unmanaged.nodes[0].management_plane = None;
        unmanaged.nodes[0].access_gate.management_view = None;
        unmanaged.nodes[0].enrollment = None;
        let unconfigured = super::mgmt_api::management_status(&unmanaged.nodes[0]);
        assert!(!unconfigured.enabled, "{unconfigured:?}");
        assert_eq!(
            unconfigured.condition,
            crate::status::ManagementCondition::Disabled,
            "{unconfigured:?}"
        );
    });
}

/// `node.status.management` must explain a frozen plane and expose the exact counters the
/// write gate uses — and it must do so from the member socket, which has no authorization.
#[test]
fn node_status_reports_management_capacity_without_authorization() {
    crate::runtime::handle().block_on(async {
        let mut lab = make_lab();
        let mut rpc = dispatcher(&lab, 0, "");

        // Unauthenticated member-socket read: the governance block must be present and the
        // capacity numbers must be the live ones, not null.
        let member = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            None,
            false,
            envelope("node.status", json!({}), None),
        )
        .await;
        let management = &member["result"]["management"];
        assert_eq!(management["enabled"], json!(true), "{member}");
        assert_eq!(management["ready"], json!(true), "{member}");
        assert_eq!(management["unavailable_reason"], json!("ok"), "{member}");
        let state = lab.nodes[0].management_state().unwrap().clone();
        let usage = state.usage();
        assert_eq!(management["capacity"]["ops"], json!(usage.ops));
        assert_eq!(management["capacity"]["material_used"], json!(usage.material_used));
        assert_eq!(management["capacity"]["material_limit"], json!(usage.material_limit));
        assert_eq!(management["capacity"]["image_used"], json!(usage.image_used));
        assert_eq!(management["capacity"]["image_limit"], json!(usage.image_limit));
        // The reported limit is the encoded budget, and the gate must agree: the same state
        // that accepts one more op reports it has room for it.
        assert!(usage.material_used < usage.material_limit);
        assert!(usage.image_used < usage.image_limit);

        // Freeze the plane exactly as an unretainable sealed record does: drive real sealed
        // commits into a clone until one no longer fits. The same rule id keeps every table
        // bounded, so only the byte budgets can close the gate.
        let mut frozen = state.clone();
        let mut at = WALL;
        loop {
            let seq = frozen.next_root_sequence().unwrap();
            let action = gov::Action::PutAclRule(gov::PutAclRule {
                rule: [9; 16].try_into().unwrap(),
                subject: lab.nodes[1].id(),
                resource: [3; 16].try_into().unwrap(),
                effect: bee_core::management::Effect::Allow,
                valid_until: gov::PERMANENT,
            });
            at += 1;
            // `proposal` expires 60 wall seconds after `WALL`; this chain needs a far
            // expiry, and the op is otherwise identical.
            let op = Op::signed(
                &lab.root,
                OperationClaims {
                    network: NET,
                    epoch: 1,
                    author_seq: seq,
                    issued: at,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )
            .unwrap();
            let commit = gov::Commit::signed(&lab.root, op, seq, frozen.head().1, at).unwrap();
            if frozen.accept(commit).is_err() {
                break;
            }
        }
        assert!(frozen.is_unavailable(), "the clone latched on capacity");
        assert_eq!(
            frozen.termination(),
            Some(gov::Termination::Capacity(gov::CapacityKind::Material)),
            "an unretainable record is a capacity latch"
        );
        let usage = frozen.usage();
        // The 74-byte rule op costs 292 material bytes, so the material budget — not the
        // 8 MiB image — must be the one that closed: within one op of its limit.
        assert!(
            usage.material_used + 512 > usage.material_limit,
            "material closed the gate: {} / {}",
            usage.material_used,
            usage.material_limit
        );
        assert!(usage.image_used < usage.image_limit, "the image budget never binds");
        assert_eq!(
            frozen.diagnostics().last().unwrap().kind,
            gov::DiagnosticKind::Capacity,
            "the latch must name its cause"
        );
        // Nothing was published: the frozen head is the last accepted record, and the log
        // still round-trips with no new `GOVL` byte for the reason.
        let head = frozen.head();
        let restored = State::decode_store(&frozen.encode_store().unwrap(), NET, lab.root.public(), 1).unwrap();
        assert_eq!(restored.head(), head);
        assert_eq!(
            restored.termination(),
            Some(gov::Termination::Capacity(gov::CapacityKind::Unknown)),
            "the restored image cannot recover the finer cause"
        );

        let frozen = std::sync::Arc::new(frozen);
        let view = lab.nodes[0].access_gate.management_view.as_mut().unwrap();
        view.state = frozen;
        view.ready.store(false, std::sync::atomic::Ordering::Release);
        let frozen_read = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            None,
            false,
            envelope("node.status", json!({}), None),
        )
        .await;
        let management = &frozen_read["result"]["management"];
        assert_eq!(management["ready"], json!(false), "{frozen_read}");
        assert_eq!(management["unavailable_reason"], json!("capacity"), "{frozen_read}");
        // Capacity stays readable while frozen, which is the whole point.
        assert_eq!(management["capacity"]["ops"], json!(usage.ops), "{frozen_read}");
        assert_eq!(
            management["capacity"]["material_used"],
            json!(usage.material_used),
            "{frozen_read}"
        );
        assert_eq!(management["capacity"]["exhausted"], json!("material"), "{frozen_read}");
        assert_eq!(management["capacity"]["table"], json!(null), "{frozen_read}");

        // A restart keeps the reason but cannot recover which budget or table closed.
        let view = lab.nodes[0].access_gate.management_view.as_mut().unwrap();
        view.state = std::sync::Arc::new(restored);
        view.ready.store(false, std::sync::atomic::Ordering::Release);
        let restored_read = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            None,
            false,
            envelope("node.status", json!({}), None),
        )
        .await;
        let management = &restored_read["result"]["management"];
        assert_eq!(management["unavailable_reason"], json!("capacity"), "{restored_read}");
        assert_eq!(management["capacity"]["exhausted"], json!(null), "{restored_read}");
        assert_eq!(management["capacity"]["table"], json!(null), "{restored_read}");

        // A root fork is a different reason, not capacity.
        let mut forked = lab.nodes[0].management_state().unwrap().clone();
        forked.disable_fork(lab.nodes[1].id());
        let view = lab.nodes[0].access_gate.management_view.as_mut().unwrap();
        view.state = std::sync::Arc::new(forked);
        let forked_read = call(
            &mut rpc,
            &mut lab.nodes[0],
            &lab.dir,
            None,
            false,
            envelope("node.status", json!({}), None),
        )
        .await;
        assert_eq!(
            forked_read["result"]["management"]["unavailable_reason"],
            json!("fork"),
            "{forked_read}"
        );
    });
}
