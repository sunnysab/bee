use super::*;
use bee_core::{NetworkId, NodeId, encoding::hex, identity::Identity, network_config::plan_network_changes};

const NETWORK: NetworkId = [1; 6];
const REALM: RealmId = RealmId::new([2; 16]).unwrap();
const NODE: NodeId = [3; 32];
const POOL: PoolId = PoolId::new([4; 16]).unwrap();
const CLAIM: AddressClaimId = AddressClaimId::new([5; 32]).unwrap();
const RESOURCE: ResourceId = ResourceId::new([6; 16]).unwrap();
const POLICY_ONLY: NodeId = [7; 32];
const EPOCH: u64 = u64::MAX;

fn header() -> String {
    format!(
        "network = '{}'\nepoch = '{}'\nrealm = '{}'\n",
        hex(&NETWORK),
        EPOCH,
        REALM
    )
}

fn packet(rule: [u8; 16], priority: u32) -> String {
    format!(
        "\n[[packet_acl]]\nrule = '{}'\npriority = {priority}\nsrc = 'fd42::/64'\ndst = 'any'\nproto = 'tcp'\nsrc_ports = '1024-65535'\ndst_ports = 443\neffect = 'deny'\n",
        hex(&rule)
    )
}

fn full_toml() -> String {
    format!(
        "{}description = '治理声明'\n\
        [[members]]\nnode = '{}'\nexpires = '20'\nrelay = false\ndata = true\n\
        [[acl]]\nid = 'node-to-peer'\nsubject = '{}'\ntarget_node = '{}'\neffect = 'allow'\nvalid_until = 'permanent'\n\
        [[ip_pools]]\npool = '{}'\nrealm = '{}'\ncidr = '10.0.0.0/24'\nkind = 'member'\nlease_secs = 600\n\
        [[ip_reservations]]\nclaim = '{}'\nrealm = '{}'\npool = '{}'\nnode = '{}'\naddress = '10.0.0.42'\nkind = 'static'\ngeneration = '{}'\nvalid_until = '18446744073709551614'\n\
        [[guest_policies]]\nresource = '{}'\nenabled = true\nmax_lease_secs = 600\n\
        [[connectivity_policies]]\nnode = '{}'\nmapping_allow = true\ndht_allow = 'lookup'\n{}{}",
        header(),
        hex(&NODE),
        hex(&NODE),
        hex(&POLICY_ONLY),
        POOL,
        REALM,
        CLAIM,
        REALM,
        POOL,
        hex(&NODE),
        u64::MAX,
        RESOURCE,
        hex(&POLICY_ONLY),
        packet([9; 16], 20),
        packet([8; 16], 10)
    )
}

fn parse_text(text: &str) -> NetworkConfig {
    super::parse(text.as_bytes()).unwrap()
}

fn apply_actions(state: &mut State, root: &Identity, actions: &[Action], at: u64) {
    for action in actions {
        let op = Op::signed(
            root,
            OperationClaims {
                network: state.network(),
                epoch: state.epoch(),
                author_seq: state.next_root_sequence().unwrap(),
                issued: at,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: match action {
                    Action::RemoveAclRule(remove) => vec![remove.expected],
                    Action::RemovePacketAclRule(remove) => vec![remove.expected],
                    _ => vec![],
                },
            },
            action.clone(),
        )
        .unwrap();
        let commit = state.prepare(op, root, at).unwrap();
        state.accept(commit).unwrap();
    }
}

fn expected_versions(state: &State) -> BTreeMap<String, OpId> {
    let mut versions = BTreeMap::new();
    for commit in state.retained_commits() {
        let key = match &commit.op.action {
            Action::AddMember(m) => format!("members:{}", hex(&m.node)),
            Action::SetIpPool(p) => format!("ip_pools:{}", p.pool),
            Action::ReserveAddress(c) => format!("ip_reservations:{}", c.claim),
            Action::SetGuestPolicy(p) => format!("guest_policies:{}", p.resource),
            Action::SetConnectivityPolicy(p) => format!("connectivity_policies:{}", hex(&p.node)),
            Action::SetDnsAlias { name, .. } => format!("dns_aliases:{name}"),
            _ => continue,
        };
        versions.insert(key, commit.op.id().unwrap());
    }
    versions
}

#[test]
fn export_parse_and_plan_are_stable_after_compaction() {
    let root = Identity::generate().unwrap();
    let mut state = State::new(NETWORK, root.public(), EPOCH).unwrap();
    let desired = parse_text(&format!(
        "{}\n[[dns_aliases]]\nname = 'work'\ntarget = 'desk'\n[[dns_aliases]]\nname = 'office'\ntarget = 'work'\n",
        full_toml()
    ));
    assert_eq!(desired.dns_aliases["office"], "work");
    assert_eq!(desired.description.as_deref(), Some("治理声明"));
    assert_eq!(
        desired.acl.values().next().unwrap().resource,
        node_resource(&POLICY_ONLY)
    );
    assert_eq!(desired.packet_acl[0].rule.as_bytes(), &[8; 16]);
    let plan = plan_network_changes(&desired, &state).unwrap();
    assert!(matches!(
        plan.actions.as_slice(),
        [
            Action::PutPacketAclRule(_),
            Action::PutPacketAclRule(_),
            Action::AddMember(_),
            Action::PutAclRule(_),
            Action::SetIpPool(_),
            Action::ReserveAddress(_),
            Action::SetGuestPolicy(_),
            Action::SetConnectivityPolicy(_),
            Action::SetDnsAlias { .. },
            Action::SetDnsAlias { .. }
        ]
    ));
    assert_eq!(plan.summary.to_add.len(), 10);
    apply_actions(&mut state, &root, &plan.actions, 10);
    // Past the member's expiry; export must still include its committed declaration.
    apply_actions(
        &mut state,
        &root,
        &[Action::SetGuestPolicy(desired.guest_policies[&RESOURCE].clone())],
        30,
    );
    assert!(state.member(&NODE, 30).is_none());
    assert!(state.connectivity_policy(&POLICY_ONLY, 30).is_none());
    let exported = export_network_toml(&state, NETWORK, EPOCH, Some(REALM)).unwrap();
    let versions = expected_versions(&state);
    let snapshot = state.compact(&root).unwrap();
    assert!(state.commits().is_empty());
    let mut restored = State::new(NETWORK, root.public(), EPOCH).unwrap();
    restored.install_snapshot(&snapshot).unwrap();
    assert_eq!(
        export_network_toml(&restored, NETWORK, EPOCH, Some(REALM)).unwrap(),
        exported
    );
    assert!(exported.contains("本机 node.toml") && exported.contains("[[packet_acl]]"));
    let (network, access) = split(exported.as_bytes(), "access.toml").unwrap();
    let roundtrip = merge(
        document(network.as_bytes()).unwrap(),
        document(access.as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(roundtrip, parse_text(&exported));
    assert_eq!(
        roundtrip,
        NetworkConfig {
            description: None,
            policies: {
                let mut policies = bee_core::network_config::PolicySet::default();
                policies.root = Some(root.public());
                policies.declaration_versions = true;
                policies.versions = versions;
                for section in [
                    "firewall",
                    "peering_access",
                    "peering_discovery",
                    "peering_resources",
                    "peering_relay",
                    "peering_relations",
                ] {
                    policies
                        .complete
                        .insert(section, bee_core::network_config::PolicyScope::All);
                }
                let view = state.declarations().unwrap();
                for (r, op) in view.rules() {
                    policies.versions.insert(format!("acl:{}", r.rule), op);
                }
                for (r, op) in view.packet_rules() {
                    policies.versions.insert(format!("packet_acl:{}", r.rule), op);
                }
                policies
            },
            clear: ["path_policies", "node_names", "service_names", "guest_addresses"]
                .into_iter()
                .collect(),
            ..desired
        }
    );
    let clean = plan_network_changes(&roundtrip, &restored).unwrap();
    assert!(clean.actions.is_empty());
    assert_eq!(clean.summary.unchanged.len(), 10);
    let json = serde_json::to_value(&clean.summary).unwrap();
    assert_eq!(json["to_add"], serde_json::json!([]));
    assert_eq!(json["packet_acl_specs"][0]["rule"], hex(&[8; 16]));
    assert_eq!(json["packet_acl_specs"][0]["valid_until"], "permanent");
    assert_eq!(clean.summary.packet_acl_specs.len(), 2);
    assert_eq!(json["packet_acl_specs"].as_array().unwrap().len(), 2);
}

#[test]
fn dependent_addresses_are_released_before_members_and_new_reservations() {
    let root = Identity::generate().unwrap();
    let mut state = State::new(NETWORK, root.public(), EPOCH).unwrap();
    let original = parse_text(&full_toml());
    let plan = plan_network_changes(&original, &state).unwrap();
    apply_actions(&mut state, &root, &plan.actions, 10);
    let rule = *original.acl.keys().next().unwrap();
    let expected = state.rule(&rule).unwrap().op;

    let mut desired = parse_text(&format!(
        "{}members=[]\nacl=[]\npacket_acl=[]\nip_reservations=[]\nguest_policies=[]\nconnectivity_policies=[]\n",
        header()
    ));
    let new_node = [10; 32];
    desired.members.insert(
        new_node,
        AddMember {
            group: None,
            node: new_node,
            expires: PERMANENT,
            relay: true,
            data: true,
        },
    );
    let mut pool = original.ip_pools[&POOL].clone();
    pool.lease_secs += 1;
    desired.ip_pools.insert(POOL, pool.clone());
    let mut claim = original.ip_reservations[&CLAIM].clone();
    claim.claim = AddressClaimId::new([11; 32]).unwrap();
    claim.node = new_node;
    desired.ip_reservations.insert(claim.claim, claim.clone());
    let head = state.head();
    let plan = plan_network_changes(&desired, &state).unwrap();
    assert_eq!(state.head(), head);
    assert_eq!(plan.summary.to_remove.len(), 7);
    assert_eq!(plan.summary.to_add.len(), 2);
    assert_eq!(plan.summary.to_update.len(), 1);
    assert_eq!(
        plan.actions,
        [
            Action::ReleaseAddress(ReleaseAddress { claim: CLAIM }),
            Action::SetGuestPolicy(SetGuestPolicy {
                resource: RESOURCE,
                enabled: false,
                max_lease_secs: 0
            }),
            Action::SetConnectivityPolicy(SetConnectivityPolicy {
                node: POLICY_ONLY,
                mapping_allow: false,
                dht_allow: DhtMode::Off
            }),
            Action::RemoveMember(RemoveMember { node: NODE }),
            Action::RemoveAclRule(RemoveAclRule { rule, expected }),
            Action::RemovePacketAclRule(RemovePacketAclRule {
                rule: [8; 16].try_into().unwrap(),
                expected: state.packet_rule(&[8; 16].try_into().unwrap()).unwrap().1,
            }),
            Action::RemovePacketAclRule(RemovePacketAclRule {
                rule: [9; 16].try_into().unwrap(),
                expected: state.packet_rule(&[9; 16].try_into().unwrap()).unwrap().1,
            }),
            Action::AddMember(desired.members[&new_node].clone()),
            Action::SetIpPool(pool),
            Action::ReserveAddress(claim),
        ]
    );
    apply_actions(&mut state, &root, &plan.actions, 11);
    assert!(plan_network_changes(&desired, &state).unwrap().actions.is_empty());
    // Pools cannot be removed via governance; a claim may reference a retained pool.
    desired.ip_pools.clear();
    assert!(plan_network_changes(&desired, &state).unwrap().actions.is_empty());
}

#[test]
fn name_is_validated_document_metadata_not_a_governance_change() {
    for name in ["a", "Test-net_1.2", &"a".repeat(64)] {
        let config = parse_text(&format!("{}name = '{name}'\n", header()));
        assert_eq!(config.name.as_deref(), Some(name));
        let root = Identity::generate().unwrap();
        let state = State::new(NETWORK, root.public(), EPOCH).unwrap();
        assert!(plan_network_changes(&config, &state).unwrap().actions.is_empty());
        let exported = export_network_toml(&state, NETWORK, EPOCH, Some(REALM)).unwrap();
        assert_eq!(parse_text(&exported).name, None);
    }
    for name in ["", "-bad", "bad name", "é", &"a".repeat(65)] {
        let text = format!("{}name = '{name}'\n", header());
        assert!(matches!(
            parse(text.as_bytes()),
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "network configuration name",
                ..
            }))
        ));
    }
}

#[test]
fn duplicate_keys_and_unknown_fields_have_distinct_redacted_diagnostics() {
    for (suffix, code) in [
        (
            "epoch = 2\n",
            "invalid network configuration: duplicate or conflicting key",
        ),
        (
            "epoch.extra = 2\n",
            "invalid network configuration: duplicate or conflicting key",
        ),
        (
            "[description]\nsecret = 'hidden'\n[description]\nother = 1\n",
            "invalid network configuration: duplicate or conflicting key",
        ),
        (
            "bind = ['127.0.0.1:1234']\n",
            "invalid network configuration: unknown field",
        ),
        (
            "identity_file = '/hidden'\n",
            "invalid network configuration: unknown field",
        ),
        (
            "control_socket = '/hidden'\n",
            "invalid network configuration: unknown field",
        ),
        (
            "[connectivity.stun]\nserver = 'hidden'\n",
            "invalid network configuration: unknown field",
        ),
    ] {
        let error = parse(format!("{}{suffix}", header()).as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), code);
    }
    for (suffix, code) in [
        (
            "proto = 'udp'",
            "invalid network configuration: duplicate or conflicting key",
        ),
        ("verdict = 'hidden'", "invalid network configuration: unknown field"),
    ] {
        let text = format!("{}{}{suffix}\n", header(), packet([9; 16], 10));
        assert_eq!(parse(text.as_bytes()).unwrap_err().to_string(), code);
    }
    let text = full_toml().replace("relay = false", "ticket_file = '/hidden'\nrelay = false");
    assert_eq!(
        parse(text.as_bytes()).unwrap_err().to_string(),
        "invalid network configuration: unknown field"
    );
}

#[test]
fn malformed_semantic_values_are_rejected() {
    let valid = full_toml();
    for (original, replacement) in [
        ("expires = '20'", "expires = '0'"),
        ("expires = '20'", "expires = -1"),
        ("expires = '20'", "expires = 20.0"),
        ("expires = '20'", "expires = true"),
        ("'10.0.0.0/24'", "'10.0.0.1/24'"),
        ("'10.0.0.0/24'", "'10.0.0.0/33'"),
        ("'fd42::/64'", "'fd42::1/64'"),
        ("'fd42::/64'", "'fd42::/129'"),
        ("dst = 'any'", "dst = '10.0.0.0/8'"),
        ("'tcp'", "'icmpv6'"),
        ("'tcp'", "'sctp'"),
        ("'1024-65535'", "'10-9'"),
        ("dst_ports = 443", "dst_ports = 0"),
        ("dst_ports = 443", "dst_ports = 65536"),
        ("priority = 20", "priority = -1"),
        ("dht_allow = 'lookup'", "dht_allow = 'on'"),
        ("enabled = true", "enabled = false"),
        ("lease_secs = 600", "lease_secs = 0"),
        ("id = 'node-to-peer'", "id = 'not a slug'"),
    ] {
        assert!(
            parse(valid.replace(original, replacement).as_bytes()).is_err(),
            "accepted {replacement}"
        );
    }
    for prefix in ["0.0.0.0/0", "::/0", "FD42:0:0:0::/64", "2001:db8::1/128", "10.0.0.1/32"] {
        prefix.parse::<Cidr>().unwrap();
    }
    let text = format!("{}{}{}", header(), packet([9; 16], 10), packet([9; 16], 20));
    assert!(matches!(
        parse(text.as_bytes()),
        Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "packet ACL rules",
            reason: "duplicate rule identifier",
        }))
    ));
    let rule = *parse_text(&valid).acl.keys().next().unwrap();
    let explicit = format!(
        "{valid}\n[[acl]]\nrule = '{}'\nsubject = '{}'\nresource = '{}'\neffect = 'deny'\nvalid_until = 30\n",
        rule,
        hex(&NODE),
        RESOURCE
    );
    assert!(matches!(
        parse(explicit.as_bytes()),
        Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "network configuration",
            reason: "duplicate entry",
        }))
    ));
    let mut too_many = header();
    for i in 0..=MAX_MEMBERS {
        use std::fmt::Write as _;
        writeln!(
            too_many,
            "[[members]]\nnode = '{:064x}'\nexpires = 99\nrelay = false\ndata = true",
            i + 1
        )
        .unwrap();
    }
    assert!(matches!(
        parse(too_many.as_bytes()),
        Err(Error::Capacity(bee_core::CapacityError::NetworkConfig))
    ));
}

#[test]
fn planning_checks_context_and_changed_reservation_references() {
    let state = State::new(NETWORK, [1; 32], EPOCH).unwrap();
    let mut desired = parse_text(&full_toml());
    desired.network = [2; 6];
    assert!(matches!(
        plan_network_changes(&desired, &state),
        Err(Error::Invalid("NETWORK_CONFIG_CONTEXT_MISMATCH"))
    ));
    assert!(export_network_toml(&state, NETWORK, 1, Some(REALM)).is_err());
    desired.network = NETWORK;
    desired.ip_reservations.get_mut(&CLAIM).unwrap().address = "10.0.1.1".parse().unwrap();
    assert!(matches!(
        plan_network_changes(&desired, &state),
        Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "address reservation",
            reason: "realm or address does not match pool",
        }))
    ));
    let mut unavailable = state.clone();
    unavailable.disable();
    assert!(export_network_toml(&unavailable, NETWORK, EPOCH, None).is_err());
}

#[test]
fn salvaged_export_of_a_latched_state_is_byte_identical_to_a_live_export() {
    let root = Identity::generate().unwrap();
    let mut state = State::new(NETWORK, root.public(), EPOCH).unwrap();
    let desired = parse_text(&full_toml());
    let plan = plan_network_changes(&desired, &state).unwrap();
    apply_actions(&mut state, &root, &plan.actions, 10);
    let versions = expected_versions(&state);
    let live = export_network_toml(&state, NETWORK, EPOCH, Some(REALM)).unwrap();
    // The live accessors all refuse once latched; the salvage view must still reproduce the
    // exact bytes, because the new epoch is rebuilt from them.
    let mut latched = state.clone();
    latched.disable();
    assert!(export_network_toml(&latched, NETWORK, EPOCH, Some(REALM)).is_err());
    assert_eq!(
        export_declarations(latched.salvage(), NETWORK, EPOCH, Some(REALM)).unwrap(),
        live
    );
    // And it parses back to declarations a fresh chain can plan against.
    assert_eq!(
        parse_text(&live),
        NetworkConfig {
            description: None,
            policies: {
                let mut policies = bee_core::network_config::PolicySet::default();
                policies.root = Some(root.public());
                policies.declaration_versions = true;
                policies.versions = versions;
                for section in [
                    "firewall",
                    "peering_access",
                    "peering_discovery",
                    "peering_resources",
                    "peering_relay",
                    "peering_relations",
                ] {
                    policies
                        .complete
                        .insert(section, bee_core::network_config::PolicyScope::All);
                }
                let view = state.declarations().unwrap();
                for (r, op) in view.rules() {
                    policies.versions.insert(format!("acl:{}", r.rule), op);
                }
                for (r, op) in view.packet_rules() {
                    policies.versions.insert(format!("packet_acl:{}", r.rule), op);
                }
                policies
            },
            clear: [
                "path_policies",
                "node_names",
                "service_names",
                "dns_aliases",
                "guest_addresses"
            ]
            .into_iter()
            .collect(),
            ..desired
        }
    );
}
