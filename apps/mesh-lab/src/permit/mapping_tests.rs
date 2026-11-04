use super::*;
use crate::permit::tests::{encode, expected, fixture, spec};
use serde_json::{Value, json};

fn grant() -> Value {
    json!({"gateway":"192.0.2.3", "mesh":"192.0.2.1:49001",
        "protocols":["pcp", "nat-pmp", "upnp"], "upnp_http_ports":[49000, 49001]})
}

fn documents() -> (Value, Value, NodeId) {
    let (mut permit, mut auth, local) = fixture();
    permit["allowed_endpoints"][0]["address"] = json!("192.0.2.1:49001");
    auth["subjects"][0]["allowed_endpoints"][0]["address"] = json!("192.0.2.1:49001");
    permit["gateway_mapping"] = grant();
    auth["subjects"][0]["gateway_mapping"] = grant();
    let hash = Sha256::digest(auth.to_string().as_bytes());
    permit["operator_authorization_sha256"] = json!(encode(&hash));
    (permit, auth, local)
}

fn authority(auth: &Value, local: NodeId) -> Result<Spec> {
    let document = auth.to_string();
    expected(&document).authority([4; 32], local)
}

#[test]
fn old_json_defaults_to_no_mapping_and_new_grants_are_bound() {
    let (old, old_auth, local) = fixture();
    assert!(spec(&old).unwrap().gateway_mapping.is_none());
    assert!(
        authority(&old_auth, local)
            .unwrap()
            .gateway_mapping
            .is_none()
    );
    let (permit, auth, local) = documents();
    let parent = authority(&auth, local).unwrap();
    let child = spec(&permit).unwrap();
    assert!(NativePermit::authorize(child.clone(), &parent).is_ok());
    let mut narrowed = child.clone();
    narrowed
        .gateway_mapping
        .as_mut()
        .unwrap()
        .protocols
        .retain(|p| *p != MappingProtocol::NatPmp);
    narrowed
        .gateway_mapping
        .as_mut()
        .unwrap()
        .upnp_http_ports
        .pop();
    assert!(NativePermit::authorize(narrowed.clone(), &parent).is_ok());
    narrowed.gateway_mapping = None;
    assert!(NativePermit::authorize(narrowed.clone(), &parent).is_ok());
    assert!(NativePermit::authorize(child, &narrowed).is_err());
    let mut bad = auth.clone();
    bad["subjects"][0]["gateway_mapping"]["protocols"] = json!(["pcp", "pcp"]);
    assert!(authority(&bad, local).is_err());
}

#[test]
fn mapping_json_is_strict_in_permit_and_every_subject() {
    let (permit, auth, local) = documents();
    for (field, value) in [
        ("gateway", json!("::1")),
        ("gateway", json!(3)),
        ("mesh", json!("[::1]:49001")),
        ("mesh", json!("192.0.2.1:0")),
        ("protocols", json!(["PCP"])),
        ("protocols", json!(["pcp", "pcp"])),
        ("protocols", json!([])),
        ("protocols", json!(["pcp"])),
        ("protocols", json!(true)),
        ("upnp_http_ports", json!([])),
        ("upnp_http_ports", json!([0])),
        ("upnp_http_ports", json!([47818])),
        ("upnp_http_ports", json!([49000, 49000])),
        ("upnp_http_ports", json!([1, 2, 3, 4, 5])),
        ("upnp_http_ports", json!(["49000"])),
        ("unexpected", json!(true)),
    ] {
        let mut bad_permit = permit.clone();
        bad_permit["gateway_mapping"][field] = value.clone();
        assert!(spec(&bad_permit).is_err(), "permit {field}: {value}");
        let mut bad_auth = auth.clone();
        bad_auth["subjects"][0]["gateway_mapping"][field] = value.clone();
        assert!(
            authority(&bad_auth, local).is_err(),
            "subject {field}: {value}"
        );
    }
    for field in ["gateway", "mesh", "protocols", "upnp_http_ports"] {
        let mut bad = permit.clone();
        bad["gateway_mapping"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(spec(&bad).is_err());
        let mut bad = auth.clone();
        bad["subjects"][0]["gateway_mapping"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(authority(&bad, local).is_err());
    }
    let duplicated = grant()
        .to_string()
        .replacen('{', "{\"gateway\":\"192.0.2.3\",", 1);
    let bad_permit = permit
        .to_string()
        .replace(&grant().to_string(), &duplicated);
    let bad_auth = auth.to_string().replace(&grant().to_string(), &duplicated);
    assert!(parse::<RawPermit>(bad_permit.as_bytes()).is_err());
    assert!(parse::<RawAuthorization>(bad_auth.as_bytes()).is_err());
    let duplicate_role = permit
        .to_string()
        .replacen('{', "{\"gateway_mapping\":null,", 1);
    assert!(parse::<RawPermit>(duplicate_role.as_bytes()).is_err());
    let mut wrong_owner = auth.clone();
    wrong_owner["subjects"][0]["allowed_endpoints"][0]["address"] = json!("192.0.2.2:49001");
    assert!(authority(&wrong_owner, local).is_err());
    let mut unselected = auth.clone();
    let second_key = [8; 32];
    unselected["hosts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"work", "public_key":encode(&second_key), "network_group":"work"}));
    let mut second = unselected["subjects"][0].clone();
    second["local_node_id"] = json!(encode(&mesh_core::identity::node_id(&second_key)));
    second["allowed_endpoints"][0]["host"] = json!("work");
    second["gateway_mapping"]["upnp_http_ports"] = json!([0]);
    let mut second_valid_shape = second.clone();
    second_valid_shape["gateway_mapping"]["upnp_http_ports"] = json!([49000]);
    second_valid_shape["allowed_endpoints"][0]["host"] = json!("local");
    unselected["subjects"].as_array_mut().unwrap().push(second);
    assert!(authority(&unselected, local).is_err());
    unselected["subjects"][1] = second_valid_shape;
    assert!(authority(&unselected, local).is_err());
}

#[cfg(feature = "isolated-kernel-fixture")]
fn fixed_grant() -> Value {
    json!({"gateway":"11.0.0.3", "mesh":"11.0.0.1:47817",
        "protocols":["pcp", "nat-pmp"], "upnp_http_ports":[]})
}

#[cfg(feature = "isolated-kernel-fixture")]
fn fixed_document() -> Value {
    json!({"version":1, "purpose":"isolated_kernel_fixture_authorization",
        "source_manifest_sha256":encode(&[1; 32]), "created_at":10, "expires_at":90,
        "cleanup_id":"34".repeat(16), "gateway_mapping":fixed_grant()})
}

#[cfg(feature = "isolated-kernel-fixture")]
fn fixed(document: &Value) -> Result<FixtureAuthorization> {
    let text = document.to_string();
    fixture_authority(expected(&text), 20)
}

#[cfg(feature = "isolated-kernel-fixture")]
#[test]
fn fixture_grant_is_fixed_strict_and_hash_bound() {
    let doc = fixed_document();
    let valid = fixed(&doc).unwrap();
    assert!(valid.gateway_mapping.is_some());
    let original = doc.to_string();
    let old_hash = encode(&Sha256::digest(original.as_bytes()));
    for (field, value) in [
        ("gateway", json!("11.0.0.2")),
        ("mesh", json!("11.0.0.1:47819")),
        ("protocols", json!(["pcp", "pcp"])),
        ("protocols", json!([])),
        ("protocols", json!(["UPNP"])),
        ("protocols", json!(["pcp", "nat-pmp", "upnp"])),
        ("upnp_http_ports", json!([49004])),
        ("upnp_http_ports", json!([0])),
        ("upnp_http_ports", json!([49000, 49000])),
        (
            "upnp_http_ports",
            json!([49000, 49001, 49002, 49003, 49004]),
        ),
        ("extra", json!(true)),
    ] {
        let mut bad = doc.clone();
        bad["gateway_mapping"][field] = value;
        assert!(fixed(&bad).is_err(), "{field}");
        let changed = bad.to_string();
        assert!(
            Expected::from_build_values(
                Some(&encode(&[1; 32])),
                Some(&encode(&[2; 32])),
                Some(&old_hash),
                Some(&changed)
            )
            .is_err()
        );
    }
    // The grant may hand out the dynamic-peer role next to a mapping, because the fixture relays
    // the dial from the mapped tuple; the public role stays refused.
    let mut peers = doc.clone();
    peers["discovery_peers"] = json!(true);
    assert!(
        fixed(&peers).is_ok(),
        "a grant may pair a mapping with the peer role"
    );
    let mut public = doc.clone();
    public["public_dht"] = json!(true);
    assert!(fixed(&public).is_err());
    let mut upnp = doc.clone();
    upnp["gateway_mapping"]["protocols"] = json!(["pcp", "nat-pmp", "upnp"]);
    upnp["gateway_mapping"]["upnp_http_ports"] = json!([49000]);
    assert!(fixed(&upnp).is_err());
    let duplicate = fixed_grant()
        .to_string()
        .replacen('{', "{\"mesh\":\"11.0.0.1:47817\",", 1);
    let text = doc
        .to_string()
        .replace(&fixed_grant().to_string(), &duplicate);
    assert!(parse::<RawFixtureAuthorization>(text.as_bytes()).is_err());
    let mut absent = doc.clone();
    absent.as_object_mut().unwrap().remove("gateway_mapping");
    assert!(fixed(&absent).unwrap().gateway_mapping.is_none());
}

#[cfg(feature = "isolated-kernel-fixture")]
#[test]
fn fixture_mapping_metadata_eligibility_checks_both_grants_without_os_facts() {
    let build = fixed(&fixed_document()).unwrap();
    let (value, _, _) = fixture();
    let mut parent = spec(&value).unwrap();
    parent.pins = build.pins.clone();
    parent.cleanup_id = build.cleanup_id;
    parent.created_at = build.created_at;
    parent.expires_at = build.expires_at;
    parent.gateway_mapping = build.gateway_mapping.clone();
    let mut child = parent.clone();
    child
        .gateway_mapping
        .as_mut()
        .unwrap()
        .protocols
        .retain(|p| *p != MappingProtocol::NatPmp);
    assert!(check_fixture_discovery_authority(&child, &parent, &build).is_ok());
    assert!(fixture_mapping_ready(&child, &parent, &build).is_ok());
    child.gateway_mapping = None;
    assert!(fixture_mapping_ready(&child, &parent, &build).is_ok());
    assert!(fixture_mapping_ready(&parent, &child, &build).is_err());
    let empty = child.clone();
    assert!(fixture_mapping_ready(&empty, &empty, &build).is_ok());
    let mut no_grant = fixed_document();
    no_grant.as_object_mut().unwrap().remove("gateway_mapping");
    let no_grant = fixed(&no_grant).unwrap();
    let mut no_child = child.clone();
    no_child.pins = no_grant.pins.clone();
    let mut no_parent = parent.clone();
    no_parent.pins = no_grant.pins.clone();
    assert!(fixture_mapping_ready(&no_child, &no_parent, &no_grant).is_err());
    let mut excessive = parent.clone();
    let mapping = excessive.gateway_mapping.as_mut().unwrap();
    mapping.protocols.push(MappingProtocol::Upnp);
    mapping.upnp_http_ports.push(49000);
    assert!(check_fixture_discovery_authority(&empty, &excessive, &build).is_err());
    assert!(check_fixture_discovery_authority(&excessive, &parent, &build).is_err());
    let mut extra_port = parent.clone();
    extra_port
        .gateway_mapping
        .as_mut()
        .unwrap()
        .upnp_http_ports
        .push(49002);
    assert!(check_fixture_discovery_authority(&empty, &extra_port, &build).is_err());
    assert!(check_fixture_discovery_authority(&extra_port, &parent, &build).is_err());
    let mut restricted_document = fixed_document();
    restricted_document["gateway_mapping"]["protocols"] = json!(["pcp"]);
    let restricted = fixed(&restricted_document).unwrap();
    let mut rebound_parent = parent.clone();
    rebound_parent.pins = restricted.pins.clone();
    let mut rebound_child = empty.clone();
    rebound_child.pins = restricted.pins.clone();
    assert!(
        check_fixture_discovery_authority(&rebound_child, &rebound_parent, &restricted).is_err()
    );
    let mut only_pcp = parent.clone();
    only_pcp.gateway_mapping.as_mut().unwrap().protocols = vec![MappingProtocol::Pcp];
    let mut only_pmp = parent.clone();
    only_pmp.gateway_mapping.as_mut().unwrap().protocols = vec![MappingProtocol::NatPmp];
    assert!(check_fixture_discovery_authority(&only_pmp, &only_pcp, &build).is_err());
    for role in 0..2 {
        let mut changed = parent.clone();
        if role == 0 {
            changed.public_dht = true;
        } else {
            changed.discovery_peers = true;
        }
        assert!(fixture_mapping_ready(&empty, &changed, &build).is_err());
        assert!(fixture_mapping_ready(&changed, &parent, &build).is_err());
    }
    let mut malformed = parent.clone();
    malformed
        .gateway_mapping
        .as_mut()
        .unwrap()
        .protocols
        .push(MappingProtocol::Pcp);
    assert!(check_fixture_discovery_authority(&empty, &malformed, &build).is_err());
    for index in 0..4 {
        let mut changed = parent.clone();
        match index {
            0 => changed.pins.review[0] ^= 1,
            1 => changed.cleanup_id[0] ^= 1,
            2 => changed.created_at -= 1,
            _ => changed.expires_at += 1,
        }
        assert!(check_fixture_discovery_authority(&empty, &changed, &build).is_err());
    }
}
