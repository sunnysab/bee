#[cfg(feature = "isolated-kernel-fixture")]
use super::fixture::{
    FixtureAuthorization, RawFixtureAuthorization, check_fixture_discovery_authority,
    fixture_mapping_ready,
};
use super::*;
#[cfg(feature = "isolated-kernel-fixture")]
use crate::permit::tests::encode;
use crate::permit::tests::{fixture, spec};
use serde_json::{Value, json};

fn grant() -> Value {
    json!({"gateway":"192.0.2.3", "mesh":"192.0.2.1:49001",
        "protocols":["pcp", "nat-pmp", "upnp"], "upnp_http_ports":[49000, 49001]})
}

fn documents() -> (Value, NodeId) {
    let (mut permit, _, local) = fixture();
    permit["allowed_endpoints"][0]["address"] = json!("192.0.2.1:49001");
    permit["gateway_mapping"] = grant();
    (permit, local)
}

#[test]
fn declaration_defaults_to_no_mapping_and_a_grant_is_self_checking() {
    let (old, _, _) = fixture();
    assert!(spec(&old).unwrap().gateway_mapping.is_none());
    let (permit, _) = documents();
    let declared = spec(&permit).unwrap();
    // The declaration is its own authority, so a complete grant mints while every narrower shape
    // still has to remain a subset of the declaration it was read from.
    assert!(NativePermit::authorize(declared.clone(), &declared).is_ok());
    let mut narrowed = declared.clone();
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
    assert!(NativePermit::authorize(narrowed.clone(), &declared).is_ok());
    narrowed.gateway_mapping = None;
    assert!(NativePermit::authorize(narrowed, &declared).is_ok());
    // Dropping the mapping from the authority means the child may not declare one either.
    let mut without = declared.clone();
    without.gateway_mapping = None;
    assert!(NativePermit::authorize(declared.clone(), &without).is_err());
    // A wider child is a wider authority, not a narrower request.
    let mut wider = declared.clone();
    wider
        .gateway_mapping
        .as_mut()
        .unwrap()
        .upnp_http_ports
        .push(49002);
    assert!(NativePermit::authorize(wider, &declared).is_err());
}

#[test]
fn mapping_toml_is_strict_in_the_declaration() {
    let (permit, _) = documents();
    for (field, value) in [
        ("gateway", json!("::1")),
        ("gateway", json!(3)),
        ("mesh", json!("[::1]:49001")),
        ("mesh", json!("192.0.2.1:0")),
        ("protocols", json!(["PCP"])),
        ("protocols", json!(["pcp", "pcp"])),
        ("protocols", json!([])),
        ("protocols", json!(true)),
        ("upnp_http_ports", json!([])),
        ("upnp_http_ports", json!([0])),
        ("upnp_http_ports", json!([49000, 49000])),
        ("upnp_http_ports", json!([1, 2, 3, 4, 5])),
        ("upnp_http_ports", json!(["49000"])),
        ("unexpected", json!(true)),
    ] {
        let mut bad = permit.clone();
        bad["gateway_mapping"][field] = value.clone();
        assert!(spec(&bad).is_err(), "declaration {field}: {value}");
    }
    for field in ["gateway", "mesh", "protocols", "upnp_http_ports"] {
        let mut bad = permit.clone();
        bad["gateway_mapping"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(spec(&bad).is_err(), "{field}");
    }
    let encoded = toml_edit::ser::to_string(&permit).unwrap();
    let duplicated = encoded.replacen("gateway = ", "gateway = \"192.0.2.3\"\ngateway = ", 1);
    assert_ne!(duplicated, encoded);
    assert!(parse::<RawPermit>(duplicated.as_bytes()).is_err());
    let duplicate_role = format!("gateway_mapping = {{}}\n{encoded}");
    assert!(parse::<RawPermit>(duplicate_role.as_bytes()).is_err());
    // The declared tuple still has to be owned by this node: the mapping names one of its own
    // listeners, which is what makes the granted port the socket actually bound.
    let mut wrong_owner = permit.clone();
    wrong_owner["listeners"][0]["address"] = json!("192.0.2.1:49002");
    let declared = spec(&wrong_owner).unwrap();
    assert!(matches!(
        NativePermit::authorize(declared.clone(), &declared),
        Err(Error::Decode(bee_core::DecodeError::InvalidValue {
            field: "gateway mapping",
            ..
        }))
    ));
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
    FixtureAuthorization::decode(document.to_string().as_bytes(), 20)
}

#[cfg(feature = "isolated-kernel-fixture")]
#[test]
fn fixture_grant_is_fixed_strict_and_window_bounded() {
    let doc = fixed_document();
    let valid = fixed(&doc).unwrap();
    assert!(valid.gateway_mapping.is_some());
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
    // The grant is bounded in time on both sides, including an inverted window.
    // Out-of-window, at-the-expiry, inverted and longer-than-allowed grants are each refused.
    for (created, expires, wall) in [(10, 90, 9), (10, 90, 90), (90, 10, 20), (10, 101, 20)] {
        let mut windowed = doc.clone();
        windowed["created_at"] = json!(created);
        windowed["expires_at"] = json!(expires);
        assert_eq!(
            crate::permit::tests::code(FixtureAuthorization::decode(
                windowed.to_string().as_bytes(),
                wall
            )),
            "FIXTURE_AUTHORIZATION_WINDOW",
            "{created}..{expires} at {wall}"
        );
    }
    // A stale purpose is a different schema, never a weaker one.
    let mut purpose = doc;
    purpose["purpose"] = json!("real_network_test_authorization");
    assert_eq!(
        crate::permit::tests::code(fixed(&purpose)),
        "FIXTURE_AUTHORIZATION_SCHEMA"
    );
}

#[cfg(feature = "isolated-kernel-fixture")]
#[test]
fn fixture_mapping_metadata_eligibility_checks_both_grants_without_os_facts() {
    let build = fixed(&fixed_document()).unwrap();
    let (value, _, _) = fixture();
    let mut parent = spec(&value).unwrap();
    parent.pins = Some(build.pins.clone());
    parent.cleanup_id = Some(build.cleanup_id);
    parent.created_at = Some(build.created_at);
    parent.expires_at = Some(build.expires_at);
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
    no_child.pins = Some(no_grant.pins.clone());
    let mut no_parent = parent.clone();
    no_parent.pins = Some(no_grant.pins.clone());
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
    rebound_parent.pins = Some(restricted.pins.clone());
    let mut rebound_child = empty.clone();
    rebound_child.pins = Some(restricted.pins.clone());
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
            0 => changed.pins.as_mut().unwrap().review[0] ^= 1,
            1 => changed.cleanup_id.as_mut().unwrap()[0] ^= 1,
            2 => changed.created_at = changed.created_at.map(|at| at - 1),
            _ => changed.expires_at = changed.expires_at.map(|at| at + 1),
        }
        assert!(check_fixture_discovery_authority(&empty, &changed, &build).is_err());
    }
}
