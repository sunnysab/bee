use super::*;

/// 声明里的根公钥必须是真正的 Ed25519 公钥，`[1; 32]` 这类向量不是。
fn root_key(seed: u8) -> [u8; 32] {
    Identity::fixture([seed; 32], [0; 32], [0; 32]).public()
}
fn prefix(ip: &str, len: u8) -> CidrPrefix {
    CidrPrefix::new(ip.parse().unwrap(), len).unwrap()
}
fn fixture() -> (Identity, GatewayEntry, ExportDeclaration) {
    let issuer = Identity::generate().unwrap();
    let gateway = Identity::generate().unwrap();
    let entry = GatewayEntry {
        gateway_id: gateway.id(),
        subject_public: gateway.public(),
        own_member_addresses: vec!["10.1.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
        endpoints: vec![
            "192.0.2.1:1234".parse().unwrap(),
            "[2001:db8::1]:1234".parse().unwrap(),
        ],
        ranges: vec![prefix("10.1.0.0", 16)],
    };
    let declaration = ExportDeclaration {
        publisher: [1; 6],
        publisher_root: root_key(1),
        recipient: [2; 6],
        recipient_root: root_key(2),
        version: 1,
        issuer: issuer.public(),
        generation: 1,
        not_before: 100,
        expires: 200,
        gateways: vec![entry.clone()],
        scope: AddressScope {
            sources: vec![prefix("10.1.0.0", 16)],
            destinations: vec![prefix("10.2.0.0", 16)],
        },
        credential_issuers: vec![issuer.public()],
        direction: GrantPurpose::PublisherToRecipient,
        signature: [0; 64],
    }
    .sign(&issuer)
    .unwrap();
    (issuer, entry, declaration)
}
fn withdrawal(issuer: &Identity) -> Withdrawal {
    Withdrawal {
        pair: NetworkPairId::derive([1; 6], &root_key(1), [2; 6], &root_key(2)).unwrap(),
        target: WithdrawalTarget::Gateway([3; 32]),
        generation: 1,
        sequence: 2,
        issuer: issuer.public(),
        scope: AddressScope {
            sources: vec![prefix("10.1.2.0", 24)],
            destinations: vec![prefix("10.2.0.0", 16)],
        },
        signature: [0; 64],
    }
    .sign(issuer)
    .unwrap()
}
#[test]
fn peering_declaration_gateway_withdrawal_roundtrip() {
    let (issuer, gateway, declaration) = fixture();
    let bytes = gateway.encode().unwrap();
    assert_eq!(GatewayEntry::decode(&bytes).unwrap(), gateway);
    let bytes = declaration.encode().unwrap();
    assert_eq!(ExportDeclaration::decode(&bytes).unwrap(), declaration);
    declaration.verify_for_network([1; 6], [2; 6], 100).unwrap();
    let withdrawal = withdrawal(&issuer);
    let bytes = withdrawal.encode().unwrap();
    assert_eq!(Withdrawal::decode(&bytes).unwrap(), withdrawal);
}
#[test]
fn peering_declaration_limits_and_duplicates() {
    let (_, gateway, declaration) = fixture();
    assert!(ExportDeclaration::decode(&vec![0; EXPORT_DECLARATION_MAX_BYTES + 1]).is_err());
    let mut bad = declaration.clone();
    bad.gateways = vec![gateway.clone(); 17];
    assert!(bad.encode().is_err());
    bad.gateways = vec![gateway.clone(), gateway];
    assert!(bad.encode().is_err());
    bad = declaration.clone();
    bad.scope.sources = vec![prefix("10.1.0.0", 16); 33];
    assert!(bad.encode().is_err());
    bad.scope.sources.truncate(2);
    assert!(bad.encode().is_err());
    let bytes = declaration.encode().unwrap();
    for n in 0..bytes.len() {
        assert!(ExportDeclaration::decode(&bytes[..n]).is_err());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(ExportDeclaration::decode(&extra).is_err());
    let mut raw = declaration.gateways[0].encode().unwrap();
    // 第二个成员地址改成第一个，检验解码时的重复项检查。
    let first = raw[70..87].to_vec();
    raw[87..104].copy_from_slice(&first);
    assert!(GatewayEntry::decode(&raw).is_err());
}
#[test]
fn peering_declaration_signature_network_version_and_time() {
    let (_, _, declaration) = fixture();
    assert!(declaration.verify_for_network([2; 6], [1; 6], 150).is_err());
    assert!(declaration.verify_for_network([1; 6], [2; 6], 99).is_err());
    assert!(declaration.verify_for_network([1; 6], [2; 6], 200).is_err());
    let mut bad = declaration.clone();
    bad.version = 0;
    assert!(bad.verify_for_network([1; 6], [2; 6], 150).is_err());
    bad = declaration.clone();
    bad.expires = bad.not_before;
    assert!(bad.verify_for_network([1; 6], [2; 6], 150).is_err());
    bad = declaration.clone();
    bad.version += 1;
    assert!(bad.verify_for_network([1; 6], [2; 6], 150).is_err());

    // 根公钥在签名覆盖范围内：只换根、不重签，声明必须验签失败。
    let mut swapped = declaration.clone();
    swapped.publisher_root = Identity::generate().unwrap().public();
    assert!(swapped.verify_for_network([1; 6], [2; 6], 150).is_err());
    // 配对身份由根派生，换根后配对随之改变；重新签名后声明本身仍然有效。
    assert_ne!(swapped.pair().unwrap(), declaration.pair().unwrap());
    let signer = Identity::fixture([9; 32], [0; 32], [0; 32]);
    swapped
        .sign(&signer)
        .unwrap()
        .verify_for_network([1; 6], [2; 6], 150)
        .unwrap();
}
#[test]
fn peering_withdrawal_shrinks_only_and_checks_authority() {
    let (issuer, _, declaration) = fixture();
    let mut w = withdrawal(&issuer);
    let verify = |w: &Withdrawal| {
        w.verify_restriction(
            w.pair,
            w.target,
            1,
            1,
            &[issuer.public()],
            &declaration.scope,
        )
    };
    verify(&w).unwrap();
    w.scope.sources = vec![prefix("10.0.0.0", 8)];
    w = w.sign(&issuer).unwrap();
    assert!(verify(&w).is_err());
    w.scope.sources.clear();
    w = w.sign(&issuer).unwrap();
    verify(&w).unwrap();
    w.sequence += 1;
    assert!(verify(&w).is_err());
    w = withdrawal(&issuer);
    assert!(
        w.verify_restriction(
            w.pair,
            w.target,
            1,
            2,
            &[issuer.public()],
            &declaration.scope
        )
        .is_err()
    );
    assert!(
        w.verify_restriction(w.pair, w.target, 1, 1, &[], &declaration.scope)
            .is_err()
    );
}

#[test]
fn peering_declaration_maximum_encoded_sizes() {
    let (issuer, mut entry, mut declaration) = fixture();
    let ranges: Vec<_> = (0..32)
        .map(|i| prefix(&format!("10.0.{i}.0"), 24))
        .collect();
    entry.ranges = ranges.clone();
    entry.endpoints = (1..=8)
        .map(|i| format!("192.0.2.{i}:1234").parse().unwrap())
        .collect();
    assert_eq!(entry.encode().unwrap().len(), 834);
    declaration.gateways = (0..16)
        .map(|_| {
            let id = Identity::generate().unwrap();
            let mut gateway = entry.clone();
            gateway.gateway_id = id.id();
            gateway.subject_public = id.public();
            gateway
        })
        .collect();
    declaration.gateways.sort_by_key(|g| g.gateway_id);
    declaration.scope = AddressScope {
        sources: ranges.clone(),
        destinations: ranges.clone(),
    };
    declaration.credential_issuers = (0..32)
        .map(|_| Identity::generate().unwrap().public())
        .collect();
    declaration.credential_issuers.sort();
    declaration = declaration.sign(&issuer).unwrap();
    let bytes = declaration.encode().unwrap();
    assert_eq!(bytes.len(), 15654);
    assert_eq!(ExportDeclaration::decode(&bytes).unwrap(), declaration);
    let mut withdrawal = withdrawal(&issuer);
    withdrawal.scope = AddressScope {
        sources: ranges.clone(),
        destinations: ranges,
    };
    withdrawal = withdrawal.sign(&issuer).unwrap();
    assert_eq!(withdrawal.encode().unwrap().len(), 1336);
}

#[test]
fn peering_declaration_decode_rejects_duplicate_cidr_and_gateway() {
    let (issuer, mut gateway, mut declaration) = fixture();
    gateway.ranges.push(prefix("10.2.0.0", 16));
    let mut bytes = gateway.encode().unwrap();
    let n = bytes.len();
    let first = bytes[n - 36..n - 18].to_vec();
    bytes[n - 18..].copy_from_slice(&first);
    assert!(GatewayEntry::decode(&bytes).is_err());
    let id = Identity::generate().unwrap();
    let mut other = declaration.gateways[0].clone();
    other.gateway_id = id.id();
    other.subject_public = id.public();
    declaration.gateways.push(other);
    declaration.gateways.sort_by_key(|g| g.gateway_id);
    declaration = declaration.sign(&issuer).unwrap();
    let mut bytes = declaration.encode().unwrap();
    let offset = 147;
    let len = declaration.gateways[0].encode().unwrap().len() - 5;
    let first = bytes[offset..offset + len].to_vec();
    bytes[offset + len..offset + 2 * len].copy_from_slice(&first);
    assert!(ExportDeclaration::decode(&bytes).is_err());
}
