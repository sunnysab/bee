//! 统一跨网治理动作的命令行字段解析。
use super::{Args, Result, bad, number};
use bee_core::management::{self as g, Action, PeeringMemberSelector as Selector, PortRange};
use bee_node::management_rpc::{PrefixName, decode};

fn selector(text: &str) -> Result<Selector> {
    let mut parts = text.split(':');
    let result = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("node"), Some(node), None, None) => Selector::Fixed(decode(node).map_err(|_| bad())?),
        (Some("guest"), Some("any" | "*"), None, None) => Selector::GuestAny,
        (Some("guest"), Some(guest), None, None) => Selector::Guest(decode(guest).map_err(|_| bad())?),
        (Some("all"), None, None, None) => Selector::Dynamic {
            group: None,
            include_future: false,
        },
        (Some("all"), Some("future"), None, None) => Selector::Dynamic {
            group: None,
            include_future: true,
        },
        (Some("group"), Some(group), None, None) => Selector::Dynamic {
            group: Some(number(group)?),
            include_future: false,
        },
        (Some("group"), Some(group), Some("future"), None) => Selector::Dynamic {
            group: Some(number(group)?),
            include_future: true,
        },
        _ => return Err(bad()),
    };
    result.validate().map_err(|_| bad())?;
    Ok(result)
}

fn ports(text: Option<&str>) -> Result<PortRange> {
    let Some(text) = text else { return Ok(PortRange::ANY) };
    let (start, end) = text.split_once('-').ok_or_else(bad)?;
    PortRange::new(number(start)?, number(end)?).map_err(|_| bad())
}

fn prefix(text: Option<&str>) -> Result<Option<bee_core::routing::CidrPrefix>> {
    text.map(|text| {
        use serde::Deserialize;
        PrefixName::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(text))
            .map(Into::into)
            .map_err(|_| bad())
    })
    .transpose()
}

fn relation(args: &mut Args<'_>) -> Result<g::PeeringRelationId> {
    g::PeeringRelationId::from_bytes(decode(args.get("--relation")?).map_err(|_| bad())?).map_err(|_| bad())
}
fn expected(args: &mut Args<'_>) -> Result<g::OpId> {
    args.get("--expected-op")?.parse().map_err(|_| bad())
}
fn expires(args: &mut Args<'_>) -> Result<u64> {
    match args.take("--expires") {
        None | Some("never") => Ok(g::PERMANENT),
        Some(value) => number(value),
    }
}

pub(super) fn action(command: &str, args: &mut Args<'_>) -> Result<Action> {
    let action = match command {
        "put-relation" => Action::PutPeeringRelation(g::PeeringRelation {
            remote_network: decode(args.get("--remote-network")?).map_err(|_| bad())?,
            remote_root: decode(args.get("--remote-root")?).map_err(|_| bad())?,
            generation: number(args.get("--generation")?)?,
            not_before: number(args.get("--not-before")?)?,
            expires: expires(args)?,
            expected_op: expected(args)?,
            enabled: args.flag("--enabled"),
        }),
        "put-discovery" => Action::PutPeeringDiscovery(g::PeeringDiscoveryPolicy {
            relation: relation(args)?,
            version: number(args.get("--version")?)?,
            visibility: match args.get("--visibility")? {
                "on-demand" => g::DiscoveryVisibility::OnDemand,
                "list-allowed" => g::DiscoveryVisibility::ListAllowed,
                "shared-directory" => g::DiscoveryVisibility::SharedDirectory,
                _ => return Err(bad()),
            },
            audience: selector(args.get("--audience")?)?,
            targets: selector(args.get("--targets")?)?,
            fields: number(args.get("--fields")?)?,
            valid_until: expires(args)?,
            expected_op: expected(args)?,
            enabled: args.flag("--enabled"),
            dht: match args.get("--dht")? {
                "off" => g::DhtMode::Off,
                "lookup" => g::DhtMode::Lookup,
                "announce" => g::DhtMode::Announce,
                _ => return Err(bad()),
            },
        }),
        "put-access" => Action::PutPeeringAccessRule(g::PeeringAccessRule {
            relation: relation(args)?,
            rule: args.get("--rule")?.parse().map_err(|_| bad())?,
            direction: match args.get("--direction")? {
                "local-to-remote" => g::AccessDirection::LocalToRemote,
                "remote-to-local" => g::AccessDirection::RemoteToLocal,
                _ => return Err(bad()),
            },
            effect: match args.get("--effect")? {
                "allow" => g::Effect::Allow,
                "deny" => g::Effect::Deny,
                _ => return Err(bad()),
            },
            subject: selector(args.get("--subject")?)?,
            target: selector(args.get("--target")?)?,
            source: prefix(args.take("--source"))?,
            destination: prefix(args.take("--destination"))?,
            protocol: number(args.get("--protocol")?)?,
            source_ports: ports(args.take("--source-ports"))?,
            destination_ports: ports(args.take("--destination-ports"))?,
            version: number(args.get("--version")?)?,
            valid_until: expires(args)?,
            expected_op: expected(args)?,
        }),
        "remove-access" => Action::RemovePeeringAccessRule(g::RemovePeeringAccessRule {
            relation: relation(args)?,
            rule: args.get("--rule")?.parse().map_err(|_| bad())?,
            expected_op: expected(args)?,
        }),
        "put-relay-policy" => Action::PutPeeringRelayPolicy(g::PeeringRelayPolicy {
            relation: relation(args)?,
            role: match args.get("--role")? {
                "borrow" => g::RelayPolicyRole::Borrow,
                "provide" => g::RelayPolicyRole::Provide,
                _ => return Err(bad()),
            },
            version: number(args.get("--version")?)?,
            members: selector(args.get("--members")?)?,
            providers: selector(args.get("--providers")?)?,
            max_circuits: number(args.get("--max-circuits")?)?,
            max_pending: number(args.get("--max-pending")?)?,
            max_queued_bytes: number(args.get("--max-queued-bytes")?)?,
            max_bytes_per_sec: number(args.get("--max-bytes-per-sec")?)?,
            valid_until: expires(args)?,
            expected_op: expected(args)?,
            enabled: args.flag("--enabled"),
        }),
        "put-resources" => Action::PutPeeringResources(g::PeeringResourcesPolicy {
            relation: relation(args)?,
            version: number(args.get("--version")?)?,
            access_forward: args.flag("--access-forward"),
            relay_forward: args.flag("--relay-forward"),
            max_sessions: number(args.get("--max-sessions")?)?,
            max_circuits: number(args.get("--max-circuits")?)?,
            max_pending: number(args.get("--max-pending")?)?,
            max_queued_bytes: number(args.get("--max-queued-bytes")?)?,
            max_bytes_per_sec: number(args.get("--max-bytes-per-sec")?)?,
            valid_until: expires(args)?,
            expected_op: expected(args)?,
            enabled: args.flag("--enabled"),
        }),
        _ => return Err(bad()),
    };
    action.encode().map_err(|_| bad())?;
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_peering_commands_parse_all_actions() {
        let relation = "01".repeat(32);
        let expected = "00".repeat(32);
        let rule = "02".repeat(16);
        let remote_network = "03".repeat(6);
        let remote_root = "04".repeat(32);
        let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            (
                "put-relation",
                vec![
                    ("--remote-network", &remote_network),
                    ("--remote-root", &remote_root),
                    ("--generation", "1"),
                    ("--not-before", "10"),
                    ("--expires", "never"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-discovery",
                vec![
                    ("--relation", &relation),
                    ("--version", "1"),
                    ("--visibility", "list-allowed"),
                    ("--audience", "group:42:future"),
                    ("--targets", "all"),
                    ("--fields", "3"),
                    ("--dht", "announce"),
                    ("--expires", "700"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-access",
                vec![
                    ("--relation", &relation),
                    ("--rule", &rule),
                    ("--direction", "local-to-remote"),
                    ("--effect", "allow"),
                    ("--subject", "all"),
                    ("--target", "group:42:future"),
                    ("--source", "10.0.0.0/8"),
                    ("--destination-ports", "80-443"),
                    ("--protocol", "6"),
                    ("--version", "1"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "remove-access",
                vec![
                    ("--relation", &relation),
                    ("--rule", &rule),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-relay-policy",
                vec![
                    ("--relation", &relation),
                    ("--role", "borrow"),
                    ("--version", "1"),
                    ("--members", "all"),
                    ("--providers", "group:42:future"),
                    ("--max-circuits", "10"),
                    ("--max-pending", "2"),
                    ("--max-queued-bytes", "1000"),
                    ("--max-bytes-per-sec", "2000"),
                    ("--expected-op", &expected),
                ],
            ),
            (
                "put-resources",
                vec![
                    ("--relation", &relation),
                    ("--version", "1"),
                    ("--max-sessions", "9"),
                    ("--max-circuits", "10"),
                    ("--max-pending", "2"),
                    ("--max-queued-bytes", "1000"),
                    ("--max-bytes-per-sec", "2000"),
                    ("--expected-op", &expected),
                ],
            ),
        ];
        for (command, options) in cases {
            let mut argv = vec!["peering", command, "--signer", "identity", "--enabled"];
            if command == "put-access" || command == "remove-access" {
                argv.pop();
            }
            if command == "put-resources" {
                argv.push("--access-forward");
            }
            for (name, value) in options {
                argv.extend([name, value]);
            }
            let matches = crate::cli::peering::command().try_get_matches_from(argv).unwrap();
            let (_, matches) = matches.subcommand().unwrap();
            let mut args = Args::from_matches(matches);
            assert_eq!(args.take("--signer"), Some("identity"));
            let parsed = action(command, &mut args).unwrap();
            args.finish().unwrap();
            match parsed {
                Action::PutPeeringRelation(v) => {
                    assert!(v.enabled);
                    assert_eq!(v.expires, g::PERMANENT);
                }
                Action::PutPeeringDiscovery(v) => {
                    assert_eq!(v.valid_until, 700);
                    assert_eq!(v.audience, selector("group:42:future").unwrap());
                    assert_eq!(v.targets, selector("all").unwrap());
                    assert_eq!(v.dht, g::DhtMode::Announce);
                }
                Action::PutPeeringAccessRule(v) => {
                    assert_eq!(v.source_ports, PortRange::ANY);
                    assert_eq!(v.destination_ports, PortRange { start: 80, end: 443 });
                    assert!(v.destination.is_none());
                }
                Action::RemovePeeringAccessRule(v) => assert_eq!(v.rule, rule.parse().unwrap()),
                Action::PutPeeringRelayPolicy(v) => assert_eq!(v.max_pending, 2),
                Action::PutPeeringResources(v) => {
                    assert!(v.access_forward);
                    assert!(!v.relay_forward);
                }
                _ => panic!("wrong action"),
            }
        }
    }

    #[test]
    fn management_peering_selectors_and_ranges() {
        assert_eq!(
            selector("group:42:future").unwrap(),
            Selector::Dynamic {
                group: Some(42),
                include_future: true
            }
        );
        assert_eq!(
            selector("all").unwrap(),
            Selector::Dynamic {
                group: None,
                include_future: false
            }
        );
        assert_eq!(
            selector(&format!("node:{}", "ab".repeat(32))).unwrap(),
            Selector::Fixed([0xab; 32])
        );
        for value in ["group:0", "all:no", "group:3:future:extra", "node:00"] {
            assert!(selector(value).is_err(), "{value}");
        }
        assert_eq!(ports(None).unwrap(), PortRange::ANY);
        assert_eq!(ports(Some("80-443")).unwrap(), PortRange { start: 80, end: 443 });
        assert!(ports(Some("443-80")).is_err());
        assert!(prefix(Some("10.0.0.1/24")).is_err());
    }
}
