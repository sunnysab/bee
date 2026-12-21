//! 宿主 LAN 转发使用的 nftables 规则。以实例标记确认归属，并用内核 handle 删除或更新。

use bee_core::{DecodeError, Error, HostError, Result, routing::CidrPrefix};
use std::collections::BTreeSet;

/// Fixed table identity. Only this exact `inet` table is ever created, replaced or deleted.
pub(crate) const FAMILY: &str = "inet";
pub(crate) const TABLE: &str = "bee_nat";
/// Written into the table comment and compared verbatim on every later inspection.
#[cfg(test)]
const MARKER: &str = "bee-nat-v1-test";

/// What one `nft list tables` inspection found for [`TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ownership {
    /// No table of that name exists.
    Absent,
    /// 表注释标识当前实例；handle 用于定位具体对象。
    Ours(u64),
    /// A table of that name exists but was created by someone else.
    Foreign,
}

/// 一张已解析的 nftables 表条目。
#[derive(Debug, Clone)]
struct TableEntry {
    name: String,
    family: Option<String>,
    comment: Option<String>,
    handle: Option<u64>,
}

/// nft -j list tables 在协议边界解析后的文档。
#[derive(Debug, Clone)]
pub(crate) struct NftDocument {
    tables: Vec<TableEntry>,
}

impl NftDocument {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let malformed = || Error::Host(HostError::NatSnapshotMalformed);
        let document: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| malformed())?;
        let entries = document
            .get("nftables")
            .and_then(|value| value.as_array())
            .ok_or_else(malformed)?;
        let mut tables = Vec::new();
        for entry in entries {
            let Some(table) = entry.get("table") else {
                continue;
            };
            let table = table.as_object().ok_or_else(malformed)?;
            let name = table
                .get("name")
                .and_then(|value| value.as_str())
                .ok_or_else(malformed)?
                .to_owned();
            tables.push(TableEntry {
                name,
                family: table
                    .get("family")
                    .and_then(|value| value.as_str())
                    .map(str::to_owned),
                comment: table
                    .get("comment")
                    .and_then(|value| value.as_str())
                    .map(str::to_owned),
                handle: table.get("handle").and_then(|value| value.as_u64()),
            });
        }
        Ok(Self { tables })
    }
}

/// Reads the ownership of TABLE out of one parsed nft -j list tables document.
///
/// Every table entry is inspected, so a second table of the same name (impossible in nftables,
/// but not impossible in a doctored document) cannot hide behind the first. A document that does
/// not have the expected shape is refused instead of being read as "absent".
pub(crate) fn ownership(document: &NftDocument, marker: &str) -> Result<Ownership> {
    let malformed = || Error::Host(HostError::NatSnapshotMalformed);
    let mut found = Ownership::Absent;
    for table in &document.tables {
        if table.name != TABLE {
            continue;
        }
        let family = table.family.as_deref().ok_or_else(malformed)?;
        if family != FAMILY {
            // A table of this name in another family is also ours to leave alone, but it is not
            // the one this module creates; report it as foreign so the caller refuses to guess.
            found = Ownership::Foreign;
            continue;
        }
        found = if table.comment.as_deref() == Some(marker) {
            match found {
                Ownership::Foreign => Ownership::Foreign,
                _ => Ownership::Ours(table.handle.ok_or_else(malformed)?),
            }
        } else {
            Ownership::Foreign
        };
    }
    Ok(found)
}

/// The complete ruleset for one gateway state, as one atomic `nft -f -` document.
///
/// A member's packet keeps its overlay source address and names the destination inside the
/// gateway's LAN. In `postrouting` that packet has not yet left the overlay, so the selector that
/// identifies it is its **destination**: `ip daddr <published prefix> masquerade` rewrites the
/// source to the gateway's underlay address, and the reply is unrouted by the ordinary host route
/// for the member address. Selecting on `saddr` could never match a member's own overlay address
/// and would leave the packet un-NATed, so the LAN would answer a source it cannot reach.
///
/// `oifname` excludes the overlay link itself: a packet merely being tunnelled to another member
/// must never be rewritten here.
pub(crate) fn ruleset(
    interface: &str,
    masquerade: &BTreeSet<CidrPrefix>,
    marker: &str,
) -> Result<String> {
    if !valid_interface(interface) {
        return Err(Error::Host(HostError::TunName));
    }
    let mut v4 = false;
    let mut v6 = false;
    for prefix in masquerade {
        // A canonical prefix from `CidrPrefix` already has its host bits clear and its length in
        // range; this only re-checks the range as a belt for a hand-built value.
        let widest = if prefix.addr().is_ipv4() { 32 } else { 128 };
        if prefix.prefix_len() > widest {
            return Err(Error::Decode(DecodeError::InvalidValue {
                field: "NAT prefix",
                reason: "prefix length exceeds address width",
            }));
        }
        match prefix.addr() {
            std::net::IpAddr::V4(_) => v4 = true,
            std::net::IpAddr::V6(_) => v6 = true,
        }
    }
    if !v4 && !v6 {
        return Err(Error::Decode(DecodeError::InvalidValue {
            field: "NAT prefixes",
            reason: "at least one prefix is required",
        }));
    }
    let quoted = format!("\"{interface}\"");
    let mut document = String::with_capacity(512 + masquerade.len() * 48);
    document.push_str(&format!("create table {FAMILY} {TABLE} {{\n"));
    document.push_str(&format!("  comment \"{marker}\"\n"));
    document.push_str("  chain post {\n");
    // `masquerade` is a NAT statement: nftables only accepts it in a `type nat` chain, and a
    // `type filter` chain rejects the whole ruleset with "Operation not supported".
    document.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    // Returning traffic is not translated: a reply that already left the LAN must not be
    // rewritten again on its way back out through the overlay.
    document.push_str(&format!("    oifname {quoted} return\n"));
    for prefix in masquerade {
        let family = if prefix.addr().is_ipv4() { "ip" } else { "ip6" };
        // Each rule is pinned to the overlay ingress *and* the destination. The destination alone
        // is not enough: this table is `inet` and lives in the host namespace, so a bare
        // `daddr <prefix> masquerade` matches traffic this host sends itself, over any interface,
        // and rewrites its source to the LAN address — the machine's own egress becomes the
        // gateway's. `iifname` is what makes the rule about *forwarded member traffic only*.
        document.push_str(&format!(
            "    iifname {quoted} {family} daddr {prefix} masquerade\n"
        ));
    }
    document.push_str("  }\n");
    document.push_str("}\n");
    Ok(document)
}

/// The delete request for exactly this table, or `None` when nothing needs removing.
pub(crate) fn deletion(ownership: Ownership) -> Result<Option<String>> {
    match ownership {
        Ownership::Absent => Ok(None),
        Ownership::Ours(handle) => Ok(Some(format!("delete table {FAMILY} handle {handle}\n"))),
        // Never delete someone else's table, and never pretend the cleanup succeeded.
        Ownership::Foreign => Err(Error::Host(HostError::NatForeign)),
    }
}

fn valid_interface(interface: &str) -> bool {
    (1..16).contains(&interface.len())
        && interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn prefixes(values: &[&str]) -> BTreeSet<CidrPrefix> {
        values
            .iter()
            .map(|value| {
                let (address, len) = value.split_once('/').unwrap();
                CidrPrefix::new(address.parse::<IpAddr>().unwrap(), len.parse().unwrap()).unwrap()
            })
            .collect()
    }

    /// Splits one generated ruleset into its non-empty, trimmed lines.
    fn lines(document: &str) -> Vec<&str> {
        document
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect()
    }

    #[test]
    fn a_ruleset_names_the_table_marker_and_selects_the_published_destination() {
        let document = ruleset("bee0", &prefixes(&["10.5.0.0/16", "fd00::/64"]), MARKER).unwrap();
        assert!(document.starts_with("create table inet bee_nat {\n"));
        assert!(document.contains("comment \"bee-nat-v1-test\""));
        assert!(document.contains("oifname \"bee0\" return"));
        // masquerade 是 NAT 语句，只有 `type nat` 链接受它；`type filter` 会让整份规则集
        // 在 nft 里以 "Operation not supported" 整份失败。
        assert!(
            document.contains("type nat hook postrouting"),
            "the postrouting chain must be a nat chain, or nft rejects the masquerade statement"
        );
        assert!(!document.contains("type filter"));
    }

    /// Every masquerade rule must be confined to the overlay ingress.
    ///
    /// `inet bee_nat` is a host-wide table: without `iifname`, `ip daddr 0.0.0.0/0 masquerade`
    /// matches traffic this host sends itself over *any* interface and rewrites its source to the
    /// LAN address. The machine's own egress becomes the gateway's.
    ///
    /// Checked line by line, not by `contains("masquerade")`: the assertion is about the exact
    /// order and presence of selectors in each rule, and a weak substring test would accept a
    /// rule with only `daddr`.
    #[test]
    fn every_masquerade_rule_is_confined_to_the_overlay_ingress() {
        let interface = "bee0";
        let quoted = format!("iifname \"{interface}\"");
        let document =
            ruleset(interface, &prefixes(&["10.5.0.0/16", "fd00::/64"]), MARKER).unwrap();
        let mut rules = 0;
        for line in lines(&document) {
            if !line.contains("masquerade") {
                continue;
            }
            rules += 1;
            // `iifname "<tun>"` must come first, before the family and destination selectors.
            let ingress = line.find(&quoted);
            let destination = line.find("daddr");
            assert!(
                ingress.is_some(),
                "masquerade rule has no ingress selector, so it also rewrites this host's own \
                 traffic:\n{line}\n{document}"
            );
            assert!(
                destination.is_some(),
                "masquerade rule names no destination prefix:\n{line}"
            );
            assert!(
                ingress < destination,
                "the ingress selector must precede the destination selector:\n{line}"
            );
            assert!(
                line.starts_with(&quoted),
                "the rule must begin with the ingress selector:\n{line}"
            );
            // The source selector is a different defect, pinned separately: a member's packet
            // keeps its overlay source, so only the destination identifies it.
            assert!(
                !line.contains(" saddr "),
                "masquerade must not select saddr:\n{line}"
            );
        }
        assert_eq!(rules, 2, "one rule per masqueraded prefix:\n{document}");
        // The generated document must contain no masquerade rule outside the loop above.
        assert_eq!(
            document.matches("masquerade").count(),
            rules,
            "every masquerade occurrence must be a full rule:\n{document}"
        );
    }

    /// A ruleset builder that emitted only the destination must fail the check above. This pins
    /// the *test itself*, so the previous test cannot silently weaken into a substring match.
    #[test]
    fn a_rule_without_an_ingress_selector_is_rejected_by_the_check() {
        let interface = "bee0";
        let quoted = format!("iifname \"{interface}\"");
        // Exactly the defect shape: destination only.
        let defective = "  ip daddr 10.5.0.0/16 masquerade\n";
        let line = defective.trim();
        assert!(line.contains("masquerade"));
        assert!(
            line.find(&quoted).is_none(),
            "the defective rule must not carry an ingress selector"
        );
        // The same predicate the test above applies, in the negative direction.
        let accepted = line
            .find(&quoted)
            .zip(line.find("daddr"))
            .is_some_and(|(ingress, destination)| ingress < destination);
        assert!(!accepted, "a destination-only rule must be refused: {line}");
        // And the real output is accepted by that same predicate.
        let document = ruleset(interface, &prefixes(&["10.5.0.0/16"]), MARKER).unwrap();
        let rule = lines(&document)
            .into_iter()
            .find(|line| line.contains("masquerade"))
            .expect("one rule");
        assert!(
            rule.find(&quoted)
                .zip(rule.find("daddr"))
                .is_some_and(|(ingress, destination)| ingress < destination),
            "{rule}"
        );
    }

    #[test]
    fn an_empty_set_or_a_bad_interface_is_refused_rather_than_rendered() {
        assert!(ruleset("bee0", &prefixes(&[]), MARKER).is_err());
        assert!(ruleset("bee0;flush", &prefixes(&["10.5.0.0/16"]), MARKER).is_err());
        assert!(ruleset("", &prefixes(&["10.5.0.0/16"]), MARKER).is_err());
    }

    #[test]
    fn ownership_distinguishes_absent_ours_and_foreign() {
        let parse = |bytes: &[u8]| NftDocument::parse(bytes).unwrap();
        let absent = parse(br#"{"nftables": [{"metainfo": {}}]}"#);
        assert_eq!(ownership(&absent, MARKER).unwrap(), Ownership::Absent);
        let ours = parse(
            br#"{"nftables": [
                {"metainfo": {}},
                {"table": {"family": "inet", "name": "bee_nat", "comment": "bee-nat-v1-test", "handle": 42}}
            ]}"#,
        );
        assert_eq!(ownership(&ours, MARKER).unwrap(), Ownership::Ours(42));
        assert_eq!(
            ownership(&ours, "different-instance").unwrap(),
            Ownership::Foreign
        );
        let foreign = parse(
            br#"{"nftables": [
                {"table": {"family": "inet", "name": "bee_nat", "comment": null}}
            ]}"#,
        );
        assert_eq!(ownership(&foreign, MARKER).unwrap(), Ownership::Foreign);
        assert!(deletion(Ownership::Foreign).is_err());
        assert!(deletion(Ownership::Absent).unwrap().is_none());
        assert_eq!(
            deletion(Ownership::Ours(42)).unwrap().as_deref(),
            Some("delete table inet handle 42\n")
        );
    }
}

/// 把生成的规则集真的喂给 `nft`，而不是只比字符串。
///
/// 这一条针对的是一次真实缺陷：链类型写成 `type filter` 时，`masquerade` 会让 nft 以
/// "Operation not supported" 整份拒绝，而只做 `contains` 的断言发现不了。需要 root 与
/// `nft`；用 `scripts/owned-netns-test.py` 在独立 user/network 命名空间里跑。
#[cfg(test)]
mod nft_acceptance {
    use super::*;

    fn prefixes(items: &[&str]) -> BTreeSet<CidrPrefix> {
        items
            .iter()
            .map(|text| {
                let (address, length) = text.split_once('/').unwrap();
                CidrPrefix::new(address.parse().unwrap(), length.parse().unwrap()).unwrap()
            })
            .collect()
    }

    #[test]
    #[ignore = "requires scripts/owned-netns-test.py inside a fresh user/network namespace"]
    fn nft_accepts_the_generated_ruleset() {
        assert_eq!(std::env::var("BEE_TEST_OWNED_KERNEL").as_deref(), Ok("1"));
        let document = ruleset("bee0", &prefixes(&["10.5.0.0/16", "fd00::/64"]), MARKER).unwrap();
        let mut child = std::process::Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("nft must be installed for this test");
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(document.as_bytes())
                .unwrap();
        }
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "nft rejected the generated ruleset:\n{document}"
        );
        // 清理：测试结束时不能留下表。
        assert!(
            std::process::Command::new("nft")
                .args(["delete", "table", FAMILY, TABLE])
                .status()
                .unwrap()
                .success(),
            "the table must be removable after a successful install"
        );
    }
}
