//! The one nftables table this helper owns, rendered from parameters only.
//!
//! The table name, the chain shapes and every rule are constants of this module: a caller can
//! supply only the overlay interface name and the prefix set, and each prefix reaches the
//! ruleset as a canonical `address/length` inside a named interval set. Nothing is assembled from
//! remote strings, and no rule text ever comes from the member.
//!
//! Ownership is recorded in the table comment. A table with the same name but a different
//! comment was not created by this helper, so it is refused rather than replaced or deleted.

use bee_core::{Error, Result, routing::CidrPrefix};
use std::collections::BTreeSet;

/// Fixed table identity. Only this exact `inet` table is ever created, replaced or deleted.
pub(crate) const FAMILY: &str = "inet";
pub(crate) const TABLE: &str = "bee_nat";
/// Written into the table comment and compared verbatim on every later inspection.
pub(crate) const MARKER: &str = "bee-nat-v1";

/// What one `nft list tables` inspection found for [`TABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ownership {
    /// No table of that name exists.
    Absent,
    /// The table carries this helper's marker.
    Ours,
    /// A table of that name exists but was created by someone else.
    Foreign,
}

/// Reads the ownership of [`TABLE`] out of one `nft -j list tables` document.
///
/// Every `table` entry is inspected, so a second table of the same name (impossible in nftables,
/// but not impossible in a doctored document) cannot hide behind the first. A document that does
/// not have the expected shape is refused instead of being read as "absent".
pub(crate) fn ownership(document: &serde_json::Value) -> Result<Ownership> {
    let malformed = || Error::Invalid("HOST_NAT_SNAPSHOT_MALFORMED");
    let entries = document
        .get("nftables")
        .and_then(|value| value.as_array())
        .ok_or_else(malformed)?;
    let mut found = Ownership::Absent;
    for entry in entries {
        let Some(table) = entry.get("table") else {
            continue;
        };
        let table = table.as_object().ok_or_else(malformed)?;
        let name = table
            .get("name")
            .and_then(|value| value.as_str())
            .ok_or_else(malformed)?;
        if name != TABLE {
            continue;
        }
        let family = table
            .get("family")
            .and_then(|value| value.as_str())
            .ok_or_else(malformed)?;
        if family != FAMILY {
            // A table of this name in another family is also ours to leave alone, but it is not
            // the one this module creates; report it as foreign so the caller refuses to guess.
            found = Ownership::Foreign;
            continue;
        }
        let comment = table.get("comment").and_then(|value| value.as_str());
        found = if comment == Some(MARKER) {
            match found {
                Ownership::Foreign => Ownership::Foreign,
                _ => Ownership::Ours,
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
pub(crate) fn ruleset(interface: &str, masquerade: &BTreeSet<CidrPrefix>) -> Result<String> {
    if !valid_interface(interface) {
        return Err(Error::Invalid("HOST_NAT_INTERFACE"));
    }
    let mut v4 = false;
    let mut v6 = false;
    for prefix in masquerade {
        // A canonical prefix from `CidrPrefix` already has its host bits clear and its length in
        // range; this only re-checks the range as a belt for a hand-built value.
        let widest = if prefix.addr().is_ipv4() { 32 } else { 128 };
        if prefix.prefix_len() > widest {
            return Err(Error::Invalid("HOST_NAT_PREFIX"));
        }
        match prefix.addr() {
            std::net::IpAddr::V4(_) => v4 = true,
            std::net::IpAddr::V6(_) => v6 = true,
        }
    }
    if !v4 && !v6 {
        return Err(Error::Invalid("HOST_NAT_EMPTY"));
    }
    let quoted = format!("\"{interface}\"");
    let mut document = String::with_capacity(512 + masquerade.len() * 48);
    document.push_str(&format!("table {FAMILY} {TABLE} {{\n"));
    document.push_str(&format!("  comment \"{MARKER}\"\n"));
    document.push_str("  chain post {\n");
    // `masquerade` is a NAT statement: nftables only accepts it in a `type nat` chain, and a
    // `type filter` chain rejects the whole ruleset with "Operation not supported".
    document.push_str("    type nat hook postrouting priority srcnat; policy accept;\n");
    // The overlay device is named, never inferred: a rule that only matched "not the underlay"
    // would also rewrite traffic this host sends on its own behalf.
    document.push_str(&format!("    oifname {quoted} return\n"));
    for prefix in masquerade {
        let family = if prefix.addr().is_ipv4() { "ip" } else { "ip6" };
        // Member traffic keeps its overlay source; the LAN is the destination.
        document.push_str(&format!("    {family} daddr {prefix} masquerade\n"));
    }
    document.push_str("  }\n");
    document.push_str("}\n");
    Ok(document)
}

/// The delete request for exactly this table, or `None` when nothing needs removing.
pub(crate) fn deletion(ownership: Ownership) -> Result<Option<String>> {
    match ownership {
        Ownership::Absent => Ok(None),
        Ownership::Ours => Ok(Some(format!("delete table {FAMILY} {TABLE}\n"))),
        // Never delete someone else's table, and never pretend the cleanup succeeded.
        Ownership::Foreign => Err(Error::Invalid("HOST_NAT_FOREIGN")),
    }
}

fn valid_interface(interface: &str) -> bool {
    (1..16).contains(&interface.len())
        && interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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

    #[test]
    fn a_ruleset_names_the_table_marker_and_selects_the_published_destination() {
        let document = ruleset("bee0", &prefixes(&["10.5.0.0/16", "fd00::/64"])).unwrap();
        assert!(document.starts_with("table inet bee_nat {\n"));
        assert!(document.contains("comment \"bee-nat-v1\""));
        assert!(document.contains("oifname \"bee0\" return"));
        // A member's packet keeps its overlay source, so only the destination identifies the
        // traffic that must be masqueraded on the way to the LAN.
        assert!(document.contains("ip daddr 10.5.0.0/16 masquerade"));
        assert!(document.contains("ip6 daddr fd00::/64 masquerade"));
        // The source selector is the defect this test pins: it can never match a member's own
        // overlay address, so the packet would leave un-NATed.
        assert!(
            !document.contains(" saddr "),
            "masquerade must select the destination prefix, not the source:\n{document}"
        );
        // masquerade 是 NAT 语句，只有 `type nat` 链接受它；`type filter` 会让整份规则集
        // 在 nft 里以 "Operation not supported" 整份失败。
        assert!(
            document.contains("type nat hook postrouting"),
            "the postrouting chain must be a nat chain, or nft rejects the masquerade statement"
        );
        assert!(!document.contains("type filter"));
    }

    #[test]
    fn an_empty_set_or_a_bad_interface_is_refused_rather_than_rendered() {
        assert!(ruleset("bee0", &prefixes(&[])).is_err());
        assert!(ruleset("bee0;flush", &prefixes(&["10.5.0.0/16"])).is_err());
        assert!(ruleset("", &prefixes(&["10.5.0.0/16"])).is_err());
    }

    #[test]
    fn ownership_distinguishes_absent_ours_and_foreign() {
        let absent = serde_json::json!({"nftables": [{"metainfo": {}}]});
        assert_eq!(ownership(&absent).unwrap(), Ownership::Absent);
        let ours = serde_json::json!({"nftables": [
            {"metainfo": {}},
            {"table": {"family": "inet", "name": "bee_nat", "comment": "bee-nat-v1"}}
        ]});
        assert_eq!(ownership(&ours).unwrap(), Ownership::Ours);
        let foreign = serde_json::json!({"nftables": [
            {"table": {"family": "inet", "name": "bee_nat", "comment": null}}
        ]});
        assert_eq!(ownership(&foreign).unwrap(), Ownership::Foreign);
        assert!(deletion(Ownership::Foreign).is_err());
        assert!(deletion(Ownership::Absent).unwrap().is_none());
        assert_eq!(
            deletion(Ownership::Ours).unwrap().as_deref(),
            Some("delete table inet bee_nat\n")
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
        let document = ruleset("bee0", &prefixes(&["10.5.0.0/16", "fd00::/64"])).unwrap();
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
