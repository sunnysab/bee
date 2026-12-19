//! 跨网双方许可的地址范围交集。
//!
//! 地址集合分别表示发起方来源和目标；空集合始终表示不允许。
//! 调用方须先验证双方许可的网络对、受众、方向、期限和签发者资格。

use crate::{Error, Result, routing::CidrPrefix};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// 每侧每个来源或目标集合允许的最大前缀数。
pub const PEERING_MAX_CIDRS: usize = 32;

/// 同一发起方向的来源和目标范围；两者都是白名单。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressScope {
    pub sources: Vec<CidrPrefix>,
    pub destinations: Vec<CidrPrefix>,
}

/// 方向相对于同一发布方和接收方解释，双方输入必须使用相同视角。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeeringScope {
    pub publisher_to_recipient: AddressScope,
    pub recipient_to_publisher: AddressScope,
}

pub(super) fn validate(prefixes: &[CidrPrefix]) -> Result<()> {
    if prefixes.len() > PEERING_MAX_CIDRS {
        return Err(Error::Rpc(crate::RpcFailure::PeeringScopeCapacity));
    }
    let mut seen = BTreeSet::new();
    for prefix in prefixes {
        if !seen.insert(*prefix)
            || prefix.is_default()
            || !prefix.routable()
            || matches!(prefix.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        {
            return Err(crate::DecodeError::InvalidValue {
                field: "peering scope prefixes",
                reason: "prefixes must be distinct, routable, non-default, and not IPv4-mapped IPv6",
            }.into());
        }
    }
    Ok(())
}

fn intersect(left: &[CidrPrefix], right: &[CidrPrefix]) -> Result<Vec<CidrPrefix>> {
    validate(left)?;
    validate(right)?;
    let mut prefixes = BTreeSet::new();
    for a in left {
        for b in right {
            if a.covers(b) {
                prefixes.insert(*b);
            } else if b.covers(a) {
                prefixes.insert(*a);
            }
        }
    }
    // 重叠范围只保留覆盖范围，避免冗余但不扩大许可。
    Ok(prefixes
        .iter()
        .copied()
        .filter(|item| {
            !prefixes
                .iter()
                .any(|other| other != item && other.covers(item))
        })
        .collect())
}

/// 计算两个同视角许可的交集；本函数不执行身份验证或批准检查。
pub fn effective_scope(left: &PeeringScope, right: &PeeringScope) -> Result<PeeringScope> {
    fn direction(left: &AddressScope, right: &AddressScope) -> Result<AddressScope> {
        Ok(AddressScope {
            sources: intersect(&left.sources, &right.sources)?,
            destinations: intersect(&left.destinations, &right.destinations)?,
        })
    }
    Ok(PeeringScope {
        publisher_to_recipient: direction(
            &left.publisher_to_recipient,
            &right.publisher_to_recipient,
        )?,
        recipient_to_publisher: direction(
            &left.recipient_to_publisher,
            &right.recipient_to_publisher,
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(addr: &str, len: u8) -> CidrPrefix {
        CidrPrefix::new(addr.parse().unwrap(), len).unwrap()
    }

    #[test]
    fn peering_effective_scope_intersects_per_direction_and_family() {
        let a = prefix("10.1.0.0", 16);
        let b = prefix("10.1.2.0", 24);
        let v6 = prefix("fd01::", 32);
        let left = PeeringScope {
            publisher_to_recipient: AddressScope {
                sources: vec![a, v6],
                destinations: vec![a],
            },
            recipient_to_publisher: AddressScope {
                sources: vec![v6],
                destinations: vec![a],
            },
        };
        let right = PeeringScope {
            publisher_to_recipient: AddressScope {
                sources: vec![b],
                destinations: vec![b],
            },
            recipient_to_publisher: AddressScope {
                sources: vec![a],
                destinations: vec![a],
            },
        };
        let result = effective_scope(&left, &right).unwrap();
        assert_eq!(result.publisher_to_recipient.sources, vec![b]);
        assert_eq!(result.publisher_to_recipient.destinations, vec![b]);
        assert!(result.recipient_to_publisher.sources.is_empty());
        assert_eq!(result.recipient_to_publisher.destinations, vec![a]);
        assert_eq!(effective_scope(&right, &left).unwrap(), result);
    }

    #[test]
    fn peering_effective_scope_empty_side_is_deny() {
        let one = PeeringScope {
            publisher_to_recipient: AddressScope {
                sources: vec![prefix("10.0.0.0", 8)],
                destinations: vec![prefix("10.0.0.0", 8)],
            },
            ..PeeringScope::default()
        };
        assert_eq!(
            effective_scope(&one, &PeeringScope::default()).unwrap(),
            PeeringScope::default()
        );
        assert_eq!(
            effective_scope(&PeeringScope::default(), &one).unwrap(),
            PeeringScope::default()
        );
    }

    #[test]
    fn peering_effective_scope_rejects_duplicates_and_over_limit() {
        let mut scope = PeeringScope::default();
        let a = prefix("10.0.0.0", 8);
        scope.publisher_to_recipient.sources = vec![a, a];
        assert!(effective_scope(&scope, &PeeringScope::default()).is_err());
        scope.publisher_to_recipient.sources = vec![a; PEERING_MAX_CIDRS + 1];
        assert!(effective_scope(&scope, &PeeringScope::default()).is_err());
        assert!(CidrPrefix::new("10.0.0.1".parse().unwrap(), 24).is_err());
    }
}
