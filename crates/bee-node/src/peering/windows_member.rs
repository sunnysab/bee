//! Windows 仅作为普通成员，网关身份和前缀由受保护的本机配置指定。
use super::PeeringRoute;
use crate::{Node, management_rpc::Hex};
use bee_core::{Error, PeerContextId, Result, SessionScope, routing::CidrPrefix};
use serde::Deserialize;
use std::{collections::BTreeSet, net::SocketAddr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberMapping {
    local_gateway: Hex<32>,
    remote_gateway: Hex<32>,
    remote_network: Hex<6>,
    export_prefixes: Vec<String>,
    import_prefixes: Vec<String>,
}

fn prefix(text: &str) -> Result<CidrPrefix> {
    let invalid = || Error::Invalid("BAD_PEERING_ROUTE_PREFIX");
    let (address, len) = text.split_once('/').ok_or_else(invalid)?;
    let prefix = CidrPrefix::new(
        address.parse().map_err(|_| invalid())?,
        len.parse().map_err(|_| invalid())?,
    )?;
    if prefix.to_string() != text
        || !prefix.routable()
        || !bee_platform::tun::private_prefix(prefix)
    {
        return Err(invalid());
    }
    Ok(prefix)
}

impl Node {
    pub(crate) fn configure_member_mappings(
        &mut self,
        mappings: Vec<MemberMapping>,
        endpoints: impl Iterator<Item = SocketAddr>,
    ) -> Result<()> {
        if mappings.len() > 32 || !self.peering.routes.is_empty() {
            return Err(Error::Invalid("BAD_PEERING_ROUTE"));
        }
        let underlay: BTreeSet<_> = endpoints.map(|a| a.ip().to_canonical()).collect();
        let mut contexts = BTreeSet::new();
        let mut prefixes = Vec::<(CidrPrefix, PeerContextId, bool)>::new();
        let mut routes = Vec::with_capacity(mappings.len());
        for mapping in mappings {
            let local_gateway = mapping.local_gateway.0;
            let remote = (mapping.remote_network.0, mapping.remote_gateway.0);
            let context = PeerContextId::derive((self.trust.network, local_gateway), remote)?;
            if local_gateway == self.id()
                || remote.1 == self.id()
                || context.bytes() == SessionScope::Member(self.trust.network).bytes()
                || !contexts.insert(context)
            {
                return Err(Error::Invalid("BAD_PEERING_ROUTE"));
            }
            let mut parse = |entries: &[String], import: bool| -> Result<Vec<CidrPrefix>> {
                if !(1..=32).contains(&entries.len()) {
                    return Err(Error::Invalid("BAD_PEERING_ROUTE_PREFIX"));
                }
                entries
                    .iter()
                    .map(|text| {
                        let p = prefix(text)?;
                        if prefixes.iter().any(|(other, owner, other_import)| {
                            other.overlaps(&p)
                                && !(*other == p && *owner != context && !import && !other_import)
                        }) {
                            return Err(Error::Invalid("PEERING_PREFIX_INVALID_OR_OVERLAPPING"));
                        }
                        if underlay.iter().any(|&ip| p.contains(ip)) {
                            return Err(Error::Rpc(
                                bee_core::RpcFailure::PeeringUnderlayPrefixConflict,
                            ));
                        }
                        prefixes.push((p, context, import));
                        Ok(p)
                    })
                    .collect()
            };
            let export_prefixes = parse(&mapping.export_prefixes, false)?;
            let import_prefixes = parse(&mapping.import_prefixes, true)?;
            for v4 in [false, true] {
                let family = |p: &CidrPrefix| p.addr().is_ipv4() == v4;
                if export_prefixes.iter().any(family) != import_prefixes.iter().any(family) {
                    return Err(Error::Invalid("PEERING_PREFIX_FAMILY_MISMATCH"));
                }
            }
            routes.push(PeeringRoute {
                context,
                local_gateway,
                export_prefixes,
                import_prefixes,
            });
        }
        self.peering.routes = routes;
        Ok(())
    }
}
