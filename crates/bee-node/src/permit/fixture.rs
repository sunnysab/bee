//! Fixture-only topology declarations: the isolated kernel fixture and its strict subsets.
//!
//! Every fixed topology in this crate lives here, behind `isolated-kernel-fixture`. A production
//! build compiles none of it, so no caller of the permit loader can name one.
use super::*;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawFixtureAuthorization {
    version: u8,
    purpose: String,
    source_manifest_sha256: String,
    created_at: u64,
    expires_at: u64,
    cleanup_id: String,
    #[serde(default)]
    public_dht: bool,
    #[serde(default)]
    discovery_peers: bool,
    #[serde(default)]
    gateway_mapping: Option<RawGatewayMapping>,
    /// Build-level isolated DHT role and allowlist. Absent or empty leaves the role disabled.
    #[serde(default)]
    isolated_dht: Vec<SocketAddrV4>,
}

pub(crate) struct FixtureAuthorization {
    pub(crate) pins: Pins,
    pub(crate) created_at: u64,
    pub(crate) expires_at: u64,
    pub(crate) cleanup_id: [u8; 16],
    pub(crate) public_dht: bool,
    pub(crate) discovery_peers: bool,
    pub(crate) gateway_mapping: Option<GatewayMapping>,
    pub(crate) isolated_dht: Vec<SocketAddrV4>,
}

pub(super) fn strict_fixture_mapping(
    mapping: &GatewayMapping,
    public_dht: bool,
    _discovery_peers: bool,
) -> Result<()> {
    // The dynamic-peer role is authorized next to a mapping on purpose: the fixture relays a dial
    // to the mapped tuple, so the publisher has to admit an address the mapping itself produced.
    // Everything else about a mapping fixture stays fixed.
    mapping.validate_declaration()?;
    require(
        !public_dht
            && mapping.gateway == Ipv4Addr::new(11, 0, 0, 3)
            && mapping.mesh == SocketAddrV4::new(Ipv4Addr::new(11, 0, 0, 1), 47817)
            // The fixture may declare the IGD HTTP ports it actually serves, but only the fixed
            // range on the fixture gateway; anything else stays refused.
            && mapping
                .upnp_http_ports
                .iter()
                .all(|port| FIXTURE_UPNP_PORTS.contains(port))
            && mapping
                .upnp_http_ports
                .iter()
                .enumerate()
                .all(|(index, port)| !mapping.upnp_http_ports[..index].contains(port))
            && mapping.protocols.iter().all(|p| {
                matches!(
                    p,
                    MappingProtocol::Pcp | MappingProtocol::NatPmp | MappingProtocol::Upnp
                )
            }),
        "FIXTURE_MAPPING_DENIED",
    )
}

impl FixtureAuthorization {
    /// Decode and bound one fixture grant document; `wall` is UNIX seconds.
    pub(super) fn decode(document: &[u8], wall: u64) -> Result<Self> {
        // This is the build-time fixture authorization, not the on-disk host policy. Its
        // signed/hash-pinned interchange remains JSON and is deliberately not a TOML config.
        require(document.len() <= MAX_JSON, "NATIVE_JSON_SIZE")?;
        let raw: RawFixtureAuthorization =
            serde_json::from_slice(document).map_err(|_| Error::Invalid("NATIVE_JSON"))?;
        require(
            raw.version == 1 && raw.purpose == "isolated_kernel_fixture_authorization",
            "FIXTURE_AUTHORIZATION_SCHEMA",
        )?;
        require(
            raw.expires_at > raw.created_at
                && raw
                    .expires_at
                    .checked_sub(raw.created_at)
                    .is_some_and(|window| window <= 90)
                && wall >= raw.created_at
                && wall < raw.expires_at,
            "FIXTURE_AUTHORIZATION_WINDOW",
        )?;
        let gateway_mapping = raw
            .gateway_mapping
            .map(RawGatewayMapping::into_mapping)
            .transpose()?;
        if let Some(mapping) = &gateway_mapping {
            // The grant hands out roles, not one node's shape: it may pair a gateway mapping with
            // the dynamic-peer role so a fixture can run a publisher and a dialer. No single node
            // spec may hold both, and that rule stays in `strict_fixture_mapping` for every spec
            // that maps.
            strict_fixture_mapping(mapping, raw.public_dht, raw.discovery_peers)?;
        }
        require(
            !(raw.public_dht && !raw.isolated_dht.is_empty())
                && raw.isolated_dht.len() <= 3
                && raw.isolated_dht.iter().all(|address| {
                    matches!(address.ip().octets(), [11, 0, 0, 1..=3])
                        && (6881..=6883).contains(&address.port())
                }),
            "FIXTURE_ISOLATED_DHT_DENIED",
        )?;
        let mut unique = BTreeSet::new();
        require(
            raw.isolated_dht
                .iter()
                .all(|address| unique.insert(*address)),
            "FIXTURE_ISOLATED_DHT_DENIED",
        )?;
        let source = hex(&raw.source_manifest_sha256)?;
        // The reviewed subject and its authorization are the grant document itself, so both
        // digests are derived from the bytes this process read rather than declared twice.
        let digest = Sha256::digest(document);
        Ok(Self {
            pins: Pins {
                source,
                review: digest.into(),
                authorization: Sha256::digest(digest).into(),
            },
            created_at: raw.created_at,
            expires_at: raw.expires_at,
            cleanup_id: hex(&raw.cleanup_id)?,
            public_dht: raw.public_dht,
            discovery_peers: raw.discovery_peers,
            gateway_mapping,
            isolated_dht: raw.isolated_dht,
        })
    }
}

/// The fixture grant this build was compiled with, if the operator declared one.
///
/// A build without the fixture environment carries no grant, so every fixture constructor then
/// refuses with `NATIVE_FIXTURE_AUTHORITY_MISSING` instead of inventing a topology.
pub(crate) fn fixture_build_authority() -> Result<FixtureAuthorization> {
    let document = option_env!("BEE_FIXTURE_AUTHORIZATION_JSON")
        .ok_or(Error::Invalid("NATIVE_FIXTURE_AUTHORITY_MISSING"))?;
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid("FIXTURE_CLOCK"))?
        .as_secs();
    FixtureAuthorization::decode(document.as_bytes(), wall)
}

pub(super) fn check_fixture_discovery_authority(
    spec: &Spec,
    authority: &Spec,
    build: &FixtureAuthorization,
) -> Result<()> {
    for candidate in [spec, authority] {
        if let Some(mapping) = &candidate.gateway_mapping {
            strict_fixture_mapping(mapping, candidate.public_dht, candidate.discovery_peers)?;
            require(
                build
                    .gateway_mapping
                    .as_ref()
                    .is_some_and(|parent| mapping.is_subset_of(parent)),
                "NATIVE_FIXTURE_AUTHORITY_DENIED",
            )?;
        }
        require(
            candidate.pins.as_ref() == Some(&build.pins)
                && candidate.cleanup_id == Some(build.cleanup_id)
                && candidate
                    .created_at
                    .is_some_and(|at| at >= build.created_at)
                && candidate
                    .expires_at
                    .is_some_and(|at| at <= build.expires_at)
                && match (candidate.expires_at, candidate.created_at) {
                    (Some(expires), Some(created)) => {
                        (1..=90).contains(&expires.saturating_sub(created))
                    }
                    _ => false,
                }
                && (!candidate.public_dht || build.public_dht)
                && (!candidate.discovery_peers || build.discovery_peers),
            "NATIVE_FIXTURE_AUTHORITY_DENIED",
        )?;
    }
    require(
        spec.created_at >= authority.created_at
            && spec.expires_at <= authority.expires_at
            && (!spec.public_dht || authority.public_dht)
            && (!spec.discovery_peers || authority.discovery_peers)
            && match (&spec.gateway_mapping, &authority.gateway_mapping) {
                (None, _) => true,
                (Some(child), Some(parent)) => child.is_subset_of(parent),
                (Some(_), None) => false,
            },
        "NATIVE_FIXTURE_AUTHORITY_DENIED",
    )
}

pub(super) fn fixture_mapping_ready(
    spec: &Spec,
    authority: &Spec,
    build: &FixtureAuthorization,
) -> Result<()> {
    check_fixture_discovery_authority(spec, authority, build)?;
    for candidate in [spec, authority] {
        if let Some(mapping) = &candidate.gateway_mapping {
            require(
                mapping.protocols.iter().all(|p| {
                    matches!(
                        p,
                        MappingProtocol::Pcp | MappingProtocol::NatPmp | MappingProtocol::Upnp
                    )
                }) && mapping
                    .upnp_http_ports
                    .iter()
                    .all(|port| FIXTURE_UPNP_PORTS.contains(port)),
                "NATIVE_FIXTURE_MAPPING_NOT_READY",
            )?;
        }
    }
    Ok(())
}

/// Produces one fixture permit from a declaration pair, after every build-level gate.
///
/// The topology is chosen from the roles the declarations actually enable, so a mapping-only
/// fixture never gains the discovery testnet and vice versa.
pub(super) fn authorize_fixture(
    spec: Spec,
    authority: &Spec,
    host_userns_inode: u64,
    host_netns_inode: u64,
) -> Result<NativePermit> {
    let declares_isolated_dht = [&spec, authority].iter().any(|candidate| {
        candidate.allowed_endpoints.iter().any(|endpoint| {
            endpoint.protocol == Protocol::Udp
                && match endpoint.address {
                    SocketAddr::V4(address) => {
                        matches!(address.ip().octets(), [11, 0, 0, 1..=3])
                            && (6881..=6883).contains(&address.port())
                    }
                    SocketAddr::V6(_) => false,
                }
        })
    });
    let roles = spec.public_dht
        || spec.discovery_peers
        || authority.public_dht
        || authority.discovery_peers
        || spec.gateway_mapping.is_some()
        || authority.gateway_mapping.is_some()
        || declares_isolated_dht;
    let (fixture, isolated_dht) = if roles {
        let build = fixture_build_authority()?;
        fixture_mapping_ready(&spec, authority, &build)?;
        let fixture = isolated::facts(host_userns_inode, host_netns_inode)?;
        discovery::routes::check()?;
        (fixture, build.isolated_dht)
    } else {
        (
            isolated::facts(host_userns_inode, host_netns_inode)?,
            Vec::new(),
        )
    };
    NativePermit::authorize_isolated_dht_fixture(spec, authority, fixture, isolated_dht)
}
