use mesh_core::{
    identity::{Identity, Trust},
    transport::NetScope,
};
use mesh_lab::{Limits, Node};
use portmapper::{Client, Config, GatewayBinding, Protocol};
use serde_json::json;
use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    time::Duration,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err("EXPECTED_PROTOCOL_LOCAL_GATEWAY_INTERFACE".into());
    }
    let protocol = &args[0];
    if !matches!(protocol.as_str(), "pcp" | "nat-pmp" | "upnp" | "node") {
        return Err("BAD_PROTOCOL".into());
    }
    let local: Ipv4Addr = args[1].parse()?;
    let gateway: Ipv4Addr = args[2].parse()?;
    let uid_map = std::fs::read_to_string("/proc/self/uid_map")?;
    let map: Vec<&str> = uid_map.split_whitespace().collect();
    let netns = std::fs::read_link("/proc/self/ns/net")?
        .to_string_lossy()
        .into_owned();
    if map.len() != 3
        || map[0] != "0"
        || map[2] != "1"
        || std::env::var("BEE_CONNECTIVITY_FIXTURE_NETNS")? != netns
        || local != Ipv4Addr::new(10, 77, 0, 1)
        || gateway != Ipv4Addr::new(10, 77, 0, 2)
    {
        return Err("OWNED_GATEWAY_FIXTURE_REQUIRED".into());
    }
    let identity = Identity::generate()?;
    let mut trust = Trust::new([0x6a; 32]);
    trust.add(identity.public(), false, true);
    let mut node = Node::bind_in_scope(
        identity,
        trust,
        &[SocketAddr::new(IpAddr::V4(local), 0)],
        NetScope::IsolatedLab,
        Limits::default(),
    )?;
    let actual = node.addresses()?[0];
    let mesh_port = NonZeroU16::new(actual.port()).ok_or("NODE_SOCKET_NOT_BOUND")?;
    if protocol == "node" {
        node.enable_port_mapping(
            GatewayBinding {
                local_addr: local,
                gateway_addr: gateway,
                interface: args[3].clone(),
            },
            &tokio::runtime::Handle::current(),
        )?;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                node.poll(
                    wall.saturating_add(started.elapsed().as_secs()),
                    started.elapsed().as_millis() as u64,
                )?;
                if let Some(mapping) = node.port_mapping_observation() {
                    return Ok::<_, mesh_core::Error>(mapping);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let shutdown = node.disable_port_mapping().await;
        let mapping = result??;
        shutdown?;
        if SocketAddr::V4(mapping.local) != actual || node.port_mapping_observation().is_some() {
            return Err("NODE_LIFECYCLE_OR_SOCKET_MISMATCH".into());
        }
        println!(
            "{}",
            json!({
                "status": "PASS_NODE_LIFECYCLE_COMPONENT", "requested_protocol": protocol,
                "actual_protocol": format!("{:?}", mapping.protocol),
                "mesh_socket_bound": true, "mesh_protocol_tested": false,
                "node_lifecycle_tested": true, "local": actual.to_string(),
                "external": mapping.external.to_string(),
                "lease_seconds": mapping.lease.map(|value| value.as_secs()),
                "reachability": "unknown", "generation": mapping.generation,
                "shutdown_confirmed": true, "observation_cleared": true,
                "public_deployment_allowed": false, "controlled_public_relay_test_allowed": false,
            })
        );
        return Ok(());
    }
    let client = Client::new_bound(
        Config {
            enable_upnp: protocol == "upnp",
            enable_pcp: protocol == "pcp",
            enable_nat_pmp: protocol == "nat-pmp",
            protocol: Protocol::Udp,
        },
        GatewayBinding {
            local_addr: local,
            gateway_addr: gateway,
            interface: args[3].clone(),
        },
    )?;
    let mut watcher = client.watch_mapping_info();
    client.update_local_port(mesh_port);
    let result = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let value = watcher.borrow_and_update().clone();
            if let Some(value) = value {
                return Ok::<_, tokio::sync::watch::error::RecvError>(value);
            }
            watcher.changed().await?;
        }
    })
    .await;
    let shutdown = client.shutdown().await;
    let mapping = result??;
    shutdown?;
    if SocketAddr::V4(mapping.local) != actual || watcher.borrow().is_some() {
        return Err("SOCKET_OR_SHUTDOWN_MISMATCH".into());
    }
    println!(
        "{}",
        json!({
            "status": "PASS_COMPONENT", "requested_protocol": protocol,
            "actual_protocol": format!("{:?}", mapping.protocol),
            "mesh_socket_bound": true, "mesh_protocol_tested": false,
            "local": actual.to_string(), "external": mapping.external.to_string(),
            "lease_seconds": mapping.lease.map(|value| value.as_secs()),
            "shutdown_confirmed": true, "observation_cleared": true,
            "public_deployment_allowed": false, "controlled_public_relay_test_allowed": false,
        })
    );
    drop(node);
    Ok(())
}
