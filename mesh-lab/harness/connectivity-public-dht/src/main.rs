use mainline::{Dht, Id};
use serde_json::json;
use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

// Literal DNS results captured by the operator; never follow nodes learned in replies.
const BOOTSTRAP: [SocketAddrV4; 3] = [
    SocketAddrV4::new(Ipv4Addr::new(69, 171, 229, 73), 6881),
    SocketAddrV4::new(Ipv4Addr::new(154, 85, 102, 30), 6881),
    SocketAddrV4::new(Ipv4Addr::new(212, 129, 33, 59), 6881),
];

fn permitted(address: SocketAddrV4) -> bool {
    BOOTSTRAP.contains(&address)
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if arguments.as_slice() != ["--allow-public-read-only"] {
        return Err("EXPLICIT_PUBLIC_READ_ONLY_CONSENT_REQUIRED".into());
    }
    let started = Instant::now();
    let client = Dht::builder()
        .client_only()
        .bootstrap(&BOOTSTRAP)
        .request_filter(permitted)
        .request_timeout(Duration::from_secs(1))
        .port(0)
        .build()?;
    let result = (|| -> Result<_, Box<dyn Error>> {
        if client.try_info()?.server_mode() {
            return Err("STRICT_CLIENT_REQUIRED".into());
        }
        // This is fresh public test data, not any Mesh network or protected discovery key.
        let (peers, status) = client.try_get_peers(Id::random())?;
        let mut peer_count = 0usize;
        for batch in peers {
            peer_count = peer_count.saturating_add(batch.len()).min(64);
        }
        status.recv()?;
        let info = client.try_info()?;
        if info.server_mode() {
            return Err("STRICT_CLIENT_CHANGED_MODE".into());
        }
        // This diagnostic has an active, checked actor; the legacy accessor only reads its table.
        #[allow(deprecated)]
        let routing_nodes_learned = client.to_bootstrap().len();
        Ok((
            info.public_address().is_some(),
            info.dht_size_estimate().0,
            peer_count,
            routing_nodes_learned,
        ))
    })();
    // Always reclaim the actor before reporting query errors.
    let shutdown = client.shutdown_timeout(Duration::from_secs(2));
    let (wan_observed, size_estimate, peer_count, routing_nodes_learned) = result?;
    shutdown?;
    let responded = wan_observed || routing_nodes_learned > 0;
    println!(
        "{}",
        json!({
            "status": if responded { "PASS_PUBLIC_BOOTSTRAP_RESPONSE" } else { "INCONCLUSIVE_PUBLIC_UDP" },
            "synthetic_key": true, "real_discovery_secret_used": false,
            "strict_client_only": true, "server_mode": false,
            "bootstrap_count": BOOTSTRAP.len(), "literal_bootstrap_only": true,
            "learned_destinations_allowed": false, "announce_sent": false,
            "public_address_observed": wan_observed, "dht_size_estimate": size_estimate,
        "routing_nodes_learned": routing_nodes_learned,
            "untrusted_peer_count": peer_count, "full_dht_traversal": false,
            "mesh_join_tested": false, "shutdown_confirmed": true,
            "elapsed_ms": started.elapsed().as_millis(),
            "public_deployment_allowed": false, "controlled_public_relay_test_allowed": false,
        })
    );
    if !responded {
        std::process::exit(2);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_literal_bootstrap_tuples_are_permitted() {
        assert!(BOOTSTRAP.iter().copied().all(permitted));
        for address in [
            "127.0.0.1:6881",
            "10.0.0.1:6881",
            "192.168.1.1:6881",
            "169.254.169.254:80",
            "8.8.8.8:6881",
            "69.171.229.73:6882",
        ] {
            assert!(!permitted(address.parse().expect("fixture address")));
        }
    }
}
