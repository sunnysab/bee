use super::*;
use bee_core::native::{
    Endpoint, Group, Host, HostBinding, Interface, Limits, Pins, Protocol, Spec,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn permit() -> NativePermit {
    permit_with_control_rate(1)
}
fn permit_with_control_rate(rate: u16) -> NativePermit {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let spec = Spec {
        network_id: [1; 6],
        local_node_id: bee_core::identity::node_id(&[2; 32]),
        pins: Some(Pins {
            source: [3; 32],
            review: [4; 32],
            authorization: [5; 32],
        }),
        created_at: Some(wall),
        expires_at: Some(wall + 900),
        hosts: vec![HostBinding {
            host: Host::new("local").unwrap(),
            public_key: [2; 32],
            group: Group::new("local").unwrap(),
        }],
        interfaces: vec![Interface {
            name: "eth0".into(),
            index: 2,
            addresses: vec!["192.0.2.1".parse().unwrap()],
        }],
        allowed_endpoints: vec![Endpoint {
            host: Host::new("local").unwrap(),
            protocol: Protocol::Udp,
            address: "192.0.2.1:4000".parse().unwrap(),
        }],
        listeners: vec![],
        limits: Limits {
            max_connections: 1,
            max_bytes_per_second: 1024,
            control_objects_per_second: rate,
        },
        cleanup_id: Some([6; 16]),
        public_dht: false,
        discovery_peers: false,
        gateway_mapping: None,
    };
    NativePermit::authorize(spec.clone(), &spec).unwrap()
}

#[test]
fn native_gossip_leaves_shared_control_capacity_for_auth_paths_and_probes() {
    for rate in [1, 15, 16, 31, 32] {
        let permit = permit_with_control_rate(rate);
        let mut state = State::new_native([1; 6], permit).unwrap();
        let gossip = usize::from(rate / 16);
        assert!(state.output.take(gossip, 0));
        assert!(
            !state.output.take(1, 0),
            "background burst consumed hard quota {rate}"
        );
        assert!(!state.output.take(1, 499));
        if rate == 32 {
            assert!(state.output.take(1, 500));
            assert!(!state.output.take(1, 500));
        }
    }
    let mut lab = State::new([1; 6]).unwrap();
    assert!(lab.output.take(32, 0));
}

#[test]
fn native_state_checks_network_and_shared_close_without_io() {
    let permit = permit();
    assert!(matches!(
        State::new_native([9; 6], permit.clone()),
        Err(Error::Path(bee_core::PathError::NativeNetworkDenied))
    ));
    // A direct state needs no topology declaration at all, so any network id is accepted.
    assert!(State::new([1; 6]).is_ok());
    assert!(State::new([2; 6]).is_ok());
    let mut state = State::new_native([1; 6], permit.clone()).unwrap();
    assert_eq!(state.topology.resources(), (0, 0));
    assert_eq!(state.directory.resources(), (0, 0));
    assert!(state.queue.is_empty());
    permit.close();
    assert_eq!(state.directory.resources(), (0, 0));
    assert!(state.directory.next_attempt(0).is_none());
    assert!(matches!(
        State::new_native([1; 6], permit),
        Err(Error::Transport(bee_core::TransportError::PolicyClosed))
    ));
}
