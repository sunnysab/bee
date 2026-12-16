//! Bounded UDP runtime with Cookie admission and authenticated NAT rebinding.
//!
//! Rebinding only republishes the validated `(local socket, remote)` pair of one Neighbor; the
//! end-to-end Session, Counter, Path, Label and Hop keys stay exactly where they were.
#[cfg(test)]
use bee_core::session::Handshake;
use bee_core::transport::{PathChallenge, TransportKind, TransportPathId};
use bee_core::{
    EpochId, Error, NodeId, PathId, Result, SessionScope,
    control::{ControlReplay, ControlSender, Envelope, IngressMode, Payload, Request, UDP_MAX},
    fragment::Reassembler,
    identity::{Identity, Trust},
    label::{Action, Ingress, State as LabelState},
    random,
    rebind::{Config as RebindConfig, Observation, Rebindings},
    session::{E2ePayload, Mode},
};
use bee_path::{Access, Effect, Installer};
use bee_wire::{DATA_FRAME_MIN, FrameKind, classify};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
};
mod access_gate;
use access_gate::AccessGate;
#[cfg(any(target_os = "linux", windows))]
pub(crate) use access_gate::ManagementView;
mod admission;
#[cfg(test)]
mod admission_tests;
// 运行时的平台门控是 android；配置解析与判定与平台无关，因此它的测试在宿主上也编译，
// 让断言真的会执行，而不是挂在一个永远跑不到的目标后面。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    test,
    feature = "test-harness"
))]
pub(crate) mod android;
#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub use android::test_android_config;
#[cfg(all(target_os = "linux", feature = "test-harness"))]
#[doc(hidden)]
pub use android::test_android_startup;
#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub use android::test_snapshot_access;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use android::validate_android_config;
#[cfg(test)]
mod audit_tests;
#[cfg(any(target_os = "linux", windows))]
mod authorization;
#[cfg(any(target_os = "linux", windows))]
pub mod autonomy;
#[cfg(any(target_os = "linux", windows))]
mod bench;
#[cfg(target_os = "linux")]
mod bind;
#[cfg(all(
    target_os = "linux",
    any(feature = "connectivity", feature = "connectivity-dht")
))]
pub mod connectivity;
#[cfg(any(target_os = "linux", windows))]
pub mod controller;
#[cfg(target_os = "linux")]
pub mod dco;
#[cfg(all(test, target_os = "linux"))]
mod device_fault_tests;
#[cfg(test)]
mod egress_tests;
#[cfg(any(target_os = "linux", windows))]
pub mod enrollment;
#[cfg(any(test, feature = "test-harness"))]
pub mod experiment;
#[cfg(any(
    test,
    feature = "test-harness",
    all(target_os = "linux", feature = "isolated-kernel-fixture")
))]
mod fixture_packet;
#[cfg(test)]
mod fragment_tests;
#[cfg(target_os = "linux")]
mod fs;
#[cfg(target_os = "linux")]
pub mod hostconfig;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod identity;
#[cfg(windows)]
#[path = "identity/windows.rs"]
pub mod identity;
#[cfg(test)]
mod install_fault;
#[cfg(all(target_os = "linux", feature = "isolated-kernel-fixture"))]
pub mod joint;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub mod journal;
#[cfg(any(target_os = "linux", windows))]
pub mod management;
#[cfg(any(target_os = "linux", target_os = "android", windows))]
pub mod management_rpc;
pub mod metrics;
#[cfg(test)]
mod metrics_tests;
#[cfg(all(test, target_os = "linux"))]
mod mtu_tests;
#[cfg(target_os = "linux")]
mod native;

/// permit 是一份内核声明：它只描述某个网络命名空间里的接口、端点与速率上限。
///
/// Linux 上这是 [`permit::HostPermit`]。Android 上不存在这样的声明——成员权限由
/// VpnService 与文件属主承担——因此这里用 `Infallible` 代替：需要 permit 的分支
/// 在 Android 上编译期就不可达，而不是运行期被悄悄跳过。
#[cfg(target_os = "linux")]
pub(crate) use permit::HostPermit;
#[cfg(target_os = "windows")]
#[path = "permit/windows.rs"]
pub mod permit;
#[cfg(target_os = "windows")]
pub(crate) use permit::HostPermit;
#[cfg(target_os = "android")]
pub(crate) type HostPermit = std::convert::Infallible;
mod crypto;
#[cfg(any(target_os = "linux", windows))]
#[path = "service/control.rs"]
mod local_control;
#[cfg(any(target_os = "linux", windows))]
pub use local_control::{MAX_INPUT as CONTROL_REQUEST_LIMIT, control, control_admin};
mod native_io;
mod node;
#[cfg(any(target_os = "linux", windows))]
mod status;
use native_io::NativeIo;
/// 引用的记录只服务于 Linux 的 `IP_RECVERR` 错误队列比对；Android 没有错误队列。
#[cfg(target_os = "linux")]
pub(crate) use node::PmtuSent;
pub(crate) use node::{Bucket, Datagram, Endpoint, Neighbor, PmtuKey, PmtuLimit, RebindProbe};
#[cfg(test)]
use node::{Cached, Pending};
pub use node::{Node, ReadyTransport, Received, Resources, Stats};
#[cfg(any(test, feature = "test-harness", target_os = "linux", windows))]
pub(crate) use node::{address_fields, socket_address};
#[cfg(any(target_os = "linux", windows))]
pub use status::{
    KernelDataplaneMode, KernelDataplaneStatus, KernelPolicyStatus, KernelPreference, NodeStatus,
    PlatformStatus, ResourceUsage,
};
#[cfg(test)]
mod neighbor_tests;
mod neighbor_transports;
#[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
mod netif;
pub mod network_config;
#[cfg(test)]
mod packet_acl_tests;
#[cfg(target_os = "linux")]
pub mod platform;
use neighbor_transports::{NeighborTransports, RebindObservation};
mod path_policy_runtime;
pub mod peering;
#[cfg(target_os = "linux")]
pub mod permit;
#[cfg(target_os = "linux")]
pub mod rejoin;
#[cfg(target_os = "linux")]
mod routing;
use path_policy_runtime::PathPolicyRuntime;
mod session_engine;
use session_engine::SessionEngine;
#[cfg(target_os = "android")]
mod jni;
mod runtime;
#[cfg(test)]
mod runtime_tests;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(windows)]
#[path = "service/windows.rs"]
pub mod service;
#[cfg(test)]
mod stabilization_tests;
pub mod stream;
#[cfg(test)]
mod stream_tests;
mod stun;
#[cfg(test)]
mod stun_tests;
mod tcp;
#[cfg(test)]
mod tcp_tests;
pub mod telemetry;
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod test_support;
pub use bee_local_config::toml_config;
#[cfg(target_os = "linux")]
pub mod tun;
use admission::{Admission, MAX_OUTPUTS};
pub use admission::{Limits, Rate};
pub use bee_core::policy::{DirectPolicy, Limits as PolicyLimits, TransportPolicy};
pub use stun::StunObservation;
#[cfg(target_os = "linux")]
pub use stun::{MappingSample, MappingSummary};

pub(crate) const MAX_BIND_ADDRESSES: usize = 8;
pub(crate) const MAX_NEIGHBOR_ENDPOINTS: usize = 4;
const RETRIES: [u64; 5] = [200, 400, 800, 1600, 3200];
const HALF_OPEN_TTL_MS: u64 = 10_000;
/// Longest scheduled interval between transport probes.
const PROBE_INTERVAL_MS: u64 = 20_000;
// Output credits cover control-plane work only, never established DATA.
const NODE_CONTROL_OUTPUT_BYTES: u64 = 4 << 20;
const PEER_CONTROL_OUTPUT_BYTES: u64 = 1 << 20;
/// Local challenge deadline; a candidate that is not confirmed inside it is dropped.
const REBIND_CHALLENGE_TTL_MS: u64 = 5_000;
/// Bound on destinations that are temporarily addressable for one charged probe.
const REBIND_MAX_ENDPOINTS: usize = 8;
// 下面三个上限只服务于 Linux 的 `IP_RECVERR` 错误队列与引用比对。
#[cfg(target_os = "linux")]
const PMTU_SENT_LIMIT: usize = 128;
#[cfg(target_os = "linux")]
const PMTU_QUOTE_TTL_MS: u64 = 3_000;
#[cfg(target_os = "linux")]
const PMTU_ERRORS_PER_POLL: usize = 16;

#[cfg(all(test, target_os = "linux"))]
fn tuple_is_validated(
    validated: &BTreeMap<(usize, SocketAddr), u64>,
    socket: usize,
    address: SocketAddr,
    now: u64,
) -> bool {
    validated
        .get(&(socket, address))
        .is_some_and(|until| *until > now)
}

#[cfg(target_os = "linux")]
fn validated_native_direct(
    dynamic_udp4: bool,
    direct: bool,
    known: Option<NodeId>,
    claimed: NodeId,
    validated: bool,
) -> bool {
    dynamic_udp4 && direct && validated && known == Some(claimed)
}

/// Whether one received datagram was refused instead of the listener being unusable.
///
/// A permit answers with `NATIVE_*` and the direct policy with `POLICY_*`; both describe a
/// single refused datagram, so the poll loop records one drop and keeps receiving. Only a
/// closed, expired or unusable carrier stays fatal.
fn datagram_refused(error: &Error) -> bool {
    matches!(
        error,
        Error::Invalid(
            "NATIVE_RATE_LIMIT"
                | "NATIVE_ACCEPT_DENIED"
                | "NATIVE_ENDPOINT_DENIED"
                | "POLICY_RATE_LIMIT"
                | "POLICY_ACCEPT_DENIED"
                | "POLICY_ENDPOINT_DENIED"
        )
    )
}

#[cfg(all(test, target_os = "linux"))]
mod native_direct_tuple_tests {
    use super::*;

    #[test]
    fn reauthentication_requires_current_exact_direct_udp4_tuple() {
        let peer = [1; 32];
        let address: SocketAddr = "8.8.4.4:9000".parse().unwrap();
        let other: SocketAddr = "8.8.4.4:9001".parse().unwrap();
        let tuples = BTreeMap::from([((2, address), 101)]);
        let valid = tuple_is_validated(&tuples, 2, address, 100);
        assert!(validated_native_direct(true, true, Some(peer), peer, valid));
        for invalid in [
            tuple_is_validated(&tuples, 3, address, 100),
            tuple_is_validated(&tuples, 2, other, 100),
            tuple_is_validated(&tuples, 2, address, 101),
        ] {
            assert!(!validated_native_direct(
                true,
                true,
                Some(peer),
                peer,
                invalid
            ));
        }
        assert!(!validated_native_direct(true, true, None, peer, valid));
        assert!(!validated_native_direct(
            true,
            true,
            Some([2; 32]),
            peer,
            valid
        ));
        assert!(!validated_native_direct(
            false,
            true,
            Some(peer),
            peer,
            valid
        ));
        assert!(!validated_native_direct(
            true,
            false,
            Some(peer),
            peer,
            valid
        ));
    }
}

#[cfg(test)]
mod manager_tests;
#[cfg(test)]
mod rebind_tests;
#[cfg(test)]
mod security_tests;

#[cfg(test)]
mod rebind_guard_tests;
#[cfg(test)]
mod rebind_lifecycle_tests;

#[cfg(test)]
mod rebind_race_tests;

#[cfg(test)]
mod transport_tests;
