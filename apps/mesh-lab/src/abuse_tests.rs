//! B2 abuse-budget phase 1: real raw-IP Cookie admission and bounded injector
//! streaming.
//!
//! Both cases need CAP_NET_RAW plus `MESH_LAB_RAW_INJECTION=1` inside an isolated
//! user/net namespace, and neither relaxes a runtime check: the listener's own
//! counters, resources and sockets are the evidence. A plain `UdpSocket::send_to`
//! is never accepted as raw injection.
use super::{RAW_SCRIPT, drop_count, endpoint, raw_inject, synthetic_frame, to_hex, total_drops};
use crate::{
    CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED, Node, PUBLIC_DEPLOYMENT_ALLOWED, experiment::WALL,
};
use mesh_core::{
    NetworkId, NodeId, PathId,
    control::{ControlSender, Payload},
    identity::{Identity, Trust, network_id},
    session::Mode,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::UdpSocket,
    process::{Command, Stdio},
};

const ABUSE_PREFIX: &str = "ABUSE_TESTS=";
const REQUESTS: u64 = 16;
const MCK1_BYTES: usize = 42;
/// A Cookie covers its own and the previous 10s wall bucket, so 25s of simulated
/// wall time retires a captured Cookie without relying on a key rotation.
const EXPIRY_WALL_DELTA_S: u64 = 25;
const EXPIRY_NOW_MS: u64 = 25_000;
const STREAM_BATCHES: usize = 2;
const STREAM_REPEAT: u64 = 64;
const STREAM_PACKETS: u64 = STREAM_BATCHES as u64 * STREAM_REPEAT;
/// Mirrors mesh-lab/harness/raw-injection.py; the smoke case stays far below it.
const STREAM_MAX_BATCHES: usize = 8192;
const STREAM_MAX_PACKETS: u64 = 1 << 20;
const STREAM_MAX_REPEAT: u64 = 128;

fn require_raw_opt_in() {
    assert_eq!(
        std::env::var("MESH_LAB_RAW_INJECTION").ok().as_deref(),
        Some("1"),
        "opt-in required: set MESH_LAB_RAW_INJECTION=1 and run inside \
         `unshare --user --map-root-user --net` after `ip link set lo up`"
    );
    assert!(
        std::path::Path::new(RAW_SCRIPT).is_file(),
        "missing harness {RAW_SCRIPT}"
    );
}

/// A HOP_AUTH listener whose Trust contains only itself, so every injected tuple
/// is unknown and unverified.
fn isolated_listener() -> Node {
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(error) => panic!("BLOCKED: cannot generate identity ({error})"),
    };
    let mut trust = Trust::new(network_id(&identity.public()));
    trust.add(identity.public(), false, true);
    let address = "127.0.0.1:0".parse().expect("loopback literal");
    match Node::bind(identity, trust, &[address]) {
        Ok(node) => node,
        Err(error) => panic!("BLOCKED: loopback HOP_AUTH listener unavailable ({error})"),
    }
}

/// The attacker's own UDP socket: the injector spoofs this tuple, so every reply
/// lands here. 127.0.0.2 keeps the address different from the listener instead of
/// reusing the default 127.0.0.1.
fn victim_socket() -> UdpSocket {
    let socket = match UdpSocket::bind("127.0.0.2:0") {
        Ok(socket) => socket,
        Err(error) => panic!("BLOCKED: cannot bind the spoofed source tuple ({error})"),
    };
    socket.set_nonblocking(true).expect("nonblocking victim");
    socket
}

fn signal1(
    identity: &Identity,
    network: NetworkId,
    recipient: NodeId,
    id: PathId,
    cookie: [u8; 16],
    wall: u64,
) -> Vec<u8> {
    ControlSender::default()
        .encode(
            identity,
            network,
            recipient,
            &Payload::Signal {
                mode: Mode::NeighborAuth,
                id,
                step: 1,
                cookie,
                noise: vec![0x5a; 32],
            },
            wall,
        )
        .expect("signed SIGNAL1")
}

fn drain_datagrams(socket: &UdpSocket) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 1200];
    while let Ok((n, _)) = socket.recv_from(&mut buffer) {
        out.push(buffer[..n].to_vec());
    }
    out
}

/// Raw injection returns before the loopback softirq is guaranteed to have queued
/// the datagram, so poll until the listener's own counter proves receipt. This is
/// a bounded real-time retry: a datagram the kernel dropped still fails the test.
fn poll_until(node: &mut Node, wall: u64, now: u64, what: &str, done: impl Fn(&Node) -> bool) {
    for _ in 0..200 {
        node.poll(wall, now)
            .expect("poll after an injected datagram");
        if done(node) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!(
        "{what} was never observed: dropped={} unverified_input_bytes={}",
        node.stats.dropped, node.stats.unverified_input_bytes
    );
}

fn protocol_state(node: &Node) -> serde_json::Value {
    let resources = node.resources();
    serde_json::json!({
        "neighbors": resources.neighbors,
        "handshakes": resources.handshakes,
        "sessions": resources.sessions,
        "hop_epochs": resources.hop_epochs,
        "paths": resources.paths,
        "labels": resources.labels,
        "pending": resources.pending,
        "responses": resources.responses,
        "inbox": resources.inbox,
        "retained_packet_bytes": resources.retained_packet_bytes,
        "signature_checks": node.stats.signature_checks,
        "noise_started": node.stats.noise_started,
        "cookies_validated": node.stats.cookies_validated,
    })
}

fn assert_empty_state(value: &serde_json::Value, case: &str) {
    for key in [
        "neighbors",
        "handshakes",
        "sessions",
        "hop_epochs",
        "paths",
        "labels",
        "pending",
        "responses",
        "inbox",
        "retained_packet_bytes",
        "signature_checks",
        "noise_started",
        "cookies_validated",
    ] {
        assert_eq!(
            value.get(key).and_then(serde_json::Value::as_u64),
            Some(0),
            "{case}: {key} must stay zero, state={value}"
        );
    }
}

fn permission_flags() -> serde_json::Value {
    serde_json::json!({
        "controlled_public_relay_test_allowed": CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
        "public_deployment_allowed": PUBLIC_DEPLOYMENT_ALLOWED,
    })
}

#[test]
#[ignore = "requires isolated user/net namespace"]
fn raw_cookie_admission_is_bounded() {
    require_raw_opt_in();
    let mut node = isolated_listener();
    let target = node.addresses().expect("bound addresses")[0];
    let victim = victim_socket();
    let source = victim.local_addr().expect("victim address");
    assert!(
        source.ip().is_loopback() && target.ip().is_loopback(),
        "the injector is loopback-only"
    );
    assert_ne!(
        (source.ip(), source.port()),
        (target.ip(), target.port()),
        "the spoofed source tuple must differ from the listener"
    );
    let network = node.trust.network;
    let outsider = Identity::generate().expect("identity outside Trust");
    assert!(
        !node.trust.members.contains_key(&outsider.id()),
        "the injecting identity must not be a member"
    );

    // 16 first-contact SIGNAL1 bodies (zero cookie, 32 nonzero noise bytes), each
    // one a real raw datagram from the spoofed tuple. Only Cookie retries may leave.
    let mut input_bytes = 0u64;
    let mut frame_len = 0usize;
    let mut first_frame_hex = String::new();
    let mut ids = Vec::new();
    let mut replies = Vec::new();
    for index in 0..REQUESTS {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(index + 1).to_be_bytes());
        let frame = signal1(&outsider, network, node.id(), id, [0; 16], WALL);
        frame_len = frame.len();
        if index == 0 {
            first_frame_hex = to_hex(&frame);
        }
        input_bytes += frame_len as u64;
        let line = raw_inject(source, target, &frame);
        assert!(
            line.contains("sent=1"),
            "the injector did not send exactly one datagram: {line}"
        );
        poll_until(&mut node, WALL, 0, "injected request", |node| {
            node.stats.unverified_input_bytes >= input_bytes
        });
        // Loopback replies are queued before the listener's send returns, so read
        // them per request instead of assuming they all survive later polls.
        replies.extend(drain_datagrams(&victim));
        ids.push(id);
    }
    assert_eq!(
        node.stats.unverified_input_bytes,
        REQUESTS * frame_len as u64,
        "the listener did not actually receive every injected datagram"
    );
    assert_eq!(node.stats.unverified_input_bytes, input_bytes);

    // Nothing before a valid Cookie may cost a signature check, a Noise start, an
    // accepted Cookie or any persistent Neighbor/Session/Path/Label state.
    let state_before_cookie = protocol_state(&node);
    assert_empty_state(&state_before_cookie, "before_cookie");

    let reply_cap = node.limits.source_retries.burst;
    assert!(
        REQUESTS > reply_cap,
        "16 requests must exceed the per-source retry burst, got {reply_cap}"
    );
    assert_eq!(
        replies.len() as u64,
        reply_cap,
        "the per-source Cookie retry cap must be exactly saturated by {REQUESTS} \
         spoofed requests; without a cap every request is answered"
    );
    assert_eq!(
        node.stats.cookie_retries_sent,
        replies.len() as u64,
        "every reply on the wire must be one counted Cookie retry"
    );
    assert_eq!(
        node.stats.unverified_response_bytes,
        (replies.len() * MCK1_BYTES) as u64,
        "the listener answered with more than one 42B MCK1 per retry"
    );
    let mut old = None;
    for reply in &replies {
        assert_eq!(reply.len(), MCK1_BYTES, "Cookie reply is not one 42B MCK1");
        let retry = mesh_wire::cookie::Retry::decode(reply).expect("MCK1 decode");
        assert!(
            ids.contains(&retry.handshake),
            "Cookie reply for a handshake nobody sent"
        );
        old.get_or_insert(retry);
    }
    let old = old.expect("no Cookie retry was produced: the bounded path is untested");
    assert_eq!(
        node.stats.dropped,
        REQUESTS - replies.len() as u64,
        "every request must be accounted for exactly once"
    );
    assert_eq!(
        drop_count(&node, "RETRY_RATE_LIMITED"),
        REQUESTS - replies.len() as u64,
        "retry surplus must be charged to the retry bucket: {:?}",
        node.stats.drop_reasons
    );
    assert!(
        node.stats.unverified_response_bytes <= node.stats.unverified_input_bytes * 3,
        "retry bytes exceeded 3x the bytes actually received"
    );

    // A SIGNAL1 signed for another Network is silent: no Cookie, no signature
    // check, no state.
    let before_wrong_network = (
        node.stats.cookie_retries_sent,
        node.stats.unverified_response_bytes,
        node.stats.signature_checks,
        total_drops(&node),
    );
    let wrong_network: NetworkId = [0x5a; 32];
    let wrong = signal1(
        &outsider,
        wrong_network,
        node.id(),
        [0x77; 16],
        [0; 16],
        WALL,
    );
    let line = raw_inject(source, target, &wrong);
    assert!(line.contains("sent=1"), "{line}");
    let expected = node.stats.unverified_input_bytes + wrong.len() as u64;
    poll_until(&mut node, WALL, 0, "wrong-network SIGNAL1", |node| {
        node.stats.unverified_input_bytes >= expected
    });
    assert_eq!(
        drop_count(&node, "UNVERIFIED_CONTROL_DENIED"),
        1,
        "a wrong-Network SIGNAL1 must be denied before the Cookie: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(
        node.stats.cookie_retries_sent, before_wrong_network.0,
        "a wrong Network earned a Cookie"
    );
    assert_eq!(
        node.stats.unverified_response_bytes, before_wrong_network.1,
        "a wrong Network earned response bytes"
    );
    assert_eq!(
        node.stats.signature_checks, before_wrong_network.2,
        "a wrong Network reached signature verification"
    );
    assert_eq!(
        total_drops(&node),
        before_wrong_network.3 + 1,
        "a wrong Network must be exactly one silent drop"
    );
    assert!(
        drain_datagrams(&victim).is_empty(),
        "a wrong Network was answered"
    );
    assert_empty_state(&protocol_state(&node), "wrong_network_signal");

    // The captured Cookie was genuine and must be dead after the simulated clocks
    // advance: no new response, no signature work, no state.
    let expired_wall = WALL + EXPIRY_WALL_DELTA_S;
    let expired_now = EXPIRY_NOW_MS;
    assert!(
        node.cookies
            .verify(network, source, old.handshake, &old.cookie, WALL),
        "the captured Cookie was not genuine at capture time"
    );
    assert!(
        !node
            .cookies
            .verify(network, source, old.handshake, &old.cookie, expired_wall),
        "the Cookie survived the simulated wall-clock advance"
    );
    assert_eq!(
        node.stats.cookie_key_rotations, 0,
        "the captured Cookie must still be under the original key before polling"
    );
    let before_expired = (
        node.stats.cookie_retries_sent,
        node.stats.unverified_response_bytes,
        node.stats.signature_checks,
        node.stats.noise_started,
        total_drops(&node),
    );
    let echo = signal1(
        &outsider,
        network,
        node.id(),
        old.handshake,
        old.cookie,
        expired_wall,
    );
    let line = raw_inject(source, target, &echo);
    assert!(line.contains("sent=1"), "{line}");
    let expected = node.stats.unverified_input_bytes + echo.len() as u64;
    poll_until(
        &mut node,
        expired_wall,
        expired_now,
        "expired-Cookie echo",
        |node| node.stats.unverified_input_bytes >= expected,
    );
    assert_eq!(
        drop_count(&node, "COOKIE_INVALID"),
        1,
        "an expired Cookie was not rejected: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(
        node.stats.cookie_retries_sent, before_expired.0,
        "an expired Cookie earned a new Cookie"
    );
    assert_eq!(
        node.stats.unverified_response_bytes, before_expired.1,
        "an expired Cookie earned new response bytes"
    );
    assert_eq!(
        node.stats.signature_checks, before_expired.2,
        "an expired Cookie reached signature verification"
    );
    assert_eq!(
        node.stats.noise_started, before_expired.3,
        "an expired Cookie started Noise"
    );
    assert_eq!(
        total_drops(&node),
        before_expired.4 + 1,
        "an expired Cookie must be exactly one silent drop"
    );
    assert!(
        drain_datagrams(&victim).is_empty(),
        "an expired Cookie echo was answered"
    );
    let state_after_expiry = protocol_state(&node);
    assert_empty_state(&state_after_expiry, "expired_cookie_echo");

    let permissions = permission_flags();
    let permission_text = permissions.to_string();
    assert!(
        !permission_text.contains("true"),
        "public permission flags must stay false: {permission_text}"
    );
    let value = serde_json::json!({
        "scenario_id": "raw_cookie_admission_is_bounded",
        "status": "passed",
        "mode": "COOKIE_ADMISSION",
        "loopback_only": true,
        "transport": ["raw_udp4_loopback"],
        "raw_ip_evidence":
            "real SOCK_RAW+IP_HDRINCL loopback datagrams carrying the spoofed victim tuple",
        "real_nat_evidence": serde_json::Value::Null,
        "permissions": &permissions,
        "simulated_clock": {
            "kind": "simulated_monotonic_ms",
            "wall_base": WALL,
            "expiry_now_ms": EXPIRY_NOW_MS,
            "expiry_wall_delta_s": EXPIRY_WALL_DELTA_S,
            "real_sleep_used": false,
            "cookie_key_rotations": node.stats.cookie_key_rotations,
        },
        "spoofed_source": endpoint(source),
        "listener": endpoint(target),
        "requests_sent": REQUESTS,
        "frame_bytes": frame_len,
        "unverified_input_bytes": input_bytes,
        "cookie_replies_sent": node.stats.cookie_retries_sent,
        "victim_datagrams": replies.len(),
        "victim_bytes": replies.len() * MCK1_BYTES,
        "mck1_bytes": MCK1_BYTES,
        "source_retry_burst": reply_cap,
        "rate_limited_requests": REQUESTS - replies.len() as u64,
        "unverified_response_bytes": node.stats.unverified_response_bytes,
        "amplification_ratio": (input_bytes > 0)
            .then(|| node.stats.unverified_response_bytes as f64 / input_bytes as f64),
        "state_before_cookie": &state_before_cookie,
        "wrong_network_signal": {
            "drop_reason": "UNVERIFIED_CONTROL_DENIED",
            "responses": 0,
            "signature_checks_delta": 0,
            "state_delta": 0,
        },
        "expired_cookie_echo": {
            "wall_delta_s": EXPIRY_WALL_DELTA_S,
            "drop_reason": "COOKIE_INVALID",
            "responses": 0,
            "signature_checks_delta": 0,
            "noise_started_delta": 0,
            "state": &state_after_expiry,
        },
        "drop_reason_counts": &node.stats.drop_reasons,
        "unmeasured": ["real_nat_topology", "performance"],
    });
    let line = serde_json::to_string(&value).expect("serializable evidence");
    assert!(
        !line.contains(&first_frame_hex),
        "report leaked the injected SIGNAL1 body"
    );
    println!("{ABUSE_PREFIX}{line}");
}

#[test]
#[ignore = "requires isolated user/net namespace"]
fn raw_stream_batches_are_received_and_dropped() {
    require_raw_opt_in();
    let mut node = isolated_listener();
    let target = node.addresses().expect("bound addresses")[0];
    let victim = victim_socket();
    let source = victim.local_addr().expect("victim address");
    // 44B synthetic DATA from an unknown ingress tuple: no label or replay work, so
    // every copy must be dropped and answered with nothing.
    let frame = synthetic_frame(0x0123, 0);
    assert!(
        (44..=1200).contains(&frame.len()),
        "frame outside the harness bound: {}",
        frame.len()
    );
    const {
        assert!(
            STREAM_REPEAT <= STREAM_MAX_REPEAT
                && STREAM_BATCHES <= STREAM_MAX_BATCHES
                && STREAM_PACKETS <= STREAM_MAX_PACKETS,
            "the smoke case must stay inside the injector bounds"
        );
    }
    let frame_hex = to_hex(&frame);
    let mut child = Command::new("python3")
        .arg(RAW_SCRIPT)
        .arg("--stream")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 for the ignored raw-IP stream test");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    let mut confirmations = Vec::new();
    for batch in 1..=STREAM_BATCHES {
        let request = serde_json::json!({
            "src": endpoint(source),
            "dst": endpoint(target),
            "frame_hex": &frame_hex,
            "repeat": STREAM_REPEAT,
        });
        writeln!(stdin, "{request}").expect("write one stream batch");
        stdin.flush().expect("flush one stream batch");
        // The harness counts a batch only after it left the raw socket, so poll
        // here per confirmation: kernel loss surfaces as a missing datagram
        // instead of being reported as an application-level drop.
        let line = match lines.next() {
            Some(Ok(line)) => line,
            other => panic!("no confirmation for batch {batch}: {other:?}"),
        };
        assert!(
            !line.contains("BLOCKED"),
            "BLOCKED: the platform refused the raw socket: {line}"
        );
        assert!(
            line.starts_with("RAW_INJECTION_STREAM"),
            "unexpected harness output: {line}"
        );
        assert!(
            line.contains(&format!("sent={STREAM_REPEAT}")),
            "batch was not fully sent: {line}"
        );
        let total = batch as u64 * STREAM_REPEAT;
        assert!(
            line.contains(&format!("packets_total={total}")),
            "harness packet accounting drifted: {line}"
        );
        let received = total * frame.len() as u64;
        poll_until(&mut node, WALL, 0, "streamed batch", |node| {
            node.stats.unverified_input_bytes >= received
        });
        confirmations.push(line);
    }
    // Closing stdin is the finite-stream signal the harness waits for.
    drop(stdin);
    let mut trailing = Vec::new();
    for line in lines {
        trailing.push(line.expect("read trailing harness output"));
    }
    let status = child.wait().expect("wait for the harness");
    let mut stderr_text = String::new();
    let _ = stderr.read_to_string(&mut stderr_text);
    let received = STREAM_PACKETS * frame.len() as u64;
    poll_until(&mut node, WALL, 0, "final stream drain", |node| {
        node.stats.unverified_input_bytes >= received
    });
    assert_eq!(confirmations.len(), STREAM_BATCHES);
    assert!(
        status.success(),
        "the stream harness failed: status={status:?} stderr={stderr_text:?}"
    );
    assert_eq!(trailing.len(), 1, "one final summary line: {trailing:?}");
    assert!(
        trailing[0].contains("done") && trailing[0].contains(&format!("packets={STREAM_PACKETS}")),
        "the harness did not report its own totals: {trailing:?}"
    );
    assert_eq!(
        node.stats.unverified_input_bytes,
        STREAM_PACKETS * frame.len() as u64,
        "the listener did not actually receive every streamed datagram"
    );
    assert_eq!(
        node.stats.dropped, STREAM_PACKETS,
        "drop accounting: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(
        drop_count(&node, "UNKNOWN_ENDPOINT"),
        STREAM_PACKETS,
        "every unverified DATA copy must fail the same way: {:?}",
        node.stats.drop_reasons
    );
    assert_eq!(
        node.stats.unverified_response_bytes, 0,
        "unverified DATA earned response bytes"
    );
    assert!(
        drain_datagrams(&victim).is_empty(),
        "the listener answered unverified DATA"
    );
    assert_eq!(
        node.stats.signature_checks, 0,
        "DATA must never reach signature verification"
    );
    let state = protocol_state(&node);
    assert_empty_state(&state, "streamed_data");

    let value = serde_json::json!({
        "scenario_id": "raw_stream_batches_are_received_and_dropped",
        "status": "passed",
        "mode": "COOKIE_ADMISSION",
        "loopback_only": true,
        "transport": ["raw_udp4_loopback"],
        "raw_ip_evidence":
            "real SOCK_RAW+IP_HDRINCL loopback datagrams streamed over stdin, \
             one flushed count line per batch",
        "real_nat_evidence": serde_json::Value::Null,
        "permissions": permission_flags(),
        "simulated_clock": {
            "kind": "simulated_monotonic_ms",
            "wall_base": WALL,
            "real_sleep_used": false,
        },
        "spoofed_source": endpoint(source),
        "listener": endpoint(target),
        "frame_bytes": frame.len(),
        "batches": STREAM_BATCHES,
        "repeat_per_batch": STREAM_REPEAT,
        "packets_requested": STREAM_PACKETS,
        "packets_bound": STREAM_MAX_PACKETS,
        "batches_bound": STREAM_MAX_BATCHES,
        "repeat_bound": STREAM_MAX_REPEAT,
        "confirmation_lines": &confirmations,
        "trailing_lines": &trailing,
        "unverified_input_bytes": node.stats.unverified_input_bytes,
        "dropped": node.stats.dropped,
        "drop_reason_counts": &node.stats.drop_reasons,
        "unverified_response_bytes": node.stats.unverified_response_bytes,
        "state_after_stream": &state,
        "stderr_bytes": stderr_text.len(),
        "unmeasured": ["real_nat_topology", "performance", "mixed_key_rotation_load"],
    });
    let line = serde_json::to_string(&value).expect("serializable evidence");
    assert!(
        !line.contains(&frame_hex),
        "report leaked the injected frame bytes"
    );
    println!("{ABUSE_PREFIX}{line}");
}
