//! B2 abuse-budget phase 1: real raw-IP Cookie admission and bounded injector
//! streaming.
//!
//! Both cases need CAP_NET_RAW plus `MESH_LAB_RAW_INJECTION=1` inside an isolated
//! user/net namespace, and neither relaxes a runtime check: the listener's own
//! counters, resources and sockets are the evidence. A plain `UdpSocket::send_to`
//! is never accepted as raw injection.
use super::{
    RAW_SCRIPT, drop_count, endpoint, lab, raw_inject, synthetic_frame, to_hex, total_drops,
};
use crate::{
    CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED, Node, PUBLIC_DEPLOYMENT_ALLOWED,
    experiment::{self, WALL},
};
use mesh_core::{
    NetworkId, NodeId, PathId,
    control::{ControlSender, Payload},
    identity::{Identity, Trust, network_id},
    session::Mode,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, UdpSocket},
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
/// Bounded yield rounds for one confirmed batch; a real receive needs a handful.
const RECEIVE_ROUNDS: u64 = 100_000;
/// Low-rate churn: 1600 confirmed raw batches of 64 copies, 600ms of simulated
/// monotonic time per batch. This is a staged injection, not 100k packets/second.
const CHURN_BATCHES: u64 = 1600;
const CHURN_REPEAT: u64 = 64;
const CHURN_PACKETS: u64 = CHURN_BATCHES * CHURN_REPEAT;
const CHURN_STEP_MS: u64 = 600;
const CHURN_SPAN_MS: u64 = CHURN_BATCHES * CHURN_STEP_MS;
const CHURN_FRAME_BYTES: u64 = 44;
const CHURN_PAYLOAD: &[u8] = b"mesh B2 abuse churn business frame";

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
                ticket: None,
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

/// Residency in bytes, read from procfs only for observation; a missing file is
/// reported as null instead of failing a security assertion.
fn rss_bytes() -> Option<usize> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            let value = line.strip_prefix("VmRSS:")?.split_whitespace().next()?;
            value.parse::<usize>().ok().map(|kb| kb * 1024)
        })
}

fn churn_source(batch: u64) -> SocketAddr {
    // One new loopback tuple per batch: 250 addresses x 256 ports. Nothing here
    // can reach a non-loopback address, and no port is reused inside the run.
    let address = [127, 1 + ((batch / 256) % 250) as u8, (batch % 250) as u8, 1];
    SocketAddr::from((address, 40_000 + (batch % 256) as u16))
}

/// Bounded receive wait for the attack segment. It only polls the relay: no lab
/// timer runs here, so no legitimate control work is counted as attack work. The
/// wait is a yield loop with a counted round budget, never a sleep, so the report
/// can state truthfully that no real time was waited on.
fn receive_until(
    relay: &mut Node,
    now: u64,
    expected: u64,
    rounds: &mut u64,
) -> mesh_core::Result<()> {
    let wall = WALL + now / 1000;
    for _ in 0..RECEIVE_ROUNDS {
        *rounds += 1;
        relay.poll(wall, now)?;
        if relay.stats.unverified_input_bytes >= expected {
            return Ok(());
        }
        std::thread::yield_now();
    }
    panic!(
        "the confirmed raw batch was never received: unverified_input_bytes={} expected={expected} wall={wall}",
        relay.stats.unverified_input_bytes
    );
}

#[test]
#[ignore = "requires isolated user/net namespace"]
fn raw_source_churn_and_key_rotation_are_bounded() {
    require_raw_opt_in();
    const {
        assert!(
            CHURN_REPEAT <= STREAM_MAX_REPEAT
                && CHURN_BATCHES <= STREAM_MAX_BATCHES as u64
                && CHURN_PACKETS <= STREAM_MAX_PACKETS,
            "the churn case must stay inside the injector bounds"
        );
        assert!(
            CHURN_SPAN_MS >= 16 * 60_000,
            "the simulated span must cover at least 16 Cookie rotations"
        );
    }
    let mut lab = lab(0).expect("A-R-B HOP_AUTH lab");
    let forward = lab.forward;
    let target = lab.address;
    assert!(target.ip().is_loopback(), "the injector is loopback-only");
    // A real, currently valid ingress label of R: structurally accepted, but the
    // synthetic HopTag has no key behind it.
    let label = lab.label;
    assert_eq!(
        lab.nodes[1]
            .paths
            .labels
            .get(label)
            .expect("ingress label")
            .path,
        forward,
        "the injected label must be R's live ingress label for this path"
    );
    let frame = synthetic_frame(label, u64::MAX);
    assert_eq!(frame.len() as u64, CHURN_FRAME_BYTES, "one copy is 44B");
    let frame_hex = to_hex(&frame);
    let permissions = permission_flags();
    assert!(
        !permissions.to_string().contains("true"),
        "public permission flags must stay false: {permissions}"
    );
    // Bind the first churn tuple before any traffic: it is the sampled witness for
    // "an unverified source receives nothing". One source of 1600 is witnessed.
    let witness = UdpSocket::bind(churn_source(1)).expect("bind the sampled churn source");
    witness
        .set_nonblocking(true)
        .expect("nonblocking witness socket");

    let mut child = Command::new("python3")
        .arg(RAW_SCRIPT)
        .arg("--stream")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 for the ignored raw-IP churn test");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();

    let relay_baseline = (
        lab.nodes[1].stats.unverified_input_bytes,
        lab.nodes[1].stats.forwarded,
        lab.nodes[1].stats.wire_sent_data,
        lab.nodes[1].stats.delivered,
        lab.nodes[1].stats.cookie_retries_sent,
        lab.nodes[1].stats.unverified_response_bytes,
        lab.nodes[1].stats.signature_checks,
        lab.nodes[1].stats.noise_started,
        lab.nodes[1].resources(),
    );
    let drops_baseline = total_drops(&lab.nodes[1]);
    // A relay never delivers business DATA: delivery is observed on B, and B owns
    // the replay window that a Counter reset would break.
    let b_delivered_baseline = lab.nodes[2].stats.delivered;
    let b_replay_baseline = drop_count(&lab.nodes[2], "REPLAY_OR_TOO_OLD");
    let mut midpoint_rss: Option<Option<usize>> = None;
    let mut legit_sent = 0u64;
    let mut legit_delivered = 0u64;
    let mut churn_received = 0u64;
    let mut receive_rounds = 0u64;
    let mut attack_signature_delta = 0u64;
    let mut max_sources = relay_baseline.8.source_ips;
    let mut max_prefixes = relay_baseline.8.prefixes;
    let mut max_pending = relay_baseline.8.pending;
    let mut max_responses = relay_baseline.8.responses;
    let mut max_inbox = relay_baseline.8.inbox;
    let mut max_retained = relay_baseline.8.retained_packet_bytes;
    let mut max_neighbors = relay_baseline.8.neighbors;
    let mut max_handshakes = relay_baseline.8.handshakes;
    let mut max_paths = relay_baseline.8.paths;
    let mut max_labels = relay_baseline.8.labels;
    let mut max_hop_epochs = relay_baseline.8.hop_epochs;
    let mut failures = 0u64;

    let outcome = (|| -> mesh_core::Result<()> {
        for batch in 1..=CHURN_BATCHES {
            let now = batch * CHURN_STEP_MS;
            // Drain probe/refesh/lease maintenance first, so its signature work is
            // attributed to maintenance rather than to the attack segment.
            experiment::pump(&mut lab.nodes, now)?;
            let source = churn_source(batch);
            assert!(source.ip().is_loopback() && source != target);
            let request = serde_json::json!({
                "src": endpoint(source),
                "dst": endpoint(target),
                "frame_hex": &frame_hex,
                "repeat": CHURN_REPEAT,
            });
            writeln!(stdin, "{request}").expect("write one churn batch");
            stdin.flush().expect("flush one churn batch");
            let line = match lines.next() {
                Some(Ok(line)) => line,
                _ => break,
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
                line.contains(&format!("sent={CHURN_REPEAT}"))
                    && line.contains(&format!("packets_total={}", batch * CHURN_REPEAT)),
                "harness packet accounting drifted: {line}"
            );
            churn_received += CHURN_REPEAT;
            // Only after the harness confirms does receiving become a drop claim:
            // a datagram the kernel lost is never counted as an application drop.
            // This segment polls only the relay and runs no lab timer, so any
            // verified control here would be attack-induced work.
            let expected = relay_baseline.0 + churn_received * CHURN_FRAME_BYTES;
            let before_attack = lab.nodes[1].stats.signature_checks;
            receive_until(&mut lab.nodes[1], now, expected, &mut receive_rounds)?;
            attack_signature_delta += lab.nodes[1].stats.signature_checks - before_attack;
            // Legitimate baseline traffic keeps proving that the churn did not
            // move a replay window or a hop counter out of the accepted range.
            let packet = experiment::ipv4(CHURN_PAYLOAD);
            match lab.nodes[0].send_ip(forward, &packet, 8, None, now) {
                Ok(_) => legit_sent += 1,
                Err(_) => failures += 1,
            }
            experiment::pump(&mut lab.nodes, now)?;
            if lab.nodes[2]
                .receive_ip()
                .is_some_and(|received| received.packet == packet)
            {
                legit_delivered += 1;
            } else {
                failures += 1;
            }
            let resources = lab.nodes[1].resources();
            max_sources = max_sources.max(resources.source_ips);
            max_prefixes = max_prefixes.max(resources.prefixes);
            max_pending = max_pending.max(resources.pending);
            max_responses = max_responses.max(resources.responses);
            max_inbox = max_inbox.max(resources.inbox);
            max_retained = max_retained.max(resources.retained_packet_bytes);
            max_neighbors = max_neighbors.max(resources.neighbors);
            max_handshakes = max_handshakes.max(resources.handshakes);
            max_paths = max_paths.max(resources.paths);
            max_labels = max_labels.max(resources.labels);
            max_hop_epochs = max_hop_epochs.max(resources.hop_epochs);
            if batch == CHURN_BATCHES / 2 && midpoint_rss.is_none() {
                midpoint_rss = Some(rss_bytes());
            }
        }
        Ok(())
    })();
    drop(stdin);
    let mut trailing = Vec::new();
    for line in lines {
        trailing.push(line.expect("read trailing harness output"));
    }
    let status = child.wait().expect("wait for the harness");
    let mut stderr_text = String::new();
    let _ = stderr.read_to_string(&mut stderr_text);
    let final_now = CHURN_BATCHES * CHURN_STEP_MS;
    experiment::pump(&mut lab.nodes, final_now).expect("final maintenance pump");
    let expected_total = relay_baseline.0 + CHURN_PACKETS * CHURN_FRAME_BYTES;
    let before_final_attack = lab.nodes[1].stats.signature_checks;
    receive_until(
        &mut lab.nodes[1],
        final_now,
        expected_total,
        &mut receive_rounds,
    )
    .expect("final churn drain");
    attack_signature_delta += lab.nodes[1].stats.signature_checks - before_final_attack;
    experiment::pump(&mut lab.nodes, final_now).expect("final maintenance pump");
    let after = &lab.nodes[1];
    let resources = after.resources();
    let unverified_input = after.stats.unverified_input_bytes - relay_baseline.0;
    let forwarded = after.stats.forwarded - relay_baseline.1;
    let wire_sent_data = after.stats.wire_sent_data - relay_baseline.2;
    let delivered = lab.nodes[2].stats.delivered - b_delivered_baseline;
    let cookie_retries = after.stats.cookie_retries_sent - relay_baseline.4;
    let unverified_response = after.stats.unverified_response_bytes - relay_baseline.5;
    let signature_checks = after.stats.signature_checks - relay_baseline.6;
    let noise_started = after.stats.noise_started - relay_baseline.7;
    let limits = &after.limits;
    // One sampled churn tuple, bound before any injection: a reply to unverified
    // DATA would be queued here.
    let witnessed_replies = drain_datagrams(&witness);
    let mut value = serde_json::json!({
    "scenario_id": "raw_source_churn_and_key_rotation_are_bounded",
    "status": if outcome.is_ok() { "passed" } else { "failed" },
    "error_code": outcome.as_ref().err().map(ToString::to_string),
    "mode": "HOP_AUTH",
    "topology": ["A", "R", "B"],
    "loopback_only": true,
    "transport": ["raw_udp4_loopback"],
    "raw_ip_evidence":
            "real SOCK_RAW+IP_HDRINCL loopback DATA, one new spoofed 127.1.x.y tuple per confirmed batch",
    "raw_ip_scope":
            "low-rate staged injection with a simulated clock; not 100k packets/second and not carrier NAT",
    "real_nat_evidence": serde_json::Value::Null,
    "permissions": &permissions,
    "injected_label": "R's live ingress label for the A-B path",
    "injected_hop_tag": "synthetic, no Neighbor key",
    "injected_hop_tag_verified": false,
    "drop_reason_authority": "measured distribution below",
    "simulated_clock": {
            "kind": "simulated_monotonic_ms",
            "wall_base": WALL,
            "step_ms": CHURN_STEP_MS,
            "batches": CHURN_BATCHES,
            "span_ms": CHURN_SPAN_MS,
            "real_sleep_used": false,
            "receive_rounds": receive_rounds,
            "receive_wait": "bounded thread::yield_now rounds, no sleep",
        }
    });
    value.as_object_mut().expect("evidence object").extend(
        serde_json::json!({
        "batches": CHURN_BATCHES,
        "repeat_per_batch": CHURN_REPEAT,
        "packets_requested": CHURN_PACKETS,
        "packets_received": churn_received,
        "frame_bytes": CHURN_FRAME_BYTES,
        "unverified_input_bytes": unverified_input,
        "expected_unverified_input_bytes": CHURN_PACKETS * CHURN_FRAME_BYTES,
        "distinct_source_tuples": CHURN_BATCHES,
        "source_pattern": "127.(1+(batch/256)%250).(batch%250).1:40000+(batch%256)",
        "reply_witness_source": endpoint(witness.local_addr().expect("witness address")),
        "reply_witness_datagrams": witnessed_replies.len(),
        "reply_witness_scope": "one sampled source of 1600, not every tuple",
        "sent_legit": legit_sent,
        "delivered_legit": legit_delivered,
        "legit_false_reject": legit_sent.saturating_sub(legit_delivered),
        "legit_success_rate": (legit_sent > 0)
                .then(|| legit_delivered as f64 / legit_sent as f64)
        })
        .as_object()
        .expect("evidence group")
        .clone(),
    );
    value.as_object_mut().expect("evidence object").extend(
        serde_json::json!({
        "zero_false_reject_claimed": false,
        "failures": failures,
        "forwarded": forwarded,
        "wire_sent_data": wire_sent_data,
        "delivered": delivered,
        "cookie_replies_sent": cookie_retries,
        "unverified_response_bytes": unverified_response,
        "signature_checks_total": signature_checks,
        "maintenance_signature_checks": signature_checks - attack_signature_delta,
        "attack_signature_checks": attack_signature_delta,
        "noise_started": noise_started,
        "cookie_key_rotations": after.stats.cookie_key_rotations,
        "drop_reason_counts": &after.stats.drop_reasons,
        "resources_peak": {
                "source_ips": max_sources,
                "prefixes": max_prefixes,
                "pending": max_pending,
                "responses": max_responses,
                "inbox": max_inbox,
                "retained_packet_bytes": max_retained,
                "neighbors": max_neighbors,
                "handshakes": max_handshakes,
                "paths": max_paths,
                "labels": max_labels,
                "hop_epochs": max_hop_epochs,
            },
        "resources_final": {
                "source_ips": resources.source_ips,
                "prefixes": resources.prefixes,
                "pending": resources.pending,
                "responses": resources.responses,
                "inbox": resources.inbox,
                "retained_packet_bytes": resources.retained_packet_bytes,
                "neighbors": resources.neighbors,
                "handshakes": resources.handshakes,
                "paths": resources.paths,
                "labels": resources.labels,
                "hop_epochs": resources.hop_epochs,
                "memory_bound": resources.memory_bound,
            },
        "limits": {
                "ip_entries": limits.ip_entries,
                "prefix_entries": limits.prefix_entries,
                "pending": limits.pending,
                "responses": limits.responses,
                "inbox": limits.inbox,
                "neighbors": limits.neighbors,
                "handshakes": limits.handshakes,
                "paths": limits.paths,
                "labels": limits.labels,
                "sessions": limits.sessions,
                "memory_bytes": limits.memory_bytes,
            }
        })
        .as_object()
        .expect("evidence group")
        .clone(),
    );
    value.as_object_mut().expect("evidence object").extend(
        serde_json::json!({
        "midpoint_rss_bytes": midpoint_rss.flatten(),
        "final_rss_bytes": rss_bytes(),
        "rss_is_process_observation_only": true,
        "handshake_latency_ms": serde_json::Value::Null,
        "path_install_latency_ms": serde_json::Value::Null,
        "throughput_mbps": serde_json::Value::Null,
        "packets_per_second": serde_json::Value::Null,
        "cpu_percent": serde_json::Value::Null,
        "unmeasured": [
                "real_nat_topology",
                "real_100kpps_load",
                "performance",
                "real_time_long_run",
            ]
        })
        .as_object()
        .expect("evidence group")
        .clone(),
    );
    let line = serde_json::to_string(&value).expect("serializable evidence");
    assert!(
        !line.contains(&frame_hex) && !line.contains(&to_hex(CHURN_PAYLOAD)),
        "report leaked frame bytes or the business payload"
    );
    assert!(!line.contains("BLOCKED"), "{line}");
    println!("{ABUSE_PREFIX}{line}");

    if let Err(error) = outcome {
        panic!("churn scenario failed: {error}");
    }
    assert!(
        status.success(),
        "the stream harness failed: status={status:?} stderr={stderr_text:?}"
    );
    assert_eq!(trailing.len(), 1, "one final summary line: {trailing:?}");
    assert!(
        trailing[0].contains(&format!("packets={CHURN_PACKETS}")),
        "the harness did not report its own totals: {trailing:?}"
    );
    // The bytes the harness sent are the bytes R received, all 44B each.
    assert_eq!(
        unverified_input,
        CHURN_PACKETS * CHURN_FRAME_BYTES,
        "R did not actually receive every injected datagram"
    );
    // Unverified DATA is not business traffic: the only forwarded/wire DATA at R
    // is the one legitimate frame per batch. DATA has no ACK and no automatic
    // retransmission here; only CONTROL messages are queued for retry.
    assert_eq!(
        legit_sent, CHURN_BATCHES,
        "every batch needs one legit frame"
    );
    assert_eq!(
        legit_delivered, legit_sent,
        "loopback legit baseline lost frames: {legit_delivered}/{legit_sent}"
    );
    assert_eq!(forwarded, legit_sent, "unverified DATA was forwarded");
    assert_eq!(
        delivered, legit_sent,
        "unverified DATA reached business delivery at B: {delivered}/{legit_sent}"
    );
    assert_eq!(
        wire_sent_data, legit_sent,
        "R sent DATA that was not the legitimate traffic: wire={wire_sent_data} legit={legit_sent}"
    );
    assert_eq!(legit_sent - legit_delivered, 0, "false rejects observed");
    assert_eq!(
        cookie_retries, 0,
        "unverified DATA earned a Cookie: drop reasons {:?}",
        after.stats.drop_reasons
    );
    assert_eq!(
        unverified_response, 0,
        "unverified DATA earned response bytes"
    );
    assert_eq!(
        attack_signature_delta, 0,
        "unverified DATA paid for signature verification inside the isolated attack segment"
    );
    assert_eq!(
        noise_started, 0,
        "unverified DATA started a Noise handshake"
    );
    assert_eq!(
        witnessed_replies.len(),
        0,
        "an unverified sampled source was answered"
    );
    assert_eq!(
        max_handshakes, relay_baseline.8.handshakes,
        "new handshakes"
    );
    assert_eq!(max_neighbors, relay_baseline.8.neighbors, "new Neighbors");
    assert_eq!(max_paths, relay_baseline.8.paths, "new Paths");
    assert_eq!(max_labels, relay_baseline.8.labels, "new Labels");
    assert_eq!(
        max_hop_epochs, relay_baseline.8.hop_epochs,
        "new Hop epochs"
    );
    // Every injected copy is accounted for: an application drop, a rate-limit drop
    // or a scope/parse rejection, but never a silent success.
    assert!(
        total_drops(after) - drops_baseline >= CHURN_PACKETS,
        "churn datagrams are not accounted for: {:?}",
        after.stats.drop_reasons
    );
    assert!(
        max_sources <= limits.ip_entries,
        "source table over its limit"
    );
    assert!(
        max_prefixes <= limits.prefix_entries,
        "prefix table over its limit"
    );
    assert!(
        max_pending <= limits.pending,
        "pending queue over its limit"
    );
    assert!(
        max_responses <= limits.responses,
        "response cache over its limit"
    );
    assert!(max_inbox <= limits.inbox, "inbox over its limit");
    assert!(
        max_retained <= resources.memory_bound,
        "retained bytes over the bound"
    );
    assert!(resources.retained_packet_bytes <= resources.memory_bound);
    assert!(
        after.stats.cookie_key_rotations >= 16,
        "the simulated span must actually rotate Cookie keys: {}",
        after.stats.cookie_key_rotations
    );
    // Route counters must keep increasing across the whole run: a Counter reset
    // would surface as replay rejection at B, which received every legit frame.
    assert_eq!(
        drop_count(&lab.nodes[2], "REPLAY_OR_TOO_OLD"),
        b_replay_baseline,
        "the A-B Counter reset or repeated: {:?}",
        lab.nodes[2].stats.drop_reasons
    );
    assert!(
        resources.labels >= 1 && resources.paths >= 1,
        "the A-B path was lost"
    );
}
