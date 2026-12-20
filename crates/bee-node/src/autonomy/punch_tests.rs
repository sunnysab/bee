//! Owned UDP translation fixture, not physical NAT or a Native-permit acceptance test.
//! Only the fixture hides private addresses and gates cross-site UDP; all auth, Gossip,
//! Noise, READY and route selection below run through the ordinary Node polling path.
use super::tests::Lab;
use crate::runtime::Io;
use bee_core::topology::Body;
use bee_path::manager::FlowKey;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

const WALL: u64 = 1000;
const FLOW: FlowKey = FlowKey {
    source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    source_port: 0,
    destination_port: 0,
    protocol: 253,
};

pub(super) struct Sites<const N: usize = 2> {
    pub(super) lab: Lab,
    gateways: [UdpSocket; N],
    gateway_received: [u64; N],
    gateway_sent: [u64; N],
    internal: [SocketAddr; N],
    direct_internal: [SocketAddr; N],
    outbound_until: [[u64; N]; N],
    outbound_window_ms: u64,
    drop_first: [[bool; N]; N],
    dropped: usize,
    dependent: bool,
    direct_gateways: [UdpSocket; N],
    pub(super) direct: bool,
    rejected: usize,
    starts_at: [u64; N],
}

impl Sites<2> {
    pub(super) fn new() -> Self {
        Self::with_leaves()
    }
}

#[track_caller]
pub(super) fn pump_until<const N: usize>(
    sites: &mut Sites<N>,
    start: u64,
    name: &str,
    mut ready: impl FnMut(&mut Sites<N>, u64) -> bool,
) -> u64 {
    let started = std::time::Instant::now();
    let mut now = start;
    loop {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "waiting for {name} at {now}ms after {:?}; nodes=(index, round_keys, (peer, punch_relay, attempted), bootstrap_observations) {:?}",
            started.elapsed(),
            (0..=N)
                .map(|index| {
                    let node = &sites.lab.nodes[index];
                    let state = &node.enrollment.as_ref().unwrap().autonomy;
                    (
                        index,
                        node.punch_status(now)
                            .iter()
                            .map(|round| round.peer)
                            .collect::<Vec<_>>(),
                        sites
                            .lab
                            .nodes
                            .iter()
                            .filter(|peer| peer.id() != node.id())
                            .map(|peer| {
                                let id = peer.id();
                                (
                                    id,
                                    node.punch_relay(id, now),
                                    state.directory.attempted(&id),
                                )
                            })
                            .collect::<Vec<_>>(),
                        node.bootstrap_observations(now).len(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        if ready(sites, now) {
            return now;
        }
        now += 25;
        sites.pump(now, now);
    }
}

impl<const N: usize> Sites<N> {
    fn with_leaves() -> Self {
        Self::with_lab(
            Lab::with_relay_data(1 + N, false),
            std::array::from_fn(|index| index as u64 * 250),
        )
    }

    fn with_lab(mut lab: Lab, starts_at: [u64; N]) -> Self {
        let home = lab.nodes[0].id();
        let ticket = lab.nodes[0].enrollment.as_ref().unwrap().own.clone();
        // No node may announce a loopback shortcut around the owned translators.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        lab.nodes[0].transports.sockets[0] = Io::new(socket);
        let gateways = std::array::from_fn(|_| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        let internal = std::array::from_fn(|index| {
            let node = &mut lab.nodes[index + 1];
            // Fixture-only wildcard sockets omit private tuples from signed announcements.
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let internal = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
            node.transports.sockets[0] = Io::new(socket);
            node.transports.neighbors.remove(&home);
            node.path_runtime.routes.remove(&home);
            node.enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .directory
                .remove(&home);
            let start = starts_at[index];
            node.add_bootstrap(
                ticket.clone(),
                vec![gateways[index].local_addr().unwrap()],
                WALL + start / 1000,
                start,
            )
            .unwrap();
            internal
        });
        Self {
            lab,
            gateway_received: [0; N],
            gateway_sent: [0; N],
            gateways,
            internal,
            direct_internal: internal,
            outbound_until: [[0; N]; N],
            outbound_window_ms: 3000,
            drop_first: [[true; N]; N],
            dropped: 0,
            dependent: false,
            direct_gateways: std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap()),
            direct: false,
            rejected: 0,
            starts_at,
        }
    }

    pub(super) fn bind_direct_socket(&mut self, site: usize) -> SocketAddr {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()));
        self.direct_internal[site] = address;
        self.lab.nodes[site + 1]
            .transports
            .sockets
            .push(Io::new(socket));
        address
    }

    fn translate(&mut self, now: u64) -> bool {
        self.translate_with(now, |_, _, _| true)
    }

    fn translate_with(
        &mut self,
        now: u64,
        mut deliver: impl FnMut(usize, SocketAddr, &[u8]) -> bool,
    ) -> bool {
        let mut home = self.lab.nodes[0].addresses().unwrap()[0];
        home.set_ip("127.0.0.1".parse().unwrap());
        let mut bytes = [0; 2048];
        let mut forwarded = false;
        for gateway in 0..N {
            for _ in 0..128 {
                let (length, source) = match self.gateways[gateway].recv_from(&mut bytes) {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("fixture receive: {error}"),
                };
                self.gateway_received[gateway] += 1;
                let cross = self
                    .internal
                    .iter()
                    .position(|&addr| addr == source)
                    .or_else(|| self.direct_internal.iter().position(|&addr| addr == source))
                    .filter(|&sender| sender != gateway);
                if cross.is_some_and(|sender| source != self.direct_internal[sender]) {
                    deliver(gateway, source, &bytes[..length]);
                    continue;
                }
                if let Some(sender) = cross {
                    // A datagram that leaves the site opens the outbound permission even if later lost.
                    self.outbound_until[sender][gateway] = now + self.outbound_window_ms;
                }
                if !deliver(gateway, source, &bytes[..length]) {
                    continue;
                }
                if source == home {
                    self.gateways[gateway]
                        .send_to(&bytes[..length], self.internal[gateway])
                        .unwrap();
                    forwarded = true;
                    self.gateway_sent[gateway] += 1;
                } else if source == self.internal[gateway] {
                    self.gateways[gateway]
                        .send_to(&bytes[..length], home)
                        .unwrap();
                    forwarded = true;
                    self.gateway_sent[gateway] += 1;
                } else if let Some(sender) = cross {
                    // Each directed pair has its own outbound permission and first loss.
                    if self.direct && now < self.outbound_until[gateway][sender] {
                        if self.drop_first[sender][gateway] {
                            self.drop_first[sender][gateway] = false;
                            self.dropped += 1;
                            continue;
                        }
                        let source = if self.dependent {
                            &self.direct_gateways[sender]
                        } else {
                            &self.gateways[sender]
                        };
                        source
                            .send_to(&bytes[..length], self.direct_internal[gateway])
                            .unwrap();
                        forwarded = true;
                        if !self.dependent {
                            self.gateway_sent[sender] += 1;
                        }
                    } else {
                        self.rejected += 1;
                    }
                } else {
                    panic!("unexpected fixture source {source}");
                }
            }
        }
        forwarded
    }

    pub(super) fn pump(&mut self, start: u64, end: u64) {
        let started = std::time::Instant::now();
        let mut ticks = 0usize;
        let mut rounds = 0usize;
        for now in (start..=end).step_by(25) {
            ticks += 1;
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
            loop {
                rounds += 1;
                let progress = self.translate(now);
                let mut worked = false;
                for (index, node) in self.lab.nodes.iter_mut().enumerate() {
                    if index != 0 && now < self.starts_at[index - 1] {
                        continue;
                    }
                    // Peek before polling: even an invalid or dropped datagram is real work.
                    let pending = node.transports.sockets.iter().any(|socket| {
                        match socket.peek_from(&mut [0; 1]) {
                            Ok(_) => true,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
                            Err(error) => panic!("fixture peek: {error}"),
                        }
                    });
                    let sent = (node.stats.udp_sent_frames, node.stats.stun_requests);
                    node.poll(WALL + now / 1000, now).unwrap();
                    worked |=
                        pending || (node.stats.udp_sent_frames, node.stats.stun_requests) != sent;
                }
                if (!progress && !worked) || std::time::Instant::now() >= deadline {
                    break;
                }
            }
        }
        let elapsed = started.elapsed();
        if elapsed.as_nanos() > (ticks as u128) * 50_000_000 {
            eprintln!(
                "sites pump {start}..={end}: elapsed {elapsed:?}, ticks {ticks}, rounds {rounds}, wall limit 100ms per tick"
            );
        }
    }

    fn demand(&mut self, now: u64, first: usize) {
        for (source, target) in (first..=N).flat_map(|source| {
            (first..=N)
                .filter(move |&target| source != target)
                .map(move |target| (source, target))
        }) {
            let peer = self.lab.nodes[target].id();
            assert!(matches!(
                self.lab.nodes[source].send_mesh(
                    peer,
                    FLOW,
                    &Lab::ipv4(source, target, b"demand"),
                    8,
                    now
                ),
                Err(bee_core::Error::Path(bee_core::PathError::NoSession))
            ));
        }
    }

    fn business(&mut self, source: usize, target: usize, now: u64) -> crate::ReadyTransport {
        let peer = self.lab.nodes[target].id();
        let packet = Lab::ipv4(source, target, b"bootstrap-only encrypted member DATA");
        let selected = self.lab.nodes[source]
            .send_mesh(peer, FLOW, &packet, 8, now)
            .unwrap_or_else(|error| {
                panic!(
                    "business at {now}: {error:?}; nodes={:?}",
                    self.lab
                        .nodes
                        .iter()
                        .map(|node| (
                            node.id(),
                            node.live(now),
                            node.session_engine
                                .hop_preferred
                                .keys()
                                .copied()
                                .collect::<Vec<_>>(),
                            node.stats.drop_reasons.clone(),
                            node.punch_status(now)
                                .into_iter()
                                .map(|s| (s.state, s.reason, s.sent, s.received, s.deadline_ms))
                                .collect::<Vec<_>>()
                        ))
                        .collect::<Vec<_>>()
                )
            });
        let view = self.lab.nodes[source]
            .mesh_path_views(now)
            .into_iter()
            .find(|view| view.path == selected.path)
            .unwrap();
        self.pump(now, now + 500);
        let received = self.lab.nodes[target]
            .receive_ip()
            .expect("member DATA did not arrive");
        assert_eq!(received.packet, packet);
        assert!(self.lab.nodes[target].receive_ip().is_none());
        view
    }
}

#[test]
fn third_probe_after_matching_relay_ack_enables_a_direct_echo() {
    use bee_core::control::Payload;
    use bee_wire::envelope::SignedFrame;

    for (reciprocal, hold_last, lose_first, window_ms) in [
        (false, false, false, 3000),
        (false, true, false, 3000),
        (true, false, false, 3000),
        (true, true, false, 3000),
        (true, false, true, 3000),
        (true, true, true, 3000),
        (true, true, false, 300),
    ] {
        let mut sites = Sites::new();
        let [sender, receiver] = sites.internal;
        let [a, b] = [sites.lab.nodes[1].id(), sites.lab.nodes[2].id()];
        for (index, peer) in [(1, b), (2, a)] {
            sites.lab.nodes[index]
                .enrollment
                .as_mut()
                .unwrap()
                .autonomy
                .manual_punch_peers
                .insert(peer);
        }
        let mut home = sites.lab.nodes[0].addresses().unwrap()[0];
        home.set_ip(Ipv4Addr::LOCALHOST.into());
        sites.direct = true;
        sites.outbound_window_ms = window_ms;
        sites.drop_first = [[lose_first; 2]; 2];
        sites.lab.nodes[1]
            .enrollment
            .as_mut()
            .unwrap()
            .autonomy
            .punch
            .immediate_last_probe = !(reciprocal && hold_last);
        let mut requests = 0;
        let mut request_times = Vec::new();
        let mut round_request_changes = Vec::new();
        let mut round_deadline = None;
        let mut last_sent_pairs = Vec::new();
        let mut third_after_ack = false;
        let mut request: Option<Vec<u8>> = None;
        let mut transaction = None;
        let mut held = None;
        let mut probes = 0;
        let mut probe_times = Vec::new();
        let mut release_at = None;
        let mut acknowledged = false;
        sites.lab.nodes[1].connect_mesh(b).unwrap();
        sites.lab.nodes[2].connect_mesh(a).unwrap();
        let packet = Lab::ipv4(1, 2, &[0x57; 512]);
        let reply = Lab::ipv4(2, 1, &[0x57; 512]);
        let relay = sites.lab.nodes[0].id();
        let direct = hold_last && !lose_first;
        let hop = |peer| if direct { peer } else { relay };
        let send = |node: &mut crate::Node, peer, packet: &[u8], now| {
            let path = node.send_mesh(peer, FLOW, packet, 8, now).unwrap().path;
            let view = node
                .mesh_path_views(now)
                .into_iter()
                .find(|v| v.path == path)
                .unwrap();
            assert_eq!((view.peer, view.next_hop), (peer, hop(peer)));
        };
        let mut response_time = None;
        let mut third_time = None;
        let mut last_reverse = None;
        let mut received_echo = false;
        let mut sent_packet = false;
        let mut now = 0;
        let mut manual_start = None;
        let mut manual_attempts = 0;
        let mut stage = "third request";
        let mut completed = Vec::new();
        let mut stage_started = std::time::Instant::now();
        let test_started = std::time::Instant::now();
        loop {
            loop {
                let before = (
                    sites.gateway_received,
                    sites.gateway_sent,
                    sites
                        .lab
                        .nodes
                        .iter()
                        .map(|node| node.stats.udp_sent_frames)
                        .sum::<u64>(),
                );
                if !reciprocal {
                    sites.outbound_until = [[now + 3000; 2]; 2];
                }
                if release_at.is_some_and(|at| now >= at) && request.is_some() {
                    sites.gateways[1]
                        .send_to(&request.take().expect("relayed request"), receiver)
                        .unwrap();
                    sites.gateway_sent[1] += 1;
                    release_at = None;
                }
                let mut request_mismatch = None;
                sites.translate_with(now, |gateway, source, raw| {
                    if request_mismatch.is_some() {
                        return false;
                    }
                    let Ok(frame) = SignedFrame::decode(raw, 2048) else {
                        return true;
                    };
                    let Ok(Payload::Punch { phase, id, .. }) =
                        Payload::decode(frame.header.message_type, frame.payload)
                    else {
                        return true;
                    };
                    match (gateway, source, phase) {
                        (0, s, 0) if s == sender => {
                            let expected = *transaction.get_or_insert(id);
                            if expected != id {
                                request_mismatch = Some((expected, id));
                                return false;
                            }
                            request_times.push(now);
                            requests += 1;
                            if requests == 3 {
                                release_at = Some(now + 450);
                            }
                            true
                        }
                        (1, s, 0) if s == home => {
                            assert_eq!(*transaction.get_or_insert(id), id);
                            request.get_or_insert_with(|| raw.to_vec());
                            false
                        }
                        (1, s, 2) if s == sender => {
                            assert_eq!(*transaction.get_or_insert(id), id);
                            probes += 1;
                            probe_times.push(now);
                            if probes == 3 {
                                third_time = Some(now);
                                third_after_ack = acknowledged;
                                if hold_last && !reciprocal {
                                    held = Some(raw.to_vec());
                                    return false;
                                }
                            }
                            true
                        }
                        (0, s, 1) if s == home && Some(id) == transaction => {
                            acknowledged = true;
                            true
                        }
                        // Only this direction of direct probe was received in the field sample.
                        (0, s, 2) if s == receiver => {
                            last_reverse = Some(now);
                            false
                        }
                        (0, s, 3) if s == receiver && Some(id) == transaction => {
                            response_time = Some(now);
                            true
                        }
                        _ => true,
                    }
                });
                if let Some((expected, received)) = request_mismatch {
                    let round = sites.lab.nodes[1]
                        .punch_status(now)
                        .into_iter()
                        .find(|round| round.peer == b);
                    assert_eq!(
                        expected, received,
                        "phase-0 transaction changed at simulated {now}ms; \
                         round={round:?}; first_round_deadline={round_deadline:?}; \
                         request_times={request_times:?}, requests={requests}; \
                         reciprocal={reciprocal}, hold_last={hold_last}, \
                         lose_first={lose_first}, window_ms={window_ms}"
                    );
                }
                for node in &mut sites.lab.nodes {
                    node.poll(WALL + now / 1000, now).unwrap();
                }
                if acknowledged && let Some(raw) = held.take() {
                    sites.gateways[0].send_to(&raw, receiver).unwrap();
                    sites.gateway_sent[0] += 1;
                }
                let after = (
                    sites.gateway_received,
                    sites.gateway_sent,
                    sites
                        .lab
                        .nodes
                        .iter()
                        .map(|node| node.stats.udp_sent_frames)
                        .sum::<u64>(),
                );
                if before == after || stage_started.elapsed() >= std::time::Duration::from_secs(5) {
                    break;
                }
            }
            // The Directory keeps its signed hints for receive-side validation, but does not
            // schedule these peers. Drive the same candidate entry point at retry intervals.
            let addresses = [
                sites.gateways[1].local_addr().unwrap(),
                sites.gateways[0].local_addr().unwrap(),
            ];
            if manual_attempts < 3
                && manual_start.is_none_or(|start| now >= start + manual_attempts * 2000)
                && [(1, b, addresses[0]), (2, a, addresses[1])].iter().all(
                    |&(index, peer, address)| {
                        sites.lab.nodes[index].manual_punch_ready(
                            peer,
                            address,
                            WALL + now / 1000,
                            now,
                        )
                    },
                )
            {
                manual_start.get_or_insert(now);
                for (index, peer, address) in [(1, b, addresses[0]), (2, a, addresses[1])] {
                    assert!(
                        sites.lab.nodes[index]
                            .punch_candidate(peer, address, WALL + now / 1000, now)
                            .unwrap()
                    );
                }
                manual_attempts += 1;
            }
            let round = sites.lab.nodes[1].diagnostic_punch_round(b);
            if let Some((count, deadline, ..)) = round {
                round_deadline.get_or_insert(deadline);
                if round_request_changes
                    .last()
                    .is_none_or(|&(_, previous)| previous != count)
                {
                    round_request_changes.push((now, count));
                }
            }
            let sent_pairs = sites.lab.nodes[1].diagnostic_punch_sent(b);
            if !sent_pairs.is_empty() {
                last_sent_pairs = sent_pairs;
            }
            if now >= 19_000
                && !sent_packet
                && requests == 3
                && probes == 3
                && acknowledged
                && (!reciprocal
                    || !hold_last
                    || (last_reverse.is_some() && response_time.is_some()))
                && (!direct
                    || (sites.lab.nodes[1].neighbor_epoch(b).is_some()
                        && sites.lab.nodes[2].neighbor_epoch(a).is_some()))
            {
                if reciprocal && hold_last {
                    let third = third_time.expect("sender emitted the reserved third probe");
                    let reverse = last_reverse.expect("peer emitted its reserved probe");
                    assert!(third.abs_diff(reverse) <= 25, "{third} vs {reverse}");
                    assert!(response_time.is_some());
                }
                if lose_first && hold_last {
                    assert_eq!(sites.dropped, 2);
                    assert!(!sites.drop_first[1][0]);
                }
                send(&mut sites.lab.nodes[1], b, &packet, now);
                sent_packet = true;
            }
            if let Some(rx) = sites.lab.nodes[2].receive_ip() {
                assert_eq!((rx.peer, rx.ingress), (a, hop(a)));
                assert_eq!(rx.packet, packet);
                send(&mut sites.lab.nodes[2], a, &reply, now);
            }
            if let Some(rx) = sites.lab.nodes[1].receive_ip() {
                assert_eq!((rx.peer, rx.ingress), (b, hop(b)));
                assert_eq!(rx.packet, reply);
                assert!(!received_echo, "unexpected duplicate echo");
                received_echo = true;
            }
            let next_stage = if requests != 3 {
                "third request"
            } else if !acknowledged {
                "matching relay acknowledgement"
            } else if probes != 3 {
                "third probe"
            } else if reciprocal && hold_last && (last_reverse.is_none() || response_time.is_none())
            {
                "reciprocal probe and response"
            } else if !sent_packet {
                "direct or relay path"
            } else if !received_echo {
                "echo"
            } else {
                "observation window"
            };
            if next_stage != stage {
                completed.push(stage);
                stage = next_stage;
                stage_started = std::time::Instant::now();
            }
            let timeout_kind = match round {
                Some((count, ..)) if count >= 3 && requests < 3 => {
                    "third request submitted or attempted but not observed: send failure or packet loss"
                }
                Some((count, ..)) if count < 3 => {
                    "fewer than three punch requests: candidate credit or round timing"
                }
                Some((count, ..)) if count >= 3 && probes < 3 => {
                    "three punch requests attempted but later probe stage incomplete"
                }
                _ => "punch or echo stage incomplete",
            };
            assert!(
                stage_started.elapsed() < std::time::Duration::from_secs(5),
                "waiting for {stage} at simulated {now}ms; elapsed={:?}, stage_elapsed={:?}; \
                 {timeout_kind}; completed={completed:?};\n\
                 request_times={request_times:?}, probe_times={probe_times:?}; \
                 requests={requests}, probes={probes}, acknowledged={acknowledged};\n\
                 round_request_changes={round_request_changes:?}, \
                 round=(requests, deadline, ack, remote_final, pending_probe)={round:?}, \
                 last_sent_pairs={last_sent_pairs:?};\n\
                 release_at={release_at:?}, third_time={third_time:?}, \
                 last_reverse={last_reverse:?}, response_time={response_time:?};\n\
                 attempted_a_to_b={:?}, attempted_b_to_a={:?};\n\
                 gateway_received={:?}, gateway_sent={:?}, node_udp_sent={:?}, rounds={:?}",
                test_started.elapsed(),
                stage_started.elapsed(),
                sites.lab.nodes[1]
                    .enrollment
                    .as_ref()
                    .and_then(|enrollment| enrollment.autonomy.directory.attempted(&b)),
                sites.lab.nodes[2]
                    .enrollment
                    .as_ref()
                    .and_then(|enrollment| enrollment.autonomy.directory.attempted(&a)),
                sites.gateway_received,
                sites.gateway_sent,
                sites
                    .lab
                    .nodes
                    .iter()
                    .map(|node| node.stats.udp_sent_frames)
                    .collect::<Vec<_>>(),
                sites
                    .lab
                    .nodes
                    .iter()
                    .map(|node| node.punch_status(now))
                    .collect::<Vec<_>>(),
            );
            if now >= 20_000 && received_echo {
                break;
            }
            // Keep the round live while its real socket deliveries catch up. The independent
            // stage wall-clock limit still bounds a missing request.
            let deadline = round_deadline.unwrap_or(20_000);
            let limit = if requests < 3 {
                round_deadline.map_or(deadline, |deadline| deadline.saturating_sub(1))
            } else {
                deadline.max(20_000)
            };
            now = (now + 25).min(limit).max(now);
            std::thread::yield_now();
        }
        for (index, peer) in [(1, b), (2, a)] {
            assert_eq!(
                sites.lab.nodes[index]
                    .enrollment
                    .as_ref()
                    .unwrap()
                    .autonomy
                    .directory
                    .attempted(&peer)
                    .unwrap()
                    .used,
                0,
                "manual punch must not consume Directory credit"
            );
        }
        assert_eq!((requests, probes), (3, 3));
        assert_eq!(third_after_ack, reciprocal && hold_last);
        assert!(acknowledged && held.is_none() && received_echo);
        assert_eq!(sites.lab.nodes[0].stats.wire_sent_data == 0, direct);
        if !direct {
            assert_eq!(sites.lab.nodes[1].neighbor_epoch(b), None);
            assert_eq!(sites.lab.nodes[2].neighbor_epoch(a), None);
            continue;
        }
        assert!(sites.lab.nodes[1].neighbor_epoch(b).is_some());
        assert_eq!(
            sites.lab.nodes[1].neighbor_epoch(b),
            sites.lab.nodes[2].neighbor_epoch(a)
        );
    }
}

#[test]
fn active_punch_reaches_ready_on_the_second_same_family_binding() {
    use bee_core::control::Payload;
    use bee_wire::envelope::SignedFrame;

    let mut sites = Sites::new();
    let primary = sites.internal[0];
    let ipv6 = UdpSocket::bind("[::]:0").unwrap();
    ipv6.set_nonblocking(true).unwrap();
    sites.lab.nodes[1].transports.sockets.push(Io::new(ipv6));
    let alternate = sites.bind_direct_socket(0);
    let remote = sites.gateways[1].local_addr().unwrap();
    let [a, b] = [sites.lab.nodes[1].id(), sites.lab.nodes[2].id()];
    sites.direct = true;
    sites.drop_first = [[false; 2]; 2];
    sites.lab.nodes[1].connect_mesh(b).unwrap();
    sites.lab.nodes[2].connect_mesh(a).unwrap();

    let mut attempts = Vec::new();
    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_secs(30);
    for now in (0..=14_000).step_by(25) {
        let step_deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        loop {
            let forwarded = sites.translate_with(now, |gateway, source, bytes| {
                if gateway == 1
                    && (source == primary || source == alternate)
                    && let Ok(frame) = SignedFrame::decode(bytes, 2048)
                    && matches!(
                        Payload::decode(frame.header.message_type, frame.payload),
                        Ok(Payload::Punch { phase: 2, .. })
                    )
                {
                    attempts.push((now, source));
                }
                true
            });
            let mut worked = false;
            for (index, node) in sites.lab.nodes.iter_mut().enumerate() {
                if index != 0 && now < sites.starts_at[index - 1] {
                    continue;
                }
                let pending = node.transports.sockets.iter().any(|socket| {
                    match socket.peek_from(&mut [0; 1]) {
                        Ok(_) => true,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
                        Err(error) => panic!("fixture peek: {error}"),
                    }
                });
                let sent = (node.stats.udp_sent_frames, node.stats.stun_requests);
                node.poll(WALL + now / 1000, now).unwrap();
                worked |= pending || (node.stats.udp_sent_frames, node.stats.stun_requests) != sent;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "fixture timed out at simulated {now}ms after {:?}; attempts={attempts:?}, \
                 outbound_until={:?}, gateway_received={:?}, gateway_sent={:?}, \
                 epochs={:?}, handshakes={:?}, paths={:?}, controller_resources={:?}, \
                 rounds={:?}, round_sent={:?}",
                started.elapsed(),
                sites.outbound_until,
                sites.gateway_received,
                sites.gateway_sent,
                [
                    sites.lab.nodes[1].neighbor_epoch(b),
                    sites.lab.nodes[2].neighbor_epoch(a),
                ],
                sites
                    .lab
                    .nodes
                    .iter()
                    .map(|node| node.session_engine.handshakes.len())
                    .collect::<Vec<_>>(),
                [
                    sites.lab.nodes[1].mesh_path_views(now),
                    sites.lab.nodes[2].mesh_path_views(now),
                ],
                [
                    sites.lab.nodes[1].mesh_controller_resources(),
                    sites.lab.nodes[2].mesh_controller_resources(),
                ],
                [
                    sites.lab.nodes[1].diagnostic_punch_round(b),
                    sites.lab.nodes[2].diagnostic_punch_round(a),
                ],
                [
                    sites.lab.nodes[1].diagnostic_punch_sent(b),
                    sites.lab.nodes[2].diagnostic_punch_sent(a),
                ],
            );
            if (!forwarded && !worked) || std::time::Instant::now() >= step_deadline {
                break;
            }
        }
    }
    let [(first_at, first_source), (second_at, second_source), ..] = attempts.as_slice() else {
        panic!("only {attempts:?} were sent");
    };
    assert_eq!((*first_source, *second_source), (primary, alternate));
    assert_eq!(
        second_at - first_at,
        2000,
        "each local socket uses a separate Directory credit"
    );

    let selected = sites.lab.nodes[1]
        .ready_endpoint(b, 14_000, Some(false))
        .unwrap();
    assert_eq!((selected.socket, selected.address), (2, remote));
    let epoch = sites.lab.nodes[1]
        .neighbor_epoch(b)
        .expect("actual NeighborAuth on the alternate");
    assert_eq!(sites.lab.nodes[2].neighbor_epoch(a), Some(epoch));
    assert_eq!(sites.business(1, 2, 14_000).next_hop, b);
    assert_eq!(sites.business(2, 1, 14_500).next_hop, a);
}

#[test]
fn target_dependent_source_tuples_do_not_become_direct_and_relay_stays_usable() {
    let mut sites = Sites::new();
    sites.dependent = true;
    sites.direct = true;
    let home = sites.lab.nodes[0].id();
    sites.pump(0, 6500);
    sites.demand(6500, 1);
    sites.pump(6500, 40_000);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 40_000).next_hop, home);
    assert_eq!(sites.business(2, 1, 40_500).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);
    for index in 1..=2 {
        let node = &sites.lab.nodes[index];
        assert!(
            !node
                .session_engine
                .hop_preferred
                .contains_key(&sites.lab.nodes[3 - index].id())
        );
        assert!(
            node.punch_status(41_000)
                .iter()
                .all(|status| status.state != "direct")
        );
        assert!(node.autonomy_resources().unwrap().punch_peers <= 2);
    }
}

#[test]
fn forged_or_unannounced_probe_acks_cannot_enter_neighbor_authentication() {
    use bee_core::control::{Candidate, ControlSender, Payload};
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let victim = if sites.lab.nodes[1].id() < sites.lab.nodes[2].id() {
        1
    } else {
        2
    };
    let sender = 3 - victim;
    let peer = sites.lab.nodes[sender].id();
    let recipient = sites.lab.nodes[victim].id();
    let mut now = pump_until(
        &mut sites,
        7500,
        "forged probe ACK victim round",
        |sites, now| {
            sites.lab.nodes[victim]
                .punch_status(now)
                .iter()
                .any(|s| s.peer == peer)
        },
    );
    let wall = WALL + now / 1000;
    let status = sites.lab.nodes[victim]
        .punch_status(now)
        .into_iter()
        .find(|s| s.peer == peer)
        .unwrap();
    let (announcement, _) = sites.lab.nodes[victim]
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .directory
        .current(&peer, now)
        .unwrap();
    let address = sites.gateways[sender - 1].local_addr().unwrap();
    let (family, port, ip) = crate::address_fields(address);
    let good = Payload::Punch {
        id: status.transaction,
        generation: 1,
        announcement,
        expires: wall + 13,
        phase: 3,
        entries: vec![Candidate {
            id: 1,
            family,
            transport: 1,
            kind: 1,
            priority: 0,
            port,
            ip,
        }],
        drift_challenge: None,
    };
    let stranger = bee_core::identity::Identity::generate().unwrap();
    for fault in 0..8 {
        let mut payload = good.clone();
        if let Payload::Punch {
            id,
            expires,
            entries,
            ..
        } = &mut payload
        {
            match fault {
                0 => *id = [0xff; 16],
                1 => *expires = WALL + now / 1000,
                2 => entries[0].port = if port == 65535 { 65534 } else { port + 1 },
                _ => {}
            }
        }
        let node = &sites.lab.nodes[sender];
        let mut bytes = ControlSender::default()
            .encode(
                if fault == 6 {
                    &stranger
                } else {
                    &node.identity
                },
                if fault == 3 {
                    [0xff; 6]
                } else {
                    node.trust.network
                },
                if fault == 4 {
                    sites.lab.nodes[0].id()
                } else {
                    recipient
                },
                &payload,
                WALL + now / 1000,
            )
            .unwrap();
        if fault == 5 {
            *bytes.last_mut().unwrap() ^= 1;
            let node = &mut sites.lab.nodes[victim];
            let before = node.transports.neighbors[&peer].signatures.tokens;
            let checks = node.stats.signature_checks;
            assert!(
                node.punch_datagram(
                    crate::Endpoint {
                        tcp: false,
                        socket: 0,
                        address
                    },
                    &bytes,
                    WALL + now / 1000,
                    now
                )
                .unwrap()
                .is_err()
            );
            assert_eq!(node.stats.signature_checks, checks + 1);
            assert_eq!(node.transports.neighbors[&peer].signatures.tokens, before);
        }
        // An unknown source tuple is not admitted even with the right transaction and signer.
        let socket = if fault == 7 {
            &sites.direct_gateways[sender - 1]
        } else {
            &sites.gateways[sender - 1]
        };
        socket.send_to(&bytes, sites.internal[victim - 1]).unwrap();
        now += 25;
        sites.pump(now, now);
        let node = &sites.lab.nodes[victim];
        assert!(
            !node.session_engine.hop_preferred.contains_key(&peer),
            "fault {fault}"
        );
        assert!(
            !node
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == crate::Mode::NeighborAuth),
            "fault {fault}"
        );
        assert_eq!(
            node.punch_status(now)
                .into_iter()
                .find(|s| s.peer == peer)
                .unwrap()
                .received,
            status.received
        );
    }
    // Even a valid phase 3 for the sent tuple cannot prove it on an unprobed local socket.
    let bytes = ControlSender::default()
        .encode(
            &sites.lab.nodes[sender].identity,
            sites.lab.nodes[sender].trust.network,
            recipient,
            &good,
            WALL + now / 1000,
        )
        .unwrap();
    let node = &mut sites.lab.nodes[victim];
    let extra = UdpSocket::bind("0.0.0.0:0").unwrap();
    extra.set_nonblocking(true).unwrap();
    node.transports.sockets.push(Io::new(extra));
    let checked = node.stats.signature_checks;
    assert!(matches!(
        node.punch_datagram(
            crate::Endpoint {
                tcp: false,
                socket: 1,
                address
            },
            &bytes,
            WALL + now / 1000,
            now
        ),
        Some(Err(bee_core::Error::Punch(
            bee_core::PunchError::Unsolicited
        )))
    ));
    assert_eq!(node.stats.signature_checks, checked);
    assert!(
        !node
            .session_engine
            .handshakes
            .values()
            .any(|h| h.peer == peer)
    );
    // Revocation and replacement cancel the original transaction; a late valid signature cannot revive it.
    sites.lab.nodes[victim].revoke_member(peer, WALL + now / 1000, now);
    assert!(
        sites.lab.nodes[victim]
            .punch_status(now)
            .iter()
            .all(|s| s.peer != peer)
    );
    let bytes = ControlSender::default()
        .encode(
            &sites.lab.nodes[sender].identity,
            sites.lab.nodes[sender].trust.network,
            recipient,
            &good,
            WALL + now / 1000,
        )
        .unwrap();
    sites.gateways[sender - 1]
        .send_to(&bytes, sites.internal[victim - 1])
        .unwrap();
    now += 25;
    sites.pump(now, now);
    assert!(
        sites.lab.nodes[victim]
            .punch_status(now)
            .iter()
            .all(|s| s.peer != peer)
    );
    assert!(
        !sites.lab.nodes[victim]
            .session_engine
            .hop_preferred
            .contains_key(&peer)
    );
}

#[test]
fn closed_native_permission_cancels_punches_without_new_io_or_sequences() {
    let mut sites = Sites::new();
    let started = std::time::Instant::now();
    sites.pump(0, 7500);
    let peer = sites.lab.nodes[2].id();
    let public = sites.lab.nodes[2].identity.public();
    let mut now = 7500;
    // Wait with the ordinary node; the native permit is installed only below.
    loop {
        let node = &sites.lab.nodes[1];
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        let status = node.punch_status(now);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "waiting for a punch round at {now}ms after {:?}; rounds={:?}; relay={:?}; attempted={:?}",
            started.elapsed(),
            status.iter().map(|round| round.peer).collect::<Vec<_>>(),
            node.punch_relay(peer, now),
            state.directory.attempted(&peer),
        );
        if status.iter().any(|round| round.peer == peer) {
            break;
        }
        now += 25;
        sites.pump(now, now);
    }
    let node = &mut sites.lab.nodes[1];
    assert!(node.native_io.native.is_none());
    assert!(!node.punch_status(now).is_empty());
    crate::permit::tests::with_synthetic_native(node, &[public], |node| {
        let before = (
            node.stats.udp_sent_frames,
            node.stats.tcp_sent_frames,
            node.signer.remaining(),
        );
        node.native_io.native.as_ref().unwrap().close();
        node.sync_punches(now);
        assert!(node.punch_status(now).is_empty());
        assert_eq!(
            (
                node.stats.udp_sent_frames,
                node.stats.tcp_sent_frames,
                node.signer.remaining()
            ),
            before
        );
    });
}

#[test]
fn replacing_the_socket_cancels_active_transactions_even_at_the_same_local_tuple() {
    let mut sites = Sites::new();
    sites.pump(0, 7500);
    let now = pump_until(
        &mut sites,
        7500,
        "socket replacement active transaction",
        |sites, now| !sites.lab.nodes[1].punch_status(now).is_empty(),
    );
    let node = &mut sites.lab.nodes[1];
    let before = node.punch_status(now);
    assert!(!before.is_empty());
    let old_punch_generation = node
        .enrollment
        .as_ref()
        .unwrap()
        .autonomy
        .punch
        .generation();
    let detached = node.transports.sockets.pop().unwrap();
    assert!(
        node.punch_status(now)
            .iter()
            .all(|s| s.candidates.is_empty())
    );
    node.transports.sockets.push(detached);
    let local = node.transports.sockets[0].local_addr().unwrap();
    let old_generation = node.transports.sockets[0].generation();
    let placeholder = UdpSocket::bind("127.0.0.1:0").unwrap();
    drop(std::mem::replace(
        &mut node.transports.sockets[0],
        Io::new(placeholder),
    ));
    let socket = UdpSocket::bind(local).unwrap();
    socket.set_nonblocking(true).unwrap();
    node.transports.sockets[0] = Io::new(socket);
    assert_ne!(node.transports.sockets[0].generation(), old_generation);
    node.sync_punches(now);
    assert!(node.punch_status(now).is_empty());
    assert!(
        node.enrollment
            .as_ref()
            .unwrap()
            .autonomy
            .punch
            .generation()
            > old_punch_generation,
        "a socket replacement is an explicit invalidating restart"
    );
    assert_eq!(node.autonomy_resources().unwrap().punch_peers, 0);
    assert!(node.bootstrap_observations(now).is_empty());
}

#[test]
fn home_restart_reestablishes_relay_then_direct_without_old_punch_transactions() {
    let mut sites = Sites::new();
    sites.pump(0, 6500);
    sites.demand(6500, 1);
    sites.pump(6500, 7500);
    let now = pump_until(
        &mut sites,
        7500,
        "both rounds before home restart",
        |sites, now| {
            sites.lab.nodes[1..]
                .iter()
                .all(|node| !node.punch_status(now).is_empty())
        },
    );
    let shift = now - 7500;
    let old: Vec<_> = sites.lab.nodes[1..]
        .iter()
        .map(|n| n.punch_status(now))
        .collect();
    assert!(old.iter().all(|rows| !rows.is_empty()));
    let mut home = sites.lab.nodes.remove(0);
    let mut address = home.addresses().unwrap()[0];
    address.set_ip("127.0.0.1".parse().unwrap());
    let ticket = home.enrollment.as_ref().unwrap().own.clone();
    let management = home.enrollment.as_ref().unwrap().management_config.clone();
    let identity = std::mem::replace(
        &mut home.identity,
        bee_core::identity::Identity::generate().unwrap(),
    );
    let limits = home.limits.clone();
    drop(home);
    let mut home = crate::Node::bind_member(
        identity,
        crate::enrollment::Config {
            ticket,
            authorities: vec![sites.lab.root.public()],
            sequence_file: sites.lab.dir.join("0"),
            management,
        },
        &[address],
        limits,
        WALL + now / 1000,
        now,
    )
    .unwrap();
    // Keep the public bootstrap translators; replace the private home backend.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    home.transports.sockets[0] = Io::new(socket);
    let home_id = home.id();
    assert!(home.punch_status(now).is_empty());
    sites.lab.nodes.insert(0, home);
    sites.pump(now, 40_000 + shift);
    assert_eq!(sites.business(1, 2, 40_000 + shift).next_hop, home_id);
    assert_eq!(sites.business(2, 1, 40_500 + shift).next_hop, home_id);
    sites.direct = true;
    sites.pump(41_000 + shift, 80_000 + shift);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(
        sites.business(1, 2, 80_000 + shift).next_hop,
        sites.lab.nodes[2].id()
    );
    assert_eq!(
        sites.business(2, 1, 80_500 + shift).next_hop,
        sites.lab.nodes[1].id()
    );
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    for (index, previous) in old.iter().enumerate() {
        assert!(
            sites.lab.nodes[index + 1]
                .punch_status(81_000 + shift)
                .iter()
                .all(|current| previous
                    .iter()
                    .all(|old| old.transaction != current.transaction))
        );
    }
}

#[test]
fn bootstrap_only_members_punch_and_upgrade_from_relay_without_manual_paths() {
    let mut sites = Sites::new();
    let home = sites.lab.nodes[0].id();
    let a = sites.lab.nodes[1].id();
    let b = sites.lab.nodes[2].id();
    sites.pump(0, 6500);
    let now = pump_until(
        &mut sites,
        6500,
        "both reflected gateway observations",
        |sites, now| {
            sites
                .gateways
                .iter()
                .zip(&sites.lab.nodes[1..])
                .all(|(gateway, node)| {
                    let external = gateway.local_addr().unwrap();
                    node.bootstrap_observations(now)
                        .iter()
                        .any(|fact| fact.external_addr == external)
                })
        },
    );
    let shift = now - 6500;
    for index in 0..2 {
        let external = sites.gateways[index].local_addr().unwrap();
        assert!(
            sites.lab.nodes[index + 1]
                .bootstrap_observations(now)
                .iter()
                .any(|fact| fact.external_addr == external)
        );
    }
    // Only ordinary business traffic requests connectivity; no explicit connection API.
    sites.demand(now, 1);
    sites.pump(now, 12_000 + shift);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 12_000 + shift).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);
    assert_eq!(sites.business(2, 1, 12_500 + shift).next_hop, home);
    assert!(sites.rejected > 0);

    sites.direct = true;
    // Three first-round attempts were lost. Recovery must wait for the local 24s round
    // plus 2s backoff; a fresh signed announcement is not extra attempt credit.
    sites.pump(13_000 + shift, 40_000 + shift);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    let forward = sites.business(1, 2, 40_000 + shift);
    let reverse = sites.business(2, 1, 40_500 + shift);
    assert_eq!(forward.next_hop, b);
    assert_eq!(reverse.next_hop, a);
    assert_eq!(forward.remote_addr, sites.gateways[1].local_addr().unwrap());
    assert_eq!(reverse.remote_addr, sites.gateways[0].local_addr().unwrap());
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    assert!(sites.outbound_until[0][1] > 0 && sites.outbound_until[1][0] > 0);
    assert_eq!(sites.dropped, 2);
    assert_eq!(sites.lab.nodes[0].session_count(), 0);
    assert!(
        sites
            .lab
            .nodes
            .iter()
            .all(|node| node.resources().paths <= 8)
    );

    sites.direct = false;
    sites.outbound_until = [[0; 2]; 2];
    sites.pump(41_000 + shift, 56_000 + shift);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 56_000 + shift).next_hop, home);
    assert_eq!(sites.business(2, 1, 56_500 + shift).next_hop, home);
    assert!(sites.lab.nodes[0].stats.wire_sent_data > before);

    sites.direct = true;
    sites.outbound_until = [[0; 2]; 2];
    sites.pump(57_000 + shift, 80_000 + shift);
    let before = sites.lab.nodes[0].stats.wire_sent_data;
    assert_eq!(sites.business(1, 2, 80_000 + shift).next_hop, b);
    assert_eq!(sites.business(2, 1, 80_500 + shift).next_hop, a);
    assert_eq!(sites.lab.nodes[0].stats.wire_sent_data, before);
    assert!(sites.outbound_until[0][1] > 0 && sites.outbound_until[1][0] > 0);
}

#[test]
fn all_leaves_learn_reflected_peers_within_the_discovery_window_at_native_gossip_rate() {
    // Pin BTree iteration order without fixing or exporting private identities.
    let mut identities = std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
    identities.sort_unstable_by_key(|id| bee_core::identity::node_id(&id.public()));
    let [workstation, home, campus, work] = identities;
    let lab = Lab::with_identities_and_bindings(
        [home, work, campus, workstation],
        false,
        crate::Limits::default(),
        |_| vec!["127.0.0.1:0".parse().unwrap()],
    );
    // Round the wireless field startup offsets to 25 ms fixture ticks.
    let mut sites = Sites::<3>::with_lab(lab, [11_400, 12_600, 16_225]);
    // The field permit grants 32 control objects/s; background gossip gets 2/s.
    for node in &mut sites.lab.nodes {
        node.enrollment.as_mut().unwrap().autonomy.output = super::Bucket::new(2, 2);
    }
    let discovery_start = 20_525;
    let targets: Vec<_> = sites.lab.nodes[1..]
        .iter()
        .zip(&sites.gateways)
        .map(|(node, gateway)| (node.id(), gateway.local_addr().unwrap()))
        .collect();
    let deadline = discovery_start + 20_000;
    sites.pump(0, deadline);
    let home = &sites.lab.nodes[0].enrollment.as_ref().unwrap().autonomy;
    for (receiver, (node, &(_, external))) in sites.lab.nodes[1..].iter().zip(&targets).enumerate()
    {
        assert!(
            node.bootstrap_observations(deadline)
                .iter()
                .any(|fact| fact.external_addr == external),
            "leaf {receiver} did not obtain its bootstrap reflection; rejects {:?}",
            node.stats.drop_reasons
        );
        let state = &node.enrollment.as_ref().unwrap().autonomy;
        for (sender, &(peer, external)) in targets.iter().enumerate() {
            if receiver == sender {
                continue;
            }
            let known = state.directory.current(&peer, deadline);
            assert!(
                known.as_ref().is_some_and(|(_, hints)| {
                    hints.iter().any(|hint| hint.address == external)
                }),
                "leaf {receiver} did not learn leaf {sender}'s reflected tuple; candidate {known:?}; home candidate {:?}",
                home.directory.current(&peer, deadline),
            );
        }
    }
}

#[test]
fn staggered_bootstrap_leaves_confirm_bilateral_links_at_native_gossip_rate() {
    let mut identities = std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
    identities.sort_unstable_by_key(|id| bee_core::identity::node_id(&id.public()));
    let [campus, work, home, workstation] = identities;
    let lab = Lab::with_identities_and_bindings(
        [home, work, campus, workstation],
        false,
        crate::Limits::default(),
        |_| vec!["127.0.0.1:0".parse().unwrap()],
    );
    // Match wireless 07's approximate startup offsets; leave direct leaf traffic blocked.
    let mut sites = Sites::<3>::with_lab(lab, [18_825, 12_400, 18_200]);
    for node in &mut sites.lab.nodes {
        node.enrollment.as_mut().unwrap().autonomy.output = super::Bucket::new(2, 2);
    }
    let deadline = 23_425 + 20_000;
    let wall = WALL + deadline / 1000;
    sites.pump(0, deadline);
    let home = &sites.lab.nodes[0];
    for leaf in &sites.lab.nodes[1..] {
        let [a, b] = [home.id(), leaf.id()];
        let edge = (a.min(b), a.max(b));
        for (observer, peer) in [(home, leaf), (leaf, home)] {
            let own_epoch = observer.neighbor_epoch(peer.id()).expect("bootstrap Hop");
            let proof = observer.session_engine.hop_keys[&(peer.id(), own_epoch)].hash;
            let topology = &observer.enrollment.as_ref().unwrap().autonomy.topology;
            let graph = observer.mesh_topology(wall, deadline).unwrap();
            assert!(graph.nodes.contains_key(&peer.id()), "missing peer Node");
            let records = topology.records(wall, deadline);
            for (origin, target) in [(a, b), (b, a)] {
                let published = records.iter().find_map(|record| match &record.body {
                    Body::Link {
                        neighbor,
                        proof,
                        up: true,
                        ..
                    } if record.id() == origin && *neighbor == target => Some(*proof),
                    _ => None,
                });
                assert_eq!(
                    published,
                    Some(proof),
                    "member {origin:?} -> {target:?} on observer {:?}",
                    observer.id()
                );
            }
            assert!(graph.links.iter().any(|link| (link.a, link.b) == edge));
        }
    }
}

#[test]
fn late_bootstrap_leaf_has_bilateral_direct_paths_within_twenty_seconds() {
    let mut identities = std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
    identities.sort_unstable_by_key(|id| bee_core::identity::node_id(&id.public()));
    let [home, work, campus, workstation] = identities;
    let lab = Lab::with_identities_and_bindings(
        [home, work, campus, workstation],
        true,
        crate::Limits::default(),
        |_| vec!["127.0.0.1:0".parse().unwrap()],
    );
    // Round the first observed outgoing control times of round 14 to fixture ticks.
    let mut sites = Sites::<3>::with_lab(lab, [33_650, 35_400, 27_700]);
    for node in &mut sites.lab.nodes {
        node.enrollment.as_mut().unwrap().autonomy.output = super::Bucket::new(2, 2);
    }
    let discovery_start = 34_200;
    let deadline = discovery_start + 20_000;
    let ids: Vec<_> = sites.lab.nodes.iter().map(|node| node.id()).collect();
    let started = std::time::Instant::now();
    let wall_deadline = started + std::time::Duration::from_secs(30);
    let diagnostics = |sites: &Sites<3>, now| {
        format!(
            "simulated={now}ms elapsed={:?}; gateway_received={:?}, gateway_sent={:?}, \
             outbound_until={:?}, rejected={}, dropped={}; nodes={:?}",
            started.elapsed(),
            sites.gateway_received,
            sites.gateway_sent,
            sites.outbound_until,
            sites.rejected,
            sites.dropped,
            sites
                .lab
                .nodes
                .iter()
                .map(|node| (
                    node.id(),
                    node.mesh_path_views(now),
                    ids.iter()
                        .map(|&peer| (
                            peer,
                            node.neighbor_epoch(peer),
                            node.diagnostic_punch_round(peer),
                            node.diagnostic_punch_sent(peer),
                        ))
                        .collect::<Vec<_>>(),
                    node.session_engine
                        .handshakes
                        .values()
                        .map(|handshake| handshake.peer)
                        .collect::<Vec<_>>(),
                    node.punch_status(now),
                    &node.stats,
                    node.transports
                        .sockets
                        .iter()
                        .map(|socket| socket.peek_from(&mut [0; 1]))
                        .collect::<Vec<_>>(),
                    node.local_node_gossip_pending().collect::<Vec<_>>(),
                ))
                .collect::<Vec<_>>()
        )
    };
    for now in (0..=deadline).step_by(25) {
        sites.pump(now, now);
        assert!(
            std::time::Instant::now() < wall_deadline,
            "fixture wall-clock deadline exceeded: {}",
            diagnostics(&sites, now)
        );
        // Mirror the native runtime's member intents without setting a route or READY.
        for (index, node) in sites.lab.nodes.iter_mut().enumerate() {
            if index != 0 && now < sites.starts_at[index - 1] {
                continue;
            }
            for &peer in &ids {
                if node
                    .trust
                    .members
                    .get(&peer)
                    .is_some_and(|member| member.data)
                    && peer != node.id()
                    && !node.mesh_target_registered(peer)
                {
                    node.connect_mesh(peer).unwrap();
                }
            }
        }
    }

    let home = &sites.lab.nodes[0];
    let campus = &sites.lab.nodes[2];
    assert!(
        home.neighbor_epoch(campus.id()).is_some(),
        "missing Home -> campus epoch: {}",
        diagnostics(&sites, deadline)
    );
    assert_eq!(
        home.neighbor_epoch(campus.id()),
        campus.neighbor_epoch(home.id()),
        "mismatched neighbor epochs: {}",
        diagnostics(&sites, deadline)
    );
    let home_paths = home.mesh_path_views(deadline);
    let campus_paths = campus.mesh_path_views(deadline);
    assert!(
        home_paths.iter().any(|forward| {
            forward.peer == campus.id()
                && forward.next_hop == campus.id()
                && campus_paths.iter().any(|reverse| {
                    reverse.peer == home.id()
                        && reverse.next_hop == home.id()
                        && forward.epoch == reverse.epoch
                })
        }),
        "no same-epoch bilateral direct path by {deadline}: {}",
        diagnostics(&sites, deadline)
    );
}

#[test]
fn signed_final_request_aligns_only_the_already_charged_repeat_probes() {
    use bee_core::{control::Payload, topology::Record};
    use bee_wire::{control::PUNCH_FINAL_REQUEST, envelope::SignedFrame};

    for drop_final_request in [false, true] {
        let open_at = [6000, 6800];
        let mut ids: [_; 3] =
            std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
        ids.sort_unstable_by_key(|identity| bee_core::identity::node_id(&identity.public()));
        let lab = Lab::with_identities_and_bindings(ids, true, crate::Limits::default(), |_| {
            vec!["127.0.0.1:0".parse().unwrap()]
        });
        let mut sites = Sites::<2>::with_lab(lab, [0, 250]);
        sites.direct = true;
        sites.drop_first = [[false; 2]; 2];
        sites.outbound_window_ms = 300;
        let mut home = sites.lab.nodes[0].addresses().unwrap()[0];
        home.set_ip(Ipv4Addr::LOCALHOST.into());
        let internal = sites.internal;
        let peers = [sites.lab.nodes[1].id(), sites.lab.nodes[2].id()];
        let external = sites
            .gateways
            .each_ref()
            .map(|sock| sock.local_addr().unwrap());
        let mut held = [None, None];
        let mut probes = [Vec::new(), Vec::new()];
        let mut requests = [Vec::new(), Vec::new()];
        let mut first_both_ready = [None, None];
        let mut first_hint = [None, None];
        let mut first_offer = [None, None];
        let mut first_relay = [None, None];
        let mut last_attempt = [None, None];
        let mut attempt_history = [Vec::new(), Vec::new()];
        sites.lab.nodes[1].connect_mesh(peers[1]).unwrap();
        sites.lab.nodes[2].connect_mesh(peers[0]).unwrap();
        let started = std::time::Instant::now();
        let wall_deadline = started + std::time::Duration::from_secs(30);
        macro_rules! diagnostics {
            ($now:expr) => {
                format!(
                    "drop_final_request={drop_final_request}; simulated={}ms elapsed={:?}; \
                     gateway_received={:?}, gateway_sent={:?}, outbound_until={:?}, \
                     rejected={}, dropped={}; held={:?}, requests={requests:?}, \
                     probes={probes:?}, first_both_ready={first_both_ready:?}, \
                     first_hint={first_hint:?}, first_offer={first_offer:?}, \
                     first_relay={first_relay:?}, attempt_history={attempt_history:?}; nodes={:?}",
                    $now,
                    started.elapsed(),
                    sites.gateway_received,
                    sites.gateway_sent,
                    sites.outbound_until,
                    sites.rejected,
                    sites.dropped,
                    held.each_ref().map(|packet| packet.as_ref().map(Vec::len)),
                    sites.lab.nodes.iter().map(|node| (
                        node.id(),
                        node.mesh_path_views($now),
                        peers.map(|peer| (
                            peer,
                            node.neighbor_epoch(peer),
                            node.diagnostic_punch_round(peer),
                            node.diagnostic_punch_sent(peer),
                        )),
                        node.session_engine.handshakes.values()
                            .map(|handshake| handshake.peer).collect::<Vec<_>>(),
                        node.punch_status($now),
                        &node.stats,
                        node.transports.sockets.iter()
                            .map(|socket| socket.peek_from(&mut [0; 1])).collect::<Vec<_>>(),
                    )).collect::<Vec<_>>()
                )
            };
        }
        for now in (0..=20_000).step_by(25) {
            for idx in 0..2 {
                if open_at[idx] == now {
                    let bytes: Vec<u8> = held[idx].take().expect("hold real signed Node from Home");
                    sites.gateways[idx].send_to(&bytes, internal[idx]).unwrap();
                }
            }
            loop {
                let progress = sites.translate_with(now, |gateway, source, raw| {
                    let Ok(frame) = SignedFrame::decode(raw, 2048) else {
                        return true;
                    };
                    let Ok(payload) = Payload::decode(frame.header.message_type, frame.payload)
                    else {
                        return true;
                    };
                    if let Payload::Autonomy { record } = &payload
                        && source == home
                        && now < open_at[gateway]
                        && let Ok(record) = Record::decode(record)
                        && record.id() == peers[1 - gateway]
                        && matches!(&record.body, Body::Node { endpoints, .. }
                            if endpoints.iter().any(|hint| hint.address == external[1-gateway]))
                    {
                        held[gateway] = Some(raw.to_vec());
                        return false;
                    }
                    if let Payload::Punch { phase, .. } = payload {
                        if matches!(phase, 0 | PUNCH_FINAL_REQUEST) && source == internal[gateway] {
                            requests[gateway].push((now, phase));
                        }
                        if phase == PUNCH_FINAL_REQUEST && source == home && drop_final_request {
                            return false;
                        }
                        if phase == 2 && source == internal[1 - gateway] {
                            probes[1 - gateway].push(now);
                        }
                    }
                    true
                });
                let mut worked = false;
                for (idx, node) in sites.lab.nodes.iter_mut().enumerate() {
                    if idx != 0 && now < sites.starts_at[idx - 1] {
                        continue;
                    }
                    let pending = node.transports.sockets.iter().any(|socket| {
                        match socket.peek_from(&mut [0; 1]) {
                            Ok(_) => true,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
                            Err(error) => panic!("fixture peek: {error}"),
                        }
                    });
                    let sent = (node.stats.udp_sent_frames, node.stats.stun_requests);
                    node.poll(WALL + now / 1000, now).unwrap();
                    worked |=
                        pending || (node.stats.udp_sent_frames, node.stats.stun_requests) != sent;
                    if idx != 0 {
                        let peer = peers[2 - idx];
                        let state = &node.enrollment.as_ref().unwrap().autonomy;
                        let hints = state.directory.current(&peer, now);
                        let publication = node.current_local_publication(now);
                        let relay = node.punch_relay(peer, now).is_some();
                        if hints.is_some_and(|(_, hints)| !hints.is_empty()) {
                            first_hint[idx - 1].get_or_insert(now);
                        }
                        if first_offer[idx - 1].is_none()
                            && publication.is_some()
                            && !node.bootstrap_observations(now).is_empty()
                        {
                            first_offer[idx - 1] = Some(now);
                        }
                        if relay {
                            first_relay[idx - 1].get_or_insert(now);
                        }
                        if let Some(attempted) = state.directory.attempted(&peer)
                            && attempted.last_attempt != last_attempt[idx - 1]
                        {
                            last_attempt[idx - 1] = attempted.last_attempt;
                            attempt_history[idx - 1].push((
                                now,
                                attempted,
                                publication,
                                relay,
                                hints.map(|(_, hints)| {
                                    hints.iter().map(|hint| hint.address).collect::<Vec<_>>()
                                }),
                            ));
                        }
                        if node.diagnostic_punch_ready(peer) {
                            first_both_ready[idx - 1].get_or_insert(now);
                        }
                    }
                }
                assert!(
                    std::time::Instant::now() < wall_deadline,
                    "fixture wall-clock deadline exceeded: {}",
                    diagnostics!(now)
                );
                if !progress && !worked {
                    break;
                }
            }
        }
        let a = sites.lab.nodes[1].mesh_path_views(20_000);
        let b = sites.lab.nodes[2].mesh_path_views(20_000);
        let direct = a.iter().any(|x| {
            x.peer == peers[1]
                && x.next_hop == peers[1]
                && b.iter()
                    .any(|y| y.peer == peers[0] && y.next_hop == peers[0] && x.epoch == y.epoch)
        });
        assert!(
            first_both_ready.into_iter().flatten().count() == 2,
            "{}",
            diagnostics!(20_000)
        );
        for (direct_probes, control) in probes.iter().zip(&requests) {
            assert_eq!(direct_probes.len(), 3, "{}", diagnostics!(20_000));
            assert_eq!(control.len(), 3, "{}", diagnostics!(20_000));
            assert_eq!(
                control[2].1,
                PUNCH_FINAL_REQUEST,
                "{}",
                diagnostics!(20_000)
            );
        }
        assert_eq!(direct, !drop_final_request, "{}", diagnostics!(20_000));
        if drop_final_request {
            for (direct_probes, control) in probes.iter().zip(&requests) {
                assert_eq!(
                    direct_probes[2] - control[2].0,
                    2000,
                    "{}",
                    diagnostics!(20_000)
                );
            }
        } else {
            assert!(
                probes[0][2].abs_diff(probes[1][2]) <= 25,
                "{}",
                diagnostics!(20_000)
            );
        }
    }
}

#[test]
fn staggered_four_members_complete_direct_echoes_within_the_native_gossip_budget() {
    // Replay round 22's startup order and phase offsets, not its unknown underlay filtering.
    let mut identities = std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
    identities.sort_unstable_by_key(|id| bee_core::identity::node_id(&id.public()));
    let [home, workstation, work, campus] = identities;
    let lab = Lab::with_identities_and_bindings(
        [home, work, campus, workstation],
        true,
        crate::Limits::default(),
        |_| vec!["127.0.0.1:0".parse().unwrap()],
    );
    let mut sites = Sites::<3>::with_lab(lab, [9_925, 12_525, 4_900]);
    let deadline = 10_950 + 20_000;
    sites.direct = true;
    sites.outbound_window_ms = 30_000;
    sites.outbound_until = [[deadline + 1; 3]; 3];
    sites.drop_first = [[false; 3]; 3];
    for node in &mut sites.lab.nodes {
        node.enrollment.as_mut().unwrap().autonomy.output = super::Bucket::new(2, 2);
    }
    let ids: Vec<_> = sites.lab.nodes.iter().map(|node| node.id()).collect();
    let started = std::time::Instant::now();
    // Bound the test's wall time, not the simulated discovery interval.
    let wall_deadline = started + std::time::Duration::from_secs(30);
    for now in (0..=deadline).step_by(25) {
        sites.pump(now, now);
        assert!(
            std::time::Instant::now() < wall_deadline,
            "fixture wall-clock deadline exceeded: {}",
            four_member_diagnostics(&sites, now, started, "discovery", None)
        );
        for (index, node) in sites.lab.nodes.iter_mut().enumerate() {
            if index != 0 && now < sites.starts_at[index - 1] {
                continue;
            }
            for &peer in &ids {
                if peer != node.id()
                    && node
                        .trust
                        .members
                        .get(&peer)
                        .is_some_and(|member| member.data)
                    && !node.mesh_target_registered(peer)
                {
                    node.connect_mesh(peer).unwrap();
                }
            }
        }
    }
    let views: Vec<_> = sites
        .lab
        .nodes
        .iter()
        .map(|node| node.mesh_path_views(deadline))
        .collect();
    for a in 0..4 {
        for b in a + 1..4 {
            assert!(
                views[a].iter().any(|x| x.peer == ids[b]
                    && x.next_hop == ids[b]
                    && views[b]
                        .iter()
                        .any(|y| y.peer == ids[a] && y.next_hop == ids[a] && x.epoch == y.epoch)),
                "{a} and {b} must have bilateral same-epoch direct paths in twenty seconds: {}",
                four_member_diagnostics(&sites, deadline, started, "discovery", None)
            );
        }
    }
    assert_eq!(
        sites.rejected,
        0,
        "{}",
        four_member_diagnostics(&sites, deadline, started, "discovery", None)
    );
    check_local_exact_echoes(&mut sites, deadline);
}

fn four_member_diagnostics(
    sites: &Sites<3>,
    now: u64,
    started: std::time::Instant,
    phase: &str,
    wave_round: Option<(usize, usize)>,
) -> String {
    let ids: Vec<_> = sites.lab.nodes.iter().map(|node| node.id()).collect();
    format!(
        "phase={phase}, wave_round={wave_round:?}, simulated={now}ms, elapsed={:?}; \
         starts_at={:?}, gateway_received={:?}, gateway_sent={:?}, outbound_until={:?}, \
         outbound_window_ms={}, rejected={}, dropped={}; nodes={:?}",
        started.elapsed(),
        sites.starts_at,
        sites.gateway_received,
        sites.gateway_sent,
        sites.outbound_until,
        sites.outbound_window_ms,
        sites.rejected,
        sites.dropped,
        sites
            .lab
            .nodes
            .iter()
            .map(|node| (
                node.id(),
                node.mesh_path_views(now),
                ids.iter()
                    .map(|&peer| (
                        peer,
                        node.neighbor_epoch(peer),
                        node.diagnostic_punch_round(peer),
                        node.diagnostic_punch_sent(peer),
                    ))
                    .collect::<Vec<_>>(),
                node.session_engine
                    .handshakes
                    .values()
                    .map(|handshake| handshake.peer)
                    .collect::<Vec<_>>(),
                node.punch_status(now),
                &node.stats,
                node.transports
                    .sockets
                    .iter()
                    .map(|socket| socket.peek_from(&mut [0; 1]))
                    .collect::<Vec<_>>(),
            ))
            .collect::<Vec<_>>()
    )
}

fn check_local_exact_echoes(sites: &mut Sites<3>, deadline: u64) {
    // Same four directed waves as the real executor. The 512-byte body is checked
    // both when received and when returned; no new paths are injected for the echoes.
    let waves = [
        [(1, 2), (2, 3), (3, 1)],
        [(0, 1), (1, 3), (3, 0)],
        [(0, 2), (2, 1), (1, 0)],
        [(0, 3), (3, 2), (2, 0)],
    ];
    let started = std::time::Instant::now();
    // Bound the test's wall time, not the simulated echo interval.
    let wall_deadline = started + std::time::Duration::from_secs(30);
    let send = |sites: &mut Sites<3>,
                from: usize,
                to: usize,
                packet: &[u8],
                now: u64,
                wave_round| {
        let peer = sites.lab.nodes[to].id();
        let selected = sites.lab.nodes[from]
            .send_mesh(peer, FLOW, packet, 8, now)
            .unwrap_or_else(|error| {
                panic!(
                    "send {from}->{to}: {error:?}; {}",
                    four_member_diagnostics(sites, now, started, "echo", Some(wave_round))
                )
            });
        let view = sites.lab.nodes[from]
            .mesh_path_views(now)
            .into_iter()
            .find(|view| view.path == selected.path)
            .unwrap_or_else(|| {
                panic!(
                    "missing selected path {from}->{to}: {}",
                    four_member_diagnostics(sites, now, started, "echo", Some(wave_round))
                )
            });
        if (view.peer, view.next_hop, view.kind)
            != (peer, peer, bee_core::transport::TransportKind::Udp4)
        {
            let source = &sites.lab.nodes[from];
            let wall = WALL + now / 1000;
            let state = source.enrollment.as_ref().unwrap();
            let records: Vec<_> = state
                .autonomy
                .topology
                .records(wall, now)
                .into_iter()
                .filter_map(|record| {
                    if let Body::Link {
                        neighbor,
                        transport,
                        cost,
                        up,
                        ..
                    } = &record.body
                    {
                        Some((
                            record.id(),
                            *neighbor,
                            *transport,
                            record.sequence,
                            *cost,
                            *up,
                        ))
                    } else {
                        None
                    }
                })
                .collect();
            let installed: Vec<_> = sites
                .lab
                .nodes
                .iter()
                .map(|node| {
                    let labels: Vec<_> = node
                        .path_runtime
                        .paths
                        .labels
                        .bindings()
                        .filter(|(_, binding)| binding.path == selected.path)
                        .map(|(label, binding)| {
                            let action = match &binding.action {
                                bee_core::label::Action::Forward { next, .. } => ("forward", *next),
                                bee_core::label::Action::Deliver { peer, .. } => ("deliver", *peer),
                            };
                            (label, binding.generation, binding.ingress, action)
                        })
                        .collect();
                    (
                        node.id(),
                        node.path_runtime.paths.hops(selected.path),
                        labels,
                    )
                })
                .collect();
            eprintln!(
                "TRACE_ASSERT wall={wall} now={now} wave_round={wave_round:?} source_index={from} target_index={to} source={:?} target={peer:?} selected={selected:?} actual_hops={:?} installed_labels={installed:?} installed_egress=unknown_dynamic_selection observed_later_hops=unknown assertion_raw_graph={:?} assertion_projected_graph={:?} assertion_records={records:?}",
                source.id(),
                source.path_runtime.paths.hops(selected.path),
                state.autonomy.topology.snapshot(&state.members, wall, now),
                source.mesh_topology(wall, now)
            );
        }
        assert_eq!(
            (view.peer, view.next_hop, view.kind),
            (peer, peer, bee_core::transport::TransportKind::Udp4),
            "{}",
            four_member_diagnostics(sites, now, started, "echo", Some(wave_round))
        );
    };
    let mut exchanges = 0;
    let mut now = deadline;
    for (wave, legs) in waves.into_iter().enumerate() {
        for round in 0..4 {
            let frames = legs.map(|(from, to)| {
                Lab::ipv4(
                    from,
                    to,
                    &[(wave * 64 + round * 16 + from * 4 + to) as u8; 512],
                )
            });
            let before = sites
                .lab
                .nodes
                .iter()
                .map(|n| n.stats.wire_sent_data)
                .collect::<Vec<_>>();
            for ((from, to), frame) in legs.into_iter().zip(&frames) {
                send(sites, from, to, frame, now, (wave, round));
            }
            sites.pump(now, now + 25);
            assert!(
                std::time::Instant::now() < wall_deadline,
                "echo wall-clock deadline exceeded: {}",
                four_member_diagnostics(
                    sites,
                    now + 25,
                    started,
                    "echo requests",
                    Some((wave, round))
                )
            );
            for ((from, to), frame) in legs.into_iter().zip(&frames) {
                let sender = sites.lab.nodes[from].id();
                let packet = sites.lab.nodes[to].receive_ip().unwrap_or_else(|| {
                    panic!(
                        "missing direct request {from}->{to}: {}",
                        four_member_diagnostics(
                            sites,
                            now + 25,
                            started,
                            "echo requests",
                            Some((wave, round))
                        )
                    )
                });
                assert_eq!(
                    (packet.peer, packet.ingress, &packet.packet),
                    (sender, sender, frame),
                    "{}",
                    four_member_diagnostics(
                        sites,
                        now + 25,
                        started,
                        "echo requests",
                        Some((wave, round))
                    )
                );
                assert!(
                    sites.lab.nodes[to].receive_ip().is_none(),
                    "{}",
                    four_member_diagnostics(
                        sites,
                        now + 25,
                        started,
                        "echo requests",
                        Some((wave, round))
                    )
                );
                let reply = Lab::ipv4(to, from, &packet.packet[20..]);
                send(sites, to, from, &reply, now + 25, (wave, round));
            }
            sites.pump(now + 25, now + 50);
            assert!(
                std::time::Instant::now() < wall_deadline,
                "echo wall-clock deadline exceeded: {}",
                four_member_diagnostics(
                    sites,
                    now + 50,
                    started,
                    "echo replies",
                    Some((wave, round))
                )
            );
            for ((from, to), frame) in legs.into_iter().zip(&frames) {
                let responder = sites.lab.nodes[to].id();
                let packet = sites.lab.nodes[from].receive_ip().unwrap_or_else(|| {
                    panic!(
                        "missing direct echo {to}->{from}: {}",
                        four_member_diagnostics(
                            sites,
                            now + 50,
                            started,
                            "echo replies",
                            Some((wave, round))
                        )
                    )
                });
                assert_eq!(
                    (packet.peer, packet.ingress, &packet.packet),
                    (responder, responder, &Lab::ipv4(to, from, &frame[20..])),
                    "{}",
                    four_member_diagnostics(
                        sites,
                        now + 50,
                        started,
                        "echo replies",
                        Some((wave, round))
                    )
                );
                assert!(
                    sites.lab.nodes[from].receive_ip().is_none(),
                    "{}",
                    four_member_diagnostics(
                        sites,
                        now + 50,
                        started,
                        "echo replies",
                        Some((wave, round))
                    )
                );
                exchanges += 1;
            }
            for (index, node) in sites.lab.nodes.iter().enumerate() {
                let sends = if legs.iter().any(|&(from, _)| from == index) {
                    2
                } else {
                    0
                };
                assert_eq!(
                    node.stats.wire_sent_data - before[index],
                    sends,
                    "no transit DATA: {}",
                    four_member_diagnostics(
                        sites,
                        now + 50,
                        started,
                        "echo replies",
                        Some((wave, round))
                    )
                );
            }
            now += 75;
        }
    }
    assert_eq!(
        exchanges,
        48,
        "{}",
        four_member_diagnostics(sites, now, started, "echo complete", None)
    );
}

#[test]
fn four_members_exchange_concurrent_data_on_all_direct_pairs() {
    let mut identities = std::array::from_fn(|_| bee_core::identity::Identity::generate().unwrap());
    identities.sort_unstable_by_key(|id| bee_core::identity::node_id(&id.public()));
    let [home, second, first, third] = identities;
    let lab = Lab::with_identities_and_bindings(
        [home, first, second, third],
        true,
        crate::Limits::default(),
        |_| vec!["127.0.0.1:0".parse().unwrap()],
    );
    let mut sites = Sites::<3>::with_lab(lab, [0, 250, 500]);
    sites.direct = true;
    sites.pump(0, 6500);
    let now = pump_until(
        &mut sites,
        6500,
        "all four-member gateway observations",
        |sites, now| {
            sites
                .gateways
                .iter()
                .zip(&sites.lab.nodes[1..])
                .all(|(gateway, node)| {
                    let external = gateway.local_addr().unwrap();
                    node.bootstrap_observations(now)
                        .iter()
                        .any(|fact| fact.external_addr == external)
                })
        },
    );
    let shift = now - 6500;
    for (gateway, node) in sites.gateways.iter().zip(&sites.lab.nodes[1..]) {
        let external = gateway.local_addr().unwrap();
        assert!(
            node.bootstrap_observations(now)
                .iter()
                .any(|fact| fact.external_addr == external)
        );
    }
    sites.demand(now, 0);
    sites.pump(now, 40_000 + shift);

    let home = sites.lab.nodes[0].id();
    let members: Vec<_> = sites.lab.nodes.iter().map(|node| node.id()).collect();
    let endpoints = sites
        .gateways
        .each_ref()
        .map(|gateway| gateway.local_addr().unwrap());
    let before: Vec<_> = sites
        .lab
        .nodes
        .iter()
        .map(|node| node.stats.wire_sent_data)
        .collect();
    for round in 0..4 {
        let now = 40_000 + shift + u64::from(round) * 500;
        let mut expected: [_; 4] = std::array::from_fn(|_| Vec::new());
        // Send in all twelve directions before polling any node or translator.
        for (target, incoming) in expected.iter_mut().enumerate() {
            let peer = sites.lab.nodes[target].id();
            for source in (0..4).filter(|&source| source != target) {
                let packet = Lab::ipv4(
                    source,
                    target,
                    &[round * 16 + (source * 4 + target) as u8; 512],
                );
                let node = &mut sites.lab.nodes[source];
                let selected = node
                    .send_mesh(peer, FLOW, &packet, 8, now)
                    .unwrap_or_else(|error| panic!("round {round}, {source}->{target}: {error:?}"));
                let views = node.mesh_path_views(now);
                let view = views
                    .iter()
                    .find(|view| view.path == selected.path)
                    .unwrap();
                if view.next_hop != peer {
                    let graph = node.mesh_topology(WALL + now / 1000, now).unwrap();
                    let plans = bee_path::routing::Planner::new(graph.network)
                        .unwrap()
                        .plan(
                            &graph,
                            node.id(),
                            peer,
                            bee_path::routing::PlanConstraints::default(),
                        )
                        .unwrap();
                    panic!(
                        "round {round}, {source}->{target}, home {home:?}, members {members:?}, plans {plans:?}, paths {views:?}, punches {:?}, drops {:?}",
                        node.punch_status(now),
                        node.stats.drop_reasons
                    );
                }
                let expected_endpoint = if target == 0 {
                    // A leaf reaches Home through its own translator, not a third Mesh member.
                    endpoints[source - 1]
                } else {
                    endpoints[target - 1]
                };
                assert_eq!(view.remote_addr, expected_endpoint);
                incoming.push((node.id(), node.id(), packet));
            }
        }
        sites.pump(now, now + 500);
        for ((node, mut expected), before) in sites.lab.nodes.iter_mut().zip(expected).zip(&before)
        {
            let mut actual: Vec<_> =
                std::iter::from_fn(|| node.receive_ip().map(|r| (r.peer, r.ingress, r.packet)))
                    .collect();
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(actual, expected, "round {round}, recipient {:?}", node.id());
            assert_eq!(
                node.stats.wire_sent_data - before,
                (u64::from(round) + 1) * 3,
                "each member only sends its own data"
            );
        }
    }
    assert_eq!(sites.dropped, 6);
}
