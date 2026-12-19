//! 运行时的 Android 本体：建节点、推进线程、停机。
//!
//! 配置的形状与校验在 [`super::config`]；这里只关心节点怎么活。

use super::{config, view};
use crate::{Limits, Node};
use bee_core::RpcFailure;
use bee_core::management::GovernanceError;
use bee_core::{
    EpochId, Error, NetworkId, NodeId, PathId, Result, identity::Trust, membership::Members,
    policy::DirectPolicy,
};
use bee_local_config::journal::Journal;
use bee_platform as platform;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// 一次预留的控制序号数量；低于水位时重新预留。
const LEASE: u64 = 65_536;
/// 重新预留的触发水位。
const LOW_WATER: u64 = 16_384;
/// 一次 poll 批次的间隔；TUN 必须是非阻塞的。
const TICK: Duration = Duration::from_millis(10);

/// 运行中的节点。停机只清标志，线程自己退出；`JoinHandle` 在 [`stop`] 里回收。
struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    tun: Arc<Mutex<Option<Tun>>>,
    last_error: Arc<Mutex<Option<String>>>,
}

static RUNTIME: Mutex<Option<Running>> = Mutex::new(None);
/// 状态锁被毒化时取回内部值继续用：一个 panic 过的临界区不该让后续调用永远失败。
fn runtime() -> MutexGuard<'static, Option<Running>> {
    RUNTIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 启动一个无 TUN 的成员。已启动时是幂等的空操作。
pub(crate) fn start(config_path: &Path, protect: impl FnMut(i32) -> bool) -> Result<()> {
    let mut slot = runtime();
    if slot.is_some() {
        return Ok(());
    }
    let config = config::load(config_path)?;
    let (node, peers, journal) = build_node(&config, protect)?;
    let stop = Arc::new(AtomicBool::new(false));
    let tun = Arc::new(Mutex::new(None));
    let last_error = Arc::new(Mutex::new(None));
    let thread = {
        let stop = Arc::clone(&stop);
        let last_error = Arc::clone(&last_error);
        let tun = Arc::clone(&tun);
        std::thread::Builder::new()
            .name("bee-android".into())
            .spawn(move || run((node, peers, journal), stop, tun, last_error))?
    };
    *slot = Some(Running {
        stop,
        thread: Some(thread),
        tun,
        last_error,
    });
    Ok(())
}

/// 停止并等待线程退出。没有运行中的节点时同样成功。
pub(crate) fn stop() -> Result<()> {
    let running = runtime().take();
    let Some(mut running) = running else {
        return Ok(());
    };
    running.stop.store(true, Ordering::Release);
    if let Some(thread) = running.thread.take() {
        let _ = thread.join();
    }
    running
        .tun
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
    Ok(())
}

/// 最近一次运行时失败的可读原因。
pub(crate) fn last_error() -> Option<String> {
    runtime().as_ref().and_then(|running| {
        running
            .last_error
            .lock()
            .ok()
            .and_then(|value| value.clone())
    })
}

/// Validate the JNI integer before constructing an owned descriptor.
pub(crate) fn validate_tun_fd(fd: i32) -> Result<()> {
    if fd < 0 {
        return Err(bee_core::DecodeError::InvalidValue {
            field: "TUN descriptor",
            reason: "descriptor is negative",
        }
        .into());
    }
    // SAFETY: F_GETFD only inspects the descriptor and takes no pointer.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// 接管非阻塞的 VpnService TUN；替换旧设备时立即关闭旧描述符。
/// 失败时关闭传入的描述符，不改变已接管的设备。
pub(crate) fn set_tun(fd: OwnedFd) -> Result<()> {
    let slot = runtime();
    let running = slot.as_ref().ok_or(Error::Invalid("RUNTIME_NOT_RUNNING"))?;
    if running
        .thread
        .as_ref()
        .is_some_and(|thread| thread.is_finished())
    {
        return Err(Error::Invalid("RUNTIME_NOT_RUNNING"));
    }
    // Android TUN is a character device; datagram sockets are supported for host tests.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is owned and stat points to writable storage for one stat structure.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful fstat initialized the entire structure.
    let kind = unsafe { stat.assume_init() }.st_mode & libc::S_IFMT;
    if kind != libc::S_IFCHR && kind != libc::S_IFSOCK {
        return Err(bee_core::DecodeError::InvalidValue {
            field: "device descriptor",
            reason: "not a character device or socket",
        }
        .into());
    }
    let device = platform::Attached::adopt(platform::DeviceSpec {
        fd,
        name: "bee0".into(),
        vnet: false,
    })?;
    *running
        .tun
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some(Tun::new(device));
    Ok(())
}

/// 建节点，并返回需要周期性地重新发起 Hop 的邻居与必须活到线程结束的序号日志。
pub(super) fn build_node(
    config: &config::Config,
    protect: impl FnMut(i32) -> bool,
) -> Result<(Node, Vec<NodeId>, Journal)> {
    let identity = bee_local_config::identity::load(&config.identity_file)?;
    let own = config::read_ticket(&config.ticket_file)?;
    let roots = config
        .roots
        .iter()
        .map(|text| config::hex32(text))
        .collect::<Result<Vec<_>>>()?;
    let root = config::hex32(&config.management.root)?;
    if !roots.contains(&root) {
        return Err(Error::Rpc(RpcFailure::UnknownAuthority));
    }
    let network: NetworkId = own.claims.network;
    let mut members = Members::new(network, roots)?;
    let wall = unix_wall()?;
    // 本机票据必须先于任何 peer 进入信任表：`Node::bind_policy` 要求本机是被信任的成员。
    members.apply(own.clone(), wall, 0)?;
    if config.bootstraps.len() > config::MAX_NEIGHBORS {
        return Err(Error::Transport(bee_core::TransportError::NeighborLimited));
    }
    for bootstrap in &config.bootstraps {
        members.apply(config::read_ticket(&bootstrap.ticket_file)?, wall, 0)?;
    }
    if own.claims.subject != identity.public() {
        return Err(Error::Rpc(bee_core::RpcFailure::SelfTicketMismatch));
    }
    let trust: Trust = members.trust(wall, 0);

    let binds = config::addresses(&config.bind)?;
    let mut node = Node::bind_policy(
        identity,
        trust,
        &binds,
        true,
        Limits::default(),
        Arc::new(DirectPolicy::default()),
        None,
    )?;

    protect_sockets(&node, protect)?;

    // Unlike Linux enable_management, this read-only view does not require enrollment or
    // write management.state. It still feeds the ordinary AccessGate without bypassing ACL.
    let snapshot = config::protected(
        &config.management.snapshot_file,
        bee_core::management::MAX_SNAPSHOT,
    )?;
    node.access_gate.management_view = Some(view::from_snapshot(
        view::SnapshotContext {
            network,
            root,
            epoch: config.management.epoch,
            realm: config::realm(&config.management.realm)?,
        },
        node.id(),
        &snapshot,
        wall,
        0,
    )?);

    // The durable initialization marker is created before a journal may be created;
    // subsequent starts must open an existing journal even if initialize stays true.
    let mut journal =
        super::sequence::open(&config.state_dir, network, node.id(), config.initialize)?;
    node.signer = bee_core::control::ControlSender::with_sequence_range(journal.reserve(LEASE)?)?;

    let mut peers = Vec::new();
    for bootstrap in &config.bootstraps {
        let ticket = config::read_ticket(&bootstrap.ticket_file)?;
        let id = bee_core::identity::node_id(&ticket.claims.subject);
        node.add_peer(id, config::endpoints(&bootstrap.endpoints)?)?;
        peers.push(id);
    }
    for route in &config.routes {
        node.set_route(config::hex32(&route.node)?, config::hex32(&route.next)?)?;
    }
    Ok((node, peers, journal))
}

fn protect_sockets(node: &Node, mut protect: impl FnMut(i32) -> bool) -> Result<()> {
    for socket in &node.transports.sockets {
        if !protect(socket.as_raw_fd()) {
            return Err(Error::Invalid("ANDROID_PROTECT_FAILED"));
        }
    }
    Ok(())
}

fn unix_wall() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_secs())
}

/// 按需维护静态成员的会话与路径。每个目标的重试间隔与 Linux 控制器相同。
#[derive(Default)]
struct MemberPaths {
    targets: BTreeMap<NodeId, MemberTarget>,
}

struct MemberTarget {
    path: Option<(PathId, EpochId)>,
    next_attempt: u64,
    last_packet: u64,
}

impl MemberTarget {
    fn active_path(&self, node: &Node, peer: NodeId, now: u64) -> Option<PathId> {
        let (path, epoch) = self.path?;
        (node.session_epoch(peer) == Some(epoch) && node.is_active(path, now)).then_some(path)
    }
}

impl MemberPaths {
    /// 返回需要等待地址生效或路径就绪的目标。重试不能把包转投给新地址所有者。
    fn send(
        &mut self,
        node: &mut Node,
        packet: &[u8],
        now: u64,
        expected: Option<NodeId>,
    ) -> Result<Option<NodeId>> {
        if now < bee_core::ipam::OBSERVE_MS {
            let peer = observing_destination(node, packet, now)?;
            return Ok(Some(peer));
        }
        let peer = view::packet_destination(&node.access_gate, node.id(), packet, now)?;
        if expected.is_some_and(|original| original != peer) {
            return Err(Error::Rpc(RpcFailure::ManagementAddressDenied));
        }
        node.route_next(peer)?;
        if !self.targets.contains_key(&peer) && self.targets.len() >= 32 {
            return Err(Error::Transport(bee_core::TransportError::PathLimited));
        }
        let target = self.targets.entry(peer).or_insert(MemberTarget {
            path: None,
            next_attempt: 0,
            last_packet: now,
        });
        target.last_packet = now;
        let Some(path) = target.active_path(node, peer, now) else {
            return Ok(Some(peer));
        };
        node.send_packet(path, packet, 8, None, now)?;
        Ok(None)
    }

    fn tick(&mut self, node: &mut Node, wall: u64, now: u64) {
        self.targets.retain(|peer, target| {
            if now.saturating_sub(target.last_packet) >= 60_000
                || node
                    .access_gate
                    .check_management_access(node.id(), *peer, true, Some(now))
                    .is_err()
            {
                if let Some((path, _)) = target.path.take() {
                    let _ = node.release(path, wall, now);
                }
                return false;
            }
            if let Err(error) = Self::drive(node, *peer, target, wall, now) {
                node.record_drop(error);
            }
            true
        });
    }

    fn drive(
        node: &mut Node,
        peer: NodeId,
        target: &mut MemberTarget,
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let epoch = node.session_epoch(peer);
        let next = node.route_next(peer)?;
        let rekey = epoch.is_some_and(|epoch| {
            node.session_engine
                .sessions
                .get(&(peer, epoch))
                .is_some_and(|session| session.needs_rekey(now / 1000))
        });
        if epoch.is_none() || rekey {
            if now < target.next_attempt || node.neighbor_epoch(next).is_none() {
                return Ok(());
            }
            target.next_attempt = now.saturating_add(2_000);
            let expired: BTreeSet<_> = node
                .session_engine
                .handshakes
                .iter()
                .filter(|(_, h)| {
                    h.peer == peer
                        && h.mode == bee_core::session::Mode::EndToEnd
                        && h.initiator
                        && h.expected_epoch.is_none()
                        && now
                            >= h.expires
                                .saturating_sub(crate::HALF_OPEN_TTL_MS)
                                .saturating_add(2_000)
                })
                .map(|(id, _)| *id)
                .collect();
            node.discard_initial_handshakes(&expired);
            if !node
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == bee_core::session::Mode::EndToEnd)
            {
                node.begin_session(peer, wall, now)?;
            }
            return Ok(());
        }
        let epoch = epoch.expect("session checked");
        if let Some((path, installed_epoch)) = target.path {
            if epoch == installed_epoch
                && match node.path_runtime.paths.phase(path) {
                    Some(bee_path::Phase::Pending) => true,
                    Some(bee_path::Phase::Active) => node.is_active(path, now),
                    _ => false,
                }
            {
                return Ok(());
            }
            let _ = node.release(path, wall, now);
            target.path = None;
            target.next_attempt = 0;
        }
        if now < target.next_attempt || node.neighbor_epoch(next).is_none() {
            return Ok(());
        }
        target.next_attempt = now.saturating_add(2_000);
        let mut hops = vec![node.id(), next];
        if next != peer {
            hops.push(peer);
        }
        let path = node.install(hops, 60, wall, now)?;
        target.path = Some((path, epoch));
        Ok(())
    }
}

/// 启动时静态预留也要经过冲突观察期。临时归属只用于排队，不能建立路径或发送。
fn observing_destination(node: &Node, packet: &[u8], now: u64) -> Result<NodeId> {
    let ip = bee_core::packet::PacketView::parse(packet)?;
    let view = node
        .access_gate
        .management_view
        .as_ref()
        .ok_or(Error::Governance(GovernanceError::ViewUnavailable))?;
    let entries = view.addresses.entries();
    let owner = |address| {
        entries
            .iter()
            .find(|entry| {
                entry.address == address && entry.phase == bee_core::ipam::Phase::Tentative
            })
            .map(|entry| entry.node)
    };
    let peer = owner(ip.destination()).ok_or(Error::Rpc(RpcFailure::ManagementAddressDenied))?;
    if peer == node.id() || owner(ip.source()) != Some(node.id()) {
        return Err(Error::Rpc(RpcFailure::ManagementAddressDenied));
    }
    node.access_gate
        .check_management_access(node.id(), peer, true, Some(now))?;
    node.route_next(peer)?;
    Ok(peer)
}

const MAX_PENDING_PACKETS: usize = 32;
const MAX_PENDING_BYTES: usize = 32 * 1024;
const PATH_WAIT_MS: u64 = 5_000;

/// 队列随 TUN 一起替换，旧设备的包不能进入新一代隧道。
struct Tun {
    device: platform::Attached,
    pending: Vec<PendingPacket>,
}

struct PendingPacket {
    peer: NodeId,
    epoch: Option<EpochId>,
    expires: u64,
    packet: Box<[u8]>,
}

impl PendingPacket {
    fn try_send(&mut self, node: &mut Node, paths: &mut MemberPaths, now: u64) -> Result<bool> {
        if now >= self.expires {
            return Err(Error::Invalid("IP_DELIVERY_WITHOUT_PATH"));
        }
        // 冷启动时尚无会话。首次观察到会话后，过期或换钥都必须丢弃旧包。
        let epoch = node.session_epoch(self.peer);
        if self.epoch.is_some() && self.epoch != epoch {
            return Err(Error::Invalid("SESSION_EPOCH_CHANGED"));
        }
        self.epoch = epoch;
        if now < bee_core::ipam::OBSERVE_MS
            || paths
                .targets
                .get(&self.peer)
                .is_some_and(|target| target.active_path(node, self.peer, now).is_none())
        {
            return Ok(false);
        }
        Ok(paths
            .send(node, &self.packet, now, Some(self.peer))?
            .is_none())
    }
}

impl Tun {
    fn new(device: platform::Attached) -> Self {
        Self {
            device,
            pending: Vec::new(),
        }
    }

    fn flush_pending(&mut self, node: &mut Node, paths: &mut MemberPaths, now: u64) -> usize {
        let mut bytes = 0;
        self.pending
            .retain_mut(|pending| match pending.try_send(node, paths, now) {
                Ok(false) => {
                    bytes += pending.packet.len();
                    true
                }
                Ok(true) => false,
                Err(error) => {
                    node.record_drop(error);
                    false
                }
            });
        bytes
    }
}

fn transfer_tun(
    node: &mut Node,
    paths: &mut MemberPaths,
    tun: &mut Tun,
    buffer: &mut [u8],
    now: u64,
) -> Result<()> {
    let mut bytes = tun.flush_pending(node, paths, now);
    for _ in 0..16 {
        let Some(size) = tun.device.read_frame(buffer)? else {
            break;
        };
        match paths.send(node, &buffer[..size], now, None) {
            Ok(None) => {}
            Ok(Some(peer))
                if tun.pending.len() < MAX_PENDING_PACKETS && bytes + size <= MAX_PENDING_BYTES =>
            {
                tun.pending.push(PendingPacket {
                    peer,
                    epoch: node.session_epoch(peer),
                    expires: now.saturating_add(PATH_WAIT_MS),
                    packet: buffer[..size].into(),
                });
                bytes += size;
            }
            Ok(Some(_)) => {
                node.record_drop(Error::Transport(bee_core::TransportError::PathLimited))
            }
            Err(error) => node.record_drop(error),
        }
    }
    for _ in 0..32 {
        let Some(received) = node.receive_ip() else {
            break;
        };
        if let Err(error) = tun.device.write_frame(&received.packet) {
            node.record_drop(error);
        }
    }
    Ok(())
}

/// 线程主体。`journal` 只被持有：它的文件锁就是「这一份成员状态只有一个实例」的证明，
/// 序号的下一次预留也仍然来自它，因此不能提前关闭。
fn run(
    (mut node, peers, mut journal): (Node, Vec<NodeId>, Journal),
    stop: Arc<AtomicBool>,
    tun: Arc<Mutex<Option<Tun>>>,
    last_error: Arc<Mutex<Option<String>>>,
) {
    let started = Instant::now();
    let mut last_dial = None;
    let mut failure = None;
    let mut buffer = [0u8; 65_536];
    let mut paths = MemberPaths::default();
    while !stop.load(Ordering::Acquire) {
        let now = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut tun_failed = false;
        let outcome = (|| -> Result<()> {
            let wall = unix_wall()?;
            view::advance(
                node.access_gate
                    .management_view
                    .as_mut()
                    .ok_or(Error::Governance(GovernanceError::ViewUnavailable))?,
                wall,
                now,
            )?;
            node.poll(wall, now)?;
            // 序号租约用尽前续租：控制帧的序号必须严格递增，重放窗口代价是永久的。
            if node.signer.remaining() < LOW_WATER {
                node.signer =
                    bee_core::control::ControlSender::with_sequence_range(journal.reserve(LEASE)?)?;
            }
            let mut device = tun.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(device) = device.as_mut() {
                if let Err(error) = transfer_tun(&mut node, &mut paths, device, &mut buffer, now) {
                    tun_failed = true;
                    return Err(error);
                }
            } else {
                while node.receive_ip().is_some() {
                    node.record_drop(Error::Invalid("IP_DELIVERY_WITHOUT_DEVICE"));
                }
            }
            drop(device);
            paths.tick(&mut node, wall, now);
            super::dial_if_due(&mut last_dial, now, || {
                for peer in &peers {
                    if node.neighbor_epoch(*peer).is_some() {
                        continue;
                    }
                    // 已有在途握手时报 `HOP_HANDSHAKE_BUSY`；那不是失败。
                    if let Err(error) = node.begin_neighbor(*peer, wall, now)
                        && !matches!(error, Error::Invalid("HOP_HANDSHAKE_BUSY"))
                    {
                        node.record_drop(error);
                    }
                }
            });
            Ok(())
        })();
        if let Err(error) = outcome {
            // A failed governance reconciliation fences the view and must stop the runtime.
            if tun_failed
                || node
                    .access_gate
                    .management_view
                    .as_ref()
                    .is_none_or(|view| !view.active())
                || matches!(&error, Error::Invalid(text) if text.starts_with("NATIVE_"))
            {
                failure = Some(error.to_string());
                break;
            }
            node.record_drop(error);
        }
        std::thread::sleep(TICK);
    }
    tun.lock().unwrap_or_else(|error| error.into_inner()).take();
    if let Ok(mut slot) = last_error.lock() {
        *slot = failure;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, os::unix::net::UnixDatagram};

    #[test]
    fn direct_members_exchange_packets_via_mock_tun() {
        members_exchange_packets_via_mock_tun(false);
    }

    #[test]
    fn relayed_members_exchange_packets_via_mock_tun() {
        members_exchange_packets_via_mock_tun(true);
    }

    fn members_exchange_packets_via_mock_tun(relayed: bool) {
        use bee_core::management::{
            Action, AddMember, AddressClaimKind, Effect, Op, OperationClaims, PERMANENT, PoolKind,
            PutAclRule, ReserveAddress, SetIpPool, node_resource,
        };
        let mut nodes = if relayed {
            crate::experiment::setup_hop(3, &[(0, 1), (1, 2)], false).unwrap()
        } else {
            crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap()
        };
        let remote = nodes.len() - 1;
        let root = bee_core::identity::Identity::generate().unwrap();
        let network = nodes[0].trust.network;
        let ids = [nodes[0].id(), nodes[remote].id()];
        let realm = [1; 16].try_into().unwrap();
        let pool = [2; 16];
        let wall = crate::experiment::WALL;
        let mut state = bee_core::management::State::new(network, root.public(), 1).unwrap();
        let mut actions = Vec::new();
        for node in nodes.iter().map(Node::id) {
            actions.push(Action::AddMember(AddMember {
                group: None,
                node,
                expires: PERMANENT,
                relay: true,
                data: true,
            }));
        }
        actions.push(Action::SetIpPool(SetIpPool {
            pool: pool.try_into().unwrap(),
            realm,
            address: "10.94.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }));
        for (i, node) in ids.into_iter().enumerate() {
            actions.push(Action::ReserveAddress(ReserveAddress {
                claim: bee_core::management::AddressClaimId::new([i as u8 + 3; 32]).unwrap(),
                realm,
                pool: pool.try_into().unwrap(),
                node,
                address: format!("10.94.0.{}", i + 1).parse().unwrap(),
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
            actions.push(Action::PutAclRule(PutAclRule {
                rule: [i as u8 + 5; 16].try_into().unwrap(),
                subject: node,
                resource: node_resource(&ids[1 - i]),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }));
        }
        for (i, action) in actions.into_iter().enumerate() {
            let op = Op::signed(
                &root,
                OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: i as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        }
        let snapshot = state.compact(&root).unwrap();
        // 首包在静态地址生效前一个轮询间隔到达，测试期间不重发。
        let start = bee_core::ipam::OBSERVE_MS - 10;
        for node in &mut nodes {
            let view = view::from_snapshot(
                view::SnapshotContext {
                    network,
                    root: root.public(),
                    epoch: 1,
                    realm,
                },
                node.id(),
                &snapshot,
                wall,
                0,
            )
            .unwrap();
            node.access_gate.management_view = Some(view);
        }
        let (tun_a, peer_a) = UnixDatagram::pair().unwrap();
        let (tun_b, peer_b) = UnixDatagram::pair().unwrap();
        for socket in [&tun_a, &tun_b, &peer_a, &peer_b] {
            socket.set_nonblocking(true).unwrap();
        }
        let mut devices = [tun_a, tun_b]
            .map(|tun| {
                platform::Attached::adopt(platform::DeviceSpec {
                    fd: tun.into(),
                    name: "bee0".into(),
                    vnet: false,
                })
                .unwrap()
            })
            .map(Tun::new);
        let mut paths = [MemberPaths::default(), MemberPaths::default()];
        let mut buffer = [0; 65536];
        let mut packet = [0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 94, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 94, 0, 2]);
        packet[20..22].copy_from_slice(&1000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&2000u16.to_be_bytes());
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        let mut reply = packet;
        reply[12..16].copy_from_slice(&[10, 94, 0, 2]);
        reply[16..20].copy_from_slice(&[10, 94, 0, 1]);
        for (source, outbound, destination, expected) in
            [(0, &peer_a, &peer_b, packet), (1, &peer_b, &peer_a, reply)]
        {
            let mut delivered = false;
            outbound.send(&expected).unwrap();
            for step in 0..400u64 {
                let now = start + step * 10 + source as u64 * 5_000;
                for node in &mut nodes {
                    view::advance(
                        node.access_gate.management_view.as_mut().unwrap(),
                        wall + now / 1000,
                        now,
                    )
                    .unwrap();
                    node.poll(wall + now / 1000, now).unwrap();
                }
                for (index, node_index) in [0, remote].into_iter().enumerate() {
                    transfer_tun(
                        &mut nodes[node_index],
                        &mut paths[index],
                        &mut devices[index],
                        &mut buffer,
                        now,
                    )
                    .unwrap();
                    paths[index].tick(&mut nodes[node_index], wall + now / 1000, now);
                }
                if let Ok(size) = destination.recv(&mut buffer) {
                    assert_eq!(&buffer[..size], &expected);
                    delivered = true;
                    break;
                }
            }
            assert!(delivered, "mock TUN packet did not reach peer {source}");
        }
        let mut forged = packet;
        forged[15] = 3;
        assert!(matches!(
            paths[0].send(&mut nodes[0], &forged, start + 10_000, None),
            Err(Error::Rpc(RpcFailure::ManagementAddressDenied))
        ));
    }

    #[test]
    fn pending_path_is_not_released_after_retry_interval() {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        crate::experiment::session(&mut nodes, 0, 1, 0).unwrap();
        let peer = nodes[1].id();
        let mut target = MemberTarget {
            path: None,
            next_attempt: 0,
            last_packet: 0,
        };
        MemberPaths::drive(&mut nodes[0], peer, &mut target, crate::experiment::WALL, 0).unwrap();
        let path = target.path.unwrap().0;
        assert_eq!(
            nodes[0].path_runtime.paths.phase(path),
            Some(bee_path::Phase::Pending)
        );
        MemberPaths::drive(
            &mut nodes[0],
            peer,
            &mut target,
            crate::experiment::WALL + 2,
            2_100,
        )
        .unwrap();
        assert_eq!(target.path.unwrap().0, path);
        crate::experiment::pump(&mut nodes, 2_100).unwrap();
        assert!(nodes[0].is_active(path, 2_100));
    }

    #[test]
    fn expired_session_starts_a_fresh_handshake() {
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        crate::experiment::session(&mut nodes, 0, 1, 0).unwrap();
        let path = crate::experiment::path(&mut nodes, &[0, 1], 0).unwrap();
        let peer = nodes[1].id();
        let epoch = nodes[0].session_epoch(peer).unwrap();
        let now = bee_core::session::REKEY_SECS * 1000;
        assert!(nodes[0].session_engine.sessions[&(peer, epoch)].needs_rekey(now / 1000));
        let address = nodes[1].addresses().unwrap()[0];
        let endpoint = nodes[0].udp_endpoint(peer, address).unwrap();
        nodes[0]
            .validate_transport(peer, endpoint, now + 60_000)
            .unwrap();
        let local = nodes[0].id();
        let address = nodes[0].addresses().unwrap()[0];
        let endpoint = nodes[1].udp_endpoint(local, address).unwrap();
        nodes[1]
            .validate_transport(local, endpoint, now + 60_000)
            .unwrap();
        let mut target = MemberTarget {
            path: Some((path, epoch)),
            next_attempt: 0,
            last_packet: now,
        };
        MemberPaths::drive(
            &mut nodes[0],
            peer,
            &mut target,
            crate::experiment::WALL + now / 1000,
            now,
        )
        .unwrap();
        assert!(
            nodes[0]
                .session_engine
                .handshakes
                .values()
                .any(|h| h.peer == peer && h.mode == bee_core::session::Mode::EndToEnd)
        );
        assert_eq!(target.path.unwrap().0, path);
        crate::experiment::pump(&mut nodes, now).unwrap();
        assert_ne!(nodes[0].session_epoch(peer), Some(epoch));
        MemberPaths::drive(
            &mut nodes[0],
            peer,
            &mut target,
            crate::experiment::WALL + now / 1000,
            now,
        )
        .unwrap();
        crate::experiment::pump(&mut nodes, now).unwrap();
        let replacement = target.path.unwrap().0;
        assert_ne!(replacement, path);
        assert!(nodes[0].is_active(replacement, now));
        let packet = crate::experiment::ipv4(b"after rekey");
        nodes[0]
            .send_packet(replacement, &packet, 8, None, now)
            .unwrap();
        crate::experiment::pump(&mut nodes, now).unwrap();
        assert_eq!(nodes[1].receive_ip().unwrap().packet, packet);
    }

    #[test]
    fn tun_read_error_is_propagated() {
        use std::os::fd::FromRawFd;
        let mut descriptors = [0; 2];
        // SAFETY: descriptors points to storage for both pipe descriptors.
        assert_eq!(
            unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        // SAFETY: pipe2 returned two new descriptors, each transferred exactly once.
        let _reader = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let device = platform::Attached::adopt(platform::DeviceSpec {
            fd: writer,
            name: "bee0".into(),
            vnet: false,
        })
        .unwrap();
        let mut nodes = crate::experiment::setup_hop(2, &[(0, 1)], false).unwrap();
        let mut paths = MemberPaths::default();
        assert!(matches!(
            transfer_tun(
                &mut nodes[0],
                &mut paths,
                &mut Tun::new(device),
                &mut [0; 64],
                0
            ),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn socket_protection_must_succeed_for_every_socket() {
        let identity = bee_core::identity::Identity::generate().unwrap();
        let mut trust = Trust::new(bee_core::identity::network_id(&identity.public()));
        trust.add(identity.public(), true, true);
        let node = Node::bind(
            identity,
            trust,
            &[
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.2:0".parse().unwrap(),
            ],
        )
        .unwrap();
        let mut seen = Vec::new();
        protect_sockets(&node, |fd| {
            seen.push(fd);
            true
        })
        .unwrap();
        assert_eq!(seen.len(), 2);
        assert_ne!(seen[0], seen[1]);
        let mut calls = 0;
        assert!(matches!(
            protect_sockets(&node, |_| {
                calls += 1;
                calls < 2
            }),
            Err(Error::Invalid("ANDROID_PROTECT_FAILED"))
        ));
        assert_eq!(calls, 2);
    }

    #[test]
    fn tun_handoff_reads_writes_rejects_bad_descriptors_and_closes_on_stop() {
        let (tun, peer) = UnixDatagram::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let tun_slot = Arc::new(Mutex::new(None));
        *runtime() = Some(Running {
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            tun: Arc::clone(&tun_slot),
            last_error: Arc::new(Mutex::new(None)),
        });
        set_tun(tun.into()).unwrap();
        peer.send(b"outbound IP").unwrap();
        {
            let mut slot = tun_slot.lock().unwrap();
            let device = &mut slot.as_mut().unwrap().device;
            let mut buffer = [0; 64];
            let size = device.read_frame(&mut buffer).unwrap().unwrap();
            assert_eq!(&buffer[..size], b"outbound IP");
            device.write_frame(b"inbound IP").unwrap();
        }
        let mut buffer = [0; 64];
        let size = peer.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], b"inbound IP");

        let (blocking, _) = UnixDatagram::pair().unwrap();
        assert!(matches!(
            set_tun(blocking.into()),
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "device descriptor",
                ..
            }))
        ));
        let regular_file = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(matches!(
            set_tun(regular_file.into()),
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "device descriptor",
                ..
            }))
        ));
        assert!(matches!(
            validate_tun_fd(-1),
            Err(Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "TUN descriptor",
                ..
            }))
        ));

        stop().unwrap();
        assert!(peer.send(b"closed").is_err());
        let (unattached, _) = UnixDatagram::pair().unwrap();
        assert!(matches!(
            set_tun(unattached.into()),
            Err(Error::Invalid("RUNTIME_NOT_RUNNING"))
        ));
    }
}
