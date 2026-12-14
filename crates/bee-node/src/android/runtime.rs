//! 运行时的 Android 本体：建节点、推进线程、停机。
//!
//! 配置的形状与校验在 [`super::config`]；这里只关心节点怎么活。

use super::{config, view};
use crate::{Limits, Node, journal::Journal, platform};
use bee_core::{
    Error, NetworkId, NodeId, Result, identity::Trust, membership::Members, policy::DirectPolicy,
};
use std::{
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
    tun: Arc<Mutex<Option<platform::Attached>>>,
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
            .spawn(move || run((node, peers, journal), stop, tun, last_error))
            .map_err(|_| Error::Invalid("RUNTIME_THREAD_SPAWN_FAILED"))?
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
    // SAFETY: F_GETFD only inspects the descriptor and takes no pointer.
    if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(Error::Invalid("TUN_FD_INVALID"));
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
        return Err(Error::Invalid("PLATFORM_DEVICE_TYPE"));
    }
    let device = platform::Attached::adopt(platform::DeviceSpec {
        fd,
        name: "bee0".into(),
        vnet: false,
    })?;
    *running
        .tun
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some(device);
    Ok(())
}

/// 建节点，并返回需要周期性地重新发起 Hop 的邻居与必须活到线程结束的序号日志。
pub(super) fn build_node(
    config: &config::Config,
    protect: impl FnMut(i32) -> bool,
) -> Result<(Node, Vec<NodeId>, Journal)> {
    let identity = crate::identity::load(&config.identity_file)?;
    let own = config::read_ticket(&config.ticket_file)?;
    let roots = config
        .roots
        .iter()
        .map(|text| config::hex32(text))
        .collect::<Result<Vec<_>>>()?;
    let root = config::hex32(&config.management.root)?;
    if !roots.contains(&root) {
        return Err(Error::Invalid("UNKNOWN_AUTHORITY"));
    }
    let network: NetworkId = own.claims.network;
    let mut members = Members::new(network, roots)?;
    let wall = unix_wall()?;
    // 本机票据必须先于任何 peer 进入信任表：`Node::bind_policy` 要求本机是被信任的成员。
    members.apply(own.clone(), wall, 0)?;
    if config.bootstraps.len() > config::MAX_NEIGHBORS {
        return Err(Error::Invalid("TOO_MANY_NEIGHBORS"));
    }
    for bootstrap in &config.bootstraps {
        members.apply(config::read_ticket(&bootstrap.ticket_file)?, wall, 0)?;
    }
    if own.claims.subject != identity.public() {
        return Err(Error::Invalid("SELF_TICKET_MISMATCH"));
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
        .map_err(|_| Error::Invalid("CLOCK_BEFORE_EPOCH"))?
        .as_secs())
}

/// 线程主体。`journal` 只被持有：它的文件锁就是「这一份成员状态只有一个实例」的证明，
/// 序号的下一次预留也仍然来自它，因此不能提前关闭。
fn run(
    (mut node, peers, mut journal): (Node, Vec<NodeId>, Journal),
    stop: Arc<AtomicBool>,
    tun: Arc<Mutex<Option<platform::Attached>>>,
    last_error: Arc<Mutex<Option<String>>>,
) {
    let started = Instant::now();
    let mut last_dial = None;
    let mut failure = None;
    let mut buffer = [0u8; 65_536];
    while !stop.load(Ordering::Acquire) {
        let now = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let outcome = (|| -> Result<()> {
            let wall = unix_wall()?;
            view::advance(
                node.access_gate
                    .management_view
                    .as_mut()
                    .ok_or(Error::Invalid("MANAGEMENT_VIEW_UNAVAILABLE"))?,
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
                // Bound each tick so continuous TUN traffic cannot starve control or stop.
                for _ in 0..16 {
                    let Some(size) = device.read_frame(&mut buffer)? else {
                        break;
                    };
                    let error = match view::packet_destination(
                        &node.access_gate,
                        node.id(),
                        &buffer[..size],
                        now,
                    ) {
                        Ok(_) => Error::Invalid("IP_DELIVERY_WITHOUT_PATH"),
                        Err(error) => error,
                    };
                    node.record_drop(error);
                }
                for _ in 0..32 {
                    let Some(received) = node.receive_ip() else {
                        break;
                    };
                    if let Err(error) = device.write_frame(&received.packet) {
                        node.record_drop(error);
                    }
                }
            } else {
                while node.receive_ip().is_some() {
                    node.record_drop(Error::Invalid("IP_DELIVERY_WITHOUT_DEVICE"));
                }
            }
            drop(device);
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
            if node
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
            let device = slot.as_mut().unwrap();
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
            Err(Error::Invalid("PLATFORM_DEVICE_BLOCKING"))
        ));
        let regular_file = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(matches!(
            set_tun(regular_file.into()),
            Err(Error::Invalid("PLATFORM_DEVICE_TYPE"))
        ));
        assert!(matches!(
            validate_tun_fd(-1),
            Err(Error::Invalid("TUN_FD_INVALID"))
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
