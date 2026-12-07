//! 运行时的 Android 本体：建节点、推进线程、停机。
//!
//! 配置的形状与校验在 [`super::config`]；这里只关心节点怎么活。

use super::{config, view};
use crate::{Limits, Node, journal::Journal};
use bee_core::{
    Error, NetworkId, NodeId, Result, identity::Trust, membership::Members, policy::DirectPolicy,
};
use std::{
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
/// 一次 poll 批次的间隔。没有 TUN 与业务队列，空闲期的代价只有一次非阻塞读。
const TICK: Duration = Duration::from_millis(10);

/// 运行中的节点。停机只清标志，线程自己退出；`JoinHandle` 在 [`stop`] 里回收。
struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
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
pub(crate) fn start(config_path: &Path) -> Result<()> {
    let mut slot = runtime();
    if slot.is_some() {
        return Ok(());
    }
    let config = config::load(config_path)?;
    let (node, peers, journal) = build_node(&config)?;
    let stop = Arc::new(AtomicBool::new(false));
    let last_error = Arc::new(Mutex::new(None));
    let thread = {
        let stop = Arc::clone(&stop);
        let last_error = Arc::clone(&last_error);
        std::thread::Builder::new()
            .name("bee-android".into())
            .spawn(move || run((node, peers, journal), stop, last_error))
            .map_err(|_| Error::Invalid("RUNTIME_THREAD_SPAWN_FAILED"))?
    };
    *slot = Some(Running {
        stop,
        thread: Some(thread),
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

/// 接管一个 VpnService 交付的 TUN 描述符。
///
/// 描述符**总是**在返回前关闭：虽然已有只读治理视图，TUN 的读写与路径建立尚未接入。
/// 保留一个没人读写的设备会泄漏 fd，并让 Kotlin 误以为隧道已经接通。
pub(crate) fn set_tun(fd: std::os::fd::OwnedFd) -> Result<()> {
    drop(fd);
    Err(Error::Invalid("TUN_NOT_WIRED"))
}

/// 建节点，并返回需要周期性地重新发起 Hop 的邻居与必须活到线程结束的序号日志。
fn build_node(config: &config::Config) -> Result<(Node, Vec<NodeId>, Journal)> {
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

    // 控制序号必须单调且跨重启有效：一次重放窗口就等于把旧的控制帧当成新的。
    let mut journal = Journal::open(
        &config.state_dir.join("android.sequence"),
        network,
        node.id(),
    )?;
    if !config.initialize && journal.was_created() {
        return Err(Error::Invalid("SEQUENCE_JOURNAL_REQUIRED"));
    }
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
    last_error: Arc<Mutex<Option<String>>>,
) {
    let started = Instant::now();
    let mut last_dial = None;
    let mut failure = None;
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
            // 没有 TUN 就没有投递目的地。丢弃会计入统计，而不是当成「已送达」。
            while node.receive_ip().is_some() {
                node.record_drop(Error::Invalid("IP_DELIVERY_WITHOUT_DEVICE"));
            }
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
    if let Ok(mut slot) = last_error.lock() {
        *slot = failure;
    }
}
