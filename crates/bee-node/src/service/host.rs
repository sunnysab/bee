//! 普通宿主入口：非特权成员使用 TUN，网络助手管理接口、地址、路由和管理员启用的共存规则。
//!
//! `member-host` 通过匿名 socketpair 启动并监督降权子进程。systemd 入口由系统服务管理器
//! 接受有名 SOCK_SEQPACKET 连接，成员与助手各自核验对端身份，然后走同一份协议与路由策略。
//! 助手不打开成员身份、票据或持久状态；只有握手与有界地址/路由请求经过该通道。
//!
//! Protocol, exactly these five child operations and nothing else:
//!
//! | child -> parent | fields |
//! | --- | --- |
//! | `preflight_ready` | `deadline_ns` |
//! | `tun_received` | `name`, `index`, `vnet_hdr`, `deadline_ns` |
//! | `apply` | `version`, `addresses`, `routes`, `endpoints`, `deadline_ns` |
//! | `fence` | `deadline_ns` |
//! | `stopping` | `deadline_ns` |
//!
//! Parent replies, without a deadline (the requester already owns it):
//!
//! | parent -> child | fields | descriptor |
//! | --- | --- | --- |
//! | `tun` | `name`, `index`, `vnet_hdr` | the one TUN `File` |
//! | `ready` | `name`, `index`, `vnet_hdr` | none |
//! | `applied` | `version`, `matched` | none |
//! | `fenced` | - | none |
//! | `stopped` | - | none |
//! | `error` | - | none |
//!
//! `vnet_hdr` is the read-side frame format the parent created: 0 for plain IP packets, 10 for
//! packets prefixed by `struct virtio_net_hdr`. Both ends repeat it and require it to be equal.
//!
//! `deadline_ns` is CLOCK_MONOTONIC nanoseconds. The parent never grants a fresh budget: it
//! dispatches with `min(child deadline, receive time + 5 s)` and refuses an already expired one.
//! No shell, argv, path or interface name is ever accepted.

pub(crate) mod guard;
mod ipc;
pub(crate) mod policy;
pub(crate) mod resource;

use crate::{
    management::routes::{Desired, Routes},
    tun::Tun,
};
use bee_core::{Error, Result};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// One request, including queueing, every kernel operation and the reply.
const TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT_NS: u64 = 5_000_000_000;
/// Idle supervision period; the manager never sleeps longer than this while the child lives.
const IDLE: Duration = Duration::from_millis(100);
/// Reading every host table forks `ip` three times, so the conflict snapshot is throttled while
/// the child status above stays on the short idle period.
const CONFLICT_POLL: Duration = Duration::from_millis(1_000);
/// One view never needs more addresses, routes or endpoints.
const MAX_ENTRIES: usize = 512;
/// `sizeof(struct virtio_net_hdr)`: the only non-zero read-side format the child decodes. It is
/// declared in both directions so the child never has to guess what the parent created.
const VNET_HDR: u32 = 10;
/// Abnormal cleanup only; normal stop waits for the original runtime's actual shutdown.
const SIGNAL_GRACE: Duration = Duration::from_secs(5);
// 与 bee.service 的停机上限一致；由同一服务管理器分别发出信号时允许成员先完成收尾。
const SERVICE_STOP_GRACE: Duration = Duration::from_secs(30);
/// The child inherits no caller environment; only a fixed, absolute search path.
const CHILD_PATH: &str = "/usr/bin:/bin";
const CHILD_MODE: &str = "__member-host-child";
/// `CLOSE_RANGE_CLOEXEC` from `uapi/linux/close_range.h`.
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
/// `LINUX_CAPABILITY_VERSION_3` from `uapi/linux/capability.h`.
const CAP_VERSION_3: u32 = 0x2008_0522;

static STOP: AtomicBool = AtomicBool::new(false);
static SIGNALS_ACTIVE: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

struct Signals {
    interrupt: libc::sigaction,
    terminate: libc::sigaction,
}

impl Signals {
    fn install() -> Result<Self> {
        if SIGNALS_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Invalid("HOST_ALREADY_RUNNING"));
        }
        STOP.store(false, Ordering::Relaxed);
        // SAFETY: sigaction consists of C integers/pointers; all pointers below reference locals.
        let result = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            let mut interrupt: libc::sigaction = std::mem::zeroed();
            let mut terminate: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = request_stop as *const () as usize;
            if libc::sigemptyset(&mut action.sa_mask) != 0
                || libc::sigaction(libc::SIGINT, &action, &mut interrupt) != 0
            {
                Err(std::io::Error::last_os_error())
            } else if libc::sigaction(libc::SIGTERM, &action, &mut terminate) != 0 {
                let error = std::io::Error::last_os_error();
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                Err(error)
            } else {
                Ok(Self {
                    interrupt,
                    terminate,
                })
            }
        };
        if result.is_err() {
            SIGNALS_ACTIVE.store(false, Ordering::Release);
        }
        result.map_err(Into::into)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // SAFETY: these are the exact actions saved by install; this is a process-only entry.
        unsafe {
            libc::sigaction(libc::SIGINT, &self.interrupt, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.terminate, std::ptr::null_mut());
        }
        STOP.store(false, Ordering::Relaxed);
        SIGNALS_ACTIVE.store(false, Ordering::Release);
    }
}

fn malformed() -> Error {
    Error::Invalid("HOST_FRAME_MALFORMED")
}

fn clock() -> Error {
    Error::Invalid("HOST_CLOCK")
}

/// CLOCK_MONOTONIC nanoseconds, the only time base the two sides share.
fn monotonic_ns() -> Result<u64> {
    // SAFETY: `timespec` is C plain old data where all zero is valid, and the pointer is live for
    // the whole call.
    let mut value: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `CLOCK_MONOTONIC` needs no privileges; the out pointer is valid and writable.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) } != 0 {
        return Err(clock());
    }
    let seconds = u64::try_from(value.tv_sec).map_err(|_| clock())?;
    let nanos = u64::try_from(value.tv_nsec).map_err(|_| clock())?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(nanos))
        .ok_or_else(clock)
}

/// Converts a submitted absolute deadline into a local `Instant`, clamped to one request budget.
/// An already reached deadline is refused instead of being run with a fresh window.
fn deadline_from(ns: u64, now: u64) -> Result<Instant> {
    let left = ns
        .checked_sub(now)
        .ok_or(Error::Invalid("HOST_IPC_DEADLINE"))?;
    if left == 0 {
        return Err(Error::Invalid("HOST_IPC_DEADLINE"));
    }
    Ok(Instant::now() + Duration::from_nanos(left).min(TIMEOUT))
}

fn request_deadline() -> Result<(Instant, u64)> {
    let deadline = Instant::now() + TIMEOUT;
    let ns = monotonic_ns()?.checked_add(TIMEOUT_NS).ok_or_else(clock)?;
    Ok((deadline, ns))
}

// ---------------------------------------------------------------------------------------------
// Privileged manager
// ---------------------------------------------------------------------------------------------

/// Root entry: build the private channel and the demoted child, then supervise it. No Tokio
/// runtime, thread or member file may exist before this returns from spawning the child.
pub(crate) fn run(config: &Path, permit: Option<&Path>) -> Result<()> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Invalid("HOST_ROOT_REQUIRED"));
    }
    // The bounding-set upper bound is a host fact read once, before the child exists.
    let _signals = Signals::install()?;
    let last_cap = last_capability()?;
    let document = policy::Config::load(config)?;
    let executable = pinned_executable()?;
    let (mut manager, child_channel) = ipc::Channel::pair()?;
    let mut child = ManagedChild::spawn(&executable, child_channel, &document, permit, last_cap)?;
    // The pinned image is only needed for the exec itself.
    drop(executable);
    let result = supervise(&mut manager, Some(&mut child), document);
    drop(manager);
    result
}

/// Runs the privileged side for one connection accepted by the system service manager.
///
/// # Safety
/// This is a fresh process entry; if systemd supplied fd 3, no other Rust value owns it.
pub(super) unsafe fn run_activated(config: &Path, path: &Path) -> Result<()> {
    // SAFETY: geteuid only reads the effective uid of this process.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Invalid("HOST_ROOT_REQUIRED"));
    }
    let pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    if pid != Some(std::process::id()) || std::env::var("LISTEN_FDS").as_deref() != Ok("1") {
        return Err(Error::Invalid("HOST_ACTIVATION_REQUIRED"));
    }
    const LISTEN_FD: RawFd = 3;
    // SAFETY: F_GETFD takes no pointer and is only used to prove the fd exists.
    if unsafe { libc::fcntl(LISTEN_FD, libc::F_GETFD) } < 0 {
        return Err(Error::Invalid("HOST_ACTIVATION_REQUIRED"));
    }
    // SAFETY: the fresh process owns the verified service-manager descriptor exclusively.
    let socket = unsafe { OwnedFd::from_raw_fd(LISTEN_FD) };
    let _signals = Signals::install()?;
    let document = policy::Config::load(config)?;
    let mut channel =
        ipc::Channel::from_accepted(socket, path, document.runtime_uid, document.runtime_gid)?;
    supervise(&mut channel, None, document)
}

pub(super) fn run_service(config: &Path, path: &Path) -> Result<()> {
    verify_demotion()?;
    let channel = ipc::Channel::connect(path, 0, 0)?;
    super::runtime::run_host_child(config, None, Client::new(channel), true)
}

/// Pins the running image and proves the pinned descriptor is that image.
fn pinned_executable() -> Result<File> {
    let path = std::fs::read_link("/proc/self/exe")?;
    let pinned = policy::executable(&path)?;
    let running = std::fs::metadata("/proc/self/exe")?;
    let pinned_meta = pinned.metadata()?;
    if (running.dev(), running.ino()) != (pinned_meta.dev(), pinned_meta.ino()) {
        return Err(Error::Invalid("HOST_EXECUTABLE_MISMATCH"));
    }
    Ok(pinned)
}

/// `/proc/sys/kernel/cap_last_cap`, bounded and sanity-checked before it drives a drop loop.
fn last_capability() -> Result<u32> {
    let mut file = File::open("/proc/sys/kernel/cap_last_cap")?;
    let mut text = String::new();
    Read::by_ref(&mut file).take(16).read_to_string(&mut text)?;
    let value: u32 = text
        .trim()
        .parse()
        .map_err(|_| Error::Invalid("HOST_CAP_LAST"))?;
    // No released kernel defines a capability above 63, and the bounding walk must stay finite.
    if value > 63 {
        return Err(Error::Invalid("HOST_CAP_LAST"));
    }
    Ok(value)
}

fn supervise(
    channel: &mut ipc::Channel,
    mut child: Option<&mut ManagedChild>,
    document: policy::Config,
) -> Result<()> {
    // Phase 1: nothing is created before the demoted child has completed its own preflight. The
    // whole handshake runs inside the deadline the child itself submitted, so it cannot gain a
    // fresh window per step.
    let (frame, fd) = channel.recv(Instant::now() + TIMEOUT)?;
    no_descriptor(fd)?;
    let (frame, handshake) = Frame::parse(&frame)?;
    if !matches!(frame, Frame::Preflight) {
        return refuse(channel, Error::Invalid("HOST_HELPER_PROTOCOL"), handshake);
    }

    // Phase 2: create the device and install any host-only policy rules before handing it over.
    if stopping() {
        return Err(Error::Invalid("HOST_STARTUP_CANCELLED"));
    }
    let (resource, file) = match resource::Resource::create(document, child.is_some(), handshake) {
        Ok(created) => created,
        Err(error) => return refuse(channel, error, handshake),
    };
    if stopping() {
        return Err(Error::Invalid("HOST_STARTUP_CANCELLED"));
    }
    let name = resource.interface().to_owned();
    let index = resource.index();
    let vnet_hdr = resource.vnet_hdr();
    let mut routes = Routes::host(resource);
    channel.send(
        &json!({"op":"tun","name":&name,"index":index,"vnet_hdr":vnet_hdr}),
        Some(file.as_raw_fd()),
        handshake,
    )?;
    let (frame, fd) = channel.recv(handshake)?;
    no_descriptor(fd)?;
    let (frame, _) = Frame::parse(&frame)?;
    match frame {
        Frame::TunReceived {
            name: received,
            index: received_index,
            vnet_hdr: received_vnet_hdr,
        } if received == name && received_index == index && received_vnet_hdr == vnet_hdr => {}
        _ => return refuse(channel, Error::Invalid("HOST_TUN_HANDSHAKE"), handshake),
    }
    // The acknowledgement proves the child validated the exact device, so the parent drops its
    // only copy and keeps just the recorded identity.
    drop(file);
    channel.send(
        &json!({"op":"ready","name":&name,"index":index,"vnet_hdr":vnet_hdr}),
        None,
        handshake,
    )?;

    // Phase 3: bounded request service with idle supervision.
    let mut endpoints = BTreeSet::new();
    // Nothing is installed yet, so the first conflict snapshot waits for one poll period.
    let mut next_conflict = Instant::now() + CONFLICT_POLL;
    let mut notified = false;
    let mut stop_deadline = None;
    loop {
        if let Some(child) = child.as_deref_mut() {
            if child.status()?.is_some() {
                return ended_without_stop(channel, child);
            }
            if stopping() && !notified {
                child.signal(libc::SIGTERM)?;
                notified = true;
            }
        } else if stopping() {
            let deadline =
                *stop_deadline.get_or_insert_with(|| Instant::now() + SERVICE_STOP_GRACE);
            if Instant::now() >= deadline {
                return Err(Error::Invalid("HOST_HELPER_STOPPING"));
            }
        }
        if !notified && Instant::now() >= next_conflict {
            // 助手先停时成员尚可转发，继续检查现有路由，且不能越过停机期限。
            let deadline = Instant::now() + TIMEOUT;
            let deadline = stop_deadline.map_or(deadline, |stop| stop.min(deadline));
            routes
                .check_host(&endpoints, deadline)
                .map_err(|error| stop_timeout(error, deadline, stop_deadline))?;
            next_conflict = Instant::now() + CONFLICT_POLL;
        }
        let idle = Instant::now() + IDLE;
        let (frame, fd) = match channel.recv(stop_deadline.map_or(idle, |stop| stop.min(idle))) {
            // No request within one idle period is a normal tick, not a failure.
            Err(Error::Invalid("HOST_IPC_TIMEOUT")) => continue,
            result => result?,
        };
        no_descriptor(fd)?;
        let (frame, deadline) = Frame::parse(&frame)?;
        let deadline = stop_deadline.map_or(deadline, |stop| stop.min(deadline));
        let stop_error = |error| stop_timeout(error, deadline, stop_deadline);
        if Instant::now() >= deadline {
            return Err(stop_error(Error::Invalid("HOST_IPC_DEADLINE")));
        }
        match frame {
            Frame::Apply {
                desired,
                endpoints: submitted,
            } => {
                let applied: Result<Value> = (|| {
                    routes.apply_host(&desired, &submitted, deadline)?;
                    let matched = routes.version() == Some(desired.version);
                    Ok(json!({"op":"applied","version":desired.version,"matched":matched}))
                })();
                match applied {
                    Ok(reply) => {
                        endpoints = submitted;
                        channel.send(&reply, None, deadline).map_err(stop_error)?;
                    }
                    Err(error) => return refuse(channel, stop_error(error), deadline),
                }
            }
            Frame::Fence => match routes.fence_host(deadline) {
                Ok(()) => channel
                    .send(&json!({"op":"fenced"}), None, deadline)
                    .map_err(stop_error)?,
                Err(error) => return refuse(channel, stop_error(error), deadline),
            },
            Frame::Stopping => {
                channel
                    .send(&json!({"op":"stopped"}), None, deadline)
                    .map_err(stop_error)?;
                // No further health check: the child still owns the only descriptor and closes it
                // after this acknowledgement, so nothing here may report an external deletion.
                break;
            }
            Frame::Preflight | Frame::TunReceived { .. } => {
                return refuse(channel, Error::Invalid("HOST_HELPER_PROTOCOL"), deadline);
            }
        }
    }
    if let Some(child) = child
        && !child.finish()?.success()
    {
        return Err(Error::Invalid("HOST_CHILD_FAILED"));
    }
    Ok(())
}

fn stop_timeout(error: Error, deadline: Instant, stop: Option<Instant>) -> Error {
    if stop == Some(deadline)
        && Instant::now() >= deadline
        && matches!(
            error,
            Error::Invalid("HOST_IP_DEADLINE" | "HOST_IPC_DEADLINE" | "HOST_IPC_TIMEOUT")
        )
    {
        Error::Invalid("HOST_HELPER_STOPPING")
    } else {
        error
    }
}

/// A refusal retains the original deadline; even an error reply cannot acquire another window.
fn refuse(channel: &mut ipc::Channel, error: Error, deadline: Instant) -> Result<()> {
    let _ = channel.send(&json!({"op":"error"}), None, deadline);
    Err(error)
}

/// A child that exits may have sent `stopping` immediately before: one bounded last read tells the
/// two cases apart, so a normal stop is never reported as an abnormal one.
fn ended_without_stop(channel: &mut ipc::Channel, child: &mut ManagedChild) -> Result<()> {
    let clean = matches!(
        channel.recv(Instant::now() + IDLE),
        Ok((value, None)) if matches!(Frame::parse(&value), Ok((Frame::Stopping, _)))
    );
    let status = child.finish()?;
    if clean && status.success() {
        Ok(())
    } else {
        Err(Error::Invalid("HOST_CHILD_EXITED"))
    }
}

fn no_descriptor(fd: Option<OwnedFd>) -> Result<()> {
    if fd.is_some() {
        return Err(Error::Invalid("HOST_FRAME_UNEXPECTED_FD"));
    }
    Ok(())
}

/// One child process, reaped exactly once and never left behind by an early `?`.
struct ManagedChild {
    child: std::process::Child,
    exited: Option<ExitStatus>,
}

impl ManagedChild {
    fn spawn(
        executable: &File,
        channel: ipc::Channel,
        document: &policy::Config,
        permit: Option<&Path>,
        last_cap: u32,
    ) -> Result<Self> {
        let parent = std::process::id() as libc::pid_t;
        let demotion = Demotion {
            uid: document.runtime_uid,
            gid: document.runtime_gid,
            channel: channel.as_raw_fd(),
            last_cap,
            parent,
        };
        // The verified object, not the path, is what gets executed: `/proc/self/fd/N` resolves
        // while `executable` is still open, and its own close-on-exec flag then drops it.
        let mut command = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
        command
            .arg(CHILD_MODE)
            .arg(channel.as_raw_fd().to_string())
            .arg(&document.member_config)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        if let Some(permit) = permit {
            command.arg(permit);
        }
        // SAFETY: `pre_exec` runs between fork and exec, so the closure is limited to
        // async-signal-safe system calls and to values copied out of this frame. It allocates
        // nothing and locks nothing, which is what makes it valid in a forked child.
        unsafe {
            command.pre_exec(move || demote(&demotion));
        }
        let child = command.spawn()?;
        // The parent keeps no second copy of the child's end of the channel.
        drop(channel);
        Ok(Self {
            child,
            exited: None,
        })
    }

    /// Reaps a finished child exactly once; `Ok(None)` means it is still running.
    fn status(&mut self) -> Result<Option<ExitStatus>> {
        if let Some(status) = self.exited {
            return Ok(Some(status));
        }
        match self.child.try_wait()? {
            Some(status) => {
                self.exited = Some(status);
                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    fn wait_bounded(&mut self, limit: Duration) -> Result<Option<ExitStatus>> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.status()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn signal(&self, signal: libc::c_int) -> Result<()> {
        if self.exited.is_some() {
            return Ok(());
        }
        let pid = libc::pid_t::try_from(self.child.id()).map_err(|_| Error::Invalid("HOST_PID"))?;
        // SAFETY: `pid` is this process's direct child and the signal number is a constant.
        if unsafe { libc::kill(pid, signal) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Preserve the original runtime's graceful shutdown; only failures use forced cleanup.
    fn finish(&mut self) -> Result<ExitStatus> {
        let mut notified = false;
        loop {
            if let Some(status) = self.status()? {
                return Ok(status);
            }
            if stopping() && !notified {
                self.signal(libc::SIGTERM)?;
                notified = true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn terminate(&mut self) {
        if self.exited.is_some() {
            return;
        }
        let _ = self.signal(libc::SIGTERM);
        if self.wait_bounded(SIGNAL_GRACE).ok().flatten().is_some() {
            return;
        }
        let _ = self.signal(libc::SIGKILL);
        if self.wait_bounded(SIGNAL_GRACE).ok().flatten().is_none() {
            // Last resort so the manager never returns while the child still exists.
            if let Ok(status) = self.child.wait() {
                self.exited = Some(status);
            }
        }
    }
}

impl Drop for ManagedChild {
    /// Any `?` above drops this guard; the real error is kept and the child is still reclaimed.
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Everything the pre-exec step needs, copied so the closure borrows nothing.
#[derive(Clone, Copy)]
struct Demotion {
    uid: u32,
    gid: u32,
    channel: RawFd,
    last_cap: u32,
    parent: libc::pid_t,
}

/// `__user_cap_header_struct`: a version and the target pid (0 means this process).
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

/// `__user_cap_data_struct`: one 32-bit word of each capability set.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn cap_header() -> CapHeader {
    CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    }
}

/// Permanent demotion, in the only order that keeps each step's own capability available.
///
/// Every call below is an async-signal-safe system call: no allocation, no lock, no path
/// resolution. Any failure returns an error, so a partially demoted child never execs.
///
/// # Safety
/// Must run in the forked child, before `execve`, with `demotion.channel` inherited.
unsafe fn demote(demotion: &Demotion) -> std::io::Result<()> {
    let check = |code: libc::c_int| -> std::io::Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    };
    // SAFETY: every step is a raw system call on values copied into this frame; the only pointer
    // arguments reference locals of this function that outlive the calls.
    unsafe {
        // The child must not inherit the manager's signal handlers during demotion.
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        check(libc::sigemptyset(&mut action.sa_mask))?;
        check(libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()))?;
        check(libc::sigaction(
            libc::SIGTERM,
            &action,
            std::ptr::null_mut(),
        ))?;
        // 1. Only stdio and the private channel survive exec; the pinned ELF stays CLOEXEC.
        let marked = libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        );
        if marked != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(demotion.channel, libc::F_SETFD, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // 2. No capability may survive the exec, including one a later file cannot hand back.
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0))?;
        for capability in 0..=demotion.last_cap {
            check(libc::prctl(
                libc::PR_CAPBSET_DROP,
                capability as libc::c_ulong,
                0,
                0,
                0,
            ))?;
        }
        check(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        ))?;

        // 3. Groups, then the permanent id change that also empties the effective sets.
        check(libc::setgroups(0, std::ptr::null()))?;
        check(libc::setresgid(demotion.gid, demotion.gid, demotion.gid))?;
        check(libc::setresuid(demotion.uid, demotion.uid, demotion.uid))?;

        // 4. State the empty capability sets explicitly and prove it before the exec.
        let mut header = cap_header();
        let empty = [CapData::default(); 2];
        check(libc::syscall(
            libc::SYS_capset,
            &header as *const CapHeader,
            empty.as_ptr(),
        ) as libc::c_int)?;
        header = cap_header();
        let mut current = [CapData::default(); 2];
        check(libc::syscall(
            libc::SYS_capget,
            &header as *const CapHeader,
            current.as_mut_ptr(),
        ) as libc::c_int)?;
        if current
            .iter()
            .any(|set| set.effective != 0 || set.permitted != 0 || set.inheritable != 0)
        {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }

        // 5. No new privilege for any later exec, then die with the parent and prove it is alive.
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        check(libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        ))?;
        if libc::getppid() != demotion.parent {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Unprivileged child
// ---------------------------------------------------------------------------------------------

/// Internal child entry. Only reachable with an inherited private channel, which is also the only
/// proof of who the peer is: [`ipc::Channel::from_inherited`] refuses anything else.
///
/// # Safety
/// `fd` must be the descriptor the manager passed on the command line and must not be owned by any
/// other Rust value in this process.
pub(crate) unsafe fn child(fd: RawFd, config: &Path, permit: Option<&Path>) -> Result<()> {
    verify_demotion()?;
    // SAFETY: the caller guarantees the descriptor is this process's own inherited channel.
    let channel = unsafe { ipc::Channel::from_inherited(fd)? };
    super::runtime::run_host_child(config, permit, Client::new(channel), false)
}

/// The child re-reads its real kernel credentials instead of trusting the manager's intentions.
fn verify_demotion() -> Result<()> {
    // SAFETY: every call below returns this process's own credentials and takes no arguments.
    let (uid, euid, gid, egid, parent) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
            libc::getppid(),
        )
    };
    if uid == 0 || euid == 0 || gid == 0 || egid == 0 {
        return Err(Error::Invalid("HOST_CHILD_PRIVILEGED"));
    }
    if uid != euid || gid != egid || parent <= 0 {
        return Err(Error::Invalid("HOST_CHILD_IDENTITY"));
    }
    // A user namespace may wrap this process, so the mapping itself is not a requirement. The
    // real/effective/saved identities, empty capability sets and `NoNewPrivs` below still prove
    // the kernel state this entry depends on; the private channel proves the peer.
    let status = std::fs::read_to_string("/proc/self/status")?;
    let field = |name: &str| -> Option<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    for capability in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        match field(capability) {
            Some(value) if value.bytes().all(|byte| byte == b'0') && !value.is_empty() => {}
            _ => return Err(Error::Invalid("HOST_CHILD_CAPABILITIES")),
        }
    }
    if field("NoNewPrivs:") != Some("1") {
        return Err(Error::Invalid("HOST_CHILD_NO_NEW_PRIVS"));
    }
    // Real, effective and saved identities must all be the one unprivileged identity.
    for name in ["Uid:", "Gid:"] {
        let mut values = field(name)
            .ok_or(Error::Invalid("HOST_CHILD_IDENTITY"))?
            .split_whitespace();
        let first = values.next().ok_or(Error::Invalid("HOST_CHILD_IDENTITY"))?;
        if values.any(|value| value != first) {
            return Err(Error::Invalid("HOST_CHILD_IDENTITY"));
        }
    }
    Ok(())
}

/// One exact view, used to prove a confirmation really describes the current request.
#[derive(Clone, PartialEq, Eq)]
struct View {
    version: u64,
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<IpAddr>,
    endpoints: BTreeSet<IpAddr>,
}

#[derive(Clone, PartialEq, Eq)]
enum Request {
    Apply(View),
    Fence,
}

enum Reply {
    Tun {
        name: String,
        index: u32,
        vnet_hdr: u32,
    },
    Ready {
        name: String,
        index: u32,
        vnet_hdr: u32,
    },
    Applied {
        version: u64,
        matched: bool,
    },
    Fenced,
    Stopped,
    Error,
}

impl Reply {
    fn parse(value: &Value) -> Result<Self> {
        let map = value.as_object().ok_or_else(malformed)?;
        let op = map
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(malformed)?;
        match op {
            "tun" => {
                exact(map, &["op", "name", "index", "vnet_hdr"])?;
                Ok(Reply::Tun {
                    name: text(map, "name")?.to_owned(),
                    index: u32::try_from(number(map, "index")?).map_err(|_| malformed())?,
                    vnet_hdr: declared_vnet_hdr(map)?,
                })
            }
            "ready" => {
                exact(map, &["op", "name", "index", "vnet_hdr"])?;
                Ok(Reply::Ready {
                    name: text(map, "name")?.to_owned(),
                    index: u32::try_from(number(map, "index")?).map_err(|_| malformed())?,
                    vnet_hdr: declared_vnet_hdr(map)?,
                })
            }
            "applied" => {
                exact(map, &["op", "version", "matched"])?;
                Ok(Reply::Applied {
                    version: number(map, "version")?,
                    matched: map
                        .get("matched")
                        .and_then(Value::as_bool)
                        .ok_or_else(malformed)?,
                })
            }
            "fenced" => {
                exact(map, &["op"])?;
                Ok(Reply::Fenced)
            }
            "stopped" => {
                exact(map, &["op"])?;
                Ok(Reply::Stopped)
            }
            "error" => {
                exact(map, &["op"])?;
                Ok(Reply::Error)
            }
            _ => Err(Error::Invalid("HOST_HELPER_PROTOCOL")),
        }
    }
}

/// What the child has already had confirmed, so an unchanged view costs no request at all.
#[derive(Clone, PartialEq, Eq)]
enum Confirmed {
    View(View),
    Fenced,
}

enum State {
    Ready(ipc::Channel),
    Busy {
        job: tokio::task::JoinHandle<Result<(ipc::Channel, Reply)>>,
        request: Request,
    },
    Failed,
}

/// The child's handle on the manager. At most one request is in flight, the deadline is taken when
/// the request is *submitted* (so queueing is inside the budget), and any failure is permanent.
pub(crate) struct Client {
    state: State,
    confirmed: Option<Confirmed>,
    acquired: bool,
    finished: bool,
}

impl Client {
    fn new(channel: ipc::Channel) -> Self {
        Self {
            state: State::Ready(channel),
            confirmed: None,
            acquired: false,
            finished: false,
        }
    }

    /// Runs the whole handshake inside one 5 s window, then hands back the single device.
    pub(crate) fn acquire(&mut self) -> Result<Tun> {
        if self.acquired {
            return Err(Error::Invalid("HOST_TUN_ALREADY_ACQUIRED"));
        }
        self.acquired = true;
        let State::Ready(channel) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::Invalid("HOST_HELPER_FAILED"));
        };
        let mut channel = channel;
        match handshake(&mut channel) {
            Ok(tun) => {
                self.state = State::Ready(channel);
                Ok(tun)
            }
            // A failed handover leaves the instance dead; there is no second attempt.
            Err(error) => Err(error),
        }
    }

    /// `Ok(true)` only when the manager confirmed exactly this version and content. Anything still
    /// in flight is `Ok(false)`; nothing here waits, so the Node owner is never blocked.
    pub(crate) fn apply(
        &mut self,
        desired: &Desired,
        endpoints: &BTreeSet<IpAddr>,
    ) -> Result<bool> {
        let view = View {
            version: desired.version,
            addresses: desired.addresses.clone(),
            routes: desired.routes.clone(),
            endpoints: endpoints.clone(),
        };
        self.check_health()?;
        if self.confirmed == Some(Confirmed::View(view.clone())) {
            return Ok(true);
        }
        if let Some((request, reply)) = self.settle()?
            && let Request::Apply(sent) = &request
            && let Reply::Applied { version, matched } = &reply
            && *matched
            && *version == sent.version
            && *sent == view
        {
            self.confirmed = Some(Confirmed::View(view));
            return Ok(true);
        }
        if matches!(self.state, State::Ready(_)) {
            self.issue(Request::Apply(view))?;
        }
        Ok(false)
    }

    /// Withdraws every installed view without changing which version was accepted.
    pub(crate) fn fence(&mut self) -> Result<bool> {
        self.check_health()?;
        if self.confirmed == Some(Confirmed::Fenced) {
            return Ok(true);
        }
        if let Some((request, reply)) = self.settle()?
            && matches!(request, Request::Fence)
            && matches!(reply, Reply::Fenced)
        {
            self.confirmed = Some(Confirmed::Fenced);
            return Ok(true);
        }
        if matches!(self.state, State::Ready(_)) {
            self.issue(Request::Fence)?;
        }
        Ok(false)
    }

    /// Waits for the real blocking job, tells the manager it is stopping, and only then returns so
    /// the caller may close the device. Never completed by `abort` or a dropped handle.
    pub(crate) async fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let state = std::mem::replace(&mut self.state, State::Failed);
        let channel = match state {
            State::Ready(channel) => channel,
            State::Busy { job, request } => match job.await {
                Ok(Ok((channel, reply))) => {
                    check_reply(&request, &reply)?;
                    channel
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => return Err(Error::Invalid("HOST_HELPER_FAILED")),
            },
            State::Failed => return Err(Error::Invalid("HOST_HELPER_FAILED")),
        };
        let (deadline, ns) = request_deadline()?;
        channel.send(&json!({"op":"stopping","deadline_ns":ns}), None, deadline)?;
        let (reply, fd) = channel.recv(deadline)?;
        no_descriptor(fd)?;
        match Reply::parse(&reply)? {
            Reply::Stopped => {
                self.finished = true;
                Ok(())
            }
            Reply::Error => Err(Error::Invalid("HOST_HELPER_REFUSED")),
            _ => Err(Error::Invalid("HOST_HELPER_PROTOCOL")),
        }
    }

    fn check_health(&mut self) -> Result<()> {
        match &self.state {
            State::Ready(channel) => {
                if let Err(error) = channel.check_alive() {
                    self.state = State::Failed;
                    self.confirmed = None;
                    return Err(error);
                }
            }
            State::Busy { .. } => {}
            State::Failed => return Err(Error::Invalid("HOST_HELPER_FAILED")),
        }
        Ok(())
    }

    fn settle(&mut self) -> Result<Option<(Request, Reply)>> {
        let finished = match &mut self.state {
            State::Busy { job, .. } => poll_finished(job),
            _ => return Ok(None),
        };
        let Some(result) = finished else {
            return Ok(None);
        };
        let State::Busy { request, .. } = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::Invalid("HOST_HELPER_FAILED"));
        };
        let (channel, reply) = match result {
            Ok(Ok(pair)) => pair,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(Error::Invalid("HOST_HELPER_FAILED")),
        };
        check_reply(&request, &reply)?;
        channel.check_alive()?;
        self.state = State::Ready(channel);
        Ok(Some((request, reply)))
    }

    fn issue(&mut self, request: Request) -> Result<()> {
        // The deadline starts now, so the blocking pool's queueing is inside the same budget.
        let (deadline, ns) = request_deadline()?;
        let message = match &request {
            Request::Apply(view) => json!({
                "op":"apply",
                "version":view.version,
                "addresses":view.addresses,
                "routes":view.routes,
                "endpoints":view.endpoints,
                "deadline_ns":ns,
            }),
            Request::Fence => json!({"op":"fence","deadline_ns":ns}),
        };
        let State::Ready(channel) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::Invalid("HOST_HELPER_BUSY"));
        };
        self.confirmed = None;
        let job = tokio::task::spawn_blocking(move || exchange(channel, message, deadline));
        self.state = State::Busy { job, request };
        Ok(())
    }
}

/// A confirmation only counts when it names this exact request. The read-side frame format needs
/// no check here: `applied` and `fenced` carry no format field, and the two handover replies were
/// already compared with the declared value in [`handshake`].
fn check_reply(request: &Request, reply: &Reply) -> Result<()> {
    match (request, reply) {
        (Request::Apply(view), Reply::Applied { version, matched })
            if *version == view.version && *matched =>
        {
            Ok(())
        }
        (Request::Fence, Reply::Fenced) => Ok(()),
        (_, Reply::Error) => Err(Error::Invalid("HOST_HELPER_REFUSED")),
        _ => Err(Error::Invalid("HOST_HELPER_PROTOCOL")),
    }
}

/// Polls an already finished handle exactly once, without blocking or needing a runtime.
fn poll_finished<T>(
    handle: &mut tokio::task::JoinHandle<T>,
) -> Option<std::result::Result<T, tokio::task::JoinError>> {
    if !handle.is_finished() {
        return None;
    }
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::future::Future::poll(std::pin::Pin::new(handle), &mut context) {
        std::task::Poll::Ready(result) => Some(result),
        std::task::Poll::Pending => None,
    }
}

/// One bounded request/reply pair on the private channel. Runs on a blocking thread.
fn exchange(
    channel: ipc::Channel,
    message: Value,
    deadline: Instant,
) -> Result<(ipc::Channel, Reply)> {
    channel.send(&message, None, deadline)?;
    let (reply, fd) = channel.recv(deadline)?;
    no_descriptor(fd)?;
    Ok((channel, Reply::parse(&reply)?))
}

/// Preflight, device handover and acknowledgement inside one shared 5 s window. The read-side
/// frame format makes a round trip in both directions and must agree with the descriptor.
fn handshake(channel: &mut ipc::Channel) -> Result<Tun> {
    let deadline = Instant::now() + TIMEOUT;
    let ns = monotonic_ns()?.checked_add(TIMEOUT_NS).ok_or_else(clock)?;
    channel.send(
        &json!({"op":"preflight_ready","deadline_ns":ns}),
        None,
        deadline,
    )?;
    let (reply, fd) = channel.recv(deadline)?;
    let Reply::Tun {
        name,
        index,
        vnet_hdr,
    } = Reply::parse(&reply)?
    else {
        return Err(Error::Invalid("HOST_HELPER_PROTOCOL"));
    };
    let fd = fd.ok_or(Error::Invalid("HOST_TUN_HANDOFF_MISSING"))?;
    // The decoder already refused every value but the two declared formats, so this is the whole
    // translation from the wire value to the descriptor's expected layout.
    let gso = vnet_hdr == VNET_HDR;
    // The exact descriptor is re-verified: TUN flags, name, ifindex, O_NONBLOCK and close-on-exec,
    // plus the declared read-side format.
    let tun = Tun::from_host_file(File::from(fd), &name, index, gso)?;
    channel.send(
        &json!({
            "op":"tun_received",
            "name":name,
            "index":index,
            "vnet_hdr":vnet_hdr,
            "deadline_ns":ns,
        }),
        None,
        deadline,
    )?;
    let (reply, fd) = channel.recv(deadline)?;
    no_descriptor(fd)?;
    match Reply::parse(&reply)? {
        Reply::Ready {
            name: ready,
            index: ready_index,
            vnet_hdr: ready_vnet_hdr,
        } if ready == name && ready_index == index && ready_vnet_hdr == vnet_hdr => Ok(tun),
        _ => Err(Error::Invalid("HOST_HELPER_PROTOCOL")),
    }
}

// ---------------------------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------------------------

/// One validated child request, with the deadline the manager will actually dispatch under.
enum Frame {
    Preflight,
    TunReceived {
        name: String,
        index: u32,
        /// The read-side format the child actually validated on the handed-over descriptor.
        vnet_hdr: u32,
    },
    Apply {
        desired: Desired,
        endpoints: BTreeSet<IpAddr>,
    },
    Fence,
    Stopping,
}

impl Frame {
    /// Trust boundary: the object shape, the operation, every value and the deadline are checked
    /// before anything is dispatched. Duplicate set members and extra fields are refused.
    fn parse(value: &Value) -> Result<(Self, Instant)> {
        let map = value.as_object().ok_or_else(malformed)?;
        let op = map
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(malformed)?;
        let now = monotonic_ns()?;
        let deadline = deadline_from(number(map, "deadline_ns")?, now)?;
        let frame = match op {
            "preflight_ready" => {
                exact(map, &["op", "deadline_ns"])?;
                Frame::Preflight
            }
            "tun_received" => {
                exact(map, &["op", "name", "index", "vnet_hdr", "deadline_ns"])?;
                Frame::TunReceived {
                    name: text(map, "name")?.to_owned(),
                    index: u32::try_from(number(map, "index")?).map_err(|_| malformed())?,
                    vnet_hdr: declared_vnet_hdr(map)?,
                }
            }
            "apply" => {
                exact(
                    map,
                    &[
                        "op",
                        "version",
                        "addresses",
                        "routes",
                        "endpoints",
                        "deadline_ns",
                    ],
                )?;
                let desired = Desired {
                    version: number(map, "version")?,
                    addresses: addresses(map, "addresses")?,
                    routes: addresses(map, "routes")?,
                };
                if desired.addresses.len() > MAX_ENTRIES || desired.routes.len() > MAX_ENTRIES {
                    return Err(Error::Invalid("HOST_FRAME_TOO_LARGE"));
                }
                Frame::Apply {
                    desired,
                    endpoints: addresses(map, "endpoints")?,
                }
            }
            "fence" => {
                exact(map, &["op", "deadline_ns"])?;
                Frame::Fence
            }
            "stopping" => {
                exact(map, &["op", "deadline_ns"])?;
                Frame::Stopping
            }
            // No shell, argv, path or interface request exists at all.
            _ => return Err(Error::Invalid("HOST_FRAME_OP")),
        };
        Ok((frame, deadline))
    }
}

/// Both directions are exact: a missing or an unknown field is the same refusal.
fn exact(map: &Map<String, Value>, allowed: &[&str]) -> Result<()> {
    if map.len() != allowed.len() || map.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(malformed());
    }
    Ok(())
}

fn number(map: &Map<String, Value>, key: &str) -> Result<u64> {
    map.get(key).and_then(Value::as_u64).ok_or_else(malformed)
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    map.get(key).and_then(Value::as_str).ok_or_else(malformed)
}

/// The declared read-side frame format. Only a plain device and a `virtio_net_hdr` device exist,
/// so every other number is a malformed frame instead of a layout the receiver would guess at.
fn declared_vnet_hdr(map: &Map<String, Value>) -> Result<u32> {
    match u32::try_from(number(map, "vnet_hdr")?).map_err(|_| malformed())? {
        0 => Ok(0),
        VNET_HDR => Ok(VNET_HDR),
        _ => Err(malformed()),
    }
}

/// Bounded, typed and duplicate-free. A repeated member is a malformed frame, not a shorter set.
fn addresses(map: &Map<String, Value>, key: &str) -> Result<BTreeSet<IpAddr>> {
    let values = map
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(malformed)?;
    if values.len() > MAX_ENTRIES {
        return Err(Error::Invalid("HOST_FRAME_TOO_LARGE"));
    }
    let mut set = BTreeSet::new();
    for value in values {
        let address: IpAddr = value
            .as_str()
            .ok_or_else(malformed)?
            .parse()
            .map_err(|_| malformed())?;
        if !set.insert(address) {
            return Err(Error::Invalid("HOST_FRAME_DUPLICATE"));
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires Linux unprivileged user namespaces and util-linux"]
    fn a_demoted_child_can_run_in_a_mapped_user_namespace() {
        const PARENT_NS: &str = "BEE_TEST_PARENT_USER_NAMESPACE";
        let this_ns = std::fs::read_link("/proc/self/ns/user").unwrap();
        if let Some(parent_ns) = std::env::var_os(PARENT_NS) {
            assert_ne!(this_ns.as_os_str(), parent_ns);
            verify_demotion().unwrap();
            return;
        }
        let status = std::process::Command::new("unshare")
            .args([
                "--user",
                "--keep-caps",
                "--map-user=65534",
                "--map-group=65534",
                "--",
                "setpriv",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--no-new-privs",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "service::host::tests::a_demoted_child_can_run_in_a_mapped_user_namespace",
            ])
            .env(PARENT_NS, this_ns)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn ips(values: &[&str]) -> BTreeSet<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    /// Runs one blocking runtime for a single test body; `sync` deliberately spawns no helper.
    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .expect("test runtime")
            .block_on(future)
    }

    fn desired(version: u64, addresses: &[&str], routes: &[&str]) -> Desired {
        Desired {
            version,
            addresses: ips(addresses),
            routes: ips(routes),
        }
    }

    fn live() -> u64 {
        monotonic_ns().unwrap() + TIMEOUT_NS
    }

    #[test]
    fn a_refusal_cannot_send_after_the_original_deadline() {
        let (mut manager, client) = ipc::Channel::pair().unwrap();
        let result = refuse(
            &mut manager,
            Error::Invalid("HOST_TEST_REFUSAL"),
            Instant::now(),
        );
        assert!(matches!(result, Err(Error::Invalid("HOST_TEST_REFUSAL"))));
        assert!(matches!(
            client.recv(Instant::now() + Duration::from_millis(20)),
            Err(Error::Invalid("HOST_IPC_TIMEOUT"))
        ));
    }

    #[test]
    fn frames_accept_exactly_the_five_child_operations() {
        let frame = json!({"op":"preflight_ready","deadline_ns":live()});
        assert!(matches!(Frame::parse(&frame).unwrap().0, Frame::Preflight));
        let frame =
            json!({"op":"tun_received","name":"bee0","index":4,"vnet_hdr":0,"deadline_ns":live()});
        assert!(matches!(
            Frame::parse(&frame).unwrap().0,
            Frame::TunReceived {
                index: 4,
                vnet_hdr: 0,
                ..
            }
        ));
        let frame =
            json!({"op":"tun_received","name":"bee0","index":4,"vnet_hdr":10,"deadline_ns":live()});
        assert!(matches!(
            Frame::parse(&frame).unwrap().0,
            Frame::TunReceived {
                index: 4,
                vnet_hdr: 10,
                ..
            }
        ));
        let frame = json!({"op":"fence","deadline_ns":live()});
        assert!(matches!(Frame::parse(&frame).unwrap().0, Frame::Fence));
        let frame = json!({"op":"stopping","deadline_ns":live()});
        assert!(matches!(Frame::parse(&frame).unwrap().0, Frame::Stopping));
    }

    #[test]
    fn only_the_two_declared_frame_formats_cross_the_channel() {
        // Both directions declare the same two values: a plain device and virtio_net_hdr.
        for value in [0, 10] {
            let frame = json!({
                "op":"tun_received","name":"bee0","index":4,
                "vnet_hdr":value,"deadline_ns":live(),
            });
            assert!(Frame::parse(&frame).is_ok(), "{value}");
            for op in ["tun", "ready"] {
                let reply = json!({"op":op,"name":"bee0","index":4,"vnet_hdr":value});
                assert!(Reply::parse(&reply).is_ok(), "{op} {value}");
            }
        }
        // A missing, mistyped or undeclared format is refused instead of being guessed at.
        for value in [
            json!(-1),
            json!(1),
            json!(4),
            json!(12),
            json!(20),
            json!("10"),
            json!(null),
        ] {
            let frame = json!({
                "op":"tun_received","name":"bee0","index":4,
                "vnet_hdr":value,"deadline_ns":live(),
            });
            assert!(matches!(
                Frame::parse(&frame),
                Err(Error::Invalid("HOST_FRAME_MALFORMED"))
            ));
            for op in ["tun", "ready"] {
                let reply = json!({"op":op,"name":"bee0","index":4,"vnet_hdr":value});
                assert!(matches!(
                    Reply::parse(&reply),
                    Err(Error::Invalid("HOST_FRAME_MALFORMED"))
                ));
            }
        }
        // The field is mandatory in both directions, never a default.
        let absent = json!({"op":"tun_received","name":"bee0","index":4,"deadline_ns":live()});
        assert!(Frame::parse(&absent).is_err());
        for op in ["tun", "ready"] {
            assert!(Reply::parse(&json!({"op":op,"name":"bee0","index":4})).is_err());
        }
    }

    #[test]
    fn unknown_operations_and_extra_fields_are_refused() {
        for refused in [
            json!({"op":"shell","deadline_ns":live()}),
            json!({"op":"exec","deadline_ns":live()}),
            json!({"op":"<empty>","deadline_ns":live()}),
            json!({"op":"preflight_ready","deadline_ns":live(),"path":"/bin/sh"}),
            json!({"op":"preflight_ready"}),
            json!({"op":"fence","deadline_ns":live(),"name":"bee0"}),
            json!({"op":"stopping","deadline_ns":live(),"signal":9}),
            // The frame format belongs to the handover, not to a later request.
            json!({"op":"fence","deadline_ns":live(),"vnet_hdr":10}),
            json!({"deadline_ns":live()}),
            json!([]),
            json!("preflight_ready"),
        ] {
            let error = Frame::parse(&refused).err().expect("frame must be refused");
            assert!(matches!(
                error,
                Error::Invalid("HOST_FRAME_OP") | Error::Invalid("HOST_FRAME_MALFORMED")
            ));
        }
    }

    #[test]
    fn apply_frames_are_bounded_typed_and_duplicate_free() {
        let frame = json!({
            "op":"apply","version":3,
            "addresses":["10.64.0.1","fd00::1"],
            "routes":["10.64.0.2"],
            "endpoints":["192.0.2.7"],
            "deadline_ns":live(),
        });
        let (frame, _) = Frame::parse(&frame).unwrap();
        let Frame::Apply { desired, endpoints } = frame else {
            panic!("apply frame expected")
        };
        assert_eq!(desired.version, 3);
        assert_eq!(desired.addresses, ips(&["10.64.0.1", "fd00::1"]));
        assert_eq!(desired.routes, ips(&["10.64.0.2"]));
        assert_eq!(endpoints, ips(&["192.0.2.7"]));

        for refused in [
            // A repeated member must not silently collapse into a shorter view.
            json!({"op":"apply","version":1,"addresses":["10.64.0.1","10.64.0.1"],"routes":[],"endpoints":[],"deadline_ns":live()}),
            json!({"op":"apply","version":1,"addresses":["not-an-address"],"routes":[],"endpoints":[],"deadline_ns":live()}),
            json!({"op":"apply","version":1,"addresses":[7],"routes":[],"endpoints":[],"deadline_ns":live()}),
            json!({"op":"apply","version":-1,"addresses":[],"routes":[],"endpoints":[],"deadline_ns":live()}),
            json!({"op":"apply","version":1,"addresses":[],"routes":[],"endpoints":[],"deadline_ns":live(),"interface":"eth0"}),
            json!({"op":"apply","version":1,"addresses":[],"routes":[],"deadline_ns":live()}),
            json!({"op":"apply","addresses":[],"routes":[],"endpoints":[],"deadline_ns":live()}),
        ] {
            assert!(Frame::parse(&refused).is_err(), "{refused}");
        }

        // 512 entries are accepted, 513 are refused.
        let full: Vec<String> = (0..MAX_ENTRIES)
            .map(|index| format!("10.64.{}.{}", index / 256, index % 256))
            .collect();
        let accepted = json!({"op":"apply","version":1,"addresses":full.clone(),"routes":[],"endpoints":[],"deadline_ns":live()});
        assert!(Frame::parse(&accepted).is_ok());
        let mut over = full;
        over.push("10.65.0.1".to_owned());
        let refused = json!({"op":"apply","version":1,"addresses":over,"routes":[],"endpoints":[],"deadline_ns":live()});
        assert!(matches!(
            Frame::parse(&refused),
            Err(Error::Invalid("HOST_FRAME_TOO_LARGE"))
        ));
    }

    #[test]
    fn deadlines_are_shared_and_an_expired_request_is_refused() {
        // A child deadline beyond the manager's own window is clamped, never extended.
        let now = monotonic_ns().unwrap();
        let far = now.saturating_add(3_600_000_000_000);
        let clamped = deadline_from(far, now).unwrap();
        assert!(clamped <= Instant::now() + TIMEOUT);
        // An already reached deadline is refused before any dispatch.
        for expired in [now, now.saturating_sub(1), 0] {
            assert!(matches!(
                deadline_from(expired, now),
                Err(Error::Invalid("HOST_IPC_DEADLINE"))
            ));
        }
        let frame = json!({"op":"fence","deadline_ns":now.saturating_sub(1)});
        assert!(matches!(
            Frame::parse(&frame),
            Err(Error::Invalid("HOST_IPC_DEADLINE"))
        ));
        // Both directions must stay exact about the field.
        let frame = json!({"op":"fence","deadline_ns":"100"});
        assert!(Frame::parse(&frame).is_err());
    }

    #[test]
    fn only_the_expired_stop_budget_changes_the_timeout_reason() {
        let now = Instant::now();
        let stop = now - Duration::from_secs(1);
        let earlier = stop - Duration::from_secs(1);
        for code in ["HOST_IP_DEADLINE", "HOST_IPC_DEADLINE", "HOST_IPC_TIMEOUT"] {
            assert!(matches!(
                stop_timeout(Error::Invalid(code), stop, Some(stop)),
                Error::Invalid("HOST_HELPER_STOPPING")
            ));
            assert!(matches!(
                stop_timeout(Error::Invalid(code), earlier, Some(stop)),
                Error::Invalid(original) if original == code
            ));
        }
        assert!(matches!(
            stop_timeout(Error::Invalid("HOST_ROUTE_CONFLICT"), stop, Some(stop)),
            Error::Invalid("HOST_ROUTE_CONFLICT")
        ));
    }

    #[test]
    fn reaped_children_keep_their_status_and_cannot_be_signalled_again() {
        let process = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = ManagedChild {
            child: process,
            exited: None,
        };
        let status = child.finish().unwrap();
        assert!(status.success());
        assert_eq!(child.status().unwrap(), Some(status));
        assert_eq!(child.finish().unwrap(), status);
        assert!(child.signal(libc::SIGTERM).is_ok());
    }

    #[test]
    fn the_client_keeps_one_request_in_flight_and_confirms_only_a_matching_view() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let (side, parent) = ipc::Channel::pair().unwrap();
        let applies = Arc::new(AtomicUsize::new(0));
        let fences = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let (counted, counted_fences, counted_stops) =
            (applies.clone(), fences.clone(), stops.clone());
        let deadline = Instant::now() + TIMEOUT;
        // The manager side runs on its own thread because both sides block on this channel. It
        // echoes the submitted version, so only the client's own bookkeeping decides a match.
        let manager = std::thread::spawn(move || {
            loop {
                let Ok((frame, fd)) = parent.recv(deadline) else {
                    return;
                };
                assert!(fd.is_none());
                match frame["op"].as_str() {
                    Some("apply") => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(frame["endpoints"], json!(["192.0.2.7"]));
                        parent
                            .send(
                                &json!({"op":"applied","version":frame["version"],"matched":true}),
                                None,
                                deadline,
                            )
                            .unwrap();
                    }
                    Some("fence") => {
                        counted_fences.fetch_add(1, Ordering::SeqCst);
                        parent
                            .send(&json!({"op":"fenced"}), None, deadline)
                            .unwrap();
                    }
                    Some("stopping") => {
                        counted_stops.fetch_add(1, Ordering::SeqCst);
                        // The acknowledgement is what allows the child to close the device.
                        parent
                            .send(&json!({"op":"stopped"}), None, deadline)
                            .unwrap();
                        return;
                    }
                    other => panic!("unexpected frame {other:?}"),
                }
            }
        });
        async fn settle(mut check: impl FnMut() -> bool) -> bool {
            for _ in 0..200 {
                if check() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
        block_on(async {
            let mut client = Client::new(side);
            let view = desired(2, &["10.64.0.1"], &["10.64.0.2"]);
            let endpoints = ips(&["192.0.2.7"]);
            // The first call only issues the request; it cannot already be confirmed.
            assert!(!client.apply(&view, &endpoints).unwrap());
            // One request in flight: a different view issues nothing and stays pending.
            assert!(
                !client
                    .apply(&desired(3, &["10.64.0.1"], &["10.64.0.2"]), &endpoints)
                    .unwrap()
            );
            let sync = settle(Box::new(|| {
                client.apply(&view, &endpoints).unwrap_or(false)
            }));
            assert!(sync.await, "the matching view was never confirmed");
            // A confirmed view costs no request: the frame count stays put.
            let confirmed_frames = applies.load(Ordering::SeqCst);
            assert!(client.apply(&view, &endpoints).unwrap());
            assert_eq!(applies.load(Ordering::SeqCst), confirmed_frames);

            // A fence is one request, remembered once confirmed.
            assert!(!client.fence().unwrap());
            assert!(
                client.confirmed.is_none(),
                "pending withdrawal must invalidate the old allow view"
            );
            let sync = settle(Box::new(|| client.fence().unwrap_or(false)));
            assert!(sync.await, "the fence was never acknowledged");
            assert_eq!(fences.load(Ordering::SeqCst), 1);
            assert!(client.fence().unwrap());
            assert_eq!(fences.load(Ordering::SeqCst), 1);

            // A fence withdrew the installed view, so the same view is materialized again.
            assert!(!client.apply(&view, &endpoints).unwrap());
            let sync = settle(Box::new(|| {
                client.apply(&view, &endpoints).unwrap_or(false)
            }));
            assert!(sync.await, "the view was not re-materialized after a fence");
            assert!(applies.load(Ordering::SeqCst) > confirmed_frames);

            // Stopping is acknowledged before the caller may close the only device.
            client.finish().await.unwrap();
            assert_eq!(stops.load(Ordering::SeqCst), 1);
        });
        manager.join().unwrap();
    }

    #[test]
    fn a_cached_route_confirmation_is_not_reused_after_the_helper_exits() {
        let (server, channel) = ipc::Channel::pair().unwrap();
        let mut client = Client::new(channel);
        client.confirmed = Some(Confirmed::Fenced);
        assert!(client.fence().unwrap());
        drop(server);
        assert!(matches!(
            client.fence(),
            Err(Error::Invalid("HOST_IPC_CLOSED"))
        ));
        assert!(client.confirmed.is_none());
        assert!(matches!(
            client.fence(),
            Err(Error::Invalid("HOST_HELPER_FAILED"))
        ));
    }

    #[test]
    fn a_refusal_or_a_mismatched_reply_ends_the_client_permanently() {
        for reply in [
            json!({"op":"error"}),
            // A reply that names another version cannot confirm the request that is in flight.
            json!({"op":"applied","version":99,"matched":true}),
            json!({"op":"applied","version":1,"matched":false}),
            // Neither can a reply for another operation.
            json!({"op":"fenced"}),
        ] {
            let (side, parent) = ipc::Channel::pair().unwrap();
            let deadline = Instant::now() + TIMEOUT;
            let refusal = reply.clone();
            let manager = std::thread::spawn(move || {
                let (frame, _) = parent.recv(deadline).unwrap();
                assert_eq!(frame["op"], json!("apply"));
                parent.send(&refusal, None, deadline).unwrap();
                // A failed request closes its channel; it is never retried.
                assert!(matches!(
                    parent.recv(Instant::now() + Duration::from_millis(300)),
                    Err(Error::Invalid("HOST_IPC_CLOSED"))
                ));
            });
            block_on(async {
                let mut client = Client::new(side);
                let view = desired(1, &["10.64.0.1"], &[]);
                assert!(!client.apply(&view, &BTreeSet::new()).unwrap());
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(client.apply(&view, &BTreeSet::new()).is_err(), "{reply}");
                // Sticky: later calls report the failure instead of issuing a new request.
                assert!(client.apply(&view, &BTreeSet::new()).is_err());
                assert!(client.fence().is_err());
                assert!(client.finish().await.is_err());
                assert!(
                    client.finish().await.is_err(),
                    "a failed stop cannot become a successful retry"
                );
            });
            manager.join().unwrap();
        }
    }
}
