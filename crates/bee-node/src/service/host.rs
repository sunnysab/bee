//! 普通宿主入口：非特权成员使用 TUN，网络助手管理接口、地址、路由和管理员启用的共存规则。
//!
//! `bee member run --mode host` 通过匿名 socketpair 启动并监督降权子进程。systemd 入口由系统服务管理器
//! 接受有名 SOCK_SEQPACKET 连接，成员与助手各自核验对端身份，然后走同一份协议与路由策略。
//! 助手不打开成员身份、票据或持久状态；只有握手与有界地址/路由请求经过该通道。
//!
//! Protocol, exactly these five child operations and nothing else:
//!
//! | child -> parent | fields |
//! | --- | --- |
//! | `preflight_ready` | `deadline_ns` |
//! | `tun_received` | `name`, `index`, `vnet_hdr`, `deadline_ns` |
//! | `apply` | `version`, `addresses`, `routes`, `masquerade`, `forward`, `endpoints`, `deadline_ns` |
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
//! A prefix set is encoded as a count followed by `family(1) + prefix_len(1) + address(4|16)`;
//! an address set keeps `family(1) + address(4|16)`. Both are compact binary, never text, and a
//! frame carrying three maximal prefix sets still fits the 64 KiB record limit. `forward` is a
//! single byte that must be 0 or 1.
//!
//! `deadline_ns` is CLOCK_MONOTONIC nanoseconds. The parent never grants a fresh budget: it
//! dispatches with `min(child deadline, receive time + 5 s)` and refuses an already expired one.
//! No shell, argv, path or interface name is ever accepted.

pub(crate) mod guard;
mod ipc;
mod nat;
pub(crate) mod policy;
pub(crate) mod resource;

use crate::{
    management::routes::{Desired, Routes},
    tun::Tun,
};
use bee_core::{Error, Result};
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
const CHILD_MODE: &str = "__host-child";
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
    // 降权子进程通过前置检查后才创建资源。整个握手沿用子进程提交的截止时间。
    let ((frame, handshake), fd) = channel.recv(Instant::now() + TIMEOUT, Frame::parse)?;
    no_descriptor(fd)?;
    if !matches!(frame, Frame::Preflight) {
        return refuse(channel, Error::Invalid("HOST_HELPER_PROTOCOL"), handshake);
    }

    // 创建设备并安装宿主策略后，再把设备交给子进程。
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
        &Reply::Tun {
            name: name.clone(),
            index,
            vnet_hdr,
        }
        .encode()?,
        Some(file.as_raw_fd()),
        handshake,
    )?;
    let ((frame, _), fd) = channel.recv(handshake, Frame::parse)?;
    no_descriptor(fd)?;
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
        &Reply::Ready {
            name,
            index,
            vnet_hdr,
        }
        .encode()?,
        None,
        handshake,
    )?;

    // 设备交接完成后，开始处理有界请求并监督空闲连接。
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
        let ((frame, deadline), fd) = match channel.recv(
            stop_deadline.map_or(idle, |stop| stop.min(idle)),
            Frame::parse,
        ) {
            // No request within one idle period is a normal tick, not a failure.
            Err(Error::Invalid("HOST_IPC_TIMEOUT")) => continue,
            result => result?,
        };
        no_descriptor(fd)?;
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
                let applied: Result<Reply> = (|| {
                    routes.apply_host(&desired, &submitted, deadline)?;
                    let matched = routes.version() == Some(desired.version);
                    Ok(Reply::Applied {
                        version: desired.version,
                        matched,
                    })
                })();
                match applied {
                    Ok(reply) => {
                        endpoints = submitted;
                        channel
                            .send(&reply.encode()?, None, deadline)
                            .map_err(stop_error)?;
                    }
                    Err(error) => return refuse(channel, stop_error(error), deadline),
                }
            }
            Frame::Fence => match routes.fence_host(deadline) {
                Ok(()) => channel
                    .send(&Reply::Fenced.encode()?, None, deadline)
                    .map_err(stop_error)?,
                Err(error) => return refuse(channel, stop_error(error), deadline),
            },
            Frame::Stopping => {
                channel
                    .send(&Reply::Stopped.encode()?, None, deadline)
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
    let _ = channel.send(&Reply::Error.encode()?, None, deadline);
    Err(error)
}

/// A child that exits may have sent `stopping` immediately before: one bounded last read tells the
/// two cases apart, so a normal stop is never reported as an abnormal one.
fn ended_without_stop(channel: &mut ipc::Channel, child: &mut ManagedChild) -> Result<()> {
    let clean = matches!(
        channel.recv(Instant::now() + IDLE, Frame::parse),
        Ok(((Frame::Stopping, _), None))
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
    routes: BTreeSet<bee_core::routing::CidrPrefix>,
    masquerade: BTreeSet<bee_core::routing::CidrPrefix>,
    forward: bool,
    endpoints: BTreeSet<IpAddr>,
}

#[derive(Clone, PartialEq, Eq)]
enum Request {
    Apply(View),
    Fence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(bytes, true)?;
        let reply = match decoder.op {
            0x81 | 0x82 => {
                let name = decoder.name()?;
                let index = decoder.u32("index")?;
                let vnet_hdr = decoder.vnet_hdr()?;
                if decoder.op == 0x81 {
                    Self::Tun {
                        name,
                        index,
                        vnet_hdr,
                    }
                } else {
                    Self::Ready {
                        name,
                        index,
                        vnet_hdr,
                    }
                }
            }
            0x83 => Self::Applied {
                version: decoder.u64("version")?,
                matched: match decoder.u8("matched")? {
                    0 => false,
                    1 => true,
                    _ => return Err(protocol(decoder.op, "matched", Fault::InvalidValue)),
                },
            },
            0x84 => Self::Fenced,
            0x85 => Self::Stopped,
            0x86 => Self::Error,
            _ => return Err(protocol(decoder.op, "op", Fault::UnknownOp)),
        };
        decoder.finish()?;
        Ok(reply)
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let op = match self {
            Self::Tun { .. } => 0x81,
            Self::Ready { .. } => 0x82,
            Self::Applied { .. } => 0x83,
            Self::Fenced => 0x84,
            Self::Stopped => 0x85,
            Self::Error => 0x86,
        };
        let mut encoder = Encoder::new(op);
        match self {
            Self::Tun {
                name,
                index,
                vnet_hdr,
            }
            | Self::Ready {
                name,
                index,
                vnet_hdr,
            } => {
                encoder.interface(name, *index, *vnet_hdr)?;
            }
            Self::Applied { version, matched } => {
                encoder.bytes.extend_from_slice(&version.to_be_bytes());
                encoder.bytes.push(u8::from(*matched));
            }
            Self::Fenced | Self::Stopped | Self::Error => {}
        }
        Ok(encoder.bytes)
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
            masquerade: desired.masquerade.clone(),
            forward: desired.forward,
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
        channel.send(&Frame::Stopping.encode(ns)?, None, deadline)?;
        let (reply, fd) = channel.recv(deadline, Reply::parse)?;
        no_descriptor(fd)?;
        match reply {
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
        let State::Ready(channel) = std::mem::replace(&mut self.state, State::Failed) else {
            return Err(Error::Invalid("HOST_HELPER_BUSY"));
        };
        self.confirmed = None;
        let message = match &request {
            Request::Apply(view) => {
                let desired = Desired {
                    version: view.version,
                    addresses: view.addresses.clone(),
                    routes: view.routes.clone(),
                    masquerade: view.masquerade.clone(),
                    forward: view.forward,
                };
                Encoder::apply(&desired, &view.endpoints, ns)?
            }
            Request::Fence => Frame::Fence.encode(ns)?,
        };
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
    message: Vec<u8>,
    deadline: Instant,
) -> Result<(ipc::Channel, Reply)> {
    channel.send(&message, None, deadline)?;
    let (reply, fd) = channel.recv(deadline, Reply::parse)?;
    no_descriptor(fd)?;
    Ok((channel, reply))
}

/// Preflight, device handover and acknowledgement inside one shared 5 s window. The read-side
/// frame format makes a round trip in both directions and must agree with the descriptor.
fn handshake(channel: &mut ipc::Channel) -> Result<Tun> {
    let deadline = Instant::now() + TIMEOUT;
    let ns = monotonic_ns()?.checked_add(TIMEOUT_NS).ok_or_else(clock)?;
    channel.send(&Frame::Preflight.encode(ns)?, None, deadline)?;
    let (reply, fd) = channel.recv(deadline, Reply::parse)?;
    let Reply::Tun {
        name,
        index,
        vnet_hdr,
    } = reply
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
        &Frame::TunReceived {
            name: name.clone(),
            index,
            vnet_hdr,
        }
        .encode(ns)?,
        None,
        deadline,
    )?;
    let (reply, fd) = channel.recv(deadline, Reply::parse)?;
    no_descriptor(fd)?;
    match reply {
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

/// One validated child request. Its dispatch deadline is returned separately by the decoder.
#[derive(Debug)]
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
    /// Decodes exactly one request, returning its clamped deadline outside the enum.
    fn parse(bytes: &[u8]) -> Result<(Self, Instant)> {
        let mut decoder = Decoder::new(bytes, false)?;
        let frame = match decoder.op {
            0x01 => Self::Preflight,
            0x02 => Self::TunReceived {
                name: decoder.name()?,
                index: decoder.u32("index")?,
                vnet_hdr: decoder.vnet_hdr()?,
            },
            0x03 => Self::Apply {
                desired: Desired {
                    version: decoder.u64("version")?,
                    addresses: decoder.set("addresses")?,
                    routes: decoder.prefixes("routes")?,
                    masquerade: decoder.prefixes("masquerade")?,
                    forward: decoder.flag("forward")?,
                },
                endpoints: decoder.set("endpoints")?,
            },
            0x04 => Self::Fence,
            0x05 => Self::Stopping,
            _ => return Err(protocol(decoder.op, "op", Fault::UnknownOp)),
        };
        let ns = decoder.u64("deadline_ns")?;
        decoder.finish()?;
        let deadline = deadline_from(ns, monotonic_ns()?)?;
        Ok((frame, deadline))
    }

    fn encode(&self, ns: u64) -> Result<Vec<u8>> {
        let op = match self {
            Self::Preflight => 0x01,
            Self::TunReceived { .. } => 0x02,
            Self::Apply { desired, endpoints } => {
                return Encoder::apply(desired, endpoints, ns);
            }
            Self::Fence => 0x04,
            Self::Stopping => 0x05,
        };
        let mut encoder = Encoder::new(op);
        if let Self::TunReceived {
            name,
            index,
            vnet_hdr,
        } = self
        {
            encoder.interface(name, *index, *vnet_hdr)?;
        }
        encoder.bytes.extend_from_slice(&ns.to_be_bytes());
        Ok(encoder.bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    UnknownOp,
    WrongDirection,
    Truncated,
    TrailingBytes,
    TooManyEntries,
    DuplicateAddress,
    InvalidFamily,
    InvalidName,
    InvalidUtf8,
    InvalidValue,
}

/// Structured wire errors retain the operation and field through the shared I/O error wrapper.
#[derive(Debug)]
struct ProtocolError {
    op: u8,
    field: &'static str,
    fault: Fault,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HOST_FRAME op=0x{:02x} field={}: {:?}",
            self.op, self.field, self.fault
        )
    }
}

impl std::error::Error for ProtocolError {}

fn protocol(op: u8, field: &'static str, fault: Fault) -> Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        ProtocolError { op, field, fault },
    )
    .into()
}

struct Decoder<'a> {
    op: u8,
    remaining: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8], reply: bool) -> Result<Self> {
        let (&op, remaining) = bytes
            .split_first()
            .ok_or_else(|| protocol(0, "op", Fault::Truncated))?;
        if !matches!(op, 0x01..=0x05 | 0x81..=0x86) {
            return Err(protocol(op, "op", Fault::UnknownOp));
        }
        if (op & 0xf0 == 0x80) != reply {
            return Err(protocol(op, "op", Fault::WrongDirection));
        }
        Ok(Self { op, remaining })
    }

    fn take(&mut self, count: usize, field: &'static str) -> Result<&'a [u8]> {
        let (value, remaining) = self
            .remaining
            .split_at_checked(count)
            .ok_or_else(|| protocol(self.op, field, Fault::Truncated))?;
        self.remaining = remaining;
        Ok(value)
    }

    fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N]> {
        let mut value = [0; N];
        value.copy_from_slice(self.take(N, field)?);
        Ok(value)
    }

    fn u8(&mut self, field: &'static str) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array(field)?))
    }

    fn u16(&mut self, field: &'static str) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array(field)?))
    }

    fn u32(&mut self, field: &'static str) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array(field)?))
    }

    fn u64(&mut self, field: &'static str) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array(field)?))
    }

    fn name(&mut self) -> Result<String> {
        let length = usize::from(self.u16("name")?);
        if length == 0 || length >= libc::IFNAMSIZ {
            return Err(protocol(self.op, "name", Fault::InvalidName));
        }
        let bytes = self.take(length, "name")?;
        let name = std::str::from_utf8(bytes)
            .map_err(|_| protocol(self.op, "name", Fault::InvalidUtf8))?;
        Ok(name.to_owned())
    }

    fn vnet_hdr(&mut self) -> Result<u32> {
        let value = self.u32("vnet_hdr")?;
        if !matches!(value, 0 | VNET_HDR) {
            return Err(protocol(self.op, "vnet_hdr", Fault::InvalidValue));
        }
        Ok(value)
    }

    fn set(&mut self, field: &'static str) -> Result<BTreeSet<IpAddr>> {
        let count = usize::from(self.u16(field)?);
        if count > MAX_ENTRIES {
            return Err(protocol(self.op, field, Fault::TooManyEntries));
        }
        let mut addresses = BTreeSet::new();
        for _ in 0..count {
            let address = match self.u8(field)? {
                4 => IpAddr::from(self.array::<4>(field)?),
                6 => IpAddr::from(self.array::<16>(field)?),
                _ => return Err(protocol(self.op, field, Fault::InvalidFamily)),
            };
            if !addresses.insert(address) {
                return Err(protocol(self.op, field, Fault::DuplicateAddress));
            }
        }
        Ok(addresses)
    }

    /// A prefix set: count, then `family + length + address`. The length is bounded by the
    /// family and the address must already be canonical, so two spellings never both decode.
    fn prefixes(&mut self, field: &'static str) -> Result<BTreeSet<bee_core::routing::CidrPrefix>> {
        let count = usize::from(self.u16(field)?);
        if count > MAX_ENTRIES {
            return Err(protocol(self.op, field, Fault::TooManyEntries));
        }
        let mut prefixes = BTreeSet::new();
        for _ in 0..count {
            // Wire order is family, length, address, exactly as the encoder writes it.
            let (address, length) = match self.u8(field)? {
                4 => {
                    let length = self.u8(field)?;
                    (IpAddr::from(self.array::<4>(field)?), length)
                }
                6 => {
                    let length = self.u8(field)?;
                    (IpAddr::from(self.array::<16>(field)?), length)
                }
                _ => return Err(protocol(self.op, field, Fault::InvalidFamily)),
            };
            let prefix = bee_core::routing::CidrPrefix::new(address, length)
                .map_err(|_| protocol(self.op, field, Fault::InvalidValue))?;
            if !prefixes.insert(prefix) {
                return Err(protocol(self.op, field, Fault::DuplicateAddress));
            }
        }
        Ok(prefixes)
    }

    fn flag(&mut self, field: &'static str) -> Result<bool> {
        match self.u8(field)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(protocol(self.op, field, Fault::InvalidValue)),
        }
    }

    fn finish(self) -> Result<()> {
        if !self.remaining.is_empty() {
            return Err(protocol(self.op, "trailing", Fault::TrailingBytes));
        }
        Ok(())
    }
}

/// Every variable-width field is bounded before writing. Even three full IPv6 sets fit in 64 KiB.
struct Encoder {
    op: u8,
    bytes: Vec<u8>,
}

impl Encoder {
    fn new(op: u8) -> Self {
        Self {
            op,
            bytes: vec![op],
        }
    }

    fn interface(&mut self, name: &str, index: u32, vnet_hdr: u32) -> Result<()> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(protocol(self.op, "name", Fault::InvalidName));
        }
        if !matches!(vnet_hdr, 0 | VNET_HDR) {
            return Err(protocol(self.op, "vnet_hdr", Fault::InvalidValue));
        }
        self.bytes
            .extend_from_slice(&(name.len() as u16).to_be_bytes());
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.extend_from_slice(&index.to_be_bytes());
        self.bytes.extend_from_slice(&vnet_hdr.to_be_bytes());
        Ok(())
    }

    fn set(&mut self, field: &'static str, addresses: &BTreeSet<IpAddr>) -> Result<()> {
        if addresses.len() > MAX_ENTRIES {
            return Err(protocol(self.op, field, Fault::TooManyEntries));
        }
        self.bytes
            .extend_from_slice(&(addresses.len() as u16).to_be_bytes());
        for address in addresses {
            match address {
                IpAddr::V4(address) => {
                    self.bytes.push(4);
                    self.bytes.extend_from_slice(&address.octets());
                }
                IpAddr::V6(address) => {
                    self.bytes.push(6);
                    self.bytes.extend_from_slice(&address.octets());
                }
            }
        }
        Ok(())
    }

    fn prefixes(
        &mut self,
        field: &'static str,
        prefixes: &BTreeSet<bee_core::routing::CidrPrefix>,
    ) -> Result<()> {
        if prefixes.len() > MAX_ENTRIES {
            return Err(protocol(self.op, field, Fault::TooManyEntries));
        }
        self.bytes
            .extend_from_slice(&(prefixes.len() as u16).to_be_bytes());
        for prefix in prefixes {
            match prefix.addr() {
                IpAddr::V4(address) => {
                    self.bytes.push(4);
                    self.bytes.push(prefix.prefix_len());
                    self.bytes.extend_from_slice(&address.octets());
                }
                IpAddr::V6(address) => {
                    self.bytes.push(6);
                    self.bytes.push(prefix.prefix_len());
                    self.bytes.extend_from_slice(&address.octets());
                }
            }
        }
        Ok(())
    }

    fn apply(desired: &Desired, endpoints: &BTreeSet<IpAddr>, ns: u64) -> Result<Vec<u8>> {
        let mut encoder = Self::new(0x03);
        encoder.bytes.extend_from_slice(&desired.version.to_be_bytes());
        encoder.set("addresses", &desired.addresses)?;
        encoder.prefixes("routes", &desired.routes)?;
        encoder.prefixes("masquerade", &desired.masquerade)?;
        encoder.bytes.push(u8::from(desired.forward));
        encoder.set("endpoints", endpoints)?;
        encoder.bytes.extend_from_slice(&ns.to_be_bytes());
        Ok(encoder.bytes)
    }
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

    fn prefixes(values: &[&str]) -> BTreeSet<bee_core::routing::CidrPrefix> {
        values
            .iter()
            .map(|value| {
                let (address, len) = value.split_once('/').unwrap_or((value, ""));
                let len = if len.is_empty() {
                    if address.contains(':') { 128 } else { 32 }
                } else {
                    len.parse().unwrap()
                };
                bee_core::routing::CidrPrefix::new(address.parse().unwrap(), len).unwrap()
            })
            .collect()
    }

    fn desired(version: u64, addresses: &[&str], routes: &[&str]) -> Desired {
        Desired {
            version,
            addresses: ips(addresses),
            routes: prefixes(routes),
            masquerade: BTreeSet::new(),
            forward: false,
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
            client.recv(Instant::now() + Duration::from_millis(20), Reply::parse),
            Err(Error::Invalid("HOST_IPC_TIMEOUT"))
        ));
    }

    fn request_examples() -> Vec<Frame> {
        vec![
            Frame::Preflight,
            Frame::TunReceived {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: 0,
            },
            Frame::TunReceived {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: VNET_HDR,
            },
            Frame::Apply {
                desired: desired(3, &["10.64.0.1", "fd00::1"], &["10.64.0.2", "fd00::2"]),
                endpoints: ips(&["192.0.2.7", "2001:db8::7"]),
            },
            Frame::Fence,
            Frame::Stopping,
        ]
    }

    fn reply_examples() -> Vec<Reply> {
        vec![
            Reply::Tun {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: 0,
            },
            Reply::Tun {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: VNET_HDR,
            },
            Reply::Ready {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: 0,
            },
            Reply::Ready {
                name: "bee0".into(),
                index: 4,
                vnet_hdr: VNET_HDR,
            },
            Reply::Applied {
                version: u64::MAX,
                matched: true,
            },
            Reply::Applied {
                version: 0,
                matched: false,
            },
            Reply::Fenced,
            Reply::Stopped,
            Reply::Error,
        ]
    }

    fn assert_fault<T>(result: Result<T>, op: u8, field: &str, fault: Fault) {
        let Err(Error::Io(error)) = result else {
            panic!("expected a structured protocol error");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let error = error
            .get_ref()
            .unwrap()
            .downcast_ref::<ProtocolError>()
            .unwrap();
        assert_eq!((error.op, error.field, error.fault), (op, field, fault));
    }

    #[test]
    fn every_request_variant_round_trips() {
        let ns = live();
        for frame in request_examples() {
            let encoded = frame.encode(ns).unwrap();
            let (decoded, deadline) = Frame::parse(&encoded).unwrap();
            assert!(deadline > Instant::now());
            assert!(deadline <= Instant::now() + TIMEOUT);
            match (&frame, &decoded) {
                (Frame::Preflight, Frame::Preflight)
                | (Frame::Fence, Frame::Fence)
                | (Frame::Stopping, Frame::Stopping) => {}
                (
                    Frame::TunReceived {
                        name,
                        index,
                        vnet_hdr,
                    },
                    Frame::TunReceived {
                        name: other_name,
                        index: other_index,
                        vnet_hdr: other_hdr,
                    },
                ) => {
                    assert_eq!(
                        (name, index, vnet_hdr),
                        (other_name, other_index, other_hdr)
                    );
                }
                (
                    Frame::Apply { desired, endpoints },
                    Frame::Apply {
                        desired: other,
                        endpoints: other_endpoints,
                    },
                ) => {
                    assert_eq!(desired.version, other.version);
                    assert_eq!(desired.addresses, other.addresses);
                    assert_eq!(desired.routes, other.routes);
                    assert_eq!(endpoints, other_endpoints);
                }
                other => panic!("round-trip changed the request: {other:?}"),
            }
            assert_eq!(decoded.encode(ns).unwrap(), encoded);
        }
    }

    #[test]
    fn every_reply_variant_round_trips() {
        for reply in reply_examples() {
            assert_eq!(Reply::parse(&reply.encode().unwrap()).unwrap(), reply);
        }
    }

    #[test]
    fn binary_layout_uses_big_endian_fields() {
        let ns = 0x0102_0304_0506_0708;
        assert_eq!(
            Frame::Fence.encode(ns).unwrap(),
            [4, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        let reply = Reply::Tun {
            name: "bee0".into(),
            index: 0x0102_0304,
            vnet_hdr: 10,
        };
        assert_eq!(
            reply.encode().unwrap(),
            [0x81, 0, 4, b'b', b'e', b'e', b'0', 1, 2, 3, 4, 0, 0, 0, 10]
        );
        let frame = Encoder::apply(
            &Desired {
                version: 1,
                addresses: ips(&["1.2.3.4", "::1"]),
                routes: BTreeSet::new(),
                masquerade: BTreeSet::new(),
                forward: false,
            },
            &BTreeSet::new(),
            ns,
        )
        .unwrap();
        // op, version, two addresses, empty routes, empty masquerade, forwarding flag, empty
        // endpoints, deadline. Every integer is big-endian and every set is count-first.
        let mut expected = vec![3];
        expected.extend_from_slice(&1u64.to_be_bytes());
        expected.extend_from_slice(&2u16.to_be_bytes());
        expected.extend_from_slice(&[4, 1, 2, 3, 4]);
        expected.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.push(0);
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.extend_from_slice(&ns.to_be_bytes());
        assert_eq!(frame, expected);
        let (Frame::Apply { desired, endpoints }, _) = Frame::parse(&frame).unwrap() else {
            panic!("expected apply");
        };
        assert_eq!(desired.version, 1);
        assert_eq!(desired.addresses, ips(&["1.2.3.4", "::1"]));
        assert!(desired.routes.is_empty() && desired.masquerade.is_empty());
        assert!(!desired.forward && endpoints.is_empty());
    }

    #[test]
    fn unknown_and_wrong_direction_operations_are_refused() {
        for op in 0..=u8::MAX {
            if !matches!(op, 0x01..=0x05 | 0x81..=0x86) {
                assert_fault(Frame::parse(&[op]), op, "op", Fault::UnknownOp);
                assert_fault(Reply::parse(&[op]), op, "op", Fault::UnknownOp);
            } else if op < 0x80 {
                assert_fault(Reply::parse(&[op]), op, "op", Fault::WrongDirection);
            } else {
                assert_fault(Frame::parse(&[op]), op, "op", Fault::WrongDirection);
            }
        }
    }

    #[test]
    fn every_field_truncation_and_trailing_byte_is_refused() {
        for frame in request_examples() {
            let mut bytes = frame.encode(live()).unwrap();
            for length in 0..bytes.len() {
                assert!(
                    Frame::parse(&bytes[..length]).is_err(),
                    "{frame:?} at {length}"
                );
            }
            bytes.push(0);
            assert_fault(
                Frame::parse(&bytes),
                bytes[0],
                "trailing",
                Fault::TrailingBytes,
            );
        }
        for reply in reply_examples() {
            let mut bytes = reply.encode().unwrap();
            for length in 0..bytes.len() {
                assert!(
                    Reply::parse(&bytes[..length]).is_err(),
                    "{reply:?} at {length}"
                );
            }
            bytes.push(0);
            assert_fault(
                Reply::parse(&bytes),
                bytes[0],
                "trailing",
                Fault::TrailingBytes,
            );
        }
        assert_fault(Frame::parse(&[4, 0]), 4, "deadline_ns", Fault::Truncated);
        assert_fault(Reply::parse(&[0x83, 0]), 0x83, "version", Fault::Truncated);
    }

    #[test]
    fn apply_sets_reject_513_duplicates_and_invalid_families() {
        let full: BTreeSet<IpAddr> = (0..512u128)
            .map(|index| IpAddr::V6(std::net::Ipv6Addr::from(index)))
            .collect();
        let prefixes = prefixes(&["10.0.0.0/8", "fd00::/64"]);
        let view = Desired {
            version: u64::MAX,
            addresses: full.clone(),
            routes: prefixes.clone(),
            masquerade: BTreeSet::new(),
            forward: true,
        };
        let bytes = Encoder::apply(&view, &full, live()).unwrap();
        let (Frame::Apply { desired, endpoints }, _) = Frame::parse(&bytes).unwrap() else {
            panic!("expected apply");
        };
        assert_eq!(desired.version, u64::MAX);
        assert_eq!(desired.addresses, full);
        assert_eq!(desired.routes, prefixes);
        assert!(desired.masquerade.is_empty());
        assert!(desired.forward);
        assert_eq!(endpoints, full);

        // Three maximal prefix sets still fit the 64 KiB record limit.
        let all: BTreeSet<bee_core::routing::CidrPrefix> = (0..512u128)
            .map(|index| {
                bee_core::routing::CidrPrefix::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(index)),
                    128,
                )
                .unwrap()
            })
            .collect();
        let largest = Desired {
            version: 1,
            addresses: full.clone(),
            routes: all.clone(),
            masquerade: all.clone(),
            forward: true,
        };
        let bytes = Encoder::apply(&largest, &full, live()).unwrap();
        assert!(bytes.len() <= 64 * 1024 - 4, "{}", bytes.len());
        assert!(Frame::parse(&bytes).is_ok());

        let mut over = full.clone();
        over.insert("ffff::1".parse().unwrap());
        let mut over_prefixes = all.clone();
        over_prefixes.insert(
            bee_core::routing::CidrPrefix::new("ffff::1".parse().unwrap(), 128).unwrap(),
        );
        // Every set field is bounded before any element is read. The bytes before each field are
        // the preceding empty sets and the forwarding flag, so each case is a real prefix of a
        // well-formed frame.
        for (field, before) in [
            ("addresses", vec![]),
            ("routes", vec![0, 0]),
            ("masquerade", vec![0, 0, 0, 0]),
            ("endpoints", vec![0, 0, 0, 0, 0, 0, 0]),
        ] {
            let mut prefix = vec![3];
            prefix.extend_from_slice(&1u64.to_be_bytes());
            prefix.extend_from_slice(&before);
            let mut bytes = prefix.clone();
            bytes.extend_from_slice(&513u16.to_be_bytes());
            assert_fault(Frame::parse(&bytes), 3, field, Fault::TooManyEntries);
            for family in [0, 5, 7, 255] {
                let mut bytes = prefix.clone();
                bytes.extend_from_slice(&[0, 1, family]);
                assert_fault(Frame::parse(&bytes), 3, field, Fault::InvalidFamily);
            }
        }
        // A duplicate route is refused, and a set beyond the bound never encodes.
        let mut bytes = vec![3];
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&2u16.to_be_bytes());
        for _ in 0..2 {
            bytes.extend_from_slice(&[4, 8, 10, 0, 0, 0]);
        }
        assert_fault(Frame::parse(&bytes), 3, "routes", Fault::DuplicateAddress);
        let mut encoder = Encoder::new(3);
        assert_fault(
            encoder.set("addresses", &over),
            3,
            "addresses",
            Fault::TooManyEntries,
        );
        let mut encoder = Encoder::new(3);
        assert_fault(
            encoder.prefixes("routes", &over_prefixes),
            3,
            "routes",
            Fault::TooManyEntries,
        );
    }

    #[test]
    fn interface_names_are_nonempty_bounded_utf8() {
        for op in [2, 0x81, 0x82] {
            for name in [
                vec![],
                vec![b'a'; 16],
                vec![0xff],
                "蜂蜂蜂蜂蜂蜂".as_bytes().to_vec(),
            ] {
                let mut bytes = vec![op];
                bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
                bytes.extend_from_slice(&name);
                bytes.extend_from_slice(&4u32.to_be_bytes());
                bytes.extend_from_slice(&0u32.to_be_bytes());
                let expected = if name == [0xff] {
                    Fault::InvalidUtf8
                } else {
                    Fault::InvalidName
                };
                if op == 2 {
                    bytes.extend_from_slice(&live().to_be_bytes());
                    assert_fault(Frame::parse(&bytes), op, "name", expected);
                } else {
                    assert_fault(Reply::parse(&bytes), op, "name", expected);
                }
            }
            let mut encoder = Encoder::new(op);
            assert_fault(encoder.interface("", 4, 0), op, "name", Fault::InvalidName);
            assert_fault(
                encoder.interface("1234567890123456", 4, 0),
                op,
                "name",
                Fault::InvalidName,
            );
        }
        for name in ["123456789012345", "蜂蜂蜂蜂蜂"] {
            let reply = Reply::Ready {
                name: name.into(),
                index: 4,
                vnet_hdr: 0,
            };
            assert_eq!(Reply::parse(&reply.encode().unwrap()).unwrap(), reply);
        }
    }

    #[test]
    fn only_the_two_declared_frame_formats_cross_the_channel() {
        for op in [2, 0x81, 0x82] {
            for value in [0, VNET_HDR, 1, 4, 12, 20, u32::MAX] {
                let mut bytes = vec![op, 0, 4, b'b', b'e', b'e', b'0'];
                bytes.extend_from_slice(&4u32.to_be_bytes());
                bytes.extend_from_slice(&value.to_be_bytes());
                if op == 2 {
                    bytes.extend_from_slice(&live().to_be_bytes());
                    if matches!(value, 0 | VNET_HDR) {
                        assert!(Frame::parse(&bytes).is_ok());
                    } else {
                        assert_fault(Frame::parse(&bytes), op, "vnet_hdr", Fault::InvalidValue);
                    }
                } else if matches!(value, 0 | VNET_HDR) {
                    assert!(Reply::parse(&bytes).is_ok());
                } else {
                    assert_fault(Reply::parse(&bytes), op, "vnet_hdr", Fault::InvalidValue);
                }
            }
        }
        let mut reply = Reply::Applied {
            version: 1,
            matched: true,
        }
        .encode()
        .unwrap();
        reply[9] = 2;
        assert_fault(Reply::parse(&reply), 0x83, "matched", Fault::InvalidValue);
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
        let frame = Frame::Fence.encode(now.saturating_sub(1)).unwrap();
        assert!(matches!(
            Frame::parse(&frame),
            Err(Error::Invalid("HOST_IPC_DEADLINE"))
        ));
        // A partial deadline is refused rather than acquiring a fresh budget.
        assert_fault(
            Frame::parse(&[4, 0, 0, 0]),
            4,
            "deadline_ns",
            Fault::Truncated,
        );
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
                let Ok(((frame, _), fd)) = parent.recv(deadline, Frame::parse) else {
                    return;
                };
                assert!(fd.is_none());
                match frame {
                    Frame::Apply { desired, endpoints } => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(endpoints, ips(&["192.0.2.7"]));
                        parent
                            .send(
                                &Reply::Applied {
                                    version: desired.version,
                                    matched: true,
                                }
                                .encode()
                                .unwrap(),
                                None,
                                deadline,
                            )
                            .unwrap();
                    }
                    Frame::Fence => {
                        counted_fences.fetch_add(1, Ordering::SeqCst);
                        parent
                            .send(&Reply::Fenced.encode().unwrap(), None, deadline)
                            .unwrap();
                    }
                    Frame::Stopping => {
                        counted_stops.fetch_add(1, Ordering::SeqCst);
                        // The acknowledgement is what allows the child to close the device.
                        parent
                            .send(&Reply::Stopped.encode().unwrap(), None, deadline)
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
            Reply::Error,
            // A reply that names another version cannot confirm the request that is in flight.
            Reply::Applied {
                version: 99,
                matched: true,
            },
            Reply::Applied {
                version: 1,
                matched: false,
            },
            // Neither can a reply for another operation.
            Reply::Fenced,
        ] {
            let (side, parent) = ipc::Channel::pair().unwrap();
            let deadline = Instant::now() + TIMEOUT;
            let refusal = reply.clone();
            let manager = std::thread::spawn(move || {
                let ((frame, _), _) = parent.recv(deadline, Frame::parse).unwrap();
                assert!(matches!(frame, Frame::Apply { .. }));
                parent
                    .send(&refusal.encode().unwrap(), None, deadline)
                    .unwrap();
                // A failed request closes its channel; it is never retried.
                assert!(matches!(
                    parent.recv(Instant::now() + Duration::from_millis(300), Frame::parse),
                    Err(Error::Invalid("HOST_IPC_CLOSED"))
                ));
            });
            block_on(async {
                let mut client = Client::new(side);
                let view = desired(1, &["10.64.0.1"], &[]);
                assert!(!client.apply(&view, &BTreeSet::new()).unwrap());
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(client.apply(&view, &BTreeSet::new()).is_err(), "{reply:?}");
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

    #[test]
    fn an_encoding_failure_ends_the_client_without_sending_or_retrying() {
        let (side, parent) = ipc::Channel::pair().unwrap();
        let mut client = Client::new(side);
        let view = Desired {
            version: 1,
            addresses: (0..513u128)
                .map(|value| IpAddr::V6(std::net::Ipv6Addr::from(value)))
                .collect(),
            routes: BTreeSet::new(),
            masquerade: BTreeSet::new(),
            forward: false,
        };
        assert_fault(
            client.apply(&view, &BTreeSet::new()),
            3,
            "addresses",
            Fault::TooManyEntries,
        );
        assert!(matches!(client.state, State::Failed));
        assert!(matches!(
            client.apply(&desired(2, &[], &[]), &BTreeSet::new()),
            Err(Error::Invalid("HOST_HELPER_FAILED"))
        ));
        assert!(matches!(
            parent.recv(Instant::now() + TIMEOUT, Frame::parse),
            Err(Error::Invalid("HOST_IPC_CLOSED"))
        ));
    }
}
