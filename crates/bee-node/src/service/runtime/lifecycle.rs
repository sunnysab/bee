//! 常驻服务首次启动标记、启动事件和退出信号。
use super::emit;
use crate::service::NodeEvent;
use crate::{Node, service::GUEST_BUDGET};
use bee_core::{Error, Result};
use std::{
    fs::{self, OpenOptions},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

tokio::task_local! {
    static TRACE_STARTUP: bool;
}

pub(super) async fn trace<T>(enabled: bool, future: impl Future<Output = T>) -> T {
    TRACE_STARTUP.scope(enabled, future).await
}

pub(crate) fn startup_stage(stage: &'static str) {
    if TRACE_STARTUP.try_with(|enabled| *enabled).unwrap_or(false)
        && let Ok(at) = SystemTime::now().duration_since(UNIX_EPOCH)
    {
        // 在调用点取样，便于与同一主机的内核路由、ICMP 时间戳对照。
        super::output::emit_best_effort(NodeEvent::MemberStartup {
            stage,
            unix_us: at.as_micros(),
        });
    }
}

fn notify_systemd_ready() -> Result<()> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };

    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let socket_address = match address.as_bytes().split_first() {
        Some((&b'@', name)) if !name.is_empty() => SocketAddr::from_abstract_name(name)?,
        Some((&b'/', _)) => SocketAddr::from_pathname(Path::new(&address))?,
        _ => return Err(Error::Invalid("BAD_NOTIFY_SOCKET")),
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to_addr(b"READY=1", &socket_address)?;
    Ok(())
}

pub(super) struct Signals {
    pub(super) interrupt: tokio::signal::unix::Signal,
    pub(super) terminate: tokio::signal::unix::Signal,
}

impl Signals {
    pub(super) fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }
}

pub(super) async fn stop_signal(signals: &mut Signals) {
    tokio::select! {
        _ = signals.interrupt.recv() => {},
        _ = signals.terminate.recv() => {},
    }
}

/// 服务状态的首次启动标记，与状态放在同一目录。
///
/// `Ok(Some((dev, ino)))` 表示这份状态还没初始化过，本次允许初始化且标记由本次建立，返回值
/// 是那个标记的设备号与 inode；`Ok(None)` 表示同一份状态已经初始化过，恢复入口只能沿用既有
/// 文件。整份状态被删除时标记一并消失，才回到允许初始化的状态；只要标记还在，就绝不补建缺失
/// 状态。标记以 `create_new` 建立，符号链接或已经存在的位置既不会跟随也不会被覆盖。`service`
/// 目录与直接调用它的 `Plane::open` 一样只在首次启动时以 0700 建立。
///
/// 返回创建者身份是为了让首次初始化失败时能撤掉自己刚建的标记，同时不会删掉并发者后来重建
/// 的同名文件。
pub(super) fn first_start_marker(directory: &Path) -> Result<Option<(u64, u64)>> {
    let service = directory.join("service");
    match fs::symlink_metadata(&service) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(Error::Invalid("UNSAFE_SERVICE_DIRECTORY"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&service)?;
        }
        Err(error) => return Err(error.into()),
    }
    let marker = service.join(".first-start");
    match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.is_file() => return Ok(None),
        // 目录、符号链接或设备都不能当作"已经初始化过"的证据。
        Ok(_) => return Err(Error::Invalid("UNSAFE_FIRST_START_MARKER")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&marker)
    {
        Ok(file) => file,
        // 并发的首次启动已经建立标记：本次按已初始化过处理。
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    // 记住本次建立的那个文件的设备号与 inode；后面回滚只删同一个文件。
    let metadata = file.metadata()?;
    let created = (metadata.dev(), metadata.ino());
    use std::io::Write as _;
    file.write_all(b"bee service first start; delete only with the whole service state\n")?;
    file.sync_all()?;
    Ok(Some(created))
}

/// 恢复入口看到的首次启动判定：建立或验证标记失败一律回到原来的恢复拒绝，不另开入口。
pub(super) fn first_start(directory: &Path) -> Result<Option<(u64, u64)>> {
    first_start_marker(directory)
        .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::MemberRestoreRequired))
}

/// 首次初始化失败时撤掉本次自己建立的标记，下一次启动才能重新做首次初始化。
///
/// 只删除设备号与 inode 都和本次 `create_new` 结果相同的那个文件：并发者删除后重建的同名标记
/// 保持原样。比对不一致或删除失败都保留原错误，只在 stderr 多写一行原因，不吞掉失败本身。
/// 标记已经不存在说明没有东西被留下，不报告。已经落下部分状态时重跑会被 `Plane::open` 的开头
/// 检查拒绝，这是 fail-closed。
pub(super) fn rollback_first_start(directory: &Path, marker: Option<(u64, u64)>, error: Error) -> Error {
    let Some(created) = marker else {
        return error;
    };
    let path = directory.join("service").join(".first-start");
    let kept = match fs::symlink_metadata(&path) {
        Ok(metadata) if (metadata.dev(), metadata.ino()) == created => {
            // 删除失败只报告，不换掉调用方真正关心的那个错误。
            fs::remove_file(&path).err().map(|error| error.to_string())
        }
        Ok(_) => Some("marker replaced by another first start".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => Some(error.to_string()),
    };
    if let Some(reason) = kept {
        eprintln!("SERVICE_FIRST_START_MARKER_KEPT: {reason}");
    }
    error
}

/// 持久状态初始化完成后保留标记，设备或运输故障不改变恢复语义。
pub(super) fn abandon_first_start(
    directory: &Path,
    marker: Option<(u64, u64)>,
    initialized: bool,
    error: Error,
) -> Error {
    if initialized {
        error
    } else {
        rollback_first_start(directory, marker, error)
    }
}

pub(super) fn open_initialized_service<T>(
    node: &mut Node,
    directory: &Path,
    initialize: bool,
    guest_bind: Option<SocketAddr>,
    guest_l3_bind: Vec<SocketAddr>,
    initialized: &mut bool,
    open: impl FnOnce(
        &mut Node,
        Option<(
            Option<SocketAddr>,
            Option<super::guest::budget::Ledger>,
            Vec<SocketAddr>,
        )>,
    ) -> Result<T>,
) -> Result<T> {
    let budget = guest_bind
        .map(|_| {
            super::guest::budget::Ledger::open(
                &directory.join("service").join(GUEST_BUDGET),
                node.trust.network,
                node.id(),
                initialize,
            )
        })
        .transpose()?;
    let guest = (guest_bind.is_some() || !guest_l3_bind.is_empty()).then_some((guest_bind, budget, guest_l3_bind));
    // 必需的持久状态已建立，后续设备或监听失败时用原状态启动。
    *initialized = true;
    open(node, guest)
}

pub(super) fn emit_startup(
    host: bool,
    node: &mut Node,
    prepare: impl FnOnce(&mut Node) -> Result<bool>,
    publish: impl FnOnce(&Node, &str) -> Result<()>,
) -> Result<bool> {
    let ready = if host { prepare(node)? } else { true };
    publish(node, if ready { "ready" } else { "started" })?;
    Ok(ready)
}

pub(super) fn publish_ready(
    host_mode: bool,
    event: &str,
    node: &Node,
    tun_name: Option<&str>,
    path_mode: &str,
    wall: u64,
) -> Result<()> {
    if host_mode && event == "ready" {
        notify_systemd_ready()?;
    }
    let event = match event {
        "ready" => NodeEvent::Ready {
            node: crate::management_rpc::hex(&node.id()),
            public: crate::management_rpc::hex(&node.identity.public()),
            network: crate::management_rpc::hex(&node.trust.network),
            bind: node.addresses()?,
            node_ipv4: node.business_ip(node.id(), false, wall),
            node_ipv6: node.business_ip(node.id(), true, wall),
            mode: if host_mode { "host" } else { "userspace" },
            tun: tun_name.map(str::to_owned),
            path_mode: path_mode.to_owned(),
            policy: node.policy_name(),
        },
        "started" => NodeEvent::Started {
            node: crate::management_rpc::hex(&node.id()),
            public: crate::management_rpc::hex(&node.identity.public()),
            network: crate::management_rpc::hex(&node.trust.network),
            bind: node.addresses()?,
            node_ipv4: node.business_ip(node.id(), false, wall),
            node_ipv6: node.business_ip(node.id(), true, wall),
            mode: if host_mode { "host" } else { "userspace" },
            tun: tun_name.map(str::to_owned),
            path_mode: path_mode.to_owned(),
            policy: node.policy_name(),
        },
        _ => unreachable!("startup event is ready or started"),
    };
    let _ = emit(event);
    Ok(())
}

pub(super) fn require_service_state(directory: &Path) -> Result<()> {
    super::check_state(&directory.join("service"), false)
}
