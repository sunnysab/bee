//! Windows 服务控制管理器（SCM）支持：每个网络实例一个服务。
//!
//! 服务运行在 LocalSystem 账户下，由当前可执行文件的 `service run --instance NAME`
//! 入口启动；成员配置、状态和命名管道安全仍由各自的成员实例持有。
use super::{NodeEvent, PublishedEvent, output, runtime};
use bee_core::Error;
use bee_local_config::network_registry::{self, Instance};
use serde::Serialize;
use serde_json::Value;
use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicPtr, Ordering},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NEVER_STARTED,
            ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR,
        },
        Storage::FileSystem::DELETE,
        System::Services::{
            ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
            OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN,
            SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
            SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
            SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
            SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
            SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
            StartServiceW,
        },
    },
    core::{PCWSTR, PWSTR},
};

const LOG_LIMIT: u64 = 8 * 1024 * 1024;

fn system_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0 as u32;
    if code & 0xffff_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((code & 0xffff) as i32)
    } else {
        io::Error::other(error)
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn pcwstr(text: &[u16]) -> PCWSTR {
    PCWSTR(text.as_ptr())
}

pub fn service_name(instance: &str) -> String {
    format!("Bee-{instance}")
}

fn display_name(instance: &str) -> String {
    format!("Bee Mesh ({instance})")
}

struct ScHandle(SC_HANDLE);
impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 只关闭本包装持有的 SCM/Service 句柄。
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_scm(access: u32) -> io::Result<ScHandle> {
    // SAFETY: 查询本机 SCM，空数据库名表示 ServicesActive。
    let handle = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.map_err(system_error)?;
    Ok(ScHandle(handle))
}

fn open_service(scm: SC_HANDLE, instance: &str, access: u32) -> io::Result<ScHandle> {
    let name = wide(&service_name(instance));
    // SAFETY: 名称以 NUL 结尾，scm 是有效 SCM 句柄。
    let handle = unsafe { OpenServiceW(scm, pcwstr(&name), access) }.map_err(system_error)?;
    Ok(ScHandle(handle))
}

fn query_status(service: SC_HANDLE) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut buffer = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    // SAFETY: buffer 足够容纳 SERVICE_STATUS_PROCESS，长度与结构体一致。
    unsafe { QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, Some(&mut buffer), &mut needed) }
        .map_err(system_error)?;
    if (needed as usize) < std::mem::size_of::<SERVICE_STATUS_PROCESS>() {
        return Err(io::Error::other("SCM_STATUS_SHORT"));
    }
    // SAFETY: 系统已写入完整的 SERVICE_STATUS_PROCESS，缓冲区对齐足够读取。
    Ok(unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<SERVICE_STATUS_PROCESS>()) })
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

#[derive(Debug, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    pub state: &'static str,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

// 主动停止必须向 SCM 报零；服务退出前刷新的最后一条受保护事件保留实际清理结果。
fn check_stop_result(instance: &str, expected_pid: Option<u32>) -> io::Result<()> {
    if !network_registry::valid_instance(instance) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid service instance"));
    }
    let dir = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Bee")
        .join("logs")
        .join(instance);
    let directory = bee_local_config::ProtectedDir::open(&dir)?;
    let mut file = directory.open_file(OsStr::new("member.jsonl"), false)?;
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(16384)))?;
    let mut tail = Vec::new();
    file.take(16384).read_to_end(&mut tail)?;
    let unknown = || io::Error::other("SERVICE_STOP_OUTCOME_UNKNOWN");
    let last = tail
        .strip_suffix(b"\n")
        .ok_or_else(unknown)?
        .rsplit(|&b| b == b'\n')
        .next()
        .ok_or_else(unknown)?;
    let event: Value = serde_json::from_slice(last).map_err(|_| unknown())?;
    let pid = event["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .ok_or_else(unknown)?;
    if event["instance"] != instance || pid == 0 || expected_pid.is_some_and(|expected| expected != pid) {
        return Err(unknown());
    }
    match event["event"].as_str() {
        Some("service_stopped") => Ok(()),
        Some("service_error") => Err(io::Error::other(
            event["error"].as_str().ok_or_else(unknown)?.to_owned(),
        )),
        _ => Err(unknown()),
    }
}

pub fn status(instance: &str) -> io::Result<ServiceInfo> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(scm.0, instance, SERVICE_QUERY_STATUS)?;
    let status = query_status(service.0)?;
    Ok(ServiceInfo {
        name: service_name(instance),
        state: state_name(status.dwCurrentState.0),
        pid: status.dwProcessId,
        checkpoint: (status.dwCheckPoint != 0).then_some(status.dwCheckPoint),
        // SCM 明确报告从未启动时没有本次运行的终止事件；退出码为零仍须核对日志。
        last_error: if status.dwCurrentState == SERVICE_STOPPED
            && status.dwWin32ExitCode != ERROR_SERVICE_NEVER_STARTED.0
        {
            let terminal = check_stop_result(instance, None).err();
            if status.dwWin32ExitCode != 0 {
                Some(format!(
                    "SERVICE_STOPPED_WITH_ERROR: win32={} service={} detail={}",
                    status.dwWin32ExitCode,
                    status.dwServiceSpecificExitCode,
                    terminal.map_or_else(String::new, |error| error.to_string())
                ))
            } else {
                terminal.map(|error| format!("SERVICE_STOP_RESULT: {error}"))
            }
        } else {
            None
        },
    })
}

fn wait_for_state(service: SC_HANDLE, want: u32, timeout: Duration) -> io::Result<SERVICE_STATUS_PROCESS> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_status(service)?;
        if status.dwCurrentState == SERVICE_STOPPED && status.dwWin32ExitCode != 0 {
            return Err(io::Error::other(format!(
                "SERVICE_STOPPED_WITH_ERROR: win32={} service={}",
                status.dwWin32ExitCode, status.dwServiceSpecificExitCode
            )));
        }
        if status.dwCurrentState.0 == want {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "SERVICE_STATE_TIMEOUT_OUTCOME_UNKNOWN: current={} expected={} checkpoint={} wait_hint_ms={}",
                    state_name(status.dwCurrentState.0),
                    state_name(want),
                    status.dwCheckPoint,
                    status.dwWaitHint
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn install(instance: &str) -> io::Result<ServiceInfo> {
    if !network_registry::valid_instance(instance) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid service instance"));
    }
    let exe = std::env::current_exe()?;
    let exe = exe
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid executable path"))?;
    let binary_text = format!("\"{exe}\" service run --instance {instance}");
    let service_name_wide = wide(&service_name(instance));
    let display_wide = wide(&display_name(instance));
    let binary_wide = wide(&binary_text);
    let scm = open_scm(SC_MANAGER_CREATE_SERVICE)?;
    // SAFETY: 所有字符串均以 NUL 结尾并在调用期间存活。
    let service = unsafe {
        CreateServiceW(
            scm.0,
            pcwstr(&service_name_wide),
            pcwstr(&display_wide),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            pcwstr(&binary_wide),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(system_error)?;
    let service = ScHandle(service);
    let actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 2_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 2_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 2_000,
        },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 60,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_ptr().cast_mut(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: true.into(),
    };
    let configured: io::Result<()> = (|| {
        // SAFETY: failure 指向有效的动作数组，数组在调用期间存活。
        unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some((&failure as *const SERVICE_FAILURE_ACTIONSW).cast::<c_void>()),
            )
        }
        .map_err(system_error)?;
        // SAFETY: flag 指针有效，结构体大小与 API 匹配。
        unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                Some((&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast::<c_void>()),
            )
        }
        .map_err(system_error)?;
        Ok(())
    })();
    if let Err(error) = configured {
        // SAFETY: service 是刚创建且仍未启动的服务句柄；失败时撤销注册。
        unsafe {
            let _ = DeleteService(service.0);
        }
        return Err(error);
    }
    let status = query_status(service.0)?;
    Ok(ServiceInfo {
        name: service_name(instance),
        state: state_name(status.dwCurrentState.0),
        pid: status.dwProcessId,
        checkpoint: (status.dwCheckPoint != 0).then_some(status.dwCheckPoint),
        last_error: None,
    })
}

pub fn uninstall(instance: &str) -> io::Result<()> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(scm.0, instance, SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE.0)?;
    let current = query_status(service.0)?;
    if current.dwCurrentState.0 != SERVICE_STOPPED.0 {
        // SAFETY: service 是有效服务句柄，status 仅用于接收控制命令结果。
        let mut ignored = SERVICE_STATUS::default();
        match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut ignored) } {
            Ok(()) => {}
            Err(error) if error.code().0 as u32 & 0xffff == ERROR_SERVICE_NOT_ACTIVE.0 => {}
            Err(error) => return Err(system_error(error)),
        }
        wait_for_state(service.0, SERVICE_STOPPED.0, Duration::from_secs(40))?;
        check_stop_result(instance, Some(current.dwProcessId))?;
    }
    // SAFETY: service 是有效服务句柄；调用成功后服务标记为删除，句柄关闭后生效。
    unsafe { DeleteService(service.0) }.map_err(system_error)?;
    Ok(())
}

pub fn start(instance: &str) -> io::Result<ServiceInfo> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(scm.0, instance, SERVICE_QUERY_STATUS | SERVICE_START)?;
    // SAFETY: service 是有效服务句柄，本服务不接受额外启动参数。
    match unsafe { StartServiceW(service.0, None) } {
        Ok(()) => {}
        Err(error) if error.code().0 as u32 & 0xffff == ERROR_SERVICE_ALREADY_RUNNING.0 => {}
        Err(error) => return Err(system_error(error)),
    }
    let timeout = bee_platform::tun::TunnelIdentity::RELEASE_WAIT + Duration::from_secs(40);
    let status = wait_for_state(service.0, SERVICE_RUNNING.0, timeout)?;
    Ok(ServiceInfo {
        name: service_name(instance),
        state: state_name(status.dwCurrentState.0),
        pid: status.dwProcessId,
        checkpoint: (status.dwCheckPoint != 0).then_some(status.dwCheckPoint),
        last_error: None,
    })
}

pub fn stop(instance: &str) -> io::Result<ServiceInfo> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(scm.0, instance, SERVICE_QUERY_STATUS | SERVICE_STOP)?;
    let info = status(instance)?;
    if info.state == state_name(SERVICE_STOPPED.0) {
        if let Some(error) = info.last_error {
            return Err(io::Error::other(error));
        }
        return Ok(info);
    }
    let mut ignored = SERVICE_STATUS::default();
    // SAFETY: service 是有效服务句柄，ignored 接收控制命令即时状态。
    match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut ignored) } {
        Ok(()) => {}
        Err(error) if error.code().0 as u32 & 0xffff == ERROR_SERVICE_NOT_ACTIVE.0 => {}
        Err(error) => return Err(system_error(error)),
    }
    let status = wait_for_state(service.0, SERVICE_STOPPED.0, Duration::from_secs(40))?;
    check_stop_result(instance, Some(info.pid))?;
    Ok(ServiceInfo {
        name: service_name(instance),
        state: state_name(status.dwCurrentState.0),
        pid: status.dwProcessId,
        checkpoint: (status.dwCheckPoint != 0).then_some(status.dwCheckPoint),
        last_error: None,
    })
}

/// 由 `bee service run --instance NAME` 调用，交给 SCM 分派服务主函数。
pub fn run(instance: &str) -> io::Result<()> {
    if !network_registry::valid_instance(instance) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid service instance"));
    }
    SERVICE_INSTANCE
        .set(instance.to_owned())
        .map_err(|_| io::Error::other("SERVICE_ALREADY_DISPATCHING"))?;
    let name = wide(&service_name(instance));
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_ptr().cast_mut()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: table 和里面的服务名在分派调用期间保持存活。
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(system_error)?;
    if TERMINAL_WRITE_FAILED.load(Ordering::Acquire) {
        return Err(io::Error::other("SERVICE_TERMINAL_WRITE_FAILED"));
    }
    Ok(())
}

static TERMINAL_WRITE_FAILED: AtomicBool = AtomicBool::new(false);

static SERVICE_INSTANCE: OnceLock<String> = OnceLock::new();
static STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static STOPPING: AtomicBool = AtomicBool::new(false);
static STOP: Mutex<Option<tokio::sync::oneshot::Sender<()>>> = Mutex::new(None);

fn stopping() {
    if !STOPPING.swap(true, Ordering::AcqRel) {
        set_status(SERVICE_STOP_PENDING, 0, 1, 30_000);
    }
}

extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            stopping();
            if let Ok(mut stop) = STOP.lock()
                && let Some(sender) = stop.take()
            {
                let _ = sender.send(());
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

fn set_status(
    state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE,
    exit: u32,
    checkpoint: u32,
    wait_hint: u32,
) {
    let handle = STATUS_HANDLE.load(Ordering::Acquire);
    if handle.is_null() {
        return;
    }
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: u32::from(exit == ERROR_SERVICE_SPECIFIC_ERROR.0),
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    // SAFETY: handle 来自 RegisterServiceCtrlHandlerExW，status 在调用期间有效。
    unsafe {
        let _ = SetServiceStatus(SERVICE_STATUS_HANDLE(handle), &status);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let Some(instance) = SERVICE_INSTANCE.get().cloned() else {
        return;
    };
    let name = wide(&service_name(&instance));
    // SAFETY: 服务名以 NUL 结尾，处理函数为有效 extern 回调。
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(pcwstr(&name), Some(service_handler), None) }) else {
        return;
    };
    STATUS_HANDLE.store(handle.0, Ordering::Release);
    set_status(SERVICE_START_PENDING, 0, 1, 30_000);
    let result = initialize_and_run(&instance);
    // 主动停止不能触发 SCM 非崩溃恢复，实际结果留在受保护日志。
    let requested = STOPPING.load(Ordering::Acquire);
    let event = match &result {
        Ok(()) => NodeEvent::ServiceStopped { instance },
        Err(error) => NodeEvent::ServiceError {
            instance,
            error: if requested {
                format!("SERVICE_STOP_CLEANUP_FAILED: {error}")
            } else {
                error.to_string()
            },
        },
    };
    let mut terminal = event.to_value();
    terminal["pid"] = std::process::id().into();
    let logged = log_value(&terminal);
    let failed = result.is_err() || logged.is_err();
    if logged.is_err() {
        TERMINAL_WRITE_FAILED.store(true, Ordering::Release);
    }
    let exit = if failed && !requested {
        ERROR_SERVICE_SPECIFIC_ERROR.0
    } else {
        0
    };
    set_status(SERVICE_STOPPED, exit, 0, 0);
    STATUS_HANDLE.store(ptr::null_mut(), Ordering::Release);
}

fn initialize_and_run(instance: &str) -> io::Result<()> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    *STOP.lock().map_err(|_| io::Error::other("STOP_LOCK"))? = Some(sender);
    let result = (|| -> io::Result<()> {
        init_log(instance)?;
        output::set_event_writer(log_published).map_err(|error| io::Error::other(error.to_string()))?;
        log_event(NodeEvent::ServiceStarting {
            instance: instance.to_owned(),
            service: service_name(instance),
        })?;
        let selected: Instance = instance
            .parse::<Instance>()
            .map_err(|error: network_registry::SelectionError| {
                io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
            })?;
        let network = network_registry::resolve(Some(&selected))
            .map_err(|error| io::Error::new(io::ErrorKind::NotFound, error.to_string()))?;
        let running = || {
            if !STOPPING.load(Ordering::Acquire) {
                set_status(SERVICE_RUNNING, 0, 0, 0);
            }
        };
        let service = runtime::ServiceControl {
            stop: receiver,
            ready: Box::new(running),
            starting: |checkpoint| set_status(SERVICE_START_PENDING, 0, checkpoint, 30_000),
            stopping,
        };
        runtime::run_service(&network.member_config, service).map_err(|error| match error {
            Error::Rpc(failure) => io::Error::other(failure.reason()),
            other => io::Error::other(other.to_string()),
        })
    })();
    if let Ok(mut stop) = STOP.lock() {
        let _ = stop.take();
    }
    result
}

struct LogFile {
    file: Option<File>,
    path: PathBuf,
    dir: PathBuf,
}

static LOG: OnceLock<Mutex<LogFile>> = OnceLock::new();

fn open_log_file(dir: &Path, create: bool) -> io::Result<(File, PathBuf)> {
    let directory = bee_local_config::ProtectedDir::open(dir)?;
    let name = OsStr::new("member.jsonl");
    let mut file = match directory.open_file(name, true) {
        Ok(file) => file,
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => directory.create_file(name)?,
        Err(error) => return Err(error),
    };
    file.seek(SeekFrom::End(0))?;
    Ok((file, dir.join(name)))
}

fn init_log(instance: &str) -> io::Result<()> {
    let dir = bee_local_config::service_log_dir(instance)?;
    let (file, path) = open_log_file(&dir, true)?;
    LOG.set(Mutex::new(LogFile {
        file: Some(file),
        path,
        dir,
    }))
    .map_err(|_| io::Error::other("LOG_ALREADY_INITIALIZED"))
}

fn rotate_log(log: &mut LogFile) -> io::Result<File> {
    log.file.take();
    let rotated = log.path.with_extension("jsonl.1");
    let _ = std::fs::remove_file(&rotated);
    let _ = std::fs::rename(&log.path, &rotated);
    let (file, _) = open_log_file(&log.dir, true)?;
    Ok(file)
}

fn log_event(event: NodeEvent) -> io::Result<()> {
    log_value(&event.to_value())
}

fn log_published(event: &PublishedEvent) -> io::Result<()> {
    log_value(&event.to_value())
}

fn log_value(value: &Value) -> io::Result<()> {
    let log = LOG.get().ok_or_else(|| io::Error::other("SERVICE_LOG_UNAVAILABLE"))?;
    let mut log = log.lock().map_err(|_| io::Error::other("LOG_LOCK"))?;
    if log
        .file
        .as_ref()
        .is_some_and(|file| file.metadata().is_ok_and(|meta| meta.len() >= LOG_LIMIT))
    {
        let file = rotate_log(&mut log)?;
        log.file = Some(file);
    }
    let line = serde_json::to_string(value).map_err(io::Error::other)?;
    let file = log.file.as_mut().ok_or_else(|| io::Error::other("LOG_FILE_MISSING"))?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()
}
