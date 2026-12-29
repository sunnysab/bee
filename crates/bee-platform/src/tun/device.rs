//! Wintun 设备和环形缓冲区的独占句柄。
use std::{
    cell::Cell,
    collections::BTreeSet,
    ffi::c_void,
    io,
    path::Path,
    ptr::{self, NonNull},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use windows::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, FreeLibrary, HANDLE, HMODULE, WIN32_ERROR},
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Security::{CheckTokenMembership, CreateWellKnownSid, PSID, WinBuiltinAdministratorsSid},
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW,
                RegQueryValueExW, RegSetValueExW,
            },
            Threading::{
                CloseThreadpoolWait, CreateThreadpoolWait, PTP_CALLBACK_INSTANCE, PTP_WAIT, SetThreadpoolWait,
                WaitForThreadpoolWaitCallbacks,
            },
        },
    },
    core::{GUID, PCWSTR, PWSTR, s, w},
};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
const RING_CAPACITY: u32 = 0x40000;
const ADAPTER_NAME_PREFIX: &str = "Bee";
const ADAPTER_DESCRIPTION_PREFIX: &str = "Bee Virtual Network";
type Raw = *mut c_void;

struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: LoadLibraryExW 取得的模块引用只在此处释放。
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

struct Api {
    _library: Library,
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Raw,
    close: unsafe extern "system" fn(Raw),
    luid: unsafe extern "system" fn(Raw, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(Raw, u32) -> Raw,
    end: unsafe extern "system" fn(Raw),
    event: unsafe extern "system" fn(Raw) -> HANDLE,
    receive: unsafe extern "system" fn(Raw, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Raw, *mut u8),
    allocate: unsafe extern "system" fn(Raw, u32) -> *mut u8,
    send: unsafe extern "system" fn(Raw, *mut u8),
}

impl Api {
    fn load() -> io::Result<Self> {
        // SAFETY: 固定文件名；主模块和依赖项均只从受系统保护的目录加载。
        let library = Library(unsafe { LoadLibraryExW(w!("wintun.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }?);
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                // SAFETY: DLL 引用保留在 Api 中，字段类型对应 Wintun SDK 中的原型。
                unsafe {
                    let export = GetProcAddress(library.0, s!($name)).ok_or_else(io::Error::last_os_error)?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(export)
                }
            }};
        }
        Ok(Self {
            create: symbol!(
                "WintunCreateAdapter",
                unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Raw
            ),
            close: symbol!("WintunCloseAdapter", unsafe extern "system" fn(Raw)),
            luid: symbol!("WintunGetAdapterLUID", unsafe extern "system" fn(Raw, *mut NET_LUID_LH)),
            start: symbol!("WintunStartSession", unsafe extern "system" fn(Raw, u32) -> Raw),
            end: symbol!("WintunEndSession", unsafe extern "system" fn(Raw)),
            event: symbol!("WintunGetReadWaitEvent", unsafe extern "system" fn(Raw) -> HANDLE),
            receive: symbol!(
                "WintunReceivePacket",
                unsafe extern "system" fn(Raw, *mut u32) -> *mut u8
            ),
            release: symbol!("WintunReleaseReceivePacket", unsafe extern "system" fn(Raw, *mut u8)),
            allocate: symbol!(
                "WintunAllocateSendPacket",
                unsafe extern "system" fn(Raw, u32) -> *mut u8
            ),
            send: symbol!("WintunSendPacket", unsafe extern "system" fn(Raw, *mut u8)),
            _library: library,
        })
    }
}

pub fn require_admin() -> io::Result<()> {
    let mut sid = [0u32; 17]; // SECURITY_MAX_SID_SIZE，按 DWORD 对齐。
    let mut size = size_of_val(&sid) as u32;
    let sid = PSID(sid.as_mut_ptr().cast());
    let mut member = false.into();
    // SAFETY: SID 缓冲区对齐且长度准确；None 查询调用线程的有效令牌。
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size)?;
        CheckTokenMembership(None, sid, &mut member)?;
    }
    if member.as_bool() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WINDOWS_HOST_REQUIRES_ADMINISTRATOR",
        ))
    }
}

struct Adapter {
    api: Api,
    handle: NonNull<c_void>,
}
impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: 此句柄由 CreateAdapter 创建；Session 在 Adapter 之前释放。
        unsafe { (self.api.close)(self.handle.as_ptr()) };
    }
}

// 每个会话只注册一个单次等待。select! 取消 ready() 时保留注册和未消费的通知。
struct ReadWait {
    wait: PTP_WAIT,
    notify: Arc<tokio::sync::Notify>,
    armed: Cell<bool>,
}

impl ReadWait {
    fn new() -> io::Result<Self> {
        unsafe extern "system" fn wake(_: PTP_CALLBACK_INSTANCE, context: *mut c_void, _: PTP_WAIT, _: u32) {
            // SAFETY: notify 的地址固定，释放前会等待所有回调退出。
            unsafe { &*context.cast::<tokio::sync::Notify>() }.notify_one();
        }
        let notify = Arc::new(tokio::sync::Notify::new());
        let context = Arc::as_ptr(&notify).cast_mut().cast();
        // SAFETY: 回调只共享访问 notify，不依赖 Device 的地址。
        let wait = unsafe { CreateThreadpoolWait(Some(wake), Some(context), None)? };
        Ok(Self {
            wait,
            notify,
            armed: Cell::new(false),
        })
    }

    async fn ready(&self, event: HANDLE) {
        if !self.armed.replace(true) {
            // SAFETY: 会话持有事件；停止等待并回收回调后才结束会话。
            unsafe { SetThreadpoolWait(self.wait, Some(event), None) };
        }
        self.notify.notified().await;
        self.armed.set(false);
    }

    fn cancel(&self) {
        // SAFETY: 先禁止新回调，再取消尚未开始的回调并等待运行中的回调返回。
        unsafe {
            SetThreadpoolWait(self.wait, None, None);
            WaitForThreadpoolWaitCallbacks(self.wait, true);
        }
    }
}

impl Drop for ReadWait {
    fn drop(&mut self) {
        // SAFETY: Device 析构时已取消等待，构造失败时尚未注册事件。
        unsafe { CloseThreadpoolWait(self.wait) };
    }
}

struct Session {
    read_wait: ReadWait,
    handle: NonNull<c_void>,
    end: unsafe extern "system" fn(Raw),
}

pub(super) struct Device {
    // 构造后出错或任务取消时，也必须先结束会话，再关闭适配器和 DLL。
    session: Session,
    adapter: Adapter,
    pub name: String,
    pub luid: NET_LUID_LH,
    pub guid: GUID,
    pub index: u32,
    pub generation: u64,
    profile: String,
    profile_named: Cell<bool>,
}

#[derive(Clone)]
struct InterfaceRecord {
    guid: GUID,
    luid: u64,
    index: u32,
    alias: String,
}

fn wide_text(value: &[u16]) -> String {
    let length = value.iter().position(|&unit| unit == 0).unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

fn interface_records() -> io::Result<Vec<InterfaceRecord>> {
    let mut table = ptr::null_mut();
    // SAFETY: IP Helper 把输出指针写为成功分配的表。
    unsafe { GetIfTable2(&mut table) }.ok()?;
    // SAFETY: 成功返回的表含 NumEntries 行，直到 FreeMibTable 时有效。
    let records = unsafe {
        let rows = std::slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        rows.iter()
            .map(|row| InterfaceRecord {
                guid: row.InterfaceGuid,
                luid: row.InterfaceLuid.Value,
                index: row.InterfaceIndex,
                alias: wide_text(&row.Alias),
            })
            .collect()
    };
    unsafe { FreeMibTable(table.cast()) };
    Ok(records)
}

/// IP Helper 的接口行可能比设备多存活很久。在场设备包括已禁用或断链的网卡；
/// 只有完整枚举且每个设备的实例 GUID 都明确不同，才能确认目标不在场。
fn pnp_present(guid: GUID) -> io::Result<bool> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DICS_FLAG_GLOBAL, DIGCF_PRESENT, DIREG_DRV, GUID_DEVCLASS_NET, SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiOpenDevRegKey,
    };
    use windows::Win32::System::Com::IIDFromString;

    // SAFETY: 网络设备安装类 GUID 有效，不按枚举器或窗口过滤。
    let devices = unsafe { SetupDiGetClassDevsW(Some(&GUID_DEVCLASS_NET), None, None, DIGCF_PRESENT) }?;
    let result = (|| {
        let mut device = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        for i in 0..=u32::MAX {
            // SAFETY: 列表仍有效，输出结构已填写大小。
            if let Err(error) = unsafe { SetupDiEnumDeviceInfo(devices, i, &mut device) } {
                if error.code() == ERROR_NO_MORE_ITEMS.to_hresult() {
                    return Ok(false);
                }
                return Err(error.into());
            }
            // SAFETY: 设备来自此列表，仅打开全局驱动软件键读取实例标识。
            let key = unsafe { SetupDiOpenDevRegKey(devices, &device, DICS_FLAG_GLOBAL.0, 0, DIREG_DRV, KEY_READ.0) }?;
            let mut value = [0u16; 39];
            let mut bytes = size_of_val(&value) as u32;
            let mut kind = REG_SZ;
            // SAFETY: 输出缓冲按字节计长，读取后立即关闭本次取得的键。
            let status = unsafe {
                let status = RegQueryValueExW(
                    key,
                    w!("NetCfgInstanceId"),
                    None,
                    Some(&mut kind),
                    Some(value.as_mut_ptr().cast()),
                    Some(&mut bytes),
                );
                let _ = RegCloseKey(key);
                status
            };
            win(status)?;
            if kind != REG_SZ
                || bytes as usize != size_of_val(&value)
                || value[38] != 0
                || value[..38].contains(&0)
                || value[0] != b'{' as u16
                || value[37] != b'}' as u16
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WINDOWS_HOST_NETCFG_INSTANCE_ID",
                ));
            }
            // SAFETY: 已检查带花括号的 GUID 字符串及末尾 NUL。
            if unsafe { IIDFromString(PCWSTR(value.as_ptr())) }? == guid {
                return Ok(true);
            }
        }
        Err(io::Error::other("WINDOWS_HOST_DEVICE_ENUM_OVERFLOW"))
    })();
    // SAFETY: 列表由本次查询独占，枚举已结束。
    unsafe { SetupDiDestroyDeviceInfoList(devices) }?;
    result
}

fn parse_adapter_number(value: &str, prefix: &str) -> Option<u32> {
    let suffix = value.strip_prefix(prefix)?;
    let digits = suffix.split_whitespace().next()?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number = digits.parse::<u32>().ok()?;
    (number > 0).then_some(number)
}

fn next_free_number(occupied: &BTreeSet<u32>) -> Option<u32> {
    let mut number = 1u32;
    while occupied.contains(&number) {
        number = number.checked_add(1)?;
    }
    Some(number)
}

fn read_saved_number(path: &Path, guid: u128) -> Option<u32> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fields = text.split_whitespace();
    let saved = u128::from_str_radix(fields.next()?, 16).ok()?;
    let number = fields.next()?.parse::<u32>().ok()?;
    (saved == guid && number > 0 && fields.next().is_none()).then_some(number)
}

fn save_number(path: &Path, guid: u128, number: u32) -> io::Result<()> {
    std::fs::write(path, format!("{guid:032x} {number}\n"))
}

/// 绑定到网络与成员身份的 Wintun 标识；准备阶段不创建设备。
pub struct TunnelIdentity {
    guid: GUID,
    name: String,
    wide: Vec<u16>,
    description: String,
    description_wide: Vec<u16>,
    profile: String,
}

impl TunnelIdentity {
    pub const RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

    pub async fn prepare(mut instance: [u8; 16], state_file: Option<&Path>, profile: &str) -> io::Result<Self> {
        use std::time::Duration;
        use tokio::time::{Instant, sleep_until};

        // RFC 9562 UUIDv8：保留实例摘要中的 122 位，固定版本与变体。
        instance[6] = (instance[6] & 0x0f) | 0x80;
        instance[8] = (instance[8] & 0x3f) | 0x80;
        let guid = GUID::from_u128(u128::from_be_bytes(instance));
        let guid_key = guid.to_u128();
        let saved = state_file.and_then(|path| read_saved_number(path, guid_key));
        let mut selected = None;
        // 旧进程退出后，Windows 可能仍在异步拆除设备。仅等待同一实例的接口。
        let deadline = Instant::now() + Self::RELEASE_WAIT;
        let mut delay = Duration::from_millis(100);
        loop {
            let records = interface_records()?;
            if let Some(current) = records.iter().find(|record| record.guid == guid) {
                selected = parse_adapter_number(&current.alias, ADAPTER_NAME_PREFIX).or(selected);
            }
            if pnp_present(guid)? {
                if Instant::now() >= deadline {
                    return Err(occupied("WINDOWS_HOST_GUID_RELEASE_TIMEOUT"));
                }
                sleep_until((Instant::now() + delay).min(deadline)).await;
                delay = (delay * 2).min(Duration::from_secs(2));
                continue;
            }
            let mut occupied = BTreeSet::new();
            for record in records.iter().filter(|record| record.guid != guid) {
                if let Some(number) = parse_adapter_number(&record.alias, ADAPTER_NAME_PREFIX) {
                    occupied.insert(number);
                }
            }
            let number = match selected.or(saved) {
                Some(number) if !occupied.contains(&number) => number,
                _ => next_free_number(&occupied).ok_or_else(|| io::Error::other("BEETUNNEL_EXHAUSTED"))?,
            };
            if let Some(path) = state_file {
                save_number(path, guid_key, number)?;
            }
            let name = format!("{ADAPTER_NAME_PREFIX}{number}");
            let description = ADAPTER_DESCRIPTION_PREFIX.to_owned();
            let wide = name.encode_utf16().chain([0]).collect();
            let description_wide = description.encode_utf16().chain([0]).collect();
            return Ok(Self {
                guid,
                name,
                wide,
                description,
                description_wide,
                profile: profile.to_owned(),
            });
        }
    }

    fn present(&self) -> io::Result<bool> {
        let records = interface_records()?;
        if pnp_present(self.guid)? {
            return Ok(true);
        }
        if records
            .iter()
            .any(|record| record.guid != self.guid && record.alias.eq_ignore_ascii_case(&self.name))
        {
            return Err(occupied("WINDOWS_HOST_ALIAS_IN_USE"));
        }
        Ok(false)
    }
}

fn occupied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, reason)
}
/// NLA 给新适配器的连接配置文件名是 `Bee-<GUID 十六进制>`；改写为网络名，
/// 让控制面板显示网络而不是散列。配置文件尚未出现时返回 false，由调用方重试。
fn set_profile_name(guid: u128, name: &str) -> io::Result<bool> {
    let default = format!("Bee-{guid:032x}");
    let named: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut profiles = HKEY(ptr::null_mut());
    // SAFETY: 路径是常量，profiles 是有效出参。
    win(unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"),
            None,
            KEY_READ | KEY_SET_VALUE,
            &mut profiles,
        )
    })?;
    let outcome = (|| -> io::Result<bool> {
        let mut index = 0;
        loop {
            let mut subkey = [0u16; 64];
            let mut length = subkey.len() as u32;
            // SAFETY: subkey 和 length 在调用期间有效。
            let code = unsafe {
                RegEnumKeyExW(
                    profiles,
                    index,
                    Some(PWSTR(subkey.as_mut_ptr())),
                    &mut length,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if code.0 == ERROR_NO_MORE_ITEMS.0 {
                break;
            }
            win(code)?;
            let mut profile = HKEY(ptr::null_mut());
            // SAFETY: 子键名以 NUL 结尾，profiles 句柄有效。
            win(unsafe {
                RegOpenKeyExW(
                    profiles,
                    PCWSTR(subkey.as_ptr()),
                    None,
                    KEY_READ | KEY_SET_VALUE,
                    &mut profile,
                )
            })?;
            // SAFETY: profile 句柄在闭包结束后关闭。
            let matched = (|| -> io::Result<bool> {
                let mut current = vec![0u16; 128];
                let mut size = (current.len() * 2) as u32;
                // SAFETY: current 和 size 在调用期间有效。
                win(unsafe {
                    RegQueryValueExW(
                        profile,
                        w!("ProfileName"),
                        None,
                        None,
                        Some(current.as_mut_ptr().cast()),
                        Some(&mut size),
                    )
                })?;
                let end = current.iter().position(|&unit| unit == 0).unwrap_or(current.len());
                let text = String::from_utf16_lossy(&current[..end]);
                if text == *name {
                    return Ok(true);
                }
                if text != default {
                    return Ok(false);
                }
                for value in [w!("ProfileName"), w!("Description")] {
                    // SAFETY: named 以 NUL 结尾并在调用期间存活。
                    win(unsafe {
                        RegSetValueExW(
                            profile,
                            value,
                            None,
                            REG_SZ,
                            Some(std::slice::from_raw_parts(named.as_ptr().cast::<u8>(), named.len() * 2)),
                        )
                    })?;
                }
                Ok(true)
            })();
            // SAFETY: profile 句柄由上一次打开成功取得。
            let _ = unsafe { RegCloseKey(profile) };
            if matched? {
                return Ok(true);
            }
            index += 1;
        }
        Ok(false)
    })();
    // SAFETY: profiles 句柄由打开成功取得。
    let _ = unsafe { RegCloseKey(profiles) };
    outcome
}

fn win(code: WIN32_ERROR) -> io::Result<()> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.0 as i32))
    }
}

impl Adapter {
    async fn close(
        self,
        luid: NET_LUID_LH,
        guid: GUID,
        index: Option<u32>,
        generation: u64,
        start: tokio::time::Instant,
    ) -> io::Result<()> {
        use std::time::Duration;
        // SAFETY: LUID 来自本次创建的适配器，Value 是完整的 64 位表示。
        let luid = unsafe { luid.Value };
        drop(self);
        // CloseAdapter 不返回移除结果。即使首次查表失败也有句柄提供的 LUID。
        loop {
            let records = interface_records()?;
            if records
                .iter()
                .any(|row| row.luid == luid && (row.guid != guid || index.is_some_and(|index| row.index != index)))
            {
                return Err(occupied("WINDOWS_HOST_LUID_IDENTITY_CHANGED"));
            }
            if records.iter().any(|row| row.guid == guid && row.luid != luid) {
                return Err(occupied("WINDOWS_HOST_GUID_REAPPEARED"));
            }
            if !pnp_present(guid)? {
                return Ok(());
            }
            if start.elapsed() >= Duration::from_secs(20) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "WINDOWS_HOST_DEVICE_NOT_RELEASED guid={:?} luid={luid} index={} generation={generation}",
                        guid,
                        index.unwrap_or(0)
                    ),
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Device {
    pub async fn create(identity: TunnelIdentity) -> io::Result<Self> {
        let api = Api::load()?;
        if identity.present()? {
            return Err(occupied("WINDOWS_HOST_GUID_IN_USE"));
        }
        let TunnelIdentity {
            guid: requested,
            name,
            wide,
            description,
            description_wide,
            profile,
        } = identity;
        let mut luid = NET_LUID_LH::default();
        // SAFETY: 两个名称是 NUL 结尾的宽字符串；GUID 在同步调用期间有效。
        // 只调用创建 API，绝不按名称打开或接管已有的适配器。
        let handle = unsafe { (api.create)(PCWSTR(wide.as_ptr()), PCWSTR(description_wide.as_ptr()), &requested) };
        let handle = NonNull::new(handle).ok_or_else(io::Error::last_os_error)?;
        let adapter = Adapter { api, handle };
        // SAFETY: Adapter 持有设备句柄，LUID 输出指向可写存储。
        unsafe { (adapter.api.luid)(handle.as_ptr(), &mut luid) };
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let mut guid = requested;
        let mut index = None;
        let setup = (|| -> io::Result<Session> {
            let row = interface(luid)?;
            guid = row.InterfaceGuid;
            index = Some(row.InterfaceIndex);
            if guid != requested
                || !row.Alias.starts_with(&wide)
                || !wide_text(&row.Description).starts_with(&description)
                || row.InterfaceIndex == 0
            {
                return Err(io::Error::other("WINDOWS_HOST_DEVICE_IDENTITY"));
            }
            let read_wait = ReadWait::new()?;
            // SAFETY: 适配器仍存活，容量为 SDK 允许的二次幂。
            let session = unsafe { (adapter.api.start)(handle.as_ptr(), RING_CAPACITY) };
            Ok(Session {
                read_wait,
                handle: NonNull::new(session).ok_or_else(io::Error::last_os_error)?,
                end: adapter.api.end,
            })
        })();
        let session = match setup {
            Ok(session) => session,
            Err(error) => {
                let close = adapter
                    .close(luid, guid, index, generation, tokio::time::Instant::now())
                    .await;
                return Err(super::with_cleanup(error, close));
            }
        };
        Ok(Self {
            session,
            adapter,
            name,
            luid,
            guid,
            index: index.expect("validated interface index"),
            generation,
            profile_named: Cell::new(set_profile_name(guid.to_u128(), &profile).unwrap_or(false)),
            profile,
        })
    }

    pub async fn close(self) -> io::Result<()> {
        use std::time::Duration;
        use tokio::time::{Instant, sleep};
        use windows::Win32::NetworkManagement::Ndis::MediaConnectStateDisconnected;

        let start = Instant::now();
        drop(self.session);
        // 先让网络栈处理会话断链，再请求 PnP 移除。未收到断链也必须关闭自有句柄。
        while start.elapsed() < Duration::from_secs(2) {
            let Ok(row) = interface(self.luid) else { break };
            if row.InterfaceGuid != self.guid
                || row.InterfaceIndex != self.index
                || row.MediaConnectState == MediaConnectStateDisconnected
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        self.adapter
            .close(self.luid, self.guid, Some(self.index), self.generation, start)
            .await
    }

    pub fn check(&self) -> io::Result<()> {
        let row = interface(self.luid)?;
        if row.InterfaceGuid != self.guid || row.InterfaceIndex != self.index {
            return Err(io::Error::other("WINDOWS_HOST_DEVICE_CHANGED"));
        }
        if !self.profile_named.get() && set_profile_name(self.guid.to_u128(), &self.profile).unwrap_or(false) {
            self.profile_named.set(true);
        }
        Ok(())
    }

    pub async fn ready(&self) -> io::Result<()> {
        // SAFETY: 事件归 session 所有；等待不关闭事件，也不移交其句柄。
        let event = unsafe { (self.adapter.api.event)(self.session.handle.as_ptr()) };
        if event.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        self.session.read_wait.ready(event).await;
        Ok(())
    }

    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        let mut length = 0;
        let session = self.session.handle.as_ptr();
        // SAFETY: session 存活，length 为有效输出；返回的包归该 session 所有。
        let packet = unsafe { (self.adapter.api.receive)(session, &mut length) };
        if packet.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS.0 as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        // SAFETY: SDK 保证 length 字节可读；复制完立即归还整包。
        let bytes = unsafe { std::slice::from_raw_parts(packet, length as usize).to_vec() };
        unsafe { (self.adapter.api.release)(session, packet) };
        Ok(Some(bytes))
    }

    pub fn write(&self, packet: &[u8]) -> io::Result<()> {
        let session = self.session.handle.as_ptr();
        // SAFETY: session 存活，调用者已把包长限制在设备 MTU 以内。
        let buffer = unsafe { (self.adapter.api.allocate)(session, packet.len() as u32) };
        if buffer.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW.0 as i32) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(error)
            };
        }
        // SAFETY: SDK 分配了请求的字节数，源不与环重叠；SendPacket 接管缓冲区。
        unsafe {
            ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (self.adapter.api.send)(session, buffer);
        }
        Ok(())
    }
}

fn interface(luid: NET_LUID_LH) -> io::Result<MIB_IF_ROW2> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: row 已初始化，调用仅在返回前写入此行。
    unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut row) }.ok()?;
    Ok(row)
}

impl Drop for Session {
    fn drop(&mut self) {
        self.read_wait.cancel();
        // SAFETY: 独占会话，回调已退出，持有 DLL 的 Adapter 在 Session 之后释放。
        unsafe { (self.end)(self.handle.as_ptr()) };
    }
}
