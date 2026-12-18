//! Wintun 设备和环形缓冲区的独占句柄。
use std::{
    cell::Cell,
    ffi::c_void,
    io,
    ptr::{self, NonNull},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
            ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND, FreeLibrary, HANDLE, HMODULE,
        },
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Security::{CheckTokenMembership, CreateWellKnownSid, PSID, WinBuiltinAdministratorsSid},
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Threading::{
                CloseThreadpoolWait, CreateThreadpoolWait, PTP_CALLBACK_INSTANCE, PTP_WAIT,
                SetThreadpoolWait, WaitForThreadpoolWaitCallbacks,
            },
        },
    },
    core::{GUID, PCWSTR, s, w},
};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
const RING_CAPACITY: u32 = 0x40000;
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
        let library = Library(unsafe {
            LoadLibraryExW(w!("wintun.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
        }?);
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                // SAFETY: DLL 引用保留在 Api 中，字段类型对应 Wintun SDK 中的原型。
                unsafe {
                    let export = GetProcAddress(library.0, s!($name))
                        .ok_or_else(io::Error::last_os_error)?;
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
            luid: symbol!(
                "WintunGetAdapterLUID",
                unsafe extern "system" fn(Raw, *mut NET_LUID_LH)
            ),
            start: symbol!(
                "WintunStartSession",
                unsafe extern "system" fn(Raw, u32) -> Raw
            ),
            end: symbol!("WintunEndSession", unsafe extern "system" fn(Raw)),
            event: symbol!(
                "WintunGetReadWaitEvent",
                unsafe extern "system" fn(Raw) -> HANDLE
            ),
            receive: symbol!(
                "WintunReceivePacket",
                unsafe extern "system" fn(Raw, *mut u32) -> *mut u8
            ),
            release: symbol!(
                "WintunReleaseReceivePacket",
                unsafe extern "system" fn(Raw, *mut u8)
            ),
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
        unsafe extern "system" fn wake(
            _: PTP_CALLBACK_INSTANCE,
            context: *mut c_void,
            _: PTP_WAIT,
            _: u32,
        ) {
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

pub(super) struct Device {
    read_wait: ReadWait,
    adapter: Adapter,
    session: NonNull<c_void>,
    pub name: String,
    pub luid: NET_LUID_LH,
    pub guid: GUID,
    pub index: u32,
    pub generation: u64,
}

/// 绑定到网络与成员身份的 Wintun 标识；准备阶段不创建设备。
pub struct TunnelIdentity {
    guid: GUID,
    name: String,
    wide: Vec<u16>,
}

impl TunnelIdentity {
    pub async fn prepare(mut instance: [u8; 16]) -> io::Result<Self> {
        use std::time::Duration;
        use tokio::time::{Instant, sleep_until};

        // RFC 9562 UUIDv8：保留实例摘要中的 122 位，固定版本与变体。
        instance[6] = (instance[6] & 0x0f) | 0x80;
        instance[8] = (instance[8] & 0x3f) | 0x80;
        let guid = GUID::from_u128(u128::from_be_bytes(instance));
        let name = format!("Bee-{:032x}", guid.to_u128());
        let wide = name.encode_utf16().chain([0]).collect();
        let identity = Self { guid, name, wide };
        // 旧进程退出后，Windows 可能仍在异步拆除设备。仅等待同一实例的接口。
        let deadline = Instant::now() + Duration::from_secs(180);
        let mut delay = Duration::from_millis(100);
        while identity.present()? {
            if Instant::now() >= deadline {
                return Err(occupied());
            }
            sleep_until((Instant::now() + delay).min(deadline)).await;
            delay = (delay * 2).min(Duration::from_secs(2));
        }
        Ok(identity)
    }

    fn present(&self) -> io::Result<bool> {
        let mut by_name = NET_LUID_LH::default();
        let mut by_guid = NET_LUID_LH::default();
        // SAFETY: 名称以 NUL 结尾，两个输出参数分别独占可写存储。
        let alias =
            unsafe { ConvertInterfaceAliasToLuid(PCWSTR(self.wide.as_ptr()), &mut by_name) };
        let guid = unsafe { ConvertInterfaceGuidToLuid(&self.guid, &mut by_guid) };
        for (status, luid) in [(alias, by_name), (guid, by_guid)] {
            if matches!(status, ERROR_INVALID_PARAMETER | ERROR_NOT_FOUND) {
                continue;
            }
            status.ok()?;
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: luid,
                ..Default::default()
            };
            // SAFETY: LUID 查询成功，row 是有效的独占输出存储。
            let status = unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &mut row) };
            // 名称/GUID 映射可能比接口行保留更久；只有明确不存在才能继续。
            if matches!(status, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND) {
                continue;
            }
            status.ok()?;
            if row.InterfaceGuid != self.guid || !row.Alias.starts_with(&self.wide) {
                return Err(occupied());
            }
            return Ok(true);
        }
        Ok(false)
    }
}

fn occupied() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Bee adapter alias or GUID in use",
    )
}

impl Device {
    pub fn create(identity: TunnelIdentity) -> io::Result<Self> {
        let api = Api::load()?;
        if identity.present()? {
            return Err(occupied());
        }
        let TunnelIdentity {
            guid: requested,
            name,
            wide,
        } = identity;
        let mut luid = NET_LUID_LH::default();
        // SAFETY: 两个名称是 NUL 结尾的宽字符串；GUID 在同步调用期间有效。
        // 只调用创建 API，绝不按名称打开或接管已有的适配器。
        let handle = unsafe { (api.create)(PCWSTR(wide.as_ptr()), w!("Bee"), &requested) };
        let handle = NonNull::new(handle).ok_or_else(io::Error::last_os_error)?;
        let adapter = Adapter { api, handle };
        // SAFETY: Adapter 持有设备句柄，LUID 输出指向可写存储。
        unsafe { (adapter.api.luid)(handle.as_ptr(), &mut luid) };
        let row = interface(luid)?;
        if row.InterfaceGuid != requested
            || !row.Alias.starts_with(&wide)
            || row.InterfaceIndex == 0
        {
            return Err(io::Error::other("WINDOWS_HOST_DEVICE_IDENTITY"));
        }
        let read_wait = ReadWait::new()?;
        // SAFETY: 适配器仍存活，容量为 SDK 允许的二次幂。
        let session = unsafe { (adapter.api.start)(handle.as_ptr(), RING_CAPACITY) };
        let session = NonNull::new(session).ok_or_else(io::Error::last_os_error)?;
        Ok(Self {
            read_wait,
            adapter,
            session,
            name,
            luid,
            guid: row.InterfaceGuid,
            index: row.InterfaceIndex,
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        })
    }

    pub fn check(&self) -> io::Result<()> {
        let row = interface(self.luid)?;
        if row.InterfaceGuid != self.guid || row.InterfaceIndex != self.index {
            return Err(io::Error::other("WINDOWS_HOST_DEVICE_CHANGED"));
        }
        Ok(())
    }

    pub async fn ready(&self) -> io::Result<()> {
        // SAFETY: 事件归 session 所有；等待不关闭事件，也不移交其句柄。
        let event = unsafe { (self.adapter.api.event)(self.session.as_ptr()) };
        if event.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        self.read_wait.ready(event).await;
        Ok(())
    }

    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        let mut length = 0;
        let session = self.session.as_ptr();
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
        let session = self.session.as_ptr();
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

impl Drop for Device {
    fn drop(&mut self) {
        self.read_wait.cancel();
        // SAFETY: 独占 session 句柄，设备和 DLL 在此方法结束后才释放。
        unsafe { (self.adapter.api.end)(self.session.as_ptr()) };
    }
}
