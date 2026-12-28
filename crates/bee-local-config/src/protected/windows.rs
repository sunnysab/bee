//! Windows 受保护文件读取：固定每个路径组件，并检查打开对象的所有者和 DACL。
use super::ConfigError;
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
};
use windows::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, FileRenameInformationEx, NtCreateFile,
            NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING},
        Storage::FileSystem::{
            FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_WRITE,
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
            FileDispositionInfo, GetFileType, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, QueryDosDeviceW, READ_CONTROL, SYNCHRONIZE,
            SetFileInformationByHandle, VOLUME_NAME_NT,
        },
        System::IO::IO_STATUS_BLOCK,
    },
    core::{PCWSTR, PWSTR},
};

mod acl;
use acl::{Descriptor, Scope, User, creation_descriptor, public_creation_descriptor, safe_acl, system_error};

/// 仅检查本地私有文件的路径形状。实际读取仍须通过 ProtectedDir 验证目录和文件。
pub fn valid_private_path(path: &Path) -> bool {
    let mut parts = path.components();
    matches!(parts.next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
        && matches!(parts.next(), Some(Component::RootDir))
        && parts.clone().count() >= 2
        && parts.all(|part| matches!(part, Component::Normal(name) if valid_component(name)))
        && !path.as_os_str().to_string_lossy().ends_with(['/', '\\'])
}

fn valid_component(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    if name.chars().any(|c| r#"\/:*?"<>|"#.contains(c) || c.is_control())
        || name.is_empty()
        || name.ends_with(['.', ' '])
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("");
    let stem = stem.to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn local_volume_name(target: &str) -> bool {
    const PREFIX: &str = r"\Device\HarddiskVolume";
    target
        .get(..PREFIX.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(PREFIX))
        && target
            .get(PREFIX.len()..)
            .is_some_and(|tail| !tail.is_empty() && tail.bytes().all(|c| c.is_ascii_digit()))
}

/// 在打开路径前解析盘符，只接受物理本地卷设备名。
fn physical_volume_name(drive: &OsStr) -> io::Result<String> {
    let mut drive: Vec<u16> = drive.encode_wide().collect();
    drive.push(0);
    let mut target = [0u16; 1024];
    // SAFETY: drive 以 NUL 结尾；target 为可写的 UTF-16 缓冲区。
    let count = unsafe { QueryDosDeviceW(PCWSTR(drive.as_ptr()), Some(&mut target)) };
    if count == 0 || count as usize > target.len() {
        return Err(io::Error::last_os_error());
    }
    let end = target[..count as usize]
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| io::Error::other("invalid DOS device name"))?;
    let target = String::from_utf16(&target[..end]).map_err(|_| io::Error::other("invalid DOS device name"))?;
    if !local_volume_name(&target) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsupported volume mapping",
        ));
    }
    Ok(target)
}

/// 对已经打开的物理卷根复核句柄指向的设备。
fn check_local_volume(target: &str, root: &File) -> io::Result<()> {
    let mut actual = [0u16; 1024];
    // VOLUME_NAME_NT 返回打开句柄实际指向的 NT 设备路径。
    // SAFETY: root 是有效句柄，actual 的大小单位为 UTF-16 码元。
    let count = unsafe { GetFinalPathNameByHandleW(HANDLE(root.as_raw_handle()), &mut actual, VOLUME_NAME_NT) };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    if count as usize >= actual.len() {
        return Err(io::Error::other("volume path too long"));
    }
    let actual = String::from_utf16(&actual[..count as usize]).map_err(|_| io::Error::other("invalid volume path"))?;
    if !actual.trim_end_matches('\\').eq_ignore_ascii_case(target) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "volume root changed"));
    }
    Ok(())
}

/// 相对已打开的目录句柄打开单个组件；调用者仍须验证所有者及 DACL。
fn open_component(directory: &File, component: &OsStr, is_directory: bool) -> io::Result<File> {
    open_component_with(directory, component, is_directory, false, false, None)
}

fn open_component_with(
    directory: &File,
    component: &OsStr,
    is_directory: bool,
    writable: bool,
    share_delete: bool,
    create: Option<&Descriptor>,
) -> io::Result<File> {
    open_component_with_delete(
        directory,
        component,
        is_directory,
        writable,
        share_delete,
        create,
        false,
    )
}

fn open_component_with_delete(
    directory: &File,
    component: &OsStr,
    is_directory: bool,
    writable: bool,
    share_delete: bool,
    create: Option<&Descriptor>,
    delete: bool,
) -> io::Result<File> {
    if is_directory && (writable || share_delete || delete) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid directory flags"));
    }
    if !valid_component(component) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path component"));
    }
    let mut wide: Vec<u16> = component.encode_wide().collect();
    if wide.is_empty()
        || wide.len() > u16::MAX as usize / 2
        || wide.iter().any(|&c| matches!(c, 0 | 47 | 58 | 92))
        || wide == [46]
        || wide == [46, 46]
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid path component"));
    }
    let length = (wide.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(directory.as_raw_handle()),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: create.map_or(std::ptr::null(), |sd| sd.0.0.cast()),
        ..Default::default()
    };
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut handle = HANDLE::default();
    let access = READ_CONTROL
        | SYNCHRONIZE
        | FILE_READ_ATTRIBUTES
        | FILE_READ_DATA
        | if delete {
            FILE_ACCESS_RIGHTS(0x0001_0000)
        } else {
            Default::default()
        }
        | if writable {
            FILE_GENERIC_WRITE
        } else {
            Default::default()
        };
    let sharing = FILE_SHARE_READ
        | if is_directory || !writable {
            FILE_SHARE_WRITE
        } else {
            Default::default()
        }
        | if share_delete {
            FILE_SHARE_DELETE
        } else {
            Default::default()
        };
    let disposition = if create.is_some() { FILE_CREATE } else { FILE_OPEN };
    let kind = if is_directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    // SAFETY: 根句柄在调用期间保持存活；结构和计数字符串指向有效栈对象。
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status_block,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            sharing,
            disposition,
            kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            None,
            0,
        )
    };
    if status.0 < 0 {
        // SAFETY: RtlNtStatusToDosError 接受任意 NTSTATUS。
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32
        ));
    }
    if handle.0.is_null() {
        return Err(io::Error::other("missing opened file handle"));
    }
    // SAFETY: NtCreateFile 成功返回由调用方拥有的文件句柄。
    let file = unsafe { File::from_raw_handle(handle.0) };
    let error = match file.metadata() {
        Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 => return Ok(file),
        Ok(_) => io::Error::new(io::ErrorKind::PermissionDenied, "reparse point"),
        Err(error) => error,
    };
    // 只有本次独占创建且取得删除权限的暂存文件才归调用方回收。
    if create.is_some() && delete {
        ProtectedDir::discard(&file)?;
    }
    Err(error)
}

/// 持有已核验的本地卷根及每一级目录句柄，阻止目录在使用期间被替换。
pub struct ProtectedDir {
    path: PathBuf,
    pinned: Vec<File>,
    user: User,
}

/// 以只读方式打开当前用户拥有的普通文件，并返回读取句柄和所有者标识。
pub fn open_readonly(path: &Path) -> Result<(File, u64), ConfigError> {
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::invalid(path, "path must name a file in a directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| ConfigError::invalid(path, "path must name a file in a directory"))?;
    let directory = ProtectedDir::open(parent)?;
    let file = directory.open_file(name, false)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ConfigError::invalid(path, "not a regular file"));
    }
    Ok((file, 0))
}

impl ProtectedDir {
    /// 固定本地 NTFS 上的专用目录与全部祖先。
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::walk(path, false)
    }

    /// 以私有 DACL 新建专用目录。拒绝采用或修改同名的既有目录。
    pub fn create(path: &Path) -> io::Result<Self> {
        Self::walk(path, true)
    }

    fn walk(path: &Path, create: bool) -> io::Result<Self> {
        let bad_path = || io::Error::new(io::ErrorKind::InvalidInput, "invalid local state directory");
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(bad_path());
        };
        if !matches!(prefix.kind(), Prefix::Disk(_)) || !matches!(components.next(), Some(Component::RootDir)) {
            return Err(bad_path());
        }
        let names = components
            .map(|part| match part {
                Component::Normal(name) if valid_component(name) => Ok(name),
                _ => Err(bad_path()),
            })
            .collect::<io::Result<Vec<_>>>()?;
        if names.is_empty() {
            return Err(bad_path());
        }
        let user = User::current()?;
        let volume = physical_volume_name(prefix.as_os_str())?;
        let mut physical_path = PathBuf::from(format!(r"\\?\GLOBALROOT{}\", volume));
        let root = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&physical_path)?;
        check_local_volume(&volume, &root)?;
        let mut fs_name = [0u16; 16];
        // SAFETY: 根句柄有效，输出缓冲区按 UTF-16 码元计数。
        unsafe {
            GetVolumeInformationByHandleW(HANDLE(root.as_raw_handle()), None, None, None, None, Some(&mut fs_name))
        }
        .map_err(system_error)?;
        if fs_name[..5] != [78, 84, 70, 83, 0] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state directory requires NTFS",
            ));
        }
        check_object(&root, &user, true, Scope::Ancestor)
            .map_err(|error| error_at(&physical_path, "root", "ancestor", error))?;
        let mut pinned = vec![root];
        for (index, name) in names.iter().enumerate() {
            let leaf = index + 1 == names.len();
            let parent = pinned.last().expect("root handle remains pinned");
            let directory = if leaf && create {
                let descriptor = creation_descriptor(&user)?;
                open_component_with(parent, name, true, false, false, Some(&descriptor))?
            } else {
                open_component(parent, name, true)?
            };
            let scope = if leaf { Scope::Private } else { Scope::Ancestor };
            let scope_name = if leaf { "private" } else { "ancestor" };
            // C:\ProgramData 的标准 Users 创建子项权限不能用于其余受保护目录；
            // 这里只放宽该标准祖先，自身及其子目录仍按各自范围校验。
            if index == 0
                && !leaf
                && name
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case("ProgramData"))
            {
                check_object_type(&directory, true)
                    .map_err(|error| error_at(&physical_path, name.to_string_lossy(), scope_name, error))?;
            } else {
                check_object(&directory, &user, true, scope)
                    .map_err(|error| error_at(&physical_path, name.to_string_lossy(), scope_name, error))?;
            }
            pinned.push(directory);
            physical_path.push(name);
        }
        Ok(Self {
            path: physical_path,
            pinned,
            user,
        })
    }

    fn parent(&self) -> &File {
        self.pinned.last().expect("root handle remains pinned")
    }

    /// 在已固定的私有目录下打开或新建一个私有子目录，返回是否由本次创建。
    pub fn child(mut self, name: &OsStr) -> io::Result<(Self, bool)> {
        let (directory, created) = match open_component(self.parent(), name, true) {
            Ok(directory) => (directory, false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let descriptor = creation_descriptor(&self.user)?;
                (
                    open_component_with(self.parent(), name, true, false, false, Some(&descriptor))?,
                    true,
                )
            }
            Err(error) => return Err(error),
        };
        check_object(&directory, &self.user, true, Scope::Private)?;
        self.pinned.push(directory);
        self.path.push(name);
        Ok((self, created))
    }

    /// 仅枚举固定物理卷下的名称，读取内容仍须逐文件校验。
    pub fn entries(&self) -> io::Result<impl Iterator<Item = io::Result<OsString>>> {
        Ok(std::fs::read_dir(&self.path)?.map(|entry| entry.map(|item| item.file_name())))
    }

    /// 以独占写入和删除权限打开已有文件，供按句柄轮换或清理暂存文件。
    pub fn open_for_rename(&self, name: &OsStr) -> io::Result<File> {
        let file = open_component_with_delete(self.parent(), name, false, true, false, None, true)?;
        check_object(&file, &self.user, false, Scope::Private)?;
        Ok(file)
    }

    /// 追加前复核父目录和活动文件，不能向改名或替换后的对象写入。
    pub fn verify_file(&self, name: &OsStr, file: &File) -> io::Result<()> {
        check_object(self.parent(), &self.user, true, Scope::Private)?;
        let named = open_component_with(self.parent(), name, false, false, true, None)?;
        check_object(&named, &self.user, false, Scope::Private)?;
        if file_id(&named)? != file_id(file)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected file changed",
            ));
        }
        Ok(())
    }

    /// 打开目录内的私有常规文件；文件名只允许一个路径组件。
    pub fn open_file(&self, name: &OsStr, writable: bool) -> io::Result<File> {
        let file = open_component_with(self.parent(), name, false, writable, false, None)?;
        check_object(&file, &self.user, false, Scope::Private)?;
        Ok(file)
    }

    /// 以私有 DACL 新建文件；既有文件保持原样。
    pub fn create_file(&self, name: &OsStr) -> io::Result<File> {
        let descriptor = creation_descriptor(&self.user)?;
        let file = open_component_with(self.parent(), name, false, true, false, Some(&descriptor))?;
        check_object(&file, &self.user, false, Scope::Private)?;
        Ok(file)
    }

    /// 轮换期间新旧对象都保持加锁，NTFS 替换已打开的目标要求共享删除。
    pub(crate) fn open_rotatable(&self, name: &OsStr) -> io::Result<File> {
        let file = open_component_with(self.parent(), name, false, false, true, None)?;
        check_object(&file, &self.user, false, Scope::Private)?;
        Ok(file)
    }

    /// 新建可通过句柄发布的暂存文件。
    pub fn create_staging_file(&self, name: &OsStr) -> io::Result<File> {
        self.stage(name, false)
    }

    pub(crate) fn stage_rotatable(&self, name: &OsStr) -> io::Result<File> {
        self.stage(name, true)
    }

    fn stage(&self, name: &OsStr, share_delete: bool) -> io::Result<File> {
        let descriptor = creation_descriptor(&self.user)?;
        let file = open_component_with_delete(self.parent(), name, false, true, share_delete, Some(&descriptor), true)?;
        if let Err(error) = check_object(&file, &self.user, false, Scope::Private) {
            Self::discard(&file)?;
            return Err(error);
        }
        Ok(file)
    }

    /// 仅用于持有删除权限的自有文件句柄；不按文件名重新打开目标。
    pub fn discard(file: &File) -> io::Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: 调用期间文件句柄和定长结构均有效，系统检查句柄的删除权限。
        unsafe {
            SetFileInformationByHandle(
                HANDLE(file.as_raw_handle()),
                FileDispositionInfo,
                &disposition as *const _ as *const _,
                std::mem::size_of_val(&disposition) as u32,
            )
        }
        .map_err(system_error)
    }

    /// 直接发布持有的文件对象，目标必须不存在。
    pub fn publish_file(&self, file: &File, destination: &OsStr) -> io::Result<()> {
        if !valid_component(destination) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid publication filename",
            ));
        }
        check_object(file, &self.user, false, Scope::Private)?;
        // 包括目标是源文件的 NTFS 8.3 短名时，也拒绝同一对象。
        match open_component_with(self.parent(), destination, false, false, true, None) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "publication destination exists",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        file.sync_all()?;
        self.rename_file(file, destination, false)
    }

    /// 只替换仍指向原持锁对象的目标，不支持 POSIX 重命名的系统直接返回错误。
    pub(crate) fn replace_locked(&self, file: &File, destination: &OsStr, current: &File) -> io::Result<()> {
        check_object(file, &self.user, false, Scope::Private)?;
        file.sync_all()?;
        self.verify_file(destination, current)?;
        if file_id(file)? == file_id(current)? {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "same file"));
        }
        self.rename_file(file, destination, true)
    }

    fn rename_file(&self, file: &File, destination: &OsStr, replace: bool) -> io::Result<()> {
        #[repr(C)]
        struct RenameInfo {
            flags: u32,
            root: HANDLE,
            length: u32,
            name: [u16; 1],
        }
        let class = if replace {
            FileRenameInformationEx
        } else {
            FileRenameInformation
        };
        let name: Vec<u16> = destination.encode_wide().collect();
        let offset = std::mem::offset_of!(RenameInfo, name);
        let bytes = offset + name.len() * 2;
        let mut storage = vec![0usize; bytes.div_ceil(std::mem::size_of::<usize>())];
        let info = storage.as_mut_ptr().cast::<RenameInfo>();
        // SAFETY: storage 对齐并包含完整的 FILE_RENAME_INFO 和文件名。
        unsafe {
            // FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS；普通发布保持全零。
            (*info).flags = if replace { 0x01 | 0x02 } else { 0 };
            (*info).root = HANDLE(self.parent().as_raw_handle());
            (*info).length = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).name).cast(), name.len());
            let mut status = IO_STATUS_BLOCK::default();
            let result = NtSetInformationFile(
                HANDLE(file.as_raw_handle()),
                &mut status,
                info.cast(),
                bytes as u32,
                class,
            );
            if result.0 < 0 {
                Err(io::Error::from_raw_os_error(RtlNtStatusToDosError(result) as i32))
            } else {
                Ok(())
            }
        }
    }

    /// 发布已写完的暂存文件。仅同目录重命名，不允许跨卷复制。
    /// 文件内容先刷新；目录项的断电持久性不作 POSIX fsync 承诺。
    pub fn publish(&self, staging: &OsStr, destination: &OsStr, replace: bool) -> io::Result<()> {
        if !valid_component(destination) || !valid_component(staging) || staging == destination {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid publication filename",
            ));
        }
        let existing = match open_component_with(self.parent(), destination, false, false, true, None) {
            Ok(_) if !replace => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "publication destination exists",
                ));
            }
            Ok(file) => {
                check_object(&file, &self.user, false, Scope::Private)?;
                Some(file)
            }
            Err(error) if !replace && error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let from = open_component_with(self.parent(), staging, false, true, true, None)?;
        check_object(&from, &self.user, false, Scope::Private)?;
        if let Some(existing) = &existing {
            // 比对硬链接标识，拒绝重命名同一对象。
            if file_id(existing)? == file_id(&from)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "publication source equals destination",
                ));
            }
        }
        from.sync_all()?;
        // MoveFileExW 需要自己的打开方式。固定的祖先与私有 DACL 排除其他账户
        // 改名，替换由调用方的独占状态锁串行化。
        drop(from);
        drop(existing);
        // 使用绑定到物理卷的路径，目录句柄仍固定每一级，避免重新解析盘符。
        let source: Vec<_> = self.path.join(staging).as_os_str().encode_wide().chain([0]).collect();
        let target: Vec<_> = self
            .path
            .join(destination)
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let flags = MOVEFILE_WRITE_THROUGH
            | if replace {
                MOVEFILE_REPLACE_EXISTING
            } else {
                Default::default()
            };
        // SAFETY: 两个路径以 NUL 结尾；源、目标（替换时）和所有祖先已由句柄核验。
        unsafe { MoveFileExW(PCWSTR(source.as_ptr()), PCWSTR(target.as_ptr()), flags) }.map_err(system_error)
    }
}

/// 供实例注册表使用的共享只读目录：管理员和 SYSTEM 可写，普通登录用户只能读取。
pub(crate) struct SharedDir {
    original: PathBuf,
    pinned: Vec<File>,
    user: User,
}

impl SharedDir {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Self::walk(path, false)
    }

    pub(crate) fn open_or_create(path: &Path) -> io::Result<Self> {
        Self::walk(path, true)
    }

    fn walk(path: &Path, create: bool) -> io::Result<Self> {
        let bad_path = || io::Error::new(io::ErrorKind::InvalidInput, "invalid shared directory");
        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(bad_path());
        };
        if !matches!(prefix.kind(), Prefix::Disk(_)) || !matches!(components.next(), Some(Component::RootDir)) {
            return Err(bad_path());
        }
        let names = components
            .map(|part| match part {
                Component::Normal(name) if valid_component(name) => Ok(name),
                _ => Err(bad_path()),
            })
            .collect::<io::Result<Vec<_>>>()?;
        if names.is_empty() {
            return Err(bad_path());
        }
        let user = User::current()?;
        let volume = physical_volume_name(prefix.as_os_str())?;
        let physical_path = PathBuf::from(format!(r"\\?\GLOBALROOT{}\", volume));
        let root = OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&physical_path)?;
        check_local_volume(&volume, &root)?;
        let mut fs_name = [0u16; 16];
        // SAFETY: 根句柄有效，输出缓冲区按 UTF-16 码元计数。
        unsafe {
            GetVolumeInformationByHandleW(HANDLE(root.as_raw_handle()), None, None, None, None, Some(&mut fs_name))
        }
        .map_err(system_error)?;
        if fs_name[..5] != [78, 84, 70, 83, 0] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shared directory requires NTFS",
            ));
        }
        check_object(&root, &user, true, Scope::Ancestor)?;
        let mut pinned = vec![root];
        for (index, name) in names.iter().enumerate() {
            let leaf = index + 1 == names.len();
            let parent = pinned.last().expect("root handle remains pinned");
            let (directory, created) = match open_component(parent, name, true) {
                Ok(directory) => (directory, false),
                Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                    let descriptor = public_creation_descriptor(&user)?;
                    (
                        open_component_with(parent, name, true, false, false, Some(&descriptor))?,
                        true,
                    )
                }
                Err(error) => return Err(error),
            };
            // C:\ProgramData 由系统策略授予 Users 创建子项等权限，属于标准祖先；
            // 其下的 Bee 与 networks.d 仍需通过更严格的 PublicRead 校验。
            if index == 0
                && name
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case("ProgramData"))
            {
                check_object_type(&directory, true)?;
            } else {
                check_object(
                    &directory,
                    &user,
                    true,
                    if leaf || created {
                        Scope::PublicRead
                    } else {
                        Scope::Ancestor
                    },
                )?;
            }
            pinned.push(directory);
        }
        Ok(Self {
            original: path.to_path_buf(),
            pinned,
            user,
        })
    }

    fn parent(&self) -> &File {
        self.pinned.last().expect("root handle remains pinned")
    }

    pub(crate) fn entries(&self) -> io::Result<Vec<OsString>> {
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&self.original)? {
            entries.push(item?.file_name());
        }
        entries.sort();
        Ok(entries)
    }

    pub(crate) fn read_file(&self, name: &OsStr, max: usize) -> io::Result<Vec<u8>> {
        let mut file = open_component(self.parent(), name, false)?;
        check_object(&file, &self.user, false, Scope::PublicRead)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > max as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shared registry file exceeds the size limit",
            ));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take((max as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shared registry file exceeds the size limit",
            ));
        }
        Ok(bytes)
    }

    pub(crate) fn write_new_file(&self, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
        let descriptor = public_creation_descriptor(&self.user)?;
        let mut file = open_component_with(self.parent(), name, false, true, false, Some(&descriptor))?;
        check_object(&file, &self.user, false, Scope::PublicRead)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()
    }

    pub(crate) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        let file = open_component_with_delete(self.parent(), name, false, false, true, None, true)?;
        check_object(&file, &self.user, false, Scope::PublicRead)?;
        ProtectedDir::discard(&file)
    }
}

fn file_id(file: &File) -> io::Result<u64> {
    use windows::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: 文件句柄与输出指针均有效。
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut information) }.map_err(system_error)?;
    if information.nNumberOfLinks != 1 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unexpected hard link"));
    }
    Ok((u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow))
}

fn error_at(path: &Path, name: impl std::fmt::Display, scope: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{} [{name}, {scope}]: {error}", path.display()))
}

fn check_object(file: &File, user: &User, directory: bool, scope: Scope) -> io::Result<()> {
    let metadata = file.metadata()?;
    let attributes = metadata.file_attributes();
    // SAFETY: file 持有有效文件句柄。
    let disk_file = unsafe { GetFileType(HANDLE(file.as_raw_handle())) } == FILE_TYPE_DISK;
    if !disk_file {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe protected object: not a disk object",
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe protected object: reparse point",
        ));
    }
    if (attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0) != directory {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe protected object: unexpected object type",
        ));
    }
    let mut reason = None;
    if !safe_acl(file, user, scope, &mut reason)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe protected object: {}", reason.unwrap_or("ACL rejected")),
        ));
    }
    if !directory {
        file_id(file)?;
    }
    Ok(())
}

fn check_object_type(file: &File, directory: bool) -> io::Result<()> {
    let metadata = file.metadata()?;
    let attributes = metadata.file_attributes();
    // SAFETY: file 持有有效文件句柄。
    let disk_file = unsafe { GetFileType(HANDLE(file.as_raw_handle())) } == FILE_TYPE_DISK;
    if !disk_file
        || attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || (attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0) != directory
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe protected object",
        ));
    }
    Ok(())
}

/// 创建并返回 Windows 服务实例的受保护日志目录。
pub fn service_log_dir(instance: &str) -> io::Result<PathBuf> {
    if !crate::network_registry::valid_instance(instance) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid service instance"));
    }
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Bee");
    SharedDir::open_or_create(&base)?;
    let open_or_create = |path: &Path| match ProtectedDir::open(path) {
        Ok(directory) => Ok(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => ProtectedDir::create(path),
        Err(error) => Err(error),
    };
    let logs = base.join("logs");
    let _logs = open_or_create(&logs)?;
    let target = logs.join(instance);
    let _target = open_or_create(&target)?;
    Ok(target)
}

/// 只接受本地盘符绝对路径；不跟随重解析点并固定祖先目录直到读取结束。
pub fn protected(path: &Path, max: usize) -> Result<Vec<u8>, ConfigError> {
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::invalid(path, "path must name a file in a directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| ConfigError::invalid(path, "path must name a file in a directory"))?;
    let directory = ProtectedDir::open(parent)?;
    let mut file = directory.open_file(name, false)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > max as u64 {
        return Err(ConfigError::invalid(
            path,
            "not a regular file or exceeds the size limit",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(ConfigError::invalid(path, "file exceeds the size limit"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            Self(
                std::env::current_dir()
                    .unwrap()
                    .join(format!("bee-private-{}-{number}", std::process::id())),
            )
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            if self.0.exists() {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
    }

    #[test]
    fn private_state_directory_installs_acl_and_reopens() {
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let name = OsStr::new("state");
        directory.create_file(name).unwrap().write_all(b"state").unwrap();
        assert!(ProtectedDir::create(&temp.0).is_err());
        drop(directory);
        assert_eq!(protected(&temp.0.join(name), 5).unwrap(), b"state");
        assert!(protected(&temp.0.join(name), 4).is_err());
        assert!(protected(&temp.0.join("state:stream"), 5).is_err());
    }

    #[test]
    fn inherited_directory_and_file_are_not_adopted() {
        let inherited = Temp::new();
        fs::create_dir(&inherited.0).unwrap();
        assert_eq!(
            ProtectedDir::open(&inherited.0).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        let private = Temp::new();
        let directory = ProtectedDir::create(&private.0).unwrap();
        fs::write(private.0.join("plain"), b"untouched").unwrap();
        assert!(directory.open_file(OsStr::new("plain"), false).is_err());
        assert_eq!(fs::read(private.0.join("plain")).unwrap(), b"untouched");
    }

    #[test]
    fn private_file_rejects_broad_access_even_with_inheritance_disabled() {
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let name = OsStr::new("public");
        let permissions = acl::descriptor_from_sddl("D:P(A;;FA;;;WD)").unwrap();
        drop(open_component_with(directory.parent(), name, false, true, false, Some(&permissions)).unwrap());
        assert_eq!(
            directory.open_file(name, false).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn junction_cannot_be_a_state_directory_or_ancestor() {
        let temp = Temp::new();
        let target = ProtectedDir::create(&temp.0).unwrap();
        let link = Temp::new();
        let status = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link.0)
            .arg(&temp.0)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(ProtectedDir::open(&link.0).is_err());
        assert!(ProtectedDir::create(&link.0.join("descendant")).is_err());
        assert!(!temp.0.join("descendant").exists());
        fs::remove_dir(&link.0).unwrap();
        drop(target);
    }

    #[test]
    fn concurrent_publications_keep_one_winner() {
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let target = OsStr::new("state");
        let sync = std::sync::Barrier::new(2);
        let winner = std::thread::scope(|scope| {
            let jobs = ["one", "two"].map(|name| {
                let directory = &directory;
                let sync = &sync;
                scope.spawn(move || {
                    let staged = OsStr::new(name);
                    directory
                        .create_file(staged)
                        .unwrap()
                        .write_all(name.as_bytes())
                        .unwrap();
                    sync.wait();
                    (name, directory.publish(staged, target, false))
                })
            });
            let results = jobs.map(|job| job.join().unwrap());
            assert_eq!(results.iter().filter(|(_, result)| result.is_ok()).count(), 1);
            results.into_iter().find(|(_, result)| result.is_ok()).unwrap().0
        });
        assert_eq!(protected(&temp.0.join(target), 3).unwrap(), winner.as_bytes());
    }

    #[test]
    fn handle_publication_keeps_the_original_object() {
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let name = OsStr::new("bee-identity-0123456789abcdef0123456789abcdef.staging");
        let mut file = directory.create_staging_file(name).unwrap();
        file.write_all(b"original").unwrap();
        assert!(fs::rename(temp.0.join(name), temp.0.join("other")).is_err());
        assert!(directory.publish_file(&file, name).is_err());
        directory.publish_file(&file, OsStr::new("identity")).unwrap();
        drop(file);
        assert_eq!(protected(&temp.0.join("identity"), 8).unwrap(), b"original");
    }

    #[test]
    fn handle_publication_rejects_short_name_alias_when_present() {
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let name = OsStr::new("bee-identity-0123456789abcdef0123456789abcdef.staging");
        let file = directory.create_staging_file(name).unwrap();
        let path: Vec<u16> = temp.0.join(name).as_os_str().encode_wide().chain([0]).collect();
        let mut short = [0u16; 1024];
        // SAFETY: 输入路径以 NUL 结尾，输出缓冲区有效。
        let len = unsafe { GetShortPathNameW(PCWSTR(path.as_ptr()), Some(&mut short)) } as usize;
        assert!(len > 0 && len < short.len());
        let short = String::from_utf16(&short[..len]).unwrap();
        let alias = Path::new(&short).file_name().unwrap();
        if !alias.to_string_lossy().eq_ignore_ascii_case(&name.to_string_lossy()) {
            assert!(directory.publish_file(&file, alias).is_err());
            assert!(temp.0.join(name).exists());
        }
    }

    #[test]
    fn publication_preserves_existing_target_until_replacement() {
        let temp = Temp::new();
        let directory = ProtectedDir::create(&temp.0).unwrap();
        let next = OsStr::new("next");
        let state = OsStr::new("state");
        directory.create_file(next).unwrap().write_all(b"old").unwrap();
        directory.publish(next, state, false).unwrap();
        directory.create_file(next).unwrap().write_all(b"new").unwrap();
        assert!(directory.publish(next, state, false).is_err());
        assert_eq!(protected(&temp.0.join(state), 3).unwrap(), b"old");
        directory.publish(next, state, true).unwrap();
        drop(directory);
        assert_eq!(protected(&temp.0.join(state), 3).unwrap(), b"new");
        assert!(!temp.0.join(next).exists());
    }
}
