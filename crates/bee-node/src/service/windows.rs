/// 私有文件独占写入；保留系统文件锁直至日志所有者退出。
pub(super) fn lock_private(
    dir: &bee_local_config::ProtectedDir,
    code: &'static str,
) -> bee_core::Result<std::fs::File> {
    let name = std::ffi::OsStr::new("lock");
    let lock = match dir.open_file(name, true) {
        Ok(lock) => lock,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => dir.create_file(name)?,
        Err(error) if error.raw_os_error() == Some(32) => return Err(bee_core::Error::Invalid(code)),
        Err(error) => return Err(error.into()),
    };
    lock.try_lock().map_err(|_| bee_core::Error::Invalid(code))?;
    Ok(lock)
}
