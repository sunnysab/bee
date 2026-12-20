//! 本地受保护文件读取。

pub(crate) fn read_protected(path: &std::path::Path, max: usize) -> bee_core::Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(Into::into)
}
