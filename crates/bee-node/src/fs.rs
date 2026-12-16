//! 持久状态的校验和与本地文件读取。
pub(crate) fn slot_checksum(domain: &[u8], prefix: &[u8], bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(prefix);
    hash.update(bytes);
    hash.finalize().into()
}

pub(crate) fn read_protected(path: &std::path::Path, max: usize) -> bee_core::Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(Into::into)
}
