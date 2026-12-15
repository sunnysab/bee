//! Windows 成员包的受保护文件读取。
use bee_core::{
    Error, Result,
    membership::{TICKET_LEN, Ticket},
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const MAX_MEMBER_CONFIG: usize = 64 * 1024;

pub(crate) fn decode(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

pub(crate) fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
        .as_secs())
}

pub(crate) fn checked_directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Invalid("BAD_ONBOARDING_PATH"));
    }
    bee_local_config::ProtectedDir::open(path)
        .map_err(|_| Error::Invalid("UNSAFE_STATE_DIRECTORY"))?;
    Ok(path.to_path_buf())
}

pub(crate) fn protected(path: &Path, max: usize, code: &'static str) -> Result<Vec<u8>> {
    bee_local_config::protected(path, max).map_err(|error| match error {
        bee_local_config::ConfigError::Io(error) => Error::Io(error),
        bee_local_config::ConfigError::Invalid(_) => Error::Invalid(code),
    })
}

pub(crate) fn ticket_file(path: &Path) -> Result<Ticket> {
    let bytes = protected(path, TICKET_LEN, "UNSAFE_TICKET_FILE")?;
    if bytes.len() != TICKET_LEN {
        return Err(Error::Invalid("BAD_TICKET_LENGTH"));
    }
    Ticket::decode(&bytes)
}
