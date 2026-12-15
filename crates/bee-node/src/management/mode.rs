//! Pure validation of the governance context bound into a member sequence journal.
use super::Config;
use bee_core::{Error, Result};
#[cfg(unix)]
use std::path::Path;

pub(crate) fn normalize(config: &Config) -> Result<Config> {
    if config.governance_public == [0; 32] || config.epoch == 0 || config.realm == [0; 16] {
        return Err(Error::Invalid("MANAGEMENT_BINDING_INVALID"));
    }
    #[cfg(windows)]
    {
        // 保留已配置的绝对 DOS 路径。存储后端逐级校验祖先和文件，不接受重解析点。
        // canonicalize 会先跟随重解析点，并返回 ProtectedDir 不接受的设备路径。
        if !config.state_file.is_absolute() || config.state_file.file_name().is_none() {
            return Err(Error::Invalid("MANAGEMENT_BINDING_INVALID"));
        }
        Ok(config.clone())
    }
    #[cfg(unix)]
    {
        let mut normalized = config.clone();
        normalized.state_file = match std::fs::canonicalize(&config.state_file) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = config
                    .state_file
                    .file_name()
                    .ok_or(Error::Invalid("MANAGEMENT_BINDING_INVALID"))?;
                let parent = config
                    .state_file
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                std::fs::canonicalize(parent)?.join(name)
            }
            Err(error) => return Err(error.into()),
        };
        Ok(normalized)
    }
}

pub(crate) fn check_config(config: &Config, stored: &Config) -> Result<()> {
    let config = normalize(config)?;
    if config.governance_public != stored.governance_public
        || config.epoch != stored.epoch
        || config.realm != stored.realm
        || config.state_file != stored.state_file
    {
        return Err(Error::Invalid("MANAGEMENT_BINDING_CONFLICT"));
    }
    Ok(())
}
