//! 从 apiary 组可读的本地文件加载 admin 签名密钥。
//!
//! 密钥由安装流程生成，Apiary 从不生成、从不轮换，也从不把私钥写回磁盘。文件支持
//! 两种形状：
//!
//! - `bee identity create` 产出的 132 字节私有身份文件（`KEYS` 魔数 + Ed25519 种子 +
//!   Noise 密钥 + SHA-256 摘要）。Apiary 只使用其中的 Ed25519 种子；Noise 字段由 bee
//!   自己校验，管理签名与它无关。
//! - 32 字节裸 Ed25519 种子，供用等价工具生成密钥的环境使用。
//!
//! 两种形状都要求文件归 `bee` 或 root 所有、属组为 `apiary`、权限为 `0640` 或 `0440`
//! （组可读，其他用户无权限）。文件缺失只是"未配置"：读操作照常，写操作返回
//! `SIGNER_UNAVAILABLE`。文件存在但不安全或损坏时按不可用处理（fail closed），错误
//! 原因通过 `apiary.health` 暴露。

use bee_apiary_core::{
    Error, ErrorCode,
    auth::{self, Challenge},
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
};
use zeroize::Zeroizing;

/// `bee identity create` 私有身份文件的固定长度。
const IDENTITY_LEN: usize = 132;
/// 裸 Ed25519 种子的长度。
const SEED_LEN: usize = 32;
/// 私有身份文件的魔数。
const IDENTITY_MAGIC: &[u8] = b"KEYS";
/// 私有身份文件的摘要域，与 `bee-core` 的 `identity` 模块一致。
const IDENTITY_DOMAIN: &[u8] = b"mesh-private-identity-v1\0";
/// 种子在私有身份文件中的区间。
const SEED_RANGE: usize = 4;
/// 摘要覆盖的前缀长度。
const DIGESTED_LEN: usize = 100;

/// 对 admin 帧签名。
///
/// 抽成 trait 是为了让测试能观察桥实际交给 bee 的帧，而不必监听真实 socket。
pub trait Signer: Send + Sync {
    /// 用挑战签一帧，返回 `hex(signature) + " " + request + "\n"`。
    fn sign(&self, challenge: &Challenge, request: &[u8]) -> Result<Vec<u8>, Error>;
}

/// 已加载的 admin 私钥。
pub struct AdminKey {
    signing: SigningKey,
}

impl AdminKey {
    /// 公钥，安装时写进 bee 的 `admin_public_key`。
    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// 对一段已经拼好域的字节做裸 Ed25519 签名。
    ///
    /// 与 [`Signer::sign`] 的区别：后者签的是 admin 帧（挑战 + 请求摘要），这里签的
    /// 是治理 op 的签名输入 `OP_SIGN_DOMAIN ‖ body`——域由 `management.prepare_op`
    /// 拼好，桥只负责用同一把密钥落签。`bee-core` 的 `Op::verify` 用
    /// `verify_strict(input, signature)` 验，不再加任何前缀。
    pub fn sign_bytes(&self, input: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        self.signing.sign(input).to_bytes()
    }
}

impl Signer for AdminKey {
    fn sign(&self, challenge: &Challenge, request: &[u8]) -> Result<Vec<u8>, Error> {
        auth::sign_frame(&self.signing, challenge, request)
    }
}

/// 密钥文件的状态。
pub enum KeyState {
    /// 已加载，可签名。
    Ready(Box<AdminKey>),
    /// 文件不存在：安装流程还没有配置密钥。
    Missing,
    /// 文件存在但不可用；值是原因短码，不泄露密钥内容。
    Invalid(&'static str),
}

impl KeyState {
    /// 是否可以签名。
    pub fn ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }

    /// 状态短码，用于 `apiary.health`。
    pub fn state(&self) -> &'static str {
        match self {
            Self::Ready(_) => "ready",
            Self::Missing => "missing",
            Self::Invalid(reason) => reason,
        }
    }

    /// 取私钥；未就绪时给出 `SIGNER_UNAVAILABLE`。
    pub fn require(&self) -> Result<&AdminKey, Error> {
        match self {
            Self::Ready(key) => Ok(key),
            Self::Missing => Err(Error::rejected(
                ErrorCode::SignerUnavailable,
                "The admin signing key is not configured",
            )),
            Self::Invalid(reason) => Err(Error::rejected(
                ErrorCode::SignerUnavailable,
                format!("The admin signing key is not usable: {reason}"),
            )),
        }
    }
}

/// 读取密钥文件；任何失败都收敛成状态，不 panic。
pub fn load(path: &Path) -> KeyState {
    match read(path) {
        Ok(Some(key)) => KeyState::Ready(key),
        Ok(None) => KeyState::Missing,
        Err(reason) => KeyState::Invalid(reason),
    }
}

fn read(path: &Path) -> Result<Option<Box<AdminKey>>, &'static str> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("io"),
    };
    let metadata = file.metadata().map_err(|_| "io")?;
    if !metadata.is_file() {
        return Err("type");
    }
    let (bee_uid, apiary_gid) = apiary_ids()?;
    permitted(
        metadata.uid(),
        metadata.gid(),
        metadata.permissions().mode(),
        bee_uid,
        apiary_gid,
    )?;
    // 多读一个字节就能区分固定长度与超长，不会把整个大文件读进内存。
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((IDENTITY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "io")?;

    let seed = decode(&bytes)?;
    Ok(Some(Box::new(AdminKey {
        signing: SigningKey::from_bytes(&seed),
    })))
}

/// 解析两种受支持的密钥文件形状；错误短码不泄露文件内容。
fn decode(bytes: &[u8]) -> Result<[u8; SEED_LEN], &'static str> {
    match bytes.len() {
        IDENTITY_LEN => {
            if bytes.get(..4) != Some(IDENTITY_MAGIC) {
                return Err("magic");
            }
            let mut hash = Sha256::new();
            hash.update(IDENTITY_DOMAIN);
            hash.update(&bytes[..DIGESTED_LEN]);
            let digest = hash.finalize();
            if digest[..] != bytes[DIGESTED_LEN..IDENTITY_LEN] {
                return Err("checksum");
            }
            bytes[SEED_RANGE..SEED_RANGE + SEED_LEN]
                .try_into()
                .map_err(|_| "length")
        }
        SEED_LEN => bytes.try_into().map_err(|_| "length"),
        _ => Err("length"),
    }
}

/// 按安全规则判断 admin 密钥文件的属主、属组与权限。
///
/// 密钥归 `bee`（或 root）所有，属组必须是 `apiary`，权限只能让属主与组读取
/// （`0640` 或 `0440`）。其他用户和写权限一律拒绝。
fn permitted(
    owner_uid: u32,
    group_gid: u32,
    mode: u32,
    bee_uid: Option<u32>,
    apiary_gid: u32,
) -> Result<(), &'static str> {
    if owner_uid != 0 && Some(owner_uid) != bee_uid {
        return Err("owner");
    }
    if group_gid != apiary_gid {
        return Err("group");
    }
    if !matches!(mode & 0o777, 0o640 | 0o440) {
        return Err("permissions");
    }
    Ok(())
}

/// 查询 `bee` 账户 UID 与 `apiary` 组 GID；组缺失按不可用处理。
fn apiary_ids() -> Result<(Option<u32>, u32), &'static str> {
    static LOOKUP: Mutex<()> = Mutex::new(());
    let _guard = LOOKUP.lock().unwrap_or_else(|error| error.into_inner());
    let apiary = CString::new("apiary").map_err(|_| "group")?;
    // SAFETY: CString 是有效 NUL 结尾字符串；返回的静态记录在锁内立即复制。
    let group = unsafe { libc::getgrnam(apiary.as_ptr()) };
    if group.is_null() {
        return Err("group");
    }
    // SAFETY: 指针在上面的 null 检查后有效，gr_gid 是整数。
    let apiary_gid = unsafe { (*group).gr_gid } as u32;
    let bee = CString::new("bee").map_err(|_| "owner")?;
    // SAFETY: CString 是有效 NUL 结尾字符串；返回的静态记录在锁内立即复制。
    let account = unsafe { libc::getpwnam(bee.as_ptr()) };
    let bee_uid = if account.is_null() {
        None
    } else {
        // SAFETY: 指针在上面的 null 检查后有效，pw_uid 是整数。
        Some(unsafe { (*account).pw_uid })
    };
    Ok((bee_uid, apiary_gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity_file(seed: &[u8; SEED_LEN]) -> Vec<u8> {
        let mut bytes = vec![0u8; IDENTITY_LEN];
        bytes[..4].copy_from_slice(IDENTITY_MAGIC);
        bytes[SEED_RANGE..SEED_RANGE + SEED_LEN].copy_from_slice(seed);
        let mut hash = Sha256::new();
        hash.update(IDENTITY_DOMAIN);
        hash.update(&bytes[..DIGESTED_LEN]);
        bytes[DIGESTED_LEN..].copy_from_slice(&hash.finalize());
        bytes
    }

    #[test]
    fn decode_accepts_bare_seed_and_identity_file() {
        let seed = [7u8; SEED_LEN];
        assert_eq!(decode(&seed), Ok(seed));
        assert_eq!(decode(&identity_file(&seed)), Ok(seed));
    }

    #[test]
    fn decode_rejects_bad_magic_checksum_and_length() {
        let seed = [9u8; SEED_LEN];
        let mut identity = identity_file(&seed);
        identity[0] = b'X';
        assert_eq!(decode(&identity), Err("magic"));

        let mut identity = identity_file(&seed);
        identity[DIGESTED_LEN] ^= 1;
        assert_eq!(decode(&identity), Err("checksum"));

        assert_eq!(decode(&[]), Err("length"));
        assert_eq!(decode(&[0u8; SEED_LEN + 1]), Err("length"));
    }

    #[test]
    fn permitted_enforces_owner_group_and_mode() {
        let gid = 77;
        assert!(permitted(0, gid, 0o640, Some(1000), gid).is_ok());
        assert!(permitted(1000, gid, 0o440, Some(1000), gid).is_ok());
        assert_eq!(permitted(1001, gid, 0o640, Some(1000), gid), Err("owner"));
        assert_eq!(permitted(0, gid + 1, 0o640, Some(1000), gid), Err("group"));
        assert_eq!(
            permitted(0, gid, 0o600, Some(1000), gid),
            Err("permissions")
        );
        assert_eq!(
            permitted(0, gid, 0o644, Some(1000), gid),
            Err("permissions")
        );
    }

    #[test]
    fn key_state_reports_missing_and_invalid_reasons() {
        let missing = KeyState::Missing;
        assert!(!missing.ready());
        assert_eq!(missing.state(), "missing");

        let invalid = KeyState::Invalid("permissions");
        assert!(!invalid.ready());
        assert_eq!(invalid.state(), "permissions");
        match invalid.require() {
            Ok(_) => panic!("invalid key must not be usable"),
            Err(error) => assert_eq!(error.code(), ErrorCode::SignerUnavailable),
        }
    }
}
