//! 从受保护的本地文件加载 admin 签名密钥。
//!
//! 密钥由安装流程生成，桥从不生成、从不轮换，也从不把私钥写回磁盘。文件支持两种
//! 形状：
//!
//! - `bee identity create` 产出的 132 字节私有身份文件（`KEYS` 魔数 + Ed25519 种子 +
//!   Noise 密钥 + SHA-256 摘要）。桥只使用其中的 Ed25519 种子；Noise 字段由 bee 自己
//!   校验，管理签名与它无关。
//! - 32 字节裸 Ed25519 种子，供用等价工具生成密钥的环境使用。
//!
//! 两种形状都要求文件归当前 UID 所有且组/其他用户无任何权限（0600 或更严）。文件
//! 缺失只是"未配置"：读操作照常，写操作返回 `SIGNER_UNAVAILABLE`。文件存在但不安全
//! 或损坏时按不可用处理（fail closed），错误原因通过 `apiary.health` 暴露。

use bee_apiary_core::{
    Error, ErrorCode,
    auth::{self, Challenge},
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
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
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("io"),
    };
    if !metadata.is_file() {
        return Err("type");
    }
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
    // SAFETY: geteuid 只返回本进程的有效 UID，没有指针参数。
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err("owner");
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("permissions");
    }
    // 多读一个字节就能区分固定长度与超长，不会把整个大文件读进内存。
    let mut bytes = Zeroizing::new(Vec::new());
    file.by_ref()
        .take((IDENTITY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "io")?;

    let seed: [u8; SEED_LEN] = match bytes.len() {
        IDENTITY_LEN => {
            if &bytes[..4] != IDENTITY_MAGIC {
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
                .expect("identity seed range")
        }
        SEED_LEN => bytes[..].try_into().expect("bare seed length"),
        _ => return Err("length"),
    };
    Ok(Some(Box::new(AdminKey {
        signing: SigningKey::from_bytes(&seed),
    })))
}
