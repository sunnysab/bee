//! 离线签发成员票据。签名后按当前时间和签发者公钥验证，通过后才发布。
use crate::{
    device::wall,
    storage::{publish_new, read_protected},
};
use bee_core::{
    Error, Result, RpcFailure,
    membership::{Ticket, TicketClaims},
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
const MAX_CONFIG: usize = 64 * 1024;

fn bad() -> Error {
    Error::Rpc(RpcFailure::BadProvisionConfig)
}

fn decode<const N: usize>(value: &str) -> Result<[u8; N]> {
    bee_core::encoding::decode(value).ok_or_else(bad)
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(bad());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueConfig {
    authority_file: PathBuf,
    output_file: PathBuf,
    network: String,
    subject_public: String,
    revision: u64,
    not_before: u64,
    #[serde(default = "never_expires", deserialize_with = "deserialize_expires")]
    expires: u64,
    relay: bool,
    data: bool,
    revoked: bool,
}

fn never_expires() -> u64 {
    u64::MAX
}

fn deserialize_expires<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Expires {
        Integer(u64),
        Text(String),
    }
    match Expires::deserialize(deserializer)? {
        Expires::Integer(value) => Ok(value),
        Expires::Text(value) if value == "never" => Ok(u64::MAX),
        Expires::Text(_) => Err(serde::de::Error::custom("expected an integer or 'never'")),
    }
}

/// 使用指定身份签发票据。仅在目标文件发布成功后返回签名票据。
pub fn issue(authority_file: &Path, output_file: &Path, claims: TicketClaims) -> Result<Ticket> {
    absolute(authority_file)?;
    absolute(output_file)?;
    let authority = bee_local_config::identity::load(authority_file)?;
    let network = claims.network;
    let ticket = Ticket::sign(claims, &authority)?;
    ticket.verify(network, &[authority.public()], wall()?)?;
    publish_new(output_file, &ticket.encode()?, "bee-ticket")?;
    Ok(ticket)
}

/// 从当前用户专用的 TOML 文件读取签发请求。
pub fn issue_from_file(path: &Path) -> Result<Ticket> {
    absolute(path)?;
    let config: IssueConfig =
        bee_local_config::toml_config::deserialize(&read_protected(path, MAX_CONFIG)?)
            .map_err(|_| bad())?;
    issue(
        &config.authority_file,
        &config.output_file,
        TicketClaims {
            network: decode(&config.network)?,
            subject: decode(&config.subject_public)?,
            revision: config.revision,
            not_before: config.not_before,
            expires: config.expires,
            relay: config.relay,
            data: config.data,
            revoked: config.revoked,
        },
    )
}
