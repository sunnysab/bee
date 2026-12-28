//! 成员声明只从传入的字节解析。文件权限、接口快照和运行时资源由调用方负责。
use bee_core::{Error, Result};
use bee_local_config::toml_config::ConfigValue;
use std::path::PathBuf;
use std::{io, net::SocketAddr, path::Path};
use toml_edit::DocumentMut;

pub(super) const MAX_CONFIG_BYTES: usize = 64 * 1024;
// Keep the established display text while retaining the location and reason as structured data.
#[derive(thiserror::Error)]
#[error("{location}{legacy_code}: {path}")]
pub(super) struct MemberDiagnostic {
    pub(super) location: String,
    pub path: String,
    pub reason: &'static str,
    legacy_code: &'static str,
}

impl std::fmt::Debug for MemberDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberDiagnostic")
            .field("path", &self.path)
            .field("reason", &self.reason)
            .field("legacy_code", &self.legacy_code)
            .finish()
    }
}

fn diagnostic_with_reason(code: &'static str, location: &str, reason: &'static str) -> Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        MemberDiagnostic {
            location: String::new(),
            path: location.to_owned(),
            reason,
            legacy_code: code,
        },
    )
    .into()
}

pub(super) fn diagnostic(code: &'static str, location: &str) -> Error {
    diagnostic_with_reason(code, location, "configuration validation failed")
}

pub(super) fn key_path(parent: &str, key: &str) -> String {
    if !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        format!("{parent}.{key}")
    } else {
        // 限制长度并转义控制字符。路径只包含键名，永远不包含字段值。
        let name: String = key.chars().take(64).flat_map(char::escape_default).collect();
        format!("{parent}[\"{name}\"]")
    }
}

fn parse_document(bytes: &[u8]) -> Result<toml_edit::Document<&str>> {
    let bad = || diagnostic_with_reason("BAD_MEMBER_CONFIG_TOML", "$", "invalid TOML document");
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    toml_edit::Document::parse(text).map_err(|error| {
        let mut failure = if error.message().contains("duplicate key") {
            // 只报告文档根路径，避免原始诊断泄露配置值。
            diagnostic_with_reason("DUPLICATE_MEMBER_CONFIG_KEY", "$", "duplicate key")
        } else {
            bad()
        };
        if let Some(span) = error.span() {
            locate(&mut failure, text, span.start);
        }
        failure
    })
}

fn locate(error: &mut Error, text: &str, offset: usize) {
    if let Error::Io(source) = error
        && let Some(diagnostic) = source.get_mut().and_then(|e| e.downcast_mut::<MemberDiagnostic>())
        && let Some(prefix) = text.get(..offset)
    {
        let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
        let column = prefix.rsplit('\n').next().unwrap_or_default().chars().count() + 1;
        diagnostic.location = format!("{line}:{column}: ");
    }
}

fn document_value(document: DocumentMut) -> Result<(DocumentMut, ConfigValue)> {
    let value = ConfigValue::from_document(&document).map_err(|_| diagnostic("BAD_MEMBER_CONFIG_TOML", "$"))?;
    Ok((document, value))
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn parse_toml(bytes: &[u8]) -> Result<(DocumentMut, ConfigValue)> {
    document_value(parse_document(bytes)?.into_mut())
}

pub(super) struct Source {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub document: DocumentMut,
    pub value: ConfigValue,
}

impl Source {
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn parse(path: PathBuf, bytes: Vec<u8>) -> Result<Self> {
        let (document, value) = parse_toml(&bytes)?;
        Ok(Self {
            path,
            bytes,
            document,
            value,
        })
    }
}

pub(super) struct Field<'a> {
    pub(super) value: &'a ConfigValue,
    pub(super) path: String,
}
impl<'a> Field<'a> {
    pub(super) fn admin_settings(&self) -> Result<(Option<[u8; 32]>, bool)> {
        let public = match (self.optional("admin_socket"), self.optional("admin_public_key")) {
            (Some(_), Some(field)) => {
                let key = bee_core::encoding::decode::<32>(field.text()?).ok_or_else(|| field.invalid())?;
                if key == [0; 32] {
                    return Err(field.invalid());
                }
                Some(key)
            }
            (Some(_), None) => return Err(self.child("admin_public_key").invalid()),
            (None, Some(field)) => return Err(field.invalid()),
            (None, None) => None,
        };
        let operator = match self.optional("admin_local_operator") {
            Some(field) if public.is_some() => field.flag()?,
            Some(field) => return Err(field.invalid()),
            None => false,
        };
        Ok((public, operator))
    }

    pub(super) fn flag(&self) -> Result<bool> {
        self.value.as_bool().ok_or_else(|| self.invalid())
    }
    #[cfg(any(target_os = "linux", feature = "connectivity-dht"))]
    pub(super) fn file_path(&self) -> Result<PathBuf> {
        let path = self.text()?;
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(self.invalid());
        }
        Ok(PathBuf::from(path))
    }
    #[cfg(any(target_os = "linux", feature = "connectivity-dht"))]
    pub(super) fn absolute_path(&self) -> Result<PathBuf> {
        let path = self.file_path()?;
        if !path.is_absolute() {
            return Err(self.invalid());
        }
        #[cfg(windows)]
        if !bee_local_config::valid_private_path(&path) {
            return Err(self.invalid());
        }
        Ok(path)
    }
    pub(super) fn child(&self, key: &str) -> Self {
        Self {
            value: self.value.get(key).unwrap_or(&ConfigValue::Null),
            path: key_path(&self.path, key),
        }
    }
    pub(super) fn optional(&self, key: &str) -> Option<Self> {
        self.value.get(key).map(|value| Self {
            value,
            path: key_path(&self.path, key),
        })
    }
    pub(super) fn error(&self, code: &'static str) -> Error {
        diagnostic(code, &self.path)
    }
    pub(super) fn invalid(&self) -> Error {
        diagnostic_with_reason("BAD_SERVICE_CONFIG_OR_COMMAND", &self.path, "invalid or missing value")
    }
    pub(super) fn keys(&self, allowed: &[&str]) -> Result<()> {
        let object = self.value.as_object().ok_or_else(|| self.invalid())?;
        if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
            return Err(diagnostic_with_reason(
                "UNKNOWN_MEMBER_CONFIG_FIELD",
                &key_path(&self.path, key),
                "unknown field",
            ));
        }
        Ok(())
    }
    pub(super) fn array(&self, range: std::ops::RangeInclusive<usize>) -> Result<Vec<Self>> {
        let array = self
            .value
            .as_array()
            .filter(|items| range.contains(&items.len()))
            .ok_or_else(|| self.invalid())?;
        Ok(array
            .iter()
            .enumerate()
            .map(|(i, value)| Self {
                value,
                path: format!("{}[{i}]", self.path),
            })
            .collect())
    }
    pub(super) fn text(&self) -> Result<&'a str> {
        self.value.as_str().ok_or_else(|| self.invalid())
    }
    pub(super) fn number(&self) -> Result<u64> {
        self.value.as_u64().ok_or_else(|| self.invalid())
    }
    pub(super) fn parse<T: std::str::FromStr>(&self) -> Result<T> {
        self.text()?.parse().map_err(|_| self.invalid())
    }
}

pub(super) const BAD_STUN: Error = Error::Decode(bee_core::DecodeError::InvalidValue {
    field: "STUN server",
    reason: "invalid, duplicate, or incompatible endpoint",
});

pub(super) enum StunSource<'a> {
    Automatic,
    Socket(usize, Field<'a>),
    Interface(&'a str, Field<'a>),
}

pub(super) struct StunEntry<'a> {
    pub(super) entry: Field<'a>,
    pub(super) server_field: Field<'a>,
    pub(super) server: SocketAddr,
    pub(super) source: StunSource<'a>,
}

pub(super) fn parse_stun<'a>(connectivity: &Field<'a>) -> Result<Vec<StunEntry<'a>>> {
    let mut entries = Vec::new();
    if let Some(stun) = connectivity.optional("stun") {
        for entry in stun.array(0..=8)? {
            entry.keys(&["socket", "interface", "server"])?;
            let source = match (entry.optional("socket"), entry.optional("interface")) {
                (Some(socket), None) => {
                    let index = usize::try_from(socket.number()?).map_err(|_| socket.invalid())?;
                    StunSource::Socket(index, socket)
                }
                (None, Some(interface)) => StunSource::Interface(interface.text()?, interface),
                (None, None) => StunSource::Automatic,
                _ => return Err(entry.invalid()),
            };
            let server_field = entry.child("server");
            let server = server_field.parse()?;
            // 只有显式 socket 可直接判重；接口和自动来源需要先按生效绑定展开。
            if let StunSource::Socket(index, _) = &source
                && entries.iter().any(|previous: &StunEntry<'_>| {
                    previous.server == server
                        && matches!(&previous.source, StunSource::Socket(other, _) if other == index)
                })
            {
                return Err(BAD_STUN);
            }
            entries.push(StunEntry {
                entry,
                server_field,
                server,
                source,
            });
        }
    }
    Ok(entries)
}

pub(super) fn dns_config(value: Option<Field<'_>>) -> Result<Option<SocketAddr>> {
    let Some(field) = value else {
        return Ok(None);
    };
    field.keys(&["listen"])?;
    let listen = field.child("listen");
    let address = listen.parse::<SocketAddr>()?;
    if address.port() == 0 || !address.ip().is_loopback() {
        return Err(listen.error("BAD_DNS_LISTEN"));
    }
    Ok(Some(address))
}

pub(super) struct MemberPlan<'a> {
    pub log_level: u8,
    pub dns: Option<SocketAddr>,
    pub stun_entries: Vec<StunEntry<'a>>,
}

pub(super) fn log_level(cfg: &Field<'_>) -> Result<u8> {
    Ok(match cfg.optional("log_level") {
        Some(field) => super::output::log_level(field.text()?).ok_or_else(|| field.invalid())?,
        None => 1,
    })
}

pub(super) fn with_source<T>(path: &Path, bytes: &[u8], apply: impl FnOnce(Source) -> Result<T>) -> Result<T> {
    let original = parse_document(bytes)?;
    let (document, value) = document_value(original.clone().into_mut())?;
    let source = Source {
        path: path.to_owned(),
        bytes: bytes.to_vec(),
        document,
        value,
    };
    apply(source).map_err(|mut error| {
        if let Error::Io(source) = &error
            && let Some(diagnostic) = source.get_ref().and_then(|e| e.downcast_ref::<MemberDiagnostic>())
        {
            let mut item = original.as_item();
            for key in diagnostic
                .path
                .trim_start_matches('$')
                .split(['.', '[', ']'])
                .filter(|key| !key.is_empty())
            {
                let next = match key.parse::<usize>() {
                    Ok(index) => item.get(index),
                    Err(_) => item.get(key),
                };
                let Some(next) = next else { break };
                item = next;
            }
            if let Some(span) = item.span() {
                locate(&mut error, original.raw(), span.start);
            }
        }
        error
    })
}

// DHT 相关的两处路径校验共用同一形状：secret 必填，seeds 可选，都必须是绝对路径。
#[cfg(feature = "connectivity-dht")]
pub(super) fn dht_seeds_path(dht: &Field<'_>) -> Result<(PathBuf, Option<PathBuf>)> {
    let secret = dht.child("secret_file").absolute_path()?;
    // 可选：声明后 daemon 只用该文件列出的票据作 DHT 种子；未声明时保持旧行为。
    let seeds = dht
        .optional("seeds_file")
        .map(|field| field.absolute_path())
        .transpose()?;
    Ok((secret, seeds))
}

#[cfg(test)]
pub(crate) fn fixture_value(value: serde_json::Value) -> ConfigValue {
    match value {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool(value) => ConfigValue::Bool(value),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                ConfigValue::Integer(value)
            } else if let Some(value) = value.as_u64() {
                ConfigValue::Unsigned(value)
            } else {
                ConfigValue::String(value.to_string())
            }
        }
        serde_json::Value::String(value) => ConfigValue::String(value),
        serde_json::Value::Array(values) => ConfigValue::Array(values.into_iter().map(fixture_value).collect()),
        serde_json::Value::Object(values) => ConfigValue::Table(
            values
                .into_iter()
                .map(|(key, value)| (key, fixture_value(value)))
                .collect(),
        ),
    }
}
