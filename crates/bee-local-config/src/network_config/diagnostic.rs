//! 声明文件只保留安全诊断；解析器错误可能包含整段原文，不能接入公开错误链。
use super::*;
use std::path::{Path, PathBuf};
use toml_edit::Document;

#[derive(Debug, thiserror::Error)]
#[error("{field}: {reason}")]
pub struct DeclarationError {
    pub path: PathBuf,
    pub referenced_from: Option<(PathBuf, usize, usize)>,
    pub field: String,
    pub position: Option<(usize, usize)>,
    pub reason: &'static str,
    #[source]
    pub cause: Error,
}
pub(super) type Checked<T> = std::result::Result<T, Box<DeclarationError>>;

pub(super) struct Source {
    pub path: PathBuf,
    pub doc: Document<String>,
}

impl DeclarationError {
    fn new(path: &Path, field: &str, reason: &'static str, cause: Error) -> Box<Self> {
        Box::new(Self {
            path: path.into(),
            referenced_from: None,
            field: field.into(),
            reason,
            cause,
            position: None,
        })
    }
    fn locate(&mut self, text: &str, offset: usize) {
        if let Some(prefix) = text.get(..offset) {
            self.position = Some((
                prefix.matches('\n').count() + 1,
                prefix.rsplit('\n').next().unwrap_or_default().chars().count() + 1,
            ));
        }
    }
}

impl Source {
    #[cfg(any(target_os = "linux", windows))]
    pub fn read(path: &Path) -> Checked<Self> {
        let bytes = crate::protected(path, NetworkConfig::MAX_BYTES).map_err(|e| match e {
            crate::ConfigError::Io(e) => DeclarationError::new(
                path,
                "$",
                match e.kind() {
                    std::io::ErrorKind::NotFound => "file not found; check the declaration path",
                    std::io::ErrorKind::PermissionDenied => "permission denied; check file and directory access",
                    _ => "cannot read declaration; check local storage and permissions",
                },
                Error::Io(e),
            ),
            _ => DeclarationError::new(
                path,
                "$",
                "expected an owner-only regular file no larger than 8 MiB",
                Error::Invalid("NETWORK_CONFIG_PROTECTED_FILE"),
            ),
        })?;
        Self::parse(path, &bytes)
    }
    pub fn parse(path: &Path, bytes: &[u8]) -> Checked<Self> {
        if bytes.len() > NetworkConfig::MAX_BYTES {
            return Err(DeclarationError::new(
                path,
                "$",
                "file exceeds size limit",
                Error::Capacity(bee_core::CapacityError::NetworkConfig),
            ));
        }
        let bad = || Error::Rpc(bee_core::RpcFailure::BadNetworkConfigToml);
        let text = std::str::from_utf8(bytes).map_err(|e| {
            let mut err = DeclarationError::new(path, "$", "expected UTF-8", bad());
            if let Ok(prefix) = std::str::from_utf8(&bytes[..e.valid_up_to()]) {
                err.locate(prefix, prefix.len());
            }
            err
        })?;
        let doc = Document::parse(text.to_owned()).map_err(|e| {
            let mut err =
                if e.message().contains("duplicate key") || e.message().starts_with("cannot extend value of type ") {
                    let reason = "duplicate or conflicting key";
                    DeclarationError::new(
                        path,
                        "$",
                        reason,
                        DecodeError::InvalidValue {
                            field: "network configuration",
                            reason,
                        }
                        .into(),
                    )
                } else {
                    DeclarationError::new(path, "$", "invalid TOML syntax", bad())
                };
            if let Some(span) = e.span() {
                err.locate(text, span.start);
            }
            err
        })?;
        Ok(Self { path: path.into(), doc })
    }
    pub fn error(&self, field: &str, reason: &'static str, cause: Error) -> Box<DeclarationError> {
        let mut err = DeclarationError::new(&self.path, field, reason, cause);
        if let Some(span) = self.doc.as_table().key(field).and_then(|k| k.span()) {
            err.locate(self.doc.raw(), span.start);
        }
        err
    }
    pub fn row(
        &self,
        section: &str,
        index: usize,
        field: &str,
        reason: &'static str,
        cause: Error,
    ) -> Box<DeclarationError> {
        let mut err = self.error(section, reason, cause);
        err.field = format!("{section}[{index}]");
        if !field.is_empty() {
            err.field.push('.');
            err.field.push_str(field);
        }
        if let Some(row) = self.doc.get(section).and_then(|item| item.get(index))
            && let Some(span) = row.get(field).and_then(Item::span).or_else(|| row.span())
        {
            err.locate(self.doc.raw(), span.start);
        }
        err
    }
    pub fn raw(&self) -> Checked<RawNetwork> {
        toml_edit::de::from_document(self.doc.clone()).map_err(|e| {
            let message = e.message();
            let missing = message
                .strip_prefix("missing field `")
                .and_then(|s| s.strip_suffix('`'));
            let reason = if unknown_field(message) {
                "unknown field"
            } else if missing.is_some() {
                "required field missing"
            } else {
                match message {
                    "invalid identifier" => "expected a nonzero identifier of the required length",
                    "invalid unsigned integer" => "expected an unsigned integer",
                    "invalid validity time" => "expected a positive time or permanent",
                    _ => "invalid field type or value",
                }
            };
            let cause = if unknown_field(message) {
                DecodeError::InvalidValue {
                    field: "network configuration",
                    reason,
                }
                .into()
            } else {
                BAD
            };
            let mut err = self.error("$", reason, cause);
            if let Some(span) = e.span() {
                err.locate(self.doc.raw(), span.start);
                if !matches!(missing, Some("network" | "epoch")) {
                    locate_item(self.doc.as_item(), span.start, &mut err.field);
                }
            }
            if let Some(name) = missing {
                err.field.push('.');
                err.field.push_str(name);
            }
            err
        })
    }
}

// 只使用键和结构的源码区间，绝不展示值、动态版本键或 serde 的错误原文。
fn locate_item(item: &Item, offset: usize, path: &mut String) -> bool {
    // 数组表的容器可能没有 span，表头的 span 也不一定覆盖其键值。
    // 先找最具体的子项，再回退到当前项的区间。
    let start = path.len();
    if let Some(table) = item.as_table_like() {
        for (name, child) in table.iter() {
            if name.len() <= 48 && name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
                path.push('.');
                path.push_str(name);
            }
            if (name != "policy_versions" && locate_item(child, offset, path))
                || table
                    .key(name)
                    .and_then(|key| key.span())
                    .is_some_and(|span| span.contains(&offset))
                || (name == "policy_versions" && child.span().is_some_and(|span| span.contains(&offset)))
            {
                return true;
            }
            path.truncate(start);
        }
    } else if item.is_array_of_tables() || item.is_array() {
        for i in 0.. {
            let Some(child) = item.get(i) else { break };
            path.push_str(&format!("[{i}]"));
            if locate_item(child, offset, path) {
                return true;
            }
            path.truncate(start);
        }
    }
    item.span().is_some_and(|span| span.contains(&offset))
}
