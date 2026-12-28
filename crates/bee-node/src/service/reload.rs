//! Owner-side compare-and-swap of the local TOML declaration.
#[cfg(target_os = "linux")]
use super::member_config;
#[cfg(windows)]
use super::runtime as member_config;
use super::{connectivity, member_plan};
use crate::Node;
#[cfg(target_os = "linux")]
use crate::fs::read_protected as protected;
use crate::management_rpc::{
    ConfigChange, ConfigChangeClassification, ConfigEffective, ConfigEffectiveState, ConfigPatch, ConfigReloadState,
    ConfigReloadStatus, ConfigSnapshot, ConfigSourceFormat, ConfigValidation,
};
use bee_core::RpcFailure;
use bee_core::{Error, Result};
use bee_local_config::toml_config::ConfigValue;
use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    path::{Path, PathBuf},
};
#[cfg(target_os = "linux")]
use std::{
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};
use toml_edit::{DocumentMut, Item, Table};

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);
const HISTORY: usize = 64;

#[derive(Debug, thiserror::Error)]
#[error("{stage}")]
struct WriteFailure {
    stage: &'static str,
    #[source]
    source: std::io::Error,
}

fn write_failure(stage: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| std::io::Error::new(source.kind(), WriteFailure { stage, source }).into()
}

fn rejection(error: &Error) -> &'static str {
    match error {
        Error::Rpc(failure) => failure.reason(),
        Error::Io(source) if source.kind() == std::io::ErrorKind::PermissionDenied => "CONFIG_PERMISSION_DENIED",
        Error::Io(source)
            if source
                .get_ref()
                .is_some_and(|cause| cause.is::<member_plan::MemberDiagnostic>()) =>
        {
            "CONFIG_INVALID"
        }
        Error::Io(_) => "CONFIG_IO_FAILED",
        _ => "CONFIG_REJECTED",
    }
}

fn log_rejected(field: Option<&str>, reason: &str) {
    super::output::emit_level("warn", || super::NodeEvent::ConfigRejected {
        field: field.unwrap_or("unknown").to_owned(),
        reason: reason.to_owned(),
    });
}

fn patch_field(patch: &ConfigPatch) -> Option<String> {
    let fields = patch.fields();
    if fields.len() != 1 {
        return None;
    }
    let (key, value) = fields.iter().next()?;
    let name = if matches!(key.as_str(), "connectivity" | "path_policy") && value.is_object() {
        let inner = value.as_object()?;
        if inner.len() == 1 {
            format!("{key}.{}", inner.keys().next()?)
        } else {
            key.clone()
        }
    } else {
        key.clone()
    };
    (name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')))
    .then_some(name)
}

fn changed_field(fields: &[&'static str]) -> Option<&'static str> {
    (fields.len() == 1).then(|| fields[0])
}

struct Candidate {
    #[cfg(target_os = "linux")]
    dataplane: Option<crate::dco::Selection>,
    document: DocumentMut,
    value: ConfigValue,
    fields: connectivity::ReloadFields,
    changes: Vec<&'static str>,
    #[cfg(target_os = "linux")]
    acl: Vec<bee_core::management::PacketFilterRule>,
    bootstraps: Option<member_config::Bootstraps>,
    #[cfg(target_os = "linux")]
    guest_publications: Option<Vec<member_config::GuestPublication>>,
    connectivity: connectivity::Config,
    #[cfg(target_os = "linux")]
    path_policy: Option<(
        bee_core::path_policy::CompiledPathPolicy,
        bee_core::path_policy::PolicyAuthority,
    )>,
}

struct Activation {
    worker: tokio::task::JoinHandle<Result<()>>,
    connectivity: connectivity::Config,
    fields: connectivity::ReloadFields,
}

pub(super) struct PreparedReload {
    candidate: Candidate,
    generation: u64,
    reload_id: String,
    bytes: Vec<u8>,
}

pub(super) enum Apply {
    Complete(ConfigReloadStatus),
    Other(Box<bee_control_protocol::proto::response::Outcome>),
    Write {
        worker: tokio::task::JoinHandle<Result<bool>>,
        prepared: Box<PreparedReload>,
    },
}

pub(super) struct Reload {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    bind_interfaces: Vec<Option<String>>,
    disk: Vec<u8>,
    document: DocumentMut,
    value: ConfigValue,
    generation: u64,
    status: VecDeque<ConfigReloadStatus>,
    pending: Option<Activation>,
    writing: bool,
    disk_synced: bool,
    source_changed: bool,
    failed_bootstraps: bool,
    failed_dataplane: bool,
    failed_connectivity: connectivity::ReloadFields,
}

impl Reload {
    pub fn new(
        source: member_plan::Source,
        #[cfg(target_os = "linux")] bind_interfaces: Vec<Option<String>>,
    ) -> Result<Self> {
        Ok(Self {
            path: std::path::absolute(source.path)?,
            #[cfg(target_os = "linux")]
            bind_interfaces,
            document: source.document,
            value: source.value,
            disk: source.bytes,
            generation: 1,
            status: VecDeque::new(),
            pending: None,
            writing: false,
            disk_synced: true,
            source_changed: false,
            failed_bootstraps: false,
            failed_dataplane: false,
            failed_connectivity: connectivity::ReloadFields::default(),
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn update_bind_interfaces(&mut self, names: &[Option<String>]) {
        names.clone_into(&mut self.bind_interfaces);
    }

    pub fn get(&self) -> ConfigSnapshot {
        let mut config = self.value.clone();
        for field in ["identity_file", "ticket_file"] {
            redact(&mut config, field);
        }
        if let Some(bootstraps) = config.get_mut("bootstraps").and_then(ConfigValue::as_array_mut) {
            for bootstrap in bootstraps {
                redact(bootstrap, "ticket_file");
            }
        }
        if let Some(management) = config.get_mut("management") {
            redact(management, "signer_file");
        }
        if let Some(authority) = config.get_mut("admin_authority") {
            redact(authority, "signer_file");
        }
        if let Some(dht) = config.get_mut("connectivity").and_then(|v| v.get_mut("dht")) {
            redact(dht, "secret_file");
        }
        ConfigSnapshot {
            generation: self.generation,
            source_format: ConfigSourceFormat::Toml,
            config,
            effective: self.effective(),
            head: None,
        }
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn mapping_source_socket(&self) -> Option<u64> {
        self.value["connectivity"]["mapping"]["source_socket"].as_u64()
    }

    fn effective(&self) -> ConfigEffective {
        let degraded = !self.disk_synced
            || self.source_changed
            || self.failed_bootstraps
            || self.failed_dataplane
            || self.failed_connectivity.stun
            || self.failed_connectivity.mapping
            || self.failed_connectivity.dht;
        ConfigEffective {
            durable: !self.writing
                && self.pending.is_none()
                && !degraded
                && self.document.to_string().as_bytes() == self.disk,
            source_changed: self.source_changed,
            state: if self.writing || self.pending.is_some() {
                ConfigEffectiveState::Applying
            } else if degraded {
                ConfigEffectiveState::Degraded
            } else {
                ConfigEffectiveState::Active
            },
        }
    }

    pub fn status(&self, id: &str) -> Result<ConfigReloadStatus> {
        self.status
            .iter()
            .find(|status| status.reload_id == id)
            .cloned()
            .ok_or(Error::Rpc(RpcFailure::NotFound))
    }

    fn prepare(
        &self,
        generation: u64,
        patch: &ConfigPatch,
        base: &DocumentMut,
        node: &Node,
        wall: u64,
        now: u64,
    ) -> Result<Candidate> {
        if generation != self.generation {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        if self.writing || self.pending.is_some() {
            return Err(Error::Rpc(RpcFailure::ReloadBusy));
        }
        let mut patch = flatten(patch)?;
        #[cfg(target_os = "linux")]
        if (node.dedicated_relay() || node.endpoint_configured())
            && patch.keys().any(|key| key.starts_with("connectivity."))
        {
            return Err(Error::Rpc(RpcFailure::RestartRequired));
        }
        let mut document = base.clone();
        let mut changes = Vec::new();
        let mut fields = connectivity::ReloadFields::default();
        let mut reload_bootstraps = false;
        #[cfg(target_os = "linux")]
        let mut reload_guest_publications = false;
        #[cfg(target_os = "linux")]
        let mut dataplane = None;
        for (field, value) in &mut patch {
            match field.as_str() {
                #[cfg(target_os = "linux")]
                "kernel_relay" | "kernel_endpoint" => {
                    let (name, mode) = match field.as_str() {
                        "kernel_relay" if node.dedicated_relay() => ("kernel_relay", bee_platform::dco::Mode::Relay),
                        "kernel_endpoint" if node.endpoint_configured() => {
                            ("kernel_endpoint", bee_platform::dco::Mode::Endpoint)
                        }
                        _ => return Err(Error::Rpc(RpcFailure::RestartRequired)),
                    };
                    let preference = crate::dco::Preference::parse(value).ok_or(BAD)?;
                    dataplane = Some(preference.select(mode, node.transports.udp_local(0)?.is_ipv6())?);
                    replace(document.as_table_mut(), name, value)?;
                    changes.push(name);
                }
                "bootstraps" => {
                    reload_bootstraps = true;
                    if value.is_null() {
                        *value = ConfigValue::Array(Vec::new());
                    }
                    replace(document.as_table_mut(), "bootstraps", value)?;
                    changes.push("bootstraps");
                }
                #[cfg(target_os = "linux")]
                "packet_acl" => {
                    replace(document.as_table_mut(), "packet_acl", value)?;
                    changes.push("packet_acl");
                }
                #[cfg(target_os = "linux")]
                "guest_publications" => {
                    replace(document.as_table_mut(), "guest_publications", value)?;
                    reload_guest_publications = true;
                    changes.push("guest_publications");
                }
                #[cfg(target_os = "linux")]
                "path_policy" => {
                    replace(document.as_table_mut(), "path_policy", value)?;
                    changes.push("path_policy");
                }
                #[cfg(target_os = "linux")]
                "path_policy.governance" | "path_policy.rules" => {
                    let parent = table(document.as_table_mut(), "path_policy")?;
                    let key = field.strip_prefix("path_policy.").expect("matched policy field");
                    replace(parent, key, value)?;
                    if !changes.contains(&"path_policy") {
                        changes.push("path_policy");
                    }
                }
                "connectivity.stun" | "connectivity.mapping" | "connectivity.dht" | "connectivity.seeds" => {
                    let parent = table(document.as_table_mut(), "connectivity")?;
                    match field.as_str() {
                        "connectivity.stun" => {
                            replace(parent, "stun", value)?;
                            fields.stun = true;
                            changes.push("connectivity.stun");
                        }
                        "connectivity.mapping" => {
                            replace(parent, "mapping", value)?;
                            fields.mapping = true;
                            changes.push("connectivity.mapping");
                        }
                        "connectivity.dht" => {
                            if !parent.contains_key("dht")
                                && (value.is_null()
                                    || value.as_object().is_some_and(|fields| {
                                        fields.get("mode").and_then(ConfigValue::as_str) == Some("off")
                                            && fields.iter().all(|(key, value)| {
                                                key == "mode"
                                                    || (key == "bootstrap"
                                                        && value.as_array().is_some_and(<[ConfigValue]>::is_empty))
                                            })
                                    }))
                            {
                                fields.dht = true;
                                changes.push("connectivity.dht");
                                continue;
                            }
                            let dht = table(parent, "dht")?;
                            if value.is_null() {
                                let mut off = BTreeMap::new();
                                off.insert("mode".into(), ConfigValue::String("off".into()));
                                *value = ConfigValue::Table(off);
                            }
                            let updates = value.as_object().ok_or(BAD)?;
                            for (key, new) in updates {
                                match key.as_str() {
                                    "mode" | "bootstrap" if !new.is_null() => replace(dht, key, new)?,
                                    "mode" | "bootstrap" => return Err(BAD),
                                    _ => return Err(Error::Rpc(RpcFailure::RestartRequired)),
                                }
                            }
                            fields.dht = true;
                            changes.push("connectivity.dht");
                        }
                        _ => {
                            let dht = table(parent, "dht")?;
                            if let Some(ids) = value
                                .as_object()
                                .filter(|v| v.len() == 1)
                                .and_then(|v| v.get("seed_ids"))
                            {
                                // A selection may narrow pins in a protected file, never replace its trust source.
                                if ids.as_array().is_none()
                                    || !dht.contains_key("seeds_file")
                                    || dht.get("mode").and_then(Item::as_str) == Some("off")
                                {
                                    return Err(BAD);
                                }
                                replace(dht, "seed_ids", ids)?;
                            } else {
                                let stored = match value {
                                    ConfigValue::Null | ConfigValue::String(_) => &*value,
                                    ConfigValue::Table(value) if value.len() == 1 => {
                                        value.get("seeds_file").ok_or(BAD)?
                                    }
                                    _ => return Err(BAD),
                                };
                                if !(stored.is_null() || stored.as_str().is_some()) {
                                    return Err(BAD);
                                }
                                replace(dht, "seeds_file", stored)?;
                                dht.remove("seed_ids");
                            }
                            fields.dht = true;
                            changes.push("connectivity.seeds");
                        }
                    }
                }
                _ => return Err(Error::Rpc(RpcFailure::RestartRequired)),
            }
        }
        let rendered = document.to_string();
        if rendered.len() > member_plan::MAX_CONFIG_BYTES {
            return Err(BAD);
        }
        let value = ConfigValue::from_document(&document).map_err(|_| BAD)?;
        #[cfg(target_os = "linux")]
        let guest_publications = reload_guest_publications
            .then(|| member_config::parse_guest_publications(value.get("guest_publications")))
            .transpose()?;
        #[cfg(target_os = "linux")]
        let (acl, connectivity, bootstraps) =
            member_config::hot_options(&value, node, wall, reload_bootstraps, &self.bind_interfaces)?;
        #[cfg(target_os = "linux")]
        if dataplane.is_some_and(|s| {
            s.mode == bee_platform::dco::Mode::Endpoint && s.requested != crate::dco::Preference::Userspace
        }) && !acl.is_empty()
        {
            return Err(Error::Rpc(RpcFailure::DcoIncompatibleConfig));
        }
        #[cfg(windows)]
        let (connectivity, bootstraps) = member_config::hot_options(&value, reload_bootstraps)?;
        connectivity.preflight_reload(node, fields.dht, fields.stun, (wall, now))?;
        if let Some(pins) = &bootstraps {
            node.validate_bootstrap_reload(pins, wall, now)?;
        }
        #[cfg(target_os = "linux")]
        let path_policy = if changes.contains(&"path_policy") {
            let (policy, authority) = member_config::path_policy_options(&value, node.id())?;
            Some((policy.unwrap_or_default(), authority))
        } else {
            None
        };
        Ok(Candidate {
            #[cfg(target_os = "linux")]
            dataplane,
            document,
            value,
            fields,
            changes,
            #[cfg(target_os = "linux")]
            acl: acl.iter().map(Into::into).collect(),
            bootstraps,
            #[cfg(target_os = "linux")]
            guest_publications,
            connectivity,
            #[cfg(target_os = "linux")]
            path_policy,
        })
    }

    pub fn validate(
        &self,
        generation: u64,
        patch: &ConfigPatch,
        node: &Node,
        wall: u64,
        now: u64,
    ) -> Result<ConfigValidation> {
        let candidate = self.prepare(generation, patch, &self.document, node, wall, now)?;
        Ok(ConfigValidation {
            valid: true,
            changes: changes(&candidate),
            warnings: Vec::new(),
        })
    }

    pub fn apply(
        &mut self,
        generation: u64,
        patch: &ConfigPatch,
        durable: bool,
        context: &mut super::mgmt_api::Context<'_>,
    ) -> Result<Apply> {
        self.apply_inner(generation, patch, durable, context)
            .inspect_err(|error| {
                let field = patch_field(patch);
                log_rejected(field.as_deref(), rejection(error));
            })
    }

    fn apply_inner(
        &mut self,
        generation: u64,
        patch: &ConfigPatch,
        durable: bool,
        context: &mut super::mgmt_api::Context<'_>,
    ) -> Result<Apply> {
        let candidate = self.prepare(
            generation,
            patch,
            &self.document,
            context.node,
            context.wall,
            context.now,
        )?;
        #[cfg(target_os = "linux")]
        if let Some((policy, authority)) = &candidate.path_policy {
            context
                .node
                .preflight_path_policy(policy, *authority, context.wall, context.now)?;
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Rpc(RpcFailure::ResourceExhausted))?;
        let reload_id = crate::management_rpc::hex(&bee_core::random::<16>()?);
        if durable {
            // 持久候选只应用本次 patch，运行时 overlay 继续保留在有效候选中。
            let disk = bee_local_config::toml_config::document(&self.disk).map_err(|_| BAD)?;
            let persisted = self.prepare(self.generation, patch, &disk, context.node, context.wall, context.now)?;
            let bytes = persisted.document.to_string().into_bytes();
            let path = self.path.clone();
            let expected = self.disk.clone();
            let output = bytes.clone();
            #[cfg(target_os = "linux")]
            if candidate.path_policy.is_some() {
                // Keep readiness validation, disk CAS and policy publication in one owner turn.
                // The ordinary asynchronous writer remains unchanged for other reloads.
                let result = replace_config(&path, &expected, &output);
                return self
                    .finish_write(
                        PreparedReload {
                            candidate,
                            generation,
                            reload_id,
                            bytes,
                        },
                        result,
                        context,
                    )
                    .map(Apply::Complete);
            }
            let worker = tokio::task::spawn_blocking(move || replace_config(&path, &expected, &output));
            self.writing = true;
            return Ok(Apply::Write {
                worker,
                prepared: Box::new(PreparedReload {
                    candidate,
                    generation,
                    reload_id,
                    bytes,
                }),
            });
        }
        Ok(Apply::Complete(
            self.activate(candidate, generation, reload_id, false, None, context),
        ))
    }

    pub fn finish_write(
        &mut self,
        prepared: PreparedReload,
        result: Result<bool>,
        context: &mut super::mgmt_api::Context<'_>,
    ) -> Result<ConfigReloadStatus> {
        self.writing = false;
        let synced = match result {
            Ok(synced) => synced,
            Err(error) => {
                if let Error::Io(source) = &error
                    && let Some(write) = source.get_ref().and_then(|cause| cause.downcast_ref::<WriteFailure>())
                {
                    let reason = if source.kind() == std::io::ErrorKind::PermissionDenied {
                        "CONFIG_PERMISSION_DENIED"
                    } else {
                        write.stage
                    };
                    self.disk_synced = false;
                    return Ok(self.activate(
                        prepared.candidate,
                        prepared.generation,
                        prepared.reload_id,
                        false,
                        Some(reason),
                        context,
                    ));
                }
                log_rejected(changed_field(&prepared.candidate.changes), rejection(&error));
                if matches!(error, Error::Rpc(RpcFailure::StaleVersion)) {
                    self.source_changed = true;
                }
                if !matches!(error, Error::Rpc(RpcFailure::ReloadBusy)) {
                    self.disk_synced = false;
                }
                return Err(error);
            }
        };
        self.disk_synced = synced;
        self.source_changed = false;
        self.disk = prepared.bytes;
        let reason = (!synced).then_some("CONFIG_DIRECTORY_SYNC_FAILED");
        Ok(self.activate(
            prepared.candidate,
            prepared.generation,
            prepared.reload_id,
            true,
            reason,
            context,
        ))
    }

    pub fn unknown_write(&mut self) {
        self.writing = false;
        self.disk_synced = false;
    }

    fn record_status(&mut self, status: ConfigReloadStatus) -> ConfigReloadStatus {
        if self.status.len() == HISTORY {
            self.status.pop_front();
        }
        self.status.push_back(status.clone());
        status
    }

    fn activate(
        &mut self,
        mut candidate: Candidate,
        generation: u64,
        reload_id: String,
        durable: bool,
        mut reason: Option<&'static str>,
        context: &mut super::mgmt_api::Context<'_>,
    ) -> ConfigReloadStatus {
        let durable = durable && reason.is_none();
        let changes = changes(&candidate);
        // 写盘期间策略可能变化；STUN 安装前重新检查当前节点的目标约束。
        if candidate
            .connectivity
            .preflight_reload(context.node, false, candidate.fields.stun, (context.wall, context.now))
            .is_err()
        {
            log_rejected(changed_field(&candidate.changes), "CONNECTIVITY_ACTIVATION_FAILED");
            self.generation = generation;
            self.failed_connectivity.stun = candidate.fields.stun;
            let status = ConfigReloadStatus {
                reload_id,
                generation,
                changes,
                durable,
                state: ConfigReloadState::Degraded,
                error: Some(reason.unwrap_or("CONNECTIVITY_ACTIVATION_FAILED").to_owned()),
                effective: self.effective(),
            };
            return self.record_status(status);
        }
        let node = &mut *context.node;
        #[cfg(target_os = "linux")]
        if let Some((policy, authority)) = candidate.path_policy.take()
            && let Err(error) = node.set_path_policy(policy, authority, context.wall, context.now)
        {
            let message = rejection(&error).to_owned();
            log_rejected(changed_field(&candidate.changes), &message);
            let status = ConfigReloadStatus {
                reload_id,
                generation: self.generation,
                changes: changes.clone(),
                durable,
                state: ConfigReloadState::Blocked,
                error: Some(message),
                effective: self.effective(),
            };
            return self.record_status(status);
        }
        #[cfg(target_os = "linux")]
        node.set_local_packet_acl(candidate.acl);
        #[cfg(target_os = "linux")]
        if let Some(publications) = candidate.guest_publications
            && let Err(error) = node.set_guest_publications(
                publications
                    .into_iter()
                    .map(|entry| (entry.relation, entry.guest, entry.valid_until)),
            )
        {
            let message = rejection(&error).to_owned();
            log_rejected(changed_field(&candidate.changes), &message);
            let status = ConfigReloadStatus {
                reload_id,
                generation: self.generation,
                changes: changes.clone(),
                durable,
                state: ConfigReloadState::Blocked,
                error: Some(message),
                effective: self.effective(),
            };
            return self.record_status(status);
        }
        if let Some(pins) = candidate.bootstraps {
            #[cfg(target_os = "linux")]
            let endpoints: Vec<_> = pins
                .iter()
                .filter(|(ticket, _)| ticket.claims.data)
                .map(|(ticket, _)| bee_core::identity::node_id(&ticket.claims.subject))
                .collect();
            #[cfg(target_os = "linux")]
            {
                self.failed_bootstraps = node
                    .replace_bootstraps(pins, context.wall, context.now)
                    .and_then(|()| node.reload_kernel_endpoints(&endpoints, context.wall, context.now))
                    .is_err();
            }
            #[cfg(windows)]
            {
                self.failed_bootstraps = node.replace_bootstraps(pins, context.wall, context.now).is_err();
            }
            if self.failed_bootstraps {
                reason.get_or_insert("BOOTSTRAP_ACTIVATION_FAILED");
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(selection) = candidate.dataplane {
            let selection = selection.for_member_policy(node.member_firewall_configured());
            let result = match selection.mode {
                bee_platform::dco::Mode::Relay => node
                    .set_relay_backend(selection.relay_backend(), context.wall, context.now)
                    .map_err(|_| "RELAY_ACTIVATION_FAILED"),
                bee_platform::dco::Mode::Endpoint if self.failed_bootstraps && selection.kernel() => {
                    Err("BOOTSTRAP_ACTIVATION_FAILED")
                }
                bee_platform::dco::Mode::Endpoint => node
                    .set_endpoint_backend(selection.kernel(), context.wall, context.now)
                    .map_err(|_| "ENDPOINT_ACTIVATION_FAILED"),
            };
            self.failed_dataplane = result.is_err();
            if let Err(failure) = result {
                reason.get_or_insert(failure);
            } else {
                node.dataplane = Some(selection);
            }
        }
        if candidate.fields.stun {
            self.failed_connectivity.stun = false;
        }
        let cleanup = context
            .connectivity
            .take_reload(&mut candidate.connectivity, candidate.fields, node);
        let mut state = ConfigReloadState::Active;
        if candidate.fields.mapping || candidate.fields.dht {
            let stopped = connectivity::stop_changed(node, candidate.fields, cleanup);
            self.pending = Some(Activation {
                worker: tokio::spawn(stopped),
                connectivity: candidate.connectivity,
                fields: candidate.fields,
            });
            state = ConfigReloadState::Applying;
        }
        let error = reason.map(str::to_owned);
        if error.is_some() && self.pending.is_none() {
            state = ConfigReloadState::Degraded;
        }
        if state == ConfigReloadState::Active {
            let fields: Vec<_> = changes.iter().map(|change| change.field.clone()).collect();
            super::output::emit_level("info", || super::NodeEvent::ConfigReloaded { changed_fields: fields });
        }
        self.generation = generation;
        self.document = candidate.document;
        self.value = candidate.value;
        let status = ConfigReloadStatus {
            reload_id,
            generation,
            changes,
            durable,
            state,
            error,
            effective: self.effective(),
        };
        self.record_status(status)
    }

    pub async fn tick(&mut self, node: &mut Node, now: u64, #[cfg(windows)] active: &mut connectivity::Config) {
        if !self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.worker.is_finished())
        {
            return;
        }
        let Activation {
            worker,
            mut connectivity,
            fields,
        } = self.pending.take().expect("checked");
        let error = if !matches!(worker.await, Ok(Ok(()))) {
            Some("CONNECTIVITY_CLEANUP_FAILED")
        } else if connectivity.start(node, now).is_err() {
            Some("CONNECTIVITY_ACTIVATION_FAILED")
        } else {
            None
        };
        #[cfg(all(windows, feature = "connectivity-mapping"))]
        if fields.mapping {
            active.adopt_mapping(&mut connectivity);
        }
        // 同次更改的 mapping 和 DHT 共用启动结果，失败时保守保留两者的故障状态。
        if fields.mapping {
            self.failed_connectivity.mapping = error.is_some();
        }
        if fields.dht {
            self.failed_connectivity.dht = error.is_some();
        }
        let reloaded_fields = {
            let status = self.status.back_mut().expect("reload record");
            if let Some(error) = error {
                let field = (status.changes.len() == 1).then(|| status.changes[0].field.clone());
                log_rejected(field.as_deref(), error);
                if status.error.is_none() {
                    status.error = Some(error.to_owned());
                }
            }
            status.state = if status.error.is_some() {
                ConfigReloadState::Degraded
            } else {
                ConfigReloadState::Active
            };
            (status.state == ConfigReloadState::Active).then(|| {
                status
                    .changes
                    .iter()
                    .map(|change| change.field.clone())
                    .collect::<Vec<_>>()
            })
        };
        if let Some(fields) = reloaded_fields {
            super::output::emit_level("info", || super::NodeEvent::ConfigReloaded { changed_fields: fields });
        }
        let effective = self.effective();
        self.status.back_mut().expect("reload record").effective = effective;
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        if let Some(pending) = self.pending.take() {
            match pending.worker.await {
                Ok(result) => result?,
                Err(_) => return Err(Error::Invalid("CONNECTIVITY_CLEANUP_FAILED")),
            }
        }
        Ok(())
    }
}

fn changes(candidate: &Candidate) -> Vec<ConfigChange> {
    candidate
        .changes
        .iter()
        .map(|field| ConfigChange {
            field: (*field).to_owned(),
            classification: ConfigChangeClassification::Live,
        })
        .collect()
}

fn redact(config: &mut ConfigValue, key: &str) {
    if let Some(field) = config.get_mut(key) {
        let mut marked = BTreeMap::new();
        marked.insert("configured".into(), ConfigValue::Bool(true));
        *field = ConfigValue::Table(marked);
    }
}

pub(super) fn flatten(patch: &ConfigPatch) -> Result<BTreeMap<String, ConfigValue>> {
    let mut fields = BTreeMap::new();
    for (key, value) in patch.fields() {
        if (key == "connectivity" || key == "path_policy") && value.is_object() {
            for (field, value) in value.as_object().ok_or(BAD)? {
                if fields.insert(format!("{key}.{field}"), value.clone()).is_some() {
                    return Err(BAD);
                }
            }
        } else if fields.insert(key.clone(), value.clone()).is_some() {
            return Err(BAD);
        }
    }
    // Reject the whole patch before interpreting any mutable field.
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "bootstraps"
                | "kernel_relay"
                | "kernel_endpoint"
                | "packet_acl"
                | "guest_publications"
                | "path_policy"
                | "path_policy.governance"
                | "path_policy.rules"
                | "connectivity.stun"
                | "connectivity.mapping"
                | "connectivity.dht"
                | "connectivity.seeds"
        )
    }) {
        return Err(Error::Rpc(RpcFailure::RestartRequired));
    }
    Ok(fields)
}

fn table<'a>(parent: &'a mut Table, name: &str) -> Result<&'a mut Table> {
    let entry = parent.entry(name).or_insert_with(|| Item::Table(Table::new()));
    if let Some(inline) = entry.as_inline_table() {
        *entry = Item::Table(inline.clone().into_table());
    }
    entry.as_table_mut().ok_or(BAD)
}

fn replace(parent: &mut Table, key: &str, value: &ConfigValue) -> Result<()> {
    #[derive(serde::Serialize)]
    struct PatchField<'a> {
        field: &'a ConfigValue,
    }
    if value.is_null() {
        parent.remove(key);
    } else {
        let mut wrapped = toml_edit::ser::to_document(&PatchField { field: value }).map_err(|_| BAD)?;
        let mut item = wrapped.remove("field").ok_or(BAD)?;
        if let Some(old) = parent.get_mut(key) {
            decorate(&mut item, old);
            *old = item;
        } else {
            parent.insert(key, item);
        }
    }
    Ok(())
}

fn decorate(new: &mut Item, old: &Item) {
    match (new, old) {
        (Item::Value(new), Item::Value(old)) => *new.decor_mut() = old.decor().clone(),
        (Item::Table(new), Item::Table(old)) => decorate_table(new, old),
        (Item::ArrayOfTables(new), Item::ArrayOfTables(old)) => {
            for (new, old) in new.iter_mut().zip(old.iter()) {
                decorate_table(new, old);
            }
        }
        _ => {}
    }
}

fn decorate_table(new: &mut Table, old: &Table) {
    *new.decor_mut() = old.decor().clone();
    for (key, entry) in old.iter() {
        if let Some(new_entry) = new.get_mut(key) {
            decorate(new_entry, entry);
            if let (Some(mut new_key), Some(old_key)) = (new.key_mut(key), old.key(key)) {
                *new_key.leaf_decor_mut() = old_key.leaf_decor().clone();
            }
        }
    }
}

#[cfg(target_os = "linux")]
/// 文件已替换，目录同步的结果决定能否确认持久化。
pub(super) struct PublishedFile {
    pub(super) directory_sync: std::io::Result<()>,
}

#[cfg(target_os = "linux")]
fn replace_config(path: &Path, expected: &[u8], bytes: &[u8]) -> Result<bool> {
    Ok(replace_file(path, expected, bytes)?.directory_sync.is_ok())
}
#[cfg(target_os = "linux")]
pub(super) fn replace_file(path: &Path, expected: &[u8], bytes: &[u8]) -> Result<PublishedFile> {
    let parent = path.parent().ok_or(BAD)?;
    let name = path.file_name().ok_or(BAD)?;
    if parent.canonicalize()? != parent {
        return Err(Error::Rpc(RpcFailure::PermissionDenied));
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let metadata = dir.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(Error::Rpc(RpcFailure::PermissionDenied));
    }
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let target = anchored.join(name);
    let current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&target)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ELOOP) {
                Error::Rpc(RpcFailure::StaleVersion)
            } else {
                error.into()
            }
        })?;
    current.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => Error::Rpc(RpcFailure::ReloadBusy),
        std::fs::TryLockError::Error(error) => error.into(),
    })?;
    let original = current.metadata()?;
    let same_file = || -> Result<bool> {
        let actual = match fs::symlink_metadata(&target) {
            Ok(actual) => actual,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        Ok(actual.dev() == original.dev() && actual.ino() == original.ino())
    };
    let unchanged = || -> Result<bool> {
        if !same_file()? {
            return Ok(false);
        }
        match protected(&target, member_plan::MAX_CONFIG_BYTES) {
            Ok(actual) => Ok(actual == expected),
            Err(error) => {
                if !same_file()? {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    };
    if !unchanged()? {
        return Err(Error::Rpc(RpcFailure::StaleVersion));
    }
    let temporary = anchored.join(format!(
        ".bee-config-{}",
        crate::management_rpc::hex(&bee_core::random::<16>()?)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(write_failure("CONFIG_CREATE_FAILED"))?;
    let write = (|| -> Result<()> {
        file.write_all(bytes).map_err(write_failure("CONFIG_WRITE_FAILED"))?;
        file.sync_all().map_err(write_failure("CONFIG_FILE_SYNC_FAILED"))?;
        if !unchanged()? {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        fs::rename(&temporary, &target).map_err(write_failure("CONFIG_REPLACE_FAILED"))?;
        Ok(())
    })();
    if write.is_err() {
        let _ = fs::remove_file(temporary);
    }
    write?;
    Ok(PublishedFile {
        directory_sync: dir.sync_all(),
    })
}

#[cfg(windows)]
fn replace_config(path: &Path, expected: &[u8], bytes: &[u8]) -> Result<bool> {
    use bee_local_config::ProtectedDir;
    use std::{ffi::OsStr, io::Read};

    let dir = ProtectedDir::open(path.parent().ok_or(BAD)?)?;
    let name = path.file_name().ok_or(BAD)?;
    // 目标会被替换，使用稳定的同目录锁串行化发布者。
    let lock_name = OsStr::new(".bee-config.lock");
    let lock = match dir.open_file(lock_name, true) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => dir.create_file(lock_name)?,
        Err(error) if error.raw_os_error() == Some(32) => return Err(Error::Rpc(RpcFailure::ReloadBusy)),
        Err(error) => return Err(error.into()),
    };
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => Error::Rpc(RpcFailure::ReloadBusy),
        std::fs::TryLockError::Error(error) => error.into(),
    })?;
    let check = || -> Result<()> {
        let file = dir.open_file(name, false).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Error::Rpc(RpcFailure::StaleVersion),
            _ => error.into(),
        })?;
        let mut current = Vec::new();
        file.take(expected.len() as u64 + 1).read_to_end(&mut current)?;
        if current != expected {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        Ok(())
    };
    check()?;
    let temporary = format!(".bee-config-{}", crate::management_rpc::hex(&bee_core::random::<16>()?));
    let staging = OsStr::new(&temporary);
    let mut file = dir
        .create_staging_file(staging)
        .map_err(write_failure("CONFIG_CREATE_FAILED"))?;
    let written = (|| -> Result<()> {
        file.write_all(bytes).map_err(write_failure("CONFIG_WRITE_FAILED"))?;
        file.sync_all().map_err(write_failure("CONFIG_FILE_SYNC_FAILED"))?;
        dir.verify_file(staging, &file)
            .map_err(write_failure("CONFIG_WRITE_FAILED"))?;
        check()
    })();
    if let Err(error) = written {
        let _ = ProtectedDir::discard(&file);
        return Err(error);
    }
    drop(file);
    if let Err(error) = dir.publish(staging, name, true) {
        if let Ok(file) = dir.open_for_rename(staging) {
            let _ = ProtectedDir::discard(&file);
        }
        return Err(write_failure("CONFIG_REPLACE_FAILED")(error));
    }
    // publish 会刷新文件并同卷替换，但不能确认目录项断电持久性。
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::patch_field;
    use crate::management_rpc::ConfigPatch;
    use crate::service::member_plan::fixture_value;
    use serde_json::json;

    fn patch(value: serde_json::Value) -> ConfigPatch {
        ConfigPatch::from_value(fixture_value(value)).unwrap()
    }

    #[test]
    fn rejected_field_is_a_bounded_key_not_a_value() {
        assert_eq!(patch_field(&patch(json!({"typo": "secret"}))).as_deref(), Some("typo"));
        assert_eq!(
            patch_field(&patch(json!({"connectivity": {"wrong": "secret"}}))).as_deref(),
            Some("connectivity.wrong")
        );
        assert_eq!(patch_field(&patch(json!({"bad\nkey": 1}))), None);
        assert_eq!(patch_field(&patch(json!({"a": 1, "b": 2}))), None);
    }
}
