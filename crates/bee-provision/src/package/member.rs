use super::verify::{self, Materials, VerifiedPackage};
use crate::device::{MAX_MEMBER_CONFIG, checked_directory};
use bee_core::{Error, Result, RpcFailure, encoding::hex};
use std::path::{Path, PathBuf};
use toml_edit::value;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

const MAX_BOOTSTRAPS: usize = 4;
const MAX_ENDPOINTS: usize = 4;

fn text(path: &Path) -> Result<&str> {
    path.to_str().ok_or(Error::Rpc(RpcFailure::BadOnboardingPath))
}

/// 已安装的成员配置和票据。入网操作不会启动节点。
pub struct MemberInstallation {
    pub root: [u8; 32],
    pub node_id: bee_core::NodeId,
    pub network_id: bee_core::NetworkId,
    pub address: Option<std::net::IpAddr>,
    pub config_path: PathBuf,
    pub ticket_path: PathBuf,
}

#[cfg(target_os = "linux")]
pub enum ControlLocation<'a> {
    Network,
    Instance(&'a bee_local_config::network_registry::Instance),
    Local,
}

/// 成员设备上的监听地址、引导对端和控制套接字位置。
pub struct JoinOptions<'a> {
    pub package: &'a Path,
    pub directory: &'a Path,
    pub config_output: Option<&'a Path>,
    pub expected_root: Option<[u8; 32]>,
    pub expected_network: Option<bee_core::NetworkId>,
    #[cfg(target_os = "linux")]
    pub host_config: Option<&'a Path>,
    /// 按声明顺序配置本地监听。空列表使用设备平台的默认设置。
    pub binds: &'a [&'a str],
    /// 同一票据路径的多个候选合并为一个引导节点。
    pub bootstraps: &'a [(&'a Path, std::net::SocketAddr)],
    /// Linux 默认用网络 ID 命名实例。Windows 固定使用按节点 ID 命名的管道。
    #[cfg(target_os = "linux")]
    pub control: ControlLocation<'a>,
}

struct BootstrapTicket {
    name: String,
    bytes: Vec<u8>,
}
impl<'a> JoinOptions<'a> {
    pub fn new(package: &'a Path, directory: &'a Path) -> Self {
        Self {
            package,
            directory,
            config_output: None,
            expected_root: None,
            expected_network: None,
            #[cfg(target_os = "linux")]
            host_config: None,
            binds: &[],
            bootstraps: &[],
            #[cfg(target_os = "linux")]
            control: ControlLocation::Network,
        }
    }

    /// 对照设备操作者独立取得的信任依据。
    pub fn check_trust(&self, verified: &VerifiedPackage) -> Result<()> {
        if self.expected_root.is_some_and(|root| root != verified.root) {
            return Err(Error::Rpc(RpcFailure::JoinGovernanceRootMismatch));
        }
        if self
            .expected_network
            .is_some_and(|network| network != verified.network_id)
        {
            return Err(Error::ManagementState(bee_core::ManagementStateError::NetworkMismatch));
        }
        Ok(())
    }
    fn apply(
        &self,
        doc: &mut toml_edit::DocumentMut,
        verified: &VerifiedPackage,
        state: &Path,
    ) -> Result<Vec<BootstrapTicket>> {
        let binds = platform::listeners(self.binds)?;
        let mut addresses = toml_edit::Array::new();
        for bind in &binds {
            addresses.push(bind.as_str());
        }
        if !addresses.is_empty() {
            doc["bind"] = value(addresses);
        }
        // 先合并同一入口的双栈地址，再一次性校验和导入票据。
        let mut groups: Vec<(&Path, toml_edit::Array)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let bundled = self.package.join("bootstrap.tckt");
        let fallback = verified
            .bootstrap
            .filter(|_| self.bootstraps.is_empty())
            .map(|endpoint| (bundled.as_path(), endpoint));
        for (ticket, endpoint) in self.bootstraps.iter().copied().chain(fallback) {
            if !ticket.is_absolute() || ticket.to_str().is_none() {
                return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
            }
            if !bee_core::transport::is_unicast_target(endpoint) || !seen.insert(endpoint) {
                return Err(Error::Rpc(RpcFailure::JoinBootstrapAddress));
            }
            if binds.contains(&endpoint.to_string()) {
                return Err(Error::Rpc(RpcFailure::SelfEndpointHint));
            }
            let endpoints = match groups.iter_mut().find(|(path, _)| *path == ticket) {
                Some((_, endpoints)) => endpoints,
                None => {
                    if groups.len() == MAX_BOOTSTRAPS {
                        return Err(Error::Rpc(RpcFailure::JoinBootstrapLimit));
                    }
                    &mut groups.push_mut((ticket, toml_edit::Array::new())).1
                }
            };
            if endpoints.len() == MAX_ENDPOINTS {
                return Err(Error::Rpc(RpcFailure::JoinBootstrapLimit));
            }
            endpoints.push(endpoint.to_string());
        }
        let mut peers = toml_edit::Array::new();
        let mut tickets = Vec::with_capacity(groups.len());
        let mut subjects = std::collections::BTreeSet::new();
        let now = crate::device::wall()?;
        for (source, endpoints) in groups {
            let ticket = crate::device::ticket_file(source)?;
            ticket.verify(verified.network_id, &[verified.root], now)?;
            let subject = ticket.claims.subject;
            if subject == verified.public {
                return Err(Error::Rpc(RpcFailure::SelfBootstrapTicket));
            }
            if ticket.claims.revoked {
                return Err(RpcFailure::BootstrapTicketRevoked.into());
            }
            if !subjects.insert(subject) {
                return Err(RpcFailure::BootstrapSubjectConflict.into());
            }
            let name = format!("bootstrap-{}.tckt", hex(&bee_core::identity::node_id(&subject)));
            let path = state.join(&name);
            tickets.push(BootstrapTicket {
                name,
                bytes: ticket.encode()?,
            });
            let mut peer = toml_edit::InlineTable::new();
            peer.insert("ticket_file", text(&path)?.into());
            peer.insert("endpoints", endpoints.into());
            peers.push(peer);
        }
        if cfg!(windows) || !peers.is_empty() {
            doc["bootstraps"] = value(peers);
        }
        Ok(tickets)
    }
}

/// 按已有设备身份校验成员包，先准备状态和票据，最后发布设备配置。
pub fn join(options: JoinOptions<'_>) -> Result<MemberInstallation> {
    let directory = checked_directory(options.directory)?;
    let identity_path = directory.join("identity");
    let device = verify::load_identity(&identity_path)?;
    let config_path = options
        .config_output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| directory.join("member.toml"));
    let state_path = directory.join("state");
    let ticket_path = directory.join(platform::TICKET);
    let materials = verify::verify_with_identity(options.package, &device)?;
    let verified = &materials.summary;
    options.check_trust(verified)?;
    let mut doc = toml_edit::DocumentMut::new();
    #[cfg(target_os = "linux")]
    if let Some(host) = options.host_config {
        if !host.is_absolute() || !host.is_file() {
            return Err(Error::Rpc(RpcFailure::BadOnboardingPath));
        }
        doc["host_config"] = value(text(host)?);
    }
    let socket = platform::control_socket(&options, &directory, verified)?;
    #[cfg(target_os = "linux")]
    let defaults = bee_local_config::network_registry::MemberPaths::for_config(&config_path)?;
    #[cfg(target_os = "linux")]
    let (local_files, local_socket) = (
        defaults.identity_file == identity_path
            && defaults.ticket_file == ticket_path
            && defaults.state_dir == state_path,
        defaults.control_socket == Path::new(&socket),
    );
    #[cfg(windows)]
    let (local_files, local_socket) = (false, false);
    if !local_files {
        doc["identity_file"] = value(text(&identity_path)?);
        doc["ticket_file"] = value(text(&ticket_path)?);
        doc["state_dir"] = value(text(&state_path)?);
    }
    if !local_socket {
        doc["control_socket"] = value(socket);
    }
    let mut roots = toml_edit::Array::new();
    roots.push(hex(&verified.root));
    doc["roots"] = value(roots);

    doc["initialize"] = value(platform::INITIALIZE);
    let bootstraps = options.apply(&mut doc, verified, &state_path)?;
    doc["management"] = toml_edit::Item::Table(toml_edit::Table::new());
    #[cfg(windows)]
    {
        doc["management"]["state_file"] = value(text(&state_path.join("management.state"))?);
    }
    doc["management"]["root"] = value(hex(&verified.root));
    doc["management"]["epoch"] =
        value(i64::try_from(verified.epoch).map_err(|_| Error::Rpc(RpcFailure::JoinConfigInvalid))?);
    doc["management"]["realm"] = value(verified.realm.to_string());
    doc["management"]["initialize"] = value(false);
    let config = doc.to_string();
    if config.len() > MAX_MEMBER_CONFIG {
        return Err(Error::Rpc(RpcFailure::JoinConfigInvalid));
    }
    let installed = MemberInstallation {
        root: verified.root,
        node_id: device.id(),
        network_id: verified.network_id,
        address: verified.address,
        config_path,
        ticket_path,
    };
    platform::publish(
        &installed,
        &directory,
        &device,
        materials,
        &bootstraps,
        config.as_bytes(),
    )?;
    Ok(installed)
}
