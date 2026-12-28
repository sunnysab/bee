//! Windows 运行时只接收已初始化的治理状态，不能用一张独立票据推断治理上下文。
use super::{JoinTarget, Profile, TicketInstallation, TicketJoin};
use bee_core::{Error, Result, RpcFailure, membership::Ticket};
use bee_local_config::{ProtectedDir, valid_private_path};
use std::{fs::File, io::ErrorKind, net::SocketAddr, os::windows::fs::OpenOptionsExt, path::Path};

fn bad_path() -> Error {
    Error::Rpc(RpcFailure::BadOnboardingPath)
}

// 包安装器会重新读取身份和票据。在受保护目录内固定同一对象，并在安装完成前拒绝写入和删除共享。
fn pin(path: &Path) -> Result<(ProtectedDir, File)> {
    if !valid_private_path(path) {
        return Err(bad_path());
    }
    let directory = ProtectedDir::open(path.parent().ok_or_else(bad_path)?)?;
    let name = path.file_name().ok_or_else(bad_path)?;
    let _checked = directory.open_file(name, false)?;
    const FILE_SHARE_READ: u32 = 1;
    let file = File::options().read(true).share_mode(FILE_SHARE_READ).open(path)?;
    directory.verify_file(name, &file)?;
    Ok((directory, file))
}

pub(super) fn pin_inputs(identity: &Path, ticket: &Path, bootstrap: &Path) -> Result<[(ProtectedDir, File); 3]> {
    let identity = pin(identity).map_err(|error| match error {
        Error::Io(e) if e.kind() == ErrorKind::NotFound => Error::Rpc(RpcFailure::JoinIdentityRequired),
        other => other,
    })?;
    if ticket.file_name() != Some("member.tckt".as_ref()) {
        return Err(Error::Rpc(RpcFailure::JoinCertificateRequired));
    }
    let bootstrap = pin(bootstrap).map_err(|error| match error {
        Error::Io(e) if e.kind() == ErrorKind::NotFound => Error::Rpc(RpcFailure::JoinBootstrapIdentityMismatch),
        other => other,
    })?;
    Ok([identity, pin(ticket)?, bootstrap])
}

pub(super) fn install(
    profile: &Profile,
    output: TicketJoin<'_>,
    ticket: &Ticket,
    binds: &[String],
    endpoints: Vec<SocketAddr>,
) -> Result<TicketInstallation> {
    // 包安装器不写私有发现配置，不能静默丢弃管理员声明。
    if !profile.dht_bootstrap.is_empty() {
        return Err(Error::Invalid("WINDOWS_MEMBER_JOIN_DHT_UNSUPPORTED"));
    }
    let config = match output.target {
        JoinTarget::Member => output.directory.join("member.toml"),
        JoinTarget::Node => output.directory.join("node.toml"),
        JoinTarget::Path(path) => path.to_owned(),
    };
    if !valid_private_path(&config) {
        return Err(bad_path());
    }
    let package = output.ticket_path.parent().ok_or_else(bad_path)?;
    let binds: Vec<_> = binds.iter().map(String::as_str).collect();
    let bootstraps: Vec<_> = endpoints
        .iter()
        .map(|&address| (profile.bootstrap_ticket.as_path(), address))
        .collect();
    let mut options = crate::JoinOptions::new(package, output.directory);
    options.expected_network = Some(profile.network);
    options.expected_root = Some(ticket.issuer);
    options.config_output = Some(&config);
    options.binds = &binds;
    options.bootstraps = &bootstraps;
    let joined = crate::join(options)?;
    Ok(TicketInstallation {
        node_id: joined.node_id,
        network_id: joined.network_id,
        config_path: joined.config_path,
        bootstraps: endpoints,
    })
}
