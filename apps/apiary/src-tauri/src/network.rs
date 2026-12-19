//! Local offline network operations. Targets are directories, never file names.
use serde::Serialize;
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedNetwork {
    directory: String,
    network_id: String,
    authority_public: String,
    cidrs: Vec<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedPackage {
    directory: String,
    node_id: String,
    address: String,
    revision: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinedMember {
    node_id: String,
    network_id: String,
    address: String,
    config_path: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn public_key(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.is_ascii() {
        return Err("BAD_PUBLIC_KEY".into());
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| "BAD_PUBLIC_KEY")?;
    }
    if key == [0; 32] {
        return Err("BAD_PUBLIC_KEY".into());
    }
    Ok(key)
}

// Reject symlinks in every component, including ancestors, and writable shared directories.
fn directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() || fs::canonicalize(path).map_err(|e| e.to_string())? != path {
        return Err("UNSAFE_DIRECTORY".into());
    }
    // SAFETY: geteuid only reads the calling process identity.
    let owner = unsafe { libc::geteuid() };
    for (index, ancestor) in path.ancestors().enumerate() {
        let metadata = fs::symlink_metadata(ancestor).map_err(|e| e.to_string())?;
        let mode = metadata.permissions().mode();
        let trusted_owner = metadata.uid() == owner || (index > 0 && metadata.uid() == 0);
        let safe_shared_ancestor = index > 0 && mode & 0o1000 != 0 && metadata.uid() == 0;
        if !metadata.is_dir() || !trusted_owner || (mode & 0o022 != 0 && !safe_shared_ancestor) {
            return Err("UNSAFE_DIRECTORY".into());
        }
    }
    Ok(())
}
fn tree(path: &Path) -> Result<(), String> {
    directory(path)?;
    fn visit(path: &Path) -> Result<(), String> {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() || !(kind.is_file() || kind.is_dir()) {
                return Err("UNSAFE_DIRECTORY_ENTRY".into());
            }
            let metadata = entry.metadata().map_err(|e| e.to_string())?;
            // SAFETY: geteuid only reads the calling process identity.
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o022 != 0
            {
                return Err("UNSAFE_DIRECTORY_ENTRY".into());
            }
            if kind.is_dir() {
                visit(&entry.path())?;
            }
        }
        Ok(())
    }
    visit(path)
}
fn new_directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("UNSAFE_DIRECTORY".into());
    }
    directory(path.parent().ok_or("UNSAFE_DIRECTORY")?)?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err("DIRECTORY_EXISTS".into()),
        Err(e) => Err(e.to_string()),
    }
}
fn issued(value: bee_provision::MemberPackage) -> IssuedPackage {
    IssuedPackage {
        directory: value.directory.to_string_lossy().into_owned(),
        node_id: hex(&value.node_id),
        address: value
            .address
            .map_or_else(|| "未分配".to_owned(), |address| address.to_string()),
        revision: value.revision,
    }
}

#[tauri::command]
pub fn apiary_network_create(
    name: String,
    cidr: String,
    path: PathBuf,
) -> Result<CreatedNetwork, String> {
    new_directory(&path)?;
    let cidrs = if cidr.is_empty() {
        Vec::new()
    } else {
        vec![cidr.as_str()]
    };
    let result = bee_provision::create_network(
        &name,
        &cidrs,
        bee_core::management::Effect::Allow,
        None,
        &path,
    )
    .map_err(|e| e.to_string())?;
    Ok(CreatedNetwork {
        directory: result.directory.to_string_lossy().into_owned(),
        network_id: hex(&result.network_id),
        authority_public: hex(&result.authority_public),
        cidrs: result.cidrs,
    })
}
#[tauri::command]
pub fn apiary_network_member_add(
    network: PathBuf,
    public: String,
    out: PathBuf,
) -> Result<IssuedPackage, String> {
    tree(&network)?;
    new_directory(&out)?;
    let result = bee_provision::add_member(&bee_provision::MemberAdd {
        network: &network,
        name: None,
        public: public_key(&public)?,
        address: None,
        relay: false,
        data: true,
        valid_seconds: 3600,
        out: &out,
    })
    .map_err(|e| e.to_string())?;
    Ok(issued(result))
}
#[tauri::command]
pub fn apiary_package_member(network: PathBuf, package: PathBuf) -> Result<String, String> {
    tree(&network)?;
    tree(&package)?;
    let authority = bee_local_config::identity::load(&network.join("authority.identity"))
        .map_err(|e| e.to_string())?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(package.join("member.tckt"))
        .map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid only reads the calling process identity.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.len() != bee_core::membership::TICKET_LEN as u64
    {
        return Err("UNSAFE_TICKET_FILE".into());
    }
    let mut bytes = Vec::new();
    file.take(bee_core::membership::TICKET_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let ticket = bee_core::membership::Ticket::decode(&bytes).map_err(|e| e.to_string())?;
    if ticket.claims.expires != u64::MAX || ticket.claims.revoked {
        return Err("BAD_MEMBER_CERTIFICATE".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "CLOCK")?
        .as_secs();
    ticket
        .verify(
            bee_core::identity::network_id(&authority.public()),
            &[authority.public()],
            now,
        )
        .map_err(|e| e.to_string())?;
    Ok(hex(&ticket.claims.subject))
}

#[tauri::command]
pub fn apiary_network_member_refresh(
    network: PathBuf,
    public: String,
    out: PathBuf,
) -> Result<IssuedPackage, String> {
    tree(&network)?;
    new_directory(&out)?;
    bee_provision::refresh_member(&network, public_key(&public)?, &out)
        .map(issued)
        .map_err(|e| e.to_string())
}
#[tauri::command]
pub fn apiary_member_join(package: PathBuf, directory: PathBuf) -> Result<JoinedMember, String> {
    tree(&package)?;
    tree(&directory)?;
    let result = bee_provision::join(bee_provision::JoinOptions::new(&package, &directory))
        .map_err(|e| e.to_string())?;
    Ok(JoinedMember {
        node_id: hex(&result.node_id),
        network_id: hex(&result.network_id),
        address: result
            .address
            .map_or_else(|| "未分配".to_owned(), |address| address.to_string()),
        config_path: result.config_path.to_string_lossy().into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn commands_issue_refresh_and_join_without_following_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "apiary-network-{}-{}",
            std::process::id(),
            hex(&bee_core::random::<16>().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let net = root.join("network");
        let device = root.join("device");
        fs::create_dir(&device).unwrap();
        fs::set_permissions(&device, fs::Permissions::from_mode(0o700)).unwrap();
        let identity = bee_local_config::identity::create(&device.join("identity")).unwrap();
        let public = hex(&identity.public());
        let created =
            apiary_network_create("example".into(), "10.94.0.0/24".into(), net.clone()).unwrap();
        assert_eq!(created.directory, net.to_string_lossy());
        symlink(&root, root.join("parent-link")).unwrap();
        assert!(
            apiary_network_create("bad".into(), String::new(), root.join("parent-link/escape"))
                .is_err()
        );
        assert!(!root.join("escape").exists());
        symlink(&net, root.join("link")).unwrap();
        assert!(
            apiary_network_member_add(root.join("link"), public.clone(), root.join("bad-add"))
                .is_err()
        );
        symlink(&device, net.join("escape")).unwrap();
        assert!(
            apiary_network_member_add(net.clone(), public.clone(), root.join("bad-add")).is_err()
        );
        fs::remove_file(net.join("escape")).unwrap();
        let package = root.join("package");
        let add = apiary_network_member_add(net.clone(), public.clone(), package.clone()).unwrap();
        assert_eq!(add.address, "未分配");
        let refresh =
            apiary_network_member_refresh(net.clone(), public, root.join("refresh")).unwrap();
        assert_eq!(refresh.revision, add.revision + 2);
        assert_eq!(
            apiary_package_member(net.clone(), package.clone()).unwrap(),
            hex(&identity.public())
        );
        let forged = root.join("forged");
        fs::create_dir(&forged).unwrap();
        fs::set_permissions(&forged, fs::Permissions::from_mode(0o700)).unwrap();
        let mut certificate = fs::read(package.join("member.tckt")).unwrap();
        *certificate.last_mut().unwrap() ^= 1;
        let forged_certificate = forged.join("member.tckt");
        fs::write(&forged_certificate, certificate).unwrap();
        fs::set_permissions(&forged_certificate, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(apiary_package_member(net.clone(), forged).is_err());
        symlink(&package, root.join("package-link")).unwrap();
        assert!(apiary_member_join(root.join("package-link"), device.clone()).is_err());
        symlink(&device, root.join("device-link")).unwrap();
        assert!(apiary_member_join(package.clone(), root.join("device-link")).is_err());
        let joined = apiary_member_join(package, device).unwrap();
        assert_eq!(joined.address, add.address);
        assert_eq!(joined.node_id, add.node_id);
        assert!(
            apiary_network_member_refresh(
                root.join("link"),
                hex(&identity.public()),
                root.join("bad")
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}
