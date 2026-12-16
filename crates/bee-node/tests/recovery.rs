//! Test-only fresh credentials and signed proposals for the owned offline recovery drill.
//! No member runtime, sockets, namespaces, or existing credentials are opened here.
#![cfg(target_os = "linux")]

use bee_core::management::{
    Action, AddMember, AddressClaimKind, DhtMode, Op, OperationClaims, PERMANENT, PoolKind,
    ReserveAddress, SetConnectivityPolicy, SetIpPool,
};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const FILES: [&str; 6] = [
    "node0.id",
    "node1.id",
    "node0.ticket",
    "node1.ticket",
    "public.json",
    "recovery-plan.json",
];

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "UNSAFE_RECOVERY_FIXTURE_PATH")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "BAD_PUBLIC_HEX").into());
    }
    Ok((0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()?)
}

fn fresh(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid().into()),
    }
}

// Inspect only the exact ancestors, never enumerate their contents. Accept the filesystem root's
// observed owner (which may be unmapped in a user namespace), not a hard-coded initial UID.
fn checked_ancestors(path: &Path, uid: u32) -> Result<()> {
    let filesystem_root_uid = fs::symlink_metadata("/")?.uid();
    if !path.is_absolute()
        || path
            .as_os_str()
            .as_encoded_bytes()
            .split(|byte| *byte == b'/')
            .any(|part| part == b".." || part == b".")
    {
        return Err(invalid().into());
    }
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir()
            || ![filesystem_root_uid, uid].contains(&metadata.uid())
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(invalid().into());
        }
    }
    Ok(())
}

fn protected_directory(path: &Path, uid: u32) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != uid
        || metadata.permissions().mode() & 0o7777 != 0o700
    {
        return Err(invalid().into());
    }
    Ok(metadata)
}

fn drill_destination(path: &Path, uid: u32) -> Result<()> {
    // CARGO_MANIFEST_DIR identifies this checkout, not the caller's working directory.
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(invalid)?;
    checked_ancestors(repository, uid)?;
    let repository = fs::canonicalize(repository)?;
    let base = repository.join(".artifacts/recovery-drill-qa");
    let relative = path.strip_prefix(&base).map_err(|_| invalid())?;
    let parts: Vec<_> = relative.components().collect();
    if parts.len() != 3
        || !matches!(parts[0], Component::Normal(_))
        || parts[1] != Component::Normal("private".as_ref())
        || parts[2] != Component::Normal("fixture".as_ref())
    {
        return Err(invalid().into());
    }
    let private = path.parent().ok_or_else(invalid)?;
    checked_ancestors(private, uid)?;
    // The coordinator creates these two owner-only directories before calling us.
    let run = private.parent().ok_or_else(invalid)?;
    protected_directory(run, uid)?;
    protected_directory(private, uid)?;
    for directory in [
        repository.as_path(),
        base.parent().ok_or_else(invalid)?,
        &base,
    ] {
        if fs::symlink_metadata(directory)?.uid() != uid {
            return Err(invalid().into());
        }
    }
    fresh(path)
}

fn generate(path: &Path) -> Result<()> {
    fresh(path)?;
    bee_node::service::fixture::create(path, 2)?;
    // Only this invocation's freshly created identity is loaded. It is also the management
    // root/signer; the fixture's separate ticket authority remains unexported in RAM.
    let signer = bee_local_config::identity::load(&path.join("node0.id"))?;
    let public: Value = serde_json::from_slice(&fs::read(path.join("public.json"))?)?;
    let network: [u8; 6] = unhex(public["network"].as_str().ok_or_else(invalid)?)?
        .try_into()
        .map_err(|_| invalid())?;
    let local = signer.id();
    let issued = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let actions = [
        Action::AddMember(AddMember {
            group: None,
            node: local,
            expires: PERMANENT,
            relay: true,
            data: true,
        }),
        Action::SetIpPool(SetIpPool {
            pool: [41; 16].try_into().unwrap(),
            realm: [1; 16].try_into().unwrap(),
            address: "10.19.0.0".parse()?,
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }),
        Action::ReserveAddress(ReserveAddress {
            claim: bee_core::management::AddressClaimId::new([1; 32]).unwrap(),
            realm: [1; 16].try_into().unwrap(),
            pool: [41; 16].try_into().unwrap(),
            node: local,
            address: "10.19.0.1".parse()?,
            kind: AddressClaimKind::Static,
            generation: 1,
            valid_until: PERMANENT,
        }),
        Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: local,
            mapping_allow: false,
            dht_allow: DhtMode::Off,
        }),
    ];
    let commands = actions
        .into_iter()
        .enumerate()
        .map(|(index, action)| -> Result<Value> {
            let op = Op::signed(
                &signer,
                OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )?;
            Ok(json!({"op": "config_submit", "body": hex(&op.encode()?)}))
        })
        .collect::<Result<Vec<_>>>()?;
    let plan = json!({
        "governance_root": hex(&signer.public()),
        "realm": hex(&[1; 16]),
        "epoch": 1,
        "configure": &commands[..3],
        "advance": commands[3],
        "member": public["members"][0],
        "roots": public["roots"],
        "network": public["network"],
        "service": public["service"],
        "subject_node": hex(&local),
        "service_delegate_port": 8080,
    });
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path.join("recovery-plan.json"))?;
    file.write_all(&serde_json::to_vec(&plan)?)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

fn assert_fixture(path: &Path, uid: u32) -> Result<()> {
    protected_directory(path, uid)?;
    for name in FILES {
        let metadata = fs::symlink_metadata(path.join(name))?;
        assert!(metadata.is_file());
        assert_eq!(metadata.uid(), uid);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
    }
    let public: Value = serde_json::from_slice(&fs::read(path.join("public.json"))?)?;
    let plan: Value = serde_json::from_slice(&fs::read(path.join("recovery-plan.json"))?)?;
    let mut keys: Vec<_> = plan
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "advance",
            "configure",
            "epoch",
            "governance_root",
            "member",
            "network",
            "realm",
            "roots",
            "service",
            "service_delegate_port",
            "subject_node",
        ]
    );
    assert_eq!(public["authority_private_exported"], false);
    assert_eq!(public["members"].as_array().unwrap().len(), 2);
    assert_eq!(plan["member"], public["members"][0]);
    assert_eq!(plan["roots"], public["roots"]);
    assert_eq!(plan["service"], public["service"]);
    assert_eq!(plan["network"], public["network"]);
    assert_eq!(plan["governance_root"], plan["member"]["public"]);
    assert_eq!(plan["subject_node"], plan["member"]["node"]);
    assert_eq!(plan["realm"], hex(&[1; 16]));
    assert_eq!(plan["epoch"], 1);
    assert_eq!(plan["service_delegate_port"], 8080);
    let network: [u8; 6] = unhex(plan["network"].as_str().unwrap())?
        .try_into()
        .unwrap();
    let root: [u8; 32] = unhex(plan["governance_root"].as_str().unwrap())?
        .try_into()
        .unwrap();
    let local: [u8; 32] = unhex(plan["subject_node"].as_str().unwrap())?
        .try_into()
        .unwrap();
    let namespace: [u8; 16] = unhex(plan["service"]["namespace"].as_str().unwrap())?
        .try_into()
        .unwrap();
    assert_eq!(
        plan["service"]["id"],
        hex(&bee_core::service::registry::service_id(
            network, &root, &namespace
        ))
    );
    let configure = plan["configure"].as_array().unwrap();
    assert_eq!(configure.len(), 3);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    for (index, command) in configure
        .iter()
        .chain(std::iter::once(&plan["advance"]))
        .enumerate()
    {
        assert_eq!(command.as_object().unwrap().len(), 2);
        assert_eq!(command["op"], "config_submit");
        let bytes = unhex(command["body"].as_str().unwrap())?;
        let op = Op::decode(&bytes)?;
        op.verify(network, 1, now)?;
        assert_eq!(op.encode()?, bytes);
        assert_eq!(op.author_public, root);
        assert_eq!(op.claims.author_seq, index as u64 + 1);
        assert!(op.claims.issued > 0 && op.claims.issued <= now);
        assert_eq!(op.claims.expires, PERMANENT);
        assert_eq!(op.claims.capability_proof, bee_core::management::OpId::NONE);
        assert!(op.claims.parents.is_empty());
        match (index, op.action) {
            (0, Action::AddMember(member)) => {
                assert_eq!(member.node, local);
                assert_eq!(member.expires, PERMANENT);
                assert!(member.relay && member.data);
            }
            (1, Action::SetIpPool(pool)) => {
                assert_eq!(
                    (pool.pool, pool.realm),
                    ([41; 16].try_into().unwrap(), [1; 16].try_into().unwrap())
                );
                assert_eq!(pool.address.to_string(), "10.19.0.0");
                assert_eq!(pool.prefix_len, 24);
                assert_eq!(pool.kind, PoolKind::Member);
                assert_eq!(pool.lease_secs, 3600);
            }
            (2, Action::ReserveAddress(claim)) => {
                assert_eq!(claim.claim.as_bytes(), &[1; 32]);
                assert_eq!(
                    (claim.pool, claim.realm),
                    ([41; 16].try_into().unwrap(), [1; 16].try_into().unwrap())
                );
                assert_eq!(claim.node, local);
                assert_eq!(claim.address.to_string(), "10.19.0.1");
                assert_eq!(claim.kind, AddressClaimKind::Static);
                assert_eq!(claim.generation, 1);
                assert_eq!(claim.valid_until, PERMANENT);
            }
            (3, Action::SetConnectivityPolicy(policy)) => {
                assert_eq!(policy.node, local);
                assert!(!policy.mapping_allow);
                assert_eq!(policy.dht_allow, DhtMode::Off);
            }
            _ => panic!("unexpected recovery proposal action"),
        }
    }
    assert!(bee_node::service::fixture::create(path, 2).is_err());
    Ok(())
}

// Remove only this test's new temporary directory and its six known files. Never
// recursively delete a caller-supplied directory, including on an assertion failure.
struct Temporary {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Drop for Temporary {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.dev() == self.device && metadata.ino() == self.inode
        }) {
            let fixture = self.path.join("fixture");
            if fs::symlink_metadata(&fixture).is_ok_and(|metadata| metadata.is_dir()) {
                // The fixture also creates governance and IPAM state beside FILES, so
                // removal walks the directory instead of naming each entry.
                let _ = fs::remove_dir_all(&fixture);
            }
            let _ = fs::remove_dir(&self.path);
        }
    }
}

#[test]
fn prepare_recovery_fixture() -> Result<()> {
    // SAFETY: geteuid returns the effective uid and has no pointer arguments.
    let uid = unsafe { libc::geteuid() };
    if let Some(destination) = std::env::var_os("MESH_RECOVERY_FIXTURE") {
        let path = PathBuf::from(destination);
        drill_destination(&path, uid)?;
        generate(&path)?;
        assert_fixture(&path, uid)?;
        println!("RECOVERY_FIXTURE_READY");
    } else {
        let path = std::env::temp_dir().join(format!(
            "bee-recovery-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random()?)
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        let metadata = protected_directory(&path, uid)?;
        let temporary = Temporary {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        let fixture = temporary.path.join("fixture");
        generate(&fixture)?;
        assert_fixture(&fixture, uid)?;
        assert!(generate(&fixture).is_err());
        assert!(drill_destination(Path::new("relative/private/fixture"), uid).is_err());
        let removed = temporary.path.clone();
        drop(temporary);
        assert!(fs::symlink_metadata(removed).is_err());
    }
    Ok(())
}
