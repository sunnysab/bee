//! Exact leaf addresses/routes on the dedicated nonpersistent TUN, never host networking.
use crate::tun;
use mesh_core::{
    Error, Result,
    service::leaf::{Endpoint, Mapping},
};
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};
struct Change {
    add: Vec<String>,
    undo: Vec<String>,
}
fn plan(mapping: Mapping, endpoint: Endpoint) -> Vec<Change> {
    let (local4, peer4, local6, peer6) = match endpoint {
        Endpoint::Guest => (
            mapping.guest4(),
            mapping.member4(),
            mapping.guest6(),
            mapping.member6(),
        ),
        Endpoint::Member => (
            mapping.member4(),
            mapping.guest4(),
            mapping.member6(),
            mapping.guest6(),
        ),
    };
    let mut changes = Vec::new();
    for (v6, local, peer) in [
        (false, local4.to_string(), peer4.to_string()),
        (true, local6.to_string(), peer6.to_string()),
    ] {
        changes.extend(pair_changes(v6, &local, &peer));
    }
    changes
}
fn pair_changes(v6: bool, local: &str, peer: &str) -> Vec<Change> {
    let width = if v6 { 128 } else { 32 };
    let mut changes = Vec::new();
    let family = if v6 { vec!["-6".to_owned()] } else { vec![] };
    let mut add = family.clone();
    add.extend([
        "address".to_owned(),
        "add".to_owned(),
        format!("{local}/{width}"),
        "dev".to_owned(),
        "m6guest0".to_owned(),
    ]);
    let mut undo = add.clone();
    undo[family.len() + 1] = "del".to_owned();
    if v6 {
        add.push("nodad".to_owned());
    }
    changes.push(Change { add, undo });
    let mut add = family;
    add.extend([
        "route".to_owned(),
        "add".to_owned(),
        format!("{peer}/{width}"),
        "dev".to_owned(),
        "m6guest0".to_owned(),
    ]);
    let mut undo = add.clone();
    let offset = usize::from(v6) + 1;
    undo[offset] = "del".to_owned();
    add.extend([
        "src".to_owned(),
        local.to_owned(),
        "advmss".to_owned(),
        "1096".to_owned(),
    ]);
    changes.push(Change { add, undo });
    changes
}

fn command(arguments: &[String]) -> Result<()> {
    eprintln!(
        "GUEST_OWNED_NETWORK_COMMAND:{}",
        serde_json::json!(arguments)
    );
    let mut child = Command::new("ip")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(Error::Invalid("GUEST_OWNED_NETWORK_COMMAND_FAILED"))
            };
        }
        if start.elapsed() >= Duration::from_millis(500) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Invalid("GUEST_OWNED_NETWORK_COMMAND_TIMEOUT"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
pub(super) struct Network {
    pid: u32,
    inode: u64,
    undos: Vec<Vec<String>>,
}
impl Network {
    pub fn open(pid: u32, inode: u64, mapping: Mapping, endpoint: Endpoint) -> Result<Self> {
        let changes = plan(mapping, endpoint);
        let undos = tun::in_owned_namespace(pid, inode, move || {
            command(&[
                "link".to_owned(),
                "set".to_owned(),
                "m6guest0".to_owned(),
                "up".to_owned(),
            ])?;
            let mut undos: Vec<Vec<String>> = Vec::new();
            for change in changes {
                if let Err(error) = command(&change.add) {
                    for undo in undos.iter().rev() {
                        let _ = command(undo);
                    }
                    return Err(error);
                }
                undos.push(change.undo);
            }
            Ok(undos)
        })?;
        Ok(Self { pid, inode, undos })
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        let undos = std::mem::take(&mut self.undos);
        let _ = tun::in_owned_namespace(self.pid, self.inode, move || {
            for undo in undos.iter().rev() {
                let _ = command(undo);
            }
            Ok(())
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_dedicated_interface_and_exact_routes_are_constructed() {
        for (v6, local, peer, width) in [
            (false, "10.240.1.2", "10.240.1.3", "32"),
            (true, "fd42:7::2", "fd42:7::3", "128"),
        ] {
            let changes = pair_changes(v6, local, peer);
            assert_eq!(changes.len(), 2);
            for change in &changes {
                assert!(change.add.iter().any(|a| a == "m6guest0"));
                assert!(!change.add.iter().any(|a| a == "default" || a == "replace"));
                assert!(change.undo.iter().any(|a| a == "del"));
            }
            assert!(changes[1].add.contains(&format!("{peer}/{width}")));
            assert!(changes[1].add.windows(2).any(|p| p == ["src", local]));
            assert!(changes[1].add.windows(2).any(|p| p == ["advmss", "1096"]));
        }
    }
}
