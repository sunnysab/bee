//! Joint experiment entry point.
//!
//! The outer harness puts this process inside a fresh user+net namespace and passes the pre-unshare
//! namespace descriptors it measured itself. Only `coordinator` is started from outside; it
//! re-executes this same binary for the `fixture` and `actor` children and reaps both.
//!
//! ```text
//! device-joint coordinator <host_userns_fd> <host_netns_fd> <work_dir> <4|6>
//! device-joint fixture     <work_dir> <4|6> <host_userns_inode> <host_netns_inode> <channel_fd>
//! device-joint actor       <work_dir> <4|6> <host_userns_inode> <host_netns_inode> <channel_fd>
//! ```
//!
//! The children receive the *host* (pre-unshare) inodes, which `coordinator` read from its own
//! inherited anchor descriptors, so every later check can require "current namespace != anchor".
//!
//! Exit codes: 0 = passed, 2 = blocked by the real environment, 1 = failed.
//! Cargo requires `--features isolated-kernel-fixture` to build this example; it runs on Linux.
//!
//! Example: `cargo run --example device-joint --features isolated-kernel-fixture -- \
//!           coordinator 3 4 /run/bee-joint-<nonce> 4`, inside the `unshare` invocation the parent
//! froze, with descriptors 3 and 4 opened on the *host* `/proc/self/ns/user` and
//! `/proc/self/ns/net` before entering the new namespaces.

#[cfg(target_os = "linux")]
fn main() {
    // Fixed diagnostics only: never a secret-bearing panic payload.
    std::panic::set_hook(Box::new(|_| eprintln!("DEVICE_JOINT_PANIC")));
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(bee_node::joint::run(&args));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!(r#"{{"status":"UNAVAILABLE","reason":"Linux is required","executed":false}}"#);
    std::process::exit(2);
}
