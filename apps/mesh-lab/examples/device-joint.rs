//! M6-06C joint experiment entry point.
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
//! Exit codes: 0 = passed, 2 = blocked by the real environment (or the feature is off),
//! 1 = failed. Build and run with `--features isolated-kernel-fixture`; `lib.rs` must expose the
//! module as `pub mod joint;` (linux cfg) for this example to link.
//!
//! Example: `cargo run --example device-joint --features isolated-kernel-fixture -- \
//!           coordinator 3 4 /run/bee-joint-<nonce> 4`, inside the `unshare` invocation the parent
//! froze, with descriptors 3 and 4 opened on the *host* `/proc/self/ns/user` and
//! `/proc/self/ns/net` before entering the new namespaces.

#[cfg(all(target_os = "linux", feature = "isolated-kernel-fixture"))]
fn main() {
    // Fixed diagnostics only: never a secret-bearing panic payload.
    std::panic::set_hook(Box::new(|_| eprintln!("DEVICE_JOINT_PANIC")));
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(mesh_lab::joint::run(&args));
}

#[cfg(not(all(target_os = "linux", feature = "isolated-kernel-fixture")))]
fn main() {
    // A test-only artifact: the default build refuses instead of offering a weaker admission path.
    println!(
        r#"{{"status":"UNAVAILABLE","reason":"linux with --features isolated-kernel-fixture is required","executed":false,"public_deployment_allowed":false}}"#
    );
    std::process::exit(2);
}
