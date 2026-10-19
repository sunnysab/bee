use std::process::Command;

fn main() {
    let rustc = std::env::var_os("RUSTC").expect("Cargo supplies RUSTC");
    let output = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("query build compiler");
    assert!(
        output.status.success(),
        "build compiler version unavailable"
    );
    let version = String::from_utf8(output.stdout).expect("compiler version is UTF-8");
    println!("cargo:rustc-env=MESH_RUSTC_VERSION={}", version.trim());
    println!("cargo:rerun-if-changed=build.rs");
}
