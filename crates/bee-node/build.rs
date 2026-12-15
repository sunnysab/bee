fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // MinGW 默认导出无显式入口的 DLL 中的全部符号，调试构建会超过 PE 导出序号上限。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
    {
        println!("cargo::rustc-link-arg-cdylib=-Wl,--exclude-all-symbols");
    }
}
