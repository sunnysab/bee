use std::{
    io::{self, Write},
    process::ExitCode,
};

include!(concat!(env!("OUT_DIR"), "/version.rs"));

pub const SUMMARY: &str = concat!("bee ", env!("CARGO_PKG_VERSION"));

const FEATURES: &[&str] = &[
    #[cfg(feature = "connectivity")]
    "connectivity",
    #[cfg(feature = "connectivity-dht")]
    "connectivity-dht",
    #[cfg(feature = "connectivity-mapping")]
    "connectivity-mapping",
    #[cfg(feature = "telemetry")]
    "telemetry",
    #[cfg(feature = "otel")]
    "otel",
];

/// 查看 Bee 版本及构建信息。
#[derive(clap::Args, Default)]
pub(super) struct Version {
    /// 同时显示提交、目标平台、编译器和构建特性。
    #[arg(long, short)]
    verbose: bool,
    /// 输出 JSON。
    #[arg(long)]
    json: bool,
}

pub(super) fn run(options: Version) -> ExitCode {
    match options.write(&mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("无法输出版本信息，{error}");
            ExitCode::FAILURE
        }
    }
}

impl Version {
    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        if self.json {
            let mut result = serde_json::json!({"version": env!("CARGO_PKG_VERSION")});
            if self.verbose {
                result["commit"] = COMMIT.into();
                result["target"] = TARGET.into();
                result["rustc"] = RUSTC.into();
                result["features"] = FEATURES.into();
            }
            return writeln!(out, "{result}");
        }
        writeln!(out, "{SUMMARY}")?;
        if self.verbose {
            writeln!(out, "提交      {}", COMMIT.unwrap_or("未知"))?;
            writeln!(out, "目标平台  {TARGET}")?;
            writeln!(out, "编译器    {RUSTC}")?;
            writeln!(out, "构建特性  {}", FEATURES.join(", "))?;
        }
        Ok(())
    }
}
