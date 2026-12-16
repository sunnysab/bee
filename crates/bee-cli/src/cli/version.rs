use clap::Parser;
use std::{
    io::{self, Write},
    process::ExitCode,
};

include!(concat!(env!("OUT_DIR"), "/version.rs"));

pub const SUMMARY: &str = concat!("bee ", env!("CARGO_PKG_VERSION"));

/// 查看 Bee 版本及构建信息。
#[derive(Parser)]
#[command(name = "bee version")]
struct Version {
    /// 同时显示提交、目标平台和编译器。
    #[arg(long, short)]
    verbose: bool,
    /// 输出 JSON。
    #[arg(long)]
    json: bool,
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let options = match Version::try_parse_from(args) {
        Ok(options) => options,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(error.exit_code() as u8);
        }
    };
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
            }
            return writeln!(out, "{result}");
        }
        writeln!(out, "{SUMMARY}")?;
        if self.verbose {
            writeln!(out, "提交      {}", COMMIT.unwrap_or("未知"))?;
            writeln!(out, "目标平台  {TARGET}")?;
            writeln!(out, "编译器    {RUSTC}")?;
        }
        Ok(())
    }
}
