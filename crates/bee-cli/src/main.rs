#[cfg(any(target_os = "linux", windows))]
mod bench_cli;
mod cli;
#[cfg(target_os = "linux")]
mod inspect;
#[cfg(target_os = "linux")]
mod onboarding;
#[cfg(target_os = "linux")]
mod provision;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    cli::run(&args)
}
