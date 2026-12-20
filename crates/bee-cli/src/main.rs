#[cfg(any(target_os = "linux", windows))]
mod bench_cli;
mod cli;
#[cfg(any(target_os = "linux", windows))]
mod dataplane;
#[cfg(any(target_os = "linux", windows))]
mod inspect;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    cli::run(&args)
}
