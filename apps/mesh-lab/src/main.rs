use mesh_lab::experiment::{SCENARIOS, run};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let name = if args.is_empty() {
        "all"
    } else if args.len() == 1 {
        args[0].as_str()
    } else {
        "help"
    };
    if name != "all" && !SCENARIOS.contains(&name) {
        eprintln!("usage: mesh-lab [all|{}]", SCENARIOS.join("|"));
        return std::process::ExitCode::from(2);
    }
    let scenarios: Vec<_> = if name == "all" {
        SCENARIOS.to_vec()
    } else {
        vec![name]
    };
    for scenario in scenarios {
        match run(scenario) {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("FAIL {scenario}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        }
    }
    println!(
        "No TUN, NAT traversal or public relay security claims. Per-packet UDP ingress authentication is NOT implemented."
    );
    std::process::ExitCode::SUCCESS
}
