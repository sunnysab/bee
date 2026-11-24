//! Local protocol-model baseline; not an independent-underlay or TCP aggregation test.
#[cfg(target_os = "linux")]
fn main() -> mesh_core::Result<()> {
    for sample in 0..3 {
        for ipv6 in [false, true] {
            let resources_before = resource_counts()?;
            let mut result = mesh_lab::experiment::performance::run(ipv6)?;
            let resources_after = resource_counts()?;
            if resources_before != resources_after {
                return Err(mesh_core::Error::Invalid("BASELINE_RESOURCE_LEAK"));
            }
            result["sample"] = serde_json::json!(sample);
            result["process_cleanup"] = serde_json::json!({
                "source": "/proc/self/fd and /proc/self/task counts before and after Node drop",
                "fd_count_before": resources_before.0,
                "fd_count_after": resources_after.0,
                "thread_count_before": resources_before.1,
                "thread_count_after": resources_after.1,
                "counts_restored": true,
            });
            println!("{result}");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resource_counts() -> std::io::Result<(usize, usize)> {
    let count = |path| -> std::io::Result<usize> {
        Ok(std::fs::read_dir(path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .len())
    };
    Ok((count("/proc/self/fd")?, count("/proc/self/task")?))
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Single-path baseline requires Linux process CPU accounting");
    std::process::exit(2);
}
