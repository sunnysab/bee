//! Android 嵌入式成员运行时。治理采用签名快照构造的只读视图，沿用数据面 ACL 与 IPAM。
//!
//! 该快照不会在线同步，也不能防止首次导入旧快照；治理变更须重新导入刷新的成员包。
//! TUN 成员数据支持静态直连及单中继路径；目标与中继均需配置成员票据和端点。

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod config;
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
mod sequence;
#[cfg(any(target_os = "android", test, feature = "test-harness"))]
mod view;

#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub use view::test_snapshot_access;

/// Validate the configuration syntax and platform-independent Android runtime constraints.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn validate_android_config(bytes: &[u8]) -> bee_core::Result<()> {
    config::parse(bytes).map(|_| ())
}

/// Exercise the same configuration parser and checks used by the Android runtime.
#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub fn test_android_config(bytes: &[u8]) -> bee_core::Result<()> {
    config::parse(bytes).map(|_| ())
}

/// Run the Android configuration, identity, ticket, governance and node setup path on a host.
#[cfg(all(target_os = "linux", feature = "test-harness"))]
#[doc(hidden)]
pub fn test_android_startup(path: &std::path::Path) -> bee_core::Result<()> {
    let config = config::load(path)?;
    runtime::build_node(&config, |_| true).map(|_| ())
}

// 运行时本体只在 Android 目标上存在；配置解析与判定在宿主测试轮次也编译。
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", any(test, feature = "test-harness"))
))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod runtime;
#[cfg(target_os = "android")]
pub(crate) use runtime::{last_error, set_tun, start, stop, validate_tun_fd};

/// Dial immediately on the first tick, then at most once per interval.
#[cfg(any(
    target_os = "android",
    test,
    all(target_os = "linux", feature = "test-harness")
))]
fn dial_if_due(last_dial: &mut Option<u64>, now: u64, dial: impl FnOnce()) {
    const DIAL_INTERVAL_MS: u64 = 5_000;
    if last_dial.is_none_or(|last| now.saturating_sub(last) >= DIAL_INTERVAL_MS) {
        dial();
        *last_dial = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::dial_if_due;

    #[test]
    fn first_tick_dials_immediately_and_retries_only_after_the_interval() {
        let mut last_dial = None;
        let mut attempts = Vec::new();
        dial_if_due(&mut last_dial, 0, || attempts.push(0));
        assert_eq!(attempts, [0], "the first runtime tick must dial");
        dial_if_due(&mut last_dial, 4_999, || attempts.push(4_999));
        assert_eq!(attempts, [0]);
        dial_if_due(&mut last_dial, 5_000, || attempts.push(5_000));
        assert_eq!(attempts, [0, 5_000]);
        dial_if_due(&mut last_dial, 4_000, || attempts.push(4_000));
        dial_if_due(&mut last_dial, 9_999, || attempts.push(9_999));
        assert_eq!(attempts, [0, 5_000]);
        dial_if_due(&mut last_dial, 10_000, || attempts.push(10_000));
        assert_eq!(attempts, [0, 5_000, 10_000]);
    }
}
