//! Android 嵌入式成员运行时。治理采用签名快照构造的只读视图，沿用数据面 ACL 与 IPAM。
//!
//! 该快照不会在线同步，也不能防止首次导入旧快照；治理变更须重新导入刷新的成员包。
//! TUN 仍未接通，不能据此声称 IP 隧道可用。

#[cfg(any(target_os = "android", test, feature = "test-harness"))]
#[cfg_attr(
    all(feature = "test-harness", not(any(target_os = "android", test))),
    allow(dead_code)
)]
mod config;
mod view;

#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub use view::test_snapshot_access;

/// Parse the same node configuration accepted by the Android runtime.
#[cfg(feature = "test-harness")]
#[doc(hidden)]
pub fn test_android_config(bytes: &[u8]) -> bee_core::Result<()> {
    let _: config::Config = crate::toml_config::deserialize(bytes)
        .map_err(|_| bee_core::Error::Invalid("BAD_ANDROID_CONFIG"))?;
    Ok(())
}

// 运行时本体只在 Android 目标上存在；配置解析与判定在宿主测试轮次也编译。
#[cfg(target_os = "android")]
mod runtime;
#[cfg(target_os = "android")]
pub(crate) use runtime::{last_error, set_tun, start, stop};

/// Dial immediately on the first tick, then at most once per interval.
#[cfg(any(target_os = "android", test))]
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
