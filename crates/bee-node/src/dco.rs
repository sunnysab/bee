//! 成员数据面后端的配置偏好与能力选择；内核绑定由 `bee-platform::dco` 负责。

use bee_core::RpcFailure;
use bee_platform::dco::{Binding, Mode, RelayBackend};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Preference {
    Userspace,
    Kernel,
    Auto,
}

#[derive(Clone, Copy)]
pub(crate) struct Selection {
    pub mode: Mode,
    pub requested: Preference,
    pub fallback_reason: Option<&'static str>,
}

impl Preference {
    pub(crate) fn parse(value: &bee_local_config::toml_config::ConfigValue) -> Option<Self> {
        use bee_local_config::toml_config::ConfigValue;
        match value {
            ConfigValue::Bool(true) => Some(Self::Kernel),
            ConfigValue::Bool(false) => Some(Self::Userspace),
            ConfigValue::String(s) if s == "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub(crate) fn select(self, mode: Mode, ipv6: bool) -> bee_core::Result<Selection> {
        let mut selection = Selection {
            mode,
            requested: self,
            fallback_reason: None,
        };
        if self == Self::Userspace {
            return Ok(selection);
        }
        let check = match mode {
            Mode::Relay => Binding::check_relay(ipv6),
            Mode::Endpoint => Binding::check_endpoint(ipv6),
        };
        // 仅在授权和绑定前降级，异常响应不能当作缺少能力。
        if let Err(error) = check {
            let failure = match error.kind() {
                io::ErrorKind::NotFound => RpcFailure::DcoFamilyNotFound,
                io::ErrorKind::Unsupported => RpcFailure::DcoFeaturesUnsupported,
                io::ErrorKind::PermissionDenied => RpcFailure::DcoPermissionDenied,
                io::ErrorKind::TimedOut => RpcFailure::DcoCheckTimeout,
                _ => return Err(error.into()),
            };
            if self != Self::Auto {
                return Err(failure.into());
            }
            selection.fallback_reason = Some(failure.reason());
        }
        Ok(selection)
    }
}

impl Selection {
    pub(crate) fn for_member_policy(mut self, configured: bool) -> Self {
        if configured && self.mode == Mode::Endpoint && self.requested == Preference::Auto {
            self.fallback_reason = Some(RpcFailure::DcoIncompatibleConfig.reason());
        }
        self
    }
    pub(crate) fn kernel(self) -> bool {
        self.requested != Preference::Userspace && self.fallback_reason.is_none()
    }

    pub(crate) fn relay_backend(self) -> RelayBackend {
        if self.kernel() {
            RelayBackend::Kernel
        } else {
            RelayBackend::Userspace
        }
    }
}
