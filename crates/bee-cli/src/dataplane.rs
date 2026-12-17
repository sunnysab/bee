//! 从平台状态解析数据面角色与后端。
use bee::{
    KernelDataplaneMode, KernelDataplaneStatus, KernelPolicyStatus, KernelPreference,
    PlatformStatus,
};

pub(crate) enum Backend<'a> {
    Userspace,
    Fallback(&'a str),
    Pending,
    Unavailable(&'a str),
    Endpoint(u64),
    Relay,
}

pub(crate) struct Dataplane<'a> {
    pub role: &'static str,
    pub requested: Option<&'a str>,
    pub backend: Backend<'a>,
}

// enabled 只表示选择结果。确认内核转发还要核对节点授权与同次查询的模块状态。
pub(crate) fn dataplane(platform: &PlatformStatus) -> Option<Dataplane<'_>> {
    let endpoint = platform.kernel_endpoint.as_ref()?;
    let relay = platform.kernel_relay.as_ref()?;
    let selected = |policy: &KernelPolicyStatus| {
        policy.enabled || policy.requested.is_some() || policy.fallback_reason.is_some()
    };
    let (role, policy) = match (selected(endpoint), selected(relay)) {
        (true, true) => return None,
        (true, false) => ("endpoint", endpoint),
        (false, true) => ("relay", relay),
        (false, false) => ("member", endpoint),
    };
    let kernel = platform.kernel_dataplane.as_ref();
    let backend = if !policy.enabled {
        match policy.fallback_reason.as_deref() {
            Some(code) => Backend::Fallback(code),
            None if policy.requested.is_none()
                || policy.requested == Some(KernelPreference::Userspace) =>
            {
                Backend::Userspace
            }
            None => return None,
        }
    } else if let Some(error) = kernel.and_then(|status| match status {
        KernelDataplaneStatus::Available { .. } => None,
        KernelDataplaneStatus::Unavailable { error } => Some(error.as_str()),
    }) {
        Backend::Unavailable(error)
    } else {
        let (active, mode, endpoints) = match kernel {
            Some(KernelDataplaneStatus::Available {
                mode,
                active,
                active_endpoints,
                ..
            }) => (*active, Some(*mode), Some(*active_endpoints)),
            _ => (false, None, None),
        };
        let expected = match role {
            "endpoint" => Some(KernelDataplaneMode::Endpoint),
            "relay" => Some(KernelDataplaneMode::Relay),
            _ => None,
        };
        if !policy.active || expected.is_none() || mode != expected || !active {
            Backend::Pending
        } else if role == "relay" {
            Backend::Relay
        } else {
            match endpoints {
                Some(n) if n > 0 => Backend::Endpoint(n),
                _ => Backend::Pending,
            }
        }
    };
    Some(Dataplane {
        role,
        requested: policy.requested.map(KernelPreference::as_str),
        backend,
    })
}
