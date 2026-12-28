//! 同网与关系发现共用的族运行操作。调用方持有密钥、许可和每个作用域的调度预算。
use super::{
    dht::{DhtBackend, MAX_BOOTSTRAP, unicast},
    discovery::DhtOptions,
};
use bee_core::{DhtError, Error, Result, RpcFailure};
use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Source {
    Disabled,
    Missing,
    Ambiguous,
    Bound {
        socket: usize,
        local: SocketAddr,
        generation: u64,
    },
}

impl Source {
    pub(crate) fn ip(self) -> Option<IpAddr> {
        match self {
            Self::Bound { local, .. } => Some(local.ip()),
            _ => None,
        }
    }
}

/// 显式出口只检查指定槽；自动选择允许多个监听共用同一个源 IP。
pub(crate) fn select_source(listeners: &[(usize, SocketAddr, u64)], declared: Option<usize>, ipv6: bool) -> Source {
    let mut found = Source::Missing;
    for &(socket, local, generation) in listeners {
        if declared.is_some_and(|id| id != socket) || local.is_ipv6() != ipv6 || !unicast(local) {
            continue;
        }
        if found.ip().is_some_and(|ip| ip != local.ip()) {
            return Source::Ambiguous;
        }
        if found == Source::Missing {
            found = Source::Bound {
                socket,
                local,
                generation,
            };
        }
    }
    found
}

fn validate_router(address: SocketAddr) -> Result<()> {
    if address.port() == 0 {
        return Err(Error::Invalid("DISCOVERY_BOOTSTRAP_PORT"));
    }
    if !unicast(address) {
        return Err(Error::Rpc(RpcFailure::DhtBootstrapNotPermitted));
    }
    Ok(())
}

pub(crate) fn append_resolved(all: &mut Vec<SocketAddr>, address: SocketAddr) -> Result<()> {
    validate_router(address)?;
    if !all.contains(&address) {
        if all.len() >= MAX_BOOTSTRAP {
            return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
        }
        all.push(address);
    }
    Ok(())
}

/// 声明限制按配置项计。DNS 多地址按族公平分配后端名额，绝不退回默认公共节点。
pub(crate) fn resolve_bootstrap(literals: &[SocketAddr], names: &[String]) -> Result<Vec<SocketAddr>> {
    if literals.len().saturating_add(names.len()) > MAX_BOOTSTRAP {
        return Err(Error::Invalid("DHT_BOOTSTRAP_LIMIT"));
    }
    let mut selected = [Vec::new(), Vec::new()];
    for &address in literals {
        append_resolved(&mut selected[usize::from(address.is_ipv6())], address)?;
    }
    let mut answers = Vec::with_capacity(names.len());
    for name in names {
        let mut by_family = [Vec::new(), Vec::new()];
        #[cfg(test)]
        if let Some(result) = super::discovery::fixture_resolution(name) {
            let address = result?;
            append_resolved(&mut by_family[usize::from(address.is_ipv6())], address)?;
            answers.push(by_family);
            continue;
        }
        let Ok(addresses) = name.to_socket_addrs() else {
            continue;
        };
        for address in addresses {
            let family = &mut by_family[usize::from(address.is_ipv6())];
            if family.len() < MAX_BOOTSTRAP {
                append_resolved(family, address)?;
            } else {
                validate_router(address)?;
            }
        }
        answers.push(by_family);
    }
    for (index, routers) in selected.iter_mut().enumerate() {
        for round in 0..MAX_BOOTSTRAP {
            for answer in &answers {
                if routers.len() == MAX_BOOTSTRAP {
                    break;
                }
                if let Some(&address) = answer[index].get(round) {
                    append_resolved(routers, address)?;
                }
            }
        }
    }
    let all: Vec<_> = selected.into_iter().flatten().collect();
    if all.is_empty() && !names.is_empty() {
        return Err(Error::Dht(DhtError::BootstrapUnresolved));
    }
    Ok(all)
}

pub(crate) fn family_bootstrap(all: &[SocketAddr], local: IpAddr) -> Result<Vec<SocketAddr>> {
    let routers: Vec<_> = all
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv6() == local.is_ipv6())
        .collect();
    if !all.is_empty() && routers.is_empty() {
        return Err(Error::Dht(DhtError::BootstrapUnresolved));
    }
    Ok(routers)
}

pub(crate) type Guard = Arc<dyn Fn() -> bool + Send + Sync>;

/// 仅普通出口使用。受控出口必须经 HostPermit 和原生 I/O 打开。
pub(crate) fn open_direct(
    local: IpAddr,
    routers: &[SocketAddr],
    options: DhtOptions,
    peers: Option<mainline::SharedPeers>,
    guard: Guard,
    #[cfg(test)] pause: Option<super::dht::OpenPause>,
) -> Result<Arc<DhtBackend>> {
    if !guard() {
        return Err(Error::Dht(DhtError::Cancelled));
    }
    DhtBackend::open_configured_guarded(
        local,
        routers,
        options,
        peers,
        Some(guard),
        #[cfg(test)]
        pause,
    )
    .map(Arc::new)
}

pub(crate) fn lookup(
    backend: impl AsRef<DhtBackend>,
    key: [u8; 20],
    current: impl Fn() -> bool,
) -> Result<Vec<SocketAddr>> {
    if !current() {
        return Err(Error::Dht(DhtError::Cancelled));
    }
    let result = backend.as_ref().lookup(key);
    if !current() {
        return Err(Error::Dht(DhtError::Cancelled));
    }
    result
}

pub(crate) fn next_lookup_deadline(early: bool, scheduled: Instant, now: Instant, period: Duration) -> Instant {
    if early && scheduled > now {
        scheduled
    } else {
        now + period
    }
}

pub(crate) fn request_stop(backend: &DhtBackend) -> bool {
    matches!(backend.request_stop(), Ok(()) | Err(Error::Dht(DhtError::Closed)))
}

pub(crate) const CLOSE_RETRY_MS: u64 = 250;

pub(crate) fn close_backend(backend: &DhtBackend) -> bool {
    request_stop(backend);
    if backend.close().is_ok() {
        return true;
    }
    std::thread::sleep(Duration::from_millis(CLOSE_RETRY_MS));
    backend.close().is_ok()
}
