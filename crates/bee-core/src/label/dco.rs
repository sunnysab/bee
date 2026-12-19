use super::{Action, IngressMode, Labels, State};
use crate::session::dco::{WINDOW_RECORD_BYTES, append_outer, hop_record_len, valid_outer};
use crate::{
    Error, PathId, Result,
    hop::{HopKey, IngressAuth},
    session::dco::KernelKey,
};
use std::{net::SocketAddr, sync::Arc};
use zeroize::Zeroizing;

pub struct RelayRoute<'a> {
    pub label: u16,
    pub source: SocketAddr,
    pub target: SocketAddr,
    pub budget: u16,
    pub send: &'a HopKey,
}

pub struct RelayIngress {
    pub label: u16,
    pub path: PathId,
    pub generation: u32,
    pub key: Arc<HopKey>,
}

impl Labels {
    pub fn transfer_relay(&mut self, routes: &[RelayRoute<'_>], now: u64) -> Result<KernelKey> {
        self.relay_key(routes, now, false, None)
    }

    pub fn update_relay(&mut self, routes: &[RelayRoute<'_>], now: u64) -> Result<KernelKey> {
        self.relay_key(routes, now, true, None)
    }

    pub fn handoff_relay(
        &mut self,
        routes: &[RelayRoute<'_>],
        now: u64,
    ) -> Result<(KernelKey, Vec<u8>)> {
        let mut windows = Vec::with_capacity(routes.len() * WINDOW_RECORD_BYTES);
        let key = self.relay_key(routes, now, false, Some(&mut windows))?;
        Ok((key, windows))
    }

    /// 只在内核停止接收并交回完整窗口后恢复用户态认证。
    pub fn resume_relay(
        &mut self,
        routes: Vec<RelayIngress>,
        windows: &[u8],
        now: u64,
    ) -> Result<()> {
        if routes.is_empty() {
            return Err(crate::DecodeError::InvalidValue {
                field: "DCO relay routes",
                reason: "must not be empty",
            }
            .into());
        }
        if windows.len() != routes.len() * WINDOW_RECORD_BYTES {
            return Err(crate::DecodeError::length(
                "DCO replay windows",
                routes.len() * WINDOW_RECORD_BYTES,
                windows.len(),
            )
            .into());
        }
        let mut restored = Vec::with_capacity(routes.len());
        let mut prior = 0;
        for (route, record) in routes
            .into_iter()
            .zip(windows.as_chunks::<WINDOW_RECORD_BYTES>().0)
        {
            let binding = self.get(route.label)?;
            if route.label <= prior {
                return Err(crate::DecodeError::Unordered {
                    field: "DCO relay labels",
                }
                .into());
            }
            if record[..2] != route.label.to_be_bytes() {
                return Err(crate::DecodeError::InvalidValue {
                    field: "DCO replay window label",
                    reason: "does not match the route",
                }
                .into());
            }
            if binding.state != State::Active
                || !matches!(binding.action, Action::Forward { .. })
                || self.slots[usize::from(route.label)]
                    .as_ref()
                    .is_none_or(|slot| slot.auth.is_some())
            {
                return Err(Error::Label(crate::LabelError::BadState));
            }
            if binding.lease_until_ms() <= now {
                return Err(Error::Label(crate::LabelError::LeaseExpired));
            }
            if binding.path != route.path || binding.generation != route.generation {
                return Err(Error::Label(crate::LabelError::StaleOrExpired));
            }
            if binding.mode
                != (IngressMode::HopAuth {
                    epoch: route.key.epoch(),
                })
                || binding.scope != route.key.scope()
            {
                return Err(Error::Label(crate::LabelError::HopKeyMismatch));
            }
            prior = route.label;
            let mut auth = IngressAuth::new(
                route.label,
                route.path,
                route.generation,
                route.key,
                bee_dataplane::replay::HOP_WINDOW_BITS,
            )?;
            auth.import_window(&record[2..])?;
            restored.push((route.label, auth));
        }
        for (label, auth) in restored {
            self.slots[usize::from(label)]
                .as_mut()
                .expect("已验证标签")
                .auth = Some(auth);
        }
        Ok(())
    }

    fn relay_key(
        &mut self,
        routes: &[RelayRoute<'_>],
        now: u64,
        update: bool,
        mut windows: Option<&mut Vec<u8>>,
    ) -> Result<KernelKey> {
        let ipv6 = routes.first().is_some_and(|route| route.source.is_ipv6());
        let size = hop_record_len(ipv6);
        let mut record = Zeroizing::new(Vec::with_capacity(size * routes.len()));
        let mut prior = 0;
        let mut deadline = u64::MAX;
        for route in routes {
            let binding = self.get(route.label)?;
            let Action::Forward {
                label,
                mode: IngressMode::HopAuth { epoch },
                ..
            } = binding.action
            else {
                return Err(Error::Label(crate::LabelError::BadState));
            };
            if route.label <= prior {
                return Err(crate::DecodeError::Unordered {
                    field: "DCO relay labels",
                }
                .into());
            }
            if [route.source, route.target]
                .into_iter()
                .any(|addr| addr.is_ipv6() != ipv6 || !valid_outer(addr))
            {
                return Err(crate::DecodeError::InvalidValue {
                    field: "DCO relay endpoints",
                    reason: "invalid address or mixed address families",
                }
                .into());
            }
            if binding.state != State::Active {
                return Err(Error::Label(crate::LabelError::BadState));
            }
            if route.send.scope() != binding.scope || route.send.epoch() != epoch {
                return Err(Error::Label(crate::LabelError::HopKeyMismatch));
            }
            let receive = self.slots[usize::from(route.label)]
                .as_ref()
                .and_then(|slot| slot.auth.as_ref())
                .map(|auth| auth.relay_key(windows.as_deref_mut()))
                .transpose()?;
            if receive.is_none() && !update {
                return Err(Error::Label(crate::LabelError::HopAuthNotInstalled));
            }
            prior = route.label;
            deadline = deadline.min(binding.lease_until_ms());
            append_outer(&mut record, route.source);
            append_outer(&mut record, route.target);
            record.extend(route.source.port().to_be_bytes());
            record.extend(route.target.port().to_be_bytes());
            record.extend(route.label.to_be_bytes());
            record.extend(label.to_be_bytes());
            record.extend(route.budget.to_be_bytes());
            record.extend(binding.scope.bytes());
            record.extend(binding.path);
            record.extend(binding.generation.to_be_bytes());
            let IngressMode::HopAuth {
                epoch: receive_epoch,
            } = binding.mode
            else {
                return Err(Error::Label(crate::LabelError::HopAuthNotInstalled));
            };
            record.extend(receive_epoch);
            record.extend(route.send.epoch());
            if let Some(receive) = receive {
                if receive.epoch() != receive_epoch {
                    return Err(Error::Label(crate::LabelError::HopKeyMismatch));
                }
                receive.append_kernel_key(&mut record);
                route.send.append_kernel_key(&mut record);
            } else {
                // 更新命令只允许内核复用完全相同的活跃路径。
                record.extend([0; 64]);
            }
        }
        let lifetime = deadline.saturating_sub(now) / 1000;
        if routes.is_empty() {
            return Err(crate::DecodeError::InvalidValue {
                field: "DCO relay routes",
                reason: "must not be empty",
            }
            .into());
        }
        if lifetime == 0 {
            return Err(Error::Label(crate::LabelError::LeaseExpired));
        }
        let role = if update {
            "update"
        } else if windows.is_some() {
            "take"
        } else {
            "relay"
        };
        debug_assert_eq!(record.len(), size * routes.len());
        let key = KernelKey::install(role, ipv6, &record, lifetime)?;
        for route in routes {
            self.slots[usize::from(route.label)]
                .as_mut()
                .expect("已验证标签")
                .auth = None;
        }
        Ok(key)
    }
}
