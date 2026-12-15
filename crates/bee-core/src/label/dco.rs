use super::{Action, IngressMode, Labels, State};
use crate::{Error, Result, hop::HopKey, session::dco::KernelKey};
use std::net::SocketAddrV4;
use zeroize::Zeroizing;

pub struct RelayRoute<'a> {
    pub label: u16,
    pub source: SocketAddrV4,
    pub target: SocketAddrV4,
    pub budget: u16,
    pub send: &'a HopKey,
}

impl Labels {
    pub fn transfer_relay(&mut self, routes: &[RelayRoute<'_>], now: u64) -> Result<KernelKey> {
        let mut record = Zeroizing::new(Vec::with_capacity(166 * routes.len()));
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
                return Err(Error::Invalid("DCO_NOT_RELAY"));
            };
            if route.label <= prior
                || binding.state != State::Active
                || route.send.scope() != binding.scope
                || route.send.epoch() != epoch
            {
                return Err(Error::Invalid("DCO_CONTEXT_MISMATCH"));
            }
            let receive = self.slots[usize::from(route.label)]
                .as_ref()
                .and_then(|slot| slot.auth.as_ref())
                .ok_or(Error::Invalid("HOP_AUTH_NOT_INSTALLED"))?
                .fresh_key()?;
            prior = route.label;
            deadline = deadline.min(binding.lease_until_ms());
            record.extend(route.source.ip().octets());
            record.extend(route.target.ip().octets());
            record.extend(route.source.port().to_be_bytes());
            record.extend(route.target.port().to_be_bytes());
            record.extend(route.label.to_be_bytes());
            record.extend(label.to_be_bytes());
            record.extend(route.budget.to_be_bytes());
            record.extend(binding.scope.bytes());
            record.extend(binding.path);
            record.extend(binding.generation.to_be_bytes());
            record.extend(receive.epoch());
            record.extend(route.send.epoch());
            receive.append_kernel_key(&mut record);
            route.send.append_kernel_key(&mut record);
        }
        let lifetime = deadline.saturating_sub(now) / 1000;
        if routes.is_empty() || lifetime == 0 {
            return Err(Error::Invalid("DCO_LEASE_EXPIRED"));
        }
        let key = KernelKey::install("relay", &record, lifetime)?;
        for route in routes {
            self.slots[usize::from(route.label)]
                .as_mut()
                .expect("已验证标签")
                .auth = None;
        }
        Ok(key)
    }
}
