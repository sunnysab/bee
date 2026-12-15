//! 静态和动态跨网链路共用有界的系统域名解析。解析结果只作拨号候选。
use super::Node;
use std::net::SocketAddr;

const GATEWAY_DNS_INTERVAL_MS: u64 = 30_000;

struct GatewayLookup {
    context: bee_core::PeerContextId,
    endpoint: (String, u16),
    next_lookup: u64,
    candidates_expire: Option<u64>,
    pending: Option<tokio::sync::oneshot::Receiver<Vec<SocketAddr>>>,
}

#[derive(Default)]
pub(super) struct GatewayResolver {
    lookups: Vec<GatewayLookup>,
    next_poll: u64,
}

impl GatewayResolver {
    pub(super) fn register(
        &mut self,
        node: &mut Node,
        context: bee_core::PeerContextId,
        endpoint: (String, u16),
    ) {
        node.peering
            .gateway_dns
            .insert(context, crate::peering::GatewayDns::Pending);
        self.lookups.push(GatewayLookup {
            context,
            endpoint,
            next_lookup: 0,
            candidates_expire: None,
            pending: None,
        });
    }

    pub(super) fn network_changed(&mut self, now: u64) {
        // 正在解析的旧网络结果也会因到达截止时间而被丢弃。
        for lookup in &mut self.lookups {
            lookup.next_lookup = now;
        }
    }

    pub(super) fn tick(&mut self, node: &mut Node, now: u64) {
        use std::net::ToSocketAddrs;
        use tokio::sync::oneshot::{self, error::TryRecvError};

        if self.lookups.is_empty() || now < self.next_poll {
            return;
        }
        self.next_poll = now.saturating_add(1000);
        let mut running = 0;
        for lookup in &mut self.lookups {
            if lookup.candidates_expire.is_some_and(|expiry| now >= expiry) {
                node.refresh_gateway_candidates(lookup.context, Vec::new(), now);
                lookup.candidates_expire = None;
            }
            let Some(rx) = &mut lookup.pending else {
                continue;
            };
            let addresses = match rx.try_recv() {
                Ok(addresses) if now < lookup.next_lookup => addresses,
                Ok(_) | Err(TryRecvError::Closed) => Vec::new(),
                Err(TryRecvError::Empty) => {
                    running += 1;
                    continue;
                }
            };
            lookup.pending = None;
            lookup.candidates_expire =
                (!addresses.is_empty()).then_some(now.saturating_add(2 * GATEWAY_DNS_INTERVAL_MS));
            node.refresh_gateway_candidates(lookup.context, addresses, now);
        }
        // 系统解析可能阻塞，未返回的查询始终占用名额，避免超时后不断创建线程。
        if running >= 2 {
            return;
        }
        let Some(lookup) = self
            .lookups
            .iter_mut()
            .filter(|entry| entry.pending.is_none() && entry.next_lookup <= now)
            .min_by_key(|entry| entry.next_lookup)
        else {
            return;
        };
        lookup.next_lookup = now.saturating_add(GATEWAY_DNS_INTERVAL_MS);
        let (host, port) = lookup.endpoint.clone();
        let (tx, rx) = oneshot::channel();
        lookup.pending = Some(rx);
        if let Err(error) = std::thread::Builder::new()
            .name("bee-gateway-dns".into())
            .spawn(move || {
                let addresses = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|results| results.take(64).collect())
                    .unwrap_or_default();
                let _ = tx.send(addresses);
            })
        {
            node.record_drop(error.into());
        }
    }
}
