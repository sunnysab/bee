//! 有界事件交付；读者停止读不能阻塞 Mesh executor。
//! 默认交付到 stdout；写入输出失败只丢弃该事件。
use super::event::{NodeEvent, StoppedDetails};
use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::{
    io::Write,
    sync::{
        LazyLock, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

/// 领域事件及可选日志级别；只在输出边界序列化。
pub struct PublishedEvent {
    event: NodeEvent,
    level: Option<&'static str>,
}

impl PublishedEvent {
    pub(super) fn new(event: NodeEvent, level: Option<&'static str>) -> Self {
        Self { event, level }
    }

    pub fn event(&self) -> &NodeEvent {
        &self.event
    }

    pub fn level(&self) -> Option<&'static str> {
        self.level
    }

    pub fn to_value(&self) -> Value {
        let mut value = self.event.to_value();
        if let Some(level) = self.level {
            value["level"] = Value::String(level.to_owned());
        }
        value
    }
}

impl NodeEvent {
    pub fn to_value(&self) -> Value {
        match self {
            NodeEvent::Ready {
                node,
                public,
                network,
                bind,
                node_ipv4,
                node_ipv6,
                mode,
                tun,
                path_mode,
                policy,
            } => json!({
                "event": "ready",
                "node": node,
                "public": public,
                "network": network,
                "bind": bind,
                "node_ipv4": node_ipv4,
                "node_ipv6": node_ipv6,
                "mode": mode,
                "tun": tun,
                "path_mode": path_mode,
                "policy": policy,
            }),
            NodeEvent::Started {
                node,
                public,
                network,
                bind,
                node_ipv4,
                node_ipv6,
                mode,
                tun,
                path_mode,
                policy,
            } => json!({
                "event": "started",
                "node": node,
                "public": public,
                "network": network,
                "bind": bind,
                "node_ipv4": node_ipv4,
                "node_ipv6": node_ipv6,
                "mode": mode,
                "tun": tun,
                "path_mode": path_mode,
                "policy": policy,
            }),
            NodeEvent::WindowsReady {
                node,
                public,
                network,
                bind,
                mode,
                tun,
            } => json!({
                "event": "ready",
                "node": node,
                "public": public,
                "network": network,
                "bind": bind,
                "mode": mode,
                "tun": tun,
            }),
            NodeEvent::Stopped => json!({"event": "stopped"}),
            NodeEvent::StoppedDetailed(details) => {
                #[cfg(target_os = "linux")]
                {
                    let StoppedDetails {
                        scheduler,
                        path_metrics_total,
                        path_metrics_report_limit,
                        path_metrics,
                        bridge,
                        egress,
                        multicast,
                        mesh,
                    } = details.as_ref();
                    json!({
                        "event": "stopped",
                        "scheduler": scheduler,
                        "path_metrics_total": path_metrics_total,
                        "path_metrics_report_limit": path_metrics_report_limit,
                        "path_metrics": path_metrics,
                        "bridge": bridge,
                        "egress": egress,
                        "multicast": multicast,
                        "mesh": mesh,
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let StoppedDetails {
                        scheduler,
                        path_metrics_total,
                        path_metrics_report_limit,
                        path_metrics,
                        egress,
                        multicast,
                        mesh,
                    } = details.as_ref();
                    json!({
                        "event": "stopped",
                        "scheduler": scheduler,
                        "path_metrics_total": path_metrics_total,
                        "path_metrics_report_limit": path_metrics_report_limit,
                        "path_metrics": path_metrics,
                        "egress": egress,
                        "multicast": multicast,
                        "mesh": mesh,
                    })
                }
            }
            NodeEvent::MemberStartup { stage, unix_us } => {
                json!({"event": "member_startup", "stage": stage, "unix_us": unix_us})
            }
            NodeEvent::HandshakeExpired => json!({"event": "handshake_expired"}),
            NodeEvent::GuestReady {
                guest,
                public,
                network,
                tun,
                ordinary_member_node_created,
                business_pid,
                business_inode,
                caps,
                pending_credentials,
            } => json!({
                "event": "guest_ready",
                "guest": guest,
                "public": public,
                "network": network,
                "tun": tun,
                "ordinary_member_node_created": ordinary_member_node_created,
                "business_pid": business_pid,
                "business_inode": business_inode,
                "caps": caps,
                "pending_credentials": pending_credentials,
            }),
            NodeEvent::GuestStopped {
                ordinary_member_node_created,
            } => json!({
                "event": "guest_stopped",
                "ordinary_member_node_created": ordinary_member_node_created,
            }),
            NodeEvent::GuestStatus {
                pending_credentials,
                caps,
            } => json!({
                "event": "guest_status",
                "ordinary_member_node_created": false,
                "pending_credentials": pending_credentials,
                "caps": caps,
            }),
            NodeEvent::GuestCapStopped { index } => {
                json!({"event": "guest_cap_stopped", "index": index})
            }
            NodeEvent::GuestResolved {
                name,
                available,
                target,
                public,
                address,
                candidate,
                expires,
            } => json!({
                "event": "guest_resolved",
                "name": name,
                "available": available,
                "target": target,
                "public": public,
                "address": address,
                "candidate": candidate,
                "expires": expires,
            }),
            NodeEvent::Stopping => json!({"event": "stopping"}),
            NodeEvent::GuestCapError { reason } => {
                json!({"event": "guest_cap_error", "reason": reason})
            }
            NodeEvent::GuestCapClosed { index, reason } => {
                json!({"event": "guest_cap_closed", "index": index, "reason": reason})
            }
            NodeEvent::GuestCredentialRejected { index, reason } => json!({
                "event": "guest_credential_rejected",
                "index": index,
                "reason": reason,
            }),
            NodeEvent::GuestPacketRejected { index, reason } => json!({
                "event": "guest_packet_rejected",
                "index": index,
                "reason": reason,
            }),
            NodeEvent::GuestCleanupFailed { reason } => {
                json!({"event": "guest_cleanup_failed", "reason": reason})
            }
            NodeEvent::GuestHostDisabled { reason } => {
                json!({"event": "guest_host_disabled", "reason": reason})
            }
            NodeEvent::CommandError { reason } => {
                json!({"event": "command_error", "reason": reason})
            }
            NodeEvent::TcpListening { local } => {
                json!({"event": "tcp_listening", "local": local})
            }
            NodeEvent::TcpAttached {
                peer,
                local,
                remote,
                udp_slot,
                logical,
            } => json!({
                "event": "tcp_attached",
                "peer": peer,
                "local": local,
                "remote": remote,
                "udp_slot": udp_slot,
                "logical": logical,
            }),
            NodeEvent::TcpAttachFailed { peer, reason } => {
                json!({"event": "tcp_attach_failed", "peer": peer, "reason": reason})
            }
            NodeEvent::UdpProbe { peer, result } => {
                json!({"event": "udp_probe", "peer": peer, "result": result})
            }
            NodeEvent::MappingRebindCancelled { error } => {
                json!({"event": "mapping_rebind_cancelled", "error": error})
            }
            NodeEvent::MappingRebindFailed { error, retry } => json!({
                "event": "mapping_rebind_failed",
                "error": error,
                "retry": retry,
            }),
            NodeEvent::DiscoveryRecoveryDial {
                source,
                result,
                peer,
                remote,
                elapsed_ms,
            } => json!({
                "event": "discovery_recovery_dial",
                "source": source,
                "result": result,
                "peer": peer,
                "remote": remote,
                "elapsed_ms": elapsed_ms,
            }),
            NodeEvent::DiscoveryNeighborRecovered {
                peer,
                remote,
                elapsed_ms,
            } => json!({
                "event": "discovery_neighbor_recovered",
                "peer": peer,
                "remote": remote,
                "elapsed_ms": elapsed_ms,
            }),
            NodeEvent::DiscoveryNeighborLost { peer, previous_udp } => json!({
                "event": "discovery_neighbor_lost",
                "peer": peer,
                "previous_udp": previous_udp,
            }),
            NodeEvent::DnsZoneRejected { reason } => {
                json!({"event": "dns_zone_rejected", "reason": reason})
            }
            NodeEvent::RouteWatchUnavailable { error } => {
                json!({"event": "route_watch_unavailable", "error": error})
            }
            NodeEvent::PathEstablished {
                peer,
                path_id,
                kind,
                local,
                remote,
            } => json!({
                "event": "path_established",
                "peer": peer,
                "path_id": path_id,
                "kind": kind,
                "local": local,
                "remote": remote,
            }),
            NodeEvent::PathLost { peer, path_id, reason } => json!({
                "event": "path_lost",
                "peer": peer,
                "path_id": path_id,
                "reason": reason,
            }),
            NodeEvent::SessionReady { peer } => json!({"event": "session_ready", "peer": peer}),
            NodeEvent::SessionDropped { peer, reason } => {
                json!({"event": "session_dropped", "peer": peer, "reason": reason})
            }
            NodeEvent::PeeringHandshakeStarted {
                context,
                remote_network,
                remote_gateway,
                endpoint,
            } => json!({
                "event": "peering_handshake_started",
                "context": context,
                "remote_network": remote_network,
                "remote_gateway": remote_gateway,
                "endpoint": endpoint,
            }),
            NodeEvent::PeeringHandshakeEstablished {
                context,
                remote_gateway,
                role,
            } => json!({
                "event": "peering_handshake_established",
                "context": context,
                "remote_gateway": remote_gateway,
                "role": role,
            }),
            NodeEvent::PeeringHandshakeFailed { context, reason } => json!({
                "event": "peering_handshake_failed",
                "context": context,
                "reason": reason,
            }),
            NodeEvent::PeeringKeepaliveMissed { context, missed_count } => json!({
                "event": "peering_keepalive_missed",
                "context": context,
                "missed_count": missed_count,
            }),
            NodeEvent::PeeringSessionRevoked {
                context,
                reason,
                idle_secs,
            } => {
                let mut value = json!({
                    "event": "peering_session_revoked",
                    "context": context,
                    "reason": reason,
                });
                if let Some(idle_secs) = idle_secs {
                    value["idle_secs"] = json!(idle_secs);
                }
                value
            }
            NodeEvent::PolicyUpdated {
                peer,
                dht_allow,
                mapping_allow,
                outcome,
                reason,
            } => json!({
                "event": "policy_updated",
                "peer": peer,
                "dht_allow": dht_allow,
                "mapping_allow": mapping_allow,
                "outcome": outcome,
                "reason": reason,
            }),
            NodeEvent::FirewallRuleChanged {
                context,
                rule_id,
                effect,
                outcome,
                reason,
            } => json!({
                "event": "firewall_rule_changed",
                "context": context,
                "rule_id": rule_id,
                "effect": effect,
                "outcome": outcome,
                "reason": reason,
            }),
            NodeEvent::TicketRejected { peer, reason } => {
                json!({"event": "ticket_rejected", "peer": peer, "reason": reason})
            }
            NodeEvent::TicketAdmitted { peer, revision } => json!({
                "event": "ticket_admitted",
                "peer": peer,
                "revision": revision,
            }),
            NodeEvent::MemberExpired { peer } => {
                json!({"event": "member_expired", "peer": peer})
            }
            NodeEvent::ConfigRejected { field, reason } => json!({
                "event": "config_rejected",
                "field": field,
                "reason": reason,
            }),
            NodeEvent::ConfigReloaded { changed_fields } => json!({
                "event": "config_reloaded",
                "changed_fields": changed_fields,
            }),
            NodeEvent::TargetRegistered { peer } => {
                json!({"event": "target_registered", "peer": peer})
            }
            NodeEvent::TargetError { peer, detail } => {
                json!({"event": "target_error", "peer": peer, "detail": detail})
            }
            NodeEvent::ControllerError { detail } => {
                json!({"event": "controller_error", "detail": detail})
            }
            NodeEvent::ServiceStarting { instance, service } => json!({
                "event": "service_starting",
                "instance": instance,
                "service": service,
            }),
            NodeEvent::ServiceError { instance, error } => json!({
                "event": "service_error",
                "instance": instance,
                "error": error,
            }),
            NodeEvent::ServiceStopped { instance } => {
                json!({"event": "service_stopped", "instance": instance})
            }
        }
    }
}

/// 事件输出格式由调用方选择。工作线程与主循环共享同一输出格式。
type EventWriter = fn(&PublishedEvent) -> std::io::Result<()>;
static WRITER: OnceLock<EventWriter> = OnceLock::new();

/// 在进程开始交付事件前调用一次。未指定时直接交付原始 JSON 行。
pub fn set_event_writer(writer: fn(&PublishedEvent) -> std::io::Result<()>) -> Result<()> {
    WRITER
        .set(writer)
        .map_err(|_| Error::Invalid("EVENT_WRITER_ALREADY_SET"))
}

pub(super) fn write_event(event: &PublishedEvent) -> std::io::Result<()> {
    if let Some(writer) = WRITER.get() {
        return writer(event);
    }
    let value = event.to_value();
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")?;
    out.flush()
}

enum Event {
    Published(Box<PublishedEvent>),
    Flush(oneshot::Sender<std::io::Result<()>>),
}

fn sender() -> &'static mpsc::Sender<Event> {
    static SENDER: LazyLock<mpsc::Sender<Event>> = LazyLock::new(|| {
        let (sender, mut receiver) = mpsc::channel(64);
        std::thread::Builder::new()
            .name("mesh-output".into())
            .spawn(move || {
                while let Some(event) = receiver.blocking_recv() {
                    match event {
                        Event::Published(event) => {
                            if write_event(&event).is_err() {
                                break;
                            }
                        }
                        Event::Flush(done) => {
                            let _ = done.send(std::io::stdout().lock().flush());
                        }
                    }
                }
            })
            .expect("failed to start Mesh output writer");
        sender
    });
    &SENDER
}

static LOG_LEVEL: AtomicU8 = AtomicU8::new(1);

pub(crate) fn log_level(value: &str) -> Option<u8> {
    match value {
        "debug" => Some(0),
        "info" => Some(1),
        "warn" => Some(2),
        "error" => Some(3),
        _ => None,
    }
}

pub(super) fn set_log_level(level: u8) {
    LOG_LEVEL.store(level, Ordering::Relaxed);
}

fn enabled(level: &str, threshold: u8) -> bool {
    log_level(level).is_some_and(|level| level >= threshold)
}

pub(crate) fn emit_level(level: &'static str, make_event: impl FnOnce() -> NodeEvent) {
    if enabled(level, LOG_LEVEL.load(Ordering::Relaxed)) {
        let _ = send(PublishedEvent::new(make_event(), Some(level)));
    }
}

pub(super) fn emit(event: NodeEvent) -> Result<()> {
    send(PublishedEvent::new(event, None))
}

/// 仅作为观测：读者关闭或通道满时只丢掉这一行，不改变业务与清理结果。
/// 交付仍是有界的，这里不重试。
pub(super) fn emit_best_effort(event: NodeEvent) {
    let _ = send(PublishedEvent::new(event, None));
}

fn send(event: PublishedEvent) -> Result<()> {
    sender()
        .try_send(Event::Published(Box::new(event)))
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => {
                Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputBackpressure)
            }
            mpsc::error::TrySendError::Closed(_) => Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed),
        })
}

pub(super) async fn flush() -> Result<()> {
    let (done, completed) = oneshot::channel();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        sender()
            .send(Event::Flush(done))
            .await
            .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed))?;
        completed
            .await
            .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputClosed))??;
        Ok(())
    })
    .await
    .map_err(|_| Error::ServiceRuntime(bee_core::ServiceRuntimeError::OutputFlushTimeout))?
}

#[cfg(test)]
mod tests {
    use super::{enabled, log_level};

    #[test]
    fn log_level_thresholds() {
        assert_eq!(log_level("invalid"), None);
        assert!(!enabled("debug", 1));
        assert!(enabled("info", 1));
        assert!(enabled("warn", 1));
        assert!(enabled("error", 1));
        assert!(enabled("debug", 0));
        assert!(!enabled("info", 2));
        assert!(!enabled("warn", 3));
        assert!(enabled("error", 3));
    }
}
