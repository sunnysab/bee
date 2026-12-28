//! 节点原生授权事务与授权关闭后的统一清理。

use super::Node;
use crate::stun;
use bee_core::{Error, Result, RpcFailure, fragment::Reassembler};

// The transaction itself lives on Node; its retirement spans every owned subsystem.
impl Node {
    /// Runs one unit of work under the transport policy, so a closed policy cleans up exactly once.
    ///
    /// The depth counter is the re-entrancy floor: a nested call never clears metadata an outer
    /// call still owns, and a panic unwinds through the same decrement so the depth cannot leak.
    pub(crate) fn native_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.native_depth += 1;
        #[cfg(target_os = "windows")]
        let mut operation_started = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.check_management_available()?;
            // A policy that is already closed refuses the work itself, at the outermost entry.
            if self.native_depth == 1 {
                #[cfg(target_os = "windows")]
                let authority = self.native_io.check_alive();
                #[cfg(not(target_os = "windows"))]
                let authority = self.transport_policy().check_alive();
                if let Err(error) = authority {
                    if !cfg!(target_os = "windows") || !matches!(error, Error::Rpc(RpcFailure::WindowsTokenQuery)) {
                        self.clear_closed_native();
                    }
                    return Err(error);
                }
            }
            #[cfg(target_os = "windows")]
            if self.native_depth == 1 {
                self.check_native_sockets()?;
            }
            #[cfg(target_os = "windows")]
            {
                operation_started = true;
            }
            let result = operation(self);
            #[cfg(target_os = "windows")]
            let result = result.map_err(|error| {
                if crate::permit::interface::is_snapshot_unavailable(&error) {
                    Error::Invalid("NATIVE_RESULT_UNCERTAIN")
                } else {
                    error
                }
            });
            result
        }));
        self.native_depth -= 1;
        let permission = self.check_native();
        if self.native_depth == 0
            && permission.is_err()
            && (!cfg!(target_os = "windows") || !matches!(permission, Err(Error::Rpc(RpcFailure::WindowsTokenQuery))))
        {
            self.clear_closed_native();
        }
        match result {
            Ok(result) => {
                #[cfg(target_os = "windows")]
                if operation_started && permission.is_err() {
                    return Err(Error::Invalid("NATIVE_RESULT_UNCERTAIN"));
                }
                permission?;
                result
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    /// Re-reads the transport policy before every entry point that touches transport state.
    ///
    /// A policy that has closed tears this Node down instead of limping on: the sockets, the
    /// retransmission tables and the discovery/mapping jobs all belong to the authority that
    /// just ended, so keeping any of them would keep acting without it.
    pub(crate) fn check_native(&mut self) -> Result<()> {
        if let Err(error) = self.native_io.check_alive() {
            #[cfg(target_os = "windows")]
            if matches!(error, Error::Rpc(RpcFailure::WindowsTokenQuery)) {
                return Err(error);
            }
            #[cfg(all(target_os = "linux", feature = "connectivity-mapping"))]
            self.port_mapping_stop_native();
            self.native_io.close();
            self.transports.sockets.clear();
            self.transports.tcp.clear();
            #[cfg(target_os = "linux")]
            self.clear_guest_gateway();
            return Err(error);
        }
        Ok(())
    }

    /// Re-checks that every bound UDP socket still belongs to the observing namespace.
    ///
    /// Only sockets opened under a permit are re-checked: an ordinary OS socket has no
    /// declaration to compare with, and its namespace is the one it was bound in.
    pub(crate) fn check_native_sockets(&mut self) -> Result<()> {
        self.check_native()?;
        #[cfg(target_os = "windows")]
        self.native_io.upgrade_direct_interfaces(&mut self.transports)?;
        #[cfg(target_os = "windows")]
        if self.native_io.native.is_none() {
            for (socket, ready) in self
                .transports
                .sockets
                .iter()
                .zip(&mut self.transports.pmtu_socket_ready)
            {
                if !self.native_io.direct_interface_tracked(socket) {
                    *ready = None;
                }
            }
        }
        if let Err(error) = self.native_io.check_sockets(&self.transports) {
            self.check_native()?;
            return Err(error);
        }
        Ok(())
    }

    /// Drops every piece of transport metadata a closed policy can no longer own.
    ///
    /// Anti-replay tombstones stay: they are what stops a replayed frame from being accepted once
    /// the Node is rebuilt, so retiring them would turn a shutdown into a replay window.
    pub(crate) fn clear_closed_native(&mut self) {
        // The last observed Installer clock preserves quarantine and replay retention.
        let last = self.last_maintenance.unwrap_or(0);
        #[cfg(target_os = "linux")]
        let before = self.active_source_paths();
        self.path_runtime.paths.retire_all(last / 1000);
        #[cfg(target_os = "linux")]
        self.log_lost_paths(before, "native_closed");
        #[cfg(target_os = "linux")]
        for peer in self.session_engine.preferred.keys() {
            crate::service::output::emit_level("warn", || crate::service::NodeEvent::SessionDropped {
                peer: crate::management_rpc::hex(peer),
                reason: "native_closed",
            });
        }
        self.label_rates.clear();
        self.path_runtime.path_metrics.clear();
        self.reassembler = Reassembler::default();
        self.pending.clear();
        self.responses.clear();
        self.session_engine.handshakes.clear();
        self.session_engine.sessions.clear();
        self.session_engine.hop_keys.clear();
        self.session_engine.pmtu_bindings.clear();
        self.session_engine.local_pmtu_bindings.clear();
        self.session_engine.hop_preferred.clear();
        self.session_engine.preferred.clear();
        for peer in self.transports.neighbors.keys().copied() {
            self.transports.rebindings.invalidate_peer(self.trust.network, peer);
        }
        self.transports.neighbors.clear();
        self.transports.pmtu_egress.clear();
        self.transports.pmtud.clear();
        #[cfg(target_os = "linux")]
        self.transports.pmtu_sent.clear();
        self.path_runtime.routes.clear();
        self.inbox.clear();
        self.challenges.clear();
        self.transports.rebind_probes.clear();
        self.transports.rebind_tuples.clear();
        self.transports.rebind_selected.clear();
        self.transports.rebindings.expire(0);
        self.stun = stun::Collector::new();
        self.candidates.clear();
        self.path_runtime.source_paths.clear();
        self.path_runtime.policy.live_neighbors.clear();
        self.path_runtime.policy.allow_relay = false;
        // Enrollment 与管理面在 Linux 和 Windows 都存在；授权关闭后必须一并释放。
        // service plane 只在 Linux 上存在，Android 没有对应物。
        #[cfg(any(target_os = "linux", windows))]
        {
            self.enrollment = None;
            self.management_plane = None;
        }
        #[cfg(target_os = "linux")]
        {
            self.service_plane = None;
            self.clear_guest_gateway();
        }
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
        {
            // Dropping the handle only signals; the worker closes its own actor thread.
            self.discovery = None;
            self.discovery_cleanup = None;
        }
        #[cfg(all(any(target_os = "linux", windows), feature = "connectivity-dht"))]
        {
            self.peering.enforcement.relation_dht = None;
            self.peering.enforcement.relation_dht_keys.clear();
            self.peering.enforcement.relation_dht_status.clear();
            self.peering.enforcement.relation_dht_effective.clear();
            self.peering.enforcement.entry_confirmations.clear();
            self.peering.enforcement.relation_dht_availability.clear();
            self.peering.enforcement.relation_dht_clock = None;
            self.peering.enforcement.relation_dht_sent.clear();
            self.peering.enforcement.relation_dht_sent_at = 0;
        }
        self.access_gate.invalidate();
    }
}
