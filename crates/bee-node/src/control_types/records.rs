use super::{Wire, wire};
use crate::management_rpc as m;
use base64::{Engine, engine::general_purpose::STANDARD};
use bee_control_protocol::proto as p;
use bee_core::{Error, Result, RpcFailure};
use bee_local_config::toml_config::ConfigValue;
use std::collections::BTreeMap;

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

macro_rules! enums {
    ($($name:ident { $($variant:ident = $n:literal),+ $(,)? })+) => {$ (
        impl Wire<i32> for m::$name {
            fn wire(self) -> Result<i32> { Ok(match self { $(Self::$variant => $n),+ }) }
        }
        impl Wire<m::$name> for i32 {
            fn wire(self) -> Result<m::$name> { match self { $($n => Ok(m::$name::$variant),)+ _ => Err(BAD) } }
        }
    )+};
}

enums! {
    BenchStartState { Started = 1 }
    BenchRunState { Running = 1, Completed = 2, Failed = 3 }
    BenchMeasurementStatus { Ok = 1, Failed = 2, Running = 3 }
    BenchRoute { Direct = 1, Relay = 2 }
    ConfigSourceFormat { Toml = 1 }
    ConfigEffectiveState { Active = 1, Degraded = 2, Applying = 3 }
    ConfigChangeClassification { Live = 1 }
    ConfigReloadState { Active = 1, Applying = 2, Degraded = 3, Blocked = 4 }
    StunStartState { Started = 1 }
    NodeStopState { Stopped = 1 }
    NodeDisconnectState { Requested = 1 }
    TicketAdmissionState { AdmittedLocal = 1 }
    TicketIssueState { Issued = 1, Revoked = 2 }
    RejoinInputFormat { Rjnb = 1 }
    RejoinPrepareState { Prepared = 1 }
    RejoinPublishState { Published = 1 }
    DhtModeName { Off = 1, Lookup = 2, Announce = 3 }
}

impl Wire<p::BenchStarted> for m::BenchStarted {
    fn wire(self) -> Result<p::BenchStarted> {
        Ok(p::BenchStarted {
            run_id: Some(wire(self.run_id)?),
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::BenchStarted> for p::BenchStarted {
    fn wire(self) -> Result<m::BenchStarted> {
        Ok(m::BenchStarted {
            run_id: wire(self.run_id.ok_or(BAD)?)?,
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::BenchSent> for m::BenchSent {
    fn wire(self) -> Result<p::BenchSent> {
        Ok(p::BenchSent {
            bytes: Some(self.bytes),
            chunks: Some(self.chunks),
            window_ms: self.window_ms,
        })
    }
}
impl Wire<m::BenchSent> for p::BenchSent {
    fn wire(self) -> Result<m::BenchSent> {
        Ok(m::BenchSent {
            bytes: self.bytes.ok_or(BAD)?,
            chunks: self.chunks.ok_or(BAD)?,
            window_ms: self.window_ms,
        })
    }
}

impl Wire<p::BenchRtt> for m::BenchRtt {
    fn wire(self) -> Result<p::BenchRtt> {
        Ok(p::BenchRtt {
            p50: Some(self.p50),
            p95: Some(self.p95),
            sent: Some(self.sent),
            received: Some(self.received.try_into().map_err(|_| BAD)?),
        })
    }
}
impl Wire<m::BenchRtt> for p::BenchRtt {
    fn wire(self) -> Result<m::BenchRtt> {
        Ok(m::BenchRtt {
            p50: self.p50.ok_or(BAD)?,
            p95: self.p95.ok_or(BAD)?,
            sent: self.sent.ok_or(BAD)?,
            received: self.received.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::BenchReceive> for m::BenchReceive {
    fn wire(self) -> Result<p::BenchReceive> {
        Ok(p::BenchReceive {
            bytes: Some(self.bytes),
            packets: Some(self.packets.try_into().map_err(|_| BAD)?),
            elapsed_ms: Some(self.elapsed_ms.try_into().map_err(|_| BAD)?),
            mbps: Some(self.mbps),
        })
    }
}
impl Wire<m::BenchReceive> for p::BenchReceive {
    fn wire(self) -> Result<m::BenchReceive> {
        Ok(m::BenchReceive {
            bytes: self.bytes.ok_or(BAD)?,
            packets: self.packets.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            elapsed_ms: self.elapsed_ms.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            mbps: self.mbps.ok_or(BAD)?,
        })
    }
}

impl Wire<p::BenchReply> for m::BenchReply {
    fn wire(self) -> Result<p::BenchReply> {
        Ok(p::BenchReply {
            transport: Some(wire(self.transport)?),
            next_hop: Some(wire(self.next_hop)?),
            varied: Some(self.varied),
        })
    }
}
impl Wire<m::BenchReply> for p::BenchReply {
    fn wire(self) -> Result<m::BenchReply> {
        Ok(m::BenchReply {
            transport: wire(self.transport.ok_or(BAD)?)?,
            next_hop: wire(self.next_hop.ok_or(BAD)?)?,
            varied: self.varied.ok_or(BAD)?,
        })
    }
}

impl Wire<p::BenchMeasurement> for m::BenchMeasurement {
    fn wire(self) -> Result<p::BenchMeasurement> {
        Ok(p::BenchMeasurement {
            path: Some(wire(self.path)?),
            transport: Some(wire(self.transport)?),
            next_hop: Some(wire(self.next_hop)?),
            route: Some(wire(self.route)?),
            status: Some(wire(self.status)?),
            error: self.error,
            completed: self.completed,
            sent: Some(wire(self.sent)?),
            rtt_ms: wire(self.rtt_ms)?,
            lost_chunks: self.lost_chunks,
            receive: wire(self.receive)?,
            offered_mbps: self.offered_mbps,
            reply: wire(self.reply)?,
        })
    }
}
impl Wire<m::BenchMeasurement> for p::BenchMeasurement {
    fn wire(self) -> Result<m::BenchMeasurement> {
        Ok(m::BenchMeasurement {
            path: wire(self.path.ok_or(BAD)?)?,
            transport: wire(self.transport.ok_or(BAD)?)?,
            next_hop: wire(self.next_hop.ok_or(BAD)?)?,
            route: wire(self.route.ok_or(BAD)?)?,
            status: wire(self.status.ok_or(BAD)?)?,
            error: self.error,
            completed: self.completed,
            sent: wire(self.sent.ok_or(BAD)?)?,
            rtt_ms: wire(self.rtt_ms)?,
            lost_chunks: self.lost_chunks,
            receive: wire(self.receive)?,
            offered_mbps: self.offered_mbps,
            reply: wire(self.reply)?,
        })
    }
}

impl Wire<p::BenchStatus> for m::BenchStatus {
    fn wire(self) -> Result<p::BenchStatus> {
        Ok(p::BenchStatus {
            run_id: Some(wire(self.run_id)?),
            state: Some(wire(self.state)?),
            measurements: wire(self.measurements)?,
        })
    }
}
impl Wire<m::BenchStatus> for p::BenchStatus {
    fn wire(self) -> Result<m::BenchStatus> {
        Ok(m::BenchStatus {
            run_id: wire(self.run_id.ok_or(BAD)?)?,
            state: wire(self.state.ok_or(BAD)?)?,
            measurements: wire(self.measurements)?,
        })
    }
}

impl Wire<p::ConfigChange> for m::ConfigChange {
    fn wire(self) -> Result<p::ConfigChange> {
        Ok(p::ConfigChange {
            field: Some(self.field),
            classification: Some(wire(self.classification)?),
        })
    }
}
impl Wire<m::ConfigChange> for p::ConfigChange {
    fn wire(self) -> Result<m::ConfigChange> {
        Ok(m::ConfigChange {
            field: self.field.ok_or(BAD)?,
            classification: wire(self.classification.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::ConfigEffective> for m::ConfigEffective {
    fn wire(self) -> Result<p::ConfigEffective> {
        Ok(p::ConfigEffective {
            durable: Some(self.durable),
            source_changed: Some(self.source_changed),
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::ConfigEffective> for p::ConfigEffective {
    fn wire(self) -> Result<m::ConfigEffective> {
        Ok(m::ConfigEffective {
            durable: self.durable.ok_or(BAD)?,
            source_changed: self.source_changed.ok_or(BAD)?,
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::ConfigSnapshot> for m::ConfigSnapshot {
    fn wire(self) -> Result<p::ConfigSnapshot> {
        Ok(p::ConfigSnapshot {
            generation: Some(self.generation),
            source_format: Some(wire(self.source_format)?),
            config: Some(wire(self.config)?),
            effective: Some(wire(self.effective)?),
            head: wire(self.head)?,
        })
    }
}
impl Wire<m::ConfigSnapshot> for p::ConfigSnapshot {
    fn wire(self) -> Result<m::ConfigSnapshot> {
        Ok(m::ConfigSnapshot {
            generation: self.generation.ok_or(BAD)?,
            source_format: wire(self.source_format.ok_or(BAD)?)?,
            config: wire(self.config.ok_or(BAD)?)?,
            effective: wire(self.effective.ok_or(BAD)?)?,
            head: wire(self.head)?,
        })
    }
}

impl Wire<p::ConfigValidation> for m::ConfigValidation {
    fn wire(self) -> Result<p::ConfigValidation> {
        Ok(p::ConfigValidation {
            valid: Some(self.valid),
            changes: wire(self.changes)?,
            warnings: self.warnings,
        })
    }
}
impl Wire<m::ConfigValidation> for p::ConfigValidation {
    fn wire(self) -> Result<m::ConfigValidation> {
        Ok(m::ConfigValidation {
            valid: self.valid.ok_or(BAD)?,
            changes: wire(self.changes)?,
            warnings: self.warnings,
        })
    }
}

impl Wire<p::ConfigReloadStatus> for m::ConfigReloadStatus {
    fn wire(self) -> Result<p::ConfigReloadStatus> {
        Ok(p::ConfigReloadStatus {
            reload_id: Some(self.reload_id),
            generation: Some(self.generation),
            changes: wire(self.changes)?,
            durable: Some(self.durable),
            state: Some(wire(self.state)?),
            error: self.error,
            effective: Some(wire(self.effective)?),
        })
    }
}
impl Wire<m::ConfigReloadStatus> for p::ConfigReloadStatus {
    fn wire(self) -> Result<m::ConfigReloadStatus> {
        Ok(m::ConfigReloadStatus {
            reload_id: self.reload_id.ok_or(BAD)?,
            generation: self.generation.ok_or(BAD)?,
            changes: wire(self.changes)?,
            durable: self.durable.ok_or(BAD)?,
            state: wire(self.state.ok_or(BAD)?)?,
            error: self.error,
            effective: wire(self.effective.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::NodeStopped> for m::NodeStopped {
    fn wire(self) -> Result<p::NodeStopped> {
        Ok(p::NodeStopped {
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::NodeStopped> for p::NodeStopped {
    fn wire(self) -> Result<m::NodeStopped> {
        Ok(m::NodeStopped {
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::NodeDisconnectResponse> for m::NodeDisconnectResponse {
    fn wire(self) -> Result<p::NodeDisconnectResponse> {
        Ok(p::NodeDisconnectResponse {
            peer: Some(wire(self.peer)?),
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::NodeDisconnectResponse> for p::NodeDisconnectResponse {
    fn wire(self) -> Result<m::NodeDisconnectResponse> {
        Ok(m::NodeDisconnectResponse {
            peer: wire(self.peer.ok_or(BAD)?)?,
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::NetworkExportChunk> for m::NetworkExportChunk {
    fn wire(self) -> Result<p::NetworkExportChunk> {
        Ok(p::NetworkExportChunk { toml: Some(self.toml) })
    }
}
impl Wire<m::NetworkExportChunk> for p::NetworkExportChunk {
    fn wire(self) -> Result<m::NetworkExportChunk> {
        Ok(m::NetworkExportChunk {
            toml: self.toml.ok_or(BAD)?,
        })
    }
}

impl Wire<p::StunStarted> for m::StunStarted {
    fn wire(self) -> Result<p::StunStarted> {
        Ok(p::StunStarted {
            state: Some(wire(self.state)?),
            socket: Some(self.socket.try_into().map_err(|_| BAD)?),
            server: Some(wire(self.server)?),
        })
    }
}
impl Wire<m::StunStarted> for p::StunStarted {
    fn wire(self) -> Result<m::StunStarted> {
        Ok(m::StunStarted {
            state: wire(self.state.ok_or(BAD)?)?,
            socket: self.socket.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            server: wire(self.server.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::CapabilityRecord> for m::CapabilityRecord {
    fn wire(self) -> Result<p::CapabilityRecord> {
        Ok(p::CapabilityRecord {
            grant: Some(wire(self.grant)?),
            subject: Some(wire(self.subject)?),
            mask: Some(self.mask.try_into().map_err(|_| BAD)?),
            scope: Some(wire(self.scope)?),
            not_before: Some(self.not_before),
            expires: Some(self.expires),
            revoked_by: wire(self.revoked_by)?,
            active: Some(self.active),
        })
    }
}
impl Wire<m::CapabilityRecord> for p::CapabilityRecord {
    fn wire(self) -> Result<m::CapabilityRecord> {
        Ok(m::CapabilityRecord {
            grant: wire(self.grant.ok_or(BAD)?)?,
            subject: wire(self.subject.ok_or(BAD)?)?,
            mask: self.mask.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            scope: wire(self.scope.ok_or(BAD)?)?,
            not_before: self.not_before.ok_or(BAD)?,
            expires: self.expires.ok_or(BAD)?,
            revoked_by: wire(self.revoked_by)?,
            active: self.active.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TicketInspection> for m::TicketInspection {
    fn wire(self) -> Result<p::TicketInspection> {
        Ok(p::TicketInspection {
            subject: Some(wire(self.subject)?),
            network: Some(wire(self.network)?),
            revision: Some(self.revision),
            valid_from: Some(self.valid_from),
            expires: Some(self.expires),
            revoked: Some(self.revoked),
            verified: Some(self.verified),
        })
    }
}
impl Wire<m::TicketInspection> for p::TicketInspection {
    fn wire(self) -> Result<m::TicketInspection> {
        Ok(m::TicketInspection {
            subject: wire(self.subject.ok_or(BAD)?)?,
            network: wire(self.network.ok_or(BAD)?)?,
            revision: self.revision.ok_or(BAD)?,
            valid_from: self.valid_from.ok_or(BAD)?,
            expires: self.expires.ok_or(BAD)?,
            revoked: self.revoked.ok_or(BAD)?,
            verified: self.verified.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TicketAdmission> for m::TicketAdmission {
    fn wire(self) -> Result<p::TicketAdmission> {
        Ok(p::TicketAdmission {
            node: Some(wire(self.node)?),
            revision: Some(self.revision),
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::TicketAdmission> for p::TicketAdmission {
    fn wire(self) -> Result<m::TicketAdmission> {
        Ok(m::TicketAdmission {
            node: wire(self.node.ok_or(BAD)?)?,
            revision: self.revision.ok_or(BAD)?,
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::TicketIssuance> for m::TicketIssuance {
    fn wire(self) -> Result<p::TicketIssuance> {
        Ok(p::TicketIssuance {
            ticket: self.ticket.map(|v| STANDARD.decode(v).map_err(|_| BAD)).transpose()?,
            ticket_sha256: Some(wire(self.ticket_sha256)?),
            revision: Some(self.revision),
            state: Some(wire(self.state)?),
        })
    }
}
impl Wire<m::TicketIssuance> for p::TicketIssuance {
    fn wire(self) -> Result<m::TicketIssuance> {
        Ok(m::TicketIssuance {
            ticket: self.ticket.map(|v| m::signing_input_base64(&v)),
            ticket_sha256: wire(self.ticket_sha256.ok_or(BAD)?)?,
            revision: self.revision.ok_or(BAD)?,
            state: wire(self.state.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::RejoinRequirements> for m::RejoinRequirements {
    fn wire(self) -> Result<p::RejoinRequirements> {
        Ok(p::RejoinRequirements {
            input_format: Some(wire(self.input_format)?),
            max_package_bytes: Some(self.max_package_bytes.try_into().map_err(|_| BAD)?),
            live_seconds: Some(self.live_seconds),
            checkpoint_id: Some(wire(self.checkpoint_id)?),
        })
    }
}
impl Wire<m::RejoinRequirements> for p::RejoinRequirements {
    fn wire(self) -> Result<m::RejoinRequirements> {
        Ok(m::RejoinRequirements {
            input_format: wire(self.input_format.ok_or(BAD)?)?,
            max_package_bytes: self.max_package_bytes.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            live_seconds: self.live_seconds.ok_or(BAD)?,
            checkpoint_id: wire(self.checkpoint_id.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::RejoinPrepared> for m::RejoinPrepared {
    fn wire(self) -> Result<p::RejoinPrepared> {
        Ok(p::RejoinPrepared {
            rejoin_id: Some(wire(self.rejoin_id)?),
            request: self.request.map(|v| STANDARD.decode(v).map_err(|_| BAD)).transpose()?,
            state: Some(wire(self.state)?),
            requirements: Some(wire(self.requirements)?),
        })
    }
}
impl Wire<m::RejoinPrepared> for p::RejoinPrepared {
    fn wire(self) -> Result<m::RejoinPrepared> {
        Ok(m::RejoinPrepared {
            rejoin_id: wire(self.rejoin_id.ok_or(BAD)?)?,
            request: self.request.map(|v| m::signing_input_base64(&v)),
            state: wire(self.state.ok_or(BAD)?)?,
            requirements: wire(self.requirements.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::RejoinImported> for m::RejoinImported {
    fn wire(self) -> Result<p::RejoinImported> {
        Ok(p::RejoinImported {
            state: Some(wire(self.state)?),
            owner: Some(wire(self.owner)?),
            head: Some(wire(self.head)?),
            directory: Some(self.directory),
        })
    }
}
impl Wire<m::RejoinImported> for p::RejoinImported {
    fn wire(self) -> Result<m::RejoinImported> {
        Ok(m::RejoinImported {
            state: wire(self.state.ok_or(BAD)?)?,
            owner: wire(self.owner.ok_or(BAD)?)?,
            head: wire(self.head.ok_or(BAD)?)?,
            directory: self.directory.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TransitGrantIssued> for m::TransitGrantIssued {
    fn wire(self) -> Result<p::TransitGrantIssued> {
        Ok(p::TransitGrantIssued {
            holder: Some(wire(self.holder)?),
            revision: Some(self.revision),
            ticket_revision: Some(self.ticket_revision),
            not_before: Some(self.not_before),
            expires: Some(self.expires),
            grant: wire(self.grant)?,
        })
    }
}
impl Wire<m::TransitGrantIssued> for p::TransitGrantIssued {
    fn wire(self) -> Result<m::TransitGrantIssued> {
        Ok(m::TransitGrantIssued {
            holder: wire(self.holder.ok_or(BAD)?)?,
            revision: self.revision.ok_or(BAD)?,
            ticket_revision: self.ticket_revision.ok_or(BAD)?,
            not_before: self.not_before.ok_or(BAD)?,
            expires: self.expires.ok_or(BAD)?,
            grant: wire(self.grant)?,
        })
    }
}

fn encode_entries(values: BTreeMap<String, ConfigValue>) -> Result<Vec<p::ConfigEntry>> {
    values
        .into_iter()
        .map(|(key, value)| {
            Ok(p::ConfigEntry {
                key: Some(key),
                value: Some(wire(value)?),
            })
        })
        .collect()
}

fn decode_entries(entries: Vec<p::ConfigEntry>) -> Result<BTreeMap<String, ConfigValue>> {
    let mut values = BTreeMap::new();
    for entry in entries {
        let key = entry.key.ok_or(BAD)?;
        let value = wire(entry.value.ok_or(BAD)?)?;
        if values.insert(key, value).is_some() {
            return Err(BAD);
        }
    }
    Ok(values)
}

impl Wire<p::ConfigValue> for ConfigValue {
    fn wire(self) -> Result<p::ConfigValue> {
        use p::config_value::Value;
        let value = match self {
            Self::Null => Value::NullValue(p::Empty {}),
            Self::Bool(v) => Value::BoolValue(v),
            Self::Integer(v) => Value::IntegerValue(v),
            Self::Unsigned(v) => Value::UnsignedValue(v),
            Self::String(v) => Value::StringValue(v),
            Self::Array(v) => Value::ArrayValue(p::ConfigValueList { items: wire(v)? }),
            Self::Table(v) => Value::TableValue(p::ConfigValueTable {
                entries: encode_entries(v)?,
            }),
        };
        Ok(p::ConfigValue { value: Some(value) })
    }
}
impl Wire<ConfigValue> for p::ConfigValue {
    fn wire(self) -> Result<ConfigValue> {
        use p::config_value::Value;
        Ok(match self.value.ok_or(BAD)? {
            Value::NullValue(_) => ConfigValue::Null,
            Value::BoolValue(v) => ConfigValue::Bool(v),
            Value::IntegerValue(v) => ConfigValue::Integer(v),
            Value::UnsignedValue(v) => ConfigValue::Unsigned(v),
            Value::StringValue(v) => ConfigValue::String(v),
            Value::ArrayValue(v) => ConfigValue::Array(wire(v.items)?),
            Value::TableValue(v) => ConfigValue::Table(decode_entries(v.entries)?),
        })
    }
}
impl Wire<p::ConfigPatch> for m::ConfigPatch {
    fn wire(self) -> Result<p::ConfigPatch> {
        Ok(p::ConfigPatch {
            entries: self
                .fields()
                .iter()
                .map(|(key, value)| {
                    Ok(p::ConfigEntry {
                        key: Some(key.clone()),
                        value: Some(wire(value.clone())?),
                    })
                })
                .collect::<Result<_>>()?,
        })
    }
}
impl Wire<m::ConfigPatch> for p::ConfigPatch {
    fn wire(self) -> Result<m::ConfigPatch> {
        Ok(m::ConfigPatch::new(decode_entries(self.entries)?))
    }
}
