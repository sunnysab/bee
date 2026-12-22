use super::{Wire, wire};
use crate::member_control as m;
use bee_control_protocol::proto as p;
use bee_core::{Error, Result, RpcFailure};
const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

impl Wire<p::LocalConfigAddress> for m::LocalConfigAddress {
    fn wire(self) -> Result<p::LocalConfigAddress> {
        Ok(p::LocalConfigAddress {
            id: Some(self.id),
            node: Some(wire(self.node)?),
            address: Some(wire(self.address)?),
            kind: Some(self.kind.into()),
            valid_until: Some(self.valid_until),
        })
    }
}
impl Wire<m::LocalConfigAddress> for p::LocalConfigAddress {
    fn wire(self) -> Result<m::LocalConfigAddress> {
        Ok(m::LocalConfigAddress {
            id: self.id.ok_or(BAD)?,
            node: wire(self.node.ok_or(BAD)?)?,
            address: wire(self.address.ok_or(BAD)?)?,
            kind: self.kind.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            valid_until: self.valid_until.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalStunObservation> for m::LocalStunObservation {
    fn wire(self) -> Result<p::LocalStunObservation> {
        Ok(p::LocalStunObservation {
            socket: Some(self.socket),
            local_addr: Some(wire(self.local_addr)?),
            server: Some(wire(self.server)?),
            external_addr: Some(wire(self.external_addr)?),
            observed_at: Some(self.observed_at),
            expires_at: Some(self.expires_at),
        })
    }
}
impl Wire<m::LocalStunObservation> for p::LocalStunObservation {
    fn wire(self) -> Result<m::LocalStunObservation> {
        Ok(m::LocalStunObservation {
            socket: self.socket.ok_or(BAD)?,
            local_addr: wire(self.local_addr.ok_or(BAD)?)?,
            server: wire(self.server.ok_or(BAD)?)?,
            external_addr: wire(self.external_addr.ok_or(BAD)?)?,
            observed_at: self.observed_at.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
        })
    }
}
#[cfg(feature = "connectivity-dht")]
impl Wire<p::LocalDhtSeedsRefreshed> for m::LocalDhtSeedsRefreshed {
    fn wire(self) -> Result<p::LocalDhtSeedsRefreshed> {
        Ok(p::LocalDhtSeedsRefreshed {
            seeds_count: Some(self.seeds_count.try_into().map_err(|_| BAD)?),
        })
    }
}
#[cfg(feature = "connectivity-dht")]
impl Wire<m::LocalDhtSeedsRefreshed> for p::LocalDhtSeedsRefreshed {
    fn wire(self) -> Result<m::LocalDhtSeedsRefreshed> {
        Ok(m::LocalDhtSeedsRefreshed {
            seeds_count: self.seeds_count.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::LocalBenchStartRequest> for m::BenchStartParams {
    fn wire(self) -> Result<p::LocalBenchStartRequest> {
        Ok(p::LocalBenchStartRequest {
            target: Some(self.target),
            channel: self.channel,
        })
    }
}
impl Wire<m::BenchStartParams> for p::LocalBenchStartRequest {
    fn wire(self) -> Result<m::BenchStartParams> {
        Ok(m::BenchStartParams {
            target: self.target.ok_or(BAD)?,
            channel: self.channel,
        })
    }
}
impl Wire<p::LocalBenchStatusRequest> for m::BenchStatusParams {
    fn wire(self) -> Result<p::LocalBenchStatusRequest> {
        Ok(p::LocalBenchStatusRequest {
            run_id: Some(wire(self.run_id)?),
        })
    }
}
impl Wire<m::BenchStatusParams> for p::LocalBenchStatusRequest {
    fn wire(self) -> Result<m::BenchStatusParams> {
        Ok(m::BenchStatusParams {
            run_id: wire(self.run_id.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalConfigSubmitRequest> for m::ConfigSubmitParams {
    fn wire(self) -> Result<p::LocalConfigSubmitRequest> {
        Ok(p::LocalConfigSubmitRequest {
            body: Some(self.body.decode(usize::MAX)?),
        })
    }
}
impl Wire<m::ConfigSubmitParams> for p::LocalConfigSubmitRequest {
    fn wire(self) -> Result<m::ConfigSubmitParams> {
        Ok(m::ConfigSubmitParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
        })
    }
}
impl Wire<p::LocalStunRequest> for m::StunParams {
    fn wire(self) -> Result<p::LocalStunRequest> {
        Ok(p::LocalStunRequest {
            socket: Some(self.socket.try_into().map_err(|_| BAD)?),
            server: Some(wire(self.server)?),
        })
    }
}
impl Wire<m::StunParams> for p::LocalStunRequest {
    fn wire(self) -> Result<m::StunParams> {
        Ok(m::StunParams {
            socket: self.socket.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            server: wire(self.server.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalDhtSecretRotateRequest> for m::DhtSecretRotateParams {
    fn wire(self) -> Result<p::LocalDhtSecretRotateRequest> {
        Ok(p::LocalDhtSecretRotateRequest {
            overlap_ms: Some(self.overlap_ms),
        })
    }
}
impl Wire<m::DhtSecretRotateParams> for p::LocalDhtSecretRotateRequest {
    fn wire(self) -> Result<m::DhtSecretRotateParams> {
        Ok(m::DhtSecretRotateParams {
            overlap_ms: self.overlap_ms.unwrap_or_default(),
        })
    }
}
impl Wire<p::LocalDisconnectRequest> for m::DisconnectParams {
    fn wire(self) -> Result<p::LocalDisconnectRequest> {
        Ok(p::LocalDisconnectRequest {
            peer: Some(wire(self.peer)?),
        })
    }
}
impl Wire<m::DisconnectParams> for p::LocalDisconnectRequest {
    fn wire(self) -> Result<m::DisconnectParams> {
        Ok(m::DisconnectParams {
            peer: wire(self.peer.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalDefinitionRequest> for m::DefinitionParams {
    fn wire(self) -> Result<p::LocalDefinitionRequest> {
        Ok(p::LocalDefinitionRequest {
            body: Some(self.body.decode(usize::MAX)?),
            expires: Some(self.expires),
        })
    }
}
impl Wire<m::DefinitionParams> for p::LocalDefinitionRequest {
    fn wire(self) -> Result<m::DefinitionParams> {
        Ok(m::DefinitionParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
            expires: self.expires.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalInstanceRequest> for m::InstanceParams {
    fn wire(self) -> Result<p::LocalInstanceRequest> {
        Ok(p::LocalInstanceRequest {
            body: Some(self.body.decode(usize::MAX)?),
        })
    }
}
impl Wire<m::InstanceParams> for p::LocalInstanceRequest {
    fn wire(self) -> Result<m::InstanceParams> {
        Ok(m::InstanceParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
        })
    }
}
impl Wire<p::LocalPolicyRequest> for m::PolicyParams {
    fn wire(self) -> Result<p::LocalPolicyRequest> {
        Ok(p::LocalPolicyRequest {
            body: Some(self.body.decode(usize::MAX)?),
            expires: Some(self.expires),
        })
    }
}
impl Wire<m::PolicyParams> for p::LocalPolicyRequest {
    fn wire(self) -> Result<m::PolicyParams> {
        Ok(m::PolicyParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
            expires: self.expires.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalCandidatesRequest> for m::CandidatesParams {
    fn wire(self) -> Result<p::LocalCandidatesRequest> {
        Ok(p::LocalCandidatesRequest {
            service: Some(wire(self.service)?),
        })
    }
}
impl Wire<m::CandidatesParams> for p::LocalCandidatesRequest {
    fn wire(self) -> Result<m::CandidatesParams> {
        Ok(m::CandidatesParams {
            service: wire(self.service.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalProxyRequest> for m::ProxyParams {
    fn wire(self) -> Result<p::LocalProxyRequest> {
        Ok(p::LocalProxyRequest {
            service: Some(wire(self.service)?),
            ipv6: Some(self.ipv6),
        })
    }
}
impl Wire<m::ProxyParams> for p::LocalProxyRequest {
    fn wire(self) -> Result<m::ProxyParams> {
        Ok(m::ProxyParams {
            service: wire(self.service.ok_or(BAD)?)?,
            ipv6: self.ipv6.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalServiceRequest> for m::ServiceParams {
    fn wire(self) -> Result<p::LocalServiceRequest> {
        Ok(p::LocalServiceRequest {
            service: Some(wire(self.service)?),
        })
    }
}
impl Wire<m::ServiceParams> for p::LocalServiceRequest {
    fn wire(self) -> Result<m::ServiceParams> {
        Ok(m::ServiceParams {
            service: wire(self.service.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalGuestResourceRequest> for m::GuestResourceParams {
    fn wire(self) -> Result<p::LocalGuestResourceRequest> {
        Ok(p::LocalGuestResourceRequest {
            guest: Some(wire(self.guest)?),
            local_service: Some(wire(self.local_service)?),
        })
    }
}
impl Wire<m::GuestResourceParams> for p::LocalGuestResourceRequest {
    fn wire(self) -> Result<m::GuestResourceParams> {
        Ok(m::GuestResourceParams {
            guest: wire(self.guest.ok_or(BAD)?)?,
            local_service: wire(self.local_service.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalGuestGrantRequest> for m::GuestGrantParams {
    fn wire(self) -> Result<p::LocalGuestGrantRequest> {
        Ok(p::LocalGuestGrantRequest {
            body: Some(self.body.decode(usize::MAX)?),
            expires: Some(self.expires),
        })
    }
}
impl Wire<m::GuestGrantParams> for p::LocalGuestGrantRequest {
    fn wire(self) -> Result<m::GuestGrantParams> {
        Ok(m::GuestGrantParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
            expires: self.expires.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalGuestBundleRequest> for m::GuestBundleParams {
    fn wire(self) -> Result<p::LocalGuestBundleRequest> {
        Ok(p::LocalGuestBundleRequest {
            grant: Some(wire(self.grant)?),
            index: Some(self.index.try_into().map_err(|_| BAD)?),
        })
    }
}
impl Wire<m::GuestBundleParams> for p::LocalGuestBundleRequest {
    fn wire(self) -> Result<m::GuestBundleParams> {
        Ok(m::GuestBundleParams {
            grant: wire(self.grant.ok_or(BAD)?)?,
            index: self.index.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
        })
    }
}
impl Wire<p::LocalExposureLeaseRequest> for m::ExposureLeaseParams {
    fn wire(self) -> Result<p::LocalExposureLeaseRequest> {
        Ok(p::LocalExposureLeaseRequest {
            body: Some(self.body.decode(usize::MAX)?),
            expires: Some(self.expires),
        })
    }
}
impl Wire<m::ExposureLeaseParams> for p::LocalExposureLeaseRequest {
    fn wire(self) -> Result<m::ExposureLeaseParams> {
        Ok(m::ExposureLeaseParams {
            body: m::EncodedBody(crate::management_rpc::hex(&self.body.ok_or(BAD)?)),
            expires: self.expires.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalWithdrawRequest> for m::WithdrawParams {
    fn wire(self) -> Result<p::LocalWithdrawRequest> {
        Ok(p::LocalWithdrawRequest {
            kind: Some(self.kind.try_into().map_err(|_| BAD)?),
            target: Some(wire(self.target)?),
        })
    }
}
impl Wire<m::WithdrawParams> for p::LocalWithdrawRequest {
    fn wire(self) -> Result<m::WithdrawParams> {
        Ok(m::WithdrawParams {
            kind: self.kind.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            target: wire(self.target.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalRevokeRequest> for m::RevokeParams {
    fn wire(self) -> Result<p::LocalRevokeRequest> {
        Ok(p::LocalRevokeRequest {
            kind: Some(self.kind.try_into().map_err(|_| BAD)?),
            target: Some(wire(self.target)?),
        })
    }
}
impl Wire<m::RevokeParams> for p::LocalRevokeRequest {
    fn wire(self) -> Result<m::RevokeParams> {
        Ok(m::RevokeParams {
            kind: self.kind.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            target: wire(self.target.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalExposureRequest> for m::ExposureParams {
    fn wire(self) -> Result<p::LocalExposureRequest> {
        Ok(p::LocalExposureRequest {
            exposure: Some(wire(self.exposure)?),
        })
    }
}
impl Wire<m::ExposureParams> for p::LocalExposureRequest {
    fn wire(self) -> Result<m::ExposureParams> {
        Ok(m::ExposureParams {
            exposure: wire(self.exposure.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalBenchStarted> for m::LocalBenchStarted {
    fn wire(self) -> Result<p::LocalBenchStarted> {
        Ok(p::LocalBenchStarted {
            run_id: Some(wire(self.run_id)?),
            peer: Some(wire(self.peer)?),
        })
    }
}
impl Wire<m::LocalBenchStarted> for p::LocalBenchStarted {
    fn wire(self) -> Result<m::LocalBenchStarted> {
        Ok(m::LocalBenchStarted {
            run_id: wire(self.run_id.ok_or(BAD)?)?,
            peer: wire(self.peer.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalBenchStatus> for m::LocalBenchStatus {
    fn wire(self) -> Result<p::LocalBenchStatus> {
        Ok(p::LocalBenchStatus {
            peer: Some(wire(self.peer)?),
            status: Some(wire(self.status)?),
        })
    }
}
impl Wire<m::LocalBenchStatus> for p::LocalBenchStatus {
    fn wire(self) -> Result<m::LocalBenchStatus> {
        Ok(m::LocalBenchStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            status: wire(self.status.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalObject> for m::LocalObject {
    fn wire(self) -> Result<p::LocalObject> {
        Ok(p::LocalObject {
            id: Some(wire(self.id)?),
        })
    }
}
impl Wire<m::LocalObject> for p::LocalObject {
    fn wire(self) -> Result<m::LocalObject> {
        Ok(m::LocalObject {
            id: wire(self.id.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalConfigQueued> for m::LocalConfigQueued {
    fn wire(self) -> Result<p::LocalConfigQueued> {
        Ok(p::LocalConfigQueued {
            id: Some(wire(self.id)?),
            committed: Some(self.committed),
        })
    }
}
impl Wire<m::LocalConfigQueued> for p::LocalConfigQueued {
    fn wire(self) -> Result<m::LocalConfigQueued> {
        Ok(m::LocalConfigQueued {
            id: wire(self.id.ok_or(BAD)?)?,
            committed: self.committed.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalConfigStatus> for m::LocalConfigStatus {
    fn wire(self) -> Result<p::LocalConfigStatus> {
        Ok(p::LocalConfigStatus {
            head: Some(self.head),
            head_id: Some(crate::management_rpc::decode::<32>(&self.head_id)?.to_vec()),
            digest: Some(wire(self.digest)?),
            acl_materialized: Some(self.acl_materialized),
            address_forwarding_ready: Some(self.address_forwarding_ready),
            kernel_route_version: self.kernel_route_version,
            business_materialized: Some(self.business_materialized),
            addresses: wire(self.addresses)?,
        })
    }
}
impl Wire<m::LocalConfigStatus> for p::LocalConfigStatus {
    fn wire(self) -> Result<m::LocalConfigStatus> {
        Ok(m::LocalConfigStatus {
            head: self.head.ok_or(BAD)?,
            head_id: crate::management_rpc::hex(&wire::<[u8; 32]>(self.head_id.ok_or(BAD)?)?),
            digest: wire(self.digest.ok_or(BAD)?)?,
            acl_materialized: self.acl_materialized.ok_or(BAD)?,
            address_forwarding_ready: self.address_forwarding_ready.ok_or(BAD)?,
            kernel_route_version: self.kernel_route_version,
            business_materialized: self.business_materialized.ok_or(BAD)?,
            addresses: wire(self.addresses)?,
        })
    }
}
impl Wire<p::LocalStunStatus> for m::LocalStunStatus {
    fn wire(self) -> Result<p::LocalStunStatus> {
        Ok(p::LocalStunStatus {
            observations: wire(self.observations)?,
        })
    }
}
impl Wire<m::LocalStunStatus> for p::LocalStunStatus {
    fn wire(self) -> Result<m::LocalStunStatus> {
        Ok(m::LocalStunStatus {
            observations: wire(self.observations)?,
        })
    }
}
impl Wire<p::LocalStunStarted> for m::LocalStunStarted {
    fn wire(self) -> Result<p::LocalStunStarted> {
        Ok(p::LocalStunStarted {
            socket: Some(self.socket.try_into().map_err(|_| BAD)?),
            server: Some(wire(self.server)?),
        })
    }
}
impl Wire<m::LocalStunStarted> for p::LocalStunStarted {
    fn wire(self) -> Result<m::LocalStunStarted> {
        Ok(m::LocalStunStarted {
            socket: self.socket.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            server: wire(self.server.ok_or(BAD)?)?,
        })
    }
}
#[cfg(feature = "connectivity-dht")]
impl Wire<p::LocalDhtSecretQueued> for m::LocalDhtSecretQueued {
    fn wire(self) -> Result<p::LocalDhtSecretQueued> {
        Ok(p::LocalDhtSecretQueued {
            overlap_ms: Some(self.overlap_ms),
        })
    }
}
#[cfg(feature = "connectivity-dht")]
impl Wire<m::LocalDhtSecretQueued> for p::LocalDhtSecretQueued {
    fn wire(self) -> Result<m::LocalDhtSecretQueued> {
        Ok(m::LocalDhtSecretQueued {
            overlap_ms: self.overlap_ms.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalDisconnected> for m::LocalDisconnected {
    fn wire(self) -> Result<p::LocalDisconnected> {
        Ok(p::LocalDisconnected {
            peer: Some(wire(self.peer)?),
        })
    }
}
impl Wire<m::LocalDisconnected> for p::LocalDisconnected {
    fn wire(self) -> Result<m::LocalDisconnected> {
        Ok(m::LocalDisconnected {
            peer: wire(self.peer.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalCandidate> for m::LocalCandidate {
    fn wire(self) -> Result<p::LocalCandidate> {
        Ok(p::LocalCandidate {
            node: Some(wire(self.node)?),
            port: Some(self.port.try_into().map_err(|_| BAD)?),
            definition: Some(wire(self.definition)?),
            instance: Some(wire(self.instance)?),
        })
    }
}
impl Wire<m::LocalCandidate> for p::LocalCandidate {
    fn wire(self) -> Result<m::LocalCandidate> {
        Ok(m::LocalCandidate {
            node: wire(self.node.ok_or(BAD)?)?,
            port: self.port.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            definition: wire(self.definition.ok_or(BAD)?)?,
            instance: wire(self.instance.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalCandidates> for m::LocalCandidates {
    fn wire(self) -> Result<p::LocalCandidates> {
        Ok(p::LocalCandidates {
            items: wire(self.items)?,
        })
    }
}
impl Wire<m::LocalCandidates> for p::LocalCandidates {
    fn wire(self) -> Result<m::LocalCandidates> {
        Ok(m::LocalCandidates {
            items: wire(self.items)?,
        })
    }
}
impl Wire<p::LocalGuestResource> for m::LocalGuestResource {
    fn wire(self) -> Result<p::LocalGuestResource> {
        Ok(p::LocalGuestResource {
            id: Some(wire(self.id)?),
        })
    }
}
impl Wire<m::LocalGuestResource> for p::LocalGuestResource {
    fn wire(self) -> Result<m::LocalGuestResource> {
        Ok(m::LocalGuestResource {
            id: wire(self.id.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalGuestBundle> for m::LocalGuestBundle {
    fn wire(self) -> Result<p::LocalGuestBundle> {
        Ok(p::LocalGuestBundle {
            bundle: Some(wire(self.bundle)?),
        })
    }
}
impl Wire<m::LocalGuestBundle> for p::LocalGuestBundle {
    fn wire(self) -> Result<m::LocalGuestBundle> {
        Ok(m::LocalGuestBundle {
            bundle: wire(self.bundle.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalGuestBinding> for m::LocalGuestBinding {
    fn wire(self) -> Result<p::LocalGuestBinding> {
        Ok(p::LocalGuestBinding {
            grant: Some(self.grant),
            index: Some(self.index.try_into().map_err(|_| BAD)?),
            guest: Some(self.guest),
            direction: Some(self.direction.try_into().map_err(|_| BAD)?),
            port: Some(self.port.try_into().map_err(|_| BAD)?),
            guest4: Some(self.guest4.to_string()),
            member4: Some(self.member4.to_string()),
            guest6: Some(self.guest6.to_string()),
            member6: Some(self.member6.to_string()),
            proxies: Some(self.proxies.try_into().map_err(|_| BAD)?),
            healthy_backends: Some(self.healthy_backends.try_into().map_err(|_| BAD)?),
        })
    }
}
impl Wire<m::LocalGuestBinding> for p::LocalGuestBinding {
    fn wire(self) -> Result<m::LocalGuestBinding> {
        Ok(m::LocalGuestBinding {
            grant: self.grant.ok_or(BAD)?,
            index: self.index.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            guest: self.guest.ok_or(BAD)?,
            direction: self.direction.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            port: self.port.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            guest4: self.guest4.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            member4: self.member4.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            guest6: self.guest6.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            member6: self.member6.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            proxies: self.proxies.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            healthy_backends: self.healthy_backends.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
        })
    }
}
impl Wire<p::LocalProxyStarted> for m::LocalProxyStarted {
    fn wire(self) -> Result<p::LocalProxyStarted> {
        Ok(p::LocalProxyStarted {
            listen: Some(wire(self.listen)?),
            service: Some(wire(self.service)?),
        })
    }
}
impl Wire<m::LocalProxyStarted> for p::LocalProxyStarted {
    fn wire(self) -> Result<m::LocalProxyStarted> {
        Ok(m::LocalProxyStarted {
            listen: wire(self.listen.ok_or(BAD)?)?,
            service: wire(self.service.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalProxyStopped> for m::LocalProxyStopped {
    fn wire(self) -> Result<p::LocalProxyStopped> {
        Ok(p::LocalProxyStopped {
            service: Some(wire(self.service)?),
        })
    }
}
impl Wire<m::LocalProxyStopped> for p::LocalProxyStopped {
    fn wire(self) -> Result<m::LocalProxyStopped> {
        Ok(m::LocalProxyStopped {
            service: wire(self.service.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalProxyBackend> for m::LocalProxyBackend {
    fn wire(self) -> Result<p::LocalProxyBackend> {
        Ok(p::LocalProxyBackend {
            addr: Some(wire(self.addr)?),
            healthy: Some(self.healthy),
            selected: Some(self.selected),
        })
    }
}
impl Wire<m::LocalProxyBackend> for p::LocalProxyBackend {
    fn wire(self) -> Result<m::LocalProxyBackend> {
        Ok(m::LocalProxyBackend {
            addr: wire(self.addr.ok_or(BAD)?)?,
            healthy: self.healthy.ok_or(BAD)?,
            selected: self.selected.ok_or(BAD)?,
        })
    }
}
impl Wire<p::LocalProxyStatus> for m::LocalProxyStatus {
    fn wire(self) -> Result<p::LocalProxyStatus> {
        Ok(p::LocalProxyStatus {
            active: Some(self.active.try_into().map_err(|_| BAD)?),
            bytes: Some(self.bytes),
            accepted: Some(self.accepted),
            rejected: Some(self.rejected),
            selections: Some(self.selections),
            healthy: Some(self.healthy.try_into().map_err(|_| BAD)?),
            backends: wire(self.backends)?,
        })
    }
}
impl Wire<m::LocalProxyStatus> for p::LocalProxyStatus {
    fn wire(self) -> Result<m::LocalProxyStatus> {
        Ok(m::LocalProxyStatus {
            active: self.active.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            bytes: self.bytes.ok_or(BAD)?,
            accepted: self.accepted.ok_or(BAD)?,
            rejected: self.rejected.ok_or(BAD)?,
            selections: self.selections.ok_or(BAD)?,
            healthy: self.healthy.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
            backends: wire(self.backends)?,
        })
    }
}
impl Wire<p::LocalExposed> for m::LocalExposed {
    fn wire(self) -> Result<p::LocalExposed> {
        Ok(p::LocalExposed {
            exposure: Some(wire(self.exposure)?),
            listen: Some(wire(self.listen)?),
        })
    }
}
impl Wire<m::LocalExposed> for p::LocalExposed {
    fn wire(self) -> Result<m::LocalExposed> {
        Ok(m::LocalExposed {
            exposure: wire(self.exposure.ok_or(BAD)?)?,
            listen: wire(self.listen.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::LocalExposureStatusRequest> for m::ExposureParams {
    fn wire(self) -> Result<p::LocalExposureStatusRequest> {
        Ok(p::LocalExposureStatusRequest {
            exposure: Some(wire(self.exposure)?),
        })
    }
}
impl Wire<m::ExposureParams> for p::LocalExposureStatusRequest {
    fn wire(self) -> Result<m::ExposureParams> {
        Ok(m::ExposureParams {
            exposure: wire(self.exposure.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::Empty> for m::LocalStopped {
    fn wire(self) -> Result<p::Empty> {
        Ok(p::Empty {})
    }
}
impl Wire<m::LocalStopped> for p::Empty {
    fn wire(self) -> Result<m::LocalStopped> {
        Ok(m::LocalStopped {})
    }
}
impl Wire<p::Empty> for m::LocalExposureStopped {
    fn wire(self) -> Result<p::Empty> {
        Ok(p::Empty {})
    }
}
impl Wire<m::LocalExposureStopped> for p::Empty {
    fn wire(self) -> Result<m::LocalExposureStopped> {
        Ok(m::LocalExposureStopped {})
    }
}

impl Wire<p::LocalGuestStatus> for m::LocalGuestStatus {
    fn wire(self) -> Result<p::LocalGuestStatus> {
        use p::local_guest_status::Kind;
        let kind = match self {
            Self::Disabled { enabled, bindings } => Kind::Disabled(p::LocalGuestDisabled {
                enabled: Some(enabled),
                bindings: wire(bindings)?,
            }),
            Self::Enabled {
                enabled,
                listen,
                clients,
                active_flows,
                backpressure_drops,
                rejected,
                last_error,
                tun,
                bindings,
            } => Kind::Enabled(p::LocalGuestEnabled {
                enabled: Some(enabled),
                listen: wire(listen)?,
                clients: Some(clients.try_into().map_err(|_| BAD)?),
                active_flows: Some(active_flows.try_into().map_err(|_| BAD)?),
                backpressure_drops: Some(backpressure_drops),
                rejected: Some(rejected),
                last_error,
                tun: Some(tun),
                bindings: wire(bindings)?,
            }),
        };
        Ok(p::LocalGuestStatus { kind: Some(kind) })
    }
}
impl Wire<m::LocalGuestStatus> for p::LocalGuestStatus {
    fn wire(self) -> Result<m::LocalGuestStatus> {
        use p::local_guest_status::Kind;
        Ok(match self.kind.ok_or(BAD)? {
            Kind::Disabled(v) => m::LocalGuestStatus::Disabled {
                enabled: v.enabled.ok_or(BAD)?,
                bindings: wire(v.bindings)?,
            },
            Kind::Enabled(v) => m::LocalGuestStatus::Enabled {
                enabled: v.enabled.ok_or(BAD)?,
                listen: wire(v.listen)?,
                clients: v.clients.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                active_flows: v.active_flows.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                backpressure_drops: v.backpressure_drops.ok_or(BAD)?,
                rejected: v.rejected.ok_or(BAD)?,
                last_error: v.last_error,
                tun: v.tun.ok_or(BAD)?,
                bindings: wire(v.bindings)?,
            },
        })
    }
}
impl Wire<p::LocalExposureStatus> for m::LocalExposureStatus {
    fn wire(self) -> Result<p::LocalExposureStatus> {
        use p::local_exposure_status::Kind;
        let kind = match self {
            Self::Listening {
                listening,
                active,
                accepted,
                rejected,
                bytes,
                selections,
            } => Kind::Listening(p::LocalExposureListening {
                listening: Some(listening),
                active: Some(active.try_into().map_err(|_| BAD)?),
                accepted: Some(accepted),
                rejected: Some(rejected),
                bytes: Some(bytes),
                selections: Some(selections),
            }),
            Self::Stopped { listening, active } => Kind::Stopped(p::LocalExposureStopped {
                listening: Some(listening),
                active: Some(active),
            }),
        };
        Ok(p::LocalExposureStatus { kind: Some(kind) })
    }
}
impl Wire<m::LocalExposureStatus> for p::LocalExposureStatus {
    fn wire(self) -> Result<m::LocalExposureStatus> {
        use p::local_exposure_status::Kind;
        Ok(match self.kind.ok_or(BAD)? {
            Kind::Listening(v) => m::LocalExposureStatus::Listening {
                listening: v.listening.ok_or(BAD)?,
                active: v.active.ok_or(BAD)?.try_into().map_err(|_| BAD)?,
                accepted: v.accepted.ok_or(BAD)?,
                rejected: v.rejected.ok_or(BAD)?,
                bytes: v.bytes.ok_or(BAD)?,
                selections: v.selections.ok_or(BAD)?,
            },
            Kind::Stopped(v) => m::LocalExposureStatus::Stopped {
                listening: v.listening.ok_or(BAD)?,
                active: v.active.ok_or(BAD)?,
            },
        })
    }
}
