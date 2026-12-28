use super::*;

impl Client {
    pub fn status(&self) -> Result<NodeStatusResponse, ClientError> {
        self.status_at(None)
    }

    /// 查询节点状态，可按目标 IP 筛选关系。
    pub fn status_at(&self, target: Option<IpAddr>) -> Result<NodeStatusResponse, ClientError> {
        self.status_for(target, None)
    }

    /// 只读检查给定 TCP/UDP 服务，不向目标发起连接。
    pub fn status_for(
        &self,
        target: Option<IpAddr>,
        service: Option<(u8, u16)>,
    ) -> Result<NodeStatusResponse, ClientError> {
        let params = p::NodeStatusRequest {
            protocol: service.map(|(protocol, _)| protocol.into()),
            destination_port: service.map(|(_, port)| port.into()),
            peering_target: target.map(|value| value.to_string()),
        };
        self.typed_call(Operation::NodeStatus(params), |outcome| match outcome {
            Outcome::NodeStatus(value) => Some(value),
            _ => None,
        })
    }
    pub fn node(&self) -> NodeControl<'_> {
        NodeControl { client: self }
    }
}

pub struct NodeControl<'a> {
    client: &'a Client,
}

impl NodeControl<'_> {
    pub fn stop(&self) -> Result<NodeStopped, ClientError> {
        self.client.typed_write(
            Operation::NodeStop(p::NodeStopRequest {}),
            None,
            |outcome| match outcome {
                Outcome::NodeStop(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn disconnect(&self, peer: &NodeId) -> Result<NodeDisconnectResponse, ClientError> {
        self.client.typed_write(
            Operation::NodeDisconnect(p::NodeDisconnectRequest {
                peer: Some(peer.to_vec()),
            }),
            None,
            |outcome| match outcome {
                Outcome::NodeDisconnect(value) => Some(value),
                _ => None,
            },
        )
    }
}
