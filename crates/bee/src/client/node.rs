use super::*;

impl Client {
    pub fn status(&self) -> Result<NodeStatusResponse, ClientError> {
        self.status_at(None)
    }

    /// 查询节点状态；显式目标只用于 Linux 的跨网目标路由投影。
    pub fn status_at(&self, target: Option<IpAddr>) -> Result<NodeStatusResponse, ClientError> {
        let params = p::NodeStatusRequest {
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
