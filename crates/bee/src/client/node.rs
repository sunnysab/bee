use super::*;

impl Client {
    pub fn status(&self) -> Result<NodeStatusResponse, ClientError> {
        self.status_at(None)
    }

    /// 查询节点状态；显式目标只用于 Linux 的跨网目标路由投影。
    pub fn status_at(&self, target: Option<IpAddr>) -> Result<NodeStatusResponse, ClientError> {
        let params = target.map_or_else(|| json!({}), |target| json!({"peering_target": target}));
        serde_json::from_value(self.call(Method::NodeStatus, params)?)
            .map_err(|_| ClientError::InvalidResponse)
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
        self.client.write_as(Method::NodeStop, json!({}), None)
    }

    pub fn disconnect(&self, peer: &NodeId) -> Result<NodeDisconnectResponse, ClientError> {
        self.client
            .write_as(Method::NodeDisconnect, json!({"peer": hex(peer)}), None)
    }
}
