use super::*;

impl Client {
    pub fn bench(&self) -> Bench<'_> {
        Bench { client: self }
    }
}

/// Benchmark target: a member node identifier or a canonical IP literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchTarget {
    Node(NodeId),
    Address(IpAddr),
}

impl BenchTarget {
    fn text(&self) -> String {
        match self {
            Self::Node(node) => hex(node),
            Self::Address(address) => address.to_string(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Bench<'a> {
    client: &'a Client,
}

impl Bench<'_> {
    pub fn start(
        &self,
        target: &BenchTarget,
        channel: Option<TransportKind>,
        key: Option<&str>,
    ) -> Result<BenchStarted, ClientError> {
        let mut params = json!({"target": target.text()});
        if let Some(channel) = channel {
            params["channel"] = json!(channel.name());
        }
        self.client.write_as(Method::NodeBenchStart, params, key)
    }

    pub fn status(&self, run_id: [u8; 4]) -> Result<BenchStatus, ClientError> {
        self.client
            .call_as(Method::NodeBenchStatus, json!({"run_id": hex(&run_id)}))
    }
}
