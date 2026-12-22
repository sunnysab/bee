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
        let params = p::NodeBenchStartRequest {
            target: Some(target.text()),
            channel: channel.map(|value| value.name().to_owned()),
        };
        self.client
            .typed_write(Operation::NodeBenchStart(params), key, |outcome| match outcome {
                Outcome::NodeBenchStart(value) => Some(value),
                _ => None,
            })
    }

    pub fn status(&self, run_id: [u8; 4]) -> Result<BenchStatus, ClientError> {
        self.client.typed_call(
            Operation::NodeBenchStatus(p::NodeBenchStatusRequest {
                run_id: Some(run_id.to_vec()),
            }),
            |outcome| match outcome {
                Outcome::NodeBenchStatus(value) => Some(value),
                _ => None,
            },
        )
    }
}
