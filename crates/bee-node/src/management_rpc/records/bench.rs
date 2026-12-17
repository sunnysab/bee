use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchStartState {
    Started,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchStarted {
    #[serde(with = "hex_bytes")]
    pub run_id: [u8; 4],
    pub state: BenchStartState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchRunState {
    Running,
    Completed,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchMeasurementStatus {
    Ok,
    Failed,
    Running,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchRoute {
    Direct,
    Relay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchSent {
    pub bytes: u32,
    pub chunks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchRtt {
    pub p50: f64,
    pub p95: f64,
    pub sent: u32,
    pub received: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchReceive {
    pub bytes: u32,
    pub packets: u16,
    pub elapsed_ms: u16,
    pub mbps: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchReply {
    #[serde(with = "transport_name")]
    pub transport: TransportKind,
    #[serde(with = "hex_bytes")]
    pub next_hop: NodeId,
    pub varied: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchMeasurement {
    #[serde(with = "hex_bytes")]
    pub path: [u8; 16],
    #[serde(with = "transport_name")]
    pub transport: TransportKind,
    #[serde(with = "hex_bytes")]
    pub next_hop: NodeId,
    pub route: BenchRoute,
    pub status: BenchMeasurementStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed: Option<String>,
    pub sent: BenchSent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<BenchRtt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_chunks: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive: Option<BenchReceive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<BenchReply>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchStatus {
    #[serde(with = "hex_bytes")]
    pub run_id: [u8; 4],
    pub state: BenchRunState,
    pub measurements: Vec<BenchMeasurement>,
}
