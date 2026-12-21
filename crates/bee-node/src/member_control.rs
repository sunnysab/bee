//! 成员本地控制协议的类型化请求与响应记录。
//!
//! 信封、错误体与字段上限复用 `bee-apiary-core` 的版本化 RPC；这里只定义本地成员控制
//! 自己的方法名、参数和结果，服务端与 CLI 共用这些记录。

use crate::management_rpc::{BenchStatus, Hex};
use serde::{Deserialize, Serialize};

/// 停止当前成员。
/// 读取成员本地状态。
pub const STATUS_METHOD: &str = "local.status";
/// 读取成员本地统计快照。
pub const STATISTICS_METHOD: &str = "local.statistics";
pub const STOP_METHOD: &str = "local.stop";
/// 启动一轮本地测速。
pub const BENCH_START_METHOD: &str = "local.bench_start";
/// 查询一轮本地测速状态。
pub const BENCH_STATUS_METHOD: &str = "local.bench_status";

/// `local.stop` 的结果；此时成员已完成清理。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStopped {}

/// `local.bench_start` 的参数。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchStartParams {
    /// 完整节点 ID（小写十六进制）或 IP 字面量。
    pub target: String,
    /// 只测指定传输通道；缺省依次测试可用通道。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// `local.bench_status` 的参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchStatusParams {
    pub run_id: Hex<4>,
}

/// `local.bench_start` 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBenchStarted {
    pub run_id: Hex<4>,
    pub peer: Hex<32>,
}

/// `local.bench_status` 的结果。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBenchStatus {
    pub peer: Hex<32>,
    pub status: BenchStatus,
}
