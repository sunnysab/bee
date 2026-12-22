use super::*;
use bee_node::member_control::{LocalBenchStarted, LocalBenchStatus, LocalStopped};
use bee_node::member_status::{MemberStatistics, MemberStatus};

impl Client {
    /// 本地成员控制入口；授权由控制 socket 或管道的属主规则决定，不使用管理员身份。
    pub fn local_control(&self) -> LocalControl<'_> {
        LocalControl { client: self }
    }
}

/// 成员本地控制的类型化客户端。
pub struct LocalControl<'a> {
    client: &'a Client,
}

impl LocalControl<'_> {
    /// 请求成员停止；成功响应在清理完成后送达。
    pub fn stop(&self) -> Result<LocalStopped, ClientError> {
        self.client
            .typed_call(Operation::LocalStop(p::LocalStopRequest {}), |outcome| match outcome {
                Outcome::LocalStop(value) => Some(value),
                _ => None,
            })
    }

    /// 读取成员状态视图。
    pub fn status(&self) -> Result<MemberStatus, ClientError> {
        self.client.typed_call(
            Operation::LocalStatus(p::LocalStatusRequest {}),
            |outcome| match outcome {
                Outcome::LocalStatus(value) => Some(value),
                _ => None,
            },
        )
    }

    /// 读取成员统计快照。
    pub fn statistics(&self) -> Result<MemberStatistics, ClientError> {
        self.client.typed_call(
            Operation::LocalStatistics(p::LocalStatisticsRequest {}),
            |outcome| match outcome {
                Outcome::LocalStatistics(value) => Some(value),
                _ => None,
            },
        )
    }

    /// 在本地成员上启动一轮测速。
    pub fn bench_start(&self, target: &str, channel: Option<&str>) -> Result<LocalBenchStarted, ClientError> {
        let params = p::LocalBenchStartRequest {
            target: Some(target.to_owned()),
            channel: channel.map(str::to_owned),
        };
        self.client
            .typed_call(Operation::LocalBenchStart(params), |outcome| match outcome {
                Outcome::LocalBenchStart(value) => Some(value),
                _ => None,
            })
    }

    /// 查询一轮本地测速；`run_id` 来自 [`LocalBenchStarted`]。
    pub fn bench_status(&self, run_id: [u8; 4]) -> Result<LocalBenchStatus, ClientError> {
        let params = p::LocalBenchStatusRequest {
            run_id: Some(run_id.to_vec()),
        };
        self.client
            .typed_call(Operation::LocalBenchStatus(params), |outcome| match outcome {
                Outcome::LocalBenchStatus(value) => Some(value),
                _ => None,
            })
    }
}
