use super::*;
use bee_node::management_rpc::Hex;
use bee_node::member_control::{
    BENCH_START_METHOD, BENCH_STATUS_METHOD, BenchStartParams, BenchStatusParams,
    LocalBenchStarted, LocalBenchStatus, LocalStopped, STOP_METHOD,
};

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
        self.client.local_call(STOP_METHOD, json!({}))
    }

    /// 在本地成员上启动一轮测速。
    pub fn bench_start(
        &self,
        target: &str,
        channel: Option<&str>,
    ) -> Result<LocalBenchStarted, ClientError> {
        let params = BenchStartParams {
            target: target.to_owned(),
            channel: channel.map(str::to_owned),
        };
        let params = serde_json::to_value(params).map_err(|_| ClientError::InvalidResponse)?;
        self.client.local_call(BENCH_START_METHOD, params)
    }

    /// 查询一轮本地测速；`run_id` 来自 [`LocalBenchStarted`]。
    pub fn bench_status(&self, run_id: [u8; 4]) -> Result<LocalBenchStatus, ClientError> {
        let params = BenchStatusParams {
            run_id: Hex(run_id),
        };
        let params = serde_json::to_value(params).map_err(|_| ClientError::InvalidResponse)?;
        self.client.local_call(BENCH_STATUS_METHOD, params)
    }
}
