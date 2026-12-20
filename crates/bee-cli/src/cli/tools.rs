use std::{path::PathBuf, process::ExitCode};

#[derive(clap::Subcommand)]
pub(super) enum Command {
    /// 向本机成员提交控制请求。退出码 3 表示被拒绝，4 表示提交后结果未知
    Control {
        socket: PathBuf,
        #[arg(value_name = "command-json")]
        request: String,
        /// 以 JSON 输出原始响应
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn dispatch(command: Command) -> ExitCode {
    match command {
        Command::Control {
            socket,
            request,
            json,
        } => super::endpoint::control(&socket, &request, json),
    }
}
