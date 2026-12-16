//! 桌面成员的前台运行参数。
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Host,
    Userspace,
}

pub struct RunOptions<'a> {
    /// 成员配置文件。公共库在 Linux 上也接受成员状态目录。
    pub config: &'a Path,
    pub mode: Mode,
    /// 本地传输策略文件。
    #[cfg(target_os = "linux")]
    pub policy: Option<&'a Path>,
    /// 记录本次启动的阶段时间。
    #[cfg(target_os = "linux")]
    pub trace_startup: bool,
}
