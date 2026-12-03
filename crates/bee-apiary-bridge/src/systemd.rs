//! `apiary.node.start` 与 `apiary.node.lifecycle` 的 systemd 后端。
//!
//! 桥进程以 `bee` 身份调用系统总线上的 `org.freedesktop.systemd1`，所以 polkit 看到
//! 的调用者是桥，而不是发起请求的桌面用户；授权规则按桥的身份判定，见
//! `packaging/polkit/50-bee-apiary.rules`。
//!
//! 选 zbus 的异步 API：桥本身已经在 tokio 运行时里，异步调用不需要额外线程，也用不到
//! 阻塞式代理。`Lifecycle` trait 让测试不必连真实 systemd。

use bee_apiary_core::{Error, ErrorCode, rpc};
use serde_json::{Value, json};
use zbus::zvariant::OwnedObjectPath;

/// 桥管理的单元名。
pub const UNIT: &str = "bee.service";

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";

/// 单元状态快照，字段与 `apiary.node.lifecycle` 的结果一致。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitState {
    /// `systemctl show -p ActiveState`。
    pub active_state: String,
    /// `systemctl show -p SubState`。
    pub sub_state: String,
    /// 服务单元的 `Result`；非服务单元为 `None`。
    pub result: Option<String>,
    /// 主进程 PID；没有主进程时为 `None`。
    pub main_pid: Option<u32>,
}

impl UnitState {
    /// 序列化成生命周期结果。
    pub fn to_json(&self) -> Value {
        json!({
            "active_state": self.active_state,
            "sub_state": self.sub_state,
            "result": self.result,
            "main_pid": self.main_pid,
        })
    }
}

/// systemd 操作；测试用假实现替代真实总线。
pub trait Lifecycle: Send + Sync {
    /// 请求启动单元，返回 systemd 的 job 对象路径。
    fn start(&self) -> impl Future<Output = Result<String, Error>> + Send;

    /// 读取单元状态；systemd 不认识该单元时返回 `NOT_FOUND`。
    fn lifecycle(&self) -> impl Future<Output = Result<UnitState, Error>> + Send;
}

/// 通过系统总线操作 `bee.service` 的实现。
pub struct SystemdUnit {
    unit: String,
}

impl SystemdUnit {
    /// 操作指定单元。
    pub fn new(unit: impl Into<String>) -> Self {
        Self {
            unit: unit.into(),
        }
    }

    /// 操作 `bee.service`。
    pub fn bee() -> Self {
        Self::new(UNIT)
    }
}

impl Lifecycle for SystemdUnit {
    async fn start(&self) -> Result<String, Error> {
        let unit = self.unit.as_str();
        rpc::within_deadline("apiary.node.start", async move {
            let connection = connect().await?;
            let manager = manager(&connection).await?;
            let job: OwnedObjectPath = manager
                .call("StartUnit", &(unit, "replace"))
                .await
                .map_err(dbus_error)?;
            Ok(job.to_string())
        })
        .await?
    }

    async fn lifecycle(&self) -> Result<UnitState, Error> {
        let unit = self.unit.as_str();
        rpc::within_deadline("apiary.node.lifecycle", async move {
            let connection = connect().await?;
            let manager = manager(&connection).await?;
            // LoadUnit 只把单元载入内存、不启动它；未安装的单元在这里就得到
            // NoSuchUnit，正好对应 NOT_FOUND。
            let path: OwnedObjectPath = manager
                .call("LoadUnit", &(unit,))
                .await
                .map_err(dbus_error)?;
            let unit_proxy = zbus::Proxy::new(&connection, SYSTEMD, path.clone(), UNIT_INTERFACE)
                .await
                .map_err(dbus_error)?;
            let active_state: String = unit_proxy
                .get_property("ActiveState")
                .await
                .map_err(dbus_error)?;
            let sub_state: String = unit_proxy
                .get_property("SubState")
                .await
                .map_err(dbus_error)?;
            let service = zbus::Proxy::new(&connection, SYSTEMD, path, SERVICE_INTERFACE)
                .await
                .map_err(dbus_error)?;
            // 非服务单元没有这两个属性；读不到就当作未知，而不是让整个请求失败。
            let result = service.get_property::<String>("Result").await.ok();
            let main_pid = service.get_property::<u32>("MainPID").await.ok();
            Ok(UnitState {
                active_state,
                sub_state,
                result,
                main_pid: main_pid.filter(|pid| *pid != 0),
            })
        })
        .await?
    }
}

/// 连接系统总线。
async fn connect() -> Result<zbus::Connection, Error> {
    zbus::Connection::system().await.map_err(dbus_error)
}

/// 构造 systemd manager 代理。
async fn manager(connection: &zbus::Connection) -> Result<zbus::Proxy<'_>, Error> {
    zbus::Proxy::new(connection, SYSTEMD, MANAGER_PATH, MANAGER)
        .await
        .map_err(dbus_error)
}

/// 把 D-Bus 失败映射成线上错误码。
///
/// 只按错误名分类，不解析消息文本：polkit 拒绝、单元不存在和总线不可达对 GUI 是
/// 三种不同的处置方式。
fn dbus_error(error: zbus::Error) -> Error {
    match &error {
        zbus::Error::MethodError(name, _, _) => {
            let name = name.as_str();
            if name.ends_with("NoSuchUnit") || name.ends_with("UnitNotFound") {
                Error::rejected(ErrorCode::NotFound, "systemd does not know bee.service")
            } else if name.contains("AccessDenied")
                || name.contains("NotAuthorized")
                || name.contains("AuthRequired")
                || name.contains("PolicyKit")
            {
                Error::rejected(
                    ErrorCode::PermissionDenied,
                    "systemd or polkit refused the operation",
                )
            } else {
                Error::rejected(
                    ErrorCode::Internal,
                    format!("systemd call failed: {name}"),
                )
            }
        }
        zbus::Error::InputOutput(_)
        | zbus::Error::Handshake(_)
        | zbus::Error::Address(_)
        | zbus::Error::Failure(_) => Error::rejected(
            ErrorCode::ManagementUnavailable,
            "the system bus is unreachable",
        ),
        _ => Error::rejected(ErrorCode::Internal, "systemd call failed"),
    }
}
