//! Apiary 桌面外壳：窗口、单实例与 `window.__apiary` 的命令层。
//!
//! 前端产物由 `apps/apiary` 的 Vite 构建生成；`frontendDist` 指向 `../dist`，
//! `devUrl` 指向 `http://localhost:5174`，两者都由 `tauri.conf.json` 决定。
//!

mod commands;
mod link;
mod network;

use serde_json::json;
use tauri::{AppHandle, Emitter, Manager, Wry};

use commands::AppState;

/// 主窗口标签；窗口状态与单实例聚焦都按它定位。
const MAIN_WINDOW: &str = "main";
/// 连接状态事件的线上名字；前端 `bridge.ts` 订阅同一个名字。
const CONNECTION_EVENT: &str = "tauri://apiary/connection";

fn main() {
    let builder = tauri::Builder::default();

    // 单实例必须最先注册：第二次启动时只把已有窗口带到前台。
    builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            focus_main_window(app);
        }))
        .plugin(tauri_plugin_window_state::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::apiary_rpc,
            commands::apiary_info,
            commands::apiary_join_group,
            commands::apiary_session_user,
            commands::apiary_exit,
            network::apiary_network_create,
            network::apiary_network_member_add,
            network::apiary_package_member,
            network::apiary_network_member_refresh,
            network::apiary_member_join
        ])
        .setup(|app| {
            app.manage(AppState::default_bridge());
            probe_bridge(app.handle().clone());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Apiary 启动失败");
}

/// 启动时探测特权桥，并在后台替换命令层的链路。
///
/// 探测不阻塞窗口创建：先在异步运行时里跑一次短期限探测，成功就把
/// [`AppState`] 换成 [`link::BridgeLink`]，失败就保留带原因的
/// [`commands::UnlinkedNode`]。这样桥缺失时应用照常启动，前端显示「未连接节点」。
fn probe_bridge(app: AppHandle<Wry>) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        match state.reconnect().await {
            Ok(info) => {
                let _ = app.emit(
                    CONNECTION_EVENT,
                    json!({
                        "type": "connected",
                        "payload": { "version": info.version, "socket": info.socket },
                    }),
                );
            }
            Err(error) => {
                let _ = app.emit(
                    CONNECTION_EVENT,
                    json!({
                        "type": "unavailable",
                        "payload": { "code": error.code.as_str(), "message": error.message },
                    }),
                );
            }
        }
    });
}

/// 把已有窗口带到前台；最小化时先还原。
fn focus_main_window(app: &AppHandle<Wry>) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        if window.is_minimized().unwrap_or(false) {
            let _ = window.unminimize();
        }
        let _ = window.show();
        let _ = window.set_focus();
    }
}
