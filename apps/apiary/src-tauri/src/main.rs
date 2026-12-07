//! Apiary 桌面外壳：窗口、菜单、单实例与 `window.__apiary` 的命令层。
//!
//! 前端产物由 `apps/apiary` 的 Vite 构建生成；`frontendDist` 指向 `../dist`，
//! `devUrl` 指向 `http://localhost:5174`，两者都由 `tauri.conf.json` 决定。
//!
//! 窗口保留系统装饰，因为前端顶栏没有最小化/最大化的自绘控件：去掉装饰会让
//! 窗口无法用边框缩放、也没有关闭按钮。设计稿的自绘顶栏仍可拖动——页面加载后
//! 由 [`mark_drag_region`] 给它加上 `data-tauri-drag-region="deep"`，Tauri 自带的
//! 拖动脚本负责移动窗口和双击最大化，按钮等可交互元素会自动排除。

mod commands;
mod link;
mod network;

use std::sync::Mutex;

use serde_json::json;
use tauri::menu::{AboutMetadata, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Emitter, Manager, Webview, WebviewWindow, Wry};

use commands::AppState;

/// 主窗口标签；窗口状态与单实例聚焦都按它定位。
const MAIN_WINDOW: &str = "main";
/// 连接状态事件的线上名字；前端 `bridge.ts` 订阅同一个名字。
const CONNECTION_EVENT: &str = "tauri://apiary/connection";
/// 缩放档位步长。
const ZOOM_STEP: f64 = 0.1;
/// 缩放下限与上限，避免缩到不可读或大到只剩几个字。
const ZOOM_MIN: f64 = 0.5;
const ZOOM_MAX: f64 = 2.0;

/// 菜单项 id；在 `on_menu_event` 里按 id 分派。
mod menu_ids {
    pub const QUIT: &str = "quit";
    pub const RELOAD: &str = "reload";
    pub const ACTUAL_SIZE: &str = "actual-size";
    pub const ZOOM_IN: &str = "zoom-in";
    pub const ZOOM_OUT: &str = "zoom-out";
}

/// 页面缩放比例。菜单的放大/缩小/实际大小都改它，避免从 JS 反向查询。
struct Zoom {
    factor: Mutex<f64>,
}

impl Zoom {
    fn new() -> Self {
        Self {
            factor: Mutex::new(1.0),
        }
    }
}

/// 给自绘顶栏补上 `data-tauri-drag-region="deep"`。
///
/// 前端骨架的顶栏是页面内的 `header`，不能用配置声明拖拽区；React 挂载是异步的，
/// 所以这里用 `MutationObserver` 等到顶栏出现再标记，只标记一次。
fn mark_drag_region(webview: &Webview<Wry>) {
    let _ = webview.eval(
        r#"
        (() => {
          const mark = () => {
            // 顶栏是内容区之外的第一个 header，页面内的 header 不算。
            const bar = [...document.querySelectorAll('header')].find(
              (node) => !node.closest('main'),
            )
            if (!bar || bar.hasAttribute('data-tauri-drag-region')) return false
            bar.setAttribute('data-tauri-drag-region', 'deep')
            return true
          }
          if (mark()) return
          const observer = new MutationObserver(() => {
            if (mark()) observer.disconnect()
          })
          observer.observe(document.documentElement, { childList: true, subtree: true })
          window.addEventListener('pagehide', () => observer.disconnect(), { once: true })
        })()
        "#,
    );
}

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
        .menu(build_menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            menu_ids::QUIT => app.exit(0),
            menu_ids::RELOAD => with_main_window(app, WebviewWindow::reload),
            menu_ids::ACTUAL_SIZE => apply_zoom(app, 1.0),
            menu_ids::ZOOM_IN => apply_zoom(app, zoom_factor(app) + ZOOM_STEP),
            menu_ids::ZOOM_OUT => apply_zoom(app, zoom_factor(app) - ZOOM_STEP),
            _ => {}
        })
        .on_page_load(|webview, payload| {
            if payload.event() == PageLoadEvent::Finished {
                mark_drag_region(webview);
            }
        })
        .setup(|app| {
            app.manage(AppState::default_bridge());
            app.manage(Zoom::new());
            probe_bridge(app.handle().clone());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Apiary 启动失败");
}

/// 文件 / 编辑 / 视图 / 帮助 四个菜单。
///
/// 编辑菜单的复制、粘贴、全选用预定义项，由 GTK 直接作用在焦点控件上。
/// 退出在 Linux 上没有预定义实现，改用普通菜单项自己处理。
fn build_menu(app: &AppHandle<Wry>) -> tauri::Result<Menu<Wry>> {
    let quit = MenuItem::with_id(app, menu_ids::QUIT, "退出", true, Some("CmdOrCtrl+Q"))?;
    let file = Submenu::with_items(app, "文件", true, &[&quit])?;

    let copy = PredefinedMenuItem::copy(app, Some("复制"))?;
    let paste = PredefinedMenuItem::paste(app, Some("粘贴"))?;
    let select_all = PredefinedMenuItem::select_all(app, Some("全选"))?;
    let edit = Submenu::with_items(app, "编辑", true, &[&copy, &paste, &select_all])?;

    let reload = MenuItem::with_id(app, menu_ids::RELOAD, "重新加载", true, Some("CmdOrCtrl+R"))?;
    let actual = MenuItem::with_id(
        app,
        menu_ids::ACTUAL_SIZE,
        "实际大小",
        true,
        Some("CmdOrCtrl+0"),
    )?;
    let zoom_in = MenuItem::with_id(
        app,
        menu_ids::ZOOM_IN,
        "放大",
        true,
        Some("CmdOrCtrl+Equal"),
    )?;
    let zoom_out = MenuItem::with_id(app, menu_ids::ZOOM_OUT, "缩小", true, Some("CmdOrCtrl+-"))?;
    let divider = PredefinedMenuItem::separator(app)?;
    let view = Submenu::with_items(
        app,
        "视图",
        true,
        &[&reload, &divider, &actual, &zoom_in, &zoom_out],
    )?;

    let about = PredefinedMenuItem::about(app, Some("关于 Apiary"), Some(about_metadata(app)))?;
    let help = Submenu::with_items(app, "帮助", true, &[&about])?;

    Menu::with_items(app, &[&file, &edit, &view, &help])
}

/// 关于对话框的元数据；版本取自 Cargo 包信息。
fn about_metadata(app: &AppHandle<Wry>) -> AboutMetadata<'static> {
    AboutMetadata {
        name: Some("Apiary".to_owned()),
        version: Some(app.package_info().version.to_string()),
        comments: Some("bee mesh 的图形管理端".to_owned()),
        license: Some("GPL-3.0-only".to_owned()),
        ..AboutMetadata::default()
    }
}

/// 在主窗口上执行一个动作，窗口已关闭时静默忽略。
fn with_main_window<F>(app: &AppHandle<Wry>, action: F)
where
    F: FnOnce(&WebviewWindow<Wry>) -> tauri::Result<()>,
{
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = action(&window);
    }
}

/// 当前缩放比例。
fn zoom_factor(app: &AppHandle<Wry>) -> f64 {
    app.state::<Zoom>()
        .factor
        .lock()
        .map(|factor| *factor)
        .unwrap_or(1.0)
}

/// 把缩放比例夹在上下限内并应用。
fn apply_zoom(app: &AppHandle<Wry>, requested: f64) {
    let factor = requested.clamp(ZOOM_MIN, ZOOM_MAX);
    if let Ok(mut current) = app.state::<Zoom>().factor.lock() {
        *current = factor;
    }
    with_main_window(app, |window| window.set_zoom(factor));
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
