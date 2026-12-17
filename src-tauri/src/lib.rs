pub mod access_key;
pub mod folders;
pub mod mcp;
pub mod oauth;
pub mod tunnel;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tauri::{
    Emitter, Manager, State,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
};

struct ExitState(Arc<AtomicBool>);
struct ReadOnlyTrayItem(CheckMenuItem<tauri::Wry>);

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let quitting = Arc::new(AtomicBool::new(false));
    let window_quitting = quitting.clone();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(ExitState(quitting))
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir()?;
            let settings_path = app_data_dir.join("settings.json");
            let authorized_directories = folders::AuthorizedDirectories::load(settings_path)?;
            let access_key = access_key::AccessKeyManager::load()?;
            let oauth = oauth::OAuthManager::load(&app_data_dir)?;
            let allowed_hosts = mcp::RemoteHostAllowlist::default();
            let mcp_server = mcp::start_with_oauth(
                access_key.state(),
                authorized_directories.clone(),
                allowed_hosts.clone(),
                oauth.clone(),
            )?;

            let open_item = MenuItem::with_id(app, "open", "打开主窗口", true, None::<&str>)?;
            let read_only_item = CheckMenuItem::with_id(
                app,
                "read_only",
                "只读保护模式",
                true,
                authorized_directories.is_read_only(),
                None::<&str>,
            )?;
            let disconnect_item =
                MenuItem::with_id(app, "disconnect", "断开远程隧道", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let quit_item =
                MenuItem::with_id(app, "quit", "退出 Share File MCP", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &read_only_item,
                    &disconnect_item,
                    &separator,
                    &quit_item,
                ],
            )?;

            let tray_icon =
                tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))?;
            let tray_read_only_item = read_only_item.clone();
            TrayIconBuilder::new()
                .icon_templated(tray_icon)
                .menu(&menu)
                .tooltip("Share File MCP")
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "open" => show_main_window(app),
                    "read_only" => {
                        if let Ok(checked) = tray_read_only_item.is_checked() {
                            let dirs = app.state::<folders::AuthorizedDirectories>();
                            match dirs.set_read_only(checked) {
                                Ok(saved) => {
                                    let _ = tray_read_only_item.set_checked(saved);
                                    let _ = app.emit("read-only-changed", saved);
                                }
                                Err(_) => {
                                    let _ = tray_read_only_item.set_checked(dirs.is_read_only());
                                }
                            }
                        }
                    }
                    "disconnect" => {
                        let status = app.state::<tunnel::TunnelManager>().stop();
                        let _ = app.emit("tunnel-changed", status);
                    }
                    "quit" => {
                        app.state::<ExitState>().0.store(true, Ordering::SeqCst);
                        app.state::<tunnel::TunnelManager>().stop();
                        app.state::<mcp::McpServerState>().shutdown();
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            app.manage(ReadOnlyTrayItem(read_only_item));
            app.manage(tunnel::TunnelManager::new(
                app_data_dir,
                mcp_server.local_port(),
                allowed_hosts,
            ));
            app.manage(mcp_server);
            app.manage(oauth);
            app.manage(access_key);
            app.manage(authorized_directories);
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event
                && !window_quitting.load(Ordering::SeqCst)
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_mcp_endpoint,
            get_access_key,
            rotate_access_key,
            list_authorized_directories,
            choose_authorized_directory,
            remove_authorized_directory,
            get_read_only_mode,
            set_read_only_mode,
            get_tunnel_status,
            get_self_hosted_tunnel_config,
            start_hosted_tunnel,
            start_self_hosted_tunnel,
            start_cloudflare_quick_tunnel,
            start_cloudflare_named_tunnel,
            get_cloudflare_named_config,
            stop_tunnel,
            list_oauth_clients,
            revoke_oauth_client,
            revoke_all_oauth_clients,
            get_request_logs,
            clear_request_logs
        ])
        .build(tauri::generate_context!())
        .expect("error while building Tauri application");
    app.run(|handle, event| match event {
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                show_main_window(handle);
            }
        }
        tauri::RunEvent::Exit => {
            handle.state::<tunnel::TunnelManager>().stop();
            handle.state::<mcp::McpServerState>().shutdown();
        }
        _ => {}
    });
}

#[tauri::command]
fn get_mcp_endpoint(state: tauri::State<'_, mcp::McpServerState>) -> String {
    state.endpoint().to_string()
}

#[tauri::command]
fn get_access_key(state: State<'_, access_key::AccessKeyManager>) -> String {
    state.current()
}

#[tauri::command]
fn rotate_access_key(state: State<'_, access_key::AccessKeyManager>) -> Result<String, String> {
    state.rotate().map_err(|error| error.to_string())
}

#[tauri::command]
fn list_authorized_directories(state: State<'_, folders::AuthorizedDirectories>) -> Vec<String> {
    state.list()
}

#[tauri::command]
async fn choose_authorized_directory(
    state: State<'_, folders::AuthorizedDirectories>,
) -> Result<Vec<String>, String> {
    let Some(folder) = rfd::AsyncFileDialog::new()
        .set_title("选择要授权的文件夹")
        .pick_folder()
        .await
    else {
        return Ok(state.list());
    };

    state.add(folder.path()).map_err(|error| error.to_string())
}

#[tauri::command]
fn remove_authorized_directory(
    path: String,
    state: State<'_, folders::AuthorizedDirectories>,
) -> Result<Vec<String>, String> {
    state.remove(&path).map_err(|error| error.to_string())
}

#[tauri::command]
fn get_read_only_mode(state: State<'_, folders::AuthorizedDirectories>) -> bool {
    state.is_read_only()
}

#[tauri::command]
fn set_read_only_mode(
    read_only: bool,
    app: tauri::AppHandle,
    state: State<'_, folders::AuthorizedDirectories>,
    tray_item: State<'_, ReadOnlyTrayItem>,
) -> Result<bool, String> {
    let saved = state
        .set_read_only(read_only)
        .map_err(|error| error.to_string())?;
    let _ = tray_item.0.set_checked(saved);
    let _ = app.emit("read-only-changed", saved);
    Ok(saved)
}

#[tauri::command]
fn get_tunnel_status(state: State<'_, tunnel::TunnelManager>) -> tunnel::TunnelStatus {
    state.status()
}

#[tauri::command]
fn get_self_hosted_tunnel_config(
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::SelfHostedTunnelConfig, String> {
    state.self_hosted_config()
}

#[tauri::command]
async fn start_hosted_tunnel(
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::TunnelStatus, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || manager.start_hosted())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn start_self_hosted_tunnel(
    config: tunnel::SelfHostedTunnelConfig,
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::TunnelStatus, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || manager.start_self_hosted(config))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn start_cloudflare_quick_tunnel(
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::TunnelStatus, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || manager.start_cloudflare_quick())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn start_cloudflare_named_tunnel(
    config: tunnel::CloudflareNamedInput,
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::TunnelStatus, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || manager.start_cloudflare_named(config))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
fn get_cloudflare_named_config(
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::CloudflareNamedConfigView, String> {
    state.cloudflare_named_config()
}

#[tauri::command]
fn stop_tunnel(state: State<'_, tunnel::TunnelManager>) -> tunnel::TunnelStatus {
    state.stop()
}

#[tauri::command]
fn list_oauth_clients(state: State<'_, oauth::OAuthManager>) -> Vec<oauth::OAuthClientSummary> {
    state.list_clients()
}

#[tauri::command]
fn revoke_oauth_client(
    client_id: String,
    state: State<'_, oauth::OAuthManager>,
) -> Result<bool, String> {
    state.revoke_client(&client_id)
}

#[tauri::command]
fn revoke_all_oauth_clients(state: State<'_, oauth::OAuthManager>) -> Result<usize, String> {
    state.revoke_all_clients()
}

#[tauri::command]
fn get_request_logs(
    limit: Option<usize>,
    state: State<'_, mcp::McpServerState>,
) -> Vec<mcp::RequestLogEntry> {
    state.recent_requests(limit.unwrap_or(50))
}

#[tauri::command]
fn clear_request_logs(state: State<'_, mcp::McpServerState>) -> Result<(), String> {
    state.clear_request_logs().map_err(|error| error.to_string())
}
