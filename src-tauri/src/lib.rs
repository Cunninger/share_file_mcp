pub mod access_key;
pub mod folders;
pub mod mcp;
pub mod oauth;
pub mod prefs;
pub mod tunnel;
pub mod updater;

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
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        #[cfg(target_os = "windows")]
        let _ = window.set_skip_taskbar(false);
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
            let preferences = prefs::PreferencesManager::load(&app_data_dir)?;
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

            let tunnel_manager = tunnel::TunnelManager::new(
                app_data_dir,
                mcp_server.local_port(),
                allowed_hosts,
            );
            let tunnel_event_handle = app.handle().clone();
            tunnel_manager.set_status_listener(move |status| {
                let _ = tunnel_event_handle.emit("tunnel-changed", status);
            });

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
            let check_update_item =
                MenuItem::with_id(app, "check_update", "检查更新…", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let quit_item =
                MenuItem::with_id(app, "quit", "退出 Share File MCP", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &read_only_item,
                    &disconnect_item,
                    &check_update_item,
                    &separator,
                    &quit_item,
                ],
            )?;

            #[cfg(target_os = "macos")]
            let tray_icon =
                tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))?;
            #[cfg(not(target_os = "macos"))]
            let tray_icon =
                tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
            let tray_read_only_item = read_only_item.clone();
            let tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Share File MCP");
            #[cfg(target_os = "macos")]
            let tray_builder = tray_builder.icon_templated(tray_icon);
            #[cfg(not(target_os = "macos"))]
            let tray_builder = tray_builder
                .icon(tray_icon)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let tauri::tray::TrayIconEvent::Click {
                        button: tauri::tray::MouseButton::Left,
                        button_state: tauri::tray::MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            tray_builder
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
                        app.state::<tunnel::TunnelManager>().stop();
                    }
                    "check_update" => {
                        show_main_window(app);
                        let handle = app.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            if let Ok(info) = updater::check_for_update(env!("CARGO_PKG_VERSION")) {
                                let _ = handle.emit("update-checked", info);
                            }
                        });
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

            if prefs::PreferencesManager::launched_in_background() {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                    #[cfg(target_os = "windows")]
                    if preferences.get().hide_dock_on_close {
                        let _ = window.set_skip_taskbar(true);
                    }
                }
                if preferences.get().hide_dock_on_close {
                    #[cfg(target_os = "macos")]
                    let _ = app
                        .handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }

            app.manage(ReadOnlyTrayItem(read_only_item));
            app.manage(preferences);
            app.manage(tunnel_manager);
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
                if window
                    .app_handle()
                    .state::<prefs::PreferencesManager>()
                    .get()
                    .hide_dock_on_close
                {
                    #[cfg(target_os = "macos")]
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                    #[cfg(target_os = "windows")]
                    if let Some(main_window) = window.app_handle().get_webview_window("main") {
                        let _ = main_window.set_skip_taskbar(true);
                    }
                }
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
            get_cloudflared_status,
            install_cloudflared,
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
            clear_request_logs,
            get_app_preferences,
            set_launch_at_login,
            set_hide_dock_on_close,
            check_app_update,
            download_app_update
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

#[tauri::command]
fn get_cloudflared_status(state: State<'_, tunnel::TunnelManager>) -> tunnel::CloudflaredStatus {
    state.cloudflared_status()
}

#[tauri::command]
async fn install_cloudflared(
    state: State<'_, tunnel::TunnelManager>,
) -> Result<tunnel::CloudflaredStatus, String> {
    let manager = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || manager.install_cloudflared())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
fn get_app_preferences(state: State<'_, prefs::PreferencesManager>) -> prefs::AppPreferences {
    state.get()
}

#[tauri::command]
fn set_launch_at_login(
    enabled: bool,
    app: tauri::AppHandle,
    state: State<'_, prefs::PreferencesManager>,
) -> Result<prefs::AppPreferences, String> {
    let updated = state.set_launch_at_login(enabled)?;
    let _ = app.emit("preferences-changed", updated);
    Ok(updated)
}

#[tauri::command]
fn set_hide_dock_on_close(
    enabled: bool,
    app: tauri::AppHandle,
    state: State<'_, prefs::PreferencesManager>,
) -> Result<prefs::AppPreferences, String> {
    let updated = state.set_hide_dock_on_close(enabled)?;
    #[cfg(target_os = "macos")]
    if let Some(window) = app.get_webview_window("main")
        && !window.is_visible().unwrap_or(true)
    {
        let policy = if enabled {
            tauri::ActivationPolicy::Accessory
        } else {
            tauri::ActivationPolicy::Regular
        };
        let _ = app.set_activation_policy(policy);
    }
    #[cfg(target_os = "windows")]
    if let Some(window) = app.get_webview_window("main") {
        if !enabled {
            let _ = window.set_skip_taskbar(false);
        } else if !window.is_visible().unwrap_or(true) {
            let _ = window.set_skip_taskbar(true);
        }
    }
    let _ = app.emit("preferences-changed", updated);
    Ok(updated)
}

#[tauri::command]
async fn check_app_update() -> Result<updater::UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(|| updater::check_for_update(env!("CARGO_PKG_VERSION")))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn download_app_update(
    asset_url: String,
    asset_name: String,
    sha256_url: Option<String>,
    app: tauri::AppHandle,
) -> Result<updater::UpdateDownloadResult, String> {
    let downloads_dir = app
        .path()
        .download_dir()
        .ok()
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|home| std::path::PathBuf::from(home).join("Downloads"))
        })
        .ok_or_else(|| "无法确定下载目录".to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        updater::download_update(
            &asset_url,
            &asset_name,
            sha256_url.as_deref(),
            &downloads_dir,
            true,
        )
    })
    .await
    .map_err(|error| error.to_string())?
}
