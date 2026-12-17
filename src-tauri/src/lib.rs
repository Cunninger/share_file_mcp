pub mod access_key;
pub mod folders;
pub mod mcp;
pub mod oauth;
pub mod tunnel;
use tauri::{Manager, State};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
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
                oauth,
            )?;
            app.manage(tunnel::TunnelManager::new(
                app_data_dir,
                mcp_server.local_port(),
                allowed_hosts,
            ));
            app.manage(mcp_server);
            app.manage(access_key);
            app.manage(authorized_directories);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_mcp_endpoint,
            get_access_key,
            rotate_access_key,
            list_authorized_directories,
            choose_authorized_directory,
            remove_authorized_directory,
            get_tunnel_status,
            get_self_hosted_tunnel_config,
            start_hosted_tunnel,
            start_self_hosted_tunnel,
            stop_tunnel
        ])
        .build(tauri::generate_context!())
        .expect("error while building Tauri application");
    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            handle.state::<tunnel::TunnelManager>().stop();
            handle.state::<mcp::McpServerState>().shutdown();
        }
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
fn stop_tunnel(state: State<'_, tunnel::TunnelManager>) -> tunnel::TunnelStatus {
    state.stop()
}
