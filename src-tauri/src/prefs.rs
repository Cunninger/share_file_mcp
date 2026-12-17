use std::{
    env,
    ffi::OsStr,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};

pub const LAUNCH_AGENT_LABEL: &str = "com.sharefilemcp.app";
pub const LAUNCH_AGENT_PLIST_NAME: &str = "com.sharefilemcp.app.plist";
pub const PREFERENCES_FILE_NAME: &str = "preferences.json";
pub const BACKGROUND_ARG: &str = "--background";
pub const WINDOWS_RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
pub const WINDOWS_RUN_VALUE_NAME: &str = "ShareFileMCP";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AppPreferences {
    pub launch_at_login: bool,
    pub hide_dock_on_close: bool,
}

#[derive(Clone, Debug)]
enum AutostartBackend {
    LaunchAgentPlist(PathBuf),
    #[cfg(target_os = "windows")]
    WindowsRunRegistry { value_name: String },
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    Noop,
}

#[derive(Clone, Debug)]
pub struct PreferencesManager {
    prefs_file: PathBuf,
    autostart_backend: AutostartBackend,
    executable_path: PathBuf,
    prefs: Arc<Mutex<AppPreferences>>,
}

impl PreferencesManager {
    pub fn load(data_dir: &Path) -> io::Result<Self> {
        let prefs_file = data_dir.join(PREFERENCES_FILE_NAME);
        let executable_path = env::current_exe()?;

        #[cfg(target_os = "macos")]
        {
            let home = env::var_os("HOME").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "HOME environment variable is not set",
                )
            })?;
            let launch_agent_plist = PathBuf::from(home)
                .join("Library")
                .join("LaunchAgents")
                .join(LAUNCH_AGENT_PLIST_NAME);
            Self::load_with_backend(
                prefs_file,
                AutostartBackend::LaunchAgentPlist(launch_agent_plist),
                executable_path,
            )
        }

        #[cfg(target_os = "windows")]
        {
            Self::load_with_backend(
                prefs_file,
                AutostartBackend::WindowsRunRegistry {
                    value_name: WINDOWS_RUN_VALUE_NAME.to_string(),
                },
                executable_path,
            )
        }

        #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
        {
            Self::load_with_backend(prefs_file, AutostartBackend::Noop, executable_path)
        }
    }

    pub fn load_with_paths(
        prefs_file: PathBuf,
        launch_agent_plist: PathBuf,
        executable_path: PathBuf,
    ) -> io::Result<Self> {
        Self::load_with_backend(
            prefs_file,
            AutostartBackend::LaunchAgentPlist(launch_agent_plist),
            executable_path,
        )
    }

    #[cfg(target_os = "windows")]
    pub fn load_with_windows_registry_value(
        prefs_file: PathBuf,
        value_name: String,
        executable_path: PathBuf,
    ) -> io::Result<Self> {
        Self::load_with_backend(
            prefs_file,
            AutostartBackend::WindowsRunRegistry { value_name },
            executable_path,
        )
    }

    fn load_with_backend(
        prefs_file: PathBuf,
        autostart_backend: AutostartBackend,
        executable_path: PathBuf,
    ) -> io::Result<Self> {
        if let Some(parent) = prefs_file.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let initial = match fs::read(&prefs_file) {
            Ok(bytes) => {
                serde_json::from_slice::<AppPreferences>(&bytes).map_err(io::Error::other)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => AppPreferences::default(),
            Err(error) => return Err(error),
        };

        Ok(Self {
            prefs_file,
            autostart_backend,
            executable_path,
            prefs: Arc::new(Mutex::new(initial)),
        })
    }

    pub fn get(&self) -> AppPreferences {
        *self
            .prefs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_launch_at_login(&self, enabled: bool) -> Result<AppPreferences, String> {
        let mut guard = self
            .prefs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        match &self.autostart_backend {
            AutostartBackend::LaunchAgentPlist(launch_agent_plist) => {
                if enabled {
                    let plist_xml = render_launch_agent_plist(&self.executable_path);
                    atomic_write(launch_agent_plist, plist_xml.as_bytes())
                        .map_err(|err| format!("写入开机自动启动配置失败: {err}"))?;
                } else {
                    match fs::remove_file(launch_agent_plist) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => return Err(format!("移除开机自动启动配置失败: {err}")),
                    }
                }
            }
            #[cfg(target_os = "windows")]
            AutostartBackend::WindowsRunRegistry { value_name } => {
                if enabled {
                    let cmd_value = format_windows_run_command(&self.executable_path);
                    let output = crate::updater::hidden_command("reg.exe")
                        .args([
                            "add",
                            WINDOWS_RUN_REG_KEY,
                            "/v",
                            value_name,
                            "/t",
                            "REG_SZ",
                            "/d",
                            &cmd_value,
                            "/f",
                        ])
                        .output()
                        .map_err(|err| format!("写入开机自动启动注册表项失败: {err}"))?;
                    if !output.status.success() {
                        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
                        return Err(format!("写入开机自动启动注册表项失败: {detail}"));
                    }
                } else {
                    let query = crate::updater::hidden_command("reg.exe")
                        .args(["query", WINDOWS_RUN_REG_KEY, "/v", value_name])
                        .output()
                        .map_err(|err| format!("查询开机自动启动注册表项失败: {err}"))?;
                    if query.status.success() {
                        let delete = crate::updater::hidden_command("reg.exe")
                            .args(["delete", WINDOWS_RUN_REG_KEY, "/v", value_name, "/f"])
                            .output()
                            .map_err(|err| format!("移除开机自动启动注册表项失败: {err}"))?;
                        if !delete.status.success() {
                            let detail = String::from_utf8_lossy(&delete.stderr).trim().to_string();
                            return Err(format!("移除开机自动启动注册表项失败: {detail}"));
                        }
                    }
                }
            }
            #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
            AutostartBackend::Noop => {}
        }

        let mut updated = *guard;
        updated.launch_at_login = enabled;
        self.save_preferences(&updated)
            .map_err(|err| format!("保存偏好设置失败: {err}"))?;
        *guard = updated;
        Ok(updated)
    }

    pub fn set_hide_dock_on_close(&self, enabled: bool) -> Result<AppPreferences, String> {
        let mut guard = self
            .prefs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut updated = *guard;
        updated.hide_dock_on_close = enabled;
        self.save_preferences(&updated)
            .map_err(|err| format!("保存偏好设置失败: {err}"))?;
        *guard = updated;
        Ok(updated)
    }

    pub fn launched_in_background() -> bool {
        Self::launched_in_background_from_args(env::args_os())
    }

    pub fn launched_in_background_from_args<I, S>(args: I) -> bool
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        args.into_iter()
            .any(|arg| arg.as_ref() == OsStr::new(BACKGROUND_ARG))
    }

    fn save_preferences(&self, prefs: &AppPreferences) -> io::Result<()> {
        let mut serialized = serde_json::to_vec_pretty(prefs).map_err(io::Error::other)?;
        serialized.push(b'\n');
        atomic_write(&self.prefs_file, &serialized)
    }
}

pub fn format_windows_run_command(executable_path: &Path) -> String {
    format!("\"{}\" {BACKGROUND_ARG}", executable_path.display())
}

fn render_launch_agent_plist(executable_path: &Path) -> String {
    let escaped_exe = xml_escape(&executable_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>{BACKGROUND_ARG}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn temp_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".tmp");
    PathBuf::from(os)
}

fn atomic_write(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_path_for(target);
    let write_result = (|| -> io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_result
}
