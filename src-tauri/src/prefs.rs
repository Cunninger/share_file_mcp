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

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AppPreferences {
    pub launch_at_login: bool,
    pub hide_dock_on_close: bool,
}

#[derive(Clone, Debug)]
pub struct PreferencesManager {
    prefs_file: PathBuf,
    launch_agent_plist: PathBuf,
    executable_path: PathBuf,
    prefs: Arc<Mutex<AppPreferences>>,
}

impl PreferencesManager {
    pub fn load(data_dir: &Path) -> io::Result<Self> {
        let prefs_file = data_dir.join(PREFERENCES_FILE_NAME);
        let home = env::var_os("HOME").ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "HOME environment variable is not set")
        })?;
        let launch_agent_plist = PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(LAUNCH_AGENT_PLIST_NAME);
        let executable_path = env::current_exe()?;
        Self::load_with_paths(prefs_file, launch_agent_plist, executable_path)
    }

    pub fn load_with_paths(
        prefs_file: PathBuf,
        launch_agent_plist: PathBuf,
        executable_path: PathBuf,
    ) -> io::Result<Self> {
        if let Some(parent) = prefs_file.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let initial = match fs::read(&prefs_file) {
            Ok(bytes) => serde_json::from_slice::<AppPreferences>(&bytes).map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => AppPreferences::default(),
            Err(error) => return Err(error),
        };

        Ok(Self {
            prefs_file,
            launch_agent_plist,
            executable_path,
            prefs: Arc::new(Mutex::new(initial)),
        })
    }

    pub fn get(&self) -> AppPreferences {
        *self.prefs.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_launch_at_login(&self, enabled: bool) -> Result<AppPreferences, String> {
        let mut guard = self
            .prefs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if enabled {
            let plist_xml = render_launch_agent_plist(&self.executable_path);
            atomic_write(&self.launch_agent_plist, plist_xml.as_bytes())
                .map_err(|err| format!("写入开机自动启动配置失败: {err}"))?;
        } else {
            match fs::remove_file(&self.launch_agent_plist) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("移除开机自动启动配置失败: {err}")),
            }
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
