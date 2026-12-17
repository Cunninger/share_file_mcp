use share_file_mcp_lib::{prefs, updater};

use std::{
    cmp::Ordering,
    env, fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{Mutex, atomic::{AtomicU64, Ordering as AtomicOrdering}},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

use prefs::{
    AppPreferences, BACKGROUND_ARG, LAUNCH_AGENT_LABEL, LAUNCH_AGENT_PLIST_NAME,
    PREFERENCES_FILE_NAME, PreferencesManager, format_windows_run_command,
};
use sha2::{Digest, Sha256};
use updater::{
    ALLOW_FILE_URL_ENV, DEFAULT_RELEASES_URL, DEFAULT_UPDATE_API_URL, GithubReleaseAsset,
    UPDATE_API_URL_ENV, UpdateInfo, check_for_update, check_for_update_with_api_url,
    compare_semver, download_update, is_newer_version, parse_windows_reg_proxy_output,
    sanitize_dmg_asset_name, sanitize_installer_asset_name, select_dmg_asset_for_arch,
    select_installer_asset,
};
use url::Url;

static ENV_LOCK: Mutex<()> = Mutex::new(());
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "share_file_mcp_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ScopedEnvVar {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl ScopedEnvVar {
    fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let previous = env::var_os(key);
        // SAFETY: All environment mutations in this test binary are serialized under `ENV_LOCK`.
        unsafe {
            env::set_var(key, value);
        }
        Self { key, previous }
    }
}

impl Drop for ScopedEnvVar {
    fn drop(&mut self) {
        // SAFETY: All environment mutations in this test binary are serialized under `ENV_LOCK`.
        unsafe {
            match &self.previous {
                Some(prev) => env::set_var(self.key, prev),
                None => env::remove_var(self.key),
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn spawn_single_http_response(status_line: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral HTTP listener");
    let addr = listener.local_addr().expect("listener local_addr");
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    format!("http://{addr}/repos/Cunninger/share_file_mcp/releases/latest")
}

#[test]
fn app_preferences_uses_exact_camel_case_serde() {
    let prefs = AppPreferences {
        launch_at_login: true,
        hide_dock_on_close: true,
    };
    let json = serde_json::to_value(prefs).expect("serialize AppPreferences");
    assert_eq!(json["launchAtLogin"], serde_json::Value::Bool(true));
    assert_eq!(json["hideDockOnClose"], serde_json::Value::Bool(true));

    let parsed: AppPreferences =
        serde_json::from_str(r#"{"launchAtLogin":true}"#).expect("deserialize partial prefs");
    assert_eq!(
        parsed,
        AppPreferences {
            launch_at_login: true,
            hide_dock_on_close: false,
        }
    );
}

#[test]
fn preferences_manager_generates_valid_plist_removes_it_and_persists_across_reload() {
    let tmp = TempTestDir::new("prefs");
    let prefs_file = tmp.path().join("data").join(PREFERENCES_FILE_NAME);
    let plist_file = tmp
        .path()
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCH_AGENT_PLIST_NAME);
    let exe_path = PathBuf::from("/Applications/Bob's Apps & Tools/Share File MCP.app/Contents/MacOS/share-file-mcp");

    let manager = PreferencesManager::load_with_paths(
        prefs_file.clone(),
        plist_file.clone(),
        exe_path,
    )
    .expect("load PreferencesManager");

    assert_eq!(manager.get(), AppPreferences::default());
    assert!(!plist_file.exists());

    // Enable launch at login -> generates valid XML plist + persists JSON atomically.
    let updated = manager
        .set_launch_at_login(true)
        .expect("enable launch at login");
    assert!(updated.launch_at_login);
    assert!(!updated.hide_dock_on_close);
    assert!(plist_file.exists());

    let plist_xml = fs::read_to_string(&plist_file).expect("read generated plist");
    assert!(plist_xml.contains(&format!("<string>{LAUNCH_AGENT_LABEL}</string>")));
    assert!(plist_xml.contains(
        "<string>/Applications/Bob&apos;s Apps &amp; Tools/Share File MCP.app/Contents/MacOS/share-file-mcp</string>"
    ));
    assert!(plist_xml.contains(&format!("<string>{BACKGROUND_ARG}</string>")));
    assert!(plist_xml.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(plist_xml.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));

    // Verify Apple's native plutil accepts the generated plist XML cleanly on macOS.
    #[cfg(target_os = "macos")]
    {
        let plutil_status = Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg("-s")
            .arg(&plist_file)
            .status()
            .expect("run /usr/bin/plutil -lint");
        assert!(
            plutil_status.success(),
            "plutil -lint rejected generated plist"
        );
    }

    // Enable hide_dock_on_close and verify reload persistence.
    let updated = manager
        .set_hide_dock_on_close(true)
        .expect("enable hide dock on close");
    assert_eq!(
        updated,
        AppPreferences {
            launch_at_login: true,
            hide_dock_on_close: true,
        }
    );

    // Ensure no leftover .tmp files exist.
    assert!(!PathBuf::from(format!("{}.tmp", prefs_file.display())).exists());
    assert!(!PathBuf::from(format!("{}.tmp", plist_file.display())).exists());

    let reloaded = PreferencesManager::load_with_paths(
        prefs_file.clone(),
        plist_file.clone(),
        PathBuf::from("/Applications/Share File MCP.app/Contents/MacOS/share-file-mcp"),
    )
    .expect("reload PreferencesManager");
    assert_eq!(
        reloaded.get(),
        AppPreferences {
            launch_at_login: true,
            hide_dock_on_close: true,
        }
    );

    // Disable launch at login -> removes plist; calling a second time when already absent is still Ok.
    let disabled = reloaded
        .set_launch_at_login(false)
        .expect("disable launch at login");
    assert!(!disabled.launch_at_login);
    assert!(disabled.hide_dock_on_close);
    assert!(!plist_file.exists());

    let disabled_again = reloaded
        .set_launch_at_login(false)
        .expect("disable launch at login idempotently");
    assert!(!disabled_again.launch_at_login);
}

#[test]
fn preferences_manager_default_load_and_background_arg_detection() {
    assert!(PreferencesManager::launched_in_background_from_args([
        "/Applications/Share File MCP.app/Contents/MacOS/share-file-mcp",
        "--background"
    ]));
    assert!(PreferencesManager::launched_in_background_from_args([
        "--background"
    ]));
    assert!(!PreferencesManager::launched_in_background_from_args([
        "/Applications/Share File MCP.app/Contents/MacOS/share-file-mcp",
        "--foreground"
    ]));
    assert!(!PreferencesManager::launched_in_background_from_args(
        Vec::<&str>::new()
    ));
    let _ = PreferencesManager::launched_in_background();

    #[cfg(target_os = "macos")]
    {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fake_home = TempTestDir::new("fake_home");
        let data_dir = fake_home.path().join("app_data");
        let _home_env = ScopedEnvVar::set("HOME", fake_home.path());

        let manager = PreferencesManager::load(&data_dir).expect("PreferencesManager::load");
        assert_eq!(manager.get(), AppPreferences::default());
        manager
            .set_launch_at_login(true)
            .expect("write plist under $HOME/Library/LaunchAgents");
        assert!(
            fake_home
                .path()
                .join("Library/LaunchAgents")
                .join(LAUNCH_AGENT_PLIST_NAME)
                .exists()
        );
    }

    #[cfg(target_os = "windows")]
    {
        use prefs::WINDOWS_RUN_REG_KEY;

        let tmp = TempTestDir::new("win_autostart");
        let prefs_file = tmp.path().join(PREFERENCES_FILE_NAME);
        let exe_path = PathBuf::from(r"C:\Program Files\Share File MCP\share-file-mcp.exe");
        let value_name = format!("ShareFileMCP_Test_{}", std::process::id());

        let manager = PreferencesManager::load_with_windows_registry_value(
            prefs_file,
            value_name.clone(),
            exe_path.clone(),
        )
        .expect("load Windows registry PreferencesManager");

        manager
            .set_launch_at_login(true)
            .expect("write Windows HKCU Run value");
        let query = Command::new("reg.exe")
            .args(["query", WINDOWS_RUN_REG_KEY, "/v", &value_name])
            .output()
            .expect("query HKCU Run value");
        assert!(query.status.success());
        let query_stdout = String::from_utf8_lossy(&query.stdout);
        assert!(
            query_stdout.contains(&format_windows_run_command(&exe_path)),
            "unexpected registry output: {query_stdout}"
        );

        manager
            .set_launch_at_login(false)
            .expect("delete Windows HKCU Run value");
        let query_after = Command::new("reg.exe")
            .args(["query", WINDOWS_RUN_REG_KEY, "/v", &value_name])
            .output()
            .expect("query deleted HKCU Run value");
        assert!(!query_after.status.success());

        // Idempotent disable when value is already absent.
        manager
            .set_launch_at_login(false)
            .expect("idempotent disable Windows HKCU Run value");
    }
}

#[test]
fn semver_comparison_handles_releases_and_prereleases_accurately() {
    assert!(DEFAULT_UPDATE_API_URL.starts_with("https://api.github.com/repos/Cunninger/share_file_mcp/"));
    assert!(is_newer_version("0.2.0", "0.1.0").unwrap());
    assert!(is_newer_version("v0.1.1", "0.1.0").unwrap());
    assert!(is_newer_version("0.2.0", "0.2.0-beta.1").unwrap());
    assert!(is_newer_version("0.2.0-beta.1", "0.1.0").unwrap());
    assert!(is_newer_version("0.2.0-beta.10", "0.2.0-beta.2").unwrap());
    assert!(is_newer_version("0.2.0-rc.1", "0.2.0-beta.9").unwrap());

    assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
    assert!(!is_newer_version("v0.1.0+build.42", "0.1.0").unwrap());
    assert!(!is_newer_version("0.1.0", "0.2.0").unwrap());
    assert!(!is_newer_version("0.2.0-beta.1", "0.2.0").unwrap());

    assert_eq!(
        compare_semver("V1.2.3", "1.2.3").unwrap(),
        Ordering::Equal
    );
    assert!(compare_semver("not-a-semver", "0.1.0").is_err());
    assert!(compare_semver("0.1", "0.1.0").is_err());
}

#[test]
fn check_for_update_handles_http_404_no_release_gracefully() {
    let mock_404_url =
        spawn_single_http_response("404 Not Found", r#"{"message":"Not Found"}"#);

    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _api_env = ScopedEnvVar::set(UPDATE_API_URL_ENV, &mock_404_url);

    let info = check_for_update("v0.1.0").expect("404 should return graceful has_update=false");
    assert_eq!(
        info,
        UpdateInfo {
            current_version: "0.1.0".into(),
            latest_version: "0.1.0".into(),
            has_update: false,
            release_url: DEFAULT_RELEASES_URL.into(),
            release_notes: String::new(),
            asset_name: None,
            asset_url: None,
            sha256_url: None,
        }
    );

    // Non-404 HTTP error (e.g. 500) must still return Err.
    let mock_500_url =
        spawn_single_http_response("500 Internal Server Error", r#"{"message":"Server Error"}"#);
    let err = check_for_update_with_api_url("0.1.0", &mock_500_url)
        .expect_err("HTTP 500 should return error");
    assert!(err.contains("500"), "unexpected error: {err}");
}

#[test]
fn dmg_arch_selection_and_file_fixture_update_flow_with_sha256_verification() {
    let sample_assets = vec![
        GithubReleaseAsset {
            name: "SHA256SUMS.txt".into(),
            browser_download_url:
                "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/SHA256SUMS.txt"
                    .into(),
        },
        GithubReleaseAsset {
            name: "Share.File.MCP_0.2.0_x64.dmg".into(),
            browser_download_url:
                "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_x64.dmg"
                    .into(),
        },
        GithubReleaseAsset {
            name: "Share.File.MCP_0.2.0_aarch64.dmg".into(),
            browser_download_url:
                "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_aarch64.dmg"
                    .into(),
        },
    ];

    assert_eq!(
        select_dmg_asset_for_arch(&sample_assets, "aarch64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_aarch64.dmg"
    );
    assert_eq!(
        select_dmg_asset_for_arch(&sample_assets, "x86_64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_x64.dmg"
    );

    let universal_only = vec![GithubReleaseAsset {
        name: "Share.File.MCP_0.2.0_universal.dmg".into(),
        browser_download_url:
            "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_universal.dmg"
                .into(),
    }];
    assert_eq!(
        select_dmg_asset_for_arch(&universal_only, "aarch64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_universal.dmg"
    );
    assert_eq!(
        select_dmg_asset_for_arch(&universal_only, "x86_64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_universal.dmg"
    );

    // Prepare file:// fixtures for end-to-end check_for_update + download_update verification.
    let tmp = TempTestDir::new("updater");
    let fixtures_dir = tmp.path().join("fixtures");
    let downloads_dir = tmp.path().join("downloads");
    fs::create_dir_all(&fixtures_dir).unwrap();

    let arm_dmg_name = "Share.File.MCP_0.2.0_aarch64.dmg";
    let x64_dmg_name = "Share.File.MCP_0.2.0_x64.dmg";
    let win_setup_name = "Share.File.MCP_0.2.0_x64-setup.exe";
    let arm_bytes: &[u8] = b"fake-aarch64-dmg-binary-payload-v0.2.0";
    let x64_bytes: &[u8] = b"fake-x86_64-dmg-binary-payload-v0.2.0";
    let win_setup_bytes: &[u8] = b"fake-windows-x64-nsis-setup-payload-v0.2.0";

    let arm_fixture = fixtures_dir.join(arm_dmg_name);
    let x64_fixture = fixtures_dir.join(x64_dmg_name);
    let win_setup_fixture = fixtures_dir.join(win_setup_name);
    fs::write(&arm_fixture, arm_bytes).unwrap();
    fs::write(&x64_fixture, x64_bytes).unwrap();
    fs::write(&win_setup_fixture, win_setup_bytes).unwrap();

    let sums_content = format!(
        "{}  {}\n{}  {}\n{}  {}\n",
        sha256_hex(arm_bytes),
        arm_dmg_name,
        sha256_hex(x64_bytes),
        x64_dmg_name,
        sha256_hex(win_setup_bytes),
        win_setup_name,
    );
    let sums_fixture = fixtures_dir.join("SHA256SUMS.txt");
    fs::write(&sums_fixture, sums_content).unwrap();

    let arm_url = Url::from_file_path(&arm_fixture).unwrap().to_string();
    let x64_url = Url::from_file_path(&x64_fixture).unwrap().to_string();
    let win_setup_url = Url::from_file_path(&win_setup_fixture).unwrap().to_string();
    let sums_url = Url::from_file_path(&sums_fixture).unwrap().to_string();

    let release_json = serde_json::json!({
        "tag_name": "v0.2.0",
        "html_url": "https://github.com/Cunninger/share_file_mcp/releases/tag/v0.2.0",
        "body": "## 更新内容\n- 支持开机自动启动\n- 支持应用内 SHA-256 校验更新",
        "assets": [
            { "name": arm_dmg_name, "browser_download_url": arm_url },
            { "name": x64_dmg_name, "browser_download_url": x64_url },
            { "name": win_setup_name, "browser_download_url": win_setup_url },
            { "name": "SHA256SUMS.txt", "browser_download_url": sums_url }
        ]
    });
    let release_json_path = fixtures_dir.join("latest.json");
    fs::write(
        &release_json_path,
        serde_json::to_vec_pretty(&release_json).unwrap(),
    )
    .unwrap();
    let release_api_url = Url::from_file_path(&release_json_path).unwrap().to_string();

    // 1. Newer release detected
    let info =
        check_for_update_with_api_url("0.1.0", &release_api_url).expect("check_for_update_with_api_url");
    assert!(info.has_update);
    assert_eq!(info.current_version, "0.1.0");
    assert_eq!(info.latest_version, "0.2.0");
    assert!(info.release_notes.contains("SHA-256"));
    let (expected_host_asset, expected_bytes): (&str, &[u8]) = if cfg!(target_os = "windows") {
        (win_setup_name, win_setup_bytes)
    } else if cfg!(target_arch = "aarch64") {
        (arm_dmg_name, arm_bytes)
    } else {
        (x64_dmg_name, x64_bytes)
    };
    assert_eq!(info.asset_name.as_deref(), Some(expected_host_asset));
    assert_eq!(info.sha256_url.as_deref(), Some(sums_url.as_str()));

    // Equal version -> has_update == false
    let up_to_date = check_for_update_with_api_url("0.2.0", &release_api_url)
        .expect("equal version check");
    assert!(!up_to_date.has_update);

    // 2. Valid SHA-256 verified download succeeds (enable file:// test hook under ENV_LOCK)
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _allow_file = ScopedEnvVar::set(ALLOW_FILE_URL_ENV, "1");
    let dl_result = download_update(
        info.asset_url.as_deref().unwrap(),
        info.asset_name.as_deref().unwrap(),
        info.sha256_url.as_deref(),
        &downloads_dir,
        false,
    )
    .expect("verified download should succeed");

    assert!(dl_result.sha256_verified);
    let saved_path = PathBuf::from(&dl_result.file_path);
    assert_eq!(saved_path, downloads_dir.join(expected_host_asset));
    assert!(saved_path.exists());
    assert!(!downloads_dir.join(format!("{expected_host_asset}.part")).exists());
    assert_eq!(fs::read(&saved_path).unwrap(), expected_bytes);

    // 3. Tampered installer payload MUST be rejected and .part file deleted!
    let tampered_dir = tmp.path().join("downloads_tampered");
    fs::write(&arm_fixture, b"TAMPERED-MALICIOUS-INSTALLER-CONTENT").unwrap();
    fs::write(&x64_fixture, b"TAMPERED-MALICIOUS-INSTALLER-CONTENT").unwrap();
    fs::write(&win_setup_fixture, b"TAMPERED-MALICIOUS-INSTALLER-CONTENT").unwrap();

    let tamper_err = download_update(
        info.asset_url.as_deref().unwrap(),
        info.asset_name.as_deref().unwrap(),
        info.sha256_url.as_deref(),
        &tampered_dir,
        false,
    )
    .expect_err("tampered payload must fail SHA-256 verification");

    assert_eq!(tamper_err, "安装包 SHA-256 校验失败，已取消更新");
    assert!(!tampered_dir.join(expected_host_asset).exists());
    assert!(!tampered_dir.join(format!("{expected_host_asset}.part")).exists());

    // 4. Download without sha256_url sets sha256_verified = false
    let unverified_dir = tmp.path().join("downloads_unverified");
    let unverified_res = download_update(
        info.asset_url.as_deref().unwrap(),
        info.asset_name.as_deref().unwrap(),
        None,
        &unverified_dir,
        false,
    )
    .expect("download without sha256_url");
    assert!(!unverified_res.sha256_verified);
    assert!(PathBuf::from(&unverified_res.file_path).exists());
}

#[test]
fn download_update_enforces_filename_sanitization_and_url_allowlist() {
    assert_eq!(
        sanitize_dmg_asset_name("releases/Share.File.MCP_0.2.0_aarch64.dmg").unwrap(),
        "Share.File.MCP_0.2.0_aarch64.dmg"
    );
    assert!(sanitize_dmg_asset_name("").is_err());
    assert!(sanitize_dmg_asset_name("..").is_err());
    assert!(sanitize_dmg_asset_name("../evil.dmg").is_err());
    assert!(sanitize_dmg_asset_name(".dmg").is_err());
    assert!(sanitize_dmg_asset_name("Share.File.MCP.pkg").is_err());

    let tmp = TempTestDir::new("url_security");
    let err = download_update(
        "https://evil.example.com/Share.File.MCP_0.2.0.dmg",
        "Share.File.MCP_0.2.0.dmg",
        None,
        tmp.path(),
        false,
    )
    .expect_err("untrusted domain must be rejected");
    assert!(err.contains("不受信任"));

    let err = download_update(
        "https://github.com/AnotherOwner/other_repo/releases/download/v1/app.dmg",
        "app.dmg",
        None,
        tmp.path(),
        false,
    )
    .expect_err("other GitHub repo must be rejected");
    assert!(err.contains("不受信任"));

    // Verify file:// is rejected when SHARE_FILE_MCP_UPDATE_ALLOW_FILE_URL=0 (simulating production).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _disallow_file = ScopedEnvVar::set(ALLOW_FILE_URL_ENV, "0");
    let err = download_update(
        "file:///tmp/Share.File.MCP_0.2.0.dmg",
        "Share.File.MCP_0.2.0.dmg",
        None,
        tmp.path(),
        false,
    )
    .expect_err("file:// must be rejected when disabled");
    assert!(err.contains("不受信任"));
}

#[test]
fn windows_proxy_parser_installer_asset_selector_and_autostart_command_formatting() {
    // 1. Windows HKCU Internet Settings proxy output parsing & injection defense
    let single_proxy = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    MigrateProxy    REG_DWORD    0x1
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    127.0.0.1:7897
    ProxyOverride    REG_SZ    localhost;127.*;<local>
"#;
    assert_eq!(
        parse_windows_reg_proxy_output(single_proxy).as_deref(),
        Some("http://127.0.0.1:7897")
    );

    let ipv6_and_socks = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    0x00000001
    ProxyServer    REG_SZ    socks5://[::1]:10808
"#;
    assert_eq!(
        parse_windows_reg_proxy_output(ipv6_and_socks).as_deref(),
        Some("socks5h://[::1]:10808")
    );

    let protocol_map = r#"
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings
    ProxyEnable    REG_DWORD    1
    ProxyServer    REG_SZ    http=127.0.0.1:7890;https=127.0.0.1:7897;socks=127.0.0.1:7891
"#;
    assert_eq!(
        parse_windows_reg_proxy_output(protocol_map).as_deref(),
        Some("http://127.0.0.1:7897")
    );

    let socks_only_map = r#"
    ProxyEnable    REG_DWORD    0x1
    ProxyServer    REG_SZ    socks=127.0.0.1:1080
"#;
    assert_eq!(
        parse_windows_reg_proxy_output(socks_only_map).as_deref(),
        Some("socks5h://127.0.0.1:1080")
    );

    let disabled_proxy = r#"
    ProxyEnable    REG_DWORD    0x0
    ProxyServer    REG_SZ    127.0.0.1:7897
"#;
    assert_eq!(parse_windows_reg_proxy_output(disabled_proxy), None);

    for malicious in [
        "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    -oEvil:7897\n",
        "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:7897 --config evil\n",
        "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    user@127.0.0.1:7897\n",
        "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:0\n",
        "    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    127.0.0.1:99999\n",
    ] {
        assert_eq!(
            parse_windows_reg_proxy_output(malicious),
            None,
            "malicious proxy value must be rejected: {malicious}"
        );
    }

    // 2. Cross-platform installer asset selection & filename sanitization
    let assets = vec![
        GithubReleaseAsset {
            name: "SHA256SUMS.txt".into(),
            browser_download_url: "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/SHA256SUMS.txt".into(),
        },
        GithubReleaseAsset {
            name: "Share.File.MCP_0.2.0_aarch64.dmg".into(),
            browser_download_url: "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_aarch64.dmg".into(),
        },
        GithubReleaseAsset {
            name: "Share.File.MCP_0.2.0_x64.msi".into(),
            browser_download_url: "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_x64.msi".into(),
        },
        GithubReleaseAsset {
            name: "Share.File.MCP_0.2.0_x64-setup.exe".into(),
            browser_download_url: "https://github.com/Cunninger/share_file_mcp/releases/download/v0.2.0/Share.File.MCP_0.2.0_x64-setup.exe".into(),
        },
    ];

    assert_eq!(
        select_installer_asset(&assets, "windows", "x86_64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_x64-setup.exe"
    );
    assert_eq!(
        select_installer_asset(&assets, "macos", "aarch64")
            .unwrap()
            .name,
        "Share.File.MCP_0.2.0_aarch64.dmg"
    );
    assert_eq!(select_installer_asset(&assets, "linux", "x86_64"), None);

    assert_eq!(
        sanitize_installer_asset_name(r"releases\Share.File.MCP_0.2.0_x64-setup.exe").unwrap(),
        "Share.File.MCP_0.2.0_x64-setup.exe"
    );
    assert_eq!(
        sanitize_installer_asset_name("Share.File.MCP_0.2.0_x64.msi").unwrap(),
        "Share.File.MCP_0.2.0_x64.msi"
    );
    assert_eq!(
        sanitize_installer_asset_name("Share.File.MCP_0.2.0_aarch64.dmg").unwrap(),
        "Share.File.MCP_0.2.0_aarch64.dmg"
    );
    for invalid in [
        "",
        "..",
        "../Share.File.MCP_0.2.0_x64-setup.exe",
        "..\\evil.exe",
        ".exe",
        ".hidden.exe",
        "evil.bat",
        "evil.cmd",
        "evil.ps1",
        "evil.exe\0.txt",
    ] {
        assert!(
            sanitize_installer_asset_name(invalid).is_err(),
            "expected invalid installer filename to fail: {invalid:?}"
        );
    }

    // 3. Windows HKCU Run command formatting quotes executable paths with spaces
    assert_eq!(
        format_windows_run_command(Path::new(
            r"C:\Users\Alice\AppData\Local\Programs\Share File MCP\share-file-mcp.exe"
        )),
        "\"C:\\Users\\Alice\\AppData\\Local\\Programs\\Share File MCP\\share-file-mcp.exe\" --background"
    );
}
