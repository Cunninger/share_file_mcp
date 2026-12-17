use std::{
    cmp::Ordering,
    env,
    ffi::OsStr,
    fs,
    io::Read,
    net::Ipv6Addr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_UPDATE_API_URL: &str =
    "https://api.github.com/repos/Cunninger/share_file_mcp/releases/latest";
pub const DEFAULT_RELEASES_URL: &str = "https://github.com/Cunninger/share_file_mcp/releases";
pub const UPDATE_API_URL_ENV: &str = "SHARE_FILE_MCP_UPDATE_API_URL";
pub const ALLOW_FILE_URL_ENV: &str = "SHARE_FILE_MCP_UPDATE_ALLOW_FILE_URL";

const ALLOWED_HTTPS_PREFIXES: &[&str] = &[
    "https://github.com/Cunninger/share_file_mcp/",
    "https://objects.githubusercontent.com/",
];
const SHA256_MISMATCH_ERROR: &str = "安装包 SHA-256 校验失败，已取消更新";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub sha256_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadResult {
    pub file_path: String,
    pub sha256_verified: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubReleaseAsset>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct GithubReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

pub fn check_for_update(current_version: &str) -> Result<UpdateInfo, String> {
    let api_url = env::var(UPDATE_API_URL_ENV)
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_API_URL.to_string());
    check_for_update_with_api_url(current_version, &api_url)
}

pub fn check_for_update_with_api_url(
    current_version: &str,
    api_url: &str,
) -> Result<UpdateInfo, String> {
    let normalized_current = normalize_version(current_version);
    if normalized_current.is_empty() {
        return Err("当前版本号不能为空".into());
    }
    // Validate current_version is parseable SemVer upfront.
    let current_semver = SemVer::parse(&normalized_current)?;

    if api_url.is_empty() || api_url.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err("更新检查地址无效".into());
    }

    let output = fetch_update_api_response(api_url)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("退出码 {:?}", output.status.code())
        } else {
            stderr
        };
        return Err(format!("检查更新网络请求失败: {detail}"));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| format!("更新响应包含无效 UTF-8 数据: {err}"))?;
    let (body_str, status_str) = stdout
        .rsplit_once('\n')
        .ok_or_else(|| "无法解析更新响应状态码".to_string())?;
    let http_code: u16 = status_str
        .trim()
        .parse()
        .map_err(|_| format!("无效的 HTTP 状态码: {}", status_str.trim()))?;

    if http_code == 404 {
        return Ok(UpdateInfo {
            current_version: normalized_current.clone(),
            latest_version: normalized_current,
            has_update: false,
            release_url: DEFAULT_RELEASES_URL.to_string(),
            release_notes: String::new(),
            asset_name: None,
            asset_url: None,
            sha256_url: None,
        });
    }

    let is_file_response = api_url.starts_with("file://") && http_code == 0;
    if !is_file_response && !(200..300).contains(&http_code) {
        return Err(format!("检查更新失败（HTTP {http_code}）"));
    }

    let release: GithubReleaseResponse = serde_json::from_str(body_str)
        .map_err(|err| format!("解析 GitHub Release 响应失败: {err}"))?;

    let latest_version = normalize_version(&release.tag_name);
    if latest_version.is_empty() {
        return Err("GitHub Release 缺少有效的 tag_name".into());
    }
    let latest_semver = SemVer::parse(&latest_version)?;
    let has_update = latest_semver > current_semver;

    let release_url = if release.html_url.trim().is_empty() {
        DEFAULT_RELEASES_URL.to_string()
    } else {
        release.html_url.trim().to_string()
    };
    let release_notes = release.body.unwrap_or_default();

    let selected_asset =
        select_installer_asset(&release.assets, env::consts::OS, current_target_arch());
    let sha256_url = release
        .assets
        .iter()
        .find(|asset| asset.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .map(|asset| asset.browser_download_url.clone());

    Ok(UpdateInfo {
        current_version: normalized_current,
        latest_version,
        has_update,
        release_url,
        release_notes,
        asset_name: selected_asset.map(|asset| asset.name.clone()),
        asset_url: selected_asset.map(|asset| asset.browser_download_url.clone()),
        sha256_url,
    })
}

pub fn download_update(
    asset_url: &str,
    asset_name: &str,
    sha256_url: Option<&str>,
    downloads_dir: &Path,
    reveal_in_finder: bool,
) -> Result<UpdateDownloadResult, String> {
    let safe_name = sanitize_installer_asset_name(asset_name)?;
    validate_download_url(asset_url)?;
    if let Some(sums_url) = sha256_url {
        validate_download_url(sums_url)?;
    }

    fs::create_dir_all(downloads_dir)
        .map_err(|err| format!("创建下载目录失败: {err}"))?;

    let part_path = downloads_dir.join(format!("{safe_name}.part"));
    let dest_path = downloads_dir.join(&safe_name);
    let _ = fs::remove_file(&part_path);

    let download_res = curl_download_to_file(asset_url, &part_path, "300");
    if let Err(err) = download_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    let sha256_verified = if let Some(sums_url) = sha256_url {
        let sums_text = match curl_fetch_text(sums_url, "30") {
            Ok(text) => text,
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return Err(format!("获取 SHA256SUMS.txt 失败: {err}"));
            }
        };

        let expected_hex = match find_expected_sha256(&sums_text, &safe_name) {
            Some(hex) => hex,
            None => {
                let _ = fs::remove_file(&part_path);
                return Err(format!(
                    "SHA256SUMS.txt 中未找到安装包 {safe_name} 的校验记录"
                ));
            }
        };

        let actual_hex = match compute_file_sha256_hex(&part_path) {
            Ok(hex) => hex,
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return Err(format!("计算安装包 SHA-256 失败: {err}"));
            }
        };

        if !actual_hex.eq_ignore_ascii_case(&expected_hex) {
            let _ = fs::remove_file(&part_path);
            return Err(SHA256_MISMATCH_ERROR.into());
        }

        true
    } else {
        false
    };

    if let Err(err) = fs::rename(&part_path, &dest_path) {
        let _ = fs::remove_file(&part_path);
        return Err(format!("保存安装包失败: {err}"));
    }

    if reveal_in_finder {
        #[cfg(target_os = "macos")]
        {
            let _ = hidden_command("/usr/bin/open")
                .arg("-R")
                .arg(&dest_path)
                .status();
        }
        #[cfg(target_os = "windows")]
        {
            let _ = hidden_command("explorer.exe")
                .arg(format!("/select,{}", dest_path.display()))
                .status();
        }
    }

    Ok(UpdateDownloadResult {
        file_path: dest_path.display().to_string(),
        sha256_verified,
    })
}

pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, String> {
    let lhs = SemVer::parse(a)?;
    let rhs = SemVer::parse(b)?;
    Ok(lhs.cmp(&rhs))
}

pub fn is_newer_version(latest: &str, current: &str) -> Result<bool, String> {
    Ok(compare_semver(latest, current)? == Ordering::Greater)
}

pub fn select_dmg_asset_for_arch<'a>(
    assets: &'a [GithubReleaseAsset],
    target_arch: &str,
) -> Option<&'a GithubReleaseAsset> {
    let dmg_assets: Vec<&GithubReleaseAsset> = assets
        .iter()
        .filter(|asset| asset.name.to_ascii_lowercase().ends_with(".dmg"))
        .collect();

    if dmg_assets.is_empty() {
        return None;
    }

    let (preferred_markers, opposite_markers): (&[&str], &[&str]) = match target_arch {
        "aarch64" => (&["aarch64", "arm64"], &["x86_64", "x64", "intel"]),
        "x86_64" => (&["x86_64", "x64"], &["aarch64", "arm64"]),
        _ => (&[], &[]),
    };

    if !preferred_markers.is_empty()
        && let Some(found) = dmg_assets.iter().copied().find(|asset| {
            let lower = asset.name.to_ascii_lowercase();
            preferred_markers.iter().any(|marker| lower.contains(marker))
        })
    {
        return Some(found);
    }

    // Fallback to universal / untagged DMG before falling back to any DMG.
    if let Some(universal) = dmg_assets.iter().copied().find(|asset| {
        let lower = asset.name.to_ascii_lowercase();
        !opposite_markers.iter().any(|marker| lower.contains(marker))
    }) {
        return Some(universal);
    }

    dmg_assets.into_iter().next()
}

pub fn sanitize_dmg_asset_name(asset_name: &str) -> Result<String, String> {
    let trimmed = asset_name.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains("..") {
        return Err("无效的安装包文件名".into());
    }

    let stripped = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();

    if stripped.is_empty()
        || stripped == "."
        || stripped == ".."
        || stripped.starts_with('.')
        || !stripped.to_ascii_lowercase().ends_with(".dmg")
        || stripped.len() <= ".dmg".len()
    {
        return Err("安装包文件名必须为有效的 .dmg 文件".into());
    }

    Ok(stripped.to_string())
}

pub fn select_installer_asset<'a>(
    assets: &'a [GithubReleaseAsset],
    target_os: &str,
    target_arch: &str,
) -> Option<&'a GithubReleaseAsset> {
    if target_os.eq_ignore_ascii_case("macos") {
        return select_dmg_asset_for_arch(assets, target_arch);
    }

    if !target_os.eq_ignore_ascii_case("windows") {
        return None;
    }

    let win_assets: Vec<&GithubReleaseAsset> = assets
        .iter()
        .filter(|asset| {
            let lower = asset.name.to_ascii_lowercase();
            lower.ends_with(".exe") || lower.ends_with(".msi")
        })
        .collect();

    if win_assets.is_empty() {
        return None;
    }

    let (preferred_markers, opposite_markers): (&[&str], &[&str]) = match target_arch {
        "aarch64" => (&["aarch64", "arm64"], &["x86_64", "x64", "amd64"]),
        "x86_64" => (&["x86_64", "x64", "amd64"], &["aarch64", "arm64"]),
        _ => (&[], &[]),
    };
    let is_setup_exe = |lower: &str| {
        lower.ends_with("-setup.exe")
            || lower.ends_with("_setup.exe")
            || lower.ends_with("setup.exe")
    };

    if !preferred_markers.is_empty() {
        if let Some(found) = win_assets.iter().copied().find(|asset| {
            let lower = asset.name.to_ascii_lowercase();
            is_setup_exe(&lower) && preferred_markers.iter().any(|m| lower.contains(m))
        }) {
            return Some(found);
        }
        if let Some(found) = win_assets.iter().copied().find(|asset| {
            let lower = asset.name.to_ascii_lowercase();
            preferred_markers.iter().any(|m| lower.contains(m))
        }) {
            return Some(found);
        }
    }

    if let Some(found) = win_assets.iter().copied().find(|asset| {
        let lower = asset.name.to_ascii_lowercase();
        is_setup_exe(&lower) && !opposite_markers.iter().any(|m| lower.contains(m))
    }) {
        return Some(found);
    }

    if let Some(found) = win_assets.iter().copied().find(|asset| {
        let lower = asset.name.to_ascii_lowercase();
        !opposite_markers.iter().any(|m| lower.contains(m))
    }) {
        return Some(found);
    }

    win_assets.into_iter().next()
}

pub fn sanitize_installer_asset_name(asset_name: &str) -> Result<String, String> {
    let trimmed = asset_name.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains("..") {
        return Err("无效的安装包文件名".into());
    }

    let stripped = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();

    let lower = stripped.to_ascii_lowercase();
    let valid_ext = [".dmg", ".exe", ".msi"]
        .into_iter()
        .find(|ext| lower.ends_with(ext));

    let Some(ext) = valid_ext else {
        return Err("安装包文件名必须为有效的 .dmg、.exe 或 .msi 文件".into());
    };

    if stripped.is_empty()
        || stripped == "."
        || stripped == ".."
        || stripped.starts_with('.')
        || stripped.len() <= ext.len()
    {
        return Err("安装包文件名无效".into());
    }

    Ok(stripped.to_string())
}

pub(crate) fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(windows)]
fn resolve_windows_system_binary(relative_segments: &[&str], fallback: &str) -> PathBuf {
    if let Some(system_root) = env::var_os("SystemRoot").or_else(|| env::var_os("WINDIR")) {
        let mut candidate = PathBuf::from(system_root);
        for segment in relative_segments {
            candidate.push(segment);
        }
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(fallback)
}

pub(crate) fn curl_program() -> PathBuf {
    #[cfg(windows)]
    {
        resolve_windows_system_binary(&["System32", "curl.exe"], "curl.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/bin/curl")
    }
}

pub(crate) fn ssh_program() -> PathBuf {
    #[cfg(windows)]
    {
        resolve_windows_system_binary(&["System32", "OpenSSH", "ssh.exe"], "ssh.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/bin/ssh")
    }
}

pub(crate) fn tar_program() -> PathBuf {
    #[cfg(windows)]
    {
        resolve_windows_system_binary(&["System32", "tar.exe"], "tar.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/bin/tar")
    }
}

fn current_target_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        env::consts::ARCH
    }
}

fn normalize_version(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

fn is_file_url_allowed() -> bool {
    if let Ok(raw) = env::var(ALLOW_FILE_URL_ENV) {
        return matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        );
    }
    cfg!(test)
}

fn validate_download_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err("下载地址格式无效".into());
    }

    if ALLOWED_HTTPS_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return Ok(());
    }

    if is_file_url_allowed() && trimmed.starts_with("file://") {
        return Ok(());
    }

    Err("不受信任的更新下载地址，已拒绝下载".into())
}

const PROXY_ENV_KEYS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

const OUTBOUND_PROXY_ENV_PRIORITY: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

pub(crate) fn sanitize_explicit_proxy_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub(crate) fn effective_outbound_proxy() -> Option<String> {
    for key in OUTBOUND_PROXY_ENV_PRIORITY {
        if let Ok(raw) = env::var(key)
            && let Some(proxy) = sanitize_explicit_proxy_value(&raw)
        {
            return Some(proxy);
        }
    }
    detect_system_proxy()
}

pub(crate) fn has_explicit_proxy_env() -> bool {
    PROXY_ENV_KEYS.iter().any(|key| {
        env::var(key)
            .ok()
            .is_some_and(|value| !value.trim().is_empty())
    })
}

pub(crate) fn detect_system_proxy() -> Option<String> {
    if has_explicit_proxy_env() {
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        let output = hidden_command("/usr/sbin/scutil")
            .arg("--proxy")
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = std::str::from_utf8(&output.stdout).ok()?;
        parse_scutil_proxy_output(text)
    }

    #[cfg(target_os = "windows")]
    {
        let output = hidden_command("reg.exe")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        parse_windows_reg_proxy_output(&text)
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        None
    }
}

#[allow(dead_code)]
pub(crate) fn detect_macos_system_proxy() -> Option<String> {
    detect_system_proxy()
}

pub(crate) fn system_proxy_for_url(url: &str) -> Option<String> {
    if !should_use_system_proxy_for_url(url) {
        return None;
    }
    detect_system_proxy()
}

pub(crate) fn should_use_system_proxy_for_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.len() <= "https://".len()
        || !trimmed[..8].eq_ignore_ascii_case("https://")
    {
        return false;
    }
    let after_scheme = &trimmed[8..];
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    !host.is_empty()
        && !host.eq_ignore_ascii_case("localhost")
        && host != "127.0.0.1"
        && host != "::1"
}

pub(crate) fn parse_scutil_proxy_output(output: &str) -> Option<String> {
    let mut https_enable: Option<&str> = None;
    let mut https_proxy: Option<&str> = None;
    let mut https_port: Option<&str> = None;
    let mut http_enable: Option<&str> = None;
    let mut http_proxy: Option<&str> = None;
    let mut http_port: Option<&str> = None;
    let mut socks_enable: Option<&str> = None;
    let mut socks_proxy: Option<&str> = None;
    let mut socks_port: Option<&str> = None;

    let mut brace_depth: usize = 0;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();

        if brace_depth <= 1
            && opens == 0
            && closes == 0
            && let Some((raw_key, raw_val)) = trimmed.split_once(':')
        {
            let key = raw_key.trim();
            let val = raw_val.trim();
            match key {
                "HTTPSEnable" => https_enable = Some(val),
                "HTTPSProxy" => https_proxy = Some(val),
                "HTTPSPort" => https_port = Some(val),
                "HTTPEnable" => http_enable = Some(val),
                "HTTPProxy" => http_proxy = Some(val),
                "HTTPPort" => http_port = Some(val),
                "SOCKSEnable" => socks_enable = Some(val),
                "SOCKSProxy" => socks_proxy = Some(val),
                "SOCKSPort" => socks_port = Some(val),
                _ => {}
            }
        }

        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
    }

    if https_enable == Some("1")
        && let Some(proxy_url) = format_validated_proxy_url("http", https_proxy, https_port)
    {
        return Some(proxy_url);
    }
    if http_enable == Some("1")
        && let Some(proxy_url) = format_validated_proxy_url("http", http_proxy, http_port)
    {
        return Some(proxy_url);
    }
    if socks_enable == Some("1")
        && let Some(proxy_url) = format_validated_proxy_url("socks5h", socks_proxy, socks_port)
    {
        return Some(proxy_url);
    }

    None
}

pub fn parse_windows_reg_proxy_output(output: &str) -> Option<String> {
    let mut proxy_enable: Option<&str> = None;
    let mut proxy_server: Option<&str> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(ws1) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let name = &trimmed[..ws1];
        let after_name = trimmed[ws1..].trim_start();
        let Some(ws2) = after_name.find(char::is_whitespace) else {
            continue;
        };
        let reg_type = &after_name[..ws2];
        let value = after_name[ws2..].trim();

        if name.eq_ignore_ascii_case("ProxyEnable") && reg_type.eq_ignore_ascii_case("REG_DWORD") {
            proxy_enable = Some(value);
        } else if name.eq_ignore_ascii_case("ProxyServer")
            && reg_type.eq_ignore_ascii_case("REG_SZ")
        {
            proxy_server = Some(value);
        }
    }

    let is_enabled = proxy_enable.is_some_and(|val| {
        if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok() == Some(1)
        } else {
            val.parse::<u32>().ok() == Some(1)
        }
    });
    if !is_enabled {
        return None;
    }

    let raw_server = proxy_server?.trim();
    if raw_server.is_empty() {
        return None;
    }

    if raw_server.contains('=') || raw_server.contains(';') {
        let mut https_target: Option<&str> = None;
        let mut http_target: Option<&str> = None;
        let mut socks_target: Option<&str> = None;

        for part in raw_server.split(';') {
            let entry = part.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((proto, target)) = entry.split_once('=') else {
                continue;
            };
            match proto.trim().to_ascii_lowercase().as_str() {
                "https" => https_target = Some(target.trim()),
                "http" => http_target = Some(target.trim()),
                "socks" | "socks5" | "socks5h" => socks_target = Some(target.trim()),
                _ => {}
            }
        }

        if let Some(target) = https_target
            && let Some(url) = parse_windows_proxy_endpoint(target, "http")
        {
            return Some(url);
        }
        if let Some(target) = http_target
            && let Some(url) = parse_windows_proxy_endpoint(target, "http")
        {
            return Some(url);
        }
        if let Some(target) = socks_target
            && let Some(url) = parse_windows_proxy_endpoint(target, "socks5h")
        {
            return Some(url);
        }
        return None;
    }

    parse_windows_proxy_endpoint(raw_server, "http")
}

fn parse_windows_proxy_endpoint(raw: &str, default_scheme: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, host_port) = if let Some((raw_scheme, rest)) = trimmed.split_once("://") {
        let normalized_scheme = match raw_scheme.to_ascii_lowercase().as_str() {
            "http" => "http",
            "https" => "https",
            "socks" | "socks5" | "socks5h" => "socks5h",
            _ => return None,
        };
        (normalized_scheme, rest.trim_end_matches('/'))
    } else {
        (default_scheme, trimmed.trim_end_matches('/'))
    };

    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (ipv6_inner, after_bracket) = rest.split_once(']')?;
        let port_str = after_bracket.strip_prefix(':')?;
        (format!("[{ipv6_inner}]"), port_str)
    } else {
        let (h, p) = host_port.rsplit_once(':')?;
        if h.contains(':') {
            return None;
        }
        (h.to_string(), p)
    };

    format_validated_proxy_url(scheme, Some(&host), Some(port))
}

fn format_validated_proxy_url(
    scheme: &str,
    raw_host: Option<&str>,
    raw_port: Option<&str>,
) -> Option<String> {
    let host = raw_host?.trim();
    let port_num: u16 = raw_port?.trim().parse().ok()?;
    if port_num == 0 || host.is_empty() || host.len() > 255 || host.starts_with('-') {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return None;
    }

    let formatted_host = if host.starts_with('[') || host.ends_with(']') {
        let inner = host.strip_prefix('[')?.strip_suffix(']')?;
        inner.parse::<Ipv6Addr>().ok()?;
        format!("[{inner}]")
    } else if host.contains(':') {
        host.parse::<Ipv6Addr>().ok()?;
        format!("[{host}]")
    } else {
        if host.starts_with('.') || host.contains("..") {
            return None;
        }
        host.to_string()
    };

    Some(format!("{scheme}://{formatted_host}:{port_num}"))
}

fn fetch_update_api_response(api_url: &str) -> Result<Output, String> {
    let run_attempt = |proxy: Option<&str>| -> Result<Output, String> {
        let mut cmd = hidden_command(curl_program());
        cmd.arg("--disable");
        if let Some(proxy_url) = proxy {
            cmd.args([
                "-x",
                proxy_url,
                "--connect-timeout",
                "10",
                "--speed-limit",
                "10240",
                "--speed-time",
                "15",
            ]);
        }
        cmd.args([
            "-sSL",
            "--max-time",
            "15",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: Share-File-MCP",
            "--write-out",
            "\n%{http_code}",
            "--",
            api_url,
        ]);
        cmd.output()
            .map_err(|err| format!("调用 curl 检查更新失败: {err}"))
    };

    if let Some(proxy_url) = system_proxy_for_url(api_url)
        && let Ok(first) = run_attempt(Some(&proxy_url))
        && first.status.success()
        && is_usable_update_api_http_status(&first.stdout)
    {
        return Ok(first);
    }

    run_attempt(None)
}

fn is_usable_update_api_http_status(stdout: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(stdout) else {
        return false;
    };
    let Some((_, status_str)) = text.rsplit_once('\n') else {
        return false;
    };
    let Ok(code) = status_str.trim().parse::<u16>() else {
        return false;
    };
    (200..300).contains(&code) || code == 404
}

fn curl_download_to_file(url: &str, dest: &Path, max_time_secs: &str) -> Result<(), String> {
    let dest_arg = dest
        .to_str()
        .ok_or_else(|| "下载目标路径包含无效 UTF-8 字符".to_string())?;
    let trimmed_url = url.trim();

    let run_attempt = |proxy: Option<&str>| -> Result<Output, String> {
        let mut cmd = hidden_command(curl_program());
        cmd.arg("--disable");
        if let Some(proxy_url) = proxy {
            cmd.args([
                "-x",
                proxy_url,
                "--connect-timeout",
                "10",
                "--speed-limit",
                "10240",
                "--speed-time",
                "15",
            ]);
        }
        cmd.args([
            "-fL",
            "-sS",
            "--max-time",
            max_time_secs,
            "-H",
            "User-Agent: Share-File-MCP",
            "-o",
            dest_arg,
            "--",
            trimmed_url,
        ]);
        cmd.output()
            .map_err(|err| format!("调用 curl 下载失败: {err}"))
    };

    let output = if let Some(proxy_url) = system_proxy_for_url(trimmed_url) {
        match run_attempt(Some(&proxy_url)) {
            Ok(first) if first.status.success() => first,
            _ => {
                let _ = fs::remove_file(dest);
                run_attempt(None)?
            }
        }
    } else {
        run_attempt(None)?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("退出码 {:?}", output.status.code())
        } else {
            stderr
        };
        return Err(format!("下载更新安装包失败: {detail}"));
    }

    Ok(())
}

fn curl_fetch_text(url: &str, max_time_secs: &str) -> Result<String, String> {
    let trimmed_url = url.trim();
    let run_attempt = |proxy: Option<&str>| -> Result<Output, String> {
        let mut cmd = hidden_command(curl_program());
        cmd.arg("--disable");
        if let Some(proxy_url) = proxy {
            cmd.args([
                "-x",
                proxy_url,
                "--connect-timeout",
                "10",
                "--speed-limit",
                "10240",
                "--speed-time",
                "15",
            ]);
        }
        cmd.args([
            "-fL",
            "-sS",
            "--max-time",
            max_time_secs,
            "-H",
            "User-Agent: Share-File-MCP",
            "--",
            trimmed_url,
        ]);
        cmd.output()
            .map_err(|err| format!("调用 curl 获取文本失败: {err}"))
    };

    let output = if let Some(proxy_url) = system_proxy_for_url(trimmed_url) {
        match run_attempt(Some(&proxy_url)) {
            Ok(first) if first.status.success() => first,
            _ => run_attempt(None)?,
        }
    } else {
        run_attempt(None)?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("退出码 {:?}", output.status.code())
        } else {
            stderr
        };
        return Err(detail);
    }

    String::from_utf8(output.stdout).map_err(|err| format!("响应内容不是有效 UTF-8 文本: {err}"))
}

fn find_expected_sha256(sums_text: &str, target_name: &str) -> Option<String> {
    let normalized_target = target_name.replace(' ', ".");
    let mut fallback_match: Option<String> = None;

    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some(ws_idx) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let hex_part = &trimmed[..ws_idx];
        if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }

        let rest = trimmed[ws_idx..].trim_start();
        let raw_name = rest.strip_prefix('*').unwrap_or(rest).trim();
        let entry_name = PathBuf::from(raw_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw_name)
            .to_string();

        if entry_name == target_name {
            return Some(hex_part.to_ascii_lowercase());
        }
        if fallback_match.is_none() && entry_name.replace(' ', ".") == normalized_target {
            fallback_match = Some(hex_part.to_ascii_lowercase());
        }
    }

    fallback_match
}

fn compute_file_sha256_hex(path: &Path) -> Result<String, std::io::Error> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PreIdentifier {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreIdentifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: Numeric identifiers always have lower precedence than non-numeric.
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<PreIdentifier>>,
}

impl SemVer {
    fn parse(input: &str) -> Result<Self, String> {
        let normalized = normalize_version(input);
        if normalized.is_empty() {
            return Err("版本号不能为空".into());
        }

        // Ignore build metadata (`+...`) per SemVer 2.0.0 §10.
        let without_build = normalized
            .split_once('+')
            .map(|(ver, _)| ver)
            .unwrap_or(&normalized);

        let (core, pre_opt) = match without_build.split_once('-') {
            Some((core, pre)) => {
                if pre.is_empty() {
                    return Err(format!("无效的预发布版本号: {input}"));
                }
                (core, Some(pre))
            }
            None => (without_build, None),
        };

        let mut parts = core.split('.');
        let major_str = parts
            .next()
            .ok_or_else(|| format!("无效的版本号: {input}"))?;
        let minor_str = parts
            .next()
            .ok_or_else(|| format!("无效的版本号: {input}"))?;
        let patch_str = parts
            .next()
            .ok_or_else(|| format!("无效的版本号: {input}"))?;
        if parts.next().is_some() {
            return Err(format!("无效的版本号: {input}"));
        }

        let major: u64 = major_str
            .parse()
            .map_err(|_| format!("无效的主版本号: {input}"))?;
        let minor: u64 = minor_str
            .parse()
            .map_err(|_| format!("无效的次版本号: {input}"))?;
        let patch: u64 = patch_str
            .parse()
            .map_err(|_| format!("无效的修订版本号: {input}"))?;

        let pre = match pre_opt {
            Some(pre_str) => {
                let mut ids = Vec::new();
                for part in pre_str.split('.') {
                    if part.is_empty() {
                        return Err(format!("无效的预发布标识: {input}"));
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        let num: u64 = part
                            .parse()
                            .map_err(|_| format!("无效的预发布数字标识: {input}"))?;
                        ids.push(PreIdentifier::Numeric(num));
                    } else if part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        ids.push(PreIdentifier::AlphaNumeric(part.to_string()));
                    } else {
                        return Err(format!("无效的预发布字符: {input}"));
                    }
                }
                Some(ids)
            }
            None => None,
        };

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            Ordering::Equal => match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                // Stable release has higher precedence than a pre-release of the same core version.
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            },
            non_eq => non_eq,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
