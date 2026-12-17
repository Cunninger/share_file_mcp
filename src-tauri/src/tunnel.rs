use std::{
    fs,
    io::{BufRead, BufReader, Read, Write, pipe},
    net::{IpAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mcp::{INSTANCE_HEADER, RemoteHostAllowlist};

// Matches the provider's published ED25519 fingerprint in /docs/security.
const LOCALHOST_RUN_HOST_KEY: &str = "localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILVqOuSMnyeGDVO1lG6EaG5In/dXABCchhmHKkuRU2s9\n";
#[cfg(windows)]
const CLOUDFLARE_MISSING_BIN_ERROR: &str =
    "未检测到 cloudflared，请在“通用设置”点击一键安装或运行 winget install Cloudflare.cloudflared";
#[cfg(not(windows))]
const CLOUDFLARE_MISSING_BIN_ERROR: &str =
    "未检测到 cloudflared，请先在终端运行 brew install cloudflared 安装";
const SSH_VERIFY_ERROR: &str =
    "SSH 已连接，但 HTTPS 地址尚未转发到本机 MCP。请检查网络或服务器的域名、证书和 Caddy 配置。";
const CLOUDFLARE_VERIFY_ERROR: &str = "Cloudflare 隧道已连接，但 HTTPS 地址尚未转发到本机 MCP。请检查网络或 Cloudflare Tunnel 域名转发配置。";
const CLOUDFLARE_QUICK_RATE_LIMIT_ERROR: &str = "Cloudflare 临时隧道接口触发限流 (HTTP 429)：当前网络或代理节点请求较频繁，请稍后重试、切换代理节点，或直接使用下方 localhost.run / Cloudflare 固定域名";
const QUICK_TUNNEL_UPSTREAM_URL: &str = "https://api.trycloudflare.com/tunnel";
const RECONNECTING_ERROR_MESSAGE: &str = "隧道连接中断，正在自动重连…";
const DEFAULT_RECONNECT_BACKOFF_SECS: [u64; 5] = [2, 5, 10, 20, 30];
#[cfg(target_os = "macos")]
const HOMEBREW_BOTTLE_MIRRORS: &[(&str, &str)] = &[
    (
        "清华 TUNA 镜像",
        "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles",
    ),
    (
        "北外 BFSU 镜像",
        "https://mirrors.bfsu.edu.cn/homebrew-bottles",
    ),
];

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
struct HomebrewBottleSpec {
    version: String,
    tag: String,
    rebuild: u64,
    sha256: String,
    archive_name: String,
    download_url: String,
    tar_member_path: String,
}

type StatusListener = Arc<dyn Fn(TunnelStatus) + Send + Sync>;

#[cfg(test)]
type TestEndpointVerifier = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

#[derive(Clone)]
pub struct TunnelManager {
    state: Arc<Mutex<TunnelState>>,
    data_dir: PathBuf,
    local_port: u16,
    allowed_hosts: RemoteHostAllowlist,
    listener: Arc<RwLock<Option<StatusListener>>>,
    install_lock: Arc<Mutex<()>>,
    next_generation: Arc<AtomicU64>,
    #[cfg(test)]
    reconnect_backoff: Arc<Mutex<Vec<Duration>>>,
    #[cfg(test)]
    test_verifier: Arc<RwLock<Option<TestEndpointVerifier>>>,
    #[cfg(test)]
    test_quick_proxy: Arc<RwLock<Option<String>>>,
    #[cfg(test)]
    test_quick_upstream: Arc<RwLock<Option<String>>>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CloudflaredStatus {
    pub installed: bool,
    pub path: Option<String>,
    pub managed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SelfHostedTunnelConfig {
    pub ssh_host: String,
    pub ssh_user: String,
    pub ssh_port: u16,
    pub domain: String,
    pub remote_port: u16,
}

impl Default for SelfHostedTunnelConfig {
    fn default() -> Self {
        Self {
            ssh_host: String::new(),
            ssh_user: String::new(),
            ssh_port: 22,
            domain: String::new(),
            remote_port: 18273,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CloudflareNamedInput {
    pub domain: String,
    pub token: String,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CloudflareNamedConfigView {
    pub domain: String,
    pub has_token: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct StoredCloudflareNamedConfig {
    domain: String,
    token: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DesiredTunnel {
    Hosted,
    SelfHosted(SelfHostedTunnelConfig),
    CloudflareQuick,
    CloudflareNamed { domain: String, token: String },
}

#[derive(Default)]
struct TunnelState {
    generation: u64,
    session_id: u64,
    desired: Option<DesiredTunnel>,
    connecting: bool,
    reconnecting: bool,
    child: Option<Child>,
    provider: Option<String>,
    endpoint: Option<String>,
    error: Option<String>,
}

impl TunnelState {
    fn snapshot(&self) -> TunnelStatus {
        TunnelStatus {
            connected: self.child.is_some(),
            reconnecting: self.reconnecting,
            provider: self.provider.clone(),
            endpoint: self.endpoint.clone(),
            error: self.error.clone(),
        }
    }
}

impl Drop for TunnelState {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatus {
    pub connected: bool,
    #[serde(default)]
    pub reconnecting: bool,
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub error: Option<String>,
}

struct ConnectedAttempt {
    child: Child,
    provider: String,
    endpoint: String,
    generation: u64,
    activated_tx: mpsc::Sender<bool>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl TunnelManager {
    pub fn new(data_dir: PathBuf, local_port: u16, allowed_hosts: RemoteHostAllowlist) -> Self {
        Self {
            state: Arc::new(Mutex::new(TunnelState::default())),
            data_dir,
            local_port,
            allowed_hosts,
            listener: Arc::new(RwLock::new(None)),
            install_lock: Arc::new(Mutex::new(())),
            next_generation: Arc::new(AtomicU64::new(1)),
            #[cfg(test)]
            reconnect_backoff: Arc::new(Mutex::new(
                DEFAULT_RECONNECT_BACKOFF_SECS
                    .into_iter()
                    .map(Duration::from_secs)
                    .collect(),
            )),
            #[cfg(test)]
            test_verifier: Arc::new(RwLock::new(None)),
            #[cfg(test)]
            test_quick_proxy: Arc::new(RwLock::new(None)),
            #[cfg(test)]
            test_quick_upstream: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_status_listener(&self, listener: impl Fn(TunnelStatus) + Send + Sync + 'static) {
        if let Ok(mut guard) = self.listener.write() {
            *guard = Some(Arc::new(listener));
        }
    }

    pub fn cloudflared_status(&self) -> CloudflaredStatus {
        find_cloudflared_binary(&self.data_dir)
    }

    pub fn install_cloudflared(&self) -> Result<CloudflaredStatus, String> {
        let _guard = self
            .install_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.install_cloudflared_locked()
    }

    pub fn start_hosted(&self) -> Result<TunnelStatus, String> {
        let session_id = self.begin_start()?;
        self.finish_initial_start(session_id, DesiredTunnel::Hosted)
    }

    pub fn start_self_hosted(
        &self,
        config: SelfHostedTunnelConfig,
    ) -> Result<TunnelStatus, String> {
        let ssh_host = validate_ssh_host(&config.ssh_host)?;
        let ssh_user = validate_ssh_user(&config.ssh_user)?;
        let domain = validate_domain(&config.domain)?;
        let ssh_port = config.ssh_port;
        let remote_port = config.remote_port;
        if ssh_port == 0 {
            return Err("SSH 端口必须在 1 到 65535 之间".into());
        }
        if remote_port < 1024 {
            return Err("远程转发端口必须大于 1023".into());
        }
        let validated = SelfHostedTunnelConfig {
            ssh_host,
            ssh_user,
            ssh_port,
            domain,
            remote_port,
        };
        let session_id = self.begin_start()?;
        if let Err(error) = self.save_self_hosted_config(&validated) {
            self.fail_initial_start(session_id, &error);
            return Err(error);
        }
        self.finish_initial_start(session_id, DesiredTunnel::SelfHosted(validated))
    }

    pub fn status(&self) -> TunnelStatus {
        let mut state = self.state.lock().unwrap();
        if state
            .child
            .as_mut()
            .is_some_and(|child| child.try_wait().ok().flatten().is_some())
        {
            state.child = None;
            state.endpoint = None;
            self.allowed_hosts.clear();
            if state.desired.is_some() {
                state.reconnecting = true;
                if state.error.is_none() {
                    state.error = Some(RECONNECTING_ERROR_MESSAGE.into());
                }
            } else {
                state.provider = None;
                state.reconnecting = false;
                state.error = Some("隧道进程已退出".into());
            }
        }
        state.snapshot()
    }

    pub fn stop(&self) -> TunnelStatus {
        let snapshot = {
            let mut state = self.state.lock().unwrap();
            self.allowed_hosts.clear();
            let generation = self.allocate_generation();
            let session_id = state.session_id.wrapping_add(1);
            *state = TunnelState {
                generation,
                session_id,
                desired: None,
                connecting: false,
                reconnecting: false,
                child: None,
                provider: None,
                endpoint: None,
                error: None,
            };
            state.snapshot()
        };
        emit_status(&self.listener, snapshot.clone());
        snapshot
    }

    pub fn self_hosted_config(&self) -> Result<SelfHostedTunnelConfig, String> {
        match fs::read(self.data_dir.join("self-hosted-tunnel.json")) {
            Ok(contents) => serde_json::from_slice(&contents).map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(SelfHostedTunnelConfig::default())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    pub fn start_cloudflare_quick(&self) -> Result<TunnelStatus, String> {
        self.ensure_can_start()?;
        let binary = self.ensure_cloudflared_binary()?;
        let session_id = self.begin_start()?;
        self.finish_initial_start_with_binary(
            session_id,
            DesiredTunnel::CloudflareQuick,
            Some(binary),
        )
    }

    pub fn start_cloudflare_named(
        &self,
        config: CloudflareNamedInput,
    ) -> Result<TunnelStatus, String> {
        let domain = validate_domain(&config.domain)?;
        let token = if config.token.trim().is_empty() {
            let stored = self.load_cloudflare_named_config()?;
            if stored.token.trim().is_empty() {
                return Err("请输入 Cloudflare Tunnel Token".into());
            }
            validate_cloudflare_token(&stored.token)?
        } else {
            validate_cloudflare_token(&config.token)?
        };

        self.ensure_can_start()?;
        let binary = self.ensure_cloudflared_binary()?;
        let session_id = self.begin_start()?;
        if let Err(error) = self.save_cloudflare_named_config(&StoredCloudflareNamedConfig {
            domain: domain.clone(),
            token: token.clone(),
        }) {
            self.fail_initial_start(session_id, &error);
            return Err(error);
        }

        self.finish_initial_start_with_binary(
            session_id,
            DesiredTunnel::CloudflareNamed { domain, token },
            Some(binary),
        )
    }

    pub fn cloudflare_named_config(&self) -> Result<CloudflareNamedConfigView, String> {
        let stored = self.load_cloudflare_named_config()?;
        Ok(CloudflareNamedConfigView {
            domain: stored.domain,
            has_token: !stored.token.trim().is_empty(),
        })
    }

    fn install_cloudflared_locked(&self) -> Result<CloudflaredStatus, String> {
        let asset_name = cloudflared_release_asset_name();
        let custom_url = std::env::var("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        if let Some(url) = custom_url {
            return self.install_cloudflared_from_url(&url, asset_name, None);
        }

        #[cfg(target_os = "macos")]
        let mut mirror_errors = Vec::new();
        #[cfg(not(target_os = "macos"))]
        let mirror_errors: Vec<String> = Vec::new();

        #[cfg(target_os = "macos")]
        for (mirror_name, mirror_base) in HOMEBREW_BOTTLE_MIRRORS {
            match self.install_cloudflared_from_homebrew_mirror(mirror_base) {
                Ok(status) => return Ok(status),
                Err(error) => mirror_errors.push(format!("{mirror_name}：{error}")),
            }
        }

        let download_url = format!(
            "https://github.com/cloudflare/cloudflared/releases/latest/download/{asset_name}"
        );
        let expected_sha256 = fetch_github_release_sha256(asset_name);
        self.install_cloudflared_from_url(&download_url, asset_name, expected_sha256.as_deref())
            .map_err(|github_error| {
                if mirror_errors.is_empty() {
                    github_error
                } else {
                    format!(
                        "{github_error}（国内镜像尝试失败：{}）",
                        mirror_errors.join("；")
                    )
                }
            })
    }

    #[cfg(target_os = "macos")]
    fn install_cloudflared_from_homebrew_mirror(
        &self,
        mirror_base: &str,
    ) -> Result<CloudflaredStatus, String> {
        let formula_json = fetch_homebrew_formula_json(mirror_base)?;
        let spec = resolve_homebrew_bottle_for_arch(
            &formula_json,
            mirror_base,
            current_cloudflared_arch(),
        )?;
        self.install_cloudflared_from_homebrew_bottle(&spec)
    }

    #[cfg(target_os = "macos")]
    fn install_cloudflared_from_homebrew_bottle(
        &self,
        spec: &HomebrewBottleSpec,
    ) -> Result<CloudflaredStatus, String> {
        let (_cleanup, temp_dir) = self.prepare_cloudflared_temp_dir()?;
        let archive_path = temp_dir.join(&spec.archive_name);

        let download = crate::updater::hidden_command(crate::updater::curl_program())
            .args([
                "--disable",
                "--noproxy",
                "*",
                "-fL",
                "-sS",
                "--proto",
                "=https,file",
                "--connect-timeout",
                "6",
                "--max-time",
                "45",
                "-H",
                "User-Agent: Share-File-MCP",
                "-o",
            ])
            .arg(&archive_path)
            .arg("--")
            .arg(&spec.download_url)
            .output()
            .map_err(|error| format!("无法调用 curl 下载镜像安装包：{error}"))?;
        if !download.status.success() {
            let stderr = String::from_utf8_lossy(&download.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "下载国内镜像安装包失败".into()
            } else {
                format!("下载国内镜像安装包失败：{stderr}")
            });
        }

        let archive_bytes = fs::read(&archive_path)
            .map_err(|error| format!("无法读取下载的镜像安装包：{error}"))?;
        verify_sha256_digest(&archive_bytes, &spec.sha256)?;

        let extract = crate::updater::hidden_command(crate::updater::tar_program())
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&temp_dir)
            .arg("--strip-components=3")
            .arg(&spec.tar_member_path)
            .output()
            .map_err(|error| format!("无法解压国内镜像安装包：{error}"))?;
        if !extract.status.success() {
            let stderr = String::from_utf8_lossy(&extract.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "解压国内镜像安装包失败".into()
            } else {
                format!("解压国内镜像安装包失败：{stderr}")
            });
        }

        self.finalize_extracted_cloudflared(&temp_dir.join("cloudflared"))
    }

    fn install_cloudflared_from_url(
        &self,
        download_url: &str,
        asset_name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<CloudflaredStatus, String> {
        let (_cleanup, temp_dir) = self.prepare_cloudflared_temp_dir()?;
        let archive_path = temp_dir.join(asset_name);

        let run_download = |proxy: Option<&str>| -> Result<std::process::Output, String> {
            let mut cmd = crate::updater::hidden_command(crate::updater::curl_program());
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
            } else if crate::updater::should_use_system_proxy_for_url(download_url) {
                cmd.args([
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
                "--proto",
                "=https,file",
                "--max-time",
                "180",
                "-H",
                "User-Agent: Share-File-MCP",
                "-o",
            ]);
            cmd.arg(&archive_path).arg("--").arg(download_url);
            cmd.output()
                .map_err(|error| format!("无法调用 curl 下载 cloudflared：{error}"))
        };

        let download = if let Some(proxy_url) = crate::updater::system_proxy_for_url(download_url) {
            match run_download(Some(&proxy_url)) {
                Ok(first) if first.status.success() => first,
                _ => {
                    let _ = fs::remove_file(&archive_path);
                    run_download(None)?
                }
            }
        } else {
            run_download(None)?
        };

        if !download.status.success() {
            let stderr = String::from_utf8_lossy(&download.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "下载 cloudflared 组件失败，请检查网络连接".into()
            } else {
                format!("下载 cloudflared 组件失败：{stderr}")
            });
        }

        if let Some(expected) = expected_sha256 {
            let archive_bytes = fs::read(&archive_path)
                .map_err(|error| format!("无法读取下载的 cloudflared 安装包：{error}"))?;
            verify_sha256_digest(&archive_bytes, expected)?;
        }

        let is_direct_exe = asset_name.to_ascii_lowercase().ends_with(".exe")
            || download_url
                .split(['?', '#'])
                .next()
                .unwrap_or(download_url)
                .to_ascii_lowercase()
                .ends_with(".exe");
        if is_direct_exe {
            return self.finalize_extracted_cloudflared(&archive_path);
        }

        let extract = crate::updater::hidden_command(crate::updater::tar_program())
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&temp_dir)
            .arg("cloudflared")
            .output()
            .map_err(|error| format!("无法解压 cloudflared 安装包：{error}"))?;
        if !extract.status.success() {
            let stderr = String::from_utf8_lossy(&extract.stderr).trim().to_string();
            return Err(if stderr.is_empty() {
                "解压 cloudflared 安装包失败".into()
            } else {
                format!("解压 cloudflared 安装包失败：{stderr}")
            });
        }

        self.finalize_extracted_cloudflared(&temp_dir.join("cloudflared"))
    }

    fn prepare_cloudflared_temp_dir(&self) -> Result<(TempDirGuard, PathBuf), String> {
        let bin_dir = self.data_dir.join("bin");
        fs::create_dir_all(&bin_dir).map_err(|error| format!("无法创建组件目录：{error}"))?;

        let temp_dir = bin_dir.join(format!(
            ".cloudflared-install-{}-{}",
            std::process::id(),
            unique_timestamp_nanos()
        ));
        fs::create_dir_all(&temp_dir).map_err(|error| format!("无法创建临时安装目录：{error}"))?;
        let cleanup = TempDirGuard(temp_dir.clone());
        Ok((cleanup, temp_dir))
    }

    fn finalize_extracted_cloudflared(
        &self,
        extracted_bin: &Path,
    ) -> Result<CloudflaredStatus, String> {
        let metadata = fs::symlink_metadata(extracted_bin)
            .map_err(|error| format!("解压后未找到 cloudflared 可执行文件：{error}"))?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err("解压后的 cloudflared 文件类型无效".into());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(extracted_bin, fs::Permissions::from_mode(0o755))
                .map_err(|error| format!("无法设置 cloudflared 可执行权限：{error}"))?;
        }

        let version_check = crate::updater::hidden_command(extracted_bin)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("无法验证下载的 cloudflared 组件：{error}"))?;
        if !version_check.status.success() {
            return Err("下载的 cloudflared 组件自检失败".into());
        }

        let dest_path = managed_cloudflared_path(&self.data_dir);
        #[cfg(windows)]
        if dest_path.exists() {
            let _ = fs::remove_file(&dest_path);
        }
        fs::rename(extracted_bin, &dest_path)
            .map_err(|error| format!("无法安装 cloudflared 组件：{error}"))?;

        Ok(CloudflaredStatus {
            installed: true,
            path: Some(dest_path.to_string_lossy().into_owned()),
            managed: true,
        })
    }

    fn ensure_cloudflared_binary(&self) -> Result<PathBuf, String> {
        if let Some(explicit) = explicit_cloudflared_env() {
            return Ok(explicit);
        }
        let status = self.cloudflared_status();
        if status.installed {
            return Ok(PathBuf::from(
                status.path.unwrap_or_else(|| "cloudflared".into()),
            ));
        }

        let _guard = self
            .install_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rechecked = self.cloudflared_status();
        if rechecked.installed {
            return Ok(PathBuf::from(
                rechecked.path.unwrap_or_else(|| "cloudflared".into()),
            ));
        }
        let installed = self.install_cloudflared_locked()?;
        Ok(PathBuf::from(
            installed
                .path
                .ok_or_else(|| CLOUDFLARE_MISSING_BIN_ERROR.to_string())?,
        ))
    }

    fn load_cloudflare_named_config(&self) -> Result<StoredCloudflareNamedConfig, String> {
        match fs::read(self.data_dir.join("cloudflare-tunnel.json")) {
            Ok(contents) => serde_json::from_slice(&contents).map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(StoredCloudflareNamedConfig::default())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    fn save_cloudflare_named_config(
        &self,
        config: &StoredCloudflareNamedConfig,
    ) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir).map_err(|error| error.to_string())?;
        let config_path = self.data_dir.join("cloudflare-tunnel.json");
        let temporary_path = self.data_dir.join("cloudflare-tunnel.json.tmp");
        let payload = serde_json::to_vec(config).map_err(|error| error.to_string())?;

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary_path)
                .map_err(|error| error.to_string())?;
            fs::set_permissions(&temporary_path, fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
            file.write_all(&payload)
                .map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
        }
        #[cfg(not(unix))]
        {
            fs::write(&temporary_path, &payload).map_err(|error| error.to_string())?;
        }

        fs::rename(temporary_path, config_path).map_err(|error| error.to_string())
    }

    fn save_self_hosted_config(&self, config: &SelfHostedTunnelConfig) -> Result<(), String> {
        fs::create_dir_all(&self.data_dir).map_err(|error| error.to_string())?;
        let config_path = self.data_dir.join("self-hosted-tunnel.json");
        let temporary_path = self.data_dir.join("self-hosted-tunnel.json.tmp");
        fs::write(
            &temporary_path,
            serde_json::to_vec(config).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        fs::rename(temporary_path, config_path).map_err(|error| error.to_string())
    }

    fn allocate_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::SeqCst)
    }

    fn ensure_can_start(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if let Some(child) = state.child.as_mut()
            && child
                .try_wait()
                .map_err(|error| error.to_string())?
                .is_none()
        {
            return Err("请先断开当前隧道".into());
        }
        if state.connecting {
            return Err("请先断开当前隧道".into());
        }
        Ok(())
    }

    fn begin_start(&self) -> Result<u64, String> {
        let mut state = self.state.lock().unwrap();
        if let Some(child) = state.child.as_mut()
            && child
                .try_wait()
                .map_err(|error| error.to_string())?
                .is_none()
        {
            return Err("请先断开当前隧道".into());
        }
        if state.connecting {
            return Err("请先断开当前隧道".into());
        }
        self.allowed_hosts.clear();
        let generation = self.allocate_generation();
        let session_id = state.session_id.wrapping_add(1);
        *state = TunnelState {
            generation,
            session_id,
            desired: None,
            connecting: true,
            reconnecting: false,
            child: None,
            provider: None,
            endpoint: None,
            error: None,
        };
        Ok(session_id)
    }

    fn fail_initial_start(&self, session_id: u64, error: &str) {
        let mut state = self.state.lock().unwrap();
        if state.session_id == session_id {
            state.connecting = false;
            state.error = Some(error.to_string());
        }
    }

    fn finish_initial_start(
        &self,
        session_id: u64,
        desired: DesiredTunnel,
    ) -> Result<TunnelStatus, String> {
        self.finish_initial_start_with_binary(session_id, desired, None)
    }

    fn finish_initial_start_with_binary(
        &self,
        session_id: u64,
        desired: DesiredTunnel,
        pre_resolved_cloudflared: Option<PathBuf>,
    ) -> Result<TunnelStatus, String> {
        let attempt = self.connect_desired(session_id, &desired, pre_resolved_cloudflared);
        match attempt {
            Ok(mut connected) => {
                let snapshot = {
                    let mut state = self.state.lock().unwrap();
                    if state.session_id != session_id {
                        let _ = connected.activated_tx.send(false);
                        let _ = connected.child.kill();
                        let _ = connected.child.wait();
                        return Err("隧道连接已取消".into());
                    }
                    state.generation = connected.generation;
                    state.connecting = false;
                    state.reconnecting = false;
                    state.desired = Some(desired);
                    state.child = Some(connected.child);
                    state.provider = Some(connected.provider);
                    state.endpoint = Some(connected.endpoint);
                    state.error = None;
                    state.snapshot()
                };
                emit_status(&self.listener, snapshot.clone());
                let _ = connected.activated_tx.send(true);
                Ok(snapshot)
            }
            Err(error) => {
                let mut state = self.state.lock().unwrap();
                if state.session_id == session_id {
                    self.allowed_hosts.clear();
                    state.connecting = false;
                    state.error = Some(error.clone());
                }
                Err(error)
            }
        }
    }

    fn connect_desired(
        &self,
        session_id: u64,
        desired: &DesiredTunnel,
        pre_resolved_cloudflared: Option<PathBuf>,
    ) -> Result<ConnectedAttempt, String> {
        match desired {
            DesiredTunnel::Hosted => {
                let known_hosts = self.data_dir.join("localhost-run-known-hosts");
                fs::create_dir_all(&self.data_dir).map_err(|error| error.to_string())?;
                fs::write(&known_hosts, LOCALHOST_RUN_HOST_KEY)
                    .map_err(|error| error.to_string())?;
                let null_ssh_config = if cfg!(windows) { "none" } else { "/dev/null" };
                let global_known_hosts = if cfg!(windows) {
                    "GlobalKnownHostsFile=none"
                } else {
                    "GlobalKnownHostsFile=/dev/null"
                };
                self.start_ssh_attempt(
                    session_id,
                    "localhost.run",
                    vec![
                        "-T".into(),
                        "-F".into(),
                        null_ssh_config.into(),
                        "-o".into(),
                        format!("UserKnownHostsFile={}", format_ssh_path(&known_hosts)),
                        "-o".into(),
                        global_known_hosts.into(),
                        "-o".into(),
                        "HostKeyAlgorithms=ssh-ed25519".into(),
                        "-o".into(),
                        "StrictHostKeyChecking=yes".into(),
                        "-o".into(),
                        "PubkeyAuthentication=no".into(),
                        "-R".into(),
                        format!("80:127.0.0.1:{}", self.local_port),
                        "nokey@localhost.run".into(),
                    ],
                    hosted_endpoint,
                )
            }
            DesiredTunnel::SelfHosted(config) => {
                let endpoint = format!("https://{}/mcp", config.domain);
                let forwarding = format!(
                    "listen 127.0.0.1:{}, connect 127.0.0.1:{}",
                    config.remote_port, self.local_port
                );
                let self_hosted_known_hosts =
                    format_ssh_path(&self.data_dir.join("self-hosted-known-hosts"));
                self.start_ssh_attempt(
                    session_id,
                    "自备服务器",
                    vec![
                        "-N".into(),
                        "-T".into(),
                        "-p".into(),
                        config.ssh_port.to_string(),
                        "-o".into(),
                        "StrictHostKeyChecking=accept-new".into(),
                        "-o".into(),
                        format!(
                            "UserKnownHostsFile={self_hosted_known_hosts} ~/.ssh/known_hosts ~/.ssh/known_hosts2"
                        ),
                        "-v".into(),
                        "-R".into(),
                        format!(
                            "127.0.0.1:{}:127.0.0.1:{}",
                            config.remote_port, self.local_port
                        ),
                        format!("{}@{}", config.ssh_user, config.ssh_host),
                    ],
                    move |line| {
                        line.strip_prefix("debug1: remote forward success for: ")
                            .filter(|mapping| *mapping == forwarding)
                            .map(|_| endpoint.clone())
                    },
                )
            }
            DesiredTunnel::CloudflareQuick => {
                let binary = match pre_resolved_cloudflared {
                    Some(path) => path,
                    None => self.ensure_cloudflared_binary()?,
                };
                let quick_shim = self.quick_tunnel_outbound_proxy().and_then(|proxy| {
                    QuickTunnelProvisionShim::start(proxy, self.quick_tunnel_upstream_url()).ok()
                });
                let local_url = format!("http://127.0.0.1:{}", self.local_port);
                let mut command = crate::updater::hidden_command(binary);
                command.args(["tunnel", "--no-autoupdate"]);
                if let Some(ref shim) = quick_shim {
                    command.args(["--quick-service", shim.url()]);
                }
                command
                    .args(["--url", &local_url])
                    .env_remove("TUNNEL_TOKEN");
                let result = self.start_cloudflare_attempt(
                    session_id,
                    "Cloudflare 临时隧道",
                    command,
                    cloudflare_quick_endpoint,
                );
                drop(quick_shim);
                result
            }
            DesiredTunnel::CloudflareNamed { domain, token } => {
                let binary = match pre_resolved_cloudflared {
                    Some(path) => path,
                    None => self.ensure_cloudflared_binary()?,
                };
                let endpoint = format!("https://{domain}/mcp");
                let mut command = crate::updater::hidden_command(binary);
                command
                    .args(["tunnel", "--no-autoupdate", "run"])
                    .env("TUNNEL_TOKEN", token);
                self.start_cloudflare_attempt(
                    session_id,
                    "Cloudflare 固定域名",
                    command,
                    move |line| cloudflare_named_registered(line).then(|| endpoint.clone()),
                )
            }
        }
    }

    fn start_ssh_attempt(
        &self,
        session_id: u64,
        provider: &str,
        arguments: Vec<String>,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<ConnectedAttempt, String> {
        let mut command = crate::updater::hidden_command(crate::updater::ssh_program());
        command
            .args([
                "-S",
                "none",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ForkAfterAuthentication=no",
                "-o",
                "ForwardAgent=no",
                "-o",
                "PermitLocalCommand=no",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ServerAliveInterval=30",
                "-o",
                "ServerAliveCountMax=3",
            ])
            .args(arguments)
            .env("LC_ALL", "C");
        self.spawn_and_verify_tunnel(
            session_id,
            provider,
            command,
            |error| format!("无法启动系统 SSH：{error}"),
            "连接隧道超时，请检查网络和 SSH 配置",
            "SSH 连接已退出",
            SSH_VERIFY_ERROR,
            endpoint_from_line,
        )
    }

    fn start_cloudflare_attempt(
        &self,
        session_id: u64,
        provider: &str,
        command: Command,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<ConnectedAttempt, String> {
        self.spawn_and_verify_tunnel(
            session_id,
            provider,
            command,
            |error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    CLOUDFLARE_MISSING_BIN_ERROR.into()
                } else {
                    format!("无法启动 cloudflared：{error}")
                }
            },
            "连接 Cloudflare 隧道超时，请检查网络或 Tunnel 配置",
            "cloudflared 进程已退出",
            CLOUDFLARE_VERIFY_ERROR,
            endpoint_from_line,
        )
        .map_err(humanize_cloudflare_tunnel_error)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_and_verify_tunnel(
        &self,
        session_id: u64,
        provider: &str,
        mut command: Command,
        map_spawn_error: impl FnOnce(std::io::Error) -> String,
        timeout_message: &str,
        disconnected_message: &str,
        verify_error_message: &str,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<ConnectedAttempt, String> {
        let generation = self.allocate_generation();
        let (reader, writer) = pipe().map_err(|error| error.to_string())?;
        let child_result = command
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(|error| error.to_string())?)
            .stderr(writer)
            .spawn();
        drop(command);
        let mut child = child_result.map_err(map_spawn_error)?;

        let (sender, receiver) = mpsc::channel::<HandshakeMessage>();
        let (activated_tx, activated_rx) = mpsc::channel::<bool>();
        let manager = self.clone();
        thread::spawn(move || {
            let mut handshake_sender = Some(sender);
            for line in BufReader::new(reader).lines().map_while(Result::ok) {
                if let Some(tx) = handshake_sender.as_ref() {
                    if let Some(endpoint) = endpoint_from_line(&line) {
                        let _ = tx.send(HandshakeMessage::Endpoint(endpoint));
                        handshake_sender = None;
                    } else {
                        let _ = tx.send(HandshakeMessage::Line(line));
                    }
                } else if let Some(next_endpoint) = endpoint_from_line(&line)
                    && let Some(rotated_status) = apply_rotated_endpoint_status(
                        &manager.state,
                        &manager.allowed_hosts,
                        generation,
                        next_endpoint,
                    )
                {
                    emit_status(&manager.listener, rotated_status);
                }
            }

            if handshake_sender.is_some() {
                return;
            }
            if !matches!(activated_rx.recv(), Ok(true)) {
                return;
            }
            manager.handle_unexpected_tunnel_exit(generation);
        });

        let started = Instant::now();
        let mut last_error: Option<String> = None;
        let endpoint = loop {
            if !self.is_session_active(session_id) {
                break Err("隧道连接已取消".into());
            }
            let remaining = Duration::from_secs(30).saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break Err(timeout_message.into());
            }
            let wait_slice = remaining.min(Duration::from_millis(100));
            match receiver.recv_timeout(wait_slice) {
                Ok(HandshakeMessage::Endpoint(endpoint)) => {
                    break self.verify_endpoint(session_id, endpoint).map_err(|error| {
                        if error == SSH_VERIFY_ERROR {
                            verify_error_message.to_string()
                        } else {
                            error
                        }
                    });
                }
                Ok(HandshakeMessage::Line(line)) => {
                    let trimmed = line.trim();
                    let is_box_border = !trimmed.is_empty()
                        && trimmed
                            .bytes()
                            .all(|byte| matches!(byte, b'+' | b'-' | b'|' | b' '));
                    if !trimmed.is_empty() && !trimmed.starts_with("debug") && !is_box_border {
                        let line_is_err = trimmed.contains("ERR ") || trimmed.starts_with("ERR");
                        let prev_is_err = last_error
                            .as_deref()
                            .is_some_and(|prev| prev.contains("ERR ") || prev.starts_with("ERR"));
                        if line_is_err || !prev_is_err {
                            last_error = Some(line);
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= Duration::from_secs(30) {
                        break Err(timeout_message.into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(last_error.unwrap_or_else(|| disconnected_message.into()));
                }
            }
        };

        let endpoint = match endpoint {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = activated_tx.send(false);
                let _ = child.kill();
                let _ = child.wait();
                self.clear_hosts_for_session(session_id);
                return Err(error);
            }
        };

        Ok(ConnectedAttempt {
            child,
            provider: provider.into(),
            endpoint,
            generation,
            activated_tx,
        })
    }

    fn handle_unexpected_tunnel_exit(&self, generation: u64) {
        let (session_id, desired, drop_status) = {
            let mut guard = self.state.lock().unwrap();
            if guard.generation != generation {
                return;
            }
            let Some(desired) = guard.desired.clone() else {
                return;
            };
            if let Some(mut child) = guard.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            self.allowed_hosts.clear();
            guard.reconnecting = true;
            guard.endpoint = None;
            guard.error = Some(RECONNECTING_ERROR_MESSAGE.into());
            (guard.session_id, desired, guard.snapshot())
        };

        emit_status(&self.listener, drop_status);
        self.run_reconnect_loop(session_id, desired);
    }

    fn run_reconnect_loop(&self, session_id: u64, desired: DesiredTunnel) {
        let schedule = self.reconnect_backoff_schedule();
        let mut attempt_index = 0usize;

        loop {
            let delay = schedule
                .get(attempt_index)
                .or_else(|| schedule.last())
                .copied()
                .unwrap_or(Duration::from_secs(30));

            if !self.sleep_reconnect_backoff(session_id, delay) {
                return;
            }

            match self.connect_desired(session_id, &desired, None) {
                Ok(mut connected) => {
                    let snapshot = {
                        let mut guard = self.state.lock().unwrap();
                        if guard.session_id != session_id
                            || guard.desired.is_none()
                            || !guard.reconnecting
                        {
                            drop(guard);
                            let _ = connected.activated_tx.send(false);
                            let _ = connected.child.kill();
                            let _ = connected.child.wait();
                            return;
                        }
                        guard.generation = connected.generation;
                        guard.child = Some(connected.child);
                        guard.provider = Some(connected.provider);
                        guard.endpoint = Some(connected.endpoint);
                        guard.reconnecting = false;
                        guard.error = None;
                        guard.snapshot()
                    };
                    emit_status(&self.listener, snapshot);
                    let _ = connected.activated_tx.send(true);
                    return;
                }
                Err(err) => {
                    let fail_status = {
                        let mut guard = self.state.lock().unwrap();
                        if guard.session_id != session_id
                            || guard.desired.is_none()
                            || !guard.reconnecting
                        {
                            return;
                        }
                        self.allowed_hosts.clear();
                        guard.error = Some(format!("自动重连失败（即将重试）：{err}"));
                        guard.snapshot()
                    };
                    emit_status(&self.listener, fail_status);
                    attempt_index = attempt_index.saturating_add(1);
                }
            }
        }
    }

    fn reconnect_backoff_schedule(&self) -> Vec<Duration> {
        #[cfg(test)]
        {
            return self.reconnect_backoff.lock().unwrap().clone();
        }
        #[cfg(not(test))]
        {
            DEFAULT_RECONNECT_BACKOFF_SECS
                .into_iter()
                .map(Duration::from_secs)
                .collect()
        }
    }

    fn sleep_reconnect_backoff(&self, session_id: u64, total: Duration) -> bool {
        let started = Instant::now();
        while started.elapsed() < total {
            if !self.is_reconnect_session_active(session_id) {
                return false;
            }
            let remaining = total.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(50)));
        }
        self.is_reconnect_session_active(session_id)
    }

    fn is_session_active(&self, session_id: u64) -> bool {
        self.state.lock().unwrap().session_id == session_id
    }

    fn is_reconnect_session_active(&self, session_id: u64) -> bool {
        let guard = self.state.lock().unwrap();
        guard.session_id == session_id && guard.desired.is_some() && guard.reconnecting
    }

    fn allow_host_for_session(&self, session_id: u64, host: String) -> bool {
        let guard = self.state.lock().unwrap();
        if guard.session_id != session_id {
            return false;
        }
        self.allowed_hosts.allow(host);
        true
    }

    fn clear_hosts_for_session(&self, session_id: u64) {
        let guard = self.state.lock().unwrap();
        if guard.session_id == session_id {
            self.allowed_hosts.clear();
        }
    }

    fn verify_endpoint(&self, session_id: u64, endpoint: String) -> Result<String, String> {
        let host = url_host(&endpoint).ok_or("隧道返回了无效的地址")?;
        let is_trycloudflare = host.ends_with(".trycloudflare.com");
        if !self.allow_host_for_session(session_id, host) {
            return Err("隧道连接已取消".into());
        }

        #[cfg(test)]
        if let Some(verifier) = self.test_verifier.read().ok().and_then(|v| v.clone()) {
            return verifier(&endpoint).map(|()| endpoint);
        }

        let verify_timeout = if is_trycloudflare {
            Duration::from_secs(40)
        } else {
            Duration::from_secs(20)
        };
        let maybe_proxy = crate::updater::effective_outbound_proxy();
        let expected_instance = self.allowed_hosts.instance().to_string();
        let deadline = Instant::now() + verify_timeout;
        let mut attempt = 0u32;
        loop {
            if !self.is_session_active(session_id) {
                return Err("隧道连接已取消".into());
            }
            attempt = attempt.saturating_add(1);

            if let Some(ref proxy) = maybe_proxy {
                if probe_endpoint_once(&endpoint, &expected_instance, Some(proxy.as_str()))? {
                    return Ok(endpoint);
                }
                if !self.is_session_active(session_id) {
                    return Err("隧道连接已取消".into());
                }
                if Instant::now() < deadline
                    && probe_endpoint_once(&endpoint, &expected_instance, None)?
                {
                    return Ok(endpoint);
                }
            } else if probe_endpoint_once(&endpoint, &expected_instance, None)? {
                return Ok(endpoint);
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }

            let sleep_ms = 250u64.saturating_mul(u64::from(attempt)).min(1000);
            let target_sleep =
                Duration::from_millis(sleep_ms).min(deadline.saturating_duration_since(now));
            let sleep_started = Instant::now();
            while sleep_started.elapsed() < target_sleep {
                if !self.is_session_active(session_id) {
                    return Err("隧道连接已取消".into());
                }
                let slice = target_sleep
                    .saturating_sub(sleep_started.elapsed())
                    .min(Duration::from_millis(50));
                if slice.is_zero() {
                    break;
                }
                thread::sleep(slice);
            }
        }
        Err(SSH_VERIFY_ERROR.into())
    }

    fn quick_tunnel_outbound_proxy(&self) -> Option<String> {
        #[cfg(test)]
        {
            self.test_quick_proxy.read().ok().and_then(|guard| guard.clone())
        }
        #[cfg(not(test))]
        {
            crate::updater::effective_outbound_proxy()
        }
    }

    fn quick_tunnel_upstream_url(&self) -> String {
        #[cfg(test)]
        if let Some(url) = self
            .test_quick_upstream
            .read()
            .ok()
            .and_then(|guard| guard.clone())
        {
            return url;
        }
        QUICK_TUNNEL_UPSTREAM_URL.to_string()
    }

    #[cfg(all(test, unix))]
    fn set_test_reconnect_backoff(&self, schedule: Vec<Duration>) {
        *self.reconnect_backoff.lock().unwrap() = schedule;
    }

    #[cfg(all(test, unix))]
    fn set_test_verifier(
        &self,
        verifier: impl Fn(&str) -> Result<(), String> + Send + Sync + 'static,
    ) {
        *self.test_verifier.write().unwrap() = Some(Arc::new(verifier));
    }

    #[cfg(all(test, unix))]
    fn set_test_quick_proxy(&self, proxy: Option<String>, upstream: Option<String>) {
        *self.test_quick_proxy.write().unwrap() = proxy;
        *self.test_quick_upstream.write().unwrap() = upstream;
    }
}

struct QuickTunnelProvisionShim {
    url: String,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl QuickTunnelProvisionShim {
    fn start(proxy: String, upstream_url: String) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|error| format!("无法启动本地临时隧道代理垫片：{error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("无法配置本地临时隧道代理垫片：{error}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|error| format!("无法读取本地临时隧道代理垫片端口：{error}"))?;
        let url = format!("http://127.0.0.1:{}", local_addr.port());
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);

        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        handle_quick_tunnel_shim_client(&mut stream, &proxy, &upstream_url);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        Ok(Self {
            url,
            stop,
            worker: Some(worker),
        })
    }

    fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for QuickTunnelProvisionShim {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn shim_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "OK",
    }
}

fn write_shim_http_response(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = shim_reason_phrase(status);
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_quick_tunnel_shim_client(stream: &mut TcpStream, proxy: &str, upstream_url: &str) {
    const MAX_HEADER_BYTES: usize = 16 * 1024;
    const MAX_BODY_BYTES: usize = 64 * 1024;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_terminator(&buf) {
            if pos > MAX_HEADER_BYTES {
                let _ = write_shim_http_response(
                    stream,
                    431,
                    br#"{"success":false,"error":"request headers too large"}"#,
                );
                return;
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            let _ = write_shim_http_response(
                stream,
                431,
                br#"{"success":false,"error":"request headers too large"}"#,
            );
            return;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(read_len) => buf.extend_from_slice(&chunk[..read_len]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    };

    let Ok(header_text) = std::str::from_utf8(&buf[..header_end]) else {
        let _ = write_shim_http_response(
            stream,
            400,
            br#"{"success":false,"error":"invalid utf-8 headers"}"#,
        );
        return;
    };

    let mut lines = header_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut req_parts = request_line.split_whitespace();
    let Some(_method) = req_parts.next() else {
        let _ = write_shim_http_response(
            stream,
            400,
            br#"{"success":false,"error":"malformed request line"}"#,
        );
        return;
    };
    let Some(raw_target) = req_parts.next() else {
        let _ = write_shim_http_response(
            stream,
            400,
            br#"{"success":false,"error":"malformed request target"}"#,
        );
        return;
    };
    if !raw_target.starts_with("/tunnel") {
        let _ = write_shim_http_response(stream, 404, br#"{"success":false,"error":"not found"}"#);
        return;
    }

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            match val.trim().parse::<usize>() {
                Ok(len) if len <= MAX_BODY_BYTES => content_length = len,
                Ok(_) => {
                    let _ = write_shim_http_response(
                        stream,
                        413,
                        br#"{"success":false,"error":"payload too large"}"#,
                    );
                    return;
                }
                Err(_) => {
                    let _ = write_shim_http_response(
                        stream,
                        400,
                        br#"{"success":false,"error":"invalid content-length"}"#,
                    );
                    return;
                }
            }
        }
    }

    let body_start = header_end + 4;
    let already_buffered = &buf[body_start..];
    let mut req_body = Vec::with_capacity(content_length);
    let initial_take = already_buffered.len().min(content_length);
    req_body.extend_from_slice(&already_buffered[..initial_take]);

    while req_body.len() < content_length {
        let remaining = content_length - req_body.len();
        let max_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..max_read]) {
            Ok(0) => {
                let _ = write_shim_http_response(
                    stream,
                    400,
                    br#"{"success":false,"error":"unexpected eof reading request body"}"#,
                );
                return;
            }
            Ok(read_len) => req_body.extend_from_slice(&chunk[..read_len]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        }
    }

    let (status, resp_body) = provision_quick_tunnel_upstream(upstream_url, proxy, &req_body);
    let _ = write_shim_http_response(stream, status, &resp_body);
}

struct UpstreamCurlOutcome {
    http_code: Option<u16>,
    body: Vec<u8>,
    error_detail: String,
}

fn run_quick_tunnel_curl_attempt(
    upstream_url: &str,
    proxy: Option<&str>,
    connect_timeout_secs: &str,
    max_time_secs: &str,
    req_body: &[u8],
) -> UpstreamCurlOutcome {
    #[cfg(test)]
    let proto_rule = if upstream_url.starts_with("http://127.0.0.1:") {
        "=http,https"
    } else {
        "=https"
    };
    #[cfg(not(test))]
    let proto_rule = "=https";

    let mut cmd = crate::updater::hidden_command(crate::updater::curl_program());
    cmd.args(["--disable", "--silent", "--show-error"]);
    if let Some(proxy_url) = proxy {
        cmd.args(["--noproxy", "", "-x", proxy_url]);
    } else {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.args([
        "--connect-timeout",
        connect_timeout_secs,
        "--max-time",
        max_time_secs,
        "--proto",
        proto_rule,
        "-H",
        "User-Agent: cloudflared/2026.12.1",
        "-H",
        "Content-Type: application/json",
        "--write-out",
        "\n%{http_code}",
        "-X",
        "POST",
    ]);

    let has_body = !req_body.is_empty();
    if has_body {
        cmd.args(["--data-binary", "@-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    } else {
        cmd.args(["--data-binary", ""])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    cmd.arg("--").arg(upstream_url);

    let output = if has_body {
        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(req_body);
                }
                child.wait_with_output()
            }
            Err(err) => Err(err),
        }
    } else {
        cmd.output()
    };

    let Ok(out) = output else {
        return UpstreamCurlOutcome {
            http_code: None,
            body: Vec::new(),
            error_detail: "failed to spawn curl".into(),
        };
    };

    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let (body_slice, status_slice) = match out.stdout.iter().rposition(|&b| b == b'\n') {
        Some(idx) => (&out.stdout[..idx], &out.stdout[idx + 1..]),
        None => (&out.stdout[..], &[][..]),
    };
    let parsed_code = std::str::from_utf8(status_slice)
        .ok()
        .and_then(|text| text.trim().parse::<u16>().ok())
        .filter(|&code| code >= 100);

    let http_code = if out.status.success() {
        parsed_code
    } else {
        None
    };

    UpstreamCurlOutcome {
        http_code,
        body: body_slice.to_vec(),
        error_detail: if stderr.is_empty() {
            format!("curl exited with {:?}", out.status.code())
        } else {
            stderr
        },
    }
}

fn provision_quick_tunnel_upstream(
    upstream_url: &str,
    proxy: &str,
    req_body: &[u8],
) -> (u16, Vec<u8>) {
    let first = run_quick_tunnel_curl_attempt(upstream_url, Some(proxy), "8", "12", req_body);
    if let Some(code) = first.http_code {
        if (200..=299).contains(&code) {
            return (code, first.body);
        }
        if code != 429 && code < 500 {
            return (code, first.body);
        }
    }

    let second = run_quick_tunnel_curl_attempt(upstream_url, None, "6", "10", req_body);
    if let Some(second_code) = second.http_code
        && ((200..=299).contains(&second_code) || first.http_code.is_none())
    {
        return (second_code, second.body);
    }

    if let Some(first_code) = first.http_code {
        return (first_code, first.body);
    }

    let detail = if !first.error_detail.is_empty() {
        first.error_detail
    } else {
        second.error_detail
    };
    let fallback_json = serde_json::json!({
        "success": false,
        "error": format!("quick tunnel upstream unreachable: {detail}"),
    })
    .to_string()
    .into_bytes();
    (502, fallback_json)
}

fn probe_endpoint_once(
    endpoint: &str,
    expected_instance: &str,
    proxy: Option<&str>,
) -> Result<bool, String> {
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = crate::updater::hidden_command(crate::updater::curl_program());
    cmd.args(["--disable", "--silent", "--head"]);
    if let Some(proxy_url) = proxy {
        cmd.args(["--noproxy", "", "-x", proxy_url]);
    } else {
        cmd.args(["--noproxy", "*"]);
    }
    cmd.args([
        "--connect-timeout",
        "4",
        "--max-time",
        "5",
        "--proto",
        "=https",
        "--output",
        null_sink,
        "--write-out",
        "%{http_code}",
        "--dump-header",
        "-",
        "--",
        endpoint,
    ]);
    let probe = cmd
        .output()
        .map_err(|error| format!("无法检查远程地址：{error}"))?;
    let headers = String::from_utf8_lossy(&probe.stdout);
    Ok(probe.status.success()
        && headers.ends_with("401")
        && headers.lines().any(|line| {
            line.split_once(':').is_some_and(|(header, value)| {
                header.eq_ignore_ascii_case(INSTANCE_HEADER) && value.trim() == expected_instance
            })
        }))
}

fn humanize_cloudflare_tunnel_error(raw: String) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("quick tunnel provisioning failed with status 429")
        || (lower.contains("429") && lower.contains("quick tunnel"))
    {
        return CLOUDFLARE_QUICK_RATE_LIMIT_ERROR.to_string();
    }
    raw
}

enum HandshakeMessage {
    Endpoint(String),
    Line(String),
}

fn emit_status(listener: &RwLock<Option<StatusListener>>, status: TunnelStatus) {
    let callback = listener.read().ok().and_then(|guard| guard.clone());
    if let Some(callback) = callback {
        callback(status);
    }
}

fn apply_rotated_endpoint_status(
    state: &Mutex<TunnelState>,
    allowed_hosts: &RemoteHostAllowlist,
    generation: u64,
    next_endpoint: String,
) -> Option<TunnelStatus> {
    let host = url_host(&next_endpoint)?;
    let mut guard = state.lock().unwrap();
    if guard.generation != generation || guard.child.is_none() {
        return None;
    }
    if guard.endpoint.as_deref() == Some(next_endpoint.as_str()) {
        return None;
    }
    allowed_hosts.allow(host);
    guard.endpoint = Some(next_endpoint);
    guard.error = None;
    Some(guard.snapshot())
}

#[cfg(test)]
fn apply_rotated_endpoint(
    state: &Mutex<TunnelState>,
    allowed_hosts: &RemoteHostAllowlist,
    generation: u64,
    next_endpoint: String,
) -> bool {
    apply_rotated_endpoint_status(state, allowed_hosts, generation, next_endpoint).is_some()
}

fn format_ssh_path(path: &Path) -> String {
    #[cfg(windows)]
    {
        format_windows_ssh_path_str(&path.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        format!("{path:?}")
    }
}

#[cfg(any(windows, test))]
fn format_windows_ssh_path_str(raw: &str) -> String {
    format!("\"{}\"", raw.replace('\\', "/").replace('"', ""))
}

fn managed_cloudflared_path(data_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        data_dir.join("bin").join("cloudflared.exe")
    }
    #[cfg(not(windows))]
    {
        data_dir.join("bin").join("cloudflared")
    }
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn explicit_cloudflared_env() -> Option<PathBuf> {
    let explicit = std::env::var("SHARE_FILE_MCP_CLOUDFLARED_BIN").ok()?;
    let trimmed = explicit.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn default_system_cloudflared_candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(dir) = std::env::var_os(env_key) {
                candidates.push(PathBuf::from(dir).join("cloudflared").join("cloudflared.exe"));
            }
        }
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local_app_data)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links")
                    .join("cloudflared.exe"),
            );
        }
        candidates
    }
    #[cfg(not(windows))]
    {
        let mut candidates = vec![
            PathBuf::from("/opt/homebrew/bin/cloudflared"),
            PathBuf::from("/usr/local/bin/cloudflared"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            candidates.push(PathBuf::from(home).join(".local/bin/cloudflared"));
        }
        candidates
    }
}

fn find_cloudflared_on_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let locator = ("where.exe", "cloudflared");
    #[cfg(not(windows))]
    let locator = ("/usr/bin/which", "cloudflared");

    if let Ok(output) = crate::updater::hidden_command(locator.0)
        .arg(locator.1)
        .stdin(Stdio::null())
        .output()
        && output.status.success()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let resolved = line.trim();
            if !resolved.is_empty() {
                let candidate = PathBuf::from(resolved);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }

    let fallback_bin = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    crate::updater::hidden_command(fallback_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()
        .filter(|status| status.success())
        .map(|_| PathBuf::from(fallback_bin))
}

fn find_cloudflared_binary(data_dir: &Path) -> CloudflaredStatus {
    find_cloudflared_binary_with(
        data_dir,
        explicit_cloudflared_env(),
        &default_system_cloudflared_candidates(),
        true,
    )
}

fn find_cloudflared_binary_with(
    data_dir: &Path,
    explicit_env: Option<PathBuf>,
    system_candidates: &[PathBuf],
    search_path: bool,
) -> CloudflaredStatus {
    let managed_path = managed_cloudflared_path(data_dir);

    if let Some(explicit) = explicit_env
        && is_executable_file(&explicit)
    {
        let is_managed = explicit == managed_path;
        return CloudflaredStatus {
            installed: true,
            path: Some(explicit.to_string_lossy().into_owned()),
            managed: is_managed,
        };
    }

    if is_executable_file(&managed_path) {
        return CloudflaredStatus {
            installed: true,
            path: Some(managed_path.to_string_lossy().into_owned()),
            managed: true,
        };
    }

    for candidate in system_candidates {
        if is_executable_file(candidate) {
            return CloudflaredStatus {
                installed: true,
                path: Some(candidate.to_string_lossy().into_owned()),
                managed: false,
            };
        }
    }

    if search_path && let Some(path_bin) = find_cloudflared_on_path() {
        let is_managed = path_bin == managed_path;
        return CloudflaredStatus {
            installed: true,
            path: Some(path_bin.to_string_lossy().into_owned()),
            managed: is_managed,
        };
    }

    CloudflaredStatus {
        installed: false,
        path: None,
        managed: false,
    }
}

#[cfg(target_os = "macos")]
fn current_cloudflared_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        std::env::consts::ARCH
    }
}

fn cloudflared_release_asset_name() -> &'static str {
    #[cfg(windows)]
    {
        if cfg!(target_arch = "x86") {
            "cloudflared-windows-386.exe"
        } else {
            "cloudflared-windows-amd64.exe"
        }
    }
    #[cfg(not(windows))]
    {
        if cfg!(target_arch = "aarch64") {
            "cloudflared-darwin-arm64.tgz"
        } else {
            "cloudflared-darwin-amd64.tgz"
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_safe_homebrew_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('.')
        && !token.starts_with('-')
        && !token.contains("..")
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "macos")]
fn fetch_homebrew_formula_json(mirror_base: &str) -> Result<String, String> {
    let trimmed_base = mirror_base.trim().trim_end_matches('/');
    if trimmed_base.is_empty() {
        return Err("镜像地址为空".into());
    }
    let formula_url = format!("{trimmed_base}/api/formula/cloudflared.json");
    let output = crate::updater::hidden_command(crate::updater::curl_program())
        .args([
            "--disable",
            "--noproxy",
            "*",
            "--proto",
            "=https,file",
            "-fsSL",
            "--connect-timeout",
            "6",
            "--max-time",
            "15",
            "-H",
            "User-Agent: Share-File-MCP",
            "--",
            &formula_url,
        ])
        .output()
        .map_err(|error| format!("无法调用 curl 请求镜像元数据：{error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "请求镜像元数据失败".into()
        } else {
            format!("请求镜像元数据失败：{stderr}")
        });
    }
    String::from_utf8(output.stdout).map_err(|error| format!("镜像元数据 UTF-8 无效：{error}"))
}

#[cfg(any(target_os = "macos", test))]
fn resolve_homebrew_bottle_for_arch(
    formula_json: &str,
    mirror_base: &str,
    target_arch: &str,
) -> Result<HomebrewBottleSpec, String> {
    let trimmed_base = mirror_base.trim().trim_end_matches('/');
    if trimmed_base.is_empty() {
        return Err("镜像地址为空".into());
    }

    let parsed: serde_json::Value =
        serde_json::from_str(formula_json).map_err(|error| format!("解析镜像元数据失败：{error}"))?;

    let raw_stable = parsed
        .get("versions")
        .and_then(|versions| versions.get("stable"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .ok_or_else(|| "镜像元数据缺少 versions.stable".to_string())?;
    if !is_safe_homebrew_token(raw_stable) {
        return Err("镜像元数据中的版本号格式不安全".into());
    }

    let revision = parsed
        .get("revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let version = if revision > 0 {
        format!("{raw_stable}_{revision}")
    } else {
        raw_stable.to_string()
    };

    let bottle_stable = parsed
        .get("bottle")
        .and_then(|bottle| bottle.get("stable"))
        .ok_or_else(|| "镜像元数据缺少 bottle.stable".to_string())?;
    let rebuild = bottle_stable
        .get("rebuild")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let files = bottle_stable
        .get("files")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "镜像元数据缺少 bottle.stable.files".to_string())?;

    let (tag, sha256) = select_homebrew_bottle_tag_and_sha256(files, target_arch)
        .ok_or_else(|| format!("镜像中未找到适用于 {target_arch} 的有效 macOS 安装包"))?;

    let archive_name = if rebuild > 0 {
        format!("cloudflared-{version}.{tag}.bottle.{rebuild}.tar.gz")
    } else {
        format!("cloudflared-{version}.{tag}.bottle.tar.gz")
    };
    let download_url = format!("{trimmed_base}/{archive_name}");
    let tar_member_path = format!("cloudflared/{version}/bin/cloudflared");

    Ok(HomebrewBottleSpec {
        version,
        tag,
        rebuild,
        sha256,
        archive_name,
        download_url,
        tar_member_path,
    })
}

#[cfg(any(target_os = "macos", test))]
fn select_homebrew_bottle_tag_and_sha256(
    files: &serde_json::Map<String, serde_json::Value>,
    target_arch: &str,
) -> Option<(String, String)> {
    let valid_sha256_for_tag = |tag: &str| -> Option<String> {
        if !is_safe_homebrew_token(tag) {
            return None;
        }
        let raw_sha = files.get(tag)?.get("sha256")?.as_str()?.trim();
        (raw_sha.len() == 64 && raw_sha.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| raw_sha.to_ascii_lowercase())
    };

    match target_arch {
        "aarch64" => {
            for preferred in ["arm64_sonoma", "arm64_sequoia", "arm64_tahoe"] {
                if let Some(sha) = valid_sha256_for_tag(preferred) {
                    return Some((preferred.to_string(), sha));
                }
            }
            for tag in files.keys() {
                if tag.starts_with("arm64_")
                    && !tag.contains("linux")
                    && let Some(sha) = valid_sha256_for_tag(tag)
                {
                    return Some((tag.clone(), sha));
                }
            }
            None
        }
        "x86_64" => {
            for preferred in ["sonoma", "sequoia", "tahoe", "ventura"] {
                if let Some(sha) = valid_sha256_for_tag(preferred) {
                    return Some((preferred.to_string(), sha));
                }
            }
            for tag in files.keys() {
                if !tag.starts_with("arm64_")
                    && !tag.contains("linux")
                    && !tag.contains("all")
                    && let Some(sha) = valid_sha256_for_tag(tag)
                {
                    return Some((tag.clone(), sha));
                }
            }
            None
        }
        _ => None,
    }
}

fn fetch_github_release_sha256(asset_name: &str) -> Option<String> {
    const GITHUB_RELEASE_API_URL: &str =
        "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";

    let run_attempt = |proxy: Option<&str>| -> Option<std::process::Output> {
        let mut cmd = crate::updater::hidden_command(crate::updater::curl_program());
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
        } else {
            cmd.args(["--connect-timeout", "10"]);
        }
        cmd.args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--max-time",
            "15",
            "-H",
            "User-Agent: Share-File-MCP",
            "--",
            GITHUB_RELEASE_API_URL,
        ]);
        cmd.output().ok().filter(|out| out.status.success())
    };

    let output =
        if let Some(proxy_url) = crate::updater::system_proxy_for_url(GITHUB_RELEASE_API_URL) {
            run_attempt(Some(&proxy_url)).or_else(|| run_attempt(None))?
        } else {
            run_attempt(None)?
        };
    let body = std::str::from_utf8(&output.stdout).ok()?;
    extract_github_asset_sha256(body, asset_name)
}

fn extract_github_asset_sha256(release_json: &str, asset_name: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(release_json).ok()?;
    let assets = parsed.get("assets")?.as_array()?;
    for asset in assets {
        if asset.get("name").and_then(serde_json::Value::as_str) != Some(asset_name) {
            continue;
        }
        let digest = asset.get("digest").and_then(serde_json::Value::as_str)?;
        let hex = digest
            .strip_prefix("sha256:")
            .or_else(|| digest.strip_prefix("SHA256:"))?
            .trim();
        if hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

fn verify_sha256_digest(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual_hex = hex_encode(Sha256::digest(bytes).as_slice());
    if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err("cloudflared 安装包 SHA-256 校验失败，文件可能已损坏或被篡改".into());
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn unique_timestamp_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn cloudflare_quick_endpoint(line: &str) -> Option<String> {
    let mut rest = line;
    while let Some(index) = rest.find("https://") {
        let after_scheme = &rest[index + "https://".len()..];
        let host_len = after_scheme
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            .count();
        if !matches!(after_scheme.as_bytes().get(host_len), Some(b':')) {
            let host = after_scheme[..host_len]
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if let Some(subdomain) = host.strip_suffix(".trycloudflare.com")
                && !subdomain.is_empty()
                && host != "api.trycloudflare.com"
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                && subdomain.split('.').all(|label| {
                    !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
                })
            {
                return Some(format!("https://{host}/mcp"));
            }
        }
        rest = after_scheme;
    }
    None
}

fn cloudflare_named_registered(line: &str) -> bool {
    line.contains("Registered tunnel connection")
        || (line.contains("Connection") && line.contains("registered"))
}

fn validate_cloudflare_token(token: &str) -> Result<String, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("请输入 Cloudflare Tunnel Token".into());
    }
    if token.len() > 4096 {
        return Err("Cloudflare Tunnel Token 长度无效".into());
    }
    if token.starts_with('-')
        || !token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=' | b'+' | b'/' | b'.')
        })
    {
        return Err("Cloudflare Tunnel Token 格式无效".into());
    }
    Ok(token.into())
}

fn hosted_endpoint(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|part| {
        let part = part.trim_matches(|character: char| {
            !character.is_ascii_alphanumeric()
                && character != '.'
                && character != '-'
                && character != ':'
                && character != '/'
                && character != '_'
        });
        let url = part.strip_prefix("https://")?;
        let host = url.split('/').next()?;
        (host.ends_with(".lhr.life")
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')))
        .then(|| format!("https://{host}/mcp"))
    })
}

fn url_host(url: &str) -> Option<String> {
    url.strip_prefix("https://")
        .and_then(|url| url.split('/').next())
        .map(str::to_ascii_lowercase)
}

fn validate_ssh_user(user: &str) -> Result<String, String> {
    let user = user.trim();
    if user.is_empty()
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err("SSH 用户名只能包含字母、数字、点、下划线和连字符".into());
    }
    Ok(user.into())
}

fn validate_ssh_host(host: &str) -> Result<String, String> {
    let host = host.trim();
    let valid_name = !host.is_empty()
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
    if !valid_name && host.parse::<IpAddr>().is_err() {
        return Err("服务器地址请输入域名或 IP 地址".into());
    }
    Ok(host.into())
}

fn validate_domain(domain: &str) -> Result<String, String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if !valid {
        return Err("域名格式无效，请输入完整域名，例如 files.example.com".into());
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::{Arc, Mutex, MutexGuard},
        thread,
        time::{Duration, Instant},
    };
    #[cfg(unix)]
    use std::process::Command;

    use sha2::{Digest, Sha256};

    use super::{
        CLOUDFLARE_MISSING_BIN_ERROR, CloudflareNamedConfigView, CloudflaredStatus,
        HomebrewBottleSpec, cloudflare_named_registered, cloudflare_quick_endpoint,
        cloudflared_release_asset_name, extract_github_asset_sha256, find_cloudflared_binary_with,
        format_windows_ssh_path_str, hex_encode, hosted_endpoint, resolve_homebrew_bottle_for_arch,
        validate_cloudflare_token, validate_domain, validate_ssh_host, validate_ssh_user,
    };
    #[cfg(target_os = "macos")]
    use super::current_cloudflared_arch;
    #[cfg(unix)]
    use super::{CloudflareNamedInput, RECONNECTING_ERROR_MESSAGE, TunnelStatus};

    static CLOUDFLARED_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct ScopedCloudflaredEnv<'a> {
        _guard: MutexGuard<'a, ()>,
        previous_bin: Option<std::ffi::OsString>,
        previous_tgz_url: Option<std::ffi::OsString>,
    }

    impl<'a> ScopedCloudflaredEnv<'a> {
        fn set(path: &Path) -> Self {
            Self::set_vars(Some(path.as_os_str()), None)
        }

        fn set_tgz_url(url: &str) -> Self {
            Self::set_vars(None, Some(std::ffi::OsStr::new(url)))
        }

        fn set_vars(bin: Option<&std::ffi::OsStr>, tgz_url: Option<&std::ffi::OsStr>) -> Self {
            let guard = CLOUDFLARED_ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let previous_bin = std::env::var_os("SHARE_FILE_MCP_CLOUDFLARED_BIN");
            let previous_tgz_url = std::env::var_os("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL");
            // SAFETY: Guarded by CLOUDFLARED_ENV_LOCK across all tests in this binary.
            unsafe {
                match bin {
                    Some(value) => std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_BIN", value),
                    None => std::env::remove_var("SHARE_FILE_MCP_CLOUDFLARED_BIN"),
                }
                match tgz_url {
                    Some(value) => std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL", value),
                    None => std::env::remove_var("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL"),
                }
            }
            Self {
                _guard: guard,
                previous_bin,
                previous_tgz_url,
            }
        }
    }

    impl Drop for ScopedCloudflaredEnv<'_> {
        fn drop(&mut self) {
            // SAFETY: Still holding CLOUDFLARED_ENV_LOCK via `self._guard`.
            unsafe {
                match &self.previous_bin {
                    Some(value) => std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_BIN", value),
                    None => std::env::remove_var("SHARE_FILE_MCP_CLOUDFLARED_BIN"),
                }
                match &self.previous_tgz_url {
                    Some(value) => std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL", value),
                    None => std::env::remove_var("SHARE_FILE_MCP_CLOUDFLARED_TGZ_URL"),
                }
            }
        }
    }

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[cfg(unix)]
    fn build_mock_cloudflared_tgz(staging_dir: &Path, script_body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let pkg_dir = staging_dir.join("pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        let bin_path = pkg_dir.join("cloudflared");
        fs::write(&bin_path, script_body).unwrap();
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

        let archive_path = staging_dir.join(cloudflared_release_asset_name());
        let tar_status = Command::new("/usr/bin/tar")
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&pkg_dir)
            .arg("cloudflared")
            .status()
            .unwrap();
        assert!(tar_status.success(), "failed to build test cloudflared.tgz");
        archive_path
    }

    #[cfg(unix)]
    fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if predicate() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        predicate()
    }

    #[test]
    fn hosted_endpoint_uses_the_tunnel_domain_and_mcp_path() {
        assert_eq!(
            hosted_endpoint("https://395f93e344a0af.app.lhr.life"),
            Some("https://395f93e344a0af.app.lhr.life/mcp".into())
        );
    }

    #[test]
    fn cloudflare_quick_endpoint_extracts_trycloudflare_url_and_ignores_api_host() {
        assert_eq!(
            cloudflare_quick_endpoint(
                "2026-04-17T10:15:23Z INF |  https://random-words-here-42.trycloudflare.com                                  |"
            ),
            Some("https://random-words-here-42.trycloudflare.com/mcp".into())
        );
        assert_eq!(
            cloudflare_quick_endpoint(
                r#"2026-04-17T10:15:23Z INF Created tunnel url="https:// Calm-River.TryCloudflare.com""#
            ),
            None
        );
        assert_eq!(
            cloudflare_quick_endpoint(
                r#"2026-04-17T10:15:23Z INF Created tunnel url="https://Calm-River.TryCloudflare.com""#
            ),
            Some("https://calm-river.trycloudflare.com/mcp".into())
        );
        assert_eq!(
            cloudflare_quick_endpoint(
                "2026-04-17T10:15:22Z INF Requesting new quick Tunnel on https://api.trycloudflare.com/tunnel ..."
            ),
            None
        );
        assert_eq!(
            cloudflare_quick_endpoint("https://api.trycloudflare.com"),
            None
        );
        assert_eq!(cloudflare_quick_endpoint("https://trycloudflare.com"), None);
        assert_eq!(
            cloudflare_quick_endpoint("https://fake.trycloudflare.com.attacker.example"),
            None
        );
    }

    #[test]
    fn cloudflare_named_registration_matches_cloudflared_connection_logs() {
        assert!(cloudflare_named_registered(
            "2026-04-17T10:16:00Z INF Registered tunnel connection connIndex=0 connection=abcd location=lax01"
        ));
        assert!(cloudflare_named_registered(
            "2026-04-17T10:16:00Z INF Connection 1111-2222 registered connIndex=0 location=sjc01"
        ));
        assert!(!cloudflare_named_registered(
            "2026-04-17T10:15:59Z INF Starting tunnel tunnelID=0000"
        ));
    }

    #[test]
    fn validate_cloudflare_token_accepts_jwt_and_base64_and_rejects_invalid_inputs() {
        let valid_base64 =
            "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCIsInMiOiJ0b2tlbl9zZWNyZXQifQ==";
        let valid_jwt =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0dW5uZWxfZCI6IjEyMy1hYmNfNCJ9.sig+slash/123=";
        assert_eq!(
            validate_cloudflare_token(&format!("  {valid_base64}\n")).unwrap(),
            valid_base64
        );
        assert_eq!(validate_cloudflare_token(valid_jwt).unwrap(), valid_jwt);

        assert!(validate_cloudflare_token("").is_err());
        assert!(validate_cloudflare_token("   \t\n  ").is_err());
        assert!(validate_cloudflare_token("eyJhIjoi space_inside").is_err());
        assert!(validate_cloudflare_token("eyJhIjoi\nnewline_inside").is_err());
        assert!(validate_cloudflare_token("eyJhIjoi\0null_byte").is_err());
        assert!(validate_cloudflare_token("--url=http://evil.example").is_err());
        assert!(validate_cloudflare_token("-f").is_err());
        assert!(validate_cloudflare_token(&"a".repeat(4097)).is_err());
    }

    #[test]
    fn cloudflare_missing_binary_returns_friendly_install_hint() {
        let data_dir = unique_temp_dir("share-file-mcp-cf-missing-bin");
        fs::create_dir_all(&data_dir).unwrap();
        let missing_bin = data_dir.join("nonexistent-cloudflared");
        let _env = ScopedCloudflaredEnv::set(&missing_bin);

        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            31234,
            crate::mcp::RemoteHostAllowlist::default(),
        );
        let err = match manager.start_cloudflare_quick() {
            Ok(_) => panic!("expected missing cloudflared binary to fail"),
            Err(error) => error,
        };
        assert_eq!(err, CLOUDFLARE_MISSING_BIN_ERROR);

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cloudflare_quick_spawns_cloudflared_targeting_local_mcp_port() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let data_dir = unique_temp_dir("share-file-mcp-cf-quick");
        fs::create_dir_all(&data_dir).unwrap();

        let args_file = data_dir.join("quick-args.txt");
        let mock_script = data_dir.join("mock-cloudflared-quick.sh");
        fs::write(
            &mock_script,
            format!(
                "#!/bin/sh\nprintf '%s' \"$*\" > {:?}\necho 'ERR quick mock exit' >&2\nexit 1\n",
                args_file
            ),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = ScopedCloudflaredEnv::set(&mock_script);
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            43123,
            crate::mcp::RemoteHostAllowlist::default(),
        );

        let err = match manager.start_cloudflare_quick() {
            Ok(_) => panic!("expected mock quick tunnel to exit"),
            Err(error) => error,
        };
        assert!(err.contains("ERR quick mock exit"));
        assert_eq!(
            fs::read_to_string(&args_file).unwrap(),
            "tunnel --no-autoupdate --url http://127.0.0.1:43123"
        );

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cloudflare_named_config_persists_with_0600_masks_secret_and_reuses_saved_token() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let data_dir = unique_temp_dir("share-file-mcp-cf-named");
        fs::create_dir_all(&data_dir).unwrap();

        let args_file = data_dir.join("captured-args.txt");
        let token_file = data_dir.join("captured-token.txt");
        let mock_script = data_dir.join("mock-cloudflared.sh");
        fs::write(
            &mock_script,
            format!(
                "#!/bin/sh\nprintf '%s' \"$*\" > {:?}\nprintf '%s' \"$TUNNEL_TOKEN\" > {:?}\necho 'ERR mock tunnel exit' >&2\nexit 1\n",
                args_file, token_file
            ),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = ScopedCloudflaredEnv::set(&mock_script);
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            31235,
            crate::mcp::RemoteHostAllowlist::default(),
        );

        // 1. Default view when no config file exists yet.
        assert_eq!(
            manager.cloudflare_named_config().unwrap(),
            CloudflareNamedConfigView {
                domain: String::new(),
                has_token: false,
            }
        );

        // 2. Empty token before any token has been saved is rejected clearly.
        let empty_err = match manager.start_cloudflare_named(CloudflareNamedInput {
            domain: "files.example.com".into(),
            token: "   ".into(),
        }) {
            Ok(_) => panic!("expected empty initial token to fail"),
            Err(error) => error,
        };
        assert_eq!(empty_err, "请输入 Cloudflare Tunnel Token");

        // 3. Starting with a valid token saves atomically with 0o600, masks secret in view,
        //    and passes TUNNEL_TOKEN via environment variable (never CLI flags).
        let secret_token = "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCIsInMiOiJzZWNyZXQifQ==";
        let run_err = match manager.start_cloudflare_named(CloudflareNamedInput {
            domain: "Files.Example.com.".into(),
            token: secret_token.into(),
        }) {
            Ok(_) => panic!("expected mock cloudflared script to exit with error"),
            Err(error) => error,
        };
        assert!(run_err.contains("ERR mock tunnel exit"));

        let config_path = data_dir.join("cloudflare-tunnel.json");
        assert!(config_path.is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let view = manager.cloudflare_named_config().unwrap();
        assert_eq!(
            view,
            CloudflareNamedConfigView {
                domain: "files.example.com".into(),
                has_token: true,
            }
        );
        let serialized_view = serde_json::to_string(&view).unwrap();
        assert_eq!(
            serialized_view,
            r#"{"domain":"files.example.com","hasToken":true}"#
        );
        assert!(!serialized_view.contains(secret_token));

        let captured_args = fs::read_to_string(&args_file).unwrap();
        assert_eq!(captured_args, "tunnel --no-autoupdate run");
        assert!(!captured_args.contains(secret_token));
        assert_eq!(fs::read_to_string(&token_file).unwrap(), secret_token);

        // 4. Subsequent launch with empty token reuses the saved token and updates domain.
        fs::remove_file(&token_file).unwrap();
        let reuse_err = match manager.start_cloudflare_named(CloudflareNamedInput {
            domain: "mcp.example.com".into(),
            token: String::new(),
        }) {
            Ok(_) => panic!("expected mock cloudflared script to exit with error"),
            Err(error) => error,
        };
        assert!(reuse_err.contains("ERR mock tunnel exit"));
        assert_eq!(fs::read_to_string(&token_file).unwrap(), secret_token);
        assert_eq!(
            manager.cloudflare_named_config().unwrap(),
            CloudflareNamedConfigView {
                domain: "mcp.example.com".into(),
                has_token: true,
            }
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn self_hosted_connection_fields_reject_ssh_option_injection() {
        assert!(validate_ssh_host("-oProxyCommand=bad").is_err());
        assert!(validate_ssh_user("-oProxyCommand=bad").is_err());
        assert!(validate_domain("example.com;rm").is_err());
        assert_eq!(
            validate_domain("Files.Example.com.").unwrap(),
            "files.example.com"
        );
    }

    #[test]
    fn self_hosted_connection_fields_are_saved_for_the_next_launch() {
        let data_dir = std::env::temp_dir().join(format!(
            "share-file-mcp-tunnel-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            30000,
            crate::mcp::RemoteHostAllowlist::default(),
        );
        let config = super::SelfHostedTunnelConfig {
            ssh_host: "server.example.com".into(),
            ssh_user: "ubuntu".into(),
            ssh_port: 2222,
            domain: "files.example.com".into(),
            remote_port: 18273,
        };
        manager.save_self_hosted_config(&config).unwrap();
        assert_eq!(manager.self_hosted_config().unwrap(), config);
        std::fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn hosted_tunnel_domain_rotation_updates_endpoint_and_host_allowlist() {
        use std::{process::Stdio, sync::Mutex};

        let allowed_hosts = crate::mcp::RemoteHostAllowlist::default();
        allowed_hosts.allow("first.app.lhr.life".into());
        #[cfg(windows)]
        let mut sleep_cmd = crate::updater::hidden_command("ping.exe");
        #[cfg(windows)]
        sleep_cmd.args(["-n", "6", "127.0.0.1"]);
        #[cfg(not(windows))]
        let mut sleep_cmd = crate::updater::hidden_command("/bin/sleep");
        #[cfg(not(windows))]
        sleep_cmd.arg("5");

        let child = sleep_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let state = Mutex::new(super::TunnelState {
            generation: 1,
            session_id: 1,
            desired: None,
            connecting: false,
            reconnecting: false,
            child: Some(child),
            provider: Some("localhost.run".into()),
            endpoint: Some("https://first.app.lhr.life/mcp".into()),
            error: None,
        });

        assert!(super::apply_rotated_endpoint(
            &state,
            &allowed_hosts,
            1,
            "https://rotated.app.lhr.life/mcp".into(),
        ));
        assert!(!allowed_hosts.contains("first.app.lhr.life"));
        assert!(allowed_hosts.contains("rotated.app.lhr.life"));
        assert_eq!(
            state.lock().unwrap().endpoint.as_deref(),
            Some("https://rotated.app.lhr.life/mcp")
        );

        // Stale generation from a previous tunnel session must be ignored.
        assert!(!super::apply_rotated_endpoint(
            &state,
            &allowed_hosts,
            0,
            "https://stale.app.lhr.life/mcp".into(),
        ));
        assert!(allowed_hosts.contains("rotated.app.lhr.life"));
    }

    #[cfg(unix)]
    #[test]
    fn install_cloudflared_extracts_tgz_verifies_sha256_and_marks_managed_binary() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let root_dir = unique_temp_dir("share-file-mcp-cf-install");
        let staging_dir = root_dir.join("staging");
        let data_dir = root_dir.join("data");
        fs::create_dir_all(&staging_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let args_log = root_dir.join("auto-installed-args.txt");
        let archive_path = build_mock_cloudflared_tgz(
            &staging_dir,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'cloudflared version 2026.4.0'\n  exit 0\nfi\nprintf '%s' \"$*\" > {:?}\necho 'ERR installed binary executed' >&2\nexit 1\n",
                args_log
            ),
        );
        let archive_bytes = fs::read(&archive_path).unwrap();
        let archive_sha256 = hex_encode(Sha256::digest(&archive_bytes).as_slice());
        let asset_name = cloudflared_release_asset_name();

        // 1. Verify GitHub release JSON digest extraction.
        let sample_release_json = format!(
            r#"{{
                "tag_name": "2026.4.0",
                "assets": [
                    {{"name": "other-asset.tgz", "digest": "sha256:{}"}},
                    {{"name": "{asset_name}", "digest": "sha256:{archive_sha256}"}}
                ]
            }}"#,
            "0".repeat(64)
        );
        assert_eq!(
            extract_github_asset_sha256(&sample_release_json, asset_name).as_deref(),
            Some(archive_sha256.as_str())
        );

        // 2. Verify discovery reports not-installed when isolated, and system binary as unmanaged.
        assert_eq!(
            find_cloudflared_binary_with(&data_dir, None, &[], false),
            CloudflaredStatus {
                installed: false,
                path: None,
                managed: false,
            }
        );

        let archive_url = format!("file://{}", archive_path.display());
        let _env = ScopedCloudflaredEnv::set_tgz_url(&archive_url);
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            45123,
            crate::mcp::RemoteHostAllowlist::default(),
        );

        // 3. Mismatched SHA-256 must abort cleanly with Chinese error and leave no installed binary.
        let bad_sha_err = manager
            .install_cloudflared_from_url(&archive_url, asset_name, Some(&"f".repeat(64)))
            .unwrap_err();
        assert!(bad_sha_err.contains("SHA-256"));
        assert!(!data_dir.join("bin").join("cloudflared").exists());

        // 4. Valid SHA-256 + `install_cloudflared()` extracts to `<data_dir>/bin/cloudflared` with 0o755.
        let installed = manager.install_cloudflared().unwrap();
        let expected_bin = data_dir.join("bin").join("cloudflared");
        assert_eq!(
            installed,
            CloudflaredStatus {
                installed: true,
                path: Some(expected_bin.to_string_lossy().into_owned()),
                managed: true,
            }
        );
        assert_eq!(manager.cloudflared_status(), installed);
        assert!(expected_bin.is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&expected_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // Ensure temporary extraction directory under `<data_dir>/bin` was cleaned up.
        let remaining_entries: Vec<_> = fs::read_dir(data_dir.join("bin"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            remaining_entries,
            vec![std::ffi::OsString::from("cloudflared")]
        );

        // 5. Seamless on-demand auto-install when `start_cloudflare_quick` is invoked on fresh data_dir
        //    (when no system cloudflared is present).
        let fresh_data_dir = root_dir.join("fresh-data");
        fs::create_dir_all(&fresh_data_dir).unwrap();
        let fresh_manager = crate::tunnel::TunnelManager::new(
            fresh_data_dir.clone(),
            45124,
            crate::mcp::RemoteHostAllowlist::default(),
        );
        if !fresh_manager.cloudflared_status().installed {
            let err = fresh_manager.start_cloudflare_quick().unwrap_err();
            assert!(err.contains("ERR installed binary executed"));
            assert!(fresh_data_dir.join("bin").join("cloudflared").is_file());
            assert!(fresh_manager.cloudflared_status().managed);
            assert_eq!(
                fs::read_to_string(&args_log).unwrap(),
                "tunnel --no-autoupdate --url http://127.0.0.1:45124"
            );
        }

        fs::remove_dir_all(root_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unexpected_tunnel_exit_triggers_auto_reconnect_listener_events_and_stop_cancels_immediately()
    {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let data_dir = unique_temp_dir("share-file-mcp-cf-reconnect");
        fs::create_dir_all(&data_dir).unwrap();

        let counter_file = data_dir.join("run-count.txt");
        let mock_script = data_dir.join("mock-cloudflared-reconnect.sh");
        // Run 1: prints quick endpoint, stays alive briefly (80ms), then drops unexpectedly!
        // Run 2: simulates transient network failure during first auto-reconnect attempt.
        // Run 3: reconnects with a new quick tunnel domain, stays alive briefly (100ms), then drops again!
        // Run 4+: fails while we verify `stop()` cancels `reconnecting` instantaneously.
        fs::write(
            &mock_script,
            format!(
                "#!/bin/sh\ncount=0\nif [ -f {0:?} ]; then count=$(cat {0:?}); fi\ncount=$((count + 1))\nprintf '%s' \"$count\" > {0:?}\nif [ \"$count\" -eq 1 ]; then\n  echo 'INF | https://initial-session.trycloudflare.com |' >&2\n  sleep 0.08\n  exit 1\nelif [ \"$count\" -eq 2 ]; then\n  echo 'ERR network unreachable' >&2\n  exit 1\nelif [ \"$count\" -eq 3 ]; then\n  echo 'INF | https://recovered-session.trycloudflare.com |' >&2\n  sleep 0.12\n  exit 1\nelse\n  echo 'ERR still offline' >&2\n  exit 1\nfi\n",
                counter_file
            ),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = ScopedCloudflaredEnv::set(&mock_script);
        let allowed_hosts = crate::mcp::RemoteHostAllowlist::default();
        let manager =
            crate::tunnel::TunnelManager::new(data_dir.clone(), 46123, allowed_hosts.clone());
        manager.set_test_reconnect_backoff(vec![
            Duration::from_millis(30),
            Duration::from_millis(30),
            Duration::from_secs(5),
        ]);
        manager.set_test_verifier(|_endpoint| Ok(()));

        let events: Arc<Mutex<Vec<TunnelStatus>>> = Arc::new(Mutex::new(Vec::new()));
        let events_sink = Arc::clone(&events);
        manager.set_status_listener(move |status| {
            events_sink.lock().unwrap().push(status);
        });

        // 1. Initial connection succeeds and notifies listener.
        let initial = manager.start_cloudflare_quick().unwrap();
        assert_eq!(
            initial,
            TunnelStatus {
                connected: true,
                reconnecting: false,
                provider: Some("Cloudflare 临时隧道".into()),
                endpoint: Some("https://initial-session.trycloudflare.com/mcp".into()),
                error: None,
            }
        );
        assert!(allowed_hosts.contains("initial-session.trycloudflare.com"));

        // 2. Process #1 exits unexpectedly -> Attempt #1 fails -> Attempt #2 reconnects cleanly!
        let recovered = wait_until(Duration::from_secs(2), || {
            let current = manager.status();
            current.connected
                && !current.reconnecting
                && current.endpoint.as_deref()
                    == Some("https://recovered-session.trycloudflare.com/mcp")
        });
        assert!(
            recovered,
            "expected tunnel to auto-reconnect to recovered-session"
        );
        assert!(allowed_hosts.contains("recovered-session.trycloudflare.com"));

        // 3. Process #3 exits and enters the 5-second backoff slot (`reconnecting == true`).
        let entered_reconnecting = wait_until(Duration::from_secs(2), || {
            let current = manager.status();
            !current.connected && current.reconnecting
        });
        assert!(
            entered_reconnecting,
            "expected tunnel to enter reconnecting state after second drop"
        );

        // 4. Calling `stop()` during the 5-second backoff must cancel `reconnecting` instantaneously!
        let stop_started = Instant::now();
        let stopped = manager.stop();
        assert!(
            stop_started.elapsed() < Duration::from_millis(250),
            "stop() took too long to cancel reconnecting"
        );
        assert_eq!(
            stopped,
            TunnelStatus {
                connected: false,
                reconnecting: false,
                provider: None,
                endpoint: None,
                error: None,
            }
        );
        assert!(!allowed_hosts.contains("recovered-session.trycloudflare.com"));

        // Give background thread a brief slice to exit its 50ms sleep check and ensure no further
        // reconnect events fire after `stop()`.
        thread::sleep(Duration::from_millis(90));
        assert_eq!(manager.status(), stopped);

        let recorded = events.lock().unwrap().clone();
        // Verify full lifecycle captured by listener:
        // initial connect -> drop (`reconnecting: true`) -> retry failure (`reconnecting: true`)
        // -> recovered connect -> second drop (`reconnecting: true`) -> stopped (`connected: false, reconnecting: false`).
        assert!(recorded.iter().any(|s| {
            s.connected
                && !s.reconnecting
                && s.endpoint.as_deref() == Some("https://initial-session.trycloudflare.com/mcp")
        }));
        assert!(recorded.iter().any(|s| {
            !s.connected && s.reconnecting && s.error.as_deref() == Some(RECONNECTING_ERROR_MESSAGE)
        }));
        assert!(recorded.iter().any(|s| {
            !s.connected
                && s.reconnecting
                && s.error
                    .as_deref()
                    .is_some_and(|err| err.starts_with("自动重连失败（即将重试）："))
        }));
        assert!(recorded.iter().any(|s| {
            s.connected
                && !s.reconnecting
                && s.endpoint.as_deref() == Some("https://recovered-session.trycloudflare.com/mcp")
        }));
        assert_eq!(recorded.last(), Some(&stopped));

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn starting_new_tunnel_while_reconnecting_cancels_pending_reconnect_and_switches_provider() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let data_dir = unique_temp_dir("share-file-mcp-cf-switch-while-reconnecting");
        fs::create_dir_all(&data_dir).unwrap();

        // Priority verification: explicit env > managed (`data_dir/bin/cloudflared`) > system candidate.
        let system_bin = data_dir.join("system-cloudflared");
        let explicit_bin = data_dir.join("explicit-cloudflared");
        let managed_bin = data_dir.join("bin").join("cloudflared");
        fs::create_dir_all(managed_bin.parent().unwrap()).unwrap();
        for path in [&system_bin, &explicit_bin, &managed_bin] {
            fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            find_cloudflared_binary_with(
                &data_dir,
                Some(explicit_bin.clone()),
                std::slice::from_ref(&system_bin),
                false,
            ),
            CloudflaredStatus {
                installed: true,
                path: Some(explicit_bin.to_string_lossy().into_owned()),
                managed: false,
            }
        );
        assert_eq!(
            find_cloudflared_binary_with(&data_dir, None, std::slice::from_ref(&system_bin), false),
            CloudflaredStatus {
                installed: true,
                path: Some(managed_bin.to_string_lossy().into_owned()),
                managed: true,
            }
        );
        fs::remove_file(&managed_bin).unwrap();
        assert_eq!(
            find_cloudflared_binary_with(&data_dir, None, std::slice::from_ref(&system_bin), false),
            CloudflaredStatus {
                installed: true,
                path: Some(system_bin.to_string_lossy().into_owned()),
                managed: false,
            }
        );

        let mock_script = data_dir.join("mock-cloudflared-switch.sh");
        // Quick mode exits after 60ms to enter `reconnecting: true`; named mode stays connected.
        fs::write(
            &mock_script,
            "#!/bin/sh\nif [ \"$3\" = \"--url\" ]; then\n  echo 'INF | https://temp-drop.trycloudflare.com |' >&2\n  sleep 0.06\n  exit 1\nelse\n  echo 'INF Registered tunnel connection connIndex=0' >&2\n  sleep 5\nfi\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = ScopedCloudflaredEnv::set(&mock_script);
        let allowed_hosts = crate::mcp::RemoteHostAllowlist::default();
        let manager =
            crate::tunnel::TunnelManager::new(data_dir.clone(), 46124, allowed_hosts.clone());
        manager.set_test_reconnect_backoff(vec![Duration::from_secs(5)]);
        manager.set_test_verifier(|_endpoint| Ok(()));

        let quick = manager.start_cloudflare_quick().unwrap();
        assert!(quick.connected);

        // Wait until quick tunnel drops and enters 5s reconnect backoff.
        assert!(wait_until(Duration::from_secs(2), || {
            let status = manager.status();
            !status.connected && status.reconnecting
        }));

        // Starting a named tunnel while `reconnecting == true` must succeed cleanly and cancel old reconnect.
        let named = manager
            .start_cloudflare_named(CloudflareNamedInput {
                domain: "files.example.com".into(),
                token: "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCIsInMiOiJzZWNyZXQifQ==".into(),
            })
            .unwrap();
        assert_eq!(
            named,
            TunnelStatus {
                connected: true,
                reconnecting: false,
                provider: Some("Cloudflare 固定域名".into()),
                endpoint: Some("https://files.example.com/mcp".into()),
                error: None,
            }
        );
        assert!(allowed_hosts.contains("files.example.com"));

        manager.stop();
        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn homebrew_formula_parser_selects_compatible_bottle_tag_handles_rebuild_and_rejects_bad_inputs()
    {
        let sha_golden = "4db2bbca50d671e709d829bd83c825d2dc540d5eabf14f3dca91f3a1734456a7";
        let sha_tahoe = "64c57a7ef8c9291f5d9fb19c824ff33241cf08cfbc37c73156c177410d1248b1";
        let sha_sequoia = "c7208601bb847913630661db3bdeef3f9452e62eb67ccaafbaa5fe75f077afdd";
        let sha_x64_sequoia = "9f10b731823c974a4f3bc4f0c5f5a1234567890abcdef1234567890abcdef123";

        let tuna_json = format!(
            r#"{{
                "versions": {{ "stable": "2026.12.1" }},
                "revision": 0,
                "bottle": {{
                    "stable": {{
                        "rebuild": 0,
                        "files": {{
                            "arm64_golden_gate": {{ "sha256": "{sha_golden}" }},
                            "arm64_tahoe": {{ "sha256": "{sha_tahoe}" }},
                            "arm64_sequoia": {{ "sha256": "{sha_sequoia}" }},
                            "arm64_linux": {{ "sha256": "{}" }},
                            "tahoe": {{ "sha256": "{}" }},
                            "sequoia": {{ "sha256": "{sha_x64_sequoia}" }},
                            "x86_64_linux": {{ "sha256": "{}" }}
                        }}
                    }}
                }}
            }}"#,
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64),
        );

        // Prefer arm64_sequoia over arm64_tahoe and arm64_golden_gate when arm64_sonoma is absent.
        let arm_spec = resolve_homebrew_bottle_for_arch(
            &tuna_json,
            "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles/",
            "aarch64",
        )
        .unwrap();
        assert_eq!(
            arm_spec,
            HomebrewBottleSpec {
                version: "2026.12.1".into(),
                tag: "arm64_sequoia".into(),
                rebuild: 0,
                sha256: sha_sequoia.into(),
                archive_name: "cloudflared-2026.12.1.arm64_sequoia.bottle.tar.gz".into(),
                download_url: "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles/cloudflared-2026.12.1.arm64_sequoia.bottle.tar.gz".into(),
                tar_member_path: "cloudflared/2026.12.1/bin/cloudflared".into(),
            }
        );

        // On x86_64, prefer sequoia over tahoe and skip arm64_* and x86_64_linux.
        let x64_spec = resolve_homebrew_bottle_for_arch(
            &tuna_json,
            "https://mirrors.bfsu.edu.cn/homebrew-bottles",
            "x86_64",
        )
        .unwrap();
        assert_eq!(x64_spec.tag, "sequoia");
        assert_eq!(x64_spec.sha256, sha_x64_sequoia);
        assert_eq!(
            x64_spec.download_url,
            "https://mirrors.bfsu.edu.cn/homebrew-bottles/cloudflared-2026.12.1.sequoia.bottle.tar.gz"
        );

        // When rebuild > 0 (and arm64_sonoma is available), prefer arm64_sonoma and include `.bottle.{rebuild}.tar.gz`.
        let sha_sonoma = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let rebuild_json = format!(
            r#"{{
                "versions": {{ "stable": "2026.12.2" }},
                "revision": 1,
                "bottle": {{
                    "stable": {{
                        "rebuild": 2,
                        "files": {{
                            "arm64_sonoma": {{ "sha256": "{}" }},
                            "arm64_sequoia": {{ "sha256": "{sha_sequoia}" }}
                        }}
                    }}
                }}
            }}"#,
            sha_sonoma.to_ascii_uppercase()
        );
        let rebuild_spec = resolve_homebrew_bottle_for_arch(
            &rebuild_json,
            "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles",
            "aarch64",
        )
        .unwrap();
        assert_eq!(rebuild_spec.version, "2026.12.2_1");
        assert_eq!(rebuild_spec.tag, "arm64_sonoma");
        assert_eq!(rebuild_spec.rebuild, 2);
        assert_eq!(rebuild_spec.sha256, sha_sonoma);
        assert_eq!(
            rebuild_spec.download_url,
            "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles/cloudflared-2026.12.2_1.arm64_sonoma.bottle.2.tar.gz"
        );
        assert_eq!(
            rebuild_spec.tar_member_path,
            "cloudflared/2026.12.2_1/bin/cloudflared"
        );

        // Reject path traversal in versions.stable or missing/short sha256.
        for unsafe_ver in ["../2026.12.1", "2026.12.1/../../evil", "-bad", ""] {
            let bad_ver_json = format!(
                r#"{{
                    "versions": {{ "stable": "{unsafe_ver}" }},
                    "bottle": {{ "stable": {{ "files": {{ "arm64_sequoia": {{ "sha256": "{sha_sequoia}" }} }} }} }}
                }}"#
            );
            assert!(
                resolve_homebrew_bottle_for_arch(
                    &bad_ver_json,
                    "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles",
                    "aarch64"
                )
                .is_err()
            );
        }

        let bad_sha_json = r#"{
            "versions": { "stable": "2026.12.1" },
            "bottle": {
                "stable": {
                    "files": {
                        "arm64_sequoia": { "sha256": "not-a-64-char-hex" },
                        "arm64_linux": { "sha256": "c7208601bb847913630661db3bdeef3f9452e62eb67ccaafbaa5fe75f077afdd" }
                    }
                }
            }
        }"#;
        assert!(
            resolve_homebrew_bottle_for_arch(
                bad_sha_json,
                "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles",
                "aarch64"
            )
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn homebrew_mirror_installer_extracts_3_level_bottle_enforces_sha256_and_rejects_symlinks() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let root_dir = unique_temp_dir("share-file-mcp-homebrew-bottle");
        let mirror_dir = root_dir.join("mirror");
        let formula_dir = mirror_dir.join("api").join("formula");
        let staging_dir = root_dir.join("staging");
        let data_dir = root_dir.join("data");
        fs::create_dir_all(&formula_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        // Build authentic 3-level Homebrew bottle layout: `cloudflared/2026.12.1/bin/cloudflared`.
        let cellar_bin_dir = staging_dir
            .join("cloudflared")
            .join("2026.12.1")
            .join("bin");
        fs::create_dir_all(&cellar_bin_dir).unwrap();
        let staged_bin = cellar_bin_dir.join("cloudflared");
        fs::write(
            &staged_bin,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'cloudflared version 2026.12.1'\n  exit 0\nfi\nexit 0\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let tag = if current_cloudflared_arch() == "aarch64" {
            "arm64_sequoia"
        } else {
            "sequoia"
        };
        let bottle_filename = format!("cloudflared-2026.12.1.{tag}.bottle.tar.gz");
        let bottle_path = mirror_dir.join(&bottle_filename);
        let tar_status = Command::new("/usr/bin/tar")
            .arg("-czf")
            .arg(&bottle_path)
            .arg("-C")
            .arg(&staging_dir)
            .arg("cloudflared")
            .status()
            .unwrap();
        assert!(tar_status.success(), "failed to build mock bottle tar.gz");

        let bottle_bytes = fs::read(&bottle_path).unwrap();
        let bottle_sha = hex_encode(Sha256::digest(&bottle_bytes).as_slice());

        // 1. Tampered SHA-256 in formula metadata must abort BEFORE extracting.
        let tampered_formula = format!(
            r#"{{
                "versions": {{ "stable": "2026.12.1" }},
                "bottle": {{ "stable": {{ "rebuild": 0, "files": {{ "{tag}": {{ "sha256": "{}" }} }} }} }}
            }}"#,
            "0".repeat(64)
        );
        fs::write(formula_dir.join("cloudflared.json"), tampered_formula).unwrap();

        let mirror_url = format!("file://{}", mirror_dir.display());
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            46200,
            crate::mcp::RemoteHostAllowlist::default(),
        );
        let sha_err = manager
            .install_cloudflared_from_homebrew_mirror(&mirror_url)
            .unwrap_err();
        assert!(sha_err.contains("SHA-256"), "unexpected error: {sha_err}");
        assert!(!data_dir.join("bin").join("cloudflared").exists());

        // 2. Valid SHA-256 succeeds, extracts 3-level binary, verifies `--version`, and marks managed.
        let valid_formula = format!(
            r#"{{
                "versions": {{ "stable": "2026.12.1" }},
                "bottle": {{ "stable": {{ "rebuild": 0, "files": {{ "{tag}": {{ "sha256": "{bottle_sha}" }} }} }} }}
            }}"#
        );
        fs::write(formula_dir.join("cloudflared.json"), valid_formula).unwrap();

        let installed = manager
            .install_cloudflared_from_homebrew_mirror(&mirror_url)
            .unwrap();
        let managed_bin = data_dir.join("bin").join("cloudflared");
        assert_eq!(
            installed,
            CloudflaredStatus {
                installed: true,
                path: Some(managed_bin.to_string_lossy().into_owned()),
                managed: true,
            }
        );
        assert!(managed_bin.is_file());
        #[cfg(unix)]
        {
            let mode = fs::metadata(&managed_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // 3. Symlink inside bottle archive at `cloudflared/2026.12.1/bin/cloudflared` must be rejected.
        #[cfg(unix)]
        {
            let sym_data_dir = root_dir.join("sym-data");
            let sym_staging = root_dir.join("sym-staging");
            let sym_bin_dir = sym_staging
                .join("cloudflared")
                .join("2026.12.1")
                .join("bin");
            fs::create_dir_all(&sym_bin_dir).unwrap();
            std::os::unix::fs::symlink("/bin/echo", sym_bin_dir.join("cloudflared")).unwrap();

            let sym_bottle_path = mirror_dir.join(&bottle_filename);
            let sym_tar = Command::new("/usr/bin/tar")
                .arg("-czf")
                .arg(&sym_bottle_path)
                .arg("-C")
                .arg(&sym_staging)
                .arg("cloudflared")
                .status()
                .unwrap();
            assert!(sym_tar.success());
            let sym_sha =
                hex_encode(Sha256::digest(fs::read(&sym_bottle_path).unwrap()).as_slice());
            let sym_formula = format!(
                r#"{{
                    "versions": {{ "stable": "2026.12.1" }},
                    "bottle": {{ "stable": {{ "rebuild": 0, "files": {{ "{tag}": {{ "sha256": "{sym_sha}" }} }} }} }}
                }}"#
            );
            fs::write(formula_dir.join("cloudflared.json"), sym_formula).unwrap();

            let sym_manager = crate::tunnel::TunnelManager::new(
                sym_data_dir.clone(),
                46201,
                crate::mcp::RemoteHostAllowlist::default(),
            );
            let sym_err = sym_manager
                .install_cloudflared_from_homebrew_mirror(&mirror_url)
                .unwrap_err();
            assert!(sym_err.contains("类型无效"), "unexpected error: {sym_err}");
            assert!(!sym_data_dir.join("bin").join("cloudflared").exists());
        }

        fs::remove_dir_all(root_dir).unwrap();
    }

    #[test]
    fn scutil_proxy_parser_prioritizes_https_http_socks_and_ignores_unsafe_or_local_urls() {
        use crate::updater::{parse_scutil_proxy_output, should_use_system_proxy_for_url};

        let clash_scutil = r#"<dictionary> {
  ExceptionsList : <array> {
    0 : 127.0.0.1
    1 : localhost
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7897
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 7898
  SOCKSProxy : 127.0.0.1
}"#;
        assert_eq!(
            parse_scutil_proxy_output(clash_scutil).as_deref(),
            Some("http://127.0.0.1:7897")
        );

        let http_only = r#"<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : proxy.local-lan.example
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1080
  SOCKSProxy : 127.0.0.1
}"#;
        assert_eq!(
            parse_scutil_proxy_output(http_only).as_deref(),
            Some("http://proxy.local-lan.example:7890")
        );

        let socks_only = r#"<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
  SOCKSEnable : 1
  SOCKSPort : 1086
  SOCKSProxy : ::1
}"#;
        assert_eq!(
            parse_scutil_proxy_output(socks_only).as_deref(),
            Some("socks5h://[::1]:1086")
        );

        let bracketed_ipv6 = "HTTPSEnable : 1\nHTTPSProxy : [::1]\nHTTPSPort : 6152\n";
        assert_eq!(
            parse_scutil_proxy_output(bracketed_ipv6).as_deref(),
            Some("http://[::1]:6152")
        );

        let all_disabled = "HTTPEnable : 0\nHTTPSEnable : 0\nSOCKSEnable : 0\n";
        assert_eq!(parse_scutil_proxy_output(all_disabled), None);

        // Reject option injection, shell metacharacters, embedded credentials/ports, and invalid ports.
        for bad in [
            "HTTPSEnable : 1\nHTTPSProxy : -oEvil\nHTTPSPort : 7890\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1;rm\nHTTPSPort : 7890\n",
            "HTTPSEnable : 1\nHTTPSProxy : user@127.0.0.1\nHTTPSPort : 7890\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1:8080\nHTTPSPort : 7890\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127..0.0.1\nHTTPSPort : 7890\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 0\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 70000\n",
            "HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : abc\n",
        ] {
            assert_eq!(
                parse_scutil_proxy_output(bad),
                None,
                "expected bad scutil input to be rejected: {bad}"
            );
        }

        // System proxy applies only to external https:// URLs, never file:// or localhost http(s).
        assert!(should_use_system_proxy_for_url(
            "https://api.github.com/repos/Cunninger/share_file_mcp/releases/latest"
        ));
        assert!(should_use_system_proxy_for_url(
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-arm64.tgz"
        ));
        assert!(!should_use_system_proxy_for_url(
            "file:///tmp/mock-cloudflared.tgz"
        ));
        assert!(!should_use_system_proxy_for_url(
            "http://127.0.0.1:54321/repos/Cunninger/share_file_mcp/releases/latest"
        ));
        assert!(!should_use_system_proxy_for_url(
            "https://127.0.0.1:8443/mcp"
        ));
        assert!(!should_use_system_proxy_for_url("https://localhost/mcp"));
        assert!(!should_use_system_proxy_for_url("https://[::1]:8443/mcp"));

        assert_eq!(
            crate::updater::sanitize_explicit_proxy_value("  http://127.0.0.1:7897 \n"),
            Some("http://127.0.0.1:7897".into())
        );
        assert_eq!(crate::updater::sanitize_explicit_proxy_value("   "), None);
        assert_eq!(
            crate::updater::sanitize_explicit_proxy_value("-oEvil"),
            None
        );
        assert_eq!(
            crate::updater::sanitize_explicit_proxy_value("http://127.0.0.1:7897\r\nEvil: 1"),
            None
        );
    }

    #[test]
    fn humanize_cloudflare_tunnel_error_translates_quick_tunnel_429_to_chinese() {
        use super::{CLOUDFLARE_QUICK_RATE_LIMIT_ERROR, humanize_cloudflare_tunnel_error};

        let exact_raw = "2026-12-17T15:00:00Z ERR failed to request quick Tunnel: quick tunnel provisioning failed with status 429".to_string();
        assert_eq!(
            humanize_cloudflare_tunnel_error(exact_raw),
            CLOUDFLARE_QUICK_RATE_LIMIT_ERROR
        );

        let variant_raw = "ERR Quick Tunnel error: HTTP 429 Too Many Requests".to_string();
        assert_eq!(
            humanize_cloudflare_tunnel_error(variant_raw),
            CLOUDFLARE_QUICK_RATE_LIMIT_ERROR
        );

        let other_raw = "ERR failed to connect to edge".to_string();
        assert_eq!(
            humanize_cloudflare_tunnel_error(other_raw.clone()),
            other_raw
        );
    }

    fn spawn_single_mock_http_server(
        status_line: &'static str,
        response_body: &'static str,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_sink = Arc::clone(&captured);

        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 4096];
                if let Ok(n) = stream.read(&mut buf) {
                    captured_sink
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let reply = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), captured)
    }

    fn closed_loopback_http_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    fn curl_shim_request(method: &str, url: &str, body: Option<&str>) -> (u16, String) {
        let mut cmd = crate::updater::hidden_command(crate::updater::curl_program());
        cmd.args([
            "--disable",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            "5",
            "--write-out",
            "\n%{http_code}",
            "-X",
            method,
        ]);
        if let Some(payload) = body {
            cmd.args(["-H", "Content-Type: application/json", "--data-binary", payload]);
        }
        cmd.arg("--").arg(url);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "curl to shim failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let (resp_body, code_str) = stdout.rsplit_once('\n').unwrap();
        (code_str.trim().parse::<u16>().unwrap(), resp_body.to_string())
    }

    #[test]
    fn quick_tunnel_provision_shim_forwards_via_proxy_and_falls_back_on_429_or_proxy_failure() {
        use super::QuickTunnelProvisionShim;

        // 1. Primary proxy returns 200 JSON + non-/tunnel returns 404.
        let (proxy_ok_url, proxy_captured) = spawn_single_mock_http_server(
            "200 OK",
            r#"{"success":true,"result":{"hostname":"via-proxy.trycloudflare.com"}}"#,
        );
        let unused_upstream = format!("{}/tunnel", closed_loopback_http_url());
        let shim = QuickTunnelProvisionShim::start(proxy_ok_url, unused_upstream).unwrap();

        let (not_found_code, _) = curl_shim_request("POST", &format!("{}/health", shim.url()), None);
        assert_eq!(not_found_code, 404);

        let (ok_code, ok_body) = curl_shim_request(
            "POST",
            &format!("{}/tunnel", shim.url()),
            Some(r#"{"probe":1}"#),
        );
        assert_eq!(ok_code, 200);
        assert!(ok_body.contains("via-proxy.trycloudflare.com"));
        let recorded_reqs = proxy_captured.lock().unwrap();
        assert_eq!(recorded_reqs.len(), 1);
        assert!(recorded_reqs[0].contains("User-Agent: cloudflared/2026.12.1"));
        assert!(recorded_reqs[0].contains(r#"{"probe":1}"#));
        drop(recorded_reqs);

        let drop_start = Instant::now();
        drop(shim);
        assert!(
            drop_start.elapsed() < Duration::from_millis(250),
            "QuickTunnelProvisionShim drop took too long"
        );

        // 2. Primary proxy returns 429 -> automatic direct fallback returns 200 JSON!
        let (proxy_429_url, _) = spawn_single_mock_http_server(
            "429 Too Many Requests",
            r#"{"success":false,"error":"proxy rate limit"}"#,
        );
        let (direct_ok_base, _) = spawn_single_mock_http_server(
            "200 OK",
            r#"{"success":true,"result":{"hostname":"direct-fallback.trycloudflare.com"}}"#,
        );
        let shim_fallback =
            QuickTunnelProvisionShim::start(proxy_429_url, format!("{direct_ok_base}/tunnel"))
                .unwrap();
        let (fb_code, fb_body) =
            curl_shim_request("POST", &format!("{}/tunnel", shim_fallback.url()), None);
        assert_eq!(fb_code, 200);
        assert!(fb_body.contains("direct-fallback.trycloudflare.com"));
        drop(shim_fallback);

        // 3. Primary proxy unreachable -> automatic direct fallback returns 200 JSON!
        let dead_proxy = closed_loopback_http_url();
        let (direct_ok_base2, _) = spawn_single_mock_http_server(
            "200 OK",
            r#"{"success":true,"result":{"hostname":"after-dead-proxy.trycloudflare.com"}}"#,
        );
        let shim_dead_proxy =
            QuickTunnelProvisionShim::start(dead_proxy, format!("{direct_ok_base2}/tunnel"))
                .unwrap();
        let (dp_code, dp_body) =
            curl_shim_request("POST", &format!("{}/tunnel", shim_dead_proxy.url()), None);
        assert_eq!(dp_code, 200);
        assert!(dp_body.contains("after-dead-proxy.trycloudflare.com"));
        drop(shim_dead_proxy);

        // 4. Primary proxy returns 429 AND direct fallback fails -> returns primary's exact 429 status & body!
        let (proxy_429_only, _) = spawn_single_mock_http_server(
            "429 Too Many Requests",
            r#"{"success":false,"error":"both rate limited"}"#,
        );
        let dead_upstream = format!("{}/tunnel", closed_loopback_http_url());
        let shim_both_fail = QuickTunnelProvisionShim::start(proxy_429_only, dead_upstream).unwrap();
        let (fail_code, fail_body) =
            curl_shim_request("POST", &format!("{}/tunnel", shim_both_fail.url()), None);
        assert_eq!(fail_code, 429);
        assert!(fail_body.contains("both rate limited"));
        drop(shim_both_fail);
    }

    #[cfg(unix)]
    #[test]
    fn cloudflare_quick_wires_quick_service_shim_and_translates_429_error() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        use super::CLOUDFLARE_QUICK_RATE_LIMIT_ERROR;

        let data_dir = unique_temp_dir("share-file-mcp-cf-quick-shim-e2e");
        fs::create_dir_all(&data_dir).unwrap();

        let (mock_proxy_url, _) = spawn_single_mock_http_server(
            "200 OK",
            "https://shim-wired-ok.trycloudflare.com",
        );
        let dead_upstream = format!("{}/tunnel", closed_loopback_http_url());

        let mock_script = data_dir.join("mock-cloudflared-shim.sh");
        fs::write(
            &mock_script,
            "#!/bin/sh\nquick_svc=\"\"\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--quick-service\" ]; then\n    quick_svc=\"$2\"\n    shift 2\n  else\n    shift\n  fi\ndone\nif [ -z \"$quick_svc\" ]; then\n  echo 'ERR missing --quick-service arg' >&2\n  exit 1\nfi\nresp=$(/usr/bin/curl --disable --noproxy '*' -sS -X POST \"$quick_svc/tunnel\")\necho \"INF | $resp |\" >&2\nsleep 5\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_script, fs::Permissions::from_mode(0o755)).unwrap();

        let _env = ScopedCloudflaredEnv::set(&mock_script);
        let allowed_hosts = crate::mcp::RemoteHostAllowlist::default();
        let manager =
            crate::tunnel::TunnelManager::new(data_dir.clone(), 47123, allowed_hosts.clone());
        manager.set_test_quick_proxy(Some(mock_proxy_url), Some(dead_upstream.clone()));
        manager.set_test_verifier(|_endpoint| Ok(()));

        let status = manager.start_cloudflare_quick().unwrap();
        assert_eq!(
            status.endpoint.as_deref(),
            Some("https://shim-wired-ok.trycloudflare.com/mcp")
        );
        assert!(allowed_hosts.contains("shim-wired-ok.trycloudflare.com"));
        manager.stop();

        // Also verify 429 error from cloudflared is translated into the friendly Chinese message.
        let mock_429_script = data_dir.join("mock-cloudflared-429.sh");
        fs::write(
            &mock_429_script,
            "#!/bin/sh\necho '2026-12-17T15:00:00Z ERR failed to request quick Tunnel: quick tunnel provisioning failed with status 429' >&2\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&mock_429_script, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&mock_429_script, &mock_script).unwrap();

        let err = manager.start_cloudflare_quick().unwrap_err();
        assert_eq!(err, CLOUDFLARE_QUICK_RATE_LIMIT_ERROR);

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[test]
    fn windows_ssh_path_and_named_config_view_work_across_platforms() {
        assert_eq!(
            format_windows_ssh_path_str(r"C:\Users\Alice Smith\AppData\Roaming\known_hosts"),
            "\"C:/Users/Alice Smith/AppData/Roaming/known_hosts\""
        );

        let data_dir = unique_temp_dir("share-file-mcp-cross-named-cfg");
        fs::create_dir_all(&data_dir).unwrap();
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            31299,
            crate::mcp::RemoteHostAllowlist::default(),
        );
        let secret = "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCIsInMiOiJzZWNyZXQifQ==";
        manager
            .save_cloudflare_named_config(&super::StoredCloudflareNamedConfig {
                domain: "files.example.com".into(),
                token: secret.into(),
            })
            .unwrap();
        assert_eq!(
            manager.cloudflare_named_config().unwrap(),
            CloudflareNamedConfigView {
                domain: "files.example.com".into(),
                has_token: true,
            }
        );

        let isolated = find_cloudflared_binary_with(&data_dir, None, &[], false);
        assert_eq!(
            isolated,
            CloudflaredStatus {
                installed: false,
                path: None,
                managed: false,
            }
        );

        let asset_name = cloudflared_release_asset_name();
        let fake_sha = hex_encode(Sha256::digest(b"cloudflared-binary").as_slice());
        let release_json = format!(
            r#"{{"assets":[{{"name":"{asset_name}","digest":"sha256:{fake_sha}"}}]}}"#
        );
        assert_eq!(
            extract_github_asset_sha256(&release_json, asset_name).as_deref(),
            Some(fake_sha.as_str())
        );

        fs::remove_dir_all(data_dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn install_cloudflared_installs_direct_exe_verifies_sha256_and_marks_managed_binary() {
        let root_dir = unique_temp_dir("share-file-mcp-cf-win-exe");
        let staging_dir = root_dir.join("staging");
        let data_dir = root_dir.join("data");
        fs::create_dir_all(&staging_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let asset_name = cloudflared_release_asset_name();
        assert!(asset_name.ends_with(".exe"));
        let staged_exe = staging_dir.join(asset_name);
        // Copy System32\curl.exe as a real signed PE binary whose `--version` exits 0.
        fs::copy(crate::updater::curl_program(), &staged_exe).unwrap();
        let exe_bytes = fs::read(&staged_exe).unwrap();
        let exe_sha = hex_encode(Sha256::digest(&exe_bytes).as_slice());
        let exe_url = url::Url::from_file_path(&staged_exe).unwrap().to_string();

        let _env = ScopedCloudflaredEnv::set_tgz_url(&exe_url);
        let manager = crate::tunnel::TunnelManager::new(
            data_dir.clone(),
            45199,
            crate::mcp::RemoteHostAllowlist::default(),
        );

        let bad_sha = manager
            .install_cloudflared_from_url(&exe_url, asset_name, Some(&"f".repeat(64)))
            .unwrap_err();
        assert!(bad_sha.contains("SHA-256"));
        assert!(!data_dir.join("bin").join("cloudflared.exe").exists());

        let installed = manager
            .install_cloudflared_from_url(&exe_url, asset_name, Some(&exe_sha))
            .unwrap();
        let expected_bin = data_dir.join("bin").join("cloudflared.exe");
        assert_eq!(
            installed,
            CloudflaredStatus {
                installed: true,
                path: Some(expected_bin.to_string_lossy().into_owned()),
                managed: true,
            }
        );
        assert!(expected_bin.is_file());
        assert_eq!(manager.cloudflared_status(), installed);

        // Upgrading over an existing cloudflared.exe succeeds without rename conflict.
        let upgraded = manager.install_cloudflared().unwrap();
        assert_eq!(upgraded, installed);

        fs::remove_dir_all(root_dir).unwrap();
    }
}
