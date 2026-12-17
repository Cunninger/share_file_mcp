use std::{
    fs,
    io::{BufRead, BufReader, pipe},
    net::IpAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::mcp::{INSTANCE_HEADER, RemoteHostAllowlist};

// Matches the provider's published ED25519 fingerprint in /docs/security.
const LOCALHOST_RUN_HOST_KEY: &str = "localhost.run ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILVqOuSMnyeGDVO1lG6EaG5In/dXABCchhmHKkuRU2s9\n";
const CLOUDFLARE_MISSING_BIN_ERROR: &str =
    "未检测到 cloudflared，请先在终端运行 brew install cloudflared 安装";
const SSH_VERIFY_ERROR: &str =
    "SSH 已连接，但 HTTPS 地址尚未转发到本机 MCP。请检查网络或服务器的域名、证书和 Caddy 配置。";
const CLOUDFLARE_VERIFY_ERROR: &str = "Cloudflare 隧道已连接，但 HTTPS 地址尚未转发到本机 MCP。请检查网络或 Cloudflare Tunnel 域名转发配置。";

#[derive(Clone)]
pub struct TunnelManager {
    state: Arc<Mutex<TunnelState>>,
    data_dir: PathBuf,
    local_port: u16,
    allowed_hosts: RemoteHostAllowlist,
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

#[derive(Default)]
struct TunnelState {
    generation: u64,
    child: Option<Child>,
    provider: Option<String>,
    endpoint: Option<String>,
    error: Option<String>,
}

impl Drop for TunnelState {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatus {
    pub connected: bool,
    pub provider: Option<String>,
    pub endpoint: Option<String>,
    pub error: Option<String>,
}

impl TunnelManager {
    pub fn new(data_dir: PathBuf, local_port: u16, allowed_hosts: RemoteHostAllowlist) -> Self {
        Self {
            state: Arc::new(Mutex::new(TunnelState::default())),
            data_dir,
            local_port,
            allowed_hosts,
        }
    }

    pub fn start_hosted(&self) -> Result<TunnelStatus, String> {
        let mut state = self.available_state()?;
        let known_hosts = self.data_dir.join("localhost-run-known-hosts");
        fs::create_dir_all(&self.data_dir).map_err(|error| error.to_string())?;
        fs::write(&known_hosts, LOCALHOST_RUN_HOST_KEY).map_err(|error| error.to_string())?;
        self.start_process(
            &mut state,
            "localhost.run",
            vec![
                "-T".into(),
                "-F".into(),
                "/dev/null".into(),
                "-o".into(),
                format!("UserKnownHostsFile={known_hosts:?}"),
                "-o".into(),
                "GlobalKnownHostsFile=/dev/null".into(),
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
        let mut state = self.available_state()?;
        self.save_self_hosted_config(&SelfHostedTunnelConfig {
            ssh_host: ssh_host.clone(),
            ssh_user: ssh_user.clone(),
            ssh_port,
            domain: domain.clone(),
            remote_port,
        })?;

        let endpoint = format!("https://{domain}/mcp");
        let forwarding = format!(
            "listen 127.0.0.1:{remote_port}, connect 127.0.0.1:{}",
            self.local_port
        );
        self.start_process(
            &mut state,
            "自备服务器",
            vec![
                "-N".into(),
                "-T".into(),
                "-p".into(),
                ssh_port.to_string(),
                "-o".into(),
                "StrictHostKeyChecking=accept-new".into(),
                "-o".into(),
                format!(
                    "UserKnownHostsFile={:?} ~/.ssh/known_hosts ~/.ssh/known_hosts2",
                    self.data_dir.join("self-hosted-known-hosts")
                ),
                "-v".into(),
                "-R".into(),
                format!("127.0.0.1:{remote_port}:127.0.0.1:{}", self.local_port),
                format!("{ssh_user}@{ssh_host}"),
            ],
            move |line| {
                line.strip_prefix("debug1: remote forward success for: ")
                    .filter(|mapping| *mapping == forwarding)
                    .map(|_| endpoint.clone())
            },
        )
    }

    pub fn status(&self) -> TunnelStatus {
        let mut state = self.state.lock().unwrap();
        if state
            .child
            .as_mut()
            .is_some_and(|child| child.try_wait().ok().flatten().is_some())
        {
            state.child = None;
            state.provider = None;
            state.endpoint = None;
            self.allowed_hosts.clear();
            state.error = Some("隧道进程已退出".into());
        }
        TunnelStatus {
            connected: state.child.is_some(),
            provider: state.provider.clone(),
            endpoint: state.endpoint.clone(),
            error: state.error.clone(),
        }
    }

    pub fn stop(&self) -> TunnelStatus {
        let mut state = self.state.lock().unwrap();
        self.allowed_hosts.clear();
        let generation = state.generation.wrapping_add(1);
        *state = TunnelState {
            generation,
            child: None,
            provider: None,
            endpoint: None,
            error: None,
        };
        TunnelStatus {
            connected: false,
            provider: None,
            endpoint: None,
            error: None,
        }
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
        let mut state = self.available_state()?;
        let mut command = Command::new(cloudflared_binary());
        command
            .args([
                "tunnel",
                "--no-autoupdate",
                "--url",
                &format!("http://127.0.0.1:{}", self.local_port),
            ])
            .env_remove("TUNNEL_TOKEN");
        self.start_cloudflare_command(
            &mut state,
            "Cloudflare 临时隧道",
            command,
            cloudflare_quick_endpoint,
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

        let mut state = self.available_state()?;
        self.save_cloudflare_named_config(&StoredCloudflareNamedConfig {
            domain: domain.clone(),
            token: token.clone(),
        })?;

        let endpoint = format!("https://{domain}/mcp");
        let mut command = Command::new(cloudflared_binary());
        command
            .args(["tunnel", "--no-autoupdate", "run"])
            .env("TUNNEL_TOKEN", &token);
        self.start_cloudflare_command(&mut state, "Cloudflare 固定域名", command, move |line| {
            cloudflare_named_registered(line).then(|| endpoint.clone())
        })
    }

    pub fn cloudflare_named_config(&self) -> Result<CloudflareNamedConfigView, String> {
        let stored = self.load_cloudflare_named_config()?;
        Ok(CloudflareNamedConfigView {
            domain: stored.domain,
            has_token: !stored.token.trim().is_empty(),
        })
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

    fn available_state(&self) -> Result<std::sync::MutexGuard<'_, TunnelState>, String> {
        let mut state = self.state.lock().unwrap();
        if let Some(child) = state.child.as_mut()
            && child
                .try_wait()
                .map_err(|error| error.to_string())?
                .is_none()
        {
            return Err("请先断开当前隧道".into());
        }
        self.allowed_hosts.clear();
        let generation = state.generation.wrapping_add(1);
        *state = TunnelState {
            generation,
            child: None,
            provider: None,
            endpoint: None,
            error: None,
        };
        Ok(state)
    }

    fn start_process(
        &self,
        state: &mut TunnelState,
        provider: &str,
        arguments: Vec<String>,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<TunnelStatus, String> {
        let mut command = Command::new("/usr/bin/ssh");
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
            state,
            provider,
            command,
            |error| format!("无法启动系统 SSH：{error}"),
            "连接隧道超时，请检查网络和 SSH 配置",
            "SSH 连接已退出",
            SSH_VERIFY_ERROR,
            endpoint_from_line,
        )
    }

    fn start_cloudflare_command(
        &self,
        state: &mut TunnelState,
        provider: &str,
        command: Command,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<TunnelStatus, String> {
        self.spawn_and_verify_tunnel(
            state,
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
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_and_verify_tunnel(
        &self,
        state: &mut TunnelState,
        provider: &str,
        mut command: Command,
        map_spawn_error: impl FnOnce(std::io::Error) -> String,
        timeout_message: &str,
        disconnected_message: &str,
        verify_error_message: &str,
        endpoint_from_line: impl Fn(&str) -> Option<String> + Send + 'static,
    ) -> Result<TunnelStatus, String> {
        let generation = state.generation.wrapping_add(1);
        state.generation = generation;
        let (reader, writer) = pipe().map_err(|error| error.to_string())?;
        let child_result = command
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(|error| error.to_string())?)
            .stderr(writer)
            .spawn();
        drop(command);
        let mut child = child_result.map_err(map_spawn_error)?;
        let (sender, receiver) = mpsc::channel::<HandshakeMessage>();
        let state_handle = Arc::clone(&self.state);
        let allowed_hosts = self.allowed_hosts.clone();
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
                } else if let Some(next_endpoint) = endpoint_from_line(&line) {
                    apply_rotated_endpoint(
                        &state_handle,
                        &allowed_hosts,
                        generation,
                        next_endpoint,
                    );
                }
            }
        });

        let started = Instant::now();
        let mut last_error: Option<String> = None;
        let endpoint = loop {
            let remaining = Duration::from_secs(30).saturating_sub(started.elapsed());
            match receiver.recv_timeout(remaining) {
                Ok(HandshakeMessage::Endpoint(endpoint)) => {
                    break self.verify_endpoint(endpoint).map_err(|error| {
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
                    break Err(timeout_message.into());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(last_error.unwrap_or_else(|| disconnected_message.into()));
                }
            }
        };

        let endpoint = match endpoint {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                self.allowed_hosts.clear();
                state.error = Some(error.clone());
                return Err(error);
            }
        };
        state.child = Some(child);
        state.provider = Some(provider.into());
        state.endpoint = Some(endpoint);
        state.error = None;
        Ok(TunnelStatus {
            connected: true,
            provider: state.provider.clone(),
            endpoint: state.endpoint.clone(),
            error: None,
        })
    }

    fn verify_endpoint(&self, endpoint: String) -> Result<String, String> {
        let host = url_host(&endpoint).ok_or("隧道返回了无效的地址")?;
        self.allowed_hosts.allow(host);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let probe = Command::new("/usr/bin/curl")
                .args([
                    "--disable",
                    "--silent",
                    "--head",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "5",
                    "--proto",
                    "=https",
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    "--dump-header",
                    "-",
                    &endpoint,
                ])
                .output()
                .map_err(|error| format!("无法检查远程地址：{error}"))?;
            let headers = String::from_utf8_lossy(&probe.stdout);
            if probe.status.success()
                && headers.ends_with("401")
                && headers.lines().any(|line| {
                    line.split_once(':').is_some_and(|(header, value)| {
                        header.eq_ignore_ascii_case(INSTANCE_HEADER)
                            && value.trim() == self.allowed_hosts.instance()
                    })
                })
            {
                return Ok(endpoint);
            }
            if attempt >= 8 || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        Err(SSH_VERIFY_ERROR.into())
    }
}

enum HandshakeMessage {
    Endpoint(String),
    Line(String),
}

fn apply_rotated_endpoint(
    state: &Mutex<TunnelState>,
    allowed_hosts: &RemoteHostAllowlist,
    generation: u64,
    next_endpoint: String,
) -> bool {
    let Some(host) = url_host(&next_endpoint) else {
        return false;
    };
    let mut guard = state.lock().unwrap();
    if guard.generation != generation || guard.child.is_none() {
        return false;
    }
    if guard.endpoint.as_deref() == Some(next_endpoint.as_str()) {
        return false;
    }
    allowed_hosts.allow(host);
    guard.endpoint = Some(next_endpoint);
    guard.error = None;
    true
}

fn cloudflared_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("SHARE_FILE_MCP_CLOUDFLARED_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let mut candidates = vec![
        PathBuf::from("/opt/homebrew/bin/cloudflared"),
        PathBuf::from("/usr/local/bin/cloudflared"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".local/bin/cloudflared"));
    }
    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("cloudflared")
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
        path::PathBuf,
        sync::{Mutex, MutexGuard},
    };

    use super::{
        CLOUDFLARE_MISSING_BIN_ERROR, CloudflareNamedConfigView, CloudflareNamedInput,
        cloudflare_named_registered, cloudflare_quick_endpoint, hosted_endpoint,
        validate_cloudflare_token, validate_domain, validate_ssh_host, validate_ssh_user,
    };

    static CLOUDFLARED_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct ScopedCloudflaredEnv<'a> {
        _guard: MutexGuard<'a, ()>,
        previous: Option<std::ffi::OsString>,
    }

    impl<'a> ScopedCloudflaredEnv<'a> {
        fn set(path: &std::path::Path) -> Self {
            let guard = CLOUDFLARED_ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let previous = std::env::var_os("SHARE_FILE_MCP_CLOUDFLARED_BIN");
            // SAFETY: Guarded by CLOUDFLARED_ENV_LOCK across all tests in this binary.
            unsafe {
                std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_BIN", path);
            }
            Self {
                _guard: guard,
                previous,
            }
        }
    }

    impl Drop for ScopedCloudflaredEnv<'_> {
        fn drop(&mut self) {
            // SAFETY: Still holding CLOUDFLARED_ENV_LOCK via `self._guard`.
            unsafe {
                match &self.previous {
                    Some(value) => std::env::set_var("SHARE_FILE_MCP_CLOUDFLARED_BIN", value),
                    None => std::env::remove_var("SHARE_FILE_MCP_CLOUDFLARED_BIN"),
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
        use std::{
            process::{Command, Stdio},
            sync::Mutex,
        };

        let allowed_hosts = crate::mcp::RemoteHostAllowlist::default();
        allowed_hosts.allow("first.app.lhr.life".into());
        let child = Command::new("/bin/sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let state = Mutex::new(super::TunnelState {
            generation: 1,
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
}
