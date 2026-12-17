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

#[derive(Default)]
struct TunnelState {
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
            |line| {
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
        *state = TunnelState::default();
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
        if let Some(child) = state.child.as_mut() {
            if child
                .try_wait()
                .map_err(|error| error.to_string())?
                .is_none()
            {
                return Err("请先断开当前隧道".into());
            }
        }
        self.allowed_hosts.clear();
        *state = TunnelState::default();
        Ok(state)
    }

    fn start_process(
        &self,
        state: &mut TunnelState,
        provider: &str,
        arguments: Vec<String>,
        endpoint_from_line: impl Fn(&str) -> Option<String>,
    ) -> Result<TunnelStatus, String> {
        let (reader, writer) = pipe().map_err(|error| error.to_string())?;
        let mut child = Command::new("/usr/bin/ssh")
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
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(|error| error.to_string())?)
            .stderr(writer)
            .spawn()
            .map_err(|error| format!("无法启动系统 SSH：{error}"))?;
        let (sender, receiver) = mpsc::sync_channel(128);
        thread::spawn(move || {
            for line in BufReader::new(reader).lines().map_while(Result::ok) {
                let _ = sender.try_send(line);
            }
        });

        let started = Instant::now();
        let mut last_error = None;
        let endpoint = loop {
            let remaining = Duration::from_secs(30).saturating_sub(started.elapsed());
            match receiver.recv_timeout(remaining) {
                Ok(line) => {
                    if let Some(endpoint) = endpoint_from_line(&line) {
                        break self.verify_endpoint(endpoint);
                    }
                    if !line.starts_with("debug") && !line.trim().is_empty() {
                        last_error = Some(line);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err("连接隧道超时，请检查网络和 SSH 配置".into());
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(last_error.unwrap_or_else(|| "SSH 连接已退出".into()));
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
        let probe = Command::new("/usr/bin/curl")
            .args([
                "--disable",
                "--silent",
                "--head",
                "--retry",
                "2",
                "--retry-max-time",
                "12",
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
        Err("SSH 已连接，但 HTTPS 地址尚未转发到本机 MCP。请检查网络或服务器的域名、证书和 Caddy 配置。".into())
    }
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
    use super::{hosted_endpoint, validate_domain, validate_ssh_host, validate_ssh_user};

    #[test]
    fn hosted_endpoint_uses_the_tunnel_domain_and_mcp_path() {
        assert_eq!(
            hosted_endpoint("https://395f93e344a0af.app.lhr.life"),
            Some("https://395f93e344a0af.app.lhr.life/mcp".into())
        );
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
}
