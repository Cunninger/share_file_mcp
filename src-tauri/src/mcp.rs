use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{access_key::AccessKeyState, folders::AuthorizedDirectories, oauth::OAuthManager};
use axum::{
    extract::State,
    http::{
        StatusCode,
        header::{AUTHORIZATION, HOST},
        uri::Authority,
    },
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::{
    ErrorData, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars::JsonSchema,
    tool, tool_handler, tool_router,
    transport::{
        StreamableHttpServerConfig,
        streamable_http_server::{
            session::local::LocalSessionManager, tower::StreamableHttpService,
        },
    },
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;

#[derive(Deserialize, JsonSchema)]
struct PathRequest {
    path: String,
}

#[derive(Deserialize, JsonSchema)]
struct SearchRequest {
    query: String,
    #[schemars(description = "Optional authorized directory to search recursively")]
    path: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct WriteRequest {
    path: String,
    content: String,
}

#[derive(Serialize)]
struct DirectoryEntry {
    name: String,
    path: String,
    kind: &'static str,
}

#[derive(Clone)]
struct McpServer {
    authorized_directories: AuthorizedDirectories,
    tool_router: ToolRouter<Self>,
}

impl McpServer {
    fn new(authorized_directories: AuthorizedDirectories) -> Self {
        Self {
            authorized_directories,
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl McpServer {
    #[tool(description = "List entries in an authorized directory using its absolute path")]
    async fn list_directory(
        &self,
        Parameters(request): Parameters<PathRequest>,
    ) -> Result<String, ErrorData> {
        let path = PathBuf::from(request.path);
        let directory = self
            .authorized_directories
            .open_directory(&path)
            .map_err(file_error)?;
        let mut entries = Vec::new();

        for entry in directory.read_dir(".").map_err(file_error)? {
            let entry = entry.map_err(file_error)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = entry.file_type().map_err(file_error)?;
            let kind = if file_type.is_dir() {
                "directory"
            } else if file_type.is_symlink() {
                "symlink"
            } else {
                "file"
            };
            entries.push(DirectoryEntry {
                path: path.join(&name).display().to_string(),
                name,
                kind,
            });
        }

        entries.sort_by(|left, right| left.name.cmp(&right.name));
        serde_json::to_string(&entries)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))
    }

    #[tool(description = "Read a text file inside an authorized directory using its absolute path")]
    async fn read_file(
        &self,
        Parameters(request): Parameters<PathRequest>,
    ) -> Result<String, ErrorData> {
        let mut file = self
            .authorized_directories
            .open_file(Path::new(&request.path))
            .map_err(file_error)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents).map_err(file_error)?;
        Ok(contents)
    }

    #[tool(
        description = "Create a new text file inside an authorized directory. Existing files are not overwritten."
    )]
    async fn create_file(
        &self,
        Parameters(request): Parameters<WriteRequest>,
    ) -> Result<String, ErrorData> {
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .create_file(&path, request.content.as_bytes())
            .map_err(file_error)?;
        Ok(format!("Created {}", path.display()))
    }

    #[tool(
        description = "Replace the text contents of an existing file inside an authorized directory."
    )]
    async fn write_file(
        &self,
        Parameters(request): Parameters<WriteRequest>,
    ) -> Result<String, ErrorData> {
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .write_file(&path, request.content.as_bytes())
            .map_err(file_error)?;
        Ok(format!("Updated {}", path.display()))
    }

    #[tool(
        description = "Move a file inside an authorized directory to the macOS Trash so it can be restored."
    )]
    async fn delete_file(
        &self,
        Parameters(request): Parameters<PathRequest>,
    ) -> Result<String, ErrorData> {
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .remove_file(&path)
            .map_err(file_error)?;
        Ok(format!("Moved {} to the Trash", path.display()))
    }

    #[tool(
        description = "Recursively search authorized folders for filenames containing a case-insensitive substring. File contents are not searched."
    )]
    async fn search_files(
        &self,
        Parameters(request): Parameters<SearchRequest>,
    ) -> Result<String, ErrorData> {
        if request.query.trim().is_empty() {
            return Err(ErrorData::invalid_params("query must not be empty", None));
        }

        let query = request.query.to_lowercase();
        let roots = match request.path {
            Some(path) => vec![PathBuf::from(path)],
            None => self
                .authorized_directories
                .list()
                .into_iter()
                .map(PathBuf::from)
                .collect(),
        };
        let mut matches = Vec::new();
        for root in roots {
            search_directory(&self.authorized_directories, &root, &query, &mut matches)
                .map_err(file_error)?;
        }
        matches.sort();
        serde_json::to_string(&matches)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("File tools can access only explicitly authorized folders.")
    }
}

fn search_directory(
    authorized_directories: &AuthorizedDirectories,
    directory_path: &Path,
    query: &str,
    matches: &mut Vec<String>,
) -> io::Result<()> {
    let directory = authorized_directories.open_directory(directory_path)?;
    for entry in directory.read_dir(".")? {
        let entry = entry?;
        let file_name = entry.file_name();
        let entry_path = directory_path.join(&file_name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            search_directory(authorized_directories, &entry_path, query, matches)?;
        } else if file_type.is_file() && file_name.to_string_lossy().to_lowercase().contains(query)
        {
            matches.push(entry_path.display().to_string());
        }
    }
    Ok(())
}

fn file_error(error: io::Error) -> ErrorData {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return ErrorData::invalid_params(error.to_string(), None);
    }
    ErrorData::internal_error(error.to_string(), None)
}

#[derive(Clone)]
pub struct McpServerState {
    endpoint: String,
    local_port: u16,
    shutdown: CancellationToken,
}

pub(crate) const INSTANCE_HEADER: &str = "x-share-file-mcp-instance";

#[derive(Clone)]
pub struct RemoteHostAllowlist {
    host: Arc<RwLock<Option<String>>>,
    instance: Arc<str>,
}

impl Default for RemoteHostAllowlist {
    fn default() -> Self {
        Self {
            host: Arc::default(),
            instance: format!("{:032x}", rand::random::<u128>()).into(),
        }
    }
}

impl RemoteHostAllowlist {
    pub fn allow(&self, host: String) {
        *self.host.write().unwrap() = Some(host);
    }

    pub fn clear(&self) {
        *self.host.write().unwrap() = None;
    }

    pub(crate) fn contains(&self, host: &str) -> bool {
        self.host.read().unwrap().as_deref() == Some(host)
    }

    pub(crate) fn instance(&self) -> &str {
        &self.instance
    }
}

impl McpServerState {
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

pub fn start(
    access_key: AccessKeyState,
    authorized_directories: AuthorizedDirectories,
) -> io::Result<McpServerState> {
    start_with_hosts(
        access_key,
        authorized_directories,
        RemoteHostAllowlist::default(),
    )
}

pub fn start_with_hosts(
    access_key: AccessKeyState,
    authorized_directories: AuthorizedDirectories,
    allowed_hosts: RemoteHostAllowlist,
) -> io::Result<McpServerState> {
    start_with_oauth(
        access_key,
        authorized_directories,
        allowed_hosts,
        OAuthManager::in_memory(),
    )
}

pub fn start_with_oauth(
    access_key: AccessKeyState,
    authorized_directories: AuthorizedDirectories,
    allowed_hosts: RemoteHostAllowlist,
    oauth: OAuthManager,
) -> io::Result<McpServerState> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address: SocketAddr = listener.local_addr()?;
    let shutdown = CancellationToken::new();
    let server_shutdown = shutdown.clone();
    let service = StreamableHttpService::<McpServer, LocalSessionManager>::new(
        move || Ok(McpServer::new(authorized_directories.clone())),
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None)
            .with_sse_retry(None)
            .disable_allowed_hosts()
            .with_cancellation_token(server_shutdown.child_token()),
    );
    let mcp_router = axum::Router::new()
        .route_service("/mcp", service)
        .layer(from_fn_with_state(
            (access_key, oauth.clone(), allowed_hosts.clone()),
            authenticate,
        ));
    let request_logger = RequestLogger::new(
        oauth
            .data_dir()
            .map(|dir| dir.join(REQUEST_LOG_FILE)),
    );
    let oauth_router = axum::Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(crate::oauth::protected_resource_metadata),
        )
        .route("/oauth/register", post(crate::oauth::register))
        .route(
            "/oauth/authorize",
            get(crate::oauth::authorize_get).post(crate::oauth::authorize_post),
        )
        .route("/oauth/token", post(crate::oauth::token))
        .route("/oauth/revoke", post(crate::oauth::revoke))
        .with_state(oauth);
    let router = axum::Router::new()
        .merge(mcp_router)
        .merge(oauth_router)
        .layer(from_fn_with_state(allowed_hosts, validate_host))
        .layer(from_fn_with_state(request_logger, log_request));

    tauri::async_runtime::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener)
            .expect("bound MCP listener must be valid inside the async runtime");
        axum::serve(listener, router)
            .with_graceful_shutdown(server_shutdown.cancelled_owned())
            .await
            .expect("MCP server failed");
    });

    Ok(McpServerState {
        endpoint: format!("http://{address}/mcp"),
        local_port: address.port(),
        shutdown,
    })
}

async fn validate_host(
    State(allowed_hosts): State<RemoteHostAllowlist>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let authority = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Authority::try_from(value).ok());
    let authority = authority.as_ref().or_else(|| request.uri().authority());
    if authority.is_some_and(|authority| {
        let host = authority
            .host()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") || allowed_hosts.contains(&host)
    }) {
        return next.run(request).await;
    }
    (StatusCode::FORBIDDEN, "Host is not authorized").into_response()
}

async fn authenticate(
    State((access_key, oauth, allowed_hosts)): State<(
        AccessKeyState,
        OAuthManager,
        RemoteHostAllowlist,
    )>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let expected_key = access_key.current();
    let supplied_key = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let is_authorized = supplied_key.is_some_and(|key| {
        bool::from(key.as_bytes().ct_eq(expected_key.as_bytes()))
            || oauth.validate_access_token(key)
    });

    if is_authorized {
        return next.run(request).await;
    }

    let issuer =
        crate::oauth::issuer(request.headers()).unwrap_or_else(|_| "http://localhost".into());
    let resource_metadata = format!("{issuer}/.well-known/oauth-protected-resource/mcp");
    let challenge = format!("Bearer resource_metadata=\"{resource_metadata}\", scope=\"mcp\"");
    (
        StatusCode::UNAUTHORIZED,
        [
            (INSTANCE_HEADER, allowed_hosts.instance()),
            (
                axum::http::header::WWW_AUTHENTICATE.as_str(),
                challenge.as_str(),
            ),
        ],
        "OAuth authorization required",
    )
        .into_response()
}

const REQUEST_LOG_FILE: &str = "requests.log";
const MAX_REQUEST_LOG_BYTES: u64 = 256 * 1024;

#[derive(Clone)]
struct RequestLogger {
    path: Option<PathBuf>,
    lock: Arc<Mutex<()>>,
}

impl RequestLogger {
    fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn record(&self, method: &str, path: &str, status: u16) {
        let Some(log_path) = self.path.as_ref() else {
            return;
        };
        let _guard = self.lock.lock().unwrap();
        if fs::metadata(log_path)
            .map(|metadata| metadata.len() >= MAX_REQUEST_LOG_BYTES)
            .unwrap_or(false)
        {
            let _ = fs::rename(log_path, log_path.with_extension("log.1"));
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let sanitized_path: String = path
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let _ = writeln!(file, "{timestamp} {method} {sanitized_path} {status}");
        }
    }
}

async fn log_request(
    State(logger): State<RequestLogger>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    logger.record(&method, &path, response.status().as_u16());
    response
}
