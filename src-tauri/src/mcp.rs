use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, Read, Write},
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

const MAX_READ_FILE_BYTES: usize = 256 * 1024;
const READ_TRUNCATION_NOTICE: &str =
    "\n\n[Truncated at 256 KiB; specify start_line and end_line to read ranges]";
const MAX_GREP_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default, Deserialize, JsonSchema)]
struct EmptyRequest {}

#[derive(Deserialize, JsonSchema)]
struct PathRequest {
    path: String,
}

#[derive(Deserialize, JsonSchema)]
struct ListDirectoryRequest {
    path: String,
    #[serde(default)]
    #[schemars(description = "Optional directory recursion depth from 1 to 3 (defaults to 1)")]
    max_depth: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
struct ReadFileRequest {
    path: String,
    #[serde(default)]
    #[schemars(description = "Optional 1-based starting line number (inclusive)")]
    start_line: Option<usize>,
    #[serde(default)]
    #[schemars(description = "Optional 1-based ending line number (inclusive)")]
    end_line: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
struct SearchRequest {
    query: String,
    #[schemars(description = "Optional authorized directory to search recursively")]
    path: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct GrepRequest {
    query: String,
    #[serde(default)]
    #[schemars(description = "Optional authorized directory or file path to search within")]
    path: Option<String>,
    #[serde(default)]
    #[schemars(description = "Maximum number of matching lines to return (1..=200, default 50)")]
    max_results: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
struct WriteRequest {
    path: String,
    content: String,
}

#[derive(Deserialize, JsonSchema)]
struct EditFileRequest {
    path: String,
    old_text: String,
    new_text: String,
    #[serde(default)]
    #[schemars(
        description = "Replace every occurrence of old_text instead of requiring a unique match"
    )]
    replace_all: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
struct SourceDestinationRequest {
    source: String,
    destination: String,
}

#[derive(Serialize)]
struct DirectoryEntry {
    name: String,
    path: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: Option<u64>,
}

#[derive(Serialize)]
struct GrepMatch {
    path: String,
    line_number: usize,
    line: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestLogEntry {
    pub timestamp: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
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

    fn ensure_writable(&self) -> Result<(), ErrorData> {
        if self.authorized_directories.is_read_only() {
            return Err(ErrorData::invalid_params("Read-only mode is enabled", None));
        }
        Ok(())
    }
}

#[tool_router]
impl McpServer {
    #[tool(description = "List all root directories currently authorized for file access.")]
    async fn list_authorized_directories(
        &self,
        Parameters(_request): Parameters<EmptyRequest>,
    ) -> Result<String, ErrorData> {
        let directories = self.authorized_directories.list();
        serde_json::to_string(&directories)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))
    }

    #[tool(description = "List entries in an authorized directory using its absolute path")]
    async fn list_directory(
        &self,
        Parameters(request): Parameters<ListDirectoryRequest>,
    ) -> Result<String, ErrorData> {
        let path = PathBuf::from(request.path);
        let max_depth = request.max_depth.unwrap_or(1).clamp(1, 3);
        let directory = self
            .authorized_directories
            .open_directory(&path)
            .map_err(file_error)?;
        let mut entries = Vec::new();
        collect_directory_entries(&directory, &path, 1, max_depth, &mut entries)
            .map_err(file_error)?;

        entries.sort_by(|left, right| left.path.cmp(&right.path));
        serde_json::to_string(&entries)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))
    }

    #[tool(description = "Read a text file inside an authorized directory using its absolute path")]
    async fn read_file(
        &self,
        Parameters(request): Parameters<ReadFileRequest>,
    ) -> Result<String, ErrorData> {
        if let Some(start_line) = request.start_line
            && start_line < 1
        {
            return Err(ErrorData::invalid_params("start_line must be >= 1", None));
        }
        if let Some(end_line) = request.end_line {
            if end_line < 1 {
                return Err(ErrorData::invalid_params("end_line must be >= 1", None));
            }
            let start_line = request.start_line.unwrap_or(1);
            if end_line < start_line {
                return Err(ErrorData::invalid_params(
                    "end_line must be >= start_line",
                    None,
                ));
            }
        }

        let mut file = self
            .authorized_directories
            .open_file(Path::new(&request.path))
            .map_err(file_error)?;

        if request.start_line.is_none() && request.end_line.is_none() {
            let mut buffer = Vec::new();
            (&mut file)
                .take((MAX_READ_FILE_BYTES + 1) as u64)
                .read_to_end(&mut buffer)
                .map_err(file_error)?;
            if buffer.len() <= MAX_READ_FILE_BYTES {
                return String::from_utf8(buffer).map_err(|error| {
                    file_error(io::Error::new(io::ErrorKind::InvalidData, error))
                });
            }
            let mut truncated = decode_utf8_prefix(&buffer, MAX_READ_FILE_BYTES);
            truncated.push_str(READ_TRUNCATION_NOTICE);
            return Ok(truncated);
        }

        let start_line = request.start_line.unwrap_or(1);
        read_file_line_range(file, start_line, request.end_line)
    }

    #[tool(
        description = "Create a new text file inside an authorized directory. Existing files are not overwritten."
    )]
    async fn create_file(
        &self,
        Parameters(request): Parameters<WriteRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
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
        self.ensure_writable()?;
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .write_file(&path, request.content.as_bytes())
            .map_err(file_error)?;
        Ok(format!("Updated {}", path.display()))
    }

    #[tool(
        description = "Replace an exact substring inside an existing UTF-8 text file in an authorized directory."
    )]
    async fn edit_file(
        &self,
        Parameters(request): Parameters<EditFileRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
        if request.old_text.is_empty() {
            return Err(ErrorData::invalid_params(
                "old_text must not be empty",
                None,
            ));
        }

        let path = PathBuf::from(request.path);
        let mut file = self
            .authorized_directories
            .open_file(&path)
            .map_err(file_error)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents).map_err(file_error)?;
        drop(file);

        let occurrences = contents.matches(&request.old_text).count();
        if occurrences == 0 {
            return Err(ErrorData::invalid_params(
                "old_text was not found in file",
                None,
            ));
        }
        let replace_all = request.replace_all.unwrap_or(false);
        if occurrences > 1 && !replace_all {
            return Err(ErrorData::invalid_params(
                "old_text matched multiple locations; provide more context or set replace_all=true",
                None,
            ));
        }

        let updated = if replace_all {
            contents.replace(&request.old_text, &request.new_text)
        } else {
            contents.replacen(&request.old_text, &request.new_text, 1)
        };
        let replaced_count = if replace_all { occurrences } else { 1 };

        self.authorized_directories
            .write_file(&path, updated.as_bytes())
            .map_err(file_error)?;
        Ok(format!(
            "Edited {} ({replaced_count} replacement{})",
            path.display(),
            if replaced_count == 1 { "" } else { "s" }
        ))
    }

    #[tool(
        description = "Move a file inside an authorized directory to the macOS Trash so it can be restored."
    )]
    async fn delete_file(
        &self,
        Parameters(request): Parameters<PathRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .remove_file(&path)
            .map_err(file_error)?;
        Ok(format!("Moved {} to the Trash", path.display()))
    }

    #[tool(
        description = "Create a directory and any missing parent directories inside an authorized folder."
    )]
    async fn create_directory(
        &self,
        Parameters(request): Parameters<PathRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
        let path = PathBuf::from(request.path);
        self.authorized_directories
            .create_directory(&path)
            .map_err(file_error)?;
        Ok(format!("Created directory {}", path.display()))
    }

    #[tool(
        description = "Copy a regular file between paths inside authorized directories without overwriting an existing destination."
    )]
    async fn copy_file(
        &self,
        Parameters(request): Parameters<SourceDestinationRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
        let source = PathBuf::from(request.source);
        let destination = PathBuf::from(request.destination);
        self.authorized_directories
            .copy_file(&source, &destination)
            .map_err(file_error)?;
        Ok(format!(
            "Copied {} to {}",
            source.display(),
            destination.display()
        ))
    }

    #[tool(
        description = "Move or rename a file or directory inside authorized directories without overwriting an existing destination."
    )]
    async fn move_path(
        &self,
        Parameters(request): Parameters<SourceDestinationRequest>,
    ) -> Result<String, ErrorData> {
        self.ensure_writable()?;
        let source = PathBuf::from(request.source);
        let destination = PathBuf::from(request.destination);
        self.authorized_directories
            .move_path(&source, &destination)
            .map_err(file_error)?;
        Ok(format!(
            "Moved {} to {}",
            source.display(),
            destination.display()
        ))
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

    #[tool(
        description = "Recursively search UTF-8 text file contents inside authorized folders for lines matching a case-insensitive substring."
    )]
    async fn grep_files(
        &self,
        Parameters(request): Parameters<GrepRequest>,
    ) -> Result<String, ErrorData> {
        if request.query.trim().is_empty() {
            return Err(ErrorData::invalid_params("query must not be empty", None));
        }

        let query = request.query.to_lowercase();
        let max_results = request.max_results.unwrap_or(50).clamp(1, 200);
        let mut matches = Vec::new();

        match request.path {
            Some(path_str) => {
                let target = PathBuf::from(path_str);
                grep_target(
                    &self.authorized_directories,
                    &target,
                    &query,
                    max_results,
                    &mut matches,
                )
                .map_err(file_error)?;
            }
            None => {
                for root in self
                    .authorized_directories
                    .list()
                    .into_iter()
                    .map(PathBuf::from)
                {
                    if matches.len() >= max_results {
                        break;
                    }
                    let directory = self
                        .authorized_directories
                        .open_directory(&root)
                        .map_err(file_error)?;
                    grep_in_directory(&directory, &root, &query, max_results, &mut matches)
                        .map_err(file_error)?;
                }
            }
        }

        serde_json::to_string(&matches)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "File tools can access only explicitly authorized folders. Call list_authorized_directories first to discover the authorized root paths.",
        )
    }
}

fn collect_directory_entries(
    directory: &cap_std::fs::Dir,
    directory_path: &Path,
    current_depth: usize,
    max_depth: usize,
    entries: &mut Vec<DirectoryEntry>,
) -> io::Result<()> {
    for entry in directory.read_dir(".")? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy().into_owned();
        let entry_path = directory_path.join(&file_name);
        let file_type = entry.file_type()?;
        let kind = if file_type.is_dir() {
            "directory"
        } else if file_type.is_symlink() {
            "symlink"
        } else {
            "file"
        };
        let metadata = entry.metadata().ok();
        let size = if kind == "file" {
            metadata.as_ref().map(|meta| meta.len())
        } else {
            None
        };
        let modified = metadata
            .as_ref()
            .and_then(|meta| meta.modified().ok())
            .and_then(|time| time.into_std().duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs());

        entries.push(DirectoryEntry {
            name,
            path: entry_path.display().to_string(),
            kind,
            size,
            modified,
        });

        if file_type.is_dir() && current_depth < max_depth {
            let child_dir = directory.open_dir(&file_name)?;
            collect_directory_entries(
                &child_dir,
                &entry_path,
                current_depth + 1,
                max_depth,
                entries,
            )?;
        }
    }
    Ok(())
}

fn read_file_line_range(
    file: cap_std::fs::File,
    start_line: usize,
    end_line: Option<usize>,
) -> Result<String, ErrorData> {
    let mut reader = io::BufReader::new(file);
    let mut current_line = 1usize;

    while current_line < start_line {
        let available = reader.fill_buf().map_err(file_error)?;
        if available.is_empty() {
            return Ok(String::new());
        }
        if let Some(newline_pos) = available.iter().position(|&byte| byte == b'\n') {
            reader.consume(newline_pos + 1);
            current_line += 1;
        } else {
            let len = available.len();
            reader.consume(len);
        }
    }

    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    let mut truncated = false;
    let mut line_buf = Vec::new();

    loop {
        if end_line.is_some_and(|end| current_line > end) {
            break;
        }
        line_buf.clear();
        let bytes_read = (&mut reader)
            .take((MAX_READ_FILE_BYTES + 2) as u64)
            .read_until(b'\n', &mut line_buf)
            .map_err(file_error)?;
        if bytes_read == 0 {
            break;
        }

        let saw_newline = line_buf.last() == Some(&b'\n');
        if saw_newline {
            line_buf.pop();
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
        }

        let separator_bytes = usize::from(!lines.is_empty());
        if !saw_newline && bytes_read == MAX_READ_FILE_BYTES + 2 {
            let budget = MAX_READ_FILE_BYTES.saturating_sub(total_bytes + separator_bytes);
            let chunk = decode_utf8_prefix(&line_buf, budget);
            if !chunk.is_empty() || lines.is_empty() {
                lines.push(chunk);
            }
            truncated = true;
            break;
        }

        let line_str = std::str::from_utf8(&line_buf)
            .map_err(|error| file_error(io::Error::new(io::ErrorKind::InvalidData, error)))?;

        if total_bytes + separator_bytes + line_str.len() > MAX_READ_FILE_BYTES {
            let budget = MAX_READ_FILE_BYTES.saturating_sub(total_bytes + separator_bytes);
            let boundary = floor_char_boundary(line_str, budget);
            if boundary > 0 || lines.is_empty() {
                lines.push(line_str[..boundary].to_owned());
            }
            truncated = true;
            break;
        }

        total_bytes += separator_bytes + line_str.len();
        lines.push(line_str.to_owned());
        current_line += 1;
        if !saw_newline {
            break;
        }
    }

    let mut output = lines.join("\n");
    if truncated {
        output.push_str(READ_TRUNCATION_NOTICE);
    }
    Ok(output)
}

fn decode_utf8_prefix(bytes: &[u8], max_bytes: usize) -> String {
    let capped = &bytes[..bytes.len().min(max_bytes)];
    match std::str::from_utf8(capped) {
        Ok(valid) => valid.to_owned(),
        Err(error) if error.error_len().is_none() => {
            String::from_utf8_lossy(&capped[..error.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(capped).into_owned(),
    }
}

fn floor_char_boundary(text: &str, max_bytes: usize) -> usize {
    let mut index = max_bytes.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn grep_target(
    authorized_directories: &AuthorizedDirectories,
    target: &Path,
    query_lower: &str,
    max_results: usize,
    matches: &mut Vec<GrepMatch>,
) -> io::Result<()> {
    match authorized_directories.open_directory(target) {
        Ok(directory) => grep_in_directory(&directory, target, query_lower, max_results, matches),
        Err(error) if error.kind() == io::ErrorKind::NotADirectory => {
            let Some(parent) = target.parent() else {
                return Err(error);
            };
            let Some(file_name) = target.file_name() else {
                return Err(error);
            };
            let parent_dir = authorized_directories.open_directory(parent)?;
            let metadata = parent_dir.symlink_metadata(file_name)?;
            if !metadata.is_file() {
                return Ok(());
            }
            let file = parent_dir.open(file_name)?;
            grep_in_file(file, target, query_lower, max_results, matches)
        }
        Err(error) => Err(error),
    }
}

fn grep_in_directory(
    directory: &cap_std::fs::Dir,
    directory_path: &Path,
    query_lower: &str,
    max_results: usize,
    matches: &mut Vec<GrepMatch>,
) -> io::Result<()> {
    let mut entries = Vec::new();
    for entry in directory.read_dir(".")? {
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        if matches.len() >= max_results {
            return Ok(());
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let file_name = entry.file_name();
        let entry_path = directory_path.join(&file_name);
        if file_type.is_dir() {
            let child_dir = directory.open_dir(&file_name)?;
            grep_in_directory(&child_dir, &entry_path, query_lower, max_results, matches)?;
        } else if file_type.is_file() {
            let metadata = entry.metadata()?;
            if metadata.len() > MAX_GREP_FILE_BYTES {
                continue;
            }
            let file = directory.open(&file_name)?;
            grep_in_file(file, &entry_path, query_lower, max_results, matches)?;
        }
    }
    Ok(())
}

fn grep_in_file(
    file: cap_std::fs::File,
    file_path: &Path,
    query_lower: &str,
    max_results: usize,
    matches: &mut Vec<GrepMatch>,
) -> io::Result<()> {
    if file.metadata()?.len() > MAX_GREP_FILE_BYTES {
        return Ok(());
    }
    let mut bytes = Vec::new();
    file.take(MAX_GREP_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_GREP_FILE_BYTES || bytes.contains(&0) {
        return Ok(());
    }
    let Ok(contents) = std::str::from_utf8(&bytes) else {
        return Ok(());
    };
    let display_path = file_path.display().to_string();
    for (index, line) in contents.lines().enumerate() {
        if matches.len() >= max_results {
            break;
        }
        if line.to_lowercase().contains(query_lower) {
            matches.push(GrepMatch {
                path: display_path.clone(),
                line_number: index + 1,
                line: line.to_owned(),
            });
        }
    }
    Ok(())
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
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::NotFound
            | io::ErrorKind::AlreadyExists
    ) {
        return ErrorData::invalid_params(error.to_string(), None);
    }
    ErrorData::internal_error(error.to_string(), None)
}

#[derive(Clone)]
pub struct McpServerState {
    endpoint: String,
    local_port: u16,
    shutdown: CancellationToken,
    request_logger: RequestLogger,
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

    pub fn recent_requests(&self, limit: usize) -> Vec<RequestLogEntry> {
        self.request_logger.recent(limit)
    }

    pub fn clear_request_logs(&self) -> io::Result<()> {
        self.request_logger.clear()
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
    let request_logger = RequestLogger::new(oauth.data_dir().map(|dir| dir.join(REQUEST_LOG_FILE)));
    let oauth_router = axum::Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::oauth::metadata),
        )
        .route(
            "/.well-known/openid-configuration",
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
        .layer(from_fn_with_state(request_logger.clone(), log_request));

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
        request_logger,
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
    let bearer_authorized = supplied_key.is_some_and(|key| {
        (!expected_key.is_empty() && bool::from(key.as_bytes().ct_eq(expected_key.as_bytes())))
            || oauth.validate_access_token(key)
    });
    let is_authorized =
        bearer_authorized || query_secret_key_authorized(request.uri().query(), &expected_key);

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

fn query_secret_key_authorized(query: Option<&str>, expected_key: &str) -> bool {
    if expected_key.is_empty() {
        return false;
    }
    let Some(query) = query else {
        return false;
    };
    query.split('&').any(|segment| {
        let Some((key, raw_value)) = segment.split_once('=') else {
            return false;
        };
        if !matches!(key, "secret-key" | "secret_key") {
            return false;
        }
        percent_decode_query_value(raw_value)
            .filter(|decoded| !decoded.is_empty())
            .is_some_and(|decoded| bool::from(decoded.as_bytes().ct_eq(expected_key.as_bytes())))
    })
}

fn percent_decode_query_value(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut index = 0;
    let mut decoded = Vec::with_capacity(bytes.len());
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok()?;
            let value = u8::from_str_radix(hex, 16).ok()?;
            decoded.push(value);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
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
        let path_only = path.split('?').next().unwrap_or(path);
        let sanitized_path: String = path_only
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let _ = writeln!(file, "{timestamp} {method} {sanitized_path} {status}");
        }
    }

    fn recent(&self, limit: usize) -> Vec<RequestLogEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let Some(log_path) = self.path.as_ref() else {
            return Vec::new();
        };
        let _guard = self.lock.lock().unwrap();
        let rotated_path = log_path.with_extension("log.1");
        let mut entries = Vec::new();
        for candidate in [&rotated_path, log_path] {
            if let Ok(contents) = fs::read_to_string(candidate) {
                for line in contents.lines() {
                    if let Some(entry) = parse_request_log_line(line) {
                        entries.push(entry);
                    }
                }
            }
        }
        entries.into_iter().rev().take(limit).collect()
    }

    fn clear(&self) -> io::Result<()> {
        let Some(log_path) = self.path.as_ref() else {
            return Ok(());
        };
        let _guard = self.lock.lock().unwrap();
        let rotated_path = log_path.with_extension("log.1");
        for candidate in [log_path, &rotated_path] {
            match fs::remove_file(candidate) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

fn parse_request_log_line(line: &str) -> Option<RequestLogEntry> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let (timestamp_raw, rest) = line.split_once(' ')?;
    let (method, rest) = rest.split_once(' ')?;
    let (path, status_raw) = rest.rsplit_once(' ')?;
    if method.is_empty() || path.is_empty() {
        return None;
    }
    Some(RequestLogEntry {
        timestamp: timestamp_raw.parse().ok()?,
        method: method.to_owned(),
        path: path.to_owned(),
        status: status_raw.parse().ok()?,
    })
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
