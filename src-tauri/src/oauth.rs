use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use rand::random;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

const ACCESS_TOKEN_LIFETIME: u64 = 3600;
const REFRESH_TOKEN_LIFETIME: u64 = 10 * 365 * 24 * 60 * 60;
const AUTHORIZATION_CODE_LIFETIME: u64 = 300;
const OAUTH_DATABASE: &str = "oauth.json";

#[derive(Clone)]
pub struct OAuthManager {
    data: Arc<Mutex<OAuthData>>,
    path: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthClientSummary {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub active_sessions: usize,
    pub last_expires_at: Option<u64>,
}

#[derive(Default, Deserialize, Serialize)]
struct OAuthData {
    #[serde(default)]
    clients: HashMap<String, RegisteredClient>,
    #[serde(default)]
    refresh_tokens: HashMap<String, RefreshGrant>,
    #[serde(skip)]
    authorization_codes: HashMap<String, AuthorizationCode>,
    #[serde(skip)]
    pending_consents: HashMap<String, AuthorizationRequest>,
    #[serde(skip)]
    access_tokens: HashMap<String, AccessGrant>,
}

#[derive(Clone, Deserialize, Serialize)]
struct RegisteredClient {
    name: String,
    secret_hash: Option<String>,
    token_endpoint_auth_method: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct RefreshGrant {
    client_id: String,
    scope: String,
    expires_at: u64,
}

#[derive(Clone)]
struct AuthorizationRequest {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: String,
    scope: String,
}

struct AuthorizationCode {
    request: AuthorizationRequest,
    expires_at: u64,
}

struct AccessGrant {
    client_id: String,
    refresh_hash: String,
    expires_at: u64,
}

#[derive(Deserialize)]
pub struct RegistrationRequest {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
}

#[derive(Serialize)]
struct RegistrationResponse {
    client_id: String,
    client_id_issued_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<u64>,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    token_endpoint_auth_method: String,
    client_name: String,
}

#[derive(Debug, Serialize)]
struct OAuthError {
    error: &'static str,
    error_description: &'static str,
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    scope: Option<String>,
    resource: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsentForm {
    consent_id: String,
    decision: String,
}

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
pub struct RevokeForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    token: String,
}

enum ClientCredentials {
    None,
    Basic(String),
    Post(String),
}

impl OAuthManager {
    pub fn load(data_dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = data_dir.join(OAUTH_DATABASE);
        let data = match fs::read(&path) {
            Ok(contents) => serde_json::from_slice(&contents).map_err(std::io::Error::other)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => OAuthData::default(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            data: Arc::new(Mutex::new(data)),
            path: Some(path),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            data: Arc::new(Mutex::new(OAuthData::default())),
            path: None,
        }
    }

    fn persist(&self, data: &OAuthData) -> Result<(), OAuthError> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let temporary_path = path.with_extension("json.tmp");
        let serialized = serde_json::to_vec(data)
            .map_err(|_| oauth_error("server_error", "Could not save OAuth data"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary_path)
            .map_err(|_| oauth_error("server_error", "Could not save OAuth data"))?;
        file.write_all(&serialized)
            .map_err(|_| oauth_error("server_error", "Could not save OAuth data"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| oauth_error("server_error", "Could not protect OAuth data"))?;
        }
        fs::rename(temporary_path, path)
            .map_err(|_| oauth_error("server_error", "Could not save OAuth data"))
    }

    pub(crate) fn data_dir(&self) -> Option<&Path> {
        self.path.as_deref().and_then(Path::parent)
    }

    pub fn validate_access_token(&self, token: &str) -> bool {
        let mut data = self.data.lock().unwrap();
        let current_time = now();
        data.access_tokens
            .retain(|_, grant| grant.expires_at > current_time);
        data.access_tokens
            .get(token)
            .is_some_and(|grant| grant.expires_at > current_time)
    }

    pub fn list_clients(&self) -> Vec<OAuthClientSummary> {
        let mut data = self.data.lock().unwrap();
        let current_time = now();
        data.access_tokens
            .retain(|_, grant| grant.expires_at > current_time);
        data.refresh_tokens
            .retain(|_, grant| grant.expires_at > current_time);

        let mut summaries: Vec<OAuthClientSummary> = data
            .clients
            .iter()
            .map(|(client_id, client)| {
                let mut active_sessions = 0usize;
                let mut last_expires_at: Option<u64> = None;
                for grant in data.refresh_tokens.values() {
                    if grant.client_id == *client_id {
                        active_sessions += 1;
                        last_expires_at = Some(
                            last_expires_at
                                .map_or(grant.expires_at, |current| current.max(grant.expires_at)),
                        );
                    }
                }
                OAuthClientSummary {
                    client_id: client_id.clone(),
                    client_name: client.name.clone(),
                    redirect_uris: client.redirect_uris.clone(),
                    active_sessions,
                    last_expires_at,
                }
            })
            .collect();

        summaries.sort_by(|left, right| {
            right
                .active_sessions
                .cmp(&left.active_sessions)
                .then_with(|| left.client_name.cmp(&right.client_name))
                .then_with(|| left.client_id.cmp(&right.client_id))
        });
        summaries
    }

    pub fn revoke_client(&self, client_id: &str) -> Result<bool, String> {
        let mut data = self.data.lock().unwrap();
        let removed_client = data.clients.remove(client_id);
        let mut removed_refresh = Vec::new();
        data.refresh_tokens.retain(|hash, grant| {
            if grant.client_id == client_id {
                removed_refresh.push((hash.clone(), grant.clone()));
                false
            } else {
                true
            }
        });

        let persistent_removed = removed_client.is_some() || !removed_refresh.is_empty();
        if persistent_removed {
            if let Err(err) = self.persist(&data) {
                if let Some(client) = removed_client {
                    data.clients.insert(client_id.to_owned(), client);
                }
                for (hash, grant) in removed_refresh {
                    data.refresh_tokens.insert(hash, grant);
                }
                return Err(err.error_description.to_string());
            }
        }

        let access_before = data.access_tokens.len();
        data.access_tokens
            .retain(|_, grant| grant.client_id != client_id);
        let codes_before = data.authorization_codes.len();
        data.authorization_codes
            .retain(|_, code| code.request.client_id != client_id);
        let consents_before = data.pending_consents.len();
        data.pending_consents
            .retain(|_, req| req.client_id != client_id);

        let transient_removed = data.access_tokens.len() != access_before
            || data.authorization_codes.len() != codes_before
            || data.pending_consents.len() != consents_before;

        Ok(persistent_removed || transient_removed)
    }

    pub fn revoke_all_clients(&self) -> Result<usize, String> {
        let mut data = self.data.lock().unwrap();
        let removed = data.clients.len();
        let _had_any = removed > 0
            || !data.refresh_tokens.is_empty()
            || !data.access_tokens.is_empty()
            || !data.authorization_codes.is_empty()
            || !data.pending_consents.is_empty();

        let empty = OAuthData::default();
        self.persist(&empty)
            .map_err(|err| err.error_description.to_string())?;

        data.clients.clear();
        data.refresh_tokens.clear();
        data.access_tokens.clear();
        data.authorization_codes.clear();
        data.pending_consents.clear();

        Ok(removed)
    }
}

pub async fn metadata(headers: HeaderMap) -> Response {
    let Ok(issuer) = issuer(&headers) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Host header is required",
        );
    };
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp"]
    }))
    .into_response()
}

pub async fn protected_resource_metadata(headers: HeaderMap) -> Response {
    let Ok(issuer) = issuer(&headers) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Host header is required",
        );
    };
    Json(json!({
        "resource": format!("{issuer}/mcp"),
        "authorization_servers": [issuer],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"]
    }))
    .into_response()
}

pub async fn register(
    State(manager): State<OAuthManager>,
    Json(request): Json<RegistrationRequest>,
) -> Response {
    if request.redirect_uris.is_empty()
        || request
            .redirect_uris
            .iter()
            .any(|redirect| !is_google_redirect(redirect))
        || request
            .response_types
            .as_ref()
            .is_some_and(|types| !types.iter().any(|value| value == "code"))
        || request
            .grant_types
            .as_ref()
            .is_some_and(|types| !types.iter().any(|value| value == "authorization_code"))
    {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Redirect URI or grant type is not supported",
        );
    }
    let auth_method = request
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_basic".into());
    if !matches!(
        auth_method.as_str(),
        "client_secret_basic" | "client_secret_post" | "none"
    ) {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Token endpoint authentication method is not supported",
        );
    }
    let client_id = random_token();
    let client_secret = matches!(
        auth_method.as_str(),
        "client_secret_basic" | "client_secret_post"
    )
    .then(random_token);
    let client_secret_expires_at = client_secret.as_ref().map(|_| 0);
    let client_name = request
        .client_name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "MCP client".into());
    let client = RegisteredClient {
        name: client_name.clone(),
        secret_hash: client_secret.as_deref().map(token_hash),
        token_endpoint_auth_method: auth_method.clone(),
        redirect_uris: request.redirect_uris.clone(),
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
    };
    let mut data = manager.data.lock().unwrap();
    data.clients.insert(client_id.clone(), client);
    if let Err(error) = manager.persist(&data) {
        data.clients.remove(&client_id);
        return oauth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            error.error,
            error.error_description,
        );
    }
    (
        StatusCode::CREATED,
        Json(RegistrationResponse {
            client_id,
            client_id_issued_at: now(),
            client_secret,
            client_secret_expires_at,
            redirect_uris: request.redirect_uris,
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_types: vec!["code".into()],
            token_endpoint_auth_method: auth_method,
            client_name,
        }),
    )
        .into_response()
}

pub async fn authorize_get(
    State(manager): State<OAuthManager>,
    headers: HeaderMap,
    Query(request): Query<AuthorizeQuery>,
) -> Response {
    let client_name = {
        let data = manager.data.lock().unwrap();
        data.clients.get(&request.client_id).and_then(|client| {
            (client.redirect_uris.contains(&request.redirect_uri)
                && client
                    .grant_types
                    .iter()
                    .any(|grant| grant == "authorization_code"))
            .then(|| client.name.clone())
        })
    };
    let Some(client_name) = client_name else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "OAuth client or redirect URI is not registered",
        );
    };
    let Ok(issuer) = issuer(&headers) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Host header is required",
        );
    };
    let resource = request.resource.as_deref();
    if request.response_type != "code"
        || request.code_challenge_method != "S256"
        || !valid_pkce_challenge(&request.code_challenge)
        || request.state.is_empty()
        || request.state.len() > 1024
        || request
            .scope
            .as_deref()
            .is_some_and(|scope| scope.split_whitespace().any(|value| value != "mcp"))
        || resource.is_some_and(|value| value != format!("{issuer}/mcp"))
    {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "OAuth request must use response_type=code and PKCE S256",
        );
    }
    let scope = request
        .scope
        .filter(|scope| !scope.is_empty())
        .unwrap_or_else(|| "mcp".into());
    let consent_id = random_token();
    manager.data.lock().unwrap().pending_consents.insert(
        consent_id.clone(),
        AuthorizationRequest {
            client_id: request.client_id,
            redirect_uri: request.redirect_uri,
            code_challenge: request.code_challenge,
            state: request.state,
            scope,
        },
    );
    (
        [
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::X_FRAME_OPTIONS, "DENY"),
        ],
        Html(consent_page(&client_name, &consent_id)),
    )
        .into_response()
}

pub async fn authorize_post(
    State(manager): State<OAuthManager>,
    Form(form): Form<ConsentForm>,
) -> Response {
    let Some(request) = manager
        .data
        .lock()
        .unwrap()
        .pending_consents
        .remove(&form.consent_id)
    else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request expired",
        );
    };
    let mut callback = match Url::parse(&request.redirect_uri) {
        Ok(callback) => callback,
        Err(_) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid redirect URI",
            );
        }
    };
    if form.decision != "approve" {
        callback
            .query_pairs_mut()
            .append_pair("error", "access_denied")
            .append_pair("state", &request.state);
        return Redirect::to(callback.as_str()).into_response();
    }
    let code = random_token();
    manager.data.lock().unwrap().authorization_codes.insert(
        code.clone(),
        AuthorizationCode {
            request: request.clone(),
            expires_at: now() + AUTHORIZATION_CODE_LIFETIME,
        },
    );
    callback
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &request.state);
    Redirect::to(callback.as_str()).into_response()
}

pub async fn token(
    State(manager): State<OAuthManager>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let (client_id, credentials, used_basic) = match extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    ) {
        Ok((client_id, credentials)) => {
            let is_basic = matches!(credentials, ClientCredentials::Basic(_));
            (client_id, credentials, is_basic)
        }
        Err(used_basic) => {
            return invalid_client_response(used_basic, "OAuth client authentication is invalid");
        }
    };
    let mut data = manager.data.lock().unwrap();
    let Some(client) = data.clients.get(&client_id) else {
        return invalid_client_response(used_basic, "OAuth client is not registered");
    };
    if !client_authenticated(client, &credentials) {
        return invalid_client_response(used_basic, "OAuth client authentication failed");
    }
    let result = match form.grant_type.as_str() {
        "authorization_code" => exchange_code(&mut data, &client_id, &form),
        "refresh_token" => refresh_tokens(&mut data, &client_id, &form),
        _ => Err(oauth_error(
            "unsupported_grant_type",
            "Grant type is not supported",
        )),
    };
    match result {
        Ok(response) => match manager.persist(&data) {
            Ok(()) => Json(response).into_response(),
            Err(error) => oauth_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                error.error,
                error.error_description,
            ),
        },
        Err(error) => token_error(error.error, error.error_description),
    }
}

pub async fn revoke(
    State(manager): State<OAuthManager>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Ok((client_id, credentials)) = extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    ) else {
        return StatusCode::OK.into_response();
    };
    let mut data = manager.data.lock().unwrap();
    let Some(client) = data.clients.get(&client_id) else {
        return StatusCode::OK.into_response();
    };
    if !client_authenticated(client, &credentials) {
        return StatusCode::OK.into_response();
    }
    let hash = token_hash(&form.token);
    if data
        .refresh_tokens
        .get(&hash)
        .is_some_and(|grant| grant.client_id == client_id)
    {
        data.refresh_tokens.remove(&hash);
        data.access_tokens
            .retain(|_, grant| grant.refresh_hash != hash);
    }
    if data
        .access_tokens
        .get(&form.token)
        .is_some_and(|grant| grant.client_id == client_id)
    {
        data.access_tokens.remove(&form.token);
    }
    if let Err(error) = manager.persist(&data) {
        return oauth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            error.error,
            error.error_description,
        );
    }
    StatusCode::OK.into_response()
}

fn exchange_code(
    data: &mut OAuthData,
    client_id: &str,
    form: &TokenForm,
) -> Result<Value, OAuthError> {
    let code = form.code.as_ref().ok_or(oauth_error(
        "invalid_grant",
        "Authorization code is required",
    ))?;
    let grant = data.authorization_codes.get(code).ok_or(oauth_error(
        "invalid_grant",
        "Authorization code is invalid or expired",
    ))?;
    let authorization_request = grant.request.clone();
    let code_expires_at = grant.expires_at;
    let code_verifier = form.code_verifier.as_deref().ok_or(oauth_error(
        "invalid_grant",
        "PKCE code_verifier is required",
    ))?;
    if code_expires_at <= now()
        || authorization_request.client_id != client_id
        || authorization_request.redirect_uri != form.redirect_uri.as_deref().unwrap_or_default()
        || !valid_pkce_verifier(code_verifier)
        || !bool::from(
            code_challenge(code_verifier)
                .as_bytes()
                .ct_eq(authorization_request.code_challenge.as_bytes()),
        )
    {
        return Err(oauth_error(
            "invalid_grant",
            "Authorization code or PKCE verifier is invalid",
        ));
    }
    let refresh = random_token();
    let refresh_hash = token_hash(&refresh);
    let access = random_token();
    let expires_at = now() + ACCESS_TOKEN_LIFETIME;
    data.authorization_codes.remove(code);
    data.refresh_tokens.insert(
        refresh_hash.clone(),
        RefreshGrant {
            client_id: client_id.to_owned(),
            scope: authorization_request.scope.clone(),
            expires_at: now() + REFRESH_TOKEN_LIFETIME,
        },
    );
    data.access_tokens.insert(
        access.clone(),
        AccessGrant {
            client_id: client_id.to_owned(),
            refresh_hash,
            expires_at,
        },
    );
    Ok(token_response(
        access,
        refresh,
        expires_at,
        &authorization_request.scope,
    ))
}

fn refresh_tokens(
    data: &mut OAuthData,
    client_id: &str,
    form: &TokenForm,
) -> Result<Value, OAuthError> {
    let refresh = form
        .refresh_token
        .as_ref()
        .ok_or(oauth_error("invalid_grant", "Refresh token is required"))?;
    let hash = token_hash(refresh);
    let grant = data
        .refresh_tokens
        .get_mut(&hash)
        .ok_or(oauth_error("invalid_grant", "Refresh token is invalid"))?;
    if grant.client_id != client_id || grant.expires_at <= now() {
        return Err(oauth_error(
            "invalid_grant",
            "Refresh token is invalid or expired",
        ));
    }
    grant.expires_at = now() + REFRESH_TOKEN_LIFETIME;
    let scope = grant.scope.clone();
    let access = random_token();
    let expires_at = now() + ACCESS_TOKEN_LIFETIME;
    data.access_tokens.insert(
        access.clone(),
        AccessGrant {
            client_id: client_id.to_owned(),
            refresh_hash: hash,
            expires_at,
        },
    );
    Ok(token_response(access, refresh.clone(), expires_at, &scope))
}

fn token_response(access: String, refresh: String, expires_at: u64, scope: &str) -> Value {
    json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": expires_at.saturating_sub(now()),
        "refresh_token": refresh,
        "scope": scope
    })
}

fn extract_client_credentials(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> Result<(String, ClientCredentials), bool> {
    if let Some(raw_header) = headers.get(axum::http::header::AUTHORIZATION) {
        let header = raw_header.to_str().map_err(|_| true)?.trim();
        let encoded = header
            .get(..6)
            .filter(|prefix| prefix.eq_ignore_ascii_case("basic "))
            .and_then(|_| header.get(6..))
            .ok_or(true)?;
        let decoded = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| true)?;
        let credentials = String::from_utf8(decoded).map_err(|_| true)?;
        let (raw_id, raw_secret) = credentials.split_once(':').ok_or(true)?;
        let client_id = form_url_decode(raw_id).map_err(|_| true)?;
        let client_secret = form_url_decode(raw_secret).map_err(|_| true)?;
        if client_id.is_empty()
            || form_client_secret.is_some()
            || form_client_id.is_some_and(|supplied| !supplied.is_empty() && supplied != client_id)
        {
            return Err(true);
        }
        return Ok((client_id, ClientCredentials::Basic(client_secret)));
    }
    let Some(client_id) = form_client_id.filter(|id| !id.is_empty()) else {
        return Err(false);
    };
    match form_client_secret {
        Some(secret) => Ok((
            client_id.to_owned(),
            ClientCredentials::Post(secret.to_owned()),
        )),
        None => Ok((client_id.to_owned(), ClientCredentials::None)),
    }
}

fn form_url_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut index = 0;
    let mut raw_bytes = Vec::with_capacity(bytes.len());
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                raw_bytes.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).map_err(|_| ())?;
                let value = u8::from_str_radix(hex, 16).map_err(|_| ())?;
                raw_bytes.push(value);
                index += 3;
            }
            b'%' => return Err(()),
            byte => {
                raw_bytes.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(raw_bytes).map_err(|_| ())
}

fn client_authenticated(client: &RegisteredClient, credentials: &ClientCredentials) -> bool {
    match (
        client.token_endpoint_auth_method.as_str(),
        &client.secret_hash,
        credentials,
    ) {
        ("none", None, ClientCredentials::None) => true,
        (
            "client_secret_basic" | "client_secret_post",
            Some(expected),
            ClientCredentials::Basic(supplied) | ClientCredentials::Post(supplied),
        ) => bool::from(expected.as_bytes().ct_eq(token_hash(supplied).as_bytes())),
        _ => false,
    }
}

fn is_google_redirect(value: &str) -> bool {
    let Ok(uri) = Url::parse(value) else {
        return false;
    };
    let host = uri.host_str().unwrap_or_default();
    uri.scheme() == "https"
        && uri.username().is_empty()
        && uri.password().is_none()
        && uri.fragment().is_none()
        && matches!(
            host,
            "oauth-redirect.googleusercontent.com"
                | "oauth-redirect-sandbox.googleusercontent.com"
                | "oauth-redirect-test.googleusercontent.com"
        )
        && ["/r/", "/a/"]
            .iter()
            .any(|prefix| uri.path().starts_with(prefix) && uri.path().len() > prefix.len())
}

fn valid_pkce_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_pkce_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(crate) fn issuer(headers: &HeaderMap) -> Result<String, ()> {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .ok_or(())?;
    let authority = host.parse::<axum::http::uri::Authority>().map_err(|_| ())?;
    let hostname = authority.host();
    let scheme = if matches!(hostname, "localhost" | "127.0.0.1" | "::1") {
        "http"
    } else {
        "https"
    };
    Ok(format!("{scheme}://{authority}"))
}

fn consent_page(client_name: &str, consent_id: &str) -> String {
    format!(
        "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>授权访问本机文件</title><style>body{{font:16px -apple-system,BlinkMacSystemFont,sans-serif;background:#f5f4f1;color:#24231f;margin:0;padding:48px 20px}}main{{max-width:520px;margin:auto;background:white;border:1px solid #e4e1da;padding:28px}}h1{{font-size:24px}}p{{line-height:1.6;color:#555}}button{{font:inherit;padding:12px 18px;border:1px solid #c99a34;background:#d9a83e;cursor:pointer}}.cancel{{background:white;border-color:#ddd;margin-left:8px}}</style><main><h1>允许访问已授权文件夹？</h1><p><strong>{}</strong> 请求通过 Share File MCP 使用你已授权文件夹中的文件。</p><p>允许读取和搜索文件、创建和修改文件，以及将文件移入废纸篓。</p><form method=\"post\" action=\"/oauth/authorize\"><input type=\"hidden\" name=\"consent_id\" value=\"{}\"><button name=\"decision\" value=\"approve\">允许</button><button class=\"cancel\" name=\"decision\" value=\"deny\">拒绝</button></form></main></html>",
        escape_html(client_name),
        escape_html(consent_id)
    )
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random::<[u8; 32]>())
}

fn token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn oauth_error(error: &'static str, description: &'static str) -> OAuthError {
    OAuthError {
        error,
        error_description: description,
    }
}

fn oauth_error_response(
    status: StatusCode,
    error: &'static str,
    description: &'static str,
) -> Response {
    (status, Json(oauth_error(error, description))).into_response()
}

fn invalid_client_response(used_basic: bool, description: &'static str) -> Response {
    if used_basic {
        return (
            StatusCode::UNAUTHORIZED,
            [(axum::http::header::WWW_AUTHENTICATE, "Basic")],
            Json(oauth_error("invalid_client", description)),
        )
            .into_response();
    }
    token_error("invalid_client", description)
}

fn token_error(error: &'static str, description: &'static str) -> Response {
    oauth_error_response(StatusCode::BAD_REQUEST, error, description)
}

#[cfg(test)]
mod tests {
    use super::{
        AuthorizationCode, AuthorizationRequest, OAuthData, TokenForm, code_challenge,
        exchange_code, is_google_redirect, refresh_tokens, token_hash, valid_pkce_verifier,
    };
    use std::collections::HashMap;

    #[test]
    fn accepts_only_google_authorization_callback_urls() {
        assert!(is_google_redirect(
            "https://oauth-redirect.googleusercontent.com/r/gemini"
        ));
        assert!(is_google_redirect(
            "https://oauth-redirect-sandbox.googleusercontent.com/a/test"
        ));
        assert!(!is_google_redirect("https://attacker.example/r/gemini"));
        assert!(!is_google_redirect(
            "https://oauth-redirect.googleusercontent.com.attacker.example/r/gemini"
        ));
        assert!(!is_google_redirect(
            "https://oauth-redirect.googleusercontent.com/callback"
        ));
    }

    #[test]
    fn computes_pkce_s256_challenges_and_checks_verifiers() {
        assert!(valid_pkce_verifier(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012"
        ));
        assert!(!valid_pkce_verifier("short"));
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn authorization_code_exchange_and_refresh_keep_the_persistent_token() {
        let client_id = "gemini-client";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let code = "single-use-code";
        let mut data = OAuthData {
            clients: HashMap::new(),
            refresh_tokens: HashMap::new(),
            authorization_codes: HashMap::from([(
                code.into(),
                AuthorizationCode {
                    request: AuthorizationRequest {
                        client_id: client_id.into(),
                        redirect_uri: "https://oauth-redirect.googleusercontent.com/r/gemini"
                            .into(),
                        code_challenge: code_challenge(verifier),
                        state: "state".into(),
                        scope: "mcp".into(),
                    },
                    expires_at: super::now() + 60,
                },
            )]),
            pending_consents: HashMap::new(),
            access_tokens: HashMap::new(),
        };
        let exchange_form = TokenForm {
            grant_type: "authorization_code".into(),
            client_id: Some(client_id.into()),
            client_secret: None,
            code: Some(code.into()),
            redirect_uri: Some("https://oauth-redirect.googleusercontent.com/r/gemini".into()),
            code_verifier: Some(verifier.into()),
            refresh_token: None,
        };

        let first_response = exchange_code(&mut data, client_id, &exchange_form).unwrap();
        let returned_refresh_token = first_response["refresh_token"].as_str().unwrap();
        assert!(data.authorization_codes.is_empty());
        let issued_refresh_token = returned_refresh_token.to_owned();
        let refresh_form = TokenForm {
            grant_type: "refresh_token".into(),
            client_id: Some(client_id.into()),
            client_secret: None,
            code: None,
            redirect_uri: None,
            code_verifier: None,
            refresh_token: Some(issued_refresh_token.clone()),
        };

        let refreshed = refresh_tokens(&mut data, client_id, &refresh_form).unwrap();
        assert_eq!(refreshed["refresh_token"], issued_refresh_token);
        assert!(
            data.refresh_tokens
                .contains_key(&token_hash(&issued_refresh_token))
        );
    }

    #[tokio::test]
    async fn public_client_registration_omits_secret_fields_and_default_uses_basic() {
        use axum::{Json, body::to_bytes, extract::State};

        let manager = super::OAuthManager::in_memory();
        let public_response = super::register(
            State(manager.clone()),
            Json(super::RegistrationRequest {
                redirect_uris: vec![
                    "https://oauth-redirect.googleusercontent.com/r/gemini".into(),
                ],
                client_name: Some("Public Gemini".into()),
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: Some("none".into()),
            }),
        )
        .await;
        assert_eq!(public_response.status(), axum::http::StatusCode::CREATED);
        let public_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(public_response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(public_json["token_endpoint_auth_method"], "none");
        assert!(public_json.get("client_secret").is_none());
        assert!(public_json.get("client_secret_expires_at").is_none());

        let default_response = super::register(
            State(manager),
            Json(super::RegistrationRequest {
                redirect_uris: vec![
                    "https://oauth-redirect.googleusercontent.com/r/gemini".into(),
                ],
                client_name: None,
                grant_types: None,
                response_types: None,
                token_endpoint_auth_method: None,
            }),
        )
        .await;
        assert_eq!(default_response.status(), axum::http::StatusCode::CREATED);
        let default_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(default_response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            default_json["token_endpoint_auth_method"],
            "client_secret_basic"
        );
        assert!(default_json["client_secret"].as_str().is_some());
        assert_eq!(default_json["client_secret_expires_at"], 0);
    }

    #[test]
    fn extracts_rfc6749_basic_credentials_and_rejects_dual_auth() {
        use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
        use base64::{Engine, engine::general_purpose::STANDARD};

        let mut headers = HeaderMap::new();
        let encoded = STANDARD.encode("client%3Aid:secret%2Bvalue");
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        let (client_id, credentials) =
            super::extract_client_credentials(&headers, None, None).unwrap();
        assert_eq!(client_id, "client:id");
        assert!(matches!(
            credentials,
            super::ClientCredentials::Basic(secret) if secret == "secret+value"
        ));
        assert!(
            super::extract_client_credentials(&headers, Some("client:id"), Some("dup")).is_err()
        );
        assert!(
            super::extract_client_credentials(&headers, Some("other"), None).is_err()
        );
    }

    fn sample_registered_client(name: &str) -> super::RegisteredClient {
        super::RegisteredClient {
            name: name.to_owned(),
            secret_hash: None,
            token_endpoint_auth_method: "none".into(),
            redirect_uris: vec!["https://oauth-redirect.googleusercontent.com/r/gemini".into()],
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        }
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "share-file-mcp-oauth-unit-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn list_clients_prunes_expired_grants_counts_sessions_and_sorts_deterministically() {
        let manager = super::OAuthManager::in_memory();
        let current = super::now();
        {
            let mut data = manager.data.lock().unwrap();
            data.clients
                .insert("c-zero-b".into(), sample_registered_client("Beta"));
            data.clients
                .insert("c-zero-a2".into(), sample_registered_client("Alpha"));
            data.clients
                .insert("c-zero-a1".into(), sample_registered_client("Alpha"));
            data.clients
                .insert("c-one".into(), sample_registered_client("Zeta"));
            data.clients
                .insert("c-two".into(), sample_registered_client("Gamma"));

            data.refresh_tokens.insert(
                "r-two-1".into(),
                super::RefreshGrant {
                    client_id: "c-two".into(),
                    scope: "mcp".into(),
                    expires_at: current + 100,
                },
            );
            data.refresh_tokens.insert(
                "r-two-2".into(),
                super::RefreshGrant {
                    client_id: "c-two".into(),
                    scope: "mcp".into(),
                    expires_at: current + 500,
                },
            );
            data.refresh_tokens.insert(
                "r-one-active".into(),
                super::RefreshGrant {
                    client_id: "c-one".into(),
                    scope: "mcp".into(),
                    expires_at: current + 250,
                },
            );
            data.refresh_tokens.insert(
                "r-one-expired".into(),
                super::RefreshGrant {
                    client_id: "c-one".into(),
                    scope: "mcp".into(),
                    expires_at: current,
                },
            );
            data.refresh_tokens.insert(
                "r-zero-expired".into(),
                super::RefreshGrant {
                    client_id: "c-zero-b".into(),
                    scope: "mcp".into(),
                    expires_at: current.saturating_sub(1),
                },
            );
            data.access_tokens.insert(
                "expired-access".into(),
                super::AccessGrant {
                    client_id: "c-one".into(),
                    refresh_hash: "r-one-expired".into(),
                    expires_at: current,
                },
            );
            data.access_tokens.insert(
                "active-access".into(),
                super::AccessGrant {
                    client_id: "c-one".into(),
                    refresh_hash: "r-one-active".into(),
                    expires_at: current + 60,
                },
            );
        }

        let summaries = manager.list_clients();
        let ids: Vec<&str> = summaries.iter().map(|item| item.client_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["c-two", "c-one", "c-zero-a1", "c-zero-a2", "c-zero-b"]
        );
        assert_eq!(summaries[0].active_sessions, 2);
        assert_eq!(summaries[0].last_expires_at, Some(current + 500));
        assert_eq!(summaries[1].active_sessions, 1);
        assert_eq!(summaries[1].last_expires_at, Some(current + 250));
        assert_eq!(summaries[2].active_sessions, 0);
        assert_eq!(summaries[2].last_expires_at, None);

        let serialized = serde_json::to_value(&summaries[0]).unwrap();
        assert_eq!(serialized["clientId"], "c-two");
        assert_eq!(serialized["clientName"], "Gamma");
        assert_eq!(serialized["activeSessions"], 2);
        assert_eq!(serialized["lastExpiresAt"], current + 500);
        assert!(serialized["redirectUris"].is_array());

        let data = manager.data.lock().unwrap();
        assert_eq!(data.refresh_tokens.len(), 3);
        assert_eq!(data.access_tokens.len(), 1);
        assert!(data.access_tokens.contains_key("active-access"));
    }

    #[test]
    fn revoke_client_removes_persistent_and_transient_state_and_persists_to_disk() {
        let dir = unique_temp_dir("revoke-one");
        let manager = super::OAuthManager::load(&dir).unwrap();
        let current = super::now();
        {
            let mut data = manager.data.lock().unwrap();
            for client_id in ["target-client", "keep-client"] {
                data.clients
                    .insert(client_id.into(), sample_registered_client(client_id));
                data.refresh_tokens.insert(
                    format!("refresh-{client_id}"),
                    super::RefreshGrant {
                        client_id: client_id.into(),
                        scope: "mcp".into(),
                        expires_at: current + 3600,
                    },
                );
                data.access_tokens.insert(
                    format!("access-{client_id}"),
                    super::AccessGrant {
                        client_id: client_id.into(),
                        refresh_hash: format!("refresh-{client_id}"),
                        expires_at: current + 3600,
                    },
                );
                data.authorization_codes.insert(
                    format!("code-{client_id}"),
                    AuthorizationCode {
                        request: AuthorizationRequest {
                            client_id: client_id.into(),
                            redirect_uri:
                                "https://oauth-redirect.googleusercontent.com/r/gemini".into(),
                            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                            state: "state".into(),
                            scope: "mcp".into(),
                        },
                        expires_at: current + 300,
                    },
                );
                data.pending_consents.insert(
                    format!("consent-{client_id}"),
                    AuthorizationRequest {
                        client_id: client_id.into(),
                        redirect_uri: "https://oauth-redirect.googleusercontent.com/r/gemini"
                            .into(),
                        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                        state: "state".into(),
                        scope: "mcp".into(),
                    },
                );
            }
            manager.persist(&data).unwrap();
        }

        assert!(manager.revoke_client("target-client").unwrap());
        assert!(!manager.revoke_client("target-client").unwrap());
        assert!(!manager.validate_access_token("access-target-client"));
        assert!(manager.validate_access_token("access-keep-client"));

        {
            let data = manager.data.lock().unwrap();
            assert!(!data.clients.contains_key("target-client"));
            assert!(data.clients.contains_key("keep-client"));
            assert!(!data.refresh_tokens.contains_key("refresh-target-client"));
            assert!(data.refresh_tokens.contains_key("refresh-keep-client"));
            assert!(!data.authorization_codes.contains_key("code-target-client"));
            assert!(data.authorization_codes.contains_key("code-keep-client"));
            assert!(!data.pending_consents.contains_key("consent-target-client"));
            assert!(data.pending_consents.contains_key("consent-keep-client"));
        }

        let reloaded = super::OAuthManager::load(&dir).unwrap();
        let remaining = reloaded.list_clients();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].client_id, "keep-client");
        assert_eq!(remaining[0].active_sessions, 1);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revoke_all_clients_clears_all_state_and_persists() {
        let dir = unique_temp_dir("revoke-all");
        let manager = super::OAuthManager::load(&dir).unwrap();
        let current = super::now();
        {
            let mut data = manager.data.lock().unwrap();
            for client_id in ["client-1", "client-2"] {
                data.clients
                    .insert(client_id.into(), sample_registered_client(client_id));
                data.refresh_tokens.insert(
                    format!("refresh-{client_id}"),
                    super::RefreshGrant {
                        client_id: client_id.into(),
                        scope: "mcp".into(),
                        expires_at: current + 3600,
                    },
                );
                data.access_tokens.insert(
                    format!("access-{client_id}"),
                    super::AccessGrant {
                        client_id: client_id.into(),
                        refresh_hash: format!("refresh-{client_id}"),
                        expires_at: current + 3600,
                    },
                );
                data.authorization_codes.insert(
                    format!("code-{client_id}"),
                    AuthorizationCode {
                        request: AuthorizationRequest {
                            client_id: client_id.into(),
                            redirect_uri:
                                "https://oauth-redirect.googleusercontent.com/r/gemini".into(),
                            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                            state: "state".into(),
                            scope: "mcp".into(),
                        },
                        expires_at: current + 300,
                    },
                );
                data.pending_consents.insert(
                    format!("consent-{client_id}"),
                    AuthorizationRequest {
                        client_id: client_id.into(),
                        redirect_uri: "https://oauth-redirect.googleusercontent.com/r/gemini"
                            .into(),
                        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                        state: "state".into(),
                        scope: "mcp".into(),
                    },
                );
            }
            manager.persist(&data).unwrap();
        }

        assert_eq!(manager.revoke_all_clients().unwrap(), 2);
        assert!(manager.list_clients().is_empty());
        assert!(!manager.validate_access_token("access-client-1"));
        assert!(!manager.validate_access_token("access-client-2"));
        {
            let data = manager.data.lock().unwrap();
            assert!(data.authorization_codes.is_empty());
            assert!(data.pending_consents.is_empty());
        }

        let reloaded = super::OAuthManager::load(&dir).unwrap();
        assert!(reloaded.list_clients().is_empty());
        assert_eq!(reloaded.revoke_all_clients().unwrap(), 0);

        std::fs::remove_dir_all(dir).unwrap();
    }
}
