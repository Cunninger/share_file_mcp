use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    sync::{Mutex, Once},
    time::{SystemTime, UNIX_EPOCH},
};

use share_file_mcp_lib::{
    access_key::{AccessKeyManager, AccessKeyState},
    folders::{AuthorizedDirectories, normalize_verbatim_path},
    mcp::{self, RemoteHostAllowlist},
    oauth::OAuthManager,
};

static KEYRING_INIT: Once = Once::new();
static KEYRING_LOCK: Mutex<()> = Mutex::new(());

fn init_mock_keyring() {
    KEYRING_INIT.call_once(|| {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    });
}

#[tokio::test]
async fn app_mcp_server_accepts_a_local_client() {
    let (access_key, previous_key) = {
        let _guard = KEYRING_LOCK.lock().unwrap();
        init_mock_keyring();
        let manager = AccessKeyManager::load().unwrap();
        let current = manager.current();
        (manager, current)
    };
    let folders =
        AuthorizedDirectories::load(std::env::temp_dir().join("share-file-mcp-empty-folders.json"))
            .unwrap();
    let state = mcp::start(access_key.state(), folders).unwrap();
    assert!(state.endpoint().starts_with("http://127.0.0.1:"));
    let mut invalid_host_request = TcpStream::connect(("127.0.0.1", state.local_port())).unwrap();
    write!(
        invalid_host_request,
        "POST /mcp HTTP/1.1\r\nHost: attacker.example\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        access_key.current()
    )
    .unwrap();
    let mut invalid_host_response = String::new();
    invalid_host_request
        .read_to_string(&mut invalid_host_response)
        .unwrap();
    assert!(invalid_host_response.starts_with("HTTP/1.1 403"));
    let unauthenticated_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(state.endpoint().to_string()),
    );
    assert!(
        ClientConfig::default()
            .serve(unauthenticated_transport)
            .await
            .is_err()
    );

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(state.endpoint().to_string())
            .auth_header(previous_key.clone()),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();
    client.cancel().await.unwrap();

    let current_key = {
        let _guard = KEYRING_LOCK.lock().unwrap();
        access_key.rotate().unwrap()
    };
    assert_ne!(current_key, previous_key);
    let old_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(state.endpoint().to_string())
            .auth_header(previous_key),
    );
    assert!(ClientConfig::default().serve(old_transport).await.is_err());

    let current_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(state.endpoint().to_string())
            .auth_header(current_key),
    );
    let current_client = ClientConfig::default()
        .serve(current_transport)
        .await
        .unwrap();
    current_client.cancel().await.unwrap();
    state.shutdown();
}

fn raw_post(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        stream,
        "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[tokio::test]
async fn zero_auth_secret_key_query_url_supports_mcp_rotation_and_redacted_logs() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-secret-key-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_folder = test_root.join("shared");
    let data_dir = test_root.join("data");
    fs::create_dir_all(&shared_folder).unwrap();
    fs::write(shared_folder.join("note.txt"), "zero-auth query url works").unwrap();

    let folders = AuthorizedDirectories::load(data_dir.join("settings.json")).unwrap();
    folders.add(&shared_folder).unwrap();

    let (access_key, initial_key) = {
        let _guard = KEYRING_LOCK.lock().unwrap();
        init_mock_keyring();
        let manager = AccessKeyManager::load().unwrap();
        let key = manager.rotate().unwrap();
        (manager, key)
    };
    let oauth = OAuthManager::load(&data_dir).unwrap();
    let state = mcp::start_with_oauth(
        access_key.state(),
        folders.clone(),
        RemoteHostAllowlist::default(),
        oauth,
    )
    .unwrap();

    // Invalid and empty secret-key query params must be rejected with 401 Unauthorized.
    let wrong_key = "wrong-secret-key-attempt";
    let invalid_resp = raw_post(state.local_port(), &format!("/mcp?secret-key={wrong_key}"));
    assert!(
        invalid_resp.starts_with("HTTP/1.1 401"),
        "expected 401 for wrong secret-key, got: {invalid_resp}"
    );
    let empty_resp = raw_post(state.local_port(), "/mcp?secret-key=");
    assert!(
        empty_resp.starts_with("HTTP/1.1 401"),
        "expected 401 for empty secret-key, got: {empty_resp}"
    );

    // Valid ?secret-key=<key> URL connects Streamable HTTP MCP with zero Authorization header.
    let secret_url = format!("{}?secret-key={initial_key}", state.endpoint());
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(secret_url.clone()),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();
    let canonical_folder = normalize_verbatim_path(shared_folder.canonicalize().unwrap());
    let read_result = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": canonical_folder.join("note.txt").display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        read_result.content[0].as_text().unwrap().text,
        "zero-auth query url works"
    );
    client.cancel().await.unwrap();

    // Rotating the access key immediately invalidates the old ?secret-key= URL with 401.
    let rotated_key = {
        let _guard = KEYRING_LOCK.lock().unwrap();
        access_key.rotate().unwrap()
    };
    assert_ne!(rotated_key, initial_key);

    let rotated_out_resp = raw_post(
        state.local_port(),
        &format!("/mcp?secret-key={initial_key}"),
    );
    assert!(
        rotated_out_resp.starts_with("HTTP/1.1 401"),
        "expected 401 for rotated-out secret-key, got: {rotated_out_resp}"
    );
    let stale_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(secret_url),
    );
    assert!(
        ClientConfig::default()
            .serve(stale_transport)
            .await
            .is_err()
    );

    // New rotated key works, including via the `secret_key` query alias.
    let rotated_url = format!("{}?secret_key={rotated_key}", state.endpoint());
    let rotated_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(rotated_url),
    );
    let rotated_client = ClientConfig::default()
        .serve(rotated_transport)
        .await
        .unwrap();
    rotated_client.cancel().await.unwrap();

    // Percent-encoded secret-key values decode accurately on a separate server instance.
    let special_raw_key = "key+with/special=chars&more";
    let special_encoded = "key%2Bwith%2Fspecial%3Dchars%26more";
    let special_server = mcp::start_with_oauth(
        AccessKeyState::new(special_raw_key.into()),
        folders,
        RemoteHostAllowlist::default(),
        OAuthManager::in_memory(),
    )
    .unwrap();
    let encoded_url = format!(
        "{}?foo=1&secret-key={special_encoded}",
        special_server.endpoint()
    );
    let encoded_transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(encoded_url),
    );
    let encoded_client = ClientConfig::default()
        .serve(encoded_transport)
        .await
        .unwrap();
    encoded_client.cancel().await.unwrap();
    special_server.shutdown();

    // requests.log must record only path `/mcp` and NEVER leak query parameters or keys.
    let log_contents = fs::read_to_string(data_dir.join("requests.log")).unwrap();
    assert!(log_contents.contains("POST /mcp 200"));
    assert!(log_contents.contains("POST /mcp 401"));
    for forbidden in [
        "?",
        "secret-key",
        "secret_key",
        initial_key.as_str(),
        rotated_key.as_str(),
        wrong_key,
    ] {
        assert!(
            !log_contents.contains(forbidden),
            "requests.log leaked {forbidden:?}: {log_contents}"
        );
    }

    state.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
