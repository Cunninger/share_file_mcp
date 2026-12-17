use rmcp::{
    ServiceExt,
    model::ClientConfig,
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use std::{
    io::{Read, Write},
    net::TcpStream,
};

use share_file_mcp_lib::{access_key::AccessKeyManager, folders::AuthorizedDirectories, mcp};

#[tokio::test]
async fn app_mcp_server_accepts_a_local_client() {
    keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    let access_key = AccessKeyManager::load().unwrap();
    let previous_key = access_key.current();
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

    let current_key = access_key.rotate().unwrap();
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
