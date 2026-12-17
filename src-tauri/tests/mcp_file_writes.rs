use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use share_file_mcp_lib::{access_key::AccessKeyState, folders::AuthorizedDirectories, mcp};

#[tokio::test]
async fn file_tools_create_and_modify_only_authorized_files() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-write-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let authorized_folder = test_root.join("shared");
    let outside_folder = test_root.join("private");
    fs::create_dir_all(&authorized_folder).unwrap();
    fs::create_dir_all(&outside_folder).unwrap();
    fs::write(authorized_folder.join("existing.txt"), "original").unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&authorized_folder).unwrap();
    let authorized_folder = authorized_folder.canonicalize().unwrap();
    let outside_file = outside_folder.join("outside.txt");

    let server = mcp::start(
        AccessKeyState::new("test-access-key".to_string()),
        authorized_directories,
    )
    .unwrap();
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint().to_string())
            .auth_header("test-access-key"),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();

    let new_file = authorized_folder.join("new.txt");
    client
        .call_tool(
            CallToolRequestParams::new("create_file").with_arguments(
                serde_json::json!({
                    "path": new_file.display().to_string(),
                    "content": "created"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(fs::read_to_string(&new_file).unwrap(), "created");

    let duplicate_create = client
        .call_tool(
            CallToolRequestParams::new("create_file").with_arguments(
                serde_json::json!({
                    "path": new_file.display().to_string(),
                    "content": "replacement"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;
    assert!(duplicate_create.is_err());
    assert_eq!(fs::read_to_string(&new_file).unwrap(), "created");

    client
        .call_tool(
            CallToolRequestParams::new("write_file").with_arguments(
                serde_json::json!({
                    "path": authorized_folder.join("existing.txt").display().to_string(),
                    "content": "updated"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(authorized_folder.join("existing.txt")).unwrap(),
        "updated"
    );

    let outside_create = client
        .call_tool(
            CallToolRequestParams::new("create_file").with_arguments(
                serde_json::json!({
                    "path": outside_file.display().to_string(),
                    "content": "outside"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await;
    assert!(outside_create.is_err());
    assert!(!outside_file.exists());

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
