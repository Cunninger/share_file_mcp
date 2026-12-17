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
async fn file_tools_list_read_and_search_only_authorized_filenames() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let authorized_folder = test_root.join("shared");
    let outside_folder = test_root.join("private");
    fs::create_dir_all(authorized_folder.join("nested")).unwrap();
    fs::create_dir_all(&outside_folder).unwrap();
    fs::write(
        authorized_folder.join("Report-Draft.txt"),
        "The word target appears only in this file's contents.",
    )
    .unwrap();
    fs::write(
        authorized_folder.join("nested/Target-Note.md"),
        "authorized note",
    )
    .unwrap();
    let outside_file = outside_folder.join("target-secret.txt");
    fs::write(&outside_file, "private").unwrap();

    let settings_path = test_root.join("settings.json");
    let authorized_directories = AuthorizedDirectories::load(settings_path).unwrap();
    authorized_directories.add(&authorized_folder).unwrap();
    let authorized_folder = authorized_folder.canonicalize().unwrap();
    let outside_file = outside_file.canonicalize().unwrap();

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

    let tools = client.list_all_tools().await.unwrap();
    assert!(tools.iter().any(|tool| tool.name == "list_directory"));
    assert!(tools.iter().any(|tool| tool.name == "read_file"));
    assert!(tools.iter().any(|tool| tool.name == "search_files"));
    assert!(tools.iter().any(|tool| tool.name == "create_file"));
    assert!(tools.iter().any(|tool| tool.name == "write_file"));

    let listing = client
        .call_tool(
            CallToolRequestParams::new("list_directory").with_arguments(
                serde_json::json!({ "path": authorized_folder.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    let listed_entries: serde_json::Value =
        serde_json::from_str(&listing.content[0].as_text().unwrap().text).unwrap();
    assert!(listed_entries.to_string().contains("Report-Draft.txt"));
    assert!(listed_entries.to_string().contains("nested"));

    let read = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": authorized_folder.join("nested/Target-Note.md").display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(read.content[0].as_text().unwrap().text, "authorized note");

    let search = client
        .call_tool(
            CallToolRequestParams::new("search_files").with_arguments(
                serde_json::json!({ "query": "target" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    let search_results: Vec<String> =
        serde_json::from_str(&search.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(
        search_results,
        vec![
            authorized_folder
                .join("nested/Target-Note.md")
                .display()
                .to_string()
        ]
    );
    assert!(!search_results.contains(&outside_file.display().to_string()));

    let outside_read = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({ "path": outside_file.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await;
    assert!(outside_read.is_err());

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
