use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "macos")]
use std::process::Command;

use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use share_file_mcp_lib::{
    access_key::AccessKeyState,
    folders::{AuthorizedDirectories, normalize_verbatim_path},
    mcp,
};

#[cfg(target_os = "macos")]
#[tokio::test]
async fn delete_file_moves_authorized_file_to_trash_and_it_can_be_restored() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-delete-tools-{}-{}",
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
    let authorized_folder = normalize_verbatim_path(authorized_folder.canonicalize().unwrap());
    let file_name = format!("restore-{}.txt", std::process::id());
    let file_path = authorized_folder.join(&file_name);
    fs::write(&file_path, "recoverable").unwrap();
    let outside_file = outside_folder.join("outside.txt");
    fs::write(&outside_file, "private").unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&authorized_folder).unwrap();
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

    let deletion = client
        .call_tool(
            CallToolRequestParams::new("delete_file").with_arguments(
                serde_json::json!({ "path": file_path.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    assert!(!file_path.exists());
    assert!(
        deletion.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("Trash")
    );

    let escaped_deletion = client
        .call_tool(
            CallToolRequestParams::new("delete_file").with_arguments(
                serde_json::json!({ "path": outside_file.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await;
    assert!(escaped_deletion.is_err());
    assert!(outside_file.exists());

    let restore = Command::new("swift")
        .args([
            "-e",
            "import Foundation; let fm = FileManager.default; let original = URL(fileURLWithPath: CommandLine.arguments[1]); let trash = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(\".Trash\"); let item = try fm.contentsOfDirectory(at: trash, includingPropertiesForKeys: nil).first { $0.lastPathComponent == original.lastPathComponent }; guard let item else { fatalError(\"file not found in Trash\") }; try fm.moveItem(at: item, to: original)",
            file_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        restore.status.success(),
        "Could not restore the trashed file: {}",
        String::from_utf8_lossy(&restore.stderr)
    );
    assert_eq!(fs::read_to_string(&file_path).unwrap(), "recoverable");

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn delete_file_removes_authorized_file_and_rejects_outside_file() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-delete-tools-{}-{}",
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
    let authorized_folder = normalize_verbatim_path(authorized_folder.canonicalize().unwrap());
    let file_name = format!("recycle-{}.txt", std::process::id());
    let file_path = authorized_folder.join(&file_name);
    fs::write(&file_path, "recyclable").unwrap();
    let outside_file = normalize_verbatim_path(outside_folder.canonicalize().unwrap()).join("outside.txt");
    fs::write(&outside_file, "private").unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&authorized_folder).unwrap();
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

    let deletion = client
        .call_tool(
            CallToolRequestParams::new("delete_file").with_arguments(
                serde_json::json!({ "path": file_path.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    assert!(!file_path.exists());
    assert!(
        deletion.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("Trash")
    );

    let escaped_deletion = client
        .call_tool(
            CallToolRequestParams::new("delete_file").with_arguments(
                serde_json::json!({ "path": outside_file.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await;
    assert!(escaped_deletion.is_err());
    assert!(outside_file.exists());

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
