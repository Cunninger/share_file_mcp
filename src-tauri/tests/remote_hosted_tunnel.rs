use std::{
    env, fs,
    path::PathBuf,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use share_file_mcp_lib::{
    access_key::AccessKeyManager,
    folders::{AuthorizedDirectories, normalize_verbatim_path},
    mcp::{self, RemoteHostAllowlist},
    tunnel::{SelfHostedTunnelConfig, TunnelManager, TunnelStatus},
};

#[tokio::test]
#[ignore = "requires an outbound SSH connection to localhost.run"]
async fn hosted_tunnel_exposes_only_the_authenticated_mcp_endpoint() {
    verify_remote_file_operations(TunnelManager::start_hosted).await;
}

#[tokio::test]
#[ignore = "requires SHARE_FILE_MCP_TEST_SELF_HOSTED pointing to a configured server JSON file"]
async fn self_hosted_tunnel_exposes_only_the_authenticated_mcp_endpoint() {
    let config_path = PathBuf::from(env::var_os("SHARE_FILE_MCP_TEST_SELF_HOSTED").unwrap());
    let config: SelfHostedTunnelConfig =
        serde_json::from_slice(&fs::read(config_path).unwrap()).unwrap();
    verify_remote_file_operations(|tunnel| tunnel.start_self_hosted(config)).await;
}

async fn verify_remote_file_operations(
    start_tunnel: impl FnOnce(&TunnelManager) -> Result<TunnelStatus, String>,
) {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-hosted-tunnel-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_folder = test_root.join("shared");
    fs::create_dir_all(&shared_folder).unwrap();
    fs::write(
        shared_folder.join("tunnel-check.txt"),
        "remote tunnel works",
    )
    .unwrap();
    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&shared_folder).unwrap();
    let allowed_hosts = RemoteHostAllowlist::default();
    keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
    let access_key = AccessKeyManager::load().unwrap();
    let server = mcp::start_with_hosts(
        access_key.state(),
        authorized_directories,
        allowed_hosts.clone(),
    )
    .unwrap();
    let tunnel = TunnelManager::new(
        test_root.join("Application Support"),
        server.local_port(),
        allowed_hosts,
    );
    let outcome = tokio::time::timeout(Duration::from_secs(180), async {
        let status = start_tunnel(&tunnel)?;
        let endpoint = status.endpoint.unwrap();
        let curl_bin = if cfg!(windows) {
            "curl.exe"
        } else {
            "/usr/bin/curl"
        };
        let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let probe = Command::new(curl_bin)
            .args([
                "--connect-timeout",
                "5",
                "--max-time",
                "10",
                "-sS",
                "-o",
                null_sink,
                "-w",
                "%{http_code}",
                "-H",
                "Authorization: Bearer invalid",
                &endpoint,
            ])
            .output()
            .map_err(|error| error.to_string())?;
        if !probe.status.success() || probe.stdout != b"401" {
            return Err(format!(
                "MCP endpoint returned unexpected response {}: {}",
                String::from_utf8_lossy(&probe.stdout),
                String::from_utf8_lossy(&probe.stderr)
            ));
        }
        let invalid_transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(endpoint.clone())
                .auth_header("invalid-key"),
        );
        if ClientConfig::default()
            .serve(invalid_transport)
            .await
            .is_ok()
        {
            return Err("invalid access key was accepted".into());
        }
        let transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(endpoint.clone())
                .auth_header(access_key.current()),
        );
        let client = ClientConfig::default()
            .serve(transport)
            .await
            .map_err(|error| error.to_string())?;
        let tools = client
            .list_all_tools()
            .await
            .map_err(|error| error.to_string())?;
        if !tools.iter().any(|tool| tool.name == "search_files") {
            return Err("remote MCP server did not expose search_files".into());
        }
        let folder_path = normalize_verbatim_path(
            shared_folder
                .canonicalize()
                .map_err(|error| error.to_string())?,
        );
        let listing = client
            .call_tool(
                CallToolRequestParams::new("list_directory").with_arguments(
                    serde_json::json!({ "path": folder_path.display().to_string() })
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        if !listing.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("tunnel-check.txt")
        {
            return Err("remote list_directory did not return the authorized test file".into());
        }
        let read = client
            .call_tool(
                CallToolRequestParams::new("read_file").with_arguments(
                    serde_json::json!({
                        "path": folder_path.join("tunnel-check.txt").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        if read.content[0].as_text().unwrap().text != "remote tunnel works" {
            return Err("remote read_file returned unexpected contents".into());
        }
        let search = client
            .call_tool(
                CallToolRequestParams::new("search_files").with_arguments(
                    serde_json::json!({
                        "query": "tunnel-check",
                        "path": folder_path.display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        let results: Vec<String> = serde_json::from_str(&search.content[0].as_text().unwrap().text)
            .map_err(|error| error.to_string())?;
        let created_file = folder_path.join(format!("created-{}.txt", std::process::id()));
        let created_path = created_file.display().to_string();
        client
            .call_tool(
                CallToolRequestParams::new("create_file").with_arguments(
                    serde_json::json!({
                        "path": created_path.clone(),
                        "content": "created remotely"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        client
            .call_tool(
                CallToolRequestParams::new("write_file").with_arguments(
                    serde_json::json!({
                        "path": created_file.display().to_string(),
                        "content": "updated remotely"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        if fs::read_to_string(&created_file).map_err(|error| error.to_string())?
            != "updated remotely"
        {
            return Err("remote write_file did not update the authorized file".into());
        }
        client
            .call_tool(
                CallToolRequestParams::new("delete_file").with_arguments(
                    serde_json::json!({ "path": created_file.display().to_string() })
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
            .map_err(|error| error.to_string())?;
        if created_file.exists() {
            return Err("remote delete_file left the file in its original location".into());
        }
        #[cfg(target_os = "macos")]
        {
            let restore = Command::new("/usr/bin/swift")
                .args([
                    "-e",
                    "import Foundation; let fm = FileManager.default; let original = URL(fileURLWithPath: CommandLine.arguments[1]); let trash = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(\".Trash\"); let item = try fm.contentsOfDirectory(at: trash, includingPropertiesForKeys: nil).first { $0.lastPathComponent == original.lastPathComponent }; guard let item else { fatalError(\"file not found in Trash\") }; try fm.moveItem(at: item, to: original)",
                    created_path.as_str(),
                ])
                .output()
                .map_err(|error| error.to_string())?;
            if !restore.status.success() {
                return Err(format!(
                    "could not restore test file from Trash: {}",
                    String::from_utf8_lossy(&restore.stderr)
                ));
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = &created_path;
        let next_key = access_key.rotate().map_err(|error| error.to_string())?;
        let old_key_result = client
            .call_tool(
                CallToolRequestParams::new("search_files").with_arguments(
                    serde_json::json!({ "query": "tunnel-check" })
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await;
        if old_key_result.is_ok() {
            return Err("the old key remained valid after rotation".into());
        }
        let new_transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(endpoint)
                .auth_header(next_key),
        );
        let new_client = ClientConfig::default()
            .serve(new_transport)
            .await
            .map_err(|error| error.to_string())?;
        new_client.cancel().await.map_err(|error| error.to_string())?;
        Ok::<_, String>(results)
    })
    .await;
    tunnel.stop();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
    let results = outcome.expect("remote file operations timed out").unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].ends_with("tunnel-check.txt"));
}
