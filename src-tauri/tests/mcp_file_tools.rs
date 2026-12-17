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
use share_file_mcp_lib::{
    access_key::AccessKeyState,
    folders::{AuthorizedDirectories, normalize_verbatim_path},
    mcp,
    oauth::OAuthManager,
};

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
    let authorized_folder = normalize_verbatim_path(authorized_folder.canonicalize().unwrap());
    let outside_file = normalize_verbatim_path(outside_file.canonicalize().unwrap());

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
    for expected in [
        "list_authorized_directories",
        "list_directory",
        "read_file",
        "search_files",
        "grep_files",
        "create_file",
        "write_file",
        "edit_file",
        "delete_file",
        "create_directory",
        "copy_file",
        "move_path",
    ] {
        assert!(
            tools.iter().any(|tool| tool.name == expected),
            "missing expected tool {expected}"
        );
    }

    let server_instructions = client
        .peer_info()
        .and_then(|info| info.instructions.clone())
        .unwrap_or_default();
    assert!(server_instructions.contains("list_authorized_directories"));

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
                    "path": authorized_folder.join("nested").join("Target-Note.md").display().to_string()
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
                .join("nested")
                .join("Target-Note.md")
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

#[tokio::test]
async fn rich_read_list_and_grep_tools_support_depth_metadata_ranges_caps_and_boundaries() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-rich-read-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root_a = test_root.join("root-a");
    let root_b = test_root.join("root-b");
    let private_dir = test_root.join("private");
    fs::create_dir_all(root_a.join("level1/level2/level3")).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    fs::create_dir_all(&private_dir).unwrap();

    fs::write(
        root_a.join("alpha.txt"),
        "hello needle one\nskip line\nNEEDLE two",
    )
    .unwrap();
    fs::write(root_a.join("level1/b.txt"), "level1 needle").unwrap();
    fs::write(root_a.join("level1/level2/c.txt"), "level2 needle").unwrap();
    fs::write(
        root_a.join("level1/level2/level3/d.txt"),
        "too deep for list max_depth=3 but visible to grep",
    )
    .unwrap();
    fs::write(
        root_a.join("binary.bin"),
        b"needle in binary\x00should be skipped",
    )
    .unwrap();
    fs::write(root_b.join("second-root.md"), "Needle in second root").unwrap();
    fs::write(private_dir.join("secret.txt"), "needle in private folder").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            private_dir.join("secret.txt"),
            root_a.join("symlink-secret.txt"),
        )
        .unwrap();
    }

    let numbered_lines = (1..=10)
        .map(|n| format!("line-{n}"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(root_a.join("lines.txt"), &numbered_lines).unwrap();

    // Multi-byte UTF-8 file larger than 256 KiB to test safe char-boundary truncation.
    let chunk = "中文🙂abc\n"; // 11 bytes per line, so 256 KiB falls mid-character at some point
    let huge_content = chunk.repeat(26_000);
    assert!(huge_content.len() > 256 * 1024);
    fs::write(root_a.join("huge.txt"), &huge_content).unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    authorized_directories.add(&root_a).unwrap();
    authorized_directories.add(&root_b).unwrap();
    let root_a = normalize_verbatim_path(root_a.canonicalize().unwrap());
    let root_b = normalize_verbatim_path(root_b.canonicalize().unwrap());
    let private_dir = normalize_verbatim_path(private_dir.canonicalize().unwrap());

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

    // 1. list_authorized_directories works with empty object {} and with omitted arguments.
    let roots_with_empty_obj = client
        .call_tool(
            CallToolRequestParams::new("list_authorized_directories")
                .with_arguments(serde_json::json!({}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    let listed_roots: Vec<String> =
        serde_json::from_str(&roots_with_empty_obj.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(
        listed_roots,
        vec![root_a.display().to_string(), root_b.display().to_string(),]
    );

    let roots_without_args = client
        .call_tool(CallToolRequestParams::new("list_authorized_directories"))
        .await
        .unwrap();
    let listed_roots_no_args: Vec<String> =
        serde_json::from_str(&roots_without_args.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(listed_roots_no_args, listed_roots);

    // 2. list_directory with metadata and max_depth clamping (1..=3).
    let depth_1_res = client
        .call_tool(
            CallToolRequestParams::new("list_directory").with_arguments(
                serde_json::json!({ "path": root_a.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    let depth_1_entries: Vec<serde_json::Value> =
        serde_json::from_str(&depth_1_res.content[0].as_text().unwrap().text).unwrap();
    let alpha_entry = depth_1_entries
        .iter()
        .find(|entry| entry["name"] == "alpha.txt")
        .expect("alpha.txt should be listed");
    assert_eq!(alpha_entry["kind"], "file");
    assert_eq!(
        alpha_entry["size"].as_u64(),
        Some("hello needle one\nskip line\nNEEDLE two".len() as u64)
    );
    assert!(alpha_entry["modified"].as_u64().is_some());

    let dir_entry = depth_1_entries
        .iter()
        .find(|entry| entry["name"] == "level1")
        .expect("level1 directory should be listed");
    assert_eq!(dir_entry["kind"], "directory");
    assert!(dir_entry.get("size").is_none());
    assert!(!depth_1_entries.iter().any(|entry| entry["name"] == "b.txt"));

    let depth_clamped_res = client
        .call_tool(
            CallToolRequestParams::new("list_directory").with_arguments(
                serde_json::json!({
                    "path": root_a.display().to_string(),
                    "max_depth": 99
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    let depth_3_entries: Vec<serde_json::Value> =
        serde_json::from_str(&depth_clamped_res.content[0].as_text().unwrap().text).unwrap();
    assert!(depth_3_entries.iter().any(|entry| entry["name"] == "b.txt"));
    assert!(depth_3_entries.iter().any(|entry| entry["name"] == "c.txt"));
    // d.txt is at depth 4 under root_a (level1/level2/level3/d.txt), so max_depth clamped to 3 stops at level3.
    assert!(
        depth_3_entries
            .iter()
            .any(|entry| entry["name"] == "level3")
    );
    assert!(!depth_3_entries.iter().any(|entry| entry["name"] == "d.txt"));

    // 3. read_file with start_line / end_line and 256 KiB cap.
    let range_res = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": root_a.join("lines.txt").display().to_string(),
                    "start_line": 3,
                    "end_line": 5
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        range_res.content[0].as_text().unwrap().text,
        "line-3\nline-4\nline-5"
    );

    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("read_file").with_arguments(
                    serde_json::json!({
                        "path": root_a.join("lines.txt").display().to_string(),
                        "start_line": 0,
                        "end_line": 2
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("read_file").with_arguments(
                    serde_json::json!({
                        "path": root_a.join("lines.txt").display().to_string(),
                        "start_line": 5,
                        "end_line": 3
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );

    let huge_res = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": root_a.join("huge.txt").display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    let huge_text = &huge_res.content[0].as_text().unwrap().text;
    assert!(
        huge_text.ends_with(
            "\n\n[Truncated at 256 KiB; specify start_line and end_line to read ranges]"
        )
    );
    assert!(!huge_text.contains('\u{FFFD}'));

    let huge_tail_range = client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({
                    "path": root_a.join("huge.txt").display().to_string(),
                    "start_line": 25_999,
                    "end_line": 26_000
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        huge_tail_range.content[0].as_text().unwrap().text,
        "中文🙂abc\n中文🙂abc"
    );

    // 4. grep_files searches across roots case-insensitively, skips binary & symlinks, respects path & max_results.
    let grep_all = client
        .call_tool(
            CallToolRequestParams::new("grep_files").with_arguments(
                serde_json::json!({ "query": "needle" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    let grep_matches: Vec<serde_json::Value> =
        serde_json::from_str(&grep_all.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(grep_matches.len(), 5);
    assert!(grep_matches.iter().any(|m| {
        m["path"] == root_a.join("alpha.txt").display().to_string()
            && m["line_number"] == 1
            && m["line"] == "hello needle one"
    }));
    assert!(grep_matches.iter().any(|m| {
        m["path"] == root_a.join("alpha.txt").display().to_string()
            && m["line_number"] == 3
            && m["line"] == "NEEDLE two"
    }));
    assert!(grep_matches.iter().any(|m| {
        m["path"] == root_b.join("second-root.md").display().to_string() && m["line_number"] == 1
    }));
    let private_prefix = private_dir.display().to_string();
    assert!(!grep_matches.iter().any(|m| {
        let path = m["path"].as_str().unwrap();
        path.contains("binary.bin")
            || path.contains("symlink-secret")
            || path.starts_with(&private_prefix)
    }));

    let grep_limited = client
        .call_tool(
            CallToolRequestParams::new("grep_files").with_arguments(
                serde_json::json!({
                    "query": "needle",
                    "path": root_b.display().to_string(),
                    "max_results": 1
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    let limited_matches: Vec<serde_json::Value> =
        serde_json::from_str(&grep_limited.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(limited_matches.len(), 1);
    assert_eq!(
        limited_matches[0]["path"],
        root_b.join("second-root.md").display().to_string()
    );

    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("grep_files").with_arguments(
                    serde_json::json!({ "query": "   " })
                        .as_object()
                        .unwrap()
                        .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("grep_files").with_arguments(
                    serde_json::json!({
                        "query": "needle",
                        "path": private_dir.display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}

#[tokio::test]
async fn request_audit_logs_read_newest_first_across_rotation_and_can_be_cleared() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-audit-logs-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&test_root).unwrap();

    // Pre-seed a rotated log file to verify chronological merging (requests.log.1 then requests.log)
    // and newest-first reversal.
    fs::write(
        test_root.join("requests.log.1"),
        "1700000001 GET /.well-known/oauth-authorization-server 200\n1700000002 POST /oauth/token 401\n",
    )
    .unwrap();

    let authorized_directories =
        AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    let oauth = OAuthManager::load(&test_root).unwrap();
    let server = mcp::start_with_oauth(
        AccessKeyState::new("audit-test-key".to_string()),
        authorized_directories,
        mcp::RemoteHostAllowlist::default(),
        oauth,
    )
    .unwrap();

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint().to_string())
            .auth_header("audit-test-key"),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();
    let _ = client.list_all_tools().await.unwrap();
    client.cancel().await.unwrap();

    let all_entries = server.recent_requests(50);
    assert!(
        all_entries.len() >= 3,
        "expected rotated entries plus live /mcp entries, got {all_entries:?}"
    );
    assert_eq!(all_entries[0].path, "/mcp");
    assert_eq!(all_entries[0].status, 200);
    let oldest = all_entries.last().unwrap();
    assert_eq!(oldest.timestamp, 1_700_000_001);
    assert_eq!(oldest.method, "GET");
    assert_eq!(oldest.path, "/.well-known/oauth-authorization-server");
    assert_eq!(oldest.status, 200);

    let limited = server.recent_requests(2);
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0], all_entries[0]);
    assert_eq!(limited[1], all_entries[1]);
    assert!(server.recent_requests(0).is_empty());

    // Verify camelCase JSON serialization contract.
    let serialized = serde_json::to_value(&limited[0]).unwrap();
    assert!(serialized.get("timestamp").is_some());
    assert!(serialized.get("method").is_some());
    assert!(serialized.get("path").is_some());
    assert!(serialized.get("status").is_some());

    server.clear_request_logs().unwrap();
    assert!(server.recent_requests(50).is_empty());
    assert!(!test_root.join("requests.log").exists());
    assert!(!test_root.join("requests.log.1").exists());
    // Idempotent when logs do not exist.
    server.clear_request_logs().unwrap();

    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
