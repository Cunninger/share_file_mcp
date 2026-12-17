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
};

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
    let authorized_folder = normalize_verbatim_path(authorized_folder.canonicalize().unwrap());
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

#[tokio::test]
async fn edit_mkdir_copy_move_and_read_only_mode_guard_all_mutating_tools() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-rich-writes-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let root_a = test_root.join("root-a");
    let root_b = test_root.join("root-b");
    let outside_folder = test_root.join("outside");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    fs::create_dir_all(&outside_folder).unwrap();

    let canonical_a = normalize_verbatim_path(root_a.canonicalize().unwrap());
    let canonical_b = normalize_verbatim_path(root_b.canonicalize().unwrap());
    let outside_folder = normalize_verbatim_path(outside_folder.canonicalize().unwrap());

    // Legacy settings.json without `read_only` field must load cleanly with read_only = false.
    let settings_path = test_root.join("settings.json");
    fs::write(
        &settings_path,
        serde_json::json!({
            "authorized_directories": [canonical_a]
        })
        .to_string(),
    )
    .unwrap();

    let authorized_directories = AuthorizedDirectories::load(settings_path.clone()).unwrap();
    assert!(!authorized_directories.is_read_only());
    assert!(authorized_directories.set_read_only(true).unwrap());
    assert!(authorized_directories.is_read_only());
    // Adding and removing directories must preserve read_only in settings.json.
    authorized_directories.add(&canonical_b).unwrap();
    let reloaded = AuthorizedDirectories::load(settings_path.clone()).unwrap();
    assert!(reloaded.is_read_only());
    assert_eq!(reloaded.list().len(), 2);

    // Disable read-only first to test edit_file, create_directory, copy_file, and move_path.
    assert!(!authorized_directories.set_read_only(false).unwrap());

    let server = mcp::start(
        AccessKeyState::new("test-access-key".to_string()),
        authorized_directories.clone(),
    )
    .unwrap();
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint().to_string())
            .auth_header("test-access-key"),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();

    // 1. edit_file: single match, ambiguous match error, replace_all=true, empty/missing errors.
    let editable = canonical_a.join("notes.txt");
    fs::write(&editable, "title: Draft\nitem: foo\nitem: foo\n").unwrap();

    client
        .call_tool(
            CallToolRequestParams::new("edit_file").with_arguments(
                serde_json::json!({
                    "path": editable.display().to_string(),
                    "old_text": "title: Draft",
                    "new_text": "title: Final"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(&editable).unwrap(),
        "title: Final\nitem: foo\nitem: foo\n"
    );

    // Ambiguous multiple occurrences without replace_all=true must error and leave file untouched.
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("edit_file").with_arguments(
                    serde_json::json!({
                        "path": editable.display().to_string(),
                        "old_text": "item: foo",
                        "new_text": "item: bar"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(&editable).unwrap(),
        "title: Final\nitem: foo\nitem: foo\n"
    );

    // replace_all=true replaces every match.
    client
        .call_tool(
            CallToolRequestParams::new("edit_file").with_arguments(
                serde_json::json!({
                    "path": editable.display().to_string(),
                    "old_text": "item: foo",
                    "new_text": "item: bar",
                    "replace_all": true
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(&editable).unwrap(),
        "title: Final\nitem: bar\nitem: bar\n"
    );

    // Empty old_text and missing old_text must both fail.
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("edit_file").with_arguments(
                    serde_json::json!({
                        "path": editable.display().to_string(),
                        "old_text": "",
                        "new_text": "nope"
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
                CallToolRequestParams::new("edit_file").with_arguments(
                    serde_json::json!({
                        "path": editable.display().to_string(),
                        "old_text": "does-not-exist",
                        "new_text": "nope"
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );

    // 2. create_directory creates nested directories and blocks escapes.
    let nested_dir = canonical_a.join("docs").join("2026").join("q4");
    client
        .call_tool(
            CallToolRequestParams::new("create_directory").with_arguments(
                serde_json::json!({
                    "path": nested_dir.display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert!(nested_dir.is_dir());

    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("create_directory").with_arguments(
                    serde_json::json!({
                        "path": outside_folder.join("illegal").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );

    // 3. copy_file copies within/across roots and refuses to overwrite existing files or copy directories.
    let copied_in_b = canonical_b.join("notes-copy.txt");
    client
        .call_tool(
            CallToolRequestParams::new("copy_file").with_arguments(
                serde_json::json!({
                    "source": editable.display().to_string(),
                    "destination": copied_in_b.display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(&copied_in_b).unwrap(),
        fs::read_to_string(&editable).unwrap()
    );

    // Duplicate copy_file must not overwrite existing destination.
    fs::write(&editable, "changed source").unwrap();
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("copy_file").with_arguments(
                    serde_json::json!({
                        "source": editable.display().to_string(),
                        "destination": copied_in_b.display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert_eq!(
        fs::read_to_string(&copied_in_b).unwrap(),
        "title: Final\nitem: bar\nitem: bar\n"
    );

    // Copying a directory must fail and not leave a destination behind.
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("copy_file").with_arguments(
                    serde_json::json!({
                        "source": canonical_a.join("docs").display().to_string(),
                        "destination": canonical_b.join("docs-copy").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert!(!canonical_b.join("docs-copy").exists());

    // 4. move_path: same-root directory move, cross-root regular file move, cross-root dir move rejection, no overwrite.
    fs::write(nested_dir.join("child.txt"), "inside dir").unwrap();
    let moved_dir = canonical_a.join("archived-docs");
    client
        .call_tool(
            CallToolRequestParams::new("move_path").with_arguments(
                serde_json::json!({
                    "source": canonical_a.join("docs").display().to_string(),
                    "destination": moved_dir.display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert!(!canonical_a.join("docs").exists());
    assert_eq!(
        fs::read_to_string(moved_dir.join("2026").join("q4").join("child.txt")).unwrap(),
        "inside dir"
    );

    // Cross-root directory move is rejected.
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("move_path").with_arguments(
                    serde_json::json!({
                        "source": moved_dir.display().to_string(),
                        "destination": canonical_b.join("archived-docs").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );
    assert!(moved_dir.is_dir());

    // Cross-root regular file move succeeds and deletes source.
    let cross_moved_file = canonical_b.join("moved-notes.txt");
    client
        .call_tool(
            CallToolRequestParams::new("move_path").with_arguments(
                serde_json::json!({
                    "source": editable.display().to_string(),
                    "destination": cross_moved_file.display().to_string()
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    assert!(!editable.exists());
    assert_eq!(
        fs::read_to_string(&cross_moved_file).unwrap(),
        "changed source"
    );

    // Refuses overwriting existing destination on move_path and refuses moving authorized root itself.
    assert!(
        client
            .call_tool(
                CallToolRequestParams::new("move_path").with_arguments(
                    serde_json::json!({
                        "source": cross_moved_file.display().to_string(),
                        "destination": copied_in_b.display().to_string()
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
                CallToolRequestParams::new("move_path").with_arguments(
                    serde_json::json!({
                        "source": canonical_a.display().to_string(),
                        "destination": canonical_b.join("stolen-root").display().to_string()
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await
            .is_err()
    );

    // 5. Enable read-only mode: ALL 7 mutating tools must fail while read/list/search/grep keep working.
    assert!(authorized_directories.set_read_only(true).unwrap());

    for (tool_name, args) in [
        (
            "create_file",
            serde_json::json!({
                "path": canonical_a.join("ro-new.txt").display().to_string(),
                "content": "blocked"
            }),
        ),
        (
            "write_file",
            serde_json::json!({
                "path": copied_in_b.display().to_string(),
                "content": "blocked"
            }),
        ),
        (
            "edit_file",
            serde_json::json!({
                "path": copied_in_b.display().to_string(),
                "old_text": "Final",
                "new_text": "Blocked"
            }),
        ),
        (
            "delete_file",
            serde_json::json!({
                "path": copied_in_b.display().to_string()
            }),
        ),
        (
            "create_directory",
            serde_json::json!({
                "path": canonical_a.join("ro-dir").display().to_string()
            }),
        ),
        (
            "copy_file",
            serde_json::json!({
                "source": copied_in_b.display().to_string(),
                "destination": canonical_a.join("ro-copy.txt").display().to_string()
            }),
        ),
        (
            "move_path",
            serde_json::json!({
                "source": copied_in_b.display().to_string(),
                "destination": canonical_a.join("ro-move.txt").display().to_string()
            }),
        ),
    ] {
        let error = client
            .call_tool(
                CallToolRequestParams::new(tool_name)
                    .with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .expect_err(&format!("{tool_name} must be rejected in read-only mode"));
        assert!(
            error.to_string().contains("Read-only mode is enabled"),
            "unexpected error for {tool_name}: {error}"
        );
    }

    assert!(!canonical_a.join("ro-new.txt").exists());
    assert!(!canonical_a.join("ro-dir").exists());
    assert!(copied_in_b.exists());
    assert_eq!(
        fs::read_to_string(&copied_in_b).unwrap(),
        "title: Final\nitem: bar\nitem: bar\n"
    );

    // Read-only tools still succeed when read-only mode is enabled.
    client
        .call_tool(CallToolRequestParams::new("list_authorized_directories"))
        .await
        .unwrap();
    client
        .call_tool(
            CallToolRequestParams::new("list_directory").with_arguments(
                serde_json::json!({ "path": canonical_b.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    client
        .call_tool(
            CallToolRequestParams::new("read_file").with_arguments(
                serde_json::json!({ "path": copied_in_b.display().to_string() })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    client
        .call_tool(
            CallToolRequestParams::new("search_files").with_arguments(
                serde_json::json!({ "query": "notes" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();
    client
        .call_tool(
            CallToolRequestParams::new("grep_files").with_arguments(
                serde_json::json!({ "query": "Final" })
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        )
        .await
        .unwrap();

    // Removing a directory also preserves read_only = true in settings.json.
    authorized_directories
        .remove(&canonical_b.display().to_string())
        .unwrap();
    let reloaded_after_remove = AuthorizedDirectories::load(settings_path).unwrap();
    assert!(reloaded_after_remove.is_read_only());
    assert_eq!(
        reloaded_after_remove.list(),
        vec![canonical_a.display().to_string()]
    );

    client.cancel().await.unwrap();
    server.shutdown();
    fs::remove_dir_all(test_root).unwrap();
}
