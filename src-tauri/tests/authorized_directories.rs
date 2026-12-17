use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use share_file_mcp_lib::folders::{
    AuthorizedDirectories, normalize_verbatim_path, strip_windows_verbatim_prefix_str,
};

#[test]
fn authorized_directories_remain_available_after_reload() {
    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-folders-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let authorized_folder = test_root.join("shared");
    let settings_path = test_root.join("settings.json");
    fs::create_dir_all(&authorized_folder).unwrap();
    let canonical_folder = normalize_verbatim_path(authorized_folder.canonicalize().unwrap());
    fs::write(authorized_folder.join("sample.txt"), "persisted access").unwrap();

    let settings = AuthorizedDirectories::load(settings_path.clone()).unwrap();
    settings.add(&authorized_folder).unwrap();

    let reloaded_settings = AuthorizedDirectories::load(settings_path).unwrap();
    assert_eq!(
        reloaded_settings.list(),
        vec![canonical_folder.display().to_string()]
    );
    assert_eq!(
        fs::read_to_string(canonical_folder.join("sample.txt")).unwrap(),
        "persisted access"
    );

    fs::remove_dir_all(test_root).unwrap();
}

#[test]
fn strip_windows_verbatim_prefix_handles_drive_and_unc_paths() {
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\C:\Users\Alice\Documents\Specs").as_deref(),
        Some(r"C:\Users\Alice\Documents\Specs")
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\d:\Projects\share_file_mcp").as_deref(),
        Some(r"d:\Projects\share_file_mcp")
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\UNC\fileserver\team\notes").as_deref(),
        Some(r"\\fileserver\team\notes")
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"\\?\unc\nas\public").as_deref(),
        Some(r"\\nas\public")
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str(r"C:\Users\Alice\Documents"),
        None
    );
    assert_eq!(
        strip_windows_verbatim_prefix_str("/Users/kingston/Documents"),
        None
    );
    assert_eq!(strip_windows_verbatim_prefix_str(r"\\?\Volume{guid}\"), None);
}

#[cfg(unix)]
#[test]
fn file_access_rejects_parent_paths_and_symlinks_outside_authorized_folders() {
    use std::os::unix::fs::symlink;

    let test_root = std::env::temp_dir().join(format!(
        "share-file-mcp-paths-{}-{}",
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
    fs::write(authorized_folder.join("inside.txt"), "inside").unwrap();
    fs::write(outside_folder.join("secret.txt"), "outside").unwrap();
    symlink(&outside_folder, authorized_folder.join("shortcut")).unwrap();

    let settings = AuthorizedDirectories::load(test_root.join("settings.json")).unwrap();
    settings.add(&authorized_folder).unwrap();
    let authorized_folder = authorized_folder.canonicalize().unwrap();
    let mut inside = settings
        .open_file(&authorized_folder.join("inside.txt"))
        .unwrap();
    let mut contents = String::new();
    std::io::Read::read_to_string(&mut inside, &mut contents).unwrap();
    assert_eq!(contents, "inside");

    assert!(
        settings
            .open_file(&authorized_folder.join("../private/secret.txt"))
            .is_err()
    );
    assert!(
        settings
            .open_file(&authorized_folder.join("shortcut/secret.txt"))
            .is_err()
    );

    fs::remove_dir_all(test_root).unwrap();
}
