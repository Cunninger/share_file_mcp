use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

use cap_std::{
    ambient_authority,
    fs::{Dir, File, OpenOptions},
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use trash::macos::TrashContextExtMacos;

/// Strips Windows extended-length verbatim prefixes (`\\?\C:\...` -> `C:\...` and
/// `\\?\UNC\server\share...` -> `\\server\share...`) from a string slice.
/// Exposed across platforms so path normalization rules are unit-tested everywhere.
pub fn strip_windows_verbatim_prefix_str(raw: &str) -> Option<String> {
    if raw.len() > r"\\?\UNC\".len() && raw[..r"\\?\UNC\".len()].eq_ignore_ascii_case(r"\\?\UNC\") {
        let rest = &raw[r"\\?\UNC\".len()..];
        if !rest.is_empty() {
            return Some(format!(r"\\{rest}"));
        }
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            return Some(rest.to_string());
        }
    }
    None
}

/// Normalizes a canonicalized `PathBuf` by stripping the Windows `\\?\` verbatim prefix
/// so stored and displayed folder paths match standard Windows paths (`C:\Users\...`).
pub fn normalize_verbatim_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        normalize_windows_lookup_path(&path)
    }
    #[cfg(not(windows))]
    {
        path
    }
}

#[cfg(windows)]
fn normalize_windows_lookup_path(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let stripped = strip_windows_verbatim_prefix_str(raw).unwrap_or_else(|| raw.to_string());
    let mut normalized = stripped.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_lowercase()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        let upper = (bytes[0] as char).to_ascii_uppercase();
        normalized.replace_range(0..1, &upper.to_string());
    }
    PathBuf::from(normalized)
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct SettingsFile {
    authorized_directories: Vec<PathBuf>,
    #[serde(default)]
    read_only: bool,
}

#[derive(Clone)]
pub struct AuthorizedDirectories {
    settings_path: PathBuf,
    settings: Arc<Mutex<SettingsFile>>,
}

impl AuthorizedDirectories {
    pub fn load(settings_path: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(settings_path.parent().unwrap())?;
        let mut settings = match fs::read(&settings_path) {
            Ok(contents) => {
                serde_json::from_slice::<SettingsFile>(&contents).map_err(io::Error::other)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => SettingsFile::default(),
            Err(error) => return Err(error),
        };
        settings.authorized_directories = settings
            .authorized_directories
            .into_iter()
            .map(normalize_verbatim_path)
            .collect();

        Ok(Self {
            settings_path,
            settings: Arc::new(Mutex::new(settings)),
        })
    }

    pub fn list(&self) -> Vec<String> {
        self.settings
            .lock()
            .unwrap()
            .authorized_directories
            .iter()
            .map(|path| path.display().to_string())
            .collect()
    }

    pub fn is_read_only(&self) -> bool {
        self.settings.lock().unwrap().read_only
    }

    pub fn set_read_only(&self, read_only: bool) -> io::Result<bool> {
        let mut settings = self.settings.lock().unwrap();
        let mut updated = settings.clone();
        updated.read_only = read_only;
        self.save(&updated)?;
        *settings = updated;
        Ok(read_only)
    }

    pub fn add(&self, path: &Path) -> io::Result<Vec<String>> {
        let path = normalize_verbatim_path(path.canonicalize()?);
        if !path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "selected path is not a directory",
            ));
        }

        let mut settings = self.settings.lock().unwrap();
        if settings.authorized_directories.contains(&path) {
            return Ok(settings
                .authorized_directories
                .iter()
                .map(|folder| folder.display().to_string())
                .collect());
        }

        let mut updated = settings.clone();
        updated.authorized_directories.push(path);
        self.save(&updated)?;
        *settings = updated;
        Ok(settings
            .authorized_directories
            .iter()
            .map(|folder| folder.display().to_string())
            .collect())
    }

    pub fn remove(&self, path: &str) -> io::Result<Vec<String>> {
        let mut settings = self.settings.lock().unwrap();
        let mut updated = settings.clone();
        #[cfg(windows)]
        let target_path = normalize_windows_lookup_path(Path::new(path));
        #[cfg(not(windows))]
        let target_path = PathBuf::from(path);
        updated.authorized_directories.retain(|folder| {
            #[cfg(windows)]
            {
                normalize_windows_lookup_path(folder) != target_path
            }
            #[cfg(not(windows))]
            {
                folder != &target_path
            }
        });
        self.save(&updated)?;
        *settings = updated;
        Ok(settings
            .authorized_directories
            .iter()
            .map(|folder| folder.display().to_string())
            .collect())
    }

    pub fn open_file(&self, path: &Path) -> io::Result<File> {
        let (_, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        root.open(relative_path)
    }

    pub fn open_directory(&self, path: &Path) -> io::Result<Dir> {
        let (_, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Ok(root);
        }
        root.open_dir(relative_path)
    }

    pub fn create_file(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        let (_, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        root.open_with(relative_path, &options)?.write_all(contents)
    }

    pub fn write_file(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        let (_, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let mut options = OpenOptions::new();
        options.write(true).truncate(true);
        root.open_with(relative_path, &options)?.write_all(contents)
    }

    pub fn create_directory(&self, path: &Path) -> io::Result<()> {
        let (_, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Ok(());
        }
        root.create_dir_all(relative_path)
    }

    pub fn copy_file(&self, source: &Path, destination: &Path) -> io::Result<()> {
        let mut source_file = self.open_file(source)?;
        if !source_file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source must name a regular file",
            ));
        }

        let (_, dest_root, dest_relative) = self.open_root_for(destination)?;
        if dest_relative.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination must name a file",
            ));
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut dest_file = dest_root.open_with(&dest_relative, &options)?;
        if let Err(error) =
            io::copy(&mut source_file, &mut dest_file).and_then(|_| dest_file.flush())
        {
            drop(dest_file);
            let _ = dest_root.remove_file(&dest_relative);
            return Err(error);
        }
        Ok(())
    }

    pub fn move_path(&self, source: &Path, destination: &Path) -> io::Result<()> {
        let (src_root_path, src_root, src_relative) = self.open_root_for(source)?;
        if src_relative.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot move an authorized root directory",
            ));
        }
        let (dest_root_path, dest_root, dest_relative) = self.open_root_for(destination)?;
        if dest_relative.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination cannot be an authorized root directory",
            ));
        }

        let (src_parent_path, src_name) = split_parent_and_name(&src_relative)?;
        let (dest_parent_path, dest_name) = split_parent_and_name(&dest_relative)?;
        let src_parent = src_root.open_dir(src_parent_path)?;
        let dest_parent = dest_root.open_dir(dest_parent_path)?;

        let src_metadata = src_parent.symlink_metadata(src_name)?;
        match dest_parent.symlink_metadata(dest_name) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "destination already exists",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        if src_root_path == dest_root_path {
            return src_parent.rename(src_name, &dest_parent, dest_name);
        }

        if src_metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-root directory move is not supported",
            ));
        }
        if !src_metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-root move is only supported for regular files",
            ));
        }

        let mut src_file = src_parent.open(src_name)?;
        if !src_file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-root move is only supported for regular files",
            ));
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut dest_file = dest_parent.open_with(dest_name, &options)?;
        if let Err(error) = io::copy(&mut src_file, &mut dest_file).and_then(|_| dest_file.flush())
        {
            drop(dest_file);
            let _ = dest_parent.remove_file(dest_name);
            return Err(error);
        }
        drop(src_file);
        drop(dest_file);
        src_parent.remove_file(src_name)
    }

    pub fn remove_file(&self, path: &Path) -> io::Result<()> {
        let (root_path, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let (parent_path, file_name) = split_parent_and_name(&relative_path)?;
        let parent = root.open_dir(parent_path)?;
        let file_type = parent.symlink_metadata(file_name)?.file_type();
        if file_type.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let absolute_parent = root_path.join(root.canonicalize(parent_path)?);
        let target_file = absolute_parent.join(file_name);
        #[cfg(target_os = "macos")]
        {
            let mut trash_context = trash::TrashContext::new();
            trash_context.set_delete_method(trash::macos::DeleteMethod::NsFileManager);
            trash_context.delete(target_file).map_err(io::Error::other)
        }
        #[cfg(not(target_os = "macos"))]
        {
            trash::delete(target_file).map_err(io::Error::other)
        }
    }

    fn save(&self, settings: &SettingsFile) -> io::Result<()> {
        let contents = serde_json::to_vec(settings).map_err(io::Error::other)?;
        let temporary_path = self.settings_path.with_extension("json.tmp");
        fs::write(&temporary_path, contents)?;
        fs::rename(temporary_path, &self.settings_path)
    }

    fn open_root_for(&self, path: &Path) -> io::Result<(PathBuf, Dir, PathBuf)> {
        #[cfg(windows)]
        let normalized_input = normalize_windows_lookup_path(path);
        #[cfg(windows)]
        let path = normalized_input.as_path();

        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must be absolute",
            ));
        }

        let settings = self.settings.lock().unwrap();
        for directory in settings.authorized_directories.iter() {
            #[cfg(windows)]
            let normalized_dir = normalize_windows_lookup_path(directory);
            #[cfg(windows)]
            let dir_for_prefix = normalized_dir.as_path();
            #[cfg(not(windows))]
            let dir_for_prefix = directory.as_path();

            let Ok(relative_path) = path.strip_prefix(dir_for_prefix) else {
                continue;
            };
            if relative_path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path escapes its authorized folder",
                ));
            }

            return Ok((
                directory.clone(),
                Dir::open_ambient_dir(directory, ambient_authority())?,
                relative_path.to_path_buf(),
            ));
        }

        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path is outside the authorized folders",
        ))
    }
}

fn split_parent_and_name(relative_path: &Path) -> io::Result<(&Path, &OsStr)> {
    let parent_path = relative_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = relative_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path must name an entry"))?;
    Ok((parent_path, file_name))
}
