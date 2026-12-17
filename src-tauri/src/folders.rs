use std::{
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
use trash::macos::TrashContextExtMacos;

#[derive(Deserialize, Serialize)]
struct SettingsFile {
    authorized_directories: Vec<PathBuf>,
}

#[derive(Clone)]
pub struct AuthorizedDirectories {
    settings_path: PathBuf,
    directories: Arc<Mutex<Vec<PathBuf>>>,
}

impl AuthorizedDirectories {
    pub fn load(settings_path: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(settings_path.parent().unwrap())?;
        let directories = match fs::read(&settings_path) {
            Ok(contents) => serde_json::from_slice::<SettingsFile>(&contents)
                .map(|settings| settings.authorized_directories)
                .map_err(io::Error::other)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };

        Ok(Self {
            settings_path,
            directories: Arc::new(Mutex::new(directories)),
        })
    }

    pub fn list(&self) -> Vec<String> {
        self.directories
            .lock()
            .unwrap()
            .iter()
            .map(|path| path.display().to_string())
            .collect()
    }

    pub fn add(&self, path: &Path) -> io::Result<Vec<String>> {
        let path = path.canonicalize()?;
        if !path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "selected path is not a directory",
            ));
        }

        let mut directories = self.directories.lock().unwrap();
        if directories.contains(&path) {
            return Ok(directories
                .iter()
                .map(|folder| folder.display().to_string())
                .collect());
        }

        let mut updated = directories.clone();
        updated.push(path);
        self.save(&updated)?;
        *directories = updated;
        Ok(directories
            .iter()
            .map(|folder| folder.display().to_string())
            .collect())
    }

    pub fn remove(&self, path: &str) -> io::Result<Vec<String>> {
        let mut directories = self.directories.lock().unwrap();
        let mut updated = directories.clone();
        updated.retain(|folder| folder != Path::new(path));
        self.save(&updated)?;
        *directories = updated;
        Ok(directories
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

    pub fn remove_file(&self, path: &Path) -> io::Result<()> {
        let (root_path, root, relative_path) = self.open_root_for(path)?;
        if relative_path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let parent_path = relative_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file_name = relative_path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path must name a file"))?;
        let parent = root.open_dir(parent_path)?;
        let file_type = parent.symlink_metadata(file_name)?.file_type();
        if file_type.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must name a file",
            ));
        }
        let absolute_parent = root_path.join(root.canonicalize(parent_path)?);
        let mut trash_context = trash::TrashContext::new();
        trash_context.set_delete_method(trash::macos::DeleteMethod::NsFileManager);
        trash_context
            .delete(absolute_parent.join(file_name))
            .map_err(io::Error::other)
    }

    fn save(&self, directories: &[PathBuf]) -> io::Result<()> {
        let settings = SettingsFile {
            authorized_directories: directories.to_vec(),
        };
        let contents = serde_json::to_vec(&settings).map_err(io::Error::other)?;
        let temporary_path = self.settings_path.with_extension("json.tmp");
        fs::write(&temporary_path, contents)?;
        fs::rename(temporary_path, &self.settings_path)
    }

    fn open_root_for(&self, path: &Path) -> io::Result<(PathBuf, Dir, PathBuf)> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must be absolute",
            ));
        }

        let directories = self.directories.lock().unwrap();
        for directory in directories.iter() {
            let Ok(relative_path) = path.strip_prefix(directory) else {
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
