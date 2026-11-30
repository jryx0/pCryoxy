use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Serialize, de::DeserializeOwned};

use crate::{Error, ErrorCode, Result, integrity, io_error};

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn check_path(path: &Path) -> Result<()> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Error(ErrorCode::InvalidInput));
    }
    for part in path.ancestors() {
        if part.as_os_str().is_empty() {
            continue;
        }
        let metadata = fs::symlink_metadata(part).map_err(io_error)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(Error(ErrorCode::PermissionDenied));
            }
        }
        if metadata.file_type().is_symlink() {
            return Err(Error(ErrorCode::PermissionDenied));
        }
    }
    Ok(())
}

pub(crate) fn directory(path: &Path) -> Result<()> {
    if path.exists() {
        check_path(path)?;
        if !path.is_dir() {
            return Err(Error(ErrorCode::InvalidInput));
        }
        return Ok(());
    }
    check_path(path.parent().ok_or(Error(ErrorCode::InvalidInput))?)?;
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(path).map_err(io_error)
}

pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(path)
            .and_then(|f| f.sync_all())
            .map_err(io_error)
    }
    #[cfg(windows)]
    {
        // Namespace changes use MOVEFILE_WRITE_THROUGH; regular files have
        // already been flushed. Opening a directory does not imply fsync support.
        check_path(path)
    }
}

fn replace(from: &Path, to: &Path) -> Result<()> {
    move_path(from, to, true)
}

pub(crate) fn publish_directory(from: &Path, to: &Path) -> Result<()> {
    if to.exists() {
        return Err(Error(ErrorCode::RequestIdConflict));
    }
    move_path(from, to, false)?;
    sync_dir(to.parent().ok_or(Error(ErrorCode::InvalidInput))?)
}

fn move_path(from: &Path, to: &Path, overwrite: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        // Both paths are confined to the exclusively owned, checked private root.
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_WRITE_THROUGH
                    | if overwrite {
                        MOVEFILE_REPLACE_EXISTING
                    } else {
                        0
                    },
            )
        } == 0
        {
            return Err(Error(ErrorCode::InternalError));
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        let _ = overwrite;
        fs::rename(from, to).map_err(io_error)
    }
}

pub(crate) struct Store {
    pub root: PathBuf,
    _lock: File,
    #[cfg(test)]
    pub faults: std::collections::BTreeSet<String>,
}

impl Store {
    /// The caller supplies an application-private directory (ACL on Windows).
    /// Keep the OS lock for the entire engine lifetime; never unlink lock files.
    pub fn open(root: &Path) -> Result<Self> {
        if !root.is_absolute() {
            return Err(Error(ErrorCode::InvalidInput));
        }
        directory(root)?;
        let lock_path = root.join("writer.lock");
        match fs::symlink_metadata(&lock_path) {
            Ok(metadata) => {
                check_path(&lock_path)?;
                if !metadata.is_file() {
                    return Err(Error(ErrorCode::PermissionDenied));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(error)),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(&lock_path).map_err(io_error)?;
        lock.try_lock()
            .map_err(|_| Error(ErrorCode::RevisionConflict))?;
        for name in ["control", "versions", "staging"] {
            directory(&root.join(name))?;
        }
        sync_dir(root)?;
        Ok(Self {
            root: root.to_owned(),
            _lock: lock,
            #[cfg(test)]
            faults: Default::default(),
        })
    }

    pub fn control(&self, name: &str) -> PathBuf {
        self.root.join("control").join(name)
    }

    pub fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.control(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error(e)),
            Ok(_) => {}
        }
        let mut bytes = Vec::new();
        integrity::open_regular(&path)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() > 1024 * 1024 {
            return Err(Error(ErrorCode::RepairRequired));
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error(ErrorCode::RepairRequired))
    }

    pub fn checkpoint(&mut self, name: &str) -> Result<()> {
        #[cfg(test)]
        if self.faults.remove(name) {
            return Err(Error(ErrorCode::InternalError));
        }
        let _ = name;
        Ok(())
    }

    pub fn write(&mut self, name: &str, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| Error(ErrorCode::InternalError))?;
        if bytes.len() > 1024 * 1024 {
            return Err(Error(ErrorCode::InvalidInput));
        }
        let tmp = self.control(&format!("{name}.pending"));
        self.checkpoint(&format!("{name}:write"))?;
        let mut file = integrity::create_new(&tmp)?;
        file.write_all(&bytes).map_err(io_error)?;
        self.checkpoint(&format!("{name}:sync"))?;
        file.sync_all().map_err(io_error)?;
        drop(file);
        self.checkpoint(&format!("{name}:replace"))?;
        replace(&tmp, &self.control(name))?;
        self.checkpoint(&format!("{name}:directory"))?;
        sync_dir(&self.control(""))
    }

    pub fn clear_pending(&self) -> Result<()> {
        for name in ["active.json.pending", "transaction.json.pending"] {
            self.remove(name)?;
        }
        Ok(())
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        let path = self.control(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_error(e)),
            Ok(_) => {}
        }
        check_path(&path)?;
        fs::remove_file(&path).map_err(io_error)?;
        sync_dir(&self.control(""))
    }
}
