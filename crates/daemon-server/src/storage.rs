#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
use std::fs::{self, File, TryLockError};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::{Component, PathBuf};

use plugin_sdk::public_dto::ErrorCode;
use runtime_host::HostPaths;

#[cfg(windows)]
mod windows;

pub struct WriterGuard {
    root: PathBuf,
    _file: File,
    #[cfg(windows)]
    _directories: Vec<File>,
}

impl WriterGuard {
    pub fn acquire(paths: &HostPaths) -> Result<Self, ErrorCode> {
        let absolute = std::path::absolute(&paths.root).map_err(|_| ErrorCode::InvalidInput)?;
        if absolute.parent().is_none()
            || absolute
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(ErrorCode::InvalidInput);
        }
        #[cfg(windows)]
        let (root, sid, directories) = windows::open_root(&absolute)?;
        #[cfg(target_os = "linux")]
        let root = open_root(&absolute)?;
        let lock_path = root.join(".writer.lock");
        #[cfg(target_os = "linux")]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            match fs::symlink_metadata(&lock_path) {
                Ok(meta) if is_link(&meta) || !meta.is_file() => {
                    return Err(ErrorCode::PermissionDenied);
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(ErrorCode::PermissionDenied),
            }
            let mut options = OpenOptions::new();
            options
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let file = options
                .open(&lock_path)
                .map_err(|_| ErrorCode::PermissionDenied)?;
            let meta = file.metadata().map_err(|_| ErrorCode::PermissionDenied)?;
            if is_link(&meta) || !meta.is_file() || !private_file(&file, &meta) {
                return Err(ErrorCode::PermissionDenied);
            }
            file
        };
        #[cfg(windows)]
        let file = windows::open_and_verify_lock(&lock_path, &sid)?;
        match file.try_lock() {
            Ok(()) => {
                #[cfg(windows)]
                windows::verify_lock_identity(&lock_path, &file)?;
                #[cfg(target_os = "linux")]
                verify_linux_lock_identity(&lock_path, &file)?;
                Ok(Self {
                    root,
                    _file: file,
                    #[cfg(windows)]
                    _directories: directories,
                })
            }
            Err(TryLockError::WouldBlock) => Err(ErrorCode::PermissionDenied),
            Err(TryLockError::Error(_)) => Err(ErrorCode::InternalError),
        }
    }

    pub fn paths(&self) -> HostPaths {
        HostPaths::new(self.root.clone())
    }
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

#[cfg(target_os = "linux")]
fn open_root(path: &Path) -> Result<PathBuf, ErrorCode> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = current_uid();
    if uid == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    for ancestor in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| ErrorCode::PermissionDenied)?;
        if !meta.is_dir()
            || is_link(&meta)
            || (meta.uid() != 0 && meta.uid() != uid)
            || meta.mode() & 0o022 != 0
        {
            return Err(ErrorCode::PermissionDenied);
        }
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(ErrorCode::PermissionDenied),
    }
    let meta = fs::symlink_metadata(path).map_err(|_| ErrorCode::PermissionDenied)?;
    if !meta.is_dir() || is_link(&meta) || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(ErrorCode::PermissionDenied);
    }
    fs::canonicalize(path).map_err(|_| ErrorCode::PermissionDenied)
}

#[cfg(target_os = "linux")]
pub(crate) fn current_uid() -> u32 {
    // geteuid takes no parameters and returns the effective identity of this process.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
fn private_file(_: &File, meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == current_uid() && meta.mode() & 0o777 == 0o600 && meta.nlink() == 1
}

/// Re-verifies `(st_dev, st_ino, nlink)` on Linux after `try_lock()`.
///
/// Platform boundary (PC-18b Option A decision): Windows prevents held lock
/// rename/delete by omitting `FILE_SHARE_DELETE`; POSIX `unlink` is governed by
/// the parent `0700` directory, so active same-UID deletion of `.writer.lock`
/// while held is an accepted same-UID threat-model boundary rather than a
/// guarantee (this implementation itself never deletes or steals the lock file).
#[cfg(target_os = "linux")]
fn verify_linux_lock_identity(lock_path: &Path, locked: &File) -> Result<(), ErrorCode> {
    use std::os::unix::fs::MetadataExt;
    let locked_meta = locked.metadata().map_err(|_| ErrorCode::PermissionDenied)?;
    let path_meta = fs::symlink_metadata(lock_path).map_err(|_| ErrorCode::PermissionDenied)?;
    if is_link(&path_meta)
        || !path_meta.is_file()
        || path_meta.dev() != locked_meta.dev()
        || path_meta.ino() != locked_meta.ino()
        || path_meta.nlink() != 1
    {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(())
}
