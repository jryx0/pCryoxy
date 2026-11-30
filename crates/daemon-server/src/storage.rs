use std::fs::{self, File, OpenOptions, TryLockError};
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
        let (root, directories) = windows::open_root(&absolute)?;
        #[cfg(target_os = "linux")]
        let root = open_root(&absolute)?;
        let lock_path = root.join(".writer.lock");
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) if is_link(&meta) || !meta.is_file() => {
                return Err(ErrorCode::PermissionDenied);
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::PermissionDenied),
        }
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            options
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = options
            .open(lock_path)
            .map_err(|_| ErrorCode::PermissionDenied)?;
        let meta = file.metadata().map_err(|_| ErrorCode::PermissionDenied)?;
        if is_link(&meta) || !meta.is_file() || !private_file(&file, &meta) {
            return Err(ErrorCode::PermissionDenied);
        }
        match file.try_lock() {
            Ok(()) => Ok(Self {
                root,
                _file: file,
                #[cfg(windows)]
                _directories: directories,
            }),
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

#[cfg(windows)]
fn private_file(file: &File, _: &fs::Metadata) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // A successful call initializes the entire output structure.
    unsafe {
        GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) != 0
            && info.assume_init().nNumberOfLinks == 1
    }
}
