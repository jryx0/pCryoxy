//! Owner-only local paths, 0700 directories and 0600 files. Symlinks refused.
//! Does not install services or use Secret Service/global shared directories.
//! Requires Linux 3.15+ and filesystem RENAME_NOREPLACE support; failure has no
//! overwriting fallback. Root and hostile same-UID processes are not boundaries.
use crate::{
    Backend, CredentialId, MAX_VAULT, StoreError, VaultVersion, decrypt, encrypt, io_error,
    keyed_id,
};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::{
    ffi::OsStrExt,
    fs::MetadataExt,
    io::{AsRawFd, FromRawFd},
};
use std::path::{Component, Path};
use zeroize::Zeroizing;

pub struct Linux {
    directory: File,
    _ancestors: Vec<File>,
    uid: u32,
}
fn cstr(bytes: &[u8]) -> Result<CString, StoreError> {
    CString::new(bytes).map_err(|_| StoreError::PermissionDenied)
}
fn open_at(parent: i32, name: &CString, flags: i32) -> Result<File, StoreError> {
    unsafe {
        let fd = libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        );
        if fd < 0 {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        Ok(File::from_raw_fd(fd))
    }
}
fn check_directory(file: &File, uid: u32, private: bool) -> Result<(), StoreError> {
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_dir()
        || if private {
            metadata.uid() != uid || metadata.mode() & 0o777 != 0o700
        } else {
            (metadata.uid() != 0 && metadata.uid() != uid) || metadata.mode() & 0o022 != 0
        }
    {
        return Err(StoreError::PermissionDenied);
    }
    Ok(())
}
impl Linux {
    pub fn initialize(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let backend = Self::directory(path.as_ref(), true)?;
        let mut key = Zeroizing::new([0u8; 64]);
        getrandom::fill(key.as_mut()).map_err(|_| StoreError::KeyUnavailable)?;
        backend.write_new("master.key", key.as_ref())?;
        backend.directory.sync_all().map_err(io_error)?;
        Ok(backend)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let backend = Self::directory(path.as_ref(), false)?;
        let _ = backend.key()?;
        Ok(backend)
    }
    fn directory(path: &Path, initialize: bool) -> Result<Self, StoreError> {
        let uid = unsafe { libc::geteuid() };
        // Root is not a dedicated low-privilege service identity.
        if uid == 0 {
            return Err(StoreError::UnsupportedIdentity);
        }
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(StoreError::PermissionDenied);
        }
        let names: Vec<_> = components
            .map(|c| match c {
                Component::Normal(n) => cstr(n.as_bytes()),
                _ => Err(StoreError::PermissionDenied),
            })
            .collect::<Result<_, _>>()?;
        if names.is_empty() {
            return Err(StoreError::PermissionDenied);
        }
        let root = cstr(b"/")?;
        let mut current = open_at(libc::AT_FDCWD, &root, libc::O_RDONLY | libc::O_DIRECTORY)?;
        check_directory(&current, uid, false)?;
        let mut ancestors = Vec::new();
        for (index, name) in names.iter().enumerate() {
            if initialize && index + 1 == names.len() {
                unsafe {
                    if libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) != 0 {
                        return Err(io_error(std::io::Error::last_os_error()));
                    }
                }
                current.sync_all().map_err(|_| StoreError::CommitUnknown)?;
            }
            let next = open_at(
                current.as_raw_fd(),
                name,
                libc::O_RDONLY | libc::O_DIRECTORY,
            )?;
            check_directory(&next, uid, index + 1 == names.len())?;
            ancestors.push(current);
            current = next;
        }
        Ok(Self {
            directory: current,
            _ancestors: ancestors,
            uid,
        })
    }
    fn check(&self) -> Result<(), StoreError> {
        if unsafe { libc::geteuid() } != self.uid {
            return Err(StoreError::PermissionDenied);
        }
        check_directory(&self.directory, self.uid, true)?;
        for directory in &self._ancestors {
            check_directory(directory, self.uid, false)?;
        }
        Ok(())
    }
    fn file(&self, name: &str, create: bool) -> Result<File, StoreError> {
        self.check()?;
        let flags = if create {
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
        } else {
            libc::O_RDONLY
        };
        let file = open_at(self.directory.as_raw_fd(), &cstr(name.as_bytes())?, flags)?;
        let metadata = file.metadata().map_err(io_error)?;
        if !metadata.is_file()
            || metadata.uid() != self.uid
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(StoreError::PermissionDenied);
        }
        Ok(file)
    }
    fn key(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut key = Zeroizing::new(Vec::new());
        let file = self.file("master.key", false).map_err(|e| {
            if e == StoreError::NotFound {
                StoreError::KeyUnavailable
            } else {
                e
            }
        })?;
        file.take(65).read_to_end(&mut key).map_err(io_error)?;
        if key.len() != 64 {
            return Err(StoreError::KeyUnavailable);
        }
        Ok(key)
    }
    fn write_new(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let mut file = self.file(name, true)?;
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)
    }
}
impl Backend for Linux {
    fn seal(&self, value: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
        let key = self.key()?;
        encrypt(&key[..32], value, aad)
    }
    fn unseal(&self, bytes: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let key = self.key()?;
        decrypt(&key[..32], bytes, aad)
    }
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, StoreError> {
        let key = self.key()?;
        keyed_id(&key[32..], value)
    }
    fn read_version(&self, version: VaultVersion) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::new();
        self.file(&version.name(), false)?
            .take((MAX_VAULT + 30) as u64)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() > MAX_VAULT + 29 {
            return Err(StoreError::TooLarge);
        }
        Ok(bytes)
    }
    fn persist_version(&self, version: VaultVersion, bytes: &[u8]) -> Result<(), StoreError> {
        let final_name = cstr(version.name().as_bytes())?;
        let pending = format!("{}.pending", version.name());
        self.write_new(&pending, bytes)?;
        self.check()?;
        let pending = cstr(pending.as_bytes())?;
        unsafe {
            // Linux 3.15+ and a filesystem supporting RENAME_NOREPLACE.
            // No fallback to an overwriting rename or a two-link crash window.
            if libc::syscall(
                libc::SYS_renameat2,
                self.directory.as_raw_fd(),
                pending.as_ptr(),
                self.directory.as_raw_fd(),
                final_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            ) != 0
            {
                return Err(StoreError::CommitUnknown);
            }
        }
        self.directory
            .sync_all()
            .map_err(|_| StoreError::CommitUnknown)?;
        Ok(())
    }
}
