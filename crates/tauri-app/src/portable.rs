use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const PORTABLE_DIR_NAME: &str = "data";
const WRITER_LOCK_FILE: &str = ".writer.lock";
const STATE_POINTER_FILE: &str = "state.pointer.json";
const STATE_POINTER_PENDING_FILE: &str = "state.pointer.pending";
const STATE_VAULT_FILE: &str = "state.vault";
const CONFIG_DB_FILE: &str = "config.db";
const VAULT_DIR_NAME: &str = "vault";
const SNAPSHOTS_DIR_NAME: &str = "snapshots";
const IMPORT_TICKETS_DIR_NAME: &str = "import-tickets";
const WEBVIEW_DIR_NAME: &str = "webview";
const MIGRATING_DIR_PREFIX: &str = ".migrating-";

static MIGRATION_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static FAIL_MIGRATION_AT_STAGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_migration_in_staging() {
    FAIL_MIGRATION_AT_STAGE.set(true);
}

#[derive(Debug)]
pub(crate) struct PortableLock {
    _file: File,
    #[cfg(windows)]
    _dir: File,
}

#[derive(Debug)]
pub(crate) enum DataRootResolution {
    Standalone {
        data_dir: PathBuf,
        lock: PortableLock,
    },
    LockedByPeer {
        data_dir: PathBuf,
    },
}

#[derive(Debug)]
pub(crate) enum PortableError {
    UntrustedDirectory(PathBuf),
    ReparsePoint(PathBuf),
    SourceLocked(PathBuf),
    Io(io::Error),
}

impl fmt::Display for PortableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedDirectory(path) => {
                write!(f, "untrusted directory permissions on {}", path.display())
            }
            Self::ReparsePoint(path) => {
                write!(f, "reparse point or symlink rejected at {}", path.display())
            }
            Self::SourceLocked(path) => {
                write!(
                    f,
                    "legacy data root is locked by another process: {}",
                    path.display()
                )
            }
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PortableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PortableError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

enum LockAttempt {
    Acquired(PortableLock),
    LockedByPeer,
}

pub(crate) fn core_path(exe_dir: &Path) -> PathBuf {
    let versioned_root = exe_dir.join("core");
    if let Ok(entries) = fs::read_dir(&versioned_root) {
        let mut candidates = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path().join("xray.exe"))
            .filter(|candidate| candidate.is_file())
            .collect::<Vec<_>>();
        candidates.sort();
        if let Some(latest) = candidates.pop() {
            return latest;
        }
    }

    exe_dir.join("xray.exe")
}

/// Returns the isolated WebView2 user data directory inside `data_dir` (`data/webview`).
/// Must only be called after `acquire_data_root` has acquired the data root lock.
pub(crate) fn prepare_webview_data_dir(data_dir: &Path) -> Result<PathBuf, PortableError> {
    ensure_not_reparse(data_dir)?;
    ensure_trusted_directory(data_dir)?;
    let webview_dir = data_dir.join(WEBVIEW_DIR_NAME);
    match fs::symlink_metadata(&webview_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(PortableError::ReparsePoint(webview_dir));
            }
            if !meta.is_dir() {
                return Err(PortableError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "webview data path is not a directory",
                )));
            }
            ensure_trusted_directory(&webview_dir)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_protected_dir(&webview_dir)?;
        }
        Err(err) => return Err(PortableError::Io(err)),
    }
    Ok(webview_dir)
}

pub(crate) fn acquire_data_root(
    exe_dir: &Path,
    legacy: Option<&Path>,
) -> Result<DataRootResolution, PortableError> {
    ensure_not_reparse(exe_dir)?;
    let portable = exe_dir.join(PORTABLE_DIR_NAME);
    let portable_existed = match fs::symlink_metadata(&portable) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(PortableError::ReparsePoint(portable));
            }
            if !meta.is_dir() {
                return Err(PortableError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "portable data path is not a directory",
                )));
            }
            ensure_trusted_directory(&portable)?;
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            ensure_trusted_directory(exe_dir)?;
            false
        }
        Err(err) => return Err(PortableError::Io(err)),
    };

    let created_portable = if !portable_existed {
        match create_protected_dir(&portable) {
            Ok(()) => true,
            Err(err) if is_unwritable_dir_error(&err) => {
                if let Some(legacy_dir) = legacy {
                    return acquire_legacy_root(legacy_dir);
                }
                return Err(PortableError::Io(err));
            }
            Err(err) => return Err(PortableError::Io(err)),
        }
    } else {
        false
    };

    let portable_lock = match try_acquire_lock(&portable) {
        Ok(LockAttempt::Acquired(lock)) => lock,
        Ok(LockAttempt::LockedByPeer) => {
            return Ok(DataRootResolution::LockedByPeer { data_dir: portable });
        }
        Err(PortableError::Io(err)) if !portable_existed && is_unwritable_dir_error(&err) => {
            let _ = fs::remove_dir(&portable);
            if let Some(legacy_dir) = legacy {
                return acquire_legacy_root(legacy_dir);
            }
            return Err(PortableError::Io(err));
        }
        Err(err) => return Err(err),
    };

    if !has_state(&portable)
        && let Some(legacy_dir) = legacy
        && has_state(legacy_dir)
        && let Err(err) = migrate_legacy_locked(legacy_dir, &portable)
    {
        if created_portable {
            drop(portable_lock);
            let _ = fs::remove_file(portable.join(WRITER_LOCK_FILE));
            let _ = fs::remove_dir(&portable);
        }
        return Err(err);
    }

    Ok(DataRootResolution::Standalone {
        data_dir: portable,
        lock: portable_lock,
    })
}

fn acquire_legacy_root(legacy: &Path) -> Result<DataRootResolution, PortableError> {
    if let Ok(meta) = fs::symlink_metadata(legacy) {
        if is_reparse_or_symlink(&meta) {
            return Err(PortableError::ReparsePoint(legacy.to_path_buf()));
        }
        ensure_trusted_directory(legacy)?;
    } else {
        if let Some(parent) = legacy.parent() {
            ensure_not_reparse(parent)?;
        }
        create_protected_dir_all(legacy)?;
    }

    match try_acquire_lock(legacy)? {
        LockAttempt::Acquired(lock) => Ok(DataRootResolution::Standalone {
            data_dir: legacy.to_path_buf(),
            lock,
        }),
        LockAttempt::LockedByPeer => Ok(DataRootResolution::LockedByPeer {
            data_dir: legacy.to_path_buf(),
        }),
    }
}

fn try_acquire_lock(dir: &Path) -> Result<LockAttempt, PortableError> {
    #[cfg(windows)]
    let dir_handle = win_acl::open_trusted_directory(dir)?;
    #[cfg(not(windows))]
    ensure_trusted_directory(dir)?;
    let lock_path = dir.join(WRITER_LOCK_FILE);
    let file = open_lock_file(&lock_path)?;
    match file.try_lock() {
        Ok(()) => {
            verify_lock_identity(&lock_path, &file)?;
            Ok(LockAttempt::Acquired(PortableLock {
                _file: file,
                #[cfg(windows)]
                _dir: dir_handle,
            }))
        }
        Err(TryLockError::WouldBlock) => Ok(LockAttempt::LockedByPeer),
        Err(TryLockError::Error(err)) => Err(PortableError::Io(err)),
    }
}

#[cfg(windows)]
fn open_lock_file(lock_path: &Path) -> Result<File, PortableError> {
    win_acl::open_and_verify_lock(lock_path)
}

#[cfg(windows)]
fn verify_lock_identity(lock_path: &Path, locked: &File) -> Result<(), PortableError> {
    win_acl::verify_lock_identity(lock_path, locked)
}

#[cfg(not(windows))]
fn open_lock_file(lock_path: &Path) -> Result<File, PortableError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if is_reparse_or_symlink(&meta) || !meta.is_file() => {
            return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(PortableError::Io(err)),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;
    let meta = file.metadata()?;
    let uid = unsafe { libc::geteuid() };
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.nlink() != 1 {
        return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
    }
    if meta.uid() != uid || (meta.mode() & 0o077) != 0 {
        return Err(PortableError::UntrustedDirectory(lock_path.to_path_buf()));
    }
    Ok(file)
}

#[cfg(not(windows))]
fn verify_lock_identity(lock_path: &Path, locked: &File) -> Result<(), PortableError> {
    use std::os::unix::fs::MetadataExt;
    let locked_meta = locked.metadata()?;
    let path_meta = fs::symlink_metadata(lock_path)?;
    if is_reparse_or_symlink(&path_meta)
        || !path_meta.is_file()
        || path_meta.dev() != locked_meta.dev()
        || path_meta.ino() != locked_meta.ino()
        || path_meta.nlink() != 1
    {
        return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
    }
    Ok(())
}

/// Strict allowlist of application state files at the root of `data/`.
const MIGRATION_FILE_ALLOWLIST: &[&str] = &[
    STATE_VAULT_FILE,
    CONFIG_DB_FILE,
    "config.db-wal",
    "config.db-shm",
];

/// Strict allowlist of application state subdirectories under `data/`.
/// Explicitly excludes `EBWebView`, `webview`, `logs`, and any browser/temp caches.
const MIGRATION_DIR_ALLOWLIST: &[&str] =
    &[VAULT_DIR_NAME, SNAPSHOTS_DIR_NAME, IMPORT_TICKETS_DIR_NAME];

fn next_staging_dir(portable: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = MIGRATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    portable.join(format!(
        "{MIGRATING_DIR_PREFIX}{}-{nanos:x}-{seq:x}",
        std::process::id()
    ))
}

fn cleanup_staging_dir(staging: &Path) {
    if fs::symlink_metadata(staging).is_ok() {
        let _ = fs::remove_dir_all(staging);
    }
}

fn migrate_legacy_locked(legacy: &Path, portable: &Path) -> Result<(), PortableError> {
    ensure_not_reparse(legacy)?;
    ensure_trusted_directory(legacy)?;
    let legacy_lock = match try_acquire_lock(legacy)? {
        LockAttempt::Acquired(lock) => lock,
        LockAttempt::LockedByPeer => return Err(PortableError::SourceLocked(legacy.to_path_buf())),
    };

    if has_state(legacy) && !has_state(portable) {
        let staging = next_staging_dir(portable);
        if let Err(err) = create_protected_dir(&staging) {
            cleanup_staging_dir(&staging);
            drop(legacy_lock);
            return Err(PortableError::Io(err));
        }

        let res = (|| -> io::Result<()> {
            copy_allowlisted_state(legacy, &staging)?;

            #[cfg(test)]
            if FAIL_MIGRATION_AT_STAGE.replace(false) {
                return Err(io::Error::other("injected staging migration failure"));
            }

            let pointer_src = legacy.join(STATE_POINTER_FILE);
            if let Ok(meta) = fs::symlink_metadata(&pointer_src) {
                if is_reparse_or_symlink(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to migrate symlink/reparse point: {}",
                            pointer_src.display()
                        ),
                    ));
                }
                if meta.is_file() {
                    let pending = staging.join(STATE_POINTER_PENDING_FILE);
                    let target = staging.join(STATE_POINTER_FILE);
                    let bytes = fs::read(&pointer_src)?;
                    {
                        let mut file = OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&pending)?;
                        io::Write::write_all(&mut file, &bytes)?;
                        file.sync_all()?;
                    }
                    fs::rename(&pending, &target)?;
                }
            }

            if !has_state(&staging) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "staged migration produced no verifiable application state",
                ));
            }

            verify_staged_migration(&staging)?;

            commit_staged_migration(&staging, portable)
        })();

        if let Err(err) = res {
            cleanup_staging_dir(&staging);
            drop(legacy_lock);
            return Err(PortableError::Io(err));
        }
        cleanup_staging_dir(&staging);
    }

    drop(legacy_lock);
    Ok(())
}

fn copy_allowlisted_state(from: &Path, to: &Path) -> io::Result<()> {
    for &file_name in MIGRATION_FILE_ALLOWLIST {
        let src = from.join(file_name);
        match fs::symlink_metadata(&src) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to migrate symlink/reparse point: {}",
                            src.display()
                        ),
                    ));
                }
                if meta.is_file() {
                    let dst = to.join(file_name);
                    fs::copy(&src, &dst)?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    for &dir_name in MIGRATION_DIR_ALLOWLIST {
        let src = from.join(dir_name);
        match fs::symlink_metadata(&src) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to migrate symlink/reparse point: {}",
                            src.display()
                        ),
                    ));
                }
                if meta.is_dir() {
                    let dst = to.join(dir_name);
                    if dir_name == VAULT_DIR_NAME {
                        create_owner_only_dir(&dst)?;
                        copy_vault_tree_strict(&src, &dst)?;
                    } else {
                        create_protected_dir(&dst)?;
                        copy_tree_strict(&src, &dst)?;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

fn copy_tree_strict(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == WRITER_LOCK_FILE
            || name_str == STATE_POINTER_PENDING_FILE
            || name_str == "daemon.sock"
            || name_str.ends_with(".pipe")
        {
            continue;
        }
        let src = entry.path();
        let dst = to.join(&name);
        let meta = fs::symlink_metadata(&src)?;
        if is_reparse_or_symlink(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to migrate symlink/reparse point: {}",
                    src.display()
                ),
            ));
        }
        if meta.is_dir() {
            if !dst.exists() {
                create_protected_dir(&dst)?;
            }
            copy_tree_strict(&src, &dst)?;
        } else if meta.is_file() {
            fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

fn copy_vault_tree_strict(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == WRITER_LOCK_FILE
            || name_str == STATE_POINTER_PENDING_FILE
            || name_str == "daemon.sock"
            || name_str.ends_with(".pipe")
        {
            continue;
        }
        let src = entry.path();
        let dst = to.join(&name);
        let meta = fs::symlink_metadata(&src)?;
        if is_reparse_or_symlink(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to migrate symlink/reparse point: {}",
                    src.display()
                ),
            ));
        }
        if meta.is_dir() {
            create_owner_only_dir(&dst)?;
            copy_vault_tree_strict(&src, &dst)?;
        } else if meta.is_file() {
            copy_file_owner_only(&src, &dst)?;
        }
    }
    Ok(())
}

fn verify_staged_migration(staging: &Path) -> io::Result<()> {
    if !has_state(staging) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged migration produced no verifiable application state",
        ));
    }
    let vault_dir = staging.join(VAULT_DIR_NAME);
    match fs::symlink_metadata(&vault_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "staged vault is not a regular directory",
                ));
            }
            verify_owner_only_acl(&vault_dir, true)?;
            verify_vault_tree_acls(&vault_dir)?;
            let key_id = vault_dir.join("key-id");
            if fs::symlink_metadata(&key_id).is_ok() {
                let bytes = fs::read(&key_id)?;
                if bytes.len() != 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "staged vault key-id has invalid length",
                    ));
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    Ok(())
}

fn verify_vault_tree_acls(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_reparse_or_symlink(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "staged vault contains symlink/reparse point",
            ));
        }
        if meta.is_dir() {
            verify_owner_only_acl(&path, true)?;
            verify_vault_tree_acls(&path)?;
        } else if meta.is_file() {
            verify_owner_only_acl(&path, false)?;
        }
    }
    Ok(())
}

/// Atomically promotes staged items into `portable`, committing `state.pointer.json` last.
/// On any failure after partial promotion, rolls back newly promoted entries in `portable`.
fn commit_staged_migration(staging: &Path, portable: &Path) -> io::Result<()> {
    let mut promoted: Vec<PathBuf> = Vec::new();
    let promote_result = (|| -> io::Result<()> {
        for &dir_name in MIGRATION_DIR_ALLOWLIST {
            let src = staging.join(dir_name);
            if src.is_dir() {
                let dst = portable.join(dir_name);
                if let Ok(meta) = fs::symlink_metadata(&dst) {
                    if is_reparse_or_symlink(&meta) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("refusing to overwrite reparse point at {}", dst.display()),
                        ));
                    }
                    if meta.is_dir() {
                        fs::remove_dir_all(&dst)?;
                    } else {
                        fs::remove_file(&dst)?;
                    }
                }
                fs::rename(&src, &dst)?;
                promoted.push(dst);
            }
        }

        for &file_name in MIGRATION_FILE_ALLOWLIST {
            let src = staging.join(file_name);
            if src.is_file() {
                let dst = portable.join(file_name);
                if let Ok(meta) = fs::symlink_metadata(&dst) {
                    if is_reparse_or_symlink(&meta) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("refusing to overwrite reparse point at {}", dst.display()),
                        ));
                    }
                    if meta.is_dir() {
                        fs::remove_dir_all(&dst)?;
                    } else {
                        fs::remove_file(&dst)?;
                    }
                }
                fs::rename(&src, &dst)?;
                promoted.push(dst);
            }
        }

        let pointer_src = staging.join(STATE_POINTER_FILE);
        if pointer_src.is_file() {
            let pointer_dst = portable.join(STATE_POINTER_FILE);
            if let Ok(meta) = fs::symlink_metadata(&pointer_dst) {
                if is_reparse_or_symlink(&meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "refusing to overwrite reparse point at {}",
                            pointer_dst.display()
                        ),
                    ));
                }
                if meta.is_dir() {
                    fs::remove_dir_all(&pointer_dst)?;
                } else {
                    fs::remove_file(&pointer_dst)?;
                }
            }
            fs::rename(&pointer_src, &pointer_dst)?;
            promoted.push(pointer_dst);
        }

        Ok(())
    })();

    if let Err(err) = promote_result {
        for path in promoted.into_iter().rev() {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        return Err(err);
    }

    Ok(())
}

fn has_state(dir: &Path) -> bool {
    dir.join(STATE_POINTER_FILE).is_file()
        || dir.join(STATE_VAULT_FILE).is_file()
        || dir.join(CONFIG_DB_FILE).is_file()
}

fn is_unwritable_dir_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(19))
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn ensure_not_reparse(path: &Path) -> Result<(), PortableError> {
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) {
        Err(PortableError::ReparsePoint(path.to_path_buf()))
    } else {
        Ok(())
    }
}

fn create_protected_dir_all(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    for dir in missing.into_iter().rev() {
        create_protected_dir(&dir)?;
    }
    Ok(())
}

#[cfg(windows)]
fn create_protected_dir(path: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *mut SecurityAttributes,
        ) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let user_sid = win_acl::current_user_sid_string()?;
    let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_sid})");
    let sddl_wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sd: *mut c_void = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }

    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    let created = unsafe { CreateDirectoryW(path_wide.as_ptr(), &mut sa) };
    let err = if created == 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        LocalFree(sd);
    }
    match err {
        None => Ok(()),
        Some(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Some(e) => Err(e),
    }
}

#[cfg(not(windows))]
fn create_protected_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    win_acl::create_owner_only_dir(path)
}

#[cfg(not(windows))]
fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(windows)]
fn copy_file_owner_only(src: &Path, dst: &Path) -> io::Result<()> {
    win_acl::copy_file_owner_only(src, dst)
}

#[cfg(not(windows))]
fn copy_file_owner_only(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let bytes = fs::read(src)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    io::Write::write_all(&mut file, &bytes)?;
    file.sync_all()
}

#[cfg(windows)]
fn verify_owner_only_acl(path: &Path, expect_dir: bool) -> io::Result<()> {
    win_acl::verify_owner_only_acl(path, expect_dir)
}

#[cfg(not(windows))]
fn verify_owner_only_acl(path: &Path, expect_dir: bool) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) || meta.is_dir() != expect_dir || (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault entry has untrusted permissions",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_trusted_directory(path: &Path) -> Result<(), PortableError> {
    win_acl::ensure_trusted_directory(path)
}

#[cfg(not(windows))]
fn ensure_trusted_directory(path: &Path) -> Result<(), PortableError> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    if (meta.mode() & 0o022) != 0 {
        return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
mod win_acl {
    use super::PortableError;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const READ_CONTROL: u32 = 0x0002_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_TYPE_DISK: u32 = 0x0001;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ERROR_FILE_EXISTS: i32 = 80;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    // File/Directory mutating rights + ownership/DACL change + generic write/all.
    const MUTATING_RIGHTS_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    struct Acl {
        acl_revision: u8,
        sbz1: u8,
        acl_size: u16,
        ace_count: u16,
        sbz2: u16,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *mut SecurityAttributes,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn GetKernelObjectSecurity(
            handle: *mut c_void,
            requested_information: u32,
            security_descriptor: *mut c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            security_descriptor: *mut c_void,
            owner: *mut *mut c_void,
            owner_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorControl(
            security_descriptor: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut Acl,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetAce(acl: *mut Acl, ace_index: u32, ace: *mut *mut c_void) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    pub(super) fn current_user_sid_string() -> io::Result<String> {
        let mut token: *mut c_void = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(io::Error::last_os_error());
        }

        let result = (|| {
            let mut needed = 0u32;
            unsafe {
                GetTokenInformation(token, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let token_user = unsafe { &*(buf.as_ptr().cast::<TokenUser>()) };
            sid_to_string(token_user.user.sid)
        })();

        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn sid_to_string(sid: *mut c_void) -> io::Result<String> {
        if sid.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "null SID"));
        }
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
        if ok == 0 || wide_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0usize;
        unsafe {
            while *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            let s = String::from_utf16_lossy(slice);
            LocalFree(wide_ptr.cast());
            Ok(s)
        }
    }

    fn is_trusted_sid(sid_str: &str, current_user_sid: &str, allow_creator_owner: bool) -> bool {
        sid_str == current_user_sid
            || sid_str == "S-1-5-18" // LocalSystem
            || sid_str == "S-1-5-32-544" // Builtin Administrators
            || (allow_creator_owner && sid_str == "S-1-3-0") // Creator Owner (dir inheritance)
    }

    fn handle_file_info(handle: *mut c_void) -> io::Result<ByHandleFileInformation> {
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a disk file handle",
            ));
        }
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::uninit();
        if unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { info.assume_init() })
    }

    fn verify_security_descriptor(
        handle: *mut c_void,
        path: &Path,
        allow_creator_owner: bool,
    ) -> Result<(), PortableError> {
        let mut needed = 0u32;
        unsafe {
            GetKernelObjectSecurity(
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(PortableError::Io(io::Error::last_os_error()));
        }

        let mut sd_buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetKernelObjectSecurity(
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd_buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(PortableError::Io(io::Error::last_os_error()));
        }

        let current_user = current_user_sid_string()?;

        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut owner_defaulted = 0i32;
        if unsafe {
            GetSecurityDescriptorOwner(
                sd_buf.as_mut_ptr().cast(),
                &mut owner_sid,
                &mut owner_defaulted,
            )
        } == 0
        {
            return Err(PortableError::Io(io::Error::last_os_error()));
        }
        let owner_str = sid_to_string(owner_sid)?;
        if !is_trusted_sid(&owner_str, &current_user, allow_creator_owner) {
            return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
        }

        let mut dacl_present = 0i32;
        let mut dacl: *mut Acl = ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        if unsafe {
            GetSecurityDescriptorDacl(
                sd_buf.as_mut_ptr().cast(),
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        } == 0
        {
            return Err(PortableError::Io(io::Error::last_os_error()));
        }
        if dacl_present == 0 || dacl.is_null() {
            // Null DACL grants Everyone full access.
            return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
        }

        let ace_count = unsafe { (*dacl).ace_count } as u32;
        for idx in 0..ace_count {
            let mut ace_ptr: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(PortableError::Io(io::Error::last_os_error()));
            }
            let header = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
            if header.ace_type == ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            if header.ace_type != ACCESS_ALLOWED_ACE_TYPE {
                return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
            }
            let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
            if (ace.mask & MUTATING_RIGHTS_MASK) != 0 {
                let sid_ptr = (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
                let sid_str = sid_to_string(sid_ptr)?;
                if !is_trusted_sid(&sid_str, &current_user, allow_creator_owner) {
                    return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn create_owner_only_dir(path: &Path) -> io::Result<()> {
        let user_sid = current_user_sid_string()?;
        let sddl = format!("O:{user_sid}D:P(A;;FA;;;{user_sid})");
        let sddl_wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let path_wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let created = unsafe { CreateDirectoryW(path_wide.as_ptr(), &mut sa) };
        let err = if created == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            LocalFree(sd);
        }
        match err {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    pub(super) fn copy_file_owner_only(src: &Path, dst: &Path) -> io::Result<()> {
        let bytes = std::fs::read(src)?;
        let user_sid = current_user_sid_string()?;
        let sddl = format!("O:{user_sid}D:P(A;;FA;;;{user_sid})");
        let sddl_wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let path_wide: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &mut sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        unsafe {
            LocalFree(sd);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { File::from_raw_handle(handle) };
        io::Write::write_all(&mut file, &bytes)?;
        file.sync_all()
    }

    pub(super) fn verify_owner_only_acl(path: &Path, expect_dir: bool) -> io::Result<()> {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if expect_dir {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
        let handle_file = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(flags)
            .open(path)?;
        let handle = handle_file.as_raw_handle();
        let info = handle_file_info(handle)?;
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || ((info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != expect_dir
            || (!expect_dir && info.n_number_of_links != 1)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault entry metadata mismatch",
            ));
        }

        let mut needed = 0u32;
        unsafe {
            GetKernelObjectSecurity(
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sd_buf = vec![0u8; needed as usize];
        if unsafe {
            GetKernelObjectSecurity(
                handle,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd_buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let current_user = current_user_sid_string()?;
        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut owner_defaulted = 0i32;
        if unsafe {
            GetSecurityDescriptorOwner(
                sd_buf.as_mut_ptr().cast(),
                &mut owner_sid,
                &mut owner_defaulted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if sid_to_string(owner_sid)? != current_user {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault owner mismatch",
            ));
        }

        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe {
            GetSecurityDescriptorControl(sd_buf.as_mut_ptr().cast(), &mut control, &mut revision)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if (control & SE_DACL_PROTECTED) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault DACL is not protected",
            ));
        }

        let mut dacl_present = 0i32;
        let mut dacl: *mut Acl = ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        if unsafe {
            GetSecurityDescriptorDacl(
                sd_buf.as_mut_ptr().cast(),
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if dacl_present == 0 || dacl.is_null() || unsafe { (*dacl).ace_count } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault DACL must contain exactly one ACE",
            ));
        }
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        if unsafe { GetAce(dacl, 0, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let header = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE
            || header.ace_flags != 0
            || usize::from(header.ace_size) < std::mem::size_of::<AccessAllowedAce>()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault ACE flags or type invalid",
            ));
        }
        let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
        let ace_sid_ptr = (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
        if ace.mask != FILE_ALL_ACCESS || sid_to_string(ace_sid_ptr)? != current_user {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault ACE mask or SID mismatch",
            ));
        }
        Ok(())
    }

    pub(super) fn open_trusted_directory(path: &Path) -> Result<File, PortableError> {
        let dir_handle = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;

        let info = handle_file_info(dir_handle.as_raw_handle())?;
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err(PortableError::ReparsePoint(path.to_path_buf()));
        }
        verify_security_descriptor(dir_handle.as_raw_handle(), path, true)?;
        Ok(dir_handle)
    }

    pub(super) fn ensure_trusted_directory(path: &Path) -> Result<(), PortableError> {
        let _ = open_trusted_directory(path)?;
        Ok(())
    }

    pub(super) fn open_and_verify_lock(lock_path: &Path) -> Result<File, PortableError> {
        let user_sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let path_wide: Vec<u16> = lock_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(PortableError::Io(io::Error::last_os_error()));
        }

        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &mut sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let create_err = if handle == INVALID_HANDLE_VALUE {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        unsafe {
            LocalFree(sd);
        }

        let file = match create_err {
            None => unsafe { File::from_raw_handle(handle) },
            Some(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(ERROR_FILE_EXISTS) =>
            {
                OpenOptions::new()
                    .access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                    .open(lock_path)
                    .map_err(|open_err| {
                        if let Ok(meta) = std::fs::symlink_metadata(lock_path)
                            && (super::is_reparse_or_symlink(&meta) || !meta.is_file())
                        {
                            return PortableError::ReparsePoint(lock_path.to_path_buf());
                        }
                        PortableError::Io(open_err)
                    })?
            }
            Some(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    && std::fs::symlink_metadata(lock_path).is_ok_and(|meta| {
                        super::is_reparse_or_symlink(&meta) || !meta.is_file()
                    }) =>
            {
                return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
            }
            Some(err) => return Err(PortableError::Io(err)),
        };

        let info = handle_file_info(file.as_raw_handle())?;
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            != 0
            || info.n_number_of_links != 1
        {
            return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
        }
        verify_security_descriptor(file.as_raw_handle(), lock_path, false)?;
        Ok(file)
    }

    pub(super) fn verify_lock_identity(
        lock_path: &Path,
        locked: &File,
    ) -> Result<(), PortableError> {
        let locked_info = handle_file_info(locked.as_raw_handle())?;
        let reopened = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(lock_path)?;
        let reopened_info = handle_file_info(reopened.as_raw_handle())?;
        if (reopened_info.dw_file_attributes
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            != 0
            || reopened_info.n_number_of_links != 1
            || reopened_info.dw_volume_serial_number != locked_info.dw_volume_serial_number
            || reopened_info.n_file_index_high != locked_info.n_file_index_high
            || reopened_info.n_file_index_low != locked_info.n_file_index_low
        {
            return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "pcryoxy-portable-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn core_lookup_prefers_versioned_directory_and_falls_back_to_exe_dir() {
        let root = TempDir::new("core");
        let v1 = root.0.join("core").join("v26.11.8");
        let v2 = root.0.join("core").join("v26.11.9");
        fs::create_dir_all(&v1).unwrap();
        fs::create_dir_all(&v2).unwrap();
        fs::write(v1.join("xray.exe"), b"old").unwrap();
        fs::write(v2.join("xray.exe"), b"new").unwrap();
        fs::write(root.0.join("xray.exe"), b"fallback").unwrap();

        assert_eq!(core_path(&root.0), v2.join("xray.exe"));

        fs::remove_dir_all(root.0.join("core")).unwrap();
        assert_eq!(core_path(&root.0), root.0.join("xray.exe"));
    }

    #[test]
    fn portable_directory_wins_over_legacy_and_migrates_by_copy() {
        let root = TempDir::new("migrate");
        let exe_dir = root.0.join("app");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("state.vault"), b"vault").unwrap();
        fs::write(legacy.join("state.pointer.json"), br#"{"gen":1}"#).unwrap();
        fs::create_dir_all(legacy.join("vault")).unwrap();
        fs::write(legacy.join("vault").join("secret.bin"), b"enc").unwrap();
        fs::create_dir_all(legacy.join("snapshots")).unwrap();
        fs::write(
            legacy
                .join("snapshots")
                .join("00000000000000000001.snapshot"),
            b"snap",
        )
        .unwrap();
        fs::create_dir_all(legacy.join("import-tickets")).unwrap();
        fs::write(legacy.join("import-tickets").join("ticket.bin"), b"tkt").unwrap();
        fs::write(legacy.join("config.db"), b"db").unwrap();
        // Non-allowlisted logs and caches must not be copied
        fs::create_dir_all(legacy.join("logs")).unwrap();
        fs::write(legacy.join("logs").join("runtime.log"), b"log").unwrap();

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        assert_eq!(data_dir, exe_dir.join("data"));
        assert_eq!(fs::read(data_dir.join("state.vault")).unwrap(), b"vault");
        assert_eq!(
            fs::read(data_dir.join("state.pointer.json")).unwrap(),
            br#"{"gen":1}"#
        );
        assert_eq!(
            fs::read(data_dir.join("vault").join("secret.bin")).unwrap(),
            b"enc"
        );
        assert_eq!(
            fs::read(
                data_dir
                    .join("snapshots")
                    .join("00000000000000000001.snapshot")
            )
            .unwrap(),
            b"snap"
        );
        assert_eq!(
            fs::read(data_dir.join("import-tickets").join("ticket.bin")).unwrap(),
            b"tkt"
        );
        assert_eq!(fs::read(data_dir.join("config.db")).unwrap(), b"db");
        assert!(!data_dir.join("logs").exists(), "logs must not be migrated");
        assert_eq!(
            fs::read(legacy.join("state.vault")).unwrap(),
            b"vault",
            "legacy files must stay intact"
        );
        drop(lock);
    }

    #[test]
    fn migration_excludes_exclusively_locked_ebwebview_and_browser_caches() {
        let root = TempDir::new("ebwebview-exclude");
        let exe_dir = root.0.join("app");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join(STATE_VAULT_FILE), b"vault").unwrap();
        fs::write(legacy.join(STATE_POINTER_FILE), br#"{"gen":2}"#).unwrap();

        let eb_dir = legacy.join("EBWebView");
        fs::create_dir_all(&eb_dir).unwrap();
        let lockfile_path = eb_dir.join("lockfile");

        #[cfg(windows)]
        let _exclusive_lock = {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&lockfile_path)
                .unwrap()
        };

        #[cfg(not(windows))]
        let _exclusive_lock = {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lockfile_path)
                .unwrap();
            f.try_lock().unwrap();
            f
        };

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        assert!(
            !data_dir.join("EBWebView").exists(),
            "EBWebView must never be copied"
        );
        assert_eq!(fs::read(data_dir.join(STATE_VAULT_FILE)).unwrap(), b"vault");
        assert_eq!(
            fs::read(data_dir.join(STATE_POINTER_FILE)).unwrap(),
            br#"{"gen":2}"#
        );
        drop(_exclusive_lock);
        drop(lock);
    }

    #[test]
    fn failed_migration_in_precreated_empty_data_leaves_no_staging_or_partial_state() {
        let root = TempDir::new("fail-precreated");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&portable).unwrap();
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join(STATE_VAULT_FILE), b"vault").unwrap();
        fs::write(legacy.join(STATE_POINTER_FILE), br#"{"gen":1}"#).unwrap();

        fail_next_migration_in_staging();
        let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::Io(_)));

        // Precreated data/ remains, but has zero .migrating-* or partial state files
        assert!(portable.is_dir());
        for entry in fs::read_dir(&portable).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(MIGRATING_DIR_PREFIX),
                "stale staging dir left behind: {name}"
            );
            assert_ne!(name, STATE_POINTER_FILE);
            assert_ne!(name, STATE_VAULT_FILE);
            assert_ne!(name, CONFIG_DB_FILE);
            assert_ne!(name, VAULT_DIR_NAME);
            assert_ne!(name, SNAPSHOTS_DIR_NAME);
            assert_ne!(name, IMPORT_TICKETS_DIR_NAME);
        }
    }

    #[test]
    fn migration_succeeds_even_when_target_data_has_residual_ebwebview() {
        let root = TempDir::new("residual-ebwebview");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(portable.join("EBWebView").join("Default")).unwrap();
        fs::write(
            portable.join("EBWebView").join("Default").join("Cache"),
            b"half-copied-cache",
        )
        .unwrap();
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join(STATE_VAULT_FILE), b"vault-ok").unwrap();
        fs::write(legacy.join(STATE_POINTER_FILE), br#"{"gen":3}"#).unwrap();

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        assert_eq!(
            fs::read(data_dir.join(STATE_VAULT_FILE)).unwrap(),
            b"vault-ok"
        );
        assert_eq!(
            fs::read(data_dir.join(STATE_POINTER_FILE)).unwrap(),
            br#"{"gen":3}"#
        );
        drop(lock);
    }

    #[test]
    fn prepare_webview_data_dir_creates_isolated_webview_subdir_under_data() {
        let root = TempDir::new("webview-dir");
        let exe_dir = root.0.join("app");
        fs::create_dir_all(&exe_dir).unwrap();
        let resolved = acquire_data_root(&exe_dir, None).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        let webview_dir = prepare_webview_data_dir(&data_dir).unwrap();
        assert_eq!(webview_dir, data_dir.join("webview"));
        assert!(webview_dir.is_dir());
        drop(lock);
    }

    #[test]
    fn fresh_install_uses_empty_portable_directory_without_legacy_state() {
        let root = TempDir::new("fresh");
        let exe_dir = root.0.join("app");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        assert_eq!(data_dir, exe_dir.join("data"));
        assert!(data_dir.is_dir());
        assert!(!legacy.exists());
        drop(lock);
    }

    #[test]
    fn locked_portable_directory_switches_to_client_mode_without_writes() {
        let root = TempDir::new("locked-peer");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&portable).unwrap();
        let held_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(portable.join(WRITER_LOCK_FILE))
            .unwrap();
        held_lock.try_lock().unwrap();

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        match resolved {
            DataRootResolution::LockedByPeer { data_dir } => {
                assert_eq!(data_dir, portable);
            }
            other => panic!("expected LockedByPeer, got {other:?}"),
        }
        assert!(
            !portable.join(STATE_POINTER_FILE).exists()
                && !portable.join(STATE_VAULT_FILE).exists(),
            "client fallback must not write business files"
        );
        drop(held_lock);
    }

    #[test]
    fn locked_legacy_root_refuses_migration() {
        let root = TempDir::new("legacy-locked");
        let exe_dir = root.0.join("app");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join(STATE_VAULT_FILE), b"vault").unwrap();
        let legacy_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(legacy.join(WRITER_LOCK_FILE))
            .unwrap();
        legacy_lock.try_lock().unwrap();

        let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::SourceLocked(_)));
        assert!(!exe_dir.join("data").exists());
        drop(legacy_lock);
    }

    #[test]
    fn lock_file_directory_error_is_not_disguised_as_locked_by_peer() {
        let root = TempDir::new("lock-error");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(portable.join(WRITER_LOCK_FILE)).unwrap();

        let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::ReparsePoint(_)));
    }

    #[cfg(windows)]
    #[test]
    fn reparse_point_and_untrusted_dacl_are_rejected() {
        use std::os::windows::fs::symlink_dir;
        let root = TempDir::new("acl-reparse");
        let exe_dir = root.0.join("app");
        let target = root.0.join("target");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&target).unwrap();
        if symlink_dir(&target, exe_dir.join("data")).is_ok() {
            let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
            assert!(matches!(err, PortableError::ReparsePoint(_)));
            let _ = fs::remove_dir(exe_dir.join("data"));
        }

        // Grant Everyone (S-1-1-0) modify access via icacls on a fresh subdir and verify rejection.
        let untrusted_exe = root.0.join("untrusted-app");
        fs::create_dir_all(&untrusted_exe).unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&untrusted_exe)
            .args(["/grant", "*S-1-1-0:(OI)(CI)(M)"])
            .status()
            .unwrap();
        assert!(status.success());
        let err = acquire_data_root(&untrusted_exe, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::UntrustedDirectory(_)));
    }

    #[cfg(windows)]
    #[test]
    fn untrusted_lock_file_dacl_hardlink_and_rename_while_locked_are_rejected() {
        let root = TempDir::new("lock-r1");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&portable).unwrap();

        // 1. Pre-existing .writer.lock writable by Everyone must be rejected (never LockedByPeer).
        let lock_path = portable.join(WRITER_LOCK_FILE);
        fs::write(&lock_path, b"").unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&lock_path)
            .args(["/grant", "*S-1-1-0:(M)"])
            .status()
            .unwrap();
        assert!(status.success());
        let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::UntrustedDirectory(_)));
        assert!(!portable.join(STATE_POINTER_FILE).exists());

        // 2. Hardlinked .writer.lock must be rejected.
        fs::remove_file(&lock_path).unwrap();
        let target_file = root.0.join("other-file");
        fs::write(&target_file, b"").unwrap();
        fs::hard_link(&target_file, &lock_path).unwrap();
        let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
        assert!(matches!(err, PortableError::ReparsePoint(_)));
        fs::remove_file(&lock_path).unwrap();

        // 3. Symlink .writer.lock must be rejected.
        if std::os::windows::fs::symlink_file(&target_file, &lock_path).is_ok() {
            let err = acquire_data_root(&exe_dir, Some(&legacy)).unwrap_err();
            assert!(matches!(err, PortableError::ReparsePoint(_)));
            fs::remove_file(&lock_path).unwrap();
        }

        // 4. Held lock blocks rename/replace and prevents acquiring a second writer lock.
        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone lock");
        };
        assert_eq!(data_dir, portable);
        let replaced = portable.join(".writer.lock.replaced");
        assert!(
            fs::rename(&lock_path, &replaced).is_err(),
            "rename of held .writer.lock must fail"
        );
        assert!(
            fs::remove_file(&lock_path).is_err(),
            "delete of held .writer.lock must fail"
        );
        let second = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        assert!(matches!(second, DataRootResolution::LockedByPeer { .. }));
        drop(lock);
    }

    #[cfg(windows)]
    #[test]
    fn writer_guard_and_portable_lock_are_mutually_exclusive() {
        use daemon_server::WriterGuard;
        use plugin_sdk::public_dto::ErrorCode;
        use runtime_host::HostPaths;

        let root = TempDir::new("interop-lock");
        let exe_dir = root.0.join("app");
        let portable = exe_dir.join("data");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();

        // 1. Daemon WriterGuard holds lock -> PortableLock switches to LockedByPeer with 0 writes.
        let guard = WriterGuard::acquire(&HostPaths::new(portable.clone()))
            .ok()
            .expect("daemon writer guard");
        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        assert!(matches!(resolved, DataRootResolution::LockedByPeer { .. }));
        assert!(!portable.join(STATE_POINTER_FILE).exists());
        assert!(!portable.join(STATE_VAULT_FILE).exists());
        drop(guard);

        // 2. PortableLock holds lock -> Daemon WriterGuard is rejected with PermissionDenied.
        let DataRootResolution::Standalone { lock, .. } =
            acquire_data_root(&exe_dir, Some(&legacy)).unwrap()
        else {
            panic!("expected standalone portable lock");
        };
        assert!(matches!(
            WriterGuard::acquire(&HostPaths::new(portable)),
            Err(ErrorCode::PermissionDenied)
        ));
        drop(lock);
    }

    #[cfg(windows)]
    struct CredentialCleanup(String);

    #[cfg(windows)]
    impl Drop for CredentialCleanup {
        fn drop(&mut self) {
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "advapi32")]
            unsafe extern "system" {
                fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
            }
            let wide: Vec<u16> = std::ffi::OsStr::new(&self.0)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                CredDeleteW(wide.as_ptr(), 1, 0);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn migrated_vault_preserves_owner_only_acl_and_reopens_with_runtime_host() {
        use runtime_host::{
            HostConfig, HostPaths, WindowsMessageBoxConfirmation, WindowsRegistryProxy,
            open_windows,
        };
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::Arc;

        let root = TempDir::new("vault-acl-e2e");
        let exe_dir = root.0.join("app");
        let legacy = root.0.join("legacy");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&legacy).unwrap();

        let fake_core = exe_dir.join("xray.exe");
        let legacy_host = open_windows(
            HostConfig::windows(
                HostPaths::new(legacy.clone()),
                fake_core.clone(),
                "https://www.gstatic.com/generate_204",
            ),
            Arc::new(WindowsRegistryProxy),
            Arc::new(WindowsMessageBoxConfirmation),
        )
        .expect("initialize legacy runtime host");
        drop(legacy_host);

        let key_id_bytes = fs::read(legacy.join(VAULT_DIR_NAME).join("key-id")).unwrap();
        assert_eq!(key_id_bytes.len(), 16);
        let key_hex: String = key_id_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let _cred_cleanup = CredentialCleanup(format!("pCryoxy/v1/{key_hex}/master"));

        // Hold exclusive lock on legacy EBWebView\lockfile to verify exclusion alongside vault ACL.
        let eb_dir = legacy.join("EBWebView");
        fs::create_dir_all(&eb_dir).unwrap();
        let _eb_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(eb_dir.join("lockfile"))
            .unwrap();

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        let migrated_vault = data_dir.join(VAULT_DIR_NAME);
        verify_owner_only_acl(&migrated_vault, true).unwrap();
        verify_vault_tree_acls(&migrated_vault).unwrap();

        let reopened_host = open_windows(
            HostConfig::windows(
                HostPaths::new(data_dir.clone()),
                fake_core.clone(),
                "https://www.gstatic.com/generate_204",
            ),
            Arc::new(WindowsRegistryProxy),
            Arc::new(WindowsMessageBoxConfirmation),
        )
        .expect("reopen migrated runtime host without vault-open failure");
        drop(reopened_host);
        drop(lock);

        // Simulate second launch: no migration runs, existing portable data reopens cleanly.
        let resolved2 = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone {
            data_dir: data_dir2,
            lock: lock2,
        } = resolved2
        else {
            panic!("expected standalone resolution on second launch");
        };
        let reopened_host2 = open_windows(
            HostConfig::windows(
                HostPaths::new(data_dir2),
                fake_core,
                "https://www.gstatic.com/generate_204",
            ),
            Arc::new(WindowsRegistryProxy),
            Arc::new(WindowsMessageBoxConfirmation),
        )
        .expect("second launch runtime host reopen must succeed");
        drop(reopened_host2);
        drop(lock2);
    }

    #[cfg(windows)]
    #[test]
    fn staged_vault_with_broad_acl_fails_validation_and_leaves_no_partial_state() {
        let root = TempDir::new("broad-vault-acl");
        let staging = root.0.join(".migrating-test");
        create_protected_dir(&staging).unwrap();
        fs::write(staging.join(STATE_POINTER_FILE), br#"{"gen":1}"#).unwrap();
        let broad_vault = staging.join(VAULT_DIR_NAME);
        create_protected_dir(&broad_vault).unwrap();
        fs::write(broad_vault.join("key-id"), [0x11u8; 16]).unwrap();

        let err = verify_staged_migration(&staging).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
