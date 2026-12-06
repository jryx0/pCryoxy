use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

const PORTABLE_DIR_NAME: &str = "data";
const WRITER_LOCK_FILE: &str = ".writer.lock";
const STATE_POINTER_FILE: &str = "state.pointer.json";
const STATE_POINTER_PENDING_FILE: &str = "state.pointer.pending";
const STATE_VAULT_FILE: &str = "state.vault";
const CONFIG_DB_FILE: &str = "config.db";

#[derive(Debug)]
pub(crate) struct PortableLock {
    _file: File,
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
    let lock_path = dir.join(WRITER_LOCK_FILE);
    let file = open_lock_file(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(LockAttempt::Acquired(PortableLock { _file: file })),
        Err(TryLockError::WouldBlock) => Ok(LockAttempt::LockedByPeer),
        Err(TryLockError::Error(err)) => Err(PortableError::Io(err)),
    }
}

fn open_lock_file(lock_path: &Path) -> Result<File, PortableError> {
    for _ in 0..4 {
        match fs::symlink_metadata(lock_path) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) || !meta.is_file() {
                    return Err(PortableError::ReparsePoint(lock_path.to_path_buf()));
                }
                return OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(lock_path)
                    .map_err(PortableError::Io);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(lock_path)
                {
                    Ok(file) => return Ok(file),
                    Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                        continue;
                    }
                    Err(create_err) => return Err(PortableError::Io(create_err)),
                }
            }
            Err(err) => return Err(PortableError::Io(err)),
        }
    }

    Err(PortableError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "unable to open writer lock file",
    )))
}

fn migrate_legacy_locked(legacy: &Path, portable: &Path) -> Result<(), PortableError> {
    ensure_not_reparse(legacy)?;
    ensure_trusted_directory(legacy)?;
    let legacy_lock = match try_acquire_lock(legacy)? {
        LockAttempt::Acquired(lock) => lock,
        LockAttempt::LockedByPeer => return Err(PortableError::SourceLocked(legacy.to_path_buf())),
    };

    if has_state(legacy) && !has_state(portable) {
        copy_tree_without_pointer(legacy, portable)?;
        let pointer_src = legacy.join(STATE_POINTER_FILE);
        if pointer_src.is_file() {
            let pending = portable.join(STATE_POINTER_PENDING_FILE);
            let target = portable.join(STATE_POINTER_FILE);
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

    drop(legacy_lock);
    Ok(())
}

fn copy_tree_without_pointer(from: &Path, to: &Path) -> io::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == WRITER_LOCK_FILE
            || name_str == STATE_POINTER_FILE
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
            copy_tree_without_pointer(&src, &dst)?;
        } else {
            fs::copy(&src, &dst)?;
        }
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
    use std::ffi::{OsStr, c_void};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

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
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut Acl,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetAce(acl: *mut Acl, ace_index: u32, ace: *mut *mut c_void) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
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

    fn is_trusted_sid(sid_str: &str, current_user_sid: &str) -> bool {
        sid_str == current_user_sid
            || sid_str == "S-1-5-18" // LocalSystem
            || sid_str == "S-1-5-32-544" // Builtin Administrators
            || sid_str == "S-1-3-0" // Creator Owner
    }

    pub(super) fn ensure_trusted_directory(path: &Path) -> Result<(), PortableError> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const READ_CONTROL: u32 = 0x0002_0000;

        let dir_handle = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;

        let mut needed = 0u32;
        unsafe {
            GetKernelObjectSecurity(
                dir_handle.as_raw_handle(),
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
                dir_handle.as_raw_handle(),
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
        if !is_trusted_sid(&owner_str, &current_user) {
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
            if header.ace_type == ACCESS_ALLOWED_ACE_TYPE {
                let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                if (ace.mask & MUTATING_RIGHTS_MASK) != 0 {
                    let sid_ptr = (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
                    let sid_str = sid_to_string(sid_ptr)?;
                    if !is_trusted_sid(&sid_str, &current_user) {
                        return Err(PortableError::UntrustedDirectory(path.to_path_buf()));
                    }
                }
            }
        }

        let _ = OsStr::new("").encode_wide();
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

        let resolved = acquire_data_root(&exe_dir, Some(&legacy)).unwrap();
        let DataRootResolution::Standalone { data_dir, lock } = resolved else {
            panic!("expected standalone resolution");
        };
        assert_eq!(data_dir, exe_dir.join("data"));
        assert_eq!(fs::read(data_dir.join("state.vault")).unwrap(), b"vault");
        assert_eq!(
            fs::read(legacy.join("state.vault")).unwrap(),
            b"vault",
            "legacy files must stay intact"
        );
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
}
