//! Windows 10+/Server 2016+ (the locked Rust MSVC target's baseline).
//! Only local fixed ACL-capable volumes and dedicated account identities.
//! All ancestors are held without delete sharing, and reparse points are refused.
//! Same-account hostile processes and administrators are not a sandbox boundary.
use crate::{
    Backend, CredentialId, MAX_VAULT, StoreError, VaultVersion, decrypt, encrypt, io_error,
    keyed_id,
};
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use windows_sys::Win32::{
    Foundation::*,
    Security::{Credentials::*, *},
    Storage::FileSystem::*,
};
use zeroize::{Zeroize, Zeroizing};

pub struct Windows {
    root: PathBuf,
    guards: Vec<File>,
    sid: Vec<u32>,
    target: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanedMasterKey {
    marker: [u8; 16],
}

impl OrphanedMasterKey {
    pub fn identifier(&self) -> String {
        marker_hex(&self.marker)
    }
}

static CREDENTIAL_MANAGER_LOCK: Mutex<()> = Mutex::new(());
const CREDENTIAL_READ_ATTEMPTS: usize = 5;
const CREDENTIAL_READ_DELAY: Duration = Duration::from_millis(25);
const PRODUCT_TARGET_PREFIX: &str = "pCryoxy/v1/";
#[cfg(test)]
const TEST_TARGET_PREFIX: &str = "pCryoxy/pc03-test/";
#[cfg(test)]
const W5_TARGET_PREFIX: &str = "pCryoxy/pc03-xacct/";

fn default_target_prefix() -> &'static str {
    #[cfg(test)]
    {
        static PREFIX: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        PREFIX
            .get_or_init(|| match std::env::var("PC03_W5_CREDENTIAL_PREFIX") {
                Ok(prefix) if prefix == W5_TARGET_PREFIX => prefix,
                _ => TEST_TARGET_PREFIX.to_owned(),
            })
            .as_str()
    }
    #[cfg(not(test))]
    {
        PRODUCT_TARGET_PREFIX
    }
}

fn credential_manager_guard() -> Result<MutexGuard<'static, ()>, StoreError> {
    CREDENTIAL_MANAGER_LOCK.lock().map_err(|_| StoreError::Io)
}

fn read_credential_once(target: &[u16]) -> Result<Zeroizing<[u8; 64]>, u32> {
    unsafe {
        let mut credential = null_mut();
        if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
            return Err(GetLastError());
        }
        let credential_ref = &*credential;
        let valid = credential_ref.Type == CRED_TYPE_GENERIC
            && credential_ref.Persist == CRED_PERSIST_LOCAL_MACHINE
            && credential_ref.CredentialBlobSize == 64
            && !credential_ref.CredentialBlob.is_null();
        if !valid {
            CredFree(credential.cast());
            return Err(ERROR_INVALID_DATA);
        }
        let mut result = Zeroizing::new([0u8; 64]);
        let bytes = std::slice::from_raw_parts_mut(credential_ref.CredentialBlob, 64);
        result.copy_from_slice(bytes);
        bytes.zeroize();
        CredFree(credential.cast());
        Ok(result)
    }
}

fn read_credential_locked(target: &[u16]) -> Result<Zeroizing<[u8; 64]>, u32> {
    for attempt in 0..CREDENTIAL_READ_ATTEMPTS {
        match read_credential_once(target) {
            Err(error) if error == ERROR_NOT_FOUND && attempt + 1 < CREDENTIAL_READ_ATTEMPTS => {
                std::thread::sleep(CREDENTIAL_READ_DELAY);
            }
            result => return result,
        }
    }
    unreachable!()
}

fn write_credential_locked(target: &[u16], bytes: &[u8]) -> Result<(), u32> {
    if bytes.len() != 64 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    unsafe {
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_ptr().cast_mut(),
            CredentialBlobSize: 64,
            CredentialBlob: bytes.as_ptr().cast_mut(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..zeroed()
        };
        if CredWriteW(&credential, 0) == 0 {
            return Err(GetLastError());
        }
    }
    let stored = read_credential_locked(target)?;
    if stored.as_ref() != bytes {
        return Err(ERROR_INVALID_DATA);
    }
    Ok(())
}

fn delete_credential_locked(target: &[u16]) -> Result<(), u32> {
    unsafe {
        if CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) != 0 {
            Ok(())
        } else {
            Err(GetLastError())
        }
    }
}

pub(crate) unsafe fn clear_credential_blob(credential: &CREDENTIALW) {
    if !credential.CredentialBlob.is_null() && credential.CredentialBlobSize > 0 {
        unsafe {
            let bytes = std::slice::from_raw_parts_mut(
                credential.CredentialBlob,
                credential.CredentialBlobSize as usize,
            );
            bytes.zeroize();
        }
    }
}

fn credential_exists(target: &[u16]) -> Result<bool, StoreError> {
    let _guard = credential_manager_guard()?;
    unsafe {
        let mut credential = null_mut();
        if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) != 0 {
            clear_credential_blob(&*credential);
            CredFree(credential.cast());
            Ok(true)
        } else if GetLastError() == ERROR_NOT_FOUND {
            Ok(false)
        } else {
            Err(StoreError::KeyUnavailable)
        }
    }
}

fn write_credential(target: &[u16], bytes: &[u8]) -> Result<(), StoreError> {
    let _guard = credential_manager_guard()?;
    write_credential_locked(target, bytes).map_err(|_error| {
        #[cfg(test)]
        eprintln!("pc03-native write_error={_error}");
        StoreError::CommitUnknown
    })
}

fn delete_credential(target: &[u16]) -> Result<(), StoreError> {
    let _guard = credential_manager_guard()?;
    match delete_credential_locked(target) {
        Ok(()) | Err(ERROR_NOT_FOUND) => Ok(()),
        Err(_) => Err(StoreError::CommitUnknown),
    }
}

#[cfg(test)]
pub(crate) fn write_test_credential(target: &[u16], bytes: &[u8]) -> Result<(), u32> {
    let _guard = CREDENTIAL_MANAGER_LOCK
        .lock()
        .expect("credential lock poisoned");
    write_credential_locked(target, bytes)
}

#[cfg(test)]
pub(crate) fn read_test_credential(target: &[u16]) -> Result<(), u32> {
    let _guard = CREDENTIAL_MANAGER_LOCK
        .lock()
        .expect("credential lock poisoned");
    read_credential_locked(target).map(|_| ())
}

#[cfg(test)]
pub(crate) fn read_test_credential_once(target: &[u16]) -> Result<(), u32> {
    let _guard = CREDENTIAL_MANAGER_LOCK
        .lock()
        .expect("credential lock poisoned");
    read_credential_once(target).map(|_| ())
}

#[cfg(test)]
pub(crate) fn delete_test_credential(target: &[u16]) -> Result<(), u32> {
    let _guard = CREDENTIAL_MANAGER_LOCK
        .lock()
        .expect("credential lock poisoned");
    delete_credential_locked(target)
}

fn wide(path: &Path) -> Result<Vec<u16>, StoreError> {
    let mut s: Vec<_> = path.as_os_str().encode_wide().collect();
    if s.contains(&0) {
        return Err(StoreError::PermissionDenied);
    }
    s.push(0);
    Ok(s)
}
fn sid_ptr(sid: &[u32]) -> PSID {
    sid.as_ptr().cast_mut().cast()
}
fn bool_ok(ok: i32) -> Result<(), StoreError> {
    if ok == 0 {
        Err(StoreError::PermissionDenied)
    } else {
        Ok(())
    }
}
fn identity() -> Result<Vec<u32>, StoreError> {
    // SDK inline pseudo-token constants; TOKEN_QUERY only, never owned handles.
    unsafe {
        let mut ty = 0i32;
        let mut needed = 0;
        if GetTokenInformation(
            (-5isize) as HANDLE,
            TokenType,
            (&mut ty as *mut i32).cast(),
            4,
            &mut needed,
        ) != 0
        {
            return Err(StoreError::UnsupportedIdentity);
        }
        if GetLastError() != ERROR_NO_TOKEN {
            return Err(StoreError::PermissionDenied);
        }
        GetTokenInformation((-4isize) as HANDLE, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        bool_ok(GetTokenInformation(
            (-4isize) as HANDLE,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ))?;
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let length = GetLengthSid(user.User.Sid);
        if length == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut sid = vec![0u32; (length as usize).div_ceil(4)];
        bool_ok(CopySid(length, sid.as_mut_ptr().cast(), user.User.Sid))?;
        for kind in [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid] {
            let mut builtin = [0u32; 17];
            let mut n = (builtin.len() * 4) as u32;
            bool_ok(CreateWellKnownSid(
                kind,
                null_mut(),
                builtin.as_mut_ptr().cast(),
                &mut n,
            ))?;
            if EqualSid(sid_ptr(&sid), builtin.as_mut_ptr().cast()) != 0 {
                return Err(StoreError::UnsupportedIdentity);
            }
        }
        Ok(sid)
    }
}

struct Descriptor {
    value: SECURITY_DESCRIPTOR,
    _acl: Vec<u32>,
}
impl Descriptor {
    fn new(sid: &[u32]) -> Result<Self, StoreError> {
        unsafe {
            let n = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - 4
                + GetLengthSid(sid_ptr(sid)) as usize;
            let mut acl = vec![0u32; n.div_ceil(4)];
            let p = acl.as_mut_ptr().cast::<ACL>();
            bool_ok(InitializeAcl(p, (acl.len() * 4) as u32, ACL_REVISION))?;
            bool_ok(AddAccessAllowedAce(
                p,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                sid_ptr(sid),
            ))?;
            let mut value: SECURITY_DESCRIPTOR = zeroed();
            let sd = (&mut value as *mut SECURITY_DESCRIPTOR).cast();
            bool_ok(InitializeSecurityDescriptor(sd, 1))?;
            bool_ok(SetSecurityDescriptorOwner(sd, sid_ptr(sid), 0))?;
            bool_ok(SetSecurityDescriptorDacl(sd, 1, p, 0))?;
            bool_ok(SetSecurityDescriptorControl(
                sd,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            ))?;
            Ok(Self { value, _acl: acl })
        }
    }
    fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut self.value as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        }
    }
}

fn open_handle(
    path: &Path,
    directory: bool,
    create: Option<&[u32]>,
    write: bool,
) -> Result<File, StoreError> {
    let path = wide(path)?;
    let mut descriptor = create.map(Descriptor::new).transpose()?;
    let attributes = descriptor.as_mut().map(Descriptor::attributes);
    let access = if directory {
        FILE_READ_ATTRIBUTES | READ_CONTROL
    } else if write {
        GENERIC_WRITE | READ_CONTROL
    } else {
        GENERIC_READ | READ_CONTROL
    };
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            attributes.as_ref().map_or(null(), |a| a),
            if create.is_some() {
                CREATE_NEW
            } else {
                OPEN_EXISTING
            },
            flags,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io_error(std::io::Error::last_os_error()));
        }
        let file = File::from_raw_handle(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
        bool_ok(GetFileInformationByHandle(h, &mut info))?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(StoreError::PermissionDenied);
        }
        Ok(file)
    }
}

fn check_acl(file: &File, sid: &[u32]) -> Result<(), StoreError> {
    unsafe {
        let h = file.as_raw_handle();
        let mut needed = 0;
        GetKernelObjectSecurity(
            h,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let sd = buf.as_mut_ptr().cast();
        bool_ok(GetKernelObjectSecurity(
            h,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            sd,
            needed,
            &mut needed,
        ))?;
        let mut owner = null_mut();
        let mut defaulted = 0;
        bool_ok(GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted))?;
        if owner.is_null() || EqualSid(owner, sid_ptr(sid)) == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut control = 0;
        let mut revision = 0;
        bool_ok(GetSecurityDescriptorControl(
            sd,
            &mut control,
            &mut revision,
        ))?;
        if control & SE_DACL_PROTECTED == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut present = 0;
        let mut acl = null_mut();
        bool_ok(GetSecurityDescriptorDacl(
            sd,
            &mut present,
            &mut acl,
            &mut defaulted,
        ))?;
        if present == 0 || acl.is_null() || (*acl).AceCount != 1 {
            return Err(StoreError::PermissionDenied);
        }
        let mut ace: *mut c_void = null_mut();
        bool_ok(GetAce(acl, 0, &mut ace))?;
        let header = &*ace.cast::<ACE_HEADER>();
        if header.AceType != 0
            || header.AceFlags != 0
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err(StoreError::PermissionDenied);
        }
        let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
        if ace.Mask != FILE_ALL_ACCESS
            || EqualSid(
                (&ace.SidStart as *const u32).cast_mut().cast(),
                sid_ptr(sid),
            ) == 0
        {
            return Err(StoreError::PermissionDenied);
        }
        Ok(())
    }
}

fn check_ancestor(file: &File, sid: &[u32]) -> Result<(), StoreError> {
    unsafe {
        let mut trusted = vec![sid.to_vec()];
        for kind in [WinLocalSystemSid, WinBuiltinAdministratorsSid] {
            let mut buffer = vec![0u32; 17];
            let mut n = 68;
            bool_ok(CreateWellKnownSid(
                kind,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut n,
            ))?;
            trusted.push(buffer);
        }
        // The OS volume root is normally owned by this administrative service.
        let name: Vec<_> = "NT SERVICE\\TrustedInstaller"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut installer = vec![0u32; 17];
        let mut n = 68;
        let mut domain = [0u16; 256];
        let mut domain_n = domain.len() as u32;
        let mut usage = 0;
        if LookupAccountNameW(
            null(),
            name.as_ptr(),
            installer.as_mut_ptr().cast(),
            &mut n,
            domain.as_mut_ptr(),
            &mut domain_n,
            &mut usage,
        ) != 0
        {
            trusted.push(installer);
        }
        let is_trusted = |s: PSID| trusted.iter().any(|t| EqualSid(s, sid_ptr(t)) != 0);
        let mut needed = 0;
        let h = file.as_raw_handle();
        GetKernelObjectSecurity(
            h,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            0,
            &mut needed,
        );
        if needed == 0 {
            return Err(StoreError::PermissionDenied);
        }
        let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let sd = buffer.as_mut_ptr().cast();
        bool_ok(GetKernelObjectSecurity(
            h,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            sd,
            needed,
            &mut needed,
        ))?;
        let mut owner = null_mut();
        let mut defaulted = 0;
        bool_ok(GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted))?;
        if owner.is_null() || !is_trusted(owner) {
            return Err(StoreError::PermissionDenied);
        }
        let mut acl = null_mut();
        let mut present = 0;
        bool_ok(GetSecurityDescriptorDacl(
            sd,
            &mut present,
            &mut acl,
            &mut defaulted,
        ))?;
        if present == 0 || acl.is_null() {
            return Err(StoreError::PermissionDenied);
        }
        for i in 0..(*acl).AceCount {
            let mut p = null_mut();
            bool_ok(GetAce(acl, i as u32, &mut p))?;
            let header = &*p.cast::<ACE_HEADER>();
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            if header.AceType == 1 {
                continue;
            } // Denials cannot widen access.
            if header.AceType != 0 || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(StoreError::PermissionDenied);
            }
            let ace = &*p.cast::<ACCESS_ALLOWED_ACE>();
            let principal = (&ace.SidStart as *const u32).cast_mut().cast();
            // FILE_APPEND_DATA means add-subdirectory here. It cannot replace
            // the checked, already-held chain whose handles deny delete sharing.
            let mutation = GENERIC_ALL
                | GENERIC_WRITE
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | FILE_WRITE_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | FILE_DELETE_CHILD;
            if ace.Mask & mutation != 0 && !is_trusted(principal) {
                return Err(StoreError::PermissionDenied);
            }
        }
        Ok(())
    }
}

fn guard_path(path: &Path, sid: &[u32], initialize: bool) -> Result<Vec<File>, StoreError> {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(StoreError::PermissionDenied);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || components.next() != Some(Component::RootDir) {
        return Err(StoreError::PermissionDenied);
    }
    // No UNC, device namespace, ADS, ambiguous trailing dots/spaces or parent traversal.
    let mut names = Vec::new();
    for component in components {
        let Component::Normal(name) = component else {
            return Err(StoreError::PermissionDenied);
        };
        let text = name.to_str().ok_or(StoreError::PermissionDenied)?;
        if text.is_empty() || text.contains(':') || text.ends_with(['.', ' ']) {
            return Err(StoreError::PermissionDenied);
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(StoreError::PermissionDenied);
    }
    let mut current = PathBuf::from(prefix.as_os_str());
    current.push("\\");
    let drive = wide(&current)?;
    unsafe {
        if GetDriveTypeW(drive.as_ptr()) != 3 {
            return Err(StoreError::UnsupportedPlatform);
        }
    }
    let mut guards = vec![open_handle(&current, true, None, false)?];
    check_ancestor(&guards[0], sid)?;
    unsafe {
        let mut flags = 0;
        bool_ok(GetVolumeInformationByHandleW(
            guards[0].as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        ))?;
        if flags & 0x00000008 == 0 {
            return Err(StoreError::UnsupportedPlatform);
        } // FILE_PERSISTENT_ACLS
    }
    for (index, name) in names.iter().enumerate() {
        current.push(name);
        if initialize && index + 1 == names.len() {
            let mut descriptor = Descriptor::new(sid)?;
            let attributes = descriptor.attributes();
            unsafe {
                if CreateDirectoryW(wide(&current)?.as_ptr(), &attributes) == 0 {
                    return Err(io_error(std::io::Error::last_os_error()));
                }
            }
        }
        guards.push(open_handle(&current, true, None, false)?);
        if index + 1 < names.len() {
            check_ancestor(guards.last().unwrap(), sid)?;
        }
    }
    check_acl(guards.last().unwrap(), sid)?;
    Ok(guards)
}

impl Windows {
    pub fn initialize(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::initialize_with_target_prefix(path, default_target_prefix())
    }

    fn initialize_with_target_prefix(
        path: impl AsRef<Path>,
        target_prefix: &str,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let sid = identity()?;
        let guards = guard_path(path, &sid, true)?;
        let mut marker = [0u8; 16];
        getrandom::fill(&mut marker).map_err(|_| StoreError::KeyUnavailable)?;
        let target = target_with_prefix(&marker, target_prefix);
        let backend = Self {
            root: path.to_owned(),
            guards,
            sid,
            target,
        };
        if credential_exists(&backend.target)? {
            return Err(StoreError::AlreadyExists);
        }
        backend.write_new("key-id", &marker)?;
        let mut key = Zeroizing::new([0u8; 64]);
        if getrandom::fill(key.as_mut()).is_err() {
            return Err(backend.fail_initialization(false, StoreError::KeyUnavailable));
        }
        if write_credential(&backend.target, key.as_ref()).is_err() {
            return Err(backend.fail_initialization(true, StoreError::CommitUnknown));
        }
        if backend.key().is_err() {
            return Err(backend.fail_initialization(true, StoreError::CommitUnknown));
        }
        Ok(backend)
    }

    #[cfg(test)]
    pub(crate) fn initialize_test_with_prefix(
        path: impl AsRef<Path>,
        target_prefix: &str,
    ) -> Result<Self, StoreError> {
        Self::initialize_with_target_prefix(path, target_prefix)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_target_prefix(path, default_target_prefix())
    }

    fn open_with_target_prefix(
        path: impl AsRef<Path>,
        target_prefix: &str,
    ) -> Result<Self, StoreError> {
        let sid = identity()?;
        let root = path.as_ref().to_owned();
        let guards = guard_path(&root, &sid, false)?;
        let mut backend = Self {
            root,
            guards,
            sid,
            target: Vec::new(),
        };
        let marker = backend.read_file("key-id", 16)?;
        let marker: [u8; 16] = marker.try_into().map_err(|_| StoreError::IntegrityFailed)?;
        backend.target = target_with_prefix(&marker, target_prefix);
        let _ = backend.key()?;
        Ok(backend)
    }

    #[cfg(test)]
    pub(crate) fn open_test_with_prefix(
        path: impl AsRef<Path>,
        target_prefix: &str,
    ) -> Result<Self, StoreError> {
        Self::open_with_target_prefix(path, target_prefix)
    }

    /// Lists product master-key targets with no matching marker in the supplied active vault roots.
    /// Every active root must be supplied; inaccessible or invalid roots fail the diagnosis.
    pub fn diagnose_orphan_master_keys(
        known_roots: &[PathBuf],
    ) -> Result<Vec<OrphanedMasterKey>, StoreError> {
        diagnose_orphan_master_keys_with_prefix(known_roots, PRODUCT_TARGET_PREFIX)
    }

    /// Deletes one currently diagnosed target only after explicit user confirmation.
    /// The process-local lock does not coordinate other processes; keep same-user clients quiescent.
    pub fn cleanup_orphan_master_key(
        candidate: &OrphanedMasterKey,
        known_roots: &[PathBuf],
        confirmed_by_user: bool,
    ) -> Result<(), StoreError> {
        cleanup_orphan_master_key_with_prefix(
            candidate,
            known_roots,
            confirmed_by_user,
            PRODUCT_TARGET_PREFIX,
        )
    }
    fn check(&self) -> Result<(), StoreError> {
        let sid = identity()?;
        unsafe {
            if EqualSid(sid_ptr(&sid), sid_ptr(&self.sid)) == 0 {
                return Err(StoreError::PermissionDenied);
            }
        }
        for file in &self.guards {
            unsafe {
                let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
                bool_ok(GetFileInformationByHandle(file.as_raw_handle(), &mut info))?;
                if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(StoreError::PermissionDenied);
                }
            }
        }
        for file in &self.guards[..self.guards.len() - 1] {
            check_ancestor(file, &self.sid)?;
        }
        check_acl(self.guards.last().unwrap(), &self.sid)
    }
    fn key(&self) -> Result<Zeroizing<[u8; 64]>, StoreError> {
        self.check()?;
        let _guard = credential_manager_guard()?;
        read_credential_locked(&self.target).map_err(|_| StoreError::KeyUnavailable)
    }
    fn read_file(&self, name: &str, limit: usize) -> Result<Vec<u8>, StoreError> {
        self.check()?;
        let file = open_handle(&self.root.join(name), false, None, false)?;
        check_acl(&file, &self.sid)?;
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        if bytes.len() > limit {
            return Err(StoreError::TooLarge);
        }
        Ok(bytes)
    }
    fn write_new(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.check()?;
        let path = self.root.join(name);
        let mut file = open_handle(&path, false, Some(&self.sid), true)?;
        let result = check_acl(&file, &self.sid)
            .and_then(|_| file.write_all(bytes).map_err(io_error))
            .and_then(|_| file.sync_all().map_err(io_error));
        if let Err(error) = result {
            drop(file);
            if std::fs::remove_file(path).is_err() {
                return Err(StoreError::CommitUnknown);
            }
            return Err(error);
        }
        Ok(())
    }
    fn rollback_initialization(&self, credential_may_exist: bool) -> Result<(), StoreError> {
        let credential_cleanup = if credential_may_exist {
            delete_credential(&self.target)
        } else {
            Ok(())
        };
        let marker_cleanup = match std::fs::remove_file(self.root.join("key-id")) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::CommitUnknown),
        };
        credential_cleanup.and(marker_cleanup)
    }
    fn fail_initialization(&self, credential_may_exist: bool, error: StoreError) -> StoreError {
        if self.rollback_initialization(credential_may_exist).is_ok() {
            error
        } else {
            StoreError::CommitUnknown
        }
    }
    #[cfg(test)]
    pub(crate) fn fail_test_initialization_after_provisioning(&self) -> StoreError {
        self.fail_initialization(true, StoreError::CommitUnknown)
    }
    #[cfg(test)]
    pub(crate) fn remove_test_key(&self) -> Result<(), StoreError> {
        let _guard = credential_manager_guard()?;
        match delete_credential_locked(&self.target) {
            Ok(()) => Ok(()),
            Err(ERROR_NOT_FOUND) => Err(StoreError::KeyUnavailable),
            Err(_) => Err(StoreError::Io),
        }
    }

    #[cfg(test)]
    pub(crate) fn w5_credential_target(&self) -> String {
        String::from_utf16_lossy(&self.target[..self.target.len() - 1])
    }

    #[cfg(test)]
    pub(crate) fn w5_credential_target_from_root(
        path: impl AsRef<Path>,
    ) -> Result<String, StoreError> {
        let marker = std::fs::read(path.as_ref().join("key-id")).map_err(io_error)?;
        let marker: [u8; 16] = marker.try_into().map_err(|_| StoreError::IntegrityFailed)?;
        Ok(String::from_utf16_lossy(
            &target_with_prefix(&marker, W5_TARGET_PREFIX)
                [..W5_TARGET_PREFIX.encode_utf16().count() + 32 + 7],
        ))
    }
}

#[cfg(test)]
#[repr(C)]
struct W5DataBlob {
    size: u32,
    data: *mut u8,
}

#[cfg(test)]
#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        input: *const W5DataBlob,
        description: *const u16,
        entropy: *const W5DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut W5DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        input: *const W5DataBlob,
        description: *mut *mut u16,
        entropy: *const W5DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut W5DataBlob,
    ) -> i32;
}

#[cfg(test)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[cfg(test)]
fn w5_dpapi(input: &[u8], protect: bool) -> Result<Vec<u8>, u32> {
    let input = W5DataBlob {
        size: u32::try_from(input.len()).map_err(|_| ERROR_INVALID_PARAMETER)?,
        data: input.as_ptr().cast_mut(),
    };
    let mut output = W5DataBlob {
        size: 0,
        data: null_mut(),
    };
    let result = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null_mut(),
                null_mut(),
                0x1,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                0x1,
                &mut output,
            )
        }
    };
    if result == 0 {
        let error = unsafe { GetLastError() };
        if !output.data.is_null() {
            if !protect && output.size > 0 {
                unsafe { std::ptr::write_bytes(output.data, 0, output.size as usize) };
            }
            unsafe { LocalFree(output.data.cast()) };
        }
        return Err(error);
    }
    if output.size > 0 && output.data.is_null() {
        return Err(ERROR_INVALID_DATA);
    }
    let bytes = if output.size == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(output.data, output.size as usize) }.to_vec()
    };
    if !protect && output.size > 0 {
        unsafe { std::ptr::write_bytes(output.data, 0, output.size as usize) };
    }
    if !output.data.is_null() {
        unsafe { LocalFree(output.data.cast()) };
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) fn w5_dpapi_protect(input: &[u8]) -> Result<Vec<u8>, u32> {
    w5_dpapi(input, true)
}

#[cfg(test)]
pub(crate) fn w5_dpapi_unprotect(input: &[u8]) -> Result<Vec<u8>, u32> {
    w5_dpapi(input, false)
}

#[cfg(test)]
pub(crate) fn w5_credential_read(target: &str) -> Result<(), u32> {
    let target: Vec<_> = target.encode_utf16().chain([0]).collect();
    let mut credential = null_mut();
    unsafe {
        if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
            return Err(GetLastError());
        }
        clear_credential_blob(&*credential);
        CredFree(credential.cast());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn w5_credential_delete(target: &str) -> Result<(), u32> {
    let Some(marker) = target
        .strip_prefix(W5_TARGET_PREFIX)
        .and_then(|value| value.strip_suffix("/master"))
    else {
        return Err(ERROR_INVALID_PARAMETER);
    };
    if marker.len() != 32
        || !marker
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let target: Vec<_> = target.encode_utf16().chain([0]).collect();
    let _guard = credential_manager_guard().map_err(|_| ERROR_INVALID_DATA)?;
    unsafe {
        if CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) == 0 {
            return Err(GetLastError());
        }
    }
    Ok(())
}
fn target_with_prefix(marker: &[u8; 16], prefix: &str) -> Vec<u16> {
    let mut s = String::from(prefix);
    for byte in marker {
        use std::fmt::Write;
        write!(s, "{byte:02x}").unwrap();
    }
    s.push_str("/master");
    s.encode_utf16().chain([0]).collect()
}

fn marker_hex(marker: &[u8; 16]) -> String {
    let mut value = String::with_capacity(32);
    for byte in marker {
        use std::fmt::Write;
        write!(value, "{byte:02x}").expect("writing to String");
    }
    value
}

fn parse_master_target(name: &str, prefix: &str) -> Option<[u8; 16]> {
    let marker = name.strip_prefix(prefix)?.strip_suffix("/master")?;
    if marker.len() != 32
        || !marker
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&marker[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn known_master_markers(roots: &[PathBuf], sid: &[u32]) -> Result<HashSet<[u8; 16]>, StoreError> {
    if roots.is_empty() {
        return Err(StoreError::PermissionDenied);
    }
    let mut markers = HashSet::new();
    for root in roots {
        let guards = guard_path(root, sid, false)?;
        let backend = Windows {
            root: root.clone(),
            guards,
            sid: sid.to_vec(),
            target: Vec::new(),
        };
        let bytes = backend.read_file("key-id", 16)?;
        let marker = bytes.try_into().map_err(|_| StoreError::IntegrityFailed)?;
        markers.insert(marker);
    }
    Ok(markers)
}

fn enumerate_master_markers(prefix: &str) -> Result<Vec<[u8; 16]>, StoreError> {
    unsafe {
        let mut count = 0u32;
        let mut credentials = null_mut();
        let filter: Vec<_> = format!("{prefix}*").encode_utf16().chain([0]).collect();
        if CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut credentials) == 0 {
            let error = GetLastError();
            return if error == ERROR_NOT_FOUND {
                Ok(Vec::new())
            } else if error == ERROR_ACCESS_DENIED {
                Err(StoreError::PermissionDenied)
            } else {
                Err(StoreError::Io)
            };
        }
        let entries = std::slice::from_raw_parts(credentials, count as usize);
        let mut markers = Vec::new();
        for entry in entries {
            if entry.is_null() {
                continue;
            }
            let credential = &**entry;
            if !credential.TargetName.is_null() {
                let target = credential.TargetName;
                let mut length = 0;
                while *target.add(length) != 0 {
                    length += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(target, length));
                if let Some(marker) = parse_master_target(&name, prefix) {
                    markers.push(marker);
                }
            }
            clear_credential_blob(credential);
        }
        CredFree(credentials.cast());
        markers.sort_unstable();
        markers.dedup();
        Ok(markers)
    }
}

fn diagnose_orphan_master_keys_locked(
    roots: &[PathBuf],
    prefix: &str,
    sid: &[u32],
) -> Result<Vec<OrphanedMasterKey>, StoreError> {
    let active = known_master_markers(roots, sid)?;
    Ok(enumerate_master_markers(prefix)?
        .into_iter()
        .filter(|marker| !active.contains(marker))
        .map(|marker| OrphanedMasterKey { marker })
        .collect())
}

pub(crate) fn diagnose_orphan_master_keys_with_prefix(
    roots: &[PathBuf],
    prefix: &str,
) -> Result<Vec<OrphanedMasterKey>, StoreError> {
    let _guard = credential_manager_guard()?;
    let sid = identity()?;
    diagnose_orphan_master_keys_locked(roots, prefix, &sid)
}

pub(crate) fn cleanup_orphan_master_key_with_prefix(
    candidate: &OrphanedMasterKey,
    roots: &[PathBuf],
    confirmed_by_user: bool,
    prefix: &str,
) -> Result<(), StoreError> {
    if !confirmed_by_user {
        return Err(StoreError::PermissionDenied);
    }
    let _guard = credential_manager_guard()?;
    let sid = identity()?;
    if !diagnose_orphan_master_keys_locked(roots, prefix, &sid)?.contains(candidate) {
        return Err(StoreError::PermissionDenied);
    }
    let target = target_with_prefix(&candidate.marker, prefix);
    match delete_credential_locked(&target) {
        Ok(()) => Ok(()),
        Err(ERROR_NOT_FOUND) => Err(StoreError::KeyUnavailable),
        Err(_) => Err(StoreError::CommitUnknown),
    }
}

impl Backend for Windows {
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
        self.read_file(&version.name(), MAX_VAULT + 29)
    }
    fn persist_version(&self, version: VaultVersion, bytes: &[u8]) -> Result<(), StoreError> {
        let name = version.name();
        let pending = format!("{name}.pending");
        self.write_new(&pending, bytes)?;
        self.check()?;
        // Never replace an existing immutable version, including on retries.
        unsafe {
            if MoveFileExW(
                wide(&self.root.join(pending))?.as_ptr(),
                wide(&self.root.join(name))?.as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            ) == 0
            {
                return Err(StoreError::CommitUnknown);
            }
        }
        Ok(())
    }
}
