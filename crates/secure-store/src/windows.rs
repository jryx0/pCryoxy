//! Windows 10+/Server 2016+ (the locked Rust MSVC target's baseline).
//! Only local fixed ACL-capable volumes and dedicated account identities.
//! All ancestors are held without delete sharing, and reparse points are refused.
//! Same-account hostile processes and administrators are not a sandbox boundary.
use crate::{
    Backend, CredentialId, MAX_VAULT, StoreError, VaultVersion, decrypt, encrypt, io_error,
    keyed_id,
};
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
        let path = path.as_ref();
        let sid = identity()?;
        let guards = guard_path(path, &sid, true)?;
        let mut marker = [0u8; 16];
        getrandom::fill(&mut marker).map_err(|_| StoreError::KeyUnavailable)?;
        let target = target(&marker);
        let backend = Self {
            root: path.to_owned(),
            guards,
            sid,
            target,
        };
        // Directory creation owns initialization; no competing opener can provision a key.
        unsafe {
            let mut old = null_mut();
            if CredReadW(backend.target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut old) != 0 {
                CredFree(old.cast());
                return Err(StoreError::AlreadyExists);
            }
            if GetLastError() != ERROR_NOT_FOUND {
                return Err(StoreError::KeyUnavailable);
            }
        }
        // Publish the recovery identity before provisioning. Never roll back
        // with CredDeleteW: concurrent deletion of a different target was
        // observed to lose a newly written target on the acceptance host.
        // A failed initialization stays unusable and is never reprovisioned.
        backend.write_new("key-id", &marker)?;
        let mut key = Zeroizing::new([0u8; 64]);
        getrandom::fill(key.as_mut()).map_err(|_| StoreError::KeyUnavailable)?;
        unsafe {
            let credential = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: backend.target.as_ptr().cast_mut(),
                CredentialBlobSize: 64,
                CredentialBlob: key.as_mut_ptr(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                ..zeroed()
            };
            if CredWriteW(&credential, 0) == 0 {
                #[cfg(test)]
                eprintln!("pc03-native write_error={}", GetLastError());
                return Err(StoreError::CommitUnknown);
            }
        }
        let _ = backend.key().map_err(|_| StoreError::CommitUnknown)?;
        Ok(backend)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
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
        backend.target = target(&marker);
        let _ = backend.key()?;
        Ok(backend)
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
        unsafe {
            let mut p = null_mut();
            if CredReadW(self.target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 {
                #[cfg(test)]
                eprintln!("pc03-native read_error={}", GetLastError());
                return Err(StoreError::KeyUnavailable);
            }
            let credential = &*p;
            let mut result = Zeroizing::new([0u8; 64]);
            let valid = credential.Type == CRED_TYPE_GENERIC
                && credential.Persist == CRED_PERSIST_LOCAL_MACHINE
                && credential.CredentialBlobSize == 64
                && !credential.CredentialBlob.is_null();
            if valid {
                let bytes = std::slice::from_raw_parts_mut(credential.CredentialBlob, 64);
                result.copy_from_slice(bytes);
                bytes.zeroize();
            }
            CredFree(p.cast());
            if valid {
                Ok(result)
            } else {
                Err(StoreError::KeyUnavailable)
            }
        }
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
        let mut file = open_handle(&self.root.join(name), false, Some(&self.sid), true)?;
        check_acl(&file, &self.sid)?;
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)
    }
    #[cfg(test)]
    pub(crate) fn remove_test_key(&self) -> Result<(), StoreError> {
        unsafe {
            let deleted = CredDeleteW(self.target.as_ptr(), CRED_TYPE_GENERIC, 0);
            let error = GetLastError();
            if deleted != 0 {
                Ok(())
            } else if error == ERROR_NOT_FOUND {
                Err(StoreError::KeyUnavailable)
            } else {
                Err(StoreError::Io)
            }
        }
    }
}
fn target(marker: &[u8; 16]) -> Vec<u16> {
    let mut s = String::from("pCryoxy/v1/");
    for byte in marker {
        use std::fmt::Write;
        write!(s, "{byte:02x}").unwrap();
    }
    s.push_str("/master");
    s.encode_utf16().chain([0]).collect()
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
