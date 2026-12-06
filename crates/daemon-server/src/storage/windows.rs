use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;

use plugin_sdk::public_dto::ErrorCode;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_EXISTS, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, GetAce, GetKernelObjectSecurity,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, GetDriveTypeW, GetFileInformationByHandle, GetFileType,
    READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use crate::contract::Peer;
use crate::ipc::windows::{local_peer, sid_string, with_security_attributes};

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

pub(super) fn open_root(path: &Path) -> Result<(PathBuf, String, Vec<File>), ErrorCode> {
    let Peer::Windows { sid, .. } = local_peer()?;
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(ErrorCode::InvalidInput);
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || components.next() != Some(Component::RootDir) {
        return Err(ErrorCode::InvalidInput);
    }
    let mut current = PathBuf::from(prefix.as_os_str());
    current.push("\\");
    // Secure-store also requires a fixed local drive, never an SMB/device path.
    if unsafe { GetDriveTypeW(wide(&current)?.as_ptr()) } != 3 {
        return Err(ErrorCode::UnsupportedCapability);
    }
    let mut guards = vec![check_directory(&current, &sid, false)?];
    let mut components = components.peekable();
    while let Some(Component::Normal(name)) = components.next() {
        let text = name.to_str().ok_or(ErrorCode::InvalidInput)?;
        if text.contains(':') || text.ends_with(['.', ' ']) {
            return Err(ErrorCode::InvalidInput);
        }
        current.push(name);
        let last = components.peek().is_none();
        if last {
            let path = wide(&current)?;
            let created =
                with_security_attributes(&format!("O:{sid}D:P(A;OICI;FA;;;{sid})"), |attributes| {
                    if unsafe { CreateDirectoryW(path.as_ptr(), attributes) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            if created.is_err_and(|e| e.kind() != io::ErrorKind::AlreadyExists) {
                return Err(ErrorCode::PermissionDenied);
            }
        }
        guards.push(check_directory(&current, &sid, last)?);
    }
    let canonical = fs::canonicalize(path).map_err(|_| ErrorCode::PermissionDenied)?;
    let canonical = canonical
        .to_str()
        .and_then(|path| path.strip_prefix(r"\\?\"))
        .ok_or(ErrorCode::PermissionDenied)?;
    Ok((PathBuf::from(canonical), sid, guards))
}

fn wide(path: &Path) -> Result<Vec<u16>, ErrorCode> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(ErrorCode::InvalidInput);
    }
    wide.push(0);
    Ok(wide)
}

fn check_directory(path: &Path, sid: &str, root: bool) -> Result<File, ErrorCode> {
    // Hold each directory without delete sharing so another principal cannot
    // substitute an ancestor after the owner/DACL and reparse checks.
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| ErrorCode::PermissionDenied)?;
    let meta = file.metadata().map_err(|_| ErrorCode::PermissionDenied)?;
    if !meta.is_dir() || super::is_link(&meta) {
        return Err(ErrorCode::PermissionDenied);
    }
    verify_handle_security(file.as_raw_handle(), sid, true, root)?;
    Ok(file)
}

pub(super) fn open_and_verify_lock(lock_path: &Path, sid: &str) -> Result<File, ErrorCode> {
    let wide_path = wide(lock_path)?;
    let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)");
    let created = with_security_attributes(&sddl, |attributes| unsafe {
        let handle = CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(File::from_raw_handle(handle))
        }
    });
    let file = match created {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::AlreadyExists
                || err.raw_os_error() == Some(ERROR_FILE_EXISTS as i32) =>
        {
            OpenOptions::new()
                .access_mode(GENERIC_READ | GENERIC_WRITE | READ_CONTROL)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(lock_path)
                .map_err(|_| ErrorCode::PermissionDenied)?
        }
        Err(_) => return Err(ErrorCode::PermissionDenied),
    };
    let info = file_info(file.as_raw_handle())?;
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(ErrorCode::PermissionDenied);
    }
    verify_handle_security(file.as_raw_handle(), sid, false, true)?;
    Ok(file)
}

pub(super) fn verify_lock_identity(lock_path: &Path, locked: &File) -> Result<(), ErrorCode> {
    let locked_info = file_info(locked.as_raw_handle())?;
    let reopened = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(lock_path)
        .map_err(|_| ErrorCode::PermissionDenied)?;
    let reopened_info = file_info(reopened.as_raw_handle())?;
    if (reopened_info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
        != 0
        || reopened_info.nNumberOfLinks != 1
        || reopened_info.dwVolumeSerialNumber != locked_info.dwVolumeSerialNumber
        || reopened_info.nFileIndexHigh != locked_info.nFileIndexHigh
        || reopened_info.nFileIndexLow != locked_info.nFileIndexLow
    {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(())
}

fn file_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, ErrorCode> {
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(ErrorCode::PermissionDenied);
    }
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    if unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) } == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(unsafe { info.assume_init() })
}

fn verify_handle_security(
    handle: HANDLE,
    sid: &str,
    is_dir: bool,
    strict_owner_and_aces: bool,
) -> Result<(), ErrorCode> {
    let flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0;
    // Windows validates the security descriptor and ACE offsets returned for the handle.
    unsafe {
        GetKernelObjectSecurity(handle, flags, null_mut(), 0, &mut needed);
        if needed == 0 || needed > 131_072 {
            return Err(ErrorCode::PermissionDenied);
        }
        let mut bytes = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let descriptor = bytes.as_mut_ptr().cast();
        if GetKernelObjectSecurity(handle, flags, descriptor, needed, &mut needed) == 0 {
            return Err(ErrorCode::PermissionDenied);
        }
        let trusted = |principal: &str| {
            principal == sid
                || matches!(principal, "S-1-5-18" | "S-1-5-32-544")
                || (is_dir && !strict_owner_and_aces && principal == TRUSTED_INSTALLER)
        };
        let mut owner = null_mut();
        let mut defaulted = 0;
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) == 0
            || !trusted(&sid_string(owner)?)
            || (is_dir && strict_owner_and_aces && sid_string(owner)? != sid)
        {
            return Err(ErrorCode::PermissionDenied);
        }
        let mut present = 0;
        let mut acl = null_mut();
        if GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) == 0
            || present == 0
            || acl.is_null()
        {
            return Err(ErrorCode::PermissionDenied);
        }
        for i in 0..u32::from((*acl).AceCount) {
            let mut entry = null_mut();
            if GetAce(acl, i, &mut entry) == 0 {
                return Err(ErrorCode::PermissionDenied);
            }
            let header = &*entry.cast::<ACE_HEADER>();
            if ((is_dir && !strict_owner_and_aces) && header.AceFlags & INHERIT_ONLY_ACE as u8 != 0)
                || header.AceType == 1
            {
                continue;
            }
            if header.AceType != 0 || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(ErrorCode::PermissionDenied);
            }
            let entry = &*entry.cast::<ACCESS_ALLOWED_ACE>();
            let mutating = GENERIC_ALL
                | GENERIC_WRITE
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | FILE_WRITE_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | FILE_DELETE_CHILD;
            if ((is_dir && strict_owner_and_aces) || entry.Mask & mutating != 0)
                && !trusted(&sid_string((&raw const entry.SidStart).cast_mut().cast())?)
            {
                return Err(ErrorCode::PermissionDenied);
            }
        }
    }
    Ok(())
}
