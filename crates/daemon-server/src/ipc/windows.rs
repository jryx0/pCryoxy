use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use plugin_sdk::public_dto::ErrorCode;
use sha2::{Digest, Sha256};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, TokenLogonSid, TokenSessionId, TokenUser,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientSessionId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::WriterGuard;
use crate::contract::{Peer, TransportEvidence};

pub(super) type Address = PathBuf;
pub(super) type Stream = NamedPipeServer;

pub(super) fn address(writer: &WriterGuard) -> Address {
    let path = writer.paths().root;
    let digest = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes());
    PathBuf::from(format!(r"\\.\pipe\pcryoxy-daemon-{digest:x}"))
}

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // Token owns the handle returned by Open*Token.
        unsafe { CloseHandle(self.0) };
    }
}

struct LocalAllocation(*mut std::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // Conversion APIs return LocalAlloc memory.
        unsafe { LocalFree(self.0) };
    }
}

struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        // Never allow this executor thread to run other tasks while impersonating.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

pub(crate) fn local_peer() -> Result<Peer, ErrorCode> {
    token_peer(&process_token()?)
}

fn process_token() -> Result<Token, ErrorCode> {
    let mut handle = null_mut();
    // Pseudo process handle is not owned; the output token is owned on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(Token(handle))
}

pub(super) fn evidence(stream: &Stream) -> Result<TransportEvidence, ErrorCode> {
    let pipe = stream.as_raw_handle();
    let mut pipe_session = 0;
    // Query the connected pipe directly, not a separately opened process/PID.
    if unsafe { GetNamedPipeClientSessionId(pipe, &mut pipe_session) } == 0
        || unsafe { ImpersonateNamedPipeClient(pipe) } == 0
    {
        return Err(ErrorCode::PermissionDenied);
    }
    let impersonation = Impersonation;
    let mut handle = null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut handle) };
    drop(impersonation);
    if opened == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    let peer = token_peer(&Token(handle))?;
    if !matches!(&peer, Peer::Windows { session, .. } if *session == pipe_session) {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(TransportEvidence(peer))
}

fn token_peer(token: &Token) -> Result<Peer, ErrorCode> {
    let mut needed = 0;
    let mut session: u32 = 0;
    // All buffers below have their Win32 types' alignment and required length.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenSessionId,
            (&raw mut session).cast(),
            4,
            &mut needed,
        )
    } == 0
    {
        return Err(ErrorCode::PermissionDenied);
    }
    let buf = token_info::<TOKEN_USER>(token, TokenUser)?;
    let user = unsafe { buf[0].assume_init_ref() };
    let sid = unsafe { sid_string(user.User.Sid) }?;
    Ok(Peer::Windows { sid, session })
}

fn token_info<T>(
    token: &Token,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<Vec<MaybeUninit<T>>, ErrorCode> {
    let mut needed = 0;
    unsafe { GetTokenInformation(token.0, class, null_mut(), 0, &mut needed) };
    let size = needed as usize;
    if !(size_of::<T>()..=4096).contains(&size) {
        return Err(ErrorCode::PermissionDenied);
    }
    let mut buf: Vec<MaybeUninit<T>> = Vec::with_capacity(size.div_ceil(size_of::<T>()));
    buf.resize_with(size.div_ceil(size_of::<T>()), MaybeUninit::uninit);
    if unsafe { GetTokenInformation(token.0, class, buf.as_mut_ptr().cast(), needed, &mut needed) }
        == 0
    {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(buf)
}

pub(crate) unsafe fn sid_string(sid: PSID) -> Result<String, ErrorCode> {
    let mut wide = null_mut();
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    let _allocation = LocalAllocation(wide.cast());
    // Successful SID conversion returns a nul-terminated UTF-16 allocation.
    (0..256)
        .find(|offset| unsafe { *wide.add(*offset) } == 0)
        .and_then(|len| String::from_utf16(unsafe { std::slice::from_raw_parts(wide, len) }).ok())
        .ok_or(ErrorCode::PermissionDenied)
}

pub(super) struct Listener {
    server: NamedPipeServer,
    address: Address,
    sid: String,
}

impl Listener {
    pub(super) async fn bind(address: Address) -> Result<Self, ErrorCode> {
        // A logon SID also excludes another logon of the same account from
        // connecting or adding pipe instances in that account's name.
        let token = process_token()?;
        let logon = token_info::<TOKEN_GROUPS>(&token, TokenLogonSid)?;
        let groups = unsafe { logon[0].assume_init_ref() };
        if groups.GroupCount != 1 {
            return Err(ErrorCode::PermissionDenied);
        }
        let sid = unsafe { sid_string(groups.Groups[0].Sid) }?;
        let server = create_pipe(&address, &sid, true).map_err(|_| ErrorCode::PermissionDenied)?;
        Ok(Self {
            server,
            address,
            sid,
        })
    }

    pub(super) async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            match self.server.connect().await {
                Ok(()) => {
                    let next = create_pipe(&self.address, &self.sid, false)?;
                    return Ok(std::mem::replace(&mut self.server, next));
                }
                Err(error) if should_rebuild_on_accept_error(&error) => {
                    self.server = create_pipe(&self.address, &self.sid, false)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn release(self) -> Result<(), ErrorCode> {
        drop(self);
        Ok(())
    }
}

pub(crate) fn should_rebuild_on_accept_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::BrokenPipe
        || error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NO_DATA as i32)
}

fn create_pipe(address: &Path, sid: &str, first: bool) -> io::Result<Stream> {
    with_security_attributes(&format!("D:P(A;;GA;;;{sid})"), |attributes| {
        // CreateNamedPipe copies the descriptor while the attributes are live.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(address, attributes.cast())
        }
    })
}

pub(crate) fn with_security_attributes<T>(
    sddl: &str,
    use_attributes: impl FnOnce(*mut SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SDDL contains only a SID formatted by Windows, and stays live for conversion.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(descriptor);
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    use_attributes(&raw mut attributes)
}
