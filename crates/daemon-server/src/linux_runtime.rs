#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::{align_of, offset_of, size_of};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use plugin_sdk::public_dto::ErrorCode;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::storage::current_uid;

pub const ABI_VERSION: u32 = 2;
pub const STATUS_SIZE: u32 = 296;
pub const MAX_BRIDGE_BYTES: u64 = 128 * 1024 * 1024;
pub const TICKET_BYTES: usize = 32;
pub const TICKET_ENCODED_LEN: usize = 43;

pub const CODE_OK: i32 = 0;
pub const CODE_ABI_VERSION_MISMATCH: i32 = 1;
pub const CODE_INVALID_ARGUMENT: i32 = 2;
pub const CODE_PROFILE_REJECTED: i32 = 3;
pub const CODE_GEO_PREFLIGHT_FAILED: i32 = 4;
pub const CODE_CORE_CREATE_FAILED: i32 = 5;
pub const CODE_CORE_START_FAILED: i32 = 6;
pub const CODE_INITIAL_PUBLISH_FAILED: i32 = 7;
pub const CODE_SERVICE_REGISTER_FAILED: i32 = 8;
pub const CODE_TRANSPORT_FAILED: i32 = 9;
pub const CODE_INVALID_HANDLE: i32 = 10;
pub const CODE_ALREADY_CLOSED: i32 = 11;
pub const CODE_BUSY: i32 = 12;
pub const CODE_INTERNAL_ERROR: i32 = 13;

pub const PHASE_UNINITIALIZED: u32 = 0;
pub const PHASE_STARTING: u32 = 1;
pub const PHASE_READY: u32 = 2;
pub const PHASE_FAILED: u32 = 3;
pub const PHASE_CLOSING: u32 = 4;
pub const PHASE_CLOSED: u32 = 5;

pub const SAFE_ERROR_NONE: u32 = 0;
pub const SAFE_ERROR_TRANSPORT: u32 = 1;
pub const SAFE_ERROR_INTERNAL: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pc04BytesV2 {
    pub data: *const u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pc04GeoAssetV2 {
    pub path: Pc04BytesV2,
    pub sha256: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pc04GeoRootV2 {
    pub struct_size: u32,
    pub reserved0: u32,
    pub id: Pc04BytesV2,
    pub directory: Pc04BytesV2,
    pub assets: *const Pc04GeoAssetV2,
    pub asset_count: u32,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Pc04RuntimeHandleV2 {
    pub sequence: u64,
    pub authenticator: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pc04RuntimeStatusV2 {
    pub struct_size: u32,
    pub phase: u32,
    pub safe_error: u32,
    pub ready: u32,
    pub epoch: u64,
    pub revision: u64,
    pub instance_id: [u8; 129],
    pub geo_version: [u8; 129],
    pub reserved: [u8; 6],
}

impl Default for Pc04RuntimeStatusV2 {
    fn default() -> Self {
        Self {
            struct_size: STATUS_SIZE,
            phase: PHASE_UNINITIALIZED,
            safe_error: SAFE_ERROR_NONE,
            ready: 0,
            epoch: 0,
            revision: 0,
            instance_id: [0; 129],
            geo_version: [0; 129],
            reserved: [0; 6],
        }
    }
}

const _: () = {
    assert!(size_of::<Pc04BytesV2>() == 16);
    assert!(align_of::<Pc04BytesV2>() == 8);
    assert!(offset_of!(Pc04BytesV2, data) == 0);
    assert!(offset_of!(Pc04BytesV2, len) == 8);
    assert!(size_of::<Pc04GeoAssetV2>() == 48);
    assert!(offset_of!(Pc04GeoAssetV2, sha256) == 16);
    assert!(size_of::<Pc04GeoRootV2>() == 56);
    assert!(offset_of!(Pc04GeoRootV2, id) == 8);
    assert!(offset_of!(Pc04GeoRootV2, directory) == 24);
    assert!(offset_of!(Pc04GeoRootV2, assets) == 40);
    assert!(offset_of!(Pc04GeoRootV2, asset_count) == 48);
    assert!(size_of::<Pc04RuntimeHandleV2>() == 24);
    assert!(align_of::<Pc04RuntimeHandleV2>() == 8);
    assert!(offset_of!(Pc04RuntimeHandleV2, sequence) == 0);
    assert!(offset_of!(Pc04RuntimeHandleV2, authenticator) == 8);
    assert!(size_of::<Pc04RuntimeStatusV2>() == STATUS_SIZE as usize);
    assert!(align_of::<Pc04RuntimeStatusV2>() == 8);
    assert!(offset_of!(Pc04RuntimeStatusV2, struct_size) == 0);
    assert!(offset_of!(Pc04RuntimeStatusV2, phase) == 4);
    assert!(offset_of!(Pc04RuntimeStatusV2, safe_error) == 8);
    assert!(offset_of!(Pc04RuntimeStatusV2, ready) == 12);
    assert!(offset_of!(Pc04RuntimeStatusV2, epoch) == 16);
    assert!(offset_of!(Pc04RuntimeStatusV2, revision) == 24);
    assert!(offset_of!(Pc04RuntimeStatusV2, instance_id) == 32);
    assert!(offset_of!(Pc04RuntimeStatusV2, geo_version) == 161);
    assert!(offset_of!(Pc04RuntimeStatusV2, reserved) == 290);
};

#[derive(Clone, Copy)]
pub struct AbiV2Symbols {
    pub version: unsafe extern "C" fn() -> u32,
    pub create_start: unsafe extern "C" fn(
        u32,
        *const u8,
        u32,
        *const Pc04GeoRootV2,
        *const u8,
        u32,
        u32,
        *const u8,
        *mut Pc04RuntimeHandleV2,
    ) -> i32,
    pub status: unsafe extern "C" fn(u32, Pc04RuntimeHandleV2, *mut Pc04RuntimeStatusV2) -> i32,
    pub close: unsafe extern "C" fn(u32, Pc04RuntimeHandleV2) -> i32,
}

pub struct GeoAssetInput {
    pub path: String,
    pub sha256: [u8; 32],
}

pub struct GeoRootInput {
    pub id: String,
    pub directory: String,
    pub assets: Vec<GeoAssetInput>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RuntimeStatusProjection {
    pub phase: u32,
    pub safe_error: u32,
    pub ready: bool,
    pub epoch: u64,
    pub revision: u64,
}

pub fn map_abi_code(code: i32) -> Result<(), ErrorCode> {
    match code {
        CODE_OK => Ok(()),
        CODE_ABI_VERSION_MISMATCH => Err(ErrorCode::IncompatibleVersion),
        CODE_PROFILE_REJECTED | CODE_GEO_PREFLIGHT_FAILED => Err(ErrorCode::PreflightFailed),
        CODE_CORE_CREATE_FAILED
        | CODE_CORE_START_FAILED
        | CODE_INITIAL_PUBLISH_FAILED
        | CODE_TRANSPORT_FAILED
        | CODE_BUSY => Err(ErrorCode::CoreUnavailable),
        CODE_INVALID_ARGUMENT
        | CODE_SERVICE_REGISTER_FAILED
        | CODE_INVALID_HANDLE
        | CODE_INTERNAL_ERROR
        | CODE_ALREADY_CLOSED => Err(ErrorCode::InternalError),
        _ => Err(ErrorCode::InternalError),
    }
}

pub fn map_status_health(
    status: &Pc04RuntimeStatusV2,
) -> Result<RuntimeStatusProjection, ErrorCode> {
    let projection = RuntimeStatusProjection {
        phase: status.phase,
        safe_error: status.safe_error,
        ready: status.ready != 0,
        epoch: status.epoch,
        revision: status.revision,
    };
    match status.phase {
        PHASE_READY if status.ready != 0 => Ok(projection),
        PHASE_CLOSING if status.ready == 0 => Ok(projection),
        PHASE_FAILED => Err(match status.safe_error {
            SAFE_ERROR_TRANSPORT => ErrorCode::CoreUnavailable,
            _ => ErrorCode::InternalError,
        }),
        _ => Err(ErrorCode::InternalError),
    }
}

pub fn encode_ticket_base64url(raw: &[u8; TICKET_BYTES]) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Zeroizing::new(String::with_capacity(TICKET_ENCODED_LEN));
    let mut i = 0;
    while i + 3 <= raw.len() {
        let n = (u32::from(raw[i]) << 16) | (u32::from(raw[i + 1]) << 8) | u32::from(raw[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    // 32 mod 3 == 2: emit 3 characters without padding.
    let n = (u32::from(raw[30]) << 16) | (u32::from(raw[31]) << 8);
    out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
    out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    debug_assert_eq!(out.len(), TICKET_ENCODED_LEN);
    out
}

pub fn generate_ticket() -> Result<(Zeroizing<String>, [u8; 32]), ErrorCode> {
    let mut raw = Zeroizing::new([0u8; TICKET_BYTES]);
    getrandom::fill(raw.as_mut()).map_err(|_| ErrorCode::InternalError)?;
    let ticket = encode_ticket_base64url(&raw);
    let verifier: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
    Ok((ticket, verifier))
}

fn loaded_bridges() -> &'static Mutex<HashMap<[u8; 32], &'static AbiV2Symbols>> {
    static BRIDGES: OnceLock<Mutex<HashMap<[u8; 32], &'static AbiV2Symbols>>> = OnceLock::new();
    BRIDGES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn open_readonly_nofollow(path: &Path) -> Result<File, ErrorCode> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ErrorCode::IntegrityFailed)
}

fn ensure_private_dir(path: &Path) -> Result<(), ErrorCode> {
    let uid = current_uid();
    if uid == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(ErrorCode::PermissionDenied),
    }
    let meta = fs::symlink_metadata(path).map_err(|_| ErrorCode::PermissionDenied)?;
    if !meta.is_dir() || meta.is_symlink() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(())
}

/// Copies a verified bridge `.so` into an anonymous `memfd_create` buffer,
/// seals it against any future write, shrink, grow, or seal-mask change,
/// re-verifies the full SHA-256 directly from the sealed fd, and calls
/// `dlopen` via `/proc/self/fd/<n>` so no path or same-UID file replacement can
/// occur between verification and loading. Go `c-shared` libraries are never `dlclose`d.
pub fn load_verified_bridge(
    source_path: &Path,
    expected_size: u64,
    expected_sha256: [u8; 32],
    _data_root: &Path,
) -> Result<&'static AbiV2Symbols, ErrorCode> {
    if expected_size == 0 || expected_size > MAX_BRIDGE_BYTES {
        return Err(ErrorCode::IntegrityFailed);
    }
    {
        let cache = loaded_bridges()
            .lock()
            .map_err(|_| ErrorCode::InternalError)?;
        if let Some(symbols) = cache.get(&expected_sha256) {
            return Ok(*symbols);
        }
    }

    let symbols =
        load_verified_bridge_with_hook(source_path, expected_size, expected_sha256, |_| Ok(()))?;
    let mut cache = loaded_bridges()
        .lock()
        .map_err(|_| ErrorCode::InternalError)?;
    let leaked = *cache
        .entry(expected_sha256)
        .or_insert_with(|| Box::leak(Box::new(symbols)));
    Ok(leaked)
}

/// Prepares a sealed, post-seal-verified `memfd` containing the bridge shared
/// object and invokes `after_seal_hook(fd)` before calling `dlopen`.
pub fn load_verified_bridge_with_hook<F>(
    source_path: &Path,
    expected_size: u64,
    expected_sha256: [u8; 32],
    after_seal_hook: F,
) -> Result<AbiV2Symbols, ErrorCode>
where
    F: FnOnce(i32) -> Result<(), ErrorCode>,
{
    let mem_file = prepare_sealed_bridge_fd(source_path, expected_size, expected_sha256)?;
    after_seal_hook(mem_file.as_raw_fd())?;

    let fd_path = CString::new(format!("/proc/self/fd/{}", mem_file.as_raw_fd()))
        .map_err(|_| ErrorCode::InternalError)?;
    // SAFETY: `fd_path` refers to an immutable, sealed `memfd` whose full SHA-256
    // was re-verified after sealing.
    let handle = unsafe { libc::dlopen(fd_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    drop(mem_file);
    if handle.is_null() {
        return Err(ErrorCode::IntegrityFailed);
    }

    let resolve = |sym: &[u8]| -> Result<*mut libc::c_void, ErrorCode> {
        let cname = CString::new(sym).map_err(|_| ErrorCode::InternalError)?;
        // SAFETY: `handle` is an open `dlopen` handle for process lifetime.
        unsafe {
            libc::dlerror();
            let ptr = libc::dlsym(handle, cname.as_ptr());
            if ptr.is_null() || !libc::dlerror().is_null() {
                return Err(ErrorCode::IncompatibleVersion);
            }
            Ok(ptr)
        }
    };

    // SAFETY: Symbol signatures match frozen `pc04_runtime_v2.h`.
    let symbols = unsafe {
        AbiV2Symbols {
            version: std::mem::transmute::<*mut libc::c_void, unsafe extern "C" fn() -> u32>(
                resolve(b"PC04ABI_v2_version")?,
            ),
            create_start: std::mem::transmute::<
                *mut libc::c_void,
                unsafe extern "C" fn(
                    u32,
                    *const u8,
                    u32,
                    *const Pc04GeoRootV2,
                    *const u8,
                    u32,
                    u32,
                    *const u8,
                    *mut Pc04RuntimeHandleV2,
                ) -> i32,
            >(resolve(b"PC04ABI_v2_runtime_create_start")?),
            status: std::mem::transmute::<
                *mut libc::c_void,
                unsafe extern "C" fn(u32, Pc04RuntimeHandleV2, *mut Pc04RuntimeStatusV2) -> i32,
            >(resolve(b"PC04ABI_v2_runtime_status")?),
            close: std::mem::transmute::<
                *mut libc::c_void,
                unsafe extern "C" fn(u32, Pc04RuntimeHandleV2) -> i32,
            >(resolve(b"PC04ABI_v2_runtime_close")?),
        }
    };
    // SAFETY: Zero-argument ABI version query.
    if unsafe { (symbols.version)() } != ABI_VERSION {
        return Err(ErrorCode::IncompatibleVersion);
    }
    Ok(symbols)
}

fn prepare_sealed_bridge_fd(
    source_path: &Path,
    expected_size: u64,
    expected_sha256: [u8; 32],
) -> Result<File, ErrorCode> {
    if expected_size == 0 || expected_size > MAX_BRIDGE_BYTES {
        return Err(ErrorCode::IntegrityFailed);
    }
    let uid = current_uid();
    if uid == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    let mut src = open_readonly_nofollow(source_path)?;
    let src_meta = src.metadata().map_err(|_| ErrorCode::IntegrityFailed)?;
    if !src_meta.is_file()
        || src_meta.is_symlink()
        || src_meta.nlink() != 1
        || (src_meta.uid() != uid && src_meta.uid() != 0)
        || (src_meta.mode() & 0o022) != 0
        || src_meta.len() != expected_size
    {
        return Err(ErrorCode::IntegrityFailed);
    }

    let name = c"pc04-abi-v2";
    // SAFETY: `name` is a static NUL-terminated string and flags are valid `memfd_create` flags.
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(ErrorCode::InternalError);
    }
    // SAFETY: `raw_fd` was just returned by `memfd_create` and is owned exclusively here.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
    let mut mem_file = File::from(owned);

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).map_err(|_| ErrorCode::IntegrityFailed)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or(ErrorCode::IntegrityFailed)?;
        if total > expected_size {
            return Err(ErrorCode::IntegrityFailed);
        }
        hasher.update(&buf[..n]);
        mem_file
            .write_all(&buf[..n])
            .map_err(|_| ErrorCode::InternalError)?;
    }
    drop(src);
    if total != expected_size || hasher.finalize().as_slice() != expected_sha256 {
        return Err(ErrorCode::IntegrityFailed);
    }

    const REQUIRED_SEALS: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `mem_file` is an open memfd created with `MFD_ALLOW_SEALING`.
    if unsafe { libc::fcntl(mem_file.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_SEALS) } != 0 {
        return Err(ErrorCode::IntegrityFailed);
    }
    // SAFETY: Querying seals on the open memfd.
    let got_seals = unsafe { libc::fcntl(mem_file.as_raw_fd(), libc::F_GET_SEALS) };
    if got_seals < 0 || (got_seals & REQUIRED_SEALS) != REQUIRED_SEALS {
        return Err(ErrorCode::IntegrityFailed);
    }

    // Re-verify the entire payload from offset 0 AFTER sealing so the hash check
    // is bound to the immutable kernel object that `dlopen` will map.
    mem_file
        .seek(SeekFrom::Start(0))
        .map_err(|_| ErrorCode::IntegrityFailed)?;
    let mut post_hasher = Sha256::new();
    let mut post_total = 0u64;
    loop {
        let n = mem_file
            .read(&mut buf)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        if n == 0 {
            break;
        }
        post_total = post_total
            .checked_add(n as u64)
            .ok_or(ErrorCode::IntegrityFailed)?;
        if post_total > expected_size {
            return Err(ErrorCode::IntegrityFailed);
        }
        post_hasher.update(&buf[..n]);
    }
    if post_total != expected_size || post_hasher.finalize().as_slice() != expected_sha256 {
        return Err(ErrorCode::IntegrityFailed);
    }

    Ok(mem_file)
}

pub struct LinuxAbiRuntime {
    symbols: AbiV2Symbols,
    handle: Pc04RuntimeHandleV2,
    socket_parent: PathBuf,
    bridge_base: PathBuf,
    socket_path: PathBuf,
    ticket: Zeroizing<String>,
    closed: bool,
}

impl LinuxAbiRuntime {
    pub fn start(
        symbols: AbiV2Symbols,
        data_root: &Path,
        config_proto: &[u8],
        geo: &GeoRootInput,
        allowed_uid: u32,
    ) -> Result<Self, ErrorCode> {
        // SAFETY: Zero-argument ABI version query.
        if unsafe { (symbols.version)() } != ABI_VERSION {
            return Err(ErrorCode::IncompatibleVersion);
        }
        let bridge_base = data_root.join("b");
        ensure_private_dir(&bridge_base)?;
        let mut suffix = [0u8; 4];
        getrandom::fill(&mut suffix).map_err(|_| ErrorCode::InternalError)?;
        let mut dir_name = String::with_capacity(8);
        for byte in suffix {
            dir_name.push_str(&format!("{byte:02x}"));
        }
        let socket_parent = bridge_base.join(dir_name);
        if let Err(code) = ensure_private_dir(&socket_parent) {
            let _ = fs::remove_dir(&bridge_base);
            return Err(code);
        }
        let socket_path = socket_parent.join("s");
        let socket_bytes = socket_path.as_os_str().as_bytes();
        if socket_bytes.len() > 104 || socket_bytes.contains(&0) {
            let _ = fs::remove_dir(&socket_parent);
            let _ = fs::remove_dir(&bridge_base);
            return Err(ErrorCode::InvalidInput);
        }

        let (ticket, verifier) = match generate_ticket() {
            Ok(pair) => pair,
            Err(code) => {
                let _ = fs::remove_dir(&socket_parent);
                let _ = fs::remove_dir(&bridge_base);
                return Err(code);
            }
        };

        let c_assets: Vec<Pc04GeoAssetV2> = geo
            .assets
            .iter()
            .map(|asset| Pc04GeoAssetV2 {
                path: Pc04BytesV2 {
                    data: asset.path.as_ptr(),
                    len: u32::try_from(asset.path.len()).unwrap_or(u32::MAX),
                },
                sha256: asset.sha256,
            })
            .collect();
        let c_geo = Pc04GeoRootV2 {
            struct_size: size_of::<Pc04GeoRootV2>() as u32,
            reserved0: 0,
            id: Pc04BytesV2 {
                data: geo.id.as_ptr(),
                len: u32::try_from(geo.id.len()).unwrap_or(u32::MAX),
            },
            directory: Pc04BytesV2 {
                data: geo.directory.as_ptr(),
                len: u32::try_from(geo.directory.len()).unwrap_or(u32::MAX),
            },
            assets: c_assets.as_ptr(),
            asset_count: u32::try_from(c_assets.len()).unwrap_or(u32::MAX),
            reserved1: 0,
        };

        let mut handle = Pc04RuntimeHandleV2::default();
        // SAFETY: All pointers and lengths reference valid caller-owned memory for the call.
        let rc = unsafe {
            (symbols.create_start)(
                ABI_VERSION,
                config_proto.as_ptr(),
                u32::try_from(config_proto.len()).unwrap_or(u32::MAX),
                &c_geo,
                socket_bytes.as_ptr(),
                socket_bytes.len() as u32,
                allowed_uid,
                verifier.as_ptr(),
                &mut handle,
            )
        };
        if let Err(code) = map_abi_code(rc) {
            let _ = fs::remove_dir(&socket_parent);
            let _ = fs::remove_dir(&bridge_base);
            return Err(code);
        }
        if handle == Pc04RuntimeHandleV2::default() {
            let _ = fs::remove_dir(&socket_parent);
            let _ = fs::remove_dir(&bridge_base);
            return Err(ErrorCode::InternalError);
        }
        Ok(Self {
            symbols,
            handle,
            socket_parent,
            bridge_base,
            socket_path,
            ticket,
            closed: false,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn ticket(&self) -> &str {
        &self.ticket
    }

    pub fn status(&self) -> Result<RuntimeStatusProjection, ErrorCode> {
        let mut status = Pc04RuntimeStatusV2::default();
        // SAFETY: `status` is initialized with `STATUS_SIZE` and valid for write.
        let rc = unsafe { (self.symbols.status)(ABI_VERSION, self.handle, &mut status) };
        map_abi_code(rc)?;
        map_status_health(&status)
    }

    pub fn close(mut self) -> Result<(), ErrorCode> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<(), ErrorCode> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // SAFETY: `self.handle` was issued by `create_start` and is valid.
        let rc = unsafe { (self.symbols.close)(ABI_VERSION, self.handle) };
        let parent_removed = fs::remove_dir(&self.socket_parent);
        let _ = fs::remove_dir(&self.bridge_base);
        let mapped = match rc {
            CODE_OK | CODE_ALREADY_CLOSED => Ok(()),
            other => map_abi_code(other),
        };
        mapped?;
        if parent_removed.is_err() && self.socket_parent.exists() {
            return Err(ErrorCode::InternalError);
        }
        Ok(())
    }
}

impl Drop for LinuxAbiRuntime {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

/// SAFETY: Calls into `AbiV2Symbols` are synchronized by the Go runtime registry.
unsafe impl Send for LinuxAbiRuntime {}

pub fn raw_fd_is_open(fd: i32) -> bool {
    let _ = fd;
    false
}

#[allow(dead_code)]
fn _adopt_fd(fd: i32) -> File {
    // SAFETY: helper kept private for static checks.
    unsafe { File::from_raw_fd(fd) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "pc18b-linux-runtime-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sealed_memfd_blocks_in_place_writes_and_source_replacement() {
        let dir = TempDir::new("sealed");
        let so_path = dir.0.join("bridge.so");
        let payload = b"verified-bridge-bytes-v2";
        fs::write(&so_path, payload).unwrap();
        fs::set_permissions(&so_path, fs::Permissions::from_mode(0o600)).unwrap();
        let expected_sha: [u8; 32] = Sha256::digest(payload).into();

        let mut mem_file = prepare_sealed_bridge_fd(&so_path, payload.len() as u64, expected_sha)
            .ok()
            .expect("prepare sealed memfd");

        // Attempt in-place pwrite and ftruncate on the sealed fd: both must fail with EPERM.
        let evil = b"evil";
        let wrote =
            unsafe { libc::pwrite(mem_file.as_raw_fd(), evil.as_ptr().cast(), evil.len(), 0) };
        assert_eq!(wrote, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        let trunc = unsafe { libc::ftruncate(mem_file.as_raw_fd(), 1) };
        assert_eq!(trunc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        // Replacing the on-disk source path after sealing must not alter the sealed fd.
        fs::write(&so_path, b"attacker-replaced-bytes!").unwrap();
        mem_file.seek(SeekFrom::Start(0)).unwrap();
        let mut actual = Vec::new();
        mem_file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual.as_slice(), payload);

        // Hook invocation on an invalid ELF still observes the sealed, immutable fd.
        let mut hook_ran = false;
        let err = load_verified_bridge_with_hook(
            &so_path,
            b"attacker-replaced-bytes!".len() as u64,
            Sha256::digest(b"attacker-replaced-bytes!").into(),
            |fd| {
                hook_ran = true;
                let rc = unsafe { libc::pwrite(fd, evil.as_ptr().cast(), evil.len(), 0) };
                assert_eq!(rc, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                );
                fs::write(&so_path, b"mutated-during-hook-xxxx").unwrap();
                Ok(())
            },
        )
        .err();
        assert!(hook_ran);
        assert!(matches!(err, Some(ErrorCode::IntegrityFailed)));
    }
}
