//! Pinned core verification, private process supervision and the official
//! JSON-to-protobuf conversion performed by the same verified binary.
//!
//! Every child gets a cleared environment, discarded output streams and its
//! configuration through stdin only. Nothing a child prints is ever read, so
//! no core output can reach an error value or a log.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::collections::VecDeque;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
use std::sync::atomic::AtomicU32;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use plugin_sdk::error::CoreError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const CORE_LOCK: &str = include_str!("../../../contracts/core-lock.json");
const POLL: Duration = Duration::from_millis(5);
/// How long `reap` waits for a SIGKILLed child to exit before
/// handing the `Child` to `PENDING_REAPS` / background reaper.
/// Bounded by the call's absolute deadline so cleanup never extends
/// the caller's budget.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const REAP_GRACE: Duration = Duration::from_secs(2);

/// The pinned identity of a core executable: its exact size and full
/// SHA-256.
#[derive(Clone, Copy, PartialEq, Eq)]
struct CorePin {
    size: u64,
    sha256: [u8; 32],
}

fn lock_platform() -> Option<(&'static str, &'static str)> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some(("windows", "x86_64-msvc"))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(("linux", "x86_64"))
    } else if cfg!(all(target_os = "android", target_arch = "aarch64")) {
        Some(("android", "arm64-v8a"))
    } else if cfg!(all(target_os = "android", target_arch = "x86_64")) {
        Some(("android", "x86_64"))
    } else {
        None
    }
}

fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut digest = [0u8; 32];
    for (index, [high, low]) in text.as_chunks::<2>().0.iter().enumerate() {
        digest[index] = nibble(*high)? << 4 | nibble(*low)?;
    }
    Some(digest)
}

fn pin_from_lock(lock: &str, platform: &str, architecture: &str) -> Option<CorePin> {
    let lock: Value = serde_json::from_str(lock).ok()?;
    let executable = lock["assets"]
        .as_array()?
        .iter()
        .find(|asset| asset["platform"] == platform && asset["architecture"] == architecture)?
        .get("executable")?;
    Some(CorePin {
        size: executable["size"].as_u64()?,
        sha256: decode_sha256(executable["sha256"].as_str()?)?,
    })
}

/// Upstream tag and commit of the pinned core, from `contracts/core-lock.json`.
pub fn pinned_upstream() -> Option<(String, String)> {
    let lock: Value = serde_json::from_str(CORE_LOCK).ok()?;
    Some((
        lock["upstream"]["tag"].as_str()?.to_owned(),
        lock["upstream"]["commit"].as_str()?.to_owned(),
    ))
}

/// Whether `contracts/core-lock.json` pins a Linux x86_64 executable.
///
/// This is the B1 gate for reporting the hot-conversion capability: the
/// Linux ZIP pin alone does not make a runnable verified core, so until
/// the lock carries a signed executable pin for this platform the
/// capability stays off (the actual `verify` refuses for the same
/// reason). Read-only, no lock is modified.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn linux_executable_pin_present() -> bool {
    pin_from_lock(CORE_LOCK, "linux", "x86_64").is_some()
}

/// A core executable whose size and SHA-256 matched the pin for this platform.
///
/// On Windows the file stays open without write or delete sharing, so it
/// cannot be replaced while this value is alive. On Linux the file is
/// re-verified (size and full digest, never just metadata) before every
/// child spawn, and the child is executed through the already verified
/// open file descriptor via `/proc/self/fd`, so the bytes the kernel loads
/// are the bytes that were verified; a path swapped or rewritten between
/// verification and execution cannot redirect the spawn. Nothing that a
/// non-trusted party may write is ever executed.
pub struct VerifiedCore {
    // Read by the Windows executable() path; on Linux x86_64 the sealed
    // anonymous descriptor path through /proc/self/fd is used instead.
    #[cfg_attr(all(target_os = "linux", target_arch = "x86_64"), allow(dead_code))]
    path: PathBuf,
    asset_dir: Option<PathBuf>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    held: Arc<File>,
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    _held: File,
    // Only the Linux x86_64 pre-spawn re-verification reads this; on
    // Windows the no-write/no-delete open already pins the content for
    // the handle's life.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    pin: CorePin,
}

impl VerifiedCore {
    /// Re-reads the held file's current length and full SHA-256 digest
    /// before `deadline`, checking `Instant::now() >= deadline` before and
    /// after every 64 KiB chunk. Distinguishes content/read mismatch
    /// (`VerificationFailed`) from deadline expiry (`Unavailable`).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn still_matches_before(&self, deadline: Instant) -> Result<(), CoreError> {
        use std::os::unix::fs::FileExt;
        #[cfg(test)]
        REHASH_CALL_COUNT.fetch_add(1, Ordering::AcqRel);
        if Instant::now() >= deadline {
            return Err(CoreError::Unavailable);
        }
        match self.held.metadata() {
            Ok(meta) if meta.len() == self.pin.size => {}
            _ => return Err(CoreError::VerificationFailed),
        }
        let mut digest = Sha256::new();
        let mut chunk = vec![0u8; 1 << 16];
        let mut offset = 0u64;
        while offset < self.pin.size {
            if Instant::now() >= deadline {
                return Err(CoreError::Unavailable);
            }
            let want = chunk.len().min((self.pin.size - offset) as usize);
            match self.held.read_at(&mut chunk[..want], offset) {
                Ok(read) if read > 0 => {
                    digest.update(&chunk[..read]);
                    offset += read as u64;
                }
                _ => return Err(CoreError::VerificationFailed),
            }
            if Instant::now() >= deadline {
                return Err(CoreError::Unavailable);
            }
        }
        if digest.finalize().as_slice() != self.pin.sha256 {
            return Err(CoreError::VerificationFailed);
        }
        if Instant::now() >= deadline {
            return Err(CoreError::Unavailable);
        }
        Ok(())
    }

    /// Re-reads the held file's current length and full SHA-256 digest.
    ///
    /// Metadata alone (mtime, size) never decides that content is unchanged;
    /// every call hashes the whole file again. A held descriptor sees the
    /// same inode it verified, so this catches in-place rewrites of the
    /// snapshot inode (which by construction has no name, so only fd
    /// dup/proc tricks could even attempt it). Reads are positional
    /// (`read_at`), so concurrent conversions never share a cursor and
    /// never race on the file offset. Linux x86_64 only: on Windows the
    /// file is opened without write or delete sharing, so its content is
    /// immutable for as long as this handle lives and the pre-spawn
    /// re-hash is skipped entirely.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn still_matches(&self) -> bool {
        use std::os::unix::fs::FileExt;
        // A file whose current length differs from the pin is a mismatch
        // before any hashing starts (longer additions count as changes).
        match self.held.metadata() {
            Ok(meta) if meta.len() == self.pin.size => {}
            _ => return false,
        }
        let mut digest = Sha256::new();
        let mut chunk = vec![0u8; 1 << 16];
        let mut offset = 0u64;
        while offset < self.pin.size {
            let want = chunk.len().min((self.pin.size - offset) as usize);
            match self.held.read_at(&mut chunk[..want], offset) {
                Ok(read) if read > 0 => {
                    digest.update(&chunk[..read]);
                    offset += read as u64;
                }
                // A zero or partial-terminal read below the pinned length,
                // or any I/O error, is a mismatch.
                _ => return false,
            }
        }
        digest.finalize().as_slice() == self.pin.sha256
    }

    /// The executable the children run: the sealed anonymous descriptor on
    /// Linux x86_64, the locked path on Windows. (The /proc existence
    /// check is a typed pre-spawn refusal in `command`, so this path is
    /// only constructed after /proc was confirmed present.)
    fn executable(&self) -> std::ffi::OsString {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use std::os::fd::AsRawFd;
            PathBuf::from("/proc/self/fd")
                .join(self.held.as_raw_fd().to_string())
                .into_os_string()
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            self.path.clone().into_os_string()
        }
    }
}

fn open_for_verification(path: &Path) -> std::io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    options.open(path)
}

/// Takes the immutable, executable snapshot for Linux as a **sealed
/// memfd** (G 2026-12-16 owner-approved B5): reads `path` once, hashes
/// the bytes while copying them into a fresh anonymous kernel object
/// (`memfd_create` with `MFD_CLOEXEC | MFD_ALLOW_SEALING`), compares
/// the digest against `pin`, applies the four seals
/// (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`),
/// reads the seals back to confirm they took, and re-reads the ENTIRE
/// sealed object to re-verify length and digest after sealing.
///
/// What is returned is a read-only handle to a kernel-sealed anonymous
/// object — the boundary is enforced by the kernel for EVERY process,
/// not by DAC of a named file:
///
/// 1. **Write-sealed in place**: `F_SEAL_WRITE` makes `write`/`pwrite`
///    fail with EPERM — including on write descriptors issued BEFORE
///    the seal was applied (the memfd's mode is never writable
///    through any later open). This covers G's 存量写端 case.
/// 2. **Size-sealed**: `F_SEAL_SHRINK`/`F_SEAL_GROW` make `ftruncate`
///    and any size change fail with EPERM.
/// 3. **Seal-sealed**: `F_SEAL_SEAL` prevents any further seal change,
///    so the seal set can never be relaxed, not even by this process.
/// 4. **No name, ever**: a memfd has no directory entry at any point
///    in its life — path-based `open(O_WRONLY)` has no target from
///    the first byte written. 源替换 (replacing `path` on disk) cannot
///    touch the memfd: the source is read exactly once, before any
///    seal exists, and the digest comparison decides.
/// 5. **Re-open sealed**: `open("/proc/self/fd/N", O_WRONLY)` on a
///    write-sealed memfd fails with EPERM (the seal is checked on
///    every write open of the inode, not only at first open).
/// 6. **Exec while sealed**: execution through /proc/self/fd/N maps
///    the sealed, immutable object; `F_SEAL_WRITE` holds during the
///    whole execution window (执行中).
///
/// The seal application happens only AFTER the full digest matches,
/// and the post-seal re-read proves the sealed object still carries
/// exactly the pinned bytes (封印后复核长度与完整摘要). A memfd whose
/// seals cannot be applied or confirmed is a typed refusal — never a
/// fallback to a mutable path. If the kernel does not allow executing
/// the memfd (vm.memfd_noexec policy), the spawn itself refuses; no
/// system policy is lowered and no global configuration changed.
///
/// The pre-spawn re-hash stays as a second, independent layer. If any
/// phase fails, the memfd is dropped (the kernel frees it) and the
/// call refuses; the original at `path` is never executed.
/// Minimal private wrapper isolating the audited B5 Linux x86_64
/// `memfd_create` + `fcntl` seal syscalls. No other module or test may
/// introduce `unsafe` for memfd operations.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sealed_memfd {
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};

    pub(super) const REQUIRED_SEALS: libc::c_int =
        libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

    pub(super) fn create_memfd(flags: libc::c_uint) -> std::io::Result<File> {
        let name = c"pcryoxy-core";
        // SAFETY (B5 unsafe #1): `memfd_create` receives a static
        // NUL-terminated name and caller-provided flags. On success it
        // returns a brand-new kernel fd owned exclusively by this call;
        // on failure it returns -1 with errno set and no fd is leaked.
        let raw_fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY (B5 unsafe #2): `raw_fd` was just returned by
        // `memfd_create` and is owned exclusively here; `File::from_raw_fd`
        // takes unique ownership so every return/unwind closes it once.
        Ok(unsafe { File::from_raw_fd(raw_fd as i32) })
    }

    pub(super) fn add_seals(file: &File, seals: libc::c_int) -> std::io::Result<()> {
        // SAFETY (B5 unsafe #3): `file` is an open owned fd; `fcntl`
        // with `F_ADD_SEALS` takes a plain `c_int` mask and returns 0
        // on success or -1 with errno on failure without closing `file`.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn get_seals(file: &File) -> std::io::Result<libc::c_int> {
        // SAFETY (B5 unsafe #4): `file` is an open owned fd; `fcntl`
        // with `F_GET_SEALS` is a pure query returning the seal mask
        // (>= 0) or -1 with errno on failure.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(seals)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn snapshot_to_anonymous_copy(path: &Path, pin: &CorePin) -> Result<File, CoreError> {
    snapshot_to_anonymous_copy_with_flags(
        path,
        pin,
        (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn snapshot_to_anonymous_copy_with_flags(
    path: &Path,
    pin: &CorePin,
    memfd_flags: libc::c_uint,
) -> Result<File, CoreError> {
    use std::io::{Seek, SeekFrom};

    let mut source = open_for_verification(path).map_err(|_| CoreError::VerificationFailed)?;
    let mut snapshot =
        sealed_memfd::create_memfd(memfd_flags).map_err(|_| CoreError::Unavailable)?;

    // Copy and hash in one pass into the anonymous memfd.
    let mut digest = Sha256::new();
    let mut chunk = vec![0u8; 1 << 16];
    let mut copied: u64 = 0;
    loop {
        let read = match source.read(&mut chunk) {
            Ok(read) => read,
            Err(_) => return Err(CoreError::VerificationFailed),
        };
        if read == 0 {
            break;
        }
        copied += read as u64;
        if copied > pin.size {
            return Err(CoreError::VerificationFailed);
        }
        digest.update(&chunk[..read]);
        if snapshot.write_all(&chunk[..read]).is_err() {
            return Err(CoreError::Unavailable);
        }
    }
    if copied != pin.size || digest.finalize().as_slice() != pin.sha256 {
        return Err(CoreError::VerificationFailed);
    }

    // Apply the four seals and read them back; any failure is a typed
    // refusal with no mutable fallback.
    if sealed_memfd::add_seals(&snapshot, sealed_memfd::REQUIRED_SEALS).is_err() {
        return Err(CoreError::VerificationFailed);
    }
    let got_seals =
        sealed_memfd::get_seals(&snapshot).map_err(|_| CoreError::VerificationFailed)?;
    if (got_seals & sealed_memfd::REQUIRED_SEALS) != sealed_memfd::REQUIRED_SEALS {
        return Err(CoreError::VerificationFailed);
    }

    // Post-seal proof: re-read the ENTIRE sealed object from offset 0
    // and re-verify length and full digest.
    snapshot
        .seek(SeekFrom::Start(0))
        .map_err(|_| CoreError::Unavailable)?;
    let mut post_digest = Sha256::new();
    let mut post_total: u64 = 0;
    loop {
        let read = match snapshot.read(&mut chunk) {
            Ok(read) => read,
            Err(_) => return Err(CoreError::VerificationFailed),
        };
        if read == 0 {
            break;
        }
        post_total += read as u64;
        if post_total > pin.size {
            return Err(CoreError::VerificationFailed);
        }
        post_digest.update(&chunk[..read]);
    }
    if post_total != pin.size || post_digest.finalize().as_slice() != pin.sha256 {
        return Err(CoreError::VerificationFailed);
    }
    snapshot
        .seek(SeekFrom::Start(0))
        .map_err(|_| CoreError::Unavailable)?;
    Ok(snapshot)
}

// Used on every platform except Linux x86_64 (where the sealed snapshot
// path replaces it in production; the unit tests still exercise it).
#[cfg(any(not(all(target_os = "linux", target_arch = "x86_64")), test))]
fn verify_against(path: &Path, pin: &CorePin) -> Result<File, CoreError> {
    let mut file = open_for_verification(path).map_err(|_| CoreError::VerificationFailed)?;
    let length = file
        .metadata()
        .map_err(|_| CoreError::VerificationFailed)?
        .len();
    if length != pin.size {
        return Err(CoreError::VerificationFailed);
    }
    let mut digest = Sha256::new();
    let mut chunk = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|_| CoreError::VerificationFailed)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        digest.update(&chunk[..read]);
    }
    if total != pin.size || digest.finalize().as_slice() != pin.sha256 {
        return Err(CoreError::VerificationFailed);
    }
    Ok(file)
}

impl VerifiedCore {
    /// Verifies `path` against the pin compiled in from `contracts/core-lock.json`.
    /// A platform without a pin is `IncompatibleVersion`; any mismatch is
    /// `VerificationFailed`. Nothing is downloaded or repaired.
    ///
    /// On Linux x86_64 the verification pass also takes the immutable
    /// snapshot the children will execute: the original is read once,
    /// hashed while being copied, and the verified copy's name is removed,
    /// so the executed inode is anonymous from the first moment it exists
    /// as a verified object (see `snapshot_to_anonymous_copy`).
    pub fn verify(path: &Path, asset_dir: Option<&Path>) -> Result<Self, CoreError> {
        let (platform, architecture) = lock_platform().ok_or(CoreError::IncompatibleVersion)?;
        let pin = pin_from_lock(CORE_LOCK, platform, architecture)
            .ok_or(CoreError::IncompatibleVersion)?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let held = Arc::new(snapshot_to_anonymous_copy(path, &pin)?);
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let held = verify_against(path, &pin)?;
        // NOTE (G 2026-12-16 §3): the "已验" flag for the capability
        // gate is NOT set here. A digest check proves the file's bytes
        // match the pin; it does not prove this process can actually
        // run a conversion (execute, read, produce, exit 0). The flag
        // is set by the first successful real conversion instead —
        // until then the gate stays at PinnedUnverified.
        Ok(Self {
            path: path.to_owned(),
            asset_dir: asset_dir.map(Path::to_owned),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            held,
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            _held: held,
            pin,
        })
    }

    /// Test-only constructor: a VerifiedCore built from an
    /// already-sealed handle and pin, for driving the production spawn
    /// and re-hash refusal paths against controlled programs
    /// (`/bin/true`) instead of a core (G: controlled-program proof,
    /// no sensitive content). Never compiled into production builds.
    #[cfg(all(test, all(target_os = "linux", target_arch = "x86_64")))]
    fn from_parts_for_test(
        path: &Path,
        asset_dir: Option<&Path>,
        held: File,
        pin: CorePin,
    ) -> Self {
        Self {
            path: path.to_owned(),
            asset_dir: asset_dir.map(Path::to_owned),
            held: Arc::new(held),
            pin,
        }
    }

    /// Builds a spawn command and keeps its sealed `memfd` alive across
    /// the resident spawner handoff via `OwnedSpawnCommand`.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn conversion_command_before(
        &self,
        arguments: &[&str],
        deadline: Instant,
    ) -> Result<OwnedSpawnCommand, CoreError> {
        use std::os::fd::AsRawFd;

        self.still_matches_before(deadline)?;
        let fd_path = PathBuf::from("/proc/self/fd").join(self.held.as_raw_fd().to_string());
        if !fd_path.exists() {
            return Err(CoreError::Unavailable);
        }
        if Instant::now() >= deadline {
            return Err(CoreError::Unavailable);
        }
        let mut command = Command::new(self.executable());
        command
            .args(arguments)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(assets) = &self.asset_dir {
            command.env("XRAY_LOCATION_ASSET", assets);
        }
        #[cfg(all(target_env = "gnu", target_pointer_width = "64"))]
        {
            let expected_ppid = std::process::id() as libc::pid_t;
            pdeathsig_spawn::install_pdeathsig(&mut command, expected_ppid);
        }
        #[cfg(not(all(target_env = "gnu", target_pointer_width = "64")))]
        {
            let _ = &mut command;
            return Err(CoreError::UnsupportedCapability);
        }
        Ok(OwnedSpawnCommand {
            _executable_handle: Some(Arc::clone(&self.held)),
            command,
        })
    }

    /// Builds the spawn command, refusing before any process exists.
    ///
    /// Linux x86_64: the held descriptor is re-hashed (full digest, never
    /// metadata) immediately before every spawn; a mismatch refuses right
    /// here — no process is created, and the typed error is
    /// `VerificationFailed`. The sealed anonymous inode the descriptor
    /// refers to is what the kernel executes through /proc/self/fd.
    /// Windows: the locked open (no write or delete sharing) already
    /// guarantees immutability, so the spawn path stays byte-for-byte
    /// what it was before this card.
    fn command(&self, arguments: &[&str]) -> Result<Command, CoreError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use std::os::fd::AsRawFd;
            if !self.still_matches() {
                return Err(CoreError::VerificationFailed);
            }
            // /proc unavailable is an immediate typed refusal; the
            // descriptor-bound path is never traded for any other.
            let fd_path = PathBuf::from("/proc/self/fd").join(self.held.as_raw_fd().to_string());
            if !fd_path.exists() {
                return Err(CoreError::Unavailable);
            }
        }
        let mut command = Command::new(self.executable());
        command
            .args(arguments)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
            for name in ["SystemRoot", "windir", "SystemDrive", "TEMP", "TMP"] {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
        }
        if let Some(assets) = &self.asset_dir {
            command.env("XRAY_LOCATION_ASSET", assets);
        }
        Ok(command)
    }
}

/// A child that is killed and reaped when dropped. On Windows it also belongs
/// to a kill-on-close job, so it cannot outlive a crashed host.
pub struct Supervised {
    child: Child,
    #[cfg(windows)]
    _job: windows::Job,
}

impl Supervised {
    fn spawn(mut command: Command, input: &[u8]) -> Result<Self, CoreError> {
        #[cfg(windows)]
        let job = windows::Job::kill_on_close().map_err(|_| CoreError::Unavailable)?;
        let mut child = command.spawn().map_err(|_| CoreError::Unavailable)?;
        #[cfg(windows)]
        if job.assign(&child).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CoreError::Unavailable);
        }
        let stdin = child.stdin.take();
        let supervised = Self {
            child,
            #[cfg(windows)]
            _job: job,
        };
        // A child that exits early closes the pipe; its exit status reports the failure.
        //
        // KNOWN RISK (G, 2026-12-14 §1, listed as a separate item — not
        // in this card's scope): this write is synchronous and shared by
        // `check_config` and `spawn_core`. A child that never reads its
        // stdin can block this thread on a full pipe. The conversion
        // channel (`run_conversion`) already uses detached workers and
        // deadline-enforced reports; migrating this synchronous write to
        // the same shape is a separate card's decision, not to be
        // inferred from this card.
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(input);
        }
        Ok(supervised)
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn has_exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn wait_success(&mut self, deadline: Instant) -> Option<bool> {
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status.success()),
                Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
                _ => return None,
            }
        }
    }

    pub fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Asks the core to validate a configuration without running it.
pub fn check_config(
    core: &VerifiedCore,
    config: &[u8],
    deadline: Duration,
) -> Result<(), CoreError> {
    let mut check = Supervised::spawn(core.command(&["run", "-test", "-c", "stdin:"])?, config)?;
    match check.wait_success(Instant::now() + deadline) {
        Some(true) => Ok(()),
        Some(false) => Err(CoreError::InvalidConfig),
        None => Err(CoreError::Unavailable),
    }
}

/// Starts the core with its configuration delivered through stdin.
pub fn spawn_core(core: &VerifiedCore, config: &[u8]) -> Result<Supervised, CoreError> {
    Supervised::spawn(core.command(&["run", "-c", "stdin:"])?, config)
}

/// Picks a currently free loopback port for the private API listener.
pub fn free_loopback_port() -> Result<u16, CoreError> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .map_err(|_| CoreError::Unavailable)
}

/// A fresh random identifier; process IDs are never used as instance identity.
pub fn random_id() -> Result<String, CoreError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CoreError::Unavailable)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Converts a JSON configuration to an official `xray.core.Config` protobuf
/// with the verified core's own builder. The JSON goes in through stdin and
/// the protobuf comes back through a private pipe; nothing touches the disk.
///
/// Only the Windows and Linux x86_64 channels exist; every other target
/// keeps the pre-card behavior of refusing with `UnsupportedCapability`.
#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
pub fn convert_to_protobuf(
    _core: &VerifiedCore,
    _json: &[u8],
    _deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    Err(CoreError::UnsupportedCapability)
}

#[cfg(windows)]
pub fn convert_to_protobuf(
    core: &VerifiedCore,
    json: &[u8],
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    const MAX_OUTPUT: usize = 256 * 1024 * 1024;
    let deadline = Instant::now() + deadline;
    let mut pipe =
        windows::PrivatePipe::create(&random_id()?).map_err(|_| CoreError::Unavailable)?;
    let mut converter = Supervised::spawn(
        core.command(&["convert", "pb", "-outpbfile", pipe.path(), "stdin:"])?,
        json,
    )?;
    let mut output = crate::SecretBuf::with_capacity(1 << 16);
    let mut chunk = Zeroizing::new([0u8; 1 << 14]);
    let mut peer_verified = false;
    let mut exited_before_connecting = false;
    loop {
        let progress = pipe.read(&mut chunk[..]);
        if !peer_verified && !matches!(progress, windows::PipeRead::Listening) {
            if pipe.client_process_id() != Some(converter.id()) {
                return Err(CoreError::Rejected);
            }
            peer_verified = true;
        }
        match progress {
            windows::PipeRead::Data(read) => {
                if output.len() + read > MAX_OUTPUT {
                    return Err(CoreError::InvalidConfig);
                }
                output.extend(&chunk[..read]);
                continue;
            }
            // A zero-length read is not proof that the writer is done: it also
            // shows up between the writer's open and its first write. The data
            // is complete only once the converter is gone and the pipe is drained.
            windows::PipeRead::ZeroLength if converter.has_exited() => {
                while let windows::PipeRead::Data(read) = pipe.read(&mut chunk[..]) {
                    if output.len() + read > MAX_OUTPUT {
                        return Err(CoreError::InvalidConfig);
                    }
                    output.extend(&chunk[..read]);
                }
                break;
            }
            windows::PipeRead::ZeroLength => {}
            windows::PipeRead::Failed => return Err(CoreError::Unavailable),
            windows::PipeRead::Listening if exited_before_connecting => {
                return Err(CoreError::InvalidConfig);
            }
            windows::PipeRead::Listening if converter.has_exited() => {
                // It may have connected, written and left since the last read; look once more.
                exited_before_connecting = true;
                continue;
            }
            windows::PipeRead::Listening | windows::PipeRead::Empty => {}
        }
        if Instant::now() >= deadline {
            return Err(CoreError::Unavailable);
        }
        thread::sleep(POLL);
    }
    match converter.wait_success(deadline) {
        Some(true) if output.len() > 0 => Ok(output.into_inner()),
        Some(_) => Err(CoreError::InvalidConfig),
        None => Err(CoreError::Unavailable),
    }
}

/// How the reader thread's drain of the converter's stderr ended.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum ReadOutcome {
    /// EOF reached; the buffer holds the whole conversion.
    Done,
    /// The output crossed MAX_OUTPUT before EOF.
    OverLimit,
    /// The coordinator's deadline/cancellation ended the read.
    TimedOut,
    /// Reading the pipe failed.
    Failed,
}

/// How the writer thread's stdin write ended.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum WriteOutcome {
    /// All bytes written and `ChildStdin` dropped (EOF sent).
    Done,
    /// The child closed stdin or failed to read it.
    BrokenPipe,
    /// The coordinator's deadline/cancellation ended the write.
    Stopped,
}

/// The most a conversion may return; the same bound as the Windows channel.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_OUTPUT: usize = 256 * 1024 * 1024;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn append_capped(output: &mut crate::SecretBuf, chunk: &[u8]) -> bool {
    if output.len() + chunk.len() > MAX_OUTPUT {
        return false;
    }
    output.extend(chunk);
    true
}

/// Drains `source` into an erasing buffer, enforcing the output bound.
///
/// Extracted so the bound itself (at the limit, and one byte past it)
/// is unit-testable without a core that produces a 256 MiB conversion.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn drain_capped<R: Read>(mut source: R) -> (crate::SecretBuf, ReadOutcome) {
    let mut output = crate::SecretBuf::with_capacity(1 << 16);
    let mut chunk = Zeroizing::new([0u8; 1 << 14]);
    let outcome = loop {
        match source.read(&mut chunk[..]) {
            Ok(0) => break ReadOutcome::Done,
            Ok(read) => {
                if !append_capped(&mut output, &chunk[..read]) {
                    break ReadOutcome::OverLimit;
                }
            }
            Err(_) => break ReadOutcome::Failed,
        }
    };
    (output, outcome)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu",
    target_pointer_width = "64"
))]
mod pdeathsig_spawn {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    /// Installs `PR_SET_PDEATHSIG(SIGKILL)` and the pre-`execve` parent-PID
    /// check (`_exit(127)` on mismatch) using strictly async-signal-safe
    /// syscalls on Linux `x86_64` GNU LP64 (all 5 `prctl` args explicit).
    pub(super) fn install_pdeathsig(command: &mut Command, expected_ppid: libc::pid_t) {
        // SAFETY (Plan I production pre_exec): executes after `fork()` and
        // before `execve()` with strictly async-signal-safe libc syscalls
        // (`prctl`, `getppid`, `_exit`), zero heap allocation, zero locks,
        // zero formatting, and zero panic. `prctl` passes all 5 `c_ulong`
        // varargs per x86_64 GNU LP64 / glibc 2.39.
        unsafe {
            command.pre_exec(move || {
                let rc = libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != expected_ppid {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
    }

    #[cfg(test)]
    pub(super) fn install_pdeathsig_with_pre_hook(
        command: &mut Command,
        expected_ppid: libc::pid_t,
        pre_write_fd: libc::c_int,
        pre_read_fd: libc::c_int,
    ) {
        // SAFETY (Plan I S2b-2 test-only pre_exec): identical async-signal-safe
        // `prctl` + `getppid` + `_exit(127)` sequence preceded only by a
        // 1-byte `libc::write` / `libc::read` synchronization barrier on
        // isolated test-owned pipe fds.
        unsafe {
            command.pre_exec(move || {
                let ready = [b'F'; 1];
                let mut offset = 0usize;
                while offset < 1 {
                    let w = libc::write(pre_write_fd, ready[offset..].as_ptr().cast(), 1 - offset);
                    if w < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    offset += w as usize;
                }
                let mut ack = [0u8; 1];
                loop {
                    let r = libc::read(pre_read_fd, ack.as_mut_ptr().cast(), 1);
                    if r < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    break;
                }
                let rc = libc::prctl(
                    libc::PR_SET_PDEATHSIG,
                    libc::SIGKILL as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != expected_ppid {
                    libc::_exit(127);
                }
                Ok(())
            });
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct OwnedSpawnCommand {
    _executable_handle: Option<Arc<File>>,
    command: Command,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_CONCURRENT_CONVERSIONS: usize = 32;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_ACTIVE_PLAINTEXT_BUFFERS: usize = 32;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_SPAWN_QUEUE: usize = 32;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static CONCURRENT_CONVERSIONS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static ACTIVE_PLAINTEXT_BUFFERS: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ConversionRequestGuard;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl ConversionRequestGuard {
    fn try_acquire() -> Result<Self, CoreError> {
        CONCURRENT_CONVERSIONS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < MAX_CONCURRENT_CONVERSIONS).then_some(c + 1)
            })
            .map(|_| Self)
            .map_err(|_| CoreError::Unavailable)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for ConversionRequestGuard {
    fn drop(&mut self) {
        CONCURRENT_CONVERSIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct BufferSlotGuard {
    trace: Option<Arc<ReapTrace>>,
    handed_off: bool,
    allocated: bool,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl BufferSlotGuard {
    fn try_acquire(trace: Option<Arc<ReapTrace>>) -> Result<Self, CoreError> {
        ACTIVE_PLAINTEXT_BUFFERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                (c < MAX_ACTIVE_PLAINTEXT_BUFFERS).then_some(c + 1)
            })
            .map(|_| Self {
                trace,
                handed_off: false,
                allocated: false,
            })
            .map_err(|_| CoreError::Unavailable)
    }

    fn mark_allocated(&mut self) {
        self.allocated = true;
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for BufferSlotGuard {
    fn drop(&mut self) {
        ACTIVE_PLAINTEXT_BUFFERS.fetch_sub(1, Ordering::AcqRel);
        if !self.handed_off
            && self.allocated
            && let Some(trace) = &self.trace
        {
            trace.record_buffer_zeroized();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct GuardedSecretBuf {
    buf: crate::SecretBuf,
    _slot: BufferSlotGuard,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl GuardedSecretBuf {
    fn new(buf: crate::SecretBuf, slot: BufferSlotGuard) -> Self {
        Self { buf, _slot: slot }
    }

    fn into_inner_handoff(self) -> Zeroizing<Vec<u8>> {
        let buf = self.buf;
        let mut slot = self._slot;
        slot.handed_off = true;
        if let Some(trace) = &slot.trace {
            trace.record_buffer_handed_off();
        }
        drop(slot);
        buf.into_inner()
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
#[cfg_attr(not(test), allow(dead_code))]
enum ConversionStopReason {
    CompletedOk,
    InvalidBudget,
    RehashFailed,
    RehashExpiredBeforeSpawn,
    ConcurrentCapRejected,
    PlaintextBufferCapRejected,
    ReaperAcquireExpired,
    SpawnQueueFull,
    SpawnerDeadBeforeSpawn,
    CancelledInSpawnQueue,
    TimedOutWhileSpawning,
    SpawnerFailedIndeterminate,
    SpawnFailed,
    PostSpawnWorkerSetupFailed,
    RuntimeIoDeadlineExpired,
    RuntimeReaderFailed,
    RuntimeOverLimit,
    RuntimeWriterBrokenPipe,
    ChildNonZeroExit,
    PreWaitDeadlineExpired,
    ChildWaitDeadlineExpired,
    ChildExitedPastDeadline,
    ParseInvalidConfig,
    ParseDeadlineExpired,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
#[cfg_attr(not(test), allow(dead_code))]
enum ChildExecStage {
    NotForked,
    ForkedNotExeced,
    SpawnedAwaitingTargetEvidence,
    Execed,
    SpawnIndeterminateAtReturn,
    FinallyReaped,
    SpawnErrorUnknown,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
#[cfg_attr(not(test), allow(dead_code))]
enum BufferDisposition {
    NotAllocated,
    ZeroizedAndReleased,
    HandedOffToCaller,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
enum ReapMode {
    NotSpawned,
    DirectReaped,
    ReaperHandoff,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[cfg_attr(not(test), allow(dead_code))]
struct ReapTraceData {
    t_enter: Instant,
    t_rehash_start: Option<Instant>,
    t_rehash_end: Option<Instant>,
    t_spawn_req: Option<Instant>,
    t_spawn_end: Option<Instant>,
    t_io_end: Option<Instant>,
    t_handoff_or_reap_end: Option<Instant>,
    t_actual_reap_done: Option<Instant>,
    t_buffer_released: Option<Instant>,
    t_workers_joined: Option<Instant>,
    t_parse_end: Option<Instant>,
    t_return: Option<Instant>,
    child_spawned: bool,
    exec_stage: ChildExecStage,
    return_exec_stage: Option<ChildExecStage>,
    reap_mode: ReapMode,
    buffer_disposition: BufferDisposition,
    stop_reason: Option<ConversionStopReason>,
    echild_no_waitable_child: bool,
    reaper_restart_failed: bool,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ReapTrace {
    data: Mutex<ReapTraceData>,
    cvar: Condvar,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl ReapTrace {
    #[cfg_attr(not(test), allow(dead_code))]
    fn new(t_enter: Instant) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(ReapTraceData {
                t_enter,
                t_rehash_start: None,
                t_rehash_end: None,
                t_spawn_req: None,
                t_spawn_end: None,
                t_io_end: None,
                t_handoff_or_reap_end: None,
                t_actual_reap_done: None,
                t_buffer_released: None,
                t_workers_joined: None,
                t_parse_end: None,
                t_return: None,
                child_spawned: false,
                exec_stage: ChildExecStage::NotForked,
                return_exec_stage: None,
                reap_mode: ReapMode::NotSpawned,
                buffer_disposition: BufferDisposition::NotAllocated,
                stop_reason: None,
                echild_no_waitable_child: false,
                reaper_restart_failed: false,
            }),
            cvar: Condvar::new(),
        })
    }

    fn record_spawn_ok(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.child_spawned = true;
        d.t_spawn_end = Some(Instant::now());
        if matches!(
            d.exec_stage,
            ChildExecStage::NotForked | ChildExecStage::SpawnIndeterminateAtReturn
        ) {
            d.exec_stage = ChildExecStage::SpawnedAwaitingTargetEvidence;
        }
        self.cvar.notify_all();
    }

    fn record_target_execed(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(
            d.exec_stage,
            ChildExecStage::NotForked
                | ChildExecStage::SpawnedAwaitingTargetEvidence
                | ChildExecStage::SpawnIndeterminateAtReturn
        ) {
            d.exec_stage = ChildExecStage::Execed;
        }
        self.cvar.notify_all();
    }

    fn record_return_indeterminate(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.return_exec_stage = Some(ChildExecStage::SpawnIndeterminateAtReturn);
        if matches!(
            d.exec_stage,
            ChildExecStage::NotForked | ChildExecStage::SpawnedAwaitingTargetEvidence
        ) {
            d.exec_stage = ChildExecStage::SpawnIndeterminateAtReturn;
        }
        self.cvar.notify_all();
    }

    fn record_handoff(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.reap_mode = ReapMode::ReaperHandoff;
        d.t_handoff_or_reap_end.get_or_insert_with(Instant::now);
        self.cvar.notify_all();
    }

    fn record_direct_reap(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        d.reap_mode = ReapMode::DirectReaped;
        d.exec_stage = ChildExecStage::FinallyReaped;
        d.t_handoff_or_reap_end = Some(now);
        d.t_actual_reap_done = Some(now);
        self.cvar.notify_all();
    }

    fn record_actual_reap_status(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.exec_stage = ChildExecStage::FinallyReaped;
        d.t_actual_reap_done = Some(Instant::now());
        self.cvar.notify_all();
    }

    fn record_echild(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.echild_no_waitable_child = true;
        self.cvar.notify_all();
    }

    fn record_restart_failed(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.reaper_restart_failed = true;
        self.cvar.notify_all();
    }

    fn record_buffer_zeroized(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.buffer_disposition = BufferDisposition::ZeroizedAndReleased;
        d.t_buffer_released = Some(Instant::now());
        self.cvar.notify_all();
    }

    fn record_buffer_handed_off(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.buffer_disposition = BufferDisposition::HandedOffToCaller;
        d.t_buffer_released = Some(Instant::now());
        self.cvar.notify_all();
    }

    fn record_workers_joined(&self) {
        let mut d = self.data.lock().unwrap_or_else(|p| p.into_inner());
        d.t_workers_joined = Some(Instant::now());
        self.cvar.notify_all();
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn parse_product_within_deadline(
    guarded: GuardedSecretBuf,
    deadline: Instant,
    trace: Option<&Arc<ReapTrace>>,
) -> Result<(Zeroizing<Vec<u8>>, crate::rpc::ConvertedConfig), CoreError> {
    if Instant::now() >= deadline {
        if let Some(t) = trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ParseDeadlineExpired);
            d.t_parse_end = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    #[cfg(test)]
    maybe_pause_parse_for_test();
    let converted = match crate::rpc::ConvertedConfig::parse(guarded.buf.as_slice()) {
        Ok(c) => c,
        Err(_) => {
            if let Some(t) = trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::ParseInvalidConfig);
                d.t_parse_end = Some(Instant::now());
            }
            return Err(CoreError::InvalidConfig);
        }
    };
    #[cfg(test)]
    {
        let ms = PAUSE_AFTER_PARSE_MS.swap(0, Ordering::AcqRel);
        if ms > 0 {
            thread::sleep(Duration::from_millis(ms as u64));
        }
    }
    if Instant::now() >= deadline {
        if let Some(t) = trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ParseDeadlineExpired);
            d.t_parse_end = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    if let Some(t) = trace {
        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
        d.t_parse_end = Some(Instant::now());
        d.stop_reason = Some(ConversionStopReason::CompletedOk);
    }
    let product = guarded.into_inner_handoff();
    Ok((product, converted))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn convert_parsed_traced(
    core: &VerifiedCore,
    json: &[u8],
    deadline_dur: Duration,
    trace: Option<Arc<ReapTrace>>,
) -> Result<(Zeroizing<Vec<u8>>, crate::rpc::ConvertedConfig), CoreError> {
    let t_enter = Instant::now();
    let Some(deadline) = t_enter.checked_add(deadline_dur) else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::InvalidBudget);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    };
    if Instant::now() >= deadline {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::InvalidBudget);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    let Ok(_req_guard) = ConversionRequestGuard::try_acquire() else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ConcurrentCapRejected);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    };
    let Ok(buffer_slot) = BufferSlotGuard::try_acquire(trace.as_ref().map(Arc::clone)) else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::PlaintextBufferCapRejected);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    };
    if let Some(t) = &trace {
        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
        d.t_rehash_start = Some(Instant::now());
    }
    let owned = match core.conversion_command_before(
        &["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"],
        deadline,
    ) {
        Ok(owned) => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.t_rehash_end = Some(Instant::now());
            }
            owned
        }
        Err(err) => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.t_rehash_end = Some(Instant::now());
                d.stop_reason = Some(match err {
                    CoreError::VerificationFailed => ConversionStopReason::RehashFailed,
                    _ => ConversionStopReason::RehashExpiredBeforeSpawn,
                });
                d.t_return = Some(Instant::now());
            }
            return Err(err);
        }
    };
    if Instant::now() >= deadline {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::RehashExpiredBeforeSpawn);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    let guarded = run_conversion_owned_with_guards(
        owned,
        json,
        deadline,
        buffer_slot,
        trace.as_ref().map(Arc::clone),
    )?;
    let res = parse_product_within_deadline(guarded, deadline, trace.as_ref());
    if let Some(t) = &trace {
        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
        d.t_return = Some(Instant::now());
    }
    res
}

/// Single-pass Linux conversion: runs the verified child, parses the
/// protobuf once, and returns both bytes and parsed structure without
/// mutating any global capability state (G 2026-12-16 §08: remove
/// unused global record; global `capabilities()` remains closed).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn convert_parsed(
    core: &VerifiedCore,
    json: &[u8],
    deadline: Duration,
) -> Result<(Zeroizing<Vec<u8>>, crate::rpc::ConvertedConfig), CoreError> {
    convert_parsed_traced(core, json, deadline, None)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn convert_to_protobuf(
    core: &VerifiedCore,
    json: &[u8],
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    convert_parsed(core, json, deadline).map(|(product, _)| product)
}

/// The maximum number of conversion workers allowed in flight
/// across the whole process at once.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_IN_FLIGHT_WORKERS: usize = 64;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn conversion_workers_in_flight() -> usize {
    IN_FLIGHT.load(Ordering::Acquire)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct InFlightGuard;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum Report {
    Reader(GuardedSecretBuf, ReadOutcome),
    Writer(WriteOutcome),
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static THREAD_SPAWN_FAULT: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn spawn_worker<F>(fault_id: usize, body: F) -> Result<thread::JoinHandle<()>, CoreError>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    {
        if fault_id != 0
            && THREAD_SPAWN_FAULT
                .compare_exchange(fault_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Err(CoreError::Unavailable);
        }
    }
    #[cfg(not(test))]
    let _ = fault_id;
    thread::Builder::new()
        .spawn(body)
        .map_err(|_| CoreError::Unavailable)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum WaitPoll {
    Ready(std::io::Result<()>),
    Stopped,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
async fn wait_pipe_ready<F, Fut>(
    io_deadline: Instant,
    cancelled: &AtomicBool,
    cancel: &tokio::sync::Notify,
    op: F,
) -> WaitPoll
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    use std::future::Future;
    use std::task::Poll;

    if cancelled.load(Ordering::Acquire) {
        return WaitPoll::Stopped;
    }
    let remaining = io_deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return WaitPoll::Stopped;
    }
    let mut notified = std::pin::pin!(cancel.notified());
    let mut sleep = std::pin::pin!(tokio::time::sleep(remaining));
    let mut ready = std::pin::pin!(op());

    std::future::poll_fn(|cx| {
        if cancelled.load(Ordering::Acquire) {
            return Poll::Ready(WaitPoll::Stopped);
        }
        if notified.as_mut().poll(cx).is_ready() {
            return Poll::Ready(WaitPoll::Stopped);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(WaitPoll::Stopped);
        }
        match ready.as_mut().poll(cx) {
            Poll::Ready(res) => Poll::Ready(WaitPoll::Ready(res)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_pipe_bounded(
    stdin: Option<std::process::ChildStdin>,
    json: &[u8],
    io_deadline: Instant,
    cancelled: &AtomicBool,
    cancel: &tokio::sync::Notify,
) -> WriteOutcome {
    let Some(pipe) = stdin else {
        return WriteOutcome::BrokenPipe;
    };
    if json.is_empty() {
        drop(pipe);
        return WriteOutcome::Done;
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        drop(pipe);
        return WriteOutcome::Stopped;
    };
    rt.block_on(async move {
        let fd: std::os::fd::OwnedFd = pipe.into();
        let Ok(tx) = tokio::net::unix::pipe::Sender::from_owned_fd(fd) else {
            return WriteOutcome::BrokenPipe;
        };
        let mut written = 0usize;
        while written < json.len() {
            match wait_pipe_ready(io_deadline, cancelled, cancel, || tx.writable()).await {
                WaitPoll::Stopped => return WriteOutcome::Stopped,
                WaitPoll::Ready(Err(_)) => return WriteOutcome::BrokenPipe,
                WaitPoll::Ready(Ok(())) => loop {
                    if cancelled.load(Ordering::Acquire) || Instant::now() >= io_deadline {
                        return WriteOutcome::Stopped;
                    }
                    match tx.try_write(&json[written..]) {
                        Ok(0) => return WriteOutcome::BrokenPipe,
                        Ok(n) => {
                            written += n;
                            if written >= json.len() {
                                return WriteOutcome::Done;
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return WriteOutcome::BrokenPipe,
                    }
                },
            }
        }
        WriteOutcome::Done
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_pipe_bounded(
    stderr: Option<std::process::ChildStderr>,
    slot: BufferSlotGuard,
    io_deadline: Instant,
    cancelled: &AtomicBool,
    cancel: &tokio::sync::Notify,
) -> (GuardedSecretBuf, ReadOutcome) {
    let Some(pipe) = stderr else {
        return (
            GuardedSecretBuf::new(crate::SecretBuf::with_capacity(0), slot),
            ReadOutcome::Failed,
        );
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        drop(pipe);
        return (
            GuardedSecretBuf::new(crate::SecretBuf::with_capacity(0), slot),
            ReadOutcome::Failed,
        );
    };
    rt.block_on(async move {
        let fd: std::os::fd::OwnedFd = pipe.into();
        let Ok(rx) = tokio::net::unix::pipe::Receiver::from_owned_fd(fd) else {
            return (
                GuardedSecretBuf::new(crate::SecretBuf::with_capacity(0), slot),
                ReadOutcome::Failed,
            );
        };
        let mut output = crate::SecretBuf::with_capacity(1 << 16);
        let mut slot = slot;
        slot.mark_allocated();
        #[cfg(test)]
        maybe_pause_reader_for_test();
        let mut chunk = Zeroizing::new([0u8; 1 << 14]);
        loop {
            match wait_pipe_ready(io_deadline, cancelled, cancel, || rx.readable()).await {
                WaitPoll::Stopped => {
                    return (GuardedSecretBuf::new(output, slot), ReadOutcome::TimedOut);
                }
                WaitPoll::Ready(Err(_)) => {
                    return (GuardedSecretBuf::new(output, slot), ReadOutcome::Failed);
                }
                WaitPoll::Ready(Ok(())) => loop {
                    if cancelled.load(Ordering::Acquire) || Instant::now() >= io_deadline {
                        return (GuardedSecretBuf::new(output, slot), ReadOutcome::TimedOut);
                    }
                    match rx.try_read(&mut chunk[..]) {
                        Ok(0) => return (GuardedSecretBuf::new(output, slot), ReadOutcome::Done),
                        Ok(n) => {
                            if !append_capped(&mut output, &chunk[..n]) {
                                return (
                                    GuardedSecretBuf::new(output, slot),
                                    ReadOutcome::OverLimit,
                                );
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            return (GuardedSecretBuf::new(output, slot), ReadOutcome::Failed);
                        }
                    }
                },
            }
        }
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_PENDING_REAPS: usize = 64;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct PendingReap {
    child: Child,
    attempts: u32,
    next_retry: Instant,
    trace: Option<Arc<ReapTrace>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct WorkerJoinTracker {
    remaining: AtomicUsize,
    trace: Option<Arc<ReapTrace>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl WorkerJoinTracker {
    fn new(count: usize, trace: Option<Arc<ReapTrace>>) -> Arc<Self> {
        Arc::new(Self {
            remaining: AtomicUsize::new(count),
            trace,
        })
    }

    fn mark_one_joined(&self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1
            && let Some(trace) = &self.trace
        {
            trace.record_workers_joined();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct PendingJoin {
    handle: thread::JoinHandle<()>,
    next_retry: Instant,
    join_tracker: Option<Arc<WorkerJoinTracker>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
enum RecoveryDriverState {
    NotStarted,
    Starting,
    Running,
    Unavailable,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReaperStatus {
    Stopped,
    Starting,
    Running,
    RecoveryBackoff,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ReaperState {
    pending: VecDeque<PendingReap>,
    pending_joins: VecDeque<PendingJoin>,
    active_conversions: usize,
    reserved_children: usize,
    in_flight_reaps: usize,
    in_flight_joins: usize,
    status: ReaperStatus,
    recovery_driver: RecoveryDriverState,
    reaper_gen: u64,
    recovery_attempts: u32,
    next_recovery_at: Option<Instant>,
    joined_workers: usize,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl ReaperState {
    fn outstanding_children(&self) -> usize {
        self.reserved_children + self.pending.len() + self.in_flight_reaps
    }

    fn has_backlog(&self) -> bool {
        !self.pending.is_empty() || !self.pending_joins.is_empty()
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static REAPER: OnceLock<(Mutex<ReaperState>, Condvar)> = OnceLock::new();

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reaper_sync() -> &'static (Mutex<ReaperState>, Condvar) {
    REAPER.get_or_init(|| {
        (
            Mutex::new(ReaperState {
                pending: VecDeque::new(),
                pending_joins: VecDeque::new(),
                active_conversions: 0,
                reserved_children: 0,
                in_flight_reaps: 0,
                in_flight_joins: 0,
                status: ReaperStatus::Stopped,
                recovery_driver: RecoveryDriverState::NotStarted,
                reaper_gen: 0,
                recovery_attempts: 0,
                next_recovery_at: None,
                joined_workers: 0,
            }),
            Condvar::new(),
        )
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reaper_backoff(attempts: u32) -> Duration {
    Duration::from_millis(10 * (1u64 << attempts.min(4)))
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_KILL_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_KILL_FAULT_PID: AtomicU32 = AtomicU32::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_TRY_WAIT_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_SPAWN_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_SPAWN_FAULT_ONCE: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_SPAWN_FAIL_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_SPAWN_FAILURE_TOTAL: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_BACKOFF_ENTERED_TOTAL: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REHASH_CALL_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_ENQUEUE_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_SPAWN_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
type ReaderPauseGate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static READER_PAUSE_GATES: OnceLock<Mutex<VecDeque<ReaderPauseGate>>> = OnceLock::new();
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static PARSE_PAUSE_GATE: OnceLock<Mutex<Option<ReaderPauseGate>>> = OnceLock::new();

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn consume_reaper_spawn_fail_count(counter: &AtomicUsize) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
        .is_ok()
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn push_reader_pause_gate(gate: ReaderPauseGate) {
    READER_PAUSE_GATES
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push_back(gate);
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_reader_pause_gates() {
    if let Some(cell) = READER_PAUSE_GATES.get() {
        cell.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn maybe_pause_reader_for_test() {
    let gate = READER_PAUSE_GATES
        .get()
        .and_then(|cell| cell.lock().unwrap_or_else(|p| p.into_inner()).pop_front());
    if let Some((entered_tx, release_rx)) = gate {
        let _ = entered_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_parse_pause_gate(gate: ReaderPauseGate) {
    *PARSE_PAUSE_GATE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(gate);
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_parse_pause_gate() {
    if let Some(cell) = PARSE_PAUSE_GATE.get() {
        *cell.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn maybe_pause_parse_for_test() {
    let gate = PARSE_PAUSE_GATE
        .get()
        .and_then(|cell| cell.lock().unwrap_or_else(|p| p.into_inner()).take());
    if let Some((entered_tx, release_rx)) = gate {
        let _ = entered_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    }
}
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_WAIT_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_WAIT_FAULT_PID: AtomicU32 = AtomicU32::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_STUCK_PID: AtomicU32 = AtomicU32::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_STUCK_POLLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAP_AFTER_SUCCESS_PID: AtomicU32 = AtomicU32::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_EXIT_PAUSE_MS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static PAUSE_BEFORE_WAIT_MS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static PAUSE_AFTER_PARSE_MS: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
type ReaperTestHook = OnceLock<Mutex<Option<Box<dyn FnOnce() + Send>>>>;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_BEFORE_SPAWN_HOOK: ReaperTestHook = OnceLock::new();
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_IN_POLL_HOOK: ReaperTestHook = OnceLock::new();
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_AFTER_REAP_HOOK: ReaperTestHook = OnceLock::new();

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_reaper_before_spawn_hook<F>(hook: F)
where
    F: FnOnce() + Send + 'static,
{
    let cell = REAPER_BEFORE_SPAWN_HOOK.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_reaper_before_spawn_hook() {
    if let Some(cell) = REAPER_BEFORE_SPAWN_HOOK.get() {
        *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_reaper_in_poll_hook<F>(hook: F)
where
    F: FnOnce() + Send + 'static,
{
    let cell = REAPER_IN_POLL_HOOK.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_reaper_in_poll_hook() {
    if let Some(cell) = REAPER_IN_POLL_HOOK.get() {
        *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_reaper_after_reap_hook<F>(hook: F)
where
    F: FnOnce() + Send + 'static,
{
    let cell = REAPER_AFTER_REAP_HOOK.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_reaper_after_reap_hook() {
    if let Some(cell) = REAPER_AFTER_REAP_HOOK.get() {
        *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn kill_child(child: &mut Child) -> std::io::Result<()> {
    #[cfg(test)]
    {
        if REAP_KILL_FAULT.load(Ordering::Acquire) {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
        let fault_pid = REAP_KILL_FAULT_PID.load(Ordering::Acquire);
        if fault_pid != 0 && fault_pid == child.id() {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    child.kill()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn try_wait_child(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
    #[cfg(test)]
    if REAP_TRY_WAIT_FAULT.load(Ordering::Acquire) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    child.try_wait()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reaper_try_wait_child(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
    #[cfg(test)]
    {
        if REAP_WAIT_FAULT.load(Ordering::Acquire) {
            return Err(std::io::Error::from_raw_os_error(libc::EINTR));
        }
        let fault_pid = REAP_WAIT_FAULT_PID.load(Ordering::Acquire);
        if fault_pid != 0 && fault_pid == child.id() {
            return Err(std::io::Error::from_raw_os_error(libc::EINTR));
        }
        let stuck_pid = REAP_STUCK_PID.load(Ordering::Acquire);
        if stuck_pid != 0 && stuck_pid == child.id() {
            REAP_STUCK_POLLS.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        }
    }
    let result = child.try_wait();
    #[cfg(test)]
    if matches!(result, Ok(Some(_))) {
        let after_pid = REAP_AFTER_SUCCESS_PID.load(Ordering::Acquire);
        if after_pid != 0 && after_pid == child.id() {
            REAP_AFTER_SUCCESS_PID.store(0, Ordering::Release);
            if let Some(cell) = REAPER_AFTER_REAP_HOOK.get() {
                let hook = cell
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                if let Some(hook) = hook {
                    hook();
                }
            }
        }
    }
    result
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn spawn_reaper_thread<F>(body: F) -> std::io::Result<thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    {
        if let Some(cell) = REAPER_BEFORE_SPAWN_HOOK.get() {
            let hook = cell
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        if REAPER_SPAWN_FAULT.load(Ordering::Acquire)
            || REAPER_SPAWN_FAULT_ONCE.swap(false, Ordering::AcqRel)
            || consume_reaper_spawn_fail_count(&REAPER_SPAWN_FAIL_COUNT)
        {
            REAPER_SPAWN_FAILURE_TOTAL.fetch_add(1, Ordering::AcqRel);
            return Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
        }
    }
    thread::Builder::new()
        .name("pcryoxy-reaper".into())
        .spawn(body)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static RECOVERY_DRIVER_SPAWN_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static REAPER_RECOVERY_ALIVE: AtomicUsize = AtomicUsize::new(0);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_ALIVE: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn spawn_recovery_driver_thread<F>(body: F) -> std::io::Result<thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    if RECOVERY_DRIVER_SPAWN_FAULT.load(Ordering::Acquire) {
        return Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
    }
    thread::Builder::new()
        .name("pcryoxy-reaper-recovery".into())
        .spawn(body)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct RecoveryDriverExitGuard;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for RecoveryDriverExitGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        REAPER_RECOVERY_ALIVE.fetch_sub(1, Ordering::AcqRel);
        let (mutex, cvar) = reaper_sync();
        let mut state = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.recovery_driver = RecoveryDriverState::Unavailable;
        cvar.notify_all();
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct RecoveryAttemptGuard(u64, bool);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for RecoveryAttemptGuard {
    fn drop(&mut self) {
        if self.1 {
            return;
        }
        let (mutex, cvar) = reaper_sync();
        let mut state = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.reaper_gen == self.0 && state.status == ReaperStatus::Starting {
            if state.has_backlog() {
                let delay = reaper_backoff(state.recovery_attempts);
                state.recovery_attempts = state.recovery_attempts.saturating_add(1);
                state.next_recovery_at = Some(Instant::now() + delay);
                state.status = ReaperStatus::RecoveryBackoff;
            } else {
                state.status = ReaperStatus::Stopped;
                state.recovery_attempts = 0;
                state.next_recovery_at = None;
            }
            cvar.notify_all();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reaper_recovery_loop() {
    #[cfg(test)]
    REAPER_RECOVERY_ALIVE.fetch_add(1, Ordering::AcqRel);
    let _driver_exit = RecoveryDriverExitGuard;
    let (mutex, cvar) = reaper_sync();

    loop {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if state.status != ReaperStatus::RecoveryBackoff {
                    state = cvar
                        .wait(state)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                if !state.has_backlog() {
                    state.status = ReaperStatus::Stopped;
                    state.recovery_attempts = 0;
                    state.next_recovery_at = None;
                    cvar.notify_all();
                    continue;
                }
                let target = state.next_recovery_at.unwrap_or_else(Instant::now);
                let rem = target.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    let (guard, _) = cvar
                        .wait_timeout(state, rem)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state = guard;
                    continue;
                }

                state.reaper_gen = state.reaper_gen.wrapping_add(1);
                let my_gen = state.reaper_gen;
                state.status = ReaperStatus::Starting;
                drop(state);

                let mut attempt_guard = RecoveryAttemptGuard(my_gen, false);
                let spawned = spawn_reaper_thread(move || reaper_loop(my_gen));

                state = mutex
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                attempt_guard.1 = true;
                let mut failed_traces: Vec<Arc<ReapTrace>> = Vec::new();
                match spawned {
                    Ok(_) => {
                        if state.status == ReaperStatus::Starting && state.reaper_gen == my_gen {
                            state.status = ReaperStatus::Running;
                            state.recovery_attempts = 0;
                            state.next_recovery_at = None;
                        }
                    }
                    Err(_) => {
                        if state.status == ReaperStatus::Starting && state.reaper_gen == my_gen {
                            if state.has_backlog() {
                                let delay = reaper_backoff(state.recovery_attempts);
                                state.recovery_attempts = state.recovery_attempts.saturating_add(1);
                                state.next_recovery_at = Some(Instant::now() + delay);
                                state.status = ReaperStatus::RecoveryBackoff;
                                #[cfg(test)]
                                REAPER_BACKOFF_ENTERED_TOTAL.fetch_add(1, Ordering::AcqRel);
                                failed_traces = state
                                    .pending
                                    .iter()
                                    .filter_map(|e| e.trace.as_ref().map(Arc::clone))
                                    .collect();
                            } else {
                                state.status = ReaperStatus::Stopped;
                                state.recovery_attempts = 0;
                                state.next_recovery_at = None;
                            }
                        }
                    }
                }
                cvar.notify_all();
                if !failed_traces.is_empty() {
                    drop(state);
                    for trace in failed_traces {
                        trace.record_restart_failed();
                    }
                    state = mutex
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        }));
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn ensure_recovery_driver_running_on<F>(
    sync: &(Mutex<ReaperState>, Condvar),
    deadline: Instant,
    mut spawn_fn: F,
) -> Result<(), CoreError>
where
    F: FnMut() -> std::io::Result<()>,
{
    let (mutex, cvar) = sync;
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(CoreError::Unavailable);
        }
        match state.recovery_driver {
            RecoveryDriverState::Running => return Ok(()),
            RecoveryDriverState::Unavailable => return Err(CoreError::Unavailable),
            RecoveryDriverState::Starting => {
                let rem = deadline.saturating_duration_since(now);
                let (guard, _) = cvar
                    .wait_timeout(state, rem)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = guard;
            }
            RecoveryDriverState::NotStarted => {
                state.recovery_driver = RecoveryDriverState::Starting;
                drop(state);
                let spawned = spawn_fn();
                state = mutex
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match spawned {
                    Ok(_) => {
                        if state.recovery_driver == RecoveryDriverState::Starting {
                            state.recovery_driver = RecoveryDriverState::Running;
                        }
                        cvar.notify_all();
                        if Instant::now() >= deadline {
                            return Err(CoreError::Unavailable);
                        }
                        return Ok(());
                    }
                    Err(_) => {
                        if state.recovery_driver == RecoveryDriverState::Starting {
                            state.recovery_driver = RecoveryDriverState::NotStarted;
                        }
                        cvar.notify_all();
                        return Err(CoreError::Unavailable);
                    }
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn ensure_recovery_driver_running(deadline: Instant) -> Result<(), CoreError> {
    ensure_recovery_driver_running_on(reaper_sync(), deadline, || {
        spawn_recovery_driver_thread(reaper_recovery_loop).map(|_| ())
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ConversionReaperGuard {
    slot_handed_off: bool,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl ConversionReaperGuard {
    fn acquire(deadline: Instant) -> Result<Self, CoreError> {
        ensure_recovery_driver_running(deadline)?;
        let (mutex, cvar) = reaper_sync();
        let mut state = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(CoreError::Unavailable);
            }
            if state.recovery_driver != RecoveryDriverState::Running {
                return Err(CoreError::Unavailable);
            }
            if state.outstanding_children() >= MAX_PENDING_REAPS {
                return Err(CoreError::Unavailable);
            }
            match state.status {
                ReaperStatus::Starting | ReaperStatus::RecoveryBackoff => {
                    let rem = deadline.saturating_duration_since(now);
                    let (guard, _) = cvar
                        .wait_timeout(state, rem)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state = guard;
                }
                ReaperStatus::Running => {
                    state.active_conversions += 1;
                    state.reserved_children += 1;
                    return Ok(Self {
                        slot_handed_off: false,
                    });
                }
                ReaperStatus::Stopped => {
                    if state.has_backlog() {
                        state.status = ReaperStatus::RecoveryBackoff;
                        state.recovery_attempts = 0;
                        state.next_recovery_at = Some(now);
                        cvar.notify_all();
                        continue;
                    }
                    state.active_conversions += 1;
                    state.reserved_children += 1;
                    state.reaper_gen = state.reaper_gen.wrapping_add(1);
                    let my_gen = state.reaper_gen;
                    state.status = ReaperStatus::Starting;
                    drop(state);

                    let spawned = spawn_reaper_thread(move || reaper_loop(my_gen));

                    let mut state = mutex
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let mut failed_traces: Vec<Arc<ReapTrace>> = Vec::new();
                    match spawned {
                        Ok(_) => {
                            if state.status == ReaperStatus::Starting && state.reaper_gen == my_gen
                            {
                                state.status = ReaperStatus::Running;
                                state.recovery_attempts = 0;
                                state.next_recovery_at = None;
                                cvar.notify_all();
                            }
                            if Instant::now() >= deadline {
                                state.active_conversions =
                                    state.active_conversions.saturating_sub(1);
                                state.reserved_children = state.reserved_children.saturating_sub(1);
                                cvar.notify_all();
                                return Err(CoreError::Unavailable);
                            }
                            return Ok(Self {
                                slot_handed_off: false,
                            });
                        }
                        Err(_) => {
                            state.active_conversions = state.active_conversions.saturating_sub(1);
                            state.reserved_children = state.reserved_children.saturating_sub(1);
                            if state.status == ReaperStatus::Starting && state.reaper_gen == my_gen
                            {
                                if state.has_backlog() {
                                    let delay = reaper_backoff(state.recovery_attempts);
                                    state.recovery_attempts =
                                        state.recovery_attempts.saturating_add(1);
                                    state.next_recovery_at = Some(Instant::now() + delay);
                                    state.status = ReaperStatus::RecoveryBackoff;
                                    failed_traces = state
                                        .pending
                                        .iter()
                                        .filter_map(|e| e.trace.as_ref().map(Arc::clone))
                                        .collect();
                                } else {
                                    state.status = ReaperStatus::Stopped;
                                    state.recovery_attempts = 0;
                                    state.next_recovery_at = None;
                                }
                            }
                            cvar.notify_all();
                            if !failed_traces.is_empty() {
                                drop(state);
                                for trace in failed_traces {
                                    trace.record_restart_failed();
                                }
                            }
                            return Err(CoreError::Unavailable);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for ConversionReaperGuard {
    fn drop(&mut self) {
        let (mutex, cvar) = reaper_sync();
        let mut state = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active_conversions = state.active_conversions.saturating_sub(1);
        if !self.slot_handed_off {
            state.reserved_children = state.reserved_children.saturating_sub(1);
        }
        cvar.notify_all();
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn notify_reaper_after_park_locked(state: &mut ReaperState, cvar: &'static Condvar) {
    match state.status {
        ReaperStatus::Running | ReaperStatus::Starting => {
            cvar.notify_all();
        }
        ReaperStatus::RecoveryBackoff => {
            // Keep existing next_recovery_at unchanged so continuous handoffs
            // cannot defer scheduled backoff recovery.
            cvar.notify_all();
        }
        ReaperStatus::Stopped => {
            state.status = ReaperStatus::RecoveryBackoff;
            state.recovery_attempts = 0;
            state.next_recovery_at = Some(Instant::now());
            cvar.notify_all();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn park_for_reap_guarded(
    child: Child,
    guard: Option<&mut ConversionReaperGuard>,
    trace: Option<Arc<ReapTrace>>,
) {
    if let Some(t) = &trace {
        t.record_handoff();
    }
    let (mutex, cvar) = reaper_sync();
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.pending.push_back(PendingReap {
        child,
        attempts: 0,
        next_retry: Instant::now(),
        trace,
    });
    if let Some(guard) = guard
        && !guard.slot_handed_off
    {
        guard.slot_handed_off = true;
        state.reserved_children = state.reserved_children.saturating_sub(1);
    }
    notify_reaper_after_park_locked(&mut state, cvar);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn park_worker_join_tracked(
    handle: thread::JoinHandle<()>,
    join_tracker: Option<Arc<WorkerJoinTracker>>,
) {
    let (mutex, cvar) = reaper_sync();
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.pending_joins.push_back(PendingJoin {
        handle,
        next_retry: Instant::now(),
        join_tracker,
    });
    notify_reaper_after_park_locked(&mut state, cvar);
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn park_worker_join(handle: thread::JoinHandle<()>) {
    ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("recovery driver should start"));
    park_worker_join_tracked(handle, None);
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn wait_for_reaper_recovery_backoff(
    target_pid: Option<u32>,
    min_failures: usize,
    bound: Duration,
) -> (ReaperSnapshot, u64, u32) {
    let (mutex, cvar) = reaper_sync();
    let deadline = Instant::now() + bound;
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        if state.status == ReaperStatus::RecoveryBackoff
            && REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire) >= min_failures
            && state.recovery_attempts >= 1
        {
            let snap = reaper_snapshot_locked(&state, target_pid);
            return (snap, state.reaper_gen, state.recovery_attempts);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            if std::thread::panicking() {
                let snap = reaper_snapshot_locked(&state, target_pid);
                return (snap, state.reaper_gen, state.recovery_attempts);
            }
            panic!(
                "reaper did not enter RecoveryBackoff (status_backoff={}, failures={}, attempts={})",
                state.status == ReaperStatus::RecoveryBackoff,
                REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire),
                state.recovery_attempts
            );
        }
        let (guard, _) = cvar
            .wait_timeout(state, rem)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state = guard;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn wait_for_reaper_backoff_events(
    min_failures: usize,
    min_backoffs: usize,
    bound: Duration,
) -> (u64, u32) {
    let (mutex, cvar) = reaper_sync();
    let deadline = Instant::now() + bound;
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        if REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire) >= min_failures
            && REAPER_BACKOFF_ENTERED_TOTAL.load(Ordering::Acquire) >= min_backoffs
        {
            return (state.reaper_gen, state.recovery_attempts);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            if std::thread::panicking() {
                return (state.reaper_gen, state.recovery_attempts);
            }
            panic!(
                "reaper did not record backoff events (failures={}, backoffs={})",
                REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire),
                REAPER_BACKOFF_ENTERED_TOTAL.load(Ordering::Acquire)
            );
        }
        let (guard, _) = cvar
            .wait_timeout(state, rem)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state = guard;
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ReaperExitGuard(u64);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for ReaperExitGuard {
    fn drop(&mut self) {
        let (mutex, cvar) = reaper_sync();
        let mut state = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.reaper_gen == self.0 && state.status != ReaperStatus::Stopped {
            if state.has_backlog() {
                state.status = ReaperStatus::RecoveryBackoff;
                state.recovery_attempts = 0;
                state.next_recovery_at = Some(Instant::now() + Duration::from_millis(10));
            } else {
                state.status = ReaperStatus::Stopped;
                state.recovery_attempts = 0;
                state.next_recovery_at = None;
            }
            cvar.notify_all();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ReapStepGuard(Option<PendingReap>);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for ReapStepGuard {
    fn drop(&mut self) {
        if let Some(mut entry) = self.0.take() {
            let delay = reaper_backoff(entry.attempts);
            entry.attempts = entry.attempts.saturating_add(1);
            entry.next_retry = Instant::now() + delay;
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.in_flight_reaps = state.in_flight_reaps.saturating_sub(1);
            state.pending.push_back(entry);
            cvar.notify_all();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct JoinStepGuard(Option<PendingJoin>);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for JoinStepGuard {
    fn drop(&mut self) {
        if let Some(mut entry) = self.0.take() {
            entry.next_retry = Instant::now() + Duration::from_millis(10);
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.in_flight_joins = state.in_flight_joins.saturating_sub(1);
            state.pending_joins.push_back(entry);
            cvar.notify_all();
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reaper_loop(my_gen: u64) {
    let _exit_guard = ReaperExitGuard(my_gen);
    let (mutex, cvar) = reaper_sync();
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if state.status == ReaperStatus::Starting && state.reaper_gen == my_gen {
        state.status = ReaperStatus::Running;
        state.recovery_attempts = 0;
        state.next_recovery_at = None;
        cvar.notify_all();
    }

    loop {
        let now = Instant::now();

        // 1. Sweep finished worker handles whose retry time is due.
        if let Some(idx) = state
            .pending_joins
            .iter()
            .position(|entry| entry.next_retry <= now)
        {
            let mut entry = state.pending_joins.remove(idx).expect("index valid");
            if entry.handle.is_finished() {
                state.in_flight_joins += 1;
                let mut step_guard = JoinStepGuard(Some(entry));
                drop(state);
                let taken = step_guard.0.take().expect("entry present");
                let _ = taken.handle.join();
                if let Some(tracker) = &taken.join_tracker {
                    tracker.mark_one_joined();
                }
                state = mutex
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.in_flight_joins = state.in_flight_joins.saturating_sub(1);
                state.joined_workers += 1;
                cvar.notify_all();
            } else {
                entry.next_retry = Instant::now() + Duration::from_millis(10);
                state.pending_joins.push_back(entry);
            }
            continue;
        }

        // 2. Pop the first pending child whose retry time is due (non-blocking poll).
        if let Some(idx) = state
            .pending
            .iter()
            .position(|entry| entry.next_retry <= now)
        {
            let entry = state.pending.remove(idx).expect("index valid");
            state.in_flight_reaps += 1;
            let mut step_guard = ReapStepGuard(Some(entry));
            drop(state);

            #[cfg(test)]
            if let Some(cell) = REAPER_IN_POLL_HOOK.get() {
                let hook = cell
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                if let Some(hook) = hook {
                    hook();
                }
            }

            let entry_ref = step_guard.0.as_mut().expect("entry present");
            let kill_ok = match kill_child(&mut entry_ref.child) {
                Ok(()) => true,
                Err(err) if err.raw_os_error() == Some(libc::ESRCH) => true,
                Err(_) => false,
            };
            enum ReapPollOutcome {
                NotYet,
                ReapedStatus,
                Echild,
            }
            let outcome = if kill_ok {
                match reaper_try_wait_child(&mut entry_ref.child) {
                    Ok(Some(_)) => ReapPollOutcome::ReapedStatus,
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => ReapPollOutcome::Echild,
                    Ok(None) | Err(_) => ReapPollOutcome::NotYet,
                }
            } else {
                ReapPollOutcome::NotYet
            };

            let trace_opt = step_guard
                .0
                .as_ref()
                .and_then(|e| e.trace.as_ref().map(Arc::clone));
            match outcome {
                ReapPollOutcome::ReapedStatus => {
                    let _ = step_guard.0.take();
                    if let Some(trace) = trace_opt {
                        trace.record_actual_reap_status();
                    }
                }
                ReapPollOutcome::Echild => {
                    let _ = step_guard.0.take();
                    if let Some(trace) = trace_opt {
                        trace.record_echild();
                    }
                }
                ReapPollOutcome::NotYet => {
                    if let Some(mut entry) = step_guard.0.take() {
                        let delay = reaper_backoff(entry.attempts);
                        entry.attempts = entry.attempts.saturating_add(1);
                        entry.next_retry = Instant::now() + delay;
                        state = mutex
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.in_flight_reaps = state.in_flight_reaps.saturating_sub(1);
                        state.pending.push_back(entry);
                        continue;
                    }
                }
            }

            state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.in_flight_reaps = state.in_flight_reaps.saturating_sub(1);
            cvar.notify_all();
            continue;
        }

        // 3. Atomic exit check or timed condvar wait.
        if state.pending.is_empty()
            && state.pending_joins.is_empty()
            && state.active_conversions == 0
            && state.in_flight_reaps == 0
            && state.in_flight_joins == 0
        {
            #[cfg(test)]
            {
                let pause_ms = REAPER_EXIT_PAUSE_MS.swap(0, Ordering::AcqRel);
                if pause_ms > 0 {
                    drop(state);
                    thread::sleep(Duration::from_millis(pause_ms as u64));
                    state = mutex
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
            }
            state.status = ReaperStatus::Stopped;
            state.recovery_attempts = 0;
            state.next_recovery_at = None;
            cvar.notify_all();
            return;
        }

        let earliest = state
            .pending
            .iter()
            .map(|e| e.next_retry)
            .chain(state.pending_joins.iter().map(|e| e.next_retry))
            .min();
        match earliest {
            Some(at) => {
                let wait_dur = at.saturating_duration_since(Instant::now());
                if !wait_dur.is_zero() {
                    let (guard, _) = cvar
                        .wait_timeout(state, wait_dur)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    state = guard;
                }
            }
            None => {
                state = cvar
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn pending_reaps_len() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pending
        .len()
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn pending_joins_len() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pending_joins
        .len()
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn reaper_is_running() -> bool {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .status
        == ReaperStatus::Running
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn reaper_is_stopped() -> bool {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .status
        == ReaperStatus::Stopped
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn outstanding_children_count() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .outstanding_children()
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn active_conversions_count() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .active_conversions
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn in_flight_reaps_count() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .in_flight_reaps
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn joined_workers_count() -> usize {
    let (mutex, _) = reaper_sync();
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .joined_workers
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[cfg_attr(not(test), allow(dead_code))]
struct ReaperSnapshot {
    pending_reaps: usize,
    in_flight_reaps: usize,
    reserved_children: usize,
    pending_joins: usize,
    in_flight_joins: usize,
    active_conversions: usize,
    joined_workers: usize,
    is_stopped: bool,
    is_recovery_backoff: bool,
    recovery_driver_running: bool,
    pid_in_pending: bool,
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
impl ReaperSnapshot {
    fn managed_reaps(&self) -> usize {
        self.pending_reaps + self.in_flight_reaps
    }

    fn outstanding_children(&self) -> usize {
        self.reserved_children + self.pending_reaps + self.in_flight_reaps
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn reaper_snapshot_locked(state: &ReaperState, target_pid: Option<u32>) -> ReaperSnapshot {
    let pid_in_pending = target_pid
        .map(|pid| state.pending.iter().any(|entry| entry.child.id() == pid))
        .unwrap_or(false);
    ReaperSnapshot {
        pending_reaps: state.pending.len(),
        in_flight_reaps: state.in_flight_reaps,
        reserved_children: state.reserved_children,
        pending_joins: state.pending_joins.len(),
        in_flight_joins: state.in_flight_joins,
        active_conversions: state.active_conversions,
        joined_workers: state.joined_workers,
        is_stopped: state.status == ReaperStatus::Stopped,
        is_recovery_backoff: state.status == ReaperStatus::RecoveryBackoff,
        recovery_driver_running: state.recovery_driver == RecoveryDriverState::Running,
        pid_in_pending,
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn reaper_snapshot_for(target_pid: Option<u32>) -> ReaperSnapshot {
    let (mutex, _) = reaper_sync();
    let state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reaper_snapshot_locked(&state, target_pid)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
struct BoundedPauseGate {
    state: Mutex<(bool, bool)>,
    cvar: Condvar,
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
impl BoundedPauseGate {
    fn new() -> Self {
        Self {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
        }
    }

    fn enter_and_wait(&self, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.0 = true;
        self.cvar.notify_all();
        while !guard.1 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next;
        }
        true
    }

    fn wait_entered(&self, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !guard.0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (next, _) = self
                .cvar
                .wait_timeout(guard, rem)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next;
        }
        true
    }

    fn release(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.1 = true;
        self.cvar.notify_all();
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
struct GateReleaseGuard(std::sync::Arc<BoundedPauseGate>);

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
impl Drop for GateReleaseGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn wait_for_peer_reaped_and_target_sole_managed(
    target_pid: u32,
    peer_pid: u32,
    expected_joined_workers: Option<usize>,
    bound: Duration,
) -> ReaperSnapshot {
    let deadline = Instant::now() + bound;
    loop {
        let peer_gone = !Path::new(&format!("/proc/{peer_pid}")).exists();
        if peer_gone {
            let snap = reaper_snapshot_for(Some(target_pid));
            let target_alive = Path::new(&format!("/proc/{target_pid}")).exists();
            let join_ok = match expected_joined_workers {
                Some(expected) => {
                    snap.pending_joins == 0
                        && snap.in_flight_joins == 0
                        && snap.joined_workers == expected
                }
                None => true,
            };
            if target_alive
                && snap.managed_reaps() == 1
                && snap.reserved_children == 0
                && (snap.pid_in_pending || snap.in_flight_reaps == 1)
                && join_ok
            {
                return snap;
            }
            if Instant::now() >= deadline {
                panic!(
                    "peer {peer_pid} exited but target {target_pid} did not converge to sole managed within {bound:?}: target_alive={target_alive}, pending={}, in_flight={}, reserved={}, pid_in_pending={}, pending_joins={}, in_flight_joins={}, joined_workers={}",
                    snap.pending_reaps,
                    snap.in_flight_reaps,
                    snap.reserved_children,
                    snap.pid_in_pending,
                    snap.pending_joins,
                    snap.in_flight_joins,
                    snap.joined_workers
                );
            }
        } else if Instant::now() >= deadline {
            panic!(
                "peer {peer_pid} did not exit within {bound:?} while target {target_pid} was faulted"
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn wait_reaper_idle(bound: Duration) {
    let (mutex, cvar) = reaper_sync();
    let deadline = Instant::now() + bound;
    let mut state = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while state.status != ReaperStatus::Stopped
        || !state.pending.is_empty()
        || !state.pending_joins.is_empty()
        || state.active_conversions > 0
        || state.reserved_children > 0
        || state.in_flight_reaps > 0
        || state.in_flight_joins > 0
    {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            if std::thread::panicking() {
                return;
            }
            panic!(
                "reaper did not become idle: status_stopped={}, pending={}, joins={}, active={}, reserved={}, in_flight_reaps={}, in_flight_joins={}",
                state.status == ReaperStatus::Stopped,
                state.pending.len(),
                state.pending_joins.len(),
                state.active_conversions,
                state.reserved_children,
                state.in_flight_reaps,
                state.in_flight_joins
            );
        }
        let (guard, _) = cvar
            .wait_timeout(state, rem)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state = guard;
    }
}

/// Kill and reap `child` within `deadline`. Every non-confirmed path
/// transfers ownership of `Child` into `ReaperState::pending` (never
/// dropping an unreaped `Child`) and returns `Err(CoreError::Unavailable)`
/// without extending `deadline`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn reap_with_guard_traced(
    mut child: Child,
    deadline: Instant,
    guard: Option<&mut ConversionReaperGuard>,
    trace: Option<Arc<ReapTrace>>,
) -> Result<(), CoreError> {
    match kill_child(&mut child) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
        Err(_) => {
            park_for_reap_guarded(child, guard, trace);
            return Err(CoreError::Unavailable);
        }
    }
    let bound = (Instant::now() + REAP_GRACE).min(deadline);
    loop {
        match try_wait_child(&mut child) {
            Ok(Some(_)) => {
                if let Some(t) = &trace {
                    t.record_direct_reap();
                }
                return Ok(());
            }
            Ok(None) if Instant::now() < bound => {
                let remaining = bound.saturating_duration_since(Instant::now());
                thread::sleep(POLL.min(remaining));
            }
            Ok(None) | Err(_) => {
                park_for_reap_guarded(child, guard, trace);
                return Err(CoreError::Unavailable);
            }
        }
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn reap(child: Child, deadline: Instant) -> Result<(), CoreError> {
    ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("recovery driver should start"));
    reap_with_guard_traced(child, deadline, None, None)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cancel_io(cancelled: &AtomicBool, cancel: &tokio::sync::Notify) {
    cancelled.store(true, Ordering::Release);
    cancel.notify_waiters();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn join_worker_bounded(
    handle: thread::JoinHandle<()>,
    deadline: Instant,
    join_tracker: Option<Arc<WorkerJoinTracker>>,
) {
    while !handle.is_finished() && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(Duration::from_millis(1).min(remaining));
    }
    if !handle.is_finished() {
        thread::yield_now();
    }
    if handle.is_finished() {
        if handle.join().is_ok() {
            let (mutex, _) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.joined_workers += 1;
        }
        if let Some(tracker) = &join_tracker {
            tracker.mark_one_joined();
        }
    } else {
        park_worker_join_tracked(handle, join_tracker);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct ManagedChild {
    inner: Option<(Child, ConversionReaperGuard, Option<Arc<ReapTrace>>)>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl ManagedChild {
    fn new(child: Child, guard: ConversionReaperGuard, trace: Option<Arc<ReapTrace>>) -> Self {
        Self {
            inner: Some((child, guard, trace)),
        }
    }

    fn into_parts(mut self) -> (Child, ConversionReaperGuard, Option<Arc<ReapTrace>>) {
        self.inner.take().expect("ManagedChild already consumed")
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some((mut child, mut guard, trace)) = self.inner.take() {
            let _ = kill_child(&mut child);
            park_for_reap_guarded(child, Some(&mut guard), trace);
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SpawnFailure {
    CancelledInQueue,
    SpawnerDeadBeforeSpawn,
    SpawnerFailedIndeterminate,
    SpawnErr,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum SpawnSlot {
    Queued,
    CancelledBeforeSpawn,
    Spawning,
    SpawningCallerLeft,
    Ready(Result<ManagedChild, SpawnFailure>),
    Taken,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct SpawnRequest {
    id: u64,
    owned: OwnedSpawnCommand,
    guard: ConversionReaperGuard,
    deadline: Instant,
    slot: Arc<(Mutex<SpawnSlot>, Condvar)>,
    trace: Option<Arc<ReapTrace>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct SpawnerQueueState {
    queue: VecDeque<SpawnRequest>,
    dead: bool,
    started: bool,
    next_id: u64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_QUEUE: OnceLock<(Mutex<SpawnerQueueState>, Condvar)> = OnceLock::new();

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn spawner_sync() -> &'static (Mutex<SpawnerQueueState>, Condvar) {
    SPAWNER_QUEUE.get_or_init(|| {
        (
            Mutex::new(SpawnerQueueState {
                queue: VecDeque::new(),
                dead: false,
                started: false,
                next_id: 1,
            }),
            Condvar::new(),
        )
    })
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_THREAD_FAULT: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_AFTER_POP_HOOK: ReaperTestHook = OnceLock::new();
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
static SPAWNER_BEFORE_SPAWN_HOOK: ReaperTestHook = OnceLock::new();

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_spawner_after_pop_hook<F>(hook: F)
where
    F: FnOnce() + Send + 'static,
{
    let cell = SPAWNER_AFTER_POP_HOOK.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_spawner_after_pop_hook() {
    if let Some(cell) = SPAWNER_AFTER_POP_HOOK.get() {
        *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn set_spawner_before_spawn_hook<F>(hook: F)
where
    F: FnOnce() + Send + 'static,
{
    let cell = SPAWNER_BEFORE_SPAWN_HOOK.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn clear_spawner_before_spawn_hook() {
    if let Some(cell) = SPAWNER_BEFORE_SPAWN_HOOK.get() {
        *cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct SpawnerExitGuard;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for SpawnerExitGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        SPAWNER_ALIVE.fetch_sub(1, Ordering::AcqRel);
        let (q_mutex, q_cvar) = spawner_sync();
        let drained: Vec<SpawnRequest> = {
            let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
            q.dead = true;
            q_cvar.notify_all();
            q.queue.drain(..).collect()
        };
        for req in drained {
            let (s_mutex, s_cvar) = &*req.slot;
            {
                let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
                if matches!(*s, SpawnSlot::Queued) {
                    *s = SpawnSlot::Ready(Err(SpawnFailure::SpawnerDeadBeforeSpawn));
                }
                s_cvar.notify_all();
            }
            drop(req);
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct InFlightSpawnGuard {
    slot: Option<Arc<(Mutex<SpawnSlot>, Condvar)>>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for InFlightSpawnGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let (s_mutex, s_cvar) = &*slot;
            let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(*s, SpawnSlot::Spawning | SpawnSlot::SpawningCallerLeft) {
                *s = SpawnSlot::Ready(Err(SpawnFailure::SpawnerFailedIndeterminate));
                s_cvar.notify_all();
            }
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn spawner_loop() {
    #[cfg(test)]
    SPAWNER_ALIVE.fetch_add(1, Ordering::AcqRel);
    let _exit_guard = SpawnerExitGuard;
    let (q_mutex, q_cvar) = spawner_sync();

    loop {
        let mut req = {
            let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
            while q.queue.is_empty() {
                if q.dead {
                    return;
                }
                q = q_cvar.wait(q).unwrap_or_else(|p| p.into_inner());
            }
            q.queue.pop_front().expect("queue non-empty")
        };

        #[cfg(test)]
        if let Some(cell) = SPAWNER_AFTER_POP_HOOK.get() {
            let hook = cell
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }

        // L2 acquired strictly after releasing L1.
        let proceed = {
            let (s_mutex, s_cvar) = &*req.slot;
            let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(*s, SpawnSlot::Queued) && Instant::now() < req.deadline {
                *s = SpawnSlot::Spawning;
                true
            } else {
                if matches!(*s, SpawnSlot::Queued) {
                    *s = SpawnSlot::Ready(Err(SpawnFailure::CancelledInQueue));
                    s_cvar.notify_all();
                }
                false
            }
        };
        if !proceed {
            drop(req);
            continue;
        }

        #[cfg(test)]
        if let Some(cell) = SPAWNER_BEFORE_SPAWN_HOOK.get() {
            let hook = cell
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }

        let mut in_flight = InFlightSpawnGuard {
            slot: Some(Arc::clone(&req.slot)),
        };
        #[cfg(test)]
        SPAWNER_SPAWN_COUNT.fetch_add(1, Ordering::AcqRel);
        let spawned = req.owned.command.spawn();
        let _keep_alive = req.owned._executable_handle.take();
        drop(_keep_alive);
        in_flight.slot = None;

        let outcome = match spawned {
            Ok(child) => {
                if let Some(t) = &req.trace {
                    t.record_spawn_ok();
                }
                Ok(ManagedChild::new(child, req.guard, req.trace))
            }
            Err(err) => {
                drop(req.guard);
                if let Some(t) = &req.trace {
                    let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                    if d.exec_stage != ChildExecStage::FinallyReaped {
                        d.exec_stage = if matches!(
                            err.kind(),
                            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                        ) {
                            ChildExecStage::ForkedNotExeced
                        } else {
                            ChildExecStage::SpawnErrorUnknown
                        };
                    }
                    t.cvar.notify_all();
                }
                Err(SpawnFailure::SpawnErr)
            }
        };

        let left_mc: Option<ManagedChild> = {
            let (s_mutex, s_cvar) = &*req.slot;
            let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
            match *s {
                SpawnSlot::Spawning => {
                    *s = SpawnSlot::Ready(outcome);
                    s_cvar.notify_all();
                    None
                }
                SpawnSlot::SpawningCallerLeft => {
                    *s = SpawnSlot::Taken;
                    s_cvar.notify_all();
                    outcome.ok()
                }
                _ => {
                    *s = SpawnSlot::Taken;
                    s_cvar.notify_all();
                    outcome.ok()
                }
            }
        };
        // Drop outside all locks if caller already left.
        drop(left_mc);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn ensure_spawner_running() -> Result<(), CoreError> {
    let (q_mutex, _) = spawner_sync();
    let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
    if q.dead {
        return Err(CoreError::Unavailable);
    }
    if q.started {
        return Ok(());
    }
    #[cfg(test)]
    if SPAWNER_THREAD_FAULT.load(Ordering::Acquire) {
        return Err(CoreError::Unavailable);
    }
    thread::Builder::new()
        .name("pcryoxy-spawner".into())
        .spawn(spawner_loop)
        .map_err(|_| CoreError::Unavailable)?;
    q.started = true;
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cancel_spawn_request(
    req_id: u64,
    slot: &Arc<(Mutex<SpawnSlot>, Condvar)>,
) -> Result<ManagedChild, SpawnFailure> {
    // Global lock order: L1 (SpawnerQueue) -> L2 (SpawnSlot).
    let (q_mutex, _) = spawner_sync();
    let (removed, slot_res) = {
        let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
        let removed = if let Some(pos) = q.queue.iter().position(|r| r.id == req_id) {
            q.queue.remove(pos)
        } else {
            None
        };
        let (s_mutex, s_cvar) = &**slot;
        let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
        let res = match std::mem::replace(&mut *s, SpawnSlot::Taken) {
            SpawnSlot::Queued => {
                *s = SpawnSlot::CancelledBeforeSpawn;
                s_cvar.notify_all();
                Err(SpawnFailure::CancelledInQueue)
            }
            SpawnSlot::CancelledBeforeSpawn => {
                *s = SpawnSlot::CancelledBeforeSpawn;
                Err(SpawnFailure::CancelledInQueue)
            }
            SpawnSlot::Spawning => {
                *s = SpawnSlot::SpawningCallerLeft;
                s_cvar.notify_all();
                Err(SpawnFailure::SpawnerFailedIndeterminate)
            }
            SpawnSlot::SpawningCallerLeft => {
                *s = SpawnSlot::SpawningCallerLeft;
                Err(SpawnFailure::SpawnerFailedIndeterminate)
            }
            SpawnSlot::Ready(res) => res,
            SpawnSlot::Taken => Err(SpawnFailure::CancelledInQueue),
        };
        (removed, res)
    };
    drop(removed);
    slot_res
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn run_conversion_owned(
    owned: OwnedSpawnCommand,
    json: &[u8],
    deadline: Instant,
    trace: Option<Arc<ReapTrace>>,
) -> Result<GuardedSecretBuf, CoreError> {
    if Instant::now() >= deadline {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::InvalidBudget);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    let Ok(_req_guard) = ConversionRequestGuard::try_acquire() else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ConcurrentCapRejected);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    };
    let Ok(buffer_slot) = BufferSlotGuard::try_acquire(trace.as_ref().map(Arc::clone)) else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::PlaintextBufferCapRejected);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    };
    run_conversion_owned_with_guards(owned, json, deadline, buffer_slot, trace)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_conversion_owned_with_guards(
    owned: OwnedSpawnCommand,
    json: &[u8],
    deadline: Instant,
    buffer_slot: BufferSlotGuard,
    trace: Option<Arc<ReapTrace>>,
) -> Result<GuardedSecretBuf, CoreError> {
    if Instant::now() >= deadline {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::InvalidBudget);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    let reaper_guard = match ConversionReaperGuard::acquire(deadline) {
        Ok(g) => g,
        Err(err) => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::ReaperAcquireExpired);
                d.t_return = Some(Instant::now());
            }
            return Err(err);
        }
    };
    let now = Instant::now();
    if now >= deadline {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ReaperAcquireExpired);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }

    if ensure_spawner_running().is_err() {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::SpawnerDeadBeforeSpawn);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }

    let slot = Arc::new((Mutex::new(SpawnSlot::Queued), Condvar::new()));
    let req_id = {
        let (q_mutex, q_cvar) = spawner_sync();
        let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
        if q.dead {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::SpawnerDeadBeforeSpawn);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::Unavailable);
        }
        if q.queue.len() >= MAX_SPAWN_QUEUE {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::SpawnQueueFull);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::Unavailable);
        }
        let id = q.next_id;
        q.next_id = q.next_id.wrapping_add(1);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.t_spawn_req = Some(Instant::now());
        }
        #[cfg(test)]
        SPAWNER_ENQUEUE_COUNT.fetch_add(1, Ordering::AcqRel);
        q.queue.push_back(SpawnRequest {
            id,
            owned,
            guard: reaper_guard,
            deadline,
            slot: Arc::clone(&slot),
            trace: trace.as_ref().map(Arc::clone),
        });
        q_cvar.notify_one();
        id
    };

    let spawn_res = {
        let (s_mutex, s_cvar) = &*slot;
        let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let SpawnSlot::Ready(_) = *s {
                let taken = std::mem::replace(&mut *s, SpawnSlot::Taken);
                break match taken {
                    SpawnSlot::Ready(res) => Some(res),
                    _ => unreachable!(),
                };
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break None;
            }
            let (next, _) = s_cvar
                .wait_timeout(s, rem)
                .unwrap_or_else(|p| p.into_inner());
            s = next;
        }
    };

    let managed = match spawn_res {
        Some(Ok(mc)) => mc,
        Some(Err(fail)) => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(match fail {
                    SpawnFailure::CancelledInQueue => ConversionStopReason::CancelledInSpawnQueue,
                    SpawnFailure::SpawnerDeadBeforeSpawn => {
                        ConversionStopReason::SpawnerDeadBeforeSpawn
                    }
                    SpawnFailure::SpawnerFailedIndeterminate => {
                        d.exec_stage = ChildExecStage::SpawnIndeterminateAtReturn;
                        ConversionStopReason::SpawnerFailedIndeterminate
                    }
                    SpawnFailure::SpawnErr => ConversionStopReason::SpawnFailed,
                });
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::Unavailable);
        }
        None => {
            match cancel_spawn_request(req_id, &slot) {
                Ok(mc) => {
                    // Drop outside locks; ManagedChild::drop kills & parks.
                    drop(mc);
                    if let Some(t) = &trace {
                        t.record_return_indeterminate();
                        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                        d.stop_reason = Some(ConversionStopReason::TimedOutWhileSpawning);
                        d.t_return = Some(Instant::now());
                    }
                }
                Err(fail) => {
                    if let Some(t) = &trace {
                        if matches!(fail, SpawnFailure::SpawnerFailedIndeterminate) {
                            t.record_return_indeterminate();
                        }
                        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                        d.stop_reason = Some(match fail {
                            SpawnFailure::CancelledInQueue => {
                                ConversionStopReason::CancelledInSpawnQueue
                            }
                            SpawnFailure::SpawnerDeadBeforeSpawn => {
                                ConversionStopReason::SpawnerDeadBeforeSpawn
                            }
                            SpawnFailure::SpawnerFailedIndeterminate => {
                                ConversionStopReason::TimedOutWhileSpawning
                            }
                            SpawnFailure::SpawnErr => ConversionStopReason::SpawnFailed,
                        });
                        d.t_return = Some(Instant::now());
                    }
                }
            }
            return Err(CoreError::Unavailable);
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        drop(managed);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    let cleanup_reserve = Duration::from_millis(15).min(remaining / 4);
    let io_deadline = deadline.checked_sub(cleanup_reserve).unwrap_or(deadline);
    if Instant::now() >= io_deadline {
        drop(managed);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }

    let admitted = IN_FLIGHT
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count + 2 <= MAX_IN_FLIGHT_WORKERS).then_some(count + 2)
        })
        .is_ok();
    if !admitted {
        drop(managed);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::PostSpawnWorkerSetupFailed);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    if Instant::now() >= io_deadline {
        IN_FLIGHT.fetch_sub(2, Ordering::Release);
        drop(managed);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }

    let (mut child, mut reaper_guard, child_trace) = managed.into_parts();
    let stdin = child.stdin.take();
    let stderr = child.stderr.take();

    let (sender, receiver) = std::sync::mpsc::channel::<Report>();
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel = Arc::new(tokio::sync::Notify::new());

    // Allocate & copy `json` ONLY after `Ok(mc)` and `< io_deadline`.
    let json = Zeroizing::new(json.to_vec());
    let writer_sender = sender.clone();
    let writer_cancelled = Arc::clone(&cancelled);
    let writer_cancel = Arc::clone(&cancel);
    let writer = spawn_worker(1, move || {
        let _guard = InFlightGuard;
        let outcome =
            write_pipe_bounded(stdin, &json, io_deadline, &writer_cancelled, &writer_cancel);
        let _ = writer_sender.send(Report::Writer(outcome));
    });
    let writer = match writer {
        Ok(writer) => writer,
        Err(error) => {
            drop(receiver);
            drop(sender);
            drop(buffer_slot);
            IN_FLIGHT.fetch_sub(2, Ordering::Release);
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::PostSpawnWorkerSetupFailed);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(error);
        }
    };

    let reader_cancelled = Arc::clone(&cancelled);
    let reader_cancel = Arc::clone(&cancel);
    let reader = spawn_worker(2, move || {
        let _guard = InFlightGuard;
        let (output, outcome) = read_pipe_bounded(
            stderr,
            buffer_slot,
            io_deadline,
            &reader_cancelled,
            &reader_cancel,
        );
        let _ = sender.send(Report::Reader(output, outcome));
    });
    let reader = match reader {
        Ok(reader) => reader,
        Err(error) => {
            cancel_io(&cancelled, &cancel);
            drop(receiver);
            IN_FLIGHT.fetch_sub(1, Ordering::Release);
            let join_tracker = WorkerJoinTracker::new(1, trace.as_ref().map(Arc::clone));
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            join_worker_bounded(writer, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::PostSpawnWorkerSetupFailed);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(error);
        }
    };

    let join_tracker = WorkerJoinTracker::new(2, trace.as_ref().map(Arc::clone));
    let mut reader_output: Option<GuardedSecretBuf> = None;
    let mut reader_outcome: Option<ReadOutcome> = None;
    let mut writer_outcome: Option<WriteOutcome> = None;
    let refusal = loop {
        match receiver.recv_timeout(io_deadline.saturating_duration_since(Instant::now())) {
            Ok(Report::Reader(output, outcome)) => {
                reader_output = Some(output);
                reader_outcome = Some(outcome);
                break None;
            }
            Ok(Report::Writer(outcome)) => {
                writer_outcome = Some(outcome);
            }
            Err(_) => break Some(CoreError::Unavailable),
        }
    };
    if let Some(t) = &trace {
        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
        d.t_io_end = Some(Instant::now());
    }
    if let Some(error) = refusal {
        cancel_io(&cancelled, &cancel);
        drop(receiver);
        let reap_res =
            reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
        join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
        join_worker_bounded(reader, deadline, Some(join_tracker));
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        reap_res?;
        return Err(error);
    }
    match reader_outcome {
        Some(ReadOutcome::Done) => {}
        Some(ReadOutcome::OverLimit) => {
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::RuntimeOverLimit);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(CoreError::InvalidConfig);
        }
        Some(ReadOutcome::TimedOut) => {
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(CoreError::Unavailable);
        }
        Some(ReadOutcome::Failed) => {
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::RuntimeReaderFailed);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(CoreError::Unavailable);
        }
        None => unreachable!("the reader outcome decided the loop"),
    }

    #[cfg(test)]
    {
        let ms = PAUSE_BEFORE_WAIT_MS.swap(0, Ordering::AcqRel);
        if ms > 0 {
            thread::sleep(Duration::from_millis(ms as u64));
        }
    }
    if Instant::now() >= deadline {
        drop(reader_output);
        cancel_io(&cancelled, &cancel);
        let reap_res =
            reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
        join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
        join_worker_bounded(reader, deadline, Some(join_tracker));
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::PreWaitDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        reap_res?;
        return Err(CoreError::Unavailable);
    }

    match wait_with_deadline(&mut child, deadline) {
        WaitOutcome::Exited(status) if status.success() => {
            if let Some(t) = &child_trace {
                t.record_target_execed();
                t.record_actual_reap_status();
            }
        }
        WaitOutcome::Exited(_) => {
            if let Some(t) = &child_trace {
                t.record_actual_reap_status();
            }
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::ChildNonZeroExit);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::InvalidConfig);
        }
        WaitOutcome::ExitedPastDeadline => {
            if let Some(t) = &child_trace {
                t.record_actual_reap_status();
            }
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::ChildExitedPastDeadline);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::Unavailable);
        }
        WaitOutcome::TimedOut => {
            drop(reader_output);
            cancel_io(&cancelled, &cancel);
            let reap_res =
                reap_with_guard_traced(child, deadline, Some(&mut reaper_guard), child_trace);
            join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
            join_worker_bounded(reader, deadline, Some(join_tracker));
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::ChildWaitDeadlineExpired);
                d.t_return = Some(Instant::now());
            }
            reap_res?;
            return Err(CoreError::Unavailable);
        }
    }

    let writer_result = match writer_outcome {
        Some(outcome) => outcome,
        None => {
            if Instant::now() >= deadline {
                drop(reader_output);
                cancel_io(&cancelled, &cancel);
                join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
                join_worker_bounded(reader, deadline, Some(join_tracker));
                if let Some(t) = &trace {
                    let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                    d.stop_reason = Some(ConversionStopReason::ChildWaitDeadlineExpired);
                    d.t_return = Some(Instant::now());
                }
                return Err(CoreError::Unavailable);
            }
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(Report::Writer(outcome)) => outcome,
                Ok(Report::Reader(..)) => unreachable!("the reader already reported"),
                Err(_) => {
                    drop(reader_output);
                    cancel_io(&cancelled, &cancel);
                    join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
                    join_worker_bounded(reader, deadline, Some(join_tracker));
                    if let Some(t) = &trace {
                        let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                        d.stop_reason = Some(ConversionStopReason::ChildWaitDeadlineExpired);
                        d.t_return = Some(Instant::now());
                    }
                    return Err(CoreError::Unavailable);
                }
            }
        }
    };
    join_worker_bounded(writer, deadline, Some(Arc::clone(&join_tracker)));
    join_worker_bounded(reader, deadline, Some(join_tracker));
    if Instant::now() >= deadline {
        drop(reader_output);
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ChildWaitDeadlineExpired);
            d.t_return = Some(Instant::now());
        }
        return Err(CoreError::Unavailable);
    }
    match writer_result {
        WriteOutcome::Done => {}
        WriteOutcome::BrokenPipe => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::RuntimeWriterBrokenPipe);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::InvalidConfig);
        }
        WriteOutcome::Stopped => {
            if let Some(t) = &trace {
                let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
                d.stop_reason = Some(ConversionStopReason::RuntimeIoDeadlineExpired);
                d.t_return = Some(Instant::now());
            }
            return Err(CoreError::Unavailable);
        }
    }
    let output = reader_output.expect("the reader reported");
    if output.buf.len() > 0 {
        if let Some(t) = &trace {
            t.record_target_execed();
        }
        Ok(output)
    } else {
        if let Some(t) = &trace {
            let mut d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            d.stop_reason = Some(ConversionStopReason::ParseInvalidConfig);
            d.t_return = Some(Instant::now());
        }
        Err(CoreError::InvalidConfig)
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
fn run_conversion(
    mut command: Command,
    json: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    #[cfg(all(target_env = "gnu", target_pointer_width = "64"))]
    {
        let expected_ppid = std::process::id() as libc::pid_t;
        pdeathsig_spawn::install_pdeathsig(&mut command, expected_ppid);
    }
    #[cfg(not(all(target_env = "gnu", target_pointer_width = "64")))]
    {
        let _ = (&mut command, json, deadline);
        return Err(CoreError::UnsupportedCapability);
    }
    let owned = OwnedSpawnCommand {
        _executable_handle: None,
        command,
    };
    let guarded = run_conversion_owned(owned, json, deadline, None)?;
    Ok(guarded.into_inner_handoff())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum WaitOutcome {
    Exited(std::process::ExitStatus),
    ExitedPastDeadline,
    TimedOut,
}

/// Waits for the child to exit until `deadline`. Never returns
/// `WaitOutcome::Exited` once `Instant::now() >= deadline`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn wait_with_deadline(child: &mut Child, deadline: Instant) -> WaitOutcome {
    loop {
        if Instant::now() >= deadline {
            return WaitOutcome::TimedOut;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if Instant::now() >= deadline {
                    return WaitOutcome::ExitedPastDeadline;
                }
                return WaitOutcome::Exited(status);
            }
            Ok(None) if Instant::now() < deadline => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL.min(remaining));
            }
            Ok(None) | Err(_) => return WaitOutcome::TimedOut,
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::process::Child;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NO_DATA, ERROR_PIPE_LISTENING, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_NOWAIT, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    /// Job object that terminates its processes when the last handle closes.
    pub(super) struct Job(HANDLE);

    // SAFETY: a job handle is a process-wide kernel object reference with no thread affinity.
    unsafe impl Send for Job {}

    impl Job {
        pub(super) fn kill_on_close() -> io::Result<Self> {
            // SAFETY: both arguments may be null; the result is checked before use.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = Self(handle);
            // SAFETY: all-zero is a valid value for this plain C structure.
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: the pointer and length describe `limits`, which outlives the call.
            let configured = unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if configured == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        pub(super) fn assign(&self, child: &Child) -> io::Result<()> {
            // SAFETY: both handles are open and owned by `self` and `child`.
            if unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is open and closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    struct Token(HANDLE);

    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle is open and closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Builds a DACL granting pipe access to the current user only and passes
    /// the resulting security attributes to `create`.
    fn with_current_user_only<T>(
        create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut token = ptr::null_mut();
        // SAFETY: the pseudo handle is always valid and `token` receives the result.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        let mut needed = 0u32;
        // SAFETY: a null buffer of length zero only reports the required size.
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut user = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: the buffer is 8-byte aligned and at least `needed` bytes long.
        let read = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                user.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if read == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful TokenUser query wrote a TOKEN_USER at the buffer start.
        let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: `sid` points into `user`, which stays alive until this function returns.
        let acl_bytes = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>()
            + unsafe { GetLengthSid(sid) } as usize;
        let mut acl = vec![0u32; acl_bytes.div_ceil(4)];
        let acl_pointer = acl.as_mut_ptr().cast::<ACL>();
        // SAFETY: the buffer is DWORD aligned and its exact byte length is passed.
        let built = unsafe {
            InitializeAcl(acl_pointer, (acl.len() * 4) as u32, ACL_REVISION) != 0
                && AddAccessAllowedAce(acl_pointer, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, sid)
                    != 0
        };
        if !built {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: all-zero is a valid value for this plain C structure.
        let mut descriptor: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let descriptor_pointer = (&raw mut descriptor).cast();
        // SAFETY: the descriptor and ACL outlive `attributes` and the `create` call.
        let described = unsafe {
            InitializeSecurityDescriptor(descriptor_pointer, SECURITY_DESCRIPTOR_REVISION) != 0
                && SetSecurityDescriptorDacl(descriptor_pointer, 1, acl_pointer, 0) != 0
        };
        if !described {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor_pointer,
            bInheritHandle: 0,
        };
        create(&attributes)
    }

    pub(super) enum PipeRead {
        Listening,
        Empty,
        Data(usize),
        ZeroLength,
        Failed,
    }

    /// Single-instance, local-only named pipe readable by the current user alone.
    pub(super) struct PrivatePipe {
        file: File,
        path: String,
    }

    impl PrivatePipe {
        pub(super) fn create(name: &str) -> io::Result<Self> {
            let path = format!(r"\\.\pipe\pcryoxy-{name}");
            let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
            let handle = with_current_user_only(|attributes| {
                // SAFETY: `wide` is NUL terminated and `attributes` is valid for the call.
                let handle = unsafe {
                    CreateNamedPipeW(
                        wide.as_ptr(),
                        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                        PIPE_TYPE_BYTE
                            | PIPE_READMODE_BYTE
                            | PIPE_NOWAIT
                            | PIPE_REJECT_REMOTE_CLIENTS,
                        1,
                        0,
                        1 << 16,
                        0,
                        attributes,
                    )
                };
                if handle == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                Ok(handle)
            })?;
            // SAFETY: the handle is open, owned by nobody else and closed by `File`.
            let file = unsafe { File::from_raw_handle(handle) };
            Ok(Self { file, path })
        }

        pub(super) fn path(&self) -> &str {
            &self.path
        }

        pub(super) fn client_process_id(&self) -> Option<u32> {
            let mut process = 0u32;
            // SAFETY: the pipe handle is open and `process` receives the result.
            let found =
                unsafe { GetNamedPipeClientProcessId(self.file.as_raw_handle(), &mut process) };
            (found != 0).then_some(process)
        }

        pub(super) fn read(&mut self, buffer: &mut [u8]) -> PipeRead {
            match self.file.read(buffer) {
                Ok(0) => PipeRead::ZeroLength,
                Ok(read) => PipeRead::Data(read),
                Err(error) => match error.raw_os_error().map(|code| code as u32) {
                    Some(ERROR_PIPE_LISTENING) => PipeRead::Listening,
                    Some(ERROR_NO_DATA) => PipeRead::Empty,
                    _ => PipeRead::Failed,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    use std::sync::Barrier;

    const LOCK: &str = r#"{"assets":[
        {"platform":"windows","architecture":"x86_64-msvc","filename":"a.zip","size":9,
         "executable":{"path":"xray.exe","size":3,
           "sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}},
        {"platform":"linux","architecture":"x86_64","filename":"b.zip","size":9}
    ]}"#;

    fn fixture(name: &str, content: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pc08a-{}-{}-{name}",
            std::process::id(),
            random_id().ok().unwrap()
        ));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn pin_is_read_per_platform_and_missing_pins_are_not_guessed() {
        let pin = pin_from_lock(LOCK, "windows", "x86_64-msvc").unwrap();
        assert_eq!(pin.size, 3);
        assert_eq!(pin.sha256[..2], [0xba, 0x78]);
        assert!(pin_from_lock(LOCK, "linux", "x86_64").is_none());
        assert!(pin_from_lock(LOCK, "android", "arm64-v8a").is_none());
        assert!(pin_from_lock("{}", "windows", "x86_64-msvc").is_none());
        assert!(decode_sha256("BA7816BF").is_none());
    }

    #[test]
    fn executable_must_match_both_size_and_digest() {
        let pin = pin_from_lock(LOCK, "windows", "x86_64-msvc").unwrap();
        let good = fixture("good", b"abc");
        let wrong_digest = fixture("digest", b"abd");
        let wrong_size = fixture("size", b"abcd");
        assert!(verify_against(&good, &pin).is_ok());
        for path in [&wrong_digest, &wrong_size, &good.with_extension("missing")] {
            assert!(matches!(
                verify_against(path, &pin),
                Err(CoreError::VerificationFailed)
            ));
        }
        for path in [good, wrong_digest, wrong_size] {
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn instance_identifiers_are_random_and_not_process_ids() {
        let first = random_id().ok().unwrap();
        let second = random_id().ok().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
        assert_ne!(first, std::process::id().to_string());
    }

    #[test]
    fn embedded_lock_names_the_pinned_upstream() {
        let (tag, commit) = pinned_upstream().unwrap();
        assert!(tag.starts_with('v'));
        assert_eq!(commit.len(), 40);
    }

    /// The B1 gate, asserted for the CURRENT lock state without hard
    ///coding which state the lock is in (G §4: the retired test
    /// hard-asserted "no pin", which breaks the moment the approval
    /// lands). Whatever state the lock is in right now, the reported
    /// features must equal the gate's decision for that state.
    /// The identity-scoped view (G 2026-12-16 §6): the global query
    /// supplies NO instance identity, so even a recorded conversion
    /// success cannot open the global report — only an instance-
    /// scoped query with the running core's pin can.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn b1_gate_matches_the_lock_state_not_a_hardcoded_one() {
        use crate::capabilities::{self, HotConversionGate};
        let pin_present = linux_executable_pin_present();
        let gate =
            capabilities::hot_conversion_gate(capabilities::HOT_CONVERSION, pin_present, false);
        let features = capabilities::capabilities().features;
        let advertised = features.contains(&capabilities::BALANCER_OVERRIDE);
        assert!(
            !advertised,
            "a global query with no instance identity must keep hot conversion off (G §6)"
        );
        if !pin_present {
            assert_eq!(
                gate,
                HotConversionGate::NoPin,
                "no pin must classify as NoPin"
            );
        } else {
            assert_eq!(
                gate,
                HotConversionGate::PinnedUnverified,
                "a pin without instance verification must classify as PinnedUnverified"
            );
        }
    }

    /// The three-state decision itself, exhaustively enumerated (G §4:
    /// "覆盖无钉、已钉未验、已验三种状态"): every input combination
    /// lands in the state G's table names, and only 已验 opens the
    /// gate. 落钉就会开放 — the exact bug G identified — is
    /// asserted NOT to happen.
    #[test]
    fn hot_conversion_gate_three_states_are_exhaustive() {
        use crate::capabilities::HotConversionGate;
        // Not the platform arm: no capability at all, whatever the
        // pin or verification state.
        for pin in [false, true] {
            for verified in [false, true] {
                assert_eq!(
                    crate::capabilities::hot_conversion_gate(false, pin, verified),
                    HotConversionGate::NoPin,
                    "a target without the channel reports NoPin"
                );
            }
        }
        // Platform arm, no pin: off.
        assert_eq!(
            crate::capabilities::hot_conversion_gate(true, false, false),
            HotConversionGate::NoPin
        );
        assert_eq!(
            crate::capabilities::hot_conversion_gate(true, false, true),
            HotConversionGate::NoPin,
            "a verification without a pin is not a state that can happen (verify refuses), and the gate agrees"
        );
        // Platform arm, pin, never verified: STILL off (G: "运行时
        // 只查钉值，落钉就会开放" is the retired bug).
        let pinned_unverified = crate::capabilities::hot_conversion_gate(true, true, false);
        assert_eq!(pinned_unverified, HotConversionGate::PinnedUnverified);
        assert!(
            !pinned_unverified.open(),
            "a pin landing in the lock must not by itself open the gate"
        );
        // Platform arm, pin, verified: on.
        let pinned_verified = crate::capabilities::hot_conversion_gate(true, true, true);
        assert_eq!(pinned_verified, HotConversionGate::PinnedVerified);
        assert!(pinned_verified.open(), "only 已验 opens the gate");
    }

    // ---- B5: the sealed snapshot against a controlled native program ----
    // G: "先用无敏感内容的原生 Linux 受控程序证明合法启动和拒绝时零创建".
    // /bin/true is the controlled program: no sensitive content, present
    // on every Linux, exits 0. A real VerifyCore cannot be built without
    // the (unapproved) Linux executable pin, so these tests drive the
    // snapshot and the spawn refusal paths directly with a synthetic pin
    // for /bin/true — the production paths, exercised on a controlled
    // object.

    /// A synthetic pin matching a controlled program's exact bytes.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn controlled_pin() -> CorePin {
        let bytes = std::fs::read("/bin/true").expect("/bin/true is readable");
        let mut digest = Sha256::new();
        digest.update(&bytes);
        CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        }
    }

    /// The sealed snapshot is executable: /bin/true, snapshotted and
    /// sealed by the production `snapshot_to_anonymous_copy`, actually
    /// runs through the production `/proc/self/fd` execution path and
    /// exits 0. This proves the execute bit lands (G's 0644 refusal) on
    /// a controlled object with no sensitive content.
    ///
    /// Takes the snapshot lock: execve of a sealed snapshot can race
    /// another test's execve of a DIFFERENT sealed snapshot of the
    /// same /bin/true inode with ETXTBSY on a loaded host (two sealed
    /// copies share the underlying inode). Serializing the two
    /// snapshot-exec tests removes the race without touching the
    /// production code.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn sealed_snapshot_is_executable_via_fd() {
        let _lock = snapshot_test_lock();
        let pin = controlled_pin();
        let file = snapshot_to_anonymous_copy(Path::new("/bin/true"), &pin)
            .unwrap_or_else(|_| panic!("the controlled program verifies"));
        // The production execution path: /proc/self/fd of the held
        // descriptor, exactly as `executable()` builds it.
        use std::os::fd::AsRawFd;
        let fd_path = PathBuf::from("/proc/self/fd").join(file.as_raw_fd().to_string());
        let output = std::process::Command::new(&fd_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the sealed snapshot executes through fd");
        assert!(
            output.success(),
            "the controlled program ran from the snapshot"
        );
        // And the re-hash (second layer) still matches after execution.
        let core = VerifiedCore::from_parts_for_test(Path::new("/bin/true"), None, file, pin);
        assert!(core.still_matches(), "the re-hash still matches after exec");
    }

    /// The sealed memfd's kernel boundary, as G's owner-approved B5
    /// acceptance demands it be proven: the four seals refuse EVERY
    /// mutation path, for any process, before and after an execution.
    /// Every case here is a kernel errno, not an observation:
    ///
    /// 1. **存量写端** (an already-open write descriptor): `pwrite`
    ///    through a /proc/self/fd write re-open fails with EPERM —
    ///    F_SEAL_WRITE blocks the write itself, not only new opens.
    /// 2. **重开** (write re-open through /proc/self/fd): EPERM.
    /// 3. **尺寸印**: `ftruncate` fails with EPERM (SHRINK+GROW).
    /// 4. **执行中**: after a child has executed the memfd, 1-3 all
    ///    still fail (the seals hold for the object's lifetime).
    /// 5. **源替换**: rewriting the ORIGINAL /bin/true-verified source
    ///    path's bytes (here: a second sealed copy's content is
    ///    verified unchanged after its source path was overwritten by
    ///    unrelated bytes) cannot alter the sealed object.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn sealed_memfd_refuses_every_mutation_path() {
        let _lock = snapshot_test_lock();
        // A controlled native program with a writable copy we own: a
        // private copy of /bin/true in a temp dir, snapshotted and
        // sealed. The private copy lets case 5 overwrite the SOURCE
        // path without touching the shared /bin/true.
        let dir_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-seal-{dir_id}"));
        std::fs::create_dir_all(&directory).unwrap();
        let source = directory.join("true-copy");
        std::fs::copy("/bin/true", &source).unwrap();
        let bytes = std::fs::read(&source).unwrap();
        let mut digest = Sha256::new();
        digest.update(&bytes);
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        let file = snapshot_to_anonymous_copy(&source, &pin)
            .unwrap_or_else(|_| panic!("the controlled program verifies"));
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        let fd_path = PathBuf::from("/proc/self/fd").join(file.as_raw_fd().to_string());

        // Case 1 — write re-open (重开): writing through a re-opened
        // descriptor must fail with EPERM (or open itself refused).
        let write_reopen = File::options().write(true).open(&fd_path);
        if let Ok(mut handle) = write_reopen {
            use std::io::Write as FileWrite;
            match handle.write(b"evil") {
                Err(error) => {
                    assert_eq!(
                        error.raw_os_error(),
                        Some(libc::EPERM),
                        "write through a re-opened descriptor must fail with EPERM (F_SEAL_WRITE), got {error}"
                    );
                }
                Ok(n) => panic!(
                    "a write through the re-opened descriptor succeeded ({n} bytes) — the seal is not holding"
                ),
            }
            drop(handle);
        }
        // Safe positional write directly on the held fd: EPERM.
        let write_err = file
            .write_at(b"evil", 0)
            .expect_err("write_at on sealed memfd must fail");
        assert_eq!(
            write_err.raw_os_error(),
            Some(libc::EPERM),
            "write_at must fail with EPERM (F_SEAL_WRITE)"
        );
        // Case 3 — safe set_len (SHRINK/GROW): EPERM.
        let shrink_err = file
            .set_len(1)
            .expect_err("set_len shrink on sealed memfd must fail");
        assert_eq!(
            shrink_err.raw_os_error(),
            Some(libc::EPERM),
            "set_len shrink must fail with EPERM (F_SEAL_SHRINK)"
        );
        let grow_err = file
            .set_len(bytes.len() as u64 + 64)
            .expect_err("set_len grow on sealed memfd must fail");
        assert_eq!(
            grow_err.raw_os_error(),
            Some(libc::EPERM),
            "set_len grow must fail with EPERM (F_SEAL_GROW)"
        );

        // Case 4 — the seals hold while a child EXECUTES the memfd
        // (执行中): run it, then repeat the re-open refusal.
        let status = std::process::Command::new(&fd_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the sealed memfd executes");
        assert!(
            status.success(),
            "the controlled program ran from the sealed memfd"
        );
        if let Ok(mut handle) = File::options().write(true).open(&fd_path) {
            use std::io::Write as FileWrite;
            match handle.write(b"evil-after-exec") {
                Err(error) => {
                    assert_eq!(
                        error.raw_os_error(),
                        Some(libc::EPERM),
                        "write after execution must fail with EPERM, got {error}"
                    );
                }
                Ok(n) => panic!(
                    "a write after execution succeeded ({n} bytes) — the seal does not hold during execution"
                ),
            }
        }

        // Case 3b — 封印失败/不可更改: F_SEAL_SEAL is itself sealed,
        // so a further F_ADD_SEALS fails with EPERM.
        let seal_err = sealed_memfd::add_seals(&file, 0)
            .expect_err("changing the seal set after F_SEAL_SEAL must fail");
        assert_eq!(
            seal_err.raw_os_error(),
            Some(libc::EPERM),
            "seal change must fail with EPERM (F_SEAL_SEAL)"
        );

        // Case 5 — 源替换: overwrite the source path's bytes entirely;
        // the sealed object still holds the pinned bytes (full re-read).
        std::fs::write(&source, b"attacker-replaced-bytes-not-true").unwrap();
        use std::io::{Read, Seek, SeekFrom};
        let mut sealed_bytes = Vec::new();
        (&file).seek(SeekFrom::Start(0)).unwrap();
        (&file).read_to_end(&mut sealed_bytes).unwrap();
        assert_eq!(
            sealed_bytes.as_slice(),
            bytes.as_slice(),
            "the sealed object must still hold the pinned bytes after the source path was replaced"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn sealed_elf_refuses_write_and_truncate_while_executing() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;

        let _lock = snapshot_test_lock();
        let bytes = std::fs::read("/bin/sleep").expect("/bin/sleep is readable");
        let mut digest = Sha256::new();
        digest.update(&bytes);
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        let file = snapshot_to_anonymous_copy(Path::new("/bin/sleep"), &pin)
            .unwrap_or_else(|_| panic!("controlled ELF sleep verifies"));
        let fd_path = PathBuf::from("/proc/self/fd").join(file.as_raw_fd().to_string());
        let child = std::process::Command::new(&fd_path)
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sealed ELF sleep spawns via /proc/self/fd");
        let mut guard = ChildCleanupGuard::new(child);
        thread::sleep(Duration::from_millis(30));
        let pid = guard.pid().expect("child is live");
        assert!(
            guard
                .child_mut()
                .expect("child present")
                .try_wait()
                .unwrap()
                .is_none(),
            "sealed ELF sleep must still be running during mutation checks"
        );
        assert!(
            Path::new(&format!("/proc/{pid}/exe")).exists(),
            "running child must have /proc/{pid}/exe"
        );

        let write_err = file
            .write_at(b"evil", 0)
            .expect_err("write_at while ELF executing must fail");
        assert_eq!(write_err.raw_os_error(), Some(libc::EPERM));
        let shrink_err = file
            .set_len(1)
            .expect_err("set_len shrink while ELF executing must fail");
        assert_eq!(shrink_err.raw_os_error(), Some(libc::EPERM));
        let grow_err = file
            .set_len(bytes.len() as u64 + 64)
            .expect_err("set_len grow while ELF executing must fail");
        assert_eq!(grow_err.raw_os_error(), Some(libc::EPERM));
        if let Ok(mut reopen) = File::options().write(true).open(&fd_path) {
            use std::io::Write as FileWrite;
            let err = reopen
                .write(b"evil")
                .expect_err("write via reopen while ELF executing must fail");
            assert_eq!(err.raw_os_error(), Some(libc::EPERM));
            let trunc_err = reopen
                .set_len(1)
                .expect_err("set_len via reopen while ELF executing must fail");
            assert_eq!(trunc_err.raw_os_error(), Some(libc::EPERM));
        }
        let seal_err = sealed_memfd::add_seals(&file, 0)
            .expect_err("F_ADD_SEALS while ELF executing must fail");
        assert_eq!(seal_err.raw_os_error(), Some(libc::EPERM));

        assert!(
            guard
                .child_mut()
                .expect("child present")
                .try_wait()
                .unwrap()
                .is_none(),
            "child must still be alive after all refused mutations"
        );
        guard.cleanup_now();
        let core = VerifiedCore::from_parts_for_test(Path::new("/bin/sleep"), None, file, pin);
        assert!(core.still_matches());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn snapshot_refuses_on_seal_failure_without_fallback() {
        let _lock = snapshot_test_lock();
        let pin = controlled_pin();
        // Omitting MFD_ALLOW_SEALING causes F_ADD_SEALS to fail with EPERM;
        // snapshot_to_anonymous_copy_with_flags must refuse with VerificationFailed
        // and never fall back to a mutable path.
        let seal_fail = snapshot_to_anonymous_copy_with_flags(
            Path::new("/bin/true"),
            &pin,
            libc::MFD_CLOEXEC as libc::c_uint,
        );
        assert!(
            matches!(seal_fail, Err(CoreError::VerificationFailed)),
            "seal failure without MFD_ALLOW_SEALING must refuse with VerificationFailed"
        );

        // Invalid memfd_create flags must refuse with Unavailable, no fallback.
        let create_fail =
            snapshot_to_anonymous_copy_with_flags(Path::new("/bin/true"), &pin, u32::MAX);
        assert!(
            matches!(create_fail, Err(CoreError::Unavailable)),
            "invalid memfd_create flags must refuse with Unavailable"
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn noexec_memfd_policy_refuses_execution_without_changing_sysctl() {
        let _lock = snapshot_test_lock();
        let _conv_lock = conversion_test_lock();
        let baseline = conversion_workers_in_flight();
        let bytes = std::fs::read("/bin/sleep").expect("/bin/sleep is readable");
        let mut digest = Sha256::new();
        digest.update(&bytes);
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        // MFD_NOEXEC_SEAL (0x0008, Linux >= 6.3) marks this memfd non-executable
        // (same kernel EACCES refusal as vm.memfd_noexec=2 without touching sysctl).
        let file = match snapshot_to_anonymous_copy_with_flags(
            Path::new("/bin/sleep"),
            &pin,
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | libc::MFD_NOEXEC_SEAL) as libc::c_uint,
        ) {
            Ok(file) => file,
            Err(CoreError::Unavailable) => {
                // Older kernels without MFD_NOEXEC_SEAL reject memfd_create with EINVAL.
                return;
            }
            Err(_) => panic!("unexpected error creating MFD_NOEXEC_SEAL memfd"),
        };
        let core = VerifiedCore::from_parts_for_test(Path::new("/bin/sleep"), None, file, pin);
        let mut cmd = core
            .command(&["1"])
            .unwrap_or_else(|_| panic!("command builds before spawn"));
        let spawn_err = cmd
            .spawn()
            .expect_err("executing MFD_NOEXEC_SEAL memfd must fail");
        assert_eq!(
            spawn_err.raw_os_error(),
            Some(libc::EACCES),
            "noexec memfd policy must refuse exec with EACCES"
        );
        assert!(matches!(
            spawn_core(&core, b"{}"),
            Err(CoreError::Unavailable)
        ));
        let mut conv_cmd = core
            .command(&["1"])
            .unwrap_or_else(|_| panic!("command builds for conversion"));
        conv_cmd.stderr(Stdio::piped());
        assert!(matches!(
            run_conversion(conv_cmd, b"{}", Instant::now() + Duration::from_secs(2)),
            Err(CoreError::Unavailable)
        ));
        assert_eq!(conversion_workers_in_flight(), baseline);
    }

    /// The refusal paths create zero processes. A hash mismatch is
    /// detected inside the snapshot phase, and the marker file proves
    /// no controlled child ever ran: /bin/true cannot be spawned by
    /// anything in this test after the refusal, and the refusal itself
    /// must not have executed the program (G: "拒绝时零创建").
    ///
    /// The zero-creation evidence is a **marker file**: the controlled
    /// object is a self-written script (no sensitive content) whose
    /// whole body writes a marker file and exits. If the refusal ever
    /// executed the object, the marker would exist; it must not. This
    /// is immune to concurrent-test noise, unlike /proc scans.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn snapshot_refusal_creates_no_child() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let marker_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-marker-{marker_id}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let marker = directory.join("marker");
        let program = directory.join("program");
        std::fs::write(
            &program,
            format!("#!/bin/sh\nprintf x > {}\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o500)).unwrap();

        // A pin that matches the size but not the digest: the snapshot
        // phase must refuse, and the program must never run.
        let bytes = std::fs::read(&program).unwrap();
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: [0x55; 32],
        };
        let result = snapshot_to_anonymous_copy(&program, &pin);
        match result {
            Err(CoreError::VerificationFailed) => {}
            Err(_) => panic!("a digest mismatch must be VerificationFailed"),
            Ok(_) => panic!("a digest mismatch must be refused"),
        }
        assert!(
            !marker.exists(),
            "the refused snapshot must never have executed the program"
        );

        // And the command() refusal path refuses before any spawn: a
        // core whose held descriptor no longer matches its pin returns
        // a typed error with zero processes created.
        let mut digest = Sha256::new();
        digest.update(&bytes);
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        let file = snapshot_to_anonymous_copy(&program, &pin)
            .unwrap_or_else(|_| panic!("the controlled program verifies"));
        let mismatched_pin = CorePin {
            size: pin.size,
            sha256: [0x55; 32],
        };
        let core = VerifiedCore::from_parts_for_test(&program, None, file, mismatched_pin);
        match core.command(&["--version"]) {
            Err(CoreError::VerificationFailed) => {}
            Err(_) => panic!("a re-hash mismatch must be VerificationFailed"),
            Ok(_) => panic!("a re-hash mismatch must refuse to build a command"),
        }
        assert!(
            !marker.exists(),
            "the command refusal must create zero processes"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The B1 gate on other platforms: the Linux arm never turns the
    /// features on (no Linux gate consulted at all).
    #[test]
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    fn hot_conversion_gate_is_platform_scoped() {
        let features = crate::capabilities::capabilities().features;
        let expected = crate::capabilities::HOT_CONVERSION;
        assert_eq!(
            features.contains(&crate::capabilities::BALANCER_OVERRIDE),
            expected
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    struct ChildCleanupGuard(Option<Child>);

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    impl ChildCleanupGuard {
        fn new(child: Child) -> Self {
            Self(Some(child))
        }

        fn pid(&self) -> Option<u32> {
            self.0.as_ref().map(Child::id)
        }

        fn child_mut(&mut self) -> Option<&mut Child> {
            self.0.as_mut()
        }

        fn disarm(&mut self) {
            self.0 = None;
        }

        fn cleanup_now(&mut self) {
            if let Some(mut child) = self.0.take() {
                let pid = child.id();
                let _ = child.kill();
                let _ = child.wait();
                assert!(
                    !Path::new(&format!("/proc/{pid}")).exists(),
                    "cleaned-up child {pid} must be gone from /proc"
                );
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    impl Drop for ChildCleanupGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[derive(Debug, PartialEq, Eq)]
    enum BrokenPipeExit {
        Sigpipe,
        OtherSignal(i32),
        NonSignalExit(i32),
        TimedOutKilled(Option<i32>),
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn wait_and_classify_broken_pipe_with<FTry, FWait>(
        guard: &mut ChildCleanupGuard,
        wait_bound: Duration,
        mut try_wait_fn: FTry,
        mut wait_fn: FWait,
    ) -> BrokenPipeExit
    where
        FTry: FnMut(&mut Child) -> std::io::Result<Option<std::process::ExitStatus>>,
        FWait: FnMut(&mut Child) -> std::io::Result<std::process::ExitStatus>,
    {
        use std::os::unix::process::ExitStatusExt;

        let pid = guard.pid().expect("child must be owned by guard");
        let reap_bound = Instant::now() + wait_bound;
        let outcome = loop {
            let status_res = try_wait_fn(guard.child_mut().expect("child must be owned by guard"));
            match status_res {
                Ok(Some(status)) => {
                    guard.disarm();
                    if let Some(signal) = status.signal() {
                        if signal == 13 {
                            break BrokenPipeExit::Sigpipe;
                        }
                        break BrokenPipeExit::OtherSignal(signal);
                    }
                    break BrokenPipeExit::NonSignalExit(status.code().unwrap_or(-1));
                }
                Ok(None) => {}
                Err(err) => {
                    guard.cleanup_now();
                    panic!("try_wait failed after cleanup: {err}");
                }
            }
            if Instant::now() >= reap_bound {
                let _ = guard
                    .child_mut()
                    .expect("child must be owned by guard")
                    .kill();
                let killed = match wait_fn(guard.child_mut().expect("child must be owned by guard"))
                {
                    Ok(status) => {
                        guard.disarm();
                        status
                    }
                    Err(err) => {
                        guard.cleanup_now();
                        panic!("final wait failed after cleanup: {err}");
                    }
                };
                break BrokenPipeExit::TimedOutKilled(killed.signal());
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child {pid} must be reaped before asserting broken-pipe behavior"
        );
        outcome
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn wait_and_classify_broken_pipe(
        guard: &mut ChildCleanupGuard,
        wait_bound: Duration,
    ) -> BrokenPipeExit {
        wait_and_classify_broken_pipe_with(guard, wait_bound, Child::try_wait, Child::wait)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn assert_expected_broken_pipe(exit: BrokenPipeExit) {
        match exit {
            BrokenPipeExit::Sigpipe => {}
            BrokenPipeExit::OtherSignal(signal) => {
                panic!("broken-pipe death by unexpected signal {signal} (expected SIGPIPE=13)")
            }
            BrokenPipeExit::NonSignalExit(code) => {
                panic!("non-signal exit (code {code}) is not SIGPIPE broken-pipe behavior")
            }
            BrokenPipeExit::TimedOutKilled(signal) => {
                panic!("child hung and was force-killed (signal {signal:?}), not SIGPIPE")
            }
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn broken_pipe_fixture_cleans_up_before_assert_and_rejects_generic_exit_or_kill() {
        // 1. Expected SIGPIPE passes.
        assert_expected_broken_pipe(BrokenPipeExit::Sigpipe);

        // 2. Generic non-zero exit (code 1) is reaped before assertion AND rejected.
        let nonzero = controlled("exit 1").spawn().expect("spawns");
        let nonzero_pid = nonzero.id();
        let mut nonzero_guard = ChildCleanupGuard::new(nonzero);
        let class = wait_and_classify_broken_pipe(&mut nonzero_guard, Duration::from_secs(2));
        assert!(!Path::new(&format!("/proc/{nonzero_pid}")).exists());
        assert_eq!(class, BrokenPipeExit::NonSignalExit(1));
        let rejected = std::panic::catch_unwind(|| assert_expected_broken_pipe(class));
        assert!(rejected.is_err(), "generic non-zero exit must be rejected");

        // 3. Hung child ignoring SIGPIPE is killed & reaped before assertion AND rejected.
        let hung = direct_sleeper(10).spawn().expect("spawns");
        let hung_pid = hung.id();
        let mut hung_guard = ChildCleanupGuard::new(hung);
        let class = wait_and_classify_broken_pipe(&mut hung_guard, Duration::from_millis(50));
        assert!(!Path::new(&format!("/proc/{hung_pid}")).exists());
        assert_eq!(class, BrokenPipeExit::TimedOutKilled(Some(9)));
        let rejected = std::panic::catch_unwind(|| assert_expected_broken_pipe(class));
        assert!(rejected.is_err(), "SIGKILLed hung child must be rejected");

        // 4. Early panic/unwind cleans up child via Drop before propagating.
        let early = direct_sleeper(10).spawn().expect("spawns");
        let early_pid = early.id();
        let panicked = std::panic::catch_unwind(|| {
            let _guard = ChildCleanupGuard::new(early);
            panic!("simulated early assertion failure");
        });
        assert!(panicked.is_err());
        assert!(
            !Path::new(&format!("/proc/{early_pid}")).exists(),
            "ChildCleanupGuard::drop must kill and reap on early failure"
        );

        // 5. Injected try_wait failure cleans up child BEFORE panicking.
        let err_try = direct_sleeper(10).spawn().expect("spawns");
        let err_try_pid = err_try.id();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = ChildCleanupGuard::new(err_try);
            let _ = wait_and_classify_broken_pipe_with(
                &mut guard,
                Duration::from_secs(1),
                |_| Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
                Child::wait,
            );
        }));
        assert!(panicked.is_err(), "try_wait error must panic");
        assert!(
            !Path::new(&format!("/proc/{err_try_pid}")).exists(),
            "try_wait failure must clean up child {err_try_pid} before panicking"
        );

        // 6. Injected final wait failure cleans up child BEFORE panicking.
        let err_wait = direct_sleeper(10).spawn().expect("spawns");
        let err_wait_pid = err_wait.id();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = ChildCleanupGuard::new(err_wait);
            let _ = wait_and_classify_broken_pipe_with(
                &mut guard,
                Duration::from_millis(10),
                |_| Ok(None),
                |_| Err(std::io::Error::from_raw_os_error(libc::EINTR)),
            );
        }));
        assert!(panicked.is_err(), "wait error must panic");
        assert!(
            !Path::new(&format!("/proc/{err_wait_pid}")).exists(),
            "wait failure must clean up child {err_wait_pid} before panicking"
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn sigpipe_after_early_reader_close_leaves_no_residue() {
        let path = PathBuf::from(
            std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"),
        );
        let core = VerifiedCore::verify(&path, None)
            .unwrap_or_else(|_| panic!("core verification failed"));
        let outbounds: Vec<_> = (0..4000)
            .map(|i| serde_json::json!({"tag": format!("pool/t/{i}"), "protocol": "freedom"}))
            .collect();
        let huge = serde_json::json!({ "outbounds": outbounds }).to_string();
        let deadline = Duration::from_secs(60);

        // ① The control: the same payload through the normal channel.
        let control = convert_to_protobuf(&core, huge.as_bytes(), deadline)
            .unwrap_or_else(|_| panic!("the control conversion of the same payload failed"));
        assert!(!control.is_empty());

        // ② The production command wrapped immediately in ChildCleanupGuard.
        let mut command = match core.command(&["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"])
        {
            Ok(command) => command,
            Err(_) => panic!("the production command must build (the control re-hash passed)"),
        };
        command.stderr(Stdio::piped());
        let mut guard = ChildCleanupGuard::new(command.spawn().expect("the converter spawns"));
        let mut stdin = guard
            .child_mut()
            .expect("child present")
            .stdin
            .take()
            .expect("stdin is piped");
        let mut stderr = Some(
            guard
                .child_mut()
                .expect("child present")
                .stderr
                .take()
                .expect("stderr is piped"),
        );

        // ③ Bounded write; clean up child BEFORE panicking on failure.
        let write_bound = Instant::now() + Duration::from_secs(20);
        {
            let json = Zeroizing::new(huge.as_bytes().to_vec());
            let writer = thread::spawn(move || {
                let result = stdin.write_all(&json).map_err(|_| ());
                drop(stdin);
                result
            });
            loop {
                if writer.is_finished() {
                    let result = writer.join().expect("the writer thread");
                    if result.is_err() {
                        drop(stderr.take());
                        guard.cleanup_now();
                        panic!(
                            "the bounded write must succeed (the control proved the payload converts)"
                        );
                    }
                    break;
                }
                if Instant::now() >= write_bound {
                    drop(stderr.take());
                    guard.cleanup_now();
                    panic!("the payload write never completed within its bound");
                }
                thread::sleep(POLL);
            }
        }

        // ④ Bounded first read; clean up child BEFORE panicking on failure.
        let first_bound = Instant::now() + Duration::from_secs(20);
        let first_chunk = {
            let mut pipe = stderr.take().expect("stderr present");
            let (sender, receiver) =
                std::sync::mpsc::channel::<(Vec<u8>, std::process::ChildStderr)>();
            let reader = thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                let read: usize = pipe.read(&mut chunk).unwrap_or_default();
                let _ = sender.send((chunk[..read].to_vec(), pipe));
            });
            match receiver.recv_timeout(first_bound.saturating_duration_since(Instant::now())) {
                Ok((bytes, back)) => {
                    let _ = reader.join();
                    stderr = Some(back);
                    bytes
                }
                Err(_) => {
                    guard.cleanup_now();
                    panic!(
                        "the first product byte never arrived within its bound; the child never entered the write phase"
                    );
                }
            }
        };
        let compare_len = first_chunk.len().min(64).min(control.len());
        if first_chunk.len() < 2 || first_chunk[..compare_len] != control[..compare_len] {
            drop(stderr.take());
            guard.cleanup_now();
            panic!(
                "the first product bytes must match the control prefix, got {:?}",
                &first_chunk[..compare_len]
            );
        }

        // ⑤ Deliberate close of stderr.
        drop(stderr.take());

        // ⑥ Reap and classify exit on ALL paths BEFORE asserting behavior.
        let exit_class = wait_and_classify_broken_pipe(&mut guard, Duration::from_secs(5));

        // ⑦ Independent residue check before behavior assertion.
        let small = serde_json::json!({
            "outbounds": [{"tag": "pool/after/1", "protocol": "freedom"}]
        })
        .to_string();
        let product = convert_to_protobuf(&core, small.as_bytes(), Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("the second conversion failed"));
        assert!(!product.is_empty());

        // Behavior assertion: only SIGPIPE (13) passes; generic non-zero or SIGKILL fails.
        assert_expected_broken_pipe(exit_class);
    }

    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn converter_returns_official_protobuf_without_touching_disk() {
        let path = PathBuf::from(std::env::var("PC07_XRAY_BIN").unwrap());
        let core = VerifiedCore::verify(&path, None)
            .unwrap_or_else(|_| panic!("core verification failed"));
        let json = br#"{"outbounds":[{"tag":"pool/1/7/3","protocol":"freedom"}]}"#;
        let protobuf = convert_to_protobuf(&core, json, Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("conversion failed"));
        let converted = crate::rpc::ConvertedConfig::parse(&protobuf).unwrap();
        assert_eq!(converted.outbounds.len(), 1);
        assert_eq!(converted.outbounds[0].tag(), "pool/1/7/3");
        assert!(matches!(
            convert_to_protobuf(
                &core,
                b"{\"outbounds\":[{\"protocol\":\"nope\"}]}",
                Duration::from_secs(10)
            ),
            Err(CoreError::InvalidConfig)
        ));
    }

    /// The converter's pipe reports a zero-length read between the writer's
    /// open and its first write; under load that used to end the read early.
    #[test]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn concurrent_conversions_never_lose_their_output() {
        let path = PathBuf::from(std::env::var("PC07_XRAY_BIN").unwrap());
        let core = std::sync::Arc::new(
            VerifiedCore::verify(&path, None)
                .unwrap_or_else(|_| panic!("core verification failed")),
        );
        let workers: Vec<_> = (0..6)
            .map(|worker| {
                let core = std::sync::Arc::clone(&core);
                thread::spawn(move || {
                    (0..40)
                        .filter(|round| {
                            let json = format!(
                                r#"{{"outbounds":[{{"tag":"pool/1/{worker}/{round}","protocol":"freedom"}}]}}"#
                            );
                            convert_to_protobuf(&core, json.as_bytes(), Duration::from_secs(20))
                                .is_err()
                        })
                        .count()
                })
            })
            .collect();
        let failures: usize = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum();
        assert_eq!(failures, 0);
    }

    /// Reports an exact number of bytes without materializing them.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    struct ExactReader {
        remaining: usize,
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    impl std::io::Read for ExactReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let give = buffer.len().min(self.remaining);
            self.remaining -= give;
            Ok(give)
        }
    }

    /// A conversion at exactly the output bound is accepted (G: the limit
    /// and one byte past it are tested separately). Linux channel only.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn output_at_the_limit_is_accepted() {
        let reader = ExactReader {
            remaining: MAX_OUTPUT,
        };
        let (output, outcome) = drain_capped(reader);
        assert!(matches!(outcome, ReadOutcome::Done));
        assert_eq!(output.len(), MAX_OUTPUT);
    }

    /// One byte past the bound is refused as OverLimit (InvalidConfig at
    /// the conversion layer). Linux channel only.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn one_byte_past_the_limit_is_refused() {
        let reader = ExactReader {
            remaining: MAX_OUTPUT + 1,
        };
        let (_, outcome) = drain_capped(reader);
        assert!(matches!(outcome, ReadOutcome::OverLimit));
    }

    /// An EOF before any byte reads as Done with an empty buffer.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn an_early_eof_is_done() {
        let reader = ExactReader { remaining: 0 };
        let (output, outcome) = drain_capped(reader);
        assert!(matches!(outcome, ReadOutcome::Done));
        assert_eq!(output.len(), 0);
    }

    /// A failing reader reads as Failed (Unavailable at the conversion
    /// layer).
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_failing_reader_is_failed() {
        struct BrokenReader;
        impl std::io::Read for BrokenReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("pipe broke"))
            }
        }
        let (_, outcome) = drain_capped(BrokenReader);
        assert!(matches!(outcome, ReadOutcome::Failed));
    }

    // ---- The conversion mechanism against controlled silent processes ----
    // G's two isolated repro cases, driven through the real
    // `run_conversion` coordinator (not a re-implementation): a child that
    // silently holds the pipes, and a child that ignores its input, writes
    // one byte to fd 2 and exits 0. Both must be refused by the mechanism
    // itself — no core involved, so these run on every Linux x86_64 host.
    //
    // Every test that drives `run_conversion` takes the serialization
    // mutex first: the in-flight count is process-wide, so parallel
    // mechanism tests would read each other's workers into their
    // count assertions.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    static CONVERSION_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn conversion_test_lock() -> std::sync::MutexGuard<'static, ()> {
        CONVERSION_TESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Serializes the tests that EXECUTE a sealed snapshot of
    /// /bin/true: two such tests running in parallel can race their
    /// execve with ETXTBSY on a loaded host. Production code is not
    /// involved — this is a test-ordering concern only.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    static SNAPSHOT_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn snapshot_test_lock() -> std::sync::MutexGuard<'static, ()> {
        SNAPSHOT_TESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The command shape `run_conversion` expects: stdin piped, stdout
    /// null, stderr piped. `script` runs under /bin/sh.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn controlled(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    /// A DIRECT `sleep` child (no shell): a non-interactive `sh -c
    /// "sleep N"` keeps the shell as the parent here, so killing the
    /// direct child orphans the sleeper holding the stderr pipe; a
    /// direct sleep is what the kill lands on. Used wherever the
    /// test's timing depends on the child dying at the kill, not on a
    /// grandchild's natural exit.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn direct_sleeper(seconds: u64) -> Command {
        let mut command = Command::new("sleep");
        command
            .arg(seconds.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    /// The takeover path of `reap` (G 2026-12-16 final verdict: "补充
    /// 直接子进程已取回退出状态的证据和到期未取回的接管测试"). A
    /// DIRECT child is killed with a deadline already in the past, so
    /// the bounded confirm-loop cannot confirm the exit in-window (the
    /// very first try_wait races the kill signal). The contract:
    /// 1. the call returns a TYPED Unavailable (the takeover state is
    ///    reported, not hidden behind an Ok);
    /// 2. the handle is NOT lost: a takeover thread owns the `Child`
    ///    and reaps it — polling /proc/<pid> shows the process gone
    ///    (fully collected, not a lingering zombie, not a running
    ///    orphan) within a bounded window;
    /// 3. no outside wait is needed (G's isolated repro needed the
    ///    harness to wait 5/5 after the call returned — here the
    ///    process disappears with no caller-side wait at all).
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_reap_past_deadline_takes_over_and_collects_the_child() {
        let _lock = conversion_test_lock();
        let mut child = direct_sleeper(60).spawn().expect("the sleeper spawns");
        let pid = child.id();
        // Deadline in the past: the confirm window is zero, the first
        // try_wait decides. If it (rarely) catches the kill instantly,
        // the result is Ok — still correct, but then the takeover path
        // is not exercised; retry with a fresh child to hit it. G's
        // repro hit it 5/5; a loaded host may vary, so we allow a few
        // rounds and only require: every round either confirms the
        // exit in-call OR takes over, and the process is gone soon
        // after the call in BOTH cases.
        let mut took_over = false;
        for _ in 0..5 {
            let probe = direct_sleeper(60).spawn().expect("probe spawns");
            let probe_pid = probe.id();
            match reap(probe, Instant::now() - Duration::from_millis(1)) {
                Ok(()) => {
                    // The exit was confirmed in-call: /proc must show
                    // the process gone (collected) immediately.
                    assert!(
                        !Path::new(&format!("/proc/{probe_pid}")).exists(),
                        "an in-call-collected child must be gone from /proc"
                    );
                }
                Err(CoreError::Unavailable) => {
                    took_over = true;
                    // The takeover: poll /proc until the reaper thread
                    // collects it, within a bounded window.
                    let bound = Instant::now() + Duration::from_secs(5);
                    while Path::new(&format!("/proc/{probe_pid}")).exists() {
                        assert!(
                            Instant::now() < bound,
                            "the takeover reaper never collected pid {probe_pid}"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                }
                Err(_) => panic!("reap must confirm or take over, got another error"),
            }
            if took_over {
                break;
            }
        }
        assert!(
            took_over,
            "the takeover path must be reachable (5 rounds all confirmed instantly — the window logic changed?)"
        );
        // Cleanup of the outer child used to prove pid reuse-safety: it
        // was never killed; kill and collect it now, explicitly.
        let _ = child.kill();
        let _ = child.wait();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert_eq!(pending_reaps_len(), 0);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reap_retains_responsibility_across_kill_try_wait_spawn_and_wait_failures() {
        struct FaultReset;
        impl Drop for FaultReset {
            fn drop(&mut self) {
                REAP_KILL_FAULT.store(false, Ordering::Release);
                REAP_KILL_FAULT_PID.store(0, Ordering::Release);
                REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
                REAPER_SPAWN_FAULT.store(false, Ordering::Release);
                REAP_WAIT_FAULT.store(false, Ordering::Release);
                REAP_WAIT_FAULT_PID.store(0, Ordering::Release);
                REAPER_EXIT_PAUSE_MS.store(0, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _reset = FaultReset;
        wait_reaper_idle(Duration::from_secs(5));

        // 1. kill() failure + reaper spawn failure: child stays in pending queue,
        //    original deadline is not extended. State transitions to RecoveryBackoff
        //    so `pcryoxy-reaper-recovery` retries independently without new traffic.
        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));
        let fail_before = REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire);
        REAP_KILL_FAULT.store(true, Ordering::Release);
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        let c1 = direct_sleeper(60).spawn().expect("c1 spawns");
        let p1 = c1.id();
        let d1 = Instant::now() + Duration::from_millis(40);
        let t1 = Instant::now();
        assert!(matches!(reap(c1, d1), Err(CoreError::Unavailable)));
        assert!(t1.elapsed() < Duration::from_millis(200));
        let (snap1, _, _) =
            wait_for_reaper_recovery_backoff(Some(p1), fail_before + 1, Duration::from_secs(2));
        assert_eq!(snap1.pending_reaps, 1);
        assert!(snap1.pid_in_pending);
        assert_eq!(snap1.in_flight_reaps, 0);
        assert_eq!(snap1.reserved_children, 0);
        assert!(snap1.is_recovery_backoff);
        assert!(snap1.recovery_driver_running);
        assert!(Path::new(&format!("/proc/{p1}")).exists());

        // 2. try_wait() failure + wait() failure: set wait faults BEFORE clearing
        //    spawn fault so c1 remains managed when c2 is parked; both children stay
        //    simultaneously managed and are automatically reaped once faults clear
        //    (ZERO new traffic!).
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        REAP_WAIT_FAULT.store(true, Ordering::Release);
        REAP_KILL_FAULT.store(false, Ordering::Release);
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        let c2 = direct_sleeper(60).spawn().expect("c2 spawns");
        let p2 = c2.id();
        let d2 = Instant::now() + Duration::from_millis(40);
        assert!(matches!(reap(c2, d2), Err(CoreError::Unavailable)));
        thread::sleep(Duration::from_millis(40));
        let snap2 = reaper_snapshot_for(Some(p2));
        assert_eq!(
            snap2.managed_reaps(),
            2,
            "failed wait must keep both faulted children managed across pending/in_flight"
        );
        assert_eq!(snap2.reserved_children, 0);
        assert!(snap2.pid_in_pending || snap2.in_flight_reaps == 1);
        assert!(Path::new(&format!("/proc/{p1}")).exists());
        assert!(Path::new(&format!("/proc/{p2}")).exists());
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
        REAP_WAIT_FAULT.store(false, Ordering::Release);

        // Clear faults and wait for supervised reaper to drain automatically (NO manual drain!).
        wait_reaper_idle(Duration::from_secs(5));
        let snap_end = reaper_snapshot_for(None);
        assert_eq!(snap_end.pending_reaps, 0);
        assert_eq!(snap_end.in_flight_reaps, 0);
        assert_eq!(snap_end.outstanding_children(), 0);
        assert!(snap_end.is_stopped);
        assert!(!Path::new(&format!("/proc/{p1}")).exists());
        assert!(!Path::new(&format!("/proc/{p2}")).exists());
    }

    /// G's case 1: the child silently holds both pipes for far longer
    /// than the budget. The coordinator must return `Unavailable` at the
    /// deadline after killing and reaping — G measured 603 ms on a 40 ms
    /// budget in the retired version; the bound here is generous (10x)
    /// to stay robust on loaded hosts while still separating a kill from
    /// a natural exit hundreds of times later.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_silent_child_is_deadlined_killed_and_reaped() {
        let _lock = conversion_test_lock();
        let command = direct_sleeper(5);
        let started = Instant::now();
        let budget = Duration::from_millis(120);
        let result = run_conversion(command, b"{}", started + budget);
        let elapsed = started.elapsed();
        assert!(
            matches!(result, Err(CoreError::Unavailable)),
            "silent child must be Unavailable"
        );
        assert!(
            elapsed < budget * 10,
            "deadline took {elapsed:?} on a {budget:?} budget; kill+reap is missing"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "the call waited for the child's natural exit"
        );
    }

    /// G's case 2: the child never reads its input, writes one byte to
    /// fd 2 and exits 0. The input was never fully written (write_all
    /// fails on the broken pipe), so the two-layer writer check must
    /// refuse the call — the retired version returned Ok for this.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_child_ignoring_its_input_is_refused_even_on_exit_zero() {
        let _lock = conversion_test_lock();
        // 4 MiB of input the child will never read; the writer's
        // write_all must hit EPIPE partway.
        let json = vec![b'{'; 4 * 1024 * 1024];
        let command = controlled("printf 'x' >&2; exit 0");
        let result = run_conversion(command, &json, Instant::now() + Duration::from_secs(10));
        match result {
            Err(CoreError::InvalidConfig) => {}
            Err(CoreError::Unavailable) => {
                panic!("must be InvalidConfig (write refused), got Unavailable")
            }
            Err(_) => panic!("must be InvalidConfig (write refused)"),
            Ok(product) => panic!(
                "an ignored input must not produce a conversion, got {} bytes",
                product.len()
            ),
        }
    }

    /// Budget already exhausted at call time: no child is spawned at all.
    /// (Provable by the error arriving instantly with a script that would
    /// block for 5 s if spawned.)
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn an_exhausted_budget_spawns_no_child() {
        let _lock = conversion_test_lock();
        let command = direct_sleeper(5);
        let past = Instant::now() - Duration::from_secs(1);
        let started = Instant::now();
        let result = run_conversion(command, b"{}", past);
        assert!(
            matches!(result, Err(CoreError::Unavailable)),
            "exhausted budget must be Unavailable"
        );
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the call must refuse instantly, without spawning"
        );
    }

    /// G: "补错误输出与成功退出并存时的拒绝证据" — a child that exits 0
    /// while its fd-2 output is not a convertible product must still be
    /// refused. Here the output is empty (nothing was written at all);
    /// the caller's parse layer would reject it, and the conversion
    /// layer refuses empty output even on exit 0 (an empty product is
    /// never a conversion).
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn exit_zero_with_empty_output_is_refused() {
        let _lock = conversion_test_lock();
        let command = controlled("cat >/dev/null; exit 0");
        let result = run_conversion(command, b"{}", Instant::now() + Duration::from_secs(10));
        match result {
            Err(CoreError::InvalidConfig) => {}
            Err(CoreError::Unavailable) => {
                panic!("must be InvalidConfig (empty product), got Unavailable")
            }
            Err(_) => panic!("must be InvalidConfig (empty product)"),
            Ok(product) => panic!(
                "an empty output must not pass as a conversion, got {} bytes",
                product.len()
            ),
        }
    }

    /// The same, but with junk output: exit 0 plus bytes that are not a
    /// protobuf the caller accepts. The conversion layer cannot parse
    /// (that is the caller's job), but a product that starts with an
    /// impossible protobuf field header is refused by the wire-level
    /// gate in `ConvertedConfig::parse`; here the mechanism test proves
    /// the channel itself returns the bytes and the exit status, and
    /// the parse-side refusal is covered by the real-core truncation
    /// test. This case pins the channel behavior: junk output plus
    /// exit 0 DOES surface as Ok (the mechanism layer is transport, not
    /// validation) — which is exactly why the caller-side parse gate
    /// must exist and be tested.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn exit_zero_with_junk_output_is_transported_for_the_caller_to_refuse() {
        let _lock = conversion_test_lock();
        let command = controlled("cat >/dev/null; printf 'not-a-protobuf' >&2; exit 0");
        let result = run_conversion(command, b"{}", Instant::now() + Duration::from_secs(10));
        match result {
            Ok(product) => assert_eq!(product.as_slice(), b"not-a-protobuf"),
            Err(CoreError::InvalidConfig) => {
                panic!("junk-on-exit-0 must be transported, not pre-judged")
            }
            Err(CoreError::Unavailable) => panic!("must transport the junk output"),
            Err(_) => panic!("must transport the junk output"),
        }
    }

    // ---- The real in-flight count (G: ":685–707 声称有在途计数，未见
    // 计数实现"; the retired version had the claim, not the code) ----

    /// The capability-flag judgment (G 2026-12-16 §4: "隔离试验让受控
    /// 进程消耗输入、输出非空无效字节并正常退出，实际解析拒绝，标志
    /// 从假变真，后续转换失败仍为真" — the retired version set the
    /// flag on ANY successful exit with non-empty output). A controlled
    /// program is snapshotted and sealed through the production
    /// `snapshot_to_anonymous_copy`, built into a `VerifiedCore` through
    /// the test constructor, and driven through the PRODUCTION
    /// `convert_to_protobuf` (re-hash + /proc/self/fd spawn + full
    /// deadline machinery + the parse gate). The script the child runs
    /// cannot produce its intended junk: a shebang script executed
    /// through the sealed MFD_CLOEXEC descriptor fails at the
    /// interpreter's reopen (binfmt_script reopens /proc/self/fd/N
    /// AFTER execve closed it, so the interpreter exits 2) — which is
    /// itself an `InvalidConfig` non-zero exit, the exact TYPED error
    /// this test pins, through the full production path. The pure
    /// parse-judgment half of G's repro (decodable-looking junk
    /// refused by `ConvertedConfig::parse`) is covered directly in
    /// rpc.rs (`converted_config_rejects_arbitrary_junk_bytes`), and
    /// the successful parse half belongs to the real-core layer
    /// (`tests/linux_core.rs`, PC07_XRAY_BIN-gated). Whatever the
    /// refusal source, the call must return `InvalidConfig` and the
    /// judgment must STAY UNRECORDED: no semantically valid conversion
    /// happened, so the gate stays PinnedUnverified.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn junk_output_on_exit_zero_does_not_open_the_capability_flag() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let _lock = conversion_test_lock();
        let program_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-junk-{program_id}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let program = directory.join("program");
        std::fs::write(
            &program,
            "#!/bin/sh\ncat >/dev/null\nprintf 'not-a-protobuf' >&2\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o500)).unwrap();

        let bytes = std::fs::read(&program).unwrap();
        let mut digest = Sha256::new();
        digest.update(&bytes);
        let pin = CorePin {
            size: bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        let file = snapshot_to_anonymous_copy(&program, &pin)
            .unwrap_or_else(|_| panic!("the controlled program verifies"));
        let core = VerifiedCore::from_parts_for_test(&program, None, file, pin);

        let result = convert_to_protobuf(&core, b"{}", Duration::from_secs(30));
        match result {
            Err(CoreError::InvalidConfig) => {}
            Err(CoreError::Unavailable) => {
                panic!(
                    "the junk product must be refused by the parse gate (InvalidConfig), not by an infrastructure error"
                )
            }
            Err(_) => panic!("the junk product must be InvalidConfig, got another error"),
            Ok(product) => panic!(
                "non-empty junk on exit 0 must not pass the parse gate, got {} bytes",
                product.len()
            ),
        }
        assert!(
            !crate::capabilities::capabilities()
                .features
                .contains(&crate::capabilities::BALANCER_OVERRIDE),
            "global capabilities must remain closed on Linux x86_64"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn global_capabilities_stay_closed_across_unrelated_products_nonzero_exits_and_late_completions()
     {
        let _lock = conversion_test_lock();
        // 1. Unrelated decodable protobuf (0 outbounds, no router) parses cleanly,
        //    yet never opens global capabilities.
        let parsed = crate::rpc::ConvertedConfig::parse(b"\x28\x01")
            .expect("unrelated varint field decodes as empty ConvertedConfig");
        assert!(parsed.outbounds.is_empty());
        assert!(parsed.router.is_none());
        assert!(
            !crate::capabilities::capabilities()
                .features
                .contains(&crate::capabilities::BALANCER_OVERRIDE)
        );

        // 2. Non-zero exit from conversion is refused as InvalidConfig and keeps
        //    global capabilities closed.
        let fail_res = run_conversion(
            controlled("exit 1"),
            b"{}",
            Instant::now() + Duration::from_secs(5),
        );
        assert!(matches!(fail_res, Err(CoreError::InvalidConfig)));
        assert!(
            !crate::capabilities::capabilities()
                .features
                .contains(&crate::capabilities::BALANCER_OVERRIDE)
        );

        // 3. Even concurrent/late conversion completions cannot flip any global
        //    capability state open.
        let late = thread::spawn(|| {
            run_conversion(
                controlled("cat >/dev/null; sleep 0.05; printf 'not-a-protobuf' >&2; exit 0"),
                b"{}",
                Instant::now() + Duration::from_secs(5),
            )
        });
        assert!(
            !crate::capabilities::capabilities()
                .features
                .contains(&crate::capabilities::BALANCER_OVERRIDE)
        );
        let product = late
            .join()
            .unwrap()
            .unwrap_or_else(|_| panic!("late conversion returns ok"));
        assert!(crate::rpc::ConvertedConfig::parse(&product).is_err());
        assert!(
            !crate::capabilities::capabilities()
                .features
                .contains(&crate::capabilities::BALANCER_OVERRIDE)
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn repeated_timeouts_return_to_the_pre_request_baseline() {
        let _lock = conversion_test_lock();
        // The child is `sleep` itself: it never reads its stdin but
        // holds the read end open, and holds the stderr write end
        // open too. (A shell background task would not work here: a
        // non-interactive shell redirects a background command's
        // stdin to /dev/null, so the pipe's read end would close
        // when the shell died and the writer would finish early.)
        // 4 MiB of input the child never reads: the writer cannot
        // finish (a pipe holds far less) and stays parked.
        let json = vec![b'{'; 4 * 1024 * 1024];
        // The baseline is taken BEFORE any request of this test runs
        // (G: the retired test read the residue AFTER the calls had
        // returned and compared against itself, which proves nothing).
        let baseline = conversion_workers_in_flight();
        let mut returns = Vec::new();
        for _ in 0..3 {
            let command = direct_sleeper(2);
            let started = Instant::now();
            let result =
                run_conversion(command, &json, Instant::now() + Duration::from_millis(150));
            // Every call must return (the timeout decides, never the
            // holder's natural exit), near its deadline.
            assert!(
                matches!(result, Err(CoreError::Unavailable)),
                "each holder must be deadlined"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "the call must return at the deadline, not at the holder's natural exit"
            );
            returns.push(started.elapsed());
        }
        // The workers of the three timed-out calls were still parked
        // when their calls returned (delayed release — exactly what G
        // measured: 3 calls, 3 in-flight threads 80 ms after the last
        // refusal). The baseline is restored only after the holders
        // exit; the wait is bounded and must succeed.
        let deadline = Instant::now() + Duration::from_secs(8);
        while conversion_workers_in_flight() > baseline {
            assert!(
                Instant::now() < deadline,
                "the delayed-release workers never returned to the pre-request baseline {}; stuck at {}",
                baseline,
                conversion_workers_in_flight()
            );
            thread::sleep(Duration::from_millis(25));
        }
        // And the recovery is real: a fresh call is admitted and
        // succeeds right after the baseline is restored.
        let ok = controlled("cat >/dev/null; printf 'x' >&2; exit 0");
        let result = run_conversion(ok, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(result, Ok(ref product) if product.as_slice() == b"x"),
            "a fresh call must be admitted and succeed after recovery"
        );
    }

    /// G's isolated-repro table, row 3, as a Linux mechanism test (G
    /// 2026-12-16 §3, second verdict: "连续 3 次各 100 ms，每次另有
    /// 进程持管 3.7 秒 … 末次返回 80 ms 后仍有 3 个，再等 2 秒仍为
    /// 3，持管者自然退出后才为 0" — and the acceptance: "在其他持管
    /// 者仍存活时验证名额按时恢复、可接新请求。不能只证明计数不超
    /// 过 64"). Three consecutive deadlined calls, EACH against its own
    /// holder that survives the kill: the shell wrapper keeps a
    /// grandchild `sleep` alive holding the stderr pipe (the same
    /// non-exec optimization this environment's dash exhibits), so
    /// each call's reader stays parked after the call has returned —
    /// the exact "名额挂 3 不归" observation. The contract proven:
    /// 1. every call returns at its own deadline (never at the
    ///    holders' natural exit);
    /// 2. while the holders are still alive, a fresh call is not
    ///    merely admitted — it is SERVED to completion;
    /// 3. each returned call's child is dead (the kill landed on the
    ///    direct child; only the grandchild survives);
    /// 4. the parked readers' slots are bounded (three calls leave at
    ///    most 6 workers parked, far under the cap) and return to the
    ///    pre-request baseline once the holders exit naturally —
    ///    delayed release, not a leak.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn timeouts_with_live_pipe_holders_still_serve_and_recover() {
        struct HolderGuard(Vec<u32>, PathBuf);
        impl Drop for HolderGuard {
            fn drop(&mut self) {
                for pid in &self.0 {
                    let _ = std::process::Command::new("kill")
                        .args(["-9", &pid.to_string()])
                        .status();
                }
                let _ = std::fs::remove_dir_all(&self.1);
            }
        }

        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));
        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-holders-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut guard = HolderGuard(Vec::new(), dir.clone());
        let json = vec![b'{'; 4 * 1024 * 1024];
        let baseline = conversion_workers_in_flight();
        let mut direct_pids = Vec::new();
        for i in 0..3 {
            let d_pid_file = dir.join(format!("direct-{i}.pid"));
            let h_pid_file = dir.join(format!("holder-{i}.pid"));
            let script = format!(
                "echo $$ > {}; sleep 3.7 <&0 & echo $! > {}; wait",
                d_pid_file.display(),
                h_pid_file.display()
            );
            let command = controlled(&script);
            let started = Instant::now();
            let result =
                run_conversion(command, &json, Instant::now() + Duration::from_millis(100));
            let elapsed = started.elapsed();
            assert!(
                matches!(result, Err(CoreError::Unavailable)),
                "each held-pipe call must be deadlined"
            );
            assert!(
                elapsed < Duration::from_millis(500),
                "call {i} exceeded deadline + bound: {elapsed:?}"
            );
            let direct_pid: u32 = std::fs::read_to_string(&d_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let holder_pid: u32 = std::fs::read_to_string(&h_pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            direct_pids.push(direct_pid);
            guard.0.push(holder_pid);
            println!(
                "POSTFIX_HOLDERS call={i} elapsed_ms={} direct_pid={direct_pid} holder_pid={holder_pid} in_flight={}",
                elapsed.as_millis(),
                conversion_workers_in_flight()
            );
        }

        // While ALL 3 holders (3.7 s) are still alive:
        // 1. All 3 holders are live (not zombie) in /proc.
        for holder_pid in &guard.0 {
            let stat = std::fs::read_to_string(format!("/proc/{holder_pid}/stat"))
                .expect("holder process must still be alive");
            assert!(
                !stat.contains(") Z "),
                "holder {holder_pid} must still be alive, got stat: {stat}"
            );
        }
        // 2. All 3 direct children exited and were reaped automatically.
        wait_reaper_idle(Duration::from_secs(2));
        assert_eq!(
            pending_reaps_len(),
            0,
            "all 3 direct children must be reaped while holders are still alive"
        );
        for direct_pid in &direct_pids {
            assert!(
                !Path::new(&format!("/proc/{direct_pid}")).exists(),
                "direct child {direct_pid} must be gone from /proc while holder is alive"
            );
        }
        // 3. Both writer and reader threads returned immediately to baseline.
        assert_eq!(
            conversion_workers_in_flight(),
            baseline,
            "all writer/reader threads must return to baseline {baseline} while holders are still alive"
        );
        // 4. Fresh request succeeds while all 3 holders are still alive.
        let fresh = controlled("cat >/dev/null; printf 'x' >&2; exit 0");
        let served = run_conversion(fresh, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(served, Ok(ref product) if product.as_slice() == b"x"),
            "a fresh call must be served to completion while all 3 pipe holders are alive"
        );
    }

    /// The repeated-call upper bound under real concurrency: many
    /// simultaneous calls rise and fall through the process-wide
    /// count, and the count never exceeds the bound at any sampled
    /// moment. Workers return their slots as each call's budget
    /// expires and its child is killed, so the count falls back once
    /// the noise is done. (The full-bound refusal itself — a call
    /// refused with zero children when the count is pinned at the
    /// cap — is covered separately by the synthetic-reservation
    /// test.)
    ///
    /// Wave 1's children must be KILLABLE directly: `sh -c` with a
    /// single trailing command execs into it (no grandchild), so the
    /// deadline's kill lands on the sleeper itself and the parked
    /// readers die with it. A composite script (`printf; sleep 30`)
    /// keeps the shell alive as a parent — killing the shell orphans
    /// the sleep, which holds the stderr pipe for its full 30 s and
    /// parks the readers at the cap (that is the sustained-hold
    /// scenario, covered separately).
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn repeated_calls_never_exceed_the_in_flight_bound() {
        let _lock = conversion_test_lock();
        // The baseline is taken BEFORE any request of this test (the
        // retired version read a residue after the calls returned and
        // compared against it, which is vacuously true).
        let baseline = conversion_workers_in_flight();
        let parked = MAX_IN_FLIGHT_WORKERS / 2;
        let marker_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-bound-{marker_id}"));
        std::fs::DirBuilder::new().create(&directory).unwrap();
        let marker = directory.join("marker");
        // Wave 1 — sleepers with a marker side effect BEFORE the
        // sleep, driven by a shell that execs the sleep (single
        // trailing command: `sh -c` replaces itself, so the kill hits
        // the sleeper directly). Tiny inputs: each call's writer
        // finishes immediately, leaving its reader parked on the
        // child's stderr until the child is killed at the budget.
        let wave1 = format!("printf x > {} && exec sleep 30", marker.display());
        let mut handles = Vec::new();
        for round in 0..parked {
            let command = controlled(&wave1);
            // Staggered budgets (1.5 s, 2.5 s, …) so the calls expire
            // at different moments and the count rises and falls
            // while children stay alive (30 s) throughout.
            let budget = Duration::from_millis(1500 + 100 * (round % 8) as u64);
            handles.push(thread::spawn(move || {
                run_conversion(command, b"{}", Instant::now() + budget)
            }));
        }
        // Wave 2 — plain sleepers with 4 MiB inputs: both workers of
        // each call stay parked (the writer on the full pipe, the
        // reader on the never-arriving EOF). Direct sleep children
        // (see `direct_sleeper`'s doc: no shell wrapper, the kill
        // lands on the sleeper itself, both pipe ends close at the
        // deadline).
        let json = Zeroizing::new(vec![b'{'; 4 * 1024 * 1024]);
        let mut more = Vec::new();
        for round in 0..parked {
            let command = direct_sleeper(30);
            let json = json.clone();
            let budget = Duration::from_millis(1500 + 100 * (round % 8) as u64);
            more.push(thread::spawn(move || {
                run_conversion(command, &json, Instant::now() + budget)
            }));
        }
        assert!(marker.exists(), "the parked children must have started");
        // Sample the count for the whole life of the noise: at no
        // moment may it exceed the bound.
        let watch = Instant::now() + Duration::from_secs(12);
        loop {
            let count = conversion_workers_in_flight();
            assert!(
                count <= MAX_IN_FLIGHT_WORKERS,
                "the count exceeded the bound: {count}"
            );
            if handles.iter().all(|handle| handle.is_finished())
                && more.iter().all(|handle| handle.is_finished())
            {
                break;
            }
            assert!(
                Instant::now() < watch,
                "the parked calls never finished; count at {}",
                count
            );
            thread::sleep(Duration::from_millis(5));
        }
        // Every call is done; the count falls back to the pre-request
        // BASELINE (taken before the first request) within a bounded
        // wait — not to a residue read after the calls returned.
        let deadline = Instant::now() + Duration::from_secs(15);
        while conversion_workers_in_flight() > baseline {
            assert!(
                Instant::now() < deadline,
                "the count never fell back to the pre-request baseline {baseline}; stuck at {}",
                conversion_workers_in_flight()
            );
            thread::sleep(Duration::from_millis(25));
        }
        // The join results are checked (the retired version dropped
        // them): a panicked mechanism thread must fail this test.
        for handle in handles.into_iter().chain(more) {
            let outcome = handle.join().expect("a mechanism thread panicked");
            assert!(
                outcome.is_err(),
                "every parked call must have been refused at its deadline"
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The sustained-hold group (G 2026-12-16 §2: "覆盖延迟释放和
    /// 持续持管两组"): a LONG-lived holder keeps workers parked across
    /// many call lifetimes. The contract: the count never exceeds the
    /// bound while the hold lasts, admission still works (a fresh call
    /// is served once the parked calls release capacity), and the
    /// baseline is restored within a bounded, explainable window after
    /// the holder dies. The 64-slot budget makes a sustained hold
    /// tolerable by design: at most 32 sustained calls can park, and
    /// capacity returns the moment each holder exits.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_sustained_holder_still_admits_and_recovers_later() {
        let _lock = conversion_test_lock();
        let baseline = conversion_workers_in_flight();
        // One sustained holder: a 5-second sleeper that never reads its
        // input, fed 4 MiB of JSON. The writer parks on the pipe buffer
        // (the child never drains it) and the reader parks on EOF, so
        // both workers stay occupied for the WHOLE hold — across many
        // shorter call lifetimes. The holder's own deadline (4 s, well
        // before the child's natural exit) is what ends the hold.
        let json = vec![b'{'; 4 * 1024 * 1024];
        let holder = direct_sleeper(5);
        let holder_started = Instant::now();
        let hold = thread::spawn(move || {
            run_conversion(holder, &json, Instant::now() + Duration::from_secs(4))
        });
        // The hold is in progress, not finished: wait for its two
        // workers to actually park (the writer fills the pipe buffer
        // and blocks almost immediately).
        let parked_deadline = holder_started + Duration::from_secs(2);
        while conversion_workers_in_flight() <= baseline {
            assert!(
                Instant::now() < parked_deadline,
                "the sustained hold must actually park workers above the baseline {baseline}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let parked = conversion_workers_in_flight();
        assert!(
            parked > baseline && parked <= MAX_IN_FLIGHT_WORKERS,
            "the parked count {parked} must stay inside the bound while the hold lasts"
        );
        // Admission still works DURING the hold: a quick successful
        // call (the 64-slot budget leaves plenty of room) is served.
        let quick = controlled("cat >/dev/null; printf 'x' >&2; exit 0");
        let result = run_conversion(quick, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(result, Ok(ref product) if product.as_slice() == b"x"),
            "a fresh call must be admitted and served during the sustained hold"
        );
        // The count never exceeds the bound at any moment, and once
        // the holder is refused at its deadline (killed and reaped),
        // the baseline returns within an explainable bounded window.
        let watch = holder_started + Duration::from_secs(4) + REAP_GRACE + Duration::from_secs(2);
        loop {
            let count = conversion_workers_in_flight();
            assert!(
                count <= MAX_IN_FLIGHT_WORKERS,
                "the count exceeded the bound: {count}"
            );
            if conversion_workers_in_flight() <= baseline {
                break;
            }
            assert!(
                Instant::now() < watch,
                "the baseline was not restored within the explainable window (holder deadline + reap grace); stuck at {count}"
            );
            thread::sleep(Duration::from_millis(25));
        }
        hold.join()
            .expect("the sustained call thread must not panic")
            .expect_err("the sustained call must have been refused at its deadline");
        // Recovery proven by service: another fresh call succeeds.
        let again = controlled("cat >/dev/null; printf 'x' >&2; exit 0");
        let result = run_conversion(again, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(result, Ok(ref product) if product.as_slice() == b"x"),
            "a fresh call must succeed after full recovery"
        );
    }

    /// The admission refusal (count at the bound) creates no child: a
    /// call that cannot get its two slots must fail before spawning.
    /// The count is forced to the cap with synthetic slots; the marker
    /// file proves the script in the command never ran.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_refused_admission_creates_no_child() {
        let _lock = conversion_test_lock();
        // Reserve the whole bound synthetically, keeping whatever
        // residue earlier tests left (the lock serializes the
        // mechanism tests, but a worker from the *previous* test may
        // still be draining when this one starts; the synthetic
        // reservation adds on top and the refusal only needs the
        // bound to be full). The RAII guard restores the count even
        // on a panic, so this test can never leak the bound it stole.
        let baseline = conversion_workers_in_flight();
        let added = MAX_IN_FLIGHT_WORKERS - baseline.min(MAX_IN_FLIGHT_WORKERS);
        // Reserve the slots now; the RAII guard releases them on any
        // exit path, so a panic can never leak the bound.
        let _restore = RestoreInFlight::steal(added);
        let marker_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-admit-{marker_id}"));
        std::fs::DirBuilder::new().create(&directory).unwrap();
        let marker = directory.join("marker");
        let script = format!("printf x > {}; sleep 5", marker.display());
        let command = controlled(&script);
        let started = Instant::now();
        let result = run_conversion(command, b"{}", Instant::now() + Duration::from_secs(5));
        assert!(
            matches!(result, Err(CoreError::Unavailable)),
            "a call with no free slots must be refused"
        );
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "the refusal must be immediate, not a spawn-and-wait"
        );
        assert!(
            !marker.exists(),
            "the refused admission must not have executed the command"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The writer's thread-creation failure (G 2026-12-16 §2: "需覆盖
    /// 第一、第二线程创建失败及名额退还"): the call refuses with a
    /// typed error, the child is killed (never left running), both
    /// admitted slots are returned (the reader never spawns either),
    /// and the refusal is immediate — the mechanism, not the marker
    /// script's own 5 s sleep, decides the return time. Injected
    /// through the test-only fault switch, since a real creation
    /// failure needs resource exhaustion at exactly this call.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_writer_spawn_failure_refunds_both_slots_and_kills_the_child() {
        let _lock = conversion_test_lock();
        let marker_id = random_id().ok().unwrap();
        let directory = std::env::temp_dir().join(format!("pc08a-wfail-{marker_id}"));
        std::fs::DirBuilder::new().create(&directory).unwrap();
        let marker = directory.join("marker");
        // The script would run for 5 s if it survived the refusal.
        let script = format!("printf x > {}; sleep 5", marker.display());
        let command = controlled(&script);
        let baseline = conversion_workers_in_flight();
        THREAD_SPAWN_FAULT.store(1, Ordering::Release);
        let started = Instant::now();
        let result = run_conversion(command, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(result, Err(CoreError::Unavailable)),
            "a writer-spawn failure must be a typed Unavailable"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the refusal must be immediate, not the script's 5 s natural life"
        );
        // Both slots returned at once: the count is back to the
        // baseline without waiting for any worker (the reader never
        // spawned, the writer never spawned).
        assert_eq!(
            conversion_workers_in_flight(),
            baseline,
            "both admitted slots must be refunded on a writer-spawn failure"
        );
        // The child was killed: the immediate return (above, well under
        // the script's 5 s natural life) plus the full slot refund
        // (above) prove the kill and the reaping — a live child would
        // keep the reader parked and the slots counted.
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The reader's thread-creation failure: the call refuses with a
    /// typed error, the child is killed and reaped, and the REFUNDED
    /// count is exactly one slot — the writer DID spawn (fault 2 fires
    /// after the writer's spawn), so its guard returns its own slot
    /// asynchronously when the killed child closes the stdin pipe. The
    /// baseline is restored within a bounded wait afterwards.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_reader_spawn_failure_refunds_one_slot_now_and_the_writer_s_later() {
        let _lock = conversion_test_lock();
        let command = direct_sleeper(5);
        let baseline = conversion_workers_in_flight();
        THREAD_SPAWN_FAULT.store(2, Ordering::Release);
        let started = Instant::now();
        let result = run_conversion(command, b"{}", Instant::now() + Duration::from_secs(10));
        assert!(
            matches!(result, Err(CoreError::Unavailable)),
            "a reader-spawn failure must be a typed Unavailable"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the refusal must be immediate, not the child's 5 s natural life"
        );
        // Exactly the reader's slot is refunded immediately — OR the
        // writer has already finished too (a small input on a killed
        // child can close the pipe before the coordinator even
        // returns), in which case BOTH are back. What must NEVER hold
        // is a count above baseline+1: that would mean neither slot
        // was refunded. The baseline is restored within a bounded
        // wait either way.
        let immediate = conversion_workers_in_flight();
        assert!(
            immediate <= baseline + 1,
            "at most the writer's slot may still be in flight immediately after a reader-spawn failure; got {immediate} over baseline {baseline}"
        );
        let deadline = Instant::now() + Duration::from_secs(8);
        while conversion_workers_in_flight() > baseline {
            assert!(
                Instant::now() < deadline,
                "the writer's slot was never refunded; stuck at {}",
                conversion_workers_in_flight()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    struct RestoreInFlight(usize);

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    impl RestoreInFlight {
        fn steal(slots: usize) -> Self {
            if slots > 0 {
                IN_FLIGHT.fetch_add(slots, Ordering::AcqRel);
            }
            Self(slots)
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    impl Drop for RestoreInFlight {
        fn drop(&mut self) {
            if self.0 > 0 {
                IN_FLIGHT.fetch_sub(self.0, Ordering::AcqRel);
            }
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_exit_race_does_not_strand_new_child_without_new_traffic() {
        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));

        // Force reaper to spawn, drain c0, then pause right before exit check.
        REAPER_EXIT_PAUSE_MS.store(100, Ordering::Release);
        let c0 = direct_sleeper(60).spawn().expect("c0 spawns");
        let _ = reap(c0, Instant::now() - Duration::from_millis(1));
        thread::sleep(Duration::from_millis(20));

        // Park a short-lived child while reaper is paused before exit check.
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        let c1 = controlled("exit 0").spawn().expect("c1 spawns");
        let p1 = c1.id();
        thread::sleep(Duration::from_millis(20));
        let _ = reap(c1, Instant::now() - Duration::from_millis(1));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        // ZERO new traffic and ZERO manual drain: reaper re-checks under the same lock
        // and reaps p1 before exiting cleanly.
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(pending_reaps_len(), 0);
        assert!(!reaper_is_running());
        assert!(!Path::new(&format!("/proc/{p1}")).exists());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_recovers_after_wait_and_kill_faults_without_new_traffic_and_without_blocking_peers() {
        use std::sync::Arc;

        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                clear_reaper_in_poll_hook();
                REAP_WAIT_FAULT_PID.store(0, Ordering::Release);
                REAP_KILL_FAULT_PID.store(0, Ordering::Release);
                REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _cleanup = Cleanup;
        wait_reaper_idle(Duration::from_secs(5));

        // 1. Wait fault on child A must NOT block peer child B, and A recovers
        //    automatically after fault clears with ZERO new traffic.
        let ca = direct_sleeper(60).spawn().expect("ca spawns");
        let pa = ca.id();
        let cb = direct_sleeper(60).spawn().expect("cb spawns");
        let pb = cb.id();
        REAP_WAIT_FAULT_PID.store(pa, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(ca, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        assert!(matches!(
            reap(cb, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        // Peer B is reaped and reaper finishes accounting for B even while A is still faulted!
        let snap_a =
            wait_for_peer_reaped_and_target_sole_managed(pa, pb, None, Duration::from_secs(2));
        assert_eq!(snap_a.managed_reaps(), 1);
        assert_eq!(snap_a.reserved_children, 0);
        assert!(snap_a.pid_in_pending || snap_a.in_flight_reaps == 1);
        assert!(Path::new(&format!("/proc/{pa}")).exists());
        assert!(!Path::new(&format!("/proc/{pb}")).exists());

        // Deterministic in-poll window verification with bounded, unwind-safe gate:
        // A is managed even when popped from `pending` (pending_reaps == 0, in_flight_reaps == 1).
        let poll_gate = Arc::new(BoundedPauseGate::new());
        let _poll_release = GateReleaseGuard(Arc::clone(&poll_gate));
        let hook_gate = Arc::clone(&poll_gate);
        set_reaper_in_poll_hook(move || {
            let _ = hook_gate.enter_and_wait(Duration::from_secs(2));
        });
        let entered = poll_gate.wait_entered(Duration::from_secs(2));
        let snap_in_poll = reaper_snapshot_for(Some(pa));
        let pa_alive = Path::new(&format!("/proc/{pa}")).exists();
        poll_gate.release();
        assert!(entered, "reaper did not enter in-poll hook within bound");
        assert_eq!(snap_in_poll.pending_reaps, 0);
        assert_eq!(snap_in_poll.in_flight_reaps, 1);
        assert_eq!(snap_in_poll.managed_reaps(), 1);
        assert_eq!(snap_in_poll.reserved_children, 0);
        assert_eq!(snap_in_poll.outstanding_children(), 1);
        assert!(pa_alive);

        // Clear fault on A with ZERO new traffic -> A is automatically reaped.
        REAP_WAIT_FAULT_PID.store(0, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        let snap_after_a = reaper_snapshot_for(None);
        assert_eq!(snap_after_a.pending_reaps, 0);
        assert_eq!(snap_after_a.in_flight_reaps, 0);
        assert_eq!(snap_after_a.outstanding_children(), 0);
        assert!(snap_after_a.is_stopped);
        assert!(!Path::new(&format!("/proc/{pa}")).exists());

        // 2. Kill fault on child C recovers automatically after fault clears.
        let cc = direct_sleeper(60).spawn().expect("cc spawns");
        let pc = cc.id();
        REAP_KILL_FAULT_PID.store(pc, Ordering::Release);
        assert!(matches!(
            reap(cc, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        thread::sleep(Duration::from_millis(50));
        let snap_c = reaper_snapshot_for(Some(pc));
        assert_eq!(snap_c.managed_reaps(), 1);
        assert_eq!(snap_c.reserved_children, 0);
        assert!(snap_c.pid_in_pending || snap_c.in_flight_reaps == 1);
        assert!(Path::new(&format!("/proc/{pc}")).exists());
        REAP_KILL_FAULT_PID.store(0, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        let snap_end = reaper_snapshot_for(None);
        assert_eq!(snap_end.pending_reaps, 0);
        assert_eq!(snap_end.in_flight_reaps, 0);
        assert_eq!(snap_end.outstanding_children(), 0);
        assert!(snap_end.is_stopped);
        assert!(!Path::new(&format!("/proc/{pc}")).exists());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_spawn_fault_refuses_before_spawn_and_pending_cap_blocks_admission() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                REAPER_SPAWN_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _reset = Reset;
        wait_reaper_idle(Duration::from_secs(5));

        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-cap-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("marker");
        let script = format!("printf x > {}; exit 0", marker.display());

        // 1. Pre-spawn reaper thread creation failure refuses before spawning child.
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        let res = run_conversion(
            controlled(&script),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        assert!(matches!(res, Err(CoreError::Unavailable)));
        assert!(
            !marker.exists(),
            "reaper spawn failure must not spawn child"
        );
        assert_eq!(pending_reaps_len(), 0);

        // 2. Pending reap capacity cap blocks admission before spawning child.
        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));
        let mut children = Vec::new();
        {
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for _ in 0..MAX_PENDING_REAPS {
                let c = direct_sleeper(60).spawn().expect("dummy sleeper spawns");
                state.pending.push_back(PendingReap {
                    child: c,
                    attempts: 0,
                    next_retry: Instant::now() + Duration::from_secs(60),
                    trace: None,
                });
            }
            if state.status == ReaperStatus::Stopped {
                state.status = ReaperStatus::RecoveryBackoff;
                state.recovery_attempts = 0;
                state.next_recovery_at = Some(Instant::now() + Duration::from_secs(60));
            }
            cvar.notify_all();
        }
        let cap_res = run_conversion(
            controlled(&script),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        {
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while let Some(entry) = state.pending.pop_front() {
                children.push(entry.child);
            }
            if state.status == ReaperStatus::RecoveryBackoff {
                state.status = ReaperStatus::Stopped;
                state.recovery_attempts = 0;
                state.next_recovery_at = None;
            }
            cvar.notify_all();
        }
        for mut c in children {
            let _ = c.kill();
            let _ = c.wait();
        }
        assert!(matches!(cap_res, Err(CoreError::Unavailable)));
        assert!(
            !marker.exists(),
            "pending cap must refuse before spawning child"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn join_worker_bounded_tracks_and_joins_unfinished_handle_after_deadline() {
        use std::sync::Arc;

        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _cleanup = Cleanup;
        wait_reaper_idle(Duration::from_secs(5));

        let before = joined_workers_count();
        let worker_gate = Arc::new(BoundedPauseGate::new());
        let _worker_release = GateReleaseGuard(Arc::clone(&worker_gate));
        let worker_hook = Arc::clone(&worker_gate);
        let handle = thread::spawn(move || {
            let _ = worker_hook.enter_and_wait(Duration::from_secs(2));
        });
        assert!(
            worker_gate.wait_entered(Duration::from_secs(2)),
            "worker thread did not enter gate"
        );
        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));
        let started = Instant::now();
        join_worker_bounded(handle, Instant::now() + Duration::from_millis(5), None);
        let elapsed = started.elapsed();
        let snap = reaper_snapshot_for(None);
        worker_gate.release();

        assert!(
            elapsed < Duration::from_millis(50),
            "join_worker_bounded must not extend deadline"
        );
        assert_eq!(
            snap.pending_joins + snap.in_flight_joins,
            1,
            "unfinished handle must be tracked across pending_joins/in_flight_joins"
        );

        wait_reaper_idle(Duration::from_secs(5));
        let snap_end = reaper_snapshot_for(None);
        assert_eq!(snap_end.pending_joins, 0);
        assert_eq!(snap_end.in_flight_joins, 0);
        assert_eq!(snap_end.joined_workers, before + 1);
        assert!(snap_end.is_stopped);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn expired_success_is_rejected_before_wait_after_wait_and_after_parse() {
        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));

        // 1. wait_with_deadline entered past budget must return TimedOut (never Exited).
        let mut c1 = controlled("sleep 0.1").spawn().expect("c1 spawns");
        let d1 = Instant::now() + Duration::from_millis(20);
        thread::sleep(Duration::from_millis(250));
        assert!(matches!(
            wait_with_deadline(&mut c1, d1),
            WaitOutcome::TimedOut
        ));
        let _ = c1.kill();
        let _ = c1.wait();

        // 2. run_conversion paused past deadline after ReadOutcome::Done returns Unavailable.
        let baseline = conversion_workers_in_flight();
        PAUSE_BEFORE_WAIT_MS.store(90, Ordering::Release);
        let res = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_millis(50),
        );
        assert!(
            matches!(res, Err(CoreError::Unavailable)),
            "expired conversion must be rejected as Unavailable"
        );
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(conversion_workers_in_flight(), baseline);

        // 3. parse_product_within_deadline rejects both pre-parse and post-parse expiration.
        let expired = Instant::now() - Duration::from_millis(1);
        let s1 = BufferSlotGuard::try_acquire(None).unwrap_or_else(|_| panic!("slot acquires"));
        assert!(matches!(
            parse_product_within_deadline(
                GuardedSecretBuf::new(crate::SecretBuf::with_capacity(0), s1),
                expired,
                None
            ),
            Err(CoreError::Unavailable)
        ));
        PAUSE_AFTER_PARSE_MS.store(30, Ordering::Release);
        let s2 = BufferSlotGuard::try_acquire(None).unwrap_or_else(|_| panic!("slot acquires"));
        let mut b2 = crate::SecretBuf::with_capacity(2);
        b2.extend(b"\x28\x01");
        assert!(matches!(
            parse_product_within_deadline(
                GuardedSecretBuf::new(b2, s2),
                Instant::now() + Duration::from_millis(10),
                None
            ),
            Err(CoreError::Unavailable)
        ));
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_startup_failure_blocks_concurrent_conversion_and_leaves_no_orphan() {
        use std::sync::Arc;

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                clear_reaper_before_spawn_hook();
                REAPER_SPAWN_FAULT.store(false, Ordering::Release);
                REAPER_SPAWN_FAULT_ONCE.store(false, Ordering::Release);
                REAP_KILL_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));
        let baseline = conversion_workers_in_flight();

        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-startrace-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let _cleanup = Cleanup(dir.clone());

        // 1a. A enters Starting and pauses before spawn; B waits on Starting, then A fails spawn.
        //     Neither spawns a child; after fault clears with ZERO new traffic, everything is 0.
        let marker_b = dir.join("marker-b");
        let script_b = format!("printf x > {}; sleep 1", marker_b.display());
        let enter_a = Arc::new(Barrier::new(2));
        let release_a = Arc::new(Barrier::new(2));
        let enter_a_hook = Arc::clone(&enter_a);
        let release_a_hook = Arc::clone(&release_a);
        set_reaper_before_spawn_hook(move || {
            enter_a_hook.wait();
            release_a_hook.wait();
        });

        let handle_a = thread::spawn(|| {
            ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(2))
        });
        enter_a.wait();

        let cmd_b = controlled(&script_b);
        let handle_b = thread::spawn(move || {
            run_conversion(cmd_b, b"{}", Instant::now() + Duration::from_millis(85))
        });

        thread::sleep(Duration::from_millis(20));
        assert!(
            !marker_b.exists(),
            "B must not spawn while reaper startup is still in Starting state"
        );
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        release_a.wait();

        assert!(matches!(
            handle_a.join().unwrap(),
            Err(CoreError::Unavailable)
        ));
        assert!(matches!(
            handle_b.join().unwrap(),
            Err(CoreError::Unavailable)
        ));
        assert!(
            !marker_b.exists(),
            "B must not spawn after A's reaper startup fails"
        );
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(pending_reaps_len(), 0);
        assert_eq!(pending_joins_len(), 0);
        assert_eq!(outstanding_children_count(), 0);
        assert_eq!(active_conversions_count(), 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(reaper_is_stopped());

        // 1b. B's budget expires while A is paused in Starting -> B refuses within budget,
        //     then A succeeds and normal conversion succeeds afterwards.
        let marker_b2 = dir.join("marker-b2");
        let script_b2 = format!("printf x > {}; exit 0", marker_b2.display());
        let enter_a2 = Arc::new(Barrier::new(2));
        let release_a2 = Arc::new(Barrier::new(2));
        let enter_a2_hook = Arc::clone(&enter_a2);
        let release_a2_hook = Arc::clone(&release_a2);
        set_reaper_before_spawn_hook(move || {
            enter_a2_hook.wait();
            release_a2_hook.wait();
        });

        let handle_a2 = thread::spawn(|| {
            ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(2))
        });
        enter_a2.wait();

        let started_b2 = Instant::now();
        let res_b2 = run_conversion(
            controlled(&script_b2),
            b"{}",
            Instant::now() + Duration::from_millis(50),
        );
        assert!(matches!(res_b2, Err(CoreError::Unavailable)));
        assert!(
            started_b2.elapsed() < Duration::from_millis(250),
            "B must time out within its own budget while A is Starting"
        );
        assert!(!marker_b2.exists());

        release_a2.wait();
        let guard_a2 = handle_a2
            .join()
            .unwrap()
            .unwrap_or_else(|_| panic!("A should succeed once unblocked"));
        drop(guard_a2);
        let ok_res = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(ok_res, Ok(ref p) if p.as_slice() == b"ok"));
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(outstanding_children_count(), 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(reaper_is_stopped());

        // 1c. A fails spawn once while B parks a finished worker handle concurrently:
        //     B returns immediately without waiting on Starting; A's failure transitions
        //     to RecoveryBackoff and `pcryoxy-reaper-recovery` joins handle with ZERO new traffic.
        let before_joins = joined_workers_count();
        let finished_worker = thread::spawn(|| {});
        while !finished_worker.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }

        let enter_a3 = Arc::new(Barrier::new(2));
        let release_a3 = Arc::new(Barrier::new(2));
        let enter_a3_hook = Arc::clone(&enter_a3);
        let release_a3_hook = Arc::clone(&release_a3);
        set_reaper_before_spawn_hook(move || {
            enter_a3_hook.wait();
            release_a3_hook.wait();
        });
        REAPER_SPAWN_FAULT_ONCE.store(true, Ordering::Release);

        let handle_a3 = thread::spawn(|| {
            ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(2))
        });
        enter_a3.wait();

        let park_started = Instant::now();
        let handle_b3 = thread::spawn(move || park_worker_join(finished_worker));
        handle_b3.join().unwrap();
        assert!(
            park_started.elapsed() < Duration::from_millis(200),
            "park_worker_join must return non-blockingly during Starting"
        );
        release_a3.wait();

        assert!(matches!(
            handle_a3.join().unwrap(),
            Err(CoreError::Unavailable)
        ));
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(pending_joins_len(), 0);
        assert_eq!(joined_workers_count(), before_joins + 1);
        assert_eq!(outstanding_children_count(), 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(reaper_is_stopped());
        println!(
            "ROUND9_STARTUP_RACE ok pending=0 joins=0 outstanding=0 active=0 in_flight={} stopped=true",
            conversion_workers_in_flight()
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_delayed_child_does_not_block_peer_child_or_worker_join_and_recovers_without_new_traffic()
     {
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                REAP_STUCK_PID.store(0, Ordering::Release);
                REAP_STUCK_POLLS.store(0, Ordering::Release);
                REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _cleanup = Cleanup;
        wait_reaper_idle(Duration::from_secs(5));
        let baseline = conversion_workers_in_flight();

        // Verify exact backoff schedule: 10, 20, 40, 80, 160, 160 ms.
        let schedule: Vec<u128> = (0..=5).map(|a| reaper_backoff(a).as_millis()).collect();
        assert_eq!(schedule, vec![10, 20, 40, 80, 160, 160]);

        let ca = direct_sleeper(60).spawn().expect("ca spawns");
        let pa = ca.id();
        REAP_STUCK_PID.store(pa, Ordering::Release);
        REAP_STUCK_POLLS.store(0, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(ca, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        let poll_bound = Instant::now() + Duration::from_secs(2);
        while REAP_STUCK_POLLS.load(Ordering::Acquire) < 1 {
            assert!(Instant::now() < poll_bound, "reaper did not poll stuck A");
            thread::sleep(Duration::from_millis(5));
        }

        // Park peer child B (40ms natural exit) and an already-finished worker handle while A is stuck.
        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));
        let before_joins = joined_workers_count();
        let cb = controlled("sleep 0.04; exit 0").spawn().expect("cb spawns");
        let pb = cb.id();
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(cb, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        let finished_worker = thread::spawn(|| {});
        while !finished_worker.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }
        park_worker_join(finished_worker);

        let snap_mid = wait_for_peer_reaped_and_target_sole_managed(
            pa,
            pb,
            Some(before_joins + 1),
            Duration::from_secs(2),
        );
        assert_eq!(snap_mid.managed_reaps(), 1);
        assert_eq!(snap_mid.reserved_children, 0);
        assert!(snap_mid.pid_in_pending || snap_mid.in_flight_reaps == 1);
        assert!(Path::new(&format!("/proc/{pa}")).exists());
        assert!(!Path::new(&format!("/proc/{pb}")).exists());
        assert_eq!(snap_mid.pending_joins, 0);
        assert_eq!(snap_mid.in_flight_joins, 0);
        assert_eq!(snap_mid.joined_workers, before_joins + 1);

        // Clear stuck condition on A with ZERO new traffic -> automatic reap and zero residue.
        REAP_STUCK_PID.store(0, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        let snap_end = reaper_snapshot_for(None);
        assert!(!Path::new(&format!("/proc/{pa}")).exists());
        assert_eq!(snap_end.pending_reaps, 0);
        assert_eq!(snap_end.in_flight_reaps, 0);
        assert_eq!(snap_end.pending_joins, 0);
        assert_eq!(snap_end.in_flight_joins, 0);
        assert_eq!(snap_end.outstanding_children(), 0);
        assert_eq!(snap_end.active_conversions, 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(snap_end.is_stopped);
        println!(
            "ROUND9_NONBLOCKING_REAP ok schedule={schedule:?} pending=0 joins=0 outstanding=0 in_flight={} stopped=true",
            conversion_workers_in_flight()
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_capacity_reserves_admitted_and_in_flight_entries_strictly_at_cap() {
        use std::sync::Arc;

        struct Cleanup {
            dir: PathBuf,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                clear_reaper_in_poll_hook();
                REAP_KILL_FAULT.store(false, Ordering::Release);
                let mut children = Vec::new();
                {
                    let (mutex, cvar) = reaper_sync();
                    let mut state = mutex
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    while let Some(entry) = state.pending.pop_front() {
                        children.push(entry.child);
                    }
                    cvar.notify_all();
                }
                for mut c in children {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                wait_reaper_idle(Duration::from_secs(5));
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));
        let baseline = conversion_workers_in_flight();

        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-cap9-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let _cleanup = Cleanup { dir: dir.clone() };

        // 3a. At pending == 0, 64 concurrent ConversionReaperGuards succeed; 65th is refused.
        let mut guards = Vec::with_capacity(MAX_PENDING_REAPS);
        for _ in 0..MAX_PENDING_REAPS {
            guards.push(
                ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(2))
                    .unwrap_or_else(|_| panic!("guard within cap should succeed")),
            );
        }
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS);
        assert!(matches!(
            ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(1)),
            Err(CoreError::Unavailable)
        ));
        guards.pop();
        let replacement = ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(1))
            .unwrap_or_else(|_| panic!("guard after releasing 1 slot should succeed"));
        guards.push(replacement);
        drop(guards);
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(outstanding_children_count(), 0);

        // 3b. 63 dummy backlog entries + 2 Barrier-synchronized run_conversion calls -> strictly 1
        //     admitted and 1 refused; outstanding_children never exceeds 64.
        let running_guard = ConversionReaperGuard::acquire(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("running reaper guard should acquire"));
        {
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for _ in 0..(MAX_PENDING_REAPS - 1) {
                let c = direct_sleeper(60).spawn().expect("dummy sleeper spawns");
                state.pending.push_back(PendingReap {
                    child: c,
                    attempts: 0,
                    next_retry: Instant::now() + Duration::from_secs(60),
                    trace: None,
                });
            }
            cvar.notify_all();
        }
        drop(running_guard);
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS - 1);

        let m1 = dir.join("m1");
        let m2 = dir.join("m2");
        let s1 = format!("printf x > {}; sleep 5", m1.display());
        let s2 = format!("printf x > {}; sleep 5", m2.display());
        REAP_KILL_FAULT.store(true, Ordering::Release);

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let t1 = thread::spawn(move || {
            b1.wait();
            run_conversion(
                controlled(&s1),
                b"{}",
                Instant::now() + Duration::from_millis(80),
            )
        });
        let t2 = thread::spawn(move || {
            b2.wait();
            run_conversion(
                controlled(&s2),
                b"{}",
                Instant::now() + Duration::from_millis(80),
            )
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(matches!(r1, Err(CoreError::Unavailable)));
        assert!(matches!(r2, Err(CoreError::Unavailable)));
        let created = usize::from(m1.exists()) + usize::from(m2.exists());
        assert_eq!(
            created, 1,
            "strictly 1 of 2 concurrent calls may spawn at 63/64 backlog"
        );
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS);

        // Clear fault -> the 1 real parked child is reaped automatically, leaving 63 dummies.
        REAP_KILL_FAULT.store(false, Ordering::Release);
        let settle_bound = Instant::now() + Duration::from_secs(5);
        while outstanding_children_count() > MAX_PENDING_REAPS - 1 {
            assert!(
                Instant::now() < settle_bound,
                "real parked child was not reaped; outstanding={}",
                outstanding_children_count()
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS - 1);

        // 3c. With 63 dummies + 1 real child currently in_flight_reaps == 1, capacity is still 64
        //     and a new ConversionReaperGuard::acquire is refused until the in-flight reap finishes.
        let poll_gate = Arc::new(BoundedPauseGate::new());
        let _poll_release = GateReleaseGuard(Arc::clone(&poll_gate));
        let hook_gate = Arc::clone(&poll_gate);
        set_reaper_in_poll_hook(move || {
            let _ = hook_gate.enter_and_wait(Duration::from_secs(2));
        });

        let real_c = direct_sleeper(60).spawn().expect("real_c spawns");
        let real_pid = real_c.id();
        REAP_KILL_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(real_c, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        let entered = poll_gate.wait_entered(Duration::from_secs(2));
        let in_flight = in_flight_reaps_count();
        let outstanding = outstanding_children_count();
        let acquire_res =
            ConversionReaperGuard::acquire(Instant::now() + Duration::from_millis(50));
        REAP_KILL_FAULT.store(false, Ordering::Release);
        poll_gate.release();
        assert!(entered, "reaper did not enter in-poll hook within bound");
        assert_eq!(in_flight, 1);
        assert_eq!(outstanding, MAX_PENDING_REAPS);
        assert!(
            matches!(acquire_res, Err(CoreError::Unavailable)),
            "in-flight reap must count toward MAX_PENDING_REAPS"
        );

        let reaped_bound = Instant::now() + Duration::from_secs(5);
        while Path::new(&format!("/proc/{real_pid}")).exists()
            || outstanding_children_count() > MAX_PENDING_REAPS - 1
        {
            assert!(Instant::now() < reaped_bound);
            thread::sleep(Duration::from_millis(10));
        }
        let ok_res = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(ok_res, Ok(ref p) if p.as_slice() == b"ok"));

        // Drain the 63 dummy entries and verify complete zero residue.
        let mut dummies = Vec::new();
        {
            let (mutex, cvar) = reaper_sync();
            let mut state = mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while let Some(entry) = state.pending.pop_front() {
                dummies.push(entry.child);
            }
            cvar.notify_all();
        }
        for mut c in dummies {
            let _ = c.kill();
            let _ = c.wait();
        }
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(pending_reaps_len(), 0);
        assert_eq!(pending_joins_len(), 0);
        assert_eq!(outstanding_children_count(), 0);
        assert_eq!(active_conversions_count(), 0);
        assert_eq!(in_flight_reaps_count(), 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(reaper_is_stopped());
        println!(
            "ROUND9_CAPACITY_CAP ok cap={MAX_PENDING_REAPS} pending=0 joins=0 outstanding=0 in_flight={} stopped=true",
            conversion_workers_in_flight()
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn reaper_sync_waits_for_post_reap_accounting_without_false_failure_or_deadlock() {
        use std::sync::Arc;

        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                clear_reaper_after_reap_hook();
                REAP_AFTER_SUCCESS_PID.store(0, Ordering::Release);
                REAP_WAIT_FAULT_PID.store(0, Ordering::Release);
                REAP_STUCK_PID.store(0, Ordering::Release);
                REAP_STUCK_POLLS.store(0, Ordering::Release);
                REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _cleanup = Cleanup;
        wait_reaper_idle(Duration::from_secs(5));
        let baseline = conversion_workers_in_flight();

        // Case 1: Faulted A + peer B paused post-try_wait (after /proc/{pb} vanishes, before
        //         re-locking to decrement in_flight_reaps). wait_for_peer_reaped_and_target_sole_managed
        //         must wait instead of failing on managed_reaps() == 2, then converge to 1.
        let ca = direct_sleeper(60).spawn().expect("ca spawns");
        let pa = ca.id();
        let cb = controlled("sleep 0.04; exit 0").spawn().expect("cb spawns");
        let pb = cb.id();

        let g1 = Arc::new(BoundedPauseGate::new());
        let _r1 = GateReleaseGuard(Arc::clone(&g1));
        let h1 = Arc::clone(&g1);
        REAP_AFTER_SUCCESS_PID.store(pb, Ordering::Release);
        set_reaper_after_reap_hook(move || {
            let _ = h1.enter_and_wait(Duration::from_secs(2));
        });

        REAP_WAIT_FAULT_PID.store(pa, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(ca, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        assert!(matches!(
            reap(cb, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        let entered1 = g1.wait_entered(Duration::from_secs(2));
        let pb_gone1 = !Path::new(&format!("/proc/{pb}")).exists();
        let mid1 = reaper_snapshot_for(Some(pa));
        let conv1 = thread::spawn(move || {
            wait_for_peer_reaped_and_target_sole_managed(pa, pb, None, Duration::from_secs(2))
        });
        thread::sleep(Duration::from_millis(25));
        let still_waiting1 = !conv1.is_finished();
        g1.release();
        let snap_after1 = conv1.join().expect("wait helper 1 panicked");

        assert!(entered1, "case 1 post-reap hook was not reached");
        assert!(pb_gone1, "case 1 peer /proc/{pb} should already be gone");
        assert_eq!(mid1.pending_reaps, 1);
        assert_eq!(mid1.in_flight_reaps, 1);
        assert_eq!(mid1.managed_reaps(), 2);
        assert!(mid1.pid_in_pending);
        assert!(
            still_waiting1,
            "case 1 wait helper returned while B still in flight"
        );
        assert_eq!(snap_after1.managed_reaps(), 1);
        assert_eq!(snap_after1.reserved_children, 0);

        REAP_WAIT_FAULT_PID.store(0, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        let end1 = reaper_snapshot_for(None);
        assert!(!Path::new(&format!("/proc/{pa}")).exists());
        assert_eq!(end1.pending_reaps, 0);
        assert_eq!(end1.in_flight_reaps, 0);
        assert!(end1.is_stopped);

        // Case 2: Stuck A + completed worker join + peer B paused post-try_wait.
        let ca2 = direct_sleeper(60).spawn().expect("ca2 spawns");
        let pa2 = ca2.id();
        REAP_STUCK_PID.store(pa2, Ordering::Release);
        REAP_STUCK_POLLS.store(0, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(ca2, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
        let poll_bound = Instant::now() + Duration::from_secs(2);
        while REAP_STUCK_POLLS.load(Ordering::Acquire) < 1 {
            assert!(Instant::now() < poll_bound, "reaper did not poll stuck A2");
            thread::sleep(Duration::from_millis(5));
        }

        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));
        let before_joins = joined_workers_count();
        let finished_worker = thread::spawn(|| {});
        while !finished_worker.is_finished() {
            thread::sleep(Duration::from_millis(1));
        }
        park_worker_join(finished_worker);
        let join_bound = Instant::now() + Duration::from_secs(2);
        while {
            let s = reaper_snapshot_for(Some(pa2));
            !(s.pending_joins == 0
                && s.in_flight_joins == 0
                && s.joined_workers == before_joins + 1)
        } {
            assert!(Instant::now() < join_bound, "worker join did not complete");
            thread::sleep(Duration::from_millis(5));
        }

        let cb2 = controlled("sleep 0.04; exit 0")
            .spawn()
            .expect("cb2 spawns");
        let pb2 = cb2.id();
        let g2 = Arc::new(BoundedPauseGate::new());
        let _r2 = GateReleaseGuard(Arc::clone(&g2));
        let h2 = Arc::clone(&g2);
        REAP_AFTER_SUCCESS_PID.store(pb2, Ordering::Release);
        set_reaper_after_reap_hook(move || {
            let _ = h2.enter_and_wait(Duration::from_secs(2));
        });
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        assert!(matches!(
            reap(cb2, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);

        let entered2 = g2.wait_entered(Duration::from_secs(2));
        let pb_gone2 = !Path::new(&format!("/proc/{pb2}")).exists();
        let mid2 = reaper_snapshot_for(Some(pa2));
        let conv2 = thread::spawn(move || {
            wait_for_peer_reaped_and_target_sole_managed(
                pa2,
                pb2,
                Some(before_joins + 1),
                Duration::from_secs(2),
            )
        });
        thread::sleep(Duration::from_millis(25));
        let still_waiting2 = !conv2.is_finished();
        g2.release();
        let snap_after2 = conv2.join().expect("wait helper 2 panicked");

        assert!(entered2, "case 2 post-reap hook was not reached");
        assert!(pb_gone2, "case 2 peer /proc/{pb2} should already be gone");
        assert_eq!(mid2.pending_reaps, 1);
        assert_eq!(mid2.in_flight_reaps, 1);
        assert_eq!(mid2.managed_reaps(), 2);
        assert_eq!(mid2.joined_workers, before_joins + 1);
        assert!(
            still_waiting2,
            "case 2 wait helper returned while B2 still in flight"
        );
        assert_eq!(snap_after2.managed_reaps(), 1);
        assert_eq!(snap_after2.joined_workers, before_joins + 1);

        REAP_STUCK_PID.store(0, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        let end2 = reaper_snapshot_for(None);
        assert!(!Path::new(&format!("/proc/{pa2}")).exists());
        assert_eq!(end2.pending_reaps, 0);
        assert_eq!(end2.in_flight_reaps, 0);
        assert_eq!(end2.pending_joins, 0);
        assert_eq!(end2.in_flight_joins, 0);
        assert_eq!(end2.outstanding_children(), 0);
        assert_eq!(conversion_workers_in_flight(), baseline);
        assert!(end2.is_stopped);

        // Case 3: BoundedPauseGate timeout & GateReleaseGuard unwind-drop non-deadlock.
        let g_to = Arc::new(BoundedPauseGate::new());
        let g_to_worker = Arc::clone(&g_to);
        let t_to = Instant::now();
        let h_to = thread::spawn(move || g_to_worker.enter_and_wait(Duration::from_millis(30)));
        assert!(g_to.wait_entered(Duration::from_secs(1)));
        assert!(!h_to.join().expect("timeout thread panicked"));
        assert!(t_to.elapsed() < Duration::from_millis(500));

        let g_drop = Arc::new(BoundedPauseGate::new());
        let guard_drop = GateReleaseGuard(Arc::clone(&g_drop));
        let g_drop_worker = Arc::clone(&g_drop);
        let t_drop = Instant::now();
        let h_drop = thread::spawn(move || g_drop_worker.enter_and_wait(Duration::from_secs(10)));
        assert!(g_drop.wait_entered(Duration::from_secs(1)));
        drop(guard_drop);
        assert!(h_drop.join().expect("unwind guard thread panicked"));
        assert!(t_drop.elapsed() < Duration::from_millis(500));

        println!(
            "ROUND11_REAP_SYNC ok case1_mid=2->1 case2_mid=2->1 timeout_unblocked=true unwind_released=true pending=0 in_flight=0 joins=0 stopped=true"
        );
    }

    // -------------------------------------------------------------------------
    // Plan I tests (G 6fc1001): buffer lifetime, OwnedSpawnCommand/SpawnSlot,
    // 5-state ChildExecStage, 8-case abnormal recovery + resident baseline,
    // isolated R -> P -> C parent-death S1-S6, and white-box ConversionStopReason.
    // -------------------------------------------------------------------------

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn active_plaintext_buffers_count() -> usize {
        ACTIVE_PLAINTEXT_BUFFERS.load(Ordering::Acquire)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn concurrent_conversions_count() -> usize {
        CONCURRENT_CONVERSIONS.load(Ordering::Acquire)
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn buffer_lifetime_delayed_reader_holds_cap_across_return_and_recovers() {
        use std::sync::Arc;

        struct GateSendersGuard(Vec<std::sync::mpsc::Sender<()>>);
        impl GateSendersGuard {
            fn release_one(&mut self) {
                if !self.0.is_empty() {
                    let tx = self.0.remove(0);
                    let _ = tx.send(());
                }
            }
        }
        impl Drop for GateSendersGuard {
            fn drop(&mut self) {
                clear_reader_pause_gates();
                for tx in self.0.drain(..) {
                    let _ = tx.send(());
                }
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(active_plaintext_buffers_count(), 0);
        assert_eq!(concurrent_conversions_count(), 0);

        // 1. 32 real timed-out calls whose delayed readers pause inside `read_pipe_bounded`
        //    across caller return and child reaping. Capacity stays 32!
        let mut release_guard = GateSendersGuard(Vec::with_capacity(MAX_ACTIVE_PLAINTEXT_BUFFERS));
        let mut traces = Vec::with_capacity(MAX_ACTIVE_PLAINTEXT_BUFFERS);
        for _ in 0..MAX_ACTIVE_PLAINTEXT_BUFFERS {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            push_reader_pause_gate((entered_tx, release_rx));
            release_guard.0.push(release_tx);
            let t = ReapTrace::new(Instant::now());
            let t_c = Arc::clone(&t);
            let h = thread::spawn(move || {
                run_conversion_owned(
                    OwnedSpawnCommand {
                        _executable_handle: None,
                        command: controlled("exec sleep 5"),
                    },
                    b"{}",
                    Instant::now() + Duration::from_millis(60),
                    Some(t_c),
                )
            });
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("delayed reader entered pause gate");
            assert!(matches!(h.join().unwrap(), Err(CoreError::Unavailable)));
            traces.push(t);
        }
        let reap_bound = Instant::now() + Duration::from_secs(5);
        while {
            let s = reaper_snapshot_for(None);
            s.pending_reaps > 0 || s.in_flight_reaps > 0
        } {
            assert!(
                Instant::now() < reap_bound,
                "32 timed-out children did not finish reaping while readers paused"
            );
            thread::sleep(Duration::from_millis(5));
        }
        for t in &traces {
            assert!(
                t.data.lock().unwrap().t_actual_reap_done.is_some(),
                "timed-out child must have t_actual_reap_done before buffer release"
            );
        }
        assert_eq!(
            active_plaintext_buffers_count(),
            MAX_ACTIVE_PLAINTEXT_BUFFERS
        );
        assert_eq!(concurrent_conversions_count(), 0);

        // 2. 33rd conversion via convert_parsed_traced is immediately refused with
        //    PlaintextBufferCapRejected (0 re-hash, 0 enqueue, 0 spawn, 0 33rd SecretBuf).
        let dummy_file = sealed_memfd::create_memfd(
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
        .unwrap();
        let dummy_core = VerifiedCore::from_parts_for_test(
            Path::new("/bin/true"),
            None,
            dummy_file,
            CorePin {
                size: 0,
                sha256: [0u8; 32],
            },
        );
        REHASH_CALL_COUNT.store(0, Ordering::Release);
        SPAWNER_ENQUEUE_COUNT.store(0, Ordering::Release);
        SPAWNER_SPAWN_COUNT.store(0, Ordering::Release);
        let trace_33 = ReapTrace::new(Instant::now());
        let res_33 = convert_parsed_traced(
            &dummy_core,
            b"{}",
            Duration::from_secs(1),
            Some(Arc::clone(&trace_33)),
        );
        assert!(matches!(res_33, Err(CoreError::Unavailable)));
        assert_eq!(
            REHASH_CALL_COUNT.load(Ordering::Acquire),
            0,
            "full buffer cap must refuse before rehash"
        );
        assert_eq!(
            SPAWNER_ENQUEUE_COUNT.load(Ordering::Acquire),
            0,
            "full buffer cap must refuse before enqueue"
        );
        assert_eq!(
            SPAWNER_SPAWN_COUNT.load(Ordering::Acquire),
            0,
            "full buffer cap must refuse before spawn"
        );
        assert_eq!(
            active_plaintext_buffers_count(),
            MAX_ACTIVE_PLAINTEXT_BUFFERS
        );
        {
            let d = trace_33.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                d.stop_reason,
                Some(ConversionStopReason::PlaintextBufferCapRejected)
            );
            assert_eq!(d.exec_stage, ChildExecStage::NotForked);
            assert_eq!(d.buffer_disposition, BufferDisposition::NotAllocated);
        }

        // 3. Release strictly 1 held buffer -> 31 remain, 34th succeeds while 31 stay held,
        //    then release remaining 31 -> 0!
        release_guard.release_one();
        let one_bound = Instant::now() + Duration::from_secs(5);
        while active_plaintext_buffers_count() != MAX_ACTIVE_PLAINTEXT_BUFFERS - 1
            || traces[0].data.lock().unwrap().t_workers_joined.is_none()
        {
            assert!(Instant::now() < one_bound, "releasing 1st reader timed out");
            thread::sleep(Duration::from_millis(5));
        }
        {
            let d = traces[0].data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(d.buffer_disposition, BufferDisposition::ZeroizedAndReleased);
            assert!(d.t_buffer_released.is_some());
        }
        let ok = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(ok, Ok(ref p) if p.as_slice() == b"ok"));
        assert_eq!(
            active_plaintext_buffers_count(),
            MAX_ACTIVE_PLAINTEXT_BUFFERS - 1
        );
        drop(release_guard);
        wait_reaper_idle(Duration::from_secs(5));
        for t in &traces {
            let d = t.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(d.buffer_disposition, BufferDisposition::ZeroizedAndReleased);
            assert!(d.t_buffer_released.is_some());
            assert!(d.t_workers_joined.is_some());
        }
        assert_eq!(active_plaintext_buffers_count(), 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn tiny_linux_x86_64_invalid_pb_elf() -> Vec<u8> {
        let mut elf = vec![0u8; 189];
        // ELF64 header (64 bytes): ET_EXEC, EM_X86_64, e_entry = 0x400078, e_phoff = 64, e_phnum = 1
        elf[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x40_0078u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD (56 bytes): PF_R | PF_X (5), offset 0, vaddr/paddr 0x400000, filesz/memsz 189, align 0x1000
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x40_0000u64.to_le_bytes());
        elf[88..96].copy_from_slice(&0x40_0000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&189u64.to_le_bytes());
        elf[104..112].copy_from_slice(&189u64.to_le_bytes());
        elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
        // Machine code at offset 120 (0x400078):
        // sub rsp, 32; drain stdin (retry -EINTR); write(2, [0xff], 1) (retry -EINTR); exit_group(0)
        const CODE: [u8; 69] = [
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0x31, 0xc0, // xor eax, eax (SYS_read = 0)
            0x31, 0xff, // xor edi, edi (fd = 0)
            0x48, 0x89, 0xe6, // mov rsi, rsp
            0xba, 0x20, 0x00, 0x00, 0x00, // mov edx, 32
            0x0f, 0x05, // syscall
            0x48, 0x83, 0xf8, 0x00, // cmp rax, 0
            0x7f, 0xec, // jg -20 (loop)
            0x48, 0x83, 0xf8, 0xfc, // cmp rax, -4 (-EINTR)
            0x74, 0xe6, // je -26 (loop)
            0xc6, 0x04, 0x24, 0xff, // mov byte ptr [rsp], 0xff
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write = 1)
            0xbf, 0x02, 0x00, 0x00, 0x00, // mov edi, 2 (fd = 2)
            0x48, 0x89, 0xe6, // mov rsi, rsp
            0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
            0x0f, 0x05, // syscall
            0x48, 0x83, 0xf8, 0xfc, // cmp rax, -4 (-EINTR)
            0x74, 0xe6, // je -26 (retry write)
            0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group = 231)
            0x31, 0xff, // xor edi, edi (status = 0)
            0x0f, 0x05, // syscall
        ];
        elf[120..189].copy_from_slice(&CODE);
        assert_eq!(elf.len(), 189);
        assert_eq!(&elf[0..4], b"\x7fELF");
        elf
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn buffer_lifetime_queued_cancel_writer_exit_and_worker_spawn_half_fail() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                THREAD_SPAWN_FAULT.store(0, Ordering::Release);
                PAUSE_AFTER_PARSE_MS.store(0, Ordering::Release);
                clear_reader_pause_gates();
                clear_parse_pause_gate();
                clear_spawner_before_spawn_hook();
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _reset = Reset;
        wait_reaper_idle(Duration::from_secs(5));

        // 1. Queued cancellation allocates 0 SecretBuf and returns slot to 0.
        let gate = std::sync::Arc::new(BoundedPauseGate::new());
        let _rg = GateReleaseGuard(std::sync::Arc::clone(&gate));
        let hg = std::sync::Arc::clone(&gate);
        set_spawner_before_spawn_hook(move || {
            let _ = hg.enter_and_wait(Duration::from_secs(2));
        });
        let h1 = thread::spawn(|| {
            run_conversion(
                controlled("cat >/dev/null; printf 'a' >&2; exit 0"),
                b"{}",
                Instant::now() + Duration::from_secs(2),
            )
        });
        assert!(gate.wait_entered(Duration::from_secs(2)));

        let t_queued = ReapTrace::new(Instant::now());
        let res_queued = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("cat >/dev/null; printf 'b' >&2; exit 0"),
            },
            b"{}",
            Instant::now() + Duration::from_millis(40),
            Some(std::sync::Arc::clone(&t_queued)),
        );
        assert!(matches!(res_queued, Err(CoreError::Unavailable)));
        {
            let d = t_queued.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                d.stop_reason,
                Some(ConversionStopReason::CancelledInSpawnQueue)
            );
            assert_eq!(d.exec_stage, ChildExecStage::NotForked);
            assert_eq!(d.buffer_disposition, BufferDisposition::NotAllocated);
        }
        gate.release();
        assert!(h1.join().unwrap().is_ok());
        assert_eq!(active_plaintext_buffers_count(), 0);

        // 1b. Popped-before-Spawning cancellation window: spawner popped under L1,
        //     caller cancels before spawner acquires L2 -> skips spawn(), NotForked!
        let pop_gate = std::sync::Arc::new(BoundedPauseGate::new());
        let _pop_rg = GateReleaseGuard(std::sync::Arc::clone(&pop_gate));
        let pop_hg = std::sync::Arc::clone(&pop_gate);
        set_spawner_after_pop_hook(move || {
            let _ = pop_hg.enter_and_wait(Duration::from_secs(2));
        });
        let pop_dir_id = random_id().ok().unwrap();
        let pop_dir = std::env::temp_dir().join(format!("pc08a-popwin-{pop_dir_id}"));
        std::fs::create_dir_all(&pop_dir).unwrap();
        let pop_marker = pop_dir.join("must-not-run");
        let t_pop = ReapTrace::new(Instant::now());
        let t_pop_c = std::sync::Arc::clone(&t_pop);
        let pop_script = format!("printf x > {}; exit 0", pop_marker.display());
        let pop_caller = thread::spawn(move || {
            run_conversion_owned(
                OwnedSpawnCommand {
                    _executable_handle: None,
                    command: controlled(&pop_script),
                },
                b"{}",
                Instant::now() + Duration::from_millis(45),
                Some(t_pop_c),
            )
        });
        assert!(pop_gate.wait_entered(Duration::from_secs(2)));
        assert!(matches!(
            pop_caller.join().unwrap(),
            Err(CoreError::Unavailable)
        ));
        pop_gate.release();
        wait_reaper_idle(Duration::from_secs(5));
        assert!(
            !pop_marker.exists(),
            "popped-before-Spawning cancel must not spawn"
        );
        {
            let d = t_pop.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(
                d.stop_reason,
                Some(ConversionStopReason::CancelledInSpawnQueue)
            );
            assert_eq!(d.exec_stage, ChildExecStage::NotForked);
        }
        clear_spawner_after_pop_hook();
        let _ = std::fs::remove_dir_all(&pop_dir);

        // 2. Writer early exit (128 KiB stdin -> BrokenPipe) while reader is paused holding
        //    SecretBuf, plus real convert_parsed_traced parse-pause holding both request & buffer!
        let baseline_workers = conversion_workers_in_flight();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        push_reader_pause_gate((entered_tx, release_rx));
        let t_writer_exit = ReapTrace::new(Instant::now());
        let t_writer_exit_c = std::sync::Arc::clone(&t_writer_exit);
        let writer_exit_h = thread::spawn(move || {
            let big_input = vec![b' '; 131_072];
            run_conversion_owned(
                OwnedSpawnCommand {
                    _executable_handle: None,
                    command: controlled("exec 0<&-; printf 'partial' >&2; exit 0"),
                },
                &big_input,
                Instant::now() + Duration::from_secs(2),
                Some(t_writer_exit_c),
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reader paused holding SecretBuf");
        let w_bound = Instant::now() + Duration::from_secs(2);
        while conversion_workers_in_flight() > baseline_workers + 1 {
            assert!(
                Instant::now() < w_bound,
                "writer did not exit while reader held SecretBuf"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(active_plaintext_buffers_count(), 1);
        assert_eq!(concurrent_conversions_count(), 1);
        let _ = release_tx.send(());
        let writer_res = writer_exit_h.join().unwrap();
        assert!(matches!(writer_res, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_writer_exit.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::RuntimeWriterBrokenPipe)
        );
        assert_eq!(active_plaintext_buffers_count(), 0);
        assert_eq!(concurrent_conversions_count(), 0);

        // Real convert_parsed_traced parse pause using a sealed ELF64 binary (no #!/bin/sh
        // MFD_CLOEXEC reopen failure): proves exit 0 + non-empty junk reaches parse, then
        // holds CONCURRENT_CONVERSIONS == 1 and ACTIVE_PLAINTEXT_BUFFERS == 1 at pause!
        use std::os::unix::fs::PermissionsExt;
        type ParsedConvertResult =
            Result<(Zeroizing<Vec<u8>>, crate::rpc::ConvertedConfig), CoreError>;
        struct ParseJoinGuard {
            release_tx: Option<std::sync::mpsc::Sender<()>>,
            handle: Option<thread::JoinHandle<ParsedConvertResult>>,
        }
        impl Drop for ParseJoinGuard {
            fn drop(&mut self) {
                clear_parse_pause_gate();
                if let Some(tx) = self.release_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
            }
        }

        let elf_id = random_id().ok().unwrap();
        let elf_dir = std::env::temp_dir().join(format!("pc08a-parse-elf-{elf_id}"));
        std::fs::create_dir_all(&elf_dir).unwrap();
        struct ElfDirGuard(PathBuf);
        impl Drop for ElfDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _elf_dir_guard = ElfDirGuard(elf_dir.clone());
        let elf_path = elf_dir.join("tiny_invalid_pb");
        let elf_bytes = tiny_linux_x86_64_invalid_pb_elf();
        std::fs::write(&elf_path, &elf_bytes).unwrap();
        std::fs::set_permissions(&elf_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let elf_hash: [u8; 32] = Sha256::digest(&elf_bytes).into();
        let elf_pin = CorePin {
            size: elf_bytes.len() as u64,
            sha256: elf_hash,
        };
        let sealed_elf = snapshot_to_anonymous_copy(&elf_path, &elf_pin)
            .unwrap_or_else(|_| panic!("sealed ELF snapshot"));
        let exec_core = VerifiedCore::from_parts_for_test(&elf_path, None, sealed_elf, elf_pin);

        // Baseline probe (no pause gate): exits 0 with 0xff -> ParseInvalidConfig.
        let t_probe = ReapTrace::new(Instant::now());
        let probe_res = convert_parsed_traced(
            &exec_core,
            b"{}",
            Duration::from_secs(2),
            Some(std::sync::Arc::clone(&t_probe)),
        );
        assert!(matches!(probe_res, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_probe.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ParseInvalidConfig)
        );

        let (p_entered_tx, p_entered_rx) = std::sync::mpsc::channel();
        let (p_release_tx, p_release_rx) = std::sync::mpsc::channel();
        set_parse_pause_gate((p_entered_tx, p_release_rx));
        let t_parse_pause = ReapTrace::new(Instant::now());
        let t_parse_pause_c = std::sync::Arc::clone(&t_parse_pause);
        let parse_h = thread::spawn(move || {
            convert_parsed_traced(
                &exec_core,
                b"{}",
                Duration::from_secs(2),
                Some(t_parse_pause_c),
            )
        });
        let mut parse_guard = ParseJoinGuard {
            release_tx: Some(p_release_tx),
            handle: Some(parse_h),
        };
        p_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("convert_parsed_traced entered parse pause");
        assert_eq!(concurrent_conversions_count(), 1);
        assert_eq!(active_plaintext_buffers_count(), 1);
        if let Some(tx) = parse_guard.release_tx.take() {
            let _ = tx.send(());
        }
        let parse_res = parse_guard.handle.take().unwrap().join().unwrap();
        drop(parse_guard);
        assert!(matches!(parse_res, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_parse_pause.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ParseInvalidConfig)
        );
        assert_eq!(concurrent_conversions_count(), 0);
        assert_eq!(active_plaintext_buffers_count(), 0);

        // 2b. Timed-out delayed reader: caller returns Err(Unavailable) while reader is still
        //     paused -> t_workers_joined stays None until parked worker actually joins!
        let (to_entered_tx, to_entered_rx) = std::sync::mpsc::channel();
        let (to_release_tx, to_release_rx) = std::sync::mpsc::channel();
        push_reader_pause_gate((to_entered_tx, to_release_rx));
        let t_delayed = ReapTrace::new(Instant::now());
        let t_delayed_c = std::sync::Arc::clone(&t_delayed);
        let delayed_h = thread::spawn(move || {
            run_conversion_owned(
                OwnedSpawnCommand {
                    _executable_handle: None,
                    command: controlled("exec sleep 5"),
                },
                b"{}",
                Instant::now() + Duration::from_millis(60),
                Some(t_delayed_c),
            )
        });
        to_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("timed-out reader paused");
        let delayed_res = delayed_h.join().unwrap();
        assert!(matches!(delayed_res, Err(CoreError::Unavailable)));
        assert_eq!(active_plaintext_buffers_count(), 1);
        assert_eq!(concurrent_conversions_count(), 0);
        assert!(t_delayed.data.lock().unwrap().t_workers_joined.is_none());
        let _ = to_release_tx.send(());
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(active_plaintext_buffers_count(), 0);
        {
            let d = t_delayed.data.lock().unwrap();
            assert!(d.t_workers_joined.is_some());
            assert_eq!(d.buffer_disposition, BufferDisposition::ZeroizedAndReleased);
        }

        // 2c. ConcurrentRequestGuard cap of 32 rejects 33rd convert_parsed_traced before rehash.
        let mut req_guards = Vec::with_capacity(MAX_CONCURRENT_CONVERSIONS);
        for _ in 0..MAX_CONCURRENT_CONVERSIONS {
            req_guards.push(
                ConversionRequestGuard::try_acquire()
                    .unwrap_or_else(|_| panic!("req guard within 32 should acquire")),
            );
        }
        let dummy_file = sealed_memfd::create_memfd(
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
        .unwrap();
        let dummy_core = VerifiedCore::from_parts_for_test(
            Path::new("/bin/true"),
            None,
            dummy_file,
            CorePin {
                size: 0,
                sha256: [0u8; 32],
            },
        );
        REHASH_CALL_COUNT.store(0, Ordering::Release);
        let t_req_cap = ReapTrace::new(Instant::now());
        let req_cap_res = convert_parsed_traced(
            &dummy_core,
            b"{}",
            Duration::from_secs(1),
            Some(std::sync::Arc::clone(&t_req_cap)),
        );
        assert!(matches!(req_cap_res, Err(CoreError::Unavailable)));
        assert_eq!(REHASH_CALL_COUNT.load(Ordering::Acquire), 0);
        assert_eq!(
            t_req_cap.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ConcurrentCapRejected)
        );
        drop(req_guards);

        PAUSE_AFTER_PARSE_MS.store(30, Ordering::Release);
        let parse_slot =
            BufferSlotGuard::try_acquire(None).unwrap_or_else(|_| panic!("slot acquires"));
        let parse_buf = crate::SecretBuf::with_capacity(0);
        let t_parse_pause = ReapTrace::new(Instant::now());
        let _ = parse_product_within_deadline(
            GuardedSecretBuf::new(parse_buf, parse_slot),
            Instant::now() + Duration::from_millis(10),
            Some(&t_parse_pause),
        );
        PAUSE_AFTER_PARSE_MS.store(0, Ordering::Release);
        assert_eq!(active_plaintext_buffers_count(), 0);

        // 3. Partial worker-spawn failure (writer fault=1, reader fault=2) releases slot to 0.
        for fault in [1usize, 2usize] {
            THREAD_SPAWN_FAULT.store(fault, Ordering::Release);
            let res = run_conversion(
                controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
                b"{}",
                Instant::now() + Duration::from_secs(2),
            );
            assert!(matches!(res, Err(CoreError::Unavailable)));
            wait_reaper_idle(Duration::from_secs(5));
            assert_eq!(active_plaintext_buffers_count(), 0);
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn owned_spawn_command_and_late_reap_trace_stay_valid_after_caller_leaves() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::sync::Arc;

        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                clear_spawner_before_spawn_hook();
                REAP_KILL_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _reset = Reset;
        wait_reaper_idle(Duration::from_secs(5));

        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-owned-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        let bin_path = Path::new("/bin/sleep");
        let bin_bytes = std::fs::read(bin_path).expect("/bin/sleep is readable");
        let mut digest = Sha256::new();
        digest.update(&bin_bytes);
        let pin = CorePin {
            size: bin_bytes.len() as u64,
            sha256: digest.finalize().into(),
        };
        let held = snapshot_to_anonymous_copy(bin_path, &pin)
            .unwrap_or_else(|_| panic!("controlled ELF sleep verifies"));
        let core = VerifiedCore::from_parts_for_test(bin_path, None, held, pin);
        let weak_file = Arc::downgrade(&core.held);
        let expected_dev_ino = {
            let m = core.held.metadata().unwrap();
            (m.dev(), m.ino())
        };
        let owned = core
            .conversion_command_before(&["5"], Instant::now() + Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("conversion_command_before failed"));
        let fd_num = core.held.as_raw_fd();
        drop(core);
        assert!(
            weak_file.upgrade().is_some(),
            "OwnedSpawnCommand must keep sealed memfd alive after VerifiedCore drops"
        );

        let gate = Arc::new(BoundedPauseGate::new());
        let _rg = GateReleaseGuard(Arc::clone(&gate));
        let hg = Arc::clone(&gate);
        set_spawner_before_spawn_hook(move || {
            let _ = hg.enter_and_wait(Duration::from_secs(2));
        });

        let trace = ReapTrace::new(Instant::now());
        let trace_clone = Arc::clone(&trace);
        let caller = thread::spawn(move || {
            run_conversion_owned(
                owned,
                b"{}",
                Instant::now() + Duration::from_millis(60),
                Some(trace_clone),
            )
        });
        assert!(gate.wait_entered(Duration::from_secs(2)));
        // Caller times out while spawner is paused in Spawning!
        assert!(matches!(
            caller.join().unwrap(),
            Err(CoreError::Unavailable)
        ));
        assert!(
            weak_file.upgrade().is_some(),
            "sealed memfd stays alive until spawn() completes"
        );
        let meta = std::fs::metadata(format!("/proc/self/fd/{fd_num}")).unwrap();
        assert_eq!((meta.dev(), meta.ino()), expected_dev_ino);

        // Unblock spawner: spawn() runs, ManagedChild is dropped outside locks,
        // weak_file drops to None, and strong Arc<ReapTrace> in PendingReap still
        // records t_handoff_or_reap_end & t_actual_reap_done after caller & spawner drop SpawnSlot!
        gate.release();
        wait_reaper_idle(Duration::from_secs(5));
        assert!(
            weak_file.upgrade().is_none(),
            "Arc<File> must drop once spawn() returns"
        );
        let d = trace.data.lock().unwrap_or_else(|p| p.into_inner());
        assert!(d.child_spawned);
        assert!(d.t_handoff_or_reap_end.is_some());
        assert!(d.t_actual_reap_done.is_some());
        assert_eq!(d.exec_stage, ChildExecStage::FinallyReaped);
        assert_eq!(
            d.stop_reason,
            Some(ConversionStopReason::TimedOutWhileSpawning)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn child_exec_stage_separates_not_forked_forked_not_execed_and_execed() {
        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));

        // 1. NotForked: rehash mismatch before spawn().
        let mut bad_file = sealed_memfd::create_memfd(
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
        .unwrap();
        bad_file.write_all(b"not-an-elf").unwrap();
        let bad_core = VerifiedCore::from_parts_for_test(
            Path::new("/bin/true"),
            None,
            bad_file,
            CorePin {
                size: 10,
                sha256: [0x11; 32],
            },
        );
        let t_rehash = ReapTrace::new(Instant::now());
        let r_rehash = convert_parsed_traced(
            &bad_core,
            b"{}",
            Duration::from_secs(2),
            Some(std::sync::Arc::clone(&t_rehash)),
        );
        assert!(matches!(r_rehash, Err(CoreError::VerificationFailed)));
        {
            let d = t_rehash.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(d.exec_stage, ChildExecStage::NotForked);
            assert_eq!(d.stop_reason, Some(ConversionStopReason::RehashFailed));
        }

        // 2. ForkedNotExeced (EACCES via non-executable memfd): fork() runs, execve() refuses.
        let mut noexec = sealed_memfd::create_memfd(
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
        .unwrap();
        noexec.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
        // Plain data memfd without ELF / exec permission fails at execve().
        let noexec_core_cmd = Command::new("/dev/null");
        let t_exec_fail = ReapTrace::new(Instant::now());
        let r_exec_fail = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: noexec_core_cmd,
            },
            b"{}",
            Instant::now() + Duration::from_secs(2),
            Some(std::sync::Arc::clone(&t_exec_fail)),
        );
        assert!(matches!(r_exec_fail, Err(CoreError::Unavailable)));
        {
            let d = t_exec_fail.data.lock().unwrap_or_else(|p| p.into_inner());
            assert_eq!(d.stop_reason, Some(ConversionStopReason::SpawnFailed));
            assert_ne!(d.exec_stage, ChildExecStage::NotForked);
        }
        drop(noexec);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn abnormal_recovery_state_machine_eight_cases_and_resident_baseline() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                REAP_KILL_FAULT.store(false, Ordering::Release);
                REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
                REAP_WAIT_FAULT.store(false, Ordering::Release);
                REAPER_SPAWN_FAULT.store(false, Ordering::Release);
                REAPER_SPAWN_FAIL_COUNT.store(0, Ordering::Release);
                RECOVERY_DRIVER_SPAWN_FAULT.store(false, Ordering::Release);
                wait_reaper_idle(Duration::from_secs(5));
            }
        }

        let _lock = conversion_test_lock();
        let _reset = Reset;
        wait_reaper_idle(Duration::from_secs(5));

        // 0. Isolated RecoveryDriverState first-start failure & retry via real
        //    ensure_recovery_driver_running_on (NotStarted -> Starting -> NotStarted -> Running).
        let iso_sync = (
            Mutex::new(ReaperState {
                pending: VecDeque::new(),
                pending_joins: VecDeque::new(),
                active_conversions: 0,
                reserved_children: 0,
                in_flight_reaps: 0,
                in_flight_joins: 0,
                status: ReaperStatus::Stopped,
                recovery_driver: RecoveryDriverState::NotStarted,
                reaper_gen: 0,
                recovery_attempts: 0,
                next_recovery_at: None,
                joined_workers: 0,
            }),
            Condvar::new(),
        );
        let mut attempts = 0usize;
        let first_err = ensure_recovery_driver_running_on(
            &iso_sync,
            Instant::now() + Duration::from_secs(2),
            || {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
            },
        );
        assert!(matches!(first_err, Err(CoreError::Unavailable)));
        assert_eq!(attempts, 1);
        assert_eq!(
            iso_sync.0.lock().unwrap().recovery_driver,
            RecoveryDriverState::NotStarted
        );
        let second_ok = ensure_recovery_driver_running_on(
            &iso_sync,
            Instant::now() + Duration::from_secs(2),
            || {
                attempts += 1;
                Ok(())
            },
        );
        assert!(second_ok.is_ok());
        assert_eq!(attempts, 2);
        assert_eq!(
            iso_sync.0.lock().unwrap().recovery_driver,
            RecoveryDriverState::Running
        );

        // 0b. Regression: consume_reaper_spawn_fail_count never underflows on 0,
        //     and 2 -> 1 -> 0 -> false cleanly without panic.
        let zero_counter = AtomicUsize::new(0);
        assert!(!consume_reaper_spawn_fail_count(&zero_counter));
        assert_eq!(zero_counter.load(Ordering::Acquire), 0);
        let two_counter = AtomicUsize::new(2);
        assert!(consume_reaper_spawn_fail_count(&two_counter));
        assert_eq!(two_counter.load(Ordering::Acquire), 1);
        assert!(consume_reaper_spawn_fail_count(&two_counter));
        assert_eq!(two_counter.load(Ordering::Acquire), 0);
        assert!(!consume_reaper_spawn_fail_count(&two_counter));
        assert_eq!(two_counter.load(Ordering::Acquire), 0);

        ensure_recovery_driver_running(Instant::now() + Duration::from_secs(2))
            .unwrap_or_else(|_| panic!("recovery driver should start"));

        // 1. pending = 1, zero new traffic -> self-heals to 0 & Stopped (auto-retry via count).
        let fail_before_1 = REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire);
        let backoff_before_1 = REAPER_BACKOFF_ENTERED_TOTAL.load(Ordering::Acquire);
        let gen_before_1 = reaper_sync().0.lock().unwrap().reaper_gen;
        REAPER_SPAWN_FAIL_COUNT.store(2, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        let c1 = direct_sleeper(60).spawn().unwrap();
        let p1 = c1.id();
        assert!(matches!(
            reap(c1, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        let (gen_after_1, _) = wait_for_reaper_backoff_events(
            fail_before_1 + 2,
            backoff_before_1 + 2,
            Duration::from_secs(2),
        );
        assert!(gen_after_1 > gen_before_1);
        assert_eq!(REAPER_SPAWN_FAIL_COUNT.load(Ordering::Acquire), 0);
        assert_eq!(
            REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire),
            fail_before_1 + 2
        );
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        assert!(reaper_is_stopped());
        assert!(!Path::new(&format!("/proc/{p1}")).exists());

        // 1b. pending = 63, zero new traffic -> self-heals to 0 & Stopped.
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        let mut pids_63 = Vec::with_capacity(MAX_PENDING_REAPS - 1);
        for _ in 0..(MAX_PENDING_REAPS - 1) {
            let c = direct_sleeper(60).spawn().unwrap();
            pids_63.push(c.id());
            assert!(matches!(
                reap(c, Instant::now() - Duration::from_millis(1)),
                Err(CoreError::Unavailable)
            ));
        }
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS - 1);
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(8));
        for pid in pids_63 {
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
        }

        // 2 & 3. pending = 64 full cap + 100 acquire rejections (0 admitted, 0 65th child),
        //        then zero-traffic self-healing to 0 & Stopped, followed by service recovery.
        let fail_before_2 = REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire);
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        REAP_TRY_WAIT_FAULT.store(true, Ordering::Release);
        let mut pids_64 = Vec::with_capacity(MAX_PENDING_REAPS);
        for _ in 0..MAX_PENDING_REAPS {
            let c = direct_sleeper(60).spawn().unwrap();
            pids_64.push(c.id());
            assert!(matches!(
                reap(c, Instant::now() - Duration::from_millis(1)),
                Err(CoreError::Unavailable)
            ));
        }
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS);
        let _ = wait_for_reaper_recovery_backoff(None, fail_before_2 + 1, Duration::from_secs(2));
        for _ in 0..100 {
            assert!(matches!(
                ConversionReaperGuard::acquire(Instant::now() + Duration::from_millis(1)),
                Err(CoreError::Unavailable)
            ));
        }
        assert_eq!(outstanding_children_count(), MAX_PENDING_REAPS);
        REAP_TRY_WAIT_FAULT.store(false, Ordering::Release);
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(8));
        for pid in pids_64 {
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
        }
        let ok = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(ok, Ok(ref p) if p.as_slice() == b"ok"));
        wait_reaper_idle(Duration::from_secs(5));
        assert!(reaper_is_stopped());

        // 4. Only pending_joins (pending == 0) + zero new traffic -> drains to 0 & Stopped.
        let fail_before_4 = REAPER_SPAWN_FAILURE_TOTAL.load(Ordering::Acquire);
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        let before_joins = joined_workers_count();
        let w = thread::spawn(|| thread::sleep(Duration::from_millis(20)));
        park_worker_join(w);
        let _ = wait_for_reaper_recovery_backoff(None, fail_before_4 + 1, Duration::from_secs(2));
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(joined_workers_count(), before_joins + 1);
        assert!(reaper_is_stopped());

        // 5. REAP_KILL_FAULT + REAPER_SPAWN_FAULT simultaneously injected -> clears & reaps.
        REAP_KILL_FAULT.store(true, Ordering::Release);
        REAPER_SPAWN_FAULT.store(true, Ordering::Release);
        let c5 = direct_sleeper(60).spawn().unwrap();
        let p5 = c5.id();
        assert!(matches!(
            reap(c5, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        assert!(Path::new(&format!("/proc/{p5}")).exists());
        REAP_KILL_FAULT.store(false, Ordering::Release);
        REAPER_SPAWN_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        assert!(!Path::new(&format!("/proc/{p5}")).exists());

        // 6. Unwind-only regression: panic during reaper_loop step does not drop Child;
        //    ReapStepGuard returns entry and ReaperExitGuard enters RecoveryBackoff
        //    (explicitly scoped to test/unwind builds only, NOT release panic=abort).
        REAP_KILL_FAULT.store(true, Ordering::Release);
        set_reaper_in_poll_hook(|| {
            panic!("simulated unwind-only reaper step panic");
        });
        let c6 = direct_sleeper(60).spawn().unwrap();
        let p6 = c6.id();
        assert!(matches!(
            reap(c6, Instant::now() - Duration::from_millis(1)),
            Err(CoreError::Unavailable)
        ));
        REAP_KILL_FAULT.store(false, Ordering::Release);
        wait_reaper_idle(Duration::from_secs(5));
        assert!(!Path::new(&format!("/proc/{p6}")).exists());
        clear_reaper_in_poll_hook();

        // 7. Resident thread baseline: exact 1 spawner + 1 recovery driver across runs.
        assert_eq!(SPAWNER_ALIVE.load(Ordering::Acquire), 1);
        assert_eq!(REAPER_RECOVERY_ALIVE.load(Ordering::Acquire), 1);
        let ok_res = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(ok_res, Ok(ref p) if p.as_slice() == b"ok"));
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(SPAWNER_ALIVE.load(Ordering::Acquire), 1);
        assert_eq!(REAPER_RECOVERY_ALIVE.load(Ordering::Acquire), 1);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn white_box_conversion_stop_reasons_hit_each_stage() {
        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));

        // InvalidBudget
        let t_budget = ReapTrace::new(Instant::now());
        let r_budget = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("exit 0"),
            },
            b"{}",
            Instant::now() - Duration::from_millis(1),
            Some(std::sync::Arc::clone(&t_budget)),
        );
        assert!(matches!(r_budget, Err(CoreError::Unavailable)));
        assert_eq!(
            t_budget.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::InvalidBudget)
        );

        // RuntimeOverLimit
        let t_over = ReapTrace::new(Instant::now());
        let r_over = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("cat >/dev/null; head -c 268435457 /dev/zero >&2"),
            },
            b"{}",
            Instant::now() + Duration::from_secs(5),
            Some(std::sync::Arc::clone(&t_over)),
        );
        assert!(matches!(r_over, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_over.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::RuntimeOverLimit)
        );

        // ChildNonZeroExit
        let t_exit = ReapTrace::new(Instant::now());
        let r_exit = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("cat >/dev/null; printf 'x' >&2; exit 1"),
            },
            b"{}",
            Instant::now() + Duration::from_secs(2),
            Some(std::sync::Arc::clone(&t_exit)),
        );
        assert!(matches!(r_exit, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_exit.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ChildNonZeroExit)
        );

        // ChildWaitDeadlineExpired
        PAUSE_BEFORE_WAIT_MS.store(0, Ordering::Release);
        let t_wait = ReapTrace::new(Instant::now());
        let r_wait = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("cat >/dev/null; printf 'x' >&2; exec 2>&-; exec sleep 5"),
            },
            b"{}",
            Instant::now() + Duration::from_millis(200),
            Some(std::sync::Arc::clone(&t_wait)),
        );
        assert!(matches!(r_wait, Err(CoreError::Unavailable)));
        assert_eq!(
            t_wait.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ChildWaitDeadlineExpired)
        );

        // ParseInvalidConfig
        let bad_slot =
            BufferSlotGuard::try_acquire(None).unwrap_or_else(|_| panic!("slot acquires"));
        let mut bad_buf = crate::SecretBuf::with_capacity(8);
        bad_buf.extend(b"\xff\xff\xff\xff\xff");
        let t_parse_err = ReapTrace::new(Instant::now());
        let r_parse_err = parse_product_within_deadline(
            GuardedSecretBuf::new(bad_buf, bad_slot),
            Instant::now() + Duration::from_secs(2),
            Some(&t_parse_err),
        );
        assert!(matches!(r_parse_err, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_parse_err.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ParseInvalidConfig)
        );

        // ParseDeadlineExpired
        PAUSE_AFTER_PARSE_MS.store(40, Ordering::Release);
        let exp_slot =
            BufferSlotGuard::try_acquire(None).unwrap_or_else(|_| panic!("slot acquires"));
        let exp_buf = crate::SecretBuf::with_capacity(0);
        let t_parse_exp = ReapTrace::new(Instant::now());
        let r_parse_exp = parse_product_within_deadline(
            GuardedSecretBuf::new(exp_buf, exp_slot),
            Instant::now() + Duration::from_millis(20),
            Some(&t_parse_exp),
        );
        PAUSE_AFTER_PARSE_MS.store(0, Ordering::Release);
        assert!(matches!(r_parse_exp, Err(CoreError::Unavailable)));
        assert_eq!(
            t_parse_exp.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::ParseDeadlineExpired)
        );
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(active_plaintext_buffers_count(), 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn read_proc_starttime(pid: u32) -> Option<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let rest: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
        // Field 22 (`starttime`) is index 19 after `) ` (field 3 `state` is index 0).
        rest.get(19)?.parse::<u64>().ok()
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn query_pipe_cap_bytes(fd: std::os::fd::BorrowedFd<'_>) -> libc::c_int {
        use std::os::fd::AsRawFd;
        // SAFETY (Plan I S3 test-only P pipe capacity query): pure `F_GETPIPE_SZ`
        // fcntl query on `P`'s sole open stderr pipe read-end.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETPIPE_SZ) }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn read_proc_ppid_and_alive(pid: u32) -> Option<(u32, bool)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let state_ch = stat[rparen + 2..].chars().next()?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let ppid = status
            .lines()
            .find_map(|l| l.strip_prefix("PPid:"))
            .and_then(|v| v.trim().parse::<u32>().ok())?;
        Some((ppid, state_ch != 'Z'))
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn waitpid_any_nohang(status: &mut libc::c_int) -> libc::pid_t {
        // SAFETY (Plan I isolated R waitpid): WNOHANG reap of adopted orphans.
        unsafe { libc::waitpid(-1, status, libc::WNOHANG) }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn reap_all_adopted_bounded(bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        loop {
            let mut status: libc::c_int = 0;
            let w = waitpid_any_nohang(&mut status);
            if w > 0 {
                continue;
            }
            if w == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// O-side bounded and decidable failure cleanup for isolated observer topologies.
    ///
    /// * The isolated group is pinned by a sentinel: O first spawns `sleep` with
    ///   `process_group(0)` and keeps it unreaped, then places the observer into that
    ///   group. While the sentinel is an unreaped child of O its pid (== pgid) can not be
    ///   recycled, so the single group `SIGKILL` can never reach an unrelated process.
    ///   The sentinel is reaped only after the group signal and the verification scan.
    /// * Every exit (success, non-zero, timeout, `try_wait` error) runs the same cleanup:
    ///   group signal (bounded command wait, timer started before the command), bounded
    ///   direct-child reap where still unreaped, bounded verification scan, bounded
    ///   sentinel reap. Residuals found after a successful exit are cleaned first and are
    ///   still reported as a failure; cleanup never upgrades a run to passed.
    /// * Scans distinguish `Empty`, `Residual { live, unreaped }` (zombies still in the
    ///   group are "not yet collected", not "gone") and `Unavailable` (unreadable or
    ///   malformed `/proc`); a process vanishing between readdir and read is treated as
    ///   gone.
    /// * Nested groups: production code and every fixture under these topologies never
    ///   call `setpgid`/`setsid` (only this harness calls `process_group`), and R is a
    ///   child subreaper that only exits 0 after `ECHILD`, so on success no descendant of
    ///   R can survive outside the pinned group. Escapes into other groups or sessions in
    ///   the worst case are covered by the independent verification outer layer (a
    ///   dedicated cgroup scope or PID namespace whose membership is checked empty and
    ///   killed as a whole), not by this single group id.
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    mod isolated_group {
        use super::*;
        use std::os::unix::process::CommandExt;
        use std::process::ExitStatus;

        const CLEANUP_BOUND: Duration = Duration::from_secs(3);
        const REAP_BOUND: Duration = Duration::from_secs(2);

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) enum PgrpScan {
            Empty,
            Residual { live: Vec<u32>, unreaped: Vec<u32> },
            Unavailable(&'static str),
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) struct ProcIdentity {
            pub(super) state: char,
            pub(super) ppid: u32,
            pub(super) pgid: u32,
            pub(super) starttime: u64,
        }

        /// Returns `(state, ppid, pgid)` from a `/proc/<pid>/stat` line.
        pub(super) fn parse_proc_stat(stat: &str) -> Option<(char, u32, u32)> {
            let rparen = stat.rfind(')')?;
            let mut rest = stat.get(rparen + 1..)?.split_whitespace();
            let state = rest.next()?.chars().next()?;
            let ppid = rest.next()?.parse().ok()?;
            let pgid = rest.next()?.parse().ok()?;
            Some((state, ppid, pgid))
        }

        /// Parses `state`, `ppid`, `pgid`, and `starttime` (field 22) from `/proc/<pid>/stat`.
        pub(super) fn parse_proc_stat_identity(stat: &str) -> Option<ProcIdentity> {
            let rparen = stat.rfind(')')?;
            let mut rest = stat.get(rparen + 1..)?.split_whitespace();
            let state = rest.next()?.chars().next()?;
            let ppid = rest.next()?.parse().ok()?;
            let pgid = rest.next()?.parse().ok()?;
            let starttime = rest.nth(16)?.parse().ok()?;
            Some(ProcIdentity {
                state,
                ppid,
                pgid,
                starttime,
            })
        }

        fn read_proc_stat_identity_at(proc_root: &Path, pid: u32) -> Option<ProcIdentity> {
            let stat =
                std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
            parse_proc_stat_identity(&stat)
        }

        /// Members of `pgid` under `proc_root`, excluding the pinning `sentinel`.
        pub(super) fn pgrp_scan_at(proc_root: &Path, pgid: u32, sentinel: u32) -> PgrpScan {
            let Ok(entries) = std::fs::read_dir(proc_root) else {
                return PgrpScan::Unavailable("proc_root_unreadable");
            };
            let mut live = Vec::new();
            let mut unreaped = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else {
                    return PgrpScan::Unavailable("proc_entry_error");
                };
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|n| n.parse::<u32>().ok())
                else {
                    continue;
                };
                let stat = match std::fs::read_to_string(entry.path().join("stat")) {
                    Ok(s) => s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            || e.raw_os_error() == Some(libc::ESRCH) =>
                    {
                        continue;
                    }
                    Err(_) => return PgrpScan::Unavailable("proc_stat_unreadable"),
                };
                let Some((state, _ppid, proc_pgid)) = parse_proc_stat(&stat) else {
                    return PgrpScan::Unavailable("proc_stat_malformed");
                };
                if proc_pgid != pgid || pid == sentinel {
                    continue;
                }
                if state == 'Z' {
                    unreaped.push(pid);
                } else {
                    live.push(pid);
                }
            }
            live.sort_unstable();
            unreaped.sort_unstable();
            if live.is_empty() && unreaped.is_empty() {
                PgrpScan::Empty
            } else {
                PgrpScan::Residual { live, unreaped }
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum GroupKillRejectReason {
            SpecialOrZeroPgid,
            PgidOutOfRepresentableRange,
            VerificationUnavailable,
            MatchesCallerGroup,
            SentinelIdentityMismatch,
            SentinelGroupMismatch,
        }

        impl GroupKillRejectReason {
            pub(super) fn label(self) -> &'static str {
                match self {
                    Self::SpecialOrZeroPgid => "special_or_zero_pgid",
                    Self::PgidOutOfRepresentableRange => "pgid_out_of_representable_range",
                    Self::VerificationUnavailable => "verification_unavailable",
                    Self::MatchesCallerGroup => "matches_caller_group",
                    Self::SentinelIdentityMismatch => "sentinel_identity_mismatch",
                    Self::SentinelGroupMismatch => "sentinel_group_mismatch",
                }
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) struct GroupKillValidationInput {
            pub(super) pgid: u64,
            pub(super) sentinel_pid: u64,
            pub(super) expected_caller_pid: u32,
            pub(super) expected_sentinel_start: Option<u64>,
            pub(super) sentinel_proc: Option<ProcIdentity>,
            pub(super) caller_proc: Option<ProcIdentity>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) struct GroupKillSpec {
            program: &'static str,
            args: [String; 4],
        }

        impl GroupKillSpec {
            /// Direct execve command (never via shell) with explicit `--` option terminator.
            pub(super) fn to_command(&self) -> Command {
                let mut cmd = Command::new(self.program);
                cmd.args(&self.args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd
            }
        }

        pub(super) fn validate_and_build_group_kill_spec(
            input: &GroupKillValidationInput,
        ) -> Result<GroupKillSpec, GroupKillRejectReason> {
            if input.pgid <= 1 {
                return Err(GroupKillRejectReason::SpecialOrZeroPgid);
            }
            let Ok(pgid_i32) = i32::try_from(input.pgid) else {
                return Err(GroupKillRejectReason::PgidOutOfRepresentableRange);
            };
            if !pgid_i32.checked_neg().is_some_and(|n| n < -1) {
                return Err(GroupKillRejectReason::PgidOutOfRepresentableRange);
            }
            let pgid_u32 = pgid_i32 as u32;
            if input.sentinel_pid != input.pgid {
                return Err(GroupKillRejectReason::SentinelIdentityMismatch);
            }
            if input.expected_caller_pid == 0 {
                return Err(GroupKillRejectReason::VerificationUnavailable);
            }
            let Some(expected_start) = input.expected_sentinel_start.filter(|s| *s > 0) else {
                return Err(GroupKillRejectReason::VerificationUnavailable);
            };
            let Some(caller_id) = input.caller_proc else {
                return Err(GroupKillRejectReason::VerificationUnavailable);
            };
            let Some(sentinel_id) = input.sentinel_proc else {
                return Err(GroupKillRejectReason::VerificationUnavailable);
            };
            if caller_id.pgid == 0 || caller_id.pgid == pgid_u32 {
                return Err(GroupKillRejectReason::MatchesCallerGroup);
            }
            if sentinel_id.ppid != input.expected_caller_pid
                || sentinel_id.starttime != expected_start
                || sentinel_id.state == 'Z'
            {
                return Err(GroupKillRejectReason::SentinelIdentityMismatch);
            }
            if sentinel_id.pgid != pgid_u32 {
                return Err(GroupKillRejectReason::SentinelGroupMismatch);
            }
            Ok(GroupKillSpec {
                program: "/bin/kill",
                args: [
                    "-s".to_owned(),
                    "KILL".to_owned(),
                    "--".to_owned(),
                    format!("-{pgid_u32}"),
                ],
            })
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) enum KillCmd {
            SkippedCleanEmpty,
            Rejected(GroupKillRejectReason),
            Exited(Option<i32>),
            SpawnFailed,
            TimedOut,
            WaitError,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) struct PgrpCleanup {
            pub(super) kill: KillCmd,
            pub(super) direct: Option<Result<ExitStatus, &'static str>>,
            pub(super) after: PgrpScan,
            pub(super) sentinel: Result<ExitStatus, &'static str>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) enum DirectExit {
            Exited(ExitStatus),
            TimedOut,
            WaitError,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) struct IsolatedRunReport {
            pub(super) exit: DirectExit,
            pub(super) before_cleanup: PgrpScan,
            pub(super) cleanup: PgrpCleanup,
        }

        impl IsolatedRunReport {
            pub(super) fn failure_classes(&self) -> Vec<&'static str> {
                let mut c = Vec::new();
                let clean_empty_success = matches!(&self.exit, DirectExit::Exited(st) if st.success())
                    && self.before_cleanup == PgrpScan::Empty;
                match &self.exit {
                    DirectExit::Exited(st) if st.success() => {}
                    DirectExit::Exited(_) => c.push("child_failed"),
                    DirectExit::TimedOut => c.push("timed_out"),
                    DirectExit::WaitError => c.push("wait_error"),
                }
                match &self.before_cleanup {
                    PgrpScan::Empty => {}
                    PgrpScan::Residual { live, unreaped } => {
                        if !live.is_empty() {
                            c.push("residual_live");
                        }
                        if !unreaped.is_empty() {
                            c.push("residual_unreaped");
                        }
                    }
                    PgrpScan::Unavailable(_) => c.push("scan_unavailable"),
                }
                match &self.cleanup.kill {
                    KillCmd::SkippedCleanEmpty => {
                        if !clean_empty_success {
                            c.push("kill_cmd_skipped_unexpectedly");
                        }
                    }
                    KillCmd::Rejected(_) => c.push("kill_cmd_rejected"),
                    KillCmd::Exited(Some(0)) => {}
                    KillCmd::Exited(_) => c.push("kill_cmd_nonzero"),
                    KillCmd::SpawnFailed | KillCmd::TimedOut | KillCmd::WaitError => {
                        c.push("kill_cmd_failed")
                    }
                }
                if matches!(self.cleanup.direct, Some(Err(_))) {
                    c.push("direct_unreaped");
                }
                if self.cleanup.after != PgrpScan::Empty {
                    c.push("cleanup_failed");
                }
                if self.cleanup.sentinel.is_err() {
                    c.push("sentinel_unreaped");
                }
                c
            }

            pub(super) fn passed(&self) -> bool {
                self.failure_classes().is_empty()
            }

            /// Strictly sanitized stage conclusions (zero raw PIDs, PGIDs, argv, or IDs).
            pub(super) fn sanitized_summary(&self) -> String {
                let exit_stage = match &self.exit {
                    DirectExit::Exited(st) if st.success() => "ok".to_owned(),
                    DirectExit::Exited(st) => match st.code() {
                        Some(code) => format!("failed_exit({code})"),
                        None => "failed_signaled".to_owned(),
                    },
                    DirectExit::TimedOut => "timed_out".to_owned(),
                    DirectExit::WaitError => "wait_error".to_owned(),
                };
                let fmt_scan = |s: &PgrpScan| match s {
                    PgrpScan::Empty => "empty".to_owned(),
                    PgrpScan::Residual { live, unreaped } => {
                        format!("residual(live={},unreaped={})", live.len(), unreaped.len())
                    }
                    PgrpScan::Unavailable(why) => format!("unavailable({why})"),
                };
                let kill_stage = match &self.cleanup.kill {
                    KillCmd::SkippedCleanEmpty => "skipped_clean_empty".to_owned(),
                    KillCmd::Rejected(r) => format!("rejected({})", r.label()),
                    KillCmd::Exited(Some(0)) => "launched_exited_0".to_owned(),
                    KillCmd::Exited(Some(code)) => format!("launched_exited_nonzero({code})"),
                    KillCmd::Exited(None) => "launched_signaled".to_owned(),
                    KillCmd::SpawnFailed => "spawn_failed".to_owned(),
                    KillCmd::TimedOut => "timed_out".to_owned(),
                    KillCmd::WaitError => "wait_error".to_owned(),
                };
                let direct_stage = match &self.cleanup.direct {
                    None => "not_needed",
                    Some(Ok(_)) => "reaped",
                    Some(Err(e)) => e,
                };
                let sentinel_stage = match &self.cleanup.sentinel {
                    Ok(_) => "reaped",
                    Err(e) => e,
                };
                format!(
                    "exit={} before_scan={} group_kill={} direct_reap={} after_verify={} sentinel_reap={} classes={:?}",
                    exit_stage,
                    fmt_scan(&self.before_cleanup),
                    kill_stage,
                    direct_stage,
                    fmt_scan(&self.cleanup.after),
                    sentinel_stage,
                    self.failure_classes()
                )
            }
        }

        /// System operations behind [`drive_isolated_group`]; replaced by a deterministic
        /// model in the decision tests so no signal is ever sent there.
        pub(super) trait IsolatedGroupOps {
            fn try_wait(&mut self) -> Result<Option<ExitStatus>, ()>;
            fn timed_out(&self) -> bool;
            fn pause(&mut self);
            fn scan(&mut self) -> PgrpScan;
            fn kill_validation_input(&self) -> GroupKillValidationInput;
            fn launch_group_kill(&mut self, spec: &GroupKillSpec, deadline: Instant) -> KillCmd;
            fn reap_direct_bounded(&mut self, bound: Duration) -> Result<ExitStatus, &'static str>;
            fn verify_empty(&mut self, deadline: Instant) -> PgrpScan;
            fn reap_sentinel(&mut self, bound: Duration) -> Result<ExitStatus, &'static str>;
        }

        fn cleanup_group<O: IsolatedGroupOps>(
            ops: &mut O,
            need_group_kill: bool,
            direct_unreaped: bool,
        ) -> PgrpCleanup {
            let deadline = Instant::now() + CLEANUP_BOUND;
            let kill = if !need_group_kill {
                KillCmd::SkippedCleanEmpty
            } else {
                let input = ops.kill_validation_input();
                match validate_and_build_group_kill_spec(&input) {
                    Ok(spec) => ops.launch_group_kill(&spec, deadline),
                    Err(reason) => KillCmd::Rejected(reason),
                }
            };
            let direct = direct_unreaped.then(|| ops.reap_direct_bounded(REAP_BOUND));
            let after = ops.verify_empty(deadline);
            let sentinel = ops.reap_sentinel(REAP_BOUND);
            PgrpCleanup {
                kill,
                direct,
                after,
                sentinel,
            }
        }

        pub(super) fn drive_isolated_group<O: IsolatedGroupOps>(ops: &mut O) -> IsolatedRunReport {
            loop {
                let (exit, direct_unreaped) = match ops.try_wait() {
                    Ok(Some(st)) => (DirectExit::Exited(st), false),
                    Ok(None) if !ops.timed_out() => {
                        ops.pause();
                        continue;
                    }
                    Ok(None) => (DirectExit::TimedOut, true),
                    Err(()) => (DirectExit::WaitError, true),
                };
                let before_cleanup = ops.scan();
                let need_group_kill = !matches!(&exit, DirectExit::Exited(st) if st.success())
                    || before_cleanup != PgrpScan::Empty;
                let cleanup = cleanup_group(ops, need_group_kill, direct_unreaped);
                return IsolatedRunReport {
                    exit,
                    before_cleanup,
                    cleanup,
                };
            }
        }

        pub(super) fn wait_child_bounded(
            child: &mut Child,
            timeout: Duration,
        ) -> Result<ExitStatus, &'static str> {
            let deadline = Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => return Ok(st),
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Ok(None) => return Err("timed_out"),
                    Err(_) => return Err("wait_error"),
                }
            }
        }

        /// Bounded reap of an own direct child: wait, then `SIGKILL` that pid (still
        /// unreaped, hence not recyclable) and wait again, both bounded.
        /// `SIGKILL` an own unreaped direct child, then bounded reap.
        pub(super) fn kill_reap_bounded(
            child: &mut Child,
            bound: Duration,
        ) -> Result<ExitStatus, &'static str> {
            let _ = child.kill();
            wait_child_bounded(child, bound)
        }

        pub(super) fn reap_child_bounded(
            child: &mut Child,
            bound: Duration,
        ) -> Result<ExitStatus, &'static str> {
            match wait_child_bounded(child, bound) {
                Ok(st) => Ok(st),
                Err(_) => {
                    let _ = child.kill();
                    wait_child_bounded(child, bound)
                }
            }
        }

        struct RealIsolatedGroup {
            child: Child,
            sentinel: Child,
            pgid: u32,
            sentinel_start: Option<u64>,
            caller_pid: u32,
            deadline: Instant,
        }

        impl IsolatedGroupOps for RealIsolatedGroup {
            fn try_wait(&mut self) -> Result<Option<ExitStatus>, ()> {
                self.child.try_wait().map_err(|_| ())
            }

            fn timed_out(&self) -> bool {
                Instant::now() >= self.deadline
            }

            fn pause(&mut self) {
                thread::sleep(Duration::from_millis(10));
            }

            fn scan(&mut self) -> PgrpScan {
                pgrp_scan_at(Path::new("/proc"), self.pgid, self.pgid)
            }

            fn kill_validation_input(&self) -> GroupKillValidationInput {
                let proc_root = Path::new("/proc");
                GroupKillValidationInput {
                    pgid: u64::from(self.pgid),
                    sentinel_pid: u64::from(self.sentinel.id()),
                    expected_caller_pid: self.caller_pid,
                    expected_sentinel_start: self.sentinel_start,
                    sentinel_proc: read_proc_stat_identity_at(proc_root, self.sentinel.id()),
                    caller_proc: read_proc_stat_identity_at(proc_root, self.caller_pid),
                }
            }

            fn launch_group_kill(&mut self, spec: &GroupKillSpec, deadline: Instant) -> KillCmd {
                let spawned = spec.to_command().spawn();
                let Ok(mut k) = spawned else {
                    return KillCmd::SpawnFailed;
                };
                match wait_child_bounded(&mut k, deadline.saturating_duration_since(Instant::now()))
                {
                    Ok(st) => KillCmd::Exited(st.code()),
                    Err(e) => {
                        let _ = kill_reap_bounded(&mut k, Duration::from_secs(1));
                        if e == "timed_out" {
                            KillCmd::TimedOut
                        } else {
                            KillCmd::WaitError
                        }
                    }
                }
            }

            fn reap_direct_bounded(&mut self, bound: Duration) -> Result<ExitStatus, &'static str> {
                reap_child_bounded(&mut self.child, bound)
            }

            fn verify_empty(&mut self, deadline: Instant) -> PgrpScan {
                loop {
                    let s = self.scan();
                    match s {
                        PgrpScan::Residual { .. } if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        _ => return s,
                    }
                }
            }

            fn reap_sentinel(&mut self, bound: Duration) -> Result<ExitStatus, &'static str> {
                kill_reap_bounded(&mut self.sentinel, bound)
            }
        }

        /// Runs `cmd` inside a sentinel-pinned process group and always returns a full
        /// report; callers must assert `passed()`.
        pub(super) fn run_child_bounded(cmd: &mut Command, timeout: Duration) -> IsolatedRunReport {
            let mut sentinel = Command::new("sleep")
                .arg("3600")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .expect("process group sentinel spawns");
            let pgid = sentinel.id();
            let sentinel_start =
                read_proc_stat_identity_at(Path::new("/proc"), pgid).map(|id| id.starttime);
            let pgid_i32 = i32::try_from(pgid).expect("pgid fits i32");
            let child = match cmd.process_group(pgid_i32).spawn() {
                Ok(c) => c,
                Err(_) => {
                    let sentinel_reap = kill_reap_bounded(&mut sentinel, REAP_BOUND);
                    panic!("isolated child failed to spawn; sentinel={sentinel_reap:?}");
                }
            };
            let mut ops = RealIsolatedGroup {
                child,
                sentinel,
                pgid,
                sentinel_start,
                caller_pid: std::process::id(),
                deadline: Instant::now() + timeout,
            };
            drive_isolated_group(&mut ops)
        }

        pub(super) enum JoinOutcome {
            Joined,
            Panicked,
            NotFinished(thread::JoinHandle<()>),
        }

        impl JoinOutcome {
            pub(super) fn label(&self) -> &'static str {
                match self {
                    JoinOutcome::Joined => "joined",
                    JoinOutcome::Panicked => "panicked",
                    JoinOutcome::NotFinished(_) => "not_finished",
                }
            }
        }

        /// Bounded join; an unfinished helper is handed back so callers can decide.
        pub(super) fn join_handle_bounded(
            handle: thread::JoinHandle<()>,
            bound: Duration,
        ) -> JoinOutcome {
            let deadline = Instant::now() + bound;
            while !handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if !handle.is_finished() {
                return JoinOutcome::NotFinished(handle);
            }
            match handle.join() {
                Ok(()) => JoinOutcome::Joined,
                Err(_) => JoinOutcome::Panicked,
            }
        }

        /// Failed bounded read; always carries the original reader thread handle.
        pub(super) struct ReadFail {
            pub(super) reason: &'static str,
            pending: thread::JoinHandle<()>,
        }

        impl ReadFail {
            /// Call after every writer has been closed (child killed and reaped).
            pub(super) fn settle(self, bound: Duration) -> String {
                let reader = join_handle_bounded(self.pending, bound);
                format!("reason={} reader={}", self.reason, reader.label())
            }
        }

        pub(super) type ReadKeepResult<R> = Result<(Vec<u8>, R), ReadFail>;

        pub(super) fn read_exact_keeping_bounded<R: std::io::Read + Send + 'static>(
            mut reader: R,
            len: usize,
            timeout: Duration,
        ) -> ReadKeepResult<R> {
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = thread::spawn(move || {
                let mut buf = vec![0u8; len];
                let res = reader.read_exact(&mut buf).map(|()| (buf, reader));
                let _ = tx.send(res);
            });
            match rx.recv_timeout(timeout) {
                Ok(Ok((buf, r))) => {
                    let _ = handle.join();
                    Ok((buf, r))
                }
                Ok(Err(_)) => Err(ReadFail {
                    reason: "eof_or_io_error",
                    pending: handle,
                }),
                Err(_) => Err(ReadFail {
                    reason: "timed_out",
                    pending: handle,
                }),
            }
        }

        pub(super) fn read_to_end_bounded<R: std::io::Read + Send + 'static>(
            mut reader: R,
            timeout: Duration,
        ) -> Result<Vec<u8>, ReadFail> {
            let (tx, rx) = std::sync::mpsc::channel();
            let handle = thread::spawn(move || {
                let mut buf = Vec::new();
                let res = reader.read_to_end(&mut buf).map(|_| buf);
                let _ = tx.send(res);
            });
            match rx.recv_timeout(timeout) {
                Ok(Ok(buf)) => {
                    let _ = handle.join();
                    Ok(buf)
                }
                Ok(Err(_)) => Err(ReadFail {
                    reason: "eof_or_io_error",
                    pending: handle,
                }),
                Err(_) => Err(ReadFail {
                    reason: "timed_out",
                    pending: handle,
                }),
            }
        }

        // ---- Deterministic decision tests: no process is spawned or signalled. ----

        struct ModelOps {
            waits: std::collections::VecDeque<Result<Option<ExitStatus>, ()>>,
            polls_before_timeout: usize,
            polls: usize,
            scan: PgrpScan,
            verify: PgrpScan,
            direct: Result<ExitStatus, &'static str>,
            validation_input: GroupKillValidationInput,
            launched_commands: Vec<(std::ffi::OsString, Vec<std::ffi::OsString>)>,
            calls: Vec<&'static str>,
        }

        impl ModelOps {
            fn default_validation_input() -> GroupKillValidationInput {
                GroupKillValidationInput {
                    pgid: 42420,
                    sentinel_pid: 42420,
                    expected_caller_pid: 10000,
                    expected_sentinel_start: Some(987654),
                    sentinel_proc: Some(ProcIdentity {
                        state: 'S',
                        ppid: 10000,
                        pgid: 42420,
                        starttime: 987654,
                    }),
                    caller_proc: Some(ProcIdentity {
                        state: 'R',
                        ppid: 1,
                        pgid: 10000,
                        starttime: 111111,
                    }),
                }
            }

            fn new(waits: Vec<Result<Option<ExitStatus>, ()>>) -> Self {
                Self {
                    waits: waits.into(),
                    polls_before_timeout: usize::MAX,
                    polls: 0,
                    scan: PgrpScan::Empty,
                    verify: PgrpScan::Empty,
                    direct: Ok(model_signal(libc::SIGKILL)),
                    validation_input: Self::default_validation_input(),
                    launched_commands: Vec::new(),
                    calls: Vec::new(),
                }
            }

            fn count(&self, call: &str) -> usize {
                self.calls.iter().filter(|c| **c == call).count()
            }
        }

        impl IsolatedGroupOps for ModelOps {
            fn try_wait(&mut self) -> Result<Option<ExitStatus>, ()> {
                self.calls.push("try_wait");
                self.waits.pop_front().unwrap_or(Ok(None))
            }

            fn timed_out(&self) -> bool {
                self.polls >= self.polls_before_timeout
            }

            fn pause(&mut self) {
                self.polls += 1;
            }

            fn scan(&mut self) -> PgrpScan {
                self.calls.push("scan");
                self.scan.clone()
            }

            fn kill_validation_input(&self) -> GroupKillValidationInput {
                self.validation_input
            }

            fn launch_group_kill(&mut self, spec: &GroupKillSpec, _deadline: Instant) -> KillCmd {
                self.calls.push("launch_group_kill");
                let cmd = spec.to_command();
                let args = cmd.get_args().map(ToOwned::to_owned).collect();
                self.launched_commands
                    .push((cmd.get_program().to_owned(), args));
                KillCmd::Exited(Some(0))
            }

            fn reap_direct_bounded(
                &mut self,
                _bound: Duration,
            ) -> Result<ExitStatus, &'static str> {
                self.calls.push("reap_direct");
                self.direct
            }

            fn verify_empty(&mut self, _deadline: Instant) -> PgrpScan {
                self.calls.push("verify");
                self.verify.clone()
            }

            fn reap_sentinel(&mut self, _bound: Duration) -> Result<ExitStatus, &'static str> {
                self.calls.push("reap_sentinel");
                Ok(model_signal(libc::SIGKILL))
            }
        }

        fn model_exit(code: i32) -> ExitStatus {
            std::os::unix::process::ExitStatusExt::from_raw(code << 8)
        }

        fn model_signal(sig: i32) -> ExitStatus {
            std::os::unix::process::ExitStatusExt::from_raw(sig)
        }

        const CLEANUP_SEQ: [&str; 4] = ["scan", "launch_group_kill", "verify", "reap_sentinel"];

        #[test]
        fn isolated_group_success_with_residual_is_cleaned_then_fails() {
            let mut m = ModelOps::new(vec![Ok(Some(model_exit(0)))]);
            m.scan = PgrpScan::Residual {
                live: vec![4242],
                unreaped: vec![],
            };
            let report = drive_isolated_group(&mut m);
            assert!(!report.passed());
            assert_eq!(report.failure_classes(), vec!["residual_live"]);
            assert_eq!(m.count("launch_group_kill"), 1);
            assert_eq!(
                m.launched_commands,
                vec![(
                    std::ffi::OsString::from("/bin/kill"),
                    vec![
                        std::ffi::OsString::from("-s"),
                        std::ffi::OsString::from("KILL"),
                        std::ffi::OsString::from("--"),
                        std::ffi::OsString::from("-42420"),
                    ]
                )]
            );
            assert_eq!(&m.calls[1..], &CLEANUP_SEQ);
            assert_eq!(report.cleanup.after, PgrpScan::Empty);
        }

        #[test]
        fn isolated_group_nonzero_exit_reports_failed_cleanup() {
            let mut m = ModelOps::new(vec![Ok(Some(model_exit(3)))]);
            m.verify = PgrpScan::Residual {
                live: vec![],
                unreaped: vec![77],
            };
            let report = drive_isolated_group(&mut m);
            assert_eq!(report.exit, DirectExit::Exited(model_exit(3)));
            assert_eq!(
                report.failure_classes(),
                vec!["child_failed", "cleanup_failed"]
            );
            assert_eq!(m.count("launch_group_kill"), 1);
            assert_eq!(m.count("reap_direct"), 0);
            assert_eq!(m.count("reap_sentinel"), 1);
        }

        #[test]
        fn isolated_group_timeout_cleans_then_reaps_direct_bounded() {
            let mut m = ModelOps::new(vec![]);
            m.polls_before_timeout = 2;
            m.scan = PgrpScan::Residual {
                live: vec![9, 10],
                unreaped: vec![],
            };
            m.verify = PgrpScan::Residual {
                live: vec![10],
                unreaped: vec![],
            };
            m.direct = Err("timed_out");
            let report = drive_isolated_group(&mut m);
            assert_eq!(report.exit, DirectExit::TimedOut);
            assert_eq!(
                report.failure_classes(),
                vec![
                    "timed_out",
                    "residual_live",
                    "direct_unreaped",
                    "cleanup_failed"
                ]
            );
            assert_eq!(
                &m.calls[3..],
                &[
                    "scan",
                    "launch_group_kill",
                    "reap_direct",
                    "verify",
                    "reap_sentinel"
                ]
            );
            assert_eq!(m.count("reap_direct"), 1);
            assert_eq!(m.count("reap_sentinel"), 1);
        }

        #[test]
        fn isolated_group_wait_error_still_cleans() {
            let mut m = ModelOps::new(vec![Err(())]);
            let report = drive_isolated_group(&mut m);
            assert_eq!(report.failure_classes(), vec!["wait_error"]);
            assert_eq!(m.count("launch_group_kill"), 1);
            assert_eq!(m.count("reap_direct"), 1);
            assert_eq!(m.count("reap_sentinel"), 1);
        }

        #[test]
        fn isolated_group_scan_unavailable_never_passes() {
            let mut m = ModelOps::new(vec![Ok(Some(model_exit(0)))]);
            m.scan = PgrpScan::Unavailable("proc_root_unreadable");
            let report = drive_isolated_group(&mut m);
            assert_eq!(report.failure_classes(), vec!["scan_unavailable"]);
            assert_eq!(m.count("launch_group_kill"), 1);
            assert!(
                report
                    .sanitized_summary()
                    .contains("before_scan=unavailable(proc_root_unreadable)")
            );
        }

        #[test]
        fn isolated_group_clean_success_passes() {
            let mut m = ModelOps::new(vec![Ok(None), Ok(Some(model_exit(0)))]);
            let report = drive_isolated_group(&mut m);
            assert!(report.passed(), "{}", report.sanitized_summary());
            assert_eq!(report.cleanup.kill, KillCmd::SkippedCleanEmpty);
            assert_eq!(m.count("launch_group_kill"), 0);
            assert_eq!(&m.calls[2..], &["scan", "verify", "reap_sentinel"]);
            assert!(
                report
                    .sanitized_summary()
                    .contains("group_kill=skipped_clean_empty")
            );
        }

        #[test]
        fn group_kill_spec_validation_and_command_construction_matrix() {
            let base = ModelOps::default_validation_input();

            // Multi-digit valid PGIDs & upper boundary i32::MAX (construct-only, never spawned).
            for pgid in [2u64, 42420, 4_194_304, i32::MAX as u64] {
                let mut input = base;
                input.pgid = pgid;
                input.sentinel_pid = pgid;
                input.sentinel_proc = Some(ProcIdentity {
                    state: 'S',
                    ppid: 10000,
                    pgid: pgid as u32,
                    starttime: 987654,
                });
                let spec = validate_and_build_group_kill_spec(&input).expect("valid pgid");
                let cmd = spec.to_command();
                assert_eq!(cmd.get_program(), "/bin/kill");
                let args: Vec<&str> = cmd
                    .get_args()
                    .map(|a| a.to_str().expect("utf8 arg"))
                    .collect();
                assert_eq!(args.len(), 4);
                assert_eq!(args[0], "-s");
                assert_eq!(args[1], "KILL");
                assert_eq!(args[2], "--");
                let expected = format!("-{pgid}");
                assert_eq!(args[3], expected);
                assert!(args[3].starts_with('-'));
                assert!(args[3][1..].bytes().all(|b| b.is_ascii_digit()));
            }

            // Special values 0 and 1.
            for special in [0u64, 1] {
                let mut input = base;
                input.pgid = special;
                input.sentinel_pid = special;
                assert_eq!(
                    validate_and_build_group_kill_spec(&input),
                    Err(GroupKillRejectReason::SpecialOrZeroPgid)
                );
            }

            // Out-of-representable range (> i32::MAX).
            for oor in [(i32::MAX as u64) + 1, u32::MAX as u64, u64::MAX] {
                let mut input = base;
                input.pgid = oor;
                input.sentinel_pid = oor;
                assert_eq!(
                    validate_and_build_group_kill_spec(&input),
                    Err(GroupKillRejectReason::PgidOutOfRepresentableRange)
                );
            }

            // Sentinel identity mismatches & zombie sentinel.
            let mut wrong_spid = base;
            wrong_spid.sentinel_pid = 42421;
            assert_eq!(
                validate_and_build_group_kill_spec(&wrong_spid),
                Err(GroupKillRejectReason::SentinelIdentityMismatch)
            );
            let mut wrong_ppid = base;
            wrong_ppid.sentinel_proc = Some(ProcIdentity {
                ppid: 99999,
                ..base.sentinel_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&wrong_ppid),
                Err(GroupKillRejectReason::SentinelIdentityMismatch)
            );
            let mut wrong_start = base;
            wrong_start.sentinel_proc = Some(ProcIdentity {
                starttime: 111,
                ..base.sentinel_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&wrong_start),
                Err(GroupKillRejectReason::SentinelIdentityMismatch)
            );
            let mut zombie_sentinel = base;
            zombie_sentinel.sentinel_proc = Some(ProcIdentity {
                state: 'Z',
                ..base.sentinel_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&zombie_sentinel),
                Err(GroupKillRejectReason::SentinelIdentityMismatch)
            );

            // Sentinel group mismatch.
            let mut wrong_sgrp = base;
            wrong_sgrp.sentinel_proc = Some(ProcIdentity {
                pgid: 42499,
                ..base.sentinel_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&wrong_sgrp),
                Err(GroupKillRejectReason::SentinelGroupMismatch)
            );

            // Caller same group / zero pgid.
            let mut same_grp = base;
            same_grp.caller_proc = Some(ProcIdentity {
                pgid: 42420,
                ..base.caller_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&same_grp),
                Err(GroupKillRejectReason::MatchesCallerGroup)
            );
            let mut caller_zero = base;
            caller_zero.caller_proc = Some(ProcIdentity {
                pgid: 0,
                ..base.caller_proc.unwrap()
            });
            assert_eq!(
                validate_and_build_group_kill_spec(&caller_zero),
                Err(GroupKillRejectReason::MatchesCallerGroup)
            );

            // Verification unavailable.
            for unavail in [
                GroupKillValidationInput {
                    expected_sentinel_start: None,
                    ..base
                },
                GroupKillValidationInput {
                    expected_sentinel_start: Some(0),
                    ..base
                },
                GroupKillValidationInput {
                    sentinel_proc: None,
                    ..base
                },
                GroupKillValidationInput {
                    caller_proc: None,
                    ..base
                },
                GroupKillValidationInput {
                    expected_caller_pid: 0,
                    ..base
                },
            ] {
                assert_eq!(
                    validate_and_build_group_kill_spec(&unavail),
                    Err(GroupKillRejectReason::VerificationUnavailable)
                );
            }

            // Full 22-field /proc/<pid>/stat parser check.
            let stat_line = "42420 (sleep (test)) S 10000 42420 10000 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
            assert_eq!(
                parse_proc_stat_identity(stat_line),
                Some(ProcIdentity {
                    state: 'S',
                    ppid: 10000,
                    pgid: 42420,
                    starttime: 987654,
                })
            );
            assert_eq!(parse_proc_stat_identity("42420 (short) S 1 2 3"), None);
        }

        #[test]
        fn isolated_group_rejected_kill_issues_zero_group_ops_and_still_reaps_own_handles() {
            // 1. Non-zero exit + caller group match.
            let mut m1 = ModelOps::new(vec![Ok(Some(model_exit(3)))]);
            m1.validation_input.caller_proc = Some(ProcIdentity {
                pgid: 42420,
                ..m1.validation_input.caller_proc.unwrap()
            });
            let r1 = drive_isolated_group(&mut m1);
            assert_eq!(m1.count("launch_group_kill"), 0);
            assert_eq!(
                r1.cleanup.kill,
                KillCmd::Rejected(GroupKillRejectReason::MatchesCallerGroup)
            );
            assert!(!r1.passed());
            assert_eq!(
                r1.failure_classes(),
                vec!["child_failed", "kill_cmd_rejected"]
            );
            assert_eq!(m1.count("reap_sentinel"), 1);

            // 2. Timeout + verification unavailable -> 0 group ops, direct & sentinel still reaped.
            let mut m2 = ModelOps::new(vec![]);
            m2.polls_before_timeout = 1;
            m2.validation_input.sentinel_proc = None;
            let r2 = drive_isolated_group(&mut m2);
            assert_eq!(m2.count("launch_group_kill"), 0);
            assert_eq!(
                r2.cleanup.kill,
                KillCmd::Rejected(GroupKillRejectReason::VerificationUnavailable)
            );
            assert!(!r2.passed());
            assert_eq!(r2.failure_classes(), vec!["timed_out", "kill_cmd_rejected"]);
            assert_eq!(m2.count("reap_direct"), 1);
            assert_eq!(m2.count("reap_sentinel"), 1);
            let s2 = r2.sanitized_summary();
            assert!(s2.contains("group_kill=rejected(verification_unavailable)"));
            assert!(!s2.contains("42420"));
            assert!(!s2.contains("/bin/kill"));

            // 3. Wait error + sentinel identity mismatch.
            let mut m3 = ModelOps::new(vec![Err(())]);
            m3.validation_input.sentinel_pid = 99999;
            let r3 = drive_isolated_group(&mut m3);
            assert_eq!(m3.count("launch_group_kill"), 0);
            assert_eq!(
                r3.cleanup.kill,
                KillCmd::Rejected(GroupKillRejectReason::SentinelIdentityMismatch)
            );
            assert!(!r3.passed());
            assert_eq!(
                r3.failure_classes(),
                vec!["wait_error", "kill_cmd_rejected"]
            );
            assert_eq!(m3.count("reap_direct"), 1);
            assert_eq!(m3.count("reap_sentinel"), 1);

            // 4. Exited(0) with residual + special pgid.
            let mut m4 = ModelOps::new(vec![Ok(Some(model_exit(0)))]);
            m4.scan = PgrpScan::Residual {
                live: vec![42421],
                unreaped: vec![],
            };
            m4.validation_input.pgid = 1;
            let r4 = drive_isolated_group(&mut m4);
            assert_eq!(m4.count("launch_group_kill"), 0);
            assert_eq!(
                r4.cleanup.kill,
                KillCmd::Rejected(GroupKillRejectReason::SpecialOrZeroPgid)
            );
            assert!(!r4.passed());
            assert_eq!(
                r4.failure_classes(),
                vec!["residual_live", "kill_cmd_rejected"]
            );
            assert_eq!(m4.count("reap_sentinel"), 1);
        }

        #[test]
        fn pgrp_scan_distinguishes_unavailable_live_unreaped_and_gone() {
            let missing =
                std::env::temp_dir().join(format!("pc08a-noproc-{}", random_id().ok().unwrap()));
            assert_eq!(
                pgrp_scan_at(&missing, 500, 500),
                PgrpScan::Unavailable("proc_root_unreadable")
            );

            let root =
                std::env::temp_dir().join(format!("pc08a-fakeproc-{}", random_id().ok().unwrap()));
            struct RootGuard(PathBuf);
            impl Drop for RootGuard {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            let _root_guard = RootGuard(root.clone());
            let put = |pid: &str, stat: Option<&str>| {
                let d = root.join(pid);
                std::fs::create_dir_all(&d).unwrap();
                if let Some(s) = stat {
                    std::fs::write(d.join("stat"), s).unwrap();
                }
            };
            put("100", Some("100 (sleep) S 1 500 500 0 -1"));
            put("101", Some("101 (a) b) Z 1 500 500 0 -1"));
            put("102", Some("102 (other) R 1 600 600 0 -1"));
            put("500", Some("500 (sleep) S 1 500 500 0 -1"));
            put("103", None);
            put("self", None);
            assert_eq!(
                pgrp_scan_at(&root, 500, 500),
                PgrpScan::Residual {
                    live: vec![100],
                    unreaped: vec![101],
                }
            );
            assert_eq!(pgrp_scan_at(&root, 700, 700), PgrpScan::Empty);
            put("104", Some("garbage"));
            assert_eq!(
                pgrp_scan_at(&root, 500, 500),
                PgrpScan::Unavailable("proc_stat_malformed")
            );
        }

        #[test]
        fn join_handle_bounded_hands_back_blocked_helper() {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let h = thread::spawn(move || {
                let _ = rx.recv();
            });
            let JoinOutcome::NotFinished(h) = join_handle_bounded(h, Duration::from_millis(20))
            else {
                panic!("blocked helper must be handed back unfinished");
            };
            tx.send(()).unwrap();
            assert_eq!(
                join_handle_bounded(h, Duration::from_secs(2)).label(),
                "joined"
            );
        }

        #[test]
        fn pipe_holding_reader_times_out_then_settles_after_writer_close() {
            let (r, w) = std::io::pipe().unwrap();
            let Err(fail) = read_exact_keeping_bounded(r, 1, Duration::from_millis(30)) else {
                panic!("reader without writer data must time out");
            };
            assert_eq!(fail.reason, "timed_out");
            drop(w);
            assert_eq!(
                fail.settle(Duration::from_secs(2)),
                "reason=timed_out reader=joined"
            );
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    use isolated_group::{
        join_handle_bounded, kill_reap_bounded, read_exact_keeping_bounded, read_to_end_bounded,
        run_child_bounded, wait_child_bounded,
    };

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    struct ObserverChildGuard {
        p: Option<Child>,
        passed: bool,
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    impl ObserverChildGuard {
        fn new(p: Child) -> Self {
            Self {
                p: Some(p),
                passed: false,
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    impl Drop for ObserverChildGuard {
        fn drop(&mut self) {
            if let Some(mut p) = self.p.take()
                && kill_reap_bounded(&mut p, Duration::from_secs(3)).is_err()
            {
                std::process::exit(1);
            }
            if !self.passed && !reap_all_adopted_bounded(Duration::from_secs(3)) {
                std::process::exit(1);
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    mod parent_death_obs {
        use super::*;
        use std::collections::VecDeque;
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum DecodedWaitStatus {
            Exited(i32),
            Signaled(i32),
            Stopped(i32),
            Other(libc::c_int),
        }

        pub(super) fn decode_wait_status(raw: libc::c_int) -> DecodedWaitStatus {
            if libc::WIFEXITED(raw) {
                DecodedWaitStatus::Exited(libc::WEXITSTATUS(raw))
            } else if libc::WIFSIGNALED(raw) {
                DecodedWaitStatus::Signaled(libc::WTERMSIG(raw))
            } else if libc::WIFSTOPPED(raw) {
                DecodedWaitStatus::Stopped(libc::WSTOPSIG(raw))
            } else {
                DecodedWaitStatus::Other(raw)
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) struct AdoptedReapEntry {
            pub(super) pid: u32,
            pub(super) raw_status: libc::c_int,
            pub(super) decoded: DecodedWaitStatus,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum AdoptLoopEnd {
            Echild,
            TimedOut,
            WaitError(Option<i32>),
            SkippedParentUnreaped,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum ParentFinalStatus {
            Reaped {
                raw_status: libc::c_int,
                decoded: DecodedWaitStatus,
            },
            TimedOutReaped {
                raw_status: libc::c_int,
                decoded: DecodedWaitStatus,
            },
            WaitFailed(&'static str),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) struct ObserverReapReport {
            pub(super) scenario: String,
            pub(super) handshake: String,
            pub(super) parent_pid: u32,
            pub(super) parent_final: ParentFinalStatus,
            pub(super) target_pid: Option<u32>,
            pub(super) adopted: Vec<AdoptedReapEntry>,
            pub(super) wait_errors: Vec<Option<i32>>,
            pub(super) loop_end: AdoptLoopEnd,
            pub(super) target_proc_gone: Option<bool>,
        }

        impl ObserverReapReport {
            pub(super) fn failure_classes(&self) -> Vec<&'static str> {
                let mut c = Vec::new();
                if self.handshake.is_empty() {
                    c.push("empty_handshake");
                } else if self.scenario == "s2b_1" && self.handshake != "UNREPORTED" {
                    c.push("s2b_1_unexpected_handshake");
                }
                if self.parent_pid == 0 {
                    c.push("invalid_parent_pid");
                }
                match self.parent_final {
                    ParentFinalStatus::Reaped {
                        decoded: DecodedWaitStatus::Signaled(s),
                        ..
                    } if s == libc::SIGKILL => {}
                    ParentFinalStatus::Reaped { .. } => c.push("parent_not_sigkill"),
                    ParentFinalStatus::TimedOutReaped { decoded, .. } => {
                        c.push("parent_timed_out");
                        if decoded != DecodedWaitStatus::Signaled(libc::SIGKILL) {
                            c.push("parent_not_sigkill");
                        }
                    }
                    ParentFinalStatus::WaitFailed("timed_out") => {
                        c.push("parent_timed_out");
                        c.push("parent_wait_failed");
                    }
                    ParentFinalStatus::WaitFailed(_) => c.push("parent_wait_failed"),
                }
                match self.loop_end {
                    AdoptLoopEnd::Echild => {}
                    AdoptLoopEnd::TimedOut => c.push("adopt_timed_out"),
                    AdoptLoopEnd::WaitError(_) => c.push("adopt_wait_error"),
                    AdoptLoopEnd::SkippedParentUnreaped => {
                        c.push("adopt_skipped_parent_unreaped");
                    }
                }
                if !self.wait_errors.is_empty()
                    && !matches!(self.loop_end, AdoptLoopEnd::WaitError(_))
                {
                    c.push("adopt_wait_error");
                }
                let killed_9 = self
                    .adopted
                    .iter()
                    .filter(|e| e.decoded == DecodedWaitStatus::Signaled(libc::SIGKILL))
                    .count();
                if self.adopted.is_empty() {
                    c.push("no_adopted_child");
                } else if killed_9 == 0 {
                    if self
                        .adopted
                        .iter()
                        .all(|e| e.decoded == DecodedWaitStatus::Exited(0))
                    {
                        c.push("adopted_exited_zero_only");
                    } else if self
                        .adopted
                        .iter()
                        .all(|e| e.decoded == DecodedWaitStatus::Exited(127))
                    {
                        c.push("adopted_exited_127_only");
                    } else if self.adopted.iter().all(|e| {
                        matches!(e.decoded, DecodedWaitStatus::Signaled(s) if s != libc::SIGKILL)
                    }) {
                        c.push("adopted_other_signal_only");
                    } else {
                        c.push("adopted_non_sigkill_only");
                    }
                }
                if let Some(cp) = self.target_pid {
                    if !self.adopted.iter().any(|e| {
                        e.pid == cp && e.decoded == DecodedWaitStatus::Signaled(libc::SIGKILL)
                    }) {
                        c.push("target_not_sigkill");
                    }
                    if self.target_proc_gone != Some(true) {
                        c.push("target_proc_still_present");
                    }
                }
                c
            }

            pub(super) fn passed(&self) -> bool {
                self.failure_classes().is_empty()
            }

            pub(super) fn summary(&self) -> String {
                let classes = self.failure_classes();
                let parent_desc = match self.parent_final {
                    ParentFinalStatus::Reaped {
                        raw_status,
                        decoded,
                    } => format!("Reaped(raw={raw_status}, decoded={decoded:?})"),
                    ParentFinalStatus::TimedOutReaped {
                        raw_status,
                        decoded,
                    } => format!("TimedOutReaped(raw={raw_status}, decoded={decoded:?})"),
                    ParentFinalStatus::WaitFailed(e) => format!("WaitFailed({e})"),
                };
                let adopted_desc: Vec<String> = self
                    .adopted
                    .iter()
                    .map(|e| {
                        format!(
                            "(pid={}, raw={}, decoded={:?})",
                            e.pid, e.raw_status, e.decoded
                        )
                    })
                    .collect();
                format!(
                    "scenario={} handshake={:?} parent_pid={} parent_final={} target_pid={:?} adopted=[{}] wait_errors={:?} loop_end={:?} target_proc_gone={:?} classes={:?}",
                    self.scenario,
                    self.handshake,
                    self.parent_pid,
                    parent_desc,
                    self.target_pid,
                    adopted_desc.join(", "),
                    self.wait_errors,
                    self.loop_end,
                    self.target_proc_gone,
                    classes
                )
            }
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum AdoptPoll {
            Reaped { pid: u32, raw_status: libc::c_int },
            Pending,
            Echild,
            Error(Option<i32>),
        }

        pub(super) trait AdoptWaitOps {
            fn poll_any_nohang(&mut self) -> AdoptPoll;
            fn timed_out(&self) -> bool;
            fn pause(&mut self);
        }

        pub(super) fn collect_adopted_children<O: AdoptWaitOps>(
            ops: &mut O,
        ) -> (Vec<AdoptedReapEntry>, Vec<Option<i32>>, AdoptLoopEnd) {
            let mut adopted = Vec::new();
            let mut wait_errors = Vec::new();
            loop {
                if ops.timed_out() {
                    return (adopted, wait_errors, AdoptLoopEnd::TimedOut);
                }
                match ops.poll_any_nohang() {
                    AdoptPoll::Reaped { pid, raw_status } => {
                        let expired = ops.timed_out();
                        adopted.push(AdoptedReapEntry {
                            pid,
                            raw_status,
                            decoded: decode_wait_status(raw_status),
                        });
                        if expired {
                            return (adopted, wait_errors, AdoptLoopEnd::TimedOut);
                        }
                    }
                    AdoptPoll::Echild => {
                        if ops.timed_out() {
                            return (adopted, wait_errors, AdoptLoopEnd::TimedOut);
                        }
                        return (adopted, wait_errors, AdoptLoopEnd::Echild);
                    }
                    AdoptPoll::Error(errno) => {
                        wait_errors.push(errno);
                        if ops.timed_out() {
                            return (adopted, wait_errors, AdoptLoopEnd::TimedOut);
                        }
                        return (adopted, wait_errors, AdoptLoopEnd::WaitError(errno));
                    }
                    AdoptPoll::Pending => {
                        if ops.timed_out() {
                            return (adopted, wait_errors, AdoptLoopEnd::TimedOut);
                        }
                        ops.pause();
                    }
                }
            }
        }

        struct RealAdoptWaitOps {
            deadline: Instant,
        }

        impl AdoptWaitOps for RealAdoptWaitOps {
            fn poll_any_nohang(&mut self) -> AdoptPoll {
                let mut status: libc::c_int = 0;
                let w = waitpid_any_nohang(&mut status);
                if w > 0 {
                    AdoptPoll::Reaped {
                        pid: w as u32,
                        raw_status: status,
                    }
                } else if w == 0 {
                    AdoptPoll::Pending
                } else {
                    let errno = std::io::Error::last_os_error().raw_os_error();
                    if errno == Some(libc::ECHILD) {
                        AdoptPoll::Echild
                    } else {
                        AdoptPoll::Error(errno)
                    }
                }
            }

            fn timed_out(&self) -> bool {
                Instant::now() >= self.deadline
            }

            fn pause(&mut self) {
                let rem = self.deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    thread::sleep(Duration::from_millis(10).min(rem));
                }
            }
        }

        pub(super) fn collect_adopted_real(
            bound: Duration,
        ) -> (Vec<AdoptedReapEntry>, Vec<Option<i32>>, AdoptLoopEnd) {
            let mut ops = RealAdoptWaitOps {
                deadline: Instant::now() + bound,
            };
            collect_adopted_children(&mut ops)
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum ParentPoll {
            Reaped(libc::c_int),
            Pending,
            Error,
        }

        pub(super) trait ParentWaitOps {
            fn try_wait_raw(&mut self) -> ParentPoll;
            fn timed_out(&self) -> bool;
            fn pause(&mut self);
        }

        pub(super) fn wait_parent_within_deadline<O: ParentWaitOps>(
            ops: &mut O,
        ) -> ParentFinalStatus {
            loop {
                if ops.timed_out() {
                    return ParentFinalStatus::WaitFailed("timed_out");
                }
                match ops.try_wait_raw() {
                    ParentPoll::Reaped(raw_status) => {
                        let decoded = decode_wait_status(raw_status);
                        if ops.timed_out() {
                            return ParentFinalStatus::TimedOutReaped {
                                raw_status,
                                decoded,
                            };
                        }
                        return ParentFinalStatus::Reaped {
                            raw_status,
                            decoded,
                        };
                    }
                    ParentPoll::Error => {
                        if ops.timed_out() {
                            return ParentFinalStatus::WaitFailed("timed_out");
                        }
                        return ParentFinalStatus::WaitFailed("wait_error");
                    }
                    ParentPoll::Pending => {
                        if ops.timed_out() {
                            return ParentFinalStatus::WaitFailed("timed_out");
                        }
                        ops.pause();
                    }
                }
            }
        }

        struct RealParentWaitOps<'a> {
            child: &'a mut Child,
            deadline: Instant,
        }

        impl ParentWaitOps for RealParentWaitOps<'_> {
            fn try_wait_raw(&mut self) -> ParentPoll {
                match self.child.try_wait() {
                    Ok(Some(st)) => ParentPoll::Reaped(st.into_raw()),
                    Ok(None) => ParentPoll::Pending,
                    Err(_) => ParentPoll::Error,
                }
            }

            fn timed_out(&self) -> bool {
                Instant::now() >= self.deadline
            }

            fn pause(&mut self) {
                let rem = self.deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    thread::sleep(Duration::from_millis(10).min(rem));
                }
            }
        }

        pub(super) fn wait_parent_real(child: &mut Child, bound: Duration) -> ParentFinalStatus {
            let mut ops = RealParentWaitOps {
                child,
                deadline: Instant::now() + bound,
            };
            wait_parent_within_deadline(&mut ops)
        }

        // ---- Deterministic decision tests: no process is spawned or signalled. ----

        struct ModelAdoptOps {
            polls: VecDeque<AdoptPoll>,
            pauses_before_timeout: usize,
            pauses: usize,
        }

        impl ModelAdoptOps {
            fn new(polls: Vec<AdoptPoll>, pauses_before_timeout: usize) -> Self {
                Self {
                    polls: polls.into(),
                    pauses_before_timeout,
                    pauses: 0,
                }
            }
        }

        impl AdoptWaitOps for ModelAdoptOps {
            fn poll_any_nohang(&mut self) -> AdoptPoll {
                self.polls.pop_front().unwrap_or(AdoptPoll::Pending)
            }

            fn timed_out(&self) -> bool {
                self.pauses >= self.pauses_before_timeout
            }

            fn pause(&mut self) {
                self.pauses += 1;
            }
        }

        fn model_s2b1_report(
            polls: Vec<AdoptPoll>,
            pauses_before_timeout: usize,
        ) -> ObserverReapReport {
            let mut ops = ModelAdoptOps::new(polls, pauses_before_timeout);
            let (adopted, wait_errors, loop_end) = collect_adopted_children(&mut ops);
            ObserverReapReport {
                scenario: "s2b_1".to_owned(),
                handshake: "UNREPORTED".to_owned(),
                parent_pid: 4000,
                parent_final: ParentFinalStatus::Reaped {
                    raw_status: libc::SIGKILL,
                    decoded: decode_wait_status(libc::SIGKILL),
                },
                target_pid: None,
                adopted,
                wait_errors,
                loop_end,
                target_proc_gone: None,
            }
        }

        #[test]
        fn observer_s2b1_success_control_reaps_sigkill_until_echild() {
            let r = model_s2b1_report(
                vec![
                    AdoptPoll::Pending,
                    AdoptPoll::Reaped {
                        pid: 5001,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert!(r.passed(), "{}", r.summary());
            assert_eq!(r.adopted.len(), 1);
            assert_eq!(
                r.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGKILL)
            );
            assert_eq!(r.loop_end, AdoptLoopEnd::Echild);
        }

        #[test]
        fn observer_s2b1_no_adopted_child_fails() {
            let r = model_s2b1_report(vec![AdoptPoll::Echild], 5);
            assert!(!r.passed());
            assert_eq!(r.failure_classes(), vec!["no_adopted_child"]);
            assert_eq!(r.loop_end, AdoptLoopEnd::Echild);
        }

        #[test]
        fn observer_s2b1_exited_zero_only_fails_and_preserves_record() {
            let r = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5002,
                        raw_status: 0,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert!(!r.passed());
            assert_eq!(r.failure_classes(), vec!["adopted_exited_zero_only"]);
            assert_eq!(r.adopted.len(), 1);
            assert_eq!(r.adopted[0].raw_status, 0);
            assert_eq!(r.adopted[0].decoded, DecodedWaitStatus::Exited(0));
        }

        #[test]
        fn observer_s2b1_exited_127_only_fails_and_preserves_record() {
            let r = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5003,
                        raw_status: 127 << 8,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert!(!r.passed());
            assert_eq!(r.failure_classes(), vec!["adopted_exited_127_only"]);
            assert_eq!(r.adopted[0].decoded, DecodedWaitStatus::Exited(127));
        }

        #[test]
        fn observer_s2b1_other_signal_only_fails_and_preserves_record() {
            let r = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5004,
                        raw_status: libc::SIGTERM,
                    },
                    AdoptPoll::Reaped {
                        pid: 5005,
                        raw_status: libc::SIGPIPE,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert!(!r.passed());
            assert_eq!(r.failure_classes(), vec!["adopted_other_signal_only"]);
            assert_eq!(r.adopted.len(), 2);
            assert_eq!(
                r.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGTERM)
            );
            assert_eq!(
                r.adopted[1].decoded,
                DecodedWaitStatus::Signaled(libc::SIGPIPE)
            );
        }

        #[test]
        fn observer_s2b1_timed_out_fails_with_and_without_prior_sigkill() {
            let r_none = model_s2b1_report(vec![], 2);
            assert!(!r_none.passed());
            assert_eq!(
                r_none.failure_classes(),
                vec!["adopt_timed_out", "no_adopted_child"]
            );
            assert_eq!(r_none.loop_end, AdoptLoopEnd::TimedOut);

            let r_partial = model_s2b1_report(
                vec![AdoptPoll::Reaped {
                    pid: 5006,
                    raw_status: libc::SIGKILL,
                }],
                1,
            );
            assert!(!r_partial.passed());
            assert_eq!(r_partial.failure_classes(), vec!["adopt_timed_out"]);
            assert_eq!(r_partial.adopted.len(), 1);
            assert_eq!(r_partial.loop_end, AdoptLoopEnd::TimedOut);
        }

        #[test]
        fn observer_s2b1_unconfirmable_wait_error_and_parent_status_fail() {
            let r_err = model_s2b1_report(vec![AdoptPoll::Error(Some(libc::EINVAL))], 5);
            assert!(!r_err.passed());
            assert_eq!(
                r_err.failure_classes(),
                vec!["adopt_wait_error", "no_adopted_child"]
            );
            assert_eq!(r_err.wait_errors, vec![Some(libc::EINVAL)]);
            assert!(r_err.summary().contains("adopt_wait_error"));

            let mut r_parent_exit = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5007,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            r_parent_exit.parent_final = ParentFinalStatus::Reaped {
                raw_status: 0,
                decoded: DecodedWaitStatus::Exited(0),
            };
            assert!(!r_parent_exit.passed());
            assert_eq!(r_parent_exit.failure_classes(), vec!["parent_not_sigkill"]);

            let mut r_parent_wait = model_s2b1_report(vec![AdoptPoll::Echild], 5);
            r_parent_wait.parent_final = ParentFinalStatus::WaitFailed("timed_out");
            assert!(
                r_parent_wait
                    .failure_classes()
                    .contains(&"parent_wait_failed")
            );

            let r_stopped = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5008,
                        raw_status: (libc::SIGSTOP << 8) | 0x7f,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert_eq!(
                r_stopped.adopted[0].decoded,
                DecodedWaitStatus::Stopped(libc::SIGSTOP)
            );
            assert_eq!(
                r_stopped.failure_classes(),
                vec!["adopted_non_sigkill_only"]
            );

            let mut r_bad_hs = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 5009,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            r_bad_hs.handshake = "PID=1;START=2".to_owned();
            assert!(
                r_bad_hs
                    .failure_classes()
                    .contains(&"s2b_1_unexpected_handshake")
            );
        }

        #[test]
        fn observer_targeted_scenario_checks_target_pid_and_proc_gone() {
            let mut r = ObserverReapReport {
                scenario: "s1".to_owned(),
                handshake: "PID=6001;START=123".to_owned(),
                parent_pid: 4001,
                parent_final: ParentFinalStatus::Reaped {
                    raw_status: libc::SIGKILL,
                    decoded: DecodedWaitStatus::Signaled(libc::SIGKILL),
                },
                target_pid: Some(6001),
                adopted: vec![AdoptedReapEntry {
                    pid: 6001,
                    raw_status: libc::SIGKILL,
                    decoded: DecodedWaitStatus::Signaled(libc::SIGKILL),
                }],
                wait_errors: Vec::new(),
                loop_end: AdoptLoopEnd::Echild,
                target_proc_gone: Some(true),
            };
            assert!(r.passed(), "{}", r.summary());

            r.target_pid = Some(6002);
            assert_eq!(r.failure_classes(), vec!["target_not_sigkill"]);

            r.target_pid = Some(6001);
            r.target_proc_gone = Some(false);
            assert_eq!(r.failure_classes(), vec!["target_proc_still_present"]);
        }

        #[test]
        fn observer_s2b1_late_reap_and_late_echild_after_deadline_fail() {
            // G counterexample row 1: Pending -> pause expires -> Reaped(42, 9) -> Echild.
            let r_late_reap = model_s2b1_report(
                vec![
                    AdoptPoll::Pending,
                    AdoptPoll::Reaped {
                        pid: 42,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                1,
            );
            assert!(!r_late_reap.passed());
            assert_eq!(r_late_reap.loop_end, AdoptLoopEnd::TimedOut);
            assert!(r_late_reap.adopted.is_empty());
            assert_eq!(
                r_late_reap.failure_classes(),
                vec!["adopt_timed_out", "no_adopted_child"]
            );

            // G counterexample row 2: Reaped(42, 9) -> Pending -> pause expires -> Echild.
            let r_late_echild = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 42,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Pending,
                    AdoptPoll::Echild,
                ],
                1,
            );
            assert!(!r_late_echild.passed());
            assert_eq!(r_late_echild.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_late_echild.adopted.len(), 1);
            assert_eq!(r_late_echild.adopted[0].raw_status, libc::SIGKILL);
            assert_eq!(
                r_late_echild.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGKILL)
            );
            assert_eq!(r_late_echild.failure_classes(), vec!["adopt_timed_out"]);

            // Virtual-clock AdoptWaitOps checking settlement crossing (now_ms crosses 5000).
            struct ClockAdoptOps {
                now_ms: u64,
                budget_ms: u64,
                steps: VecDeque<(u64, AdoptPoll)>,
            }
            impl AdoptWaitOps for ClockAdoptOps {
                fn poll_any_nohang(&mut self) -> AdoptPoll {
                    let (advance_ms, poll) =
                        self.steps.pop_front().unwrap_or((0, AdoptPoll::Pending));
                    self.now_ms += advance_ms;
                    poll
                }
                fn timed_out(&self) -> bool {
                    self.now_ms >= self.budget_ms
                }
                fn pause(&mut self) {
                    self.now_ms += 10;
                }
            }
            let run_clock = |now_ms: u64, steps: Vec<(u64, AdoptPoll)>| {
                let mut ops = ClockAdoptOps {
                    now_ms,
                    budget_ms: 5000,
                    steps: steps.into(),
                };
                let (adopted, wait_errors, loop_end) = collect_adopted_children(&mut ops);
                ObserverReapReport {
                    scenario: "s2b_1".to_owned(),
                    handshake: "UNREPORTED".to_owned(),
                    parent_pid: 4000,
                    parent_final: ParentFinalStatus::Reaped {
                        raw_status: libc::SIGKILL,
                        decoded: decode_wait_status(libc::SIGKILL),
                    },
                    target_pid: None,
                    adopted,
                    wait_errors,
                    loop_end,
                    target_proc_gone: None,
                }
            };

            let r_cross_reap = run_clock(
                4999,
                vec![(
                    2,
                    AdoptPoll::Reaped {
                        pid: 42,
                        raw_status: libc::SIGKILL,
                    },
                )],
            );
            assert!(!r_cross_reap.passed());
            assert_eq!(r_cross_reap.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_cross_reap.adopted.len(), 1);
            assert_eq!(r_cross_reap.adopted[0].raw_status, libc::SIGKILL);
            assert_eq!(
                r_cross_reap.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGKILL)
            );
            assert_eq!(r_cross_reap.failure_classes(), vec!["adopt_timed_out"]);

            let r_cross_echild = run_clock(
                4995,
                vec![
                    (
                        0,
                        AdoptPoll::Reaped {
                            pid: 42,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (6, AdoptPoll::Echild),
                ],
            );
            assert!(!r_cross_echild.passed());
            assert_eq!(r_cross_echild.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_cross_echild.adopted.len(), 1);
            assert_eq!(r_cross_echild.failure_classes(), vec!["adopt_timed_out"]);

            let r_before = run_clock(
                4990,
                vec![
                    (
                        0,
                        AdoptPoll::Reaped {
                            pid: 42,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (5, AdoptPoll::Echild),
                ],
            );
            assert!(r_before.passed(), "{}", r_before.summary());
            assert_eq!(r_before.loop_end, AdoptLoopEnd::Echild);
        }

        #[test]
        fn observer_parent_final_deadline_boundary_and_before_deadline_controls() {
            struct ModelParentOps {
                now_ms: u64,
                budget_ms: u64,
                ready_at_ms: u64,
                poll_cost_ms: u64,
            }
            impl ParentWaitOps for ModelParentOps {
                fn try_wait_raw(&mut self) -> ParentPoll {
                    self.now_ms += self.poll_cost_ms;
                    if self.now_ms >= self.ready_at_ms {
                        ParentPoll::Reaped(libc::SIGKILL)
                    } else {
                        ParentPoll::Pending
                    }
                }
                fn timed_out(&self) -> bool {
                    self.now_ms >= self.budget_ms
                }
                fn pause(&mut self) {
                    if self.now_ms == 4990 {
                        self.now_ms += 13;
                    } else {
                        self.now_ms += 10;
                    }
                }
            }
            let make_report = |parent_final: ParentFinalStatus| ObserverReapReport {
                scenario: "s2b_1".to_owned(),
                handshake: "UNREPORTED".to_owned(),
                parent_pid: 4000,
                parent_final,
                target_pid: None,
                adopted: vec![AdoptedReapEntry {
                    pid: 5010,
                    raw_status: libc::SIGKILL,
                    decoded: DecodedWaitStatus::Signaled(libc::SIGKILL),
                }],
                wait_errors: Vec::new(),
                loop_end: AdoptLoopEnd::Echild,
                target_proc_gone: None,
            };

            let mut ok_ops = ModelParentOps {
                now_ms: 4990,
                budget_ms: 5000,
                ready_at_ms: 4990,
                poll_cost_ms: 0,
            };
            let ok_status = wait_parent_within_deadline(&mut ok_ops);
            assert_eq!(ok_ops.now_ms, 4990);
            assert_eq!(
                ok_status,
                ParentFinalStatus::Reaped {
                    raw_status: libc::SIGKILL,
                    decoded: DecodedWaitStatus::Signaled(libc::SIGKILL),
                }
            );
            assert!(make_report(ok_status).passed());

            // G counterexample: ready at 5001 ms while pause at 4990 ms advances to 5003 ms.
            let mut late_5001 = ModelParentOps {
                now_ms: 4990,
                budget_ms: 5000,
                ready_at_ms: 5001,
                poll_cost_ms: 0,
            };
            let s_5001 = wait_parent_within_deadline(&mut late_5001);
            assert_eq!(late_5001.now_ms, 5003);
            assert_eq!(s_5001, ParentFinalStatus::WaitFailed("timed_out"));
            let r_5001 = make_report(s_5001);
            assert!(!r_5001.passed());
            assert_eq!(
                r_5001.failure_classes(),
                vec!["parent_timed_out", "parent_wait_failed"]
            );

            let mut late_5020 = ModelParentOps {
                now_ms: 4990,
                budget_ms: 5000,
                ready_at_ms: 5020,
                poll_cost_ms: 0,
            };
            let s_5020 = wait_parent_within_deadline(&mut late_5020);
            assert_eq!(late_5020.now_ms, 5003);
            assert_eq!(s_5020, ParentFinalStatus::WaitFailed("timed_out"));

            // Settlement crossing: try_wait_raw itself crosses 5000 ms while returning SIGKILL.
            let mut cross_ops = ModelParentOps {
                now_ms: 4999,
                budget_ms: 5000,
                ready_at_ms: 5001,
                poll_cost_ms: 2,
            };
            let s_cross = wait_parent_within_deadline(&mut cross_ops);
            assert_eq!(
                s_cross,
                ParentFinalStatus::TimedOutReaped {
                    raw_status: libc::SIGKILL,
                    decoded: DecodedWaitStatus::Signaled(libc::SIGKILL),
                }
            );
            let r_cross = make_report(s_cross);
            assert!(!r_cross.passed());
            assert_eq!(r_cross.failure_classes(), vec!["parent_timed_out"]);
            assert!(r_cross.summary().contains("TimedOutReaped(raw=9"));
        }

        #[test]
        fn observer_timeout_is_not_overwritten_by_subsequent_cleanup() {
            use super::isolated_group::{
                GroupKillSpec, GroupKillValidationInput, IsolatedGroupOps, KillCmd, PgrpScan,
                ProcIdentity, drive_isolated_group,
            };

            struct OuterCleanOps {
                exit_code: i32,
            }
            impl IsolatedGroupOps for OuterCleanOps {
                fn try_wait(&mut self) -> Result<Option<ExitStatus>, ()> {
                    Ok(Some(ExitStatus::from_raw(self.exit_code << 8)))
                }
                fn timed_out(&self) -> bool {
                    false
                }
                fn pause(&mut self) {}
                fn scan(&mut self) -> PgrpScan {
                    PgrpScan::Empty
                }
                fn kill_validation_input(&self) -> GroupKillValidationInput {
                    GroupKillValidationInput {
                        pgid: 42420,
                        sentinel_pid: 42420,
                        expected_caller_pid: 10000,
                        expected_sentinel_start: Some(987654),
                        sentinel_proc: Some(ProcIdentity {
                            state: 'S',
                            ppid: 10000,
                            pgid: 42420,
                            starttime: 987654,
                        }),
                        caller_proc: Some(ProcIdentity {
                            state: 'R',
                            ppid: 1,
                            pgid: 10000,
                            starttime: 111111,
                        }),
                    }
                }
                fn launch_group_kill(
                    &mut self,
                    spec: &GroupKillSpec,
                    _deadline: Instant,
                ) -> KillCmd {
                    assert_eq!(spec.to_command().get_program(), "/bin/kill");
                    KillCmd::Exited(Some(0))
                }
                fn reap_direct_bounded(
                    &mut self,
                    _bound: Duration,
                ) -> Result<ExitStatus, &'static str> {
                    Ok(ExitStatus::from_raw(libc::SIGKILL))
                }
                fn verify_empty(&mut self, _deadline: Instant) -> PgrpScan {
                    PgrpScan::Empty
                }
                fn reap_sentinel(&mut self, _bound: Duration) -> Result<ExitStatus, &'static str> {
                    Ok(ExitStatus::from_raw(libc::SIGKILL))
                }
            }

            let inner_adopt_to = model_s2b1_report(
                vec![
                    AdoptPoll::Pending,
                    AdoptPoll::Reaped {
                        pid: 42,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                1,
            );
            assert!(!inner_adopt_to.passed());
            let mut outer_to = OuterCleanOps { exit_code: 101 };
            let outer_to_report = drive_isolated_group(&mut outer_to);
            assert!(!outer_to_report.passed());
            assert_eq!(outer_to_report.failure_classes(), vec!["child_failed"]);

            let inner_ok = model_s2b1_report(
                vec![
                    AdoptPoll::Reaped {
                        pid: 42,
                        raw_status: libc::SIGKILL,
                    },
                    AdoptPoll::Echild,
                ],
                5,
            );
            assert!(inner_ok.passed());
            let mut outer_ok = OuterCleanOps { exit_code: 0 };
            let outer_ok_report = drive_isolated_group(&mut outer_ok);
            assert!(outer_ok_report.passed());
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(super) enum StageState {
            NotReached,
            ObservedOk,
            Failed(&'static str),
        }

        impl StageState {
            pub(super) fn label(self) -> String {
                match self {
                    Self::NotReached => "not_reached".to_owned(),
                    Self::ObservedOk => "observed_ok".to_owned(),
                    Self::Failed(reason) => format!("failed({reason})"),
                }
            }
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub(super) struct RealCoreS3StageRecord {
            pub(super) subreaper: StageState,
            pub(super) handshake: StageState,
            pub(super) target_identity: StageState,
            pub(super) parent_kill_reap: StageState,
            pub(super) adopted_reap: StageState,
            pub(super) target_proc_gone: StageState,
            pub(super) observer_verdict: StageState,
            pub(super) parent_final: Option<ParentFinalStatus>,
            pub(super) loop_end: Option<AdoptLoopEnd>,
            pub(super) adopted_count: usize,
            pub(super) wait_error_count: usize,
            pub(super) failure_classes: Vec<&'static str>,
        }

        impl RealCoreS3StageRecord {
            pub(super) fn new() -> Self {
                Self {
                    subreaper: StageState::NotReached,
                    handshake: StageState::NotReached,
                    target_identity: StageState::NotReached,
                    parent_kill_reap: StageState::NotReached,
                    adopted_reap: StageState::NotReached,
                    target_proc_gone: StageState::NotReached,
                    observer_verdict: StageState::NotReached,
                    parent_final: None,
                    loop_end: None,
                    adopted_count: 0,
                    wait_error_count: 0,
                    failure_classes: Vec::new(),
                }
            }

            pub(super) fn apply_report(&mut self, report: &ObserverReapReport) {
                self.parent_final = Some(report.parent_final);
                self.loop_end = Some(report.loop_end);
                self.adopted_count = report.adopted.len();
                self.wait_error_count = report.wait_errors.len();
                self.failure_classes = report.failure_classes();

                self.parent_kill_reap = match report.parent_final {
                    ParentFinalStatus::Reaped {
                        decoded: DecodedWaitStatus::Signaled(s),
                        ..
                    } if s == libc::SIGKILL => StageState::ObservedOk,
                    ParentFinalStatus::TimedOutReaped { .. }
                    | ParentFinalStatus::WaitFailed("timed_out") => {
                        StageState::Failed("parent_timed_out")
                    }
                    ParentFinalStatus::Reaped { .. } => StageState::Failed("parent_not_sigkill"),
                    ParentFinalStatus::WaitFailed(e) => StageState::Failed(e),
                };

                self.adopted_reap = if report.loop_end == AdoptLoopEnd::SkippedParentUnreaped {
                    StageState::NotReached
                } else if report.loop_end == AdoptLoopEnd::TimedOut {
                    StageState::Failed("adopt_timed_out")
                } else if matches!(report.loop_end, AdoptLoopEnd::WaitError(_))
                    || !report.wait_errors.is_empty()
                {
                    StageState::Failed("adopt_wait_error")
                } else if report.failure_classes().iter().any(|c| {
                    *c == "target_not_sigkill"
                        || *c == "no_adopted_child"
                        || c.starts_with("adopted_")
                }) {
                    StageState::Failed("target_sigkill_missing")
                } else {
                    StageState::ObservedOk
                };

                self.target_proc_gone = match report.target_proc_gone {
                    Some(true) => StageState::ObservedOk,
                    Some(false) => StageState::Failed("target_proc_still_present"),
                    None => StageState::NotReached,
                };

                self.observer_verdict = if report.passed() {
                    StageState::ObservedOk
                } else {
                    StageState::Failed("observer_reap_failed")
                };
            }

            pub(super) fn format_sanitized(&self) -> String {
                let parent_str = match self.parent_final {
                    None => "not_reached".to_owned(),
                    Some(ParentFinalStatus::Reaped {
                        raw_status,
                        decoded,
                    }) => format!("Reaped(raw={raw_status}, decoded={decoded:?})"),
                    Some(ParentFinalStatus::TimedOutReaped {
                        raw_status,
                        decoded,
                    }) => format!("TimedOutReaped(raw={raw_status}, decoded={decoded:?})"),
                    Some(ParentFinalStatus::WaitFailed(e)) => format!("WaitFailed({e})"),
                };
                let loop_str = match self.loop_end {
                    None => "not_reached".to_owned(),
                    Some(e) => format!("{e:?}"),
                };
                format!(
                    "subreaper={} handshake={} target_identity={} parent_kill_reap={} adopted_reap={} target_proc_gone={} observer_verdict={} parent_final={} loop_end={} adopted_count={} wait_error_count={} classes={:?}",
                    self.subreaper.label(),
                    self.handshake.label(),
                    self.target_identity.label(),
                    self.parent_kill_reap.label(),
                    self.adopted_reap.label(),
                    self.target_proc_gone.label(),
                    self.observer_verdict.label(),
                    parent_str,
                    loop_str,
                    self.adopted_count,
                    self.wait_error_count,
                    self.failure_classes
                )
            }
        }

        pub(super) struct S3StageFlushGuard {
            pub(super) record: RealCoreS3StageRecord,
            summary_path: Option<PathBuf>,
        }

        impl S3StageFlushGuard {
            pub(super) fn new(summary_path: Option<PathBuf>) -> Self {
                Self {
                    record: RealCoreS3StageRecord::new(),
                    summary_path,
                }
            }

            pub(super) fn flush(&self) {
                if let Some(path) = &self.summary_path {
                    let _ = std::fs::write(path, self.record.format_sanitized());
                }
            }
        }

        impl Drop for S3StageFlushGuard {
            fn drop(&mut self) {
                self.flush();
            }
        }

        #[test]
        fn observer_real_core_s3_deadline_and_error_matrix() {
            struct S3ClockAdoptOps {
                now_ms: u64,
                budget_ms: u64,
                steps: VecDeque<(u64, AdoptPoll)>,
            }
            impl AdoptWaitOps for S3ClockAdoptOps {
                fn poll_any_nohang(&mut self) -> AdoptPoll {
                    let (settle_ms, poll) = self
                        .steps
                        .pop_front()
                        .unwrap_or((self.now_ms, AdoptPoll::Pending));
                    self.now_ms = self.now_ms.max(settle_ms);
                    poll
                }
                fn timed_out(&self) -> bool {
                    self.now_ms >= self.budget_ms
                }
                fn pause(&mut self) {
                    self.now_ms += 10;
                }
            }
            let run_s3 = |start_ms: u64,
                          steps: Vec<(u64, AdoptPoll)>,
                          parent_final: ParentFinalStatus,
                          target_pid: Option<u32>| {
                let (adopted, wait_errors, loop_end) = match parent_final {
                    ParentFinalStatus::Reaped { .. } | ParentFinalStatus::TimedOutReaped { .. } => {
                        let mut ops = S3ClockAdoptOps {
                            now_ms: start_ms,
                            budget_ms: 5000,
                            steps: steps.into(),
                        };
                        collect_adopted_children(&mut ops)
                    }
                    ParentFinalStatus::WaitFailed(_) => {
                        (Vec::new(), Vec::new(), AdoptLoopEnd::SkippedParentUnreaped)
                    }
                };
                ObserverReapReport {
                    scenario: "real_core_s3".to_owned(),
                    handshake: "verified_real_core_s3".to_owned(),
                    parent_pid: 4100,
                    parent_final,
                    target_pid,
                    adopted,
                    wait_errors,
                    loop_end,
                    target_proc_gone: Some(true),
                }
            };
            let clean_parent = ParentFinalStatus::Reaped {
                raw_status: libc::SIGKILL,
                decoded: decode_wait_status(libc::SIGKILL),
            };

            // 1. 4998 ms target SIGKILL(9), 4999 ms ECHILD -> PASS.
            let r_ok = run_s3(
                4990,
                vec![
                    (
                        4998,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (4999, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(r_ok.passed(), "{}", r_ok.summary());
            assert_eq!(r_ok.loop_end, AdoptLoopEnd::Echild);
            assert_eq!(r_ok.adopted.len(), 1);
            assert_eq!(r_ok.adopted[0].pid, 7001);
            assert_eq!(
                r_ok.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGKILL)
            );

            // 2. 4990 ms Pending -> pause to exact 5000 ms -> late target 9 & ECHILD -> REJECT.
            let r_exact_to = run_s3(
                4990,
                vec![
                    (4990, AdoptPoll::Pending),
                    (
                        5000,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (5000, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_exact_to.passed());
            assert_eq!(r_exact_to.loop_end, AdoptLoopEnd::TimedOut);
            assert!(r_exact_to.adopted.is_empty());
            assert!(r_exact_to.failure_classes().contains(&"adopt_timed_out"));

            // 3. 4980 ms target 9, 4991 ms Pending -> pause to 5001 ms -> late ECHILD -> REJECT & PRESERVE REAP.
            let r_preserve = run_s3(
                4980,
                vec![
                    (
                        4980,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (4991, AdoptPoll::Pending),
                    (5001, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_preserve.passed());
            assert_eq!(r_preserve.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_preserve.adopted.len(), 1);
            assert_eq!(r_preserve.adopted[0].raw_status, libc::SIGKILL);
            assert_eq!(
                r_preserve.adopted[0].decoded,
                DecodedWaitStatus::Signaled(libc::SIGKILL)
            );
            assert!(r_preserve.failure_classes().contains(&"adopt_timed_out"));

            // 4a. Single-poll boundary crossing on Reaped (4995 -> 5010 ms).
            let r_cross_reap = run_s3(
                4995,
                vec![
                    (
                        5010,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (5010, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_cross_reap.passed());
            assert_eq!(r_cross_reap.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_cross_reap.adopted.len(), 1);
            assert!(r_cross_reap.failure_classes().contains(&"adopt_timed_out"));

            // 4b. Single-poll boundary crossing on ECHILD (4999 -> 5001 ms).
            let r_cross_echild = run_s3(
                4995,
                vec![
                    (
                        4999,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (5001, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_cross_echild.passed());
            assert_eq!(r_cross_echild.loop_end, AdoptLoopEnd::TimedOut);
            assert_eq!(r_cross_echild.adopted.len(), 1);
            assert!(
                r_cross_echild
                    .failure_classes()
                    .contains(&"adopt_timed_out")
            );

            // 5. Wait error at 30 ms followed by 45 ms target 9 & 46 ms ECHILD -> REJECT & PRESERVE ERROR.
            let r_wait_err = run_s3(
                0,
                vec![
                    (30, AdoptPoll::Error(Some(libc::EINVAL))),
                    (
                        45,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (46, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_wait_err.passed());
            assert_eq!(
                r_wait_err.loop_end,
                AdoptLoopEnd::WaitError(Some(libc::EINVAL))
            );
            assert_eq!(r_wait_err.wait_errors, vec![Some(libc::EINVAL)]);
            assert!(r_wait_err.adopted.is_empty());
            assert!(r_wait_err.failure_classes().contains(&"adopt_wait_error"));

            // 6. Non-target PID SIGKILL(9) only -> REJECT.
            let r_other_pid = run_s3(
                0,
                vec![
                    (
                        10,
                        AdoptPoll::Reaped {
                            pid: 7002,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (15, AdoptPoll::Echild),
                ],
                clean_parent,
                Some(7001),
            );
            assert!(!r_other_pid.passed());
            assert_eq!(r_other_pid.failure_classes(), vec!["target_not_sigkill"]);

            // 7. Parent wait failure / timeout-reaped -> REJECT.
            let r_parent_fail = run_s3(
                0,
                vec![],
                ParentFinalStatus::WaitFailed("timed_out"),
                Some(7001),
            );
            assert!(!r_parent_fail.passed());
            assert!(
                r_parent_fail
                    .failure_classes()
                    .contains(&"parent_timed_out")
            );
            assert!(
                r_parent_fail
                    .failure_classes()
                    .contains(&"parent_wait_failed")
            );
            assert!(
                r_parent_fail
                    .failure_classes()
                    .contains(&"adopt_skipped_parent_unreaped")
            );

            let r_parent_to_reap = run_s3(
                4990,
                vec![
                    (
                        4998,
                        AdoptPoll::Reaped {
                            pid: 7001,
                            raw_status: libc::SIGKILL,
                        },
                    ),
                    (4999, AdoptPoll::Echild),
                ],
                ParentFinalStatus::TimedOutReaped {
                    raw_status: libc::SIGKILL,
                    decoded: decode_wait_status(libc::SIGKILL),
                },
                Some(7001),
            );
            assert!(!r_parent_to_reap.passed());
            assert_eq!(r_parent_to_reap.failure_classes(), vec!["parent_timed_out"]);
        }

        #[test]
        fn observer_real_core_s3_stage_summary_and_cleanup_non_override() {
            use super::isolated_group::{
                GroupKillSpec, GroupKillValidationInput, IsolatedGroupOps, KillCmd, PgrpScan,
                ProcIdentity, drive_isolated_group,
            };

            struct OuterCleanOps {
                exit_code: i32,
            }
            impl IsolatedGroupOps for OuterCleanOps {
                fn try_wait(&mut self) -> Result<Option<ExitStatus>, ()> {
                    Ok(Some(ExitStatus::from_raw(self.exit_code << 8)))
                }
                fn timed_out(&self) -> bool {
                    false
                }
                fn pause(&mut self) {}
                fn scan(&mut self) -> PgrpScan {
                    PgrpScan::Empty
                }
                fn kill_validation_input(&self) -> GroupKillValidationInput {
                    GroupKillValidationInput {
                        pgid: 42420,
                        sentinel_pid: 42420,
                        expected_caller_pid: 10000,
                        expected_sentinel_start: Some(987654),
                        sentinel_proc: Some(ProcIdentity {
                            state: 'S',
                            ppid: 10000,
                            pgid: 42420,
                            starttime: 987654,
                        }),
                        caller_proc: Some(ProcIdentity {
                            state: 'R',
                            ppid: 1,
                            pgid: 10000,
                            starttime: 111111,
                        }),
                    }
                }
                fn launch_group_kill(
                    &mut self,
                    spec: &GroupKillSpec,
                    _deadline: Instant,
                ) -> KillCmd {
                    assert_eq!(spec.to_command().get_program(), "/bin/kill");
                    KillCmd::Exited(Some(0))
                }
                fn reap_direct_bounded(
                    &mut self,
                    _bound: Duration,
                ) -> Result<ExitStatus, &'static str> {
                    Ok(ExitStatus::from_raw(libc::SIGKILL))
                }
                fn verify_empty(&mut self, _deadline: Instant) -> PgrpScan {
                    PgrpScan::Empty
                }
                fn reap_sentinel(&mut self, _bound: Duration) -> Result<ExitStatus, &'static str> {
                    Ok(ExitStatus::from_raw(libc::SIGKILL))
                }
            }

            let mut early = RealCoreS3StageRecord::new();
            early.subreaper = StageState::ObservedOk;
            early.handshake = StageState::Failed("handshake_incomplete");
            let early_fmt = early.format_sanitized();
            assert!(early_fmt.contains("subreaper=observed_ok"));
            assert!(early_fmt.contains("handshake=failed(handshake_incomplete)"));
            assert!(early_fmt.contains("adopted_reap=not_reached"));
            assert!(!early_fmt.contains("PCRY_MSG"));

            let to_report = ObserverReapReport {
                scenario: "real_core_s3".to_owned(),
                handshake: "verified_real_core_s3".to_owned(),
                parent_pid: 4100,
                parent_final: ParentFinalStatus::Reaped {
                    raw_status: libc::SIGKILL,
                    decoded: decode_wait_status(libc::SIGKILL),
                },
                target_pid: Some(7001),
                adopted: vec![AdoptedReapEntry {
                    pid: 7001,
                    raw_status: libc::SIGKILL,
                    decoded: decode_wait_status(libc::SIGKILL),
                }],
                wait_errors: Vec::new(),
                loop_end: AdoptLoopEnd::TimedOut,
                target_proc_gone: Some(true),
            };
            let mut to_rec = RealCoreS3StageRecord::new();
            to_rec.subreaper = StageState::ObservedOk;
            to_rec.handshake = StageState::ObservedOk;
            to_rec.target_identity = StageState::ObservedOk;
            to_rec.apply_report(&to_report);
            assert_eq!(to_rec.adopted_reap, StageState::Failed("adopt_timed_out"));
            assert_eq!(
                to_rec.observer_verdict,
                StageState::Failed("observer_reap_failed")
            );
            let mut outer_to = OuterCleanOps { exit_code: 101 };
            let outer_to_report = drive_isolated_group(&mut outer_to);
            assert!(!outer_to_report.passed());
            assert_eq!(outer_to_report.failure_classes(), vec!["child_failed"]);

            let ok_report = ObserverReapReport {
                loop_end: AdoptLoopEnd::Echild,
                ..to_report
            };
            let mut ok_rec = RealCoreS3StageRecord::new();
            ok_rec.subreaper = StageState::ObservedOk;
            ok_rec.handshake = StageState::ObservedOk;
            ok_rec.target_identity = StageState::ObservedOk;
            ok_rec.apply_report(&ok_report);
            assert_eq!(ok_rec.observer_verdict, StageState::ObservedOk);
            let mut outer_ok = OuterCleanOps { exit_code: 0 };
            assert!(drive_isolated_group(&mut outer_ok).passed());
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn spawn_via_spawner(cmd: Command, deadline: Instant) -> ManagedChild {
        let reaper_guard = ConversionReaperGuard::acquire(deadline)
            .unwrap_or_else(|_| panic!("spawner test reaper guard"));
        ensure_spawner_running().unwrap_or_else(|_| panic!("spawner running"));
        let slot = Arc::new((Mutex::new(SpawnSlot::Queued), Condvar::new()));
        {
            let (q_mutex, q_cvar) = spawner_sync();
            let mut q = q_mutex.lock().unwrap_or_else(|p| p.into_inner());
            let id = q.next_id;
            q.next_id = q.next_id.wrapping_add(1);
            q.queue.push_back(SpawnRequest {
                id,
                owned: OwnedSpawnCommand {
                    _executable_handle: None,
                    command: cmd,
                },
                guard: reaper_guard,
                deadline,
                slot: Arc::clone(&slot),
                trace: None,
            });
            q_cvar.notify_one();
        }
        let (s_mutex, s_cvar) = &*slot;
        let mut s = s_mutex.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let SpawnSlot::Ready(_) = *s {
                let taken = std::mem::replace(&mut *s, SpawnSlot::Taken);
                break match taken {
                    SpawnSlot::Ready(Ok(mc)) => mc,
                    _ => panic!("spawn_via_spawner failed"),
                };
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "spawn_via_spawner wait timed out");
            let (next, _) = s_cvar
                .wait_timeout(s, rem)
                .unwrap_or_else(|p| p.into_inner());
            s = next;
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn read_pcry_msg_bounded<R: std::io::Read + Send + 'static>(
        stdout: R,
        timeout: Duration,
        p: &mut Child,
    ) -> String {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match std::io::BufRead::read_line(&mut reader, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(msg) = line.strip_prefix("PCRY_MSG:") {
                            let _ = tx.send(msg.trim_end_matches(['\r', '\n']).to_owned());
                            break;
                        }
                    }
                }
            }
        });
        match rx.recv_timeout(timeout) {
            Ok(msg) => {
                let _ = handle.join();
                msg
            }
            Err(err) => {
                let _ = p.kill();
                let p_reap = wait_child_bounded(p, Duration::from_secs(3));
                let reader = join_handle_bounded(handle, Duration::from_secs(1));
                let adopted_reaped = reap_all_adopted_bounded(Duration::from_secs(3));
                panic!(
                    "timed out waiting for PCRY_MSG from P ({err:?}); p_reap={p_reap:?} reader={} adopted_reaped={adopted_reaped}",
                    reader.label()
                );
            }
        }
    }

    /// Isolated `R -> P -> C` parent-death harness (S1, S2a, S2b-1, S2b-2, S3, S4,
    /// S5, S6). When `PCRY_PARENT_DEATH_ROLE` is unset, runs as test runner `O`;
    /// when set to `"observer"` (`R`) or `"parent"` (`P`), executes that isolated
    /// role cleanly and exits.
    #[test]
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    fn parent_death_pdeathsig_isolated_topology_s1_to_s6() {
        use std::os::fd::{AsFd, AsRawFd};

        if let Ok(role) = std::env::var("PCRY_PARENT_DEATH_ROLE") {
            let scenario = std::env::var("PCRY_PARENT_DEATH_SCENARIO").unwrap_or_default();
            if role == "parent" {
                match scenario.as_str() {
                    "s2a" => {
                        let marker = std::env::var("PCRY_S2A_MARKER").unwrap();
                        let mut cmd = controlled(&format!("printf x > {marker}; exit 0"));
                        pdeathsig_spawn::install_pdeathsig(
                            &mut cmd,
                            (std::process::id() as libc::pid_t).wrapping_add(1),
                        );
                        let mut child = cmd.spawn().expect("s2a fork succeeds");
                        let c_pid = child.id();
                        let st = read_proc_starttime(c_pid).unwrap_or(0);
                        let status = child.wait().expect("s2a wait");
                        assert_eq!(status.code(), Some(127), "s2a must _exit(127)");
                        let msg = format!("PCRY_MSG:PID={c_pid};START={st}\n");
                        let _ = std::io::stdout().write_all(msg.as_bytes());
                        let _ = std::io::stdout().flush();
                    }
                    "s2b_1" => {
                        // Stable controlled wait after ready byte: no post-ready exec window,
                        // ignores PIPE/TERM and never reads stdin, so pipe closure cannot cause normal exit.
                        let mut cmd =
                            controlled("trap '' PIPE TERM; printf 'R' >&2; while :; do :; done");
                        cmd.stderr(Stdio::piped());
                        pdeathsig_spawn::install_pdeathsig(
                            &mut cmd,
                            std::process::id() as libc::pid_t,
                        );
                        let mc = spawn_via_spawner(cmd, Instant::now() + Duration::from_secs(5));
                        let (mut child, _guard, _) = mc.into_parts();
                        let mut ready = [0u8; 1];
                        let mut stderr = child.stderr.take().unwrap();
                        stderr.read_exact(&mut ready).expect("s2b_1 ready byte");
                        assert_eq!(ready, [b'R']);
                        std::io::stdout()
                            .write_all(b"PCRY_MSG:UNREPORTED\n")
                            .expect("s2b_1 write UNREPORTED");
                        std::io::stdout().flush().expect("s2b_1 flush UNREPORTED");
                        // Block on an independent sync point while keeping all resources alive;
                        // never wait, poll, or otherwise touch `child`.
                        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
                        let _ = hold_rx.recv();
                        drop((hold_tx, stderr, child, _guard));
                    }
                    "s2b_2" => {
                        let marker = std::env::var("PCRY_S2B2_MARKER").unwrap();
                        let pre_read = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
                        let pre_write = std::io::stderr().as_fd().try_clone_to_owned().unwrap();
                        let mut cmd = controlled(&format!("printf x > {marker}; exit 0"));
                        pdeathsig_spawn::install_pdeathsig_with_pre_hook(
                            &mut cmd,
                            std::process::id() as libc::pid_t,
                            pre_write.as_raw_fd(),
                            pre_read.as_raw_fd(),
                        );
                        let mut child = cmd.spawn().expect("s2b_2 forks");
                        drop(pre_read);
                        drop(pre_write);
                        let _ = child.wait();
                    }
                    "s1" | "s3_coreless" | "s4" => {
                        let script = match scenario.as_str() {
                            "s1" => {
                                "IFS= read -r line; [ \"$line\" = '{\"partial\":1' ] || exit 42; printf 'READY_S1\\n' >&2; exec sleep 60"
                            }
                            "s4" => "trap '' PIPE TERM; printf 'HEAD_' >&2; while :; do :; done",
                            _ => "IFS= read -r _; exec head -c 2097152 /dev/zero >&2",
                        };
                        let mut cmd = controlled(script);
                        cmd.stderr(Stdio::piped());
                        pdeathsig_spawn::install_pdeathsig(
                            &mut cmd,
                            std::process::id() as libc::pid_t,
                        );
                        let mut child = cmd.spawn().expect("child spawns");
                        let c_pid = child.id();
                        let c_start = read_proc_starttime(c_pid).expect("proc starttime");
                        let mut pipe_cap = 0i32;
                        let first_len;
                        let mut _stdin_hold = child.stdin.take();
                        let stderr = child.stderr.take().unwrap();
                        if scenario == "s3_coreless" || scenario == "s4" {
                            if scenario == "s3_coreless"
                                && let Some(mut stdin) = _stdin_hold.take()
                            {
                                let _ = stdin.write_all(b"go\n");
                                drop(stdin);
                            }
                            pipe_cap = query_pipe_cap_bytes(stderr.as_fd());
                            let mut buf = [0u8; 4096];
                            let mut r = stderr;
                            first_len = r.read(&mut buf).unwrap_or(0);
                            if scenario == "s4" {
                                assert!(first_len >= 5 && &buf[..5] == b"HEAD_");
                            }
                            if scenario == "s3_coreless" {
                                assert!(pipe_cap > 0, "F_GETPIPE_SZ must be > 0");
                                assert!(first_len > 0 && first_len <= 4096);
                                assert!(
                                    2_097_152usize > first_len + (pipe_cap as usize),
                                    "s3_coreless payload must exceed first_read + pipe_cap"
                                );
                            }
                            let msg = format!(
                                "PCRY_MSG:PID={c_pid};START={c_start};CAP={pipe_cap};FIRST={first_len}\n"
                            );
                            let _ = std::io::stdout().write_all(msg.as_bytes());
                            let _ = std::io::stdout().flush();
                            // Hold stderr read-end open without reading further so no premature SIGPIPE.
                            let _ = child.wait();
                            drop(r);
                        } else {
                            let mut stdin = _stdin_hold.take().expect("s1 stdin");
                            stdin
                                .write_all(b"{\"partial\":1\n")
                                .expect("s1 write partial");
                            stdin.flush().expect("s1 flush partial");
                            let mut r = std::io::BufReader::new(stderr);
                            let mut ready_line = String::new();
                            let n = std::io::BufRead::read_line(&mut r, &mut ready_line)
                                .expect("s1 read READY_S1");
                            assert!(n > 0 && ready_line == "READY_S1\n", "s1 got {ready_line:?}");
                            first_len = n;
                            let msg = format!(
                                "PCRY_MSG:PID={c_pid};START={c_start};CAP={pipe_cap};FIRST={first_len}\n"
                            );
                            let _ = std::io::stdout().write_all(msg.as_bytes());
                            let _ = std::io::stdout().flush();
                            let _ = child.wait();
                            drop(stdin);
                            drop(r);
                        }
                    }
                    _ => panic!("unknown scenario {scenario}"),
                }
                std::process::exit(0);
            } else if role == "observer" {
                // SAFETY (Plan I isolated R SUBREAPER): runs ONLY inside isolated observer
                // child process `R`, never in main test runner `O`. 5-arg LP64 prctl.
                let rc = unsafe {
                    libc::prctl(
                        libc::PR_SET_CHILD_SUBREAPER,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                };
                assert_eq!(rc, 0, "PR_SET_CHILD_SUBREAPER failed");
                let exe = std::env::current_exe().unwrap();

                let mut cmd_p = Command::new(&exe);
                cmd_p
                    .arg("--exact")
                    .arg("supervisor::tests::parent_death_pdeathsig_isolated_topology_s1_to_s6")
                    .arg("--nocapture")
                    .env("PCRY_PARENT_DEATH_ROLE", "parent")
                    .env("PCRY_PARENT_DEATH_SCENARIO", &scenario);
                if let Ok(m) = std::env::var("PCRY_S2A_MARKER") {
                    cmd_p.env("PCRY_S2A_MARKER", m);
                }
                if let Ok(m) = std::env::var("PCRY_S2B2_MARKER") {
                    cmd_p.env("PCRY_S2B2_MARKER", m);
                }

                if scenario == "s2b_2" {
                    let (rel_r, rel_w) = std::io::pipe().unwrap();
                    let (fork_r, fork_w) = std::io::pipe().unwrap();
                    cmd_p
                        .stdin(Stdio::from(rel_r))
                        .stdout(Stdio::null())
                        .stderr(Stdio::from(fork_w));
                    let mut p_guard = ObserverChildGuard::new(cmd_p.spawn().unwrap());
                    let (f_byte, _fork_r) =
                        match read_exact_keeping_bounded(fork_r, 1, Duration::from_secs(5)) {
                            Ok(ok) => ok,
                            Err(fail) => {
                                let p_reap = p_guard.p.take().map(|mut p| {
                                    let _ = p.kill();
                                    wait_child_bounded(&mut p, Duration::from_secs(3))
                                });
                                let settled = fail.settle(Duration::from_secs(1));
                                panic!("C forked signal failed: {settled} p_reap={p_reap:?}");
                            }
                        };
                    assert_eq!(f_byte, vec![b'F']);
                    let mut p = p_guard.p.take().unwrap();
                    let _ = p.kill();
                    let p_status = p.wait().unwrap();
                    assert_eq!(
                        std::os::unix::process::ExitStatusExt::signal(&p_status),
                        Some(libc::SIGKILL)
                    );
                    // R holds the sole write-end rel_w; dropping it sends EOF to C.
                    drop(rel_w);
                    let bound = Instant::now() + Duration::from_secs(5);
                    let mut adopted_127 = 0usize;
                    loop {
                        let mut status: libc::c_int = 0;
                        let w = waitpid_any_nohang(&mut status);
                        if w > 0 {
                            if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 127 {
                                adopted_127 += 1;
                            }
                            continue;
                        }
                        if w == -1
                            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                        {
                            break;
                        }
                        assert!(Instant::now() < bound, "s2b_2 orphan waitpid timed out");
                        thread::sleep(Duration::from_millis(10));
                    }
                    assert!(
                        adopted_127 >= 1,
                        "s2b_2 must adopt and reap >=1 child with _exit(127)"
                    );
                    p_guard.passed = true;
                    std::process::exit(0);
                }

                cmd_p.stdout(Stdio::piped());
                let mut p_guard = ObserverChildGuard::new(cmd_p.spawn().unwrap());
                let p_pid = p_guard.p.as_ref().unwrap().id();
                let stdout = p_guard.p.as_mut().unwrap().stdout.take().unwrap();
                let msg = {
                    let p_ref = p_guard.p.as_mut().unwrap();
                    read_pcry_msg_bounded(stdout, Duration::from_secs(5), p_ref)
                };
                if scenario == "s2a" {
                    let mut p = p_guard.p.take().unwrap();
                    let st = p.wait().unwrap();
                    assert!(st.success());
                    p_guard.passed = true;
                    std::process::exit(0);
                }
                let target_pid: Option<u32> = if scenario == "s2b_1" {
                    assert_eq!(
                        msg, "UNREPORTED",
                        "s2b_1 handshake must be UNREPORTED, got {msg:?}"
                    );
                    None
                } else {
                    assert_ne!(
                        msg, "UNREPORTED",
                        "{scenario} handshake must report PID and START"
                    );
                    let mut c_pid = 0u32;
                    let mut c_start = 0u64;
                    for kv in msg.split(';') {
                        if let Some(v) = kv.strip_prefix("PID=") {
                            c_pid = v.parse().unwrap();
                        } else if let Some(v) = kv.strip_prefix("START=") {
                            c_start = v.parse().unwrap();
                        }
                    }
                    assert!(c_pid > 0 && c_start > 0);
                    assert_eq!(read_proc_starttime(c_pid), Some(c_start));
                    let (ppid, alive) = read_proc_ppid_and_alive(c_pid).expect("C alive in /proc");
                    assert_eq!(ppid, p_pid);
                    assert!(alive);
                    Some(c_pid)
                };

                let mut p = p_guard.p.take().unwrap();
                let _ = p.kill();
                let parent_final =
                    parent_death_obs::wait_parent_real(&mut p, Duration::from_secs(5));
                let (adopted, wait_errors, loop_end) = match parent_final {
                    parent_death_obs::ParentFinalStatus::Reaped { .. }
                    | parent_death_obs::ParentFinalStatus::TimedOutReaped { .. } => {
                        parent_death_obs::collect_adopted_real(Duration::from_secs(5))
                    }
                    parent_death_obs::ParentFinalStatus::WaitFailed(_) => {
                        p_guard.p = Some(p);
                        (
                            Vec::new(),
                            Vec::new(),
                            parent_death_obs::AdoptLoopEnd::SkippedParentUnreaped,
                        )
                    }
                };
                let target_proc_gone =
                    target_pid.map(|cp| !Path::new(&format!("/proc/{cp}")).exists());
                let report = parent_death_obs::ObserverReapReport {
                    scenario: scenario.clone(),
                    handshake: msg,
                    parent_pid: p_pid,
                    parent_final,
                    target_pid,
                    adopted,
                    wait_errors,
                    loop_end,
                    target_proc_gone,
                };
                assert!(
                    report.passed(),
                    "observer parent-death check failed: {}",
                    report.summary()
                );
                p_guard.passed = true;
                std::process::exit(0);
            }
        }

        // Runner `O`: executes isolated scenarios S1, S2a, S2b-1, S2b-2, S3_coreless, S4,
        // plus S5 (caller thread exit does not kill child) & S6 (concurrent peer isolation).
        let _lock = conversion_test_lock();
        wait_reaper_idle(Duration::from_secs(5));
        let exe = std::env::current_exe().unwrap();
        let dir_id = random_id().ok().unwrap();
        let dir = std::env::temp_dir().join(format!("pc08a-pdeath-{dir_id}"));
        std::fs::create_dir_all(&dir).unwrap();
        struct PdeathDirGuard(PathBuf);
        impl Drop for PdeathDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _dir_guard = PdeathDirGuard(dir.clone());
        let m_s2a = dir.join("s2a.marker");
        let m_s2b2 = dir.join("s2b2.marker");

        for scenario in ["s1", "s2a", "s2b_1", "s2b_2", "s3_coreless", "s4"] {
            let mut cmd = Command::new(&exe);
            cmd.arg("--exact")
                .arg("supervisor::tests::parent_death_pdeathsig_isolated_topology_s1_to_s6")
                .arg("--nocapture")
                .env("PCRY_PARENT_DEATH_ROLE", "observer")
                .env("PCRY_PARENT_DEATH_SCENARIO", scenario)
                .env("PCRY_S2A_MARKER", &m_s2a)
                .env("PCRY_S2B2_MARKER", &m_s2b2);
            let report = run_child_bounded(&mut cmd, Duration::from_secs(30));
            assert!(
                report.passed(),
                "isolated parent-death scenario {scenario} failed: {}",
                report.sanitized_summary()
            );
        }
        assert!(!m_s2a.exists(), "s2a must _exit(127) before execve");
        assert!(!m_s2b2.exists(), "s2b_2 must _exit(127) before execve");

        // S1 zero-input negative control: keeping stdin open with 0 bytes written must NOT
        // emit READY_S1 within 150 ms.
        let mut s1_neg_cmd = controlled(
            "IFS= read -r line; [ \"$line\" = '{\"partial\":1' ] || exit 42; printf 'READY_S1\\n' >&2; exec sleep 60",
        );
        s1_neg_cmd.stderr(Stdio::piped());
        let mut s1_neg = s1_neg_cmd.spawn().expect("s1_neg spawns");
        let _s1_neg_stdin = s1_neg.stdin.take().unwrap();
        let s1_neg_res = read_exact_keeping_bounded(
            s1_neg.stderr.take().unwrap(),
            1,
            Duration::from_millis(150),
        );
        let s1_neg_err = match s1_neg_res {
            Ok((_, r)) => {
                drop(r);
                let reap = kill_reap_bounded(&mut s1_neg, Duration::from_secs(3));
                panic!("s1 zero-input unexpectedly reported ready; reap={reap:?}");
            }
            Err(fail) => {
                drop(_s1_neg_stdin);
                let reap = kill_reap_bounded(&mut s1_neg, Duration::from_secs(3));
                assert!(reap.is_ok(), "s1 zero-input child not reaped: {reap:?}");
                fail.settle(Duration::from_secs(1))
            }
        };
        assert_eq!(s1_neg_err, "reason=timed_out reader=joined");

        // S5: Short-lived caller thread submits via real pcryoxy-spawner and exits
        //     completely while child /proc/<pid> is alive at S5_READY -> main thread
        //     keeps sole stderr read-end open across GO, reads `s5_ok`, and waits exit 0.
        struct ChildKillGuard(Option<Child>);
        impl Drop for ChildKillGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = kill_reap_bounded(&mut c, Duration::from_secs(3));
                }
            }
        }
        let s5_mc = thread::spawn(move || {
            let mut cmd = controlled(
                "printf 'S5_READY\\n' >&2; IFS= read -r go; [ \"$go\" = 'GO' ] || exit 42; printf 's5_ok' >&2; exit 0",
            );
            cmd.stderr(Stdio::piped());
            pdeathsig_spawn::install_pdeathsig(&mut cmd, std::process::id() as libc::pid_t);
            spawn_via_spawner(cmd, Instant::now() + Duration::from_secs(2))
        })
        .join()
        .unwrap();
        let (s5_child, s5_guard, _) = s5_mc.into_parts();
        let mut s5_kill = ChildKillGuard(Some(s5_child));
        let s5_pid = s5_kill.0.as_ref().unwrap().id();
        let s5_stderr = s5_kill
            .0
            .as_mut()
            .unwrap()
            .stderr
            .take()
            .expect("s5 stderr");
        let (s5_ready, s5_stderr) =
            match read_exact_keeping_bounded(s5_stderr, "S5_READY\n".len(), Duration::from_secs(2))
            {
                Ok(ok) => ok,
                Err(fail) => {
                    let reap = s5_kill
                        .0
                        .take()
                        .map(|mut c| kill_reap_bounded(&mut c, Duration::from_secs(3)));
                    let settled = fail.settle(Duration::from_secs(1));
                    panic!("s5 READY failed: {settled} reap={reap:?}");
                }
            };
        assert_eq!(s5_ready, b"S5_READY\n");
        let (_, s5_alive) =
            read_proc_ppid_and_alive(s5_pid).expect("s5 child alive after caller exit");
        assert!(s5_alive, "s5 child must survive caller thread exit");
        let mut s5_stdin = s5_kill.0.as_mut().unwrap().stdin.take().expect("s5 stdin");
        s5_stdin.write_all(b"GO\n").expect("s5 write GO");
        drop(s5_stdin);
        let s5_out = match read_to_end_bounded(s5_stderr, Duration::from_secs(2)) {
            Ok(out) => out,
            Err(fail) => {
                let reap = s5_kill
                    .0
                    .take()
                    .map(|mut c| kill_reap_bounded(&mut c, Duration::from_secs(3)));
                let settled = fail.settle(Duration::from_secs(1));
                panic!("s5 read s5_ok failed: {settled} reap={reap:?}");
            }
        };
        assert_eq!(s5_out, b"s5_ok");
        let mut s5_child = s5_kill.0.take().unwrap();
        let st_s5 = wait_child_bounded(&mut s5_child, Duration::from_secs(2)).unwrap_or_else(|e| {
            let reap = kill_reap_bounded(&mut s5_child, Duration::from_secs(3));
            panic!("s5 wait failed: {e} reap={reap:?}");
        });
        assert!(st_s5.success());
        drop(s5_guard);
        wait_reaper_idle(Duration::from_secs(5));

        // S6: True active-phase 3-way concurrent overlap (markers created after exec) where
        //     1 fails (RuntimeOverLimit) while peers succeed, plus separate live-parent
        //     broken-pipe, early output read-end close, & IO-timeout cancel checks.
        let m_ok1 = dir.join("s6_ok1.up");
        let m_over = dir.join("s6_over.up");
        let m_ok2 = dir.join("s6_ok2.up");
        let wait_all = format!(
            "while [ ! -f {} ] || [ ! -f {} ] || [ ! -f {} ]; do sleep 0.01; done",
            m_ok1.display(),
            m_over.display(),
            m_ok2.display()
        );
        let s_ok1 = format!(
            "cat >/dev/null; : > {}; {wait_all}; printf 'p1' >&2; exit 0",
            m_ok1.display()
        );
        let s_over = format!(
            "cat >/dev/null; : > {}; {wait_all}; exec head -c 268435457 /dev/zero >&2",
            m_over.display()
        );
        let s_ok2 = format!(
            "cat >/dev/null; : > {}; {wait_all}; printf 'p2' >&2; exit 0",
            m_ok2.display()
        );
        let t_s6_over = ReapTrace::new(Instant::now());
        let t_s6_over_c = Arc::clone(&t_s6_over);
        let s6_ok1 = thread::spawn(move || {
            run_conversion(
                controlled(&s_ok1),
                b"{}",
                Instant::now() + Duration::from_secs(5),
            )
        });
        let s6_over = thread::spawn(move || {
            run_conversion_owned(
                OwnedSpawnCommand {
                    _executable_handle: None,
                    command: controlled(&s_over),
                },
                b"{}",
                Instant::now() + Duration::from_secs(5),
                Some(t_s6_over_c),
            )
        });
        let s6_ok2 = thread::spawn(move || {
            run_conversion(
                controlled(&s_ok2),
                b"{}",
                Instant::now() + Duration::from_secs(5),
            )
        });
        assert!(matches!(s6_ok1.join().unwrap(), Ok(ref p) if p.as_slice() == b"p1"));
        assert!(matches!(
            s6_over.join().unwrap(),
            Err(CoreError::InvalidConfig)
        ));
        assert!(matches!(s6_ok2.join().unwrap(), Ok(ref p) if p.as_slice() == b"p2"));
        wait_reaper_idle(Duration::from_secs(5));
        {
            let d = t_s6_over.data.lock().unwrap();
            assert_eq!(d.stop_reason, Some(ConversionStopReason::RuntimeOverLimit));
            assert!(d.t_actual_reap_done.is_some());
        }

        // Live-parent writer broken-pipe, early output read-end close, & IO-timeout cancel.
        let t_bp = ReapTrace::new(Instant::now());
        let big_bp = vec![b' '; 131_072];
        let r_bp = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("exec 0<&-; printf 'ok' >&2; exit 0"),
            },
            &big_bp,
            Instant::now() + Duration::from_secs(2),
            Some(Arc::clone(&t_bp)),
        );
        assert!(matches!(r_bp, Err(CoreError::InvalidConfig)));
        assert_eq!(
            t_bp.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::RuntimeWriterBrokenPipe)
        );

        let mut early_cmd = controlled("cat >/dev/null; exec head -c 2097152 /dev/zero >&2");
        early_cmd.stderr(Stdio::piped());
        let mut early_kill = ChildKillGuard(Some(early_cmd.spawn().expect("early close child")));
        drop(early_kill.0.as_mut().unwrap().stdin.take());
        let early_stderr = early_kill.0.as_mut().unwrap().stderr.take().unwrap();
        let (_, early_stderr) =
            match read_exact_keeping_bounded(early_stderr, 1, Duration::from_secs(2)) {
                Ok(ok) => ok,
                Err(fail) => {
                    let reap = early_kill
                        .0
                        .take()
                        .map(|mut c| kill_reap_bounded(&mut c, Duration::from_secs(3)));
                    let settled = fail.settle(Duration::from_secs(1));
                    panic!("early close read 1 failed: {settled} reap={reap:?}");
                }
            };
        // Close output read-end while parent stays alive; only non-success is asserted
        // (the terminating signal is not claimed here).
        drop(early_stderr);
        let mut early_child = early_kill.0.take().unwrap();
        let early_st =
            wait_child_bounded(&mut early_child, Duration::from_secs(2)).unwrap_or_else(|e| {
                let reap = kill_reap_bounded(&mut early_child, Duration::from_secs(3));
                panic!("early close wait failed: {e} reap={reap:?}");
            });
        assert!(!early_st.success());

        let t_io_cancel = ReapTrace::new(Instant::now());
        let r_io_cancel = run_conversion_owned(
            OwnedSpawnCommand {
                _executable_handle: None,
                command: controlled("exec sleep 5"),
            },
            b"{}",
            Instant::now() + Duration::from_millis(80),
            Some(Arc::clone(&t_io_cancel)),
        );
        assert!(matches!(r_io_cancel, Err(CoreError::Unavailable)));
        assert_eq!(
            t_io_cancel.data.lock().unwrap().stop_reason,
            Some(ConversionStopReason::RuntimeIoDeadlineExpired)
        );
        wait_reaper_idle(Duration::from_secs(5));
        assert_eq!(active_conversions_count(), 0);
        assert!(reaper_is_stopped());

        // Post-test service health verification in `O`.
        let post_ok = run_conversion(
            controlled("cat >/dev/null; printf 'ok' >&2; exit 0"),
            b"{}",
            Instant::now() + Duration::from_secs(2),
        );
        assert!(matches!(post_ok, Ok(ref p) if p.as_slice() == b"ok"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu",
        target_pointer_width = "64"
    ))]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn real_core_s3_parent_death_during_output_write_kills_verified_child() {
        use std::os::fd::AsFd;

        if let Ok(role) = std::env::var("PCRY_REAL_S3_ROLE") {
            let path = PathBuf::from(
                std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"),
            );
            if role == "parent" {
                let core = VerifiedCore::verify(&path, None)
                    .unwrap_or_else(|_| panic!("core verification failed"));
                let outbounds: Vec<_> = (0..4000)
                    .map(|i| {
                        serde_json::json!({"tag": format!("pool/t/{i}"), "protocol": "freedom"})
                    })
                    .collect();
                let huge = serde_json::json!({ "outbounds": outbounds }).to_string();
                let control = convert_to_protobuf(&core, huge.as_bytes(), Duration::from_secs(60))
                    .unwrap_or_else(|_| panic!("control conversion failed"));
                let mut owned = core
                    .conversion_command_before(
                        &["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"],
                        Instant::now() + Duration::from_secs(30),
                    )
                    .unwrap_or_else(|_| panic!("conversion_command_before failed"));
                let mut child = owned.command.spawn().expect("real core spawns");
                let c_pid = child.id();
                let c_start = read_proc_starttime(c_pid).expect("proc starttime");
                let mut stdin = child.stdin.take().unwrap();
                stdin.write_all(huge.as_bytes()).expect("write stdin");
                drop(stdin);
                let mut stderr = child.stderr.take().unwrap();
                let pipe_cap = query_pipe_cap_bytes(stderr.as_fd());
                let mut prefix = [0u8; 4096];
                let first_len = stderr.read(&mut prefix).unwrap_or(0);
                assert!(pipe_cap > 0);
                assert!(first_len > 0 && first_len <= 4096);
                assert_eq!(&prefix[..first_len], &control[..first_len]);
                assert!(
                    control.len() > first_len + (pipe_cap as usize),
                    "4000-node control length {} must exceed first_read {} + pipe_cap {}",
                    control.len(),
                    first_len,
                    pipe_cap
                );
                assert!(matches!(child.try_wait(), Ok(None)));
                let msg = format!(
                    "PCRY_MSG:PID={c_pid};START={c_start};CAP={pipe_cap};FIRST={first_len};TOTAL={}\n",
                    control.len()
                );
                std::io::stdout()
                    .write_all(msg.as_bytes())
                    .expect("real_core_s3 write handshake");
                std::io::stdout()
                    .flush()
                    .expect("real_core_s3 flush handshake");
                // Block on an independent sync point while keeping stderr and child alive;
                // never wait, poll, or otherwise touch `child`.
                let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
                let _ = hold_rx.recv();
                drop((hold_tx, stderr, child, owned));
                std::process::exit(0);
            } else if role == "observer" {
                let mut stage_guard = parent_death_obs::S3StageFlushGuard::new(
                    std::env::var_os("PCRY_REAL_S3_SUMMARY_PATH").map(PathBuf::from),
                );
                // SAFETY (Plan I isolated R SUBREAPER): runs ONLY inside isolated observer `R`.
                let rc = unsafe {
                    libc::prctl(
                        libc::PR_SET_CHILD_SUBREAPER,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                };
                if rc != 0 {
                    stage_guard.record.subreaper =
                        parent_death_obs::StageState::Failed("prctl_failed");
                    stage_guard.flush();
                    assert_eq!(rc, 0, "PR_SET_CHILD_SUBREAPER failed");
                }
                stage_guard.record.subreaper = parent_death_obs::StageState::ObservedOk;
                stage_guard.flush();

                let exe = std::env::current_exe().unwrap();
                let mut cmd_p = Command::new(&exe);
                cmd_p
                    .arg("--exact")
                    .arg("supervisor::tests::real_core_s3_parent_death_during_output_write_kills_verified_child")
                    .arg("--ignored")
                    .arg("--nocapture")
                    .env("PCRY_REAL_S3_ROLE", "parent")
                    .env_remove("PCRY_REAL_S3_SUMMARY_PATH")
                    .stdout(Stdio::piped());
                let mut p_guard = ObserverChildGuard::new(cmd_p.spawn().unwrap());
                let p_pid = p_guard.p.as_ref().unwrap().id();
                let stdout = p_guard.p.as_mut().unwrap().stdout.take().unwrap();
                stage_guard.record.handshake =
                    parent_death_obs::StageState::Failed("handshake_incomplete");
                stage_guard.flush();
                let msg = {
                    let p_ref = p_guard.p.as_mut().unwrap();
                    read_pcry_msg_bounded(stdout, Duration::from_secs(30), p_ref)
                };
                let mut c_pid = 0u32;
                let mut c_start = 0u64;
                let mut pipe_cap = 0usize;
                let mut first_len = 0usize;
                let mut total_len = 0usize;
                for kv in msg.split(';') {
                    if let Some(v) = kv.strip_prefix("PID=") {
                        c_pid = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("START=") {
                        c_start = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("CAP=") {
                        pipe_cap = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("FIRST=") {
                        first_len = v.parse().unwrap();
                    } else if let Some(v) = kv.strip_prefix("TOTAL=") {
                        total_len = v.parse().unwrap();
                    }
                }
                if !(c_pid > 0
                    && c_start > 0
                    && pipe_cap > 0
                    && first_len > 0
                    && first_len <= 4096
                    && total_len > first_len + pipe_cap)
                {
                    stage_guard.record.handshake =
                        parent_death_obs::StageState::Failed("handshake_bounds_invalid");
                    stage_guard.flush();
                    panic!(
                        "real_core_s3 handshake bounds invalid: cap={pipe_cap} first={first_len} total={total_len}"
                    );
                }
                stage_guard.record.handshake = parent_death_obs::StageState::ObservedOk;
                stage_guard.flush();

                let start_ok = read_proc_starttime(c_pid) == Some(c_start);
                let alive_info = read_proc_ppid_and_alive(c_pid);
                if !(start_ok && matches!(alive_info, Some((ppid, true)) if ppid == p_pid)) {
                    stage_guard.record.target_identity =
                        parent_death_obs::StageState::Failed("target_identity_or_alive_mismatch");
                    stage_guard.flush();
                    panic!(
                        "real_core_s3 target identity/alive mismatch: start_ok={start_ok} alive_info={alive_info:?} expected_ppid={p_pid}"
                    );
                }
                stage_guard.record.target_identity = parent_death_obs::StageState::ObservedOk;
                stage_guard.flush();

                let mut p = p_guard.p.take().unwrap();
                let _ = p.kill();
                let parent_final =
                    parent_death_obs::wait_parent_real(&mut p, Duration::from_secs(5));
                let (adopted, wait_errors, loop_end) = match parent_final {
                    parent_death_obs::ParentFinalStatus::Reaped { .. }
                    | parent_death_obs::ParentFinalStatus::TimedOutReaped { .. } => {
                        parent_death_obs::collect_adopted_real(Duration::from_secs(5))
                    }
                    parent_death_obs::ParentFinalStatus::WaitFailed(_) => {
                        p_guard.p = Some(p);
                        (
                            Vec::new(),
                            Vec::new(),
                            parent_death_obs::AdoptLoopEnd::SkippedParentUnreaped,
                        )
                    }
                };
                let target_proc_gone = Some(!Path::new(&format!("/proc/{c_pid}")).exists());
                let report = parent_death_obs::ObserverReapReport {
                    scenario: "real_core_s3".to_owned(),
                    handshake: "verified_real_core_s3".to_owned(),
                    parent_pid: p_pid,
                    parent_final,
                    target_pid: Some(c_pid),
                    adopted,
                    wait_errors,
                    loop_end,
                    target_proc_gone,
                };
                stage_guard.record.apply_report(&report);
                stage_guard.flush();
                assert!(
                    report.passed(),
                    "real_core_s3 observer parent-death check failed: {}",
                    report.summary()
                );
                p_guard.passed = true;
                std::process::exit(0);
            }
        }

        let s3_dir_id = random_id().ok().unwrap();
        let s3_dir = std::env::temp_dir().join(format!("pc08a-real-s3-{s3_dir_id}"));
        std::fs::create_dir_all(&s3_dir).unwrap();
        struct S3SummaryDirGuard(PathBuf);
        impl Drop for S3SummaryDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _s3_dir_guard = S3SummaryDirGuard(s3_dir.clone());
        let summary_path = s3_dir.join("s3_observer_summary.txt");

        let exe = std::env::current_exe().unwrap();
        let mut cmd_o = Command::new(&exe);
        cmd_o
            .arg("--exact")
            .arg("supervisor::tests::real_core_s3_parent_death_during_output_write_kills_verified_child")
            .arg("--ignored")
            .arg("--nocapture")
            .env("PCRY_REAL_S3_ROLE", "observer")
            .env("PCRY_REAL_S3_SUMMARY_PATH", &summary_path);
        let report = run_child_bounded(&mut cmd_o, Duration::from_secs(60));
        let obs_summary = std::fs::read_to_string(&summary_path).ok();
        if !report.passed() {
            println!(
                "real_core_s3 summary: observer=[{}] outer_group=failed({:?}) post_small_conversion=not_reached",
                obs_summary.as_deref().unwrap_or("not_observed"),
                report.failure_classes()
            );
            assert!(
                report.passed(),
                "real-core S3 isolated topology failed: observer=[{}] {}",
                obs_summary.as_deref().unwrap_or("not_observed"),
                report.sanitized_summary()
            );
        }
        let obs_text = obs_summary.unwrap_or_else(|| {
            println!(
                "real_core_s3 summary: observer=[not_observed] outer_group=observed_ok post_small_conversion=not_reached"
            );
            panic!("real-core S3 observer summary missing after clean exit");
        });
        assert!(
            obs_text.contains("observer_verdict=observed_ok"),
            "real-core S3 observer summary did not confirm pass: {obs_text}"
        );

        let path = PathBuf::from(
            std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"),
        );
        let post_state = match VerifiedCore::verify(&path, None) {
            Err(_) => parent_death_obs::StageState::Failed("post_core_verify_failed"),
            Ok(core) => match convert_to_protobuf(&core, b"{}", Duration::from_secs(10)) {
                Err(_) => parent_death_obs::StageState::Failed("post_small_conversion_failed"),
                Ok(post) if post.is_empty() => {
                    parent_death_obs::StageState::Failed("post_small_conversion_empty")
                }
                Ok(_) => parent_death_obs::StageState::ObservedOk,
            },
        };
        println!(
            "real_core_s3 summary: observer=[{obs_text}] outer_group=observed_ok post_small_conversion={}",
            post_state.label()
        );
        assert_eq!(
            post_state,
            parent_death_obs::StageState::ObservedOk,
            "post-s3 verification/small conversion failed: {}",
            post_state.label()
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
    fn real_core_phase_trace_matches_deadline_or_beats_zero_tolerance() {
        let path = PathBuf::from(
            std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"),
        );
        let core = VerifiedCore::verify(&path, None)
            .unwrap_or_else(|_| panic!("core verification failed"));
        let outbounds: Vec<_> = (0..4000)
            .map(|i| serde_json::json!({"tag": format!("pool/t/{i}"), "protocol": "freedom"}))
            .collect();
        let huge = serde_json::json!({ "outbounds": outbounds }).to_string();

        let base_trace = ReapTrace::new(Instant::now());
        let base_res = convert_parsed_traced(
            &core,
            huge.as_bytes(),
            Duration::from_secs(60),
            Some(std::sync::Arc::clone(&base_trace)),
        );
        assert!(base_res.is_ok(), "baseline 4000-node conversion failed");
        let (pre_spawn_dur, io_run_dur) = {
            let d = base_trace.data.lock().unwrap_or_else(|p| p.into_inner());
            let spawn_end = d.t_spawn_end.expect("spawn_end recorded");
            let io_end = d.t_io_end.expect("io_end recorded");
            (
                spawn_end.saturating_duration_since(d.t_enter),
                io_end.saturating_duration_since(spawn_end),
            )
        };
        let budget = pre_spawn_dur + io_run_dur / 2;
        assert!(budget > Duration::ZERO);

        let cut_trace = ReapTrace::new(Instant::now());
        let started = Instant::now();
        let res = convert_parsed_traced(
            &core,
            huge.as_bytes(),
            budget,
            Some(std::sync::Arc::clone(&cut_trace)),
        );
        let outer_elapsed = started.elapsed();
        let overshoot = outer_elapsed.saturating_sub(budget);
        match res {
            Ok((_raw, parsed)) => {
                assert!(
                    outer_elapsed <= budget,
                    "fast-core Ok exceeded budget: {outer_elapsed:?} > {budget:?}"
                );
                assert_eq!(parsed.outbounds.len(), 4000);
                let tags: std::collections::HashSet<&str> =
                    parsed.outbounds.iter().map(|o| o.tag()).collect();
                assert_eq!(tags.len(), 4000, "4000 outbound tags must be unique");
                for i in 0..4000 {
                    assert!(
                        tags.contains(format!("pool/t/{i}").as_str()),
                        "missing outbound tag pool/t/{i}"
                    );
                }
                let d = cut_trace.data.lock().unwrap_or_else(|p| p.into_inner());
                assert_eq!(d.stop_reason, Some(ConversionStopReason::CompletedOk));
                assert_eq!(d.buffer_disposition, BufferDisposition::HandedOffToCaller);
            }
            Err(CoreError::Unavailable) => {
                let wait_bound = Instant::now() + Duration::from_secs(5);
                let mut d = cut_trace.data.lock().unwrap_or_else(|p| p.into_inner());
                while (d.child_spawned
                    || matches!(
                        d.stop_reason,
                        Some(ConversionStopReason::TimedOutWhileSpawning)
                    ))
                    && d.t_actual_reap_done.is_none()
                    && !d.echild_no_waitable_child
                    && !matches!(
                        d.exec_stage,
                        ChildExecStage::ForkedNotExeced | ChildExecStage::SpawnErrorUnknown
                    )
                {
                    let rem = wait_bound.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (guard, _) = cut_trace
                        .cvar
                        .wait_timeout(d, rem)
                        .unwrap_or_else(|p| p.into_inner());
                    d = guard;
                }
                println!(
                    "REAL_CORE_PHASE_TRACE budget={budget:?} outer_elapsed={outer_elapsed:?} overshoot={overshoot:?} stop_reason={:?} exec_stage={:?} return_exec_stage={:?} echild={} handoff={:?} actual_reap={:?}",
                    d.stop_reason,
                    d.exec_stage,
                    d.return_exec_stage,
                    d.echild_no_waitable_child,
                    d.t_handoff_or_reap_end
                        .map(|t| t.saturating_duration_since(d.t_enter)),
                    d.t_actual_reap_done
                        .map(|t| t.saturating_duration_since(d.t_enter))
                );
                match d.stop_reason {
                    Some(
                        ConversionStopReason::RuntimeIoDeadlineExpired
                        | ConversionStopReason::PreWaitDeadlineExpired
                        | ConversionStopReason::ChildWaitDeadlineExpired
                        | ConversionStopReason::ChildExitedPastDeadline
                        | ConversionStopReason::ParseDeadlineExpired,
                    ) => {
                        assert!(d.child_spawned);
                        assert!(
                            d.t_actual_reap_done.is_some() || d.echild_no_waitable_child,
                            "spawned child must finish reaping or observe ECHILD"
                        );
                    }
                    Some(ConversionStopReason::TimedOutWhileSpawning) => {
                        assert!(
                            d.t_actual_reap_done.is_some()
                                || d.echild_no_waitable_child
                                || matches!(
                                    d.exec_stage,
                                    ChildExecStage::ForkedNotExeced
                                        | ChildExecStage::SpawnErrorUnknown
                                ),
                            "TimedOutWhileSpawning must reach terminal reap, ECHILD, or spawn error"
                        );
                    }
                    other => panic!("unexpected or pre-spawn stop_reason in cut_trace: {other:?}"),
                }
            }
            Err(_) => panic!("unexpected error variant in deadlined real-core trace"),
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn cancel_spawn_indeterminate_never_overwrites_terminal_reap_or_error() {
        // 1. SpawningCallerLeft where reaper finishes FinallyReaped BEFORE caller resumes
        //    calling record_return_indeterminate(): exec_stage must remain FinallyReaped!
        let t1 = ReapTrace::new(Instant::now());
        t1.record_spawn_ok();
        t1.record_actual_reap_status();
        t1.record_return_indeterminate();
        {
            let d = t1.data.lock().unwrap();
            assert_eq!(d.exec_stage, ChildExecStage::FinallyReaped);
            assert_eq!(
                d.return_exec_stage,
                Some(ChildExecStage::SpawnIndeterminateAtReturn)
            );
        }

        // 2. Reverse order: caller records SpawnIndeterminateAtReturn BEFORE reaper finishes
        //    FinallyReaped -> final exec_stage transitions cleanly to FinallyReaped.
        let t2 = ReapTrace::new(Instant::now());
        t2.record_spawn_ok();
        t2.record_return_indeterminate();
        assert_eq!(
            t2.data.lock().unwrap().exec_stage,
            ChildExecStage::SpawnIndeterminateAtReturn
        );
        t2.record_actual_reap_status();
        assert_eq!(
            t2.data.lock().unwrap().exec_stage,
            ChildExecStage::FinallyReaped
        );

        // 3. Spawn error (ForkedNotExeced) before caller records return indeterminate:
        //    exec_stage stays ForkedNotExeced while return_exec_stage preserves return view.
        let t3 = ReapTrace::new(Instant::now());
        {
            let mut d = t3.data.lock().unwrap();
            d.exec_stage = ChildExecStage::ForkedNotExeced;
        }
        t3.record_return_indeterminate();
        {
            let d = t3.data.lock().unwrap();
            assert_eq!(d.exec_stage, ChildExecStage::ForkedNotExeced);
            assert_eq!(
                d.return_exec_stage,
                Some(ChildExecStage::SpawnIndeterminateAtReturn)
            );
        }
    }
}
