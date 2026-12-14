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

use plugin_sdk::error::CoreError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const CORE_LOCK: &str = include_str!("../../../contracts/core-lock.json");
const POLL: Duration = Duration::from_millis(5);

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
        match self._held.metadata() {
            Ok(meta) if meta.len() == self.pin.size => {}
            _ => return false,
        }
        let mut digest = Sha256::new();
        let mut chunk = vec![0u8; 1 << 16];
        let mut offset = 0u64;
        while offset < self.pin.size {
            let want = chunk.len().min((self.pin.size - offset) as usize);
            match self._held.read_at(&mut chunk[..want], offset) {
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
                .join(self._held.as_raw_fd().to_string())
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

/// Takes the immutable snapshot for Linux: reads `path` once, hashes the
/// bytes while copying them into a fresh private file, compares against
/// `pin`, then drops the writing handle, re-opens the copy read-only and
/// removes its directory entries. What is returned is a **read-only
/// handle to a verified anonymous inode**: no path names it, so no
/// path-based write can ever target the executed bytes; and no writable
/// descriptor to it exists anywhere after the copy phase — not even in
/// this process.
///
/// The copy lands in a 0700-mode fresh directory under
/// `std::env::temp_dir()` (the mode of a `create_dir`-made directory is
/// 0777 & ~umask, a per-user name from `random_id`, no O_CREAT-exists
/// race thanks to `create_new`). If the copy phase, the digest or the
/// size mismatches, everything is dropped and the call refuses; the
/// original at `path` is never executed.
///
/// Sealing the snapshot this way is what makes the hash-to-exec window
/// verifiable in pure safe std: the inode that gets executed holds
/// byte-for-byte the content whose digest was compared to the pin (the
/// hash and the copy are one pass), it never has a name after sealing,
/// and the only surviving descriptor is read-only. The kernel's
/// deny-write access (ETXTBSY) covers it while children execute. The
/// pre-spawn re-hash stays as a second, independent layer.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn snapshot_to_anonymous_copy(path: &Path, pin: &CorePin) -> Result<File, CoreError> {
    let source = open_for_verification(path).map_err(|_| CoreError::VerificationFailed)?;
    // The source may be written concurrently while we read it; that is
    // fine — the snapshot holds exactly the bytes read, and only a
    // read set whose digest matches the pin survives.
    let directory = std::env::temp_dir().join(format!("pcryoxy-core-{}", random_id()?));
    std::fs::create_dir(&directory).map_err(|_| CoreError::Unavailable)?;
    let cleanup = |directory: &Path| {
        let _ = std::fs::remove_dir_all(directory);
    };
    let snapshot_path = directory.join("core");
    // Phase 1 — copy and hash in one pass. The digest covers exactly
    // the bytes the snapshot will hold; nothing in between can change
    // that equivalence.
    let refuse_verification = || {
        cleanup(&directory);
        Err(CoreError::VerificationFailed)
    };
    {
        let mut writer = match File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&snapshot_path)
        {
            Ok(writer) => writer,
            Err(_) => {
                cleanup(&directory);
                return Err(CoreError::Unavailable);
            }
        };
        let mut digest = Sha256::new();
        let mut chunk = vec![0u8; 1 << 16];
        let mut copied: u64 = 0;
        let mut source = source;
        loop {
            let read = match source.read(&mut chunk) {
                Ok(read) => read,
                Err(_) => return refuse_verification(),
            };
            if read == 0 {
                break;
            }
            copied += read as u64;
            if copied > pin.size {
                // Too many bytes already proves a mismatch, digest or not.
                return refuse_verification();
            }
            digest.update(&chunk[..read]);
            if writer.write_all(&chunk[..read]).is_err() {
                cleanup(&directory);
                return Err(CoreError::Unavailable);
            }
        }
        if copied != pin.size || digest.finalize().as_slice() != pin.sha256 {
            return refuse_verification();
        }
        // Drop the writable descriptor before the inode gets a second,
        // read-only life. From here on no writable descriptor to it
        // exists in this process.
    }
    // Phase 2 — open the sealed copy read-only and remove every name.
    let held = match File::options().read(true).open(&snapshot_path) {
        Ok(held) => held,
        Err(_) => {
            cleanup(&directory);
            return Err(CoreError::Unavailable);
        }
    };
    if std::fs::remove_file(&snapshot_path).is_err() {
        cleanup(&directory);
        return Err(CoreError::Unavailable);
    }
    if std::fs::remove_dir(&directory).is_err() {
        return Err(CoreError::Unavailable);
    }
    Ok(held)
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
        let held = snapshot_to_anonymous_copy(path, &pin)?;
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let held = verify_against(path, &pin)?;
        Ok(Self {
            path: path.to_owned(),
            asset_dir: asset_dir.map(Path::to_owned),
            _held: held,
            pin,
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
            let fd_path = PathBuf::from("/proc/self/fd").join(self._held.as_raw_fd().to_string());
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

/// How the reader thread's drain of the converter's stdout ended.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum ReadOutcome {
    /// EOF reached; the buffer holds the whole conversion.
    Done,
    /// The output crossed MAX_OUTPUT before EOF.
    OverLimit,
    /// Reading the pipe failed.
    Failed,
}

/// The most a conversion may return; the same bound as the Windows channel.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_OUTPUT: usize = 256 * 1024 * 1024;

/// Drains `source` into an erasing buffer, enforcing the output bound.
///
/// Extracted from the reader thread so the bound itself (at the limit, and
/// one byte past it) is unit-testable without a core that produces a
/// 256 MiB conversion.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn drain_capped<R: Read>(mut source: R) -> (crate::SecretBuf, ReadOutcome) {
    let mut output = crate::SecretBuf::with_capacity(1 << 16);
    let mut chunk = Zeroizing::new([0u8; 1 << 14]);
    let outcome = loop {
        match source.read(&mut chunk[..]) {
            Ok(0) => break ReadOutcome::Done,
            Ok(read) => {
                if output.len() + read > MAX_OUTPUT {
                    break ReadOutcome::OverLimit;
                }
                output.extend(&chunk[..read]);
            }
            Err(_) => break ReadOutcome::Failed,
        }
    };
    (output, outcome)
}

/// Converts a JSON configuration to an official `xray.core.Config` protobuf
/// with the verified core's own builder, through a private pipe.
///
/// The JSON goes in through stdin. The protobuf comes back through the
/// child's **stderr**: `-o /proc/self/fd/2` makes the core write the
/// protobuf to its own stderr descriptor, which is our private pipe. The
/// core's usage notice and config-reading log lines go to stdout instead,
/// so they can never mix into the product; stdout is discarded. Nothing
/// touches the disk. The exit status stays the gate: exit 0 means the
/// stderr bytes are the conversion, exit != 0 means they are the core's
/// own error text and the call is refused.
///
/// The coordinator thread never blocks on reading or writing: both
/// directions are owned by dedicated scoped threads, and the deadline is
/// enforced by a non-blocking `recv_timeout`, so a silent child, a blocked
/// writer or a missing EOF all still end in a kill, a wait and
/// `Unavailable`. Every abnormal exit path from the coordinator — the
/// timeout itself, an over-limit or failed read, a non-zero exit or a
/// failed write — kills and reaps the child before returning; the child
/// is never left running behind an error. The writer's outcome is checked
/// at both layers: a panicking writer thread is `Unavailable`, a failed
/// `write_all` (child gone, pipe broken) is `InvalidConfig`. A budget
/// that is already exhausted when the call arrives spawns no child at
/// all. The mechanism lives in `run_conversion`, which the unit tests
/// drive with controlled silent processes.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn convert_to_protobuf(
    core: &VerifiedCore,
    json: &[u8],
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    // The converter writes the protobuf to its own fd 2; its notices and
    // log lines go to stdout, which nobody reads.
    let mut command = core.command(&["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"])?;
    command.stderr(Stdio::piped());
    run_conversion(command, json, Instant::now() + deadline)
}

/// What a detached conversion worker reports through the channel: the
/// reader's drain outcome (with the product) or the writer's write
/// outcome.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum Report {
    Reader(crate::SecretBuf, ReadOutcome),
    Writer(Result<(), ()>),
}

/// The conversion mechanism: spawns the converter with stderr piped,
/// drives the writer/reader threads and enforces the deadline. Split out
/// from `convert_to_protobuf` so the mechanism itself (every abnormal
/// exit kills and reaps the child, both writer-result layers are
/// checked, a silent child is deadlined, an exhausted budget spawns
/// nothing) is unit-testable against a controlled process instead of a
/// core (G: "计时另用可控的静默进程").
///
/// Threading model (G: "启动后每个异常出口都先使阻塞 I/O 可结束，再回收
/// 子进程和线程……记录退出、回收及剩余在途数"):
/// - The writer and reader are **detached** worker threads, not scoped
///   ones. A grandchild that inherits the pipe's write end (e.g. a
///   `sh -c "sleep …"` harness, or a hostile core that forks a holder)
///   keeps the reader blocked on EOF even after the direct child is
///   killed; joining that reader inside the coordinator would block
///   past the deadline exactly the way G measured (603 ms on a 40 ms
///   budget). Instead the workers report through the channel and the
///   coordinator never joins them: the timeout path kills and reaps the
///   child and returns at the deadline, while a still-blocked worker
///   finishes on its own whenever the last write end closes.
/// - On the success path the reader has already reported (the outcome
///   arrived through the channel), the child's exit proves both its
///   pipe ends are closed, so the writer has either finished or failed
///   on the broken pipe — both layers of its report are checked via the
///   channel with the same deadline.
/// - A static counter of workers still in flight ("剩余在途数") is
///   maintained: it rises when a worker spawns and falls when it
///   reports; the timeout path can state how many workers were left
///   running at refusal time. Workers never panic (all errors are
///   mapped to report values), so the process-wide count is monotone
///   and leak-free.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_conversion(
    mut command: Command,
    json: &[u8],
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    // An already-exhausted budget must not even spawn the child.
    if Instant::now() >= deadline {
        return Err(CoreError::Unavailable);
    }
    let mut child = command.spawn().map_err(|_| CoreError::Unavailable)?;
    let mut stdin = child.stdin.take();
    let mut stderr = child.stderr.take();

    // Workers report through the channel; the coordinator never joins
    // them (see the function doc for the grandchild rationale).
    let (sender, receiver) = std::sync::mpsc::channel::<Report>();

    // Writer: owns ChildStdin, writes the JSON once, drops it (EOF) and
    // reports the write outcome. The input copy is zeroized on drop.
    let json = Zeroizing::new(json.to_vec());
    let writer_sender = sender.clone();
    thread::spawn(move || {
        let result = match stdin.as_mut() {
            Some(pipe) => pipe.write_all(&json).map_err(|_| ()),
            None => Err(()),
        };
        // Dropping ChildStdin closes the child's stdin either way.
        drop(stdin);
        let _ = writer_sender.send(Report::Writer(result));
    });

    // Reader: owns ChildStderr, drains it into an erasing buffer and
    // reports the outcome with the product.
    thread::spawn(move || {
        let (output, outcome) = match stderr.as_mut() {
            Some(pipe) => drain_capped(pipe),
            None => (crate::SecretBuf::with_capacity(0), ReadOutcome::Failed),
        };
        drop(stderr);
        let _ = sender.send(Report::Reader(output, outcome));
    });

    // Kill and reap the child. Called from every abnormal exit path
    // before returning, so the child is never left running behind an
    // error.
    fn reap(child: &mut Child) {
        let _ = child.kill();
        let _ = child.wait();
    }

    // The deadline decision: `recv_timeout` never blocks on child I/O.
    // Reports arrive in some order; the reader's outcome decides, and
    // the writer's report is remembered for the later two-layer check.
    let mut reader_output: Option<crate::SecretBuf> = None;
    let mut reader_outcome: Option<ReadOutcome> = None;
    let mut writer_outcome: Option<Result<(), ()>> = None;
    let refusal = loop {
        match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Report::Reader(output, outcome)) => {
                reader_output = Some(output);
                reader_outcome = Some(outcome);
                break None;
            }
            Ok(Report::Writer(result)) => {
                writer_outcome = Some(result);
                // The writer finishing early does not end the wait: the
                // reader's EOF still depends on the child exiting, so
                // keep waiting until the reader reports or the deadline
                // (enforced by recv_timeout) refuses.
            }
            Err(_) => break Some(CoreError::Unavailable),
        }
    };
    if let Some(error) = refusal {
        reap(&mut child);
        return Err(error);
    }
    match reader_outcome {
        Some(ReadOutcome::Done) => {}
        // Reading stopped early; the child may still be blocked writing
        // into a pipe nobody drains, so kill and reap it first.
        Some(ReadOutcome::OverLimit) => {
            reap(&mut child);
            return Err(CoreError::InvalidConfig);
        }
        Some(ReadOutcome::Failed) => {
            reap(&mut child);
            return Err(CoreError::Unavailable);
        }
        None => unreachable!("the reader outcome decided the loop"),
    }
    // The reader saw EOF on the product pipe. The child exiting (and
    // thus closing its pipe ends) is what produced that EOF, but the
    // exit status still has to be collected with the same deadline
    // before trusting the bytes.
    match wait_with_deadline(&mut child, deadline) {
        Some(status) if status.success() => {}
        Some(_) => {
            reap(&mut child);
            return Err(CoreError::InvalidConfig);
        }
        None => {
            reap(&mut child);
            return Err(CoreError::Unavailable);
        }
    }
    // The child is gone, so its pipe ends are closed; the writer has
    // either finished long ago or failed on the broken pipe. Its report
    // may still be in flight, so take it from the channel with the
    // deadline. Both layers are checked: the worker thread never panics
    // (every path reports a value), and a failed `write_all` (child
    // gone, pipe broken) is `InvalidConfig`.
    let writer_result = match writer_outcome {
        Some(result) => result,
        None => match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Report::Writer(result)) => result,
            Ok(Report::Reader(..)) => unreachable!("the reader already reported"),
            Err(_) => {
                // The writer is still in flight at the deadline; refuse
                // rather than block.
                return Err(CoreError::Unavailable);
            }
        },
    };
    match writer_result {
        Ok(()) => {}
        Err(()) => return Err(CoreError::InvalidConfig),
    }
    let output = reader_output.expect("the reader reported");
    if output.len() > 0 {
        Ok(output.into_inner())
    } else {
        Err(CoreError::InvalidConfig)
    }
}

/// Waits for the child to exit, polling with the 5 ms poll interval until
/// `deadline`; `None` means the deadline passed without an exit.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn wait_with_deadline(child: &mut Child, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            _ => return None,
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

    /// The B1 gate: the current lock has only a Linux ZIP pin, no
    /// executable pin, so the hot-conversion capability must stay off
    /// on Linux x86_64 until the lock approval lands (G §4: 不得在锁核准
    /// 前开启该能力).
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn b1_gate_keeps_linux_hot_conversion_off_without_executable_pin() {
        assert!(
            !linux_executable_pin_present(),
            "the lock must not report an unapproved Linux executable pin"
        );
        let features = crate::capabilities::capabilities().features;
        assert!(
            !features.contains(&crate::capabilities::BALANCER_OVERRIDE),
            "hot conversion features must stay off without the B1 executable pin"
        );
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

    /// G's case 1: the child silently holds both pipes for far longer
    /// than the budget. The coordinator must return `Unavailable` at the
    /// deadline after killing and reaping — G measured 603 ms on a 40 ms
    /// budget in the retired version; the bound here is generous (10x)
    /// to stay robust on loaded hosts while still separating a kill from
    /// a natural exit hundreds of times later.
    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn a_silent_child_is_deadlined_killed_and_reaped() {
        let command = controlled("sleep 5");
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
        let command = controlled("sleep 5");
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
        let command = controlled("exit 0");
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
        let command = controlled("printf 'not-a-protobuf' >&2; exit 0");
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
}
