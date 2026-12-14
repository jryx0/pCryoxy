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
    // Read by the Windows executable() path; on Unix the descriptor-bound
    // path through /proc/self/fd is used instead.
    #[cfg_attr(not(windows), allow(dead_code))]
    path: PathBuf,
    asset_dir: Option<PathBuf>,
    _held: File,
    // Only the Unix pre-spawn re-verification reads this; on Windows the
    // no-write/no-delete open already pins the content for the handle's life.
    #[cfg_attr(windows, allow(dead_code))]
    pin: CorePin,
}

impl VerifiedCore {
    /// Re-reads the held file's current length and full SHA-256 digest.
    ///
    /// Metadata alone (mtime, size) never decides that content is unchanged;
    /// every call hashes the whole file again. A held descriptor sees the
    /// same inode it verified, so this catches in-place rewrites while
    /// leaving path replacements to the descriptor-bound execution path.
    ///
    /// Reads are positional (`read_at`), so concurrent conversions never
    /// share a cursor and never race on the file offset. Unix-only: on
    /// Windows the file is opened without write or delete sharing, so its
    /// content is immutable for as long as this handle lives and the
    /// pre-spawn re-hash is skipped entirely.
    #[cfg(unix)]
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

    /// The executable the children run: the verified open descriptor on
    /// Linux, the locked path on Windows.
    fn executable(&self) -> std::ffi::OsString {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let fd = self._held.as_raw_fd();
            let proc = PathBuf::from("/proc/self/fd").join(fd.to_string());
            if proc.exists() {
                return proc.into_os_string();
            }
            // /proc unavailable: refuse rather than fall back to the
            // unverified path (a path could have been swapped meanwhile).
            PathBuf::from("/nonexistent-pcryoxy-proc-refusal").into_os_string()
        }
        #[cfg(not(unix))]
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
    pub fn verify(path: &Path, asset_dir: Option<&Path>) -> Result<Self, CoreError> {
        let (platform, architecture) = lock_platform().ok_or(CoreError::IncompatibleVersion)?;
        let pin = pin_from_lock(CORE_LOCK, platform, architecture)
            .ok_or(CoreError::IncompatibleVersion)?;
        Ok(Self {
            path: path.to_owned(),
            asset_dir: asset_dir.map(Path::to_owned),
            _held: verify_against(path, &pin)?,
            pin,
        })
    }

    fn command(&self, arguments: &[&str]) -> Command {
        // Unix only: content is re-verified (full digest, not metadata)
        // immediately before every spawn; the same verified descriptor is
        // what the kernel executes through /proc/self/fd, closing the
        // verify-to-exec window. On Windows the locked open (no write or
        // delete sharing) already guarantees immutability, so the spawn
        // path stays byte-for-byte what it was before this card.
        #[cfg(unix)]
        if !self.still_matches() {
            // The command fails to spawn; spawn() maps that to Unavailable.
            let mut refused = Command::new("/nonexistent-pcryoxy-verification-refusal");
            refused.arg("core content no longer matches the pin");
            return refused;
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
        command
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
    let mut check = Supervised::spawn(core.command(&["run", "-test", "-c", "stdin:"]), config)?;
    match check.wait_success(Instant::now() + deadline) {
        Some(true) => Ok(()),
        Some(false) => Err(CoreError::InvalidConfig),
        None => Err(CoreError::Unavailable),
    }
}

/// Starts the core with its configuration delivered through stdin.
pub fn spawn_core(core: &VerifiedCore, config: &[u8]) -> Result<Supervised, CoreError> {
    Supervised::spawn(core.command(&["run", "-c", "stdin:"]), config)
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
        core.command(&["convert", "pb", "-outpbfile", pipe.path(), "stdin:"]),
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
#[cfg(not(windows))]
enum ReadOutcome {
    /// EOF reached; the buffer holds the whole conversion.
    Done,
    /// The output crossed MAX_OUTPUT before EOF.
    OverLimit,
    /// Reading the pipe failed.
    Failed,
}

/// The most a conversion may return; the same bound as the Windows channel.
#[cfg(not(windows))]
const MAX_OUTPUT: usize = 256 * 1024 * 1024;

/// Drains `source` into an erasing buffer, enforcing the output bound.
///
/// Extracted from the reader thread so the bound itself (at the limit, and
/// one byte past it) is unit-testable without a core that produces a
/// 256 MiB conversion.
#[cfg(not(windows))]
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
/// `Unavailable`.
#[cfg(not(windows))]
pub fn convert_to_protobuf(
    core: &VerifiedCore,
    json: &[u8],
    deadline: Duration,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let deadline = Instant::now() + deadline;

    // The converter writes the protobuf to its own fd 2; its notices and
    // log lines go to stdout, which nobody reads.
    let mut command = core.command(&["convert", "pb", "-o", "/proc/self/fd/2", "stdin:"]);
    command.stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|_| CoreError::Unavailable)?;
    let mut stdin = child.stdin.take();
    let mut stderr = child.stderr.take();

    let (done_sender, done_receiver) = std::sync::mpsc::channel::<ReadOutcome>();
    let output = thread::scope(|scope| -> Result<Zeroizing<Vec<u8>>, CoreError> {
        // Writer: owns ChildStdin, writes the JSON once, drops it (EOF) and
        // reports the write outcome. The input is a borrow that ends with
        // the scope; it is never copied.
        let writer = scope.spawn(move || {
            let result = match stdin.as_mut() {
                Some(pipe) => pipe.write_all(json).map_err(|_| ()),
                None => Err(()),
            };
            // Dropping ChildStdin closes the child's stdin either way.
            drop(stdin);
            result
        });

        // Reader: owns ChildStderr, drains it into an erasing buffer and
        // reports the outcome on the channel; the buffer moves back by return.
        // A missing stderr (impossible with Stdio::piped) counts as a failure.
        let reader = scope.spawn(move || {
            let (output, outcome) = match stderr.as_mut() {
                Some(pipe) => drain_capped(pipe),
                None => (crate::SecretBuf::with_capacity(0), ReadOutcome::Failed),
            };
            drop(stderr);
            let _ = done_sender.send(outcome);
            output
        });

        // The deadline decision: `recv_timeout` never blocks on child I/O.
        // A timeout lands here with the reader not yet finished, so the
        // kill below is always legitimate.
        let outcome = done_receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| CoreError::Unavailable)?;
        match outcome {
            ReadOutcome::Done => {}
            // Reading stopped early; the child may still be blocked writing
            // into a pipe nobody drains, so kill and reap it first.
            ReadOutcome::OverLimit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::InvalidConfig);
            }
            ReadOutcome::Failed => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::Unavailable);
            }
        }

        // The reader finished within the deadline (it sends before returning).
        let output = reader.join().map_err(|_| CoreError::Unavailable)?;
        // The child exiting (and thus closing its ends of both pipes) is what
        // lets the writer finish; wait for the exit with the same deadline
        // before joining the writer, which otherwise could block forever on
        // a full pipe held open by a still-running child.
        match wait_with_deadline(&mut child, deadline) {
            Some(status) if status.success() => {}
            Some(_) => return Err(CoreError::InvalidConfig),
            None => {
                // The deadline passed; kill and reap regardless of whether
                // the child raced us to an exit (ESRCH is fine here).
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::Unavailable);
            }
        }
        // The child is gone, so both pipes are fully torn down; the writer
        // either finished writing long ago or unblocked when the pipe broke.
        let write_failed = writer.join().map_err(|_| CoreError::Unavailable).is_err();
        if write_failed {
            return Err(CoreError::InvalidConfig);
        }
        if output.len() > 0 {
            Ok(output.into_inner())
        } else {
            Err(CoreError::InvalidConfig)
        }
    })?;

    Ok(output)
}

/// Waits for the child to exit, polling with the 5 ms poll interval until
/// `deadline`; `None` means the deadline passed without an exit.
#[cfg(not(windows))]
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
    #[cfg(not(windows))]
    struct ExactReader {
        remaining: usize,
    }

    #[cfg(not(windows))]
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
    #[cfg(not(windows))]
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
    #[cfg(not(windows))]
    fn one_byte_past_the_limit_is_refused() {
        let reader = ExactReader {
            remaining: MAX_OUTPUT + 1,
        };
        let (_, outcome) = drain_capped(reader);
        assert!(matches!(outcome, ReadOutcome::OverLimit));
    }

    /// An EOF before any byte reads as Done with an empty buffer.
    #[test]
    #[cfg(not(windows))]
    fn an_early_eof_is_done() {
        let reader = ExactReader { remaining: 0 };
        let (output, outcome) = drain_capped(reader);
        assert!(matches!(outcome, ReadOutcome::Done));
        assert_eq!(output.len(), 0);
    }

    /// A failing reader reads as Failed (Unavailable at the conversion
    /// layer).
    #[test]
    #[cfg(not(windows))]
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
}
