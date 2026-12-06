use super::*;
use crate::windows::Windows;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, Command};
use std::sync::{OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

const TEST_CREDENTIAL_PREFIX: &str = "pCryoxy/pc03-test/";

const NATIVE_FIXTURE_LOCK: &str = "pc03-native-fixture.lock";

fn local_app_data() -> io::Result<PathBuf> {
    use windows_sys::Win32::Foundation::MAX_PATH;

    const CSIDL_LOCAL_APPDATA: i32 = 0x001c;
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetFolderPathW(
            window: *mut std::ffi::c_void,
            folder: i32,
            token: *mut std::ffi::c_void,
            flags: u32,
            path: *mut u16,
        ) -> i32;
    }

    // Resolve the current user's known folder, not a process-specific environment variable.
    let mut path = [0; MAX_PATH as usize];
    let result = unsafe {
        SHGetFolderPathW(
            std::ptr::null_mut(),
            CSIDL_LOCAL_APPDATA,
            std::ptr::null_mut(),
            0,
            path.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::other(format!(
            "LocalAppData HRESULT {result:#x}"
        )));
    }
    let end = path.iter().position(|&unit| unit == 0).unwrap();
    Ok(std::ffi::OsString::from_wide(&path[..end]).into())
}

struct NativeFixtureLock {
    file: File,
    _directories: Vec<File>,
}

fn checked_fixture_handle(file: File, directory: bool) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe native fixture lock path",
        ));
    }
    Ok(file)
}

fn open_native_fixture_lock(directory: &Path) -> io::Result<NativeFixtureLock> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    if !directory.is_absolute()
        || !matches!(directory.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        || directory
            .components()
            .any(|part| part == Component::ParentDir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native fixture lock requires a local absolute path",
        ));
    }

    // Pin each checked ancestor without delete sharing before opening its child.
    let ancestors: Vec<_> = directory.ancestors().collect();
    let mut directories = Vec::with_capacity(ancestors.len());
    for &path in ancestors.iter().rev() {
        if path == directory {
            match std::fs::create_dir(path) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        directories.push(checked_fixture_handle(handle, true)?);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(directory.join(NATIVE_FIXTURE_LOCK))?;
    Ok(NativeFixtureLock {
        file: checked_fixture_handle(file, false)?,
        _directories: directories,
    })
}

static NATIVE_FIXTURE_PROCESS_LOCK: OnceLock<NativeFixtureLock> = OnceLock::new();
static NATIVE_FIXTURE_TEST_LOCK: RwLock<()> = RwLock::new(());

fn lock_native_fixture_process() {
    // The Credential Manager mutex only coordinates threads. Retain the file lock
    // and its checked ancestor handles until Windows closes them on process exit.
    NATIVE_FIXTURE_PROCESS_LOCK.get_or_init(|| {
        let directory = local_app_data().expect("resolve LocalAppData for test fixture lock");
        let lock = open_native_fixture_lock(&directory.join("pCryoxy-tests"))
            .expect("open safe native fixture lock");
        lock.file
            .lock()
            .expect("lock native fixtures for this process");
        lock
    });
}

fn native_fixture_read_guard() -> RwLockReadGuard<'static, ()> {
    lock_native_fixture_process();
    NATIVE_FIXTURE_TEST_LOCK
        .read()
        .unwrap_or_else(PoisonError::into_inner)
}

fn native_fixture_write_guard() -> RwLockWriteGuard<'static, ()> {
    lock_native_fixture_process();
    // The lock protects no data that needs recovery after a test panic.
    NATIVE_FIXTURE_TEST_LOCK
        .write()
        .unwrap_or_else(PoisonError::into_inner)
}

#[test]
#[ignore = "manual cross-worktree lock probe; does not access credentials"]
fn native_fixture_lock_probe() {
    use std::io::Write;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let mode = std::env::var("PC03_FIXTURE_LOCK_MODE").expect("probe mode");
    if mode == "reject-path" {
        let path = std::env::var_os("PC03_FIXTURE_LOCK_REJECT_ROOT").expect("unsafe probe path");
        let error = open_native_fixture_lock(Path::new(&path))
            .err()
            .expect("unsafe lock path accepted");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        println!("pc03-lock rejected ({error})");
        return;
    }
    let event = |action, owner| {
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        println!("pc03-lock {action} {owner} {}", time.as_millis());
        io::stdout().flush().unwrap();
    };
    if mode == "local-shared" {
        std::thread::scope(|scope| {
            let _first = native_fixture_read_guard();
            event("acquire", "reader-a");
            scope
                .spawn(|| {
                    let _second = native_fixture_read_guard();
                    event("acquire", "reader-b");
                    std::thread::sleep(Duration::from_millis(50));
                    event("release", "reader-b");
                })
                .join()
                .unwrap();
            event("release", "reader-a");
        });
        return;
    }
    assert_eq!(
        mode, "exclusive",
        "expected exclusive, local-shared or reject-path"
    );
    let seconds = std::env::var("PC03_FIXTURE_LOCK_SECONDS")
        .expect("hold duration in seconds")
        .parse()
        .unwrap();
    event("wait", "exclusive");
    lock_native_fixture_process();
    event("acquire", "exclusive");
    std::thread::sleep(Duration::from_secs(seconds));
    event("exit", "exclusive");
}

fn test_credential_targets(prefix: &str) -> Vec<Vec<u16>> {
    use windows_sys::Win32::{
        Foundation::{ERROR_NOT_FOUND, GetLastError},
        Security::Credentials::*,
    };
    let mut count = 0u32;
    let mut credentials = std::ptr::null_mut();
    unsafe {
        let filter: Vec<_> = format!("{prefix}*").encode_utf16().chain([0]).collect();
        if CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut credentials) == 0 {
            let error = GetLastError();
            if error == ERROR_NOT_FOUND {
                return Vec::new();
            }
            panic!("pc03-w4 credential enumeration failed: {error}");
        }
        let entries = if count == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(credentials, count as usize)
        };
        let targets = entries
            .iter()
            .filter_map(|entry| {
                if entry.is_null() {
                    return None;
                }
                let target = (*(*entry)).TargetName;
                if target.is_null() {
                    crate::windows::clear_credential_blob(&*(*entry));
                    return None;
                }
                let mut length = 0;
                while *target.add(length) != 0 {
                    length += 1;
                }
                let text = String::from_utf16_lossy(std::slice::from_raw_parts(target, length));
                crate::windows::clear_credential_blob(&*(*entry));
                text.starts_with(prefix)
                    .then(|| text.encode_utf16().chain([0]).collect())
            })
            .collect::<Vec<Vec<u16>>>();
        if !credentials.is_null() {
            CredFree(credentials.cast());
        }
        targets
    }
}

fn cleanup_test_credential_prefix_locked(prefix: &str) {
    let targets = test_credential_targets(prefix);
    for target in targets {
        let result = crate::windows::delete_test_credential(&target);
        assert!(
            result.is_ok() || result == Err(windows_sys::Win32::Foundation::ERROR_NOT_FOUND),
            "test credential cleanup failed: {result:?}"
        );
    }
}

fn assert_test_credential_prefix_empty_locked(prefix: &str) {
    let remaining = test_credential_targets(prefix);
    assert!(
        remaining.is_empty(),
        "test credential prefix has {} residual entries",
        remaining.len()
    );
}

struct TestCredentialPrefixGuard {
    _lock: RwLockWriteGuard<'static, ()>,
    prefix: &'static str,
}

impl TestCredentialPrefixGuard {
    fn new(prefix: &'static str) -> Self {
        let lock = native_fixture_write_guard();
        cleanup_test_credential_prefix_locked(prefix);
        assert_test_credential_prefix_empty_locked(prefix);
        Self {
            _lock: lock,
            prefix,
        }
    }
}

impl Drop for TestCredentialPrefixGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cleanup_test_credential_prefix_locked(self.prefix);
                assert_test_credential_prefix_empty_locked(self.prefix);
            }));
            if cleanup.is_err() {
                eprintln!("pc03-test credential-prefix cleanup incomplete during panic");
            }
        } else {
            cleanup_test_credential_prefix_locked(self.prefix);
            assert_test_credential_prefix_empty_locked(self.prefix);
        }
    }
}

struct Fixture<Guard = RwLockReadGuard<'static, ()>> {
    root: PathBuf,
    prefix: String,
    backend: Option<Windows>,
    _fixture_guard: Guard,
}
impl Fixture {
    fn new() -> Self {
        Self::new_with_guard(TEST_CREDENTIAL_PREFIX, native_fixture_read_guard())
    }
}
impl Fixture<()> {
    // The caller or the spawning test already holds the fixture guard.
    fn new_under_fixture_guard(prefix: &str) -> Self {
        Self::new_with_guard(prefix, ())
    }
}
impl<Guard> Fixture<Guard> {
    fn new_with_guard(prefix: &str, fixture_guard: Guard) -> Self {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).unwrap();
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("pc03-test-{}", VaultVersion(id).name()));
        let backend = Windows::initialize_test_with_prefix(&root, prefix).unwrap();
        Self {
            root,
            prefix: prefix.to_owned(),
            backend: Some(backend),
            _fixture_guard: fixture_guard,
        }
    }
    fn vault(&self) -> Vault {
        Vault::empty(Windows::open_test_with_prefix(&self.root, &self.prefix).unwrap())
    }
}
impl<Guard> Drop for Fixture<Guard> {
    fn drop(&mut self) {
        let key_cleanup = if let Some(backend) = self.backend.take() {
            let result = backend.remove_test_key();
            drop(backend);
            result
        } else {
            Ok(())
        };
        if key_cleanup.is_err() {
            if std::thread::panicking() {
                eprintln!("pc03-test key cleanup failed; owned fixture retained");
                return;
            }
            panic!("pc03-test key cleanup failed; owned fixture retained");
        }
        let file_cleanup = std::fs::remove_dir_all(&self.root);
        if std::thread::panicking() {
            if file_cleanup.is_err() {
                eprintln!("pc03-test owned fixture cleanup incomplete");
            }
        } else {
            assert!(file_cleanup.is_ok(), "owned fixture cleanup failed");
        }
    }
}

#[test]
fn native_create_delete_distinct_targets_keep_new_credentials() {
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    let _test_guard = native_fixture_write_guard();
    cleanup_test_credential_prefix_locked("pCryoxy/pc03-w4-native/");
    struct NativeFixture(Vec<u16>, std::sync::atomic::AtomicBool);
    impl NativeFixture {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).unwrap();
            let text = format!("pCryoxy/pc03-w4-native/{}", VaultVersion(random).name());
            Self(
                text.encode_utf16().chain([0]).collect(),
                std::sync::atomic::AtomicBool::new(false),
            )
        }
        fn create(&self) -> Result<(), u32> {
            assert_eq!(self.read_once(), Err(ERROR_NOT_FOUND));
            self.1.store(true, std::sync::atomic::Ordering::Relaxed);
            let key = zeroize::Zeroizing::new([81u8; 64]);
            crate::windows::write_test_credential(&self.0, key.as_ref())
        }
        fn read(&self) -> Result<(), u32> {
            crate::windows::read_test_credential(&self.0)
        }
        fn read_once(&self) -> Result<(), u32> {
            crate::windows::read_test_credential_once(&self.0)
        }
        fn delete(&self) -> Result<(), u32> {
            match crate::windows::delete_test_credential(&self.0) {
                Err(ERROR_NOT_FOUND) => Ok(()),
                result => result,
            }
        }
    }
    impl Drop for NativeFixture {
        fn drop(&mut self) {
            if self.1.load(std::sync::atomic::Ordering::Relaxed)
                && let Err(error) = self.delete()
            {
                if std::thread::panicking() {
                    eprintln!("pc03-native credential cleanup failed during panic: {error}");
                } else {
                    panic!("pc03-native credential cleanup failed: {error}");
                }
            }
        }
    }
    let mut sequential = Vec::new();
    for i in 0..16 {
        let item = NativeFixture::new();
        if let Err(code) = item.create() {
            eprintln!("pc03-native sequential-create index={i} error={code}");
            if i == 0 && code == 8 {
                eprintln!("ENV_BLOCKED: credential quota");
                return;
            }
            panic!("pc03-native sequential create failed: index={i} error={code}");
        }
        sequential.push(item);
    }
    let sequential_count = sequential.len();
    drop(sequential);
    assert_eq!(sequential_count, 16, "native serial capacity");
    for round in 0..24 {
        let old: Vec<_> = (0..4)
            .map(|_| {
                let item = NativeFixture::new();
                assert_eq!(item.read(), Err(ERROR_NOT_FOUND));
                item.create().unwrap();
                item
            })
            .collect();
        let new: Vec<_> = (0..4).map(|_| NativeFixture::new()).collect();
        for item in &new {
            assert_eq!(item.read(), Err(ERROR_NOT_FOUND));
        }
        let gate = std::sync::Barrier::new(8);
        #[derive(Debug)]
        enum Operation {
            Delete(Result<(), u32>),
            CreateRead {
                write: Result<(), u32>,
                immediate: Option<Result<(), u32>>,
                delayed: Option<Result<(), u32>>,
                verified: Option<Result<(), u32>>,
            },
        }
        let results: Vec<_> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for item in &old {
                handles.push(scope.spawn(|| {
                    gate.wait();
                    Operation::Delete(item.delete())
                }));
            }
            for item in &new {
                handles.push(scope.spawn(|| {
                    gate.wait();
                    let write = item.create();
                    let immediate = write.as_ref().ok().map(|_| item.read_once());
                    let delayed = if immediate == Some(Err(ERROR_NOT_FOUND)) {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        Some(item.read_once())
                    } else {
                        None
                    };
                    let verified = write.as_ref().ok().map(|_| item.read());
                    Operation::CreateRead {
                        write,
                        immediate,
                        delayed,
                        verified,
                    }
                }));
            }
            handles.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let after_join: Vec<_> = new.iter().map(NativeFixture::read_once).collect();
        let after_join_delayed = if after_join.contains(&Err(ERROR_NOT_FOUND)) {
            std::thread::sleep(std::time::Duration::from_millis(100));
            after_join
                .iter()
                .zip(&new)
                .map(|(result, item)| {
                    if *result == Err(ERROR_NOT_FOUND) {
                        item.read()
                    } else {
                        *result
                    }
                })
                .collect::<Vec<_>>()
        } else {
            after_join.clone()
        };
        let after_join_verified: Vec<_> = new.iter().map(NativeFixture::read).collect();
        let saw_not_found = after_join.contains(&Err(ERROR_NOT_FOUND))
            || results.iter().any(|operation| {
                matches!(
                    operation,
                    Operation::CreateRead {
                        immediate: Some(Err(ERROR_NOT_FOUND)),
                        ..
                    }
                )
            });
        if saw_not_found {
            let recovered = after_join
                .iter()
                .zip(&after_join_delayed)
                .any(|(before, after)| *before == Err(ERROR_NOT_FOUND) && after.is_ok())
                || results.iter().any(|operation| {
                    matches!(
                        operation,
                        Operation::CreateRead {
                            delayed: Some(Ok(())),
                            ..
                        }
                    )
                })
                || after_join_verified.iter().all(Result::is_ok);
            eprintln!(
                "pc03-w4 diagnosis round={round} classification={} operations={results:?} after_join={after_join:?} after_join_delayed={after_join_delayed:?} after_join_verified={after_join_verified:?}",
                if recovered {
                    "temporary-read-absence"
                } else {
                    "write-not-retained"
                }
            );
        }
        for (i, operation) in results.iter().enumerate() {
            match operation {
                Operation::Delete(result) => {
                    assert_eq!(*result, Ok(()), "native round={round} operation={i}");
                }
                Operation::CreateRead {
                    write,
                    immediate,
                    verified,
                    ..
                } => {
                    assert_eq!(*write, Ok(()), "native round={round} operation={i} write");
                    assert_eq!(
                        *immediate,
                        Some(Ok(())),
                        "native round={round} operation={i} immediate read"
                    );
                    assert_eq!(
                        *verified,
                        Some(Ok(())),
                        "native round={round} operation={i} verified read"
                    );
                }
            }
        }
        for (i, result) in after_join_verified.iter().enumerate() {
            assert_eq!(*result, Ok(()), "native round={round} retained={i}");
        }
    }
}

#[test]
fn concurrent_distinct_provisioning_preserves_all_live_keys() {
    // Retain the read guard here rather than moving it in the returned fixtures.
    let _guard = native_fixture_read_guard();
    for round in 0..8 {
        let barrier = std::sync::Barrier::new(8);
        let fixtures: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        Fixture::new_under_fixture_guard(TEST_CREDENTIAL_PREFIX)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        for fixture in &fixtures {
            assert!(Windows::open(&fixture.root).is_ok(), "round={round}");
        }
    }
}

struct FixtureChild(Child);

impl FixtureChild {
    fn send(&mut self, signal: &[u8]) {
        use std::io::Write;
        self.0.stdin.as_mut().unwrap().write_all(signal).unwrap();
    }
}

impl Drop for FixtureChild {
    fn drop(&mut self) {
        if !self.0.try_wait().is_ok_and(|status| status.is_some()) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn cross_process_fixtures() -> Vec<Fixture<()>> {
    (0..8)
        .map(|_| Fixture::new_under_fixture_guard(TEST_CREDENTIAL_PREFIX))
        .collect()
}

fn expect_fixture_child_marker(stdout: &mut impl io::BufRead, marker: &str) {
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(
            stdout.read_line(&mut line).unwrap(),
            0,
            "child exited before {marker}"
        );
        if line.trim() == marker {
            return;
        }
    }
}

#[test]
fn actual_cross_process_provisioning_and_commits_survive_test_cleanup() {
    use std::io::BufReader;
    use std::process::Stdio;
    let _prefix_guard = TestCredentialPrefixGuard::new(TEST_CREDENTIAL_PREFIX);
    let fixture = Fixture::new_under_fixture_guard(TEST_CREDENTIAL_PREFIX);
    let mut vault = fixture.vault();
    let id = vault.put(&vec![81; 4097]).unwrap();
    let version = vault.commit_staged().unwrap();
    let local_fixtures = cross_process_fixtures();
    // Reap children before prefix cleanup on unwind. Provision and delete keys
    // one process at a time, but let the vault commit phases overlap.
    let mut children = Vec::new();
    for _ in 0..3 {
        let mut child = FixtureChild(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::concurrent_process_child",
                    "--ignored",
                    "--nocapture",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stdout = BufReader::new(child.0.stdout.take().unwrap());
        child.send(b"prepare\n");
        expect_fixture_child_marker(&mut stdout, "pc03-process-ready");
        children.push((child, stdout));
    }
    for (child, _) in &mut children {
        child.send(b"go\n");
    }
    let work = (|| {
        for local in &local_fixtures {
            let mut candidate = local.vault();
            let entry = candidate.put(&vec![81; 4097])?;
            let committed = candidate.commit_staged()?;
            let reopened = Vault::reopen(Windows::open(&local.root)?, committed)?;
            assert!(reopened.with_secret(entry, |s| s == vec![81; 4097])?);
            assert!(vault.with_secret(id, |s| s == vec![81; 4097])?);
        }
        Ok::<(), StoreError>(())
    })();
    for (_, stdout) in &mut children {
        expect_fixture_child_marker(stdout, "pc03-process-verified");
    }
    for (mut child, mut stdout) in children {
        child.send(b"cleanup\n");
        io::copy(&mut stdout, &mut io::sink()).unwrap();
        let status = child.0.wait().unwrap();
        assert!(status.success(), "child status: {status}");
    }
    assert_eq!(work, Ok(()));
    let reopened = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
    assert!(reopened.with_secret(id, |s| s == vec![81; 4097]).unwrap());
}

#[test]
#[ignore = "spawned and joined by the cross-process parent"]
fn concurrent_process_child() {
    use std::io::Write;
    // The parent holds both the process lock and the prefix guard while it waits.
    // Taking the process lock here would deadlock the parent and child.
    let expect_signal = |expected| {
        let mut signal = String::new();
        std::io::stdin().read_line(&mut signal).unwrap();
        assert_eq!(signal, expected);
    };
    expect_signal("prepare\n");
    let fixtures = cross_process_fixtures();
    println!("pc03-process-ready");
    std::io::stdout().flush().unwrap();
    expect_signal("go\n");
    for fixture in &fixtures {
        let mut vault = fixture.vault();
        let id = vault.put(&vec![81; 4097]).unwrap();
        let version = vault.commit_staged().unwrap();
        drop(vault);
        let reopened = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
        assert!(reopened.with_secret(id, |s| s == vec![81; 4097]).unwrap());
    }
    println!("pc03-process-verified");
    std::io::stdout().flush().unwrap();
    expect_signal("cleanup\n");
}

#[test]
fn actual_windows_large_secret_restart_hmac_and_staging() {
    let fixture = Fixture::new();
    let value = vec![b'Q'; 4097];
    let mut vault = fixture.vault();
    let before = vault.credential_id(&value).unwrap();
    let id = vault.put(&value).unwrap();
    assert!(vault.with_secret(id, |s| s == value).unwrap());
    let cancelled = vault.put(b"cancelled").unwrap();
    vault.delete_staged(cancelled).unwrap();
    assert_eq!(
        vault.with_secret(cancelled, |_| ()).err(),
        Some(StoreError::NotFound)
    );
    let version = vault.commit_staged().unwrap();
    assert_eq!(vault.delete_staged(id), Err(StoreError::NotFound));
    let bytes = std::fs::read(fixture.root.join(version.name())).unwrap();
    assert!(!bytes.windows(value.len()).any(|w| w == value));
    drop(vault);
    let mut version_text = String::new();
    for byte in version.0 {
        use std::fmt::Write;
        write!(version_text, "{byte:02x}").unwrap();
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::restart_child",
            "--ignored",
            "--nocapture",
        ])
        .env("PC03_TEST_ROOT", &fixture.root)
        .env("PC03_TEST_VERSION", version_text)
        .env("PC03_TEST_REF", id.stored().to_string())
        .output()
        .unwrap();
    if !output.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    }
    assert!(output.status.success(), "child status: {}", output.status);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("pc03-restart-verified")
    );
    let reopened = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
    assert!(before.as_bytes() == reopened.credential_id(&value).unwrap().as_bytes());
    assert!(reopened.with_secret(id, |s| s == value).unwrap());
    assert!(Windows::initialize(&fixture.root).err() == Some(StoreError::AlreadyExists));
}

#[test]
#[ignore = "spawned with isolated assets by the restart test"]
fn restart_child() {
    // This read-only child uses the fixture protected by the waiting parent.
    let root = std::env::var_os("PC03_TEST_ROOT").expect("parent-created test root");
    let text = std::env::var("PC03_TEST_VERSION").unwrap();
    let mut version = [0u8; 16];
    for (i, byte) in version.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    let id = SecretRef::from_stored(std::env::var("PC03_TEST_REF").unwrap().parse().unwrap());
    let vault = Vault::reopen(Windows::open(root).unwrap(), VaultVersion(version)).unwrap();
    assert!(vault.with_secret(id, |s| s == vec![b'Q'; 4097]).unwrap());
    println!("pc03-restart-verified");
}

#[test]
fn missing_master_key_preserves_old_ciphertext_and_does_not_reprovision() {
    let mut fixture = Fixture::new();
    let mut vault = fixture.vault();
    let id = vault.put(b"key-loss-fixture").unwrap();
    let version = vault.commit_staged().unwrap();
    let path = fixture.root.join(version.name());
    let old = std::fs::read(&path).unwrap();
    let backend = fixture.backend.take().unwrap();
    backend.remove_test_key().unwrap();
    drop(backend);
    assert_eq!(
        vault.with_secret(id, |_| ()).err(),
        Some(StoreError::KeyUnavailable)
    );
    assert_eq!(
        vault.put(b"replacement").err(),
        Some(StoreError::KeyUnavailable)
    );
    assert_eq!(
        vault.commit_staged().err(),
        Some(StoreError::KeyUnavailable)
    );
    assert_eq!(
        Windows::open(&fixture.root).err(),
        Some(StoreError::KeyUnavailable)
    );
    assert_eq!(std::fs::read(path).unwrap(), old);
    drop(vault);
}

#[test]
fn restore_version_is_authenticated_and_discards_only_unpublished_state() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    let old_secret = vault.put(b"fixture-old").unwrap();
    let old_version = vault.commit_staged().unwrap();
    let new_secret = vault.put(b"fixture-new").unwrap();
    vault.commit_staged().unwrap();
    let staged = vault.put(b"fixture-staged").unwrap();

    assert!(
        vault
            .restore_version(VaultVersion::from_bytes([0; 16]))
            .is_err()
    );
    assert!(
        vault
            .with_secret(new_secret, |bytes| bytes == b"fixture-new")
            .unwrap()
    );
    vault.restore_version(old_version).unwrap();
    assert!(
        vault
            .with_secret(old_secret, |bytes| bytes == b"fixture-old")
            .unwrap()
    );
    assert!(vault.with_secret(new_secret, |_| ()).is_err());
    assert!(vault.with_secret(staged, |_| ()).is_err());
}

#[test]
fn authenticated_tamper_and_version_substitution_are_rejected() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    let id = vault.put(b"tamper-fixture").unwrap();
    let first = vault.commit_staged().unwrap();
    let old = std::fs::read(fixture.root.join(first.name())).unwrap();
    let second = vault.commit_staged().unwrap();
    std::fs::write(fixture.root.join(second.name()), &old).unwrap();
    assert_eq!(
        Vault::reopen(Windows::open(&fixture.root).unwrap(), second)
            .err()
            .unwrap(),
        StoreError::IntegrityFailed
    );
    let mut corrupt = old.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(fixture.root.join(first.name()), corrupt).unwrap();
    assert_eq!(
        Vault::reopen(Windows::open(&fixture.root).unwrap(), first)
            .err()
            .unwrap(),
        StoreError::IntegrityFailed
    );
    assert!(vault.with_secret(id, |s| s == b"tamper-fixture").unwrap());
}

#[test]
fn token_rotation_publishes_new_token_without_overwriting_previous_version() {
    let fixture = Fixture::new();
    let mut initial = fixture.vault();
    let old_token = initial.put(b"synthetic-old-control-token").unwrap();
    let old_version = initial.commit_staged().unwrap();
    let mut rotated = Vault::empty(Windows::open(&fixture.root).unwrap());
    let new_token = rotated.put(b"synthetic-new-control-token").unwrap();
    let new_version = rotated.commit_staged().unwrap();
    drop(initial);
    drop(rotated);
    let current = Vault::reopen(Windows::open(&fixture.root).unwrap(), new_version).unwrap();
    assert!(
        current
            .with_secret(new_token, |value| value == b"synthetic-new-control-token")
            .unwrap()
    );
    assert_eq!(
        current.with_secret(old_token, |_| ()).err(),
        Some(StoreError::NotFound)
    );
    let previous = Vault::reopen(Windows::open(&fixture.root).unwrap(), old_version).unwrap();
    assert!(
        previous
            .with_secret(old_token, |value| value == b"synthetic-old-control-token")
            .unwrap()
    );
}

#[test]
fn independent_candidates_do_not_overwrite_old_versions() {
    let fixture = Fixture::new();
    let mut initial = fixture.vault();
    let old_id = initial.put(b"old-fixture").unwrap();
    let old = initial.commit_staged().unwrap();
    let mut a = Vault::reopen(Windows::open(&fixture.root).unwrap(), old).unwrap();
    let mut b = Vault::reopen(Windows::open(&fixture.root).unwrap(), old).unwrap();
    let a_id = a.put(b"candidate-a").unwrap();
    let b_id = b.put(b"candidate-b").unwrap();
    let a_version = a.commit_staged().unwrap();
    let b_version = b.commit_staged().unwrap();
    assert!(a_version != b_version);
    let old_vault = Vault::reopen(Windows::open(&fixture.root).unwrap(), old).unwrap();
    assert!(
        old_vault
            .with_secret(old_id, |s| s == b"old-fixture")
            .unwrap()
    );
    assert_eq!(
        old_vault.with_secret(a_id, |_| ()).err(),
        Some(StoreError::NotFound)
    );
    assert_eq!(
        old_vault.with_secret(b_id, |_| ()).err(),
        Some(StoreError::NotFound)
    );
    assert_eq!(
        a.with_secret(b_id, |_| ()).err(),
        Some(StoreError::NotFound)
    );
}

#[test]
fn ambiguous_paths_and_unprotected_directories_are_refused() {
    let fixture = Fixture::new();
    for path in [
        PathBuf::from("relative"),
        fixture.root.join("..").join("other"),
        fixture.root.join("name:stream"),
        fixture.root.join("name."),
    ] {
        assert_eq!(
            Windows::initialize(path).err(),
            Some(StoreError::PermissionDenied)
        );
    }
    let other = fixture.root.parent().unwrap().join(format!(
        "{}-unprotected",
        fixture.root.file_name().unwrap().to_string_lossy()
    ));
    std::fs::create_dir(&other).unwrap();
    assert_eq!(
        Windows::open(&other).err(),
        Some(StoreError::PermissionDenied)
    );
    std::fs::remove_dir(other).unwrap();

    let ancestor = fixture.root.join("other-writable-ancestor");
    std::fs::create_dir(&ancestor).unwrap();
    let child = ancestor.join("protected-child");
    let nested = Windows::initialize(&child).unwrap();
    assert!(Windows::open(&child).is_ok());
    let quoted = ancestor.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference = 'Stop'; \
         $path = '{quoted}'; \
         $sid = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'); \
         $acl = [System.IO.Directory]::GetAccessControl($path); \
         $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(\
         $sid, [System.Security.AccessControl.FileSystemRights]::Modify, \
         [System.Security.AccessControl.InheritanceFlags]::None, \
         [System.Security.AccessControl.PropagationFlags]::None, \
         [System.Security.AccessControl.AccessControlType]::Allow); \
         $acl.AddAccessRule($rule); [System.IO.Directory]::SetAccessControl($path, $acl); \
         $rules = @([System.IO.Directory]::GetAccessControl($path).Access | Where-Object {{ \
         $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-1-0' \
         -and $_.AccessControlType -eq 'Allow' \
         -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData) -ne 0 \
         -and $_.InheritanceFlags -eq 'None' }}); \
         if ($rules.Count -eq 0) {{ throw 'owned ancestor write ACE missing' }}"
    );
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap();
    let opened = Windows::open(&child).err();
    nested.remove_test_key().unwrap();
    drop(nested);
    assert!(status.success(), "owned ancestor ACL construction failed");
    assert_eq!(opened, Some(StoreError::PermissionDenied));
}

#[test]
fn panicking_consumer_does_not_poison_vault_or_hold_a_global_lock() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    let id = vault.put(b"panic-fixture").unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = vault.with_secret(id, |_| panic!("test consumer"));
    }));
    assert!(result.is_err());
    assert!(vault.with_secret(id, |s| s == b"panic-fixture").unwrap());
}

#[test]
fn real_parallel_candidates_remain_independent() {
    let fixture = Fixture::new();
    let mut initial = fixture.vault();
    let id = initial.put(b"parallel-old").unwrap();
    let old = initial.commit_staged().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let mut threads = Vec::new();
    for value in [b"parallel-a".to_vec(), b"parallel-b".to_vec()] {
        let root = fixture.root.clone();
        let barrier = barrier.clone();
        threads.push(std::thread::spawn(move || {
            let mut vault = Vault::reopen(Windows::open(&root).unwrap(), old).unwrap();
            let new = vault.put(&value).unwrap();
            barrier.wait();
            let version = vault.commit_staged().unwrap();
            (version, new, value)
        }));
    }
    barrier.wait();
    let results: Vec<_> = threads.into_iter().map(|thread| thread.join()).collect();
    for result in results {
        let (version, new, value) = result.unwrap();
        let vault = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
        assert!(vault.with_secret(id, |s| s == b"parallel-old").unwrap());
        assert!(vault.with_secret(new, |s| s == value).unwrap());
    }
}

#[test]
fn actual_junction_ancestor_is_refused() {
    let fixture = Fixture::new();
    let junction = fixture.root.join("junction");
    let quote = |path: &std::path::Path| path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "New-Item -ItemType Junction -Path '{}' -Target '{}' -ErrorAction Stop | Out-Null",
        quote(&junction),
        quote(&fixture.root)
    );
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap();
    assert!(status.success(), "junction creation unavailable");
    let result = Windows::open(&junction).err();
    std::fs::remove_dir(junction).unwrap();
    assert_eq!(result, Some(StoreError::PermissionDenied));
}

#[test]
fn actual_ancestor_rename_is_blocked_while_guarded() {
    let mut fixture = Fixture::new();
    let original = fixture.backend.take().unwrap();
    original.remove_test_key().unwrap();
    drop(original);
    let nested = Windows::initialize(fixture.root.join("child")).unwrap();
    let renamed = fixture.root.with_extension("renamed");
    assert!(!renamed.exists());
    let result = std::fs::rename(&fixture.root, &renamed);
    nested.remove_test_key().unwrap();
    drop(nested);
    if result.is_ok() {
        std::fs::rename(&renamed, &fixture.root).unwrap();
    }
    assert!(matches!(result.err().unwrap().raw_os_error(), Some(5 | 32)));
    std::fs::rename(&fixture.root, &renamed).unwrap();
    std::fs::rename(&renamed, &fixture.root).unwrap();
}

#[test]
fn real_immutable_destination_collision_is_unknown_without_overwrite() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    vault.put(b"collision-fixture").unwrap();
    let version = vault.commit_staged().unwrap();
    let bytes = std::fs::read(fixture.root.join(version.name())).unwrap();
    let backend = fixture.backend.as_ref().unwrap();
    assert_eq!(
        backend.persist_version(version, &bytes),
        Err(StoreError::CommitUnknown)
    );
    assert_eq!(
        std::fs::read(fixture.root.join(version.name())).unwrap(),
        bytes
    );
    assert!(
        fixture
            .root
            .join(format!("{}.pending", version.name()))
            .exists()
    );
}

#[test]
fn failed_initialization_rolls_back_written_master_and_marker() {
    let mut fixture = Fixture::new();
    let backend = fixture.backend.take().unwrap();
    assert!(fixture.root.join("key-id").exists());
    assert_eq!(
        backend.fail_test_initialization_after_provisioning(),
        StoreError::CommitUnknown
    );
    assert!(!fixture.root.join("key-id").exists());
    assert_eq!(
        backend.remove_test_key().err(),
        Some(StoreError::KeyUnavailable)
    );
    assert_eq!(
        Windows::open(&fixture.root).err(),
        Some(StoreError::NotFound)
    );
}

#[test]
fn orphan_master_key_cleanup_requires_confirmation_and_exact_diagnosis() {
    const PREFIX: &str = "pCryoxy/pc03-test-orphan/";
    let _prefix_guard = TestCredentialPrefixGuard::new(PREFIX);
    let active = Fixture::new_under_fixture_guard(PREFIX);
    let mut orphan = Fixture::new_under_fixture_guard(PREFIX);
    let both_roots = [active.root.clone(), orphan.root.clone()];
    assert!(crate::windows::diagnose_orphan_master_keys_with_prefix(&[], PREFIX).is_err());
    assert!(
        crate::windows::diagnose_orphan_master_keys_with_prefix(&both_roots, PREFIX)
            .unwrap()
            .is_empty()
    );
    let active_roots = [active.root.clone()];
    let mut diagnosed =
        crate::windows::diagnose_orphan_master_keys_with_prefix(&active_roots, PREFIX).unwrap();
    assert_eq!(diagnosed.len(), 1);
    let candidate = diagnosed.pop().unwrap();
    assert_eq!(
        crate::windows::cleanup_orphan_master_key_with_prefix(
            &candidate,
            &active_roots,
            false,
            PREFIX
        ),
        Err(StoreError::PermissionDenied)
    );
    assert!(Windows::open_test_with_prefix(&orphan.root, PREFIX).is_ok());
    crate::windows::cleanup_orphan_master_key_with_prefix(&candidate, &active_roots, true, PREFIX)
        .unwrap();
    assert_eq!(
        Windows::open_test_with_prefix(&orphan.root, PREFIX).err(),
        Some(StoreError::KeyUnavailable)
    );
    let orphan_backend = orphan.backend.take().unwrap();
    assert_eq!(
        orphan_backend.remove_test_key().err(),
        Some(StoreError::KeyUnavailable)
    );
    assert!(
        crate::windows::diagnose_orphan_master_keys_with_prefix(&active_roots, PREFIX)
            .unwrap()
            .is_empty()
    );
}

const W5_CREDENTIAL_PREFIX: &str = "pCryoxy/pc03-xacct/";
const W5_EXCHANGE_ROOT: &str = r"C:\Users\Public\pcryoxy-xacct\x";

struct W5Check {
    name: String,
    expected: String,
    actual: String,
    error_code: String,
}

fn w5_emit(status: &str, checks: &[W5Check], metadata: &[(&str, &str)]) {
    println!("PC03_W5_RESULT\t{status}");
    for check in checks {
        println!(
            "PC03_W5_CHECK\t{}\t{}\t{}\t{}",
            check.name, check.expected, check.actual, check.error_code
        );
    }
    for (name, value) in metadata {
        println!("PC03_W5_META\t{name}\t{value}");
    }
}

fn w5_check(name: &str, expected: &str, actual: &str, error_code: impl ToString) -> W5Check {
    W5Check {
        name: name.to_owned(),
        expected: expected.to_owned(),
        actual: actual.to_owned(),
        error_code: error_code.to_string(),
    }
}

fn w5_pass(checks: &[W5Check]) -> bool {
    checks.iter().all(|check| check.expected == check.actual)
}

fn w5_required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing W5 environment variable: {name}"))
}

fn w5_validate_id(id: &str) {
    assert!(
        id.len() == 32
            && id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid W5 fixture id"
    );
}

fn w5_account_directory(account: &str) -> &'static str {
    match account {
        "Zhn_X" => "zhn_x",
        "pcx-t2" => "pcx-t2",
        _ => panic!("invalid W5 account"),
    }
}

fn w5_local_base() -> PathBuf {
    PathBuf::from(w5_required_env("LOCALAPPDATA")).join("pcryoxy-xacct")
}

fn w5_exchange_directory(account: &str, id: &str) -> PathBuf {
    PathBuf::from(W5_EXCHANGE_ROOT)
        .join(w5_account_directory(account))
        .join(id)
}

fn w5_expected_local_path(account: &str, id: &str) -> PathBuf {
    let profile = match account {
        "Zhn_X" => r"C:\Users\Zhn_X",
        "pcx-t2" => r"C:\Users\pcx-t2",
        _ => panic!("invalid W5 account"),
    };
    PathBuf::from(profile)
        .join("AppData")
        .join("Local")
        .join("pcryoxy-xacct")
        .join(id)
        .join("vault")
}

fn w5_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(value, "{byte:02x}").expect("writing to String");
    }
    value
}

fn w5_sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    w5_hex(&Sha256::digest(bytes))
}

fn w5_sha256_file(path: &std::path::Path) -> Result<String, String> {
    std::fs::read(path)
        .map(|bytes| w5_sha256(&bytes))
        .map_err(|error| format!("file-read-{}", error.raw_os_error().unwrap_or(0)))
}

fn w5_plain_directory(path: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_dir() && metadata.file_attributes() & 0x400 == 0)
}

fn w5_plain_file(path: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.file_attributes() & 0x400 == 0)
}

fn w5_plain_path_ancestors(path: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component);
        if index + 1 == components.len() {
            break;
        }
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && metadata.file_attributes() & 0x400 == 0 => {}
            Ok(_) => return false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    true
}

fn w5_path_absent(path: &std::path::Path) -> bool {
    matches!(
        std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn w5_write_manifest(path: &std::path::Path, entries: &[(String, String)]) -> Result<(), String> {
    let mut text = String::new();
    for (name, value) in entries {
        if value
            .chars()
            .any(|character| matches!(character, '\r' | '\n' | '='))
        {
            return Err("manifest-value-invalid".to_owned());
        }
        text.push_str(name);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    std::fs::write(path, text)
        .map_err(|error| format!("manifest-write-{}", error.raw_os_error().unwrap_or(0)))
}

fn w5_read_manifest(
    path: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("manifest-read-{}", error.raw_os_error().unwrap_or(0)))?;
    let mut entries = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| "manifest-line-invalid".to_owned())?;
        if name.is_empty() || entries.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err("manifest-key-invalid".to_owned());
        }
    }
    Ok(entries)
}

fn w5_manifest_value<'a>(
    entries: &'a std::collections::BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, String> {
    entries
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("manifest-missing-{name}"))
}

fn w5_valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn w5_valid_target(value: &str) -> bool {
    value
        .strip_prefix(W5_CREDENTIAL_PREFIX)
        .and_then(|value| value.strip_suffix("/master"))
        .is_some_and(|marker| {
            marker.len() == 32
                && marker
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn w5_target_from_marker(marker: &[u8]) -> Result<String, String> {
    if marker.len() != 16 {
        return Err("credential-marker-invalid".to_owned());
    }
    Ok(format!("{W5_CREDENTIAL_PREFIX}{}/master", w5_hex(marker)))
}

fn w5_file_names(version: &str) -> Vec<String> {
    vec![
        "key-id".to_owned(),
        format!("{version}.vault"),
        "dpapi-protected.bin".to_owned(),
    ]
}

fn w5_write_own_impl(id: &str, account: &str, sid: &str) -> Result<Vec<W5Check>, String> {
    use zeroize::Zeroizing;

    w5_validate_id(id);
    if !matches!(account, "Zhn_X" | "pcx-t2") || !sid.starts_with("S-1-") {
        return Err("account-or-sid-invalid".to_owned());
    }
    let expected_local = w5_expected_local_path(account, id);
    let local_app_data = PathBuf::from(w5_required_env("LOCALAPPDATA"));
    let expected_app_data = expected_local
        .ancestors()
        .nth(3)
        .ok_or_else(|| "profile-path-invalid".to_owned())?;
    if !local_app_data
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected_app_data.to_string_lossy())
    {
        return Err("profile-path-mismatch".to_owned());
    }

    let fixture_root = w5_local_base().join(id);
    let vault_root = fixture_root.join("vault");
    let exchange_root = w5_exchange_directory(account, id);
    let exchange_parent = exchange_root
        .parent()
        .ok_or_else(|| "exchange-parent-invalid".to_owned())?;
    if !w5_plain_path_ancestors(&fixture_root)
        || !w5_plain_path_ancestors(&exchange_root)
        || !w5_plain_directory(exchange_parent)
        || !w5_path_absent(&exchange_root)
        || !w5_path_absent(&fixture_root)
    {
        return Err("fixture-path-unavailable".to_owned());
    }
    std::fs::create_dir_all(w5_local_base())
        .map_err(|error| format!("local-base-create-{}", error.raw_os_error().unwrap_or(0)))?;
    std::fs::create_dir(&fixture_root)
        .map_err(|error| format!("fixture-create-{}", error.raw_os_error().unwrap_or(0)))?;
    std::fs::create_dir(&exchange_root)
        .map_err(|error| format!("exchange-create-{}", error.raw_os_error().unwrap_or(0)))?;

    let backend = Windows::initialize(&vault_root)
        .map_err(|error| format!("secure-store-initialize-{error:?}"))?;
    let credential_target = backend.w5_credential_target();
    let derived_target = Windows::w5_credential_target_from_root(&vault_root)
        .map_err(|error| format!("credential-target-read-{error:?}"))?;
    if !w5_valid_target(&credential_target) || credential_target != derived_target {
        return Err("credential-target-invalid".to_owned());
    }
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(secret.as_mut_slice()).map_err(|_| "random-source-failed".to_owned())?;
    let mut vault = Vault::empty(backend);
    let secret_ref = vault
        .put(secret.as_slice())
        .map_err(|error| format!("secure-store-put-{error:?}"))?;
    let version = vault
        .commit_staged()
        .map_err(|error| format!("secure-store-commit-{error:?}"))?;
    drop(vault);

    let backend =
        Windows::open(&vault_root).map_err(|error| format!("secure-store-open-{error:?}"))?;
    let reopened = Vault::reopen(backend, version)
        .map_err(|error| format!("secure-store-reopen-{error:?}"))?;
    let read_hash = reopened
        .with_secret(secret_ref, w5_sha256)
        .map_err(|error| format!("secure-store-read-{error:?}"))?;
    if read_hash != w5_sha256(secret.as_slice()) {
        return Err("secure-store-readback-mismatch".to_owned());
    }
    drop(reopened);

    // This is only a cross-account DPAPI probe; the vault master key stays in Credential Manager.
    let dpapi = crate::windows::w5_dpapi_protect(secret.as_slice())
        .map_err(|error| format!("dpapi-protect-{error}"))?;
    let dpapi_path = vault_root.join("dpapi-protected.bin");
    std::fs::write(&dpapi_path, &dpapi)
        .map_err(|error| format!("dpapi-probe-write-{}", error.raw_os_error().unwrap_or(0)))?;
    let version_hex = w5_hex(version.as_bytes());
    let names = w5_file_names(&version_hex);
    let mut hashes = Vec::new();
    for name in &names {
        let source = vault_root.join(name);
        let destination = exchange_root.join(name);
        let bytes = std::fs::read(&source)
            .map_err(|error| format!("source-read-{}", error.raw_os_error().unwrap_or(0)))?;
        std::fs::write(&destination, &bytes)
            .map_err(|error| format!("exchange-write-{}", error.raw_os_error().unwrap_or(0)))?;
        let hash = w5_sha256(&bytes);
        if w5_sha256_file(&destination)? != hash {
            return Err("exchange-copy-hash-mismatch".to_owned());
        }
        hashes.push((name.clone(), hash));
    }

    let mut hash_list = String::new();
    for (name, hash) in &hashes {
        hash_list.push_str(hash);
        hash_list.push_str("  ");
        hash_list.push_str(name);
        hash_list.push('\n');
    }
    std::fs::write(exchange_root.join("files.sha256"), hash_list)
        .map_err(|error| format!("hash-list-write-{}", error.raw_os_error().unwrap_or(0)))?;

    let backend = Windows::open(&vault_root)
        .map_err(|error| format!("secure-store-target-open-{error:?}"))?;
    let credential_target = backend.w5_credential_target();
    drop(backend);
    let fields = vec![
        ("schemaVersion".to_owned(), "1".to_owned()),
        ("fixtureId".to_owned(), id.to_owned()),
        ("ownerAccount".to_owned(), account.to_owned()),
        ("ownerSid".to_owned(), sid.to_owned()),
        (
            "sourceVaultPath".to_owned(),
            vault_root.to_string_lossy().into_owned(),
        ),
        (
            "exchangePath".to_owned(),
            exchange_root.to_string_lossy().into_owned(),
        ),
        ("credentialTarget".to_owned(), credential_target.clone()),
        ("versionHex".to_owned(), version_hex),
        ("secretRef".to_owned(), secret_ref.stored().to_string()),
        ("secretSha256".to_owned(), read_hash),
    ];
    w5_write_manifest(&exchange_root.join("fixture.manifest"), &fields)?;
    let checks = vec![
        w5_check("secure-store-write-open-read", "success", "success", 0),
        w5_check("exchange-copy-hashes", "match", "match", 0),
    ];
    Ok(checks)
}

fn w5_parse_file_hashes(path: &std::path::Path) -> Result<Vec<(String, String)>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("hash-list-read-{}", error.raw_os_error().unwrap_or(0)))?;
    let mut files = Vec::new();
    for line in text.lines() {
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| "hash-list-line-invalid".to_owned())?;
        if !w5_valid_hash(hash)
            || !matches!(name, "key-id" | "dpapi-protected.bin")
                && !name.strip_suffix(".vault").is_some_and(|stem| {
                    stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit())
                })
        {
            return Err("hash-list-entry-invalid".to_owned());
        }
        if files
            .iter()
            .any(|(known, _): &(String, String)| known == name)
        {
            return Err("hash-list-duplicate".to_owned());
        }
        files.push((name.to_owned(), hash.to_owned()));
    }
    if files.len() != 3 {
        return Err("hash-list-count-invalid".to_owned());
    }
    Ok(files)
}

fn w5_read_foreign_impl(
    id: &str,
    current_account: &str,
    current_sid: &str,
    foreign_account: &str,
) -> Result<Vec<W5Check>, String> {
    use zeroize::Zeroize;

    w5_validate_id(id);
    if current_account == foreign_account
        || !matches!(current_account, "Zhn_X" | "pcx-t2")
        || !matches!(foreign_account, "Zhn_X" | "pcx-t2")
        || !current_sid.starts_with("S-1-")
    {
        return Err("account-direction-invalid".to_owned());
    }
    let exchange_root = w5_exchange_directory(foreign_account, id);
    if !w5_plain_path_ancestors(&exchange_root) || !w5_plain_directory(&exchange_root) {
        return Err("exchange-fixture-missing".to_owned());
    }
    let manifest_path = exchange_root.join("fixture.manifest");
    if !w5_plain_file(&manifest_path) {
        return Err("fixture-manifest-missing-or-unsafe".to_owned());
    }
    let manifest = w5_read_manifest(&manifest_path)?;
    if w5_manifest_value(&manifest, "fixtureId")? != id
        || w5_manifest_value(&manifest, "schemaVersion")? != "1"
        || w5_manifest_value(&manifest, "ownerAccount")? != foreign_account
        || !w5_manifest_value(&manifest, "ownerSid")?.starts_with("S-1-")
        || w5_manifest_value(&manifest, "ownerSid")? == current_sid
        || w5_manifest_value(&manifest, "sourceVaultPath")?
            != w5_expected_local_path(foreign_account, id).to_string_lossy()
        || w5_manifest_value(&manifest, "exchangePath")? != exchange_root.to_string_lossy()
    {
        return Err("fixture-manifest-path-or-owner-mismatch".to_owned());
    }
    let credential_target = w5_manifest_value(&manifest, "credentialTarget")?;
    let version_hex = w5_manifest_value(&manifest, "versionHex")?;
    let secret_hash = w5_manifest_value(&manifest, "secretSha256")?;
    let secret_ref = w5_manifest_value(&manifest, "secretRef")?
        .parse::<u64>()
        .map_err(|_| "fixture-secret-ref-invalid".to_owned())?;
    if !w5_plain_file(&exchange_root.join("key-id")) {
        return Err("fixture-key-id-missing-or-unsafe".to_owned());
    }
    let derived_target = Windows::w5_credential_target_from_root(&exchange_root)
        .map_err(|error| format!("fixture-credential-target-read-{error:?}"))?;
    if !w5_valid_target(credential_target)
        || credential_target != derived_target
        || version_hex.len() != 32
        || !version_hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !w5_valid_hash(secret_hash)
        || secret_ref == 0
    {
        return Err("fixture-manifest-value-invalid".to_owned());
    }
    let hash_list_path = exchange_root.join("files.sha256");
    if !w5_plain_file(&hash_list_path) {
        return Err("fixture-hash-list-missing-or-unsafe".to_owned());
    }
    let listed_files = w5_parse_file_hashes(&hash_list_path)?;
    let expected_names = w5_file_names(version_hex);
    if listed_files
        .iter()
        .map(|(name, _)| name)
        .collect::<std::collections::BTreeSet<_>>()
        != expected_names.iter().collect()
    {
        return Err("fixture-file-set-mismatch".to_owned());
    }

    let source_path =
        PathBuf::from(w5_manifest_value(&manifest, "sourceVaultPath")?).join("key-id");
    let original_read = match std::fs::read(&source_path) {
        Ok(_) => w5_check("original-profile-read", "denied", "success", 0),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => w5_check(
            "original-profile-read",
            "denied",
            "denied",
            error.raw_os_error().unwrap_or(0),
        ),
        Err(error) => w5_check(
            "original-profile-read",
            "denied",
            "error",
            error.raw_os_error().unwrap_or(0),
        ),
    };

    let mut copy_hash_check = w5_check("exchange-copy-hashes", "match", "match", 0);
    for (name, expected_hash) in &listed_files {
        let path = exchange_root.join(name);
        if !w5_plain_path_ancestors(&path) || !w5_plain_file(&path) {
            copy_hash_check.actual = "unsafe-path".to_owned();
            copy_hash_check.error_code = "reparse-or-not-file".to_owned();
            continue;
        }
        match w5_sha256_file(&path) {
            Ok(actual_hash) if &actual_hash == expected_hash => {}
            Ok(_) => {
                copy_hash_check.actual = "mismatch".to_owned();
                copy_hash_check.error_code = "hash-mismatch".to_owned();
            }
            Err(error) => {
                copy_hash_check.actual = "read-error".to_owned();
                copy_hash_check.error_code = error;
            }
        }
    }

    let local_read_root = w5_local_base().join("read").join(id);
    let read_vault = local_read_root.join("vault");
    if !w5_plain_path_ancestors(&local_read_root) {
        return Err("reader-fixture-path-unsafe".to_owned());
    }
    if !w5_path_absent(&local_read_root) {
        return Err("reader-fixture-already-exists".to_owned());
    }
    std::fs::create_dir_all(&local_read_root).map_err(|error| {
        format!(
            "reader-fixture-create-{}",
            error.raw_os_error().unwrap_or(0)
        )
    })?;
    let backend = Windows::initialize(&read_vault)
        .map_err(|error| format!("reader-vault-initialize-{error:?}"))?;
    let reader_key_id_path = read_vault.join("key-id");
    let reader_key_id = std::fs::read(&reader_key_id_path)
        .map_err(|error| format!("reader-key-id-read-{}", error.raw_os_error().unwrap_or(0)))?;
    let reader_target = w5_target_from_marker(&reader_key_id)?;
    if backend.w5_credential_target() != reader_target {
        return Err("reader-credential-target-mismatch".to_owned());
    }
    std::fs::write(local_read_root.join("reader-key-id"), &reader_key_id)
        .map_err(|error| format!("reader-key-id-save-{}", error.raw_os_error().unwrap_or(0)))?;
    backend
        .remove_test_key()
        .map_err(|error| format!("reader-bootstrap-key-cleanup-{error:?}"))?;
    drop(backend);
    for (name, _) in &listed_files {
        if !w5_plain_path_ancestors(&exchange_root.join(name))
            || !w5_plain_file(&exchange_root.join(name))
        {
            return Err("exchange-file-missing-or-unsafe".to_owned());
        }
        std::fs::copy(exchange_root.join(name), read_vault.join(name))
            .map_err(|error| format!("reader-vault-copy-{}", error.raw_os_error().unwrap_or(0)))?;
    }

    let mut version_bytes = [0u8; 16];
    for (index, byte) in version_bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&version_hex[index * 2..index * 2 + 2], 16)
            .map_err(|_| "fixture-version-invalid".to_owned())?;
    }
    let version = VaultVersion::from_bytes(version_bytes);
    let secret_ref = SecretRef::from_stored(secret_ref);
    let secure_store_result = match Windows::open(&read_vault) {
        Err(error) => Err(error),
        Ok(backend) => match Vault::reopen(backend, version) {
            Err(error) => Err(error),
            Ok(vault) => match vault.with_secret(secret_ref, w5_sha256) {
                Ok(actual_hash) => {
                    if actual_hash == secret_hash {
                        Ok(())
                    } else {
                        Err(StoreError::IntegrityFailed)
                    }
                }
                Err(error) => Err(error),
            },
        },
    };
    let secure_store_check = match secure_store_result {
        Err(StoreError::KeyUnavailable) => w5_check(
            "secure-store-open-read",
            "KeyUnavailable",
            "KeyUnavailable",
            "KeyUnavailable",
        ),
        Err(error) => w5_check(
            "secure-store-open-read",
            "KeyUnavailable",
            &format!("{error:?}"),
            format!("{error:?}"),
        ),
        Ok(()) => w5_check("secure-store-open-read", "KeyUnavailable", "success", 0),
    };

    let dpapi_bytes = std::fs::read(exchange_root.join("dpapi-protected.bin"))
        .map_err(|error| format!("dpapi-probe-read-{}", error.raw_os_error().unwrap_or(0)))?;
    let dpapi_check = match crate::windows::w5_dpapi_unprotect(&dpapi_bytes) {
        Err(error) => w5_check("dpapi-unprotect", "failure", "failure", error),
        Ok(mut clear) => {
            clear.zeroize();
            w5_check("dpapi-unprotect", "failure", "success", 0)
        }
    };
    let credential_check = match crate::windows::w5_credential_read(credential_target) {
        Err(1168) => w5_check("credential-read", "not-found", "not-found", 1168),
        Err(error) => w5_check("credential-read", "not-found", "error", error),
        Ok(()) => w5_check("credential-read", "not-found", "found", 0),
    };
    let checks = vec![
        original_read,
        copy_hash_check,
        secure_store_check,
        dpapi_check,
        credential_check,
    ];
    Ok(checks)
}

fn w5_cleanup_reader(id: &str) -> Vec<W5Check> {
    w5_validate_id(id);
    let path = w5_local_base().join("read").join(id);
    let reader_key_id_path = path.join("reader-key-id");
    let credential_target = if !w5_plain_path_ancestors(&path) {
        Err("unsafe-path".to_owned())
    } else if w5_path_absent(&path) {
        Ok(None)
    } else if !w5_plain_directory(&path) || !w5_plain_file(&reader_key_id_path) {
        Err("reader-key-id-missing-or-unsafe".to_owned())
    } else {
        std::fs::read(&reader_key_id_path)
            .map_err(|error| format!("reader-key-id-read-{}", error.raw_os_error().unwrap_or(0)))
            .and_then(|marker| w5_target_from_marker(&marker))
            .map(Some)
    };
    let credential_result = match credential_target {
        Ok(None) => ("absent", "target-not-present".to_owned()),
        Err(error) => ("unsafe-target", error),
        Ok(Some(target)) if !w5_valid_target(&target) => {
            ("unsafe-target", "target-invalid".to_owned())
        }
        Ok(Some(target)) => match crate::windows::w5_credential_delete(&target) {
            Ok(()) | Err(1168) => match crate::windows::w5_credential_read(&target) {
                Err(1168) => ("absent", "1168".to_owned()),
                Err(error) => ("error", error.to_string()),
                Ok(()) => ("residual", "credential-still-readable".to_owned()),
            },
            Err(error) => ("residual", error.to_string()),
        },
    };
    let (actual, error_code) = if credential_result.0 != "absent" {
        ("residual", "credential-cleanup-blocked".to_owned())
    } else if !w5_plain_path_ancestors(&path) {
        ("unsafe-path", "reparse-or-invalid-ancestor".to_owned())
    } else if w5_path_absent(&path) {
        ("absent", "0".to_owned())
    } else if !w5_plain_directory(&path) {
        ("unsafe-path", "reparse-or-not-directory".to_owned())
    } else {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => ("absent", "0".to_owned()),
            Err(error) => ("residual", error.raw_os_error().unwrap_or(0).to_string()),
        }
    };
    vec![
        w5_check(
            "reader-credential-target",
            "absent",
            credential_result.0,
            credential_result.1,
        ),
        w5_check("reader-temporary-directory", "absent", actual, error_code),
    ]
}

fn w5_cleanup_owned(id: &str, account: &str) -> Vec<W5Check> {
    w5_validate_id(id);
    let fixture_root = w5_local_base().join(id);
    let vault_root = fixture_root.join("vault");
    let exchange_root = w5_exchange_directory(account, id);
    let manifest_path = exchange_root.join("fixture.manifest");
    let manifest_target =
        if w5_plain_path_ancestors(&manifest_path) && w5_plain_file(&manifest_path) {
            w5_read_manifest(&manifest_path)
                .ok()
                .and_then(|manifest| manifest.get("credentialTarget").cloned())
        } else {
            None
        };
    let derived_target = [&vault_root, &exchange_root].iter().find_map(|root| {
        let key_id_path = root.join("key-id");
        (w5_plain_path_ancestors(root) && w5_plain_directory(root) && w5_plain_file(&key_id_path))
            .then(|| Windows::w5_credential_target_from_root(root).ok())
            .flatten()
    });
    let cleanup_roots_are_plain = [&fixture_root, &exchange_root].iter().all(|root| {
        w5_plain_path_ancestors(root) && (w5_path_absent(root) || w5_plain_directory(root))
    });
    let key_ids_are_absent = [&vault_root, &exchange_root]
        .iter()
        .all(|root| w5_path_absent(&root.join("key-id")));
    let (target, target_verified) = match (manifest_target, derived_target) {
        (Some(manifest), Some(derived)) if manifest == derived => (Some(manifest), true),
        (None, Some(derived)) => (Some(derived), true),
        // Initialization writes key-id before Credential Manager, so no marker means no fixture
        // credential could have been created during the failed attempt.
        (None, None) if cleanup_roots_are_plain && key_ids_are_absent => (None, true),
        _ => (None, false),
    };
    let credential_result = match target.as_deref() {
        Some(target) if target_verified && w5_valid_target(target) => {
            match crate::windows::w5_credential_delete(target) {
                Ok(()) | Err(1168) => match crate::windows::w5_credential_read(target) {
                    Err(1168) => ("absent", "1168".to_owned()),
                    Err(error) => ("error", error.to_string()),
                    Ok(()) => ("residual", "credential-still-readable".to_owned()),
                },
                Err(error) => ("residual", error.to_string()),
            }
        }
        Some(_) => ("unsafe-target", "target-invalid-or-unverified".to_owned()),
        None if target_verified => ("absent", "target-not-present".to_owned()),
        None => ("unsafe-target", "fixture-target-unavailable".to_owned()),
    };
    let local_cleanup_error = if credential_result.0 != "absent" {
        Some("cleanup-blocked".to_owned())
    } else if !w5_plain_path_ancestors(&fixture_root) {
        Some("unsafe-path".to_owned())
    } else if !w5_path_absent(&fixture_root) {
        if !w5_plain_directory(&fixture_root) {
            Some("unsafe-path".to_owned())
        } else {
            std::fs::remove_dir_all(&fixture_root)
                .err()
                .map(|error| error.raw_os_error().unwrap_or(0).to_string())
        }
    } else {
        None
    };
    let exchange_cleanup_error = if credential_result.0 != "absent" {
        Some("cleanup-blocked".to_owned())
    } else if !w5_plain_path_ancestors(&exchange_root) {
        Some("unsafe-path".to_owned())
    } else if !w5_path_absent(&exchange_root) {
        if !w5_plain_directory(&exchange_root) {
            Some("unsafe-path".to_owned())
        } else {
            std::fs::remove_dir_all(&exchange_root)
                .err()
                .map(|error| error.raw_os_error().unwrap_or(0).to_string())
        }
    } else {
        None
    };
    let local_actual = if w5_path_absent(&fixture_root) {
        "absent"
    } else {
        "residual"
    };
    let exchange_actual = if w5_path_absent(&exchange_root) {
        "absent"
    } else {
        "residual"
    };
    vec![
        w5_check(
            "credential-target",
            "absent",
            credential_result.0,
            credential_result.1,
        ),
        w5_check(
            "local-vault-directory",
            "absent",
            local_actual,
            local_cleanup_error.unwrap_or_else(|| "0".to_owned()),
        ),
        w5_check(
            "exchange-directory",
            "absent",
            exchange_actual,
            exchange_cleanup_error.unwrap_or_else(|| "0".to_owned()),
        ),
    ]
}

#[test]
#[ignore = "W5 only; invoked explicitly by run-xacct.ps1"]
fn w5_write_own() {
    let _guard = native_fixture_write_guard();
    let id = w5_required_env("PC03_W5_ID");
    let account = w5_required_env("PC03_W5_ACCOUNT");
    let action = w5_required_env("PC03_W5_ACTION");
    let checks = match action.as_str() {
        "write-own" => {
            match w5_write_own_impl(&id, &account, &w5_required_env("PC03_W5_ACCOUNT_SID")) {
                Ok(checks) => checks,
                Err(error) => {
                    let cleanup = w5_cleanup_owned(&id, &account);
                    let mut checks = vec![w5_check("write-own", "success", "failure", error)];
                    checks.extend(cleanup);
                    w5_emit("FAIL", &checks, &[]);
                    panic!("W5 write-own failed; see structured checks");
                }
            }
        }
        "cleanup" => w5_cleanup_owned(&id, &account),
        _ => panic!("invalid W5 write-own action"),
    };
    let status = if w5_pass(&checks) { "PASS" } else { "FAIL" };
    w5_emit(
        status,
        &checks,
        &[("fixtureId", &id), ("ownerAccount", &account)],
    );
    assert_eq!(status, "PASS", "W5 write-own or cleanup failed");
}

#[test]
#[ignore = "W5 only; invoked explicitly by run-xacct.ps1"]
fn w5_read_foreign() {
    let _guard = native_fixture_write_guard();
    let id = w5_required_env("PC03_W5_ID");
    let current_account = w5_required_env("PC03_W5_ACCOUNT");
    let current_sid = w5_required_env("PC03_W5_ACCOUNT_SID");
    let action = w5_required_env("PC03_W5_ACTION");
    let checks = match action.as_str() {
        "read-foreign" => w5_read_foreign_impl(
            &id,
            &current_account,
            &current_sid,
            &w5_required_env("PC03_W5_FOREIGN_ACCOUNT"),
        )
        .unwrap_or_else(|error| {
            let mut checks = w5_cleanup_reader(&id);
            checks.insert(
                0,
                w5_check("read-foreign", "all-checks-pass", "error", error),
            );
            w5_emit("FAIL", &checks, &[]);
            panic!("W5 read-foreign failed; see structured checks");
        }),
        "cleanup" => w5_cleanup_reader(&id),
        _ => panic!("invalid W5 read-foreign action"),
    };
    let status = if w5_pass(&checks) { "PASS" } else { "FAIL" };
    w5_emit(
        status,
        &checks,
        &[("fixtureId", &id), ("currentAccount", &current_account)],
    );
    assert_eq!(status, "PASS", "W5 read-foreign or cleanup failed");
}
