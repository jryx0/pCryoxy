use super::*;
use crate::windows::Windows;
use std::path::PathBuf;
use std::process::Command;

const TEST_CREDENTIAL_PREFIX: &str = "pCryoxy/pc03-test/";

// W4 reproduced transient and persistent 1168 results during concurrent
// create/delete operations. Product calls serialize CredRead/Write/Delete in
// process and retry read-back up to five times at 25 ms intervals. The fixture
// lock excludes other test processes for the whole case; NativeFixture operations
// do not take it, so their create/delete calls still contend on the product lock.
// Cross-process mutation is not serialized by this mutex: root creation is
// exclusive per vault, normal opens are read-only, and confirmed orphan cleanup
// requires quiescent same-user clients. The cross-process fixture test exercises
// independent roots, not an unsynchronized write/delete race.
fn native_fixture_guard(deleting: bool) -> std::fs::File {
    let target = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&target).unwrap();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(target.join("pc03-native-fixture.lock"))
        .unwrap();
    if deleting {
        file.lock().unwrap();
    } else {
        file.lock_shared().unwrap();
    }
    file
}

fn cleanup_test_credential_prefix(prefix: &str) {
    let _guard = native_fixture_guard(true);
    cleanup_test_credential_prefix_locked(prefix);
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
    _lock: std::fs::File,
    prefix: &'static str,
}

impl TestCredentialPrefixGuard {
    fn new(prefix: &'static str) -> Self {
        let lock = native_fixture_guard(true);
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

struct Fixture {
    root: PathBuf,
    prefix: String,
    backend: Option<Windows>,
    _fixture_guard: Option<std::fs::File>,
}
impl Fixture {
    fn new() -> Self {
        Self::new_with_prefix(TEST_CREDENTIAL_PREFIX)
    }
    fn new_with_prefix(prefix: &str) -> Self {
        Self::new_with_guard(prefix, Some(native_fixture_guard(false)))
    }
    fn new_during_exclusive_test(prefix: &str) -> Self {
        Self::new_with_guard(prefix, None)
    }
    fn new_with_guard(prefix: &str, fixture_guard: Option<std::fs::File>) -> Self {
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
impl Drop for Fixture {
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
    let _test_guard = native_fixture_guard(true);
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
    for round in 0..8 {
        let barrier = std::sync::Barrier::new(8);
        let fixtures: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        Fixture::new()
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

#[test]
fn actual_cross_process_provisioning_and_commits_survive_test_cleanup() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;
    let _prefix_guard = TestCredentialPrefixGuard::new(TEST_CREDENTIAL_PREFIX);
    let fixture = Fixture::new_during_exclusive_test(TEST_CREDENTIAL_PREFIX);
    let mut vault = fixture.vault();
    let id = vault.put(&vec![81; 4097]).unwrap();
    let version = vault.commit_staged().unwrap();
    let mut children = Vec::new();
    for _ in 0..3 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::concurrent_process_child",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(
                stdout.read_line(&mut line).unwrap(),
                0,
                "child exited before ready"
            );
            if line.trim() == "pc03-process-ready" {
                break;
            }
        }
        children.push((child, stdout));
    }
    for (child, _) in &mut children {
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    }
    let work = (|| {
        for _ in 0..8 {
            let local = Fixture::new_during_exclusive_test(TEST_CREDENTIAL_PREFIX);
            let mut candidate = local.vault();
            let entry = candidate.put(&vec![81; 4097])?;
            let committed = candidate.commit_staged()?;
            let reopened = Vault::reopen(Windows::open(&local.root)?, committed)?;
            assert!(reopened.with_secret(entry, |s| s == vec![81; 4097])?);
            assert!(vault.with_secret(id, |s| s == vec![81; 4097])?);
        }
        Ok::<(), StoreError>(())
    })();
    let outcomes: Vec<_> = children
        .into_iter()
        .map(|(child, mut stdout)| {
            let mut text = String::new();
            stdout.read_to_string(&mut text).unwrap();
            (child.wait_with_output().unwrap().status, text)
        })
        .collect();
    assert_eq!(work, Ok(()));
    for (status, text) in outcomes {
        assert!(status.success(), "child status: {status}");
        assert!(text.contains("pc03-process-verified"));
    }
    let reopened = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
    assert!(reopened.with_secret(id, |s| s == vec![81; 4097]).unwrap());
}

#[test]
#[ignore = "spawned and joined by the cross-process parent"]
fn concurrent_process_child() {
    use std::io::Write;
    println!("pc03-process-ready");
    std::io::stdout().flush().unwrap();
    let mut signal = String::new();
    std::io::stdin().read_line(&mut signal).unwrap();
    assert_eq!(signal, "go\n");
    for _ in 0..8 {
        let fixture = Fixture::new_during_exclusive_test(TEST_CREDENTIAL_PREFIX);
        let mut vault = fixture.vault();
        let id = vault.put(&vec![81; 4097]).unwrap();
        let version = vault.commit_staged().unwrap();
        drop(vault);
        let reopened = Vault::reopen(Windows::open(&fixture.root).unwrap(), version).unwrap();
        assert!(reopened.with_secret(id, |s| s == vec![81; 4097]).unwrap());
    }
    println!("pc03-process-verified");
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
        .env("PC03_TEST_REF", id.0.to_string())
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
    let root = std::env::var_os("PC03_TEST_ROOT").expect("parent-created test root");
    let text = std::env::var("PC03_TEST_VERSION").unwrap();
    let mut version = [0u8; 16];
    for (i, byte) in version.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    let id = SecretRef(std::env::var("PC03_TEST_REF").unwrap().parse().unwrap());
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
    cleanup_test_credential_prefix(PREFIX);
    let active = Fixture::new_with_prefix(PREFIX);
    let mut orphan = Fixture::new_with_prefix(PREFIX);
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
