use crate::{Backend, StoreError, Vault, VaultVersion, linux::Linux};
use core_ir::SecretRef;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::current_dir().unwrap().join(format!(
            "pc03-linux-test-{:016x}",
            u64::from_be_bytes(random)
        ));
        Linux::initialize(&root).unwrap();
        Self(root)
    }
    fn vault(&self) -> Vault {
        Vault::empty(Linux::open(&self.0).unwrap())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn linux_real_roundtrip_restart_permissions_and_missing_key() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    let value = vec![81; 4097];
    let id = vault.put(&value).unwrap();
    let hmac = vault.credential_id(&value).unwrap();
    assert!(hmac == vault.credential_id(&value).unwrap());
    let version = vault.commit_staged().unwrap();
    let old_path = fixture.0.join(version.name());
    let old = std::fs::read(&old_path).unwrap();
    let uid = unsafe { libc::geteuid() };
    let root_metadata = std::fs::metadata(&fixture.0).unwrap();
    let key_metadata = std::fs::metadata(fixture.0.join("master.key")).unwrap();
    let vault_metadata = std::fs::metadata(&old_path).unwrap();
    assert_eq!(
        (root_metadata.uid(), root_metadata.mode() & 0o777),
        (uid, 0o700)
    );
    assert_eq!(
        (key_metadata.uid(), key_metadata.mode() & 0o777),
        (uid, 0o600)
    );
    assert_eq!(
        (vault_metadata.uid(), vault_metadata.mode() & 0o777),
        (uid, 0o600)
    );
    assert!(vault.with_secret(id, |s| s == value).unwrap());
    drop(vault);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "linux_tests::linux_restart_child",
            "--nocapture",
        ])
        .env("PCRYOXY_PC03_LINUX_CHILD_ROOT", &fixture.0)
        .env("PCRYOXY_PC03_LINUX_CHILD_REF", id.stored().to_string())
        .env("PCRYOXY_PC03_LINUX_CHILD_VERSION", version.name())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("pc03-restart-verified")
    );

    let vault = Vault::reopen(Linux::open(&fixture.0).unwrap(), version).unwrap();
    let key = fixture.0.join("master.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        vault.with_secret(id, |_| ()),
        Err(StoreError::PermissionDenied)
    ));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        vault.with_secret(id, |_| ()),
        Err(StoreError::PermissionDenied)
    ));
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&key, fixture.0.join("missing.key")).unwrap();
    assert!(matches!(
        vault.with_secret(id, |_| ()),
        Err(StoreError::KeyUnavailable)
    ));
    assert!(matches!(
        Linux::open(&fixture.0),
        Err(StoreError::KeyUnavailable)
    ));
    assert!(std::fs::read(old_path).unwrap() == old);
}

#[test]
#[ignore = "spawned only by the real restart parent"]
fn linux_restart_child() {
    let root = std::env::var_os("PCRYOXY_PC03_LINUX_CHILD_ROOT").unwrap();
    let name = std::env::var("PCRYOXY_PC03_LINUX_CHILD_VERSION").unwrap();
    let mut version = [0u8; 16];
    for (i, value) in version.iter_mut().enumerate() {
        *value = u8::from_str_radix(&name[i * 2..i * 2 + 2], 16).unwrap();
    }
    let id = SecretRef::from_stored(
        std::env::var("PCRYOXY_PC03_LINUX_CHILD_REF")
            .unwrap()
            .parse()
            .unwrap(),
    );
    let vault = Vault::reopen(
        Linux::open(PathBuf::from(root)).unwrap(),
        VaultVersion::from_bytes(version),
    )
    .unwrap();
    assert!(vault.with_secret(id, |s| s == vec![81; 4097]).unwrap());
    println!("pc03-restart-verified");
}

#[test]
#[ignore = "prepared and cleaned by the isolated service-UID harness"]
fn linux_prepare_service_uid_fixture() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    let id = vault.put(&vec![81; 4097]).unwrap();
    let version = vault.commit_staged().unwrap();
    drop(vault);
    println!(
        "pc03-service-fixture|{}|{}|{}",
        fixture.0.display(),
        version.name().trim_end_matches(".vault"),
        id.stored()
    );
    std::mem::forget(fixture);
}

#[test]
#[ignore = "spawned as a different UID by the isolated service-UID harness"]
fn linux_other_uid_open_denied_child() {
    let root = std::env::var_os("PCRYOXY_PC03_LINUX_CHILD_ROOT").unwrap();
    assert!(matches!(
        Linux::open(PathBuf::from(root)),
        Err(StoreError::PermissionDenied)
    ));
    println!("pc03-other-uid-denied");
}

#[test]
fn linux_real_tamper_and_immutable_collision() {
    let fixture = Fixture::new();
    let mut vault = fixture.vault();
    vault.put(b"fixture-only-secret").unwrap();
    let version = vault.commit_staged().unwrap();
    let file = fixture.0.join(version.name());
    let old = std::fs::read(&file).unwrap();
    let backend = Linux::open(&fixture.0).unwrap();
    assert!(matches!(
        backend.persist_version(version, b"must-not-replace"),
        Err(StoreError::CommitUnknown)
    ));
    assert!(std::fs::read(&file).unwrap() == old);
    let mut damaged = old;
    let end = damaged.len() - 1;
    damaged[end] ^= 1;
    std::fs::write(file, damaged).unwrap();
    assert!(matches!(
        Vault::reopen(backend, version),
        Err(StoreError::IntegrityFailed)
    ));
}

#[test]
fn linux_real_symlink_paths_are_refused() {
    let fixture = Fixture::new();
    let alias = fixture.0.join("alias");
    symlink(&fixture.0, &alias).unwrap();
    assert!(Linux::open(&alias).is_err());
    assert!(Linux::initialize(alias.join("new")).is_err());
    assert!(!fixture.0.join("new").exists());
}
