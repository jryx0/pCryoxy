#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use daemon_server::linux_runtime::{
    ABI_VERSION, GeoAssetInput, GeoRootInput, LinuxAbiRuntime, PHASE_READY, TICKET_ENCODED_LEN,
    generate_ticket, load_verified_bridge, load_verified_bridge_with_hook,
};
use plugin_sdk::public_dto::ErrorCode;
use sha2::{Digest, Sha256};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pc18b-linux-abi-{label}-{}-{nanos}",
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
fn load_verified_rejects_sha256_mismatch_and_non_regular_files() {
    let dir = TempDir::new("reject");
    let fake_so = dir.0.join("libpc04_abi.so");
    fs::write(&fake_so, b"not-an-elf").unwrap();
    fs::set_permissions(&fake_so, fs::Permissions::from_mode(0o600)).unwrap();

    let err = load_verified_bridge(&fake_so, 10, [0xAA; 32], &dir.0).err();
    assert!(matches!(err, Some(ErrorCode::IntegrityFailed)));

    let err_dir = load_verified_bridge(&dir.0, 10, [0xAA; 32], &dir.0).err();
    assert!(matches!(err_dir, Some(ErrorCode::IntegrityFailed)));

    let (ticket, verifier) = generate_ticket().ok().expect("ticket");
    assert_eq!(ticket.len(), TICKET_ENCODED_LEN);
    let expected: [u8; 32] = Sha256::digest(ticket.as_bytes()).into();
    assert_eq!(verifier, expected);
}

#[test]
#[ignore = "requires WSL Go 1.27.4 + Zig 0.16.0 + patched Xray v26.11.9 offline cache"]
fn rust_loads_offline_abi_v2_and_go_client_verifies_uid_and_tickets() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let work = TempDir::new("ffi-smoke");
    let so_path = work.0.join("libpc04_abi.so");
    let fixtures_dir = work.0.join("fixtures");

    let go_bin = std::env::var("PC18B_GO_BIN").unwrap_or_else(|_| "go".to_owned());
    let zig_bin = std::env::var("PC18B_ZIG_BIN").unwrap_or_else(|_| "zig".to_owned());
    let xray_tarball = std::env::var("PC18B_XRAY_TARBALL").expect(
        "PC18B_XRAY_TARBALL must point to offline xray-676eaf66.tar.gz \
         (1318088 bytes, sha256 3932cefef227439f569eb3988ca206b505467be075967a4397452a3ffe9ef033)",
    );
    let tarball_bytes = fs::read(&xray_tarball).expect("read cached xray-676eaf66.tar.gz");
    assert_eq!(
        tarball_bytes.len(),
        1_318_088,
        "unexpected xray tarball size"
    );
    let tarball_sha = Sha256::digest(&tarball_bytes);
    assert_eq!(
        format!("{tarball_sha:x}"),
        "3932cefef227439f569eb3988ca206b505467be075967a4397452a3ffe9ef033",
        "unexpected xray tarball sha256"
    );

    let replay_dir = work.0.join("xray-src");
    fs::create_dir_all(&replay_dir).unwrap();
    let untar = Command::new("tar")
        .args([
            "-xzf",
            &xray_tarball,
            "-C",
            replay_dir.to_str().unwrap(),
            "--strip-components=1",
        ])
        .status()
        .unwrap();
    assert!(untar.success(), "extract xray tarball");

    let mut patches: Vec<PathBuf> = fs::read_dir(repo_root.join("upstream-patches"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("00") && name.ends_with(".patch"))
        })
        .collect();
    patches.sort();
    assert!(!patches.is_empty(), "expected upstream-patches/00*.patch");
    for patch in patches {
        let is_0011 = patch
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("0011-"));
        let mut apply = Command::new("git");
        apply.current_dir(&replay_dir).arg("apply");
        if is_0011 {
            apply.arg("--unidiff-zero");
        }
        let status = apply.arg(&patch).status().unwrap();
        assert!(status.success(), "git apply {} failed", patch.display());
    }

    let gomodcache = std::env::var("GOMODCACHE")
        .or_else(|_| std::env::var("PC18B_GOMODCACHE"))
        .expect("GOMODCACHE (or PC18B_GOMODCACHE) must point to the offline Go module cache");

    let bridge_copy = work.0.join("bridge");
    let copy_status = Command::new("cp")
        .arg("-R")
        .arg(repo_root.join("native/xray-bridge"))
        .arg(&bridge_copy)
        .status()
        .unwrap();
    assert!(copy_status.success(), "copy native/xray-bridge");

    fs::copy(
        repo_root.join("tests/integration/bridge/pc18b_rust_abi_client_test.go"),
        bridge_copy.join("pc18b_rust_abi_client_test.go"),
    )
    .unwrap();

    let configure_go = |cmd: &mut Command| {
        cmd.current_dir(&bridge_copy)
            .env("GOMODCACHE", &gomodcache)
            .env("GOTOOLCHAIN", "local")
            .env("GOENV", "off")
            .env("GOWORK", "off")
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOTELEMETRY", "off")
            .env("CGO_ENABLED", "1")
            .env("CC", format!("{zig_bin} cc"));
    };

    let mut mod_cmd = Command::new(&go_bin);
    configure_go(&mut mod_cmd);
    let mod_edit = mod_cmd
        .args([
            "mod",
            "edit",
            &format!(
                "-replace=github.com/xtls/xray-core={}",
                replay_dir.display()
            ),
        ])
        .status()
        .unwrap();
    assert!(mod_edit.success(), "go mod edit replace");

    let mut build_cmd = Command::new(&go_bin);
    configure_go(&mut build_cmd);
    let build = build_cmd
        .args([
            "build",
            "-mod=readonly",
            "-trimpath",
            "-buildvcs=false",
            "-buildmode=c-shared",
            "-o",
            so_path.to_str().unwrap(),
            "./abi/cmd",
        ])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "offline go build -buildmode=c-shared failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    fs::set_permissions(&so_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mut fix_cmd = Command::new(&go_bin);
    configure_go(&mut fix_cmd);
    let fixture_run = fix_cmd
        .args([
            "run",
            "-mod=readonly",
            "./abi/fixture",
            fixtures_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        fixture_run.status.success(),
        "go run ./abi/fixture failed: {}",
        String::from_utf8_lossy(&fixture_run.stderr)
    );

    let so_bytes = fs::read(&so_path).unwrap();
    let expected_sha: [u8; 32] = Sha256::digest(&so_bytes).into();

    // Dynamic R2 fault injection on real offline-built libpc04_abi.so:
    // verify sealed fd blocks pwrite/ftruncate (EPERM) and post-seal disk overwrite
    // does not affect the loaded ABI v2 object.
    let hook_so = work.0.join("libpc04_abi_hook.so");
    fs::copy(&so_path, &hook_so).unwrap();
    fs::set_permissions(&hook_so, fs::Permissions::from_mode(0o600)).unwrap();
    let hook_symbols =
        load_verified_bridge_with_hook(&hook_so, so_bytes.len() as u64, expected_sha, |fd| {
            let evil = b"evil";
            let rc = unsafe { libc::pwrite(fd, evil.as_ptr().cast(), evil.len(), 0) };
            assert_eq!(rc, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            let tr = unsafe { libc::ftruncate(fd, 1) };
            assert_eq!(tr, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            fs::write(&hook_so, b"overwritten-after-seal").unwrap();
            Ok(())
        })
        .ok()
        .expect("load verified ABI v2 shared object after seal hook");
    assert_eq!(unsafe { (hook_symbols.version)() }, ABI_VERSION);

    let stage_dir = work.0.join("stage");
    fs::create_dir_all(&stage_dir).unwrap();
    fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let symbols = *load_verified_bridge(&so_path, so_bytes.len() as u64, expected_sha, &stage_dir)
        .ok()
        .expect("load verified ABI v2 shared object");

    let manifest = fs::read(fixtures_dir.join("manifest.bin")).unwrap();
    assert!(manifest.len() >= 64);
    let mut geoip_sha = [0u8; 32];
    let mut geosite_sha = [0u8; 32];
    geoip_sha.copy_from_slice(&manifest[0..32]);
    geosite_sha.copy_from_slice(&manifest[32..64]);

    let geo_dir = fixtures_dir.join("geo");
    let geo = GeoRootInput {
        id: "default".into(),
        directory: geo_dir.to_string_lossy().into_owned(),
        assets: vec![
            GeoAssetInput {
                path: "geoip.dat".into(),
                sha256: geoip_sha,
            },
            GeoAssetInput {
                path: "geosite.dat".into(),
                sha256: geosite_sha,
            },
        ],
    };
    let config_pb = fs::read(fixtures_dir.join("config.pb")).unwrap();
    let rejected_pb = fs::read(fixtures_dir.join("rejected.pb")).unwrap();
    let uid = fs::metadata(&work.0).unwrap().uid();

    // Verify invalid profile is rejected with PreflightFailed.
    let bad_dir = work.0.join("bad");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let bad_err = LinuxAbiRuntime::start(symbols, &bad_dir, &rejected_pb, &geo, uid).err();
    assert!(matches!(bad_err, Some(ErrorCode::PreflightFailed)));

    // Instance 1: valid UID + ticket 1.
    let inst1_dir = work.0.join("inst1");
    fs::create_dir_all(&inst1_dir).unwrap();
    fs::set_permissions(&inst1_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let inst1 = LinuxAbiRuntime::start(symbols, &inst1_dir, &config_pb, &geo, uid)
        .ok()
        .expect("start ABI v2 instance 1");
    let sock1 = inst1.socket_path().to_path_buf();
    let ticket1 = inst1.ticket().to_owned();
    assert_eq!(
        fs::metadata(&sock1).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(sock1.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let st1 = inst1.status().ok().expect("status 1");
    assert!(st1.ready && st1.phase == PHASE_READY);

    let mut test1 = Command::new(&go_bin);
    configure_go(&mut test1);
    let go_valid = test1
        .env("PC18B_CONTROL_SOCKET", &sock1)
        .env("PC18B_TICKET", &ticket1)
        .args([
            "test",
            "-mod=readonly",
            "-count=1",
            "-v",
            "-run",
            "^TestPC18bRustAbiClient$",
            ".",
        ])
        .output()
        .unwrap();
    assert!(
        go_valid.status.success(),
        "Go client valid/missing/dup/wrong ticket check failed:\n{}\n{}",
        String::from_utf8_lossy(&go_valid.stdout),
        String::from_utf8_lossy(&go_valid.stderr)
    );
    assert!(inst1.close().is_ok());
    assert!(!sock1.exists());

    // Instance 2: mismatched UID -> Go client receives PermissionDenied.
    let inst2_dir = work.0.join("inst2");
    fs::create_dir_all(&inst2_dir).unwrap();
    fs::set_permissions(&inst2_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let inst2 = LinuxAbiRuntime::start(symbols, &inst2_dir, &config_pb, &geo, uid + 1)
        .ok()
        .expect("start ABI v2 instance with mismatched UID");
    assert_ne!(ticket1, inst2.ticket());
    let mut test2 = Command::new(&go_bin);
    configure_go(&mut test2);
    let go_wrong_uid = test2
        .env("PC18B_CONTROL_SOCKET", inst2.socket_path())
        .env("PC18B_TICKET", inst2.ticket())
        .env("PC18B_EXPECT_DENIED", "1")
        .args([
            "test",
            "-mod=readonly",
            "-count=1",
            "-v",
            "-run",
            "^TestPC18bRustAbiClient$",
            ".",
        ])
        .output()
        .unwrap();
    assert!(
        go_wrong_uid.status.success(),
        "Go client wrong-UID check failed:\n{}\n{}",
        String::from_utf8_lossy(&go_wrong_uid.stdout),
        String::from_utf8_lossy(&go_wrong_uid.stderr)
    );
    assert!(inst2.close().is_ok());

    // Instance 3: restart with rotated ticket rejects old ticket1, accepts new ticket.
    let inst3_dir = work.0.join("inst3");
    fs::create_dir_all(&inst3_dir).unwrap();
    fs::set_permissions(&inst3_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let inst3 = LinuxAbiRuntime::start(symbols, &inst3_dir, &config_pb, &geo, uid)
        .ok()
        .expect("start ABI v2 instance 3");
    let mut test3_stale = Command::new(&go_bin);
    configure_go(&mut test3_stale);
    let go_stale = test3_stale
        .env("PC18B_CONTROL_SOCKET", inst3.socket_path())
        .env("PC18B_TICKET", &ticket1)
        .env("PC18B_EXPECT_DENIED", "1")
        .args([
            "test",
            "-mod=readonly",
            "-count=1",
            "-v",
            "-run",
            "^TestPC18bRustAbiClient$",
            ".",
        ])
        .output()
        .unwrap();
    assert!(
        go_stale.status.success(),
        "Go client stale ticket check failed:\n{}\n{}",
        String::from_utf8_lossy(&go_stale.stdout),
        String::from_utf8_lossy(&go_stale.stderr)
    );
    let mut test3_ok = Command::new(&go_bin);
    configure_go(&mut test3_ok);
    let go_ok = test3_ok
        .env("PC18B_CONTROL_SOCKET", inst3.socket_path())
        .env("PC18B_TICKET", inst3.ticket())
        .args([
            "test",
            "-mod=readonly",
            "-count=1",
            "-v",
            "-run",
            "^TestPC18bRustAbiClient$",
            ".",
        ])
        .output()
        .unwrap();
    assert!(
        go_ok.status.success(),
        "Go client rotated ticket check failed:\n{}\n{}",
        String::from_utf8_lossy(&go_ok.stdout),
        String::from_utf8_lossy(&go_ok.stderr)
    );
    assert!(inst3.close().is_ok());
}
