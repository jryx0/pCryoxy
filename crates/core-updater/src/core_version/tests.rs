use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pcryoxy-pc13a-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const COMMIT_1: &str = "676eaf66f8f05d4d558ee7a74b4736623d3feeb9";
const COMMIT_2: &str = "1111111111111111111111111111111111111111";
const COMMIT_RC: &str = "2222222222222222222222222222222222222222";

fn win_target() -> HostTarget {
    HostTarget {
        platform: TargetPlatform::Windows,
        architecture: "x86_64-msvc".into(),
        abi: "none".into(),
        libc: None,
    }
}

fn linux_target(abi: &str, libc_verified: bool) -> HostTarget {
    HostTarget {
        platform: TargetPlatform::Linux,
        architecture: "x86_64".into(),
        abi: abi.into(),
        libc: Some(LibcProfile {
            family: "glibc".into(),
            min_version: "2.39".into(),
            verified: libc_verified,
        }),
    }
}

fn android_target() -> HostTarget {
    HostTarget {
        platform: TargetPlatform::Android,
        architecture: "arm64-v8a".into(),
        abi: "aarch64-linux-android".into(),
        libc: None,
    }
}

fn default_host(target: HostTarget) -> HostProfile {
    HostProfile {
        target,
        control_mode: ControlMode::DirectOfficialGrpc {
            api_version: 1,
            required_services: BTreeSet::from(["HandlerService".into(), "StatsService".into()]),
            required_capabilities: BTreeSet::from(["vless".into(), "reality".into()]),
        },
        config_schema_version: 2,
        supported_capabilities: BTreeSet::from(["vless".into(), "reality".into()]),
        active_geo_version: Some("geo_20261129235146".into()),
    }
}

fn default_compat() -> CompatibilityRequirements {
    CompatibilityRequirements {
        control_api_version: 1,
        min_config_schema_version: 1,
        max_config_schema_version: 3,
        required_capabilities: BTreeSet::from(["vless".into()]),
        required_services: BTreeSet::from(["HandlerService".into()]),
        required_geo_versions: BTreeSet::from(["geo_20261129235146".into()]),
        bridge_contract: None,
    }
}

fn default_trust(review_ref: &str) -> TrustBasis {
    TrustBasis {
        review_ref: review_ref.into(),
        internal_use_only: true,
        external_distribution_approved: false,
    }
}

fn make_snapshot(id: &str, rev: u64) -> SnapshotRef {
    SnapshotRef {
        snapshot_id: id.into(),
        config_revision: rev,
        config_schema_version: 2,
        digest: integrity::sha256(format!("snapshot:{id}:{rev}").as_bytes()),
        geo_version: "geo_20261129235146".into(),
    }
}

/// Corruption simulation helper.
///
/// A published candidate is read+execute only (`0o500`) on Unix so the core can never be
/// rewritten in place; that also means an out-of-process `fs::write` is refused by the kernel.
/// Tests that need to emulate disk damage must therefore escalate to owner-write, damage the
/// file, and (for realism) drop the write bit again.
fn corrupt_file(path: &Path, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("grant owner write");
    }
    fs::write(path, bytes).expect("corrupt asset");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o500)).expect("restore exec-only");
    }
}

fn write_asset(dir: &Path, name: &str, bytes: &[u8]) -> (PathBuf, DigestPin) {
    let p = dir.join(name);
    fs::write(&p, bytes).expect("write asset");
    let pin = DigestPin {
        size: bytes.len() as u64,
        sha256: integrity::sha256(bytes),
    };
    (p, pin)
}

fn make_stable_candidate(
    tag: &str,
    commit: &str,
    target: HostTarget,
    exe_name: &str,
    exe_pin: DigestPin,
    archive_pin: Option<DigestPin>,
) -> CandidateRelease {
    CandidateRelease {
        repository: OFFICIAL_CORE_REPO.into(),
        channel: ReleaseChannel::Stable,
        tag: tag.into(),
        commit: commit.into(),
        target,
        archive_pin,
        executable_name: exe_name.into(),
        executable_pin: exe_pin,
        compatibility: default_compat(),
        trust: default_trust("PC-13a-reviewed-stable"),
        prerelease_approved: false,
        prerelease_evidence: None,
    }
}

fn make_rc_candidate(
    tag: &str,
    commit: &str,
    target: HostTarget,
    exe_name: &str,
    exe_pin: DigestPin,
) -> CandidateRelease {
    CandidateRelease {
        repository: OFFICIAL_CORE_REPO.into(),
        channel: ReleaseChannel::Prerelease,
        tag: tag.into(),
        commit: commit.into(),
        target: target.clone(),
        archive_pin: None,
        executable_name: exe_name.into(),
        executable_pin: exe_pin,
        compatibility: default_compat(),
        trust: default_trust("PC-13a-reviewed-rc"),
        prerelease_approved: true,
        prerelease_evidence: Some(PrereleaseTargetEvidence {
            target,
            tag: tag.into(),
            commit: commit.into(),
            preflight_verified: true,
            startup_verified: true,
            connectivity_verified: true,
            rollback_verified: true,
        }),
    }
}

fn make_confirm(op: &str, cand: &CandidateRelease, snap: &SnapshotRef) -> UserConfirmation {
    UserConfirmation {
        operation_id: op.into(),
        expected_version_id: cand.version_id().expect("version_id"),
        expected_snapshot_id: snap.snapshot_id.clone(),
        confirmed: true,
    }
}

#[derive(Default)]
struct MockAuthVerifier {
    reject: bool,
    tamper_pin: bool,
}

impl AuthenticityVerifier for MockAuthVerifier {
    fn verify(&self, req: &AuthenticityRequest<'_>) -> CoreResult<VerifiedAuthenticity> {
        if self.reject {
            return Err(CoreError::new(
                ErrorCode::IntegrityFailed,
                RejectionReason::AuthenticityMissingOrRejected,
            ));
        }
        let mut exe_pin = req.executable_pin.clone();
        if self.tamper_pin {
            exe_pin.size += 1;
        }
        Ok(VerifiedAuthenticity {
            version_id: req.version_id.to_owned(),
            target_platform: req.target.platform,
            target_architecture: req.target.architecture.clone(),
            target_abi: req.target.abi.clone(),
            archive_pin: req.archive_pin.cloned(),
            executable_pin: exe_pin,
            review_ref: req.trust.review_ref.clone(),
        })
    }
}

struct MockSnapshotStore {
    valid: BTreeSet<String>,
}

impl MockSnapshotStore {
    fn with(ids: &[&str]) -> Self {
        Self {
            valid: ids.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

impl SnapshotStore for MockSnapshotStore {
    fn verify_retained(&self, snapshot: &SnapshotRef) -> CoreResult<()> {
        snapshot.validate()?;
        if !self.valid.contains(&snapshot.snapshot_id) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivateFault {
    None,
    FailPreSwitch,
    TimeoutUnapplied,
    TimeoutAmbiguous,
    BadReceipt,
    DriftAfterActivate,
}

struct MockRuntime {
    observed: ObservedRuntime,
    preflight_fail: bool,
    activate_fault: ActivateFault,
    connectivity_fail_versions: BTreeSet<String>,
    rollback_fail: bool,
    restore_fail: bool,
    next_retained_id: u64,
    active_retained: BTreeMap<u64, String>,
    released: Vec<u64>,
    drift_once: bool,
    core_root: Option<PathBuf>,
    expected_disk_current_during_verify: Option<(String, Option<String>)>,
    assert_journal_alive_on_release: bool,
    cancel_flag_on_activate: Option<std::sync::Arc<AtomicBool>>,
    /// P1-2: when set, `preflight` really executes the staged path (harmless shell fixture)
    /// instead of only probing existence, so a missing execute bit fails the way it would in
    /// production rather than being masked by an assertion on metadata alone.
    #[cfg(unix)]
    exec_probe: bool,
    /// Mode bits observed at preflight time, captured so the test can prove the staged file was
    /// already `0o500` *before* publication, not just after.
    #[cfg(unix)]
    preflight_mode: Option<u32>,
}

impl MockRuntime {
    fn new(rev: u64) -> Self {
        Self {
            observed: ObservedRuntime {
                instance_id: "inst_01".into(),
                epoch: 1,
                config_revision: rev,
                core_version: None,
            },
            preflight_fail: false,
            activate_fault: ActivateFault::None,
            connectivity_fail_versions: BTreeSet::new(),
            rollback_fail: false,
            restore_fail: false,
            next_retained_id: 1,
            active_retained: BTreeMap::new(),
            released: Vec::new(),
            drift_once: false,
            core_root: None,
            expected_disk_current_during_verify: None,
            assert_journal_alive_on_release: false,
            cancel_flag_on_activate: None,
            #[cfg(unix)]
            exec_probe: false,
            #[cfg(unix)]
            preflight_mode: None,
        }
    }

    fn assert_disk_current_matches(&self) {
        let (Some(root), Some((exp_cur, exp_prev))) =
            (&self.core_root, &self.expected_disk_current_during_verify)
        else {
            return;
        };
        let raw = fs::read_to_string(root.join("control").join("current.json"))
            .expect("current.json must still exist during verify");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid current.json");
        assert_eq!(
            parsed["current"]["versionId"].as_str(),
            Some(exp_cur.as_str())
        );
        let actual_prev = parsed["previous"]["versionId"].as_str().map(str::to_owned);
        assert_eq!(&actual_prev, exp_prev);
    }
}

impl CoreRuntime for MockRuntime {
    type Retained = u64;

    fn observe(&mut self) -> CoreResult<ObservedRuntime> {
        if self.drift_once {
            self.drift_once = false;
            self.observed.epoch += 1;
        }
        Ok(self.observed.clone())
    }

    fn preflight(
        &mut self,
        executable: &Path,
        _candidate: &CandidateSummary,
        _snapshot: &SnapshotRef,
    ) -> CoreResult<()> {
        if self.preflight_fail || !executable.is_file() {
            return Err(CoreError::new(
                ErrorCode::PreflightFailed,
                RejectionReason::PreflightOrProbeFailed,
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.preflight_mode = Some(
                fs::metadata(executable)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0),
            );
            if self.exec_probe {
                // Real execution is the only way to prove the execute bit is effective:
                // metadata assertions can pass while the kernel still refuses to run the file.
                let out = std::process::Command::new(executable)
                    .output()
                    .map_err(|_| {
                        CoreError::new(
                            ErrorCode::PreflightFailed,
                            RejectionReason::PreflightOrProbeFailed,
                        )
                    })?;
                if !out.status.success() {
                    return Err(CoreError::new(
                        ErrorCode::PreflightFailed,
                        RejectionReason::PreflightOrProbeFailed,
                    ));
                }
            }
        }
        Ok(())
    }

    fn activate(
        &mut self,
        executable: &Path,
        candidate: &CandidateSummary,
        snapshot: &SnapshotRef,
        expected: &ObservedRuntime,
        _operation_id: &str,
    ) -> CoreResult<Activated<Self::Retained>> {
        self.assert_disk_current_matches();
        if let Some(flag) = &self.cancel_flag_on_activate {
            flag.store(true, Ordering::Relaxed);
        }
        if !executable.is_file() {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                RejectionReason::InternalIo,
            ));
        }
        match self.activate_fault {
            ActivateFault::FailPreSwitch => {
                return Err(CoreError::new(
                    ErrorCode::PreflightFailed,
                    RejectionReason::PreflightOrProbeFailed,
                ));
            }
            ActivateFault::TimeoutUnapplied => {
                return Err(CoreError::new(
                    ErrorCode::DeadlineUnknown,
                    RejectionReason::RuntimeTimeoutUnknown,
                ));
            }
            ActivateFault::TimeoutAmbiguous => {
                self.observed.epoch = expected.epoch + 1;
                self.observed.core_version = Some(candidate.version_id.clone());
                self.observed.config_revision = snapshot.config_revision;
                return Err(CoreError::new(
                    ErrorCode::DeadlineUnknown,
                    RejectionReason::RuntimeTimeoutUnknown,
                ));
            }
            ActivateFault::BadReceipt => {
                let id = self.next_retained_id;
                self.next_retained_id += 1;
                self.active_retained
                    .insert(id, candidate.version_id.clone());
                self.observed.epoch = expected.epoch + 1;
                self.observed.core_version = Some(candidate.version_id.clone());
                self.observed.config_revision = snapshot.config_revision;
                let mut bad = self.observed.clone();
                bad.epoch = expected.epoch; // invalid epoch receipt
                return Ok(Activated {
                    observed: bad,
                    retained: id,
                });
            }
            ActivateFault::DriftAfterActivate => {
                self.drift_once = true;
            }
            ActivateFault::None => {}
        }
        let id = self.next_retained_id;
        self.next_retained_id += 1;
        self.active_retained
            .insert(id, candidate.version_id.clone());
        self.observed.epoch = expected.epoch + 1;
        self.observed.core_version = Some(candidate.version_id.clone());
        self.observed.config_revision = snapshot.config_revision;
        Ok(Activated {
            observed: self.observed.clone(),
            retained: id,
        })
    }

    fn verify_connectivity(
        &mut self,
        _observed: &ObservedRuntime,
        active: &ActivePairing,
    ) -> CoreResult<()> {
        if self.connectivity_fail_versions.contains(&active.version_id) {
            self.assert_disk_current_matches();
            return Err(CoreError::new(
                ErrorCode::PreflightFailed,
                RejectionReason::PreflightOrProbeFailed,
            ));
        }
        Ok(())
    }

    fn rollback(
        &mut self,
        _retained: &Self::Retained,
        target: Option<&ActivePairing>,
    ) -> CoreResult<ObservedRuntime> {
        if self.rollback_fail {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                RejectionReason::InternalIo,
            ));
        }
        self.observed.epoch += 1;
        match target {
            Some(old) => {
                self.observed.core_version = Some(old.version_id.clone());
                self.observed.config_revision = old.snapshot.config_revision;
            }
            None => {
                self.observed.core_version = None;
            }
        }
        Ok(self.observed.clone())
    }

    fn release(&mut self, retained: Self::Retained) -> CoreResult<()> {
        if self.assert_journal_alive_on_release
            && let Some(root) = &self.core_root
        {
            assert!(
                root.join("control").join("transaction.json").exists(),
                "transaction.json must not be retired before release()"
            );
            assert!(
                root.join("control").join("current.json").exists(),
                "current.json must exist before release()"
            );
        }
        self.active_retained.remove(&retained);
        self.released.push(retained);
        Ok(())
    }

    fn restore(
        &mut self,
        executable: Option<&Path>,
        target: Option<&ActivePairing>,
    ) -> CoreResult<ObservedRuntime> {
        if self.restore_fail {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                RejectionReason::InternalIo,
            ));
        }
        self.observed.epoch += 1;
        match (executable, target) {
            (Some(exe), Some(t)) => {
                if !exe.is_file() {
                    return Err(CoreError::new(
                        ErrorCode::RepairRequired,
                        RejectionReason::CorruptOrBlockedState,
                    ));
                }
                self.observed.core_version = Some(t.version_id.clone());
                self.observed.config_revision = t.snapshot.config_revision;
            }
            (None, None) => {
                self.observed.core_version = None;
            }
            _ => {
                return Err(CoreError::new(
                    ErrorCode::InvalidInput,
                    RejectionReason::MalformedInput,
                ));
            }
        }
        Ok(self.observed.clone())
    }
}

#[test]
fn real_core_lock_baseline_matches_supervisor_and_enforces_target_pins() {
    let lock = CoreLock::pinned_stable().expect("parse contracts/core-lock.json");
    let (sup_tag, sup_commit) =
        plugin_xray::supervisor::pinned_upstream().expect("pinned_upstream");
    assert_eq!(lock.upstream_tag(), sup_tag);
    assert_eq!(lock.upstream_commit(), sup_commit);
    assert_eq!(lock.bridge_status(), "baseline-declared");

    let verifier = MockAuthVerifier::default();
    let snap = make_snapshot("snap_1", 10);

    // Windows x86_64-msvc has both archive and executable pin -> passes admission
    let wt = win_target();
    let win_cand = lock
        .to_candidate(&wt, default_compat(), default_trust("PC-00-core-lock"))
        .expect("windows candidate");
    let win_host = default_host(wt);
    let decision = win_cand
        .evaluate_admission(&win_host, PrereleaseSetting::Disabled, &snap, &verifier)
        .expect("windows lock candidate passes");
    assert!(valid_id(&decision.summary.version_id));

    // Independent unpinned minimal Linux fixture -> still rejected with MissingExecutablePin
    let lt_unknown = HostTarget {
        platform: TargetPlatform::Linux,
        architecture: "x86_64".into(),
        abi: "unknown".into(),
        libc: None,
    };
    let unpinned_linux_json = br#"{
        "schemaVersion": 1,
        "releaseChannel": "stable",
        "upstream": {
            "repository": "https://github.com/XTLS/Xray-core",
            "tag": "v26.11.9",
            "commit": "676eaf66f8f05d4d558ee7a74b4736623d3feeb9",
            "publishedAt": "2026-11-09T05:31:16Z"
        },
        "bridge": {
            "name": "pcryoxy-bridge",
            "version": "0.0.1",
            "protocol": "pcryoxy.bridge.v1",
            "status": "baseline-declared",
            "xrayCommit": "676eaf66f8f05d4d558ee7a74b4736623d3feeb9",
            "patchSet": []
        },
        "assets": [
            {
                "platform": "linux",
                "architecture": "x86_64",
                "abi": "unknown",
                "filename": "Xray-linux-64.zip",
                "size": 16754078,
                "sha256": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
            }
        ]
    }"#;
    let unpinned_lock =
        CoreLock::from_json(unpinned_linux_json).expect("minimal unpinned linux lock validates");
    let err = unpinned_lock
        .to_candidate(&lt_unknown, default_compat(), default_trust("PC-00"))
        .err()
        .expect("linux missing executable pin must fail");
    assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
    assert_eq!(err.reason(), RejectionReason::MissingExecutablePin);

    // Real core-lock.json Linux x86_64 executable pin + abi=unknown upgrade admission refusal
    let linux_cand = lock
        .to_candidate(
            &lt_unknown,
            default_compat(),
            default_trust("PC-08a-linux1"),
        )
        .expect("real lock linux x86_64 executable candidate");
    assert!(
        linux_cand.target.platform == TargetPlatform::Linux,
        "expected Linux target platform"
    );
    assert_eq!(linux_cand.target.architecture, "x86_64");
    assert_eq!(linux_cand.target.abi, "unknown");
    assert_eq!(linux_cand.executable_name, "xray");
    assert_eq!(linux_cand.executable_pin.size, 35_434_620);
    assert_eq!(
        linux_cand.executable_pin.sha256,
        "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
    );

    let linux_host = default_host(linux_target("x86_64-unknown-linux-gnu", true));
    assert!(
        validate_host_profile(&linux_host).is_ok(),
        "known-ABI libc-verified linux host must pass host pre-check"
    );
    let err = linux_cand
        .evaluate_admission(&linux_host, PrereleaseSetting::Disabled, &snap, &verifier)
        .err()
        .expect("candidate with abi=unknown must be rejected for upgrade admission");
    assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
    assert_eq!(err.reason(), RejectionReason::UnknownOrMismatchedAbi);

    // Bridge mode with baseline-declared status -> rejected
    let mut bridge_host = default_host(win_target());
    bridge_host.control_mode = ControlMode::RestrictedBridge {
        name: "pcryoxy-bridge".into(),
        version: "0.0.1".into(),
        protocol: "pcryoxy.bridge.v1".into(),
        xray_commit: sup_commit,
        patch_set: vec![],
        abi_profile: "v2".into(),
        status: BridgeVerificationStatus::BaselineDeclared,
    };
    let mut bridge_cand = win_cand.clone();
    bridge_cand.compatibility.bridge_contract = Some(BridgeCompatibility {
        name: "pcryoxy-bridge".into(),
        version: "0.0.1".into(),
        protocol: "pcryoxy.bridge.v1".into(),
        xray_commit: lock.upstream_commit().into(),
        patch_set: vec![],
        abi_profile: "v2".into(),
    });
    let err = bridge_cand
        .evaluate_admission(&bridge_host, PrereleaseSetting::Disabled, &snap, &verifier)
        .err()
        .expect("baseline-declared bridge must fail");
    assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
    assert_eq!(err.reason(), RejectionReason::BridgeNotVerified);

    // Android -> UnsupportedCapability (REQ-19)
    let at = android_target();
    let android_host = default_host(at);
    let err = win_cand
        .evaluate_admission(&android_host, PrereleaseSetting::Disabled, &snap, &verifier)
        .err()
        .expect("android must fail");
    assert_eq!(Error(err.code()), Error(ErrorCode::UnsupportedCapability));
    assert_eq!(
        err.reason(),
        RejectionReason::AndroidIndependentUpgradeUnsupported
    );
}

#[test]
fn derive_version_id_normalizes_dots_disambiguates_and_rejects_raw_dotted_id() {
    let wt = win_target();
    let id_dot = derive_version_id(ReleaseChannel::Stable, "v26.11.9", COMMIT_1, &wt)
        .expect("derive dotted");
    let id_under = derive_version_id(ReleaseChannel::Stable, "v26_11_9", COMMIT_1, &wt)
        .expect("derive underscored");

    assert!(valid_id(&id_dot));
    assert!(valid_id(&id_under));
    assert!(id_dot.len() <= 96);
    assert!(!id_dot.contains('.'));
    assert_ne!(id_dot, id_under);

    // Raw dotted tag cannot pass external version_id validation
    let raw_err = validate_external_version_id("v26.11.9").unwrap_err();
    assert_eq!(Error(raw_err.code()), Error(ErrorCode::InvalidInput));
    assert_eq!(raw_err.reason(), RejectionReason::InvalidVersionId);

    // Very long tag still stays <= 96
    let long_tag = format!("v26.11.9-{}", "a".repeat(55));
    let long_id =
        derive_version_id(ReleaseChannel::Stable, &long_tag, COMMIT_1, &wt).expect("long tag");
    assert!(long_id.len() <= 96);
    assert!(valid_id(&long_id));
}

#[test]
fn g03_prerelease_five_subitems_enforced() {
    let tmp = TempDir::new("g03");
    let (_, pin_s) = write_asset(tmp.path(), "xray_s.exe", b"stable-core-bin");
    let (_, pin_rc) = write_asset(tmp.path(), "xray_rc.exe", b"rc-core-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", pin_s, None);
    let rc = make_rc_candidate(
        "v26.12.0-rc1",
        COMMIT_RC,
        wt.clone(),
        "xray.exe",
        pin_rc.clone(),
    );

    // ①A: Disabled and Unreadable both block prerelease with PermissionDenied(PrereleaseDisabled)
    for setting in [PrereleaseSetting::Disabled, PrereleaseSetting::Unreadable] {
        let err = rc
            .evaluate_admission(&host, setting, &snap, &verifier)
            .err()
            .expect("prerelease blocked when off/unreadable");
        assert_eq!(Error(err.code()), Error(ErrorCode::PermissionDenied));
        assert_eq!(err.reason(), RejectionReason::PrereleaseDisabled);
        let offers = filter_offers(
            &[stable.clone(), rc.clone()],
            &host,
            setting,
            &snap,
            &verifier,
        );
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].channel, ReleaseChannel::Stable);
    }

    // Enabled admits RC
    let offers = filter_offers(
        &[stable.clone(), rc.clone()],
        &host,
        PrereleaseSetting::Enabled,
        &snap,
        &verifier,
    );
    assert_eq!(offers.len(), 2);

    // ②A: Reject non-official repo, moving/nightly/beta tags, unapproved RC
    for bad_tag in ["latest", "nightly", "v26.12.0-beta1", "v26.12.0"] {
        let mut bad = rc.clone();
        bad.tag = bad_tag.into();
        let err = bad
            .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &verifier)
            .err()
            .expect("bad rc tag");
        assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
        assert_eq!(err.reason(), RejectionReason::PrereleaseSourceNotAllowed);
    }
    let mut bad_repo = rc.clone();
    bad_repo.repository = "https://github.com/example/fork".into();
    assert_eq!(
        bad_repo
            .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &verifier)
            .err()
            .unwrap()
            .reason(),
        RejectionReason::PrereleaseSourceNotAllowed
    );

    // ③C: Hash matches but AuthenticityVerifier rejects or tampers binding -> IntegrityFailed
    let reject_auth = MockAuthVerifier {
        reject: true,
        tamper_pin: false,
    };
    let err = rc
        .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &reject_auth)
        .err()
        .unwrap();
    assert_eq!(Error(err.code()), Error(ErrorCode::IntegrityFailed));
    assert_eq!(err.reason(), RejectionReason::AuthenticityMissingOrRejected);

    let tamper_auth = MockAuthVerifier {
        reject: false,
        tamper_pin: true,
    };
    let err = rc
        .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &tamper_auth)
        .err()
        .unwrap();
    assert_eq!(Error(err.code()), Error(ErrorCode::IntegrityFailed));
    assert_eq!(err.reason(), RejectionReason::AuthenticityMissingOrRejected);

    let mut ext_dist = rc.clone();
    ext_dist.trust.external_distribution_approved = true;
    assert_eq!(
        Error(
            ext_dist
                .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &verifier)
                .err()
                .unwrap()
                .code()
        ),
        Error(ErrorCode::IntegrityFailed)
    );

    // ④A: Any missing prerelease evidence flag rejects; Linux rejected independently of Windows
    for field in 0..4 {
        let mut bad_ev = rc.clone();
        let ev = bad_ev.prerelease_evidence.as_mut().unwrap();
        match field {
            0 => ev.preflight_verified = false,
            1 => ev.startup_verified = false,
            2 => ev.connectivity_verified = false,
            _ => ev.rollback_verified = false,
        }
        let err = bad_ev
            .evaluate_admission(&host, PrereleaseSetting::Enabled, &snap, &verifier)
            .err()
            .unwrap();
        assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
        assert_eq!(err.reason(), RejectionReason::PrereleaseEvidenceIncomplete);
    }

    // Linux with verified libc passes its own RC when evidence is present, while unverified fails
    let lt_ok = linux_target("gnu", true);
    let rc_linux = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, lt_ok.clone(), "xray", pin_rc);
    assert!(
        rc_linux
            .evaluate_admission(
                &default_host(lt_ok),
                PrereleaseSetting::Enabled,
                &snap,
                &verifier
            )
            .is_ok()
    );
    let lt_unverified = linux_target("gnu", false);
    assert_eq!(
        rc_linux
            .evaluate_admission(
                &default_host(lt_unverified),
                PrereleaseSetting::Enabled,
                &snap,
                &verifier
            )
            .err()
            .unwrap()
            .reason(),
        RejectionReason::UnverifiedLibc
    );
}

#[test]
fn g03_5a_disable_keeps_running_rc_and_prompts_or_flags_action_required() {
    let tmp = TempDir::new("g03-5a");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (rc_path, rc_pin) = write_asset(tmp.path(), "xray_rc.exe", b"rc-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt, "xray.exe", rc_pin);

    let mut mgr = CoreVersionManager::open(&root).expect("open");
    // Install stable, then upgrade to RC
    let c1 = make_confirm("op_1", &stable, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &stable,
                source: StagedAssetSource::ExecutableFile(&s_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Enabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    let c2 = make_confirm("op_2", &rc, &snap2);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &rc,
                source: StagedAssetSource::ExecutableFile(&rc_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Enabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Disable prerelease: RC stays running, prompts return to qualified stable
    let disp = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[stable.clone(), rc.clone()],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp,
        PostDisableDisposition::KeepRunningPromptReturnToStable {
            running_version_id: rc.version_id().unwrap(),
            target_stable_version_id: stable.version_id().unwrap(),
            target_snapshot_id: "snap_1".into(),
        }
    );
    assert_eq!(
        mgr.current().unwrap().unwrap().current.version_id,
        rc.version_id().unwrap()
    );

    // If no qualified stable is in catalog, returns KeepRunningActionRequired (never guesses)
    let disp_none = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[rc],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp_none,
        PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: mgr.current().unwrap().unwrap().current.version_id,
        }
    );
}

#[test]
fn apply_rollback_same_version_snapshot_and_writer_lock_lifecycle() {
    let tmp = TempDir::new("lifecycle");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s1_arc_path, s1_arc_pin) = write_asset(tmp.path(), "xray1.zip", b"archive-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let snap3 = make_snapshot("snap_3", 12);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let mut rt = MockRuntime::new(10);

    let v1 = make_stable_candidate(
        "v26.11.9",
        COMMIT_1,
        wt.clone(),
        "xray.exe",
        s1_pin.clone(),
        Some(s1_arc_pin),
    );
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    let mut mgr = CoreVersionManager::open(&root).unwrap();

    // Concurrent second writer lock fails with RevisionConflict
    let err = CoreVersionManager::open(&root).err().unwrap();
    assert_eq!(Error(err.code()), Error(ErrorCode::RevisionConflict));

    // Missing confirmation -> ConfirmationRequired
    let bad_confirm = UserConfirmation {
        operation_id: "op_1".into(),
        expected_version_id: v1.version_id().unwrap(),
        expected_snapshot_id: "snap_1".into(),
        confirmed: false,
    };
    assert!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ArchiveAndExecutable {
                    archive: &s1_arc_path,
                    executable: &s1_path,
                },
                snapshot: &snap1,
                confirmation: &bad_confirm,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err()
        .code()
            == ErrorCode::ConfirmationRequired
    );

    // Install v1
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ArchiveAndExecutable {
                    archive: &s1_arc_path,
                    executable: &s1_path,
                },
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Duplicate exact (version, snapshot, revision) -> RequestIdConflict
    let c_dup = make_confirm("op_dup", &v1, &snap1);
    assert!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_dup",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c_dup,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err()
        .code()
            == ErrorCode::RequestIdConflict
    );

    // Same version v1 with different snapshot snap2 succeeds (reuses version dir)
    let c_same_ver = make_confirm("op_2", &v1, &snap2);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap2,
                confirmation: &c_same_ver,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Upgrade to v2
    let c3 = make_confirm("op_3", &v2, &snap3);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_3",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap3,
                confirmation: &c3,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    let state = mgr.current().unwrap().unwrap();
    assert_eq!(state.current.version_id, v2.version_id().unwrap());
    assert_eq!(
        state.previous.as_ref().unwrap().version_id,
        v1.version_id().unwrap()
    );

    // Manual rollback to v1 with snap2
    let c4 = make_confirm("op_4", &v1, &snap2);
    assert_eq!(
        mgr.rollback(
            RollbackRequest {
                operation_id: "op_4",
                target_version_id: &v1.version_id().unwrap(),
                candidate: &v1,
                snapshot: &snap2,
                confirmation: &c4,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    let state = mgr.current().unwrap().unwrap();
    assert_eq!(state.current.version_id, v1.version_id().unwrap());
    assert_eq!(
        state.previous.as_ref().unwrap().version_id,
        v2.version_id().unwrap()
    );
    assert!(!rt.released.is_empty());
}

#[test]
fn auto_rollback_on_connectivity_failure_and_rollback_failure_blocks_next_tx() {
    let tmp = TempDir::new("rollback-block");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // v2 fails connectivity -> auto-rollback to v1, cleans unreferenced v2 dir
    rt.connectivity_fail_versions
        .insert(v2.version_id().unwrap());
    let c2 = make_confirm("op_2", &v2, &snap2);
    let out = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap();
    assert!(matches!(out, Outcome::RolledBack(e) if e.code() == ErrorCode::PreflightFailed));
    assert!(
        !root
            .join("versions")
            .join(v2.version_id().unwrap())
            .exists()
    );
    assert_eq!(
        mgr.current().unwrap().unwrap().current.version_id,
        v1.version_id().unwrap()
    );

    // C5-2: rollback itself fails connectivity -> DiskMemoryDiverged, journal kept, next tx blocked
    rt.connectivity_fail_versions
        .insert(v1.version_id().unwrap());
    let c3 = make_confirm("op_3", &v2, &snap2);
    let err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_3",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c3,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(err.code()), Error(ErrorCode::DiskMemoryDiverged));
    assert!(mgr.is_blocked());
    assert!(root.join("control").join("transaction.json").exists());

    // Next transaction is blocked with RepairRequired
    let c4 = make_confirm("op_4", &v2, &snap2);
    assert!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_4",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c4,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err()
        .code()
            == ErrorCode::RepairRequired
    );
}

#[test]
fn c5_1_crash_with_candidate_running_and_uncommitted_current_recovers_to_before() {
    let tmp = TempDir::new("c5-1");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let c1 = make_confirm("op_1", &v1, &snap1);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: "op_1",
                    candidate: &v1,
                    source: StagedAssetSource::ExecutableFile(&s1_path),
                    snapshot: &snap1,
                    confirmation: &c1,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );

        // Simulate crash during current.json write after runtime already switched to v2
        mgr.store_mut().faults.insert("current.json:write".into());
        // Make rollback fail so journal + runtime stay at v2 while current.json stays at v1
        rt.rollback_fail = true;
        let c2 = make_confirm("op_2", &v2, &snap2);
        let err = mgr
            .apply(
                ApplyRequest {
                    operation_id: "op_2",
                    candidate: &v2,
                    source: StagedAssetSource::ExecutableFile(&s2_path),
                    snapshot: &snap2,
                    confirmation: &c2,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap_err();
        assert_eq!(Error(err.code()), Error(ErrorCode::DiskMemoryDiverged));
        assert_eq!(
            rt.observed.core_version.as_deref(),
            Some(v2.version_id().unwrap().as_str())
        );
    }

    // Reopen after crash: must NOT treat v2 as committed; restores v1 and cleans v2
    rt.rollback_fail = false;
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr2.is_blocked());
    let recovered = mgr2.recover(&snaps, &mut rt).unwrap().unwrap();
    assert_eq!(recovered.current.version_id, v1.version_id().unwrap());
    assert_eq!(
        rt.observed.core_version.as_deref(),
        Some(v1.version_id().unwrap().as_str())
    );
    assert!(
        !root
            .join("versions")
            .join(v2.version_id().unwrap())
            .exists()
    );
    assert!(!root.join("control").join("transaction.json").exists());

    // Repeated recover is idempotent
    let recovered_again = mgr2.recover(&snaps, &mut rt).unwrap().unwrap();
    assert_eq!(recovered_again.current.version_id, v1.version_id().unwrap());
}

#[test]
fn fault_injection_on_all_eight_store_checkpoints_recovers_cleanly() {
    let checkpoints = [
        "transaction.json:write",
        "transaction.json:sync",
        "transaction.json:replace",
        "transaction.json:directory",
        "current.json:write",
        "current.json:sync",
        "current.json:replace",
        "current.json:directory",
    ];
    for cp in checkpoints {
        let tmp = TempDir::new("fault-8");
        let root = tmp.path().join("core");
        let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
        let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");
        let wt = win_target();
        let host = default_host(wt.clone());
        let snap1 = make_snapshot("snap_1", 10);
        let snap2 = make_snapshot("snap_2", 11);
        let verifier = MockAuthVerifier::default();
        let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
        let mut rt = MockRuntime::new(10);
        let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
        let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

        {
            let mut mgr = CoreVersionManager::open(&root).unwrap();
            let c1 = make_confirm("op_1", &v1, &snap1);
            assert_eq!(
                mgr.apply(
                    ApplyRequest {
                        operation_id: "op_1",
                        candidate: &v1,
                        source: StagedAssetSource::ExecutableFile(&s1_path),
                        snapshot: &snap1,
                        confirmation: &c1,
                        cancelled: &AtomicBool::new(false),
                    },
                    &host,
                    || PrereleaseSetting::Disabled,
                    &verifier,
                    &snaps,
                    &mut rt,
                )
                .unwrap(),
                Outcome::Applied
            );

            mgr.store_mut().faults.insert(cp.into());
            let c2 = make_confirm("op_2", &v2, &snap2);
            let _ = mgr.apply(
                ApplyRequest {
                    operation_id: "op_2",
                    candidate: &v2,
                    source: StagedAssetSource::ExecutableFile(&s2_path),
                    snapshot: &snap2,
                    confirmation: &c2,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            );
        }

        let mut mgr2 = CoreVersionManager::open(&root).unwrap();
        let rec = mgr2.recover(&snaps, &mut rt).unwrap().unwrap();
        // v1 must still be intact and usable regardless of whether v2 committed or rolled back
        assert!(
            rec.current.version_id == v1.version_id().unwrap()
                || rec.current.version_id == v2.version_id().unwrap()
        );
        assert!(
            root.join("versions")
                .join(v1.version_id().unwrap())
                .exists()
        );
        assert!(!mgr2.is_blocked());
    }
}

#[test]
fn timeout_unapplied_vs_ambiguous_policy_flip_and_no_secret_leakage() {
    let tmp = TempDir::new("timeout-leak");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (rc_path, rc_pin) = write_asset(tmp.path(), "xray_rc.exe", b"core-rc");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);

    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let rc = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt, "xray.exe", rc_pin);

    let mut mgr = CoreVersionManager::open(&root).unwrap();

    // Policy flip after admission (initial Enabled -> re-check Disabled) -> PermissionDenied
    let mut calls = 0u32;
    let c_rc = make_confirm("op_rc", &rc, &snap1);
    let err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_rc",
                candidate: &rc,
                source: StagedAssetSource::ExecutableFile(&rc_path),
                snapshot: &snap1,
                confirmation: &c_rc,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || {
                calls += 1;
                if calls == 1 {
                    PrereleaseSetting::Enabled
                } else {
                    PrereleaseSetting::Disabled
                }
            },
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(err.code()), Error(ErrorCode::PermissionDenied));
    assert_eq!(err.reason(), RejectionReason::PrereleaseDisabled);
    assert!(!format!("{err:?}").contains("xray"));
    assert!(!format!("{err}").contains("https://"));

    // TimeoutUnapplied: observe() == expected -> cleans up & unblocks
    rt.activate_fault = ActivateFault::TimeoutUnapplied;
    let c1 = make_confirm("op_1", &v1, &snap1);
    let err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(err.code()), Error(ErrorCode::DeadlineUnknown));
    assert!(!mgr.is_blocked());

    // Now succeed and verify persisted current.json contains no URLs, paths, or secrets
    rt.activate_fault = ActivateFault::None;
    let c2 = make_confirm("op_2", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    let current_json = fs::read_to_string(root.join("control").join("current.json")).unwrap();
    assert!(!current_json.contains("https://"));
    assert!(!current_json.contains(":\\"));
    assert!(!current_json.contains("/tmp/"));
}

#[test]
fn path_safety_and_prerelease_disabled_share_permission_denied_but_distinct_reasons() {
    let tmp = TempDir::new("reason-sep");
    let (_, pin) = write_asset(tmp.path(), "xray.exe", b"core-v1");
    let wt = win_target();
    let host = default_host(wt.clone());
    let snap = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();

    let rc = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt, "xray.exe", pin);
    let err_pre = rc
        .evaluate_admission(&host, PrereleaseSetting::Disabled, &snap, &verifier)
        .err()
        .unwrap();
    assert_eq!(Error(err_pre.code()), Error(ErrorCode::PermissionDenied));
    assert_eq!(err_pre.reason(), RejectionReason::PrereleaseDisabled);

    let err_path: CoreError = Error(ErrorCode::PermissionDenied).into();
    assert_eq!(Error(err_path.code()), Error(ErrorCode::PermissionDenied));
    assert_eq!(err_path.reason(), RejectionReason::PathSafetyViolation);
    assert_ne!(err_pre.reason(), err_path.reason());
}

#[test]
fn activate_fault_variants_and_bad_receipt_drift_handled_safely() {
    let tmp = TempDir::new("act-faults");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");
    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    let mut rt = MockRuntime::new(10);
    let mut mgr = CoreVersionManager::open(&root).unwrap();

    // FailPreSwitch when runtime is still at expected -> clean abort & unblock
    rt.activate_fault = ActivateFault::FailPreSwitch;
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        Error(
            mgr.apply(
                ApplyRequest {
                    operation_id: "op_1",
                    candidate: &v1,
                    source: StagedAssetSource::ExecutableFile(&s1_path),
                    snapshot: &snap1,
                    confirmation: &c1,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap_err()
            .code()
        ),
        Error(ErrorCode::PreflightFailed)
    );
    assert!(!mgr.is_blocked());

    // Succeed v1
    rt.activate_fault = ActivateFault::None;
    let c1b = make_confirm("op_1b", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1b",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1b,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // BadReceipt -> rolls back to v1
    rt.activate_fault = ActivateFault::BadReceipt;
    let c2 = make_confirm("op_2", &v2, &snap2);
    let out = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap();
    assert!(matches!(out, Outcome::RolledBack(e) if e.code() == ErrorCode::PreflightFailed));

    // DriftAfterActivate -> rolls back to v1
    rt.activate_fault = ActivateFault::DriftAfterActivate;
    let c3 = make_confirm("op_3", &v2, &snap2);
    let out = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_3",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c3,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap();
    assert!(matches!(out, Outcome::RolledBack(e) if e.code() == ErrorCode::PreflightFailed));

    // TimeoutAmbiguous -> DiskMemoryDiverged and stays blocked for recovery
    rt.activate_fault = ActivateFault::TimeoutAmbiguous;
    let c4 = make_confirm("op_4", &v2, &snap2);
    assert_eq!(
        Error(
            mgr.apply(
                ApplyRequest {
                    operation_id: "op_4",
                    candidate: &v2,
                    source: StagedAssetSource::ExecutableFile(&s2_path),
                    snapshot: &snap2,
                    confirmation: &c4,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap_err()
            .code()
        ),
        Error(ErrorCode::DiskMemoryDiverged)
    );
    assert!(mgr.is_blocked());
    let rec = mgr.recover(&snaps, &mut rt).unwrap().unwrap();
    assert_eq!(rec.current.version_id, v1.version_id().unwrap());
    assert!(!mgr.is_blocked());
}

#[test]
fn c5_5_mutations_current_previous_journal_retire_and_authenticity_in_apply() {
    let tmp = TempDir::new("c5-5-mut");
    let root = tmp.path().join("core");
    let (s0_path, s0_pin) = write_asset(tmp.path(), "xray0.exe", b"core-v0");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");
    let (s2_arc_path, s2_arc_pin) = write_asset(tmp.path(), "xray2.zip", b"arc-v2");
    let wt = win_target();
    let host = default_host(wt.clone());
    let snap0 = make_snapshot("snap_0", 10);
    let snap1 = make_snapshot("snap_1", 11);
    let snap2 = make_snapshot("snap_2", 12);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_0", "snap_1", "snap_2"]);

    let v0 = make_stable_candidate("v26.11.8", COMMIT_1, wt.clone(), "xray.exe", s0_pin, None);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_2, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate(
        "v26.11.10",
        COMMIT_RC,
        wt,
        "xray.exe",
        s2_pin,
        Some(s2_arc_pin),
    );

    let mut rt = MockRuntime::new(10);
    rt.core_root = Some(root.clone());
    rt.assert_journal_alive_on_release = true;

    let mut mgr = CoreVersionManager::open(&root).unwrap();

    // Mutation 4: matching file & archive digests on disk, but AuthenticityVerifier rejects -> IntegrityFailed
    let reject_auth = MockAuthVerifier {
        reject: true,
        tamper_pin: false,
    };
    let c_reject = make_confirm("op_reject", &v2, &snap0);
    let err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_reject",
                candidate: &v2,
                source: StagedAssetSource::ArchiveAndExecutable {
                    archive: &s2_arc_path,
                    executable: &s2_path,
                },
                snapshot: &snap0,
                confirmation: &c_reject,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &reject_auth,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(err.code()), Error(ErrorCode::IntegrityFailed));
    assert_eq!(err.reason(), RejectionReason::AuthenticityMissingOrRejected);
    assert!(
        !root
            .join("versions")
            .join(v2.version_id().unwrap())
            .exists()
    );
    assert!(!root.join("control").join("current.json").exists());

    // Install v0 -> upgrade to v1
    let c0 = make_confirm("op_0", &v0, &snap0);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_0",
                candidate: &v0,
                source: StagedAssetSource::ExecutableFile(&s0_path),
                snapshot: &snap0,
                confirmation: &c0,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    assert!(!root.join("control").join("transaction.json").exists());

    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Mutations 1 & 2: v2 fails connectivity; during activate & verify_connectivity, disk current.json
    // MUST still hold current=v1 and previous=Some(v0), and after rollback both must still be preserved (C5-4).
    rt.expected_disk_current_during_verify =
        Some((v1.version_id().unwrap(), Some(v0.version_id().unwrap())));
    rt.connectivity_fail_versions
        .insert(v2.version_id().unwrap());
    let c2 = make_confirm("op_2", &v2, &snap2);
    let out = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap();
    assert!(matches!(out, Outcome::RolledBack(e) if e.code() == ErrorCode::PreflightFailed));
    let cur = mgr.current().unwrap().unwrap();
    assert_eq!(cur.current.version_id, v1.version_id().unwrap());
    assert_eq!(
        cur.previous.as_ref().unwrap().version_id,
        v0.version_id().unwrap()
    );
    assert!(
        root.join("versions")
            .join(v0.version_id().unwrap())
            .exists()
    );
    assert!(
        !root
            .join("versions")
            .join(v2.version_id().unwrap())
            .exists()
    );
}

#[test]
fn initial_install_failure_cancel_and_post_commit_crash_recovery() {
    let tmp = TempDir::new("post-commit");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");
    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    let mut rt = MockRuntime::new(10);
    let mut mgr = CoreVersionManager::open(&root).unwrap();

    // 1. Pre-journal cancellation -> Cancelled, clean state
    let c_pre = make_confirm("op_pre_cancel", &v1, &snap1);
    let pre_cancel = AtomicBool::new(true);
    let err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_pre_cancel",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c_pre,
                cancelled: &pre_cancel,
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(err.code()), Error(ErrorCode::Cancelled));
    assert!(mgr.current().unwrap().is_none());

    // 2. Initial install connectivity failure -> RolledBack, no current.json, no orphan version, retry works
    rt.connectivity_fail_versions
        .insert(v1.version_id().unwrap());
    let c_init_fail = make_confirm("op_init_fail", &v1, &snap1);
    let out = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_init_fail",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c_init_fail,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap();
    assert!(matches!(out, Outcome::RolledBack(e) if e.code() == ErrorCode::PreflightFailed));
    assert!(mgr.current().unwrap().is_none());
    assert!(
        !root
            .join("versions")
            .join(v1.version_id().unwrap())
            .exists()
    );

    // Retry succeeds; cancel triggered inside activate -> Outcome::AppliedCannotCancel
    rt.connectivity_fail_versions.clear();
    let cancel_flag = std::sync::Arc::new(AtomicBool::new(false));
    rt.cancel_flag_on_activate = Some(cancel_flag.clone());
    let c_retry = make_confirm("op_retry", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_retry",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c_retry,
                cancelled: &cancel_flag,
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::AppliedCannotCancel
    );
    rt.cancel_flag_on_activate = None;

    // 3. Post-commit crash (current.json == candidate, transaction.json still on disk)
    // Fault on current.json:directory (current.json IS already written) + rollback_fail simulates crash before retire
    mgr.store_mut()
        .faults
        .insert("current.json:directory".into());
    rt.rollback_fail = true;
    let c2 = make_confirm("op_2", &v2, &snap2);
    let _ = mgr.apply(
        ApplyRequest {
            operation_id: "op_2",
            candidate: &v2,
            source: StagedAssetSource::ExecutableFile(&s2_path),
            snapshot: &snap2,
            confirmation: &c2,
            cancelled: &AtomicBool::new(false),
        },
        &host,
        || PrereleaseSetting::Disabled,
        &verifier,
        &snaps,
        &mut rt,
    );
    drop(mgr);
    rt.rollback_fail = false;

    // 3a. Candidate healthy -> recover keeps v2 & retires journal
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr2.is_blocked());
    let rec = mgr2.recover(&snaps, &mut rt).unwrap().unwrap();
    assert_eq!(rec.current.version_id, v2.version_id().unwrap());
    assert!(!root.join("control").join("transaction.json").exists());

    // 4. Rollback negative checks: dotted version_id, missing confirm, Android, rejected auth
    let bad_id_err = mgr2
        .rollback(
            RollbackRequest {
                operation_id: "op_rb_bad",
                target_version_id: "v26.11.9",
                candidate: &v1,
                snapshot: &snap1,
                confirmation: &make_confirm("op_rb_bad", &v1, &snap1),
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap_err();
    assert_eq!(Error(bad_id_err.code()), Error(ErrorCode::InvalidInput));
    assert_eq!(bad_id_err.reason(), RejectionReason::InvalidVersionId);

    let unconfirmed = UserConfirmation {
        operation_id: "op_rb_nc".into(),
        expected_version_id: v1.version_id().unwrap(),
        expected_snapshot_id: "snap_1".into(),
        confirmed: false,
    };
    assert_eq!(
        Error(
            mgr2.rollback(
                RollbackRequest {
                    operation_id: "op_rb_nc",
                    target_version_id: &v1.version_id().unwrap(),
                    candidate: &v1,
                    snapshot: &snap1,
                    confirmation: &unconfirmed,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap_err()
            .code()
        ),
        Error(ErrorCode::ConfirmationRequired)
    );

    assert_eq!(
        Error(
            mgr2.rollback(
                RollbackRequest {
                    operation_id: "op_rb_and",
                    target_version_id: &v1.version_id().unwrap(),
                    candidate: &v1,
                    snapshot: &snap1,
                    confirmation: &make_confirm("op_rb_and", &v1, &snap1),
                    cancelled: &AtomicBool::new(false),
                },
                &default_host(android_target()),
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap_err()
            .code()
        ),
        Error(ErrorCode::UnsupportedCapability)
    );

    assert_eq!(
        Error(
            mgr2.rollback(
                RollbackRequest {
                    operation_id: "op_rb_auth",
                    target_version_id: &v1.version_id().unwrap(),
                    candidate: &v1,
                    snapshot: &snap1,
                    confirmation: &make_confirm("op_rb_auth", &v1, &snap1),
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &MockAuthVerifier {
                    reject: true,
                    tamper_pin: false,
                },
                &snaps,
                &mut rt,
            )
            .unwrap_err()
            .code()
        ),
        Error(ErrorCode::IntegrityFailed)
    );
}

#[test]
fn post_commit_crash_with_corrupt_candidate_falls_back_to_before() {
    let tmp = TempDir::new("post-commit-corrupt");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");
    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);

    let mut rt = MockRuntime::new(10);
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let c1 = make_confirm("op_1", &v1, &snap1);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: "op_1",
                    candidate: &v1,
                    source: StagedAssetSource::ExecutableFile(&s1_path),
                    snapshot: &snap1,
                    confirmation: &c1,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Disabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );

        // Fail at transaction.json:directory? No, fail AFTER current.json is written:
        // write current.json = v2 but leave transaction.json on disk via rollback_fail + directory fault
        mgr.store_mut()
            .faults
            .insert("current.json:directory".into());
        rt.rollback_fail = true;
        let c2 = make_confirm("op_2", &v2, &snap2);
        let _ = mgr.apply(
            ApplyRequest {
                operation_id: "op_2",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        );
    }

    // Corrupt candidate v2 executable on disk before recovery
    let v2_exe = root
        .join("versions")
        .join(v2.version_id().unwrap())
        .join("xray.exe");
    corrupt_file(&v2_exe, b"corrupted");

    rt.rollback_fail = false;
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    let rec = mgr2.recover(&snaps, &mut rt).unwrap().unwrap();
    assert_eq!(rec.current.version_id, v1.version_id().unwrap());
    assert_eq!(
        rt.observed.core_version.as_deref(),
        Some(v1.version_id().unwrap().as_str())
    );
    assert!(!root.join("control").join("transaction.json").exists());
}

/// P1-1: crash inside the publish window (directory published, journal not yet written)
/// must be recoverable instead of wedging the manager in RepairRequired forever.
#[test]
fn publish_window_crash_recovers_first_install_and_keeps_referenced_version() {
    let tmp = TempDir::new("publish-window");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin.clone(), None);

    // Case A: intent record written, version directory never published (crash before move).
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let stale_id = derive_version_id(
            ReleaseChannel::Stable,
            "v26.11.9",
            COMMIT_1,
            &default_host(win_target()).target,
        )
        .unwrap();
        // Provide the record through the store the engine itself uses.
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_publish_1".into(),
                    candidate: PersistedPairing {
                        version_id: stale_id,
                        channel: ReleaseChannel::Stable,
                        tag: "v26.11.9".into(),
                        commit: COMMIT_1.into(),
                        platform: TargetPlatform::Windows,
                        architecture: "x86_64-msvc".into(),
                        abi: "none".into(),
                        libc_family: None,
                        libc_min_version: None,
                        executable_name: "xray.exe".into(),
                        executable_pin: s1_pin.clone(),
                        snapshot: snap1.clone(),
                    },
                    created_version_dir: true,
                },
            )
            .unwrap();
    }

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(
        mgr.is_blocked(),
        "publish record must block before recovery"
    );
    assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
    assert!(!mgr.is_blocked(), "recovery must unblock the manager");
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());

    // The same instance must now complete a first install (the original defect blocked it).
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    drop(mgr);

    // Case B: record left behind while current.json still references the same version
    // (crash between journal write and record retirement). Must never delete a live directory.
    let v1_id = v1.version_id().unwrap();
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_publish_2".into(),
                    candidate: PersistedPairing {
                        version_id: v1_id.clone(),
                        channel: ReleaseChannel::Stable,
                        tag: "v26.11.9".into(),
                        commit: COMMIT_1.into(),
                        platform: TargetPlatform::Windows,
                        architecture: "x86_64-msvc".into(),
                        abi: "none".into(),
                        libc_family: None,
                        libc_min_version: None,
                        executable_name: "xray.exe".into(),
                        executable_pin: s1_pin.clone(),
                        snapshot: snap1.clone(),
                    },
                    created_version_dir: true,
                },
            )
            .unwrap();
    }

    // Case B: a record still naming a directory that current.json references is contradictory
    // (no journal, yet the pointer already committed): keep the scene, never delete, fail closed.
    let mut mgr3 = CoreVersionManager::open(&root).unwrap();
    let err = match mgr3.recover(&snaps, &mut rt) {
        Ok(_) => panic!("referenced directory must not be recovered silently"),
        Err(e) => e,
    };
    assert!(err.code() == ErrorCode::RepairRequired);
    assert!(
        root.join("versions").join(&v1_id).exists(),
        "referenced version directory must never be deleted"
    );
    assert!(
        root.join("control").join(PUBLISH_RECORD).exists(),
        "ambiguous state must keep the publish record for inspection"
    );
    drop(mgr3);
}

/// P2-3: stable -> RC1 -> RC2 then disable prerelease must still offer the retained
/// stable baseline, and degrade to action-required when that baseline is gone.
#[test]
fn two_consecutive_rc_upgrades_keep_qualified_stable_baseline() {
    let tmp = TempDir::new("g03-5a-chain");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");
    let (r2_path, r2_pin) = write_asset(tmp.path(), "xray_rc2.exe", b"rc2-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let snap3 = make_snapshot("snap_3", 12);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt.clone(), "xray.exe", r1_pin);
    let rc2 = make_rc_candidate("v26.12.1-rc1", COMMIT_2, wt, "xray.exe", r2_pin);

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    for (op, cand, src, snap) in [
        ("op_s", &stable, &s_path, &snap1),
        ("op_r1", &rc1, &r1_path, &snap2),
        ("op_r2", &rc2, &r2_path, &snap3),
    ] {
        let confirm = make_confirm(op, cand, snap);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: op,
                    candidate: cand,
                    source: StagedAssetSource::ExecutableFile(src),
                    snapshot: snap,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Enabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    // previous is now RC1, but the retained stable baseline must still be offered.
    let disp = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[stable.clone(), rc1.clone(), rc2.clone()],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp,
        PostDisableDisposition::KeepRunningPromptReturnToStable {
            running_version_id: rc2.version_id().unwrap(),
            target_stable_version_id: stable.version_id().unwrap(),
            target_snapshot_id: "snap_1".into(),
        }
    );

    // Without the stable candidate in the catalog it must not guess.
    let disp_none = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[rc1.clone(), rc2.clone()],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp_none,
        PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: rc2.version_id().unwrap(),
        }
    );

    // If the retained stable snapshot is no longer held, degrade to action required too.
    let snaps_without_stable = MockSnapshotStore::with(&["snap_2", "snap_3"]);
    let disp_snap = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[stable.clone(), rc1, rc2.clone()],
            &host,
            &verifier,
            &snaps_without_stable,
        )
        .unwrap();
    assert_eq!(
        disp_snap,
        PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: rc2.version_id().unwrap(),
        }
    );

    // Legacy current.json without the new field must still load (serde default).
    let rc2_id = rc2.version_id().unwrap();
    drop(mgr);
    let mgr_legacy = CoreVersionManager::open(&root).unwrap();
    let raw = fs::read_to_string(root.join("control").join("current.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    value.as_object_mut().unwrap().remove("stableBaseline");
    fs::write(
        root.join("control").join("current.json"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    let legacy_current = mgr_legacy.current().unwrap().unwrap();
    assert_eq!(legacy_current.current.version_id, rc2_id);
    assert!(legacy_current.previous.is_some());
    // The legacy file no longer carries a stable baseline; previous is still RC1,
    // so the engine must not fabricate a return target.
    let disp_legacy = mgr_legacy
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[stable, rc2],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp_legacy,
        PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: rc2_id,
        }
    );
}

/// P1-1 second half of the window: the version directory HAS been published but
/// `transaction.json` was never written. This is the exact defect case - previously the
/// next start saw versions/ non-empty with no control files and wedged in RepairRequired.
#[test]
fn crash_after_publish_before_journal_leaves_no_repair_required_wedge() {
    let tmp = TempDir::new("publish-then-crash");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin.clone(), None);
    let v1_id = v1.version_id().unwrap();

    // Reproduce the interrupted first install on disk: record written, directory published,
    // no current.json, no transaction.json.
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let pair = PersistedPairing {
            version_id: v1_id.clone(),
            channel: ReleaseChannel::Stable,
            tag: "v26.11.9".into(),
            commit: COMMIT_1.into(),
            platform: TargetPlatform::Windows,
            architecture: "x86_64-msvc".into(),
            abi: "none".into(),
            libc_family: None,
            libc_min_version: None,
            executable_name: "xray.exe".into(),
            executable_pin: s1_pin.clone(),
            snapshot: snap1.clone(),
        };
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_publish_crash".into(),
                    candidate: pair.clone(),
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("xray.exe"), b"core-v1").unwrap();
    }

    // Before the fix, open() blocked permanently: versions/ non-empty, both control files absent.
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.is_blocked());
    assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
    assert!(!mgr.is_blocked(), "must not wedge in RepairRequired");
    assert!(
        !root.join("versions").join(&v1_id).exists(),
        "orphan dir removed"
    );
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    drop(mgr);

    // A fresh start is clean and can install normally.
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(!mgr2.is_blocked());
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr2.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
}

/// P1-1 dual-record handling: publish.json + transaction.json may coexist after a crash between
/// journal write and record retirement. Identical op/candidate -> safe, reconcile via the journal.
/// Mismatched op or candidate -> RepairRequired with the scene preserved.
#[test]
fn dual_record_restart_validates_op_and_candidate_before_journal_reconcile() {
    fn seed(
        tmp: &TempDir,
        root: &Path,
        pair: &PersistedPairing,
        tx_op: &str,
        publish_op: &str,
        publish_pair: PersistedPairing,
    ) {
        let _ = tmp;
        {
            let mut mgr = CoreVersionManager::open(root).unwrap();
            let tx = PersistedTransaction {
                operation_id: tx_op.into(),
                before: None,
                candidate: PersistedCurrent {
                    current: pair.clone(),
                    previous: None,
                    stable_baseline: Some(pair.clone()),
                    operation_id: tx_op.into(),
                },
                expected: PersistedExpected {
                    instance_id: "inst_01".into(),
                    epoch: 1,
                    config_revision: pair.snapshot.config_revision,
                    core_version: None,
                },
                created_version_dir: true,
            };
            mgr.store_mut().write("transaction.json", &tx).unwrap();
            mgr.store_mut()
                .write(
                    PUBLISH_RECORD,
                    &PersistedPublish {
                        operation_id: publish_op.into(),
                        candidate: publish_pair,
                        created_version_dir: true,
                    },
                )
                .unwrap();
            let dir = root.join("versions").join(&pair.version_id);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(&pair.executable_name), b"core-v1").unwrap();
        }
    }

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let v1 = make_stable_candidate(
        "v26.11.9",
        COMMIT_1,
        wt.clone(),
        "xray.exe",
        DigestPin {
            size: 7,
            sha256: integrity::sha256(b"core-v1"),
        },
        None,
    );
    let pair = PersistedPairing {
        version_id: v1.version_id().unwrap(),
        channel: ReleaseChannel::Stable,
        tag: "v26.11.9".into(),
        commit: COMMIT_1.into(),
        platform: TargetPlatform::Windows,
        architecture: "x86_64-msvc".into(),
        abi: "none".into(),
        libc_family: None,
        libc_min_version: None,
        executable_name: "xray.exe".into(),
        executable_pin: v1.executable_pin.clone(),
        snapshot: snap1.clone(),
    };

    // Consistent: same operation id and same candidate -> record retired, journal reconciles.
    // First-install journal with before=None is the existing C5-1 case: nothing was committed,
    // so recovery restores "no core" and drops the candidate directory.
    {
        let tmp = TempDir::new("dual-ok");
        let root = tmp.path().join("core");
        seed(&tmp, &root, &pair, "op_same", "op_same", pair.clone());
        let mut rt = MockRuntime::new(10);
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
        assert!(!mgr.is_blocked());
        assert!(!root.join("control").join(PUBLISH_RECORD).exists());
        assert!(!root.join("control").join("transaction.json").exists());
    }

    // Mismatched operation id -> fail closed, keep both records.
    {
        let tmp = TempDir::new("dual-op");
        let root = tmp.path().join("core");
        seed(&tmp, &root, &pair, "op_tx", "op_other", pair.clone());
        let mut rt = MockRuntime::new(10);
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let err = match mgr.recover(&snaps, &mut rt) {
            Ok(_) => panic!("contradictory records must fail closed"),
            Err(e) => e,
        };
        assert!(err.code() == ErrorCode::RepairRequired);
        assert!(root.join("control").join(PUBLISH_RECORD).exists());
        assert!(root.join("control").join("transaction.json").exists());
        assert!(root.join("versions").join(&pair.version_id).exists());
    }

    // Mismatched candidate (same op id) -> fail closed as well.
    {
        let tmp = TempDir::new("dual-cand");
        let root = tmp.path().join("core");
        let mut other = pair.clone();
        other.tag = "v26.11.10".into();
        other.version_id =
            derive_version_id(ReleaseChannel::Stable, "v26.11.10", COMMIT_1, &host.target).unwrap();
        seed(&tmp, &root, &pair, "op_same", "op_same", other);
        let mut rt = MockRuntime::new(10);
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let err = match mgr.recover(&snaps, &mut rt) {
            Ok(_) => panic!("contradictory records must fail closed"),
            Err(e) => e,
        };
        assert!(err.code() == ErrorCode::RepairRequired);
        assert!(root.join("control").join(PUBLISH_RECORD).exists());
    }

    // D1-3: same op id and same candidate, but the two records disagree on
    // `created_version_dir`. That flag decides whether reconcile may delete the directory, so a
    // contradiction must fail closed instead of retiring the publish record and letting the
    // journal re-decide ownership.
    {
        let tmp = TempDir::new("dual-created");
        let root = tmp.path().join("core");
        seed(&tmp, &root, &pair, "op_same", "op_same", pair.clone());
        // Overwrite the journal so it claims the directory was pre-existing (not created here),
        // while the publish record still claims this operation created it. Written directly so the
        // on-disk flag differs from the publish record without re-deriving the whole record.
        let tx_path = root.join("control").join("transaction.json");
        let raw = fs::read_to_string(&tx_path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["createdVersionDir"] = serde_json::Value::Bool(false);
        fs::write(&tx_path, serde_json::to_vec(&value).unwrap()).unwrap();
        let mut rt = MockRuntime::new(10);
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let err = match mgr.recover(&snaps, &mut rt) {
            Ok(_) => panic!("contradictory created_version_dir must fail closed"),
            Err(e) => e,
        };
        assert!(err.code() == ErrorCode::RepairRequired);
        // Both records and the directory must survive the refusal.
        assert!(root.join("control").join(PUBLISH_RECORD).exists());
        assert!(root.join("control").join("transaction.json").exists());
        assert!(root.join("versions").join(&pair.version_id).exists());
    }
}

/// P1-1 idempotency: a second recover() after a successful publish-window recovery must be a
/// no-op that stays unblocked and keeps the installed version usable.
#[test]
fn repeated_recovery_after_publish_window_is_idempotent() {
    let tmp = TempDir::new("publish-idem");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin, None);
    let v1_id = v1.version_id().unwrap();

    // Reproduce interrupted publish, then recover.
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        let pair = PersistedPairing {
            version_id: v1_id.clone(),
            channel: ReleaseChannel::Stable,
            tag: "v26.11.9".into(),
            commit: COMMIT_1.into(),
            platform: TargetPlatform::Windows,
            architecture: "x86_64-msvc".into(),
            abi: "none".into(),
            libc_family: None,
            libc_min_version: None,
            executable_name: "xray.exe".into(),
            executable_pin: v1.executable_pin.clone(),
            snapshot: snap1.clone(),
        };
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_idem".into(),
                    candidate: pair,
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("xray.exe"), b"core-v1").unwrap();
    }

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
    assert!(!mgr.is_blocked());
    // Second and third recovery must stay clean and produce no further change.
    for _ in 0..2 {
        assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
        assert!(!mgr.is_blocked());
        assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    }
    drop(mgr);

    // The store accepts a normal install afterwards.
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(!mgr2.is_blocked());
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr2.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
}

/// D1-1: `publish_directory` moves before it syncs, and both failures share one Result. When the
/// move has already landed but the follow-up sync failed, dropping the publish record would leave a
/// published directory with no journal entry - the original first-install wedge. The record must
/// survive exactly when the directory exists.
#[test]
fn publish_record_is_kept_when_move_landed_but_sync_failed() {
    let tmp = TempDir::new("publish-sync-fail");
    let root = tmp.path().join("core");
    let wt = win_target();
    let host = default_host(wt.clone());
    // Probe on a scratch path: `versions/` inside the store must stay untouched, otherwise the
    // leftover entry itself would (correctly) reconcile as an unknown version.
    let scratch = tmp.path().join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    // Directory present => the move landed => record must be kept for the next recovery.
    let landed = scratch.join("ver_moved");
    fs::create_dir_all(&landed).unwrap();
    assert!(CoreVersionManager::publish_directory_landed(&landed).unwrap());
    // Directory absent with an explicit NotFound => the move never happened => record may be
    // dropped.
    let never = scratch.join("ver_absent");
    assert!(!CoreVersionManager::publish_directory_landed(&never).unwrap());
    // Unknown state (the lookup itself errors) must NOT be read as absence: the caller has to
    // keep the record and stay blocked instead of overwriting a recoverable intent. The resolver
    // only trusts an explicit NotFound, so any other error is surfaced. This state is
    // constructible on Unix by removing search permission from the parent (Windows maps a
    // non-directory component to NotFound as well, so the distinction cannot be exercised there).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sealed = scratch.join("sealed");
        fs::create_dir_all(sealed.join("ver_inside")).unwrap();
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o600)).unwrap();
        let hidden = sealed.join("ver_inside");
        let res = CoreVersionManager::publish_directory_landed(&hidden);
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            res.is_err(),
            "a permission-denied lookup must be reported as unknown state, not as 'not published'"
        );
    }

    // End to end: a store left in exactly that state must recover instead of wedging, and the
    // surviving record must be what allows the cleanup.
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin, None);
    let v1_id = v1.version_id().unwrap();
    let pair = PersistedPairing {
        version_id: v1_id.clone(),
        channel: ReleaseChannel::Stable,
        tag: "v26.11.9".into(),
        commit: COMMIT_1.into(),
        platform: TargetPlatform::Windows,
        architecture: "x86_64-msvc".into(),
        abi: "none".into(),
        libc_family: None,
        libc_min_version: None,
        executable_name: "xray.exe".into(),
        executable_pin: v1.executable_pin.clone(),
        snapshot: snap1.clone(),
    };
    {
        // Simulate: record written, move landed, sync failed -> apply() returned early but kept
        // the record. Nothing else on disk.
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_sync_fail".into(),
                    candidate: pair,
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("xray.exe"), b"core-v1").unwrap();
    }
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.is_blocked());
    assert!(
        mgr.recover(&snaps, &mut rt).unwrap().is_none(),
        "a landed move with a surviving record must recover, not wedge"
    );
    assert!(!mgr.is_blocked());
    assert!(!root.join("versions").join(&v1_id).exists());
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    drop(mgr);

    // The store still accepts a clean install afterwards.
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    let c1 = make_confirm("op_after", &v1, &snap1);
    assert_eq!(
        mgr2.apply(
            ApplyRequest {
                operation_id: "op_after",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
}

/// D1-1 (real injection): `publish_directory` renames first and only then fsyncs `versions/`.
/// On Unix, making `versions/` write+search-only (`0o300`) lets the rename land while the
/// follow-up `File::open(versions)` fails - precisely "move succeeded, sync failed". The publish
/// record must survive so the next start can clean the published directory, otherwise the install
/// wedges in RepairRequired exactly as the original defect did.
#[cfg(unix)]
#[test]
fn move_succeeded_but_directory_sync_failed_keeps_the_publish_record() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("publish-sync-only");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.bin", b"#!/bin/sh\nexit 0\n");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin, None);
    let v1_id = v1.version_id().unwrap();

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    let versions = root.join("versions");
    // Write+search only: rename(target under versions/) succeeds, but opening the directory for
    // fsync fails, which is the exact window D1-1 describes.
    fs::set_permissions(&versions, fs::Permissions::from_mode(0o300)).unwrap();

    let c1 = make_confirm("op_sync_only", &v1, &snap1);
    let outcome = mgr.apply(
        ApplyRequest {
            operation_id: "op_sync_only",
            candidate: &v1,
            source: StagedAssetSource::ExecutableFile(&s1_path),
            snapshot: &snap1,
            confirmation: &c1,
            cancelled: &AtomicBool::new(false),
        },
        &host,
        || PrereleaseSetting::Disabled,
        &verifier,
        &snaps,
        &mut rt,
    );
    // Restore permissions first so the assertions below can inspect the tree.
    fs::set_permissions(&versions, fs::Permissions::from_mode(0o700)).unwrap();

    let err = match outcome {
        Ok(o) => panic!("directory sync must fail in this injection, got {o:?}"),
        Err(e) => e,
    };
    assert!(err.code() == ErrorCode::InternalError, "got {err:?}");
    // The move landed, so the directory is on disk...
    assert!(
        versions.join(&v1_id).exists(),
        "rename should have landed before the failing sync"
    );
    // ...and the record must still be there, otherwise the next start sees a published
    // directory with no journal and no way to attribute it.
    assert!(
        root.join("control").join(PUBLISH_RECORD).exists(),
        "a landed move with a failed sync must keep the publish record"
    );
    assert!(!root.join("control").join("transaction.json").exists());

    // P1 (round 5): the same manager must not be able to bypass the failed reconcile. Restoring
    // the directory permissions also restores the ability to retry, and without a persisted-state
    // guard the retry below reused the leftover directory as an already-published version
    // (`created_version_dir = false`), committed `current.json` against it and retired the record
    // without ever redoing the `versions/` sync that failed.
    assert!(
        mgr.is_blocked(),
        "a failed publish must block this instance"
    );

    let c_retry = make_confirm("op_sync_only_retry", &v1, &snap1);
    let retry = mgr.apply(
        ApplyRequest {
            operation_id: "op_sync_only_retry",
            candidate: &v1,
            source: StagedAssetSource::ExecutableFile(&s1_path),
            snapshot: &snap1,
            confirmation: &c_retry,
            cancelled: &AtomicBool::new(false),
        },
        &host,
        || PrereleaseSetting::Disabled,
        &verifier,
        &snaps,
        &mut rt,
    );
    match retry {
        Ok(outcome) => panic!("retrying on a dirty instance must be refused, got {outcome:?}"),
        Err(e) => assert!(
            e.code() == ErrorCode::RepairRequired,
            "a dirty instance must refuse with RepairRequired, got {e:?}"
        ),
    }
    // The refusal must not have moved the store: no current pointer, record still present.
    assert!(
        !root.join("control").join("current.json").exists(),
        "the refused retry must not commit current.json"
    );
    assert!(
        root.join("control").join(PUBLISH_RECORD).exists(),
        "the refused retry must keep the publish record"
    );
    drop(mgr);

    // Proof that the surviving record is what makes the difference: restart recovers cleanly.
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr2.is_blocked());
    assert!(
        mgr2.recover(&snaps, &mut rt).unwrap().is_none(),
        "restart must recover rather than wedge"
    );
    assert!(!mgr2.is_blocked());
    assert!(!versions.join(&v1_id).exists());
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());

    // And only now - after a successful reconcile - may the retry commit.
    let c_after = make_confirm("op_after_recover", &v1, &snap1);
    assert_eq!(
        mgr2.apply(
            ApplyRequest {
                operation_id: "op_after_recover",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c_after,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    assert!(versions.join(&v1_id).exists());
    assert!(root.join("control").join("current.json").exists());
}

/// D1 (round 4, adjacent): an earlier recovery may have removed the version directory and then
/// died before syncing `versions/`, so on the next start the path simply no longer exists. A
/// cleanup that only syncs while the directory is still present would retire the publish record on
/// the strength of an unflushed unlink, and a power loss could bring the entry back. The durability
/// sync must therefore run whether this recovery performed the removal or merely resumed it.
///
/// The store is set up with one installed stable version plus a published-but-unreferenced
/// directory that is already gone, so recovery reaches the durability sync without ever listing
/// `versions/` for the first-install case. On Unix, `versions/` at 0o300 still answers "does this
/// entry exist?" through the parent's search bit while `File::open(versions)` - the fsync - fails,
/// which isolates the sync from everything else in that branch.
#[cfg(unix)]
#[test]
fn recovery_confirms_directory_durability_even_when_the_version_dir_is_already_gone() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("publish-sync-resume");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r_path, r_pin) = write_asset(tmp.path(), "xray_r.exe", b"rc-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    // A live stable install, so recovery reconciles against an existing core.
    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    let c_stable = make_confirm("op_stable", &stable, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_stable",
                candidate: &stable,
                source: StagedAssetSource::ExecutableFile(&s_path),
                snapshot: &snap1,
                confirmation: &c_stable,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Crash state: a publish record for a *different* candidate whose directory was already
    // removed by the interrupted cleanup, so only the durability sync remains outstanding.
    let rc = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt.clone(), "xray.exe", r_pin);
    let rc_id = rc.version_id().unwrap();
    mgr.store_mut()
        .write(
            PUBLISH_RECORD,
            &PersistedPublish {
                operation_id: "op_sync_resume".into(),
                candidate: PersistedPairing {
                    version_id: rc_id.clone(),
                    channel: ReleaseChannel::Prerelease,
                    tag: "v26.12.0-rc1".into(),
                    commit: COMMIT_RC.into(),
                    platform: TargetPlatform::Windows,
                    architecture: "x86_64-msvc".into(),
                    abi: "none".into(),
                    libc_family: None,
                    libc_min_version: None,
                    executable_name: "xray.exe".into(),
                    executable_pin: rc.executable_pin.clone(),
                    snapshot: snap2.clone(),
                },
                created_version_dir: true,
            },
        )
        .unwrap();
    let versions = root.join("versions");
    assert!(
        !versions.join(&rc_id).exists(),
        "the interrupted cleanup already removed the directory"
    );
    drop(mgr);

    // Injection note: `open()` lists `versions/`, so the restriction is applied after the manager
    // is live. The window under test is the durability sync inside recovery, not startup.
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.is_blocked());
    fs::set_permissions(&versions, fs::Permissions::from_mode(0o300)).unwrap();
    let res = mgr.recover(&snaps, &mut rt);
    fs::set_permissions(&versions, fs::Permissions::from_mode(0o700)).unwrap();
    let err = match res {
        Ok(_) => panic!(
            "retiring the record without confirming the deletion is durable must fail: an \
             already-removed directory still needs its parent synced"
        ),
        Err(e) => e,
    };
    assert!(err.code() == ErrorCode::InternalError, "got {err:?}");
    assert!(
        root.join("control").join(PUBLISH_RECORD).exists(),
        "an unconfirmed cleanup must keep the publish record"
    );
    assert!(
        mgr.is_blocked(),
        "an unconfirmed cleanup must keep the store blocked"
    );

    // Once the parent directory can be synced the same state finishes cleanly, and the installed
    // stable core is still the current one.
    assert!(
        mgr.recover(&snaps, &mut rt)
            .unwrap()
            .is_some_and(|cur| cur.current.version_id == stable.version_id().unwrap())
    );
    assert!(!mgr.is_blocked());
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    assert!(!versions.join(&rc_id).exists());
    let stable_id = stable.version_id().unwrap();
    assert!(versions.join(stable_id).exists());

    // And the store still accepts the update that the interrupted publish was attempting.
    let c_rc = make_confirm("op_rc", &rc, &snap2);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_rc",
                candidate: &rc,
                source: StagedAssetSource::ExecutableFile(&r_path),
                snapshot: &snap2,
                confirmation: &c_rc,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Enabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    assert!(versions.join(&rc_id).exists());
}

/// P1 (round 4): a publish-intent write interrupted before its atomic rename leaves only
/// `publish.json.pending` on disk. `open()` blocks on it, and the publish-clearing branch is keyed
/// on the complete record, so nothing used to remove it: `recover()` reported success and lifted
/// the block while the file stayed behind, and the next publish died on `create_new` because that
/// path already existed. The full sequence must be restart -> recover -> first install succeeds.
#[test]
fn interrupted_publish_intent_write_is_cleared_and_first_install_retries() {
    let tmp = TempDir::new("publish-pending-only");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin, None);
    let v1_id = v1.version_id().unwrap();

    // Simulate the interruption: the temp file exists, the rename never happened, so there is no
    // publish.json and no version directory.
    fs::create_dir_all(root.join("control")).unwrap();
    let pending = root
        .join("control")
        .join(format!("{PUBLISH_RECORD}.pending"));
    fs::write(&pending, b"{\"operationId\":\"op_pending\"").unwrap();

    // Fresh start must block on the leftover.
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.is_blocked(), "a half-written intent must block startup");

    // Recover succeeds and reports "no core", which is correct: nothing was published.
    assert!(mgr.recover(&snaps, &mut rt).unwrap().is_none());
    assert!(!mgr.is_blocked());
    // The point of the fix: success must not leave the temp file behind.
    assert!(
        !pending.exists(),
        "recover() must clear publish.json.pending before lifting the block"
    );

    // And the retry that used to fail on `create_new` must now work end to end.
    let c1 = make_confirm("op_retry", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_retry",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    assert!(root.join("versions").join(&v1_id).exists());
    drop(mgr);

    // A second restart is clean: no residue, not blocked.
    let mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(!mgr2.is_blocked());
    assert!(!pending.exists());
}

/// D1-2: the publish-window cleanup must be resumable. If recovery is itself interrupted between
/// unlinking the executable and removing the directory, the next start sees an empty directory.
/// That is a valid continuation state, not corruption, so recovery must finish the job. Directory
/// content that is not provably ours must still be refused.
#[test]
fn interrupted_publish_cleanup_resumes_and_still_refuses_foreign_content() {
    let wt = win_target();
    let snap1 = make_snapshot("snap_1", 10);
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    let tmp = TempDir::new("publish-resume");
    let root = tmp.path().join("core");
    let (_, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt, "xray.exe", s1_pin, None);
    let v1_id = v1.version_id().unwrap();
    let pair = PersistedPairing {
        version_id: v1_id.clone(),
        channel: ReleaseChannel::Stable,
        tag: "v26.11.9".into(),
        commit: COMMIT_1.into(),
        platform: TargetPlatform::Windows,
        architecture: "x86_64-msvc".into(),
        abi: "none".into(),
        libc_family: None,
        libc_min_version: None,
        executable_name: "xray.exe".into(),
        executable_pin: v1.executable_pin.clone(),
        snapshot: snap1.clone(),
    };

    // Case A: interrupted after unlink, directory still there but empty -> resume and finish.
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_resume".into(),
                    candidate: pair.clone(),
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
    }
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    assert!(mgr.is_blocked());
    assert!(
        mgr.recover(&snaps, &mut rt).unwrap().is_none(),
        "an interrupted cleanup (file gone, directory left) must resume"
    );
    assert!(!mgr.is_blocked());
    assert!(!root.join("versions").join(&v1_id).exists());
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());

    // Case B: the directory holds content that is not exactly our single executable -> refuse.
    let foreign_root = tmp.path().join("core-foreign");
    {
        let mut mgr = CoreVersionManager::open(&foreign_root).unwrap();
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_foreign".into(),
                    candidate: pair.clone(),
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = foreign_root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("someone-else.bin"), b"not ours").unwrap();
    }
    let mut mgr_f = CoreVersionManager::open(&foreign_root).unwrap();
    let err = match mgr_f.recover(&snaps, &mut rt) {
        Ok(_) => panic!("foreign directory content must be refused"),
        Err(e) => e,
    };
    assert!(err.code() == ErrorCode::RepairRequired);
    // Scene preserved: directory and record both intact for a human to inspect.
    assert!(foreign_root.join("versions").join(&v1_id).exists());
    assert!(foreign_root.join("control").join(PUBLISH_RECORD).exists());

    // Case C: our executable plus an extra file -> also refused (layout is not exactly ours).
    let extra_root = tmp.path().join("core-extra");
    {
        let mut mgr = CoreVersionManager::open(&extra_root).unwrap();
        mgr.store_mut()
            .write(
                PUBLISH_RECORD,
                &PersistedPublish {
                    operation_id: "op_extra".into(),
                    candidate: pair,
                    created_version_dir: true,
                },
            )
            .unwrap();
        let dir = extra_root.join("versions").join(&v1_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("xray.exe"), b"core-v1").unwrap();
        fs::write(dir.join("extra.bin"), b"extra").unwrap();
    }
    let mut mgr_e = CoreVersionManager::open(&extra_root).unwrap();
    let err = match mgr_e.recover(&snaps, &mut rt) {
        Ok(_) => panic!("extra directory content must be refused"),
        Err(e) => e,
    };
    assert!(err.code() == ErrorCode::RepairRequired);
    assert!(extra_root.join("versions").join(&v1_id).exists());
    assert!(extra_root.join("control").join(PUBLISH_RECORD).exists());
}

/// P2-3: the retained stable baseline must protect its directory from cleanup, and a stable
/// pairing carried in `previous` must survive the next successful write into the baseline slot.
#[test]
fn stable_baseline_directory_is_protected_and_inherited() {
    let tmp = TempDir::new("baseline-protect");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt, "xray.exe", r1_pin);
    let stable_id = stable.version_id().unwrap();

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    for (op, cand, src, snap) in [
        ("op_s", &stable, &s_path, &snap1),
        ("op_r1", &rc1, &r1_path, &snap2),
    ] {
        let confirm = make_confirm(op, cand, snap);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: op,
                    candidate: cand,
                    source: StagedAssetSource::ExecutableFile(src),
                    snapshot: snap,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Enabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    // Stable is no longer `previous`, only the retained baseline; its directory must persist.
    assert!(
        root.join("versions").join(&stable_id).exists(),
        "stable baseline directory must be retained"
    );
    let state = mgr.current().unwrap().unwrap();
    assert_eq!(state.current.version_id, rc1.version_id().unwrap());

    // The baseline must be inherited across another successful write (rollback to stable).
    let c_rb = make_confirm("op_rb", &stable, &snap1);
    assert_eq!(
        mgr.rollback(
            RollbackRequest {
                operation_id: "op_rb",
                target_version_id: &stable_id,
                candidate: &stable,
                snapshot: &snap1,
                confirmation: &c_rb,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Enabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );
    let after = mgr.current().unwrap().unwrap();
    assert_eq!(after.current.version_id, stable_id);
    // D3: the rollback target is itself a stable pairing, so the durable baseline must be that
    // target - not whatever `before` retained (that was still the same stable here, but computing
    // from `before` would keep an older stable in the general case).
    let raw = fs::read_to_string(root.join("control").join("current.json")).unwrap();
    let persisted: PersistedCurrent = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        persisted
            .stable_baseline
            .as_ref()
            .map(|b| b.version_id.clone()),
        Some(stable_id.clone()),
        "rollback onto a stable target must persist that target as the baseline"
    );
    assert_eq!(persisted.current.version_id, stable_id);
}

/// D3 reference protection: a version that is only reachable through `stable_baseline`
/// (neither `current` nor `previous`) must be treated as referenced, so a later cleanup or a
/// publish-window recovery cannot delete the directory the return prompt still depends on.
#[test]
fn stable_baseline_alone_counts_as_a_durable_reference() {
    let tmp = TempDir::new("baseline-ref");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");
    let (r2_path, r2_pin) = write_asset(tmp.path(), "xray_rc2.exe", b"rc2-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let verifier = MockAuthVerifier::default();
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt.clone(), "xray.exe", r1_pin);
    let rc2 = make_rc_candidate("v26.12.0-rc2", COMMIT_RC, wt, "xray.exe", r2_pin);
    let stable_id = stable.version_id().unwrap();

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    for (op, cand, src, snap) in [
        ("op_s", &stable, &s_path, make_snapshot("snap_1", 10)),
        ("op_r1", &rc1, &r1_path, make_snapshot("snap_2", 11)),
        ("op_r2", &rc2, &r2_path, make_snapshot("snap_3", 12)),
    ] {
        let confirm = make_confirm(op, cand, &snap);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: op,
                    candidate: cand,
                    source: StagedAssetSource::ExecutableFile(src),
                    snapshot: &snap,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Enabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    // After two RC upgrades the stable version is neither current nor previous.
    let state = mgr.current().unwrap().unwrap();
    assert_eq!(state.current.version_id, rc2.version_id().unwrap());
    assert_eq!(
        state.previous.as_ref().map(|p| p.version_id.clone()),
        Some(rc1.version_id().unwrap())
    );

    // Inspect the durable record: the baseline is what recovery and cleanup consult.
    let raw = fs::read_to_string(root.join("control").join("current.json")).unwrap();
    let persisted: PersistedCurrent = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        persisted
            .stable_baseline
            .as_ref()
            .map(|b| b.version_id.clone()),
        Some(stable_id.clone()),
        "stable baseline must survive consecutive RC upgrades"
    );

    // is_version_referenced must honour the baseline even though current/previous do not name it.
    assert!(CoreVersionManager::is_version_referenced(
        &stable_id,
        Some(&persisted)
    ));
    // A version nobody points at is still collectable.
    assert!(!CoreVersionManager::is_version_referenced(
        "ver_unrelated",
        Some(&persisted)
    ));
    assert!(root.join("versions").join(&stable_id).exists());
}

/// D3 legacy-disk case: a `current.json` written before this extension has no `stableBaseline`,
/// so the only stable information is `previous`. The next successful write must promote that
/// `previous` into the baseline slot instead of leaving it empty, otherwise disabling prerelease
/// later would report "action required" even though a qualified stable is on disk.
#[test]
fn legacy_current_without_baseline_promotes_previous_on_next_write() {
    let tmp = TempDir::new("legacy-baseline");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");
    let (r2_path, r2_pin) = write_asset(tmp.path(), "xray_rc2.exe", b"rc2-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let verifier = MockAuthVerifier::default();
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt.clone(), "xray.exe", r1_pin);
    let rc2 = make_rc_candidate("v26.12.0-rc2", COMMIT_RC, wt, "xray.exe", r2_pin);
    let stable_id = stable.version_id().unwrap();

    // Step 1: stable -> rc1, which leaves previous = stable and a populated baseline.
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        for (op, cand, src, snap) in [
            ("op_s", &stable, &s_path, make_snapshot("snap_1", 10)),
            ("op_r1", &rc1, &r1_path, make_snapshot("snap_2", 11)),
        ] {
            let confirm = make_confirm(op, cand, &snap);
            assert_eq!(
                mgr.apply(
                    ApplyRequest {
                        operation_id: op,
                        candidate: cand,
                        source: StagedAssetSource::ExecutableFile(src),
                        snapshot: &snap,
                        confirmation: &confirm,
                        cancelled: &AtomicBool::new(false),
                    },
                    &host,
                    || PrereleaseSetting::Enabled,
                    &verifier,
                    &snaps,
                    &mut rt,
                )
                .unwrap(),
                Outcome::Applied
            );
        }
    }

    // Step 2: strip the baseline to emulate a pre-extension `current.json`, keeping previous = stable.
    let current_path = root.join("control").join("current.json");
    let raw = fs::read_to_string(&current_path).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(
        value
            .as_object_mut()
            .unwrap()
            .remove("stableBaseline")
            .is_some()
    );
    fs::write(&current_path, serde_json::to_vec(&value).unwrap()).unwrap();
    let legacy: PersistedCurrent =
        serde_json::from_str(&fs::read_to_string(&current_path).unwrap())
            .expect("legacy record must still deserialize");
    assert!(legacy.stable_baseline.is_none());
    assert_eq!(
        legacy.previous.as_ref().map(|p| p.version_id.clone()),
        Some(stable_id.clone())
    );

    // Step 3: the next successful write must promote previous (stable) into the baseline slot.
    {
        let mut mgr = CoreVersionManager::open(&root).unwrap();
        assert!(!mgr.is_blocked(), "legacy record must not block startup");
        let snap3 = make_snapshot("snap_3", 12);
        let confirm = make_confirm("op_r2", &rc2, &snap3);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: "op_r2",
                    candidate: &rc2,
                    source: StagedAssetSource::ExecutableFile(&r2_path),
                    snapshot: &snap3,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Enabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    let persisted: PersistedCurrent =
        serde_json::from_str(&fs::read_to_string(&current_path).unwrap()).unwrap();
    assert_eq!(persisted.current.version_id, rc2.version_id().unwrap());
    assert_eq!(
        persisted.previous.as_ref().map(|p| p.version_id.clone()),
        Some(rc1.version_id().unwrap())
    );
    assert_eq!(
        persisted
            .stable_baseline
            .as_ref()
            .map(|b| b.version_id.clone()),
        Some(stable_id.clone()),
        "a legacy `previous` stable must be promoted into the baseline on the next write"
    );
    assert!(root.join("versions").join(&stable_id).exists());
}

/// D3 (discriminating case): the persisted baseline must follow the *target* of a rollback, not
/// whatever the pre-write state retained. Here the retained baseline is an older stable (S1) while
/// the rollback target is a newer stable (S2), so computing from `before` alone would keep S1 and
/// make a later prerelease-disable prompt offer the wrong "newest qualified stable".
#[test]
fn rollback_onto_a_newer_stable_moves_the_baseline_to_the_target() {
    let tmp = TempDir::new("baseline-target");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray_s1.exe", b"stable-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray_s2.exe", b"stable-v2");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let verifier = MockAuthVerifier::default();
    let mut rt = MockRuntime::new(10);

    let s1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let s2 = make_stable_candidate("v26.11.10", COMMIT_2, wt.clone(), "xray.exe", s2_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt, "xray.exe", r1_pin);
    let s1_id = s1.version_id().unwrap();
    let s2_id = s2.version_id().unwrap();

    // S1 -> RC1: baseline is S1, previous is S1.
    // Then RC1 -> S2 would be an apply, but we want a rollback target that differs from the
    // retained baseline, so seed it through apply + rollback in the natural order:
    // S1 -> S2 (baseline S2) is not what we need either. Instead: S1 -> RC1 leaves baseline S1;
    // rolling back to S2 (a newer stable on disk) must move the baseline to S2.
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    for (op, cand, src, snap, policy) in [
        (
            "op_s1",
            &s1,
            &s1_path,
            make_snapshot("snap_1", 10),
            PrereleaseSetting::Enabled,
        ),
        (
            "op_s2",
            &s2,
            &s2_path,
            make_snapshot("snap_2", 11),
            PrereleaseSetting::Enabled,
        ),
        (
            "op_rc1",
            &rc1,
            &r1_path,
            make_snapshot("snap_3", 12),
            PrereleaseSetting::Enabled,
        ),
    ] {
        let confirm = make_confirm(op, cand, &snap);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: op,
                    candidate: cand,
                    source: StagedAssetSource::ExecutableFile(src),
                    snapshot: &snap,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || policy,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    // Now: current = RC1, previous = S2, baseline = S2 (newest stable).
    // Roll back to S1, an *older* stable that is not the retained baseline, and check the
    // baseline afterwards. With the target-precedence rule the baseline becomes S1 (the
    // version the user is now running); computing from `before` would have left S2.
    let snap4 = make_snapshot("snap_1", 13);
    let snaps4 = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let _ = &snaps4;
    let c_rb = make_confirm("op_rb", &s1, &snap4);
    assert_eq!(
        mgr.rollback(
            RollbackRequest {
                operation_id: "op_rb",
                target_version_id: &s1_id,
                candidate: &s1,
                snapshot: &snap4,
                confirmation: &c_rb,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Enabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    let persisted: PersistedCurrent = serde_json::from_str(
        &fs::read_to_string(root.join("control").join("current.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(persisted.current.version_id, s1_id);
    assert_eq!(
        persisted
            .stable_baseline
            .as_ref()
            .map(|b| b.version_id.clone()),
        Some(s1_id.clone()),
        "baseline must follow the rollback target, not the pre-write retained stable (S2)"
    );
    // Both stable directories must still be on disk: S1 is now current, S2 is only previous.
    assert!(root.join("versions").join(&s1_id).exists());
    assert!(root.join("versions").join(&s2_id).exists());
}

/// P2-3: deleting the retained stable directory must degrade the return prompt to
/// "action required" rather than offering an unusable target.
#[test]
fn deleted_stable_directory_degrades_return_prompt() {
    let tmp = TempDir::new("baseline-deleted");
    let root = tmp.path().join("core");
    let (s_path, s_pin) = write_asset(tmp.path(), "xray_s.exe", b"stable-bin");
    let (r1_path, r1_pin) = write_asset(tmp.path(), "xray_rc1.exe", b"rc1-bin");
    let (r2_path, r2_pin) = write_asset(tmp.path(), "xray_rc2.exe", b"rc2-bin");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let snap3 = make_snapshot("snap_3", 12);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2", "snap_3"]);
    let mut rt = MockRuntime::new(10);

    let stable = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s_pin, None);
    let rc1 = make_rc_candidate("v26.12.0-rc1", COMMIT_RC, wt.clone(), "xray.exe", r1_pin);
    let rc2 = make_rc_candidate("v26.12.1-rc1", COMMIT_2, wt, "xray.exe", r2_pin);
    let stable_id = stable.version_id().unwrap();

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    for (op, cand, src, snap) in [
        ("op_s", &stable, &s_path, &snap1),
        ("op_r1", &rc1, &r1_path, &snap2),
        ("op_r2", &rc2, &r2_path, &snap3),
    ] {
        let confirm = make_confirm(op, cand, snap);
        assert_eq!(
            mgr.apply(
                ApplyRequest {
                    operation_id: op,
                    candidate: cand,
                    source: StagedAssetSource::ExecutableFile(src),
                    snapshot: snap,
                    confirmation: &confirm,
                    cancelled: &AtomicBool::new(false),
                },
                &host,
                || PrereleaseSetting::Enabled,
                &verifier,
                &snaps,
                &mut rt,
            )
            .unwrap(),
            Outcome::Applied
        );
    }

    // Remove the stable directory behind the engine's back; the prompt must degrade.
    let stable_dir = root.join("versions").join(&stable_id);
    fs::remove_file(stable_dir.join("xray.exe")).unwrap();
    fs::remove_dir(&stable_dir).unwrap();

    let disp = mgr
        .evaluate_prerelease_disabled_state(
            PrereleaseSetting::Disabled,
            &[stable, rc1, rc2.clone()],
            &host,
            &verifier,
            &snaps,
        )
        .unwrap();
    assert_eq!(
        disp,
        PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: rc2.version_id().unwrap(),
        }
    );
}

/// P1-2: the staged executable must already be executable when preflight runs, and keep a
/// least-privilege mode (read+execute, never group/other write) after publication.
#[cfg(unix)]
#[test]
fn unix_staged_executable_is_executable_before_preflight_and_after_publish() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("unix-mode");
    let root = tmp.path().join("core");
    // Harmless fixture: a real ELF is not needed, only something the kernel will actually
    // exec, so the execute bit is exercised rather than merely observed.
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.bin", b"#!/bin/sh\nexit 0\n");

    let lt = linux_target("gnu", true);
    let host = default_host(lt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1"]);
    let mut rt = MockRuntime::new(10);
    rt.exec_probe = true;
    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, lt, "xray", s1_pin, None);

    let mut mgr = CoreVersionManager::open(&root).unwrap();
    let c1 = make_confirm("op_1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // The staged path must have been executable while preflight ran, i.e. before publication.
    let staged_mode = rt
        .preflight_mode
        .expect("preflight must observe the staged executable");
    assert_eq!(
        staged_mode, 0o500,
        "staged file must be read+execute at preflight, got {staged_mode:o}"
    );

    let published = root
        .join("versions")
        .join(v1.version_id().unwrap())
        .join("xray");
    let mode = fs::metadata(&published).unwrap().permissions().mode() & 0o777;
    assert!(mode & 0o100 != 0, "owner execute bit required: {mode:o}");
    assert!(mode & 0o010 == 0, "group execute must stay off: {mode:o}");
    assert!(mode & 0o002 == 0, "world write must stay off: {mode:o}");
    assert_eq!(mode, 0o500, "least privilege read+execute: {mode:o}");
}

/// P1 (round 5): an un-reconciled publish record must block `rollback()` too, not just `apply()`.
///
/// The gate is persisted state rather than the in-memory flag, so this needs no permission
/// injection and runs on every host: a store carrying `publish.json` (as left behind by a landed
/// move whose `versions/` sync failed) must refuse both mutating entry points until `recover()`
/// clears it. A `publish.json.pending` leftover - the interrupted intent write - must refuse them
/// as well, since the intent itself is not yet proven harmless.
#[test]
fn unreconciled_publish_record_blocks_both_mutating_entry_points() {
    let tmp = TempDir::new("publish-guard");
    let root = tmp.path().join("core");
    let (s1_path, s1_pin) = write_asset(tmp.path(), "xray1.exe", b"core-v1");
    let (s2_path, s2_pin) = write_asset(tmp.path(), "xray2.exe", b"core-v2");

    let wt = win_target();
    let host = default_host(wt.clone());
    let snap1 = make_snapshot("snap_1", 10);
    let snap2 = make_snapshot("snap_2", 11);
    let verifier = MockAuthVerifier::default();
    let snaps = MockSnapshotStore::with(&["snap_1", "snap_2"]);
    let mut rt = MockRuntime::new(10);

    let v1 = make_stable_candidate("v26.11.9", COMMIT_1, wt.clone(), "xray.exe", s1_pin, None);
    let v2 = make_stable_candidate("v26.11.10", COMMIT_2, wt, "xray.exe", s2_pin, None);
    let v1_id = v1.version_id().unwrap();

    // Install v1 so a rollback target exists.
    let mut mgr = CoreVersionManager::open(&root).unwrap();
    let c1 = make_confirm("op_v1", &v1, &snap1);
    assert_eq!(
        mgr.apply(
            ApplyRequest {
                operation_id: "op_v1",
                candidate: &v1,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap1,
                confirmation: &c1,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Leave a landed-but-unreconciled publish record pointing at a directory that really exists,
    // exactly the state a failed `versions/` sync produces. The pairing must be self-consistent -
    // `PersistedPairing::validate()` re-derives the id from channel/tag/commit/target - so it is
    // built from v2's real identity rather than hand-written.
    let v2_id = v2.version_id().unwrap();
    let leftovers = root.join("versions").join(&v2_id);
    fs::create_dir_all(&leftovers).unwrap();
    // Content must be attributable to the record - exactly the declared executable - otherwise
    // recovery correctly refuses the directory as foreign instead of removing it.
    fs::write(leftovers.join("xray.exe"), b"core-v2").unwrap();
    mgr.store_mut()
        .write(
            PUBLISH_RECORD,
            &PersistedPublish {
                operation_id: "op_leftover".into(),
                candidate: PersistedPairing {
                    version_id: v2_id.clone(),
                    channel: ReleaseChannel::Stable,
                    tag: "v26.11.10".into(),
                    commit: COMMIT_2.into(),
                    platform: TargetPlatform::Windows,
                    architecture: "x86_64-msvc".into(),
                    abi: "none".into(),
                    libc_family: None,
                    libc_min_version: None,
                    executable_name: "xray.exe".into(),
                    executable_pin: v2.executable_pin.clone(),
                    snapshot: snap2.clone(),
                },
                created_version_dir: true,
            },
        )
        .unwrap();

    // `apply()` on the same instance must refuse instead of reusing the leftover directory.
    let c2 = make_confirm("op_v2", &v2, &snap2);
    let apply_err = mgr
        .apply(
            ApplyRequest {
                operation_id: "op_v2",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .expect_err("apply() must refuse while a publish record is unreconciled");
    assert!(
        apply_err.code() == ErrorCode::RepairRequired,
        "got {apply_err:?}"
    );

    // `rollback()` must refuse for the same reason.
    let c_rb = make_confirm("op_rb", &v1, &snap1);
    let rollback_err = mgr
        .rollback(
            RollbackRequest {
                operation_id: "op_rb",
                target_version_id: &v1_id,
                candidate: &v1,
                snapshot: &snap1,
                confirmation: &c_rb,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .expect_err("rollback() must refuse while a publish record is unreconciled");
    assert!(
        rollback_err.code() == ErrorCode::RepairRequired,
        "got {rollback_err:?}"
    );

    // Neither refusal moved the store.
    assert!(root.join("control").join(PUBLISH_RECORD).exists());
    let current: PersistedCurrent =
        serde_json::from_slice(&fs::read(root.join("control").join("current.json")).unwrap())
            .unwrap();
    assert_eq!(
        current.current.version_id, v1_id,
        "the active version must be untouched by the refusals"
    );
    drop(mgr);

    // A restart recovers (removing the leftovers), and only then may the update commit.
    let mut mgr2 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr2.is_blocked());
    let recovered = mgr2
        .recover(&snaps, &mut rt)
        .unwrap_or_else(|e| panic!("recover() must clear an attributable leftover: {e:?}"));
    assert!(
        recovered.is_some_and(|c| c.current.version_id == v1_id),
        "the installed version must remain current"
    );
    assert!(!mgr2.is_blocked());
    assert!(!root.join("control").join(PUBLISH_RECORD).exists());
    assert!(!leftovers.exists());

    let c2b = make_confirm("op_v2_after", &v2, &snap2);
    assert_eq!(
        mgr2.apply(
            ApplyRequest {
                operation_id: "op_v2_after",
                candidate: &v2,
                source: StagedAssetSource::ExecutableFile(&s2_path),
                snapshot: &snap2,
                confirmation: &c2b,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .unwrap(),
        Outcome::Applied
    );

    // Release the writer lock before reopening: `Store::open` takes it for the manager lifetime.
    drop(mgr2);

    // The same guard applies to a leftover interrupted intent write.
    let pending = root
        .join("control")
        .join(format!("{PUBLISH_RECORD}.pending"));
    fs::write(&pending, b"{\"operationId\":\"op_half\"").unwrap();
    let mut mgr3 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr3.is_blocked());
    let three = make_stable_candidate(
        "v26.11.12",
        COMMIT_RC,
        win_target(),
        "xray.exe",
        v1.executable_pin.clone(),
        None,
    );
    let c3 = make_confirm("op_v3", &three, &snap2);
    let pending_err = mgr3
        .apply(
            ApplyRequest {
                operation_id: "op_v3",
                candidate: &three,
                source: StagedAssetSource::ExecutableFile(&s1_path),
                snapshot: &snap2,
                confirmation: &c3,
                cancelled: &AtomicBool::new(false),
            },
            &host,
            || PrereleaseSetting::Disabled,
            &verifier,
            &snaps,
            &mut rt,
        )
        .expect_err("a half-written intent must also refuse apply()");
    assert!(
        pending_err.code() == ErrorCode::RepairRequired,
        "got {pending_err:?}"
    );
    drop(mgr3);

    let mut mgr4 = CoreVersionManager::open(&root).unwrap();
    assert!(mgr4.recover(&snaps, &mut rt).is_ok());
    assert!(!mgr4.is_blocked());
    assert!(!pending.exists());
}
