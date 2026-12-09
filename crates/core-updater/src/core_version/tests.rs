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

    // Linux x86_64 in core-lock.json has abi=unknown and no executable pin -> rejected
    let lt_unknown = HostTarget {
        platform: TargetPlatform::Linux,
        architecture: "x86_64".into(),
        abi: "unknown".into(),
        libc: None,
    };
    let err = lock
        .to_candidate(&lt_unknown, default_compat(), default_trust("PC-00"))
        .err()
        .expect("linux missing executable pin must fail");
    assert_eq!(Error(err.code()), Error(ErrorCode::IncompatibleVersion));
    assert_eq!(err.reason(), RejectionReason::MissingExecutablePin);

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
    fs::write(&v2_exe, b"corrupted").unwrap();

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
