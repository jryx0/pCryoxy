use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::integrity::{self, DigestPin, check_cancel};
use crate::storage::{self, Store, valid_id};
use crate::{Error, ErrorCode, io_error};

const OFFICIAL_CORE_REPO: &str = "https://github.com/XTLS/Xray-core";
/// P1-1: intent record written before `versions/` gains a directory, so a crash inside the
/// publish window (directory published, `transaction.json` not yet written) stays recoverable.
const PUBLISH_RECORD: &str = "publish.json";
const CORE_LOCK_JSON: &str = include_str!("../../../contracts/core-lock.json");

/// Crate-internal rejection reason enum (not exported in `public_dto.rs`).
/// Separates internal policy/integrity/compatibility causes that share a public `ErrorCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    PrereleaseDisabled,
    PathSafetyViolation,
    DigestMismatch,
    AuthenticityMissingOrRejected,
    AndroidIndependentUpgradeUnsupported,
    UnsupportedControlMode,
    MissingRequiredCapability,
    MalformedInput,
    InvalidVersionId,
    InvalidOperationId,
    InvalidSnapshotRef,
    DuplicateTarget,
    ConfirmationMissing,
    UnsupportedPlatformOrArch,
    UnknownOrMismatchedAbi,
    UnverifiedLibc,
    MissingExecutablePin,
    BridgeNotVerified,
    BridgeContractMismatch,
    ControlApiMismatch,
    ConfigSchemaMismatch,
    GeoCompatibilityMismatch,
    PrereleaseSourceNotAllowed,
    PrereleaseEvidenceIncomplete,
    VersionConflict,
    RevisionOrEpochConflict,
    PreflightOrProbeFailed,
    RuntimeTimeoutUnknown,
    DiskRuntimeDiverged,
    CorruptOrBlockedState,
    OperationCancelled,
    InternalIo,
}

impl RejectionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrereleaseDisabled => "prerelease_disabled",
            Self::PathSafetyViolation => "path_safety_violation",
            Self::DigestMismatch => "digest_mismatch",
            Self::AuthenticityMissingOrRejected => "authenticity_missing_or_rejected",
            Self::AndroidIndependentUpgradeUnsupported => "android_independent_upgrade_unsupported",
            Self::UnsupportedControlMode => "unsupported_control_mode",
            Self::MissingRequiredCapability => "missing_required_capability",
            Self::MalformedInput => "malformed_input",
            Self::InvalidVersionId => "invalid_version_id",
            Self::InvalidOperationId => "invalid_operation_id",
            Self::InvalidSnapshotRef => "invalid_snapshot_ref",
            Self::DuplicateTarget => "duplicate_target",
            Self::ConfirmationMissing => "confirmation_missing",
            Self::UnsupportedPlatformOrArch => "unsupported_platform_or_arch",
            Self::UnknownOrMismatchedAbi => "unknown_or_mismatched_abi",
            Self::UnverifiedLibc => "unverified_libc",
            Self::MissingExecutablePin => "missing_executable_pin",
            Self::BridgeNotVerified => "bridge_not_verified",
            Self::BridgeContractMismatch => "bridge_contract_mismatch",
            Self::ControlApiMismatch => "control_api_mismatch",
            Self::ConfigSchemaMismatch => "config_schema_mismatch",
            Self::GeoCompatibilityMismatch => "geo_compatibility_mismatch",
            Self::PrereleaseSourceNotAllowed => "prerelease_source_not_allowed",
            Self::PrereleaseEvidenceIncomplete => "prerelease_evidence_incomplete",
            Self::VersionConflict => "version_conflict",
            Self::RevisionOrEpochConflict => "revision_or_epoch_conflict",
            Self::PreflightOrProbeFailed => "preflight_or_probe_failed",
            Self::RuntimeTimeoutUnknown => "runtime_timeout_unknown",
            Self::DiskRuntimeDiverged => "disk_runtime_diverged",
            Self::CorruptOrBlockedState => "corrupt_or_blocked_state",
            Self::OperationCancelled => "operation_cancelled",
            Self::InternalIo => "internal_io",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CoreError {
    code: ErrorCode,
    reason: RejectionReason,
}

impl CoreError {
    pub const fn new(code: ErrorCode, reason: RejectionReason) -> Self {
        Self { code, reason }
    }

    pub const fn code(self) -> ErrorCode {
        self.code
    }

    pub const fn reason(self) -> RejectionReason {
        self.reason
    }
}

impl fmt::Debug for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CoreError({}, {})",
            Error(self.code),
            self.reason.as_str()
        )
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", Error(self.code), self.reason.as_str())
    }
}

impl std::error::Error for CoreError {}

impl From<CoreError> for Error {
    fn from(value: CoreError) -> Self {
        Error(value.code)
    }
}

impl From<Error> for CoreError {
    fn from(value: Error) -> Self {
        let reason = match value.0 {
            ErrorCode::PermissionDenied => RejectionReason::PathSafetyViolation,
            ErrorCode::IntegrityFailed => RejectionReason::DigestMismatch,
            ErrorCode::Cancelled => RejectionReason::OperationCancelled,
            ErrorCode::RequestIdConflict => RejectionReason::VersionConflict,
            ErrorCode::RevisionConflict => RejectionReason::RevisionOrEpochConflict,
            ErrorCode::RepairRequired => RejectionReason::CorruptOrBlockedState,
            ErrorCode::DiskMemoryDiverged => RejectionReason::DiskRuntimeDiverged,
            ErrorCode::DeadlineUnknown => RejectionReason::RuntimeTimeoutUnknown,
            ErrorCode::PreflightFailed => RejectionReason::PreflightOrProbeFailed,
            ErrorCode::InvalidInput => RejectionReason::MalformedInput,
            ErrorCode::UnsupportedCapability => RejectionReason::UnsupportedControlMode,
            ErrorCode::IncompatibleVersion => RejectionReason::UnsupportedPlatformOrArch,
            ErrorCode::ConfirmationRequired => RejectionReason::ConfirmationMissing,
            _ => RejectionReason::InternalIo,
        };
        Self {
            code: value.0,
            reason,
        }
    }
}

pub type CoreResult<T> = std::result::Result<T, CoreError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseChannel {
    Stable,
    Prerelease,
}

impl ReleaseChannel {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "rc",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Windows,
    Linux,
    Android,
}

impl TargetPlatform {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Android => "android",
        }
    }
}

/// G-03 ①A: installation-scoped prerelease switch; default and unreadable both fail closed.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum PrereleaseSetting {
    #[default]
    Disabled,
    Enabled,
    Unreadable,
}

impl PrereleaseSetting {
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BridgeVerificationStatus {
    Verified,
    BaselineDeclared,
    Unverified,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LibcProfile {
    pub family: String,
    pub min_version: String,
    pub verified: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct HostTarget {
    pub platform: TargetPlatform,
    pub architecture: String,
    pub abi: String,
    pub libc: Option<LibcProfile>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ControlMode {
    DirectOfficialGrpc {
        api_version: u32,
        required_services: BTreeSet<String>,
        required_capabilities: BTreeSet<String>,
    },
    RestrictedBridge {
        name: String,
        version: String,
        protocol: String,
        xray_commit: String,
        patch_set: Vec<String>,
        abi_profile: String,
        status: BridgeVerificationStatus,
    },
}

#[derive(Clone)]
pub struct HostProfile {
    pub target: HostTarget,
    pub control_mode: ControlMode,
    pub config_schema_version: u32,
    pub supported_capabilities: BTreeSet<String>,
    pub active_geo_version: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CompatibilityRequirements {
    pub control_api_version: u32,
    pub min_config_schema_version: u32,
    pub max_config_schema_version: u32,
    pub required_capabilities: BTreeSet<String>,
    pub required_services: BTreeSet<String>,
    pub required_geo_versions: BTreeSet<String>,
    pub bridge_contract: Option<BridgeCompatibility>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BridgeCompatibility {
    pub name: String,
    pub version: String,
    pub protocol: String,
    pub xray_commit: String,
    pub patch_set: Vec<String>,
    pub abi_profile: String,
}

/// G-03 ③C: internal-use-only reviewed lock digest trust basis (not publisher signature).
#[derive(Clone, PartialEq, Eq)]
pub struct TrustBasis {
    pub review_ref: String,
    pub internal_use_only: bool,
    pub external_distribution_approved: bool,
}

/// G-03 ④A: per-target prerelease verification evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct PrereleaseTargetEvidence {
    pub target: HostTarget,
    pub tag: String,
    pub commit: String,
    pub preflight_verified: bool,
    pub startup_verified: bool,
    pub connectivity_verified: bool,
    pub rollback_verified: bool,
}

#[derive(Clone)]
pub struct CandidateRelease {
    pub repository: String,
    pub channel: ReleaseChannel,
    pub tag: String,
    pub commit: String,
    pub target: HostTarget,
    pub archive_pin: Option<DigestPin>,
    pub executable_name: String,
    pub executable_pin: DigestPin,
    pub compatibility: CompatibilityRequirements,
    pub trust: TrustBasis,
    pub prerelease_approved: bool,
    pub prerelease_evidence: Option<PrereleaseTargetEvidence>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CandidateSummary {
    pub version_id: String,
    pub channel: ReleaseChannel,
    pub tag: String,
    pub commit: String,
    pub executable_name: String,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotRef {
    pub snapshot_id: String,
    pub config_revision: u64,
    pub config_schema_version: u32,
    pub digest: String,
    pub geo_version: String,
}

impl SnapshotRef {
    pub fn validate(&self) -> CoreResult<()> {
        if !valid_id(&self.snapshot_id)
            || self.config_revision == 0
            || self.config_schema_version == 0
            || !valid_sha256_hex(&self.digest)
            || !valid_id(&self.geo_version)
        {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::InvalidSnapshotRef,
            ));
        }
        Ok(())
    }
}

pub struct AuthenticityRequest<'a> {
    pub version_id: &'a str,
    pub repository: &'a str,
    pub channel: ReleaseChannel,
    pub tag: &'a str,
    pub commit: &'a str,
    pub target: &'a HostTarget,
    pub archive_pin: Option<&'a DigestPin>,
    pub executable_pin: &'a DigestPin,
    pub trust: &'a TrustBasis,
}

#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedAuthenticity {
    pub version_id: String,
    pub target_platform: TargetPlatform,
    pub target_architecture: String,
    pub target_abi: String,
    pub archive_pin: Option<DigestPin>,
    pub executable_pin: DigestPin,
    pub review_ref: String,
}

pub trait AuthenticityVerifier {
    fn verify(&self, request: &AuthenticityRequest<'_>) -> CoreResult<VerifiedAuthenticity>;
}

pub trait SnapshotStore {
    fn verify_retained(&self, snapshot: &SnapshotRef) -> CoreResult<()>;
}

#[derive(Clone, PartialEq, Eq)]
pub struct ObservedRuntime {
    pub instance_id: String,
    pub epoch: u64,
    pub config_revision: u64,
    pub core_version: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ActivePairing {
    pub version_id: String,
    pub channel: ReleaseChannel,
    pub tag: String,
    pub commit: String,
    pub executable_name: String,
    pub executable_pin: DigestPin,
    pub snapshot: SnapshotRef,
}

pub struct Activated<R> {
    pub observed: ObservedRuntime,
    pub retained: R,
}

pub trait CoreRuntime {
    type Retained;

    fn observe(&mut self) -> CoreResult<ObservedRuntime>;

    fn preflight(
        &mut self,
        executable: &Path,
        candidate: &CandidateSummary,
        snapshot: &SnapshotRef,
    ) -> CoreResult<()>;

    fn activate(
        &mut self,
        executable: &Path,
        candidate: &CandidateSummary,
        snapshot: &SnapshotRef,
        expected: &ObservedRuntime,
        operation_id: &str,
    ) -> CoreResult<Activated<Self::Retained>>;

    fn verify_connectivity(
        &mut self,
        observed: &ObservedRuntime,
        active: &ActivePairing,
    ) -> CoreResult<()>;

    fn rollback(
        &mut self,
        retained: &Self::Retained,
        target: Option<&ActivePairing>,
    ) -> CoreResult<ObservedRuntime>;

    fn release(&mut self, retained: Self::Retained) -> CoreResult<()>;

    fn restore(
        &mut self,
        executable: Option<&Path>,
        target: Option<&ActivePairing>,
    ) -> CoreResult<ObservedRuntime>;
}

#[derive(Clone, PartialEq, Eq)]
pub struct CurrentState {
    pub current: ActivePairing,
    pub previous: Option<ActivePairing>,
    pub operation_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PostDisableDisposition {
    NoActionNeeded,
    KeepRunningPromptReturnToStable {
        running_version_id: String,
        target_stable_version_id: String,
        target_snapshot_id: String,
    },
    KeepRunningActionRequired {
        running_version_id: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    AppliedCannotCancel,
    RolledBack(CoreError),
}

pub struct UserConfirmation {
    pub operation_id: String,
    pub expected_version_id: String,
    pub expected_snapshot_id: String,
    pub confirmed: bool,
}

pub enum StagedAssetSource<'a> {
    ExecutableFile(&'a Path),
    ArchiveAndExecutable {
        archive: &'a Path,
        executable: &'a Path,
    },
}

pub struct ApplyRequest<'a> {
    pub operation_id: &'a str,
    pub candidate: &'a CandidateRelease,
    pub source: StagedAssetSource<'a>,
    pub snapshot: &'a SnapshotRef,
    pub confirmation: &'a UserConfirmation,
    pub cancelled: &'a AtomicBool,
}

pub struct RollbackRequest<'a> {
    pub operation_id: &'a str,
    pub target_version_id: &'a str,
    pub candidate: &'a CandidateRelease,
    pub snapshot: &'a SnapshotRef,
    pub confirmation: &'a UserConfirmation,
    pub cancelled: &'a AtomicBool,
}

pub struct AdmissionDecision {
    pub summary: CandidateSummary,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCoreLock {
    schema_version: u32,
    release_channel: String,
    upstream: RawUpstream,
    bridge: RawBridge,
    assets: Vec<RawLockAsset>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUpstream {
    repository: String,
    tag: String,
    commit: String,
    published_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBridge {
    name: String,
    version: String,
    protocol: String,
    status: String,
    xray_commit: String,
    #[allow(dead_code)]
    patch_set: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLockAsset {
    platform: String,
    architecture: String,
    abi: String,
    filename: String,
    source: Option<String>,
    size: u64,
    sha256: String,
    executable: Option<RawLockExecutable>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawLockExecutable {
    path: String,
    size: u64,
    sha256: String,
}

pub struct CoreLock {
    raw: RawCoreLock,
}

impl CoreLock {
    pub fn from_json(bytes: &[u8]) -> CoreResult<Self> {
        if bytes.len() > 1024 * 1024 {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::MalformedInput,
            ));
        }
        let raw: RawCoreLock = serde_json::from_slice(bytes).map_err(|_| {
            CoreError::new(ErrorCode::InvalidInput, RejectionReason::MalformedInput)
        })?;
        let lock = Self { raw };
        lock.validate()?;
        Ok(lock)
    }

    pub fn pinned_stable() -> CoreResult<Self> {
        Self::from_json(CORE_LOCK_JSON.as_bytes())
    }

    pub fn upstream_tag(&self) -> &str {
        &self.raw.upstream.tag
    }

    pub fn upstream_commit(&self) -> &str {
        &self.raw.upstream.commit
    }

    pub fn bridge_status(&self) -> &str {
        &self.raw.bridge.status
    }

    fn validate(&self) -> CoreResult<()> {
        if self.raw.schema_version != 1
            || self.raw.release_channel != "stable"
            || self.raw.upstream.repository != OFFICIAL_CORE_REPO
            || self.raw.upstream.published_at.is_empty()
            || !valid_stable_tag(&self.raw.upstream.tag)
            || !valid_commit_hex(&self.raw.upstream.commit)
            || self.raw.bridge.name.is_empty()
            || self.raw.bridge.version.is_empty()
            || self.raw.bridge.protocol.is_empty()
            || self.raw.bridge.status.is_empty()
            || self.raw.bridge.xray_commit != self.raw.upstream.commit
            || self.raw.assets.is_empty()
        {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::MalformedInput,
            ));
        }
        let mut seen_targets = BTreeSet::new();
        for asset in &self.raw.assets {
            if asset.platform.is_empty()
                || asset.architecture.is_empty()
                || asset.abi.is_empty()
                || asset.filename.is_empty()
                || asset.source.as_deref().is_some_and(str::is_empty)
            {
                return Err(CoreError::new(
                    ErrorCode::InvalidInput,
                    RejectionReason::MalformedInput,
                ));
            }
            if !seen_targets.insert((
                asset.platform.as_str(),
                asset.architecture.as_str(),
                asset.abi.as_str(),
            )) {
                return Err(CoreError::new(
                    ErrorCode::InvalidInput,
                    RejectionReason::DuplicateTarget,
                ));
            }
            let pin = DigestPin {
                size: asset.size,
                sha256: asset.sha256.clone(),
            };
            pin.validate().map_err(CoreError::from)?;
            if let Some(exe) = &asset.executable {
                validate_single_filename(&exe.path)?;
                let exe_pin = DigestPin {
                    size: exe.size,
                    sha256: exe.sha256.clone(),
                };
                exe_pin.validate().map_err(CoreError::from)?;
            }
        }
        Ok(())
    }

    pub fn to_candidate(
        &self,
        target: &HostTarget,
        compatibility: CompatibilityRequirements,
        trust: TrustBasis,
    ) -> CoreResult<CandidateRelease> {
        let platform_str = target.platform.as_str();
        let asset = self
            .raw
            .assets
            .iter()
            .find(|a| {
                a.platform == platform_str
                    && a.architecture == target.architecture
                    && a.abi == target.abi
            })
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::IncompatibleVersion,
                    RejectionReason::UnsupportedPlatformOrArch,
                )
            })?;
        let exe = asset.executable.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::MissingExecutablePin,
            )
        })?;
        Ok(CandidateRelease {
            repository: self.raw.upstream.repository.clone(),
            channel: ReleaseChannel::Stable,
            tag: self.raw.upstream.tag.clone(),
            commit: self.raw.upstream.commit.clone(),
            target: target.clone(),
            archive_pin: Some(DigestPin {
                size: asset.size,
                sha256: asset.sha256.clone(),
            }),
            executable_name: exe.path.clone(),
            executable_pin: DigestPin {
                size: exe.size,
                sha256: exe.sha256.clone(),
            },
            compatibility,
            trust,
            prerelease_approved: false,
            prerelease_evidence: None,
        })
    }
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_commit_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_tag_chars(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_moving_or_banned_tag(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "latest" | "nightly" | "main" | "master" | "edge" | "canary" | "head"
    ) || lower.contains("nightly")
        || lower.contains("alpha")
        || lower.contains("beta")
        || lower.contains("dev")
        || lower.contains("snapshot")
}

fn valid_stable_tag(tag: &str) -> bool {
    if !valid_tag_chars(tag) || is_moving_or_banned_tag(tag) {
        return false;
    }
    let lower = tag.to_ascii_lowercase();
    if lower.contains("-rc") || lower.contains("rc.") {
        return false;
    }
    let body = lower.strip_prefix('v').unwrap_or(&lower);
    let parts: Vec<&str> = body.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_rc_tag(tag: &str) -> bool {
    if !valid_tag_chars(tag) || is_moving_or_banned_tag(tag) {
        return false;
    }
    let lower = tag.to_ascii_lowercase();
    let Some((ver, rc_part)) = lower.split_once("-rc") else {
        return false;
    };
    let body = ver.strip_prefix('v').unwrap_or(ver);
    let parts: Vec<&str> = body.split('.').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let rc_digits = rc_part.strip_prefix('.').unwrap_or(rc_part);
    !rc_digits.is_empty() && rc_digits.bytes().all(|b| b.is_ascii_digit())
}

fn normalize_id_segment(raw: &str) -> String {
    raw.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                b.to_ascii_lowercase() as char
            } else {
                '_'
            }
        })
        .collect()
}

pub fn validate_external_version_id(id: &str) -> CoreResult<()> {
    if !valid_id(id) {
        return Err(CoreError::new(
            ErrorCode::InvalidInput,
            RejectionReason::InvalidVersionId,
        ));
    }
    Ok(())
}

/// Deterministic `versionId` derivation compliant with `storage::valid_id` (`<= 96`, no `.`).
/// Raw tags like `v26.11.9` normalize `.` -> `_` and include a SHA-256 disambiguator so
/// distinct inputs (`v26.11.9` vs `v26_11_9`) never collide.
pub fn derive_version_id(
    channel: ReleaseChannel,
    tag: &str,
    commit: &str,
    target: &HostTarget,
) -> CoreResult<String> {
    if !valid_tag_chars(tag)
        || is_moving_or_banned_tag(tag)
        || !valid_commit_hex(commit)
        || target.architecture.is_empty()
        || target.abi.is_empty()
        || target.abi.eq_ignore_ascii_case("unknown")
    {
        return Err(CoreError::new(
            ErrorCode::InvalidInput,
            RejectionReason::InvalidVersionId,
        ));
    }
    let libc_str = match &target.libc {
        Some(libc) => format!("{}:{}", libc.family, libc.min_version),
        None => String::new(),
    };
    let disambig_input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        channel.prefix(),
        tag,
        commit,
        target.platform.as_str(),
        target.architecture,
        target.abi,
        libc_str
    );
    let disambig = &integrity::sha256(disambig_input.as_bytes())[..8];
    let suffix = format!(
        "_{}_{}_{}_{}",
        &commit[..12],
        target.platform.as_str(),
        normalize_id_segment(&target.architecture),
        disambig
    );
    let prefix = format!("{}_", channel.prefix());
    let max_tag_len = 96usize
        .checked_sub(prefix.len() + suffix.len())
        .ok_or_else(|| {
            CoreError::new(ErrorCode::InvalidInput, RejectionReason::InvalidVersionId)
        })?;
    let mut norm_tag = normalize_id_segment(tag);
    if norm_tag.len() > max_tag_len {
        norm_tag.truncate(max_tag_len);
    }
    let id = format!("{prefix}{norm_tag}{suffix}");
    validate_external_version_id(&id)?;
    Ok(id)
}

fn validate_single_filename(name: &str) -> CoreResult<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return Err(CoreError::new(
            ErrorCode::InvalidInput,
            RejectionReason::PathSafetyViolation,
        ));
    }
    let p = Path::new(name);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(CoreError::new(
            ErrorCode::InvalidInput,
            RejectionReason::PathSafetyViolation,
        )),
    }
}

fn validate_host_profile(host: &HostProfile) -> CoreResult<()> {
    if host.target.platform == TargetPlatform::Android {
        return Err(CoreError::new(
            ErrorCode::UnsupportedCapability,
            RejectionReason::AndroidIndependentUpgradeUnsupported,
        ));
    }
    if host.target.architecture.is_empty() {
        return Err(CoreError::new(
            ErrorCode::IncompatibleVersion,
            RejectionReason::UnsupportedPlatformOrArch,
        ));
    }
    if host.target.abi.is_empty() || host.target.abi.eq_ignore_ascii_case("unknown") {
        return Err(CoreError::new(
            ErrorCode::IncompatibleVersion,
            RejectionReason::UnknownOrMismatchedAbi,
        ));
    }
    if host.target.platform == TargetPlatform::Linux {
        let Some(libc) = &host.target.libc else {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::UnverifiedLibc,
            ));
        };
        if !libc.verified || libc.family.is_empty() || libc.min_version.is_empty() {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::UnverifiedLibc,
            ));
        }
    }
    if host.config_schema_version == 0 {
        return Err(CoreError::new(
            ErrorCode::IncompatibleVersion,
            RejectionReason::ConfigSchemaMismatch,
        ));
    }
    Ok(())
}

impl CandidateRelease {
    pub fn version_id(&self) -> CoreResult<String> {
        derive_version_id(self.channel, &self.tag, &self.commit, &self.target)
    }

    pub fn summary(&self) -> CoreResult<CandidateSummary> {
        validate_single_filename(&self.executable_name)?;
        Ok(CandidateSummary {
            version_id: self.version_id()?,
            channel: self.channel,
            tag: self.tag.clone(),
            commit: self.commit.clone(),
            executable_name: self.executable_name.clone(),
        })
    }

    pub fn evaluate_admission(
        &self,
        host: &HostProfile,
        prerelease_setting: PrereleaseSetting,
        snapshot: &SnapshotRef,
        verifier: &dyn AuthenticityVerifier,
    ) -> CoreResult<AdmissionDecision> {
        // 1. Android always returns UnsupportedCapability (REQ-19 / C3-3)
        validate_host_profile(host)?;
        snapshot.validate()?;

        // 2. Repository & channel rules (G-03 ①A / ②A)
        if self.repository != OFFICIAL_CORE_REPO {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::PrereleaseSourceNotAllowed,
            ));
        }
        if !valid_commit_hex(&self.commit) {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::MalformedInput,
            ));
        }
        match self.channel {
            ReleaseChannel::Stable => {
                if !valid_stable_tag(&self.tag) {
                    return Err(CoreError::new(
                        ErrorCode::IncompatibleVersion,
                        RejectionReason::PrereleaseSourceNotAllowed,
                    ));
                }
            }
            ReleaseChannel::Prerelease => {
                if !prerelease_setting.is_enabled() {
                    return Err(CoreError::new(
                        ErrorCode::PermissionDenied,
                        RejectionReason::PrereleaseDisabled,
                    ));
                }
                if !self.prerelease_approved || !valid_rc_tag(&self.tag) {
                    return Err(CoreError::new(
                        ErrorCode::IncompatibleVersion,
                        RejectionReason::PrereleaseSourceNotAllowed,
                    ));
                }
            }
        }

        // 3. Target, ABI, libc & executable pin checks
        if self.target.platform != host.target.platform
            || self.target.architecture != host.target.architecture
        {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::UnsupportedPlatformOrArch,
            ));
        }
        if self.target.abi.is_empty()
            || self.target.abi.eq_ignore_ascii_case("unknown")
            || self.target.abi != host.target.abi
        {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::UnknownOrMismatchedAbi,
            ));
        }
        if self.target.platform == TargetPlatform::Linux {
            let (Some(cand_libc), Some(host_libc)) = (&self.target.libc, &host.target.libc) else {
                return Err(CoreError::new(
                    ErrorCode::IncompatibleVersion,
                    RejectionReason::UnverifiedLibc,
                ));
            };
            if !cand_libc.verified
                || cand_libc.family != host_libc.family
                || cand_libc.min_version != host_libc.min_version
            {
                return Err(CoreError::new(
                    ErrorCode::IncompatibleVersion,
                    RejectionReason::UnverifiedLibc,
                ));
            }
        }
        validate_single_filename(&self.executable_name)?;
        self.executable_pin.validate().map_err(|_| {
            CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::MissingExecutablePin,
            )
        })?;
        if let Some(archive_pin) = &self.archive_pin {
            archive_pin.validate().map_err(CoreError::from)?;
        }

        // 4. Control mode & bridge contract checks
        match &host.control_mode {
            ControlMode::DirectOfficialGrpc {
                api_version,
                required_services,
                required_capabilities,
            } => {
                if self.compatibility.bridge_contract.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::UnsupportedCapability,
                        RejectionReason::UnsupportedControlMode,
                    ));
                }
                if *api_version != self.compatibility.control_api_version {
                    return Err(CoreError::new(
                        ErrorCode::IncompatibleVersion,
                        RejectionReason::ControlApiMismatch,
                    ));
                }
                if !self
                    .compatibility
                    .required_services
                    .is_subset(required_services)
                    || !self
                        .compatibility
                        .required_capabilities
                        .is_subset(required_capabilities)
                {
                    return Err(CoreError::new(
                        ErrorCode::UnsupportedCapability,
                        RejectionReason::MissingRequiredCapability,
                    ));
                }
            }
            ControlMode::RestrictedBridge {
                name,
                version,
                protocol,
                xray_commit,
                patch_set,
                abi_profile,
                status,
            } => {
                if *status != BridgeVerificationStatus::Verified {
                    return Err(CoreError::new(
                        ErrorCode::IncompatibleVersion,
                        RejectionReason::BridgeNotVerified,
                    ));
                }
                let Some(expected_bridge) = &self.compatibility.bridge_contract else {
                    return Err(CoreError::new(
                        ErrorCode::UnsupportedCapability,
                        RejectionReason::UnsupportedControlMode,
                    ));
                };
                if expected_bridge.name != *name
                    || expected_bridge.version != *version
                    || expected_bridge.protocol != *protocol
                    || expected_bridge.xray_commit != *xray_commit
                    || expected_bridge.xray_commit != self.commit
                    || expected_bridge.patch_set != *patch_set
                    || expected_bridge.abi_profile != *abi_profile
                {
                    return Err(CoreError::new(
                        ErrorCode::IncompatibleVersion,
                        RejectionReason::BridgeContractMismatch,
                    ));
                }
            }
        }

        // 5. Config schema, capabilities & Geo compatibility
        if snapshot.config_schema_version != host.config_schema_version
            || snapshot.config_schema_version < self.compatibility.min_config_schema_version
            || snapshot.config_schema_version > self.compatibility.max_config_schema_version
        {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::ConfigSchemaMismatch,
            ));
        }
        if !self
            .compatibility
            .required_capabilities
            .is_subset(&host.supported_capabilities)
        {
            return Err(CoreError::new(
                ErrorCode::UnsupportedCapability,
                RejectionReason::MissingRequiredCapability,
            ));
        }
        if host.active_geo_version.as_deref() != Some(snapshot.geo_version.as_str())
            || (!self.compatibility.required_geo_versions.is_empty()
                && !self
                    .compatibility
                    .required_geo_versions
                    .contains(&snapshot.geo_version))
        {
            return Err(CoreError::new(
                ErrorCode::IncompatibleVersion,
                RejectionReason::GeoCompatibilityMismatch,
            ));
        }

        // 6. G-03 ④A per-target prerelease evidence
        if self.channel == ReleaseChannel::Prerelease {
            let Some(ev) = &self.prerelease_evidence else {
                return Err(CoreError::new(
                    ErrorCode::IncompatibleVersion,
                    RejectionReason::PrereleaseEvidenceIncomplete,
                ));
            };
            if ev.target != self.target
                || ev.tag != self.tag
                || ev.commit != self.commit
                || !ev.preflight_verified
                || !ev.startup_verified
                || !ev.connectivity_verified
                || !ev.rollback_verified
            {
                return Err(CoreError::new(
                    ErrorCode::IncompatibleVersion,
                    RejectionReason::PrereleaseEvidenceIncomplete,
                ));
            }
        }

        // 7. G-03 ③C internal-use trust basis + AuthenticityVerifier bound check
        if self.trust.review_ref.is_empty()
            || !self.trust.internal_use_only
            || self.trust.external_distribution_approved
        {
            return Err(CoreError::new(
                ErrorCode::IntegrityFailed,
                RejectionReason::AuthenticityMissingOrRejected,
            ));
        }

        let summary = self.summary()?;
        let auth = verifier.verify(&AuthenticityRequest {
            version_id: &summary.version_id,
            repository: &self.repository,
            channel: self.channel,
            tag: &self.tag,
            commit: &self.commit,
            target: &self.target,
            archive_pin: self.archive_pin.as_ref(),
            executable_pin: &self.executable_pin,
            trust: &self.trust,
        })?;
        if auth.version_id != summary.version_id
            || auth.target_platform != self.target.platform
            || auth.target_architecture != self.target.architecture
            || auth.target_abi != self.target.abi
            || auth.archive_pin != self.archive_pin
            || auth.executable_pin != self.executable_pin
            || auth.review_ref != self.trust.review_ref
        {
            return Err(CoreError::new(
                ErrorCode::IntegrityFailed,
                RejectionReason::AuthenticityMissingOrRejected,
            ));
        }

        Ok(AdmissionDecision { summary })
    }
}

pub fn filter_offers(
    candidates: &[CandidateRelease],
    host: &HostProfile,
    prerelease_setting: PrereleaseSetting,
    snapshot: &SnapshotRef,
    verifier: &dyn AuthenticityVerifier,
) -> Vec<CandidateSummary> {
    candidates
        .iter()
        .filter_map(|cand| {
            cand.evaluate_admission(host, prerelease_setting, snapshot, verifier)
                .ok()
                .map(|decision| decision.summary)
        })
        .collect()
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedPairing {
    version_id: String,
    channel: ReleaseChannel,
    tag: String,
    commit: String,
    platform: TargetPlatform,
    architecture: String,
    abi: String,
    libc_family: Option<String>,
    libc_min_version: Option<String>,
    executable_name: String,
    executable_pin: DigestPin,
    snapshot: SnapshotRef,
}

impl PersistedPairing {
    fn validate(&self) -> CoreResult<()> {
        validate_external_version_id(&self.version_id)?;
        validate_single_filename(&self.executable_name)?;
        self.executable_pin.validate().map_err(|_| {
            CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            )
        })?;
        self.snapshot.validate().map_err(|_| {
            CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            )
        })?;
        if !valid_commit_hex(&self.commit)
            || self.architecture.is_empty()
            || self.abi.is_empty()
            || self.abi.eq_ignore_ascii_case("unknown")
        {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        let target = HostTarget {
            platform: self.platform,
            architecture: self.architecture.clone(),
            abi: self.abi.clone(),
            libc: match (&self.libc_family, &self.libc_min_version) {
                (Some(f), Some(v)) => Some(LibcProfile {
                    family: f.clone(),
                    min_version: v.clone(),
                    verified: true,
                }),
                (None, None) => None,
                _ => {
                    return Err(CoreError::new(
                        ErrorCode::RepairRequired,
                        RejectionReason::CorruptOrBlockedState,
                    ));
                }
            },
        };
        let expected_id = derive_version_id(self.channel, &self.tag, &self.commit, &target)
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                )
            })?;
        if expected_id != self.version_id {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        Ok(())
    }

    fn to_public(&self) -> ActivePairing {
        ActivePairing {
            version_id: self.version_id.clone(),
            channel: self.channel,
            tag: self.tag.clone(),
            commit: self.commit.clone(),
            executable_name: self.executable_name.clone(),
            executable_pin: self.executable_pin.clone(),
            snapshot: self.snapshot.clone(),
        }
    }

    fn matches_candidate(&self, candidate: &CandidateRelease, version_id: &str) -> bool {
        self.version_id == version_id
            && self.channel == candidate.channel
            && self.tag == candidate.tag
            && self.commit == candidate.commit
            && self.platform == candidate.target.platform
            && self.architecture == candidate.target.architecture
            && self.abi == candidate.target.abi
            && self.executable_name == candidate.executable_name
            && self.executable_pin == candidate.executable_pin
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedCurrent {
    current: PersistedPairing,
    previous: Option<PersistedPairing>,
    /// G-03 ⑤A: newest qualified stable pairing, kept across consecutive RC upgrades so
    /// disabling prerelease can still offer a return target when `previous` is itself an RC.
    #[serde(default)]
    stable_baseline: Option<PersistedPairing>,
    operation_id: String,
}

impl PersistedCurrent {
    fn validate(&self) -> CoreResult<()> {
        if !valid_id(&self.operation_id) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        self.current.validate()?;
        if let Some(prev) = &self.previous {
            prev.validate()?;
        }
        if let Some(base) = &self.stable_baseline {
            base.validate()?;
            if base.channel != ReleaseChannel::Stable {
                return Err(CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                ));
            }
        }
        Ok(())
    }

    /// Nearest still-qualified stable pairing: `previous` when it is stable, else the retained baseline.
    fn nearest_stable(&self) -> Option<&PersistedPairing> {
        self.previous
            .as_ref()
            .filter(|p| p.channel == ReleaseChannel::Stable)
            .or_else(|| {
                self.stable_baseline
                    .as_ref()
                    .filter(|b| b.channel == ReleaseChannel::Stable)
            })
    }

    /// Baseline to retain after a transition away from this state.
    fn retained_baseline(&self) -> Option<PersistedPairing> {
        if self.current.channel == ReleaseChannel::Stable {
            Some(self.current.clone())
        } else {
            self.nearest_stable().cloned()
        }
    }

    fn to_public(&self) -> CurrentState {
        CurrentState {
            current: self.current.to_public(),
            previous: self.previous.as_ref().map(PersistedPairing::to_public),
            operation_id: self.operation_id.clone(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedExpected {
    instance_id: String,
    epoch: u64,
    config_revision: u64,
    core_version: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedTransaction {
    operation_id: String,
    before: Option<PersistedCurrent>,
    candidate: PersistedCurrent,
    expected: PersistedExpected,
    created_version_dir: bool,
}

impl PersistedTransaction {
    fn validate(&self) -> CoreResult<()> {
        if !valid_id(&self.operation_id) || !valid_id(&self.expected.instance_id) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        self.candidate.validate()?;
        if let Some(before) = &self.before {
            before.validate()?;
            if self.candidate.previous.as_ref() != Some(&before.current)
                || self.expected.core_version.as_deref() != Some(before.current.version_id.as_str())
                || self.expected.config_revision != before.current.snapshot.config_revision
            {
                return Err(CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                ));
            }
        } else if self.candidate.previous.is_some() || self.expected.core_version.is_some() {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        Ok(())
    }
}

/// P1-1: durable intent record for the publish window.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedPublish {
    operation_id: String,
    candidate: PersistedPairing,
    created_version_dir: bool,
}

impl PersistedPublish {
    fn validate(&self) -> CoreResult<()> {
        if !valid_id(&self.operation_id) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        self.candidate.validate()?;
        Ok(())
    }
}

pub struct CoreVersionManager {
    store: Store,
    blocked: bool,
}

impl CoreVersionManager {
    pub fn open(private_core_root: &Path) -> CoreResult<Self> {
        let store = Store::open(private_core_root).map_err(CoreError::from)?;
        let has_versions = fs::read_dir(store.root.join("versions"))
            .map_err(|e| CoreError::from(io_error(e)))?
            .next()
            .transpose()
            .map_err(|e| CoreError::from(io_error(e)))?
            .is_some();
        let has_current = store
            .read::<PersistedCurrent>("current.json")
            .map_err(CoreError::from)?
            .is_some();
        let blocked = (!has_current && has_versions)
            || store
                .read::<PersistedTransaction>("transaction.json")
                .map_err(CoreError::from)?
                .is_some()
            || store
                .read::<PersistedPublish>(PUBLISH_RECORD)
                .map_err(CoreError::from)?
                .is_some()
            || store.control("transaction.json.pending").exists()
            || store.control("current.json.pending").exists()
            || store.control(&format!("{PUBLISH_RECORD}.pending")).exists();
        Ok(Self { store, blocked })
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    #[cfg(test)]
    pub(crate) fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    fn clear_core_pending(&self) -> CoreResult<()> {
        for name in ["current.json.pending", "transaction.json.pending"] {
            self.store.remove(name).map_err(CoreError::from)?;
        }
        Ok(())
    }

    /// P1 (round 5): refuse a new mutation while an un-reconciled publish intent is on disk.
    ///
    /// `apply()` and `rollback()` used to gate only on `self.blocked` and a live journal. That is
    /// enough after a restart (`open()` sets `blocked` from the record) but not within the same
    /// instance: a publish whose directory move landed but whose `versions/` sync failed returns an
    /// error while keeping `publish.json`, and the next call on that same manager could then treat
    /// the leftover directory as an already-published version, commit `current.json` against it and
    /// retire the record - without ever redoing the sync that failed. The pointer would then point
    /// at a directory whose durability was never confirmed.
    ///
    /// Persisted state, not the in-memory flag, decides here, so the guard also holds if the flag
    /// was never set (or was cleared by something other than a successful reconcile). Recovery
    /// clears the record, so the block is lifted only by `recover()`.
    fn ensure_reconciled(&self) -> CoreResult<()> {
        if self.blocked
            || self
                .store
                .read::<PersistedTransaction>("transaction.json")
                .map_err(CoreError::from)?
                .is_some()
            || self
                .store
                .read::<PersistedPublish>(PUBLISH_RECORD)
                .map_err(CoreError::from)?
                .is_some()
            || self
                .store
                .control(&format!("{PUBLISH_RECORD}.pending"))
                .exists()
        {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        Ok(())
    }

    /// P1 (round 4): a publish-intent write interrupted before its atomic rename leaves only
    /// `publish.json.pending`. `open()` blocks on it, but the publish-clearing branch below is
    /// keyed on `publish.json` and therefore never runs, so nothing used to remove it. The next
    /// `Store::write(PUBLISH_RECORD, ...)` then calls `create_new` on that very path and fails with
    /// "already exists", wedging the first install permanently.
    ///
    /// A `.pending` file is by definition an unfinished write that never became a valid record, so
    /// once ordinary reconcile has decided the store is safe it must be dropped - after the
    /// decision, before the block is lifted.
    fn clear_publish_pending(&self) -> CoreResult<()> {
        self.store
            .remove(&format!("{PUBLISH_RECORD}.pending"))
            .map_err(CoreError::from)
    }

    /// P1-1: drop the publish intent record (and its half-written pending file).
    ///
    /// D1-1 (round 3): `publish_directory` moves the directory first and syncs `versions/`
    /// afterwards, and it reports both failures through one Result. A returned error therefore
    /// does not prove the directory is still unpublished - the move may already have landed, and
    /// dropping the publish record then recreates the first-install wedge this record exists to
    /// prevent (published directory, no journal).
    ///
    /// D1 (round 4): the directory's presence is the only reliable evidence, and only an explicit
    /// NotFound may be read as "the move never happened". A permission or I/O error means the
    /// state is unknown: treating that as absence would retire the record while a published
    /// directory may still exist, so the error is surfaced and the caller keeps the record and
    /// stays blocked.
    fn publish_directory_landed(final_dir: &Path) -> CoreResult<bool> {
        match fs::symlink_metadata(final_dir) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(CoreError::from(io_error(e))),
        }
    }

    fn retire_publish_record(&self) -> CoreResult<()> {
        self.store.remove(PUBLISH_RECORD).map_err(CoreError::from)?;
        self.clear_publish_pending()
    }

    fn read_persisted_current(&self) -> CoreResult<Option<PersistedCurrent>> {
        let current: Option<PersistedCurrent> =
            self.store.read("current.json").map_err(CoreError::from)?;
        if let Some(c) = &current {
            c.validate()?;
        }
        Ok(current)
    }

    pub fn current(&self) -> CoreResult<Option<CurrentState>> {
        Ok(self.read_persisted_current()?.map(|c| c.to_public()))
    }

    fn version_dir(&self, version_id: &str) -> CoreResult<PathBuf> {
        if !valid_id(version_id) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        Ok(self.store.root.join("versions").join(version_id))
    }

    fn verify_version_dir(
        &self,
        pairing: &PersistedPairing,
        cancelled: &AtomicBool,
    ) -> CoreResult<PathBuf> {
        let dir = self.version_dir(&pairing.version_id)?;
        storage::check_path(&dir).map_err(CoreError::from)?;
        let entries = fs::read_dir(&dir)
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                )
            })?
            .map(|e| e.map(|entry| entry.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                )
            })?;
        let expected_name: std::ffi::OsString = pairing.executable_name.as_str().into();
        if entries.len() != 1 || !entries.contains(&expected_name) {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        let exe_path = dir.join(&pairing.executable_name);
        if !fs::symlink_metadata(&exe_path)
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                )
            })?
            .is_file()
        {
            return Err(CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            ));
        }
        integrity::verify(&exe_path, &pairing.executable_pin, cancelled).map_err(|e| {
            if e.0 == ErrorCode::Cancelled {
                CoreError::from(e)
            } else {
                CoreError::new(ErrorCode::IntegrityFailed, RejectionReason::DigestMismatch)
            }
        })?;
        Ok(exe_path)
    }

    /// A version directory is referenced when any durable pointer still names it,
    /// including the retained stable baseline used by the G-03 ⑤A return prompt.
    fn is_version_referenced(version_id: &str, state: Option<&PersistedCurrent>) -> bool {
        state.is_some_and(|s| {
            s.current.version_id == version_id
                || s.previous
                    .as_ref()
                    .is_some_and(|p| p.version_id == version_id)
                || s.stable_baseline
                    .as_ref()
                    .is_some_and(|b| b.version_id == version_id)
        })
    }

    fn cleanup_unreferenced_version(
        &self,
        pairing: &PersistedPairing,
        created: bool,
        before: Option<&PersistedCurrent>,
    ) -> CoreResult<()> {
        if !created || Self::is_version_referenced(&pairing.version_id, before) {
            return Ok(());
        }
        let dir = self.version_dir(&pairing.version_id)?;
        if !dir.exists() {
            return Ok(());
        }
        storage::check_path(&dir).map_err(CoreError::from)?;
        let exe_path = dir.join(&pairing.executable_name);
        if exe_path.exists() {
            storage::check_path(&exe_path).map_err(CoreError::from)?;
            fs::remove_file(&exe_path).map_err(|e| CoreError::from(io_error(e)))?;
        }
        fs::remove_dir(&dir).map_err(|e| CoreError::from(io_error(e)))?;
        storage::sync_dir(&self.store.root.join("versions")).map_err(CoreError::from)
    }

    fn cleanup_stage(&self, stage: &Path, executable_name: &str) -> CoreResult<()> {
        storage::check_path(stage).map_err(CoreError::from)?;
        let payload = stage.join("payload");
        if payload.exists() {
            storage::check_path(&payload).map_err(CoreError::from)?;
            let exe = payload.join(executable_name);
            if exe.exists() {
                storage::check_path(&exe).map_err(CoreError::from)?;
                fs::remove_file(&exe).map_err(|e| CoreError::from(io_error(e)))?;
            }
            fs::remove_dir(&payload).map_err(|e| CoreError::from(io_error(e)))?;
        }
        fs::remove_dir(stage).map_err(|e| CoreError::from(io_error(e)))?;
        storage::sync_dir(&self.store.root.join("staging")).map_err(CoreError::from)
    }

    /// G-03 ⑤A: when prerelease is disabled/unreadable while an RC is running,
    /// keep it running and prompt user to return to a qualified stable version (or action required).
    pub fn evaluate_prerelease_disabled_state(
        &self,
        setting: PrereleaseSetting,
        catalog: &[CandidateRelease],
        host: &HostProfile,
        verifier: &dyn AuthenticityVerifier,
        snapshots: &dyn SnapshotStore,
    ) -> CoreResult<PostDisableDisposition> {
        if setting.is_enabled() {
            return Ok(PostDisableDisposition::NoActionNeeded);
        }
        let Some(state) = self.read_persisted_current()? else {
            return Ok(PostDisableDisposition::NoActionNeeded);
        };
        if state.current.channel == ReleaseChannel::Stable {
            return Ok(PostDisableDisposition::NoActionNeeded);
        }
        let running_id = state.current.version_id.clone();
        // P2-3: `previous` alone is not enough across consecutive RC upgrades
        // (stable -> RC1 -> RC2 leaves previous = RC1); fall back to the retained stable baseline.
        if let Some(prev) = state.nearest_stable() {
            let matching_cand = catalog.iter().find(|cand| {
                cand.channel == ReleaseChannel::Stable
                    && cand
                        .version_id()
                        .is_ok_and(|id| prev.matches_candidate(cand, &id))
            });
            if let Some(cand) = matching_cand
                && cand
                    .evaluate_admission(host, setting, &prev.snapshot, verifier)
                    .is_ok()
                && snapshots.verify_retained(&prev.snapshot).is_ok()
                && self
                    .verify_version_dir(prev, &AtomicBool::new(false))
                    .is_ok()
            {
                return Ok(PostDisableDisposition::KeepRunningPromptReturnToStable {
                    running_version_id: running_id,
                    target_stable_version_id: prev.version_id.clone(),
                    target_snapshot_id: prev.snapshot.snapshot_id.clone(),
                });
            }
        }
        Ok(PostDisableDisposition::KeepRunningActionRequired {
            running_version_id: running_id,
        })
    }

    pub fn apply<R: CoreRuntime, F>(
        &mut self,
        request: ApplyRequest<'_>,
        host: &HostProfile,
        mut policy_check: F,
        verifier: &dyn AuthenticityVerifier,
        snapshots: &dyn SnapshotStore,
        runtime: &mut R,
    ) -> CoreResult<Outcome>
    where
        F: FnMut() -> PrereleaseSetting,
    {
        self.ensure_reconciled()?;
        if !valid_id(request.operation_id) {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::InvalidOperationId,
            ));
        }

        let initial_policy = policy_check();
        let admission = request.candidate.evaluate_admission(
            host,
            initial_policy,
            request.snapshot,
            verifier,
        )?;
        let version_id = admission.summary.version_id.clone();

        if !request.confirmation.confirmed
            || request.confirmation.operation_id != request.operation_id
            || request.confirmation.expected_version_id != version_id
            || request.confirmation.expected_snapshot_id != request.snapshot.snapshot_id
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationRequired,
                RejectionReason::ConfirmationMissing,
            ));
        }

        snapshots.verify_retained(request.snapshot)?;

        let before = self.read_persisted_current()?;
        if let Some(active) = &before {
            if active.current.version_id == version_id
                && active.current.snapshot.snapshot_id == request.snapshot.snapshot_id
                && active.current.snapshot.config_revision == request.snapshot.config_revision
            {
                return Err(CoreError::new(
                    ErrorCode::RequestIdConflict,
                    RejectionReason::VersionConflict,
                ));
            }
            self.verify_version_dir(&active.current, request.cancelled)?;
            snapshots.verify_retained(&active.current.snapshot)?;
        }

        let expected = runtime.observe()?;
        if !valid_id(&expected.instance_id) || expected.epoch == u64::MAX {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::MalformedInput,
            ));
        }
        if expected.core_version.as_deref()
            != before.as_ref().map(|b| b.current.version_id.as_str())
            || before
                .as_ref()
                .is_some_and(|b| expected.config_revision != b.current.snapshot.config_revision)
        {
            return Err(CoreError::new(
                ErrorCode::RevisionConflict,
                RejectionReason::RevisionOrEpochConflict,
            ));
        }

        let stage = self.store.root.join("staging").join(request.operation_id);
        if stage.exists() {
            return Err(CoreError::new(
                ErrorCode::RequestIdConflict,
                RejectionReason::VersionConflict,
            ));
        }
        storage::directory(&stage).map_err(CoreError::from)?;
        let payload_dir = stage.join("payload");
        storage::directory(&payload_dir).map_err(CoreError::from)?;

        let staged_exe = payload_dir.join(&request.candidate.executable_name);
        let stage_res = self.stage_and_preflight(
            request.candidate,
            request.source,
            &staged_exe,
            &admission.summary,
            request.snapshot,
            request.cancelled,
            runtime,
        );
        if let Err(err) = stage_res {
            let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
            return Err(err);
        }

        // Re-check runtime observation, policy, and cancellation before publication
        let observed = match runtime.observe() {
            Ok(obs) => obs,
            Err(err) => {
                let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                return Err(err);
            }
        };
        if observed != expected {
            let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
            return Err(CoreError::new(
                ErrorCode::RevisionConflict,
                RejectionReason::RevisionOrEpochConflict,
            ));
        }
        if request.candidate.channel == ReleaseChannel::Prerelease && !policy_check().is_enabled() {
            let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
            return Err(CoreError::new(
                ErrorCode::PermissionDenied,
                RejectionReason::PrereleaseDisabled,
            ));
        }
        if let Err(err) = check_cancel(request.cancelled).map_err(CoreError::from) {
            let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
            return Err(err);
        }

        let candidate_pairing = PersistedPairing {
            version_id: version_id.clone(),
            channel: request.candidate.channel,
            tag: request.candidate.tag.clone(),
            commit: request.candidate.commit.clone(),
            platform: request.candidate.target.platform,
            architecture: request.candidate.target.architecture.clone(),
            abi: request.candidate.target.abi.clone(),
            libc_family: request
                .candidate
                .target
                .libc
                .as_ref()
                .map(|l| l.family.clone()),
            libc_min_version: request
                .candidate
                .target
                .libc
                .as_ref()
                .map(|l| l.min_version.clone()),
            executable_name: request.candidate.executable_name.clone(),
            executable_pin: request.candidate.executable_pin.clone(),
            snapshot: request.snapshot.clone(),
        };

        let final_dir = self.version_dir(&version_id)?;
        let next = PersistedCurrent {
            current: candidate_pairing.clone(),
            previous: before.as_ref().map(|b| b.current.clone()),
            stable_baseline: if candidate_pairing.channel == ReleaseChannel::Stable {
                Some(candidate_pairing.clone())
            } else {
                before
                    .as_ref()
                    .and_then(PersistedCurrent::retained_baseline)
            },
            operation_id: request.operation_id.to_owned(),
        };
        let created_version_dir = match fs::symlink_metadata(&final_dir) {
            Ok(_) => {
                if let Err(err) = self.verify_version_dir(&candidate_pairing, request.cancelled) {
                    let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                    return Err(if err.code() == ErrorCode::Cancelled {
                        err
                    } else {
                        CoreError::new(
                            ErrorCode::RequestIdConflict,
                            RejectionReason::VersionConflict,
                        )
                    });
                }
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // P1-1: record the publish intent durably before versions/ gains a directory,
                // so a crash in the publish window is recoverable instead of wedging RepairRequired.
                if let Err(err) = self.store.write(
                    PUBLISH_RECORD,
                    &PersistedPublish {
                        operation_id: request.operation_id.to_owned(),
                        candidate: candidate_pairing.clone(),
                        created_version_dir: true,
                    },
                ) {
                    let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                    return Err(CoreError::from(err));
                }
                if let Err(err) =
                    storage::publish_directory(&payload_dir, &final_dir).map_err(CoreError::from)
                {
                    // D1-1/D1-4: keep the record unless the move provably did not happen. Only an
                    // explicit NotFound proves absence; on a metadata error the state is unknown,
                    // so the record is kept and the manager stays blocked, preventing the next
                    // operation on this instance from overwriting a still-recoverable intent.
                    //
                    // P1 (round 5): the rejection itself is enforced by `ensure_reconciled()`,
                    // which reads the persisted record rather than this flag - that is what stops
                    // the very same manager from retrying, reusing the leftover directory as if it
                    // were already published, and committing `current.json` against it. The flag is
                    // raised here as well so `is_blocked()` reports the failure to callers without
                    // waiting for a restart.
                    match Self::publish_directory_landed(&final_dir) {
                        Ok(false) => {
                            let _ = self.store.remove(PUBLISH_RECORD);
                        }
                        Ok(true) => self.blocked = true,
                        Err(state_error) => {
                            self.blocked = true;
                            let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                            return Err(state_error);
                        }
                    }
                    let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                    return Err(err);
                }
                true
            }
            Err(e) => {
                let _ = self.cleanup_stage(&stage, &request.candidate.executable_name);
                return Err(CoreError::from(io_error(e)));
            }
        };
        self.cleanup_stage(&stage, &request.candidate.executable_name)?;

        let final_exe = final_dir.join(&request.candidate.executable_name);
        let tx = PersistedTransaction {
            operation_id: request.operation_id.to_owned(),
            before: before.clone(),
            candidate: next.clone(),
            expected: PersistedExpected {
                instance_id: expected.instance_id.clone(),
                epoch: expected.epoch,
                config_revision: expected.config_revision,
                core_version: expected.core_version.clone(),
            },
            created_version_dir,
        };

        self.execute_journaled_transition(
            &final_exe,
            &admission.summary,
            &tx,
            &expected,
            request.cancelled,
            runtime,
        )
    }

    pub fn rollback<R: CoreRuntime, F>(
        &mut self,
        request: RollbackRequest<'_>,
        host: &HostProfile,
        mut policy_check: F,
        verifier: &dyn AuthenticityVerifier,
        snapshots: &dyn SnapshotStore,
        runtime: &mut R,
    ) -> CoreResult<Outcome>
    where
        F: FnMut() -> PrereleaseSetting,
    {
        self.ensure_reconciled()?;
        if !valid_id(request.operation_id) {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::InvalidOperationId,
            ));
        }
        validate_external_version_id(request.target_version_id)?;

        let policy = policy_check();
        let admission =
            request
                .candidate
                .evaluate_admission(host, policy, request.snapshot, verifier)?;
        if admission.summary.version_id != request.target_version_id {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::InvalidVersionId,
            ));
        }

        if !request.confirmation.confirmed
            || request.confirmation.operation_id != request.operation_id
            || request.confirmation.expected_version_id != request.target_version_id
            || request.confirmation.expected_snapshot_id != request.snapshot.snapshot_id
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationRequired,
                RejectionReason::ConfirmationMissing,
            ));
        }

        snapshots.verify_retained(request.snapshot)?;

        let before = self.read_persisted_current()?.ok_or_else(|| {
            CoreError::new(
                ErrorCode::RepairRequired,
                RejectionReason::CorruptOrBlockedState,
            )
        })?;
        if before.current.version_id == request.target_version_id
            && before.current.snapshot.snapshot_id == request.snapshot.snapshot_id
            && before.current.snapshot.config_revision == request.snapshot.config_revision
        {
            return Err(CoreError::new(
                ErrorCode::RequestIdConflict,
                RejectionReason::VersionConflict,
            ));
        }

        let target_pairing = PersistedPairing {
            version_id: admission.summary.version_id.clone(),
            channel: request.candidate.channel,
            tag: request.candidate.tag.clone(),
            commit: request.candidate.commit.clone(),
            platform: request.candidate.target.platform,
            architecture: request.candidate.target.architecture.clone(),
            abi: request.candidate.target.abi.clone(),
            libc_family: request
                .candidate
                .target
                .libc
                .as_ref()
                .map(|l| l.family.clone()),
            libc_min_version: request
                .candidate
                .target
                .libc
                .as_ref()
                .map(|l| l.min_version.clone()),
            executable_name: request.candidate.executable_name.clone(),
            executable_pin: request.candidate.executable_pin.clone(),
            snapshot: request.snapshot.clone(),
        };

        let target_exe = self.verify_version_dir(&target_pairing, request.cancelled)?;
        self.verify_version_dir(&before.current, request.cancelled)?;
        snapshots.verify_retained(&before.current.snapshot)?;

        let expected = runtime.observe()?;
        if !valid_id(&expected.instance_id) || expected.epoch == u64::MAX {
            return Err(CoreError::new(
                ErrorCode::InvalidInput,
                RejectionReason::MalformedInput,
            ));
        }
        if expected.core_version.as_deref() != Some(before.current.version_id.as_str())
            || expected.config_revision != before.current.snapshot.config_revision
        {
            return Err(CoreError::new(
                ErrorCode::RevisionConflict,
                RejectionReason::RevisionOrEpochConflict,
            ));
        }

        // D3: the persisted baseline must describe the tree as it stands after this write. When the
        // rollback target is itself a stable pairing, that target supersedes whatever the pre-write
        // state retained - computing the baseline from `before` alone would leave an older stable
        // version as the "newest qualified stable", so a later prerelease-disable prompt could offer
        // a return target that is not actually the newest stable the user last ran.
        let stable_baseline = if target_pairing.channel == ReleaseChannel::Stable {
            Some(target_pairing.clone())
        } else if before.current.channel == ReleaseChannel::Stable {
            Some(before.current.clone())
        } else {
            before.nearest_stable().cloned()
        };
        let next = PersistedCurrent {
            current: target_pairing,
            previous: Some(before.current.clone()),
            stable_baseline,
            operation_id: request.operation_id.to_owned(),
        };
        let tx = PersistedTransaction {
            operation_id: request.operation_id.to_owned(),
            before: Some(before),
            candidate: next,
            expected: PersistedExpected {
                instance_id: expected.instance_id.clone(),
                epoch: expected.epoch,
                config_revision: expected.config_revision,
                core_version: expected.core_version.clone(),
            },
            created_version_dir: false,
        };

        self.execute_journaled_transition(
            &target_exe,
            &admission.summary,
            &tx,
            &expected,
            request.cancelled,
            runtime,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_and_preflight<R: CoreRuntime>(
        &self,
        candidate: &CandidateRelease,
        source: StagedAssetSource<'_>,
        staged_exe: &Path,
        summary: &CandidateSummary,
        snapshot: &SnapshotRef,
        cancelled: &AtomicBool,
        runtime: &mut R,
    ) -> CoreResult<()> {
        check_cancel(cancelled).map_err(CoreError::from)?;
        let exe_src = match source {
            StagedAssetSource::ExecutableFile(path) => path,
            StagedAssetSource::ArchiveAndExecutable {
                archive,
                executable,
            } => {
                let Some(archive_pin) = &candidate.archive_pin else {
                    return Err(CoreError::new(
                        ErrorCode::InvalidInput,
                        RejectionReason::MalformedInput,
                    ));
                };
                integrity::verify(archive, archive_pin, cancelled).map_err(CoreError::from)?;
                executable
            }
        };
        let src_file = integrity::open_regular(exe_src).map_err(CoreError::from)?;
        let mut dst_file = integrity::create_new(staged_exe).map_err(CoreError::from)?;
        let actual = integrity::copy_hash(
            src_file,
            &mut dst_file,
            candidate.executable_pin.size,
            cancelled,
        )
        .map_err(CoreError::from)?;
        if actual != candidate.executable_pin {
            return Err(CoreError::new(
                ErrorCode::IntegrityFailed,
                RejectionReason::DigestMismatch,
            ));
        }
        // P1-2: integrity::create_new() opens staged files with 0o600 on Unix, which has no
        // execute bit; runtime.preflight() runs the staged path directly. Grant read+execute
        // only (never write) once the digest is verified.
        //
        // D2 ruling: the mode change is applied through the already-open handle, not through the
        // path, so the permission change and the durability sync provably address the same file
        // object that was just written. A path-based call could resolve to a different inode if the
        // entry were swapped concurrently.
        //
        // Ordering matters: the mode change is file metadata, so it must happen before the
        // file's final sync_all() for it to be durable. The later sync_dir() only makes the
        // directory entry durable and cannot cover inode metadata.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst_file
                .set_permissions(fs::Permissions::from_mode(0o500))
                .map_err(|e| CoreError::from(io_error(e)))?;
        }
        dst_file
            .sync_all()
            .map_err(|e| CoreError::from(io_error(e)))?;
        drop(dst_file);
        storage::sync_dir(staged_exe.parent().ok_or_else(|| {
            CoreError::new(ErrorCode::InvalidInput, RejectionReason::MalformedInput)
        })?)
        .map_err(CoreError::from)?;
        check_cancel(cancelled).map_err(CoreError::from)?;
        runtime.preflight(staged_exe, summary, snapshot)
    }

    fn execute_journaled_transition<R: CoreRuntime>(
        &mut self,
        executable: &Path,
        summary: &CandidateSummary,
        tx: &PersistedTransaction,
        expected: &ObservedRuntime,
        cancelled: &AtomicBool,
        runtime: &mut R,
    ) -> CoreResult<Outcome> {
        // Enter non-cancellable commit zone: write & sync transaction.json first.
        // transaction.json now supersedes the publish intent record; retire it so a later
        // restart does not see a stale publish record on top of a live journal.
        self.blocked = true;
        let retire_publish = |store: &Store| {
            let _ = store.remove(PUBLISH_RECORD);
            let _ = store.remove(&format!("{PUBLISH_RECORD}.pending"));
        };
        if let Err(err) = self
            .store
            .write("transaction.json", tx)
            .map_err(CoreError::from)
        {
            if self
                .store
                .read::<PersistedTransaction>("transaction.json")
                .is_ok_and(|existing| existing.is_none())
            {
                let _ = self.clear_core_pending();
                let _ = self.cleanup_unreferenced_version(
                    &tx.candidate.current,
                    tx.created_version_dir,
                    tx.before.as_ref(),
                );
                retire_publish(&self.store);
                self.blocked = false;
            }
            return Err(err);
        }
        retire_publish(&self.store);

        let applied = match runtime.activate(
            executable,
            summary,
            &tx.candidate.current.snapshot,
            expected,
            &tx.operation_id,
        ) {
            Ok(receipt) => receipt,
            Err(err) => match runtime.observe() {
                Ok(obs) if obs == *expected => {
                    self.cleanup_unreferenced_version(
                        &tx.candidate.current,
                        tx.created_version_dir,
                        tx.before.as_ref(),
                    )?;
                    self.store
                        .remove("transaction.json")
                        .map_err(CoreError::from)?;
                    self.blocked = false;
                    return Err(err);
                }
                Err(_) if err.code() == ErrorCode::DeadlineUnknown => {
                    return Err(CoreError::new(
                        ErrorCode::DeadlineUnknown,
                        RejectionReason::RuntimeTimeoutUnknown,
                    ));
                }
                _ => {
                    return Err(CoreError::new(
                        ErrorCode::DiskMemoryDiverged,
                        RejectionReason::DiskRuntimeDiverged,
                    ));
                }
            },
        };

        let candidate_pub = tx.candidate.current.to_public();
        let receipt_ok = applied.observed.instance_id == expected.instance_id
            && applied.observed.config_revision == tx.candidate.current.snapshot.config_revision
            && Some(applied.observed.epoch) == expected.epoch.checked_add(1)
            && applied.observed.core_version.as_deref()
                == Some(tx.candidate.current.version_id.as_str())
            && runtime.observe().is_ok_and(|obs| obs == applied.observed);

        let verify_result = if receipt_ok {
            runtime.verify_connectivity(&applied.observed, &candidate_pub)
        } else {
            Err(CoreError::new(
                ErrorCode::PreflightFailed,
                RejectionReason::PreflightOrProbeFailed,
            ))
        };

        let commit_result = match verify_result {
            Ok(()) => {
                if runtime.observe().is_ok_and(|obs| obs == applied.observed) {
                    self.store
                        .write("current.json", &tx.candidate)
                        .map_err(CoreError::from)
                } else {
                    Err(CoreError::new(
                        ErrorCode::DiskMemoryDiverged,
                        RejectionReason::DiskRuntimeDiverged,
                    ))
                }
            }
            Err(e) => Err(e),
        };

        if let Err(fail_err) = commit_result {
            let old_pub = tx.before.as_ref().map(|b| b.current.to_public());
            let rb_obs = runtime
                .rollback(&applied.retained, old_pub.as_ref())
                .map_err(|_| {
                    CoreError::new(
                        ErrorCode::DiskMemoryDiverged,
                        RejectionReason::DiskRuntimeDiverged,
                    )
                })?;
            let rb_matches = rb_obs.instance_id == expected.instance_id
                && rb_obs.config_revision == expected.config_revision
                && rb_obs.core_version == expected.core_version
                && rb_obs.epoch > applied.observed.epoch
                && runtime.observe().is_ok_and(|obs| obs == rb_obs);
            if !rb_matches {
                return Err(CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                ));
            }
            if let Some(old) = &old_pub
                && runtime.verify_connectivity(&rb_obs, old).is_err()
            {
                return Err(CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                ));
            }
            self.clear_core_pending().map_err(|_| {
                CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                )
            })?;
            let restore_disk = if let Some(old) = &tx.before {
                self.store.write("current.json", old)
            } else {
                self.store.remove("current.json")
            };
            restore_disk.map_err(|_| {
                CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                )
            })?;
            runtime.release(applied.retained)?;
            self.cleanup_unreferenced_version(
                &tx.candidate.current,
                tx.created_version_dir,
                tx.before.as_ref(),
            )?;
            self.clear_core_pending()?;
            // P1 (round 4): an interrupted publish-intent write must never survive a successful
            // reconcile, or the next publish would collide on `create_new`.
            self.clear_publish_pending()?;
            self.store
                .remove("transaction.json")
                .map_err(CoreError::from)?;
            self.blocked = false;
            return Ok(Outcome::RolledBack(fail_err));
        }

        // Verify disk readback & runtime observation before retiring journal
        let readback = self.read_persisted_current()?;
        if readback.as_ref() != Some(&tx.candidate)
            || !runtime.observe().is_ok_and(|obs| obs == applied.observed)
        {
            return Err(CoreError::new(
                ErrorCode::DiskMemoryDiverged,
                RejectionReason::DiskRuntimeDiverged,
            ));
        }
        runtime.release(applied.retained)?;
        self.clear_core_pending()?;
        // P1 (round 4): same rule after a committed transition - no interrupted publish-intent
        // write may outlive a successful reconcile.
        self.clear_publish_pending()?;
        self.store
            .remove("transaction.json")
            .map_err(CoreError::from)?;
        self.blocked = false;

        if cancelled.load(Ordering::Relaxed) {
            Ok(Outcome::AppliedCannotCancel)
        } else {
            Ok(Outcome::Applied)
        }
    }

    pub fn recover<R: CoreRuntime>(
        &mut self,
        snapshots: &dyn SnapshotStore,
        runtime: &mut R,
    ) -> CoreResult<Option<CurrentState>> {
        self.blocked = true;
        let current = self.read_persisted_current()?;
        let journal: Option<PersistedTransaction> = self
            .store
            .read("transaction.json")
            .map_err(CoreError::from)?;

        if let Some(tx) = &journal {
            tx.validate()?;
            // A publish record may still be on disk when the journal is live (crash between
            // journal write and record retirement). It is only safe to retire when both point
            // at the same operation and candidate; anything ambiguous keeps the scene intact.
            let publish: Option<PersistedPublish> =
                self.store.read(PUBLISH_RECORD).map_err(CoreError::from)?;
            if let Some(published) = &publish {
                published.validate()?;
                // D1-3: `created_version_dir` decides whether the journal is allowed to remove the
                // directory during reconcile. If the two records disagree on that flag, retiring the
                // publish record first would let the journal re-decide ownership from a record that
                // contradicts what actually happened, so the disagreement is treated as corruption.
                if published.operation_id != tx.operation_id
                    || published.candidate.version_id != tx.candidate.current.version_id
                    || published.candidate != tx.candidate.current
                    || published.created_version_dir != tx.created_version_dir
                {
                    return Err(CoreError::new(
                        ErrorCode::RepairRequired,
                        RejectionReason::CorruptOrBlockedState,
                    ));
                }
                self.retire_publish_record()?;
            }
            if current.as_ref() == tx.before.as_ref() {
                // C5-1: current.json was NOT committed; never treat candidate as committed.
                let restored_state = match &tx.before {
                    Some(old) => {
                        let exe = self.verify_version_dir(&old.current, &AtomicBool::new(false))?;
                        snapshots.verify_retained(&old.current.snapshot)?;
                        let obs = runtime.observe()?;
                        if obs.core_version.as_deref() != Some(old.current.version_id.as_str())
                            || obs.config_revision != old.current.snapshot.config_revision
                        {
                            let old_pub = old.current.to_public();
                            let restored = runtime.restore(Some(&exe), Some(&old_pub))?;
                            if restored.core_version.as_deref()
                                != Some(old.current.version_id.as_str())
                                || restored.config_revision != old.current.snapshot.config_revision
                                || !runtime.observe().is_ok_and(|cur| cur == restored)
                            {
                                return Err(CoreError::new(
                                    ErrorCode::DiskMemoryDiverged,
                                    RejectionReason::DiskRuntimeDiverged,
                                ));
                            }
                            runtime.verify_connectivity(&restored, &old_pub)?;
                        }
                        Some(old.to_public())
                    }
                    None => {
                        let obs = runtime.observe()?;
                        if obs.core_version.is_some() {
                            let restored = runtime.restore(None, None)?;
                            if restored.core_version.is_some()
                                || !runtime.observe().is_ok_and(|cur| cur == restored)
                            {
                                return Err(CoreError::new(
                                    ErrorCode::DiskMemoryDiverged,
                                    RejectionReason::DiskRuntimeDiverged,
                                ));
                            }
                        }
                        None
                    }
                };
                self.cleanup_unreferenced_version(
                    &tx.candidate.current,
                    tx.created_version_dir,
                    tx.before.as_ref(),
                )?;
                self.clear_core_pending()?;
                self.clear_publish_pending()?;
                self.store
                    .remove("transaction.json")
                    .map_err(CoreError::from)?;
                self.blocked = false;
                return Ok(restored_state);
            } else if current.as_ref() == Some(&tx.candidate) {
                // current.json WAS committed before crash; verify candidate or fall back to before.
                let cand_exe =
                    self.verify_version_dir(&tx.candidate.current, &AtomicBool::new(false));
                let cand_snap = snapshots.verify_retained(&tx.candidate.current.snapshot);
                if let (Ok(exe), Ok(())) = (cand_exe, cand_snap) {
                    let cand_pub = tx.candidate.current.to_public();
                    let obs = runtime.observe()?;
                    let ensure_res = if obs.core_version.as_deref()
                        != Some(tx.candidate.current.version_id.as_str())
                        || obs.config_revision != tx.candidate.current.snapshot.config_revision
                    {
                        runtime.restore(Some(&exe), Some(&cand_pub)).and_then(|r| {
                            if r.core_version.as_deref()
                                != Some(tx.candidate.current.version_id.as_str())
                                || r.config_revision
                                    != tx.candidate.current.snapshot.config_revision
                                || !runtime.observe().is_ok_and(|cur| cur == r)
                            {
                                Err(CoreError::new(
                                    ErrorCode::DiskMemoryDiverged,
                                    RejectionReason::DiskRuntimeDiverged,
                                ))
                            } else {
                                runtime.verify_connectivity(&r, &cand_pub)
                            }
                        })
                    } else {
                        runtime.verify_connectivity(&obs, &cand_pub)
                    };
                    if ensure_res.is_ok() {
                        self.clear_core_pending()?;
                        self.clear_publish_pending()?;
                        self.store
                            .remove("transaction.json")
                            .map_err(CoreError::from)?;
                        self.blocked = false;
                        return Ok(Some(tx.candidate.to_public()));
                    }
                }
                // Candidate unrecoverable; attempt fallback to tx.before if present
                if let Some(old) = &tx.before {
                    let old_exe = self.verify_version_dir(&old.current, &AtomicBool::new(false))?;
                    snapshots.verify_retained(&old.current.snapshot)?;
                    let old_pub = old.current.to_public();
                    let restored = runtime.restore(Some(&old_exe), Some(&old_pub))?;
                    if restored.core_version.as_deref() != Some(old.current.version_id.as_str())
                        || restored.config_revision != old.current.snapshot.config_revision
                        || !runtime.observe().is_ok_and(|cur| cur == restored)
                    {
                        return Err(CoreError::new(
                            ErrorCode::DiskMemoryDiverged,
                            RejectionReason::DiskRuntimeDiverged,
                        ));
                    }
                    runtime.verify_connectivity(&restored, &old_pub)?;
                    self.clear_core_pending()?;
                    self.store
                        .write("current.json", old)
                        .map_err(CoreError::from)?;
                    self.cleanup_unreferenced_version(
                        &tx.candidate.current,
                        tx.created_version_dir,
                        Some(old),
                    )?;
                    self.clear_publish_pending()?;
                    self.store
                        .remove("transaction.json")
                        .map_err(CoreError::from)?;
                    self.blocked = false;
                    return Ok(Some(old.to_public()));
                }
                return Err(CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                ));
            } else {
                return Err(CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                ));
            }
        }

        // P1-1: crash inside the publish window (publish.json present, no transaction.json).
        // Only a directory that is provably attributable to this operation and unreferenced by
        // current / previous / stable_baseline may be removed. Order matters: drop the directory,
        // sync versions/, retire the record, and only unblock after the ordinary reconcile below
        // succeeds. Anything ambiguous keeps the scene intact and stays RepairRequired.
        //
        // Note the ordering constraint: the publish record must not be retired before the
        // reconcile result is known, otherwise a failed reconcile would leave a clean-looking
        // store with orphaned state, so the record is retired at the end of this branch chain.
        let mut publish_recovered = false;
        if journal.is_none()
            && let Some(published) = self
                .store
                .read::<PersistedPublish>(PUBLISH_RECORD)
                .map_err(CoreError::from)?
        {
            published.validate()?;
            let target_id = &published.candidate.version_id;
            if published.created_version_dir
                && !Self::is_version_referenced(target_id, current.as_ref())
            {
                let stale = self.version_dir(target_id)?;
                // D1 (round 4): "does not exist" is NOT the same as "already cleaned up". An earlier
                // recovery may have removed the directory but died before syncing `versions/`, in
                // which case the unlink is on disk but not durable and skipping the sync would let
                // the entry reappear after a power loss. So absence is only trusted once the parent
                // directory is re-synced; the sync itself is idempotent.
                if stale.exists() {
                    storage::check_path(&stale).map_err(CoreError::from)?;
                    let expected_name: std::ffi::OsString =
                        published.candidate.executable_name.as_str().into();
                    let entries = fs::read_dir(&stale)
                        .map_err(|e| CoreError::from(io_error(e)))?
                        .map(|e| e.map(|entry| entry.file_name()))
                        .collect::<std::io::Result<BTreeSet<_>>>()
                        .map_err(|e| CoreError::from(io_error(e)))?;
                    // D1-2: this cleanup must be resumable. An earlier interrupted recovery may
                    // already have removed the executable and left the now-empty directory behind,
                    // so the empty layout is a valid continuation state - not corruption. Any other
                    // deviation (extra entries, or the lone entry under a different name) is still
                    // refused, because such content is not provably attributable to this record.
                    if entries.is_empty() {
                        // Nothing to unlink; only the directory removal below remains.
                    } else if entries.len() == 1 && entries.contains(&expected_name) {
                        fs::remove_file(stale.join(&expected_name))
                            .map_err(|e| CoreError::from(io_error(e)))?;
                    } else {
                        return Err(CoreError::new(
                            ErrorCode::RepairRequired,
                            RejectionReason::CorruptOrBlockedState,
                        ));
                    }
                    fs::remove_dir(&stale).map_err(|e| CoreError::from(io_error(e)))?;
                }
                // versions/ must be durable before the record is retired - whether this recovery
                // performed the removal or merely resumed a previous one that died at this point.
                storage::sync_dir(&self.store.root.join("versions")).map_err(CoreError::from)?;
            } else if !published.created_version_dir {
                // Record written but the directory was never ours to remove; nothing to drop.
            } else if Self::is_version_referenced(target_id, current.as_ref()) {
                // Still referenced by a durable pointer: leave both the directory and the record.
                return Err(CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                ));
            }
            publish_recovered = true;
        }

        // No transaction.json: reconcile current.json vs versions/ and runtime
        let Some(chosen) = current else {
            let has_versions = fs::read_dir(self.store.root.join("versions"))
                .map_err(|e| CoreError::from(io_error(e)))?
                .next()
                .is_some();
            if has_versions || runtime.observe()?.core_version.is_some() {
                return Err(CoreError::new(
                    ErrorCode::RepairRequired,
                    RejectionReason::CorruptOrBlockedState,
                ));
            }
            self.clear_core_pending()?;
            // P1 (round 4): drop the interrupted publish-intent write even when no complete
            // `publish.json` exists. The block is lifted right below, and the very next publish
            // would open this path with `create_new`, so it must be gone before unblocking.
            self.clear_publish_pending()?;
            if publish_recovered {
                self.retire_publish_record()?;
            }
            self.blocked = false;
            return Ok(None);
        };

        let exe = self.verify_version_dir(&chosen.current, &AtomicBool::new(false))?;
        snapshots.verify_retained(&chosen.current.snapshot)?;
        if let Some(prev) = &chosen.previous {
            self.verify_version_dir(prev, &AtomicBool::new(false))?;
            snapshots.verify_retained(&prev.snapshot)?;
        }
        let obs = runtime.observe()?;
        if obs.core_version.as_deref() != Some(chosen.current.version_id.as_str())
            || obs.config_revision != chosen.current.snapshot.config_revision
        {
            let cur_pub = chosen.current.to_public();
            let restored = runtime.restore(Some(&exe), Some(&cur_pub)).map_err(|_| {
                CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                )
            })?;
            if restored.core_version.as_deref() != Some(chosen.current.version_id.as_str())
                || restored.config_revision != chosen.current.snapshot.config_revision
                || !runtime.observe().is_ok_and(|cur| cur == restored)
            {
                return Err(CoreError::new(
                    ErrorCode::DiskMemoryDiverged,
                    RejectionReason::DiskRuntimeDiverged,
                ));
            }
            runtime.verify_connectivity(&restored, &cur_pub)?;
        }
        self.clear_core_pending()?;
        // P1 (round 4): same rule on the "existing core" success path - the interrupted
        // publish-intent write must be gone before the block is lifted.
        self.clear_publish_pending()?;
        if publish_recovered {
            self.retire_publish_record()?;
        }
        self.blocked = false;
        Ok(Some(chosen.to_public()))
    }
}

#[cfg(test)]
mod tests;
