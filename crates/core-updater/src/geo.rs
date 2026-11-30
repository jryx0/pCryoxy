use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use core_ir::{DomainMatch, IpMatch, ValidatedSnapshot};
use serde::{Deserialize, Serialize};

use crate::integrity::{self, DigestPin, check_cancel};
use crate::storage::{self, Store, valid_id};
use crate::{Error, ErrorCode, Result, io_error};

const REPOSITORY: &str = "https://github.com/XTLS/Xray-rules-dat";
const BASE_TAGS: [&str; 6] = [
    "geoip:private",
    "geoip:cn",
    "geosite:cn",
    "geosite:geolocation-!cn",
    "geosite:category-ads-all",
    "geosite:category-ads",
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Upstream {
    pub repository: String,
    pub tag: String,
    pub commit: String,
    pub published_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Semantics {
    pub geoip_flavor: String,
    pub cn_meaning: String,
    pub ads_category: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Archive {
    pub filename: String,
    pub compression: String,
    pub source: String,
    pub size: u64,
    pub sha256: String,
}

impl Archive {
    fn pin(&self) -> DigestPin {
        DigestPin {
            size: self.size,
            sha256: self.sha256.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Unpacked {
    pub filename: String,
    pub size: u64,
    pub sha256: String,
}

impl Unpacked {
    fn pin(&self) -> DigestPin {
        DigestPin {
            size: self.size,
            sha256: self.sha256.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TagInventory {
    pub count: usize,
    /// SHA-256 of sorted, lower-case, asset-qualified tags, each followed by LF.
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Asset {
    pub kind: String,
    pub archive: Archive,
    pub unpacked: Unpacked,
    pub required_tags: Vec<String>,
    pub verified_tags: TagInventory,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LicenseEvidence {
    pub scope: String,
    pub declaration: String,
    pub source: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Verification {
    pub compressed_checksum_source: String,
    pub unpacked_checksum_source: String,
    pub checked_at: String,
    pub method: String,
    pub internal_use_only: bool,
    pub external_distribution_approved: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeoLock {
    pub schema_version: u32,
    pub dataset_id: String,
    pub upstream: Upstream,
    pub semantics: Semantics,
    pub assets: Vec<Asset>,
    pub licenses: Vec<LicenseEvidence>,
    pub verification: Verification,
}

impl GeoLock {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 1024 * 1024 {
            return Err(Error(ErrorCode::InvalidInput));
        }
        let lock: Self =
            serde_json::from_slice(bytes).map_err(|_| Error(ErrorCode::InvalidInput))?;
        lock.validate()?;
        Ok(lock)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || !valid_id(&self.dataset_id)
            || self.upstream.repository != REPOSITORY
            || self.upstream.tag.len() != 14
            || !self.upstream.tag.bytes().all(|b| b.is_ascii_digit())
            || self.upstream.commit.len() != 40
            || !self.upstream.commit.bytes().all(|b| b.is_ascii_hexdigit())
            || self.upstream.published_at.is_empty()
            || self.semantics.geoip_flavor != "lite"
            || self.semantics.cn_meaning != "in-cn"
            || self.semantics.ads_category != "category-ads-all"
            || self.assets.len() != 2
            || self.licenses.is_empty()
            || self.verification.compressed_checksum_source.is_empty()
            || self.verification.unpacked_checksum_source.is_empty()
            || self.verification.checked_at.is_empty()
            || self.verification.method.is_empty()
            || !self.verification.internal_use_only
            || self.verification.external_distribution_approved
        {
            return Err(Error(ErrorCode::InvalidInput));
        }
        let mut required = BTreeSet::new();
        for (asset, (kind, archive)) in self.assets.iter().zip([
            ("geoip", "geoip-lite.dat.gz"),
            ("geosite", "geosite.dat.gz"),
        ]) {
            asset.archive.pin().validate()?;
            asset.unpacked.pin().validate()?;
            if asset.kind != kind
                || asset.archive.filename != archive
                || asset.archive.compression != "gzip"
                || asset.unpacked.filename != format!("{kind}.dat")
                || asset.archive.source
                    != format!(
                        "{REPOSITORY}/releases/download/{}/{archive}",
                        self.upstream.tag
                    )
                || asset.verified_tags.count == 0
                || asset.verified_tags.count > 100_000
                || !integrity::valid_hash(&asset.verified_tags.sha256)
            {
                return Err(Error(ErrorCode::InvalidInput));
            }
            for tag in &asset.required_tags {
                validate_tag(tag)?;
                if !required.insert(format!("{kind}:{tag}")) {
                    return Err(Error(ErrorCode::InvalidInput));
                }
            }
        }
        if BASE_TAGS.iter().any(|t| !required.contains(*t)) {
            return Err(Error(ErrorCode::GeoTagMissing));
        }
        for license in &self.licenses {
            if license.scope.is_empty()
                || license.declaration.is_empty()
                || !license
                    .source
                    .starts_with("https://github.com/XTLS/Xray-rules-dat/blob/")
                || !integrity::valid_hash(&license.sha256)
            {
                return Err(Error(ErrorCode::InvalidInput));
            }
        }
        Ok(())
    }

    /// Checks a local base pack without network access or runtime publication.
    pub fn verify_directory(&self, directory: &Path, cancelled: &AtomicBool) -> Result<()> {
        self.validate()?;
        for asset in &self.assets {
            integrity::verify(
                &directory.join(&asset.unpacked.filename),
                &asset.unpacked.pin(),
                cancelled,
            )?;
        }
        let labels = plugin_xray::config::load_geo_labels(directory)
            .map_err(|_| Error(ErrorCode::PreflightFailed))?;
        for asset in &self.assets {
            let prefix = format!("{}:", asset.kind);
            let matching: Vec<_> = labels.iter().filter(|v| v.starts_with(&prefix)).collect();
            let text = matching
                .iter()
                .map(|v| format!("{v}\n"))
                .collect::<String>();
            if matching.len() != asset.verified_tags.count
                || integrity::sha256(text.as_bytes()) != asset.verified_tags.sha256
            {
                return Err(Error(ErrorCode::IntegrityFailed));
            }
            for tag in &asset.required_tags {
                if !labels.contains(&format!("{}:{tag}", asset.kind)) {
                    return Err(Error(ErrorCode::GeoTagMissing));
                }
            }
        }
        Ok(())
    }
}

fn validate_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || tag.starts_with('!')
        || tag.len() > 128
        || !tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_!".contains(&b))
    {
        // Attributes and ext files require an explicit consumer adapter contract.
        return Err(Error(ErrorCode::UnsupportedCapability));
    }
    Ok(())
}

pub fn required_tags(
    snapshot: &ValidatedSnapshot,
    additional_consumer_tags: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut tags: BTreeSet<String> = BASE_TAGS.iter().map(|v| (*v).to_owned()).collect();
    for rule in &snapshot.as_snapshot().rules {
        if !rule.enabled {
            continue;
        }
        for domain in &rule.when.domains {
            if let DomainMatch::GeoSite(tag) = domain {
                validate_tag(tag)?;
                tags.insert(format!("geosite:{tag}"));
            }
        }
        for ip in &rule.when.ips {
            if let IpMatch::GeoIp(tag) = ip {
                validate_tag(tag)?;
                tags.insert(format!("geoip:{tag}"));
            }
        }
    }
    for tag in additional_consumer_tags {
        let (kind, value) = tag.split_once(':').ok_or(Error(ErrorCode::InvalidInput))?;
        if !matches!(kind, "geoip" | "geosite") {
            return Err(Error(ErrorCode::UnsupportedCapability));
        }
        validate_tag(value)?;
        tags.insert(tag.clone());
    }
    Ok(tags)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Observed {
    pub instance_id: String,
    pub epoch: u64,
    pub config_revision: u64,
    pub geo_version: Option<String>,
}

pub struct Applied<R> {
    pub observed: Observed,
    pub retained: R,
}

/// Implementations must bind all consumers to the same candidate and revision.
/// Unsupported production profiles must return UnsupportedCapability, not a
/// successful no-op. No implementation is supplied for a running official core.
pub trait GeoRuntime {
    type Retained;
    fn query(&mut self) -> Result<Observed>;
    fn preflight(
        &mut self,
        root: &Path,
        snapshot: &ValidatedSnapshot,
        tags: &BTreeSet<String>,
    ) -> Result<()>;
    fn activate(
        &mut self,
        root: &Path,
        version: &str,
        expected: &Observed,
    ) -> Result<Applied<Self::Retained>>;
    fn rollback(&mut self, retained: &Self::Retained) -> Result<Observed>;
    fn release(&mut self, retained: Self::Retained) -> Result<()>;
    /// Crash recovery may rebuild a lost runtime, never reuse a stale handle.
    fn restore(
        &mut self,
        root: &Path,
        version: &str,
        snapshot: &ValidatedSnapshot,
    ) -> Result<Observed>;
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Active {
    pub active_version: String,
    pub last_good_version: String,
    pub previous_version: Option<String>,
    pub config_revision: u64,
    pub inventory: GeoLock,
}

impl Active {
    fn validate(&self) -> Result<()> {
        self.inventory.validate()?;
        if self.active_version != self.inventory.dataset_id
            || self.last_good_version != self.active_version
            || self
                .previous_version
                .as_deref()
                .is_some_and(|v| !valid_id(v))
            || self.config_revision == 0
        {
            return Err(Error(ErrorCode::RepairRequired));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Transaction {
    operation_id: String,
    before: Option<Active>,
    candidate: Active,
    expected: Observed,
}

pub enum Source<'a> {
    BaseDirectory(&'a Path),
    Archives(&'a Path),
    Download { local_socks_port: Option<u16> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// Publication completed; report CannotCancel to the cancellation caller.
    AppliedCannotCancel,
    RolledBack(Error),
}

pub struct GeoManager {
    store: Store,
    blocked: bool,
}

pub struct ApplyRequest<'a> {
    pub operation_id: &'a str,
    pub inventory: &'a GeoLock,
    pub source: Source<'a>,
    pub snapshot: &'a ValidatedSnapshot,
    pub additional_consumer_tags: &'a BTreeSet<String>,
    pub cancelled: &'a AtomicBool,
}

impl GeoManager {
    pub fn open(private_geo_root: &Path) -> Result<Self> {
        let store = Store::open(private_geo_root)?;
        let has_versions = fs::read_dir(store.root.join("versions"))
            .map_err(io_error)?
            .next()
            .transpose()
            .map_err(io_error)?
            .is_some();
        let has_active = store.read::<Active>("active.json")?.is_some();
        let blocked = (!has_active && has_versions)
            || store.read::<Transaction>("transaction.json")?.is_some()
            || store.control("transaction.json.pending").exists()
            || store.control("active.json.pending").exists();
        Ok(Self { store, blocked })
    }

    pub fn active(&self) -> Result<Option<Active>> {
        let active: Option<Active> = self.store.read("active.json")?;
        if let Some(active) = &active {
            active.validate()?;
        }
        Ok(active)
    }

    fn version_root(&self, version: &str) -> Result<PathBuf> {
        if !valid_id(version) {
            return Err(Error(ErrorCode::RepairRequired));
        }
        Ok(self.store.root.join("versions").join(version))
    }

    fn verify_version(&self, active: &Active, cancelled: &AtomicBool) -> Result<PathBuf> {
        self.verify_inventory_version(&active.inventory, cancelled)
    }

    fn verify_inventory_version(
        &self,
        inventory: &GeoLock,
        cancelled: &AtomicBool,
    ) -> Result<PathBuf> {
        let root = self.version_root(&inventory.dataset_id)?;
        storage::check_path(&root)?;
        let names = fs::read_dir(&root)
            .map_err(io_error)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()
            .map_err(io_error)?;
        if names != BTreeSet::from(["geoip.dat".into(), "geosite.dat".into()]) {
            return Err(Error(ErrorCode::RepairRequired));
        }
        for name in &names {
            if !fs::symlink_metadata(root.join(name))
                .map_err(io_error)?
                .is_file()
            {
                return Err(Error(ErrorCode::RepairRequired));
            }
        }
        inventory.verify_directory(&root, cancelled)?;
        Ok(root)
    }

    fn cleanup_new_version(
        &self,
        inventory: &GeoLock,
        created: bool,
        before: Option<&Active>,
    ) -> Result<()> {
        if !created
            || before.is_some_and(|active| {
                active.active_version == inventory.dataset_id
                    || active.previous_version.as_deref() == Some(inventory.dataset_id.as_str())
            })
        {
            return Ok(());
        }
        let root = self.verify_inventory_version(inventory, &AtomicBool::new(false))?;
        for asset in &inventory.assets {
            fs::remove_file(root.join(&asset.unpacked.filename)).map_err(io_error)?;
        }
        fs::remove_dir(&root).map_err(io_error)?;
        storage::sync_dir(&self.store.root.join("versions"))
    }

    pub fn apply<R: GeoRuntime>(
        &mut self,
        request: ApplyRequest<'_>,
        runtime: &mut R,
    ) -> Result<Outcome> {
        let ApplyRequest {
            operation_id,
            inventory,
            source,
            snapshot,
            additional_consumer_tags,
            cancelled,
        } = request;
        if self.blocked
            || self
                .store
                .read::<Transaction>("transaction.json")?
                .is_some()
        {
            return Err(Error(ErrorCode::RepairRequired));
        }
        if !valid_id(operation_id) {
            return Err(Error(ErrorCode::InvalidInput));
        }
        inventory.validate()?;
        let before = self.active()?;
        if before
            .as_ref()
            .is_some_and(|active| active.active_version == inventory.dataset_id)
        {
            return Err(Error(ErrorCode::RequestIdConflict));
        }
        let expected = runtime.query()?;
        let revision = snapshot.as_snapshot().revision.get();
        if !valid_id(&expected.instance_id) || expected.epoch == u64::MAX {
            return Err(Error(ErrorCode::InvalidInput));
        }
        if expected.config_revision != revision
            || expected.geo_version.as_deref() != before.as_ref().map(|a| a.active_version.as_str())
        {
            return Err(Error(ErrorCode::RevisionConflict));
        }
        if let Some(active) = &before {
            self.verify_version(active, cancelled)?;
        }
        let stage = self.store.root.join("staging").join(operation_id);
        if stage.exists() {
            return Err(Error(ErrorCode::RequestIdConflict));
        }
        storage::directory(&stage)?;
        let assets_dir = stage.join("assets");
        storage::directory(&assets_dir)?;
        let prepared = self.prepare(
            inventory,
            source,
            &stage,
            &assets_dir,
            snapshot,
            additional_consumer_tags,
            runtime,
            cancelled,
        );
        if let Err(error) = prepared {
            self.cleanup_stage(&stage)?;
            return Err(error);
        }
        let observed = match runtime.query() {
            Ok(observed) => observed,
            Err(error) => {
                self.cleanup_stage(&stage)?;
                return Err(error);
            }
        };
        if observed != expected {
            self.cleanup_stage(&stage)?;
            return Err(Error(ErrorCode::RevisionConflict));
        }
        if let Err(error) = check_cancel(cancelled) {
            self.cleanup_stage(&stage)?;
            return Err(error);
        }
        let final_root = self.version_root(&inventory.dataset_id)?;
        let created = match fs::symlink_metadata(&final_root) {
            Ok(_) => {
                if let Err(error) = self.verify_inventory_version(inventory, cancelled) {
                    self.cleanup_stage(&stage)?;
                    return Err(if error == Error(ErrorCode::Cancelled) {
                        error
                    } else {
                        Error(ErrorCode::RepairRequired)
                    });
                }
                false
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                storage::publish_directory(&assets_dir, &final_root)?;
                true
            }
            Err(error) => {
                self.cleanup_stage(&stage)?;
                return Err(io_error(error));
            }
        };
        self.cleanup_stage(&stage)?;
        let next = Active {
            active_version: inventory.dataset_id.clone(),
            last_good_version: inventory.dataset_id.clone(),
            previous_version: before.as_ref().map(|a| a.active_version.clone()),
            config_revision: revision,
            inventory: inventory.clone(),
        };
        let transaction = Transaction {
            operation_id: operation_id.to_owned(),
            before: before.clone(),
            candidate: next.clone(),
            expected: expected.clone(),
        };
        // From this point cancellation cannot interrupt reconciliation.
        self.blocked = true;
        self.store.write("transaction.json", &transaction)?;
        let applied = match runtime.activate(&final_root, &inventory.dataset_id, &expected) {
            Ok(receipt) => receipt,
            Err(error) => {
                if runtime.query().is_ok_and(|state| state == expected) {
                    self.cleanup_new_version(inventory, created, before.as_ref())?;
                    self.store.remove("transaction.json")?;
                    self.blocked = false;
                    return Err(error);
                }
                return Err(Error(ErrorCode::DiskMemoryDiverged));
            }
        };
        let valid_receipt = applied.observed.instance_id == expected.instance_id
            && applied.observed.config_revision == revision
            && Some(applied.observed.epoch) == expected.epoch.checked_add(1)
            && applied.observed.geo_version.as_deref() == Some(&inventory.dataset_id)
            && runtime.query().is_ok_and(|state| state == applied.observed);
        let commit = if valid_receipt {
            self.store.write("active.json", &next)
        } else {
            Err(Error(ErrorCode::DiskMemoryDiverged))
        };
        if let Err(error) = commit {
            let rolled_back = runtime.rollback(&applied.retained);
            let valid = rolled_back.is_ok_and(|state| {
                state.instance_id == expected.instance_id
                    && state.config_revision == expected.config_revision
                    && state.geo_version == expected.geo_version
                    && state.epoch > applied.observed.epoch
                    && runtime.query().is_ok_and(|current| current == state)
            });
            if !valid {
                return Err(Error(ErrorCode::DiskMemoryDiverged));
            }
            self.store
                .clear_pending()
                .map_err(|_| Error(ErrorCode::DiskMemoryDiverged))?;
            let restore_disk = if let Some(old) = &before {
                self.store.write("active.json", old)
            } else {
                self.store.remove("active.json")
            };
            restore_disk.map_err(|_| Error(ErrorCode::DiskMemoryDiverged))?;
            runtime.release(applied.retained)?;
            self.cleanup_new_version(inventory, created, before.as_ref())?;
            self.store.remove("transaction.json")?;
            self.blocked = false;
            return Ok(Outcome::RolledBack(error));
        }
        runtime.release(applied.retained)?;
        self.store.remove("transaction.json")?;
        self.blocked = false;
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            Ok(Outcome::AppliedCannotCancel)
        } else {
            Ok(Outcome::Applied)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare<R: GeoRuntime>(
        &self,
        inventory: &GeoLock,
        source: Source<'_>,
        stage: &Path,
        assets: &Path,
        snapshot: &ValidatedSnapshot,
        additional: &BTreeSet<String>,
        runtime: &mut R,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        let download_started = Instant::now();
        for asset in &inventory.assets {
            check_cancel(cancelled)?;
            let output = assets.join(&asset.unpacked.filename);
            match source {
                Source::BaseDirectory(root) => {
                    let file = integrity::open_regular(&root.join(&asset.unpacked.filename))?;
                    let mut output = integrity::create_new(&output)?;
                    let digest =
                        integrity::copy_hash(file, &mut output, asset.unpacked.size, cancelled)?;
                    if digest != asset.unpacked.pin() {
                        return Err(Error(ErrorCode::IntegrityFailed));
                    }
                    output.sync_all().map_err(io_error)?;
                }
                Source::Archives(root) => {
                    integrity::unpack(
                        &root.join(&asset.archive.filename),
                        &output,
                        &asset.archive.pin(),
                        &asset.unpacked.pin(),
                        cancelled,
                    )?;
                }
                Source::Download { local_socks_port } => {
                    let archive = stage.join(&asset.archive.filename);
                    let mut writer = integrity::HashWriter::new(integrity::create_new(&archive)?);
                    let remaining = Duration::from_secs(120)
                        .checked_sub(download_started.elapsed())
                        .filter(|remaining| !remaining.is_zero())
                        .ok_or(Error(ErrorCode::DeadlineUnknown))?;
                    engine_scheduler::download_geo(
                        &asset.archive.source,
                        local_socks_port,
                        &mut writer,
                        usize::try_from(asset.archive.size)
                            .map_err(|_| Error(ErrorCode::InvalidInput))?,
                        remaining,
                        cancelled,
                    )
                    .map_err(|e| match e {
                        engine_scheduler::DownloadError::Cancelled => Error(ErrorCode::Cancelled),
                        engine_scheduler::DownloadError::Fetch(
                            engine_scheduler::FetchError::Timeout,
                        ) => Error(ErrorCode::DeadlineUnknown),
                        engine_scheduler::DownloadError::Fetch(
                            engine_scheduler::FetchError::TooLarge,
                        ) => Error(ErrorCode::IntegrityFailed),
                        engine_scheduler::DownloadError::Fetch(_) => {
                            Error(ErrorCode::CoreUnavailable)
                        }
                    })?;
                    let (file, digest) = writer.finish();
                    if digest != asset.archive.pin() {
                        return Err(Error(ErrorCode::IntegrityFailed));
                    }
                    file.sync_all().map_err(io_error)?;
                    drop(file);
                    integrity::unpack(
                        &archive,
                        &output,
                        &asset.archive.pin(),
                        &asset.unpacked.pin(),
                        cancelled,
                    )?;
                }
            }
        }
        inventory.verify_directory(assets, cancelled)?;
        let required = required_tags(snapshot, additional)?;
        let labels = plugin_xray::config::load_geo_labels(assets)
            .map_err(|_| Error(ErrorCode::PreflightFailed))?;
        if !required.is_subset(&labels) {
            return Err(Error(ErrorCode::GeoTagMissing));
        }
        check_cancel(cancelled)?;
        runtime.preflight(assets, snapshot, &required)?;
        storage::sync_dir(assets)
    }

    fn cleanup_stage(&self, stage: &Path) -> Result<()> {
        storage::check_path(stage)?;
        for name in [
            "geoip-lite.dat.gz",
            "geosite.dat.gz",
            "assets/geoip.dat",
            "assets/geosite.dat",
        ] {
            let file = stage.join(name);
            match fs::symlink_metadata(&file) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_error(e)),
                Ok(_) => {}
            }
            storage::check_path(&file)?;
            fs::remove_file(file).map_err(io_error)?;
        }
        if stage.join("assets").exists() {
            fs::remove_dir(stage.join("assets")).map_err(io_error)?;
        }
        fs::remove_dir(stage).map_err(io_error)?;
        storage::sync_dir(&self.store.root.join("staging"))
    }

    /// Recover only a fully recorded last-good, never invent an empty success.
    pub fn recover<R: GeoRuntime>(
        &mut self,
        snapshot: &ValidatedSnapshot,
        additional: &BTreeSet<String>,
        runtime: &mut R,
    ) -> Result<Option<Active>> {
        self.blocked = true;
        let active = self.active()?;
        let journal: Option<Transaction> = self.store.read("transaction.json")?;
        if let Some(journal) = &journal {
            if !valid_id(&journal.operation_id)
                || !valid_id(&journal.expected.instance_id)
                || journal.expected.config_revision != journal.candidate.config_revision
                || journal.expected.geo_version.as_deref()
                    != journal
                        .before
                        .as_ref()
                        .map(|before| before.active_version.as_str())
                || journal.candidate.previous_version.as_deref()
                    != journal
                        .before
                        .as_ref()
                        .map(|before| before.active_version.as_str())
            {
                return Err(Error(ErrorCode::RepairRequired));
            }
            journal.candidate.validate()?;
            if let Some(before) = &journal.before {
                before.validate()?;
            }
            if active != journal.before && active.as_ref() != Some(&journal.candidate) {
                return Err(Error(ErrorCode::RepairRequired));
            }
        }
        let Some(mut chosen) = active else {
            if journal.is_some()
                || runtime.query()?.geo_version.is_some()
                || fs::read_dir(self.store.root.join("versions"))
                    .map_err(io_error)?
                    .next()
                    .is_some()
            {
                return Err(Error(ErrorCode::RepairRequired));
            }
            self.store.clear_pending()?;
            self.blocked = false;
            return Ok(None);
        };
        let current_revision = snapshot.as_snapshot().revision.get();
        let root = self.verify_version(&chosen, &AtomicBool::new(false))?;
        let tags = required_tags(snapshot, additional)?;
        let labels = plugin_xray::config::load_geo_labels(&root)
            .map_err(|_| Error(ErrorCode::PreflightFailed))?;
        if !tags.is_subset(&labels) {
            return Err(Error(ErrorCode::GeoTagMissing));
        }
        runtime.preflight(&root, snapshot, &tags)?;
        let state = runtime.query()?;
        if state.geo_version.as_deref() != Some(&chosen.active_version)
            || state.config_revision != current_revision
        {
            let restored = runtime
                .restore(&root, &chosen.active_version, snapshot)
                .map_err(|_| Error(ErrorCode::DiskMemoryDiverged))?;
            if restored.geo_version.as_deref() != Some(&chosen.active_version)
                || restored.config_revision != current_revision
                || !runtime.query().is_ok_and(|current| current == restored)
            {
                return Err(Error(ErrorCode::DiskMemoryDiverged));
            }
        }
        self.store.clear_pending()?;
        // Retire the reconciled old-revision journal before replacing its
        // manifest, so a crash cannot leave an inconsistent journal/active pair.
        self.store.remove("transaction.json")?;
        if chosen.config_revision != current_revision {
            chosen.config_revision = current_revision;
            self.store.write("active.json", &chosen)?;
        }
        self.blocked = false;
        Ok(Some(chosen))
    }
}

#[cfg(test)]
mod tests;
