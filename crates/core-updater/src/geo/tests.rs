use super::*;
use std::io::Write;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "pc12a-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn snapshot() -> ValidatedSnapshot {
    core_ir::validate_snapshot(core_ir::Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: vec![],
        groups: vec![],
        rules: vec![],
    })
    .unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn inventory(root: &Path, id: &str) -> GeoLock {
    let mut lock =
        GeoLock::from_json(include_bytes!("../../../../contracts/geo-lock.json")).unwrap();
    lock.dataset_id = id.to_owned();
    fs::create_dir(root).unwrap();
    for asset in &mut lock.assets {
        let tags: BTreeSet<_> = asset
            .required_tags
            .iter()
            .map(|tag| format!("{}:{tag}", asset.kind))
            .collect();
        let mut data = Vec::new();
        for tag in &asset.required_tags {
            let entry = [vec![10, tag.len() as u8], tag.as_bytes().to_vec()].concat();
            data.extend([10, entry.len() as u8]);
            data.extend(entry);
        }
        let archive = gzip(&data);
        asset.unpacked.size = data.len() as u64;
        asset.unpacked.sha256 = integrity::sha256(&data);
        asset.archive.size = archive.len() as u64;
        asset.archive.sha256 = integrity::sha256(&archive);
        asset.verified_tags.count = tags.len();
        asset.verified_tags.sha256 = integrity::sha256(
            tags.iter()
                .map(|s| format!("{s}\n"))
                .collect::<String>()
                .as_bytes(),
        );
        fs::write(root.join(&asset.unpacked.filename), data).unwrap();
        fs::write(root.join(&asset.archive.filename), archive).unwrap();
    }
    lock
}

struct Runtime {
    state: Observed,
    reject_preflight: bool,
    reject_activate: bool,
    change_revision: bool,
    rollback_fails: bool,
    unknown_publish: bool,
    bad_receipt: bool,
    preflight_cancel: Option<std::sync::Arc<AtomicBool>>,
    publish_cancel: Option<std::sync::Arc<AtomicBool>>,
    releases: usize,
}
impl Runtime {
    fn new() -> Self {
        Self {
            state: Observed {
                instance_id: "fixture".into(),
                epoch: 1,
                config_revision: 1,
                geo_version: None,
            },
            reject_preflight: false,
            reject_activate: false,
            change_revision: false,
            rollback_fails: false,
            unknown_publish: false,
            bad_receipt: false,
            preflight_cancel: None,
            publish_cancel: None,
            releases: 0,
        }
    }
}
impl GeoRuntime for Runtime {
    type Retained = Observed;
    fn query(&mut self) -> Result<Observed> {
        Ok(self.state.clone())
    }
    fn preflight(
        &mut self,
        root: &Path,
        _: &ValidatedSnapshot,
        tags: &BTreeSet<String>,
    ) -> Result<()> {
        assert!(tags.is_subset(&plugin_xray::config::load_geo_labels(root).unwrap()));
        if let Some(cancelled) = &self.preflight_cancel {
            cancelled.store(true, Ordering::Relaxed);
        }
        if self.change_revision {
            self.state.config_revision += 1;
        }
        if self.reject_preflight {
            Err(Error(ErrorCode::PreflightFailed))
        } else {
            Ok(())
        }
    }
    fn activate(
        &mut self,
        root: &Path,
        version: &str,
        expected: &Observed,
    ) -> Result<Applied<Observed>> {
        assert_eq!(&self.state, expected);
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
        if self.reject_activate {
            return Err(Error(ErrorCode::PreflightFailed));
        }
        let retained = self.state.clone();
        self.state.geo_version = Some(version.into());
        self.state.epoch += 1;
        if let Some(cancelled) = &self.publish_cancel {
            cancelled.store(true, Ordering::Relaxed);
        }
        if self.unknown_publish {
            return Err(Error(ErrorCode::DeadlineUnknown));
        }
        let mut observed = self.state.clone();
        if self.bad_receipt {
            observed.config_revision += 1;
        }
        Ok(Applied { observed, retained })
    }
    fn rollback(&mut self, retained: &Observed) -> Result<Observed> {
        if self.rollback_fails {
            return Err(Error(ErrorCode::InternalError));
        }
        let epoch = self.state.epoch + 1;
        self.state = retained.clone();
        self.state.epoch = epoch;
        Ok(self.state.clone())
    }
    fn release(&mut self, _: Observed) -> Result<()> {
        self.releases += 1;
        Ok(())
    }
    fn restore(
        &mut self,
        _: &Path,
        version: &str,
        snapshot: &ValidatedSnapshot,
    ) -> Result<Observed> {
        self.state.geo_version = Some(version.into());
        self.state.config_revision = snapshot.as_snapshot().revision.get();
        self.state.epoch += 1;
        Ok(self.state.clone())
    }
}

fn apply(
    manager: &mut GeoManager,
    root: &Path,
    lock: &GeoLock,
    runtime: &mut Runtime,
    archives: bool,
) -> Result<Outcome> {
    manager.apply(
        ApplyRequest {
            operation_id: &lock.dataset_id,
            inventory: lock,
            source: if archives {
                Source::Archives(root)
            } else {
                Source::BaseDirectory(root)
            },
            snapshot: &snapshot(),
            additional_consumer_tags: &BTreeSet::new(),
            cancelled: &AtomicBool::new(false),
        },
        runtime,
    )
}

fn snapshot_at(revision: u64, tag: &str) -> ValidatedSnapshot {
    core_ir::validate_snapshot(core_ir::Snapshot {
        revision: NonZeroU64::new(revision).unwrap(),
        nodes: vec![],
        groups: vec![],
        rules: vec![core_ir::RoutingRule {
            id: core_ir::RuleId(1),
            enabled: true,
            when: core_ir::Match {
                domains: vec![DomainMatch::GeoSite(tag.into())],
                ..Default::default()
            },
            action: core_ir::Action::Direct,
        }],
    })
    .unwrap()
}

#[test]
fn recovery_uses_current_snapshot_revision_and_revalidates_its_tags() {
    for tag in ["cn", "missing"] {
        for lost_runtime in [false, true] {
            let fixture = Fixture::new();
            let input = fixture.0.join("input");
            let lock = inventory(&input, "one");
            let root = fixture.0.join("geo");
            let mut manager = GeoManager::open(&root).unwrap();
            let mut runtime = Runtime::new();
            apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
            drop(manager);
            if lost_runtime {
                runtime = Runtime::new();
            } else {
                runtime.state.config_revision = 3;
            }
            let mut manager = GeoManager::open(&root).unwrap();
            let result = manager.recover(
                &snapshot_at(3, tag),
                &BTreeSet::from(["geoip:private".into()]),
                &mut runtime,
            );
            if tag == "missing" {
                assert_eq!(result.unwrap_err(), Error(ErrorCode::GeoTagMissing));
                assert!(manager.blocked);
                assert_eq!(manager.active().unwrap().unwrap().config_revision, 1);
            } else {
                assert_eq!(result.unwrap().unwrap().config_revision, 3);
                assert!(!manager.blocked);
                assert_eq!(runtime.state.config_revision, 3);
                drop(manager);
                let manager = GeoManager::open(&root).unwrap();
                assert_eq!(manager.active().unwrap().unwrap().config_revision, 3);
            }
        }
    }
}

#[test]
fn first_install_clean_failure_reopens_empty_and_retries_same_dataset() {
    for point in ["activate", "write", "sync", "replace", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let lock = inventory(&input, "one");
        let root = fixture.0.join("geo");
        let mut manager = GeoManager::open(&root).unwrap();
        let mut runtime = Runtime::new();
        if point == "activate" {
            runtime.reject_activate = true;
        } else {
            manager.store.faults.insert(format!("active.json:{point}"));
        }
        let result = apply(&mut manager, &input, &lock, &mut runtime, false);
        if point == "activate" {
            assert_eq!(result.unwrap_err(), Error(ErrorCode::PreflightFailed));
        } else {
            assert!(matches!(result.unwrap(), Outcome::RolledBack(_)));
        }
        assert_eq!(
            fs::read_dir(root.join("versions")).unwrap().count(),
            0,
            "{point}"
        );
        drop(manager);
        let mut manager = GeoManager::open(&root).unwrap();
        assert_eq!(
            manager
                .recover(&snapshot(), &BTreeSet::new(), &mut runtime)
                .unwrap(),
            None
        );
        runtime.reject_activate = false;
        assert_eq!(
            apply(&mut manager, &input, &lock, &mut runtime, false).unwrap(),
            Outcome::Applied
        );
    }
}

#[test]
fn retained_version_round_trip_reuses_files_and_rejects_active_duplicate() {
    let fixture = Fixture::new();
    let input = fixture.0.join("input");
    let mut lock = inventory(&input, "one");
    let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
    let mut runtime = Runtime::new();
    apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
    let original = fs::metadata(manager.version_root("one").unwrap().join("geoip.dat"))
        .unwrap()
        .modified()
        .unwrap();
    lock.dataset_id = "two".into();
    apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
    lock.dataset_id = "one".into();
    runtime.reject_activate = true;
    assert_eq!(
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap_err(),
        Error(ErrorCode::PreflightFailed)
    );
    assert!(manager.version_root("one").unwrap().exists());
    runtime.reject_activate = false;
    assert_eq!(
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        manager
            .active()
            .unwrap()
            .unwrap()
            .previous_version
            .as_deref(),
        Some("two")
    );
    assert_eq!(
        fs::metadata(manager.version_root("one").unwrap().join("geoip.dat"))
            .unwrap()
            .modified()
            .unwrap(),
        original
    );
    let epoch = runtime.state.epoch;
    assert_eq!(
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap_err(),
        Error(ErrorCode::RequestIdConflict)
    );
    assert_eq!(runtime.state.epoch, epoch);
}

#[test]
fn offline_first_install_and_pair_update_keep_clean_versions_and_previous() {
    let fixture = Fixture::new();
    let input = fixture.0.join("input");
    let first = inventory(&input, "one");
    let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
    let mut runtime = Runtime::new();
    assert_eq!(
        apply(&mut manager, &input, &first, &mut runtime, false).unwrap(),
        Outcome::Applied
    );
    let mut second = first.clone();
    second.dataset_id = "two".into();
    assert_eq!(
        apply(&mut manager, &input, &second, &mut runtime, true).unwrap(),
        Outcome::Applied
    );
    let active = manager.active().unwrap().unwrap();
    assert_eq!(active.active_version, "two");
    assert_eq!(active.last_good_version, "two");
    assert_eq!(active.previous_version.as_deref(), Some("one"));
    assert_eq!(runtime.releases, 2);
    assert_eq!(
        fs::read_dir(manager.version_root("two").unwrap())
            .unwrap()
            .count(),
        2
    );
    assert!(!manager.store.control("transaction.json").exists());
}

#[test]
fn retained_directory_corruption_is_repair_required_without_publication() {
    for corruption in ["extra", "hash", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        lock.dataset_id = "two".into();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        let root = manager.version_root("one").unwrap();
        match corruption {
            "extra" => fs::write(root.join("extra"), b"unexpected").unwrap(),
            "hash" => fs::write(root.join("geoip.dat"), b"corrupt").unwrap(),
            "directory" => {
                fs::remove_file(root.join("geoip.dat")).unwrap();
                fs::create_dir(root.join("geoip.dat")).unwrap();
            }
            _ => unreachable!(),
        }
        lock.dataset_id = "one".into();
        let expected = runtime.state.clone();
        assert_eq!(
            apply(&mut manager, &input, &lock, &mut runtime, false).unwrap_err(),
            Error(ErrorCode::RepairRequired)
        );
        assert_eq!(runtime.state, expected);
        assert_eq!(manager.active().unwrap().unwrap().active_version, "two");
        assert!(root.exists());
        assert_eq!(
            fs::read_dir(manager.store.root.join("staging"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn recovery_revision_persistence_failures_can_be_reconciled_again() {
    for point in ["write", "sync", "replace", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let root = fixture.0.join("geo");
        let mut manager = GeoManager::open(&root).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        lock.dataset_id = "two".into();
        runtime.unknown_publish = true;
        assert!(apply(&mut manager, &input, &lock, &mut runtime, false).is_err());
        assert!(manager.store.control("transaction.json").exists());
        manager.store.faults.insert(format!("active.json:{point}"));
        let snapshot = snapshot_at(3, "cn");
        assert!(
            manager
                .recover(&snapshot, &BTreeSet::new(), &mut runtime)
                .is_err()
        );
        assert!(manager.blocked);
        drop(manager);
        let mut manager = GeoManager::open(&root).unwrap();
        let active = manager
            .recover(&snapshot, &BTreeSet::new(), &mut runtime)
            .unwrap()
            .unwrap();
        assert_eq!(active.active_version, "one");
        assert_eq!(active.config_revision, 3);
        assert_eq!(manager.active().unwrap().unwrap(), active);
        assert!(!manager.blocked);
    }
}

#[test]
fn preflight_revision_missing_tag_and_corruption_leave_active_unchanged() {
    for scenario in ["preflight", "revision", "tag", "hash", "missing", "cancel"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let lock = inventory(&input, "one");
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        let old = manager.active().unwrap();
        let mut next = lock.clone();
        next.dataset_id = "two".into();
        runtime.reject_preflight = scenario == "preflight";
        runtime.change_revision = scenario == "revision";
        if scenario == "hash" {
            fs::write(input.join("geoip.dat"), b"broken").unwrap();
        }
        if scenario == "missing" {
            fs::remove_file(input.join("geosite.dat")).unwrap();
        }
        let extra = if scenario == "tag" {
            BTreeSet::from(["geosite:missing".into()])
        } else {
            BTreeSet::new()
        };
        let result = manager.apply(
            ApplyRequest {
                operation_id: "two",
                inventory: &next,
                source: Source::BaseDirectory(&input),
                snapshot: &snapshot(),
                additional_consumer_tags: &extra,
                cancelled: &AtomicBool::new(scenario == "cancel"),
            },
            &mut runtime,
        );
        assert!(result.is_err(), "{scenario}");
        assert_eq!(manager.active().unwrap(), old, "{scenario}");
        assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
        assert_eq!(
            fs::read_dir(manager.store.root.join("staging"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn every_active_persistence_failure_rolls_back_memory_and_disk() {
    for point in ["write", "sync", "replace", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, true).unwrap();
        let old = manager.active().unwrap();
        lock.dataset_id = "two".into();
        manager.store.faults.insert(format!("active.json:{point}"));
        assert!(
            matches!(
                apply(&mut manager, &input, &lock, &mut runtime, true).unwrap(),
                Outcome::RolledBack(_)
            ),
            "{point}"
        );
        assert_eq!(manager.active().unwrap(), old);
        assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
        assert_eq!(runtime.state.epoch, 4);
        assert!(!manager.blocked);
    }
}

#[test]
fn divergence_is_explicit_and_recover_replays_last_complete_manifest() {
    for unknown in [false, true] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let root = fixture.0.join("geo");
        let mut manager = GeoManager::open(&root).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        lock.dataset_id = "two".into();
        runtime.rollback_fails = true;
        runtime.unknown_publish = unknown;
        if !unknown {
            manager.store.faults.insert("active.json:sync".into());
        }
        assert_eq!(
            apply(&mut manager, &input, &lock, &mut runtime, false).unwrap_err(),
            Error(ErrorCode::DiskMemoryDiverged)
        );
        assert!(manager.blocked);
        drop(manager);
        let mut manager = GeoManager::open(&root).unwrap();
        assert_eq!(
            manager
                .recover(&snapshot(), &BTreeSet::new(), &mut runtime)
                .unwrap()
                .unwrap()
                .active_version,
            "one"
        );
        assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
        assert!(!manager.blocked);
    }
}

#[test]
fn journal_boundaries_restart_and_corrupt_pointer_fail_closed() {
    for point in ["write", "sync", "replace", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let root = fixture.0.join("geo");
        let mut manager = GeoManager::open(&root).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        lock.dataset_id = "two".into();
        manager
            .store
            .faults
            .insert(format!("transaction.json:{point}"));
        assert!(apply(&mut manager, &input, &lock, &mut runtime, false).is_err());
        drop(manager);
        let mut manager = GeoManager::open(&root).unwrap();
        assert_eq!(
            manager
                .recover(&snapshot(), &BTreeSet::new(), &mut runtime)
                .unwrap()
                .unwrap()
                .active_version,
            "one"
        );
        fs::write(manager.store.control("active.json"), b"{").unwrap();
        assert_eq!(
            manager
                .recover(&snapshot(), &BTreeSet::new(), &mut runtime)
                .unwrap_err(),
            Error(ErrorCode::RepairRequired)
        );
    }
}

#[test]
fn exclusive_writer_lock_and_path_traversal_are_rejected() {
    let fixture = Fixture::new();
    let root = fixture.0.join("geo");
    let manager = GeoManager::open(&root).unwrap();
    assert!(matches!(
        GeoManager::open(&root),
        Err(Error(ErrorCode::RevisionConflict))
    ));
    assert!(manager.version_root("../escape").is_err());
    drop(manager);
    assert!(GeoManager::open(&root).is_ok());
}

#[test]
fn gzip_rejects_wrong_hash_crc_truncation_multiple_members_trailing_and_bombs() {
    let fixture = Fixture::new();
    let content = vec![b'a'; 64 * 1024];
    let original = gzip(&content);
    for (i, scenario) in [
        "valid",
        "compressed",
        "unpacked",
        "crc",
        "truncated",
        "multi",
        "trailing",
        "limit",
    ]
    .iter()
    .enumerate()
    {
        let mut bytes = original.clone();
        match *scenario {
            "crc" => {
                let end = bytes.len();
                bytes[end - 8] ^= 1;
            }
            "truncated" => {
                bytes.pop();
            }
            "multi" => bytes.extend_from_slice(&original),
            "trailing" => bytes.push(0),
            _ => {}
        }
        let input = fixture.0.join(format!("{i}.gz"));
        fs::write(&input, &bytes).unwrap();
        let mut compressed = DigestPin {
            size: bytes.len() as u64,
            sha256: integrity::sha256(&bytes),
        };
        let mut unpacked = DigestPin {
            size: content.len() as u64,
            sha256: integrity::sha256(&content),
        };
        if *scenario == "compressed" {
            compressed.sha256 = "0".repeat(64);
        }
        if *scenario == "unpacked" {
            unpacked.sha256 = "0".repeat(64);
        }
        if *scenario == "limit" {
            unpacked.size = 10;
        }
        let result = integrity::unpack(
            &input,
            &fixture.0.join(format!("{i}.dat")),
            &compressed,
            &unpacked,
            &AtomicBool::new(false),
        );
        assert_eq!(result.is_ok(), *scenario == "valid", "{scenario}");
    }
}
#[test]
fn snapshot_and_dns_references_are_unioned_without_disabled_rules_or_attributes() {
    use core_ir::{Action, DomainMatch, IpMatch, Match, RoutingRule, RuleId};
    let rules = [true, false]
        .into_iter()
        .enumerate()
        .map(|(index, enabled)| RoutingRule {
            id: RuleId(index as u64 + 1),
            enabled,
            when: Match {
                domains: vec![DomainMatch::GeoSite(
                    if enabled { "example" } else { "ignored" }.into(),
                )],
                ips: vec![IpMatch::GeoIp("private".into())],
                ..Default::default()
            },
            action: Action::Direct,
        })
        .collect();
    let snapshot = core_ir::validate_snapshot(core_ir::Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: vec![],
        groups: vec![],
        rules,
    })
    .unwrap();
    let dns = BTreeSet::from(["geosite:dns".into()]);
    let tags = required_tags(&snapshot, &dns).unwrap();
    assert!(tags.contains("geosite:example"));
    assert!(tags.contains("geosite:dns"));
    assert!(tags.contains("geoip:private"));
    assert!(!tags.contains("geosite:ignored"));
    for unsupported in ["geosite:cn@ads", "ext:other.dat:cn", "geoip:!cn"] {
        assert_eq!(
            required_tags(&snapshot, &BTreeSet::from([unsupported.into()])).unwrap_err(),
            Error(ErrorCode::UnsupportedCapability)
        );
    }
}

#[test]
fn cancellation_before_publication_aborts_but_after_publication_finishes_reconciliation() {
    for before in [true, false] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let lock = inventory(&input, "one");
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        if before {
            runtime.preflight_cancel = Some(cancelled.clone());
        } else {
            runtime.publish_cancel = Some(cancelled.clone());
        }
        let result = manager.apply(
            ApplyRequest {
                operation_id: "cancel",
                inventory: &lock,
                source: Source::BaseDirectory(&input),
                snapshot: &snapshot(),
                additional_consumer_tags: &BTreeSet::new(),
                cancelled: &cancelled,
            },
            &mut runtime,
        );
        if before {
            assert_eq!(result.unwrap_err(), Error(ErrorCode::Cancelled));
            assert!(manager.active().unwrap().is_none());
            assert!(runtime.state.geo_version.is_none());
        } else {
            assert_eq!(result.unwrap(), Outcome::AppliedCannotCancel);
            assert_eq!(manager.active().unwrap().unwrap().active_version, "one");
            assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
        }
        assert!(!manager.store.control("transaction.json").exists());
    }
}

#[test]
fn bad_receipts_and_double_disk_failure_never_report_applied() {
    for bad_receipt in [true, false] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        lock.dataset_id = "two".into();
        runtime.bad_receipt = bad_receipt;
        if !bad_receipt {
            manager
                .store
                .faults
                .extend(["active.json:sync".into(), "active.json:directory".into()]);
        }
        let result = apply(&mut manager, &input, &lock, &mut runtime, false);
        if bad_receipt {
            assert_eq!(
                result.unwrap(),
                Outcome::RolledBack(Error(ErrorCode::DiskMemoryDiverged))
            );
        } else {
            assert_eq!(result.unwrap_err(), Error(ErrorCode::DiskMemoryDiverged));
            assert!(manager.blocked);
        }
        assert_eq!(manager.active().unwrap().unwrap().active_version, "one");
        assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
    }
}

#[test]
fn first_install_crash_does_not_invent_last_good_or_allow_another_update() {
    for point in ["write", "sync", "replace", "directory"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let root = fixture.0.join("geo");
        let mut manager = GeoManager::open(&root).unwrap();
        let mut runtime = Runtime::new();
        manager
            .store
            .faults
            .insert(format!("transaction.json:{point}"));
        assert!(apply(&mut manager, &input, &lock, &mut runtime, false).is_err());
        drop(manager);
        let mut manager = GeoManager::open(&root).unwrap();
        assert!(manager.active().unwrap().is_none());
        lock.dataset_id = "two".into();
        assert_eq!(
            apply(&mut manager, &input, &lock, &mut runtime, false).unwrap_err(),
            Error(ErrorCode::RepairRequired)
        );
        assert_eq!(
            manager
                .recover(&snapshot(), &BTreeSet::new(), &mut runtime)
                .unwrap_err(),
            Error(ErrorCode::RepairRequired)
        );
    }
}

#[test]
fn recovery_rejects_tampered_journal_or_dirty_version_and_rebuilds_lost_runtime() {
    for scenario in ["journal", "extra", "dat", "lost"] {
        let fixture = Fixture::new();
        let input = fixture.0.join("input");
        let mut lock = inventory(&input, "one");
        let mut manager = GeoManager::open(&fixture.0.join("geo")).unwrap();
        let mut runtime = Runtime::new();
        apply(&mut manager, &input, &lock, &mut runtime, false).unwrap();
        match scenario {
            "journal" => {
                lock.dataset_id = "two".into();
                runtime.unknown_publish = true;
                assert!(apply(&mut manager, &input, &lock, &mut runtime, false).is_err());
                let mut journal: Transaction =
                    manager.store.read("transaction.json").unwrap().unwrap();
                journal.expected.config_revision += 1;
                manager.store.write("transaction.json", &journal).unwrap();
            }
            "extra" => fs::write(
                manager.version_root("one").unwrap().join("extra.gz"),
                b"extra",
            )
            .unwrap(),
            "dat" => fs::write(
                manager.version_root("one").unwrap().join("geoip.dat"),
                b"corrupt",
            )
            .unwrap(),
            "lost" => {
                runtime = Runtime::new();
                runtime.state.instance_id = "replacement".into();
            }
            _ => unreachable!(),
        }
        let result = manager.recover(&snapshot(), &BTreeSet::new(), &mut runtime);
        if scenario == "lost" {
            assert_eq!(result.unwrap().unwrap().active_version, "one");
            assert_eq!(runtime.state.geo_version.as_deref(), Some("one"));
        } else {
            assert!(result.is_err());
            assert!(manager.blocked);
        }
    }
}

#[cfg(unix)]
#[test]
fn symlinked_root_and_dangling_writer_lock_are_rejected() {
    let fixture = Fixture::new();
    let root = fixture.0.join("geo");
    fs::create_dir(&root).unwrap();
    let alias = fixture.0.join("alias");
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    assert!(matches!(
        GeoManager::open(&alias),
        Err(Error(ErrorCode::PermissionDenied))
    ));
    let escaped = fixture.0.join("escaped");
    std::os::unix::fs::symlink(&escaped, root.join("writer.lock")).unwrap();
    assert!(GeoManager::open(&root).is_err());
    assert!(!escaped.exists());
}
