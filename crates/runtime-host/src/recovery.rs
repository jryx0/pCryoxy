use std::fmt::Write as _;
use std::fs;
use std::sync::Arc;

use core_ir::{Snapshot, StoredSnapshot, ValidatedSnapshot, validate_snapshot};
use engine_scheduler::{Http204Prober, MonotonicClock, Scheduler};
use plugin_sdk::public_dto::{ConnectionMode, CoreSettingsDto, ErrorCode};
use plugin_xray::config::{BuildContext, RuntimePlatform};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use secure_store::{Platform, Vault};
use zeroize::Zeroizing;

use crate::host::{HostConfig, RuntimeHost, validate_active_proxy_state};
use crate::persistence::{
    PersistedState, apply_legacy_core_port, initialize_paths, load_pointer, migrate_v1,
    read_snapshot, vault_version_string, write_pointer, write_snapshot,
};
use crate::{ConfirmationBackend, SharedSecretStore, SystemProxyBackend};

type Recovered = (Vault, ValidatedSnapshot, PersistedState);

pub type HeadlessHost<B, K> = RuntimeHost<XrayCoreAdapter<SharedSecretStore<Vault>>, Vault, B, K>;

pub(crate) fn restore_state(
    config: &HostConfig,
    mut state: PersistedState,
    backend: impl Into<Platform>,
    check_references: bool,
) -> Result<Recovered, &'static str> {
    apply_legacy_core_port(&mut state, config.socks_port).map_err(|_| "legacy-core-port")?;
    let version = state.vault_version().map_err(|_| "vault-version")?;
    let vault = Vault::reopen(backend, version).map_err(|_| "vault-reopen")?;
    let bytes = read_snapshot(&config.paths, &state.snapshot).map_err(|_| "snapshot-read")?;
    let snapshot = StoredSnapshot::decode(&bytes)
        .map_err(|_| "snapshot-decode")?
        .restore()
        .and_then(validate_snapshot)
        .map_err(|_| "snapshot-restore")?;
    if snapshot.as_snapshot().revision.get() != state.config_revision {
        return Err("snapshot-pointer-revision");
    }
    if check_references {
        let check = |reference| {
            vault
                .with_secret(reference, |_| ())
                .map_err(|_| "vault-reference")
        };
        check(state.probe_username())?;
        check(state.probe_password())?;
        for id in [state.lan_username_ref, state.lan_password_ref]
            .into_iter()
            .flatten()
        {
            check(core_ir::SecretRef::from_stored(id))?;
        }
        for node in &snapshot.as_snapshot().nodes {
            node.try_remap_secret_refs(|reference| {
                check(reference)?;
                Ok::<_, &'static str>(reference)
            })?;
        }
    }
    validate_active_proxy_state(&state, snapshot.as_snapshot())
        .map_err(|_| "active-proxy-target")?;
    if state.schema_version == 1 {
        state = migrate_v1(&config.paths, &state, &vault).map_err(|_| "host-pointer-migration")?;
    }
    Ok((vault, snapshot, state))
}

pub(crate) fn initialize_state(
    config: &HostConfig,
    backend: impl Into<Platform>,
) -> Result<Recovered, &'static str> {
    let mut vault = Vault::empty(backend);
    let username = vault.put(b"probe-slot").map_err(|_| "probe-username")?;
    let mut password = Zeroizing::new([0u8; 32]);
    getrandom::fill(password.as_mut()).map_err(|_| "probe-password")?;
    let mut password_hex = Zeroizing::new(String::with_capacity(64));
    for byte in password.iter() {
        write!(password_hex, "{byte:02x}").map_err(|_| "probe-password-encode")?;
    }
    let password_ref = vault
        .put(password_hex.as_bytes())
        .map_err(|_| "probe-password-store")?;
    let version = vault.commit_staged().map_err(|_| "vault-initial-commit")?;
    let snapshot = validate_snapshot(Snapshot {
        revision: std::num::NonZeroU64::MIN,
        nodes: Vec::new(),
        groups: Vec::new(),
        rules: Vec::new(),
    })
    .map_err(|_| "initial-snapshot")?;
    let encoded = snapshot
        .to_stored()
        .encode()
        .map_err(|_| "snapshot-encode")?;
    let snapshot_name = write_snapshot(&config.paths, 1, &encoded).map_err(|_| "snapshot-write")?;
    let state = PersistedState {
        schema_version: 2,
        config_revision: 1,
        snapshot: snapshot_name,
        vault_version: vault_version_string(version),
        probe_username_ref: username.stored(),
        probe_password_ref: password_ref.stored(),
        connection_mode: ConnectionMode::LocalProxy,
        probe_url: config.probe_url.clone(),
        health_settings: Default::default(),
        core_settings: CoreSettingsDto {
            primary_port: config.socks_port,
            ..Default::default()
        },
        legacy_core_settings_missing: false,
        lan_username_ref: None,
        lan_password_ref: None,
        tun_settings: Default::default(),
        active_proxy_target: None,
        default_proxy_rule_id: None,
        proxy_rule_ids: Vec::new(),
        routing_rulesets: None,
        subscriptions: Vec::new(),
        proxy_recovery: None,
        proxy_transition: None,
    };
    write_pointer(&config.paths, &state).map_err(|_| "pointer-write")?;
    Ok((vault, snapshot, state))
}

/// Caller holds the data root's exclusive writer lock until shutdown.
pub fn open_headless<B: SystemProxyBackend, K: ConfirmationBackend>(
    mut config: HostConfig,
    proxy: Arc<B>,
    confirmation: Arc<K>,
) -> Result<HeadlessHost<B, K>, ErrorCode> {
    #[cfg(target_os = "linux")]
    use secure_store::linux::Linux as Backend;
    #[cfg(windows)]
    use secure_store::windows::Windows as Backend;

    // Refuse storage links before either recovery or initialization touches them.
    let paths = &config.paths;
    for name in [
        "state.pointer.json",
        "state.pointer.pending",
        "vault",
        "snapshots",
        "logs",
        "import-tickets",
    ] {
        check_storage_entry(&paths.root.join(name), true)?;
    }

    let (vault, snapshot, state) = match load_pointer(paths)
        .map_err(|_| ErrorCode::DiskMemoryDiverged)?
    {
        Some(state) => {
            if !state.snapshot.ends_with(".snapshot")
                || !state
                    .snapshot
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            check_storage_entry(&paths.root.join("snapshots").join(&state.snapshot), false)?;
            let backend = Backend::open(&paths.vault).map_err(|_| ErrorCode::RepairRequired)?;
            restore_state(&config, state, backend, true).map_err(|stage| {
                eprintln!("pcryoxy-daemon recovery: {stage}");
                ErrorCode::DiskMemoryDiverged
            })?
        }
        None => {
            let mut entries = fs::read_dir(&paths.root).map_err(|_| ErrorCode::PermissionDenied)?;
            if entries.any(|entry| !entry.is_ok_and(|entry| entry.file_name() == ".writer.lock")) {
                return Err(ErrorCode::RepairRequired);
            }
            initialize_paths(paths).map_err(|_| ErrorCode::RepairRequired)?;
            let backend =
                Backend::initialize(&paths.vault).map_err(|_| ErrorCode::RepairRequired)?;
            initialize_state(&config, backend).map_err(|stage| {
                eprintln!("pcryoxy-daemon initialization: {stage}");
                ErrorCode::RepairRequired
            })?
        }
    };
    initialize_paths(paths).map_err(|_| ErrorCode::RepairRequired)?;
    config.socks_port = state.core_settings.primary_port;
    config.proxy_enabled = false;
    config.core_path.clear();
    let shared = SharedSecretStore::new(vault);
    let adapter = XrayCoreAdapter::new(
        AdapterOptions::new(config.core_path.clone()),
        BuildContext {
            platform: if cfg!(windows) {
                RuntimePlatform::Windows
            } else {
                RuntimePlatform::Linux
            },
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: Vec::new(),
            probe: None,
            geo_labels: Default::default(),
            scheduling: Default::default(),
        },
        shared.clone(),
    );
    let mut scheduler = Scheduler::new(
        adapter,
        Arc::new(Http204Prober::new()),
        Arc::new(MonotonicClock::default()),
        Zeroizing::new(state.probe_url.clone()),
    );
    scheduler
        .set_policy(
            state
                .health_settings
                .policy()
                .map_err(|_| ErrorCode::DiskMemoryDiverged)?,
        )
        .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
    let mut host = RuntimeHost::new(
        config,
        shared,
        scheduler,
        snapshot,
        state,
        proxy,
        confirmation,
    );
    host.enable_headless_mode();
    host.recover_proxy()?;
    Ok(host)
}

fn check_storage_entry(path: &std::path::Path, optional: bool) -> Result<(), ErrorCode> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ErrorCode::DiskMemoryDiverged),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(ErrorCode::DiskMemoryDiverged);
        }
    }
    if meta.is_symlink() || !(meta.is_dir() || meta.is_file()) {
        return Err(ErrorCode::DiskMemoryDiverged);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.is_file() && meta.nlink() != 1 {
            return Err(ErrorCode::DiskMemoryDiverged);
        }
    }
    Ok(())
}
