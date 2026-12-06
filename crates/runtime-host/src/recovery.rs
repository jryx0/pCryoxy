use std::fmt::Write as _;
use std::fs;
use std::sync::Arc;

use core_ir::{Snapshot, StoredSnapshot, ValidatedSnapshot, validate_snapshot};
use engine_scheduler::{Http204Prober, MonotonicClock, Scheduler};
use plugin_sdk::error::CoreError;
use plugin_sdk::public_dto::{ConnectionMode, CoreSettingsDto, ErrorCode};
use plugin_xray::config::{BuildContext, RuntimePlatform, SchedulingInput};
use plugin_xray::supervisor::VerifiedCore;
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use secure_store::{Platform, Vault};
use zeroize::Zeroizing;

use crate::host::{
    BufferedProber, HostConfig, RuntimeHost, choose_probe_port, core_inbound_configuration,
    core_outbound_defaults, validate_active_proxy_state,
};
use crate::persistence::{
    PersistedState, apply_legacy_core_port, initialize_paths, load_pointer, migrate_v1,
    read_snapshot, vault_version_string, write_pointer, write_snapshot,
};
use crate::{ConfirmationBackend, ConnectionRelay, SharedSecretStore, SystemProxyBackend};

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
                if !reference.is_missing() {
                    check(reference)?;
                }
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

pub type OpenedDaemon<B, K> = (HeadlessHost<B, K>, Option<Arc<ConnectionRelay>>);

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_xray_host<B: SystemProxyBackend, K: ConfirmationBackend>(
    mut config: HostConfig,
    vault: Vault,
    snapshot: ValidatedSnapshot,
    state: PersistedState,
    proxy: Arc<B>,
    confirmation: Arc<K>,
    probe_url: String,
    with_core: bool,
) -> Result<OpenedDaemon<B, K>, (&'static str, ErrorCode)> {
    config.socks_port = state.core_settings.primary_port;
    let (inbounds, inbound_options, relay, options, geo_labels) = if with_core {
        config.probe_port = choose_probe_port(&state.core_settings, config.probe_port)
            .map_err(|code| ("probe-port-unavailable", code))?;
        let (mut inbounds, inbound_options) =
            core_inbound_configuration(&state.core_settings, config.probe_port, &state)
                .map_err(|code| ("inbound-configuration", code))?;
        let relay = config
            .connection_relay
            .then(|| ConnectionRelay::new(Some(config.paths.logs_dir())));
        if let Some(relay) = &relay {
            relay
                .rewrite_inbounds(&mut inbounds)
                .map_err(|code| ("relay-port-unavailable", code))?;
        }
        let mut options = AdapterOptions::new(config.core_path.clone());
        options.asset_dir = config.core_path.parent().map(ToOwned::to_owned);
        options.rpc_deadline = std::time::Duration::from_secs(5);
        options.startup_deadline = std::time::Duration::from_secs(20);
        options.access_log = relay
            .as_ref()
            .and_then(|relay| relay.core_access_log())
            .map(ToOwned::to_owned);
        let geo_labels = match options.asset_dir.as_deref() {
            Some(path) => plugin_xray::config::load_geo_labels(path)
                .map_err(|_| ("geo-assets-invalid", ErrorCode::GeoTagMissing))?,
            None => Default::default(),
        };
        (inbounds, inbound_options, relay, options, geo_labels)
    } else {
        config.proxy_enabled = false;
        config.core_path.clear();
        let relay = config
            .connection_relay
            .then(|| ConnectionRelay::new(Some(config.paths.logs_dir())));
        (
            Vec::new(),
            Default::default(),
            relay,
            AdapterOptions::new(config.core_path.clone()),
            Default::default(),
        )
    };
    let shared = SharedSecretStore::new(vault);
    let context = BuildContext {
        platform: if cfg!(windows) {
            RuntimePlatform::Windows
        } else {
            RuntimePlatform::Linux
        },
        allow_lan: with_core && state.core_settings.allow_lan,
        inbound_options,
        outbound_defaults: if with_core {
            core_outbound_defaults(&state.core_settings)
        } else {
            Default::default()
        },
        inbounds,
        probe: None,
        geo_labels,
        scheduling: SchedulingInput::default(),
    };
    let adapter = XrayCoreAdapter::new(options, context, shared.clone());
    let prober = Arc::new(BufferedProber::new());
    let clock = Arc::new(MonotonicClock::default());
    let mut scheduler = if with_core {
        Scheduler::new(
            adapter,
            Arc::clone(&prober) as Arc<dyn engine_scheduler::ProbeTransport>,
            Arc::clone(&clock) as Arc<dyn engine_scheduler::Clock>,
            Zeroizing::new(probe_url),
        )
    } else {
        Scheduler::new(
            adapter,
            Arc::new(Http204Prober::new()),
            Arc::new(MonotonicClock::default()),
            Zeroizing::new(probe_url),
        )
    };
    scheduler
        .set_policy(
            state
                .health_settings
                .policy()
                .map_err(|_| ("health-settings", ErrorCode::DiskMemoryDiverged))?,
        )
        .map_err(|_| ("health-settings", ErrorCode::DiskMemoryDiverged))?;
    let mut host = RuntimeHost::new(
        config,
        shared,
        scheduler,
        snapshot,
        state,
        proxy,
        confirmation,
    );
    if with_core {
        host.attach_probe_runtime(prober, clock);
    }
    if let Some(relay) = &relay {
        host.attach_connection_relay(Arc::clone(relay));
    }
    Ok((host, relay))
}

/// Caller holds the data root's exclusive writer lock until shutdown.
pub fn open_headless<B: SystemProxyBackend, K: ConfirmationBackend>(
    mut config: HostConfig,
    proxy: Arc<B>,
    confirmation: Arc<K>,
) -> Result<HeadlessHost<B, K>, ErrorCode> {
    config.core_path.clear();
    let (host, _) = open_daemon(config, proxy, confirmation)?;
    Ok(host)
}

/// Caller holds the data root's exclusive writer lock until shutdown.
pub fn open_daemon<B: SystemProxyBackend, K: ConfirmationBackend>(
    config: HostConfig,
    proxy: Arc<B>,
    confirmation: Arc<K>,
) -> Result<OpenedDaemon<B, K>, ErrorCode> {
    #[cfg(target_os = "linux")]
    use secure_store::linux::Linux as Backend;
    #[cfg(windows)]
    use secure_store::windows::Windows as Backend;

    let with_core = !config.core_path.as_os_str().is_empty();
    if with_core {
        if !cfg!(windows) {
            return Err(ErrorCode::IncompatibleVersion);
        }
        VerifiedCore::verify(&config.core_path, config.core_path.parent()).map_err(|error| {
            match error {
                CoreError::IncompatibleVersion => ErrorCode::IncompatibleVersion,
                CoreError::VerificationFailed => ErrorCode::IntegrityFailed,
                _ => ErrorCode::CoreUnavailable,
            }
        })?;
    }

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
    let probe_url = state.probe_url.clone();
    let (mut host, relay) = build_xray_host(
        config,
        vault,
        snapshot,
        state,
        proxy,
        confirmation,
        probe_url,
        with_core,
    )
    .map_err(|(_, code)| code)?;
    if with_core {
        host.enable_daemon_core_mode();
    } else {
        host.enable_headless_mode();
    }
    host.recover_proxy()?;
    Ok((host, relay))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfirmationPrompt, HostPaths, ProxySettings, SystemProxyError};
    use core_ir::{
        CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, LinkOptions, Node,
        NodeId, NodeState, Protocol, ProtocolOptions, SecretRef, Security, SecurityOptions,
        Transport, TransportOptions,
    };

    struct NoProxy;

    impl SystemProxyBackend for NoProxy {
        fn read(&self) -> Result<ProxySettings, SystemProxyError> {
            panic!("unexpected proxy read")
        }
        fn write(&self, _: &ProxySettings) -> Result<(), SystemProxyError> {
            panic!("unexpected proxy write")
        }
    }

    struct NoConfirmation;

    impl ConfirmationBackend for NoConfirmation {
        fn confirm(&self, _: ConfirmationPrompt) -> bool {
            panic!("unexpected confirmation")
        }
    }

    struct Fixture(HostPaths);

    impl Drop for Fixture {
        fn drop(&mut self) {
            #[cfg(windows)]
            if let Ok(marker) = fs::read(self.0.vault.join("key-id")) {
                assert_eq!(marker.len(), 16);
                let id: String = marker.iter().map(|byte| format!("{byte:02x}")).collect();
                let cleanup = std::process::Command::new("cmdkey")
                    .arg(format!("/delete:pCryoxy/v1/{id}/master"))
                    .output()
                    .unwrap();
                assert!(
                    cleanup.status.success(),
                    "fixture credential cleanup failed"
                );
            }
            fs::remove_dir_all(&self.0.root).unwrap();
        }
    }

    #[test]
    fn headless_restores_missing_node_credentials_but_rejects_dangling_references() {
        let variable = if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "HOME"
        };
        let root = std::path::PathBuf::from(std::env::var_os(variable).unwrap())
            .join(format!(".pc18-recovery-{}", std::process::id()));
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        }
        #[cfg(windows)]
        fs::create_dir(&root).unwrap();
        let fixture = Fixture(HostPaths::new(root));
        let lock = fs::File::create(fixture.0.root.join(".writer.lock")).unwrap();
        lock.try_lock().unwrap();
        let open = || {
            open_headless(
                HostConfig::windows(fixture.0.clone(), Default::default(), "http://127.0.0.1:9"),
                Arc::new(NoProxy),
                Arc::new(NoConfirmation),
            )
        };
        let host = open().unwrap_or_else(|_| panic!("initialize fixture"));
        let mut snapshot = host.snapshot().as_snapshot().clone();
        drop(host);
        let endpoint = Endpoint::new("fixture.invalid", 443).unwrap();
        let credential_id = CredentialId::from_bytes([1; 32]);
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: Protocol::Trojan,
            address: endpoint.address(),
            port: 443,
            credential_id: credential_id.as_bytes(),
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        snapshot.nodes.push(Node {
            id: NodeId(1),
            display_name: DisplayName::new("without credentials").unwrap(),
            endpoint,
            protocol: Protocol::Trojan,
            options: ProtocolOptions::Trojan,
            credentials: SecretRef::Missing,
            credential_id,
            fingerprint,
            link: LinkOptions {
                transport: Transport::Raw,
                security: Security::None,
                sni: None,
                path_or_service_name: None,
                transport_options: TransportOptions::Raw,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        });
        let mut state = load_pointer(&fixture.0).ok().flatten().unwrap();
        for (revision, reference) in [
            (2, SecretRef::Missing),
            (3, SecretRef::from_stored(u64::MAX)),
        ] {
            snapshot.revision = std::num::NonZeroU64::new(revision).unwrap();
            snapshot.nodes[0].credentials = reference;
            let validated = validate_snapshot(snapshot.clone()).unwrap();
            let encoded = validated.to_stored().encode().unwrap();
            state.snapshot = write_snapshot(&fixture.0, revision, &encoded).ok().unwrap();
            state.config_revision = revision;
            assert!(write_pointer(&fixture.0, &state).is_ok());
            let pointer = fs::read(fixture.0.root.join("state.pointer.json")).unwrap();
            let recovered = open();
            if reference.is_missing() {
                let host = recovered.unwrap_or_else(|_| panic!("missing credentials are valid"));
                assert!(host.snapshot().as_snapshot().nodes[0].has_missing_secrets());
                assert_eq!(host.stamp().config_revision, "2");
            } else {
                assert!(matches!(recovered, Err(ErrorCode::DiskMemoryDiverged)));
            }
            assert_eq!(
                fs::read(fixture.0.root.join("state.pointer.json")).unwrap(),
                pointer
            );
        }
        drop(lock);
    }
}
