use core_ir::{Snapshot, StoredSnapshot, validate_snapshot};
use engine_scheduler::{Http204Prober, MonotonicClock, Scheduler};
use plugin_sdk::public_dto::ConnectionMode;
use plugin_xray::config::{BuildContext, RuntimePlatform, SchedulingInput};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use secure_store::Vault;
use secure_store::windows::Windows;
use std::fmt::Write as _;
use zeroize::Zeroizing;

use crate::confirmation::ConfirmationBackend;
use crate::host::{
    HostConfig, RuntimeHost, choose_probe_port, core_inbound_configuration, core_outbound_defaults,
    validate_active_proxy_state,
};
use crate::persistence::{
    PersistedState, apply_legacy_core_port, initialize_paths, load_pointer, migrate_v1,
    read_snapshot, vault_version_string, write_pointer, write_snapshot,
};
use crate::relay::ConnectionRelay;
use crate::secret_store::SharedSecretStore;
use crate::system_proxy::SystemProxyBackend;

pub type WindowsRuntimeHost<B, K> =
    RuntimeHost<XrayCoreAdapter<SharedSecretStore<Vault>>, Vault, B, K>;

pub fn open_windows<B, K>(
    mut config: HostConfig,
    proxy: std::sync::Arc<B>,
    confirmation: std::sync::Arc<K>,
) -> Result<WindowsRuntimeHost<B, K>, &'static str>
where
    B: SystemProxyBackend,
    K: ConfirmationBackend,
{
    initialize_paths(&config.paths).map_err(|_| "host-storage-initialize")?;
    let (store, snapshot, state) = load_or_initialize(&config)?;
    config.socks_port = state.core_settings.primary_port;
    config.probe_port = choose_probe_port(&state.core_settings, config.probe_port)
        .map_err(|_| "probe-port-unavailable")?;
    let (mut inbounds, inbound_options) =
        core_inbound_configuration(&state.core_settings, config.probe_port, &state)
            .map_err(|_| "inbound-configuration")?;
    let relay = config
        .connection_relay
        .then(|| ConnectionRelay::new(Some(config.paths.logs_dir())));
    if let Some(relay) = &relay {
        relay
            .rewrite_inbounds(&mut inbounds)
            .map_err(|_| "relay-port-unavailable")?;
    }
    let shared = SharedSecretStore::new(store);
    let mut options = AdapterOptions::new(config.core_path.clone());
    options.asset_dir = config.core_path.parent().map(ToOwned::to_owned);
    options.rpc_deadline = std::time::Duration::from_secs(5);
    options.startup_deadline = std::time::Duration::from_secs(20);
    options.access_log = relay
        .as_ref()
        .and_then(|relay| relay.core_access_log())
        .map(ToOwned::to_owned);
    let context = BuildContext {
        platform: RuntimePlatform::Windows,
        allow_lan: state.core_settings.allow_lan,
        inbound_options,
        outbound_defaults: core_outbound_defaults(&state.core_settings),
        inbounds,
        probe: None,
        geo_labels: match options.asset_dir.as_deref() {
            Some(path) => {
                plugin_xray::config::load_geo_labels(path).map_err(|_| "geo-assets-invalid")?
            }
            None => Default::default(),
        },
        scheduling: SchedulingInput::default(),
    };
    let adapter = XrayCoreAdapter::new(options, context, shared.clone());
    let mut scheduler = Scheduler::new(
        adapter,
        std::sync::Arc::new(Http204Prober::new()),
        std::sync::Arc::new(MonotonicClock::default()),
        Zeroizing::new(config.probe_url.clone()),
    );
    scheduler
        .set_policy(
            state
                .health_settings
                .policy()
                .map_err(|_| "health-settings")?,
        )
        .map_err(|_| "health-settings")?;
    let mut host = RuntimeHost::new(
        config,
        shared,
        scheduler,
        snapshot,
        state,
        proxy,
        confirmation,
    );
    if let Some(relay) = relay {
        host.attach_connection_relay(relay);
    }
    host.recover_proxy().map_err(|_| "proxy-recovery")?;
    Ok(host)
}

fn load_or_initialize(
    config: &HostConfig,
) -> Result<(Vault, core_ir::ValidatedSnapshot, PersistedState), &'static str> {
    if let Some(mut state) = load_pointer(&config.paths).map_err(|_| "host-pointer-load")? {
        apply_legacy_core_port(&mut state, config.socks_port).map_err(|_| "legacy-core-port")?;
        let backend = Windows::open(&config.paths.vault).map_err(|_| "vault-open")?;
        let vault_version = state.vault_version().map_err(|_| "vault-version")?;
        let vault = Vault::reopen(backend, vault_version).map_err(|_| "vault-reopen")?;
        let bytes = read_snapshot(&config.paths, &state.snapshot).map_err(|_| "snapshot-read")?;
        let stored = StoredSnapshot::decode(&bytes).map_err(|_| "snapshot-decode")?;
        let snapshot = stored
            .restore()
            .and_then(validate_snapshot)
            .map_err(|_| "snapshot-restore")?;
        if snapshot.as_snapshot().revision.get() != state.config_revision {
            return Err("snapshot-pointer-revision");
        }
        let state = if state.schema_version == 1 {
            migrate_v1(&config.paths, &state, &vault).map_err(|_| "host-pointer-migration")?
        } else {
            state
        };
        validate_active_proxy_state(&state, snapshot.as_snapshot())
            .map_err(|_| "active-proxy-target")?;
        return Ok((vault, snapshot, state));
    }

    let backend = if config.paths.vault.join("key-id").exists() {
        Windows::open(&config.paths.vault).map_err(|_| "vault-open")?
    } else {
        Windows::initialize(&config.paths.vault).map_err(|_| "vault-initialize")?
    };
    let mut vault = Vault::empty(backend);
    let username = vault.put(b"probe-slot").map_err(|_| "probe-username")?;
    let mut password = Zeroizing::new([0u8; 32]);
    getrandom::fill(password.as_mut()).map_err(|_| "probe-password")?;
    let mut password_hex = Zeroizing::new(String::with_capacity(64));
    for byte in password.iter() {
        let _ = write!(password_hex, "{byte:02x}");
    }
    let password_ref = vault
        .put(password_hex.as_bytes())
        .map_err(|_| "probe-password-store")?;
    let version = vault.commit_staged().map_err(|_| "vault-initial-commit")?;
    let snapshot = validate_snapshot(Snapshot {
        revision: std::num::NonZeroU64::new(1).ok_or("revision")?,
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
        core_settings: plugin_sdk::public_dto::CoreSettingsDto {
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
