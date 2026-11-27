use std::fmt::Write as _;
use std::net::Ipv4Addr;

use core_ir::{Snapshot, StoredSnapshot, validate_snapshot};
use engine_scheduler::{Http204Prober, MonotonicClock, Scheduler};
use plugin_sdk::public_dto::ConnectionMode;
use plugin_xray::config::{
    BuildContext, InboundProtocol, InboundSpec, RuntimePlatform, SchedulingInput,
};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use secure_store::Vault;
use secure_store::windows::Windows;
use zeroize::Zeroizing;

use crate::confirmation::ConfirmationBackend;
use crate::host::{HostConfig, RuntimeHost};
use crate::persistence::{
    PersistedState, initialize_paths, load_pointer, read_snapshot, vault_version_string,
    write_pointer, write_snapshot,
};
use crate::secret_store::SharedSecretStore;
use crate::system_proxy::SystemProxyBackend;

pub type WindowsRuntimeHost<B, K> =
    RuntimeHost<XrayCoreAdapter<SharedSecretStore<Vault>>, Vault, B, K>;

pub fn open_windows<B, K>(
    config: HostConfig,
    proxy: std::sync::Arc<B>,
    confirmation: std::sync::Arc<K>,
) -> Result<WindowsRuntimeHost<B, K>, &'static str>
where
    B: SystemProxyBackend,
    K: ConfirmationBackend,
{
    initialize_paths(&config.paths).map_err(|_| "host-storage-initialize")?;
    let (store, snapshot, state) = load_or_initialize(&config)?;
    let shared = SharedSecretStore::new(store);
    let mut options = AdapterOptions::new(config.core_path.clone());
    options.asset_dir = config.core_path.parent().map(ToOwned::to_owned);
    options.rpc_deadline = std::time::Duration::from_secs(5);
    options.startup_deadline = std::time::Duration::from_secs(20);
    let context = BuildContext {
        platform: RuntimePlatform::Windows,
        inbounds: vec![
            InboundSpec {
                tag: "user-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(config.socks_port),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
            },
            InboundSpec {
                tag: "probe-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(config.probe_port),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: true,
                probe_credentials: Some((state.probe_username(), state.probe_password())),
            },
        ],
        probe: None,
        geo_labels: Default::default(),
        scheduling: SchedulingInput::default(),
    };
    let adapter = XrayCoreAdapter::new(options, context, shared.clone());
    let scheduler = Scheduler::new(
        adapter,
        std::sync::Arc::new(Http204Prober::new()),
        std::sync::Arc::new(MonotonicClock::default()),
        Zeroizing::new(config.probe_url.clone()),
    );
    let mut host = RuntimeHost::new(
        config,
        shared,
        scheduler,
        snapshot,
        state,
        proxy,
        confirmation,
    );
    let _ = host.recover_proxy();
    Ok(host)
}

fn load_or_initialize(
    config: &HostConfig,
) -> Result<(Vault, core_ir::ValidatedSnapshot, PersistedState), &'static str> {
    if let Some(state) = load_pointer(&config.paths).map_err(|_| "host-pointer-load")? {
        if state.schema_version != 1 {
            return Err("host-pointer-version");
        }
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
        schema_version: 1,
        config_revision: 1,
        snapshot: snapshot_name,
        vault_version: vault_version_string(version),
        probe_username_ref: username.0,
        probe_password_ref: password_ref.0,
        connection_mode: ConnectionMode::LocalProxy,
        probe_url: config.probe_url.clone(),
        subscriptions: Vec::new(),
        proxy_recovery: None,
    };
    write_pointer(&config.paths, &state).map_err(|_| "pointer-write")?;
    Ok((vault, snapshot, state))
}
