use engine_scheduler::{Http204Prober, MonotonicClock, Scheduler};
use plugin_xray::config::{BuildContext, RuntimePlatform, SchedulingInput};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use secure_store::Vault;
use secure_store::windows::Windows;
use zeroize::Zeroizing;

use crate::confirmation::ConfirmationBackend;
use crate::host::{
    HostConfig, RuntimeHost, choose_probe_port, core_inbound_configuration, core_outbound_defaults,
};
use crate::persistence::{PersistedState, initialize_paths, load_pointer};
use crate::recovery::{initialize_state, restore_state};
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
    if let Some(state) = load_pointer(&config.paths).map_err(|_| "host-pointer-load")? {
        let backend = Windows::open(&config.paths.vault).map_err(|_| "vault-open")?;
        return restore_state(config, state, backend, false);
    }

    let backend = if config.paths.vault.join("key-id").exists() {
        Windows::open(&config.paths.vault).map_err(|_| "vault-open")?
    } else {
        Windows::initialize(&config.paths.vault).map_err(|_| "vault-initialize")?
    };
    initialize_state(config, backend)
}
