use plugin_xray::XrayCoreAdapter;
use secure_store::Vault;
use secure_store::windows::Windows;

use crate::confirmation::ConfirmationBackend;
use crate::host::{HostConfig, RuntimeHost};
use crate::persistence::{PersistedState, initialize_paths, load_pointer};
use crate::recovery::{build_xray_host, initialize_state, restore_state};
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
    let probe_url = config.probe_url.clone();
    let (mut host, _) = build_xray_host(
        config,
        store,
        snapshot,
        state,
        proxy,
        confirmation,
        probe_url,
        true,
    )
    .map_err(|(stage, _)| stage)?;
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
