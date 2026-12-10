//! GUI-independent M2 runtime coordinator.

mod backup;
mod confirmation;
mod events;
mod host;
pub(crate) mod log_store;
mod persistence;
#[cfg(any(windows, target_os = "linux"))]
mod recovery;
mod relay;
mod secret_store;
mod system_proxy;

#[cfg(windows)]
mod windows;

pub use confirmation::{ConfirmationBackend, ConfirmationPrompt};
pub use events::EventReceiver;
pub use host::{
    BlockingTracker, CompletedProbeBatch, CompletedTrafficTick, ConfirmationCompletion,
    DownloadedSubscription, HostConfig, PendingSubscriptionDownload, PreparedConfirmation,
    PreparedProbeBatch, PreparedTrafficTick, RuntimeHost, SharedHost,
    SubscriptionDownloadCompletion, TrafficSample,
};
pub use persistence::{
    HostPaths, PersistedState, RuntimeHostStorageError, decode_pointer, write_pointer,
};
#[cfg(any(windows, target_os = "linux"))]
pub use recovery::{HeadlessHost, open_daemon, open_headless};
pub use relay::{CONNECTION_LOG_CAPACITY, ConnectionLog, ConnectionRelay};
pub use secret_store::SharedSecretStore;
pub use system_proxy::{ProxySettings, ProxySettingsValue, SystemProxyBackend, SystemProxyError};

#[cfg(windows)]
pub use confirmation::WindowsMessageBoxConfirmation;
#[cfg(windows)]
pub use system_proxy::WindowsRegistryProxy;
#[cfg(windows)]
pub use windows::{WindowsRuntimeHost, open_windows};
