use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_ir::{IpCidr, SecretRef};
use engine_scheduler::ProbePolicy;
#[cfg(any(windows, target_os = "linux", test))]
use plugin_sdk::SecretStore;
use plugin_sdk::public_dto::{
    ActiveProxyTarget, ConnectionMode, CoreSettingsDto, RoutingRulesetsDto, SubscriptionFetchMode,
    SubscriptionFilterMode, SubscriptionHeader, TunSettingsDto,
};
use secure_store::VaultVersion;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::system_proxy::ProxySettings;

const POINTER_NAME: &str = "state.pointer.json";
const POINTER_TEMP: &str = "state.pointer.pending";
const SNAPSHOT_DIR: &str = "snapshots";
const TICKET_DIR: &str = "import-tickets";
const LOGS_DIR: &str = "logs";
const RUNTIME_LOG_MAX_BYTES: u64 = 1024 * 1024;
const RUNTIME_LOG_ENTRY_MAX_BYTES: usize = 512;

#[cfg(test)]
thread_local! {
    static FAIL_POINTER_AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_pointer_after_rename() {
    FAIL_POINTER_AFTER_RENAME.set(true);
}

pub fn append_runtime_log(
    paths: &HostPaths,
    entry: &plugin_sdk::public_dto::RuntimeLogEntry,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
    if bytes.len() + 1 > RUNTIME_LOG_ENTRY_MAX_BYTES {
        return Err(std::io::Error::other("runtime log entry too large"));
    }
    bytes.push(b'\n');
    let mut file = open_log_file(&paths.logs_dir(), "runtime.log")?;
    file.try_lock().map_err(std::io::Error::other)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::other("invalid runtime log file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    if metadata.len().saturating_add(bytes.len() as u64) > RUNTIME_LOG_MAX_BYTES {
        file.set_len(0)?;
    }
    file.seek(SeekFrom::End(0))?;
    file.write_all(&bytes)
}

/// Opens (creating when missing) an append-only log file below `dir`,
/// refusing symlinks and reparse points so a planted link cannot redirect
/// writes outside the data directory.
pub(crate) fn open_log_file(dir: &Path, name: &str) -> std::io::Result<File> {
    fs::create_dir_all(dir)?;
    let path = dir.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(std::io::Error::other("invalid log file"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.create(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x0002_0000;
        options.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    options.open(path)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RuntimeHostStorageError {
    Io,
    Invalid,
}

#[derive(Clone)]
pub struct HostPaths {
    pub root: PathBuf,
    pub vault: PathBuf,
}

impl HostPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            vault: root.join("vault"),
            root,
        }
    }

    pub fn snapshot_path(&self, revision: u64) -> PathBuf {
        self.root
            .join(SNAPSHOT_DIR)
            .join(format!("{revision:020}.snapshot"))
    }

    pub fn ticket_dir(&self) -> PathBuf {
        self.root.join(TICKET_DIR)
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join(LOGS_DIR)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSubscription {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub interval_seconds: u32,
    #[serde(default)]
    pub fetch_mode: SubscriptionFetchMode,
    #[serde(default)]
    pub remark_filter: String,
    #[serde(default)]
    pub filter_mode: SubscriptionFilterMode,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub custom_headers: Vec<SubscriptionHeader>,
    #[serde(default = "default_true")]
    pub clear_removed_nodes: bool,
    pub last_refresh_at: Option<String>,
    #[serde(default)]
    pub last_refresh_epoch_ms: Option<u64>,
    pub node_count: u32,
    #[serde(default)]
    pub node_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_ref: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub schema_version: u32,
    pub config_revision: u64,
    pub snapshot: String,
    pub vault_version: String,
    pub probe_username_ref: u64,
    pub probe_password_ref: u64,
    pub connection_mode: ConnectionMode,
    pub probe_url: String,
    #[serde(default)]
    pub health_settings: PersistedHealthSettings,
    #[serde(default)]
    pub core_settings: CoreSettingsDto,
    #[serde(skip)]
    pub legacy_core_settings_missing: bool,
    #[serde(default)]
    pub lan_username_ref: Option<u64>,
    #[serde(default)]
    pub lan_password_ref: Option<u64>,
    #[serde(default)]
    pub tun_settings: TunSettingsDto,
    #[serde(default)]
    pub active_proxy_target: Option<ActiveProxyTarget>,
    #[serde(default)]
    pub default_proxy_rule_id: Option<u64>,
    #[serde(default)]
    pub proxy_rule_ids: Vec<u64>,
    #[serde(default)]
    pub routing_rulesets: Option<RoutingRulesetsDto>,
    pub subscriptions: Vec<PersistedSubscription>,
    pub proxy_recovery: Option<ProxySettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_transition: Option<ProxyTransition>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTransition {
    pub old_port: u16,
    pub new_port: u16,
}

impl Clone for PersistedState {
    fn clone(&self) -> Self {
        Self {
            schema_version: self.schema_version,
            config_revision: self.config_revision,
            snapshot: self.snapshot.clone(),
            vault_version: self.vault_version.clone(),
            probe_username_ref: self.probe_username_ref,
            probe_password_ref: self.probe_password_ref,
            connection_mode: match self.connection_mode {
                ConnectionMode::LocalProxy => ConnectionMode::LocalProxy,
                ConnectionMode::SystemProxy => ConnectionMode::SystemProxy,
                ConnectionMode::Vpn => ConnectionMode::Vpn,
            },
            probe_url: self.probe_url.clone(),
            health_settings: self.health_settings,
            core_settings: self.core_settings.clone(),
            legacy_core_settings_missing: self.legacy_core_settings_missing,
            lan_username_ref: self.lan_username_ref,
            lan_password_ref: self.lan_password_ref,
            tun_settings: self.tun_settings.clone(),
            active_proxy_target: self.active_proxy_target.clone(),
            default_proxy_rule_id: self.default_proxy_rule_id,
            proxy_rule_ids: self.proxy_rule_ids.clone(),
            routing_rulesets: self.routing_rulesets.clone(),
            subscriptions: self.subscriptions.clone(),
            proxy_recovery: self.proxy_recovery.clone(),
            proxy_transition: self.proxy_transition,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedHealthSettings {
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub failures_to_isolate: u8,
    pub successes_to_recover: u8,
}

impl From<ProbePolicy> for PersistedHealthSettings {
    fn from(policy: ProbePolicy) -> Self {
        Self {
            interval_ms: policy.period.as_millis() as u64,
            timeout_ms: policy.timeout.as_millis() as u64,
            concurrency: policy.concurrency,
            failures_to_isolate: policy.failures_to_unhealthy,
            successes_to_recover: policy.successes_to_healthy,
        }
    }
}

impl Default for PersistedHealthSettings {
    fn default() -> Self {
        ProbePolicy::default().into()
    }
}

impl PersistedHealthSettings {
    pub fn policy(self) -> Result<ProbePolicy, RuntimeHostStorageError> {
        let policy = ProbePolicy {
            period: Duration::from_millis(self.interval_ms),
            timeout: Duration::from_millis(self.timeout_ms),
            concurrency: self.concurrency,
            failures_to_unhealthy: self.failures_to_isolate,
            successes_to_healthy: self.successes_to_recover,
        };
        if !policy.is_valid() {
            return Err(RuntimeHostStorageError::Invalid);
        }
        Ok(policy)
    }
}

impl PersistedState {
    pub fn vault_version(&self) -> Result<VaultVersion, RuntimeHostStorageError> {
        let bytes = decode_hex(&self.vault_version)?;
        let bytes: [u8; 16] = bytes
            .try_into()
            .map_err(|_| RuntimeHostStorageError::Invalid)?;
        Ok(VaultVersion::from_bytes(bytes))
    }

    pub fn probe_username(&self) -> SecretRef {
        SecretRef::from_stored(self.probe_username_ref)
    }

    pub fn probe_password(&self) -> SecretRef {
        SecretRef::from_stored(self.probe_password_ref)
    }
}

pub fn initialize_paths(paths: &HostPaths) -> Result<(), RuntimeHostStorageError> {
    fs::create_dir_all(&paths.root).map_err(|_| RuntimeHostStorageError::Io)?;
    fs::create_dir_all(paths.root.join(SNAPSHOT_DIR)).map_err(|_| RuntimeHostStorageError::Io)?;
    fs::create_dir_all(paths.ticket_dir()).map_err(|_| RuntimeHostStorageError::Io)?;
    fs::create_dir_all(paths.logs_dir()).map_err(|_| RuntimeHostStorageError::Io)?;
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn load_pointer(paths: &HostPaths) -> Result<Option<PersistedState>, RuntimeHostStorageError> {
    let bytes = match fs::read(paths.root.join(POINTER_NAME)) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RuntimeHostStorageError::Io),
    };
    let state = decode_pointer(&bytes)?;
    if !matches!(state.schema_version, 1 | 2)
        || state
            .subscriptions
            .iter()
            .any(|item| match state.schema_version {
                1 => item.url_ref.is_none() || item.url.is_some(),
                2 => item.url.is_none() || item.url_ref.is_some(),
                _ => true,
            })
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    Ok(Some(state))
}

#[cfg(any(windows, target_os = "linux", test))]
pub fn migrate_v1<S: SecretStore>(
    paths: &HostPaths,
    state: &PersistedState,
    store: &S,
) -> Result<PersistedState, RuntimeHostStorageError> {
    if state.schema_version != 1 {
        return Err(RuntimeHostStorageError::Invalid);
    }
    let mut next = state.clone();
    for subscription in &mut next.subscriptions {
        let reference = subscription
            .url_ref
            .ok_or(RuntimeHostStorageError::Invalid)?;
        let url = store
            .with_secret(SecretRef::from_stored(reference), |bytes| {
                std::str::from_utf8(bytes)
                    .map(str::to_owned)
                    .map_err(|_| RuntimeHostStorageError::Invalid)
            })
            .map_err(|_| RuntimeHostStorageError::Invalid)??;
        subscription.url = Some(url);
        subscription.url_ref = None;
    }
    next.schema_version = 2;
    write_pointer(paths, &next)?;
    Ok(next)
}

pub fn decode_pointer(bytes: &[u8]) -> Result<PersistedState, RuntimeHostStorageError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LegacyFields {
        core_settings: Option<serde::de::IgnoredAny>,
    }

    let fields: LegacyFields =
        serde_json::from_slice(bytes).map_err(|_| RuntimeHostStorageError::Invalid)?;
    let mut state: PersistedState =
        serde_json::from_slice(bytes).map_err(|_| RuntimeHostStorageError::Invalid)?;
    state.legacy_core_settings_missing = fields.core_settings.is_none();
    state.health_settings.policy()?;
    validate_core_settings(&state.core_settings)?;
    if state.lan_username_ref.is_some() != state.lan_password_ref.is_some()
        || state.core_settings.has_lan_auth_password != state.lan_password_ref.is_some()
        || (state.core_settings.lan_auth_enabled && state.lan_password_ref.is_none())
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    if let Some(transition) = state.proxy_transition
        && (state.proxy_recovery.is_none()
            || [transition.old_port, transition.new_port]
                .iter()
                .any(|port| *port == 0 || *port == 10808))
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    validate_tun_settings(&state.tun_settings)?;
    Ok(state)
}

#[cfg(any(windows, target_os = "linux", test))]
pub fn apply_legacy_core_port(
    state: &mut PersistedState,
    port: u16,
) -> Result<(), RuntimeHostStorageError> {
    if state.legacy_core_settings_missing {
        state.core_settings.primary_port = port;
        validate_core_settings(&state.core_settings)?;
        state.legacy_core_settings_missing = false;
    }
    Ok(())
}

pub fn validate_core_settings(settings: &CoreSettingsDto) -> Result<(), RuntimeHostStorageError> {
    if settings.primary_port == 0
        || settings.primary_port == 10808
        || settings.secondary_port == 0
        || settings.secondary_port == 10808
        || settings.lan_port == 0
        || settings.lan_port == 10808
        || (settings.secondary_enabled && settings.secondary_port == settings.primary_port)
        || (settings.lan_port_enabled && !settings.allow_lan)
        || (settings.lan_auth_enabled && !settings.lan_port_enabled)
        || (settings.lan_port_enabled && settings.lan_port == settings.primary_port)
        || (settings.lan_port_enabled
            && settings.secondary_enabled
            && settings.lan_port == settings.secondary_port)
        || settings.sniff_dest_override.len() > 3
        || (settings.sniffing_enabled && settings.sniff_dest_override.is_empty())
        || settings
            .sniff_dest_override
            .iter()
            .enumerate()
            .any(|(index, protocol)| settings.sniff_dest_override[..index].contains(protocol))
        || settings.default_fingerprint.as_ref().is_some_and(|value| {
            !matches!(
                value.to_ascii_lowercase().as_str(),
                "" | "chrome"
                    | "firefox"
                    | "safari"
                    | "ios"
                    | "android"
                    | "edge"
                    | "360"
                    | "qq"
                    | "random"
                    | "randomized"
                    | "hellochrome_106_shuffle"
            )
        })
        || settings.default_user_agent.as_ref().is_some_and(|value| {
            value.len() > 256 || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        })
        || !(1..=64).contains(&settings.mux_concurrency)
        || !(1..=1024).contains(&settings.mux_xudp_concurrency)
        || !plugin_xray::config::validate_dns_settings(&settings.dns)
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    Ok(())
}

pub fn validate_tun_settings(settings: &TunSettingsDto) -> Result<(), RuntimeHostStorageError> {
    if !(576..=9000).contains(&settings.mtu)
        || (settings.enable_ipv6 && settings.mtu < 1280)
        || settings.route_exclude_cidrs.len() > 256
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    let parse = |value: &str| {
        let (address, prefix) = value
            .split_once('/')
            .ok_or(RuntimeHostStorageError::Invalid)?;
        let address: std::net::IpAddr = address
            .parse()
            .map_err(|_| RuntimeHostStorageError::Invalid)?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| RuntimeHostStorageError::Invalid)?;
        IpCidr::new(address, prefix).map_err(|_| RuntimeHostStorageError::Invalid)
    };
    for cidr in &settings.route_exclude_cidrs {
        parse(cidr)?;
    }
    if let Some(cidr) = &settings.ipv4_cidr
        && !parse(cidr)?.network().is_ipv4()
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    if let Some(cidr) = &settings.ipv6_cidr
        && !parse(cidr)?.network().is_ipv6()
    {
        return Err(RuntimeHostStorageError::Invalid);
    }
    Ok(())
}

pub fn write_pointer(
    paths: &HostPaths,
    state: &PersistedState,
) -> Result<(), RuntimeHostStorageError> {
    initialize_paths(paths)?;
    let encoded =
        Zeroizing::new(serde_json::to_vec(state).map_err(|_| RuntimeHostStorageError::Invalid)?);
    let temporary = paths.root.join(POINTER_TEMP);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)
        .map_err(|_| RuntimeHostStorageError::Io)?;
    file.write_all(&encoded)
        .and_then(|()| file.sync_all())
        .map_err(|_| RuntimeHostStorageError::Io)?;
    drop(file);
    fs::rename(&temporary, paths.root.join(POINTER_NAME))
        .map_err(|_| RuntimeHostStorageError::Io)?;
    #[cfg(test)]
    if FAIL_POINTER_AFTER_RENAME.replace(false) {
        return Err(RuntimeHostStorageError::Io);
    }
    sync_directory(&paths.root)
}

pub fn write_snapshot(
    paths: &HostPaths,
    revision: u64,
    bytes: &[u8],
) -> Result<String, RuntimeHostStorageError> {
    if bytes.is_empty() {
        return Err(RuntimeHostStorageError::Invalid);
    }
    initialize_paths(paths)?;
    let name = format!("{revision:020}.snapshot");
    let final_path = paths.root.join(SNAPSHOT_DIR).join(&name);
    let temporary = final_path.with_extension("pending");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)
        .map_err(|_| RuntimeHostStorageError::Io)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| RuntimeHostStorageError::Io)?;
    drop(file);
    fs::rename(&temporary, &final_path).map_err(|_| RuntimeHostStorageError::Io)?;
    sync_directory(final_path.parent().unwrap_or_else(|| Path::new("")))?;
    Ok(name)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn read_snapshot(
    paths: &HostPaths,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, RuntimeHostStorageError> {
    if !name.ends_with(".snapshot") || name.contains('/') || name.contains('\\') {
        return Err(RuntimeHostStorageError::Invalid);
    }
    let file = File::open(paths.root.join(SNAPSHOT_DIR).join(name))
        .map_err(|_| RuntimeHostStorageError::Io)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RuntimeHostStorageError::Io)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(RuntimeHostStorageError::Invalid);
    }
    Ok(bytes)
}

pub fn vault_version_string(version: VaultVersion) -> String {
    version
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, RuntimeHostStorageError> {
    if value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RuntimeHostStorageError::Invalid);
    }
    let nibble = |value: u8| match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    };
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            Ok(
                nibble(pair[0]).ok_or(RuntimeHostStorageError::Invalid)? << 4
                    | nibble(pair[1]).ok_or(RuntimeHostStorageError::Invalid)?,
            )
        })
        .collect()
}

fn sync_directory(path: &Path) -> Result<(), RuntimeHostStorageError> {
    #[cfg(unix)]
    {
        File::open(path)
            .and_then(|file| file.sync_all())
            .map_err(|_| RuntimeHostStorageError::Io)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

pub const STAGED_IMPORT_TTL: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_defaults_reject_control_characters_and_oversized_values() {
        let mut settings = CoreSettingsDto::default();
        for value in ["agent\r\nX-Injected: value".to_owned(), "x".repeat(257)] {
            settings.default_user_agent = Some(value);
            assert!(validate_core_settings(&settings).is_err());
        }
        settings.default_user_agent = Some("fixture-agent/1.0".to_owned());
        for value in [
            "chrome\n".to_owned(),
            "x".repeat(65),
            "invalid".to_owned(),
            "unsafe".to_owned(),
        ] {
            settings.default_fingerprint = Some(value);
            assert!(validate_core_settings(&settings).is_err());
        }
        settings.default_fingerprint = Some("HelloChrome_106_Shuffle".to_owned());
        assert!(validate_core_settings(&settings).is_ok());
        settings.mux_concurrency = 0;
        assert!(validate_core_settings(&settings).is_err());
        settings.mux_concurrency = 65;
        assert!(validate_core_settings(&settings).is_err());
        settings.mux_concurrency = 64;
        settings.mux_xudp_concurrency = 1025;
        assert!(validate_core_settings(&settings).is_err());
        settings.mux_xudp_concurrency = 1024;
        assert!(validate_core_settings(&settings).is_ok());
    }

    fn temp_paths(label: &str) -> HostPaths {
        HostPaths::new(std::env::temp_dir().join(format!(
            "pc14a-storage-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    #[test]
    fn snapshot_names_cannot_escape_the_snapshot_directory() {
        let paths = temp_paths("traversal");
        assert!(initialize_paths(&paths).is_ok());
        assert!(matches!(
            read_snapshot(&paths, "../secret"),
            Err(RuntimeHostStorageError::Invalid)
        ));
    }

    #[test]
    fn snapshot_storage_round_trips_bytes() {
        let paths = temp_paths("roundtrip");
        let name = write_snapshot(&paths, 7, b"snapshot").ok().unwrap();
        let bytes = read_snapshot(&paths, &name).ok().unwrap();
        assert_eq!(bytes.as_slice(), b"snapshot");
    }
}
