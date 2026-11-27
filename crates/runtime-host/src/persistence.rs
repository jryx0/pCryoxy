use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_ir::SecretRef;
use plugin_sdk::public_dto::ConnectionMode;
use secure_store::VaultVersion;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::system_proxy::ProxySettings;

const POINTER_NAME: &str = "state.pointer.json";
const POINTER_TEMP: &str = "state.pointer.pending";
const SNAPSHOT_DIR: &str = "snapshots";
const TICKET_DIR: &str = "import-tickets";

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
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSubscription {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub interval_seconds: u32,
    pub last_refresh_at: Option<String>,
    pub node_count: u32,
    pub url_ref: u64,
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
    pub subscriptions: Vec<PersistedSubscription>,
    pub proxy_recovery: Option<ProxySettings>,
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
            subscriptions: self.subscriptions.clone(),
            proxy_recovery: self.proxy_recovery.clone(),
        }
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
        SecretRef(self.probe_username_ref)
    }

    pub fn probe_password(&self) -> SecretRef {
        SecretRef(self.probe_password_ref)
    }
}

pub fn initialize_paths(paths: &HostPaths) -> Result<(), RuntimeHostStorageError> {
    fs::create_dir_all(&paths.root).map_err(|_| RuntimeHostStorageError::Io)?;
    fs::create_dir_all(paths.root.join(SNAPSHOT_DIR)).map_err(|_| RuntimeHostStorageError::Io)?;
    fs::create_dir_all(paths.ticket_dir()).map_err(|_| RuntimeHostStorageError::Io)?;
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn load_pointer(paths: &HostPaths) -> Result<Option<PersistedState>, RuntimeHostStorageError> {
    let bytes = match fs::read(paths.root.join(POINTER_NAME)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RuntimeHostStorageError::Io),
    };
    let state = decode_pointer(&bytes)?;
    if state.schema_version != 1 {
        return Err(RuntimeHostStorageError::Invalid);
    }
    Ok(Some(state))
}

pub fn decode_pointer(bytes: &[u8]) -> Result<PersistedState, RuntimeHostStorageError> {
    serde_json::from_slice(bytes).map_err(|_| RuntimeHostStorageError::Invalid)
}

pub fn write_pointer(
    paths: &HostPaths,
    state: &PersistedState,
) -> Result<(), RuntimeHostStorageError> {
    initialize_paths(paths)?;
    let encoded = serde_json::to_vec(state).map_err(|_| RuntimeHostStorageError::Invalid)?;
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
