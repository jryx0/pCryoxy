//! Local, trusted-backend storage. No secret getter is an IPC contract.
//!
//! `put` stages encrypted entries; `commit_staged` persists an immutable vault
//! version, not an IR transaction. A later single-writer coordinator must publish
//! and recover the IR/vault pair through its own durable pointer. Old versions
//! are never automatically removed. Reopening requires that explicit version.
//! Read-back authentication is not power-loss certification. Platform durability
//! and crash acceptance must be established before an IR coordinator publishes.
//!
//! Secrets are limited to 8 MiB and encoded snapshots to 64 MiB. Local plaintext
//! buffers are zeroized on scope exit, including unwind. This does not erase
//! caller copies, provider/key-schedule copies, swap, or caller panic-hook text.
//! Whitelist projections are opt-in sink inputs, not interception of foreign logs.
//! Control-plane tokens require their own vault path/Android namespace.

#[cfg(target_os = "android")]
pub mod android;
pub mod backup;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod redact;
#[cfg(windows)]
pub mod windows;

#[cfg(any(windows, target_os = "linux"))]
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use core_ir::{CredentialId, SecretRef};
#[cfg(any(windows, target_os = "linux"))]
use hmac::{Hmac, Mac};
use plugin_sdk::public_dto::ErrorCode;
#[cfg(any(windows, target_os = "linux"))]
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

const MAX_SECRET: usize = 8 * 1024 * 1024;
const MAX_VAULT: usize = 64 * 1024 * 1024;
const RECORD_DOMAIN: &[u8] = b"pcryoxy-secret-v1";
const VAULT_DOMAIN: &[u8] = b"pcryoxy-vault-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    PermissionDenied,
    UnsupportedPlatform,
    UnsupportedIdentity,
    KeyUnavailable,
    IntegrityFailed,
    NotFound,
    AlreadyExists,
    TooLarge,
    Io,
    CommitUnknown,
}

impl StoreError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::PermissionDenied => ErrorCode::PermissionDenied,
            Self::UnsupportedPlatform | Self::UnsupportedIdentity => {
                ErrorCode::UnsupportedCapability
            }
            Self::KeyUnavailable | Self::NotFound => ErrorCode::SecretUnavailable,
            Self::IntegrityFailed => ErrorCode::IntegrityFailed,
            Self::TooLarge => ErrorCode::InvalidInput,
            Self::CommitUnknown => ErrorCode::DeadlineUnknown,
            Self::AlreadyExists | Self::Io => ErrorCode::InternalError,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Variants carry no third-party error text, paths, handles or ciphertext.
        write!(f, "{self:?}")
    }
}
impl std::error::Error for StoreError {}

#[cfg(any(windows, target_os = "linux"))]
fn io_error(error: std::io::Error) -> StoreError {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::PermissionDenied => StoreError::PermissionDenied,
        ErrorKind::NotFound => StoreError::NotFound,
        ErrorKind::AlreadyExists => StoreError::AlreadyExists,
        _ => StoreError::Io,
    }
}

trait Backend {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError>;
    fn unseal(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError>;
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, StoreError>;
    fn read_version(&self, version: VaultVersion) -> Result<Vec<u8>, StoreError>;
    fn persist_version(&self, version: VaultVersion, bytes: &[u8]) -> Result<(), StoreError>;
}

/// Opaque local adapter, never a management DTO or secret getter contract.
pub struct Platform(PlatformKind);
enum PlatformKind {
    #[cfg(windows)]
    Windows(windows::Windows),
    #[cfg(target_os = "linux")]
    Linux(linux::Linux),
    #[cfg(target_os = "android")]
    Android(android::Android),
}
#[cfg(windows)]
impl From<windows::Windows> for Platform {
    fn from(value: windows::Windows) -> Self {
        Self(PlatformKind::Windows(value))
    }
}
#[cfg(target_os = "linux")]
impl From<linux::Linux> for Platform {
    fn from(value: linux::Linux) -> Self {
        Self(PlatformKind::Linux(value))
    }
}
#[cfg(target_os = "android")]
impl From<android::Android> for Platform {
    fn from(value: android::Android) -> Self {
        Self(PlatformKind::Android(value))
    }
}
impl Platform {
    fn backend(&self) -> &dyn Backend {
        #[cfg(any(windows, target_os = "linux", target_os = "android"))]
        match &self.0 {
            #[cfg(windows)]
            PlatformKind::Windows(value) => value,
            #[cfg(target_os = "linux")]
            PlatformKind::Linux(value) => value,
            #[cfg(target_os = "android")]
            PlatformKind::Android(value) => value,
        }

        // Only the empty enum itself is uninhabited. A reference still needs a match arm.
        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
        match self.0 {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VaultVersion([u8; 16]);

impl VaultVersion {
    /// For the trusted coordinator's private recovery record, never a public DTO.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
    #[cfg(any(windows, target_os = "linux"))]
    fn name(self) -> String {
        let mut name = String::with_capacity(38);
        for byte in self.0 {
            use std::fmt::Write;
            write!(name, "{byte:02x}").expect("writing to String");
        }
        name.push_str(".vault");
        name
    }
}

pub struct Vault {
    backend: Platform,
    committed: BTreeMap<u64, Vec<u8>>,
    staged: BTreeMap<u64, Vec<u8>>,
    unknown: Option<VaultVersion>,
}

impl Vault {
    /// Starts a new candidate; it does not discover or replace an active version.
    pub fn empty(backend: impl Into<Platform>) -> Self {
        Self {
            backend: backend.into(),
            committed: BTreeMap::new(),
            staged: BTreeMap::new(),
            unknown: None,
        }
    }

    pub fn reopen(backend: impl Into<Platform>, version: VaultVersion) -> Result<Self, StoreError> {
        #[cfg(any(windows, target_os = "linux", target_os = "android"))]
        {
            let backend = backend.into();
            let committed = Self::read_authenticated_version(&backend, version)?;
            Ok(Self {
                backend,
                committed,
                staged: BTreeMap::new(),
                unknown: None,
            })
        }

        #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
        {
            // Converting directly to the empty Platform makes the match itself unreachable.
            fn into_never<T>(value: impl Into<T>, never: fn(T) -> !) -> ! {
                never(value.into())
            }

            let _ = version;
            into_never(backend, |Platform(kind)| match kind {})
        }
    }

    /// Restores a previously published version after a failed coordinated transaction.
    /// The caller must ensure the durable pointer still references that version.
    pub fn restore_version(&mut self, version: VaultVersion) -> Result<(), StoreError> {
        let committed = Self::read_authenticated_version(&self.backend, version)?;
        self.committed = committed;
        self.staged.clear();
        self.unknown = None;
        Ok(())
    }

    /// The caller supplies canonical credential bytes; no URL/syntax normalization.
    pub fn credential_id(&self, value: &[u8]) -> Result<CredentialId, StoreError> {
        if value.len() > MAX_SECRET {
            return Err(StoreError::TooLarge);
        }
        self.backend.backend().credential_id(value)
    }

    fn read_authenticated_version(
        backend: &Platform,
        version: VaultVersion,
    ) -> Result<BTreeMap<u64, Vec<u8>>, StoreError> {
        let bytes = backend.backend().read_version(version)?;
        let decoded = backend.backend().unseal(&bytes, &version_aad(version))?;
        let committed = decode(&decoded)?;
        for (&id, ciphertext) in &committed {
            let _ = backend.backend().unseal(ciphertext, &record_aad(id))?;
        }
        Ok(committed)
    }

    pub fn put(&mut self, value: &[u8]) -> Result<SecretRef, StoreError> {
        if self.unknown.is_some() {
            return Err(StoreError::CommitUnknown);
        }
        if value.len() > MAX_SECRET {
            return Err(StoreError::TooLarge);
        }
        let id = loop {
            let mut bytes = [0u8; 8];
            getrandom::fill(&mut bytes).map_err(|_| StoreError::KeyUnavailable)?;
            let id = u64::from_be_bytes(bytes);
            if id != 0 && !self.committed.contains_key(&id) && !self.staged.contains_key(&id) {
                break id;
            }
        };
        let ciphertext = self.backend.backend().seal(value, &record_aad(id))?;
        self.staged.insert(id, ciphertext);
        Ok(SecretRef::from_stored(id))
    }

    pub fn with_secret<T>(
        &self,
        id: SecretRef,
        f: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, StoreError> {
        let SecretRef::Present(id) = id else {
            return Err(StoreError::NotFound);
        };
        let id = id.get();
        let ciphertext = self
            .staged
            .get(&id)
            .or_else(|| self.committed.get(&id))
            .ok_or(StoreError::NotFound)?;
        let plaintext = self.backend.backend().unseal(ciphertext, &record_aad(id))?;
        Ok(f(&plaintext))
    }

    /// Cancels only this in-memory staging entry, never a committed IR reference.
    pub fn delete_staged(&mut self, id: SecretRef) -> Result<(), StoreError> {
        if self.unknown.is_some() {
            return Err(StoreError::CommitUnknown);
        }
        let SecretRef::Present(id) = id else {
            return Err(StoreError::NotFound);
        };
        self.staged
            .remove(&id.get())
            .map(|_| ())
            .ok_or(StoreError::NotFound)
    }

    pub fn commit_staged(&mut self) -> Result<VaultVersion, StoreError> {
        if self.unknown.is_some() {
            return Err(StoreError::CommitUnknown);
        }
        let mut next = self.committed.clone();
        next.extend(self.staged.iter().map(|(&id, bytes)| (id, bytes.clone())));
        let mut version = [0u8; 16];
        getrandom::fill(&mut version).map_err(|_| StoreError::KeyUnavailable)?;
        let version = VaultVersion(version);
        let encoded = encode(&next)?;
        let ciphertext = self
            .backend
            .backend()
            .seal(&encoded, &version_aad(version))?;
        if let Err(error) = self.backend.backend().persist_version(version, &ciphertext) {
            if error == StoreError::CommitUnknown {
                self.unknown = Some(version);
            }
            return Err(error);
        }
        // Keys can become unavailable between prepare and persistence. Do not
        // report a usable candidate until the persisted version authenticates.
        let verify = (|| {
            let bytes = self.backend.backend().read_version(version)?;
            let decoded = self
                .backend
                .backend()
                .unseal(&bytes, &version_aad(version))?;
            let entries = decode(&decoded)?;
            for (&id, ciphertext) in &entries {
                let _ = self.backend.backend().unseal(ciphertext, &record_aad(id))?;
            }
            Ok::<(), StoreError>(())
        })();
        if verify.is_err() {
            self.unknown = Some(version);
            return Err(StoreError::CommitUnknown);
        }
        self.committed = next;
        self.staged.clear();
        Ok(version)
    }

    /// Reconciliation only; do not retry writes or collect old versions while
    /// this is present. The caller must validate/reopen the recorded candidate.
    pub const fn recovery_candidate(&self) -> Option<VaultVersion> {
        self.unknown
    }
}

impl plugin_sdk::SecretStore for Vault {
    type Error = StoreError;
    fn put(&mut self, value: &[u8]) -> Result<SecretRef, Self::Error> {
        self.put(value)
    }
    fn with_secret<T>(&self, id: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error> {
        self.with_secret(id, f)
    }
}

impl plugin_sdk::StagingSecretStore for Vault {
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
        self.credential_id(value)
    }
    fn delete_staged(&mut self, id: SecretRef) -> Result<(), Self::Error> {
        self.delete_staged(id)
    }
}

fn record_aad(id: u64) -> Vec<u8> {
    [RECORD_DOMAIN, &id.to_be_bytes()].concat()
}
fn version_aad(version: VaultVersion) -> Vec<u8> {
    [VAULT_DOMAIN, &version.0].concat()
}
fn encode(entries: &BTreeMap<u64, Vec<u8>>) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"PCV1");
    bytes.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (&id, ciphertext) in entries {
        if bytes.len().saturating_add(12 + ciphertext.len()) > MAX_VAULT {
            return Err(StoreError::TooLarge);
        }
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        bytes.extend_from_slice(ciphertext);
    }
    Ok(bytes)
}
fn decode(mut bytes: &[u8]) -> Result<BTreeMap<u64, Vec<u8>>, StoreError> {
    fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], StoreError> {
        if bytes.len() < n {
            return Err(StoreError::IntegrityFailed);
        }
        let (head, tail) = bytes.split_at(n);
        *bytes = tail;
        Ok(head)
    }
    if bytes.len() > MAX_VAULT || take(&mut bytes, 4)? != b"PCV1" {
        return Err(StoreError::IntegrityFailed);
    }
    let count = u32::from_be_bytes(take(&mut bytes, 4)?.try_into().unwrap());
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let id = u64::from_be_bytes(take(&mut bytes, 8)?.try_into().unwrap());
        let n = u32::from_be_bytes(take(&mut bytes, 4)?.try_into().unwrap()) as usize;
        if id == 0 || n > MAX_SECRET + 29 || entries.contains_key(&id) {
            return Err(StoreError::IntegrityFailed);
        }
        entries.insert(id, take(&mut bytes, n)?.to_vec());
    }
    if !bytes.is_empty() {
        return Err(StoreError::IntegrityFailed);
    }
    Ok(entries)
}

#[cfg(any(windows, target_os = "linux"))]
fn encrypt(key: &[u8], value: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| StoreError::KeyUnavailable)?;
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| StoreError::KeyUnavailable)?;
    let mut result = Vec::with_capacity(value.len() + 29);
    result.push(1);
    result.extend_from_slice(&nonce);
    result.extend_from_slice(
        &cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: value, aad })
            .map_err(|_| StoreError::IntegrityFailed)?,
    );
    Ok(result)
}
#[cfg(any(windows, target_os = "linux"))]
fn decrypt(key: &[u8], bytes: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if bytes.len() < 29 || bytes[0] != 1 {
        return Err(StoreError::IntegrityFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| StoreError::KeyUnavailable)?;
    cipher
        .decrypt(
            Nonce::from_slice(&bytes[1..13]),
            Payload {
                msg: &bytes[13..],
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| StoreError::IntegrityFailed)
}
#[cfg(any(windows, target_os = "linux"))]
fn keyed_id(key: &[u8], value: &[u8]) -> Result<CredentialId, StoreError> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| StoreError::KeyUnavailable)?;
    mac.update(b"pcryoxy-credential-v1");
    mac.update(&(value.len() as u64).to_be_bytes());
    mac.update(value);
    Ok(CredentialId::from_bytes(mac.finalize().into_bytes().into()))
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests;
#[cfg(all(test, windows))]
#[path = "tests.rs"]
mod tests;
