mod canonical;
mod subscription;
mod validate;

use std::num::NonZeroU64;

use core_ir::{CredentialId, SecretRef, Snapshot, ValidatedChange};
use plugin_sdk::SecretStore;
use secure_store::Vault;
use zeroize::Zeroizing;

use validate::{ParsedBatch, parse_batch};

pub use subscription::{
    SubscriptionFetchLimits, SubscriptionFetcher, prepare_subscription,
    prepare_subscription_with_limits,
};

pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
pub const MAX_BATCH_ENTRIES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchPolicy {
    Atomic,
    ValidOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    InputTooLarge,
    EmptyInput,
    TooManyEntries,
    UnsupportedScheme,
    InvalidEncoding,
    InvalidJson,
    MissingField(&'static str),
    InvalidField(&'static str),
    UnsupportedCapability(&'static str),
    BatchRejected(Vec<LineError>),
    SubscriptionFetch,
    SubscriptionFetchLimits,
    RevisionOverflow,
    Storage,
    StagingCleanup,
    Validation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineError {
    pub line: usize,
    pub code: &'static str,
    pub hint: Option<&'static str>,
}

pub struct PreparedImport {
    change: ValidatedChange,
    staged: Vec<core_ir::SecretRef>,
    skipped: Vec<LineError>,
}

impl PreparedImport {
    pub fn change(&self) -> &ValidatedChange {
        &self.change
    }

    pub fn into_change(self) -> ValidatedChange {
        self.change
    }

    pub const fn staged_count(&self) -> usize {
        self.staged.len()
    }

    pub fn skipped_lines(&self) -> &[LineError] {
        &self.skipped
    }
}

pub trait StagingSecretStore: SecretStore {
    fn credential_id(&self, value: &[u8]) -> Result<core_ir::CredentialId, Self::Error>;
    fn delete_staged(&mut self, id: core_ir::SecretRef) -> Result<(), Self::Error>;
}

pub struct PreparedMasqueCredentials {
    user: SecretRef,
    pass: SecretRef,
    credential_id: CredentialId,
}

impl PreparedMasqueCredentials {
    pub const fn user(&self) -> SecretRef {
        self.user
    }

    pub const fn pass(&self) -> SecretRef {
        self.pass
    }

    pub const fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }
}

/// Stage both MASQUE Basic credentials; cancel them if the enclosing operation fails.
pub fn prepare_masque_credentials<S: StagingSecretStore>(
    store: &mut S,
    user: &str,
    pass: &str,
) -> Result<PreparedMasqueCredentials, ParseError> {
    if user.contains(':') {
        return Err(ParseError::InvalidField("masque-user"));
    }
    let user_len =
        u32::try_from(user.len()).map_err(|_| ParseError::InvalidField("masque-user"))?;
    let pass_len =
        u32::try_from(pass.len()).map_err(|_| ParseError::InvalidField("masque-pass"))?;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded.extend_from_slice(b"pcryoxy/masque-basic/v1");
    encoded.extend_from_slice(&user_len.to_be_bytes());
    encoded.extend_from_slice(user.as_bytes());
    encoded.extend_from_slice(&pass_len.to_be_bytes());
    encoded.extend_from_slice(pass.as_bytes());
    let credential_id = store
        .credential_id(&encoded)
        .map_err(|_| ParseError::Storage)?;
    let user_ref = store
        .put(user.as_bytes())
        .map_err(|_| ParseError::Storage)?;
    let pass_ref = match store.put(pass.as_bytes()) {
        Ok(id) => id,
        Err(_) => {
            store
                .delete_staged(user_ref)
                .map_err(|_| ParseError::StagingCleanup)?;
            return Err(ParseError::Storage);
        }
    };
    Ok(PreparedMasqueCredentials {
        user: user_ref,
        pass: pass_ref,
        credential_id,
    })
}

/// Delete both staged credentials if the enclosing operation is cancelled.
pub fn cancel_masque_credentials<S: StagingSecretStore>(
    prepared: PreparedMasqueCredentials,
    store: &mut S,
) -> Result<(), ParseError> {
    let user_deleted = store.delete_staged(prepared.user).is_ok();
    let pass_deleted = store.delete_staged(prepared.pass).is_ok();
    if user_deleted && pass_deleted {
        Ok(())
    } else {
        Err(ParseError::StagingCleanup)
    }
}

impl StagingSecretStore for Vault {
    fn credential_id(
        &self,
        value: &[u8],
    ) -> Result<core_ir::CredentialId, secure_store::StoreError> {
        self.credential_id(value)
    }

    fn delete_staged(&mut self, id: core_ir::SecretRef) -> Result<(), secure_store::StoreError> {
        self.delete_staged(id)
    }
}

pub fn prepare_import<S: StagingSecretStore>(
    current: &Snapshot,
    input: &[u8],
    store: &mut S,
    policy: BatchPolicy,
) -> Result<PreparedImport, ParseError> {
    let candidates = parse_batch(input, policy)?;
    stage_and_validate(current, candidates, store)
}

pub fn cancel_import<S: StagingSecretStore>(
    prepared: PreparedImport,
    store: &mut S,
) -> Result<(), ParseError> {
    let mut cleanup_failed = false;
    for id in prepared.staged {
        if store.delete_staged(id).is_err() {
            cleanup_failed = true;
        }
    }
    if cleanup_failed {
        Err(ParseError::StagingCleanup)
    } else {
        Ok(())
    }
}

fn stage_and_validate<S: StagingSecretStore>(
    current: &Snapshot,
    parsed: ParsedBatch,
    store: &mut S,
) -> Result<PreparedImport, ParseError> {
    let revision = current
        .revision
        .get()
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(ParseError::RevisionOverflow)?;
    let mut staged = Vec::new();
    let result =
        canonical::build_snapshot(current, parsed.candidates, store, revision, &mut staged);
    match result {
        Ok(change) => Ok(PreparedImport {
            change,
            staged,
            skipped: parsed.errors,
        }),
        Err(error) => {
            let mut cleanup_failed = false;
            for id in staged {
                if store.delete_staged(id).is_err() {
                    cleanup_failed = true;
                }
            }
            Err(if cleanup_failed {
                ParseError::StagingCleanup
            } else {
                error
            })
        }
    }
}
