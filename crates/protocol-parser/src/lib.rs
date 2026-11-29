mod canonical;
mod subscription;
mod validate;

use std::num::NonZeroU64;

use core_ir::{CredentialId, SecretRef, Snapshot, ValidatedChange};
pub use plugin_sdk::StagingSecretStore;
use zeroize::Zeroizing;

use validate::{ParsedBatch, parse_batch};

pub use subscription::{
    SubscriptionFetchLimits, SubscriptionFetcher, prepare_subscription,
    prepare_subscription_with_limits, resolve_subscription_redirect, valid_subscription_url,
};
pub use validate::{
    normalize_node_credential, reality_public_key_decode, reality_public_key_encode,
    reality_short_id_decode,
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
    matched_nodes: Vec<core_ir::NodeId>,
    present_existing_nodes: Vec<core_ir::NodeId>,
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

    pub fn matched_nodes(&self) -> &[core_ir::NodeId] {
        &self.matched_nodes
    }

    pub fn present_existing_nodes(&self) -> &[core_ir::NodeId] {
        &self.present_existing_nodes
    }

    pub fn staged_refs(&self) -> &[core_ir::SecretRef] {
        &self.staged
    }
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

/// Derive a vault-specific identity for a pair of MASQUE Basic credentials.
pub fn masque_credential_id<S: StagingSecretStore>(
    store: &S,
    user: &str,
    pass: &str,
) -> Result<CredentialId, ParseError> {
    if user.contains(':') {
        return Err(ParseError::InvalidField("masque-user"));
    }
    let user_len =
        u32::try_from(user.len()).map_err(|_| ParseError::InvalidField("masque-user"))?;
    let pass_len =
        u32::try_from(pass.len()).map_err(|_| ParseError::InvalidField("masque-pass"))?;
    const DOMAIN: &[u8] = b"pcryoxy/masque-basic/v1";
    let capacity = DOMAIN
        .len()
        .checked_add(8)
        .and_then(|length| length.checked_add(user.len()))
        .and_then(|length| length.checked_add(pass.len()))
        .ok_or(ParseError::Storage)?;
    let mut encoded = Zeroizing::new(Vec::new());
    encoded
        .try_reserve_exact(capacity)
        .map_err(|_| ParseError::Storage)?;
    encoded.extend_from_slice(DOMAIN);
    encoded.extend_from_slice(&user_len.to_be_bytes());
    encoded.extend_from_slice(user.as_bytes());
    encoded.extend_from_slice(&pass_len.to_be_bytes());
    encoded.extend_from_slice(pass.as_bytes());
    store
        .credential_id(&encoded)
        .map_err(|_| ParseError::Storage)
}

/// Stage both MASQUE Basic credentials; cancel them if the enclosing operation fails.
pub fn prepare_masque_credentials<S: StagingSecretStore>(
    store: &mut S,
    user: &str,
    pass: &str,
) -> Result<PreparedMasqueCredentials, ParseError> {
    let credential_id = masque_credential_id(store, user, pass)?;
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

pub fn prepare_import<S: StagingSecretStore>(
    current: &Snapshot,
    input: &[u8],
    store: &mut S,
    policy: BatchPolicy,
) -> Result<PreparedImport, ParseError> {
    let candidates = parse_batch(input, policy)?;
    stage_and_validate(current, candidates, store)
}

pub fn valid_remark_filter(pattern: &str) -> bool {
    pattern.len() <= 256
        && !pattern
            .chars()
            .any(|ch| ch.is_control() || r"\.^$*+?()[]{}".contains(ch))
        && (pattern.is_empty() || pattern.split('|').all(|part| !part.is_empty()))
}

pub fn prepare_filtered_subscription<S: StagingSecretStore>(
    current: &Snapshot,
    input: &[u8],
    store: &mut S,
    pattern: &str,
    mode: plugin_sdk::public_dto::SubscriptionFilterMode,
) -> Result<PreparedImport, ParseError> {
    prepare_subscription_batch(current, input, store, pattern, mode, false)
}

pub fn prepare_subscription_refresh<S: StagingSecretStore>(
    current: &Snapshot,
    input: &[u8],
    store: &mut S,
    pattern: &str,
    mode: plugin_sdk::public_dto::SubscriptionFilterMode,
) -> Result<PreparedImport, ParseError> {
    prepare_subscription_batch(current, input, store, pattern, mode, true)
}

fn prepare_subscription_batch<S: StagingSecretStore>(
    current: &Snapshot,
    input: &[u8],
    store: &mut S,
    pattern: &str,
    mode: plugin_sdk::public_dto::SubscriptionFilterMode,
    allow_empty: bool,
) -> Result<PreparedImport, ParseError> {
    use plugin_sdk::public_dto::SubscriptionFilterMode;

    if !valid_remark_filter(pattern) {
        return Err(ParseError::InvalidField("remark-filter"));
    }
    if input.len() > MAX_INPUT_BYTES {
        return Err(ParseError::InputTooLarge);
    }
    let mut batch = if allow_empty && input.iter().all(u8::is_ascii_whitespace) {
        validate::ParsedBatch {
            candidates: Vec::new(),
            errors: Vec::new(),
        }
    } else {
        parse_batch(input, BatchPolicy::ValidOnly)?
    };
    let mut present_existing_nodes = Vec::new();
    for candidate in &batch.candidates {
        let credential_id = store
            .credential_id(&candidate.credential)
            .map_err(|_| ParseError::Storage)?;
        let fingerprint = canonical::fingerprint_for(candidate, candidate.port, &credential_id)?;
        if let Some(node) = current
            .nodes
            .iter()
            .find(|node| node.fingerprint == fingerprint)
        {
            present_existing_nodes.push(node.id);
        }
    }
    if !pattern.is_empty() {
        batch.candidates.retain(|candidate| {
            let label = candidate.display_name.as_deref().unwrap_or("");
            let matches = pattern.split('|').any(|part| label.contains(part));
            let keep = match mode {
                SubscriptionFilterMode::Exclude => !matches,
                SubscriptionFilterMode::Include => matches,
            };
            if !keep {
                batch.errors.push(LineError {
                    line: candidate.line,
                    code: "filtered",
                    hint: None,
                });
            }
            keep
        });
        if batch.candidates.is_empty() && !allow_empty {
            return Err(ParseError::BatchRejected(batch.errors));
        }
    }
    let mut prepared = stage_and_validate(current, batch, store)?;
    prepared.present_existing_nodes = present_existing_nodes;
    Ok(prepared)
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
        Ok((change, matched_nodes)) => Ok(PreparedImport {
            change,
            staged,
            skipped: parsed.errors,
            matched_nodes,
            present_existing_nodes: Vec::new(),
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
