use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

use core_ir::{
    MasqueAuthentication, ProtocolOptions, SecretRef, StoredSnapshot, ValidatedSnapshot,
    validate_snapshot,
};
use plugin_sdk::{SecretStore, StagingSecretStore};
use secure_store::StoreError;
use secure_store::backup::open;
use secure_store::backup::{MAX_BACKUP_SIZE, seal};
use zeroize::Zeroizing;

use crate::persistence::{PersistedState, decode_pointer};

const MAGIC: &[u8; 8] = b"PCFG0001";
const MAX_SECRETS: usize = 100_000;

pub(crate) enum BackupError {
    InvalidInput,
    SecretUnavailable,
    Internal,
    CleanupFailed,
}

pub(crate) struct OpenedBackup<'a> {
    pub state: PersistedState,
    pub snapshot: ValidatedSnapshot,
    pub secrets: BTreeMap<u64, &'a [u8]>,
}

fn references(state: &PersistedState, snapshot: &ValidatedSnapshot) -> Result<BTreeSet<u64>, ()> {
    let mut ids = BTreeSet::new();
    for node in &snapshot.as_snapshot().nodes {
        node.try_remap_secret_refs(|id| {
            if !id.is_missing() {
                ids.insert(id.stored());
            }
            Ok::<_, ()>(id)
        })?;
    }
    ids.extend(
        [state.lan_username_ref, state.lan_password_ref]
            .into_iter()
            .flatten(),
    );
    if ids.contains(&0) || ids.len() > MAX_SECRETS {
        return Err(());
    }
    Ok(ids)
}

fn append(output: &mut Vec<u8>, value: &[u8]) -> Result<(), ()> {
    if output
        .len()
        .checked_add(value.len())
        .is_none_or(|len| len > MAX_BACKUP_SIZE)
    {
        return Err(());
    }
    output.extend_from_slice(value);
    Ok(())
}

fn append_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<(), ()> {
    let len = u32::try_from(value.len()).map_err(|_| ())?;
    append(output, &len.to_be_bytes())?;
    append(output, value)
}

struct BoundedWriter<'a>(&'a mut Vec<u8>);

impl std::io::Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        append(self.0, bytes).map_err(|_| std::io::Error::other("backup too large"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn seal_configuration<S: SecretStore>(
    password: &str,
    state: &PersistedState,
    snapshot: &ValidatedSnapshot,
    store: &S,
) -> Result<Vec<u8>, BackupError> {
    let mut portable = state.clone();
    portable.snapshot.clear();
    portable.vault_version.clear();
    portable.probe_username_ref = 0;
    portable.probe_password_ref = 0;
    portable.proxy_recovery = None;
    portable.proxy_transition = None;
    if portable.schema_version != 2
        || portable.config_revision != snapshot.as_snapshot().revision.get()
        || portable
            .subscriptions
            .iter()
            .any(|item| item.url_ref.is_some() || item.url.is_none())
    {
        return Err(BackupError::InvalidInput);
    }
    let mut metadata = Zeroizing::new(Vec::with_capacity(MAX_BACKUP_SIZE));
    serde_json::to_writer(BoundedWriter(&mut metadata), &portable)
        .map_err(|_| BackupError::InvalidInput)?;
    decode_pointer(&metadata).map_err(|_| BackupError::InvalidInput)?;
    let encoded = snapshot
        .to_stored()
        .encode()
        .map_err(|_| BackupError::Internal)?;
    let references = references(&portable, snapshot).map_err(|_| BackupError::InvalidInput)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(MAX_BACKUP_SIZE));
    append(&mut plaintext, MAGIC).map_err(|_| BackupError::InvalidInput)?;
    append_bytes(&mut plaintext, &metadata).map_err(|_| BackupError::InvalidInput)?;
    append_bytes(&mut plaintext, &encoded).map_err(|_| BackupError::InvalidInput)?;
    append(&mut plaintext, &(references.len() as u32).to_be_bytes())
        .map_err(|_| BackupError::InvalidInput)?;
    for id in references {
        append(&mut plaintext, &id.to_be_bytes()).map_err(|_| BackupError::InvalidInput)?;
        store
            .with_secret(SecretRef::from_stored(id), |secret| {
                append_bytes(&mut plaintext, secret)
            })
            .map_err(|_| BackupError::SecretUnavailable)?
            .map_err(|_| BackupError::InvalidInput)?;
    }
    seal(password, &plaintext).map_err(|error| match error {
        StoreError::TooLarge => BackupError::InvalidInput,
        StoreError::KeyUnavailable => BackupError::SecretUnavailable,
        _ => BackupError::Internal,
    })
}

fn has_inline_mask_secrets(snapshot: &ValidatedSnapshot) -> bool {
    snapshot.as_snapshot().nodes.iter().any(|node| {
        node.link
            .final_mask
            .as_ref()
            .is_some_and(|masks| masks.iter().any(mask_has_inline_secrets))
    })
}

fn mask_has_inline_secrets(mask: &core_ir::FinalMaskOption) -> bool {
    match mask {
        core_ir::FinalMaskOption::Header { .. } | core_ir::FinalMaskOption::TcpXmc { .. } => true,
        core_ir::FinalMaskOption::UdpNoise { items, .. } => {
            items.iter().any(|item| match &item.packet {
                core_ir::NoisePacket::Bytes(_) => true,
                core_ir::NoisePacket::Segments(segments) => segments
                    .iter()
                    .any(|segment| matches!(segment, core_ir::NoiseSegment::Bytes(_))),
                core_ir::NoisePacket::None => false,
            })
        }
        _ => false,
    }
}

pub(crate) fn export_without_credentials(
    state: &PersistedState,
    snapshot: &ValidatedSnapshot,
) -> Result<Vec<u8>, BackupError> {
    if state.schema_version != 2
        || state.config_revision != snapshot.as_snapshot().revision.get()
        || state
            .subscriptions
            .iter()
            .any(|item| item.url_ref.is_some())
    {
        return Err(BackupError::InvalidInput);
    }
    let mut portable = state.clone();
    portable.snapshot.clear();
    portable.vault_version.clear();
    portable.probe_username_ref = 0;
    portable.probe_password_ref = 0;
    portable.probe_url.clear();
    portable.proxy_recovery = None;
    portable.proxy_transition = None;
    portable.lan_username_ref = None;
    portable.lan_password_ref = None;
    if portable.core_settings.lan_auth_enabled {
        portable.core_settings.lan_port_enabled = false;
        portable.core_settings.lan_auth_enabled = false;
    }
    portable.core_settings.has_lan_auth_password = false;
    for subscription in &mut portable.subscriptions {
        subscription.url = Some(String::new());
        subscription.custom_headers.clear();
    }
    let mut redacted = snapshot.as_snapshot().clone();
    for node in &mut redacted.nodes {
        *node = node
            .try_remap_secret_refs(|_| Ok::<_, std::convert::Infallible>(SecretRef::Missing))
            .unwrap_or_else(|never| match never {});
        if let Some(masks) = &mut node.link.final_mask {
            for mask in masks {
                let inline_secret = mask_has_inline_secrets(mask);
                match mask {
                    core_ir::FinalMaskOption::Header { name, .. } => {
                        *mask = core_ir::FinalMaskOption::RedactedHeader {
                            name: std::mem::take(name),
                        };
                    }
                    core_ir::FinalMaskOption::TcpXmc { hostname, .. } => {
                        *mask = core_ir::FinalMaskOption::RedactedTcpXmc {
                            hostname: std::mem::take(hostname),
                        };
                    }
                    core_ir::FinalMaskOption::UdpNoise { reset, .. } if inline_secret => {
                        *mask = core_ir::FinalMaskOption::RedactedUdpNoise { reset: *reset };
                    }
                    _ => {}
                }
            }
        }
    }
    let redacted = validate_snapshot(redacted).map_err(|_| BackupError::InvalidInput)?;
    let mut metadata = Zeroizing::new(Vec::with_capacity(MAX_BACKUP_SIZE));
    serde_json::to_writer(BoundedWriter(&mut metadata), &portable)
        .map_err(|_| BackupError::InvalidInput)?;
    decode_pointer(&metadata).map_err(|_| BackupError::InvalidInput)?;
    let encoded = redacted
        .to_stored()
        .encode()
        .map_err(|_| BackupError::Internal)?;
    let mut output = Zeroizing::new(Vec::with_capacity(MAX_BACKUP_SIZE));
    append(&mut output, MAGIC).map_err(|_| BackupError::InvalidInput)?;
    append_bytes(&mut output, &metadata).map_err(|_| BackupError::InvalidInput)?;
    append_bytes(&mut output, &encoded).map_err(|_| BackupError::InvalidInput)?;
    append(&mut output, &0u32.to_be_bytes()).map_err(|_| BackupError::InvalidInput)?;
    Ok(std::mem::take(&mut *output))
}

pub(crate) fn is_unencrypted_configuration(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

pub(crate) fn prepare_unencrypted_configuration(
    data: &[u8],
    revision: NonZeroU64,
) -> Result<PreparedBackup, BackupError> {
    let opened = parse_configuration(data).map_err(|_| BackupError::InvalidInput)?;
    if !opened.secrets.is_empty()
        || has_inline_mask_secrets(&opened.snapshot)
        || opened
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .any(|node| !node.credentials.is_missing())
        || !opened.state.probe_url.is_empty()
        || opened.state.lan_username_ref.is_some()
        || opened.state.lan_password_ref.is_some()
        || opened.state.subscriptions.iter().any(|item| {
            !item.custom_headers.is_empty() || item.url.as_deref().is_none_or(|url| !url.is_empty())
        })
    {
        return Err(BackupError::InvalidInput);
    }
    let mut snapshot = opened.snapshot.into_snapshot();
    snapshot.revision = revision;
    let snapshot = validate_snapshot(snapshot).map_err(|_| BackupError::InvalidInput)?;
    let mut state = opened.state;
    state.config_revision = revision.get();
    Ok(PreparedBackup {
        state,
        snapshot,
        staged: Vec::new(),
    })
}

pub(crate) fn open_configuration(password: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    open(password, data).map_err(|_| ())
}

pub(crate) fn parse_configuration(data: &[u8]) -> Result<OpenedBackup<'_>, ()> {
    fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8], ()> {
        if count > input.len() {
            return Err(());
        }

        let (part, remaining) = input.split_at(count);
        *input = remaining;
        Ok(part)
    }
    fn take_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ()> {
        let length = u32::from_be_bytes(take(input, 4)?.try_into().map_err(|_| ())?) as usize;
        take(input, length)
    }
    if data.len() > MAX_BACKUP_SIZE {
        return Err(());
    }
    let mut input = data;
    if take(&mut input, MAGIC.len())? != MAGIC {
        return Err(());
    }
    let state = decode_pointer(take_bytes(&mut input)?).map_err(|_| ())?;
    if state.schema_version != 2
        || !state.snapshot.is_empty()
        || !state.vault_version.is_empty()
        || state.probe_username_ref != 0
        || state.probe_password_ref != 0
        || state.proxy_recovery.is_some()
        || state.proxy_transition.is_some()
        || state
            .subscriptions
            .iter()
            .any(|item| item.url_ref.is_some() || item.url.is_none())
    {
        return Err(());
    }
    let snapshot = StoredSnapshot::decode(take_bytes(&mut input)?)
        .and_then(|stored| stored.restore())
        .and_then(validate_snapshot)
        .map_err(|_| ())?;
    if snapshot.as_snapshot().revision.get() != state.config_revision {
        return Err(());
    }
    crate::host::validate_active_proxy_state(&state, snapshot.as_snapshot()).map_err(|_| ())?;
    let count = u32::from_be_bytes(take(&mut input, 4)?.try_into().map_err(|_| ())?) as usize;
    if count > MAX_SECRETS {
        return Err(());
    }
    let mut secrets = BTreeMap::new();
    for _ in 0..count {
        let id = u64::from_be_bytes(take(&mut input, 8)?.try_into().map_err(|_| ())?);
        if id == 0 || secrets.insert(id, take_bytes(&mut input)?).is_some() {
            return Err(());
        }
    }
    if !input.is_empty() || references(&state, &snapshot)? != secrets.keys().copied().collect() {
        return Err(());
    }
    Ok(OpenedBackup {
        state,
        snapshot,
        secrets,
    })
}

pub(crate) struct PreparedBackup {
    pub state: PersistedState,
    pub snapshot: ValidatedSnapshot,
    pub staged: Vec<SecretRef>,
}

pub(crate) fn prepare_configuration<S: StagingSecretStore>(
    password: &str,
    data: &[u8],
    store: &mut S,
    revision: NonZeroU64,
) -> Result<PreparedBackup, BackupError> {
    let plaintext = open_configuration(password, data).map_err(|_| BackupError::InvalidInput)?;
    let opened = parse_configuration(&plaintext).map_err(|_| BackupError::InvalidInput)?;
    let mut snapshot = opened.snapshot.into_snapshot();
    let mut identities = BTreeMap::new();
    for node in &snapshot.nodes {
        if node.credentials.is_missing() {
            identities.insert(node.id, node.credential_id.clone());
            continue;
        }
        let secret = |reference: SecretRef| {
            opened
                .secrets
                .get(&reference.stored())
                .copied()
                .ok_or(BackupError::InvalidInput)
        };
        let identity = match &node.options {
            ProtocolOptions::Masque(options) => match options.authentication {
                MasqueAuthentication::Basic { user, pass } => {
                    if node.credentials != pass {
                        return Err(BackupError::InvalidInput);
                    }
                    let user = std::str::from_utf8(secret(user)?)
                        .map_err(|_| BackupError::InvalidInput)?;
                    let pass = std::str::from_utf8(secret(pass)?)
                        .map_err(|_| BackupError::InvalidInput)?;
                    protocol_parser::masque_credential_id(store, user, pass).map_err(|error| {
                        match error {
                            protocol_parser::ParseError::Storage => BackupError::SecretUnavailable,
                            _ => BackupError::InvalidInput,
                        }
                    })?
                }
                MasqueAuthentication::Legacy => store
                    .credential_id(secret(node.credentials)?)
                    .map_err(|_| BackupError::SecretUnavailable)?,
            },
            ProtocolOptions::WireGuard(options) => {
                if options
                    .config()
                    .is_some_and(|config| config.private_key != node.credentials)
                {
                    return Err(BackupError::InvalidInput);
                }
                store
                    .credential_id(secret(node.credentials)?)
                    .map_err(|_| BackupError::SecretUnavailable)?
            }
            _ => store
                .credential_id(secret(node.credentials)?)
                .map_err(|_| BackupError::SecretUnavailable)?,
        };
        identities.insert(node.id, identity);
    }

    let mut staged = Vec::new();
    let result = (|| {
        let mut remapped = BTreeMap::new();
        for (&old, secret) in &opened.secrets {
            let new = store
                .put(secret)
                .map_err(|_| BackupError::SecretUnavailable)?;
            staged.push(new);
            remapped.insert(old, new);
        }
        for node in &mut snapshot.nodes {
            let identity = identities.remove(&node.id).ok_or(BackupError::Internal)?;
            *node = node
                .try_remap_secret_refs(|id| {
                    if id.is_missing() {
                        return Ok(SecretRef::Missing);
                    }
                    remapped
                        .get(&id.stored())
                        .copied()
                        .ok_or(BackupError::InvalidInput)
                })?
                .with_credential_id(identity)
                .map_err(|_| BackupError::InvalidInput)?;
        }
        snapshot.revision = revision;
        let snapshot = validate_snapshot(snapshot).map_err(|_| BackupError::InvalidInput)?;
        let mut state = opened.state;
        for old in [&mut state.lan_username_ref, &mut state.lan_password_ref]
            .into_iter()
            .flatten()
        {
            *old = remapped.get(old).ok_or(BackupError::InvalidInput)?.stored();
        }
        state.config_revision = revision.get();
        Ok((state, snapshot))
    })();
    match result {
        Ok((state, snapshot)) => Ok(PreparedBackup {
            state,
            snapshot,
            staged,
        }),
        Err(error) => {
            let mut failed = false;
            for id in staged {
                failed |= store.delete_staged(id).is_err();
            }
            Err(if failed {
                BackupError::CleanupFailed
            } else {
                error
            })
        }
    }
}
