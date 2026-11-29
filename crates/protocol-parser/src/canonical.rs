use std::num::NonZeroU64;

use core_ir::{
    CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, Node, NodeId, NodeState,
    ParsedChange, SecretRef, Snapshot, ValidatedChange, validate_change,
};

use crate::validate::Candidate;
use crate::{ParseError, StagingSecretStore};

pub(crate) fn build_snapshot<S: StagingSecretStore>(
    current: &Snapshot,
    candidates: Vec<Candidate>,
    store: &mut S,
    revision: NonZeroU64,
    staged: &mut Vec<SecretRef>,
) -> Result<(ValidatedChange, Vec<NodeId>), ParseError> {
    let mut nodes = current.nodes.clone();
    let mut matched = Vec::new();
    for candidate in candidates {
        let credential_id = store
            .credential_id(&candidate.credential)
            .map_err(|_| ParseError::Storage)?;
        let credentials = store
            .put(&candidate.credential)
            .map_err(|_| ParseError::Storage)?;
        staged.push(credentials);

        let endpoint = Endpoint::new(candidate.address.clone(), candidate.port)
            .map_err(|_| ParseError::InvalidField("endpoint"))?;
        let fingerprint = fingerprint_for(&candidate, endpoint.port().get(), &credential_id)?;
        if let Some(existing) = nodes.iter().find(|node| node.fingerprint == fingerprint) {
            if existing_non_display_matches(
                existing,
                &candidate,
                endpoint.address(),
                endpoint.port().get(),
                &credential_id,
            ) {
                store
                    .delete_staged(credentials)
                    .map_err(|_| ParseError::StagingCleanup)?;
                staged.pop();
                if !matched.contains(&existing.id) {
                    matched.push(existing.id);
                }
                continue;
            }
            return Err(ParseError::BatchRejected(vec![crate::LineError {
                line: candidate.line,
                code: "fingerprint_conflict",
                hint: None,
            }]));
        }

        let id = next_node_id(&nodes, fingerprint.as_bytes())?;
        matched.push(id);
        let display_name = match candidate.display_name {
            Some(name) => {
                DisplayName::new(name).map_err(|_| ParseError::InvalidField("display-name"))?
            }
            None => display_name(fingerprint.as_bytes())?,
        };
        nodes.push(Node {
            id,
            display_name,
            endpoint,
            protocol: candidate.protocol,
            options: candidate.protocol_options,
            credentials,
            credential_id,
            link: candidate.link,
            fingerprint,
            state: NodeState::Unknown,
        });
    }

    let candidate = Snapshot {
        revision,
        nodes,
        groups: current.groups.clone(),
        rules: current.rules.clone(),
    };
    let change = validate_change(current, ParsedChange::Replace(candidate))
        .map_err(|_| ParseError::Validation)?;
    Ok((change, matched))
}

pub(crate) fn fingerprint_for(
    candidate: &Candidate,
    port: u16,
    credential_id: &CredentialId,
) -> Result<Fingerprint, ParseError> {
    Fingerprint::compute(&CanonicalNodeKey {
        protocol: candidate.protocol,
        address: &candidate.address,
        port,
        credential_id: credential_id.as_bytes(),
        transport: candidate.link.transport,
        security: candidate.link.security,
        sni: candidate.link.sni.as_deref(),
        path_or_service_name: candidate.link.path_or_service_name.as_deref(),
    })
    .map_err(|_| ParseError::InvalidField("canonical-key"))
}

fn existing_non_display_matches(
    existing: &Node,
    candidate: &Candidate,
    address: &str,
    port: u16,
    credential_id: &CredentialId,
) -> bool {
    existing.endpoint.address() == address
        && existing.endpoint.port().get() == port
        && existing.protocol == candidate.protocol
        && existing.options == candidate.protocol_options
        && existing.credential_id == *credential_id
        && existing.link == candidate.link
}

fn next_node_id(nodes: &[Node], fingerprint: &[u8; 32]) -> Result<NodeId, ParseError> {
    for &bytes in fingerprint.as_chunks::<8>().0 {
        let value = u64::from_be_bytes(bytes);
        if value != 0 && nodes.iter().all(|node| node.id.0 != value) {
            return Ok(NodeId(value));
        }
    }
    Err(ParseError::Validation)
}

fn display_name(fingerprint: &[u8; 32]) -> Result<DisplayName, ParseError> {
    let value = format!(
        "node-{:02x}{:02x}{:02x}{:02x}",
        fingerprint[0], fingerprint[1], fingerprint[2], fingerprint[3]
    );
    DisplayName::new(value).map_err(|_| ParseError::InvalidField("display-name"))
}
