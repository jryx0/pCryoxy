use core_ir::{Action, NodeId, ValidatedChange, ValidatedSnapshot};

pub struct VersionStamp {
    pub instance_id: String,
    pub epoch: u64,
    pub config_revision: u64,
}

pub enum ApplyEffect {
    Applied,
    Unchanged,
    RolledBack,
}

pub struct ApplyReceipt {
    pub stamp: VersionStamp,
    pub effect: ApplyEffect,
}

pub enum ReloadMode {
    Append,
    Replace,
}

pub struct RoutePlan {
    mode: ReloadMode,
    snapshot: ValidatedSnapshot,
    dns_target: Option<Option<Action>>,
}

pub struct OutboundDelta {
    snapshot: ValidatedSnapshot,
    upsert: Vec<OutboundSpec>,
    remove_tags: Vec<String>,
}

pub struct OutboundSpec {
    node_id: NodeId,
    tag: String,
}

impl RoutePlan {
    pub fn from_change(change: &ValidatedChange, mode: ReloadMode) -> Self {
        Self {
            mode,
            snapshot: change.snapshot().clone(),
            dns_target: None,
        }
    }

    pub fn mode(&self) -> &ReloadMode {
        &self.mode
    }

    pub fn snapshot(&self) -> &ValidatedSnapshot {
        &self.snapshot
    }

    pub fn with_dns_target(mut self, target: Option<Action>) -> Self {
        self.dns_target = Some(target);
        self
    }

    pub fn dns_target(&self) -> Option<Option<Action>> {
        self.dns_target
    }
}

impl OutboundDelta {
    pub fn from_change(change: &ValidatedChange) -> Self {
        let nodes = &change.snapshot().as_snapshot().nodes;
        let mut upsert = Vec::new();
        let mut remove_tags = Vec::new();
        for id in &change.affected().nodes {
            let tag = format!("pool/node/{}", id.0);
            if nodes.iter().any(|node| node.id == *id) {
                upsert.push(OutboundSpec { node_id: *id, tag });
            } else {
                remove_tags.push(tag);
            }
        }
        Self {
            snapshot: change.snapshot().clone(),
            upsert,
            remove_tags,
        }
    }

    pub fn snapshot(&self) -> &ValidatedSnapshot {
        &self.snapshot
    }

    /// Desired changed nodes; existing tags must be reconciled, not blindly added.
    pub fn upsert(&self) -> &[OutboundSpec] {
        &self.upsert
    }

    pub fn remove_tags(&self) -> &[String] {
        &self.remove_tags
    }
}

impl OutboundSpec {
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ir::{
        CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, LinkOptions, Node,
        NodeState, ParsedChange, Protocol, ProtocolOptions, SecretRef, Security, SecurityOptions,
        Snapshot, Transport, TransportOptions, validate_change,
    };
    use std::num::NonZeroU64;

    #[test]
    fn delta_preserves_validated_desired_state_for_add_update_and_remove() {
        let endpoint = Endpoint::new("example.invalid", 443).unwrap();
        let credential_id = CredentialId::from_bytes([1; 32]);
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: Protocol::Trojan,
            address: endpoint.address(),
            port: endpoint.port().get(),
            credential_id: credential_id.as_bytes(),
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        let node = Node {
            id: NodeId(9),
            display_name: DisplayName::new("before").unwrap(),
            endpoint,
            protocol: Protocol::Trojan,
            options: ProtocolOptions::Trojan,
            credentials: SecretRef::from_stored(1),
            credential_id,
            fingerprint,
            link: LinkOptions {
                transport: Transport::Raw,
                security: Security::None,
                sni: None,
                path_or_service_name: None,
                transport_options: TransportOptions::Raw,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        };
        let snapshot = |revision, nodes| Snapshot {
            revision: NonZeroU64::new(revision).unwrap(),
            nodes,
            groups: vec![],
            rules: vec![],
        };
        let empty = snapshot(1, vec![]);
        let present = snapshot(2, vec![node.clone()]);
        let change = validate_change(&empty, ParsedChange::Replace(present.clone()))
            .unwrap_or_else(|_| panic!("valid addition"));
        let delta = OutboundDelta::from_change(&change);
        assert_eq!(delta.upsert().len(), 1);
        assert_eq!(delta.upsert()[0].tag(), "pool/node/9");
        assert_eq!(delta.snapshot().as_snapshot().nodes.len(), 1);

        let mut updated_node = node;
        updated_node.display_name = DisplayName::new("after").unwrap();
        let updated = snapshot(3, vec![updated_node]);
        let change = validate_change(&present, ParsedChange::Replace(updated.clone()))
            .unwrap_or_else(|_| panic!("valid update"));
        let delta = OutboundDelta::from_change(&change);
        assert_eq!(delta.upsert().len(), 1);
        assert!(delta.remove_tags().is_empty());
        assert_eq!(
            delta.snapshot().as_snapshot().nodes[0]
                .display_name
                .as_str(),
            "after"
        );
        assert_eq!(
            RoutePlan::from_change(&change, ReloadMode::Replace)
                .snapshot()
                .as_snapshot()
                .revision
                .get(),
            3
        );

        let change = validate_change(&updated, ParsedChange::Replace(snapshot(4, vec![])))
            .unwrap_or_else(|_| panic!("valid removal"));
        let delta = OutboundDelta::from_change(&change);
        assert!(delta.upsert().is_empty());
        assert_eq!(delta.remove_tags(), ["pool/node/9"]);
    }
}
