use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU64;

use crate::group::{GroupId, Member, ProxyGroup};
use crate::node::{Fingerprint, InputFieldError, Node, NodeId};
use crate::routing::{Action, RoutingRule, RuleId};

#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: NonZeroU64,
    pub nodes: Vec<Node>,
    pub groups: Vec<ProxyGroup>,
    pub rules: Vec<RoutingRule>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedSnapshot(Snapshot);

impl ValidatedSnapshot {
    pub fn as_snapshot(&self) -> &Snapshot {
        &self.0
    }

    pub fn into_snapshot(self) -> Snapshot {
        self.0
    }
}

pub enum ParsedChange {
    Replace(Snapshot),
}

pub struct ValidatedChange {
    snapshot: ValidatedSnapshot,
    affected: AffectedIds,
}

impl ValidatedChange {
    pub fn snapshot(&self) -> &ValidatedSnapshot {
        &self.snapshot
    }

    pub fn into_snapshot(self) -> ValidatedSnapshot {
        self.snapshot
    }

    pub fn affected(&self) -> &AffectedIds {
        &self.affected
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct AffectedIds {
    pub nodes: Vec<NodeId>,
    pub groups: Vec<GroupId>,
    pub rules: Vec<RuleId>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum InputError {
    InvalidNodeField {
        node_id: NodeId,
        error: InputFieldError,
    },
    DuplicateNodeId(NodeId),
    DuplicateGroupId(GroupId),
    DuplicateRuleId(RuleId),
    MissingNodeReference(NodeId),
    MissingGroupReference(GroupId),
    EmptyGroup(GroupId),
    DuplicateGroupMember {
        group_id: GroupId,
        node_id: NodeId,
    },
    NestedGroupNotSupported {
        group_id: GroupId,
        nested_id: GroupId,
    },
    FingerprintMismatch(NodeId),
    FingerprintConflict {
        existing: NodeId,
        candidate: NodeId,
    },
    ProtocolOptionsMismatch(NodeId),
    TransportOptionsMismatch(NodeId),
    SecurityOptionsMismatch(NodeId),
    RealityShortIdTooLong(NodeId),
    CatchAllNotLast {
        index: usize,
        rule_id: RuleId,
    },
    RevisionNotIncreased,
}

pub fn validate_snapshot(snapshot: Snapshot) -> Result<ValidatedSnapshot, InputError> {
    validate_candidate(&snapshot, None)?;
    Ok(ValidatedSnapshot(snapshot))
}

pub fn validate_change(
    current: &Snapshot,
    change: ParsedChange,
) -> Result<ValidatedChange, InputError> {
    let ParsedChange::Replace(candidate) = change;
    validate_candidate(&candidate, Some(current))?;
    let affected = affected_ids(current, &candidate);
    Ok(ValidatedChange {
        snapshot: ValidatedSnapshot(candidate),
        affected,
    })
}

fn validate_candidate(snapshot: &Snapshot, current: Option<&Snapshot>) -> Result<(), InputError> {
    if current.is_some_and(|existing| snapshot.revision.get() <= existing.revision.get()) {
        return Err(InputError::RevisionNotIncreased);
    }

    let mut node_ids = HashSet::new();
    for node in &snapshot.nodes {
        if !node_ids.insert(node.id) {
            return Err(InputError::DuplicateNodeId(node.id));
        }
        validate_node(node)?;
    }

    for (left_index, left) in snapshot.nodes.iter().enumerate() {
        for right in snapshot.nodes.iter().skip(left_index + 1) {
            if left.fingerprint == right.fingerprint && !left.same_non_display_semantics(right) {
                return Err(InputError::FingerprintConflict {
                    existing: left.id,
                    candidate: right.id,
                });
            }
        }
    }

    if let Some(current) = current {
        validate_fingerprint_conflicts(current, snapshot)?;
    }

    let mut group_ids = HashSet::new();
    for group in &snapshot.groups {
        if !group_ids.insert(group.id) {
            return Err(InputError::DuplicateGroupId(group.id));
        }
        validate_group(group, &node_ids)?;
    }

    let mut rule_ids = HashSet::new();
    for (index, rule) in snapshot.rules.iter().enumerate() {
        if !rule_ids.insert(rule.id) {
            return Err(InputError::DuplicateRuleId(rule.id));
        }
        validate_rule(rule, index, snapshot.rules.len(), &node_ids, &group_ids)?;
    }
    Ok(())
}

fn validate_node(node: &Node) -> Result<(), InputError> {
    if node.protocol != node.options.protocol() {
        return Err(InputError::ProtocolOptionsMismatch(node.id));
    }
    if node.link.transport != node.link.transport_options.transport() {
        return Err(InputError::TransportOptionsMismatch(node.id));
    }
    if node.link.security != node.link.security_options.security() {
        return Err(InputError::SecurityOptionsMismatch(node.id));
    }
    if let crate::node::SecurityOptions::Reality(options) = &node.link.security_options
        && options.short_id.len() > 8
    {
        return Err(InputError::RealityShortIdTooLong(node.id));
    }

    let expected = node
        .expected_fingerprint()
        .map_err(|error| InputError::InvalidNodeField {
            node_id: node.id,
            error,
        })?;
    if expected != node.fingerprint {
        return Err(InputError::FingerprintMismatch(node.id));
    }
    Ok(())
}

fn validate_group(group: &ProxyGroup, node_ids: &HashSet<NodeId>) -> Result<(), InputError> {
    if group.members.is_empty() {
        return Err(InputError::EmptyGroup(group.id));
    }
    let mut members = HashSet::new();
    for member in &group.members {
        match member {
            Member::Node(node_id) => {
                if !node_ids.contains(node_id) {
                    return Err(InputError::MissingNodeReference(*node_id));
                }
                if !members.insert(*node_id) {
                    return Err(InputError::DuplicateGroupMember {
                        group_id: group.id,
                        node_id: *node_id,
                    });
                }
            }
            Member::Group(nested_id) => {
                return Err(InputError::NestedGroupNotSupported {
                    group_id: group.id,
                    nested_id: *nested_id,
                });
            }
        }
    }
    Ok(())
}

fn validate_rule(
    rule: &RoutingRule,
    index: usize,
    rule_count: usize,
    node_ids: &HashSet<NodeId>,
    group_ids: &HashSet<GroupId>,
) -> Result<(), InputError> {
    match rule.action {
        Action::Node(node_id) if !node_ids.contains(&node_id) => {
            return Err(InputError::MissingNodeReference(node_id));
        }
        Action::Group(group_id) if !group_ids.contains(&group_id) => {
            return Err(InputError::MissingGroupReference(group_id));
        }
        _ => {}
    }
    if rule.when.is_empty() && index + 1 != rule_count {
        return Err(InputError::CatchAllNotLast {
            index,
            rule_id: rule.id,
        });
    }
    Ok(())
}

fn validate_fingerprint_conflicts(
    current: &Snapshot,
    candidate: &Snapshot,
) -> Result<(), InputError> {
    let existing: HashMap<&Fingerprint, &Node> = current
        .nodes
        .iter()
        .map(|node| (&node.fingerprint, node))
        .collect();
    for candidate_node in &candidate.nodes {
        if let Some(existing_node) = existing.get(&candidate_node.fingerprint)
            && !existing_node.same_non_display_semantics(candidate_node)
        {
            return Err(InputError::FingerprintConflict {
                existing: existing_node.id,
                candidate: candidate_node.id,
            });
        }
    }
    Ok(())
}

fn affected_ids(current: &Snapshot, candidate: &Snapshot) -> AffectedIds {
    let current_nodes: HashMap<_, _> = current.nodes.iter().map(|node| (node.id, node)).collect();
    let candidate_nodes: HashMap<_, _> =
        candidate.nodes.iter().map(|node| (node.id, node)).collect();
    let current_groups: HashMap<_, _> = current
        .groups
        .iter()
        .map(|group| (group.id, group))
        .collect();
    let candidate_groups: HashMap<_, _> = candidate
        .groups
        .iter()
        .map(|group| (group.id, group))
        .collect();
    let current_rules: HashMap<_, _> = current.rules.iter().map(|rule| (rule.id, rule)).collect();
    let candidate_rules: HashMap<_, _> =
        candidate.rules.iter().map(|rule| (rule.id, rule)).collect();

    let mut nodes = candidate
        .nodes
        .iter()
        .filter(|node| current_nodes.get(&node.id) != Some(node))
        .map(|node| node.id)
        .collect::<Vec<_>>();
    nodes.extend(
        current
            .nodes
            .iter()
            .filter(|node| !candidate_nodes.contains_key(&node.id))
            .map(|node| node.id),
    );

    let mut groups = candidate
        .groups
        .iter()
        .filter(|group| current_groups.get(&group.id) != Some(group))
        .map(|group| group.id)
        .collect::<Vec<_>>();
    groups.extend(
        current
            .groups
            .iter()
            .filter(|group| !candidate_groups.contains_key(&group.id))
            .map(|group| group.id),
    );

    let mut rules = candidate
        .rules
        .iter()
        .filter(|rule| current_rules.get(&rule.id) != Some(rule))
        .map(|rule| rule.id)
        .collect::<Vec<_>>();
    rules.extend(
        current
            .rules
            .iter()
            .filter(|rule| !candidate_rules.contains_key(&rule.id))
            .map(|rule| rule.id),
    );

    AffectedIds {
        nodes,
        groups,
        rules,
    }
}

impl fmt::Debug for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNodeField { node_id, error } => {
                write!(formatter, "InvalidNodeField({:?}, {error:?})", node_id.0)
            }
            Self::DuplicateNodeId(id) => write!(formatter, "DuplicateNodeId({})", id.0),
            Self::DuplicateGroupId(id) => write!(formatter, "DuplicateGroupId({})", id.0),
            Self::DuplicateRuleId(id) => write!(formatter, "DuplicateRuleId({})", id.0),
            Self::MissingNodeReference(id) => write!(formatter, "MissingNodeReference({})", id.0),
            Self::MissingGroupReference(id) => {
                write!(formatter, "MissingGroupReference({})", id.0)
            }
            Self::EmptyGroup(id) => write!(formatter, "EmptyGroup({})", id.0),
            Self::DuplicateGroupMember { group_id, node_id } => write!(
                formatter,
                "DuplicateGroupMember({},{})",
                group_id.0, node_id.0
            ),
            Self::NestedGroupNotSupported {
                group_id,
                nested_id,
            } => write!(
                formatter,
                "NestedGroupNotSupported({},{})",
                group_id.0, nested_id.0
            ),
            Self::FingerprintMismatch(id) => write!(formatter, "FingerprintMismatch({})", id.0),
            Self::FingerprintConflict {
                existing,
                candidate,
            } => write!(
                formatter,
                "FingerprintConflict({},{})",
                existing.0, candidate.0
            ),
            Self::ProtocolOptionsMismatch(id) => {
                write!(formatter, "ProtocolOptionsMismatch({})", id.0)
            }
            Self::TransportOptionsMismatch(id) => {
                write!(formatter, "TransportOptionsMismatch({})", id.0)
            }
            Self::SecurityOptionsMismatch(id) => {
                write!(formatter, "SecurityOptionsMismatch({})", id.0)
            }
            Self::RealityShortIdTooLong(id) => {
                write!(formatter, "RealityShortIdTooLong({})", id.0)
            }
            Self::CatchAllNotLast { index, rule_id } => {
                write!(formatter, "CatchAllNotLast({index},{})", rule_id.0)
            }
            Self::RevisionNotIncreased => formatter.write_str("RevisionNotIncreased"),
        }
    }
}
