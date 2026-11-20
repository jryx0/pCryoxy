use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU64};

use crate::group::{GroupId, Member, ProxyGroup};
use crate::node::{
    CongestionControl, CredentialId, DisplayName, Endpoint, FinalMaskOption, Fingerprint,
    Hysteria2Options, InputFieldError, LinkOptions, MasqueOptions, Node, NodeId, NodeState,
    Protocol, ProtocolOptions, RealityOptions, SecretRef, Security, SecurityOptions,
    ShadowsocksCipher, ShadowsocksOptions, TlsOptions, Transport, TransportOptions,
    VlessEncryption, VlessFlow, VlessOptions, VmessCipher, VmessOptions, WireGuardOptions,
    XHttpMode,
};
use crate::routing::{
    Action, DomainMatch, IpMatch, Network, PortRange, RoutingRule, RuleId, SniffProtocol,
};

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

    pub fn to_stored(&self) -> StoredSnapshot {
        StoredSnapshot::from_validated(self)
    }
}

pub struct StoredSnapshot {
    revision: u64,
    nodes: Vec<StoredNode>,
    groups: Vec<StoredGroup>,
    rules: Vec<StoredRule>,
}

impl StoredSnapshot {
    fn from_validated(snapshot: &ValidatedSnapshot) -> Self {
        Self {
            revision: snapshot.0.revision.get(),
            nodes: snapshot.0.nodes.iter().map(StoredNode::from).collect(),
            groups: snapshot.0.groups.iter().map(StoredGroup::from).collect(),
            rules: snapshot.0.rules.iter().map(StoredRule::from).collect(),
        }
    }

    pub fn restore(&self) -> Result<Snapshot, InputError> {
        let revision = NonZeroU64::new(self.revision).ok_or(InputError::RevisionNotIncreased)?;
        let nodes = self
            .nodes
            .iter()
            .map(StoredNode::restore)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Snapshot {
            revision,
            nodes,
            groups: self.groups.iter().map(StoredGroup::restore).collect(),
            rules: self.rules.iter().map(StoredRule::restore).collect(),
        })
    }
}

struct StoredNode {
    id: u64,
    display_name: String,
    endpoint_address: String,
    endpoint_port: u16,
    protocol: Protocol,
    options: StoredProtocolOptions,
    credentials: u64,
    credential_id: [u8; 32],
    link: StoredLink,
    fingerprint: [u8; 32],
    state: NodeState,
}

impl From<&Node> for StoredNode {
    fn from(node: &Node) -> Self {
        Self {
            id: node.id.0,
            display_name: node.display_name.as_str().to_owned(),
            endpoint_address: node.endpoint.address().to_owned(),
            endpoint_port: node.endpoint.port().get(),
            protocol: node.protocol,
            options: StoredProtocolOptions::from(&node.options),
            credentials: node.credentials.0,
            credential_id: *node.credential_id.as_bytes(),
            link: StoredLink::from(&node.link),
            fingerprint: *node.fingerprint.as_bytes(),
            state: node.state,
        }
    }
}

impl StoredNode {
    fn restore(&self) -> Result<Node, InputError> {
        let node_id = NodeId(self.id);
        let display_name = DisplayName::new(self.display_name.clone())
            .map_err(|error| InputError::InvalidNodeField { node_id, error })?;
        let endpoint = Endpoint::new(self.endpoint_address.clone(), self.endpoint_port)
            .map_err(|error| InputError::InvalidNodeField { node_id, error })?;
        Ok(Node {
            id: node_id,
            display_name,
            endpoint,
            protocol: self.protocol,
            options: self.options.restore(),
            credentials: SecretRef(self.credentials),
            credential_id: CredentialId::from_bytes(self.credential_id),
            link: self.link.restore(),
            fingerprint: Fingerprint::from_bytes(self.fingerprint),
            state: self.state,
        })
    }
}

enum StoredProtocolOptions {
    Vless {
        flow: VlessFlow,
        encryption: StoredVlessEncryption,
    },
    Vmess {
        alter_id: u16,
        cipher: VmessCipher,
    },
    Trojan,
    Shadowsocks {
        cipher: ShadowsocksCipher,
    },
    Hysteria2 {
        congestion_control: CongestionControl,
        hop_interval_seconds: Option<u16>,
    },
    WireGuard {
        peers: Vec<std::net::IpAddr>,
        reserved: Option<[u8; 3]>,
    },
    Masque {
        congestion_control: CongestionControl,
    },
}

impl From<&ProtocolOptions> for StoredProtocolOptions {
    fn from(options: &ProtocolOptions) -> Self {
        match options {
            ProtocolOptions::Vless(options) => Self::Vless {
                flow: options.flow,
                encryption: StoredVlessEncryption::from(&options.encryption),
            },
            ProtocolOptions::Vmess(options) => Self::Vmess {
                alter_id: options.alter_id,
                cipher: options.cipher,
            },
            ProtocolOptions::Trojan => Self::Trojan,
            ProtocolOptions::Shadowsocks(options) => Self::Shadowsocks {
                cipher: options.cipher,
            },
            ProtocolOptions::Hysteria2(options) => Self::Hysteria2 {
                congestion_control: options.congestion_control,
                hop_interval_seconds: options.hop_interval_seconds.map(NonZeroU16::get),
            },
            ProtocolOptions::WireGuard(options) => Self::WireGuard {
                peers: options.peers.clone(),
                reserved: options.reserved,
            },
            ProtocolOptions::Masque(options) => Self::Masque {
                congestion_control: options.congestion_control,
            },
        }
    }
}

impl StoredProtocolOptions {
    fn restore(&self) -> ProtocolOptions {
        match self {
            Self::Vless { flow, encryption } => ProtocolOptions::Vless(VlessOptions {
                flow: *flow,
                encryption: encryption.restore(),
            }),
            Self::Vmess { alter_id, cipher } => ProtocolOptions::Vmess(VmessOptions {
                alter_id: *alter_id,
                cipher: *cipher,
            }),
            Self::Trojan => ProtocolOptions::Trojan,
            Self::Shadowsocks { cipher } => {
                ProtocolOptions::Shadowsocks(ShadowsocksOptions { cipher: *cipher })
            }
            Self::Hysteria2 {
                congestion_control,
                hop_interval_seconds,
            } => ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: *congestion_control,
                hop_interval_seconds: hop_interval_seconds.and_then(NonZeroU16::new),
            }),
            Self::WireGuard { peers, reserved } => ProtocolOptions::WireGuard(WireGuardOptions {
                peers: peers.clone(),
                reserved: *reserved,
            }),
            Self::Masque { congestion_control } => ProtocolOptions::Masque(MasqueOptions {
                congestion_control: *congestion_control,
            }),
        }
    }
}

enum StoredVlessEncryption {
    None,
    Native(String),
}

impl From<&VlessEncryption> for StoredVlessEncryption {
    fn from(encryption: &VlessEncryption) -> Self {
        match encryption {
            VlessEncryption::None => Self::None,
            VlessEncryption::Native(value) => Self::Native(value.clone()),
        }
    }
}

impl StoredVlessEncryption {
    fn restore(&self) -> VlessEncryption {
        match self {
            Self::None => VlessEncryption::None,
            Self::Native(value) => VlessEncryption::Native(value.clone()),
        }
    }
}

struct StoredLink {
    transport: Transport,
    security: Security,
    sni: Option<String>,
    path_or_service_name: Option<String>,
    transport_options: StoredTransportOptions,
    security_options: StoredSecurityOptions,
    final_mask: Option<Vec<StoredFinalMaskOption>>,
}

impl From<&LinkOptions> for StoredLink {
    fn from(link: &LinkOptions) -> Self {
        Self {
            transport: link.transport,
            security: link.security,
            sni: link.sni.clone(),
            path_or_service_name: link.path_or_service_name.clone(),
            transport_options: StoredTransportOptions::from(&link.transport_options),
            security_options: StoredSecurityOptions::from(&link.security_options),
            final_mask: link
                .final_mask
                .as_ref()
                .map(|options| options.iter().map(StoredFinalMaskOption::from).collect()),
        }
    }
}

impl StoredLink {
    fn restore(&self) -> LinkOptions {
        LinkOptions {
            transport: self.transport,
            security: self.security,
            sni: self.sni.clone(),
            path_or_service_name: self.path_or_service_name.clone(),
            transport_options: self.transport_options.restore(),
            security_options: self.security_options.restore(),
            final_mask: self
                .final_mask
                .as_ref()
                .map(|options| options.iter().map(StoredFinalMaskOption::restore).collect()),
        }
    }
}

enum StoredTransportOptions {
    Raw,
    XHttp {
        mode: XHttpMode,
        keep_alive_period_ms: Option<u32>,
    },
    WebSocket {
        max_early_data: u32,
        early_data_header: Option<String>,
    },
    HttpUpgrade,
    Grpc {
        multi_mode: bool,
    },
    Quic,
    Native,
}

impl From<&TransportOptions> for StoredTransportOptions {
    fn from(options: &TransportOptions) -> Self {
        match options {
            TransportOptions::Raw => Self::Raw,
            TransportOptions::XHttp {
                mode,
                keep_alive_period_ms,
            } => Self::XHttp {
                mode: *mode,
                keep_alive_period_ms: *keep_alive_period_ms,
            },
            TransportOptions::WebSocket {
                max_early_data,
                early_data_header,
            } => Self::WebSocket {
                max_early_data: *max_early_data,
                early_data_header: early_data_header.clone(),
            },
            TransportOptions::HttpUpgrade => Self::HttpUpgrade,
            TransportOptions::Grpc { multi_mode } => Self::Grpc {
                multi_mode: *multi_mode,
            },
            TransportOptions::Quic => Self::Quic,
            TransportOptions::Native => Self::Native,
        }
    }
}

impl StoredTransportOptions {
    fn restore(&self) -> TransportOptions {
        match self {
            Self::Raw => TransportOptions::Raw,
            Self::XHttp {
                mode,
                keep_alive_period_ms,
            } => TransportOptions::XHttp {
                mode: *mode,
                keep_alive_period_ms: *keep_alive_period_ms,
            },
            Self::WebSocket {
                max_early_data,
                early_data_header,
            } => TransportOptions::WebSocket {
                max_early_data: *max_early_data,
                early_data_header: early_data_header.clone(),
            },
            Self::HttpUpgrade => TransportOptions::HttpUpgrade,
            Self::Grpc { multi_mode } => TransportOptions::Grpc {
                multi_mode: *multi_mode,
            },
            Self::Quic => TransportOptions::Quic,
            Self::Native => TransportOptions::Native,
        }
    }
}

enum StoredSecurityOptions {
    None,
    Tls {
        alpn: Vec<String>,
        fingerprint: Option<String>,
        allow_insecure: bool,
    },
    Reality {
        public_key: [u8; 32],
        short_id: Vec<u8>,
        spider_x: Option<String>,
    },
}

impl From<&SecurityOptions> for StoredSecurityOptions {
    fn from(options: &SecurityOptions) -> Self {
        match options {
            SecurityOptions::None => Self::None,
            SecurityOptions::Tls(options) => Self::Tls {
                alpn: options.alpn.clone(),
                fingerprint: options.fingerprint.clone(),
                allow_insecure: options.allow_insecure,
            },
            SecurityOptions::Reality(options) => Self::Reality {
                public_key: options.public_key,
                short_id: options.short_id.clone(),
                spider_x: options.spider_x.clone(),
            },
        }
    }
}

impl StoredSecurityOptions {
    fn restore(&self) -> SecurityOptions {
        match self {
            Self::None => SecurityOptions::None,
            Self::Tls {
                alpn,
                fingerprint,
                allow_insecure,
            } => SecurityOptions::Tls(TlsOptions {
                alpn: alpn.clone(),
                fingerprint: fingerprint.clone(),
                allow_insecure: *allow_insecure,
            }),
            Self::Reality {
                public_key,
                short_id,
                spider_x,
            } => SecurityOptions::Reality(RealityOptions {
                public_key: *public_key,
                short_id: short_id.clone(),
                spider_x: spider_x.clone(),
            }),
        }
    }
}

enum StoredFinalMaskOption {
    None,
    Header { name: String, value: String },
}

impl From<&FinalMaskOption> for StoredFinalMaskOption {
    fn from(option: &FinalMaskOption) -> Self {
        match option {
            FinalMaskOption::None => Self::None,
            FinalMaskOption::Header { name, value } => Self::Header {
                name: name.clone(),
                value: value.clone(),
            },
        }
    }
}

impl StoredFinalMaskOption {
    fn restore(&self) -> FinalMaskOption {
        match self {
            Self::None => FinalMaskOption::None,
            Self::Header { name, value } => FinalMaskOption::Header {
                name: name.clone(),
                value: value.clone(),
            },
        }
    }
}

struct StoredGroup {
    id: u64,
    name: String,
    strategy: crate::group::Strategy,
    members: Vec<StoredMember>,
}

impl From<&ProxyGroup> for StoredGroup {
    fn from(group: &ProxyGroup) -> Self {
        Self {
            id: group.id.0,
            name: group.name.clone(),
            strategy: group.strategy.clone(),
            members: group.members.iter().map(StoredMember::from).collect(),
        }
    }
}

impl StoredGroup {
    fn restore(&self) -> ProxyGroup {
        ProxyGroup {
            id: GroupId(self.id),
            name: self.name.clone(),
            strategy: self.strategy.clone(),
            members: self.members.iter().map(StoredMember::restore).collect(),
        }
    }
}

enum StoredMember {
    Node(u64),
    Group(u64),
}

impl From<&Member> for StoredMember {
    fn from(member: &Member) -> Self {
        match member {
            Member::Node(id) => Self::Node(id.0),
            Member::Group(id) => Self::Group(id.0),
        }
    }
}

impl StoredMember {
    fn restore(&self) -> Member {
        match self {
            Self::Node(id) => Member::Node(NodeId(*id)),
            Self::Group(id) => Member::Group(GroupId(*id)),
        }
    }
}

struct StoredRule {
    id: u64,
    enabled: bool,
    domains: Vec<DomainMatch>,
    ips: Vec<IpMatch>,
    ports: Vec<PortRange>,
    networks: Vec<Network>,
    sniff: Vec<SniffProtocol>,
    action: StoredAction,
}

impl From<&RoutingRule> for StoredRule {
    fn from(rule: &RoutingRule) -> Self {
        Self {
            id: rule.id.0,
            enabled: rule.enabled,
            domains: rule.when.domains.clone(),
            ips: rule.when.ips.clone(),
            ports: rule.when.ports.clone(),
            networks: rule.when.networks.clone(),
            sniff: rule.when.sniff.clone(),
            action: StoredAction::from(rule.action),
        }
    }
}

impl StoredRule {
    fn restore(&self) -> RoutingRule {
        RoutingRule {
            id: RuleId(self.id),
            enabled: self.enabled,
            when: crate::routing::Match {
                domains: self.domains.clone(),
                ips: self.ips.clone(),
                ports: self.ports.clone(),
                networks: self.networks.clone(),
                sniff: self.sniff.clone(),
            },
            action: self.action.restore(),
        }
    }
}

enum StoredAction {
    Direct,
    Reject,
    Node(u64),
    Group(u64),
}

impl From<Action> for StoredAction {
    fn from(action: Action) -> Self {
        match action {
            Action::Direct => Self::Direct,
            Action::Reject => Self::Reject,
            Action::Node(id) => Self::Node(id.0),
            Action::Group(id) => Self::Group(id.0),
        }
    }
}

impl StoredAction {
    fn restore(&self) -> Action {
        match self {
            Self::Direct => Action::Direct,
            Self::Reject => Action::Reject,
            Self::Node(id) => Action::Node(NodeId(*id)),
            Self::Group(id) => Action::Group(GroupId(*id)),
        }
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
            if left.fingerprint == right.fingerprint && !same_non_display_semantics(left, right)? {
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
            && !same_non_display_semantics(existing_node, candidate_node)?
        {
            return Err(InputError::FingerprintConflict {
                existing: existing_node.id,
                candidate: candidate_node.id,
            });
        }
    }
    Ok(())
}

fn same_non_display_semantics(left: &Node, right: &Node) -> Result<bool, InputError> {
    left.same_non_display_semantics(right)
        .map_err(|error| InputError::InvalidNodeField {
            node_id: left.id,
            error,
        })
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
    let current_rules: HashMap<_, _> = current
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.id, (index, rule)))
        .collect();
    let candidate_rules: HashMap<_, _> = candidate
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule)| (rule.id, (index, rule)))
        .collect();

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
        .enumerate()
        .filter(|(index, rule)| {
            current_rules
                .get(&rule.id)
                .is_none_or(|(old_index, old_rule)| old_index != index || old_rule != rule)
        })
        .map(|(_, rule)| rule.id)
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
