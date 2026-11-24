use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU64};

use crate::group::{GroupId, Member, ProxyGroup};
use crate::node::{
    CongestionControl, CredentialId, DisplayName, Endpoint, FinalMaskOption, Fingerprint,
    FragmentPackets, Hysteria2Options, InputFieldError, LinkOptions, MaskRange,
    MasqueAuthentication, MasqueOptions, Node, NodeId, NodeState, NoisePacket, NoiseSegment,
    Protocol, ProtocolOptions, RealityOptions, SecretRef, Security, SecurityOptions,
    ShadowsocksCipher, ShadowsocksOptions, SudokuMask, TlsOptions, Transport, TransportOptions,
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
    schema_version: Option<u32>,
    revision: u64,
    nodes: Vec<StoredNode>,
    groups: Vec<StoredGroup>,
    rules: Vec<StoredRule>,
}

impl StoredSnapshot {
    pub const fn schema_version(&self) -> Option<u32> {
        self.schema_version
    }

    fn from_validated(snapshot: &ValidatedSnapshot) -> Self {
        Self {
            schema_version: Some(1),
            revision: snapshot.0.revision.get(),
            nodes: snapshot.0.nodes.iter().map(StoredNode::from).collect(),
            groups: snapshot.0.groups.iter().map(StoredGroup::from).collect(),
            rules: snapshot.0.rules.iter().map(StoredRule::from).collect(),
        }
    }

    pub fn restore(&self) -> Result<Snapshot, InputError> {
        match self.schema_version {
            None | Some(1) => {}
            Some(version) => return Err(InputError::UnsupportedSchemaVersion(version)),
        }
        if self.schema_version.is_none()
            && self.nodes.iter().any(|node| {
                matches!(
                    node.options,
                    StoredProtocolOptions::WireGuardV1(_) | StoredProtocolOptions::MasqueV1(_)
                ) || node.link.final_mask.as_ref().is_some_and(|masks| {
                    masks
                        .iter()
                        .any(|mask| matches!(mask, StoredFinalMaskOption::V1(_)))
                })
            })
        {
            return Err(InputError::InvalidStoredData);
        }
        let revision = NonZeroU64::new(self.revision).ok_or(InputError::RevisionNotIncreased)?;
        let nodes = self
            .nodes
            .iter()
            .map(StoredNode::restore)
            .collect::<Result<Vec<_>, _>>()?;
        let snapshot = Snapshot {
            revision,
            nodes,
            groups: self.groups.iter().map(StoredGroup::restore).collect(),
            rules: self.rules.iter().map(StoredRule::restore).collect(),
        };
        validate_candidate(&snapshot, None)?;
        Ok(snapshot)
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
        if matches!(
            self.options,
            StoredProtocolOptions::Hysteria2 {
                hop_interval_seconds: Some(0),
                ..
            }
        ) {
            return Err(InputError::InvalidStoredData);
        }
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
    WireGuardV1(WireGuardOptions),
    Masque {
        congestion_control: CongestionControl,
    },
    MasqueV1(MasqueOptions),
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
            ProtocolOptions::WireGuard(options) => match options.legacy_peer_ips() {
                Some(peers) => Self::WireGuard {
                    peers: peers.to_vec(),
                    reserved: options.legacy_reserved(),
                },
                None => Self::WireGuardV1(options.clone()),
            },
            ProtocolOptions::Masque(options)
                if matches!(options.authentication, MasqueAuthentication::Legacy) =>
            {
                Self::Masque {
                    congestion_control: options.congestion_control,
                }
            }
            ProtocolOptions::Masque(options) => Self::MasqueV1(options.clone()),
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
            Self::WireGuard { peers, reserved } => {
                ProtocolOptions::WireGuard(WireGuardOptions::from_legacy(peers.clone(), *reserved))
            }
            Self::WireGuardV1(options) => ProtocolOptions::WireGuard(options.clone()),
            Self::Masque { congestion_control } => ProtocolOptions::Masque(MasqueOptions {
                congestion_control: *congestion_control,
                authentication: MasqueAuthentication::Legacy,
                remote_dns: Vec::new(),
            }),
            Self::MasqueV1(options) => ProtocolOptions::Masque(options.clone()),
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
    V1(FinalMaskOption),
}

impl From<&FinalMaskOption> for StoredFinalMaskOption {
    fn from(option: &FinalMaskOption) -> Self {
        match option {
            FinalMaskOption::None => Self::None,
            FinalMaskOption::Header { name, value } => Self::Header {
                name: name.clone(),
                value: value.clone(),
            },
            option => Self::V1(option.clone()),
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
            Self::V1(option) => option.clone(),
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
    UnsupportedSchemaVersion(u32),
    InvalidStoredData,
    InvalidWireGuard(NodeId),
    InvalidMasque(NodeId),
    InvalidFinalMask {
        node_id: NodeId,
        field: &'static str,
        item: Option<usize>,
        length: Option<u64>,
        range: Option<(i32, i32)>,
    },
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

    match &node.options {
        ProtocolOptions::WireGuard(options) => {
            if let Some(config) = options.config() {
                let addresses_valid = (1..=64).contains(&config.addresses.len());
                let peers_valid = (1..=16).contains(&config.peers.len())
                    && config
                        .peers
                        .iter()
                        .all(|peer| (1..=64).contains(&peer.allowed_ips.len()));
                let mtu_valid = config.mtu.is_none_or(|mtu| (1280..=1500).contains(&mtu));
                if !addresses_valid || !peers_valid || !mtu_valid {
                    return Err(InputError::InvalidWireGuard(node.id));
                }
            } else if options.legacy_peer_ips().is_none() {
                return Err(InputError::InvalidWireGuard(node.id));
            }
        }
        ProtocolOptions::Masque(options)
            if options.remote_dns.len() > 8
                || (matches!(options.authentication, MasqueAuthentication::Legacy)
                    && !options.remote_dns.is_empty()) =>
        {
            return Err(InputError::InvalidMasque(node.id));
        }
        _ => {}
    }
    if let Some(masks) = &node.link.final_mask {
        for mask in masks {
            validate_final_mask(mask).map_err(|error| InputError::InvalidFinalMask {
                node_id: node.id,
                field: error.field,
                item: error.item,
                length: error.length,
                range: error.range,
            })?;
        }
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

fn valid_range(range: MaskRange) -> bool {
    range.from <= range.to
}

// Hostname limits are from RFC 1035.
fn valid_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    let value = value.strip_suffix('.').unwrap_or(value);
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn validate_sudoku(mask: &SudokuMask) -> Result<(), &'static str> {
    if mask.padding_min > mask.padding_max || mask.padding_max > 100 {
        return Err("sudoku-padding");
    }
    if let Some(table) = mask.custom_table
        && (table.iter().filter(|&&byte| byte == b'x').count() != 2
            || table.iter().filter(|&&byte| byte == b'p').count() != 2
            || table.iter().filter(|&&byte| byte == b'v').count() != 4)
    {
        return Err("sudoku-custom-table");
    }
    Ok(())
}

struct MaskError {
    field: &'static str,
    item: Option<usize>,
    length: Option<u64>,
    range: Option<(i32, i32)>,
}

impl From<&'static str> for MaskError {
    fn from(field: &'static str) -> Self {
        Self {
            field,
            item: None,
            length: None,
            range: None,
        }
    }
}

// Fixed core 676eaf6: fragment/conn.go:139-143 and common/crypto/crypto.go:13-15.
fn validate_fragment_lengths(lengths: &[MaskRange]) -> Result<(), MaskError> {
    if lengths.is_empty() {
        return Err("fragment-length".into());
    }
    for (index, range) in lengths.iter().enumerate() {
        if range.from < 1 || !valid_range(*range) {
            return Err(MaskError {
                field: "fragment-length",
                item: Some(index + 1),
                length: None,
                range: Some((range.from, range.to)),
            });
        }
    }
    Ok(())
}

fn noise_segments_length(segments: &[NoiseSegment]) -> Option<u64> {
    if segments.is_empty() {
        return None;
    }
    segments.iter().try_fold(0u64, |length, segment| {
        let part = match segment {
            NoiseSegment::Bytes(bytes) if !bytes.is_empty() => bytes.len() as u64,
            NoiseSegment::Bytes(_) => return None,
            NoiseSegment::Random(range)
            | NoiseSegment::RandomAscii(range)
            | NoiseSegment::RandomDigit(range) => {
                if !valid_range(*range) || range.from < 0 {
                    return None;
                }
                range.to as u64
            }
            NoiseSegment::Timestamp | NoiseSegment::Counter => 4,
            NoiseSegment::Nonce => 8,
        };
        length.checked_add(part)
    })
}

fn validate_final_mask(mask: &FinalMaskOption) -> Result<(), MaskError> {
    // Product resource limits are human rulings; passwords are checked when the host resolves SecretRef.
    match mask {
        FinalMaskOption::None | FinalMaskOption::Header { .. } => Ok(()),
        FinalMaskOption::TcpFragment {
            packets,
            length,
            delay,
            max_split,
        } => {
            if matches!(packets, FragmentPackets::Range { from, to } if *from <= 0 || from > to) {
                return Err("fragment-packets".into());
            }
            validate_fragment_lengths(std::slice::from_ref(length))?;
            if !valid_range(*delay) || !valid_range(*max_split) {
                return Err("fragment-range".into());
            }
            Ok(())
        }
        FinalMaskOption::TcpSudoku(mask) | FinalMaskOption::UdpSudoku(mask) => {
            validate_sudoku(mask).map_err(MaskError::from)
        }
        FinalMaskOption::TcpXmc {
            hostname, profiles, ..
        } => {
            if !valid_hostname(hostname) {
                return Err("xmc-hostname".into());
            }
            if !(1..=8).contains(&profiles.len()) {
                return Err("xmc-profiles".into());
            }
            for profile in profiles {
                if !(3..=16).contains(&profile.username.len())
                    || !profile
                        .username
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    || !(1..=8192).contains(&profile.textures_value.len())
                    || !(1..=8192).contains(&profile.textures_signature.len())
                {
                    return Err("xmc-profile".into());
                }
            }
            Ok(())
        }
        FinalMaskOption::UdpMkcpHeader { id, domain } => {
            if *id > 5
                || domain
                    .as_deref()
                    .is_some_and(|value| *id != 0 || !valid_hostname(value))
            {
                return Err("mkcp-header".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpNoise { reset, items } => {
            if !valid_range(*reset) || !(1..=32).contains(&items.len()) {
                return Err("noise-items".into());
            }
            for (index, item) in items.iter().enumerate() {
                let error = |field, length| MaskError {
                    field,
                    item: Some(index + 1),
                    length,
                    range: None,
                };
                if !valid_range(item.rand)
                    || item.rand.from < 0
                    || !valid_range(item.delay)
                    || item.rand_range.is_some_and(|range| {
                        !valid_range(range) || range.from < 0 || range.to > 255
                    })
                {
                    return Err(error("noise-range", None));
                }
                match &item.packet {
                    NoisePacket::None => {
                        let length = item.rand.to as u64;
                        if length > 2048 {
                            return Err(error("noise-rand-length", Some(length)));
                        }
                    }
                    NoisePacket::Bytes(bytes) => {
                        let length = bytes.len() as u64;
                        if length > 2048 || item.rand.to > 0 {
                            return Err(error("noise-packet", Some(length)));
                        }
                    }
                    NoisePacket::Segments(segments) => {
                        let length = noise_segments_length(segments);
                        if item.rand.from != 0
                            || item.rand.to != 0
                            || item.rand_range.is_some()
                            || length.is_none_or(|length| length > 2048)
                        {
                            return Err(error("noise-segments", length));
                        }
                    }
                }
            }
            Ok(())
        }
        FinalMaskOption::UdpSalamanderGecko {
            min_packet_size,
            max_packet_size,
            ..
        } => {
            if *min_packet_size == 0 || min_packet_size > max_packet_size || *max_packet_size > 2048
            {
                return Err("gecko-packet-size".into());
            }
            Ok(())
        }
        FinalMaskOption::UdpMkcpAes128Gcm { .. }
        | FinalMaskOption::UdpMkcpOriginal
        | FinalMaskOption::UdpSalamander { .. } => Ok(()),
    }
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
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "UnsupportedSchemaVersion({version})")
            }

            Self::InvalidStoredData => formatter.write_str("InvalidStoredData"),
            Self::InvalidWireGuard(id) => write!(formatter, "InvalidWireGuard({})", id.0),
            Self::InvalidMasque(id) => write!(formatter, "InvalidMasque({})", id.0),
            Self::InvalidFinalMask {
                node_id,
                field,
                item,
                length,
                range,
            } => {
                write!(
                    formatter,
                    "InvalidFinalMask({},{field},item={item:?},length={length:?},range={range:?})",
                    node_id.0
                )
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::CanonicalNodeKey;

    fn legacy_node(id: u64, options: ProtocolOptions) -> Node {
        let endpoint = Endpoint::new("example.invalid", 443).unwrap();
        let credential_id = CredentialId::from_bytes([id as u8; 32]);
        let protocol = options.protocol();
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol,
            address: endpoint.address(),
            port: endpoint.port().get(),
            credential_id: credential_id.as_bytes(),
            transport: Transport::Native,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        Node {
            id: NodeId(id),
            display_name: DisplayName::new("legacy").unwrap(),
            endpoint,
            protocol,
            options,
            credentials: SecretRef(id),
            credential_id,
            fingerprint,
            link: LinkOptions {
                transport: Transport::Native,
                security: Security::None,
                sni: None,
                path_or_service_name: None,
                transport_options: TransportOptions::Native,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        }
    }

    #[test]
    fn legacy_snapshot_migrates_once_without_changing_revision_or_secret_refs() {
        let wg = legacy_node(
            1,
            ProtocolOptions::WireGuard(WireGuardOptions::from_legacy(Vec::new(), Some([1, 2, 3]))),
        );
        let masque = legacy_node(
            2,
            ProtocolOptions::Masque(MasqueOptions {
                congestion_control: CongestionControl::Cubic,
                authentication: MasqueAuthentication::Legacy,
                remote_dns: Vec::new(),
            }),
        );
        let stored = StoredSnapshot {
            schema_version: None,
            revision: 7,
            nodes: vec![StoredNode::from(&wg), StoredNode::from(&masque)],
            groups: Vec::new(),
            rules: Vec::new(),
        };
        let restored = stored.restore().unwrap();
        assert_eq!(restored.revision.get(), 7);
        assert!(restored.nodes[0] == wg && restored.nodes[1] == masque);
        let ProtocolOptions::WireGuard(options) = &restored.nodes[0].options else {
            panic!("expected legacy WireGuard");
        };
        assert!(matches!(options.legacy_peer_ips(), Some([])));
        assert!(options.config().is_none());
        let v1 = validate_snapshot(restored.clone()).unwrap().to_stored();
        assert_eq!(v1.schema_version(), Some(1));
        assert!(v1.restore().unwrap() == restored);
    }

    #[test]
    fn stored_snapshot_rejects_unknown_versions_and_corrupt_revision() {
        let mut stored = StoredSnapshot {
            schema_version: Some(2),
            revision: 7,
            nodes: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
        };
        assert!(matches!(
            stored.restore(),
            Err(InputError::UnsupportedSchemaVersion(2))
        ));
        stored.schema_version = Some(1);
        stored.revision = 0;
        assert!(matches!(
            stored.restore(),
            Err(InputError::RevisionNotIncreased)
        ));
    }

    #[test]
    fn legacy_snapshot_rejects_unrepresentable_zero_hop_interval() {
        let node = legacy_node(
            1,
            ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: CongestionControl::Cubic,
                hop_interval_seconds: None,
            }),
        );
        let mut stored_node = StoredNode::from(&node);
        stored_node.options = StoredProtocolOptions::Hysteria2 {
            congestion_control: CongestionControl::Cubic,
            hop_interval_seconds: Some(0),
        };
        let stored = StoredSnapshot {
            schema_version: None,
            revision: 1,
            nodes: vec![stored_node],
            groups: Vec::new(),
            rules: Vec::new(),
        };
        assert!(matches!(
            stored.restore(),
            Err(InputError::InvalidStoredData)
        ));
    }

    #[test]
    fn fragment_length_validator_rejects_any_invalid_segment() {
        let segments = [
            MaskRange { from: 1, to: 1 },
            MaskRange { from: -1, to: 5 },
            MaskRange { from: 1, to: 2 },
        ];
        let error = validate_fragment_lengths(&segments).err().unwrap();
        assert_eq!(error.field, "fragment-length");
        assert_eq!(error.item, Some(2));
        assert_eq!(error.range, Some((-1, 5)));
    }
}
