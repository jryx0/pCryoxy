use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

pub type Id = String;
pub type U64 = String;

pub struct ApiVersion;

impl Serialize for ApiVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            1 => Ok(Self),
            _ => Err(serde::de::Error::custom("incompatible API version")),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct True;
pub struct False;

macro_rules! bool_marker {
    ($name:ident, $value:expr) => {
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bool($value)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                if bool::deserialize(deserializer)? == $value {
                    Ok(Self)
                } else {
                    Err(serde::de::Error::custom("incorrect result discriminator"))
                }
            }
        }
    };
}
bool_marker!(True, true);
bool_marker!(False, false);

macro_rules! dto {
    ($item:item) => {
        #[derive(Serialize, Deserialize)]
        #[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
        $item
    };
}

macro_rules! input {
    ($item:item) => {
        #[derive(Deserialize)]
        #[cfg_attr(feature = "typescript", derive(ts_rs::TS))]
        $item
    };
}

dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Protocol { Vless, Vmess, Trojan, Shadowsocks, Hysteria2, Wireguard, Masque }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Health { Unknown, Active, Degraded, Isolated, Recovering }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Strategy { Failover, LowestLatency, RoundRobin }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum OperationState { Queued, Running, AwaitingUser, Applied, Failed, RolledBack, Cancelled, Unknown }
}
dto! {
    #[serde(rename_all = "snake_case")]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Platform { Windows, Android, Linux }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Libc { Glibc, Musl }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum SupportStatus { Supported, Planned, Blocked, IncompatibleVersion }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum RuntimePhase { Stopped, Starting, Ready, Replaying, Failed }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum ConnectionMode { SystemProxy, LocalProxy, Vpn }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum SyncState { InSync, Pending, Failed, DiskMemoryDiverged }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum OperationKind { Import, SubscriptionRefresh, ConfigApply, Runtime, Probe, GeoUpdate, CoreUpdate, SecretReplace }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum Command {
        AppSnapshot, AppOpenDataDir, RuntimeLogsSnapshot, NodesList, NodeTrafficSnapshot, NodeTrafficReset, ConnectionLogsSnapshot, ConnectionLogsClear, ImportSubmit, ImportFromFile, ConflictsList, ConflictResolve,
        NodeCredentialsReplace, NodeCredentialsReveal, NodeDetailGet, NodeUpdate, NodesRemove, SubscriptionsList, SubscriptionUpsert, SubscriptionNodesSet, SubscriptionSettingsSet,
        SubscriptionRefresh, GroupsList, GroupUpsert, GroupRemove, RulesGet, RulesReplace, RoutingRulesetsGet, RoutingRulesetsSet, ActiveProxyTargetGet, ActiveProxyTargetSet,
        HealthSettingsSet, CoreSettingsGet, CoreSettingsSet, TunSettingsGet, TunSettingsSet, ProbeStart, RuntimeSet, RuntimeRestartCore, ConfigExportBackup, ConfigImportBackup, UpdatesCheck, UpdateApply, CoreRollback,
        OperationGet, OperationCancel, ConfirmationOpen, EventsOpen, EventsClose,
        LogsQuery, LogsStats, LoggingSettingsGet, LoggingSettingsSet, LogsCleanup, LogsExport,
    }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum ErrorCode {
        InvalidInput, UnsupportedCapability, NestedGroupNotSupported, FingerprintConflict,
        Referenced, RevisionConflict, RequestIdConflict, PermissionDenied, ConfirmationRequired,
        Cancelled, CannotCancel, SecretUnavailable, CoreUnavailable, DeadlineUnknown,
        PreflightFailed, GeoTagMissing, IntegrityFailed, IncompatibleVersion, ProtectFailed,
        RepairRequired, DiskMemoryDiverged, OperationNotFound, InternalError,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct Stamp {
        pub config_revision: U64,
        pub instance_id: Option<Id>,
        pub epoch: Option<U64>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct Request<T> {
        #[cfg_attr(feature = "typescript", ts(type = "1"))]
        pub api_version: ApiVersion,
        pub request_id: Id,
        pub expected_revision: Option<U64>,
        pub payload: T,
    }
}
dto! {
    #[serde(untagged)]
    pub enum ApiResult<T> {
        Ok { #[cfg_attr(feature = "typescript", ts(type = "true"))] ok: True, value: T, stamp: Stamp },
        Err { #[cfg_attr(feature = "typescript", ts(type = "false"))] ok: False, error: ApiError, stamp: Stamp },
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ApiError {
        code: ErrorCode,
        message_key: String,
        field: Option<String>,
        retryable: bool,
        operation_id: Option<Id>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionSkipReason {
        pub code: String,
        pub count: u32,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct Accepted {
        pub operation_id: Id,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub imported_count: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub skipped_count: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub skip_reasons: Option<Vec<SubscriptionSkipReason>>,
    }
}
impl Accepted {
    pub fn new(operation_id: Id) -> Self {
        Self {
            operation_id,
            imported_count: None,
            skipped_count: None,
            skip_reasons: None,
        }
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct OperationDto {
        pub id: Id,
        pub kind: OperationKind,
        pub state: OperationState,
        pub progress: Option<f64>,
        pub error: Option<ApiError>,
        pub stamp: Stamp,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeViewDto {
        pub id: Id,
        pub label: String,
        pub protocol: Protocol,
        pub endpoint_display: String,
        pub has_credentials: bool,
        pub health: Health,
        pub latency_ms: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub subscription_id: Option<Id>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeCredentialsDto {
        pub value: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub wireguard_preshared_keys: Option<Vec<NodeWireguardPresharedKeyDto>>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeWireguardPresharedKeyDto {
        pub public_key: [u8; 32],
        pub value: String,
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum NodeTransport { Raw, Xhttp, Websocket, Httpupgrade, Grpc, Quic, Native }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum NodeSecurity { None, Tls, Reality }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeWireguardPeer {
        pub public_key: [u8; 32],
        pub address: String,
        pub port: u16,
        pub allowed_ips: Vec<String>,
        pub has_preshared_key: bool,
        pub keep_alive_seconds: u16,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeWireguardConfig {
        pub addresses: Vec<String>,
        pub peers: Vec<NodeWireguardPeer>,
        pub mtu: Option<u16>,
        pub reserved: Option<[u8; 3]>,
    }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum NodeProtocolOptions {
        Vless { flow: NodeVlessFlow, encryption: String },
        Vmess { alter_id: u16, cipher: NodeVmessCipher },
        Trojan,
        Shadowsocks { cipher: NodeShadowsocksCipher },
        Hysteria2 { congestion_control: NodeCongestionControl, hop_interval_seconds: Option<u16> },
        Wireguard { config: Option<NodeWireguardConfig>, legacy_peer_ips: Option<Vec<String>>, legacy_reserved: Option<[u8; 3]> },
        Masque { congestion_control: NodeCongestionControl, remote_dns: Vec<String>, has_basic_authentication: bool },
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum NodeVlessFlow { None, #[serde(rename = "xtls-rprx-vision")] XtlsRprxVision }
}
dto! {
    #[serde(rename_all = "kebab-case")]
    pub enum NodeVmessCipher { Auto, #[serde(rename = "aes-128-gcm")] Aes128Gcm, #[serde(rename = "chacha20-poly1305")] Chacha20Poly1305, #[serde(rename = "none")] Zero }
}
dto! {
    pub enum NodeShadowsocksCipher {
        #[serde(rename = "aes-128-gcm")] Aes128Gcm,
        #[serde(rename = "aes-256-gcm")] Aes256Gcm,
        #[serde(rename = "chacha20-poly1305")] Chacha20Poly1305,
        #[serde(rename = "2022-blake3-aes-128-gcm")] Ss2022Blake3Aes128Gcm,
        #[serde(rename = "2022-blake3-aes-256-gcm")] Ss2022Blake3Aes256Gcm,
        #[serde(rename = "2022-blake3-chacha20-poly1305")] Ss2022Blake3Chacha20Poly1305,
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum NodeCongestionControl { Cubic, Bbr, Brutal }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum NodeTransportOptions {
        Raw,
        Xhttp { mode: NodeXhttpMode, keep_alive_period_ms: Option<u32> },
        Websocket { max_early_data: u32, early_data_header: Option<String> },
        Httpupgrade,
        Grpc { multi_mode: bool },
        Quic,
        Native,
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum NodeXhttpMode { Auto, PacketUp, StreamUp, StreamOne }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum NodeSecurityOptions {
        None,
        Tls { alpn: Vec<String>, fingerprint: Option<String>, allow_insecure: bool },
        Reality {
            public_key: String,
            short_id: String,
            spider_x: Option<String>,
            fingerprint: Option<String>,
            mldsa65_verify: Option<String>,
        },
    }
}
dto! {
    pub struct NodeMaskRange { pub from: i32, pub to: i32 }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum NodeFragmentPackets { All, TlsHello, Range { from: String, to: String } }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum NodeFinalMask {
        None,
        TcpFragment { packets: NodeFragmentPackets, length: NodeMaskRange, delay: NodeMaskRange, max_split: NodeMaskRange },
        UdpMkcpHeader { id: u8, domain: Option<String> },
        UdpMkcpOriginal,
        Unsupported { mask_type: String },
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeDetailDto {
        pub id: Id,
        pub label: String,
        pub address: String,
        pub port: u16,
        pub protocol: Protocol,
        pub protocol_options: NodeProtocolOptions,
        pub transport: NodeTransport,
        pub security: NodeSecurity,
        pub sni: Option<String>,
        pub path_or_service_name: Option<String>,
        pub transport_options: NodeTransportOptions,
        pub security_options: NodeSecurityOptions,
        pub final_mask: Option<Vec<NodeFinalMask>>,
        pub subscription_id: Option<Id>,
        pub has_credentials: bool,
    }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SecondaryInboundProtocol { Socks, Http }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum CoreSniffProtocol { Http, Tls, Quic }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    pub enum DomainStrategy {
        #[default]
        AsIs,
        IPIfNonMatch,
        IPOnDemand,
    }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum RuntimeLogLevel {
        None,
        Error,
        Warning,
        #[default]
        Info,
        Debug,
    }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    pub enum DnsQueryStrategy {
        #[default]
        UseIP,
        UseIPv4,
        UseIPv6,
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct DirectDnsServerDto {
        pub address: String,
        pub domains: Vec<String>,
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", default)]
    pub struct DnsSettingsDto {
        pub direct_servers: Vec<DirectDnsServerDto>,
        pub remote_servers: Vec<String>,
        pub query_strategy: DnsQueryStrategy,
        pub disable_cache: bool,
    }
}
impl Default for DnsSettingsDto {
    fn default() -> Self {
        Self {
            direct_servers: vec![DirectDnsServerDto {
                address: "localhost".to_owned(),
                domains: vec![],
            }],
            remote_servers: vec![],
            query_strategy: DnsQueryStrategy::UseIP,
            disable_cache: false,
        }
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", default)]
    pub struct CoreSettingsDto {
        pub primary_port: u16,
        pub secondary_enabled: bool,
        pub secondary_port: u16,
        pub secondary_protocol: SecondaryInboundProtocol,
        pub enable_udp: bool,
        pub sniffing_enabled: bool,
        pub sniff_dest_override: Vec<CoreSniffProtocol>,
        pub sniff_route_only: bool,
        pub allow_lan: bool,
        pub lan_port_enabled: bool,
        pub lan_port: u16,
        pub lan_auth_enabled: bool,
        pub has_lan_auth_password: bool,
        pub default_fingerprint: Option<String>,
        pub default_user_agent: Option<String>,
        pub mux_enabled: bool,
        pub mux_concurrency: u16,
        pub mux_xudp_concurrency: u16,
        pub domain_strategy: DomainStrategy,
        pub dns: DnsSettingsDto,
        pub log_level: RuntimeLogLevel,
        pub log_to_file: bool,
    }
}
impl Default for CoreSettingsDto {
    fn default() -> Self {
        Self {
            primary_port: 10810,
            secondary_enabled: false,
            secondary_port: 10811,
            secondary_protocol: SecondaryInboundProtocol::Http,
            enable_udp: true,
            sniffing_enabled: true,
            sniff_dest_override: vec![CoreSniffProtocol::Http, CoreSniffProtocol::Tls],
            sniff_route_only: false,
            allow_lan: false,
            lan_port_enabled: false,
            lan_port: 10812,
            lan_auth_enabled: false,
            has_lan_auth_password: false,
            default_fingerprint: None,
            default_user_agent: None,
            mux_enabled: false,
            mux_concurrency: 8,
            mux_xudp_concurrency: 16,
            domain_strategy: DomainStrategy::AsIs,
            dns: DnsSettingsDto::default(),
            log_level: RuntimeLogLevel::Info,
            log_to_file: false,
        }
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct LanCredentialsInput {
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub username: SecretString,
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub password: SecretString,
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct CoreSettingsSetRequest {
        pub settings: CoreSettingsDto,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional, type = "LanCredentialsInput | null"))]
        pub lan_credentials: Option<LanCredentialsInput>,
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct MasqueCredentialsInput {
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub username: SecretString,
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub password: SecretString,
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct WireguardPresharedKeyInput {
        pub public_key: [u8; 32],
        #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
        pub value: Option<SecretString>,
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct WireguardCredentialsInput {
        #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
        pub private_key: Option<SecretString>,
        pub preshared_keys: Vec<WireguardPresharedKeyInput>,
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeUpdateRequest {
        pub id: Id,
        pub label: String,
        pub address: String,
        pub port: u16,
        #[serde(default)]
        pub protocol_options: Option<NodeProtocolOptions>,
        #[serde(default, deserialize_with = "present_nullable")]
        #[cfg_attr(feature = "typescript", ts(optional, type = "string | null"))]
        pub sni: Option<Option<String>>,
        #[serde(default, deserialize_with = "present_nullable")]
        #[cfg_attr(feature = "typescript", ts(optional, type = "string | null"))]
        pub path_or_service_name: Option<Option<String>>,
        #[serde(default)]
        pub transport_options: Option<NodeTransportOptions>,
        #[serde(default)]
        pub security_options: Option<NodeSecurityOptions>,
        #[serde(default, deserialize_with = "present_nullable")]
        #[cfg_attr(feature = "typescript", ts(optional, type = "Array<NodeFinalMask> | null"))]
        pub final_mask: Option<Option<Vec<NodeFinalMask>>>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
        pub credentials: Option<SecretString>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub masque_credentials: Option<MasqueCredentialsInput>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub wireguard_credentials: Option<WireguardCredentialsInput>,
    }
}
fn present_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct GroupDto {
        pub id: Id,
        pub label: String,
        pub strategy: Strategy,
        pub node_ids: Vec<Id>,
        pub tolerance_ms: f64,
        pub selected_node_id: Option<Id>,
    }
}
dto! {
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SubscriptionFetchMode { #[default] Direct, Proxy, Auto }
}
dto! {
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SubscriptionFilterMode { #[default] Exclude, Include }
}
#[derive(Clone)]
pub struct SubscriptionHeaderValue(zeroize::Zeroizing<String>);

impl SubscriptionHeaderValue {
    pub fn new(value: String) -> Self {
        Self(zeroize::Zeroizing::new(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Serialize for SubscriptionHeaderValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SubscriptionHeaderValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

dto! {
    #[derive(Clone)]
    pub struct SubscriptionHeader {
        pub name: String,
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub value: SubscriptionHeaderValue,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionDto {
        pub id: Id,
        pub label: String,
        pub url: String,
        pub enabled: bool,
        pub interval_seconds: u32,
        pub fetch_mode: SubscriptionFetchMode,
        pub remark_filter: String,
        pub filter_mode: SubscriptionFilterMode,
        pub sort_order: i32,
        pub memo: String,
        pub user_agent: Option<String>,
        pub custom_headers: Vec<SubscriptionHeader>,
        #[serde(default = "default_true")]
        pub clear_removed_nodes: bool,
        pub last_refresh_at: Option<String>,
        pub node_count: u32,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct RuntimeDto {
        pub platform: Platform,
        pub arch: String,
        pub libc: Option<Libc>,
        pub support_status: SupportStatus,
        pub phase: RuntimePhase,
        pub connection_mode: ConnectionMode,
        pub stamp: Stamp,
        pub core_version: Option<String>,
        pub bridge_version: Option<String>,
        pub geo_version: Option<String>,
        pub sync_state: SyncState,
    }
}
impl RuntimeDto {
    /// Validate before exposing a runtime state produced by an adapter.
    pub fn validate(&self) -> Result<(), ApiError> {
        if matches!(self.phase, RuntimePhase::Ready)
            && !matches!(self.support_status, SupportStatus::Supported)
        {
            return Err(ApiError::new(ErrorCode::InvalidInput, None, None));
        }
        Ok(())
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct CapabilitySummary {
        #[cfg_attr(feature = "typescript", ts(type = "1"))]
        pub api_version: ApiVersion,
        pub core_version: String,
        pub core_commit: String,
        pub bridge_version: String,
        pub bridge_protocol: String,
        pub platform: Platform,
        pub arch: String,
        pub libc: Option<Libc>,
        pub support_status: SupportStatus,
        pub capabilities: Vec<String>,
        pub reason_code: Option<ErrorCode>,
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum DomainDto {
        Exact { value: String },
        Suffix { value: String },
        Keyword { value: String },
        Geosite { tag: String },
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum IpDto { Cidr { value: String }, Geoip { tag: String } }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum ActionDto {
        Direct,
        Reject,
        Proxy,
        Node { node_id: Id },
        Group { group_id: Id },
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum ActiveProxyTarget {
        Node { node_id: Id },
        Group { group_id: Id },
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ActiveProxyTargetResponse { pub target: Option<ActiveProxyTarget> }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ActiveProxyTargetSetRequest { pub target: ActiveProxyTarget }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum Network { Tcp, Udp }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum Sniff { Http, Tls, Quic, Bittorrent }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    pub struct PortRangeDto { pub first: u16, pub last: u16 }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct RuleDto {
        pub id: Id,
        pub enabled: bool,
        pub domains: Vec<DomainDto>,
        pub ips: Vec<IpDto>,
        pub ports: Vec<PortRangeDto>,
        pub networks: Vec<Network>,
        pub sniff: Vec<Sniff>,
        pub action: ActionDto,
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct RoutingRulesetDto {
        pub id: Id,
        pub name: String,
        pub rules: Vec<RuleDto>,
    }
}
dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct RoutingRulesetsDto {
        pub active_ruleset_id: Id,
        pub items: Vec<RoutingRulesetDto>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct GroupDraftDto {
        pub id: Option<Id>,
        pub label: String,
        pub strategy: Strategy,
        pub node_ids: Vec<Id>,
        pub tolerance_ms: f64,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct HealthSettingsDto {
        pub interval_ms: u32,
        pub timeout_ms: u32,
        pub concurrency: u32,
        pub failures_to_isolate: u32,
        pub successes_to_recover: u32,
    }
}
dto! {
    #[derive(Clone, Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TunStack { System, Gvisor, Mixed }
}
dto! {
    #[derive(Clone)]
    #[serde(rename_all = "camelCase")]
    pub struct TunSettingsDto {
        pub auto_route: bool,
        pub strict_route: bool,
        pub stack: TunStack,
        pub mtu: u16,
        pub enable_ipv6: bool,
        pub route_exclude_cidrs: Vec<String>,
        pub ipv4_cidr: Option<String>,
        pub ipv6_cidr: Option<String>,
    }
}
impl Default for TunSettingsDto {
    fn default() -> Self {
        Self {
            auto_route: false,
            strict_route: false,
            stack: TunStack::System,
            mtu: 1500,
            enable_ipv6: false,
            route_exclude_cidrs: Vec::new(),
            ipv4_cidr: None,
            ipv6_cidr: None,
        }
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ProbeRequest { pub node_ids: Vec<Id> }
}
dto! { pub struct ReplaceRules { pub rules: Vec<RuleDto> } }
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum RuntimeAction { Start, Stop }
}
dto! {
    pub struct RuntimeRequest { pub action: RuntimeAction, pub mode: ConnectionMode }
}
pub struct SecretString(zeroize::Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(zeroize::Zeroizing::new(value.into()))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

input! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum SecretInput {
        ShareLinks {
            #[cfg_attr(feature = "typescript", ts(type = "string"))]
            text: SecretString,
        },
        SubscriptionCreate {
            #[cfg_attr(feature = "typescript", ts(type = "string"))]
            url: SecretString,
        },
        SubscriptionUrlReplace {
            subscription_id: Id,
            #[cfg_attr(feature = "typescript", ts(type = "string"))]
            url: SecretString,
        },
        NodeCredentials {
            node_id: Id,
            #[cfg_attr(feature = "typescript", ts(type = "string"))]
            value: SecretString,
        },
    }
}
input! { pub struct ImportRequest { pub input: SecretInput } }
input! {
    #[serde(rename_all = "camelCase")]
    pub struct SecretReplaceRequest {
        pub node_id: Id,
        #[cfg_attr(feature = "typescript", ts(type = "string"))]
        pub value: SecretString,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ConflictDto { pub id: Id, pub existing_node_id: Id, pub differing_fields: Vec<String> }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Resolution { KeepExisting, ReplaceConfirmed, Cancel }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ResolveConflict { pub conflict_id: Id, pub resolution: Resolution, pub confirmation_id: Option<Id> }
}
dto! {
    #[serde(tag = "action", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum ConfirmationRequest {
        RemoveNodes { node_ids: Vec<Id> },
        RemoveGroup { group_id: Id },
        ReplaceConflict { conflict_id: Id },
        ApplyUpdate { offer_id: Id },
        RollbackCore { version_id: Id },
        ExportBackupWithCredentials,
        ImportBackup,
        CleanupLogs { mode: StartupCleanupMode },
        ExportLogs { #[serde(default)] include_client_ip: bool },
    }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct ConfigExportBackupRequest {
        pub include_credentials: bool,
        #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
        pub password: Option<SecretString>,
        pub confirmation_id: Option<Id>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ConfigExportBackupResponse { pub export_ticket: Id }
}
input! {
    #[serde(rename_all = "camelCase")]
    pub struct ConfigImportBackupRequest {
        pub import_ticket: Id,
        #[cfg_attr(feature = "typescript", ts(type = "string | null"))]
        pub password: Option<SecretString>,
        pub confirmation_id: Id,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct AppSnapshotDto {
        #[cfg_attr(feature = "typescript", ts(type = "1"))]
        pub api_version: ApiVersion,
        pub stamp: Stamp,
        pub runtime: RuntimeDto,
        pub health_settings: HealthSettingsDto,
        pub node_count: u32,
        pub groups: Vec<GroupDto>,
        pub geo_version: Option<String>,
        pub operations: Vec<OperationDto>,
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum UpdateComponent { Core, Geo }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct UpdateOfferDto {
        pub id: Id,
        pub component: UpdateComponent,
        pub version: String,
        pub bridge_version: Option<String>,
        pub platform: Platform,
        pub abi: String,
        pub download_bytes: U64,
        pub compatible: bool,
        pub reason_code: Option<ErrorCode>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeHealthDto { pub node_id: Id, pub health: Health, pub latency_ms: Option<f64> }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodeTrafficDto {
        pub node_id: Id,
        pub uplink_bytes: U64,
        pub downlink_bytes: U64,
        pub uplink_bps: f64,
        pub downlink_bps: f64,
    }
}
dto! {
    #[derive(Clone)]
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum RuntimeLogRecord {
        CoreStarted { socks_port: u16 },
        CoreStopped,
        CoreStartFailed,
        LogStorageFailed,
        Health { node_id: Id, state: RuntimeLogHealth, latency_ms: Option<f64>, consecutive_failures: u8, recovery_successes: u8 },
        GroupSwitch { group_id: Id, previous_node_id: Option<Id>, node_id: Option<Id>, reason: RuntimeLogSwitchReason },
        SubscriptionSummary { imported_count: u32, skipped_count: u32 },
        SubscriptionFailed { reason: SubscriptionFailure },
    }
}
dto! {
    #[derive(Clone, Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum SubscriptionFailure { InvalidInput, CoreUnavailable, DeadlineUnknown, PreflightFailed, RevisionConflict, InternalError }
}
dto! {
    #[derive(Clone, Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum RuntimeLogHealth { Unknown, Healthy, Degraded, Unhealthy, Recovering }
}
dto! {
    #[derive(Clone, Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum RuntimeLogSwitchReason { HealthProbe }
}
dto! {
    #[derive(Clone)]
    #[serde(rename_all = "camelCase")]
    pub struct RuntimeLogEntry { pub timestamp: String, pub record: RuntimeLogRecord }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[serde(rename_all = "snake_case")]
    pub enum ConnectionNetwork { Tcp, Udp }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[serde(rename_all = "snake_case")]
    pub enum ConnectionStatus { Active, Closed, Error }
}
dto! {
    #[derive(Clone)]
    #[serde(rename_all = "camelCase")]
    pub struct ConnectionLogEntry {
        pub id: U64,
        pub started_at: String,
        pub ended_at: Option<String>,
        pub duration_ms: U64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub client_ip: Option<String>,
        pub process_name: String,
        pub pid: Option<u32>,
        pub target: String,
        pub network: ConnectionNetwork,
        pub outbound: String,
        pub uplink_bytes: U64,
        pub downlink_bytes: U64,
        pub status: ConnectionStatus,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ConnectionLogsSnapshotDto { pub enabled: bool, pub capacity: u32, pub items: Vec<ConnectionLogEntry> }
}
dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum LogKind {
        #[default]
        Access,
        NodeHealth,
        RouteSwitch,
        Runtime,
        Storage,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum LogStatus {
        Success,
        Failed,
        Cancelled,
        Unknown,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum SourceAppKind {
        WindowsProcess,
        LinuxProcess,
        LinuxUid,
        Unknown,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct SourceAppDto {
        pub kind: SourceAppKind,
        pub value: String,
        pub label: Option<String>,
        pub pid: Option<u32>,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct RouteAttemptDto {
        pub node_id: Option<Id>,
        pub result: LogStatus,
        pub error_code: Option<ErrorCode>,
    }
}

dto! {
    #[derive(Clone, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub struct AccessLogDto {
        pub id: Id,
        pub kind: LogKind,
        pub time: String,
        pub instance_id: Id,
        pub platform: Platform,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub client_ip: Option<String>,
        pub source_app: Option<SourceAppDto>,
        pub domain: Option<String>,
        pub sni: Option<String>,
        pub destination_ip: Option<String>,
        pub port: Option<u16>,
        pub protocol: Option<String>,
        pub policy_group_id: Option<Id>,
        pub policy_group_label: Option<String>,
        pub selected_node_id: Option<Id>,
        pub selected_node_label: Option<String>,
        pub route_reason: Option<String>,
        pub attempts: Vec<RouteAttemptDto>,
        pub dns_ms: Option<f64>,
        pub connect_ms: Option<f64>,
        pub handshake_ms: Option<f64>,
        pub ttfb_ms: Option<f64>,
        pub duration_ms: Option<f64>,
        pub upload_bytes: Option<U64>,
        pub download_bytes: Option<U64>,
        pub average_up_kbps: Option<f64>,
        pub average_down_kbps: Option<f64>,
        pub status: LogStatus,
        pub error_code: Option<ErrorCode>,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum StartupCleanupMode {
        #[default]
        None,
        AllPrevious,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum LogDetailLevel {
        #[default]
        Metadata,
        Diagnostic,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum LogRotatePolicy {
        #[default]
        Size,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct LoggingSettingsDto {
        pub enabled: bool,
        /// Per-file soft threshold. `null` or omission on set restores 10 MiB.
        pub max_file_bytes: Option<U64>,
        /// Slots per stream. `null` or omission on set restores three slots.
        pub slot_count: Option<u32>,
        pub rotate_policy: LogRotatePolicy,
        pub startup_cleanup_mode: StartupCleanupMode,
        pub detail_level: LogDetailLevel,
        #[cfg_attr(feature = "typescript", ts(type = "true"))]
        pub redact_query: True,
    }
}

impl Default for LoggingSettingsDto {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_bytes: Some("10485760".into()),
            slot_count: Some(3),
            rotate_policy: LogRotatePolicy::Size,
            startup_cleanup_mode: StartupCleanupMode::None,
            detail_level: LogDetailLevel::Metadata,
            redact_query: True,
        }
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsQueryRequest {
        pub from: Option<String>,
        pub to: Option<String>,
        pub cursor: Option<String>,
        pub limit: u32,
        pub kind: Option<LogKind>,
        pub source_app: Option<String>,
        pub domain: Option<String>,
        pub policy_group_id: Option<Id>,
        pub node_id: Option<Id>,
        pub status: Option<LogStatus>,
    }
}

dto! {
    #[derive(Clone, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsQueryResult {
        pub items: Vec<AccessLogDto>,
        pub next_cursor: Option<String>,
        pub scanned_records: U64,
        pub dropped_records: U64,
    }
}

dto! {
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub enum LogsGroupBy {
        App,
        Domain,
        PolicyGroup,
        Node,
        Status,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsStatsRequest {
        pub from: Option<String>,
        pub to: Option<String>,
        pub group_by: LogsGroupBy,
    }
}

dto! {
    #[derive(Clone, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsStatsGroupDto {
        pub key: String,
        pub records: U64,
        pub bytes: U64,
        pub latency_ms: Option<f64>,
        pub average_kbps: Option<f64>,
    }
}

dto! {
    #[derive(Clone, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsStatsResult {
        pub total_records: U64,
        pub total_upload_bytes: U64,
        pub total_download_bytes: U64,
        pub average_latency_ms: Option<f64>,
        pub average_down_kbps: Option<f64>,
        pub groups: Vec<LogsStatsGroupDto>,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsCleanupRequest {
        pub mode: StartupCleanupMode,
        pub confirmation_id: Id,
    }
}

dto! {
    #[derive(Clone, PartialEq, Eq)]
    #[serde(rename_all = "camelCase")]
    pub struct LogsExportRequest {
        pub query: LogsQueryRequest,
        #[serde(default)]
        pub include_client_ip: bool,
        pub confirmation_id: Id,
    }
}

dto! {
    #[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum EventPayload {
        RuntimeChanged { runtime: RuntimeDto },
        NodeHealthBatch { items: Vec<NodeHealthDto> },
        NodeTrafficBatch { items: Vec<NodeTrafficDto> },
        RuntimeLog { entry: RuntimeLogEntry },
        Traffic { uplink_bytes: U64, downlink_bytes: U64, sample_at: String },
        OperationChanged { operation: OperationDto },
        ConfigurationChanged { stamp: Stamp },
        ResyncRequired,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct AppEvent {
        #[cfg_attr(feature = "typescript", ts(type = "1"))]
        pub api_version: ApiVersion,
        pub stream_id: Id,
        pub sequence: U64,
        pub stamp: Stamp,
        pub payload: EventPayload,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct EventSubscriptionDto { pub stream_id: Id, pub sequence: U64, pub snapshot: AppSnapshotDto }
}
dto! { pub struct Empty {} }
dto! {
    pub struct Items<T> { pub items: Vec<T> }
}
dto! {
    pub struct NodesListRequest { pub cursor: Option<String>, pub limit: u32 }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodesListResponse { pub items: Vec<NodeViewDto>, pub next_cursor: Option<String> }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ImportFileRequest { pub import_ticket: Id }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct OperationRequest { pub operation_id: Id }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct NodesRemoveRequest { pub node_ids: Vec<Id>, pub confirmation_id: Id }
}
dto! { pub struct IdRequest { pub id: Id } }
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionDraftDto {
        pub id: Option<Id>, pub label: String, pub url: String, pub enabled: bool,
        pub interval_seconds: u32, pub fetch_mode: SubscriptionFetchMode,
        #[serde(default = "default_true")]
        pub clear_removed_nodes: bool,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub remark_filter: Option<String>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub filter_mode: Option<SubscriptionFilterMode>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub sort_order: Option<i32>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub memo: Option<String>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub user_agent: Option<String>,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub custom_headers: Option<Vec<SubscriptionHeader>>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionNodesSetRequest { pub id: Id, pub node_ids: Vec<Id> }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionSettingsRequest {
        pub id: Id, pub enabled: bool, pub interval_seconds: u32,
        #[serde(default)]
        #[cfg_attr(feature = "typescript", ts(optional))]
        pub fetch_mode: Option<SubscriptionFetchMode>,
    }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct GroupRemoveRequest { pub id: Id, pub confirmation_id: Id }
}
dto! { pub struct RulesResponse { pub rules: Vec<RuleDto> } }
dto! { pub struct UpdatesCheckRequest { pub component: UpdateComponent } }
dto! { pub struct UpdatesCheckResponse { pub offers: Vec<UpdateOfferDto> } }
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct UpdateApplyRequest { pub offer_id: Id, pub confirmation_id: Id }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct CoreRollbackRequest { pub version_id: Id, pub confirmation_id: Id }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct ConfirmationResponse { pub confirmation_id: Option<Id> }
}
dto! {
    #[serde(rename_all = "camelCase")]
    pub struct EventsCloseRequest { pub stream_id: Id }
}
dto! { pub struct EventsCloseResponse { pub closed: bool } }

pub trait CommandContract {
    type Payload;
    type Value;
    const COMMAND: Command;
}

macro_rules! command_contracts {
    ($($name:ident: $command:ident => $payload:ty, $value:ty;)+) => {
        $(
            pub struct $name;
            impl CommandContract for $name {
                type Payload = $payload;
                type Value = $value;
                const COMMAND: Command = Command::$command;
            }
        )+

        #[cfg(feature = "typescript")]
        pub fn typescript_command_contracts() -> String {
            use ts_rs::TS;
            let config = ts_rs::Config::default();
            let mut result = String::from("export interface CommandContracts {\n");
            $(
                result.push_str(&format!(
                    "  {}: {{ payload: {}; value: {} }};\n",
                    Command::$command.name(),
                    <$payload as TS>::name(&config),
                    <$value as TS>::name(&config),
                ));
            )+
            result.push_str("}\n");
            result
        }
    };
}

command_contracts! {
    AppSnapshotCommand: AppSnapshot => Empty, AppSnapshotDto;
    AppOpenDataDirCommand: AppOpenDataDir => Empty, Empty;
    RuntimeLogsSnapshotCommand: RuntimeLogsSnapshot => Empty, Items<RuntimeLogEntry>;
    NodesListCommand: NodesList => NodesListRequest, NodesListResponse;
    NodeTrafficSnapshotCommand: NodeTrafficSnapshot => Empty, Items<NodeTrafficDto>;
    NodeTrafficResetCommand: NodeTrafficReset => Empty, Accepted;
    ConnectionLogsSnapshotCommand: ConnectionLogsSnapshot => Empty, ConnectionLogsSnapshotDto;
    ConnectionLogsClearCommand: ConnectionLogsClear => Empty, Accepted;
    ImportSubmitCommand: ImportSubmit => ImportRequest, Accepted;
    ImportFromFileCommand: ImportFromFile => ImportFileRequest, Accepted;
    ConflictsListCommand: ConflictsList => OperationRequest, Items<ConflictDto>;
    ConflictResolveCommand: ConflictResolve => ResolveConflict, Accepted;
    NodeCredentialsReplaceCommand: NodeCredentialsReplace => SecretReplaceRequest, Accepted;
    NodeCredentialsRevealCommand: NodeCredentialsReveal => IdRequest, NodeCredentialsDto;
    NodeDetailGetCommand: NodeDetailGet => IdRequest, NodeDetailDto;
    NodeUpdateCommand: NodeUpdate => NodeUpdateRequest, Accepted;
    NodesRemoveCommand: NodesRemove => NodesRemoveRequest, Accepted;
    SubscriptionsListCommand: SubscriptionsList => Empty, Items<SubscriptionDto>;
    SubscriptionUpsertCommand: SubscriptionUpsert => SubscriptionDraftDto, Accepted;
    SubscriptionNodesSetCommand: SubscriptionNodesSet => SubscriptionNodesSetRequest, Accepted;
    SubscriptionSettingsSetCommand: SubscriptionSettingsSet => SubscriptionSettingsRequest, Accepted;
    SubscriptionRefreshCommand: SubscriptionRefresh => IdRequest, Accepted;
    GroupsListCommand: GroupsList => Empty, Items<GroupDto>;
    GroupUpsertCommand: GroupUpsert => GroupDraftDto, Accepted;
    GroupRemoveCommand: GroupRemove => GroupRemoveRequest, Accepted;
    RulesGetCommand: RulesGet => Empty, RulesResponse;
    RulesReplaceCommand: RulesReplace => ReplaceRules, Accepted;
    RoutingRulesetsGetCommand: RoutingRulesetsGet => Empty, RoutingRulesetsDto;
    RoutingRulesetsSetCommand: RoutingRulesetsSet => RoutingRulesetsDto, Accepted;
    ActiveProxyTargetGetCommand: ActiveProxyTargetGet => Empty, ActiveProxyTargetResponse;
    ActiveProxyTargetSetCommand: ActiveProxyTargetSet => ActiveProxyTargetSetRequest, Accepted;
    HealthSettingsSetCommand: HealthSettingsSet => HealthSettingsDto, Accepted;
    CoreSettingsGetCommand: CoreSettingsGet => Empty, CoreSettingsDto;
    CoreSettingsSetCommand: CoreSettingsSet => CoreSettingsSetRequest, Accepted;
    TunSettingsGetCommand: TunSettingsGet => Empty, TunSettingsDto;
    TunSettingsSetCommand: TunSettingsSet => TunSettingsDto, Accepted;
    ProbeStartCommand: ProbeStart => ProbeRequest, Accepted;
    RuntimeSetCommand: RuntimeSet => RuntimeRequest, Accepted;
    RuntimeRestartCoreCommand: RuntimeRestartCore => Empty, Accepted;
    ConfigExportBackupCommand: ConfigExportBackup => ConfigExportBackupRequest, ConfigExportBackupResponse;
    ConfigImportBackupCommand: ConfigImportBackup => ConfigImportBackupRequest, Accepted;
    UpdatesCheckCommand: UpdatesCheck => UpdatesCheckRequest, UpdatesCheckResponse;
    UpdateApplyCommand: UpdateApply => UpdateApplyRequest, Accepted;
    CoreRollbackCommand: CoreRollback => CoreRollbackRequest, Accepted;
    OperationGetCommand: OperationGet => OperationRequest, OperationDto;
    OperationCancelCommand: OperationCancel => OperationRequest, OperationDto;
    ConfirmationOpenCommand: ConfirmationOpen => ConfirmationRequest, ConfirmationResponse;
    EventsOpenCommand: EventsOpen => Empty, EventSubscriptionDto;
    EventsCloseCommand: EventsClose => EventsCloseRequest, EventsCloseResponse;
    LogsQueryCommand: LogsQuery => LogsQueryRequest, LogsQueryResult;
    LogsStatsCommand: LogsStats => LogsStatsRequest, LogsStatsResult;
    LoggingSettingsGetCommand: LoggingSettingsGet => Empty, LoggingSettingsDto;
    LoggingSettingsSetCommand: LoggingSettingsSet => LoggingSettingsDto, Accepted;
    LogsCleanupCommand: LogsCleanup => LogsCleanupRequest, Accepted;
    LogsExportCommand: LogsExport => LogsExportRequest, Accepted;
}

pub enum ErrorField {
    Members,
    Rules,
    ExpectedRevision,
    RequestId,
    SubscriptionFetch,
}

pub const EVENT_NAME: &str = "pcryoxy://event";
pub const WEBSOCKET_PATH: &str = "/api/v1/events";

pub struct EventCursor {
    stream_id: Id,
    sequence: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CursorDecision {
    Apply,
    Ignore,
    ResyncRequired,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidSequence;

fn decimal_u64(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

impl EventCursor {
    pub fn from_snapshot(stream_id: Id, sequence: &str) -> Result<Self, InvalidSequence> {
        Ok(Self {
            stream_id,
            sequence: decimal_u64(sequence).ok_or(InvalidSequence)?,
        })
    }

    pub fn observe(&mut self, event: &AppEvent) -> Result<CursorDecision, InvalidSequence> {
        if event.stream_id != self.stream_id {
            return Ok(CursorDecision::ResyncRequired);
        }
        let sequence = decimal_u64(&event.sequence).ok_or(InvalidSequence)?;
        if sequence <= self.sequence {
            return Ok(CursorDecision::Ignore);
        }
        if self.sequence.checked_add(1) != Some(sequence)
            || matches!(event.payload, EventPayload::ResyncRequired)
        {
            return Ok(CursorDecision::ResyncRequired);
        }
        self.sequence = sequence;
        Ok(CursorDecision::Apply)
    }
}

impl Command {
    pub const ALL: [Self; 55] = [
        Self::AppSnapshot,
        Self::AppOpenDataDir,
        Self::RuntimeLogsSnapshot,
        Self::NodesList,
        Self::NodeTrafficSnapshot,
        Self::NodeTrafficReset,
        Self::ConnectionLogsSnapshot,
        Self::ConnectionLogsClear,
        Self::ImportSubmit,
        Self::ImportFromFile,
        Self::ConflictsList,
        Self::ConflictResolve,
        Self::NodeCredentialsReplace,
        Self::NodeCredentialsReveal,
        Self::NodeDetailGet,
        Self::NodeUpdate,
        Self::NodesRemove,
        Self::SubscriptionsList,
        Self::SubscriptionUpsert,
        Self::SubscriptionNodesSet,
        Self::SubscriptionSettingsSet,
        Self::SubscriptionRefresh,
        Self::GroupsList,
        Self::GroupUpsert,
        Self::GroupRemove,
        Self::RulesGet,
        Self::RulesReplace,
        Self::RoutingRulesetsGet,
        Self::RoutingRulesetsSet,
        Self::ActiveProxyTargetGet,
        Self::ActiveProxyTargetSet,
        Self::HealthSettingsSet,
        Self::CoreSettingsGet,
        Self::CoreSettingsSet,
        Self::TunSettingsGet,
        Self::TunSettingsSet,
        Self::ProbeStart,
        Self::RuntimeSet,
        Self::RuntimeRestartCore,
        Self::ConfigExportBackup,
        Self::ConfigImportBackup,
        Self::UpdatesCheck,
        Self::UpdateApply,
        Self::CoreRollback,
        Self::OperationGet,
        Self::OperationCancel,
        Self::ConfirmationOpen,
        Self::EventsOpen,
        Self::EventsClose,
        Self::LogsQuery,
        Self::LogsStats,
        Self::LoggingSettingsGet,
        Self::LoggingSettingsSet,
        Self::LogsCleanup,
        Self::LogsExport,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::AppSnapshot => "app_snapshot",
            Self::AppOpenDataDir => "app_open_data_dir",
            Self::RuntimeLogsSnapshot => "runtime_logs_snapshot",
            Self::NodesList => "nodes_list",
            Self::NodeTrafficSnapshot => "node_traffic_snapshot",
            Self::NodeTrafficReset => "node_traffic_reset",
            Self::ConnectionLogsSnapshot => "connection_logs_snapshot",
            Self::ConnectionLogsClear => "connection_logs_clear",
            Self::ImportSubmit => "import_submit",
            Self::ImportFromFile => "import_from_file",
            Self::ConflictsList => "conflicts_list",
            Self::ConflictResolve => "conflict_resolve",
            Self::NodeCredentialsReplace => "node_credentials_replace",
            Self::NodeCredentialsReveal => "node_credentials_reveal",
            Self::NodeDetailGet => "node_detail_get",
            Self::NodeUpdate => "node_update",
            Self::NodesRemove => "nodes_remove",
            Self::SubscriptionsList => "subscriptions_list",
            Self::SubscriptionUpsert => "subscription_upsert",
            Self::SubscriptionNodesSet => "subscription_nodes_set",
            Self::SubscriptionSettingsSet => "subscription_settings_set",
            Self::SubscriptionRefresh => "subscription_refresh",
            Self::GroupsList => "groups_list",
            Self::GroupUpsert => "group_upsert",
            Self::GroupRemove => "group_remove",
            Self::RulesGet => "rules_get",
            Self::RulesReplace => "rules_replace",
            Self::RoutingRulesetsGet => "routing_rulesets_get",
            Self::RoutingRulesetsSet => "routing_rulesets_set",
            Self::ActiveProxyTargetGet => "active_proxy_target_get",
            Self::ActiveProxyTargetSet => "active_proxy_target_set",
            Self::HealthSettingsSet => "health_settings_set",
            Self::CoreSettingsGet => "core_settings_get",
            Self::CoreSettingsSet => "core_settings_set",
            Self::TunSettingsGet => "tun_settings_get",
            Self::TunSettingsSet => "tun_settings_set",
            Self::ProbeStart => "probe_start",
            Self::RuntimeSet => "runtime_set",
            Self::RuntimeRestartCore => "runtime_restart_core",
            Self::ConfigExportBackup => "config_export_backup",
            Self::ConfigImportBackup => "config_import_backup",
            Self::UpdatesCheck => "updates_check",
            Self::UpdateApply => "update_apply",
            Self::CoreRollback => "core_rollback",
            Self::OperationGet => "operation_get",
            Self::OperationCancel => "operation_cancel",
            Self::ConfirmationOpen => "confirmation_open",
            Self::EventsOpen => "events_open",
            Self::EventsClose => "events_close",
            Self::LogsQuery => "logs_query",
            Self::LogsStats => "logs_stats",
            Self::LoggingSettingsGet => "logging_settings_get",
            Self::LoggingSettingsSet => "logging_settings_set",
            Self::LogsCleanup => "logs_cleanup",
            Self::LogsExport => "logs_export",
        }
    }

    pub fn rest_path(self) -> String {
        format!("/api/v1/commands/{}", self.name())
    }

    pub const fn requires_revision(self) -> bool {
        matches!(
            self,
            Self::ImportSubmit
                | Self::ImportFromFile
                | Self::ConflictResolve
                | Self::NodeCredentialsReplace
                | Self::NodeUpdate
                | Self::NodesRemove
                | Self::SubscriptionUpsert
                | Self::SubscriptionNodesSet
                | Self::SubscriptionSettingsSet
                | Self::SubscriptionRefresh
                | Self::GroupUpsert
                | Self::GroupRemove
                | Self::RulesReplace
                | Self::RoutingRulesetsSet
                | Self::ActiveProxyTargetSet
                | Self::HealthSettingsSet
                | Self::CoreSettingsSet
                | Self::TunSettingsSet
                | Self::RuntimeRestartCore
                | Self::ConfigExportBackup
                | Self::ConfigImportBackup
                | Self::LoggingSettingsSet
                | Self::LogsCleanup
                | Self::LogsExport
        )
    }

    pub const fn is_query(self) -> bool {
        matches!(
            self,
            Self::AppSnapshot
                | Self::RuntimeLogsSnapshot
                | Self::NodesList
                | Self::NodeTrafficSnapshot
                | Self::ConnectionLogsSnapshot
                | Self::NodeCredentialsReveal
                | Self::NodeDetailGet
                | Self::ConflictsList
                | Self::SubscriptionsList
                | Self::GroupsList
                | Self::RulesGet
                | Self::RoutingRulesetsGet
                | Self::ActiveProxyTargetGet
                | Self::CoreSettingsGet
                | Self::TunSettingsGet
                | Self::UpdatesCheck
                | Self::OperationGet
                | Self::LogsQuery
                | Self::LogsStats
                | Self::LoggingSettingsGet
        )
    }
}

impl<T> Request<T> {
    pub fn validate_envelope(&self, command: Command) -> Result<(), ErrorCode> {
        let bytes = self.request_id.as_bytes();
        if bytes.len() != 36
            || bytes.iter().enumerate().any(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte != b'-'
                } else {
                    !byte.is_ascii_hexdigit()
                }
            })
        {
            return Err(ErrorCode::InvalidInput);
        }
        match &self.expected_revision {
            None if command.requires_revision() => Err(ErrorCode::InvalidInput),
            Some(_) if command.is_query() => Err(ErrorCode::InvalidInput),
            Some(revision) if decimal_u64(revision).is_none() => Err(ErrorCode::InvalidInput),
            _ => Ok(()),
        }
    }
}

impl ApiError {
    pub fn new(code: ErrorCode, field: Option<ErrorField>, operation_id: Option<Id>) -> Self {
        let key = match code {
            ErrorCode::InvalidInput => "invalid_input",
            ErrorCode::UnsupportedCapability => "unsupported_capability",
            ErrorCode::NestedGroupNotSupported => "nested_group_not_supported",
            ErrorCode::FingerprintConflict => "fingerprint_conflict",
            ErrorCode::Referenced => "referenced",
            ErrorCode::RevisionConflict => "revision_conflict",
            ErrorCode::RequestIdConflict => "request_id_conflict",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::ConfirmationRequired => "confirmation_required",
            ErrorCode::Cancelled => "cancelled",
            ErrorCode::CannotCancel => "cannot_cancel",
            ErrorCode::SecretUnavailable => "secret_unavailable",
            ErrorCode::CoreUnavailable => "core_unavailable",
            ErrorCode::DeadlineUnknown => "deadline_unknown",
            ErrorCode::PreflightFailed => "preflight_failed",
            ErrorCode::GeoTagMissing => "geo_tag_missing",
            ErrorCode::IntegrityFailed => "integrity_failed",
            ErrorCode::IncompatibleVersion => "incompatible_version",
            ErrorCode::ProtectFailed => "protect_failed",
            ErrorCode::RepairRequired => "repair_required",
            ErrorCode::DiskMemoryDiverged => "disk_memory_diverged",
            ErrorCode::OperationNotFound => "operation_not_found",
            ErrorCode::InternalError => "internal_error",
        };
        let field = field.map(|field| {
            match field {
                ErrorField::Members => "members",
                ErrorField::Rules => "rules",
                ErrorField::ExpectedRevision => "expectedRevision",
                ErrorField::RequestId => "requestId",
                ErrorField::SubscriptionFetch => "subscriptionFetch",
            }
            .to_owned()
        });
        Self {
            code,
            message_key: format!("errors.{key}"),
            field,
            retryable: false,
            operation_id,
        }
    }
}

impl ErrorCode {
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput | Self::NestedGroupNotSupported => 400,
            Self::PermissionDenied => 403,
            Self::OperationNotFound => 404,
            Self::FingerprintConflict
            | Self::Referenced
            | Self::RevisionConflict
            | Self::RequestIdConflict
            | Self::ConfirmationRequired
            | Self::CannotCancel
            | Self::IncompatibleVersion
            | Self::DiskMemoryDiverged => 409,
            Self::Cancelled => 410,
            Self::UnsupportedCapability => 501,
            Self::SecretUnavailable | Self::CoreUnavailable => 503,
            Self::DeadlineUnknown => 504,
            Self::PreflightFailed
            | Self::GeoTagMissing
            | Self::IntegrityFailed
            | Self::ProtectFailed
            | Self::RepairRequired
            | Self::InternalError => 500,
        }
    }
}

impl NodeViewDto {
    pub fn from_node(node: &core_ir::Node) -> Self {
        let protocol = match node.protocol {
            core_ir::Protocol::Vless => Protocol::Vless,
            core_ir::Protocol::Vmess => Protocol::Vmess,
            core_ir::Protocol::Trojan => Protocol::Trojan,
            core_ir::Protocol::Shadowsocks => Protocol::Shadowsocks,
            core_ir::Protocol::Hysteria2 => Protocol::Hysteria2,
            core_ir::Protocol::WireGuard => Protocol::Wireguard,
            core_ir::Protocol::Masque => Protocol::Masque,
        };
        let health = match node.state {
            core_ir::NodeState::Unknown => Health::Unknown,
            core_ir::NodeState::Active => Health::Active,
            core_ir::NodeState::Degraded => Health::Degraded,
            core_ir::NodeState::Isolated => Health::Isolated,
            core_ir::NodeState::Recovering => Health::Recovering,
        };
        let address = node.endpoint.address();
        let endpoint_display = if address.contains(':') {
            format!("[{}]:{}", address, node.endpoint.port())
        } else {
            format!("{}:{}", address, node.endpoint.port())
        };
        Self {
            id: node.id.0.to_string(),
            label: format!("Node {}", node.id.0),
            protocol,
            endpoint_display,
            has_credentials: !node.has_missing_secrets(),
            health,
            latency_ms: None,
            subscription_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Fixture {
        result: ApiResult<Accepted>,
        event: AppEvent,
    }

    #[test]
    fn shared_fixture_round_trips_with_boolean_result_and_decimal_counters() {
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/contracts/fixtures/api.json"))
                .expect("valid fixture");
        let fixture: Fixture = serde_json::from_value(expected.clone()).expect("valid contract");
        assert_eq!(
            serde_json::to_value(fixture).expect("serializable"),
            expected
        );
    }

    #[test]
    fn rejects_other_api_versions_and_wrong_result_discriminator() {
        let invalid = r#"{"apiVersion":2,"requestId":"x","expectedRevision":null,"payload":{}}"#;
        assert!(serde_json::from_str::<Request<Empty>>(invalid).is_err());
        let invalid_result = r#"{"ok":"true","value":{"operationId":"x"},"stamp":{"configRevision":"1","instanceId":null,"epoch":null}}"#;
        assert!(serde_json::from_str::<ApiResult<Accepted>>(invalid_result).is_err());
    }

    #[test]
    fn secret_request_is_input_only_and_public_error_has_fixed_message() {
        let request = r#"{"input":{"kind":"subscription_create","url":"https://example.invalid/?token=test-secret"}}"#;
        let parsed: ImportRequest = serde_json::from_str(request).expect("valid input");
        match &parsed.input {
            SecretInput::SubscriptionCreate { url } => {
                assert_eq!(url.as_str(), "https://example.invalid/?token=test-secret");
            }
            _ => panic!("unexpected secret input variant"),
        }
        let replace = r#"{"nodeId":"9","value":"trojan-secret-value"}"#;
        let parsed_replace: SecretReplaceRequest =
            serde_json::from_str(replace).expect("valid replace request");
        assert_eq!(parsed_replace.node_id, "9");
        assert_eq!(&*parsed_replace.value, "trojan-secret-value");
        let error = ApiError::new(ErrorCode::InternalError, None, None);
        let output = serde_json::to_string(&error).expect("safe error");
        assert!(!output.contains("test-secret"));
        assert!(output.contains("errors.internal_error"));
    }

    #[test]
    fn cursor_resynchronizes_on_gaps_stream_changes_and_explicit_resync() {
        let fixture: Fixture =
            serde_json::from_str(include_str!("../../../tests/contracts/fixtures/api.json"))
                .expect("valid fixture");
        let mut cursor = EventCursor::from_snapshot("stream-test-1".into(), "7").unwrap();
        assert_eq!(cursor.observe(&fixture.event), Ok(CursorDecision::Apply));
        assert_eq!(cursor.observe(&fixture.event), Ok(CursorDecision::Ignore));
        let mut event = fixture.event;
        event.sequence = "10".into();
        assert_eq!(cursor.observe(&event), Ok(CursorDecision::ResyncRequired));
        event.sequence = "9".into();
        event.stream_id = "other".into();
        assert_eq!(cursor.observe(&event), Ok(CursorDecision::ResyncRequired));
        event.stream_id = "stream-test-1".into();
        event.payload = EventPayload::ResyncRequired;
        assert_eq!(cursor.observe(&event), Ok(CursorDecision::ResyncRequired));
        event.sequence = "not-a-number".into();
        assert_eq!(cursor.observe(&event), Err(InvalidSequence));
    }

    #[test]
    fn envelope_checks_uuid_revision_and_query_rules() {
        let mut request = Request {
            api_version: ApiVersion,
            request_id: "00000000-0000-4000-8000-000000000001".into(),
            expected_revision: None,
            payload: Empty {},
        };
        assert!(request.validate_envelope(Command::AppSnapshot).is_ok());
        assert!(request.validate_envelope(Command::RulesReplace).is_err());
        request.expected_revision = Some("18446744073709551615".into());
        assert!(request.validate_envelope(Command::RulesReplace).is_ok());
        assert!(request.validate_envelope(Command::AppSnapshot).is_err());
        request.expected_revision = Some("18446744073709551616".into());
        assert!(request.validate_envelope(Command::RulesReplace).is_err());
        request.request_id = "bad-id".into();
        assert!(request.validate_envelope(Command::AppSnapshot).is_err());
    }

    #[test]
    fn command_names_match_ipc_and_rest_routes() {
        let mut names = std::collections::HashSet::new();
        for command in Command::ALL {
            let name = command.name();
            assert!(names.insert(name));
            assert_eq!(serde_json::to_value(command).unwrap(), name);
            assert_eq!(command.rest_path(), format!("/api/v1/commands/{name}"));
        }
        #[cfg(feature = "typescript")]
        {
            let generated = typescript_command_contracts();
            for name in names {
                assert!(generated.contains(&format!("  {name}: {{")));
            }
        }
    }

    #[test]
    fn log_contract_defaults_and_revision_rules() {
        use serde_json::{from_value, json, to_value};
        assert_eq!(Command::ALL.len(), 55);
        for command in [
            Command::LogsQuery,
            Command::LogsStats,
            Command::LoggingSettingsGet,
        ] {
            assert!(command.is_query());
            assert!(!command.requires_revision());
        }
        for command in [
            Command::LoggingSettingsSet,
            Command::LogsCleanup,
            Command::LogsExport,
        ] {
            assert!(!command.is_query());
            assert!(command.requires_revision());
        }
        let defaults = to_value(LoggingSettingsDto::default()).unwrap();
        assert_eq!(defaults["maxFileBytes"], "10485760");
        assert_eq!(defaults["slotCount"], 3);
        assert_eq!(defaults["rotatePolicy"], "size");
        assert_eq!(defaults["startupCleanupMode"], "none");
        for old_key in ["retentionDays", "maxTotalBytes"] {
            let mut outdated = defaults.clone();
            outdated[old_key] = json!(3);
            assert!(from_value::<LoggingSettingsDto>(outdated).is_err());
        }
        let mut null = defaults.clone();
        null["maxFileBytes"] = json!(null);
        null["slotCount"] = json!(null);
        let null: LoggingSettingsDto = from_value(null).unwrap();
        assert!(null.max_file_bytes.is_none() && null.slot_count.is_none());
        assert_eq!(
            to_value(from_value::<LoggingSettingsDto>(defaults.clone()).unwrap()).unwrap(),
            defaults
        );
        let mut omitted = defaults.clone();
        let fields = omitted.as_object_mut().unwrap();
        fields.remove("maxFileBytes");
        fields.remove("slotCount");
        let omitted: LoggingSettingsDto = from_value(omitted).unwrap();
        assert!(omitted.max_file_bytes.is_none() && omitted.slot_count.is_none());
        let confirmation: ConfirmationRequest =
            from_value(json!({"action": "export_logs"})).unwrap();
        assert!(matches!(
            confirmation,
            ConfirmationRequest::ExportLogs {
                include_client_ip: false
            }
        ));
        let cleanup: ConfirmationRequest =
            from_value(json!({"action": "cleanup_logs", "mode": "all_previous"})).unwrap();
        assert_eq!(
            to_value(cleanup).unwrap(),
            json!({"action": "cleanup_logs", "mode": "all_previous"})
        );
        let export: LogsExportRequest =
            from_value(json!({"query": {"limit": 1}, "confirmationId": "1"})).unwrap();
        assert!(!export.include_client_ip);
        assert!(from_value::<LogsQueryRequest>(json!({})).is_err());
        assert!(from_value::<LogRotatePolicy>(json!("daily")).is_err());
        assert!(from_value::<StartupCleanupMode>(json!("expired")).is_err());

        fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(
            fixture: serde_json::Value,
        ) -> serde_json::Value {
            let first =
                serde_json::to_value(serde_json::from_value::<T>(fixture).unwrap()).unwrap();
            let second =
                serde_json::to_value(serde_json::from_value::<T>(first.clone()).unwrap()).unwrap();
            assert_eq!(first, second);
            first
        }
        let query = round_trip::<LogsQueryRequest>(
            json!({"limit": 10, "kind": "access", "status": "failed"}),
        );
        round_trip::<LogsExportRequest>(json!({"query": query, "confirmationId": "1"}));
        round_trip::<LogsCleanupRequest>(json!({"mode": "all_previous", "confirmationId": "2"}));
        round_trip::<LogsStatsRequest>(json!({"groupBy": "app"}));
        round_trip::<LogsStatsResult>(json!({
            "totalRecords": "1", "totalUploadBytes": "2", "totalDownloadBytes": "3",
            "groups": [{"key": "app", "records": "1", "bytes": "5"}]
        }));
        let logs = round_trip::<LogsQueryResult>(json!({
            "items": [{
                "id": "1", "kind": "access", "time": "2026-12-09T08:00:00Z",
                "instanceId": "1", "platform": "windows", "status": "failed",
                "sourceApp": {"kind": "windows_process", "value": "fixture", "pid": 42},
                "attempts": [{"nodeId": "2", "result": "failed", "errorCode": "invalid_input"}]
            }],
            "scannedRecords": "1", "droppedRecords": "0"
        }));
        assert_eq!(logs["items"][0]["sourceApp"]["pid"], 42);
        assert!(logs["items"][0].get("clientIp").is_none());
    }

    #[test]
    fn node_projection_does_not_expose_private_fields_or_original_label() {
        use core_ir::{
            CredentialId, DisplayName, Endpoint, Fingerprint, LinkOptions, Node, NodeId, NodeState,
            ProtocolOptions, SecretRef, Security, SecurityOptions, Transport, TransportOptions,
        };
        let node = Node {
            id: NodeId(9),
            display_name: DisplayName::new("https://example.invalid/?token=test-secret").unwrap(),
            endpoint: Endpoint::new("example.invalid", 443).unwrap(),
            protocol: core_ir::Protocol::Trojan,
            options: ProtocolOptions::Trojan,
            credentials: SecretRef::from_stored(77),
            credential_id: CredentialId::from_bytes([1; 32]),
            fingerprint: Fingerprint::from_bytes([2; 32]),
            link: LinkOptions {
                transport: Transport::Raw,
                security: Security::None,
                sni: None,
                path_or_service_name: Some("test-secret".into()),
                transport_options: TransportOptions::Raw,
                security_options: SecurityOptions::None,
                final_mask: None,
            },
            state: NodeState::Unknown,
        };
        let value = serde_json::to_value(NodeViewDto::from_node(&node)).unwrap();
        assert_eq!(value["endpointDisplay"], "example.invalid:443");
        assert_eq!(value["label"], "Node 9");
        assert_eq!(value["latencyMs"], serde_json::Value::Null);
        let output = value.to_string();
        for forbidden in [
            "test-secret",
            "secretRef",
            "fingerprint",
            "credentialId",
            "path",
        ] {
            assert!(!output.contains(forbidden));
        }
    }

    #[test]
    fn planned_runtime_cannot_claim_ready_and_error_http_status_is_explicit() {
        let mut runtime = RuntimeDto {
            platform: Platform::Linux,
            arch: "x86_64".into(),
            libc: Some(Libc::Glibc),
            support_status: SupportStatus::Planned,
            phase: RuntimePhase::Ready,
            connection_mode: ConnectionMode::LocalProxy,
            stamp: Stamp {
                config_revision: "0".into(),
                instance_id: None,
                epoch: None,
            },
            core_version: None,
            bridge_version: None,
            geo_version: None,
            sync_state: SyncState::InSync,
        };
        assert!(runtime.validate().is_err());
        runtime.phase = RuntimePhase::Stopped;
        assert!(runtime.validate().is_ok());
        assert_eq!(ErrorCode::InvalidInput.http_status(), 400);
        assert_eq!(ErrorCode::RevisionConflict.http_status(), 409);
        assert_eq!(ErrorCode::UnsupportedCapability.http_status(), 501);
        assert_eq!(ErrorCode::DeadlineUnknown.http_status(), 504);
    }
}
