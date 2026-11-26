use serde::{Deserialize, Serialize};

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
        AppSnapshot, NodesList, ImportSubmit, ImportFromFile, ConflictsList, ConflictResolve,
        NodeCredentialsReplace, NodesRemove, SubscriptionsList, SubscriptionSettingsSet,
        SubscriptionRefresh, GroupsList, GroupUpsert, GroupRemove, RulesGet, RulesReplace,
        HealthSettingsSet, ProbeStart, RuntimeSet, UpdatesCheck, UpdateApply, CoreRollback,
        OperationGet, OperationCancel, ConfirmationOpen, EventsOpen, EventsClose,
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
    pub struct Accepted { pub operation_id: Id }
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
    }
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
    #[serde(rename_all = "camelCase")]
    pub struct SubscriptionDto {
        pub id: Id,
        pub label: String,
        pub enabled: bool,
        pub interval_seconds: u32,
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
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum DomainDto {
        Exact { value: String },
        Suffix { value: String },
        Keyword { value: String },
        Geosite { tag: String },
    }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum IpDto { Cidr { value: String }, Geoip { tag: String } }
}
dto! {
    #[serde(tag = "kind", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum ActionDto {
        Direct,
        Reject,
        Node { node_id: Id },
        Group { group_id: Id },
    }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Network { Tcp, Udp }
}
dto! {
    #[serde(rename_all = "snake_case")]
    pub enum Sniff { Http, Tls, Quic, Bittorrent }
}
dto! {
    pub struct PortRangeDto { pub first: u16, pub last: u16 }
}
dto! {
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
    #[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
    pub enum EventPayload {
        RuntimeChanged { runtime: RuntimeDto },
        NodeHealthBatch { items: Vec<NodeHealthDto> },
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
    pub struct SubscriptionSettingsRequest {
        pub id: Id, pub enabled: bool, pub interval_seconds: u32,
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
    NodesListCommand: NodesList => NodesListRequest, NodesListResponse;
    ImportSubmitCommand: ImportSubmit => ImportRequest, Accepted;
    ImportFromFileCommand: ImportFromFile => ImportFileRequest, Accepted;
    ConflictsListCommand: ConflictsList => OperationRequest, Items<ConflictDto>;
    ConflictResolveCommand: ConflictResolve => ResolveConflict, Accepted;
    NodeCredentialsReplaceCommand: NodeCredentialsReplace => SecretReplaceRequest, Accepted;
    NodesRemoveCommand: NodesRemove => NodesRemoveRequest, Accepted;
    SubscriptionsListCommand: SubscriptionsList => Empty, Items<SubscriptionDto>;
    SubscriptionSettingsSetCommand: SubscriptionSettingsSet => SubscriptionSettingsRequest, Accepted;
    SubscriptionRefreshCommand: SubscriptionRefresh => IdRequest, Accepted;
    GroupsListCommand: GroupsList => Empty, Items<GroupDto>;
    GroupUpsertCommand: GroupUpsert => GroupDraftDto, Accepted;
    GroupRemoveCommand: GroupRemove => GroupRemoveRequest, Accepted;
    RulesGetCommand: RulesGet => Empty, RulesResponse;
    RulesReplaceCommand: RulesReplace => ReplaceRules, Accepted;
    HealthSettingsSetCommand: HealthSettingsSet => HealthSettingsDto, Accepted;
    ProbeStartCommand: ProbeStart => ProbeRequest, Accepted;
    RuntimeSetCommand: RuntimeSet => RuntimeRequest, Accepted;
    UpdatesCheckCommand: UpdatesCheck => UpdatesCheckRequest, UpdatesCheckResponse;
    UpdateApplyCommand: UpdateApply => UpdateApplyRequest, Accepted;
    CoreRollbackCommand: CoreRollback => CoreRollbackRequest, Accepted;
    OperationGetCommand: OperationGet => OperationRequest, OperationDto;
    OperationCancelCommand: OperationCancel => OperationRequest, OperationDto;
    ConfirmationOpenCommand: ConfirmationOpen => ConfirmationRequest, ConfirmationResponse;
    EventsOpenCommand: EventsOpen => Empty, EventSubscriptionDto;
    EventsCloseCommand: EventsClose => EventsCloseRequest, EventsCloseResponse;
}

pub enum ErrorField {
    Members,
    Rules,
    ExpectedRevision,
    RequestId,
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
    pub const ALL: [Self; 27] = [
        Self::AppSnapshot,
        Self::NodesList,
        Self::ImportSubmit,
        Self::ImportFromFile,
        Self::ConflictsList,
        Self::ConflictResolve,
        Self::NodeCredentialsReplace,
        Self::NodesRemove,
        Self::SubscriptionsList,
        Self::SubscriptionSettingsSet,
        Self::SubscriptionRefresh,
        Self::GroupsList,
        Self::GroupUpsert,
        Self::GroupRemove,
        Self::RulesGet,
        Self::RulesReplace,
        Self::HealthSettingsSet,
        Self::ProbeStart,
        Self::RuntimeSet,
        Self::UpdatesCheck,
        Self::UpdateApply,
        Self::CoreRollback,
        Self::OperationGet,
        Self::OperationCancel,
        Self::ConfirmationOpen,
        Self::EventsOpen,
        Self::EventsClose,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::AppSnapshot => "app_snapshot",
            Self::NodesList => "nodes_list",
            Self::ImportSubmit => "import_submit",
            Self::ImportFromFile => "import_from_file",
            Self::ConflictsList => "conflicts_list",
            Self::ConflictResolve => "conflict_resolve",
            Self::NodeCredentialsReplace => "node_credentials_replace",
            Self::NodesRemove => "nodes_remove",
            Self::SubscriptionsList => "subscriptions_list",
            Self::SubscriptionSettingsSet => "subscription_settings_set",
            Self::SubscriptionRefresh => "subscription_refresh",
            Self::GroupsList => "groups_list",
            Self::GroupUpsert => "group_upsert",
            Self::GroupRemove => "group_remove",
            Self::RulesGet => "rules_get",
            Self::RulesReplace => "rules_replace",
            Self::HealthSettingsSet => "health_settings_set",
            Self::ProbeStart => "probe_start",
            Self::RuntimeSet => "runtime_set",
            Self::UpdatesCheck => "updates_check",
            Self::UpdateApply => "update_apply",
            Self::CoreRollback => "core_rollback",
            Self::OperationGet => "operation_get",
            Self::OperationCancel => "operation_cancel",
            Self::ConfirmationOpen => "confirmation_open",
            Self::EventsOpen => "events_open",
            Self::EventsClose => "events_close",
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
                | Self::NodesRemove
                | Self::SubscriptionSettingsSet
                | Self::SubscriptionRefresh
                | Self::GroupUpsert
                | Self::GroupRemove
                | Self::RulesReplace
                | Self::HealthSettingsSet
        )
    }

    pub const fn is_query(self) -> bool {
        matches!(
            self,
            Self::AppSnapshot
                | Self::NodesList
                | Self::ConflictsList
                | Self::SubscriptionsList
                | Self::GroupsList
                | Self::RulesGet
                | Self::UpdatesCheck
                | Self::OperationGet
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
            has_credentials: true,
            health,
            latency_ms: None,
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
            credentials: SecretRef(77),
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
