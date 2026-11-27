use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_ir::{
    Action, CanonicalNodeKey, DomainMatch, Fingerprint, GroupId, IpCidr, IpMatch, Member, Network,
    NodeId, ParsedChange, PortRange, ProxyGroup, RoutingRule, RuleId, SecretRef, SniffProtocol,
    Strategy, ValidatedSnapshot, validate_change,
};
use engine_scheduler::{ProbePolicy, Scheduler, SchedulerCore};
use plugin_sdk::error::CoreError;
use plugin_sdk::plan::{ReloadMode, RoutePlan, VersionStamp};
use plugin_sdk::public_dto::{
    Accepted, ApiError, ApiResult, AppEvent, AppSnapshotDto, Command, ConfirmationRequest,
    ConfirmationResponse, ConflictDto, ConnectionMode, ErrorCode, EventPayload,
    EventSubscriptionDto, EventsCloseRequest, EventsCloseResponse, GroupDraftDto, GroupDto,
    GroupRemoveRequest, Health, HealthSettingsDto, IdRequest, ImportFileRequest, ImportRequest,
    Items, NodeHealthDto, NodeViewDto, NodesListRequest, NodesListResponse, NodesRemoveRequest,
    OperationDto, OperationKind, OperationRequest, OperationState, Platform, ProbeRequest,
    ReplaceRules, Request, ResolveConflict, RulesResponse, RuntimeAction, RuntimeDto, RuntimePhase,
    RuntimeRequest, SecretInput, SecretReplaceRequest, Stamp, SubscriptionDto,
    SubscriptionSettingsRequest, SupportStatus, SyncState, True,
};
use plugin_sdk::{ProxyCorePlugin, SecretStore, StagingSecretStore};
use protocol_parser::{
    BatchPolicy, MAX_INPUT_BYTES, PreparedImport, SubscriptionFetchLimits, SubscriptionFetcher,
    prepare_import,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::confirmation::{CONFIRMATION_TIMEOUT, ConfirmationBackend, ConfirmationPrompt};
use crate::events::EventReceiver;
use crate::persistence::{
    HostPaths, PersistedState, PersistedSubscription, STAGED_IMPORT_TTL, vault_version_string,
    write_pointer, write_snapshot,
};
use crate::secret_store::{CoordinatedStore, SharedSecretStore};
use crate::system_proxy::{ProxySettings, SystemProxyBackend};
use engine_scheduler::HttpSubscriptionFetcher;

pub const DEFAULT_SOCKS_PORT: u16 = 10_810;
pub const DEFAULT_PROBE_PORT: u16 = 10_811;
pub const DEFAULT_EVENT_CAPACITY: usize = 1024;
pub const MAX_REQUEST_CACHE: usize = 512;
pub const MAX_IMPORT_TICKETS: usize = 16;

#[derive(Clone)]
pub struct HostConfig {
    pub paths: HostPaths,
    pub core_path: PathBuf,
    pub probe_url: String,
    pub socks_port: u16,
    pub probe_port: u16,
    pub event_capacity: usize,
    pub proxy_enabled: bool,
}

impl HostConfig {
    pub fn windows(paths: HostPaths, core_path: PathBuf, probe_url: impl Into<String>) -> Self {
        Self {
            paths,
            core_path,
            probe_url: probe_url.into(),
            socks_port: DEFAULT_SOCKS_PORT,
            probe_port: DEFAULT_PROBE_PORT,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            proxy_enabled: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HostStatus {
    Stopped,
    Starting,
    Ready,
    Failed,
}

#[derive(Clone)]
struct CachedReply {
    fingerprint: [u8; 32],
    reply: serde_json::Value,
    last_seen: Instant,
}

struct StagedImport {
    bytes: Zeroizing<Vec<u8>>,
    staged_at: Instant,
}

struct ConfirmationToken {
    request_fingerprint: [u8; 32],
    revision: u64,
    expires: Instant,
}

pub struct PreparedConfirmation {
    prompt: ConfirmationPrompt,
    completion: ConfirmationCompletion,
}

pub struct ConfirmationCompletion {
    original: serde_json::Value,
    request_fingerprint: [u8; 32],
    revision: u64,
}

enum SubscriptionDownloadAction {
    Import {
        replacement_id: Option<String>,
        label: String,
        enabled: bool,
        interval_seconds: u32,
        url: Zeroizing<String>,
    },
    Refresh {
        id: String,
    },
}

pub struct PendingSubscriptionDownload {
    url: Zeroizing<String>,
    completion: SubscriptionDownloadCompletion,
}

pub struct DownloadedSubscription {
    body: Zeroizing<Vec<u8>>,
    completion: SubscriptionDownloadCompletion,
}

pub struct SubscriptionDownloadCompletion {
    original: serde_json::Value,
    revision: u64,
    action: SubscriptionDownloadAction,
    command: Command,
}

impl PendingSubscriptionDownload {
    pub async fn download(
        self,
    ) -> Result<DownloadedSubscription, Box<(SubscriptionDownloadCompletion, ErrorCode)>> {
        let Self { url, completion } = self;
        match fetch_subscription_body(url).await {
            Ok(body) => Ok(DownloadedSubscription { body, completion }),
            Err(code) => Err(Box::new((completion, code))),
        }
    }
}

impl PreparedConfirmation {
    pub fn into_parts(self) -> (ConfirmationPrompt, ConfirmationCompletion) {
        (self.prompt, self.completion)
    }
}

pub type SharedHost<C, S, B, K> = Arc<Mutex<RuntimeHost<C, S, B, K>>>;

pub struct RuntimeHost<C, S, B, K> {
    scheduler: Scheduler<C>,
    store: SharedSecretStore<S>,
    proxy: Arc<B>,
    confirmation: Arc<K>,
    config: HostConfig,
    state: PersistedState,
    snapshot: ValidatedSnapshot,
    status: HostStatus,
    state_diverged: bool,
    support_status: SupportStatus,
    events: Option<EventReceiver>,
    events_serialized: VecDeque<AppEvent>,
    operation_counter: u64,
    operations: BTreeMap<String, OperationDto>,
    cache: HashMap<String, CachedReply>,
    confirmations: HashMap<String, ConfirmationToken>,
    imports: HashMap<String, StagedImport>,
}

fn host_stamp(snapshot: &ValidatedSnapshot, core: Option<&VersionStamp>) -> Stamp {
    Stamp {
        config_revision: snapshot.as_snapshot().revision.get().to_string(),
        instance_id: core.map(|stamp| stamp.instance_id.clone()),
        epoch: core.map(|stamp| stamp.epoch.to_string()),
    }
}

fn error_code(code: ErrorCode) -> ApiError {
    ApiError::new(code, None, None)
}

fn identifier(prefix: &str) -> Result<String, CoreError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CoreError::Unavailable)?;
    let mut value = String::with_capacity(prefix.len() + 33);
    value.push_str(prefix);
    for byte in bytes {
        let _ = write!(value, "{byte:02x}");
    }
    Ok(value)
}

fn decimal_id(value: &str, label: &str) -> Result<u64, ErrorCode> {
    value
        .parse::<u64>()
        .ok()
        .filter(|value| *value != 0 || label == "revision")
        .ok_or(ErrorCode::InvalidInput)
}

fn iso_utc_now() -> String {
    fn civil_from_days(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let day_of_era = z - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let mut year = year_of_era + era * 400;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_prime = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
        let month = month_prime + if month_prime < 10 { 3 } else { -9 };
        year += i64::from(month <= 2);
        (year, month as u32, day as u32)
    }

    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seconds = millis / 1_000;
    let days = (seconds / 86_400) as i64;
    let day_seconds = (seconds % 86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        day_seconds / 3_600,
        (day_seconds % 3_600) / 60,
        day_seconds % 60,
        millis % 1_000
    )
}

async fn fetch_subscription_body(url: Zeroizing<String>) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    tokio::task::spawn_blocking(move || {
        let mut fetcher = HttpSubscriptionFetcher::new(url);
        fetcher.fetch(SubscriptionFetchLimits {
            max_bytes: MAX_INPUT_BYTES,
            timeout: Duration::from_secs(30),
        })
    })
    .await
    .map_err(|_| ErrorCode::InternalError)?
    .map_err(|_| ErrorCode::InvalidInput)
}

fn fingerprint_json(value: &serde_json::Value) -> Result<[u8; 32], ErrorCode> {
    let encoded = serde_json::to_vec(value).map_err(|_| ErrorCode::InvalidInput)?;
    Ok(Sha256::digest(encoded).into())
}

fn to_value<T: Serialize>(value: &T) -> Result<serde_json::Value, ErrorCode> {
    serde_json::to_value(value).map_err(|_| ErrorCode::InternalError)
}

fn api_ok<T: Serialize>(value: T, stamp: Stamp) -> Result<serde_json::Value, ErrorCode> {
    to_value(&ApiResult::<T>::Ok {
        ok: True,
        value,
        stamp,
    })
}

fn api_err(code: ErrorCode, stamp: Stamp) -> serde_json::Value {
    serde_json::to_value(ApiResult::<serde_json::Value>::Err {
        ok: plugin_sdk::public_dto::False,
        error: error_code(code),
        stamp,
    })
    .expect("safe error always serializes")
}

impl<C, S, B, K> RuntimeHost<C, S, B, K>
where
    C: SchedulerCore + ProxyCorePlugin + Send,
    S: CoordinatedStore + Send,
    B: SystemProxyBackend,
    K: ConfirmationBackend,
{
    pub fn new(
        config: HostConfig,
        store: SharedSecretStore<S>,
        scheduler: Scheduler<C>,
        snapshot: ValidatedSnapshot,
        state: PersistedState,
        proxy: Arc<B>,
        confirmation: Arc<K>,
    ) -> Self {
        Self {
            scheduler,
            store,
            proxy,
            confirmation,
            config,
            state,
            snapshot,
            status: HostStatus::Stopped,
            state_diverged: false,
            support_status: SupportStatus::Supported,
            events: None,
            events_serialized: VecDeque::new(),
            operation_counter: 0,
            operations: BTreeMap::new(),
            cache: HashMap::new(),
            confirmations: HashMap::new(),
            imports: HashMap::new(),
        }
    }

    pub fn into_shared(self) -> SharedHost<C, S, B, K> {
        Arc::new(Mutex::new(self))
    }

    pub async fn stop_public(&mut self) -> Result<(), ErrorCode> {
        if matches!(self.status, HostStatus::Stopped) && self.state.proxy_recovery.is_none() {
            return Ok(());
        }
        let stopped = self.scheduler.stop().await;
        let restored = self.restore_owned_proxy();
        self.status = HostStatus::Stopped;
        write_pointer(&self.config.paths, &self.state)
            .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
        stopped.map_err(|_| ErrorCode::CoreUnavailable)?;
        restored
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    pub fn snapshot(&self) -> &ValidatedSnapshot {
        &self.snapshot
    }

    pub fn stamp(&self) -> Stamp {
        host_stamp(
            &self.snapshot,
            self.scheduler.core().current_stamp().as_ref(),
        )
    }

    fn operation(
        &mut self,
        kind: OperationKind,
        state: OperationState,
    ) -> Result<OperationDto, CoreError> {
        self.operation_counter += 1;
        let id = format!("op/{:020}", self.operation_counter);
        let stamp = self.stamp();
        let progress = matches!(state, OperationState::Applied).then_some(1.0);
        let operation = OperationDto {
            id: id.clone(),
            kind,
            state,
            progress,
            error: None,
            stamp,
        };
        self.operations.insert(id, operation);
        let operation = self
            .operations
            .last_key_value()
            .map(|(_, value)| value)
            .ok_or(CoreError::Unavailable)?;
        let encoded = serde_json::to_string(operation).map_err(|_| CoreError::Unavailable)?;
        serde_json::from_str(&encoded).map_err(|_| CoreError::Unavailable)
    }

    fn emit(&mut self, payload: EventPayload) {
        let stamp = self.stamp();
        if let Some(events) = &mut self.events {
            if self.events_serialized.len() >= self.config.event_capacity {
                self.events_serialized.clear();
                let event = events.push(stamp, EventPayload::ResyncRequired);
                self.events_serialized.push_back(event);
                return;
            }
            let event = events.push(stamp, payload);
            self.events_serialized.push_back(event);
        }
    }

    pub fn drain_events(&mut self) -> Vec<AppEvent> {
        self.events_serialized.drain(..).collect()
    }

    pub async fn probe_tick(&mut self) -> Result<(), ErrorCode> {
        self.scheduler
            .probe_round()
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.emit_health_batch();
        Ok(())
    }

    fn emit_health_batch(&mut self) {
        let items = self
            .scheduler
            .health_observations()
            .into_iter()
            .map(|item| NodeHealthDto {
                node_id: item.node_id.0.to_string(),
                health: match item.state {
                    engine_scheduler::HealthState::Unknown => Health::Unknown,
                    engine_scheduler::HealthState::Healthy => Health::Active,
                    engine_scheduler::HealthState::Degraded => Health::Degraded,
                    engine_scheduler::HealthState::Unhealthy => Health::Isolated,
                    engine_scheduler::HealthState::Recovering => Health::Recovering,
                },
                latency_ms: item.latency.map(|value| value.as_secs_f64() * 1000.0),
            })
            .collect();
        self.emit(EventPayload::NodeHealthBatch { items });
    }

    pub async fn traffic_tick(&mut self) {
        if !matches!(self.status, HostStatus::Ready) {
            return;
        }
        if let Ok(traffic) = self.scheduler.core_mut().get_traffic_stats().await {
            self.emit(EventPayload::Traffic {
                uplink_bytes: traffic.uplink_bytes.to_string(),
                downlink_bytes: traffic.downlink_bytes.to_string(),
                sample_at: iso_utc_now(),
            });
        }
    }

    pub fn recover_proxy(&mut self) -> Result<(), ErrorCode> {
        if self.state.proxy_recovery.is_none() {
            return Ok(());
        }
        let result = self.restore_owned_proxy();
        write_pointer(&self.config.paths, &self.state)
            .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
        result
    }

    fn reply_from_cache(
        &mut self,
        command: Command,
        request: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, ErrorCode> {
        let request_id = request
            .get("requestId")
            .and_then(serde_json::Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        let fingerprint = fingerprint_json(request)?;
        if let Some(cached) = self.cache.get(request_id) {
            return if cached.fingerprint == fingerprint {
                Ok(Some(cached.reply.clone()))
            } else {
                Err(ErrorCode::RequestIdConflict)
            };
        }
        self.cache
            .retain(|_, entry| entry.last_seen.elapsed() < Duration::from_secs(600));
        if self.cache.len() > MAX_REQUEST_CACHE {
            let oldest = self
                .cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(id, _)| id.clone());
            if let Some(oldest) = oldest {
                self.cache.remove(&oldest);
            }
        }
        let _ = command;
        Ok(None)
    }

    fn remember_reply(
        &mut self,
        request: &serde_json::Value,
        reply: serde_json::Value,
    ) -> Result<(), ErrorCode> {
        let request_id = request
            .get("requestId")
            .and_then(serde_json::Value::as_str)
            .ok_or(ErrorCode::InvalidInput)?;
        self.cache.insert(
            request_id.to_owned(),
            CachedReply {
                fingerprint: fingerprint_json(request)?,
                reply,
                last_seen: Instant::now(),
            },
        );
        Ok(())
    }

    fn decode_request<T: DeserializeOwned>(
        command: Command,
        request: serde_json::Value,
    ) -> Result<Request<T>, ErrorCode> {
        let decoded: Request<T> =
            serde_json::from_value(request).map_err(|_| ErrorCode::InvalidInput)?;
        decoded.validate_envelope(command)?;
        Ok(decoded)
    }

    fn check_revision<T>(&self, request: &Request<T>) -> Result<(), ErrorCode> {
        if let Some(expected) = &request.expected_revision
            && expected.parse::<u64>().ok() != Some(self.snapshot.as_snapshot().revision.get())
        {
            return Err(ErrorCode::RevisionConflict);
        }
        Ok(())
    }

    pub async fn dispatch(
        &mut self,
        command: Command,
        request: serde_json::Value,
    ) -> serde_json::Value {
        if self.state_diverged && !command.is_query() {
            return api_err(ErrorCode::DiskMemoryDiverged, self.stamp());
        }
        let original = request.clone();
        if let Some(cached) = match self.reply_from_cache(command, &original) {
            Ok(cached) => cached,
            Err(code) => return api_err(code, self.stamp()),
        } {
            return cached;
        }
        if (command == Command::ImportSubmit
            && matches!(
                request
                    .pointer("/payload/input/kind")
                    .and_then(serde_json::Value::as_str),
                Some("subscription_create" | "subscription_url_replace")
            ))
            || command == Command::SubscriptionRefresh
        {
            return self.dispatch_subscription_download(command, request).await;
        }
        let result = match command {
            Command::AppSnapshot => self.app_snapshot(request).await,
            Command::NodesList => self.nodes_list(request).await,
            Command::ImportSubmit => self.import_submit(request).await,
            Command::ImportFromFile => self.import_from_file(request).await,
            Command::ConflictsList => self.conflicts_list(request).await,
            Command::ConflictResolve => self.conflict_resolve(request).await,
            Command::NodeCredentialsReplace => self.node_credentials_replace(request).await,
            Command::NodesRemove => self.nodes_remove(request).await,
            Command::SubscriptionsList => self.subscriptions_list(request).await,
            Command::SubscriptionSettingsSet => self.subscription_settings_set(request).await,
            Command::SubscriptionRefresh => Err(ErrorCode::InternalError),
            Command::GroupsList => self.groups_list(request).await,
            Command::GroupUpsert => self.group_upsert(request).await,
            Command::GroupRemove => self.group_remove(request).await,
            Command::RulesGet => self.rules_get(request).await,
            Command::RulesReplace => self.rules_replace(request).await,
            Command::HealthSettingsSet => self.health_settings_set(request).await,
            Command::ProbeStart => self.probe_start(request).await,
            Command::RuntimeSet => self.runtime_set(request).await,
            Command::UpdatesCheck => self.unsupported(Command::UpdatesCheck, request).await,
            Command::UpdateApply => self.unsupported(Command::UpdateApply, request).await,
            Command::CoreRollback => self.unsupported(Command::CoreRollback, request).await,
            Command::OperationGet => self.operation_get(request).await,
            Command::OperationCancel => self.operation_cancel(request).await,
            Command::ConfirmationOpen => self.confirmation_open(request).await,
            Command::EventsOpen => self.events_open(request).await,
            Command::EventsClose => self.events_close(request).await,
        };
        let reply = match result {
            Ok(value) => value,
            Err(code) => api_err(code, self.stamp()),
        };
        let _ = self.remember_reply(&original, reply.clone());
        reply
    }

    async fn unsupported(
        &mut self,
        command: Command,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let _: Request<serde_json::Value> = Self::decode_request(command, request)?;
        Err(ErrorCode::UnsupportedCapability)
    }

    fn runtime_dto(&self) -> RuntimeDto {
        let stamp = self.stamp();
        RuntimeDto {
            platform: Platform::Windows,
            arch: std::env::consts::ARCH.to_owned(),
            libc: None,
            support_status: match self.support_status {
                SupportStatus::Supported => SupportStatus::Supported,
                SupportStatus::Planned => SupportStatus::Planned,
                SupportStatus::Blocked => SupportStatus::Blocked,
                SupportStatus::IncompatibleVersion => SupportStatus::IncompatibleVersion,
            },
            phase: match self.status {
                HostStatus::Stopped => RuntimePhase::Stopped,
                HostStatus::Starting => RuntimePhase::Starting,
                HostStatus::Ready => RuntimePhase::Ready,
                HostStatus::Failed => RuntimePhase::Failed,
            },
            connection_mode: match self.state.connection_mode {
                ConnectionMode::SystemProxy => ConnectionMode::SystemProxy,
                ConnectionMode::LocalProxy => ConnectionMode::LocalProxy,
                ConnectionMode::Vpn => ConnectionMode::Vpn,
            },
            stamp,
            core_version: Some("v26.11.9".to_owned()),
            bridge_version: None,
            geo_version: None,
            sync_state: if self.state_diverged {
                SyncState::DiskMemoryDiverged
            } else {
                SyncState::InSync
            },
        }
    }

    async fn app_snapshot(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::AppSnapshot, request)?;
        let stamp = self.stamp();
        let _ = request;
        api_ok(
            AppSnapshotDto {
                api_version: plugin_sdk::public_dto::ApiVersion,
                stamp: self.stamp(),
                runtime: self.runtime_dto(),
                health_settings: self.health_settings(),
                node_count: self.snapshot.as_snapshot().nodes.len() as u32,
                groups: self.group_views(),
                geo_version: None,
                operations: self
                    .operations
                    .values()
                    .rev()
                    .take(64)
                    .filter_map(|operation| {
                        serde_json::to_vec(operation)
                            .ok()
                            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                    })
                    .collect(),
            },
            stamp,
        )
    }

    fn group_views(&self) -> Vec<GroupDto> {
        self.snapshot
            .as_snapshot()
            .groups
            .iter()
            .map(|group| GroupDto {
                id: group.id.0.to_string(),
                label: group.name.clone(),
                strategy: match group.strategy {
                    Strategy::Failover => plugin_sdk::public_dto::Strategy::Failover,
                    Strategy::LowestLatency { .. } => {
                        plugin_sdk::public_dto::Strategy::LowestLatency
                    }
                    Strategy::RoundRobin => plugin_sdk::public_dto::Strategy::RoundRobin,
                },
                node_ids: group
                    .members
                    .iter()
                    .filter_map(|member| match member {
                        Member::Node(node) => Some(node.0.to_string()),
                        Member::Group(_) => None,
                    })
                    .collect(),
                tolerance_ms: match group.strategy {
                    Strategy::LowestLatency { tolerance } => tolerance.as_secs_f64() * 1000.0,
                    _ => 0.0,
                },
                selected_node_id: self
                    .scheduler
                    .selected_node(group.id)
                    .map(|node| node.0.to_string()),
            })
            .collect()
    }

    fn health_settings(&self) -> HealthSettingsDto {
        let policy = self.scheduler.policy();
        HealthSettingsDto {
            interval_ms: policy.period.as_millis() as u32,
            timeout_ms: policy.timeout.as_millis() as u32,
            concurrency: policy.concurrency as u32,
            failures_to_isolate: policy.failures_to_unhealthy as u32,
            successes_to_recover: policy.successes_to_healthy as u32,
        }
    }

    async fn nodes_list(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let payload: Request<NodesListRequest> = Self::decode_request(Command::NodesList, request)?;
        if payload.payload.limit == 0 || payload.payload.limit > 500 {
            return Err(ErrorCode::InvalidInput);
        }
        let start = payload
            .payload
            .cursor
            .as_deref()
            .map(|value| decimal_id(value, "cursor"))
            .transpose()?
            .unwrap_or(0) as usize;
        let end =
            (start + payload.payload.limit as usize).min(self.snapshot.as_snapshot().nodes.len());
        let health: BTreeMap<_, _> = self
            .scheduler
            .health_observations()
            .into_iter()
            .map(|item| (item.node_id, item))
            .collect();
        let items = self.snapshot.as_snapshot().nodes[start..end]
            .iter()
            .map(|node| {
                let mut view = NodeViewDto::from_node(node);
                if !node.display_name.as_str().is_empty() {
                    view.label = node.display_name.as_str().to_owned();
                }
                if let Some(observed) = health.get(&node.id) {
                    view.health = match observed.state {
                        engine_scheduler::HealthState::Unknown => Health::Unknown,
                        engine_scheduler::HealthState::Healthy => Health::Active,
                        engine_scheduler::HealthState::Degraded => Health::Degraded,
                        engine_scheduler::HealthState::Unhealthy => Health::Isolated,
                        engine_scheduler::HealthState::Recovering => Health::Recovering,
                    };
                    view.latency_ms = observed
                        .latency
                        .map(|duration| duration.as_secs_f64() * 1000.0);
                }
                view
            })
            .collect();
        let stamp = self.stamp();
        api_ok(
            NodesListResponse {
                items,
                next_cursor: (end < self.snapshot.as_snapshot().nodes.len())
                    .then(|| end.to_string()),
            },
            stamp,
        )
    }

    async fn groups_list(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::GroupsList, request)?;
        let stamp = self.stamp();
        api_ok(
            Items {
                items: self.group_views(),
            },
            stamp,
        )
    }

    async fn subscriptions_list(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::SubscriptionsList, request)?;
        let stamp = self.stamp();
        let items = self
            .state
            .subscriptions
            .iter()
            .map(|item| SubscriptionDto {
                id: item.id.clone(),
                label: item.label.clone(),
                enabled: item.enabled,
                interval_seconds: item.interval_seconds,
                last_refresh_at: item.last_refresh_at.clone(),
                node_count: item.node_count,
            })
            .collect();
        api_ok(Items { items }, stamp)
    }

    async fn conflicts_list(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<OperationRequest>(Command::ConflictsList, request)?;
        let stamp = self.stamp();
        api_ok(Items::<ConflictDto> { items: Vec::new() }, stamp)
    }

    async fn rules_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::RulesGet, request)?;
        let stamp = self.stamp();
        api_ok(
            RulesResponse {
                rules: self
                    .snapshot
                    .as_snapshot()
                    .rules
                    .iter()
                    .map(rule_to_dto)
                    .collect(),
            },
            stamp,
        )
    }

    async fn operation_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<OperationRequest>(Command::OperationGet, request)?;
        let operation = self
            .operations
            .get(&request.payload.operation_id)
            .ok_or(ErrorCode::OperationNotFound)?;
        let bytes = serde_json::to_vec(operation).map_err(|_| ErrorCode::InternalError)?;
        let operation: OperationDto =
            serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InternalError)?;
        let stamp = self.stamp();
        api_ok(operation, stamp)
    }

    async fn operation_cancel(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<OperationRequest>(Command::OperationCancel, request)?;
        let operation = self
            .operations
            .get(&request.payload.operation_id)
            .ok_or(ErrorCode::OperationNotFound)?;
        if matches!(
            operation.state,
            OperationState::Applied | OperationState::Failed | OperationState::Cancelled
        ) {
            return Err(ErrorCode::CannotCancel);
        }
        if matches!(
            operation.state,
            OperationState::Queued | OperationState::Running
        ) {
            let _stamp = self.stamp();
            let mut changed = serde_json::from_slice::<OperationDto>(
                &serde_json::to_vec(operation).map_err(|_| ErrorCode::InternalError)?,
            )
            .map_err(|_| ErrorCode::InternalError)?;
            changed.state = OperationState::Cancelled;
            changed.stamp = self.stamp();
            self.operations.insert(changed.id.clone(), changed);
            let changed = self
                .operations
                .get(&request.payload.operation_id)
                .ok_or(ErrorCode::OperationNotFound)?;
            let bytes = serde_json::to_vec(changed).map_err(|_| ErrorCode::InternalError)?;
            let changed: OperationDto =
                serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InternalError)?;
            return api_ok(changed, self.stamp());
        }
        Err(ErrorCode::CannotCancel)
    }

    async fn events_open(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::EventsOpen, request)?;
        let stream_id = identifier("stream/").map_err(|_| ErrorCode::InternalError)?;
        self.events = Some(EventReceiver::new(
            stream_id.clone(),
            self.config.event_capacity,
        ));
        self.events_serialized.clear();
        let sequence = "0".to_owned();
        let snapshot = self.app_snapshot_value();
        let stamp = self.stamp();
        api_ok(
            EventSubscriptionDto {
                stream_id,
                sequence,
                snapshot,
            },
            stamp,
        )
    }

    fn app_snapshot_value(&self) -> AppSnapshotDto {
        let operations = self
            .operations
            .values()
            .rev()
            .filter_map(|operation| {
                serde_json::to_vec(operation)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            })
            .take(64)
            .collect();
        AppSnapshotDto {
            api_version: plugin_sdk::public_dto::ApiVersion,
            stamp: self.stamp(),
            runtime: self.runtime_dto(),
            health_settings: self.health_settings(),
            node_count: self.snapshot.as_snapshot().nodes.len() as u32,
            groups: self.group_views(),
            geo_version: None,
            operations,
        }
    }

    async fn events_close(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<EventsCloseRequest>(Command::EventsClose, request)?;
        let closed = self
            .events
            .as_ref()
            .is_some_and(|events| events.stream_id() == request.payload.stream_id);
        if closed {
            self.events = None;
            self.events_serialized.clear();
        }
        let stamp = self.stamp();
        api_ok(EventsCloseResponse { closed }, stamp)
    }

    async fn commit_change(
        &mut self,
        change: core_ir::ValidatedChange,
    ) -> Result<VersionStamp, ErrorCode> {
        self.commit_change_with(change, |_| {}).await
    }

    async fn commit_change_with(
        &mut self,
        change: core_ir::ValidatedChange,
        update_state: impl FnOnce(&mut PersistedState),
    ) -> Result<VersionStamp, ErrorCode> {
        let revision = change.snapshot().as_snapshot().revision.get();
        let encoded = change
            .snapshot()
            .to_stored()
            .encode()
            .map_err(|_| ErrorCode::InternalError)?;
        let snapshot_name = write_snapshot(&self.config.paths, revision, &encoded)
            .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
        let version = match self.store.with_mut(|store| {
            store
                .commit_staged_version()
                .map_err(|_| "vault-commit-failed".to_owned())
        }) {
            Ok(version) => version,
            Err(_) => {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                return Err(ErrorCode::DiskMemoryDiverged);
            }
        };
        let previous = self.state.clone();
        self.state.config_revision = revision;
        self.state.snapshot = snapshot_name;
        self.state.vault_version = vault_version_string(version);
        update_state(&mut self.state);
        if write_pointer(&self.config.paths, &self.state).is_err() {
            self.state = previous;
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.snapshot = change.snapshot().clone();
        if let Some(current) = self.scheduler.core().current_stamp() {
            let plan = RoutePlan::from_change(&change, ReloadMode::Replace);
            let receipt = self
                .scheduler
                .core_mut()
                .hot_reload(plan)
                .await
                .map_err(|_| ErrorCode::DeadlineUnknown)?;
            self.scheduler
                .accept_snapshot(change.snapshot().clone(), &receipt.stamp)
                .await
                .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
            let _ = current;
            self.emit(EventPayload::ConfigurationChanged {
                stamp: self.stamp(),
            });
            Ok(receipt.stamp)
        } else {
            self.emit(EventPayload::ConfigurationChanged {
                stamp: self.stamp(),
            });
            Ok(VersionStamp {
                instance_id: "stopped".to_owned(),
                epoch: 0,
                config_revision: revision,
            })
        }
    }

    async fn import_submit(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ImportRequest>(Command::ImportSubmit, request)?;
        self.check_revision(&request)?;
        let bytes = match &request.payload.input {
            SecretInput::ShareLinks { text } => Zeroizing::new(text.as_str().as_bytes().to_vec()),
            SecretInput::SubscriptionCreate { .. } | SecretInput::SubscriptionUrlReplace { .. } => {
                return Err(ErrorCode::InvalidInput);
            }
            SecretInput::NodeCredentials { .. } => return Err(ErrorCode::InvalidInput),
        };
        self.apply_import_bytes(bytes.as_slice()).await
    }

    pub fn prepare_subscription_download(
        &mut self,
        command: Command,
        request: serde_json::Value,
    ) -> Result<
        (
            Option<serde_json::Value>,
            Option<PendingSubscriptionDownload>,
        ),
        serde_json::Value,
    > {
        if self.state_diverged {
            return Err(api_err(ErrorCode::DiskMemoryDiverged, self.stamp()));
        }
        let original = request.clone();
        match self.reply_from_cache(command, &original) {
            Ok(Some(reply)) => return Ok((Some(reply), None)),
            Ok(None) => {}
            Err(code) => return Err(api_err(code, self.stamp())),
        }
        let revision = self.snapshot.as_snapshot().revision.get();
        let (action, url) = match command {
            Command::ImportSubmit => {
                let request =
                    match Self::decode_request::<ImportRequest>(Command::ImportSubmit, request) {
                        Ok(request) => request,
                        Err(code) => return Err(api_err(code, self.stamp())),
                    };
                if let Err(code) = self.check_revision(&request) {
                    return Err(api_err(code, self.stamp()));
                }
                match request.payload.input {
                    SecretInput::SubscriptionCreate { url } => (
                        SubscriptionDownloadAction::Import {
                            replacement_id: None,
                            label: "subscription".to_owned(),
                            enabled: true,
                            interval_seconds: 86_400,
                            url: Zeroizing::new(url.as_str().to_owned()),
                        },
                        Zeroizing::new(url.as_str().to_owned()),
                    ),
                    SecretInput::SubscriptionUrlReplace {
                        subscription_id,
                        url,
                    } => {
                        let existing = self
                            .state
                            .subscriptions
                            .iter()
                            .find(|item| item.id == subscription_id);
                        let Some(existing) = existing else {
                            return Err(api_err(ErrorCode::OperationNotFound, self.stamp()));
                        };
                        (
                            SubscriptionDownloadAction::Import {
                                replacement_id: Some(subscription_id),
                                label: existing.label.clone(),
                                enabled: existing.enabled,
                                interval_seconds: existing.interval_seconds,
                                url: Zeroizing::new(url.as_str().to_owned()),
                            },
                            Zeroizing::new(url.as_str().to_owned()),
                        )
                    }
                    _ => return Err(api_err(ErrorCode::InvalidInput, self.stamp())),
                }
            }
            Command::SubscriptionRefresh => {
                let request = match Self::decode_request::<IdRequest>(
                    Command::SubscriptionRefresh,
                    request,
                ) {
                    Ok(request) => request,
                    Err(code) => return Err(api_err(code, self.stamp())),
                };
                if let Err(code) = self.check_revision(&request) {
                    return Err(api_err(code, self.stamp()));
                }
                let Some(item) = self
                    .state
                    .subscriptions
                    .iter()
                    .find(|item| item.id == request.payload.id)
                else {
                    return Err(api_err(ErrorCode::InvalidInput, self.stamp()));
                };
                if !item.enabled {
                    return Err(api_err(ErrorCode::UnsupportedCapability, self.stamp()));
                }
                let url = match self.store.with_secret(SecretRef(item.url_ref), |bytes| {
                    std::str::from_utf8(bytes)
                        .map(|value| Zeroizing::new(value.to_owned()))
                        .map_err(|_| ErrorCode::InvalidInput)
                }) {
                    Ok(Ok(url)) => url,
                    Ok(Err(code)) => return Err(api_err(code, self.stamp())),
                    Err(_) => return Err(api_err(ErrorCode::SecretUnavailable, self.stamp())),
                };
                (
                    SubscriptionDownloadAction::Refresh {
                        id: request.payload.id,
                    },
                    url,
                )
            }
            _ => return Err(api_err(ErrorCode::InvalidInput, self.stamp())),
        };
        Ok((
            None,
            Some(PendingSubscriptionDownload {
                url,
                completion: SubscriptionDownloadCompletion {
                    original,
                    revision,
                    action,
                    command,
                },
            }),
        ))
    }

    async fn dispatch_subscription_download(
        &mut self,
        command: Command,
        request: serde_json::Value,
    ) -> serde_json::Value {
        let (cached, pending) = match self.prepare_subscription_download(command, request) {
            Ok(prepared) => prepared,
            Err(reply) => return reply,
        };
        if let Some(reply) = cached {
            return reply;
        }
        let Some(pending) = pending else {
            return api_err(ErrorCode::InternalError, self.stamp());
        };
        match pending.download().await {
            Ok(downloaded) => self.complete_subscription_download(downloaded).await,
            Err(failure) => {
                let (completion, code) = *failure;
                self.complete_subscription_error(completion, code)
            }
        }
    }

    pub async fn complete_subscription_download(
        &mut self,
        downloaded: DownloadedSubscription,
    ) -> serde_json::Value {
        let DownloadedSubscription { body, completion } = downloaded;
        let result = self.complete_subscription_inner(&body, &completion).await;
        let reply = match result {
            Ok(reply) => reply,
            Err(code) => api_err(code, self.stamp()),
        };
        let _ = self.remember_reply(&completion.original, reply.clone());
        reply
    }

    pub fn complete_subscription_error(
        &mut self,
        completion: SubscriptionDownloadCompletion,
        code: ErrorCode,
    ) -> serde_json::Value {
        let code = if self.state_diverged {
            ErrorCode::DiskMemoryDiverged
        } else if self.snapshot.as_snapshot().revision.get() != completion.revision {
            ErrorCode::RevisionConflict
        } else {
            code
        };
        let reply = api_err(code, self.stamp());
        let _ = self.remember_reply(&completion.original, reply.clone());
        reply
    }

    async fn complete_subscription_inner(
        &mut self,
        body: &[u8],
        completion: &SubscriptionDownloadCompletion,
    ) -> Result<serde_json::Value, ErrorCode> {
        if self.state_diverged {
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        if self.snapshot.as_snapshot().revision.get() != completion.revision {
            return Err(ErrorCode::RevisionConflict);
        }
        let staged_url = match &completion.action {
            SubscriptionDownloadAction::Import { url, .. } => Some(
                self.store
                    .with_mut(|store| store.put(url.as_bytes()).map_err(|_| "store".to_owned()))
                    .map_err(|_| ErrorCode::SecretUnavailable)?,
            ),
            SubscriptionDownloadAction::Refresh { .. } => None,
        };
        let current = self.snapshot.as_snapshot().clone();
        let prepared = match self.store.with_mut(|store| {
            prepare_import(&current, body, store, BatchPolicy::Atomic)
                .map_err(|_| "subscription".to_owned())
        }) {
            Ok(prepared) => prepared,
            Err(_) => {
                if let Some(url_ref) = staged_url {
                    let mut store = self.store.clone();
                    let _ = store.delete_staged(url_ref);
                }
                return Err(ErrorCode::InvalidInput);
            }
        };
        let count = prepared.staged_count() as u32;
        let change = prepared.into_change();
        match &completion.action {
            SubscriptionDownloadAction::Import {
                replacement_id,
                label,
                enabled,
                interval_seconds,
                url: _,
            } => {
                let url_ref = staged_url.ok_or(ErrorCode::InternalError)?;
                let id = replacement_id
                    .clone()
                    .unwrap_or(identifier("subscription/").map_err(|_| ErrorCode::InternalError)?);
                let subscription = PersistedSubscription {
                    id: id.clone(),
                    label: label.clone(),
                    enabled: *enabled,
                    interval_seconds: *interval_seconds,
                    last_refresh_at: Some(iso_utc_now()),
                    node_count: count,
                    url_ref: url_ref.0,
                };
                self.commit_change_with(change, move |state| {
                    state.subscriptions.retain(|item| item.id != id);
                    state.subscriptions.push(subscription);
                })
                .await?;
                self.finish_operation(OperationKind::Import)
            }
            SubscriptionDownloadAction::Refresh { id } => {
                let id = id.clone();
                self.commit_change_with(change, move |state| {
                    if let Some(subscription) =
                        state.subscriptions.iter_mut().find(|item| item.id == id)
                    {
                        subscription.node_count = count;
                        subscription.last_refresh_at = Some(iso_utc_now());
                    }
                })
                .await?;
                self.finish_operation(match completion.command {
                    Command::SubscriptionRefresh => OperationKind::SubscriptionRefresh,
                    _ => OperationKind::Import,
                })
            }
        }
    }

    async fn apply_import_bytes(&mut self, bytes: &[u8]) -> Result<serde_json::Value, ErrorCode> {
        let current = self.snapshot.as_snapshot().clone();
        let prepared = self
            .store
            .with_mut(|store| {
                prepare_import(&current, bytes, store, BatchPolicy::Atomic).map_err(|error| {
                    match error {
                        protocol_parser::ParseError::Storage => "secret-store".to_owned(),
                        protocol_parser::ParseError::StagingCleanup => "staging-cleanup".to_owned(),
                        _ => "parse-failed".to_owned(),
                    }
                })
            })
            .map_err(|error| match error.as_str() {
                "secret-store" => ErrorCode::SecretUnavailable,
                "staging-cleanup" => ErrorCode::DiskMemoryDiverged,
                _ => ErrorCode::InvalidInput,
            })?;
        self.finish_import(prepared).await
    }

    async fn finish_import(
        &mut self,
        prepared: PreparedImport,
    ) -> Result<serde_json::Value, ErrorCode> {
        let change = prepared.into_change();
        self.commit_change(change).await?;
        self.finish_import_operation()
    }

    fn finish_import_operation(&mut self) -> Result<serde_json::Value, ErrorCode> {
        self.finish_operation(OperationKind::Import)
    }

    fn finish_operation(&mut self, kind: OperationKind) -> Result<serde_json::Value, ErrorCode> {
        let operation = self
            .operation(kind, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        self.emit(EventPayload::OperationChanged { operation });
        let operation = self
            .operations
            .last_key_value()
            .map(|(id, _)| id.clone())
            .ok_or(ErrorCode::InternalError)?;
        let stamp = self.stamp();
        api_ok(
            Accepted {
                operation_id: operation,
            },
            stamp,
        )
    }

    async fn import_from_file(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ImportFileRequest>(Command::ImportFromFile, request)?;
        self.check_revision(&request)?;
        let mut ticket = self
            .imports
            .remove(&request.payload.import_ticket)
            .ok_or(ErrorCode::InvalidInput)?;
        if ticket.staged_at.elapsed() > STAGED_IMPORT_TTL {
            return Err(ErrorCode::InvalidInput);
        }
        let result = self.apply_import_bytes(&ticket.bytes).await;
        ticket.bytes.zeroize();
        result
    }

    pub fn stage_import_file(&mut self, bytes: Zeroizing<Vec<u8>>) -> Result<String, ErrorCode> {
        if bytes.is_empty() || bytes.len() > MAX_INPUT_BYTES {
            return Err(ErrorCode::InvalidInput);
        }
        self.imports
            .retain(|_, ticket| ticket.staged_at.elapsed() <= STAGED_IMPORT_TTL);
        if self.imports.len() >= MAX_IMPORT_TICKETS {
            return Err(ErrorCode::InvalidInput);
        }
        let ticket = identifier("import-ticket/").map_err(|_| ErrorCode::InternalError)?;
        self.imports.insert(
            ticket.clone(),
            StagedImport {
                bytes,
                staged_at: Instant::now(),
            },
        );
        Ok(ticket)
    }

    async fn group_upsert(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<GroupDraftDto>(Command::GroupUpsert, request)?;
        self.check_revision(&request)?;
        if request.payload.label.is_empty() || request.payload.node_ids.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        let id = request
            .payload
            .id
            .as_deref()
            .map(|value| decimal_id(value, "node"))
            .transpose()?
            .map(GroupId)
            .unwrap_or_else(|| {
                GroupId(
                    self.snapshot
                        .as_snapshot()
                        .groups
                        .iter()
                        .map(|group| group.id.0)
                        .max()
                        .unwrap_or(0)
                        + 1,
                )
            });
        let tolerance = match request.payload.strategy {
            plugin_sdk::public_dto::Strategy::Failover
            | plugin_sdk::public_dto::Strategy::RoundRobin => {
                if request.payload.tolerance_ms != 0.0 {
                    return Err(ErrorCode::InvalidInput);
                }
                None
            }
            plugin_sdk::public_dto::Strategy::LowestLatency => {
                if request.payload.tolerance_ms != 50.0 {
                    return Err(ErrorCode::InvalidInput);
                }
                Some(Duration::from_millis(50))
            }
        };
        let strategy = match request.payload.strategy {
            plugin_sdk::public_dto::Strategy::Failover => Strategy::Failover,
            plugin_sdk::public_dto::Strategy::LowestLatency => Strategy::LowestLatency {
                tolerance: tolerance.ok_or(ErrorCode::InvalidInput)?,
            },
            plugin_sdk::public_dto::Strategy::RoundRobin => Strategy::RoundRobin,
        };
        let members = request
            .payload
            .node_ids
            .iter()
            .map(|id| decimal_id(id, "node").map(|id| Member::Node(NodeId(id))))
            .collect::<Result<Vec<_>, _>>()?;
        let group = ProxyGroup {
            id,
            name: request.payload.label.clone(),
            strategy,
            members,
        };
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        candidate.groups.retain(|existing| existing.id != id);
        candidate.groups.push(group);
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.apply_change_accepted(change, OperationKind::ConfigApply)
            .await
    }

    async fn group_remove(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<GroupRemoveRequest>(Command::GroupRemove, request)?;
        self.check_revision(&request)?;
        self.consume_confirmation(
            &request.payload.confirmation_id,
            &ConfirmationRequest::RemoveGroup {
                group_id: request.payload.id.clone(),
            },
            request.expected_revision.as_deref(),
        )?;
        let id = GroupId(decimal_id(&request.payload.id, "group")?);
        if self
            .snapshot
            .as_snapshot()
            .rules
            .iter()
            .any(|rule| rule.action == Action::Group(id))
        {
            return Err(ErrorCode::Referenced);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        candidate.groups.retain(|group| group.id != id);
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.apply_change_accepted(change, OperationKind::ConfigApply)
            .await
    }

    async fn rules_replace(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ReplaceRules>(Command::RulesReplace, request)?;
        self.check_revision(&request)?;
        let rules = request
            .payload
            .rules
            .iter()
            .map(rule_from_dto)
            .collect::<Result<Vec<_>, _>>()?;
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        candidate.rules = rules;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.apply_change_accepted(change, OperationKind::ConfigApply)
            .await
    }

    async fn nodes_remove(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<NodesRemoveRequest>(Command::NodesRemove, request)?;
        self.check_revision(&request)?;
        self.consume_confirmation(
            &request.payload.confirmation_id,
            &ConfirmationRequest::RemoveNodes {
                node_ids: request.payload.node_ids.clone(),
            },
            request.expected_revision.as_deref(),
        )?;
        let ids: BTreeSet<NodeId> = request
            .payload
            .node_ids
            .iter()
            .map(|id| decimal_id(id, "node").map(NodeId))
            .collect::<Result<_, _>>()?;
        if self.snapshot.as_snapshot().groups.iter().any(|group| {
            group
                .members
                .iter()
                .any(|member| matches!(member, Member::Node(id) if ids.contains(id)))
        }) || self
            .snapshot
            .as_snapshot()
            .rules
            .iter()
            .any(|rule| matches!(rule.action, Action::Node(id) if ids.contains(&id)))
        {
            return Err(ErrorCode::Referenced);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        candidate.nodes.retain(|node| !ids.contains(&node.id));
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.apply_change_accepted(change, OperationKind::ConfigApply)
            .await
    }

    async fn node_credentials_replace(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<SecretReplaceRequest>(Command::NodeCredentialsReplace, request)?;
        self.check_revision(&request)?;
        let node_id = NodeId(decimal_id(&request.payload.node_id, "node")?);
        let mut candidate = self.snapshot.as_snapshot().clone();
        let node = candidate
            .nodes
            .iter_mut()
            .find(|node| node.id == node_id)
            .ok_or(ErrorCode::InvalidInput)?;
        let credential = request.payload.value.as_bytes();
        let credential_id = self
            .store
            .with_mut(|store| {
                store
                    .credential_id(credential)
                    .map_err(|_| "credential".to_owned())
            })
            .map_err(|_| ErrorCode::SecretUnavailable)?;
        let credentials = self
            .store
            .with_mut(|store| store.put(credential).map_err(|_| "put".to_owned()))
            .map_err(|_| ErrorCode::SecretUnavailable)?;
        node.credentials = credentials;
        node.credential_id = credential_id.clone();
        node.fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: node.protocol,
            address: node.endpoint.address(),
            port: node.endpoint.port().get(),
            credential_id: credential_id.as_bytes(),
            transport: node.link.transport,
            security: node.link.security,
            sni: node.link.sni.as_deref(),
            path_or_service_name: node.link.path_or_service_name.as_deref(),
        })
        .map_err(|_| ErrorCode::InvalidInput)?;
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.apply_change_accepted(change, OperationKind::SecretReplace)
            .await
    }

    async fn health_settings_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<HealthSettingsDto>(Command::HealthSettingsSet, request)?;
        self.check_revision(&request)?;
        let policy = ProbePolicy {
            period: Duration::from_millis(request.payload.interval_ms as u64),
            timeout: Duration::from_millis(request.payload.timeout_ms as u64),
            concurrency: request.payload.concurrency as usize,
            failures_to_unhealthy: request.payload.failures_to_isolate as u8,
            successes_to_healthy: request.payload.successes_to_recover as u8,
        };
        self.scheduler
            .set_policy(policy)
            .map_err(|_| ErrorCode::InvalidInput)?;
        let stamp = self.stamp();
        api_ok(
            self.operation(OperationKind::ConfigApply, OperationState::Applied)
                .map(|_| Accepted {
                    operation_id: self.operations.last_key_value().unwrap().0.clone(),
                })
                .map_err(|_| ErrorCode::InternalError)?,
            stamp,
        )
    }

    async fn probe_start(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ProbeRequest>(Command::ProbeStart, request)?;
        let nodes = if request.payload.node_ids.is_empty() {
            self.snapshot
                .as_snapshot()
                .nodes
                .iter()
                .map(|node| node.id)
                .collect()
        } else {
            request
                .payload
                .node_ids
                .iter()
                .map(|id| decimal_id(id, "node").map(NodeId))
                .collect::<Result<Vec<_>, _>>()?
        };
        self.scheduler
            .probe_round_for(nodes)
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.emit_health_batch();
        let operation = self
            .operation(OperationKind::Probe, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        self.emit(EventPayload::OperationChanged {
            operation: {
                let bytes = serde_json::to_vec(&operation).map_err(|_| ErrorCode::InternalError)?;
                serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InternalError)?
            },
        });
        let stamp = self.stamp();
        api_ok(
            Accepted {
                operation_id: operation.id,
            },
            stamp,
        )
    }

    async fn runtime_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<RuntimeRequest>(Command::RuntimeSet, request)?;
        let mode = match request.payload.mode {
            ConnectionMode::Vpn => return Err(ErrorCode::UnsupportedCapability),
            ConnectionMode::SystemProxy => ConnectionMode::SystemProxy,
            ConnectionMode::LocalProxy => ConnectionMode::LocalProxy,
        };
        match request.payload.action {
            RuntimeAction::Start => {
                if matches!(mode, ConnectionMode::SystemProxy) && !self.config.proxy_enabled {
                    return Err(ErrorCode::UnsupportedCapability);
                }
                self.restore_owned_proxy()?;
                let previous_proxy = if matches!(mode, ConnectionMode::SystemProxy) {
                    Some(self.proxy.read().map_err(|_| ErrorCode::PermissionDenied)?)
                } else {
                    None
                };
                self.status = HostStatus::Starting;
                self.emit(EventPayload::RuntimeChanged {
                    runtime: self.runtime_dto(),
                });
                let start = self.scheduler.start(self.snapshot.clone()).await;
                let stamp = match start {
                    Ok(stamp) => stamp,
                    Err(_) => {
                        self.status = HostStatus::Failed;
                        self.emit(EventPayload::RuntimeChanged {
                            runtime: self.runtime_dto(),
                        });
                        return Err(ErrorCode::CoreUnavailable);
                    }
                };
                if matches!(mode, ConnectionMode::SystemProxy) {
                    let expected = ProxySettings::system_proxy(self.config.socks_port);
                    if self.proxy.write(&expected).is_err() {
                        self.status = HostStatus::Failed;
                        self.emit(EventPayload::RuntimeChanged {
                            runtime: self.runtime_dto(),
                        });
                        let _ = self.scheduler.stop().await;
                        return Err(ErrorCode::PermissionDenied);
                    }
                    self.state.proxy_recovery = previous_proxy;
                }
                self.state.connection_mode = mode;
                self.status = HostStatus::Ready;
                if write_pointer(&self.config.paths, &self.state).is_err() {
                    let _ = self.restore_owned_proxy();
                    let _ = self.scheduler.stop().await;
                    self.state.connection_mode = ConnectionMode::LocalProxy;
                    self.status = HostStatus::Failed;
                    self.emit(EventPayload::RuntimeChanged {
                        runtime: self.runtime_dto(),
                    });
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                self.emit(EventPayload::RuntimeChanged {
                    runtime: self.runtime_dto(),
                });
                let _ = stamp;
            }
            RuntimeAction::Stop => {
                self.scheduler
                    .stop()
                    .await
                    .map_err(|_| ErrorCode::CoreUnavailable)?;
                let restored = self.restore_owned_proxy();
                self.state.connection_mode = ConnectionMode::LocalProxy;
                self.status = HostStatus::Stopped;
                write_pointer(&self.config.paths, &self.state)
                    .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
                self.emit(EventPayload::RuntimeChanged {
                    runtime: self.runtime_dto(),
                });
                restored?;
            }
        }
        let operation = self
            .operation(OperationKind::Runtime, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        let operation_event: OperationDto = serde_json::from_value(
            serde_json::to_value(&operation).map_err(|_| ErrorCode::InternalError)?,
        )
        .map_err(|_| ErrorCode::InternalError)?;
        self.emit(EventPayload::OperationChanged {
            operation: operation_event,
        });
        let stamp = self.stamp();
        api_ok(
            Accepted {
                operation_id: operation.id,
            },
            stamp,
        )
    }

    fn restore_owned_proxy(&mut self) -> Result<(), ErrorCode> {
        let Some(previous) = self.state.proxy_recovery.clone() else {
            return Ok(());
        };
        let owned = ProxySettings::system_proxy(self.config.socks_port);
        let current = self.proxy.read().map_err(|_| ErrorCode::PermissionDenied)?;
        if current == owned {
            self.proxy
                .write(&previous)
                .map_err(|_| ErrorCode::PermissionDenied)?;
        } else {
            // Another process changed it: never overwrite.
            self.state.proxy_recovery = None;
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.state.proxy_recovery = None;
        Ok(())
    }

    async fn confirmation_open(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let (cached, pending) = match self.prepare_confirmation(request) {
            Ok(prepared) => prepared,
            Err(reply) => return Ok(reply),
        };
        if let Some(reply) = cached {
            return Ok(reply);
        }
        let prepared = pending.ok_or(ErrorCode::InternalError)?;
        let (prompt, completion) = prepared.into_parts();
        let backend = Arc::clone(&self.confirmation);
        let accepted = tokio::task::spawn_blocking(move || backend.confirm(prompt))
            .await
            .map_err(|_| ErrorCode::InternalError)?;
        Ok(self.complete_confirmation(completion, accepted))
    }

    pub fn prepare_confirmation(
        &mut self,
        request: serde_json::Value,
    ) -> Result<(Option<serde_json::Value>, Option<PreparedConfirmation>), serde_json::Value> {
        if self.state_diverged {
            return Err(api_err(ErrorCode::DiskMemoryDiverged, self.stamp()));
        }
        let original = request.clone();
        match self.reply_from_cache(Command::ConfirmationOpen, &original) {
            Ok(Some(reply)) => return Ok((Some(reply), None)),
            Ok(None) => {}
            Err(code) => return Err(api_err(code, self.stamp())),
        }
        let request =
            match Self::decode_request::<ConfirmationRequest>(Command::ConfirmationOpen, request) {
                Ok(request) => request,
                Err(code) => return Err(api_err(code, self.stamp())),
            };
        let (title, summary, targets, fingerprint) =
            match self.confirmation_summary(&request.payload) {
                Ok(summary) => summary,
                Err(code) => return Err(api_err(code, self.stamp())),
            };
        let prompt = ConfirmationPrompt {
            request: request.payload,
            title,
            summary,
            targets,
            config_revision: self.snapshot.as_snapshot().revision.get(),
        };
        Ok((
            None,
            Some(PreparedConfirmation {
                prompt,
                completion: ConfirmationCompletion {
                    original,
                    request_fingerprint: fingerprint,
                    revision: self.snapshot.as_snapshot().revision.get(),
                },
            }),
        ))
    }

    pub fn complete_confirmation(
        &mut self,
        completion: ConfirmationCompletion,
        accepted: bool,
    ) -> serde_json::Value {
        let result = (|| {
            if self.state_diverged {
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            if self.snapshot.as_snapshot().revision.get() != completion.revision {
                return Err(ErrorCode::RevisionConflict);
            }
            self.complete_confirmation_unchecked(&completion, accepted)
        })();
        let reply = match result {
            Ok(reply) => reply,
            Err(code) => api_err(code, self.stamp()),
        };
        let _ = self.remember_reply(&completion.original, reply.clone());
        reply
    }

    fn complete_confirmation_unchecked(
        &mut self,
        completion: &ConfirmationCompletion,
        accepted: bool,
    ) -> Result<serde_json::Value, ErrorCode> {
        if !accepted {
            let stamp = self.stamp();
            return api_ok(
                ConfirmationResponse {
                    confirmation_id: None,
                },
                stamp,
            );
        }
        let id = identifier("confirmation/").map_err(|_| ErrorCode::InternalError)?;
        self.confirmations.insert(
            id.clone(),
            ConfirmationToken {
                request_fingerprint: completion.request_fingerprint,
                revision: completion.revision,
                expires: Instant::now() + CONFIRMATION_TIMEOUT,
            },
        );
        let stamp = self.stamp();
        api_ok(
            ConfirmationResponse {
                confirmation_id: Some(id),
            },
            stamp,
        )
    }

    fn confirmation_summary(
        &self,
        request: &ConfirmationRequest,
    ) -> Result<(String, String, Vec<String>, [u8; 32]), ErrorCode> {
        let (title, summary, targets) = match request {
            ConfirmationRequest::RemoveNodes { node_ids } => {
                let targets = node_ids
                    .iter()
                    .map(|id| {
                        self.snapshot
                            .as_snapshot()
                            .nodes
                            .iter()
                            .find(|node| node.id.0.to_string() == *id)
                            .map(|node| {
                                format!(
                                    "{} ({})",
                                    node.display_name.as_str(),
                                    node.endpoint.address()
                                )
                            })
                            .unwrap_or_else(|| id.clone())
                    })
                    .collect();
                (
                    "确认删除节点",
                    "此操作将移除节点及其关联凭据引用。",
                    targets,
                )
            }
            ConfirmationRequest::RemoveGroup { group_id } => (
                "确认删除策略组",
                "此操作会删除策略组，不改变节点凭据。",
                vec![group_id.clone()],
            ),
            ConfirmationRequest::ReplaceConflict { conflict_id } => (
                "确认覆盖节点冲突",
                "将用新导入内容替换现有节点。",
                vec![conflict_id.clone()],
            ),
            ConfirmationRequest::ApplyUpdate { offer_id } => (
                "确认应用更新",
                "本版本不支持 M4 更新，确认后仍会返回能力拒绝。",
                vec![offer_id.clone()],
            ),
            ConfirmationRequest::RollbackCore { version_id } => (
                "确认核心回退",
                "本版本不支持 M4 核心回退。",
                vec![version_id.clone()],
            ),
        };
        let fingerprint = fingerprint_json(
            &serde_json::to_value(request).map_err(|_| ErrorCode::InternalError)?,
        )?;
        Ok((title.to_owned(), summary.to_owned(), targets, fingerprint))
    }

    fn consume_confirmation(
        &mut self,
        id: &str,
        action: &ConfirmationRequest,
        expected_revision: Option<&str>,
    ) -> Result<(), ErrorCode> {
        let token = self
            .confirmations
            .remove(id)
            .ok_or(ErrorCode::ConfirmationRequired)?;
        let actual =
            fingerprint_json(&serde_json::to_value(action).map_err(|_| ErrorCode::InternalError)?)?;
        if Instant::now() > token.expires
            || token.request_fingerprint != actual
            || expected_revision.and_then(|value| value.parse::<u64>().ok()) != Some(token.revision)
        {
            return Err(ErrorCode::ConfirmationRequired);
        }
        Ok(())
    }

    async fn conflict_resolve(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ResolveConflict>(Command::ConflictResolve, request)?;
        self.check_revision(&request)?;
        if !matches!(
            request.payload.resolution,
            plugin_sdk::public_dto::Resolution::Cancel
        ) {
            return Err(ErrorCode::UnsupportedCapability);
        }
        self.apply_operation_json(OperationKind::Import, OperationState::Cancelled)
    }

    async fn subscription_settings_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<SubscriptionSettingsRequest>(
            Command::SubscriptionSettingsSet,
            request,
        )?;
        self.check_revision(&request)?;
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let exists = self
            .state
            .subscriptions
            .iter()
            .any(|item| item.id == request.payload.id);
        if !exists {
            return Err(ErrorCode::InvalidInput);
        }
        let id = request.payload.id;
        let enabled = request.payload.enabled;
        let interval_seconds = request.payload.interval_seconds;
        self.commit_change_with(change, move |state| {
            if let Some(item) = state.subscriptions.iter_mut().find(|item| item.id == id) {
                item.enabled = enabled;
                item.interval_seconds = interval_seconds;
            }
        })
        .await?;
        self.apply_operation_json(OperationKind::SubscriptionRefresh, OperationState::Applied)
    }

    fn apply_operation_json(
        &mut self,
        kind: OperationKind,
        state: OperationState,
    ) -> Result<serde_json::Value, ErrorCode> {
        let operation = self
            .operation(kind, state)
            .map_err(|_| ErrorCode::InternalError)?;
        let stamp = self.stamp();
        api_ok(
            Accepted {
                operation_id: operation.id,
            },
            stamp,
        )
    }

    async fn apply_change_accepted(
        &mut self,
        change: core_ir::ValidatedChange,
        kind: OperationKind,
    ) -> Result<serde_json::Value, ErrorCode> {
        self.commit_change(change).await?;
        let operation = self
            .operation(kind, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        let stamp = self.stamp();
        api_ok(
            Accepted {
                operation_id: operation.id,
            },
            stamp,
        )
    }

    fn next_revision(&self) -> Result<std::num::NonZeroU64, ErrorCode> {
        std::num::NonZeroU64::new(
            self.snapshot
                .as_snapshot()
                .revision
                .get()
                .checked_add(1)
                .ok_or(ErrorCode::InvalidInput)?,
        )
        .ok_or(ErrorCode::InvalidInput)
    }
}

fn rule_to_dto(rule: &RoutingRule) -> plugin_sdk::public_dto::RuleDto {
    use plugin_sdk::public_dto::{
        DomainDto, IpDto, Network as DtoNetwork, PortRangeDto, RuleDto, Sniff as DtoSniff,
    };
    RuleDto {
        id: rule.id.0.to_string(),
        enabled: rule.enabled,
        domains: rule
            .when
            .domains
            .iter()
            .map(|value| match value {
                DomainMatch::Exact(value) => DomainDto::Exact {
                    value: value.clone(),
                },
                DomainMatch::Suffix(value) => DomainDto::Suffix {
                    value: value.clone(),
                },
                DomainMatch::Keyword(value) => DomainDto::Keyword {
                    value: value.clone(),
                },
                DomainMatch::GeoSite(value) => DomainDto::Geosite { tag: value.clone() },
            })
            .collect(),
        ips: rule
            .when
            .ips
            .iter()
            .map(|value| match value {
                IpMatch::Cidr(cidr) => IpDto::Cidr {
                    value: format!("{}/{}", cidr.network(), cidr.prefix_len()),
                },
                IpMatch::GeoIp(value) => IpDto::Geoip { tag: value.clone() },
            })
            .collect(),
        ports: rule
            .when
            .ports
            .iter()
            .map(|range| PortRangeDto {
                first: range.first(),
                last: range.last(),
            })
            .collect(),
        networks: rule
            .when
            .networks
            .iter()
            .map(|value| match value {
                Network::Tcp => DtoNetwork::Tcp,
                Network::Udp => DtoNetwork::Udp,
            })
            .collect(),
        sniff: rule
            .when
            .sniff
            .iter()
            .map(|value| match value {
                SniffProtocol::Http => DtoSniff::Http,
                SniffProtocol::Tls => DtoSniff::Tls,
                SniffProtocol::Quic => DtoSniff::Quic,
                SniffProtocol::BitTorrent => DtoSniff::Bittorrent,
            })
            .collect(),
        action: match rule.action {
            Action::Direct => plugin_sdk::public_dto::ActionDto::Direct,
            Action::Reject => plugin_sdk::public_dto::ActionDto::Reject,
            Action::Node(node) => plugin_sdk::public_dto::ActionDto::Node {
                node_id: node.0.to_string(),
            },
            Action::Group(group) => plugin_sdk::public_dto::ActionDto::Group {
                group_id: group.0.to_string(),
            },
        },
    }
}

fn rule_from_dto(rule: &plugin_sdk::public_dto::RuleDto) -> Result<RoutingRule, ErrorCode> {
    use plugin_sdk::public_dto::{ActionDto, DomainDto, IpDto, Network as DtoNetwork};
    let domains = rule
        .domains
        .iter()
        .map(|value| match value {
            DomainDto::Exact { value } => DomainMatch::Exact(value.clone()),
            DomainDto::Suffix { value } => DomainMatch::Suffix(value.clone()),
            DomainDto::Keyword { value } => DomainMatch::Keyword(value.clone()),
            DomainDto::Geosite { tag } => DomainMatch::GeoSite(tag.clone()),
        })
        .collect();
    let ips = rule
        .ips
        .iter()
        .map(|value| match value {
            IpDto::Cidr { value } => {
                let (address, prefix) = value.rsplit_once('/').ok_or(ErrorCode::InvalidInput)?;
                let address = address.parse().map_err(|_| ErrorCode::InvalidInput)?;
                let prefix = prefix.parse().map_err(|_| ErrorCode::InvalidInput)?;
                IpCidr::new(address, prefix)
                    .map(IpMatch::Cidr)
                    .map_err(|_| ErrorCode::InvalidInput)
            }
            IpDto::Geoip { tag } => Ok(IpMatch::GeoIp(tag.clone())),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ports = rule
        .ports
        .iter()
        .map(|range| PortRange::new(range.first, range.last).map_err(|_| ErrorCode::InvalidInput))
        .collect::<Result<Vec<_>, _>>()?;
    let networks = rule
        .networks
        .iter()
        .map(|value| match value {
            DtoNetwork::Tcp => Network::Tcp,
            DtoNetwork::Udp => Network::Udp,
        })
        .collect();
    let sniff = rule
        .sniff
        .iter()
        .map(|value| match value {
            plugin_sdk::public_dto::Sniff::Http => SniffProtocol::Http,
            plugin_sdk::public_dto::Sniff::Tls => SniffProtocol::Tls,
            plugin_sdk::public_dto::Sniff::Quic => SniffProtocol::Quic,
            plugin_sdk::public_dto::Sniff::Bittorrent => SniffProtocol::BitTorrent,
        })
        .collect();
    let action = match &rule.action {
        ActionDto::Direct => Action::Direct,
        ActionDto::Reject => Action::Reject,
        ActionDto::Node { node_id } => Action::Node(NodeId(decimal_id(node_id, "node")?)),
        ActionDto::Group { group_id } => Action::Group(GroupId(decimal_id(group_id, "group")?)),
    };
    Ok(RoutingRule {
        id: RuleId(decimal_id(&rule.id, "rule")?),
        enabled: rule.enabled,
        when: core_ir::Match {
            domains,
            ips,
            ports,
            networks,
            sniff,
        },
        action,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use core_ir::{CredentialId, DisplayName, Snapshot};
    use plugin_sdk::plan::{ApplyEffect, ApplyReceipt};
    use plugin_sdk::{Target, Traffic};
    use plugin_xray::ProbeRoute;
    use secure_store::VaultVersion;

    use crate::confirmation::TestConfirmation;
    use crate::system_proxy::MockSystemProxy;

    #[derive(Default)]
    struct MemoryStore {
        next: u64,
        entries: BTreeMap<u64, Vec<u8>>,
        staged: BTreeSet<u64>,
        version: u64,
    }

    impl plugin_sdk::SecretStore for MemoryStore {
        type Error = ();

        fn put(&mut self, value: &[u8]) -> Result<core_ir::SecretRef, Self::Error> {
            self.next += 1;
            self.entries.insert(self.next, value.to_vec());
            self.staged.insert(self.next);
            Ok(core_ir::SecretRef(self.next))
        }

        fn with_secret<T>(
            &self,
            id: core_ir::SecretRef,
            callback: impl FnOnce(&[u8]) -> T,
        ) -> Result<T, Self::Error> {
            self.entries
                .get(&id.0)
                .map(|value| callback(value))
                .ok_or(())
        }
    }

    impl StagingSecretStore for MemoryStore {
        fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
            let digest = Sha256::digest(value);
            Ok(CredentialId::from_bytes(
                digest[..32].try_into().map_err(|_| ())?,
            ))
        }

        fn delete_staged(&mut self, id: core_ir::SecretRef) -> Result<(), Self::Error> {
            self.staged.remove(&id.0);
            self.entries.remove(&id.0);
            Ok(())
        }
    }

    impl CoordinatedStore for MemoryStore {
        fn commit_staged_version(&mut self) -> Result<VaultVersion, Self::Error> {
            self.version += 1;
            self.staged.clear();
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&self.version.to_be_bytes());
            Ok(VaultVersion::from_bytes(bytes))
        }
    }

    #[derive(Default)]
    struct FakeCore {
        stamp: Option<VersionStamp>,
        targets: BTreeMap<GroupId, Target>,
        members: BTreeMap<GroupId, Vec<NodeId>>,
        routes: Vec<NodeId>,
    }

    fn fake_stamp(revision: u64) -> VersionStamp {
        VersionStamp {
            instance_id: "instance".to_owned(),
            epoch: 1,
            config_revision: revision,
        }
    }

    impl ProxyCorePlugin for FakeCore {
        async fn start(&mut self, snapshot: &ValidatedSnapshot) -> Result<VersionStamp, CoreError> {
            let revision = snapshot.as_snapshot().revision.get();
            self.stamp = Some(fake_stamp(revision));
            Ok(fake_stamp(revision))
        }

        async fn stop(&mut self) -> Result<(), CoreError> {
            self.stamp = None;
            Ok(())
        }

        async fn hot_reload(&mut self, plan: RoutePlan) -> Result<ApplyReceipt, CoreError> {
            let stamp = fake_stamp(plan.snapshot().as_snapshot().revision.get());
            self.stamp = Some(fake_stamp(stamp.config_revision));
            Ok(ApplyReceipt {
                stamp,
                effect: ApplyEffect::Applied,
            })
        }

        async fn sync_outbounds(
            &mut self,
            _: plugin_sdk::plan::OutboundDelta,
        ) -> Result<ApplyReceipt, CoreError> {
            Err(CoreError::UnsupportedCapability)
        }

        async fn set_target(
            &mut self,
            group: GroupId,
            target: plugin_sdk::Target,
        ) -> Result<(), CoreError> {
            self.targets.insert(group, target);
            Ok(())
        }

        async fn get_traffic_stats(&mut self) -> Result<Traffic, CoreError> {
            Ok(Traffic {
                uplink_bytes: 1,
                downlink_bytes: 2,
            })
        }
    }

    impl SchedulerCore for FakeCore {
        fn current_stamp(&self) -> Option<VersionStamp> {
            self.stamp
                .as_ref()
                .map(|stamp| fake_stamp(stamp.config_revision))
        }

        fn probe_routes(&self) -> Result<Vec<ProbeRoute>, CoreError> {
            Ok(self
                .routes
                .iter()
                .enumerate()
                .map(|(slot, node)| {
                    ProbeRoute::new(
                        *node,
                        (Ipv4Addr::LOCALHOST, 10811).into(),
                        Zeroizing::new(format!("probe-slot/{slot}")),
                        Zeroizing::new("password".to_owned()),
                    )
                })
                .collect())
        }

        async fn replace_probe_nodes(&mut self, nodes: Vec<NodeId>) -> Result<(), CoreError> {
            self.routes = nodes;
            Ok(())
        }

        async fn set_round_robin_members(
            &mut self,
            group: GroupId,
            members: Vec<NodeId>,
        ) -> Result<(), CoreError> {
            self.members.insert(group, members);
            Ok(())
        }

        async fn recover(&mut self) -> Result<VersionStamp, CoreError> {
            self.stamp
                .as_ref()
                .map(|stamp| fake_stamp(stamp.config_revision))
                .ok_or(CoreError::Unavailable)
        }
    }

    struct NoopProbe;

    impl engine_scheduler::ProbeTransport for NoopProbe {
        fn probe(&self, _: &ProbeRoute, _: &str, _: Duration) -> engine_scheduler::ProbeResult {
            Err(engine_scheduler::ProbeFailure::Transport)
        }
    }

    type TestHost = RuntimeHost<FakeCore, MemoryStore, MockSystemProxy, TestConfirmation>;

    fn host(confirm: bool) -> TestHost {
        let root = std::env::temp_dir().join(format!(
            "pc14a-host-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let config = HostConfig {
            paths: HostPaths::new(root),
            core_path: PathBuf::new(),
            probe_url: "https://probe.invalid/204".to_owned(),
            socks_port: DEFAULT_SOCKS_PORT,
            probe_port: DEFAULT_PROBE_PORT,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            proxy_enabled: true,
        };
        let snapshot = core_ir::validate_snapshot(Snapshot {
            revision: std::num::NonZeroU64::new(1).unwrap(),
            nodes: Vec::new(),
            groups: Vec::new(),
            rules: Vec::new(),
        })
        .unwrap();
        let store = SharedSecretStore::new(MemoryStore::default());
        let scheduler = Scheduler::new(
            FakeCore::default(),
            Arc::new(NoopProbe),
            Arc::new(engine_scheduler::MonotonicClock::default()),
            Zeroizing::new(config.probe_url.clone()),
        );
        let state = PersistedState {
            schema_version: 1,
            config_revision: 1,
            snapshot: "fixture".to_owned(),
            vault_version: "00".repeat(16),
            probe_username_ref: 1,
            probe_password_ref: 2,
            connection_mode: ConnectionMode::LocalProxy,
            probe_url: config.probe_url.clone(),
            subscriptions: Vec::new(),
            proxy_recovery: None,
        };
        RuntimeHost::new(
            config,
            store,
            scheduler,
            snapshot,
            state,
            Arc::new(MockSystemProxy::default()),
            Arc::new(TestConfirmation(confirm)),
        )
    }

    fn request(
        command: Command,
        payload: serde_json::Value,
        revision: Option<&str>,
    ) -> serde_json::Value {
        let request_key = command
            .name()
            .bytes()
            .fold(0xcbf29ce484222325u64, |hash, byte| {
                (hash ^ byte as u64).wrapping_mul(0x100000001b3)
            });
        serde_json::json!({
            "apiVersion": 1,
            "requestId": format!(
                "00000000-0000-4000-8000-{:012x}",
                request_key & 0xffff_ffff_ffff
            ),
            "expectedRevision": revision,
            "payload": payload
        })
    }

    #[test]
    fn idempotency_and_request_conflicts_are_bounded() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let value = request(Command::AppSnapshot, serde_json::json!({}), None);
        let first = runtime.block_on(host.dispatch(Command::AppSnapshot, value.clone()));
        let second = runtime.block_on(host.dispatch(Command::AppSnapshot, value));
        assert_eq!(first, second);
        let mut different = request(Command::AppSnapshot, serde_json::json!({}), None);
        different["expectedRevision"] = serde_json::json!("1");
        let conflict = runtime.block_on(host.dispatch(Command::AppSnapshot, different));
        assert_eq!(conflict["error"]["code"], "request_id_conflict");
    }

    #[test]
    fn health_settings_and_unsupported_vpn_are_explicit() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let invalid = request(
            Command::HealthSettingsSet,
            serde_json::json!({
                "intervalMs": 1000,
                "timeoutMs": 5000,
                "concurrency": 16,
                "failuresToIsolate": 3,
                "successesToRecover": 2
            }),
            Some("1"),
        );
        let reply = runtime.block_on(host.dispatch(Command::HealthSettingsSet, invalid));
        assert_eq!(reply["error"]["code"], "invalid_input");

        let vpn = request(
            Command::RuntimeSet,
            serde_json::json!({"action": "start", "mode": "vpn"}),
            None,
        );
        let reply = runtime.block_on(host.dispatch(Command::RuntimeSet, vpn));
        assert_eq!(reply["error"]["code"], "unsupported_capability");
    }

    #[test]
    fn file_tickets_are_bounded_single_use_and_zeroed() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            host.stage_import_file(Zeroizing::new(vec![0x41; MAX_INPUT_BYTES + 1]))
                .is_err()
        );
        let ticket = host
            .stage_import_file(Zeroizing::new(b"not-a-valid-share".to_vec()))
            .ok()
            .unwrap();
        let mut import = request(
            Command::ImportFromFile,
            serde_json::json!({"importTicket": ticket}),
            Some("1"),
        );
        let first = runtime.block_on(host.dispatch(Command::ImportFromFile, import.clone()));
        assert!(!first["ok"].as_bool().unwrap());
        import["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000099");
        let second = runtime.block_on(host.dispatch(Command::ImportFromFile, import));
        assert_eq!(second["error"]["code"], "invalid_input");
    }

    #[test]
    fn proxy_restore_never_overwrites_an_external_change() {
        let mut host = host(true);
        let previous = ProxySettings::from_values(None, Some("127.0.0.1:10808".to_owned()), None);
        let external =
            ProxySettings::from_values(Some(1), Some("127.0.0.1:10809".to_owned()), None);
        host.state.proxy_recovery = Some(previous);
        assert!(host.proxy.write(&external).is_ok());

        assert!(matches!(
            host.restore_owned_proxy(),
            Err(ErrorCode::DiskMemoryDiverged)
        ));
        assert!(host.proxy.read().is_ok_and(|value| value == external));
        assert!(host.state.proxy_recovery.is_none());
    }

    #[test]
    fn runtime_and_probe_emit_immediate_events() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();
        let open = request(Command::EventsOpen, serde_json::json!({}), None);
        runtime.block_on(host.dispatch(Command::EventsOpen, open));
        let start = request(
            Command::RuntimeSet,
            serde_json::json!({"action": "start", "mode": "local_proxy"}),
            Some("1"),
        );
        let reply = runtime.block_on(host.dispatch(Command::RuntimeSet, start));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        let start_events = host.drain_events();
        assert!(
            start_events
                .iter()
                .any(|event| matches!(&event.payload, EventPayload::RuntimeChanged { .. }))
        );
        assert!(
            start_events
                .iter()
                .any(|event| matches!(&event.payload, EventPayload::OperationChanged { .. }))
        );

        let probe = request(
            Command::ProbeStart,
            serde_json::json!({"nodeIds": []}),
            Some("1"),
        );
        let reply = runtime.block_on(host.dispatch(Command::ProbeStart, probe));
        assert!(reply["ok"].as_bool().unwrap());
        assert!(
            host.drain_events()
                .iter()
                .any(|event| matches!(&event.payload, EventPayload::NodeHealthBatch { .. }))
        );

        let mut stop = request(
            Command::RuntimeSet,
            serde_json::json!({"action": "stop", "mode": "local_proxy"}),
            Some("1"),
        );
        stop["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000099");
        let reply = runtime.block_on(host.dispatch(Command::RuntimeSet, stop));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        assert!(host.drain_events().iter().any(|event| matches!(
            &event.payload,
            EventPayload::RuntimeChanged {
                runtime: RuntimeDto {
                    phase: RuntimePhase::Stopped,
                    ..
                }
            }
        )));
    }

    #[test]
    fn event_backlog_overflow_requests_resync() {
        let mut host = host(true);
        host.config.event_capacity = 2;
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            2,
        ));
        host.emit(EventPayload::ResyncRequired);
        host.emit(EventPayload::ResyncRequired);
        host.emit(EventPayload::ConfigurationChanged {
            stamp: host.stamp(),
        });
        let events = host.drain_events();
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0].payload, EventPayload::ResyncRequired));
    }

    #[test]
    fn node_list_preserves_display_name() {
        let mut host = host(true);
        let current = host.snapshot.as_snapshot().clone();
        let prepared = host
            .store
            .with_mut(|store| {
                prepare_import(
                    &current,
                    b"vless://secret@valid.example:443?security=tls&sni=valid.example#fixture",
                    store,
                    BatchPolicy::Atomic,
                )
                .map_err(|_| "parse".to_owned())
            })
            .ok()
            .unwrap();
        let mut snapshot = prepared.change().snapshot().as_snapshot().clone();
        snapshot.nodes[0].display_name = DisplayName::new("Friendly node").unwrap();
        host.snapshot = core_ir::validate_snapshot(snapshot).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reply = runtime.block_on(host.dispatch(
            Command::NodesList,
            request(
                Command::NodesList,
                serde_json::json!({"cursor": null, "limit": 20}),
                None,
            ),
        ));
        assert_eq!(reply["value"]["items"][0]["label"], "Friendly node");
    }

    #[test]
    fn traffic_tick_emits_iso_timestamp_only_when_ready() {
        let mut host = host(true);
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            8,
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(host.traffic_tick());
        assert!(host.drain_events().is_empty());
        host.status = HostStatus::Ready;
        runtime.block_on(host.traffic_tick());
        let events = host.drain_events();
        let traffic = events
            .iter()
            .find_map(|event| match &event.payload {
                EventPayload::Traffic { sample_at, .. } => Some(sample_at),
                _ => None,
            })
            .unwrap();
        assert_eq!(traffic.len(), 24);
        assert!(traffic.ends_with('Z'));
        assert_eq!(&traffic[10..11], "T");
    }

    #[test]
    fn confirmation_completion_rejects_revision_drift() {
        let mut host = host(true);
        let request = request(
            Command::ConfirmationOpen,
            serde_json::json!({
                "action": "remove_group",
                "groupId": "7"
            }),
            None,
        );
        let (_, pending) = host.prepare_confirmation(request).ok().unwrap();
        let (_, completion) = pending.unwrap().into_parts();
        let mut snapshot = host.snapshot.as_snapshot().clone();
        snapshot.revision = std::num::NonZeroU64::new(2).unwrap();
        host.snapshot = core_ir::validate_snapshot(snapshot).unwrap();
        let reply = host.complete_confirmation(completion, true);
        assert_eq!(reply["error"]["code"], "revision_conflict");
    }

    #[test]
    fn downloaded_subscription_updates_persisted_metadata() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let url = Zeroizing::new("https://fixture.invalid/subscription".to_owned());
        let original = request(
            Command::ImportSubmit,
            serde_json::json!({
                "input": {
                    "kind": "subscription_create",
                    "url": "redacted"
                }
            }),
            Some("1"),
        );
        let completion = SubscriptionDownloadCompletion {
            original: original.clone(),
            revision: 1,
            action: SubscriptionDownloadAction::Import {
                replacement_id: None,
                label: "fixture".to_owned(),
                enabled: true,
                interval_seconds: 900,
                url,
            },
            command: Command::ImportSubmit,
        };
        let downloaded = DownloadedSubscription {
            body: Zeroizing::new(
                b"vless://secret@valid.example:443?security=tls&sni=valid.example#fixture".to_vec(),
            ),
            completion,
        };
        let reply = runtime.block_on(host.complete_subscription_download(downloaded));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        let subscription = host.state.subscriptions.first().unwrap();
        let subscription_id = subscription.id.clone();
        assert_eq!(subscription.node_count, 1);
        assert!(subscription.last_refresh_at.is_some());
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);

        let refresh_original = request(
            Command::SubscriptionRefresh,
            serde_json::json!({"id": subscription_id}),
            Some("2"),
        );
        let refresh = DownloadedSubscription {
            body: Zeroizing::new(
                b"vless://secret@second.example:443?security=tls&sni=second.example#second"
                    .to_vec(),
            ),
            completion: SubscriptionDownloadCompletion {
                original: refresh_original,
                revision: 2,
                action: SubscriptionDownloadAction::Refresh {
                    id: subscription_id,
                },
                command: Command::SubscriptionRefresh,
            },
        };
        let reply = runtime.block_on(host.complete_subscription_download(refresh));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        assert_eq!(host.state.subscriptions[0].node_count, 1);
        assert!(host.state.subscriptions[0].last_refresh_at.is_some());
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
    }
}
