use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use core_ir::{
    Action, CanonicalNodeKey, DomainMatch, Fingerprint, GroupId, IpCidr, IpMatch, Member, Network,
    NodeId, ParsedChange, PortRange, ProxyGroup, RoutingRule, RuleId, SniffProtocol, Strategy,
    ValidatedSnapshot, validate_change,
};
use engine_scheduler::{Http204Prober, ProbePolicy, Scheduler, SchedulerCore};
use plugin_sdk::error::CoreError;
use plugin_sdk::plan::{ReloadMode, RoutePlan, VersionStamp};
use plugin_sdk::public_dto::{
    Accepted, ActiveProxyTarget, ActiveProxyTargetResponse, ActiveProxyTargetSetRequest, ApiError,
    ApiResult, AppEvent, AppSnapshotDto, Command, ConfigExportBackupRequest,
    ConfigExportBackupResponse, ConfigImportBackupRequest, ConfirmationRequest,
    ConfirmationResponse, ConflictDto, ConnectionLogsSnapshotDto, ConnectionMode, CoreSettingsDto,
    CoreSettingsSetRequest, CoreSniffProtocol, ErrorCode, ErrorField, EventPayload,
    EventSubscriptionDto, EventsCloseRequest, EventsCloseResponse, GroupDraftDto, GroupDto,
    GroupRemoveRequest, Health, HealthSettingsDto, IdRequest, ImportFileRequest, ImportRequest,
    Items, MasqueCredentialsInput, NodeCongestionControl, NodeDetailDto, NodeFinalMask,
    NodeFragmentPackets, NodeHealthDto, NodeMaskRange, NodeProtocolOptions, NodeSecurity,
    NodeSecurityOptions, NodeShadowsocksCipher, NodeTrafficDto, NodeTransport,
    NodeTransportOptions, NodeUpdateRequest, NodeViewDto, NodeVlessFlow, NodeVmessCipher,
    NodeWireguardConfig, NodeWireguardPeer, NodeXhttpMode, NodesListRequest, NodesListResponse,
    NodesRemoveRequest, OperationDto, OperationKind, OperationRequest, OperationState, Platform,
    ProbeRequest, ReplaceRules, Request, ResolveConflict, RoutingRulesetDto, RoutingRulesetsDto,
    RulesResponse, RuntimeAction, RuntimeDto, RuntimeLogEntry, RuntimeLogHealth, RuntimeLogLevel,
    RuntimeLogRecord, RuntimeLogSwitchReason, RuntimePhase, RuntimeRequest,
    SecondaryInboundProtocol, SecretInput, SecretReplaceRequest, Stamp, SubscriptionDraftDto,
    SubscriptionDto, SubscriptionFailure, SubscriptionFetchMode, SubscriptionFilterMode,
    SubscriptionHeader, SubscriptionNodesSetRequest, SubscriptionSettingsRequest,
    SubscriptionSkipReason, SupportStatus, SyncState, True, TunSettingsDto,
    WireguardCredentialsInput,
};
use plugin_sdk::{ProxyCorePlugin, SecretStore};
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
    HostPaths, PersistedState, PersistedSubscription, ProxyTransition, STAGED_IMPORT_TTL,
    append_runtime_log, validate_core_settings, validate_tun_settings, vault_version_string,
    write_pointer, write_snapshot,
};
use crate::relay::{CONNECTION_LOG_CAPACITY, ConnectionRelay, OutboundLabels};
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
    /// Puts the observing relay in front of the business inbounds so each
    /// connection is logged; the core then listens on relay-assigned ports.
    pub connection_relay: bool,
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
            connection_relay: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) enum HostMode {
    Desktop,
    DaemonNoCore,
    DaemonWithCore,
}

pub(crate) struct BufferedProber {
    fallback: Http204Prober,
    staged: std::sync::Mutex<Option<BTreeMap<NodeId, engine_scheduler::ProbeResult>>>,
}

impl BufferedProber {
    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub(crate) fn new() -> Self {
        Self {
            fallback: Http204Prober::new(),
            staged: std::sync::Mutex::new(None),
        }
    }

    fn install(&self, results: BTreeMap<NodeId, engine_scheduler::ProbeResult>) {
        if let Ok(mut guard) = self.staged.lock() {
            *guard = Some(results);
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.staged.lock() {
            *guard = None;
        }
    }
}

impl engine_scheduler::ProbeTransport for BufferedProber {
    fn probe(
        &self,
        route: &plugin_xray::ProbeRoute,
        target: &str,
        timeout: Duration,
    ) -> engine_scheduler::ProbeResult {
        if let Ok(mut guard) = self.staged.lock()
            && let Some(map) = guard.as_mut()
            && let Some(result) = map.remove(&route.node_id())
        {
            return result;
        }
        self.fallback.probe(route, target, timeout)
    }
}

fn stamp_key(stamp: &VersionStamp) -> (String, u64, u64) {
    (
        stamp.instance_id.clone(),
        stamp.epoch,
        stamp.config_revision,
    )
}

pub struct PreparedProbeBatch {
    batch: Vec<NodeId>,
    routes: Vec<plugin_xray::ProbeRoute>,
    probe_url: Zeroizing<String>,
    timeout: Duration,
    stamp: (String, u64, u64),
    revision: u64,
    generation: u64,
}

pub struct CompletedProbeBatch {
    batch: Vec<NodeId>,
    results: BTreeMap<NodeId, engine_scheduler::ProbeResult>,
    stamp: (String, u64, u64),
    revision: u64,
    generation: u64,
}

#[derive(Clone, Default)]
pub struct BlockingTracker {
    inner: Arc<BlockingTrackerInner>,
}

#[derive(Default)]
struct BlockingTrackerInner {
    active: AtomicUsize,
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

struct BlockingPermit {
    inner: Arc<BlockingTrackerInner>,
}

impl Drop for BlockingPermit {
    fn drop(&mut self) {
        if self.inner.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.notify.notify_waiters();
        }
    }
}

impl BlockingTracker {
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    pub fn active_count(&self) -> usize {
        self.inner.active.load(Ordering::Acquire)
    }

    pub fn spawn_blocking<F, R>(&self, f: F) -> tokio::task::JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.inner.active.fetch_add(1, Ordering::AcqRel);
        let permit = BlockingPermit {
            inner: Arc::clone(&self.inner),
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
    }

    pub async fn wait_idle(&self) {
        loop {
            let notified = self.inner.notify.notified();
            if self.inner.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub use plugin_xray::TrafficSample;

pub trait TrafficQueryCore {
    fn prepare_traffic_query(&self) -> Option<plugin_xray::PreparedTrafficQuery> {
        None
    }
}

impl<F: SecretStore> TrafficQueryCore for plugin_xray::XrayCoreAdapter<F> {
    fn prepare_traffic_query(&self) -> Option<plugin_xray::PreparedTrafficQuery> {
        plugin_xray::XrayCoreAdapter::prepare_traffic_query(self)
    }
}

type CustomTrafficSampler = Box<
    dyn FnOnce() -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<plugin_xray::TrafficSample, ErrorCode>>
                    + Send,
            >,
        > + Send,
>;

enum TrafficSamplerKind {
    Xray(plugin_xray::PreparedTrafficQuery),
    Custom(CustomTrafficSampler),
}

pub struct PreparedTrafficTick {
    sampler: TrafficSamplerKind,
    stamp: (String, u64, u64),
    revision: u64,
    generation: u64,
}

pub struct CompletedTrafficTick {
    stamp: (String, u64, u64),
    revision: u64,
    generation: u64,
    sample: Result<plugin_xray::TrafficSample, ErrorCode>,
}

impl PreparedTrafficTick {
    pub fn from_custom<F, Fut>(
        instance_id: String,
        epoch: u64,
        config_revision: u64,
        revision: u64,
        generation: u64,
        sampler: F,
    ) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<plugin_xray::TrafficSample, ErrorCode>>
            + Send
            + 'static,
    {
        Self {
            sampler: TrafficSamplerKind::Custom(Box::new(move || Box::pin(sampler()))),
            stamp: (instance_id, epoch, config_revision),
            revision,
            generation,
        }
    }

    pub async fn sample(self) -> CompletedTrafficTick {
        let sample = match self.sampler {
            TrafficSamplerKind::Xray(query) => {
                query.sample().await.map_err(|_| ErrorCode::CoreUnavailable)
            }
            TrafficSamplerKind::Custom(f) => f().await,
        };
        CompletedTrafficTick {
            stamp: self.stamp,
            revision: self.revision,
            generation: self.generation,
            sample,
        }
    }
}

impl PreparedProbeBatch {
    pub fn batch_ids(&self) -> Vec<u64> {
        self.batch.iter().map(|node| node.0).collect()
    }

    pub async fn run(self) -> CompletedProbeBatch {
        let tracker = BlockingTracker::default();
        self.run_tracked(&tracker).await
    }

    pub async fn run_tracked(self, tracker: &BlockingTracker) -> CompletedProbeBatch {
        let prober = Arc::new(Http204Prober::new());
        let mut tasks = tokio::task::JoinSet::new();
        let timeout = self.timeout;
        for route in self.routes {
            if tracker.is_cancelled() {
                break;
            }
            let prober = Arc::clone(&prober);
            let target = self.probe_url.clone();
            let node_id = route.node_id();
            let tracker_clone = tracker.clone();
            tasks.spawn(async move {
                tracker_clone
                    .spawn_blocking(move || {
                        (
                            node_id,
                            engine_scheduler::ProbeTransport::probe(
                                &*prober,
                                &route,
                                target.as_str(),
                                timeout,
                            ),
                        )
                    })
                    .await
            });
        }
        let mut results = BTreeMap::new();
        while let Some(item) = tasks.join_next().await {
            if let Ok(Ok((node, result))) = item {
                results.insert(node, result);
            }
        }
        CompletedProbeBatch {
            batch: self.batch,
            results,
            stamp: self.stamp,
            revision: self.revision,
            generation: self.generation,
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

#[derive(Clone, Default)]
struct NodeTraffic {
    uplink_bytes: u64,
    downlink_bytes: u64,
    uplink_bps: f64,
    downlink_bps: f64,
}

#[derive(Clone, Default)]
struct TrafficTracker {
    instance: Option<(String, u64)>,
    previous: BTreeMap<String, plugin_xray::OutboundTrafficCounter>,
    totals: BTreeMap<NodeId, NodeTraffic>,
    sampled_at: Option<Instant>,
}

impl TrafficTracker {
    fn sample(
        &mut self,
        stamp: &VersionStamp,
        counters: Vec<plugin_xray::OutboundTrafficCounter>,
        now: Instant,
    ) -> Result<(), ErrorCode> {
        let mut next = self.clone();
        let instance = (stamp.instance_id.clone(), stamp.epoch);
        if next.instance.as_ref() != Some(&instance) {
            next.previous.clear();
            next.sampled_at = None;
            next.instance = Some(instance);
        }
        let elapsed = next.sampled_at.map(|at| now.saturating_duration_since(at));
        let mut deltas = BTreeMap::<NodeId, (u64, u64)>::new();
        for counter in counters {
            let previous = next.previous.get(&counter.tag);
            let difference = |current: u64, old: Option<u64>| match old {
                Some(old) if current >= old => current - old,
                _ => current,
            };
            let up = difference(counter.uplink_bytes, previous.map(|item| item.uplink_bytes));
            let down = difference(
                counter.downlink_bytes,
                previous.map(|item| item.downlink_bytes),
            );
            let delta = deltas.entry(counter.node_id).or_default();
            delta.0 = delta.0.checked_add(up).ok_or(ErrorCode::InternalError)?;
            delta.1 = delta.1.checked_add(down).ok_or(ErrorCode::InternalError)?;
            next.previous.insert(counter.tag.clone(), counter);
        }
        for value in next.totals.values_mut() {
            value.uplink_bps = 0.0;
            value.downlink_bps = 0.0;
        }
        for (node, (up, down)) in deltas {
            let value = next.totals.entry(node).or_default();
            value.uplink_bytes = value
                .uplink_bytes
                .checked_add(up)
                .ok_or(ErrorCode::InternalError)?;
            value.downlink_bytes = value
                .downlink_bytes
                .checked_add(down)
                .ok_or(ErrorCode::InternalError)?;
            if let Some(seconds) = elapsed
                .map(|duration| duration.as_secs_f64())
                .filter(|value| *value > 0.0)
            {
                value.uplink_bps = up as f64 / seconds;
                value.downlink_bps = down as f64 / seconds;
            }
        }
        next.sampled_at = Some(now);
        *self = next;
        Ok(())
    }

    fn views(&self) -> Vec<NodeTrafficDto> {
        self.totals
            .iter()
            .map(|(node, value)| NodeTrafficDto {
                node_id: node.0.to_string(),
                uplink_bytes: value.uplink_bytes.to_string(),
                downlink_bytes: value.downlink_bytes.to_string(),
                uplink_bps: value.uplink_bps,
                downlink_bps: value.downlink_bps,
            })
            .collect()
    }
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
    cancel_returns_error: bool,
}

enum SubscriptionDownloadAction {
    Import {
        replacement_id: Option<String>,
        label: String,
        enabled: bool,
        interval_seconds: u32,
        fetch_mode: SubscriptionFetchMode,
        url: Zeroizing<String>,
    },
    Refresh {
        id: String,
    },
}

pub struct PendingSubscriptionDownload {
    url: Zeroizing<String>,
    route: SubscriptionFetchRoute,
    user_agent: Option<String>,
    headers: Vec<SubscriptionHeader>,
    completion: SubscriptionDownloadCompletion,
}

#[derive(Clone, Copy)]
enum SubscriptionFetchRoute {
    Direct,
    Proxy(u16),
    AutoProxy(u16),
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
        let tracker = BlockingTracker::default();
        self.download_tracked(&tracker).await
    }

    pub async fn download_tracked(
        self,
        tracker: &BlockingTracker,
    ) -> Result<DownloadedSubscription, Box<(SubscriptionDownloadCompletion, ErrorCode)>> {
        let Self {
            url,
            route,
            user_agent,
            headers,
            completion,
        } = self;
        match fetch_subscription_body_tracked(url, route, user_agent, headers, tracker).await {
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
    mode: HostMode,
    support_status: SupportStatus,
    prober_buffer: Option<Arc<BufferedProber>>,
    probe_clock: Option<Arc<engine_scheduler::MonotonicClock>>,
    probe_generation: u64,
    last_probe_stamp: Option<(String, u64, u64)>,
    events: Option<EventReceiver>,
    events_serialized: VecDeque<AppEvent>,
    operation_counter: u64,
    operations: BTreeMap<String, OperationDto>,
    cache: HashMap<String, CachedReply>,
    confirmations: HashMap<String, ConfirmationToken>,
    imports: HashMap<String, StagedImport>,
    backup_exports: HashMap<String, StagedImport>,
    backup_imports: HashMap<String, StagedImport>,
    node_traffic: TrafficTracker,
    runtime_logs: VecDeque<RuntimeLogEntry>,
    log_store: Arc<crate::log_store::LogStore>,
    log_file_failed: bool,
    subscription_schedule: HashMap<String, (u32, Instant)>,
    connection_relay: Option<Arc<ConnectionRelay>>,
    relay_failed: bool,
}

type ProbeBaseline = (
    BTreeMap<NodeId, Option<Duration>>,
    BTreeMap<GroupId, Option<NodeId>>,
);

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

fn internal_request_id() -> Result<String, ErrorCode> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ErrorCode::InternalError)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

fn decimal_id(value: &str, label: &str) -> Result<u64, ErrorCode> {
    value
        .parse::<u64>()
        .ok()
        .filter(|value| *value != 0 || label == "revision")
        .ok_or(ErrorCode::InvalidInput)
}

fn target_action(
    snapshot: &core_ir::Snapshot,
    target: &ActiveProxyTarget,
) -> Result<Action, ErrorCode> {
    match target {
        ActiveProxyTarget::Node { node_id } => {
            let id = NodeId(decimal_id(node_id, "node")?);
            if !snapshot.nodes.iter().any(|node| node.id == id) {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(Action::Node(id))
        }
        ActiveProxyTarget::Group { group_id } => {
            let id = GroupId(decimal_id(group_id, "group")?);
            if !snapshot
                .groups
                .iter()
                .any(|group| group.id == id && !group.members.is_empty())
            {
                return Err(ErrorCode::InvalidInput);
            }
            Ok(Action::Group(id))
        }
    }
}

fn append_default_proxy_rule(
    snapshot: &mut core_ir::Snapshot,
    target: &ActiveProxyTarget,
) -> Result<Option<u64>, ErrorCode> {
    let action = target_action(snapshot, target)?;
    let catch_all = snapshot
        .rules
        .last()
        .is_some_and(|rule| rule.when.is_empty());
    if catch_all && snapshot.rules.last().is_some_and(|rule| rule.enabled) {
        return Ok(None);
    }
    let mut id = 1u64;
    while snapshot.rules.iter().any(|rule| rule.id == RuleId(id)) {
        id = id.checked_add(1).ok_or(ErrorCode::InvalidInput)?;
    }
    let rule = RoutingRule {
        id: RuleId(id),
        enabled: true,
        when: core_ir::Match {
            networks: vec![Network::Tcp, Network::Udp],
            ..Default::default()
        },
        action,
    };
    let position = snapshot.rules.len() - usize::from(catch_all);
    snapshot.rules.insert(position, rule);
    Ok(Some(id))
}

fn user_rules(
    state: &PersistedState,
    snapshot: &core_ir::Snapshot,
) -> Vec<plugin_sdk::public_dto::RuleDto> {
    snapshot
        .rules
        .iter()
        .filter(|rule| Some(rule.id.0) != state.default_proxy_rule_id)
        .map(|rule| user_rule(rule, &state.proxy_rule_ids))
        .collect()
}

fn user_rule(rule: &RoutingRule, proxy_rule_ids: &[u64]) -> plugin_sdk::public_dto::RuleDto {
    let mut dto = rule_to_dto(rule);
    if proxy_rule_ids.contains(&rule.id.0) {
        dto.action = plugin_sdk::public_dto::ActionDto::Proxy;
    }
    dto
}

fn initial_rulesets(state: &PersistedState, snapshot: &core_ir::Snapshot) -> RoutingRulesetsDto {
    use plugin_sdk::public_dto::{ActionDto, DomainDto, IpDto, RuleDto};
    let rule = |id: u64, domains, ips, action| RuleDto {
        id: id.to_string(),
        enabled: true,
        domains,
        ips,
        ports: Vec::new(),
        networks: Vec::new(),
        sniff: Vec::new(),
        action,
    };
    RoutingRulesetsDto {
        active_ruleset_id: "current".to_owned(),
        items: vec![
            RoutingRulesetDto {
                id: "current".to_owned(),
                name: "当前规则".to_owned(),
                rules: user_rules(state, snapshot),
            },
            RoutingRulesetDto {
                id: "whitelist".to_owned(),
                name: "绕过大陆".to_owned(),
                rules: vec![
                    rule(
                        1,
                        vec![DomainDto::Geosite {
                            tag: "cn".to_owned(),
                        }],
                        vec![],
                        ActionDto::Direct,
                    ),
                    rule(
                        2,
                        vec![],
                        vec![
                            IpDto::Geoip {
                                tag: "private".to_owned(),
                            },
                            IpDto::Geoip {
                                tag: "cn".to_owned(),
                            },
                        ],
                        ActionDto::Direct,
                    ),
                    rule(3, vec![], vec![], ActionDto::Proxy),
                ],
            },
            RoutingRulesetDto {
                id: "blacklist".to_owned(),
                name: "黑名单".to_owned(),
                rules: vec![
                    rule(
                        1,
                        vec![DomainDto::Geosite {
                            tag: "geolocation-!cn".to_owned(),
                        }],
                        vec![],
                        ActionDto::Proxy,
                    ),
                    rule(2, vec![], vec![], ActionDto::Direct),
                ],
            },
            RoutingRulesetDto {
                id: "global".to_owned(),
                name: "全局".to_owned(),
                rules: vec![rule(1, vec![], vec![], ActionDto::Proxy)],
            },
            RoutingRulesetDto {
                id: "direct".to_owned(),
                name: "直连".to_owned(),
                rules: vec![rule(1, vec![], vec![], ActionDto::Direct)],
            },
        ],
    }
}

fn compile_ruleset(
    snapshot: &core_ir::Snapshot,
    target: Option<&ActiveProxyTarget>,
    rules: &[plugin_sdk::public_dto::RuleDto],
) -> Result<(Vec<RoutingRule>, Vec<u64>), ErrorCode> {
    let action = target
        .map(|target| target_action(snapshot, target))
        .transpose()?
        .unwrap_or(Action::Reject);
    let mut ids = Vec::new();
    let rules = rules
        .iter()
        .map(|rule| {
            if matches!(rule.action, plugin_sdk::public_dto::ActionDto::Proxy) {
                ids.push(decimal_id(&rule.id, "rule")?);
            }
            rule_from_dto(rule, action)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rules, ids))
}

fn validate_rulesets(
    sets: &RoutingRulesetsDto,
    snapshot: &core_ir::Snapshot,
    target: Option<&ActiveProxyTarget>,
) -> Result<(core_ir::Snapshot, Vec<u64>), ErrorCode> {
    if sets.items.is_empty() || sets.items.len() > 64 {
        return Err(ErrorCode::InvalidInput);
    }
    let mut ids = BTreeSet::new();
    let mut active = None;
    for set in &sets.items {
        if set.id.is_empty()
            || set.id.len() > 64
            || !set
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || !ids.insert(&set.id)
            || set.name.trim().is_empty()
            || set.name.len() > 128
            || set.name.chars().any(char::is_control)
            || set.rules.len() > 4096
        {
            return Err(ErrorCode::InvalidInput);
        }
        let (rules, proxy_ids) = compile_ruleset(snapshot, target, &set.rules)?;
        let mut candidate = snapshot.clone();
        candidate.rules = rules;
        core_ir::validate_snapshot(candidate.clone()).map_err(|_| ErrorCode::InvalidInput)?;
        if set.id == sets.active_ruleset_id {
            active = Some((candidate, proxy_ids));
        }
    }
    active.ok_or(ErrorCode::InvalidInput)
}

pub(crate) fn validate_active_proxy_state(
    state: &PersistedState,
    snapshot: &core_ir::Snapshot,
) -> Result<(), ErrorCode> {
    if let Some(sets) = &state.routing_rulesets {
        validate_rulesets(sets, snapshot, state.active_proxy_target.as_ref())?;
        let active = sets
            .items
            .iter()
            .find(|set| set.id == sets.active_ruleset_id)
            .ok_or(ErrorCode::InvalidInput)?;
        if active.rules != user_rules(state, snapshot) {
            return Err(ErrorCode::InvalidInput);
        }
    }
    let proxy_action = match &state.active_proxy_target {
        Some(target) => target_action(snapshot, target)?,
        None => Action::Reject,
    };
    let ids: BTreeSet<_> = state.proxy_rule_ids.iter().copied().collect();
    if ids.len() != state.proxy_rule_ids.len()
        || state
            .default_proxy_rule_id
            .is_some_and(|id| ids.contains(&id))
        || ids.iter().any(|id| {
            !snapshot
                .rules
                .iter()
                .any(|rule| rule.id == RuleId(*id) && rule.action == proxy_action)
        })
    {
        return Err(ErrorCode::InvalidInput);
    }
    let Some(target) = &state.active_proxy_target else {
        return if state.default_proxy_rule_id.is_none() {
            Ok(())
        } else {
            Err(ErrorCode::InvalidInput)
        };
    };
    let mut candidate = snapshot.clone();
    if let Some(id) = state.default_proxy_rule_id {
        let count = candidate.rules.len();
        candidate.rules.retain(|rule| rule.id != RuleId(id));
        if candidate.rules.len() + 1 != count {
            return Err(ErrorCode::InvalidInput);
        }
    }
    let id = append_default_proxy_rule(&mut candidate, target)?;
    if id != state.default_proxy_rule_id || candidate.rules != snapshot.rules {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

fn unix_millis() -> Result<u64, ErrorCode> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ErrorCode::InternalError)?
        .as_millis();
    u64::try_from(millis).map_err(|_| ErrorCode::InternalError)
}

pub(crate) fn iso_utc_now() -> String {
    iso_utc(std::time::SystemTime::now())
}

pub(crate) fn iso_utc(at: std::time::SystemTime) -> String {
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

    let millis = at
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

fn assign_subscription_nodes(state: &mut PersistedState, subscription_id: &str, nodes: &[u64]) {
    let owned_elsewhere: BTreeSet<_> = state
        .subscriptions
        .iter()
        .filter(|item| item.id != subscription_id)
        .flat_map(|item| item.node_ids.iter().copied())
        .collect();
    if let Some(subscription) = state
        .subscriptions
        .iter_mut()
        .find(|item| item.id == subscription_id)
    {
        for node in nodes {
            if !owned_elsewhere.contains(node) && !subscription.node_ids.contains(node) {
                subscription.node_ids.push(*node);
            }
        }
        subscription.node_count = subscription.node_ids.len() as u32;
    }
}

fn node_is_explicitly_referenced(
    state: &PersistedState,
    snapshot: &core_ir::Snapshot,
    id: NodeId,
) -> bool {
    snapshot.groups.iter().any(|group| {
        group
            .members
            .iter()
            .any(|member| matches!(member, Member::Node(node) if *node == id))
    }) || state.routing_rulesets.as_ref().is_some_and(|sets| {
        sets.items.iter().flat_map(|set| &set.rules).any(|rule| {
            matches!(&rule.action, plugin_sdk::public_dto::ActionDto::Node { node_id }
                if decimal_id(node_id, "node").ok() == Some(id.0))
        })
    }) || snapshot.rules.iter().any(|rule| {
        Some(rule.id.0) != state.default_proxy_rule_id
            && !state.proxy_rule_ids.contains(&rule.id.0)
            && matches!(rule.action, Action::Node(node) if node == id)
    })
}

fn remove_nodes_from_snapshot(
    state: &PersistedState,
    candidate: &mut core_ir::Snapshot,
    ids: &BTreeSet<NodeId>,
) -> bool {
    let active_removed = state.active_proxy_target.as_ref().is_some_and(|target| {
        matches!(target_action(candidate, target), Ok(Action::Node(id)) if ids.contains(&id))
    });
    if active_removed {
        candidate
            .rules
            .retain(|rule| Some(rule.id.0) != state.default_proxy_rule_id);
        for rule in &mut candidate.rules {
            if state.proxy_rule_ids.contains(&rule.id.0) {
                rule.action = Action::Reject;
            }
        }
    }
    candidate.nodes.retain(|node| !ids.contains(&node.id));
    active_removed
}

#[cfg(test)]
async fn fetch_subscription_body(
    url: Zeroizing<String>,
    route: SubscriptionFetchRoute,
    user_agent: Option<String>,
    headers: Vec<SubscriptionHeader>,
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    fetch_subscription_body_tracked(url, route, user_agent, headers, &BlockingTracker::default())
        .await
}

async fn fetch_subscription_body_tracked(
    url: Zeroizing<String>,
    route: SubscriptionFetchRoute,
    user_agent: Option<String>,
    headers: Vec<SubscriptionHeader>,
    tracker: &BlockingTracker,
) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
    if tracker.is_cancelled() {
        return Err(ErrorCode::CoreUnavailable);
    }
    tracker
        .spawn_blocking(move || {
            let limits = SubscriptionFetchLimits {
                max_bytes: MAX_INPUT_BYTES,
                timeout: Duration::from_secs(30),
            };
            let started = Instant::now();
            match route {
                SubscriptionFetchRoute::Direct => HttpSubscriptionFetcher::new(url)
                    .with_headers(user_agent, headers)?
                    .fetch(limits),
                SubscriptionFetchRoute::Proxy(port) => {
                    HttpSubscriptionFetcher::via_local_socks(url, port)?
                        .with_headers(user_agent, headers)?
                        .fetch(limits)
                }
                SubscriptionFetchRoute::AutoProxy(port) => {
                    match HttpSubscriptionFetcher::via_local_socks(url.clone(), port)?
                        .with_headers(user_agent.clone(), headers.clone())?
                        .fetch(limits)
                    {
                        Ok(body) => Ok(body),
                        Err(_) => {
                            let timeout = limits
                                .timeout
                                .checked_sub(started.elapsed())
                                .filter(|value| !value.is_zero())
                                .ok_or(engine_scheduler::FetchError::Timeout)?;
                            HttpSubscriptionFetcher::new(url)
                                .with_headers(user_agent, headers)?
                                .fetch(SubscriptionFetchLimits { timeout, ..limits })
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| ErrorCode::InternalError)?
        .map_err(subscription_fetch_error)
}

fn subscription_fetch_error(error: engine_scheduler::FetchError) -> ErrorCode {
    match error {
        engine_scheduler::FetchError::InvalidLimits
        | engine_scheduler::FetchError::InvalidUrl
        | engine_scheduler::FetchError::TooLarge => ErrorCode::InvalidInput,
        engine_scheduler::FetchError::Timeout => ErrorCode::DeadlineUnknown,
        engine_scheduler::FetchError::Tls => ErrorCode::PreflightFailed,
        engine_scheduler::FetchError::Redirect
        | engine_scheduler::FetchError::Http
        | engine_scheduler::FetchError::Io => ErrorCode::CoreUnavailable,
    }
}

fn fingerprint_json(value: &serde_json::Value) -> Result<[u8; 32], ErrorCode> {
    let encoded = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ErrorCode::InvalidInput)?);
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
        let log_store = crate::log_store::LogStore::for_directory(config.paths.logs_dir());
        let _ = log_store.prepare(crate::log_store::Stream::Runtime);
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
            mode: HostMode::Desktop,
            support_status: SupportStatus::Supported,
            prober_buffer: None,
            probe_clock: None,
            probe_generation: 0,
            last_probe_stamp: None,
            events: None,
            events_serialized: VecDeque::new(),
            operation_counter: 0,
            operations: BTreeMap::new(),
            cache: HashMap::new(),
            confirmations: HashMap::new(),
            imports: HashMap::new(),
            backup_exports: HashMap::new(),
            backup_imports: HashMap::new(),
            node_traffic: TrafficTracker::default(),
            runtime_logs: VecDeque::new(),
            log_store,
            log_file_failed: false,
            subscription_schedule: HashMap::new(),
            connection_relay: None,
            relay_failed: false,
        }
    }

    /// Attaches the observing relay. The core must already have been
    /// configured with inbounds rewritten by the same relay.
    pub fn attach_connection_relay(&mut self, relay: Arc<ConnectionRelay>) {
        self.connection_relay = Some(relay);
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn enable_headless_mode(&mut self) {
        self.mode = HostMode::DaemonNoCore;
        self.support_status = SupportStatus::Planned;
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn enable_daemon_core_mode(&mut self) {
        self.mode = HostMode::DaemonWithCore;
        self.support_status = SupportStatus::Supported;
    }

    #[cfg_attr(target_os = "android", allow(dead_code))]
    pub(crate) fn attach_probe_runtime(
        &mut self,
        prober: Arc<BufferedProber>,
        clock: Arc<engine_scheduler::MonotonicClock>,
    ) {
        self.prober_buffer = Some(prober);
        self.probe_clock = Some(clock);
    }

    pub fn start_event_feed(&mut self) -> Result<(), ErrorCode> {
        if self.events.is_none() {
            let id = identifier("stream/").map_err(|_| ErrorCode::InternalError)?;
            self.events = Some(EventReceiver::new(id, self.config.event_capacity));
        }
        Ok(())
    }

    pub fn event_feed_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode> {
        let feed = self.events.as_ref().ok_or(ErrorCode::InternalError)?;
        Ok(EventSubscriptionDto {
            stream_id: feed.stream_id().to_owned(),
            sequence: feed.sequence().to_string(),
            snapshot: self.app_snapshot_value(),
        })
    }

    fn inbound_configuration(
        &self,
        settings: &CoreSettingsDto,
        probe_port: u16,
        state: &PersistedState,
    ) -> Result<
        (
            Vec<plugin_xray::config::InboundSpec>,
            plugin_xray::config::InboundOptions,
        ),
        ErrorCode,
    > {
        let (mut inbounds, options) = core_inbound_configuration(settings, probe_port, state)?;
        if let Some(relay) = &self.connection_relay {
            relay.rewrite_inbounds(&mut inbounds)?;
        }
        Ok((inbounds, options))
    }

    /// Keeps the relay listeners in step with the core: bound only while the
    /// core is ready, on the committed business ports.
    async fn sync_connection_relay(&mut self) {
        let Some(relay) = self.connection_relay.clone() else {
            return;
        };
        if !matches!(self.status, HostStatus::Ready) {
            relay.stop().await;
            self.relay_failed = false;
            return;
        }
        relay.set_labels(OutboundLabels::build(self.snapshot.as_snapshot()));
        let healthy = relay.sync(&self.state.core_settings).await;
        if !healthy && !self.relay_failed {
            self.log(RuntimeLogRecord::CoreStartFailed);
        }
        self.relay_failed = !healthy;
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
        self.probe_generation = self.probe_generation.wrapping_add(1);
        self.last_probe_stamp = None;
        self.sync_connection_relay().await;
        write_pointer(&self.config.paths, &self.state)
            .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
        stopped.map_err(|_| ErrorCode::CoreUnavailable)?;
        restored?;
        self.log(RuntimeLogRecord::CoreStopped);
        Ok(())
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

    fn log(&mut self, record: RuntimeLogRecord) {
        let severity = match &record {
            RuntimeLogRecord::CoreStartFailed | RuntimeLogRecord::LogStorageFailed => 1,
            RuntimeLogRecord::SubscriptionFailed { .. } => 2,
            RuntimeLogRecord::Health {
                state: RuntimeLogHealth::Unhealthy,
                ..
            } => 2,
            _ => 3,
        };
        let threshold = match self.state.core_settings.log_level {
            RuntimeLogLevel::None => 0,
            RuntimeLogLevel::Error => 1,
            RuntimeLogLevel::Warning => 2,
            RuntimeLogLevel::Info => 3,
            RuntimeLogLevel::Debug => 4,
        };
        if severity > threshold {
            return;
        }
        let entry = RuntimeLogEntry {
            timestamp: iso_utc_now(),
            record,
        };
        if self.state.core_settings.log_to_file {
            match append_runtime_log(&self.log_store, &entry) {
                Ok(()) => self.log_file_failed = false,
                Err(_) if !self.log_file_failed => {
                    self.log_file_failed = true;
                    self.push_runtime_log(RuntimeLogEntry {
                        timestamp: iso_utc_now(),
                        record: RuntimeLogRecord::LogStorageFailed,
                    });
                }
                Err(_) => {}
            }
        }
        self.push_runtime_log(entry);
    }

    fn push_runtime_log(&mut self, entry: RuntimeLogEntry) {
        if self.runtime_logs.len() == 500 {
            self.runtime_logs.pop_front();
        }
        self.runtime_logs.push_back(entry.clone());
        self.emit(EventPayload::RuntimeLog { entry });
    }

    fn probe_baseline(&self) -> ProbeBaseline {
        let health = self
            .scheduler
            .health_observations()
            .into_iter()
            .map(|item| (item.node_id, item.observed_at))
            .collect();
        let groups = self
            .snapshot
            .as_snapshot()
            .groups
            .iter()
            .map(|group| (group.id, self.scheduler.selected_node(group.id)))
            .collect();
        (health, groups)
    }

    fn log_probe(&mut self, baseline: ProbeBaseline) {
        for item in self.scheduler.health_observations() {
            if item.observed_at.is_none()
                || baseline.0.get(&item.node_id) == Some(&item.observed_at)
            {
                continue;
            }
            let state = match item.state {
                engine_scheduler::HealthState::Unknown => RuntimeLogHealth::Unknown,
                engine_scheduler::HealthState::Healthy => RuntimeLogHealth::Healthy,
                engine_scheduler::HealthState::Degraded => RuntimeLogHealth::Degraded,
                engine_scheduler::HealthState::Unhealthy => RuntimeLogHealth::Unhealthy,
                engine_scheduler::HealthState::Recovering => RuntimeLogHealth::Recovering,
            };
            let latency_ms = match item.state {
                engine_scheduler::HealthState::Healthy
                | engine_scheduler::HealthState::Recovering => {
                    item.latency.map(|value| value.as_secs_f64() * 1000.0)
                }
                _ => None,
            };
            self.log(RuntimeLogRecord::Health {
                node_id: item.node_id.0.to_string(),
                state,
                latency_ms,
                consecutive_failures: item.consecutive_failures,
                recovery_successes: item.recovery_successes,
            });
        }
        for (group_id, previous) in baseline.1 {
            let selected = self.scheduler.selected_node(group_id);
            if previous != selected {
                self.log(RuntimeLogRecord::GroupSwitch {
                    group_id: group_id.0.to_string(),
                    previous_node_id: previous.map(|node| node.0.to_string()),
                    node_id: selected.map(|node| node.0.to_string()),
                    reason: RuntimeLogSwitchReason::HealthProbe,
                });
            }
        }
    }

    pub fn drain_events(&mut self) -> Vec<AppEvent> {
        self.events_serialized.drain(..).collect()
    }

    pub async fn probe_tick(&mut self) -> Result<(), ErrorCode> {
        let baseline = self.probe_baseline();
        self.scheduler
            .probe_round()
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.log_probe(baseline);
        self.emit_health_batch();
        Ok(())
    }

    pub async fn prepare_probe_batch(
        &mut self,
        explicit: Option<Vec<u64>>,
        already_probed: &BTreeSet<u64>,
    ) -> Result<Option<PreparedProbeBatch>, ErrorCode> {
        if !matches!(self.status, HostStatus::Ready) {
            return if explicit.is_some() {
                Err(ErrorCode::CoreUnavailable)
            } else {
                Ok(None)
            };
        }
        let stamp = self
            .scheduler
            .core_mut()
            .recover()
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        let key = stamp_key(&stamp);
        if self.last_probe_stamp.as_ref() != Some(&key) {
            self.scheduler
                .accept_snapshot(self.snapshot.clone(), &stamp)
                .await
                .map_err(|_| ErrorCode::CoreUnavailable)?;
            self.last_probe_stamp = Some(key.clone());
        }
        let policy = self.scheduler.policy();
        let available: BTreeSet<NodeId> = self
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .filter(|node| !node.has_missing_secrets())
            .map(|node| node.id)
            .collect();
        let due: Vec<NodeId> = if let Some(requested) = explicit {
            let mut wanted = BTreeSet::new();
            for id in requested {
                let node = NodeId(id);
                if available.contains(&node) && !already_probed.contains(&id) {
                    wanted.insert(node);
                }
            }
            wanted.into_iter().collect()
        } else {
            let now = self
                .probe_clock
                .as_ref()
                .map(|clock| engine_scheduler::Clock::now(&**clock))
                .unwrap_or_default();
            self.scheduler
                .health_observations()
                .into_iter()
                .filter(|item| {
                    available.contains(&item.node_id)
                        && !already_probed.contains(&item.node_id.0)
                        && item
                            .observed_at
                            .is_none_or(|observed| now.saturating_sub(observed) >= policy.period)
                })
                .map(|item| item.node_id)
                .collect()
        };
        let batch: Vec<NodeId> = due.into_iter().take(policy.concurrency).collect();
        if batch.is_empty() {
            return Ok(None);
        }
        self.scheduler
            .core_mut()
            .replace_probe_nodes(batch.clone())
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        let routes = self
            .scheduler
            .core()
            .probe_routes()
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        Ok(Some(PreparedProbeBatch {
            batch,
            routes,
            probe_url: Zeroizing::new(self.state.probe_url.clone()),
            timeout: policy.timeout,
            stamp: key,
            revision: self.snapshot.as_snapshot().revision.get(),
            generation: self.probe_generation,
        }))
    }

    pub async fn complete_probe_batch(
        &mut self,
        completed: CompletedProbeBatch,
        emit_events: bool,
    ) -> Result<bool, ErrorCode> {
        if !matches!(self.status, HostStatus::Ready)
            || self.snapshot.as_snapshot().revision.get() != completed.revision
            || self
                .scheduler
                .core()
                .current_stamp()
                .as_ref()
                .map(stamp_key)
                != Some(completed.stamp)
            || self.probe_generation != completed.generation
        {
            return Ok(false);
        }
        struct BufferGuard(Option<Arc<BufferedProber>>);
        impl Drop for BufferGuard {
            fn drop(&mut self) {
                if let Some(buffer) = &self.0 {
                    buffer.clear();
                }
            }
        }
        let baseline = self.probe_baseline();
        if let Some(buffer) = &self.prober_buffer {
            buffer.install(completed.results);
        }
        let _guard = BufferGuard(self.prober_buffer.clone());
        self.scheduler
            .probe_round_for(completed.batch)
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.log_probe(baseline);
        if emit_events {
            self.emit_health_batch();
        }
        Ok(true)
    }

    pub fn finish_probe_command(&mut self) -> Result<serde_json::Value, ErrorCode> {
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
        api_ok(Accepted::new(operation.id), stamp)
    }

    pub fn decode_probe_nodes(&self, request: serde_json::Value) -> Result<Vec<u64>, ErrorCode> {
        let request = Self::decode_request::<ProbeRequest>(Command::ProbeStart, request)?;
        if request.payload.node_ids.is_empty() {
            Ok(self
                .snapshot
                .as_snapshot()
                .nodes
                .iter()
                .map(|node| node.id.0)
                .collect())
        } else {
            request
                .payload
                .node_ids
                .iter()
                .map(|id| decimal_id(id, "node"))
                .collect::<Result<Vec<_>, _>>()
        }
    }

    pub fn probe_interval(&self) -> Duration {
        self.scheduler.policy().period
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

    pub async fn traffic_tick(&mut self) -> Result<(), ErrorCode> {
        self.sync_connection_relay().await;
        if !matches!(self.status, HostStatus::Ready) {
            return Ok(());
        }
        if let Ok(traffic) = self.scheduler.core_mut().get_traffic_stats().await {
            self.emit(EventPayload::Traffic {
                uplink_bytes: traffic.uplink_bytes.to_string(),
                downlink_bytes: traffic.downlink_bytes.to_string(),
                sample_at: iso_utc_now(),
            });
        }
        self.sample_node_traffic().await?;
        self.emit(EventPayload::NodeTrafficBatch {
            items: self.node_traffic.views(),
        });
        Ok(())
    }

    pub fn complete_traffic_tick(
        &mut self,
        completed: CompletedTrafficTick,
    ) -> Result<bool, ErrorCode> {
        if !matches!(self.status, HostStatus::Ready)
            || self.snapshot.as_snapshot().revision.get() != completed.revision
            || self.probe_generation != completed.generation
        {
            return Ok(false);
        }
        let Some(current_stamp) = self.scheduler.core().current_stamp() else {
            return Ok(false);
        };
        if stamp_key(&current_stamp) != completed.stamp {
            return Ok(false);
        }
        let sample = completed.sample?;
        if let Some(traffic) = sample.total {
            self.emit(EventPayload::Traffic {
                uplink_bytes: traffic.uplink_bytes.to_string(),
                downlink_bytes: traffic.downlink_bytes.to_string(),
                sample_at: iso_utc_now(),
            });
        }
        self.node_traffic
            .sample(&sample.stamp, sample.outbounds, Instant::now())?;
        self.emit(EventPayload::NodeTrafficBatch {
            items: self.node_traffic.views(),
        });
        Ok(true)
    }

    pub async fn prepare_traffic_tick(&mut self) -> Option<PreparedTrafficTick>
    where
        C: TrafficQueryCore,
    {
        self.sync_connection_relay().await;
        if !matches!(self.status, HostStatus::Ready) {
            return None;
        }
        let query = self.scheduler.core().prepare_traffic_query()?;
        let stamp = self.scheduler.core().current_stamp()?;
        Some(PreparedTrafficTick {
            sampler: TrafficSamplerKind::Xray(query),
            stamp: stamp_key(&stamp),
            revision: self.snapshot.as_snapshot().revision.get(),
            generation: self.probe_generation,
        })
    }

    async fn sample_node_traffic(&mut self) -> Result<(), ErrorCode> {
        let stamp = self
            .scheduler
            .core()
            .current_stamp()
            .ok_or(ErrorCode::CoreUnavailable)?;
        let counters = self
            .scheduler
            .core_mut()
            .outbound_traffic()
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.node_traffic.sample(&stamp, counters, Instant::now())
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
        if matches!(self.mode, HostMode::DaemonNoCore)
            && !matches!(
                command,
                Command::AppSnapshot
                    | Command::RuntimeLogsSnapshot
                    | Command::ConnectionLogsSnapshot
                    | Command::NodesList
                    | Command::GroupsList
                    | Command::RulesGet
                    | Command::CoreSettingsGet
                    | Command::TunSettingsGet
                    | Command::RoutingRulesetsGet
                    | Command::ActiveProxyTargetGet
                    | Command::NodeTrafficSnapshot
            )
        {
            let code = match Self::decode_request::<serde_json::Value>(command, request) {
                Ok(_) => ErrorCode::UnsupportedCapability,
                Err(code) => code,
            };
            return api_err(code, self.stamp());
        }
        let original = (matches!(self.mode, HostMode::Desktop)
            && !matches!(
                command,
                Command::NodeCredentialsReveal
                    | Command::NodeCredentialsReplace
                    | Command::NodeDetailGet
                    | Command::NodeUpdate
                    | Command::CoreSettingsSet
                    | Command::SubscriptionsList
                    | Command::SubscriptionUpsert
                    | Command::ConfigExportBackup
                    | Command::ConfigImportBackup
            ))
        .then(|| request.clone());
        if let Some(original) = &original
            && let Some(cached) = match self.reply_from_cache(command, original) {
                Ok(cached) => cached,
                Err(code) => return api_err(code, self.stamp()),
            }
        {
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
            Command::AppOpenDataDir => self.unsupported(Command::AppOpenDataDir, request).await,
            Command::RuntimeLogsSnapshot => self.runtime_logs_snapshot(request).await,
            Command::NodesList => self.nodes_list(request).await,
            Command::NodeTrafficSnapshot => self.node_traffic_snapshot(request).await,
            Command::NodeTrafficReset => self.node_traffic_reset(request).await,
            Command::ConnectionLogsSnapshot => self.connection_logs_snapshot(request).await,
            Command::ConnectionLogsClear => self.connection_logs_clear(request).await,
            Command::ImportSubmit => self.import_submit(request).await,
            Command::ImportFromFile => self.import_from_file(request).await,
            Command::ConflictsList => self.conflicts_list(request).await,
            Command::ConflictResolve => self.conflict_resolve(request).await,
            Command::NodeCredentialsReplace => self.node_credentials_replace(request).await,
            Command::NodeCredentialsReveal => self.node_credentials_reveal(request).await,
            Command::NodeDetailGet => self.node_detail_get(request).await,
            Command::NodeUpdate => self.node_update(request).await,
            Command::NodesRemove => self.nodes_remove(request).await,
            Command::SubscriptionsList => self.subscriptions_list(request).await,
            Command::SubscriptionUpsert => self.subscription_upsert(request).await,
            Command::SubscriptionNodesSet => self.subscription_nodes_set(request).await,
            Command::SubscriptionSettingsSet => self.subscription_settings_set(request).await,
            Command::SubscriptionRefresh => Err(ErrorCode::InternalError),
            Command::GroupsList => self.groups_list(request).await,
            Command::GroupUpsert => self.group_upsert(request).await,
            Command::GroupRemove => self.group_remove(request).await,
            Command::RulesGet => self.rules_get(request).await,
            Command::RulesReplace => self.rules_replace(request).await,
            Command::RoutingRulesetsGet => self.routing_rulesets_get(request).await,
            Command::RoutingRulesetsSet => self.routing_rulesets_set(request).await,
            Command::ActiveProxyTargetGet => self.active_proxy_target_get(request).await,
            Command::ActiveProxyTargetSet => self.active_proxy_target_set(request).await,
            Command::HealthSettingsSet => self.health_settings_set(request).await,
            Command::CoreSettingsGet => self.core_settings_get(request).await,
            Command::CoreSettingsSet => self.core_settings_set(request).await,
            Command::TunSettingsGet => self.tun_settings_get(request).await,
            Command::TunSettingsSet => self.tun_settings_set(request).await,
            Command::ProbeStart => self.probe_start(request).await,
            Command::RuntimeSet => self.runtime_set(request).await,
            Command::RuntimeRestartCore => self.runtime_restart_core(request).await,
            Command::ConfigExportBackup => self.config_export_backup(request).await,
            Command::ConfigImportBackup => self.config_import_backup(request).await,
            Command::UpdatesCheck => self.unsupported(Command::UpdatesCheck, request).await,
            Command::UpdateApply => self.unsupported(Command::UpdateApply, request).await,
            Command::CoreRollback => self.unsupported(Command::CoreRollback, request).await,
            Command::OperationGet => self.operation_get(request).await,
            Command::OperationCancel => self.operation_cancel(request).await,
            Command::ConfirmationOpen => self.confirmation_open(request).await,
            Command::EventsOpen => self.events_open(request).await,
            Command::EventsClose => self.events_close(request).await,
            Command::LogsQuery => self.unsupported(Command::LogsQuery, request).await,
            Command::LogsStats => self.unsupported(Command::LogsStats, request).await,
            Command::LoggingSettingsGet => {
                self.unsupported(Command::LoggingSettingsGet, request).await
            }
            Command::LoggingSettingsSet => {
                self.unsupported(Command::LoggingSettingsSet, request).await
            }
            Command::LogsCleanup => self.unsupported(Command::LogsCleanup, request).await,
            Command::LogsExport => self.unsupported(Command::LogsExport, request).await,
        };
        let reply = match result {
            Ok(value) => value,
            Err(code) => api_err(code, self.stamp()),
        };
        if let Some(original) = original {
            let _ = self.remember_reply(&original, reply.clone());
        }
        self.sync_connection_relay().await;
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
            platform: if !matches!(self.mode, HostMode::Desktop) && cfg!(target_os = "linux") {
                Platform::Linux
            } else {
                Platform::Windows
            },
            arch: std::env::consts::ARCH.to_owned(),
            libc: if !matches!(self.mode, HostMode::Desktop) && cfg!(target_os = "linux") {
                Some(if cfg!(target_env = "musl") {
                    plugin_sdk::public_dto::Libc::Musl
                } else {
                    plugin_sdk::public_dto::Libc::Glibc
                })
            } else {
                None
            },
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
            core_version: (!matches!(self.mode, HostMode::DaemonNoCore))
                .then(|| "v26.11.9".to_owned()),
            bridge_version: None,
            geo_version: None,
            sync_state: if self.state_diverged {
                SyncState::DiskMemoryDiverged
            } else {
                SyncState::InSync
            },
        }
    }

    async fn runtime_logs_snapshot(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(
            Command::RuntimeLogsSnapshot,
            request,
        )?;
        api_ok(
            Items {
                items: self.runtime_logs.iter().cloned().collect::<Vec<_>>(),
            },
            self.stamp(),
        )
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

    async fn node_traffic_snapshot(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let _: Request<plugin_sdk::public_dto::Empty> =
            Self::decode_request(Command::NodeTrafficSnapshot, request)?;
        api_ok(
            Items {
                items: self.node_traffic.views(),
            },
            self.stamp(),
        )
    }

    async fn connection_logs_snapshot(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let _: Request<plugin_sdk::public_dto::Empty> =
            Self::decode_request(Command::ConnectionLogsSnapshot, request)?;
        api_ok(
            ConnectionLogsSnapshotDto {
                enabled: self.connection_relay.is_some(),
                capacity: CONNECTION_LOG_CAPACITY as u32,
                items: self
                    .connection_relay
                    .as_ref()
                    .map(|relay| relay.log().snapshot())
                    .unwrap_or_default(),
            },
            self.stamp(),
        )
    }

    async fn connection_logs_clear(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request: Request<plugin_sdk::public_dto::Empty> =
            Self::decode_request(Command::ConnectionLogsClear, request)?;
        self.check_revision(&request)?;
        if let Some(relay) = &self.connection_relay {
            relay.log().clear();
        }
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn node_traffic_reset(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request: Request<plugin_sdk::public_dto::Empty> =
            Self::decode_request(Command::NodeTrafficReset, request)?;
        self.check_revision(&request)?;
        if matches!(self.status, HostStatus::Ready) {
            self.sample_node_traffic().await?;
            self.node_traffic.totals.clear();
        } else {
            self.node_traffic = TrafficTracker::default();
        }
        self.emit(EventPayload::NodeTrafficBatch { items: Vec::new() });
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn node_credentials_reveal(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request: Request<IdRequest> =
            Self::decode_request(Command::NodeCredentialsReveal, request)?;
        let id = NodeId(decimal_id(&request.payload.id, "node")?);
        let node = self
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .find(|node| node.id == id)
            .ok_or(ErrorCode::InvalidInput)?;
        let load = |reference| {
            self.store
                .with_secret(reference, |bytes| {
                    std::str::from_utf8(bytes)
                        .map(|value| Zeroizing::new(value.to_owned()))
                        .map_err(|_| ErrorCode::SecretUnavailable)
                })
                .map_err(|_| ErrorCode::SecretUnavailable)?
        };
        let mut value = serde_json::Map::new();
        match &node.options {
            core_ir::ProtocolOptions::WireGuard(options) => {
                let config = options.config().ok_or(ErrorCode::UnsupportedCapability)?;
                let private_key = load(config.private_key)?;
                let mut keys = Vec::new();
                for peer in &config.peers {
                    if let Some(reference) = peer.preshared_key {
                        keys.push((peer.public_key, load(reference)?));
                    }
                }
                value.insert("value".to_owned(), serde_json::json!(private_key.as_str()));
                value.insert(
                    "wireguardPresharedKeys".to_owned(),
                    serde_json::Value::Array(
                        keys.iter()
                            .map(|(public_key, key)| {
                                serde_json::json!({
                                    "publicKey": public_key,
                                    "value": key.as_str()
                                })
                            })
                            .collect(),
                    ),
                );
            }
            core_ir::ProtocolOptions::Masque(options) => {
                let core_ir::MasqueAuthentication::Basic { user, pass } = options.authentication
                else {
                    return Err(ErrorCode::UnsupportedCapability);
                };
                let user = load(user)?;
                let pass = load(pass)?;
                value.insert("username".to_owned(), serde_json::json!(user.as_str()));
                value.insert("value".to_owned(), serde_json::json!(pass.as_str()));
            }
            _ => {
                let secret = load(node.credentials)?;
                value.insert("value".to_owned(), serde_json::json!(secret.as_str()));
            }
        }
        Ok(serde_json::json!({"ok": true, "value": value, "stamp": self.stamp()}))
    }

    async fn node_detail_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request: Request<IdRequest> = Self::decode_request(Command::NodeDetailGet, request)?;
        let id = NodeId(decimal_id(&request.payload.id, "node")?);
        let node = self
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .find(|node| node.id == id)
            .ok_or(ErrorCode::InvalidInput)?;
        let view = NodeViewDto::from_node(node);
        let subscription_id = self
            .state
            .subscriptions
            .iter()
            .find(|subscription| subscription.node_ids.contains(&id.0))
            .map(|subscription| subscription.id.clone());
        api_ok(
            NodeDetailDto {
                id: id.0.to_string(),
                label: node.display_name.as_str().to_owned(),
                address: node.endpoint.address().to_owned(),
                port: node.endpoint.port().get(),
                protocol: view.protocol,
                protocol_options: node_protocol_to_dto(&node.options),
                transport: match node.link.transport {
                    core_ir::Transport::Raw => NodeTransport::Raw,
                    core_ir::Transport::XHttp => NodeTransport::Xhttp,
                    core_ir::Transport::WebSocket => NodeTransport::Websocket,
                    core_ir::Transport::HttpUpgrade => NodeTransport::Httpupgrade,
                    core_ir::Transport::Grpc => NodeTransport::Grpc,
                    core_ir::Transport::Quic => NodeTransport::Quic,
                    core_ir::Transport::Native => NodeTransport::Native,
                },
                security: match node.link.security {
                    core_ir::Security::None => NodeSecurity::None,
                    core_ir::Security::Tls => NodeSecurity::Tls,
                    core_ir::Security::Reality => NodeSecurity::Reality,
                },
                sni: node.link.sni.clone(),
                path_or_service_name: node.link.path_or_service_name.clone(),
                transport_options: node_transport_to_dto(&node.link.transport_options),
                security_options: node_security_to_dto(&node.link.security_options),
                final_mask: node
                    .link
                    .final_mask
                    .as_ref()
                    .map(|masks| masks.iter().map(node_mask_to_dto).collect()),
                subscription_id,
                has_credentials: view.has_credentials,
            },
            self.stamp(),
        )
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
        let mut subscription_by_node = HashMap::new();
        for subscription in &self.state.subscriptions {
            for id in &subscription.node_ids {
                subscription_by_node.entry(*id).or_insert(&subscription.id);
            }
        }
        let items = self.snapshot.as_snapshot().nodes[start..end]
            .iter()
            .map(|node| {
                let mut view = NodeViewDto::from_node(node);
                view.subscription_id = subscription_by_node.get(&node.id.0).map(|id| (*id).clone());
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
        let mut subscriptions: Vec<_> = self.state.subscriptions.iter().collect();
        subscriptions.sort_by_key(|item| item.sort_order);
        let items = subscriptions
            .into_iter()
            .map(|item| {
                Ok(SubscriptionDto {
                    id: item.id.clone(),
                    label: item.label.clone(),
                    url: item.url.clone().ok_or(ErrorCode::DiskMemoryDiverged)?,
                    enabled: item.enabled,
                    interval_seconds: item.interval_seconds,
                    fetch_mode: item.fetch_mode,
                    remark_filter: item.remark_filter.clone(),
                    filter_mode: item.filter_mode,
                    sort_order: item.sort_order,
                    memo: item.memo.clone(),
                    user_agent: item.user_agent.clone(),
                    custom_headers: item.custom_headers.clone(),
                    clear_removed_nodes: item.clear_removed_nodes,
                    last_refresh_at: item.last_refresh_at.clone(),
                    node_count: item.node_count,
                })
            })
            .collect::<Result<Vec<_>, ErrorCode>>()?;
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
                rules: user_rules(&self.state, self.snapshot.as_snapshot()),
            },
            stamp,
        )
    }

    async fn routing_rulesets_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(
            Command::RoutingRulesetsGet,
            request,
        )?;
        let sets = self
            .state
            .routing_rulesets
            .clone()
            .unwrap_or_else(|| initial_rulesets(&self.state, self.snapshot.as_snapshot()));
        api_ok(sets, self.stamp())
    }

    async fn active_proxy_target_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(
            Command::ActiveProxyTargetGet,
            request,
        )?;
        api_ok(
            ActiveProxyTargetResponse {
                target: self.state.active_proxy_target.clone(),
            },
            self.stamp(),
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
        self.commit_change_with_staged(change, update_state, &[])
            .await
    }

    fn fail_before_commit(&mut self, staged: &[core_ir::SecretRef], code: ErrorCode) -> ErrorCode {
        if self
            .store
            .with_mut(|store| {
                let mut failed = false;
                for id in staged {
                    failed |= store.delete_staged(*id).is_err();
                }
                if failed {
                    Err("staging-cleanup".to_owned())
                } else {
                    Ok(())
                }
            })
            .is_err()
        {
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            ErrorCode::DiskMemoryDiverged
        } else {
            code
        }
    }

    async fn commit_change_with_staged(
        &mut self,
        mut change: core_ir::ValidatedChange,
        update_state: impl FnOnce(&mut PersistedState),
        staged: &[core_ir::SecretRef],
    ) -> Result<VersionStamp, ErrorCode> {
        let auto_target = if self.state.active_proxy_target.is_none()
            && self.snapshot.as_snapshot().nodes.is_empty()
            && !change.snapshot().as_snapshot().nodes.is_empty()
        {
            let mut candidate = change.snapshot().as_snapshot().clone();
            let target = ActiveProxyTarget::Node {
                node_id: candidate.nodes[0].id.0.to_string(),
            };
            let action = match target_action(&candidate, &target) {
                Ok(action) => action,
                Err(code) => return Err(self.fail_before_commit(staged, code)),
            };
            for rule in &mut candidate.rules {
                if self.state.proxy_rule_ids.contains(&rule.id.0) {
                    rule.action = action;
                }
            }
            let rule_id = match append_default_proxy_rule(&mut candidate, &target) {
                Ok(rule_id) => rule_id,
                Err(code) => return Err(self.fail_before_commit(staged, code)),
            };
            change = match validate_change(
                self.snapshot.as_snapshot(),
                ParsedChange::Replace(candidate),
            ) {
                Ok(change) => change,
                Err(_) => return Err(self.fail_before_commit(staged, ErrorCode::InvalidInput)),
            };
            Some((target, rule_id))
        } else {
            None
        };
        let mut next_state = self.state.clone();
        update_state(&mut next_state);
        if let Some((target, rule_id)) = auto_target {
            next_state.active_proxy_target = Some(target);
            next_state.default_proxy_rule_id = rule_id;
        }
        let dns_target = match next_state.active_proxy_target.as_ref() {
            Some(target) => match target_action(change.snapshot().as_snapshot(), target) {
                Ok(target) => Some(target),
                Err(code) => return Err(self.fail_before_commit(staged, code)),
            },
            None => None,
        };
        let previous_dns_target = match self.state.active_proxy_target.as_ref() {
            Some(target) => match target_action(self.snapshot.as_snapshot(), target) {
                Ok(target) => Some(target),
                Err(code) => return Err(self.fail_before_commit(staged, code)),
            },
            None => None,
        };
        let revision = change.snapshot().as_snapshot().revision.get();
        let encoded = match change.snapshot().to_stored().encode() {
            Ok(encoded) => encoded,
            Err(_) => return Err(self.fail_before_commit(staged, ErrorCode::InternalError)),
        };
        let snapshot_name = match write_snapshot(&self.config.paths, revision, &encoded) {
            Ok(name) => name,
            Err(_) => return Err(self.fail_before_commit(staged, ErrorCode::DiskMemoryDiverged)),
        };
        let receipt = if self.scheduler.core().current_stamp().is_some() {
            let plan =
                RoutePlan::from_change(&change, ReloadMode::Replace).with_dns_target(dns_target);
            match self.scheduler.core_mut().hot_reload(plan).await {
                Ok(receipt) => Some(receipt),
                Err(error) => {
                    self.scheduler
                        .core_mut()
                        .set_dns_target(previous_dns_target);
                    let restored = match self.scheduler.core_mut().stop().await {
                        Ok(()) => {
                            self.log(RuntimeLogRecord::CoreStopped);
                            if self.scheduler.start(self.snapshot.clone()).await.is_ok() {
                                self.log(RuntimeLogRecord::CoreStarted {
                                    socks_port: self.config.socks_port,
                                });
                                true
                            } else {
                                self.log(RuntimeLogRecord::CoreStartFailed);
                                false
                            }
                        }
                        Err(_) => false,
                    };
                    let code = if restored {
                        error.code()
                    } else {
                        self.state_diverged = true;
                        self.status = HostStatus::Failed;
                        ErrorCode::DiskMemoryDiverged
                    };
                    let code = self.fail_before_commit(staged, code);
                    self.emit(EventPayload::RuntimeChanged {
                        runtime: self.runtime_dto(),
                    });
                    return Err(code);
                }
            }
        } else {
            None
        };
        let version = match self.store.with_mut(|store| {
            store
                .commit_staged_version()
                .map_err(|_| "vault-commit-failed".to_owned())
        }) {
            Ok(version) => version,
            Err(_) => {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                if receipt.is_some() && self.scheduler.core_mut().stop().await.is_err() {
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                return Err(ErrorCode::DiskMemoryDiverged);
            }
        };
        let previous = self.state.clone();
        next_state.config_revision = revision;
        next_state.snapshot = snapshot_name;
        next_state.vault_version = vault_version_string(version);
        self.state = next_state;
        if write_pointer(&self.config.paths, &self.state).is_err() {
            self.state = previous;
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            if receipt.is_some() && self.scheduler.core_mut().stop().await.is_err() {
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.snapshot = change.snapshot().clone();
        self.scheduler.core_mut().set_dns_target(dns_target);
        if let Some(receipt) = receipt {
            if self
                .scheduler
                .accept_snapshot(change.snapshot().clone(), &receipt.stamp)
                .await
                .is_err()
            {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                if self.scheduler.core_mut().stop().await.is_err() {
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                return Err(ErrorCode::DiskMemoryDiverged);
            }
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

    pub fn record_scheduled_subscription_failure(&mut self, reply: &serde_json::Value) {
        let reason = match reply
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str)
        {
            Some("invalid_input") => SubscriptionFailure::InvalidInput,
            Some("core_unavailable") => SubscriptionFailure::CoreUnavailable,
            Some("deadline_unknown") => SubscriptionFailure::DeadlineUnknown,
            Some("preflight_failed") => SubscriptionFailure::PreflightFailed,
            Some("revision_conflict") => SubscriptionFailure::RevisionConflict,
            _ => SubscriptionFailure::InternalError,
        };
        self.log(RuntimeLogRecord::SubscriptionFailed { reason });
    }

    pub fn scheduled_subscription_download(
        &mut self,
        now: Instant,
    ) -> Result<Option<PendingSubscriptionDownload>, serde_json::Value> {
        if self.state_diverged {
            return Err(api_err(ErrorCode::DiskMemoryDiverged, self.stamp()));
        }
        let now_ms = unix_millis().map_err(|code| api_err(code, self.stamp()))?;
        let mut eligible = Vec::new();
        for item in &self.state.subscriptions {
            if !item.enabled || item.interval_seconds == 0 {
                continue;
            }
            let url = item
                .url
                .as_deref()
                .ok_or_else(|| api_err(ErrorCode::DiskMemoryDiverged, self.stamp()))?;
            if !url.is_empty() {
                eligible.push((
                    item.id.clone(),
                    item.interval_seconds,
                    item.last_refresh_epoch_ms,
                ));
            }
        }
        let ids: BTreeSet<_> = eligible.iter().map(|(id, _, _)| id.clone()).collect();
        self.subscription_schedule.retain(|id, _| ids.contains(id));
        let mut due = None;
        for (id, interval, last_refresh) in eligible {
            let period = Duration::from_secs(u64::from(interval));
            let elapsed_ms = last_refresh
                .map(|last| now_ms.saturating_sub(last))
                .unwrap_or(0);
            let remaining = period.saturating_sub(Duration::from_millis(elapsed_ms));
            let initial_deadline = now
                .checked_add(remaining)
                .ok_or_else(|| api_err(ErrorCode::InternalError, self.stamp()))?;
            let next_deadline = now
                .checked_add(period)
                .ok_or_else(|| api_err(ErrorCode::InternalError, self.stamp()))?;
            let entry = self
                .subscription_schedule
                .entry(id.clone())
                .or_insert((interval, initial_deadline));
            if entry.0 != interval {
                *entry = (interval, next_deadline);
            }
            if due.is_none() && now >= entry.1 {
                entry.1 = next_deadline;
                due = Some(id);
            }
        }
        let Some(id) = due else {
            return Ok(None);
        };
        let request_id = internal_request_id().map_err(|code| api_err(code, self.stamp()))?;
        let request = serde_json::json!({
            "apiVersion": 1, "requestId": request_id,
            "expectedRevision": self.snapshot.as_snapshot().revision.get().to_string(),
            "payload": { "id": id }
        });
        let (cached, pending) =
            self.prepare_subscription_download(Command::SubscriptionRefresh, request)?;
        if cached.is_some() {
            return Err(api_err(ErrorCode::InternalError, self.stamp()));
        }
        Ok(pending)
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
        let (action, url, fetch_mode) = match command {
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
                            fetch_mode: SubscriptionFetchMode::Direct,
                            url: Zeroizing::new(url.as_str().to_owned()),
                        },
                        Zeroizing::new(url.as_str().to_owned()),
                        SubscriptionFetchMode::Direct,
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
                                fetch_mode: existing.fetch_mode,
                                url: Zeroizing::new(url.as_str().to_owned()),
                            },
                            Zeroizing::new(url.as_str().to_owned()),
                            existing.fetch_mode,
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
                let Some(url) = &item.url else {
                    return Err(api_err(ErrorCode::DiskMemoryDiverged, self.stamp()));
                };
                if url.is_empty() {
                    return Err(api_err(ErrorCode::InvalidInput, self.stamp()));
                }
                let url = Zeroizing::new(url.clone());
                (
                    SubscriptionDownloadAction::Refresh {
                        id: request.payload.id,
                    },
                    url,
                    item.fetch_mode,
                )
            }
            _ => return Err(api_err(ErrorCode::InvalidInput, self.stamp())),
        };
        let settings = match &action {
            SubscriptionDownloadAction::Refresh { id } => {
                self.state.subscriptions.iter().find(|item| item.id == *id)
            }
            SubscriptionDownloadAction::Import {
                replacement_id: Some(id),
                ..
            } => self.state.subscriptions.iter().find(|item| item.id == *id),
            SubscriptionDownloadAction::Import {
                replacement_id: None,
                ..
            } => None,
        };
        let (user_agent, headers) = settings
            .map(|item| (item.user_agent.clone(), item.custom_headers.clone()))
            .unwrap_or_default();
        if !engine_scheduler::valid_subscription_headers(user_agent.as_deref(), &headers) {
            return Err(api_err(ErrorCode::InvalidInput, self.stamp()));
        }
        let ready = matches!(self.status, HostStatus::Ready)
            && self.scheduler.core().current_stamp().is_some()
            && self.config.socks_port != 0
            && self.config.socks_port != 10808;
        let route = match (fetch_mode, ready) {
            (SubscriptionFetchMode::Direct, _) | (SubscriptionFetchMode::Auto, false) => {
                SubscriptionFetchRoute::Direct
            }
            (SubscriptionFetchMode::Proxy, false) => {
                return Err(api_err(ErrorCode::CoreUnavailable, self.stamp()));
            }
            (SubscriptionFetchMode::Proxy, true) => {
                SubscriptionFetchRoute::Proxy(self.config.socks_port)
            }
            (SubscriptionFetchMode::Auto, true) => {
                SubscriptionFetchRoute::AutoProxy(self.config.socks_port)
            }
        };
        Ok((
            None,
            Some(PendingSubscriptionDownload {
                url,
                route,
                user_agent,
                headers,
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
        let (code, field) = if self.state_diverged {
            (ErrorCode::DiskMemoryDiverged, None)
        } else if self.snapshot.as_snapshot().revision.get() != completion.revision {
            (ErrorCode::RevisionConflict, None)
        } else {
            (code, Some(ErrorField::SubscriptionFetch))
        };
        let reply = serde_json::to_value(ApiResult::<serde_json::Value>::Err {
            ok: plugin_sdk::public_dto::False,
            error: ApiError::new(code, field, None),
            stamp: self.stamp(),
        })
        .expect("safe error always serializes");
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
        let refresh_ms = unix_millis()?;
        let new_subscription_id = match &completion.action {
            SubscriptionDownloadAction::Import {
                replacement_id: None,
                ..
            } => Some(identifier("subscription/").map_err(|_| ErrorCode::InternalError)?),
            _ => None,
        };
        let current = self.snapshot.as_snapshot().clone();
        let filtering = match &completion.action {
            SubscriptionDownloadAction::Refresh { id } => {
                self.state.subscriptions.iter().find(|item| item.id == *id)
            }
            SubscriptionDownloadAction::Import {
                replacement_id: Some(id),
                ..
            } => self.state.subscriptions.iter().find(|item| item.id == *id),
            SubscriptionDownloadAction::Import {
                replacement_id: None,
                ..
            } => None,
        };
        let (pattern, filter_mode) = filtering
            .map(|item| (item.remark_filter.as_str(), item.filter_mode))
            .unwrap_or(("", SubscriptionFilterMode::Exclude));
        let prepared = self
            .store
            .with_mut(|store| {
                let prepare = if matches!(
                    completion.action,
                    SubscriptionDownloadAction::Refresh { .. }
                ) {
                    protocol_parser::prepare_subscription_refresh
                } else {
                    protocol_parser::prepare_filtered_subscription
                };
                prepare(&current, body, store, pattern, filter_mode).map_err(|error| {
                    match error {
                        protocol_parser::ParseError::Storage => "secret-store",
                        protocol_parser::ParseError::StagingCleanup => "staging-cleanup",
                        _ => "parse-failed",
                    }
                    .to_owned()
                })
            })
            .map_err(|error| match error.as_str() {
                "secret-store" => ErrorCode::SecretUnavailable,
                "staging-cleanup" => ErrorCode::DiskMemoryDiverged,
                _ => ErrorCode::InvalidInput,
            })?;
        let count = prepared.staged_count() as u32;
        let mut reasons = BTreeMap::<&'static str, u32>::new();
        for skipped in prepared.skipped_lines() {
            *reasons.entry(skipped.code).or_default() += 1;
        }
        let skipped_count = prepared.skipped_lines().len() as u32;
        let matched_nodes: Vec<_> = prepared.matched_nodes().iter().map(|node| node.0).collect();
        let present_nodes: BTreeSet<_> =
            prepared.present_existing_nodes().iter().copied().collect();
        let has_invalid_lines = prepared
            .skipped_lines()
            .iter()
            .any(|line| line.code != "filtered");
        let skip_reasons = reasons
            .into_iter()
            .map(|(code, count)| SubscriptionSkipReason {
                code: code.to_owned(),
                count,
            })
            .collect();
        let staged = prepared.staged_refs().to_vec();
        let mut change = prepared.into_change();
        let mut removed = BTreeSet::new();
        let mut active_removed = false;
        if let SubscriptionDownloadAction::Refresh { id } = &completion.action
            && let Some(subscription) = self.state.subscriptions.iter().find(|item| item.id == *id)
            && subscription.clear_removed_nodes
        {
            removed = subscription
                .node_ids
                .iter()
                .copied()
                .filter(|id| !present_nodes.contains(&NodeId(*id)))
                .map(NodeId)
                .filter(|id| !node_is_explicitly_referenced(&self.state, &current, *id))
                .collect();
            if !removed.is_empty() {
                if has_invalid_lines {
                    return Err(self.fail_before_commit(&staged, ErrorCode::InvalidInput));
                }
                let mut candidate = change.snapshot().as_snapshot().clone();
                active_removed = remove_nodes_from_snapshot(&self.state, &mut candidate, &removed);
                change = match validate_change(&current, ParsedChange::Replace(candidate)) {
                    Ok(change) => change,
                    Err(_) => return Err(self.fail_before_commit(&staged, ErrorCode::InvalidInput)),
                };
            }
        }
        let kind = match &completion.action {
            SubscriptionDownloadAction::Import {
                replacement_id,
                label,
                enabled,
                interval_seconds,
                fetch_mode,
                url,
            } => {
                let id = replacement_id
                    .clone()
                    .or(new_subscription_id)
                    .expect("new subscription ID was created before staging");
                let mut subscription = self
                    .state
                    .subscriptions
                    .iter()
                    .find(|item| item.id == id)
                    .cloned()
                    .unwrap_or(PersistedSubscription {
                        id: id.clone(),
                        label: label.clone(),
                        enabled: *enabled,
                        interval_seconds: *interval_seconds,
                        fetch_mode: *fetch_mode,
                        remark_filter: String::new(),
                        filter_mode: SubscriptionFilterMode::Exclude,
                        sort_order: 0,
                        memo: String::new(),
                        user_agent: None,
                        custom_headers: Vec::new(),
                        clear_removed_nodes: true,
                        last_refresh_at: None,
                        last_refresh_epoch_ms: None,
                        node_count: 0,
                        node_ids: Vec::new(),
                        url_ref: None,
                        url: None,
                    });
                subscription.url = Some(url.to_string());
                subscription.url_ref = None;
                subscription.last_refresh_at = Some(iso_utc_now());
                subscription.last_refresh_epoch_ms = Some(refresh_ms);
                self.commit_change_with_staged(
                    change,
                    move |state| {
                        if let Some(item) =
                            state.subscriptions.iter_mut().find(|item| item.id == id)
                        {
                            *item = subscription;
                        } else {
                            state.subscriptions.push(subscription);
                        }
                        assign_subscription_nodes(state, &id, &matched_nodes);
                    },
                    &staged,
                )
                .await?;
                OperationKind::Import
            }
            SubscriptionDownloadAction::Refresh { id } => {
                let id = id.clone();
                self.commit_change_with_staged(
                    change,
                    move |state| {
                        if active_removed {
                            state.active_proxy_target = None;
                            state.default_proxy_rule_id = None;
                        }
                        for subscription in &mut state.subscriptions {
                            subscription
                                .node_ids
                                .retain(|node| !removed.contains(&NodeId(*node)));
                            subscription.node_count = subscription.node_ids.len() as u32;
                        }
                        if let Some(subscription) =
                            state.subscriptions.iter_mut().find(|item| item.id == id)
                        {
                            subscription.last_refresh_at = Some(iso_utc_now());
                            subscription.last_refresh_epoch_ms = Some(refresh_ms);
                        }
                        assign_subscription_nodes(state, &id, &matched_nodes);
                    },
                    &staged,
                )
                .await?;
                match completion.command {
                    Command::SubscriptionRefresh => OperationKind::SubscriptionRefresh,
                    _ => OperationKind::Import,
                }
            }
        };
        match &completion.action {
            SubscriptionDownloadAction::Refresh { id }
            | SubscriptionDownloadAction::Import {
                replacement_id: Some(id),
                ..
            } => {
                self.subscription_schedule.remove(id);
            }
            SubscriptionDownloadAction::Import {
                replacement_id: None,
                ..
            } => {}
        }
        let operation = self
            .operation(kind, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        let operation_id = operation.id.clone();
        self.emit(EventPayload::OperationChanged { operation });
        self.log(RuntimeLogRecord::SubscriptionSummary {
            imported_count: count,
            skipped_count,
        });
        let mut accepted = Accepted::new(operation_id);
        accepted.imported_count = Some(count);
        accepted.skipped_count = Some(skipped_count);
        accepted.skip_reasons = Some(skip_reasons);
        api_ok(accepted, self.stamp())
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
        let staged = prepared.staged_refs().to_vec();
        let change = prepared.into_change();
        self.commit_change_with_staged(change, |_| {}, &staged)
            .await?;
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
        api_ok(Accepted::new(operation), stamp)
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

    async fn config_export_backup(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ConfigExportBackupRequest>(
            Command::ConfigExportBackup,
            request,
        )?;
        self.check_revision(&request)?;
        self.backup_exports
            .retain(|_, ticket| ticket.staged_at.elapsed() <= STAGED_IMPORT_TTL);
        if self.backup_exports.len() >= MAX_IMPORT_TICKETS {
            return Err(ErrorCode::InvalidInput);
        }
        let bytes = if request.payload.include_credentials {
            let password = request
                .payload
                .password
                .as_ref()
                .ok_or(ErrorCode::InvalidInput)?;
            if password.chars().count() < 8 || password.len() > 1024 {
                return Err(ErrorCode::InvalidInput);
            }
            self.consume_confirmation(
                request
                    .payload
                    .confirmation_id
                    .as_deref()
                    .ok_or(ErrorCode::ConfirmationRequired)?,
                &ConfirmationRequest::ExportBackupWithCredentials,
                request.expected_revision.as_deref(),
            )?;
            crate::backup::seal_configuration(password, &self.state, &self.snapshot, &self.store)
        } else {
            if request.payload.password.is_some() || request.payload.confirmation_id.is_some() {
                return Err(ErrorCode::InvalidInput);
            }
            crate::backup::export_without_credentials(&self.state, &self.snapshot)
        }
        .map_err(|error| match error {
            crate::backup::BackupError::InvalidInput => ErrorCode::InvalidInput,
            crate::backup::BackupError::SecretUnavailable => ErrorCode::SecretUnavailable,
            crate::backup::BackupError::Internal => ErrorCode::InternalError,
            crate::backup::BackupError::CleanupFailed => ErrorCode::DiskMemoryDiverged,
        })?;
        let ticket = identifier("backup-export/").map_err(|_| ErrorCode::InternalError)?;
        self.backup_exports.insert(
            ticket.clone(),
            StagedImport {
                bytes: Zeroizing::new(bytes),
                staged_at: Instant::now(),
            },
        );
        api_ok(
            ConfigExportBackupResponse {
                export_ticket: ticket,
            },
            self.stamp(),
        )
    }

    pub fn take_backup_export(&mut self, ticket: &str) -> Result<Vec<u8>, ErrorCode> {
        let mut ticket = self
            .backup_exports
            .remove(ticket)
            .ok_or(ErrorCode::InvalidInput)?;
        if ticket.staged_at.elapsed() > STAGED_IMPORT_TTL {
            return Err(ErrorCode::InvalidInput);
        }
        Ok(std::mem::take(&mut *ticket.bytes))
    }

    pub fn stage_backup_file(&mut self, bytes: Zeroizing<Vec<u8>>) -> Result<String, ErrorCode> {
        if bytes.is_empty() || bytes.len() > secure_store::backup::MAX_BACKUP_SIZE {
            return Err(ErrorCode::InvalidInput);
        }
        self.backup_imports
            .retain(|_, ticket| ticket.staged_at.elapsed() <= STAGED_IMPORT_TTL);
        if self.backup_imports.len() >= MAX_IMPORT_TICKETS {
            return Err(ErrorCode::InvalidInput);
        }
        let ticket = identifier("backup-import/").map_err(|_| ErrorCode::InternalError)?;
        self.backup_imports.insert(
            ticket.clone(),
            StagedImport {
                bytes,
                staged_at: Instant::now(),
            },
        );
        Ok(ticket)
    }

    async fn config_import_backup(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ConfigImportBackupRequest>(
            Command::ConfigImportBackup,
            request,
        )?;
        self.check_revision(&request)?;
        self.consume_confirmation(
            &request.payload.confirmation_id,
            &ConfirmationRequest::ImportBackup,
            request.expected_revision.as_deref(),
        )?;
        let ticket = self
            .backup_imports
            .remove(&request.payload.import_ticket)
            .ok_or(ErrorCode::InvalidInput)?;
        if ticket.staged_at.elapsed() > STAGED_IMPORT_TTL {
            return Err(ErrorCode::InvalidInput);
        }
        let revision = self.next_revision()?;
        let prepared = if crate::backup::is_unencrypted_configuration(&ticket.bytes) {
            if request.payload.password.is_some() {
                return Err(ErrorCode::InvalidInput);
            }
            crate::backup::prepare_unencrypted_configuration(&ticket.bytes, revision)
        } else {
            let password = request
                .payload
                .password
                .as_ref()
                .ok_or(ErrorCode::InvalidInput)?;
            if password.chars().count() < 8 || password.len() > 1024 {
                return Err(ErrorCode::InvalidInput);
            }
            self.store
                .with_mut(|store| {
                    Ok(crate::backup::prepare_configuration(
                        password,
                        &ticket.bytes,
                        store,
                        revision,
                    ))
                })
                .map_err(|_| ErrorCode::SecretUnavailable)?
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(crate::backup::BackupError::InvalidInput) => return Err(ErrorCode::InvalidInput),
            Err(crate::backup::BackupError::SecretUnavailable) => {
                return Err(ErrorCode::SecretUnavailable);
            }
            Err(crate::backup::BackupError::Internal) => return Err(ErrorCode::InternalError),
            Err(crate::backup::BackupError::CleanupFailed) => {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                self.contain_backup_divergence().await;
                return Err(ErrorCode::DiskMemoryDiverged);
            }
        };
        if let Err(code) = self.apply_backup(prepared).await {
            if self.state_diverged {
                self.contain_backup_divergence().await;
            }
            return Err(code);
        }
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn contain_backup_divergence(&mut self) {
        self.state_diverged = true;
        self.status = HostStatus::Failed;
        if self.scheduler.core().current_stamp().is_some() && self.scheduler.stop().await.is_ok() {
            self.log(RuntimeLogRecord::CoreStopped);
        }
        let _ = self.restore_owned_proxy();
        self.emit(EventPayload::RuntimeChanged {
            runtime: self.runtime_dto(),
        });
    }

    async fn apply_backup(
        &mut self,
        mut prepared: crate::backup::PreparedBackup,
    ) -> Result<(), ErrorCode> {
        let running = self.scheduler.core().current_stamp().is_some();
        if (running && self.status != HostStatus::Ready)
            || (!running
                && (self.status != HostStatus::Stopped || self.state.proxy_recovery.is_some()))
        {
            return Err(self.fail_before_commit(&prepared.staged, ErrorCode::CoreUnavailable));
        }
        let mut subscription_ids = BTreeSet::new();
        let mut subscription_nodes = BTreeSet::new();
        for item in &prepared.state.subscriptions {
            let valid = !item.id.is_empty()
                && subscription_ids.insert(&item.id)
                && !item.label.trim().is_empty()
                && item.label.len() <= 256
                && item.url.as_deref().is_some_and(|url| {
                    url.is_empty() || protocol_parser::valid_subscription_url(url)
                })
                && protocol_parser::valid_remark_filter(&item.remark_filter)
                && item.memo.len() <= 4096
                && engine_scheduler::valid_subscription_headers(
                    item.user_agent.as_deref(),
                    &item.custom_headers,
                )
                && item.node_count as usize == item.node_ids.len()
                && item.node_ids.iter().all(|id| {
                    subscription_nodes.insert(*id)
                        && prepared
                            .snapshot
                            .as_snapshot()
                            .nodes
                            .iter()
                            .any(|node| node.id.0 == *id)
                });
            if !valid {
                return Err(self.fail_before_commit(&prepared.staged, ErrorCode::InvalidInput));
            }
        }
        let policy = match prepared.state.health_settings.policy() {
            Ok(policy) => policy,
            Err(_) => {
                return Err(self.fail_before_commit(&prepared.staged, ErrorCode::InvalidInput));
            }
        };
        let probe_port =
            match choose_probe_port(&prepared.state.core_settings, self.config.probe_port) {
                Ok(port) => port,
                Err(code) => return Err(self.fail_before_commit(&prepared.staged, code)),
            };
        let old_version = match self.state.vault_version() {
            Ok(version) => version,
            Err(_) => {
                return Err(
                    self.fail_before_commit(&prepared.staged, ErrorCode::DiskMemoryDiverged)
                );
            }
        };
        let old_state = self.state.clone();
        prepared.state.probe_username_ref = old_state.probe_username_ref;
        prepared.state.probe_password_ref = old_state.probe_password_ref;
        prepared.state.probe_url = old_state.probe_url.clone();
        prepared.state.connection_mode = old_state.clone().connection_mode;
        prepared.state.proxy_recovery = old_state.proxy_recovery.clone();
        prepared.state.proxy_transition = None;
        let old_target = old_state
            .active_proxy_target
            .as_ref()
            .map(|target| target_action(self.snapshot.as_snapshot(), target))
            .transpose()
            .map_err(|code| self.fail_before_commit(&prepared.staged, code))?;
        let new_target = prepared
            .state
            .active_proxy_target
            .as_ref()
            .map(|target| target_action(prepared.snapshot.as_snapshot(), target))
            .transpose()
            .map_err(|code| self.fail_before_commit(&prepared.staged, code))?;
        let (inbounds, options) = self
            .inbound_configuration(&prepared.state.core_settings, probe_port, &prepared.state)
            .map_err(|code| self.fail_before_commit(&prepared.staged, code))?;
        let encoded = prepared
            .snapshot
            .to_stored()
            .encode()
            .map_err(|_| self.fail_before_commit(&prepared.staged, ErrorCode::InternalError))?;
        let snapshot_name = write_snapshot(
            &self.config.paths,
            prepared.snapshot.as_snapshot().revision.get(),
            &encoded,
        )
        .map_err(|_| self.fail_before_commit(&prepared.staged, ErrorCode::DiskMemoryDiverged))?;
        let transition = if running
            && matches!(old_state.connection_mode, ConnectionMode::SystemProxy)
            && prepared.state.core_settings.primary_port != self.config.socks_port
        {
            if old_state.proxy_recovery.is_none()
                || !self
                    .proxy
                    .read()
                    .is_ok_and(|value| value == ProxySettings::system_proxy(self.config.socks_port))
            {
                return Err(
                    self.fail_before_commit(&prepared.staged, ErrorCode::DiskMemoryDiverged)
                );
            }
            Some(ProxyTransition {
                old_port: self.config.socks_port,
                new_port: prepared.state.core_settings.primary_port,
            })
        } else {
            None
        };
        if let Some(transition) = transition {
            self.state.proxy_transition = Some(transition);
            if write_pointer(&self.config.paths, &self.state).is_err() {
                self.state = old_state;
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                return Err(
                    self.fail_before_commit(&prepared.staged, ErrorCode::DiskMemoryDiverged)
                );
            }
        }
        if running && self.scheduler.stop().await.is_err() {
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            return Err(self.fail_before_commit(&prepared.staged, ErrorCode::DiskMemoryDiverged));
        }
        if running {
            self.log(RuntimeLogRecord::CoreStopped);
        }
        self.scheduler.core_mut().set_dns_target(new_target);
        let configured = self.scheduler.core_mut().configure_inbounds(
            inbounds,
            prepared.state.core_settings.allow_lan,
            options,
            core_outbound_defaults(&prepared.state.core_settings),
        );
        if let Err(error) = configured {
            self.scheduler.core_mut().set_dns_target(old_target);
            let code = self.fail_before_commit(&prepared.staged, error.code());
            return Err(self.rollback_core_settings(running, transition, code).await);
        }
        if running
            && self
                .scheduler
                .start(prepared.snapshot.clone())
                .await
                .is_err()
        {
            self.scheduler.core_mut().set_dns_target(old_target);
            let code = self.fail_before_commit(&prepared.staged, ErrorCode::CoreUnavailable);
            return Err(self.rollback_core_settings(true, transition, code).await);
        }
        if let Some(transition) = transition {
            let switched = self.proxy.read().is_ok_and(|current| {
                current == ProxySettings::system_proxy(transition.old_port)
                    && self
                        .proxy
                        .write(&ProxySettings::system_proxy(transition.new_port))
                        .is_ok()
            });
            if !switched {
                self.scheduler.core_mut().set_dns_target(old_target);
                let code = self.fail_before_commit(&prepared.staged, ErrorCode::PermissionDenied);
                return Err(self
                    .rollback_core_settings(running, Some(transition), code)
                    .await);
            }
        }
        let version = self.store.with_mut(|store| {
            store
                .commit_staged_version()
                .map_err(|_| "vault-commit".to_owned())
        });
        let version = match version {
            Ok(version) => version,
            Err(_) => {
                let restored = self
                    .store
                    .with_mut(|store| {
                        store
                            .restore_version(old_version)
                            .map_err(|_| "vault-restore".to_owned())
                    })
                    .is_ok();
                self.scheduler.core_mut().set_dns_target(old_target);
                if !restored {
                    self.state_diverged = true;
                    self.status = HostStatus::Failed;
                    let _ = self.scheduler.stop().await;
                    let _ = self.restore_owned_proxy();
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                return Err(self
                    .rollback_core_settings(running, transition, ErrorCode::InternalError)
                    .await);
            }
        };
        prepared.state.snapshot = snapshot_name;
        prepared.state.vault_version = vault_version_string(version);
        if write_pointer(&self.config.paths, &prepared.state).is_err() {
            let pointer_restored = write_pointer(&self.config.paths, &self.state).is_ok();
            let vault_restored = pointer_restored
                && self
                    .store
                    .with_mut(|store| {
                        store
                            .restore_version(old_version)
                            .map_err(|_| "vault-restore".to_owned())
                    })
                    .is_ok();
            self.scheduler.core_mut().set_dns_target(old_target);
            if !vault_restored {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                let _ = self.scheduler.stop().await;
                let _ = self.restore_owned_proxy();
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            return Err(self
                .rollback_core_settings(running, transition, ErrorCode::InternalError)
                .await);
        }
        self.state = prepared.state;
        self.snapshot = prepared.snapshot;
        self.config.socks_port = self.state.core_settings.primary_port;
        self.config.probe_port = probe_port;
        self.scheduler
            .set_policy(policy)
            .map_err(|_| ErrorCode::InternalError)?;
        self.subscription_schedule.clear();
        self.node_traffic = TrafficTracker::default();
        self.emit(EventPayload::ConfigurationChanged {
            stamp: self.stamp(),
        });
        if running {
            self.log(RuntimeLogRecord::CoreStarted {
                socks_port: self.config.socks_port,
            });
            self.emit(EventPayload::RuntimeChanged {
                runtime: self.runtime_dto(),
            });
            self.emit_health_batch();
        }
        Ok(())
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
                let value = request.payload.tolerance_ms;
                if !value.is_finite() || !(0.0..=5_000.0).contains(&value) || value.fract() != 0.0 {
                    return Err(ErrorCode::InvalidInput);
                }
                Some(Duration::from_millis(value as u64))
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
        if self.state.active_proxy_target.as_ref().is_some_and(|target| {
            matches!(target_action(self.snapshot.as_snapshot(), target), Ok(Action::Group(target)) if target == id)
        }) || self.state.routing_rulesets.as_ref().is_some_and(|sets| {
            sets.items.iter().flat_map(|set| &set.rules).any(|rule| {
                matches!(&rule.action, plugin_sdk::public_dto::ActionDto::Group { group_id }
                    if decimal_id(group_id, "group").ok() == Some(id.0))
            })
        }) || self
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
        let (rules, proxy_rule_ids) = compile_ruleset(
            self.snapshot.as_snapshot(),
            self.state.active_proxy_target.as_ref(),
            &request.payload.rules,
        )?;
        let canonical_rules = rules
            .iter()
            .map(|rule| user_rule(rule, &proxy_rule_ids))
            .collect();
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        candidate.rules = rules;
        let rule_id = match self.state.active_proxy_target.as_ref() {
            Some(target) => append_default_proxy_rule(&mut candidate, target)?,
            None => None,
        };
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.commit_change_with(change, move |state| {
            state.default_proxy_rule_id = rule_id;
            state.proxy_rule_ids = proxy_rule_ids;
            if let Some(sets) = &mut state.routing_rulesets
                && let Some(active) = sets
                    .items
                    .iter_mut()
                    .find(|set| set.id == sets.active_ruleset_id)
            {
                active.rules = canonical_rules;
            }
        })
        .await?;
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn routing_rulesets_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<RoutingRulesetsDto>(Command::RoutingRulesetsSet, request)?;
        self.check_revision(&request)?;
        let mut sets = request.payload;
        let (mut candidate, proxy_rule_ids) = validate_rulesets(
            &sets,
            self.snapshot.as_snapshot(),
            self.state.active_proxy_target.as_ref(),
        )?;
        for set in &mut sets.items {
            let (rules, ids) = compile_ruleset(
                self.snapshot.as_snapshot(),
                self.state.active_proxy_target.as_ref(),
                &set.rules,
            )?;
            set.rules = rules.iter().map(|rule| user_rule(rule, &ids)).collect();
        }
        let rule_id = match &self.state.active_proxy_target {
            Some(target) => append_default_proxy_rule(&mut candidate, target)?,
            None => None,
        };
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.commit_change_with(change, move |state| {
            state.default_proxy_rule_id = rule_id;
            state.proxy_rule_ids = proxy_rule_ids;
            state.routing_rulesets = Some(sets);
        })
        .await?;
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn active_proxy_target_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<ActiveProxyTargetSetRequest>(
            Command::ActiveProxyTargetSet,
            request,
        )?;
        self.check_revision(&request)?;
        let mut candidate = self.snapshot.as_snapshot().clone();
        if let Some(id) = self.state.default_proxy_rule_id {
            candidate.rules.retain(|rule| rule.id != RuleId(id));
        }
        let action = target_action(&candidate, &request.payload.target)?;
        for rule in &mut candidate.rules {
            if self.state.proxy_rule_ids.contains(&rule.id.0) {
                rule.action = action;
            }
        }
        let rule_id = append_default_proxy_rule(&mut candidate, &request.payload.target)?;
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.commit_change_with(change, move |state| {
            state.active_proxy_target = Some(request.payload.target);
            state.default_proxy_rule_id = rule_id;
        })
        .await?;
        self.finish_operation(OperationKind::ConfigApply)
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
        if ids
            .iter()
            .any(|id| node_is_explicitly_referenced(&self.state, self.snapshot.as_snapshot(), *id))
        {
            return Err(ErrorCode::Referenced);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        let active_removed = remove_nodes_from_snapshot(&self.state, &mut candidate, &ids);
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        self.commit_change_with(change, move |state| {
            if active_removed {
                state.active_proxy_target = None;
                state.default_proxy_rule_id = None;
            }
            for subscription in &mut state.subscriptions {
                let before = subscription.node_ids.len();
                subscription
                    .node_ids
                    .retain(|id| !ids.contains(&NodeId(*id)));
                if subscription.node_ids.len() != before {
                    subscription.node_count = subscription.node_ids.len() as u32;
                }
            }
        })
        .await?;
        self.apply_operation_json(OperationKind::ConfigApply, OperationState::Applied)
    }

    async fn node_credentials_replace(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<SecretReplaceRequest>(Command::NodeCredentialsReplace, request)?;
        self.check_revision(&request)?;
        let node_id = NodeId(decimal_id(&request.payload.node_id, "node")?);
        let candidate = self.snapshot.as_snapshot().clone();
        let node_index = candidate
            .nodes
            .iter()
            .position(|node| node.id == node_id)
            .ok_or(ErrorCode::InvalidInput)?;
        self.commit_node_edit(
            candidate,
            node_index,
            Some(request.payload.value.as_bytes()),
            OperationKind::SecretReplace,
        )
        .await
    }

    async fn node_update(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<NodeUpdateRequest>(Command::NodeUpdate, request)?;
        self.check_revision(&request)?;
        let node_id = NodeId(decimal_id(&request.payload.id, "node")?);
        let mut candidate = self.snapshot.as_snapshot().clone();
        let node_index = candidate
            .nodes
            .iter()
            .position(|node| node.id == node_id)
            .ok_or(ErrorCode::InvalidInput)?;
        let node = &mut candidate.nodes[node_index];
        node.display_name = core_ir::DisplayName::new(request.payload.label)
            .map_err(|_| ErrorCode::InvalidInput)?;
        node.endpoint = core_ir::Endpoint::new(request.payload.address, request.payload.port)
            .map_err(|_| ErrorCode::InvalidInput)?;
        if let Some(options) = request.payload.protocol_options {
            let options = node_protocol_from_dto(options, &node.options)?;
            if options.protocol() != node.protocol && request.payload.credentials.is_none() {
                return Err(ErrorCode::InvalidInput);
            }
            node.protocol = options.protocol();
            node.options = options;
        }
        if let Some(sni) = request.payload.sni {
            node.link.sni = sni;
        }
        if let Some(path) = request.payload.path_or_service_name {
            node.link.path_or_service_name = path;
        }
        if let Some(transport) = request.payload.transport_options {
            node.link.transport_options = node_transport_from_dto(transport);
            node.link.transport = node.link.transport_options.transport();
        }
        if let Some(security) = request.payload.security_options {
            node.link.security_options = node_security_from_dto(security)?;
            node.link.security = node.link.security_options.security();
        }
        if let Some(masks) = request.payload.final_mask {
            node.link.final_mask = masks
                .map(|values| values.into_iter().map(node_mask_from_dto).collect())
                .transpose()?;
        }
        if request.payload.masque_credentials.is_some()
            || request.payload.wireguard_credentials.is_some()
        {
            if request.payload.credentials.is_some()
                || (request.payload.masque_credentials.is_some()
                    && request.payload.wireguard_credentials.is_some())
            {
                return Err(ErrorCode::InvalidInput);
            }
            return self
                .commit_complex_node_edit(
                    candidate,
                    node_index,
                    request.payload.masque_credentials,
                    request.payload.wireguard_credentials,
                )
                .await;
        }
        self.commit_node_edit(
            candidate,
            node_index,
            request
                .payload
                .credentials
                .as_ref()
                .map(|value| value.as_bytes()),
            OperationKind::ConfigApply,
        )
        .await
    }

    async fn commit_complex_node_edit(
        &mut self,
        mut candidate: core_ir::Snapshot,
        node_index: usize,
        masque: Option<MasqueCredentialsInput>,
        wireguard: Option<WireguardCredentialsInput>,
    ) -> Result<serde_json::Value, ErrorCode> {
        candidate.revision = self.next_revision()?;
        let node = &mut candidate.nodes[node_index];
        let mut staged = Vec::new();
        if let Some(input) = masque {
            if !matches!(node.options, core_ir::ProtocolOptions::Masque(_))
                || input.username.is_empty()
                || input.password.is_empty()
                || input.username.len() > 255
                || input.password.len() > 255
                || input
                    .username
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == b':')
                || input.password.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(ErrorCode::InvalidInput);
            }
            let prepared = self.store.with_mut(|store| {
                protocol_parser::prepare_masque_credentials(store, &input.username, &input.password)
                    .map_err(|error| match error {
                        protocol_parser::ParseError::StagingCleanup => "cleanup".to_owned(),
                        protocol_parser::ParseError::Storage => "storage".to_owned(),
                        _ => "invalid".to_owned(),
                    })
            });
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(error) if error == "cleanup" => {
                    self.state_diverged = true;
                    self.status = HostStatus::Failed;
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                Err(error) if error == "invalid" => return Err(ErrorCode::InvalidInput),
                Err(_) => return Err(ErrorCode::SecretUnavailable),
            };
            staged.extend([prepared.user(), prepared.pass()]);
            let core_ir::ProtocolOptions::Masque(options) = &mut node.options else {
                return Err(self.fail_before_commit(&staged, ErrorCode::InternalError));
            };
            options.authentication = core_ir::MasqueAuthentication::Basic {
                user: prepared.user(),
                pass: prepared.pass(),
            };
            node.credentials = prepared.pass();
            node.credential_id = prepared.credential_id().clone();
        } else if let Some(input) = wireguard {
            let core_ir::ProtocolOptions::WireGuard(options) = &node.options else {
                return Err(ErrorCode::InvalidInput);
            };
            let mut config = options
                .config()
                .cloned()
                .ok_or(ErrorCode::UnsupportedCapability)?;
            if config
                .peers
                .iter()
                .map(|peer| peer.public_key)
                .collect::<BTreeSet<_>>()
                .len()
                != config.peers.len()
            {
                return Err(ErrorCode::InvalidInput);
            }
            if (input.private_key.is_none() && input.preshared_keys.is_empty())
                || input.preshared_keys.len() > 16
                || input
                    .private_key
                    .as_ref()
                    .is_some_and(|key| !plugin_xray::config::valid_wireguard_key(key))
            {
                return Err(ErrorCode::InvalidInput);
            }
            let mut keys = BTreeSet::new();
            for entry in &input.preshared_keys {
                if !keys.insert(entry.public_key)
                    || !config
                        .peers
                        .iter()
                        .any(|peer| peer.public_key == entry.public_key)
                    || entry
                        .value
                        .as_ref()
                        .is_some_and(|value| !plugin_xray::config::valid_wireguard_key(value))
                {
                    return Err(ErrorCode::InvalidInput);
                }
            }
            if let Some(private_key) = input.private_key {
                let identity = self
                    .store
                    .with_mut(|store| {
                        store
                            .credential_id(private_key.as_bytes())
                            .map_err(|_| "identity".to_owned())
                    })
                    .map_err(|_| ErrorCode::SecretUnavailable)?;
                let reference = self
                    .store
                    .with_mut(|store| {
                        store
                            .put(private_key.as_bytes())
                            .map_err(|_| "put".to_owned())
                    })
                    .map_err(|_| ErrorCode::SecretUnavailable)?;
                staged.push(reference);
                config.private_key = reference;
                node.credentials = reference;
                node.credential_id = identity;
            }
            for entry in input.preshared_keys {
                let reference = if let Some(value) = entry.value {
                    match self
                        .store
                        .with_mut(|store| store.put(value.as_bytes()).map_err(|_| "put".to_owned()))
                    {
                        Ok(reference) => {
                            staged.push(reference);
                            Some(reference)
                        }
                        Err(_) => {
                            return Err(
                                self.fail_before_commit(&staged, ErrorCode::SecretUnavailable)
                            );
                        }
                    }
                } else {
                    None
                };
                let Some(peer) = config
                    .peers
                    .iter_mut()
                    .find(|peer| peer.public_key == entry.public_key)
                else {
                    return Err(self.fail_before_commit(&staged, ErrorCode::InternalError));
                };
                peer.preshared_key = reference;
            }
            node.options =
                core_ir::ProtocolOptions::WireGuard(core_ir::WireGuardOptions::configured(config));
        } else {
            return Err(ErrorCode::InvalidInput);
        }
        node.fingerprint = match Fingerprint::compute(&CanonicalNodeKey {
            protocol: node.protocol,
            address: node.endpoint.address(),
            port: node.endpoint.port().get(),
            credential_id: node.credential_id.as_bytes(),
            transport: node.link.transport,
            security: node.link.security,
            sni: node.link.sni.as_deref(),
            path_or_service_name: node.link.path_or_service_name.as_deref(),
        }) {
            Ok(value) => value,
            Err(_) => return Err(self.fail_before_commit(&staged, ErrorCode::InvalidInput)),
        };
        let change = match core_ir::validate_node_edit(
            self.snapshot.as_snapshot(),
            candidate.nodes.remove(node_index),
            candidate.revision,
        ) {
            Ok(change) => change,
            Err(error) => {
                return Err(self.fail_before_commit(&staged, node_validation_error(error)));
            }
        };
        self.commit_change_with_staged(change, |_| {}, &staged)
            .await?;
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn commit_node_edit(
        &mut self,
        mut candidate: core_ir::Snapshot,
        node_index: usize,
        credential: Option<&[u8]>,
        operation: OperationKind,
    ) -> Result<serde_json::Value, ErrorCode> {
        let next_revision = self.next_revision()?;
        let node = &mut candidate.nodes[node_index];
        if credential.is_some()
            && matches!(
                node.protocol,
                core_ir::Protocol::WireGuard | core_ir::Protocol::Masque
            )
        {
            return Err(ErrorCode::UnsupportedCapability);
        }
        let credential = credential
            .map(|value| {
                let value = std::str::from_utf8(value).map_err(|_| ErrorCode::InvalidInput)?;
                protocol_parser::normalize_node_credential(node.protocol, value)
                    .map_err(|_| ErrorCode::InvalidInput)
            })
            .transpose()?;
        if let Some(credential) = &credential {
            node.credential_id = self
                .store
                .with_mut(|store| {
                    store
                        .credential_id(credential.as_bytes())
                        .map_err(|_| "credential".to_owned())
                })
                .map_err(|_| ErrorCode::SecretUnavailable)?;
        }
        node.fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: node.protocol,
            address: node.endpoint.address(),
            port: node.endpoint.port().get(),
            credential_id: node.credential_id.as_bytes(),
            transport: node.link.transport,
            security: node.link.security,
            sni: node.link.sni.as_deref(),
            path_or_service_name: node.link.path_or_service_name.as_deref(),
        })
        .map_err(|_| ErrorCode::InvalidInput)?;
        candidate.revision = next_revision;
        let validated = core_ir::validate_node_edit(
            self.snapshot.as_snapshot(),
            candidate.nodes[node_index].clone(),
            candidate.revision,
        )
        .map_err(node_validation_error)?;
        let (change, staged) = if let Some(credential) = credential {
            let credentials = self
                .store
                .with_mut(|store| {
                    store
                        .put(credential.as_bytes())
                        .map_err(|_| "put".to_owned())
                })
                .map_err(|_| ErrorCode::SecretUnavailable)?;
            candidate.nodes[node_index].credentials = credentials;
            match core_ir::validate_node_edit(
                self.snapshot.as_snapshot(),
                candidate.nodes.remove(node_index),
                candidate.revision,
            ) {
                Ok(change) => (change, vec![credentials]),
                Err(error) => {
                    return Err(
                        self.fail_before_commit(&[credentials], node_validation_error(error))
                    );
                }
            }
        } else {
            (validated, Vec::new())
        };
        self.commit_change_with_staged(change, |_| {}, &staged)
            .await?;
        self.finish_operation(operation)
    }

    async fn core_settings_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::CoreSettingsGet, request)?;
        api_ok(&self.state.core_settings, self.stamp())
    }

    async fn core_settings_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<CoreSettingsSetRequest>(Command::CoreSettingsSet, request)?;
        self.check_revision(&request)?;
        let mut settings = request.payload.settings;
        let credentials = request.payload.lan_credentials;
        settings.has_lan_auth_password = self.state.lan_password_ref.is_some();
        validate_core_settings(&settings).map_err(|_| ErrorCode::InvalidInput)?;
        if credentials.is_some() && !settings.lan_auth_enabled {
            return Err(ErrorCode::InvalidInput);
        }
        if settings.lan_auth_enabled
            && credentials.is_none()
            && self.state.lan_password_ref.is_none()
        {
            return Err(ErrorCode::InvalidInput);
        }
        if let Some(credentials) = &credentials {
            for value in [&credentials.username, &credentials.password] {
                if value.is_empty()
                    || value.len() > 255
                    || value.as_bytes().iter().any(u8::is_ascii_control)
                {
                    return Err(ErrorCode::InvalidInput);
                }
            }
        }
        let running = self.scheduler.core().current_stamp().is_some();
        if (running && self.status != HostStatus::Ready)
            || (!running && self.status != HostStatus::Stopped)
            || (!running && self.state.proxy_recovery.is_some())
        {
            return Err(ErrorCode::CoreUnavailable);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let probe_port = choose_probe_port(&settings, self.config.probe_port)?;
        let mut next_state = self.state.clone();
        let mut staged = Vec::new();
        if let Some(credentials) = credentials {
            let username = self
                .store
                .with_mut(|store| {
                    store
                        .put(credentials.username.as_bytes())
                        .map_err(|_| "put".to_owned())
                })
                .map_err(|_| ErrorCode::SecretUnavailable)?;
            staged.push(username);
            let password = match self.store.with_mut(|store| {
                store
                    .put(credentials.password.as_bytes())
                    .map_err(|_| "put".to_owned())
            }) {
                Ok(password) => password,
                Err(_) => {
                    return Err(self.fail_before_commit(&staged, ErrorCode::SecretUnavailable));
                }
            };
            staged.push(password);
            next_state.lan_username_ref = Some(username.stored());
            next_state.lan_password_ref = Some(password.stored());
            settings.has_lan_auth_password = true;
        }
        let (inbounds, options) =
            match self.inbound_configuration(&settings, probe_port, &next_state) {
                Ok(value) => value,
                Err(code) => return Err(self.fail_before_commit(&staged, code)),
            };
        let transition = if running
            && matches!(self.state.connection_mode, ConnectionMode::SystemProxy)
            && settings.primary_port != self.config.socks_port
        {
            if self.state.proxy_recovery.is_none()
                || !self
                    .proxy
                    .read()
                    .is_ok_and(|value| value == ProxySettings::system_proxy(self.config.socks_port))
            {
                return Err(self.fail_before_commit(&staged, ErrorCode::DiskMemoryDiverged));
            }
            Some(ProxyTransition {
                old_port: self.config.socks_port,
                new_port: settings.primary_port,
            })
        } else {
            None
        };
        if let Some(transition) = transition {
            self.state.proxy_transition = Some(transition);
            if write_pointer(&self.config.paths, &self.state).is_err() {
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                return Err(self.fail_before_commit(&staged, ErrorCode::DiskMemoryDiverged));
            }
        }
        if running && self.scheduler.stop().await.is_err() {
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            let code = self.fail_before_commit(&staged, ErrorCode::DiskMemoryDiverged);
            if self.state.proxy_recovery.is_some() && self.restore_owned_proxy().is_err() {
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            return Err(code);
        }
        if running {
            self.log(RuntimeLogRecord::CoreStopped);
        }
        if let Err(error) = self.scheduler.core_mut().configure_inbounds(
            inbounds,
            settings.allow_lan,
            options,
            core_outbound_defaults(&settings),
        ) {
            let code = self.fail_before_commit(&staged, error.code());
            return Err(self.rollback_core_settings(running, transition, code).await);
        }
        if running && self.scheduler.start(self.snapshot.clone()).await.is_err() {
            self.log(RuntimeLogRecord::CoreStartFailed);
            let code = self.fail_before_commit(&staged, ErrorCode::CoreUnavailable);
            return Err(self.rollback_core_settings(true, transition, code).await);
        }
        if running {
            self.log(RuntimeLogRecord::CoreStarted {
                socks_port: settings.primary_port,
            });
        }
        if let Some(transition) = transition {
            let current = self.proxy.read().map_err(|_| ErrorCode::PermissionDenied);
            let switched = match current {
                Ok(current) if current == ProxySettings::system_proxy(transition.old_port) => self
                    .proxy
                    .write(&ProxySettings::system_proxy(transition.new_port))
                    .map_err(|_| ErrorCode::PermissionDenied),
                Ok(_) => Err(ErrorCode::DiskMemoryDiverged),
                Err(code) => Err(code),
            };
            if let Err(code) = switched {
                let code = self.fail_before_commit(&staged, code);
                return Err(self
                    .rollback_core_settings(true, Some(transition), code)
                    .await);
            }
        }
        let saved = settings.clone();
        let username_ref = next_state.lan_username_ref;
        let password_ref = next_state.lan_password_ref;
        if let Err(code) = self
            .commit_change_with_staged(
                change,
                move |state| {
                    state.core_settings = saved;
                    state.lan_username_ref = username_ref;
                    state.lan_password_ref = password_ref;
                },
                &staged,
            )
            .await
        {
            if self.state_diverged {
                if self.state.proxy_recovery.is_some() && self.restore_owned_proxy().is_err() {
                    return Err(ErrorCode::DiskMemoryDiverged);
                }
                return Err(ErrorCode::DiskMemoryDiverged);
            }
            return Err(self.rollback_core_settings(running, transition, code).await);
        }
        self.config.socks_port = settings.primary_port;
        self.config.probe_port = probe_port;
        if transition.is_some() {
            self.state.proxy_transition = None;
            if write_pointer(&self.config.paths, &self.state).is_err() {
                self.state.proxy_transition = transition;
                self.state_diverged = true;
                self.status = HostStatus::Failed;
                return Err(ErrorCode::DiskMemoryDiverged);
            }
        }
        if running {
            self.emit(EventPayload::RuntimeChanged {
                runtime: self.runtime_dto(),
            });
            self.emit_health_batch();
        }
        self.finish_operation(OperationKind::ConfigApply)
    }

    async fn rollback_core_settings(
        &mut self,
        running: bool,
        transition: Option<ProxyTransition>,
        code: ErrorCode,
    ) -> ErrorCode {
        let had_core = self.scheduler.core().current_stamp().is_some();
        let stopped = !had_core || self.scheduler.stop().await.is_ok();
        if had_core && stopped {
            self.log(RuntimeLogRecord::CoreStopped);
        }
        let configured = stopped
            && self
                .inbound_configuration(
                    &self.state.core_settings,
                    self.config.probe_port,
                    &self.state,
                )
                .and_then(|(inbounds, options)| {
                    self.scheduler
                        .core_mut()
                        .configure_inbounds(
                            inbounds,
                            self.state.core_settings.allow_lan,
                            options,
                            core_outbound_defaults(&self.state.core_settings),
                        )
                        .map_err(CoreError::code)
                })
                .is_ok();
        let restarted =
            configured && (!running || self.scheduler.start(self.snapshot.clone()).await.is_ok());
        if running {
            if restarted {
                self.log(RuntimeLogRecord::CoreStarted {
                    socks_port: self.config.socks_port,
                });
            } else {
                self.log(RuntimeLogRecord::CoreStartFailed);
            }
        }
        let proxy_restored = transition.is_none_or(|transition| {
            self.proxy.read().is_ok_and(|current| {
                if current == ProxySettings::system_proxy(transition.old_port) {
                    true
                } else if current == ProxySettings::system_proxy(transition.new_port) {
                    self.proxy
                        .write(&ProxySettings::system_proxy(transition.old_port))
                        .is_ok()
                } else {
                    false
                }
            })
        });
        if restarted && proxy_restored && !self.state_diverged {
            if running {
                self.emit(EventPayload::RuntimeChanged {
                    runtime: self.runtime_dto(),
                });
                self.emit_health_batch();
            }
            if transition.is_some() {
                self.state.proxy_transition = None;
                if write_pointer(&self.config.paths, &self.state).is_err() {
                    self.state.proxy_transition = transition;
                } else {
                    return code;
                }
            } else {
                return code;
            }
        }
        self.state_diverged = true;
        self.status = HostStatus::Failed;
        ErrorCode::DiskMemoryDiverged
    }

    async fn tun_settings_get(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        Self::decode_request::<plugin_sdk::public_dto::Empty>(Command::TunSettingsGet, request)?;
        api_ok(&self.state.tun_settings, self.stamp())
    }

    async fn tun_settings_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<TunSettingsDto>(Command::TunSettingsSet, request)?;
        self.check_revision(&request)?;
        validate_tun_settings(&request.payload).map_err(|_| ErrorCode::InvalidInput)?;
        let mut state = self.state.clone();
        state.tun_settings = request.payload;
        if write_pointer(&self.config.paths, &state).is_err() {
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.state = state;
        let operation = self
            .operation(OperationKind::ConfigApply, OperationState::Applied)
            .map_err(|_| ErrorCode::InternalError)?;
        api_ok(Accepted::new(operation.id), self.stamp())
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
            failures_to_unhealthy: u8::try_from(request.payload.failures_to_isolate)
                .map_err(|_| ErrorCode::InvalidInput)?,
            successes_to_healthy: u8::try_from(request.payload.successes_to_recover)
                .map_err(|_| ErrorCode::InvalidInput)?,
        };
        if !policy.is_valid() {
            return Err(ErrorCode::InvalidInput);
        }
        let mut state = self.state.clone();
        state.health_settings = policy.into();
        if write_pointer(&self.config.paths, &state).is_err() {
            self.state_diverged = true;
            self.status = HostStatus::Failed;
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.scheduler
            .set_policy(policy)
            .map_err(|_| ErrorCode::InvalidInput)?;
        self.state = state;
        self.probe_generation = self.probe_generation.wrapping_add(1);
        let stamp = self.stamp();
        api_ok(
            self.operation(OperationKind::ConfigApply, OperationState::Applied)
                .map(|_| Accepted::new(self.operations.last_key_value().unwrap().0.clone()))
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
        let baseline = self.probe_baseline();
        self.scheduler
            .probe_round_for(nodes)
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.log_probe(baseline);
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
        api_ok(Accepted::new(operation.id), stamp)
    }

    async fn runtime_restart_core(
        &mut self,
        mut request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let decoded = Self::decode_request::<plugin_sdk::public_dto::Empty>(
            Command::RuntimeRestartCore,
            request.clone(),
        )?;
        self.check_revision(&decoded)?;
        let mode = match self.state.connection_mode {
            ConnectionMode::LocalProxy => "local_proxy",
            ConnectionMode::SystemProxy => "system_proxy",
            ConnectionMode::Vpn => return Err(ErrorCode::UnsupportedCapability),
        };
        request["payload"] = serde_json::json!({"action": "stop", "mode": mode});
        self.runtime_set(request.clone()).await?;
        request["payload"] = serde_json::json!({"action": "start", "mode": mode});
        let reply = self.runtime_set(request).await?;
        let nodes = self
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .map(|node| node.id)
            .collect::<Vec<_>>();
        let baseline = self.probe_baseline();
        self.scheduler
            .probe_round_for(nodes)
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        self.log_probe(baseline);
        self.emit_health_batch();
        Ok(reply)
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
                let target = self
                    .state
                    .active_proxy_target
                    .as_ref()
                    .map(|target| target_action(self.snapshot.as_snapshot(), target))
                    .transpose()?;
                self.scheduler.core_mut().set_dns_target(target);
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
                    Err(error) => {
                        self.status = HostStatus::Failed;
                        self.log(RuntimeLogRecord::CoreStartFailed);
                        self.emit(EventPayload::RuntimeChanged {
                            runtime: self.runtime_dto(),
                        });
                        return Err(error.code());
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
                self.probe_generation = self.probe_generation.wrapping_add(1);
                self.last_probe_stamp = Some(stamp_key(&stamp));
                if write_pointer(&self.config.paths, &self.state).is_err() {
                    let _ = self.restore_owned_proxy();
                    let _ = self.scheduler.stop().await;
                    self.state.connection_mode = ConnectionMode::LocalProxy;
                    self.status = HostStatus::Failed;
                    self.emit(EventPayload::RuntimeChanged {
                        runtime: self.runtime_dto(),
                    });
                    self.log(RuntimeLogRecord::CoreStarted {
                        socks_port: self.config.socks_port,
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
                self.probe_generation = self.probe_generation.wrapping_add(1);
                self.last_probe_stamp = None;
                write_pointer(&self.config.paths, &self.state)
                    .map_err(|_| ErrorCode::DiskMemoryDiverged)?;
                self.emit(EventPayload::RuntimeChanged {
                    runtime: self.runtime_dto(),
                });
                restored?;
                self.log(RuntimeLogRecord::CoreStopped);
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
        api_ok(Accepted::new(operation.id), stamp)
    }

    fn restore_owned_proxy(&mut self) -> Result<(), ErrorCode> {
        let Some(previous) = self.state.proxy_recovery.clone() else {
            return Ok(());
        };
        let owned = ProxySettings::system_proxy(self.config.socks_port);
        let current = self.proxy.read().map_err(|_| ErrorCode::PermissionDenied)?;
        if current == previous {
            self.state.proxy_recovery = None;
            self.state.proxy_transition = None;
            return Ok(());
        }
        let transition_owned = self.state.proxy_transition.is_some_and(|transition| {
            current == ProxySettings::system_proxy(transition.old_port)
                || current == ProxySettings::system_proxy(transition.new_port)
        });
        if current == owned || transition_owned {
            self.proxy
                .write(&previous)
                .map_err(|_| ErrorCode::PermissionDenied)?;
        } else {
            // Another process changed it: never overwrite.
            self.state.proxy_recovery = None;
            self.state.proxy_transition = None;
            return Err(ErrorCode::DiskMemoryDiverged);
        }
        self.state.proxy_recovery = None;
        self.state.proxy_transition = None;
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
        let cancel_returns_error = matches!(request.payload, ConfirmationRequest::ImportBackup);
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
                    cancel_returns_error,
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
            if completion.cancel_returns_error {
                return Err(ErrorCode::Cancelled);
            }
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
            ConfirmationRequest::CleanupLogs { .. } | ConfirmationRequest::ExportLogs { .. } => {
                return Err(ErrorCode::UnsupportedCapability);
            }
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
            ConfirmationRequest::ExportBackupWithCredentials => (
                "确认导出含凭据备份",
                "备份包含敏感凭据，将使用所提供的口令加密。",
                Vec::new(),
            ),
            ConfirmationRequest::ImportBackup => {
                ("确认还原备份", "此操作将覆盖当前配置。", Vec::new())
            }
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

    async fn subscription_upsert(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request =
            Self::decode_request::<SubscriptionDraftDto>(Command::SubscriptionUpsert, request)?;
        self.check_revision(&request)?;
        let draft = request.payload;
        if draft.label.trim().is_empty()
            || draft.label.len() > 256
            || (!draft.url.is_empty() && !protocol_parser::valid_subscription_url(&draft.url))
            || draft
                .remark_filter
                .as_ref()
                .is_some_and(|pattern| !protocol_parser::valid_remark_filter(pattern))
            || draft.memo.as_ref().is_some_and(|memo| memo.len() > 4096)
        {
            return Err(ErrorCode::InvalidInput);
        }
        let mut subscription = if let Some(id) = draft.id {
            self.state
                .subscriptions
                .iter()
                .find(|item| item.id == id)
                .cloned()
                .ok_or(ErrorCode::InvalidInput)?
        } else {
            PersistedSubscription {
                id: identifier("subscription/").map_err(|_| ErrorCode::InternalError)?,
                label: String::new(),
                enabled: draft.enabled,
                interval_seconds: draft.interval_seconds,
                fetch_mode: draft.fetch_mode,
                remark_filter: String::new(),
                filter_mode: SubscriptionFilterMode::Exclude,
                sort_order: 0,
                memo: String::new(),
                user_agent: None,
                custom_headers: Vec::new(),
                clear_removed_nodes: true,
                last_refresh_at: None,
                last_refresh_epoch_ms: None,
                node_count: 0,
                node_ids: Vec::new(),
                url_ref: None,
                url: None,
            }
        };
        subscription.label = draft.label;
        subscription.url = Some(draft.url);
        subscription.enabled = draft.enabled;
        subscription.interval_seconds = draft.interval_seconds;
        subscription.fetch_mode = draft.fetch_mode;
        subscription.clear_removed_nodes = draft.clear_removed_nodes;
        if let Some(pattern) = draft.remark_filter {
            subscription.remark_filter = pattern;
        }
        if let Some(mode) = draft.filter_mode {
            subscription.filter_mode = mode;
        }
        if let Some(sort_order) = draft.sort_order {
            subscription.sort_order = sort_order;
        }
        if let Some(memo) = draft.memo {
            subscription.memo = memo;
        }
        if let Some(user_agent) = draft.user_agent {
            subscription.user_agent = (!user_agent.is_empty()).then_some(user_agent);
        }
        if let Some(headers) = draft.custom_headers {
            subscription.custom_headers = headers;
        }
        if !engine_scheduler::valid_subscription_headers(
            subscription.user_agent.as_deref(),
            &subscription.custom_headers,
        ) {
            return Err(ErrorCode::InvalidInput);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let schedule_id = subscription.id.clone();
        self.commit_change_with(change, move |state| {
            if let Some(item) = state
                .subscriptions
                .iter_mut()
                .find(|item| item.id == subscription.id)
            {
                *item = subscription;
            } else {
                state.subscriptions.push(subscription);
            }
        })
        .await?;
        self.subscription_schedule.remove(&schedule_id);
        self.apply_operation_json(OperationKind::ConfigApply, OperationState::Applied)
    }

    async fn subscription_nodes_set(
        &mut self,
        request: serde_json::Value,
    ) -> Result<serde_json::Value, ErrorCode> {
        let request = Self::decode_request::<SubscriptionNodesSetRequest>(
            Command::SubscriptionNodesSet,
            request,
        )?;
        self.check_revision(&request)?;
        if !self
            .state
            .subscriptions
            .iter()
            .any(|item| item.id == request.payload.id)
        {
            return Err(ErrorCode::InvalidInput);
        }
        let nodes: Vec<u64> = request
            .payload
            .node_ids
            .iter()
            .map(|id| decimal_id(id, "node"))
            .collect::<Result<_, _>>()?;
        let wanted: BTreeSet<_> = nodes.iter().copied().collect();
        let existing: BTreeSet<_> = self
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .map(|node| node.id.0)
            .collect();
        if wanted.len() != nodes.len() || !wanted.is_subset(&existing) {
            return Err(ErrorCode::InvalidInput);
        }
        let mut candidate = self.snapshot.as_snapshot().clone();
        candidate.revision = self.next_revision()?;
        let change = validate_change(
            self.snapshot.as_snapshot(),
            ParsedChange::Replace(candidate),
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let id = request.payload.id;
        self.commit_change_with(change, move |state| {
            for subscription in &mut state.subscriptions {
                if subscription.id == id {
                    subscription.node_ids = nodes.clone();
                    subscription.node_count = nodes.len() as u32;
                } else {
                    let before = subscription.node_ids.len();
                    subscription.node_ids.retain(|node| !wanted.contains(node));
                    if before != subscription.node_ids.len() {
                        subscription.node_count = subscription.node_ids.len() as u32;
                    }
                }
            }
        })
        .await?;
        self.apply_operation_json(OperationKind::ConfigApply, OperationState::Applied)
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
        let fetch_mode = request.payload.fetch_mode;
        let schedule_id = id.clone();
        self.commit_change_with(change, move |state| {
            if let Some(item) = state.subscriptions.iter_mut().find(|item| item.id == id) {
                item.enabled = enabled;
                item.interval_seconds = interval_seconds;
                if let Some(fetch_mode) = fetch_mode {
                    item.fetch_mode = fetch_mode;
                }
            }
        })
        .await?;
        self.subscription_schedule.remove(&schedule_id);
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
        api_ok(Accepted::new(operation.id), stamp)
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
        api_ok(Accepted::new(operation.id), stamp)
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

pub(crate) fn choose_probe_port(
    settings: &CoreSettingsDto,
    current: u16,
) -> Result<u16, ErrorCode> {
    let available = |port: u16| {
        port != 0
            && port != 10808
            && port != settings.primary_port
            && (!settings.secondary_enabled || port != settings.secondary_port)
            && (!settings.lan_port_enabled || port != settings.lan_port)
    };
    if available(current) {
        return Ok(current);
    }
    for _ in 0..16 {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        let port = listener
            .local_addr()
            .map_err(|_| ErrorCode::CoreUnavailable)?
            .port();
        if available(port) {
            return Ok(port);
        }
    }
    Err(ErrorCode::CoreUnavailable)
}

pub(crate) fn core_inbound_configuration(
    settings: &CoreSettingsDto,
    probe_port: u16,
    state: &PersistedState,
) -> Result<
    (
        Vec<plugin_xray::config::InboundSpec>,
        plugin_xray::config::InboundOptions,
    ),
    ErrorCode,
> {
    use plugin_xray::config::{InboundOptions, InboundProtocol, InboundSpec};
    let listen = if settings.allow_lan {
        std::net::Ipv4Addr::UNSPECIFIED
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    let mut inbounds = vec![InboundSpec {
        tag: "user-socks".to_owned(),
        listen: listen.into(),
        port: Some(settings.primary_port),
        protocol: InboundProtocol::Socks,
        sniffing: settings.sniffing_enabled,
        probe_only: false,
        probe_credentials: None,
        auth_credentials: None,
    }];
    if settings.secondary_enabled {
        inbounds.push(InboundSpec {
            tag: "user-secondary".to_owned(),
            listen: std::net::Ipv4Addr::LOCALHOST.into(),
            port: Some(settings.secondary_port),
            protocol: match settings.secondary_protocol {
                SecondaryInboundProtocol::Socks => InboundProtocol::Socks,
                SecondaryInboundProtocol::Http => InboundProtocol::Http,
            },
            sniffing: settings.sniffing_enabled,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: None,
        });
    }
    if settings.lan_port_enabled {
        inbounds.push(InboundSpec {
            tag: "user-lan".to_owned(),
            listen: std::net::Ipv4Addr::UNSPECIFIED.into(),
            port: Some(settings.lan_port),
            protocol: InboundProtocol::Socks,
            sniffing: settings.sniffing_enabled,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: if settings.lan_auth_enabled {
                let (user, pass) = state
                    .lan_username_ref
                    .zip(state.lan_password_ref)
                    .ok_or(ErrorCode::SecretUnavailable)?;
                Some((
                    core_ir::SecretRef::from_stored(user),
                    core_ir::SecretRef::from_stored(pass),
                ))
            } else {
                None
            },
        });
    }
    inbounds.push(InboundSpec {
        tag: "probe-socks".to_owned(),
        listen: std::net::Ipv4Addr::LOCALHOST.into(),
        port: Some(probe_port),
        protocol: InboundProtocol::Socks,
        sniffing: false,
        probe_only: true,
        probe_credentials: Some((state.probe_username(), state.probe_password())),
        auth_credentials: None,
    });
    let options = InboundOptions {
        enable_udp: settings.enable_udp,
        sniff_dest_override: settings
            .sniff_dest_override
            .iter()
            .map(|value| match value {
                CoreSniffProtocol::Http => SniffProtocol::Http,
                CoreSniffProtocol::Tls => SniffProtocol::Tls,
                CoreSniffProtocol::Quic => SniffProtocol::Quic,
            })
            .collect(),
        sniff_route_only: settings.sniff_route_only,
    };
    Ok((inbounds, options))
}

pub(crate) fn core_outbound_defaults(
    settings: &CoreSettingsDto,
) -> plugin_xray::config::OutboundDefaults {
    plugin_xray::config::OutboundDefaults {
        fingerprint: settings.default_fingerprint.clone(),
        user_agent: settings.default_user_agent.clone(),
        mux_enabled: settings.mux_enabled,
        mux_concurrency: settings.mux_concurrency,
        mux_xudp_concurrency: settings.mux_xudp_concurrency,
        domain_strategy: settings.domain_strategy,
        dns: settings.dns.clone(),
        dns_target: None,
    }
}

fn node_mask_to_dto(value: &core_ir::FinalMaskOption) -> NodeFinalMask {
    let range = |value: core_ir::MaskRange| NodeMaskRange {
        from: value.from,
        to: value.to,
    };
    match value {
        core_ir::FinalMaskOption::None => NodeFinalMask::None,
        core_ir::FinalMaskOption::TcpFragment {
            packets,
            length,
            delay,
            max_split,
        } => NodeFinalMask::TcpFragment {
            packets: match packets {
                core_ir::FragmentPackets::All => NodeFragmentPackets::All,
                core_ir::FragmentPackets::TlsHello => NodeFragmentPackets::TlsHello,
                core_ir::FragmentPackets::Range { from, to } => NodeFragmentPackets::Range {
                    from: from.to_string(),
                    to: to.to_string(),
                },
            },
            length: range(*length),
            delay: range(*delay),
            max_split: range(*max_split),
        },
        core_ir::FinalMaskOption::UdpMkcpHeader { id, domain } => NodeFinalMask::UdpMkcpHeader {
            id: *id,
            domain: domain.clone(),
        },
        core_ir::FinalMaskOption::UdpMkcpOriginal => NodeFinalMask::UdpMkcpOriginal,
        core_ir::FinalMaskOption::Header { .. }
        | core_ir::FinalMaskOption::RedactedHeader { .. } => unsupported_mask("header"),
        core_ir::FinalMaskOption::TcpSudoku(_) => unsupported_mask("tcp_sudoku"),
        core_ir::FinalMaskOption::TcpXmc { .. }
        | core_ir::FinalMaskOption::RedactedTcpXmc { .. } => unsupported_mask("tcp_xmc"),
        core_ir::FinalMaskOption::UdpMkcpAes128Gcm { .. } => unsupported_mask("udp_mkcp_aes128gcm"),
        core_ir::FinalMaskOption::UdpNoise { .. }
        | core_ir::FinalMaskOption::RedactedUdpNoise { .. } => unsupported_mask("udp_noise"),
        core_ir::FinalMaskOption::UdpSalamander { .. } => unsupported_mask("udp_salamander"),
        core_ir::FinalMaskOption::UdpSalamanderGecko { .. } => {
            unsupported_mask("udp_salamander_gecko")
        }
        core_ir::FinalMaskOption::UdpSudoku(_) => unsupported_mask("udp_sudoku"),
    }
}

fn unsupported_mask(mask_type: &str) -> NodeFinalMask {
    NodeFinalMask::Unsupported {
        mask_type: mask_type.to_owned(),
    }
}

fn node_mask_from_dto(value: NodeFinalMask) -> Result<core_ir::FinalMaskOption, ErrorCode> {
    let range = |value: NodeMaskRange| core_ir::MaskRange {
        from: value.from,
        to: value.to,
    };
    Ok(match value {
        NodeFinalMask::None => core_ir::FinalMaskOption::None,
        NodeFinalMask::TcpFragment {
            packets,
            length,
            delay,
            max_split,
        } => core_ir::FinalMaskOption::TcpFragment {
            packets: match packets {
                NodeFragmentPackets::All => core_ir::FragmentPackets::All,
                NodeFragmentPackets::TlsHello => core_ir::FragmentPackets::TlsHello,
                NodeFragmentPackets::Range { from, to } => core_ir::FragmentPackets::Range {
                    from: from.parse().map_err(|_| ErrorCode::InvalidInput)?,
                    to: to.parse().map_err(|_| ErrorCode::InvalidInput)?,
                },
            },
            length: range(length),
            delay: range(delay),
            max_split: range(max_split),
        },
        NodeFinalMask::UdpMkcpHeader { id, domain } => {
            core_ir::FinalMaskOption::UdpMkcpHeader { id, domain }
        }
        NodeFinalMask::UdpMkcpOriginal => core_ir::FinalMaskOption::UdpMkcpOriginal,
        NodeFinalMask::Unsupported { .. } => return Err(ErrorCode::UnsupportedCapability),
    })
}

fn cidr_to_string(cidr: &IpCidr) -> String {
    format!("{}/{}", cidr.network(), cidr.prefix_len())
}

fn node_protocol_to_dto(value: &core_ir::ProtocolOptions) -> NodeProtocolOptions {
    match value {
        core_ir::ProtocolOptions::Vless(options) => NodeProtocolOptions::Vless {
            flow: match options.flow {
                core_ir::VlessFlow::None => NodeVlessFlow::None,
                core_ir::VlessFlow::XtlsRprxVision => NodeVlessFlow::XtlsRprxVision,
            },
            encryption: match &options.encryption {
                core_ir::VlessEncryption::None => "none".to_owned(),
                core_ir::VlessEncryption::Native(value) => value.clone(),
            },
        },
        core_ir::ProtocolOptions::Vmess(options) => NodeProtocolOptions::Vmess {
            alter_id: options.alter_id,
            cipher: match options.cipher {
                core_ir::VmessCipher::Auto => NodeVmessCipher::Auto,
                core_ir::VmessCipher::Aes128Gcm => NodeVmessCipher::Aes128Gcm,
                core_ir::VmessCipher::Chacha20Poly1305 => NodeVmessCipher::Chacha20Poly1305,
                core_ir::VmessCipher::Zero => NodeVmessCipher::Zero,
            },
        },
        core_ir::ProtocolOptions::Trojan => NodeProtocolOptions::Trojan,
        core_ir::ProtocolOptions::Shadowsocks(options) => NodeProtocolOptions::Shadowsocks {
            cipher: match options.cipher {
                core_ir::ShadowsocksCipher::Aes128Gcm => NodeShadowsocksCipher::Aes128Gcm,
                core_ir::ShadowsocksCipher::Aes256Gcm => NodeShadowsocksCipher::Aes256Gcm,
                core_ir::ShadowsocksCipher::Chacha20Poly1305 => {
                    NodeShadowsocksCipher::Chacha20Poly1305
                }
                core_ir::ShadowsocksCipher::Ss2022Blake3Aes128Gcm => {
                    NodeShadowsocksCipher::Ss2022Blake3Aes128Gcm
                }
                core_ir::ShadowsocksCipher::Ss2022Blake3Aes256Gcm => {
                    NodeShadowsocksCipher::Ss2022Blake3Aes256Gcm
                }
                core_ir::ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305 => {
                    NodeShadowsocksCipher::Ss2022Blake3Chacha20Poly1305
                }
            },
        },
        core_ir::ProtocolOptions::Hysteria2(options) => NodeProtocolOptions::Hysteria2 {
            congestion_control: match options.congestion_control {
                core_ir::CongestionControl::Cubic => NodeCongestionControl::Cubic,
                core_ir::CongestionControl::Bbr => NodeCongestionControl::Bbr,
                core_ir::CongestionControl::Brutal => NodeCongestionControl::Brutal,
            },
            hop_interval_seconds: options.hop_interval_seconds.map(|value| value.get()),
        },
        core_ir::ProtocolOptions::WireGuard(options) => NodeProtocolOptions::Wireguard {
            config: options.config().map(|config| NodeWireguardConfig {
                addresses: config.addresses.iter().map(cidr_to_string).collect(),
                peers: config
                    .peers
                    .iter()
                    .map(|peer| NodeWireguardPeer {
                        public_key: peer.public_key,
                        address: peer.endpoint.address().to_owned(),
                        port: peer.endpoint.port().get(),
                        allowed_ips: peer.allowed_ips.iter().map(cidr_to_string).collect(),
                        has_preshared_key: peer.preshared_key.is_some(),
                        keep_alive_seconds: peer.keep_alive_seconds,
                    })
                    .collect(),
                mtu: config.mtu,
                reserved: config.reserved,
            }),
            legacy_peer_ips: options
                .legacy_peer_ips()
                .map(|peers| peers.iter().map(ToString::to_string).collect()),
            legacy_reserved: options.legacy_reserved(),
        },
        core_ir::ProtocolOptions::Masque(options) => NodeProtocolOptions::Masque {
            congestion_control: match options.congestion_control {
                core_ir::CongestionControl::Cubic => NodeCongestionControl::Cubic,
                core_ir::CongestionControl::Bbr => NodeCongestionControl::Bbr,
                core_ir::CongestionControl::Brutal => NodeCongestionControl::Brutal,
            },
            remote_dns: options.remote_dns.iter().map(ToString::to_string).collect(),
            has_basic_authentication: matches!(
                options.authentication,
                core_ir::MasqueAuthentication::Basic { .. }
            ),
        },
    }
}

fn node_protocol_from_dto(
    value: NodeProtocolOptions,
    previous: &core_ir::ProtocolOptions,
) -> Result<core_ir::ProtocolOptions, ErrorCode> {
    Ok(match value {
        NodeProtocolOptions::Vless { flow, encryption } => {
            core_ir::ProtocolOptions::Vless(core_ir::VlessOptions {
                flow: match flow {
                    NodeVlessFlow::None => core_ir::VlessFlow::None,
                    NodeVlessFlow::XtlsRprxVision => core_ir::VlessFlow::XtlsRprxVision,
                },
                encryption: if encryption.is_empty() || encryption == "none" {
                    core_ir::VlessEncryption::None
                } else {
                    core_ir::VlessEncryption::Native(encryption)
                },
            })
        }
        NodeProtocolOptions::Vmess { alter_id, cipher } => {
            core_ir::ProtocolOptions::Vmess(core_ir::VmessOptions {
                alter_id,
                cipher: match cipher {
                    NodeVmessCipher::Auto => core_ir::VmessCipher::Auto,
                    NodeVmessCipher::Aes128Gcm => core_ir::VmessCipher::Aes128Gcm,
                    NodeVmessCipher::Chacha20Poly1305 => core_ir::VmessCipher::Chacha20Poly1305,
                    NodeVmessCipher::Zero => core_ir::VmessCipher::Zero,
                },
            })
        }
        NodeProtocolOptions::Trojan => core_ir::ProtocolOptions::Trojan,
        NodeProtocolOptions::Shadowsocks { cipher } => {
            core_ir::ProtocolOptions::Shadowsocks(core_ir::ShadowsocksOptions {
                cipher: match cipher {
                    NodeShadowsocksCipher::Aes128Gcm => core_ir::ShadowsocksCipher::Aes128Gcm,
                    NodeShadowsocksCipher::Aes256Gcm => core_ir::ShadowsocksCipher::Aes256Gcm,
                    NodeShadowsocksCipher::Chacha20Poly1305 => {
                        core_ir::ShadowsocksCipher::Chacha20Poly1305
                    }
                    NodeShadowsocksCipher::Ss2022Blake3Aes128Gcm => {
                        core_ir::ShadowsocksCipher::Ss2022Blake3Aes128Gcm
                    }
                    NodeShadowsocksCipher::Ss2022Blake3Aes256Gcm => {
                        core_ir::ShadowsocksCipher::Ss2022Blake3Aes256Gcm
                    }
                    NodeShadowsocksCipher::Ss2022Blake3Chacha20Poly1305 => {
                        core_ir::ShadowsocksCipher::Ss2022Blake3Chacha20Poly1305
                    }
                },
            })
        }
        NodeProtocolOptions::Hysteria2 {
            congestion_control,
            hop_interval_seconds,
        } => core_ir::ProtocolOptions::Hysteria2(core_ir::Hysteria2Options {
            congestion_control: match congestion_control {
                NodeCongestionControl::Cubic => core_ir::CongestionControl::Cubic,
                NodeCongestionControl::Bbr => core_ir::CongestionControl::Bbr,
                NodeCongestionControl::Brutal => core_ir::CongestionControl::Brutal,
            },
            hop_interval_seconds: hop_interval_seconds
                .map(|value| std::num::NonZeroU16::new(value).ok_or(ErrorCode::InvalidInput))
                .transpose()?,
        }),
        NodeProtocolOptions::Masque {
            congestion_control,
            remote_dns,
            has_basic_authentication,
        } => {
            let core_ir::ProtocolOptions::Masque(previous) = previous else {
                return Err(ErrorCode::UnsupportedCapability);
            };
            if has_basic_authentication
                != matches!(
                    previous.authentication,
                    core_ir::MasqueAuthentication::Basic { .. }
                )
            {
                return Err(ErrorCode::InvalidInput);
            }
            core_ir::ProtocolOptions::Masque(core_ir::MasqueOptions {
                congestion_control: match congestion_control {
                    NodeCongestionControl::Cubic => core_ir::CongestionControl::Cubic,
                    NodeCongestionControl::Bbr => core_ir::CongestionControl::Bbr,
                    NodeCongestionControl::Brutal => core_ir::CongestionControl::Brutal,
                },
                authentication: previous.authentication.clone(),
                remote_dns: remote_dns
                    .into_iter()
                    .map(|value| value.parse().map_err(|_| ErrorCode::InvalidInput))
                    .collect::<Result<_, _>>()?,
            })
        }
        NodeProtocolOptions::Wireguard {
            config,
            legacy_peer_ips,
            legacy_reserved,
        } => {
            let core_ir::ProtocolOptions::WireGuard(previous) = previous else {
                return Err(ErrorCode::UnsupportedCapability);
            };
            if let Some(config) = config {
                if legacy_peer_ips.is_some()
                    || legacy_reserved.is_some()
                    || !(1..=64).contains(&config.addresses.len())
                    || !(1..=16).contains(&config.peers.len())
                {
                    return Err(ErrorCode::InvalidInput);
                }
                let old = previous.config().ok_or(ErrorCode::UnsupportedCapability)?;
                let old_keys = old
                    .peers
                    .iter()
                    .map(|peer| peer.public_key)
                    .collect::<BTreeSet<_>>();
                if old_keys.len() != old.peers.len() {
                    return Err(ErrorCode::InvalidInput);
                }
                let parse_cidr = |value: &str| {
                    let (ip, prefix) = value.rsplit_once('/').ok_or(ErrorCode::InvalidInput)?;
                    IpCidr::new(
                        ip.parse().map_err(|_| ErrorCode::InvalidInput)?,
                        prefix.parse().map_err(|_| ErrorCode::InvalidInput)?,
                    )
                    .map_err(|_| ErrorCode::InvalidInput)
                };
                let addresses = config
                    .addresses
                    .iter()
                    .map(|value| parse_cidr(value))
                    .collect::<Result<_, _>>()?;
                let mut public_keys = BTreeSet::new();
                let mut peers = Vec::with_capacity(config.peers.len());
                for peer in config.peers {
                    if !public_keys.insert(peer.public_key)
                        || !(1..=64).contains(&peer.allowed_ips.len())
                    {
                        return Err(ErrorCode::InvalidInput);
                    }
                    let old_peer = old
                        .peers
                        .iter()
                        .find(|old_peer| old_peer.public_key == peer.public_key);
                    let preshared_key = old_peer.and_then(|old_peer| old_peer.preshared_key);
                    if peer.has_preshared_key != preshared_key.is_some() {
                        return Err(ErrorCode::InvalidInput);
                    }
                    peers.push(core_ir::WireGuardPeer {
                        public_key: peer.public_key,
                        endpoint: core_ir::Endpoint::new(peer.address, peer.port)
                            .map_err(|_| ErrorCode::InvalidInput)?,
                        allowed_ips: peer
                            .allowed_ips
                            .iter()
                            .map(|value| parse_cidr(value))
                            .collect::<Result<_, _>>()?,
                        preshared_key,
                        keep_alive_seconds: peer.keep_alive_seconds,
                    });
                }
                core_ir::ProtocolOptions::WireGuard(core_ir::WireGuardOptions::configured(
                    core_ir::WireGuardConfig {
                        private_key: old.private_key,
                        addresses,
                        peers,
                        mtu: config.mtu,
                        reserved: config.reserved,
                    },
                ))
            } else {
                let expected = previous.legacy_peer_ips().ok_or(ErrorCode::InvalidInput)?;
                if legacy_peer_ips != Some(expected.iter().map(ToString::to_string).collect())
                    || legacy_reserved != previous.legacy_reserved()
                {
                    return Err(ErrorCode::UnsupportedCapability);
                }
                core_ir::ProtocolOptions::WireGuard(previous.clone())
            }
        }
    })
}

fn node_transport_to_dto(value: &core_ir::TransportOptions) -> NodeTransportOptions {
    match value {
        core_ir::TransportOptions::Raw => NodeTransportOptions::Raw,
        core_ir::TransportOptions::XHttp {
            mode,
            keep_alive_period_ms,
        } => NodeTransportOptions::Xhttp {
            mode: match mode {
                core_ir::XHttpMode::Auto => NodeXhttpMode::Auto,
                core_ir::XHttpMode::PacketUp => NodeXhttpMode::PacketUp,
                core_ir::XHttpMode::StreamUp => NodeXhttpMode::StreamUp,
                core_ir::XHttpMode::StreamOne => NodeXhttpMode::StreamOne,
            },
            keep_alive_period_ms: *keep_alive_period_ms,
        },
        core_ir::TransportOptions::WebSocket {
            max_early_data,
            early_data_header,
        } => NodeTransportOptions::Websocket {
            max_early_data: *max_early_data,
            early_data_header: early_data_header.clone(),
        },
        core_ir::TransportOptions::HttpUpgrade => NodeTransportOptions::Httpupgrade,
        core_ir::TransportOptions::Grpc { multi_mode } => NodeTransportOptions::Grpc {
            multi_mode: *multi_mode,
        },
        core_ir::TransportOptions::Quic => NodeTransportOptions::Quic,
        core_ir::TransportOptions::Native => NodeTransportOptions::Native,
    }
}

fn node_transport_from_dto(value: NodeTransportOptions) -> core_ir::TransportOptions {
    match value {
        NodeTransportOptions::Raw => core_ir::TransportOptions::Raw,
        NodeTransportOptions::Xhttp {
            mode,
            keep_alive_period_ms,
        } => core_ir::TransportOptions::XHttp {
            mode: match mode {
                NodeXhttpMode::Auto => core_ir::XHttpMode::Auto,
                NodeXhttpMode::PacketUp => core_ir::XHttpMode::PacketUp,
                NodeXhttpMode::StreamUp => core_ir::XHttpMode::StreamUp,
                NodeXhttpMode::StreamOne => core_ir::XHttpMode::StreamOne,
            },
            keep_alive_period_ms,
        },
        NodeTransportOptions::Websocket {
            max_early_data,
            early_data_header,
        } => core_ir::TransportOptions::WebSocket {
            max_early_data,
            early_data_header,
        },
        NodeTransportOptions::Httpupgrade => core_ir::TransportOptions::HttpUpgrade,
        NodeTransportOptions::Grpc { multi_mode } => core_ir::TransportOptions::Grpc { multi_mode },
        NodeTransportOptions::Quic => core_ir::TransportOptions::Quic,
        NodeTransportOptions::Native => core_ir::TransportOptions::Native,
    }
}

fn node_security_to_dto(value: &core_ir::SecurityOptions) -> NodeSecurityOptions {
    match value {
        core_ir::SecurityOptions::None => NodeSecurityOptions::None,
        core_ir::SecurityOptions::Tls(options) => NodeSecurityOptions::Tls {
            alpn: options.alpn.clone(),
            fingerprint: options.fingerprint.clone(),
            allow_insecure: options.allow_insecure,
        },
        core_ir::SecurityOptions::Reality(options) => NodeSecurityOptions::Reality {
            public_key: protocol_parser::reality_public_key_encode(&options.public_key),
            short_id: options
                .short_id
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            spider_x: options.spider_x.clone(),
            fingerprint: options.fingerprint.clone(),
            mldsa65_verify: options.mldsa65_verify.clone(),
        },
    }
}

fn node_security_from_dto(
    value: NodeSecurityOptions,
) -> Result<core_ir::SecurityOptions, ErrorCode> {
    Ok(match value {
        NodeSecurityOptions::None => core_ir::SecurityOptions::None,
        NodeSecurityOptions::Tls {
            alpn,
            fingerprint,
            allow_insecure,
        } => core_ir::SecurityOptions::Tls(core_ir::TlsOptions {
            alpn,
            fingerprint,
            allow_insecure,
        }),
        NodeSecurityOptions::Reality {
            public_key,
            short_id,
            spider_x,
            fingerprint,
            mldsa65_verify,
        } => core_ir::SecurityOptions::Reality(core_ir::RealityOptions {
            public_key: protocol_parser::reality_public_key_decode(&public_key)
                .map_err(|_| ErrorCode::InvalidInput)?,
            short_id: protocol_parser::reality_short_id_decode(&short_id)
                .map_err(|_| ErrorCode::InvalidInput)?,
            spider_x,
            fingerprint,
            mldsa65_verify,
        }),
    })
}

fn node_validation_error(error: core_ir::InputError) -> ErrorCode {
    match error {
        core_ir::InputError::FingerprintConflict { .. } => ErrorCode::FingerprintConflict,
        _ => ErrorCode::InvalidInput,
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

fn rule_from_dto(
    rule: &plugin_sdk::public_dto::RuleDto,
    proxy_action: Action,
) -> Result<RoutingRule, ErrorCode> {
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
        ActionDto::Proxy => proxy_action,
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
    use std::num::NonZeroU64;

    use core_ir::{CredentialId, DisplayName, Snapshot};
    use plugin_sdk::plan::{ApplyEffect, ApplyReceipt};
    use plugin_sdk::{StagingSecretStore, Target, Traffic};
    use plugin_xray::ProbeRoute;
    use secure_store::VaultVersion;

    use crate::confirmation::TestConfirmation;
    use crate::system_proxy::MockSystemProxy;

    #[test]
    fn encrypted_backup_codec_authenticates_and_preserves_references() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let encrypted = crate::backup::seal_configuration(
            "fixture-password",
            &host.state,
            &host.snapshot,
            &host.store,
        )
        .ok()
        .unwrap();
        assert!(
            !encrypted
                .windows(b"fixture-secret".len())
                .any(|part| part == b"fixture-secret")
        );
        assert!(crate::backup::open_configuration("incorrect-password", &encrypted).is_err());
        let plaintext = crate::backup::open_configuration("fixture-password", &encrypted).unwrap();
        let parsed = crate::backup::parse_configuration(&plaintext).ok().unwrap();
        assert!(
            crate::backup::prepare_unencrypted_configuration(
                &plaintext,
                NonZeroU64::new(3).unwrap()
            )
            .is_err()
        );
        assert_eq!(parsed.snapshot.as_snapshot().nodes.len(), 1);
        assert_eq!(parsed.state.config_revision, 2);
        assert!(parsed.state.snapshot.is_empty());
        assert!(parsed.state.vault_version.is_empty());
        assert_eq!(
            parsed
                .secrets
                .get(&parsed.snapshot.as_snapshot().nodes[0].credentials.stored())
                .copied(),
            Some(b"fixture-secret".as_slice())
        );
        assert!(crate::backup::parse_configuration(&plaintext[..plaintext.len() - 1]).is_err());
    }

    #[test]
    fn encrypted_backup_stages_remapped_credentials_and_cleans_failed_staging() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(
                    b"vless://fixture-secret@fixture.invalid:443\nvless://other-secret@other.invalid:443"
                ))
                .is_ok()
        );
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &host.state,
            &host.snapshot,
            &host.store,
        )
        .ok()
        .unwrap();
        let mut destination = MemoryStore {
            identity_key: b"different-vault".to_vec(),
            ..Default::default()
        };
        destination.put(b"fixture-unrelated").unwrap();
        let prepared = crate::backup::prepare_configuration(
            "fixture-password",
            &backup,
            &mut destination,
            NonZeroU64::new(8).unwrap(),
        )
        .ok()
        .unwrap();
        let node = &prepared.snapshot.as_snapshot().nodes[0];
        assert_eq!(node.credentials.stored(), 2);
        assert!(node.credential_id != host.snapshot.as_snapshot().nodes[0].credential_id);
        assert!(node.fingerprint != host.snapshot.as_snapshot().nodes[0].fingerprint);
        assert_eq!(prepared.state.config_revision, 8);
        assert_eq!(
            destination
                .with_secret(node.credentials, |value| value.to_vec())
                .unwrap(),
            b"fixture-secret"
        );
        assert_eq!(prepared.staged.len(), 2);
        assert!(prepared.staged.contains(&node.credentials));
        let mut failing = MemoryStore {
            fail_put_at: Some(2),
            ..Default::default()
        };
        assert!(matches!(
            crate::backup::prepare_configuration(
                "fixture-password",
                &backup,
                &mut failing,
                NonZeroU64::new(8).unwrap(),
            ),
            Err(crate::backup::BackupError::SecretUnavailable)
        ));
        assert!(failing.staged.is_empty());
    }

    #[test]
    fn encrypted_backup_remaps_masque_and_wireguard_nested_credentials() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(
                    b"vless://fixture-a@a.invalid:443\nvless://fixture-b@b.invalid:443"
                ))
                .is_ok()
        );
        let (user, pass, private, preshared, masque_id, wireguard_id) = host
            .store
            .with_mut(|store| {
                let user = store.put(b"fixture-user").unwrap();
                let pass = store.put(b"fixture-pass").unwrap();
                let private = store.put(b"fixture-private").unwrap();
                let preshared = store.put(b"fixture-preshared").unwrap();
                let masque_id =
                    protocol_parser::masque_credential_id(store, "fixture-user", "fixture-pass")
                        .ok()
                        .unwrap();
                let wireguard_id = store.credential_id(b"fixture-private").unwrap();
                Ok((user, pass, private, preshared, masque_id, wireguard_id))
            })
            .unwrap();
        let mut snapshot = host.snapshot.as_snapshot().clone();
        let masque = &mut snapshot.nodes[0];
        masque.protocol = core_ir::Protocol::Masque;
        masque.options = core_ir::ProtocolOptions::Masque(core_ir::MasqueOptions {
            congestion_control: core_ir::CongestionControl::Cubic,
            authentication: core_ir::MasqueAuthentication::Basic { user, pass },
            remote_dns: Vec::new(),
        });
        masque.credentials = pass;
        masque.link.transport = core_ir::Transport::Native;
        masque.link.transport_options = core_ir::TransportOptions::Native;
        *masque = masque.clone().with_credential_id(masque_id).ok().unwrap();
        let wireguard = &mut snapshot.nodes[1];
        wireguard.protocol = core_ir::Protocol::WireGuard;
        wireguard.options = core_ir::ProtocolOptions::WireGuard(
            core_ir::WireGuardOptions::configured(core_ir::WireGuardConfig {
                private_key: private,
                addresses: vec![IpCidr::new("192.0.2.1".parse().unwrap(), 32).ok().unwrap()],
                peers: vec![core_ir::WireGuardPeer {
                    public_key: [4; 32],
                    endpoint: core_ir::Endpoint::new("fixture.invalid", 1234)
                        .ok()
                        .unwrap(),
                    allowed_ips: vec![IpCidr::new("192.0.2.0".parse().unwrap(), 24).ok().unwrap()],
                    preshared_key: Some(preshared),
                    keep_alive_seconds: 10,
                }],
                mtu: None,
                reserved: None,
            }),
        );
        wireguard.credentials = private;
        wireguard.link.transport = core_ir::Transport::Native;
        wireguard.link.transport_options = core_ir::TransportOptions::Native;
        *wireguard = wireguard
            .clone()
            .with_credential_id(wireguard_id)
            .ok()
            .unwrap();
        host.snapshot = core_ir::validate_snapshot(snapshot).ok().unwrap();
        let redacted = crate::backup::export_without_credentials(&host.state, &host.snapshot)
            .ok()
            .unwrap();
        for secret in [
            b"fixture-user".as_slice(),
            b"fixture-pass",
            b"fixture-private",
            b"fixture-preshared",
        ] {
            assert!(!redacted.windows(secret.len()).any(|part| part == secret));
        }
        let restored = crate::backup::prepare_unencrypted_configuration(
            &redacted,
            NonZeroU64::new(8).unwrap(),
        )
        .ok()
        .unwrap();
        let masque = &restored.snapshot.as_snapshot().nodes[0];
        let core_ir::ProtocolOptions::Masque(options) = &masque.options else {
            panic!("expected MASQUE")
        };
        assert!(matches!(
            options.authentication,
            core_ir::MasqueAuthentication::Basic {
                user: core_ir::SecretRef::Missing,
                pass: core_ir::SecretRef::Missing,
            }
        ));
        let wireguard = &restored.snapshot.as_snapshot().nodes[1];
        let core_ir::ProtocolOptions::WireGuard(options) = &wireguard.options else {
            panic!("expected WireGuard")
        };
        let config = options.config().unwrap();
        assert!(config.private_key.is_missing());
        assert!(config.peers[0].preshared_key.unwrap().is_missing());
        assert!(masque.has_missing_secrets() && wireguard.has_missing_secrets());
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &host.state,
            &host.snapshot,
            &host.store,
        )
        .ok()
        .unwrap();
        let mut destination = MemoryStore {
            identity_key: b"different-vault".to_vec(),
            ..Default::default()
        };
        let prepared = crate::backup::prepare_configuration(
            "fixture-password",
            &backup,
            &mut destination,
            NonZeroU64::new(8).unwrap(),
        )
        .ok()
        .unwrap();
        let masque = &prepared.snapshot.as_snapshot().nodes[0];
        let core_ir::ProtocolOptions::Masque(options) = &masque.options else {
            panic!("expected MASQUE")
        };
        let core_ir::MasqueAuthentication::Basic { user, pass } = options.authentication else {
            panic!("expected basic authentication")
        };
        assert_eq!(
            destination
                .with_secret(user, |value| value.to_vec())
                .unwrap(),
            b"fixture-user"
        );
        assert_eq!(
            destination
                .with_secret(pass, |value| value.to_vec())
                .unwrap(),
            b"fixture-pass"
        );
        assert!(masque.credentials == pass);
        assert!(
            masque.credential_id
                == protocol_parser::masque_credential_id(
                    &destination,
                    "fixture-user",
                    "fixture-pass"
                )
                .ok()
                .unwrap()
        );
        let wireguard = &prepared.snapshot.as_snapshot().nodes[1];
        let core_ir::ProtocolOptions::WireGuard(options) = &wireguard.options else {
            panic!("expected WireGuard")
        };
        let config = options.config().unwrap();
        assert!(wireguard.credentials == config.private_key);
        assert_eq!(
            destination
                .with_secret(config.private_key, |value| value.to_vec())
                .unwrap(),
            b"fixture-private"
        );
        assert_eq!(
            destination
                .with_secret(config.peers[0].preshared_key.unwrap(), |value| value
                    .to_vec())
                .unwrap(),
            b"fixture-preshared"
        );
        assert!(wireguard.credential_id == destination.credential_id(b"fixture-private").unwrap());
    }

    #[test]
    fn credential_backup_requires_confirmation_and_one_use_ticket() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let mut export = request(
            Command::ConfigExportBackup,
            serde_json::json!({
                "includeCredentials": true, "password": "fixture-password", "confirmationId": null
            }),
            Some("2"),
        );
        let rejected = runtime.block_on(host.dispatch(Command::ConfigExportBackup, export.clone()));
        assert_eq!(rejected["error"]["code"], "confirmation_required");
        let confirmation = runtime.block_on(host.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "export_backup_with_credentials"}),
                Some("2"),
            ),
        ));
        let id = confirmation["value"]["confirmationId"].as_str().unwrap();
        export["payload"]["confirmationId"] = serde_json::json!(id);
        let cache_count = host.cache.len();
        let result = runtime.block_on(host.dispatch(Command::ConfigExportBackup, export.clone()));
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(host.cache.len(), cache_count);
        assert!(!result.to_string().contains("fixture-password"));
        assert!(!result.to_string().contains("fixture-secret"));
        let ticket = result["value"]["exportTicket"].as_str().unwrap();
        let bytes = host.take_backup_export(ticket).ok().unwrap();
        assert!(host.take_backup_export(ticket).is_err());
        let plain = crate::backup::open_configuration("fixture-password", &bytes).unwrap();
        assert!(crate::backup::parse_configuration(&plain).is_ok());
        let replay = runtime.block_on(host.dispatch(Command::ConfigExportBackup, export));
        assert_eq!(replay["error"]["code"], "confirmation_required");
        host.backup_exports.insert(
            "expired".to_owned(),
            StagedImport {
                bytes: Zeroizing::new(vec![1]),
                staged_at: Instant::now() - STAGED_IMPORT_TTL - Duration::from_secs(1),
            },
        );
        assert!(host.take_backup_export("expired").is_err());
        assert!(!host.backup_exports.contains_key("expired"));
    }

    #[test]
    fn credential_free_backup_round_trips_empty_configuration_without_secrets() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let create = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "local", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct",
                "customHeaders": [{"name": "X-Token", "value": "fixture-sensitive-header"}]
            }),
            Some("1"),
        );
        assert!(runtime.block_on(source.subscription_upsert(create)).is_ok());
        let (username, password) = source
            .store
            .with_mut(|store| {
                Ok((
                    store.put(b"fixture-lan-user").unwrap().stored(),
                    store.put(b"fixture-lan-password").unwrap().stored(),
                ))
            })
            .unwrap();
        source.state.lan_username_ref = Some(username);
        source.state.lan_password_ref = Some(password);
        source.state.core_settings.allow_lan = true;
        source.state.core_settings.lan_port_enabled = true;
        source.state.core_settings.lan_auth_enabled = true;
        source.state.core_settings.has_lan_auth_password = true;
        let exported = runtime.block_on(source.dispatch(
            Command::ConfigExportBackup,
            request(
                Command::ConfigExportBackup,
                serde_json::json!({
                    "includeCredentials": false, "password": null, "confirmationId": null
                }),
                Some("2"),
            ),
        ));
        assert_eq!(exported["ok"], true, "{exported}");
        let bytes = source
            .take_backup_export(exported["value"]["exportTicket"].as_str().unwrap())
            .ok()
            .unwrap();
        for secret in [
            b"fixture-lan-user".as_slice(),
            b"fixture-lan-password",
            b"fixture-sensitive-header",
        ] {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret));
        }
        let ticket = destination
            .stage_backup_file(Zeroizing::new(bytes))
            .ok()
            .unwrap();
        let confirmation = runtime.block_on(destination.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("1"),
            ),
        ));
        let imported = runtime.block_on(destination.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": ticket, "password": null,
                    "confirmationId": confirmation["value"]["confirmationId"]
                }),
                Some("1"),
            ),
        ));
        assert_eq!(imported["ok"], true, "{imported}");
        assert_eq!(destination.state.config_revision, 2);
        assert_eq!(destination.state.subscriptions.len(), 1);
        assert!(destination.state.subscriptions[0].custom_headers.is_empty());
        assert!(destination.state.lan_username_ref.is_none());
        assert!(destination.state.lan_password_ref.is_none());
        assert!(!destination.state.core_settings.lan_port_enabled);
        assert!(!destination.state.core_settings.lan_auth_enabled);
    }

    #[test]
    fn credential_free_backup_restores_node_as_unavailable_until_replaced() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let result = runtime.block_on(source.dispatch(
            Command::ConfigExportBackup,
            request(
                Command::ConfigExportBackup,
                serde_json::json!({
                    "includeCredentials": false, "password": null, "confirmationId": null
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["ok"], true, "{result}");
        let bytes = source
            .take_backup_export(result["value"]["exportTicket"].as_str().unwrap())
            .ok()
            .unwrap();
        assert!(
            !bytes
                .windows(b"fixture-secret".len())
                .any(|part| part == b"fixture-secret")
        );
        let ticket = destination
            .stage_backup_file(Zeroizing::new(bytes))
            .ok()
            .unwrap();
        let confirmation = runtime.block_on(destination.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("1"),
            ),
        ));
        let imported = runtime.block_on(destination.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": ticket, "password": null,
                    "confirmationId": confirmation["value"]["confirmationId"]
                }),
                Some("1"),
            ),
        ));
        assert_eq!(imported["ok"], true, "{imported}");
        let node = &destination.snapshot.as_snapshot().nodes[0];
        assert!(node.credentials.is_missing());
        let id = node.id.0.to_string();
        let detail = runtime.block_on(destination.dispatch(
            Command::NodeDetailGet,
            request(Command::NodeDetailGet, serde_json::json!({"id": id}), None),
        ));
        assert_eq!(detail["value"]["hasCredentials"], false);
        let revealed = runtime.block_on(destination.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["error"]["code"], "secret_unavailable");
        let persisted = crate::persistence::read_snapshot(
            &destination.config.paths,
            &destination.state.snapshot,
        )
        .ok()
        .unwrap();
        let reopened = core_ir::StoredSnapshot::decode(&persisted)
            .unwrap()
            .restore()
            .unwrap();
        assert!(reopened.nodes[0].credentials.is_missing());
        let encrypted = crate::backup::seal_configuration(
            "fixture-password",
            &destination.state,
            &destination.snapshot,
            &destination.store,
        )
        .ok()
        .unwrap();
        let restored = crate::backup::prepare_configuration(
            "fixture-password",
            &encrypted,
            &mut MemoryStore::default(),
            NonZeroU64::new(5).unwrap(),
        )
        .ok()
        .unwrap();
        assert!(
            restored.snapshot.as_snapshot().nodes[0]
                .credentials
                .is_missing()
        );
        assert!(restored.staged.is_empty());
        let result = runtime.block_on(destination.dispatch(
            Command::NodeUpdate,
            request(
                Command::NodeUpdate,
                serde_json::json!({
                    "id": id, "label": "restored", "address": "fixture.invalid",
                    "port": 443, "credentials": "fixture-replacement"
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["ok"], true, "{result}");
        assert!(!destination.snapshot.as_snapshot().nodes[0].has_missing_secrets());
    }

    #[test]
    fn credential_free_backup_strips_remote_subscription_urls() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let create = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "remote", "url": "https://fixture.invalid/fixture-token",
                "enabled": true, "intervalSeconds": 0, "fetchMode": "direct"
            }),
            Some("1"),
        );
        assert!(runtime.block_on(host.subscription_upsert(create)).is_ok());
        let result = runtime.block_on(host.dispatch(
            Command::ConfigExportBackup,
            request(
                Command::ConfigExportBackup,
                serde_json::json!({
                    "includeCredentials": false, "password": null, "confirmationId": null
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["ok"], true, "{result}");
        assert!(!result.to_string().contains("fixture-token"));
        let bytes = host
            .take_backup_export(result["value"]["exportTicket"].as_str().unwrap())
            .ok()
            .unwrap();
        assert!(
            !bytes
                .windows(b"fixture-token".len())
                .any(|part| part == b"fixture-token")
        );
        let prepared =
            crate::backup::prepare_unencrypted_configuration(&bytes, NonZeroU64::new(4).unwrap())
                .ok()
                .unwrap();
        assert_eq!(prepared.state.subscriptions[0].url.as_deref(), Some(""));
        assert_eq!(prepared.state.subscriptions[0].label, "remote");
    }

    #[test]
    fn credential_free_backup_redacts_inline_mask_payloads() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let mut snapshot = host.snapshot.as_snapshot().clone();
        let range = core_ir::MaskRange { from: 0, to: 0 };
        snapshot.nodes[0].link.final_mask = Some(vec![
            core_ir::FinalMaskOption::Header {
                name: "x-fixture".to_owned(),
                value: "fixture-header-secret".to_owned(),
            },
            core_ir::FinalMaskOption::TcpXmc {
                password: core_ir::SecretRef::from_stored(9),
                hostname: "fixture.invalid".to_owned(),
                profiles: vec![core_ir::XmcProfile {
                    username: "fixture".to_owned(),
                    uuid: [5; 16],
                    textures_value: "fixture-texture-secret".to_owned(),
                    textures_signature: "fixture-signature-secret".to_owned(),
                }],
            },
            core_ir::FinalMaskOption::UdpNoise {
                reset: range,
                items: vec![core_ir::NoiseItem {
                    rand: range,
                    rand_range: None,
                    packet: core_ir::NoisePacket::Bytes(b"fixture-noise-secret".to_vec()),
                    delay: range,
                }],
            },
        ]);
        let snapshot = core_ir::validate_snapshot(snapshot).ok().unwrap();
        let bytes = crate::backup::export_without_credentials(&host.state, &snapshot)
            .ok()
            .unwrap();
        for value in [
            b"fixture-header-secret".as_slice(),
            b"fixture-texture-secret",
            b"fixture-signature-secret",
            b"fixture-noise-secret",
        ] {
            assert!(!bytes.windows(value.len()).any(|part| part == value));
        }
        let restored =
            crate::backup::prepare_unencrypted_configuration(&bytes, NonZeroU64::new(4).unwrap())
                .ok()
                .unwrap();
        let node = &restored.snapshot.as_snapshot().nodes[0];
        assert!(node.has_missing_secrets());
        let masks = node.link.final_mask.as_ref().unwrap();
        assert!(matches!(
            masks[0],
            core_ir::FinalMaskOption::RedactedHeader { .. }
        ));
        assert!(matches!(
            masks[1],
            core_ir::FinalMaskOption::RedactedTcpXmc { .. }
        ));
        assert!(matches!(
            masks[2],
            core_ir::FinalMaskOption::RedactedUdpNoise { .. }
        ));
    }

    #[test]
    fn encrypted_backup_import_is_confirmed_and_single_use() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        source.state.health_settings.interval_ms = 60_000;
        source.state.health_settings.concurrency = 3;
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        let ticket = destination
            .stage_backup_file(Zeroizing::new(backup.clone()))
            .ok()
            .unwrap();
        let confirm = runtime.block_on(destination.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("1"),
            ),
        ));
        let confirmation = confirm["value"]["confirmationId"].as_str().unwrap();
        let import = request(
            Command::ConfigImportBackup,
            serde_json::json!({
                "importTicket": ticket,
                "password": "fixture-password",
                "confirmationId": confirmation
            }),
            Some("1"),
        );
        let cache_count = destination.cache.len();
        let result = runtime.block_on(destination.dispatch(Command::ConfigImportBackup, import));
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(destination.cache.len(), cache_count);
        assert_eq!(destination.snapshot.as_snapshot().nodes.len(), 1);
        assert_eq!(destination.state.config_revision, 2);
        assert_eq!(
            destination.scheduler.policy().period,
            Duration::from_secs(60)
        );
        assert_eq!(destination.scheduler.policy().concurrency, 3);
        let persisted = crate::persistence::load_pointer(&destination.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(persisted.health_settings.interval_ms, 60_000);
        assert_eq!(persisted.health_settings.concurrency, 3);
        assert!(!destination.backup_imports.contains_key(&ticket));

        let ticket = destination
            .stage_backup_file(Zeroizing::new(backup))
            .ok()
            .unwrap();
        let mut confirmation_request = request(
            Command::ConfirmationOpen,
            serde_json::json!({"action": "import_backup"}),
            Some("2"),
        );
        confirmation_request["requestId"] =
            serde_json::json!("00000000-0000-4000-8000-000000000001");
        let confirm =
            runtime.block_on(destination.dispatch(Command::ConfirmationOpen, confirmation_request));
        let confirmation = confirm["value"]["confirmationId"].as_str().unwrap();
        let result = runtime.block_on(destination.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": ticket,
                    "password": "incorrect-password",
                    "confirmationId": confirmation
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["error"]["code"], "invalid_input");
        assert_eq!(destination.state.config_revision, 2);
        assert_eq!(destination.snapshot.as_snapshot().nodes.len(), 1);
        assert!(!destination.backup_imports.contains_key(&ticket));
    }

    #[test]
    fn encrypted_backup_import_ticket_is_bounded_and_expires() {
        let mut host = host(true);
        assert!(host.stage_backup_file(Zeroizing::new(Vec::new())).is_err());
        assert!(
            host.stage_backup_file(Zeroizing::new(vec![
                0;
                secure_store::backup::MAX_BACKUP_SIZE
                    + 1
            ]))
            .is_err()
        );
        host.backup_imports.insert(
            "expired".to_owned(),
            StagedImport {
                bytes: Zeroizing::new(vec![1]),
                staged_at: Instant::now() - STAGED_IMPORT_TTL - Duration::from_secs(1),
            },
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let confirmation = runtime.block_on(host.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("1"),
            ),
        ));
        let result = runtime.block_on(host.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": "expired",
                    "password": "fixture-password",
                    "confirmationId": confirmation["value"]["confirmationId"]
                }),
                Some("1"),
            ),
        ));
        assert_eq!(result["error"]["code"], "invalid_input");
        assert!(!host.backup_imports.contains_key("expired"));
        assert_eq!(host.state.config_revision, 1);
    }

    #[test]
    fn encrypted_backup_import_requires_confirmation_and_preserves_cancelled_state() {
        let mut host = host(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let ticket = host
            .stage_backup_file(Zeroizing::new(vec![1]))
            .ok()
            .unwrap();
        let confirmation = runtime.block_on(host.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("1"),
            ),
        ));
        assert_eq!(confirmation["error"]["code"], "cancelled");
        let result = runtime.block_on(host.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": ticket,
                    "password": "fixture-password",
                    "confirmationId": "not-confirmed"
                }),
                Some("1"),
            ),
        ));
        assert_eq!(result["error"]["code"], "confirmation_required");
        assert_eq!(host.state.config_revision, 1);
        assert!(host.backup_imports.contains_key(&ticket));
    }

    #[test]
    fn encrypted_backup_import_stops_running_core_if_staging_cleanup_fails() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(
                    b"vless://fixture-a@a.invalid:443\nvless://fixture-b@b.invalid:443"
                ))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(destination.apply_import_bytes(b"vless://fixture-old@old.invalid:443"))
                .is_ok()
        );
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        assert!(
            runtime
                .block_on(destination.scheduler.start(destination.snapshot.clone()))
                .is_ok()
        );
        destination.status = HostStatus::Ready;
        destination
            .store
            .with_mut(|store| {
                store.fail_put_at = Some(store.next + 2);
                store.fail_cleanup = true;
                Ok(())
            })
            .unwrap();
        let ticket = destination
            .stage_backup_file(Zeroizing::new(backup))
            .ok()
            .unwrap();
        let confirmation = runtime.block_on(destination.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action": "import_backup"}),
                Some("2"),
            ),
        ));
        let result = runtime.block_on(destination.dispatch(
            Command::ConfigImportBackup,
            request(
                Command::ConfigImportBackup,
                serde_json::json!({
                    "importTicket": ticket,
                    "password": "fixture-password",
                    "confirmationId": confirmation["value"]["confirmationId"]
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["error"]["code"], "disk_memory_diverged");
        assert!(destination.state_diverged);
        assert!(matches!(destination.status, HostStatus::Failed));
        assert!(destination.scheduler.core().current_stamp().is_none());
        assert_eq!(destination.state.config_revision, 2);
    }

    #[test]
    fn encrypted_backup_import_rolls_back_running_core_and_vault_on_failure() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-new@new.invalid:443"))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(destination.apply_import_bytes(b"vless://fixture-old@old.invalid:443"))
                .is_ok()
        );
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        assert!(
            runtime
                .block_on(destination.scheduler.start(destination.snapshot.clone()))
                .is_ok()
        );
        destination.status = HostStatus::Ready;
        let original = destination.snapshot.as_snapshot().nodes[0].credentials;
        let redacted = crate::backup::export_without_credentials(&source.state, &source.snapshot)
            .ok()
            .unwrap();
        for (fail_commit, without_credentials) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let prepared = if without_credentials {
                crate::backup::prepare_unencrypted_configuration(
                    &redacted,
                    NonZeroU64::new(3).unwrap(),
                )
            } else {
                destination
                    .store
                    .with_mut(|store| {
                        Ok(crate::backup::prepare_configuration(
                            "fixture-password",
                            &backup,
                            store,
                            NonZeroU64::new(3).unwrap(),
                        ))
                    })
                    .unwrap()
            }
            .ok()
            .unwrap();
            destination
                .store
                .with_mut(|store| {
                    store.fail_commit = fail_commit;
                    Ok(())
                })
                .unwrap();
            if !fail_commit {
                destination.scheduler.core_mut().fail_start_once = true;
            }
            let failure = runtime.block_on(destination.apply_backup(prepared));
            assert!(if fail_commit {
                matches!(failure, Err(ErrorCode::InternalError))
            } else {
                matches!(failure, Err(ErrorCode::CoreUnavailable))
            });
            assert_eq!(destination.state.config_revision, 2);
            assert_eq!(
                destination.snapshot.as_snapshot().nodes[0]
                    .credentials
                    .stored(),
                original.stored()
            );
            assert_eq!(
                destination
                    .scheduler
                    .core()
                    .current_stamp()
                    .unwrap()
                    .config_revision,
                2
            );
            assert!(!destination.state_diverged);
            assert_eq!(
                destination
                    .store
                    .with_secret(original, |value| value.to_vec())
                    .ok()
                    .unwrap(),
                b"fixture-old"
            );
        }
    }

    #[test]
    fn encrypted_backup_import_fails_closed_when_vault_restore_fails() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-new@new.invalid:443"))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(destination.apply_import_bytes(b"vless://fixture-old@old.invalid:443"))
                .is_ok()
        );
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        assert!(
            runtime
                .block_on(destination.scheduler.start(destination.snapshot.clone()))
                .is_ok()
        );
        destination.status = HostStatus::Ready;
        let prepared = destination
            .store
            .with_mut(|store| {
                Ok(crate::backup::prepare_configuration(
                    "fixture-password",
                    &backup,
                    store,
                    NonZeroU64::new(3).unwrap(),
                ))
            })
            .unwrap()
            .ok()
            .unwrap();
        destination
            .store
            .with_mut(|store| {
                store.fail_commit = true;
                store.fail_restore = true;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            runtime.block_on(destination.apply_backup(prepared)),
            Err(ErrorCode::DiskMemoryDiverged)
        ));
        assert!(destination.state_diverged);
        assert!(matches!(destination.status, HostStatus::Failed));
        assert!(destination.scheduler.core().current_stamp().is_none());
        assert_eq!(destination.state.config_revision, 2);
    }

    #[test]
    fn encrypted_backup_import_moves_only_owned_proxy_after_core_restart() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-new@new.invalid:443"))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(destination.apply_import_bytes(b"vless://fixture-old@old.invalid:443"))
                .is_ok()
        );
        source.state.core_settings.primary_port = 10820;
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        let original_proxy = destination.proxy.read().ok().unwrap();
        destination.state.connection_mode = ConnectionMode::SystemProxy;
        destination.state.proxy_recovery = Some(original_proxy);
        assert!(
            destination
                .proxy
                .write(&ProxySettings::system_proxy(DEFAULT_SOCKS_PORT))
                .is_ok()
        );
        assert!(write_pointer(&destination.config.paths, &destination.state).is_ok());
        assert!(
            runtime
                .block_on(destination.scheduler.start(destination.snapshot.clone()))
                .is_ok()
        );
        destination.status = HostStatus::Ready;
        for fail_start in [true, false] {
            let prepared = destination
                .store
                .with_mut(|store| {
                    Ok(crate::backup::prepare_configuration(
                        "fixture-password",
                        &backup,
                        store,
                        NonZeroU64::new(3).unwrap(),
                    ))
                })
                .unwrap()
                .ok()
                .unwrap();
            destination.scheduler.core_mut().fail_start_once = fail_start;
            let result = runtime.block_on(destination.apply_backup(prepared));
            if fail_start {
                assert!(result.is_err());
                assert_eq!(destination.state.config_revision, 2);
                assert!(
                    destination.proxy.read().ok().unwrap()
                        == ProxySettings::system_proxy(DEFAULT_SOCKS_PORT)
                );
            } else {
                assert!(result.is_ok());
                assert_eq!(destination.state.config_revision, 3);
                assert!(
                    destination.proxy.read().ok().unwrap() == ProxySettings::system_proxy(10820)
                );
            }
            assert!(destination.state.proxy_transition.is_none());
            assert!(!destination.state_diverged);
        }
    }

    #[test]
    fn encrypted_backup_import_restores_pointer_after_rename_failure() {
        let mut source = host(true);
        let mut destination = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(source.apply_import_bytes(b"vless://fixture-new@new.invalid:443"))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(destination.apply_import_bytes(b"vless://fixture-old@old.invalid:443"))
                .is_ok()
        );
        let backup = crate::backup::seal_configuration(
            "fixture-password",
            &source.state,
            &source.snapshot,
            &source.store,
        )
        .ok()
        .unwrap();
        let previous_snapshot = destination.state.snapshot.clone();
        let previous_vault = destination.state.vault_version.clone();
        let previous_secret = destination.snapshot.as_snapshot().nodes[0].credentials;
        assert!(
            runtime
                .block_on(destination.scheduler.start(destination.snapshot.clone()))
                .is_ok()
        );
        destination.status = HostStatus::Ready;
        let prepared = destination
            .store
            .with_mut(|store| {
                Ok(crate::backup::prepare_configuration(
                    "fixture-password",
                    &backup,
                    store,
                    NonZeroU64::new(3).unwrap(),
                ))
            })
            .unwrap()
            .ok()
            .unwrap();
        crate::persistence::fail_next_pointer_after_rename();
        assert!(matches!(
            runtime.block_on(destination.apply_backup(prepared)),
            Err(ErrorCode::InternalError)
        ));
        let persisted = crate::persistence::load_pointer(&destination.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(persisted.config_revision, 2);
        assert_eq!(persisted.snapshot, previous_snapshot);
        assert_eq!(persisted.vault_version, previous_vault);
        assert_eq!(destination.state.config_revision, 2);
        assert_eq!(
            destination
                .scheduler
                .core()
                .current_stamp()
                .unwrap()
                .config_revision,
            2
        );
        assert_eq!(
            destination
                .store
                .with_secret(previous_secret, |bytes| bytes.to_vec())
                .ok()
                .unwrap(),
            b"fixture-old"
        );
        assert!(!destination.state_diverged);
    }

    #[test]
    fn wireguard_details_and_edits_preserve_peer_secrets_by_public_key() {
        let cidr = |ip: &str, prefix| IpCidr::new(ip.parse().unwrap(), prefix).ok().unwrap();
        let previous = core_ir::ProtocolOptions::WireGuard(core_ir::WireGuardOptions::configured(
            core_ir::WireGuardConfig {
                private_key: core_ir::SecretRef::from_stored(71),
                addresses: vec![cidr("192.0.2.1", 32)],
                peers: vec![core_ir::WireGuardPeer {
                    public_key: [4; 32],
                    endpoint: core_ir::Endpoint::new("fixture.invalid", 1234)
                        .ok()
                        .unwrap(),
                    allowed_ips: vec![cidr("192.0.2.0", 24)],
                    preshared_key: Some(core_ir::SecretRef::from_stored(72)),
                    keep_alive_seconds: 10,
                }],
                mtu: Some(1400),
                reserved: Some([1, 2, 3]),
            },
        ));
        let mut dto = serde_json::to_value(node_protocol_to_dto(&previous)).unwrap();
        assert_eq!(dto["config"]["addresses"][0], "192.0.2.1/32");
        assert_eq!(dto["config"]["peers"][0]["hasPresharedKey"], true);
        assert!(dto["config"].get("privateKey").is_none());
        assert!(dto["config"]["peers"][0].get("presharedKey").is_none());
        dto["config"]["peers"][0]["port"] = serde_json::json!(5678);
        dto["config"]["peers"][0]["allowedIps"] = serde_json::json!(["2001:db8::/32"]);
        let updated =
            node_protocol_from_dto(serde_json::from_value(dto.clone()).unwrap(), &previous)
                .ok()
                .unwrap();
        let core_ir::ProtocolOptions::WireGuard(updated) = updated else {
            panic!("expected WireGuard options");
        };
        let updated = updated.config().unwrap();
        assert!(updated.private_key == core_ir::SecretRef::from_stored(71));
        assert!(updated.peers[0].preshared_key == Some(core_ir::SecretRef::from_stored(72)));
        assert_eq!(updated.peers[0].endpoint.port().get(), 5678);
        assert_eq!(
            cidr_to_string(&updated.peers[0].allowed_ips[0]),
            "2001:db8::/32"
        );

        dto["config"]["peers"][0]["hasPresharedKey"] = serde_json::json!(false);
        assert!(matches!(
            node_protocol_from_dto(serde_json::from_value(dto.clone()).unwrap(), &previous),
            Err(ErrorCode::InvalidInput)
        ));
        dto["config"]["peers"][0]["hasPresharedKey"] = serde_json::json!(true);
        dto["config"]["peers"][0]["allowedIps"] = serde_json::json!(["not-a-cidr"]);
        assert!(matches!(
            node_protocol_from_dto(serde_json::from_value(dto).unwrap(), &previous),
            Err(ErrorCode::InvalidInput)
        ));
    }

    #[test]
    fn wireguard_node_detail_round_trips_through_update() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let (private_ref, preshared_ref) = host
            .store
            .with_mut(|store| {
                Ok((
                    store.put(b"fixture-private-key").unwrap(),
                    store.put(b"fixture-preshared-key").unwrap(),
                ))
            })
            .unwrap();
        let mut snapshot = host.snapshot.as_snapshot().clone();
        let node = &mut snapshot.nodes[0];
        node.protocol = core_ir::Protocol::WireGuard;
        node.options = core_ir::ProtocolOptions::WireGuard(core_ir::WireGuardOptions::configured(
            core_ir::WireGuardConfig {
                private_key: private_ref,
                addresses: vec![IpCidr::new("192.0.2.1".parse().unwrap(), 32).ok().unwrap()],
                peers: vec![core_ir::WireGuardPeer {
                    public_key: [4; 32],
                    endpoint: core_ir::Endpoint::new("fixture.invalid", 1234)
                        .ok()
                        .unwrap(),
                    allowed_ips: vec![IpCidr::new("192.0.2.0".parse().unwrap(), 24).ok().unwrap()],
                    preshared_key: Some(preshared_ref),
                    keep_alive_seconds: 10,
                }],
                mtu: None,
                reserved: None,
            },
        ));
        node.link.transport = core_ir::Transport::Native;
        node.link.transport_options = core_ir::TransportOptions::Native;
        node.fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: node.protocol,
            address: node.endpoint.address(),
            port: node.endpoint.port().get(),
            credential_id: node.credential_id.as_bytes(),
            transport: node.link.transport,
            security: node.link.security,
            sni: node.link.sni.as_deref(),
            path_or_service_name: node.link.path_or_service_name.as_deref(),
        })
        .ok()
        .unwrap();
        let id = node.id.0.to_string();
        host.snapshot = core_ir::validate_snapshot(snapshot).ok().unwrap();
        let detail = runtime.block_on(host.dispatch(
            Command::NodeDetailGet,
            request(Command::NodeDetailGet, serde_json::json!({"id": id}), None),
        ));
        assert_eq!(detail["ok"], true);
        assert!(!detail.to_string().contains("fixture-private-key"));
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["value"], "fixture-private-key");
        assert_eq!(
            revealed["value"]["wireguardPresharedKeys"][0]["value"],
            "fixture-preshared-key"
        );
        assert!(host.cache.is_empty());
        let mut options = detail["value"]["protocolOptions"].clone();
        options["config"]["peers"][0]["port"] = serde_json::json!(5678);
        let result = runtime.block_on(host.dispatch(
            Command::NodeUpdate,
            request(
                Command::NodeUpdate,
                serde_json::json!({
                    "id": id, "label": "edited", "address": "fixture.invalid",
                    "port": 443, "protocolOptions": options
                }),
                Some("2"),
            ),
        ));
        assert_eq!(result["ok"], true, "{result}");
        let core_ir::ProtocolOptions::WireGuard(options) =
            &host.snapshot.as_snapshot().nodes[0].options
        else {
            panic!("expected WireGuard options");
        };
        let config = options.config().unwrap();
        assert!(config.private_key == private_ref);
        assert!(config.peers[0].preshared_key == Some(preshared_ref));
        assert_eq!(config.peers[0].endpoint.port().get(), 5678);
        assert!(host.cache.is_empty());
        let private_key = "01".repeat(32);
        let preshared_key = "02".repeat(32);
        let result = runtime.block_on(host.dispatch(
            Command::NodeUpdate,
            request(
                Command::NodeUpdate,
                serde_json::json!({
                    "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                    "wireguardCredentials": {
                        "privateKey": private_key,
                        "presharedKeys": [{"publicKey": vec![4u8; 32], "value": preshared_key}]
                    }
                }),
                Some("3"),
            ),
        ));
        assert_eq!(result["ok"], true, "{result}");
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["value"], private_key);
        assert_eq!(
            revealed["value"]["wireguardPresharedKeys"][0]["value"],
            preshared_key
        );
        assert!(host.cache.is_empty());
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        host.store
            .with_mut(|store| {
                store.fail_put_at = Some(store.next + 2);
                Ok(())
            })
            .unwrap();
        let failed = runtime.block_on(host.dispatch(
            Command::NodeUpdate,
            request(
                Command::NodeUpdate,
                serde_json::json!({
                    "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                    "wireguardCredentials": {
                        "privateKey": "03".repeat(32),
                        "presharedKeys": [{"publicKey": vec![4u8; 32], "value": "04".repeat(32)}]
                    }
                }),
                Some("4"),
            ),
        ));
        assert_eq!(failed["error"]["code"], "secret_unavailable");
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 4);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["value"], private_key);
    }

    #[test]
    fn masque_details_and_edits_preserve_authentication_references() {
        let previous = core_ir::ProtocolOptions::Masque(core_ir::MasqueOptions {
            congestion_control: core_ir::CongestionControl::Cubic,
            authentication: core_ir::MasqueAuthentication::Basic {
                user: core_ir::SecretRef::from_stored(71),
                pass: core_ir::SecretRef::from_stored(72),
            },
            remote_dns: vec!["192.0.2.1".parse().unwrap()],
        });
        let mut dto = serde_json::to_value(node_protocol_to_dto(&previous)).unwrap();
        assert_eq!(dto["remoteDns"][0], "192.0.2.1");
        assert_eq!(dto["hasBasicAuthentication"], true);
        assert!(!dto.to_string().contains("71"));
        assert!(!dto.to_string().contains("72"));
        dto["congestionControl"] = serde_json::json!("bbr");
        dto["remoteDns"] = serde_json::json!(["2001:db8::1"]);
        let updated =
            node_protocol_from_dto(serde_json::from_value(dto.clone()).unwrap(), &previous)
                .ok()
                .unwrap();
        let core_ir::ProtocolOptions::Masque(updated) = updated else {
            panic!("expected MASQUE options");
        };
        assert!(updated.congestion_control == core_ir::CongestionControl::Bbr);
        assert!(updated.remote_dns == vec!["2001:db8::1".parse::<std::net::IpAddr>().unwrap()]);
        assert!(matches!(
            updated.authentication,
            core_ir::MasqueAuthentication::Basic { user, pass }
                if user.stored() == 71 && pass.stored() == 72
        ));
        dto["hasBasicAuthentication"] = serde_json::json!(false);
        assert!(matches!(
            node_protocol_from_dto(serde_json::from_value(dto.clone()).unwrap(), &previous),
            Err(ErrorCode::InvalidInput)
        ));
        dto["hasBasicAuthentication"] = serde_json::json!(true);
        dto["remoteDns"] = serde_json::json!(["not-an-ip"]);
        assert!(matches!(
            node_protocol_from_dto(serde_json::from_value(dto).unwrap(), &previous),
            Err(ErrorCode::InvalidInput)
        ));
    }

    #[test]
    fn masque_reveals_only_the_requested_nodes_basic_credentials() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let (user, pass) = host
            .store
            .with_mut(|store| {
                Ok((
                    store.put(b"fixture-user").unwrap(),
                    store.put(b"fixture-pass").unwrap(),
                ))
            })
            .unwrap();
        let mut snapshot = host.snapshot.as_snapshot().clone();
        let node = &mut snapshot.nodes[0];
        node.protocol = core_ir::Protocol::Masque;
        node.options = core_ir::ProtocolOptions::Masque(core_ir::MasqueOptions {
            congestion_control: core_ir::CongestionControl::Bbr,
            authentication: core_ir::MasqueAuthentication::Basic { user, pass },
            remote_dns: Vec::new(),
        });
        node.link.transport = core_ir::Transport::Native;
        node.link.transport_options = core_ir::TransportOptions::Native;
        node.fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: node.protocol,
            address: node.endpoint.address(),
            port: node.endpoint.port().get(),
            credential_id: node.credential_id.as_bytes(),
            transport: node.link.transport,
            security: node.link.security,
            sni: node.link.sni.as_deref(),
            path_or_service_name: node.link.path_or_service_name.as_deref(),
        })
        .ok()
        .unwrap();
        let id = node.id.0.to_string();
        host.snapshot = core_ir::validate_snapshot(snapshot).ok().unwrap();
        host.drain_events();
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["username"], "fixture-user");
        assert_eq!(revealed["value"]["value"], "fixture-pass");
        assert!(host.cache.is_empty());
        assert!(host.drain_events().is_empty());
        let invalid = runtime.block_on(host.dispatch(
            Command::NodeUpdate,
            request(
                Command::NodeUpdate,
                serde_json::json!({
                    "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                    "masqueCredentials": {"username": "bad:user", "password": "replacement"}
                }),
                Some("2"),
            ),
        ));
        assert_eq!(invalid["error"]["code"], "invalid_input");
        let result = runtime.block_on(host.dispatch(Command::NodeUpdate, request(
            Command::NodeUpdate,
            serde_json::json!({
                "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                "masqueCredentials": {"username": "fixture-new-user", "password": "fixture-new-pass"}
            }), Some("2"))));
        assert_eq!(result["ok"], true, "{result}");
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["username"], "fixture-new-user");
        host.store
            .with_mut(|store| {
                store.fail_put_at = None;
                Ok(())
            })
            .unwrap();
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.scheduler.core_mut().fail_reload = true;
        let failed = runtime.block_on(host.dispatch(Command::NodeUpdate, request(
            Command::NodeUpdate,
            serde_json::json!({
                "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                "masqueCredentials": {"username": "fixture-failed-user", "password": "fixture-failed-pass"}
            }), Some("3"))));
        assert_eq!(failed["error"]["code"], "deadline_unknown");
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["username"], "fixture-new-user");
        assert_eq!(revealed["value"]["value"], "fixture-new-pass");
        assert!(host.cache.is_empty());
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        host.store
            .with_mut(|store| {
                store.fail_put_at = Some(store.next + 2);
                Ok(())
            })
            .unwrap();
        let failed = runtime.block_on(host.dispatch(Command::NodeUpdate, request(
            Command::NodeUpdate,
            serde_json::json!({
                "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
                "masqueCredentials": {"username": "fixture-third-user", "password": "fixture-third-pass"}
            }), Some("3"))));
        assert_eq!(failed["error"]["code"], "secret_unavailable");
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        let revealed = runtime.block_on(host.dispatch(
            Command::NodeCredentialsReveal,
            request(
                Command::NodeCredentialsReveal,
                serde_json::json!({"id": id}),
                None,
            ),
        ));
        assert_eq!(revealed["value"]["username"], "fixture-new-user");
    }

    #[derive(Default)]
    struct MemoryStore {
        next: u64,
        identity_key: Vec<u8>,
        entries: BTreeMap<u64, Vec<u8>>,
        staged: BTreeSet<u64>,
        version: u64,
        versions: BTreeMap<u64, BTreeMap<u64, Vec<u8>>>,
        fail_cleanup: bool,
        fail_commit: bool,
        fail_restore: bool,
        fail_put_at: Option<u64>,
    }

    impl plugin_sdk::SecretStore for MemoryStore {
        type Error = ();

        fn put(&mut self, value: &[u8]) -> Result<core_ir::SecretRef, Self::Error> {
            if self.fail_put_at == Some(self.next + 1) {
                return Err(());
            }
            self.next += 1;
            self.entries.insert(self.next, value.to_vec());
            self.staged.insert(self.next);
            Ok(core_ir::SecretRef::from_stored(self.next))
        }

        fn with_secret<T>(
            &self,
            id: core_ir::SecretRef,
            callback: impl FnOnce(&[u8]) -> T,
        ) -> Result<T, Self::Error> {
            self.entries
                .get(&id.stored())
                .map(|value| callback(value))
                .ok_or(())
        }
    }

    impl StagingSecretStore for MemoryStore {
        fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
            let mut hasher = Sha256::new();
            hasher.update(&self.identity_key);
            hasher.update(value);
            let digest = hasher.finalize();
            Ok(CredentialId::from_bytes(
                digest[..32].try_into().map_err(|_| ())?,
            ))
        }

        fn delete_staged(&mut self, id: core_ir::SecretRef) -> Result<(), Self::Error> {
            if self.fail_cleanup {
                return Err(());
            }
            self.staged.remove(&id.stored());
            self.entries.remove(&id.stored());
            Ok(())
        }
    }

    impl CoordinatedStore for MemoryStore {
        fn commit_staged_version(&mut self) -> Result<VaultVersion, Self::Error> {
            if self.fail_commit {
                return Err(());
            }
            self.version += 1;
            self.staged.clear();
            self.versions.insert(self.version, self.entries.clone());
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&self.version.to_be_bytes());
            Ok(VaultVersion::from_bytes(bytes))
        }

        fn restore_version(&mut self, version: VaultVersion) -> Result<(), Self::Error> {
            if self.fail_restore {
                return Err(());
            }
            let bytes = version.as_bytes();
            if bytes[8..].iter().any(|byte| *byte != 0) {
                return Err(());
            }
            let id = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| ())?);
            self.entries = self.versions.get(&id).ok_or(())?.clone();
            self.staged.clear();
            Ok(())
        }
    }

    #[test]
    fn coordinated_store_restores_committed_version_and_discards_staging() {
        let mut store = SharedSecretStore::new(MemoryStore::default());
        let old = store.put(b"fixture-old").ok().unwrap();
        let version = store.commit_staged_version().ok().unwrap();
        let newer = store.put(b"fixture-new").ok().unwrap();
        assert!(store.commit_staged_version().is_ok());
        let staged = store.put(b"fixture-staged").ok().unwrap();

        assert!(
            store
                .restore_version(VaultVersion::from_bytes([0; 16]))
                .is_err()
        );
        assert_eq!(
            store
                .with_secret(staged, |value| value.to_vec())
                .ok()
                .unwrap(),
            b"fixture-staged"
        );
        assert!(store.restore_version(version).is_ok());
        assert_eq!(
            store.with_secret(old, |value| value.to_vec()).ok().unwrap(),
            b"fixture-old"
        );
        assert!(store.with_secret(newer, |_| ()).is_err());
        assert!(store.with_secret(staged, |_| ()).is_err());
    }

    #[derive(Default)]
    struct FakeCore {
        stamp: Option<VersionStamp>,
        targets: BTreeMap<GroupId, Target>,
        members: BTreeMap<GroupId, Vec<NodeId>>,
        routes: Vec<NodeId>,
        traffic: Vec<plugin_xray::OutboundTrafficCounter>,
        fail_reload: bool,
        fail_start: bool,
        fail_start_once: bool,
        dns_target: Option<Action>,
        configured_inbounds: Vec<plugin_xray::config::InboundSpec>,
        configured_options: Option<plugin_xray::config::InboundOptions>,
        configured_defaults: Option<plugin_xray::config::OutboundDefaults>,
        configured_allow_lan: bool,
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
            if self.fail_start_once {
                self.fail_start_once = false;
                return Err(CoreError::Unavailable);
            }
            if self.fail_start {
                return Err(CoreError::Unavailable);
            }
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
            if let Some(target) = plan.dns_target() {
                self.dns_target = target;
            }
            if self.fail_reload {
                return Err(CoreError::DeadlineUnknown);
            }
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
        fn set_dns_target(&mut self, target: Option<Action>) {
            self.dns_target = target;
        }

        fn configure_inbounds(
            &mut self,
            inbounds: Vec<plugin_xray::config::InboundSpec>,
            allow_lan: bool,
            options: plugin_xray::config::InboundOptions,
            outbound_defaults: plugin_xray::config::OutboundDefaults,
        ) -> Result<(), CoreError> {
            if self.stamp.is_some() {
                return Err(CoreError::Unavailable);
            }
            self.configured_inbounds = inbounds;
            self.configured_allow_lan = allow_lan;
            self.configured_options = Some(options);
            self.configured_defaults = Some(outbound_defaults);
            Ok(())
        }

        fn current_stamp(&self) -> Option<VersionStamp> {
            self.stamp
                .as_ref()
                .map(|stamp| fake_stamp(stamp.config_revision))
        }

        async fn outbound_traffic(
            &mut self,
        ) -> Result<Vec<plugin_xray::OutboundTrafficCounter>, CoreError> {
            Ok(self.traffic.clone())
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

    #[test]
    fn subscription_fetch_errors_are_distinct_and_contextual() {
        assert!(
            subscription_fetch_error(engine_scheduler::FetchError::Timeout)
                == ErrorCode::DeadlineUnknown
        );
        assert!(
            subscription_fetch_error(engine_scheduler::FetchError::Tls)
                == ErrorCode::PreflightFailed
        );
        assert!(
            subscription_fetch_error(engine_scheduler::FetchError::Io)
                == ErrorCode::CoreUnavailable
        );
        assert!(
            subscription_fetch_error(engine_scheduler::FetchError::InvalidUrl)
                == ErrorCode::InvalidInput
        );
        let mut host = host(true);
        let original = request(
            Command::SubscriptionRefresh,
            serde_json::json!({"id": "fixture"}),
            Some("1"),
        );
        let completion = SubscriptionDownloadCompletion {
            original,
            revision: 1,
            action: SubscriptionDownloadAction::Refresh {
                id: "fixture".into(),
            },
            command: Command::SubscriptionRefresh,
        };
        let reply = host.complete_subscription_error(completion, ErrorCode::DeadlineUnknown);
        assert_eq!(reply["error"]["code"], "deadline_unknown");
        assert_eq!(reply["error"]["field"], "subscriptionFetch");
    }

    #[test]
    fn subscription_fetch_mode_requires_own_ready_proxy() {
        let mut host = host(true);
        host.state.subscriptions.push(PersistedSubscription {
            id: "fixture".into(),
            label: "fixture".into(),
            enabled: true,
            interval_seconds: 0,
            fetch_mode: SubscriptionFetchMode::Proxy,
            remark_filter: String::new(),
            filter_mode: SubscriptionFilterMode::Exclude,
            sort_order: 0,
            memo: String::new(),
            user_agent: None,
            custom_headers: Vec::new(),
            clear_removed_nodes: true,
            last_refresh_at: None,
            last_refresh_epoch_ms: None,
            node_count: 0,
            node_ids: Vec::new(),
            url_ref: None,
            url: Some("https://fixture.invalid/sub".into()),
        });
        let refresh = request(
            Command::SubscriptionRefresh,
            serde_json::json!({"id": "fixture"}),
            Some("1"),
        );
        let denied = match host
            .prepare_subscription_download(Command::SubscriptionRefresh, refresh.clone())
        {
            Err(error) => error,
            Ok(_) => panic!("proxy must require a running core"),
        };
        assert_eq!(denied["error"]["code"], "core_unavailable");
        host.state.subscriptions[0].fetch_mode = SubscriptionFetchMode::Auto;
        let (_, pending) = host
            .prepare_subscription_download(Command::SubscriptionRefresh, refresh.clone())
            .ok()
            .unwrap();
        assert!(matches!(
            pending.unwrap().route,
            SubscriptionFetchRoute::Direct
        ));
        host.scheduler.core_mut().stamp = Some(fake_stamp(1));
        host.status = HostStatus::Ready;
        let (_, pending) = host
            .prepare_subscription_download(Command::SubscriptionRefresh, refresh.clone())
            .ok()
            .unwrap();
        assert!(matches!(
            pending.unwrap().route,
            SubscriptionFetchRoute::AutoProxy(DEFAULT_SOCKS_PORT)
        ));
        host.state.subscriptions[0].fetch_mode = SubscriptionFetchMode::Proxy;
        let (_, pending) = host
            .prepare_subscription_download(Command::SubscriptionRefresh, refresh.clone())
            .ok()
            .unwrap();
        assert!(matches!(
            pending.unwrap().route,
            SubscriptionFetchRoute::Proxy(DEFAULT_SOCKS_PORT)
        ));
        host.config.socks_port = 10808;
        assert!(
            host.prepare_subscription_download(Command::SubscriptionRefresh, refresh)
                .is_err()
        );
    }

    #[test]
    fn subscription_group_saves_without_network_and_allows_local_group() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let create = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "local", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "proxy", "remarkFilter": "HK|US", "filterMode": "include",
                "sortOrder": 8, "memo": "fixture memo", "userAgent": "fixture-agent",
                "customHeaders": [{"name": "X-Token", "value": "fixture-token"}]
            }),
            Some("1"),
        );
        assert_eq!(
            runtime.block_on(host.dispatch(Command::SubscriptionUpsert, create))["ok"],
            true
        );
        let list = request(Command::SubscriptionsList, serde_json::json!({}), None);
        assert_eq!(
            runtime.block_on(host.dispatch(Command::SubscriptionsList, list))["ok"],
            true
        );
        assert!(host.cache.is_empty());
        let stored = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(stored.subscriptions.len(), 1);
        assert_eq!(stored.subscriptions[0].url.as_deref(), Some(""));
        assert_eq!(stored.subscriptions[0].interval_seconds, 0);
        assert_eq!(stored.subscriptions[0].remark_filter, "HK|US");
        assert_eq!(stored.subscriptions[0].sort_order, 8);
        assert_eq!(stored.subscriptions[0].memo, "fixture memo");
        assert_eq!(
            stored.subscriptions[0].custom_headers[0].value.as_str(),
            "fixture-token"
        );
        assert!(host.drain_events().iter().all(|event| {
            !serde_json::to_string(event)
                .unwrap()
                .contains("fixture-token")
        }));
        assert!(matches!(
            stored.subscriptions[0].filter_mode,
            SubscriptionFilterMode::Include
        ));
        assert!(matches!(
            stored.subscriptions[0].fetch_mode,
            SubscriptionFetchMode::Proxy
        ));
        let id = stored.subscriptions[0].id.clone();
        let refresh = request(
            Command::SubscriptionRefresh,
            serde_json::json!({"id": id}),
            Some("2"),
        );
        assert!(
            host.prepare_subscription_download(Command::SubscriptionRefresh, refresh)
                .is_err()
        );
        let update = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": id, "label": "remote", "url": "https://fixture.invalid/sub", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "auto"
            }),
            Some("2"),
        );
        assert!(runtime.block_on(host.subscription_upsert(update)).is_ok());
        assert_eq!(host.state.subscriptions[0].remark_filter, "HK|US");
        assert_eq!(host.state.subscriptions[0].memo, "fixture memo");
        assert_eq!(
            host.state.subscriptions[0].custom_headers[0].value.as_str(),
            "fixture-token"
        );
        assert_eq!(
            host.state.subscriptions[0].url.as_deref(),
            Some("https://fixture.invalid/sub")
        );
        let invalid = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": id, "label": "remote", "url": "file:///fixture", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct"
            }),
            Some("3"),
        );
        assert!(matches!(
            runtime.block_on(host.subscription_upsert(invalid)),
            Err(ErrorCode::InvalidInput)
        ));
        let invalid_filter = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": id, "label": "remote", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct", "remarkFilter": "(a+)+"
            }),
            Some("3"),
        );
        assert!(matches!(
            runtime.block_on(host.subscription_upsert(invalid_filter)),
            Err(ErrorCode::InvalidInput)
        ));
        let invalid_header = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": id, "label": "remote", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct",
                "customHeaders": [{"name": "Host", "value": "fixture"}]
            }),
            Some("3"),
        );
        assert!(matches!(
            runtime.block_on(host.subscription_upsert(invalid_header)),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.state.config_revision, 3);
        let earlier = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "earlier", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct", "sortOrder": -1
            }),
            Some("3"),
        );
        assert!(runtime.block_on(host.subscription_upsert(earlier)).is_ok());
        let list = request(Command::SubscriptionsList, serde_json::json!({}), None);
        let listed = runtime
            .block_on(host.subscriptions_list(list))
            .ok()
            .unwrap();
        assert_eq!(listed["value"]["items"][0]["label"], "earlier");
        assert_eq!(listed["value"]["items"][1]["label"], "remote");
        let earlier_id = host
            .state
            .subscriptions
            .iter()
            .find(|item| item.label == "earlier")
            .unwrap()
            .id
            .clone();
        assign_subscription_nodes(&mut host.state, &id, &[11, 12, 12]);
        assign_subscription_nodes(&mut host.state, &earlier_id, &[12, 13]);
        let remote = host
            .state
            .subscriptions
            .iter()
            .find(|item| item.id == id)
            .unwrap();
        let earlier = host
            .state
            .subscriptions
            .iter()
            .find(|item| item.id == earlier_id)
            .unwrap();
        assert_eq!(remote.node_ids, [11, 12]);
        assert_eq!(earlier.node_ids, [13]);
    }

    #[test]
    fn subscription_schedule_only_runs_enabled_remote_periodic_groups() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (index, (url, enabled, interval)) in [
            ("https://fixture.invalid/sub", true, 5),
            ("https://fixture.invalid/manual", true, 0),
            ("", true, 1),
            ("https://fixture.invalid/disabled", false, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let create = request(
                Command::SubscriptionUpsert,
                serde_json::json!({
                    "id": null, "label": format!("fixture-{index}"), "url": url,
                    "enabled": enabled, "intervalSeconds": interval, "fetchMode": "direct"
                }),
                Some(&(1 + index).to_string()),
            );
            assert!(runtime.block_on(host.subscription_upsert(create)).is_ok());
        }
        let start = Instant::now();
        assert!(
            host.scheduled_subscription_download(start)
                .ok()
                .unwrap()
                .is_none()
        );
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(4))
                .ok()
                .unwrap()
                .is_none()
        );
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(5))
                .ok()
                .unwrap()
                .is_some()
        );
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(5))
                .ok()
                .unwrap()
                .is_none()
        );
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(10))
                .ok()
                .unwrap()
                .is_some()
        );
        host.state.subscriptions[0].enabled = false;
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(20))
                .ok()
                .unwrap()
                .is_none()
        );
        host.state.subscriptions[0].enabled = true;
        host.state.subscriptions[0].last_refresh_epoch_ms =
            Some(unix_millis().ok().unwrap() - 10_000);
        assert!(
            host.scheduled_subscription_download(start + Duration::from_secs(21))
                .ok()
                .unwrap()
                .is_some()
        );
        host.record_scheduled_subscription_failure(&serde_json::json!({
            "error": { "code": "unrecognized", "detail": "fixture-sensitive" }
        }));
        let last = serde_json::to_string(host.runtime_logs.back().unwrap()).unwrap();
        assert!(last.contains("internal_error"));
        assert!(!last.contains("fixture-sensitive"));
    }

    #[test]
    fn scheduled_refresh_applies_saved_headers_and_filter() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, 10808);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                let count = stream.read(&mut buffer).unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(
                request
                    .windows(b"fixture-token".len())
                    .any(|part| part == b"fixture-token")
            );
            let body =
                b"vless://fixture-a@a.invalid:443#keep\nvless://fixture-b@b.invalid:443#skip";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(body).unwrap();
        });
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let create = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "fixture", "url": format!("http://127.0.0.1:{port}/fixture"),
                "enabled": true, "intervalSeconds": 1, "fetchMode": "direct",
                "remarkFilter": "keep", "filterMode": "include",
                "customHeaders": [{"name": "X-Token", "value": "fixture-token"}]
            }),
            Some("1"),
        );
        assert!(runtime.block_on(host.subscription_upsert(create)).is_ok());
        let start = Instant::now();
        assert!(
            host.scheduled_subscription_download(start)
                .ok()
                .unwrap()
                .is_none()
        );
        let pending = host
            .scheduled_subscription_download(start + Duration::from_secs(1))
            .ok()
            .unwrap()
            .unwrap();
        let downloaded = runtime.block_on(pending.download()).ok().unwrap();
        let reply = runtime.block_on(host.complete_subscription_download(downloaded));
        assert_eq!(reply["value"]["importedCount"], 1);
        assert_eq!(reply["value"]["skippedCount"], 1);
        assert_eq!(host.state.subscriptions[0].node_count, 1);
        assert!(host.state.subscriptions[0].last_refresh_epoch_ms.is_some());
        assert!(host.drain_events().iter().all(|event| {
            !serde_json::to_string(event)
                .unwrap()
                .contains("fixture-token")
        }));
        server.join().unwrap();
    }

    #[test]
    fn auto_subscription_fetch_falls_back_to_direct_once() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let direct = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let direct_port = direct.local_addr().unwrap().port();
        assert_ne!(direct_port, 10808);
        let unused = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let proxy_port = unused.local_addr().unwrap().port();
        assert_ne!(proxy_port, 10808);
        drop(unused);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = direct.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let body = runtime
            .block_on(fetch_subscription_body(
                Zeroizing::new(format!("http://127.0.0.1:{direct_port}/fixture")),
                SubscriptionFetchRoute::AutoProxy(proxy_port),
                None,
                Vec::new(),
            ))
            .ok()
            .unwrap();
        assert_eq!(&body[..], b"ok");
        server.join().unwrap();
    }

    #[test]
    fn auto_subscription_fetch_uses_successful_proxy_without_direct_connection() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let direct = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let direct_port = direct.local_addr().unwrap().port();
        assert_ne!(direct_port, 10808);
        direct.set_nonblocking(true).unwrap();
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        assert_ne!(proxy_port, 10808);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = proxy.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut hello = [0; 2];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello[0], 5);
            let mut methods = vec![0; hello[1] as usize];
            stream.read_exact(&mut methods).unwrap();
            stream.write_all(&[5, 0]).unwrap();
            let mut header = [0; 4];
            stream.read_exact(&mut header).unwrap();
            let address_len = match header[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut length = [0];
                    stream.read_exact(&mut length).unwrap();
                    length[0] as usize
                }
                _ => panic!("invalid SOCKS address type"),
            };
            let mut address = vec![0; address_len + 2];
            stream.read_exact(&mut address).unwrap();
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let body = runtime
            .block_on(fetch_subscription_body(
                Zeroizing::new(format!("http://127.0.0.1:{direct_port}/fixture")),
                SubscriptionFetchRoute::AutoProxy(proxy_port),
                None,
                Vec::new(),
            ))
            .ok()
            .unwrap();
        assert_eq!(&body[..], b"ok");
        server.join().unwrap();
        assert!(
            matches!(direct.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    fn host(confirm: bool) -> TestHost {
        let root = std::env::temp_dir().join(format!(
            "pc14a-host-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        host_in(confirm, root)
    }

    fn host_in(confirm: bool, root: PathBuf) -> TestHost {
        let config = HostConfig {
            paths: HostPaths::new(root),
            core_path: PathBuf::new(),
            probe_url: "https://probe.invalid/204".to_owned(),
            socks_port: DEFAULT_SOCKS_PORT,
            probe_port: DEFAULT_PROBE_PORT,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            proxy_enabled: true,
            connection_relay: false,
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
            schema_version: 2,
            config_revision: 1,
            snapshot: "fixture".to_owned(),
            vault_version: "00".repeat(16),
            probe_username_ref: 1,
            probe_password_ref: 2,
            connection_mode: ConnectionMode::LocalProxy,
            probe_url: config.probe_url.clone(),
            health_settings: Default::default(),
            core_settings: plugin_sdk::public_dto::CoreSettingsDto::default(),
            legacy_core_settings_missing: false,
            lan_username_ref: None,
            lan_password_ref: None,
            tun_settings: Default::default(),
            active_proxy_target: None,
            default_proxy_rule_id: None,
            proxy_rule_ids: Vec::new(),
            routing_rulesets: None,
            subscriptions: Vec::new(),
            proxy_recovery: None,
            proxy_transition: None,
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
    fn health_settings_validate_before_narrowing_and_persist() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut payload = serde_json::json!({
            "intervalMs": 5000,
            "timeoutMs": 500,
            "concurrency": 1,
            "failuresToIsolate": 257,
            "successesToRecover": 1
        });
        let invalid = request(Command::HealthSettingsSet, payload.clone(), Some("1"));
        assert!(matches!(
            runtime.block_on(host.health_settings_set(invalid)),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.probe_interval(), Duration::from_secs(30));
        payload["failuresToIsolate"] = serde_json::json!(1);
        let valid = request(Command::HealthSettingsSet, payload, Some("1"));
        assert!(runtime.block_on(host.health_settings_set(valid)).is_ok());
        assert_eq!(host.probe_interval(), Duration::from_secs(5));
        let stored = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        let policy = stored.health_settings.policy().ok().unwrap();
        assert_eq!(policy.period, Duration::from_secs(5));
        assert_eq!(policy.timeout, Duration::from_millis(500));
        assert_eq!(policy.failures_to_unhealthy, 1);
        assert_eq!(policy.successes_to_healthy, 1);
    }

    #[test]
    fn tun_settings_validate_persist_and_restore() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut payload = serde_json::json!({
            "autoRoute": true, "strictRoute": true, "stack": "mixed", "mtu": 1400,
            "enableIpv6": true, "routeExcludeCidrs": ["192.0.2.0/24", "2001:db8::/32"],
            "ipv4Cidr": "198.18.0.1/30", "ipv6Cidr": "2001:db8::1/64"
        });
        let valid = request(Command::TunSettingsSet, payload.clone(), Some("1"));
        assert!(runtime.block_on(host.tun_settings_set(valid)).is_ok());
        let stored = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(stored.tun_settings.mtu, 1400);
        assert_eq!(stored.tun_settings.route_exclude_cidrs.len(), 2);
        let reply = runtime
            .block_on(host.tun_settings_get(request(
                Command::TunSettingsGet,
                serde_json::json!({}),
                None,
            )))
            .ok()
            .unwrap();
        assert_eq!(reply["value"], payload);
        payload["ipv4Cidr"] = serde_json::json!("2001:db8::1/64");
        let invalid = request(Command::TunSettingsSet, payload, Some("1"));
        assert!(matches!(
            runtime.block_on(host.tun_settings_set(invalid)),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.state.tun_settings.mtu, 1400);
        let mut bad_mtu = host.state.tun_settings.clone();
        bad_mtu.mtu = 1279;
        assert!(validate_tun_settings(&bad_mtu).is_err());
        let mut bad_route = host.state.tun_settings.clone();
        bad_route.route_exclude_cidrs = vec!["192.0.2.0/33".into()];
        assert!(validate_tun_settings(&bad_route).is_err());
        bad_route.route_exclude_cidrs = vec!["192.0.2.0/24".into(); 257];
        assert!(validate_tun_settings(&bad_route).is_err());
        let mut old = serde_json::to_value(&host.state).unwrap();
        old.as_object_mut().unwrap().remove("tunSettings");
        let restored = crate::persistence::decode_pointer(&serde_json::to_vec(&old).unwrap())
            .ok()
            .unwrap();
        assert_eq!(restored.tun_settings.mtu, 1500);
    }

    #[test]
    fn legacy_pointer_defaults_health_settings_and_rejects_invalid_settings() {
        let host = host(true);
        let mut pointer = serde_json::to_value(&host.state).unwrap();
        pointer["schemaVersion"] = serde_json::json!(1);
        pointer.as_object_mut().unwrap().remove("healthSettings");
        let old = crate::persistence::decode_pointer(&serde_json::to_vec(&pointer).unwrap())
            .ok()
            .unwrap();
        assert_eq!(
            old.health_settings.policy().ok().unwrap().period,
            Duration::from_secs(30)
        );
        pointer["healthSettings"] = serde_json::json!({
            "intervalMs": 5000,
            "timeoutMs": 5000,
            "concurrency": 1,
            "failuresToIsolate": 1,
            "successesToRecover": 1
        });
        assert!(
            crate::persistence::decode_pointer(&serde_json::to_vec(&pointer).unwrap()).is_err()
        );
    }

    #[test]
    fn legacy_pointer_preserves_configured_port_but_current_settings_win() {
        let host = host(true);
        let mut pointer = serde_json::to_value(&host.state).unwrap();
        pointer.as_object_mut().unwrap().remove("coreSettings");
        let bytes = serde_json::to_vec(&pointer).unwrap();
        let mut legacy = crate::persistence::decode_pointer(&bytes).ok().unwrap();
        assert!(legacy.legacy_core_settings_missing);
        assert!(crate::persistence::apply_legacy_core_port(&mut legacy, 10808).is_err());
        assert!(crate::persistence::apply_legacy_core_port(&mut legacy, 10991).is_ok());
        assert_eq!(legacy.core_settings.primary_port, 10991);
        let mut current =
            crate::persistence::decode_pointer(&serde_json::to_vec(&host.state).unwrap())
                .ok()
                .unwrap();
        assert!(crate::persistence::apply_legacy_core_port(&mut current, 10991).is_ok());
        assert_eq!(current.core_settings.primary_port, 10810);
    }

    #[test]
    fn legacy_pointer_and_snapshot_restore_reality_before_reencoding() {
        let host = host(true);
        let current = host.snapshot.as_snapshot().clone();
        let prepared = host
            .store
            .with_mut(|store| {
                prepare_import(
                    &current,
                    b"vless://secret@fixture.invalid:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome",
                    store,
                    BatchPolicy::Atomic,
                )
                .map_err(|_| "parse".to_owned())
            })
            .ok()
            .unwrap();
        let snapshot = prepared.change().snapshot();
        let mut state = host.state.clone();
        state.schema_version = 1;
        state.config_revision = snapshot.as_snapshot().revision.get();
        state.snapshot = write_snapshot(
            &host.config.paths,
            state.config_revision,
            &snapshot.to_stored().encode().unwrap(),
        )
        .ok()
        .unwrap();
        let mut legacy_pointer = serde_json::to_value(state).unwrap();
        legacy_pointer
            .as_object_mut()
            .unwrap()
            .remove("healthSettings");
        std::fs::write(
            host.config.paths.root.join("state.pointer.json"),
            serde_json::to_vec(&legacy_pointer).unwrap(),
        )
        .unwrap();
        let state = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        let bytes = crate::persistence::read_snapshot(&host.config.paths, &state.snapshot)
            .ok()
            .unwrap();
        let mut restored = core_ir::StoredSnapshot::decode(&bytes)
            .unwrap()
            .restore()
            .unwrap();
        assert_eq!(restored.revision.get(), state.config_revision);
        let core_ir::SecurityOptions::Reality(options) =
            &mut restored.nodes[0].link.security_options
        else {
            panic!("expected REALITY options");
        };
        assert_eq!(options.fingerprint.as_deref(), Some("chrome"));
        assert!(options.mldsa65_verify.is_none());
        options.mldsa65_verify = Some("fixture-verifier".to_owned());
        let updated = core_ir::validate_snapshot(restored).unwrap();
        let bytes = updated.to_stored().encode().unwrap();
        let reread = core_ir::StoredSnapshot::decode(&bytes)
            .unwrap()
            .restore()
            .unwrap();
        let core_ir::SecurityOptions::Reality(options) = &reread.nodes[0].link.security_options
        else {
            panic!("expected REALITY options");
        };
        assert_eq!(options.mldsa65_verify.as_deref(), Some("fixture-verifier"));
    }

    #[test]
    fn subscription_v1_migration_keeps_pointer_and_vault_on_failure() {
        let host = host(true);
        let url_ref = host
            .store
            .with_mut(|store| {
                store
                    .put(b"https://fixture.invalid/sub")
                    .map_err(|_| "store".to_owned())
            })
            .unwrap();
        let mut state = host.state.clone();
        state.schema_version = 1;
        state.snapshot = write_snapshot(
            &host.config.paths,
            state.config_revision,
            &host.snapshot.to_stored().encode().unwrap(),
        )
        .ok()
        .unwrap();
        let subscription = PersistedSubscription {
            id: "fixture".to_owned(),
            label: "fixture".to_owned(),
            enabled: true,
            interval_seconds: 900,
            fetch_mode: SubscriptionFetchMode::Direct,
            remark_filter: String::new(),
            filter_mode: SubscriptionFilterMode::Exclude,
            sort_order: 0,
            memo: String::new(),
            user_agent: None,
            custom_headers: Vec::new(),
            clear_removed_nodes: true,
            last_refresh_at: None,
            last_refresh_epoch_ms: None,
            node_count: 0,
            node_ids: Vec::new(),
            url_ref: Some(url_ref.stored()),
            url: None,
        };
        state.subscriptions.push(subscription.clone());
        let mut missing = subscription;
        missing.id = "missing".to_owned();
        missing.url_ref = Some(u64::MAX);
        state.subscriptions.push(missing);
        write_pointer(&host.config.paths, &state).ok().unwrap();
        assert!(crate::persistence::migrate_v1(&host.config.paths, &state, &host.store).is_err());
        let unchanged = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(unchanged.schema_version, 1);
        assert_eq!(unchanged.subscriptions.len(), 2);
        assert!(host.store.with_secret(url_ref, |_| ()).is_ok());

        state.subscriptions.pop();
        write_pointer(&host.config.paths, &state).ok().unwrap();
        let migrated = crate::persistence::migrate_v1(&host.config.paths, &state, &host.store)
            .ok()
            .unwrap();
        assert_eq!(migrated.schema_version, 2);
        assert_eq!(
            migrated.subscriptions[0].url.as_deref(),
            Some("https://fixture.invalid/sub")
        );
        assert!(migrated.subscriptions[0].url_ref.is_none());
        let reread = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(reread.subscriptions[0].url, migrated.subscriptions[0].url);
        assert!(host.store.with_secret(url_ref, |_| ()).is_ok());
        let bytes = crate::persistence::read_snapshot(&host.config.paths, &reread.snapshot)
            .ok()
            .unwrap();
        assert_eq!(
            core_ir::StoredSnapshot::decode(&bytes)
                .unwrap()
                .restore()
                .unwrap()
                .revision
                .get(),
            state.config_revision
        );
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
    fn proxy_recovery_handles_both_ports_of_interrupted_transition() {
        for port in [10810, 10991] {
            let mut host = host(true);
            let previous = ProxySettings::default();
            host.state.proxy_recovery = Some(previous.clone());
            host.state.proxy_transition = Some(ProxyTransition {
                old_port: 10810,
                new_port: 10991,
            });
            host.config.socks_port = 10992;
            assert!(host.proxy.write(&ProxySettings::system_proxy(port)).is_ok());
            assert!(host.restore_owned_proxy().is_ok());
            assert!(host.proxy.read().is_ok_and(|value| value == previous));
            assert!(host.state.proxy_transition.is_none());
        }
    }

    #[test]
    fn proxy_recovery_accepts_already_restored_settings() {
        for transition in [
            None,
            Some(ProxyTransition {
                old_port: 10810,
                new_port: 10991,
            }),
        ] {
            let mut host = host(true);
            host.state.proxy_recovery = Some(ProxySettings::default());
            host.state.proxy_transition = transition;
            assert!(host.recover_proxy().is_ok());
            let stored = crate::persistence::load_pointer(&host.config.paths)
                .ok()
                .flatten()
                .unwrap();
            assert!(stored.proxy_recovery.is_none());
            assert!(stored.proxy_transition.is_none());
            assert!(
                host.proxy
                    .read()
                    .is_ok_and(|value| value == ProxySettings::default())
            );
        }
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

        let mut restart = request(
            Command::RuntimeRestartCore,
            serde_json::json!({}),
            Some("2"),
        );
        restart["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000098");
        let reply = runtime.block_on(host.dispatch(Command::RuntimeRestartCore, restart));
        assert_eq!(reply["error"]["code"], "revision_conflict");
        assert!(matches!(host.status, HostStatus::Ready));
        let mut restart = request(
            Command::RuntimeRestartCore,
            serde_json::json!({}),
            Some("1"),
        );
        restart["requestId"] = serde_json::json!("00000000-0000-4000-8000-000000000097");
        let reply = runtime.block_on(host.dispatch(Command::RuntimeRestartCore, restart));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        assert!(matches!(host.status, HostStatus::Ready));
        assert!(matches!(
            host.state.connection_mode,
            ConnectionMode::LocalProxy
        ));
        host.drain_events();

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
    fn runtime_log_ring_is_bounded_and_streams_typed_records() {
        let mut host = host(true);
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            8,
        ));
        host.log(RuntimeLogRecord::CoreStarted { socks_port: 10810 });
        assert!(
            host.drain_events()
                .iter()
                .any(|event| matches!(event.payload, EventPayload::RuntimeLog { .. }))
        );
        for count in 0..500 {
            host.log(RuntimeLogRecord::SubscriptionSummary {
                imported_count: count,
                skipped_count: 1,
            });
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reply = runtime
            .block_on(host.runtime_logs_snapshot(request(
                Command::RuntimeLogsSnapshot,
                serde_json::json!({}),
                None,
            )))
            .ok()
            .unwrap();
        let items = reply["value"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 500);
        assert_eq!(items[0]["record"]["kind"], "subscription_summary");
        assert_eq!(items[499]["record"]["importedCount"], 499);
        assert!(!reply.to_string().contains("fixture-secret"));
    }

    #[test]
    fn runtime_log_level_is_persisted_and_filters_records_and_events() {
        let mut host = host(true);
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            8,
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let settings = CoreSettingsDto {
            log_level: RuntimeLogLevel::Warning,
            ..Default::default()
        };
        assert!(
            runtime
                .block_on(host.core_settings_set(request(
                    Command::CoreSettingsSet,
                    serde_json::json!({"settings": settings}),
                    Some("1"),
                )))
                .is_ok()
        );
        host.drain_events();
        host.log(RuntimeLogRecord::CoreStopped);
        host.log(RuntimeLogRecord::SubscriptionFailed {
            reason: SubscriptionFailure::InternalError,
        });
        host.log(RuntimeLogRecord::CoreStartFailed);
        assert_eq!(host.runtime_logs.len(), 2);
        assert_eq!(
            host.drain_events()
                .iter()
                .filter(|event| matches!(event.payload, EventPayload::RuntimeLog { .. }))
                .count(),
            2
        );
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert!(persisted.core_settings.log_level == RuntimeLogLevel::Warning);
        host.state.core_settings.log_level = RuntimeLogLevel::None;
        host.log(RuntimeLogRecord::CoreStartFailed);
        assert_eq!(host.runtime_logs.len(), 2);
    }

    #[test]
    fn dns_settings_are_validated_persisted_and_reconfigured() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut settings = CoreSettingsDto::default();
        settings.dns.remote_servers = vec!["https://dns.example.invalid/dns-query".to_owned()];
        assert!(
            runtime
                .block_on(host.core_settings_set(request(
                    Command::CoreSettingsSet,
                    serde_json::json!({"settings": settings}),
                    Some("1"),
                )))
                .is_ok()
        );
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(
            persisted.core_settings.dns.remote_servers,
            ["https://dns.example.invalid/dns-query"]
        );
        assert_eq!(
            host.scheduler
                .core()
                .configured_defaults
                .as_ref()
                .unwrap()
                .dns
                .remote_servers,
            ["https://dns.example.invalid/dns-query"]
        );
        let mut invalid = persisted.core_settings;
        invalid.dns.remote_servers = vec!["tls://localhost:853".to_owned()];
        assert!(matches!(
            runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": invalid}),
                Some("2"),
            ))),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
    }

    #[test]
    fn log_commands_validate_envelopes_and_reject_unimplemented_actions() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for command in [
            Command::LogsQuery,
            Command::LogsStats,
            Command::LoggingSettingsGet,
            Command::LoggingSettingsSet,
            Command::LogsCleanup,
            Command::LogsExport,
        ] {
            let valid = request(
                command,
                serde_json::json!({}),
                command.requires_revision().then_some("1"),
            );
            let mut invalid = valid.clone();
            invalid["apiVersion"] = 2.into();
            invalid["requestId"] = valid["requestId"]
                .as_str()
                .unwrap()
                .replacen("00000000", "10000000", 1)
                .into();
            let reply = runtime.block_on(host.dispatch(command, invalid));
            assert_ne!(reply["error"]["code"], "unsupported_capability");
            let reply = runtime.block_on(host.dispatch(command, valid));
            assert_eq!(reply["error"]["code"], "unsupported_capability");
        }
        for payload in [
            serde_json::json!({"action": "cleanup_logs", "mode": "all_previous"}),
            serde_json::json!({"action": "export_logs"}),
        ] {
            let prepared =
                host.prepare_confirmation(request(Command::ConfirmationOpen, payload, None));
            let Err(reply) = prepared else {
                panic!("unexpected confirmation")
            };
            assert_eq!(reply["error"]["code"], "unsupported_capability");
        }
        assert!(host.confirmations.is_empty());
    }

    #[test]
    fn runtime_log_migrates_on_startup_when_file_logging_is_disabled() {
        let root = host(true).config.paths.root;
        let dir = HostPaths::new(&root).logs_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = dir.join("runtime.log");
        std::fs::write(
            &legacy,
            b"{\"timestamp\":\"old\",\"record\":{\"kind\":\"core_stopped\"}}\n",
        )
        .unwrap();
        let host = host_in(true, root);
        assert!(!host.state.core_settings.log_to_file);
        assert!(!legacy.exists());
        let slot = crate::log_store::first_slot(&dir, crate::log_store::Stream::Runtime);
        let content = std::fs::read_to_string(slot).unwrap();
        let mut lines = content.lines();
        let header: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(header["generation"], "1");
        assert!(lines.next().unwrap().contains("core_stopped"));
        assert!(lines.next().is_none());
        std::fs::remove_dir_all(&host.config.paths.root).unwrap();
    }

    #[test]
    fn runtime_log_file_is_bounded_and_reports_write_failure() {
        let mut host = host(true);
        std::fs::create_dir_all(&host.config.paths.root).unwrap();
        let path = crate::log_store::first_slot(
            &host.config.paths.logs_dir(),
            crate::log_store::Stream::Runtime,
        );
        host.state.core_settings.log_to_file = true;
        host.log(RuntimeLogRecord::SubscriptionSummary {
            imported_count: 2,
            skipped_count: 1,
        });
        let logged = std::fs::read_to_string(&path).unwrap();
        assert!(logged.contains("subscription_summary"));
        assert!(!logged.contains("fixture-secret"));

        let locked = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        locked.lock().unwrap();
        host.log(RuntimeLogRecord::CoreStopped);
        assert!(host.log_file_failed);
        drop(locked);
        host.log(RuntimeLogRecord::CoreStopped);
        assert!(!host.log_file_failed);
        host.runtime_logs.clear();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        host.log(RuntimeLogRecord::CoreStarted { socks_port: 10810 });
        host.log(RuntimeLogRecord::CoreStopped);
        assert_eq!(
            host.runtime_logs
                .iter()
                .filter(|item| matches!(item.record, RuntimeLogRecord::LogStorageFailed))
                .count(),
            1
        );
        std::fs::remove_dir(&path).unwrap();
        host.log(RuntimeLogRecord::CoreStopped);
        assert!(!host.log_file_failed);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(host.config.paths.logs_dir()).unwrap();
        std::fs::remove_dir(&host.config.paths.root).unwrap();
    }

    #[test]
    fn probe_logs_fixed_health_state_and_failure_count() {
        let mut host = host(true);
        let current = host.snapshot.as_snapshot().clone();
        let prepared = host
            .store
            .with_mut(|store| {
                prepare_import(
                    &current,
                    b"vless://fixture-secret@fixture.invalid:443#private-label",
                    store,
                    BatchPolicy::Atomic,
                )
                .map_err(|_| "parse".to_owned())
            })
            .ok()
            .unwrap();
        host.snapshot = prepared.change().snapshot().clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.runtime_set(request(
                    Command::RuntimeSet,
                    serde_json::json!({"action": "start", "mode": "local_proxy"}),
                    Some("2"),
                )))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(host.probe_start(request(
                    Command::ProbeStart,
                    serde_json::json!({"nodeIds": []}),
                    Some("2"),
                )))
                .is_ok()
        );
        let reply = runtime
            .block_on(host.runtime_logs_snapshot(request(
                Command::RuntimeLogsSnapshot,
                serde_json::json!({}),
                None,
            )))
            .ok()
            .unwrap();
        let records = reply["value"]["items"].as_array().unwrap();
        let health = records
            .iter()
            .find(|item| item["record"]["kind"] == "health")
            .unwrap();
        assert_eq!(health["record"]["consecutiveFailures"], 1);
        assert_eq!(health["record"]["latencyMs"], serde_json::Value::Null);
        assert!(!reply.to_string().contains("fixture-secret"));
        assert!(!reply.to_string().contains("private-label"));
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
    fn credential_reveal_is_single_node_and_never_cached_or_emitted() {
        let mut host = host(true);
        let current = host.snapshot.as_snapshot().clone();
        let prepared = host
            .store
            .with_mut(|store| {
                prepare_import(
                    &current,
                    b"vless://fixture-secret@fixture.invalid:443",
                    store,
                    BatchPolicy::Atomic,
                )
                .map_err(|_| "parse".to_owned())
            })
            .ok()
            .unwrap();
        host.snapshot = prepared.change().snapshot().clone();
        let node = &host.snapshot.as_snapshot().nodes[0];
        let id = node.id.0.to_string();
        let reference = node.credentials;
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            8,
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reveal = request(
            Command::NodeCredentialsReveal,
            serde_json::json!({"id": id}),
            None,
        );
        let first = runtime.block_on(host.dispatch(Command::NodeCredentialsReveal, reveal.clone()));
        assert_eq!(first["value"]["value"], "fixture-secret");
        assert!(host.cache.is_empty());
        assert!(host.drain_events().is_empty());
        let replace = request(
            Command::NodeCredentialsReplace,
            serde_json::json!({"nodeId": "999999", "value": "fixture-replacement"}),
            Some("2"),
        );
        let rejected = runtime.block_on(host.dispatch(Command::NodeCredentialsReplace, replace));
        assert_eq!(rejected["error"]["code"], "invalid_input");
        assert!(host.cache.is_empty());
        host.store
            .with_mut(|store| {
                store
                    .entries
                    .insert(reference.stored(), b"fixture-replacement".to_vec());
                Ok(())
            })
            .unwrap();
        let second = runtime.block_on(host.dispatch(Command::NodeCredentialsReveal, reveal));
        assert_eq!(second["value"]["value"], "fixture-replacement");
        assert!(host.cache.is_empty());
        assert!(host.drain_events().is_empty());
    }

    #[test]
    fn credential_replacement_does_not_stage_on_revision_overflow() {
        let mut host = host(true);
        let current = host.snapshot.as_snapshot().clone();
        let prepared = host
            .store
            .with_mut(|store| {
                prepare_import(
                    &current,
                    b"vless://fixture-secret@fixture.invalid:443",
                    store,
                    BatchPolicy::Atomic,
                )
                .map_err(|_| "parse".to_owned())
            })
            .ok()
            .unwrap();
        let mut snapshot = prepared.change().snapshot().as_snapshot().clone();
        let id = snapshot.nodes[0].id.0.to_string();
        snapshot.revision = std::num::NonZeroU64::new(u64::MAX).unwrap();
        host.snapshot = core_ir::validate_snapshot(snapshot).unwrap();
        let before = host.store.with_mut(|store| Ok(store.staged.len())).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let result = runtime.block_on(host.node_credentials_replace(request(
            Command::NodeCredentialsReplace,
            serde_json::json!({"nodeId": id, "value": "fixture-replacement"}),
            Some(&u64::MAX.to_string()),
        )));
        assert!(matches!(result, Err(ErrorCode::InvalidInput)));
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            before
        );
    }

    #[test]
    fn credential_replacement_commits_with_running_core() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        let id = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let result = runtime.block_on(host.node_credentials_replace(request(
            Command::NodeCredentialsReplace,
            serde_json::json!({"nodeId": id, "value": "fixture-replacement"}),
            Some("2"),
        )));
        assert!(result.is_ok());
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        let reference = host.snapshot.as_snapshot().nodes[0].credentials;
        assert!(
            host.store
                .with_mut(|store| {
                    store
                        .with_secret(reference, |value| value == b"fixture-replacement")
                        .map_err(|_| "secret".to_owned())
                })
                .unwrap()
        );
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
    }

    #[test]
    fn credential_replacement_conflict_does_not_stage_a_secret() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(
                    b"vless://fixture-one@same.invalid:443?flow=none&security=tls\n\
                      vless://fixture-two@same.invalid:443?flow=xtls-rprx-vision&security=tls"
                ))
                .is_ok()
        );
        let id = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let result = runtime.block_on(host.node_credentials_replace(request(
            Command::NodeCredentialsReplace,
            serde_json::json!({"nodeId": id, "value": "fixture-two"}),
            Some("2"),
        )));
        assert!(matches!(result, Err(ErrorCode::FingerprintConflict)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
    }

    #[test]
    fn node_detail_and_update_keep_credentials_private() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(runtime.block_on(host.apply_import_bytes(
            b"vless://fixture-secret@fixture.invalid:443?security=tls&sni=fixture.invalid#old"
        )).is_ok());
        let id = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let detail = runtime.block_on(host.dispatch(
            Command::NodeDetailGet,
            request(Command::NodeDetailGet, serde_json::json!({"id": id}), None),
        ));
        assert_eq!(detail["value"]["label"], "old");
        assert_eq!(detail["value"]["address"], "fixture.invalid");
        assert_eq!(detail["value"]["security"], "tls");
        assert_eq!(detail["value"]["hasCredentials"], true);
        assert!(!detail.to_string().contains("fixture-secret"));
        assert!(host.cache.is_empty());
        let edit = request(
            Command::NodeUpdate,
            serde_json::json!({
                "id": id, "label": "edited", "address": "edited.invalid",
                "port": 8443, "credentials": "fixture-replacement"
            }),
            Some("2"),
        );
        let result = runtime.block_on(host.dispatch(Command::NodeUpdate, edit));
        assert_eq!(result["ok"], true);
        assert!(!result.to_string().contains("fixture-replacement"));
        assert!(host.cache.is_empty());
        let node = &host.snapshot.as_snapshot().nodes[0];
        assert_eq!(node.display_name.as_str(), "edited");
        assert_eq!(node.endpoint.address(), "edited.invalid");
        assert_eq!(node.endpoint.port().get(), 8443);
        assert_eq!(node.link.sni.as_deref(), Some("fixture.invalid"));
        assert!(
            host.store
                .with_secret(node.credentials, |value| value == b"fixture-replacement")
                .ok()
                .unwrap()
        );
    }

    #[test]
    fn failed_node_update_restores_old_node_and_discards_new_credentials() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(
                    host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443#old")
                )
                .is_ok()
        );
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        let node = &host.snapshot.as_snapshot().nodes[0];
        let id = node.id.0.to_string();
        let original_secret = node.credentials;
        host.scheduler.core_mut().fail_reload = true;
        let result = runtime.block_on(host.node_update(request(
            Command::NodeUpdate,
            serde_json::json!({
                "id": id, "label": "edited", "address": "edited.invalid",
                "port": 8443, "credentials": "fixture-replacement"
            }),
            Some("2"),
        )));
        assert!(matches!(result, Err(ErrorCode::DeadlineUnknown)));
        let node = &host.snapshot.as_snapshot().nodes[0];
        assert_eq!(node.display_name.as_str(), "old");
        assert_eq!(node.endpoint.address(), "fixture.invalid");
        assert!(node.credentials == original_secret);
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
    }

    #[test]
    fn node_update_round_trips_reality_transport_and_nullable_fields() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(runtime.block_on(host.apply_import_bytes(
            b"vless://fixture-secret@fixture.invalid:443?security=tls&sni=fixture.invalid#old"
        )).is_ok());
        let id = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let payload = serde_json::json!({
            "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
            "protocolOptions": {"kind": "vless", "flow": "xtls-rprx-vision", "encryption": "none"},
            "sni": null, "pathOrServiceName": "/fixture",
            "transportOptions": {"kind": "websocket", "maxEarlyData": 7, "earlyDataHeader": "early-data"},
            "finalMask": [{
                "kind": "tcp_fragment", "packets": {"kind": "range", "from": "1", "to": "3"},
                "length": {"from": 20, "to": 40}, "delay": {"from": 1, "to": 2},
                "maxSplit": {"from": 2, "to": 5}
            }],
            "securityOptions": {
                "kind": "reality",
                "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "shortId": "1234", "spiderX": "/spider",
                "fingerprint": "chrome", "mldsa65Verify": "fixture-verifier"
            }
        });
        assert!(
            runtime
                .block_on(host.node_update(request(Command::NodeUpdate, payload, Some("2"))))
                .is_ok()
        );
        let detail = runtime
            .block_on(host.node_detail_get(request(
                Command::NodeDetailGet,
                serde_json::json!({"id": id}),
                None,
            )))
            .ok()
            .unwrap();
        assert_eq!(detail["value"]["sni"], serde_json::Value::Null);
        assert_eq!(
            detail["value"]["protocolOptions"]["flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(detail["value"]["finalMask"][0]["packets"]["to"], "3");
        assert_eq!(detail["value"]["pathOrServiceName"], "/fixture");
        assert_eq!(detail["value"]["transportOptions"]["maxEarlyData"], 7);
        assert_eq!(detail["value"]["securityOptions"]["shortId"], "1234");
        assert_eq!(
            detail["value"]["securityOptions"]["mldsa65Verify"],
            "fixture-verifier"
        );
        let invalid = serde_json::json!({
            "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
            "securityOptions": {
                "kind": "reality", "publicKey": "bad", "shortId": "1234",
                "spiderX": null, "fingerprint": null, "mldsa65Verify": null
            }
        });
        assert!(matches!(
            runtime.block_on(host.node_update(request(Command::NodeUpdate, invalid, Some("3")))),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
    }

    #[test]
    fn node_detail_does_not_expose_secret_mask_fields() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(
                    host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443#old")
                )
                .is_ok()
        );
        let mut candidate = host.snapshot.as_snapshot().clone();
        let id = candidate.nodes[0].id.0.to_string();
        candidate.nodes[0].link.final_mask = Some(vec![core_ir::FinalMaskOption::Header {
            name: "fixture".to_owned(),
            value: "fixture-mask-secret".to_owned(),
        }]);
        host.snapshot = core_ir::validate_snapshot(candidate).unwrap();
        let detail = runtime
            .block_on(host.node_detail_get(request(
                Command::NodeDetailGet,
                serde_json::json!({"id": id}),
                None,
            )))
            .ok()
            .unwrap();
        assert_eq!(detail["value"]["finalMask"][0]["kind"], "unsupported");
        assert!(!detail.to_string().contains("fixture-mask-secret"));
        let update = serde_json::json!({
            "id": id, "label": "edited", "address": "fixture.invalid", "port": 443,
            "finalMask": detail["value"]["finalMask"]
        });
        assert!(matches!(
            runtime.block_on(host.node_update(request(Command::NodeUpdate, update, Some("2")))),
            Err(ErrorCode::UnsupportedCapability)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
    }

    #[test]
    fn node_update_canonicalizes_uuid_and_requires_credential_for_protocol_change() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(
                    host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443#old")
                )
                .is_ok()
        );
        let id = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let unsupported_change = serde_json::json!({
            "id": id, "label": "old", "address": "fixture.invalid", "port": 443,
            "protocolOptions": { "kind": "trojan" }
        });
        assert!(matches!(
            runtime.block_on(host.node_update(request(
                Command::NodeUpdate,
                unsupported_change,
                Some("2")
            ))),
            Err(ErrorCode::InvalidInput)
        ));
        let uppercase = format!(
            "{}-{}-{}-{}-{}",
            "ABCDEFAB", "CDEF", "ABCD", "EFAB", "CDEFABCDEFAB"
        );
        let update = serde_json::json!({
            "id": id, "label": "old", "address": "fixture.invalid", "port": 443,
            "credentials": uppercase
        });
        assert!(
            runtime
                .block_on(host.node_update(request(Command::NodeUpdate, update, Some("2"))))
                .is_ok()
        );
        let node = &host.snapshot.as_snapshot().nodes[0];
        assert!(
            host.store
                .with_secret(node.credentials, |value| value
                    == uppercase.to_ascii_lowercase().as_bytes())
                .ok()
                .unwrap()
        );
    }

    #[test]
    fn lan_relay_keeps_core_listeners_private_without_changing_auth_or_probe() {
        use plugin_xray::config::{BuildContext, RuntimePlatform, build_startup_config};

        let mut host = host(true);
        let mut put = |value| host.store.put(value).ok().unwrap().stored();
        host.state.probe_username_ref = put(b"test-probe");
        host.state.probe_password_ref = put(b"test-probe-pass");
        host.state.lan_username_ref = Some(put(b"test-lan"));
        host.state.lan_password_ref = Some(put(b"test-lan-pass"));
        host.state.core_settings.allow_lan = true;
        host.state.core_settings.secondary_enabled = true;
        host.state.core_settings.lan_port_enabled = true;
        host.state.core_settings.lan_auth_enabled = true;

        let render = |host: &TestHost| {
            let (inbounds, inbound_options) = host
                .inbound_configuration(
                    &host.state.core_settings,
                    host.config.probe_port,
                    &host.state,
                )
                .ok()
                .unwrap();
            let context = BuildContext {
                platform: RuntimePlatform::Windows,
                allow_lan: true,
                inbounds,
                inbound_options,
                outbound_defaults: Default::default(),
                probe: None,
                geo_labels: Default::default(),
                scheduling: Default::default(),
            };
            build_startup_config(&host.snapshot, &context, &host.store).unwrap()["inbounds"].clone()
        };
        let public = render(&host);
        host.attach_connection_relay(ConnectionRelay::new(None));
        let private = render(&host);
        assert_eq!(public.as_array().unwrap().len(), 4);
        assert_eq!(private.as_array().unwrap().len(), 4);
        for (external, internal) in public
            .as_array()
            .unwrap()
            .iter()
            .zip(private.as_array().unwrap())
        {
            assert_eq!(internal["tag"], external["tag"]);
            assert_eq!(internal["listen"], "127.0.0.1", "{}", internal["tag"]);
            if internal["tag"] == "probe-socks" {
                assert_eq!(internal, external);
                assert_eq!(internal["port"], host.config.probe_port);
            } else {
                assert_ne!(internal["port"], external["port"]);
            }
        }
        let lan = private
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "user-lan")
            .unwrap();
        assert_eq!(lan["settings"]["auth"], "password");
        assert_eq!(
            lan["settings"]["accounts"],
            serde_json::json!([{"user":"test-lan","pass":"test-lan-pass"}])
        );
    }

    #[test]
    fn core_settings_persist_and_keep_probe_isolated() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let settings = serde_json::json!({
            "primaryPort": 10810, "secondaryEnabled": true, "secondaryPort": 10811,
            "secondaryProtocol": "http", "enableUdp": false, "sniffingEnabled": true,
            "sniffDestOverride": ["http", "tls", "quic"], "sniffRouteOnly": true, "allowLan": true,
            "lanPortEnabled": true, "lanPort": 10812, "lanAuthEnabled": true,
            "defaultFingerprint": "firefox", "defaultUserAgent": "fixture-agent",
            "muxEnabled": true, "muxConcurrency": 9, "muxXudpConcurrency": 32,
            "domainStrategy": "IPOnDemand"
        });
        host.events = Some(crate::events::EventReceiver::new(
            "stream/test".to_owned(),
            8,
        ));
        let reply = runtime.block_on(host.dispatch(
            Command::CoreSettingsSet,
            request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": settings, "lanCredentials": {
                    "username": "fixture-user", "password": "fixture-password"
                }}),
                Some("1"),
            ),
        ));
        assert_eq!(reply["ok"], true);
        assert!(!reply.to_string().contains("fixture-password"));
        assert!(host.cache.is_empty());
        assert!(host.drain_events().iter().all(|event| {
            let event = serde_json::to_string(event).unwrap();
            !event.contains("fixture-user") && !event.contains("fixture-password")
        }));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
        assert_ne!(host.config.probe_port, 10811);
        assert_ne!(host.config.probe_port, 10808);
        let core = host.scheduler.core();
        assert!(core.configured_allow_lan);
        assert_eq!(core.configured_inbounds.len(), 4);
        assert_eq!(
            core.configured_inbounds[0].listen,
            std::net::Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            core.configured_inbounds[1].listen,
            std::net::Ipv4Addr::LOCALHOST
        );
        assert_eq!(
            core.configured_inbounds[2].listen,
            std::net::Ipv4Addr::UNSPECIFIED
        );
        assert!(core.configured_inbounds[2].auth_credentials.is_some());
        assert_eq!(
            core.configured_inbounds[3].listen,
            std::net::Ipv4Addr::LOCALHOST
        );
        assert!(core.configured_inbounds[3].probe_only);
        assert!(core.configured_inbounds[3].auth_credentials.is_none());
        let options = core.configured_options.as_ref().unwrap();
        assert!(!options.enable_udp);
        assert!(options.sniff_route_only);
        let defaults = core.configured_defaults.as_ref().unwrap();
        assert_eq!(defaults.fingerprint.as_deref(), Some("firefox"));
        assert_eq!(defaults.user_agent.as_deref(), Some("fixture-agent"));
        assert!(defaults.mux_enabled);
        assert_eq!(defaults.mux_concurrency, 9);
        assert_eq!(defaults.mux_xudp_concurrency, 32);
        assert!(defaults.domain_strategy == plugin_sdk::public_dto::DomainStrategy::IPOnDemand);
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert!(persisted.core_settings.allow_lan);
        assert!(persisted.core_settings.has_lan_auth_password);
        assert_eq!(
            persisted.core_settings.default_fingerprint.as_deref(),
            Some("firefox")
        );
        assert_eq!(
            persisted.core_settings.default_user_agent.as_deref(),
            Some("fixture-agent")
        );
        assert!(persisted.core_settings.mux_enabled);
        assert!(
            persisted.core_settings.domain_strategy
                == plugin_sdk::public_dto::DomainStrategy::IPOnDemand
        );
        assert!(persisted.lan_username_ref.is_some());
        assert!(persisted.lan_password_ref.is_some());
        let pointer = serde_json::to_string(&persisted).unwrap();
        assert!(!pointer.contains("fixture-user"));
        assert!(!pointer.contains("fixture-password"));
        assert_eq!(persisted.core_settings.sniff_dest_override.len(), 3);
        assert_eq!(persisted.config_revision, 2);
        let saved_refs = (persisted.lan_username_ref, persisted.lan_password_ref);
        let settings = serde_json::to_value(&persisted.core_settings).unwrap();
        assert!(
            runtime
                .block_on(host.core_settings_set(request(
                    Command::CoreSettingsSet,
                    serde_json::json!({"settings": settings}),
                    Some("2"),
                )))
                .is_ok()
        );
        assert_eq!(
            (host.state.lan_username_ref, host.state.lan_password_ref),
            saved_refs
        );
    }

    #[test]
    fn core_settings_reject_invalid_ports_and_active_core_without_changes() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let invalid = serde_json::json!({
            "primaryPort": 10808, "secondaryEnabled": false, "secondaryPort": 10811,
            "secondaryProtocol": "http", "enableUdp": true, "sniffingEnabled": true,
            "sniffDestOverride": ["http", "tls"], "sniffRouteOnly": false, "allowLan": false
        });
        assert!(matches!(
            runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": invalid}),
                Some("1")
            ))),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        let missing_credentials = CoreSettingsDto {
            allow_lan: true,
            lan_port_enabled: true,
            lan_auth_enabled: true,
            ..Default::default()
        };
        assert!(matches!(
            runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": missing_credentials}),
                Some("1")
            ))),
            Err(ErrorCode::InvalidInput)
        ));
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        let settings = serde_json::to_value(CoreSettingsDto::default()).unwrap();
        assert!(matches!(
            runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": settings}),
                Some("1")
            ))),
            Err(ErrorCode::CoreUnavailable)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
    }

    #[test]
    fn core_settings_cleans_staged_username_when_password_storage_fails() {
        let mut host = host(true);
        host.store
            .with_mut(|store| {
                store.fail_put_at = Some(store.next + 2);
                Ok(())
            })
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let settings = CoreSettingsDto {
            allow_lan: true,
            lan_port_enabled: true,
            lan_auth_enabled: true,
            ..Default::default()
        };
        let result = runtime.block_on(host.core_settings_set(request(
            Command::CoreSettingsSet,
            serde_json::json!({"settings": settings, "lanCredentials": {
                "username": "fixture-user", "password": "fixture-password"
            }}),
            Some("1"),
        )));
        assert!(matches!(result, Err(ErrorCode::SecretUnavailable)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert!(
            host.store
                .with_mut(|store| Ok(store.staged.is_empty()))
                .unwrap()
        );
        assert!(host.state.lan_username_ref.is_none());
    }

    #[test]
    fn running_core_settings_update_moves_owned_proxy_and_persists_revision() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.runtime_set(request(
                    Command::RuntimeSet,
                    serde_json::json!({"action": "start", "mode": "system_proxy"}),
                    Some("1")
                )))
                .is_ok()
        );
        let settings = CoreSettingsDto {
            primary_port: 10991,
            ..Default::default()
        };
        assert!(
            runtime
                .block_on(host.core_settings_set(request(
                    Command::CoreSettingsSet,
                    serde_json::json!({"settings": settings}),
                    Some("1")
                )))
                .is_ok()
        );
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
        assert_eq!(host.config.socks_port, 10991);
        assert!(
            host.proxy
                .read()
                .is_ok_and(|value| value == ProxySettings::system_proxy(10991))
        );
        assert!(host.state.proxy_transition.is_none());
        let stored = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(stored.core_settings.primary_port, 10991);
        assert!(stored.proxy_transition.is_none());
        assert_eq!(
            host.scheduler
                .core()
                .current_stamp()
                .unwrap()
                .config_revision,
            2
        );
    }

    #[test]
    fn failed_running_core_settings_restores_old_listener_and_proxy() {
        for fail_reload in [false, true] {
            let mut host = host(true);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            assert!(
                runtime
                    .block_on(host.runtime_set(request(
                        Command::RuntimeSet,
                        serde_json::json!({"action": "start", "mode": "system_proxy"}),
                        Some("1")
                    )))
                    .is_ok()
            );
            host.scheduler.core_mut().fail_start_once = !fail_reload;
            host.scheduler.core_mut().fail_reload = fail_reload;
            let settings = CoreSettingsDto {
                primary_port: 10991,
                ..Default::default()
            };
            let result = runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": settings}),
                Some("1"),
            )));
            assert!(matches!(
                result,
                Err(ErrorCode::CoreUnavailable | ErrorCode::DeadlineUnknown)
            ));
            assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
            assert_eq!(host.config.socks_port, 10810);
            assert!(
                host.proxy
                    .read()
                    .is_ok_and(|value| value == ProxySettings::system_proxy(10810))
            );
            assert!(host.state.proxy_transition.is_none());
            assert!(!host.state_diverged);
            assert_eq!(
                host.scheduler
                    .core()
                    .current_stamp()
                    .unwrap()
                    .config_revision,
                1
            );
            let stored = crate::persistence::load_pointer(&host.config.paths)
                .ok()
                .flatten()
                .unwrap();
            assert_eq!(stored.config_revision, 1);
            assert_eq!(stored.core_settings.primary_port, 10810);
            assert!(stored.proxy_transition.is_none());
        }
    }

    #[test]
    fn uncertain_vault_commit_restores_owned_proxy_and_blocks_writes() {
        for port in [10810, 10991] {
            let mut host = host(true);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            assert!(
                runtime
                    .block_on(host.runtime_set(request(
                        Command::RuntimeSet,
                        serde_json::json!({"action": "start", "mode": "system_proxy"}),
                        Some("1")
                    )))
                    .is_ok()
            );
            host.store
                .with_mut(|store| {
                    store.fail_commit = true;
                    Ok(())
                })
                .unwrap();
            let settings = CoreSettingsDto {
                primary_port: port,
                ..Default::default()
            };
            assert!(matches!(
                runtime.block_on(host.core_settings_set(request(
                    Command::CoreSettingsSet,
                    serde_json::json!({"settings": settings}),
                    Some("1")
                ))),
                Err(ErrorCode::DiskMemoryDiverged)
            ));
            assert!(host.state_diverged);
            assert!(
                host.proxy
                    .read()
                    .is_ok_and(|value| value == ProxySettings::default())
            );
            assert!(host.scheduler.core().current_stamp().is_none());
        }
    }

    #[test]
    fn core_settings_port_change_does_not_overwrite_external_proxy() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.runtime_set(request(
                    Command::RuntimeSet,
                    serde_json::json!({"action": "start", "mode": "system_proxy"}),
                    Some("1")
                )))
                .is_ok()
        );
        let external =
            ProxySettings::from_values(Some(1), Some("127.0.0.1:10993".to_owned()), None);
        assert!(host.proxy.write(&external).is_ok());
        let settings = CoreSettingsDto {
            primary_port: 10991,
            ..Default::default()
        };
        assert!(matches!(
            runtime.block_on(host.core_settings_set(request(
                Command::CoreSettingsSet,
                serde_json::json!({"settings": settings}),
                Some("1")
            ))),
            Err(ErrorCode::DiskMemoryDiverged)
        ));
        assert!(host.proxy.read().is_ok_and(|value| value == external));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert_eq!(
            host.scheduler
                .core()
                .current_stamp()
                .unwrap()
                .config_revision,
            1
        );
    }

    #[test]
    fn failed_hot_reload_restores_old_snapshot_and_cancels_staged_secrets() {
        let mut host = host(true);
        assert!(write_pointer(&host.config.paths, &host.state).is_ok());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.scheduler.core_mut().fail_reload = true;
        let result = runtime
            .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"));
        assert!(matches!(result, Err(ErrorCode::DeadlineUnknown)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert_eq!(
            host.scheduler
                .core()
                .current_stamp()
                .unwrap()
                .config_revision,
            1
        );
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(persisted.config_revision, 1);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        assert_eq!(host.store.with_mut(|store| Ok(store.version)).unwrap(), 0);
        assert!(!host.state_diverged);
        assert!(matches!(
            host.runtime_logs.front().map(|entry| &entry.record),
            Some(RuntimeLogRecord::CoreStopped)
        ));
        assert!(matches!(
            host.runtime_logs.back().map(|entry| &entry.record),
            Some(RuntimeLogRecord::CoreStarted { .. })
        ));
        host.scheduler.core_mut().fail_reload = false;
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);
    }

    #[test]
    fn proxy_rules_fail_closed_and_follow_target_transactionally() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let rules = serde_json::json!({"rules": [{
            "id": "1", "enabled": true, "domains": [{"kind":"suffix","value":"example.invalid"}],
            "ips": [], "ports": [], "networks": [], "sniff": [], "action": {"kind":"proxy"}
        }]});
        assert!(
            runtime
                .block_on(host.rules_replace(request(Command::RulesReplace, rules, Some("1"))))
                .is_ok()
        );
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Reject);
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());
        assert!(runtime.block_on(host.apply_import_bytes(
            b"vless://fixture-secret@fixture.invalid:443\nvless://other-fixture@second.invalid:443"
        )).is_ok());
        let first = host.snapshot.as_snapshot().nodes[0].id;
        let second = host.snapshot.as_snapshot().nodes[1].id;
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Node(first));
        assert_eq!(host.state.default_proxy_rule_id, Some(2));
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.scheduler.core_mut().fail_reload = true;
        let select = || {
            request(
                Command::ActiveProxyTargetSet,
                serde_json::json!({"target":{"kind":"node","nodeId":second.0.to_string()}}),
                Some("3"),
            )
        };
        assert!(matches!(
            runtime.block_on(host.active_proxy_target_set(select())),
            Err(ErrorCode::DeadlineUnknown)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Node(first));
        assert!(host.scheduler.core().dns_target == Some(Action::Node(first)));
        host.scheduler.core_mut().fail_reload = false;
        assert!(
            runtime
                .block_on(host.active_proxy_target_set(select()))
                .is_ok()
        );
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Node(second));
        assert!(host.scheduler.core().dns_target == Some(Action::Node(second)));
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .unwrap()
            .unwrap();
        assert!(validate_active_proxy_state(&persisted, host.snapshot.as_snapshot()).is_ok());
        let mut corrupted = persisted;
        corrupted.proxy_rule_ids.push(999);
        assert!(validate_active_proxy_state(&corrupted, host.snapshot.as_snapshot()).is_err());
        let response = runtime
            .block_on(host.rules_get(request(Command::RulesGet, serde_json::json!({}), None)))
            .ok()
            .unwrap();
        assert_eq!(response["value"]["rules"][0]["action"]["kind"], "proxy");
        assert_eq!(response["value"]["rules"].as_array().unwrap().len(), 1);
        let confirm = runtime.block_on(host.dispatch(
            Command::ConfirmationOpen,
            request(
                Command::ConfirmationOpen,
                serde_json::json!({"action":"remove_nodes","nodeIds":[second.0.to_string()]}),
                Some("4"),
            ),
        ));
        let confirmation = confirm["value"]["confirmationId"].as_str().unwrap();
        assert!(runtime.block_on(host.nodes_remove(request(
            Command::NodesRemove,
            serde_json::json!({"nodeIds":[second.0.to_string()],"confirmationId":confirmation}),
            Some("4"),
        ))).is_ok());
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Reject);
        assert!(host.state.active_proxy_target.is_none());
        assert!(host.scheduler.core().dns_target.is_none());
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());
    }

    #[test]
    fn named_rulesets_switch_and_restore_transactionally() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let mut sets = initial_rulesets(&host.state, host.snapshot.as_snapshot());
        assert_eq!(sets.items.len(), 5);
        assert!(
            validate_rulesets(
                &sets,
                host.snapshot.as_snapshot(),
                host.state.active_proxy_target.as_ref()
            )
            .is_ok()
        );
        sets.active_ruleset_id = "global".to_owned();
        let payload = serde_json::to_value(&sets).unwrap();
        assert!(
            runtime
                .block_on(host.routing_rulesets_set(request(
                    Command::RoutingRulesetsSet,
                    payload,
                    Some("2")
                )))
                .is_ok()
        );
        assert!(
            host.snapshot.as_snapshot().rules[0].action
                == Action::Node(host.snapshot.as_snapshot().nodes[0].id)
        );
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        sets.active_ruleset_id = "direct".to_owned();
        let payload = serde_json::to_value(&sets).unwrap();
        host.scheduler.core_mut().fail_reload = true;
        assert!(matches!(
            runtime.block_on(host.routing_rulesets_set(request(
                Command::RoutingRulesetsSet,
                payload.clone(),
                Some("3")
            ))),
            Err(ErrorCode::DeadlineUnknown)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        assert_eq!(
            host.state
                .routing_rulesets
                .as_ref()
                .unwrap()
                .active_ruleset_id,
            "global"
        );
        host.scheduler.core_mut().fail_reload = false;
        assert!(
            runtime
                .block_on(host.routing_rulesets_set(request(
                    Command::RoutingRulesetsSet,
                    payload,
                    Some("3")
                )))
                .is_ok()
        );
        assert!(host.snapshot.as_snapshot().rules[0].action == Action::Direct);
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert!(validate_active_proxy_state(&persisted, host.snapshot.as_snapshot()).is_ok());
        let mut bad = sets;
        bad.items.push(bad.items[0].clone());
        assert!(matches!(
            runtime.block_on(host.routing_rulesets_set(request(
                Command::RoutingRulesetsSet,
                serde_json::to_value(bad).unwrap(),
                Some("4")
            ))),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 4);
        assert!(
            runtime
                .block_on(host.rules_replace(request(
                    Command::RulesReplace,
                    serde_json::json!({"rules": [{
                        "id":"001", "enabled":true, "domains":[], "ips":[],
                        "ports":[], "networks":[], "sniff":[], "action":{"kind":"proxy"}
                    }]}),
                    Some("4")
                )))
                .is_ok()
        );
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert!(validate_active_proxy_state(&persisted, host.snapshot.as_snapshot()).is_ok());
        let active = persisted
            .routing_rulesets
            .unwrap()
            .items
            .into_iter()
            .find(|set| set.id == "direct")
            .unwrap();
        assert_eq!(active.rules[0].id, "1");
        assert!(matches!(
            active.rules[0].action,
            plugin_sdk::public_dto::ActionDto::Proxy
        ));
    }

    #[test]
    fn failed_hot_reload_and_recovery_report_divergence() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.scheduler.core_mut().fail_reload = true;
        host.scheduler.core_mut().fail_start = true;
        let result = runtime
            .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"));
        assert!(matches!(result, Err(ErrorCode::DiskMemoryDiverged)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
        assert!(host.state_diverged);
    }

    #[test]
    fn failed_hot_reload_cleanup_reports_divergence() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.scheduler.core_mut().fail_reload = true;
        host.store
            .with_mut(|store| {
                store.fail_cleanup = true;
                Ok(())
            })
            .unwrap();
        let result = runtime
            .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"));
        assert!(matches!(result, Err(ErrorCode::DiskMemoryDiverged)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert!(host.state_diverged);
    }

    #[test]
    fn vault_commit_failure_after_reload_stops_core_and_reports_divergence() {
        let mut host = host(true);
        assert!(write_pointer(&host.config.paths, &host.state).is_ok());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        host.store
            .with_mut(|store| {
                store.fail_commit = true;
                Ok(())
            })
            .unwrap();
        let result = runtime
            .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"));
        assert!(matches!(result, Err(ErrorCode::DiskMemoryDiverged)));
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 1);
        assert!(host.scheduler.core().current_stamp().is_none());
        assert!(host.state_diverged);
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(persisted.config_revision, 1);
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
        assert!(runtime.block_on(host.traffic_tick()).is_ok());
        assert!(host.drain_events().is_empty());
        host.status = HostStatus::Ready;
        host.scheduler.core_mut().stamp = Some(fake_stamp(1));
        assert!(runtime.block_on(host.traffic_tick()).is_ok());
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
    fn node_traffic_tracks_tags_rollbacks_restarts_and_reset_baseline() {
        let mut host = host(true);
        host.status = HostStatus::Ready;
        host.scheduler.core_mut().stamp = Some(fake_stamp(1));
        let counter = |tag: &str, up, down| plugin_xray::OutboundTrafficCounter {
            node_id: NodeId(7),
            tag: tag.to_owned(),
            uplink_bytes: up,
            downlink_bytes: down,
        };
        let start = Instant::now();
        assert!(
            host.node_traffic
                .sample(
                    &fake_stamp(1),
                    vec![counter("pool/1/7/1", 10, 20), counter("pool/2/7/1", 30, 40)],
                    start,
                )
                .is_ok()
        );
        assert!(
            host.node_traffic
                .sample(
                    &fake_stamp(1),
                    vec![counter("pool/1/7/1", 14, 24), counter("pool/2/7/1", 2, 4)],
                    start + Duration::from_secs(2),
                )
                .is_ok()
        );
        let total = &host.node_traffic.totals[&NodeId(7)];
        assert_eq!((total.uplink_bytes, total.downlink_bytes), (46, 68));
        assert_eq!((total.uplink_bps, total.downlink_bps), (3.0, 4.0));
        let mut restarted = fake_stamp(1);
        restarted.epoch = 2;
        assert!(
            host.node_traffic
                .sample(
                    &restarted,
                    vec![counter("pool/1/7/1", 3, 5)],
                    start + Duration::from_secs(4),
                )
                .is_ok()
        );
        let total = &host.node_traffic.totals[&NodeId(7)];
        assert_eq!((total.uplink_bytes, total.downlink_bytes), (49, 73));
        assert_eq!((total.uplink_bps, total.downlink_bps), (0.0, 0.0));

        host.scheduler.core_mut().traffic = vec![counter("pool/1/7/1", 10, 15)];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reply = runtime.block_on(host.dispatch(
            Command::NodeTrafficReset,
            request(Command::NodeTrafficReset, serde_json::json!({}), None),
        ));
        assert!(reply["ok"].as_bool().unwrap());
        assert!(host.node_traffic.totals.is_empty());
        assert!(
            host.node_traffic
                .sample(
                    &fake_stamp(1),
                    vec![counter("pool/1/7/1", 12, 19)],
                    Instant::now() + Duration::from_secs(2),
                )
                .is_ok()
        );
        let total = &host.node_traffic.totals[&NodeId(7)];
        assert_eq!((total.uplink_bytes, total.downlink_bytes), (2, 4));
    }

    #[test]
    fn connection_logs_snapshot_and_clear_follow_the_attached_relay() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let next = std::cell::Cell::new(0u32);
        let unique = |command: Command, revision: Option<&str>| {
            next.set(next.get() + 1);
            let mut value = request(command, serde_json::json!({}), revision);
            value["requestId"] = format!("00000000-0000-4000-8000-{:012x}", next.get()).into();
            value
        };
        let snapshot = |host: &mut TestHost| {
            runtime.block_on(host.dispatch(
                Command::ConnectionLogsSnapshot,
                unique(Command::ConnectionLogsSnapshot, None),
            ))
        };
        let reply = snapshot(&mut host);
        assert_eq!(reply["value"]["enabled"], false);
        assert_eq!(reply["value"]["items"], serde_json::json!([]));

        let relay = ConnectionRelay::new(None);
        let record = relay.log().open(Some("fixture.exe".into()), Some(42));
        relay
            .log()
            .finish(&record, plugin_sdk::public_dto::ConnectionStatus::Closed);
        host.attach_connection_relay(relay);
        let reply = snapshot(&mut host);
        assert_eq!(reply["value"]["enabled"], true);
        assert_eq!(reply["value"]["capacity"], 500);
        assert_eq!(reply["value"]["items"][0]["processName"], "fixture.exe");
        assert_eq!(reply["value"]["items"][0]["status"], "closed");

        let stale = runtime.block_on(host.dispatch(
            Command::ConnectionLogsClear,
            request(
                Command::ConnectionLogsClear,
                serde_json::json!({}),
                Some("999"),
            ),
        ));
        assert_eq!(stale["error"]["code"], "revision_conflict");
        assert_eq!(
            snapshot(&mut host)["value"]["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let cleared = runtime.block_on(host.dispatch(
            Command::ConnectionLogsClear,
            unique(Command::ConnectionLogsClear, None),
        ));
        assert!(cleared["ok"].as_bool().unwrap());
        assert_eq!(snapshot(&mut host)["value"]["items"], serde_json::json!([]));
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
    fn removing_active_node_fails_closed_and_respects_group_references() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let node = host.snapshot.as_snapshot().nodes[0].id;
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        let open = |host: &mut TestHost, revision: &str| {
            let reply = runtime.block_on(host.dispatch(
                Command::ConfirmationOpen,
                request(
                    Command::ConfirmationOpen,
                    serde_json::json!({"action":"remove_nodes","nodeIds":[node.0.to_string()]}),
                    Some(revision),
                ),
            ));
            reply["value"]["confirmationId"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let confirmation = open(&mut host, "2");
        let result = runtime.block_on(host.nodes_remove(request(
            Command::NodesRemove,
            serde_json::json!({"nodeIds":[node.0.to_string()],"confirmationId":confirmation}),
            Some("2"),
        )));
        assert!(result.is_ok());
        assert!(host.snapshot.as_snapshot().nodes.is_empty());
        assert!(host.state.active_proxy_target.is_none());
        assert!(host.state.default_proxy_rule_id.is_none());
        assert!(host.scheduler.core().dns_target.is_none());
        assert!(validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok());

        assert!(
            runtime
                .block_on(host.apply_import_bytes(b"vless://fixture-secret@fixture.invalid:443"))
                .is_ok()
        );
        let node = host.snapshot.as_snapshot().nodes[0].id;
        let group = request(
            Command::GroupUpsert,
            serde_json::json!({
                "id": null, "label": "fixture", "strategy": "failover",
                "nodeIds": [node.0.to_string()], "toleranceMs": 0
            }),
            Some("4"),
        );
        assert!(runtime.block_on(host.group_upsert(group)).is_ok());
        let mut confirmation_request = request(
            Command::ConfirmationOpen,
            serde_json::json!({"action":"remove_nodes","nodeIds":[node.0.to_string()]}),
            Some("5"),
        );
        confirmation_request["requestId"] =
            serde_json::json!("00000000-0000-4000-8000-000000000001");
        let reply =
            runtime.block_on(host.dispatch(Command::ConfirmationOpen, confirmation_request));
        let confirmation = reply["value"]["confirmationId"].as_str().unwrap();
        assert!(matches!(
            runtime.block_on(host.nodes_remove(request(
                Command::NodesRemove,
                serde_json::json!({"nodeIds":[node.0.to_string()],"confirmationId":confirmation}),
                Some("5")
            ))),
            Err(ErrorCode::Referenced)
        ));
        assert_eq!(host.snapshot.as_snapshot().nodes.len(), 1);
    }

    #[test]
    fn subscription_refresh_prunes_only_when_enabled() {
        for clear_removed_nodes in [false, true] {
            let mut host = host(true);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let import = SubscriptionDownloadCompletion {
                original: request(Command::ImportSubmit, serde_json::json!({}), Some("1")),
                revision: 1,
                action: SubscriptionDownloadAction::Import {
                    replacement_id: None,
                    label: "fixture".into(),
                    enabled: true,
                    interval_seconds: 0,
                    fetch_mode: SubscriptionFetchMode::Direct,
                    url: Zeroizing::new("https://fixture.invalid/sub".into()),
                },
                command: Command::ImportSubmit,
            };
            assert!(
                runtime
                    .block_on(host.complete_subscription_inner(
                        b"vless://fixture-secret@one.invalid:443",
                        &import,
                    ))
                    .is_ok()
            );
            let old = host.snapshot.as_snapshot().nodes[0].id;
            let id = host.state.subscriptions[0].id.clone();
            host.state.subscriptions[0].clear_removed_nodes = clear_removed_nodes;
            assert!(
                runtime
                    .block_on(host.scheduler.start(host.snapshot.clone()))
                    .is_ok()
            );
            let refresh = SubscriptionDownloadCompletion {
                original: request(
                    Command::SubscriptionRefresh,
                    serde_json::json!({"id":id}),
                    Some("2"),
                ),
                revision: 2,
                action: SubscriptionDownloadAction::Refresh { id },
                command: Command::SubscriptionRefresh,
            };
            assert!(
                runtime
                    .block_on(host.complete_subscription_inner(
                        b"vless://other-secret@two.invalid:443",
                        &refresh,
                    ),)
                    .is_ok()
            );
            assert_eq!(
                host.snapshot
                    .as_snapshot()
                    .nodes
                    .iter()
                    .any(|node| node.id == old),
                !clear_removed_nodes
            );
            assert_eq!(
                host.state.subscriptions[0].node_count,
                if clear_removed_nodes { 1 } else { 2 }
            );
            if clear_removed_nodes {
                assert!(host.state.active_proxy_target.is_none());
                assert!(host.scheduler.core().dns_target.is_none());
                assert!(
                    validate_active_proxy_state(&host.state, host.snapshot.as_snapshot()).is_ok()
                );
            }
        }
    }

    #[test]
    fn subscription_refresh_preserves_filtered_and_referenced_nodes() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let import = SubscriptionDownloadCompletion {
            original: request(Command::ImportSubmit, serde_json::json!({}), Some("1")),
            revision: 1,
            action: SubscriptionDownloadAction::Import {
                replacement_id: None,
                label: "fixture".into(),
                enabled: true,
                interval_seconds: 0,
                fetch_mode: SubscriptionFetchMode::Direct,
                url: Zeroizing::new("https://fixture.invalid/sub".into()),
            },
            command: Command::ImportSubmit,
        };
        assert!(runtime.block_on(host.complete_subscription_inner(
            b"vless://first@one.invalid:443#filtered\nvless://second@two.invalid:443#referenced", &import)).is_ok());
        let nodes: Vec<_> = host
            .snapshot
            .as_snapshot()
            .nodes
            .iter()
            .map(|node| node.id)
            .collect();
        assert!(runtime.block_on(host.group_upsert(request(Command::GroupUpsert,
            serde_json::json!({"id":null,"label":"fixture","strategy":"failover","nodeIds":[nodes[1].0.to_string()],"toleranceMs":0}),
            Some("2")))).is_ok());
        host.state.subscriptions[0].remark_filter = "filtered".into();
        host.state.subscriptions[0].filter_mode = SubscriptionFilterMode::Exclude;
        let id = host.state.subscriptions[0].id.clone();
        let refresh = SubscriptionDownloadCompletion {
            original: request(
                Command::SubscriptionRefresh,
                serde_json::json!({"id":id}),
                Some("3"),
            ),
            revision: 3,
            action: SubscriptionDownloadAction::Refresh { id },
            command: Command::SubscriptionRefresh,
        };
        assert!(
            runtime
                .block_on(host.complete_subscription_inner(
                    b"vless://first@one.invalid:443#filtered\nvless://third@three.invalid:443#new",
                    &refresh
                ))
                .is_ok()
        );
        assert!(nodes.iter().all(|id| {
            host.snapshot
                .as_snapshot()
                .nodes
                .iter()
                .any(|node| node.id == *id)
        }));
        assert_eq!(host.state.subscriptions[0].node_count, 3);
        let id = host.state.subscriptions[0].id.clone();
        let refresh = SubscriptionDownloadCompletion {
            original: request(
                Command::SubscriptionRefresh,
                serde_json::json!({"id":id}),
                Some("4"),
            ),
            revision: 4,
            action: SubscriptionDownloadAction::Refresh { id },
            command: Command::SubscriptionRefresh,
        };
        assert!(
            runtime
                .block_on(host.complete_subscription_inner(
                    b"vless://first@one.invalid:443#filtered",
                    &refresh
                ))
                .is_ok()
        );
        assert!(nodes.iter().all(|id| {
            host.snapshot
                .as_snapshot()
                .nodes
                .iter()
                .any(|node| node.id == *id)
        }));
        assert_eq!(host.state.subscriptions[0].node_count, 2);
    }

    #[test]
    fn subscription_refresh_does_not_prune_when_lines_cannot_be_parsed() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let import = SubscriptionDownloadCompletion {
            original: request(Command::ImportSubmit, serde_json::json!({}), Some("1")),
            revision: 1,
            action: SubscriptionDownloadAction::Import {
                replacement_id: None,
                label: "fixture".into(),
                enabled: true,
                interval_seconds: 0,
                fetch_mode: SubscriptionFetchMode::Direct,
                url: Zeroizing::new("https://fixture.invalid/sub".into()),
            },
            command: Command::ImportSubmit,
        };
        assert!(
            runtime
                .block_on(
                    host.complete_subscription_inner(b"vless://first@one.invalid:443", &import)
                )
                .is_ok()
        );
        let id = host.state.subscriptions[0].id.clone();
        let refresh = SubscriptionDownloadCompletion {
            original: request(
                Command::SubscriptionRefresh,
                serde_json::json!({"id":id}),
                Some("2"),
            ),
            revision: 2,
            action: SubscriptionDownloadAction::Refresh { id },
            command: Command::SubscriptionRefresh,
        };
        assert!(matches!(
            runtime.block_on(host.complete_subscription_inner(
                b"vless://second@two.invalid:443\nunsupported://bad",
                &refresh
            )),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.snapshot.as_snapshot().nodes.len(), 1);
        assert_eq!(host.state.subscriptions[0].node_count, 1);
        assert_eq!(
            host.store.with_mut(|store| Ok(store.staged.len())).unwrap(),
            0
        );
    }

    #[test]
    fn subscription_empty_refresh_clears_last_active_node() {
        let mut host = host(true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let import = SubscriptionDownloadCompletion {
            original: request(Command::ImportSubmit, serde_json::json!({}), Some("1")),
            revision: 1,
            action: SubscriptionDownloadAction::Import {
                replacement_id: None,
                label: "fixture".into(),
                enabled: true,
                interval_seconds: 0,
                fetch_mode: SubscriptionFetchMode::Direct,
                url: Zeroizing::new("https://fixture.invalid/sub".into()),
            },
            command: Command::ImportSubmit,
        };
        assert!(
            runtime
                .block_on(
                    host.complete_subscription_inner(b"vless://first@one.invalid:443", &import)
                )
                .is_ok()
        );
        assert!(
            runtime
                .block_on(host.scheduler.start(host.snapshot.clone()))
                .is_ok()
        );
        let id = host.state.subscriptions[0].id.clone();
        let refresh = SubscriptionDownloadCompletion {
            original: request(
                Command::SubscriptionRefresh,
                serde_json::json!({"id":id}),
                Some("2"),
            ),
            revision: 2,
            action: SubscriptionDownloadAction::Refresh { id },
            command: Command::SubscriptionRefresh,
        };
        assert!(
            runtime
                .block_on(host.complete_subscription_inner(b" \r\n", &refresh))
                .is_ok()
        );
        assert!(host.snapshot.as_snapshot().nodes.is_empty());
        assert!(host.state.active_proxy_target.is_none());
        assert!(host.scheduler.core().dns_target.is_none());
        assert_eq!(host.state.subscriptions[0].node_count, 0);
    }

    #[test]
    fn legacy_subscription_data_defaults_to_clearing_removed_nodes() {
        let persisted: PersistedSubscription = serde_json::from_value(serde_json::json!({
            "id":"fixture", "label":"fixture", "enabled":true, "intervalSeconds":0,
            "lastRefreshAt":null, "nodeCount":0, "url":""
        }))
        .unwrap();
        let draft: SubscriptionDraftDto = serde_json::from_value(serde_json::json!({
            "id":null, "label":"fixture", "url":"", "enabled":true,
            "intervalSeconds":0, "fetchMode":"auto"
        }))
        .unwrap();
        assert!(persisted.clear_removed_nodes);
        assert!(draft.clear_removed_nodes);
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
                fetch_mode: SubscriptionFetchMode::Direct,
                url,
            },
            command: Command::ImportSubmit,
        };
        let downloaded = DownloadedSubscription {
            body: Zeroizing::new(
                b"vless://secret@valid.example:443?security=tls&sni=valid.example#fixture\nunsupported://bad\nunsupported://other".to_vec(),
            ),
            completion,
        };
        let reply = runtime.block_on(host.complete_subscription_download(downloaded));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        assert_eq!(reply["value"]["importedCount"], 1);
        assert_eq!(reply["value"]["skippedCount"], 2);
        assert_eq!(reply["value"]["skipReasons"][0]["count"], 2);
        assert!(!reply.to_string().contains("unsupported://"));
        let subscription = host.state.subscriptions.first().unwrap();
        let subscription_id = subscription.id.clone();
        assert_eq!(subscription.node_count, 1);
        assert!(subscription.last_refresh_at.is_some());
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 2);

        host.state.subscriptions[0].clear_removed_nodes = false;
        host.state.subscriptions[0].remark_filter = "second".into();
        host.state.subscriptions[0].filter_mode = SubscriptionFilterMode::Include;
        let refresh_original = request(
            Command::SubscriptionRefresh,
            serde_json::json!({"id": subscription_id}),
            Some("2"),
        );
        let refresh = DownloadedSubscription {
            body: Zeroizing::new(
                b"vless://secret@second.example:443?security=tls&sni=second.example#second\nvless://other@third.invalid:443#third"
                    .to_vec(),
            ),
            completion: SubscriptionDownloadCompletion {
                original: refresh_original,
                revision: 2,
                action: SubscriptionDownloadAction::Refresh {
                    id: subscription_id.clone(),
                },
                command: Command::SubscriptionRefresh,
            },
        };
        let reply = runtime.block_on(host.complete_subscription_download(refresh));
        assert!(reply["ok"].as_bool().unwrap(), "{reply}");
        assert_eq!(reply["value"]["importedCount"], 1);
        assert_eq!(reply["value"]["skippedCount"], 1);
        assert_eq!(reply["value"]["skipReasons"][0]["code"], "filtered");
        assert_eq!(host.state.subscriptions[0].node_count, 2);
        assert!(host.state.subscriptions[0].last_refresh_at.is_some());
        assert_eq!(host.snapshot.as_snapshot().revision.get(), 3);
        let persisted = crate::persistence::load_pointer(&host.config.paths)
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(persisted.subscriptions[0].node_ids.len(), 2);
        let nodes = runtime
            .block_on(host.nodes_list(request(
                Command::NodesList,
                serde_json::json!({"cursor": null, "limit": 20}),
                None,
            )))
            .ok()
            .unwrap();
        assert!(
            nodes["value"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|node| node["subscriptionId"] == subscription_id)
        );
        let local = request(
            Command::SubscriptionUpsert,
            serde_json::json!({
                "id": null, "label": "local", "url": "", "enabled": true,
                "intervalSeconds": 0, "fetchMode": "direct"
            }),
            Some("3"),
        );
        assert!(runtime.block_on(host.subscription_upsert(local)).is_ok());
        let local_id = host
            .state
            .subscriptions
            .iter()
            .find(|item| item.label == "local")
            .unwrap()
            .id
            .clone();
        let moved = host.snapshot.as_snapshot().nodes[0].id.0.to_string();
        let assign = request(
            Command::SubscriptionNodesSet,
            serde_json::json!({
                "id": local_id, "nodeIds": [moved]
            }),
            Some("4"),
        );
        assert!(
            runtime
                .block_on(host.subscription_nodes_set(assign))
                .is_ok()
        );
        assert_eq!(
            host.state
                .subscriptions
                .iter()
                .find(|item| item.id == local_id)
                .unwrap()
                .node_count,
            1
        );
        assert_eq!(
            host.state
                .subscriptions
                .iter()
                .find(|item| item.id == subscription_id)
                .unwrap()
                .node_count,
            1
        );
        let duplicate = request(
            Command::SubscriptionNodesSet,
            serde_json::json!({
                "id": local_id, "nodeIds": [moved, moved]
            }),
            Some("5"),
        );
        assert!(matches!(
            runtime.block_on(host.subscription_nodes_set(duplicate)),
            Err(ErrorCode::InvalidInput)
        ));
        assert_eq!(host.state.config_revision, 5);
    }

    #[test]
    fn complete_traffic_tick_rejects_stale_revision_or_generation_drift() {
        let mut host = host(true);
        host.start_event_feed().ok().expect("event feed");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = rt.block_on(host.dispatch(
            Command::RuntimeSet,
            request(
                Command::RuntimeSet,
                serde_json::json!({"action": "start", "mode": "system_proxy"}),
                Some("1"),
            ),
        ));
        assert_eq!(started["ok"], true);
        let current_stamp = host
            .scheduler
            .core()
            .current_stamp()
            .expect("started core stamp");

        // Matching state succeeds and emits Traffic + NodeTrafficBatch.
        let _ = host.drain_events();
        let fresh = PreparedTrafficTick::from_custom(
            current_stamp.instance_id.clone(),
            current_stamp.epoch,
            current_stamp.config_revision,
            host.snapshot.as_snapshot().revision.get(),
            host.probe_generation,
            {
                let stamp = VersionStamp {
                    instance_id: current_stamp.instance_id.clone(),
                    epoch: current_stamp.epoch,
                    config_revision: current_stamp.config_revision,
                };
                move || async move {
                    Ok(plugin_xray::TrafficSample {
                        stamp,
                        total: Some(plugin_sdk::Traffic {
                            uplink_bytes: 10,
                            downlink_bytes: 20,
                        }),
                        outbounds: Vec::new(),
                    })
                }
            },
        );
        let applied_fresh = host
            .complete_traffic_tick(rt.block_on(fresh.sample()))
            .ok()
            .expect("complete fresh tick");
        assert!(applied_fresh);
        let emitted = host.drain_events();
        assert!(
            emitted
                .iter()
                .any(|ev| matches!(ev.payload, EventPayload::Traffic { .. }))
        );

        let stale = PreparedTrafficTick::from_custom(
            current_stamp.instance_id.clone(),
            current_stamp.epoch,
            current_stamp.config_revision,
            host.snapshot.as_snapshot().revision.get(),
            host.probe_generation,
            move || async move {
                Ok(plugin_xray::TrafficSample {
                    stamp: current_stamp,
                    total: Some(plugin_sdk::Traffic {
                        uplink_bytes: 42,
                        downlink_bytes: 84,
                    }),
                    outbounds: Vec::new(),
                })
            },
        );
        let completed = rt.block_on(stale.sample());

        // Simulate state drift (generation advanced) while traffic sample was in flight.
        host.probe_generation += 1;
        let _ = host.drain_events();
        let applied = host
            .complete_traffic_tick(completed)
            .ok()
            .expect("complete_traffic_tick");
        assert!(
            !applied,
            "stale traffic sample after generation drift must be dropped"
        );
        assert!(host.drain_events().is_empty());
    }
}
