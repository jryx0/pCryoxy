//! Xray core adapter: supervises one pinned core process and drives it
//! through the official loopback gRPC control services.

pub mod capabilities;
pub mod config;
pub mod protocols;
pub mod replay;
pub mod rpc;
pub mod supervisor;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_ir::{GroupId, NodeId, Snapshot, ValidatedSnapshot, validate_snapshot};
use plugin_sdk::error::CoreError;
use plugin_sdk::plan::{
    ApplyEffect, ApplyReceipt, OutboundDelta, ReloadMode, RoutePlan, VersionStamp,
};
use plugin_sdk::{ProxyCorePlugin, SecretStore, Target, Traffic};
use serde_json::{Value, json};
use tokio::task::spawn_blocking;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    BuildContext, InboundSpec, PROBE_SLOT_LIMIT, ProbeSpec, SchedulingInput, build_startup_config,
    probe_username,
};
use crate::replay::{Desired, GroupTarget, InstanceStamp, Ledger, RoutingStep, View, plan, shape};
use crate::rpc::{
    BalancerInfo, ControlClient, ConvertedConfig, EncodedOutbound, RpcError, StatsClient,
    is_managed_tag,
};
use crate::supervisor::{
    Supervised, VerifiedCore, check_config, free_loopback_port, random_id, spawn_core,
};
// The conversion entry points are target-specific: the Linux x86_64
// channel parses the product ONCE inside the call and hands the parsed
// structure back (G 2026-12-16 §6: "消除重复解析"); the Windows arm
// keeps the bytes-only signature, with `reconcile` parsing its single
// product. Both keep their pre-card public shapes.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use crate::supervisor::convert_parsed;
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
use crate::supervisor::convert_to_protobuf;

const READY_POLL: Duration = Duration::from_millis(25);
const READY_PROBE: Duration = Duration::from_millis(500);

/// Invalidates the recorded Linux conversion success on instance
/// teardown or generation change (G 2026-12-16 §6: "失败、换核、停止、
/// 重放和并发迟到均需定义失效"). A no-op on targets without the
/// identity-scoped gate (Windows has no three-state lifecycle and the
/// other targets have no conversion channel at all).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn invalidate_conversion_record() {
    supervisor::invalidate_linux_conversion();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn invalidate_conversion_record() {}

#[derive(Clone, PartialEq, Eq)]
pub struct OutboundTrafficCounter {
    pub node_id: NodeId,
    pub tag: String,
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

/// Complete lock-free traffic sample collected from Xray's stats RPC.
pub struct TrafficSample {
    pub stamp: VersionStamp,
    pub total: Option<Traffic>,
    pub outbounds: Vec<OutboundTrafficCounter>,
}

/// Snapshot of read-only stats RPC handle + instance stamp for lock-free sampling.
pub struct PreparedTrafficQuery {
    client: StatsClient,
    user_inbounds: Vec<String>,
    stamp: VersionStamp,
}

impl PreparedTrafficQuery {
    pub async fn sample(self) -> Result<TrafficSample, CoreError> {
        let total = match self.client.query_stats("inbound>>>").await {
            Ok(counters) => {
                let sum_dir = |direction: &str| {
                    self.user_inbounds
                        .iter()
                        .map(|tag| format!("inbound>>>{tag}>>>traffic>>>{direction}"))
                        .filter_map(|name| counters.iter().find(|counter| counter.name == name))
                        .map(|counter| u64::try_from(counter.value).unwrap_or(0))
                        .sum()
                };
                Some(Traffic {
                    uplink_bytes: sum_dir("uplink"),
                    downlink_bytes: sum_dir("downlink"),
                })
            }
            Err(_) => None,
        };
        let outbound_counters = self.client.query_stats("outbound>>>pool/").await?;
        let outbounds = pool_traffic(&outbound_counters)?;
        Ok(TrafficSample {
            stamp: self.stamp,
            total,
            outbounds,
        })
    }
}

fn pool_traffic(counters: &[rpc::StatCounter]) -> Result<Vec<OutboundTrafficCounter>, CoreError> {
    let mut result = BTreeMap::<String, OutboundTrafficCounter>::new();
    for counter in counters {
        let Some(rest) = counter.name.strip_prefix("outbound>>>") else {
            continue;
        };
        let Some((tag, direction)) = rest.split_once(">>>traffic>>>") else {
            continue;
        };
        let mut parts = tag.split('/');
        let (Some("pool"), Some(scope), Some(node), Some(revision), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Ok(node_id) = node.parse::<u64>() else {
            continue;
        };
        if node_id == 0
            || revision
                .parse::<u64>()
                .ok()
                .filter(|value| *value != 0)
                .is_none()
            || !(scope.parse::<u64>().ok().is_some_and(|value| value != 0)
                || scope.strip_prefix("node-") == Some(node))
        {
            continue;
        }
        if direction != "uplink" && direction != "downlink" {
            continue;
        }
        let value = u64::try_from(counter.value).map_err(|_| CoreError::Unavailable)?;
        let entry = result
            .entry(tag.to_owned())
            .or_insert_with(|| OutboundTrafficCounter {
                node_id: NodeId(node_id),
                tag: tag.to_owned(),
                uplink_bytes: 0,
                downlink_bytes: 0,
            });
        if direction == "uplink" {
            entry.uplink_bytes = value;
        } else {
            entry.downlink_bytes = value;
        }
    }
    Ok(result.into_values().collect())
}

/// Growable byte buffer for plaintext secrets. Growth copies into a fresh
/// allocation and erases the old one, so no stale copy outlives a reallocation.
pub(crate) struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let mut grown = Vec::with_capacity(needed.max(self.0.capacity() * 2));
            grown.extend_from_slice(&self.0);
            self.0.zeroize();
            *self.0 = grown;
        }
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl std::io::Write for SecretBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Generated configuration holding plaintext credentials; every string in
/// it is erased when the value is dropped.
struct SecretJson(Value);

fn erase(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(erase),
        Value::Object(fields) => fields.values_mut().for_each(erase),
        _ => {}
    }
}

impl Drop for SecretJson {
    fn drop(&mut self) {
        erase(&mut self.0);
    }
}

impl Deref for SecretJson {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for SecretJson {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl SecretJson {
    fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let mut document = SecretBuf::with_capacity(4096);
        serde_json::to_writer(&mut document, &self.0).map_err(|_| CoreError::InvalidConfig)?;
        Ok(document.into_inner())
    }
}

pub struct AdapterOptions {
    /// Core executable; it must match the pin in `contracts/core-lock.json`.
    pub core_path: PathBuf,
    /// Directory holding the Geo data files, when not next to the executable.
    pub asset_dir: Option<PathBuf>,
    /// Loopback port for the private API listener; `None` picks a free one per start.
    pub api_port: Option<u16>,
    pub rpc_deadline: Duration,
    pub startup_deadline: Duration,
    /// When set, the core appends its access log (routed source, target and
    /// outbound tag per request) to this file; the error log stays off.
    pub access_log: Option<PathBuf>,
}

impl AdapterOptions {
    pub fn new(core_path: impl Into<PathBuf>) -> Self {
        Self {
            core_path: core_path.into(),
            asset_dir: None,
            api_port: None,
            rpc_deadline: Duration::from_secs(5),
            startup_deadline: Duration::from_secs(20),
            access_log: None,
        }
    }
}

/// A private, authenticated SOCKS5 entry for one probe node.
///
/// Credentials are zeroized on drop and are intentionally excluded from
/// `Debug` and serialization. A route is valid only for the current instance.
pub struct ProbeRoute {
    node_id: NodeId,
    endpoint: SocketAddr,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl ProbeRoute {
    pub fn new(
        node_id: NodeId,
        endpoint: SocketAddr,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    ) -> Self {
        Self {
            node_id,
            endpoint,
            username,
            password,
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

enum Routing {
    Keep,
    Replace,
    Append,
}

struct Built {
    config: SecretJson,
    view: View,
}

// Fields drop in order: the control connection closes before the process is
// killed and reaped, and the executable stays locked until both are gone.
struct Instance {
    client: ControlClient,
    process: Supervised,
    core: Arc<VerifiedCore>,
    api_port: u16,
    ledger: Ledger,
    view: View,
}

impl Instance {
    fn version(&self) -> VersionStamp {
        let stamp = self.ledger.stamp();
        VersionStamp {
            instance_id: stamp.instance_id.clone(),
            epoch: stamp.epoch,
            config_revision: self.ledger.revision,
        }
    }

    /// Settles a write that did not return a clean success by reading the
    /// core's state back. Nothing is ever re-sent on an unknown outcome.
    fn settle(
        &mut self,
        error: RpcError,
        applied: Result<bool, RpcError>,
    ) -> Result<(), CoreError> {
        match (error, applied) {
            (_, Ok(true)) => Ok(()),
            (RpcError::Rejected(_) | RpcError::Forbidden, Ok(false)) => Err(CoreError::Rejected),
            _ => {
                self.ledger.uncertain = true;
                Err(CoreError::DeadlineUnknown)
            }
        }
    }

    async fn add(&mut self, outbound: &EncodedOutbound) -> Result<(), CoreError> {
        match self.client.add_outbound(outbound).await {
            Ok(()) => {}
            Err(RpcError::Unavailable) => return Err(CoreError::Unavailable),
            Err(error) => {
                let present = self
                    .client
                    .list_outbound_tags()
                    .await
                    .map(|tags| tags.contains(outbound.tag()));
                self.settle(error, present)?;
            }
        }
        self.ledger.tags.insert(outbound.tag().to_owned());
        Ok(())
    }

    async fn remove(&mut self, tag: &str) -> Result<(), CoreError> {
        match self.client.remove_outbound(tag).await {
            Ok(()) => {}
            Err(RpcError::Unavailable) => return Err(CoreError::Unavailable),
            Err(error) => {
                let absent = self
                    .client
                    .list_outbound_tags()
                    .await
                    .map(|tags| !tags.contains(tag));
                self.settle(error, absent)?;
            }
        }
        self.ledger.tags.remove(tag);
        Ok(())
    }

    /// Moves an override and confirms it with `GetBalancerInfo`.
    async fn set_override(&mut self, balancer: &str, target: &str) -> Result<(), CoreError> {
        match self.client.override_balancer_target(balancer, target).await {
            Ok(()) | Err(RpcError::Unknown) => {}
            Err(RpcError::Unavailable) => return Err(CoreError::Unavailable),
            Err(error) => return Err(error.into()),
        }
        match self.client.get_balancer_info(balancer).await {
            Ok(info) if info.override_target == target => {
                self.ledger
                    .overrides
                    .insert(balancer.to_owned(), target.to_owned());
                Ok(())
            }
            _ => {
                self.ledger.uncertain = true;
                Err(CoreError::DeadlineUnknown)
            }
        }
    }

    /// Submits a router configuration and confirms the resulting rule tags.
    async fn route(
        &mut self,
        router: &crate::protocols::TypedMessage,
        append: bool,
        expected: &[String],
    ) -> Result<(), CoreError> {
        match self.client.add_rule(router, append).await {
            Ok(()) | Err(RpcError::Unknown) => {}
            Err(RpcError::Unavailable) => return Err(CoreError::Unavailable),
            Err(error) => return Err(error.into()),
        }
        match self.rule_tags().await {
            Ok(tags) if tags == expected => Ok(()),
            _ => {
                self.ledger.uncertain = true;
                self.ledger.routing_unknown = true;
                Err(CoreError::DeadlineUnknown)
            }
        }
    }

    async fn rule_tags(&mut self) -> Result<Vec<String>, RpcError> {
        let rules = self.client.list_rule().await?;
        Ok(rules.into_iter().map(|rule| rule.rule_tag).collect())
    }

    /// Rebuilds the ledger from what the core reports after an unknown outcome.
    async fn resync(&mut self, deadline: Duration) -> Result<(), CoreError> {
        self.client = ControlClient::connect(self.api_port, deadline).await?;
        let tags = self.client.list_outbound_tags().await?;
        self.ledger.tags = tags.into_iter().filter(|tag| is_managed_tag(tag)).collect();
        let balancers: Vec<String> = self.ledger.balancer_tags().map(str::to_owned).collect();
        for balancer in balancers {
            let info = self.client.get_balancer_info(&balancer).await?;
            self.ledger.overrides.insert(balancer, info.override_target);
        }
        if self.rule_tags().await? != self.ledger.rule_tags {
            self.ledger.routing_unknown = true;
        }
        self.ledger.uncertain = false;
        Ok(())
    }
}

/// `ProxyCorePlugin` for a fixed-version Xray core run as a private child process.
///
/// Every method must be awaited inside a Tokio runtime with the I/O and time
/// drivers enabled. Operations are serialized by `&mut self`.
pub struct XrayCoreAdapter<S> {
    options: AdapterOptions,
    context: BuildContext,
    secrets: S,
    desired: Option<Desired>,
    instance: Option<Instance>,
    /// The core exited on its own and the desired state has not been replayed yet.
    replay_due: bool,
    epoch: u64,
}

fn probe_outbound<S: SecretStore>(
    context: &BuildContext,
    secrets: &S,
    snapshot: &Snapshot,
    node: NodeId,
) -> Result<SecretJson, CoreError> {
    let inbound = context
        .inbounds
        .iter()
        .find(|inbound| inbound.probe_only)
        .ok_or(CoreError::UnsupportedCapability)?;
    let node = snapshot
        .nodes
        .iter()
        .find(|entry| entry.id == node)
        .ok_or(CoreError::InvalidConfig)?;
    let single = validate_snapshot(Snapshot {
        revision: snapshot.revision,
        nodes: vec![node.clone()],
        groups: Vec::new(),
        rules: Vec::new(),
    })
    .map_err(|_| CoreError::InvalidConfig)?;
    let mut outbound_defaults = context.outbound_defaults.clone();
    outbound_defaults.dns = Default::default();
    outbound_defaults.dns_target = None;
    let probe = BuildContext {
        platform: context.platform,
        allow_lan: false,
        inbound_options: context.inbound_options.clone(),
        outbound_defaults,
        inbounds: vec![InboundSpec {
            tag: inbound.tag.clone(),
            listen: inbound.listen,
            port: inbound.port,
            protocol: inbound.protocol,
            sniffing: inbound.sniffing,
            probe_only: true,
            probe_credentials: inbound.probe_credentials,
            auth_credentials: None,
        }],
        probe: Some(ProbeSpec {
            inbound_tag: inbound.tag.clone(),
            node_id: node.id,
        }),
        geo_labels: BTreeSet::new(),
        scheduling: SchedulingInput::default(),
    };
    let mut config = SecretJson(
        build_startup_config(&single, &probe, secrets).map_err(|_| CoreError::InvalidConfig)?,
    );
    let outbound = config["outbounds"]
        .as_array_mut()
        .and_then(|outbounds| {
            let index = outbounds.iter().position(|outbound| {
                outbound["tag"]
                    .as_str()
                    .is_some_and(|tag| tag.starts_with("probe/"))
            })?;
            Some(outbounds.swap_remove(index))
        })
        .ok_or(CoreError::InvalidConfig)?;
    Ok(SecretJson(outbound))
}

fn zeroizing_secret_text<S: SecretStore>(
    secrets: &S,
    reference: core_ir::SecretRef,
) -> Result<Zeroizing<String>, CoreError> {
    secrets
        .with_secret(reference, |bytes| {
            std::str::from_utf8(bytes)
                .map(|value| Zeroizing::new(value.to_owned()))
                .map_err(|_| CoreError::InvalidConfig)
        })
        .map_err(|_| CoreError::Unavailable)?
}

impl<S: SecretStore> XrayCoreAdapter<S> {
    /// `context.scheduling` is ignored: targets are set through `set_target`
    /// and `set_round_robin_members`, and every group rejects until then.
    pub fn new(options: AdapterOptions, context: BuildContext, secrets: S) -> Self {
        Self {
            options,
            context,
            secrets,
            desired: None,
            instance: None,
            replay_due: false,
            epoch: 0,
        }
    }

    /// Stamp of the running instance, if any.
    pub fn stamp(&self) -> Option<VersionStamp> {
        self.instance.as_ref().map(Instance::version)
    }

    pub fn configure_inbounds(
        &mut self,
        inbounds: Vec<config::InboundSpec>,
        allow_lan: bool,
        options: config::InboundOptions,
        outbound_defaults: config::OutboundDefaults,
    ) -> Result<(), CoreError> {
        if self.instance.is_some() {
            return Err(CoreError::Unavailable);
        }
        self.context.inbounds = inbounds;
        self.context.allow_lan = allow_lan;
        self.context.inbound_options = options;
        let dns_target = self.context.outbound_defaults.dns_target;
        self.context.outbound_defaults = outbound_defaults;
        self.context.outbound_defaults.dns_target = dns_target;
        Ok(())
    }

    pub fn set_dns_target(&mut self, target: Option<core_ir::Action>) {
        self.context.outbound_defaults.dns_target = target;
        if let Some(desired) = &mut self.desired {
            desired.dns_target = target;
        }
    }

    /// Whether `stamp` was issued by the instance that is running now. A
    /// receipt from an earlier instance must be discarded by its holder.
    pub fn is_current(&self, stamp: &VersionStamp) -> bool {
        self.instance.as_ref().is_some_and(|instance| {
            let current = instance.ledger.stamp();
            current.instance_id == stamp.instance_id && current.epoch == stamp.epoch
        })
    }

    /// Operating-system identifier of the core process. It is not the
    /// instance identity and is only meant for diagnostics.
    pub fn core_process_id(&self) -> Option<u32> {
        self.instance.as_ref().map(|instance| instance.process.id())
    }

    pub fn set_rpc_deadline(&mut self, deadline: Duration) {
        self.options.rpc_deadline = deadline;
        if let Some(instance) = &mut self.instance {
            instance.client.set_deadline(deadline);
        }
    }

    fn running(&mut self) -> Result<&mut Instance, CoreError> {
        self.instance.as_mut().ok_or(CoreError::Unavailable)
    }

    /// Destroys the instance of a core that exited on its own, so its
    /// identity is never reported again. Returns whether a replay is due.
    /// The recorded conversion success for that core's identity is
    /// invalidated with the instance (G 2026-12-16 §6: "停止……均需
    /// 定义失效"): a later global query must not advertise the dead
    /// instance's history.
    fn reap_exited(&mut self) -> bool {
        let exited = self
            .instance
            .as_mut()
            .is_some_and(|instance| instance.process.has_exited());
        if exited {
            self.instance = None;
            self.replay_due = true;
            invalidate_conversion_record();
        }
        self.replay_due
    }

    /// Managed and system outbound tags the core reports.
    pub async fn outbound_tags(&mut self) -> Result<BTreeSet<String>, CoreError> {
        Ok(self.running()?.client.list_outbound_tags().await?)
    }

    pub async fn outbound_traffic(&mut self) -> Result<Vec<OutboundTrafficCounter>, CoreError> {
        let counters = self
            .running()?
            .client
            .query_stats("outbound>>>pool/")
            .await?;
        pool_traffic(&counters)
    }

    /// Captures a lock-free stats query handle for the currently running core instance.
    pub fn prepare_traffic_query(&self) -> Option<PreparedTrafficQuery> {
        let instance = self.instance.as_ref()?;
        let user_inbounds = self
            .context
            .inbounds
            .iter()
            .filter(|inbound| !inbound.probe_only)
            .map(|inbound| inbound.tag.clone())
            .collect();
        Some(PreparedTrafficQuery {
            client: instance.client.stats_client(),
            user_inbounds,
            stamp: instance.version(),
        })
    }

    /// Override and candidates the core reports for a group's balancer.
    pub async fn balancer_info(&mut self, group: GroupId) -> Result<BalancerInfo, CoreError> {
        let instance = self.running()?;
        let balancer = instance
            .view
            .group_balancers
            .get(&group)
            .ok_or(CoreError::InvalidConfig)?
            .clone();
        Ok(instance.client.get_balancer_info(&balancer).await?)
    }

    /// Rule tags the core reports, in evaluation order.
    pub async fn rule_tags(&mut self) -> Result<Vec<String>, CoreError> {
        Ok(self.running()?.rule_tags().await?)
    }

    fn probe_inbound(&self) -> Result<&InboundSpec, CoreError> {
        self.context
            .inbounds
            .iter()
            .find(|inbound| inbound.probe_only)
            .ok_or(CoreError::UnsupportedCapability)
    }

    fn selected_probe_nodes(&self) -> Result<Vec<NodeId>, CoreError> {
        let desired = self.desired.as_ref().ok_or(CoreError::Unavailable)?;
        let mut nodes = desired.probes.clone();
        if nodes.is_empty()
            && let Some(initial) = &self.context.probe
        {
            nodes.insert(initial.node_id);
        }
        if nodes.len() > PROBE_SLOT_LIMIT {
            return Err(CoreError::InvalidConfig);
        }
        if nodes.iter().any(|node| {
            !desired
                .snapshot
                .as_snapshot()
                .nodes
                .iter()
                .any(|candidate| candidate.id == *node)
        }) {
            return Err(CoreError::InvalidConfig);
        }
        Ok(nodes.into_iter().collect())
    }

    fn probe_credentials(&self) -> Result<(Zeroizing<String>, Zeroizing<String>), CoreError> {
        let (username, password) = self
            .probe_inbound()?
            .probe_credentials
            .ok_or(CoreError::UnsupportedCapability)?;
        Ok((
            zeroizing_secret_text(&self.secrets, username)?,
            zeroizing_secret_text(&self.secrets, password)?,
        ))
    }

    /// Returns the fixed slot credentials for the current desired probe set.
    /// Slots are replaced through routing rules on updates; the inbound
    /// accounts themselves remain stable for the lifetime of the instance.
    pub fn probe_routes(&self) -> Result<Vec<ProbeRoute>, CoreError> {
        let inbound = self.probe_inbound()?;
        let port = inbound.port.ok_or(CoreError::InvalidConfig)?;
        let endpoint = SocketAddr::new(inbound.listen, port);
        let (prefix, password) = self.probe_credentials()?;
        self.selected_probe_nodes()?
            .into_iter()
            .enumerate()
            .map(|(slot, node_id)| {
                Ok(ProbeRoute::new(
                    node_id,
                    endpoint,
                    Zeroizing::new(probe_username(&prefix, slot)),
                    password.clone(),
                ))
            })
            .collect()
    }

    fn build(&mut self) -> Result<Built, CoreError> {
        let desired = self.desired.as_ref().ok_or(CoreError::Unavailable)?;
        let (scheduling, rejecting) = desired.scheduling();
        self.context.scheduling = scheduling;
        let selected_probe_nodes = self.selected_probe_nodes()?;
        let mut context = self.context.clone();
        context.outbound_defaults.dns_target = desired.dns_target;
        context.probe = None;
        let mut config = SecretJson(
            build_startup_config(&desired.snapshot, &context, &self.secrets).map_err(|error| {
                match error {
                    config::BuildError::MissingGeoLabel(_) => CoreError::GeoTagMissing,
                    _ => CoreError::InvalidConfig,
                }
            })?,
        );
        let (prefix, _) = if selected_probe_nodes.is_empty() {
            (Zeroizing::new(String::new()), Zeroizing::new(String::new()))
        } else {
            self.probe_credentials()?
        };
        let probe_inbound_tag = self
            .context
            .inbounds
            .iter()
            .find(|inbound| inbound.probe_only)
            .map(|inbound| inbound.tag.clone());
        for (slot, node) in selected_probe_nodes.into_iter().enumerate() {
            let mut probe = probe_outbound(
                &self.context,
                &self.secrets,
                desired.snapshot.as_snapshot(),
                node,
            )?;
            let outbounds = config["outbounds"]
                .as_array_mut()
                .ok_or(CoreError::InvalidConfig)?;
            if !outbounds
                .iter()
                .any(|outbound| outbound["tag"] == probe["tag"])
            {
                outbounds.push(probe.take());
            }
            let inbound_tag = probe_inbound_tag
                .as_ref()
                .ok_or(CoreError::UnsupportedCapability)?;
            let outbound_tag = format!(
                "probe/{}/{revision}",
                node.0,
                revision = desired.snapshot.as_snapshot().revision
            );
            config["routing"]["rules"]
                .as_array_mut()
                .ok_or(CoreError::InvalidConfig)?
                .insert(
                    0,
                    json!({
                        "type": "field",
                        "inboundTag": [inbound_tag],
                        "user": [probe_username(&prefix, slot)],
                        "outboundTag": outbound_tag,
                    }),
                );
        }
        let view = shape(&mut config, desired, &rejecting)?;
        Ok(Built { config, view })
    }

    /// Changes the desired state and proves it can still be generated. A
    /// change that cannot be generated is rolled back, so the adapter never
    /// keeps a goal it cannot reach.
    fn desire(
        &mut self,
        change: impl FnOnce(&mut Desired) -> Result<(), CoreError>,
    ) -> Result<Built, CoreError> {
        let previous = self.desired.clone();
        let changed = match &mut self.desired {
            Some(desired) => change(desired),
            None => Err(CoreError::Unavailable),
        };
        let built = changed.and_then(|()| self.build());
        if built.is_err() {
            self.desired = previous;
        }
        built
    }

    /// Starts a new core instance from the desired state: a safe base whose
    /// first outbound rejects, then the desired outbounds, rules and overrides.
    async fn launch(&mut self, built: Built) -> Result<VersionStamp, CoreError> {
        // A launch is a generation change (new instance_id, epoch
        // bump, possibly a new core path): the previous instance's
        // recorded conversion success is invalidated so the new
        // generation starts at PinnedUnverified (G 2026-12-16 §6:
        // "换核、停止、重放和并发迟到均需定义失效"). Replaying after
        // an own-exit (replay_due) funnels through here too, so the
        // replay path resets the judgment the same way.
        self.instance = None;
        invalidate_conversion_record();
        let Built { mut config, view } = built;
        let api_port = match self.options.api_port {
            Some(port) => port,
            None => free_loopback_port()?,
        };
        config["api"] = json!({
            "tag": "sys/api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": capabilities::CONTROL_SERVICES
        });
        config["stats"] = json!({});
        config["policy"] = json!({
            "system": {
                "statsInboundUplink": true, "statsInboundDownlink": true,
                "statsOutboundUplink": true, "statsOutboundDownlink": true
            }
        });
        config["log"] = core_log_config(self.options.access_log.as_deref());
        let document = config.serialize()?;
        drop(config);

        let path = self.options.core_path.clone();
        let assets = self.options.asset_dir.clone();
        let deadline = self.options.startup_deadline;
        let (core, mut process) = spawn_blocking(move || {
            let core = VerifiedCore::verify(&path, assets.as_deref())?;
            check_config(&core, &document, deadline)?;
            let process = spawn_core(&core, &document)?;
            Ok::<_, CoreError>((Arc::new(core), process))
        })
        .await
        .map_err(|_| CoreError::Unavailable)??;

        self.epoch += 1;
        let stamp = InstanceStamp {
            instance_id: random_id()?,
            epoch: self.epoch,
        };
        // Ready means the core answered a control call. An open port alone
        // proves nothing: another listener may hold it while the core exits.
        let started = Instant::now();
        let (client, tags) = loop {
            if process.has_exited() {
                return Err(CoreError::Unavailable);
            }
            if let Ok(mut client) = ControlClient::connect(api_port, READY_PROBE).await
                && let Ok(tags) = client.list_outbound_tags().await
            {
                client.set_deadline(self.options.rpc_deadline);
                break (client, tags);
            }
            if started.elapsed() >= deadline {
                return Err(CoreError::Unavailable);
            }
            tokio::time::sleep(READY_POLL).await;
        };
        let mut instance = Instance {
            client,
            process,
            core,
            api_port,
            ledger: Ledger::started(stamp, &view),
            view,
        };

        let rules = instance.rule_tags().await?;
        if !instance.view.tags.is_subset(&tags) || rules != instance.view.rule_tags {
            return Err(CoreError::Unavailable);
        }
        let known = instance.ledger.balancer_tags().map(str::to_owned).collect();
        for (balancer, target) in plan(&instance.ledger, &instance.view, &known, false).overrides {
            instance.set_override(&balancer, &target).await?;
        }
        let version = instance.version();
        self.instance = Some(instance);
        self.replay_due = false;
        Ok(version)
    }

    /// Moves the running instance to the desired state without restarting it.
    async fn reconcile(
        &mut self,
        routing: Routing,
        built: Built,
    ) -> Result<ApplyEffect, CoreError> {
        let Built { mut config, view } = built;
        let deadline = self.options.rpc_deadline;
        let convert_deadline = self.options.startup_deadline;
        let instance = self.running()?;
        let ticket = instance.ledger.ticket();
        if instance.ledger.uncertain {
            instance.resync(deadline).await?;
        }
        let step = match routing {
            Routing::Keep | Routing::Replace => instance.ledger.routing_step(&view, false)?,
            Routing::Append => instance.ledger.routing_step(&view, true)?,
        };
        let known: BTreeSet<String> = match step {
            RoutingStep::Keep => instance.ledger.balancer_tags().map(str::to_owned).collect(),
            _ => view.overrides.keys().cloned().collect(),
        };
        let steps = plan(
            &instance.ledger,
            &view,
            &known,
            matches!(step, RoutingStep::Replace),
        );
        if steps.is_empty() && matches!(step, RoutingStep::Keep) {
            instance.ledger.revision = view.revision;
            instance.view = view;
            return Ok(ApplyEffect::Unchanged);
        }

        let mut request = SecretJson(json!({}));
        if !steps.add.is_empty() {
            let outbounds = config["outbounds"]
                .as_array_mut()
                .ok_or(CoreError::InvalidConfig)?;
            let wanted: Vec<Value> = outbounds
                .iter_mut()
                .filter(|outbound| {
                    outbound["tag"]
                        .as_str()
                        .is_some_and(|tag| steps.add.iter().any(|add| add == tag))
                })
                .map(Value::take)
                .collect();
            request["outbounds"] = Value::Array(wanted);
        }
        match &step {
            RoutingStep::Keep => {}
            RoutingStep::Replace => request["routing"] = config["routing"].take(),
            RoutingStep::Append {
                first_rule,
                balancers,
            } => {
                let rules = config["routing"]["rules"]
                    .as_array_mut()
                    .ok_or(CoreError::InvalidConfig)?
                    .split_off(*first_rule);
                request["routing"] = json!({ "rules": rules, "balancers": balancers });
            }
        }
        drop(config);
        // Moving overrides or removing outbounds needs nothing converted.
        let converted = if steps.add.is_empty() && matches!(step, RoutingStep::Keep) {
            ConvertedConfig {
                outbounds: Vec::new(),
                router: None,
            }
        } else {
            let document = request.serialize()?;
            let core = Arc::clone(&instance.core);
            // Single-pass conversion (G 2026-12-16 §6: "lib.rs:991–1010
            // 又解析一次" — 消除重复解析): the Linux channel parses the
            // product ONCE inside the conversion call and hands the
            // parsed structure back together with the bytes; the
            // request-level content checks below (this request's
            // outbound tags, this request's router) consume that same
            // parse, and a missing item both refuses THIS request and
            // invalidates the recorded success (see below).
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            let (_protobuf, converted) =
                spawn_blocking(move || convert_parsed(&core, &document, convert_deadline))
                    .await
                    .map_err(|_| CoreError::Unavailable)??;
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            let converted = {
                let protobuf =
                    spawn_blocking(move || convert_to_protobuf(&core, &document, convert_deadline))
                        .await
                        .map_err(|_| CoreError::Unavailable)??;
                ConvertedConfig::parse(&protobuf)?
            };
            converted
        };
        drop(request);

        for tag in &steps.add {
            let outbound = converted
                .outbounds
                .iter()
                .find(|outbound| outbound.tag() == tag)
                // A decodable product missing THIS request's outbound
                // is a request-level refusal AND a capability
                // invalidation (G 2026-12-16 §6: "可解码缺项……不得
                // 计能力"): the conversion channel could not deliver
                // what this request needed, so the recorded success
                // stops counting until a conversion proves itself
                // again.
                .ok_or_else(|| {
                    invalidate_conversion_record();
                    CoreError::InvalidConfig
                })?;
            instance.add(outbound).await?;
        }
        if !matches!(step, RoutingStep::Keep) {
            let router = converted.router.as_ref().ok_or_else(|| {
                // The same request-level semantics for the router: a
                // decodable product with no router configuration cannot
                // serve a routing request (G: "仅出站、仅路由、全量" —
                // the request decides what must be present).
                invalidate_conversion_record();
                CoreError::InvalidConfig
            })?;
            let expected = instance.ledger.expected_rule_tags(&view, &step);
            let append = matches!(step, RoutingStep::Append { .. });
            instance.route(router, append, &expected).await?;
            if append {
                instance.ledger.routing_appended(&view, expected);
            } else {
                instance.ledger.routing_replaced(&view);
            }
        }
        for (balancer, target) in &steps.overrides {
            instance.set_override(balancer, target).await?;
        }
        for tag in &steps.remove {
            instance.remove(tag).await?;
        }
        instance.ledger.accept(&ticket)?;
        instance.ledger.revision = view.revision;
        instance.view = view;
        Ok(ApplyEffect::Applied)
    }

    /// Applies the desired state. If the core is found dead, a new instance
    /// is started and the whole desired state is replayed into it.
    async fn apply(&mut self, routing: Routing, built: Built) -> Result<ApplyReceipt, CoreError> {
        let effect = if self.reap_exited() {
            self.launch(built).await?;
            ApplyEffect::Applied
        } else {
            match self.reconcile(routing, built).await {
                Err(_) if self.reap_exited() => {
                    let built = self.build()?;
                    self.launch(built).await?;
                    ApplyEffect::Applied
                }
                other => other?,
            }
        };
        Ok(ApplyReceipt {
            stamp: self.running()?.version(),
            effect,
        })
    }

    /// Restarts and replays the desired state if the core exited on its own.
    pub async fn recover(&mut self) -> Result<VersionStamp, CoreError> {
        if self.reap_exited() {
            let built = self.build()?;
            return self.launch(built).await;
        }
        Ok(self.running()?.version())
    }

    /// Sets the healthy members of a round-robin group. The override stays
    /// empty; an empty set leaves the pool empty, which the core rejects.
    pub async fn set_round_robin_members(
        &mut self,
        group: GroupId,
        members: impl IntoIterator<Item = NodeId>,
    ) -> Result<(), CoreError> {
        let target = GroupTarget::RoundRobin(members.into_iter().collect());
        let built = self.desire(|desired| desired.set_target(group, target))?;
        self.apply(Routing::Keep, built).await.map(|_| ())
    }

    /// Sets the nodes that keep a `probe/<node>/<revision>` outbound. The
    /// build context must contain a probe-only inbound.
    pub async fn set_probe_nodes(
        &mut self,
        nodes: impl IntoIterator<Item = NodeId>,
    ) -> Result<(), CoreError> {
        let nodes = nodes.into_iter().collect();
        let built = self.desire(|desired| {
            desired.probes = nodes;
            Ok(())
        })?;
        self.apply(Routing::Keep, built).await.map(|_| ())
    }
}

impl<S: SecretStore + Send> ProxyCorePlugin for XrayCoreAdapter<S> {
    async fn start(&mut self, snapshot: &ValidatedSnapshot) -> Result<VersionStamp, CoreError> {
        if self.desired.is_none() {
            let mut desired = Desired::new(snapshot.clone());
            desired.dns_target = self.context.outbound_defaults.dns_target;
            self.desired = Some(desired);
        }
        let built = self.desire(|desired| {
            desired.snapshot = snapshot.clone();
            Ok(())
        })?;
        self.launch(built).await
    }

    async fn stop(&mut self) -> Result<(), CoreError> {
        self.instance = None;
        self.replay_due = false;
        // Stopping the instance invalidates the recorded conversion
        // success (G 2026-12-16 §6: "停止……均需定义失效"): no later
        // query may count the stopped instance's history.
        invalidate_conversion_record();
        Ok(())
    }

    async fn hot_reload(&mut self, plan: RoutePlan) -> Result<ApplyReceipt, CoreError> {
        let routing = match plan.mode() {
            ReloadMode::Append => Routing::Append,
            ReloadMode::Replace => Routing::Replace,
        };
        let built = self.desire(|desired| {
            desired.snapshot = plan.snapshot().clone();
            if let Some(target) = plan.dns_target() {
                desired.dns_target = target;
            }
            Ok(())
        })?;
        self.apply(routing, built).await
    }

    /// Reconciles outbounds to the delta's snapshot. Core tags are derived
    /// from the generated configuration, not from the delta's tag strings.
    async fn sync_outbounds(&mut self, delta: OutboundDelta) -> Result<ApplyReceipt, CoreError> {
        let built = self.desire(|desired| {
            desired.snapshot = delta.snapshot().clone();
            Ok(())
        })?;
        self.apply(Routing::Keep, built).await
    }

    async fn set_target(&mut self, group: GroupId, target: Target) -> Result<(), CoreError> {
        let built = self.desire(|desired| {
            let target = match target {
                Target::Node(node) => GroupTarget::Winner(node),
                Target::Reject => GroupTarget::Reject,
                Target::NativeRoundRobin => {
                    GroupTarget::RoundRobin(desired.round_robin_members(group))
                }
            };
            desired.set_target(group, target)
        })?;
        self.apply(Routing::Keep, built).await.map(|_| ())
    }

    /// Bytes counted by the running instance since it started. The counters
    /// restart from zero with every new instance; compare `stamp()` to tell.
    async fn get_traffic_stats(&mut self) -> Result<Traffic, CoreError> {
        let user_inbounds: Vec<String> = self
            .context
            .inbounds
            .iter()
            .filter(|inbound| !inbound.probe_only)
            .map(|inbound| inbound.tag.clone())
            .collect();
        let counters = self.running()?.client.query_stats("inbound>>>").await?;
        let total = |direction: &str| {
            user_inbounds
                .iter()
                .map(|tag| format!("inbound>>>{tag}>>>traffic>>>{direction}"))
                .filter_map(|name| counters.iter().find(|counter| counter.name == name))
                .map(|counter| u64::try_from(counter.value).unwrap_or(0))
                .sum()
        };
        Ok(Traffic {
            uplink_bytes: total("uplink"),
            downlink_bytes: total("downlink"),
        })
    }
}

/// The core silences its access log whenever `loglevel` is `none`, so an
/// access sink keeps a non-`none` level and disables the error log instead.
/// A path that is not valid UTF-8 cannot be passed through JSON losslessly
/// and leaves logging off.
fn core_log_config(access_log: Option<&std::path::Path>) -> Value {
    match access_log.and_then(std::path::Path::to_str) {
        Some(path) => json!({
            "access": path, "error": "none", "loglevel": "warning", "dnsLog": false
        }),
        None => json!({ "access": "none", "loglevel": "none" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ir::{Action, DomainMatch, Match, RoutingRule, RuleId};
    use std::io::Write;
    use std::num::NonZeroU64;

    struct NoSecrets;

    impl SecretStore for NoSecrets {
        type Error = ();

        fn put(&mut self, _: &[u8]) -> Result<core_ir::SecretRef, Self::Error> {
            Err(())
        }

        fn with_secret<T>(
            &self,
            _: core_ir::SecretRef,
            _: impl FnOnce(&[u8]) -> T,
        ) -> Result<T, Self::Error> {
            Err(())
        }
    }

    #[test]
    fn access_log_sink_keeps_access_logging_on_and_error_log_off() {
        let path = std::path::Path::new(r"C:\portable\data\logs\core-access.log");
        let enabled = core_log_config(Some(path));
        assert_eq!(enabled["access"], path.to_str().unwrap());
        assert_eq!(enabled["error"], "none");
        assert_ne!(enabled["loglevel"], "none");
        assert_eq!(enabled["dnsLog"], false);
        assert_eq!(
            core_log_config(None),
            json!({ "access": "none", "loglevel": "none" })
        );
    }

    #[test]
    fn missing_geo_asset_returns_specific_error_before_launch() {
        let snapshot = validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: vec![],
            groups: vec![],
            rules: vec![RoutingRule {
                id: RuleId(1),
                enabled: true,
                when: Match {
                    domains: vec![DomainMatch::GeoSite("missing".to_owned())],
                    ..Default::default()
                },
                action: Action::Direct,
            }],
        })
        .unwrap_or_else(|_| panic!("valid routing snapshot"));
        let context = BuildContext {
            platform: config::RuntimePlatform::Windows,
            allow_lan: false,
            inbound_options: Default::default(),
            outbound_defaults: Default::default(),
            inbounds: vec![],
            probe: None,
            geo_labels: BTreeSet::new(),
            scheduling: SchedulingInput::default(),
        };
        let mut adapter = XrayCoreAdapter::new(AdapterOptions::new("unused"), context, NoSecrets);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(matches!(
            runtime.block_on(adapter.start(&snapshot)),
            Err(CoreError::GeoTagMissing)
        ));
        assert!(adapter.stamp().is_none());
    }

    #[test]
    fn outbound_traffic_accepts_only_pool_node_tags() {
        let counter = |name: &str, value| rpc::StatCounter {
            name: name.to_owned(),
            value,
        };
        let result = pool_traffic(&[
            counter("outbound>>>pool/5/7/2>>>traffic>>>uplink", 10),
            counter("outbound>>>pool/5/7/2>>>traffic>>>downlink", 20),
            counter("outbound>>>pool/node-7/7/2>>>traffic>>>uplink", 30),
            counter("outbound>>>probe/7/2>>>traffic>>>uplink", 900),
            counter("outbound>>>pool/node-8/7/2>>>traffic>>>uplink", 900),
            counter("outbound>>>pool/5/7/2/extra>>>traffic>>>uplink", 900),
        ])
        .ok()
        .unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|item| item.node_id == NodeId(7)));
        assert_eq!(result.iter().map(|item| item.uplink_bytes).sum::<u64>(), 40);
        assert_eq!(
            result.iter().map(|item| item.downlink_bytes).sum::<u64>(),
            20
        );
        assert!(pool_traffic(&[counter("outbound>>>pool/5/7/2>>>traffic>>>uplink", -1)]).is_err());
    }

    #[test]
    fn secret_buffer_keeps_its_content_across_growth() {
        let mut buffer = SecretBuf::with_capacity(2);
        buffer.extend(b"ab");
        buffer.extend(b"cdef");
        write!(buffer, "{}", 7).unwrap();
        assert_eq!(buffer.len(), 7);
        assert_eq!(buffer.as_slice(), b"abcdef7");
        assert_eq!(*buffer.into_inner(), *b"abcdef7");
    }

    #[test]
    fn erasing_a_configuration_clears_every_string_value() {
        let mut config = json!({
            "outbounds": [{ "tag": "pool/1/7/1", "settings": { "password": "fixture-password" } }],
            "port": 443
        });
        erase(&mut config);
        assert_eq!(config["outbounds"][0]["settings"]["password"], "");
        assert_eq!(config["outbounds"][0]["tag"], "");
        assert_eq!(config["port"], 443);
        assert!(!config.to_string().contains("fixture-password"));
    }
}
