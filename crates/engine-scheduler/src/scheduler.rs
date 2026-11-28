use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use core_ir::{GroupId, Member, NodeId, Strategy, ValidatedSnapshot};
use plugin_sdk::error::CoreError;
use plugin_sdk::plan::VersionStamp;
use plugin_sdk::{ProxyCorePlugin, SecretStore, Target};
use plugin_xray::{ProbeRoute, XrayCoreAdapter};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::health::{HealthState, HealthTable, MAX_CONCURRENCY, ProbePolicy};
use crate::probe::{ProbeFailure, ProbeResult, ProbeTransport};

#[derive(Clone, PartialEq, Eq)]
struct InstanceKey {
    instance_id: String,
    epoch: u64,
}

impl InstanceKey {
    fn from(stamp: &VersionStamp) -> Self {
        Self {
            instance_id: stamp.instance_id.clone(),
            epoch: stamp.epoch,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LowestHysteresis {
    candidate: NodeId,
    rounds: u8,
}

#[derive(Clone, PartialEq, Eq)]
enum WinnerTarget {
    Node(NodeId),
    Reject,
}

pub trait SchedulerCore: ProxyCorePlugin {
    fn set_dns_target(&mut self, _target: Option<core_ir::Action>) {}
    fn configure_inbounds(
        &mut self,
        _inbounds: Vec<plugin_xray::config::InboundSpec>,
        _allow_lan: bool,
        _options: plugin_xray::config::InboundOptions,
        _outbound_defaults: plugin_xray::config::OutboundDefaults,
    ) -> Result<(), CoreError> {
        Err(CoreError::UnsupportedCapability)
    }
    fn current_stamp(&self) -> Option<VersionStamp>;
    fn outbound_traffic(
        &mut self,
    ) -> impl Future<Output = Result<Vec<plugin_xray::OutboundTrafficCounter>, CoreError>> + Send;
    fn probe_routes(&self) -> Result<Vec<ProbeRoute>, CoreError>;
    fn replace_probe_nodes(
        &mut self,
        nodes: Vec<NodeId>,
    ) -> impl Future<Output = Result<(), CoreError>> + Send;
    fn recover(&mut self) -> impl Future<Output = Result<VersionStamp, CoreError>> + Send;
    fn set_round_robin_members(
        &mut self,
        group: GroupId,
        members: Vec<NodeId>,
    ) -> impl Future<Output = Result<(), CoreError>> + Send;
}

impl<S: SecretStore + Send> SchedulerCore for XrayCoreAdapter<S> {
    fn set_dns_target(&mut self, target: Option<core_ir::Action>) {
        XrayCoreAdapter::set_dns_target(self, target);
    }
    fn configure_inbounds(
        &mut self,
        inbounds: Vec<plugin_xray::config::InboundSpec>,
        allow_lan: bool,
        options: plugin_xray::config::InboundOptions,
        outbound_defaults: plugin_xray::config::OutboundDefaults,
    ) -> Result<(), CoreError> {
        XrayCoreAdapter::configure_inbounds(self, inbounds, allow_lan, options, outbound_defaults)
    }

    fn current_stamp(&self) -> Option<VersionStamp> {
        self.stamp()
    }

    fn outbound_traffic(
        &mut self,
    ) -> impl Future<Output = Result<Vec<plugin_xray::OutboundTrafficCounter>, CoreError>> + Send
    {
        XrayCoreAdapter::outbound_traffic(self)
    }

    fn probe_routes(&self) -> Result<Vec<ProbeRoute>, CoreError> {
        XrayCoreAdapter::probe_routes(self)
    }

    fn replace_probe_nodes(
        &mut self,
        nodes: Vec<NodeId>,
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        XrayCoreAdapter::set_probe_nodes(self, nodes)
    }

    fn recover(&mut self) -> impl Future<Output = Result<VersionStamp, CoreError>> + Send {
        XrayCoreAdapter::recover(self)
    }

    fn set_round_robin_members(
        &mut self,
        group: GroupId,
        members: Vec<NodeId>,
    ) -> impl Future<Output = Result<(), CoreError>> + Send {
        XrayCoreAdapter::set_round_robin_members(self, group, members)
    }
}

pub struct CycleResult {
    pub probed: usize,
    pub applied_groups: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HealthObservation {
    pub node_id: NodeId,
    pub state: HealthState,
    pub latency: Option<Duration>,
    pub observed_at: Option<Duration>,
    pub consecutive_failures: u8,
    pub recovery_successes: u8,
}

/// Single-writer scheduling actor. The core remains the only traffic-plane
/// authority; this type serializes health observations and target decisions.
pub struct Scheduler<C> {
    core: C,
    snapshot: Option<ValidatedSnapshot>,
    health: HealthTable,
    prober: Arc<dyn ProbeTransport>,
    clock: Arc<dyn Clock>,
    target_url: Zeroizing<String>,
    policy: ProbePolicy,
    instance: Option<InstanceKey>,
    config_revision: u64,
    winner: BTreeMap<GroupId, WinnerTarget>,
    round_robin: BTreeMap<GroupId, BTreeSet<NodeId>>,
    lowest_candidate: BTreeMap<GroupId, LowestHysteresis>,
}

impl<C: SchedulerCore + Send> Scheduler<C> {
    pub fn new(
        core: C,
        prober: Arc<dyn ProbeTransport>,
        clock: Arc<dyn Clock>,
        target_url: Zeroizing<String>,
    ) -> Self {
        Self {
            core,
            snapshot: None,
            health: HealthTable::default(),
            prober,
            clock,
            target_url,
            policy: ProbePolicy::default(),
            instance: None,
            config_revision: 0,
            winner: BTreeMap::new(),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        }
    }

    pub fn core(&self) -> &C {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut C {
        &mut self.core
    }

    pub fn health_state(&self, node: NodeId) -> Option<HealthState> {
        self.health.get(node).map(|health| health.state())
    }

    pub fn policy(&self) -> ProbePolicy {
        self.policy
    }

    pub fn set_policy(&mut self, policy: ProbePolicy) -> Result<(), CoreError> {
        if !policy.is_valid() {
            return Err(CoreError::InvalidConfig);
        }
        self.policy = policy;
        Ok(())
    }

    pub fn health_observations(&self) -> Vec<HealthObservation> {
        self.snapshot
            .as_ref()
            .map(|snapshot| {
                snapshot
                    .as_snapshot()
                    .nodes
                    .iter()
                    .filter_map(|node| {
                        self.health.get(node.id).map(|health| HealthObservation {
                            node_id: node.id,
                            state: health.state(),
                            latency: health.last_rtt(),
                            observed_at: health.last_observed_at(),
                            consecutive_failures: health.consecutive_failures(),
                            recovery_successes: health.recovery_successes(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn selected_node(&self, group: GroupId) -> Option<NodeId> {
        match self.winner.get(&group) {
            Some(WinnerTarget::Node(node)) => Some(*node),
            Some(WinnerTarget::Reject) | None => None,
        }
    }

    pub async fn start(&mut self, snapshot: ValidatedSnapshot) -> Result<VersionStamp, CoreError> {
        let stamp = self.core.start(&snapshot).await?;
        self.accept_snapshot(snapshot, &stamp).await?;
        Ok(stamp)
    }

    /// Records a snapshot already applied by the host/core adapter. A process
    /// restart resets health; a revision-only change preserves matching nodes.
    pub async fn accept_snapshot(
        &mut self,
        snapshot: ValidatedSnapshot,
        stamp: &VersionStamp,
    ) -> Result<(), CoreError> {
        let current = self.core.current_stamp().ok_or(CoreError::Unavailable)?;
        if InstanceKey::from(stamp) != InstanceKey::from(&current)
            || stamp.config_revision != current.config_revision
        {
            return Err(CoreError::DiskMemoryDiverged);
        }
        let changed_instance = self
            .instance
            .as_ref()
            .is_none_or(|previous| previous != &InstanceKey::from(stamp));
        if changed_instance {
            self.health.reset();
        } else if let Some(previous) = &self.snapshot {
            for node in snapshot.as_snapshot().nodes.iter() {
                let changed = previous
                    .as_snapshot()
                    .nodes
                    .iter()
                    .find(|entry| entry.id == node.id)
                    .is_some_and(|entry| {
                        entry.fingerprint != node.fingerprint
                            || entry.has_missing_secrets() != node.has_missing_secrets()
                    });
                if changed {
                    self.health.reset_node(node.id);
                }
            }
        }
        self.config_revision = stamp.config_revision;
        self.health.retain_nodes(
            snapshot
                .as_snapshot()
                .nodes
                .iter()
                .filter(|node| !node.has_missing_secrets())
                .map(|node| node.id),
        );
        self.snapshot = Some(snapshot);
        if changed_instance {
            self.fail_closed().await?;
        }
        let nodes = self
            .snapshot
            .as_ref()
            .ok_or(CoreError::Unavailable)?
            .as_snapshot()
            .nodes
            .iter()
            .filter(|node| !node.has_missing_secrets())
            .map(|node| node.id)
            .take(MAX_CONCURRENCY)
            .collect();
        self.core.replace_probe_nodes(nodes).await?;
        self.reconcile().await?;
        self.instance = Some(InstanceKey::from(stamp));
        Ok(())
    }

    async fn fail_closed(&mut self) -> Result<(), CoreError> {
        let groups = self
            .snapshot
            .as_ref()
            .ok_or(CoreError::Unavailable)?
            .as_snapshot()
            .groups
            .clone();
        for group in groups {
            if matches!(group.strategy, Strategy::RoundRobin) {
                self.core
                    .set_round_robin_members(group.id, Vec::new())
                    .await?;
                self.round_robin.insert(group.id, BTreeSet::new());
            } else {
                self.core.set_target(group.id, Target::Reject).await?;
                self.winner.insert(group.id, WinnerTarget::Reject);
            }
        }
        self.lowest_candidate.clear();
        Ok(())
    }

    /// Runs one bounded probe wave. With more than 16 nodes, a completed slot
    /// is immediately reused, so there are never more than 16 futures/jobs and
    /// no backlog of later tick generations.
    pub async fn probe_round(&mut self) -> Result<CycleResult, CoreError> {
        let stamp = self.core.recover().await?;
        if self
            .instance
            .as_ref()
            .is_none_or(|instance| instance != &InstanceKey::from(&stamp))
        {
            let snapshot = self
                .snapshot
                .as_ref()
                .ok_or(CoreError::Unavailable)?
                .clone();
            self.accept_snapshot(snapshot, &stamp).await?;
        }
        if stamp.config_revision != self.config_revision {
            return Err(CoreError::DiskMemoryDiverged);
        }
        let now = self.clock.now();
        let due: Vec<NodeId> = self.health.due_after(now, self.policy.period).collect();
        self.probe_nodes(due).await
    }

    pub async fn probe_round_for(
        &mut self,
        nodes: impl IntoIterator<Item = NodeId>,
    ) -> Result<CycleResult, CoreError> {
        self.probe_nodes(nodes.into_iter().collect()).await
    }

    async fn probe_nodes(&mut self, due: Vec<NodeId>) -> Result<CycleResult, CoreError> {
        let mut probed = 0;
        let available: BTreeSet<_> = self
            .snapshot
            .as_ref()
            .ok_or(CoreError::Unavailable)?
            .as_snapshot()
            .nodes
            .iter()
            .filter(|node| !node.has_missing_secrets())
            .map(|node| node.id)
            .collect();
        let wanted: BTreeSet<_> = due
            .into_iter()
            .filter(|id| available.contains(id))
            .collect();
        let timeout = self.policy.timeout;
        let due: Vec<_> = wanted.into_iter().collect();
        for batch in due.chunks(self.policy.concurrency) {
            self.core.replace_probe_nodes(batch.to_vec()).await?;
            let mut tasks = JoinSet::new();
            for route in self.core.probe_routes()? {
                let prober = Arc::clone(&self.prober);
                let target = self.target_url.clone();
                tasks.spawn_blocking(move || {
                    (
                        route.node_id(),
                        prober.probe(&route, target.as_str(), timeout),
                    )
                });
            }
            while let Some(result) = tasks.join_next().await {
                let (node, result) = result.map_err(|_| CoreError::Unavailable)?;
                Self::record(
                    &mut self.health,
                    node,
                    self.clock.now(),
                    result,
                    self.policy,
                );
                probed += 1;
            }
        }
        let applied_groups = self.reconcile().await?;
        Ok(CycleResult {
            probed,
            applied_groups,
        })
    }

    /// Drives the default 30-second production cadence. The host cancels the
    /// task by aborting its join handle; there is no unbounded detached work.
    pub async fn run(&mut self) -> Result<(), CoreError> {
        loop {
            let next = tokio::time::Instant::now() + self.policy.period;
            self.probe_round().await?;
            tokio::time::sleep_until(next).await;
        }
    }

    pub async fn stop(&mut self) -> Result<(), CoreError> {
        self.core.stop().await
    }

    fn record(
        health: &mut HealthTable,
        node: NodeId,
        observed_at: Duration,
        result: ProbeResult,
        policy: ProbePolicy,
    ) {
        let entry = health.get_mut(node);
        match result {
            Ok(rtt) => entry.success_with_threshold(observed_at, rtt, policy.successes_to_healthy),
            Err(ProbeFailure::Timeout | ProbeFailure::Rejected | ProbeFailure::Transport) => {
                entry.failure_with_threshold(observed_at, policy.failures_to_unhealthy)
            }
        }
    }

    fn members(group: &core_ir::ProxyGroup) -> impl Iterator<Item = NodeId> + '_ {
        group.members.iter().filter_map(|member| match member {
            Member::Node(node) => Some(*node),
            Member::Group(_) => None,
        })
    }

    async fn reconcile(&mut self) -> Result<usize, CoreError> {
        let groups = self
            .snapshot
            .as_ref()
            .ok_or(CoreError::Unavailable)?
            .as_snapshot()
            .groups
            .clone();
        let mut applied = 0;
        for group in groups {
            match group.strategy {
                Strategy::Failover => {
                    let next = Self::members(&group)
                        .find(|node| {
                            self.health
                                .get(*node)
                                .is_some_and(|health| health.eligible_for_single_winner())
                        })
                        .map(WinnerTarget::Node)
                        .unwrap_or(WinnerTarget::Reject);
                    if self.winner.get(&group.id) != Some(&next) {
                        let target = match next {
                            WinnerTarget::Node(node) => Target::Node(node),
                            WinnerTarget::Reject => Target::Reject,
                        };
                        self.core.set_target(group.id, target).await?;
                        self.winner.insert(group.id, next);
                        applied += 1;
                    }
                }
                Strategy::LowestLatency { tolerance } => {
                    if tolerance > Duration::from_millis(5_000) {
                        return Err(CoreError::InvalidConfig);
                    }
                    let next = self.lowest_latency_target(&group)?;
                    if self.winner.get(&group.id) != Some(&next) {
                        let target = match next {
                            WinnerTarget::Node(node) => Target::Node(node),
                            WinnerTarget::Reject => Target::Reject,
                        };
                        self.core.set_target(group.id, target).await?;
                        self.winner.insert(group.id, next);
                        applied += 1;
                    }
                }
                Strategy::RoundRobin => {
                    let members: BTreeSet<NodeId> = Self::members(&group)
                        .filter(|node| {
                            self.health
                                .get(*node)
                                .is_some_and(|health| health.eligible_for_round_robin())
                        })
                        .collect();
                    if self.round_robin.get(&group.id) != Some(&members) {
                        self.core
                            .set_round_robin_members(group.id, members.iter().copied().collect())
                            .await?;
                        self.round_robin.insert(group.id, members);
                        applied += 1;
                    }
                }
            }
        }
        Ok(applied)
    }

    fn lowest_latency_target(
        &mut self,
        group: &core_ir::ProxyGroup,
    ) -> Result<WinnerTarget, CoreError> {
        let members: Vec<NodeId> = Self::members(group).collect();
        let current = self.winner.get(&group.id).and_then(|target| match target {
            WinnerTarget::Node(node) => Some(*node),
            WinnerTarget::Reject => None,
        });
        let mut candidates: Vec<(NodeId, Duration, usize)> = members
            .iter()
            .enumerate()
            .filter_map(|(order, node)| {
                let health = self.health.get(*node)?;
                if health.eligible_for_single_winner() {
                    health.last_rtt().map(|rtt| (*node, rtt, order))
                } else {
                    None
                }
            })
            .collect();
        candidates.sort_by_key(|(_, rtt, order)| (*rtt, *order));
        let Some((best, best_rtt, _)) = candidates.first().copied() else {
            self.lowest_candidate.remove(&group.id);
            return Ok(WinnerTarget::Reject);
        };
        let current_rtt = current
            .and_then(|node| self.health.get(node))
            .and_then(|health| {
                health
                    .eligible_for_single_winner()
                    .then(|| health.last_rtt())
                    .flatten()
            });
        let Some(current_rtt) = current_rtt else {
            self.lowest_candidate.remove(&group.id);
            return Ok(WinnerTarget::Node(best));
        };
        let Some(current_node) = current else {
            return Err(CoreError::DiskMemoryDiverged);
        };
        let Strategy::LowestLatency { tolerance } = group.strategy else {
            return Err(CoreError::InvalidConfig);
        };
        let improve_by_more_than_tolerance = best_rtt
            .checked_add(tolerance)
            .is_none_or(|bound| bound < current_rtt);
        if best == current_node || !improve_by_more_than_tolerance {
            self.lowest_candidate.remove(&group.id);
            return Ok(WinnerTarget::Node(current_node));
        }
        let candidate = match self.lowest_candidate.get(&group.id) {
            Some(existing) if existing.candidate == best => LowestHysteresis {
                candidate: best,
                rounds: existing.rounds.saturating_add(1),
            },
            _ => LowestHysteresis {
                candidate: best,
                rounds: 1,
            },
        };
        if candidate.rounds >= 2 {
            self.lowest_candidate.remove(&group.id);
            Ok(WinnerTarget::Node(best))
        } else {
            self.lowest_candidate.insert(group.id, candidate);
            Ok(WinnerTarget::Node(current_node))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MonotonicClock;
    use crate::health::{FAILURES_TO_UNHEALTHY, NodeHealth};
    use crate::probe::ProbeFailure;
    use core_ir::{
        CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, LinkOptions, Node,
        NodeState, Protocol, ProtocolOptions, ProxyGroup, SecretRef, Security, SecurityOptions,
        Snapshot, Transport, TransportOptions,
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::runtime::Builder;

    struct FakeClock;

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
    }

    fn target(state: &mut NodeHealth, success: Option<Duration>, now: Duration) {
        match success {
            Some(rtt) => state.success(now, rtt),
            None => state.failure(now),
        }
    }

    #[test]
    fn lowest_latency_respects_exact_fifty_ms_and_two_round_hysteresis() {
        let mut health = HealthTable::default();
        target(
            health.get_mut(NodeId(1)),
            Some(Duration::from_millis(100)),
            Duration::ZERO,
        );
        target(
            health.get_mut(NodeId(2)),
            Some(Duration::from_millis(50)),
            Duration::ZERO,
        );
        let mut group = core_ir::ProxyGroup {
            id: GroupId(1),
            name: "latency".to_owned(),
            strategy: Strategy::LowestLatency {
                tolerance: Duration::from_millis(50),
            },
            members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
        };
        let mut scheduler = Scheduler {
            core: DummyCore::default(),
            snapshot: None,
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("http://fixture.invalid".to_owned()),
            policy: ProbePolicy::default(),
            instance: None,
            config_revision: 0,
            winner: BTreeMap::from([(group.id, WinnerTarget::Node(NodeId(1)))]),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        assert!(matches!(
            scheduler.lowest_latency_target(&group).ok().unwrap(),
            WinnerTarget::Node(node) if node == NodeId(1)
        ));
        target(
            scheduler.health.get_mut(NodeId(2)),
            Some(Duration::from_millis(49)),
            Duration::ZERO,
        );
        assert!(matches!(
            scheduler.lowest_latency_target(&group).ok().unwrap(),
            WinnerTarget::Node(node) if node == NodeId(1)
        ));
        assert!(matches!(
            scheduler.lowest_latency_target(&group).ok().unwrap(),
            WinnerTarget::Node(node) if node == NodeId(2)
        ));
        scheduler
            .winner
            .insert(group.id, WinnerTarget::Node(NodeId(1)));
        group.strategy = Strategy::LowestLatency {
            tolerance: Duration::from_millis(100),
        };
        for _ in 0..2 {
            assert!(matches!(
                scheduler.lowest_latency_target(&group).ok().unwrap(),
                WinnerTarget::Node(node) if node == NodeId(1)
            ));
        }
    }

    #[test]
    fn lowest_latency_switches_immediately_if_current_is_unhealthy() {
        let mut health = HealthTable::default();
        for (node, rtt) in [
            (NodeId(1), Duration::from_millis(100)),
            (NodeId(2), Duration::from_millis(80)),
        ] {
            target(health.get_mut(node), Some(rtt), Duration::ZERO);
        }
        for _ in 0..3 {
            target(health.get_mut(NodeId(1)), None, Duration::ZERO);
        }
        let group = core_ir::ProxyGroup {
            id: GroupId(1),
            name: "latency".to_owned(),
            strategy: Strategy::LowestLatency {
                tolerance: Duration::from_millis(50),
            },
            members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
        };
        let mut scheduler = Scheduler {
            core: DummyCore::default(),
            snapshot: None,
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(MonotonicClock::default()),
            target_url: Zeroizing::new("http://fixture.invalid".to_owned()),
            policy: ProbePolicy::default(),
            instance: None,
            config_revision: 0,
            winner: BTreeMap::from([(group.id, WinnerTarget::Node(NodeId(1)))]),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        assert!(matches!(
            scheduler.lowest_latency_target(&group).ok().unwrap(),
            WinnerTarget::Node(node) if node == NodeId(2)
        ));
    }

    struct NoopProber;

    impl ProbeTransport for NoopProber {
        fn probe(&self, _: &ProbeRoute, _: &str, _: Duration) -> ProbeResult {
            Err(ProbeFailure::Transport)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RecordedTarget {
        Node(NodeId),
        Reject,
        NativeRoundRobin,
    }

    #[derive(Default)]
    struct DummyCore {
        instance_id: String,
        epoch: u64,
        revision: u64,
        bound: Vec<NodeId>,
        batches: Vec<usize>,
        targets: BTreeMap<GroupId, RecordedTarget>,
        round_robin: BTreeMap<GroupId, BTreeSet<NodeId>>,
    }

    impl DummyCore {
        fn running(epoch: u64, revision: u64) -> Self {
            Self {
                instance_id: format!("instance-{epoch}"),
                epoch,
                revision,
                ..Self::default()
            }
        }
    }

    impl ProxyCorePlugin for DummyCore {
        async fn start(&mut self, snapshot: &ValidatedSnapshot) -> Result<VersionStamp, CoreError> {
            self.instance_id = "started".to_owned();
            self.epoch += 1;
            self.revision = snapshot.as_snapshot().revision.get();
            Ok(VersionStamp {
                instance_id: self.instance_id.clone(),
                epoch: self.epoch,
                config_revision: self.revision,
            })
        }

        async fn stop(&mut self) -> Result<(), CoreError> {
            Ok(())
        }

        async fn hot_reload(
            &mut self,
            _: plugin_sdk::plan::RoutePlan,
        ) -> Result<plugin_sdk::plan::ApplyReceipt, CoreError> {
            unreachable!()
        }

        async fn sync_outbounds(
            &mut self,
            _: plugin_sdk::plan::OutboundDelta,
        ) -> Result<plugin_sdk::plan::ApplyReceipt, CoreError> {
            unreachable!()
        }

        async fn set_target(&mut self, group: GroupId, target: Target) -> Result<(), CoreError> {
            let target = match target {
                Target::Node(node) => RecordedTarget::Node(node),
                Target::Reject => RecordedTarget::Reject,
                Target::NativeRoundRobin => RecordedTarget::NativeRoundRobin,
            };
            self.targets.insert(group, target);
            Ok(())
        }

        async fn get_traffic_stats(&mut self) -> Result<plugin_sdk::Traffic, CoreError> {
            unreachable!()
        }
    }

    impl SchedulerCore for DummyCore {
        fn current_stamp(&self) -> Option<VersionStamp> {
            (!self.instance_id.is_empty()).then(|| VersionStamp {
                instance_id: self.instance_id.clone(),
                epoch: self.epoch,
                config_revision: self.revision,
            })
        }

        async fn outbound_traffic(
            &mut self,
        ) -> Result<Vec<plugin_xray::OutboundTrafficCounter>, CoreError> {
            Ok(Vec::new())
        }

        fn probe_routes(&self) -> Result<Vec<ProbeRoute>, CoreError> {
            Ok(self
                .bound
                .iter()
                .enumerate()
                .map(|(slot, node)| {
                    ProbeRoute::new(
                        *node,
                        SocketAddr::from((Ipv4Addr::LOCALHOST, 19111)),
                        Zeroizing::new(format!("probe-slot/{slot}")),
                        Zeroizing::new("password".to_owned()),
                    )
                })
                .collect())
        }

        async fn replace_probe_nodes(&mut self, nodes: Vec<NodeId>) -> Result<(), CoreError> {
            assert!(nodes.len() <= MAX_CONCURRENCY);
            self.batches.push(nodes.len());
            self.bound = nodes;
            Ok(())
        }

        async fn recover(&mut self) -> Result<VersionStamp, CoreError> {
            self.current_stamp().ok_or(CoreError::Unavailable)
        }

        async fn set_round_robin_members(
            &mut self,
            group: GroupId,
            members: Vec<NodeId>,
        ) -> Result<(), CoreError> {
            self.round_robin
                .insert(group, members.into_iter().collect());
            Ok(())
        }
    }

    fn node(id: u64) -> Node {
        let port = 1000 + id as u16;
        let endpoint = Endpoint::new("example.invalid", port).unwrap();
        let credential_id = CredentialId::from_bytes([id as u8; 32]);
        let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
            protocol: Protocol::Trojan,
            address: endpoint.address(),
            port,
            credential_id: credential_id.as_bytes(),
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
        })
        .unwrap();
        Node {
            id: NodeId(id),
            display_name: DisplayName::new(format!("node-{id}")).unwrap(),
            endpoint,
            protocol: Protocol::Trojan,
            options: ProtocolOptions::Trojan,
            credentials: SecretRef::from_stored(id),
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
        }
    }

    fn snapshot(nodes: u64, groups: Vec<ProxyGroup>) -> ValidatedSnapshot {
        core_ir::validate_snapshot(Snapshot {
            revision: NonZeroU64::new(1).unwrap(),
            nodes: (1..=nodes).map(node).collect(),
            groups,
            rules: Vec::new(),
        })
        .unwrap()
    }

    struct CountingProber {
        active: AtomicUsize,
        maximum: AtomicUsize,
    }

    impl ProbeTransport for CountingProber {
        fn probe(&self, _: &ProbeRoute, _: &str, _: Duration) -> ProbeResult {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.maximum.fetch_max(active, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(Duration::from_millis(10))
        }
    }

    #[test]
    fn more_than_sixteen_nodes_are_probed_in_bounded_batches() {
        let prober = Arc::new(CountingProber {
            active: AtomicUsize::new(0),
            maximum: AtomicUsize::new(0),
        });
        let stamp = VersionStamp {
            instance_id: "instance-1".to_owned(),
            epoch: 1,
            config_revision: 1,
        };
        let mut health = HealthTable::default();
        for node in 1..=20 {
            health.get_mut(NodeId(node));
        }
        let mut scheduler = Scheduler {
            core: DummyCore::running(1, 1),
            snapshot: Some(snapshot(20, Vec::new())),
            health,
            prober: prober.clone(),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("https://probe.invalid/204".to_owned()),
            policy: ProbePolicy::default(),
            instance: Some(InstanceKey::from(&stamp)),
            config_revision: 1,
            winner: BTreeMap::new(),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        let result = Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(scheduler.probe_round())
            .ok()
            .unwrap();
        assert_eq!(result.probed, 20);
        assert!(prober.maximum.load(Ordering::SeqCst) <= MAX_CONCURRENCY);
        assert_eq!(scheduler.core.batches, [16, 4]);
    }

    #[test]
    fn all_unhealthy_groups_fail_closed_and_rr_is_healthy_only() {
        let groups = vec![
            ProxyGroup {
                id: GroupId(1),
                name: "failover".to_owned(),
                strategy: Strategy::Failover,
                members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
            },
            ProxyGroup {
                id: GroupId(2),
                name: "round-robin".to_owned(),
                strategy: Strategy::RoundRobin,
                members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
            },
        ];
        let mut health = HealthTable::default();
        health
            .get_mut(NodeId(1))
            .success(Duration::ZERO, Duration::from_millis(10));
        health
            .get_mut(NodeId(2))
            .success(Duration::ZERO, Duration::from_millis(12));
        health.get_mut(NodeId(2)).failure(Duration::from_secs(1));
        for node in [NodeId(1), NodeId(2)] {
            for _ in 0..FAILURES_TO_UNHEALTHY {
                health.get_mut(node).failure(Duration::from_secs(2));
            }
        }
        let mut scheduler = Scheduler {
            core: DummyCore::running(1, 1),
            snapshot: Some(snapshot(2, groups)),
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("https://fixture.invalid/204".to_owned()),
            policy: ProbePolicy::default(),
            instance: Some(InstanceKey {
                instance_id: "instance-1".to_owned(),
                epoch: 1,
            }),
            config_revision: 1,
            winner: BTreeMap::from([(GroupId(1), WinnerTarget::Node(NodeId(1)))]),
            round_robin: BTreeMap::from([(
                GroupId(2),
                [NodeId(1), NodeId(2)].into_iter().collect(),
            )]),
            lowest_candidate: BTreeMap::new(),
        };
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(scheduler.reconcile())
            .ok()
            .unwrap();
        assert!(scheduler.core.targets.get(&GroupId(1)) == Some(&RecordedTarget::Reject));
        assert!(
            scheduler
                .core
                .round_robin
                .get(&GroupId(2))
                .is_some_and(BTreeSet::is_empty)
        );
    }

    #[test]
    fn missing_secrets_remove_healthy_nodes_from_groups_and_probes() {
        let groups = vec![ProxyGroup {
            id: GroupId(1),
            name: "failover".to_owned(),
            strategy: Strategy::Failover,
            members: vec![Member::Node(NodeId(1))],
        }];
        let previous = snapshot(1, groups);
        let mut next = previous.as_snapshot().clone();
        next.revision = NonZeroU64::new(2).unwrap();
        next.nodes[0].credentials = SecretRef::Missing;
        let next = core_ir::validate_snapshot(next).unwrap();
        let mut health = HealthTable::default();
        health
            .get_mut(NodeId(1))
            .success(Duration::ZERO, Duration::from_millis(10));
        let mut scheduler = Scheduler {
            core: DummyCore::running(1, 2),
            snapshot: Some(previous),
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("https://fixture.invalid/204".to_owned()),
            policy: ProbePolicy::default(),
            instance: Some(InstanceKey {
                instance_id: "instance-1".to_owned(),
                epoch: 1,
            }),
            config_revision: 1,
            winner: BTreeMap::from([(GroupId(1), WinnerTarget::Node(NodeId(1)))]),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let stamp = scheduler.core.current_stamp().unwrap();
        assert!(
            runtime
                .block_on(scheduler.accept_snapshot(next, &stamp))
                .is_ok()
        );
        assert!(scheduler.core.bound.is_empty());
        assert!(scheduler.health.get(NodeId(1)).is_none());
        assert!(scheduler.core.targets.get(&GroupId(1)) == Some(&RecordedTarget::Reject));
        let cycle = runtime
            .block_on(scheduler.probe_round_for([NodeId(1)]))
            .ok()
            .unwrap();
        assert_eq!(cycle.probed, 0);
    }

    #[test]
    fn a_new_core_instance_clears_health_and_forces_reject_before_reprobing() {
        let groups = vec![ProxyGroup {
            id: GroupId(1),
            name: "failover".to_owned(),
            strategy: Strategy::Failover,
            members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
        }];
        let validated = snapshot(2, groups);
        let mut health = HealthTable::default();
        health
            .get_mut(NodeId(1))
            .success(Duration::ZERO, Duration::from_millis(5));
        let mut scheduler = Scheduler {
            core: DummyCore::running(2, 1),
            snapshot: Some(validated.clone()),
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("https://fixture.invalid/204".to_owned()),
            policy: ProbePolicy::default(),
            instance: Some(InstanceKey {
                instance_id: "instance-1".to_owned(),
                epoch: 1,
            }),
            config_revision: 1,
            winner: BTreeMap::from([(GroupId(1), WinnerTarget::Node(NodeId(1)))]),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        let new_stamp = VersionStamp {
            instance_id: "instance-2".to_owned(),
            epoch: 2,
            config_revision: 1,
        };
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(scheduler.accept_snapshot(validated, &new_stamp))
            .ok()
            .unwrap();
        assert_eq!(
            scheduler.health_state(NodeId(1)),
            Some(HealthState::Unknown)
        );
        assert!(scheduler.core.targets.get(&GroupId(1)) == Some(&RecordedTarget::Reject));
        assert!(scheduler.instance == Some(InstanceKey::from(&new_stamp)));
    }

    #[test]
    fn failover_keeps_member_order_but_rr_drops_degraded() {
        let groups = vec![
            ProxyGroup {
                id: GroupId(1),
                name: "failover".to_owned(),
                strategy: Strategy::Failover,
                members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
            },
            ProxyGroup {
                id: GroupId(2),
                name: "round-robin".to_owned(),
                strategy: Strategy::RoundRobin,
                members: vec![Member::Node(NodeId(1)), Member::Node(NodeId(2))],
            },
        ];
        let mut health = HealthTable::default();
        health
            .get_mut(NodeId(1))
            .success(Duration::ZERO, Duration::from_millis(12));
        health.get_mut(NodeId(1)).failure(Duration::from_secs(1));
        health
            .get_mut(NodeId(2))
            .success(Duration::ZERO, Duration::from_millis(8));
        let mut scheduler = Scheduler {
            core: DummyCore::running(1, 1),
            snapshot: Some(snapshot(2, groups)),
            health,
            prober: Arc::new(NoopProber),
            clock: Arc::new(FakeClock),
            target_url: Zeroizing::new("https://fixture.invalid/204".to_owned()),
            policy: ProbePolicy::default(),
            instance: Some(InstanceKey {
                instance_id: "instance-1".to_owned(),
                epoch: 1,
            }),
            config_revision: 1,
            winner: BTreeMap::from([(GroupId(1), WinnerTarget::Reject)]),
            round_robin: BTreeMap::new(),
            lowest_candidate: BTreeMap::new(),
        };
        Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(scheduler.reconcile())
            .ok()
            .unwrap();
        assert!(scheduler.core.targets.get(&GroupId(1)) == Some(&RecordedTarget::Node(NodeId(1))));
        let expected: BTreeSet<_> = [NodeId(2)].into_iter().collect();
        assert!(scheduler.core.round_robin.get(&GroupId(2)) == Some(&expected));
    }
}
