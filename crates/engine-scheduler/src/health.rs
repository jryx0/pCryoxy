use std::collections::BTreeMap;
use std::time::Duration;

use core_ir::NodeId;

pub const PROBE_PERIOD: Duration = Duration::from_secs(30);
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENCY: usize = 16;
pub const FAILURES_TO_UNHEALTHY: u8 = 3;
pub const SUCCESSES_TO_HEALTHY: u8 = 2;
pub const LOWEST_LATENCY_TOLERANCE: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    Unknown,
    Healthy,
    Degraded,
    Unhealthy,
    Recovering,
}

#[derive(Clone)]
pub struct NodeHealth {
    state: HealthState,
    consecutive_failures: u8,
    recovery_successes: u8,
    last_rtt: Option<Duration>,
    last_observed_at: Option<Duration>,
}

impl Default for NodeHealth {
    fn default() -> Self {
        Self {
            state: HealthState::Unknown,
            consecutive_failures: 0,
            recovery_successes: 0,
            last_rtt: None,
            last_observed_at: None,
        }
    }
}

impl NodeHealth {
    pub fn state(&self) -> HealthState {
        self.state
    }

    pub fn last_rtt(&self) -> Option<Duration> {
        self.last_rtt
    }

    pub fn last_observed_at(&self) -> Option<Duration> {
        self.last_observed_at
    }

    pub fn success(&mut self, now: Duration, rtt: Duration) {
        self.last_observed_at = Some(now);
        self.last_rtt = Some(rtt);
        self.consecutive_failures = 0;
        self.state = match self.state {
            HealthState::Unhealthy => {
                self.recovery_successes = 1;
                HealthState::Recovering
            }
            HealthState::Recovering => {
                self.recovery_successes = self.recovery_successes.saturating_add(1);
                if self.recovery_successes >= SUCCESSES_TO_HEALTHY {
                    self.recovery_successes = 0;
                    HealthState::Healthy
                } else {
                    HealthState::Recovering
                }
            }
            HealthState::Unknown | HealthState::Healthy | HealthState::Degraded => {
                self.recovery_successes = 0;
                HealthState::Healthy
            }
        };
    }

    pub fn failure(&mut self, now: Duration) {
        self.last_observed_at = Some(now);
        self.recovery_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.state = if matches!(self.state, HealthState::Unhealthy | HealthState::Recovering)
            || self.consecutive_failures >= FAILURES_TO_UNHEALTHY
        {
            HealthState::Unhealthy
        } else if self.state == HealthState::Healthy {
            HealthState::Degraded
        } else {
            self.state
        };
    }

    pub fn eligible_for_single_winner(&self) -> bool {
        matches!(self.state, HealthState::Healthy | HealthState::Degraded)
    }

    pub fn eligible_for_round_robin(&self) -> bool {
        self.state == HealthState::Healthy
    }
}

#[derive(Default)]
pub struct HealthTable(BTreeMap<NodeId, NodeHealth>);

impl HealthTable {
    pub fn retain_nodes(&mut self, nodes: impl IntoIterator<Item = NodeId>) {
        let nodes: BTreeMap<_, _> = nodes.into_iter().map(|node| (node, ())).collect();
        self.0.retain(|node, _| nodes.contains_key(node));
        for node in nodes.keys() {
            self.0.entry(*node).or_default();
        }
    }

    pub fn get(&self, node: NodeId) -> Option<&NodeHealth> {
        self.0.get(&node)
    }

    pub fn get_mut(&mut self, node: NodeId) -> &mut NodeHealth {
        self.0.entry(node).or_default()
    }

    pub fn reset(&mut self) {
        for health in self.0.values_mut() {
            *health = NodeHealth::default();
        }
    }

    pub(crate) fn reset_node(&mut self, node: NodeId) {
        if let Some(health) = self.0.get_mut(&node) {
            *health = NodeHealth::default();
        }
    }

    pub fn due_after(&self, now: Duration, period: Duration) -> impl Iterator<Item = NodeId> + '_ {
        self.0.iter().filter_map(move |(node, health)| {
            health
                .last_observed_at
                .is_none_or(|observed| now.saturating_sub(observed) >= period)
                .then_some(*node)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProbePolicy {
    pub period: Duration,
    pub timeout: Duration,
    pub concurrency: usize,
    pub failures_to_unhealthy: u8,
    pub successes_to_healthy: u8,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            period: PROBE_PERIOD,
            timeout: PROBE_TIMEOUT,
            concurrency: MAX_CONCURRENCY,
            failures_to_unhealthy: FAILURES_TO_UNHEALTHY,
            successes_to_healthy: SUCCESSES_TO_HEALTHY,
        }
    }
}

impl ProbePolicy {
    pub const fn is_g5_default(self) -> bool {
        self.period.as_secs() == 30
            && self.period.subsec_nanos() == 0
            && self.timeout.as_secs() == 5
            && self.timeout.subsec_nanos() == 0
            && self.concurrency == 16
            && self.failures_to_unhealthy == 3
            && self.successes_to_healthy == 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_and_recovery_thresholds_are_exact() {
        let now = Duration::from_secs(1);
        let mut health = NodeHealth::default();
        health.failure(now);
        assert_eq!(health.state(), HealthState::Unknown);
        health.failure(now);
        assert_eq!(health.state(), HealthState::Unknown);
        health.failure(now);
        assert_eq!(health.state(), HealthState::Unhealthy);

        health.success(now, Duration::from_millis(10));
        assert_eq!(health.state(), HealthState::Recovering);
        health.success(now, Duration::from_millis(10));
        assert_eq!(health.state(), HealthState::Healthy);
    }

    #[test]
    fn active_node_degrades_once_then_isolates_on_third_failure() {
        let now = Duration::from_secs(1);
        let mut health = NodeHealth::default();
        health.success(now, Duration::from_millis(10));
        health.failure(now);
        assert_eq!(health.state(), HealthState::Degraded);
        assert!(health.eligible_for_single_winner());
        health.failure(now);
        assert_eq!(health.state(), HealthState::Degraded);
        health.failure(now);
        assert_eq!(health.state(), HealthState::Unhealthy);
        assert!(!health.eligible_for_single_winner());
        assert!(!health.eligible_for_round_robin());
    }

    #[test]
    fn degraded_is_excluded_only_from_round_robin() {
        let mut health = NodeHealth::default();
        health.success(Duration::ZERO, Duration::from_millis(10));
        health.failure(Duration::ZERO);
        assert!(health.eligible_for_single_winner());
        assert!(!health.eligible_for_round_robin());
        health.success(Duration::ZERO, Duration::from_millis(12));
        assert!(health.eligible_for_round_robin());
    }
}
