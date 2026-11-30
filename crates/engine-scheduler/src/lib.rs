//! Deterministic health selection plus bounded HTTP 204 probing and host
//! subscription fetching.

mod clock;
mod download;
mod health;
mod probe;
mod scheduler;
mod subscription;
mod tls;

pub use clock::{Clock, MonotonicClock};
pub use download::{DownloadError, download_geo};
pub use health::{
    FAILURES_TO_UNHEALTHY, HealthState, LOWEST_LATENCY_TOLERANCE, MAX_CONCURRENCY, NodeHealth,
    PROBE_PERIOD, PROBE_TIMEOUT, ProbePolicy, SUCCESSES_TO_HEALTHY,
};
pub use probe::{Http204Prober, ProbeFailure, ProbeResult, ProbeTransport};
pub use scheduler::{CycleResult, HealthObservation, Scheduler, SchedulerCore};
pub use subscription::{FetchError, HttpSubscriptionFetcher, valid_subscription_headers};
