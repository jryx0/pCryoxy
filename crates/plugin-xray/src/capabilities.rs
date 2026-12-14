//! What this adapter does with the pinned core on the current platform.

use core_ir::Protocol;

use crate::supervisor::pinned_upstream;

pub const CORE_NAME: &str = "xray-core";

/// Official control services enabled on the private loopback listener.
pub const CONTROL_SERVICES: [&str; 3] = ["HandlerService", "RoutingService", "StatsService"];

/// Node protocols the configuration builder maps to core outbounds.
pub const PROTOCOLS: [Protocol; 7] = [
    Protocol::Vless,
    Protocol::Vmess,
    Protocol::Trojan,
    Protocol::Shadowsocks,
    Protocol::Hysteria2,
    Protocol::WireGuard,
    Protocol::Masque,
];

pub const SUPERVISED_PROCESS: &str = "supervised_process";
pub const RESTART_REPLAY: &str = "restart_replay";
pub const TRAFFIC_STATS: &str = "traffic_stats";
pub const BALANCER_OVERRIDE: &str = "balancer_override";
pub const OUTBOUND_SYNC: &str = "outbound_sync";
pub const ROUTING_RELOAD: &str = "routing_reload";

/// Changing outbounds or rules in a running core needs the core's own
/// JSON-to-protobuf conversion. On Windows the private return channel is a
/// single-instance named pipe with a user-only DACL; on Linux x86_64 the
/// core's own `-o /proc/self/fd/2` mode delivers the protobuf through a
/// private stderr pipe while the core's notices and log lines go to a
/// discarded stdout. Both channels are private to the adapter. All other
/// targets keep the pre-card behavior: no hot conversion, and the Linux
/// arm stays off until `contracts/core-lock.json` carries a signed
/// executable pin for it (B1 lock approval) — the supervisor's `verify`
/// already refuses without one, so the capability gate matches the
/// verification gate.
pub const HOT_CONVERSION: bool =
    cfg!(windows) || cfg!(all(target_os = "linux", target_arch = "x86_64"));

/// Whether the hot-conversion features may be reported **right now**.
///
/// The platform arm (`HOT_CONVERSION`) is compiled in for Linux x86_64,
/// but the capability stays **off at runtime** until
/// `contracts/core-lock.json` carries a signed executable pin for the
/// Linux asset (the B1 lock approval). The supervisor's `verify` refuses
/// any core without that pin, so the reported capability must match the
/// verification gate or the host would advertise routing reloads that
/// every actual conversion then fails.
fn hot_conversion_available() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        crate::supervisor::linux_executable_pin_present()
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        HOT_CONVERSION
    }
}

pub struct Capabilities {
    pub core_version: String,
    pub core_commit: String,
    pub control_services: &'static [&'static str],
    pub protocols: &'static [Protocol],
    pub features: Vec<&'static str>,
}

pub fn capabilities() -> Capabilities {
    let (core_version, core_commit) = pinned_upstream().unwrap_or_default();
    let mut features = vec![SUPERVISED_PROCESS, RESTART_REPLAY, TRAFFIC_STATS];
    if hot_conversion_available() {
        features.extend([BALANCER_OVERRIDE, OUTBOUND_SYNC, ROUTING_RELOAD]);
    }
    Capabilities {
        core_version,
        core_commit,
        control_services: &CONTROL_SERVICES,
        protocols: &PROTOCOLS,
        features,
    }
}
