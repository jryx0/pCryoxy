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
///
/// This constant describes the **platform implementation** only: which
/// targets the conversion channel is compiled for. It is NOT the
/// availability answer; the three-state decision that separates
/// "implemented here" from "approved and verified here" is crate-
/// internal.
pub const HOT_CONVERSION: bool =
    cfg!(windows) || cfg!(all(target_os = "linux", target_arch = "x86_64"));

/// The three states of the hot-conversion capability on Linux x86_64
/// (G §4: "须区分平台实现与已验收可用性，覆盖无钉、已钉未验、已验
/// 三种状态。未获批准前保持关闭"). Crate-internal: the gate details
/// stay inside the package and the public surface keeps its pre-card
/// shape (G 2026-12-16 §1).
///
/// - NoPin: the lock carries no Linux executable pin. Nothing is
///   executable-verified on this platform, so the capability is off.
/// - PinnedUnverified: the lock carries a pin, but this process has
///   never successfully verified a core against it. A pin landing in
///   the lock does not by itself open the gate (G: "运行时只查钉值，
///   落钉就会开放" is exactly the bug this state closes); the
///   capability stays off until a verification actually succeeds here.
/// - PinnedVerified: a core has been verified against the pin in
///   this process. The capability is on.
///
/// Windows has no three-state lifecycle: the pin is part of the lock
/// and verification is the same call, so availability is the platform
/// arm. Targets without the channel report no capability at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
// Non-Linux-x64 targets compile the gate family but never call it (the
// platform arm is false there and `hot_conversion_available` short-
// circuits); the family is the Linux-channel API, kept for that arm.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) enum HotConversionGate {
    NoPin,
    PinnedUnverified,
    PinnedVerified,
}

/// Decides the gate from its two inputs. A pure function, exhaustively
/// unit-tested: the platform arm, whether the lock pins a Linux
/// executable, and whether this process has verified a core against
/// that pin. Crate-internal (G 2026-12-16 §1: the gate details stay
/// inside the package).
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) fn hot_conversion_gate(
    platform_arm: bool,
    pin_present: bool,
    verified_in_process: bool,
) -> HotConversionGate {
    if !platform_arm {
        // Not implemented on this target: report NoPin (the features
        // list derives from `Option<...>`-style checks and never
        // includes hot conversion here either way).
        return HotConversionGate::NoPin;
    }
    match (pin_present, verified_in_process) {
        (false, _) => HotConversionGate::NoPin,
        (true, false) => HotConversionGate::PinnedUnverified,
        (true, true) => HotConversionGate::PinnedVerified,
    }
}

impl HotConversionGate {
    /// Whether the hot-conversion features may be advertised.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    pub(crate) fn open(self) -> bool {
        self == HotConversionGate::PinnedVerified
    }
}

/// Whether the hot-conversion features may be reported **right now**.
///
/// The platform arm (`HOT_CONVERSION`) is compiled in for Linux x86_64,
/// but the capability stays **off at runtime** until a core has
/// actually been verified against the lock's Linux executable pin in
/// this process (three-state gate, crate-internal): pin present but
/// never verified keeps it off, and the supervisor's `verify` refusing
/// means no verification can silently succeed either.
///
/// G 2026-12-16 §6 tightened the query side: "按请求验证应有内容和当前
/// 实例身份……若只有全局无实例的查询，先保持关闭，禁止把任一进程
/// 历史成功当成本实例成功". This module exposes exactly one query
/// entry — the GLOBAL one — so on the Linux arm the gate is computed
/// with NO instance identity: the verified input is absent (false),
/// which can never reach PinnedVerified, only NoPin or
/// PinnedUnverified — both closed. The identity-scoped judgment itself
/// lives in the supervisor (`LINUX_CORE_VERIFIED`, keyed by the
/// converting core's pin, invalidated on failure, core change, stop,
/// replay and request-level missing content); when an instance-scoped
/// reporting path is added later, it will consult that state through
/// the RUNNING instance's pin — never through this global entry.
fn hot_conversion_available() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // A global query supplies no instance identity, so "verified
        // for the current instance" is unanswerable — the strongest
        // reachable state is PinnedUnverified, which stays closed
        // (G §6: "禁止把任一进程历史成功当成本实例成功").
        hot_conversion_gate(
            HOT_CONVERSION,
            crate::supervisor::linux_executable_pin_present(),
            false,
        )
        .open()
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
