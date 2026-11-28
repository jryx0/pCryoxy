//! Control-plane tests against the pinned Xray core. Every test starts real
//! core processes on loopback: one adapter-supervised client core and one
//! plain server core that terminates two VLESS nodes.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use core_ir::{
    Action, CanonicalNodeKey, CredentialId, DisplayName, DomainMatch, Endpoint, Fingerprint,
    GroupId, LinkOptions, Match, Member, Network, Node, NodeId, NodeState, ParsedChange, PortRange,
    Protocol, ProtocolOptions, ProxyGroup, RoutingRule, RuleId, SecretRef, Security,
    SecurityOptions, Snapshot, Strategy, Transport, TransportOptions, ValidatedChange,
    VlessEncryption, VlessFlow, VlessOptions, validate_change, validate_snapshot,
};
use plugin_sdk::error::CoreError;
use plugin_sdk::plan::{ApplyEffect, OutboundDelta, ReloadMode, RoutePlan};
use plugin_sdk::{ProxyCorePlugin, SecretStore, Target};
use plugin_xray::config::{
    BuildContext, InboundProtocol, InboundSpec, ProbeSpec, RuntimePlatform, SchedulingInput,
};
use plugin_xray::protocols::system_outbound_protobuf;
use plugin_xray::rpc::{ControlClient, ConvertedConfig, DIRECT_TAG, REJECT_TAG, RpcError};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use prost::Message;
use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};

const NODE_CREDENTIAL: &str = "5ec2e7ed-5ec2-4e7e-85ec-2e7ed5ec2e7e";
const SINGLE_NODE_PORT: u16 = 5000;
const FAILOVER_PORT: u16 = 5001;
const ROUND_ROBIN_PORT: u16 = 5002;
const APPENDED_PORT: u16 = 5003;
const FAILOVER: GroupId = GroupId(1);
const ROUND_ROBIN: GroupId = GroupId(2);
const NODE_A: NodeId = NodeId(7);
const NODE_B: NodeId = NodeId(8);

#[derive(Clone)]
struct TestSecret {
    available: Arc<AtomicBool>,
}

impl TestSecret {
    fn new(available: bool) -> Self {
        Self {
            available: Arc::new(AtomicBool::new(available)),
        }
    }
}

impl SecretStore for TestSecret {
    type Error = ();

    fn put(&mut self, _: &[u8]) -> Result<SecretRef, Self::Error> {
        Err(())
    }

    fn with_secret<T>(
        &self,
        reference: SecretRef,
        f: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, Self::Error> {
        if self.available.load(Ordering::SeqCst) {
            if reference == SecretRef::from_stored(2) {
                Ok(f(b"probe-slot"))
            } else {
                Ok(f(NODE_CREDENTIAL.as_bytes()))
            }
        } else {
            Err(())
        }
    }
}

struct Core(Child);

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn core_binary() -> PathBuf {
    PathBuf::from(std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"))
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(Instant::now() < deadline, "listener did not become ready");
        thread::sleep(Duration::from_millis(25));
    }
}

/// Starts a core outside the adapter, the way a test fixture may.
fn plain_core(config: &Value, ready_port: u16) -> Core {
    let mut child = Command::new(core_binary())
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start fixture core");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .unwrap();
    let core = Core(child);
    wait_for_port(ready_port);
    core
}

/// Answers every connection with one fixed byte, identifying the exit used.
fn identity_server(identity: u8) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let mut byte = [0u8];
                if stream.read_exact(&mut byte).is_ok() {
                    let _ = stream.write_all(&[identity]);
                }
            });
        }
    });
    port
}

/// A server core with one VLESS inbound per node; each forwards to its own identity server.
fn node_server() -> (Core, u16, u16) {
    let ports = [free_port(), free_port()];
    let identities = [identity_server(b'A'), identity_server(b'B')];
    let inbound = |tag: &str, port: u16| {
        json!({"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": NODE_CREDENTIAL}], "decryption": "none"}})
    };
    let outbound = |tag: &str, identity: u16| {
        json!({"tag": tag, "protocol": "freedom", "settings": {
            "redirect": format!("127.0.0.1:{identity}"),
            "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": identity}]
        }})
    };
    let config = json!({
        "log": {"loglevel": "none"},
        "inbounds": [inbound("a", ports[0]), inbound("b", ports[1])],
        "outbounds": [outbound("to-a", identities[0]), outbound("to-b", identities[1])],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["a"], "outboundTag": "to-a"},
            {"type": "field", "inboundTag": ["b"], "outboundTag": "to-b"}
        ]}
    });
    (plain_core(&config, ports[1]), ports[0], ports[1])
}

fn node(id: NodeId, port: u16, name: &str) -> Node {
    let endpoint = Endpoint::new("127.0.0.1", port).unwrap();
    let credential_id = CredentialId::from_bytes([1; 32]);
    let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
        protocol: Protocol::Vless,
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
        id,
        display_name: DisplayName::new(name).unwrap(),
        endpoint,
        protocol: Protocol::Vless,
        options: ProtocolOptions::Vless(VlessOptions {
            flow: VlessFlow::None,
            encryption: VlessEncryption::None,
        }),
        credentials: SecretRef::from_stored(1),
        credential_id,
        link: LinkOptions {
            transport: Transport::Raw,
            security: Security::None,
            sni: None,
            path_or_service_name: None,
            transport_options: TransportOptions::Raw,
            security_options: SecurityOptions::None,
            final_mask: None,
        },
        fingerprint,
        state: NodeState::Unknown,
    }
}

fn port_rule(id: u64, port: u16, action: Action) -> RoutingRule {
    RoutingRule {
        id: RuleId(id),
        enabled: true,
        when: Match {
            ports: vec![PortRange::new(port, port).ok().unwrap()],
            networks: vec![Network::Tcp],
            ..Match::default()
        },
        action,
    }
}

fn base_snapshot(port_a: u16, port_b: u16) -> Snapshot {
    let group = |id, name: &str, strategy| ProxyGroup {
        id,
        name: name.to_owned(),
        strategy,
        members: vec![Member::Node(NODE_A), Member::Node(NODE_B)],
    };
    Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: vec![node(NODE_A, port_a, "a"), node(NODE_B, port_b, "b")],
        groups: vec![
            group(FAILOVER, "failover", Strategy::Failover),
            group(ROUND_ROBIN, "round-robin", Strategy::RoundRobin),
        ],
        rules: vec![
            port_rule(1, SINGLE_NODE_PORT, Action::Node(NODE_A)),
            port_rule(2, FAILOVER_PORT, Action::Group(FAILOVER)),
            port_rule(3, ROUND_ROBIN_PORT, Action::Group(ROUND_ROBIN)),
        ],
    }
}

fn context(socks: u16, geo_labels: &[&str]) -> BuildContext {
    BuildContext {
        platform: if cfg!(windows) {
            RuntimePlatform::Windows
        } else {
            RuntimePlatform::Linux
        },
        allow_lan: false,
        inbound_options: Default::default(),
        outbound_defaults: Default::default(),
        inbounds: vec![InboundSpec {
            tag: "user-socks".to_owned(),
            listen: Ipv4Addr::LOCALHOST.into(),
            port: Some(socks),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: None,
        }],
        probe: None,
        geo_labels: geo_labels
            .iter()
            .flat_map(|label| [format!("geoip:{label}"), format!("geosite:{label}")])
            .collect(),
        scheduling: SchedulingInput::default(),
    }
}

fn error_name(error: CoreError) -> &'static str {
    match error {
        CoreError::UnsupportedCapability => "unsupported_capability",
        CoreError::InvalidConfig => "invalid_config",
        CoreError::Unavailable => "unavailable",
        CoreError::DeadlineUnknown => "deadline_unknown",
        CoreError::Rejected => "rejected",
        CoreError::VerificationFailed => "verification_failed",
        CoreError::IncompatibleVersion => "incompatible_version",
        CoreError::GeoTagMissing => "geo_tag_missing",
        CoreError::DiskMemoryDiverged => "disk_memory_diverged",
    }
}

fn ok<T>(result: Result<T, CoreError>, step: &str) -> T {
    result.unwrap_or_else(|error| panic!("{step} failed: {}", error_name(error)))
}

fn runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

/// One byte through a SOCKS inbound; returns the identity of the exit that answered.
fn exit_for(socks: u16, destination_port: u16, credential: Option<(&str, &str)>) -> Option<u8> {
    let mut stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .ok()?;
    let mut reply = [0u8; 10];
    stream
        .write_all(&[5, 1, if credential.is_some() { 2 } else { 0 }])
        .ok()?;
    stream.read_exact(&mut reply[..2]).ok()?;
    if let Some((username, password)) = credential {
        let length = username.len() as u8;
        let mut login = vec![1, length];
        login.extend_from_slice(username.as_bytes());
        login.push(password.len() as u8);
        login.extend_from_slice(password.as_bytes());
        stream.write_all(&login).ok()?;
        stream.read_exact(&mut reply[..2]).ok()?;
        if reply[1] != 0 {
            return None;
        }
    }
    let port = destination_port.to_be_bytes();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .ok()?;
    stream.read_exact(&mut reply).ok()?;
    if reply[1] != 0 {
        return None;
    }
    stream.write_all(&[0x5a]).ok()?;
    stream.read_exact(&mut reply[..1]).ok()?;
    Some(reply[0])
}

fn kill_process(process: u32) {
    let status = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/F", "/PID", &process.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    } else {
        Command::new("kill")
            .args(["-9", &process.to_string()])
            .status()
    };
    assert!(status.unwrap().success(), "could not kill the core process");
    thread::sleep(Duration::from_millis(300));
}

/// Freezes or thaws a process so that a request reaches it and no answer comes back.
fn set_suspended(process: u32, suspended: bool) {
    let status = if cfg!(windows) {
        let call = if suspended {
            "NtSuspendProcess"
        } else {
            "NtResumeProcess"
        };
        let script = format!(
            "$api = Add-Type -PassThru -Name Freeze -Namespace Pc08a -MemberDefinition \
             '[DllImport(\"ntdll.dll\")] public static extern int {call}(IntPtr process);'; \
             exit $api::{call}([System.Diagnostics.Process]::GetProcessById({process}).Handle)"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    } else {
        Command::new("kill")
            .args([
                if suspended { "-STOP" } else { "-CONT" },
                &process.to_string(),
            ])
            .status()
    };
    assert!(
        status.unwrap().success(),
        "could not change the process state"
    );
}

struct Lab {
    adapter: XrayCoreAdapter<TestSecret>,
    snapshot: Snapshot,
    socks: u16,
    _server: Core,
}

impl Lab {
    fn new() -> Self {
        Self::with_context(|socks| context(socks, &["cn"]))
    }

    fn with_context(context: impl FnOnce(u16) -> BuildContext) -> Self {
        let (server, port_a, port_b) = node_server();
        let socks = free_port();
        let mut options = AdapterOptions::new(core_binary());
        options.asset_dir = core_binary().parent().map(|directory| directory.to_owned());
        Self {
            adapter: XrayCoreAdapter::new(options, context(socks), TestSecret::new(true)),
            snapshot: base_snapshot(port_a, port_b),
            socks,
            _server: server,
        }
    }

    async fn start(&mut self) {
        let snapshot = validate_snapshot(self.snapshot.clone()).unwrap();
        ok(self.adapter.start(&snapshot).await, "start");
        wait_for_port(self.socks);
    }

    fn exit(&self, destination_port: u16) -> Option<u8> {
        exit_for(self.socks, destination_port, None)
    }

    fn exits(&self, destination_port: u16, attempts: usize) -> BTreeSet<Option<u8>> {
        (0..attempts).map(|_| self.exit(destination_port)).collect()
    }

    /// Moves the lab to a new snapshot revision and returns the validated change.
    fn change(&mut self, edit: impl FnOnce(&mut Snapshot)) -> ValidatedChange {
        let mut next = self.snapshot.clone();
        next.revision = NonZeroU64::new(next.revision.get() + 1).unwrap();
        edit(&mut next);
        let change = validate_change(&self.snapshot, ParsedChange::Replace(next.clone()))
            .unwrap_or_else(|_| panic!("change must be valid"));
        self.snapshot = next;
        change
    }
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn a_binary_that_does_not_match_the_pin_is_never_started() {
    let directory = std::env::temp_dir().join(format!("pc08a-pin-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let mut tampered = std::fs::read(core_binary()).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let same_size = directory.join("same-size-other-digest.exe");
    std::fs::write(&same_size, &tampered).unwrap();
    let other_size = directory.join("other-size.exe");
    std::fs::write(&other_size, b"not the pinned core").unwrap();
    let missing = directory.join("missing.exe");

    runtime().block_on(async {
        for path in [&same_size, &other_size, &missing] {
            let mut adapter = XrayCoreAdapter::new(
                AdapterOptions::new(path),
                context(free_port(), &[]),
                TestSecret::new(true),
            );
            let snapshot = validate_snapshot(base_snapshot(1, 2)).unwrap();
            assert!(matches!(
                adapter.start(&snapshot).await,
                Err(CoreError::VerificationFailed)
            ));
            assert!(adapter.core_process_id().is_none());
            assert!(adapter.stamp().is_none());
        }
    });
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn winner_switches_without_restarting_the_core() {
    let mut lab = Lab::new();
    runtime().block_on(async {
        lab.start().await;
        let started = lab.adapter.stamp().unwrap();
        let process = lab.adapter.core_process_id().unwrap();
        assert_eq!(started.epoch, 1);
        assert_eq!(started.instance_id.len(), 32);
        assert_ne!(started.instance_id, process.to_string());

        // The single-node rule works from the start; groups reject until a target is set.
        assert_eq!(lab.exit(SINGLE_NODE_PORT), Some(b'A'));
        assert_eq!(lab.exit(FAILOVER_PORT), None);
        assert_eq!(lab.exit(9), None);
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, REJECT_TAG);

        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "target a",
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/7/1");
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'A'));

        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_B)).await,
            "target b",
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/8/1");
        assert_eq!(info.principle_targets, ["pool/1/8/1"]);
        assert_eq!(lab.exits(FAILOVER_PORT, 4), [Some(b'B')].into());
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert!(tags.contains("pool/1/8/1") && !tags.contains("pool/1/7/1"));
        assert!(tags.contains(REJECT_TAG) && tags.contains(DIRECT_TAG));

        ok(
            lab.adapter.set_target(FAILOVER, Target::Reject).await,
            "reject",
        );
        assert_eq!(lab.exit(FAILOVER_PORT), None);
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert!(!tags.iter().any(|tag| tag.starts_with("pool/1/")));
        assert!(tags.contains(REJECT_TAG) && tags.contains(DIRECT_TAG));

        assert!(matches!(
            lab.adapter
                .set_target(FAILOVER, Target::NativeRoundRobin)
                .await,
            Err(CoreError::InvalidConfig)
        ));
        assert!(matches!(
            lab.adapter.set_target(GroupId(404), Target::Reject).await,
            Err(CoreError::InvalidConfig)
        ));
        // A change that cannot be generated is rolled back and later operations still work.
        assert!(matches!(
            lab.adapter.set_probe_nodes([NODE_A]).await,
            Err(CoreError::UnsupportedCapability)
        ));
        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "after rollback",
        );
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'A'));

        // Same process and same instance throughout: nothing above restarted the core.
        let now = lab.adapter.stamp().unwrap();
        assert_eq!(lab.adapter.core_process_id(), Some(process));
        assert_eq!((now.instance_id, now.epoch), (started.instance_id, 1));

        let traffic = ok(lab.adapter.get_traffic_stats().await, "traffic");
        assert!(traffic.uplink_bytes > 0 && traffic.downlink_bytes > 0);

        ok(lab.adapter.stop().await, "stop");
        assert!(lab.adapter.stamp().is_none());
        assert_eq!(lab.exit(SINGLE_NODE_PORT), None);
        assert!(matches!(
            lab.adapter.set_target(FAILOVER, Target::Reject).await,
            Err(CoreError::Unavailable)
        ));
    });
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn system_outbounds_cannot_be_removed_replaced_or_made_a_group_exit() {
    #[derive(Clone, PartialEq, Message)]
    struct CoreConfig {
        #[prost(message, repeated, tag = "2")]
        outbound: Vec<plugin_xray::protocols::OutboundHandlerConfig>,
    }
    let api = free_port();
    let config = json!({
        "log": {"loglevel": "none"},
        "api": {"tag": "sys/api", "listen": format!("127.0.0.1:{api}"), "services": ["HandlerService", "RoutingService"]},
        "outbounds": [
            {"tag": REJECT_TAG, "protocol": "blackhole"},
            {"tag": DIRECT_TAG, "protocol": "freedom"},
            {"tag": "pool/1/7/1", "protocol": "freedom"}
        ],
        "routing": {"balancers": [{"tag": "pool/group/1", "selector": ["pool/1/"]}],
            "rules": [{"type": "field", "network": "tcp", "balancerTag": "pool/group/1"}]}
    });
    let _core = plain_core(&config, api);
    let system = CoreConfig {
        outbound: system_outbound_protobuf().to_vec(),
    };
    let system = ConvertedConfig::parse(&system.encode_to_vec()).unwrap();
    runtime().block_on(async {
        let mut client = ControlClient::connect(api, Duration::from_secs(5))
            .await
            .unwrap();
        for tag in [REJECT_TAG, DIRECT_TAG, "sys/api", ""] {
            assert_eq!(client.remove_outbound(tag).await, Err(RpcError::Forbidden));
        }
        for outbound in &system.outbounds {
            assert_eq!(
                client.add_outbound(outbound).await,
                Err(RpcError::Forbidden)
            );
        }
        assert_eq!(
            client
                .override_balancer_target("pool/group/1", DIRECT_TAG)
                .await,
            Err(RpcError::Forbidden)
        );
        let tags = client.list_outbound_tags().await.unwrap();
        assert_eq!(
            tags,
            [REJECT_TAG, DIRECT_TAG, "pool/1/7/1"]
                .map(str::to_owned)
                .into()
        );
        let info = client.get_balancer_info("pool/group/1").await.unwrap();
        assert_eq!(info.override_target, "");

        // The same calls are accepted for a managed tag, so the refusals above are the guard.
        assert_eq!(client.remove_outbound("pool/1/7/1").await, Ok(()));
        assert_eq!(
            client
                .override_balancer_target("pool/group/1", REJECT_TAG)
                .await,
            Ok(())
        );
    });
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn round_robin_follows_its_members_and_an_empty_pool_rejects() {
    let mut lab = Lab::new();
    runtime().block_on(async {
        lab.start().await;
        let process = lab.adapter.core_process_id();
        assert_eq!(lab.exit(ROUND_ROBIN_PORT), None);

        ok(
            lab.adapter
                .set_round_robin_members(ROUND_ROBIN, [NODE_A, NODE_B])
                .await,
            "two members",
        );
        assert_eq!(
            lab.exits(ROUND_ROBIN_PORT, 8),
            [Some(b'A'), Some(b'B')].into()
        );
        let info = ok(
            lab.adapter.balancer_info(ROUND_ROBIN).await,
            "balancer info",
        );
        assert_eq!(info.override_target, "");
        assert_eq!(info.principle_targets, ["pool/2/7/1", "pool/2/8/1"]);

        ok(
            lab.adapter
                .set_round_robin_members(ROUND_ROBIN, [NODE_B])
                .await,
            "one member",
        );
        assert_eq!(lab.exits(ROUND_ROBIN_PORT, 6), [Some(b'B')].into());

        ok(
            lab.adapter
                .set_target(ROUND_ROBIN, Target::NativeRoundRobin)
                .await,
            "native",
        );
        let info = ok(
            lab.adapter.balancer_info(ROUND_ROBIN).await,
            "balancer info",
        );
        assert_eq!(info.override_target, "");
        assert_eq!(lab.exits(ROUND_ROBIN_PORT, 4), [Some(b'B')].into());

        // An empty pool falls to the first outbound, which rejects; nothing leaves directly.
        ok(
            lab.adapter.set_round_robin_members(ROUND_ROBIN, []).await,
            "no members",
        );
        assert_eq!(lab.exits(ROUND_ROBIN_PORT, 4), [None].into());
        let info = ok(
            lab.adapter.balancer_info(ROUND_ROBIN).await,
            "balancer info",
        );
        assert_eq!(info.override_target, "");
        assert!(info.principle_targets.is_empty());

        assert!(matches!(
            lab.adapter
                .set_target(ROUND_ROBIN, Target::Node(NODE_A))
                .await,
            Err(CoreError::InvalidConfig)
        ));
        assert!(matches!(
            lab.adapter
                .set_round_robin_members(ROUND_ROBIN, [NodeId(404)])
                .await,
            Err(CoreError::InvalidConfig)
        ));
        assert_eq!(lab.adapter.core_process_id(), process);
    });
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn an_unknown_outcome_is_read_back_and_a_killed_core_is_replayed() {
    let mut lab = Lab::new();
    runtime().block_on(async {
        lab.start().await;
        ok(
            lab.adapter
                .set_round_robin_members(ROUND_ROBIN, [NODE_A])
                .await,
            "round robin member",
        );

        // A frozen core receives the write and never answers: the result is unknown.
        let process = lab.adapter.core_process_id().unwrap();
        set_suspended(process, true);
        lab.adapter.set_rpc_deadline(Duration::from_millis(300));
        assert!(matches!(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            Err(CoreError::DeadlineUnknown)
        ));
        set_suspended(process, false);
        lab.adapter.set_rpc_deadline(Duration::from_secs(5));

        // The next operation reads the core's state back and converges whether
        // or not the frozen write was applied. A blind repeat of the write
        // would be refused by the core as a duplicate tag.
        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "after unknown",
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/7/1");
        assert_eq!(info.principle_targets, ["pool/1/7/1"]);
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'A'));
        let before = lab.adapter.stamp().unwrap();
        assert_eq!(before.epoch, 1);
        assert_eq!(lab.adapter.core_process_id(), Some(process));
        let traffic = ok(lab.adapter.get_traffic_stats().await, "traffic");
        assert!(traffic.uplink_bytes > 0);

        // Kill the core behind the adapter's back, then ask for a new winner.
        let old_process = lab.adapter.core_process_id().unwrap();
        kill_process(old_process);
        assert_eq!(lab.exit(SINGLE_NODE_PORT), None);
        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_B)).await,
            "after kill",
        );
        wait_for_port(lab.socks);

        let after = lab.adapter.stamp().unwrap();
        assert_ne!(after.instance_id, before.instance_id);
        assert_eq!(after.epoch, 2);
        assert!(!lab.adapter.is_current(&before));
        assert!(lab.adapter.is_current(&after));
        assert_ne!(lab.adapter.core_process_id(), Some(old_process));

        // A new instance counts from zero again.
        let replayed = ok(lab.adapter.get_traffic_stats().await, "traffic");
        assert_eq!((replayed.uplink_bytes, replayed.downlink_bytes), (0, 0));

        // The whole desired state is back: rules, both pools and the override.
        assert_eq!(
            ok(lab.adapter.rule_tags().await, "rules"),
            ["r/1/0", "r/1/1", "r/1/2"]
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/8/1");
        assert_eq!(lab.exit(SINGLE_NODE_PORT), Some(b'A'));
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'B'));
        assert_eq!(lab.exit(ROUND_ROBIN_PORT), Some(b'A'));

        // `recover` does the same without a pending change, and is a no-op while the core lives.
        assert_eq!(ok(lab.adapter.recover().await, "recover alive").epoch, 2);
        kill_process(lab.adapter.core_process_id().unwrap());
        let recovered = ok(lab.adapter.recover().await, "recover dead");
        assert_eq!(recovered.epoch, 3);
        assert_ne!(recovered.instance_id, after.instance_id);
        wait_for_port(lab.socks);
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'B'));
    });
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn reloads_keep_or_replay_overrides_and_move_outbounds_to_the_new_revision() {
    let mut lab = Lab::new();
    runtime().block_on(async {
        lab.start().await;
        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "target a",
        );
        let started = lab.adapter.stamp().unwrap();

        // Appending a rule keeps the applied rules and never drops the override.
        let change = lab.change(|next| {
            let mut rule = port_rule(4, APPENDED_PORT, Action::Group(FAILOVER));
            rule.when.domains = vec![DomainMatch::GeoSite("cn".to_owned())];
            next.rules.push(rule);
            next.rules
                .push(port_rule(5, APPENDED_PORT, Action::Group(FAILOVER)));
        });
        let receipt = ok(
            lab.adapter
                .hot_reload(RoutePlan::from_change(&change, ReloadMode::Append))
                .await,
            "append",
        );
        assert!(matches!(receipt.effect, ApplyEffect::Applied));
        assert_eq!(receipt.stamp.config_revision, 2);
        assert_eq!(
            ok(lab.adapter.rule_tags().await, "rules"),
            ["r/1/0", "r/1/1", "r/1/2", "r/2/3", "r/2/4"]
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/7/2");
        assert_eq!(lab.exit(APPENDED_PORT), Some(b'A'));
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert!(tags.contains("pool/node-7/7/2") && !tags.iter().any(|tag| tag.ends_with("/1")));

        // Reordering is not a suffix: appending is refused, replacing works and replays the override.
        let change = lab.change(|next| next.rules.swap(0, 1));
        assert!(matches!(
            lab.adapter
                .hot_reload(RoutePlan::from_change(&change, ReloadMode::Append))
                .await,
            Err(CoreError::Rejected)
        ));
        let receipt = ok(
            lab.adapter
                .hot_reload(RoutePlan::from_change(&change, ReloadMode::Replace))
                .await,
            "replace",
        );
        assert_eq!(receipt.stamp.config_revision, 3);
        assert_eq!(
            ok(lab.adapter.rule_tags().await, "rules"),
            ["r/3/0", "r/3/1", "r/3/2", "r/3/3", "r/3/4"]
        );
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/7/3");
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'A'));
        assert_eq!(lab.exit(SINGLE_NODE_PORT), Some(b'A'));

        // An outbound delta renames the pool to the new revision without touching the rules.
        let change =
            lab.change(|next| next.nodes[1].display_name = DisplayName::new("renamed").unwrap());
        let receipt = ok(
            lab.adapter
                .sync_outbounds(OutboundDelta::from_change(&change))
                .await,
            "sync outbounds",
        );
        assert_eq!(receipt.stamp.config_revision, 4);
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert_eq!(info.override_target, "pool/1/7/4");
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert_eq!(
            tags,
            [REJECT_TAG, DIRECT_TAG, "pool/1/7/4", "pool/node-7/7/4"]
                .map(str::to_owned)
                .into()
        );
        assert_eq!(lab.exit(FAILOVER_PORT), Some(b'A'));

        // Applying the same state again changes nothing.
        ok(
            lab.adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "same target",
        );
        let now = lab.adapter.stamp().unwrap();
        assert_eq!(
            (now.instance_id, now.epoch),
            (started.instance_id, started.epoch)
        );
    });
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn probe_outbounds_are_synced_and_replayed() {
    let probe_port = free_port();
    let mut lab = Lab::with_context(|socks| {
        let mut context = context(socks, &[]);
        context.inbounds.push(InboundSpec {
            tag: "probe-socks".to_owned(),
            listen: Ipv4Addr::LOCALHOST.into(),
            port: Some(probe_port),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: true,
            probe_credentials: Some((SecretRef::from_stored(2), SecretRef::from_stored(3))),
            auth_credentials: None,
        });
        context.probe = Some(ProbeSpec {
            inbound_tag: "probe-socks".to_owned(),
            node_id: NODE_A,
        });
        context
    });
    let probes = |tags: &BTreeSet<String>| -> Vec<String> {
        tags.iter()
            .filter(|tag| tag.starts_with("probe/"))
            .cloned()
            .collect()
    };
    runtime().block_on(async {
        lab.start().await;
        // The probe inbound reaches its node while every group still rejects.
        assert_eq!(
            exit_for(
                probe_port,
                FAILOVER_PORT,
                Some(("probe-slot/0", NODE_CREDENTIAL)),
            ),
            Some(b'A')
        );
        assert_eq!(lab.exit(FAILOVER_PORT), None);
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert_eq!(probes(&tags), ["probe/7/1"]);

        ok(
            lab.adapter.set_probe_nodes([NODE_A, NODE_B]).await,
            "two probes",
        );
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert_eq!(probes(&tags), ["probe/7/1", "probe/8/1"]);
        let routes = lab
            .adapter
            .probe_routes()
            .unwrap_or_else(|_| panic!("probe routes"));
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].username(), "probe-slot/0");
        assert_eq!(routes[1].username(), "probe-slot/1");
        assert_eq!(routes[0].password(), NODE_CREDENTIAL);
        assert_eq!(routes[1].password(), NODE_CREDENTIAL);
        for (route, expected) in routes.iter().zip(*b"AB") {
            assert_eq!(route.endpoint().port(), probe_port);
            assert_eq!(
                exit_for(
                    route.endpoint().port(),
                    FAILOVER_PORT,
                    Some((route.username(), route.password())),
                ),
                Some(expected)
            );
        }
        // A probe outbound is never a pool candidate.
        let info = ok(lab.adapter.balancer_info(FAILOVER).await, "balancer info");
        assert!(info.principle_targets.is_empty());

        kill_process(lab.adapter.core_process_id().unwrap());
        assert_eq!(ok(lab.adapter.recover().await, "recover").epoch, 2);
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert_eq!(probes(&tags), ["probe/7/1", "probe/8/1"]);
        assert_eq!(
            exit_for(
                probe_port,
                FAILOVER_PORT,
                Some(("probe-slot/0", NODE_CREDENTIAL)),
            ),
            Some(b'A')
        );
        assert_eq!(
            exit_for(
                probe_port,
                FAILOVER_PORT,
                Some(("probe-slot/1", NODE_CREDENTIAL)),
            ),
            Some(b'B')
        );

        ok(lab.adapter.set_probe_nodes([]).await, "no extra probes");
        let tags = ok(lab.adapter.outbound_tags().await, "outbound tags");
        assert_eq!(probes(&tags), ["probe/7/1"]);
        assert!(matches!(
            lab.adapter.set_probe_nodes([NodeId(404)]).await,
            Err(CoreError::InvalidConfig)
        ));
    });
}

/// Runs inside a child test process that dies without running any destructor.
#[cfg(windows)]
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn host_that_aborts_while_its_core_runs() {
    if std::env::var_os("PC08A_ABORT_HOST").is_none() {
        return;
    }
    let socks = free_port();
    let mut adapter = XrayCoreAdapter::new(
        AdapterOptions::new(core_binary()),
        context(socks, &[]),
        TestSecret::new(true),
    );
    let snapshot = validate_snapshot(base_snapshot(1, 2)).unwrap();
    runtime().block_on(async { ok(adapter.start(&snapshot).await, "start") });
    wait_for_port(socks);
    println!("core-listens-on {socks}");
    std::io::stdout().flush().unwrap();
    std::process::abort();
}

#[cfg(windows)]
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn a_host_that_dies_without_cleanup_does_not_leave_its_core_running() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "host_that_aborts_while_its_core_runs",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PC08A_ABORT_HOST", "1")
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "the host was expected to abort");
    let text = String::from_utf8_lossy(&output.stdout);
    let socks: u16 = text
        .lines()
        .find_map(|line| line.split("core-listens-on ").nth(1))
        .expect("the host must report its core before aborting")
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, socks)).is_ok() {
        assert!(Instant::now() < deadline, "the core outlived its host");
        thread::sleep(Duration::from_millis(50));
    }
}
/// Runs inside a child test process whose whole output the parent inspects.
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn failure_scenarios_for_output_inspection() {
    if std::env::var_os("PC08A_INSPECT_OUTPUT").is_none() {
        return;
    }
    let report =
        |scenario: &str, error: CoreError| println!("scenario {scenario}: {}", error_name(error));
    runtime().block_on(async {
        let (_server, port_a, port_b) = node_server();
        let valid = validate_snapshot(base_snapshot(port_a, port_b)).unwrap();

        // The core itself refuses a document that contains the node credential:
        // the rule needs Geo data and the asset directory is empty.
        let empty_assets =
            std::env::temp_dir().join(format!("pc08a-assets-{}", std::process::id()));
        std::fs::create_dir_all(&empty_assets).unwrap();
        let mut with_geo = base_snapshot(port_a, port_b);
        with_geo.rules[0].when.domains = vec![DomainMatch::GeoSite("cn".to_owned())];
        let mut options = AdapterOptions::new(core_binary());
        options.asset_dir = Some(empty_assets.clone());
        let mut adapter = XrayCoreAdapter::new(
            options,
            context(free_port(), &["cn"]),
            TestSecret::new(true),
        );
        let error = adapter
            .start(&validate_snapshot(with_geo).unwrap())
            .await
            .err()
            .unwrap();
        report("core-refuses-config", error);
        std::fs::remove_dir_all(empty_assets).unwrap();

        // The secret store fails while the configuration is generated.
        let mut adapter = XrayCoreAdapter::new(
            AdapterOptions::new(core_binary()),
            context(free_port(), &[]),
            TestSecret::new(false),
        );
        report(
            "secret-unavailable",
            adapter.start(&valid).await.err().unwrap(),
        );

        // The API port is already taken, so the core exits after reading its configuration.
        let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut options = AdapterOptions::new(core_binary());
        options.api_port = Some(taken.local_addr().unwrap().port());
        options.startup_deadline = Duration::from_secs(5);
        let mut adapter =
            XrayCoreAdapter::new(options, context(free_port(), &[]), TestSecret::new(true));
        report(
            "core-exits-on-start",
            adapter.start(&valid).await.err().unwrap(),
        );

        // A running core that holds the credential stops answering mid-write.
        let secrets = TestSecret::new(true);
        let mut adapter = XrayCoreAdapter::new(
            AdapterOptions::new(core_binary()),
            context(free_port(), &[]),
            secrets.clone(),
        );
        ok(adapter.start(&valid).await, "start");
        ok(
            adapter.set_target(FAILOVER, Target::Node(NODE_A)).await,
            "target",
        );
        let process = adapter.core_process_id().unwrap();
        set_suspended(process, true);
        adapter.set_rpc_deadline(Duration::from_millis(300));
        let error = adapter
            .set_target(FAILOVER, Target::Node(NODE_B))
            .await
            .err()
            .unwrap();
        report("unknown-outcome", error);
        set_suspended(process, false);

        // The core dies and the replay cannot read the credential again.
        kill_process(process);
        secrets.available.store(false, Ordering::SeqCst);
        report("replay-fails", adapter.recover().await.err().unwrap());
        assert!(adapter.stamp().is_none());
        // The replay stays due and succeeds once the credential can be read again.
        secrets.available.store(true, Ordering::SeqCst);
        assert_eq!(ok(adapter.recover().await, "replay after failure").epoch, 2);
        ok(adapter.stop().await, "stop");
        assert!(matches!(
            adapter.recover().await,
            Err(CoreError::Unavailable)
        ));
    });
    println!("scenarios complete");
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn failures_put_no_credential_or_configuration_into_errors_or_output() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "failure_scenarios_for_output_inspection",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PC08A_INSPECT_OUTPUT", "1")
        .output()
        .unwrap();
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    // Scenario lines carry fixed error names only, so they are safe to show on failure.
    let reported: Vec<&str> = text
        .lines()
        .filter_map(|line| line.find("scenario").map(|start| &line[start..]))
        .collect();
    assert!(
        output.status.success(),
        "scenario process failed; reported: {reported:?}"
    );
    for expected in [
        "scenario core-refuses-config: invalid_config",
        "scenario secret-unavailable: invalid_config",
        "scenario core-exits-on-start: unavailable",
        "scenario unknown-outcome: deadline_unknown",
        "scenario replay-fails: invalid_config",
        "scenarios complete",
    ] {
        assert!(
            text.contains(expected),
            "missing line: {expected}; reported: {reported:?}"
        );
    }
    // Neither the credential nor any fragment of a core configuration or core log appears.
    for forbidden in [
        NODE_CREDENTIAL,
        "vnext",
        "outbounds",
        "streamSettings",
        "user-socks",
        "geosite",
        "[Warning]",
        "[Info]",
        "[Error]",
    ] {
        assert!(
            !text.contains(forbidden),
            "output leaked a forbidden fragment"
        );
    }
}
