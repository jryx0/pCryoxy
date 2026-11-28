use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use core_ir::{
    Action, CanonicalNodeKey, CredentialId, DisplayName, Endpoint, Fingerprint, GroupId,
    LinkOptions, Match, Member, Network, Node, NodeId, NodeState, PortRange, Protocol,
    ProtocolOptions, ProxyGroup, RoutingRule, RuleId, SecretRef, Security, SecurityOptions,
    Snapshot, Strategy, Transport, TransportOptions, VlessEncryption, VlessFlow, VlessOptions,
    validate_snapshot,
};
use engine_scheduler::{Clock, Http204Prober, Scheduler};
use plugin_sdk::SecretStore;
use plugin_xray::config::{
    BuildContext, InboundProtocol, InboundSpec, RuntimePlatform, SchedulingInput,
};
use plugin_xray::{AdapterOptions, XrayCoreAdapter};
use serde_json::json;
use tokio::runtime::Builder;
use zeroize::Zeroizing;

const CREDENTIAL: &str = "5ec2e7ed-5ec2-4e7e-85ec-2e7ed5ec2e7e";
const BUSINESS_PORT: u16 = 15001;
const PROBE_PORT: u16 = 15002;
const ROUND_ROBIN_PORT: u16 = 15003;
const GROUP: GroupId = GroupId(1);
const ROUND_ROBIN_GROUP: GroupId = GroupId(2);
const NODE_A: NodeId = NodeId(7);
const NODE_B: NodeId = NodeId(8);

struct TestSecret {
    failed: bool,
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
        if self.failed {
            return Err(());
        }
        if reference == SecretRef::from_stored(2) {
            Ok(f(b"probe-slot"))
        } else {
            Ok(f(CREDENTIAL.as_bytes()))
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

struct BehaviorServer {
    port: u16,
    mode: Arc<AtomicU8>,
    identity: u8,
}

impl BehaviorServer {
    fn start(identity: u8) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(AtomicU8::new(0));
        let mode_for_server = Arc::clone(&mode);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mode = Arc::clone(&mode_for_server);
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut request = [0u8; 4096];
                    let Ok(read) = stream.read(&mut request) else {
                        return;
                    };
                    if read >= 4 && &request[..4] == b"GET " {
                        match mode.load(Ordering::SeqCst) {
                            0 => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                                );
                            }
                            1 => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                                );
                            }
                            _ => thread::sleep(Duration::from_secs(7)),
                        }
                    } else {
                        let _ = stream.write_all(&[identity]);
                    }
                });
            }
        });
        Self {
            port,
            mode,
            identity,
        }
    }

    fn healthy(&self) {
        self.mode.store(0, Ordering::SeqCst);
    }

    fn fail(&self) {
        self.mode.store(1, Ordering::SeqCst);
    }

    fn hang(&self) {
        self.mode.store(2, Ordering::SeqCst);
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(port: u16) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(25));
    }
}

fn pinned_core() -> PathBuf {
    PathBuf::from(std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core"))
}

fn node_servers(a: &BehaviorServer, b: &BehaviorServer) -> (Core, u16, u16) {
    let ports = [free_port(), free_port()];
    let inbound = |tag: &str, port: u16| {
        json!({
            "tag": tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {"clients": [{"id": CREDENTIAL}], "decryption": "none"}
        })
    };
    let outbound = |tag: &str, server: &BehaviorServer| {
        json!({"tag": tag, "protocol": "freedom", "settings": {
            "redirect": format!("127.0.0.1:{}", server.port),
            "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": server.port}]
        }})
    };
    let config = json!({
        "log": {"loglevel": "none"},
        "inbounds": [inbound("a", ports[0]), inbound("b", ports[1])],
        "outbounds": [outbound("to-a", a), outbound("to-b", b)],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["a"], "outboundTag": "to-a"},
            {"type": "field", "inboundTag": ["b"], "outboundTag": "to-b"}
        ]}
    });
    let mut child = Command::new(pinned_core())
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .unwrap();
    let core = Core(child);
    wait_for_port(ports[1]);
    (core, ports[0], ports[1])
}

fn node(id: NodeId, port: u16) -> Node {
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
        display_name: DisplayName::new(format!("node-{}", id.0)).unwrap(),
        endpoint,
        protocol: Protocol::Vless,
        options: ProtocolOptions::Vless(VlessOptions {
            flow: VlessFlow::None,
            encryption: VlessEncryption::None,
        }),
        credentials: SecretRef::from_stored(1),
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

fn snapshot(port_a: u16, port_b: u16, direct_port: u16) -> core_ir::ValidatedSnapshot {
    let group_rule = |id, port, group| RoutingRule {
        id: RuleId(id),
        enabled: true,
        when: Match {
            ports: vec![PortRange::new(port, port).ok().unwrap()],
            networks: vec![Network::Tcp],
            ..Match::default()
        },
        action: Action::Group(group),
    };
    validate_snapshot(Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: vec![node(NODE_A, port_a), node(NODE_B, port_b)],
        groups: vec![
            ProxyGroup {
                id: GROUP,
                name: "failover".to_owned(),
                strategy: Strategy::Failover,
                members: vec![Member::Node(NODE_A), Member::Node(NODE_B)],
            },
            ProxyGroup {
                id: ROUND_ROBIN_GROUP,
                name: "round-robin".to_owned(),
                strategy: Strategy::RoundRobin,
                members: vec![Member::Node(NODE_A), Member::Node(NODE_B)],
            },
        ],
        rules: vec![
            group_rule(1, BUSINESS_PORT, GROUP),
            group_rule(2, PROBE_PORT, GROUP),
            group_rule(3, ROUND_ROBIN_PORT, ROUND_ROBIN_GROUP),
            RoutingRule {
                id: RuleId(4),
                enabled: true,
                when: Match {
                    ports: vec![PortRange::new(direct_port, direct_port).ok().unwrap()],
                    networks: vec![Network::Tcp],
                    ..Match::default()
                },
                action: Action::Direct,
            },
        ],
    })
    .unwrap()
}

fn exit_for(socks: u16, destination_port: u16) -> Option<u8> {
    let mut stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .ok()?;
    let mut reply = [0u8; 10];
    stream.write_all(&[5, 1, 0]).ok()?;
    stream.read_exact(&mut reply[..2]).ok()?;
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
    assert!(
        Command::new("taskkill")
            .args(["/F", "/PID", &process.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    thread::sleep(Duration::from_millis(250));
}

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

impl ManualClock {
    fn advance(&self) {
        self.0.fetch_add(30, Ordering::SeqCst);
    }
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn http204_failover_recovery_and_fail_closed_use_one_core_instance() {
    let a = BehaviorServer::start(b'A');
    let b = BehaviorServer::start(b'B');
    let direct = BehaviorServer::start(b'D');
    let (_servers, port_a, port_b) = node_servers(&a, &b);
    let socks = free_port();
    let probe_socks = free_port();
    let target_port = free_port();
    let context = BuildContext {
        platform: RuntimePlatform::Windows,
        allow_lan: false,
        inbound_options: Default::default(),
        outbound_defaults: Default::default(),
        inbounds: vec![
            InboundSpec {
                tag: "user-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(socks),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: false,
                probe_credentials: None,
                auth_credentials: None,
            },
            InboundSpec {
                tag: "probe-socks".to_owned(),
                listen: Ipv4Addr::LOCALHOST.into(),
                port: Some(probe_socks),
                protocol: InboundProtocol::Socks,
                sniffing: false,
                probe_only: true,
                probe_credentials: Some((SecretRef::from_stored(2), SecretRef::from_stored(3))),
                auth_credentials: None,
            },
        ],
        probe: None,
        geo_labels: Default::default(),
        scheduling: SchedulingInput::default(),
    };
    let adapter = XrayCoreAdapter::new(
        AdapterOptions::new(pinned_core()),
        context,
        TestSecret { failed: false },
    );
    let clock = Arc::new(ManualClock(AtomicU64::new(0)));
    let mut scheduler = Scheduler::new(
        adapter,
        Arc::new(Http204Prober::new()),
        clock.clone(),
        Zeroizing::new(format!("http://127.0.0.1:{target_port}/204")),
    );
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let started = scheduler
            .start(snapshot(port_a, port_b, direct.port))
            .await
            .ok()
            .unwrap();
        wait_for_port(socks);
        let process = scheduler.core().core_process_id().unwrap();

        let first = scheduler.probe_round().await.ok().unwrap();
        assert_eq!(first.probed, 2);
        assert_eq!(exit_for(socks, BUSINESS_PORT), Some(a.identity));
        let round_robin: std::collections::BTreeSet<_> =
            (0..8).map(|_| exit_for(socks, ROUND_ROBIN_PORT)).collect();
        assert_eq!(round_robin, [Some(a.identity), Some(b.identity)].into());

        a.fail();
        for _ in 0..2 {
            clock.advance();
            scheduler.probe_round().await.ok().unwrap();
            assert_eq!(exit_for(socks, BUSINESS_PORT), Some(a.identity));
            assert_eq!(
                (0..4)
                    .map(|_| exit_for(socks, ROUND_ROBIN_PORT))
                    .collect::<std::collections::BTreeSet<_>>(),
                [Some(b.identity)].into()
            );
        }
        clock.advance();
        scheduler.probe_round().await.ok().unwrap();
        assert_eq!(exit_for(socks, BUSINESS_PORT), Some(b.identity));
        assert_eq!(
            scheduler.core().stamp().unwrap().instance_id,
            started.instance_id
        );
        assert_eq!(scheduler.core().core_process_id(), Some(process));

        a.healthy();
        clock.advance();
        scheduler.probe_round().await.ok().unwrap();
        assert_eq!(exit_for(socks, BUSINESS_PORT), Some(b.identity));
        clock.advance();
        scheduler.probe_round().await.ok().unwrap();
        assert_eq!(exit_for(socks, BUSINESS_PORT), Some(a.identity));

        let before_restart = scheduler.core().stamp().unwrap();
        kill_process(process);
        clock.advance();
        scheduler.probe_round().await.ok().unwrap();
        let after_restart = scheduler.core().stamp().unwrap();
        assert_eq!(after_restart.epoch, before_restart.epoch + 1);
        assert_ne!(after_restart.instance_id, before_restart.instance_id);
        assert_eq!(exit_for(socks, BUSINESS_PORT), Some(a.identity));

        a.hang();
        b.fail();
        for _ in 0..3 {
            clock.advance();
            scheduler.probe_round().await.ok().unwrap();
        }
        assert_eq!(exit_for(socks, BUSINESS_PORT), None);
        assert_eq!(exit_for(socks, ROUND_ROBIN_PORT), None);
        assert_eq!(exit_for(socks, direct.port), Some(direct.identity));
        assert_ne!(scheduler.core().core_process_id(), Some(process));
        scheduler.stop().await.ok().unwrap();
    });
}
