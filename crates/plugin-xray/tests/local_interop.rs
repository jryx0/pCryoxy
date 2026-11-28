use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use core_ir::{
    Action, CanonicalNodeKey, CongestionControl, CredentialId, DisplayName, Endpoint, Fingerprint,
    Hysteria2Options, LinkOptions, Match, Network, Node, NodeId, NodeState, Protocol,
    ProtocolOptions, RoutingRule, RuleId, SecretRef, Security, SecurityOptions, ShadowsocksCipher,
    ShadowsocksOptions, Snapshot, TlsOptions, Transport, TransportOptions, VlessEncryption,
    VlessFlow, VlessOptions, VmessCipher, VmessOptions, validate_snapshot,
};
use plugin_sdk::SecretStore;
use plugin_xray::config::{
    BuildContext, InboundProtocol, InboundSpec, RuntimePlatform, SchedulingInput,
    build_startup_config,
};
use serde_json::{Value, json};

struct TestSecret(String);

impl SecretStore for TestSecret {
    type Error = ();

    fn put(&mut self, _: &[u8]) -> Result<SecretRef, Self::Error> {
        Err(())
    }

    fn with_secret<T>(&self, _: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error> {
        Ok(f(self.0.as_bytes()))
    }
}

struct Core(Child);

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            let mut output = String::new();
            if let Some(mut stdout) = self.0.stdout.take() {
                let _ = stdout.read_to_string(&mut output);
            }
            if output.contains("certificate signed by unknown authority") {
                eprintln!("core TLS verification failed: certificate signed by unknown authority");
            } else if output.contains("Failed to start") {
                eprintln!("core failed to start; diagnostic output withheld to protect secrets");
            }
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct CertificateFile(PathBuf);

impl Drop for CertificateFile {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.0) {
            eprintln!("failed to remove temporary public certificate: {error}");
        }
        if let Some(dir) = self.0.parent()
            && let Err(error) = fs::remove_dir(dir)
        {
            eprintln!("failed to remove temporary certificate directory: {error}");
        }
    }
}

fn start_core(
    binary: &str,
    config: &Value,
    port: Option<u16>,
    certificate: Option<&CertificateFile>,
) -> Core {
    let mut check = Command::new(binary)
        .args(["run", "-c", "stdin:", "-test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start core configuration check");
    check
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .expect("send configuration to core check");
    let checked = check.wait_with_output().expect("wait for core check");
    assert!(
        checked.status.success()
            && String::from_utf8_lossy(&checked.stdout).contains("Configuration OK."),
        "core configuration check failed; output withheld to protect secrets"
    );
    let mut command = Command::new(binary);
    command.args(["run", "-c", "stdin:"]);
    if let Some(certificate) = certificate {
        command.env("SSL_CERT_FILE", &certificate.0);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start pinned core");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .expect("send configuration through stdin");
    let mut core = Core(child);
    if port.is_none() {
        thread::sleep(Duration::from_millis(250));
        assert!(
            core.0.try_wait().unwrap().is_none(),
            "core exited on startup"
        );
        return core;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            core.0.try_wait().unwrap().is_none(),
            "core exited on startup"
        );
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port.unwrap())).is_ok() {
            return core;
        }
        assert!(
            Instant::now() < deadline,
            "core listener did not become ready"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

fn run_interop(protocol: Protocol, websocket: bool, use_defaults: bool) {
    let binary = std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned core");
    let output = Command::new(&binary)
        .arg("uuid")
        .output()
        .expect("generate test credential");
    assert!(output.status.success(), "core UUID generation failed");
    let credential = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    let server_port = if protocol == Protocol::Hysteria2 {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    } else {
        free_port()
    };
    let socks_port = free_port();
    assert_ne!(server_port, socks_port, "ephemeral port collision");
    let transport = if protocol == Protocol::Hysteria2 {
        Transport::Native
    } else if websocket {
        Transport::WebSocket
    } else {
        Transport::Raw
    };
    let transport_options = if protocol == Protocol::Hysteria2 {
        TransportOptions::Native
    } else if websocket {
        TransportOptions::WebSocket {
            max_early_data: 0,
            early_data_header: None,
        }
    } else {
        TransportOptions::Raw
    };
    let (options, server_protocol, server_settings) = match protocol {
        Protocol::Vless => (
            ProtocolOptions::Vless(VlessOptions {
                flow: VlessFlow::None,
                encryption: VlessEncryption::None,
            }),
            "vless",
            json!({"clients": [{"id": credential}], "decryption": "none"}),
        ),
        Protocol::Vmess => (
            ProtocolOptions::Vmess(VmessOptions {
                alter_id: 0,
                cipher: VmessCipher::Auto,
            }),
            "vmess",
            json!({"clients": [{"id": credential, "alterId": 0}]}),
        ),
        Protocol::Trojan => (
            ProtocolOptions::Trojan,
            "trojan",
            json!({"clients": [{"password": credential}]}),
        ),
        Protocol::Hysteria2 => (
            ProtocolOptions::Hysteria2(Hysteria2Options {
                congestion_control: CongestionControl::Bbr,
                hop_interval_seconds: None,
            }),
            "hysteria",
            json!({"version": 2, "clients": [{"auth": credential}]}),
        ),
        Protocol::Shadowsocks => (
            ProtocolOptions::Shadowsocks(ShadowsocksOptions {
                cipher: ShadowsocksCipher::Chacha20Poly1305,
            }),
            "shadowsocks",
            json!({"method": "chacha20-poly1305", "password": credential, "network": "tcp"}),
        ),
        _ => panic!("protocol not implemented by this fixture"),
    };
    let endpoint = Endpoint::new("127.0.0.1", server_port).unwrap();
    let credential_id = CredentialId::from_bytes([1; 32]);
    let security = if protocol == Protocol::Hysteria2 {
        Security::Tls
    } else {
        Security::None
    };
    let link = LinkOptions {
        transport,
        security,
        sni: (security == Security::Tls).then(|| "localhost".to_owned()),
        path_or_service_name: websocket.then(|| "/pc07".to_owned()),
        transport_options,
        security_options: if security == Security::Tls {
            SecurityOptions::Tls(TlsOptions {
                alpn: Vec::new(),
                fingerprint: None,
                allow_insecure: false,
            })
        } else {
            SecurityOptions::None
        },
        final_mask: None,
    };
    let fingerprint = Fingerprint::compute(&CanonicalNodeKey {
        protocol,
        address: endpoint.address(),
        port: server_port,
        credential_id: credential_id.as_bytes(),
        transport,
        security,
        sni: link.sni.as_deref(),
        path_or_service_name: link.path_or_service_name.as_deref(),
    })
    .unwrap();
    let snapshot = validate_snapshot(Snapshot {
        revision: NonZeroU64::new(1).unwrap(),
        nodes: vec![Node {
            id: NodeId(9),
            display_name: DisplayName::new("local-fixture").unwrap(),
            endpoint,
            protocol,
            options,
            credentials: SecretRef::from_stored(1),
            credential_id,
            link,
            fingerprint,
            state: NodeState::Unknown,
        }],
        groups: Vec::new(),
        rules: vec![RoutingRule {
            id: RuleId(1),
            enabled: true,
            when: Match {
                networks: vec![Network::Tcp],
                ..Match::default()
            },
            action: Action::Node(NodeId(9)),
        }],
    })
    .unwrap();
    let context = BuildContext {
        platform: RuntimePlatform::Linux,
        allow_lan: false,
        inbound_options: Default::default(),
        outbound_defaults: if use_defaults {
            plugin_xray::config::OutboundDefaults {
                fingerprint: Some("firefox".to_owned()),
                user_agent: Some("fixture-agent".to_owned()),
                mux_enabled: true,
                mux_concurrency: 8,
                mux_xudp_concurrency: 16,
                ..Default::default()
            }
        } else {
            Default::default()
        },
        inbounds: vec![InboundSpec {
            tag: "local-socks".to_owned(),
            listen: Ipv4Addr::LOCALHOST.into(),
            port: Some(socks_port),
            protocol: InboundProtocol::Socks,
            sniffing: false,
            probe_only: false,
            probe_credentials: None,
            auth_credentials: None,
        }],
        probe: None,
        geo_labels: BTreeSet::new(),
        scheduling: SchedulingInput::default(),
    };
    let mut client =
        build_startup_config(&snapshot, &context, &TestSecret(credential.clone())).unwrap();
    let mut trust = None;
    let stream = if protocol == Protocol::Hysteria2 {
        let output = Command::new(&binary)
            .args(["tls", "cert", "-domain", "localhost", "-json"])
            .output()
            .expect("generate ephemeral TLS certificate");
        assert!(output.status.success(), "certificate generation failed");
        let certificate: Value = serde_json::from_slice(&output.stdout).unwrap();
        let public_certificate = certificate["certificate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| line.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let directory =
            std::env::temp_dir().join(format!("pc07-interop-{}-{server_port}", std::process::id()));
        fs::create_dir(&directory).expect("create temporary certificate directory");
        let certificate_file = CertificateFile(directory.join("ca.pem"));
        fs::write(&certificate_file.0, public_certificate).expect("write public certificate");
        trust = Some(certificate_file);
        client["outbounds"][2]["streamSettings"]["tlsSettings"]["useSystemCA"] = json!(true);
        json!({
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": {"certificates": [certificate]},
            "hysteriaSettings": {"version": 2}
        })
    } else if websocket {
        json!({"network": "ws", "wsSettings": {"path": "/pc07"}})
    } else {
        json!({"network": "tcp"})
    };
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let server = json!({
        "inbounds": [{"listen": "127.0.0.1", "port": server_port, "protocol": server_protocol, "settings": server_settings, "streamSettings": stream}],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": echo_port}]
        }}]
    });
    echo.set_nonblocking(true).unwrap();
    let echo_thread = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match echo.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    stream.write_all(&byte).unwrap();
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "echo server timed out");
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => panic!("echo accept failed: {error}"),
            }
        }
    });
    let _server = start_core(
        &binary,
        &server,
        (protocol != Protocol::Hysteria2).then_some(server_port),
        None,
    );
    let _client = start_core(&binary, &client, Some(socks_port), trust.as_ref());
    let mut socks = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    socks
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socks.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let port = echo_port.to_be_bytes();
    socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .unwrap();
    let mut response = [0; 10];
    socks.read_exact(&mut response).unwrap();
    assert_eq!(response[1], 0);
    socks.write_all(&[0x5a]).unwrap();
    let mut received = [0];
    socks
        .read_exact(&mut received)
        .expect("proxy did not echo byte");
    assert_eq!(received, [0x5a]);
    echo_thread.join().unwrap();
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn vless_raw() {
    run_interop(Protocol::Vless, false, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn vless_websocket() {
    run_interop(Protocol::Vless, true, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn vless_websocket_with_mux_and_default_user_agent() {
    run_interop(Protocol::Vless, true, true);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn other_proxy_protocols_with_mux() {
    for protocol in [
        Protocol::Vmess,
        Protocol::Trojan,
        Protocol::Shadowsocks,
        Protocol::Hysteria2,
    ] {
        run_interop(protocol, false, true);
    }
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn vmess_raw() {
    run_interop(Protocol::Vmess, false, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn vmess_websocket() {
    run_interop(Protocol::Vmess, true, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn trojan_raw() {
    run_interop(Protocol::Trojan, false, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn trojan_websocket() {
    run_interop(Protocol::Trojan, true, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn hysteria2_tls_with_fixture_trust_override() {
    run_interop(Protocol::Hysteria2, false, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn shadowsocks_raw() {
    run_interop(Protocol::Shadowsocks, false, false);
}

#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to the pinned Xray core"]
fn shadowsocks_websocket() {
    run_interop(Protocol::Shadowsocks, true, false);
}
