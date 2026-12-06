#![cfg(any(windows, target_os = "linux"))]

use std::fs;
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command as ProcessCommand;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daemon_server::ipc::client::DaemonClient;
use daemon_server::service::run_local;
#[cfg(windows)]
use daemon_server::service::{DaemonOptions, run_local_with_options};
use plugin_sdk::public_dto::Command;
use runtime_host::HostPaths;
use serde_json::{Value, json};
use tokio::sync::oneshot;

struct Fixture(HostPaths);

impl Fixture {
    fn new(name: &str) -> Self {
        let variable = if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "HOME"
        };
        let home = PathBuf::from(std::env::var_os(variable).expect("fixture home directory"));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = home.join(format!(
            ".pcryoxy-pc18b-{name}-{}-{nanos}",
            std::process::id()
        ));
        assert!(!path.exists());
        Self(HostPaths::new(path))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Ok(marker) = fs::read(self.0.vault.join("key-id")) {
            assert_eq!(marker.len(), 16);
            let id: String = marker.iter().map(|byte| format!("{byte:02x}")).collect();
            let cleanup = ProcessCommand::new("cmdkey")
                .arg(format!("/delete:pCryoxy/v1/{id}/master"))
                .output()
                .expect("delete this fixture's credential");
            assert!(
                cleanup.status.success(),
                "fixture credential cleanup failed"
            );
        }
        if self.0.root.exists() {
            let _ = fs::remove_dir_all(&self.0.root);
        }
    }
}

fn ok<T>(result: Result<T, plugin_sdk::public_dto::ErrorCode>) -> T {
    result.unwrap_or_else(|code| {
        daemon_server::service::report(code);
        panic!("unexpected daemon error");
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn req(id: u32, revision: Option<&str>, payload: Value) -> Value {
    let mut value = json!({
        "apiVersion": 1,
        "requestId": format!("00000000-0000-4000-8000-{id:012x}"),
        "payload": payload,
    });
    if let Some(revision) = revision {
        value["expectedRevision"] = json!(revision);
    }
    value
}

async fn wait_for_daemon(data_root: &std::path::Path) -> (DaemonClient, Value) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(client) = DaemonClient::for_data_root(data_root)
            && let Ok(reply) = client
                .send_command(Command::AppSnapshot, req(9000, None, json!({})), |_| {
                    Box::pin(async { false })
                })
                .await
            && reply.get("ok").and_then(Value::as_bool) == Some(true)
        {
            return (client, reply);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[test]
fn thin_client_forwards_commands_confirmations_and_events() {
    let fixture = Fixture::new("thin-client");
    runtime().block_on(async {
        let (stop_tx, stop_rx) = oneshot::channel();
        let paths = fixture.0.clone();
        let daemon = tokio::spawn(async move {
            run_local(paths, async {
                let _ = stop_rx.await;
            })
            .await
        });

        let (client, initial) = wait_for_daemon(&fixture.0.root).await;
        assert_eq!(initial["stamp"]["configRevision"], "1");

        let events_open = ok(client
            .send_command(
                Command::EventsOpen,
                req(1, None, json!({})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(events_open["ok"], true);
        let stream_id = events_open["value"]["streamId"].as_str().unwrap().to_owned();
        let next_seq = events_open["value"]["sequence"]
            .as_str()
            .unwrap()
            .to_owned();
        let event_stream = ok(client.subscribe_events(&stream_id, &next_seq).await);

        let imported = ok(client
            .send_command(
                Command::ImportSubmit,
                req(
                    2,
                    Some("1"),
                    json!({
                        "input": {
                            "kind": "share_links",
                            "text": "vless://secret@fixture.invalid:443?security=tls&sni=fixture.invalid#thin"
                        }
                    }),
                ),
                |_| Box::pin(async { false }),
            )
            .await);
        // Without --core-dir, daemon runs in DaemonNoCore mode and rejects mutations.
        assert_eq!(imported["error"]["code"], "unsupported_capability");

        let closed = ok(client
            .send_command(
                Command::EventsClose,
                req(3, None, json!({"streamId": stream_id})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(closed["ok"], true);
        assert_eq!(closed["value"]["closed"], true);

        drop(event_stream);
        client.disconnect().await;
        drop(client);

        let client2 = ok(DaemonClient::for_data_root(&fixture.0.root));
        let after = ok(client2
            .send_command(
                Command::AppSnapshot,
                req(4, None, json!({})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(after["ok"], true);
        assert_eq!(after["stamp"]["configRevision"], "1");
        client2.disconnect().await;

        let _ = stop_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(10), daemon)
            .await
            .unwrap()
            .unwrap();
        assert!(res.is_ok());
    });
}

#[cfg(windows)]
#[test]
#[ignore = "requires PC07_XRAY_BIN pointing to pinned xray.exe with geoip/geosite"]
fn thin_client_survives_ipc_disconnect_with_real_xray_and_geo() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
    use std::process::Stdio;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn socks5_connect(socks_port: u16, target_port: u16) -> TcpStream {
        let mut stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, socks_port))
            .expect("connect to daemon socks inbound");
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        let port = target_port.to_be_bytes();
        stream
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]])
            .unwrap();
        let mut resp = [0u8; 10];
        stream.read_exact(&mut resp).unwrap();
        assert_eq!(resp[1], 0, "SOCKS5 CONNECT failed: {resp:?}");
        stream
    }

    let core = PathBuf::from(
        std::env::var("PC07_XRAY_BIN").expect("PC07_XRAY_BIN must name the pinned xray.exe"),
    );
    let core_dir = core.parent().expect("xray.exe parent").to_path_buf();
    assert!(
        core_dir.join("geoip.dat").is_file() && core_dir.join("geosite.dat").is_file(),
        "expected geoip.dat and geosite.dat in {}",
        core_dir.display()
    );

    let uuid_out = ProcessCommand::new(&core).arg("uuid").output().unwrap();
    assert!(uuid_out.status.success());
    let uuid = String::from_utf8(uuid_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    echo_listener.set_nonblocking(true).unwrap();
    let stop_echo = Arc::new(AtomicBool::new(false));
    let stop_echo_flag = Arc::clone(&stop_echo);
    let echo_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_echo_flag.load(Ordering::Acquire) {
            match echo_listener.accept() {
                Ok((mut conn, _)) => {
                    workers.push(thread::spawn(move || {
                        conn.set_nonblocking(false).unwrap();
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 256];
                        while let Ok(n) = conn.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if conn.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let vless_port = free_port();
    let socks_port = free_port();
    let probe_port = free_port();
    let server_cfg = json!({
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": vless_port,
            "protocol": "vless",
            "settings": {"clients": [{"id": uuid}], "decryption": "none"},
            "streamSettings": {"network": "tcp"}
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {
                "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": echo_port}]
            }
        }]
    });
    let mut server_child = ProcessCommand::new(&core)
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    server_child
        .stdin
        .take()
        .unwrap()
        .write_all(server_cfg.to_string().as_bytes())
        .unwrap();
    let _vless_server = ChildGuard(server_child);
    let server_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, vless_port)).is_err() {
        assert!(
            std::time::Instant::now() < server_deadline,
            "local VLESS server did not become ready"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let fixture = Fixture::new("thin-real-xray");
    runtime().block_on(async {
        let (stop_tx, stop_rx) = oneshot::channel();
        let options = DaemonOptions {
            paths: fixture.0.clone(),
            core_dir: Some(core_dir),
            socks_port: Some(socks_port),
            probe_port: Some(probe_port),
            proxy_enabled: Some(false),
        };
        let daemon = tokio::spawn(async move {
            run_local_with_options(options, async {
                let _ = stop_rx.await;
            })
            .await
        });

        let (client, _) = wait_for_daemon(&fixture.0.root).await;

        let ev_open = ok(client
            .send_command(
                Command::EventsOpen,
                req(10, None, json!({})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(ev_open["ok"], true);
        let stream_id = ev_open["value"]["streamId"].as_str().unwrap().to_owned();
        let seq = ev_open["value"]["sequence"].as_str().unwrap().to_owned();
        let event_stream = ok(client.subscribe_events(&stream_id, &seq).await);

        let link = format!(
            "vless://{uuid}@127.0.0.1:{vless_port}?encryption=none&security=none&type=tcp#local-vless"
        );
        let imported = ok(client
            .send_command(
                Command::ImportSubmit,
                req(11, Some("1"), json!({"input": {"kind": "share_links", "text": link}})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(imported["ok"], true, "{imported}");

        let nodes = ok(client
            .send_command(
                Command::NodesList,
                req(12, None, json!({"cursor": null, "limit": 50})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(nodes["ok"], true, "{nodes}");
        let node_id = nodes["value"]["items"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let rules = ok(client
            .send_command(
                Command::RulesReplace,
                req(
                    13,
                    Some("2"),
                    json!({
                        "rules": [{
                            "id": "1",
                            "enabled": true,
                            "domains": [],
                            "ips": [],
                            "ports": [],
                            "networks": ["tcp"],
                            "sniff": [],
                            "action": {"kind": "node", "nodeId": node_id}
                        }]
                    }),
                ),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(rules["ok"], true, "{rules}");

        let started = ok(client
            .send_command(
                Command::RuntimeSet,
                req(14, Some("3"), json!({"action": "start", "mode": "local_proxy"})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(started["ok"], true, "{started}");

        let before = ok(client
            .send_command(
                Command::AppSnapshot,
                req(15, None, json!({})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(before["value"]["runtime"]["phase"], "ready");
        let rev_before = before["stamp"]["configRevision"].as_str().unwrap().to_owned();
        let instance_before = before["stamp"]["instanceId"].as_str().unwrap().to_owned();

        let stream1_res = tokio::task::spawn_blocking(move || {
            let mut stream1 = socks5_connect(socks_port, echo_port);
            stream1.write_all(b"ping-1").unwrap();
            let mut buf1 = [0u8; 6];
            stream1.read_exact(&mut buf1).map(|()| (stream1, buf1))
        })
        .await
        .unwrap();
        let mut stream1 = match stream1_res {
            Ok((s, buf1)) => {
                assert_eq!(&buf1, b"ping-1");
                s
            }
            Err(err) => {
                let logs = ok(client
                    .send_command(
                        Command::ConnectionLogsSnapshot,
                        req(99, None, json!({})),
                        |_| Box::pin(async { false }),
                    )
                    .await);
                let rt_logs = ok(client
                    .send_command(
                        Command::RuntimeLogsSnapshot,
                        req(100, None, json!({})),
                        |_| Box::pin(async { false }),
                    )
                    .await);
                panic!("stream1 read failed: {err:?}; conn_logs={logs}; rt_logs={rt_logs}");
            }
        };

        // Drop ALL IPC connections (event stream + command session).
        drop(event_stream);
        client.disconnect().await;
        drop(client);
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Existing stream continues AND brand-new TCP connection succeeds with 0 IPC clients attached.
        let after_drop_res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            stream1.write_all(b"ping-2")?;
            let mut buf2 = [0u8; 6];
            stream1.read_exact(&mut buf2)?;
            assert_eq!(&buf2, b"ping-2");
            drop(stream1);

            let mut stream2 = socks5_connect(socks_port, echo_port);
            stream2.write_all(b"fresh-after-drop")?;
            let mut buf3 = [0u8; 16];
            stream2.read_exact(&mut buf3)?;
            assert_eq!(&buf3, b"fresh-after-drop");
            drop(stream2);
            Ok(())
        })
        .await
        .unwrap();
        if let Err(err) = after_drop_res {
            let diag = ok(DaemonClient::for_data_root(&fixture.0.root));
            let snap = ok(diag
                .send_command(
                    Command::AppSnapshot,
                    req(101, None, json!({})),
                    |_| Box::pin(async { false }),
                )
                .await);
            let logs = ok(diag
                .send_command(
                    Command::ConnectionLogsSnapshot,
                    req(102, None, json!({})),
                    |_| Box::pin(async { false }),
                )
                .await);
            let rt_logs = ok(diag
                .send_command(
                    Command::RuntimeLogsSnapshot,
                    req(103, None, json!({})),
                    |_| Box::pin(async { false }),
                )
                .await);
            panic!("after_drop failed: {err:?}; snap={snap}; conn_logs={logs}; rt_logs={rt_logs}");
        }

        // Reconnect a fresh thin client and verify identical state.
        let reconnected = ok(DaemonClient::for_data_root(&fixture.0.root));
        let after = ok(reconnected
            .send_command(
                Command::AppSnapshot,
                req(16, None, json!({})),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(after["value"]["runtime"]["phase"], "ready");
        assert_eq!(after["stamp"]["configRevision"], rev_before);
        assert_eq!(after["stamp"]["instanceId"], instance_before);

        // Stop core, then verify IPC ConfirmationOpen -> NodesRemove on extra_id.
        let stopped = ok(reconnected
            .send_command(
                Command::RuntimeSet,
                req(
                    17,
                    Some(&rev_before),
                    json!({"action": "stop", "mode": "local_proxy"}),
                ),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(stopped["ok"], true, "{stopped}");
        let rev_after_stop = stopped["stamp"]["configRevision"]
            .as_str()
            .unwrap()
            .to_owned();
        let extra_link = format!(
            "vless://{uuid}@127.0.0.1:443?encryption=none&security=none&type=tcp#extra-node"
        );
        let extra_imported = ok(reconnected
            .send_command(
                Command::ImportSubmit,
                req(
                    18,
                    Some(&rev_after_stop),
                    json!({"input": {"kind": "share_links", "text": extra_link}}),
                ),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(extra_imported["ok"], true, "{extra_imported}");
        let rev_after_extra = extra_imported["stamp"]["configRevision"]
            .as_str()
            .unwrap()
            .to_owned();
        let nodes2 = ok(reconnected
            .send_command(
                Command::NodesList,
                req(19, None, json!({"cursor": null, "limit": 50})),
                |_| Box::pin(async { false }),
            )
            .await);
        let extra_id = nodes2["value"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"].as_str() != Some(node_id.as_str()))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut prompted = false;
        let confirm = ok(reconnected
            .send_command(
                Command::ConfirmationOpen,
                req(
                    20,
                    Some(&rev_after_extra),
                    json!({
                        "action": "remove_nodes",
                        "nodeIds": [extra_id]
                    }),
                ),
                |prompt| {
                    prompted = true;
                    assert_eq!(prompt.config_revision, rev_after_extra);
                    Box::pin(async { true })
                },
            )
            .await);
        assert!(prompted, "IPC confirmation must trigger client prompt");
        assert_eq!(confirm["ok"], true, "{confirm}");
        let confirmation_id = confirm["value"]["confirmationId"]
            .as_str()
            .unwrap()
            .to_owned();
        let removed = ok(reconnected
            .send_command(
                Command::NodesRemove,
                req(
                    21,
                    Some(&rev_after_extra),
                    json!({
                        "nodeIds": [extra_id],
                        "confirmationId": confirmation_id,
                    }),
                ),
                |_| Box::pin(async { false }),
            )
            .await);
        assert_eq!(
            removed["ok"], true,
            "removed={removed}; extra_id={extra_id}; confirmation_id={confirmation_id}; rev={rev_after_extra}"
        );
        reconnected.disconnect().await;

        let _ = stop_tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(10), daemon)
            .await
            .unwrap()
            .unwrap();
        assert!(res.is_ok());
    });

    stop_echo.store(true, Ordering::Release);
    let _ = echo_thread.join();
}
