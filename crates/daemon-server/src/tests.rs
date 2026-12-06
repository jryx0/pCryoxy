use std::sync::Arc;
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{AppEvent, Command, ErrorCode, EventSubscriptionDto, Stamp};
use serde_json::{Value, json};

use crate::contract::{Authenticator, Call, CommandGateway, EventSubscription, TransportEvidence};
use crate::gateway::{Gateway, HostBackend, LocalAuth};
use crate::ipc::local_peer;

pub(crate) fn require<T>(result: Result<T, ErrorCode>) -> T {
    result.unwrap_or_else(|code| {
        crate::service::report(code);
        panic!("unexpected daemon error");
    })
}

pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

pub(crate) fn fixture_base() -> std::path::PathBuf {
    let variable = if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    };
    std::path::PathBuf::from(std::env::var_os(variable).expect("fixture home directory"))
}

pub(crate) struct TestHost {
    pub(crate) revision: u64,
    pub(crate) calls: u32,
    pub(crate) events: Vec<AppEvent>,
}

impl HostBackend for TestHost {
    fn stamp(&self) -> Stamp {
        Stamp {
            config_revision: self.revision.to_string(),
            instance_id: None,
            epoch: None,
        }
    }

    fn dispatch(&mut self, command: Command, _: Value) -> Call<'_, Value> {
        self.calls += 1;
        if command.requires_revision() {
            self.revision += 1;
        }
        Box::pin(async move {
            if command == Command::ConfirmationOpen {
                json!({"ok": true, "value": {"confirmationId": "fixture-grant"}})
            } else {
                json!({"ok": true, "value": self.calls, "stamp": self.stamp()})
            }
        })
    }

    fn event_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode> {
        use plugin_sdk::public_dto::*;
        Ok(EventSubscriptionDto {
            stream_id: "stream/fixture".into(),
            sequence: "0".into(),
            snapshot: AppSnapshotDto {
                api_version: ApiVersion,
                stamp: self.stamp(),
                health_settings: HealthSettingsDto {
                    interval_ms: 60_000,
                    timeout_ms: 5_000,
                    concurrency: 1,
                    failures_to_isolate: 2,
                    successes_to_recover: 2,
                },
                node_count: 0,
                groups: Vec::new(),
                geo_version: None,
                operations: Vec::new(),
                runtime: RuntimeDto {
                    platform: Platform::Windows,
                    arch: "x86_64".into(),
                    libc: None,
                    support_status: SupportStatus::Planned,
                    phase: RuntimePhase::Stopped,
                    connection_mode: ConnectionMode::LocalProxy,
                    stamp: self.stamp(),
                    core_version: None,
                    bridge_version: None,
                    geo_version: None,
                    sync_state: SyncState::InSync,
                },
            },
        })
    }

    fn drain_events(&mut self) -> Vec<AppEvent> {
        std::mem::take(&mut self.events)
    }

    fn stop(&mut self) -> Call<'_, Result<(), ErrorCode>> {
        Box::pin(async { Ok(()) })
    }
}

fn request(id: u32, revision: Option<&str>, payload: Value) -> Value {
    let mut request = json!({"apiVersion": 1, "requestId": format!("00000000-0000-4000-8000-{id:012x}"), "payload": payload});
    if let Some(revision) = revision {
        request["expectedRevision"] = json!(revision);
    }
    request
}

#[test]
fn idempotence_and_single_use_confirmation_are_scoped_to_the_authenticated_connection() {
    runtime().block_on(async {
        let peer = require(local_peer());
        let auth = Arc::new(LocalAuth::new(peer.clone()));
        let gateway = Gateway::new(
            Box::new(TestHost {
                revision: 7,
                calls: 0,
                events: Vec::new(),
            }),
            auth.clone(),
        );
        let a = require(auth.authenticate(TransportEvidence(peer.clone())).await);
        let b = require(auth.authenticate(TransportEvidence(peer)).await);
        let query = request(1, None, json!({}));
        let first = gateway
            .dispatch(a.clone(), Command::AppSnapshot, query.clone())
            .await;
        assert_eq!(first["value"], 1);
        assert_eq!(
            gateway
                .dispatch(a.clone(), Command::AppSnapshot, query.clone())
                .await,
            first
        );
        assert_eq!(
            gateway
                .dispatch(b.clone(), Command::AppSnapshot, query)
                .await["value"],
            2
        );
        let conflict = gateway
            .dispatch(
                a.clone(),
                Command::RuntimeLogsSnapshot,
                request(1, None, json!({})),
            )
            .await;
        assert_eq!(conflict["error"]["code"], "request_id_conflict");

        assert_eq!(
            gateway
                .dispatch(
                    a.clone(),
                    Command::ConfirmationOpen,
                    request(
                        9,
                        Some("6"),
                        json!({"action": "remove_nodes", "nodeIds": ["node/a"]})
                    ),
                )
                .await["error"]["code"],
            "revision_conflict"
        );
        let grant = gateway
            .dispatch(
                a.clone(),
                Command::ConfirmationOpen,
                request(
                    2,
                    None,
                    json!({
                        "action": "remove_nodes", "nodeIds": ["node/b", "node/a", "node/b"]
                    }),
                ),
            )
            .await;
        assert_eq!(grant["value"]["confirmationId"], "fixture-grant");
        let remove = |id, revision, target| {
            request(
                id,
                Some(revision),
                json!({
                    "nodeIds": target, "confirmationId": "fixture-grant"
                }),
            )
        };
        let accepted = remove(3, "7", json!(["node/a", "node/b"]));
        for (context, forbidden) in [
            (b.clone(), accepted.clone()),
            (a.clone(), remove(3, "6", json!(["node/a", "node/b"]))),
            (a.clone(), remove(3, "7", json!(["node/different"]))),
        ] {
            let reply = gateway
                .dispatch(context, Command::NodesRemove, forbidden)
                .await;
            assert_eq!(reply["error"]["code"], "confirmation_required");
        }
        let reply = gateway
            .dispatch(a.clone(), Command::NodesRemove, accepted.clone())
            .await;
        assert_eq!(reply["value"], 4);
        assert_eq!(reply["stamp"]["configRevision"], "8");
        assert_eq!(
            gateway
                .dispatch(
                    a.clone(),
                    Command::NodesRemove,
                    remove(3, "7", json!(["node/b", "node/a", "node/b"]))
                )
                .await,
            reply
        );
        assert_eq!(
            gateway.dispatch(b, Command::NodesRemove, accepted).await["error"]["code"],
            "confirmation_required"
        );
        assert_eq!(
            gateway
                .dispatch(
                    a.clone(),
                    Command::NodesRemove,
                    remove(3, "7", json!(["node/changed"]))
                )
                .await["error"]["code"],
            "request_id_conflict"
        );
        assert_eq!(
            gateway
                .dispatch(
                    a.clone(),
                    Command::ConfirmationOpen,
                    request(
                        2,
                        None,
                        json!({
                            "action": "remove_nodes", "nodeIds": ["node/a", "node/b"]
                        })
                    )
                )
                .await["error"]["code"],
            "confirmation_required"
        );
        assert_eq!(
            gateway
                .dispatch(
                    a,
                    Command::NodesRemove,
                    remove(4, "7", json!(["node/a", "node/b"]))
                )
                .await["error"]["code"],
            "confirmation_required"
        );
    });
}

#[test]
fn lagging_subscriber_resyncs_and_idle_expired_session_is_disconnected() {
    runtime().block_on(async {
        let peer = require(local_peer());
        let auth = Arc::new(LocalAuth::new(peer.clone()));
        let events = (1..=140)
            .map(|seq| AppEvent {
                api_version: plugin_sdk::public_dto::ApiVersion,
                stream_id: "stream/fixture".into(),
                sequence: seq.to_string(),
                stamp: crate::gateway::unknown_stamp(),
                payload: plugin_sdk::public_dto::EventPayload::Traffic {
                    uplink_bytes: "0".into(),
                    downlink_bytes: "0".into(),
                    sample_at: "fixture".into(),
                },
            })
            .collect();
        let gateway = Gateway::new(
            Box::new(TestHost {
                revision: 7,
                calls: 0,
                events,
            }),
            auth.clone(),
        );
        let cursor = || EventSubscription {
            stream_id: "stream/fixture".into(),
            sequence: 0,
        };
        let context = require(auth.authenticate(TransportEvidence(peer.clone())).await);
        let mut slow = require(gateway.subscribe(context, cursor()).await);
        gateway.pump_events().await;
        assert!(matches!(
            require(slow.next().await).unwrap().payload,
            plugin_sdk::public_dto::EventPayload::ResyncRequired
        ));
        assert!(require(slow.next().await).is_none());
        let expires = Instant::now() + Duration::from_millis(100);
        let context = crate::contract::AuthContext::new(peer, 321, expires);
        let mut idle = require(gateway.subscribe(context, cursor()).await);
        assert!(matches!(
            idle.next().await,
            Err(ErrorCode::PermissionDenied)
        ));
    });
}

struct MultiPeerAuth;

impl Authenticator for MultiPeerAuth {
    fn authenticate(
        &self,
        evidence: TransportEvidence,
    ) -> Call<'_, Result<crate::contract::AuthContext, ErrorCode>> {
        Box::pin(async move {
            static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100);
            let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(crate::contract::AuthContext::new(
                evidence.0,
                id,
                Instant::now() + Duration::from_secs(60),
            ))
        })
    }

    fn authorize(
        &self,
        context: &crate::contract::AuthContext,
        _: Command,
    ) -> Result<(), ErrorCode> {
        context.validate()
    }
}

struct OpHost {
    calls: u32,
}

impl HostBackend for OpHost {
    fn stamp(&self) -> Stamp {
        Stamp {
            config_revision: "1".into(),
            instance_id: None,
            epoch: None,
        }
    }

    fn dispatch(&mut self, command: Command, _: Value) -> Call<'_, Value> {
        self.calls += 1;
        let calls = self.calls;
        Box::pin(async move {
            if command == Command::UpdatesCheck {
                json!({"ok": true, "value": {"operationId": "op-owned-by-a"}, "stamp": self.stamp()})
            } else {
                json!({"ok": true, "value": calls, "stamp": self.stamp()})
            }
        })
    }

    fn event_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode> {
        unreachable!("unused in OpHost")
    }

    fn drain_events(&mut self) -> Vec<AppEvent> {
        Vec::new()
    }

    fn stop(&mut self) -> Call<'_, Result<(), ErrorCode>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn c18_2_and_b1_blocks_cache_exclusions_and_operation_ownership() {
    runtime().block_on(async {
        let peer_a = require(local_peer());
        #[cfg(windows)]
        let peer_b = crate::contract::Peer::Windows {
            sid: "S-1-5-21-0-0-0-1001".into(),
            session: 99,
        };
        #[cfg(not(windows))]
        let peer_b = crate::contract::Peer::Unix(99999);

        let auth = Arc::new(MultiPeerAuth);
        let gateway = Gateway::new(Box::new(OpHost { calls: 0 }), auth.clone());
        let ctx_a = require(auth.authenticate(TransportEvidence(peer_a)).await);
        let ctx_b = require(auth.authenticate(TransportEvidence(peer_b)).await);

        let blocked = [
            (Command::NodeCredentialsReveal, json!({"id": "1"})),
            (
                Command::NodeCredentialsReplace,
                json!({"id": "1", "credentials": {"kind": "vless", "uuid": "x"}}),
            ),
            (
                Command::ImportSubmit,
                json!({"input": {"kind": "node_credentials", "protocol": "vless"}}),
            ),
            (
                Command::NodeUpdate,
                json!({"id": "1", "credentials": {"kind": "vless"}}),
            ),
            (Command::ImportFromFile, json!({"ticket": "t-1"})),
            (
                Command::ConfigExportBackup,
                json!({"includeCredentials": false}),
            ),
            (Command::ConfigImportBackup, json!({"ticket": "b-1"})),
        ];
        for (idx, (cmd, payload)) in blocked.into_iter().enumerate() {
            let reply = gateway
                .dispatch(
                    ctx_a.clone(),
                    cmd,
                    request(10 + idx as u32, Some("1"), payload),
                )
                .await;
            assert_eq!(
                reply["error"]["code"],
                "unsupported_capability",
                "command {} must be blocked",
                cmd.name()
            );
        }

        // Sensitive reply (NodeDetailGet) is never served from gateway cache.
        let detail_req = request(30, None, json!({"id": "1"}));
        let first = gateway
            .dispatch(ctx_a.clone(), Command::NodeDetailGet, detail_req.clone())
            .await;
        let second = gateway
            .dispatch(ctx_a.clone(), Command::NodeDetailGet, detail_req)
            .await;
        assert_ne!(first["value"], second["value"]);

        // Operation ownership: UpdatesCheck on A creates op-owned-by-a; B cannot get/cancel it.
        let started = gateway
            .dispatch(
                ctx_a.clone(),
                Command::UpdatesCheck,
                request(40, None, json!({})),
            )
            .await;
        assert_eq!(started["value"]["operationId"], "op-owned-by-a");
        let denied_get = gateway
            .dispatch(
                ctx_b.clone(),
                Command::OperationGet,
                request(41, None, json!({"id": "op-owned-by-a"})),
            )
            .await;
        assert_eq!(denied_get["error"]["code"], "permission_denied");
        let denied_cancel = gateway
            .dispatch(
                ctx_b,
                Command::OperationCancel,
                request(42, None, json!({"id": "op-owned-by-a"})),
            )
            .await;
        assert_eq!(denied_cancel["error"]["code"], "permission_denied");
        let allowed_get = gateway
            .dispatch(
                ctx_a,
                Command::OperationGet,
                request(43, None, json!({"id": "op-owned-by-a"})),
            )
            .await;
        assert_eq!(allowed_get["ok"], true);
    });
}

#[cfg(windows)]
#[test]
fn should_rebuild_on_accept_error_handles_232_and_rejects_unrelated_errors() {
    use crate::ipc::windows::should_rebuild_on_accept_error;
    use std::io::{Error, ErrorKind};

    assert!(should_rebuild_on_accept_error(&Error::from_raw_os_error(
        232
    )));
    assert!(should_rebuild_on_accept_error(&Error::from(
        ErrorKind::BrokenPipe
    )));
    assert!(!should_rebuild_on_accept_error(&Error::from(
        ErrorKind::ConnectionReset
    )));
    assert!(!should_rebuild_on_accept_error(&Error::from_raw_os_error(
        5
    )));
    assert!(!should_rebuild_on_accept_error(&Error::from(
        ErrorKind::PermissionDenied
    )));
    assert!(!should_rebuild_on_accept_error(&Error::from(
        ErrorKind::NotFound
    )));
}

#[test]
fn traffic_tick_runs_outside_gateway_lock_and_blocking_drain_gates_writer_unlock() {
    use plugin_sdk::Traffic;
    use plugin_sdk::plan::VersionStamp;
    use runtime_host::{CompletedTrafficTick, HostPaths, PreparedTrafficTick, TrafficSample};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct DelayedTrafficHost {
        revision: Arc<AtomicUsize>,
        completed_count: Arc<AtomicUsize>,
        sample_started: Arc<Notify>,
        allow_finish: Arc<Notify>,
    }

    impl HostBackend for DelayedTrafficHost {
        fn stamp(&self) -> Stamp {
            Stamp {
                config_revision: self.revision.load(Ordering::SeqCst).to_string(),
                instance_id: Some("inst-1".to_owned()),
                epoch: Some("1".to_owned()),
            }
        }

        fn dispatch(&mut self, command: Command, _: Value) -> Call<'_, Value> {
            let stamp = self.stamp();
            Box::pin(async move {
                assert!(matches!(command, Command::AppSnapshot));
                json!({ "ok": true, "value": {}, "stamp": stamp })
            })
        }

        fn event_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode> {
            Err(ErrorCode::UnsupportedCapability)
        }

        fn drain_events(&mut self) -> Vec<AppEvent> {
            Vec::new()
        }

        fn stop(&mut self) -> Call<'_, Result<(), ErrorCode>> {
            Box::pin(async { Ok(()) })
        }

        fn prepare_traffic_tick(&mut self) -> Call<'_, Option<PreparedTrafficTick>> {
            let rev = self.revision.load(Ordering::SeqCst) as u64;
            let started = Arc::clone(&self.sample_started);
            let allow = Arc::clone(&self.allow_finish);
            Box::pin(async move {
                Some(PreparedTrafficTick::from_custom(
                    "inst-1".to_owned(),
                    1,
                    rev,
                    rev,
                    1,
                    move || async move {
                        started.notify_one();
                        allow.notified().await;
                        Ok(TrafficSample {
                            stamp: VersionStamp {
                                instance_id: "inst-1".to_owned(),
                                epoch: 1,
                                config_revision: rev,
                            },
                            total: Some(Traffic {
                                uplink_bytes: 10,
                                downlink_bytes: 20,
                            }),
                            outbounds: Vec::new(),
                        })
                    },
                ))
            })
        }

        fn complete_traffic_tick(
            &mut self,
            _completed: CompletedTrafficTick,
        ) -> Result<bool, ErrorCode> {
            self.completed_count.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }
    }

    let rt = runtime();
    rt.block_on(async {
        let peer = require(local_peer());
        let auth = Arc::new(LocalAuth::new(peer.clone()));
        let ctx = require(auth.authenticate(TransportEvidence(peer)).await);

        let revision = Arc::new(AtomicUsize::new(1));
        let completed_count = Arc::new(AtomicUsize::new(0));
        let sample_started = Arc::new(Notify::new());
        let allow_finish = Arc::new(Notify::new());

        let gateway = Arc::new(Gateway::new(
            Box::new(DelayedTrafficHost {
                revision: Arc::clone(&revision),
                completed_count: Arc::clone(&completed_count),
                sample_started: Arc::clone(&sample_started),
                allow_finish: Arc::clone(&allow_finish),
            }),
            auth,
        ));

        let gw_tick = Arc::clone(&gateway);
        let tick_task = tokio::spawn(async move { gw_tick.traffic_tick().await });
        sample_started.notified().await;

        // While traffic_tick is suspended in sample(), AppSnapshot must NOT block on gateway lock.
        let started = Instant::now();
        let snap = tokio::time::timeout(
            Duration::from_millis(150),
            gateway.dispatch(ctx, Command::AppSnapshot, request(1, None, json!({}))),
        )
        .await
        .expect("AppSnapshot must not block on in-flight traffic_tick");
        assert_eq!(snap["ok"], true);
        assert!(started.elapsed() < Duration::from_millis(150));

        allow_finish.notify_one();
        require(tick_task.await.unwrap());
        assert_eq!(completed_count.load(Ordering::SeqCst), 1);

        // BlockingTracker drain must gate WriterGuard release until the blocking closure exits.
        let dir = fixture_base().join(format!(".pcryoxy-r4-drain-{}", std::process::id()));
        let paths = HostPaths::new(dir.clone());
        let writer = require(crate::WriterGuard::acquire(&paths));

        let alive = Arc::new(AtomicBool::new(true));
        let alive_worker = Arc::clone(&alive);
        let _blocking_handle = gateway.blocking_tracker().spawn_blocking(move || {
            std::thread::sleep(Duration::from_millis(220));
            alive_worker.store(false, Ordering::SeqCst);
        });

        gateway.cancel_background_work();
        let drain_deadline = Instant::now() + Duration::from_secs(2);

        // While blocking closure is still alive, WriterGuard remains exclusively held.
        assert!(alive.load(Ordering::SeqCst));
        assert!(matches!(
            crate::WriterGuard::acquire(&paths),
            Err(ErrorCode::PermissionDenied)
        ));

        require(gateway.drain_blocking_work(drain_deadline).await);
        assert!(!alive.load(Ordering::SeqCst));
        drop(writer);
        let reacquired = require(crate::WriterGuard::acquire(&paths));
        drop(reacquired);
        let _ = std::fs::remove_dir_all(&dir);
    });
}
