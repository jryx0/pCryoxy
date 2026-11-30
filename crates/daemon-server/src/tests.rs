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
