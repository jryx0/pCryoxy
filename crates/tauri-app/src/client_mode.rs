use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use daemon_server::gateway::{error as gateway_error, unknown_stamp};
use daemon_server::ipc::client::{ClientConfirmPrompt, DaemonClient, DaemonEventStream};
use plugin_sdk::public_dto::{
    ApiVersion, AppEvent, Command, ConfirmationRequest, EVENT_NAME, ErrorCode, EventPayload, Stamp,
};
use runtime_host::{ConfirmationBackend, ConfirmationPrompt, WindowsMessageBoxConfirmation};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};

const DEFAULT_RETRY_BASE: Duration = Duration::from_millis(250);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);

struct EventTaskHandle {
    intentional_close: Arc<AtomicBool>,
    task: tauri::async_runtime::JoinHandle<()>,
}

pub(crate) struct ClientState {
    data_dir: PathBuf,
    client: Arc<DaemonClient>,
    last_stamp: Arc<Mutex<Value>>,
    event_task: tokio::sync::Mutex<Option<EventTaskHandle>>,
}

impl ClientState {
    pub(crate) fn connect(data_dir: PathBuf) -> Result<Self, ErrorCode> {
        let client = Arc::new(DaemonClient::for_data_root(&data_dir)?);
        let snapshot_req = json!({
            "apiVersion": 1,
            "requestId": "70637279-6f78-4000-8000-ffffffffffff",
            "expectedRevision": null,
            "payload": {}
        });
        let reply = tauri::async_runtime::block_on(client.send_command(
            Command::AppSnapshot,
            snapshot_req,
            |_| Box::pin(async { false }),
        ))?;
        if reply.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(ErrorCode::CoreUnavailable);
        }
        let stamp = reply.get("stamp").cloned().unwrap_or(Value::Null);
        Ok(Self {
            data_dir,
            client,
            last_stamp: Arc::new(Mutex::new(stamp)),
            event_task: tokio::sync::Mutex::new(None),
        })
    }

    pub(crate) fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub(crate) fn stamp(&self) -> Stamp {
        stamp_from_mutex(&self.last_stamp)
    }

    fn record_stamp(&self, reply: &Value) {
        record_stamp_value(&self.last_stamp, reply);
    }

    async fn stop_event_task(&self) {
        if let Some(handle) = self.event_task.lock().await.take() {
            handle.intentional_close.store(true, Ordering::SeqCst);
            handle.task.abort();
        }
    }

    async fn send(&self, command: Command, request: Value) -> Value {
        match self
            .client
            .send_command(command, request, |prompt| {
                Box::pin(async move { show_confirm_prompt(prompt).await })
            })
            .await
        {
            Ok(reply) => {
                self.record_stamp(&reply);
                reply
            }
            Err(code) => gateway_error(code, self.stamp()),
        }
    }

    pub(crate) async fn dispatch(
        &self,
        app: &AppHandle,
        command: Command,
        request: Value,
    ) -> Value {
        if command == Command::EventsClose {
            self.stop_event_task().await;
            return self.send(Command::EventsClose, request).await;
        }

        if command == Command::EventsOpen {
            let reply = self.send(Command::EventsOpen, request).await;
            if reply.get("ok").and_then(Value::as_bool) == Some(true) {
                let Some(stream_id) = reply.pointer("/value/streamId").and_then(Value::as_str)
                else {
                    return gateway_error(ErrorCode::InternalError, self.stamp());
                };
                let Some(sequence) = reply.pointer("/value/sequence").and_then(Value::as_str)
                else {
                    return gateway_error(ErrorCode::InternalError, self.stamp());
                };
                let initial_sequence = sequence.parse::<u64>().unwrap_or(0);
                match self.client.subscribe_events(stream_id, sequence).await {
                    Ok(stream) => {
                        self.stop_event_task().await;
                        let intentional_close = Arc::new(AtomicBool::new(false));
                        let app_handle = app.clone();
                        let client = Arc::clone(&self.client);
                        let stream_id = stream_id.to_owned();
                        let last_stamp = Arc::clone(&self.last_stamp);
                        let close_flag = Arc::clone(&intentional_close);
                        let task = tauri::async_runtime::spawn(async move {
                            run_event_pump(
                                EventPumpConfig {
                                    client,
                                    stream_id,
                                    initial_sequence,
                                    last_stamp,
                                    intentional_close: close_flag,
                                    retry_base: DEFAULT_RETRY_BASE,
                                },
                                stream,
                                move |event| {
                                    if let Ok(value) = serde_json::to_value(event) {
                                        let _ = app_handle.emit(EVENT_NAME, value);
                                    }
                                },
                            )
                            .await;
                        });
                        let mut guard = self.event_task.lock().await;
                        if let Some(previous) = guard.replace(EventTaskHandle {
                            intentional_close,
                            task,
                        }) {
                            previous.intentional_close.store(true, Ordering::SeqCst);
                            previous.task.abort();
                        }
                    }
                    Err(code) => return gateway_error(code, self.stamp()),
                }
            }
            return reply;
        }

        self.send(command, request).await
    }

    pub(crate) async fn disconnect(&self) {
        self.stop_event_task().await;
        self.client.disconnect().await;
    }
}

fn stamp_from_mutex(last_stamp: &Mutex<Value>) -> Stamp {
    last_stamp
        .lock()
        .ok()
        .and_then(|guard| serde_json::from_value::<Stamp>(guard.clone()).ok())
        .unwrap_or_else(unknown_stamp)
}

fn record_stamp_value(last_stamp: &Mutex<Value>, reply: &Value) {
    if let Some(stamp) = reply.get("stamp")
        && serde_json::from_value::<Stamp>(stamp.clone()).is_ok()
        && let Ok(mut guard) = last_stamp.lock()
    {
        *guard = stamp.clone();
    }
}

pub(crate) struct EventPumpConfig {
    pub(crate) client: Arc<DaemonClient>,
    pub(crate) stream_id: String,
    pub(crate) initial_sequence: u64,
    pub(crate) last_stamp: Arc<Mutex<Value>>,
    pub(crate) intentional_close: Arc<AtomicBool>,
    pub(crate) retry_base: Duration,
}

pub(crate) async fn run_event_pump<F>(
    config: EventPumpConfig,
    mut stream: DaemonEventStream,
    emit: F,
) where
    F: Fn(AppEvent) + Send + Sync + 'static,
{
    let EventPumpConfig {
        client,
        stream_id,
        initial_sequence,
        last_stamp,
        intentional_close,
        retry_base,
    } = config;
    let mut next_sequence = initial_sequence;
    let mut saw_server_resync = false;

    while let Ok(Some(event)) = stream.next_event().await {
        if intentional_close.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(seq) = event.sequence.as_str().parse::<u64>() {
            next_sequence = seq.saturating_add(1);
        }
        if let Ok(stamp_val) = serde_json::to_value(&event.stamp)
            && let Ok(mut guard) = last_stamp.lock()
        {
            *guard = stamp_val;
        }
        let is_resync = matches!(event.payload, EventPayload::ResyncRequired);
        emit(event);
        if is_resync {
            saw_server_resync = true;
            break;
        }
    }

    if intentional_close.load(Ordering::SeqCst) {
        return;
    }

    if !saw_server_resync {
        emit(AppEvent {
            api_version: ApiVersion,
            stream_id: stream_id.clone(),
            sequence: next_sequence.to_string(),
            stamp: stamp_from_mutex(&last_stamp),
            payload: EventPayload::ResyncRequired,
        });
        next_sequence = next_sequence.saturating_add(1);
    }

    let mut backoff = retry_base.max(Duration::from_millis(5));
    loop {
        tokio::time::sleep(backoff).await;
        if intentional_close.load(Ordering::SeqCst) {
            return;
        }
        let probe_req = json!({
            "apiVersion": 1,
            "requestId": "70637279-6f78-4000-8000-fffffffffffe",
            "expectedRevision": null,
            "payload": {}
        });
        if let Ok(reply) = client
            .send_command(Command::AppSnapshot, probe_req, |_| {
                Box::pin(async { false })
            })
            .await
            && reply.get("ok").and_then(Value::as_bool) == Some(true)
        {
            if intentional_close.load(Ordering::SeqCst) {
                return;
            }
            record_stamp_value(&last_stamp, &reply);
            emit(AppEvent {
                api_version: ApiVersion,
                stream_id: stream_id.clone(),
                sequence: next_sequence.to_string(),
                stamp: stamp_from_mutex(&last_stamp),
                payload: EventPayload::ResyncRequired,
            });
            next_sequence = next_sequence.saturating_add(1);
        }
        backoff = backoff.saturating_mul(2).min(MAX_RETRY_BACKOFF);
    }
}

async fn show_confirm_prompt(prompt: ClientConfirmPrompt) -> bool {
    tokio::task::spawn_blocking(move || {
        WindowsMessageBoxConfirmation.confirm(ConfirmationPrompt {
            request: ConfirmationRequest::ImportBackup,
            title: prompt.title,
            summary: prompt.summary,
            targets: prompt.targets,
            config_revision: prompt.config_revision.parse::<u64>().unwrap_or(0),
        })
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_server::service::run_local_with_session_ttl;
    use std::process::Command as ProcessCommand;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::{mpsc, oneshot};

    struct TempDataRoot(PathBuf);

    impl TempDataRoot {
        fn new(label: &str) -> Self {
            let local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = PathBuf::from(local).join(format!(
                ".pcryoxy-app-r3-{label}-{}-{nanos}",
                std::process::id()
            ));
            Self(path)
        }
    }

    impl Drop for TempDataRoot {
        fn drop(&mut self) {
            let key_id = self.0.join("vault").join("key-id");
            if let Ok(marker) = std::fs::read(key_id)
                && marker.len() == 16
            {
                let id: String = marker.iter().map(|byte| format!("{byte:02x}")).collect();
                let _ = ProcessCommand::new("cmdkey")
                    .arg(format!("/delete:pCryoxy/v1/{id}/master"))
                    .output();
            }
            if self.0.exists() {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn req(id: u32) -> Value {
        json!({
            "apiVersion": 1,
            "requestId": format!("00000000-0000-4000-8000-{id:012x}"),
            "expectedRevision": null,
            "payload": {}
        })
    }

    async fn wait_client(data_root: &Path) -> Arc<DaemonClient> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(client) = DaemonClient::for_data_root(data_root)
                && let Ok(reply) = client
                    .send_command(Command::AppSnapshot, req(9001), |_| {
                        Box::pin(async { false })
                    })
                    .await
                && reply.get("ok").and_then(Value::as_bool) == Some(true)
            {
                return Arc::new(client);
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn event_pump_recovers_from_short_ttl_expiry_and_suppresses_resync_on_intentional_close() {
        let root = TempDataRoot::new("ttl");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (stop_tx, stop_rx) = oneshot::channel();
            let paths = runtime_host::HostPaths::new(root.0.clone());
            let daemon = tokio::spawn(async move {
                run_local_with_session_ttl(paths, Duration::from_millis(120), async {
                    let _ = stop_rx.await;
                })
                .await
            });

            let client = wait_client(&root.0).await;

            // Open event stream and start pump.
            let opened = client
                .send_command(Command::EventsOpen, req(1), |_| Box::pin(async { false }))
                .await
                .ok()
                .expect("EventsOpen");
            assert_eq!(opened["ok"], true);
            let stream_id = opened["value"]["streamId"].as_str().unwrap().to_owned();
            let sequence = opened["value"]["sequence"].as_str().unwrap().to_owned();
            let initial_seq = sequence.parse::<u64>().unwrap();
            let stream = client
                .subscribe_events(&stream_id, &sequence)
                .await
                .ok()
                .expect("subscribe");

            let (tx, mut rx) = mpsc::unbounded_channel::<AppEvent>();
            let intentional = Arc::new(AtomicBool::new(false));
            let last_stamp = Arc::new(Mutex::new(json!({})));
            let pump = tokio::spawn(run_event_pump(
                EventPumpConfig {
                    client: Arc::clone(&client),
                    stream_id: stream_id.clone(),
                    initial_sequence: initial_seq,
                    last_stamp: Arc::clone(&last_stamp),
                    intentional_close: Arc::clone(&intentional),
                    retry_base: Duration::from_millis(20),
                },
                stream,
                move |ev| {
                    let _ = tx.send(ev);
                },
            ));

            // Short TTL (120ms) expires -> daemon closes stream -> pump must emit ResyncRequired.
            let resync = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("expected ResyncRequired after TTL expiry")
                .expect("event channel open");
            assert!(matches!(resync.payload, EventPayload::ResyncRequired));

            // Simulate UI triggerResync(): intentional close old pump, re-open EventsOpen + subscribe.
            intentional.store(true, Ordering::SeqCst);
            pump.abort();
            let _ = pump.await;
            let _ = client
                .send_command(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000002",
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id }
                    }),
                    |_| Box::pin(async { false }),
                )
                .await;

            let reopened = client
                .send_command(Command::EventsOpen, req(3), |_| Box::pin(async { false }))
                .await
                .ok()
                .expect("reopen EventsOpen");
            assert_eq!(reopened["ok"], true);
            let stream_id2 = reopened["value"]["streamId"].as_str().unwrap().to_owned();
            let seq2 = reopened["value"]["sequence"].as_str().unwrap().to_owned();
            let stream2 = client
                .subscribe_events(&stream_id2, &seq2)
                .await
                .ok()
                .expect("resubscribe");

            // Intentional close before EOF must emit ZERO ResyncRequired events.
            let (tx2, mut rx2) = mpsc::unbounded_channel::<AppEvent>();
            let intentional2 = Arc::new(AtomicBool::new(false));
            let pump2 = tokio::spawn(run_event_pump(
                EventPumpConfig {
                    client: Arc::clone(&client),
                    stream_id: stream_id2.clone(),
                    initial_sequence: seq2.parse::<u64>().unwrap(),
                    last_stamp: Arc::clone(&last_stamp),
                    intentional_close: Arc::clone(&intentional2),
                    retry_base: Duration::from_millis(20),
                },
                stream2,
                move |ev| {
                    let _ = tx2.send(ev);
                },
            ));

            intentional2.store(true, Ordering::SeqCst);
            let _ = client
                .send_command(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000004",
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id2 }
                    }),
                    |_| Box::pin(async { false }),
                )
                .await;
            tokio::time::timeout(Duration::from_secs(2), pump2)
                .await
                .expect("pump2 exits cleanly on intentional close")
                .unwrap();
            assert!(
                rx2.try_recv().is_err(),
                "intentional close must emit zero ResyncRequired events"
            );

            client.disconnect().await;
            let _ = stop_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon).await;
        });
    }

    #[test]
    fn event_pump_recovers_across_daemon_restart_and_repeated_open_close_cycles() {
        let root = TempDataRoot::new("restart");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (stop1_tx, stop1_rx) = oneshot::channel();
            let paths1 = runtime_host::HostPaths::new(root.0.clone());
            let daemon1 = tokio::spawn(async move {
                daemon_server::service::run_local(paths1, async {
                    let _ = stop1_rx.await;
                })
                .await
            });

            let client = wait_client(&root.0).await;
            let opened = client
                .send_command(Command::EventsOpen, req(10), |_| Box::pin(async { false }))
                .await
                .ok()
                .expect("EventsOpen");
            let stream_id = opened["value"]["streamId"].as_str().unwrap().to_owned();
            let seq = opened["value"]["sequence"].as_str().unwrap().to_owned();
            let stream = client
                .subscribe_events(&stream_id, &seq)
                .await
                .ok()
                .expect("subscribe");

            let (tx, mut rx) = mpsc::unbounded_channel::<AppEvent>();
            let intentional = Arc::new(AtomicBool::new(false));
            let last_stamp = Arc::new(Mutex::new(json!({})));
            let pump = tokio::spawn(run_event_pump(
                EventPumpConfig {
                    client: Arc::clone(&client),
                    stream_id,
                    initial_sequence: seq.parse::<u64>().unwrap(),
                    last_stamp: Arc::clone(&last_stamp),
                    intentional_close: Arc::clone(&intentional),
                    retry_base: Duration::from_millis(30),
                },
                stream,
                move |ev| {
                    let _ = tx.send(ev);
                },
            ));

            // Stop daemon 1 -> EOF must emit ResyncRequired.
            let _ = stop1_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon1).await;
            let first_resync = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("ResyncRequired on daemon stop")
                .expect("event channel open");
            assert!(matches!(first_resync.payload, EventPayload::ResyncRequired));

            // Restart daemon 2 on same data root -> backoff probe detects recovery and re-emits ResyncRequired.
            let (stop2_tx, stop2_rx) = oneshot::channel();
            let paths2 = runtime_host::HostPaths::new(root.0.clone());
            let daemon2 = tokio::spawn(async move {
                daemon_server::service::run_local(paths2, async {
                    let _ = stop2_rx.await;
                })
                .await
            });
            let second_resync = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("ResyncRequired after daemon restart")
                .expect("event channel open");
            assert!(matches!(
                second_resync.payload,
                EventPayload::ResyncRequired
            ));

            intentional.store(true, Ordering::SeqCst);
            pump.abort();
            let _ = pump.await;

            // Repeated open/close cycles must emit zero spurious ResyncRequired events.
            for idx in 0..3u32 {
                let open = client
                    .send_command(Command::EventsOpen, req(20 + idx * 2), |_| {
                        Box::pin(async { false })
                    })
                    .await
                    .ok()
                    .expect("cycle open");
                let sid = open["value"]["streamId"].as_str().unwrap().to_owned();
                let sq = open["value"]["sequence"].as_str().unwrap().to_owned();
                let st = client
                    .subscribe_events(&sid, &sq)
                    .await
                    .ok()
                    .expect("cycle sub");
                let (cyc_tx, mut cyc_rx) = mpsc::unbounded_channel::<AppEvent>();
                let cyc_close = Arc::new(AtomicBool::new(false));
                let cyc_pump = tokio::spawn(run_event_pump(
                    EventPumpConfig {
                        client: Arc::clone(&client),
                        stream_id: sid.clone(),
                        initial_sequence: sq.parse::<u64>().unwrap(),
                        last_stamp: Arc::clone(&last_stamp),
                        intentional_close: Arc::clone(&cyc_close),
                        retry_base: Duration::from_millis(20),
                    },
                    st,
                    move |ev| {
                        let _ = cyc_tx.send(ev);
                    },
                ));
                cyc_close.store(true, Ordering::SeqCst);
                cyc_pump.abort();
                let _ = cyc_pump.await;
                let _ = client
                    .send_command(
                        Command::EventsClose,
                        json!({
                            "apiVersion": 1,
                            "requestId": format!("00000000-0000-4000-8000-{:012x}", 30 + idx),
                            "expectedRevision": null,
                            "payload": { "streamId": sid }
                        }),
                        |_| Box::pin(async { false }),
                    )
                    .await;
                assert!(cyc_rx.try_recv().is_err());
            }

            client.disconnect().await;
            let _ = stop2_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon2).await;
        });
    }
}
