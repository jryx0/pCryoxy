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
const RESYNC_OPEN_MAX_ATTEMPTS: usize = 20;

struct EventTaskHandle {
    intentional_close: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) struct ClientState {
    data_dir: PathBuf,
    client: Arc<DaemonClient>,
    last_stamp: Arc<Mutex<Value>>,
    event_task: tokio::sync::Mutex<Option<EventTaskHandle>>,
    disconnected: Arc<AtomicBool>,
    resync_pending: Arc<AtomicBool>,
    retry_base: Duration,
}

impl ClientState {
    pub(crate) fn connect(data_dir: PathBuf) -> Result<Self, ErrorCode> {
        Self::connect_with_retry_base(data_dir, DEFAULT_RETRY_BASE)
    }

    pub(crate) fn connect_with_retry_base(
        data_dir: PathBuf,
        retry_base: Duration,
    ) -> Result<Self, ErrorCode> {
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
            disconnected: Arc::new(AtomicBool::new(false)),
            resync_pending: Arc::new(AtomicBool::new(false)),
            retry_base,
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
        match self.send_raw(command, request).await {
            Ok(reply) => reply,
            Err(code) => gateway_error(code, self.stamp()),
        }
    }

    async fn send_raw(&self, command: Command, request: Value) -> Result<Value, ErrorCode> {
        let reply = self
            .client
            .send_command(command, request, |prompt| {
                Box::pin(async move { show_confirm_prompt(prompt).await })
            })
            .await?;
        self.record_stamp(&reply);
        Ok(reply)
    }

    pub(crate) async fn dispatch(
        &self,
        app: &AppHandle,
        command: Command,
        request: Value,
    ) -> Value {
        let app_handle = app.clone();
        self.dispatch_with_emitter(command, request, move || {
            let app_handle = app_handle.clone();
            Arc::new(move |event: AppEvent| {
                if let Ok(value) = serde_json::to_value(event) {
                    let _ = app_handle.emit(EVENT_NAME, value);
                }
            })
        })
        .await
    }

    pub(crate) async fn dispatch_with_emitter<F>(
        &self,
        command: Command,
        request: Value,
        make_emitter: F,
    ) -> Value
    where
        F: FnOnce() -> Arc<dyn Fn(AppEvent) + Send + Sync>,
    {
        if command == Command::EventsClose {
            self.stop_event_task().await;
            return self.send(Command::EventsClose, request).await;
        }

        if command == Command::EventsOpen {
            let is_resync = self.resync_pending.load(Ordering::SeqCst);
            let mut backoff = self.retry_base.max(Duration::from_millis(5));
            let opened = if is_resync {
                let mut attempt = 0usize;
                loop {
                    if self.disconnected.load(Ordering::SeqCst) {
                        return gateway_error(ErrorCode::CoreUnavailable, self.stamp());
                    }
                    let reply = self.send_raw(Command::EventsOpen, request.clone()).await;
                    match reply {
                        Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                            let Some(stream_id) = reply
                                .pointer("/value/streamId")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                            else {
                                return gateway_error(ErrorCode::InternalError, self.stamp());
                            };
                            let Some(sequence) = reply
                                .pointer("/value/sequence")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                            else {
                                return gateway_error(ErrorCode::InternalError, self.stamp());
                            };
                            let initial_sequence = sequence.parse::<u64>().unwrap_or(0);
                            match self.client.subscribe_events(&stream_id, &sequence).await {
                                Ok(stream) => {
                                    break Ok((reply, stream, stream_id, initial_sequence));
                                }
                                Err(
                                    code
                                    @ (ErrorCode::CoreUnavailable | ErrorCode::DeadlineUnknown),
                                ) => {
                                    attempt += 1;
                                    if attempt >= RESYNC_OPEN_MAX_ATTEMPTS {
                                        break Err(code);
                                    }
                                }
                                Err(code) => break Err(code),
                            }
                        }
                        Ok(reply) => return reply,
                        Err(code @ (ErrorCode::CoreUnavailable | ErrorCode::DeadlineUnknown)) => {
                            attempt += 1;
                            if attempt >= RESYNC_OPEN_MAX_ATTEMPTS {
                                break Err(code);
                            }
                        }
                        Err(code) => break Err(code),
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(MAX_RETRY_BACKOFF);
                }
            } else {
                let reply = self.send_raw(Command::EventsOpen, request).await;
                match reply {
                    Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                        let Some(stream_id) = reply
                            .pointer("/value/streamId")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        else {
                            return gateway_error(ErrorCode::InternalError, self.stamp());
                        };
                        let Some(sequence) = reply
                            .pointer("/value/sequence")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                        else {
                            return gateway_error(ErrorCode::InternalError, self.stamp());
                        };
                        let initial_sequence = sequence.parse::<u64>().unwrap_or(0);
                        match self.client.subscribe_events(&stream_id, &sequence).await {
                            Ok(stream) => Ok((reply, stream, stream_id, initial_sequence)),
                            Err(code) => Err(code),
                        }
                    }
                    Ok(reply) => return reply,
                    Err(code) => Err(code),
                }
            };

            let (reply, stream, stream_id, initial_sequence) = match opened {
                Ok(parts) => parts,
                Err(code) => return gateway_error(code, self.stamp()),
            };

            self.resync_pending.store(false, Ordering::SeqCst);
            self.stop_event_task().await;
            let intentional_close = Arc::new(AtomicBool::new(false));
            let client = Arc::clone(&self.client);
            let last_stamp = Arc::clone(&self.last_stamp);
            let close_flag = Arc::clone(&intentional_close);
            let resync_pending = Arc::clone(&self.resync_pending);
            let retry_base = self.retry_base;
            let emitter = make_emitter();
            let task = tokio::spawn(async move {
                run_event_pump(
                    EventPumpConfig {
                        client,
                        stream_id,
                        initial_sequence,
                        last_stamp,
                        intentional_close: close_flag,
                        resync_pending,
                        retry_base,
                    },
                    stream,
                    move |event| emitter(event),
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
            return reply;
        }

        self.send(command, request).await
    }

    pub(crate) async fn disconnect(&self) {
        self.disconnected.store(true, Ordering::SeqCst);
        self.resync_pending.store(false, Ordering::SeqCst);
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
    pub(crate) resync_pending: Arc<AtomicBool>,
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
        resync_pending,
        retry_base,
    } = config;
    let mut next_sequence = initial_sequence;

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
        if matches!(event.payload, EventPayload::ResyncRequired) {
            // Confirm daemon reachability before notifying the UI so openEvents()
            // does not immediately fail and detach the frontend listener.
            break;
        }
        emit(event);
    }

    if intentional_close.load(Ordering::SeqCst) {
        return;
    }

    let mut backoff = retry_base.max(Duration::from_millis(5));
    let mut first_probe = true;
    loop {
        if !first_probe {
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(MAX_RETRY_BACKOFF);
        }
        first_probe = false;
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
            resync_pending.store(true, Ordering::SeqCst);
            emit(AppEvent {
                api_version: ApiVersion,
                stream_id: stream_id.clone(),
                sequence: next_sequence.to_string(),
                stamp: stamp_from_mutex(&last_stamp),
                payload: EventPayload::ResyncRequired,
            });
            next_sequence = next_sequence.saturating_add(1);
        }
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
                    resync_pending: Arc::new(AtomicBool::new(false)),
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
                    resync_pending: Arc::new(AtomicBool::new(false)),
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
                    resync_pending: Arc::new(AtomicBool::new(false)),
                    retry_base: Duration::from_millis(30),
                },
                stream,
                move |ev| {
                    let _ = tx.send(ev);
                },
            ));

            // Stop daemon 1 and keep it offline briefly: pump must wait instead of emitting
            // ResyncRequired prematurely while the daemon is unreachable.
            let _ = stop1_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon1).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(
                rx.try_recv().is_err(),
                "must not emit ResyncRequired while daemon is still offline"
            );

            // Restart daemon 2 on same data root -> backoff probe detects recovery and emits ResyncRequired.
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
                        resync_pending: Arc::new(AtomicBool::new(false)),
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

    #[test]
    fn client_state_and_real_frontend_resync_order_survive_offline_delay_and_double_disconnect() {
        let root = TempDataRoot::new("ui-resync");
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

            // Wait until daemon 1 is ready, then construct real ClientState off-thread (connect uses block_on).
            let _ = wait_client(&root.0).await;
            let data_dir = root.0.clone();
            let client_state = Arc::new(
                tokio::task::spawn_blocking(move || {
                    ClientState::connect_with_retry_base(data_dir, Duration::from_millis(25))
                })
                .await
                .unwrap()
                .ok()
                .expect("ClientState::connect"),
            );

            // Mirror ui/src/api/client.ts:168-228 exactly:
            // - subscribed tracks TauriDriver.subscribe / detachEvents()
            // - openEvents() detaches if EventsOpen returns ok != true
            // - ResyncRequired triggers closeEvents() -> openEvents() -> resync_count += 1
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<AppEvent>();
            let make_emitter = || {
                let ev_tx = ev_tx.clone();
                let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                    let _ = ev_tx.send(ev);
                });
                f
            };

            let mut subscribed = true;
            let mut open_count = 0u32;
            let mut close_count = 0u32;
            let mut resync_count = 0u32;
            let mut req_seq = 100u32;

            let open_res = client_state
                .dispatch_with_emitter(Command::EventsOpen, req(req_seq), make_emitter)
                .await;
            req_seq += 1;
            open_count += 1;
            assert_eq!(open_res["ok"], true);
            let mut stream_id = open_res["value"]["streamId"].as_str().unwrap().to_owned();

            // 1. Stop daemon 1 and wait 250ms while completely offline:
            //    ClientState must NOT emit ResyncRequired while offline, so frontend stays subscribed.
            let _ = stop1_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon1).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(ev_rx.try_recv().is_err());
            assert!(subscribed);
            assert_eq!(resync_count, 0);

            // 2. Start daemon 2 -> pump detects recovery and emits ResyncRequired ->
            //    frontend executes closeEvents() -> openEvents() -> succeeds cleanly.
            let (stop2_tx, stop2_rx) = oneshot::channel();
            let paths2 = runtime_host::HostPaths::new(root.0.clone());
            let daemon2 = tokio::spawn(async move {
                daemon_server::service::run_local(paths2, async {
                    let _ = stop2_rx.await;
                })
                .await
            });

            let ev = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("ResyncRequired after daemon 2 starts")
                .expect("event channel open");
            assert!(matches!(ev.payload, EventPayload::ResyncRequired));

            // Frontend triggerResync(): closeEvents() -> openEvents()
            let _ = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": format!("00000000-0000-4000-8000-{req_seq:012x}"),
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id }
                    }),
                    make_emitter,
                )
                .await;
            req_seq += 1;
            close_count += 1;

            let open_res2 = client_state
                .dispatch_with_emitter(Command::EventsOpen, req(req_seq), make_emitter)
                .await;
            req_seq += 1;
            open_count += 1;
            if open_res2.get("ok").and_then(Value::as_bool) != Some(true) {
                subscribed = false;
            } else {
                resync_count += 1;
                stream_id = open_res2["value"]["streamId"].as_str().unwrap().to_owned();
            }
            assert!(subscribed);
            assert_eq!(resync_count, 1);
            assert_eq!(open_count, 2);
            assert_eq!(close_count, 1);

            // 3. Double-disconnect race: daemon drops AFTER ResyncRequired was received and
            //    closeEvents() ran, BEFORE openEvents() runs; daemon 3 comes up 150ms later.
            //    EventsOpen under resync_pending must retry transiently instead of returning ok=false.
            let _ = stop2_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon2).await;

            // Simulate resync_pending=true + closeEvents() while daemon is down:
            client_state.resync_pending.store(true, Ordering::SeqCst);
            let _ = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": format!("00000000-0000-4000-8000-{req_seq:012x}"),
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id }
                    }),
                    make_emitter,
                )
                .await;
            req_seq += 1;
            close_count += 1;

            let paths3 = runtime_host::HostPaths::new(root.0.clone());
            let (stop3_tx, stop3_rx) = oneshot::channel();
            let daemon3 = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                daemon_server::service::run_local(paths3, async {
                    let _ = stop3_rx.await;
                })
                .await
            });

            let open_res3 = tokio::time::timeout(
                Duration::from_secs(5),
                client_state.dispatch_with_emitter(Command::EventsOpen, req(req_seq), make_emitter),
            )
            .await
            .expect("EventsOpen completes once daemon 3 is up");
            open_count += 1;
            if open_res3.get("ok").and_then(Value::as_bool) != Some(true) {
                subscribed = false;
            } else {
                resync_count += 1;
            }
            assert!(subscribed);
            assert_eq!(resync_count, 2);
            assert_eq!(open_count, 3);
            assert_eq!(close_count, 2);

            // 4. Intentional disconnect emits zero spurious ResyncRequired events.
            while ev_rx.try_recv().is_ok() {}
            client_state.disconnect().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(ev_rx.try_recv().is_err());

            let _ = stop3_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon3).await;
        });
    }
}
