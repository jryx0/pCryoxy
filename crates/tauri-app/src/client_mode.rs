use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    task: tokio::task::JoinHandle<()>,
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct ClientState {
    data_dir: PathBuf,
    client: Arc<DaemonClient>,
    last_stamp: Arc<Mutex<Value>>,
    event_task: tokio::sync::Mutex<Option<EventTaskHandle>>,
    disconnected: Arc<AtomicBool>,
    resync_pending: Arc<AtomicBool>,
    open_generation: Arc<AtomicU64>,
    resync_open_in_flight: Arc<AtomicUsize>,
    resync_open_attempts: Arc<AtomicUsize>,
    cancel_notify: Arc<tokio::sync::Notify>,
    retry_base: Duration,
    max_retry_backoff: Duration,
}

impl ClientState {
    pub(crate) fn connect(data_dir: PathBuf) -> Result<Self, ErrorCode> {
        Self::connect_with_backoff(data_dir, DEFAULT_RETRY_BASE, MAX_RETRY_BACKOFF)
    }

    #[cfg(test)]
    pub(crate) fn connect_with_retry_base(
        data_dir: PathBuf,
        retry_base: Duration,
    ) -> Result<Self, ErrorCode> {
        Self::connect_with_backoff(data_dir, retry_base, MAX_RETRY_BACKOFF)
    }

    pub(crate) fn connect_with_backoff(
        data_dir: PathBuf,
        retry_base: Duration,
        max_retry_backoff: Duration,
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
            open_generation: Arc::new(AtomicU64::new(0)),
            resync_open_in_flight: Arc::new(AtomicUsize::new(0)),
            resync_open_attempts: Arc::new(AtomicUsize::new(0)),
            cancel_notify: Arc::new(tokio::sync::Notify::new()),
            retry_base,
            max_retry_backoff,
        })
    }

    #[cfg(test)]
    pub(crate) fn resync_open_attempts(&self) -> usize {
        self.resync_open_attempts.load(Ordering::SeqCst)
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

    fn stop_event_task_locked(slot: &mut Option<EventTaskHandle>) {
        if let Some(handle) = slot.take() {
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
            {
                let mut guard = self.event_task.lock().await;
                if self.resync_open_in_flight.load(Ordering::SeqCst) > 0 {
                    self.resync_pending.store(false, Ordering::SeqCst);
                }
                self.open_generation.fetch_add(1, Ordering::SeqCst);
                self.cancel_notify.notify_waiters();
                Self::stop_event_task_locked(&mut guard);
            }
            return self.send(Command::EventsClose, request).await;
        }

        if command == Command::EventsOpen {
            let my_gen = self.open_generation.fetch_add(1, Ordering::SeqCst) + 1;
            self.cancel_notify.notify_waiters();
            let is_resync = self.resync_pending.load(Ordering::SeqCst);
            let max_backoff = self.max_retry_backoff.max(Duration::from_millis(5));
            let mut backoff = self
                .retry_base
                .max(Duration::from_millis(5))
                .min(max_backoff);
            let opened = if is_resync {
                self.resync_open_in_flight.fetch_add(1, Ordering::SeqCst);
                let _in_flight = InFlightGuard(Arc::clone(&self.resync_open_in_flight));
                loop {
                    if self.disconnected.load(Ordering::SeqCst)
                        || self.open_generation.load(Ordering::SeqCst) != my_gen
                    {
                        break Err(ErrorCode::CoreUnavailable);
                    }
                    let reply = self.send_raw(Command::EventsOpen, request.clone()).await;
                    match reply {
                        Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                            let Ok((stream_id, sequence, initial_sequence)) =
                                extract_stream_info(&reply)
                            else {
                                return gateway_error(ErrorCode::InternalError, self.stamp());
                            };
                            match self.client.subscribe_events(&stream_id, &sequence).await {
                                Ok(stream) => {
                                    break Ok((reply, stream, stream_id, initial_sequence));
                                }
                                Err(ErrorCode::CoreUnavailable | ErrorCode::DeadlineUnknown) => {
                                    self.resync_open_attempts.fetch_add(1, Ordering::SeqCst);
                                }
                                Err(code) => break Err(code),
                            }
                        }
                        Ok(reply) => return reply,
                        Err(ErrorCode::CoreUnavailable | ErrorCode::DeadlineUnknown) => {
                            self.resync_open_attempts.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(code) => break Err(code),
                    }
                    let notified = self.cancel_notify.notified();
                    if self.disconnected.load(Ordering::SeqCst)
                        || self.open_generation.load(Ordering::SeqCst) != my_gen
                    {
                        break Err(ErrorCode::CoreUnavailable);
                    }
                    let _ = tokio::time::timeout(backoff, notified).await;
                    backoff = backoff.saturating_mul(2).min(max_backoff);
                }
            } else {
                let reply = self.send_raw(Command::EventsOpen, request).await;
                match reply {
                    Ok(reply) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                        let Ok((stream_id, sequence, initial_sequence)) =
                            extract_stream_info(&reply)
                        else {
                            return gateway_error(ErrorCode::InternalError, self.stamp());
                        };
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

            if self.disconnected.load(Ordering::SeqCst)
                || self.open_generation.load(Ordering::SeqCst) != my_gen
            {
                return gateway_error(ErrorCode::CoreUnavailable, self.stamp());
            }

            let emitter = make_emitter();
            let mut guard = self.event_task.lock().await;
            if self.disconnected.load(Ordering::SeqCst)
                || self.open_generation.load(Ordering::SeqCst) != my_gen
            {
                drop(stream);
                return gateway_error(ErrorCode::CoreUnavailable, self.stamp());
            }
            self.resync_pending.store(false, Ordering::SeqCst);
            Self::stop_event_task_locked(&mut guard);
            let intentional_close = Arc::new(AtomicBool::new(false));
            let client = Arc::clone(&self.client);
            let last_stamp = Arc::clone(&self.last_stamp);
            let close_flag = Arc::clone(&intentional_close);
            let resync_pending = Arc::clone(&self.resync_pending);
            let retry_base = self.retry_base;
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
                        max_retry_backoff: max_backoff,
                    },
                    stream,
                    move |event| emitter(event),
                )
                .await;
            });
            *guard = Some(EventTaskHandle {
                intentional_close,
                task,
            });
            drop(guard);
            return reply;
        }

        self.send(command, request).await
    }

    pub(crate) async fn disconnect(&self) {
        {
            let mut guard = self.event_task.lock().await;
            self.disconnected.store(true, Ordering::SeqCst);
            self.resync_pending.store(false, Ordering::SeqCst);
            self.open_generation.fetch_add(1, Ordering::SeqCst);
            self.cancel_notify.notify_waiters();
            Self::stop_event_task_locked(&mut guard);
        }
        self.client.disconnect().await;
    }
}

fn extract_stream_info(reply: &Value) -> Result<(String, String, u64), ErrorCode> {
    let stream_id = reply
        .pointer("/value/streamId")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ErrorCode::InternalError)?;
    let sequence = reply
        .pointer("/value/sequence")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(ErrorCode::InternalError)?;
    let initial_sequence = sequence.parse::<u64>().unwrap_or(0);
    Ok((stream_id, sequence, initial_sequence))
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
    pub(crate) max_retry_backoff: Duration,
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
        max_retry_backoff,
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

    let max_backoff = max_retry_backoff.max(Duration::from_millis(5));
    let mut backoff = retry_base.max(Duration::from_millis(5)).min(max_backoff);
    let mut first_probe = true;
    loop {
        if !first_probe {
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(max_backoff);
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
                    max_retry_backoff: MAX_RETRY_BACKOFF,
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
                    max_retry_backoff: MAX_RETRY_BACKOFF,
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
                    max_retry_backoff: MAX_RETRY_BACKOFF,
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
                        max_retry_backoff: MAX_RETRY_BACKOFF,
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

    #[test]
    fn resync_open_survives_more_than_twenty_failed_retries_and_recovers_automatically() {
        let root = TempDataRoot::new("exhaust");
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

            let _ = wait_client(&root.0).await;
            let data_dir = root.0.clone();
            let client_state = Arc::new(
                tokio::task::spawn_blocking(move || {
                    ClientState::connect_with_backoff(
                        data_dir,
                        Duration::from_millis(5),
                        Duration::from_millis(10),
                    )
                })
                .await
                .unwrap()
                .ok()
                .expect("ClientState::connect_with_backoff"),
            );

            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<AppEvent>();
            let make_emitter = || {
                let ev_tx = ev_tx.clone();
                let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                    let _ = ev_tx.send(ev);
                });
                f
            };

            let mut subscribed = true;
            let mut resync_count = 0u32;

            let open_res = client_state
                .dispatch_with_emitter(Command::EventsOpen, req(200), make_emitter)
                .await;
            assert_eq!(open_res["ok"], true);
            let stream_id = open_res["value"]["streamId"].as_str().unwrap().to_owned();

            // 1. Stop daemon 1 -> start daemon 2 -> wait for first ResyncRequired.
            let _ = stop1_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon1).await;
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
                .expect("first ResyncRequired")
                .expect("event channel open");
            assert!(matches!(ev.payload, EventPayload::ResyncRequired));

            // 2. Stop daemon 2 BEFORE UI runs close -> open (exhausts >20 retries).
            let _ = stop2_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon2).await;

            let _ = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000201",
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id }
                    }),
                    make_emitter,
                )
                .await;

            let cs = Arc::clone(&client_state);
            let ev_tx_reopen = ev_tx.clone();
            let reopen_task = tokio::spawn(async move {
                cs.dispatch_with_emitter(Command::EventsOpen, req(202), move || {
                    let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                        let _ = ev_tx_reopen.send(ev);
                    });
                    f
                })
                .await
            });

            // Keep daemon offline until attempts strictly exceed the old 20-attempt cap.
            let wait_start = tokio::time::Instant::now();
            while client_state.resync_open_attempts() < 25 {
                assert!(
                    wait_start.elapsed() < Duration::from_secs(5),
                    "expected >20 resync_open_attempts"
                );
                assert!(!reopen_task.is_finished(), "must not fail and detach UI");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(subscribed);

            // 3. Start daemon 3 -> in-flight EventsOpen must recover automatically.
            let (stop3_tx, stop3_rx) = oneshot::channel();
            let paths3 = runtime_host::HostPaths::new(root.0.clone());
            let daemon3 = tokio::spawn(async move {
                daemon_server::service::run_local(paths3, async {
                    let _ = stop3_rx.await;
                })
                .await
            });

            let open_res2 = tokio::time::timeout(Duration::from_secs(5), reopen_task)
                .await
                .expect("reopen finishes automatically after daemon 3 recovers")
                .unwrap();
            if open_res2.get("ok").and_then(Value::as_bool) != Some(true) {
                subscribed = false;
            } else {
                resync_count += 1;
            }
            assert!(subscribed);
            assert_eq!(resync_count, 1);
            let stream_id2 = open_res2["value"]["streamId"].as_str().unwrap().to_owned();

            // 4. Verify the newly installed pump also recovers on a subsequent restart.
            while ev_rx.try_recv().is_ok() {}
            let _ = stop3_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon3).await;
            let (stop4_tx, stop4_rx) = oneshot::channel();
            let paths4 = runtime_host::HostPaths::new(root.0.clone());
            let daemon4 = tokio::spawn(async move {
                daemon_server::service::run_local(paths4, async {
                    let _ = stop4_rx.await;
                })
                .await
            });
            let ev2 = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
                .await
                .expect("second ResyncRequired on daemon 4")
                .expect("event channel open");
            assert!(matches!(ev2.payload, EventPayload::ResyncRequired));
            let _ = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000203",
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id2 }
                    }),
                    make_emitter,
                )
                .await;
            let open_res3 = client_state
                .dispatch_with_emitter(Command::EventsOpen, req(204), make_emitter)
                .await;
            assert_eq!(open_res3["ok"], true);
            resync_count += 1;
            assert_eq!(resync_count, 2);

            client_state.disconnect().await;
            let _ = stop4_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon4).await;
        });
    }

    #[test]
    fn in_flight_resync_open_cancels_cleanly_on_close_supersede_and_disconnect() {
        let root = TempDataRoot::new("cancel");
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
            let _ = wait_client(&root.0).await;
            let data_dir = root.0.clone();
            let client_state = Arc::new(
                tokio::task::spawn_blocking(move || {
                    ClientState::connect_with_backoff(
                        data_dir,
                        Duration::from_millis(10),
                        Duration::from_millis(20),
                    )
                })
                .await
                .unwrap()
                .ok()
                .expect("ClientState::connect_with_backoff"),
            );

            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<AppEvent>();
            let make_emitter = || {
                let ev_tx = ev_tx.clone();
                let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                    let _ = ev_tx.send(ev);
                });
                f
            };

            let _ = stop1_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon1).await;

            // A. Explicit EventsClose cancels an in-flight resync EventsOpen immediately.
            client_state.resync_pending.store(true, Ordering::SeqCst);
            let cs_a = Arc::clone(&client_state);
            let ev_tx_a = ev_tx.clone();
            let task_a = tokio::spawn(async move {
                cs_a.dispatch_with_emitter(Command::EventsOpen, req(300), move || {
                    let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                        let _ = ev_tx_a.send(ev);
                    });
                    f
                })
                .await
            });
            while client_state.resync_open_attempts() < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000301",
                        "expectedRevision": null,
                        "payload": { "streamId": "00000000-0000-4000-8000-000000000000" }
                    }),
                    make_emitter,
                )
                .await;
            let res_a = tokio::time::timeout(Duration::from_millis(500), task_a)
                .await
                .expect("EventsClose cancels in-flight EventsOpen")
                .unwrap();
            assert_eq!(res_a["error"]["code"], "core_unavailable");
            assert!(!client_state.resync_pending.load(Ordering::SeqCst));

            // B. Concurrent EventsOpen supersedes old wait without leaving orphan tasks.
            client_state.resync_pending.store(true, Ordering::SeqCst);
            let before_b = client_state.resync_open_attempts();
            let cs_b1 = Arc::clone(&client_state);
            let ev_tx_b1 = ev_tx.clone();
            let task_b1 = tokio::spawn(async move {
                cs_b1
                    .dispatch_with_emitter(Command::EventsOpen, req(302), move || {
                        let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                            let _ = ev_tx_b1.send(ev);
                        });
                        f
                    })
                    .await
            });
            while client_state.resync_open_attempts() < before_b + 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let cs_b2 = Arc::clone(&client_state);
            let ev_tx_b2 = ev_tx.clone();
            let task_b2 = tokio::spawn(async move {
                cs_b2
                    .dispatch_with_emitter(Command::EventsOpen, req(303), move || {
                        let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                            let _ = ev_tx_b2.send(ev);
                        });
                        f
                    })
                    .await
            });
            let res_b1 = tokio::time::timeout(Duration::from_millis(500), task_b1)
                .await
                .expect("superseding EventsOpen cancels old wait")
                .unwrap();
            assert_eq!(res_b1["error"]["code"], "core_unavailable");

            // C. disconnect() cancels remaining in-flight EventsOpen and leaves zero events.
            client_state.disconnect().await;
            let res_b2 = tokio::time::timeout(Duration::from_millis(500), task_b2)
                .await
                .expect("disconnect cancels in-flight EventsOpen")
                .unwrap();
            assert_eq!(res_b2["error"]["code"], "core_unavailable");
            assert!(ev_rx.try_recv().is_err());
        });
    }

    #[test]
    fn events_close_during_install_window_prevents_stale_pump() {
        let root = TempDataRoot::new("install_race");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (stop_tx, stop_rx) = oneshot::channel();
            let paths = runtime_host::HostPaths::new(root.0.clone());
            let daemon = tokio::spawn(async move {
                daemon_server::service::run_local(paths, async {
                    let _ = stop_rx.await;
                })
                .await
            });
            let _ = wait_client(&root.0).await;
            let data_dir = root.0.clone();
            let client_state = Arc::new(
                tokio::task::spawn_blocking(move || {
                    ClientState::connect_with_backoff(
                        data_dir,
                        Duration::from_millis(10),
                        Duration::from_millis(20),
                    )
                })
                .await
                .unwrap()
                .ok()
                .expect("ClientState::connect_with_backoff"),
            );

            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<AppEvent>();
            let ev_tx1 = ev_tx.clone();
            let open1_res = client_state
                .dispatch_with_emitter(Command::EventsOpen, req(400), move || {
                    let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                        let _ = ev_tx1.send(ev);
                    });
                    f
                })
                .await;
            assert_eq!(open1_res["ok"], true);
            let stream_id1 = open1_res["value"]["streamId"]
                .as_str()
                .expect("streamId1")
                .to_owned();

            let entered_barrier = Arc::new(std::sync::Barrier::new(2));
            let release_barrier = Arc::new(std::sync::Barrier::new(2));
            let cs2 = Arc::clone(&client_state);
            let entered2 = Arc::clone(&entered_barrier);
            let release2 = Arc::clone(&release_barrier);
            let ev_tx2 = ev_tx.clone();
            let open2_task = tokio::spawn(async move {
                cs2.dispatch_with_emitter(Command::EventsOpen, req(401), move || {
                    entered2.wait();
                    release2.wait();
                    let f: Arc<dyn Fn(AppEvent) + Send + Sync> = Arc::new(move |ev| {
                        let _ = ev_tx2.send(ev);
                    });
                    f
                })
                .await
            });

            // Wait until open2 passes the pre-check and is paused inside make_emitter().
            let entered_wait = tokio::task::spawn_blocking(move || {
                entered_barrier.wait();
            });
            entered_wait.await.unwrap();

            // Interleave EventsClose and let it complete before releasing open2.
            let close_res = client_state
                .dispatch_with_emitter(
                    Command::EventsClose,
                    json!({
                        "apiVersion": 1,
                        "requestId": "00000000-0000-4000-8000-000000000402",
                        "expectedRevision": null,
                        "payload": { "streamId": stream_id1 }
                    }),
                    || Arc::new(|_| {}),
                )
                .await;
            assert_eq!(close_res["ok"], true);
            assert!(
                client_state.event_task.lock().await.is_none(),
                "event_task must remain empty immediately after EventsClose"
            );

            let release_wait = tokio::task::spawn_blocking(move || {
                release_barrier.wait();
            });
            release_wait.await.unwrap();

            let open2_res = tokio::time::timeout(Duration::from_secs(5), open2_task)
                .await
                .expect("open2 completes")
                .unwrap();
            assert_ne!(open2_res["ok"], true);
            assert_eq!(open2_res["error"]["code"], "core_unavailable");
            assert!(
                client_state.event_task.lock().await.is_none(),
                "stale EventsOpen must not install an orphan pump after EventsClose"
            );

            // Stopping the daemon must not emit any orphan ResyncRequired event.
            let _ = stop_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), daemon).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(ev_rx.try_recv().is_err());

            client_state.disconnect().await;
        });
    }
}
