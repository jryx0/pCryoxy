use std::path::{Path, PathBuf};
use std::sync::Mutex;

use daemon_server::gateway::{error as gateway_error, unknown_stamp};
use daemon_server::ipc::client::{ClientConfirmPrompt, DaemonClient};
use plugin_sdk::public_dto::{Command, ConfirmationRequest, EVENT_NAME, ErrorCode, Stamp};
use runtime_host::{ConfirmationBackend, ConfirmationPrompt, WindowsMessageBoxConfirmation};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};

pub(crate) struct ClientState {
    data_dir: PathBuf,
    client: DaemonClient,
    last_stamp: Mutex<Value>,
    event_task: tokio::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
}

impl ClientState {
    pub(crate) fn connect(data_dir: PathBuf) -> Result<Self, ErrorCode> {
        let client = DaemonClient::for_data_root(&data_dir)?;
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
            last_stamp: Mutex::new(stamp),
            event_task: tokio::sync::Mutex::new(None),
        })
    }

    pub(crate) fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub(crate) fn stamp(&self) -> Stamp {
        self.last_stamp
            .lock()
            .ok()
            .and_then(|guard| serde_json::from_value::<Stamp>(guard.clone()).ok())
            .unwrap_or_else(unknown_stamp)
    }

    fn record_stamp(&self, reply: &Value) {
        if let Some(stamp) = reply.get("stamp")
            && serde_json::from_value::<Stamp>(stamp.clone()).is_ok()
            && let Ok(mut guard) = self.last_stamp.lock()
        {
            *guard = stamp.clone();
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
            if let Some(handle) = self.event_task.lock().await.take() {
                handle.abort();
            }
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
                match self.client.subscribe_events(stream_id, sequence).await {
                    Ok(mut stream) => {
                        let app_handle = app.clone();
                        let task = tauri::async_runtime::spawn(async move {
                            while let Ok(Some(event)) = stream.next_event().await {
                                if let Ok(value) = serde_json::to_value(event) {
                                    let _ = app_handle.emit(EVENT_NAME, value);
                                }
                            }
                        });
                        let mut guard = self.event_task.lock().await;
                        if let Some(previous) = guard.replace(task) {
                            previous.abort();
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
        if let Some(handle) = self.event_task.lock().await.take() {
            handle.abort();
        }
        self.client.disconnect().await;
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
