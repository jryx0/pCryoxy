use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{Command, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::contract::{
    AuthContext, Call, DaemonModule, EventSubscription, ModuleContext, Peer, RunningModule, race,
};
use crate::gateway::{Gateway, IpcConfirmationStart, MAX_REPLY, error, unknown_stamp};
use crate::storage::WriterGuard;

pub mod client;
#[cfg(target_os = "linux")]
mod unix;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(target_os = "linux")]
use unix as native;
#[cfg(windows)]
use windows as native;

const CLIENT_LIMIT: usize = 32;
const MAX_REQUEST: usize = 65536;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIRM_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

pub struct LocalIpc {
    endpoint: native::Address,
    failed: watch::Sender<bool>,
    gateway: Arc<OnceLock<Arc<Gateway>>>,
}

impl LocalIpc {
    pub(crate) fn new(writer: &WriterGuard, failed: watch::Sender<bool>) -> Self {
        Self {
            endpoint: native::address(writer),
            failed,
            gateway: Arc::new(OnceLock::new()),
        }
    }

    pub(crate) fn with_gateway_slot(mut self, slot: Arc<OnceLock<Arc<Gateway>>>) -> Self {
        self.gateway = slot;
        self
    }

    pub fn endpoint(writer: &WriterGuard) -> std::path::PathBuf {
        native::address(writer)
    }
}

pub fn endpoint_for_root(canonical_root: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(canonical_root.to_string_lossy().to_lowercase().as_bytes());
        PathBuf::from(format!(r"\\.\pipe\pcryoxy-daemon-{digest:x}"))
    }
    #[cfg(target_os = "linux")]
    {
        canonical_root.join("control.sock")
    }
}

pub(crate) fn local_peer() -> Result<Peer, ErrorCode> {
    native::local_peer()
}

impl DaemonModule for LocalIpc {
    fn name(&self) -> &'static str {
        if cfg!(windows) {
            "named-pipe"
        } else {
            "unix-socket"
        }
    }

    fn start(
        self: Box<Self>,
        context: ModuleContext,
    ) -> Call<'static, Result<Box<dyn RunningModule>, ErrorCode>> {
        Box::pin(async move {
            let LocalIpc {
                endpoint,
                failed,
                gateway,
            } = *self;
            let gateway = gateway.get().cloned();
            let listener = native::Listener::bind(endpoint).await?;
            let (close, receiver) = watch::channel(false);
            let close_clients = close.clone();
            let task = tokio::spawn(async move {
                let result = serve(
                    listener,
                    Arc::new(context),
                    gateway,
                    close_clients,
                    receiver,
                )
                .await;
                if result.is_err() {
                    failed.send_replace(true);
                }
                result
            });
            Ok(Box::new(RunningIpc { close, task }) as Box<dyn RunningModule>)
        })
    }
}

struct RunningIpc {
    close: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), ErrorCode>>,
}

impl RunningModule for RunningIpc {
    fn quiesce(&mut self, deadline: Instant) -> Call<'_, Result<(), ErrorCode>> {
        Box::pin(async move {
            self.close.send_replace(true);
            check_deadline(deadline)
        })
    }

    fn stop(mut self: Box<Self>, deadline: Instant) -> Call<'static, Result<(), ErrorCode>> {
        Box::pin(async move {
            self.close.send_replace(true);
            let timed = tokio::time::timeout_at(deadline.into(), &mut self.task).await;
            match timed {
                Ok(result) => result.map_err(|_| ErrorCode::InternalError)?,
                Err(_) => {
                    // Finish joining clients and unlinking the socket before releasing the writer.
                    self.task.await.map_err(|_| ErrorCode::InternalError)??;
                    Err(ErrorCode::DeadlineUnknown)
                }
            }
        })
    }
}

pub(crate) fn check_deadline(deadline: Instant) -> Result<(), ErrorCode> {
    if Instant::now() >= deadline {
        Err(ErrorCode::DeadlineUnknown)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{Gateway, LocalAuth};
    use crate::tests::{TestHost, fixture_base, require, runtime};
    use runtime_host::HostPaths;
    use serde_json::json;

    #[test]
    fn native_ipc_denies_unverified_peer_before_dispatch_and_rebinds() {
        runtime().block_on(async {
                let root = fixture_base().join(format!(".pc18-ipc-{}", std::process::id()));
                let writer = require(WriterGuard::acquire(&HostPaths::new(&root)));
                let address = LocalIpc::endpoint(&writer);
                for allowed in [false, true] {
                    let peer = require(local_peer());
                    #[cfg(target_os = "linux")]
                    let peer = match peer {
                        Peer::Unix(uid) if !allowed => Peer::Unix(uid.wrapping_add(1)),
                        peer => peer,
                    };
                    let auth = Arc::new(LocalAuth::new(peer));
                    let commands = Arc::new(Gateway::new(
                        Box::new(TestHost { revision: 7, calls: 0, events: Vec::new() }), auth.clone(),
                    ));
                    let (failed, _) = watch::channel(false);
                    let mut running = require(Box::new(LocalIpc::new(&writer, failed))
                        .start(ModuleContext { commands, auth }).await);
                    #[cfg(target_os = "linux")]
                    let mut stream = tokio::net::UnixStream::connect(&address).await.unwrap();
                    #[cfg(windows)]
                    let mut stream = {
                        use tokio::net::windows::named_pipe::ClientOptions;
                        use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_IDENTIFICATION};
                        ClientOptions::new().security_qos_flags(if allowed { SECURITY_IDENTIFICATION } else { SECURITY_ANONYMOUS })
                            .open(&address).unwrap()
                    };
                    let frame = json!({"command": "app_snapshot", "request": {
                        "apiVersion": 1, "requestId": "12345678-0000-4000-8000-000000000001", "payload": {}
                    }});
                    let bytes = serde_json::to_vec(&frame).unwrap();
                    stream.write_u32(bytes.len() as u32).await.unwrap();
                    if allowed {
                        stream.write_all(&bytes).await.unwrap();
                    }
                    let reply: Value = tokio::time::timeout(IO_TIMEOUT, async {
                        let size = stream.read_u32().await.unwrap();
                        let mut bytes = vec![0; size as usize];
                        stream.read_exact(&mut bytes).await.unwrap();
                        serde_json::from_slice(&bytes).unwrap()
                    }).await.unwrap();
                    if allowed {
                        assert_eq!(reply["value"], 1);
                    } else {
                        assert_eq!(reply["error"]["code"], "permission_denied");
                    }
                    let deadline = Instant::now() + IO_TIMEOUT;
                    require(running.quiesce(deadline).await);
                    require(running.stop(deadline).await);
                }
                drop(writer);
                std::fs::remove_dir_all(root).unwrap();
            });
    }
}
async fn wait_stop(receiver: &mut watch::Receiver<bool>) {
    let _ = receiver.wait_for(|requested| *requested).await;
}

async fn serve(
    mut listener: native::Listener,
    context: Arc<ModuleContext>,
    gateway: Option<Arc<Gateway>>,
    close_clients: watch::Sender<bool>,
    mut close: watch::Receiver<bool>,
) -> Result<(), ErrorCode> {
    let mut clients = JoinSet::new();
    let mut failed = false;
    loop {
        while let Some(result) = clients.try_join_next() {
            failed |= result.is_err();
        }
        if failed {
            break;
        }
        let accept_more = clients.len() < CLIENT_LIMIT;
        let watch_clients = !clients.is_empty();
        let accepted = race(
            async {
                wait_stop(&mut close).await;
                None
            },
            race(
                async {
                    if !watch_clients {
                        return std::future::pending().await;
                    }
                    failed |= clients
                        .join_next()
                        .await
                        .is_some_and(|result| result.is_err());
                    Some(Ok(None))
                },
                async {
                    if !accept_more {
                        return std::future::pending().await;
                    }
                    Some(listener.accept().await.map(Some))
                },
            ),
        )
        .await;
        match accepted {
            Some(Ok(Some(stream))) => {
                clients.spawn(handle_client(
                    stream,
                    context.clone(),
                    gateway.clone(),
                    close.clone(),
                ));
            }
            Some(Ok(None)) => {}
            Some(Err(_)) => {
                failed = true;
                break;
            }
            None => break,
        }
    }
    // On an accept error the clients otherwise have no shutdown signal.
    if failed {
        close_clients.send_replace(true);
    }
    while let Some(result) = clients.join_next().await {
        failed |= result.is_err();
    }
    let released = listener.release();
    if failed {
        Err(ErrorCode::InternalError)
    } else {
        released
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    command: Command,
    request: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EventCursor {
    stream_id: String,
    sequence: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfirmResult {
    nonce: String,
    accepted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmPromptEnvelope {
    confirm_prompt: ConfirmPromptBody,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmPromptBody {
    nonce: String,
    title: String,
    summary: String,
    targets: Vec<String>,
    config_revision: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Frame {
    Dispatch(Dispatch),
    Subscribe {
        subscribe: EventCursor,
    },
    ConfirmResult {
        #[serde(rename = "confirmResult")]
        confirm_result: ConfirmResult,
    },
}

struct Revoke(AuthContext);

impl Drop for Revoke {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

async fn handle_client(
    mut stream: native::Stream,
    context: Arc<ModuleContext>,
    gateway: Option<Arc<Gateway>>,
    mut close: watch::Receiver<bool>,
) {
    // On Windows a successful server-side read establishes the effective
    // token for ImpersonateNamedPipeClient. No payload is read before auth.
    let Some(Ok(size)) = race(
        async {
            wait_stop(&mut close).await;
            None
        },
        async { Some(read_size(&mut stream).await) },
    )
    .await
    else {
        return;
    };
    let identity = match native::evidence(&stream) {
        Ok(evidence) => context.auth.authenticate(evidence).await,
        Err(code) => Err(code),
    };
    let auth = match identity {
        Ok(auth) => Revoke(auth),
        Err(code) => {
            let _ = write_frame(&mut stream, &error(code, unknown_stamp())).await;
            return;
        }
    };
    let mut size = size;
    loop {
        let frame = race(
            async {
                wait_stop(&mut close).await;
                None
            },
            async { Some(read_frame(&mut stream, size).await) },
        )
        .await;
        if matches!(&frame, Some(Ok(_)))
            && (!native::evidence(&stream).is_ok_and(|evidence| evidence.0 == auth.0.peer)
                || auth.0.validate().is_err())
        {
            let _ = write_frame(
                &mut stream,
                &error(ErrorCode::PermissionDenied, unknown_stamp()),
            )
            .await;
            break;
        }
        match frame {
            Some(Ok(Frame::Dispatch(call))) => {
                if call.command == Command::ConfirmationOpen
                    && let Some(gw) = &gateway
                    && gw.uses_ipc_confirmation().await
                {
                    match gw.begin_ipc_confirmation(&auth.0, call.request).await {
                        Ok(IpcConfirmationStart::Cached(reply)) | Err(reply) => {
                            if write_frame(&mut stream, &reply).await.is_err() {
                                break;
                            }
                        }
                        Ok(IpcConfirmationStart::Prompt { nonce, prompt }) => {
                            let envelope = ConfirmPromptEnvelope {
                                confirm_prompt: ConfirmPromptBody {
                                    nonce: nonce.clone(),
                                    title: prompt.title,
                                    summary: prompt.summary,
                                    targets: prompt.targets,
                                    config_revision: prompt.config_revision.to_string(),
                                },
                            };
                            if write_frame(&mut stream, &envelope).await.is_err() {
                                gw.abort_ipc_confirmation(auth.0.id, Some(&nonce)).await;
                                break;
                            }
                            let confirm_size = race(
                                async {
                                    wait_stop(&mut close).await;
                                    None
                                },
                                async {
                                    Some(read_size_with(&mut stream, CONFIRM_WAIT_TIMEOUT).await)
                                },
                            )
                            .await;
                            let confirm_frame = match confirm_size {
                                Some(Ok(len)) => {
                                    if !native::evidence(&stream)
                                        .is_ok_and(|evidence| evidence.0 == auth.0.peer)
                                        || auth.0.validate().is_err()
                                    {
                                        gw.abort_ipc_confirmation(auth.0.id, Some(&nonce)).await;
                                        let _ = write_frame(
                                            &mut stream,
                                            &error(ErrorCode::PermissionDenied, unknown_stamp()),
                                        )
                                        .await;
                                        break;
                                    }
                                    read_frame(&mut stream, len).await
                                }
                                _ => {
                                    gw.abort_ipc_confirmation(auth.0.id, Some(&nonce)).await;
                                    break;
                                }
                            };
                            let (reply, fatal) = match confirm_frame {
                                Ok(Frame::ConfirmResult { confirm_result })
                                    if confirm_result.nonce == nonce =>
                                {
                                    (
                                        gw.finish_ipc_confirmation(
                                            &auth.0,
                                            &nonce,
                                            confirm_result.accepted,
                                        )
                                        .await,
                                        false,
                                    )
                                }
                                Ok(_) => {
                                    gw.abort_ipc_confirmation(auth.0.id, Some(&nonce)).await;
                                    (
                                        error(ErrorCode::ConfirmationRequired, unknown_stamp()),
                                        true,
                                    )
                                }
                                Err(code) => {
                                    gw.abort_ipc_confirmation(auth.0.id, Some(&nonce)).await;
                                    (error(code, unknown_stamp()), true)
                                }
                            };
                            if write_frame(&mut stream, &reply).await.is_err() || fatal {
                                break;
                            }
                        }
                    }
                } else {
                    let reply = context
                        .commands
                        .dispatch(auth.0.clone(), call.command, call.request)
                        .await;
                    if write_frame(&mut stream, &reply).await.is_err() {
                        break;
                    }
                }
            }
            Some(Ok(Frame::ConfirmResult { .. })) => {
                let _ = write_frame(
                    &mut stream,
                    &error(ErrorCode::ConfirmationRequired, unknown_stamp()),
                )
                .await;
                break;
            }
            Some(Ok(Frame::Subscribe { subscribe })) => {
                let sequence = subscribe.sequence.parse::<u64>();
                let subscription = match sequence {
                    Ok(sequence) => {
                        context
                            .commands
                            .subscribe(
                                auth.0.clone(),
                                EventSubscription {
                                    stream_id: subscribe.stream_id,
                                    sequence,
                                },
                            )
                            .await
                    }
                    Err(_) => Err(ErrorCode::InvalidInput),
                };
                match subscription {
                    Ok(mut subscription) => {
                        // This connection becomes an event stream. A second
                        // connection can continue issuing management commands.
                        loop {
                            let event = race(
                                async {
                                    wait_stop(&mut close).await;
                                    Ok(None)
                                },
                                subscription.next(),
                            )
                            .await;
                            match event {
                                Ok(Some(event))
                                    if write_frame(&mut stream, &event).await.is_ok() => {}
                                Ok(_) => break,
                                Err(code) => {
                                    let _ = write_frame(&mut stream, &error(code, unknown_stamp()))
                                        .await;
                                    break;
                                }
                            }
                        }
                    }
                    Err(code) => {
                        let _ = write_frame(&mut stream, &error(code, unknown_stamp())).await;
                    }
                }
                break;
            }
            Some(Err(code)) => {
                let _ = write_frame(&mut stream, &error(code, unknown_stamp())).await;
                break;
            }
            None => break,
        }
        let next = race(
            async {
                wait_stop(&mut close).await;
                None
            },
            async { Some(read_size(&mut stream).await) },
        )
        .await;
        match next {
            Some(Ok(length)) => {
                // A Windows client can switch its impersonation token per write.
                // Recheck the effective identity against this logical session.
                if !native::evidence(&stream).is_ok_and(|evidence| evidence.0 == auth.0.peer)
                    || auth.0.validate().is_err()
                {
                    let _ = write_frame(
                        &mut stream,
                        &error(ErrorCode::PermissionDenied, unknown_stamp()),
                    )
                    .await;
                    break;
                }
                size = length;
            }
            _ => break,
        }
    }
    if let Some(gw) = &gateway {
        gw.abort_ipc_confirmation(auth.0.id, None).await;
    }
}

async fn read_size(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<usize> {
    read_size_with(stream, IO_TIMEOUT).await
}

async fn read_size_with(
    stream: &mut (impl AsyncRead + Unpin),
    wait: Duration,
) -> io::Result<usize> {
    let mut prefix = [0; 4];
    tokio::time::timeout(wait, stream.read_exact(&mut prefix)).await??;
    let size = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_REQUEST).contains(&size) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(size)
}

async fn read_frame(stream: &mut native::Stream, size: usize) -> Result<Frame, ErrorCode> {
    let mut bytes = Zeroizing::new(vec![0; size]);
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| ErrorCode::DeadlineUnknown)?
        .map_err(|_| ErrorCode::InvalidInput)?;
    serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InvalidInput)
}

async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl serde::Serialize,
) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    if bytes.len() > MAX_REPLY {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&bytes).await
    })
    .await?
}
