use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{AppEvent, Command, ErrorCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::{IO_TIMEOUT, MAX_REPLY, endpoint_for_root};

const COMMAND_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const SESSION_REUSE_WINDOW: Duration = Duration::from_secs(3);

#[cfg(target_os = "linux")]
type ClientStream = tokio::net::UnixStream;
#[cfg(windows)]
type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfirmPrompt {
    pub nonce: String,
    pub title: String,
    pub summary: String,
    pub targets: Vec<String>,
    pub config_revision: String,
}

#[derive(Clone)]
pub struct DaemonClient {
    endpoint: PathBuf,
    session: Arc<Mutex<Option<(ClientStream, Instant)>>>,
}

pub struct DaemonEventStream {
    stream: ClientStream,
}

impl DaemonClient {
    pub fn for_data_root(data_root: &Path) -> Result<Self, ErrorCode> {
        let canonical = canonical_data_root(data_root)?;
        Ok(Self {
            endpoint: endpoint_for_root(&canonical),
            session: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint(&self) -> &Path {
        &self.endpoint
    }

    async fn connect(&self) -> Result<ClientStream, ErrorCode> {
        connect_verified(&self.endpoint).await
    }

    pub async fn disconnect(&self) {
        *self.session.lock().await = None;
    }

    pub async fn send_command<F>(
        &self,
        command: Command,
        request: Value,
        on_confirm: F,
    ) -> Result<Value, ErrorCode>
    where
        F: FnOnce(ClientConfirmPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>>,
    {
        let frame = json!({
            "command": command,
            "request": request,
        });
        let mut session = self.session.lock().await;
        let mut stream = if let Some((mut cached, last_used)) = session.take() {
            if last_used.elapsed() < SESSION_REUSE_WINDOW
                && write_client_frame(&mut cached, &frame).await.is_ok()
            {
                cached
            } else {
                drop(cached);
                let mut fresh = self.connect().await?;
                write_client_frame(&mut fresh, &frame).await?;
                fresh
            }
        } else {
            let mut fresh = self.connect().await?;
            write_client_frame(&mut fresh, &frame).await?;
            fresh
        };

        let reply = read_client_frame(&mut stream, Some(COMMAND_WAIT_TIMEOUT)).await?;
        if let Some(prompt_val) = reply.get("confirmPrompt") {
            let prompt: ClientConfirmPrompt =
                serde_json::from_value(prompt_val.clone()).map_err(|_| ErrorCode::InternalError)?;
            let nonce = prompt.nonce.clone();
            let accepted = on_confirm(prompt).await;
            let answer = json!({
                "confirmResult": {
                    "nonce": nonce,
                    "accepted": accepted,
                }
            });
            write_client_frame(&mut stream, &answer).await?;
            let final_reply = read_client_frame(&mut stream, Some(COMMAND_WAIT_TIMEOUT)).await?;
            *session = Some((stream, Instant::now()));
            return Ok(final_reply);
        }
        *session = Some((stream, Instant::now()));
        Ok(reply)
    }

    pub async fn subscribe_events(
        &self,
        stream_id: &str,
        sequence: &str,
    ) -> Result<DaemonEventStream, ErrorCode> {
        let mut stream = self.connect().await?;
        let frame = json!({
            "subscribe": {
                "streamId": stream_id,
                "sequence": sequence,
            }
        });
        write_client_frame(&mut stream, &frame).await?;
        Ok(DaemonEventStream { stream })
    }
}

impl DaemonEventStream {
    pub async fn next_event(&mut self) -> Result<Option<AppEvent>, ErrorCode> {
        // Wait indefinitely for the first byte of the next event frame; once a
        // frame begins arriving, enforce IO_TIMEOUT on the rest of the frame.
        let mut first = [0u8; 1];
        match self.stream.read_exact(&mut first).await {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(ErrorCode::CoreUnavailable),
        }
        let mut rest = [0u8; 3];
        tokio::time::timeout(IO_TIMEOUT, self.stream.read_exact(&mut rest))
            .await
            .map_err(|_| ErrorCode::DeadlineUnknown)?
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        let len = u32::from_be_bytes([first[0], rest[0], rest[1], rest[2]]) as usize;
        if !(1..=MAX_REPLY).contains(&len) {
            return Err(ErrorCode::InternalError);
        }
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        tokio::time::timeout(IO_TIMEOUT, self.stream.read_exact(&mut bytes))
            .await
            .map_err(|_| ErrorCode::DeadlineUnknown)?
            .map_err(|_| ErrorCode::CoreUnavailable)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InternalError)?;
        if value.get("error").is_some() {
            return Err(ErrorCode::PermissionDenied);
        }
        let event: AppEvent =
            serde_json::from_value(value).map_err(|_| ErrorCode::InternalError)?;
        Ok(Some(event))
    }
}

fn canonical_data_root(data_root: &Path) -> Result<PathBuf, ErrorCode> {
    let canonical = std::fs::canonicalize(data_root).map_err(|_| ErrorCode::PermissionDenied)?;
    #[cfg(windows)]
    {
        let text = canonical
            .to_str()
            .and_then(|path| path.strip_prefix(r"\\?\"))
            .ok_or(ErrorCode::PermissionDenied)?;
        Ok(PathBuf::from(text))
    }
    #[cfg(not(windows))]
    {
        Ok(canonical)
    }
}

async fn write_client_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &Value,
) -> Result<(), ErrorCode> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ErrorCode::InvalidInput)?);
    if bytes.len() > super::MAX_REQUEST {
        return Err(ErrorCode::InvalidInput);
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&bytes).await
    })
    .await
    .map_err(|_| ErrorCode::DeadlineUnknown)?
    .map_err(|_| ErrorCode::CoreUnavailable)
}

async fn read_client_frame(
    stream: &mut (impl AsyncRead + Unpin),
    wait: Option<Duration>,
) -> Result<Value, ErrorCode> {
    let mut prefix = [0u8; 4];
    match wait {
        Some(limit) => tokio::time::timeout(limit, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| ErrorCode::DeadlineUnknown)?
            .map_err(|_| ErrorCode::CoreUnavailable)?,
        None => stream
            .read_exact(&mut prefix)
            .await
            .map_err(|_| ErrorCode::CoreUnavailable)?,
    };
    let size = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_REPLY).contains(&size) {
        return Err(ErrorCode::InternalError);
    }
    let mut bytes = Zeroizing::new(vec![0u8; size]);
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut bytes))
        .await
        .map_err(|_| ErrorCode::DeadlineUnknown)?
        .map_err(|_| ErrorCode::CoreUnavailable)?;
    serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InternalError)
}

#[cfg(target_os = "linux")]
async fn connect_verified(endpoint: &Path) -> Result<ClientStream, ErrorCode> {
    use std::os::unix::fs::MetadataExt;
    let uid = crate::storage::current_uid();
    let parent = endpoint.parent().ok_or(ErrorCode::InvalidInput)?;
    let meta = std::fs::symlink_metadata(parent).map_err(|_| ErrorCode::PermissionDenied)?;
    if !meta.is_dir() || meta.is_symlink() || meta.uid() != uid || (meta.mode() & 0o777) != 0o700 {
        return Err(ErrorCode::PermissionDenied);
    }
    let stream = tokio::net::UnixStream::connect(endpoint)
        .await
        .map_err(|_| ErrorCode::CoreUnavailable)?;
    let peer = stream
        .peer_cred()
        .map_err(|_| ErrorCode::PermissionDenied)?;
    if peer.uid() != uid {
        return Err(ErrorCode::PermissionDenied);
    }
    Ok(stream)
}

#[cfg(windows)]
async fn connect_verified(endpoint: &Path) -> Result<ClientStream, ErrorCode> {
    use std::mem::MaybeUninit;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
        TokenLogonSid, TokenSessionId, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: HandleGuard owns the Win32 handle.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn token_logon_sid(token: HANDLE) -> Result<String, ErrorCode> {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenLogonSid, null_mut(), 0, &mut needed) };
        let size = needed as usize;
        if !(std::mem::size_of::<TOKEN_GROUPS>()..=4096).contains(&size) {
            return Err(ErrorCode::PermissionDenied);
        }
        let mut buf: Vec<MaybeUninit<TOKEN_GROUPS>> =
            Vec::with_capacity(size.div_ceil(std::mem::size_of::<TOKEN_GROUPS>()));
        buf.resize_with(
            size.div_ceil(std::mem::size_of::<TOKEN_GROUPS>()),
            MaybeUninit::uninit,
        );
        if unsafe {
            GetTokenInformation(
                token,
                TokenLogonSid,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(ErrorCode::PermissionDenied);
        }
        let groups = unsafe { buf[0].assume_init_ref() };
        if groups.GroupCount != 1 {
            return Err(ErrorCode::PermissionDenied);
        }
        unsafe { super::windows::sid_string(groups.Groups[0].Sid) }
    }

    fn token_user_and_session(token: HANDLE) -> Result<(String, u32), ErrorCode> {
        let mut needed = 0u32;
        let mut session = 0u32;
        if unsafe {
            GetTokenInformation(
                token,
                TokenSessionId,
                (&raw mut session).cast(),
                4,
                &mut needed,
            )
        } == 0
        {
            return Err(ErrorCode::PermissionDenied);
        }
        let mut user_needed = 0u32;
        let class: TOKEN_INFORMATION_CLASS = TokenUser;
        unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut user_needed) };
        let size = user_needed as usize;
        if !(std::mem::size_of::<TOKEN_USER>()..=4096).contains(&size) {
            return Err(ErrorCode::PermissionDenied);
        }
        let mut buf: Vec<MaybeUninit<TOKEN_USER>> =
            Vec::with_capacity(size.div_ceil(std::mem::size_of::<TOKEN_USER>()));
        buf.resize_with(
            size.div_ceil(std::mem::size_of::<TOKEN_USER>()),
            MaybeUninit::uninit,
        );
        if unsafe {
            GetTokenInformation(
                token,
                class,
                buf.as_mut_ptr().cast(),
                user_needed,
                &mut user_needed,
            )
        } == 0
        {
            return Err(ErrorCode::PermissionDenied);
        }
        let user = unsafe { buf[0].assume_init_ref() };
        let sid = unsafe { super::windows::sid_string(user.User.Sid) }?;
        Ok((sid, session))
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let client = loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(endpoint)
        {
            Ok(client) => break client,
            Err(err)
                if err.raw_os_error() == Some(231) && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(_) => return Err(ErrorCode::CoreUnavailable),
        }
    };
    let pipe = client.as_raw_handle();
    let mut srv_session = 0u32;
    let mut srv_pid = 0u32;
    if unsafe { GetNamedPipeServerSessionId(pipe, &mut srv_session) } == 0
        || unsafe { GetNamedPipeServerProcessId(pipe, &mut srv_pid) } == 0
    {
        return Err(ErrorCode::PermissionDenied);
    }

    let mut my_token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut my_token) } == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    let my_token = HandleGuard(my_token);
    let (my_sid, my_session) = token_user_and_session(my_token.0)?;
    let my_logon = token_logon_sid(my_token.0)?;

    if srv_session != my_session {
        return Err(ErrorCode::PermissionDenied);
    }
    let srv_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, srv_pid) };
    if srv_proc.is_null() {
        return Err(ErrorCode::PermissionDenied);
    }
    let srv_proc = HandleGuard(srv_proc);
    let mut srv_token = null_mut();
    if unsafe { OpenProcessToken(srv_proc.0, TOKEN_QUERY, &mut srv_token) } == 0 {
        return Err(ErrorCode::PermissionDenied);
    }
    let srv_token = HandleGuard(srv_token);
    let (srv_sid, srv_tok_session) = token_user_and_session(srv_token.0)?;
    let srv_logon = token_logon_sid(srv_token.0)?;
    if srv_sid != my_sid || srv_tok_session != my_session || srv_logon != my_logon {
        return Err(ErrorCode::PermissionDenied);
    }

    Ok(client)
}
