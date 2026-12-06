use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{
    ApiError, ApiResult, AppEvent, Command, ConfirmationRequest, ErrorCode, EventPayload,
    EventSubscriptionDto, EventsCloseRequest, EventsCloseResponse, False, Request, Stamp, True,
};
use runtime_host::{
    BlockingTracker, CompletedProbeBatch, CompletedTrafficTick, ConfirmationCompletion,
    ConfirmationPrompt, DownloadedSubscription, PendingSubscriptionDownload, PreparedConfirmation,
    PreparedProbeBatch, PreparedTrafficTick, SubscriptionDownloadCompletion,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

use crate::contract::{
    AuthContext, Authenticator, Call, CommandGateway, EventStream, EventSubscription, Peer,
    TransportEvidence,
};

const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
const CACHE_TTL: Duration = Duration::from_secs(600);
const CONFIRM_TTL: Duration = Duration::from_secs(60);
const CACHE_LIMIT: usize = 128;
const CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_REPLY: usize = 8 * 1024 * 1024;
const CONFIRM_LIMIT: usize = 128;
const EVENT_LIMIT: usize = 64;

pub(crate) struct LocalAuth {
    peer: Peer,
    next: AtomicU64,
    ttl: Duration,
}

impl LocalAuth {
    pub(crate) fn new(peer: Peer) -> Self {
        Self::with_ttl(peer, SESSION_TTL)
    }

    pub(crate) fn with_ttl(peer: Peer, ttl: Duration) -> Self {
        Self {
            peer,
            next: AtomicU64::new(1),
            ttl,
        }
    }
}

impl Authenticator for LocalAuth {
    fn authenticate(
        &self,
        evidence: TransportEvidence,
    ) -> Call<'_, Result<AuthContext, ErrorCode>> {
        Box::pin(async move {
            if evidence.0 != self.peer {
                return Err(ErrorCode::PermissionDenied);
            }
            let id = self
                .next
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| ErrorCode::InternalError)?;
            Ok(AuthContext::new(evidence.0, id, Instant::now() + self.ttl))
        })
    }

    fn authorize(&self, context: &AuthContext, _: Command) -> Result<(), ErrorCode> {
        if context.peer != self.peer {
            return Err(ErrorCode::PermissionDenied);
        }
        context.validate()
    }
}

pub(crate) trait HostBackend: Send {
    fn stamp(&self) -> Stamp;
    fn dispatch(&mut self, command: Command, request: Value) -> Call<'_, Value>;
    fn event_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode>;
    fn drain_events(&mut self) -> Vec<AppEvent>;
    fn stop(&mut self) -> Call<'_, Result<(), ErrorCode>>;

    fn prepare_confirmation(
        &mut self,
        _request: Value,
    ) -> Result<(Option<Value>, Option<PreparedConfirmation>), Value> {
        Err(error(ErrorCode::UnsupportedCapability, self.stamp()))
    }

    fn complete_confirmation(
        &mut self,
        _completion: ConfirmationCompletion,
        _accepted: bool,
    ) -> Value {
        error(ErrorCode::UnsupportedCapability, self.stamp())
    }

    fn prepare_subscription_download(
        &mut self,
        _command: Command,
        _request: Value,
    ) -> Result<(Option<Value>, Option<PendingSubscriptionDownload>), Value> {
        Err(error(ErrorCode::UnsupportedCapability, self.stamp()))
    }

    fn complete_subscription_download(
        &mut self,
        _downloaded: DownloadedSubscription,
    ) -> Call<'_, Value> {
        let stamp = self.stamp();
        Box::pin(async move { error(ErrorCode::UnsupportedCapability, stamp) })
    }

    fn complete_subscription_error(
        &mut self,
        _completion: SubscriptionDownloadCompletion,
        code: ErrorCode,
    ) -> Value {
        error(code, self.stamp())
    }

    fn scheduled_subscription_download(
        &mut self,
        _now: Instant,
    ) -> Result<Option<PendingSubscriptionDownload>, Value> {
        Ok(None)
    }

    fn record_scheduled_subscription_failure(&mut self, _reply: &Value) {}

    fn probe_interval(&self) -> Duration {
        Duration::from_secs(30)
    }

    fn prepare_traffic_tick(&mut self) -> Call<'_, Option<PreparedTrafficTick>> {
        Box::pin(async { None })
    }

    fn complete_traffic_tick(
        &mut self,
        _completed: CompletedTrafficTick,
    ) -> Result<bool, ErrorCode> {
        Ok(false)
    }

    fn decode_probe_nodes(&self, _request: Value) -> Result<Vec<u64>, ErrorCode> {
        Err(ErrorCode::UnsupportedCapability)
    }

    fn prepare_probe_batch(
        &mut self,
        _explicit: Option<Vec<u64>>,
        _already_probed: BTreeSet<u64>,
    ) -> Call<'_, Result<Option<PreparedProbeBatch>, ErrorCode>> {
        Box::pin(async { Ok(None) })
    }

    fn complete_probe_batch(
        &mut self,
        _completed: CompletedProbeBatch,
        _emit_events: bool,
    ) -> Call<'_, Result<bool, ErrorCode>> {
        Box::pin(async { Ok(false) })
    }

    fn finish_probe_command(&mut self) -> Result<Value, ErrorCode> {
        Err(ErrorCode::UnsupportedCapability)
    }
}

struct Cached {
    digest: [u8; 32],
    reply: Zeroizing<Vec<u8>>,
    at: Instant,
}

struct Grant {
    context: AuthContext,
    action: [u8; 32],
    revision: String,
    expires: Instant,
    consumed_by: Option<String>,
}

struct PendingIpcConfirmation {
    context_id: u64,
    peer: Peer,
    request_id: String,
    request_hash: [u8; 32],
    action: [u8; 32],
    revision: String,
    expires: Instant,
    completion: ConfirmationCompletion,
}

pub(crate) enum IpcConfirmationStart {
    Cached(Value),
    Prompt {
        nonce: String,
        prompt: ConfirmationPrompt,
    },
}

struct State {
    host: Box<dyn HostBackend>,
    cache: VecDeque<((u64, String), Cached)>,
    grants: HashMap<String, Grant>,
    pending_confirmations: HashMap<String, PendingIpcConfirmation>,
    operations: VecDeque<(String, Peer)>,
    ipc_confirmation: bool,
}

pub struct Gateway {
    auth: Arc<dyn Authenticator>,
    state: Mutex<State>,
    events: broadcast::Sender<Arc<AppEvent>>,
    blocking: BlockingTracker,
}

impl Gateway {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(host: Box<dyn HostBackend>, auth: Arc<dyn Authenticator>) -> Self {
        Self::with_ipc_confirmation(host, auth, false)
    }

    pub(crate) fn with_ipc_confirmation(
        host: Box<dyn HostBackend>,
        auth: Arc<dyn Authenticator>,
        ipc_confirmation: bool,
    ) -> Self {
        Self {
            auth,
            state: Mutex::new(State {
                host,
                cache: VecDeque::new(),
                grants: HashMap::new(),
                pending_confirmations: HashMap::new(),
                operations: VecDeque::new(),
                ipc_confirmation,
            }),
            events: broadcast::channel(EVENT_LIMIT).0,
            blocking: BlockingTracker::default(),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn blocking_tracker(&self) -> &BlockingTracker {
        &self.blocking
    }

    pub(crate) fn cancel_background_work(&self) {
        self.blocking.cancel();
    }

    pub(crate) async fn drain_blocking_work(&self, deadline: Instant) -> Result<(), ErrorCode> {
        if tokio::time::timeout_at(deadline.into(), self.blocking.wait_idle())
            .await
            .is_err()
        {
            self.blocking.wait_idle().await;
            return Err(ErrorCode::DeadlineUnknown);
        }
        Ok(())
    }

    pub(crate) async fn uses_ipc_confirmation(&self) -> bool {
        self.state.lock().await.ipc_confirmation
    }

    pub(crate) async fn pump_events(&self) {
        let mut state = self.state.lock().await;
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
    }

    pub(crate) async fn stop_host(&self) -> Result<(), ErrorCode> {
        self.state.lock().await.host.stop().await
    }

    pub(crate) async fn probe_interval(&self) -> Duration {
        self.state.lock().await.host.probe_interval()
    }

    pub(crate) async fn traffic_tick(&self) -> Result<(), ErrorCode> {
        let prepared = {
            let mut state = self.state.lock().await;
            let prepared = state.host.prepare_traffic_tick().await;
            for event in state.host.drain_events() {
                let _ = self.events.send(Arc::new(event));
            }
            prepared
        };
        let Some(prepared) = prepared else {
            return Ok(());
        };
        let completed = prepared.sample().await;
        let mut state = self.state.lock().await;
        let result = state.host.complete_traffic_tick(completed).map(|_| ());
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
        result
    }

    pub(crate) async fn run_scheduled_probe_cycle(&self) {
        let mut probed = BTreeSet::new();
        loop {
            let prepared = {
                let mut state = self.state.lock().await;
                state.host.prepare_probe_batch(None, probed.clone()).await
            };
            let Some(batch) = prepared.ok().flatten() else {
                break;
            };
            for node in batch.batch_ids() {
                probed.insert(node);
            }
            let completed = batch.run_tracked(&self.blocking).await;
            let mut state = self.state.lock().await;
            let _ = state.host.complete_probe_batch(completed, true).await;
            for event in state.host.drain_events() {
                let _ = self.events.send(Arc::new(event));
            }
        }
    }

    pub(crate) async fn run_scheduled_subscription_tick(&self) {
        let pending = {
            let mut state = self.state.lock().await;
            let pending = match state.host.scheduled_subscription_download(Instant::now()) {
                Ok(pending) => pending,
                Err(reply) => {
                    state.host.record_scheduled_subscription_failure(&reply);
                    None
                }
            };
            for event in state.host.drain_events() {
                let _ = self.events.send(Arc::new(event));
            }
            pending
        };
        let Some(pending) = pending else {
            return;
        };
        let result = pending.download_tracked(&self.blocking).await;
        let mut state = self.state.lock().await;
        let reply = match result {
            Ok(downloaded) => state.host.complete_subscription_download(downloaded).await,
            Err(failure) => {
                let (completion, code) = *failure;
                state.host.complete_subscription_error(completion, code)
            }
        };
        if reply.get("ok").and_then(Value::as_bool) != Some(true) {
            state.host.record_scheduled_subscription_failure(&reply);
        }
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
    }

    pub(crate) async fn begin_ipc_confirmation(
        &self,
        context: &AuthContext,
        mut request: Value,
    ) -> Result<IpcConfirmationStart, Value> {
        if let Err(code) = self.auth.authorize(context, Command::ConfirmationOpen) {
            return Err(error(code, unknown_stamp()));
        }
        let mut state = self.state.lock().await;
        let stamp = state.host.stamp();
        let envelope: Request<Value> = match serde_json::from_value(request.clone()) {
            Ok(envelope) => envelope,
            Err(_) => return Err(error(ErrorCode::InvalidInput, stamp)),
        };
        if let Err(code) = envelope.validate_envelope(Command::ConfirmationOpen) {
            return Err(error(code, stamp));
        }
        let id = envelope.request_id.to_ascii_lowercase();
        let now = Instant::now();
        prune_state(&mut state, now);

        let mut action: ConfirmationRequest = match serde_json::from_value(envelope.payload.clone())
        {
            Ok(action) => action,
            Err(_) => return Err(error(ErrorCode::InvalidInput, stamp)),
        };
        canonicalize(&mut action);
        let Ok(payload_val) = serde_json::to_value(&action) else {
            return Err(error(ErrorCode::InternalError, stamp));
        };
        request["payload"] = payload_val;
        let Ok(issued_for) = digest(&action) else {
            return Err(error(ErrorCode::InternalError, stamp));
        };
        let Ok(hash) = digest(&(Command::ConfirmationOpen, &request)) else {
            return Err(error(ErrorCode::InternalError, stamp));
        };
        let revision = state.host.stamp().config_revision;
        if let Some((_, cached)) = state
            .cache
            .iter()
            .find(|((session, key), _)| *session == context.id && key == &id)
        {
            if cached.digest != hash {
                return Err(error(ErrorCode::RequestIdConflict, stamp));
            }
            let Ok(reply) = serde_json::from_slice::<Value>(&cached.reply) else {
                return Err(error(ErrorCode::InternalError, stamp));
            };
            if let Some(token) = confirmation_id(&reply)
                && !state.grants.get(token).is_some_and(|grant| {
                    grant.expires > now && grant.revision == revision && grant.consumed_by.is_none()
                })
            {
                return Err(error(ErrorCode::ConfirmationRequired, stamp));
            }
            return Ok(IpcConfirmationStart::Cached(reply));
        }
        if envelope
            .expected_revision
            .as_deref()
            .is_some_and(|value| value != revision)
        {
            return Err(error(ErrorCode::RevisionConflict, stamp));
        }
        if state.grants.len() + state.pending_confirmations.len() >= CONFIRM_LIMIT {
            return Err(error(ErrorCode::ConfirmationRequired, stamp));
        }
        let (cached, pending) = state.host.prepare_confirmation(request)?;
        if let Some(reply) = cached {
            return Ok(IpcConfirmationStart::Cached(reply));
        }
        let Some(prepared) = pending else {
            return Err(error(ErrorCode::InternalError, stamp));
        };
        let (prompt, completion) = prepared.into_parts();
        let Ok(nonce) = random_nonce() else {
            return Err(error(ErrorCode::InternalError, stamp));
        };
        state.pending_confirmations.insert(
            nonce.clone(),
            PendingIpcConfirmation {
                context_id: context.id,
                peer: context.peer.clone(),
                request_id: id,
                request_hash: hash,
                action: issued_for,
                revision,
                expires: now + CONFIRM_TTL,
                completion,
            },
        );
        Ok(IpcConfirmationStart::Prompt { nonce, prompt })
    }

    pub(crate) async fn finish_ipc_confirmation(
        &self,
        context: &AuthContext,
        nonce: &str,
        accepted: bool,
    ) -> Value {
        let mut state = self.state.lock().await;
        let stamp = state.host.stamp();
        let Some(pending) = state.pending_confirmations.remove(nonce) else {
            return error(ErrorCode::ConfirmationRequired, stamp);
        };
        let now = Instant::now();
        if pending.context_id != context.id || pending.peer != context.peer {
            return error(ErrorCode::PermissionDenied, stamp);
        }
        if context.validate().is_err() || now >= pending.expires {
            return error(ErrorCode::ConfirmationRequired, stamp);
        }
        if stamp.config_revision != pending.revision {
            return error(ErrorCode::RevisionConflict, stamp);
        }
        let reply = state
            .host
            .complete_confirmation(pending.completion, accepted);
        if accepted && let Some(token) = confirmation_id(&reply) {
            if state.grants.contains_key(token) {
                return error(ErrorCode::InternalError, state.host.stamp());
            }
            state.grants.insert(
                token.to_owned(),
                Grant {
                    context: context.clone(),
                    action: pending.action,
                    revision: pending.revision,
                    expires: now + CONFIRM_TTL,
                    consumed_by: None,
                },
            );
        }
        let _ = store_cache_entry(
            &mut state,
            context.id,
            pending.request_id,
            pending.request_hash,
            &reply,
            now,
        );
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
        reply
    }

    pub(crate) async fn abort_ipc_confirmation(&self, context_id: u64, nonce: Option<&str>) {
        let mut state = self.state.lock().await;
        if let Some(nonce) = nonce {
            if state
                .pending_confirmations
                .get(nonce)
                .is_some_and(|pending| pending.context_id == context_id)
            {
                state.pending_confirmations.remove(nonce);
            }
        } else {
            state
                .pending_confirmations
                .retain(|_, pending| pending.context_id != context_id);
        }
    }

    async fn dispatch_inner(
        &self,
        context: AuthContext,
        command: Command,
        request: Value,
    ) -> Value {
        // Do not wait for or reveal the current host state to unauthenticated callers.
        if let Err(code) = self.auth.authorize(&context, command) {
            return error(code, unknown_stamp());
        }
        if command == Command::SubscriptionRefresh
            || (command == Command::ImportSubmit
                && matches!(
                    request
                        .pointer("/payload/input/kind")
                        .and_then(Value::as_str),
                    Some("subscription_create" | "subscription_url_replace")
                ))
        {
            return self
                .dispatch_subscription_lock_free(&context, command, request)
                .await;
        }
        if command == Command::ProbeStart {
            return self.dispatch_probe_lock_free(&context, request).await;
        }
        let mut state = self.state.lock().await;
        let stamp = state.host.stamp();
        let reply = match self.run(&mut state, &context, command, request).await {
            Ok(reply) => reply,
            Err(code) => error(code, stamp),
        };
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
        reply
    }

    async fn dispatch_subscription_lock_free(
        &self,
        context: &AuthContext,
        command: Command,
        request: Value,
    ) -> Value {
        enum Prep {
            Reply(Value),
            Pending {
                id: String,
                hash: [u8; 32],
                pending: Box<PendingSubscriptionDownload>,
            },
        }
        let prep = {
            let mut state = self.state.lock().await;
            let stamp = state.host.stamp();
            let step: Result<Prep, ErrorCode> = (|| {
                self.auth.authorize(context, command)?;
                let envelope: Request<Value> =
                    serde_json::from_value(request.clone()).map_err(|_| ErrorCode::InvalidInput)?;
                envelope.validate_envelope(command)?;
                let id = envelope.request_id.to_ascii_lowercase();
                let now = Instant::now();
                prune_state(&mut state, now);
                let hash = digest(&(command, &request))?;
                if let Some((_, cached)) = state
                    .cache
                    .iter()
                    .find(|((session, key), _)| *session == context.id && key == &id)
                {
                    if cached.digest != hash {
                        return Err(ErrorCode::RequestIdConflict);
                    }
                    let reply = serde_json::from_slice(&cached.reply)
                        .map_err(|_| ErrorCode::InternalError)?;
                    return Ok(Prep::Reply(reply));
                }
                match state.host.prepare_subscription_download(command, request) {
                    Ok((Some(reply), _)) => Ok(Prep::Reply(reply)),
                    Ok((None, Some(pending))) => Ok(Prep::Pending {
                        id,
                        hash,
                        pending: Box::new(pending),
                    }),
                    Ok((None, None)) => Err(ErrorCode::InternalError),
                    Err(reply) => Ok(Prep::Reply(reply)),
                }
            })();
            match step {
                Ok(prep) => prep,
                Err(code) => Prep::Reply(error(code, stamp)),
            }
        };
        let (id, hash, pending) = match prep {
            Prep::Reply(reply) => return reply,
            Prep::Pending { id, hash, pending } => (id, hash, pending),
        };
        let downloaded = pending.download_tracked(&self.blocking).await;
        let mut state = self.state.lock().await;
        let reply = match downloaded {
            Ok(downloaded) => state.host.complete_subscription_download(downloaded).await,
            Err(failure) => {
                let (completion, code) = *failure;
                state.host.complete_subscription_error(completion, code)
            }
        };
        record_operation_owner(&mut state, &reply, &context.peer);
        if should_cache_command(command) {
            let _ = store_cache_entry(&mut state, context.id, id, hash, &reply, Instant::now());
        }
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
        reply
    }

    async fn dispatch_probe_lock_free(&self, context: &AuthContext, request: Value) -> Value {
        enum Prep {
            Reply(Value),
            Start {
                id: String,
                hash: [u8; 32],
                nodes: Vec<u64>,
            },
        }
        let prep = {
            let mut state = self.state.lock().await;
            let stamp = state.host.stamp();
            let step: Result<Prep, ErrorCode> = (|| {
                self.auth.authorize(context, Command::ProbeStart)?;
                let envelope: Request<Value> =
                    serde_json::from_value(request.clone()).map_err(|_| ErrorCode::InvalidInput)?;
                envelope.validate_envelope(Command::ProbeStart)?;
                let id = envelope.request_id.to_ascii_lowercase();
                let now = Instant::now();
                prune_state(&mut state, now);
                let hash = digest(&(Command::ProbeStart, &request))?;
                if let Some((_, cached)) = state
                    .cache
                    .iter()
                    .find(|((session, key), _)| *session == context.id && key == &id)
                {
                    if cached.digest != hash {
                        return Err(ErrorCode::RequestIdConflict);
                    }
                    let reply = serde_json::from_slice(&cached.reply)
                        .map_err(|_| ErrorCode::InternalError)?;
                    return Ok(Prep::Reply(reply));
                }
                let nodes = state.host.decode_probe_nodes(request)?;
                Ok(Prep::Start { id, hash, nodes })
            })();
            match step {
                Ok(prep) => prep,
                Err(code) => Prep::Reply(error(code, stamp)),
            }
        };
        let (id, hash, nodes) = match prep {
            Prep::Reply(reply) => return reply,
            Prep::Start { id, hash, nodes } => (id, hash, nodes),
        };
        let mut probed = BTreeSet::new();
        loop {
            let batch = {
                let mut state = self.state.lock().await;
                let stamp = state.host.stamp();
                match state
                    .host
                    .prepare_probe_batch(Some(nodes.clone()), probed.clone())
                    .await
                {
                    Ok(Some(batch)) => batch,
                    Ok(None) => break,
                    Err(code) => return error(code, stamp),
                }
            };
            for node in batch.batch_ids() {
                probed.insert(node);
            }
            let completed = batch.run_tracked(&self.blocking).await;
            let mut state = self.state.lock().await;
            let stamp = state.host.stamp();
            match state.host.complete_probe_batch(completed, true).await {
                Ok(true) => {}
                Ok(false) => {
                    for event in state.host.drain_events() {
                        let _ = self.events.send(Arc::new(event));
                    }
                    return error(ErrorCode::RevisionConflict, stamp);
                }
                Err(code) => {
                    for event in state.host.drain_events() {
                        let _ = self.events.send(Arc::new(event));
                    }
                    return error(code, stamp);
                }
            }
            for event in state.host.drain_events() {
                let _ = self.events.send(Arc::new(event));
            }
        }
        let mut state = self.state.lock().await;
        let stamp = state.host.stamp();
        let reply = match state.host.finish_probe_command() {
            Ok(reply) => reply,
            Err(code) => error(code, stamp),
        };
        record_operation_owner(&mut state, &reply, &context.peer);
        let _ = store_cache_entry(&mut state, context.id, id, hash, &reply, Instant::now());
        for event in state.host.drain_events() {
            let _ = self.events.send(Arc::new(event));
        }
        reply
    }

    async fn run(
        &self,
        state: &mut State,
        context: &AuthContext,
        command: Command,
        mut request: Value,
    ) -> Result<Value, ErrorCode> {
        self.auth.authorize(context, command)?;
        // C18-2: credential plaintext reveal and credential replacement stay disabled on IPC.
        // B1: file import and backup workflows return UnsupportedCapability in client mode.
        if matches!(
            command,
            Command::NodeCredentialsReveal
                | Command::NodeCredentialsReplace
                | Command::ImportFromFile
                | Command::ConfigExportBackup
                | Command::ConfigImportBackup
        ) {
            return Err(ErrorCode::UnsupportedCapability);
        }
        let envelope: Request<Value> =
            serde_json::from_value(request.clone()).map_err(|_| ErrorCode::InvalidInput)?;
        envelope.validate_envelope(command)?;
        if command == Command::ImportSubmit
            && envelope
                .payload
                .pointer("/input/kind")
                .and_then(Value::as_str)
                == Some("node_credentials")
        {
            return Err(ErrorCode::UnsupportedCapability);
        }
        if command == Command::NodeUpdate
            && (envelope
                .payload
                .get("credentials")
                .is_some_and(|value| !value.is_null())
                || envelope
                    .payload
                    .get("masqueCredentials")
                    .is_some_and(|value| !value.is_null())
                || envelope
                    .payload
                    .get("wireguardCredentials")
                    .is_some_and(|value| !value.is_null()))
        {
            return Err(ErrorCode::UnsupportedCapability);
        }
        if matches!(command, Command::OperationGet | Command::OperationCancel) {
            let op_id = envelope
                .payload
                .get("id")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::InvalidInput)?;
            if let Some((_, owner)) = state.operations.iter().find(|(id, _)| id == op_id)
                && owner != &context.peer
            {
                return Err(ErrorCode::PermissionDenied);
            }
        }
        let id = envelope.request_id.to_ascii_lowercase();
        let now = Instant::now();
        prune_state(state, now);

        let revision = state.host.stamp().config_revision;
        let applicable = guarded_action(command, &envelope.payload).transpose()?;
        if let Some(action) = &applicable {
            normalize_payload(command, action, &mut request)?;
        }
        let issued_for = if command == Command::ConfirmationOpen {
            let mut action: ConfirmationRequest = serde_json::from_value(envelope.payload.clone())
                .map_err(|_| ErrorCode::InvalidInput)?;
            canonicalize(&mut action);
            request["payload"] =
                serde_json::to_value(&action).map_err(|_| ErrorCode::InternalError)?;
            Some(digest(&action)?)
        } else {
            None
        };
        let hash = digest(&(command, &request))?;
        if let Some((_, cached)) = state
            .cache
            .iter()
            .find(|((session, key), _)| *session == context.id && key == &id)
        {
            if cached.digest != hash {
                return Err(ErrorCode::RequestIdConflict);
            }
            let reply =
                serde_json::from_slice(&cached.reply).map_err(|_| ErrorCode::InternalError)?;
            if command == Command::ConfirmationOpen
                && let Some(token) = confirmation_id(&reply)
                && !state.grants.get(token).is_some_and(|grant| {
                    grant.expires > now && grant.revision == revision && grant.consumed_by.is_none()
                })
            {
                return Err(ErrorCode::ConfirmationRequired);
            }
            return Ok(reply);
        }
        // A completed write may itself have advanced revision or outlived its
        // grant. Only a cache miss needs permission to execute the action again.
        if let Some(action) = applicable {
            let token = envelope
                .payload
                .get("confirmationId")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::ConfirmationRequired)?;
            let grant = state
                .grants
                .get_mut(token)
                .ok_or(ErrorCode::ConfirmationRequired)?;
            if grant.context.id != context.id
                || grant.context.peer != context.peer
                || grant.revision != revision
                || envelope.expected_revision.as_deref() != Some(&revision)
                || grant.action != digest(&action)?
                || grant.consumed_by.is_some()
            {
                return Err(ErrorCode::ConfirmationRequired);
            }
            grant.consumed_by = Some(id.clone());
        }
        if issued_for.is_some()
            && envelope
                .expected_revision
                .as_deref()
                .is_some_and(|value| value != revision)
        {
            return Err(ErrorCode::RevisionConflict);
        }
        if issued_for.is_some() && state.grants.len() >= CONFIRM_LIMIT {
            return Err(ErrorCode::ConfirmationRequired);
        }
        let reply = match command {
            Command::EventsOpen => serde_json::to_value(ApiResult::Ok {
                ok: True,
                value: state.host.event_snapshot()?,
                stamp: state.host.stamp(),
            })
            .map_err(|_| ErrorCode::InternalError)?,
            Command::EventsClose => {
                let close_req: Request<EventsCloseRequest> =
                    serde_json::from_value(request).map_err(|_| ErrorCode::InvalidInput)?;
                let snapshot = state.host.event_snapshot()?;
                let closed = snapshot.stream_id == close_req.payload.stream_id;
                serde_json::to_value(ApiResult::Ok {
                    ok: True,
                    value: EventsCloseResponse { closed },
                    stamp: state.host.stamp(),
                })
                .map_err(|_| ErrorCode::InternalError)?
            }
            _ => state.host.dispatch(command, request).await,
        };
        record_operation_owner(state, &reply, &context.peer);
        if let (Some(action), Some(token)) = (issued_for, confirmation_id(&reply)) {
            if state.grants.contains_key(token) {
                return Err(ErrorCode::InternalError);
            }
            state.grants.insert(
                token.to_owned(),
                Grant {
                    context: context.clone(),
                    action,
                    revision,
                    expires: now + CONFIRM_TTL,
                    consumed_by: None,
                },
            );
        }
        if should_cache_command(command) {
            store_cache_entry(state, context.id, id, hash, &reply, now)?;
        }
        Ok(reply)
    }
}

fn should_cache_command(command: Command) -> bool {
    !matches!(
        command,
        Command::NodeCredentialsReveal
            | Command::NodeCredentialsReplace
            | Command::NodeDetailGet
            | Command::NodeUpdate
            | Command::CoreSettingsSet
            | Command::SubscriptionsList
            | Command::SubscriptionUpsert
            | Command::ImportSubmit
            | Command::ConfigExportBackup
            | Command::ConfigImportBackup
    )
}

fn prune_state(state: &mut State, now: Instant) {
    state
        .grants
        .retain(|_, grant| now < grant.expires && grant.context.validate().is_ok());
    state
        .pending_confirmations
        .retain(|_, pending| now < pending.expires);
    while state
        .cache
        .front()
        .is_some_and(|(_, item)| now.duration_since(item.at) >= CACHE_TTL)
    {
        state.cache.pop_front();
    }
}

fn record_operation_owner(state: &mut State, reply: &Value, peer: &Peer) {
    if let Some(op_id) = reply.pointer("/value/operationId").and_then(Value::as_str) {
        if state.operations.len() >= 512 {
            state.operations.pop_front();
        }
        state.operations.push_back((op_id.to_owned(), peer.clone()));
    }
}

fn store_cache_entry(
    state: &mut State,
    context_id: u64,
    request_id: String,
    digest: [u8; 32],
    reply: &Value,
    now: Instant,
) -> Result<(), ErrorCode> {
    let encoded = Zeroizing::new(serde_json::to_vec(reply).map_err(|_| ErrorCode::InternalError)?);
    if encoded.len() > MAX_REPLY {
        return Err(ErrorCode::InternalError);
    }
    let mut retained = state
        .cache
        .iter()
        .map(|(_, item)| item.reply.len())
        .sum::<usize>();
    while state.cache.len() == CACHE_LIMIT || retained + encoded.len() > CACHE_BYTES {
        let (_, removed) = state.cache.pop_front().ok_or(ErrorCode::InternalError)?;
        retained -= removed.reply.len();
    }
    state.cache.push_back((
        (context_id, request_id),
        Cached {
            digest,
            reply: encoded,
            at: now,
        },
    ));
    Ok(())
}

fn random_nonce() -> Result<String, ErrorCode> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ErrorCode::InternalError)?;
    let mut nonce = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(nonce, "{byte:02x}");
    }
    Ok(nonce)
}

impl CommandGateway for Gateway {
    fn dispatch(&self, context: AuthContext, command: Command, request: Value) -> Call<'_, Value> {
        Box::pin(self.dispatch_inner(context, command, request))
    }

    fn subscribe(
        &self,
        context: AuthContext,
        subscription: EventSubscription,
    ) -> Call<'_, Result<Box<dyn EventStream>, ErrorCode>> {
        Box::pin(async move {
            self.auth.authorize(&context, Command::EventsOpen)?;
            let state = self.state.lock().await;
            let snapshot = state.host.event_snapshot()?;
            let latest = snapshot
                .sequence
                .parse::<u64>()
                .map_err(|_| ErrorCode::InternalError)?;
            if subscription.stream_id != snapshot.stream_id || subscription.sequence > latest {
                return Err(ErrorCode::InvalidInput);
            }
            let stream = Subscriber {
                context,
                receiver: self.events.subscribe(),
                watermark: latest,
                latest: AppEvent {
                    api_version: plugin_sdk::public_dto::ApiVersion,
                    stream_id: snapshot.stream_id,
                    sequence: snapshot.sequence,
                    stamp: state.host.stamp(),
                    payload: EventPayload::ResyncRequired,
                },
                resync: subscription.sequence < latest,
                closed: false,
            };
            Ok(Box::new(stream) as Box<dyn EventStream>)
        })
    }
}

struct Subscriber {
    context: AuthContext,
    receiver: broadcast::Receiver<Arc<AppEvent>>,
    watermark: u64,
    latest: AppEvent,
    resync: bool,
    closed: bool,
}

impl EventStream for Subscriber {
    fn next(&mut self) -> Call<'_, Result<Option<AppEvent>, ErrorCode>> {
        Box::pin(async move {
            self.context.validate()?;
            if self.closed {
                return Ok(None);
            }
            if self.resync {
                self.closed = true;
                return Ok(Some(resync_from(&self.latest)));
            }
            loop {
                let received =
                    tokio::time::timeout_at(self.context.expires().into(), self.receiver.recv())
                        .await
                        .map_err(|_| ErrorCode::PermissionDenied)?;
                match received {
                    Ok(event) => {
                        self.context.validate()?;
                        let sequence = event
                            .sequence
                            .parse()
                            .map_err(|_| ErrorCode::InternalError)?;
                        if sequence <= self.watermark {
                            continue;
                        }
                        if sequence != self.watermark + 1
                            || matches!(event.payload, EventPayload::ResyncRequired)
                        {
                            self.closed = true;
                            return Ok(Some(resync_from(&event)));
                        }
                        self.watermark = sequence;
                        self.latest = clone_event(&event)?;
                        return Ok(Some(clone_event(&event)?));
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        self.closed = true;
                        let mut marker = resync_from(&self.latest);
                        marker.sequence = (self.watermark + 1).to_string();
                        return Ok(Some(marker));
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(None),
                }
            }
        })
    }
}

fn clone_event(event: &AppEvent) -> Result<AppEvent, ErrorCode> {
    serde_json::from_value(serde_json::to_value(event).map_err(|_| ErrorCode::InternalError)?)
        .map_err(|_| ErrorCode::InternalError)
}

fn resync_from(event: &AppEvent) -> AppEvent {
    AppEvent {
        api_version: plugin_sdk::public_dto::ApiVersion,
        stream_id: event.stream_id.clone(),
        sequence: event.sequence.clone(),
        stamp: Stamp {
            config_revision: event.stamp.config_revision.clone(),
            instance_id: event.stamp.instance_id.clone(),
            epoch: event.stamp.epoch.clone(),
        },
        payload: EventPayload::ResyncRequired,
    }
}

pub fn error(code: ErrorCode, stamp: Stamp) -> Value {
    serde_json::to_value(ApiResult::<Value>::Err {
        ok: False,
        error: ApiError::new(code, None, None),
        stamp,
    })
    .expect("fixed API error serializes")
}

pub fn unknown_stamp() -> Stamp {
    Stamp {
        config_revision: "0".into(),
        instance_id: None,
        epoch: None,
    }
}

fn digest(value: &impl serde::Serialize) -> Result<[u8; 32], ErrorCode> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ErrorCode::InvalidInput)?);
    Ok(Sha256::digest(&*bytes).into())
}

fn confirmation_id(reply: &Value) -> Option<&str> {
    reply
        .pointer("/value/confirmationId")
        .and_then(Value::as_str)
}

fn canonicalize(action: &mut ConfirmationRequest) {
    if let ConfirmationRequest::RemoveNodes { node_ids } = action {
        node_ids.sort_unstable();
        node_ids.dedup();
    }
}

fn guarded_action(
    command: Command,
    payload: &Value,
) -> Option<Result<ConfirmationRequest, ErrorCode>> {
    let id = |name| {
        payload
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(ErrorCode::InvalidInput)
    };
    Some(match command {
        Command::NodesRemove => {
            serde_json::from_value(payload.get("nodeIds").cloned().unwrap_or(Value::Null))
                .map(|node_ids| {
                    let mut action = ConfirmationRequest::RemoveNodes { node_ids };
                    canonicalize(&mut action);
                    action
                })
                .map_err(|_| ErrorCode::InvalidInput)
        }
        Command::GroupRemove => {
            id("id").map(|group_id| ConfirmationRequest::RemoveGroup { group_id })
        }
        Command::ConflictResolve
            if payload.get("resolution").and_then(Value::as_str) == Some("replace_confirmed") =>
        {
            id("conflictId").map(|conflict_id| ConfirmationRequest::ReplaceConflict { conflict_id })
        }
        Command::UpdateApply => {
            id("offerId").map(|offer_id| ConfirmationRequest::ApplyUpdate { offer_id })
        }
        Command::CoreRollback => {
            id("versionId").map(|version_id| ConfirmationRequest::RollbackCore { version_id })
        }
        _ => return None,
    })
}

fn normalize_payload(
    command: Command,
    action: &ConfirmationRequest,
    request: &mut Value,
) -> Result<(), ErrorCode> {
    if let (Command::NodesRemove, ConfirmationRequest::RemoveNodes { node_ids }) = (command, action)
    {
        request["payload"]["nodeIds"] =
            serde_json::to_value(node_ids).map_err(|_| ErrorCode::InternalError)?;
    }
    Ok(())
}
