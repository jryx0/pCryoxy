use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{
    ApiError, ApiResult, AppEvent, Command, ConfirmationRequest, ErrorCode, EventPayload,
    EventSubscriptionDto, False, Request, Stamp, True,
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
}

impl LocalAuth {
    pub(crate) fn new(peer: Peer) -> Self {
        Self {
            peer,
            next: AtomicU64::new(1),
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
            Ok(AuthContext::new(
                evidence.0,
                id,
                Instant::now() + SESSION_TTL,
            ))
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
}

struct Cached {
    digest: [u8; 32],
    reply: Vec<u8>,
    at: Instant,
}

struct Grant {
    context: AuthContext,
    action: [u8; 32],
    revision: String,
    expires: Instant,
    consumed_by: Option<String>,
}

struct State {
    host: Box<dyn HostBackend>,
    cache: VecDeque<((u64, String), Cached)>,
    grants: HashMap<String, Grant>,
}

pub struct Gateway {
    auth: Arc<dyn Authenticator>,
    state: Mutex<State>,
    events: broadcast::Sender<Arc<AppEvent>>,
}

impl Gateway {
    pub(crate) fn new(host: Box<dyn HostBackend>, auth: Arc<dyn Authenticator>) -> Self {
        Self {
            auth,
            state: Mutex::new(State {
                host,
                cache: VecDeque::new(),
                grants: HashMap::new(),
            }),
            events: broadcast::channel(EVENT_LIMIT).0,
        }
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
        let mut state = self.state.lock().await;
        let stamp = state.host.stamp();
        match self.run(&mut state, &context, command, request).await {
            Ok(reply) => reply,
            Err(code) => error(code, stamp),
        }
    }

    async fn run(
        &self,
        state: &mut State,
        context: &AuthContext,
        command: Command,
        mut request: Value,
    ) -> Result<Value, ErrorCode> {
        self.auth.authorize(context, command)?;
        // Secret-bearing and platform actions are not part of PC-18a's local surface.
        if matches!(
            command,
            Command::NodeCredentialsReveal
                | Command::NodeCredentialsReplace
                | Command::NodeDetailGet
                | Command::NodeUpdate
                | Command::SubscriptionsList
                | Command::SubscriptionUpsert
                | Command::SubscriptionRefresh
                | Command::ConfigExportBackup
                | Command::ConfigImportBackup
                | Command::ImportSubmit
                | Command::ImportFromFile
                | Command::OperationGet
                | Command::OperationCancel
        ) {
            return Err(ErrorCode::UnsupportedCapability);
        }
        let envelope: Request<Value> =
            serde_json::from_value(request.clone()).map_err(|_| ErrorCode::InvalidInput)?;
        envelope.validate_envelope(command)?;
        let id = envelope.request_id.to_ascii_lowercase();
        let now = Instant::now();
        state
            .grants
            .retain(|_, grant| now < grant.expires && grant.context.validate().is_ok());
        while state
            .cache
            .front()
            .is_some_and(|(_, item)| now.duration_since(item.at) >= CACHE_TTL)
        {
            state.cache.pop_front();
        }

        let revision = state.host.stamp().config_revision;
        let applicable = guarded_action(command, &envelope.payload);
        let mut grant_id = None;
        if let Some(action) = applicable {
            let action = action?;
            normalize_payload(command, &action, &mut request)?;
            let token = envelope
                .payload
                .get("confirmationId")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::ConfirmationRequired)?;
            let grant = state
                .grants
                .get(token)
                .ok_or(ErrorCode::ConfirmationRequired)?;
            if grant.context.id != context.id
                || grant.context.peer != context.peer
                || grant.revision != revision
                || envelope.expected_revision.as_deref() != Some(&revision)
                || grant.action != digest(&action)?
                || grant.consumed_by.as_ref().is_some_and(|prior| prior != &id)
            {
                return Err(ErrorCode::ConfirmationRequired);
            }
            grant_id = Some(token);
        }
        let issued_for = if command == Command::ConfirmationOpen {
            let mut action: ConfirmationRequest = serde_json::from_value(envelope.payload.clone())
                .map_err(|_| ErrorCode::InvalidInput)?;
            canonicalize(&mut action);
            request["payload"] =
                serde_json::to_value(&action).map_err(|_| ErrorCode::InternalError)?;
            if envelope
                .expected_revision
                .as_deref()
                .is_some_and(|value| value != revision)
            {
                return Err(ErrorCode::RevisionConflict);
            }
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
            if let Some(token) = confirmation_id(&reply)
                && !state.grants.get(token).is_some_and(|grant| {
                    grant.expires > now && grant.revision == revision && grant.consumed_by.is_none()
                })
            {
                return Err(ErrorCode::ConfirmationRequired);
            }
            return Ok(reply);
        }
        if let Some(token) = grant_id {
            let grant = state
                .grants
                .get_mut(token)
                .ok_or(ErrorCode::ConfirmationRequired)?;
            if grant.consumed_by.is_some() {
                return Err(ErrorCode::ConfirmationRequired);
            }
            grant.consumed_by = Some(id.clone());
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
            Command::EventsClose => return Err(ErrorCode::UnsupportedCapability),
            _ => state.host.dispatch(command, request).await,
        };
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
        let encoded = serde_json::to_vec(&reply).map_err(|_| ErrorCode::InternalError)?;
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
            (context.id, id),
            Cached {
                digest: hash,
                reply: encoded,
                at: now,
            },
        ));
        Ok(reply)
    }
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

pub(crate) fn error(code: ErrorCode, stamp: Stamp) -> Value {
    serde_json::to_value(ApiResult::<Value>::Err {
        ok: False,
        error: ApiError::new(code, None, None),
        stamp,
    })
    .expect("fixed API error serializes")
}

pub(crate) fn unknown_stamp() -> Stamp {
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
