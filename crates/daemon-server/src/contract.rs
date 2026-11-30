use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use plugin_sdk::public_dto::{AppEvent, Command, ErrorCode};
use runtime_host::{
    ConfirmationBackend, ConfirmationPrompt, HostConfig, HostPaths, SystemProxyBackend,
};

pub use crate::WriterGuard;

pub type Call<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum Peer {
    #[cfg(target_os = "linux")]
    Unix(u32),
    #[cfg(windows)]
    Windows { sid: String, session: u32 },
}

pub struct TransportEvidence(pub(crate) Peer);

#[derive(Clone)]
pub struct AuthContext {
    pub(crate) peer: Peer,
    pub(crate) id: u64,
    expires: Instant,
    active: Arc<AtomicBool>,
}

impl AuthContext {
    pub(crate) fn new(peer: Peer, id: u64, expires: Instant) -> Self {
        Self {
            peer,
            id,
            expires,
            active: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ErrorCode> {
        if self.active.load(Ordering::Acquire) && Instant::now() < self.expires {
            Ok(())
        } else {
            Err(ErrorCode::PermissionDenied)
        }
    }

    pub(crate) fn revoke(&self) {
        self.active.store(false, Ordering::Release);
    }

    pub(crate) fn expires(&self) -> Instant {
        self.expires
    }
}

pub struct EventSubscription {
    pub stream_id: String,
    pub sequence: u64,
}

pub trait Authenticator: Send + Sync {
    fn authenticate(&self, evidence: TransportEvidence)
    -> Call<'_, Result<AuthContext, ErrorCode>>;
    fn authorize(&self, context: &AuthContext, command: Command) -> Result<(), ErrorCode>;
}

pub trait EventStream: Send {
    fn next(&mut self) -> Call<'_, Result<Option<AppEvent>, ErrorCode>>;
}

pub trait CommandGateway: Send + Sync {
    fn dispatch(
        &self,
        context: AuthContext,
        command: Command,
        request: serde_json::Value,
    ) -> Call<'_, serde_json::Value>;
    fn subscribe(
        &self,
        context: AuthContext,
        subscription: EventSubscription,
    ) -> Call<'_, Result<Box<dyn EventStream>, ErrorCode>>;
}

pub struct ModuleContext {
    pub commands: Arc<dyn CommandGateway>,
    pub auth: Arc<dyn Authenticator>,
}

pub trait RunningModule: Send {
    fn quiesce(&mut self, deadline: Instant) -> Call<'_, Result<(), ErrorCode>>;
    fn stop(self: Box<Self>, deadline: Instant) -> Call<'static, Result<(), ErrorCode>>;
}

pub trait DaemonModule: Send {
    fn name(&self) -> &'static str;
    fn start(
        self: Box<Self>,
        context: ModuleContext,
    ) -> Call<'static, Result<Box<dyn RunningModule>, ErrorCode>>;
}

pub trait ModuleRegistry {
    fn register(&mut self, module: Box<dyn DaemonModule>) -> Result<(), ErrorCode>;
}

pub struct HostAssembly<H> {
    pub(crate) host: H,
    pub(crate) writer: WriterGuard,
    pub(crate) relay: Option<Arc<runtime_host::ConnectionRelay>>,
}

pub trait HostFactory<B, K>
where
    B: SystemProxyBackend,
    K: ConfirmationBackend,
{
    type Host: CommandGateway;

    fn acquire_writer(&self, paths: &HostPaths) -> Result<WriterGuard, ErrorCode>;
    fn recover(
        &self,
        config: HostConfig,
        writer: WriterGuard,
        proxy: Arc<B>,
        confirmation: Arc<K>,
    ) -> Call<'_, Result<HostAssembly<Self::Host>, ErrorCode>>;
}

pub struct PlatformContext {
    pub(crate) stop: tokio::sync::watch::Sender<bool>,
}

impl PlatformContext {
    pub fn request_stop(&self) {
        self.stop.send_replace(true);
    }
}

pub enum PlatformEvent {
    StopRequested,
    SessionChanged,
}

pub trait PlatformSession: Send {
    fn recover_owned(&mut self) -> Call<'_, Result<(), ErrorCode>>;
    fn handle(&mut self, event: PlatformEvent) -> Call<'_, Result<(), ErrorCode>>;
    fn stop(self: Box<Self>, deadline: Instant) -> Call<'static, Result<(), ErrorCode>>;
}

pub trait PlatformExtension: Send {
    fn start(
        self: Box<Self>,
        context: PlatformContext,
    ) -> Call<'static, Result<Box<dyn PlatformSession>, ErrorCode>>;
}

// PC-20 owns construction and the on-wire proof format; neither is enabled here.
pub struct Challenge {
    _reserved: (),
}

pub struct ChallengeProof {
    _reserved: (),
}

pub struct VerifiedWebConfirmation {
    _reserved: (),
}

pub trait WebConfirmationAuthority: Send + Sync {
    fn begin(
        &self,
        context: &AuthContext,
        prompt: &ConfirmationPrompt,
    ) -> Result<Challenge, ErrorCode>;
    fn verify(
        &self,
        context: AuthContext,
        proof: ChallengeProof,
    ) -> Call<'_, Result<VerifiedWebConfirmation, ErrorCode>>;
}

pub(crate) async fn race<T>(first: impl Future<Output = T>, second: impl Future<Output = T>) -> T {
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    std::future::poll_fn(|cx| match first.as_mut().poll(cx) {
        std::task::Poll::Ready(value) => std::task::Poll::Ready(value),
        std::task::Poll::Pending => second.as_mut().poll(cx),
    })
    .await
}
