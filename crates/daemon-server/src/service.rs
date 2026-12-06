use std::collections::BTreeSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{AppEvent, Command, ErrorCode, EventSubscriptionDto, Stamp};
use runtime_host::{
    CompletedProbeBatch, CompletedTrafficTick, ConfirmationBackend, ConfirmationCompletion,
    ConfirmationPrompt, DownloadedSubscription, HeadlessHost, HostConfig, HostPaths,
    PendingSubscriptionDownload, PreparedConfirmation, PreparedProbeBatch, PreparedTrafficTick,
    ProxySettings, SubscriptionDownloadCompletion, SystemProxyBackend, SystemProxyError,
    open_daemon,
};
use serde_json::Value;
use tokio::sync::watch;

use crate::WriterGuard;
use crate::contract::{
    Authenticator, Call, DaemonModule, HostAssembly, HostFactory, ModuleContext, ModuleRegistry,
    PlatformContext, PlatformExtension, PlatformSession, RunningModule, race,
};
use crate::gateway::{Gateway, HostBackend, LocalAuth};
use crate::ipc::{LocalIpc, check_deadline, local_peer};

const STOP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Default)]
pub struct Registry {
    names: BTreeSet<&'static str>,
    modules: Vec<Box<dyn DaemonModule>>,
}

impl ModuleRegistry for Registry {
    fn register(&mut self, module: Box<dyn DaemonModule>) -> Result<(), ErrorCode> {
        let name = module.name();
        if name.is_empty()
            || name.len() > 40
            || name.starts_with('-')
            || name.ends_with('-')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || !self.names.insert(name)
        {
            return Err(ErrorCode::InvalidInput);
        }
        self.modules.push(module);
        Ok(())
    }
}

impl Registry {
    async fn start(
        self,
        context: &ModuleContext,
        running: &mut Vec<Box<dyn RunningModule>>,
    ) -> Result<(), ErrorCode> {
        for module in self.modules {
            running.push(
                module
                    .start(ModuleContext {
                        commands: context.commands.clone(),
                        auth: context.auth.clone(),
                    })
                    .await?,
            );
        }
        Ok(())
    }
}

struct NativeFactory {
    auth: Arc<dyn Authenticator>,
}

impl<B: SystemProxyBackend, K: ConfirmationBackend> HostFactory<B, K> for NativeFactory {
    type Host = Gateway;

    fn acquire_writer(&self, paths: &HostPaths) -> Result<WriterGuard, ErrorCode> {
        WriterGuard::acquire(paths)
    }

    fn recover(
        &self,
        mut config: HostConfig,
        writer: WriterGuard,
        proxy: Arc<B>,
        confirmation: Arc<K>,
    ) -> Call<'_, Result<HostAssembly<Gateway>, ErrorCode>> {
        Box::pin(async move {
            config.paths = writer.paths();
            let (mut host, relay) = open_daemon(config, proxy, confirmation)?;
            host.start_event_feed()?;
            Ok(HostAssembly {
                host: Gateway::with_ipc_confirmation(
                    Box::new(HostAdapter(host)),
                    self.auth.clone(),
                    true,
                ),
                writer,
                relay,
            })
        })
    }
}

struct HostAdapter<B, K>(HeadlessHost<B, K>);

impl<B: SystemProxyBackend, K: ConfirmationBackend> HostBackend for HostAdapter<B, K> {
    fn stamp(&self) -> Stamp {
        self.0.stamp()
    }

    fn dispatch(&mut self, command: Command, request: Value) -> Call<'_, Value> {
        Box::pin(self.0.dispatch(command, request))
    }

    fn event_snapshot(&self) -> Result<EventSubscriptionDto, ErrorCode> {
        self.0.event_feed_snapshot()
    }
    fn drain_events(&mut self) -> Vec<AppEvent> {
        self.0.drain_events()
    }
    fn stop(&mut self) -> Call<'_, Result<(), ErrorCode>> {
        Box::pin(self.0.stop_public())
    }

    fn prepare_confirmation(
        &mut self,
        request: Value,
    ) -> Result<(Option<Value>, Option<PreparedConfirmation>), Value> {
        self.0.prepare_confirmation(request)
    }

    fn complete_confirmation(
        &mut self,
        completion: ConfirmationCompletion,
        accepted: bool,
    ) -> Value {
        self.0.complete_confirmation(completion, accepted)
    }

    fn prepare_subscription_download(
        &mut self,
        command: Command,
        request: Value,
    ) -> Result<(Option<Value>, Option<PendingSubscriptionDownload>), Value> {
        self.0.prepare_subscription_download(command, request)
    }

    fn complete_subscription_download(
        &mut self,
        downloaded: DownloadedSubscription,
    ) -> Call<'_, Value> {
        Box::pin(self.0.complete_subscription_download(downloaded))
    }

    fn complete_subscription_error(
        &mut self,
        completion: SubscriptionDownloadCompletion,
        code: ErrorCode,
    ) -> Value {
        self.0.complete_subscription_error(completion, code)
    }

    fn scheduled_subscription_download(
        &mut self,
        now: Instant,
    ) -> Result<Option<PendingSubscriptionDownload>, Value> {
        self.0.scheduled_subscription_download(now)
    }

    fn record_scheduled_subscription_failure(&mut self, reply: &Value) {
        self.0.record_scheduled_subscription_failure(reply);
    }

    fn probe_interval(&self) -> Duration {
        self.0.probe_interval()
    }

    fn prepare_traffic_tick(&mut self) -> Call<'_, Option<PreparedTrafficTick>> {
        Box::pin(self.0.prepare_traffic_tick())
    }

    fn complete_traffic_tick(
        &mut self,
        completed: CompletedTrafficTick,
    ) -> Result<bool, ErrorCode> {
        self.0.complete_traffic_tick(completed)
    }

    fn decode_probe_nodes(&self, request: Value) -> Result<Vec<u64>, ErrorCode> {
        self.0.decode_probe_nodes(request)
    }

    fn prepare_probe_batch(
        &mut self,
        explicit: Option<Vec<u64>>,
        already_probed: BTreeSet<u64>,
    ) -> Call<'_, Result<Option<PreparedProbeBatch>, ErrorCode>> {
        Box::pin(async move { self.0.prepare_probe_batch(explicit, &already_probed).await })
    }

    fn complete_probe_batch(
        &mut self,
        completed: CompletedProbeBatch,
        emit_events: bool,
    ) -> Call<'_, Result<bool, ErrorCode>> {
        Box::pin(self.0.complete_probe_batch(completed, emit_events))
    }

    fn finish_probe_command(&mut self) -> Result<Value, ErrorCode> {
        self.0.finish_probe_command()
    }
}

struct NoPlatformProxy;

impl SystemProxyBackend for NoPlatformProxy {
    fn read(&self) -> Result<ProxySettings, SystemProxyError> {
        Err(SystemProxyError::PermissionDenied)
    }
    fn write(&self, _: &ProxySettings) -> Result<(), SystemProxyError> {
        Err(SystemProxyError::PermissionDenied)
    }
}

struct NoConfirmation;

impl ConfirmationBackend for NoConfirmation {
    fn confirm(&self, _: ConfirmationPrompt) -> bool {
        false
    }
}

fn record(result: Result<(), ErrorCode>, first: &mut Result<(), ErrorCode>) {
    if let Err(code) = result {
        report(code);
        if first.is_ok() {
            *first = Err(code);
        }
    }
}

async fn stop_transports(
    active: &mut Vec<Box<dyn RunningModule>>,
    deadline: Instant,
    result: &mut Result<(), ErrorCode>,
) {
    for module in active.iter_mut().rev() {
        record(module.quiesce(deadline).await, result);
    }
    while let Some(module) = active.pop() {
        record(module.stop(deadline).await, result);
    }
}

pub struct DaemonOptions {
    pub paths: HostPaths,
    pub core_dir: Option<PathBuf>,
    pub socks_port: Option<u16>,
    pub probe_port: Option<u16>,
    pub proxy_enabled: Option<bool>,
}

fn resolve_core_path(core_dir: Option<PathBuf>) -> Result<PathBuf, ErrorCode> {
    let Some(dir) = core_dir else {
        return Ok(PathBuf::new());
    };
    if !cfg!(windows) {
        return Err(ErrorCode::IncompatibleVersion);
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|_| ErrorCode::InvalidInput)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(ErrorCode::InvalidInput);
        }
    }
    if !meta.is_dir() || meta.is_symlink() {
        return Err(ErrorCode::InvalidInput);
    }
    let canonical = std::fs::canonicalize(&dir).map_err(|_| ErrorCode::InvalidInput)?;
    let core = canonical.join("xray.exe");
    let core_meta = std::fs::symlink_metadata(&core).map_err(|_| ErrorCode::CoreUnavailable)?;
    if !core_meta.is_file() || core_meta.is_symlink() {
        return Err(ErrorCode::CoreUnavailable);
    }
    Ok(core)
}

pub async fn run_local(
    paths: HostPaths,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ErrorCode> {
    run_local_with_options(
        DaemonOptions {
            paths,
            core_dir: None,
            socks_port: None,
            probe_port: None,
            proxy_enabled: None,
        },
        shutdown,
    )
    .await
}

pub async fn run_local_with_session_ttl(
    paths: HostPaths,
    session_ttl: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ErrorCode> {
    let auth = Arc::new(LocalAuth::with_ttl(local_peer()?, session_ttl));
    run_local_with_options_and_auth(
        DaemonOptions {
            paths,
            core_dir: None,
            socks_port: None,
            probe_port: None,
            proxy_enabled: None,
        },
        auth,
        shutdown,
    )
    .await
}

pub async fn run_local_with_options(
    options: DaemonOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ErrorCode> {
    let auth = Arc::new(LocalAuth::new(local_peer()?));
    run_local_with_options_and_auth(options, auth, shutdown).await
}

async fn run_local_with_options_and_auth(
    options: DaemonOptions,
    auth: Arc<LocalAuth>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ErrorCode> {
    let core_path = resolve_core_path(options.core_dir)?;
    let has_core = !core_path.as_os_str().is_empty();
    let factory = NativeFactory { auth: auth.clone() };
    let mut config = HostConfig::windows(
        options.paths,
        core_path,
        "https://www.gstatic.com/generate_204",
    );
    config.proxy_enabled = options.proxy_enabled.unwrap_or(has_core);
    if let Some(socks_port) = options.socks_port {
        config.socks_port = socks_port;
    }
    if let Some(probe_port) = options.probe_port {
        config.probe_port = probe_port;
    }
    let writer = <NativeFactory as HostFactory<NoPlatformProxy, NoConfirmation>>::acquire_writer(
        &factory,
        &config.paths,
    )?;
    let (platform_stop, mut stop_requested) = watch::channel(false);
    let (ipc_failure, mut failed) = watch::channel(false);
    let gateway_slot = Arc::new(OnceLock::new());
    let mut registry = Registry::default();
    registry.register(Box::new(
        LocalIpc::new(&writer, ipc_failure.clone()).with_gateway_slot(Arc::clone(&gateway_slot)),
    ))?;

    #[cfg(windows)]
    let assembly = if has_core {
        factory
            .recover(
                config,
                writer,
                Arc::new(runtime_host::WindowsRegistryProxy),
                Arc::new(NoConfirmation),
            )
            .await?
    } else {
        factory
            .recover(
                config,
                writer,
                Arc::new(NoPlatformProxy),
                Arc::new(NoConfirmation),
            )
            .await?
    };
    #[cfg(not(windows))]
    let assembly = factory
        .recover(
            config,
            writer,
            Arc::new(NoPlatformProxy),
            Arc::new(NoConfirmation),
        )
        .await?;

    run_assembly_with_options(
        assembly,
        auth,
        registry,
        None,
        platform_stop,
        async {
            race(shutdown, async {
                let _ = stop_requested.wait_for(|requested| *requested).await;
            })
            .await;
        },
        &mut failed,
        Some(gateway_slot),
        has_core,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn run_assembly(
    assembly: HostAssembly<Gateway>,
    auth: Arc<dyn Authenticator>,
    registry: Registry,
    platform: Option<Box<dyn PlatformExtension>>,
    platform_stop: watch::Sender<bool>,
    shutdown: impl Future<Output = ()>,
    failed: &mut watch::Receiver<bool>,
) -> Result<(), ErrorCode> {
    run_assembly_with_options(
        assembly,
        auth,
        registry,
        platform,
        platform_stop,
        shutdown,
        failed,
        None,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_assembly_with_options(
    assembly: HostAssembly<Gateway>,
    auth: Arc<dyn Authenticator>,
    registry: Registry,
    platform: Option<Box<dyn PlatformExtension>>,
    platform_stop: watch::Sender<bool>,
    shutdown: impl Future<Output = ()>,
    failed: &mut watch::Receiver<bool>,
    gateway_slot: Option<Arc<OnceLock<Arc<Gateway>>>>,
    has_core: bool,
) -> Result<(), ErrorCode> {
    let HostAssembly {
        host,
        writer,
        relay,
    } = assembly;
    let gateway = Arc::new(host);
    if let Some(slot) = gateway_slot {
        let _ = slot.set(Arc::clone(&gateway));
    }
    let mut platform_session: Option<Box<dyn PlatformSession>> = None;
    let mut active = Vec::new();
    // The writer is held across platform unwind, including partial startup.
    let started = async {
        if let Some(platform) = platform {
            platform_session = Some(
                platform
                    .start(PlatformContext {
                        stop: platform_stop.clone(),
                    })
                    .await?,
            );
            if let Some(session) = platform_session.as_mut() {
                session.recover_owned().await?;
            }
        }
        registry
            .start(
                &ModuleContext {
                    commands: gateway.clone(),
                    auth,
                },
                &mut active,
            )
            .await
    }
    .await;

    let (loop_stop_tx, loop_stop_rx) = watch::channel(false);
    let mut background_loops: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    let mut result = started;
    if result.is_ok() {
        if has_core {
            let gw_probe = Arc::clone(&gateway);
            let mut stop_probe = loop_stop_rx.clone();
            background_loops.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                tick.tick().await;
                let mut last_probe = Instant::now();
                loop {
                    let proceed = race(
                        async {
                            let _ = stop_probe.wait_for(|v| *v).await;
                            false
                        },
                        async {
                            tick.tick().await;
                            true
                        },
                    )
                    .await;
                    if !proceed {
                        break;
                    }
                    let _ = gw_probe.traffic_tick().await;
                    if last_probe.elapsed() >= gw_probe.probe_interval().await {
                        gw_probe.run_scheduled_probe_cycle().await;
                        last_probe = Instant::now();
                    }
                }
            }));
            let gw_sub = Arc::clone(&gateway);
            let mut stop_sub = loop_stop_rx;
            background_loops.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                loop {
                    let proceed = race(
                        async {
                            let _ = stop_sub.wait_for(|v| *v).await;
                            false
                        },
                        async {
                            tick.tick().await;
                            true
                        },
                    )
                    .await;
                    if !proceed {
                        break;
                    }
                    gw_sub.run_scheduled_subscription_tick().await;
                }
            }));
        }
        let gateway = gateway.clone();
        let pump = async {
            let mut tick = tokio::time::interval(Duration::from_millis(25));
            loop {
                tick.tick().await;
                gateway.pump_events().await;
            }
        };
        result = race(
            async {
                shutdown.await;
                Ok(())
            },
            race(
                async {
                    let _ = failed.wait_for(|requested| *requested).await;
                    Err(ErrorCode::InternalError)
                },
                pump,
            ),
        )
        .await;
    }
    let deadline = Instant::now() + STOP_TIMEOUT;
    stop_transports(&mut active, deadline, &mut result).await;
    loop_stop_tx.send_replace(true);
    gateway.cancel_background_work();
    for mut handle in background_loops {
        match tokio::time::timeout_at(deadline.into(), &mut handle).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => record(Err(ErrorCode::InternalError), &mut result),
            Err(_) => {
                handle.abort();
                let _ = handle.await;
                record(Err(ErrorCode::DeadlineUnknown), &mut result);
            }
        }
    }
    record(gateway.drain_blocking_work(deadline).await, &mut result);
    record(gateway.stop_host().await, &mut result);
    if let Some(relay) = relay {
        record(relay.shutdown(deadline).await, &mut result);
    }
    if let Some(session) = platform_session {
        record(session.stop(deadline).await, &mut result);
    }
    record(check_deadline(deadline), &mut result);
    drop(gateway);
    drop(writer);
    result
}

pub fn report(code: ErrorCode) {
    let response = crate::gateway::error(code, crate::gateway::unknown_stamp());
    let message = response["error"]["messageKey"]
        .as_str()
        .expect("fixed error key");
    eprintln!("pcryoxy-daemon: {message}");
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::tests::{TestHost, fixture_base, require, runtime};

    type Trace = Arc<Mutex<Vec<(&'static str, &'static str)>>>;

    struct Probe {
        name: &'static str,
        fails: bool,
        trace: Trace,
    }

    impl DaemonModule for Probe {
        fn name(&self) -> &'static str {
            self.name
        }

        fn start(
            self: Box<Self>,
            _: ModuleContext,
        ) -> Call<'static, Result<Box<dyn RunningModule>, ErrorCode>> {
            Box::pin(async move {
                self.trace.lock().unwrap().push(("start", self.name));
                if self.fails {
                    return Err(ErrorCode::InternalError);
                }
                Ok(self as Box<dyn RunningModule>)
            })
        }
    }

    impl RunningModule for Probe {
        fn quiesce(&mut self, deadline: Instant) -> Call<'_, Result<(), ErrorCode>> {
            Box::pin(async move {
                self.trace.lock().unwrap().push(("quiesce", self.name));
                check_deadline(deadline)
            })
        }

        fn stop(self: Box<Self>, deadline: Instant) -> Call<'static, Result<(), ErrorCode>> {
            Box::pin(async move {
                self.trace.lock().unwrap().push(("stop", self.name));
                check_deadline(deadline)
            })
        }
    }

    #[test]
    fn startup_failure_quiesces_and_joins_only_started_modules_in_reverse_order() {
        runtime().block_on(async {
            let root = fixture_base().join(format!(".pc18-stack-{}", std::process::id()));
            let paths = HostPaths::new(&root);
            let writer = require(WriterGuard::acquire(&paths));
            let auth = Arc::new(LocalAuth::new(require(local_peer())));
            let host = Gateway::new(
                Box::new(TestHost {
                    revision: 7,
                    calls: 0,
                    events: Vec::new(),
                }),
                auth.clone(),
            );
            let trace: Trace = Default::default();
            let probe = |name, fails| {
                Box::new(Probe {
                    name,
                    fails,
                    trace: trace.clone(),
                })
            };
            let mut registry = Registry::default();
            assert!(matches!(
                registry.register(probe("../bad", false)),
                Err(ErrorCode::InvalidInput)
            ));
            require(registry.register(probe("first", false)));
            assert!(matches!(
                registry.register(probe("first", false)),
                Err(ErrorCode::InvalidInput)
            ));
            require(registry.register(probe("second", false)));
            require(registry.register(probe("fails", true)));
            let (stop, _) = watch::channel(false);
            let (_failure, mut failed) = watch::channel(false);
            let result = run_assembly(
                HostAssembly {
                    host,
                    writer,
                    relay: None,
                },
                auth,
                registry,
                None,
                stop,
                std::future::pending(),
                &mut failed,
            )
            .await;
            assert!(matches!(result, Err(ErrorCode::InternalError)));
            assert_eq!(
                *trace.lock().unwrap(),
                vec![
                    ("start", "first"),
                    ("start", "second"),
                    ("start", "fails"),
                    ("quiesce", "second"),
                    ("quiesce", "first"),
                    ("stop", "second"),
                    ("stop", "first"),
                ]
            );
            drop(require(WriterGuard::acquire(&paths)));
            std::fs::remove_dir_all(root).unwrap();
        });
    }
}
