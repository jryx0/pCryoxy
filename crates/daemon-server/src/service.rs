use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::{AppEvent, Command, ErrorCode, EventSubscriptionDto, Stamp};
use runtime_host::{
    ConfirmationBackend, ConfirmationPrompt, ConnectionRelay, HeadlessHost, HostConfig, HostPaths,
    ProxySettings, SystemProxyBackend, SystemProxyError, open_headless,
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
            let mut host = open_headless(config, proxy, confirmation)?;
            host.start_event_feed()?;
            let relay = ConnectionRelay::new(Some(host.config().paths.logs_dir()));
            host.attach_connection_relay(relay.clone());
            Ok(HostAssembly {
                host: Gateway::new(Box::new(HostAdapter(host)), self.auth.clone()),
                writer,
                relay: Some(relay),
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

pub async fn run_local(
    paths: HostPaths,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ErrorCode> {
    let auth = Arc::new(LocalAuth::new(local_peer()?));
    let factory = NativeFactory { auth: auth.clone() };
    let config = HostConfig::windows(
        paths,
        std::path::PathBuf::new(),
        "https://connectivitycheck.gstatic.com/generate_204",
    );
    let writer = <NativeFactory as HostFactory<NoPlatformProxy, NoConfirmation>>::acquire_writer(
        &factory,
        &config.paths,
    )?;
    let (platform_stop, mut stop_requested) = watch::channel(false);
    let (ipc_failure, mut failed) = watch::channel(false);
    let mut registry = Registry::default();
    registry.register(Box::new(LocalIpc::new(&writer, ipc_failure.clone())))?;
    let assembly = factory
        .recover(
            config,
            writer,
            Arc::new(NoPlatformProxy),
            Arc::new(NoConfirmation),
        )
        .await?;

    run_assembly(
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
    )
    .await
}

async fn run_assembly(
    assembly: HostAssembly<Gateway>,
    auth: Arc<dyn Authenticator>,
    registry: Registry,
    platform: Option<Box<dyn PlatformExtension>>,
    platform_stop: watch::Sender<bool>,
    shutdown: impl Future<Output = ()>,
    failed: &mut watch::Receiver<bool>,
) -> Result<(), ErrorCode> {
    let HostAssembly {
        host,
        writer,
        relay,
    } = assembly;
    let gateway = Arc::new(host);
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

    let mut result = started;
    if result.is_ok() {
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
