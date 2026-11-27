use std::sync::Arc;
use std::time::{Duration, Instant};

use plugin_xray::ProbeRoute;
use rustls::crypto::CryptoProvider;
use ureq::{Agent, Proxy, ProxyProtocol};

use crate::tls;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailure {
    Timeout,
    Rejected,
    Transport,
}

pub type ProbeResult = Result<Duration, ProbeFailure>;

pub trait ProbeTransport: Send + Sync + 'static {
    fn probe(&self, route: &ProbeRoute, target: &str, timeout: Duration) -> ProbeResult;
}

pub struct Http204Prober {
    provider: Arc<CryptoProvider>,
}

impl Default for Http204Prober {
    fn default() -> Self {
        Self::new()
    }
}

impl Http204Prober {
    pub fn new() -> Self {
        Self {
            provider: tls::provider(),
        }
    }

    fn agent(&self, route: &ProbeRoute, timeout: Duration) -> Result<Agent, ProbeFailure> {
        let proxy = Proxy::builder(ProxyProtocol::Socks5)
            .host(&route.endpoint().ip().to_string())
            .port(route.endpoint().port())
            .username(route.username())
            .password(route.password())
            .build()
            .map_err(|_| ProbeFailure::Transport)?;
        let tls = tls::config(Arc::clone(&self.provider));
        Ok(Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(3)
            .http_status_as_error(false)
            .proxy(Some(proxy))
            .tls_config(tls)
            .build()
            .new_agent())
    }
}

impl ProbeTransport for Http204Prober {
    fn probe(&self, route: &ProbeRoute, target: &str, timeout: Duration) -> ProbeResult {
        let agent = self.agent(route, timeout)?;
        let started = Instant::now();
        let response = agent.get(target).call().map_err(|error| match error {
            ureq::Error::Timeout(_) => ProbeFailure::Timeout,
            ureq::Error::TooManyRedirects
            | ureq::Error::RedirectFailed
            | ureq::Error::Tls(_)
            | ureq::Error::Pem(_)
            | ureq::Error::Rustls(_) => ProbeFailure::Rejected,
            _ => ProbeFailure::Transport,
        })?;
        if response.status().as_u16() == 204 {
            Ok(started.elapsed())
        } else {
            Err(ProbeFailure::Rejected)
        }
    }
}
