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
        let proxy = Proxy::builder(ProxyProtocol::Socks5h)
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

#[cfg(test)]
mod tests {
    use super::*;
    use core_ir::NodeId;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use zeroize::Zeroizing;

    #[test]
    fn socks_proxy_resolves_target_hostname_remotely() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut header = [0; 2];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 5);
            let mut methods = vec![0; usize::from(header[1])];
            socket.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&2));
            socket.write_all(&[5, 2]).unwrap();
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 1);
            let mut username = vec![0; usize::from(header[1])];
            socket.read_exact(&mut username).unwrap();
            let mut length = [0; 1];
            socket.read_exact(&mut length).unwrap();
            let mut password = vec![0; usize::from(length[0])];
            socket.read_exact(&mut password).unwrap();
            socket.write_all(&[1, 0]).unwrap();
            let mut request = [0; 5];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 3]);
            let mut domain = vec![0; usize::from(request[4])];
            socket.read_exact(&mut domain).unwrap();
            assert_eq!(domain, b"probe.example.invalid");
            let mut port = [0; 2];
            socket.read_exact(&mut port).unwrap();
            assert_eq!(u16::from_be_bytes(port), 80);
            socket
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut buffer = [0; 1024];
            assert!(socket.read(&mut buffer).unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let route = ProbeRoute::new(
            NodeId(1),
            endpoint,
            Zeroizing::new("user".into()),
            Zeroizing::new("pass".into()),
        );
        assert!(
            Http204Prober::new()
                .probe(
                    &route,
                    "http://probe.example.invalid/",
                    Duration::from_secs(5)
                )
                .is_ok()
        );
        server.join().unwrap();
    }
}
