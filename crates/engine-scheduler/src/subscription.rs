use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::SubscriptionHeader;
use protocol_parser::{SubscriptionFetchLimits, SubscriptionFetcher};
use rustls::crypto::CryptoProvider;
use ureq::Agent;
use zeroize::{Zeroize, Zeroizing};

use crate::tls;

const MAX_REDIRECTS: u32 = 5;
const READ_CHUNK: usize = 16 * 1024;

pub enum FetchError {
    InvalidLimits,
    InvalidUrl,
    Timeout,
    Redirect,
    Tls,
    Http,
    Io,
    TooLarge,
}

impl FetchError {
    fn fixed_name(&self) -> &'static str {
        match self {
            Self::InvalidLimits => "invalid_limits",
            Self::InvalidUrl => "invalid_url",
            Self::Timeout => "timeout",
            Self::Redirect => "redirect",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Io => "io",
            Self::TooLarge => "too_large",
        }
    }
}

impl fmt::Debug for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.fixed_name())
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.fixed_name())
    }
}

impl std::error::Error for FetchError {}

fn map_ureq(error: ureq::Error) -> FetchError {
    match error {
        ureq::Error::BadUri(_) => FetchError::InvalidUrl,
        ureq::Error::Timeout(_) => FetchError::Timeout,
        ureq::Error::TooManyRedirects
        | ureq::Error::RedirectFailed
        | ureq::Error::RequireHttpsOnly(_) => FetchError::Redirect,
        ureq::Error::Tls(_)
        | ureq::Error::Pem(_)
        | ureq::Error::Rustls(_)
        | ureq::Error::InvalidProxyUrl => FetchError::Tls,
        ureq::Error::Io(_) | ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => {
            FetchError::Io
        }
        _ => FetchError::Http,
    }
}

/// Synchronous host-owned subscription fetcher. The URL never appears in
/// `Debug`, `Display`, or errors.
pub struct HttpSubscriptionFetcher {
    url: Zeroizing<String>,
    provider: Arc<CryptoProvider>,
    proxy: Option<ureq::Proxy>,
    user_agent: Option<String>,
    headers: Vec<SubscriptionHeader>,
}

pub fn valid_subscription_headers(
    user_agent: Option<&str>,
    headers: &[SubscriptionHeader],
) -> bool {
    if user_agent.is_some_and(|value| {
        value.len() > 256 || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
    }) || headers.len() > 16
    {
        return false;
    }
    let mut names = std::collections::HashSet::new();
    for header in headers {
        let name = header.name.as_bytes();
        if name.is_empty()
            || name.len() > 64
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
        {
            return false;
        }
        let lower = header.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-authorization"
                | "upgrade"
                | "te"
        ) || (lower == "user-agent" && user_agent.is_some())
            || !names.insert(lower)
        {
            return false;
        }
        let value = header.value.as_str().as_bytes();
        if value.len() > 512
            || value
                .iter()
                .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
        {
            return false;
        }
    }
    true
}

impl HttpSubscriptionFetcher {
    pub fn new(url: Zeroizing<String>) -> Self {
        Self {
            url,
            provider: tls::provider(),
            proxy: None,
            user_agent: None,
            headers: Vec::new(),
        }
    }

    pub fn via_local_socks(url: Zeroizing<String>, port: u16) -> Result<Self, FetchError> {
        if port == 0 || port == 10808 {
            return Err(FetchError::InvalidLimits);
        }
        let proxy = ureq::Proxy::new(&format!("socks5h://127.0.0.1:{port}"))
            .map_err(|_| FetchError::InvalidLimits)?;
        Ok(Self {
            url,
            provider: tls::provider(),
            proxy: Some(proxy),
            user_agent: None,
            headers: Vec::new(),
        })
    }

    pub fn with_headers(
        mut self,
        user_agent: Option<String>,
        headers: Vec<SubscriptionHeader>,
    ) -> Result<Self, FetchError> {
        if !valid_subscription_headers(user_agent.as_deref(), &headers) {
            return Err(FetchError::InvalidLimits);
        }
        self.user_agent = user_agent;
        self.headers = headers;
        Ok(self)
    }

    fn agent(&self, timeout: Duration) -> Agent {
        Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(true)
            .proxy(self.proxy.clone())
            .tls_config(tls::config(Arc::clone(&self.provider)))
            .build()
            .new_agent()
    }
}

impl SubscriptionFetcher for HttpSubscriptionFetcher {
    type Error = FetchError;

    fn fetch(
        &mut self,
        limits: SubscriptionFetchLimits,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        if limits.max_bytes == 0 || limits.timeout.is_zero() {
            return Err(FetchError::InvalidLimits);
        }
        let limit_plus_one = u64::try_from(limits.max_bytes)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(FetchError::InvalidLimits)?;
        let started = Instant::now();
        let mut url = self.url.clone();
        let mut forward_headers = true;
        let mut redirects = 0;
        let mut response = loop {
            let timeout = limits
                .timeout
                .checked_sub(started.elapsed())
                .ok_or(FetchError::Timeout)?;
            if timeout.is_zero() {
                return Err(FetchError::Timeout);
            }
            let agent = self.agent(timeout);
            let mut request = agent.get(url.as_str());
            if forward_headers {
                if let Some(user_agent) = &self.user_agent {
                    request = request.header("User-Agent", user_agent.as_str());
                }
                for header in &self.headers {
                    request = request.header(header.name.as_str(), header.value.as_str());
                }
            }
            let response = request.call().map_err(map_ureq)?;
            if !response.status().is_redirection() {
                break response;
            }
            if redirects >= MAX_REDIRECTS {
                return Err(FetchError::Redirect);
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or(FetchError::Redirect)?;
            let (next, same_origin) =
                protocol_parser::resolve_subscription_redirect(url.as_str(), location)
                    .ok_or(FetchError::Redirect)?;
            forward_headers &= same_origin;
            url = next;
            redirects += 1;
        };
        let mut reader = response.body_mut().as_reader().take(limit_plus_one);
        let mut body = Zeroizing::new(Vec::with_capacity(limits.max_bytes.min(READ_CHUNK)));
        let mut buffer = Zeroizing::new([0u8; READ_CHUNK]);
        loop {
            let read = reader.read(buffer.as_mut()).map_err(map_read)?;
            if read == 0 {
                break;
            }
            if body.len().saturating_add(read) > limits.max_bytes {
                body.zeroize();
                buffer.zeroize();
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&buffer[..read]);
        }
        Ok(body)
    }
}

fn map_read(error: std::io::Error) -> FetchError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        FetchError::Timeout
    } else {
        FetchError::Io
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;
    use std::time::{Duration, Instant};

    use zeroize::Zeroizing;

    fn header(name: &str, value: &str) -> SubscriptionHeader {
        SubscriptionHeader {
            name: name.to_owned(),
            value: plugin_sdk::public_dto::SubscriptionHeaderValue::new(value.to_owned()),
        }
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 8192 {
            let count = stream.read(&mut chunk).unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&chunk[..count]);
        }
        bytes
    }

    #[test]
    fn request_headers_enforce_bounds_and_reserved_names() {
        assert!(valid_subscription_headers(
            Some("fixture-agent"),
            &[header("X-Token", "fixture")]
        ));
        assert!(!valid_subscription_headers(Some("bad\r\nagent"), &[]));
        assert!(!valid_subscription_headers(Some(&"a".repeat(257)), &[]));
        for name in [
            "Host",
            "CONTENT-LENGTH",
            "Transfer-Encoding",
            "Connection",
            "Proxy-Authorization",
            "Upgrade",
            "TE",
        ] {
            assert!(!valid_subscription_headers(
                None,
                &[header(name, "fixture")]
            ));
        }
        assert!(!valid_subscription_headers(
            None,
            &[header("bad name", "fixture")]
        ));
        assert!(!valid_subscription_headers(
            None,
            &[header("x-test", "bad\r\nheader")]
        ));
        assert!(!valid_subscription_headers(
            None,
            &[header("x-test", &"a".repeat(513))]
        ));
        assert!(!valid_subscription_headers(
            None,
            &[header("X-Test", "a"), header("x-test", "b")]
        ));
        assert!(!valid_subscription_headers(
            Some("fixture-agent"),
            &[header("user-agent", "other")]
        ));
        let too_many = (0..17)
            .map(|i| header(&format!("x-test-{i}"), "a"))
            .collect::<Vec<_>>();
        assert!(!valid_subscription_headers(None, &too_many));
    }

    #[test]
    fn redirect_keeps_headers_only_on_the_original_origin() {
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let other_port = other.local_addr().unwrap().port();
        assert_ne!(origin_port, 10808);
        assert_ne!(other_port, 10808);
        let server = thread::spawn(move || {
            for path in ["/same", "other"] {
                let (mut stream, _) = origin.accept().unwrap();
                let request = read_request(&mut stream);
                assert!(
                    request
                        .windows(b"fixture-token".len())
                        .any(|part| part == b"fixture-token")
                );
                assert!(
                    request
                        .windows(b"fixture-agent".len())
                        .any(|part| part == b"fixture-agent")
                );
                if path == "/same" {
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /same\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                } else {
                    write!(stream, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other_port}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            }
            let (mut stream, _) = other.accept().unwrap();
            let request = read_request(&mut stream);
            assert!(
                !request
                    .windows(b"fixture-token".len())
                    .any(|part| part == b"fixture-token")
            );
            assert!(
                !request
                    .windows(b"fixture-agent".len())
                    .any(|part| part == b"fixture-agent")
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(format!(
            "http://127.0.0.1:{origin_port}/first"
        )))
        .with_headers(
            Some("fixture-agent".into()),
            vec![header("X-Token", "fixture-token")],
        )
        .unwrap();
        let body = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 32,
                timeout: Duration::from_secs(3),
            })
            .unwrap();
        assert_eq!(&body[..], b"ok");
        server.join().unwrap();
    }

    fn one_response(
        body: Vec<u8>,
        chunked: bool,
        delay: Duration,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            thread::sleep(delay);
            use std::io::Write;
            if chunked {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
                let _ = stream.write_all(b"\r\n0\r\n\r\n");
            } else {
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(&body);
            }
        });
        (
            format!("http://127.0.0.1:{port}/subscription?token=secret"),
            handle,
        )
    }

    #[test]
    fn streaming_body_is_bounded_without_content_length() {
        let (url, server) = one_response(b"123456".to_vec(), true, Duration::ZERO);
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(url));
        let limits = SubscriptionFetchLimits {
            max_bytes: 5,
            timeout: Duration::from_secs(2),
        };
        assert!(matches!(fetcher.fetch(limits), Err(FetchError::TooLarge)));
        server.join().unwrap();
    }

    #[test]
    fn a_valid_stream_is_returned_zeroized() {
        let (url, server) = one_response(b"12345".to_vec(), false, Duration::ZERO);
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(url));
        let body = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 5,
                timeout: Duration::from_secs(2),
            })
            .unwrap();
        assert_eq!(&body[..], b"12345");
        server.join().unwrap();
    }

    #[test]
    fn socks_proxy_uses_only_the_supplied_loopback_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut hello = [0; 2];
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello[0], 5);
            let mut methods = vec![0; hello[1] as usize];
            stream.read_exact(&mut methods).unwrap();
            stream.write_all(&[5, 0]).unwrap();
            let mut header = [0; 4];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(&header[..3], &[5, 1, 0]);
            let address_len = match header[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut length = [0];
                    stream.read_exact(&mut length).unwrap();
                    length[0] as usize
                }
                _ => panic!("invalid SOCKS address type"),
            };
            let mut address = vec![0; address_len + 2];
            stream.read_exact(&mut address).unwrap();
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let mut fetcher = HttpSubscriptionFetcher::via_local_socks(
            Zeroizing::new("http://fixture.invalid/subscription".to_owned()),
            port,
        )
        .unwrap();
        let result = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 10,
                timeout: Duration::from_secs(2),
            })
            .unwrap();
        assert_eq!(&result[..], b"ok");
        server.join().unwrap();
        assert!(
            HttpSubscriptionFetcher::via_local_socks(
                Zeroizing::new("http://fixture.invalid".to_owned()),
                10808,
            )
            .is_err()
        );
    }

    #[test]
    fn global_timeout_and_errors_never_render_the_url() {
        let (url, server) = one_response(b"ok".to_vec(), false, Duration::from_millis(300));
        let secret_url = url.clone();
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(url));
        let started = Instant::now();
        let error = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 10,
                timeout: Duration::from_millis(40),
            })
            .unwrap_err();
        assert!(matches!(error, FetchError::Timeout));
        assert!(started.elapsed() < Duration::from_millis(250));
        let rendered = format!("{error:?} | {error}");
        assert_eq!(rendered, "timeout | timeout");
        assert!(!rendered.contains(&secret_url));
        server.join().unwrap();
    }

    #[test]
    fn redirects_are_bounded_and_connection_errors_are_fixed() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 512];
                let _ = stream.read(&mut request);
                write!(
                    stream,
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/again\r\nContent-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
        });
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(format!(
            "http://127.0.0.1:{port}/?credential=forbidden"
        )));
        let error = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 8,
                timeout: Duration::from_secs(2),
            })
            .unwrap_err();
        assert!(matches!(error, FetchError::Redirect));
        assert_eq!(error.to_string(), "redirect");
        server.join().unwrap();

        let unused = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = unused.local_addr().unwrap().port();
        drop(unused);
        let mut fetcher = HttpSubscriptionFetcher::new(Zeroizing::new(format!(
            "http://127.0.0.1:{closed_port}/secret"
        )));
        let error = fetcher
            .fetch(SubscriptionFetchLimits {
                max_bytes: 8,
                timeout: Duration::from_millis(200),
            })
            .unwrap_err();
        assert!(!format!("{error:?}").contains("secret"));
    }
}
