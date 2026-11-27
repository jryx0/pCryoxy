use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use protocol_parser::{SubscriptionFetchLimits, SubscriptionFetcher};
use rustls::crypto::CryptoProvider;
use ureq::Agent;
use zeroize::{Zeroize, Zeroizing};

use crate::tls;

const MAX_REDIRECTS: u32 = 5;
const READ_CHUNK: usize = 16 * 1024;

pub enum FetchError {
    InvalidLimits,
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
/// `Debug`, `Display`, errors, or a persisted field other than this wrapper.
pub struct HttpSubscriptionFetcher {
    url: Zeroizing<String>,
    provider: Arc<CryptoProvider>,
}

impl HttpSubscriptionFetcher {
    pub fn new(url: Zeroizing<String>) -> Self {
        Self {
            url,
            provider: tls::provider(),
        }
    }

    fn agent(&self, timeout: Duration) -> Agent {
        Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(MAX_REDIRECTS)
            .http_status_as_error(true)
            .proxy(None)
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
        let mut response = self
            .agent(limits.timeout)
            .get(self.url.as_str())
            .call()
            .map_err(map_ureq)?;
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
