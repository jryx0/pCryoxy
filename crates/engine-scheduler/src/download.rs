use std::io::{Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use plugin_sdk::public_dto::SubscriptionHeader;
use rustls::crypto::CryptoProvider;
use zeroize::Zeroizing;

use crate::subscription::{FetchError, map_read, map_ureq};
use crate::tls;

#[derive(Debug)]
pub enum DownloadError {
    Fetch(FetchError),
    Cancelled,
}

impl From<FetchError> for DownloadError {
    fn from(error: FetchError) -> Self {
        Self::Fetch(error)
    }
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fetch(error) => error.fmt(formatter),
            Self::Cancelled => formatter.write_str("cancelled"),
        }
    }
}

impl std::error::Error for DownloadError {}

pub(crate) struct Transfer<'a> {
    pub url: &'a str,
    pub provider: Arc<CryptoProvider>,
    pub proxy: Option<ureq::Proxy>,
    pub user_agent: Option<&'a str>,
    pub headers: &'a [SubscriptionHeader],
    pub geo: bool,
}

/// Downloads only a fixed official Geo release. No implicit environment proxy
/// or automatic content decoding is used; the caller verifies the entity hash.
/// A supplied loopback SOCKS5h port is mandatory for every hop, without fallback.
pub fn download_geo(
    url: &str,
    local_socks_port: Option<u16>,
    output: &mut impl Write,
    max_bytes: usize,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<u64, DownloadError> {
    let path = url
        .strip_prefix("https://github.com/XTLS/Xray-rules-dat/releases/download/")
        .ok_or(FetchError::InvalidUrl)?;
    let (tag, name) = path.split_once('/').ok_or(FetchError::InvalidUrl)?;
    if tag.len() != 14
        || !tag.bytes().all(|b| b.is_ascii_digit())
        || !matches!(name, "geoip-lite.dat.gz" | "geosite.dat.gz")
        || timeout > Duration::from_secs(120)
    {
        return Err(FetchError::InvalidUrl.into());
    }
    transfer(
        Transfer {
            url,
            provider: tls::provider(),
            proxy: local_socks_port.map(local_socks_proxy).transpose()?,
            user_agent: None,
            headers: &[],
            geo: true,
        },
        output,
        max_bytes,
        timeout,
        cancelled,
    )
}

pub(crate) fn local_socks_proxy(port: u16) -> Result<ureq::Proxy, FetchError> {
    if port == 0 || port == 10808 {
        return Err(FetchError::InvalidLimits);
    }
    ureq::Proxy::new(&format!("socks5h://127.0.0.1:{port}")).map_err(|_| FetchError::InvalidLimits)
}

fn geo_redirect_allowed(url: &str) -> bool {
    url.strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|host| matches!(host, "github.com" | "release-assets.githubusercontent.com"))
}

pub(crate) fn transfer(
    request: Transfer<'_>,
    output: &mut impl Write,
    max_bytes: usize,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<u64, DownloadError> {
    if max_bytes == 0 || timeout.is_zero() {
        return Err(FetchError::InvalidLimits.into());
    }
    let limit_plus_one = u64::try_from(max_bytes)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or(FetchError::InvalidLimits)?;
    let started = Instant::now();
    let mut url = Zeroizing::new(request.url.to_owned());
    let mut forward_headers = true;
    let mut redirects = 0;
    let check = || {
        if cancelled.load(Ordering::Relaxed) {
            return Err(DownloadError::Cancelled);
        }
        timeout
            .checked_sub(started.elapsed())
            .filter(|v| !v.is_zero())
            .ok_or(DownloadError::Fetch(FetchError::Timeout))
    };
    let mut response = loop {
        let remaining = check()?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(remaining))
            .max_redirects(0)
            .http_status_as_error(true)
            .proxy(request.proxy.clone())
            .tls_config(tls::config(Arc::clone(&request.provider)))
            .build()
            .new_agent();
        let mut call = agent.get(url.as_str());
        if request.geo {
            call = call.header("Accept-Encoding", "identity");
        } else if forward_headers {
            if let Some(agent) = request.user_agent {
                call = call.header("User-Agent", agent);
            }
            for header in request.headers {
                call = call.header(header.name.as_str(), header.value.as_str());
            }
        }
        let response = call.call().map_err(map_ureq)?;
        if !response.status().is_redirection() {
            break response;
        }
        if redirects >= 5 {
            return Err(FetchError::Redirect.into());
        }
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or(FetchError::Redirect)?;
        let (next, same_origin) =
            protocol_parser::resolve_subscription_redirect(url.as_str(), location)
                .ok_or(FetchError::Redirect)?;
        if request.geo && !geo_redirect_allowed(&next) {
            return Err(FetchError::Redirect.into());
        }
        forward_headers &= same_origin;
        url = next;
        redirects += 1;
    };
    if request.geo
        && (response.status().as_u16() != 200
            || response
                .headers()
                .get_all("content-encoding")
                .iter()
                .any(|v| {
                    !v.to_str()
                        .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
                }))
    {
        return Err(FetchError::Http.into());
    }
    let mut reader = response.body_mut().as_reader().take(limit_plus_one);
    let mut buffer = Zeroizing::new([0u8; 16 * 1024]);
    let mut total = 0u64;
    loop {
        check()?;
        let read = reader.read(buffer.as_mut()).map_err(map_read)?;
        check()?;
        if read == 0 {
            return Ok(total);
        }
        total += read as u64;
        if total >= limit_plus_one {
            return Err(FetchError::TooLarge.into());
        }
        output.write_all(&buffer[..read]).map_err(map_read)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn response(status: &str, headers: &str, body: &[u8]) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let reply = format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n");
        let body = body.to_vec();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.extend(byte);
            }
            let text = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(text.contains("accept-encoding: identity\r\n"));
            stream.write_all(reply.as_bytes()).unwrap();
            // A rejected header may close the socket before its body is consumed.
            match stream.write_all(&body) {
                Ok(()) => {}
                Err(error) => assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                )),
            }
        });
        (
            format!("http://{address}/fixture?credential=do-not-render"),
            handle,
        )
    }

    fn get(
        url: &str,
        output: &mut impl Write,
        limit: usize,
        cancelled: &AtomicBool,
    ) -> Result<u64, DownloadError> {
        transfer(
            Transfer {
                url,
                provider: tls::provider(),
                proxy: None,
                user_agent: None,
                headers: &[],
                geo: true,
            },
            output,
            limit,
            Duration::from_secs(2),
            cancelled,
        )
    }

    #[test]
    fn geo_entity_is_raw_and_only_identity_200_is_accepted() {
        for (status, headers, succeeds) in [
            ("200 OK", "", true),
            ("200 OK", "Content-Encoding: identity\r\n", true),
            ("206 Partial Content", "", false),
            ("200 OK", "Content-Encoding: gzip\r\n", false),
            (
                "200 OK",
                "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
                false,
            ),
        ] {
            let body = [
                0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 3, 0x4b, 0x4c, 0x4a, 6, 0, 0xc2, 0x41, 0x24, 0x35,
                3, 0, 0, 0,
            ];
            let (url, server) = response(status, headers, &body);
            let mut output = Vec::new();
            let result = get(&url, &mut output, 64, &AtomicBool::new(false));
            assert_eq!(result.is_ok(), succeeds);
            if succeeds {
                assert_eq!(output, body);
            } else {
                assert!(output.is_empty());
                assert!(!format!("{:?}", result.unwrap_err()).contains("credential"));
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn geo_stream_limit_redirect_and_cancellation_are_fail_closed() {
        let (url, server) = response(
            "200 OK",
            "Transfer-Encoding: chunked\r\n",
            b"6\r\n123456\r\n0\r\n\r\n",
        );
        let mut output = Vec::new();
        assert!(matches!(
            get(&url, &mut output, 5, &AtomicBool::new(false)),
            Err(DownloadError::Fetch(FetchError::TooLarge))
        ));
        assert!(output.len() <= 5);
        server.join().unwrap();
        let (url, server) = response(
            "302 Found",
            "Location: http://example.invalid/x\r\nContent-Length: 0\r\n",
            b"",
        );
        assert!(matches!(
            get(&url, &mut Vec::new(), 32, &AtomicBool::new(false)),
            Err(DownloadError::Fetch(FetchError::Redirect))
        ));
        server.join().unwrap();
        assert!(matches!(
            get(
                "http://127.0.0.1:1/private",
                &mut Vec::new(),
                32,
                &AtomicBool::new(true)
            ),
            Err(DownloadError::Cancelled)
        ));
        for url in [
            "http://github.com/x",
            "https://github.com@evil.invalid/x",
            "https://release-assets.githubusercontent.com.evil.invalid/x",
        ] {
            assert!(!geo_redirect_allowed(url));
        }
        assert!(geo_redirect_allowed(
            "https://release-assets.githubusercontent.com/file"
        ));
    }

    #[test]
    fn download_entry_rejects_unpinned_sources_before_network_io() {
        for path in [
            "latest/geosite.dat.gz",
            "20261129235146/geoip-full.dat.gz",
            "20261129235146/geosite.dat.gz?token=secret",
            "../geosite.dat.gz",
        ] {
            let url = format!("https://github.com/XTLS/Xray-rules-dat/releases/download/{path}");
            let error = download_geo(
                &url,
                None,
                &mut Vec::new(),
                32,
                Duration::from_secs(1),
                &AtomicBool::new(false),
            )
            .unwrap_err();
            assert!(matches!(
                error,
                DownloadError::Fetch(FetchError::InvalidUrl)
            ));
            assert_eq!(format!("{error}"), "invalid_url");
        }
    }

    #[test]
    fn geo_local_socks_download_uses_remote_dns_and_never_bypasses_rejection() {
        let official = "https://github.com/XTLS/Xray-rules-dat/releases/download/20261129235146/geosite.dat.gz";
        for port in [0, 10808] {
            assert!(matches!(
                download_geo(
                    official,
                    Some(port),
                    &mut Vec::new(),
                    64,
                    Duration::from_secs(2),
                    &AtomicBool::new(false)
                ),
                Err(DownloadError::Fetch(FetchError::InvalidLimits))
            ));
        }
        for reject in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "proxy was not contacted");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("{error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut hello = [0; 2];
                stream.read_exact(&mut hello).unwrap();
                assert_eq!(hello[0], 5);
                let mut methods = vec![0; hello[1] as usize];
                stream.read_exact(&mut methods).unwrap();
                stream.write_all(&[5, 0]).unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).unwrap();
                assert_eq!(&header[..4], &[5, 1, 0, 3]);
                let mut host = vec![0; header[4] as usize];
                stream.read_exact(&mut host).unwrap();
                assert_eq!(
                    host,
                    if reject {
                        b"github.com".as_slice()
                    } else {
                        b"fixture.invalid".as_slice()
                    }
                );
                let mut destination_port = [0; 2];
                stream.read_exact(&mut destination_port).unwrap();
                assert_eq!(
                    u16::from_be_bytes(destination_port),
                    if reject { 443 } else { 80 }
                );
                if reject {
                    stream.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                } else {
                    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        request.extend(byte);
                        assert!(request.len() < 8192);
                    }
                    assert!(
                        String::from_utf8(request)
                            .unwrap()
                            .to_ascii_lowercase()
                            .contains("accept-encoding: identity\r\n")
                    );
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ngeo",
                        )
                        .unwrap();
                }
            });
            let mut output = Vec::new();
            if reject {
                let result = download_geo(
                    official,
                    Some(port),
                    &mut output,
                    64,
                    Duration::from_secs(2),
                    &AtomicBool::new(false),
                );
                assert!(matches!(result, Err(DownloadError::Fetch(FetchError::Io))));
                assert!(output.is_empty());
            } else {
                let count = transfer(
                    Transfer {
                        url: "http://fixture.invalid/geosite.dat.gz",
                        provider: tls::provider(),
                        proxy: Some(local_socks_proxy(port).unwrap()),
                        user_agent: None,
                        headers: &[],
                        geo: true,
                    },
                    &mut output,
                    64,
                    Duration::from_secs(2),
                    &AtomicBool::new(false),
                )
                .unwrap();
                assert_eq!(count, 3);
                assert_eq!(output, b"geo");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn geo_timeout_and_writer_errors_are_fixed_and_do_not_expose_sources() {
        struct FailedWriter;
        impl Write for FailedWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sensitive writer diagnostic"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (url, server) = response("200 OK", "", b"data");
        let error = get(&url, &mut FailedWriter, 32, &AtomicBool::new(false)).unwrap_err();
        server.join().unwrap();
        assert_eq!(error.to_string(), "io");
        assert!(!format!("{error:?}").contains("sensitive"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        let url = format!("http://{address}/secret?credential=never-render");
        let error = transfer(
            Transfer {
                url: &url,
                provider: tls::provider(),
                proxy: None,
                user_agent: None,
                headers: &[],
                geo: true,
            },
            &mut Vec::new(),
            32,
            Duration::from_millis(50),
            &AtomicBool::new(false),
        )
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(error.to_string(), "timeout");
        assert!(!format!("{error:?}").contains("credential"));
    }
}
