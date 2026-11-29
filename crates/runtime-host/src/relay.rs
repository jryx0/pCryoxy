//! Observing relay placed in front of the core's business inbounds.
//!
//! The relay owns the user-facing proxy ports, forwards every accepted TCP
//! connection to the core's internal loopback port and records one
//! lifecycle entry per connection (owning process, target, outbound, exact
//! byte counts, duration and final status). Credentials carried by the proxy
//! handshake are forwarded verbatim but never stored.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use core_ir::{Action, DomainMatch, IpCidr, IpMatch, Match, Network, Snapshot};
use plugin_sdk::public_dto::{
    ConnectionLogEntry, ConnectionNetwork, ConnectionStatus, CoreSettingsDto, DomainStrategy,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

use crate::host::iso_utc_now;
use crate::persistence::open_log_file;

pub const CONNECTION_LOG_CAPACITY: usize = 500;
const ACCESS_LOG_NAME: &str = "access.jsonl";
const ACCESS_LOG_ROTATED: &str = "access.jsonl.1";
const ACCESS_LOG_MAX_BYTES: u64 = 8 * 1024 * 1024;
const WRITER_QUEUE: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_HEAD_LIMIT: usize = 16 * 1024;
const UNKNOWN: &str = "unknown";
const DIRECT_LABEL: &str = "直连";
const REJECT_LABEL: &str = "拒绝";

struct RecordDetail {
    target: String,
    network: ConnectionNetwork,
    outbound: String,
    status: ConnectionStatus,
    ended_at: Option<String>,
    duration_ms: Option<u64>,
}

pub(crate) struct ConnectionRecord {
    id: u64,
    started_at: String,
    started: Instant,
    process_name: String,
    pid: Option<u32>,
    uplink: AtomicU64,
    downlink: AtomicU64,
    detail: Mutex<RecordDetail>,
}

impl ConnectionRecord {
    fn view(&self) -> ConnectionLogEntry {
        let detail = self
            .detail
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let duration = detail
            .duration_ms
            .unwrap_or_else(|| self.started.elapsed().as_millis() as u64);
        ConnectionLogEntry {
            id: self.id.to_string(),
            started_at: self.started_at.clone(),
            ended_at: detail.ended_at.clone(),
            duration_ms: duration.to_string(),
            process_name: self.process_name.clone(),
            pid: self.pid,
            target: detail.target.clone(),
            network: detail.network,
            outbound: detail.outbound.clone(),
            uplink_bytes: self.uplink.load(Ordering::Relaxed).to_string(),
            downlink_bytes: self.downlink.load(Ordering::Relaxed).to_string(),
            status: detail.status,
        }
    }

    fn describe(&self, target: String, network: ConnectionNetwork, outbound: String) {
        let mut detail = self
            .detail
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        detail.target = target;
        detail.network = network;
        detail.outbound = outbound;
    }
}

struct LogState {
    next_id: u64,
    records: VecDeque<Arc<ConnectionRecord>>,
}

/// Bounded in-memory connection history plus a best-effort JSONL sink.
/// The sink is fed through a bounded queue with `try_send`, so a slow or
/// failing disk can only drop log lines and never stalls forwarding.
pub struct ConnectionLog {
    state: Mutex<LogState>,
    writer: Option<SyncSender<Vec<u8>>>,
}

impl ConnectionLog {
    pub fn new(log_dir: Option<PathBuf>) -> Self {
        let writer = log_dir.and_then(|dir| {
            let (sender, receiver) = sync_channel(WRITER_QUEUE);
            std::thread::Builder::new()
                .name("pcryoxy-access-log".to_owned())
                .spawn(move || write_access_log(&dir, receiver))
                .ok()
                .map(|_| sender)
        });
        Self {
            state: Mutex::new(LogState {
                next_id: 1,
                records: VecDeque::with_capacity(CONNECTION_LOG_CAPACITY),
            }),
            writer,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn open(
        &self,
        process_name: Option<String>,
        pid: Option<u32>,
    ) -> Arc<ConnectionRecord> {
        let mut state = self.lock();
        let record = Arc::new(ConnectionRecord {
            id: state.next_id,
            started_at: iso_utc_now(),
            started: Instant::now(),
            process_name: process_name.unwrap_or_else(|| UNKNOWN.to_owned()),
            pid,
            uplink: AtomicU64::new(0),
            downlink: AtomicU64::new(0),
            detail: Mutex::new(RecordDetail {
                target: UNKNOWN.to_owned(),
                network: ConnectionNetwork::Tcp,
                outbound: UNKNOWN.to_owned(),
                status: ConnectionStatus::Active,
                ended_at: None,
                duration_ms: None,
            }),
        });
        state.next_id += 1;
        if state.records.len() >= CONNECTION_LOG_CAPACITY {
            let finished = state.records.iter().position(|entry| {
                entry
                    .detail
                    .lock()
                    .map(|detail| detail.status != ConnectionStatus::Active)
                    .unwrap_or(true)
            });
            state.records.remove(finished.unwrap_or(0));
        }
        state.records.push_back(record.clone());
        record
    }

    pub(crate) fn finish(&self, record: &ConnectionRecord, status: ConnectionStatus) {
        {
            let mut detail = record
                .detail
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            detail.status = status;
            detail.ended_at = Some(iso_utc_now());
            detail.duration_ms = Some(record.started.elapsed().as_millis() as u64);
        }
        if let Some(writer) = &self.writer
            && let Ok(mut line) = serde_json::to_vec(&record.view())
        {
            line.push(b'\n');
            // A full queue or a dead writer only drops this line.
            let _ = writer.try_send(line);
        }
    }

    /// Newest entries first.
    pub fn snapshot(&self) -> Vec<ConnectionLogEntry> {
        self.lock()
            .records
            .iter()
            .rev()
            .map(|record| record.view())
            .collect()
    }

    pub fn clear(&self) {
        self.lock().records.clear();
    }
}

fn write_access_log(dir: &std::path::Path, receiver: Receiver<Vec<u8>>) {
    use std::io::{Seek, SeekFrom, Write};
    let mut file: Option<std::fs::File> = None;
    while let Ok(line) = receiver.recv() {
        let size = match file.as_ref() {
            Some(current) => current.metadata().map(|meta| meta.len()).unwrap_or(0),
            None => std::fs::symlink_metadata(dir.join(ACCESS_LOG_NAME))
                .map(|meta| meta.len())
                .unwrap_or(0),
        };
        if size.saturating_add(line.len() as u64) > ACCESS_LOG_MAX_BYTES {
            drop(file.take());
            let rotated = dir.join(ACCESS_LOG_ROTATED);
            let _ = std::fs::remove_file(&rotated);
            let _ = std::fs::rename(dir.join(ACCESS_LOG_NAME), &rotated);
        }
        if file.is_none() {
            file = open_log_file(dir, ACCESS_LOG_NAME).ok();
        }
        let Some(current) = file.as_mut() else {
            continue;
        };
        if current.seek(SeekFrom::End(0)).is_err() || current.write_all(&line).is_err() {
            file = None;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Destination {
    Domain(String),
    Ip(IpAddr),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    No,
    Maybe,
    Yes,
}

struct OutboundRule {
    when: Match,
    label: String,
}

/// Read-only mirror of the routing table used to name the outbound that a
/// connection is expected to take. Conditions the relay cannot evaluate
/// locally (geosite/geoip, sniffing, DNS resolution) never guess: every
/// candidate that may apply is reported, joined by " / ".
#[derive(Default)]
pub struct OutboundTable {
    rules: Vec<OutboundRule>,
    resolves_domains: bool,
    sniffing: bool,
}

impl OutboundTable {
    pub(crate) fn build(
        snapshot: &Snapshot,
        settings: &CoreSettingsDto,
        selected: impl Fn(core_ir::GroupId) -> Option<core_ir::NodeId>,
    ) -> Self {
        let node_label = |id: core_ir::NodeId| {
            snapshot
                .nodes
                .iter()
                .find(|node| node.id == id)
                .map(|node| node.display_name.as_str().to_owned())
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| format!("node-{}", id.0))
        };
        let rules = snapshot
            .rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| OutboundRule {
                when: rule.when.clone(),
                label: match rule.action {
                    Action::Direct => DIRECT_LABEL.to_owned(),
                    Action::Reject => REJECT_LABEL.to_owned(),
                    Action::Node(id) => node_label(id),
                    Action::Group(id) => {
                        let group = snapshot
                            .groups
                            .iter()
                            .find(|group| group.id == id)
                            .map(|group| group.name.as_str().to_owned())
                            .unwrap_or_else(|| format!("group-{}", id.0));
                        match selected(id) {
                            Some(node) => format!("{group} → {}", node_label(node)),
                            None => group,
                        }
                    }
                },
            })
            .collect();
        Self {
            rules,
            resolves_domains: !matches!(settings.domain_strategy, DomainStrategy::AsIs),
            sniffing: settings.sniffing_enabled,
        }
    }

    pub(crate) fn resolve(
        &self,
        destination: &Destination,
        port: Option<u16>,
        network: ConnectionNetwork,
    ) -> String {
        let mut candidates: Vec<&str> = Vec::new();
        let mut decided = false;
        for rule in &self.rules {
            let verdict = self.evaluate(&rule.when, destination, port, network);
            if verdict == Verdict::No {
                continue;
            }
            if !candidates.contains(&rule.label.as_str()) {
                candidates.push(&rule.label);
            }
            if verdict == Verdict::Yes {
                decided = true;
                break;
            }
        }
        if !decided && !candidates.contains(&REJECT_LABEL) {
            candidates.push(REJECT_LABEL);
        }
        candidates.join(" / ")
    }

    fn evaluate(
        &self,
        when: &Match,
        destination: &Destination,
        port: Option<u16>,
        network: ConnectionNetwork,
    ) -> Verdict {
        let mut verdict = Verdict::Yes;
        if !when.domains.is_empty() {
            verdict = verdict.min(match destination {
                Destination::Domain(host) => {
                    if when.domains.iter().any(|item| domain_matches(item, host)) {
                        Verdict::Yes
                    } else if when
                        .domains
                        .iter()
                        .any(|item| matches!(item, DomainMatch::GeoSite(_)))
                    {
                        Verdict::Maybe
                    } else {
                        Verdict::No
                    }
                }
                Destination::Ip(_) if self.sniffing => Verdict::Maybe,
                Destination::Ip(_) => Verdict::No,
                Destination::Unknown => Verdict::Maybe,
            });
        }
        if !when.ips.is_empty() {
            verdict = verdict.min(match destination {
                Destination::Ip(ip) => {
                    if when.ips.iter().any(|item| match item {
                        IpMatch::Cidr(cidr) => cidr_contains(cidr, *ip),
                        IpMatch::GeoIp(_) => false,
                    }) {
                        Verdict::Yes
                    } else if when
                        .ips
                        .iter()
                        .any(|item| matches!(item, IpMatch::GeoIp(_)))
                    {
                        Verdict::Maybe
                    } else {
                        Verdict::No
                    }
                }
                Destination::Domain(_) if self.resolves_domains => Verdict::Maybe,
                Destination::Domain(_) => Verdict::No,
                Destination::Unknown => Verdict::Maybe,
            });
        }
        if !when.ports.is_empty() {
            verdict = verdict.min(match port {
                Some(port) => {
                    if when
                        .ports
                        .iter()
                        .any(|range| (range.first()..=range.last()).contains(&port))
                    {
                        Verdict::Yes
                    } else {
                        Verdict::No
                    }
                }
                None => Verdict::Maybe,
            });
        }
        if !when.networks.is_empty() {
            let network = match network {
                ConnectionNetwork::Tcp => Network::Tcp,
                ConnectionNetwork::Udp => Network::Udp,
            };
            if !when.networks.contains(&network) {
                verdict = Verdict::No;
            }
        }
        if !when.sniff.is_empty() {
            verdict = verdict.min(Verdict::Maybe);
        }
        verdict
    }
}

fn domain_matches(rule: &DomainMatch, host: &str) -> bool {
    match rule {
        DomainMatch::Exact(value) => host.eq_ignore_ascii_case(value),
        DomainMatch::Suffix(value) => {
            let value = value.to_ascii_lowercase();
            host == value
                || host
                    .strip_suffix(value.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        }
        DomainMatch::Keyword(value) => host.contains(value.to_ascii_lowercase().as_str()),
        DomainMatch::GeoSite(_) => false,
    }
}

fn cidr_contains(cidr: &IpCidr, ip: IpAddr) -> bool {
    match (cidr.network(), ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let bits = u32::from(cidr.prefix_len());
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(network) & mask == u32::from(ip) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let bits = u32::from(cidr.prefix_len());
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(network) & mask == u128::from(ip) & mask
        }
        _ => false,
    }
}

struct ActiveListener {
    inner_port: u16,
    task: tokio::task::JoinHandle<()>,
}

/// Owns the external business listeners while the core is running.
pub struct ConnectionRelay {
    log: Arc<ConnectionLog>,
    outbounds: Arc<RwLock<OutboundTable>>,
    inner_ports: Mutex<HashMap<u16, u16>>,
    listeners: Mutex<HashMap<SocketAddr, ActiveListener>>,
}

impl ConnectionRelay {
    pub fn new(log_dir: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            log: Arc::new(ConnectionLog::new(log_dir)),
            outbounds: Arc::new(RwLock::new(OutboundTable::default())),
            inner_ports: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
        })
    }

    pub fn log(&self) -> &ConnectionLog {
        &self.log
    }

    pub(crate) fn set_outbounds(&self, table: OutboundTable) {
        *self
            .outbounds
            .write()
            .unwrap_or_else(|error| error.into_inner()) = table;
    }

    /// Stable internal core port for a user-facing port. Allocated once from
    /// the OS ephemeral range and kept for the lifetime of the relay so core
    /// restarts and rollbacks reuse the same mapping.
    fn inner_port(&self, external: u16, avoid: &[u16]) -> Option<u16> {
        let mut ports = self
            .inner_ports
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(port) = ports.get(&external) {
            return Some(*port);
        }
        for _ in 0..32 {
            let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|listener| listener.local_addr())
                .ok()?
                .port();
            if !avoid.contains(&port) && !ports.values().any(|used| *used == port) {
                ports.insert(external, port);
                return Some(port);
            }
        }
        None
    }

    /// Moves every user-facing inbound of the core onto its internal port.
    pub fn rewrite_inbounds(
        &self,
        inbounds: &mut [plugin_xray::config::InboundSpec],
    ) -> Result<(), plugin_sdk::public_dto::ErrorCode> {
        let avoid = inbounds
            .iter()
            .filter_map(|inbound| inbound.port)
            .collect::<Vec<_>>();
        for inbound in inbounds.iter_mut() {
            if !inbound.tag.starts_with("user-") {
                continue;
            }
            let Some(external) = inbound.port else {
                continue;
            };
            inbound.port = Some(
                self.inner_port(external, &avoid)
                    .ok_or(plugin_sdk::public_dto::ErrorCode::CoreUnavailable)?,
            );
        }
        Ok(())
    }

    /// Ensures exactly the user-facing listeners described by `settings` are
    /// bound. Returns `false` when one of them could not be bound.
    pub fn sync(&self, settings: &CoreSettingsDto) -> bool {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let desired = relay_bindings(settings);
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        listeners.retain(|address, listener| {
            let keep = desired.contains(address) && !listener.task.is_finished();
            if !keep {
                listener.task.abort();
            }
            keep
        });
        let mut healthy = true;
        for address in desired {
            let avoid = [
                settings.primary_port,
                settings.secondary_port,
                settings.lan_port,
            ];
            let Some(inner_port) = self.inner_port(address.port(), &avoid) else {
                healthy = false;
                continue;
            };
            if listeners
                .get(&address)
                .is_some_and(|listener| listener.inner_port == inner_port)
            {
                continue;
            }
            if let Some(previous) = listeners.remove(&address) {
                previous.task.abort();
            }
            let Some(listener) = bind_listener(address) else {
                healthy = false;
                continue;
            };
            let _guard = runtime.enter();
            let Ok(listener) = TcpListener::from_std(listener) else {
                healthy = false;
                continue;
            };
            let inner = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), inner_port);
            let task = runtime.spawn(accept_loop(
                listener,
                inner,
                self.log.clone(),
                self.outbounds.clone(),
            ));
            listeners.insert(address, ActiveListener { inner_port, task });
        }
        healthy
    }

    pub fn stop(&self) {
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for (_, listener) in listeners.drain() {
            listener.task.abort();
        }
    }
}

impl Drop for ConnectionRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

/// User-facing listener addresses; mirrors `core_inbound_configuration`.
pub(crate) fn relay_bindings(settings: &CoreSettingsDto) -> Vec<SocketAddr> {
    let primary = if settings.allow_lan {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let mut result = vec![SocketAddr::new(primary.into(), settings.primary_port)];
    if settings.secondary_enabled {
        result.push(SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            settings.secondary_port,
        ));
    }
    if settings.lan_port_enabled {
        result.push(SocketAddr::new(
            Ipv4Addr::UNSPECIFIED.into(),
            settings.lan_port,
        ));
    }
    result
}

fn bind_listener(address: SocketAddr) -> Option<std::net::TcpListener> {
    for attempt in 0..5 {
        if let Ok(listener) = std::net::TcpListener::bind(address) {
            return listener.set_nonblocking(true).ok().map(|()| listener);
        }
        if attempt < 4 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    None
}

async fn accept_loop(
    listener: TcpListener,
    inner: SocketAddr,
    log: Arc<ConnectionLog>,
    outbounds: Arc<RwLock<OutboundTable>>,
) {
    loop {
        match listener.accept().await {
            Ok((client, peer)) => {
                tokio::spawn(relay_connection(
                    client,
                    peer,
                    inner,
                    log.clone(),
                    outbounds.clone(),
                ));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

pub(crate) async fn relay_connection(
    client: TcpStream,
    peer: SocketAddr,
    inner: SocketAddr,
    log: Arc<ConnectionLog>,
    outbounds: Arc<RwLock<OutboundTable>>,
) {
    let local = client.local_addr().ok();
    let (process_name, pid) = match local {
        Some(local) => tokio::task::spawn_blocking(move || lookup_process(peer, local))
            .await
            .unwrap_or((None, None)),
        None => (None, None),
    };
    let record = log.open(process_name, pid);
    let status = match forward(client, peer, local, inner, &record, &outbounds).await {
        Ok(true) => ConnectionStatus::Closed,
        Ok(false) | Err(_) => ConnectionStatus::Error,
    };
    log.finish(&record, status);
}

async fn forward(
    client: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    inner: SocketAddr,
    record: &Arc<ConnectionRecord>,
    outbounds: &RwLock<OutboundTable>,
) -> io::Result<bool> {
    let _ = client.set_nodelay(true);
    let mut client = Counted {
        inner: client,
        record: record.clone(),
    };
    let mut upstream = TcpStream::connect(inner).await?;
    let _ = upstream.set_nodelay(true);
    let reply_ip = match local {
        Some(SocketAddr::V4(local)) if !peer.ip().is_loopback() => Some(*local.ip()),
        _ => None,
    };
    let handshake = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake(&mut client, &mut upstream, reply_ip),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let outbound = if handshake.rejected {
        REJECT_LABEL.to_owned()
    } else {
        outbounds
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .resolve(&handshake.destination, handshake.port, handshake.network)
    };
    record.describe(handshake.target(), handshake.network, outbound);
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(!handshake.rejected)
}

#[derive(Debug)]
pub(crate) struct Handshake {
    pub(crate) destination: Destination,
    pub(crate) port: Option<u16>,
    pub(crate) network: ConnectionNetwork,
    pub(crate) rejected: bool,
}

impl Handshake {
    fn unknown() -> Self {
        Self {
            destination: Destination::Unknown,
            port: None,
            network: ConnectionNetwork::Tcp,
            rejected: false,
        }
    }

    pub(crate) fn target(&self) -> String {
        let host = match &self.destination {
            Destination::Domain(host) => host.clone(),
            Destination::Ip(IpAddr::V4(ip)) => ip.to_string(),
            Destination::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
            Destination::Unknown => return UNKNOWN.to_owned(),
        };
        match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        }
    }
}

/// Forwards the proxy handshake byte-for-byte while extracting the target.
/// `reply_ip` replaces a loopback/unspecified UDP relay address in a SOCKS5
/// reply so LAN clients are told an address they can actually reach.
pub(crate) async fn handshake<C, U>(
    client: &mut C,
    upstream: &mut U,
    reply_ip: Option<Ipv4Addr>,
) -> io::Result<Handshake>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut first = [0u8; 1];
    if client.read(&mut first).await? == 0 {
        return Ok(Handshake::unknown());
    }
    match first[0] {
        0x05 => socks5(client, upstream, reply_ip).await,
        0x04 => socks4(client, upstream).await,
        byte if byte.is_ascii_uppercase() => http(client, upstream, byte).await,
        byte => {
            upstream.write_all(&[byte]).await?;
            Ok(Handshake::unknown())
        }
    }
}

async fn socks5<C, U>(
    client: &mut C,
    upstream: &mut U,
    reply_ip: Option<Ipv4Addr>,
) -> io::Result<Handshake>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let count = client.read_u8().await?;
    let mut greeting = vec![0u8; 2 + usize::from(count)];
    greeting[0] = 0x05;
    greeting[1] = count;
    client.read_exact(&mut greeting[2..]).await?;
    upstream.write_all(&greeting).await?;
    let mut choice = [0u8; 2];
    upstream.read_exact(&mut choice).await?;
    client.write_all(&choice).await?;
    match choice[1] {
        0x00 => {}
        0x02 => {
            // RFC 1929 sub-negotiation; the buffer never reallocates (max 513
            // bytes) and is wiped on drop so credentials do not linger.
            let mut auth = Zeroizing::new(Vec::with_capacity(513));
            auth.push(client.read_u8().await?);
            let user_len = client.read_u8().await?;
            auth.push(user_len);
            let start = auth.len();
            auth.resize(start + usize::from(user_len), 0);
            client.read_exact(&mut auth[start..]).await?;
            let pass_len = client.read_u8().await?;
            auth.push(pass_len);
            let start = auth.len();
            auth.resize(start + usize::from(pass_len), 0);
            client.read_exact(&mut auth[start..]).await?;
            upstream.write_all(&auth).await?;
            let mut status = [0u8; 2];
            upstream.read_exact(&mut status).await?;
            client.write_all(&status).await?;
            if status[1] != 0 {
                return Ok(Handshake {
                    rejected: true,
                    ..Handshake::unknown()
                });
            }
        }
        _ => {
            return Ok(Handshake {
                rejected: true,
                ..Handshake::unknown()
            });
        }
    }
    let mut head = [0u8; 4];
    client.read_exact(&mut head).await?;
    let mut request = head.to_vec();
    let destination = read_socks5_address(client, head[3], &mut request).await?;
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    request.extend_from_slice(&port);
    upstream.write_all(&request).await?;
    let network = if head[1] == 0x03 {
        ConnectionNetwork::Udp
    } else {
        ConnectionNetwork::Tcp
    };

    let mut reply_head = [0u8; 4];
    upstream.read_exact(&mut reply_head).await?;
    let mut reply = reply_head.to_vec();
    read_socks5_address(upstream, reply_head[3], &mut reply).await?;
    let mut bound_port = [0u8; 2];
    upstream.read_exact(&mut bound_port).await?;
    reply.extend_from_slice(&bound_port);
    if network == ConnectionNetwork::Udp
        && reply_head[1] == 0
        && reply_head[3] == 0x01
        && let Some(ip) = reply_ip
    {
        let bound = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        if bound.is_loopback() || bound.is_unspecified() {
            reply[4..8].copy_from_slice(&ip.octets());
        }
    }
    client.write_all(&reply).await?;
    Ok(Handshake {
        destination,
        port: Some(u16::from_be_bytes(port)),
        network,
        rejected: reply_head[1] != 0,
    })
}

async fn read_socks5_address<R: AsyncRead + Unpin>(
    reader: &mut R,
    kind: u8,
    raw: &mut Vec<u8>,
) -> io::Result<Destination> {
    match kind {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            raw.extend_from_slice(&octets);
            Ok(Destination::Ip(IpAddr::from(octets)))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            raw.extend_from_slice(&octets);
            Ok(Destination::Ip(IpAddr::from(octets)))
        }
        0x03 => {
            let length = reader.read_u8().await?;
            let mut name = vec![0u8; usize::from(length)];
            reader.read_exact(&mut name).await?;
            raw.push(length);
            raw.extend_from_slice(&name);
            Ok(host_destination(&String::from_utf8_lossy(&name)))
        }
        _ => Err(io::Error::from(io::ErrorKind::InvalidData)),
    }
}

async fn socks4<C, U>(client: &mut C, upstream: &mut U) -> io::Result<Handshake>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 8];
    head[0] = 0x04;
    client.read_exact(&mut head[1..]).await?;
    let mut request = head.to_vec();
    // The SOCKS4 user id is an identifier, not a secret, but it is still
    // only forwarded and never recorded.
    read_nul_terminated(client, &mut request).await?;
    let port = u16::from_be_bytes([head[2], head[3]]);
    let ip = Ipv4Addr::new(head[4], head[5], head[6], head[7]);
    let destination = if head[4..7] == [0, 0, 0] && head[7] != 0 {
        let start = request.len();
        read_nul_terminated(client, &mut request).await?;
        host_destination(&String::from_utf8_lossy(&request[start..request.len() - 1]))
    } else {
        Destination::Ip(ip.into())
    };
    upstream.write_all(&request).await?;
    let mut reply = [0u8; 8];
    upstream.read_exact(&mut reply).await?;
    client.write_all(&reply).await?;
    Ok(Handshake {
        destination,
        port: Some(port),
        network: ConnectionNetwork::Tcp,
        rejected: reply[1] != 0x5a,
    })
}

async fn read_nul_terminated<R: AsyncRead + Unpin>(
    reader: &mut R,
    raw: &mut Vec<u8>,
) -> io::Result<()> {
    for _ in 0..=255 {
        let byte = reader.read_u8().await?;
        raw.push(byte);
        if byte == 0 {
            return Ok(());
        }
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

async fn http<C, U>(client: &mut C, upstream: &mut U, first: u8) -> io::Result<Handshake>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = vec![first];
    let mut chunk = [0u8; 2048];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") && head.len() < HTTP_HEAD_LIMIT {
        let read = client.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    upstream.write_all(&head).await?;
    let (destination, port) = parse_http_target(&head);
    Ok(Handshake {
        destination,
        port,
        network: ConnectionNetwork::Tcp,
        rejected: false,
    })
}

pub(crate) fn parse_http_target(head: &[u8]) -> (Destination, Option<u16>) {
    let end = head
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(head.len());
    let text = String::from_utf8_lossy(&head[..end]);
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default();
    let uri = request_line.next().unwrap_or_default();
    if method.eq_ignore_ascii_case("CONNECT") {
        return split_authority(uri, 443);
    }
    let lower = uri.to_ascii_lowercase();
    for (scheme, default_port) in [("http://", 80), ("https://", 443)] {
        if lower.starts_with(scheme) {
            let rest = &uri[scheme.len()..];
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let authority = authority.rsplit('@').next().unwrap_or_default();
            return split_authority(authority, default_port);
        }
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            return split_authority(value.trim(), 80);
        }
    }
    (Destination::Unknown, None)
}

fn split_authority(authority: &str, default_port: u16) -> (Destination, Option<u16>) {
    if authority.is_empty() {
        return (Destination::Unknown, None);
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return (Destination::Unknown, None);
        };
        let port = tail
            .strip_prefix(':')
            .and_then(|port| port.parse().ok())
            .unwrap_or(default_port);
        return (host_destination(host), Some(port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host_destination(host),
            Some(port.parse().unwrap_or(default_port)),
        ),
        _ => (host_destination(authority), Some(default_port)),
    }
}

fn host_destination(host: &str) -> Destination {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Destination::Unknown;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => Destination::Ip(ip),
        Err(_) => Destination::Domain(host.to_ascii_lowercase()),
    }
}

/// Client stream wrapper: bytes read from the client are uplink, bytes
/// written back to it are downlink. Counters are live for active entries.
struct Counted<S> {
    inner: S,
    record: Arc<ConnectionRecord>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            this.record
                .uplink
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            this.record
                .downlink
                .fetch_add(written as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Resolves the process owning the client side of an accepted connection.
/// Only an exact four-tuple match in the OS TCP table is trusted; anything
/// else (remote LAN peers, races, access denied) yields `None`.
#[cfg(windows)]
pub(crate) fn lookup_process(peer: SocketAddr, local: SocketAddr) -> (Option<String>, Option<u32>) {
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, local) else {
        return (None, None);
    };
    let Some(pid) = process::tcp_owner_pid(peer, local) else {
        return (None, None);
    };
    (process::process_name(pid), Some(pid))
}

#[cfg(not(windows))]
pub(crate) fn lookup_process(_: SocketAddr, _: SocketAddr) -> (Option<String>, Option<u32>) {
    (None, None)
}

#[cfg(windows)]
mod process {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    fn endpoint(address: u32, port: u32) -> SocketAddrV4 {
        let port = port.to_ne_bytes();
        SocketAddrV4::new(
            Ipv4Addr::from(address.to_ne_bytes()),
            u16::from_be_bytes([port[0], port[1]]),
        )
    }

    pub(super) fn tcp_owner_pid(peer: SocketAddrV4, local: SocketAddrV4) -> Option<u32> {
        let mut size = 0u32;
        // SAFETY: a null buffer with a zero size only queries the required size.
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        for _ in 0..4 {
            // u64 elements keep the table suitably aligned for its u32 fields.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 64];
            let mut length = u32::try_from(buffer.len() * 8).ok()?;
            // SAFETY: `buffer` is writable for `length` bytes.
            let result = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut length,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if result == ERROR_INSUFFICIENT_BUFFER {
                size = length;
                continue;
            }
            if result != NO_ERROR {
                return None;
            }
            let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
            // SAFETY: the call succeeded, so the buffer starts with a valid table header.
            let count = unsafe { (*table).dwNumEntries } as usize;
            let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let needed = count
                .checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())?
                .checked_add(rows_offset)?;
            if needed > buffer.len() * 8 {
                return None;
            }
            // SAFETY: bounds were checked above and rows are plain old data.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    buffer
                        .as_ptr()
                        .cast::<u8>()
                        .add(rows_offset)
                        .cast::<MIB_TCPROW_OWNER_PID>(),
                    count,
                )
            };
            return rows
                .iter()
                .find(|row| {
                    endpoint(row.dwLocalAddr, row.dwLocalPort) == peer
                        && endpoint(row.dwRemoteAddr, row.dwRemotePort) == local
                })
                .map(|row| row.dwOwningPid);
        }
        None
    }

    pub(super) fn process_name(pid: u32) -> Option<String> {
        match pid {
            0 => return Some("System Idle Process".to_owned()),
            4 => return Some("System".to_owned()),
            _ => {}
        }
        // SAFETY: plain query-only open; the handle is closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: `buffer` holds `length` UTF-16 units and `handle` is valid.
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut length)
        };
        // SAFETY: `handle` was returned by OpenProcess and is closed exactly once.
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..length as usize]);
        std::path::Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ir::PortRange;

    fn n(value: &str) -> u64 {
        value.parse().unwrap()
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn rule(when: Match, label: &str) -> OutboundRule {
        OutboundRule {
            when,
            label: label.to_owned(),
        }
    }

    fn fixture_table() -> OutboundTable {
        OutboundTable {
            rules: vec![
                rule(
                    Match {
                        domains: vec![DomainMatch::Suffix("example.com".into())],
                        ..Match::default()
                    },
                    "Node-A",
                ),
                rule(
                    Match {
                        ips: vec![IpMatch::Cidr(
                            IpCidr::new(Ipv4Addr::new(203, 0, 113, 0).into(), 24)
                                .ok()
                                .unwrap(),
                        )],
                        ports: vec![PortRange::new(80, 80).ok().unwrap()],
                        ..Match::default()
                    },
                    DIRECT_LABEL,
                ),
                rule(
                    Match {
                        domains: vec![DomainMatch::GeoSite("cn".into())],
                        ..Match::default()
                    },
                    DIRECT_LABEL,
                ),
                rule(
                    Match {
                        networks: vec![Network::Tcp],
                        ..Match::default()
                    },
                    "Auto → Node-B",
                ),
            ],
            resolves_domains: false,
            sniffing: false,
        }
    }

    async fn wait_for_finish(log: &ConnectionLog) -> ConnectionLogEntry {
        for _ in 0..200 {
            if let Some(entry) = log.snapshot().into_iter().next()
                && entry.status != ConnectionStatus::Active
            {
                return entry;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("connection did not finish");
    }

    /// Accepts one client on a front listener and relays it to `inner`.
    async fn front(log: Arc<ConnectionLog>, inner: SocketAddr, table: OutboundTable) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let outbounds = Arc::new(RwLock::new(table));
        tokio::spawn(async move {
            let (client, peer) = listener.accept().await.unwrap();
            relay_connection(client, peer, inner, log, outbounds).await;
        });
        address
    }

    #[test]
    fn socks5_lifecycle_counts_exact_bytes_and_never_logs_credentials() {
        let dir = std::env::temp_dir().join(format!(
            "pcryoxy-relay-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        runtime().block_on(async {
            let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let inner_address = inner.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = inner.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                stream.write_all(&[5, 2]).await.unwrap();
                let mut auth = [0u8; 18];
                stream.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth[7..], b"s3cret-pass");
                stream.write_all(&[1, 0]).await.unwrap();
                let mut request = [0u8; 18];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[5..16], b"example.com");
                stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let mut payload = [0u8; 5];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"hello");
                tokio::time::sleep(Duration::from_millis(40)).await;
                stream.write_all(b"world!!").await.unwrap();
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.unwrap();
            });
            let log = Arc::new(ConnectionLog::new(Some(dir.clone())));
            let address = front(log.clone(), inner_address, fixture_table()).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(&[5, 1, 2]).await.unwrap();
            let mut choice = [0u8; 2];
            client.read_exact(&mut choice).await.unwrap();
            let mut auth = vec![1, 4];
            auth.extend_from_slice(b"user");
            auth.push(11);
            auth.extend_from_slice(b"s3cret-pass");
            client.write_all(&auth).await.unwrap();
            let mut status = [0u8; 2];
            client.read_exact(&mut status).await.unwrap();
            let mut request = vec![5, 1, 0, 3, 11];
            request.extend_from_slice(b"example.com");
            request.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();

            let active = log.snapshot().remove(0);
            assert_eq!(active.status, ConnectionStatus::Active);
            assert_eq!(active.target, "example.com:443");
            assert!(active.ended_at.is_none());

            client.write_all(b"hello").await.unwrap();
            let mut answer = [0u8; 7];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"world!!");
            client.shutdown().await.unwrap();
            let mut tail = Vec::new();
            client.read_to_end(&mut tail).await.unwrap();
            server.await.unwrap();

            let entry = wait_for_finish(&log).await;
            assert_eq!(entry.status, ConnectionStatus::Closed);
            assert_eq!(entry.target, "example.com:443");
            assert_eq!(entry.network, ConnectionNetwork::Tcp);
            assert_eq!(entry.outbound, "Node-A");
            assert_eq!(n(&entry.uplink_bytes), 3 + 18 + 18 + 5);
            assert_eq!(n(&entry.downlink_bytes), 2 + 2 + 10 + 7);
            assert!(n(&entry.duration_ms) >= 40, "{}", n(&entry.duration_ms));
            assert!(entry.ended_at.is_some());
            #[cfg(windows)]
            {
                assert_eq!(entry.pid, Some(std::process::id()));
                let exe = std::env::current_exe().unwrap();
                assert_eq!(
                    Some(entry.process_name.as_str()),
                    exe.file_name().and_then(|name| name.to_str())
                );
            }

            let path = dir.join(ACCESS_LOG_NAME);
            let mut written = String::new();
            for _ in 0..200 {
                written = std::fs::read_to_string(&path).unwrap_or_default();
                if written.ends_with('\n') {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let line: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
            assert_eq!(line["target"], "example.com:443");
            assert_eq!(line["status"], "closed");
            assert!(!written.contains("s3cret-pass") && !written.contains("user\""));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aborted_upstream_is_recorded_as_error_with_partial_bytes() {
        runtime().block_on(async {
            let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let inner_address = inner.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = inner.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                // Drop without answering: the handshake cannot complete.
            });
            let log = Arc::new(ConnectionLog::new(None));
            let address = front(log.clone(), inner_address, fixture_table()).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut rest = Vec::new();
            let _ = client.read_to_end(&mut rest).await;
            let entry = wait_for_finish(&log).await;
            assert_eq!(entry.status, ConnectionStatus::Error);
            assert_eq!(n(&entry.uplink_bytes), 3);
            assert_eq!(n(&entry.downlink_bytes), 0);
            assert_eq!(entry.target, UNKNOWN);
        });
    }

    #[test]
    fn http_targets_are_extracted_from_connect_uri_and_host_header() {
        let cases: [(&[u8], &str); 5] = [
            (
                b"CONNECT Example.COM:8443 HTTP/1.1\r\nHost: x\r\n\r\n",
                "example.com:8443",
            ),
            (
                b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n",
                "[2001:db8::1]:443",
            ),
            (
                b"GET http://user:pw@example.org/path?q HTTP/1.1\r\n\r\n",
                "example.org:80",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: 203.0.113.9:8080\r\n\r\n",
                "203.0.113.9:8080",
            ),
            (b"GET / HTTP/1.1\r\n\r\n", UNKNOWN),
        ];
        for (head, expected) in cases {
            let (destination, port) = parse_http_target(head);
            let handshake = Handshake {
                destination,
                port,
                network: ConnectionNetwork::Tcp,
                rejected: false,
            };
            assert_eq!(handshake.target(), expected);
        }
    }

    #[test]
    fn outbound_names_follow_rules_and_never_guess_unresolvable_matches() {
        let table = fixture_table();
        let tcp = ConnectionNetwork::Tcp;
        let domain = |host: &str| Destination::Domain(host.into());
        assert_eq!(
            table.resolve(&domain("www.example.com"), Some(443), tcp),
            "Node-A"
        );
        assert_eq!(
            table.resolve(
                &Destination::Ip(Ipv4Addr::new(203, 0, 113, 7).into()),
                Some(80),
                tcp
            ),
            DIRECT_LABEL
        );
        // Unknown geosite membership lists both possible outbounds in order.
        assert_eq!(
            table.resolve(&domain("other.test"), Some(443), tcp),
            "直连 / Auto → Node-B"
        );
        // UDP falls through every rule to Xray's default reject outbound.
        assert_eq!(
            table.resolve(
                &Destination::Ip(Ipv4Addr::new(198, 51, 100, 1).into()),
                Some(53),
                ConnectionNetwork::Udp
            ),
            REJECT_LABEL
        );
        assert_eq!(
            OutboundTable::default().resolve(&domain("a.test"), Some(1), tcp),
            REJECT_LABEL
        );
    }

    #[test]
    fn capacity_evicts_finished_entries_first_and_clear_empties_memory() {
        let log = ConnectionLog::new(None);
        let active = log.open(None, None);
        for _ in 0..CONNECTION_LOG_CAPACITY {
            let record = log.open(Some("fixture.exe".into()), Some(7));
            log.finish(&record, ConnectionStatus::Closed);
        }
        let snapshot = log.snapshot();
        assert_eq!(snapshot.len(), CONNECTION_LOG_CAPACITY);
        assert!(snapshot.iter().any(|entry| n(&entry.id) == active.id));
        assert_eq!(n(&snapshot[0].id), CONNECTION_LOG_CAPACITY as u64 + 1);
        log.clear();
        assert!(log.snapshot().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn loopback_connection_resolves_owning_process() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, peer) = listener.accept().unwrap();
        let (name, pid) = lookup_process(peer, accepted.local_addr().unwrap());
        assert_eq!(pid, Some(std::process::id()));
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            name.as_deref(),
            exe.file_name().and_then(|name| name.to_str())
        );
        drop(client);
        let unrelated = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 1);
        assert_eq!(lookup_process(unrelated, unrelated), (None, None));
    }
}
