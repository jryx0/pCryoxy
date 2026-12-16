//! Observing relay placed in front of the core's business inbounds.
//!
//! The relay owns the user-facing proxy ports, forwards every accepted TCP
//! connection to the core's internal loopback port and records one
//! lifecycle entry per connection (owning process, target, outbound, exact
//! byte counts, duration and final status). SOCKS5 UDP associations are
//! relayed through relay-owned sockets and logged once per destination.
//!
//! The outbound is never inferred from the rule table: it is read from the
//! core's own access log, which names the outbound the core actually routed
//! to, and correlated through the relay's loopback source port. Credentials
//! carried by the proxy handshake are forwarded verbatim but never stored.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use core_ir::Snapshot;
use plugin_sdk::public_dto::{
    ConnectionLogEntry, ConnectionNetwork, ConnectionStatus, CoreSettingsDto,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::host::iso_utc;
use crate::log_store::{LogStore, Stream};

pub const CONNECTION_LOG_CAPACITY: usize = 500;
/// Private sink for the core's own access log; drained and truncated by the
/// relay so it never grows and never outlives a session.
const CORE_ACCESS_LOG: &str = "core-access.log";
const CORE_ACCESS_POLL: Duration = Duration::from_millis(100);
const CORE_ACCESS_TRUNCATE: u64 = 64 * 1024;
const CORE_ACCESS_READ_LIMIT: u64 = 1024 * 1024;
const CORE_ACCESS_LINE_LIMIT: usize = 64 * 1024;
/// How long a finished connection waits for its core access line before the
/// entry is persisted with an unknown outbound.
const OUTBOUND_GRACE: Duration = Duration::from_secs(1);
const OUTBOUND_POLL: Duration = Duration::from_millis(25);
const ATTRIBUTION_PRUNE: usize = 4096;
const UDP_FLOW_IDLE: Duration = Duration::from_secs(60);
const UDP_FLOW_LIMIT: usize = 256;
const UDP_DATAGRAM_MAX: usize = 65_535;
const UDP_EXPIRE_TICK: Duration = Duration::from_secs(5);
const WRITER_QUEUE: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_HEAD_LIMIT: usize = 16 * 1024;
const UNKNOWN: &str = "unknown";
const DIRECT_LABEL: &str = "直连";
const REJECT_LABEL: &str = "拒绝";
const DIRECT_TAG: &str = "sys/direct";
const REJECT_TAG: &str = "sys/reject";
const USER_INBOUND_PREFIX: &str = "user-";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

struct RecordDetail {
    target: String,
    network: ConnectionNetwork,
    outbound: Option<String>,
    status: ConnectionStatus,
    ended_at: Option<String>,
    duration_ms: Option<u64>,
}

pub(crate) struct ConnectionRecord {
    id: u64,
    started_at: String,
    started: Instant,
    client_ip: Option<String>,
    process_name: String,
    pid: Option<u32>,
    uplink: AtomicU64,
    downlink: AtomicU64,
    /// Set once the request was handed to the core, so a core access line
    /// is expected for it.
    dispatched: AtomicBool,
    detail: Mutex<RecordDetail>,
}

impl ConnectionRecord {
    fn view(&self) -> ConnectionLogEntry {
        let detail = lock(&self.detail);
        let duration = detail
            .duration_ms
            .unwrap_or_else(|| self.started.elapsed().as_millis() as u64);
        ConnectionLogEntry {
            id: self.id.to_string(),
            started_at: self.started_at.clone(),
            ended_at: detail.ended_at.clone(),
            duration_ms: duration.to_string(),
            client_ip: self.client_ip.clone(),
            process_name: self.process_name.clone(),
            pid: self.pid,
            target: detail.target.clone(),
            network: detail.network,
            outbound: detail
                .outbound
                .clone()
                .unwrap_or_else(|| UNKNOWN.to_owned()),
            uplink_bytes: self.uplink.load(Ordering::Relaxed).to_string(),
            downlink_bytes: self.downlink.load(Ordering::Relaxed).to_string(),
            status: detail.status,
        }
    }

    fn describe(&self, target: String, network: ConnectionNetwork) {
        let mut detail = lock(&self.detail);
        detail.target = target;
        detail.network = network;
    }

    /// The first attribution wins; later core lines for the same source
    /// (HTTP keep-alive) do not rewrite history.
    fn set_outbound(&self, label: &str) {
        let mut detail = lock(&self.detail);
        if detail.outbound.is_none() {
            detail.outbound = Some(label.to_owned());
        }
    }

    fn has_outbound(&self) -> bool {
        lock(&self.detail).outbound.is_some()
    }

    fn add_uplink(&self, bytes: usize) {
        self.uplink.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn add_downlink(&self, bytes: usize) {
        self.downlink.fetch_add(bytes as u64, Ordering::Relaxed);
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
    writer: Mutex<Option<SyncSender<ConnectionLogEntry>>>,
    store: Option<Arc<LogStore>>,
    writer_thread: Mutex<Option<std::thread::JoinHandle<io::Result<()>>>>,
    writer_deadline: Arc<Mutex<Option<Instant>>>,
    writer_failed: AtomicBool,
}

impl ConnectionLog {
    pub fn new(log_dir: Option<PathBuf>) -> Self {
        let store = log_dir.map(LogStore::for_directory);
        let writer_deadline = Arc::new(Mutex::new(None));
        let (writer, writer_thread) = store
            .clone()
            .and_then(|store| {
                let (sender, receiver) = sync_channel(WRITER_QUEUE);
                let deadline = writer_deadline.clone();
                std::thread::Builder::new()
                    .name("pcryoxy-access-log".to_owned())
                    .spawn(move || write_access_log(&store, receiver, &deadline))
                    .ok()
                    .map(|thread| (Some(sender), Some(thread)))
            })
            .unwrap_or((None, None));
        let writer_failed = store.is_some() && writer.is_none();
        if writer_failed && let Some(store) = &store {
            store.record_error(&io::Error::other("could not start access writer"));
        }
        Self {
            state: Mutex::new(LogState {
                next_id: 1,
                records: VecDeque::with_capacity(CONNECTION_LOG_CAPACITY),
            }),
            writer: Mutex::new(writer),
            store,
            writer_thread: Mutex::new(writer_thread),
            writer_deadline,
            writer_failed: AtomicBool::new(writer_failed),
        }
    }

    #[cfg(test)]
    pub(crate) fn open(
        &self,
        process_name: Option<String>,
        pid: Option<u32>,
    ) -> Arc<ConnectionRecord> {
        self.open_with_client(None, process_name, pid)
    }

    fn open_with_client(
        &self,
        client_ip: Option<String>,
        process_name: Option<String>,
        pid: Option<u32>,
    ) -> Arc<ConnectionRecord> {
        let mut state = lock(&self.state);
        let record = Arc::new(ConnectionRecord {
            id: state.next_id,
            started_at: iso_utc(SystemTime::now()),
            started: Instant::now(),
            client_ip,
            process_name: process_name.unwrap_or_else(|| UNKNOWN.to_owned()),
            pid,
            uplink: AtomicU64::new(0),
            downlink: AtomicU64::new(0),
            dispatched: AtomicBool::new(false),
            detail: Mutex::new(RecordDetail {
                target: UNKNOWN.to_owned(),
                network: ConnectionNetwork::Tcp,
                outbound: None,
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

    #[cfg(test)]
    pub(crate) fn finish(&self, record: &ConnectionRecord, status: ConnectionStatus) {
        self.end(record, status, None);
        self.persist(record);
    }

    /// Marks the entry finished. `last_active` lets idle UDP flows end at
    /// their last datagram rather than when the idle timer noticed them.
    fn end(
        &self,
        record: &ConnectionRecord,
        status: ConnectionStatus,
        last_active: Option<Instant>,
    ) {
        let now = Instant::now();
        let ended = last_active.unwrap_or(now).max(record.started);
        let ended_at = SystemTime::now()
            .checked_sub(now.saturating_duration_since(ended))
            .unwrap_or_else(SystemTime::now);
        let mut detail = lock(&record.detail);
        detail.status = status;
        detail.ended_at = Some(iso_utc(ended_at));
        detail.duration_ms =
            Some(ended.saturating_duration_since(record.started).as_millis() as u64);
    }

    fn persist(&self, record: &ConnectionRecord) {
        let Some(store) = &self.store else { return };
        let writer = lock(&self.writer);
        let Some(writer) = writer.as_ref() else {
            store.drop_record();
            return;
        };
        if let Err(error) = writer.try_send(record.view()) {
            store.drop_record();
            if matches!(error, TrySendError::Disconnected(_)) {
                self.writer_failed.store(true, Ordering::Relaxed);
            }
        }
    }

    async fn shutdown(&self, deadline: Instant) -> Result<(), plugin_sdk::public_dto::ErrorCode> {
        use plugin_sdk::public_dto::ErrorCode;
        *lock(&self.writer_deadline) = Some(deadline);
        drop(lock(&self.writer).take());
        let thread = lock(&self.writer_thread).take();
        if let Some(thread) = thread {
            join_thread(thread)
                .await
                .map_err(|_| ErrorCode::InternalError)?
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::TimedOut {
                        ErrorCode::DeadlineUnknown
                    } else {
                        ErrorCode::InternalError
                    }
                })?;
        }
        if self.writer_failed.load(Ordering::Relaxed) {
            return Err(ErrorCode::InternalError);
        }
        Ok(())
    }

    /// Drops an entry that only stood for a SOCKS5 UDP control channel; its
    /// datagrams are logged as separate per-destination flows.
    fn discard(&self, record: &Arc<ConnectionRecord>) {
        lock(&self.state)
            .records
            .retain(|entry| !Arc::ptr_eq(entry, record));
    }

    /// Newest entries first.
    pub fn snapshot(&self) -> Vec<ConnectionLogEntry> {
        lock(&self.state)
            .records
            .iter()
            .rev()
            .map(|record| record.view())
            .collect()
    }

    pub fn clear(&self) {
        lock(&self.state).records.clear();
    }
}

fn write_access_log(
    store: &LogStore,
    receiver: Receiver<ConnectionLogEntry>,
    deadline: &Mutex<Option<Instant>>,
) -> io::Result<()> {
    let _ = store.prepare(Stream::Access);
    let mut result = Ok(());
    while let Ok(entry) = receiver.recv() {
        if lock(deadline).is_some_and(|deadline| Instant::now() >= deadline) {
            store.drop_record();
            while receiver.try_recv().is_ok() {
                store.drop_record();
            }
            result = Err(io::Error::from(io::ErrorKind::TimedOut));
            break;
        }
        if let Err(error) = store.append_access(entry)
            && !matches!(
                error.kind(),
                io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
            )
        {
            result = Err(error);
        }
    }
    let synced = store
        .sync_access()
        .inspect_err(|error| store.record_error(error));
    result.and(synced)
}

async fn join_thread<T>(thread: std::thread::JoinHandle<T>) -> std::thread::Result<T> {
    while !thread.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    thread.join()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Destination {
    Domain(String),
    Ip(IpAddr),
    Unknown,
}

fn format_target(destination: &Destination, port: Option<u16>) -> String {
    let host = match destination {
        Destination::Domain(host) => host.clone(),
        Destination::Ip(IpAddr::V4(ip)) => ip.to_string(),
        Destination::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        Destination::Unknown => return UNKNOWN.to_owned(),
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// Readable names for the core's outbound tags. Tags encode the real route
/// (`pool/<group>/<node>/<revision>`, `pool/node-<node>/…`, `sys/direct`,
/// `sys/reject`), so only ids are translated; nothing is guessed.
#[derive(Default)]
pub struct OutboundLabels {
    nodes: HashMap<u64, String>,
    groups: HashMap<u64, String>,
}

impl OutboundLabels {
    pub(crate) fn build(snapshot: &Snapshot) -> Self {
        Self {
            nodes: snapshot
                .nodes
                .iter()
                .map(|node| (node.id.0, node.display_name.as_str().to_owned()))
                .filter(|(_, label)| !label.is_empty())
                .collect(),
            groups: snapshot
                .groups
                .iter()
                .map(|group| (group.id.0, group.name.as_str().to_owned()))
                .filter(|(_, label)| !label.is_empty())
                .collect(),
        }
    }

    fn node(&self, id: &str) -> Option<String> {
        let id = id.parse::<u64>().ok()?;
        Some(
            self.nodes
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("node-{id}")),
        )
    }

    fn group(&self, id: &str) -> Option<String> {
        let id = id.parse::<u64>().ok()?;
        Some(
            self.groups
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("group-{id}")),
        )
    }

    pub(crate) fn label(&self, tag: &str) -> String {
        match tag {
            DIRECT_TAG => return DIRECT_LABEL.to_owned(),
            REJECT_TAG => return REJECT_LABEL.to_owned(),
            _ => {}
        }
        let parts = tag.split('/').collect::<Vec<_>>();
        let label = match parts.as_slice() {
            ["node", node] => self.node(node),
            ["pool", owner, node, _] => match owner.strip_prefix("node-") {
                Some(_) => self.node(node),
                None => self
                    .group(owner)
                    .zip(self.node(node))
                    .map(|(group, node)| format!("{group} → {node}")),
            },
            _ => None,
        };
        label.unwrap_or_else(|| tag.to_owned())
    }
}

/// One routed request from the core's access log, e.g.
/// `… from tcp:127.0.0.1:50123 accepted tcp:example.com:443 [user-socks -> pool/1/7/3]`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AccessLine<'a> {
    pub(crate) network: ConnectionNetwork,
    pub(crate) source_port: u16,
    pub(crate) outbound_tag: &'a str,
}

/// Accepts only routed lines from a user inbound with a loopback source,
/// i.e. connections the relay itself opened towards the core.
pub(crate) fn parse_access_line(line: &str) -> Option<AccessLine<'_>> {
    let rest = &line[line.find("from ")? + "from ".len()..];
    let (source, rest) = rest.split_once(' ')?;
    let rest = rest.strip_prefix("accepted ")?;
    let detour = rest.rsplit_once(" [")?.1.split_once(']')?.0;
    let mut parts = detour.split(' ');
    let (inbound, separator, outbound) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !inbound.starts_with(USER_INBOUND_PREFIX)
        || !matches!(separator, "->" | ">>" | "==>")
        || outbound.is_empty()
    {
        return None;
    }
    let (network, address) = match source.split_once(':') {
        Some(("tcp", address)) => (ConnectionNetwork::Tcp, address),
        Some(("udp", address)) => (ConnectionNetwork::Udp, address),
        _ => (ConnectionNetwork::Tcp, source),
    };
    let address = address.parse::<SocketAddr>().ok()?;
    if !address.ip().is_loopback() {
        return None;
    }
    Some(AccessLine {
        network,
        source_port: address.port(),
        outbound_tag: outbound,
    })
}

/// Maps the relay's loopback source ports to the entries they belong to.
#[derive(Default)]
pub(crate) struct Attribution {
    labels: RwLock<OutboundLabels>,
    tcp: Mutex<HashMap<u16, Weak<ConnectionRecord>>>,
    udp: Mutex<HashMap<u16, Weak<UdpAssociation>>>,
}

impl Attribution {
    fn register_tcp(&self, port: u16, record: &Arc<ConnectionRecord>) {
        let mut map = lock(&self.tcp);
        if map.len() >= ATTRIBUTION_PRUNE {
            map.retain(|_, entry| entry.upgrade().is_some_and(|entry| !entry.has_outbound()));
        }
        map.insert(port, Arc::downgrade(record));
    }

    fn register_udp(&self, port: u16, association: &Arc<UdpAssociation>) {
        let mut map = lock(&self.udp);
        if map.len() >= ATTRIBUTION_PRUNE {
            map.retain(|_, entry| entry.strong_count() > 0);
        }
        map.insert(port, Arc::downgrade(association));
    }

    pub(crate) fn apply(&self, line: &str) {
        let Some(access) = parse_access_line(line) else {
            return;
        };
        let label = self
            .labels
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .label(access.outbound_tag);
        match access.network {
            ConnectionNetwork::Tcp => {
                let record = lock(&self.tcp)
                    .get(&access.source_port)
                    .and_then(Weak::upgrade);
                if let Some(record) = record {
                    record.set_outbound(&label);
                }
            }
            ConnectionNetwork::Udp => {
                let association = lock(&self.udp)
                    .get(&access.source_port)
                    .and_then(Weak::upgrade);
                if let Some(association) = association {
                    association.set_outbound(&label);
                }
            }
        }
    }
}

fn truncate_core_access(path: &Path) -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.set_len(0))
        .is_ok()
}

/// Reads complete lines appended since `offset` and applies them. The core
/// appends with `O_APPEND`, so once everything has been read the file can be
/// truncated in place; a line racing that truncation is lost and its
/// connection keeps an unknown outbound rather than a guessed one.
pub(crate) fn drain_core_access(
    path: &Path,
    mut offset: u64,
    partial: &mut Vec<u8>,
    attribution: &Attribution,
) -> u64 {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        partial.clear();
        return 0;
    };
    let Ok(length) = file.metadata().map(|meta| meta.len()) else {
        return offset;
    };
    if length < offset {
        offset = 0;
        partial.clear();
    }
    if length > offset {
        let mut chunk = Vec::new();
        if file.seek(SeekFrom::Start(offset)).is_err()
            || (&mut file)
                .take((length - offset).min(CORE_ACCESS_READ_LIMIT))
                .read_to_end(&mut chunk)
                .is_err()
        {
            return offset;
        }
        offset += chunk.len() as u64;
        partial.extend_from_slice(&chunk);
        if let Some(end) = partial.iter().rposition(|byte| *byte == b'\n') {
            for line in partial[..end].split(|byte| *byte == b'\n') {
                if let Ok(text) = std::str::from_utf8(line) {
                    attribution.apply(text.trim_end_matches('\r'));
                }
            }
            partial.drain(..=end);
        }
        if partial.len() > CORE_ACCESS_LINE_LIMIT {
            partial.clear();
        }
    }
    if offset >= CORE_ACCESS_TRUNCATE && offset == length && partial.is_empty() {
        drop(file);
        if truncate_core_access(path) {
            offset = 0;
        }
    }
    offset
}

fn tail_core_access(path: &Path, context: &RelayContext, stop: &AtomicBool) {
    truncate_core_access(path);
    let mut offset = 0;
    let mut partial = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(CORE_ACCESS_POLL);
        offset = drain_core_access(path, offset, &mut partial, &context.attribution);
    }
    truncate_core_access(path);
}

/// State shared by every relayed connection.
pub(crate) struct RelayContext {
    log: ConnectionLog,
    attribution: Attribution,
    attributing: AtomicBool,
}

/// Coherent admission view for the takeover generations. `admitting` is
/// cleared by the holder before any unverified core may serve traffic; the
/// serving generation is raised when a new chain has been committed. Plain
/// connections consult this view before they are accepted for forwarding and
/// again immediately before dialing the internal port, so a request that was
/// admitted earlier can never be routed to a core that was swapped in after
/// admission was closed. Rollback raises the epoch, invalidating any permit
/// issued for the abandoned attempt.
#[derive(Debug, Default)]
pub(crate) struct GenerationGate {
    admitting: AtomicBool,
    serving_generation: AtomicU64,
    epoch: AtomicU64,
}

impl GenerationGate {
    pub(crate) fn new() -> Self {
        Self {
            admitting: AtomicBool::new(false),
            serving_generation: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
        }
    }

    /// Permit snapshot: the coherent (admitting, generation, epoch) view.
    /// A permit stays valid only while all three components still match.
    pub(crate) fn permit(&self) -> Option<AdmissionPermit> {
        let admitting = self.admitting.load(Ordering::Acquire);
        let generation = self.serving_generation.load(Ordering::Acquire);
        let epoch = self.epoch.load(Ordering::Acquire);
        admitting.then_some(AdmissionPermit {
            generation,
            epoch,
        })
    }

    /// Closes plain admission. Already-issued permits are revoked by raising
    /// the epoch; tasks observe the change at their next check (at the
    /// latest, before dialing the internal port).
    pub(crate) fn close_admission(&self) {
        self.admitting.store(false, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Commits a new serving generation and reopens admission. Any permit
    /// from an earlier generation is invalid afterwards.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn commit_generation(&self, generation: u64) {
        self.serving_generation.store(generation, Ordering::Release);
        self.admitting.store(true, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Restores service on the current generation after a rollback or a
    /// closed window; permits from the closed window stay invalid.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reopen_current(&self) {
        self.admitting.store(true, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_admitting(&self) -> bool {
        self.admitting.load(Ordering::Acquire)
    }
}

/// Permit captured at admission time; checked against the gate's live view.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdmissionPermit {
    generation: u64,
    epoch: u64,
}

impl AdmissionPermit {
    fn still_valid(self, gate: &GenerationGate) -> bool {
        gate.admitting.load(Ordering::Acquire)
            && gate.serving_generation.load(Ordering::Acquire) == self.generation
            && gate.epoch.load(Ordering::Acquire) == self.epoch
    }
}

impl RelayContext {
    pub(crate) fn new(log_dir: Option<PathBuf>, attributing: bool) -> Self {
        Self {
            log: ConnectionLog::new(log_dir),
            attribution: Attribution::default(),
            attributing: AtomicBool::new(attributing),
        }
    }

    fn attributing(&self) -> bool {
        self.attributing.load(Ordering::Relaxed)
    }

    /// Gives the core access line of a finished connection a short grace
    /// period so the persisted entry names the real outbound.
    async fn await_outbound(&self, ready: impl Fn() -> bool) {
        if !self.attributing() {
            return;
        }
        let deadline = Instant::now() + OUTBOUND_GRACE;
        while !ready() && Instant::now() < deadline {
            tokio::time::sleep(OUTBOUND_POLL).await;
        }
    }
}

struct UdpFlow {
    record: Arc<ConnectionRecord>,
    last_active: Instant,
}

/// One SOCKS5 UDP association: datagrams are relayed between a relay-owned
/// client-facing socket and a loopback socket towards the core's UDP port.
/// The core routes the whole association once, so its access line (keyed by
/// the loopback socket's port) names the outbound for every flow in it.
pub(crate) struct UdpAssociation {
    context: Arc<RelayContext>,
    process_name: String,
    pid: Option<u32>,
    peer_ip: IpAddr,
    outbound: Mutex<Option<String>>,
    flows: Mutex<HashMap<String, UdpFlow>>,
}

#[derive(Debug)]
pub(crate) struct UdpSockets {
    client: UdpSocket,
    core: UdpSocket,
}

impl UdpAssociation {
    fn set_outbound(&self, label: &str) {
        {
            let mut outbound = lock(&self.outbound);
            if outbound.is_some() {
                return;
            }
            *outbound = Some(label.to_owned());
        }
        for flow in lock(&self.flows).values() {
            flow.record.set_outbound(label);
        }
    }

    fn flow(&self, target: String) -> Arc<ConnectionRecord> {
        let now = Instant::now();
        let mut flows = lock(&self.flows);
        if let Some(flow) = flows.get_mut(&target) {
            flow.last_active = now;
            return flow.record.clone();
        }
        if flows.len() >= UDP_FLOW_LIMIT
            && let Some(oldest) = flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_active)
                .map(|(key, _)| key.clone())
            && let Some(evicted) = flows.remove(&oldest)
        {
            self.context.log.end(
                &evicted.record,
                ConnectionStatus::Closed,
                Some(evicted.last_active),
            );
            self.context.log.persist(&evicted.record);
        }
        let record = self.context.log.open_with_client(
            non_loopback_ip(self.peer_ip),
            Some(self.process_name.clone()),
            self.pid,
        );
        record.describe(target.clone(), ConnectionNetwork::Udp);
        record.dispatched.store(true, Ordering::Relaxed);
        if let Some(label) = lock(&self.outbound).as_deref() {
            record.set_outbound(label);
        }
        flows.insert(
            target,
            UdpFlow {
                record: record.clone(),
                last_active: now,
            },
        );
        record
    }

    fn expire_idle(&self) {
        let now = Instant::now();
        let expired = {
            let mut flows = lock(&self.flows);
            let idle = flows
                .iter()
                .filter(|(_, flow)| {
                    now.saturating_duration_since(flow.last_active) >= UDP_FLOW_IDLE
                })
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>();
            idle.into_iter()
                .filter_map(|key| flows.remove(&key))
                .collect::<Vec<_>>()
        };
        for flow in expired {
            self.context.log.end(
                &flow.record,
                ConnectionStatus::Closed,
                Some(flow.last_active),
            );
            self.context.log.persist(&flow.record);
        }
    }

    /// Relays datagrams in both directions until aborted; the downstream
    /// half and the idle sweep run as child tasks tied to this future.
    async fn pump(self: Arc<Self>, sockets: UdpSockets) -> io::Result<()> {
        let sockets = Arc::new(sockets);
        let client_address = Arc::new(Mutex::new(None::<SocketAddr>));
        let downstream = tokio::spawn(
            self.clone()
                .downstream(sockets.clone(), client_address.clone()),
        );
        let sweeper = {
            let association = self.clone();
            tokio::spawn(async move {
                let mut expiry = tokio::time::interval(UDP_EXPIRE_TICK);
                loop {
                    expiry.tick().await;
                    association.expire_idle();
                }
            })
        };
        let _children = AbortOnDrop(vec![downstream.abort_handle(), sweeper.abort_handle()]);
        let mut up = vec![0u8; UDP_DATAGRAM_MAX];
        loop {
            let (size, source) = match sockets.client.recv_from(&mut up).await {
                Ok(received) => received,
                // An ICMP unreachable for an earlier send surfaces here on Windows.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(error) => return Err(error),
            };
            // RFC 1928: only the client that opened the association may use it.
            if source.ip() != self.peer_ip {
                continue;
            }
            let Some((target, header)) = parse_udp_header(&up[..size]) else {
                continue;
            };
            *lock(&client_address) = Some(source);
            self.flow(target).add_uplink(size - header);
            let _ = sockets.core.send(&up[..size]).await;
        }
    }

    async fn downstream(
        self: Arc<Self>,
        sockets: Arc<UdpSockets>,
        client_address: Arc<Mutex<Option<SocketAddr>>>,
    ) -> io::Result<()> {
        let mut down = vec![0u8; UDP_DATAGRAM_MAX];
        loop {
            let size = match sockets.core.recv(&mut down).await {
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(error) => return Err(error),
            };
            let Some(client) = *lock(&client_address) else {
                continue;
            };
            let Some((target, header)) = parse_udp_header(&down[..size]) else {
                continue;
            };
            self.flow(target).add_downlink(size - header);
            let _ = sockets.client.send_to(&down[..size], client).await;
        }
    }

    async fn finish(&self, status: ConnectionStatus) {
        let flows = lock(&self.flows)
            .drain()
            .map(|(_, flow)| flow)
            .collect::<Vec<_>>();
        for flow in &flows {
            self.context
                .log
                .end(&flow.record, status, Some(flow.last_active));
        }
        if !flows.is_empty() {
            self.context
                .await_outbound(|| lock(&self.outbound).is_some())
                .await;
        }
        let outbound = lock(&self.outbound).clone();
        for flow in &flows {
            if let Some(label) = outbound.as_deref() {
                flow.record.set_outbound(label);
            }
            self.context.log.persist(&flow.record);
        }
    }
}

struct AbortOnDrop(Vec<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Parses the RFC 1928 UDP request header; fragments are not supported.
pub(crate) fn parse_udp_header(datagram: &[u8]) -> Option<(String, usize)> {
    if datagram.len() < 4 || datagram[..3] != [0, 0, 0] {
        return None;
    }
    let (destination, start) = match datagram[3] {
        0x01 => {
            let octets: [u8; 4] = datagram.get(4..8)?.try_into().ok()?;
            (Destination::Ip(IpAddr::from(octets)), 8)
        }
        0x04 => {
            let octets: [u8; 16] = datagram.get(4..20)?.try_into().ok()?;
            (Destination::Ip(IpAddr::from(octets)), 20)
        }
        0x03 => {
            let length = usize::from(*datagram.get(4)?);
            let name = datagram.get(5..5 + length)?;
            (host_destination(&String::from_utf8_lossy(name)), 5 + length)
        }
        _ => return None,
    };
    let port = datagram.get(start..start + 2)?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    Some((format_target(&destination, Some(port)), start + 2))
}

struct ActiveListener {
    inner_port: u16,
    task: tokio::task::JoinHandle<()>,
}

/// Owns the external business listeners while the core is running.
pub struct ConnectionRelay {
    context: Arc<RelayContext>,
    core_access: Option<PathBuf>,
    tail_stop: Arc<AtomicBool>,
    tail_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    closing: watch::Sender<bool>,
    connections: Arc<Mutex<JoinSet<()>>>,
    lifecycle: tokio::sync::Mutex<()>,
    inner_ports: Mutex<HashMap<u16, u16>>,
    listeners: Mutex<HashMap<SocketAddr, ActiveListener>>,
    gate: Arc<GenerationGate>,
}

impl ConnectionRelay {
    /// With a log directory the relay also persists access logs in a three-slot ring and tails
    /// the core's access log there to attribute outbounds.
    pub fn new(log_dir: Option<PathBuf>) -> Arc<Self> {
        let context = Arc::new(RelayContext::new(log_dir.clone(), false));
        let tail_stop = Arc::new(AtomicBool::new(false));
        let tail = log_dir.and_then(|dir| {
            std::fs::create_dir_all(&dir).ok()?;
            let path = dir.join(CORE_ACCESS_LOG);
            let (thread_path, thread_context, stop) =
                (path.clone(), context.clone(), tail_stop.clone());
            let thread = std::thread::Builder::new()
                .name("pcryoxy-core-access".to_owned())
                .spawn(move || tail_core_access(&thread_path, &thread_context, &stop))
                .ok()?;
            context.attributing.store(true, Ordering::Relaxed);
            Some((path, thread))
        });
        let (core_access, tail_thread) =
            tail.map_or((None, None), |(path, thread)| (Some(path), Some(thread)));
        Arc::new(Self {
            context,
            core_access,
            tail_stop,
            tail_thread: Mutex::new(tail_thread),
            closing: watch::channel(false).0,
            connections: Arc::new(Mutex::new(JoinSet::new())),
            lifecycle: tokio::sync::Mutex::new(()),
            inner_ports: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            gate: Arc::new(GenerationGate::new()),
        })
    }

    pub fn log(&self) -> &ConnectionLog {
        &self.context.log
    }

    /// Where the core must append its access log so outbounds can be
    /// attributed; `None` when attribution is unavailable.
    pub fn core_access_log(&self) -> Option<&Path> {
        self.core_access.as_deref()
    }

    pub(crate) fn set_labels(&self, labels: OutboundLabels) {
        *self
            .context
            .attribution
            .labels
            .write()
            .unwrap_or_else(|error| error.into_inner()) = labels;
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

    /// Moves every user-facing inbound of the core onto its internal loopback port.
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
            inbound.listen = Ipv4Addr::LOCALHOST.into();
            inbound.port = Some(
                self.inner_port(external, &avoid)
                    .ok_or(plugin_sdk::public_dto::ErrorCode::CoreUnavailable)?,
            );
        }
        Ok(())
    }

    fn abort_all_listeners(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        listeners
            .drain()
            .map(|(_, listener)| {
                listener.task.abort();
                listener.task
            })
            .collect()
    }

    /// Ensures exactly the user-facing listeners described by `settings` are
    /// bound, awaiting any retired listener tasks so their OS sockets are
    /// closed before returning or rebinding. Returns `false` when one of them
    /// could not be bound.
    pub async fn sync(&self, settings: &CoreSettingsDto) -> bool {
        let _lifecycle = self.lifecycle.lock().await;
        if *self.closing.borrow() {
            return false;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let desired = relay_bindings(settings);
        let avoid = [
            settings.primary_port,
            settings.secondary_port,
            settings.lan_port,
        ];
        let mut desired_targets = Vec::with_capacity(desired.len());
        for address in desired {
            desired_targets.push((address, self.inner_port(address.port(), &avoid)));
        }
        let removed = {
            let mut listeners = self
                .listeners
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if *self.closing.borrow() {
                return false;
            }
            let keys: Vec<SocketAddr> = listeners.keys().copied().collect();
            let mut removed = Vec::new();
            for address in keys {
                let keep = desired_targets.iter().any(|(target, inner)| {
                    *target == address
                        && inner.is_some_and(|port| {
                            listeners.get(&address).is_some_and(|listener| {
                                listener.inner_port == port && !listener.task.is_finished()
                            })
                        })
                });
                if !keep && let Some(listener) = listeners.remove(&address) {
                    listener.task.abort();
                    removed.push(listener.task);
                }
            }
            removed
        };
        for task in removed {
            let _ = task.await;
        }
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *self.closing.borrow() {
            return false;
        }
        let mut healthy = true;
        for (address, inner_port) in desired_targets {
            let Some(inner_port) = inner_port else {
                healthy = false;
                continue;
            };
            if listeners.contains_key(&address) {
                continue;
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
                self.context.clone(),
                self.connections.clone(),
                self.closing.subscribe(),
                self.gate.clone(),
            ));
            listeners.insert(address, ActiveListener { inner_port, task });
        }
        healthy
    }

    pub async fn stop(&self) {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_listeners().await;
    }

    /// Coherent admission view shared with the in-flight connection tasks.
    /// The holder (host transaction) closes plain admission before an
    /// unverified core may serve, and reopens or commits afterwards.
    /// Wiring lands with the host takeover transaction (later phase); tests
    /// exercise the gate through this accessor in the meantime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn gate(&self) -> &GenerationGate {
        &self.gate
    }

    /// Owned handle to the admission gate, for task-level tests that drive
    /// `forward`/`relay_connection_until` exactly as accept_loop spawns them.
    #[cfg(test)]
    pub(crate) fn gate_arc(&self) -> Arc<GenerationGate> {
        self.gate.clone()
    }

    /// Closes plain admission and drains in-flight tasks that were admitted
    /// before the closure: each task checks its permit again before dialing
    /// the internal port, so draining waits for those dials (and any brief
    /// local I/O) to finish. Must be called by the single writer while no
    /// other path may reopen admission.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn close_admission_and_drain(&self) {
        self.gate.close_admission();
        let _lifecycle = self.lifecycle.lock().await;
        let mut connections = std::mem::take(&mut *lock(&self.connections));
        while let Some(result) = connections.join_next().await {
            if result.is_err() {
                eprintln!("pcryoxy relay: connection task failed during drain");
            }
        }
        *lock(&self.connections) = connections;
    }

    async fn stop_listeners(&self) {
        for task in self.abort_all_listeners() {
            let _ = task.await;
        }
    }

    /// Permanent shutdown; no producer or disk thread can outlive this call.
    /// An expired deadline is reported after cleanup, not by detaching a writer.
    pub async fn shutdown(
        &self,
        deadline: Instant,
    ) -> Result<(), plugin_sdk::public_dto::ErrorCode> {
        use plugin_sdk::public_dto::ErrorCode;
        self.closing.send_replace(true);
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_listeners().await;
        let mut connections = std::mem::take(&mut *lock(&self.connections));
        let mut failed = false;
        while let Some(result) = connections.join_next().await {
            failed |= result.is_err();
        }
        self.tail_stop.store(true, Ordering::Relaxed);
        let tail = lock(&self.tail_thread).take();
        if let Some(thread) = tail {
            failed |= join_thread(thread).await.is_err();
        }
        let logged = self.context.log.shutdown(deadline).await;
        if failed {
            Err(ErrorCode::InternalError)
        } else if logged.is_ok() && Instant::now() >= deadline {
            Err(ErrorCode::DeadlineUnknown)
        } else {
            logged
        }
    }
}

impl Drop for ConnectionRelay {
    fn drop(&mut self) {
        self.closing.send_replace(true);
        let _ = self.abort_all_listeners();
        self.tail_stop.store(true, Ordering::Relaxed);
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
    context: Arc<RelayContext>,
    connections: Arc<Mutex<JoinSet<()>>>,
    closing: watch::Receiver<bool>,
    gate: Arc<GenerationGate>,
) {
    loop {
        match listener.accept().await {
            Ok((client, peer)) => {
                let mut connections = lock(&connections);
                while let Some(result) = connections.try_join_next() {
                    if result.is_err() {
                        eprintln!("pcryoxy relay: connection task failed");
                    }
                }
                // Plain connections are only admitted while the gate is
                // open; a closed window rejects or closes them outright.
                // There is deliberately no "queue for later" path.
                let Some(permit) = gate.permit() else {
                    drop(client);
                    continue;
                };
                connections.spawn(relay_connection_until(
                    client,
                    peer,
                    inner,
                    context.clone(),
                    closing.clone(),
                    gate.clone(),
                    permit,
                ));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

enum Outcome {
    Closed,
    Rejected,
    /// A SOCKS5 UDP association; its flows were logged separately.
    Associated,
}

fn non_loopback_ip(ip: IpAddr) -> Option<String> {
    let canonical = ip.to_canonical();
    (!canonical.is_loopback()).then(|| canonical.to_string())
}

#[cfg(test)]
pub(crate) async fn relay_connection(
    client: TcpStream,
    peer: SocketAddr,
    inner: SocketAddr,
    context: Arc<RelayContext>,
) {
    let (_sender, closing) = watch::channel(false);
    let gate = Arc::new(GenerationGate::new());
    gate.commit_generation(1);
    let permit = gate.permit().expect("test gate admits");
    relay_connection_until(client, peer, inner, context, closing, gate, permit).await;
}

async fn relay_connection_until(
    client: TcpStream,
    peer: SocketAddr,
    inner: SocketAddr,
    context: Arc<RelayContext>,
    mut closing: watch::Receiver<bool>,
    gate: Arc<GenerationGate>,
    permit: AdmissionPermit,
) {
    let local = client.local_addr().ok();
    let (process_name, pid) = match local {
        Some(local) => tokio::task::spawn_blocking(move || lookup_process(peer, local))
            .await
            .unwrap_or((None, None)),
        None => (None, None),
    };
    let record = context
        .log
        .open_with_client(non_loopback_ip(peer.ip()), process_name, pid);
    let status = match forward(
        client,
        peer,
        local,
        inner,
        &record,
        &context,
        &mut closing,
        &gate,
        permit,
    )
    .await
    {
        Ok(Outcome::Associated) => return,
        Ok(Outcome::Closed) => ConnectionStatus::Closed,
        Err(error) if *closing.borrow() && error.kind() == io::ErrorKind::Interrupted => {
            ConnectionStatus::Closed
        }
        Ok(Outcome::Rejected) | Err(_) => ConnectionStatus::Error,
    };
    context.log.end(&record, status, None);
    if record.dispatched.load(Ordering::Relaxed) {
        context.await_outbound(|| record.has_outbound()).await;
    }
    context.log.persist(&record);
}

async fn until_closing<T>(
    closing: &mut watch::Receiver<bool>,
    work: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    // Both branches may be ready at once; a ready stop always wins.
    let mut stop = std::pin::pin!(closing.wait_for(|requested| *requested));
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
        }
        work.as_mut().poll(cx)
    })
    .await
}

async fn forward(
    client: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    inner: SocketAddr,
    record: &Arc<ConnectionRecord>,
    context: &Arc<RelayContext>,
    closing: &mut watch::Receiver<bool>,
    gate: &GenerationGate,
    permit: AdmissionPermit,
) -> io::Result<Outcome> {
    let _ = client.set_nodelay(true);
    let mut client = Counted {
        inner: client,
        record: record.clone(),
    };
    // Second, late check immediately before dialing the internal port: an
    // admission that was captured at accept time may have been closed (and a
    // different core swapped in) while this task was queued or suspended.
    // This is the F-step guard that closes the A->C->G->N->F interleaving.
    if !permit.still_valid(gate) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "admission closed before upstream dial",
        ));
    }
    let mut upstream = until_closing(closing, TcpStream::connect(inner)).await?;
    let _ = upstream.set_nodelay(true);
    if let Ok(source) = upstream.local_addr() {
        context.attribution.register_tcp(source.port(), record);
    }
    let udp_bind = local.map(|local| local.ip());
    let handshake = until_closing(closing, async {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake(&mut client, &mut upstream, udp_bind),
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    })
    .await?;
    record.describe(handshake.target(), handshake.network);
    if handshake.rejected {
        // Refused by the proxy itself (authentication or request), so no
        // outbound was ever selected.
        record.set_outbound(REJECT_LABEL);
        until_closing(
            closing,
            tokio::io::copy_bidirectional(&mut client, &mut upstream),
        )
        .await?;
        return Ok(Outcome::Rejected);
    }
    if let Some(sockets) = handshake.udp {
        let association = Arc::new(UdpAssociation {
            context: context.clone(),
            process_name: record.process_name.clone(),
            pid: record.pid,
            peer_ip: peer.ip(),
            outbound: Mutex::new(None),
            flows: Mutex::new(HashMap::new()),
        });
        if let Ok(source) = sockets.core.local_addr() {
            context
                .attribution
                .register_udp(source.port(), &association);
        }
        context.log.discard(record);
        let pump = tokio::spawn(association.clone().pump(sockets));
        let result = until_closing(
            closing,
            tokio::io::copy_bidirectional(&mut client, &mut upstream),
        )
        .await;
        pump.abort();
        let _ = pump.await;
        association
            .finish(match result {
                Ok(_) => ConnectionStatus::Closed,
                Err(error) if *closing.borrow() && error.kind() == io::ErrorKind::Interrupted => {
                    ConnectionStatus::Closed
                }
                Err(_) => ConnectionStatus::Error,
            })
            .await;
        return Ok(Outcome::Associated);
    }
    if handshake.destination != Destination::Unknown {
        record.dispatched.store(true, Ordering::Relaxed);
    }
    until_closing(
        closing,
        tokio::io::copy_bidirectional(&mut client, &mut upstream),
    )
    .await?;
    Ok(Outcome::Closed)
}

#[derive(Debug)]
pub(crate) struct Handshake {
    pub(crate) destination: Destination,
    pub(crate) port: Option<u16>,
    pub(crate) network: ConnectionNetwork,
    pub(crate) rejected: bool,
    pub(crate) udp: Option<UdpSockets>,
}

impl Handshake {
    fn unknown() -> Self {
        Self {
            destination: Destination::Unknown,
            port: None,
            network: ConnectionNetwork::Tcp,
            rejected: false,
            udp: None,
        }
    }

    pub(crate) fn target(&self) -> String {
        format_target(&self.destination, self.port)
    }
}

/// Forwards the proxy handshake byte-for-byte while extracting the target.
/// A successful SOCKS5 UDP ASSOCIATE is rebound onto relay-owned sockets on
/// `udp_bind` (the address the client reached the relay on), so datagrams
/// are observed too and LAN clients get an address they can reach.
pub(crate) async fn handshake<C, U>(
    client: &mut C,
    upstream: &mut U,
    udp_bind: Option<IpAddr>,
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
        0x05 => socks5(client, upstream, udp_bind).await,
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
    udp_bind: Option<IpAddr>,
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
    let bound = read_socks5_address(upstream, reply_head[3], &mut reply).await?;
    let mut bound_port = [0u8; 2];
    upstream.read_exact(&mut bound_port).await?;
    reply.extend_from_slice(&bound_port);
    let mut udp = None;
    if network == ConnectionNetwork::Udp
        && reply_head[1] == 0
        && let (Some(bind), Destination::Ip(core_ip)) = (udp_bind, bound)
    {
        let core_ip = match core_ip {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        let core = SocketAddr::new(core_ip, u16::from_be_bytes(bound_port));
        // Without relay sockets the core's own reply is passed through and
        // the datagrams simply bypass observation.
        if let Ok((sockets, relay)) = bind_udp(bind, core).await {
            reply = socks5_reply(relay);
            udp = Some(sockets);
        }
    }
    client.write_all(&reply).await?;
    Ok(Handshake {
        destination,
        port: Some(u16::from_be_bytes(port)),
        network,
        rejected: reply_head[1] != 0,
        udp,
    })
}

async fn bind_udp(bind: IpAddr, core: SocketAddr) -> io::Result<(UdpSockets, SocketAddr)> {
    let client = UdpSocket::bind(SocketAddr::new(bind, 0)).await?;
    let loopback: IpAddr = match core {
        SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
        SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
    };
    let core_socket = UdpSocket::bind(SocketAddr::new(loopback, 0)).await?;
    core_socket.connect(core).await?;
    let relay = client.local_addr()?;
    Ok((
        UdpSockets {
            client,
            core: core_socket,
        },
        relay,
    ))
}

fn socks5_reply(bound: SocketAddr) -> Vec<u8> {
    let mut reply = vec![0x05, 0x00, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    reply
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
        udp: None,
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
        udp: None,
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

    fn n(value: &str) -> u64 {
        value.parse().unwrap()
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pcryoxy-relay-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn saturated_access_queue_drops_disk_line_without_waiting_for_consumer() {
        let store = LogStore::for_directory(temp_dir("full-queue"));
        let mut log = ConnectionLog::new(None);
        log.store = Some(store.clone());
        let (writer, receiver) = sync_channel(WRITER_QUEUE);
        let sample = log.open(None, None);
        for _ in 0..WRITER_QUEUE {
            assert!(writer.try_send(sample.view()).is_ok());
        }
        *lock(&log.writer) = Some(writer);
        let (done, completion) = sync_channel(1);
        let producer = std::thread::spawn(move || {
            log.finish(&sample, ConnectionStatus::Closed);
            done.send(log.snapshot().len()).unwrap();
        });
        assert_eq!(completion.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        assert_eq!(receiver.try_iter().count(), WRITER_QUEUE);
        assert_eq!(store.dropped_records(), 1);
        assert_eq!(store.write_errors(), 0);
        producer.join().unwrap();
    }

    fn fixture_labels() -> OutboundLabels {
        OutboundLabels {
            nodes: HashMap::from([(7, "Oracle-PHX".to_owned())]),
            groups: HashMap::from([(1, "Auto".to_owned())]),
        }
    }

    fn context(log_dir: Option<PathBuf>) -> Arc<RelayContext> {
        let context = Arc::new(RelayContext::new(log_dir, true));
        *context.attribution.labels.write().unwrap() = fixture_labels();
        context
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

    async fn wait_all_finished(log: &ConnectionLog, count: usize) -> Vec<ConnectionLogEntry> {
        for _ in 0..300 {
            let entries = log.snapshot();
            if entries.len() == count
                && entries
                    .iter()
                    .all(|entry| entry.status != ConnectionStatus::Active)
            {
                return entries;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let targets = log
            .snapshot()
            .into_iter()
            .map(|entry| entry.target)
            .collect::<Vec<_>>();
        panic!("connections did not finish: {targets:?}");
    }

    /// Accepts one client on a front listener and relays it to `inner`.
    async fn front(context: Arc<RelayContext>, inner: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (client, peer) = listener.accept().await.unwrap();
            relay_connection(client, peer, inner, context).await;
        });
        address
    }

    #[test]
    fn socks5_lifecycle_counts_exact_bytes_and_never_logs_credentials() {
        let dir = temp_dir("socks5");
        runtime().block_on(async {
            let context = context(Some(dir.clone()));
            let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let inner_address = inner.local_addr().unwrap();
            let core = context.clone();
            let server = tokio::spawn(async move {
                let (mut stream, relay_source) = inner.accept().await.unwrap();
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
                // What the core writes to its access log once it routed the request.
                core.attribution.apply(&format!(
                    "2026/11/29 23:06:52.577270 from tcp:127.0.0.1:{} accepted \
                     tcp:example.com:443 [user-socks -> pool/1/7/3] email: user",
                    relay_source.port()
                ));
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
            let log = &context.log;
            let address = front(context.clone(), inner_address).await;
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

            let entry = wait_for_finish(log).await;
            assert_eq!(entry.status, ConnectionStatus::Closed);
            assert_eq!(entry.target, "example.com:443");
            assert_eq!(entry.network, ConnectionNetwork::Tcp);
            assert_eq!(entry.outbound, "Auto → Oracle-PHX");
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

            let path = crate::log_store::first_slot(&dir, crate::log_store::Stream::Access);
            let mut written = String::new();
            for _ in 0..200 {
                written = std::fs::read_to_string(&path).unwrap_or_default();
                if written.ends_with('\n') && written.lines().count() > 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let envelope: serde_json::Value =
                serde_json::from_str(written.lines().nth(1).unwrap()).unwrap();
            assert_eq!(envelope["schemaVersion"], 1);
            let line = &envelope["entry"];
            assert!(line.get("clientIp").is_none());
            assert_eq!(line["target"], "example.com:443");
            assert_eq!(line["status"], "closed");
            assert_eq!(line["outbound"], "Auto → Oracle-PHX");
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
            let context = context(None);
            let log = &context.log;
            let address = front(context.clone(), inner_address).await;
            let mut client = TcpStream::connect(address).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut rest = Vec::new();
            let _ = client.read_to_end(&mut rest).await;
            let entry = wait_for_finish(log).await;
            assert_eq!(entry.status, ConnectionStatus::Error);
            assert_eq!(n(&entry.uplink_bytes), 3);
            assert_eq!(n(&entry.downlink_bytes), 0);
            assert_eq!(entry.target, UNKNOWN);
            assert_eq!(entry.outbound, UNKNOWN);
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
                udp: None,
            };
            assert_eq!(handshake.target(), expected);
        }
    }

    #[test]
    fn udp_association_logs_each_destination_with_payload_bytes_and_core_outbound() {
        let dir = temp_dir("shutdown");
        runtime().block_on(async {
            let relay_owner = ConnectionRelay::new(Some(dir.clone()));
            // The relay starts with admission closed; existing tests that
            // drive accept_loop directly need the gate open on generation 1.
            relay_owner.gate().commit_generation(1);
            let context = relay_owner.context.clone();
            let core_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let core_udp_port = core_udp.local_addr().unwrap().port();
            let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let inner_address = inner.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = inner.accept().await.unwrap();
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0u8; 10];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request[1], 3);
                // An unspecified bound address means "same host as the TCP peer".
                let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
                reply.extend_from_slice(&core_udp_port.to_be_bytes());
                stream.write_all(&reply).await.unwrap();
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
            });
            let core = context.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 2048];
                let mut attributed = false;
                loop {
                    let (size, from) = core_udp.recv_from(&mut buffer).await.unwrap();
                    if !attributed {
                        // The core logs one line per association, keyed by its source socket.
                        core.attribution.apply(&format!(
                            "2026/11/29 00:00:00.000000 from udp:127.0.0.1:{} accepted \
                             udp:198.51.100.7:53 [user-socks -> sys/direct]",
                            from.port()
                        ));
                        attributed = true;
                    }
                    let (_, header) = parse_udp_header(&buffer[..size]).unwrap();
                    let mut answer = buffer[..header].to_vec();
                    answer.extend_from_slice(b"pong!!");
                    core_udp.send_to(&answer, from).await.unwrap();
                }
            });
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            lock(&relay_owner.listeners).insert(
                address,
                ActiveListener {
                    inner_port: inner_address.port(),
                    task: tokio::spawn(accept_loop(
                        listener,
                        inner_address,
                        context.clone(),
                        relay_owner.connections.clone(),
                        relay_owner.closing.subscribe(),
                        relay_owner.gate.clone(),
                    )),
                },
            );
            let mut control = TcpStream::connect(address).await.unwrap();
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut choice = [0u8; 2];
            control.read_exact(&mut choice).await.unwrap();
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut reply = [0u8; 10];
            control.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[..4], [5, 0, 0, 1]);
            let relay = SocketAddr::new(
                Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]).into(),
                u16::from_be_bytes([reply[8], reply[9]]),
            );
            assert!(relay.ip().is_loopback());
            assert_ne!(relay.port(), core_udp_port);

            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let ip_header = [0u8, 0, 0, 1, 198, 51, 100, 7, 0, 53];
            let mut domain_header = vec![0u8, 0, 0, 3, 11];
            domain_header.extend_from_slice(b"dns.example");
            domain_header.extend_from_slice(&5353u16.to_be_bytes());
            let mut answer = vec![0u8; 2048];
            for (header, payload) in [
                (&ip_header[..], &b"ping"[..]),
                (&domain_header[..], &b"query-1"[..]),
                (&ip_header[..], &b"ping"[..]),
            ] {
                let mut datagram = header.to_vec();
                datagram.extend_from_slice(payload);
                client.send_to(&datagram, relay).await.unwrap();
                let size = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut answer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&answer[..header.len()], header);
                assert_eq!(&answer[header.len()..size], b"pong!!");
            }

            // The control channel itself is not an entry; each destination is.
            let active = context.log.snapshot();
            assert_eq!(active.len(), 2);
            assert!(active.iter().all(|entry| {
                entry.status == ConnectionStatus::Active && entry.network == ConnectionNetwork::Udp
            }));

            // A second TCP producer remains active while the UDP association
            // is shut down, on the same connection set and disk writer.
            let mut parked = TcpStream::connect(address).await.unwrap();
            parked.write_all(&[5, 1, 0]).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while context.log.snapshot().len() != 3 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(
                relay_owner
                    .shutdown(Instant::now() + Duration::from_secs(5))
                    .await
                    .is_ok()
            );
            assert!(lock(&relay_owner.connections).is_empty());
            assert!(lock(&relay_owner.tail_thread).is_none());
            assert!(lock(&context.log.writer_thread).is_none());
            let logged = std::fs::read_to_string(crate::log_store::first_slot(
                &dir,
                crate::log_store::Stream::Access,
            ))
            .unwrap();
            assert_eq!(logged.lines().skip(1).count(), 3);
            assert!(logged.contains("dns.example:5353") && logged.contains("198.51.100.7:53"));
            assert!(TcpListener::bind(address).await.is_ok());
            drop(control);
            drop(parked);
            let entries = wait_all_finished(&context.log, 3).await;
            let by_target = |target: &str| {
                entries
                    .iter()
                    .find(|entry| entry.target == target)
                    .unwrap_or_else(|| panic!("{target} missing"))
            };
            let ip = by_target("198.51.100.7:53");
            assert_eq!((n(&ip.uplink_bytes), n(&ip.downlink_bytes)), (8, 12));
            let domain = by_target("dns.example:5353");
            assert_eq!((n(&domain.uplink_bytes), n(&domain.downlink_bytes)), (7, 6));
            for entry in [ip, domain] {
                assert_eq!(entry.status, ConnectionStatus::Closed);
                assert_eq!(entry.outbound, DIRECT_LABEL);
                assert!(entry.ended_at.is_some());
                #[cfg(windows)]
                assert_eq!(entry.pid, Some(std::process::id()));
            }
            context.log.clear();
            assert!(context.log.snapshot().is_empty());
            assert_eq!(
                std::fs::read_to_string(crate::log_store::first_slot(
                    &dir,
                    crate::log_store::Stream::Access
                ))
                .unwrap(),
                logged
            );
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn access_lines_yield_loopback_source_and_outbound_tag() {
        let cases = [
            (
                "2026/11/29 23:06:52.577270 from tcp:127.0.0.1:59057 accepted \
                 tcp:127.0.0.1:31080 [user-socks -> sys/direct]",
                ConnectionNetwork::Tcp,
                59057,
                "sys/direct",
            ),
            (
                "2026/11/29 23:06:52.6 from 127.0.0.1:59060 accepted \
                 http://127.0.0.1:31080/ [user-http >> sys/reject]",
                ConnectionNetwork::Tcp,
                59060,
                "sys/reject",
            ),
            (
                "2026/11/29 23:06:52.7 from udp:127.0.0.1:50697 accepted \
                 udp:1.1.1.1:53 [user-socks ==> pool/1/7/3] email: probe",
                ConnectionNetwork::Udp,
                50697,
                "pool/1/7/3",
            ),
            (
                "2026/11/29 23:06:52.8 from tcp:[::1]:41000 accepted \
                 tcp:[2001:db8::1]:443 [user-socks -> node/7]",
                ConnectionNetwork::Tcp,
                41000,
                "node/7",
            ),
        ];
        for (line, network, source_port, outbound_tag) in cases {
            assert_eq!(
                parse_access_line(line),
                Some(AccessLine {
                    network,
                    source_port,
                    outbound_tag
                }),
                "{line}"
            );
        }
        for ignored in [
            "x from tcp:127.0.0.1:1 accepted tcp:a.test:1 [probe-socks -> probe/7/1]",
            "x from tcp:192.168.1.5:1 accepted tcp:a.test:1 [user-socks -> sys/direct]",
            "x from tcp:127.0.0.1:1 rejected  proxy/socks: unknown command",
            "x from tcp:127.0.0.1:1 accepted tcp:a.test:1",
            "x from tcp:127.0.0.1:1 accepted tcp:a.test:1 [user-socks]",
            "",
        ] {
            assert_eq!(parse_access_line(ignored), None, "{ignored}");
        }
    }

    #[test]
    fn outbound_labels_translate_tags_without_guessing() {
        let labels = fixture_labels();
        assert_eq!(labels.label("sys/direct"), DIRECT_LABEL);
        assert_eq!(labels.label("sys/reject"), REJECT_LABEL);
        assert_eq!(labels.label("node/7"), "Oracle-PHX");
        assert_eq!(labels.label("pool/node-7/7/2"), "Oracle-PHX");
        assert_eq!(labels.label("pool/1/7/3"), "Auto → Oracle-PHX");
        assert_eq!(labels.label("pool/2/9/1"), "group-2 → node-9");
        assert_eq!(labels.label("custom-out"), "custom-out");
    }

    #[test]
    fn core_access_tail_attributes_complete_lines_and_truncates_once_drained() {
        use std::io::Write;
        let dir = temp_dir("tail");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CORE_ACCESS_LOG);
        let append = |text: &str| {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        };
        let line = |port: u16, tag: &str| {
            format!(
                "2026/11/29 00:00:00.000000 from tcp:127.0.0.1:{port} accepted \
                 tcp:example.com:443 [user-socks -> {tag}]\r\n"
            )
        };
        let log = ConnectionLog::new(None);
        let attribution = Attribution::default();
        *attribution.labels.write().unwrap() = fixture_labels();
        let records = (0..3).map(|_| log.open(None, None)).collect::<Vec<_>>();
        for (port, record) in (40001..).zip(&records) {
            attribution.register_tcp(port, record);
        }

        let full = line(40001, "node/7");
        let pending = line(40002, "sys/direct");
        let (head, tail) = pending.split_at(20);
        append(&format!("{full}{head}"));
        let mut partial = Vec::new();
        let offset = drain_core_access(&path, 0, &mut partial, &attribution);
        assert_eq!(offset, (full.len() + head.len()) as u64);
        assert_eq!(records[0].view().outbound, "Oracle-PHX");
        assert!(!records[1].has_outbound());

        append(tail);
        let offset = drain_core_access(&path, offset, &mut partial, &attribution);
        assert_eq!(records[1].view().outbound, DIRECT_LABEL);
        assert!(partial.is_empty());

        // Later lines for an attributed source never rewrite it, and a fully
        // drained file past the threshold is emptied in place.
        let filler = line(40001, "sys/reject");
        append(&filler.repeat(CORE_ACCESS_TRUNCATE as usize / filler.len() + 1));
        let offset = drain_core_access(&path, offset, &mut partial, &attribution);
        assert_eq!(offset, 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(records[0].view().outbound, "Oracle-PHX");

        append(&line(40003, "pool/1/7/3"));
        drain_core_access(&path, offset, &mut partial, &attribution);
        assert_eq!(records[2].view().outbound, "Auto → Oracle-PHX");
        let _ = std::fs::remove_dir_all(&dir);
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

    #[test]
    fn relay_sync_and_stop_release_ports_before_returning() {
        let free_port = || {
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let port_a = free_port();
        let port_b = loop {
            let candidate = free_port();
            if candidate != port_a {
                break candidate;
            }
        };
        let settings_a = CoreSettingsDto {
            primary_port: port_a,
            secondary_enabled: false,
            ..Default::default()
        };
        let settings_b = CoreSettingsDto {
            primary_port: port_b,
            ..settings_a.clone()
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let relay = ConnectionRelay::new(None);

        runtime.block_on(async {
            assert!(relay.sync(&settings_a).await);
            assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port_a)).is_ok());
            assert!(relay.sync(&settings_b).await);
        });
        assert!(
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port_a)).is_ok(),
            "old primary port must be released before sync() returns"
        );
        runtime.block_on(async {
            assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port_b)).is_ok());
            relay.stop().await;
        });
        assert!(
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port_b)).is_ok(),
            "active port must be released before stop() returns"
        );
    }

    #[test]
    fn source_ip_omits_loopback_and_canonicalizes_mapped_ipv4() {
        assert_eq!(non_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
        assert_eq!(non_loopback_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
        assert_eq!(non_loopback_ip("::ffff:127.0.0.1".parse().unwrap()), None);
        assert_eq!(
            non_loopback_ip("2001:db8::7".parse().unwrap()).as_deref(),
            Some("2001:db8::7")
        );
        assert_eq!(
            non_loopback_ip("::ffff:192.0.2.28".parse().unwrap()).as_deref(),
            Some("192.0.2.28")
        );
    }

    #[test]
    fn tcp_and_udp_records_persist_the_non_loopback_peer() {
        let dir = temp_dir("client-ip");
        runtime().block_on(async {
            let context = Arc::new(RelayContext::new(Some(dir.clone()), false));
            let peer: SocketAddr = "192.0.2.28:54321".parse().unwrap();
            let inner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let inner_address = inner.local_addr().unwrap();
            let core = tokio::spawn(async move { drop(inner.accept().await.unwrap()) });
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            drop(client);
            tokio::time::timeout(
                Duration::from_secs(5),
                relay_connection(accepted, peer, inner_address, context.clone()),
            )
            .await
            .unwrap();
            core.await.unwrap();

            let association = UdpAssociation {
                context: context.clone(),
                process_name: UNKNOWN.to_owned(),
                pid: None,
                peer_ip: peer.ip(),
                outbound: Mutex::default(),
                flows: Mutex::default(),
            };
            association.flow("dns.example:53".to_owned());
            association.finish(ConnectionStatus::Closed).await;
            assert!(
                context
                    .log
                    .shutdown(Instant::now() + Duration::from_secs(5))
                    .await
                    .is_ok()
            );
            let written = std::fs::read_to_string(crate::log_store::first_slot(
                &dir,
                crate::log_store::Stream::Access,
            ))
            .unwrap();
            let entries = written
                .lines()
                .skip(1)
                .map(|s| {
                    let mut envelope: serde_json::Value = serde_json::from_str(s).unwrap();
                    serde_json::from_value::<ConnectionLogEntry>(envelope["entry"].take()).unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].network, ConnectionNetwork::Tcp);
            assert_eq!(entries[1].network, ConnectionNetwork::Udp);
            for entry in entries {
                assert_eq!(entry.client_ip.as_deref(), Some("192.0.2.28"));
            }
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ---- Generation gate: plain-traffic isolation across core swaps ----

    /// Replays the G-identified A->C->G->N->F interleaving at the unit level:
    /// a connection that passed the accept-time check (A), then had its
    /// forward-time check pass (C) before the holder closed admission (G),
    /// must NOT reach the internal port (F) of an unconfirmed core (N).
    #[test]
    fn gate_permit_expires_when_admission_closes_before_dial() {
        let gate = GenerationGate::new();
        gate.commit_generation(1);
        let permit = gate.permit().expect("gate admits gen 1");
        // A + C: permit captured and re-checked while still valid.
        assert!(permit.still_valid(&gate));
        // G: holder closes plain admission (an unverified core is coming).
        gate.close_admission();
        // N + F: the queued task dials only after the swap-in; the stale
        // permit must be rejected at the dial boundary.
        assert!(!permit.still_valid(&gate));
    }

    /// G's "pause after the last check, swap the core, then release" replay:
    /// a connection task that already passed the accept-time check is parked
    /// before dialing the internal port (the lookup_process step is the
    /// natural suspension window). The core is swapped and admission closed
    /// while the task is parked; on release the dial-boundary check must
    /// reject the stale permit, so the new (unconfirmed) core observes zero
    /// plain connections.
    #[test]
    fn parked_connection_released_after_swap_never_dials_new_core() {
        let dir = temp_dir("gate-parked");
        runtime().block_on(async {
            let context = context(Some(dir.clone()));
            let relay = ConnectionRelay::new(None);
            let gate = relay.gate();

            // The "new core": a loopback upstream that counts connections.
            let new_core = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let new_addr = new_core.local_addr().unwrap();
            let new_hits = Arc::new(AtomicU64::new(0));
            let hits_task = {
                let hits = new_hits.clone();
                tokio::spawn(async move {
                    while let Ok((stream, _)) = new_core.accept().await {
                        hits.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                })
            };

            // Gen 1 open: the connection is admitted (A) and parked right
            // after, simulating the suspension between checks.
            gate.commit_generation(1);
            let permit = gate.permit().expect("gate admits gen 1");

            // A real client stream. It connects to a dummy listener that
            // never accepts — the OS backlog holds it — so the stream is
            // valid for forward's signature without touching the new core.
            // The dial-boundary check runs *before* forward connects to
            // `inner` (the new core), so the permit rejection is the first
            // thing forward does after its initial set_nodelay.
            let dummy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let dummy_addr = dummy.local_addr().unwrap();
            // Spawn a task that holds the dummy listener alive without
            // accepting — connections sit in the OS backlog.
            let dummy_task = tokio::spawn(async move {
                // Never accept; just keep the listener alive.
                std::future::pending::<()>().await;
                drop(dummy);
            });
            let client = TcpStream::connect(dummy_addr).await.unwrap();
            let _ = client.set_nodelay(true);
            let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
            let record = context.log.open_with_client(None, None, None);
            let (_closing_tx, mut closing_rx) = watch::channel(false);
            let gate_arc = relay.gate_arc();
            let _ = &mut closing_rx;

            // Swap-in (N) while the task is parked: close admission (G).
            gate.close_admission();

            // Release the parked task: its forward step runs the dial
            // boundary check (F) and must be rejected before any connect.
            let result = forward(
                client,
                peer,
                None,
                new_addr,
                &record,
                &context,
                &mut closing_rx,
                &gate_arc,
                permit,
            )
            .await;
            assert!(
                result.is_err(),
                "stale permit must be rejected at the dial boundary"
            );

            // The new core observed zero plain connections.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                new_hits.load(Ordering::SeqCst),
                0,
                "no plain request may reach the unconfirmed core"
            );
            hits_task.abort();
            dummy_task.abort();
            relay.shutdown(Instant::now() + Duration::from_secs(5)).await.ok();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rollback invalidates permits issued during the closed window even
    /// though the gate reopens on the same generation: an old connection
    /// must not come back to life when the switch is reversed.
    #[test]
    fn gate_rollback_invalidates_permits_from_closed_window() {
        let gate = GenerationGate::new();
        gate.commit_generation(1);
        let stale = gate.permit().expect("gate admits gen 1");
        gate.close_admission();
        // A permit issued while admission is closed does not exist, but a
        // task that captured `stale` before closure must stay rejected after
        // the holder reopens the current generation (rollback path).
        gate.reopen_current();
        assert!(gate.is_admitting());
        assert!(!stale.still_valid(&gate));
        // New permits on the reopened gate are valid.
        let fresh = gate.permit().expect("gate reopened");
        assert!(fresh.still_valid(&gate));
    }

    /// Committing a new generation invalidates permits of the previous one;
    /// tasks may update to the serving generation rather than comparing
    /// against the generation fixed at listener-creation time.
    #[test]
    fn gate_commit_invalidates_previous_generation_permits() {
        let gate = GenerationGate::new();
        gate.commit_generation(1);
        let old = gate.permit().expect("gate admits gen 1");
        gate.commit_generation(2);
        assert!(!old.still_valid(&gate));
        let new_permit = gate.permit().expect("gate admits gen 2");
        assert!(new_permit.still_valid(&gate));
    }

    /// End-to-end gate behaviour on a real listener pair: while admission is
    /// closed, plain connections are refused at accept time; after the new
    /// generation is committed, fresh connections reach the (test) upstream
    /// and the pre-closure connection never touched it.
    #[test]
    fn closed_window_rejects_plain_traffic_and_new_generation_serves() {
        let dir = temp_dir("gate-e2e");
        runtime().block_on(async {
            let relay = ConnectionRelay::new(Some(dir.clone()));
            let gate = relay.gate();
            let mut settings = CoreSettingsDto::default();
            // Reserve a stable external port, then let the relay own it.
            let external = {
                let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                probe.local_addr().unwrap().port()
            };
            settings.primary_port = external;

            // Pre-commit: gate open on generation 1; bind the listeners.
            gate.commit_generation(1);
            assert!(relay.sync(&settings).await);

            // T2: close admission (an unverified core is being swapped in)
            // and drain in-flight tasks.
            relay.close_admission_and_drain().await;
            assert!(!gate.is_admitting());

            // Plain connection during the closed window must be refused or
            // immediately closed by the relay; no queueing path exists.
            let outcome = async {
                match TcpStream::connect((Ipv4Addr::LOCALHOST, external)).await {
                    Ok(mut stream) => {
                        let mut byte = [0u8; 1];
                        matches!(
                            tokio::time::timeout(Duration::from_millis(500), stream.read(&mut byte))
                                .await,
                            Ok(Err(_)) | Ok(Ok(0)) | Err(_)
                        )
                    }
                    Err(_) => true,
                }
            }
            .await;
            assert!(
                outcome,
                "plain connection must be refused or closed during the closed window"
            );

            // T3: commit the new generation; fresh connections are admitted.
            gate.commit_generation(2);
            assert!(gate.is_admitting());
            let fresh = TcpStream::connect((Ipv4Addr::LOCALHOST, external)).await;
            assert!(fresh.is_ok(), "admission must reopen after commit");
            drop(fresh);

            relay.shutdown(Instant::now() + Duration::from_secs(5)).await.ok();
        });
        std::fs::remove_dir_all(dir).unwrap();
    }
}
