use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use plugin_sdk::public_dto::{ConnectionLogEntry, RuntimeLogEntry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SLOT_COUNT: u8 = 3;
const SLOT_BYTES: u64 = 10 * 1024 * 1024;
const MAX_INPUT_LINE: usize = 64 * 1024;
const MAX_RUNTIME_LINE: usize = 512;
const MAX_HEADER: usize = 256;
const MAX_MANIFEST: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stream {
    Runtime,
    Access,
}

impl Stream {
    fn name(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Access => "access",
        }
    }

    fn file_name(self, slot: u8) -> String {
        match self {
            Self::Runtime => format!("runtime-{slot}.log"),
            Self::Access => format!("access-{slot}.jsonl"),
        }
    }

    fn legacy_names(self) -> &'static [&'static str] {
        match self {
            Self::Runtime => &["runtime.log"],
            Self::Access => &["access.jsonl.1", "access.jsonl"],
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DiskRecord {
    Runtime {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        timestamp: String,
        record: plugin_sdk::public_dto::RuntimeLogRecord,
    },
    Access {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        entry: ConnectionLogEntry,
    },
}

impl DiskRecord {
    fn stream(&self) -> Stream {
        match self {
            Self::Runtime { .. } => Stream::Runtime,
            Self::Access { .. } => Stream::Access,
        }
    }

    fn runtime(entry: RuntimeLogEntry) -> Self {
        Self::Runtime {
            schema_version: 1,
            timestamp: entry.timestamp,
            record: entry.record,
        }
    }

    fn access(mut entry: ConnectionLogEntry) -> Self {
        entry.client_ip = entry
            .client_ip
            .and_then(|value| value.parse::<std::net::IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .filter(|ip| !ip.is_loopback())
            .map(|ip| ip.to_string());
        Self::Access {
            schema_version: 1,
            entry,
        }
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let mut line = serde_json::to_vec(self)?;
        line.push(b'\n');
        if self.stream() == Stream::Runtime && line.len() > MAX_RUNTIME_LINE {
            return Err(io::Error::other("runtime log entry too large"));
        }
        Ok(line)
    }

    fn decode(stream: Stream, line: &[u8]) -> Option<Self> {
        let mut value: serde_json::Value = serde_json::from_slice(line).ok()?;
        if let Some(version) = value.get("schemaVersion") {
            if version.as_u64() != Some(1) {
                return None;
            }
            match (stream, value.get("kind").and_then(|kind| kind.as_str())) {
                (Stream::Runtime, Some("runtime")) => {}
                (Stream::Access, Some("access")) => value = value.get_mut("entry")?.take(),
                _ => return None,
            }
        }
        match stream {
            Stream::Runtime => serde_json::from_value(value).ok().map(Self::runtime),
            Stream::Access => serde_json::from_value(value).ok().map(Self::access),
        }
    }
}

fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    if reader
        .take(MAX_INPUT_LINE as u64 + 1)
        .read_until(b'\n', line)?
        == 0
    {
        return Ok(false);
    }
    if line.len() > MAX_INPUT_LINE {
        if !line.ends_with(b"\n") {
            reader.skip_until(b'\n')?;
        }
        line.clear();
    }
    Ok(true)
}

#[cfg(unix)]
fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(windows)]
fn sync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn reparse_point(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

fn safe_directory(metadata: &Metadata) -> bool {
    metadata.is_dir() && !reparse_point(metadata)
}

fn regular_metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !reparse_point(&metadata) => Ok(Some(metadata)),
        Ok(_) => Err(io::Error::other("invalid log file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn remove_regular(path: &Path) -> io::Result<()> {
    if regular_metadata(path)?.is_some() {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum OpenMode {
    Read,
    Update,
    New,
    Sync,
}

fn open_file(path: &Path, mode: OpenMode) -> io::Result<File> {
    regular_metadata(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    match mode {
        OpenMode::Read => {}
        OpenMode::New => {
            options.write(true).create_new(true);
        }
        OpenMode::Update | OpenMode::Sync => {
            options.write(true);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(unix_open_flags()?);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || reparse_point(&metadata) {
        return Err(io::Error::other("invalid log file"));
    }
    #[cfg(unix)]
    if matches!(mode, OpenMode::Update | OpenMode::New) {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

#[cfg(unix)]
fn unix_open_flags() -> io::Result<i32> {
    // O_NOFOLLOW | O_NONBLOCK from the Darwin, Linux and Android ABIs.
    // These flags reject raced-in symlinks and avoid blocking on a FIFO.
    if cfg!(target_os = "macos") {
        Ok(0x100 | 0x4)
    } else if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    )) {
        Ok(0x8000 | 0x800)
    } else if cfg!(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    )) {
        Ok(0x20000 | 0x800)
    } else {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if safe_directory(&metadata) => Ok(true),
        Ok(_) => Err(invalid("invalid log directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SlotHeader {
    ring_version: u8,
    stream: Stream,
    slot: u8,
    generation: String,
}

fn slot_number(generation: NonZeroU64) -> u8 {
    ((generation.get() - 1) % u64::from(SLOT_COUNT)) as u8 + 1
}

impl SlotHeader {
    fn read(file: &mut File, stream: Stream, slot: u8) -> io::Result<NonZeroU64> {
        let mut line = Vec::new();
        BufReader::with_capacity(MAX_HEADER, file)
            .take(MAX_HEADER as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if line.len() > MAX_HEADER || !line.ends_with(b"\n") {
            return Err(invalid("incomplete or oversized slot header"));
        }
        let header: Self = serde_json::from_slice(&line)?;
        let generation: NonZeroU64 = header
            .generation
            .parse()
            .map_err(|_| invalid("invalid slot generation"))?;
        if header.ring_version != 1
            || header.stream != stream
            || header.slot != slot
            || slot_number(generation) != slot
            || header.generation != generation.to_string()
        {
            return Err(invalid("slot header does not match file"));
        }
        Ok(generation)
    }
}

#[derive(Clone, Copy)]
struct Slot {
    generation: NonZeroU64,
    length: u64,
}

#[derive(Clone, Copy)]
struct Ring<'a> {
    dir: &'a Path,
    stream: Stream,
    threshold: u64,
    staging: bool,
}

impl Ring<'_> {
    fn path(self, slot: u8) -> PathBuf {
        let file_name = self.stream.file_name(slot);
        if self.staging {
            return self.dir.join(format!(".{file_name}.migration"));
        }
        self.dir.join(file_name)
    }

    fn temp(self) -> PathBuf {
        let purpose = if self.staging {
            "migration-slot"
        } else {
            "next"
        };
        self.dir
            .join(format!(".{}.{}.tmp", self.stream.name(), purpose))
    }

    fn slots(self) -> io::Result<Vec<Slot>> {
        let mut slots = Vec::new();
        for number in 1..=SLOT_COUNT {
            let path = self.path(number);
            if regular_metadata(&path)?.is_some() {
                let mut file = open_file(&path, OpenMode::Read)?;
                let generation = SlotHeader::read(&mut file, self.stream, number)?;
                slots.push(Slot {
                    generation,
                    length: file.metadata()?.len(),
                });
            }
        }
        slots.sort_unstable_by_key(|slot| slot.generation);
        if let (Some(first), Some(last)) = (slots.first(), slots.last())
            && last.generation.get() - first.generation.get() >= u64::from(SLOT_COUNT)
        {
            return Err(invalid("stale ring slot"));
        }
        Ok(slots)
    }

    fn repair_tail(self, active: &mut Slot, counters: &Counters) -> io::Result<()> {
        let path = self.path(slot_number(active.generation));
        let mut file = open_file(&path, OpenMode::Read)?;
        let original_length = file.metadata()?.len();
        let boundary = last_line_boundary(&mut file, original_length)?;
        if boundary < original_length {
            let mut file = open_file(&path, OpenMode::Update)?;
            file.try_lock().map_err(io::Error::other)?;
            if SlotHeader::read(&mut file, self.stream, slot_number(active.generation))?
                != active.generation
                || file.metadata()?.len() != original_length
            {
                return Err(invalid("active slot changed during tail recovery"));
            }
            file.set_len(boundary)?;
            counters.corrupt_lines.fetch_add(1, Relaxed);
            file.sync_all()?;
        }
        active.length = boundary;
        Ok(())
    }

    fn append(self, active: &mut Option<Slot>, line: &[u8]) -> io::Result<()> {
        if let Some(slot) = active.as_mut()
            && slot.length <= self.threshold
        {
            let number = slot_number(slot.generation);
            let mut file = open_file(&self.path(number), OpenMode::Update)?;
            file.try_lock().map_err(io::Error::other)?;
            if SlotHeader::read(&mut file, self.stream, number)? != slot.generation
                || file.seek(SeekFrom::End(0))? != slot.length
            {
                return Err(invalid("active slot changed before append"));
            }
            if let Err(error) = file.write_all(line) {
                let _ = file.set_len(slot.length);
                return Err(error);
            }
            slot.length += line.len() as u64;
            return Ok(());
        }
        let generation = match active {
            Some(slot) => slot
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("slot generation exhausted"))?,
            None => NonZeroU64::MIN,
        };
        let number = slot_number(generation);
        let path = self.path(number);
        if regular_metadata(&path)?.is_some() {
            let previous =
                SlotHeader::read(&mut open_file(&path, OpenMode::Read)?, self.stream, number)?;
            if previous.get().checked_add(u64::from(SLOT_COUNT)) != Some(generation.get()) {
                return Err(invalid("unexpected generation in replacement slot"));
            }
        }
        let temp = self.temp();
        remove_regular(&temp)?;
        let prepared = (|| {
            let mut file = open_file(&temp, OpenMode::New)?;
            serde_json::to_writer(
                &mut file,
                &SlotHeader {
                    ring_version: 1,
                    stream: self.stream,
                    slot: number,
                    generation: generation.to_string(),
                },
            )?;
            file.write_all(b"\n")?;
            file.write_all(line)?;
            let length = file.metadata()?.len();
            file.sync_all()?;
            drop(file);
            regular_metadata(&path)?;
            fs::rename(&temp, &path)?;
            Ok(Slot { generation, length })
        })();
        match prepared {
            Ok(slot) => {
                *active = Some(slot);
                Ok(())
            }
            Err(error) => {
                let _ = remove_regular(&temp);
                Err(error)
            }
        }
    }

    fn sync_slots(self) -> io::Result<()> {
        for slot in self.slots()? {
            open_file(&self.path(slot_number(slot.generation)), OpenMode::Sync)?.sync_all()?;
        }
        Ok(())
    }
}

fn last_line_boundary(file: &mut File, mut end: u64) -> io::Result<u64> {
    let mut buffer = [0; 4096];
    while end != 0 {
        let start = end.saturating_sub(buffer.len() as u64);
        let chunk = &mut buffer[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(chunk)?;
        if let Some(index) = chunk.iter().rposition(|&byte| byte == b'\n') {
            return Ok(start + index as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

type DirectoryState = Mutex<BTreeMap<PathBuf, Weak<LogStore>>>;
static STORES: DirectoryState = Mutex::new(BTreeMap::new());

#[derive(Default)]
struct StreamState {
    initialized: bool,
    active: Option<Slot>,
}

#[derive(Default)]
struct Counters {
    dropped_records: AtomicU64,
    write_errors: AtomicU64,
    corrupt_lines: AtomicU64,
    storage_full: AtomicU64,
}

pub(crate) struct LogStore {
    dir: PathBuf,
    threshold: u64,
    runtime: Mutex<StreamState>,
    access: Mutex<StreamState>,
    counters: Counters,
}

impl LogStore {
    pub(crate) fn for_directory(dir: PathBuf) -> Arc<Self> {
        let mut stores = STORES.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(store) = stores.get(&dir).and_then(Weak::upgrade) {
            return store;
        }
        stores.retain(|_, store| store.strong_count() != 0);
        let store = Arc::new(Self::new(dir.clone(), SLOT_BYTES));
        stores.insert(dir, Arc::downgrade(&store));
        store
    }

    fn new(dir: PathBuf, threshold: u64) -> Self {
        Self {
            dir,
            threshold,
            runtime: Mutex::default(),
            access: Mutex::default(),
            counters: Counters::default(),
        }
    }

    fn state(&self, stream: Stream) -> MutexGuard<'_, StreamState> {
        let mutex = match stream {
            Stream::Runtime => &self.runtime,
            Stream::Access => &self.access,
        };
        mutex.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn ring(&self, stream: Stream) -> Ring<'_> {
        Ring {
            dir: &self.dir,
            stream,
            threshold: self.threshold,
            staging: false,
        }
    }

    // PC-21b will project these counters through the command layer.
    #[allow(dead_code)]
    pub(crate) fn dropped_records(&self) -> u64 {
        self.counters.dropped_records.load(Relaxed)
    }
    #[allow(dead_code)]
    pub(crate) fn write_errors(&self) -> u64 {
        self.counters.write_errors.load(Relaxed)
    }
    #[allow(dead_code)]
    pub(crate) fn corrupt_lines(&self) -> u64 {
        self.counters.corrupt_lines.load(Relaxed)
    }
    #[allow(dead_code)]
    pub(crate) fn storage_full(&self) -> u64 {
        self.counters.storage_full.load(Relaxed)
    }

    pub(crate) fn drop_record(&self) {
        self.counters.dropped_records.fetch_add(1, Relaxed);
    }

    pub(crate) fn record_error(&self, error: &io::Error) {
        if matches!(
            error.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) {
            self.counters.storage_full.fetch_add(1, Relaxed);
        } else {
            self.counters.write_errors.fetch_add(1, Relaxed);
        }
    }

    pub(crate) fn prepare(&self, stream: Stream) -> io::Result<()> {
        self.prepare_stream(stream)
            .inspect_err(|error| self.record_error(error))
    }

    fn prepare_stream(&self, stream: Stream) -> io::Result<()> {
        let mut state = self.state(stream);
        if directory_exists(&self.dir)? && !state.initialized {
            self.initialize(stream, &mut state)?;
        }
        Ok(())
    }

    fn initialize(&self, stream: Stream, state: &mut StreamState) -> io::Result<()> {
        let ring = self.ring(stream);
        let migration = Migration::new(ring);
        if regular_metadata(&migration.ready())?.is_some() {
            migration.resume()?;
        } else {
            let has_slots = !ring.slots()?.is_empty();
            if let Err(error) = migration.prepare(has_slots, &self.counters) {
                if regular_metadata(&migration.ready())?.is_some() {
                    return Err(error);
                }
                self.record_error(&error);
                if let Err(cleanup_error) = migration.clean_staging() {
                    self.record_error(&cleanup_error);
                }
            } else if regular_metadata(&migration.ready())?.is_some() {
                migration.resume()?;
            }
        }
        let mut active = ring.slots()?.pop();
        if let Some(slot) = active.as_mut() {
            ring.repair_tail(slot, &self.counters)?;
        }
        *state = StreamState {
            initialized: true,
            active,
        };
        Ok(())
    }

    pub(crate) fn append_runtime(&self, entry: &RuntimeLogEntry) -> io::Result<()> {
        self.append(DiskRecord::runtime(entry.clone()))
    }

    pub(crate) fn append_access(&self, entry: ConnectionLogEntry) -> io::Result<()> {
        self.append(DiskRecord::access(entry))
    }

    fn append(&self, record: DiskRecord) -> io::Result<()> {
        self.append_record(record).inspect_err(|error| {
            self.drop_record();
            self.record_error(error);
        })
    }

    fn append_record(&self, record: DiskRecord) -> io::Result<()> {
        let stream = record.stream();
        let line = record.encode()?;
        let mut state = self.state(stream);
        if !directory_exists(&self.dir)? {
            fs::create_dir_all(&self.dir)?;
            directory_exists(&self.dir)?
                .then_some(())
                .ok_or_else(|| invalid("missing log directory"))?;
            state.initialized = false;
        }
        if !state.initialized {
            self.initialize(stream, &mut state)?;
        }
        self.ring(stream)
            .append(&mut state.active, &line)
            .inspect_err(|_| {
                // Recover on retry if a failed append could not remove its partial tail.
                state.initialized = false;
            })
    }

    pub(crate) fn sync_access(&self) -> io::Result<()> {
        let state = self.state(Stream::Access);
        if (state.initialized || state.active.is_some()) && directory_exists(&self.dir)? {
            self.ring(Stream::Access).sync_slots()?;
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fingerprint {
    bytes: u64,
    sha256: [u8; 32],
}

struct HashReader<R> {
    inner: R,
    bytes: u64,
    hash: Sha256,
}

impl<R> HashReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes: 0,
            hash: Sha256::new(),
        }
    }

    fn finish(self) -> Fingerprint {
        Fingerprint {
            bytes: self.bytes,
            sha256: self.hash.finalize().into(),
        }
    }
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hash.update(&buffer[..count]);
        self.bytes += count as u64;
        Ok(count)
    }
}

fn fingerprint(path: &Path) -> io::Result<Option<Fingerprint>> {
    if regular_metadata(path)?.is_none() {
        return Ok(None);
    }
    let mut reader = HashReader::new(open_file(path, OpenMode::Read)?);
    io::copy(&mut reader, &mut io::sink())?;
    Ok(Some(reader.finish()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationPlan {
    version: u8,
    stream: Stream,
    sources: Vec<SourceFile>,
    slots: Vec<StagedSlot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceFile {
    index: usize,
    fingerprint: Fingerprint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedSlot {
    generation: NonZeroU64,
    fingerprint: Fingerprint,
}

struct Migration<'a> {
    live: Ring<'a>,
    staged: Ring<'a>,
}

impl<'a> Migration<'a> {
    fn new(live: Ring<'a>) -> Self {
        Self {
            live,
            staged: Ring {
                staging: true,
                ..live
            },
        }
    }

    fn ready(&self) -> PathBuf {
        self.live
            .dir
            .join(format!(".{}.migration.ready", self.live.stream.name()))
    }

    fn pending(&self) -> PathBuf {
        self.live
            .dir
            .join(format!(".{}.migration.pending", self.live.stream.name()))
    }

    fn clean_staging(&self) -> io::Result<()> {
        remove_regular(&self.pending())?;
        remove_regular(&self.staged.temp())?;
        for number in 1..=SLOT_COUNT {
            remove_regular(&self.staged.path(number))?;
        }
        Ok(())
    }

    fn source(&self, index: usize) -> PathBuf {
        self.live.dir.join(self.live.stream.legacy_names()[index])
    }

    fn prepare(&self, has_slots: bool, counters: &Counters) -> io::Result<()> {
        self.clean_staging()?;
        let mut sources = Vec::new();
        // Validate the entire source set before staging any entries. In particular,
        // an unsafe access backup cannot be skipped in favor of its successor.
        for index in 0..self.live.stream.legacy_names().len() {
            if regular_metadata(&self.source(index))?.is_some() {
                sources.push(index);
            }
        }
        if sources.is_empty() {
            return Ok(());
        }
        if has_slots {
            return Err(invalid("legacy sources present alongside an existing ring"));
        }

        let mut active = None;
        let mut plan = MigrationPlan {
            version: 1,
            stream: self.live.stream,
            sources: Vec::new(),
            slots: Vec::new(),
        };
        let mut line = Vec::new();
        for index in sources {
            let source = open_file(&self.source(index), OpenMode::Read)?;
            let mut reader = BufReader::new(HashReader::new(source));
            while read_line(&mut reader, &mut line)? {
                match DiskRecord::decode(self.live.stream, &line)
                    .and_then(|record| record.encode().ok())
                {
                    Some(encoded) => self.staged.append(&mut active, &encoded)?,
                    None => {
                        counters.corrupt_lines.fetch_add(1, Relaxed);
                    }
                }
            }
            plan.sources.push(SourceFile {
                index,
                fingerprint: reader.into_inner().finish(),
            });
        }
        self.staged.sync_slots()?;
        for slot in self.staged.slots()? {
            let path = self.staged.path(slot_number(slot.generation));
            let fingerprint = fingerprint(&path)?.ok_or_else(|| invalid("missing staged slot"))?;
            plan.slots.push(StagedSlot {
                generation: slot.generation,
                fingerprint,
            });
        }

        self.verify_sources(&plan, false)?;
        if !self.live.slots()?.is_empty() {
            return Err(invalid("live ring appeared during migration preparation"));
        }
        let pending = self.pending();
        let mut file = open_file(&pending, OpenMode::New)?;
        serde_json::to_writer(&mut file, &plan)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&pending, self.ready())?;
        sync_directory(self.live.dir)
    }

    fn read_plan(&self) -> io::Result<MigrationPlan> {
        let mut bytes = Vec::new();
        open_file(&self.ready(), OpenMode::Read)?
            .take(MAX_MANIFEST as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_MANIFEST {
            return Err(invalid("oversized log migration manifest"));
        }
        let plan: MigrationPlan = serde_json::from_slice(&bytes)?;
        if plan.version != 1
            || plan.stream != self.live.stream
            || plan.sources.is_empty()
            || plan
                .sources
                .iter()
                .any(|source| source.index >= self.live.stream.legacy_names().len())
            || plan
                .sources
                .windows(2)
                .any(|pair| pair[0].index >= pair[1].index)
            || plan.slots.len() > usize::from(SLOT_COUNT)
            || plan
                .slots
                .windows(2)
                .any(|pair| pair[0].generation.checked_add(1) != Some(pair[1].generation))
        {
            return Err(invalid("invalid log migration manifest"));
        }
        if let Some(last) = plan.slots.last()
            && plan.slots.len() as u64 != last.generation.get().min(u64::from(SLOT_COUNT))
        {
            return Err(invalid("incomplete staged ring manifest"));
        }
        Ok(plan)
    }

    fn verify_sources(&self, plan: &MigrationPlan, allow_missing: bool) -> io::Result<()> {
        for index in 0..self.live.stream.legacy_names().len() {
            let expected = plan.sources.iter().find(|source| source.index == index);
            match (expected, fingerprint(&self.source(index))?) {
                (Some(source), Some(actual)) if source.fingerprint == actual => {}
                (Some(_), None) if allow_missing => {}
                (None, None) => {}
                _ => return Err(invalid("legacy source changed during migration")),
            }
        }
        Ok(())
    }

    fn pending_publications(&self, plan: &MigrationPlan) -> io::Result<Vec<u8>> {
        let mut pending = Vec::new();
        for number in 1..=SLOT_COUNT {
            let staged = self.staged.path(number);
            let live = self.live.path(number);
            let expected = plan
                .slots
                .iter()
                .find(|slot| slot_number(slot.generation) == number);
            let candidate = match (regular_metadata(&staged)?, regular_metadata(&live)?) {
                (Some(_), None) if expected.is_some() => {
                    pending.push(number);
                    staged
                }
                (None, Some(_)) if expected.is_some() => live,
                (None, None) if expected.is_none() => continue,
                _ => return Err(invalid("unexpected staged or published slot")),
            };
            let expected = expected.ok_or_else(|| invalid("unlisted migration slot"))?;
            let actual = SlotHeader::read(
                &mut open_file(&candidate, OpenMode::Read)?,
                self.live.stream,
                number,
            )?;
            if actual != expected.generation
                || fingerprint(&candidate)?.as_ref() != Some(&expected.fingerprint)
            {
                return Err(invalid("migration slot does not match manifest"));
            }
        }
        pending.sort_unstable_by_key(|number| {
            plan.slots
                .iter()
                .find(|slot| slot_number(slot.generation) == *number)
                .map(|slot| slot.generation)
        });
        Ok(pending)
    }

    fn resume(&self) -> io::Result<()> {
        let plan = self.read_plan()?;
        let pending = self.pending_publications(&plan)?;
        self.verify_sources(&plan, pending.is_empty())?;
        for number in pending {
            let target = self.live.path(number);
            if regular_metadata(&target)?.is_some() {
                return Err(invalid("migration target appeared before publication"));
            }
            fs::rename(self.staged.path(number), target)?;
            sync_directory(self.live.dir)?;
        }
        if !self.pending_publications(&plan)?.is_empty() {
            return Err(invalid("migration publication incomplete"));
        }
        self.live.sync_slots()?;
        sync_directory(self.live.dir)?;
        self.verify_sources(&plan, true)?;
        for source in &plan.sources {
            remove_regular(&self.source(source.index))?;
        }
        sync_directory(self.live.dir)?;
        self.clean_staging()?;
        remove_regular(&self.ready())?;
        sync_directory(self.live.dir)
    }
}

#[cfg(test)]
pub(crate) fn first_slot(dir: &Path, stream: Stream) -> PathBuf {
    dir.join(stream.file_name(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_sdk::public_dto::{
        ConnectionNetwork, ConnectionStatus, RuntimeLogHealth, RuntimeLogRecord,
        RuntimeLogSwitchReason,
    };
    use std::fs::FileTimes;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    static FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "pcryoxy-ring-{}-{time}-{}",
                std::process::id(),
                FIXTURE_ID.fetch_add(1, Relaxed),
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn store(&self, threshold: u64) -> LogStore {
            LogStore::new(self.0.clone(), threshold)
        }

        fn put(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, data).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn runtime(timestamp: &str) -> RuntimeLogEntry {
        RuntimeLogEntry {
            timestamp: timestamp.into(),
            record: RuntimeLogRecord::CoreStopped,
        }
    }

    fn access(id: &str, client_ip: Option<&str>) -> ConnectionLogEntry {
        ConnectionLogEntry {
            id: id.into(),
            started_at: "2026-12-09T08:00:00Z".into(),
            ended_at: None,
            duration_ms: "1".into(),
            client_ip: client_ip.map(str::to_owned),
            process_name: "fixture".into(),
            pid: None,
            target: "fixture.invalid:443".into(),
            network: ConnectionNetwork::Tcp,
            outbound: "direct".into(),
            uplink_bytes: "0".into(),
            downlink_bytes: "0".into(),
            status: ConnectionStatus::Closed,
        }
    }

    fn stream_ids(ring: Ring<'_>) -> Vec<String> {
        ring.slots()
            .unwrap()
            .iter()
            .flat_map(|slot| {
                let data = fs::read_to_string(ring.path(slot_number(slot.generation))).unwrap();
                data.lines()
                    .skip(1)
                    .map(|line| {
                        let value: serde_json::Value = serde_json::from_str(line).unwrap();
                        match ring.stream {
                            Stream::Runtime => value["timestamp"].as_str().unwrap().to_owned(),
                            Stream::Access => value["entry"]["id"].as_str().unwrap().to_owned(),
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn generations(ring: Ring<'_>) -> Vec<u64> {
        ring.slots()
            .unwrap()
            .iter()
            .map(|slot| slot.generation.get())
            .collect()
    }

    fn legacy_access(id: &str) -> Vec<u8> {
        let mut line = serde_json::to_vec(&access(id, None)).unwrap();
        line.push(b'\n');
        line
    }

    #[test]
    fn exact_boundary_keeps_the_slot_and_both_streams_wrap_independently() {
        assert_eq!(SLOT_BYTES, 10_485_760);
        let fixture = Fixture::new();
        let initial = fixture.store(SLOT_BYTES);
        initial.append_runtime(&runtime("first")).unwrap();
        let slot_one = first_slot(&fixture.0, Stream::Runtime);
        let threshold = fs::metadata(&slot_one).unwrap().len();
        drop(initial);

        let store = fixture.store(threshold);
        store.append_runtime(&runtime("second")).unwrap();
        assert_eq!(stream_ids(store.ring(Stream::Runtime)), ["first", "second"]);
        assert_eq!(generations(store.ring(Stream::Runtime)), [1]);
        store.append_access(access("a", None)).unwrap();
        assert_eq!(generations(store.ring(Stream::Access)), [1]);
        let access_before = fs::read(first_slot(&fixture.0, Stream::Access)).unwrap();
        // One deliberately oversized record per new runtime slot after slot one.
        for value in ["three", "four", "five", "six", "seven"] {
            store.append_runtime(&runtime(&value.repeat(20))).unwrap();
        }
        let ring = store.ring(Stream::Runtime);
        assert_eq!(generations(ring), [4, 5, 6]);
        assert_eq!(
            stream_ids(ring),
            ["five".repeat(20), "six".repeat(20), "seven".repeat(20)]
        );
        assert_eq!(
            fs::read(first_slot(&fixture.0, Stream::Access)).unwrap(),
            access_before
        );
        assert_eq!(store.storage_full(), 0);
        assert_eq!(store.dropped_records(), 0);
    }

    #[test]
    fn restart_uses_generation_despite_mtime_missing_slots_and_utc_changes() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        for id in ["1", "2", "3", "4", "5"] {
            store.append_access(access(id, None)).unwrap();
        }
        let ring = store.ring(Stream::Access);
        fs::remove_file(ring.path(3)).unwrap();
        for number in [1, 2] {
            open_file(&ring.path(number), OpenMode::Sync)
                .unwrap()
                .set_times(
                    FileTimes::new()
                        .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(3 - number))),
                )
                .unwrap();
        }
        let restart = fixture.store(0);
        let mut next = access("6", None);
        next.started_at = "1900-01-01T00:00:00Z".into();
        restart.append_access(next).unwrap();
        assert_eq!(generations(ring), [4, 5, 6]);
        let steady = fixture.store(SLOT_BYTES);
        steady.append_access(access("same slot", None)).unwrap();
        assert_eq!(generations(ring), [4, 5, 6]);
        assert_eq!(stream_ids(ring), ["4", "5", "6", "same slot"]);
    }

    #[test]
    fn failed_replacement_preserves_old_slot_and_retry_rotates_once() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        let ring = store.ring(Stream::Runtime);
        for id in ["1", "2", "3"] {
            store.append_runtime(&runtime(id)).unwrap();
        }
        let old = fs::read(ring.path(1)).unwrap();
        fs::create_dir(ring.temp()).unwrap();
        assert!(store.append_runtime(&runtime("failed")).is_err());
        assert_eq!(fs::read(ring.path(1)).unwrap(), old);
        assert_eq!(
            (
                store.dropped_records(),
                store.write_errors(),
                store.storage_full()
            ),
            (1, 1, 0)
        );
        fs::remove_dir(ring.temp()).unwrap();
        store.append_runtime(&runtime("4")).unwrap();
        assert_eq!(generations(ring), [2, 3, 4]);
        let restart = fixture.store(0);
        restart.append_runtime(&runtime("5")).unwrap();
        assert_eq!(stream_ids(ring), ["3", "4", "5"]);
    }

    #[test]
    fn restart_ignores_unpublished_next_slot() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        let ring = store.ring(Stream::Runtime);
        for id in ["1", "2", "3"] {
            store.append_runtime(&runtime(id)).unwrap();
        }
        let mut bytes = serde_json::to_vec(&SlotHeader {
            ring_version: 1,
            stream: Stream::Runtime,
            slot: 1,
            generation: "4".into(),
        })
        .unwrap();
        bytes.push(b'\n');
        bytes.extend(
            DiskRecord::runtime(runtime("unpublished"))
                .encode()
                .unwrap(),
        );
        fs::write(ring.temp(), &bytes).unwrap();
        let restarted = fixture.store(0);
        restarted.prepare(Stream::Runtime).unwrap();
        assert_eq!(stream_ids(ring), ["1", "2", "3"]);
        restarted.append_runtime(&runtime("replacement")).unwrap();
        assert_eq!(stream_ids(ring), ["2", "3", "replacement"]);
        assert!(!ring.temp().exists());
    }

    #[test]
    fn mismatched_or_stale_slots_fail_closed_without_touching_other_names() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        let slot_one = fixture.put(
            "runtime-1.log",
            b"{\"ringVersion\":1,\"stream\":\"runtime\",\"slot\":1,\"generation\":\"1\"}\n",
        );
        let slot_two = fixture.put(
            "runtime-2.log",
            b"{\"ringVersion\":1,\"stream\":\"runtime\",\"slot\":2,\"generation\":\"5\"}\n",
        );
        let unrelated = fixture.put("runtime-01.log", b"unrelated");
        assert!(store.prepare(Stream::Runtime).is_err());
        assert!(slot_one.exists() && slot_two.exists());
        fs::remove_file(slot_one).unwrap();
        fs::write(
            &slot_two,
            b"{\"ringVersion\":1,\"stream\":\"runtime\",\"slot\":2,\"generation\":\"4\"}\n",
        )
        .unwrap();
        assert!(store.prepare(Stream::Runtime).is_err());
        assert_eq!(fs::read(unrelated).unwrap(), b"unrelated");
    }

    #[test]
    fn only_incomplete_active_tail_is_removed_and_corruption_is_counted() {
        let fixture = Fixture::new();
        let store = fixture.store(SLOT_BYTES);
        store.append_runtime(&runtime("committed")).unwrap();
        let path = first_slot(&fixture.0, Stream::Runtime);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"\xff\n{\"broken")
            .unwrap();
        let restart = fixture.store(SLOT_BYTES);
        restart.prepare(Stream::Runtime).unwrap();
        assert_eq!(restart.corrupt_lines(), 1);
        restart.append_runtime(&runtime("next")).unwrap();
        let raw = fs::read(path).unwrap();
        let lines: Vec<_> = raw.split(|byte| *byte == b'\n').collect();
        assert_eq!(lines[2], b"\xff");
        assert!(DiskRecord::decode(Stream::Runtime, lines[1]).is_some());
        assert!(DiskRecord::decode(Stream::Runtime, lines[3]).is_some());
    }

    #[test]
    fn migration_replays_v0_and_v1_in_source_order_and_wraps() {
        let fixture = Fixture::new();
        let mut old = legacy_access("1");
        old.extend(legacy_access("2"));
        let backup = fixture.put("access.jsonl.1", &old);
        let mut current = legacy_access("3");
        current.extend(
            DiskRecord::access(access("4", Some("::ffff:192.0.2.1")))
                .encode()
                .unwrap(),
        );
        current.extend_from_slice(b"\xff\n{\"schemaVersion\":999}\n{}\n");
        current.extend(vec![b'x'; MAX_INPUT_LINE + 1]);
        current.push(b'\n');
        current.extend(legacy_access("5"));
        let newest = fixture.put("access.jsonl", &current);
        for (path, seconds) in [(&backup, 2_500_000_000), (&newest, 1)] {
            open_file(path, OpenMode::Sync)
                .unwrap()
                .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(seconds)))
                .unwrap();
        }
        let old_daily = fixture.put("access-2026-12-09.jsonl", b"unrelated");
        let intermediate = fixture.put("core-access.log", b"unrelated");
        let store = fixture.store(0);
        store.prepare(Stream::Access).unwrap();
        assert_eq!(store.corrupt_lines(), 4);
        let ring = store.ring(Stream::Access);
        assert_eq!(generations(ring), [3, 4, 5]);
        assert_eq!(stream_ids(ring), ["3", "4", "5"]);
        assert!(
            fs::read_to_string(ring.path(1))
                .unwrap()
                .contains("\"clientIp\":\"192.0.2.1\"")
        );
        assert!(
            !backup.exists() && !newest.exists() && old_daily.exists() && intermediate.exists()
        );
    }

    #[test]
    fn migration_resumes_without_duplicates_at_each_publication_phase() {
        for phase in 0..5 {
            let fixture = Fixture::new();
            let backup = fixture.put("access.jsonl.1", &legacy_access("1"));
            let current = fixture.put("access.jsonl", &legacy_access("2"));
            let store = fixture.store(0);
            let migration = Migration::new(store.ring(Stream::Access));
            migration.prepare(false, &store.counters).unwrap();
            match phase {
                0 => fs::rename(migration.ready(), migration.pending()).unwrap(),
                1 => {}
                _ => {
                    fs::rename(migration.staged.path(1), migration.live.path(1)).unwrap();
                    if phase >= 3 {
                        fs::rename(migration.staged.path(2), migration.live.path(2)).unwrap();
                    }
                    if phase == 4 {
                        fs::remove_file(&backup).unwrap();
                    }
                }
            }
            if phase != 4 {
                assert!(backup.exists());
            }
            assert!(current.exists());
            let restart = fixture.store(0);
            restart.prepare(Stream::Access).unwrap();
            assert_eq!(stream_ids(migration.live), ["1", "2"]);
            assert!(!backup.exists() && !current.exists() && !migration.ready().exists());
            fixture.store(0).prepare(Stream::Access).unwrap();
            assert_eq!(stream_ids(migration.live), ["1", "2"]);
        }
    }

    #[test]
    fn changed_committed_migration_keeps_sources_and_only_blocks_its_stream() {
        let fixture = Fixture::new();
        let src = fixture.put("access.jsonl", &legacy_access("1"));
        let store = fixture.store(SLOT_BYTES);
        let migration = Migration::new(store.ring(Stream::Access));
        migration.prepare(false, &store.counters).unwrap();
        fs::rename(migration.staged.path(1), migration.live.path(1)).unwrap();
        OpenOptions::new()
            .append(true)
            .open(migration.live.path(1))
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        assert!(store.prepare(Stream::Access).is_err());
        assert!(store.append_access(access("blocked", None)).is_err());
        assert!(src.exists() && migration.ready().exists());
        store.append_runtime(&runtime("still active")).unwrap();
        assert_eq!(stream_ids(store.ring(Stream::Runtime)), ["still active"]);
    }

    #[test]
    fn empty_migration_and_existing_ring_conflict_are_safe() {
        let fixture = Fixture::new();
        let source = fixture.put("runtime.log", b"unreadable JSON\n");
        let store = fixture.store(SLOT_BYTES);
        store.prepare(Stream::Runtime).unwrap();
        assert!(!source.exists());
        assert_eq!(store.corrupt_lines(), 1);
        assert!(generations(store.ring(Stream::Runtime)).is_empty());
        store.append_runtime(&runtime("new")).unwrap();
        let legacy = fixture.put("runtime.log", b"preserve exactly\n");
        let restart = fixture.store(SLOT_BYTES);
        restart.append_runtime(&runtime("after conflict")).unwrap();
        assert_eq!(fs::read(legacy).unwrap(), b"preserve exactly\n");
        assert_eq!(restart.write_errors(), 1);
        assert_eq!(
            stream_ids(store.ring(Stream::Runtime)),
            ["new", "after conflict"]
        );
    }

    #[test]
    fn bad_slot_header_and_generation_overflow_fail_closed() {
        let fixture = Fixture::new();
        let broken = fixture.put(
            "runtime-1.log",
            b"{\"ringVersion\":1,\"stream\":\"runtime\",\"slot\":1,\"generation\":\"01\"}\n",
        );
        let store = fixture.store(0);
        assert!(store.append_runtime(&runtime("blocked")).is_err());
        store.append_access(access("independent", None)).unwrap();
        assert!(fs::read_to_string(&broken).unwrap().contains("\"01\""));
        fs::remove_file(broken).unwrap();
        let max = NonZeroU64::new(u64::MAX).unwrap();
        let number = slot_number(max);
        let mut bytes = serde_json::to_vec(&SlotHeader {
            ring_version: 1,
            stream: Stream::Runtime,
            slot: number,
            generation: max.to_string(),
        })
        .unwrap();
        bytes.push(b'\n');
        bytes.extend(DiskRecord::runtime(runtime("last")).encode().unwrap());
        let saturating = fixture.put(&Stream::Runtime.file_name(number), &bytes);
        assert!(store.append_runtime(&runtime("overflow")).is_err());
        assert_eq!(fs::read(saturating).unwrap(), bytes);
    }

    #[test]
    fn whole_runtime_line_limit_and_access_ip_policy_survive_rotation() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        let long = "x".repeat(490);
        for record in [
            RuntimeLogRecord::Health {
                node_id: long.clone(),
                state: RuntimeLogHealth::Healthy,
                latency_ms: None,
                consecutive_failures: 0,
                recovery_successes: 0,
            },
            RuntimeLogRecord::GroupSwitch {
                group_id: long,
                previous_node_id: Some("previous".into()),
                node_id: Some("next".into()),
                reason: RuntimeLogSwitchReason::HealthProbe,
            },
        ] {
            assert!(
                store
                    .append_runtime(&RuntimeLogEntry {
                        timestamp: "now".into(),
                        record
                    })
                    .is_err()
            );
        }
        assert!(!first_slot(&fixture.0, Stream::Runtime).exists());
        for (index, ip) in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:192.0.2.1"]
            .into_iter()
            .enumerate()
        {
            store
                .append_access(access(&index.to_string(), Some(ip)))
                .unwrap();
        }
        let ring = store.ring(Stream::Access);
        for slot in ring.slots().unwrap() {
            let log = fs::read_to_string(ring.path(slot_number(slot.generation))).unwrap();
            let header: serde_json::Value =
                serde_json::from_str(log.lines().next().unwrap()).unwrap();
            assert!(header.get("entry").is_none());
            let line: serde_json::Value =
                serde_json::from_str(log.lines().nth(1).unwrap()).unwrap();
            if slot.generation.get() == 4 {
                assert_eq!(line["entry"]["clientIp"], "192.0.2.1");
            } else {
                assert!(line["entry"].get("clientIp").is_none());
            }
        }
        store.record_error(&io::Error::from(io::ErrorKind::StorageFull));
        assert_eq!(
            (
                store.dropped_records(),
                store.write_errors(),
                store.storage_full()
            ),
            (2, 2, 1)
        );
    }

    #[test]
    fn simultaneous_writers_have_independent_slots() {
        let fixture = Fixture::new();
        let store = fixture.store(0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for id in 1..=7 {
                    store.append_runtime(&runtime(&id.to_string())).unwrap();
                }
            });
            scope.spawn(|| {
                for id in 1..=4 {
                    store.append_access(access(&id.to_string(), None)).unwrap();
                }
            });
        });
        assert_eq!(stream_ids(store.ring(Stream::Runtime)), ["5", "6", "7"]);
        assert_eq!(stream_ids(store.ring(Stream::Access)), ["2", "3", "4"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_opened_as_slots_or_migration_sources() {
        let fixture = Fixture::new();
        let outside = fixture.put("outside", b"untouched");
        let misplaced = first_slot(&fixture.0, Stream::Runtime);
        std::os::unix::fs::symlink(&outside, &misplaced).unwrap();
        let backup = fixture.0.join("access.jsonl.1");
        std::os::unix::fs::symlink(&outside, &backup).unwrap();
        let current = fixture.put("access.jsonl", &legacy_access("1"));
        let store = fixture.store(SLOT_BYTES);
        assert!(store.append_runtime(&runtime("blocked")).is_err());
        store.prepare(Stream::Access).unwrap();
        assert!(current.exists() && backup.is_symlink() && misplaced.is_symlink());
        assert_eq!(fs::read(outside).unwrap(), b"untouched");
        assert!(generations(store.ring(Stream::Access)).is_empty());
        store.append_access(access("new", None)).unwrap();
        let log = first_slot(&fixture.0, Stream::Access);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires permission to create Windows file symlinks"]
    fn windows_reparse_points_are_never_followed_or_replaced() {
        let fixture = Fixture::new();
        let target = fixture.put("outside", b"untouched");
        let slot = first_slot(&fixture.0, Stream::Runtime);
        let old = fixture.0.join("access.jsonl.1");
        std::os::windows::fs::symlink_file(&target, &slot).unwrap();
        std::os::windows::fs::symlink_file(&target, &old).unwrap();
        let current = fixture.put("access.jsonl", &legacy_access("legacy"));
        let store = fixture.store(SLOT_BYTES);
        assert!(store.append_runtime(&runtime("blocked")).is_err());
        store.prepare(Stream::Access).unwrap();
        assert!(slot.is_symlink() && old.is_symlink() && current.exists());
        assert_eq!(fs::read(target).unwrap(), b"untouched");
        store.append_access(access("new", None)).unwrap();
        assert_eq!(stream_ids(store.ring(Stream::Access)), ["new"]);
    }
}
