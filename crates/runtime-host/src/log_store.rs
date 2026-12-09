use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use plugin_sdk::public_dto::{ConnectionLogEntry, RuntimeLogEntry};
use serde::Serialize;

const MAX_TOTAL_BYTES: u64 = 10 * 1024 * 1024;
const MAX_INPUT_LINE: usize = 64 * 1024;
const MAX_RUNTIME_LINE: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Date {
    year: u32,
    month: u32,
    day: u32,
}

impl Date {
    fn new(year: u32, month: u32, day: u32) -> Option<Self> {
        (year > 0 && year < 10_000 && day > 0 && day <= days_in_month(year, month))
            .then_some(Self { year, month, day })
    }

    fn parse(value: &str) -> Option<Self> {
        let bytes = value.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return None;
        }
        let number = |bytes: &[u8]| {
            bytes.iter().try_fold(0_u32, |value, &byte| {
                byte.is_ascii_digit()
                    .then(|| value * 10 + u32::from(byte - b'0'))
            })
        };
        Self::new(
            number(&bytes[..4])?,
            number(&bytes[5..7])?,
            number(&bytes[8..])?,
        )
    }

    fn oldest_retained(mut self) -> Self {
        for _ in 0..2 {
            match (self.month, self.day) {
                (_, 2..) => self.day -= 1,
                (1, _) if self.year == 1 => break,
                (1, _) => {
                    self.year -= 1;
                    self.month = 12;
                    self.day = 31;
                }
                (month, _) => {
                    self.month = month - 1;
                    self.day = days_in_month(self.year, self.month);
                }
            }
        }
        self
    }
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

fn timestamp_seconds(at: SystemTime) -> io::Result<i64> {
    let seconds = match at.duration_since(UNIX_EPOCH) {
        Ok(value) => i64::try_from(value.as_secs()).ok(),
        Err(error) => {
            let value = error.duration();
            i64::try_from(value.as_secs())
                .ok()
                .and_then(|seconds| (-seconds).checked_sub(i64::from(value.subsec_nanos() != 0)))
        }
    };
    seconds.ok_or_else(invalid_date)
}

fn invalid_date() -> io::Error {
    io::Error::other("invalid local log date")
}

#[cfg(unix)]
fn local_date(at: SystemTime) -> io::Result<Date> {
    #[allow(clippy::useless_conversion)]
    let seconds = libc::time_t::try_from(timestamp_seconds(at)?).map_err(|_| invalid_date())?;
    let mut result = std::mem::MaybeUninit::uninit();
    // localtime_r initializes the caller-owned tm only on success.
    let tm = unsafe {
        if libc::localtime_r(&seconds, result.as_mut_ptr()).is_null() {
            return Err(invalid_date());
        }
        result.assume_init()
    };
    let year = tm.tm_year.checked_add(1900).ok_or_else(invalid_date)?;
    Date::new(year as u32, (tm.tm_mon + 1) as u32, tm.tm_mday as u32).ok_or_else(invalid_date)
}

#[cfg(windows)]
fn local_date(at: SystemTime) -> io::Result<Date> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx,
    };

    let ticks = timestamp_seconds(at)?
        .checked_add(11_644_473_600)
        .and_then(|seconds| seconds.checked_mul(10_000_000))
        .and_then(|ticks| u64::try_from(ticks).ok())
        .ok_or_else(invalid_date)?;
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // A null time-zone argument selects the current Windows dynamic time zone.
    let success = unsafe {
        FileTimeToSystemTime(&file_time, &mut utc) != 0
            && SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut local) != 0
    };
    if !success {
        return Err(io::Error::last_os_error());
    }
    Date::new(local.wYear.into(), local.wMonth.into(), local.wDay.into()).ok_or_else(invalid_date)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stream {
    Runtime,
    Access,
}

impl Stream {
    fn file_name(self, date: Date) -> String {
        let (prefix, extension) = match self {
            Self::Runtime => ("runtime", "log"),
            Self::Access => ("access", "jsonl"),
        };
        let Date { year, month, day } = date;
        format!("{prefix}-{year:04}-{month:02}-{day:02}.{extension}")
    }

    fn parse(name: &str) -> Option<(Date, Self)> {
        if let Some(value) = name
            .strip_prefix("runtime-")
            .and_then(|s| s.strip_suffix(".log"))
        {
            return Some((Date::parse(value)?, Self::Runtime));
        }
        let value = name.strip_prefix("access-")?.strip_suffix(".jsonl")?;
        Some((Date::parse(value)?, Self::Access))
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

type DailyFile = (Date, Stream);
type DirectoryState = Mutex<BTreeMap<PathBuf, Weak<LogStore>>>;
static STORES: DirectoryState = Mutex::new(BTreeMap::new());

#[derive(Default)]
struct State {
    today: Option<Date>,
    files: BTreeMap<DailyFile, u64>,
    total: u64,
    blocked: BTreeSet<DailyFile>,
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
    capacity: u64,
    clock: fn(SystemTime) -> io::Result<Date>,
    state: Mutex<State>,
    counters: Counters,
}

impl LogStore {
    pub(crate) fn for_directory(dir: PathBuf) -> Arc<Self> {
        let mut stores = STORES.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(store) = stores.get(&dir).and_then(Weak::upgrade) {
            return store;
        }
        stores.retain(|_, store| store.strong_count() != 0);
        let store = Arc::new(Self::new(dir.clone(), MAX_TOTAL_BYTES, local_date));
        stores.insert(dir, Arc::downgrade(&store));
        store
    }

    fn new(dir: PathBuf, capacity: u64, clock: fn(SystemTime) -> io::Result<Date>) -> Self {
        Self {
            dir,
            capacity,
            clock,
            state: Mutex::default(),
            counters: Counters::default(),
        }
    }

    // The command layer in PC-21b will project these counters.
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

    pub(crate) fn record_error(&self) {
        self.counters.write_errors.fetch_add(1, Relaxed);
    }

    pub(crate) fn maintain(&self) -> io::Result<()> {
        self.with_day(SystemTime::now(), |_, _| Ok(()))
            .inspect_err(|_| self.record_error())
    }

    pub(crate) fn append_runtime(&self, entry: RuntimeLogEntry) -> io::Result<()> {
        self.append(DiskRecord::runtime(entry), SystemTime::now())
    }

    pub(crate) fn append_access(&self, entry: ConnectionLogEntry) -> io::Result<()> {
        self.append(DiskRecord::access(entry), SystemTime::now())
    }

    fn append(&self, record: DiskRecord, at: SystemTime) -> io::Result<()> {
        let result = fs::create_dir_all(&self.dir).and_then(|()| {
            self.with_day(at, |state, date| {
                let key = (date, record.stream());
                if state.blocked.contains(&key) {
                    return Err(io::Error::other("log migration is pending"));
                }
                let mut line = record.encode()?;
                let mut file = open_file(&self.path(key), OpenMode::Append)?;
                file.try_lock().map_err(io::Error::other)?;
                let previous = file.metadata()?.len();
                state.set_size(key, previous);
                if has_incomplete_tail(&mut file, previous)? {
                    // Preserve the damaged line separately so it cannot consume a new record.
                    line.insert(0, b'\n');
                }
                if !self.make_room(state, date, line.len() as u64)? {
                    return Err(io::Error::from(io::ErrorKind::StorageFull));
                }
                if let Err(error) = file.write_all(&line) {
                    let _ = file.set_len(previous);
                    if let Ok(metadata) = file.metadata() {
                        state.set_size(key, metadata.len());
                    }
                    return Err(error);
                }
                state.set_size(key, previous + line.len() as u64);
                Ok(())
            })
        });
        if let Err(error) = &result {
            self.drop_record();
            if error.kind() == io::ErrorKind::StorageFull {
                self.counters.storage_full.fetch_add(1, Relaxed);
            } else {
                self.record_error();
            }
        }
        result
    }

    pub(crate) fn sync_access(&self) -> io::Result<()> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        for &(date, stream) in state.files.keys() {
            if stream == Stream::Access {
                match open_file(&self.path((date, stream)), OpenMode::Sync) {
                    Ok(file) => file.sync_all()?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn with_day<T>(
        &self,
        at: SystemTime,
        action: impl FnOnce(&mut State, Date) -> io::Result<T>,
    ) -> io::Result<T> {
        let today = (self.clock)(at)?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match fs::symlink_metadata(&self.dir) {
            Ok(metadata) if safe_directory(&metadata) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return action(&mut state, today);
            }
            Err(error) => return Err(error),
            Ok(_) => return Err(io::Error::other("invalid log directory")),
        }
        if state.today.is_none_or(|last_cleaned| today > last_cleaned) {
            if state.today.is_none() {
                self.scan(&mut state)?;
            }
            state.today = Some(today);
            self.cleanup(&mut state, today);
        }
        action(&mut state, today)
    }

    fn path(&self, (date, stream): DailyFile) -> PathBuf {
        self.dir.join(stream.file_name(date))
    }

    fn scan(&self, state: &mut State) -> io::Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(key) = name.to_str().and_then(Stream::parse)
                && let Ok(metadata) = fs::symlink_metadata(entry.path())
                && metadata.is_file()
                && !reparse_point(&metadata)
            {
                state.set_size(key, metadata.len());
            }
        }
        Ok(())
    }

    fn cleanup(&self, state: &mut State, today: Date) {
        for (name, stream) in [
            ("runtime.log", Stream::Runtime),
            ("access.jsonl.1", Stream::Access),
            ("access.jsonl", Stream::Access),
        ] {
            if self.migrate(state, today, name, stream).is_err() {
                self.record_error();
                // Preserve access chronology when the rotated source cannot be migrated.
                if name == "access.jsonl.1" {
                    break;
                }
            }
        }
        let oldest = today.oldest_retained();
        let expired: Vec<_> = state
            .files
            .keys()
            .copied()
            .filter(|key| key.0 < oldest && !state.blocked.contains(key))
            .collect();
        for key in expired {
            if self.remove(state, key).is_err() {
                self.record_error();
            }
        }
        if self.make_room(state, today, 0).is_err() {
            self.record_error();
        }
    }

    fn make_room(&self, state: &mut State, today: Date, additional: u64) -> io::Result<bool> {
        if additional > self.capacity {
            return Ok(false);
        }
        if state.total.saturating_add(additional) <= self.capacity {
            return Ok(true);
        }
        let candidates: Vec<_> = state
            .files
            .keys()
            .copied()
            .filter(|key| key.0 != today && !state.blocked.contains(key))
            .collect();
        for key in candidates {
            self.remove(state, key)?;
            if state.total.saturating_add(additional) <= self.capacity {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn remove(&self, state: &mut State, key: DailyFile) -> io::Result<()> {
        remove_regular(&self.path(key))?;
        state.set_size(key, 0);
        state.files.remove(&key);
        Ok(())
    }

    fn migrate(
        &self,
        state: &mut State,
        today: Date,
        name: &str,
        stream: Stream,
    ) -> io::Result<()> {
        let source = self.dir.join(name);
        let staged = self.dir.join(format!(".{name}.migration.data"));
        let marker = self.dir.join(format!(".{name}.migration.ready"));
        if regular_metadata(&marker)?.is_some() {
            let mut target_name = String::new();
            open_file(&marker, OpenMode::Read)?
                .take(64)
                .read_to_string(&mut target_name)?;
            let key = Stream::parse(&target_name)
                .filter(|key| key.1 == stream)
                .ok_or_else(|| io::Error::other("invalid log migration marker"))?;
            return self.finish_migration(state, key, &source, &staged, &marker);
        }
        let pending = self.dir.join(format!(".{name}.migration.pending"));
        remove_regular(&staged)?;
        remove_regular(&pending)?;
        let Some(metadata) = regular_metadata(&source)? else {
            return Ok(());
        };
        let date = (self.clock)(metadata.modified()?)?.min(today);
        if date < today.oldest_retained() {
            return remove_regular(&source);
        }
        let key = (date, stream);
        let prepared = self
            .stage_migration(stream, &source, &self.path(key), &staged)
            .and_then(|()| {
                let mut marker_file = open_file(&pending, OpenMode::New)?;
                marker_file.write_all(stream.file_name(date).as_bytes())?;
                marker_file.sync_all()?;
                drop(marker_file);
                // Once the marker exists, a missing staged file means replacement committed.
                fs::rename(&pending, &marker)
            });
        if let Err(error) = prepared {
            let _ = remove_regular(&staged);
            let _ = remove_regular(&pending);
            return Err(error);
        }
        self.finish_migration(state, key, &source, &staged, &marker)
    }

    fn stage_migration(
        &self,
        stream: Stream,
        source: &Path,
        destination: &Path,
        staged: &Path,
    ) -> io::Result<()> {
        let mut merged = open_file(staged, OpenMode::New)?;
        if regular_metadata(destination)?.is_some() {
            let mut previous = open_file(destination, OpenMode::Read)?;
            let length = previous.metadata()?.len();
            if length > self.capacity {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            io::copy(&mut previous, &mut merged)?;
            if has_incomplete_tail(&mut previous, length)? {
                merged.write_all(b"\n")?;
            }
        }
        let mut reader = BufReader::new(open_file(source, OpenMode::Read)?);
        let mut line = Vec::new();
        let mut length = merged.metadata()?.len();
        while read_line(&mut reader, &mut line)? {
            let Some(record) = DiskRecord::decode(stream, &line) else {
                self.counters.corrupt_lines.fetch_add(1, Relaxed);
                continue;
            };
            let Ok(bytes) = record.encode() else {
                self.counters.corrupt_lines.fetch_add(1, Relaxed);
                continue;
            };
            length += bytes.len() as u64;
            if length > self.capacity {
                self.counters.storage_full.fetch_add(1, Relaxed);
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            merged.write_all(&bytes)?;
        }
        merged.sync_all()?;
        Ok(())
    }

    fn finish_migration(
        &self,
        state: &mut State,
        key: DailyFile,
        source: &Path,
        staged: &Path,
        marker: &Path,
    ) -> io::Result<()> {
        state.blocked.insert(key);
        let destination = self.path(key);
        sync_directory(&self.dir)?;
        if regular_metadata(staged)?.is_some() {
            regular_metadata(&destination)?;
            fs::rename(staged, &destination)?;
            sync_directory(&self.dir)?;
        }
        let metadata = regular_metadata(&destination)?
            .ok_or_else(|| io::Error::other("missing migrated log file"))?;
        state.set_size(key, metadata.len());
        remove_regular(source)?;
        sync_directory(&self.dir)?;
        remove_regular(marker)?;
        state.blocked.remove(&key);
        Ok(())
    }
}

impl State {
    fn set_size(&mut self, key: DailyFile, size: u64) {
        let previous = self.files.insert(key, size).unwrap_or_default();
        self.total = self.total.saturating_sub(previous).saturating_add(size);
    }
}

fn has_incomplete_tail(file: &mut File, length: u64) -> io::Result<bool> {
    if length == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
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
    Append,
    New,
    Sync,
}

fn open_file(path: &Path, mode: OpenMode) -> io::Result<File> {
    regular_metadata(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    match mode {
        OpenMode::Read => {}
        OpenMode::Append => {
            options.write(true).append(true).create(true);
        }
        OpenMode::New => {
            options.write(true).create_new(true);
        }
        OpenMode::Sync => {
            options.write(true);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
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
    if matches!(mode, OpenMode::Append | OpenMode::New) {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

#[cfg(test)]
pub(crate) fn current_file(dir: &Path, stream: Stream) -> PathBuf {
    dir.join(stream.file_name(local_date(SystemTime::now()).unwrap()))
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
    use std::time::Duration;

    static FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "pcryoxy-daily-{}-{}-{}",
                std::process::id(),
                timestamp_seconds(SystemTime::now()).unwrap(),
                FIXTURE_ID.fetch_add(1, Relaxed),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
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

    fn utc(day: u64, hour: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs((day - 1) * 86_400 + hour * 3600)
    }

    fn offset(at: SystemTime, hours: i64) -> io::Result<Date> {
        let days = (timestamp_seconds(at)? + hours * 3600).div_euclid(86_400);
        match days {
            -1 => Ok(Date::new(1969, 12, 31).unwrap()),
            0..31 => Ok(Date::new(1970, 1, days as u32 + 1).unwrap()),
            _ => Err(invalid_date()),
        }
    }

    fn east(at: SystemTime) -> io::Result<Date> {
        offset(at, 2)
    }
    fn west(at: SystemTime) -> io::Result<Date> {
        offset(at, -5)
    }

    fn stopped() -> DiskRecord {
        DiskRecord::runtime(RuntimeLogEntry {
            timestamp: "1970-01-05T00:00:00.000Z".into(),
            record: RuntimeLogRecord::CoreStopped,
        })
    }

    fn connection(ip: Option<&str>, id: &str) -> ConnectionLogEntry {
        ConnectionLogEntry {
            id: id.into(),
            started_at: "1970-01-05T00:00:00.000Z".into(),
            ended_at: None,
            duration_ms: "1".into(),
            client_ip: ip.map(str::to_owned),
            process_name: "test".into(),
            pid: None,
            target: "fixture.invalid:443".into(),
            network: ConnectionNetwork::Tcp,
            outbound: "direct".into(),
            uplink_bytes: "0".into(),
            downlink_bytes: "0".into(),
            status: ConnectionStatus::Closed,
        }
    }

    #[test]
    fn local_midnight_and_calendar_retention() {
        let fixture = Fixture::new();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        let expired = fixture.put("runtime-1970-01-02.log", b"old");
        let retained = fixture.put("access-1970-01-03.jsonl", b"keep");
        let future = fixture.put("runtime-2099-01-01.log", b"future");
        let invalid = fixture.put("runtime-1970-02-29.log", b"invalid");
        let unrelated = fixture.put("core-access.log", b"unrelated");
        let directory = fixture.0.join("access-1970-01-01.jsonl");
        fs::create_dir(&directory).unwrap();

        assert!(Date::parse("2000-02-29").is_some());
        assert!(Date::parse("1900-02-29").is_none());
        assert!(Date::parse("1970-1-01").is_none());
        assert!(west(utc(1, 2)).unwrap() == Date::new(1969, 12, 31).unwrap());

        store.append(stopped(), utc(4, 22)).unwrap();
        assert!(!expired.exists());
        assert!(retained.exists());
        assert!(fixture.0.join("runtime-1970-01-05.log").is_file());
        store.append(stopped(), utc(5, 1)).unwrap();
        assert!(retained.exists());
        store.append(stopped(), utc(5, 22)).unwrap();
        assert!(!retained.exists());
        assert!(future.exists() && invalid.exists() && directory.is_dir() && unrelated.exists());
        assert_eq!(store.state.lock().unwrap().files.len(), 3);
    }

    #[test]
    fn shared_budget_preserves_today_and_stops_before_overflow() {
        assert_eq!(MAX_TOTAL_BYTES, 10_485_760);
        let fixture = Fixture::new();
        let access = DiskRecord::access(connection(None, "1"));
        let access_size = access.encode().unwrap().len() as u64;
        let runtime_size = stopped().encode().unwrap().len() as u64;
        let store = LogStore::new(fixture.0.clone(), access_size + runtime_size + 1, east);
        let oldest = fixture.put("runtime-1970-01-03.log", b"x");
        let future = fixture.put("access-2099-01-01.jsonl", b"x");
        store.append(access, utc(5, 1)).unwrap();
        store.append(stopped(), utc(5, 1)).unwrap();
        assert!(!oldest.exists());
        assert!(future.exists()); // The combined size is exactly the limit.
        let error = store.append(stopped(), utc(5, 1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert!(!future.exists());
        assert_eq!(store.storage_full(), 1);
        assert_eq!(store.dropped_records(), 1);
        assert_eq!(store.state.lock().unwrap().files.len(), 2);
    }

    #[test]
    fn migration_normalizes_lines_orders_backups_and_recovers_after_rename() {
        let fixture = Fixture::new();
        for (name, id) in [("access.jsonl.1", "1"), ("access.jsonl", "2")] {
            let mut line = serde_json::to_vec(&connection(Some("::ffff:192.0.2.1"), id)).unwrap();
            line.extend_from_slice(b"\n\xff\n{\"schemaVersion\":999}\n{}\n");
            let path = fixture.put(name, &line);
            OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(FileTimes::new().set_modified(utc(6, 1)))
                .unwrap();
        }
        let source = fixture.put(
            "runtime.log",
            b"{\"timestamp\":\"old\",\"record\":{\"kind\":\"core_stopped\"}}\n",
        );
        OpenOptions::new()
            .write(true)
            .open(source)
            .unwrap()
            .set_times(FileTimes::new().set_modified(utc(4, 1)))
            .unwrap();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        store.with_day(utc(5, 1), |_, _| Ok(())).unwrap();
        assert_eq!(store.corrupt_lines(), 6);
        let name = "access-1970-01-05.jsonl";
        let written = fs::read_to_string(fixture.0.join(name)).unwrap();
        let entries: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(entries[0]["entry"]["id"], "1");
        assert_eq!(entries[1]["entry"]["id"], "2");
        assert_eq!(entries[1]["entry"]["clientIp"], "192.0.2.1");
        assert!(entries[1]["entry"].get("attempts").is_none());
        assert!(entries[1]["entry"].get("errorCode").is_none());
        assert!(fixture.0.join("runtime-1970-01-04.log").exists());

        // Recreate the surviving source and ready marker after replacement.
        let original = fixture.put("access.jsonl", b"already migrated");
        let marker = fixture.put(".access.jsonl.migration.ready", name.as_bytes());
        let next = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        next.with_day(utc(5, 2), |_, _| Ok(())).unwrap();
        assert!(!original.exists() && !marker.exists());
        assert_eq!(fs::read_to_string(fixture.0.join(name)).unwrap(), written);
    }

    #[test]
    fn runtime_limit_counts_complete_envelope_and_client_ip_is_local_only() {
        let fixture = Fixture::new();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        let at = utc(5, 1);
        let long_id = "x".repeat(490);
        for record in [
            RuntimeLogRecord::Health {
                node_id: long_id.clone(),
                state: RuntimeLogHealth::Healthy,
                latency_ms: None,
                consecutive_failures: 0,
                recovery_successes: 0,
            },
            RuntimeLogRecord::GroupSwitch {
                group_id: long_id,
                previous_node_id: Some("previous".into()),
                node_id: Some("next".into()),
                reason: RuntimeLogSwitchReason::HealthProbe,
            },
        ] {
            assert!(
                store
                    .append(
                        DiskRecord::runtime(RuntimeLogEntry {
                            timestamp: "now".into(),
                            record,
                        }),
                        at
                    )
                    .is_err()
            );
        }
        assert!(!fixture.0.join("runtime-1970-01-05.log").exists());
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let line = DiskRecord::access(connection(Some(ip), "1"))
                .encode()
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert!(value["entry"].get("clientIp").is_none());
        }
        assert_eq!(store.dropped_records(), 2);
        assert_eq!(store.write_errors(), 2);
    }

    #[test]
    fn concurrent_streams_share_cleanup_and_tolerate_missing_candidates() {
        let fixture = Fixture::new();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        let gone = fixture.put("runtime-1970-01-03.log", b"stale");
        store.with_day(utc(5, 1), |_, _| Ok(())).unwrap();
        fs::remove_file(gone).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| store.append(stopped(), utc(6, 1)).unwrap());
            scope.spawn(|| {
                store
                    .append(DiskRecord::access(connection(None, "2")), utc(6, 1))
                    .unwrap()
            });
        });
        let state = store.state.lock().unwrap();
        assert_eq!(state.files.len(), 2);
        assert!(state.files.keys().all(|(date, _)| date.day == 6));
        assert_eq!(store.write_errors(), 0);
    }

    #[test]
    fn new_line_does_not_merge_with_damaged_tail() {
        let fixture = Fixture::new();
        let path = fixture.put("runtime-1970-01-05.log", b"{\xff");
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        store.append(stopped(), utc(5, 1)).unwrap();
        let bytes = fs::read(path).unwrap();
        let lines: Vec<_> = bytes.split(|byte| *byte == b'\n').collect();
        assert_eq!(lines[0], b"{\xff");
        assert!(DiskRecord::decode(Stream::Runtime, lines[0]).is_none());
        assert!(DiskRecord::decode(Stream::Runtime, lines[1]).is_some());
    }

    #[test]
    fn inaccessible_destination_does_not_consume_legacy_source() {
        let fixture = Fixture::new();
        let legacy = fixture.put(
            "runtime.log",
            b"{\"timestamp\":\"old\",\"record\":{\"kind\":\"core_stopped\"}}\n",
        );
        OpenOptions::new()
            .write(true)
            .open(&legacy)
            .unwrap()
            .set_times(FileTimes::new().set_modified(utc(5, 1)))
            .unwrap();
        fs::create_dir(fixture.0.join("runtime-1970-01-05.log")).unwrap();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        store.with_day(utc(5, 2), |_, _| Ok(())).unwrap();
        assert!(legacy.exists());
        assert_eq!(store.write_errors(), 1);
        assert!(store.append(stopped(), utc(5, 2)).is_err());
        assert_eq!(store.write_errors(), 2);
        assert_eq!(store.dropped_records(), 1);
        store
            .append(DiskRecord::access(connection(None, "1")), utc(5, 2))
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ignores_named_links_and_keeps_linked_legacy_source() {
        let fixture = Fixture::new();
        let unrelated = fixture.put("unrelated", b"untouched");
        let link = fixture.0.join("runtime-1970-01-01.log");
        let legacy = fixture.0.join("runtime.log");
        std::os::unix::fs::symlink(&unrelated, &link).unwrap();
        std::os::unix::fs::symlink(&unrelated, &legacy).unwrap();
        let store = LogStore::new(fixture.0.clone(), MAX_TOTAL_BYTES, east);
        store.append(stopped(), utc(5, 1)).unwrap();
        assert_eq!(store.write_errors(), 1);
        assert_eq!(store.state.lock().unwrap().files.len(), 1);
        assert!(link.is_symlink() && legacy.is_symlink());
        assert_eq!(fs::read(unrelated).unwrap(), b"untouched");
    }
}
