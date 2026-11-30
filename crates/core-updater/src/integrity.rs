use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::bufread::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, ErrorCode, Result, io_error};

pub const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) struct HashWriter<W> {
    inner: W,
    hash: Sha256,
    size: u64,
}

impl<W: Write> HashWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            size: 0,
        }
    }

    pub fn finish(self) -> (W, DigestPin) {
        (
            self.inner,
            DigestPin {
                size: self.size,
                sha256: format!("{:x}", self.hash.finalize()),
            },
        )
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.hash.update(&bytes[..written]);
        self.size += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DigestPin {
    pub size: u64,
    pub sha256: String,
}

impl DigestPin {
    pub fn validate(&self) -> Result<()> {
        if self.size == 0 || self.size > MAX_ASSET_BYTES || !valid_hash(&self.sha256) {
            return Err(Error(ErrorCode::InvalidInput));
        }
        Ok(())
    }
}

pub(crate) fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn check_cancel(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        Err(Error(ErrorCode::Cancelled))
    } else {
        Ok(())
    }
}

pub fn verify(path: &Path, pin: &DigestPin, cancelled: &AtomicBool) -> Result<()> {
    pin.validate()?;
    let file = open_regular(path)?;
    let actual = copy_hash(file, &mut std::io::sink(), pin.size, cancelled)?;
    if &actual != pin {
        return Err(Error(ErrorCode::IntegrityFailed));
    }
    Ok(())
}

pub(crate) fn open_regular(path: &Path) -> Result<File> {
    crate::storage::check_path(path)?;
    let file = File::open(path).map_err(io_error)?;
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(Error(ErrorCode::InvalidInput));
    }
    Ok(file)
}

pub(crate) fn create_new(path: &Path) -> Result<File> {
    crate::storage::check_path(path.parent().ok_or(Error(ErrorCode::InvalidInput))?)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(io_error)
}

pub(crate) fn copy_hash(
    input: impl Read,
    output: &mut impl Write,
    max: u64,
    cancelled: &AtomicBool,
) -> Result<DigestPin> {
    let mut reader = input.take(max.checked_add(1).ok_or(Error(ErrorCode::InvalidInput))?);
    let mut hash = Sha256::new();
    let mut total = 0;
    let mut buffer = [0u8; 16 * 1024];
    loop {
        check_cancel(cancelled)?;
        let n = reader
            .read(&mut buffer)
            .map_err(|_| Error(ErrorCode::IntegrityFailed))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            return Err(Error(ErrorCode::IntegrityFailed));
        }
        output.write_all(&buffer[..n]).map_err(io_error)?;
        hash.update(&buffer[..n]);
    }
    Ok(DigestPin {
        size: total,
        sha256: format!("{:x}", hash.finalize()),
    })
}

/// Verifies both representations, including the gzip trailer and EOF.
/// A failed destination remains private staging and must never be published.
pub fn unpack(
    archive: &Path,
    output: &Path,
    compressed: &DigestPin,
    unpacked: &DigestPin,
    cancelled: &AtomicBool,
) -> Result<()> {
    compressed.validate()?;
    unpacked.validate()?;
    // Keep the verified handle open; decode the same file, not a second path.
    let mut source = open_regular(archive)?;
    if copy_hash(
        &mut source,
        &mut std::io::sink(),
        compressed.size,
        cancelled,
    )? != *compressed
    {
        return Err(Error(ErrorCode::IntegrityFailed));
    }
    use std::io::{Seek, SeekFrom};
    source.seek(SeekFrom::Start(0)).map_err(io_error)?;
    let mut decoder = GzDecoder::new(BufReader::new(source));
    let mut destination = create_new(output)?;
    let actual = copy_hash(&mut decoder, &mut destination, unpacked.size, cancelled)?;
    let mut trailing = [0u8; 1];
    if actual != *unpacked || decoder.into_inner().read(&mut trailing).map_err(io_error)? != 0 {
        return Err(Error(ErrorCode::IntegrityFailed));
    }
    destination.sync_all().map_err(io_error)
}
