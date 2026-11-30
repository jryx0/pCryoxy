//! Platform-independent Geo preparation and durable reconciliation.
//! Runtime adapters own isolated core validation, publication and restoration.
//! The `core_version` namespace is reserved for PC-13a.

pub mod geo;
pub mod integrity;
mod storage;

pub use plugin_sdk::public_dto::ErrorCode;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Error(pub ErrorCode);

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = serde_json::to_string(&self.0).map_err(|_| fmt::Error)?;
        f.write_str(&code)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn io_error(_: std::io::Error) -> Error {
    Error(ErrorCode::InternalError)
}
