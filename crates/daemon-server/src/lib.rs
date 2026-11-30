//! Local-only daemon assembly. Android continues to use its existing service.
#![cfg(any(windows, target_os = "linux"))]

pub mod contract;
pub mod gateway;
pub mod ipc;
pub mod service;
mod storage;

pub use storage::WriterGuard;

#[cfg(test)]
mod tests;
