//! Local-only daemon assembly. Android continues to use its existing service.
#![cfg(any(windows, target_os = "linux"))]

pub mod contract;
pub mod gateway;
pub mod ipc;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod linux_runtime;
pub mod service;
mod storage;

pub use storage::WriterGuard;

#[cfg(test)]
mod tests;
