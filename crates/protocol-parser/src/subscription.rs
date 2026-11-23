//! Subscription HTTP policy belongs to the host after the H2 decision.
//!
//! Hosts pass only the successfully downloaded, bounded body to
//! `prepare_subscription`; parser code does not retain the URL, client policy, or
//! an HTTP error body.

use core_ir::Snapshot;

use crate::{BatchPolicy, ParseError, PreparedImport, StagingSecretStore, prepare_import};

/// Parse a body that the host already fetched successfully and bounded.
///
/// HTTP status, redirect, DNS, timeout, and proxy behavior remain host-owned;
/// this function is merge-only through `prepare_import`.
pub fn prepare_subscription<S: StagingSecretStore>(
    current: &Snapshot,
    downloaded_bytes: &[u8],
    store: &mut S,
) -> Result<PreparedImport, ParseError> {
    prepare_import(current, downloaded_bytes, store, BatchPolicy::Atomic)
}
