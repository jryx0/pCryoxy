//! Subscription HTTP policy belongs to the host after the H2 decision.
//!
//! Hosts pass only the successfully downloaded, bounded body to
//! `prepare_subscription`; parser code does not retain the URL, client policy, or
//! an HTTP error body.

use std::time::Duration;

pub fn valid_subscription_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 8192 || raw.chars().any(char::is_control) {
        return false;
    }
    url::Url::parse(raw)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
}

pub fn resolve_subscription_redirect(
    base: &str,
    location: &str,
) -> Option<(Zeroizing<String>, bool)> {
    if location.is_empty() || location.len() > 8192 || location.chars().any(char::is_control) {
        return None;
    }
    let base = url::Url::parse(base).ok()?;
    let next = base.join(location).ok()?;
    if !matches!(next.scheme(), "http" | "https") || next.host_str().is_none() {
        return None;
    }
    let same_origin = base.origin() == next.origin();
    Some((Zeroizing::new(next.to_string()), same_origin))
}

use core_ir::Snapshot;
use zeroize::Zeroizing;

use crate::{
    BatchPolicy, MAX_INPUT_BYTES, ParseError, PreparedImport, StagingSecretStore, prepare_import,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionFetchLimits {
    pub max_bytes: usize,
    pub timeout: Duration,
}

impl Default for SubscriptionFetchLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_INPUT_BYTES,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Fetches subscription bytes using host-owned networking.
///
/// The host is responsible for enforcing `limits.timeout`; the parser only
/// passes the timeout through. The host must truncate the response while
/// streaming at `limits.max_bytes`. Error types must not carry URLs into the
/// UI or logs.
pub trait SubscriptionFetcher {
    type Error;

    fn fetch(&mut self, limits: SubscriptionFetchLimits)
    -> Result<Zeroizing<Vec<u8>>, Self::Error>;
}

/// Fetch through the host and parse supported subscription entries.
///
/// The fetcher's concrete error and any URL it owns are intentionally discarded.
pub fn prepare_subscription<S: StagingSecretStore, F: SubscriptionFetcher>(
    current: &Snapshot,
    fetcher: &mut F,
    store: &mut S,
) -> Result<PreparedImport, ParseError> {
    prepare_subscription_with_limits(current, fetcher, store, SubscriptionFetchLimits::default())
}

pub fn prepare_subscription_with_limits<S: StagingSecretStore, F: SubscriptionFetcher>(
    current: &Snapshot,
    fetcher: &mut F,
    store: &mut S,
    limits: SubscriptionFetchLimits,
) -> Result<PreparedImport, ParseError> {
    if limits.max_bytes == 0 || limits.max_bytes > MAX_INPUT_BYTES || limits.timeout.is_zero() {
        return Err(ParseError::SubscriptionFetchLimits);
    }
    let body = fetcher
        .fetch(limits)
        .map_err(|_| ParseError::SubscriptionFetch)?;
    if body.len() > limits.max_bytes {
        return Err(ParseError::InputTooLarge);
    }
    prepare_import(current, &body, store, BatchPolicy::ValidOnly)
}
