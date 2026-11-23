use std::time::Duration;

use core_ir::Snapshot;
use reqwest::redirect::Policy;
use url::Url;

use crate::{
    BatchPolicy, MAX_INPUT_BYTES, ParseError, PreparedImport, StagingSecretStore, prepare_import,
};

pub struct SubscriptionRefresh {
    client: reqwest::Client,
    max_bytes: usize,
}

impl SubscriptionRefresh {
    pub fn new(timeout: Duration) -> Result<Self, ParseError> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(timeout.min(Duration::from_secs(30)))
            .timeout(timeout)
            .build()
            .map_err(|_| ParseError::Http)?;
        Ok(Self {
            client,
            max_bytes: MAX_INPUT_BYTES,
        })
    }

    /// Refresh is a merge-only operation: existing nodes remain present, and the
    /// caller resolves any fingerprint conflict before committing the staged vault.
    pub async fn refresh<S: StagingSecretStore>(
        &self,
        current: &Snapshot,
        raw_url: &str,
        store: &mut S,
    ) -> Result<PreparedImport, ParseError> {
        let url = Url::parse(raw_url).map_err(|_| ParseError::UrlPolicy)?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ParseError::UrlPolicy);
        }
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| ParseError::Http)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ParseError::HttpStatus(status.as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|length| length > self.max_bytes as u64)
        {
            return Err(ParseError::InputTooLarge);
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ParseError::Http)? {
            if bytes.len().saturating_add(chunk.len()) > self.max_bytes {
                return Err(ParseError::InputTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        prepare_import(current, &bytes, store, BatchPolicy::Atomic)
    }
}
