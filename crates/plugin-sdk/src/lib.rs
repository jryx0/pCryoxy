//! Shared management contracts, not transport or service implementations.
//!
//! IPC uses the command name with `{ request }`; REST uses POST to the command's
//! `rest_path` with the same request and `ApiResult`. A request ID identifies one
//! intent across both transports: the handler returns the existing result for a
//! duplicate and `request_id_conflict` for different content. Revisioned writes
//! require an expected revision. Accepted tickets require a later operation query;
//! a deadline is not evidence that an operation failed.
//!
//! Events use `pcryoxy://event` for IPC and `/api/v1/events` for WebSocket. Both
//! send `AppEvent`; a new stream, gap, or resync event requires a new snapshot.
//! Unimplemented services must return an explicit error, never a success receipt.

pub mod error;
pub mod plan;
pub mod public_dto;

use std::future::Future;

use core_ir::{GroupId, NodeId, SecretRef, ValidatedSnapshot};
use error::CoreError;
use plan::{ApplyReceipt, OutboundDelta, RoutePlan, VersionStamp};

pub enum Target {
    Node(NodeId),
    Reject,
    NativeRoundRobin,
}

pub struct Traffic {
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
}

pub trait ProxyCorePlugin: Send {
    fn start(
        &mut self,
        snapshot: &ValidatedSnapshot,
    ) -> impl Future<Output = Result<VersionStamp, CoreError>> + Send;
    fn stop(&mut self) -> impl Future<Output = Result<(), CoreError>> + Send;
    fn hot_reload(
        &mut self,
        plan: RoutePlan,
    ) -> impl Future<Output = Result<ApplyReceipt, CoreError>> + Send;
    fn sync_outbounds(
        &mut self,
        delta: OutboundDelta,
    ) -> impl Future<Output = Result<ApplyReceipt, CoreError>> + Send;
    fn set_target(
        &mut self,
        group: GroupId,
        target: Target,
    ) -> impl Future<Output = Result<(), CoreError>> + Send;
    fn get_traffic_stats(&mut self) -> impl Future<Output = Result<Traffic, CoreError>> + Send;
}

pub trait SecretStore {
    type Error;

    fn put(&mut self, value: &[u8]) -> Result<SecretRef, Self::Error>;
    fn with_secret<T>(&self, id: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error>;
}

pub trait StagingSecretStore: SecretStore {
    fn credential_id(&self, value: &[u8]) -> Result<core_ir::CredentialId, Self::Error>;
    fn delete_staged(&mut self, id: SecretRef) -> Result<(), Self::Error>;
}
