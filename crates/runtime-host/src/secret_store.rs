use std::sync::{Arc, Mutex};

use core_ir::{CredentialId, SecretRef};
use plugin_sdk::{SecretStore, StagingSecretStore};
use secure_store::{Vault, VaultVersion};

pub struct SharedSecretStore<S> {
    inner: Arc<Mutex<S>>,
}

impl<S> Clone for SharedSecretStore<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SharedStoreError<E> {
    Poisoned,
    Store(E),
}

impl<S> SharedSecretStore<S> {
    pub fn new(store: S) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
        }
    }

    pub fn with_mut<T>(
        &self,
        operation: impl FnOnce(&mut S) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut store = self
            .inner
            .lock()
            .map_err(|_| "secret-store-poisoned".to_owned())?;
        operation(&mut store)
    }
}

impl<S: SecretStore> SecretStore for SharedSecretStore<S> {
    type Error = SharedStoreError<S::Error>;

    fn put(&mut self, value: &[u8]) -> Result<SecretRef, Self::Error> {
        let mut store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store.put(value).map_err(SharedStoreError::Store)
    }

    fn with_secret<T>(&self, id: SecretRef, f: impl FnOnce(&[u8]) -> T) -> Result<T, Self::Error> {
        let store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store.with_secret(id, f).map_err(SharedStoreError::Store)
    }
}

impl<S: StagingSecretStore> StagingSecretStore for SharedSecretStore<S> {
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, Self::Error> {
        let store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store.credential_id(value).map_err(SharedStoreError::Store)
    }

    fn delete_staged(&mut self, id: SecretRef) -> Result<(), Self::Error> {
        let mut store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store.delete_staged(id).map_err(SharedStoreError::Store)
    }
}

pub trait CoordinatedStore: StagingSecretStore {
    fn commit_staged_version(&mut self) -> Result<VaultVersion, Self::Error>;
    fn restore_version(&mut self, version: VaultVersion) -> Result<(), Self::Error>;
}

impl CoordinatedStore for Vault {
    fn commit_staged_version(&mut self) -> Result<VaultVersion, Self::Error> {
        self.commit_staged()
    }

    fn restore_version(&mut self, version: VaultVersion) -> Result<(), Self::Error> {
        Vault::restore_version(self, version)
    }
}

impl<S: CoordinatedStore> CoordinatedStore for SharedSecretStore<S> {
    fn commit_staged_version(&mut self) -> Result<VaultVersion, Self::Error> {
        let mut store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store
            .commit_staged_version()
            .map_err(SharedStoreError::Store)
    }

    fn restore_version(&mut self, version: VaultVersion) -> Result<(), Self::Error> {
        let mut store = self.inner.lock().map_err(|_| SharedStoreError::Poisoned)?;
        store
            .restore_version(version)
            .map_err(SharedStoreError::Store)
    }
}
