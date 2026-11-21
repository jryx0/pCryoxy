//! Trusted service-owned JVM object, no exported JNI/Binder secret getter.
//! Keystore crypto and noBackupFilesDir are implemented in SecretStore.kt.
//! This adapter does not claim APK integration or Android device acceptance.
use crate::{Backend, CredentialId, StoreError, VaultVersion};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JObject, JValue},
};
use zeroize::Zeroizing;

pub struct Android {
    vm: JavaVM,
    object: GlobalRef,
}
impl From<jni::errors::Error> for StoreError {
    fn from(_: jni::errors::Error) -> Self {
        Self::KeyUnavailable
    }
}
impl Android {
    /// The service creates `app.pcryoxy.secure.SecretStore` with its own Context.
    pub fn new(vm: JavaVM, object: GlobalRef) -> Self {
        Self { vm, object }
    }

    fn arrays(
        &self,
        method: &str,
        value: &[u8],
        aad: Option<&[u8]>,
        secret_output: bool,
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| StoreError::KeyUnavailable)?;
        env.with_local_frame(16, |env| {
            let zeros = vec![0i8; value.len()];
            let input = env.byte_array_from_slice(value).map_err(|_| failure(env))?;
            let second = match aad.map(|a| env.byte_array_from_slice(a)).transpose() {
                Ok(second) => second,
                Err(_) => {
                    let error = failure(env);
                    env.set_byte_array_region(&input, 0, &zeros)
                        .map_err(|_| failure(env))?;
                    return Err(error);
                }
            };
            let input_obj: &JObject = input.as_ref();
            let result = match &second {
                Some(a) => env.call_method(
                    self.object.as_obj(),
                    method,
                    "([B[B)[B",
                    &[JValue::Object(input_obj), JValue::Object(a.as_ref())],
                ),
                None => env.call_method(
                    self.object.as_obj(),
                    method,
                    "([B)[B",
                    &[JValue::Object(input_obj)],
                ),
            };
            let result = match result {
                Ok(v) => Ok(v),
                Err(_) => Err(failure(env)),
            };
            let converted = (|| {
                let object = result?.l().map_err(|_| StoreError::KeyUnavailable)?;
                if object.is_null() {
                    return Err(StoreError::KeyUnavailable);
                }
                let array = JByteArray::from(object);
                let converted = env
                    .convert_byte_array(&array)
                    .map(Zeroizing::new)
                    .map_err(|_| failure(env));
                if secret_output {
                    let n = env.get_array_length(&array).map_err(|_| failure(env))?;
                    env.set_byte_array_region(&array, 0, &vec![0i8; n as usize])
                        .map_err(|_| failure(env))?;
                }
                converted
            })();
            // Attempt both cleanups; an output conversion failure must not skip
            // wiping the independent Java input copy.
            env.set_byte_array_region(&input, 0, &zeros)
                .map_err(|_| failure(env))?;
            converted
        })
    }
}
fn failure(env: &mut JNIEnv<'_>) -> StoreError {
    let throwable = env.exception_occurred().ok();
    let _ = env.exception_clear();
    let code = throwable.filter(|t| !t.is_null()).and_then(|t| {
        env.call_method(t, "getCode", "()I", &[])
            .ok()
            .and_then(|v| v.i().ok())
    });
    let _ = env.exception_clear();
    match code {
        Some(1) => StoreError::PermissionDenied,
        Some(3) => StoreError::IntegrityFailed,
        Some(4) => StoreError::TooLarge,
        Some(5) => StoreError::CommitUnknown,
        Some(6) => StoreError::AlreadyExists,
        Some(7) => StoreError::NotFound,
        Some(8) => StoreError::UnsupportedPlatform,
        Some(9) => StoreError::Io,
        _ => StoreError::KeyUnavailable,
    }
}
impl Backend for Android {
    fn seal(&self, value: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.arrays("seal", value, Some(aad), false)
            .map(|v| v.to_vec())
    }
    fn unseal(&self, bytes: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        self.arrays("unseal", bytes, Some(aad), true)
    }
    fn credential_id(&self, value: &[u8]) -> Result<CredentialId, StoreError> {
        let value = self.arrays("credentialId", value, None, true)?;
        let id: [u8; 32] = value
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::IntegrityFailed)?;
        Ok(CredentialId::from_bytes(id))
    }
    fn read_version(&self, version: VaultVersion) -> Result<Vec<u8>, StoreError> {
        self.arrays("readVersion", version.as_bytes(), None, false)
            .map(|v| v.to_vec())
    }
    fn persist_version(&self, version: VaultVersion, bytes: &[u8]) -> Result<(), StoreError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| StoreError::KeyUnavailable)?;
        env.with_local_frame(8, |env| {
            let v = env
                .byte_array_from_slice(version.as_bytes())
                .map_err(|_| failure(env))?;
            let b = env.byte_array_from_slice(bytes).map_err(|_| failure(env))?;
            env.call_method(
                self.object.as_obj(),
                "persistVersion",
                "([B[B)V",
                &[JValue::Object(v.as_ref()), JValue::Object(b.as_ref())],
            )
            .map_err(|_| failure(env))?;
            Ok(())
        })
    }
}
