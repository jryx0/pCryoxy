//! Whitelist-only projections. Raw errors are discarded, never formatted.
use crate::StoreError;
use plugin_sdk::public_dto::ErrorCode;

#[derive(Clone, Copy)]
pub enum FailureKind {
    Parse,
    Network,
    Jni,
    Crash,
    Storage(StoreError),
}

pub struct DomainFailure<'a> {
    pub kind: FailureKind,
    pub raw_error: &'a dyn std::error::Error,
}

pub struct SafeEvent {
    code: ErrorCode,
}
pub struct SafeContext {
    error_codes: Vec<ErrorCode>,
}
impl SafeEvent {
    pub fn project(failure: &DomainFailure<'_>) -> Self {
        let code = match failure.kind {
            FailureKind::Parse => ErrorCode::InvalidInput,
            FailureKind::Network | FailureKind::Jni => ErrorCode::CoreUnavailable,
            FailureKind::Crash => ErrorCode::InternalError,
            FailureKind::Storage(error) => error.code(),
        };
        Self { code }
    }
    pub const fn code(&self) -> ErrorCode {
        self.code
    }
    /// The only log representation is the fixed public error code.
    pub fn write_log(&self, sink: &mut impl std::io::Write) -> std::io::Result<()> {
        let name = match self.code {
            ErrorCode::InvalidInput => "invalid_input",
            ErrorCode::CoreUnavailable => "core_unavailable",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::UnsupportedCapability => "unsupported_capability",
            ErrorCode::SecretUnavailable => "secret_unavailable",
            ErrorCode::IntegrityFailed => "integrity_failed",
            ErrorCode::DeadlineUnknown => "deadline_unknown",
            _ => "internal_error",
        };
        writeln!(sink, "{name}")
    }
}
impl SafeContext {
    pub fn project(failures: &[DomainFailure<'_>]) -> Self {
        Self {
            error_codes: failures
                .iter()
                .map(|f| SafeEvent::project(f).code())
                .collect(),
        }
    }
    pub fn error_codes(&self) -> &[ErrorCode] {
        &self.error_codes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sensitive_parse_network_jni_and_crash_errors_cannot_reach_projection() {
        let error = std::io::Error::other(
            "credential field (synthetic): pc03-fixture SecretRef=17 https://fixture.invalid/path?token=pc03 startup={raw} ciphertext=abc",
        );
        let failures: Vec<_> = [
            FailureKind::Parse,
            FailureKind::Network,
            FailureKind::Jni,
            FailureKind::Crash,
        ]
        .into_iter()
        .map(|kind| DomainFailure {
            kind,
            raw_error: &error,
        })
        .collect();
        let context = SafeContext::project(&failures);
        assert_eq!(context.error_codes().len(), 4);
        let mut output = Vec::new();
        for failure in &failures {
            SafeEvent::project(failure).write_log(&mut output).unwrap();
        }
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text,
            "invalid_input\ncore_unavailable\ncore_unavailable\ninternal_error\n"
        );
    }
}
