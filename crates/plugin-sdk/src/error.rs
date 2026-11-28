use crate::public_dto::ErrorCode;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    UnsupportedCapability,
    InvalidConfig,
    GeoTagMissing,
    Unavailable,
    DeadlineUnknown,
    Rejected,
    VerificationFailed,
    IncompatibleVersion,
    DiskMemoryDiverged,
}

impl CoreError {
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::UnsupportedCapability => ErrorCode::UnsupportedCapability,
            Self::InvalidConfig | Self::Rejected => ErrorCode::InvalidInput,
            Self::GeoTagMissing => ErrorCode::GeoTagMissing,
            Self::Unavailable => ErrorCode::CoreUnavailable,
            Self::DeadlineUnknown => ErrorCode::DeadlineUnknown,
            Self::VerificationFailed => ErrorCode::PreflightFailed,
            Self::IncompatibleVersion => ErrorCode::IncompatibleVersion,
            Self::DiskMemoryDiverged => ErrorCode::DiskMemoryDiverged,
        }
    }
}
