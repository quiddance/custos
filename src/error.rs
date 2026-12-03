use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported format version")]
    UnsupportedVersion,
    #[error("invalid or oversized data")]
    InvalidFormat,
    #[error("credential or integrity check failed")]
    Authentication,
    #[error("password needs at least 12 characters, at most 1024 UTF-8 bytes, and cannot be blank or all digits")]
    PasswordPolicy,
    #[error("random source unavailable")]
    Random,
    #[error("key derivation failed")]
    Derivation,
    #[error("operation is unavailable in this state")]
    State,
    #[error("recovery kit confirmation is required")]
    RecoveryConfirmation,
    #[error("vault identity does not match")]
    Identity,
    #[error("another writer changed the journal")]
    Conflict,
    #[error("storage or journal adapter failed: {0}")]
    Adapter(String),
    #[error("required platform capability is unavailable")]
    Unavailable,
    #[error("operation cancelled")]
    Cancelled,
    #[error("vault is busy")]
    Busy,
    #[error("unlock is rate limited for {retry_after_seconds} seconds")]
    RateLimited { retry_after_seconds: u64 },
    #[error("password fallback is required")]
    FallbackRequired,
    #[error("OS authentication is locked out")]
    HardwareLockout,
    #[error("retry state is missing; use authenticated recovery")]
    RetryStateUnavailable,
    #[error("counter exhausted")]
    Exhausted,
}

impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::InvalidFormat
    }
}
