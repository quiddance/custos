#![doc = include_str!("../README.md")]
//! Shared key management and vault coordination. Storage and OS authentication
//! live behind adapters; this crate does not implement a filesystem.
mod crypto;
mod envelope;
mod error;
pub mod ffi;
mod hardware;
mod journal;
mod retry;
mod vault;

pub use crypto::{Id, RecoveryKit, SecretKey};
pub use envelope::{validate_application_secret, AuthenticationPolicy, Envelope, Kdf};
pub use error::{Error, Result};
#[cfg(feature = "sqlite")]
pub use journal::SqliteJournal;
pub use journal::{Journal, Migration, Record, Stage};
pub use vault::{Backend, KeyStore, PreparedVault, Status, Vault};

pub use hardware::{
    HardwareCapabilities, HardwareCredential, HardwareKeyStore, HardwareMode, HardwareOptions,
    HardwareProtection, RetryPolicy,
};
pub use retry::{RetryJournal, UnlockAvailability};
