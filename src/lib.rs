#![doc = include_str!("../README.md")]
//! Shared key management and vault coordination. Storage and OS authentication
//! live behind adapters; this crate does not implement a filesystem.
mod crypto;
mod envelope;
mod error;
pub mod ffi;
mod journal;
mod vault;

pub use crypto::{Id, RecoveryKit, SecretKey};
pub use envelope::{AuthenticationPolicy, Envelope, Kdf};
pub use error::{Error, Result};
#[cfg(feature = "sqlite")]
pub use journal::SqliteJournal;
pub use journal::{Journal, Migration, Record, Stage};
pub use vault::{Backend, KeyStore, PreparedVault, Status, Vault};
