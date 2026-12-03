use crate::SecretKey;
use crate::{Envelope, Error, Id, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Intent is written before backend work. Persisted state alone never grants access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    Creating,
    Locked,
    Opening,
    Open,
    Sealing,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub operation: Id,
    pub source: Id,
    pub committed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub(crate) version: u16,
    pub(crate) sequence: u64,
    pub(crate) envelope: Vec<u8>,
    pub(crate) stage: Stage,
    pub(crate) operation: Id,
    pub(crate) migration: Option<Migration>,
    pub(crate) mac: [u8; 32],
}
impl Record {
    pub const MAX_SIZE: usize = 16_384;
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > Self::MAX_SIZE {
            return Err(Error::InvalidFormat);
        }
        let version: serde_json::Value = serde_json::from_slice(bytes)?;
        if version
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .ok_or(Error::InvalidFormat)?
            != 1
        {
            return Err(Error::UnsupportedVersion);
        }
        let record: Self = serde_json::from_slice(bytes)?;
        if record.version != 1 {
            return Err(Error::UnsupportedVersion);
        }
        if record.sequence == 0 {
            return Err(Error::InvalidFormat);
        }
        Envelope::decode(&record.envelope)?;
        Ok(record)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    pub fn operation(&self) -> Id {
        self.operation
    }
    pub fn migration(&self) -> Option<&Migration> {
        self.migration.as_ref()
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn envelope(&self) -> Result<Envelope> {
        Envelope::decode(&self.envelope)
    }
    fn authenticator(&self, root: &SecretKey) -> Result<Hmac<Sha256>> {
        let key = root.derive(self.envelope()?.vault_id(), b"aven-crypto/journal-mac/v1")?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.expose()).map_err(|_| Error::Derivation)?;
        mac.update(&serde_json::to_vec(&(
            self.version,
            self.sequence,
            &self.envelope,
            self.stage,
            self.operation,
            &self.migration,
        ))?);
        Ok(mac)
    }
    pub(crate) fn sign(&mut self, root: &SecretKey) -> Result<()> {
        self.mac = self.authenticator(root)?.finalize().into_bytes().into();
        Ok(())
    }
    pub(crate) fn verify(&self, root: &SecretKey) -> Result<()> {
        self.authenticator(root)?
            .verify_slice(&self.mac)
            .map_err(|_| Error::Authentication)
    }
}

/// One vault per journal. CAS and its retained predecessor must be one durable
/// transaction. Err may mean the commit outcome is unknown: callers must reload.
/// The caller also holds a vault-wide exclusive lease across *backend* operations.
/// Never store secrets or use a journal as authorization to delete a path.
pub trait Journal {
    fn load(&mut self) -> Result<Option<Vec<u8>>>;
    fn previous(&mut self) -> Result<Option<Vec<u8>>>;
    fn compare_and_swap(&mut self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<()>;
}

#[cfg(feature = "sqlite")]
pub struct SqliteJournal {
    pub(crate) connection: rusqlite::Connection,
}

#[cfg(feature = "sqlite")]
impl SqliteJournal {
    /// Use an app-owned private directory. The path and its parents are trusted
    /// adapter inputs; this does not admit arbitrary user paths or mountpoints.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(Error::InvalidFormat);
        }
        // Resolve trusted OS directory aliases (such as macOS /var), not the DB leaf.
        let parent = std::fs::canonicalize(path.parent().ok_or(Error::InvalidFormat)?)
            .map_err(|error| Error::Adapter(error.to_string()))?;
        let path = parent.join(path.file_name().ok_or(Error::InvalidFormat)?);
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = rusqlite::Connection::open_with_flags(path, flags).map_err(sql_error)?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(sql_error)?;
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql_error)?;
        let application: i64 = connection
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(sql_error)?;
        let tables: i64 = connection
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .map_err(sql_error)?;
        if version > 1 {
            return Err(Error::UnsupportedVersion);
        }
        if (application != 0x41564e43 || version != 1)
            && !(application == 0 && version == 0 && tables == 0)
        {
            return Err(Error::Identity);
        }
        connection
            .execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA fullfsync=ON;",
            )
            .map_err(sql_error)?;
        connection.execute_batch("BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS vault_journal (singleton INTEGER PRIMARY KEY CHECK(singleton=1), current BLOB NOT NULL, previous BLOB);
            PRAGMA application_id=1096175171; PRAGMA user_version=1; COMMIT;").map_err(sql_error)?;
        Ok(Self { connection })
    }
}
#[cfg(feature = "sqlite")]
impl Journal for SqliteJournal {
    fn load(&mut self) -> Result<Option<Vec<u8>>> {
        use rusqlite::OptionalExtension;
        self.connection
            .query_row(
                "SELECT CASE WHEN length(current)<=16384 THEN current ELSE NULL END FROM vault_journal WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_error)
    }
    fn previous(&mut self) -> Result<Option<Vec<u8>>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .connection
            .query_row(
                "SELECT CASE WHEN length(previous)<=16384 THEN previous ELSE NULL END FROM vault_journal WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_error)?
            .flatten())
    }
    fn compare_and_swap(&mut self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<()> {
        use rusqlite::{OptionalExtension, TransactionBehavior};
        Record::decode(replacement)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_error)?;
        let current: Option<Vec<u8>> = tx
            .query_row(
                "SELECT CASE WHEN length(current)<=16384 THEN current ELSE NULL END FROM vault_journal WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        if current.as_deref() != expected {
            return Err(Error::Conflict);
        }
        tx.execute(
            "INSERT INTO vault_journal(singleton,current,previous) VALUES(1,?1,?2)
            ON CONFLICT(singleton) DO UPDATE SET previous=current,current=excluded.current",
            rusqlite::params![replacement, current],
        )
        .map_err(sql_error)?;
        let checked: Vec<u8> = tx
            .query_row(
                "SELECT CASE WHEN length(current)<=16384 THEN current ELSE NULL END FROM vault_journal WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(sql_error)?;
        if checked != replacement {
            return Err(Error::InvalidFormat);
        }
        tx.commit().map_err(sql_error)
    }
}
#[cfg(feature = "sqlite")]
fn sql_error(error: rusqlite::Error) -> Error {
    Error::Adapter(error.to_string())
}
