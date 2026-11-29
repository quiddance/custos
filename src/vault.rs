use crate::journal::Migration;
use crate::{Envelope, Error, Id, Journal, Kdf, Record, RecoveryKit, Result, SecretKey, Stage};
use zeroize::Zeroizing;

/// Trusted platform adapter. Own the exclusive vault lease for this object's
/// lifetime; release it in Drop. Every operation must be idempotent by the
/// record's operation ID and must validate real resource identity, not just paths.
/// Backend secrets and mounted plaintext never belong in the journal.
pub trait Backend {
    fn acquire(&mut self, vault: Id) -> Result<()>;
    /// Create only this operation's destination; refuse unknown existing data.
    fn create(&mut self, record: &Record, key: &SecretKey) -> Result<()>;
    /// Verify mount identity and capabilities before returning an absolute path.
    fn open(&mut self, record: &Record, key: &SecretKey) -> Result<String>;
    /// Called only after browser consumers are drained. Busy/error is retryable.
    /// Return success only after flush, unmount, withdrawal proof and durable receipt.
    fn seal(&mut self, record: &Record) -> Result<()>;
    /// Reconcile a crashed owner, preserve data and verify a sealed backend.
    /// An old journal or dead PID alone is never permission to delete a path.
    fn recover(&mut self, record: &Record, key: &SecretKey) -> Result<()>;
    /// Copy into an isolated destination, verify all contents and flush it.
    /// Leave the source and current active storage usable, including on failure.
    fn prepare_migration(&mut self, _record: &Record, _key: &SecretKey) -> Result<()> {
        Err(Error::Unavailable)
    }
    /// Select the verified destination after publication intent is durable.
    fn activate_migration(&mut self, _record: &Record, _key: &SecretKey) -> Result<()> {
        Err(Error::Unavailable)
    }
    /// Explicit optional cleanup, after rechecking identities and destination health.
    fn retire_migration_source(&mut self, _record: &Record, _key: &SecretKey) -> Result<()> {
        Err(Error::Unavailable)
    }
}

/// OS credential storage and authentication belong together. `load` must enforce
/// the enrollment's user-presence policy. Cancellation/unavailability is an error,
/// never a substitute key. IDs are opaque, unique, and must not overwrite entries.
pub trait KeyStore {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> Result<()>;
    fn load(&mut self, id: Id) -> Result<SecretKey>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    RecoveryRequired = 0,
    Locked = 1,
    Unlocked = 2,
    Sealing = 3,
}

/// Enrollment is inert until the exported recovery kit is read back and confirmed.
/// Confirmation proves a round trip, not that the caller stored it off-device.
pub struct PreparedVault {
    envelope: Envelope,
    root: SecretKey,
    confirmed: bool,
}
impl PreparedVault {
    pub fn new(password: &str) -> Result<Self> {
        let id = Id::random()?;
        let root = SecretKey::generate()?;
        let envelope = Envelope::new(id, 1, password, &root, Kdf::default())?;
        Ok(Self {
            envelope,
            root,
            confirmed: false,
        })
    }
    pub fn vault_id(&self) -> Id {
        self.envelope.vault_id()
    }
    pub fn recovery_kit(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(RecoveryKit {
            id: self.vault_id(),
            root: SecretKey::from_bytes(self.root.expose())?,
        }
        .export())
    }
    pub fn confirm_recovery(&mut self, saved: &[u8]) -> Result<()> {
        let imported = RecoveryKit::import(saved, self.vault_id())?;
        if !imported.root.same(&self.root) {
            return Err(Error::RecoveryConfirmation);
        }
        self.confirmed = true;
        Ok(())
    }
    pub fn create<J: Journal, B: Backend>(
        self,
        mut journal: J,
        mut backend: B,
    ) -> Result<Vault<J, B>> {
        if !self.confirmed {
            return Err(Error::RecoveryConfirmation);
        }
        backend.acquire(self.vault_id())?;
        let mut record = Record {
            version: 1,
            sequence: 1,
            envelope: self.envelope.encode()?,
            stage: Stage::Creating,
            operation: Id::random()?,
            migration: None,
            mac: [0; 32],
        };
        record.sign(&self.root)?;
        let bytes = record.encode()?;
        journal.compare_and_swap(None, &bytes)?;
        if journal.load()?.as_deref() != Some(&bytes) {
            return Err(Error::Conflict);
        }
        let key = self
            .root
            .derive(self.vault_id(), b"aven-crypto/backend-key/v1")?;
        backend.create(&record, &key)?;
        backend.seal(&record)?;
        let mut vault = Vault {
            journal,
            backend,
            record,
            bytes,
            root: None,
            status: Status::RecoveryRequired,
            mount: None,
        };
        vault.set_stage(Stage::Locked, &self.root)?;
        vault.status = Status::Locked;
        Ok(vault)
    }
}

/// Synchronous, single-owner coordinator. Run on a worker queue; do not reenter.
/// Drop clears owned key material but cannot promise a flushed/unmounted backend.
/// Always complete `begin_lock` + `finish_lock` during an orderly shutdown.
pub struct Vault<J: Journal, B: Backend> {
    journal: J,
    backend: B,
    record: Record,
    bytes: Vec<u8>,
    root: Option<SecretKey>,
    status: Status,
    mount: Option<String>,
}
impl<J: Journal, B: Backend> Vault<J, B> {
    pub fn load(expected_id: Id, mut journal: J, mut backend: B) -> Result<Self> {
        let bytes = journal.load()?.ok_or(Error::InvalidFormat)?;
        let record = Record::decode(&bytes)?;
        if record.envelope()?.vault_id() != expected_id {
            return Err(Error::Identity);
        }
        backend.acquire(expected_id)?;
        Ok(Self {
            journal,
            backend,
            record,
            bytes,
            root: None,
            status: Status::RecoveryRequired,
            mount: None,
        })
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn record(&self) -> &Record {
        &self.record
    }
    pub fn mount_path(&self) -> Option<&str> {
        if self.status == Status::Unlocked {
            self.mount.as_deref()
        } else {
            None
        }
    }
    pub fn envelope(&self) -> Result<Envelope> {
        self.record.envelope()
    }

    /// Reload after an ambiguous commit. Never silently try older credentials.
    /// The caller must first drain any browser consumers of a previous mount.
    pub fn recover(&mut self, password: &str) -> Result<()> {
        let (record, bytes) = self.reload()?;
        let root = record.envelope()?.open_password(password)?;
        self.reconcile(record, bytes, root)
    }

    pub fn recover_device(&mut self, store: &mut impl KeyStore) -> Result<()> {
        let (record, bytes) = self.reload()?;
        let envelope = record.envelope()?;
        let key = store.load(envelope.device_id().ok_or(Error::Unavailable)?)?;
        let root = envelope.open_device(&key)?;
        self.reconcile(record, bytes, root)
    }

    /// Recover a valid pending operation with an offline kit, preserving its
    /// authenticated intent while installing a new password. No old password needed.
    pub fn recover_with_kit(&mut self, kit: &RecoveryKit, new_password: &str) -> Result<()> {
        let (record, bytes) = self.reload()?;
        let envelope = record.envelope()?;
        if envelope.vault_id() != kit.vault_id() {
            return Err(Error::Identity);
        }
        envelope.verify(&kit.root)?;
        record.verify(&kit.root)?;
        let mut next = record.clone();
        next.envelope = envelope
            .change_password(&kit.root, new_password)?
            .encode()?;
        self.record = record;
        self.bytes = bytes;
        self.persist(next, &kit.root)?;
        let root = SecretKey::from_bytes(kit.root.expose())?;
        self.reconcile(self.record.clone(), self.bytes.clone(), root)
    }

    fn reload(&mut self) -> Result<(Record, Vec<u8>)> {
        self.status = Status::RecoveryRequired;
        self.mount = None;
        let expected_id = self.record.envelope()?.vault_id();
        let bytes = self.journal.load()?.ok_or(Error::InvalidFormat)?;
        let record = Record::decode(&bytes)?;
        if record.envelope()?.vault_id() != expected_id {
            return Err(Error::Identity);
        }
        Ok((record, bytes))
    }

    /// Restore damaged/missing metadata using an offline kit. The backend must
    /// verify the key against its own persistent vault identity before publication.
    /// Existing journal bytes are kept as the transactional predecessor.
    pub fn restore(
        kit: &RecoveryKit,
        password: &str,
        mut journal: J,
        mut backend: B,
    ) -> Result<Self> {
        backend.acquire(kit.vault_id())?;
        let old = journal.load()?;
        // Do not erase a pending migration or future format under a recovery reset.
        let (sequence, generation) = if let Some(bytes) = &old {
            match Record::decode(bytes) {
                Ok(record) => {
                    let envelope = record.envelope()?;
                    if envelope.vault_id() != kit.vault_id() {
                        return Err(Error::Identity);
                    }
                    if record.migration.is_some() || record.stage == Stage::Creating {
                        return Err(Error::State);
                    }
                    (
                        record.sequence.checked_add(1).ok_or(Error::Exhausted)?,
                        envelope
                            .generation()
                            .checked_add(1)
                            .ok_or(Error::Exhausted)?,
                    )
                }
                Err(Error::UnsupportedVersion) => return Err(Error::UnsupportedVersion),
                Err(_) => (1, 1),
            }
        } else {
            (1, 1)
        };
        let mut record = Record {
            version: 1,
            sequence,
            envelope: kit.rebuild_envelope(password, generation)?.encode()?,
            stage: Stage::Locked,
            operation: Id::random()?,
            migration: None,
            mac: [0; 32],
        };
        record.sign(&kit.root)?;
        let key = kit.backend_key()?;
        backend.recover(&record, &key)?;
        let bytes = record.encode()?;
        journal.compare_and_swap(old.as_deref(), &bytes)?;
        if journal.load()?.as_deref() != Some(&bytes) {
            return Err(Error::Conflict);
        }
        Ok(Self {
            journal,
            backend,
            record,
            bytes,
            root: None,
            status: Status::Locked,
            mount: None,
        })
    }

    fn reconcile(&mut self, record: Record, bytes: Vec<u8>, root: SecretKey) -> Result<()> {
        record.verify(&root)?;
        let id = record.envelope()?.vault_id();
        let key = root.derive(id, b"aven-crypto/backend-key/v1")?;
        self.record = record;
        self.bytes = bytes;
        if self.record.stage == Stage::Creating {
            self.backend.create(&self.record, &key)?;
        }
        self.backend.recover(&self.record, &key)?;
        if self.record.migration.as_ref().is_some_and(|m| m.committed) {
            self.backend.activate_migration(&self.record, &key)?;
        }
        self.set_stage(Stage::Locked, &root)?;
        self.root = None;
        self.status = Status::Locked;
        Ok(())
    }

    pub fn unlock(&mut self, password: &str) -> Result<&str> {
        self.require_locked()?;
        let root = self.record.envelope()?.open_password(password)?;
        self.open(root)
    }
    pub fn unlock_device(&mut self, store: &mut impl KeyStore) -> Result<&str> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let id = envelope.device_id().ok_or(Error::Unavailable)?;
        let key = store.load(id)?;
        self.open(envelope.open_device(&key)?)
    }
    fn open(&mut self, root: SecretKey) -> Result<&str> {
        let key = root.derive(
            self.record.envelope()?.vault_id(),
            b"aven-crypto/backend-key/v1",
        )?;
        self.record.verify(&root)?;
        self.status = Status::RecoveryRequired;
        self.set_stage(Stage::Opening, &root)?;
        let path = self.backend.open(&self.record, &key)?;
        if !std::path::Path::new(&path).is_absolute() || path.len() > 32_768 || path.contains('\0')
        {
            return Err(Error::InvalidFormat);
        }
        self.set_stage(Stage::Open, &root)?;
        self.root = Some(root);
        self.mount = Some(path);
        self.status = Status::Unlocked;
        self.mount.as_deref().ok_or(Error::State)
    }
    /// Revoke application access immediately, then ask Chromium to drain.
    /// Even a journal failure keeps access revoked; call recover after draining.
    pub fn begin_lock(&mut self) -> Result<()> {
        if self.status == Status::Locked {
            return Ok(());
        }
        if !matches!(self.status, Status::Unlocked | Status::Sealing) {
            return Err(Error::State);
        }
        self.mount = None;
        self.status = Status::RecoveryRequired;
        let root = self.root.take().ok_or(Error::State)?;
        let result = self.set_stage(Stage::Sealing, &root);
        self.root = Some(root);
        result?;
        self.status = Status::Sealing;
        Ok(())
    }
    /// Call only after the application has confirmed all consumers are closed.
    /// A failed seal retains Sealing and can be retried with the same operation.
    pub fn finish_lock(&mut self) -> Result<()> {
        if self.status == Status::Locked {
            return Ok(());
        }
        if self.status != Status::Sealing {
            return Err(Error::State);
        }
        self.backend.seal(&self.record)?;
        let root = self.root.take().ok_or(Error::State)?;
        self.set_stage(Stage::Locked, &root)?;
        self.root = None;
        self.status = Status::Locked;
        Ok(())
    }
    pub fn change_password(&mut self, old_password: &str, new_password: &str) -> Result<()> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let root = envelope.open_password(old_password)?;
        let replacement = envelope.change_password(&root, new_password)?;
        self.replace_envelope(replacement, &root)
    }
    pub fn enroll_device(&mut self, password: &str, store: &mut impl KeyStore) -> Result<Id> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let root = envelope.open_password(password)?;
        self.record.verify(&root)?;
        let id = Id::random()?;
        let key = SecretKey::generate()?;
        store.store_new(id, &key)?;
        let readback = store.load(id)?;
        if !key.same(&readback) {
            return Err(Error::Authentication);
        }
        self.replace_envelope(envelope.add_device(&root, id, &key)?, &root)?;
        // Old device entries are not deleted here: commit ambiguity must not lose keys.
        Ok(id)
    }
    pub fn disable_device(&mut self, password: &str) -> Result<()> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let root = envelope.open_password(password)?;
        self.replace_envelope(envelope.remove_device(&root)?, &root)
    }
    /// Resume using the recorded source after a failed attempt. Changing the
    /// source while a migration is pending is refused.
    pub fn migrate(&mut self, password: &str, source: Id) -> Result<()> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let root = envelope.open_password(password)?;
        self.record.verify(&root)?;
        let key = root.derive(envelope.vault_id(), b"aven-crypto/backend-key/v1")?;
        if let Some(migration) = &self.record.migration {
            if migration.source != source {
                return Err(Error::Conflict);
            }
        } else {
            let mut next = self.record.clone();
            next.migration = Some(Migration {
                operation: Id::random()?,
                source,
                committed: false,
            });
            self.persist(next, &root)?;
        }
        self.status = Status::RecoveryRequired;
        if !self
            .record
            .migration
            .as_ref()
            .ok_or(Error::State)?
            .committed
        {
            self.backend.prepare_migration(&self.record, &key)?;
            let mut next = self.record.clone();
            next.migration.as_mut().ok_or(Error::State)?.committed = true;
            self.persist(next, &root)?;
        }
        self.backend.activate_migration(&self.record, &key)?;
        self.status = Status::Locked;
        Ok(())
    }
    /// Optional, explicit source retirement. Failure does not block vault access.
    pub fn retire_migration_source(&mut self, password: &str) -> Result<()> {
        self.require_locked()?;
        if !self.record.migration.as_ref().is_some_and(|m| m.committed) {
            return Err(Error::State);
        }
        let envelope = self.record.envelope()?;
        let root = envelope.open_password(password)?;
        self.record.verify(&root)?;
        let key = root.derive(envelope.vault_id(), b"aven-crypto/backend-key/v1")?;
        self.backend.retire_migration_source(&self.record, &key)?;
        let mut next = self.record.clone();
        next.migration = None;
        self.persist(next, &root)
    }
    fn require_locked(&self) -> Result<()> {
        if self.status == Status::Locked {
            Ok(())
        } else {
            Err(Error::State)
        }
    }
    fn replace_envelope(&mut self, envelope: Envelope, root: &SecretKey) -> Result<()> {
        let mut next = self.record.clone();
        next.envelope = envelope.encode()?;
        self.persist(next, root)
    }
    fn set_stage(&mut self, stage: Stage, root: &SecretKey) -> Result<()> {
        let mut next = self.record.clone();
        if stage == Stage::Opening || (stage == Stage::Sealing && next.stage != Stage::Sealing) {
            next.operation = Id::random()?;
        }
        next.stage = stage;
        self.persist(next, root)
    }
    fn persist(&mut self, mut next: Record, root: &SecretKey) -> Result<()> {
        next.sequence = self
            .record
            .sequence
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        self.record.verify(root)?;
        next.sign(root)?;
        let bytes = next.encode()?;
        let result = self
            .journal
            .compare_and_swap(Some(&self.bytes), &bytes)
            .and_then(|()| {
                if self.journal.load()?.as_deref() == Some(&bytes) {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                }
            });
        if let Err(error) = result {
            self.status = Status::RecoveryRequired;
            self.mount = None;
            return Err(error);
        }
        self.record = next;
        self.bytes = bytes;
        Ok(())
    }
}
