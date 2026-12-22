use crate::journal::Migration;
use crate::{Envelope, Error, Id, Journal, Kdf, Record, RecoveryKit, Result, SecretKey, Stage};
use crate::{
    HardwareCredential, HardwareKeyStore, HardwareOptions, RetryJournal, UnlockAvailability,
};
use zeroize::Zeroizing;

pub(crate) enum PortableAction<'a> {
    Recover,
    Open,
    Change(&'a str),
    Authenticate,
}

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
    /// Called only after application consumers are drained. Busy/error is retryable.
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
        Self::for_password(Id::random()?, password)
    }
    pub(crate) fn for_password(id: Id, password: &str) -> Result<Self> {
        let root = SecretKey::generate()?;
        let envelope = Envelope::new(id, 1, password, &root, Kdf::default())?;
        Ok(Self {
            envelope,
            root,
            confirmed: false,
        })
    }
    /// Explicit application passcode policy. The default constructor stays strong.
    pub fn for_application(id: Id, password: &str) -> Result<Self> {
        let root = SecretKey::generate()?;
        let envelope = Envelope::new_application(id, password, &root)?;
        Ok(Self {
            envelope,
            root,
            confirmed: false,
        })
    }
    /// Device-only custody still requires a confirmed independent recovery kit.
    /// Orphan OS entries are preserved after failed enrollment, never overwritten.
    pub fn for_device(id: Id, store: &mut impl KeyStore) -> Result<Self> {
        let root = SecretKey::generate()?;
        let slot = Id::random()?;
        let key = SecretKey::generate()?;
        store.store_new(slot, &key)?;
        if !store.load(slot)?.same(&key) {
            return Err(Error::Authentication);
        }
        let envelope = Envelope::new_device(id, &root, slot, &key)?;
        Ok(Self {
            envelope,
            root,
            confirmed: false,
        })
    }
    pub fn for_hardware(
        id: Id,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<Self> {
        let root = SecretKey::generate()?;
        let envelope = Envelope::new_hardware(id, 1, &root, options, password, store, retries)?;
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

    /// UI hint only; authorization still happens in the selected unlock operation.
    /// `now` is Unix seconds from the host's clock, never a value entered in the UI.
    pub fn unlock_availability(
        &self,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<UnlockAvailability> {
        let envelope = self.envelope()?;
        let hardware = envelope.hardware()?;
        crate::retry::availability(retries, hardware.epoch, hardware.options, now)
    }
    pub fn unlock_hardware(
        &mut self,
        credential: HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<&str> {
        self.require_locked()?;
        let root = hardware_root(&self.record, &credential, store, retries, now, None)?;
        self.open(root)
    }
    /// Authenticate once across restart reconciliation and opening. The caller
    /// must have drained consumers of a previous mount before calling this.
    pub fn recover_and_unlock_hardware(
        &mut self,
        credential: HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<&str> {
        if self.status == Status::Locked {
            return self.unlock_hardware(credential, store, retries, now);
        }
        if self.status != Status::RecoveryRequired {
            return Err(Error::State);
        }
        let (record, bytes) = self.reload()?;
        let root = hardware_root(&record, &credential, store, retries, now, None)?;
        self.reconcile(record, bytes, SecretKey::from_bytes(root.expose())?)?;
        self.open(root)
    }
    pub fn recover_hardware(
        &mut self,
        credential: HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<()> {
        let (record, bytes) = self.reload()?;
        let root = hardware_root(&record, &credential, store, retries, now, None)?;
        self.reconcile(record, bytes, root)
    }
    pub fn authenticate_hardware(
        &self,
        credential: HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<()> {
        if self.status != Status::Unlocked {
            return Err(Error::State);
        }
        hardware_root(
            &self.record,
            &credential,
            store,
            retries,
            now,
            Some(self.root.as_ref().ok_or(Error::State)?),
        )
        .map(|_| ())
    }
    /// Upgrade an existing password vault. Old copied envelopes remain guessable;
    /// revoking those requires migrating the data to a new root key.
    pub fn bind_hardware(
        &mut self,
        current_password: &str,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<()> {
        self.require_locked()?;
        let envelope = self.envelope()?;
        let root = envelope.open_password(current_password)?;
        self.record.verify(&root)?;
        self.install_hardware(&root, options, password, store, retries)
    }
    pub fn change_hardware_authentication(
        &mut self,
        credential: HardwareCredential<'_>,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<()> {
        self.require_locked()?;
        let root = hardware_root(&self.record, &credential, store, retries, now, None)?;
        self.install_hardware(&root, options, password, store, retries)
    }
    fn install_hardware(
        &mut self,
        root: &SecretKey,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<()> {
        let envelope = self.envelope()?;
        let generation = envelope
            .generation()
            .checked_add(1)
            .ok_or(Error::Exhausted)?;
        let next = Envelope::new_hardware(
            envelope.vault_id(),
            generation,
            root,
            options,
            password,
            store,
            retries,
        )?;
        self.replace_envelope(next, root)
    }
    /// Kit authorization can replace lost hardware and missing retry records. It
    /// preserves authenticated pending work and never deletes old hardware slots.
    pub fn recover_hardware_with_kit(
        &mut self,
        kit: &RecoveryKit,
        options: HardwareOptions,
        password: Option<&str>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<()> {
        let (record, bytes) = self.reload()?;
        let envelope = record.envelope()?;
        if envelope.vault_id() != kit.vault_id() {
            return Err(Error::Identity);
        }
        envelope.verify(&kit.root)?;
        record.verify(&kit.root)?;
        self.record = record;
        self.bytes = bytes;
        self.install_hardware(&kit.root, options, password, store, retries)?;
        self.reconcile(
            self.record.clone(),
            self.bytes.clone(),
            SecretKey::from_bytes(kit.root.expose())?,
        )
    }

    /// Reload after an ambiguous commit. Never silently try older credentials.
    // Complete both retry writes before mounting, opening or changing the
    // password. Only credential and record verification belong in attempt().
    pub(crate) fn portable_password(
        &mut self,
        retries: &mut impl RetryJournal,
        options: HardwareOptions,
        now: u64,
        password: &str,
        action: PortableAction<'_>,
    ) -> Result<Option<&str>> {
        let refreshed = match action {
            PortableAction::Recover if self.status == Status::RecoveryRequired => {
                Some(self.reload()?)
            }
            PortableAction::Authenticate if self.status == Status::Unlocked => None,
            PortableAction::Open | PortableAction::Change(_) if self.status == Status::Locked => {
                None
            }
            _ => return Err(Error::State),
        };
        let record = refreshed.as_ref().map_or(&self.record, |(r, _)| r);
        let envelope = record.envelope()?;
        if !envelope.is_portable_password() {
            return Err(Error::Unavailable);
        }
        let root =
            crate::retry::attempt(retries, envelope.vault_id(), options, false, now, || {
                let root = envelope.open_password(password)?;
                record.verify(&root)?;
                Ok(root)
            })?;
        match action {
            PortableAction::Recover => {
                let (record, bytes) = refreshed.ok_or(Error::State)?;
                self.reconcile(record, bytes, root)?;
            }
            PortableAction::Open => return self.open(root).map(Some),
            PortableAction::Change(new) => {
                let next = envelope.change_password(&root, new)?;
                self.replace_envelope(next, &root)?;
            }
            PortableAction::Authenticate => self.check_authenticated_root(root)?,
        }
        Ok(None)
    }

    pub(crate) fn recover_portable(
        &mut self,
        retries: &mut impl RetryJournal,
        kit: &RecoveryKit,
        replacement: &str,
    ) -> Result<()> {
        if !matches!(self.status, Status::Locked | Status::RecoveryRequired) {
            return Err(Error::State);
        }
        let (record, bytes) = self.reload()?;
        let envelope = record.envelope()?;
        if !envelope.is_portable_password() {
            return Err(Error::Unavailable);
        }
        envelope.verify(&kit.root)?;
        record.verify(&kit.root)?;
        crate::envelope::validate_new_password(replacement)?;
        crate::retry::reset_after_recovery(retries, envelope.vault_id())?;
        self.apply_kit(record, bytes, kit, replacement, false)
    }

    /// The caller must first drain any application consumers of a previous mount.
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
        self.recover_kit(kit, new_password, false)
    }
    /// Explicit application policy, matching for_application enrollment. Removes device custody.
    pub fn recover_application_with_kit(
        &mut self,
        kit: &RecoveryKit,
        new_password: &str,
    ) -> Result<()> {
        self.recover_kit(kit, new_password, true)
    }
    fn recover_kit(
        &mut self,
        kit: &RecoveryKit,
        new_password: &str,
        application: bool,
    ) -> Result<()> {
        let (record, bytes) = self.reload()?;
        self.apply_kit(record, bytes, kit, new_password, application)
    }
    fn apply_kit(
        &mut self,
        record: Record,
        bytes: Vec<u8>,
        kit: &RecoveryKit,
        new_password: &str,
        application: bool,
    ) -> Result<()> {
        let envelope = record.envelope()?;
        if envelope.vault_id() != kit.vault_id() {
            return Err(Error::Identity);
        }
        envelope.verify(&kit.root)?;
        record.verify(&kit.root)?;
        let mut next = record.clone();
        next.envelope = if application {
            envelope.replace_application_route(&kit.root, Some(new_password), None)?
        } else {
            envelope.change_password(&kit.root, new_password)?
        }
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
    pub fn restore(kit: &RecoveryKit, password: &str, journal: J, backend: B) -> Result<Self> {
        Self::restore_policy(kit, password, journal, backend, false)
    }
    pub fn restore_application(
        kit: &RecoveryKit,
        password: &str,
        journal: J,
        backend: B,
    ) -> Result<Self> {
        Self::restore_policy(kit, password, journal, backend, true)
    }
    fn restore_policy(
        kit: &RecoveryKit,
        password: &str,
        journal: J,
        backend: B,
        application: bool,
    ) -> Result<Self> {
        Self::restore_envelope(kit, journal, backend, false, |generation| {
            if application {
                Envelope::new_application(kit.vault_id(), password, &kit.root)?
                    .application_generation(generation, &kit.root)
            } else {
                kit.rebuild_envelope(password, generation)
            }
        })
    }
    pub fn restore_hardware(
        kit: &RecoveryKit,
        options: HardwareOptions,
        password: Option<&str>,
        journal: J,
        backend: B,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
    ) -> Result<Self> {
        Self::restore_envelope(kit, journal, backend, true, |generation| {
            Envelope::new_hardware(
                kit.vault_id(),
                generation,
                &kit.root,
                options,
                password,
                store,
                retries,
            )
        })
    }
    fn restore_envelope(
        kit: &RecoveryKit,
        mut journal: J,
        mut backend: B,
        device_bound: bool,
        make: impl FnOnce(u64) -> Result<Envelope>,
    ) -> Result<Self> {
        backend.acquire(kit.vault_id())?;
        let old = journal.load()?;
        // Do not erase a pending migration or future format under a recovery reset.
        let (sequence, generation) = if let Some(bytes) = &old {
            // Oversized metadata may belong to a future format; never classify it as repairable damage.
            if bytes.len() > Record::MAX_SIZE {
                return Err(Error::InvalidFormat);
            }
            if serde_json::from_slice::<serde_json::Value>(bytes)
                .ok()
                .and_then(|value| {
                    value
                        .get("envelope")
                        .and_then(|e| e.as_array())
                        .map(Vec::len)
                })
                .is_some_and(|len| len > crate::envelope::MAX_ENVELOPE)
            {
                return Err(Error::InvalidFormat);
            }
            if !device_bound {
                let outer: serde_json::Value =
                    serde_json::from_slice(bytes).unwrap_or(serde_json::Value::Null);
                if let Some(encoded) = outer.get("envelope").and_then(|v| v.as_array()) {
                    let raw: Option<Vec<u8>> = encoded
                        .iter()
                        .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    if raw
                        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
                        .and_then(|v| v.get("version").and_then(|v| v.as_u64()))
                        == Some(3)
                    {
                        return Err(Error::Unavailable);
                    }
                }
            }
            match Record::decode(bytes) {
                Ok(record) => {
                    let envelope = record.envelope()?;
                    if envelope.vault_id() != kit.vault_id() {
                        return Err(Error::Identity);
                    }
                    if envelope.hardware_options().is_some() && !device_bound {
                        return Err(Error::Unavailable);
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
            envelope: make(generation)?.encode()?,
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
    /// Check a fresh credential for an already-open vault without changing its grant or storage.
    pub fn authenticate(&self, password: &str) -> Result<()> {
        if self.status != Status::Unlocked {
            return Err(Error::State);
        }
        self.check_authenticated_root(self.record.envelope()?.open_password(password)?)
    }
    pub fn authenticate_device(&self, store: &mut impl KeyStore) -> Result<()> {
        if self.status != Status::Unlocked {
            return Err(Error::State);
        }
        let envelope = self.record.envelope()?;
        let key = store.load(envelope.device_id().ok_or(Error::Unavailable)?)?;
        self.check_authenticated_root(envelope.open_device(&key)?)
    }
    fn check_authenticated_root(&self, root: SecretKey) -> Result<()> {
        self.record.verify(&root)?;
        if !root.same(self.root.as_ref().ok_or(Error::State)?) {
            return Err(Error::Authentication);
        }
        Ok(())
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
    /// Revoke application access immediately, then drain application consumers.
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
    /// Replace the authentication route without replacing the root or backend key.
    /// None denotes authenticated device custody, never an access-only biometric grant.
    pub fn change_application_authentication(
        &mut self,
        current: Option<&str>,
        replacement: Option<&str>,
        store: &mut impl KeyStore,
    ) -> Result<()> {
        self.require_locked()?;
        let envelope = self.record.envelope()?;
        let root = if let Some(password) = current {
            envelope.open_password(password)?
        } else {
            let key = store.load(envelope.device_id().ok_or(Error::Unavailable)?)?;
            envelope.open_device(&key)?
        };
        self.record.verify(&root)?;
        let updated = if let Some(password) = replacement {
            envelope.replace_application_route(&root, Some(password), None)?
        } else {
            let id = Id::random()?;
            let key = SecretKey::generate()?;
            store.store_new(id, &key)?;
            if !key.same(&store.load(id)?) {
                return Err(Error::Authentication);
            }
            envelope.replace_application_route(&root, None, Some((id, &key)))?
        };
        self.replace_envelope(updated, &root)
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
        let root = self.envelope()?.open_password(password)?;
        self.migrate_root(&root, source)
    }
    pub fn migrate_hardware(
        &mut self,
        credential: HardwareCredential<'_>,
        source: Id,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<()> {
        self.require_locked()?;
        let root = hardware_root(&self.record, &credential, store, retries, now, None)?;
        self.migrate_root(&root, source)
    }
    fn migrate_root(&mut self, root: &SecretKey, source: Id) -> Result<()> {
        self.record.verify(root)?;
        let key = root.derive(self.envelope()?.vault_id(), b"aven-crypto/backend-key/v1")?;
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
            self.persist(next, root)?;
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
            self.persist(next, root)?;
        }
        self.backend.activate_migration(&self.record, &key)?;
        self.status = Status::Locked;
        Ok(())
    }
    /// Optional cleanup after authentication and destination verification.
    pub fn retire_migration_source(&mut self, password: &str) -> Result<()> {
        self.require_locked()?;
        let root = self.envelope()?.open_password(password)?;
        self.retire_root(&root)
    }
    pub fn retire_migration_source_hardware(
        &mut self,
        credential: HardwareCredential<'_>,
        store: &mut impl HardwareKeyStore,
        retries: &mut impl RetryJournal,
        now: u64,
    ) -> Result<()> {
        self.require_locked()?;
        let root = hardware_root(&self.record, &credential, store, retries, now, None)?;
        self.retire_root(&root)
    }
    fn retire_root(&mut self, root: &SecretKey) -> Result<()> {
        if !self.record.migration.as_ref().is_some_and(|m| m.committed) {
            return Err(Error::State);
        }
        self.record.verify(root)?;
        let key = root.derive(self.envelope()?.vault_id(), b"aven-crypto/backend-key/v1")?;
        self.backend.retire_migration_source(&self.record, &key)?;
        let mut next = self.record.clone();
        next.migration = None;
        self.persist(next, root)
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

fn hardware_root(
    record: &Record,
    credential: &HardwareCredential<'_>,
    store: &mut impl HardwareKeyStore,
    retries: &mut impl RetryJournal,
    now: u64,
    session: Option<&SecretKey>,
) -> Result<SecretKey> {
    let envelope = record.envelope()?;
    let hardware = envelope.hardware()?;
    crate::retry::attempt(
        retries,
        hardware.epoch,
        hardware.options,
        credential.presence(),
        now,
        || {
            let root = envelope.open_hardware(credential, store)?;
            record.verify(&root)?;
            if session.is_some_and(|session| !session.same(&root)) {
                return Err(Error::Authentication);
            }
            Ok(root)
        },
    )
}
