mod support;
use aven_crypto::*;
use std::{cell::RefCell, collections::HashMap, rc::Rc};
use support::{FakeBackend, MemoryJournal, Storage};

#[derive(Default)]
struct Hardware {
    keys: HashMap<Id, (HardwareProtection, [u8; 32])>,
    failure: Option<u32>,
    loads: usize,
}
impl HardwareKeyStore for Hardware {
    fn capabilities(&mut self) -> Result<HardwareCapabilities> {
        Ok(HardwareCapabilities {
            device: true,
            biometric: true,
            user_presence: true,
        })
    }
    fn store_new(&mut self, id: Id, policy: HardwareProtection, key: &SecretKey) -> Result<()> {
        if self.keys.contains_key(&id) {
            return Err(Error::Conflict);
        }
        self.keys.insert(id, (policy, *key.expose()));
        Ok(())
    }
    fn load(&mut self, id: Id, policy: HardwareProtection) -> Result<SecretKey> {
        self.loads += 1;
        match self.failure {
            Some(12) => return Err(Error::Authentication),
            Some(4) => return Err(Error::Cancelled),
            Some(5) => return Err(Error::Unavailable),
            Some(22) => return Err(Error::HardwareLockout),
            _ => {}
        }
        let (stored_policy, key) = self.keys.get(&id).ok_or(Error::Unavailable)?;
        if *stored_policy != policy {
            return Err(Error::Authentication);
        }
        SecretKey::from_bytes(key)
    }
}
#[derive(Default)]
struct Retries {
    rows: HashMap<Id, Vec<u8>>,
    writes: usize,
    fail_at: usize,
    after: bool,
}
impl RetryJournal for Retries {
    fn read_retry(&mut self, epoch: Id) -> Result<Option<Vec<u8>>> {
        Ok(self.rows.get(&epoch).cloned())
    }
    fn cas_retry(&mut self, epoch: Id, expected: Option<&[u8]>, next: &[u8]) -> Result<()> {
        self.writes += 1;
        let fail = self.writes == self.fail_at;
        if fail && !self.after {
            return Err(Error::Adapter("cut".into()));
        }
        if self.rows.get(&epoch).map(Vec::as_slice) != expected {
            return Err(Error::Conflict);
        }
        self.rows.insert(epoch, next.to_vec());
        if fail {
            return Err(Error::Adapter("ambiguous".into()));
        }
        Ok(())
    }
}
fn options(mode: HardwareMode) -> HardwareOptions {
    HardwareOptions {
        mode,
        presence: HardwareProtection::Biometric,
        retries: RetryPolicy {
            maximum_delay_seconds: 8,
            ..RetryPolicy::default()
        },
    }
}
fn secret(mode: HardwareMode) -> Option<&'static str> {
    (mode != HardwareMode::PresenceOnly).then_some("123456")
}
fn credential(mode: HardwareMode) -> HardwareCredential<'static> {
    if let Some(p) = secret(mode) {
        HardwareCredential::Password(p)
    } else {
        HardwareCredential::Presence
    }
}
struct Fixture {
    id: Id,
    kit: Vec<u8>,
    hardware: Hardware,
    retries: Retries,
    journal: MemoryJournal,
    storage: Rc<RefCell<Storage>>,
}
type V = Vault<MemoryJournal, FakeBackend>;
impl Fixture {
    fn new(mode: HardwareMode) -> (Self, V) {
        let id = Id::random().unwrap();
        let mut hardware = Hardware::default();
        let mut retries = Retries::default();
        let mut prepared = PreparedVault::for_hardware(
            id,
            options(mode),
            secret(mode),
            &mut hardware,
            &mut retries,
        )
        .unwrap();
        let kit = prepared.recovery_kit().unwrap().to_vec();
        prepared.confirm_recovery(&kit).unwrap();
        let journal = MemoryJournal::default();
        let storage = Rc::new(RefCell::new(Storage::default()));
        let v = prepared
            .create(journal.clone(), FakeBackend::new(&storage))
            .unwrap();
        (
            Self {
                id,
                kit,
                hardware,
                retries,
                journal,
                storage,
            },
            v,
        )
    }
    fn load(&self) -> V {
        Vault::load(
            self.id,
            self.journal.clone(),
            FakeBackend::new(&self.storage),
        )
        .unwrap()
    }
    fn kit(&self) -> RecoveryKit {
        RecoveryKit::import(&self.kit, self.id).unwrap()
    }
}
const MODES: [HardwareMode; 3] = [
    HardwareMode::PresenceWithPassword,
    HardwareMode::PresenceOnly,
    HardwareMode::PasswordOnly,
];

#[test]
fn every_mode_requires_hardware_and_keeps_independent_kit_recovery() {
    for mode in MODES {
        let (mut f, mut v) = Fixture::new(mode);
        let key = f.storage.borrow().key;
        assert!(matches!(v.unlock("123456"), Err(Error::Unavailable)));
        let mut stolen_device = Hardware::default();
        assert!(matches!(
            v.unlock_hardware(credential(mode), &mut stolen_device, &mut f.retries, 100),
            Err(Error::Unavailable)
        ));
        assert!(!f.storage.borrow().mounted);
        v.unlock_hardware(credential(mode), &mut f.hardware, &mut f.retries, 100)
            .unwrap();
        v.begin_lock().unwrap();
        v.finish_lock().unwrap();
        v.recover_hardware_with_kit(
            &f.kit(),
            options(mode),
            secret(mode),
            &mut stolen_device,
            &mut f.retries,
        )
        .unwrap();
        v.unlock_hardware(credential(mode), &mut stolen_device, &mut f.retries, 101)
            .unwrap();
        assert_eq!(f.storage.borrow().key, key);
    }
}
#[test]
fn presence_failures_require_password_and_cooldowns_survive_reload() {
    let (mut f, mut v) = Fixture::new(HardwareMode::PresenceWithPassword);
    f.hardware.failure = Some(12);
    for now in [100, 101, 103] {
        assert!(matches!(
            v.unlock_hardware(
                HardwareCredential::Presence,
                &mut f.hardware,
                &mut f.retries,
                now
            ),
            Err(Error::Authentication)
        ));
        assert!(
            v.unlock_availability(&mut f.retries, now)
                .unwrap()
                .presence_retry_after_seconds
                > 0
        );
    }
    assert!(
        v.unlock_availability(&mut f.retries, 103)
            .unwrap()
            .fallback_required
    );
    let calls = f.hardware.loads;
    assert!(matches!(
        v.unlock_hardware(
            HardwareCredential::Presence,
            &mut f.hardware,
            &mut f.retries,
            999
        ),
        Err(Error::FallbackRequired)
    ));
    assert_eq!(calls, f.hardware.loads);
    drop(v);
    let mut v = f.load();
    assert!(
        v.unlock_availability(&mut f.retries, 103)
            .unwrap()
            .fallback_required
    );
    f.hardware.failure = None;
    assert!(matches!(
        v.recover_hardware(
            HardwareCredential::Password("654321"),
            &mut f.hardware,
            &mut f.retries,
            103
        ),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        v.recover_hardware(
            HardwareCredential::Password("123456"),
            &mut f.hardware,
            &mut f.retries,
            103
        ),
        Err(Error::RateLimited { .. })
    ));
    v.recover_hardware(
        HardwareCredential::Password("123456"),
        &mut f.hardware,
        &mut f.retries,
        104,
    )
    .unwrap();
    assert!(
        !v.unlock_availability(&mut f.retries, 104)
            .unwrap()
            .fallback_required
    );
}
#[test]
fn cancelled_or_missing_hardware_does_not_consume_attempts_but_os_lockout_requires_fallback() {
    let (mut f, mut v) = Fixture::new(HardwareMode::PresenceWithPassword);
    for code in [4, 5] {
        f.hardware.failure = Some(code);
        for _ in 0..5 {
            assert!(v
                .unlock_hardware(
                    HardwareCredential::Presence,
                    &mut f.hardware,
                    &mut f.retries,
                    100
                )
                .is_err());
        }
        let state = v.unlock_availability(&mut f.retries, 100).unwrap();
        assert!(!state.fallback_required);
        assert_eq!(state.presence_retry_after_seconds, 0);
    }
    f.hardware.failure = Some(22);
    assert!(matches!(
        v.unlock_hardware(
            HardwareCredential::Presence,
            &mut f.hardware,
            &mut f.retries,
            100
        ),
        Err(Error::HardwareLockout)
    ));
    assert!(
        v.unlock_availability(&mut f.retries, 100)
            .unwrap()
            .fallback_required
    );
}
#[test]
fn presence_only_never_enters_an_impossible_password_fallback() {
    let (mut f, mut v) = Fixture::new(HardwareMode::PresenceOnly);
    f.hardware.failure = Some(12);
    for now in [100, 110, 120, 130, 140] {
        assert!(v
            .unlock_hardware(
                HardwareCredential::Presence,
                &mut f.hardware,
                &mut f.retries,
                now
            )
            .is_err());
        let state = v.unlock_availability(&mut f.retries, now).unwrap();
        assert!(!state.fallback_required);
        assert!(!state.password_enabled);
        assert!(state.presence_retry_after_seconds <= 8);
    }
    f.hardware.failure = None;
    v.unlock_hardware(
        HardwareCredential::Presence,
        &mut f.hardware,
        &mut f.retries,
        150,
    )
    .unwrap();
}
#[test]
fn retry_commit_cuts_never_grant_access_and_are_retryable() {
    for after in [false, true] {
        for offset in 1..=2 {
            let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
            f.retries.fail_at = f.retries.writes + offset;
            f.retries.after = after;
            assert!(v
                .unlock_hardware(
                    HardwareCredential::Password("123456"),
                    &mut f.hardware,
                    &mut f.retries,
                    100
                )
                .is_err());
            assert!(v.mount_path().is_none());
            assert!(!f.storage.borrow().mounted);
            f.retries.fail_at = 0;
            drop(v);
            let mut v = f.load();
            v.recover_hardware(
                HardwareCredential::Password("123456"),
                &mut f.hardware,
                &mut f.retries,
                200,
            )
            .unwrap();
            v.unlock_hardware(
                HardwareCredential::Password("123456"),
                &mut f.hardware,
                &mut f.retries,
                200,
            )
            .unwrap();
        }
    }
}
#[test]
fn clock_rollback_rebases_a_bounded_wait_without_permanent_lockout() {
    let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
    assert!(v
        .unlock_hardware(
            HardwareCredential::Password("654321"),
            &mut f.hardware,
            &mut f.retries,
            1000
        )
        .is_err());
    assert_eq!(
        v.unlock_availability(&mut f.retries, 1)
            .unwrap()
            .password_retry_after_seconds,
        1
    );
    assert_eq!(
        v.unlock_availability(&mut f.retries, 2)
            .unwrap()
            .password_retry_after_seconds,
        0
    );
    v.unlock_hardware(
        HardwareCredential::Password("123456"),
        &mut f.hardware,
        &mut f.retries,
        2,
    )
    .unwrap();
}
#[test]
fn damaged_retry_state_requires_kit_and_device_loss_is_recoverable() {
    for missing in [false, true] {
        let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
        if missing {
            f.retries.rows.clear();
        } else {
            for value in f.retries.rows.values_mut() {
                *value = b"damaged".to_vec();
            }
        }
        assert!(v
            .unlock_hardware(
                HardwareCredential::Password("123456"),
                &mut f.hardware,
                &mut f.retries,
                100
            )
            .is_err());
        f.hardware.keys.clear();
        v.recover_hardware_with_kit(
            &f.kit(),
            options(HardwareMode::PresenceOnly),
            None,
            &mut f.hardware,
            &mut f.retries,
        )
        .unwrap();
        v.unlock_hardware(
            HardwareCredential::Presence,
            &mut f.hardware,
            &mut f.retries,
            101,
        )
        .unwrap();
    }
}
#[test]
fn changes_between_all_modes_preserve_backend_key_and_recovery_kit() {
    for old in MODES {
        for new in MODES {
            let (mut f, mut v) = Fixture::new(old);
            let original = f.storage.borrow().key;
            let slots = f.hardware.keys.len();
            v.change_hardware_authentication(
                credential(old),
                options(new),
                secret(new),
                &mut f.hardware,
                &mut f.retries,
                100,
            )
            .unwrap();
            assert_eq!(f.storage.borrow().key, original);
            assert!(f.hardware.keys.len() > slots);
            v.unlock_hardware(credential(new), &mut f.hardware, &mut f.retries, 101)
                .unwrap();
            assert!(v
                .authenticate_hardware(
                    HardwareCredential::Password("654321"),
                    &mut f.hardware,
                    &mut f.retries,
                    102
                )
                .is_err());
            assert!(v.mount_path().is_some());
            v.begin_lock().unwrap();
            v.finish_lock().unwrap();
            v.recover_hardware_with_kit(
                &f.kit(),
                options(old),
                secret(old),
                &mut f.hardware,
                &mut f.retries,
            )
            .unwrap();
        }
    }
}
#[test]
fn credential_and_lifecycle_commit_cuts_preserve_a_recovery_route() {
    for after in [false, true] {
        for offset in 1..=4 {
            let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
            {
                let mut disk = f.journal.0.borrow_mut();
                disk.fail_at = Some(disk.writes + offset);
                disk.fail_after_commit = after;
            }
            let result = v
                .unlock_hardware(
                    HardwareCredential::Password("123456"),
                    &mut f.hardware,
                    &mut f.retries,
                    100,
                )
                .map(|_| ())
                .and_then(|()| v.begin_lock())
                .and_then(|()| v.finish_lock());
            assert!(result.is_err());
            f.journal.0.borrow_mut().fail_at = None;
            drop(v);
            let mut v = f.load();
            v.recover_hardware_with_kit(
                &f.kit(),
                options(HardwareMode::PasswordOnly),
                Some("654321"),
                &mut f.hardware,
                &mut f.retries,
            )
            .unwrap();
            v.unlock_hardware(
                HardwareCredential::Password("654321"),
                &mut f.hardware,
                &mut f.retries,
                200,
            )
            .unwrap();
        }
    }
    for after in [false, true] {
        let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
        {
            let mut disk = f.journal.0.borrow_mut();
            disk.fail_at = Some(disk.writes + 1);
            disk.fail_after_commit = after;
        }
        assert!(v
            .change_hardware_authentication(
                HardwareCredential::Password("123456"),
                options(HardwareMode::PresenceOnly),
                None,
                &mut f.hardware,
                &mut f.retries,
                100
            )
            .is_err());
        f.journal.0.borrow_mut().fail_at = None;
        drop(v);
        let mut v = f.load();
        let route = if after {
            HardwareCredential::Presence
        } else {
            HardwareCredential::Password("123456")
        };
        v.recover_hardware(route, &mut f.hardware, &mut f.retries, 200)
            .unwrap();
    }
}
#[test]
fn kit_restores_lost_metadata_on_new_hardware_without_downgrading_existing_formats() {
    let (mut f, v) = Fixture::new(HardwareMode::PasswordOnly);
    drop(v);
    assert!(matches!(
        Vault::restore(
            &f.kit(),
            "a long new password",
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        ),
        Err(Error::Unavailable)
    ));
    f.journal.0.borrow_mut().current = Some(b"destroyed metadata".to_vec());
    f.hardware.keys.clear();
    let mut v = Vault::restore_hardware(
        &f.kit(),
        options(HardwareMode::PasswordOnly),
        Some("654321"),
        f.journal.clone(),
        FakeBackend::new(&f.storage),
        &mut f.hardware,
        &mut f.retries,
    )
    .unwrap();
    v.unlock_hardware(
        HardwareCredential::Password("654321"),
        &mut f.hardware,
        &mut f.retries,
        100,
    )
    .unwrap();
}
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_retry_state_survives_close_and_missing_state_does_not_reset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let mut retries = SqliteJournal::open(&path).unwrap();
    let mut hardware = Hardware::default();
    let id = Id::random().unwrap();
    let mut prepared = PreparedVault::for_hardware(
        id,
        options(HardwareMode::PasswordOnly),
        Some("123456"),
        &mut hardware,
        &mut retries,
    )
    .unwrap();
    let kit = prepared.recovery_kit().unwrap();
    prepared.confirm_recovery(&kit).unwrap();
    let storage = Rc::new(RefCell::new(Storage::default()));
    let mut v = prepared
        .create(MemoryJournal::default(), FakeBackend::new(&storage))
        .unwrap();
    assert!(v
        .unlock_hardware(
            HardwareCredential::Password("654321"),
            &mut hardware,
            &mut retries,
            100
        )
        .is_err());
    drop(retries);
    let mut retries = SqliteJournal::open(&path).unwrap();
    assert_eq!(
        v.unlock_availability(&mut retries, 100)
            .unwrap()
            .password_retry_after_seconds,
        1
    );
    v.unlock_hardware(
        HardwareCredential::Password("123456"),
        &mut hardware,
        &mut retries,
        101,
    )
    .unwrap();
}

#[test]
fn restart_unlock_uses_one_hardware_authentication_and_legacy_kit_resets_cannot_downgrade() {
    let (mut f, mut v) = Fixture::new(HardwareMode::PresenceOnly);
    assert!(matches!(
        v.recover_with_kit(&f.kit(), "a long new password"),
        Err(Error::Unavailable)
    ));
    assert!(matches!(
        v.recover_application_with_kit(&f.kit(), "123456"),
        Err(Error::Unavailable)
    ));
    drop(v);
    let mut v = f.load();
    let before = f.hardware.loads;
    v.recover_and_unlock_hardware(
        HardwareCredential::Presence,
        &mut f.hardware,
        &mut f.retries,
        100,
    )
    .unwrap();
    assert_eq!(f.hardware.loads, before + 1);
    v.begin_lock().unwrap();
    v.finish_lock().unwrap();
    drop(v);
    let mut outer: serde_json::Value =
        serde_json::from_slice(f.journal.0.borrow().current.as_ref().unwrap()).unwrap();
    let bytes: Vec<u8> = serde_json::from_value(outer["envelope"].clone()).unwrap();
    let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    envelope["hardware"] = serde_json::Value::Null;
    outer["envelope"] = serde_json::to_value(serde_json::to_vec(&envelope).unwrap()).unwrap();
    f.journal.0.borrow_mut().current = Some(serde_json::to_vec(&outer).unwrap());
    assert!(matches!(
        Vault::restore_application(
            &f.kit(),
            "123456",
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        ),
        Err(Error::Unavailable)
    ));
}
#[test]
fn hardware_kit_rebinding_preserves_pending_migration_intent() {
    for failure in ["copy", "activate"] {
        let (mut f, mut v) = Fixture::new(HardwareMode::PasswordOnly);
        f.storage.borrow_mut().source_exists = true;
        f.storage.borrow_mut().fail = Some(failure);
        let source = Id::random().unwrap();
        assert!(v
            .migrate_hardware(
                HardwareCredential::Password("123456"),
                source,
                &mut f.hardware,
                &mut f.retries,
                100
            )
            .is_err());
        assert!(f.storage.borrow().source_exists);
        f.storage.borrow_mut().fail = None;
        v.recover_hardware_with_kit(
            &f.kit(),
            options(HardwareMode::PresenceOnly),
            None,
            &mut f.hardware,
            &mut f.retries,
        )
        .unwrap();
        assert_eq!(v.record().migration().unwrap().source, source);
        v.migrate_hardware(
            HardwareCredential::Presence,
            source,
            &mut f.hardware,
            &mut f.retries,
            101,
        )
        .unwrap();
        assert!(f.storage.borrow().source_exists);
        v.retire_migration_source_hardware(
            HardwareCredential::Presence,
            &mut f.hardware,
            &mut f.retries,
            102,
        )
        .unwrap();
        assert!(!f.storage.borrow().source_exists);
    }
}
#[test]
fn v3_policy_and_routes_cannot_be_tampered_or_downgraded() {
    for field in ["mode", "presence", "password", "epoch", "kdf", "version"] {
        let (mut f, v) = Fixture::new(HardwareMode::PresenceWithPassword);
        drop(v);
        let mut outer: serde_json::Value =
            serde_json::from_slice(f.journal.0.borrow().current.as_ref().unwrap()).unwrap();
        let bytes: Vec<u8> = serde_json::from_value(outer["envelope"].clone()).unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        match field {
            "mode" => envelope["hardware"]["options"]["mode"] = "PasswordOnly".into(),
            "presence" => envelope["hardware"]["options"]["presence"] = "Device".into(),
            "password" => {
                envelope["password"] = envelope["hardware"]["password"]["wrapped"].clone()
            }
            "epoch" => envelope["hardware"]["epoch"][0] = 99.into(),
            "kdf" => envelope["kdf"]["iterations"] = 4.into(),
            "version" => envelope["version"] = 2.into(),
            _ => unreachable!(),
        }
        outer["envelope"] = serde_json::to_value(serde_json::to_vec(&envelope).unwrap()).unwrap();
        f.journal.0.borrow_mut().current = Some(serde_json::to_vec(&outer).unwrap());
        if let Ok(mut v) = Vault::load(f.id, f.journal.clone(), FakeBackend::new(&f.storage)) {
            assert!(v
                .recover_hardware(
                    HardwareCredential::Password("123456"),
                    &mut f.hardware,
                    &mut f.retries,
                    100
                )
                .is_err());
        }
        assert!(!f.storage.borrow().mounted);
    }
}
