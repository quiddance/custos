mod support;
use aven_crypto::*;
use std::{cell::RefCell, rc::Rc};
use support::*;

#[test]
fn enrollment_requires_recovery_round_trip_and_rejects_weak_passwords() {
    for password in ["123456", "123456789012", "short", ""] {
        assert!(PreparedVault::new(password).is_err());
    }
    let prepared = PreparedVault::new(PASSWORD).unwrap();
    let storage = Rc::new(RefCell::new(Storage::default()));
    assert!(matches!(
        prepared.create(MemoryJournal::default(), FakeBackend::new(&storage)),
        Err(Error::RecoveryConfirmation)
    ));
    assert!(storage.borrow().calls.is_empty());
}
#[test]
fn wrong_password_does_not_touch_backend_or_journal() {
    let (f, mut v) = Fixture::new();
    let before = f.journal.0.borrow().current.clone();
    let calls = f.storage.borrow().calls.clone();
    assert!(v.unlock("incorrect password").is_err());
    assert_eq!(v.status(), Status::Locked);
    assert_eq!(f.journal.0.borrow().current, before);
    assert_eq!(f.storage.borrow().calls, calls);
}
#[test]
fn startup_never_trusts_persisted_open_state() {
    let (f, mut v) = Fixture::new();
    v.unlock(PASSWORD).unwrap();
    drop(v);
    let mut reopened = f.load();
    assert_eq!(reopened.status(), Status::RecoveryRequired);
    assert!(reopened.mount_path().is_none());
    assert!(reopened.unlock(PASSWORD).is_err());
    reopened.recover(PASSWORD).unwrap();
    assert!(!f.storage.borrow().mounted);
    reopened.unlock(PASSWORD).unwrap();
}
#[test]
fn exclusive_backend_lease_rejects_two_coordinators() {
    let (f, _v) = Fixture::new();
    assert!(matches!(
        Vault::load(f.id, f.journal.clone(), FakeBackend::new(&f.storage)),
        Err(Error::Busy)
    ));
    assert!(f.storage.borrow().leased);
}
#[test]
fn partial_mount_is_never_exposed_and_recovery_can_retry() {
    let (f, mut v) = Fixture::new();
    f.storage.borrow_mut().fail = Some("open");
    assert!(v.unlock(PASSWORD).is_err());
    assert!(f.storage.borrow().mounted);
    assert_eq!(v.status(), Status::RecoveryRequired);
    assert!(v.mount_path().is_none());
    f.storage.borrow_mut().fail = Some("recover");
    assert!(v.recover(PASSWORD).is_err());
    assert_eq!(v.status(), Status::RecoveryRequired);
    f.clear_faults();
    v.recover(PASSWORD).unwrap();
    v.unlock(PASSWORD).unwrap();
}
#[test]
fn busy_seal_and_failed_receipt_remain_retryable() {
    for step in ["seal", "receipt"] {
        let (f, mut v) = Fixture::new();
        v.unlock(PASSWORD).unwrap();
        v.begin_lock().unwrap();
        assert!(v.mount_path().is_none());
        f.storage.borrow_mut().fail = Some(step);
        assert!(v.finish_lock().is_err());
        assert_eq!(v.status(), Status::Sealing);
        assert_eq!(v.record().stage(), Stage::Sealing);
        let operation = v.record().operation();
        f.clear_faults();
        v.finish_lock().unwrap();
        assert_eq!(operation, v.record().operation());
        assert_eq!(v.status(), Status::Locked);
        v.unlock(PASSWORD).unwrap();
    }
}
#[test]
fn every_unlock_and_lock_journal_boundary_recovers_before_or_after_commit() {
    for after in [false, true] {
        for offset in 1..=4 {
            let (f, mut v) = Fixture::new();
            {
                let mut disk = f.journal.0.borrow_mut();
                disk.fail_at = Some(disk.writes + offset);
                disk.fail_after_commit = after;
            }
            let result = v
                .unlock(PASSWORD)
                .map(|_| ())
                .and_then(|()| v.begin_lock())
                .and_then(|()| v.finish_lock());
            assert!(result.is_err(), "offset={offset}, after={after}");
            assert!(v.mount_path().is_none());
            f.clear_faults();
            drop(v);
            let mut reopened = f.load();
            reopened.recover(PASSWORD).unwrap();
            reopened.unlock(PASSWORD).unwrap();
        }
    }
}
#[test]
fn creation_failures_keep_the_same_key_and_resume_without_recreation() {
    for failure in ["create", "seal", "receipt"] {
        let mut p = PreparedVault::new(PASSWORD).unwrap();
        let id = p.vault_id();
        let kit = p.recovery_kit().unwrap();
        p.confirm_recovery(&kit).unwrap();
        let journal = MemoryJournal::default();
        let storage = Rc::new(RefCell::new(Storage {
            fail: Some(failure),
            ..Storage::default()
        }));
        assert!(p
            .create(journal.clone(), FakeBackend::new(&storage))
            .is_err());
        assert!(journal.0.borrow().current.is_some());
        storage.borrow_mut().fail = None;
        let mut v = Vault::load(id, journal, FakeBackend::new(&storage)).unwrap();
        v.recover(PASSWORD).unwrap();
        v.unlock(PASSWORD).unwrap();
    }
}
#[test]
fn password_change_preserves_backend_key_and_recovers_from_ambiguous_commits() {
    for after in [false, true] {
        let (f, mut v) = Fixture::new();
        let backend_key = f.storage.borrow().key;
        {
            let mut disk = f.journal.0.borrow_mut();
            disk.fail_at = Some(disk.writes + 1);
            disk.fail_after_commit = after;
        }
        assert!(v.change_password(PASSWORD, NEW_PASSWORD).is_err());
        assert_eq!(v.status(), Status::RecoveryRequired);
        f.clear_faults();
        drop(v);
        let mut v = f.load();
        v.recover(if after { NEW_PASSWORD } else { PASSWORD })
            .unwrap();
        assert_eq!(backend_key, f.storage.borrow().key);
        v.unlock(if after { NEW_PASSWORD } else { PASSWORD })
            .unwrap();
    }
}
#[test]
fn recovery_kit_restores_destroyed_metadata_on_another_device() {
    let (f, mut v) = Fixture::new();
    let mut keys = Keys::default();
    v.enroll_device(PASSWORD, &mut keys).unwrap();
    drop(v);
    let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
    for replacement in [None, Some(b"damaged envelope and journal".to_vec())] {
        f.journal.0.borrow_mut().current = replacement;
        let mut restored = Vault::restore(
            &kit,
            NEW_PASSWORD,
            f.journal.clone(),
            FakeBackend::new(&f.storage),
        )
        .unwrap();
        assert!(restored.unlock(PASSWORD).is_err());
        assert!(restored.unlock_device(&mut Keys::default()).is_err());
        restored.unlock(NEW_PASSWORD).unwrap();
        restored.begin_lock().unwrap();
        restored.finish_lock().unwrap();
    }
}
#[test]
fn recovery_kit_damage_truncation_or_wrong_identity_is_rejected() {
    let (f, _v) = Fixture::new();
    for size in 0..f.kit.len() {
        assert!(RecoveryKit::import(&f.kit[..size], f.id).is_err());
    }
    for i in 0..f.kit.len() {
        let mut damaged = f.kit.clone();
        damaged[i] ^= 1;
        assert!(RecoveryKit::import(&damaged, f.id).is_err(), "byte {i}");
    }
    assert!(RecoveryKit::import(&f.kit, Id([9; 16])).is_err());
}
#[test]
fn device_failure_never_removes_password_or_recovery_access() {
    for failure in ["store", "load", "wrong"] {
        let (f, mut v) = Fixture::new();
        let original = f.journal.0.borrow().current.clone();
        assert!(v
            .enroll_device(
                PASSWORD,
                &mut Keys {
                    fail: Some(failure),
                    ..Keys::default()
                }
            )
            .is_err());
        assert_eq!(f.journal.0.borrow().current, original);
        v.unlock(PASSWORD).unwrap();
    }
}
#[test]
fn device_unlock_change_password_disable_and_cancellation() {
    let (_f, mut v) = Fixture::new();
    let mut keys = Keys::default();
    v.enroll_device(PASSWORD, &mut keys).unwrap();
    v.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    keys.fail = Some("load");
    assert!(matches!(v.unlock_device(&mut keys), Err(Error::Cancelled)));
    assert_eq!(v.status(), Status::Locked);
    keys.fail = None;
    v.unlock_device(&mut keys).unwrap();
    v.begin_lock().unwrap();
    v.finish_lock().unwrap();
    v.disable_device(NEW_PASSWORD).unwrap();
    assert!(v.unlock_device(&mut keys).is_err());
    v.unlock(NEW_PASSWORD).unwrap();
}
#[test]
fn migration_failures_preserve_source_and_allow_restart_retry() {
    for failure in ["copy", "verify", "activate"] {
        let (f, mut v) = Fixture::new();
        let source = Id([5; 16]);
        f.storage.borrow_mut().source_exists = true;
        f.storage.borrow_mut().fail = Some(failure);
        assert!(v.migrate(PASSWORD, source).is_err());
        assert!(f.storage.borrow().source_exists);
        assert!(v.mount_path().is_none());
        f.clear_faults();
        drop(v);
        let mut v = f.load();
        v.recover(PASSWORD).unwrap();
        v.migrate(PASSWORD, source).unwrap();
        assert!(f.storage.borrow().destination_active);
        assert!(f.storage.borrow().source_exists);
        f.storage.borrow_mut().fail = Some("retire");
        assert!(v.retire_migration_source(PASSWORD).is_err());
        assert_eq!(v.status(), Status::Locked);
        v.unlock(PASSWORD).unwrap();
        v.begin_lock().unwrap();
        v.finish_lock().unwrap();
        f.clear_faults();
        v.retire_migration_source(PASSWORD).unwrap();
        assert!(!f.storage.borrow().source_exists);
        assert!(v.record().migration().is_none());
    }
}
#[test]
fn malformed_and_future_formats_fail_without_writes() {
    let (f, v) = Fixture::new();
    drop(v);
    let original = f.journal.0.borrow().current.clone().unwrap();
    for size in 0..original.len() {
        assert!(Record::decode(&original[..size]).is_err());
    }
    let mut json: serde_json::Value = serde_json::from_slice(&original).unwrap();
    json["version"] = 2.into();
    f.journal.0.borrow_mut().current = Some(serde_json::to_vec(&json).unwrap());
    let writes = f.journal.0.borrow().writes;
    assert!(matches!(
        Vault::load(f.id, f.journal.clone(), FakeBackend::new(&f.storage)),
        Err(Error::UnsupportedVersion)
    ));
    assert_eq!(f.journal.0.borrow().writes, writes);
    assert!(Record::decode(&vec![0; Record::MAX_SIZE + 1]).is_err());
}

#[test]
fn journal_mac_rejects_changed_lifecycle_and_migration_intent() {
    for field in ["stage", "operation", "migration", "sequence"] {
        let (f, v) = Fixture::new();
        drop(v);
        let mut json: serde_json::Value =
            serde_json::from_slice(f.journal.0.borrow().current.as_ref().unwrap()).unwrap();
        json[field] = match field {
            "stage" => "Creating".into(),
            "operation" => serde_json::json!([1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
            "migration" => {
                serde_json::json!({"operation":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"source":[2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2],"committed":true})
            }
            _ => 500.into(),
        };
        f.journal.0.borrow_mut().current = Some(serde_json::to_vec(&json).unwrap());
        let mut v = f.load();
        let calls = f.storage.borrow().calls.clone();
        assert!(matches!(v.recover(PASSWORD), Err(Error::Authentication)));
        assert_eq!(f.storage.borrow().calls, calls);
    }
}
#[test]
fn readback_failure_after_password_commit_is_recoverable() {
    let (f, mut v) = Fixture::new();
    f.journal.0.borrow_mut().fail_read = true;
    assert!(v.change_password(PASSWORD, NEW_PASSWORD).is_err());
    assert_eq!(v.status(), Status::RecoveryRequired);
    f.clear_faults();
    v.recover(NEW_PASSWORD).unwrap();
    v.unlock(NEW_PASSWORD).unwrap();
}
#[test]
fn device_enrollment_commit_failures_keep_password_and_kit_routes() {
    for after in [false, true] {
        let (f, mut v) = Fixture::new();
        let mut keys = Keys::default();
        {
            let mut disk = f.journal.0.borrow_mut();
            disk.fail_at = Some(disk.writes + 1);
            disk.fail_after_commit = after;
        }
        assert!(v.enroll_device(PASSWORD, &mut keys).is_err());
        assert_eq!(keys.entries.len(), 1);
        f.clear_faults();
        drop(v);
        let mut v = f.load();
        v.recover(PASSWORD).unwrap();
        v.unlock(PASSWORD).unwrap();
    }
}
#[test]
fn migration_commit_cuts_and_source_retirement_commit_cuts_are_recoverable() {
    for after in [false, true] {
        for offset in 1..=3 {
            let (f, mut v) = Fixture::new();
            f.storage.borrow_mut().source_exists = true;
            {
                let mut disk = f.journal.0.borrow_mut();
                disk.fail_at = Some(disk.writes + offset);
                disk.fail_after_commit = after;
            }
            let result = v
                .migrate(PASSWORD, Id([7; 16]))
                .and_then(|()| v.retire_migration_source(PASSWORD));
            assert!(result.is_err());
            if offset <= 2 {
                assert!(f.storage.borrow().source_exists);
            }
            f.clear_faults();
            drop(v);
            let mut v = f.load();
            v.recover(PASSWORD).unwrap();
            if offset <= 2 {
                v.migrate(PASSWORD, Id([7; 16])).unwrap();
            }
            v.unlock(PASSWORD).unwrap();
        }
    }
}
#[test]
fn creation_journal_cuts_preserve_recovery_material() {
    for after in [false, true] {
        for offset in 1..=2 {
            let mut p = PreparedVault::new(PASSWORD).unwrap();
            let id = p.vault_id();
            let kit = p.recovery_kit().unwrap();
            p.confirm_recovery(&kit).unwrap();
            let journal = MemoryJournal::default();
            journal.0.borrow_mut().fail_at = Some(offset);
            journal.0.borrow_mut().fail_after_commit = after;
            let storage = Rc::new(RefCell::new(Storage::default()));
            assert!(p
                .create(journal.clone(), FakeBackend::new(&storage))
                .is_err());
            journal.0.borrow_mut().fail_at = None;
            if offset == 1 && !after {
                assert!(journal.0.borrow().current.is_none());
                assert!(storage.borrow().key.is_none());
            } else {
                let mut v = Vault::load(id, journal, FakeBackend::new(&storage)).unwrap();
                v.recover(PASSWORD).unwrap();
                v.unlock(PASSWORD).unwrap();
            }
            assert!(RecoveryKit::import(&kit, id).is_ok());
        }
    }
}
#[test]
fn restore_refuses_wrong_backend_key_without_overwriting_evidence() {
    let (f, v) = Fixture::new();
    drop(v);
    f.journal.0.borrow_mut().current = Some(b"damaged".to_vec());
    f.storage.borrow_mut().key = Some([42; 32]);
    let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
    assert!(Vault::restore(
        &kit,
        NEW_PASSWORD,
        f.journal.clone(),
        FakeBackend::new(&f.storage)
    )
    .is_err());
    assert_eq!(
        f.journal.0.borrow().current.as_deref(),
        Some(b"damaged".as_slice())
    );
}

#[test]
fn future_records_with_unknown_fields_cannot_be_replaced_by_recovery() {
    let (f, v) = Fixture::new();
    drop(v);
    let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
    let future = br#"{"version":65536,"stage":"FutureStage","new_key_layout":true}"#.to_vec();
    f.journal.0.borrow_mut().current = Some(future.clone());
    assert!(matches!(
        Vault::restore(
            &kit,
            NEW_PASSWORD,
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        ),
        Err(Error::UnsupportedVersion)
    ));
    assert_eq!(f.journal.0.borrow().current, Some(future));
}

#[test]
fn startup_recovery_accepts_device_authentication_and_cancellation_is_retryable() {
    let (f, mut v) = Fixture::new();
    let mut keys = Keys::default();
    v.enroll_device(PASSWORD, &mut keys).unwrap();
    drop(v);
    let mut v = f.load();
    keys.fail = Some("load");
    assert!(matches!(v.recover_device(&mut keys), Err(Error::Cancelled)));
    assert_eq!(v.status(), Status::RecoveryRequired);
    keys.fail = None;
    v.recover_device(&mut keys).unwrap();
    v.unlock_device(&mut keys).unwrap();
}
#[test]
fn recovery_kit_preserves_pending_creation_and_migration_without_old_password() {
    let mut p = PreparedVault::new(PASSWORD).unwrap();
    let id = p.vault_id();
    let bytes = p.recovery_kit().unwrap();
    let kit = RecoveryKit::import(&bytes, id).unwrap();
    p.confirm_recovery(&bytes).unwrap();
    let journal = MemoryJournal::default();
    let storage = Rc::new(RefCell::new(Storage {
        fail: Some("create"),
        ..Storage::default()
    }));
    assert!(p
        .create(journal.clone(), FakeBackend::new(&storage))
        .is_err());
    storage.borrow_mut().fail = None;
    let mut v = Vault::load(id, journal, FakeBackend::new(&storage)).unwrap();
    v.recover_with_kit(&kit, NEW_PASSWORD).unwrap();
    v.unlock(NEW_PASSWORD).unwrap();
    v.begin_lock().unwrap();
    v.finish_lock().unwrap();
    storage.borrow_mut().source_exists = true;
    storage.borrow_mut().fail = Some("activate");
    assert!(v.migrate(NEW_PASSWORD, Id([8; 16])).is_err());
    let operation = v.record().migration().unwrap().operation;
    storage.borrow_mut().fail = None;
    v.recover_with_kit(&kit, "a third fixture-only password")
        .unwrap();
    assert_eq!(v.record().migration().unwrap().operation, operation);
    assert!(storage.borrow().destination_active && storage.borrow().source_exists);
    v.unlock("a third fixture-only password").unwrap();
}
#[test]
fn restore_commit_failures_can_be_retried_with_the_same_kit() {
    for after in [false, true] {
        let (f, v) = Fixture::new();
        drop(v);
        let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
        {
            let mut disk = f.journal.0.borrow_mut();
            disk.current = Some(b"damaged key metadata".to_vec());
            disk.fail_at = Some(disk.writes + 1);
            disk.fail_after_commit = after;
        }
        assert!(Vault::restore(
            &kit,
            NEW_PASSWORD,
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        )
        .is_err());
        f.clear_faults();
        let mut restored = Vault::restore(
            &kit,
            NEW_PASSWORD,
            f.journal.clone(),
            FakeBackend::new(&f.storage),
        )
        .unwrap();
        restored.unlock(NEW_PASSWORD).unwrap();
    }
}
#[test]
fn kit_password_reset_commit_cuts_keep_pending_migration_recoverable() {
    for after in [false, true] {
        let (f, mut v) = Fixture::new();
        let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
        f.storage.borrow_mut().source_exists = true;
        f.storage.borrow_mut().fail = Some("verify");
        assert!(v.migrate(PASSWORD, Id([6; 16])).is_err());
        f.clear_faults();
        {
            let mut disk = f.journal.0.borrow_mut();
            disk.fail_at = Some(disk.writes + 1);
            disk.fail_after_commit = after;
        }
        assert!(v.recover_with_kit(&kit, NEW_PASSWORD).is_err());
        f.clear_faults();
        v.recover_with_kit(&kit, NEW_PASSWORD).unwrap();
        v.migrate(NEW_PASSWORD, Id([6; 16])).unwrap();
        v.unlock(NEW_PASSWORD).unwrap();
    }
}

#[test]
fn invalid_mount_path_never_grants_access() {
    for path in ["relative/profile", "", "/path\0suffix"] {
        let (f, mut v) = Fixture::new();
        f.storage.borrow_mut().mount_path = Some(path.into());
        assert!(v.unlock(PASSWORD).is_err());
        assert_eq!(v.status(), Status::RecoveryRequired);
        assert!(v.mount_path().is_none());
        f.storage.borrow_mut().mount_path = None;
        v.recover(PASSWORD).unwrap();
        v.unlock(PASSWORD).unwrap();
    }
}

#[test]
fn application_passcodes_are_explicit_and_keep_the_strong_default() {
    for secret in ["123456", "123456789012", "eight 🔐 letters"] {
        assert!(PreparedVault::new(secret).is_err() || secret.chars().count() >= 12);
        let mut prepared = PreparedVault::for_application(Id::random().unwrap(), secret).unwrap();
        let kit = prepared.recovery_kit().unwrap();
        prepared.confirm_recovery(&kit).unwrap();
        let storage = Rc::new(RefCell::new(Storage::default()));
        let mut vault = prepared
            .create(MemoryJournal::default(), FakeBackend::new(&storage))
            .unwrap();
        assert!(vault.unlock("wrong secret").is_err());
        vault.unlock(secret).unwrap();
        vault.begin_lock().unwrap();
        vault.finish_lock().unwrap();
    }
    for secret in ["12345", "1234567890123", "short", "        "] {
        assert!(PreparedVault::for_application(Id::random().unwrap(), secret).is_err());
    }
}
#[test]
fn device_only_enrollment_recovery_and_cancellation_keep_recovery_independent() {
    for failure in ["store", "load", "wrong"] {
        let mut keys = Keys {
            fail: Some(failure),
            ..Keys::default()
        };
        assert!(PreparedVault::for_device(Id::random().unwrap(), &mut keys).is_err());
    }
    let id = Id::random().unwrap();
    let mut keys = Keys::default();
    let mut prepared = PreparedVault::for_device(id, &mut keys).unwrap();
    let kit = prepared.recovery_kit().unwrap();
    let journal = MemoryJournal::default();
    let storage = Rc::new(RefCell::new(Storage::default()));
    prepared.confirm_recovery(&kit).unwrap();
    let mut vault = prepared
        .create(journal.clone(), FakeBackend::new(&storage))
        .unwrap();
    assert_eq!(
        vault.envelope().unwrap().authentication_policy(),
        AuthenticationPolicy::Device
    );
    assert!(vault.unlock(PASSWORD).is_err());
    vault.unlock_device(&mut keys).unwrap();
    vault.begin_lock().unwrap();
    vault.finish_lock().unwrap();
    drop(vault);
    let mut vault = Vault::load(id, journal.clone(), FakeBackend::new(&storage)).unwrap();
    keys.fail = Some("load");
    assert!(vault.recover_device(&mut keys).is_err());
    assert!(vault.mount_path().is_none());
    keys.fail = None;
    vault.recover_device(&mut keys).unwrap();
    vault.unlock_device(&mut keys).unwrap();
    vault.begin_lock().unwrap();
    vault.finish_lock().unwrap();
    drop(vault);
    journal.0.borrow_mut().current = None;
    let recovery = RecoveryKit::import(&kit, id).unwrap();
    let mut restored =
        Vault::restore(&recovery, PASSWORD, journal, FakeBackend::new(&storage)).unwrap();
    restored.unlock(PASSWORD).unwrap();
}

#[test]
fn device_only_kit_resumes_interrupted_creation_and_ambiguous_lock_commits() {
    for fail_after in [false, true] {
        let mut keys = Keys::default();
        let id = Id::random().unwrap();
        let mut prepared = PreparedVault::for_device(id, &mut keys).unwrap();
        let kit = prepared.recovery_kit().unwrap();
        prepared.confirm_recovery(&kit).unwrap();
        let journal = MemoryJournal::default();
        let storage = Rc::new(RefCell::new(Storage::default()));
        storage.borrow_mut().fail = Some("create");
        assert!(prepared
            .create(journal.clone(), FakeBackend::new(&storage))
            .is_err());
        storage.borrow_mut().fail = None;
        let mut vault = Vault::load(id, journal.clone(), FakeBackend::new(&storage)).unwrap();
        let kit = RecoveryKit::import(&kit, id).unwrap();
        vault.recover_with_kit(&kit, PASSWORD).unwrap();
        vault.unlock(PASSWORD).unwrap();
        let writes = journal.0.borrow().writes;
        journal.0.borrow_mut().fail_at = Some(writes + 1);
        journal.0.borrow_mut().fail_after_commit = fail_after;
        assert!(vault.begin_lock().is_err());
        assert!(vault.mount_path().is_none());
        journal.0.borrow_mut().fail_at = None;
        vault.recover_with_kit(&kit, NEW_PASSWORD).unwrap();
        vault.unlock(NEW_PASSWORD).unwrap();
    }
}

#[test]
fn fresh_authentication_of_an_open_vault_never_reuses_its_grant() {
    let (f, mut vault) = Fixture::new();
    let mut keys = Keys::default();
    assert!(matches!(vault.authenticate(PASSWORD), Err(Error::State)));
    assert!(matches!(
        vault.authenticate_device(&mut keys),
        Err(Error::State)
    ));
    vault.enroll_device(PASSWORD, &mut keys).unwrap();
    let mount = vault.unlock(PASSWORD).unwrap().to_owned();
    let bytes = f.journal.0.borrow().current.clone();
    let calls = f.storage.borrow().calls.clone();
    assert!(matches!(
        vault.authenticate("incorrect password"),
        Err(Error::Authentication)
    ));
    vault.authenticate(PASSWORD).unwrap();
    keys.fail = Some("load");
    assert!(matches!(
        vault.authenticate_device(&mut keys),
        Err(Error::Cancelled)
    ));
    keys.fail = Some("wrong");
    assert!(matches!(
        vault.authenticate_device(&mut keys),
        Err(Error::Authentication)
    ));
    keys.fail = None;
    vault.authenticate_device(&mut keys).unwrap();
    assert_eq!(vault.status(), Status::Unlocked);
    assert_eq!(vault.mount_path(), Some(mount.as_str()));
    assert_eq!(f.journal.0.borrow().current, bytes);
    assert_eq!(f.storage.borrow().calls, calls);
    vault.begin_lock().unwrap();
    assert!(matches!(vault.authenticate(PASSWORD), Err(Error::State)));
}

#[test]
fn application_route_changes_preserve_identity_key_and_recovery_through_commit_cuts() {
    for after in [false, true] {
        for device in [false, true] {
            let (f, mut v) = Fixture::new();
            let key = f.storage.borrow().key;
            let mut keys = Keys::default();
            let writes = f.journal.0.borrow().writes;
            f.journal.0.borrow_mut().fail_at = Some(writes + 1);
            f.journal.0.borrow_mut().fail_after_commit = after;
            assert!(v
                .change_application_authentication(
                    Some(PASSWORD),
                    if device { None } else { Some("654321") },
                    &mut keys
                )
                .is_err());
            f.clear_faults();
            drop(v);
            let mut v = f.load();
            assert_eq!(v.envelope().unwrap().vault_id(), f.id);
            if after && device {
                v.recover_device(&mut keys).unwrap();
            } else {
                v.recover(if after { "654321" } else { PASSWORD }).unwrap();
            }
            assert_eq!(key, f.storage.borrow().key);
            let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
            v.recover_application_with_kit(&kit, "987654").unwrap();
            assert_eq!(
                v.envelope().unwrap().authentication_policy(),
                AuthenticationPolicy::Password
            );
            assert!(v.unlock_device(&mut keys).is_err());
            v.unlock("987654").unwrap();
        }
    }
}
#[test]
fn application_device_to_password_checks_old_custody_and_new_policy() {
    let (f, mut v) = Fixture::new();
    let mut keys = Keys::default();
    v.change_application_authentication(Some(PASSWORD), None, &mut keys)
        .unwrap();
    let before = f.journal.0.borrow().current.clone();
    keys.fail = Some("load");
    assert!(v
        .change_application_authentication(None, Some("123456"), &mut keys)
        .is_err());
    assert_eq!(before, f.journal.0.borrow().current);
    keys.fail = None;
    assert!(v
        .change_application_authentication(None, Some("short"), &mut keys)
        .is_err());
    assert_eq!(before, f.journal.0.borrow().current);
    v.change_application_authentication(None, Some("123456"), &mut keys)
        .unwrap();
    assert!(v.unlock_device(&mut keys).is_err());
    v.unlock("123456").unwrap();
}
#[test]
fn application_restore_damaged_metadata_keeps_strong_default_separate() {
    let (f, v) = Fixture::new();
    drop(v);
    let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
    f.journal.0.borrow_mut().current = Some(b"damaged".to_vec());
    assert!(Vault::restore(
        &kit,
        "123456",
        f.journal.clone(),
        FakeBackend::new(&f.storage)
    )
    .is_err());
    let mut v = Vault::restore_application(
        &kit,
        "123456",
        f.journal.clone(),
        FakeBackend::new(&f.storage),
    )
    .unwrap();
    v.unlock("123456").unwrap();
}

#[test]
fn recovery_cannot_overwrite_oversized_future_records_or_envelopes() {
    for nested in [false, true] {
        let (f, v) = Fixture::new();
        drop(v);
        let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
        let bytes = if nested {
            let mut record: serde_json::Value =
                serde_json::from_slice(f.journal.0.borrow().current.as_ref().unwrap()).unwrap();
            let envelope = format!("{{\"version\":999,\"padding\":\"{}\"}}", "a".repeat(4100));
            record["envelope"] = serde_json::to_value(envelope.as_bytes()).unwrap();
            serde_json::to_vec(&record).unwrap()
        } else {
            format!(
                "{{\"version\":999,\"padding\":\"{}\"}}",
                "x".repeat(Record::MAX_SIZE)
            )
            .into_bytes()
        };
        if nested {
            assert!(bytes.len() <= Record::MAX_SIZE);
        }
        f.journal.0.borrow_mut().current = Some(bytes.clone());
        let writes = f.journal.0.borrow().writes;
        let calls = f
            .storage
            .borrow()
            .calls
            .iter()
            .filter(|s| **s == "recover")
            .count();
        assert!(Vault::restore_application(
            &kit,
            "123456",
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        )
        .is_err());
        assert_eq!(f.journal.0.borrow().current.as_ref(), Some(&bytes));
        assert_eq!(f.journal.0.borrow().writes, writes);
        assert_eq!(
            f.storage
                .borrow()
                .calls
                .iter()
                .filter(|s| **s == "recover")
                .count(),
            calls
        );
    }
}

#[test]
fn application_device_replacement_failures_preserve_the_old_password_route() {
    for failure in ["store", "load", "wrong", "old-password"] {
        let (f, mut v) = Fixture::new();
        let before = f.journal.0.borrow().current.clone();
        let mut keys = Keys {
            fail: if failure == "old-password" {
                None
            } else {
                Some(failure)
            },
            ..Keys::default()
        };
        assert!(v
            .change_application_authentication(
                Some(if failure == "old-password" {
                    "incorrect"
                } else {
                    PASSWORD
                }),
                None,
                &mut keys
            )
            .is_err());
        assert_eq!(before, f.journal.0.borrow().current);
        v.unlock(PASSWORD).unwrap();
    }
}
#[test]
fn application_kit_reset_and_restore_failure_boundaries_keep_recovery() {
    for after in [false, true] {
        for offset in [1, 2] {
            let (f, mut v) = Fixture::new();
            let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
            let writes = f.journal.0.borrow().writes;
            f.journal.0.borrow_mut().fail_at = Some(writes + offset);
            f.journal.0.borrow_mut().fail_after_commit = after;
            assert!(v.recover_application_with_kit(&kit, "123456").is_err());
            f.clear_faults();
            drop(v);
            let mut v = f.load();
            v.recover_application_with_kit(&kit, "654321").unwrap();
            v.unlock("654321").unwrap();
        }
        let (f, v) = Fixture::new();
        drop(v);
        let kit = RecoveryKit::import(&f.kit, f.id).unwrap();
        f.journal.0.borrow_mut().current = Some(b"damaged".to_vec());
        let writes = f.journal.0.borrow().writes;
        f.journal.0.borrow_mut().fail_at = Some(writes + 1);
        f.journal.0.borrow_mut().fail_after_commit = after;
        assert!(Vault::restore_application(
            &kit,
            "123456",
            f.journal.clone(),
            FakeBackend::new(&f.storage)
        )
        .is_err());
        f.clear_faults();
        let mut v = Vault::restore_application(
            &kit,
            "654321",
            f.journal.clone(),
            FakeBackend::new(&f.storage),
        )
        .unwrap();
        v.unlock("654321").unwrap();
    }
    let (f, mut v) = Fixture::new();
    let other = PreparedVault::for_application(f.id, "123456")
        .unwrap()
        .recovery_kit()
        .unwrap();
    let kit = RecoveryKit::import(&other, f.id).unwrap();
    let before = f.journal.0.borrow().current.clone();
    assert!(v.recover_application_with_kit(&kit, "654321").is_err());
    assert_eq!(before, f.journal.0.borrow().current);
}
