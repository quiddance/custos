#![allow(dead_code)]
use aven_crypto::*;
use std::{cell::RefCell, rc::Rc};

pub const PASSWORD: &str = "a long test-only passphrase";
pub const NEW_PASSWORD: &str = "another test-only passphrase";

#[derive(Default)]
pub struct Disk {
    pub current: Option<Vec<u8>>,
    pub previous: Option<Vec<u8>>,
    pub writes: usize,
    pub fail_at: Option<usize>,
    pub fail_after_commit: bool,
    pub fail_read: bool,
}
#[derive(Clone, Default)]
pub struct MemoryJournal(pub Rc<RefCell<Disk>>);
impl Journal for MemoryJournal {
    fn load(&mut self) -> Result<Option<Vec<u8>>> {
        if self.0.borrow().fail_read {
            return Err(Error::Adapter("injected read failure".into()));
        }
        Ok(self.0.borrow().current.clone())
    }
    fn previous(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.0.borrow().previous.clone())
    }
    fn compare_and_swap(&mut self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<()> {
        let mut disk = self.0.borrow_mut();
        disk.writes += 1;
        let fail = disk.fail_at == Some(disk.writes);
        if fail && !disk.fail_after_commit {
            return Err(Error::Adapter("injected write failure".into()));
        }
        if disk.current.as_deref() != expected {
            return Err(Error::Conflict);
        }
        disk.previous = disk.current.take();
        disk.current = Some(replacement.to_vec());
        if fail {
            return Err(Error::Adapter("injected ambiguous commit".into()));
        }
        Ok(())
    }
}
#[derive(Default)]
pub struct Storage {
    pub id: Option<Id>,
    pub key: Option<[u8; 32]>,
    pub mounted: bool,
    pub mount_path: Option<String>,
    pub leased: bool,
    pub fail: Option<&'static str>,
    pub calls: Vec<&'static str>,
    pub source_exists: bool,
    pub destination_verified: bool,
    pub destination_active: bool,
}
pub struct FakeBackend {
    pub storage: Rc<RefCell<Storage>>,
    acquired: bool,
}
impl FakeBackend {
    pub fn new(storage: &Rc<RefCell<Storage>>) -> Self {
        Self {
            storage: storage.clone(),
            acquired: false,
        }
    }
    fn step(&self, name: &'static str) -> Result<()> {
        let mut s = self.storage.borrow_mut();
        s.calls.push(name);
        if s.fail == Some(name) {
            return Err(Error::Busy);
        }
        Ok(())
    }
    fn check(&self, record: &Record, key: &SecretKey) -> Result<()> {
        let s = self.storage.borrow();
        if s.id != Some(record.envelope()?.vault_id()) || s.key.as_ref() != Some(key.expose()) {
            return Err(Error::Identity);
        }
        Ok(())
    }
}
impl Drop for FakeBackend {
    fn drop(&mut self) {
        if self.acquired {
            self.storage.borrow_mut().leased = false;
        }
    }
}
impl Backend for FakeBackend {
    fn acquire(&mut self, _id: Id) -> Result<()> {
        self.step("acquire")?;
        let mut s = self.storage.borrow_mut();
        if s.leased {
            return Err(Error::Busy);
        }
        s.leased = true;
        self.acquired = true;
        Ok(())
    }
    fn create(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.step("create")?;
        if self.storage.borrow().key.is_some() {
            return self.check(record, key);
        }
        let mut s = self.storage.borrow_mut();
        s.id = Some(record.envelope()?.vault_id());
        s.key = Some(*key.expose());
        Ok(())
    }
    fn open(&mut self, record: &Record, key: &SecretKey) -> Result<String> {
        self.check(record, key)?;
        // Model a mount succeeding before the adapter discovers a later failure.
        self.storage.borrow_mut().mounted = true;
        self.step("open")?;
        Ok(self.storage.borrow().mount_path.clone().unwrap_or_else(|| {
            if cfg!(windows) {
                r"C:\fixture-only\verified-mount".into()
            } else {
                "/fixture-only/verified-mount".into()
            }
        }))
    }
    fn seal(&mut self, _record: &Record) -> Result<()> {
        self.step("seal")?;
        self.storage.borrow_mut().mounted = false;
        self.step("receipt")
    }
    fn recover(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.check(record, key)?;
        self.step("recover")?;
        self.storage.borrow_mut().mounted = false;
        Ok(())
    }
    fn prepare_migration(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.check(record, key)?;
        self.step("copy")?;
        if !self.storage.borrow().source_exists {
            return Err(Error::Identity);
        }
        self.step("verify")?;
        self.storage.borrow_mut().destination_verified = true;
        Ok(())
    }
    fn activate_migration(&mut self, _record: &Record, _key: &SecretKey) -> Result<()> {
        self.step("activate")?;
        let mut s = self.storage.borrow_mut();
        if !s.destination_verified {
            return Err(Error::Identity);
        }
        s.destination_active = true;
        Ok(())
    }
    fn retire_migration_source(&mut self, _record: &Record, _key: &SecretKey) -> Result<()> {
        self.step("retire")?;
        let mut s = self.storage.borrow_mut();
        if !s.destination_active {
            return Err(Error::Identity);
        }
        s.source_exists = false;
        Ok(())
    }
}
#[derive(Default)]
pub struct Keys {
    pub entries: Vec<(Id, [u8; 32])>,
    pub fail: Option<&'static str>,
}
impl KeyStore for Keys {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> Result<()> {
        if self.fail == Some("store") {
            return Err(Error::Unavailable);
        }
        if self.entries.iter().any(|e| e.0 == id) {
            return Err(Error::Conflict);
        }
        self.entries.push((id, *key.expose()));
        Ok(())
    }
    fn load(&mut self, id: Id) -> Result<SecretKey> {
        if self.fail == Some("load") {
            return Err(Error::Cancelled);
        }
        if self.fail == Some("wrong") {
            return SecretKey::from_bytes(&[99; 32]);
        }
        SecretKey::from_bytes(
            &self
                .entries
                .iter()
                .find(|e| e.0 == id)
                .ok_or(Error::Unavailable)?
                .1,
        )
    }
}
pub type TestVault = Vault<MemoryJournal, FakeBackend>;
pub struct Fixture {
    pub id: Id,
    pub kit: Vec<u8>,
    pub journal: MemoryJournal,
    pub storage: Rc<RefCell<Storage>>,
}
impl Fixture {
    pub fn new() -> (Self, TestVault) {
        let mut prepared = PreparedVault::new(PASSWORD).unwrap();
        let id = prepared.vault_id();
        let kit = prepared.recovery_kit().unwrap().to_vec();
        prepared.confirm_recovery(&kit).unwrap();
        let journal = MemoryJournal::default();
        let storage = Rc::new(RefCell::new(Storage::default()));
        let vault = prepared
            .create(journal.clone(), FakeBackend::new(&storage))
            .unwrap();
        (
            Self {
                id,
                kit,
                journal,
                storage,
            },
            vault,
        )
    }
    pub fn load(&self) -> TestVault {
        Vault::load(
            self.id,
            self.journal.clone(),
            FakeBackend::new(&self.storage),
        )
        .unwrap()
    }
    pub fn clear_faults(&self) {
        self.storage.borrow_mut().fail = None;
        let mut disk = self.journal.0.borrow_mut();
        disk.fail_at = None;
        disk.fail_read = false;
    }
}
