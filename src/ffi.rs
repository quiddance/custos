//! Stable C ABI for Swift, Objective-C, C and C++. Handles are thread-confined.
//! Foreign callers own pointer validity, non-overlap and callback lifetimes.
//! See `include/aven_crypto.h` for the complete ownership and callback contract.
use crate::*;
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice, str,
};
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
pub struct Buffer {
    pub data: *mut u8,
    pub len: usize,
}

pub type ReadCallback = unsafe extern "C" fn(*mut c_void, u32, *mut u8, usize, *mut usize) -> u32;
pub type CasCallback = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> u32;
pub type BackendCallback = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const u8,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut usize,
) -> u32;
pub type KeyCallback = unsafe extern "C" fn(*mut c_void, u32, *const u8, *mut u8) -> u32;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Callbacks {
    pub abi_version: u32,
    pub context: *mut c_void,
    pub journal_read: Option<ReadCallback>,
    pub journal_cas: Option<CasCallback>,
    pub backend: Option<BackendCallback>,
    pub key_store: Option<KeyCallback>,
}
impl Callbacks {
    fn validate(self) -> Result<Self> {
        if self.abi_version != 1 {
            return Err(Error::UnsupportedVersion);
        }
        if self.journal_read.is_none() || self.journal_cas.is_none() || self.backend.is_none() {
            return Err(Error::InvalidFormat);
        }
        Ok(self)
    }
}

struct ForeignJournal(Callbacks);
impl ForeignJournal {
    fn read(&mut self, previous: u32) -> Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; Record::MAX_SIZE];
        let mut len = 0;
        // SAFETY: caller retains the callback/context; buffers are live and bounded.
        let code = unsafe {
            (self.0.journal_read.ok_or(Error::Unavailable)?)(
                self.0.context,
                previous,
                bytes.as_mut_ptr(),
                bytes.len(),
                &mut len,
            )
        };
        if code == 2 {
            return Ok(None);
        }
        callback_result(code)?;
        if len > bytes.len() {
            return Err(Error::InvalidFormat);
        }
        bytes.truncate(len);
        Ok(Some(bytes))
    }
}
impl Journal for ForeignJournal {
    fn load(&mut self) -> Result<Option<Vec<u8>>> {
        self.read(0)
    }
    fn previous(&mut self) -> Result<Option<Vec<u8>>> {
        self.read(1)
    }
    fn compare_and_swap(&mut self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<()> {
        let (pointer, length) = expected.map_or((ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        // SAFETY: callback inputs borrow live buffers for this synchronous call only.
        callback_result(unsafe {
            (self.0.journal_cas.ok_or(Error::Unavailable)?)(
                self.0.context,
                pointer,
                length,
                replacement.as_ptr(),
                replacement.len(),
            )
        })
    }
}
struct ForeignBackend {
    callbacks: Callbacks,
    id: Id,
    acquired: bool,
}
impl ForeignBackend {
    fn call(
        &self,
        operation: u32,
        record: Option<&Record>,
        key: Option<&SecretKey>,
    ) -> Result<Vec<u8>> {
        let record = record.map(Record::encode).transpose()?.unwrap_or_default();
        let mut output = vec![0; 32_768];
        let mut len = 0;
        let (key_pointer, key_length) = key.map_or((ptr::null(), 0), |k| (k.expose().as_ptr(), 32));
        // SAFETY: pointers refer to live call-scoped data; foreign adapter honors capacities.
        callback_result(unsafe {
            (self.callbacks.backend.ok_or(Error::Unavailable)?)(
                self.callbacks.context,
                operation,
                self.id.0.as_ptr(),
                record.as_ptr(),
                record.len(),
                key_pointer,
                key_length,
                output.as_mut_ptr(),
                output.len(),
                &mut len,
            )
        })?;
        if len > output.len() {
            return Err(Error::InvalidFormat);
        }
        output.truncate(len);
        Ok(output)
    }
}
impl Drop for ForeignBackend {
    fn drop(&mut self) {
        if self.acquired {
            // Release only the lease; this is not a successful seal or cleanup receipt.
            let _ = self.call(9, None, None);
        }
    }
}
impl Backend for ForeignBackend {
    fn acquire(&mut self, id: Id) -> Result<()> {
        self.id = id;
        self.call(1, None, None)?;
        self.acquired = true;
        Ok(())
    }
    fn create(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.call(2, Some(record), Some(key)).map(|_| ())
    }
    fn open(&mut self, record: &Record, key: &SecretKey) -> Result<String> {
        String::from_utf8(self.call(3, Some(record), Some(key))?).map_err(|_| Error::InvalidFormat)
    }
    fn seal(&mut self, record: &Record) -> Result<()> {
        self.call(4, Some(record), None).map(|_| ())
    }
    fn recover(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.call(5, Some(record), Some(key)).map(|_| ())
    }
    fn prepare_migration(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.call(6, Some(record), Some(key)).map(|_| ())
    }
    fn activate_migration(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.call(7, Some(record), Some(key)).map(|_| ())
    }
    fn retire_migration_source(&mut self, record: &Record, key: &SecretKey) -> Result<()> {
        self.call(8, Some(record), Some(key)).map(|_| ())
    }
}
struct ForeignKeys(Callbacks);
impl KeyStore for ForeignKeys {
    fn store_new(&mut self, id: Id, key: &SecretKey) -> Result<()> {
        let mut bytes = Zeroizing::new(*key.expose());
        // SAFETY: callback borrows the ID and writable secret for this call only.
        callback_result(unsafe {
            (self.0.key_store.ok_or(Error::Unavailable)?)(
                self.0.context,
                2,
                id.0.as_ptr(),
                bytes.as_mut_ptr(),
            )
        })
    }
    fn load(&mut self, id: Id) -> Result<SecretKey> {
        let mut bytes = Zeroizing::new([0; 32]);
        // SAFETY: callback writes exactly 32 bytes on success; input ID stays live.
        callback_result(unsafe {
            (self.0.key_store.ok_or(Error::Unavailable)?)(
                self.0.context,
                1,
                id.0.as_ptr(),
                bytes.as_mut_ptr(),
            )
        })?;
        SecretKey::from_bytes(&bytes[..])
    }
}

pub struct PreparedHandle(Option<PreparedVault>);
pub struct VaultHandle {
    vault: Vault<ForeignJournal, ForeignBackend>,
    callbacks: Callbacks,
}

fn callback_result(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        3 => Err(Error::Busy),
        4 => Err(Error::Cancelled),
        5 => Err(Error::Unavailable),
        6 => Err(Error::Conflict),
        12 => Err(Error::Authentication),
        22 => Err(Error::HardwareLockout),
        _ => Err(Error::Adapter("foreign adapter failure".into())),
    }
}
fn run(operation: impl FnOnce() -> Result<()>) -> u32 {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => match error {
            Error::Busy => 3,
            Error::Cancelled => 4,
            Error::Unavailable => 5,
            Error::Conflict => 6,
            Error::InvalidFormat => 10,
            Error::UnsupportedVersion => 11,
            Error::Authentication => 12,
            Error::PasswordPolicy => 13,
            Error::Random => 14,
            Error::Derivation => 15,
            Error::State => 16,
            Error::RecoveryConfirmation => 17,
            Error::Identity => 18,
            Error::Exhausted => 19,
            Error::RateLimited { .. } => 20,
            Error::FallbackRequired => 21,
            Error::HardwareLockout => 22,
            Error::RetryStateUnavailable => 23,
            Error::Adapter(_) => 1,
        },
        Err(_) => 255,
    }
}
unsafe fn input<'a>(data: *const u8, len: usize, maximum: usize) -> Result<&'a [u8]> {
    if len > maximum || (data.is_null() && len != 0) {
        return Err(Error::InvalidFormat);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: exported contract requires a readable, non-overlapping region of len bytes.
    Ok(unsafe { slice::from_raw_parts(data, len) })
}
unsafe fn password<'a>(data: *const u8, len: usize) -> Result<&'a str> {
    // SAFETY: forwarded caller buffer contract; bounded to the password input limit.
    str::from_utf8(unsafe { input(data, len, 1024)? }).map_err(|_| Error::InvalidFormat)
}
unsafe fn empty_output<'a>(output: *mut Buffer) -> Result<&'a mut Buffer> {
    // SAFETY: caller provides an exclusive, aligned output object or null.
    let output = unsafe { output.as_mut() }.ok_or(Error::InvalidFormat)?;
    if !output.data.is_null() || output.len != 0 {
        return Err(Error::InvalidFormat);
    }
    Ok(output)
}
fn output(buffer: &mut Buffer, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let bytes = bytes.to_vec().into_boxed_slice();
    buffer.len = bytes.len();
    buffer.data = Box::into_raw(bytes).cast();
}
unsafe fn adapters(
    callbacks: *const Callbacks,
) -> Result<(Callbacks, ForeignJournal, ForeignBackend)> {
    // SAFETY: caller keeps a readable, aligned callbacks object for the call.
    let callbacks = unsafe { callbacks.as_ref() }
        .ok_or(Error::InvalidFormat)?
        .validate()?;
    Ok((
        callbacks,
        ForeignJournal(callbacks),
        ForeignBackend {
            callbacks,
            id: Id([0; 16]),
            acquired: false,
        },
    ))
}

#[no_mangle]
pub extern "C" fn aven_crypto_abi_version() -> u32 {
    1
}

/// # Safety
/// Follow the pointer, output and ownership contract in `aven_crypto.h`.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_prepare(
    secret: *const u8,
    len: usize,
    out: *mut *mut PreparedHandle,
) -> u32 {
    run(|| {
        // SAFETY: validated under the exported caller contract; null is rejected.
        let out = unsafe { out.as_mut() }.ok_or(Error::InvalidFormat)?;
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        // SAFETY: secret points to len readable bytes as required by the C API.
        let prepared = PreparedVault::new(unsafe { password(secret, len)? })?;
        *out = Box::into_raw(Box::new(PreparedHandle(Some(prepared))));
        Ok(())
    })
}
/// Explicit host-selected application policy, never an automatic downgrade.
/// # Safety
/// Follow all pointer/callback ownership rules in the C header. id is 16 bytes.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_prepare_for_id(
    id: *const u8,
    policy: u32,
    secret: *const u8,
    len: usize,
    callbacks: *const Callbacks,
    out: *mut *mut PreparedHandle,
) -> u32 {
    run(|| {
        // SAFETY: caller supplies readable ID/secret and an exclusive null output slot.
        let (id, secret, out) = unsafe {
            (
                input(id, 16, 16)?,
                password(secret, len)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let id = Id(id.try_into().map_err(|_| Error::InvalidFormat)?);
        let prepared = match policy {
            1 => PreparedVault::for_application(id, secret)?,
            2 => {
                if !secret.is_empty() {
                    return Err(Error::InvalidFormat);
                }
                // SAFETY: callback/context lifetime is the same as the enclosing API call.
                let (callbacks, _, _) = unsafe { adapters(callbacks)? };
                PreparedVault::for_device(id, &mut ForeignKeys(callbacks))?
            }
            _ => return Err(Error::InvalidFormat),
        };
        *out = Box::into_raw(Box::new(PreparedHandle(Some(prepared))));
        Ok(())
    })
}
/// # Safety
/// secret is a readable UTF-8 buffer with len bytes, as in aven_crypto_prepare.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_validate_application_secret(
    secret: *const u8,
    len: usize,
) -> u32 {
    // SAFETY: validation has the same bounded borrowed-input contract as preparation.
    run(|| validate_application_secret(unsafe { password(secret, len)? }))
}
/// # Safety
/// Pass a live prepared handle and empty, exclusive output buffers; see the header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_prepared_export(
    handle: *mut PreparedHandle,
    kit: *mut Buffer,
    id: *mut Buffer,
) -> u32 {
    run(|| {
        if kit == id {
            return Err(Error::InvalidFormat);
        }
        // SAFETY: valid live handle and non-overlapping output objects are caller-owned.
        let (handle, kit, id) = unsafe {
            (
                handle.as_ref().ok_or(Error::InvalidFormat)?,
                empty_output(kit)?,
                empty_output(id)?,
            )
        };
        let prepared = handle.0.as_ref().ok_or(Error::State)?;
        output(kit, &prepared.recovery_kit()?);
        output(id, &prepared.vault_id().0);
        Ok(())
    })
}
/// # Safety
/// Follow the handle, callbacks and buffer lifetimes specified in the C header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_create(
    handle: *mut PreparedHandle,
    saved_kit: *const u8,
    kit_len: usize,
    callbacks: *const Callbacks,
    out: *mut *mut VaultHandle,
) -> u32 {
    run(|| {
        // SAFETY: caller supplies live, exclusive objects; helpers check null and bounds.
        let (handle, out, kit, adapters) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
                input(saved_kit, kit_len, RecoveryKit::SIZE)?,
                adapters(callbacks)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        handle
            .0
            .as_mut()
            .ok_or(Error::State)?
            .confirm_recovery(kit)?;
        let (callbacks, journal, backend) = adapters;
        let vault = handle
            .0
            .take()
            .ok_or(Error::State)?
            .create(journal, backend)?;
        *out = Box::into_raw(Box::new(VaultHandle { vault, callbacks }));
        Ok(())
    })
}
/// # Safety
/// Follow the handle, callbacks and buffer lifetimes specified in the C header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_load(
    id: *const u8,
    callbacks: *const Callbacks,
    out: *mut *mut VaultHandle,
) -> u32 {
    run(|| {
        // SAFETY: id is exactly 16 readable bytes; out is exclusive and initially null.
        let (id, out, adapters) = unsafe {
            (
                input(id, 16, 16)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
                adapters(callbacks)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let (callbacks, journal, backend) = adapters;
        let vault = Vault::load(
            Id(id.try_into().map_err(|_| Error::InvalidFormat)?),
            journal,
            backend,
        )?;
        *out = Box::into_raw(Box::new(VaultHandle { vault, callbacks }));
        Ok(())
    })
}
/// # Safety
/// Follow the handle, callbacks and buffer lifetimes specified in the C header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_restore(
    id: *const u8,
    kit: *const u8,
    kit_len: usize,
    secret: *const u8,
    secret_len: usize,
    callbacks: *const Callbacks,
    out: *mut *mut VaultHandle,
) -> u32 {
    run(|| {
        // SAFETY: inputs are readable and disjoint from the exclusive output slot.
        let (id, kit, password, out, adapters) = unsafe {
            (
                input(id, 16, 16)?,
                input(kit, kit_len, RecoveryKit::SIZE)?,
                password(secret, secret_len)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
                adapters(callbacks)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let kit = RecoveryKit::import(kit, Id(id.try_into().map_err(|_| Error::InvalidFormat)?))?;
        let (callbacks, journal, backend) = adapters;
        let vault = Vault::restore(&kit, password, journal, backend)?;
        *out = Box::into_raw(Box::new(VaultHandle { vault, callbacks }));
        Ok(())
    })
}
/// # Safety
/// Same contract as aven_crypto_restore, with explicit application password policy.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_restore_application(
    id: *const u8,
    kit: *const u8,
    kit_len: usize,
    secret: *const u8,
    secret_len: usize,
    callbacks: *const Callbacks,
    out: *mut *mut VaultHandle,
) -> u32 {
    run(|| {
        // SAFETY: inputs are readable and disjoint from the exclusive output slot.
        let (id, kit, password, out, adapters) = unsafe {
            (
                input(id, 16, 16)?,
                input(kit, kit_len, RecoveryKit::SIZE)?,
                password(secret, secret_len)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
                adapters(callbacks)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let kit = RecoveryKit::import(kit, Id(id.try_into().map_err(|_| Error::InvalidFormat)?))?;
        let (callbacks, journal, backend) = adapters;
        let vault = Vault::restore_application(&kit, password, journal, backend)?;
        *out = Box::into_raw(Box::new(VaultHandle { vault, callbacks }));
        Ok(())
    })
}
/// # Safety
/// Follow the command input, handle and output buffer contract in the C header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_command(
    handle: *mut VaultHandle,
    command: u32,
    secret: *const u8,
    secret_len: usize,
    auxiliary: *const u8,
    auxiliary_len: usize,
    out: *mut Buffer,
) -> u32 {
    run(|| {
        // SAFETY: caller holds exclusive handle and output; inputs are disjoint and readable.
        let (handle, secret, auxiliary, out) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                password(secret, secret_len)?,
                input(auxiliary, auxiliary_len, 1024)?,
                empty_output(out)?,
            )
        };
        match command {
            1 => handle.vault.recover(secret)?,
            2 => output(out, handle.vault.unlock(secret)?.as_bytes()),
            3 => handle.vault.begin_lock()?,
            4 => handle.vault.finish_lock()?,
            5 => handle.vault.change_password(
                secret,
                str::from_utf8(auxiliary).map_err(|_| Error::InvalidFormat)?,
            )?,
            6 => output(
                out,
                handle
                    .vault
                    .unlock_device(&mut ForeignKeys(handle.callbacks))?
                    .as_bytes(),
            ),
            7 => output(
                out,
                &handle
                    .vault
                    .enroll_device(secret, &mut ForeignKeys(handle.callbacks))?
                    .0,
            ),
            8 => handle.vault.disable_device(secret)?,
            9 => handle.vault.migrate(
                secret,
                Id(auxiliary.try_into().map_err(|_| Error::InvalidFormat)?),
            )?,
            10 => handle.vault.retire_migration_source(secret)?,
            11 => handle
                .vault
                .recover_device(&mut ForeignKeys(handle.callbacks))?,
            12 => {
                let kit = RecoveryKit::import(auxiliary, handle.vault.envelope()?.vault_id())?;
                handle.vault.recover_with_kit(&kit, secret)?;
            }
            13 => handle.vault.authenticate(secret)?,
            14 => handle
                .vault
                .authenticate_device(&mut ForeignKeys(handle.callbacks))?,
            15 => handle.vault.change_application_authentication(
                Some(secret),
                Some(str::from_utf8(auxiliary).map_err(|_| Error::InvalidFormat)?),
                &mut ForeignKeys(handle.callbacks),
            )?,
            16 | 17 => {
                if !auxiliary.is_empty() {
                    return Err(Error::InvalidFormat);
                }
                handle.vault.change_application_authentication(
                    if command == 17 { Some(secret) } else { None },
                    if command == 16 { Some(secret) } else { None },
                    &mut ForeignKeys(handle.callbacks),
                )?;
            }
            18 => {
                let kit = RecoveryKit::import(auxiliary, handle.vault.envelope()?.vault_id())?;
                handle.vault.recover_application_with_kit(&kit, secret)?;
            }
            _ => return Err(Error::InvalidFormat),
        }
        Ok(())
    })
}
/// # Safety
/// Handle is null or a live vault handle owned by this thread.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_status(handle: *const VaultHandle) -> u32 {
    // SAFETY: the caller guarantees pointer validity; null returns an invalid sentinel.
    unsafe { handle.as_ref() }.map_or(u32::MAX, |h| h.vault.status() as u32)
}
/// # Safety
/// Handle is null or a live vault handle owned by this thread. This is only a UI hint.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_authentication_policy(handle: *const VaultHandle) -> u32 {
    // SAFETY: the caller guarantees pointer validity; null returns an invalid sentinel.
    unsafe { handle.as_ref() }
        .and_then(|h| h.vault.envelope().ok())
        .map_or(u32::MAX, |e| match e.authentication_policy() {
            crate::AuthenticationPolicy::Password => 1,
            crate::AuthenticationPolicy::PasswordOrDevice => 2,
            crate::AuthenticationPolicy::Device => 3,
        })
}
/// # Safety
/// Handle is null or a live vault handle owned by this thread. Routing hint only.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_uses_hardware_authentication(
    handle: *const VaultHandle,
) -> u32 {
    // SAFETY: the caller guarantees pointer validity; null returns an invalid sentinel.
    unsafe { handle.as_ref() }
        .and_then(|h| h.vault.envelope().ok())
        .map_or(u32::MAX, |e| u32::from(e.hardware_options().is_some()))
}
/// # Safety
/// Pass the original live handle once, or null. Never use it afterward.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_prepared_free(handle: *mut PreparedHandle) {
    if !handle.is_null() {
        // SAFETY: pointer came from Box::into_raw in aven_crypto_prepare and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}
/// # Safety
/// Pass the original live handle once, or null. Callbacks remain valid until return.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_vault_free(handle: *mut VaultHandle) {
    if !handle.is_null() {
        // SAFETY: pointer came from this library and caller transfers sole ownership back.
        drop(unsafe { Box::from_raw(handle) });
    }
}
/// # Safety
/// Buffer is null, empty, or an unmodified buffer returned by this library, freed once.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_buffer_free(buffer: *mut Buffer) {
    // SAFETY: caller owns the output object exclusively; null is a no-op.
    if let Some(buffer) = unsafe { buffer.as_mut() } {
        if !buffer.data.is_null() {
            // SAFETY: pointer/length are the original boxed-slice allocation from output().
            let mut bytes =
                unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buffer.data, buffer.len)) };
            bytes.zeroize();
        }
        buffer.data = ptr::null_mut();
        buffer.len = 0;
    }
}

/// Optional built-in durable journal, usable by C callback implementations.
trait PersistentJournal: Journal + RetryJournal {}
impl<T: Journal + RetryJournal> PersistentJournal for T {}

pub struct JournalHandle {
    journal: Box<dyn PersistentJournal>,
}

#[no_mangle]
pub extern "C" fn aven_crypto_has_sqlite() -> u32 {
    u32::from(cfg!(feature = "sqlite"))
}

/// # Safety
/// Path is valid UTF-8, out is an exclusive null output slot; see the C header.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_journal_open(
    path: *const u8,
    len: usize,
    out: *mut *mut JournalHandle,
) -> u32 {
    run(|| {
        // SAFETY: path and output satisfy the exported buffer/ownership contract.
        let (path, out) = unsafe {
            (
                input(path, len, 32_768)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        if !out.is_null() || path.is_empty() || path.contains(&0) {
            return Err(Error::InvalidFormat);
        }
        let path = str::from_utf8(path).map_err(|_| Error::InvalidFormat)?;
        #[cfg(feature = "sqlite")]
        {
            let journal = Box::new(SqliteJournal::open(path)?);
            *out = Box::into_raw(Box::new(JournalHandle { journal }));
            Ok(())
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = path;
            Err(Error::Unavailable)
        }
    })
}
/// # Safety
/// Handle is live and exclusive; out is an empty SDK buffer output.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_journal_read(
    handle: *mut JournalHandle,
    previous: u32,
    out: *mut Buffer,
) -> u32 {
    let mut absent = false;
    let result = run(|| {
        // SAFETY: caller retains the live handle and provides a disjoint writable output.
        let (handle, out) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                empty_output(out)?,
            )
        };
        let bytes = match previous {
            0 => handle.journal.load()?,
            1 => handle.journal.previous()?,
            _ => return Err(Error::InvalidFormat),
        };
        match bytes {
            Some(bytes) => output(out, &bytes),
            None => absent = true,
        }
        Ok(())
    });
    if result == 0 && absent {
        2
    } else {
        result
    }
}
/// # Safety
/// Follow journal callback CAS pointer rules in the C header; handle is exclusive.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_journal_cas(
    handle: *mut JournalHandle,
    expected: *const u8,
    expected_len: usize,
    replacement: *const u8,
    replacement_len: usize,
) -> u32 {
    run(|| {
        // SAFETY: input regions are readable and disjoint from the exclusively owned handle.
        let (handle, old, new) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                input(expected, expected_len, Record::MAX_SIZE)?,
                input(replacement, replacement_len, Record::MAX_SIZE)?,
            )
        };
        handle
            .journal
            .compare_and_swap(if expected.is_null() { None } else { Some(old) }, new)
    })
}
/// # Safety
/// Transfer an original live SDK journal handle once, or pass null.
#[no_mangle]
pub unsafe extern "C" fn aven_crypto_journal_free(handle: *mut JournalHandle) {
    if !handle.is_null() {
        // SAFETY: pointer came from this library's Box::into_raw and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[path = "ffi_hardware.rs"]
pub mod hardware;
