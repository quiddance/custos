//! Additive ABI-1 hardware authentication API. All handles remain thread-confined.
use super::*;

pub type HardwareKeyCallback =
    unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, *mut u8) -> u32;
pub type RetryReadCallback =
    unsafe extern "C" fn(*mut c_void, *const u8, *mut u8, usize, *mut usize) -> u32;
pub type RetryCasCallback =
    unsafe extern "C" fn(*mut c_void, *const u8, *const u8, usize, *const u8, usize) -> u32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HardwareCallbacks {
    pub abi_version: u32,
    pub context: *mut c_void,
    pub key: Option<HardwareKeyCallback>,
    pub retry_read: Option<RetryReadCallback>,
    pub retry_cas: Option<RetryCasCallback>,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HardwareRequest {
    pub operation: u32,
    pub credential: u32,
    pub mode: u32,
    pub presence: u32,
    pub failures_before_fallback: u32,
    pub initial_delay_seconds: u32,
    pub maximum_delay_seconds: u32,
    pub now_seconds: u64,
}
impl HardwareRequest {
    fn options(self) -> Result<HardwareOptions> {
        let mode = match self.mode {
            1 => HardwareMode::PresenceWithPassword,
            2 => HardwareMode::PresenceOnly,
            3 => HardwareMode::PasswordOnly,
            _ => return Err(Error::InvalidFormat),
        };
        let presence = match self.presence {
            2 => HardwareProtection::Biometric,
            3 => HardwareProtection::UserPresence,
            _ => return Err(Error::InvalidFormat),
        };
        let options = HardwareOptions {
            mode,
            presence,
            retries: RetryPolicy {
                presence_failures_before_fallback: self.failures_before_fallback,
                initial_delay_seconds: self.initial_delay_seconds,
                maximum_delay_seconds: self.maximum_delay_seconds,
            },
        };
        options.validate()?;
        Ok(options)
    }
    fn credential(self, secret: &str) -> Result<HardwareCredential<'_>> {
        match self.credential {
            1 => Ok(HardwareCredential::Password(secret)),
            2 if secret.is_empty() => Ok(HardwareCredential::Presence),
            _ => Err(Error::InvalidFormat),
        }
    }
}
#[repr(C)]
#[derive(Default)]
pub struct HardwareAvailability {
    pub mode: u32,
    pub presence: u32,
    pub password_enabled: u32,
    pub presence_enabled: u32,
    pub fallback_required: u32,
    pub password_retry_after_seconds: u64,
    pub presence_retry_after_seconds: u64,
}
struct ForeignHardware(HardwareCallbacks);
impl ForeignHardware {
    fn call(
        &mut self,
        operation: u32,
        protection: u32,
        id: Id,
        bytes: &mut [u8; 32],
    ) -> Result<()> {
        // SAFETY: validated callback borrows live ID/secret buffers for this call only.
        callback_result(unsafe {
            (self.0.key.ok_or(Error::Unavailable)?)(
                self.0.context,
                operation,
                protection,
                id.0.as_ptr(),
                bytes.as_mut_ptr(),
            )
        })
    }
}
impl HardwareKeyStore for ForeignHardware {
    fn capabilities(&mut self) -> Result<HardwareCapabilities> {
        let mut flags = Zeroizing::new([0; 32]);
        self.call(3, 0, Id([0; 16]), &mut flags)?;
        if flags[0] & !7 != 0 {
            return Err(Error::InvalidFormat);
        }
        Ok(HardwareCapabilities {
            device: flags[0] & 1 != 0,
            biometric: flags[0] & 2 != 0,
            user_presence: flags[0] & 4 != 0,
        })
    }
    fn store_new(&mut self, id: Id, protection: HardwareProtection, key: &SecretKey) -> Result<()> {
        self.call(2, protection as u32, id, &mut Zeroizing::new(*key.expose()))
    }
    fn load(&mut self, id: Id, protection: HardwareProtection) -> Result<SecretKey> {
        let mut bytes = Zeroizing::new([0; 32]);
        self.call(1, protection as u32, id, &mut bytes)?;
        SecretKey::from_bytes(&bytes[..])
    }
}
struct ForeignRetries(HardwareCallbacks);
impl RetryJournal for ForeignRetries {
    fn read_retry(&mut self, epoch: Id) -> Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; 1024];
        let mut len = 0;
        // SAFETY: validated callback/context and bounded output stay live for the call.
        let code = unsafe {
            (self.0.retry_read.ok_or(Error::Unavailable)?)(
                self.0.context,
                epoch.0.as_ptr(),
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
    fn cas_retry(&mut self, epoch: Id, expected: Option<&[u8]>, next: &[u8]) -> Result<()> {
        let (old, len) = expected.map_or((ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        // SAFETY: immutable input buffers are borrowed for this synchronous callback only.
        callback_result(unsafe {
            (self.0.retry_cas.ok_or(Error::Unavailable)?)(
                self.0.context,
                epoch.0.as_ptr(),
                old,
                len,
                next.as_ptr(),
                next.len(),
            )
        })
    }
}
unsafe fn hardware(callbacks: *const HardwareCallbacks) -> Result<HardwareCallbacks> {
    // SAFETY: caller provides a readable callback struct.
    let callbacks = *unsafe { callbacks.as_ref() }.ok_or(Error::InvalidFormat)?;
    if callbacks.abi_version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    if callbacks.key.is_none() || callbacks.retry_read.is_none() || callbacks.retry_cas.is_none() {
        return Err(Error::Unavailable);
    }
    Ok(callbacks)
}
unsafe fn request(value: *const HardwareRequest) -> Result<HardwareRequest> {
    // SAFETY: caller provides a readable request struct.
    unsafe { value.as_ref() }
        .copied()
        .ok_or(Error::InvalidFormat)
}
unsafe fn id(value: *const u8) -> Result<Id> {
    // SAFETY: caller provides 16 readable ID bytes.
    Ok(Id(unsafe { input(value, 16, 16)? }
        .try_into()
        .map_err(|_| Error::InvalidFormat)?))
}

/// # Safety
/// Inputs are readable, disjoint from the exclusive null output slot. Callbacks
/// obey the C header and remain alive for the entire synchronous call.
#[no_mangle]
pub unsafe extern "C" fn custos_prepare_hardware(
    vault_id: *const u8,
    req: *const HardwareRequest,
    secret: *const u8,
    len: usize,
    callbacks: *const HardwareCallbacks,
    out: *mut *mut PreparedHandle,
) -> u32 {
    run(|| {
        // SAFETY: forwarded input and output contracts from the C header.
        let (id, req, secret, cb, out) = unsafe {
            (
                id(vault_id)?,
                request(req)?,
                password(secret, len)?,
                hardware(callbacks)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let options = req.options()?;
        if !options.mode.password() && !secret.is_empty() {
            return Err(Error::InvalidFormat);
        }
        let prepared = PreparedVault::for_hardware(
            id,
            options,
            options.mode.password().then_some(secret),
            &mut ForeignHardware(cb),
            &mut ForeignRetries(cb),
        )?;
        *out = Box::into_raw(Box::new(PreparedHandle(Some(prepared))));
        Ok(())
    })
}
/// # Safety
/// The vault is exclusively held. Inputs, callbacks and empty output obey the C header.
#[no_mangle]
pub unsafe extern "C" fn custos_hardware_command(
    handle: *mut VaultHandle,
    callbacks: *const HardwareCallbacks,
    req: *const HardwareRequest,
    secret: *const u8,
    secret_len: usize,
    auxiliary: *const u8,
    auxiliary_len: usize,
    out: *mut Buffer,
) -> u32 {
    run(|| {
        // SAFETY: caller supplies a live exclusive handle and nonoverlapping input/output.
        let (handle, cb, req, secret, extra, out) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                hardware(callbacks)?,
                request(req)?,
                password(secret, secret_len)?,
                input(auxiliary, auxiliary_len, 1024)?,
                empty_output(out)?,
            )
        };
        let mut keys = ForeignHardware(cb);
        let mut retries = ForeignRetries(cb);
        match req.operation {
            1 => handle.vault.recover_hardware(
                req.credential(secret)?,
                &mut keys,
                &mut retries,
                req.now_seconds,
            )?,
            2 => output(
                out,
                handle
                    .vault
                    .unlock_hardware(
                        req.credential(secret)?,
                        &mut keys,
                        &mut retries,
                        req.now_seconds,
                    )?
                    .as_bytes(),
            ),
            3 => handle.vault.authenticate_hardware(
                req.credential(secret)?,
                &mut keys,
                &mut retries,
                req.now_seconds,
            )?,
            4 | 5 => {
                let options = req.options()?;
                let replacement = str::from_utf8(extra).map_err(|_| Error::InvalidFormat)?;
                if !options.mode.password() && !extra.is_empty() {
                    return Err(Error::InvalidFormat);
                }
                let replacement = options.mode.password().then_some(replacement);
                if req.operation == 4 {
                    handle.vault.bind_hardware(
                        secret,
                        options,
                        replacement,
                        &mut keys,
                        &mut retries,
                    )?;
                } else {
                    handle.vault.change_hardware_authentication(
                        req.credential(secret)?,
                        options,
                        replacement,
                        &mut keys,
                        &mut retries,
                        req.now_seconds,
                    )?;
                }
            }
            6 => {
                let options = req.options()?;
                if !options.mode.password() && !secret.is_empty() {
                    return Err(Error::InvalidFormat);
                }
                let kit = RecoveryKit::import(extra, handle.vault.envelope()?.vault_id())?;
                handle.vault.recover_hardware_with_kit(
                    &kit,
                    options,
                    options.mode.password().then_some(secret),
                    &mut keys,
                    &mut retries,
                )?;
            }
            7 => handle.vault.migrate_hardware(
                req.credential(secret)?,
                Id(extra.try_into().map_err(|_| Error::InvalidFormat)?),
                &mut keys,
                &mut retries,
                req.now_seconds,
            )?,
            8 => handle.vault.retire_migration_source_hardware(
                req.credential(secret)?,
                &mut keys,
                &mut retries,
                req.now_seconds,
            )?,
            9 => output(
                out,
                handle
                    .vault
                    .recover_and_unlock_hardware(
                        req.credential(secret)?,
                        &mut keys,
                        &mut retries,
                        req.now_seconds,
                    )?
                    .as_bytes(),
            ),
            _ => return Err(Error::InvalidFormat),
        }
        Ok(())
    })
}
/// # Safety
/// Live handle, synchronous callbacks and exclusive writable output; the result is a UI hint.
#[no_mangle]
pub unsafe extern "C" fn custos_hardware_availability(
    handle: *const VaultHandle,
    callbacks: *const HardwareCallbacks,
    now: u64,
    out: *mut HardwareAvailability,
) -> u32 {
    run(|| {
        // SAFETY: caller maintains lifetime and nonaliasing of all arguments.
        let (handle, cb, out) = unsafe {
            (
                handle.as_ref().ok_or(Error::InvalidFormat)?,
                hardware(callbacks)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        *out = HardwareAvailability::default();
        let options = handle
            .vault
            .envelope()?
            .hardware_options()
            .ok_or(Error::Unavailable)?;
        let state = handle
            .vault
            .unlock_availability(&mut ForeignRetries(cb), now)?;
        *out = HardwareAvailability {
            mode: options.mode as u32,
            presence: options.presence as u32,
            password_enabled: state.password_enabled.into(),
            presence_enabled: state.presence_enabled.into(),
            fallback_required: state.fallback_required.into(),
            password_retry_after_seconds: state.password_retry_after_seconds,
            presence_retry_after_seconds: state.presence_retry_after_seconds,
        };
        Ok(())
    })
}
/// # Safety
/// Valid ID, saved kit and UTF-8 password; both callback structs remain live; out is a null slot.
#[no_mangle]
pub unsafe extern "C" fn custos_restore_hardware(
    vault_id: *const u8,
    kit: *const u8,
    kit_len: usize,
    req: *const HardwareRequest,
    secret: *const u8,
    len: usize,
    callbacks: *const Callbacks,
    hardware_callbacks: *const HardwareCallbacks,
    out: *mut *mut VaultHandle,
) -> u32 {
    run(|| {
        // SAFETY: all regions are readable/writable as documented and do not overlap.
        let (id, kit_bytes, req, secret, cb, hw, out) = unsafe {
            (
                id(vault_id)?,
                input(kit, kit_len, RecoveryKit::SIZE)?,
                request(req)?,
                password(secret, len)?,
                callbacks
                    .as_ref()
                    .copied()
                    .ok_or(Error::InvalidFormat)?
                    .validate()?,
                hardware(hardware_callbacks)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let kit = RecoveryKit::import(kit_bytes, id)?;
        let options = req.options()?;
        if !options.mode.password() && !secret.is_empty() {
            return Err(Error::InvalidFormat);
        }
        let vault = Vault::restore_hardware(
            &kit,
            options,
            options.mode.password().then_some(secret),
            ForeignJournal(cb),
            ForeignBackend {
                callbacks: cb,
                id,
                acquired: false,
            },
            &mut ForeignHardware(hw),
            &mut ForeignRetries(hw),
        )?;
        *out = Box::into_raw(Box::new(VaultHandle {
            vault,
            callbacks: cb,
        }));
        Ok(())
    })
}
/// # Safety
/// Live exclusive SQLite journal handle, readable ID, and empty buffer output.
#[no_mangle]
pub unsafe extern "C" fn custos_retry_read(
    handle: *mut JournalHandle,
    epoch: *const u8,
    out: *mut Buffer,
) -> u32 {
    let mut absent = false;
    let code = run(|| {
        // SAFETY: caller retains the handle, ID and exclusive output.
        let (handle, epoch, out) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                id(epoch)?,
                empty_output(out)?,
            )
        };
        if let Some(bytes) = handle.journal.read_retry(epoch)? {
            output(out, &bytes);
        } else {
            absent = true;
        }
        Ok(())
    });
    if code == 0 && absent {
        2
    } else {
        code
    }
}
/// # Safety
/// Follow the journal CAS contract; expected/replacement are bounded to 1024 bytes.
#[no_mangle]
pub unsafe extern "C" fn custos_retry_cas(
    handle: *mut JournalHandle,
    epoch: *const u8,
    expected: *const u8,
    expected_len: usize,
    next: *const u8,
    next_len: usize,
) -> u32 {
    run(|| {
        // SAFETY: caller supplies valid nonoverlapping buffers and exclusive journal access.
        let (handle, epoch, old, next) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                id(epoch)?,
                input(expected, expected_len, 1024)?,
                input(next, next_len, 1024)?,
            )
        };
        handle.journal.cas_retry(
            epoch,
            if expected.is_null() { None } else { Some(old) },
            next,
        )
    })
}

// Portable password enrollment opts into the same durable host-side throttle.
// No hardware key callback participates. An attacker with a copy of the files
// is outside this online protection boundary.
fn portable_options() -> HardwareOptions {
    HardwareOptions {
        mode: HardwareMode::PasswordOnly,
        presence: HardwareProtection::UserPresence,
        retries: RetryPolicy::default(),
    }
}
unsafe fn retry_callbacks(cb: *const HardwareCallbacks) -> Result<ForeignRetries> {
    // SAFETY: caller supplies a live callback table for this call.
    let cb = *unsafe { cb.as_ref() }.ok_or(Error::InvalidFormat)?;
    if cb.abi_version != 1 || cb.retry_read.is_none() || cb.retry_cas.is_none() {
        return Err(Error::Unavailable);
    }
    Ok(ForeignRetries(cb))
}
fn portable_id(handle: &VaultHandle) -> Result<Id> {
    let envelope = handle.vault.envelope()?;
    if envelope.hardware_options().is_some()
        || envelope.authentication_policy() != AuthenticationPolicy::Password
    {
        return Err(Error::Unavailable);
    }
    Ok(envelope.vault_id())
}
/// # Safety
/// Readable UTF-8 input as for custos_prepare.
#[no_mangle]
pub unsafe extern "C" fn custos_validate_portable_password(secret: *const u8, len: usize) -> u32 {
    // SAFETY: caller supplies a bounded readable input.
    run(|| crate::envelope::validate_new_password(unsafe { password(secret, len)? }))
}
/// # Safety
/// Fresh readable 16-byte ID, borrowed password, callbacks and exclusive null output.
#[no_mangle]
pub unsafe extern "C" fn custos_prepare_portable(
    vault_id: *const u8,
    secret: *const u8,
    len: usize,
    callbacks: *const HardwareCallbacks,
    out: *mut *mut PreparedHandle,
) -> u32 {
    run(|| {
        // SAFETY: caller owns non-overlapping live buffers and callback context.
        let (id, secret, mut retries, out) = unsafe {
            (
                id(vault_id)?,
                password(secret, len)?,
                retry_callbacks(callbacks)?,
                out.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        if !out.is_null() {
            return Err(Error::InvalidFormat);
        }
        let prepared = PreparedVault::for_password(id, secret)?;
        crate::retry::initialize(&mut retries, id)?;
        *out = Box::into_raw(Box::new(PreparedHandle(Some(prepared))));
        Ok(())
    })
}
/// # Safety
/// Live thread-confined handle, retry callbacks and exclusive wait output.
#[no_mangle]
pub unsafe extern "C" fn custos_portable_wait(
    handle: *const VaultHandle,
    callbacks: *const HardwareCallbacks,
    now: u64,
    wait: *mut u64,
) -> u32 {
    run(|| {
        // SAFETY: caller retains all pointers for this call.
        let (handle, mut retries, wait) = unsafe {
            (
                handle.as_ref().ok_or(Error::InvalidFormat)?,
                retry_callbacks(callbacks)?,
                wait.as_mut().ok_or(Error::InvalidFormat)?,
            )
        };
        *wait = crate::retry::availability(
            &mut retries,
            portable_id(handle)?,
            portable_options(),
            now,
        )?
        .password_retry_after_seconds;
        Ok(())
    })
}
/// # Safety
/// Same exclusive handle and non-overlapping buffer contract as custos_command.
/// The retry callbacks and their context remain valid throughout this call.
#[no_mangle]
pub unsafe extern "C" fn custos_portable_command(
    handle: *mut VaultHandle,
    callbacks: *const HardwareCallbacks,
    now: u64,
    operation: u32,
    secret: *const u8,
    len: usize,
    auxiliary: *const u8,
    auxiliary_len: usize,
    out: *mut Buffer,
) -> u32 {
    run(|| {
        // SAFETY: same caller contract as the other command entry points.
        let (handle, mut retries, secret, extra, out) = unsafe {
            (
                handle.as_mut().ok_or(Error::InvalidFormat)?,
                retry_callbacks(callbacks)?,
                password(secret, len)?,
                input(auxiliary, auxiliary_len, 1024)?,
                empty_output(out)?,
            )
        };
        let id = portable_id(handle)?;
        if operation == 12 {
            let kit = RecoveryKit::import(extra, id)?;
            handle.vault.recover_with_kit(&kit, secret)?;
            return crate::retry::reset_after_recovery(&mut retries, id);
        }
        let path = crate::retry::attempt(&mut retries, id, portable_options(), false, now, || {
            match operation {
                1 => handle.vault.recover(secret)?,
                2 => {
                    return handle
                        .vault
                        .unlock(secret)
                        .map(|path| Some(path.to_owned()))
                }
                5 => handle.vault.change_password(
                    secret,
                    str::from_utf8(extra).map_err(|_| Error::InvalidFormat)?,
                )?,
                13 => handle.vault.authenticate(secret)?,
                _ => return Err(Error::InvalidFormat),
            }
            Ok(None)
        })?;
        if let Some(path) = path {
            output(out, path.as_bytes());
        }
        Ok(())
    })
}
