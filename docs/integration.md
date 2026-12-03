# Integrating the SDK

Start with one `Vault` per encrypted storage instance. The application owns its UI, file locations, and shutdown of anything using the vault. The SDK owns the sequence of durable state changes. A backend adapter owns the mount, its process/guardian, filesystem identity and completion evidence.

## Build and connect your application

Use Rust 1.89 or newer and a C compiler for bundled SQLite. From the repository root:

```sh
cargo build --release --locked
cargo doc --no-deps --open
```

Cargo produces a Rust library, a static library, and a dynamic library. For a Rust application using a sibling checkout, add this dependency:

```toml
[dependencies]
custos = { path = "../custos" }
zeroize = "1.9"
```

The example below also uses `zeroize` to clear the recovery readback buffer when it is dropped.

The default `sqlite` feature stores Custos's key and lifecycle metadata. Application databases stay in the encrypted mount; they are separate from this journal. Use `default-features = false` when supplying your own `Journal`.

| Application | Integration path |
| --- | --- |
| Rust | Use `Vault` with a `Backend` and a `Journal`; implement the native adapter contract or bridge an existing adapter. |
| Swift on macOS | Use the local `CustosMac` package and a signed guardian helper. Follow [macOS setup](macos.md#getting-started) before building the host. |
| C / C++ on Windows | Use the bundled `Client`, `Storage`, and `HardwareKeys` classes with the matching Rust DLL. See [Windows setup](../windows/README.md#getting-started). |
| Linux desktop applications | Run the [Linux filesystem owner](../linux/README.md#linux-filesystem-owner), which combines Custos, gocryptfs, and TPM credentials. |
| Other language bindings | Call the C API in [custos.h](../include/custos.h), preserving its threading, callback, and buffer ownership rules. |

The Rust API is version 0.1 and may change before a stable release. The C ABI and stored formats have independent versions. Pin the library and native adapter together when packaging an application.

## Device-bound modes

Use the [hardware authentication API](hardware-authentication.md) for biometric/OS-presence and password routes that must remain device-bound. It owns durable cooldowns and fallback decisions. The portable methods below remain compatible with v1/v2 vaults; they do not unlock v3.

## Rust

Implement `Backend`, and either use `SqliteJournal` or implement `Journal`. Each journal belongs to one vault. The backend acquires an exclusive lease in `acquire` and holds it for the object's lifetime. The lease must work across processes, not just Rust objects. A compare-and-swap journal prevents stale writes; it does not replace that lease.

Creation is deliberately in two steps. `PreparedVault::new` generates keys and returns an ID. `recovery_kit` exports the offline secret. Save it, read it back and call `confirm_recovery`. `create` then writes creation intent, asks the backend to create storage, confirms sealing and commits the locked state. If creation returns an error after intent was written, retain the kit and reload that journal. Do not start another vault over the same destination.

For an existing vault, call `Vault::load(expected_id, journal, backend)`. It starts in `RecoveryRequired` even if the journal says `Locked`. Call `recover(password)`, `recover_device(key_store)`, or `recover_with_kit(kit, new_password)` after ensuring the application has no consumers of a prior mount. Once reconciliation succeeds, `unlock(password)` or `unlock_device(key_store)` returns a mount path. Only a successful unlock grants access.

Password changes, device enrollment, migration and optional source retirement run while locked. `change_password(old, new)` verifies the old credential and the new wrap before committing. The default password-change and kit-reset APIs apply the default password policy, even after application-policy enrollment. Use `change_application_authentication`, `recover_application_with_kit`, or `restore_application` to select the application policy explicitly. Changing authentication replaces the normal route; `enroll_device` instead adds device access alongside an existing password. Device enrollment creates a new OS entry and verifies readback. It never deletes an old entry as part of a potentially ambiguous commit. Old/orphan entries can be inventoried and retired by an adapter after it proves they are no longer referenced by any retained recovery record.

## Portable password enrollment

Use this route when your application deliberately chooses password access without hardware binding. `PreparedVault::new` applies the default strong-password policy. For device-bound enrollment, use `PreparedVault::for_hardware` and the [authentication guide](hardware-authentication.md#rust-integration).

The application chooses where to save the recovery kit. This callback must write it to that destination and return the bytes read back from storage.

```rust
use custos::{Backend, Journal, PreparedVault, Result, Vault};

fn create<J: Journal, B: Backend>(
    journal: J,
    backend: B,
    password: &str,
    save_and_read_back: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vault<J, B>> {
    let mut prepared = PreparedVault::new(password)?;
    let kit = prepared.recovery_kit()?;
    let saved = zeroize::Zeroizing::new(save_and_read_back(&kit)?);
    prepared.confirm_recovery(&saved)?;
    prepared.create(journal, backend)
}
```

`PreparedVault::new` uses the default password policy. Applications that support shorter passwords or numeric passcodes must opt in through `PreparedVault::for_application(id, secret)`. Device-only enrollment uses `PreparedVault::for_device(id, key_store)` and verifies that the protected key can be read back. Every enrollment route requires a saved recovery kit. Read the [password policy and offline-guessing limits](../SECURITY.md) before choosing one.

A new vault is locked. Unlock returns the adapter's verified mount path; start application consumers only after it succeeds. To lock, call `begin_lock`, stop new work, drain open files and databases, then call `finish_lock`. Only `Status::Locked` means sealing has completed. Dropping a handle does not seal storage.

The [C example](../examples/c_smoke.c) exercises enrollment, device unlock, credential changes, seal retries, and recovery after metadata loss. Its memory backend is a test fixture and does not encrypt files.

## Application storage

Choose one vault for each independently locked dataset. A notes app might place documents, search indexes, attachments, and autosaves in the same mount. A database application must also account for its journal/WAL files, temporary storage, and connection pools. The SDK's own SQLite journal is separate from those databases.

Use the mount path only while the vault is unlocked. Do not fall back to an ordinary directory if mounting fails: writes there would be plaintext and could leave the application reading a different dataset on the next unlock. Decide explicitly which exports and external files are outside the vault.

## Lock ordering

1. Call `begin_lock`. Revoke the application's UI, new work and access to the cached mount path immediately, even if the journal write fails.
2. Flush and close everything using this vault: database connections, memory-mapped files, background writers, import/export jobs, and any helper processes. Wait for completion. The SDK cannot close application resources for you.
3. After confirmed drain, call `finish_lock`. Keep the UI in a sealing/error state while the backend is busy or cannot prove completion. Retry the same operation when that condition changes.
4. Treat only `Status::Locked` as completed sealing. If a journal error made the commit outcome uncertain, drain first, then `recover` and inspect the result.

Run these synchronous methods on one worker queue. Keep the UI responsive while Argon2, filesystem work or OS authentication is running. Rust borrows prevent simultaneous calls through one `Vault`, but a foreign binding must enforce that itself. Never reenter the active vault from a callback. The separately owned built-in journal handle may be used by its journal callbacks; it must not call back into the active vault. Cancellation is an error result; it is not evidence that a partially started backend operation did nothing.

## C and C++

Build `staticlib` or `cdylib` and include `custos.h`. The header defines ABI version 1, callback signatures, numeric errors and ownership rules. `CustosCallbacks` supplies journal, backend and optional key-store operations. Callback pointers and context must remain alive until `custos_vault_free` returns. Check `custos_abi_version` before creating handles.

The default build also exposes `custos_journal_open/read/cas/free`. A C or Swift callback can delegate persistence to this built-in SQLite journal instead of implementing transactions again. Keep its handle in the callback context, copy returned bytes into the read callback buffer after checking capacity, free the SDK buffer, and close the journal after freeing the vault. `custos_has_sqlite` reports whether that adapter was compiled in.

`custos_prepare` returns an inert prepared handle. Export its kit and ID, save/read back the kit, then pass it to `custos_create`. Once confirmation succeeds, creation consumes the prepared enrollment even if a later backend step fails. Free the prepared handle afterward. On such a failure, load the existing journal and recover using its recorded ID; retain the kit.

`custos_prepare_for_id` is additive to ABI 1. Supply an independently selected 16-byte vault ID and policy 1 for explicit application-secret enrollment or 2 for device-only enrollment. Policy 2 requires NULL/zero secret input and real key-store callbacks; it creates and authenticates a fresh device key before returning. `custos_validate_application_secret` exposes the matching UI validation. Existing `custos_prepare` keeps its strong default. No legacy key-adoption API exists.

All returned buffers use the SDK allocator. Initialize each output as `{NULL, 0}`, copy only what the host needs, then call `custos_buffer_free`. It wipes the allocation and clears the output object. Wipe any host copies of passwords and kits too. Input strings are exact UTF-8 bytes; the SDK performs no Unicode normalization or trimming. Apply no new normalization on a later unlock.

`custos_command` handles the operation codes in the header. Password change uses the current password as `secret` and the new password as `auxiliary`. Migration takes a 16-byte adapter-registered source ID as `auxiliary`. Unlock returns an absolute UTF-8 mount path. Device enrollment returns its 16-byte entry ID. Other successful commands return an empty buffer.

`CUSTOS_AUTHENTICATE` (13) and `CUSTOS_AUTHENTICATE_DEVICE` (14) check a fresh credential against an already-Unlocked vault. They verify envelope and record integrity and compare the recovered root with the retained session root. They return no mount/grant and do not mutate status, journal or backend. Wrong/cancelled credentials leave the existing session unchanged. Use them for privileged host actions such as removing protection; an existing unlocked session does not prove a newly supplied secret. Locked/recovery/sealing states refuse this operation.

Application-policy credential commands are additive to ABI 1:

| Command | `secret` | `auxiliary` | Result |
| --- | --- | --- | --- |
| `CUSTOS_CHANGE_APPLICATION_PASSWORD` (15) | Current password | New password | Replace the password using the application policy |
| `CUSTOS_SET_APPLICATION_PASSWORD_DEVICE` (16) | New password | Empty | Authenticate through the device key and replace device custody with a password |
| `CUSTOS_SET_DEVICE_AUTHENTICATION` (17) | Current password | Empty | Replace the password with a freshly stored and read-back device key |
| `CUSTOS_RECOVER_APPLICATION_WITH_KIT` (18) | New password | Saved kit | Reconcile pending work and reset the password using the application policy |

For damaged credential metadata, use `custos_restore_application` with the saved kit. These operations preserve the root and backend key. `custos_authentication_policy` only hints which form to display; its result is unauthenticated. The host must authenticate before committing its own credential-method metadata. Envelope versions 1/2, journal version 1, and kit version 1 retain their existing encodings.

Errors are numeric and do not return secrets or raw OS diagnostics. Keep detailed adapter diagnostics in a separate, redacted host error channel. After an error, inspect the vault status. Code 255 means a caught Rust panic; discard the handle, drain any consumers and recover through a fresh handle. Invalid pointers, concurrent use, buffer overruns or a C++ exception crossing the C boundary are caller bugs and cannot be made safe by that panic handler.

The compiled [C fixture](../examples/c_smoke.c) exercises the actual exported functions. It is useful for binding work; its memory backend does not implement the production adapter contract.

## Swift and Objective-C

Use the C ABI, not Rust's internal layouts. [module.modulemap](../include/module.modulemap) exposes `CCustos`; [swift_smoke.swift](../examples/swift_smoke.swift) is a small import/ownership check. A Swift owner should keep the opaque handle, callbacks and context together, dispatch operations on a dedicated serial queue, and convert successful mount paths to file URLs only after the platform adapter has validated them.

The bundled `CustosMac` package provides the serialized owner, APFS storage, and Secure Enclave credentials. `MacVault.prepare(secret:passwordFallback:authentication:)` selects password-only, presence with password fallback, or presence-only access. It returns a kit to save and read back before `create(savedRecovery:)`. Supply a fresh, unevaluated `LAContext` for each presence operation. `unlock` returns the adapter-validated `VaultMount`. See [macOS setup](macos.md) for mode selection, paths, signing, and removal ordering.

Swift strings and `Data` may copy their storage. Keep password and recovery buffers short-lived and avoid logging interpolation, UI restoration, pasteboard copying or automatic state persistence. The SDK can wipe its own copies, not Swift's hidden copies. Objective-C/C++ shims can help control the lifetime of adapter secrets and callbacks.

## Platform build notes

For native builds, `cargo build --release --locked` uses the platform C compiler for SQLite. On Windows, prefer the MSVC Rust target used by the host application. The header uses standard C calling conventions and fixed-width status values; pointer lengths use `size_t`.

For a host-owned journal, build with `--no-default-features`. This removes SQLite and its C build dependency. Cross-compiling a static library can use `cargo rustc --release --locked --no-default-features --target TARGET --lib --crate-type staticlib`. Linking a dynamic library also needs the target linker and system libraries. A successful `cargo check` is not a linked or executed binary.

The shared metadata can move between platforms. The encrypted files also need a compatible backend, matching key encoding, and supported format options. APFS images cannot be opened by cppcryptfs or gocryptfs. Those two overlay filesystems share format support upstream, but an SDK-level transfer still needs verification. See [platform differences](platforms.md) for migration and credential limits.

Linux integration is provided by the serialized native owner in
[linux/README.md](../linux/README.md#linux-filesystem-owner). It combines ABI 1
SQLite coordination, TPM2-TSS device/password custody and a gocryptfs storage
adapter. It requires a saved recovery kit before enrollment and consumer drain
between begin-lock and finish-lock. It does not implement native migration or
biometric presence. Both ARM64 and x86-64 packages use the same source and
versioned backend-key encoding. Package and test the native dependencies for each target architecture.

## Contributing

See [development checks and verification](testing.md) for test commands and revision-specific results. [Sources and provenance](provenance.md) records the public references and first-party code used by the SDK.

When updating an existing integration, follow the [Custos naming and compatibility notes](formats.md#custos-name-and-compatibility). Build and package the library and native bindings from the same source revision.
