# Integrating the SDK

Start with one `Vault` per encrypted storage instance. The application owns its UI and the decision to close consumers. The SDK owns the sequence of durable state changes. A backend adapter owns the mount, its process/guardian, filesystem identity and completion evidence.

## Rust

Implement `Backend`, and either use `SqliteJournal` or implement `Journal`. Each journal belongs to one vault. The backend acquires an exclusive lease in `acquire` and holds it for the object's lifetime. The lease must work across processes, not just Rust objects. A compare-and-swap journal prevents stale writes; it does not replace that lease.

Creation is deliberately in two steps. `PreparedVault::new` generates keys and returns an ID. `recovery_kit` exports the offline secret. Save it, read it back and call `confirm_recovery`. `create` then writes creation intent, asks the backend to create storage, confirms sealing and commits the locked state. If creation returns an error after intent was written, retain the kit and reload that journal. Do not start another vault over the same destination.

For an existing vault, call `Vault::load(expected_id, journal, backend)`. It starts in `RecoveryRequired` even if the journal says `Locked`. Call `recover(password)`, `recover_device(key_store)`, or `recover_with_kit(kit, new_password)` after ensuring the application has no consumers of a prior mount. Once reconciliation succeeds, `unlock(password)` or `unlock_device(key_store)` returns a mount path. Only a successful unlock grants access.

Password changes, device enrollment, migration and optional source retirement run while locked. `change_password(old, new)` verifies the old credential and the new wrap before committing. Device enrollment creates a new OS entry and verifies readback. It never deletes an old entry as part of a potentially ambiguous commit. Old/orphan entries can be inventoried and retired by an adapter after it proves they are no longer referenced by any retained recovery record.

## Lock ordering

1. Call `begin_lock`. Revoke the application's UI, new work and access to the cached mount path immediately, even if the journal write fails.
2. Ask Chromium to flush and close every consumer of this exact profile, including background storage, downloads, extensions and auxiliary views. The SDK cannot do this for you.
3. After confirmed drain, call `finish_lock`. Keep the UI in a sealing/error state while the backend is busy or cannot prove completion. Retry the same operation when that condition changes.
4. Treat only `Status::Locked` as completed sealing. If a journal error made the commit outcome uncertain, drain first, then `recover` and inspect the result.

Run these synchronous methods on one worker queue. Keep the UI responsive while Argon2, filesystem work or OS authentication is running. Rust borrows prevent simultaneous calls through one `Vault`, but a foreign binding must enforce that itself. Never reenter the SDK from a callback. Cancellation is an error result; it is not evidence that a partially started backend operation did nothing.

## C and C++

Build `staticlib` or `cdylib` and include `aven_crypto.h`. The header defines ABI version 1, callback signatures, numeric errors and ownership rules. `AvenCallbacks` supplies journal, backend and optional key-store operations. Callback pointers and context must remain alive until `aven_crypto_vault_free` returns. Check `aven_crypto_abi_version` before creating handles.

The default build also exposes `aven_crypto_journal_open/read/cas/free`. A C or Swift callback can delegate persistence to this built-in SQLite journal instead of implementing transactions again. Keep its handle in the callback context, copy returned bytes into the read callback buffer after checking capacity, free the SDK buffer, and close the journal after freeing the vault. `aven_crypto_has_sqlite` reports whether that adapter was compiled in.

`aven_crypto_prepare` returns an inert prepared handle. Export its kit and ID, save/read back the kit, then pass it to `aven_crypto_create`. Once confirmation succeeds, creation consumes the prepared enrollment even if a later backend step fails. Free the prepared handle afterward. On such a failure, load the existing journal and recover using its recorded ID; retain the kit.

All returned buffers use the SDK allocator. Initialize each output as `{NULL, 0}`, copy only what the host needs, then call `aven_crypto_buffer_free`. It wipes the allocation and clears the output object. Wipe any host copies of passwords and kits too. Input strings are exact UTF-8 bytes; the SDK performs no Unicode normalization or trimming. Apply no new normalization on a later unlock.

`aven_crypto_command` handles the operation codes in the header. Password change uses the current password as `secret` and the new password as `auxiliary`. Migration takes a 16-byte adapter-registered source ID as `auxiliary`. Unlock returns an absolute UTF-8 mount path. Device enrollment returns its 16-byte entry ID. Other successful commands return an empty buffer.

Errors are numeric and do not return secrets or raw OS diagnostics. Keep detailed adapter diagnostics in a separate, redacted host error channel. After an error, inspect the vault status. Code 255 means a caught Rust panic; discard the handle, drain any consumers and recover through a fresh handle. Invalid pointers, concurrent use, buffer overruns or a C++ exception crossing the C boundary are caller bugs and cannot be made safe by that panic handler.

The compiled [C fixture](../examples/c_smoke.c) exercises the actual exported functions. It is useful for binding work; its memory backend does not implement the production adapter contract.

## Swift and Objective-C

Use the C ABI, not Rust's internal layouts. [module.modulemap](../include/module.modulemap) exposes `CAvenCrypto`; [swift_smoke.swift](../examples/swift_smoke.swift) is a small import/ownership check. A Swift owner should keep the opaque handle, callbacks and context together, dispatch operations on a dedicated serial queue, and convert successful mount paths to file URLs only after the platform adapter has validated them.

Swift strings and `Data` may copy their storage. Keep password and recovery buffers short-lived and avoid logging interpolation, UI restoration, pasteboard copying or automatic state persistence. The SDK can wipe its own copies, not Swift's hidden copies. Objective-C/C++ shims can help control the lifetime of adapter secrets and callbacks.

## Platform build notes

For native builds, `cargo build --release --locked` uses the platform C compiler for SQLite. On Windows, prefer the MSVC Rust target used by the host application. The header uses standard C calling conventions and fixed-width status values; pointer lengths use `size_t`.

For a host-owned journal, build with `--no-default-features`. This removes SQLite and its C build dependency. Cross-compiling a static library can use `cargo rustc --release --locked --no-default-features --target TARGET --lib --crate-type staticlib`. Linking a dynamic library also needs the target linker and system libraries. A successful `cargo check` is not a linked or executed binary.

The shared metadata can move between platforms. APFS containers and cppcryptfs/gocryptfs storage are separate backend formats; a portable SDK does not make their files interchangeable. Cross-backend moves must go through a verified migration adapter while preserving the source.
