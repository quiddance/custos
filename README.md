# aven-crypto

A Rust SDK for password-protected desktop vaults. It owns key management, authentication policy, recovery metadata and the lock/unlock state machine. A platform adapter supplies the encrypted filesystem and OS credential storage. The application closes its own databases and other consumers before sealing.

The intended stack is:

```text
Aven or another desktop application
    aven-crypto: vault API, keys, lifecycle, recovery journal, migration
        storage adapter                 credential adapter
        APFS / cppcryptfs / gocryptfs    Keychain / native credentials / Secret Service
```

**This is an initial SDK implementation, not a production-qualified encrypted filesystem.** The shared coordinator, key formats, SQLite journal and C ABI are implemented. Native storage and credential adapters are integration work; none is bundled here. APFS and cppcryptfs come from Aven's existing architecture. gocryptfs and Secret Service are proposed Linux adapter choices for this SDK. See [verification](docs/testing.md) for what has actually run.

## Recovery comes first

Each vault has a random root key. Changing a password rewraps that key; it does not change the backend unlock key or rewrite the user's files. Enrollment produces an offline recovery kit, and the caller must read it back before the SDK will create storage. The kit can rebuild lost password/device key metadata without the old machine's credential store.

That is a specific guarantee with limits. Recovery still needs intact ciphertext and the storage backend's essential format metadata. A recovery kit cannot repair a destroyed APFS container or missing gocryptfs filesystem configuration. Back up those artifacts too. The kit is itself a secret that grants access to the vault; keep it separately from the vault and ordinary logs.

Interrupted operations leave durable intent and remain retryable. Migration retains its source until the caller explicitly requests retirement after the destination has been verified and activated. A failed cleanup does not take a working vault away from the user.

## Start here

- [Integration guide](docs/integration.md): Rust, Swift and C/C++, ownership, threading and lock ordering.
- [Adapter contract](docs/adapters.md): the promises a storage or credential adapter must actually keep.
- [Recovery guide](docs/recovery.md): normal retries, damaged metadata, backups and migration.
- [Threat model](SECURITY.md): what this library protects and what it cannot promise.
- [Formats](docs/formats.md): persisted v1 formats, authentication and compatibility rules.
- [Tests and platform status](docs/testing.md): local evidence, CI and outstanding native checks.
- [Sources and provenance](docs/provenance.md), [dependency inventory](THIRD_PARTY.md).

## Build

Use Rust 1.89 or newer and a C compiler for bundled SQLite. Development checks currently use Rust 1.96.0.

```sh
cargo build --release --locked
cargo test --release --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --check
```

The default `sqlite` feature supplies `SqliteJournal`, a small transactional store for SDK metadata. It does not store or encrypt browser profiles. Use `--no-default-features` if the host supplies a `Journal`; that build uses pure Rust dependencies.

Cargo produces an `rlib`, a static library and a dynamic library. The C entry points are declared in [include/aven_crypto.h](include/aven_crypto.h). The formats and ABI are versioned, but the Rust API is still at 0.1 and may change before a stable release.

## Create a vault

This example leaves storage and UI decisions with the host. The save callback must write the kit to the user's chosen recovery destination and return bytes read from that destination.

```rust
use aven_crypto::{Backend, Journal, PreparedVault, Result, Vault};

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

A newly created vault is locked. Unlock returns the adapter's verified mount path. Start application consumers only after that call succeeds. For locking, call `begin_lock`, stop accepting new work, drain the consumers, and call `finish_lock`. Only `Status::Locked` means the adapter confirmed sealing. Dropping a handle does not count as sealing.

The [C fixture](examples/c_smoke.c) runs through enrollment, device unlock, a password change, seal retry and recovery after metadata loss. Its memory backend is deliberately a test double, not an encryption adapter.

## License

The SDK is available under MIT or Apache-2.0, at your option. Dependencies retain their own licenses. No APFS implementation, filesystem driver, cppcryptfs/gocryptfs source, or vendor SDK is redistributed here. Linking or shipping those components needs a separate license review.

Nothing in this repository is a security audit or a promise that data loss is impossible. See the named recovery assumptions and tests before integrating it with real user data.
