# Sources and provenance

Research and implementation date: 29 November 2026. This is the initial independently authored Rust implementation. It has not been extracted from a proprietary binary or declared independently audited.

## Behavioral requirements

The project owner requested a shared encrypted-storage SDK for Aven's desktop platforms. The revised architecture places the public vault API, key management, authentication policy, lifecycle, recovery journal, migration and integrity in the SDK, with storage and credential adapters below it. Chromium integration remains in Aven. Recovery from software failures, portable compilation and useful integration documentation are explicit requirements.

The owner supplied an Aven Windows encryption architecture report for the `codex/windows-linux-port` source snapshot. It described APFS storage on macOS, cppcryptfs/Dokany on Windows, password-wrapped backend keys, an alias-recovery gap and missing/early completion evidence. It also identified absent password rewrapping and lost-envelope recovery. These are reference claims from a read-only source report, not runtime findings independently reproduced by this SDK task. They informed the retry, receipt, credential-change and recovery tests; existing Aven platform code was not copied into this repository.

The supplied layer diagram is architecture context. Its layout, colors and measurements are not product requirements. Linux gocryptfs and Secret Service adapter behavior remains unverified in this SDK.

Own Aven sources inspected for integration context included `PrivateSpaces.swift`, the design and UI-behavior documentation, and the code-style guide. No browser source or real profile data was changed. No REA or proprietary binary-analysis material was used.

## Permitted implementation sources

- [RustCrypto chacha20poly1305 0.10.1](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/): XChaCha20-Poly1305 API, nonce size, supported processor assumptions and licensing. The project's cited audit covers upstream primitives; it does not audit this SDK or every later dependency version.
- [RustCrypto Argon2 0.5.3](https://docs.rs/argon2/0.5.3/argon2/) and [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html): Argon2id API and parameter tradeoffs. The SDK uses its documented explicit-memory API so scratch blocks can be zeroized; the selected one-lane profile is an SDK choice, not a claim to use every RFC recommendation unchanged.
- [HKDF 0.12.4](https://docs.rs/hkdf/0.12.4/hkdf/) and [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html): domain-separated key derivation and test case 1.
- [getrandom 0.2.17](https://docs.rs/getrandom/0.2.17/getrandom/): platform OS random sources and error behavior.
- [zeroize](https://docs.rs/zeroize/1.9.0/zeroize/): owned-memory cleanup and its limits. The resolved patch version is recorded in Cargo.lock.
- [SQLite atomic commit](https://www.sqlite.org/atomiccommit.html) and [rusqlite](https://docs.rs/rusqlite/0.43.0/rusqlite/): transactional metadata persistence. Crash tests exercise SDK use of SQLite; they are not exhaustive hardware power-loss validation.
- [Rust C interoperability](https://doc.rust-lang.org/stable/embedded-book/interoperability/rust-with-c.html): C ABI, static libraries and header ownership.

`src/crypto.rs` and `src/envelope.rs` use the RustCrypto APIs. `src/journal.rs` owns versioned journal encoding and SQLite persistence. `src/vault.rs` owns SDK transitions. `src/ffi.rs` and `include/aven_crypto.h` define the foreign-language boundary.

No third-party artwork or UI assets are included. Dependency identities, versions and declared licenses are listed in THIRD_PARTY.md. Native backend licensing, platform permissions, trademark review and release qualification remain separate work before publication or distribution.
