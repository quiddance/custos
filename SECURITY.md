# Security model

aven-crypto coordinates encrypted storage at rest. An attacker may obtain copies of the encrypted vault, its key envelope and its journal. They may alter, truncate, replay or remove those files. The host process, OS random source, selected cryptographic implementations, credential adapter and storage adapter are trusted while they are running.

## What the SDK enforces

- Passwords unwrap a random 256-bit root key. Password changes leave that root and the derived backend key intact.
- Argon2id parameters are bounded before memory allocation or expensive work. New passwords require at least 12 Unicode scalar values, at most 1024 UTF-8 bytes, and cannot be blank or entirely numeric. This rejects short passcodes; it does not measure password entropy.
- XChaCha20-Poly1305 authenticates key wraps. Domain-separated HMAC-SHA256 authenticates the whole envelope and journal, including lifecycle and migration intent.
- A parsed journal never grants access. Reopening always starts in `RecoveryRequired`; authentication and backend reconciliation come first.
- Access disappears from the SDK on `begin_lock`. `Locked` is reported only after the backend confirms flush, unmount and completion evidence, followed by a durable journal commit.
- No password, plaintext root key or backend key is persisted in the journal. Owned secret buffers and Argon2 scratch blocks are zeroized on drop.
- Credential enrollment reads the newly stored key back before it becomes an unlock route. Password and offline recovery remain independent routes.
- Migration records intent before copying and commits publication only after the adapter verifies and flushes its destination. Source retirement is explicit and separate.

The SDK authenticates its own metadata. Integrity protection for user-file contents depends on the selected filesystem backend; these MACs do not cover the profile files.

These statements depend on the adapter contracts being met. A callback that reports a successful flush without doing one defeats the durability contract. The SDK cannot prove that Chromium has closed a profile or that a returned path is a real encrypted mount; those checks belong to the owning layers.

## Recovery assumptions

Recovery from a lost envelope requires the offline kit, the vault identity, intact encrypted data, and any essential filesystem configuration or container metadata. Whole-device loss requires an independent backup of those files. Hardware that lies about flushes, unrecoverable filesystem damage, a lost recovery kit together with all usable credentials, and loss of backend encryption metadata can still make data unrecoverable.

The kit is a bearer secret, not a second authentication factor. Its checksum detects accidental damage. Anyone with the kit and a copy of the required storage artifacts can recover the vault. Password changes do not revoke an old kit, and disabling a device route does not revoke old snapshots of its envelope. Revoke a compromised root key by migrating into a fresh vault with a new kit, then handle retained backups according to the threat model.

The SDK does not prevent rollback of an entire previously valid journal and envelope. That needs a trusted monotonic state outside the attacker's control. It does reject tampered records, stale concurrent commits and unsupported future versions. It never automatically falls back to an old password or journal.

## Outside the boundary

An unlocked mount is plaintext to the authorized user and processes permitted by the OS. This SDK does not isolate data from malicious code running as that user, an administrator, the kernel, a debugger or a compromised application. OS swap, crash dumps, hibernation and copies made by foreign code need their own policy. Zeroization does not prove that no compiler, library, register or OS copy ever existed.

Browser downloads to external destinations, the clipboard, screenshots, explicit exports, old plaintext migration sources and historical backups are outside the vault. No secure erasure claim is made for SSD blocks or backups. Do not label an entire Chromium profile protected until routing, database shutdown, cache placement and crash tests establish that behavior in the actual browser.

The SQLite file contains readable identity, lifecycle and encrypted-key metadata. Put it in a private app-owned directory with appropriate Unix permissions or Windows ACLs. Its path and parent directories are trusted inputs; `SqliteJournal` is not an arbitrary-path admission API.

## Reporting a problem

A private vulnerability-reporting address is not configured yet. The maintainer must add a working private reporting route before the first public release. Do not put credentials, recovery kits or user profiles into an issue or a reproduction. Use a synthetic vault and include the version, platform, failure point and expected recovery behavior.

An independent security review and real backend failure testing are still required before protecting irreplaceable data.
