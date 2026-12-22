<p align="center">
  <a href="https://quid.dance/projects/custos/"><img src=".github/logo.svg" alt="Custos logo" width="112" height="112"></a>
</p>

<h1 align="center">Custos</h1>

<p align="center">
  <strong>Encrypted vaults for desktop apps</strong>
</p>

<p align="center">
  <a href="https://github.com/quiddance/custos/actions/workflows/ci.yml"><img src="https://github.com/quiddance/custos/actions/workflows/ci.yml/badge.svg?branch=main" alt="SDK checks CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.89%2B-baa4ff" alt="Rust 1.89 or later"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache%202.0-76e0c9" alt="MIT or Apache 2.0"></a>
</p>

<p align="center">
  <a href="https://quid.dance/docs/custos/">Documentation</a> &nbsp;·&nbsp;
  <a href="#getting-started">Quick start</a> &nbsp;·&nbsp;
  <a href="docs/platforms.md">Platforms</a> &nbsp;·&nbsp;
  <a href="docs/recovery.md">Recovery</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

---

Custos gives a desktop app a directory it can unlock and lock. A notes app, for example, can put its SQLite database, transaction journals and attachments in one vault. Once Custos verifies the mount, the app opens those files with its usual filesystem and database APIs.

The Rust SDK coordinates credentials and recovery across macOS, Windows and Linux. Each platform adapter handles encrypted storage and device keys. If a crash interrupts an unlock or a password change, Custos checks the recorded operation against the storage it finds on restart.

## Getting started

You need Rust 1.89 or later and a C compiler for the bundled SQLite library. From the repository root, build the SDK and open the local API reference.

```sh
cargo build --release --locked
cargo doc --no-deps --open
```

Choose the adapter for [macOS](docs/macos.md), [Windows](windows/README.md) or [Linux](linux/README.md). The [integration guide](docs/integration.md) covers the Rust API, [C interface](include/custos.h) and [Swift package](Package.swift) for macOS. Start with disposable data and verify that you can reopen the vault after a restart.

## What belongs in a vault

Group files that should lock together. An editor can keep each workspace in a separate vault, while a media library can keep originals, thumbnails and search indexes together. The app must stop background work and close its files before locking.

Temporary files, exports and copies written elsewhere need their own protection. While a vault is open, any process with the necessary OS permissions can read its contents. Custos cannot protect the files from a compromised app or operating system.

## How a vault works

```text
Your application
    UI, documents, databases, background work
                        |
                      Custos
    credentials, keys, lock state, recovery records
                        |
             Native platform adapters
    encrypted filesystem + protected device keys
```

Each vault gets a random root key. Custos derives separate keys for storage and for authenticating its own metadata. The user's password or device credential protects access to that root; it is not the filesystem's encryption key. Changing a password replaces that protection while keeping the data key and recovery kit intact.

Unlocking checks the credential, authenticates the vault's metadata, and verifies the encrypted mount before returning access. When locking, the application first stops new work and closes its files and databases. Custos reports the vault as locked only after storage has flushed its writes, unmounted, and saved the completion record.

On restart, Custos reconciles the actual storage with its recorded operation before granting access. A saved "locked" label or a missing mount path is not enough. If a resource is busy or its identity is uncertain, the operation stops and preserves the data for recovery.

## How Custos protects access

Device-bound vaults require a hardware-protected secret for every normal unlock. A password alone cannot open a copy of the vault on another computer. Password fallback uses its own hardware-protected secret, so enabling it keeps that device binding.

On platforms that support authenticated key use, applications can offer OS authentication with password fallback, OS authentication alone, or password-only access bound to the device. OS authentication may allow a fingerprint, an OS PIN, or the system password, depending on the selected policy and hardware. Custos reports which methods are available and refuses unsupported policies instead of silently switching to weaker protection.

Failed attempts receive increasing delays that survive application restarts. With a fallback enrolled, repeated OS-authentication failures require the application password. These delays protect attempts made through the application. Hardware binding protects against guessing from copied vault files; the two serve different purposes.

Custos uses Argon2id for password derivation, HKDF-SHA256 for separate key purposes, XChaCha20-Poly1305 to encrypt and authenticate wrapped keys, and HMAC-SHA256 to authenticate its key and operation metadata. The selected filesystem provides encryption and any integrity protection for file contents. See the [security model](SECURITY.md) for the protection boundaries.

Portable password vaults are also available for applications that choose access without a hardware dependency. Their copied key metadata can be attacked by guessing passwords offline, so they need a strong password. Custos does not select this mode automatically when hardware is unavailable.

## Security on each platform

| Platform | Encrypted storage | Device key protection and authentication |
| --- | --- | --- |
| macOS | Encrypted APFS disk image | Explicit portable password enrollment is available. Secure Enclave protects device keys; Keychain stores protected key material. Supported policies allow Touch ID or OS authentication, with an optional application-password fallback. |
| Windows | cppcryptfs with Dokany | TPM-backed keys protect password access; Credential Manager stores the encrypted wrapping secrets. Windows Hello is not currently a supported unlock option. |
| Linux | gocryptfs with FUSE | TPM2-TSS binds password access to the machine's TPM. The bundled adapter does not provide biometric unlock. |

The shared vault and recovery model stays the same, but hardware availability, native dependencies, and storage portability differ. The [platform guide](docs/platforms.md) explains how to choose and package an adapter.

## Recovery is part of creating a vault

Before a vault can be created, the application must save its recovery kit, read it back, and confirm that it matches. The kit can restore access after a forgotten password, lost device credential, or damaged key metadata. It can also bind an intact vault to a new computer's hardware.

Keep the kit separately from a complete backup of the vault. Recovery needs both the encrypted files and their essential filesystem metadata. The kit cannot repair destroyed data or replace a missing filesystem configuration. Anyone with the kit and those storage files can recover the vault, so treat the kit as a secret.

Moving computers also requires a compatible storage backend. A recovery kit does not convert an APFS image into a Windows or Linux filesystem. Custos's bundled adapters do not provide a universal export/import package; applications must handle that transfer and verify the restored data before retiring the original. The [recovery guide](docs/recovery.md) covers backups, device replacement, and interrupted operations.

## Guides and reference

- [Integration](docs/integration.md): build setup, language bindings, and the vault lifecycle.
- [Authentication](docs/hardware-authentication.md): credential modes, fallback, and unlock delays.
- [Platform differences](docs/platforms.md): native dependencies, permissions, and compatibility.
- [Recovery](docs/recovery.md): backup contents, lost credentials, and moving computers.
- [Security model](SECURITY.md): what Custos protects and what the application must protect.
- [Adapter contract](docs/adapters.md): connecting another storage or credential backend.
- [Format reference](docs/formats.md): stored keys, journals, and recovery kits.
- [Dependencies and licenses](THIRD_PARTY.md): components used by the library and native adapters.

## License

Custos is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Native filesystem dependencies retain their own licenses and packaging requirements.
