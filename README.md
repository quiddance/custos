# Crypto

Crypto adds encrypted vaults to desktop applications on macOS, Windows, and Linux. A vault holds the files that belong together: documents and attachments, a database and its indexes, or an entire project workspace. Users unlock it when they need their data and lock it when they are done.

Crypto handles the security around that workflow: protecting keys, checking credentials, recording interrupted operations, and recovering access when a password or device is lost. Applications use the same vault model across platforms, with native storage and key protection underneath.

## Why Crypto exists

Encrypting files is only part of keeping application data safe. An application also needs to know when it can open those files, how to close them without losing writes, and what to do when a crash interrupts a password change or an unlock. Losing access to intact data is a failure too.

Crypto brings these operations together. Credentials can change without rewriting the encrypted data. A recovery kit provides a way back in without the original password or computer. Interrupted work keeps its recovery information so the application can resume it.

## Where it fits

Use Crypto when a dataset needs its own locked state:

- Notes and document apps can keep attachments, search indexes, and autosaves in the same vault.
- Database apps can protect a database together with its transaction journals and supporting files.
- Editors and development tools can give each project a separate encrypted workspace.
- Media libraries and archive tools can protect local collections with an independent recovery route.

While unlocked, a vault provides a filesystem path that the application can use with its existing file and database tools. The application chooses what belongs inside it and closes those files before locking. Temporary files, exports, and other copies written elsewhere need their own protection. While unlocked, files are accessible to processes allowed by the OS; Crypto does not isolate them from a compromised application or operating system.

## How a vault works

```text
Your application
    UI, documents, databases, background work
                        |
                      Crypto
    credentials, keys, lock state, recovery records
                        |
             Native platform adapters
    encrypted filesystem + protected device keys
```

Each vault gets a random root key. Crypto derives separate keys for storage and for authenticating its own metadata. The user's password or device credential protects access to that root; it is not the filesystem's encryption key. Changing a password replaces that protection while keeping the data key and recovery kit intact.

Unlocking checks the credential, authenticates the vault's metadata, and verifies the encrypted mount before returning access. When locking, the application first stops new work and closes its files and databases. Crypto reports the vault as locked only after storage has flushed its writes, unmounted, and saved the completion record.

On restart, Crypto reconciles the actual storage with its recorded operation before granting access. A saved "locked" label or a missing mount path is not enough. If a resource is busy or its identity is uncertain, the operation stops and preserves the data for recovery.

## How Crypto protects access

Device-bound vaults require a hardware-protected secret for every normal unlock. A password alone cannot open a copy of the vault on another computer. Password fallback uses its own hardware-protected secret, so enabling it keeps that device binding.

On platforms that support authenticated key use, applications can offer OS authentication with password fallback, OS authentication alone, or password-only access bound to the device. OS authentication may allow a fingerprint, an OS PIN, or the system password, depending on the selected policy and hardware. Crypto reports which methods are available and refuses unsupported policies instead of silently switching to weaker protection.

Failed attempts receive increasing delays that survive application restarts. With a fallback enrolled, repeated OS-authentication failures require the application password. These delays protect attempts made through the application. Hardware binding protects against guessing from copied vault files; the two serve different purposes.

Crypto uses Argon2id for password derivation, HKDF-SHA256 for separate key purposes, XChaCha20-Poly1305 to encrypt and authenticate wrapped keys, and HMAC-SHA256 to authenticate its key and operation metadata. The selected filesystem provides encryption and any integrity protection for file contents. See the [security model](SECURITY.md) for the protection boundaries.

Portable password vaults are also available for applications that choose access without a hardware dependency. Their copied key metadata can be attacked by guessing passwords offline, so they need a strong password. Crypto does not select this mode automatically when hardware is unavailable.

## Security on each platform

| Platform | Encrypted storage | Device key protection and authentication |
| --- | --- | --- |
| macOS | Encrypted APFS disk image | Secure Enclave protects device keys; Keychain stores protected key material. Supported policies allow Touch ID or OS authentication, with an optional application-password fallback. |
| Windows | cppcryptfs with Dokany | TPM-backed keys protect password access; Credential Manager stores the encrypted wrapping secrets. Windows Hello is not currently a supported unlock option. |
| Linux | gocryptfs with FUSE | TPM2-TSS binds password access to the machine's TPM. The bundled adapter does not provide biometric unlock. |

The shared vault and recovery model stays the same, but hardware availability, native dependencies, and storage portability differ. The [platform guide](docs/platforms.md) explains how to choose and package an adapter.

## Recovery is part of creating a vault

Before a vault can be created, the application must save its recovery kit, read it back, and confirm that it matches. The kit can restore access after a forgotten password, lost device credential, or damaged key metadata. It can also bind an intact vault to a new computer's hardware.

Keep the kit separately from a complete backup of the vault. Recovery needs both the encrypted files and their essential filesystem metadata. The kit cannot repair destroyed data or replace a missing filesystem configuration. Anyone with the kit and those storage files can recover the vault, so treat the kit as a secret.

Moving computers also requires a compatible storage backend. A recovery kit does not convert an APFS image into a Windows or Linux filesystem. Crypto's bundled adapters do not provide a universal export/import package; applications must handle that transfer and verify the restored data before retiring the original. The [recovery guide](docs/recovery.md) covers backups, device replacement, and interrupted operations.

## Getting started

Choose the adapter for your application: [macOS](docs/macos.md), [Windows](windows/README.md), or [Linux](linux/README.md). Then follow the [integration guide](docs/integration.md) to build the library, create a vault, save its recovery kit, and connect unlock and lock to your application's lifecycle.

Crypto is written in Rust, with a C interface for other languages and a Swift package for macOS. The crate and repository are named `aven-crypto`.

## Guides and reference

- [Integration](docs/integration.md): build setup, language bindings, and the vault lifecycle.
- [Authentication](docs/hardware-authentication.md): credential modes, fallback, and unlock delays.
- [Platform differences](docs/platforms.md): native dependencies, permissions, and compatibility.
- [Recovery](docs/recovery.md): backup contents, lost credentials, and moving computers.
- [Security model](SECURITY.md): what Crypto protects and what the application must protect.
- [Adapter contract](docs/adapters.md): connecting another storage or credential backend.
- [Format reference](docs/formats.md): stored keys, journals, and recovery kits.
- [Dependencies and licenses](THIRD_PARTY.md): components used by the library and native adapters.

## License

Crypto is available under MIT or Apache-2.0, at your option. Native filesystem dependencies retain their own licenses and packaging requirements.
