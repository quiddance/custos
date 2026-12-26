# Persisted formats

The SDK has three formats: an encrypted key envelope, an authenticated operation journal and an offline recovery kit. File contents and filenames use the selected backend's format. The SDK does not define another encrypted filesystem.

## Keys and passwords

The OS random source creates a 32-byte root, 16-byte vault IDs, fresh 16-byte Argon2 salts and fresh 24-byte XChaCha20 nonces. Any random-source error fails the operation. There is no deterministic production fallback.

Password input is exact UTF-8. No normalization, trimming or case conversion occurs in this crate. New envelopes use Argon2id version 0x13, 65,536 KiB, three iterations and one lane, producing a 32-byte wrapping key. Read limits are 8,192 to 262,144 KiB, one to ten iterations and one to four lanes. These bounds prevent a copied envelope from requesting unbounded work; callers still need scheduling and online attempt limits. Password rewrapping upgrades the KDF to current creation parameters.

HKDF-SHA256 uses the vault's 16-byte ID as salt. The exact purpose strings are `aven-crypto/backend-key/v1`, `aven-crypto/envelope-mac/v1` and `aven-crypto/journal-mac/v1`. Each produces 32 bytes. The backend receives only its derived key, not the SDK root.

## Key envelope

The envelope is UTF-8 JSON, capped at 4096 bytes. `Envelope::decode` rejects duplicate/unknown struct fields, malformed lengths, invalid KDF bounds and unsupported versions. The version is checked before interpreting version-specific fields. Parsing does not establish authenticity.

Fields, in serialization order: `version`, `vault`, `generation`, `kdf`, `salt`, `password`, `device`, `mac`. Byte arrays are arrays of decimal integers. `vault` is the transparent tuple representation of `Id`, an array of 16 bytes. `generation` starts at one and increments on credential changes without wrapping.

Each wrapped root contains a 24-byte nonce and 48-byte ciphertext (32 root bytes plus the Poly1305 tag). Password-wrap associated data is the UTF-8 prefix `aven-crypto/password/v1` followed by the raw vault ID. A device slot also stores its 16-byte credential ID; its associated data is `aven-crypto/device/v1`, the vault ID and that credential ID. A device slot means password **or** device key access, not two-factor authentication. Version 1 always retains password access. Version 2 permits `password: null` only with a device route; it also identifies explicit application-policy enrollment. A route-less envelope is rejected. A present password wrap keeps the v1 representation, so the frozen v1 digest is unchanged. Version, null routes and all wrap metadata remain covered by the envelope MAC.

The envelope MAC is HMAC-SHA256 over compact `serde_json` serialization of the ordered tuple `(version, vault, generation, kdf, salt, password, device)`, using the derived envelope MAC key. Verify it after unwrapping the root and before using metadata. External JSON whitespace does not affect that reconstructed authenticated representation. The v1 compatibility test freezes a deterministic envelope digest; changing field representations or tuple order is a format change.

## Journal

The journal record is UTF-8 JSON capped at 16,384 bytes. Its fields are `version`, `sequence`, `envelope`, `stage`, `operation`, `migration`, `mac`. `envelope` contains the serialized envelope as a byte array. Sequence starts at one and must not wrap. `stage` is one of `Creating`, `Locked`, `Opening`, `Open`, `Sealing`.

`operation` is a 16-byte identifier. Creation retains its original operation through completion. A new opening or sealing attempt gets a fresh operation; retries within sealing retain it. A migration independently records `{operation, source, committed}`. The source is an opaque adapter-registered ID. `committed=true` means destination publication intent is durable; activation may still need replay. This migration record survives ordinary unlock/lock cycles until explicit source retirement succeeds.

The journal MAC covers compact serialization of `(version, sequence, envelope, stage, operation, migration)` under the derived journal MAC key. No persisted state grants access on startup. Whole-record rollback remains possible without a separate trusted monotonic counter.

`SqliteJournal` stores current and previous records in a single row. Schema `user_version` is 1 and `application_id` is `0x41564e43`. Current replacement and predecessor retention are one compare-and-swap transaction. The rollback journal uses SQLite's own recovery format. Do not delete it after an interrupted write.

## Recovery kit

The kit is exactly 90 bytes:

| Offset | Length | Value |
| --- | --- | --- |
| 0 | 8 | ASCII `AVENRCVR` |
| 8 | 2 | Version 1, unsigned little-endian |
| 10 | 16 | Vault ID |
| 26 | 32 | Root key, plaintext secret |
| 58 | 32 | SHA-256 of bytes 0 through 57 |

The checksum detects accidental corruption, not hostile substitution. Import requires an independently selected expected vault ID. The caller may encode the kit for presentation, but that encoding must preserve all bytes exactly. The SDK currently exports bytes; it does not prescribe a mnemonic or printable recovery-code format.

## Versioning and migration

Envelope versions 1 and 2 cover portable password/device credentials; version 3 covers hardware-bound credentials. The journal, recovery kit and C ABI use version 1. Unsupported versions are refused without modifying storage. The SDK does not import another application's key files. An importer needs a documented source format, compatibility fixtures, and recovery tests before it can modify existing storage.

Password changes and KDF upgrades use a new envelope generation and an atomic journal replacement. Backend migrations use copy, verify, commit intent, activate, then optional retirement. A future persisted-format migration must retain the old readable record and prove new-reader and recovery compatibility before retiring it. Unsupported versions remain untouched until a tested migration is available.

The macOS adapter has its own version-1 native receipts and storage representation, documented in [macos.md](macos.md). Native receipt versions, application schema versions, and the shared SDK formats are independent. Increasing one does not convert the others.

## Device-bound envelope v3

Version 3 adds a `hardware` object containing `HardwareOptions`, a random retry epoch, and optional password/presence slots. The old top-level password/device slots must be null. Each hardware slot has an opaque ID and authenticated wrapped root. Password slots combine Argon2id output with a hardware-protected random secret using HKDF-SHA256 and the `aven-crypto/hardware-password/v3` domain. Presence slots use `aven-crypto/hardware-presence/v3`. Both include vault/slot identity. Wrap AAD uses `aven-crypto/hardware-wrap/v3`, vault ID, slot ID and the little-endian u32 protection policy.

The v3 envelope MAC covers `(version, vault, generation, kdf, salt, hardware)` in the existing canonical JSON tuple encoding. The root MAC derivation remains unchanged. Versions 1/2 retain their exact encodings. Journal version 1 and recovery kit version 1 remain unchanged.

SQLite adds `vault_retries(epoch BLOB PRIMARY KEY, state BLOB)`. Retry JSON is bounded to 1024 bytes and contains version 1, epoch, observed Unix time, and per-route failure counts/deadlines. It is separate from the root-authenticated lifecycle record because failed attempts occur before the root is available. Fresh epochs are initialized before publishing enrollment; missing epochs are never recreated during unlock. Older clients reject v3 and do not gain access by ignoring the new table.

Native hardware blobs have their own versioned formats and custody requirements; see [hardware authentication](hardware-authentication.md). They must accompany backups even though the offline kit can authorize fresh enrollment after their loss.

Linux native storage version 2 uses the ABI 1 journal and hardware envelope.
The filesystem password is the lowercase hexadecimal encoding of the SDK
backend key, not an application password. The `AVLNX002` native receipt and
process protocol are documented in [linux/README.md](../linux/README.md).
The Linux owner accepts native storage version 2. Older native formats require
an explicit importer; the owner does not convert or delete them automatically.

## Custos name and compatibility

Custos was previously named `aven-crypto`. The Rust package is now `custos`, the Swift products are `CustosMac` and `CCustos`, and C clients include `custos.h` and call `custos_*`. Native library files use the `custos` name. Rebuild the SDK and its bindings together; a renamed file from an old build is not a Custos binary. The numeric ABI and stored format versions are unchanged.

Existing vaults and recovery kits keep their byte formats. The `aven-crypto/...` derivation and authentication domains, `AVENRCVR` kit marker, SQLite application ID, native receipt markers, macOS Keychain service/key tags and Windows `AvenCrypto.Hardware.v2.` key namespace remain unchanged. Linux also retains the `aven-crypto:` mount-source identity so interrupted mounts remain recognizable. These are compatibility identifiers, not display names; changing them as branding would break access or recovery.

Dated verification and provenance records retain the source names and hashes used for those runs. They do not qualify renamed binaries.

## Portable password mode on macOS

The Mac adapter uses the existing strong password envelope and APFS encoding. No existing vault is converted. The additive ABI-1 entry points `custos_prepare_portable`, `custos_portable_wait` and `custos_portable_command` use the vault ID as retry epoch in the SQLite retry table. Only the retry callbacks are needed. Missing retry state blocks ordinary access. Successful kit recovery resets that state. Changing a password preserves the root and kit. The existing general portable C entry points remain unthrottled and must not be exposed as another authentication path.

## Native names and compatibility

[Host-selected integration names](adapters.md#native-integration-names) add no fields to the journal, vault records, hardware key identifiers or recovery files. Preserve the original Windows volume label when reopening existing storage. The legacy Windows profile retains `Aven Private Space`, `Aven Private Storage`, `aven_private_storage` and `AVEN_VAULT`. Linux launchers that omit the namespace retain `aven-crypto`. These settings never rename the authenticated identity file. Existing macOS images retain their original label.
