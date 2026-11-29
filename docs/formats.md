# Persisted formats, version 1

The SDK has three formats: an encrypted key envelope, an authenticated operation journal and an offline recovery kit. File contents and filenames use the selected backend's format. The SDK does not define another encrypted filesystem.

## Keys and passwords

The OS random source creates a 32-byte root, 16-byte vault IDs, fresh 16-byte Argon2 salts and fresh 24-byte XChaCha20 nonces. Any random-source error fails the operation. There is no deterministic production fallback.

Password input is exact UTF-8. No normalization, trimming or case conversion occurs in this crate. New envelopes use Argon2id version 0x13, 65,536 KiB, three iterations and one lane, producing a 32-byte wrapping key. Read limits are 8,192 to 262,144 KiB, one to ten iterations and one to four lanes. These bounds prevent a copied envelope from requesting unbounded work; callers still need scheduling and online attempt limits. Password rewrapping upgrades the KDF to current creation parameters.

HKDF-SHA256 uses the vault's 16-byte ID as salt. The exact purpose strings are `aven-crypto/backend-key/v1`, `aven-crypto/envelope-mac/v1` and `aven-crypto/journal-mac/v1`. Each produces 32 bytes. The backend receives only its derived key, not the SDK root.

## Key envelope

The envelope is UTF-8 JSON, capped at 4096 bytes. `Envelope::decode` rejects duplicate/unknown struct fields, malformed lengths, invalid KDF bounds and unsupported versions. The version is checked before interpreting version-specific fields. Parsing does not establish authenticity.

Fields, in serialization order: `version`, `vault`, `generation`, `kdf`, `salt`, `password`, `device`, `mac`. Byte arrays are arrays of decimal integers. `vault` is the transparent tuple representation of `Id`, an array of 16 bytes. `generation` starts at one and increments on credential changes without wrapping.

Each wrapped root contains a 24-byte nonce and 48-byte ciphertext (32 root bytes plus the Poly1305 tag). Password-wrap associated data is the UTF-8 prefix `aven-crypto/password/v1` followed by the raw vault ID. A device slot also stores its 16-byte credential ID; its associated data is `aven-crypto/device/v1`, the vault ID and that credential ID. A device slot means password **or** device key access, not two-factor authentication. Password access always remains present.

The envelope MAC is HMAC-SHA256 over compact `serde_json` serialization of the ordered tuple `(version, vault, generation, kdf, salt, password, device)`, using the derived envelope MAC key. Verify it after unwrapping the root and before using metadata. External JSON whitespace does not affect that reconstructed authenticated representation. The v1 compatibility test freezes a deterministic envelope digest; changing field representations or tuple order is a format change.

## Journal

The journal record is UTF-8 JSON capped at 16,384 bytes. Its fields are `version`, `sequence`, `envelope`, `stage`, `operation`, `migration`, `mac`. `envelope` contains the serialized envelope as a byte array. Sequence starts at one and must not wrap. `stage` is one of `Creating`, `Locked`, `Opening`, `Open`, `Sealing`.

`operation` is a 16-byte identifier. Creation retains its original operation through completion. A new opening or sealing attempt gets a fresh operation; retries within sealing retain it. A migration independently records `{operation, source, committed}`. The source is an opaque adapter-registered ID. `committed=true` means destination publication intent is durable; activation may still need replay. This migration record survives ordinary unlock/lock cycles until explicit source retirement succeeds.

The journal MAC covers compact serialization of `(version, sequence, envelope, stage, operation, migration)` under the derived journal MAC key. No persisted state grants browsing authority on startup. Whole-record rollback remains possible without a separate trusted monotonic counter.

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

Only v1 is implemented. Unsupported versions are refused without modifying storage. There is no speculative decoder for older Aven Swift/C++ key files and no claim that their containers are interchangeable. Such an importer needs its own reviewed format, fixture corpus and recovery tests.

Password changes and KDF upgrades use a new envelope generation and an atomic journal replacement. Backend migrations use copy, verify, commit intent, activate, then optional retirement. A future persisted-format migration must retain the old readable record and prove new-reader and recovery compatibility before retiring it. This initial release does not invent a legacy version merely to demonstrate a schema upgrade.
