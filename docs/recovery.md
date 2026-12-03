# Recovering a vault

A recovery kit restores access to a vault without the original password or device key. It contains the secret needed to recover the vault's encryption root. It is separate from the encrypted data backup, and both are needed after a computer is lost.

## Save a kit when creating the vault

1. Ask the user to choose a trusted recovery destination outside the vault.
2. Save the kit, flush the write, and read the bytes back from that destination.
3. Pass those bytes to Crypto's recovery confirmation step before creating storage.
4. Keep the kit away from ordinary vault backups, logs, and application state restoration.

The kit's checksum detects accidental damage. Import also checks the expected vault ID. Anyone who has the kit and the required storage files can recover access, so the kit needs the same care as a password. Password changes do not revoke an existing kit.

## What to back up

Keep the encrypted files, essential filesystem configuration, Crypto's metadata database, native adapter records, and protected credential blobs together. Include any SQLite rollback journal when preserving files after an interrupted write. Use a coordinated backup or close the vault and database before copying; an ordinary copy of a live database can be inconsistent.

APFS needs its intact container metadata. gocryptfs and cppcryptfs need their filesystem configuration as well as ciphertext. Crypto's kit recovers its own root key; it does not contain a replacement filesystem configuration or damaged file contents.

## Choose the recovery path

| Situation | What the application should do |
| --- | --- |
| The application stopped during unlock or lock | Reload, drain any remaining consumers, and reconcile the recorded operation with a valid credential. |
| OS authentication is unavailable, but a password fallback was enrolled | Offer the password on the original device. It still needs that device's hardware key. |
| The password is forgotten or the hardware key is lost | Use the saved kit to enroll a new credential on supported hardware. |
| Credential metadata or retry records are missing or damaged | Use the explicit kit-recovery API for the vault's authentication format. Keep the original files. |
| The computer is lost or replaced | Restore a complete backup on a compatible backend, then use the kit to bind new credentials. |
| Essential filesystem metadata or ciphertext is damaged | Restore an intact backup. The kit alone cannot repair it. |

Preserve the current files and use copies for manual investigation. Creating a new vault over an existing container is not a repair operation.

## Interrupted operations

`Vault::load(expected_id, journal, backend)` starts in `RecoveryRequired`, even when the journal records a locked vault. Stop or drain consumers from the previous attempt before recovery.

For device-bound vaults, `recover_hardware` reconciles storage and leaves it locked; `recover_and_unlock_hardware` reconciles and opens it with one credential request. Portable vaults use `recover(password)` or `recover_device(key_store)`, followed by normal unlock. A successful recovery verifies the credential, authenticates the operation record, and reconciles the actual backend state.

An unfinished creation resumes with its original key and operation ID. An unfinished migration retains its source, and committed publication resumes destination activation. A busy or ambiguous resource stops recovery while preserving state. Resolve the conflict and retry the same operation.

## Reset credentials with a kit

For device-bound v3 vaults, use `recover_hardware_with_kit` when the current operation record is readable. It preserves pending creation or migration while enrolling new hardware and retry records. Use `restore_hardware` when credential metadata is damaged or missing. The destination hardware must support the selected mode. Both paths preserve the root and backend key.

Portable v1/v2 vaults use `recover_with_kit` for a lost password with an intact record, or `Vault::restore` for lost credential metadata. Choose `recover_application_with_kit` or `restore_application` when explicitly using the shorter application-password policy. Do not use these portable methods to reset a hardware-bound vault; recognized v3 metadata is refused. If metadata is damaged, the application must retain the choice of the hardware recovery path.

Before publishing replacement metadata, the storage adapter must prove that the recovered key opens the existing encrypted storage. Unsupported future formats remain untouched. Pending operations must keep their recorded intent; a generic metadata reset cannot replace unfinished creation or migration.

If SQLite itself is unreadable, restore a verified database backup or supply a separate new journal while preserving the damaged original. This does not authorize replacing backend files. Keep old hardware slots and recovery evidence whenever a commit's outcome is uncertain.

## Moving to another computer

Restore the complete encrypted backup and use the recovery kit to enroll credentials on the new device. The old hardware keys cannot supply normal unlock on the new computer. The user may choose the same password during re-enrollment; the kit authorizes that change.

The destination needs a compatible storage backend and the same backend-key encoding. Crypto's key metadata and recovery kits are portable, but an APFS image cannot be opened by gocryptfs or cppcryptfs. See [platform differences](platforms.md#what-can-move-between-machines).

The bundled adapters do not provide a universal migration package or cross-backend import. To offer that workflow, the application must copy through compatible backends, preserve required file metadata, and verify that the destination opens with its recovery material. Keep the original until the destination and its independent backup have been verified.

## When a credential change reports an error

A write can reach disk even when its caller receives an I/O error. Reload the current record instead of assuming the old or new credential is authoritative. The UI may offer explicit attempts with either password; Crypto does not silently try an old record. The data key stays the same in either committed outcome.

If neither credential works, use the kit. A retained predecessor can assist an explicit restoration, but selecting an older state has rollback consequences. Do not overwrite a newer record merely because an old password works.

## Migration cleanup

For a backend that implements the migration contract, `migrate` copies and verifies before recording publication intent. Activation selects the verified destination. Retiring the source is a separate explicit call, so a cleanup failure leaves the working destination available. The retained source may contain plaintext and still needs protection.

On retry after source removal, the adapter uses its durable retirement evidence. Crypto clears migration state only after that step succeeds. A missing source path alone is not evidence that the intended source was safely retired.

## Recovery in the UI

Distinguish access revoked, sealing in progress, locked, and recovery needed. Explain the next action: close a busy resource, install a missing provider, try a different enrolled credential, or select a kit and backup. An unlock error does not mean the files are gone. Preserve the user's data and recovery choices instead of offering destructive reset as the default action.
