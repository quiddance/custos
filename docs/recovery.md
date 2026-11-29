# Recovering a vault

Preserve the encrypted data, backend configuration, current journal, SQLite rollback journal if present, and predecessor before attempting repair. Use copies for manual investigation. Never “fix” an error by generating a new key over an existing container.

## A normal interrupted operation

Load the vault by its expected ID. The initial status is `RecoveryRequired`. Stop or drain any application consumers from the previous attempt, then call `recover(password)` or `recover_device(key_store)`. If the password is lost, `recover_with_kit(kit, new_password)` preserves the authenticated pending operation while installing a new password. The SDK reloads current metadata, verifies the envelope and journal, and asks the adapter to reconcile the actual storage. It does not trust a saved `Open` or `Locked` label.

An unfinished creation resumes using the original key and operation ID. A prepared migration keeps its source; a migration with committed publication intent resumes destination activation. Recovery leaves the vault locked. Unlock it normally after reconciliation succeeds.

If recovery reports a busy or ambiguous resource, preserve the state and fix that condition. Retrying is supported. Do not bypass ownership checks to make a stale mount disappear. The platform adapter needs a verified alternative recovery route when its old alias is unusable.

## An error during password change

A commit can succeed even when the caller sees an I/O error. Reload the current record rather than assuming the old or new password is authoritative. The UI may offer explicit attempts with the old or new password; the SDK does not silently fall back. The backend key remains the same in either committed outcome.

If neither credential works, use the offline recovery kit. The retained predecessor can help diagnose or recover a particular valid state, but selecting it is an explicit restoration decision with rollback implications. Never overwrite the newer record merely because an older password works.

## Lost password or key metadata

Import the saved kit with `RecoveryKit::import(bytes, expected_id)`, then call `Vault::restore` with a new password, the journal and a backend adapter. The adapter must verify that the derived key opens the existing encrypted storage before replacement metadata is published. Restoration keeps existing journal bytes as the transactional predecessor and removes device enrollment from the new envelope.

A valid future format is refused, including when it contains fields or states this version does not understand. A valid record with creation or migration work pending is also refused by this reset path; use `recover_with_kit` for intact authenticated intent, or an adapter-specific repair that preserves the operation instead. Structurally damaged metadata can be replaced only after backend verification. The adapter must inspect its own durable intent and refuse uncertain creation/migration state rather than guessing from the fresh SDK record.

If the SQLite database itself cannot be read, restore a verified database backup or use a separate new journal location while preserving the damaged original. The kit cannot repair SQLite pages. Recreating the journal does not authorize replacing any backend files.

The kit's checksum catches accidental damage and the expected ID prevents selecting a different vault by mistake. The checksum is not authentication against someone who can replace the kit. Keep it in a trusted recovery destination.

## Lost machine or damaged backend metadata

Restore the ciphertext and all required backend metadata from an independent backup, and recover with the kit. The password envelope is portable. Filesystem containers may not be: an APFS image is not a cppcryptfs vault. Recover on a compatible backend first, then migrate through verified adapters if needed.

If essential filesystem metadata is destroyed and no usable backup exists, the SDK key may be insufficient. Do not promise recovery from this case. Test backup restoration before the source becomes irreplaceable.

## Migration cleanup

`migrate` copies and verifies before it records publication intent. After destination activation, source retirement remains a separate explicit call. Until then, the old source can contain plaintext and needs its own protection.

A retirement failure leaves the working vault available. If source deletion succeeded but the final journal commit failed, the adapter must recognize its own durable retirement evidence on retry. It must not require a deleted file to prove the identity it should have recorded before deletion. The SDK clears migration state only after that adapter step succeeds.

## What to show the user

Distinguish access revoked, sealing in progress, sealed, and recovery needed. A mount-path error is not evidence that their files are gone. Keep diagnostics actionable: an unavailable provider, busy profile, rejected credential or missing recovery artifact leads to a different next step. Avoid offering a destructive reset as the default response to an unlock failure.
