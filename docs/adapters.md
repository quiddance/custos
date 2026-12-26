# Adapter contract

Use an adapter to connect Custos to a storage engine or credential provider. The adapter owns native resources and verifies their identity; Custos coordinates authentication and durable state changes. The contracts below define what each operation must complete before returning success.

## Storage backend

`Backend::acquire(vault_id)` takes an exclusive lease that covers the journal and every backend operation for this vault. Keep it until the adapter is dropped. Refuse a live or ambiguous owner. A process ID alone is insufficient after restart; bind process birth/identity, resources and the vault ID. If acquisition fails after partially taking ownership, undo that acquisition before returning the error.

Every operation gets a `Record`. Its operation ID is stable across a retry; creation and migration have their own durable IDs. Keep backend-specific resource identities and recovery receipts in the adapter's own durable metadata. Do not put paths, filenames, credentials or private content into SDK journal fields.

| Method | Required result before success |
| --- | --- |
| `create` | A durable, encrypted destination bound to this vault and creation operation. Repeating the operation reuses only that exact destination. Unknown or changed files cause refusal. |
| `open` | The actual encrypted filesystem is mounted and its identity, ownership, permissions and required capabilities are verified. The returned absolute path refers to that mount. |
| `seal` | All writes are flushed, the owned mount is withdrawn, and fresh completion evidence is durable. A missing receipt is an error even if unmount appeared to work. |
| `recover` | Existing encrypted data and the supplied key are verified, any failed owner is reconciled safely, and the backend is sealed. A missing mount path is not enough to prove this. |
| `prepare_migration` | A quiescent source snapshot has been copied into an isolated destination, fully verified and flushed. The source and prior active storage are still usable. |
| `activate_migration` | The recorded, verified destination is selected after the SDK's publication intent is durable. It is sealed. Repeating activation does not copy over newer data. |
| `retire_migration_source` | The destination is still healthy, all source/destination identities match and only this operation's obsolete source is retired. It is safe to retry after source removal but before the SDK records completion. |

Unsupported migration methods return `Unavailable`; they must not pretend to succeed. A failed `open` may have left a mount behind. Preserve custody of it and its recovery metadata. The SDK withholds access and requires recovery; it cannot force an OS operation to have had no side effects.

Normal shutdown and process death are different paths. The application drains live consumers before `seal`. A guardian or equivalent crash owner must handle parent death without losing the identities needed for later recovery. A job object's termination or a forced detach does not prove that data was durable. Report the uncertainty, preserve the ciphertext and allow a later verified recovery attempt.

Do not require an old mount alias to remain accessible forever to recover intact storage. A backend can offer an isolated recovery mount at a fresh, owned location after proving the old owner is gone. It must still refuse ambiguous live resources. On Windows, test recovery after a mount alias becomes unusable. The shared coordinator cannot repair a reparse point itself.

## Backend key and filesystem metadata

The SDK passes a 32-byte derived backend key. Its meaning is part of the adapter's versioned format. An adapter may use it as a high-entropy container password or derive the backend-specific representation with an explicitly versioned rule. Do not silently change that rule or reinterpret an existing vault's key.

The recovery kit preserves the SDK root, so the same backend key can be derived on another machine. It does not contain APFS volume headers, gocryptfs configuration or the engine's own master-key metadata. Include every essential backend artifact in a verified, independent backup. Test loss of each one. If a backend can export additional recovery metadata, define and authenticate that format before claiming recovery from its corruption.

Before retiring a migration source, verify both ordinary opening and recovery opening of the destination from the retained recovery artifacts. A byte-copy checksum alone does not establish that a container can be unlocked. The source-retirement method is the last boundary that can protect the user here.

## Credential store

`KeyStore::store_new` creates a new opaque ID and refuses replacement. Persist the 32-byte key with the intended OS access policy, then return success. `load` enforces that same policy and returns the stored key. A separate biometric "yes" response must not unlock a plaintext key stored elsewhere without equivalent protection.

Keep cancellation, unavailable credentials, a changed OS enrollment and a missing key as distinct host diagnostics. The SDK refuses the unlock and preserves the existing credential metadata. A password route remains available only if one was enrolled; the offline kit is required when no normal route still works. It does not fall back to a weaker device policy or enroll a replacement automatically.

`KeyStore` supports the portable v1/v2 device route. New hardware-bound integrations use `HardwareKeyStore` below. The bundled macOS facade uses Secure Enclave protection; Windows and Linux provide TPM-bound password routes. Secret Service is not a bundled credential adapter and does not by itself provide hardware-bound authentication. See [platform differences](platforms.md) when selecting a provider.

## Hardware credentials and retry storage

`HardwareKeyStore` is separate from the legacy `KeyStore`. Its capabilities distinguish unprompted device custody, biometric-only key use and OS user presence. Every successful read must use the enrolled hardware protector and policy. Its secret may exist transiently in the process; its hardware private key must not be exportable or silently replaced by software.

`RetryJournal` performs durable CAS on bounded per-epoch records. Custos initializes new epochs only during enrollment or authenticated recovery, reserves before calling the hardware adapter, and reports cooldown/fallback state. Adapters must distinguish authentication failure (12), cancellation (4), unavailable hardware (5), and OS lockout (22). Missing retry state is error 23. Trigger OS authentication inside the counted key operation, not in an earlier UI check.

The [hardware guide](hardware-authentication.md) documents the bundled Secure Enclave, Windows TPM and Linux TPM2-TSS implementations and their current limits.

## Journal

`compare_and_swap` compares the exact expected current bytes, writes the replacement and retains the former current bytes as the predecessor in one durable transaction. `expected=None` means no record exists. It must not overwrite an existing vault during creation.

An error may mean the replacement reached storage. After such an error, the SDK revokes its access grant and reloads during recovery. Preserve both records and never delete credentials based on an uncertain outcome. `previous` is an explicit recovery aid; the SDK does not silently select it or try its old password.

`SqliteJournal` supplies this contract for SDK metadata using a rollback journal, `synchronous=EXTRA` and `fullfsync=ON`. It checks its application/schema identity and refuses a future schema. It requires an absolute filesystem path, resolves trusted parent-directory aliases, refuses a symlink at the database leaf, and expects a trusted, private directory and a filesystem with working SQLite locking and flush semantics. Keep the database and any hot rollback journal together during recovery. Do not copy a live database with an ordinary file copy and call it a verified backup.

The predecessor is bounded retention, not a full backup history. Credential revocation cannot invalidate already copied envelopes or recovery kits. Keep those copies in scope when designing credential revocation.

## Admission tests before a native adapter ships

Use synthetic data and a dedicated fixture root. Test missing dependencies, cancelled authentication, wrong keys, a live conflicting owner, changed identities, busy consumers, partial mount failure, write/flush failure, missing completion receipts, abrupt parent/provider death and restart. For migration, cut execution before and after each copy, verification, publication, activation and retirement step. Confirm that a surviving source or destination can still be opened from its independent recovery material.

Test Unicode and long paths, filesystem links/reparse points, private permissions, backup restoration and device credential loss on every supported platform and architecture. A successful cross-compile covers none of these OS behaviors.

## Native integration names

Choose fixed names in the host application. Keep the same settings for creation, normal use and recovery. Treat them as part of the installed provider configuration. Never derive them from a document or a user-supplied title.

* macOS applications call `runVaultGuardian(volumeName: "Sample Vault")`. The default for new images is `Custos Vault`. The guardian passes the label to image creation only. Attachment and sealing continue to verify the image and mount independently.
* On Windows, pass `custos::windows::ProviderNames{L"Sample Vault", L"Sample Storage", L"sample_pipe", L"SAMPLE_VAULT"}` as the last field of `StorageConfiguration`. Rebuild the adapter and caller together. The packaged provider and controller must agree on the receiver title, pipe stem and environment prefix. Each launch still has a unique owner suffix. The mount must report the configured volume label. Earlier callers that omit the field use `ProviderNames::Legacy()`.
* On Linux, set `CUSTOS_MOUNT_NAMESPACE=sample-vault` on the child process. The adapter appends the hexadecimal vault ID and checks that exact source when identifying the mount. An omitted variable preserves the original launch contract.

Volume labels accept 1–32 ASCII letters, digits, spaces, hyphens or underscores with alphanumeric endpoints. Windows receiver labels allow up to 64 characters under the same rule. Windows pipe and environment stems start with a letter and contain up to 64 letters, digits or underscores, lowercase for pipes and uppercase for environment names. Linux prefixes start with a lowercase letter and allow up to 32 lowercase letters, digits, underscores or hyphens. Invalid names fail before creation or provider launch.
