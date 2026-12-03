# Windows adapter

This adapter uses the shared Rust coordinator through `include/aven_crypto.h`.
Bundle the matching `aven_crypto.dll`, adapter sources, and applicable notices
with the application. The adapter uses standard C++ and Windows APIs and has
no dependency on an application UI framework. A broken or missing DLL is reported as
unavailable before opening a journal or preparing a key. The dynamic loader
accepts only the DLL beside the executable, ABI 1, SQLite support and the complete
required export set.

## Getting started

Build the Rust core with SQLite enabled for the host's MSVC target. Compile the C++20 adapter sources with the matching Windows SDK and architecture, then package `aven_crypto.dll` beside the executable. The native loader requires ABI 1, SQLite support, and every export used by the binding.

Provide cppcryptfs and the Dokany driver, including their license notices. The adapter's recorded provider baseline is cppcryptfs 1.4.5.2 with Dokany 2.3.1.1000. Verify the driver installation as part of application setup.

For device-bound password access, create `Storage` and `HardwareKeys`, then pass their callbacks to `Client`. Call `OpenHardwareJournal` before preparing credentials. Save and read back the recovery kit before `Create`. The [hardware integration sequence](#hardware-authentication) covers ownership and calls in detail.

Windows Hello is not currently a supported unlock option. A configured Hello PIN does not establish that the conditional provider route can meet Crypto's key-release policy. Offer TPM-bound password access and recovery through the kit; do not replace unavailable hardware with a portable password route automatically.

## Ownership and integration

`aven_crypto_windows_client.h/.cc` owns the C ABI handles, returned buffers and
SQLite journal. Construct, use and destroy each Client on one serialized worker.
Callbacks cannot reenter it. Load requires explicit recovery before unlock;
destruction is not a successful lock. Keep callback context alive until Client
and its journal have closed. The successful loader module has process lifetime,
so SDK allocations never outlive their allocator.

`aven_crypto_windows_storage.h/.cc` implements native callback operations using
the existing cppcryptfs/Dokany provider and private filesystem helpers. Pass
already-admitted absolute control/data/alias paths and the verified provider
binary identities. Data is confined to `control\data`; the SDK journal,
`native-state`, `attempts` and native lease live outside that subtree. The
exclusive lease remains held until Storage destruction, including RELEASE and
exact data retirement. Destroy Client before Storage. A host may retain the
small terminal control metadata after verified ciphertext retirement.

The host validates application-level paths, copies any existing dataset,
publishes the new storage location, and decides when to retire a migration
source. Those transactions remain outside the backend.
Only the host may decide that its own consumers and repository handles have
closed. Invoke SDK BEGIN_LOCK to revoke access first, drain those consumers,
then FINISH_LOCK. A successful native close requires the exact owned mount,
normal unmount acceptance, the actual provider's normal zero exit, and a private
ordinary empty alias. Ambiguous or busy closure preserves custody and state.
Do not replace this completion with a process-absence or fixed-delay check.

Native creation replay is restricted to the same recorded operation and pinned
root identities. Only its owned empty cipher directory may be initialized.
Already initialized data must open with the supplied SDK key. A missing initial
Identity may be created only inside the still-unpublished empty creation tree.
Unknown or damaged contents are preserved and refused. Recovery of an existing
self-owned mount first closes it normally, then opens with the supplied SDK key;
its old mount alone never proves that key. Cold Creating replay preserves its
recorded owner/target until the exact stopped owner's withdrawn virtual root and
held no-follow alias identity/full target have been checked. It may clear only
that reparse tag while retaining the sealed write-denying policy; this is not a
normal-unmount receipt or a grant. The supplied SDK key must still open and
normally seal the backend. A mount whose target was never durably recorded is
preserved/refused rather than adopted.

The explicit portable client path uses password authentication. Device-bound
enrollment uses the `HardwareKeys` bridge and guarded Client methods described
below. There is no legacy-format importer
or fallback password verifier. Native migration callbacks return UNAVAILABLE.
Create a fresh vault for a new dataset; importing existing data requires a
separate, verified host transaction. SDK AUTHENTICATE (13) supplies a fresh
password proof for an already unlocked vault without changing its grant or
mount; the host must leave the open session unchanged on a wrong password or cancellation.

## Recovery kit and native records

Choose a new external recovery destination before Prepare. `SaveRecoveryKit`
rejects existing files and paths under the host's authoritative forbidden roots,
uses no-follow held parents, writes privately with CREATE_NEW, flushes, and reads
back on the same handle. Pass that saved readback to Client::Create. A failed or
uncertain Create keeps its SDK journal and saved kit; it never deletes them as
rollback. Recovery-kit presentation and any later export UI belong to the application.

Vault IDs use the canonical UUID's RFC network-order 16 bytes, not the in-memory
Windows GUID layout. The existing native provider receives the SDK's 32-byte
backend key as the fixed hex32 representation through its inherited input pipe;
no password/key is placed on the command line or in the environment. Existing vaults must retain this encoding; changing it prevents the backend key from opening them.

The native state format is exactly 224 bytes: magic (8), vault ID (16), data,
cipher and alias identities (12 each), provider PID (4), birth (8), phase (4),
NT-name length (4), fixed NT-name storage (128) and operation ID (16). Phases are
reserved, sealed, opening and still-unpublished creating. Unknown formats,
invalid identities and damaged state refuse without reset. These records hold
no password, verifier or backend key. The independent 36-byte attempt record
contains its magic, vault ID, bounded count and deadline. It is accessed only
under the exclusive native lease; typed SDK AUTHENTICATION increments it,
success resets it and cancel/busy/I/O leave it unchanged. The caller supplies its
existing retry-seconds policy. Unknown or damaged attempt records are rejected. An absent initial attempt
record may be written only under the exclusive lease with a reserved phase-1
creation record, no recorded provider/NT name, exact pinned roots and empty
cipher/alias. Later phases never recreate a missing counter. Partial directories
before the first native record are preserved and refused because their ownership
has not been proven; recovery never adopts them by path alone.

## Backup and retirement

Test the application with a matching native adapter and Rust DLL, using a
disposable vault backed by the actual provider. After verified ordinary copying
and durable publication of the new application storage location, retain
both copies and the journal on any uncertainty. Keep the native lease until
exact ciphertext retirement completes. After a restart, the raw journal alone
cannot authorize deletion; the SDK requires an authenticated recovery operation.

## Windows details

Use a Rust MSVC target that matches the host architecture. Keep the DLL beside the executable and ship the expected cppcryptfs/Dokany dependencies; a source check alone does not verify a working driver installation. The recorded provider baseline is cppcryptfs 1.4.5.2 with Dokany 2.3.1.1000. Packaging and license notices need their own review.

Paths must pass the native helpers' handle, identity, ACL, and reparse-point checks before reaching storage operations. Preserve the exact key encoding and native volume identity rules when integrating with another application. Changing a visible label only on the provider's launch command can make the adapter reject its own mount later.

The storage adapter does not itself implement credential custody. The separate hardware bridge below supplies TPM protection and conditionally admits OS presence; DPAPI alone is not used as a hardware guarantee. See [platform differences](../docs/platforms.md) for that distinction and for cross-platform recovery limits.

## Sources and provenance

The C++ client uses the shared SDK's C ABI. Provider and filesystem helpers reuse first-party source and public Windows APIs. Their source identities, extraction history, and unresolved provenance limits are recorded in [sources and provenance](../docs/provenance.md).

This repository does not redistribute the cppcryptfs filesystem implementation or Dokany driver. Preserve their applicable notices when packaging them. Development commands and historical results are in [verification](../docs/testing.md#windows-native-adapter-records).

## Hardware authentication

`aven_crypto_windows_hardware.h/.cc` supplies a key-only `HardwareKeys` callback
bridge. Construct it with the vault ID and optional owner HWND, and pass
`hardware.callbacks()` to `Client(storage.callbacks(), hardware.callbacks())`.
Keep Storage and HardwareKeys alive until Client has closed its vault and private
SQLite journal, on the same serialized worker. `SetWindow` updates the borrowed
prompt owner on that worker before an operation invoked from another window.
The owner HWND is installed before key finalization as well as interactive key
use. Link `ncrypt.lib` and `advapi32.lib`; the binding admits the matching Rust
DLL dynamically and has no Rust import-library dependency.

Call `OpenHardwareJournal(id, path)` before hardware enrollment, loading or
restoration. It takes the native exclusive lease before opening SQLite, writing
retry records or preparing persistent key slots. Client supplies a private owner
token; Storage allows only that Client's one pending ACQUIRE to adopt the lease.
A second Client, a second preparation admission or another active ACQUIRE is
refused. Failed journal opening, cancelled enrollment and failed preparation
retain custody until Client/journal and then Storage destruction. No key slot,
retry record or journal is deleted as rollback. `PrepareHardware` additionally
requires an absent current SDK record before any hardware callback; an existing
record is a conflict, not permission to prepare another credential.

`PrepareHardware` uses the existing export/save/readback/Create sequence after
journal admission. `HardwareCommand`, `HardwareAvailability` and
`RestoreHardware` wrap the additive hardware C functions; private retry
callbacks use the same admitted DLL, allocation ownership and thread/reentrancy
guards as metadata callbacks. Operation 9 reconciles and unlocks with one
credential request. Operation 3 supplies fresh proof while retaining an existing
open session on a wrong credential or cancellation. Cancelled OS prompts report
CANCELLED; missing hardware, unsupported policies and I/O are not counted as
incorrect authentication. The SDK owns v3 retry accounting; do not also call the
legacy native `CheckAttempt`/`RecordAttempt` path for those vaults.

After Load, `UsesHardwareAuthentication()` reports 0 for portable/legacy metadata,
1 for hardware metadata, or UINT32_MAX on error. `AuthenticationPolicy()` reports
the separate UI route hint. These are unauthenticated presentation/routing hints,
never an access grant. Choose the explicit API family from recognized metadata;
never retry a failed hardware command with portable authentication. Portable
Prepare/OpenJournal/Create and recognized existing portable vaults remain
supported explicitly. Hardware errors do not change their format or select a
weaker route. The DLL admission set requires all six hardware/retry exports
and both routing/policy queries in addition to the existing ABI-1 SQLite exports;
an older or incomplete DLL is unavailable before opening a journal.

Windows native custody v2 uses key and Credential Manager names
`AvenCrypto.Hardware.v2.<vault-hex>.<slot-hex>.device` or `.presence`, with
RSA-2048 OAEP-SHA256 and the standard empty OAEP label. Each vault/slot/policy
has its own nonexportable asymmetric key; the shared envelope authenticates the
hardware slot IDs. The native namespace version is independent of Rust envelope
v3, ABI 1 and an application's storage-format version. It never reads v1 names
or tries a different label on failure. Existing v1 slots are retained; there is
no implicit migration or fallback. Explicit offline-kit recovery remains the
shared SDK route for rebinding unavailable hardware custody.

Device custody uses nonexportable Microsoft Platform Crypto Provider keys. Credential Manager stores only RSA-OAEP ciphertext. OS-presence enrollment additionally requires a hardware Passport provider, mandatory UI policy, and a fresh-authentication check on every load. Unsupported policies and cached silent access are refused. No undocumented provider property is used. This conditional path does not make Windows Hello a supported unlock option. See [hardware authentication](../docs/hardware-authentication.md) for capability and recovery behavior.
