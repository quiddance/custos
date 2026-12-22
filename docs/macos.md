# macOS adapter

`CustosMac` provides encrypted APFS storage, a guardian process, and Secure Enclave credentials with Keychain storage. It targets macOS 14 or newer and links the local Rust static library built with the same deployment target. The host supplies an executable signed by the same team whose entry point calls `runVaultGuardian()`. The library contains the guardian implementation.

See [platform differences](platforms.md) for authentication, portability, and backup limits.

## Getting started

Use macOS 14 or newer, a Swift 6 toolchain, and the Rust toolchain described in [integration](integration.md). Build Custos with the matching deployment target:

```sh
MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release --locked
swift build --scratch-path target/swift-macos
```

Add this repository as a local Swift package and link its `CustosMac` product. The package links `target/release/libcustos.a`; build that file before linking the host. Package a helper executable whose entry point calls `runVaultGuardian()`, signed by the same team as the host.

Create a `MacVault` with trusted private storage and mount locations. Check `supportsHardwareBinding` and, if offering OS authentication, `supportsDeviceAuthentication` before enrollment. Call `prepare(secret:passwordFallback:authentication:)`, save and read back its returned kit, then call `create(savedRecovery:)` with those bytes. Unlock returns a `VaultMount` for application files. Lock with `beginLock`, consumer drain, then `finishLock`.

## Ownership and layout

Create one `MacVault(id:storage:mount:guardian:)` per vault. Its serial queue owns the C handles, callbacks, Keychain contexts, and secret buffers. The APFS actor holds the exclusive `flock`, guardian, and mount. Supply trusted private parent directories.

The vault root must belong to the current UID and have mode 0700. It contains `owner.lock`, `metadata.sqlite` and any SQLite rollback journal, `creation.json`, `resource.json`, and a random `Container-UUID/Data.sparsebundle`. Keep these files together for backup and recovery. Native receipt JSON uses version 1, vault and operation IDs, and device/inode identities. These receipts do not replace the authenticated shared journal or a valid credential.

Creation writes durable intent before creating the image. The version-1 APFS key representation is the Base64 encoding of the SDK's 32-byte backend key, followed by NUL. The adapter sends it over the verified helper's private stdin, never through arguments or the environment. It creates an AES-256 encrypted image with APFS and sparse capacity.

The mounted root must be local APFS with the expected filesystem identity and UID. The adapter changes permissions through the verified mounted descriptor, leaves the underlying empty mountpoint write-denying, requests backup exclusion, and adds a no-index marker.

## Sealing and crash recovery

The guardian retains custody after a partial attach and after parent death. Normal detach, forced detach, and an already absent resource are different outcomes. Only normal detach with durable completion evidence, including the checked full-volume namespace flush, can establish sealing. Historical `sealed` metadata, a missing path, or a dead PID cannot.

For this application-owned private mount, normal sealing first asks the kernel to unmount with flags zero, retaining its open-file refusal and filesystem flush checks. It then normally detaches the exact image device and commits the durable completion receipt. The kernel step avoids waiting for Disk Arbitration approval callbacks from unrelated services. Hosts must drain all consumers before sealing. A kernel busy/permission failure retains the normal Disk Arbitration detach path; it never selects force for a live parent. After successful withdrawal, retries require the same image identity and BSD device with no mounted entities. Any changed identity or new mount is refused. A successful kernel unmount alone never supplies completed sealing proof.

If an interrupted operation left the recognized image attached with no mounted entities, ordinary authenticated opening may normally detach that idle attachment before actually opening the image with the derived key. Mounted or malformed attachments are refused. Idle withdrawal is reconciliation, not a sealed-state proof or browsing grant: a fresh verified open and normal seal still establish recovery. The existing exclusive lease and resource-identity admission precede helper launch.

Recovery authenticates the shared journal and derived key, checks resource identity, reopens the image, and seals it normally. A live or ambiguous owner causes refusal and leaves storage intact.

Guardian disk-utility children use completion notifications, including when called on a worker without a running run loop. Output limits, exit-status validation and the existing 30-second termination / 35-second kill deadlines remain enforced. Completion observation is bounded at 40 seconds; waiting failure cannot supply sealing proof. A timeout leaves completion uncertain and requires recovery before access can resume.

## Hardware credentials and retries

By default, the Mac facade enrolls hardware-bound v3 modes through `prepare(secret:passwordFallback:authentication:)`. A password selects password-only; nil password plus a fallback selects Mac presence with password fallback; both nil select Mac presence only. Every normal route uses Secure Enclave-backed key custody; unsupported hardware never downgrades to software. See [hardware authentication](hardware-authentication.md) for credential modes and fallback behavior.

Supply `authentication` as a factory returning a fresh **unevaluated** `LAContext` with its localized reason for each protected key operation. Custos reserves its durable retry attempt before the callback can prompt. The host registers contexts for cancellation and returns nil after cancellation. Pre-evaluation would bypass counted requests and is unsupported. Password-only operations do not need a context.

`availability()` reports route preference, fallback requirement and separate retry waits as presentation hints until authenticated. `unlock` uses the single recover-and-unlock command after restart. Retry records live in Custos SQLite journal; the adapter has no separate retry file. `changeAuthentication(current:replacement:passwordFallback:authentication:)` preserves the root, backend key and recovery kit. Drain consumers before any operation that seals storage. `recover(kit:replacement:)` explicitly rebinds hardware and resets missing retry state; copied-resource identity admission is limited to that recovery call and revoked on every exit.

Every hardware mode uses the application secret policy where applicable and requires save/readback of the 90-byte recovery kit before creation. Cancellation grants no access. Uncertain artifacts and orphan hardware slots remain available for recovery.

## Copying data and removing protection

`copyContents(to:)` runs only while unlocked and verifies the mounted source. First drain application consumers and provide a private, empty destination. The adapter copies regular files and directories, refuses symbolic and hard links, checks file bytes and source identity again, and flushes the copied files and directories. Its manifest covers names, bytes, and file identities. It does not promise full extended-attribute or resource-fork preservation.

Use `MacVault.authenticate(secret:authentication:)` when removing protection requires a fresh credential, including when the vault is already open. Authentication verifies the credential against the open session without changing its access grant. It does not close application files. Wrong credentials or cancelled device authentication must stop the host's privileged operation.

After copying, call `beginLock`, `finishLock`, and `prepareRetirement`. The returned `VaultRetirement` binds the exact root, image, vault, and fresh completion operation. Durably publish the ordinary copy and commit the application's own state before calling `MacVault.retire`. Keep both copies if publication is uncertain. On restart, establish which application state committed before deleting either copy.

A successful authenticated reopening marks the encrypted resource active again and invalidates an uncommitted retirement proof. Retirement refuses changed identities, missing or mismatched authorization, unknown versions, and attached images. It can retry when its authorized image has already been removed.

Small receipt/journal tombstones and orphan device keys remain for recovery and later cleanup. Retirement does not guarantee secure erasure. General cross-backend SDK migration methods remain unavailable in this adapter.

## Packaging checks

Test the signed host and helper together with a disposable vault: create, save the kit, unlock, write data, drain consumers, lock, reopen, and restore from a backup. Include cancelled prompts, a busy mount, and application termination. Use [development checks](testing.md) for the adapter suites and recorded coverage. An unlocked mount remains readable to software with the required OS permissions.

## Opt-in portable password vaults

Pass `portablePassword: true` when constructing a new `MacVault` only after the user chooses password protection without a device key. Keep this choice with the enrollment ID for reopening. The default remains hardware-bound. An existing vault must match the requested mode. Do not retry hardware errors with the portable option.

Use `MacVault.acceptsPortablePassword` for setup, password changes and recovery. Pass a single password, with no device route or fallback. Save and read back the recovery kit before creation. Use the same APFS backend, guardian, locking and fresh authentication APIs as for a device-bound vault. A kit can repair lost retry state and change the password with an intact portable journal. Preserve missing or damaged metadata and restore a verified backup before attempting this mode of recovery.

Anyone with copies of the metadata can try passwords offline. The durable online cooldown applies only through this adapter. Recommend a long unique passphrase.
