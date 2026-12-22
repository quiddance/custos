# Platform differences

The Rust library uses the same key envelope, journal, recovery kit, and lifecycle on macOS, Windows, and Linux. Mounting storage, protecting a device key, and completing a durable lock depend on the OS. Choose the native adapter and authentication modes for the systems you support.

## Available adapters

| | macOS | Windows | Linux |
| --- | --- | --- | --- |
| Native implementation | Swift package, macOS 14+ | C++ client, storage and hardware adapter | C++ filesystem owner and TPM credential adapter |
| Encrypted storage | APFS sparsebundle | cppcryptfs with Dokany | gocryptfs native owner |
| Normal credentials | Device-bound password and supported presence modes through Secure Enclave, or explicit portable password enrollment | TPM-bound password; Windows Hello is not a supported unlock option | TPM-bound password; no biometric unlock |
| Native dependencies | Signed guardian helper, system disk-image tools, Security and LocalAuthentication | Matching Rust DLL, cppcryptfs, Dokany driver, private Windows paths | gocryptfs, FUSE/fusermount3, TPM2-TSS, and access to `/dev/tpmrm0` |
| Shared migration callbacks | Return unavailable | Return unavailable | No implementation |

Follow the setup guide for [macOS](macos.md), [Windows](../windows/README.md), or [Linux](../linux/README.md). The bundled adapters return unavailable for general cross-backend migration. An application that offers export/import must implement and verify that transfer separately.

The [authentication guide](hardware-authentication.md) explains credential modes and fallback. A system credential store and a hardware protector serve different roles: storing a secret in an OS service does not by itself bind its release to hardware or require a fresh prompt.

## Authentication is different on each OS

### macOS

The macOS adapter uses Secure Enclave keys to protect wrapping secrets and Keychain to store their protected representation. Password access uses a device key; presence access uses a separate key with the selected authentication policy. The host supplies a fresh, unevaluated `LAContext` for each protected key operation. Custos records the attempt before the key operation triggers the OS prompt. Unsupported hardware and cancelled authentication grant no access.

User presence does not mean biometric-only access. Apple's policy allows biometry or the device credential and does not require biometric enrollment. Describe the actual OS prompt in the UI rather than promising Touch ID exclusively. [Apple's user-presence policy](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence)

These device-only keys are not the route for moving a vault to another machine. Keep the offline recovery kit and a complete storage backup. Signing and Keychain access are part of the application package, so test the shipped app and helper together, not just an unsigned command-line fixture.

### Windows

The bundled hardware route combines an application password with a TPM-protected secret. Credential Manager stores the encrypted secret; the TPM key performs the decryption. Windows Hello is not currently a supported unlock option. The conditional Passport-provider path in the adapter refuses providers that cannot meet its hardware and fresh-authentication checks. A configured Hello PIN alone does not make that path available. Use the password route and recovery kit for integration.

DPAPI normally binds a protected blob to a Windows user and machine, with documented exceptions such as roaming profiles. `CRYPTPROTECT_LOCAL_MACHINE` changes that boundary: other users on the machine can decrypt the blob. Neither mode alone proves fresh user presence. A Windows Hello design needs to bind authentication to release or use of the wrapping key; a successful prompt followed by an unrelated plaintext-key read is insufficient. [Microsoft's DPAPI contract](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

### Linux

The serialized [Linux owner](../linux/README.md#linux-filesystem-owner) manages gocryptfs through FUSE, TPM-bound password enrollment, and recovery-kit reset. Package gocryptfs and fusermount3, and make sure the application can access the TPM resource-manager device in its actual session.

The TPM2-TSS credential adapter supports device-bound password unlock. It does not provide biometric authentication. Secret Service remains a possible legacy credential backend, not an implemented SDK feature. Check for a usable service in the application's actual desktop or headless session. Its specification leaves access control to implementations. A collection may already be unlocked, and one client's unlock may make items accessible to other clients. An adapter cannot infer a per-unlock prompt or biometric protection from a successful secret lookup. [Secret Service locking](https://specifications.freedesktop.org/secret-service/latest/unlocking.html), [access-control limits](https://specifications.freedesktop.org/secret-service/latest/ch10.html)

If the service cannot enforce the required policy, report that capability as unavailable. Never silently replace it with a key in a local plaintext file.

## Mounts, paths, and permissions

On macOS, the adapter checks local APFS identity, UID ownership, private permissions, and the guardian's signature. It keeps the empty underlying mountpoint write-denying. A missing mount path or dead process is not proof of a successful detach. Normal detach and forced detach have different recovery consequences.

On Windows, use the native helpers to validate file identities, ACLs, reparse points, and mount aliases. String comparison or path canonicalization alone cannot establish that a directory is the owned vault. Keep the native lease through retirement. Normal completion requires the provider's successful unmount and exit as well as a verified empty alias; killing a process or waiting a fixed interval does not establish durability. The current provider also validates a fixed volume label. Changing its launch label without its identity checks would break reopening.

A Linux adapter must verify the mounted filesystem and provider, private mount permissions, exclusive ownership, and normal unmount completion. Test the FUSE and service setup you actually distribute. Avoid widening mount access to other users just to make a test pass.

Across platforms, test case-sensitive names, Unicode, long paths, links, and filesystem metadata with the intended workload. A copy that preserves file bytes may still lose extended attributes or resource forks. The macOS copy helper explicitly does not promise those are preserved.

## What can move between machines

SDK metadata and recovery kits are portable. Device credentials and backend files have separate compatibility rules. APFS sparsebundles require an APFS-capable backend. cppcryptfs and gocryptfs share format support upstream, subject to their compatibility restrictions; that does not establish compatibility between arbitrary SDK adapters or key encodings. [cppcryptfs compatibility](https://github.com/bailey27/cppcryptfs#compatibility)

This matters even for the same 32-byte backend key: the macOS adapter encodes it as Base64, while the Windows provider uses its fixed `hex32` representation. A new adapter must document its encoding and version it. Do not reinterpret existing storage with a different encoding.

Back up essential backend metadata with the ciphertext. For gocryptfs, a configuration placed outside the encrypted directory needs its own backup. The SDK recovery kit contains the SDK root, not the provider's independent filesystem master key or configuration. [gocryptfs configuration backup](https://github.com/rfjakob/gocryptfs/blob/master/Documentation/MANPAGE.md#-config-string)

## Durability and backup

`SqliteJournal` uses a rollback journal with `synchronous=EXTRA` and `fullfsync=ON`. SQLite's `F_FULLFSYNC` setting is macOS-specific; it does not give Windows or Linux the same flush implementation. The selected filesystem, driver, and hardware must honor the platform's locking and flush operations. [SQLite flush settings](https://www.sqlite.org/pragma.html#pragma_fullfsync)

Keep the SDK database and any hot rollback journal together during recovery. Use a coordinated backup or a safely closed database, not a file copy taken halfway through a transaction. Keep mount receipts and backend configuration with the ciphertext. Test restoration on the destination OS before retiring the source.

OS indexing, backup agents, crash dumps, swap, hibernation, and application temp files can create copies outside the vault. The macOS adapter requests backup and indexing exclusion for its mounted root, but the host still needs a policy for exports and other copies. Sealing storage does not erase copies already made elsewhere.
