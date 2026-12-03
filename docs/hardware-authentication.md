# Device-bound authentication

A device-bound vault needs its hardware protector for every normal unlock. Copying its encrypted files, journal, retry records, and sealed key blobs to another machine does not provide the wrapping key. The offline recovery kit deliberately provides an independent route. Keep that kit away from the vault backup.

This protects copied storage. It does not protect an unlocked vault, a stolen recovery kit, or a compromised process/OS on the original device. The retry policy described below is durable application policy, not an assertion that a custom application PIN is checked or rate-limited inside a Secure Enclave or TPM.

## Core, adapter, and application responsibilities

| Layer | Responsibility |
| --- | --- |
| Rust core | Credential modes, device-bound key derivation, authentication, retry policy, fallback decisions, journal transitions, recovery and migration |
| Native credential adapter | Hardware key custody, binding authentication to key use, capability checks, OS prompts, cancellation and OS lockout errors |
| Application | Choosing a supported mode, prompt wording, displaying remaining waits, offering password fallback, saving the kit, and draining vault consumers |

The application also receives session-lock, sleep and shutdown events. It stops new work, calls `begin_lock`, drains files/databases, and calls `finish_lock`. Authentication throttling and filesystem sealing are separate states. A cooldown does not by itself close an already open mount.

## Three modes

| `HardwareMode` | Normal routes | When a route is lost |
| --- | --- | --- |
| `PresenceWithPassword` | Hardware-backed OS presence, or application password plus a separate hardware-protected key | Password can recover from failed/changed biometry. Loss of the device requires the kit. |
| `PresenceOnly` | Hardware-backed OS presence | Lost enrollment or device custody requires the kit. |
| `PasswordOnly` | Application password plus hardware-protected key | A forgotten password or lost device requires the kit. |

Presence is a policy, not a universal synonym for fingerprints. `HardwareProtection::Biometric` requires biometric-only key release. `UserPresence` permits the platform's OS PIN/password alternatives. Query capabilities and label the actual policy. Windows Hello's OS PIN is different from the application's password fallback.

All modes require saving and reading back the recovery kit before storage creation. Single-route modes have fewer routine recovery options, but none should be presented as permanently unrecoverable while a valid kit and intact storage remain available.

Enrollment refuses unsupported capabilities. Never automatically retry it with a portable password envelope or an unprotected secret file.

## Passwords remain device-bound

Envelope v3 stores independent hardware key IDs for its enrolled routes. For the password route, the core combines Argon2id output with a random, hardware-protected 256-bit secret using HKDF-SHA256. The presence route uses its own hardware-protected secret. XChaCha20-Poly1305 wraps the same random vault root under each derived key; the envelope MAC authenticates the mode, route IDs, KDF parameters and retry policy.

A password fallback cannot unwrap the root without its hardware key. Changing modes or passwords replaces credential metadata while preserving the root, backend key and recovery kit. New slots are written and read back before publication. Failed or uncertain changes retain old slots and journal evidence.

Binding an existing portable vault does not revoke a previously copied password envelope. That snapshot still wraps the same root. Revoking it requires a new vault root and data migration, including a policy for old backups.

## Attempts, cooldowns and fallback

The default policy allows three failed presence requests before requiring the password in combined mode. Delays start at one second, double with successive failures, and cap at five minutes. The policy can select a threshold from 1 to 10, an initial delay from 1 to 60 seconds, and a maximum up to one hour. Presence and password have separate deadlines, so a failed biometric prompt does not unnecessarily delay the fallback form.

An attempt is durably reserved before touching a credential. A process crash can consume an attempt, but cannot erase a guess. Success resets both routes. Cancellation, missing hardware and adapter I/O errors restore the preceding counters. If that write is uncertain, access is withheld and the durable reservation remains authoritative. Busy/failed storage mounting is not a wrong credential.

After the presence threshold, the presence route stays disabled until successful password authentication or explicit kit recovery. Presence-only mode uses bounded cooldowns without asking for a nonexistent password. An OS lockout immediately requires fallback in combined mode. Its duration may be unknown; the OS remains authoritative even after the application cooldown expires.

`N` counts failed completed OS authentication requests. A platform may allow several sensor scans inside one prompt; the SDK cannot count scans the OS does not expose.

Retry records persist in `vault_retries`, keyed by a random enrollment epoch. Reads never initialize missing records. Missing, damaged or future records require explicit recovery or repair; they do not silently reset attempts. A backward host-clock jump rebases the remaining delay once, capped by policy, so clock correction cannot create a years-long cooldown. The host supplies Unix seconds from its clock, never a time entered by the user.

These counters survive ordinary restarts. They do not resist privileged clock manipulation or restoring an old copy of the retry database. Hardware binding still prevents off-device guessing; stronger protection against attacks on the original machine needs a separately verified hardware retry policy.

## Rust integration

Use `PreparedVault::for_hardware(id, options, password, keys, retries)` to enroll. Pass `Some(password)` in password modes and `None` for presence-only. `HardwareOptions` selects the mode, presence policy and `RetryPolicy`. The existing recovery-kit confirmation and `create` sequence stays the same.

`HardwareKeyStore` owns hardware protection and OS authentication. `RetryJournal` supplies durable read/compare-and-swap operations. `SqliteJournal` implements both metadata journaling and retry storage; a second handle to the same database can serve retry operations while the vault owns the first. Keep all operations on the vault's serialized worker and under its native exclusive lease.

- `unlock_availability` reports enabled routes, `fallback_required`, and remaining seconds for each route. Treat this as a UI hint until authentication verifies the envelope.
- `unlock_hardware` opens a reconciled vault. `recover_and_unlock_hardware` authenticates once across restart recovery and opening. Drain any consumers of a previous mount first.
- `authenticate_hardware` verifies a fresh credential for privileged actions while retaining an existing open session. A failed check leaves that session intact and must stop the privileged action.
- `change_hardware_authentication` changes modes/credentials while locked. `bind_hardware` upgrades a portable password vault. Kit recovery can rebind a device-only legacy vault.
- `recover_hardware_with_kit` rebinds hardware or resets missing retry state while preserving pending creation/migration. `restore_hardware` repairs lost credential metadata after the backend proves its key and identity.
- Hardware variants of migration and source retirement use the same storage contracts as the portable methods.

Legacy password/device methods do not unlock v3. Legacy credential reset/change and restore methods refuse a recognized v3 envelope. Damaged metadata without a recognizable format cannot identify the former policy; applications must keep using the explicit hardware recovery API.

## C, Swift and C++

The existing ABI 1 callback layout and commands 1-18 remain unchanged. Hardware support uses separate `AvenHardwareCallbacks` and functions declared in [aven_crypto.h](../include/aven_crypto.h). Require the matching export set when loading a DLL; ABI version 1 alone does not establish the presence of these additive functions.

`AvenHardwareRequest` operations are 1 recover, 2 unlock, 3 fresh authentication, 4 bind portable credentials, 5 change credentials, 6 kit reset, 7 migrate, 8 retire source, and 9 recover-and-unlock. For bind/change, `auxiliary` holds the replacement password. For kit reset it holds the kit, with the new password in `secret`. Migration takes a 16-byte source ID. Other operations use no auxiliary input.

`aven_crypto_uses_hardware_authentication` reports 0 for portable/legacy metadata,
1 for hardware-bound metadata, and UINT32_MAX on invalid/unavailable metadata.
Use it to select the explicit API family after loading; it does not authenticate
the envelope or authorize access. `aven_crypto_authentication_policy` remains the
separate route hint. A failed hardware request must never select a portable
fallback, and availability errors are not a format discriminator.

Hardware errors are 20 cooldown, 21 password fallback required, 22 OS lockout and 23 missing retry state. Query `aven_crypto_hardware_availability` for route flags and remaining seconds. Errors 10/11 still distinguish malformed and unsupported records. Neither a successful capability query nor a UI status authorizes an unlock.

On macOS, `MacHardwareKeyStore(vault:journal:)` supplies the callback bridge. Keep it and its borrowed SQLite journal alive for every call. For presence operations, set `makeAuthenticationContext: (() -> LAContext?)?`. The factory runs on the serialized worker and must return a fresh, **unevaluated** `LAContext` with `localizedReason` for each protected key operation. Return nil after application cancellation; this maps to error 4. The host may register the context on its UI thread and invalidate it from the cancel action. The private-key operation triggers the OS prompt after the core reserves an attempt. The adapter disables authentication reuse and invalidates each context afterward. A mode change can touch multiple protected keys, so one context for the whole command is insufficient. Pre-evaluating authentication in the UI would hide failed requests from core accounting. Use operation 9 to avoid two prompts after restart.

The compiled [C fixture](../examples/hardware_smoke.c) covers the actual exported API with synthetic storage and credentials. It is not a native hardware implementation.

## Native support and limits

**macOS:** `MacHardwareKeyStore` uses Secure Enclave P-256 key agreement and CryptoKit HKDF/AES-GCM to seal random wrapping keys. Keychain stores only the hardware-bound private-key representation, ephemeral public key, and encrypted payload. Device keys use `WhenUnlockedThisDeviceOnly`; biometric keys use `biometryCurrentSet`, so enrollment changes can invalidate that route. Password fallback uses a separate device key. Software Secure Enclave substitutes are refused. Package the host and guardian with the required signing identity, and connect OS lock/sleep events to the application's vault-lock workflow. See [macOS setup](macos.md).

**Windows:** `HardwareKeys` uses nonexportable RSA-2048 keys in the Microsoft Platform Crypto Provider and RSA-OAEP-SHA256. Credential Manager stores ciphertext, not the wrapping key. The optional Passport provider route requires a hardware-only provider, mandatory UI policy, and rejection of silent decryption before each interactive use. Providers that cannot satisfy those checks are unavailable; the code uses no undocumented provider settings. Windows Hello is not currently a supported integration path. Use TPM-bound password mode; the conditional OS-presence path must remain unavailable when its provider checks fail. Link `ncrypt.lib` and `advapi32.lib`. The bundled Windows Client dynamically
admits the matching Rust DLL and all required additive exports; no Rust import
library is needed by HardwareKeys. Its key-only callback borrows the prompt
owner HWND; Client owns the guarded SQLite retry callbacks. Call
`OpenHardwareJournal` before hardware operations so journal/key preparation is
under the native exclusive lease. See the [Windows adapter](../windows/README.md)
for one-use admission, callback lifetime and explicit portable-route handling.

**Linux:** `aven_linux_tpm_open` uses the TPM2-TSS ESAPI with `/dev/tpmrm0`. A deterministic owner-hierarchy primary protects fixed-TPM/fixed-parent sealed objects; salted sessions encrypt sensitive parameters. The adapter accepts a held, private directory descriptor for native blobs. It does not pin PCR values, change TPM ownership, clear the TPM, or weaken a provisioned hierarchy's authorization. An inaccessible or incompatible TPM is unavailable. TPM clear/device loss requires the kit. Biometrics and Secret Service are not substituted for hardware-bound key release. The [Linux filesystem owner](../linux/README.md#linux-filesystem-owner) combines this adapter with gocryptfs storage and the shared vault lifecycle.

The production Linux adapter uses the kernel TPM device and has no simulator fallback. Development checks and their hardware coverage are recorded in [verification](testing.md).
