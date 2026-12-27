# Sources and provenance

This record covers the shared Rust core and the native adapters added on 29 November 2026. The core was written from behavioral requirements and public library APIs. The native adapters also reuse first-party application code, as recorded below. No proprietary binary analysis, recovered source, or private third-party declarations were used.

## Design sources

The library separates vault coordination from encrypted storage and OS credential custody. Its requirements are portable compilation, explicit authentication policy, recoverable lifecycle transitions, and migration that preserves a usable source until the destination is verified.

The initial design review used a Windows encryption architecture report for the `codex/windows-linux-port` source snapshot. The report described APFS and cppcryptfs/Dokany storage, password-wrapped backend keys, failed recovery through an old mount alias, incomplete sealing evidence, and missing password-rewrap and lost-envelope recovery paths. Those were source-report findings, not runtime failures reproduced by the Rust tests. They informed the retry, completion-receipt, credential-change, and recovery cases.

The architecture diagram `codex-clipboard-c7eb1f6b-0692-4849-b419-f9cbe4edf376.png` records the split between the public vault API and native adapters. gocryptfs and Secret Service remain candidate Linux backends; the diagram does not establish their implementation or compatibility.

The initial integration review also read first-party `PrivateSpaces.swift`, design and UI-behavior documentation, and the code-style guide. The Rust core did not copy that platform implementation. Its initial development did not modify application data or credentials.

## Cryptography, storage, and bindings

| Source | Use in this library |
| --- | --- |
| [RustCrypto chacha20poly1305 0.10.1](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/) | XChaCha20-Poly1305 API, nonce sizes, processor assumptions, and licensing |
| [Argon2 0.5.3](https://docs.rs/argon2/0.5.3/argon2/) and [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) | Argon2id parameters and explicit scratch-memory handling for zeroization |
| [HKDF 0.12.4](https://docs.rs/hkdf/0.12.4/hkdf/) and [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) | Separate derivation domains and test case 1 |
| [getrandom 0.2.17](https://docs.rs/getrandom/0.2.17/getrandom/) | OS random sources and error behavior |
| [zeroize 1.9.0](https://docs.rs/zeroize/1.9.0/zeroize/) | Cleanup of owned secret buffers and its limits |
| [SQLite atomic commit](https://www.sqlite.org/atomiccommit.html) and [rusqlite 0.43.0](https://docs.rs/rusqlite/0.43.0/rusqlite/) | Transactional metadata storage |
| [Rust C interoperability](https://doc.rust-lang.org/stable/embedded-book/interoperability/rust-with-c.html) | C ABI, static libraries, and ownership across the language boundary |

The Argon2 profile is a library choice, not an unchanged RFC profile. An upstream primitive's audit does not audit this SDK or every later dependency version. SQLite process-exit tests do not establish hardware power-loss behavior.

`src/crypto.rs` and `src/envelope.rs` use the RustCrypto APIs. `src/journal.rs` owns journal encoding and SQLite persistence. `src/vault.rs` implements lifecycle transitions. `src/ffi.rs` and `include/aven_crypto.h` define the C boundary. [THIRD_PARTY.md](../THIRD_PARTY.md) lists resolved dependency versions and declared licenses.

## First-party native source reuse

Both native adapters reuse code from the [source repository](https://github.com/quiddance/aven), branch `codex/windows-linux-port`. Extraction used an uncommitted checkout, so a branch name alone does not identify the exact source. Keep the extraction receipts with the corresponding source review. Existing authorship and provenance questions in that repository still apply; extraction does not establish retrospective clean-room provenance.

| Adapter | Source and retained evidence |
| --- | --- |
| macOS | `SpaceVolume.swift`, the guardian entry point, and `SpaceStorageMigration.swift`; full source identities and the removed-code patch are in the source repository's `.local/crypto-migration` receipts. The shared SDK baseline was `f4e201051c27423e7b4ff023a18031661c5ba2b7`. |
| Windows | Provider and filesystem helpers, mechanically extracted and adapted to standard C++/Windows types. The `native-extraction.json` receipt records full hashes for the provider identity beginning `080F291E` and filesystem identity beginning `86220329`. Forwarding headers in the source application retain its callers on the extracted implementation. |

The macOS adapter reuses the APFS guardian, signature checks, and verified file-copy code. It uses public Darwin, Security, and LocalAuthentication declarations and the installed `hdiutil` command interface. It does not import earlier development key formats. No real application data or credentials were opened during extraction.

The Windows adapter uses public Windows SDK APIs for file handles, sharing, ACLs, reparse tags, process identity, and CNG file-integrity hashing. Its recorded provider baseline is cppcryptfs 1.4.5.2 with Dokany 2.3.1.1000; the extraction did not replace those dependencies or their package checks.

Reviews after the initial Rust baseline identified gaps in completion evidence, device-key custody, and the durability of publication before source retirement. The adapters distinguish normal sealing from forced or absent mounts, preserve ambiguous resources, and require durable publication before retirement. A later integration regression showed why privileged actions must verify a newly supplied credential even when a vault is already open. Shared `authenticate` methods and ABI commands 13/14 cover that boundary. Results and test limits are recorded in [verification](testing.md).

The baseline source review reported no confirmed unresolved finding in its recorded scope. That result applies to its reviewed source revision, not later adapter changes, and does not replace an independent security audit.

## Platform documentation

The platform guide was checked against these public sources on 29 November 2026:

- [Apple Keychain user-presence policy](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence): OS-authenticated item access and biometric fallback semantics.
- [Microsoft CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata): user/machine binding and the effect of machine scope.
- [Secret Service locking](https://specifications.freedesktop.org/secret-service/latest/unlocking.html) and [unspecified access control](https://specifications.freedesktop.org/secret-service/latest/ch10.html): service-dependent unlock behavior.
- [cppcryptfs](https://github.com/bailey27/cppcryptfs) and the [gocryptfs manual](https://github.com/rfjakob/gocryptfs/blob/master/Documentation/MANPAGE.md): provider dependencies, format compatibility, and configuration backup requirements.
- [SQLite flush settings](https://www.sqlite.org/pragma.html#pragma_fullfsync): the macOS-specific meaning of `fullfsync`.

No third-party artwork, filesystem implementation, driver, or vendor SDK is redistributed here. Native package licenses, platform permissions, trademarks, and unresolved provenance still need review before distribution. Passing tests do not provide that clearance.

## Device-bound authentication sources

The device-bound format, retry state machine and native protectors were implemented on 29 November 2026 from the library's authentication/recovery requirements and these public interfaces:

- [Apple Secure Enclave key agreement](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey), [access-control flags](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags) and [LAContext prompt reason](https://developer.apple.com/documentation/localauthentication/lacontext/localizedreason): hardware-bound key representation and authenticated key operations.
- [Microsoft TPM provider](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider), [documented key properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers), and the installed Windows SDK 10.0.28000.0 declarations: hardware/provider checks, nonexportable keys, UI policy, RSA-OAEP and Credential Manager.
- [TPM2-TSS CreatePrimary](https://tpm2-tss.readthedocs.io/en/latest/group___esys___create_primary.html), [Create](https://tpm2-tss.readthedocs.io/en/latest/group___esys___create.html), [StartAuthSession](https://tpm2-tss.readthedocs.io/en/latest/group___esys___start_auth_session.html) and [Unseal](https://tpm2-tss.readthedocs.io/en/latest/group___esys___unseal.html): fixed-device sealed objects and parameter-encrypted sessions.

A Windows Hello search also returned an open-source example discussing undocumented provider behavior. That material was not used in the implementation; the adapter uses documented APIs and refuses policies it cannot establish. The relevant search result was [KeePassWinHello's provider source](https://github.com/sirAndros/KeePassWinHello/blob/master/src/AuthProviders/WinHelloProvider.cs). No proprietary extracted implementation was requested or retained.

The new Rust implementation is in `hardware.rs`, `retry.rs`, envelope/vault methods and `ffi_hardware.rs`; native implementations are `VaultHardware.swift`, `aven_crypto_windows_hardware.cc`, and `aven_crypto_linux_hardware.c`. Linux contract tests used TPM2-TSS 4.0.1 and two disposable software TPMs. Compilation and emulator evidence does not establish physical-device security or release clearance.


## Windows hardware Client binding, 29 November 2026

The Windows C++ binding connects the existing device-bound C ABI through its
process-lifetime dynamic module. The implementation uses the SDK's own C header,
SQLite journal, retry API, native Storage lease and HardwareKeys code; it adds no
independent application password verifier or biometric Boolean. The new
`aven_crypto_uses_hardware_authentication` query reads the SDK envelope's existing
`hardware_options` model, without parsing journal JSON in the application.

Preparation custody is bound to one Client identity before SQLite/key preparation,
then adopted once by that Client's backend ACQUIRE. Existing records refuse new
preparation without hardware/retry changes. Failed/cancelled preparation retains
custody and existing records. The implementation references are
`aven_crypto_windows_client.h/.cc`, `aven_crypto_windows_storage.h/.cc`,
`aven_crypto_windows_hardware.h/.cc` and `src/ffi.rs`; scoped fixtures are
`hardware_client_test.cc`, `native_context_test.cc`,
`loader_hardware_subset_stub.cc`, `hardware_capabilities_test.cc`, and the two C
smoke fixtures. Fixture key callbacks are synthetic and do not qualify hardware.

Prompt parenting uses the documented NCRYPT_WINDOW_HANDLE_PROPERTY before key
finalization and interactive use. Public Microsoft references reviewed on
29 November 2026 are [key properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers),
[NCryptGetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptgetproperty),
[NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey),
[NCRYPT_UI_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/ns-ncrypt-ncrypt_ui_policy),
[NCryptFinalizeKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfinalizekey),
and [NCryptDecrypt](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdecrypt).
No undocumented Passport property or proprietary implementation was used.
Provider capability and UI policy alone do not qualify Windows Hello: actual
hardware-backed release, fresh-prompt refusal/cancellation, lockout and recovery
remain native qualification requirements. No actual browser user dataset was
used by these binding changes.


The 30 November 2026 provider diagnostic used only NCryptOpenStorageProvider and
NCRYPT_IMPL_TYPE_PROPERTY for the two named providers, then freed the handles.
It reported Platform flags 1 and Passport flags 3. The public property contract
allows combined provider flags and is not a per-key hardware assertion; rejecting
that provider is an SDK limitation, not evidence about the user's Hello setup.
The documented NCRYPT_UI_POLICY is generic strong-key UI and does not by itself
establish Windows Hello. The bounded review also consulted Microsoft's
[Windows Hello application guide](https://learn.microsoft.com/en-us/windows/apps/develop/security/windows-hello),
[KeyCredential signing contract](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync)
and [NCryptCreateClaim](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim).
No supported drop-in per-key Passport hardware/decrypt guarantee was established;
no undocumented settings, Boolean gate or weakened provider policy was added.
The exact synthetic device Store/readback fixture failed at readback and retains
its known slot. A derived SDK-owned readback diagnostic logs only public stages
and status codes; it does not create, overwrite, enumerate or delete keys.


### Windows native custody v2, 30 November 2026

The retained native v1 fixture passed provider/key/credential admission but
NCryptDecrypt returned `80280095` (`TPM_20_E_SIZE`). The previous OAEP label used
the full UTF-16 native key name. Its size is an evidence-supported hypothesis,
not proof of every cause of that provider error. The bounded v2 change selects
a fresh `AvenCrypto.Hardware.v2.` namespace and standard RSA-OAEP-SHA256 empty
labels for Store/Load. There is no v1 name/label reinterpretation or fallback;
the existing failed synthetic slot is preserved. Separate nonexportable keys
bind each vault/slot/protection name, and the shared SDK envelope authenticates
its hardware slot identities. Rust envelope v3, C ABI 1 and application storage
formats are unchanged.

The public sources used for this format decision are
[Microsoft's OAEP parameter contract](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_oaep_padding_info),
[NCryptDecrypt](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdecrypt),
and [RFC 8017, sections 7.1/7.1.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1.1),
which specifies the standard empty label. Implementation is confined to
`windows/src/aven_crypto_windows_hardware.cc`; the actual device roundtrip,
nonexistent-slot refusal and successful-slot reread fixture is
`windows/tests/hardware_device_test.cc`. The sole Windows native run of source
`EA9DA1BF…` and fixture `0589BA7D…` compiled and exited 0 as ordinary Nick/session 1:
store/load comparison passed, a nonexistent slot refused with unchanged output,
and the successful slot reread matched. The retained v1 failure and successful
v2 roundtrip support this bounded correction; they are not general physical-TPM,
crash/power-loss, Hello or full application qualification. Both known synthetic
slots are preserved and no user browser data was used. All provider,
export-policy, OS-presence, prompt-parenting and silent-use refusal checks remain
unchanged; the separate Hello guarantee is still incomplete.


The native v2 proof is `hardware-device-v2-attempt.json` (`DEC7BBEC…`). Actual
ARM64 Client/context/missing-DLL passes are retained in `hello-native-result.json`
(`36A7A21E…`), which also records the initial test-stub linkage compile failure.
The corrected subset-only tail `hello-native-subset-tail.json` (`AA4FCEE0…`)
compiled and ran with exit 0; the earlier passing cases were not replayed.
These receipt paths, full hashes and scope are indexed in
`target/windows-hardware-binding-checks.json`. This extends the recorded native
fixture evidence without qualifying Windows Hello or a full browser release.

### Windows buffer-boundary repair, 30 November 2026

The hardware adapter's buffer repair was independently written from its existing
C callback contract and the guarded-span idiom in
`windows/src/aven_crypto_windows_client.cc`. It introduces no third-party code,
new cryptographic construction, key format, or provider-policy change. The
compiler evidence is recorded in `target/windows-hardware-buffer-checks.json`;
it does not extend prior runtime evidence to Windows Hello.

### Noninteractive WebAuthn probe, 30 November 2026

The availability fixture was independently written against the public
`WebAuthNGetApiVersionNumber` and
`WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable` declarations in Windows
SDK 10.0.28000.0 `webauthn.h`. System32-only dynamic loading follows the existing
native binding's DLL admission pattern. It uses no credential or authentication
operation. Source compilation is recorded separately from unperformed Windows
runtime qualification in `target/windows-webauthn-availability-checks.json`.

### Authenticator-provider metadata query, 30 November 2026

The standalone query was independently written against Windows SDK 10.0.28000.0
and Microsoft's public
[authenticator-list API](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthngetauthenticatorlist)
and
[metadata structure](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_details).
It queries authenticator metadata, not stored credentials, and does not infer
Windows Hello identity or cryptographic capabilities from display names. Local
compiler evidence is in `target/windows-webauthn-authenticators-checks.json`.
The credential-probe plan also now classifies documented deletion `S_OK` as
platform-reported deletion without requiring an undocumented repeat-delete result.

### Single-credential diagnostic source, 30 November 2026

`windows/tests/webauthn_credential_probe.cc` and its portable checks were written
from the public Windows SDK 10.0.28000.0 declarations, documented WebAuthn APIs
and W3C verification rules linked in the [runbook](windows-webauthn-credential-probe.md).
They reuse the SDK's existing native file/ACL helpers and use Windows CNG for
RS256 verification. No proprietary implementation research was used.

The earlier metadata result supplied the raw selector
`08987058cadc4b81b6e130de50dcbe96` and the unmodified name
`Windows Hello\u0300\u1400\u2684\ubb18\u0a29\u0087`. The unusual suffix
remains unexplained. Microsoft's public AAGUID table corroborates the byte value;
it does not authenticate this returned selector. The diagnostic deliberately
keeps attribution unresolved and provides no provider fallback.

Preparation is limited to source, portable checks and cross-built binaries.
No Windows credential, prompt, cleanup, hardware, PRF repeatability or freshness
result is claimed. Production SDK and application packages remain unchanged.

The subsequent diagnostic-only update records an ordered creation failure stage
and one bounded scalar. It was derived from the existing checks and the first
executor-reported run: creation returned `S_OK`, aggregate validation failed,
and exact-ID deletion returned `S_OK` with a verified terminal receipt. No
response bytes, process memory, credential contents or proprietary internals
were inspected. The original response was freed, so the failure remains
unclassified. Requests and acceptance rules are unchanged; another Windows
launch or ceremony is outside this source-preparation step.

The next standalone revision changes only the creation request to supply the
existing saved salt through `pPRFGlobalEval`, with normal conversion and zero
flags. The field and lifetime contract were checked against the local Windows
SDK 10.0.28000.0 and the
[pinned MIT-licensed Microsoft header](https://chromium.googlesource.com/external/github.com/microsoft/webauthn/+/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h).
The request-shape hypothesis comes from
[Bitwarden PR 21998](https://github.com/bitwarden/clients/pull/21998), with use of
creation input corroborated by the
[Chromium Windows adapter](https://github.com/chromium/chromium/blob/main/device/fido/win/webauthn_api.cc).
No implementation was copied. Acceptance checks, diagnostics, cleanup and
production code are unchanged. Only changed-source compilation/linking and
import checks were run; no new ceremony or unchanged Rust-suite rerun occurred.

### Bounded response snapshot, 30 November 2026

The creation-input revision returned `S_OK` and passed the PRF-enabled check,
then stopped at typed-policy stage 8 with zero extensions. The executor reported
one exact-ID deletion with `S_OK`, a durable marker and normal exit 2. No response
bytes, credential contents or process memory were inspected.

The snapshot revision reuses the existing strict CBOR parser and adds only
bounded scalar observations before response disposal. The request, all acceptance
conditions, cancellation, cleanup and production adapters remain unchanged.
Sources reviewed for the output distinction were the
[MIT-licensed Microsoft header](https://github.com/microsoft/webauthn/blob/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h)
(blob `b5eaca30f1ca71050d0df945148069695b650948`), Microsoft's
[required-support documentation](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_cred_protect_extension_in),
[CTAP 2.2 credProtect](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html#sctn-credProtect),
and BSD-licensed Chromium
[Windows conversion](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/device/fido/win/type_conversions.cc)
(blob `21c7c3971d484b547933e7053f7800724edf3e4d`) and
[response validation](https://github.com/chromium/chromium/blob/main/device/fido/make_credential_request_handler.cc)
(blob `f201511c1f62217d695fbf81db11c4fde8ceb0e8`). No implementation was copied.
The missing typed output remains unresolved; these sources do not establish an
exception to the native contract. A future snapshot is diagnostic evidence only.

### Mac guardian completion waiting, 30 November 2026

First-party timing observations on macOS isolated approximately 65–67 ms after each disk-utility stdout EOF in Foundation `Process.waitUntilExit()`. A separate read-only inventory probe compared the current waiter with `Process.terminationHandler` and `DispatchGroup.wait(timeout:)`; completion-notification waiting took approximately 0.03 ms after EOF. No inventory contents or secrets were retained. Sources: Apple's public [Process completion notification](https://developer.apple.com/documentation/foundation/process/terminationhandler) and [bounded dispatch wait](https://developer.apple.com/documentation/dispatch/dispatchgroup/wait(timeout:)) APIs, reviewed 30 November 2026, and the existing first-party `GuardianExit` implementation. No third-party implementation research was used.

`Guardian.swift` now reuses `GuardianExit` for disk-utility subprocesses. Existing termination/kill deadlines, input validation, output bounds, native identity checks, normal-detach proof, full-volume receipt durability and all persisted formats remain unchanged. `MacVaultTests` covers completion without a worker run loop and retrying completion observation after a timed-out wait. This removes observed process-wait overhead; it does not qualify physical power loss or eliminate APFS mount/unmount latency.

### Mac normal unmount and interrupted withdrawal, 30 November 2026

First-party duration traces isolated a 10.79-second image detach during an empty application profile's 10.91-second seal. A narrow macOS 26.5 Disk Arbitration query identified an fseventsd approval-session timeout immediately before normal completion. Only timestamps and fixed event categories were retained; raw messages, file paths and filesystem-event histories were not retained or parsed. An SDK-guardian-only synthetic image reproduced a 9.49-second detach without a browser engine.

Implementation sources are the public unmount(2)/mount(2) contract and sys/mount.h from the installed Apple macOS 26.5/Xcode SDK, reviewed 30 November 2026; Apple's public [Disk Arbitration guide](https://developer.apple.com/library/archive/documentation/DriversKernelHardware/Conceptual/DiskArbitrationProgGuide/); and the existing first-party guardian/resource-admission code. Guardian.swift now uses non-forced kernel withdrawal before normal image detach, retaining exact resource identity, busy refusal, durable receipts and fresh normal completion. A recognized unmounted attachment can be reconciled without treating absence as authorization or proof of sealing. MacVaultTests and the signed disposable helper cases in testing.md cover refusal and interrupted withdrawal.

Apple's public [per-volume event-storage opt-out](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/FileSystemEventSecurity/FileSystemEventSecurity.html) was investigated on disposable images but not adopted; live notification probes, including the control, were not qualified. Filesystem-event storage, monitoring, root-owned metadata, system services and user permissions are unchanged. No third-party implementation research or proprietary extracts were used.

### Linux filesystem owner — 1 December 2026

The Linux owner uses first-party Aven guardian filesystem/process utilities
(original browser artifact `platforms/linux/vault/guardian.cc`, development
storage version 1) and independently authored ABI 1 backend coordination,
receipts and recovery-file handling. Behavioral inputs are Aven's Linux
security-core migration requirement and this SDK's published adapter contract;
implementation references are `linux/aven_crypto_linux_owner.cc`,
`linux/aven_crypto_linux_hardware.c`, the Rust C ABI and the first-party Windows
storage owner. Permitted dependencies are the MIT-licensed gocryptfs 2.6.1
release/source (`https://github.com/rfjakob/gocryptfs/tree/v2.6.1`), TPM2-TSS and
Linux filesystem/process APIs. No third-party proprietary implementation
material was used. Real FUSE/software-TPM tests establish the recorded lifecycle
behavior only, not audit clearance or physical TPM qualification.

## Research exposure record, 30 November 2026

During read-only Windows VBS feasibility research, the SDK research chat encountered a search result from `https://www.fixdlls.com/veinterop.dll` containing third-party binary-derived metadata. The result was excluded from the assessment and was not used for implementation. The feasibility conclusion used Microsoft public documentation, Microsoft's licensed sample source, and Parallels documentation. No implementation was produced by that research pass. This note records the exposure without reproducing the material.

## Custos naming, 3 December 2026

The package, modules, C API and native build inputs now use Custos, following the product naming requirement. This change uses only this repository's own source and its existing Aven callers. It preserves key derivation domains, credential identities, storage formats and recovery bytes. Earlier source identities and verification records above retain their original names.

## 2026-12-22 · macOS portable enrollment

The requirement was explicit password enrollment without an available hardware protector. The Rust and Swift integration uses Custos b0bd399's password envelope, retry journal, APFS storage and guardian contracts. The new C fixture covers enrollment, reopening, cooldown, changes, missing state, kit recovery and hardware-route refusal. Swift tests cover validation and preparation without mounting. A native APFS lifecycle requires a separately signed host and guardian.

## Native integration names, 26 December 2026

QUI-295 separates host configuration from vault identity. Custos a90a222 and Aven 41f2e135 supplied the existing guardian arguments, Linux mount-source checks and Windows provider conventions. The adapters now take explicit host names. The new fixtures use synthetic labels. They exercise argument construction and validation without mounting live storage. No third-party assets, dependencies or implementation sources were added.

## Dependency notices, 27 December 2026

The registry packages in Cargo.lock at 1448242 were checked against their checksum-matched crate manifests. THIRD_PARTY.md now records the locked serde, serde_core, serde_derive and serde_json versions. The inventory check compares the table with Cargo metadata across targets and features. It does not identify which optional components a particular application ships.
