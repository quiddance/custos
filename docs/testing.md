# Development checks and verification

Use this page when changing Custos or validating an application integration. Start with the commands below; the dated records that follow describe specific source revisions and test environments. A recorded pass does not apply automatically to later changes or another device. For application setup, start with [integration](integration.md).

## Run the checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo test --release --locked
cargo test --release --locked --no-default-features
cargo build --release --locked
```

On macOS or Linux:

```sh
cc -std=c11 -Wall -Wextra -Werror -pedantic -Iinclude examples/c_smoke.c \
  -Ltarget/release -lcustos -Wl,-rpath,"$PWD/target/release" -o target/c-smoke
target/c-smoke
c++ -std=c++17 -Wall -Wextra -Werror -pedantic -x c++ \
  -fsyntax-only include/custos.h
```

The workflow contains the corresponding MSVC command and Swift import check. Cross-compiling a Rust static library needs the Rust target but no filesystem provider:

```sh
rustup target add x86_64-pc-windows-msvc
cargo rustc --release --locked --no-default-features \
  --target x86_64-pc-windows-msvc --lib --crate-type staticlib
```

The dated records below retain the names and hashes used at the time; they are not qualification of a later Custos build.

## Initial core checks, 29 November 2026

| Check | Result |
| --- | --- |
| Rust unit/integration suite, default SQLite feature | Passed: 40 tests, including the subprocess crash-worker entry |
| README example | Passed as a Rust doctest |
| Shared suite without SQLite | Passed; SQLite-only tests are excluded |
| Clippy with all targets/features and with default features disabled | Passed with warnings denied |
| rustfmt | Passed |
| Rust 1.89 minimum | All-target source check passed on macOS ARM64 |
| Native macOS ARM64 libraries | Built; compiled C client ran successfully |
| Swift module import and buffer ownership | Compiled with warnings denied and ran successfully |
| C++ header | Compiled with strict warnings |
| macOS, Windows MSVC and Linux, each ARM64 and x86-64 | Shared SDK source checks passed without SQLite |
| Linux x86-64 shared/static libraries with bundled SQLite | Cross-linked successfully using Zig 0.15.2 |
| Windows x86-64 MSVC static library | Cross-compiled successfully without SQLite |
| RustSec dependency check | No reported vulnerabilities or advisory warnings in Cargo.lock; see THIRD_PARTY.md for the database revision |

The Windows GNU source check passed, but a GNU DLL link through Zig failed on its handling of Rust's `.def` linker argument. The MSVC static build is the verified Windows binary path here. Those local cross-builds did not verify a Windows DLL or an ARM64 linked library.

CI is configured to run native Rust/C checks on macOS, Windows and Linux, Swift on macOS, the minimum compiler check, six cross-target source checks, and a RustSec dependency advisory check that fails on warnings. Workflow permissions are read-only, and a newer push cancels an obsolete run for the same ref. The results above were collected locally before the first GitHub push. Check the [workflow runs](https://github.com/quiddance/aven-crypto/actions/workflows/ci.yml) for remote results. Local cross-compilation is not native OS execution.

## First GitHub run

The [initial private-repository run](https://github.com/quiddance/aven-crypto/actions/runs/46261160134) passed on 29 November 2026 for commit `238eeae2bc8318eac3e11066704e766d8cf2fd32`. All five jobs succeeded: native Ubuntu, macOS and Windows, six-target portability, and Rust 1.89 compatibility. The native jobs ran the Rust test suites and compiled C client; macOS also ran the Swift import check. This establishes native SDK execution with fixture backends, including the Windows DLL, not production storage-adapter qualification.

The current workflow also checks dependency advisories and lints the build without SQLite. Follow the workflow link above for results on later commits.

## What the tests exercise

`tests/recovery.rs` drives the coordinator with a stateful backend and a journal that can fail before or after any selected commit. It covers:

- recovery-kit confirmation before creation and retry of interrupted creation;
- wrong passwords, device cancellation, failed key-store writes and wrong readback keys;
- password/device/kit recovery after restart, including lost passwords during pending creation and migration;
- every journal boundary in unlock and lock, with both pre-commit and ambiguous post-commit failures;
- a mount that exists even though open returned an error;
- busy unmount and a missing completion receipt after unmount;
- readback failure after a committed password change;
- password and device enrollment commits that return an error after changing storage;
- damaged or missing SDK metadata restored from an offline kit, without an OS credential store;
- rejected wrong-vault/backend keys and tampered lifecycle/migration intent;
- interrupted copy, verification, publication, activation and source retirement;
- repeated kit-based password reset and metadata restoration after uncertain commits;
- truncated input, future format refusal, stale writes and exclusive ownership.

`tests/journal.rs` uses real SQLite files. It checks compare-and-swap conflicts, predecessor retention, rejected writes, oversized records and refusal to modify unrelated/future databases. Its child process performs multi-page transactional writes and exits without Rust destructors before or after commit. A new process then opens the journal and recovers the expected credential. This tests process-exit recovery, not a physically interrupted disk flush.

`tests/ffi_journal.rs` checks the exported journal API and buffer ownership. `examples/c_smoke.c` links against the actual dynamic library and exercises enrollment, password/device access, missing-receipt retry, restart, kit-based password reset and lost-metadata restoration. Its storage backend is a fixture.

Cryptographic tests cover domain separation, AEAD tampering, every envelope component, KDF bounds, an RFC 5869 HKDF vector and a frozen deterministic v1 envelope digest. `tests/parser.rs` feeds 2,341 bounded pseudorandom byte sequences plus deeply nested JSON into the parsers. This is a repeatable mutation corpus, not a coverage-guided fuzzing campaign.

## Still required for release

Release validation covers the macOS APFS, Windows cppcryptfs/Dokany, and Linux gocryptfs adapters. Check flush semantics, mount identity, permissions, crash ownership, completion receipts, damaged-container recovery, and dependency installation against the exact shipped source and target systems. The scoped runs below record coverage; they do not establish every native failure path or an independent security audit.

Each consuming application needs its own file-routing, consumer-shutdown, UI, and accessibility checks. Backup restoration on real devices, physical power-loss and disk-full tests, sustained coverage-guided fuzzing, and an independent security audit remain outstanding.

## macOS integration checks, 29 November 2026

These runs cover changes after the initial source review; they do not extend that review to the later code. All inputs are synthetic. Rust defaults: 45 unit/integration tests plus one doctest pass; without SQLite: 38 unit/integration tests plus one doctest pass. All-target/all-feature Clippy passes with warnings denied. rustfmt, the compiled C fixture (including explicit application/device-only enrollment), strict C++ header check and Swift C-ABI buffer fixture pass. The Rust static library was rebuilt with `MACOSX_DEPLOYMENT_TARGET=14.0`.

Seven `MacVaultTests` pass: application policy, mandatory recovery readback, FIFO receipt admission/lease unwind, normal-only completion, historical completion refusal, unowned/stale/future retirement refusal and byte-verified copy/link refusal. A separate consuming application recorded 153 selected core/native tests and 30 packaging/smoke-tool tests passing. Its full rendering suite stopped after macOS system-service stalls and is not recorded as passing. The signed APFS fixture passed encrypted creation, export exclusion, consumer drain/sealing, wrong-password rejection, remount with retained application data, and verified removal of protection. A separate UI fixture checked recovery-kit Save/readback and Cancel with dummy bytes; it did not authenticate a device. Later UI wording changes reused the same SDK/native binaries. Application hashes, source identities, and scope are retained in the `.local/crypto-migration` receipts referenced in [provenance](provenance.md). These are integration results from one application, not general workload coverage.

Physical power loss, disk-full injection, hardware user-presence enrollment, recovery after essential APFS metadata damage, every provider failure cut and cross-device backup restoration remain unverified. Passing coordinator fakes does not fill those native gaps.

Fresh-authentication regression: an existing open grant cannot authenticate a wrong password or cancelled/wrong device key. The Rust check also proves unchanged status, mount, journal and backend calls. C commands 13/14 exercise that boundary through the real ABI. The application fixture also checks that removing protection with a wrong secret fails while the vault is already unlocked, then verifies successful removal with the right credential.

## Windows adapter checks

The [Windows native adapter records](#windows-native-adapter-records) covers ARM64 C++ header and native-context tests against the Rust SQLite DLL. Those tests use synthetic files and unavailable provider binaries; they do not mount encrypted storage. Earlier loader/client tests cover DLL admission and callback ownership at their recorded revisions. A real provider/driver lifecycle, crash recovery, and cross-device restoration still need qualification.

## Device-bound authentication cohort, 29 November 2026

The source/artifact identities for this addition are in [hardware-verification.json](hardware-verification.json). Local checks passed: Rust formatting; Clippy with default and no default features; 65 default-feature unit/integration tests plus one doctest; 57 no-default-feature tests plus one doctest; the compiled legacy and hardware C fixtures; C++ header checks; and fourteen Swift adapter tests. The four hardware-context tests cover per-operation context creation, disabled authentication reuse, cancellation, missing context factories, and typed OS errors; they do not invoke a hardware prompt. Fourteen Rust hardware tests cover all three modes, fallback, cooldown persistence, cancelled/unavailable credentials, OS lockout, clock rollback, missing/corrupt retry records, before/after-commit cuts, mode changes, new-device kit recovery, pending migration, and downgrade/tamper refusal.

Portable source checks passed for both desktop architectures on macOS, Windows MSVC and Linux. Rust 1.89 passed an all-target check. The Windows hardware adapter passed strict Clang/Windows-SDK source checks for ARM64 and x86-64, with and without exceptions. These are source checks, not Windows execution.

An isolated Linux ARM64 container with TPM2-TSS 4.0.1 and two software TPMs passed seal/unseal, reopen, different-device refusal, duplicate-key refusal, unsupported-presence policy and file-link/permission checks. Salted session use runs through the actual TPM2-TSS API. The production adapter also compiled separately with strict C warnings. The software TPM's expected integrity error on the different-device case is a successful refusal, not a failed suite.

CI now includes the new C fixture, Swift package tests, Linux software-TPM fixture and Windows native-source compilation. These workflow changes have not yet run remotely. Real Secure Enclave prompts, physical TPMs, Windows Hello, hardware reset, authentication enrollment changes, OS lock/sleep and power-loss behavior still require native qualification. The prior signed application fixtures do not establish those new hardware guarantees.


## Windows hardware Client binding, 30 November 2026

The additive `aven_crypto_uses_hardware_authentication` routing query is covered
by both compiled C fixtures, including null, portable and all three hardware
modes. Rust format, all-target/all-feature Clippy, 65 default-feature tests plus
one doctest, and 57 no-default-feature tests plus one doctest passed after this
getter. The host C++20 no-exceptions `hardware_client_test.cc` passed against
the actual SQLite/C ABI with fake hardware keys: exclusive preparation
admission, callback/thread ownership, cancellation, retained open grants,
existing-record preparation refusal, buffer allocator lifetime, restart and
kit restoration, plus the existing portable binding checks. Exact commands and
source identities are retained in `target/windows-hardware-binding-checks.json`.

Native Windows ARM64 capability/provider diagnostics, retained v1 device-key
readback failure and successful v2 device roundtrip are recorded in the [Windows adapter](#device-bound-binding-check-30-november-2026).
Both providers opened; Passport's mixed flags are refused by current SDK policy,
so this is an implementation limitation rather than proof of missing user
configuration. Native hardware, Windows Hello and full application qualification
must not be inferred from the passing host tests or the capability bit.


The later retained-key readback diagnostic isolated the v1 device failure to
silent NCryptDecrypt (`80280095`, TPM_20_E_SIZE), after provider/key/policy and
Credential Manager success. The subsequent Windows native-custody v2 correction
uses an empty OAEP label in a new namespace and a fresh, explicitly recorded
synthetic slot. Source `EA9DA1BF…` and fixture `0589BA7D…` compiled and ran once
with exit 0 on Windows 11 ARM64 under ordinary Nick/session 1: store/load and
in-memory comparison passed, the nonexistent slot returned 5 with unchanged
output, and the successful slot reread/compare passed. No key bytes were logged;
both known v1/v2 slots are retained. This qualifies only that VM's device-key
fixture, not physical hardware, Hello or a full application lifecycle. No Rust
source changed for this correction, so unchanged shared suites were not rerun.
The [Windows adapter record](../windows/README.md) retains the exact successful
and failed identities separately from the shared envelope format.


The native v2 proof is `hardware-device-v2-attempt.json` (`DEC7BBEC…`). Actual
ARM64 Client/context/missing-DLL passes are retained in `hello-native-result.json`
(`36A7A21E…`), which also records the initial test-stub linkage compile failure.
The corrected subset-only tail `hello-native-subset-tail.json` (`AA4FCEE0…`)
compiled and ran with exit 0; the earlier passing cases were not replayed.
These receipt paths, full hashes and scope are indexed in
`target/windows-hardware-binding-checks.json`. This extends the recorded native
fixture evidence without qualifying Windows Hello or a full browser release.

## Windows bounded-buffer repair, 30 November 2026

The native hardware adapter passes strict Clang/Windows SDK source checks with
`-Werror -Wunsafe-buffer-usage` for ARM64 and x64, with exceptions enabled and
disabled. Fixed-size spans now delimit the 16-byte slot and 32-byte key callback
buffers; arrays and bounded range copies cover policy decoding and the validated
256-byte Credential Manager payload. The two raw-span conversions are confined
to documented C/Windows API allocation boundaries. Unknown callback operations
are refused before forming their buffer views.

Custody-v2 names, OAEP-SHA256 with an empty label, provider admission, key policy,
retry handling, and the C ABI are unchanged. Source hashes and all four compiler
commands are recorded in `target/windows-hardware-buffer-checks.json`. This is a
compiler repair, not a new native runtime or Windows Hello qualification. The
existing provider check still refuses Passport's mixed hardware/software flags.

## Noninteractive Windows WebAuthn availability probe

`windows/tests/webauthn_availability_test.cc` loads the system WebAuthn DLL and
queries only its API version and platform user-verification availability. It
creates no credential or key, requests no prompt, and calls no network,
provisioning or settings API. It does not use the Rust DLL or the storage adapter.

Build from a Windows SDK/MSVC development shell:

```bat
cl /nologo /std:c++20 /W4 /WX /EHsc windows\tests\webauthn_availability_test.cc /Fo:target\webauthn-availability.obj /Fe:target\webauthn-availability.exe
```

Exit 0 means the query completed; `platform_uv_available` is 0 or 1. Exit 1 means
the query failed, with its HRESULT reported. Exit 2 means the system DLL, required
exports or API version was unavailable. Unknown availability is always -1, never
0. `api_version=0` on an unavailable path is a sentinel, not a detected version.

These values do not establish PRF support, credential protection, hardware
custody, fresh verification or Windows Hello provider identity. No guest run is
recorded yet. The source hash and four strict ARM64/x64 compiler checks are in
`target/windows-webauthn-availability-checks.json`.

## Noninteractive WebAuthn authenticator metadata query

`windows/tests/webauthn_authenticators_test.cc` is separate from the availability
probe and application packaging. It loads only the System32 WebAuthn DLL and
calls the API-version query, `WebAuthNGetAuthenticatorList` and its matching free
function. It never calls a credential-list, credential-creation, assertion,
deletion, settings or network API.

The source uses Windows SDK 10.0.28000.0 declarations. Runtime API version 9 or
later and all required exports are mandatory. Query options and accepted
metadata entries use version 1. The fields available here are provider ID,
display name and lock state; there is no PRF, hardware or authenticated
Windows Hello identity field.

```bat
cl /nologo /std:c++20 /W4 /WX /EHsc windows\tests\webauthn_authenticators_test.cc /Fo:target\webauthn-authenticators.obj /Fe:target\webauthn-authenticators.exe
```

The fixed output slot is `target/webauthn-authenticators.exe`. Source hashes and
four strict ARM64/x64 compiler checks are in
`target/windows-webauthn-authenticators-checks.json`. No Windows runtime result
is recorded for this fixture yet.

Output is bounded to 16 providers, 256 bytes per opaque ID and 128 UTF-16 code
units per name. Control/non-ASCII characters, quotes and backslashes are escaped
as UTF-16 `\uXXXX` units. Logo bytes are neither read nor printed. Oversized,
missing or unsupported metadata is refused rather than truncated into an
apparently usable provider ID.

Exit 0 means nonempty, structurally valid metadata was printed. It does not mean
a Windows Hello provider was identified. Exit 1 means query failure or invalid
metadata. Exit 2 means missing DLL/exports/API support or no providers reported.
A raw `NTE_NOT_FOUND` means no authenticator details were reported, as documented
in the SDK header; it does not establish that Windows Hello is unconfigured.
If only plugins appear, or built-in provider identity remains ambiguous, stop at
that prerequisite. Never invent a provider ID or begin a credential ceremony
from this query's success alone.

## Single-credential WebAuthn diagnostic fixture

The [fixture runbook](windows-webauthn-credential-probe.md) defines the first
feasibility phase and the exact opaque selector. Source and review binaries are
prepared. The first Windows run created one synthetic credential, stopped at
unclassified response validation, and received platform-reported deletion for
that exact credential. The subsequent diagnostic run identified stage 6,
`bPrfEnabled=false`, and completed exact-ID deletion. The creation-input correction
then passed that flag and failed stage 8 with an empty typed-extension list; exact-ID
deletion and normal exit 2 completed. No assertion ran. The next diagnostic-only
snapshot has not run on Windows; it preserves that rejection and adds independent
bounded observations using the existing parser. Portable response/parser/state tests
pass with ASan and UBSan. Four ARM64/x64 source checks pass with normal warnings
as errors; the additional unsafe-buffer check fails at two existing sites in
`aven_crypto_windows_files.h`, which remains unchanged. Do not count this as a
strict compiler pass or native Hello qualification.

`target/windows-webauthn-credential-checks.json` records source, dependency and
binary hashes, compiler commands, the inherited diagnostics and focused portable
checks. Unchanged Rust suites were not rerun for this revision.
Real CNG signature verification, cancellation and receipt durability under
failure remain untested. See the runbook for the bounded creation/deletion
observation and its limits. The fixture has no effect on
the production adapter, Rust ABI or application packages.

## Mac guardian completion waiting, 30 November 2026

The completion-wait change passes Rust formatting, all-target/all-feature Clippy with warnings denied, release tests with default features and without default features, and all 16 Swift adapter tests. Two added tests check a timed-out wait followed by successful repeated completion observation, and three real read-only disk-inventory commands from a worker without a run loop. No Rust/C ABI or persisted-format change was made. Signed application timing and lifecycle qualification is recorded separately by the host application; these adapter tests do not qualify physical power loss.

## Mac normal withdrawal, 30 November 2026

The Mac-only guardian change passes Rust formatting, all-target/all-feature Clippy with warnings denied, both release feature configurations and all 17 Swift tests. The new unit case refuses unmounted-attachment admission if any mount-point key or malformed/partial BSD device is present.

A separately signed helper used one disposable encrypted image. Three normal mount/write/seal cycles preserved committed bytes; normal seals took 127–157 ms. A competing mounted owner was refused without disturbing the original data. Holding an open file kept the volume mounted and produced only Busy; releasing it allowed normal sealing. A helper killed after normal kernel unmount left an attached image with no mounted volumes; a fresh helper reconciled that attachment, reopened the encrypted data with the key, preserved its bytes and produced fresh normal sealing proof. A separate isolated helper injected one EBUSY eject result after kernel withdrawal; the retained-device retry completed normally in 610 ms without a force flag or missing-mount proof. No injected helper is packaged.

These native tests do not qualify physical power loss, arbitrary foreign applications' in-memory buffers, or all supported OS/provider versions. The host application separately records its complete browser lifecycle and cold-start user checks. No Rust/C ABI, authentication policy or persisted format changed.

## Windows native adapter records

The following revision-specific records were moved from the Windows setup guide. Their results and limits are unchanged.

### Storage and client checks

Recorded ARM64 checks compiled and ran `native_headers_test.cc` and
`native_context_test.cc` against the Rust SQLite DLL using C++20,
no exceptions, /W4 /WX /UNDEBUG and NOMINMAX. The latter uses disposable synthetic
files and deliberately unavailable provider binaries: it covers native-state
roundtrip/reload, independent lease conflict, exclusive kit write/readback and
refusals, persistent typed attempts and damaged-state refusal. It launches no
provider, driver, or host application. Earlier client binding tests covered SQLite and
callback ownership plus missing/subset DLL refusal; their exact source cohorts
are distinct from later AUTHENTICATE additions. Current shared C smoke tests
cover commands 13/14. The owned-subprocess
`native_creation_recovery_test.cc` also compiled and returned zero on Windows 11
ARM64 under an ordinary user account, using storage `2DF12711…`, fixture
`FAA99EAB…`, the SQLite-enabled Rust DLL and the actual provider. The compile
used C++20, /W4 /WX /UNDEBUG, NOMINMAX and no C++ exceptions. The fixture
interrupts its own Creating operation after the mounted target is recorded.
Wrong-secret recovery preserves the native record and exact alias identity and
target; correct recovery reaches Locked, unlock restores the stored sentinel,
and normal sealing requires the actual provider's zero exit and an empty alias.
The injected child/provider interruption is failure setup, not a normal-exit
claim. The recorded compile/runtime receipts are
`native-creation-compile.json` (`BF0843A7…`) and
`native-creation-runtime.json` (`860C0AFC…`), with source projection `B9F89248…`.
This qualifies that narrow real-provider Creating replay, not the full host
application lifecycle, all crash boundaries, hardware power loss, x64, Windows
10, clean driver installation, or production use. The tested Windows Auth1–14
C-header/DLL cohort does not qualify newer canonical hardware commands.


### Device-bound binding check, 30 November 2026

The Client binding and new read-only format query passed host ARM64 checks with
synthetic storage/key callbacks: Rust format/Clippy, 65 default-feature tests
plus a doctest, 57 no-default-feature tests plus a doctest, both compiled C smoke
fixtures, the strict C++ header check and the C++20 no-exceptions
`hardware_client_test.cc`. Its source, commands and limits are recorded in
`target/windows-hardware-binding-checks.json`. These host runs exercise the real
C ABI and SQLite allocator/journal, not Windows key custody or Hello.

A separate Windows 11 ARM64 ordinary-user run compiled
`hardware_capabilities_test.cc` against hardware source `CA1779A7…` and reported
`hardware_capabilities=1`. The bounded provider-only diagnostic
`hardware_provider_diagnostic.cc` (`22EED452…`) reported successful opening and
ImplType reads for both providers: Platform flags 1, Passport flags 3. Passport
therefore reports both hardware and software capabilities, and the current
SDK's strict software-bit refusal suppresses its presence capability. These
provider flags do not establish that the user lacks Windows Hello, nor prove
the custody of an individual Passport key. The native Hello route remains
incomplete until a documented key-level guarantee and an actual authenticated
key-release test satisfy the SDK contract. Generic high-protection UI and a
separate consent result are not substituted for it.

The one-shot device fixture `hardware_device_test.cc` (`4A9AF616…`) stored its
known synthetic slot successfully but failed readback with SDK result 5:
`device_store=0 device_load=5 match=0`. The slot is retained; it is not overwritten
or deleted. A single fixed diagnostic copy of the same SDK source in
`target/windows-hardware-readback-diagnostic.cc` and
`hardware_device_readback_test.cc` tests only that existing slot and emits public
stage/status codes, with no key/credential contents. That v1 failure
cannot be overruled by the preliminary capability bit or host callback tests.
Client/admission/loader execution and the full encrypted-filesystem lifecycle
are separate checks; no new browser build is qualified by this note alone.


The retained v1 readback diagnostic subsequently reached every admission,
key-open, export-policy and Credential Manager step successfully, then returned
`80280095` (`TPM_20_E_SIZE`) from silent NCryptDecrypt. Its frozen diagnostic source
is `D6EB787F…`; the readback-only fixture is `E8D5E63D…`. No Store, deletion,
enumeration or settings change occurred during that diagnostic. The previous
native v1 OAEP label was the full UTF-16 name; its size is a plausible cause of
the TPM error, not an independently established general provider limitation.

The bounded v2 change uses standard OAEP-SHA256 with an empty label under a
new native namespace instead of reinterpreting v1 storage. Source `EA9DA1BF…`
and fixture `0589BA7D…` compiled and ran once with exit 0 on Windows 11 ARM64
as ordinary Nick/session 1. The literal result was
`device_store=0 device_load=0 match=1 missing_load=5 missing_output_unchanged=1 reread=0 reread_match=1`.
Its synthetic v2 slot is `9a4d1029-c351-4972-b208-66458f31de71` in vault
`4e779251-b1e6-442e-91d2-3ca49d007a29`; nonexistent slot ending in `72` refused
without changing output, and the successful slot read back again. Both the
successful v2 slot and failed v1 slot ending in `70` are retained. This is actual
native evidence for that device-only roundtrip/refusal on this VM, not physical
TPM, Windows Hello, crash/power-loss or full browser qualification. No Rust
source changed for the v2 correction; unchanged shared suites were not rerun.


The native v2 proof is `hardware-device-v2-attempt.json` (`DEC7BBEC…`). Actual
ARM64 Client/context/missing-DLL passes are retained in `hello-native-result.json`
(`36A7A21E…`), which also records the initial test-stub linkage compile failure.
The corrected subset-only tail `hello-native-subset-tail.json` (`AA4FCEE0…`)
compiled and ran with exit 0; the earlier passing cases were not replayed.
These receipt paths, full hashes and scope are indexed in
`target/windows-hardware-binding-checks.json`. This extends the recorded native
fixture evidence without qualifying Windows Hello or a full browser release.

## macOS guide coverage note

The setup guide previously summarized its test coverage as follows. This historical note is not an updated hardware qualification.

Synthetic Swift tests cover path admission, FIFO refusal, lease unwinding, normal-only completion, rejection of historical completion proofs, mandatory recovery readback, and verified copying. A separate signed application fixture exercises APFS enrollment, lock/remount, and removal; its recorded scope is in [verification](testing.md).

Physical power loss, disk-full behavior, hardware authentication, and every supported OS/filesystem/architecture combination still need testing. An unlocked mount remains readable to other software that has the required OS permissions.
