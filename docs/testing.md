# Verification and limits

This page records the initial local checks on 29 November 2026. Tests use generated fixture credentials and synthetic storage. No real Aven profile was opened, encrypted, migrated or removed.

## Local results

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
  -Ltarget/release -laven_crypto -Wl,-rpath,"$PWD/target/release" -o target/c-smoke
target/c-smoke
c++ -std=c++17 -Wall -Wextra -Werror -pedantic -x c++ \
  -fsyntax-only include/aven_crypto.h
```

The workflow contains the corresponding MSVC command and Swift import check. Cross-compiling a core static library needs the Rust target but no filesystem provider:

```sh
rustup target add x86_64-pc-windows-msvc
cargo rustc --release --locked --no-default-features \
  --target x86_64-pc-windows-msvc --lib --crate-type staticlib
```

## Still required for release

Native APFS/cppcryptfs/gocryptfs and OS credential adapters have not been implemented or qualified in this repo. Their actual flush semantics, mount identity, permissions, crash ownership, receipt durability, damaged-container recovery and dependency installation remain untested here. The reported Aven Windows alias/receipt defects are not fixed in Aven by this separate SDK.

Chromium consumer shutdown, plaintext routing, browser UI/accessibility, migration from old Aven envelopes, backup restoration on real devices, physical power-loss/disk-full tests, a sustained coverage-guided fuzzing campaign and an independent security audit remain outstanding. The prototype's passing tests are a starting point for that work, not release clearance.
