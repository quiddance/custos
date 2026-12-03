# Working on aven-crypto

Keep this repository private until its public release is explicitly authorized.

Read README.md, SECURITY.md and docs/adapters.md before changing lifecycle or key handling. This is an independent encrypted-storage SDK. Keep application-specific storage routing and UI frameworks outside it.

Use public platform APIs, appropriately licensed dependencies and independently written code. Do not introduce proprietary binary-analysis output, decompiled code, private declarations or copied proprietary assets. Record sources and unresolved provenance in docs/provenance.md. The shared Rust core was written from behavioral requirements and public dependency APIs. Native adapters also reuse first-party source; keep that provenance intact.

Keep a working recovery route through every failure. Never overwrite a key in place, silently downgrade encryption/authentication, discard an unrecognized format, or infer safe cleanup from a path or dead process alone. A passing fake-backend test does not qualify an OS adapter. Preserve data when a resource's ownership or durability is uncertain.

Update the integration and format docs when changing public behavior. Write documentation in the maintainer's voice: describe the library directly, without references to an owner, requester, chat, or agent. Keep examples application-neutral, retain exact API and format identifiers, and explain OS differences. Keep claims specific and honest about what has run. Follow existing Rust structure; use rustfmt and Clippy. Every new critical branch needs a failure-path test. Do not regenerate compatibility vectors just to make a format change pass.

Before handing off changes, run:

    cargo fmt --check
    cargo clippy --locked --all-targets --all-features -- -D warnings
    cargo test --release --locked
    cargo test --release --locked --no-default-features

Changes to the C ABI also require the compiled C fixture and header checks; see docs/testing.md. Keep output in target/ and reuse its existing per-target slots. Use synthetic application data and credentials in tests. Do not publish, tag a release or claim audit clearance without explicit authorization and the required dependency/license/provenance checks.
