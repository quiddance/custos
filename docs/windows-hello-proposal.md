# Windows Hello secret custody: proposed route

Status: design proposal, 30 November 2026. No implementation or Windows runtime
qualification is claimed here. The frozen custody-v2 adapter remains unchanged.

## Construction

Use the public Win32 WebAuthn API to obtain a credential-specific PRF output
through the platform authenticator with required user verification. Combine that
32-byte output with an independent random secret protected by the existing
Microsoft Platform Crypto Provider adapter. Derive a wrapping key with
HKDF-SHA256 and use authenticated encryption to wrap the core's 32-byte secret.
Both inputs are required: an OS consent Boolean cannot substitute for the PRF,
and a copied or synchronized credential cannot substitute for the local TPM.

This is a proposed composition of documented primitives, not a claim that every
Windows Hello installation supports PRF or fresh verification. Microsoft exposes
PRF fields in the native API; actual credential support must be proved by
creation and successful readback. The presence route must remain unavailable
when either the required credential protection or the PRF operation is missing.

Request platform attachment, internal transport and required user verification.
Require credential protection that disallows use without verification. Admit
only the enrolled credential; validate returned identities, user-presence and
verification flags, fresh challenge and signature. These checks must precede
release of any plaintext key. API-version checks are preliminary capability
hints, not successful enrollment. Reject unsupported policy rather than trying
an external authenticator, generic consent dialog, cached secret or software
replacement for the TPM protector.

A fresh request is needed for every unlock and privileged proof. A returned
verification flag alone is not evidence of a new visible prompt. Immediate
repeat operations and privileged checks must be qualified on supported systems;
if the required freshness cannot be established, the route is unavailable.

Store a bounded, versioned native record containing credential identity, public
verification material, PRF input, nonce and authenticated ciphertext. Bind its
version, vault ID, slot ID, credential ID and policy into the derivation and
associated data. Keep native presence records in a new namespace. Do not
reinterpret v2 device records or silently replace existing enrollment. Read back
both inputs and the final wrapped secret before committing SDK enrollment.

Preserve the existing C callback contract, envelope v3, core retry journal and
recovery kit. The implementation belongs in the SDK's Windows adapter. Native
prompt ownership and cancellation use the HWND and WebAuthn cancellation ID;
late success after application cancellation must not grant access. A native
cancellation entry point may be needed, but no new Rust/C ABI is proposed.

## Qualification sequence

The first fixture should use one disposable credential and synthetic bytes. It
must print statuses and comparisons only, never PINs, PRF output or key material.
It should run as the ordinary interactive user, with a real owner window.

1. Query API/platform availability without prompting or changing configuration.
2. Create the synthetic credential with the required policy. Confirm PRF support
   and perform an assertion/readback. A configured Hello PIN alone is insufficient.
3. Reopen in a fresh process and confirm the same PRF input produces the same
   secret. Repeat with an immediate fresh privileged request and observe prompts.
4. Cancel through both the OS prompt and application cancellation. Confirm typed
   cancellation, unchanged output and no late success.
5. Exercise unsupported policy, absent/short PRF output, wrong credential,
   altered metadata, wrong TPM material and credential loss with injected adapter
   tests. No failure may release a key or weaken the selected route.
6. After the construction passes, exercise all supported SDK modes, fallback,
   retry persistence and kit rebinding through the actual native adapter.

A simulated TPM or VM result is not physical hardware qualification. Do not
reset Hello, clear a TPM, provision a replacement PIN or touch application vaults
to establish these properties. Unsupported OS/authenticator combinations remain
explicitly unsupported.

## Sources

Research used public API documentation and the installed Windows SDK
10.0.28000.0 header. No third-party implementation was copied.

- [W3C WebAuthn PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension):
  credential-specific outputs intended for deriving encryption keys.
- [Microsoft assertion options](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_get_assertion_options):
  attachment, verification, allowed credentials and PRF inputs.
- [Microsoft WebAuthn header](https://github.com/microsoft/webauthn/blob/master/webauthn.h):
  versioned PRF output and credential-protection contracts; MIT-licensed.
- [Microsoft operation cancellation](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthncancelcurrentoperation):
  cancellation by operation ID.

These sources describe APIs. The composition, supported provider set and prompt
freshness still require implementation review and native evidence.
