# Single-credential WebAuthn probe

Status: diagnostic snapshot prepared for review, 30 November 2026.
The first ARM64 binary (`406ddabe…`) created one synthetic credential, rejected
its response without a failure stage, and completed exact-ID deletion. Its
successor (`4d06efb7…`) localized the rejection to stage 6: `bPrfEnabled=false`.
Adding the existing saved input through `pPRFGlobalEval` (`f1f40b9b…`) passed
that check and stopped at stage 8: the typed extension count was zero. Each run
completed one exact-ID deletion with `S_OK`, a durable marker and normal exit 2,
according to the executor's terminal receipts. None reached assertion validation.

The current source adds a bounded diagnostic snapshot before freeing the response.
It has not run on Windows. Requests, acceptance conditions, cleanup, production
adapter, Rust ABI and application packages are unchanged. Readback remains
disabled after a typed-policy failure. Another launch or ceremony requires
separate approval.

This first experiment asks whether one pinned authenticator can create a
credential with the required policy, return a verified assertion with a 32-byte
PRF result, cancel an operation, and delete that exact credential. Repeatability
across processes and fresh verification on each privileged request are later
checks. A successful result here will not qualify Windows Hello or the proposed
vault-key wrapping design.

## Fixed request contract

| Field | Exact choice |
| --- | --- |
| RP ID | `sdk-prf-probe.quiddance.com` |
| Origin | `https://sdk-prf-probe.quiddance.com` |
| RP display name | `Quiddance SDK disposable PRF probe` |
| User name | `sdk-prf-probe` |
| User display name | `Disposable SDK test credential` |
| User handle | 32 random bytes from `BCryptGenRandom`, generated once and durably recorded before creation |
| Algorithm | RS256 only: COSE `-257`, RSA 2048, exponent 65537; no algorithm fallback |
| API | Require version 9 for this probe; no automatic version downgrade |
| Make/get options | Both version 9 |
| RP/user/client-data structs | Version 1 |
| COSE parameter/credential structs | Version 1 |
| Required creation output | Attestation version 8 |
| Required assertion output | Assertion version 6 |
| Attachment/transport | Platform and internal only; USB, NFC, BLE and hybrid are not alternatives |
| Verification | `WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED` |
| Credential protection | `credProtect`, value `WEBAUTHN_USER_VERIFICATION_REQUIRED` (3), `bRequireCredProtect=TRUE` |
| Resident credential | Required, so the documented platform deletion API applies |
| Attestation conveyance | None; this probe makes no hardware-attestation claim |
| PRF | `bEnablePrf=TRUE`; the same saved 32-byte input is supplied through `pPRFGlobalEval` on creation and `pHmacSecretSaltValues` on assertion; `dwFlags=0` |
| Request challenge | A fresh 32-byte random challenge for each ceremony |
| Timeout | Request 60 seconds; keep the owner and Cancel responsive if Windows exceeds it |

Client-data JSON is generated locally with exactly the requested type
`webauthn.create` or `webauthn.get`, unpadded base64url challenge, the fixed origin,
and `crossOrigin=false`. Remote-origin, payment, hybrid-device, autofill and
browser-private options remain unset. Returned client data must match those
values and the actual signed request; no alternate origin or challenge is
accepted. No network request is needed to use these identifiers.

The creation input descriptor is stack-owned and remains alive across
MakeCredential. It points to the existing saved salt, with no second input.
Normal PRF conversion is retained; the salt is neither prehashed nor passed as
raw HMAC input. This follows the
[pinned Microsoft header](https://chromium.googlesource.com/external/github.com/microsoft/webauthn/+/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h).
[Bitwarden's merged PR](https://github.com/bitwarden/clients/pull/21998) reports
that omitting creation input could leave Windows Hello's PRF-enabled result
false. That is the hypothesis being tested, not proof that this VM will succeed.

## Authenticator selection is a separate gate

The separate metadata query returned one opaque ID:
`08987058cadc4b81b6e130de50dcbe96`. The fixture passes those exact 16 bytes in
both version-9 request structures. It performs no GUID conversion, display-name
matching, discovery or fallback.

The returned name was
`Windows Hello\u0300\u1400\u2684\ubb18\u0a29\u0087`. Preserve that observation;
its suffix is unexplained. The bytes match an entry in Microsoft's
[published Windows Hello AAGUID table](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-entra-passkeys-on-windows#supported-windows-hello-passkey-aaguids),
but a selector ID and display name do not attest provider identity or hardware.
Attribution remains unresolved.

This fixture is an explicit diagnostic exception to the earlier attribution
gate. It can test whether targeting that ID works. It cannot resolve attribution
by itself. The operator must independently observe the Windows UI and cancel if
a different provider or an unexpected account flow appears. Do not try another
provider or change Windows settings.

## One credential and explicit actions

Use one fixed SDK fixture directory and a separate test executable. The private
fixture directory is owned by the current user, refuses links/reparse points,
and has an exclusive lease. Reuse the existing native file/ACL helpers. It must
not be inside an application profile. The executable is not packaged into Aven.

The owner window has six buttons:

1. **Create one.** Writes and reads back a creation intent before calling the
   API. Creation is allowed once; cancellation or uncertainty never enables a
   second attempt.
2. **Read back.** Requests an assertion for the returned credential ID, fixed RP,
   selected authenticator and saved PRF input. Verifies the response and discards
   the PRF output.
3. **OS cancel check.** Starts an assertion. The operator cancels in the Windows
   dialog. A successful assertion fails this case.
4. **App cancel check.** Starts an assertion, then requests cancellation after
   1.5 seconds. A skipped OS call cannot pass this check. Observe the prompt and
   its dismissal separately; the timer and HRESULT cannot prove what was shown.
5. **Cancel active.** Invalidates the current generation, then asks Windows to
   cancel. This also applies to owner close.
6. **Delete test credential.** Deletes only the actual credential ID returned by
   this creation. It remains available after validation fails when a durable ID
   receipt exists.

Readback must pass before either cancellation check is enabled. Creation and
assertions cannot resume after process exit. Reopening supports exact-ID cleanup
only, with an executor-pinned receipt digest.

The UI thread remains responsive while a single worker calls WebAuthn. Each
operation has its own cancellation ID and generation. Owner close or Cancel
invalidates the generation before requesting OS cancellation. No result from an
invalidated generation counts as a successful ceremony. Keep the HWND alive
until the worker returns. There is no forced thread termination or automatic
next prompt. If Windows does not return, retain the intent and stop the run.

If creation returns an ID after cancellation, record that exact ID for cleanup
but discard authentication success. Copy the bounded credential ID into a
durable receipt before performing later validation. If the process dies between
creation and receiving/persisting an ID, label the slot `creation_uncertain`.
Do not create another credential or enumerate stored credentials to find it.

## Response checks

Creation must return the expected structure version, resident-key status,
internal transport, PRF-enabled status and exactly the required credProtect
policy with the documented output type and length. Bound every OS-returned
buffer before copying or decoding. A missing or weaker policy stops the probe;
any known created ID remains eligible only for exact cleanup.

Validate the authenticator-data RP hash, UP and UV flags, attested credential ID
and strict RSA public-key parameters. Require the authenticator-data credProtect extension
to agree with the typed API output. With attestation set to none, this is a
trusted-OS metadata check, not a verified attestation signature. Reject duplicate/truncated/oversized or
unexpected CBOR fields instead of guessing. Keep the public key in memory for this process. Persist only the actual
credential ID in the cleanup receipt. Registration is not a claim of trusted
hardware merely because its public key is well formed.

Every assertion must match the pinned credential, user handle, provider request,
RP hash, client-data challenge/origin and internal transport. Require UP and UV.
Verify the RS256 signature with CNG over authenticator data plus SHA-256 of the
actual client-data JSON. Require exactly one 32-byte PRF result and no unexpected
second output. Check signature-counter consistency where a nonzero counter is
provided; a zero counter is not freshness evidence.

Do not save or print raw PRF bytes, signatures, PINs or key material. The fixture
zeroes PRF output before freeing the OS response. Status output contains
HRESULTs, booleans and the bounded diagnostic fields below. It does not persist a PRF verifier, so it cannot claim PRF
repeatability. The signature verifier also rejects a one-bit change to each
otherwise valid signature before accepting readback.

Human observations belong in the executor's receipt. They are never inferred
from a successful HRESULT, UP/UV flags or an automated check result.

## Creation failure diagnostics

Two additional numeric fields identify the first failed check:
`creation_failure_stage` and `creation_detail`. The acceptance chain stops
at its first failure; the separate snapshot below observes admitted buffers
without changing that result. A zero detail does not mean success; interpret it using the
stage. No raw credential, client-data, authenticator-data, signature or PRF
bytes are logged.

| Stage | Meaning | Detail |
| --- | --- | --- |
| 0 | Creation validation was not reached, or this is another action | 0 |
| 1 | MakeCredential did not return `S_OK` | 0; use the existing HRESULT field |
| 2 | `S_OK` returned without an attestation response | 0 |
| 3 | No durable returned-credential receipt | Declared credential-ID length |
| 4 | Output structure version differs from 8 | Actual version |
| 5 | Resident-key flag is false | 0 |
| 6 | PRF-enabled flag is false | 0 |
| 7 | Used transport differs from internal | Actual transport value |
| 8 | Typed extension validation failed | Declared extension count |
| 9 | Authenticator-data buffer failed pointer/size admission | Declared byte length |
| 10 | Client-data buffer failed pointer/size admission | Declared byte length |
| 11 | Returned client-data bytes differ from the request | Returned byte length |
| 12 | Authenticator data has an invalid length | Byte length |
| 13 | RP hash differs | 0 |
| 14 | Creation flags differ from `0xc5` | Actual flag byte |
| 15 | Credential-ID bounds or equality failed | Supplied ID length if invalid; otherwise encoded ID length |
| 16 | RSA COSE-key validation failed | 0 |
| 17 | Authenticator-data extensions failed validation | 0 |
| 18 | Creation response validation passed | 0 |

Details are unsigned 32-bit values; portable lengths saturate at `UINT32_MAX`.
Stages 8, 16 and 17 identify a group of checks, not a hardware capability result.
Stage 6 means this response did not report PRF enabled; it does not establish
that every request or provider lacks PRF support. Even stage 18 cannot grant
access after cancellation: the existing generation check still controls
`validated`.

The diagnostic fields change no acceptance condition, credential capture,
cleanup behavior or retry rule. The parser tests cover failure classification,
first-failure ordering, malformed inputs, stale observations and acceptance
with diagnostics enabled or omitted.

### Independent response snapshot

`snapshot_evaluated=1` means a successful API result had the exact expected
output version (8 for creation, 6 for assertion). It does not mean validation
passed. Otherwise the snapshot reports 0 and, if a response exists, its version;
other fields are not evaluated. A missing field or a boolean value of -1 means
not evaluated. False (0) means the check ran and failed.

Creation records native resident/PRF flags, transport, typed-extension count
and pointer presence, authenticator-data length/admission/flags, client-data
length/exact-match, and PRF pointer presence and first/second output lengths.
PRF bytes are never read for the snapshot. Lengths are declared DWORD values,
not proof that a buffer is admissible. Existing buffer bounds still apply.

`snapshot_auth_stage` and `snapshot_auth_detail` come from the existing strict
creation parser, run independently of the typed-policy and client-data checks.
It runs only after buffer admission and durable capture of the returned ID.
Stage 0 means that prerequisite was missing. It keeps the same first-failure
order and cannot parse past a failed structural or security check.

`snapshot_policy_state` describes what that parser encountered:

| Value | Meaning |
| --- | --- |
| 0 | Extension parsing was not reached |
| 1 | No credProtect entry in a fully examined map, including an empty map |
| 2 | An integer credProtect value was read; `snapshot_policy_value` contains it |
| 3 | Extension parsing began, but no integer policy or complete absence was established |

Policy state 2 alone is not acceptance: a weaker value, duplicate entry,
trailing data or another invalid extension still fails the strict parser.
The value field is meaningful only in state 2. It is bounded by the existing
CBOR integer decoder, from -4294967296 through 4294967295. Observations are reset
for each parse; a failure cannot inherit a prior value.

If the existing assertion path is reached, its snapshot records native version,
transport and credential version, then the existing ID/user/authenticator/client
match booleans, signature length and PRF shape. Signature verification is reported
only if the existing prerequisites reach it. No new assertion is issued and no
failed creation can enable Readback. Logs contain only fixed field names and
bounded scalars: no raw IDs, JSON, public keys, signatures, PRF data or arbitrary
returned strings.

One future snapshot can distinguish an empty typed list with a valid strict
authenticator-data policy from absent, weaker, malformed or still unevaluated
policy evidence. It also shows client-data matching and creation PRF output
shape from that same response. It cannot recover the already-freed response,
prove PRF repeatability or qualify hardware custody and fresh verification.

Microsoft documents a DWORD output for successful credProtect creation and
requires support when `bRequireCredProtect=TRUE`; no documented exception for
an empty typed list was found. CTAP separately defines the policy in authenticator
data. Chromium parses that representation without requiring the typed array;
this is implementation evidence, not permission to waive our current check.
See the [pinned Microsoft header](https://github.com/microsoft/webauthn/blob/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h),
[required-support contract](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_cred_protect_extension_in),
[CTAP credProtect](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html#sctn-credProtect)
and [Chromium conversion](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/device/fido/win/type_conversions.cc).

## Exact-ID cleanup and terminal states

Only the credential ID returned by this slot's creation may reach
`WebAuthNDeletePlatformCredential`. Persist `deletion_requested` first. No
credential-list API, broad deletion, guessed ID, policy reset or provider switch
is allowed. A missing or untrusted receipt stops cleanup.

Record the deletion HRESULT. `S_OK` means `platform_reported_deleted`, as
specified by the documented API. It is not evidence of physical erasure of every
backing copy. No particular repeat-delete error is required or assumed; there
is no automatic second deletion, retry loop or search for another credential.

If deletion fails or the worker outcome is uncertain, record `cleanup_uncertain`,
preserve the exact-ID receipt and stop. Any later cleanup attempt needs a separate
explicit action against that same trusted ID. Retain the small terminal receipt
on success too. Do not create a successor credential while this slot has
uncertain creation, validation, cancellation, worker completion or cleanup state.

## Files and execution boundary

Source is in `windows/tests/webauthn_credential_probe.cc`; bounded decoding and
state checks live in `webauthn_probe_checks.h`, with a hardware-free test in
`webauthn_probe_checks_test.cc`. The executable uses the existing private native
file helpers. It loads WebAuthn from System32 and does not link the Rust SDK or
load a vault provider.

The fixed slot is `webauthn-credential-probe` beside the executable. A normal run
refuses an existing slot. Never remove or rotate it while credential state is
uncertain. Keep it outside application profiles and retain its small receipts
when the experiment ends.

`creation-intent.bin` contains a format marker, random synthetic user handle and
PRF input. `credential.bin` contains `AVPRFID1`, a two-byte big-endian length and
only the actual returned credential ID. The authenticator selector is never a
cleanup credential. Files use create-new writes, flush and readback; the fixture
never rewrites a receipt. The current user/OS remain trusted.

If cleanup must resume, pin the SHA-256 of `credential.bin` from the original
run, then launch the same reviewed binary with:

```text
webauthn-credential-probe-arm64.exe --cleanup <lowercase-sha256-of-credential.bin>
```

This mode checks the digest and reads from the same held file handle, admits no
ceremonies, and requires an explicit Delete click. It refuses a terminal deletion
marker. One cleanup-resume attempt is supported; an uncertain resumed outcome
needs review, not another launch or receipt deletion. Both modes hold an
exclusive slot lease.

Exit 0 means the automated creation/readback/cancel checks passed and the
platform reported deletion. Exit 2 means unsupported, incomplete or cleanup-only
success. Exit 3 means uncertainty or failed slot/receipt admission; preserve the
slot. None of these exit codes certifies provider identity, fresh interaction or
physical erasure. A process failure after creation intent without a returned ID
leaves creation uncertain; do not enumerate credentials to find a replacement ID.

The source-check receipt records four normal warnings-as-errors passes (ARM64
and x64, exceptions on/off). The additional unsafe-buffer check still reports
two span-construction diagnostics in the unchanged shared file-helper header.
Those are recorded as failures, not waived or counted as passes. ARM64 and x64
review binaries are cross-linked with the static CRT. The build uses Clang's own
intrinsic headers before the MSVC headers.

The focused portable malformed-input, policy-observation, acceptance-preservation,
receipt and cancellation tests pass with AddressSanitizer and
UndefinedBehaviorSanitizer. Windows CNG execution, ACL/flush failure cases and
real cancellation remain untested. The three prior runs exercised creation,
a responsive owner and exact-ID deletion, but no assertion or PRF output.
The snapshot revision has no Windows runtime result. Source/build evidence is
in `target/windows-webauthn-credential-checks.json`; the review diff is
`target/windows-webauthn-snapshot.diff`. Small historical source/check receipts
remain in the `windows-webauthn-credential-previous.json`,
`windows-webauthn-credential-diagnostic-previous.json` and
`windows-webauthn-credential-input-previous.json` files under `target/`.
One `.rollback.exe` per architecture preserves the `f1f40…` / `c226…` pair as
the active failed predecessor. The older `4d06…` / `2462…` local binary pair is
retired only after the successor's terminal build/import checks and identity
verification. The executor retains all small terminal runtime receipts separately.

The sole Windows executor may run a separately approved fixture as the ordinary
interactive user after source/binary review. No VM job, ceremony, provisioning,
settings change, real-vault access, wrapping implementation or application
promotion is authorized by this document.

## Sources and limits

The fixture was independently written from the SDK's existing ownership contracts,
Windows SDK 10.0.28000.0 `webauthn.h`, and these public sources:

- [Authenticator IDs](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_details)
- [Assertion options](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_get_assertion_options)
- [Creation output](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_credential_attestation)
- [Credential protection](https://learn.microsoft.com/en-us/windows/win32/webauthn/webauthn-constants)
- [Exact-ID deletion](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthndeleteplatformcredential)
- [Operation cancellation](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthncancelcurrentoperation)
- [WebAuthn verification and PRF](https://www.w3.org/TR/webauthn-3/)

Provider attribution, returned-policy support, PRF results, prompt freshness,
post-cancel behavior and cleanup failure cases remain unverified. The fixture
allows an unsupported or inconclusive result without widening the
experiment or weakening its policy.
