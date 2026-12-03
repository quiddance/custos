# Windows Hello PRF follow-up

Research date: 30 November 2026. The creation-input correction ran once: it
passed the PRF-enabled check and stopped at typed-policy stage 8 with an empty
extension list. Exact-ID deletion and normal exit 2 completed; no assertion ran.
The [diagnostic snapshot](windows-webauthn-credential-probe.md) is prepared for
review and has not run. Production code remains frozen; another credential
ceremony is not authorized. VBS and alternative-backend research is parked.

## What the result establishes

The ARM64 diagnostic `4d06efb7…` returned `S_OK` from MakeCredential and stopped
at stage 6: `bPrfEnabled` was false. No assertion, signature verification or PRF
output was tested. The Windows executor reported one exact-ID deletion returning
`S_OK`, a durable terminal marker, normal close and process exit 2. The original
response was freed. This is a result for one request, not a global statement
about Windows Hello support.

## The first request change to review

The failed diagnostic set `bEnablePrf=TRUE` but left `pPRFGlobalEval` null. There is a
specific first-hand report matching that request shape:
[Bitwarden PR 21998](https://github.com/bitwarden/clients/pull/21998), merged
26 August 2026, says Windows Hello did not report PRF support when creation
omitted PRF input. Passing input during creation addressed that application's
problem. This is evidence for a hypothesis, not confirmation of this VM's cause.

Microsoft's public
[header](https://github.com/microsoft/webauthn/blob/master/webauthn.h) exposes
`pPRFGlobalEval` starting with make-options version 8 and describes the normal
WebAuthn PRF input conversion. Chromium's
[Windows adapter](https://github.com/chromium/chromium/blob/main/device/fido/win/webauthn_api.cc)
also supplies creation input through that field on API 8 or newer. Its raw-input
flag accounts for input already hashed elsewhere; our native fixture supplies
an unhashed input and must retain normal conversion.

The source correction passes the already generated 32-byte test input as one
`pPRFGlobalEval` input during creation. The stack descriptor lives through the
synchronous call; its second input is absent and `dwFlags` remains zero. The
[pinned Microsoft field contract](https://chromium.googlesource.com/external/github.com/microsoft/webauthn/+/0ef86c2fe31e5b0608cc4fce4820935bd644cabb/webauthn.h)
confirms normal PRF conversion. The fixture retains API/options 9, the exact opaque
selector, RS256-only request, required UV/credProtect, resident-key requirement,
all response checks, cancellation and exact-ID cleanup. Do not introduce an
algorithm list, provider fallback, lower policy or retry loop. No primary
evidence reviewed here ties this failure to RS256 rather than omitted input.

Any later approved test must still require actual 32-byte PRF output and a
verified assertion/readback. Creation support alone does not prove usable key
custody. A different failure stage is a stop for analysis, not permission to
remove a check. Fresh-process repeatability, immediate fresh verification,
cancellation and independent hardware binding remain separate acceptance gates.

## Routes and prerequisites

| Route | Documented minimum and additional gates | Assessment |
| --- | --- | --- |
| WebAuthn PRF with the pinned provider | General Win32 WebAuthn starts at Windows 10 1903. Creation input needs API/make-options 8. This provider-selection contract needs API/options 9. The earliest Windows build/update providing the full contract and usable Hello PRF is not established by the primary sources reviewed. Require runtime API/export checks and actual credential results. Hello must already be configured. No VBS requirement is established for this API path. | First candidate: one evidence-led request-shape change. PRF alone does not establish TPM custody; preserve the separately verified device protector in any eventual SDK design. |
| VBS enclave user-bound key | Platform docs require Windows 11 build 26100.2314+ or Server 2025+, with VBS/HVCI enabled. The current tooling README lists Windows 11 24H2 build 26100.3916+; use that stricter SDK support floor. User-binding development needs SDK 26100.7463+, the enclave toolchain and enclave signing. Runtime WinRT user-binding APIs must also exist; metadata presence is not qualification. Hardware/VM availability remains unknown here. | Documented alternate construction, with real enclave-held cryptography authorized by Hello. Consider separately if PRF cannot satisfy the contract. It is not a baseline Windows dependency. |
| KeyCredential signing alone | The class dates to Windows 10 build 10240; RequestSignAsync signs a challenge. | Authentication proof alone does not supply the required wrapping secret or enforce release of a separately protected key. Not a substitute for the custody contract. |

Sources: [WebAuthn runtime requirements](https://learn.microsoft.com/en-us/windows/win32/webauthn/-webauthn-portal),
[provider selection and API 9](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthngetauthenticatorlist),
[VBS requirements](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves),
[current VBS tooling requirements](https://github.com/microsoft/VbsEnclaveTooling/blob/23716f9639a64050a0133b65c3edc5f886d1c54a/README.md),
[user-bound key sample](https://github.com/microsoft/VbsEnclaveTooling/blob/23716f9639a64050a0133b65c3edc5f886d1c54a/rust/sdk/crates/samples/userboundkey/README.md),
[KeyCredentialManager](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager),
and [RequestSignAsync](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredential.requestsignasync).

The VBS sample keeps encryption keys inside the enclave and supports an
enclave-controlled cache policy. A proposed adapter would need `NoCache`, actual
fresh-interaction tests, explicit device-binding evidence and durable recovery
through enclave/OS updates. Its sample creation/replacement behavior is not our
create-new custody contract. Do not drop the sample into production or infer
that VBS isolation is the same as TPM-resident key storage.

## Preserve the host's Windows baseline

The integrating browser's documented target remains Windows 10 1809 x64,
build 17763; its earliest working update revision is still unverified
(`platforms/windows/README.md`, baseline paragraph, inspected 30 November).
Windows 11 ARM64 is a separate validation target.

Keep modern Hello routes optional and loaded only when requested after
capability admission. Do not add WebAuthn/VBS DLL or new WinRT activation
requirements to browser startup or raise the main executable's minimum version.
Missing exports, a lower API version, absent VBS or unsupported hardware must
make that route unavailable while the ordinary application still starts.
Never reinterpret an enrolled hardware credential as a portable-password vault.
Older-Windows startup and missing-provider behavior need their own later tests;
they have not been qualified by these diagnostic runs.

## Provenance and remaining limits

Only public documentation, first-hand project reports and licensed source were
used. No proprietary implementation research, process memory, credential
contents or VM operations were used in this pass. Bitwarden's PR description
was read; its implementation was not copied or used. Microsoft WebAuthn and
VbsEnclaveTooling are MIT-licensed; Chromium uses its BSD-style license.

Source identities inspected: Microsoft `webauthn.h` blob
`b5eaca30f1ca71050d0df945148069695b650948`; Chromium `webauthn_api.cc` blob
`154eb307b5b147516e519e292682f99c4f0e4e40`; VbsEnclaveTooling tree/commit
`23716f9639a64050a0133b65c3edc5f886d1c54a`, including its documented sample and
public host-library cache/derivation flow. Local Windows SDK 10.0.28000.0 agrees
on the creation-input field. Bitwarden's merged PR is
`fb7661382ea052ea07e7b4654581d75c5c9480f1`.

The creation-input correction's runtime result is limited to the PRF-enabled
flag and subsequent typed-policy rejection. Required policy, the exact Windows
support floor, actual PRF output, provider attribution and VBS suitability
remain unverified. No security setting, provisioning or runtime-probe expansion
is proposed by this note.
