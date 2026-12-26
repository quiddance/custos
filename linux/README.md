# Linux adapter

Custos on Linux combines gocryptfs storage, a TPM-bound application password, and the shared vault lifecycle. The filesystem owner manages the mount; the credential adapter protects its wrapping secret. It uses the open-source TPM2-TSS ESAPI and the kernel resource-manager device `/dev/tpmrm0`. Device-bound password mode is supported. Biometric and OS-presence modes return unavailable; a Secret Service or fingerprint-service response is not substituted for a TPM key policy.

Build the C11 source with the SDK header and link `tss2-esys`, `tss2-mu`, `tss2-tctildr` and the matching Rust SDK. `pkg-config --cflags --libs tss2-esys tss2-mu tss2-tctildr` supplies native flags. No TPM libraries are added to the portable Rust dependency graph.

Open an admitted, current-UID-owned mode-0700 directory outside the encrypted mount. Pass its held descriptor and a borrowed SDK SQLite journal to `custos_linux_tpm_open`. It duplicates the descriptor. Keep the object/journal alive and serialize calls under the vault's native lease. `custos_linux_tpm_callbacks` supplies hardware and retry callbacks; close with `custos_linux_tpm_close` only after those callbacks are no longer in use.

Key files use random slot IDs, exclusive creation, mode 0600, no-follow handles, file/parent flushes, and a bounded versioned format. Files with extra links, wrong ownership/mode, damaged identity or unknown contents are refused. Failed creation leaves evidence; no enrollment reuses its ID.

Native blob version 1 starts with `AVTPM001`, the 16-byte slot ID, then TPM2-TSS-marshalled `TPM2B_PUBLIC` and `TPM2B_PRIVATE`. The child has fixed-TPM/fixed-parent attributes. Its parent derives from the TPM owner hierarchy; no PCR measurement policy is added. Salted HMAC sessions encrypt creation and unseal parameters. The adapter never clears or reprovisions a TPM. A provisioned hierarchy it cannot authorize is unavailable.

Back up the native directory with the encrypted files and SDK metadata. The blobs cannot move normal unlock to another TPM. A saved recovery kit can enroll new hardware without changing the data key. See [hardware authentication](../docs/hardware-authentication.md).

## Linux filesystem owner

`custos_linux_owner.cc` is the serialized ABI 1 owner for a local encrypted
filesystem. It links the Rust library and this TPM adapter. `build.py OUTPUT
--arch arm64|x64` builds a stripped matching executable and an input/hash receipt;
use the corresponding Rust target, C/C++ compiler and pkg-config sysroot for a
cross build. The adjacent gocryptfs 2.6.1 executable is a separately supplied,
license-retained filesystem dependency. The owner uses kernel FUSE and the
system fusermount3 helper, never a privileged storage daemon.

The private process protocol is `owner create|open|recover CONTROL MOUNT UUID
BINDING RECOVERY_FILE FORBIDDEN_ROOT`. All paths must be absolute, parents
canonical and vault directories private. The mount leaf must be new for create.
The host creates a new private control directory and supplies an application
binding authenticated inside `.aven-private/Identity`. The first input is a
big-endian two-byte secret length followed by at most 1024 UTF-8 bytes. It is
never passed in arguments or written to disk. Responses are `READY`, `ERROR
<ABI result>`, `BUSY`, and `SEALED`, each newline-terminated. `B` requests SDK
begin-lock; after consumer draining, `S` requests finish-lock. EOF also requests
sealing. Busy cleanup keeps the owner and its lease alive. Destruction or a
forced process death is not a durable seal receipt.

The owner supports hardware-bound password mode. Biometric and OS-presence modes are unavailable. Creation saves a new mode-0600
90-byte recovery file outside the supplied forbidden root, flushes and reads it
back, then calls SDK create. Recovery consumes that saved kit and enrolls the
replacement password/device route. The SDK's derived 32-byte backend key is
encoded as 64 lowercase hexadecimal bytes for gocryptfs; this mapping is fixed
for native storage version 2. Password changes do not become filesystem keys.

Native `AVLNX002` receipts bind the vault ID, creation/current operation IDs,
control/ciphertext/mountpoint inode identities, lifecycle phase and kernel mount
ID. Files are exclusively leased; native state is replaced atomically and
flushed. Recovery verifies the recorded mount source and mount ID, seals it,
authenticates the filesystem identity, and leaves a durable closed receipt.
Unknown receipts, replaced directories and partial/ambiguous creations remain
intact and are refused. Filesystem migration/retirement callbacks are unavailable.
Do not discard the native directory, ciphertext, journal or recovery kit after a
failure. Host admission remains separate from successful filesystem opening.

## Testing the credential adapter

`tests/run.sh` compiles a strict C fixture and uses two disposable software TPMs for round-trip, restart, wrong-device, duplicate-ID and path checks. Set `AVEN_TPM_TEST_DIR` to an empty scratch directory and run it in a disposable environment with `swtpm` and TPM2-TSS installed. Production construction is fixed to `/dev/tpmrm0`; the test transport is internal to the test translation unit. Passing emulator tests does not qualify physical hardware or a desktop filesystem backend.

## Testing the filesystem owner

`tests/owner_tpm.c` is an explicitly separate test object exposing only the
internal software-TPM transport. It is never part of `build.py` output. Link it
instead of the production hardware object, place the matching gocryptfs next to
the test executable, then run `python3 linux/tests/owner_test.py TEST_OWNER`.
The fixture runs real FUSE lifecycle, crash/retry and recovery checks using
synthetic credentials. A kernel vTPM can additionally exercise the unmodified
production device path; neither emulator route qualifies physical hardware.

Set the child process variable `CUSTOS_MOUNT_NAMESPACE` to a stable [mount namespace](../docs/adapters.md#native-integration-names) on every launch. Omitting it retains the original mount source. The empty string is invalid.
