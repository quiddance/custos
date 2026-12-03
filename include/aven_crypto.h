#ifndef AVEN_CRYPTO_H
#define AVEN_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct AvenPrepared AvenPrepared;
typedef struct AvenVault AvenVault;
typedef struct {
  uint8_t* data;
  size_t len;
} AvenBuffer;

/* All calls are synchronous. Confine each handle and its context to one worker
 * queue. No callback may reenter its active vault, throw, unwind, retain borrowed
 * pointers, overrun capacity, or return success before its work is
 * durable/verified. Inputs must be valid and disjoint from writable outputs.
 * Output handles start NULL; output buffers start {NULL,0}. Strings are UTF-8,
 * length-delimited, with no implicit NUL. Wipe caller-owned passwords, recovery
 * kits and copied keys. Free SDK buffers with aven_crypto_buffer_free; never
 * use the host allocator. The callback context must outlive the vault and all
 * release callbacks. */

enum AvenResult {
  AVEN_OK = 0,
  AVEN_ADAPTER_ERROR = 1,
  AVEN_NOT_FOUND = 2,
  AVEN_BUSY = 3,
  AVEN_CANCELLED = 4,
  AVEN_UNAVAILABLE = 5,
  AVEN_CONFLICT = 6,
  AVEN_INVALID = 10,
  AVEN_UNSUPPORTED_VERSION = 11,
  AVEN_AUTHENTICATION = 12,
  AVEN_PASSWORD_POLICY = 13,
  AVEN_RANDOM_ERROR = 14,
  AVEN_DERIVATION_ERROR = 15,
  AVEN_STATE_ERROR = 16,
  AVEN_CONFIRM_RECOVERY = 17,
  AVEN_IDENTITY_ERROR = 18,
  AVEN_EXHAUSTED = 19,
  AVEN_PANIC = 255
};
enum AvenStatus {
  AVEN_RECOVERY_REQUIRED = 0,
  AVEN_LOCKED = 1,
  AVEN_UNLOCKED = 2,
  AVEN_SEALING = 3
};
enum AvenBackendOperation {
  AVEN_BACKEND_ACQUIRE = 1,
  AVEN_BACKEND_CREATE = 2,
  AVEN_BACKEND_OPEN = 3,
  AVEN_BACKEND_SEAL = 4,
  AVEN_BACKEND_RECOVER = 5,
  AVEN_BACKEND_PREPARE_MIGRATION = 6,
  AVEN_BACKEND_ACTIVATE_MIGRATION = 7,
  AVEN_BACKEND_RETIRE_SOURCE = 8,
  AVEN_BACKEND_RELEASE = 9
};
enum AvenCommand {
  AVEN_RECOVER = 1,
  AVEN_UNLOCK = 2,
  AVEN_BEGIN_LOCK = 3,
  AVEN_FINISH_LOCK = 4,
  AVEN_CHANGE_PASSWORD = 5,
  AVEN_UNLOCK_DEVICE = 6,
  AVEN_ENROLL_DEVICE = 7,
  AVEN_DISABLE_DEVICE = 8,
  AVEN_MIGRATE = 9,
  AVEN_RETIRE_SOURCE = 10,
  AVEN_RECOVER_DEVICE = 11,
  AVEN_RECOVER_WITH_KIT = 12,
  /* Fresh credential proof while Unlocked; no state/journal/backend changes. */
  AVEN_AUTHENTICATE = 13,
  AVEN_AUTHENTICATE_DEVICE = 14,
  /* Application policy: replace the sole route; root/backend/kit stay unchanged. */
  AVEN_CHANGE_APPLICATION_PASSWORD = 15, /* secret=old, auxiliary=new */
  AVEN_SET_APPLICATION_PASSWORD_DEVICE = 16, /* secret=new, auxiliary=NULL/0 */
  AVEN_SET_DEVICE_AUTHENTICATION = 17, /* secret=old, auxiliary=NULL/0 */
  AVEN_RECOVER_APPLICATION_WITH_KIT = 18 /* secret=new, auxiliary=kit */
};

/* Journal callbacks may call the standalone journal API on a separate handle.
 * read: previous=0 current, 1 predecessor. Return NOT_FOUND for an empty slot.
 * CAS: expected=NULL means absent (not an empty record). Atomically compare
 * exact bytes, retain the old current as previous, commit replacement and
 * flush. Read/CAS errors may have an unknown commit outcome. Never fake
 * success. */
typedef uint32_t (*AvenJournalRead)(void*,
                                    uint32_t previous,
                                    uint8_t* out,
                                    size_t capacity,
                                    size_t* written);
typedef uint32_t (*AvenJournalCAS)(void*,
                                   const uint8_t* expected,
                                   size_t expected_len,
                                   const uint8_t* replacement,
                                   size_t replacement_len);
/* backend: vault_id is always 16 bytes. record is SDK journal JSON (empty for
 * acquire/release). Key is 32 bytes where required, otherwise NULL/0. Only OPEN
 * returns data: the verified absolute mount path in UTF-8. Other ops set
 * written=0. ACQUIRE holds an exclusive vault lease until RELEASE. RELEASE is
 * NOT seal. See docs/adapters.md for identity, crash custody and migration
 * requirements. */
typedef uint32_t (*AvenBackendCall)(void*,
                                    uint32_t operation,
                                    const uint8_t* vault_id,
                                    const uint8_t* record,
                                    size_t record_len,
                                    const uint8_t* key,
                                    size_t key_len,
                                    uint8_t* out,
                                    size_t capacity,
                                    size_t* written);
/* key operation 1: load 32 bytes into secret after required OS authentication.
 * operation 2: store secret under a new 16-byte ID; refuse replacement.
 * The callback is optional. A boolean biometric result is not a stored key. */
typedef uint32_t (*AvenKeyCall)(void*,
                                uint32_t operation,
                                const uint8_t* id,
                                uint8_t* secret);
typedef struct {
  uint32_t abi_version;
  void* context;
  AvenJournalRead journal_read;
  AvenJournalCAS journal_cas;
  AvenBackendCall backend;
  AvenKeyCall key_store;
} AvenCallbacks;

uint32_t aven_crypto_abi_version(void);
uint32_t aven_crypto_prepare(const uint8_t* password,
                             size_t len,
                             AvenPrepared** out);
/* Additive API: the host supplies a fresh unique 16-byte vault ID. Policy 1
 * explicitly accepts application secrets (6..12 ASCII digits, otherwise >=8
 * Unicode scalars; <=1024 UTF-8 bytes, nonblank). Policy 2 is device-only and
 * requires empty secret plus authenticated store-new/readback callbacks.
 * Neither mode weakens aven_crypto_prepare's strong default. Recovery-kit
 * confirmation is mandatory for both. Never reuse an ID/journal for enrollment. */
uint32_t aven_crypto_prepare_for_id(const uint8_t* vault_id, uint32_t policy,
                                   const uint8_t* secret, size_t len,
                                   const AvenCallbacks*, AvenPrepared** out);
uint32_t aven_crypto_validate_application_secret(const uint8_t* secret, size_t len);
uint32_t aven_crypto_prepared_export(AvenPrepared*,
                                     AvenBuffer* recovery_kit,
                                     AvenBuffer* vault_id);
/* create consumes enrollment after successful confirmation, even if backend
 * work later fails. Keep the saved kit. Reload the journal and recover after
 * failure. */
uint32_t aven_crypto_create(AvenPrepared*,
                            const uint8_t* saved_kit,
                            size_t kit_len,
                            const AvenCallbacks*,
                            AvenVault** out);
uint32_t aven_crypto_load(const uint8_t* vault_id,
                          const AvenCallbacks*,
                          AvenVault** out);
uint32_t aven_crypto_restore(const uint8_t* vault_id,
                             const uint8_t* kit,
                             size_t kit_len,
                             const uint8_t* new_password,
                             size_t password_len,
                             const AvenCallbacks*,
                             AvenVault** out);
/* Explicit application-policy equivalent of restore. */
uint32_t aven_crypto_restore_application(const uint8_t* vault_id,
                             const uint8_t* kit, size_t kit_len,
                             const uint8_t* new_password, size_t password_len,
                             const AvenCallbacks*, AvenVault** out);
/* Unauthenticated presentation hint only: 1=password, 2=password/device, 3=device.
 * Never use this result as proof of authentication. UINT32_MAX on error. */
uint32_t aven_crypto_authentication_policy(const AvenVault*);
/* Unauthenticated routing hint: 0=portable/legacy, 1=hardware-bound.
 * UINT32_MAX on invalid/unavailable envelope. Never an authentication proof. */
uint32_t aven_crypto_uses_hardware_authentication(const AvenVault*);
/* secret=password except BEGIN_LOCK, FINISH_LOCK, UNLOCK_DEVICE, RECOVER_DEVICE
 * (NULL/0). auxiliary=new password for CHANGE_PASSWORD, 16-byte source ID for
 * MIGRATE, the 90-byte kit for RECOVER_WITH_KIT (secret=new password), NULL/0
 * otherwise. out receives a mount path for UNLOCK/UNLOCK_DEVICE, a device ID
 * for ENROLL_DEVICE, or empty. BEGIN_LOCK revokes access; drain all application
 * consumers before FINISH_LOCK or RECOVER. Any error requires checking status.
 */
uint32_t aven_crypto_command(AvenVault*,
                             uint32_t command,
                             const uint8_t* secret,
                             size_t secret_len,
                             const uint8_t* auxiliary,
                             size_t auxiliary_len,
                             AvenBuffer* out);
uint32_t aven_crypto_status(const AvenVault*); /* UINT32_MAX for NULL */
void aven_crypto_prepared_free(AvenPrepared*);
void aven_crypto_vault_free(
    AvenVault*); /* Does not imply a successful unmount. */
void aven_crypto_buffer_free(AvenBuffer*);
/* Built-in SQLite metadata journal for host callbacks. Keep it in the callback
 * context and close it after the vault. The directory must be private and
 * trusted. These symbols always exist; open returns UNAVAILABLE without the
 * sqlite feature. read returns NOT_FOUND for an absent record. Journal handles
 * are thread-confined. */
typedef struct AvenJournal AvenJournal;
uint32_t aven_crypto_has_sqlite(void);
uint32_t aven_crypto_journal_open(const uint8_t* utf8_path,
                                  size_t len,
                                  AvenJournal** out);
uint32_t aven_crypto_journal_read(AvenJournal*,
                                  uint32_t previous,
                                  AvenBuffer* out);
uint32_t aven_crypto_journal_cas(AvenJournal*,
                                 const uint8_t* expected,
                                 size_t expected_len,
                                 const uint8_t* replacement,
                                 size_t replacement_len);
void aven_crypto_journal_free(AvenJournal*);
/* Device-bound API, additive to ABI 1. AvenCallbacks layout is unchanged.
 * Key operations: 1 load, 2 store-new, 3 capabilities (write bitmask to key[0]).
 * Protection: 1 hardware/device only, 2 biometric only, 3 OS user presence.
 * Capability bits: 1 device, 2 biometric, 4 OS user presence. Never advertise
 * software fallback as hardware. Store/load use exactly 32 transient key bytes.
 * Callback results include 12 (wrong authentication) and 22 (OS lockout).
 * Cancellation/unavailability must use 4/5, not 12. Never overwrite key IDs.
 * Retry callbacks are durable CAS, bounded to 1024 bytes; missing reads return 2.
 */
enum {
  AVEN_RATE_LIMITED = 20,
  AVEN_FALLBACK_REQUIRED = 21,
  AVEN_HARDWARE_LOCKOUT = 22,
  AVEN_RETRY_STATE_UNAVAILABLE = 23
};
typedef uint32_t (*AvenHardwareKeyCall)(void*, uint32_t, uint32_t, const uint8_t*, uint8_t*);
typedef uint32_t (*AvenRetryRead)(void*, const uint8_t*, uint8_t*, size_t, size_t*);
typedef uint32_t (*AvenRetryCAS)(void*, const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t);
typedef struct {
  uint32_t abi_version;
  void* context;
  AvenHardwareKeyCall key;
  AvenRetryRead retry_read;
  AvenRetryCAS retry_cas;
} AvenHardwareCallbacks;
typedef struct {
  uint32_t operation; /* 1 recover, 2 unlock, 3 authenticate, 4 bind, 5 change, 6 kit reset, 7 migrate, 8 retire, 9 recover+unlock */
  uint32_t credential; /* 1 application password, 2 OS presence (empty secret) */
  uint32_t mode; /* 1 presence + password, 2 presence only, 3 password only */
  uint32_t presence; /* 2 biometric-only, 3 OS presence incl. OS PIN/password */
  uint32_t failures_before_fallback; /* 1..10; suggested 3 */
  uint32_t initial_delay_seconds; /* 1..60; suggested 1 */
  uint32_t maximum_delay_seconds; /* initial..3600; suggested 300 */
  uint64_t now_seconds; /* host Unix clock, not UI input */
} AvenHardwareRequest;
typedef struct {
  uint32_t mode, presence, password_enabled, presence_enabled, fallback_required;
  uint64_t password_retry_after_seconds, presence_retry_after_seconds;
} AvenHardwareAvailability;
/* New error codes: 20 cooldown (query availability), 21 password fallback required,
 * 22 OS lockout, 23 missing retry state. OS lockout duration may be unknown. Missing/damaged retry state
 * requires authenticated kit recovery, never automatic counter initialization. */
uint32_t aven_crypto_prepare_hardware(const uint8_t id[16], const AvenHardwareRequest*,
  const uint8_t* secret, size_t, const AvenHardwareCallbacks*, AvenPrepared**);
/* For bind/change, auxiliary is the new password (empty for presence-only).
 * For kit reset, secret is the new password and auxiliary is the saved kit.
 * Migration takes a 16-byte source ID as auxiliary.
 * For other operations, secret is the current credential; auxiliary is empty.
 * Returned buffers follow the existing SDK allocation/free contract. */
uint32_t aven_crypto_hardware_command(AvenVault*, const AvenHardwareCallbacks*,
  const AvenHardwareRequest*, const uint8_t* secret, size_t,
  const uint8_t* auxiliary, size_t, AvenBuffer*);
uint32_t aven_crypto_hardware_availability(const AvenVault*, const AvenHardwareCallbacks*,
  uint64_t now_seconds, AvenHardwareAvailability*);
uint32_t aven_crypto_restore_hardware(const uint8_t id[16], const uint8_t* kit, size_t,
  const AvenHardwareRequest*, const uint8_t* secret, size_t, const AvenCallbacks*,
  const AvenHardwareCallbacks*, AvenVault**);
uint32_t aven_crypto_retry_read(AvenJournal*, const uint8_t epoch[16], AvenBuffer*);
uint32_t aven_crypto_retry_cas(AvenJournal*, const uint8_t epoch[16],
  const uint8_t* expected, size_t, const uint8_t* replacement, size_t);

#ifdef __cplusplus
}
#endif
#endif
