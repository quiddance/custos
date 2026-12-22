#ifndef CUSTOS_H
#define CUSTOS_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct CustosPrepared CustosPrepared;
typedef struct CustosVault CustosVault;
typedef struct {
  uint8_t* data;
  size_t len;
} CustosBuffer;

/* All calls are synchronous. Confine each handle and its context to one worker
 * queue. No callback may reenter its active vault, throw, unwind, retain borrowed
 * pointers, overrun capacity, or return success before its work is
 * durable/verified. Inputs must be valid and disjoint from writable outputs.
 * Output handles start NULL; output buffers start {NULL,0}. Strings are UTF-8,
 * length-delimited, with no implicit NUL. Wipe caller-owned passwords, recovery
 * kits and copied keys. Free SDK buffers with custos_buffer_free; never
 * use the host allocator. The callback context must outlive the vault and all
 * release callbacks. */

enum CustosResult {
  CUSTOS_OK = 0,
  CUSTOS_ADAPTER_ERROR = 1,
  CUSTOS_NOT_FOUND = 2,
  CUSTOS_BUSY = 3,
  CUSTOS_CANCELLED = 4,
  CUSTOS_UNAVAILABLE = 5,
  CUSTOS_CONFLICT = 6,
  CUSTOS_INVALID = 10,
  CUSTOS_UNSUPPORTED_VERSION = 11,
  CUSTOS_AUTHENTICATION = 12,
  CUSTOS_PASSWORD_POLICY = 13,
  CUSTOS_RANDOM_ERROR = 14,
  CUSTOS_DERIVATION_ERROR = 15,
  CUSTOS_STATE_ERROR = 16,
  CUSTOS_CONFIRM_RECOVERY = 17,
  CUSTOS_IDENTITY_ERROR = 18,
  CUSTOS_EXHAUSTED = 19,
  CUSTOS_PANIC = 255
};
enum CustosStatus {
  CUSTOS_RECOVERY_REQUIRED = 0,
  CUSTOS_LOCKED = 1,
  CUSTOS_UNLOCKED = 2,
  CUSTOS_SEALING = 3
};
enum CustosBackendOperation {
  CUSTOS_BACKEND_ACQUIRE = 1,
  CUSTOS_BACKEND_CREATE = 2,
  CUSTOS_BACKEND_OPEN = 3,
  CUSTOS_BACKEND_SEAL = 4,
  CUSTOS_BACKEND_RECOVER = 5,
  CUSTOS_BACKEND_PREPARE_MIGRATION = 6,
  CUSTOS_BACKEND_ACTIVATE_MIGRATION = 7,
  CUSTOS_BACKEND_RETIRE_SOURCE = 8,
  CUSTOS_BACKEND_RELEASE = 9
};
enum CustosCommand {
  CUSTOS_RECOVER = 1,
  CUSTOS_UNLOCK = 2,
  CUSTOS_BEGIN_LOCK = 3,
  CUSTOS_FINISH_LOCK = 4,
  CUSTOS_CHANGE_PASSWORD = 5,
  CUSTOS_UNLOCK_DEVICE = 6,
  CUSTOS_ENROLL_DEVICE = 7,
  CUSTOS_DISABLE_DEVICE = 8,
  CUSTOS_MIGRATE = 9,
  CUSTOS_RETIRE_SOURCE = 10,
  CUSTOS_RECOVER_DEVICE = 11,
  CUSTOS_RECOVER_WITH_KIT = 12,
  /* Fresh credential proof while Unlocked; no state/journal/backend changes. */
  CUSTOS_AUTHENTICATE = 13,
  CUSTOS_AUTHENTICATE_DEVICE = 14,
  /* Application policy: replace the sole route; root/backend/kit stay unchanged. */
  CUSTOS_CHANGE_APPLICATION_PASSWORD = 15, /* secret=old, auxiliary=new */
  CUSTOS_SET_APPLICATION_PASSWORD_DEVICE = 16, /* secret=new, auxiliary=NULL/0 */
  CUSTOS_SET_DEVICE_AUTHENTICATION = 17, /* secret=old, auxiliary=NULL/0 */
  CUSTOS_RECOVER_APPLICATION_WITH_KIT = 18 /* secret=new, auxiliary=kit */
};

/* Journal callbacks may call the standalone journal API on a separate handle.
 * read: previous=0 current, 1 predecessor. Return NOT_FOUND for an empty slot.
 * CAS: expected=NULL means absent (not an empty record). Atomically compare
 * exact bytes, retain the old current as previous, commit replacement and
 * flush. Read/CAS errors may have an unknown commit outcome. Never fake
 * success. */
typedef uint32_t (*CustosJournalRead)(void*,
                                    uint32_t previous,
                                    uint8_t* out,
                                    size_t capacity,
                                    size_t* written);
typedef uint32_t (*CustosJournalCAS)(void*,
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
typedef uint32_t (*CustosBackendCall)(void*,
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
typedef uint32_t (*CustosKeyCall)(void*,
                                uint32_t operation,
                                const uint8_t* id,
                                uint8_t* secret);
typedef struct {
  uint32_t abi_version;
  void* context;
  CustosJournalRead journal_read;
  CustosJournalCAS journal_cas;
  CustosBackendCall backend;
  CustosKeyCall key_store;
} CustosCallbacks;

uint32_t custos_abi_version(void);
uint32_t custos_prepare(const uint8_t* password,
                             size_t len,
                             CustosPrepared** out);
/* Additive API: the host supplies a fresh unique 16-byte vault ID. Policy 1
 * explicitly accepts application secrets (6..12 ASCII digits, otherwise >=8
 * Unicode scalars; <=1024 UTF-8 bytes, nonblank). Policy 2 is device-only and
 * requires empty secret plus authenticated store-new/readback callbacks.
 * Neither mode weakens custos_prepare's strong default. Recovery-kit
 * confirmation is mandatory for both. Never reuse an ID/journal for enrollment. */
uint32_t custos_prepare_for_id(const uint8_t* vault_id, uint32_t policy,
                                   const uint8_t* secret, size_t len,
                                   const CustosCallbacks*, CustosPrepared** out);
uint32_t custos_validate_application_secret(const uint8_t* secret, size_t len);
uint32_t custos_prepared_export(CustosPrepared*,
                                     CustosBuffer* recovery_kit,
                                     CustosBuffer* vault_id);
/* create consumes enrollment after successful confirmation, even if backend
 * work later fails. Keep the saved kit. Reload the journal and recover after
 * failure. */
uint32_t custos_create(CustosPrepared*,
                            const uint8_t* saved_kit,
                            size_t kit_len,
                            const CustosCallbacks*,
                            CustosVault** out);
uint32_t custos_load(const uint8_t* vault_id,
                          const CustosCallbacks*,
                          CustosVault** out);
uint32_t custos_restore(const uint8_t* vault_id,
                             const uint8_t* kit,
                             size_t kit_len,
                             const uint8_t* new_password,
                             size_t password_len,
                             const CustosCallbacks*,
                             CustosVault** out);
/* Explicit application-policy equivalent of restore. */
uint32_t custos_restore_application(const uint8_t* vault_id,
                             const uint8_t* kit, size_t kit_len,
                             const uint8_t* new_password, size_t password_len,
                             const CustosCallbacks*, CustosVault** out);
/* Unauthenticated presentation hint only: 1=password, 2=password/device, 3=device.
 * Never use this result as proof of authentication. UINT32_MAX on error. */
uint32_t custos_authentication_policy(const CustosVault*);
/* Unauthenticated routing hint: 0=portable/legacy, 1=hardware-bound.
 * UINT32_MAX on invalid/unavailable envelope. Never an authentication proof. */
uint32_t custos_uses_hardware_authentication(const CustosVault*);
/* secret=password except BEGIN_LOCK, FINISH_LOCK, UNLOCK_DEVICE, RECOVER_DEVICE
 * (NULL/0). auxiliary=new password for CHANGE_PASSWORD, 16-byte source ID for
 * MIGRATE, the 90-byte kit for RECOVER_WITH_KIT (secret=new password), NULL/0
 * otherwise. out receives a mount path for UNLOCK/UNLOCK_DEVICE, a device ID
 * for ENROLL_DEVICE, or empty. BEGIN_LOCK revokes access; drain all application
 * consumers before FINISH_LOCK or RECOVER. Any error requires checking status.
 */
uint32_t custos_command(CustosVault*,
                             uint32_t command,
                             const uint8_t* secret,
                             size_t secret_len,
                             const uint8_t* auxiliary,
                             size_t auxiliary_len,
                             CustosBuffer* out);
uint32_t custos_status(const CustosVault*); /* UINT32_MAX for NULL */
void custos_prepared_free(CustosPrepared*);
void custos_vault_free(
    CustosVault*); /* Does not imply a successful unmount. */
void custos_buffer_free(CustosBuffer*);
/* Built-in SQLite metadata journal for host callbacks. Keep it in the callback
 * context and close it after the vault. The directory must be private and
 * trusted. These symbols always exist; open returns UNAVAILABLE without the
 * sqlite feature. read returns NOT_FOUND for an absent record. Journal handles
 * are thread-confined. */
typedef struct CustosJournal CustosJournal;
uint32_t custos_has_sqlite(void);
uint32_t custos_journal_open(const uint8_t* utf8_path,
                                  size_t len,
                                  CustosJournal** out);
uint32_t custos_journal_read(CustosJournal*,
                                  uint32_t previous,
                                  CustosBuffer* out);
uint32_t custos_journal_cas(CustosJournal*,
                                 const uint8_t* expected,
                                 size_t expected_len,
                                 const uint8_t* replacement,
                                 size_t replacement_len);
void custos_journal_free(CustosJournal*);
/* Device-bound API, additive to ABI 1. CustosCallbacks layout is unchanged.
 * Key operations: 1 load, 2 store-new, 3 capabilities (write bitmask to key[0]).
 * Protection: 1 hardware/device only, 2 biometric only, 3 OS user presence.
 * Capability bits: 1 device, 2 biometric, 4 OS user presence. Never advertise
 * software fallback as hardware. Store/load use exactly 32 transient key bytes.
 * Callback results include 12 (wrong authentication) and 22 (OS lockout).
 * Cancellation/unavailability must use 4/5, not 12. Never overwrite key IDs.
 * Retry callbacks are durable CAS, bounded to 1024 bytes; missing reads return 2.
 */
enum {
  CUSTOS_RATE_LIMITED = 20,
  CUSTOS_FALLBACK_REQUIRED = 21,
  CUSTOS_HARDWARE_LOCKOUT = 22,
  CUSTOS_RETRY_STATE_UNAVAILABLE = 23
};
typedef uint32_t (*CustosHardwareKeyCall)(void*, uint32_t, uint32_t, const uint8_t*, uint8_t*);
typedef uint32_t (*CustosRetryRead)(void*, const uint8_t*, uint8_t*, size_t, size_t*);
typedef uint32_t (*CustosRetryCAS)(void*, const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t);
typedef struct {
  uint32_t abi_version;
  void* context;
  CustosHardwareKeyCall key;
  CustosRetryRead retry_read;
  CustosRetryCAS retry_cas;
} CustosHardwareCallbacks;
typedef struct {
  uint32_t operation; /* 1 recover, 2 unlock, 3 authenticate, 4 bind, 5 change, 6 kit reset, 7 migrate, 8 retire, 9 recover+unlock */
  uint32_t credential; /* 1 application password, 2 OS presence (empty secret) */
  uint32_t mode; /* 1 presence + password, 2 presence only, 3 password only */
  uint32_t presence; /* 2 biometric-only, 3 OS presence incl. OS PIN/password */
  uint32_t failures_before_fallback; /* 1..10; suggested 3 */
  uint32_t initial_delay_seconds; /* 1..60; suggested 1 */
  uint32_t maximum_delay_seconds; /* initial..3600; suggested 300 */
  uint64_t now_seconds; /* host Unix clock, not UI input */
} CustosHardwareRequest;
typedef struct {
  uint32_t mode, presence, password_enabled, presence_enabled, fallback_required;
  uint64_t password_retry_after_seconds, presence_retry_after_seconds;
} CustosHardwareAvailability;
/* New error codes: 20 cooldown (query availability), 21 password fallback required,
 * 22 OS lockout, 23 missing retry state. OS lockout duration may be unknown. Missing/damaged retry state
 * requires authenticated kit recovery, never automatic counter initialization. */
uint32_t custos_prepare_hardware(const uint8_t id[16], const CustosHardwareRequest*,
  const uint8_t* secret, size_t, const CustosHardwareCallbacks*, CustosPrepared**);
/* For bind/change, auxiliary is the new password (empty for presence-only).
 * For kit reset, secret is the new password and auxiliary is the saved kit.
 * Migration takes a 16-byte source ID as auxiliary.
 * For other operations, secret is the current credential; auxiliary is empty.
 * Returned buffers follow the existing SDK allocation/free contract. */
uint32_t custos_hardware_command(CustosVault*, const CustosHardwareCallbacks*,
  const CustosHardwareRequest*, const uint8_t* secret, size_t,
  const uint8_t* auxiliary, size_t, CustosBuffer*);
uint32_t custos_hardware_availability(const CustosVault*, const CustosHardwareCallbacks*,
  uint64_t now_seconds, CustosHardwareAvailability*);
uint32_t custos_restore_hardware(const uint8_t id[16], const uint8_t* kit, size_t,
  const CustosHardwareRequest*, const uint8_t* secret, size_t, const CustosCallbacks*,
  const CustosHardwareCallbacks*, CustosVault**);
/* Explicit portable password-only enrollment with the strong default policy.
 * The vault ID also identifies the persistent retry record. Use fresh IDs.
 * Only retry callbacks are used. Use portable_command for all credential operations
 * (RECOVER, UNLOCK, AUTHENTICATE, CHANGE_PASSWORD, RECOVER_WITH_KIT). Use
 * custos_command for BEGIN_LOCK and FINISH_LOCK. Time is Unix seconds.
 * Never retry a failed hardware operation through these entry points. */
uint32_t custos_validate_portable_password(const uint8_t*, size_t);
uint32_t custos_prepare_portable(const uint8_t id[16], const uint8_t*, size_t,
  const CustosHardwareCallbacks*, CustosPrepared**);
uint32_t custos_portable_wait(const CustosVault*, const CustosHardwareCallbacks*,
  uint64_t now_seconds, uint64_t* seconds);
uint32_t custos_portable_command(CustosVault*, const CustosHardwareCallbacks*,
  uint64_t now_seconds, uint32_t command, const uint8_t* secret, size_t,
  const uint8_t* auxiliary, size_t, CustosBuffer*);
uint32_t custos_retry_read(CustosJournal*, const uint8_t epoch[16], CustosBuffer*);
uint32_t custos_retry_cas(CustosJournal*, const uint8_t epoch[16],
  const uint8_t* expected, size_t, const uint8_t* replacement, size_t);

#ifdef __cplusplus
}
#endif
#endif
