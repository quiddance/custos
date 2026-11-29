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
 * queue. No callback may reenter this SDK, throw, unwind, retain borrowed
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
  AVEN_RECOVER_WITH_KIT = 12
};

/* read: previous=0 current, 1 predecessor. Return NOT_FOUND for an empty slot.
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
/* secret=password except BEGIN_LOCK, FINISH_LOCK, UNLOCK_DEVICE, RECOVER_DEVICE
 * (NULL/0). auxiliary=new password for CHANGE_PASSWORD, 16-byte source ID for
 * MIGRATE, the 90-byte kit for RECOVER_WITH_KIT (secret=new password), NULL/0
 * otherwise. out receives a mount path for UNLOCK/UNLOCK_DEVICE, a device ID
 * for ENROLL_DEVICE, or empty. BEGIN_LOCK revokes access; drain all Chromium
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
#ifdef __cplusplus
}
#endif
#endif
