#ifndef AVEN_CRYPTO_LINUX_HARDWARE_H
#define AVEN_CRYPTO_LINUX_HARDWARE_H
#include <aven_crypto.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct AvenLinuxTPM AvenLinuxTPM;
/* directory_fd is an already-admitted 0700 directory owned by this UID, outside
 * the encrypted mount. It is duplicated. journal is borrowed. The vault's lease
 * must serialize operations. Production uses only /dev/tpmrm0, never a simulator.
 * Only device/password protection is supported; biometric presence is unavailable.
 */
uint32_t aven_linux_tpm_open(int directory_fd, AvenJournal* journal, AvenLinuxTPM** out);
AvenHardwareCallbacks aven_linux_tpm_callbacks(AvenLinuxTPM*);
void aven_linux_tpm_close(AvenLinuxTPM*);
#ifdef __cplusplus
}
#endif
#endif
