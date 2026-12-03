#ifndef CUSTOS_LINUX_HARDWARE_H
#define CUSTOS_LINUX_HARDWARE_H
#include <custos.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct CustosLinuxTPM CustosLinuxTPM;
/* directory_fd is an already-admitted 0700 directory owned by this UID, outside
 * the encrypted mount. It is duplicated. journal is borrowed. The vault's lease
 * must serialize operations. Production uses only /dev/tpmrm0, never a simulator.
 * Only device/password protection is supported; biometric presence is unavailable.
 */
uint32_t custos_linux_tpm_open(int directory_fd, CustosJournal* journal, CustosLinuxTPM** out);
CustosHardwareCallbacks custos_linux_tpm_callbacks(CustosLinuxTPM*);
void custos_linux_tpm_close(CustosLinuxTPM*);
#ifdef __cplusplus
}
#endif
#endif
