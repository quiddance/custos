/* Fixture-only transport: this object is never linked into a shipped owner. */
#define custos_linux_tpm_open production_tpm_open
#include "../custos_linux_hardware.c"
#undef custos_linux_tpm_open
uint32_t custos_linux_tpm_open(int fd, CustosJournal* journal, CustosLinuxTPM** out) {
  const char* transport = getenv("AVEN_TEST_TPM");
  return transport ? open_tpm(fd, journal, transport, out) : CUSTOS_UNAVAILABLE;
}
